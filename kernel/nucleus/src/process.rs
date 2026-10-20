//! Процессы (раздел 8.1, вехи M2.3–M2.4): адресное пространство (корень TTBR0 и ASID),
//! CSpace и учёт потоков. Процесс завершается с последним запущенным потоком; его код —
//! код этого потока (или код принудительного завершения). Процессы создаёт ядро: init
//! и программы загрузочного пакета (`PROCESS_SPAWN`); при завершении адресное
//! пространство разбирается, кадры возвращаются, ASID вычищается из TLB.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};

use aid_mm::Mapper;

use crate::cap::{KCSpace, OBJECTS};
use crate::lock::SpinLock;
use crate::mm::FrameStore;
use crate::port::Target;
use crate::{arch, frames, mm, sched, thread};

pub const MAX_PROCESSES: usize = 8;
/// Длина имени процесса в журнале.
pub const NAME_MAX: usize = 16;

const FREE: u32 = 0;
const ALIVE: u32 = 1;
/// Завершается: новых потоков не запускает, оставшиеся снимаются.
const EXITING: u32 = 2;
/// Завершён; слот освободится с последней ссылкой.
const DEAD: u32 = 3;
/// Разбирается: capabilities закрываются, адресное пространство снимается. Снаружи —
/// `EXITING`: `DEAD` значит, что разбор кончен и капабилити процесса уже закрыты (иначе
/// наблюдатель увидел бы «мёртвый» процесс с ещё открытым концом канала).
const TEARDOWN: u32 = 4;

pub struct Process {
    state: AtomicU32,
    /// Корень таблиц TTBR0 (физический адрес).
    root: AtomicU64,
    asid: AtomicU32,
    /// Запущенных и ещё живых потоков.
    threads: AtomicU32,
    /// Поток запущен: дальше CSpace держат потоки — она разбирается с последним из них,
    /// а не с последней ссылкой (`unstarted`).
    started: AtomicBool,
    exit_code: AtomicI64,
    /// Capabilities на процесс плюс ссылка процесса на себя, пока у него есть
    /// запущенные потоки (берётся с первым потоком, отпускается при разборе).
    refs: AtomicU32,
    /// Кадров под адресным пространством (страницы и таблицы) — для сверки при разборе.
    pages: AtomicU64,
    /// Обращений к памяти процесса с чужого пути (писатель канала доставляет сообщение
    /// его читателю): пока они идут, адресное пространство не разбирается.
    aspace_users: AtomicU32,
    /// Имя программы (из загрузочного пакета) — для журнала.
    name: SpinLock<[u8; NAME_MAX]>,
    /// Обработчик исключений процесса: точка входа (`thread::NONE` — нет) и бэдж.
    pub exc_ep: AtomicU32,
    pub exc_badge: AtomicU64,
    /// Порядок блокировок: эта, затем `cap::OBJECTS`.
    pub cspace: SpinLock<KCSpace>,
    /// Цель события о завершении (`PORT_BIND`); её ссылку держит процесс. Под этой же
    /// блокировкой сверяется `DEAD`: событие приходит ровно один раз.
    exit_watch: SpinLock<Option<Target>>,
    /// Поколение слота: растёт со смертью процесса — в начале разбора, до очистки CSpace и
    /// задолго до того, как слот достанется другому. Кто запомнил процесс надолго, держит
    /// его `Ident` и сверяет поколение.
    generation: AtomicU32,
}

/// Процесс, запомненный надолго (группа буферов и слоты кольца, опрос, заявка-читатель,
/// сообщение в очереди точки входа): номер и поколение слота. Номер может уйти другому
/// процессу — тогда поколение уже другое.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ident {
    pub pid: u32,
    generation: u32,
}

impl Ident {
    pub const NONE: Ident = Ident {
        pid: u32::MAX,
        generation: 0,
    };

    /// Процесс в слоте `pid` сейчас. Звать для живого процесса (свой вызов, поток которого
    /// забран): у разбираемого поколение уже сменилось.
    pub fn of(pid: u32) -> Ident {
        Ident {
            pid,
            generation: get(pid).map_or(0, |p| p.generation.load(Ordering::Acquire)),
        }
    }

    /// Номер всё ещё у этого процесса. Ответ держится под блокировкой его CSpace (разбор
    /// меняет поколение до очистки, новый процесс кладёт capabilities после) и с
    /// закреплённым адресным пространством (`pin_aspace`).
    pub fn current(self) -> bool {
        get(self.pid).is_some_and(|p| p.generation.load(Ordering::Acquire) == self.generation)
    }

    /// `pin_aspace`, если номер всё ещё у этого процесса.
    pub fn pin_aspace(self) -> bool {
        if get(self.pid).is_none() || !pin_aspace(self.pid) {
            return false;
        }
        if self.current() {
            return true;
        }
        unpin_aspace(self.pid);
        false
    }
}

impl Process {
    const fn new() -> Process {
        Process {
            state: AtomicU32::new(FREE),
            root: AtomicU64::new(0),
            asid: AtomicU32::new(0),
            threads: AtomicU32::new(0),
            started: AtomicBool::new(false),
            exit_code: AtomicI64::new(0),
            refs: AtomicU32::new(0),
            pages: AtomicU64::new(0),
            aspace_users: AtomicU32::new(0),
            name: SpinLock::new([0; NAME_MAX]),
            exc_ep: AtomicU32::new(0),
            exc_badge: AtomicU64::new(0),
            cspace: SpinLock::new(KCSpace::new()),
            exit_watch: SpinLock::new(None),
            generation: AtomicU32::new(0),
        }
    }

    pub fn is_alive(&self) -> bool {
        self.state.load(Ordering::Acquire) == ALIVE
    }

    /// Его CSpace ещё не разобрана: класть в неё capabilities можно (проверять под
    /// блокировкой CSpace — разбор ставит `DEAD` до того, как её очистить). Положенное в
    /// разобранную CSpace досталось бы следующему процессу в этом слоте.
    pub fn accepts_caps(&self) -> bool {
        matches!(self.state.load(Ordering::Acquire), ALIVE | EXITING)
    }

    pub fn exit_code(&self) -> i64 {
        self.exit_code.load(Ordering::Relaxed)
    }
}

/// Все поля нулевые: таблица ложится в .bss.
static PROCS: [Process; MAX_PROCESSES] = [const { Process::new() }; MAX_PROCESSES];

#[inline]
pub fn get(pid: u32) -> Option<&'static Process> {
    PROCS.get(pid as usize)
}

#[inline(always)]
fn proc(pid: u32) -> &'static Process {
    match get(pid) {
        Some(p) => p,
        None => no_process(pid),
    }
}

#[cold]
#[inline(never)]
fn no_process(pid: u32) -> ! {
    panic!("нет процесса {pid}")
}

/// ASID свободны/заняты: 0 не выдаётся (так помечено «никакого»), 8 бит есть у всех
/// ЦП-ядер.
static ASIDS: SpinLock<[u64; 4]> = SpinLock::new([1, 0, 0, 0]);

pub fn asid_alloc() -> Option<u16> {
    let mut map = ASIDS.lock();
    for (w, word) in map.iter_mut().enumerate() {
        if *word != u64::MAX {
            let bit = (!*word).trailing_zeros() as usize;
            *word |= 1 << bit;
            return Some((w * 64 + bit) as u16);
        }
    }
    None
}

pub fn asid_release(asid: u16) {
    let (w, bit) = (usize::from(asid) / 64, usize::from(asid) % 64);
    if let Some(word) = ASIDS.lock().get_mut(w) {
        *word &= !(1 << bit);
    }
}

/// Живых процессов.
pub fn live() -> usize {
    PROCS
        .iter()
        .filter(|p| matches!(p.state.load(Ordering::Acquire), ALIVE | EXITING))
        .count()
}

/// Состояние (`aid_abi::process_state`), код завершения и живых потоков.
pub fn info(pid: u32) -> (u64, i64, u32) {
    let p = proc(pid);
    let state = match p.state.load(Ordering::Acquire) {
        ALIVE => aid_abi::process_state::ALIVE,
        EXITING | TEARDOWN => aid_abi::process_state::EXITING,
        _ => aid_abi::process_state::DEAD,
    };
    (state, p.exit_code(), p.threads.load(Ordering::Relaxed))
}

/// Имя процесса (обрезается до `NAME_MAX` байт по границе символа).
pub fn set_name(pid: u32, name: &str) {
    let mut end = name.len().min(NAME_MAX);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    let mut buf = [0u8; NAME_MAX];
    buf[..end].copy_from_slice(&name.as_bytes()[..end]);
    *proc(pid).name.lock() = buf;
}

/// Имя процесса для журнала.
pub fn name(pid: u32) -> ([u8; NAME_MAX], usize) {
    let buf = *proc(pid).name.lock();
    let len = buf.iter().position(|&b| b == 0).unwrap_or(NAME_MAX);
    (buf, len)
}

/// Закрепить адресное пространство процесса `pid` для обращения к его памяти с чужого
/// пути; `false` — процесс уже разбирается. Отпускать — `unpin_aspace`.
pub fn pin_aspace(pid: u32) -> bool {
    let p = proc(pid);
    // Пара с `wait_aspace_users`: SeqCst с обеих сторон — либо мы видим разбор, либо
    // разбор видит нас и ждёт.
    p.aspace_users.fetch_add(1, Ordering::SeqCst);
    if p.accepts_caps() {
        return true;
    }
    p.aspace_users.fetch_sub(1, Ordering::Release);
    false
}

pub fn unpin_aspace(pid: u32) {
    proc(pid).aspace_users.fetch_sub(1, Ordering::Release);
}

/// Разбор адресного пространства ждёт, пока чужие обращения к нему закончатся: они
/// коротки (копия сообщения) и не ждут ничего, что держит разбирающий.
fn wait_aspace_users(p: &Process) {
    let deadline = arch::counter() + 2 * arch::counter_freq();
    while p.aspace_users.load(Ordering::SeqCst) != 0 {
        if arch::counter() > deadline {
            panic!("адресное пространство занято чужим обращением дольше 2 с");
        }
        core::hint::spin_loop();
    }
}

/// Учесть кадры адресного пространства процесса.
pub fn add_pages(pid: u32, n: u64) {
    proc(pid).pages.fetch_add(n, Ordering::Relaxed);
}

/// Новый процесс с готовым адресным пространством.
pub fn create(root: u64, asid: u16) -> Option<u32> {
    for (pid, p) in PROCS.iter().enumerate() {
        if p.state
            .compare_exchange(FREE, ALIVE, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            p.root.store(root, Ordering::Relaxed);
            p.asid.store(u32::from(asid), Ordering::Relaxed);
            p.threads.store(0, Ordering::Relaxed);
            p.started.store(false, Ordering::Relaxed);
            p.exit_code.store(0, Ordering::Relaxed);
            p.pages.store(0, Ordering::Relaxed);
            p.aspace_users.store(0, Ordering::Relaxed);
            p.exc_ep.store(thread::NONE, Ordering::Relaxed);
            p.exc_badge.store(0, Ordering::Relaxed);
            // Ссылок пока нет: их добавят capabilities и первый поток.
            p.refs.store(0, Ordering::Release);
            return Some(pid as u32);
        }
    }
    None
}

#[inline]
pub fn is_alive(pid: u32) -> bool {
    get(pid).is_some_and(Process::is_alive)
}

/// TTBR0 процесса: корень таблиц и ASID — смена без сброса TLB.
#[inline]
pub fn ttbr0(pid: u32) -> u64 {
    let p = proc(pid);
    p.root.load(Ordering::Relaxed) | (u64::from(p.asid.load(Ordering::Relaxed)) << 48)
}

/// ASID процесса.
pub fn asid(pid: u32) -> u16 {
    proc(pid).asid.load(Ordering::Relaxed) as u16
}

pub fn mapper(pid: u32) -> Mapper {
    let mm = mm::state();
    Mapper {
        granule: mm.granule,
        va_bits: mm.va_bits,
        root: proc(pid).root.load(Ordering::Relaxed),
    }
}

pub fn retain(pid: u32) {
    proc(pid).refs.fetch_add(1, Ordering::Relaxed);
}

/// Последняя ссылка: завершённый процесс освобождает слот; так и не запущенный
/// (никто больше не сможет дать ему поток) — разбирается, но позже, в `reap`: здесь
/// вызывающий может держать блокировки CSpace и таблицы объектов.
pub fn release(pid: u32) {
    let p = proc(pid);
    if p.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    if p.state.load(Ordering::Acquire) == DEAD {
        p.state.store(FREE, Ordering::Release);
    } else {
        ORPHANS.fetch_or(1 << pid, Ordering::AcqRel);
    }
}

/// Процессы без ссылок и без потоков — ждут разбора.
static ORPHANS: AtomicU64 = AtomicU64::new(0);

/// Ждут ли разбора процессы-сироты.
pub fn orphans_pending() -> bool {
    ORPHANS.load(Ordering::Acquire) != 0
}

/// Разобрать процессы-сироты; звать без блокировок (конец системного вызова).
pub fn reap() {
    if ORPHANS.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut set = ORPHANS.swap(0, Ordering::AcqRel);
    while set != 0 {
        let pid = set.trailing_zeros();
        set &= set - 1;
        discard(pid);
    }
}

/// Учесть запуск потока; `false` — процесс уже завершается.
pub fn add_thread(pid: u32) -> bool {
    let p = proc(pid);
    if p.threads.fetch_add(1, Ordering::AcqRel) == 0 {
        // Первый поток: живой процесс держит ссылку на себя до разбора.
        p.refs.fetch_add(1, Ordering::AcqRel);
    }
    if p.is_alive() {
        // Поток учтён живому процессу: теперь процесс либо работает, либо его разберёт
        // выход последнего потока.
        p.started.store(true, Ordering::Release);
        return true;
    }
    if p.threads.fetch_sub(1, Ordering::AcqRel) == 1 {
        release(pid);
    }
    false
}

/// CSpace процесса держат ссылки на него, а не потоки: поток ему ещё ни разу не запустили
/// (`nest::movable`). Убитый до запуска — тоже: его разберёт только последняя ссылка.
pub fn unstarted(pid: u32) -> bool {
    get(pid).is_some_and(|p| p.accepts_caps() && !p.started.load(Ordering::Acquire))
}

/// Поток процесса завершился. С последним — процесс тоже.
pub fn thread_exited(pid: u32, code: i64) {
    let p = proc(pid);
    if p.is_alive() {
        p.exit_code.store(code, Ordering::Relaxed);
    }
    if p.threads.fetch_sub(1, Ordering::AcqRel) == 1 {
        teardown(pid);
    }
}

/// Принудительно завершить процесс с кодом `code`: все его запущенные потоки — и
/// готовые, и ждущие — снимаются на своих ЦП-ядрах.
pub fn kill(pid: u32, code: i64) {
    let p = proc(pid);
    if p.state
        .compare_exchange(ALIVE, EXITING, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    p.exit_code.store(code, Ordering::Relaxed);
    for tid in thread::live_of(pid) {
        sched::kill(tid);
    }
}

/// Последний поток ушёл: закрыть все capabilities процесса, разобрать адресное
/// пространство и сообщить о завершении.
fn teardown(pid: u32) {
    let p = proc(pid);
    p.state.store(TEARDOWN, Ordering::SeqCst);
    p.generation.fetch_add(1, Ordering::Release);
    let closed = p.cspace.lock().clear(&mut *OBJECTS.lock());
    let code = p.exit_code();
    crate::excmsg::forget_process(pid);
    // Регионы — первыми: их кадры принадлежат объектам памяти, не процессу.
    wait_aspace_users(p);
    crate::vm::release_process(pid);
    let leaked = free_aspace(pid);
    // Разбор кончен: снаружи процесс мёртв, его capabilities закрыты.
    p.state.store(DEAD, Ordering::Release);
    exited(p, code);
    crate::user::on_process_exit(pid, code, closed, leaked);
    release(pid);
}

/// Разобрать адресное пространство: кадры страниц и таблиц — в пул, ASID — из TLB всех
/// ЦП-ядер. Расхождение с учтёнными кадрами (утечка или двойной учёт) — в ответе.
pub fn free_aspace(pid: u32) -> i64 {
    let p = proc(pid);
    let root = p.root.swap(0, Ordering::AcqRel);
    if root == 0 {
        return 0;
    }
    let asid = p.asid.swap(0, Ordering::AcqRel) as u16;
    // Ни одно ЦП-ядро не должно обходить таблицы, которые сейчас освободятся: это ЦП-ядро
    // могло только что исполнять поток процесса, простаивающие TTBR0 не держат.
    sched::forget_ttbr0(root | (u64::from(asid) << 48));
    let freed = destroy_tree(root);
    arch::tlb_flush_asid(asid);
    asid_release(asid);
    let leaked = p.pages.load(Ordering::Relaxed) as i64 - freed as i64;
    LEAKED.fetch_add(leaked, Ordering::Relaxed);
    leaked
}

/// Кадров, не сошедшихся при разборе адресных пространств (должно быть 0).
static LEAKED: AtomicI64 = AtomicI64::new(0);

pub fn leaked_pages() -> i64 {
    LEAKED.load(Ordering::Relaxed)
}

/// Освободить дерево таблиц TTBR0 и все отображённые им кадры; сколько кадров вернулось.
pub fn destroy_tree(root: u64) -> u64 {
    let mm = mm::state();
    let mapper = Mapper {
        granule: mm.granule,
        va_bits: mm.va_bits,
        root,
    };
    let (pool, shift) = (frames::get().kernel_pool, frames::get().shift);
    let (mut pages, mut tables) = (0u64, 0u64);
    let store = FrameStore::new(mm.granule, mm.linear_offset);
    mapper.destroy(
        &store,
        |pa, size| {
            let order = (size >> shift).trailing_zeros() as usize;
            if frames::free(pa, order, pool).is_ok() {
                pages += 1 << order;
            }
        },
        |table| {
            if frames::free(table, 0, pool).is_ok() {
                tables += 1;
            }
        },
    );
    pages + tables
}

/// Отказаться от процесса, так и не запущенного: сирота без ссылок (`reap`) или процесс,
/// на который ещё никто не сослался (сбой `PROCESS_SPAWN`/`PROCESS_CREATE` до первого
/// потока и первой capability). Закрыть его capabilities, разобрать адресное
/// пространство, освободить слот.
pub fn discard(pid: u32) {
    let p = proc(pid);
    p.state.store(TEARDOWN, Ordering::SeqCst);
    p.generation.fetch_add(1, Ordering::Release);
    p.cspace.lock().clear(&mut *OBJECTS.lock());
    wait_aspace_users(p);
    crate::vm::release_process(pid);
    free_aspace(pid);
    exited(p, 0);
    p.refs.store(0, Ordering::Relaxed);
    p.state.store(FREE, Ordering::Release);
}

/// Процесс `p` кончился: событие его цели — с кодом `code`.
fn exited(p: &Process, code: i64) {
    let watch = p.exit_watch.lock().take();
    if let Some(w) = watch {
        w.fire(aid_abi::port::TERMINATED, code as u64);
        w.release();
    }
}

/// Цель события о завершении процесса `pid` (`None` — снять); прежняя — в ответе (её
/// отпускает вызывающий). Процесс уже разбирается или мёртв — событие сразу, и новая цель
/// не хранится.
pub fn watch_exit(pid: u32, target: Option<Target>) -> Result<Option<Target>, aid_abi::Error> {
    let p = get(pid).ok_or(aid_abi::Error::BadState)?;
    let mut w = p.exit_watch.lock();
    let old = core::mem::replace(&mut *w, target);
    // Разбирается или разобран: его событие уже отдано (или вот-вот отдано без этой цели).
    let now = if matches!(p.state.load(Ordering::Acquire), ALIVE | EXITING) {
        None
    } else {
        w.take()
    };
    drop(w);
    if let Some(n) = now {
        n.fire(aid_abi::port::TERMINATED, p.exit_code() as u64);
        n.release();
    }
    Ok(old)
}
