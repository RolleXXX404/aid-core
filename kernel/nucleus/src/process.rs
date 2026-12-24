// SPDX-License-Identifier: Apache-2.0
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

pub mod cleanup;

/// Слотов процессов (Н9, ADR 061): init, драйверы, `tty`, оболочка, `mon`, программы из оболочки
/// — восьми не хватало. Квоты делят их по пулам (ADR 057).
pub const MAX_PROCESSES: usize = 32;
/// Длина имени процесса в журнале.
pub const NAME_MAX: usize = 16;

const FREE: u32 = 0;
const ALIVE: u32 = 1;
/// Завершается: новых потоков не запускает, оставшиеся снимаются.
const EXITING: u32 = 2;
/// Завершён, и ссылку процесса на себя разбор уже отпустил (`publish_dead`): слот освободится с
/// последней ссылкой держателей.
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
    /// Учтённых потоков: запускаемых (между `add_thread` и исполняемостью), готовых и ждущих.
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
    /// Учёт потоков (`threads`), переход `ALIVE → EXITING` и решение о разборе (последний
    /// поток ушёл → `TEARDOWN`) — под этой блокировкой, одним шагом. Лист: под ней только
    /// атомики.
    life: SpinLock<()>,
    /// Поколение слота: растёт со смертью процесса — в начале разбора, до очистки CSpace и
    /// задолго до того, как слот достанется другому. Кто запомнил процесс надолго, держит
    /// его `Ident` и сверяет поколение.
    generation: AtomicU32,
    /// Бюджет журнала (`DEBUG_WRITE`, ADR 059): теоретическое время следующего вызова по GCRA
    /// (`aid_time::rate`), нс; 0 — запас полон.
    log_tat: AtomicU64,
    /// Доля консоли (`DEBUG_WRITE`, ADR 059): долг по времени печати, GCRA со списанием после
    /// вызова, нс; 0 — запас полон.
    log_busy: AtomicU64,
    /// Время ЦП ушедших потоков, нс (живые считают своё сами — `Tcb::cpu_ns`).
    cpu_ns: AtomicU64,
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

    /// Поколение слота (снимок: «кто взял устройство», ADR 060).
    pub fn generation(self) -> u32 {
        self.generation
    }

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
            cspace: SpinLock::ranked(crate::lock::rank::CSPACE, KCSpace::new()),
            exit_watch: SpinLock::new(None),
            life: SpinLock::ranked(crate::lock::rank::LIFE, ()),
            generation: AtomicU32::new(0),
            log_tat: AtomicU64::new(0),
            log_busy: AtomicU64::new(0),
            cpu_ns: AtomicU64::new(0),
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
    // Имя печатается в строках журнала как есть (N2): программы — после `user::name_arg`,
    // из пакета — доверенные.
    debug_assert!(
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    );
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

/// Имя процесса для снимка (ADR 060): на аварийном пути (`crash`) блокировка не ждётся.
pub fn name_peek(pid: u32, crash: bool) -> Result<[u8; NAME_MAX], crate::lock::Busy> {
    match get(pid) {
        Some(p) => p.name.peek(crash, |n| *n),
        None => Ok([0; NAME_MAX]),
    }
}

/// Занятых дескрипторов процесса (снимок; на аварийном пути CSpace не ждётся).
pub fn handles(pid: u32, crash: bool) -> Result<usize, crate::lock::Busy> {
    match get(pid) {
        Some(p) => p.cspace.peek(crash, |cs| cs.count()),
        None => Ok(0),
    }
}

/// Время ЦП ушедшего потока — процессу.
pub fn add_cpu(pid: u32, ns: u64) {
    if let Some(p) = get(pid) {
        p.cpu_ns.fetch_add(ns, Ordering::Relaxed);
    }
}

/// Слот процесса для снимка (ADR 060).
pub struct Slot {
    /// `aid_abi::process_state` (разбираемый — EXITING).
    pub state: u64,
    pub generation: u32,
    pub threads: u32,
    pub exit_code: i64,
    pub pages: u64,
    /// Время ЦП ушедших потоков.
    pub cpu_ns: u64,
}

/// Занятый слот `pid`; свободный — `None`. Только атомики: годится и на аварийном пути.
pub fn slot(pid: u32) -> Option<Slot> {
    let p = get(pid)?;
    let state = match p.state.load(Ordering::Acquire) {
        ALIVE => aid_abi::process_state::ALIVE,
        EXITING | TEARDOWN => aid_abi::process_state::EXITING,
        DEAD => aid_abi::process_state::DEAD,
        _ => return None,
    };
    Some(Slot {
        state,
        generation: p.generation.load(Ordering::Acquire),
        threads: p.threads.load(Ordering::Relaxed),
        exit_code: p.exit_code(),
        pages: p.pages.load(Ordering::Relaxed),
        cpu_ns: p.cpu_ns.load(Ordering::Relaxed),
    })
}

/// Бюджет журнала процесса (ADR 059): ведро `aid_abi::log::BURST` байт, пополнение —
/// `aid_abi::log::RATE` в секунду.
const LOG_BUDGET: aid_time::rate::Bucket =
    aid_time::rate::Bucket::new(aid_abi::log::RATE, aid_abi::log::BURST);

/// Доля консоли процесса (ADR 059): 1/`CONSOLE_SHARE` времени, запас — `CONSOLE_BURST_NS`
/// занятой консоли; цена — время печати, списывается после неё (`log_charge_busy`).
const CONSOLE_BUDGET: aid_time::rate::Bucket = aid_time::rate::Bucket::new(
    1_000_000_000 / aid_abi::log::CONSOLE_SHARE,
    aid_abi::log::CONSOLE_BURST_NS,
);

/// Списать с бюджета журнала процесса `cost` байт в момент `now` (нс), если и долг по доле консоли
/// меньше запаса; `false` — бюджета нет, ничего не списано. Потоки одного процесса списывают
/// циклом CAS (не `fetch_update`: устарел в rustc 1.99, а `try_update` моложе rust-version 1.88 —
/// как `ring::try_retain`); долю консоли, проверенную до списания байтов, другой поток мог успеть
/// занять — перебор не больше одного вызова на поток.
pub fn log_admit(pid: u32, cost: u64, now: u64) -> bool {
    if !CONSOLE_BUDGET.has_room(proc(pid).log_busy.load(Ordering::Relaxed), now) {
        return false;
    }
    let word = &proc(pid).log_tat;
    let mut tat = word.load(Ordering::Relaxed);
    while let Some(next) = LOG_BUDGET.admit(tat, now, cost) {
        match word.compare_exchange_weak(tat, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(cur) => tat = cur,
        }
    }
    false
}

/// Списать с доли консоли процесса `busy` нс печати вызова, начатого в момент `start` (нс).
pub fn log_charge_busy(pid: u32, start: u64, busy: u64) {
    let word = &proc(pid).log_busy;
    let mut tat = word.load(Ordering::Relaxed);
    loop {
        let next = CONSOLE_BUDGET.charge(tat, start, busy);
        match word.compare_exchange_weak(tat, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(cur) => tat = cur,
        }
    }
}

/// Закрепить адресное пространство процесса `pid` для обращения к его памяти с чужого
/// пути; `false` — процесс уже разбирается. Отпускать — `unpin_aspace`.
pub fn pin_aspace(pid: u32) -> bool {
    let p = proc(pid);
    // Пара с `wait_aspace_users`: SeqCst с обеих сторон (и прибавка, и чтение состояния) —
    // либо мы видим разбор, либо разбор видит нас и ждёт.
    p.aspace_users.fetch_add(1, Ordering::SeqCst);
    if matches!(p.state.load(Ordering::SeqCst), ALIVE | EXITING) {
        return true;
    }
    unpin(p);
    false
}

pub fn unpin_aspace(pid: u32) {
    unpin(proc(pid));
}

fn unpin(p: &Process) {
    let was = p.aspace_users.fetch_sub(1, Ordering::Release);
    debug_assert_ne!(was, 0, "снятие закрепления адресного пространства без пары");
}

/// Владелец разбора после ухода потоков. Новые закрепления уже
/// запрещены, ранее полученные возвращены. Свидетельство не копируется.
pub struct Quiescent(u32);

impl Quiescent {
    pub fn pid(&self) -> u32 {
        self.0
    }
}

/// Ждём окончания всех чужих обращений до первого снятия региона.
fn wait_aspace_users(pid: u32) -> Quiescent {
    let p = proc(pid);
    assert_eq!(p.state.load(Ordering::SeqCst), TEARDOWN);
    assert_eq!(p.threads.load(Ordering::Acquire), 0);
    let deadline = arch::counter() + 2 * arch::counter_freq();
    while p.aspace_users.load(Ordering::SeqCst) != 0 {
        if arch::counter() > deadline {
            panic!("адресное пространство занято чужим обращением дольше 2 с");
        }
        core::hint::spin_loop();
    }
    Quiescent(pid)
}

/// Учесть кадры адресного пространства процесса.
pub fn add_pages(pid: u32, n: u64) {
    proc(pid).pages.fetch_add(n, Ordering::Relaxed);
}

/// Списать кадры, вернувшиеся в пул до разбора (таблицы, вынутые снятием региона, ADR 056) —
/// парно с `add_pages`: иначе сверка при разборе показала бы `leaked_pages ≠ 0`.
pub fn sub_pages(pid: u32, n: u64) {
    let was = proc(pid).pages.fetch_sub(n, Ordering::Relaxed);
    debug_assert!(was >= n, "списано кадров процесса {pid} больше учтённых");
}

/// Кадров под адресным пространством процесса сейчас (страницы образа и стека, таблицы).
pub fn pages(pid: u32) -> u64 {
    proc(pid).pages.load(Ordering::Relaxed)
}

/// О пропуске слота с неснятыми регионами сказано (печатать один раз).
static SKIPPED_NOTED: AtomicBool = AtomicBool::new(false);

/// Новый процесс с готовым адресным пространством, привязанный к пулу `pool` (ADR 057): его
/// квота процессов — до слота; кадры адресного пространства и объекты процесса списываются с
/// него (`pool::of_process`). Квоты или слота нет — `None`.
pub fn create(root: u64, asid: u16, pool: u16) -> Result<u32, aid_abi::Error> {
    crate::pool::take(pool, crate::pool::Kind::Process)?;
    let Some(pid) = take_slot(root, asid) else {
        crate::pool::untake(pool, crate::pool::Kind::Process);
        return Err(aid_abi::Error::NoResources);
    };
    crate::pool::bind(crate::pool::Kind::Process, pid, pool);
    // Пул завершается (ADR 062): пометка могла встать между `take` и `bind`, и перебор владельцев
    // в `pool::terminate` этот слот не застал — не создавать.
    if crate::pool::dying(pool) {
        free_slot(pid);
        return Err(aid_abi::Error::BadState);
    }
    Ok(pid)
}

fn take_slot(root: u64, asid: u16) -> Option<u32> {
    for (pid, p) in PROCS.iter().enumerate() {
        if p.state
            .compare_exchange(FREE, ALIVE, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            // Регионы прежнего процесса сняты при его разборе (F2); иначе новый получил бы чужие
            // отображения — слот не брать и в release (MDI-10). Так же CSpace: разбор её очистил
            // и закрыл (`clear`), открывается только пустая — capability, положенная после
            // очистки, досталась бы новому процессу (AUD-04).
            let leftover = if !crate::vm::regions_empty(pid as u32) {
                Some("регионы")
            } else if !p.cspace.lock().reopen() {
                Some("capabilities")
            } else {
                None
            };
            debug_assert!(leftover.is_none(), "процесс {pid}: {leftover:?} прежнего не убраны");
            if let Some(what) = leftover {
                if !SKIPPED_NOTED.swap(true, Ordering::Relaxed) {
                    crate::kprintln!("процесс {pid}: {what} прежнего не убраны — слот пропущен");
                }
                p.state.store(FREE, Ordering::Release);
                continue;
            }
            p.root.store(root, Ordering::Relaxed);
            p.asid.store(u32::from(asid), Ordering::Relaxed);
            p.threads.store(0, Ordering::Relaxed);
            p.started.store(false, Ordering::Relaxed);
            p.exit_code.store(0, Ordering::Relaxed);
            p.pages.store(0, Ordering::Relaxed);
            // `aspace_users` не обнуляется: свободным слот стал, когда разбор дождался нуля,
            // а закрепления парны — в счёте только прибавка держателя устаревшего `Ident`
            // между прибавкой и отказом; обнуление увело бы счёт ниже нуля.
            p.exc_ep.store(thread::NONE, Ordering::Relaxed);
            p.exc_badge.store(0, Ordering::Relaxed);
            p.log_tat.store(0, Ordering::Relaxed);
            p.log_busy.store(0, Ordering::Relaxed);
            p.cpu_ns.store(0, Ordering::Relaxed);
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
/// вызывающий может держать блокировки CSpace и таблицы объектов. Ссылка и состояние — под
/// `Process::life`: `publish_dead` меняет их тем же шагом, и последней ссылкой здесь может
/// оказаться только ссылка держателя, а не разбора (ADR 061).
pub fn release(pid: u32) {
    let p = proc(pid);
    let dead = {
        let _g = p.life.lock();
        if p.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        p.state.load(Ordering::Acquire) == DEAD
    };
    if dead {
        free_slot(pid);
    } else {
        ORPHANS.fetch_or(1 << pid, Ordering::AcqRel);
        crate::cap::note_pending();
    }
}

/// Освободить слот без ссылок: владелец пула — до того, как слот снова станет свободным,
/// квота — после (ADR 057).
fn free_slot(pid: u32) {
    let quota = crate::pool::unbind(crate::pool::Kind::Process, pid);
    proc(pid).state.store(FREE, Ordering::Release);
    quota.finish();
}

/// Конец разбора (`teardown`, `discard`): процесс мёртв для всех. Состояние DEAD и отпуск ссылки
/// разбора на процесс (`self_ref`) — одним шагом под `Process::life` (под ней же решает
/// `release`), цель события — под `exit_watch` (под ней новая привязка читает состояние);
/// событие — последним. Кто узнал о смерти (`TERMINATED`, `PROCESS_INFO`) и закрыл свои
/// дескрипторы, получает слот и квоту назад в том же вызове: их уже не держит ничто, кроме
/// дескрипторов (ADR 061; раньше событие и DEAD шли до отпуска ссылки и строк журнала, и
/// оболочка, запускавшая `mon` подряд, получала `NO_RESOURCES`).
fn publish_dead(p: &Process, pid: u32, code: i64, self_ref: bool) {
    let (watch, last) = {
        let mut w = p.exit_watch.lock();
        let _g = p.life.lock();
        p.state.store(DEAD, Ordering::Release);
        let last = self_ref && p.refs.fetch_sub(1, Ordering::AcqRel) == 1;
        (w.take(), last)
    };
    if last {
        free_slot(pid);
    }
    if let Some(w) = watch {
        w.fire(aid_abi::port::TERMINATED, code as u64);
        w.release();
    }
}

/// Процессы без ссылок и без потоков — ждут разбора.
static ORPHANS: AtomicU64 = AtomicU64::new(0);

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

/// Учесть поток, который сейчас запустят; `false` — процесс уже завершается или
/// разбирается. Звать до того, как поток станет исполняемым (`sched::start`): снятие
/// процесса и разбор считают только учтённые потоки.
pub fn add_thread(pid: u32) -> bool {
    let p = proc(pid);
    let _g = p.life.lock();
    if !p.is_alive() {
        return false;
    }
    if p.threads.fetch_add(1, Ordering::AcqRel) == 0 {
        // Первый поток: живой процесс держит ссылку на себя до разбора.
        p.refs.fetch_add(1, Ordering::AcqRel);
    }
    p.started.store(true, Ordering::Release);
    true
}

/// Учтённый поток так и не запустился (`sched::start` проиграл запуск): снять учёт.
pub fn drop_thread(pid: u32) {
    leave(pid, None);
}

/// Процесс всё ещё живой — ответ упорядочен со снятием (`kill` меняет состояние под той же
/// блокировкой): после того как поток стал исполняемым, либо видно `EXITING`, либо перебор
/// потоков в `kill` уже видит этот поток. Просто `is_alive` здесь мало: Acquire-загрузка
/// (LDAPR при `+rcpc`) может обогнать предыдущую запись состояния потока.
pub fn alive_after_start(pid: u32) -> bool {
    let p = proc(pid);
    let _g = p.life.lock();
    p.is_alive()
}

/// CSpace процесса держат ссылки на него, а не потоки: поток ему ещё ни разу не запустили
/// (`nest::movable`). Убитый до запуска — тоже: его разберёт только последняя ссылка.
pub fn unstarted(pid: u32) -> bool {
    get(pid).is_some_and(|p| p.accepts_caps() && !p.started.load(Ordering::Acquire))
}

/// Поток процесса завершился. С последним — процесс тоже.
pub fn thread_exited(pid: u32, code: i64) {
    leave(pid, Some(code));
}

/// Снять учёт потока; последний — решение о разборе принимается под той же блокировкой, что
/// учёт нового потока, так что между ними поток не запустится. `code` = `None` (проигранный
/// запуск) — код не трогается: последний уход разбирает процесс с кодом, который оставил ранее
/// вышедший поток.
fn leave(pid: u32, code: Option<i64>) {
    let p = proc(pid);
    let last = {
        let _g = p.life.lock();
        if let Some(code) = code
            && p.is_alive()
        {
            p.exit_code.store(code, Ordering::Relaxed);
        }
        let last = p.threads.fetch_sub(1, Ordering::AcqRel) == 1;
        if last {
            p.state.store(TEARDOWN, Ordering::SeqCst);
        }
        last
    };
    if last {
        teardown(pid);
    }
}

/// Принудительно завершить процесс с кодом `code`: все его запущенные потоки — и
/// готовые, и ждущие — снимаются на своих ЦП-ядрах. `false` — уже не живой.
pub fn kill(pid: u32, code: i64) -> bool {
    let p = proc(pid);
    {
        let _g = p.life.lock();
        if !p.is_alive() {
            return false;
        }
        // Код — до публикации `EXITING` (как у потока, F11): `info` читает его без блокировки.
        p.exit_code.store(code, Ordering::Relaxed);
        if p.state
            .compare_exchange(ALIVE, EXITING, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
    }
    kill_threads(pid);
    true
}

/// Снять все потоки процесса, уже `EXITING`. Поток, учтённый до перехода, но ещё не исполняемый,
/// перебор не застанет — его снимет сам `sched::start`, увидев, что процесс уже не живой.
fn kill_threads(pid: u32) {
    for tid in thread::live_of(pid) {
        sched::kill(tid);
    }
}

/// Решение `PROCESS_TERMINATE` (ADR 062) под `life`: запущенный — `EXITING` (код — до публикации,
/// как в `kill`), не запущенный (поток ни разу не стартовал) — сразу `TEARDOWN`: `add_thread` поток
/// больше не учтёт (`THREAD_START` — `BAD_STATE`). `Some(запущен)`; `None` — уже завершается или
/// мёртв. Действие — `terminate_end`; между ними вызывающий пишет строку журнала, так что она
/// всегда раньше строк о завершении.
pub fn terminate_begin(pid: u32, code: i64) -> Option<bool> {
    let p = proc(pid);
    let _g = p.life.lock();
    if !p.is_alive() {
        return None;
    }
    p.exit_code.store(code, Ordering::Relaxed);
    if p.started.load(Ordering::Acquire) {
        p.state
            .compare_exchange(ALIVE, EXITING, Ordering::AcqRel, Ordering::Relaxed)
            .ok()
            .map(|_| true)
    } else {
        p.state.store(TEARDOWN, Ordering::SeqCst);
        Some(false)
    }
}

/// Завершить процесс поддерева завершаемого пула (ADR 062). Запущенный — как `kill`. Не
/// запущенный — только `EXITING`, без разбора: его может прямо сейчас строить чужой
/// `PROCESS_SPAWN`; поток ему больше не запустить, а разбор пройдёт с последней ссылкой
/// (`discard` — с этим кодом). `false` — уже не живой.
pub fn terminate_in_pool(pid: u32, code: i64) -> bool {
    let p = proc(pid);
    let started = {
        let _g = p.life.lock();
        if !p.is_alive() {
            return false;
        }
        p.exit_code.store(code, Ordering::Relaxed);
        p.state.store(EXITING, Ordering::SeqCst);
        p.started.load(Ordering::Acquire)
    };
    if started {
        kill_threads(pid);
    }
    true
}

/// Действие `PROCESS_TERMINATE` после `terminate_begin`: запущенному — снять потоки (разбор —
/// после ухода последнего), не запущенному — разбор здесь же. Вызывающий держит capability на
/// процесс (ссылку): слот не освободится посреди разбора.
pub fn terminate_end(pid: u32, code: i64, started: bool) {
    if started {
        kill_threads(pid);
    } else {
        finish(pid, code, false);
    }
}

/// Последний поток ушёл: закрыть все capabilities процесса, разобрать адресное
/// пространство и сообщить о завершении.
fn teardown(pid: u32) {
    finish(pid, proc(pid).exit_code(), true);
}

/// Разбор процесса без потоков: после ухода последнего (`teardown`, `self_ref` — отпустить ссылку
/// процесса на себя) или так и не запущенного по `PROCESS_TERMINATE` (`terminate`, своей ссылки у
/// него нет). Состояние уже `TEARDOWN` (записано под `Process::life`).
fn finish(pid: u32, code: i64, self_ref: bool) {
    let p = proc(pid);
    // `TEARDOWN` уже записан под `Process::life`; повтор — на случай будущих вызывающих,
    // разбору он не вредит.
    p.state.store(TEARDOWN, Ordering::SeqCst);
    p.generation.fetch_add(1, Ordering::Release);
    let closed = p.cspace.lock().clear(&mut *OBJECTS.lock());
    // Разбор доменов DMA и линий, чью последнюю ссылку держал процесс (MDI-12), — до события
    // о завершении: супервизор, узнав о нём, сразу берёт устройство снова.
    crate::user::settle_teardowns();
    crate::excmsg::forget_process(pid);
    // Регионы — первыми: их кадры принадлежат объектам памяти, не процессу.
    let memory = crate::vm::Reclaim::begin(wait_aspace_users(pid));
    if self_ref && memory.is_long() {
        cleanup::defer(memory, code, closed);
        return;
    }
    finish_aspace(memory.finish(), code, closed, self_ref);
}

fn finish_aspace(space: crate::vm::Unmapped, code: i64, closed: usize, self_ref: bool) {
    let pid = space.pid();
    let p = proc(pid);
    let leaked = free_aspace(space);
    // Объекты памяти, чьи последние ссылки держал процесс, — разобраны до события о выходе:
    // наблюдатель видит деньги пула уже возвращёнными (ADR 057).
    crate::vm::settle();
    // Строки о завершении — пока слот занят: новый процесс в нём их не обгонит (aidctl сверяет
    // запуск и завершение по номеру процесса).
    crate::user::on_process_exit(pid, code, closed, leaked);
    // Разбор кончен: снаружи процесс мёртв, его capabilities закрыты, ссылка разбора отпущена.
    publish_dead(p, pid, code, self_ref);
    exit_pause();
}

/// Проверка порядка (отладочное ядро, `aid.exit_pause=<мкс>`): после `publish_dead` наблюдателю
/// смерти процесса ждать нечего — пауза здесь растянула бы окно любого шага, перенесённого за
/// событие (так поймана бы и гонка ADR 061 без строк журнала в окне).
fn exit_pause() {
    let us = crate::bootargs::exit_pause_us();
    if us == 0 {
        return;
    }
    let until = crate::timer::now_ns().saturating_add(u64::from(us) * 1_000);
    while crate::timer::now_ns() < until {
        core::hint::spin_loop();
    }
}

/// Разобрать адресное пространство: кадры страниц и таблиц — в пул, ASID — из TLB всех
/// ЦП-ядер. Расхождение с учтёнными кадрами (утечка или двойной учёт) — в ответе.
fn free_aspace(space: crate::vm::Unmapped) -> i64 {
    let pid = space.pid();
    let p = proc(pid);
    let root = p.root.swap(0, Ordering::AcqRel);
    if root == 0 {
        return 0;
    }
    let asid = p.asid.swap(0, Ordering::AcqRel) as u16;
    // Ни одно ЦП-ядро не должно обходить таблицы, которые сейчас освободятся: это ЦП-ядро
    // могло только что исполнять поток процесса, простаивающие TTBR0 не держат.
    sched::forget_ttbr0(root | (u64::from(asid) << 48));
    // Сброс — до возврата кадров (ADR 056): кэш обхода таблиц ЦП-ядер, где шли потоки, ещё мог
    // помнить адреса таблиц, а заново его никто не наполнит — TTBR0 с этим ASID нигде нет.
    arch::tlb_flush_asid(asid);
    let freed = destroy_tree(root, crate::pool::of_process(pid));
    asid_release(asid);
    // У наблюдателя может остаться дескриптор мёртвого процесса.
    // После публикации DEAD счётчик PROCESS_INFO уже равен нулю,
    // а для сверки с фактом сохраняется прежнее число кадров.
    let leaked = p.pages.swap(0, Ordering::Relaxed) as i64 - freed as i64;
    LEAKED.fetch_add(leaked, Ordering::Relaxed);
    leaked
}

/// Кадров, не сошедшихся при разборе адресных пространств (должно быть 0).
static LEAKED: AtomicI64 = AtomicI64::new(0);

pub fn leaked_pages() -> i64 {
    LEAKED.load(Ordering::Relaxed)
}

/// Освободить дерево таблиц TTBR0 и все отображённые им кадры (страницы образа и стека,
/// таблицы — кадры пула `pool`, деньги — ему); сколько кадров вернулось.
pub fn destroy_tree(root: u64, pool: u16) -> u64 {
    let mm = mm::state();
    let mapper = Mapper {
        granule: mm.granule,
        va_bits: mm.va_bits,
        root,
    };
    let shift = frames::get().shift;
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
    crate::user::settle_teardowns();
    // Обработчик исключений процесса, так и не запущенного, — как в `teardown`.
    crate::excmsg::forget_process(pid);
    free_aspace(crate::vm::Reclaim::begin(wait_aspace_users(pid)).finish());
    // Ссылок нет (сирота или так и не названный никому), своей на себя у него тоже нет. Код —
    // записанный завершением пула (ADR 062), иначе 0.
    publish_dead(p, pid, p.exit_code(), false);
    p.refs.store(0, Ordering::Relaxed);
    free_slot(pid);
}

/// Самопроверка (группа `ports`): держатель устаревшего `Ident` прибавил `aspace_users` в
/// `Ident::pin_aspace` до того, как слот занял новый процесс, а отказался после, — счёт
/// возвращается к нулю (иначе разбор нового процесса упёрся бы в срок `wait_aspace_users`).
/// Зовётся до init: таблица процессов пуста, адресное пространство не нужно — при корне 0
/// `free_aspace` ничего не освобождает и ASID 0 (не из карты `ASIDS`) не возвращает.
pub fn selftest() -> Result<(), &'static str> {
    if live() != 0 {
        return Err("таблица процессов не пуста");
    }
    let old = create(0, 0, crate::pool::NONE).map_err(|_| "процесс не создан")?;
    let stale = Ident::of(old);
    discard(old);
    let p = proc(old);
    // Запоздалый держатель: прибавка — до пересоздания слота…
    p.aspace_users.fetch_add(1, Ordering::SeqCst);
    let new = create(0, 0, crate::pool::NONE).ok();
    // …проверка — после: процесс в слоте жив, но поколение уже чужое — отказ.
    let refused = p.accepts_caps() && !stale.current();
    unpin_aspace(old);
    // При ошибке счёт чинится здесь же: иначе `discard` ниже ждал бы его до паники.
    let users = p.aspace_users.swap(0, Ordering::SeqCst);
    if let Some(new) = new {
        discard(new);
    }
    if new != Some(old) {
        return Err("слот процесса не пересоздан");
    }
    if !refused {
        return Err("устаревший Ident принят пересозданным процессом");
    }
    if users != 0 {
        return Err("пересоздание процесса потеряло закрепление его адресного пространства");
    }
    Ok(())
}

/// Цель события о завершении процесса `pid` (`None` — снять); прежняя — в ответе (её
/// отпускает вызывающий). Процесс уже мёртв — событие сразу, и новая цель не хранится; ещё
/// разбирается — хранится до `publish_dead`.
pub fn watch_exit(pid: u32, target: Option<Target>) -> Result<Option<Target>, aid_abi::Error> {
    let p = get(pid).ok_or(aid_abi::Error::BadState)?;
    let mut w = p.exit_watch.lock();
    let old = core::mem::replace(&mut *w, target);
    // Живой или ещё разбирается — цель хранится, событие пошлёт `publish_dead` (DEAD он ставит
    // под этой же блокировкой); мёртв — событие отдано без этой цели, послать сразу.
    let now = if matches!(p.state.load(Ordering::Acquire), ALIVE | EXITING | TEARDOWN) {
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
