// SPDX-License-Identifier: Apache-2.0
//! Потоки (раздел 8.1, веха M2.3): TCB и таблица потоков.
//!
//! Ядро событийное (6.1): у потока нет своего стека ядра. Его регистры EL0 лежат в TCB,
//! и vectors.S сохраняет их туда напрямую — пока поток в EL0, SP_ELx указывает на конец
//! его кадра. Сразу за кадром лежит вершина стека ядра того ЦП-ядра, где поток
//! исполняется: по ней вход переключается на стек ЦП-ядра. Потоки не мигрируют, поэтому
//! её записывают один раз — при запуске (`mark_started`).
//!
//! Владение полями. Кадр, FP-состояние и сущность планирования трогает только домашнее
//! ЦП-ядро потока (в обработчике исключения или под `CoreLocal` планировщика); у нового,
//! ещё не запущенного потока — создатель; у ждущего — тот, кто забрал его из ожидания
//! (`wait::claim`), пока не вернёт домашнему ЦП-ядру. Остальные поля — атомики.
//!
//! Ссылки: каждая capability на поток и сам запущенный поток держат по ссылке; слот
//! освобождается с последней (поток к этому времени завершён или так и не запущен). Поток
//! держит ссылку на свой процесс, пока жив его слот: слот процесса не уйдёт новому
//! процессу, пока на старый процесс указывает хоть один поток.

use core::cell::UnsafeCell;
use core::mem::{MaybeUninit, offset_of, size_of};
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use aid_sched::{Entity, SLICE_DEFAULT_NS, WEIGHT_DEFAULT};

use crate::arch::TrapFrame;
use crate::lock::SpinLock;
use crate::port::Target;

pub const MAX_THREADS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum State {
    /// Слот свободен.
    Free = 0,
    /// Создан, ещё не запущен.
    New = 1,
    /// Готов или исполняется: стоит в очереди домашнего ЦП-ядра.
    Runnable = 2,
    /// Завершён; слот освободится с последней ссылкой.
    Dead = 3,
    /// Ждёт (вид ожидания — `Tcb::block`); снят с очереди планировщика.
    Blocked = 4,
}

impl State {
    const fn from_u32(v: u32) -> State {
        match v {
            1 => State::New,
            2 => State::Runnable,
            3 => State::Dead,
            4 => State::Blocked,
            _ => State::Free,
        }
    }
}

/// Состояние FP/SIMD потока: V0–V31, FPCR, FPSR (раздел 6.5).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct FpState {
    pub v: [u128; 32],
    pub fpcr: u64,
    pub fpsr: u64,
}

impl FpState {
    pub const ZERO: FpState = FpState {
        v: [0; 32],
        fpcr: 0,
        fpsr: 0,
    };
}

#[repr(C)]
pub struct Tcb {
    /// Регистры EL0; первым полем — vectors.S адресует кадр началом TCB.
    frame: UnsafeCell<TrapFrame>,
    /// Вершина стека ядра домашнего ЦП-ядра (её читает vectors.S); задаётся при запуске.
    kstack: UnsafeCell<u64>,
    /// Адрес UCB в EL0 или ноль. Публикует только исполняющийся
    /// поток, забирает завершающее ЦП после возврата всех Claims.
    pub ucb_va: AtomicU64,
    fp: UnsafeCell<FpState>,
    ent: UnsafeCell<Entity>,
    state: AtomicU32,
    /// Домашнее ЦП-ядро (`u32::MAX` — ещё не назначено).
    pub home: AtomicU32,
    pub process: AtomicU32,
    /// TTBR0 процесса (корень таблиц и ASID) — копия на время жизни слота: процесс у
    /// потока один, корень и ASID процесса не меняются. Её сверяет вход в поток.
    pub ttbr0: AtomicU64,
    refs: AtomicU32,
    /// Доступ удалённых ЦП к кадру от попытки CAS до возврата
    /// Claimed или Readied. Пока есть участники, поток не отдаёт
    /// собственную ссылку, в том числе после перехода в Dead.
    pub claims: aid_sync::claims::Claims,
    pub exit_code: AtomicI64,
    /// Интервалы между выходом к этому потоку и следующим входом
    /// в ядро. Накапливаем тики без округления каждого отрезка.
    pub cpu_ticks: AtomicU64,
    pub wait_at: AtomicU64,
    pub ready_at: AtomicU64,
    /// Привязанный контекст планирования (`schedctx::NONE` — параметры по умолчанию).
    pub sc: AtomicU32,
    /// Какие параметры применены к сущности: `(контекст << 32) | версия`;
    /// `APPLIED_DEFAULT` — по умолчанию. Пишет домашнее ЦП-ядро.
    pub applied: AtomicU64,
    /// Номер таймера пополнения на домашнем ЦП-ядре. Пока он ненулевой, бюджет исчерпан.
    /// Независим от `wait_timer`: поток мог исчерпать бюджет при уходе в ожидание.
    pub replenish_timer: AtomicU32,
    /// Поколение слота: растёт при каждом занятии — отличает поток от прежнего
    /// владельца слота (например, в отложенном таймере).
    pub incarnation: AtomicU32,
    /// Ожидание: `номер << 32 | вид` (`wait::*`); разбудить вправе тот, кто сменит вид
    /// на `CLAIMED`. Номер переживает повторное занятие слота.
    pub block: AtomicU64,
    /// Объект ожидания: точка входа, уведомление или корзина адресов.
    pub blocked_on: AtomicU32,
    /// Связь в очереди ждущих объекта (номер + 1); защищена блокировкой объекта.
    pub wait_next: AtomicU32,
    /// Ключ ожидания: бэдж отправителя в очереди точки входа, адрес у `WAIT_ADDR`, число
    /// ожидаемых завершений кольца.
    pub wait_key: AtomicU64,
    /// Номер в очереди объекта, где ждут и потоки, и заявки колец (уведомление, адрес,
    /// отправители точки входа): по нему ждущие обслуживаются в порядке постановки.
    pub wait_ticket: AtomicU32,
    /// Таймаут ожидания: номер таймера в очереди домашнего ЦП-ядра (0 — нет).
    pub wait_timer: AtomicU32,
    /// Ожидание клиента, ждущего ответа этого потока (одноразовое право ответа), —
    /// `wait::Link`; `Link::NONE` — нет.
    pub reply_to: AtomicU64,
    /// Ожидание клиента, на чьей сущности планирования исполняется этот поток.
    pub donor: AtomicU64,
    /// Обработчик исключений потока: точка входа (`NONE` — нет) и бэдж её capability.
    pub exc_ep: AtomicU32,
    pub exc_badge: AtomicU64,
    /// Поток приостановлен исключением и ждёт решения обработчика; сообщение об
    /// исключении — в `exc_msg` (регистры потока не трогаются: они нужны для продолжения).
    pub in_exception: AtomicBool,
    exc_msg: [AtomicU64; 8],
    /// Цель события о завершении (`PORT_BIND`); её ссылку держит поток. Под этой же
    /// блокировкой сверяется смерть потока: событие приходит ровно один раз.
    exit_watch: SpinLock<Option<Target>>,
}

/// «Нет потока» в полях с номером потока (`exc_ep` и других).
pub const NONE: u32 = u32::MAX;

/// `Tcb::applied` для параметров по умолчанию.
pub const APPLIED_DEFAULT: u64 = u64::MAX;

/// Смещение поля «стек ядра» от начала кадра — для vectors.S.
pub const KSTACK_OFFSET: usize = offset_of!(Tcb, kstack);
pub const UCB_OFFSET: usize = offset_of!(Tcb, ucb_va);
const _: () = assert!(offset_of!(Tcb, frame) == 0);
const _: () = assert!(KSTACK_OFFSET == size_of::<TrapFrame>());

// SAFETY: поля в UnsafeCell трогает только их владелец (см. описание модуля), прочие —
// атомики.
unsafe impl Sync for Tcb {}

impl Tcb {
    fn empty() -> Tcb {
        Tcb {
            frame: UnsafeCell::new(TrapFrame::ZERO),
            kstack: UnsafeCell::new(0),
            ucb_va: AtomicU64::new(0),
            fp: UnsafeCell::new(FpState::ZERO),
            ent: UnsafeCell::new(Entity::EMPTY),
            state: AtomicU32::new(State::Free as u32),
            home: AtomicU32::new(u32::MAX),
            process: AtomicU32::new(0),
            ttbr0: AtomicU64::new(0),
            refs: AtomicU32::new(0),
            claims: aid_sync::claims::Claims::closed(),
            exit_code: AtomicI64::new(0),
            cpu_ticks: AtomicU64::new(0),
            wait_at: AtomicU64::new(0),
            ready_at: AtomicU64::new(0),
            sc: AtomicU32::new(u32::MAX),
            applied: AtomicU64::new(APPLIED_DEFAULT),
            replenish_timer: AtomicU32::new(0),
            incarnation: AtomicU32::new(0),
            block: AtomicU64::new(0),
            blocked_on: AtomicU32::new(0),
            wait_next: AtomicU32::new(0),
            wait_key: AtomicU64::new(0),
            wait_ticket: AtomicU32::new(0),
            wait_timer: AtomicU32::new(0),
            reply_to: AtomicU64::new(u64::MAX),
            donor: AtomicU64::new(u64::MAX),
            exc_ep: AtomicU32::new(NONE),
            exc_badge: AtomicU64::new(0),
            in_exception: AtomicBool::new(false),
            exc_msg: [const { AtomicU64::new(0) }; 8],
            exit_watch: SpinLock::new(None),
        }
    }

    pub fn state(&self) -> State {
        State::from_u32(self.state.load(Ordering::Acquire))
    }

    pub fn cpu_ns(&self) -> u64 {
        crate::timer::clock().ns(self.cpu_ticks.load(Ordering::Relaxed))
    }

    /// Сырой указатель без заёма регистров. Разыменовать его можно
    /// только при наличии права на кадр выбранного потока.
    #[inline]
    pub fn frame_ptr(&self) -> *mut TrapFrame {
        self.frame.get()
    }

    pub fn home(&self) -> Option<usize> {
        match self.home.load(Ordering::Acquire) {
            u32::MAX => None,
            h => Some(h as usize),
        }
    }
}

/// Таблица TCB — в .bss, нулями: нулевой TCB — допустимое значение (все поля — числа,
/// флаги и атомики), а пустыми слоты делает `init`. Адрес таблицы известен при
/// связывании, так что обращение к потоку — без загрузки указателя (быстрый путь IPC).
struct Table(UnsafeCell<MaybeUninit<[Tcb; MAX_THREADS]>>);

// SAFETY: слоты — `Tcb` (Sync); целиком таблицу пишет только `init`, до первого потока.
unsafe impl Sync for Table {}

static TABLE: Table = Table(UnsafeCell::new(MaybeUninit::zeroed()));
/// С какого слота искать свободный: слоты занимаются по кругу.
static CURSOR: AtomicUsize = AtomicUsize::new(0);
/// Живых (не свободных) слотов — для отчёта об утечках.
static LIVE: AtomicU32 = AtomicU32::new(0);

#[inline]
fn base() -> *mut Tcb {
    TABLE.0.get().cast()
}

/// Сделать слоты пустыми (до запуска init).
pub fn init() {
    for i in 0..MAX_THREADS {
        // SAFETY: зовётся один раз, до первого потока: других ссылок на слоты нет;
        // номер в пределах таблицы.
        unsafe { base().add(i).write(Tcb::empty()) };
    }
}

#[inline]
pub fn get(id: u32) -> Option<&'static Tcb> {
    // SAFETY: таблица статическая, номер в её пределах; слот — допустимый `Tcb` и до
    // `init` (нули).
    ((id as usize) < MAX_THREADS).then(|| unsafe { &*base().add(id as usize) })
}

#[inline(always)]
fn tcb(id: u32) -> &'static Tcb {
    match get(id) {
        Some(t) => t,
        None => no_thread(id),
    }
}

#[cold]
#[inline(never)]
fn no_thread(id: u32) -> ! {
    panic!("нет потока {id}")
}

pub fn live() -> u32 {
    LIVE.load(Ordering::Relaxed)
}

/// До запуска init воспроизвести пополнение бюджета после ухода потока в ожидание.
/// Слот нужен только обработчику таймера: кадра EL0 и постановки в очередь нет.
pub fn selftest_blocked() -> Result<(), &'static str> {
    let home = crate::percore::current_index().ok_or("нет домашнего ЦП-ядра")?;
    let id = (MAX_THREADS - 1) as u32;
    let t = tcb(id);
    if live() != 0 || t.state() != State::Free {
        return Err("таблица потоков не пуста");
    }
    t.home.store(home as u32, Ordering::Relaxed);
    t.state.store(State::Blocked as u32, Ordering::Release);
    let result = crate::sched::check_blocked_replenish(id, t);
    t.home.store(u32::MAX, Ordering::Relaxed);
    t.state.store(State::Free as u32, Ordering::Release);
    result?;
    let other = tcb(id - 1);
    if other.state() != State::Free {
        return Err("занят второй слот проверки привязок");
    }
    t.state.store(State::New as u32, Ordering::Release);
    other.state.store(State::New as u32, Ordering::Release);
    let result = crate::schedctx::check_rebind(id, id - 1);
    t.state.store(State::Free as u32, Ordering::Release);
    other.state.store(State::Free as u32, Ordering::Release);
    result
}

/// Начальные регистры потока EL0: вход, стек (SP_EL0) и аргумент (x0).
#[derive(Clone, Copy, Debug)]
pub struct Start {
    pub entry: u64,
    pub sp: u64,
    pub arg: u64,
}

impl Start {
    fn frame(self) -> TrapFrame {
        let mut f = TrapFrame::ZERO;
        f.elr = self.entry;
        f.sp_el0 = self.sp;
        f.x[0] = self.arg;
        // SPSR = 0: EL0t, прерывания разрешены.
        f
    }
}

/// Занять свободный слот: поток `New` в процессе `process` с `refs` ссылками и начальными
/// регистрами `start` (прочие — нули). Сущность планирования — с весом и срезом по
/// умолчанию. Поток — в квоте пула процесса (ADR 057): квоты нет — `None`.
pub fn alloc(process: u32, refs: u32, start: Start) -> Option<u32> {
    let pool = crate::pool::of_process(process);
    crate::pool::take(pool, crate::pool::Kind::Thread).ok()?;
    let id = take_slot(process, refs, start);
    match id {
        Some(id) => crate::pool::bind(crate::pool::Kind::Thread, id, pool),
        None => crate::pool::untake(pool, crate::pool::Kind::Thread),
    }
    id
}

fn take_slot(process: u32, refs: u32, start: Start) -> Option<u32> {
    let from = CURSOR.fetch_add(1, Ordering::Relaxed);
    for k in 0..MAX_THREADS {
        let id = ((from + k) % MAX_THREADS) as u32;
        let t = get(id)?;
        if t.state
            .compare_exchange(
                State::Free as u32,
                State::New as u32,
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            // SAFETY: слот только что из свободного стал нашим — других ссылок на поля нет.
            unsafe {
                *t.frame.get() = start.frame();
                *t.kstack.get() = 0;
                *t.fp.get() = FpState::ZERO;
                *t.ent.get() = Entity::new(WEIGHT_DEFAULT, SLICE_DEFAULT_NS);
            }
            t.home.store(u32::MAX, Ordering::Relaxed);
            t.process.store(process, Ordering::Relaxed);
            t.ttbr0
                .store(crate::process::ttbr0(process), Ordering::Relaxed);
            t.exit_code.store(0, Ordering::Relaxed);
            t.cpu_ticks.store(0, Ordering::Relaxed);
            t.wait_at.store(0, Ordering::Relaxed);
            t.ready_at.store(0, Ordering::Relaxed);
            t.sc.store(u32::MAX, Ordering::Relaxed);
            t.applied.store(APPLIED_DEFAULT, Ordering::Relaxed);
            t.replenish_timer.store(0, Ordering::Relaxed);
            t.incarnation.fetch_add(1, Ordering::Relaxed);
            // Вид ожидания — «нет», номер ожидания продолжается: старые ссылки на
            // ожидания прежнего владельца слота к новому не подходят.
            let seq = t.block.load(Ordering::Relaxed) & !0xffff_ffff;
            t.block.store(seq, Ordering::Relaxed);
            t.wait_next.store(0, Ordering::Relaxed);
            debug_assert_eq!(t.ucb_va.load(Ordering::Relaxed), 0);
            t.wait_timer.store(0, Ordering::Relaxed);
            t.reply_to.store(u64::MAX, Ordering::Relaxed);
            t.donor.store(u64::MAX, Ordering::Relaxed);
            t.exc_ep.store(NONE, Ordering::Relaxed);
            t.exc_badge.store(0, Ordering::Relaxed);
            t.in_exception.store(false, Ordering::Relaxed);
            t.refs.store(refs, Ordering::Release);
            crate::process::retain(process);
            LIVE.fetch_add(1, Ordering::Relaxed);
            return Some(id);
        }
    }
    None
}

pub fn retain(id: u32) {
    tcb(id).refs.fetch_add(1, Ordering::Relaxed);
}

/// Отпустить ссылку; с последней слот освобождается. Привязка контекста планирования
/// снимается при любом окончательном освобождении — и у потока, так и не запущенного
/// (иначе `SchedCtx::bound` указывал бы на слот, который займёт другой поток).
pub fn release(id: u32) {
    let t = tcb(id);
    if t.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
        if matches!(t.state(), State::Runnable | State::Blocked) {
            panic!("последняя ссылка на живой поток {id}");
        }
        let pid = t.process.load(Ordering::Relaxed);
        // До освобождения слота: свободный слот может сразу занять другой поток. Поток, так
        // и не запущенный, событий не шлёт — цель просто отпускается.
        crate::schedctx::unbind_thread(id);
        // Обработчик исключений, поставленный потоку, так и не запущенному (у снятого его уже
        // забыл `finish_thread`): иначе ссылка на точку входа потеряется с затиранием слота.
        // `excmsg::set` с этим не гонится: вызов держит ссылку на поток (`Held`), и эта не
        // последняя.
        crate::excmsg::forget_thread(id);
        let watch = t.exit_watch.lock().take();
        if let Some(w) = watch {
            w.release();
        }
        // Владелец — до того, как слот снова станет свободным, квота — после (ADR 057).
        let quota = crate::pool::unbind(crate::pool::Kind::Thread, id);
        t.state.store(State::Free as u32, Ordering::Release);
        quota.finish();
        LIVE.fetch_sub(1, Ordering::Relaxed);
        crate::process::release(pid);
    }
}

/// `New → Runnable` с домашним ЦП-ядром `home` и вершиной его стека ядра `kstack`
/// (потоки не мигрируют — стек ядра у потока один); запущенный поток держит ссылку на
/// себя. Домашнее ЦП-ядро занимает первый из одновременных запусков, остальным — `false`.
pub fn mark_started(id: u32, home: usize, kstack: u64, publish: impl FnOnce()) -> bool {
    let t = tcb(id);
    if t.state() != State::New
        || t.home
            .compare_exchange(u32::MAX, home as u32, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
    {
        return false;
    }
    // SAFETY: поток ещё не запущен, и запускает его только занявший `home`: других
    // писателей нет, а читать поле (vectors.S) начнут после постановки в очередь.
    unsafe { *t.kstack.get() = kstack };
    // После CAS home у New единственный запускающий. До Runnable
    // никто не может снять поток, а вызывающий держит ссылку на слот.
    // Ссылка исполнения и учёт ожиданий должны появиться раньше, чем
    // с другого ЦП станет виден Runnable (в том числе для снятия).
    t.refs.fetch_add(1, Ordering::Relaxed);
    t.claims.open();
    // Успех уже необратим, но даже запоздавший Wake на домашнем
    // ЦП не сможет запустить этот поток до записи о его создании.
    publish();
    t.state.store(State::Runnable as u32, Ordering::Release);
    true
}

/// Цель события о завершении потока `id` (`None` — снять); прежняя — в ответе (её
/// отпускает вызывающий). Поток уже завершён — событие сразу, и новая цель не хранится.
pub fn watch_exit(id: u32, target: Option<Target>) -> Result<Option<Target>, aid_abi::Error> {
    let t = get(id).ok_or(aid_abi::Error::BadState)?;
    let mut w = t.exit_watch.lock();
    let old = core::mem::replace(&mut *w, target);
    let now = if t.state() == State::Dead {
        w.take()
    } else {
        None
    };
    drop(w);
    if let Some(n) = now {
        n.fire(
            aid_abi::port::TERMINATED,
            t.exit_code.load(Ordering::Relaxed) as u64,
        );
        n.release();
    }
    Ok(old)
}

/// Поток `id` завершился (уже `Dead`): событие его цели — с кодом `code`.
pub fn exited(id: u32, code: i64) {
    let Some(t) = get(id) else {
        return;
    };
    let watch = t.exit_watch.lock().take();
    if let Some(w) = watch {
        w.fire(aid_abi::port::TERMINATED, code as u64);
        w.release();
    }
}

/// `Runnable/Blocked → Dead` с кодом завершения. Ссылку потока на себя отпускает
/// вызывающий (`release`) — после того как перестал трогать поток.
///
/// Код пишется до публикации `Dead` (Release в CAS): кто увидел `Dead` (`THREAD_INFO`,
/// `watch_exit`), видит и код (ADR 042). В `Dead` поток переводит только его домашнее
/// ЦП-ядро (`sched::retire`, по одному), так что после проверки состояния завершить его
/// некому — код уже завершённого потока (повторное снятие) не перезаписывается. Сначала
/// `Blocked`: чужое ЦП-ядро может только разбудить ждущий поток (`Blocked → Runnable`), а
/// обратно его переводит лишь это ЦП-ядро — так живой поток не промахнётся мимо обоих CAS.
pub fn mark_dead(id: u32, code: i64) -> bool {
    let t = tcb(id);
    if !matches!(t.state(), State::Runnable | State::Blocked) {
        return false;
    }
    t.exit_code.store(code, Ordering::Relaxed);
    for from in [State::Blocked, State::Runnable] {
        if t.state
            .compare_exchange(
                from as u32,
                State::Dead as u32,
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            return true;
        }
    }
    false
}

#[inline(always)]
fn transition(id: u32, from: State, to: State) -> bool {
    tcb(id)
        .state
        .compare_exchange(from as u32, to as u32, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok()
}

/// `Runnable → Blocked`: текущий поток уходит в ожидание. Состояние исполняемого потока
/// меняет только его домашнее ЦП-ядро (чужие трогают лишь ждущий поток, забрав его), так
/// что без CAS.
#[inline(always)]
pub fn set_blocked(id: u32) {
    let t = tcb(id);
    debug_assert_eq!(t.state(), State::Runnable);
    t.state.store(State::Blocked as u32, Ordering::Release);
}

/// `Blocked → Runnable`; `false` — поток тем временем снят (`Dead`).
#[inline(always)]
pub fn set_runnable(id: u32) -> bool {
    transition(id, State::Blocked, State::Runnable)
}

/// `Blocked → Runnable` на домашнем ЦП-ядре потока, забравшем его: снять поток (`Dead`)
/// может только оно же, так что без CAS.
#[inline(always)]
pub fn set_runnable_local(id: u32) {
    let t = tcb(id);
    debug_assert_eq!(t.state(), State::Blocked);
    t.state.store(State::Runnable as u32, Ordering::Release);
}

/// Кадр потока (для vectors.S и `arch::resume`).
#[inline]
pub fn frame_ptr(id: u32) -> *mut TrapFrame {
    tcb(id).frame_ptr()
}

/// Кадр потока для записи.
///
/// # Safety
/// Вызывающий владеет кадром: поток забран из ожидания вызывающим — только для токенов
/// `wait`. Кадр текущего потока пишет диспетчер вызова (`user::syscall`) через указатель,
/// полученный при входе. Других ссылок на кадр нет.
#[inline(always)]
pub unsafe fn frame_mut(id: u32) -> &'static mut TrapFrame {
    // SAFETY: условия — в контракте.
    unsafe { &mut *tcb(id).frame.get() }
}

/// Сущность планирования потока.
///
/// # Safety
/// Вызывающий — домашнее ЦП-ядро потока, внутри `CoreLocal` планировщика; изменяемой
/// ссылки на ту же сущность в это время нет.
pub unsafe fn entity(id: u32) -> &'static Entity {
    // SAFETY: условия — в контракте.
    unsafe { &*tcb(id).ent.get() }
}

/// Изменяемая сущность планирования потока.
///
/// # Safety
/// Как у `entity`, и других ссылок на ту же сущность нет.
pub unsafe fn entity_mut(id: u32) -> &'static mut Entity {
    // SAFETY: условия — в контракте.
    unsafe { &mut *tcb(id).ent.get() }
}

/// FP-состояние потока.
///
/// # Safety
/// Вызывающий — домашнее ЦП-ядро потока, внутри `CoreLocal` планировщика.
pub unsafe fn fp_mut(id: u32) -> &'static mut FpState {
    // SAFETY: условия — в контракте.
    unsafe { &mut *tcb(id).fp.get() }
}

/// Запущенные и ещё не завершённые потоки процесса (готовые и ждущие).
pub fn live_of(process: u32) -> impl Iterator<Item = u32> {
    (0..MAX_THREADS as u32).filter(move |&id| {
        get(id).is_some_and(|t| {
            matches!(t.state(), State::Runnable | State::Blocked)
                && t.process.load(Ordering::Relaxed) == process
        })
    })
}

/// Положить сообщение об исключении потока: слова x1–x7 и метку (x8). Кладёт сам поток
/// перед отправкой обработчику; забравший его из очереди отправителей видит записанное:
/// порядок дают публикация ожидания (`wait::prepare`, Release) и его захват (CAS).
pub fn set_exc_msg(id: u32, msg: [u64; 8]) {
    for (slot, w) in tcb(id).exc_msg.iter().zip(msg) {
        slot.store(w, Ordering::Relaxed);
    }
}

/// Сообщение об исключении потока (см. `set_exc_msg`).
pub fn exc_msg(id: u32) -> [u64; 8] {
    let t = tcb(id);
    core::array::from_fn(|i| t.exc_msg[i].load(Ordering::Relaxed))
}
