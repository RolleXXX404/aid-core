//! Кольца AID Rings (раздел 11.4, вехи M3.7–M3.8): очередь заявок (SQ) и очередь
//! завершений (CQ) в общем объекте памяти.
//!
//! Программа пишет заявки и входит в ядро `RING_ENTER`. Ядро копирует каждую заявку один
//! раз и исполняет её тем же кодом проверки, что и системный вызов (`user::ring_op`).
//! Операция либо завершается сразу, либо ждёт — уведомление (`NOTIFY_WAIT`), конец канала
//! (`CHANNEL_READ`), корзину адреса (`WAIT_ADDR`), точку входа или ответ сервера (IPC) или
//! срок (`CLOCK_SLEEP`); тогда её завершение кладёт в CQ тот, кто её разбудил, — сигнал,
//! писатель, `WAKE_ADDR`, отправитель, получатель, сервер с ответом или таймер. Рабочих
//! потоков ядра, исполняющих операции от имени программы, нет.
//!
//! Срок — таймер ЦП-ядра, где заявку подали; его запись снимают отмена и разбор кольца —
//! на своём ЦП-ядре сразу, на чужом просьбой подмести очередь (`ipi::Work::RingSweep`).
//!
//! `DRAIN` — барьер: заявка берётся, только когда однократных ждущих, поданных раньше, нет,
//! а пока ждёт она сама, следующие не берутся. Подача на барьере просто кончается — заявка
//! остаётся в SQ до следующего входа, ядро не подаёт её само.
//!
//! Ждущие заявки — в таблице кольца: у каждой номер (`Origin::req`), место ожидания и
//! зарезервированное место в CQ. По таблице их отменяют (`RING_CANCEL`). Многократная
//! заявка (`MULTISHOT`) после каждого завершения с флагом `MORE` снова встаёт ждать;
//! последнее её завершение — без `MORE`: по ошибке, отмене или когда в CQ нет места под
//! следующее. Многократное чтение канала кладёт сообщения в буферы группы, заведённой в
//! кольце (`RING_BUFFERS`); буфер у программы, пока она его не вернёт.
//!
//! Память кольца закреплена при создании: страницы объекта выделены, объект удержан
//! кольцом. Ядро обращается к ней через линейное отображение и не верит ни одному её
//! байту: свои индексы (голова SQ, хвост CQ) держит у себя и только публикует, индексы
//! программы (хвост SQ, голова CQ) проверяет, заявку копирует до разбора.
//!
//! Подаёт заявки один поток за раз (второй получает `BUSY`): так цепочка `LINK`
//! исполняется по порядку, даже растянутая на несколько входов. Ждать завершений могут
//! сразу несколько потоков.
//!
//! Цепочка (ADR 031): звено, вставшее ждать, держит её — следующее берётся после его
//! завершения (`link_wait`). Результаты звеньев подача помнит (`results`), и следующее звено
//! берёт дескриптор из них (`abi::RESULT`, `result`). С первого удавшегося звена с `UNDO`
//! цепочка придержана: завершения копятся в `held`, действия звеньев с `UNDO` — в журнале,
//! и исход решается в той же подаче — откат (`user::settle`) при сбое звена или если подача
//! кончилась посреди цепочки, фиксация — когда последнее звено удалось.
//!
//! Зарегистрированные дескрипторы (`RING_REGISTER`) — слоты кольца с копиями capabilities:
//! у копии своя ссылка на объект, свои права, бэдж и цепочка отзыва. Операция подачи берёт
//! её по `FIXED | слот` без поиска в CSpace и без удержания объекта: подача держит кольцо, а
//! слоты, пока она идёт, не меняются (`RING_REGISTER` — `BUSY`). Отзыв действует: цепочку
//! сверяют при каждом обращении, отозванная копия уходит из слота.
//!
//! Порядок блокировок: CSpace → OBJECTS → кольцо. Блокировки кольца, уведомления и канала
//! не вкладываются друг в друга; операции исполняются без блокировки кольца.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use aid_abi::Error;
use aid_abi::ring::{self as abi, Cqe, Sqe};
use aid_cap::{Cap, CapError, Granted, ObjKind, ObjRef, Objects, Rights};
use aid_time::TimerId;

use crate::channel::MAX_CHANNELS;
use crate::ipc::{Client, Flow, MAX_ENDPOINTS};
use crate::ipi::{self, Work};
use crate::lock::SpinLock;
use crate::notify::MAX_NOTIFICATIONS;
use crate::process::Ident;
use crate::smp::MAX_CORES;
use crate::user::Undo;
use crate::wait::{self, WaitList};
use crate::{
    arch, cap, channel, mm, nest, notify, percore, process, sched, thread, timer, vm, waitaddr,
};

pub const MAX_RINGS: usize = 32;
/// Страниц кольца не больше: `abi::bytes(ENTRIES_MAX)` при гранулах 4 КиБ — 9.
const PAGES_MAX: usize = 16;
/// Ждущих заявок одного кольца не больше.
const PENDING_MAX: usize = 64;
/// Слотов зарегистрированных дескрипторов в кольце.
const FIXED_MAX: usize = abi::FIXED_MAX as usize;
/// Ссылок, которые разбор колец может отложить разом (`cap::defer_release`): все слоты.
pub const DEFERRABLE: usize = MAX_RINGS * FIXED_MAX;
/// Звеньев цепочки с запомненными результатами и звеньев придержанной цепочки.
const CHAIN: usize = abi::CHAIN_MAX as usize;
/// Придержанных завершений: звенья цепочки и ещё одно — звено сверх `CHAIN`, которое
/// кончается `NO_RESOURCES` (`Inner::take`).
const HELD: usize = CHAIN + 1;
const NO_CQE: Cqe = Cqe {
    user_data: 0,
    status: 0,
    flags: 0,
    values: [0, 0],
};
const NOTIF_WORDS: usize = MAX_NOTIFICATIONS.div_ceil(64);
const END_WORDS: usize = (2 * MAX_CHANNELS).div_ceil(64);
const ADDR_WORDS: usize = waitaddr::BUCKETS.div_ceil(64);
const EP_WORDS: usize = MAX_ENDPOINTS.div_ceil(64);
const PORT_WORDS: usize = crate::port::MAX_PORTS.div_ceil(64);
/// Прав ответа кольца-сервера (IPC в кольце): сообщений с ответом, принятых и ещё не
/// отвеченных.
const REPLIES: usize = 32;
/// Номер заявки — 26 бит: ссылка на заявку-клиента целиком (кольцо, поколение, номер)
/// помещается в слово права ответа потока (`ipc::Client`). Ноль и все единицы не выдаются.
pub const REQ_MASK: u32 = (1 << 26) - 1;
const _: () = assert!(MAX_RINGS <= 32);
const GROUPS: usize = abi::GROUPS as usize;

const FREE: u32 = 0;
const LIVE: u32 = 1;
/// Слот занят, кольцо ещё не готово.
const INIT: u32 = 2;

/// Ждущая заявка, как её видят объекты: кольцо с поколением (заявка разобранного кольца
/// не нужна), номер заявки в кольце и метка программы.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Origin {
    pub ring: u32,
    pub version: u32,
    pub req: u32,
    pub user_data: u64,
}

impl Origin {
    pub const NONE: Origin = Origin {
        ring: 0,
        version: 0,
        req: 0,
        user_data: 0,
    };
}

/// Чем кончилась доставка завершения ждущей заявке.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Завершение положено, многократная заявка жива: встать ждать снова.
    Rearm,
    /// Завершение положено, заявка кончилась.
    Done,
    /// Заявки уже нет (отменена, кольцо разобрано): завершение не нужно.
    Gone,
}

/// Буфер группы, забранный для доставки.
#[derive(Clone, Copy, Debug)]
pub struct Buffer {
    pub slot: u32,
    pub va: u64,
    pub size: u64,
    /// Процесс, в памяти которого буферы (писать — закрепив его, `Ident::pin_aspace`).
    pub owner: Ident,
}

/// Почему буфер не дан.
#[derive(Clone, Copy, Debug)]
pub enum NoBuffer {
    /// Заявки уже нет.
    Gone,
    /// Заявка жива, но доставлять некуда (группы нет, свободных буферов нет).
    Fail(Error),
}

/// Где ждёт заявка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    /// Уведомление `on`.
    Notify,
    /// Конец канала `on`.
    Channel,
    /// Корзина адресов `on` (`WAIT_ADDR`).
    Addr,
    /// Точка входа `on`: отправитель в очереди или получатель (IPC в кольце).
    Endpoint,
    /// Ответ сервера (`IPC_CALL`, сообщение уже принято): ждёт не в объекте — право ответа
    /// у сервера.
    Reply,
    /// Срок (`CLOCK_SLEEP`): таймер ЦП-ядра, где заявку подали.
    Sleep,
    /// Порт `on` (`PORT_WAIT`).
    Port,
}

/// Снять заявку `o` с объекта, где она ждала (без блокировки кольца: блокировки кольца и
/// объектов не вкладываются).
fn unwait(wait: Wait, on: u32, o: Origin) {
    match wait {
        Wait::Channel => channel::cancel_req(on, o),
        Wait::Notify => notify::cancel_req(on, o),
        Wait::Addr => waitaddr::cancel_req(on, o),
        Wait::Endpoint => crate::ipc::cancel_req(on, o),
        Wait::Port => crate::port::cancel_req(on, o),
        Wait::Reply | Wait::Sleep => {}
    }
}

#[derive(Clone, Copy)]
struct Pending {
    /// Номер заявки; 0 — запись свободна.
    req: u32,
    user_data: u64,
    multishot: bool,
    wait: Wait,
    on: u32,
    /// Запись таймера сна (`CLOCK_SLEEP`) — ЦП-ядро и номер в его очереди, пока она там.
    timer: Option<(u16, TimerId)>,
    /// Запись таймера срока заявки (`Sqe::deadline_us`) — так же.
    deadline: Option<(u16, TimerId)>,
    /// Группа буферов (многократное чтение канала, приём и ответ IPC) и её владелец на момент
    /// постановки: группу сняли и завёл другой процесс — его буферы заявке не достаются.
    group: u8,
    group_owner: Ident,
    /// Идёт доставка в буфер: отмена откладывается до её конца.
    busy: bool,
    /// Отмену попросили во время доставки.
    cancelled: bool,
    /// Звено с `LINK` (позиция в цепочке): держит цепочку, пока ждёт (`Inner::retire`).
    link: Option<u32>,
    /// Буфер группы, взятый при подаче под ответ (`IPC_CALL`): ответу всегда есть куда лечь.
    /// Не дошедший до программы возвращается в группу (`Inner::remove`).
    buffer: Option<u32>,
}

impl Pending {
    const FREE: Pending = Pending {
        req: 0,
        user_data: 0,
        multishot: false,
        wait: Wait::Notify,
        on: 0,
        timer: None,
        deadline: None,
        group: 0,
        group_owner: Ident::NONE,
        busy: false,
        cancelled: false,
        link: None,
        buffer: None,
    };
}

/// Право ответа кольца-сервера: кто ждёт ответа (`ipc::Client`). Метка права для
/// `IPC_REPLY` в кольце — поколение записи и её номер + 1.
#[derive(Clone, Copy)]
struct Reply {
    client: Option<Client>,
    version: u32,
}

impl Reply {
    const FREE: Reply = Reply {
        client: None,
        version: 0,
    };
}

/// Слот зарегистрированного дескриптора: копия capability (её ссылку на объект учёл
/// `RING_REGISTER`) и процесс, который её положил, — брать её могут только его операции (не
/// того, кто занял его номер).
#[derive(Clone, Copy)]
struct Fixed {
    cap: Cap,
    owner: Ident,
}

impl Fixed {
    const EMPTY: Fixed = Fixed {
        cap: Cap::NULL,
        owner: Ident::NONE,
    };
}

/// Группа буферов: `count` буферов по `size` байт с адреса `base` в памяти процесса
/// `owner`; `free` — свободные (бит — номер буфера).
#[derive(Clone, Copy)]
struct Group {
    owner: Ident,
    base: u64,
    size: u64,
    count: u32,
    free: u64,
}

impl Group {
    const NONE: Group = Group {
        owner: Ident::NONE,
        base: 0,
        size: 0,
        count: 0,
        free: 0,
    };

    /// Все буферы группы.
    fn all(&self) -> u64 {
        match self.count {
            0 => 0,
            64.. => u64::MAX,
            n => (1u64 << n) - 1,
        }
    }
}

struct Inner {
    memobj: u32,
    /// Заявок в SQ; 0 — кольца нет (память не трогать).
    entries: u32,
    /// log2 размера страницы.
    shift: u32,
    /// Маска смещения в странице (`(1 << shift) - 1`) — один раз при создании.
    page_mask: usize,
    /// Страницы кольца в линейном отображении ядра.
    pages: [usize; PAGES_MAX],
    /// Индексы ядра: общая память их только показывает.
    sq_head: u32,
    cq_tail: u32,
    overflow: u32,
    /// Ждущие заявки; каждой зарезервировано место в CQ под следующее завершение.
    pending: [Pending; PENDING_MAX],
    npending: u32,
    next_req: u32,
    groups: [Group; GROUPS],
    /// Зарегистрированные дескрипторы.
    fixed: [Fixed; FIXED_MAX],
    /// Идёт подача (одним потоком).
    submitting: bool,
    /// Подачу ведёт опрос (`RING_POLL`): выход из режима ждёт её конца.
    poll_submit: bool,
    /// Предыдущая заявка несла `LINK` и не удалась: следующая — `CANCELLED`.
    cancel_next: bool,
    /// Ждущая заявка с `DRAIN` (номер; 0 — нет): пока она ждёт, следующие не берутся.
    barrier: u32,
    /// Ждущее звено с `LINK` (номер заявки; 0 — нет): следующие не берутся до его конца.
    link_wait: u32,
    /// Позиция следующего звена в цепочке (0 — следующая заявка начинает новую).
    chain_pos: u32,
    /// Исполняемое звено: позиция и `LINK` — ждущей заявке, чтобы держать цепочку (`add`), и
    /// ссылкам на результаты (`result`: годны только звенья раньше него).
    exec_pos: u32,
    exec_link: bool,
    /// Результаты исполненных звеньев цепочки — `values` их завершений.
    results: [[u64; 2]; CHAIN],
    /// Цепочка придержана (было удавшееся звено с `UNDO`): завершения её звеньев — в
    /// `held`, действия звеньев с `UNDO` — в `undo`; в CQ — когда исход известен (`flush`).
    holding: bool,
    held: [Cqe; HELD],
    undo: [Option<Undo>; HELD],
    nheld: u32,
    /// Действие исполняемого звена с `UNDO` (`stage_undo`): заберёт `finish`. Отдельно от
    /// итога операции — чтобы итог горячего пути оставался маленьким.
    staged: Option<Undo>,
    /// Потоки в `RING_ENTER`, ждущие завершений.
    waiters: WaitList,
    /// Уведомления, концы каналов и корзины адресов, где могли ждать заявки кольца, —
    /// подмести при разборе.
    notifs: [u64; NOTIF_WORDS],
    ends: [u64; END_WORDS],
    addrs: [u64; ADDR_WORDS],
    eps: [u64; EP_WORDS],
    ports: [u64; PORT_WORDS],
    /// Права ответа на сообщения, принятые кольцом (`IPC_RECV`).
    replies: [Reply; REPLIES],
    /// Режим опроса: заявки берёт простой ЦП-ядра (`RING_POLL`).
    poll: Option<Poll>,
}

/// Режим опроса кольца (11.4, ADR 028).
#[derive(Clone, Copy)]
struct Poll {
    /// Опрашивающее ЦП-ядро.
    core: u16,
    /// От чьего имени подаются заявки (номер ушёл другому процессу — опрос кончен).
    owner: Ident,
    /// Тиков без заявок до сна.
    idle: u64,
    /// Счётчик, когда опрос в последний раз подал заявки (или был разбужен).
    last: u64,
    /// Уснул: в `FLAGS` стоит `NEED_WAKEUP`, ЦП-ядро кольцо не опрашивает.
    asleep: bool,
}

impl Inner {
    const fn new() -> Inner {
        Inner {
            memobj: 0,
            entries: 0,
            shift: 0,
            page_mask: 0,
            pages: [0; PAGES_MAX],
            sq_head: 0,
            cq_tail: 0,
            overflow: 0,
            pending: [Pending::FREE; PENDING_MAX],
            npending: 0,
            next_req: 0,
            groups: [Group::NONE; GROUPS],
            fixed: [Fixed::EMPTY; FIXED_MAX],
            submitting: false,
            poll_submit: false,
            cancel_next: false,
            barrier: 0,
            link_wait: 0,
            chain_pos: 0,
            exec_pos: 0,
            exec_link: false,
            results: [[0; 2]; CHAIN],
            holding: false,
            held: [NO_CQE; HELD],
            undo: [None; HELD],
            nheld: 0,
            staged: None,
            waiters: WaitList::new(),
            notifs: [0; NOTIF_WORDS],
            ends: [0; END_WORDS],
            addrs: [0; ADDR_WORDS],
            eps: [0; EP_WORDS],
            ports: [0; PORT_WORDS],
            replies: [Reply::FREE; REPLIES],
            poll: None,
        }
    }

    /// Начальное состояние — на месте. `*g = Inner::new()` в отладочной сборке кладёт на стек
    /// ядра временные копии `Inner` (по ≈11 КиБ), а у стеков ЦП-ядер нет защитной страницы
    /// (раздел 17.6). Поля перечислены все: новое поле не скомпилируется, пока его не сбросят.
    fn reset(&mut self) {
        let Inner {
            memobj,
            entries,
            shift,
            page_mask,
            pages,
            sq_head,
            cq_tail,
            overflow,
            pending,
            npending,
            next_req,
            groups,
            fixed,
            submitting,
            poll_submit,
            cancel_next,
            barrier,
            link_wait,
            chain_pos,
            exec_pos,
            exec_link,
            results,
            holding,
            held,
            undo,
            nheld,
            staged,
            waiters,
            notifs,
            ends,
            addrs,
            eps,
            ports,
            replies,
            poll,
        } = self;
        (*memobj, *entries, *shift, *page_mask) = (0, 0, 0, 0);
        pages.fill(0);
        (*sq_head, *cq_tail, *overflow) = (0, 0, 0);
        pending.fill(Pending::FREE);
        (*npending, *next_req) = (0, 0);
        groups.fill(Group::NONE);
        fixed.fill(Fixed::EMPTY);
        (*submitting, *poll_submit, *cancel_next) = (false, false, false);
        (*barrier, *link_wait, *chain_pos, *exec_pos) = (0, 0, 0, 0);
        *exec_link = false;
        results.fill([0; 2]);
        *holding = false;
        held.fill(NO_CQE);
        undo.fill(None);
        *nheld = 0;
        *staged = None;
        *waiters = WaitList::new();
        notifs.fill(0);
        ends.fill(0);
        addrs.fill(0);
        eps.fill(0);
        ports.fill(0);
        replies.fill(Reply::FREE);
        *poll = None;
    }

    /// Подача сейчас возьмёт заявку: в SQ есть заявка, барьер её пускает, в CQ есть место.
    fn can_take(&self) -> bool {
        self.entries != 0
            && self.cq_room()
            && matches!(self.peek(), Ok(Some(w)) if self.may_take((w[0] >> 16) as u16))
    }

    /// Разбудить уснувший опрос (`always` — и без заявок в SQ: вход в кольцо). Флаг для
    /// программы снимается; ответ — ЦП-ядро, которому послать просьбу `Poll`.
    fn wake_poll(&mut self, always: bool) -> Option<usize> {
        let asleep = self.poll.is_some_and(|p| p.asleep);
        if !asleep
            || !always
                && (self.entries == 0
                    || self.word(abi::SQ_TAIL).load(Ordering::Acquire) == self.sq_head)
        {
            return None;
        }
        self.word(abi::SQ_FLAGS)
            .fetch_and(!abi::NEED_WAKEUP, Ordering::Release);
        let p = self.poll.as_mut()?;
        p.asleep = false;
        p.last = arch::counter();
        Some(usize::from(p.core))
    }

    /// Адрес байта кольца в ядре. Звать только для живого кольца (`entries ≠ 0`):
    /// смещения берутся из индексов, приведённых по маске.
    fn ptr(&self, offset: usize) -> *mut u8 {
        // Номер страницы — по маске (PAGES_MAX — степень двойки): у смещения кольца он и так
        // меньше, а проверка границ с паникой на горячем пути лишняя.
        let page = self.pages[(offset >> self.shift) & (PAGES_MAX - 1)];
        (page + (offset & self.page_mask)) as *mut u8
    }

    /// Слово заголовка (`offset` < `abi::HEADER`): заголовок целиком в первой странице.
    fn word(&self, offset: usize) -> &AtomicU32 {
        // SAFETY: заголовок — в первой странице кольца (64 байта меньше любой гранулы), слова
        // выровнены на 4. Страница закреплена, пока кольцо живо, а живо оно, пока держим его
        // блокировку и `entries ≠ 0`. Программа пишет эту память одновременно — доступ только
        // атомарный.
        unsafe { AtomicU32::from_ptr((self.pages[0] + (offset & (abi::HEADER - 1))) as *mut u32) }
    }

    fn cq_cap(&self) -> u32 {
        2 * self.entries
    }

    /// Завершений в CQ (по голове программы; испорченная голова — «полна»).
    fn cq_used(&self) -> u32 {
        if self.entries == 0 {
            return 0;
        }
        let head = self.word(abi::CQ_HEAD).load(Ordering::Acquire);
        self.cq_tail.wrapping_sub(head).min(self.cq_cap())
    }

    /// Есть место в CQ ещё под одно завершение сверх зарезервированных ждущим заявкам и
    /// придержанных цепочкой.
    fn cq_room(&self) -> bool {
        self.cq_used() + self.npending + self.nheld < self.cq_cap()
    }

    /// Копия следующей заявки; голова SQ не сдвигается (`advance`). `Ok(None)` — заявок
    /// нет; хвост дальше, чем заявок в SQ, — `BAD_STATE`. Дальше разбирается только эта
    /// копия: программа может переписать заявку, пока ядро её разбирает.
    fn peek(&self) -> Result<Option<[u64; abi::SQE_WORDS]>, Error> {
        let tail = self.word(abi::SQ_TAIL).load(Ordering::Acquire);
        let pending = tail.wrapping_sub(self.sq_head);
        if pending == 0 {
            return Ok(None);
        }
        if pending > self.entries {
            return Err(Error::BadState);
        }
        let p = self
            .ptr(abi::sq_offset(self.sq_head & (self.entries - 1)))
            .cast::<u64>();
        let mut words = [0u64; abi::SQE_WORDS];
        for (i, w) in words.iter_mut().enumerate() {
            // SAFETY: заявка (64 байта, выровнена на 64) целиком в одной закреплённой
            // странице кольца. Программа может писать её одновременно, поэтому слова —
            // атомарные (гонка с программой определена, код — тот же LDR); дальше
            // разбирается только копия.
            *w = unsafe { AtomicU64::from_ptr(p.add(i)) }.load(Ordering::Relaxed);
        }
        Ok(Some(words))
    }

    /// Заявка, прочитанная `peek`, взята: голова SQ сдвигается.
    fn advance(&mut self) {
        self.sq_head = self.sq_head.wrapping_add(1);
        self.word(abi::SQ_HEAD)
            .store(self.sq_head, Ordering::Release);
    }

    /// Взять заявку `words` (её прочитал `peek`): голова SQ сдвигается, звено получает
    /// позицию в цепочке. Звено после неудавшегося — `CANCELLED`; звено сверх `CHAIN` в
    /// придержанной цепочке — `NO_RESOURCES`: ни то ни другое не исполняется.
    fn take(&mut self, words: [u64; abi::SQE_WORDS]) -> Taken {
        self.advance();
        let link = (words[0] >> 16) as u16 & abi::LINK != 0;
        // Заявка вне цепочки — частый случай: учёт цепочки не нужен.
        if !link && self.chain_pos == 0 && !self.cancel_next && !self.holding {
            self.exec_pos = 0;
            self.exec_link = false;
            return Taken {
                words,
                pos: 0,
                forced: None,
                may_wait: true,
            };
        }
        let pos = self.chain_pos;
        self.chain_pos = if link { pos.saturating_add(1) } else { 0 };
        self.exec_pos = pos;
        self.exec_link = link;
        let forced = if core::mem::take(&mut self.cancel_next) {
            Some(Error::Cancelled)
        } else if self.holding && self.nheld as usize >= CHAIN {
            Some(Error::NoResources)
        } else {
            None
        };
        // Откатывают в той же подаче: ждать в придержанной цепочке нельзя.
        Taken {
            words,
            pos,
            forced,
            may_wait: !self.holding,
        }
    }

    /// Ждущих однократных заявок (многократные барьер не держат: они не кончаются сами).
    fn oneshot_pending(&self) -> usize {
        self.pending
            .iter()
            .filter(|p| p.req != 0 && !p.multishot)
            .count()
    }

    /// Можно ли брать заявку с флагами `flags`: барьер `DRAIN` ждёт свою заявку, ждущее
    /// звено — своё завершение, а заявка с `DRAIN` — все однократные, поданные раньше.
    fn may_take(&self, flags: u16) -> bool {
        self.barrier == 0
            && self.link_wait == 0
            && (flags & abi::DRAIN == 0 || self.oneshot_pending() == 0)
    }

    /// Положить завершение; CQ полна — завершение теряется и учитывается в `OVERFLOW`.
    fn post(&mut self, cqe: &Cqe) {
        if self.entries == 0 {
            return;
        }
        if self.cq_used() >= self.cq_cap() {
            self.overflow = self.overflow.saturating_add(1);
            self.word(abi::OVERFLOW)
                .store(self.overflow, Ordering::Release);
            return;
        }
        let at = abi::cq_offset(self.entries, self.cq_tail & (self.cq_cap() - 1));
        let p = self.ptr(at).cast::<u64>();
        for (i, w) in cqe.to_words().into_iter().enumerate() {
            // SAFETY: завершение (32 байта, выровнено на 32) целиком в одной закреплённой
            // странице кольца. Программа может читать его одновременно — слова атомарные,
            // публикует их хвост CQ (Release ниже).
            unsafe { AtomicU64::from_ptr(p.add(i)) }.store(w, Ordering::Relaxed);
        }
        self.cq_tail = self.cq_tail.wrapping_add(1);
        self.word(abi::CQ_TAIL)
            .store(self.cq_tail, Ordering::Release);
    }

    /// Итог исполненной заявки. Ждущая (`outcome: None`) с `DRAIN` становится барьером, с
    /// `LINK` — держит цепочку, если ещё ждёт: её завершение могло прийти сразу (биты
    /// уведомления уже стояли), и тогда судьбу цепочки решило оно (`retire`). Заявку заводит
    /// только подача, по одной на операцию, — поэтому она последняя заведённая (`next_req`).
    /// Завершённая — в CQ, в придержанной цепочке — в `held`. `Some` — исход придержанной
    /// цепочки известен: действия откатить или зафиксировать (без блокировки кольца), затем
    /// выложить завершения (`flush`).
    fn finish(&mut self, d: Done) -> Option<Resolve> {
        let Some((status, values)) = d.outcome else {
            let waiting = self.find(self.next_req).is_some();
            if d.drain && waiting {
                self.barrier = self.next_req;
            }
            if d.link && waiting {
                self.link_wait = self.next_req;
            }
            return None;
        };
        let failed = status < 0;
        let undo = self.staged.take();
        let cqe = Cqe {
            user_data: d.user_data,
            status,
            flags: 0,
            values,
        };
        // Результаты помнятся только у звеньев цепочки: одиночной заявке ссылаться не на кого.
        if !failed
            && (d.link || d.pos != 0)
            && let Some(r) = self.results.get_mut(d.pos as usize)
        {
            *r = values;
        }
        self.holding |= undo.is_some();
        if !self.holding {
            self.cancel_next = d.link && failed;
            self.post(&cqe);
            return None;
        }
        // Место под звено проверила подача (`take`): в придержанной их не больше CHAIN и
        // ещё звено, кончившееся `NO_RESOURCES`.
        let i = self.nheld as usize;
        if let (Some(h), Some(u)) = (self.held.get_mut(i), self.undo.get_mut(i)) {
            *h = cqe;
            *u = undo;
            self.nheld += 1;
        }
        if failed {
            self.cancel_next = d.link;
            Some(self.resolve(true))
        } else if !d.link {
            Some(self.resolve(false))
        } else {
            None
        }
    }

    /// Исход придержанной цепочки; действия звеньев с `UNDO` остаются в `undo` до `flush`.
    fn resolve(&self, rollback: bool) -> Resolve {
        Resolve {
            rollback,
            n: self.nheld as usize,
        }
    }

    /// Подача кончилась посреди придержанной цепочки: в этой подаче цепочка не кончится —
    /// откат, а её остаток, поданный позже, — `CANCELLED`.
    fn stall(&mut self) -> Resolve {
        self.cancel_next = true;
        self.resolve(true)
    }

    /// Выложить придержанные завершения по порядку; при откате у звеньев с откатанным
    /// действием — `CANCELLED`. По одному, без копий массивов на стеке.
    fn flush(&mut self, rollback: bool) {
        for i in 0..(self.nheld as usize).min(HELD) {
            let mut cqe = self.held[i];
            if self.undo[i].take().is_some() && rollback {
                cqe.status = Error::Cancelled.status() as i32;
                cqe.values = [0, 0];
            }
            self.post(&cqe);
        }
        self.nheld = 0;
        self.holding = false;
    }

    /// Ждущая заявка `i` кончилась со статусом `status` — запись свободна. Звено, державшее
    /// цепочку, решает её судьбу: удалось — его результаты запомнены, нет — остаток
    /// цепочки отменяется.
    fn retire(&mut self, i: usize, status: i32, values: [u64; 2]) {
        let p = self.pending[i];
        if let Some(pos) = p.link {
            if status < 0 {
                self.cancel_next = true;
            } else if let Some(r) = self.results.get_mut(pos as usize) {
                *r = values;
            }
            if self.link_wait == p.req {
                self.link_wait = 0;
            }
        }
        self.remove(i);
    }

    fn find(&self, req: u32) -> Option<usize> {
        if req == 0 {
            return None;
        }
        self.pending.iter().position(|p| p.req == req)
    }

    fn remove(&mut self, i: usize) {
        let p = self.pending[i];
        if p.req == self.barrier {
            self.barrier = 0;
        }
        // Буфер под ответ, так и не отданный программе, — обратно в группу.
        if let Some(slot) = p.buffer
            && let Some(grp) = self.groups.get_mut(usize::from(p.group))
            && slot < grp.count
            && grp.owner == p.group_owner
        {
            grp.free |= 1u64 << slot;
        }
        self.pending[i] = Pending::FREE;
        self.npending -= 1;
    }

    /// Пометить объект, где ждёт заявка, — для уборки при разборе кольца.
    fn mark(&mut self, wait: Wait, on: u32) {
        let set: &mut [u64] = match wait {
            Wait::Channel => &mut self.ends,
            Wait::Notify => &mut self.notifs,
            Wait::Addr => &mut self.addrs,
            Wait::Endpoint => &mut self.eps,
            Wait::Port => &mut self.ports,
            // Срок — не объект: его запись таймера снимается по таблице заявок; ответ ждёт
            // у сервера.
            Wait::Reply | Wait::Sleep => return,
        };
        if let Some(w) = set.get_mut(on as usize / 64) {
            *w |= 1 << (on % 64);
        }
    }
}

/// Исполненная заявка, ещё не учтённая в кольце.
struct Done {
    user_data: u64,
    link: bool,
    /// Заявка несла `DRAIN`.
    drain: bool,
    /// Позиция звена в цепочке.
    pos: u32,
    /// `None` — операция ждёт объект (её завершения положит доставка).
    outcome: Option<(i32, [u64; 2])>,
}

/// Взятая из SQ заявка (`Inner::take`).
struct Taken {
    words: [u64; abi::SQE_WORDS],
    pos: u32,
    /// Не исполнять, а завершить этой ошибкой.
    forced: Option<Error>,
    /// Операции можно встать ждать (не в придержанной цепочке).
    may_wait: bool,
}

/// Исход придержанной цепочки (`Inner::finish`, `Inner::stall`).
struct Resolve {
    rollback: bool,
    n: usize,
}

impl Resolve {
    /// Откатить действия звеньев кольца `r` — в обратном порядке, или зафиксировать — в
    /// прямом; каждое — без блокировки кольца. Журнал меняет только подача, а она — здесь.
    fn apply(&self, r: &Ring) {
        let n = self.n.min(HELD);
        for k in 0..n {
            let i = if self.rollback { n - 1 - k } else { k };
            let u = r.inner.lock().undo[i];
            if let Some(u) = u {
                crate::user::settle(u, !self.rollback);
            }
        }
    }
}

/// Итог операции кольца у `user::ring_op`. Действие звена с `UNDO` кладётся в кольцо
/// отдельно (`stage_undo`).
pub enum Op {
    /// Завершилась: статус и значения (x1, x2).
    Done(i32, [u64; 2]),
    /// Встала ждать (заведена через `add`); срок самой операции, нс (0 — нет).
    Wait(u64),
}

impl Op {
    pub fn fail(e: Error) -> Op {
        Op::Done(e.status() as i32, [0, 0])
    }
}

/// Звено с `UNDO` удалось: его действие для отката — в кольцо подачи `o`, до `finish`.
pub fn stage_undo(o: Origin, undo: Undo) {
    if let Some(r) = get(o.ring) {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Relaxed) == o.version {
            g.staged = Some(undo);
        }
    }
}

pub struct Ring {
    state: AtomicU32,
    refs: AtomicU32,
    /// Поколение: растёт при разборе — старые `Origin` больше не подходят.
    version: AtomicU32,
    inner: SpinLock<Inner>,
}

impl Ring {
    const fn new() -> Ring {
        Ring {
            state: AtomicU32::new(FREE),
            refs: AtomicU32::new(0),
            version: AtomicU32::new(0),
            inner: SpinLock::ranked(crate::lock::rank::CHANNEL, Inner::new()),
        }
    }
}

static TABLE: [Ring; MAX_RINGS] = [const { Ring::new() }; MAX_RINGS];

/// Кольцо, чью подачу ведёт это ЦП-ядро (номер + 1; 0 — нет): по нему операции подачи
/// находят слоты `FIXED`. Подача не уходит с ЦП-ядра — ядро не вытесняется.
static SUBMITTING: [AtomicU32; MAX_CORES] = [const { AtomicU32::new(0) }; MAX_CORES];

fn granule() -> usize {
    mm::state().granule.size() as usize
}

fn get(id: u32) -> Option<&'static Ring> {
    TABLE
        .get(id as usize)
        .filter(|r| r.state.load(Ordering::Acquire) == LIVE)
}

/// Кольцо на `entries` заявок в объекте памяти `memobj` с одной ссылкой. Ссылку на объект
/// кольцо забирает у вызывающего; при ошибке она отпускается.
pub fn create(memobj: u32, entries: u32) -> Result<u32, Error> {
    let result = setup(memobj, entries);
    if result.is_err() {
        vm::release(memobj);
    }
    result
}

fn setup(memobj: u32, entries: u32) -> Result<u32, Error> {
    if entries == 0 || entries > abi::ENTRIES_MAX || !entries.is_power_of_two() {
        return Err(Error::InvalidArgs);
    }
    let mut pages = [0usize; PAGES_MAX];
    vm::pin_pages(memobj, abi::bytes(entries) as u64, &mut pages)?;
    let (id, r) = TABLE
        .iter()
        .enumerate()
        .find(|(_, r)| {
            r.state
                .compare_exchange(FREE, INIT, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        })
        .ok_or(Error::NoResources)?;
    {
        let mut g = r.inner.lock();
        g.reset();
        g.memobj = memobj;
        g.entries = entries;
        g.shift = granule().trailing_zeros();
        g.page_mask = granule() - 1;
        g.pages = pages;
        for off in [
            abi::SQ_HEAD,
            abi::SQ_TAIL,
            abi::CQ_HEAD,
            abi::CQ_TAIL,
            abi::OVERFLOW,
        ] {
            g.word(off).store(0, Ordering::Relaxed);
        }
        g.word(abi::ENTRIES).store(entries, Ordering::Release);
    }
    r.refs.store(1, Ordering::Release);
    r.state.store(LIVE, Ordering::Release);
    Ok(id as u32)
}

pub fn retain(id: u32) {
    if let Some(r) = get(id) {
        r.refs.fetch_add(1, Ordering::Relaxed);
    }
}

/// Последняя ссылка: ждущим в `RING_ENTER` — `PEER_CLOSED`, ждущие заявки снимаются с
/// объектов, клиентам, ждущим ответа кольца-сервера, — `PEER_CLOSED`, объект памяти
/// отпускается.
pub fn release(id: u32) {
    let Some(r) = get(id) else {
        return;
    };
    if r.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    // Без копий таблиц на стеке: в отладочной сборке они вместе занимали десятки КиБ стека
    // ядра (раздел 17.6).
    let (version, memobj, notifs, ends, addrs, eps, ports) = {
        let mut g = r.inner.lock();
        // Доставки, начатые до этого, теперь устарели (`Gone`), и сработавший позже срок —
        // тоже.
        let v = r.version.fetch_add(1, Ordering::AcqRel);
        if let Some(p) = g.poll.take() {
            unpoll(id, usize::from(p.core));
        }
        // Копии слотов — отложенно: разбор кольца бывает под блокировками CSpace и таблицы
        // объектов.
        for f in g.fixed.iter_mut().filter(|f| !f.cap.is_null()) {
            cap::defer_release(f.cap.obj);
            *f = Fixed::EMPTY;
        }
        (
            v,
            g.memobj,
            core::mem::take(&mut g.notifs),
            core::mem::take(&mut g.ends),
            core::mem::take(&mut g.addrs),
            core::mem::take(&mut g.eps),
            core::mem::take(&mut g.ports),
        )
    };
    // Записи сроков ждущих заявок — по одной, без блокировки кольца.
    loop {
        let t = r.inner.lock().pending.iter_mut().find_map(|p| {
            if p.req == 0 {
                None
            } else {
                p.timer.take().or_else(|| p.deadline.take())
            }
        });
        let Some(t) = t else {
            break;
        };
        drop_timer(id, t);
    }
    loop {
        let c = r
            .inner
            .lock()
            .waiters
            .take_claim(|t| wait::claim(t, wait::RING));
        let Some(mut c) = c else {
            break;
        };
        let submitted = submitted_of(c.tid());
        c.set_result(Error::PeerClosed.status(), &[submitted, 0]);
        wait::finish(c);
    }
    let sweep = |set: &[u64], cancel: fn(u32, u32, u32)| {
        for (w, word) in set.iter().enumerate() {
            let mut bits = *word;
            while bits != 0 {
                let on = w as u32 * 64 + bits.trailing_zeros();
                bits &= bits - 1;
                cancel(on, id, version);
            }
        }
    };
    sweep(&notifs, notify::cancel_ring);
    sweep(&ends, channel::cancel_ring);
    sweep(&addrs, waitaddr::cancel_ring);
    sweep(&eps, crate::ipc::cancel_ring);
    sweep(&ports, crate::port::cancel_ring);
    // Права ответа: ответа не будет — клиентам `PEER_CLOSED` (по одному, без блокировки
    // кольца).
    loop {
        let client = r
            .inner
            .lock()
            .replies
            .iter_mut()
            .find_map(|rp| rp.client.take());
        let Some(client) = client else {
            break;
        };
        crate::ipc::abandon_client(client);
    }
    // Страницы больше не видны ни одному пути (entries = 0) — теперь можно отпустить.
    r.inner.lock().reset();
    vm::release(memobj);
    // Владелец — до того, как слот снова станет свободным, квота — после (ADR 057).
    let quota = crate::pool::unbind(crate::pool::Kind::Ring, id);
    r.state.store(FREE, Ordering::Release);
    quota.finish();
}

/// `RING_ENTER` потоком `tid` процесса `pid`: подать до `to_submit` заявок и ждать, пока
/// в CQ не станет `min_complete` завершений (`timeout_ns` — 0 без таймаута). Вызывающий
/// держит ссылку на кольцо.
pub fn enter(
    id: u32,
    tid: u32,
    pid: u32,
    to_submit: u64,
    min_complete: u64,
    timeout_ns: u64,
) -> Result<Flow, Error> {
    let r = get(id).ok_or(Error::BadState)?;
    let cap = r.inner.lock().cq_cap();
    let need = u32::try_from(min_complete)
        .ok()
        .filter(|&n| n <= cap)
        .ok_or(Error::InvalidArgs)?;
    // В режиме опроса заявки подаёт опрос: вход только будит его (если уснул) и ждёт.
    let (polled, wake) = {
        let mut g = r.inner.lock();
        (g.poll.is_some(), g.wake_poll(true))
    };
    if let Some(core) = wake {
        ipi::post(core, Work::Poll, id);
    }
    let submitted = if polled || to_submit == 0 {
        0
    } else {
        submit(r, id, pid, to_submit, None)?
    };
    let mut g = r.inner.lock();
    let avail = g.cq_used();
    let values = [u64::from(submitted), u64::from(avail)];
    if avail >= need {
        return Ok(Flow::done(0, values, 2));
    }
    if let Some(t) = thread::get(tid) {
        // Порог и число поданных: итог (x0–x2) запишет тот, кто разбудит.
        t.wait_key.store(
            (u64::from(submitted) << 32) | u64::from(need),
            Ordering::Relaxed,
        );
    }
    let seq = wait::prepare(tid, wait::RING, id);
    if timeout_ns > 0 && !wait::arm_timeout(tid, seq, timeout_ns, on_timeout) {
        // Срок не взвести — не ждать вовсе; поданные заявки всё равно сообщаются.
        wait::cancel(tid);
        return Ok(Flow::done(Error::NoResources.status(), values, 2));
    }
    g.waiters.push_back(tid);
    drop(g);
    sched::block_current(tid);
    Ok(Flow::Blocked)
}

/// Подать заявки: каждая — копия, разбор, та же операция, что системный вызов, и
/// завершение в CQ (у ждущей — позже). Подача останавливается, когда заявок нет, в CQ не
/// осталось места под новое завершение, на барьере `DRAIN` или на ждущем звене. Итог заявки
/// кладётся в CQ под той же блокировкой, под которой берётся следующая. Исход придержанной
/// цепочки (откат или фиксация) — без блокировки кольца, до следующей заявки; подача,
/// кончившаяся посреди такой цепочки, её откатывает. За раз — не больше `to_submit` и не
/// больше мест в SQ, даже если SQ всё время пополняют (общее кольцо, ADR 042): ядро не
/// подаёт без предела с замаскированными прерываниями. Цепочку, придержанную на границе мест
/// SQ, подача дорабатывает (не больше `CHAIN` звеньев: дальше — `NO_RESOURCES`). `poll` —
/// подачу ведёт опрос этого ЦП-ядра: кольцо отвязали — подача кончается на границе заявки.
fn submit(r: &Ring, id: u32, pid: u32, to_submit: u64, poll: Option<usize>) -> Result<u32, Error> {
    let version = {
        let mut g = r.inner.lock();
        if g.submitting {
            return Err(Error::Busy);
        }
        g.submitting = true;
        g.poll_submit = poll.is_some();
        r.version.load(Ordering::Relaxed)
    };
    let core = percore::current_index();
    if let Some(c) = core {
        SUBMITTING[c].store(id + 1, Ordering::Relaxed);
    }
    let mut submitted = 0u32;
    let mut done: Option<Done> = None;
    let mut failure = None;
    let mut wake;
    loop {
        let (next, resolve) = {
            let mut g = r.inner.lock();
            let mut resolve = done.take().and_then(|d| g.finish(d));
            wake = !g.waiters.is_empty();
            let mut next = None;
            if resolve.is_none() {
                let detached = poll.is_some_and(|c| g.poll.map(|p| usize::from(p.core)) != Some(c));
                let room = u64::from(submitted) < to_submit
                    && (submitted < g.entries || g.holding);
                if room && g.cq_room() && !detached {
                    match g.peek() {
                        // Барьер или ждущее звено: заявка остаётся в SQ, подача кончается.
                        Ok(Some(words)) if !g.may_take((words[0] >> 16) as u16) => {}
                        Ok(Some(words)) => next = Some(g.take(words)),
                        Ok(None) => {}
                        Err(e) => failure = Some(e),
                    }
                }
                if next.is_none() && g.holding {
                    resolve = Some(g.stall());
                }
            }
            if next.is_none() && resolve.is_none() {
                g.submitting = false;
                g.poll_submit = false;
            }
            (next, resolve)
        };
        if let Some(res) = resolve {
            res.apply(r);
            crate::user::deferred_work();
            r.inner.lock().flush(res.rollback);
            continue;
        }
        let Some(taken) = next else {
            break;
        };
        submitted += 1;
        done = Some(execute(id, version, pid, &taken));
        // Отложенная работа операции — сразу, как после системного вызова.
        crate::user::deferred_work();
    }
    if let Some(c) = core {
        SUBMITTING[c].store(0, Ordering::Relaxed);
    }
    if wake {
        wake_waiters(r);
    }
    match failure {
        Some(e) if submitted == 0 => Err(e),
        _ => Ok(submitted),
    }
}

/// Исполнить заявку (без блокировки кольца).
fn execute(id: u32, version: u32, pid: u32, t: &Taken) -> Done {
    let words = &t.words;
    let flags = (words[0] >> 16) as u16;
    let deadline_us = (words[0] >> 32) as u32;
    let link = flags & abi::LINK != 0;
    let drain = flags & abi::DRAIN != 0;
    // Многократная заявка не кончается сама — барьер на ней ждал бы вечно.
    let conflict = drain && flags & abi::MULTISHOT != 0;
    let user_data = words[1];
    let origin = Origin {
        ring: id,
        version,
        req: 0,
        user_data,
    };
    let op = match (t.forced, Sqe::from_words(words)) {
        (Some(e), _) => Op::fail(e),
        (None, Some(sqe)) if flags & !abi::FLAGS == 0 && !conflict => {
            crate::user::ring_op(pid, origin, &sqe, t.may_wait)
        }
        _ => Op::fail(Error::InvalidArgs),
    };
    let outcome = match op {
        Op::Done(status, values) => Some((status, values)),
        Op::Wait(timeout_ns) => {
            // Заявка встала ждать (после своего `add`): ей — срок, свой или операции,
            // какой раньше.
            let ns = match (u64::from(deadline_us) * 1000, timeout_ns) {
                (0, t) | (t, 0) => t,
                (a, b) => a.min(b),
            };
            if ns != 0 {
                arm_deadline(id, version, ns);
            }
            None
        }
    };
    Done {
        user_data,
        link,
        drain,
        pos: t.pos,
        outcome,
    }
}

/// Сколько завершений ждёт поток.
fn need_of(t: u32) -> u32 {
    thread::get(t).map_or(0, |t| t.wait_key.load(Ordering::Relaxed) as u32)
}

/// Заявок, поданных входом ждущего потока `t` (старшая половина `Tcb::wait_key`).
fn submitted_of(t: u32) -> u64 {
    thread::get(t).map_or(0, |t| t.wait_key.load(Ordering::Relaxed) >> 32)
}

/// Разбудить потоки, дождавшиеся своего числа завершений.
fn wake_waiters(r: &Ring) {
    loop {
        let woken = {
            let mut g = r.inner.lock();
            let avail = g.cq_used();
            g.waiters
                .take_claim(|t| {
                    if need_of(t) <= avail {
                        wait::claim(t, wait::RING)
                    } else {
                        None
                    }
                })
                .map(|c| (c, avail))
        };
        let Some((mut c, avail)) = woken else {
            return;
        };
        let submitted = submitted_of(c.tid());
        c.set_result(0, &[submitted, u64::from(avail)]);
        wait::finish(c);
    }
}

fn on_timeout(timer: TimerId, arg: u64) {
    let (tid, seq) = (arg as u32, (arg >> 32) as u32);
    wait::timeout_fired(tid, timer);
    let Some(t) = thread::get(tid) else {
        return;
    };
    let Some(mut c) = wait::claim_link(wait::Link::new(tid, seq), wait::RING) else {
        return;
    };
    let avail = TABLE
        .get(t.blocked_on.load(Ordering::Relaxed) as usize)
        .map_or(0, |r| {
            let mut g = r.inner.lock();
            g.waiters.remove(tid);
            g.cq_used()
        });
    let submitted = submitted_of(tid);
    c.set_result(Error::TimedOut.status(), &[submitted, u64::from(avail)]);
    wait::finish(c);
}

/// Завести ждущую заявку из подаваемой `base`: номер — в ответе. Место в CQ под её
/// завершение уже проверено подачей.
/// Заявка без группы буферов.
const NO_GROUP: (u8, Ident) = (0, Ident::NONE);

fn add(
    base: Origin,
    wait: Wait,
    on: u32,
    (group, group_owner): (u8, Ident),
    multishot: bool,
) -> Result<Origin, Error> {
    let r = get(base.ring).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    if r.version.load(Ordering::Relaxed) != base.version {
        return Err(Error::BadState);
    }
    let i = g
        .pending
        .iter()
        .position(|p| p.req == 0)
        .ok_or(Error::NoResources)?;
    let next = |r: u32| match r.wrapping_add(1) & REQ_MASK {
        0 | REQ_MASK => 1,
        r => r,
    };
    let mut req = next(g.next_req);
    while g.find(req).is_some() {
        req = next(req);
    }
    g.next_req = req;
    g.pending[i] = Pending {
        req,
        user_data: base.user_data,
        multishot,
        wait,
        on,
        timer: None,
        deadline: None,
        group,
        group_owner,
        busy: false,
        cancelled: false,
        link: g.exec_link.then_some(g.exec_pos),
        buffer: None,
    };
    g.npending += 1;
    g.mark(wait, on);
    Ok(Origin { req, ..base })
}

/// Убрать заявку, так и не вставшую ждать (объект отказал): завершения она не даёт —
/// ошибку получит подача.
fn discard(o: Origin) {
    if let Some(r) = get(o.ring) {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Relaxed) == o.version
            && let Some(i) = g.find(o.req)
        {
            g.remove(i);
        }
    }
}

/// `RING_REGISTER`: положить в слот `slot` копию capability `cap` процесса `pid` (её ссылку
/// на объект вызывающий уже учёл) или очистить слот (`None`). Прежняя копия отпускается
/// отложенно — под блокировкой кольца объекты не освобождают. Пока идёт подача — `BUSY`:
/// операции подачи берут объекты слотов, не удерживая их. При ошибке ссылку `cap`
/// отпускает вызывающий.
pub fn register(id: u32, pid: u32, slot: usize, cap: Option<Cap>) -> Result<(), Error> {
    let r = get(id).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    if g.entries == 0 {
        return Err(Error::BadState);
    }
    if g.submitting {
        return Err(Error::Busy);
    }
    let f = g.fixed.get_mut(slot).ok_or(Error::InvalidArgs)?;
    let owner = Ident::of(pid);
    // Слот другого, ещё живого процесса общего кольца не трогать (ADR 042); слот ушедшего
    // процесса свободен для любого.
    if !f.cap.is_null() && f.owner != owner && f.owner.current() {
        return Err(Error::AccessDenied);
    }
    let old = core::mem::replace(f, cap.map_or(Fixed::EMPTY, |cap| Fixed { cap, owner }));
    if !old.cap.is_null() {
        cap::defer_release(old.cap.obj);
    }
    Ok(())
}

/// Контейнеры (концы каналов; колец в слотах не бывает) в слотах кольца `id` — каждый в
/// `f` (под блокировкой кольца: `f` блокировок не берёт).
pub fn nested(id: u32, mut f: impl FnMut(ObjRef)) {
    if let Some(r) = get(id) {
        let g = r.inner.lock();
        for s in g
            .fixed
            .iter()
            .filter(|s| nest::is_container(s.cap.obj.kind))
        {
            f(s.cap.obj);
        }
    }
}

/// Копия capability из слота `slot` кольца, чью подачу ведёт это ЦП-ядро, для операции
/// процесса `pid`: тип, права и цепочка отзыва сверяются, как у поиска в CSpace (отозванная
/// копия уходит из слота). Объект не удерживается — см. описание модуля. Вне подачи, пустой
/// слот, чужой процесс — `INVALID_HANDLE`.
pub fn fixed(pid: u32, slot: u64, kind: ObjKind, need: Rights) -> Result<Granted, Error> {
    let invalid = || cap::to_abi(CapError::InvalidHandle);
    let id = percore::current_index()
        .and_then(|c| SUBMITTING[c].load(Ordering::Relaxed).checked_sub(1))
        .ok_or_else(invalid)?;
    let slot = usize::try_from(slot)
        .ok()
        .filter(|&s| s < FIXED_MAX)
        .ok_or_else(invalid)?;
    let r = get(id).ok_or_else(invalid)?;
    let me = Ident::of(pid);
    {
        let g = r.inner.lock();
        let f = &g.fixed[slot];
        if f.cap.is_null() || f.owner != me {
            return Err(invalid());
        }
        if f.cap.chain.is_empty() {
            return granted(&f.cap, kind, need);
        }
    }
    // Цепочка отзыва: эпохи отзывателей — в таблице объектов (порядок: она, затем кольцо).
    let objs = cap::OBJECTS.lock();
    let mut g = r.inner.lock();
    let f = g.fixed[slot];
    if f.cap.is_null() || f.owner != me {
        return Err(invalid());
    }
    let alive = f
        .cap
        .chain
        .links()
        .iter()
        .all(|l| objs.revoker_epoch(l.revoker) == Some(l.epoch));
    if !alive {
        g.fixed[slot] = Fixed::EMPTY;
        cap::defer_release(f.cap.obj);
        return Err(cap::to_abi(CapError::Revoked));
    }
    granted(&f.cap, kind, need)
}

/// Дескриптор из результата звена (`abi::RESULT`) для операции подачи, которую ведёт это
/// ЦП-ядро: звено этой же цепочки, исполненное раньше текущего (`abi::result`). Иначе —
/// `INVALID_HANDLE`. Проверку самого дескриптора делает вызывающий, как у любого другого.
pub fn result(v: u64) -> Result<u64, Error> {
    let invalid = || cap::to_abi(CapError::InvalidHandle);
    let index = v & !abi::RESULT;
    let link = index >> 1;
    if link >= u64::from(abi::CHAIN_MAX) {
        return Err(invalid());
    }
    let id = percore::current_index()
        .and_then(|c| SUBMITTING[c].load(Ordering::Relaxed).checked_sub(1))
        .ok_or_else(invalid)?;
    let r = get(id).ok_or_else(invalid)?;
    let g = r.inner.lock();
    if link >= u64::from(g.exec_pos) {
        return Err(invalid());
    }
    Ok(g.results[link as usize][(index & 1) as usize])
}

/// Тип и права копии — в порядке поиска в CSpace (`CSpace::lookup`).
fn granted(cap: &Cap, kind: ObjKind, need: Rights) -> Result<Granted, Error> {
    if cap.obj.kind != kind {
        return Err(cap::to_abi(CapError::WrongType));
    }
    if !cap.rights.contains(need) {
        return Err(cap::to_abi(CapError::AccessDenied));
    }
    Ok(cap.granted())
}

/// `NOTIFY_WAIT` из кольца: заявка встаёт ждать уведомление `n` (биты, уже ждущие там, —
/// сразу завершением). `Ok` — заявка принята, её завершения положит доставка.
pub fn arm_notify(base: Origin, n: u32, multishot: bool) -> Result<(), Error> {
    let o = add(base, Wait::Notify, n, NO_GROUP, multishot)?;
    let r = notify::arm_ring(n, o);
    if r.is_err() {
        discard(o);
    }
    r
}

/// `PORT_WAIT` из кольца: заявка ждёт пакет порта `port` (`MULTISHOT` — пакет на
/// завершение); пакеты, уже ждущие, — сразу.
pub fn arm_port(base: Origin, port: u32, multishot: bool) -> Result<(), Error> {
    let o = add(base, Wait::Port, port, NO_GROUP, multishot)?;
    let r = crate::port::arm_ring(port, o);
    if r.is_err() {
        discard(o);
    }
    r
}

/// `CLOCK_SLEEP` из кольца: заявка ждёт `ns` наносекунд; срок — таймер этого ЦП-ядра, по
/// нему — завершение 0. Квота таймеров ЦП-ядра исчерпана — `NO_RESOURCES`.
pub fn arm_sleep(base: Origin, ns: u64) -> Result<(), Error> {
    let core = percore::current_index().ok_or(Error::Internal)?;
    let o = add(base, Wait::Sleep, 0, NO_GROUP, false)?;
    let Some(tm) = timer::add_class(timer::Class::User, ns, ns / 64, 0, on_sleep, sleep_arg(o))
    else {
        discard(o);
        return Err(Error::NoResources);
    };
    SLEEP_TIMERS.fetch_add(1, Ordering::Relaxed);
    // Запомнить запись, чтобы отмена и разбор кольца её сняли. Сработать раньше она не
    // может: IRQ этого ЦП-ядра замаскированы до выхода из вызова. Заявку успели отменить —
    // запись снимается сразу (своё ЦП-ядро).
    let recorded = get(o.ring).is_some_and(|r| {
        let mut g = r.inner.lock();
        match g.find(o.req) {
            Some(i) if r.version.load(Ordering::Relaxed) == o.version => {
                g.pending[i].timer = Some((core as u16, tm));
                true
            }
            _ => false,
        }
    });
    if !recorded && timer::cancel(tm) {
        SLEEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
    }
    Ok(())
}

/// Записей сроков (сон и сроки заявок) во всех очередях таймеров — для сверки при выключении: отменённые и
/// разобранные сроки не должны оставаться в очередях.
static SLEEP_TIMERS: AtomicU32 = AtomicU32::new(0);

pub fn sleep_timers() -> u32 {
    SLEEP_TIMERS.load(Ordering::Relaxed)
}

/// Кольца, которые опрашивает каждое ЦП-ядро (бит — номер кольца; меняется под блокировкой
/// кольца вместе с `Inner::poll`).
static POLL_SET: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];

fn unpoll(id: u32, core: usize) {
    if let Some(set) = POLL_SET.get(core) {
        set.fetch_and(!(1u64 << id), Ordering::Release);
    }
}

/// ЦП-ядро опрашивает кольца: новых потоков на него не размещают.
pub fn polling(core: usize) -> bool {
    POLL_SET
        .get(core)
        .is_some_and(|s| s.load(Ordering::Relaxed) != 0)
}

/// Колец в режиме опроса — для сверки при выключении.
pub fn polled() -> u32 {
    POLL_SET
        .iter()
        .map(|s| s.load(Ordering::Relaxed).count_ones())
        .sum()
}

/// `RING_POLL`: кольцо `id` опрашивает ЦП-ядро `core` от имени процесса `pid` (`idle_ns` без
/// заявок до сна) или выходит из режима (`None`). ЦП-ядро проверил вызывающий.
pub fn set_poll(id: u32, pid: u32, target: Option<(usize, u64)>) -> Result<(), Error> {
    let r = get(id).ok_or(Error::BadState)?;
    let (wake, busy) = {
        let mut g = r.inner.lock();
        if g.entries == 0 {
            return Err(Error::BadState);
        }
        if let Some(old) = g.poll.take() {
            unpoll(id, usize::from(old.core));
        }
        let busy = g.submitting && g.poll_submit;
        g.word(abi::SQ_FLAGS)
            .fetch_and(!abi::NEED_WAKEUP, Ordering::Release);
        let wake = target.map(|(core, idle_ns)| {
            g.poll = Some(Poll {
                core: core as u16,
                owner: Ident::of(pid),
                idle: timer::clock().ticks(idle_ns),
                last: arch::counter(),
                asleep: false,
            });
            if let Some(set) = POLL_SET.get(core) {
                set.fetch_or(1u64 << id, Ordering::Release);
            }
            core
        });
        (wake, busy)
    };
    // Прежний опрос дорабатывает подачу: после выхода из режима подаёт только вход. Она
    // кончится на границе заявки (опрос видит, что кольцо отвязано), а операции кольца не
    // ждут. Сам опрос сюда не попадает: `RING_POLL` в кольце — `NOT_SUPPORTED`.
    if busy {
        while {
            let g = r.inner.lock();
            g.submitting && g.poll_submit
        } {
            core::hint::spin_loop();
        }
    }
    if let Some(core) = wake {
        ipi::post(core, Work::Poll, id);
    }
    Ok(())
}

/// Опрос колец ЦП-ядром `core` — из цикла простоя, при замаскированных IRQ. `true` — опрос
/// занят (подал заявки или ещё не выждал срок до сна): WFI не нужен.
pub fn poll(core: usize) -> bool {
    let mut set = POLL_SET.get(core).map_or(0, |s| s.load(Ordering::Acquire));
    let mut busy = false;
    while set != 0 {
        let id = set.trailing_zeros();
        set &= set - 1;
        busy |= poll_ring(id, core);
    }
    busy
}

/// Ссылка на ещё живое кольцо: последнюю (разбор уже идёт) не воскрешает. Цикл CAS, а не
/// `fetch_update` (устарел в rustc 1.99) или `try_update` (стабилен с 1.95, моложе
/// rust-version 1.88).
fn try_retain(r: &Ring) -> bool {
    let mut n = r.refs.load(Ordering::Relaxed);
    while n > 0 {
        match r
            .refs
            .compare_exchange_weak(n, n + 1, Ordering::Acquire, Ordering::Relaxed)
        {
            Ok(_) => return true,
            Err(cur) => n = cur,
        }
    }
    false
}

/// Шаг опроса кольца `id`: подать всё, что подача может взять. Подать нечего (SQ пуст,
/// барьер `DRAIN`, нет места в CQ) дольше срока — уснуть: выставить `NEED_WAKEUP` и
/// проверить ещё раз (программа могла подать заявку, не увидев флага: пара — барьер в
/// `aid_sys::Ring::need_wakeup`). Всё это — под блокировкой кольца, под которой и
/// завершение ждущей заявки снимает барьер: оно либо видно здесь, либо будит уснувшего
/// (`wake_poll`). Проход ограничен местами SQ (`submit`), даже если SQ всё время пополняют:
/// адресное пространство владельца закреплено только на проход (разбор его ждёт), а между
/// проходами цикл простоя открывает окно для прерываний. `true` — опрос занят.
fn poll_ring(id: u32, core: usize) -> bool {
    let Some(r) = get(id) else {
        return false;
    };
    let (version, owner) = {
        let mut g = r.inner.lock();
        let Some(p) = g.poll.filter(|p| usize::from(p.core) == core && !p.asleep) else {
            return false;
        };
        if !g.can_take() {
            if arch::counter().saturating_sub(p.last) < p.idle {
                return true;
            }
            g.word(abi::SQ_FLAGS)
                .fetch_or(abi::NEED_WAKEUP, Ordering::SeqCst);
            core::sync::atomic::fence(Ordering::SeqCst);
            if !g.can_take() {
                if let Some(p) = g.poll.as_mut() {
                    p.asleep = true;
                }
                return false;
            }
            g.word(abi::SQ_FLAGS)
                .fetch_and(!abi::NEED_WAKEUP, Ordering::Release);
        }
        (r.version.load(Ordering::Relaxed), p.owner)
    };
    // Подача — как у `RING_ENTER`: со ссылкой на кольцо (то же поколение) и с закреплённым
    // адресным пространством процесса, от чьего имени идут операции.
    if !try_retain(r) {
        return false;
    }
    if r.version.load(Ordering::Acquire) == version {
        if owner.pin_aspace() {
            let took = submit(r, id, owner.pid, u64::MAX, Some(core)).unwrap_or(0);
            process::unpin_aspace(owner.pid);
            if took != 0
                && let Some(p) = r.inner.lock().poll.as_mut()
            {
                p.last = arch::counter();
            }
        } else {
            // Процесс разбирается (или его номер уже у другого) — опрос от его имени кончен.
            let _ = set_poll(id, owner.pid, None);
        }
    }
    release(id);
    true
}

/// Аргумент таймера срока: кольцо (6 бит), младшие 26 бит поколения, номер заявки.
const VERSION_BITS: u32 = (1 << 26) - 1;
const _: () = assert!(MAX_RINGS <= 64);

fn sleep_arg(o: Origin) -> u64 {
    (u64::from(o.ring) << 58) | (u64::from(o.version & VERSION_BITS) << 32) | u64::from(o.req)
}

/// Кольцо, младшие биты поколения и номер заявки из аргумента таймера.
fn sleep_of(arg: u64) -> (u32, u32, u32) {
    (
        (arg >> 58) as u32,
        (arg >> 32) as u32 & VERSION_BITS,
        arg as u32,
    )
}

/// Срок заявки вышел: завершение 0, если это всё ещё та заявка.
fn on_sleep(_: TimerId, arg: u64) {
    // Запись вынута из очереди, чья бы заявка это ни была.
    SLEEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
    let (ring, version, req) = sleep_of(arg);
    let Some(r) = get(ring) else {
        return;
    };
    let wake = {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) & VERSION_BITS != version {
            return;
        }
        let Some(i) = g.find(req).filter(|&i| g.pending[i].wait == Wait::Sleep) else {
            return;
        };
        let p = g.pending[i];
        g.post(&Cqe {
            user_data: p.user_data,
            status: 0,
            flags: 0,
            values: [0, 0],
        });
        g.retire(i, 0, [0, 0]);
        (p.deadline, !g.waiters.is_empty(), g.wake_poll(false))
    };
    let (deadline, wake, poke) = wake;
    if wake {
        wake_waiters(r);
    }
    if let Some(core) = poke {
        ipi::post(core, Work::Poll, ring);
    }
    if let Some(t) = deadline {
        drop_timer(ring, t);
    }
}

/// Срок заявки, только что вставшей ждать в подаче (её номер — `next_req`: подача у кольца
/// одна), через `ns`: таймер этого ЦП-ядра, по нему — последнее завершение `TIMED_OUT`.
/// Таймер не взвести — заявка кончается `NO_RESOURCES`, а не ждёт без срока.
fn arm_deadline(id: u32, version: u32, ns: u64) {
    let Some(r) = get(id) else {
        return;
    };
    let req = {
        let g = r.inner.lock();
        match g.find(g.next_req) {
            Some(i) if r.version.load(Ordering::Relaxed) == version => g.pending[i].req,
            // Уже завершилась (сигнал или сообщение были) — срок не нужен.
            _ => return,
        }
    };
    let o = Origin {
        ring: id,
        version,
        req,
        user_data: 0,
    };
    let armed = percore::current_index().zip(timer::add_class(
        timer::Class::User,
        ns,
        ns / 64,
        0,
        on_deadline,
        sleep_arg(o),
    ));
    let Some((core, tm)) = armed else {
        expire(id, version, req, Error::NoResources, false);
        return;
    };
    SLEEP_TIMERS.fetch_add(1, Ordering::Relaxed);
    // Сработать раньше записи таймер не может: IRQ этого ЦП-ядра замаскированы до выхода
    // из вызова. Заявка успела завершиться — запись снимается сразу (своё ЦП-ядро).
    let recorded = {
        let mut g = r.inner.lock();
        match g.find(req) {
            Some(i) if r.version.load(Ordering::Relaxed) == version => {
                g.pending[i].deadline = Some((core as u16, tm));
                true
            }
            _ => false,
        }
    };
    if !recorded && timer::cancel(tm) {
        SLEEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Срок заявки вышел: последнее завершение `TIMED_OUT`, если это всё ещё та заявка.
fn on_deadline(_: TimerId, arg: u64) {
    // Запись вынута из очереди, чья бы заявка это ни была.
    SLEEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
    let (ring, version, req) = sleep_of(arg);
    expire(ring, version, req, Error::TimedOut, true);
}

/// Заявка `req` кольца `ring` (поколение — младшие биты `version`) кончается ошибкой `e`:
/// как отмена — последнее завершение, снятие с объекта и таймеров. Доставляемая сейчас
/// заявка получит своё завершение без `MORE`. `fired` — запись срока уже вынута из очереди.
fn expire(ring: u32, version: u32, req: u32, e: Error, fired: bool) {
    let Some(r) = get(ring) else {
        return;
    };
    let (p, full, wake, poke) = {
        let mut g = r.inner.lock();
        let full = r.version.load(Ordering::Acquire);
        if full & VERSION_BITS != version & VERSION_BITS {
            return;
        }
        let Some(i) = g.find(req) else {
            return;
        };
        if fired {
            // Номер записи могут занять другие таймеры: снимать её больше нельзя.
            g.pending[i].deadline = None;
        }
        let p = g.pending[i];
        if p.busy {
            g.pending[i].cancelled = true;
            return;
        }
        g.post(&Cqe {
            user_data: p.user_data,
            status: e.status() as i32,
            flags: 0,
            values: [0, 0],
        });
        g.retire(i, e.status() as i32, [0, 0]);
        (p, full, !g.waiters.is_empty(), g.wake_poll(false))
    };
    if wake {
        wake_waiters(r);
    }
    if let Some(core) = poke {
        ipi::post(core, Work::Poll, ring);
    }
    // С объекта и из очередей таймеров — уже без блокировки кольца.
    let o = Origin {
        ring,
        version: full,
        req,
        user_data: p.user_data,
    };
    unwait(p.wait, p.on, o);
    for t in [p.timer, p.deadline].into_iter().flatten() {
        drop_timer(ring, t);
    }
}

/// Снять запись таймера срока: на своём ЦП-ядре — сразу, на чужом — просьбой подмести его
/// очередь. Без этого отменённые долгие сроки копились бы в очереди таймеров и съели квоту
/// программ на этом ЦП-ядре.
fn drop_timer(ring: u32, (core, tm): (u16, TimerId)) {
    if percore::current_index() == Some(usize::from(core)) {
        if timer::cancel(tm) {
            SLEEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
        }
    } else {
        ipi::post(usize::from(core), Work::RingSweep, ring);
    }
}

/// Просьба с другого ЦП-ядра: убрать из очереди этого ЦП-ядра записи сроков кольца `id`,
/// чьих заявок больше нет (отменены, кольцо разобрано).
pub fn sweep_timers(id: u32) {
    let n = timer::cancel_where(|&(callback, arg)| {
        let sleep = core::ptr::fn_addr_eq(callback, on_sleep as timer::Callback);
        let deadline = core::ptr::fn_addr_eq(callback, on_deadline as timer::Callback);
        (sleep || deadline) && sleep_of(arg).0 == id && !timer_alive(arg, deadline)
    });
    SLEEP_TIMERS.fetch_sub(n as u32, Ordering::Relaxed);
}

/// Заявка из аргумента таймера всё ещё ждёт этого таймера: сна или срока (`deadline`).
fn timer_alive(arg: u64, deadline: bool) -> bool {
    let (ring, version, req) = sleep_of(arg);
    get(ring).is_some_and(|r| {
        let g = r.inner.lock();
        r.version.load(Ordering::Acquire) & VERSION_BITS == version
            && g.find(req).is_some_and(|i| {
                let p = &g.pending[i];
                if deadline {
                    p.deadline.is_some()
                } else {
                    p.wait == Wait::Sleep
                }
            })
    })
}

/// `WAIT_ADDR` из кольца: заявка ждёт на `addr` процесса `pid`, пока там `expected`;
/// завершение 0 кладёт `WAKE_ADDR`. Значение другое — `WOULD_BLOCK` сразу, как у вызова.
pub fn arm_addr(base: Origin, pid: u32, addr: u64, expected: u32) -> Result<(), Error> {
    let o = add(
        base,
        Wait::Addr,
        waitaddr::bucket_of(pid, addr),
        NO_GROUP,
        false,
    )?;
    let r = waitaddr::arm_ring(pid, addr, expected, o);
    if r.is_err() {
        discard(o);
    }
    r
}

/// Ждущее однократное `CHANNEL_READ` из кольца: сообщение конца `end` ляжет туда же, куда у
/// вызова, — в буфер и массив дескрипторов `args` процесса `pid`; сообщения, уже ждущие в
/// очереди, — сразу.
pub fn arm_channel_once(
    base: Origin,
    end: u32,
    args: channel::ReadArgs,
    pid: u32,
) -> Result<(), Error> {
    let o = add(base, Wait::Channel, end, NO_GROUP, false)?;
    let r = channel::arm_ring(end, o, Some((args, Ident::of(pid))));
    if r.is_err() {
        discard(o);
    }
    r
}

/// Начать доставку ждущей заявке `o`, данные которой лягут в память программы до
/// завершения: пока доставка идёт, отмена откладывается до `deliver` — так данные и
/// capabilities, уже видимые программе, всегда объявлены завершением. `false` — заявки
/// уже нет.
pub fn begin(o: Origin) -> bool {
    let Some(r) = get(o.ring) else {
        return false;
    };
    let mut g = r.inner.lock();
    if r.version.load(Ordering::Acquire) != o.version {
        return false;
    }
    match g.find(o.req) {
        Some(i) => {
            g.pending[i].busy = true;
            true
        }
        None => false,
    }
}

/// Многократное `CHANNEL_READ` из кольца: сообщения конца `end` — в буферы группы
/// `group` процесса `pid`.
pub fn arm_channel(base: Origin, end: u32, group: u64, pid: u32) -> Result<(), Error> {
    let group = u8::try_from(group)
        .ok()
        .filter(|&g| usize::from(g) < GROUPS)
        .ok_or(Error::InvalidArgs)?;
    {
        let r = get(base.ring).ok_or(Error::BadState)?;
        let g = r.inner.lock();
        let grp = g.groups[usize::from(group)];
        // Буферы — в памяти того, кто читает: туда же уйдут и capabilities сообщений.
        if grp.count == 0 || grp.owner != Ident::of(pid) {
            return Err(Error::BadState);
        }
    }
    let o = add(base, Wait::Channel, end, (group, Ident::of(pid)), true)?;
    let r = channel::arm_ring(end, o, None);
    if r.is_err() {
        discard(o);
    }
    r
}

/// Завершение ждущей заявке `o`. Многократной — с флагом `MORE`, если она жива, статус не
/// ошибка и в CQ есть место и под это завершение, и под следующее; иначе это завершение —
/// последнее.
pub fn deliver(o: Origin, status: i32, flags: u32, values: [u64; 2]) -> Outcome {
    let Some(r) = get(o.ring) else {
        return Outcome::Gone;
    };
    let (outcome, wake, deadline, poke) = {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) != o.version {
            return Outcome::Gone;
        }
        let Some(i) = g.find(o.req) else {
            return Outcome::Gone;
        };
        let p = g.pending[i];
        // Место под следующее завершение — уже за вычетом этого (оно займёт резерв).
        let more = p.multishot && status >= 0 && !p.cancelled && g.cq_room();
        g.pending[i].busy = false;
        let flags = if more {
            flags | abi::MORE
        } else {
            flags & !abi::MORE
        };
        g.post(&Cqe {
            user_data: p.user_data,
            status,
            flags,
            values,
        });
        // Буфер под ответ ушёл к программе вместе с завершением.
        if flags & abi::BUFFER != 0 {
            g.pending[i].buffer = None;
        }
        if !more {
            g.retire(i, status, values);
        }
        let outcome = if more { Outcome::Rearm } else { Outcome::Done };
        // Ждущая заявка кончилась: уснувший опрос — будить, если в SQ что-то осталось
        // (например, за барьером `DRAIN`).
        let poke = if more { None } else { g.wake_poll(false) };
        (
            outcome,
            !g.waiters.is_empty(),
            p.deadline.filter(|_| !more),
            poke,
        )
    };
    if wake {
        wake_waiters(r);
    }
    if let Some(core) = poke {
        ipi::post(core, Work::Poll, o.ring);
    }
    // Последнее завершение — срок больше не нужен.
    if let Some(t) = deadline {
        drop_timer(o.ring, t);
    }
    outcome
}

/// Заявка `o` кончается ошибкой `e` (объект закрыт, ожидание не поставить).
pub fn end(o: Origin, e: Error) -> Outcome {
    deliver(o, e.status() as i32, 0, [0, 0])
}

/// Свободный буфер группы заявки `o`, забранный для доставки. На время доставки заявка
/// помечена: отмена её не снимет, а отложит до `deliver`.
pub fn take_buffer(o: Origin) -> Result<Buffer, NoBuffer> {
    let r = get(o.ring).ok_or(NoBuffer::Gone)?;
    let mut g = r.inner.lock();
    if r.version.load(Ordering::Acquire) != o.version {
        return Err(NoBuffer::Gone);
    }
    let i = g.find(o.req).ok_or(NoBuffer::Gone)?;
    let (group, owner) = (usize::from(g.pending[i].group), g.pending[i].group_owner);
    let grp = &mut g.groups[group];
    // Группу сняли (или её завёл уже другой процесс): буферы чужие — заявке некуда класть.
    if grp.count == 0 || grp.owner != owner {
        return Err(NoBuffer::Fail(Error::BadState));
    }
    if grp.free == 0 {
        return Err(NoBuffer::Fail(Error::NoResources));
    }
    let slot = grp.free.trailing_zeros();
    grp.free &= !(1u64 << slot);
    let buffer = Buffer {
        slot,
        va: grp.base + u64::from(slot) * grp.size,
        size: grp.size,
        owner: grp.owner,
    };
    g.pending[i].busy = true;
    Ok(buffer)
}

/// Доставка в буфер не удалась, пока данные ещё не видны программе: буфер — обратно в
/// группу, заявка кончается завершением `e` (с `values`), а отменённая во время доставки
/// — `CANCELLED`.
pub fn fail_buffer(o: Origin, slot: u32, e: Error, values: [u64; 2]) {
    let Some(r) = get(o.ring) else {
        return;
    };
    let cancelled = {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) != o.version {
            return;
        }
        let Some(i) = g.find(o.req) else {
            return;
        };
        let p = g.pending[i];
        // Буфер под ответ возвращается здесь — не второй раз при снятии заявки.
        if p.buffer == Some(slot) {
            g.pending[i].buffer = None;
        }
        let grp = &mut g.groups[usize::from(p.group)];
        if slot < grp.count {
            grp.free |= 1u64 << slot;
        }
        g.pending[i].busy = false;
        p.cancelled
    };
    if cancelled {
        deliver(o, Error::Cancelled.status() as i32, 0, [0, 0]);
    } else {
        deliver(o, e.status() as i32, 0, values);
    }
}

/// `RING_CANCEL`: отменить ждущие заявки кольца `id` с меткой `user_data`. Каждая получает
/// последнее завершение `CANCELLED`; доставляемая сейчас — своё завершение, без `MORE`.
pub fn cancel(id: u32, user_data: u64) -> Result<u64, Error> {
    let r = get(id).ok_or(Error::BadState)?;
    let mut gone = [(Wait::Notify, 0u32, Origin::NONE, None, None); PENDING_MAX];
    let mut n = 0;
    let mut count = 0u64;
    let wake = {
        let mut g = r.inner.lock();
        let version = r.version.load(Ordering::Relaxed);
        for i in 0..PENDING_MAX {
            let p = g.pending[i];
            if p.req == 0 || p.user_data != user_data {
                continue;
            }
            count += 1;
            if p.busy {
                g.pending[i].cancelled = true;
                continue;
            }
            g.post(&Cqe {
                user_data,
                status: Error::Cancelled.status() as i32,
                flags: 0,
                values: [0, 0],
            });
            g.retire(i, Error::Cancelled.status() as i32, [0, 0]);
            gone[n] = (
                p.wait,
                p.on,
                Origin {
                    ring: id,
                    version,
                    req: p.req,
                    user_data,
                },
                p.timer,
                p.deadline,
            );
            n += 1;
        }
        (!g.waiters.is_empty(), g.wake_poll(false))
    };
    let (wake, poke) = wake;
    if wake {
        wake_waiters(r);
    }
    if let Some(core) = poke {
        ipi::post(core, Work::Poll, id);
    }
    // Снять с объектов и из очередей таймеров уже без блокировки кольца (их блокировки с
    // ней не вкладываются).
    for &(wait, on, o, timer, deadline) in &gone[..n] {
        unwait(wait, on, o);
        for t in [timer, deadline].into_iter().flatten() {
            drop_timer(id, t);
        }
    }
    Ok(count)
}

/// `RING_BUFFERS`: группа `group` из `count` буферов по `size` байт с адреса `base` в
/// памяти процесса `pid` (`count` = 0 — снять группу).
pub fn set_buffers(
    id: u32,
    pid: u32,
    group: u64,
    base: u64,
    size: u64,
    count: u64,
) -> Result<(), Error> {
    let group = usize::try_from(group)
        .ok()
        .filter(|&g| g < GROUPS)
        .ok_or(Error::InvalidArgs)?;
    if count > abi::GROUP_SLOTS {
        return Err(Error::InvalidArgs);
    }
    if count > 0 {
        let top = 1u64 << mm::state().va_bits;
        let fits = size
            .checked_mul(count)
            .and_then(|len| base.checked_add(len))
            .is_some_and(|end| end <= top);
        if size < abi::BUF_DATA || !size.is_multiple_of(8) || !base.is_multiple_of(8) || !fits {
            return Err(Error::InvalidArgs);
        }
    }
    let r = get(id).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    let grp = &mut g.groups[group];
    // Заведённую группу меняет только её владелец (ADR 042): кольцо бывает общим, а буферы и
    // capabilities сообщений уходят владельцу группы.
    if grp.count != 0 && grp.owner != Ident::of(pid) {
        return Err(Error::AccessDenied);
    }
    if grp.free != grp.all() {
        return Err(Error::Busy);
    }
    *grp = Group {
        owner: Ident::of(pid),
        base,
        size,
        count: count as u32,
        free: 0,
    };
    grp.free = grp.all();
    Ok(())
}

/// `RING_BUF_RETURN`: буферы группы `group` с маской `mask` снова свободны. Только владелец
/// группы (процесс `pid`): иначе ядро писало бы в буферы, которые владелец ещё читает.
pub fn return_buffers(id: u32, pid: u32, group: u64, mask: u64) -> Result<(), Error> {
    let group = usize::try_from(group)
        .ok()
        .filter(|&g| g < GROUPS)
        .ok_or(Error::InvalidArgs)?;
    let r = get(id).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    let grp = &mut g.groups[group];
    if grp.count == 0 {
        return Err(Error::BadState);
    }
    if grp.owner != Ident::of(pid) {
        return Err(Error::AccessDenied);
    }
    grp.free |= mask & grp.all();
    Ok(())
}

/// Группа `group` кольца годится для сообщений IPC процесса `pid`: есть, в его памяти, буфер
/// вмещает сообщение (`abi::MSG_BUF_BYTES`).
fn msg_group(g: &Inner, group: u64, pid: u32) -> Result<u8, Error> {
    let gi = u8::try_from(group)
        .ok()
        .filter(|&gi| usize::from(gi) < GROUPS)
        .ok_or(Error::InvalidArgs)?;
    let grp = &g.groups[usize::from(gi)];
    if grp.count == 0 || grp.owner != Ident::of(pid) {
        return Err(Error::BadState);
    }
    if grp.size < abi::MSG_BUF_BYTES {
        return Err(Error::BufferTooSmall);
    }
    Ok(gi)
}

/// `IPC_SEND` и `IPC_CALL` из кольца процесса `pid`: заявка — отправитель точки входа `ep`
/// с копией сообщения и бэджем своей capability (capabilities сообщения — в CSpace `pid`).
/// `reply` — ждать ответа (`IPC_CALL`): группа буферов процесса `pid`, буфер под ответ
/// берётся сразу — нет свободного, `NO_RESOURCES`. Завершение `IPC_SEND` — когда сообщение
/// взял получатель; `IPC_CALL` — ответ в буфере.
pub fn arm_send(
    base: Origin,
    pid: u32,
    ep: u32,
    badge: u64,
    msg: &crate::ipc::Msg,
    reply: Option<u64>,
) -> Result<(), Error> {
    let o = add(base, Wait::Endpoint, ep, NO_GROUP, false)?;
    if let Some(group) = reply
        && let Err(e) = reserve_buffer(o, group, pid)
    {
        discard(o);
        return Err(e);
    }
    let r = crate::ipc::ring_send(ep, badge, o, pid, msg, reply.is_some());
    if r.is_err() {
        discard(o);
    }
    r
}

/// Взять буфер группы `group` под ответ заявке `o` (её номер — только что заведённой).
fn reserve_buffer(o: Origin, group: u64, pid: u32) -> Result<(), Error> {
    let r = get(o.ring).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    let gi = msg_group(&g, group, pid)?;
    let i = g.find(o.req).ok_or(Error::BadState)?;
    let grp = &mut g.groups[usize::from(gi)];
    if grp.free == 0 {
        return Err(Error::NoResources);
    }
    let slot = grp.free.trailing_zeros();
    grp.free &= !(1u64 << slot);
    g.pending[i].group = gi;
    g.pending[i].group_owner = Ident::of(pid);
    g.pending[i].buffer = Some(slot);
    Ok(())
}

/// `IPC_RECV` из кольца: заявка — получатель точки входа `ep`; сообщения — в буферы группы
/// `group` процесса `pid` (`MULTISHOT` — поток сообщений). Отправители, уже ждущие в
/// очереди, — сразу.
pub fn arm_recv(base: Origin, ep: u32, group: u64, pid: u32, multishot: bool) -> Result<(), Error> {
    let gi = {
        let r = get(base.ring).ok_or(Error::BadState)?;
        msg_group(&r.inner.lock(), group, pid)?
    };
    let o = add(base, Wait::Endpoint, ep, (gi, Ident::of(pid)), multishot)?;
    let r = crate::ipc::arm_ring_recv(ep, o);
    if r.is_err() {
        discard(o);
    }
    r
}

/// Буфер для сообщения IPC заявке `o`: ответу (`IPC_CALL`) — взятый при подаче, принятому
/// (`IPC_RECV`) — свободный буфер группы. Заявка помечается занятой, как в `take_buffer`.
pub fn msg_buffer(o: Origin) -> Result<Buffer, NoBuffer> {
    let r = get(o.ring).ok_or(NoBuffer::Gone)?;
    let reserved = {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) != o.version {
            return Err(NoBuffer::Gone);
        }
        let i = g.find(o.req).ok_or(NoBuffer::Gone)?;
        let p = g.pending[i];
        match p.buffer {
            None => None,
            Some(_) if g.groups[usize::from(p.group)].owner != p.group_owner => {
                return Err(NoBuffer::Fail(Error::BadState));
            }
            Some(slot) => {
                g.pending[i].busy = true;
                let grp = &g.groups[usize::from(p.group)];
                Some(Buffer {
                    slot,
                    va: grp.base + u64::from(slot) * grp.size,
                    size: grp.size,
                    owner: grp.owner,
                })
            }
        }
    };
    match reserved {
        Some(b) => Ok(b),
        None => take_buffer(o),
    }
}

/// Отправитель `IPC_CALL` — заявка `o`: сообщение принято, теперь она ждёт ответа (право
/// ответа — у получателя). Отменённая, пока сообщение доставлялось, кончается `CANCELLED`:
/// ответ, когда придёт, лечь будет некуда.
pub fn to_reply(o: Origin) {
    let Some(r) = get(o.ring) else {
        return;
    };
    let cancelled = {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) != o.version {
            return;
        }
        let Some(i) = g.find(o.req) else {
            return;
        };
        g.pending[i].wait = Wait::Reply;
        g.pending[i].on = 0;
        g.pending[i].busy = false;
        g.pending[i].cancelled
    };
    if cancelled {
        end(o, Error::Cancelled);
    }
}

/// Доставка заявке `o` не состоялась, пока ничего не видно программе (отправитель
/// вернулся в очередь): снять пометку. `true` — пока шла доставка, заявку отменили: её
/// последнее завершение `CANCELLED` положено, снять её с объекта — вызывающему.
pub fn unbusy(o: Origin) -> bool {
    let Some(r) = get(o.ring) else {
        return false;
    };
    let cancelled = {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) != o.version {
            return false;
        }
        let Some(i) = g.find(o.req) else {
            return false;
        };
        g.pending[i].busy = false;
        g.pending[i].cancelled
    };
    if cancelled {
        end(o, Error::Cancelled);
    }
    cancelled
}

/// Право ответа клиенту `client` в кольце заявки-получателя `o`; в ответе — его метка
/// (`IPC_REPLY` в кольце). Мест нет — `NO_RESOURCES`, кольца нет — `BAD_STATE`.
pub fn grant_reply(o: Origin, client: Client) -> Result<u64, Error> {
    let r = get(o.ring).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    if r.version.load(Ordering::Acquire) != o.version {
        return Err(Error::BadState);
    }
    let i = g
        .replies
        .iter()
        .position(|rp| rp.client.is_none())
        .ok_or(Error::NoResources)?;
    let rp = &mut g.replies[i];
    rp.version = rp.version.wrapping_add(1);
    rp.client = Some(client);
    Ok((u64::from(rp.version) << 32) | (i as u64 + 1))
}

/// Запись права по метке `token` у кольца.
fn reply_slot(g: &Inner, token: u64) -> Option<usize> {
    let i = usize::try_from((token as u32).checked_sub(1)?).ok()?;
    g.replies
        .get(i)
        .filter(|rp| rp.client.is_some() && rp.version == (token >> 32) as u32)
        .map(|_| i)
}

/// Вернуть выданное право (сообщение так и не доставлено): клиент ждёт дальше.
pub fn revoke_reply(o: Origin, token: u64) {
    if let Some(r) = get(o.ring) {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) == o.version
            && let Some(i) = reply_slot(&g, token)
        {
            g.replies[i].client = None;
        }
    }
}

/// Забрать право ответа по метке `token` у кольца, чью подачу ведёт это ЦП-ядро (`IPC_REPLY`
/// в кольце). Вне подачи, чужая или устаревшая метка — `BAD_STATE`, как ответ без клиента у
/// вызова.
pub fn take_reply(token: u64) -> Result<Client, Error> {
    let id = percore::current_index()
        .and_then(|c| SUBMITTING[c].load(Ordering::Relaxed).checked_sub(1))
        .ok_or(Error::BadState)?;
    let r = get(id).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    let i = reply_slot(&g, token).ok_or(Error::BadState)?;
    g.replies[i].client.take().ok_or(Error::BadState)
}

/// Снятие потока: убрать из ждущих кольца.
pub fn remove(id: u32, tid: u32) {
    if let Some(r) = TABLE.get(id as usize) {
        r.inner.lock().waiters.remove(tid);
    }
}

/// Живых колец.
pub fn live() -> usize {
    TABLE
        .iter()
        .filter(|r| r.state.load(Ordering::Acquire) != FREE)
        .count()
}
