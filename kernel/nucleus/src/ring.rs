// SPDX-License-Identifier: Apache-2.0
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

mod messages;
mod poller;
mod registers;
mod submission;
mod timers;

pub use messages::{
    arm_recv, arm_send, grant_reply, msg_buffer, return_buffers, revoke_reply, set_buffers,
    take_reply, to_reply, unbusy,
};
use poller::unpoll;
pub use poller::{poll, polled, polling, set_poll};
pub use registers::{fixed, nested, register, result};
pub use submission::{enter, extended_passes};
use submission::{submit, submitted_of, wake_waiters};
use timers::{arm_deadline, drop_timer, on_sleep, sleep_arg};
pub use timers::sweep_timers;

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
    /// Место в CQ у текущей операции между take и finish. При add
    /// передаётся ждущей заявке, при отказе постановки возвращается.
    exec_reserved: bool,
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
            exec_reserved: false,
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
            exec_reserved,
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
        *exec_reserved = false;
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

    /// Есть место в CQ сверх резервов ждущих, придержанных и
    /// исполняемой операции. Сигнал из самой операции тоже доставляет
    /// завершения: её собственное место нельзя отдать MULTISHOT.
    fn cq_room(&self) -> bool {
        self.can_reserve(self.cq_cap() - self.cq_used())
    }

    fn can_reserve(&self, free: u32) -> bool {
        free > self.npending + self.nheld + u32::from(self.exec_reserved)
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
        debug_assert!(!self.exec_reserved);
        self.exec_reserved = true;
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

    /// Многократные заявки барьер не держат: они не кончаются сами.
    fn oneshot_pending(&self) -> bool {
        self.npending != 0 && self.pending.iter().any(|p| p.req != 0 && !p.multishot)
    }

    /// Можно ли брать заявку с флагами `flags`: барьер `DRAIN` ждёт свою заявку, ждущее
    /// звено — своё завершение, а заявка с `DRAIN` — все однократные, поданные раньше.
    fn may_take(&self, flags: u16) -> bool {
        self.barrier == 0
            && self.link_wait == 0
            && (flags & abi::DRAIN == 0 || !self.oneshot_pending())
    }

    /// Положить завершение; CQ полна — завершение теряется и учитывается в `OVERFLOW`.
    /// Ответ — сколько мест заведомо осталось до отпускания блокировки
    /// или новой публикации. Потребитель может только освободить места.
    fn post(&mut self, cqe: &Cqe) -> u32 {
        if self.entries == 0 {
            return 0;
        }
        let free = self.cq_cap() - self.cq_used();
        if free == 0 {
            self.overflow = self.overflow.saturating_add(1);
            self.word(abi::OVERFLOW)
                .store(self.overflow, Ordering::Release);
            return 0;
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
        free - 1
    }

    /// Итог исполненной заявки. Ждущая (`outcome: None`) с `DRAIN` становится барьером, с
    /// `LINK` — держит цепочку, если ещё ждёт: её завершение могло прийти сразу (биты
    /// уведомления уже стояли), и тогда судьбу цепочки решило оно (`retire`). Заявку заводит
    /// только подача, по одной на операцию, — поэтому она последняя заведённая (`next_req`).
    /// Завершённая — в CQ, в придержанной цепочке — в `held`. `Some` — исход придержанной
    /// цепочки известен: действия откатить или зафиксировать (без блокировки кольца), затем
    /// выложить завершения (`flush`).
    fn finish(&mut self, d: Done, spare: &mut u32) -> Option<Resolve> {
        let Some((status, values)) = d.outcome else {
            debug_assert!(!self.exec_reserved, "ожидание без передачи резерва");
            let waiting = (d.drain || d.link) && self.find(self.next_req).is_some();
            if d.drain && waiting {
                self.barrier = self.next_req;
            }
            if d.link && waiting {
                self.link_wait = self.next_req;
            }
            return None;
        };
        if !core::mem::take(&mut self.exec_reserved) {
            // Отказ постановки пересёкся с отменой: завершение уже
            // объявлено через retire, второго места под него нет.
            debug_assert!(self.staged.is_none());
            return None;
        }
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
            *spare = self.post(&cqe);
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
    // В пустой таблице совпадений нет даже при обороте номера. Счётчик
    // меняется вместе с записью под этой же блокировкой в add/remove.
    while g.npending != 0 && g.find(req).is_some() {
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
    debug_assert!(g.exec_reserved);
    g.exec_reserved = false;
    g.mark(wait, on);
    #[cfg(debug_assertions)]
    if base.user_data == aid_abi::ring_fault::BEFORE_QUEUE && crate::bootargs::ring_race() {
        drop(g);
        let _ = cancel(base.ring, base.user_data);
    }
    Ok(Origin { req, ..base })
}

/// После публикации в очереди объекта повторно проверить заявку.
/// Если отмена или разбор уже сняли её в кольце, они могли обойти
/// очередь *до* публикации. Иначе их обход ещё впереди. Ни на одном
/// пути блокировки объекта и кольца не удерживаются одновременно.
pub fn check_queued(o: Origin, withdraw: impl FnOnce()) {
    let active = get(o.ring).is_some_and(|r| {
        let g = r.inner.lock();
        r.version.load(Ordering::Relaxed) == o.version && g.find(o.req).is_some()
    });
    if !active {
        withdraw();
    }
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
            // Объект отказал до доставки: место опять принадлежит
            // исполняемой операции. Если раньше победила отмена,
            // резерв уже израсходован на её единственное завершение.
            g.exec_reserved = true;
        }
    }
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
pub fn arm_sleep(pid: u32, base: Origin, ns: u64) -> Result<(), Error> {
    let core = percore::current_index().ok_or(Error::Internal)?;
    let o = add(base, Wait::Sleep, 0, NO_GROUP, false)?;
    let Some(tm) = timer::add_user(pid, ns, ns / 64, 0, on_sleep, sleep_arg(o))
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
    let group = arch::index_nospec(group, GROUPS)
        .and_then(|g| u8::try_from(g).ok())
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
