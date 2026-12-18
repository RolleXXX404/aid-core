// SPDX-License-Identifier: Apache-2.0
//! Объекты ядра и capabilities (веха M2.2, раздел 10): таблица объектов, учёт ссылок,
//! отзыватели и аудит отказов (10.8). Логика прав — в крейте `aid-cap` (без unsafe).

#![forbid(unsafe_code)]
use core::cell::OnceCell;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use aid_abi::Error;
use aid_cap::{CSpace, CapError, ObjKind, ObjRef, Objects, Revokers};

use crate::arch::Nospec;
use crate::lock::{Guard, SpinLock};
use crate::{channel, dev, ipc, ktimer, notify, process, ring, schedctx, thread, vm};

/// Слотов в CSpace процесса. Пока плоская таблица; радикс-дерево (10.1) — когда
/// процессам понадобятся тысячи дескрипторов.
pub const CSPACE_SLOTS: usize = 256;
/// Отзывателей в системе (позже — из бюджета пула домена).
pub const REVOKERS: usize = 64;

/// CSpace процесса: поиск слота маскируется через CSDB.
pub type KCSpace = CSpace<CSPACE_SLOTS, Nospec>;

/// Таблица объектов ядра. Журнал, часы и топология существуют всё время жизни ядра —
/// учёт ссылок им не нужен. Отзыватели живут здесь же; потоки и процессы — в своих
/// таблицах, со счётчиками ссылок в самих объектах.
pub struct KernelObjects {
    revokers: Revokers<REVOKERS>,
}

impl KernelObjects {
    const fn new() -> Self {
        KernelObjects {
            revokers: Revokers::new(),
        }
    }

    /// Новый отзыватель с одной ссылкой — на capability, которую положит вызывающий; в квоте
    /// пула `pool` (процесса-создателя, ADR 057): квоты нет — `None`.
    pub fn create_revoker(&mut self, pool: u16) -> Option<u32> {
        crate::pool::take(pool, crate::pool::Kind::Revoker).ok()?;
        let id = self.revokers.create();
        match id {
            Some(id) => crate::pool::bind(crate::pool::Kind::Revoker, id, pool),
            None => crate::pool::untake(pool, crate::pool::Kind::Revoker),
        }
        id
    }

    fn release_revoker(&mut self, id: u32) {
        // Слот свободен уже внутри `release` (под этой же таблицей — нового владельца ещё нет):
        // владелец и квота — сразу после.
        if self.revokers.release(id) {
            crate::pool::unbind(crate::pool::Kind::Revoker, id).finish();
        }
    }

    pub fn revoke(&mut self, id: u32) -> bool {
        self.revokers.revoke(id)
    }

    pub fn live_revokers(&self) -> usize {
        self.revokers.live()
    }
}

impl Objects for KernelObjects {
    fn retain(&mut self, obj: ObjRef) {
        match obj.kind {
            ObjKind::Revoker => self.revokers.retain(obj.id),
            _ => retain_object(obj),
        }
    }

    fn release(&mut self, obj: ObjRef) {
        match obj.kind {
            ObjKind::Revoker => self.release_revoker(obj.id),
            _ => release_object(obj),
        }
    }

    fn revoker_epoch(&self, id: u32) -> Option<u32> {
        self.revokers.epoch(id)
    }
}

/// Объект живёт по ссылкам. Вечные объекты ядра (журнал, часы, топология, загрузочный
/// пакет, список устройств, право DMA, `SchedControl`, питание, трассировка, диагностика) ссылок
/// не считают: удерживать их на время вызова незачем. Новый тип объекта по умолчанию считать — список вечных закрыт.
pub const fn counted(kind: ObjKind) -> bool {
    !matches!(
        kind,
        ObjKind::Null
            | ObjKind::Log
            | ObjKind::Clock
            | ObjKind::Topology
            | ObjKind::BootPackage
            | ObjKind::Devices
            | ObjKind::Dma
            | ObjKind::SchedControl
            | ObjKind::Power
            | ObjKind::Trace
            | ObjKind::Diag
    )
}

/// Ссылка на объект, кроме отзывателя (ему нужна таблица объектов): счётчики объектов
/// атомарны, блокировка не нужна.
pub fn retain_object(obj: ObjRef) {
    match obj.kind {
        ObjKind::Thread => thread::retain(obj.id),
        ObjKind::Process => process::retain(obj.id),
        ObjKind::SchedCtx => schedctx::retain(obj.id),
        ObjKind::Endpoint => ipc::retain(obj.id),
        ObjKind::Notification => notify::retain(obj.id),
        ObjKind::MemObj => vm::retain(obj.id),
        ObjKind::Channel => channel::retain(obj.id),
        ObjKind::Timer => ktimer::retain(obj.id),
        ObjKind::Mmio => dev::retain_mmio(obj.id),
        ObjKind::Interrupt => dev::retain_irq(obj.id),
        ObjKind::Ring => ring::retain(obj.id),
        ObjKind::DmaDomain => crate::dma::retain(obj.id),
        ObjKind::Port => crate::port::retain(obj.id),
        ObjKind::Pool => crate::pool::retain(obj.id),
        ObjKind::Framebuffer => crate::console::frame::retain(),
        _ => {}
    }
}

fn release_object(obj: ObjRef) {
    match obj.kind {
        ObjKind::Thread => thread::release(obj.id),
        ObjKind::Process => process::release(obj.id),
        ObjKind::SchedCtx => schedctx::release(obj.id),
        ObjKind::Endpoint => ipc::release(obj.id),
        ObjKind::Notification => notify::release(obj.id),
        ObjKind::MemObj => vm::release(obj.id),
        ObjKind::Channel => channel::release(obj.id),
        ObjKind::Timer => {
            if let Some(t) = ktimer::release(obj.id) {
                t.release();
            }
        }
        ObjKind::Mmio => dev::release_mmio(obj.id),
        ObjKind::Interrupt => dev::release_irq(obj.id),
        ObjKind::Ring => ring::release(obj.id),
        ObjKind::DmaDomain => crate::dma::release(obj.id),
        ObjKind::Port => crate::port::release(obj.id),
        ObjKind::Pool => crate::pool::release(obj.id),
        ObjKind::Framebuffer => crate::console::frame::release(),
        _ => {}
    }
}

/// Отпустить ссылку, взятую на время вызова (`user::Held`). Звать без блокировки
/// таблицы объектов: отзывателю она нужна.
pub fn release_held(obj: ObjRef) {
    match obj.kind {
        ObjKind::Revoker => OBJECTS.lock().release(obj),
        _ => release_object(obj),
    }
}

/// Порядок блокировок: сначала CSpace процесса, затем OBJECTS.
pub static OBJECTS: SpinLock<KernelObjects> =
    SpinLock::ranked(crate::lock::rank::OBJECTS, KernelObjects::new());

/// Таблица объектов по требованию (AID Labs, H19): счётчики обычных объектов атомарны
/// (`retain_object`/`release_object` — те же функции, что зовёт `KernelObjects`), а `OBJECTS`
/// берётся, только когда нужна таблица отзывателей: эпоха звена цепочки отзыва или счётчик
/// самого отзывателя. Взятая держится до конца, как держалась бы с начала. Порядок блокировок
/// прежний — под CSpace: объявлять после заёма CSpace, чтобы `OBJECTS` отпускалась раньше неё.
pub struct LazyObjects {
    table: OnceCell<Guard<'static, KernelObjects>>,
}

impl LazyObjects {
    pub const fn new() -> LazyObjects {
        LazyObjects {
            table: OnceCell::new(),
        }
    }

    fn with_table<R>(&mut self, f: impl FnOnce(&mut KernelObjects) -> R) -> R {
        if self.table.get().is_none() {
            let _ = self.table.set(OBJECTS.lock());
        }
        match self.table.get_mut() {
            Some(g) => f(g),
            // Недостижимо: ячейку только что заполнили, а блокировку никто, кроме неё, не держит.
            None => f(&mut OBJECTS.lock()),
        }
    }
}

impl Objects for LazyObjects {
    fn retain(&mut self, obj: ObjRef) {
        match obj.kind {
            ObjKind::Revoker => self.with_table(|t| t.retain(obj)),
            _ => retain_object(obj),
        }
    }

    fn release(&mut self, obj: ObjRef) {
        match obj.kind {
            ObjKind::Revoker => self.with_table(|t| t.release(obj)),
            _ => release_object(obj),
        }
    }

    fn revoker_epoch(&self, id: u32) -> Option<u32> {
        self.table.get_or_init(|| OBJECTS.lock()).revoker_epoch(id)
    }
}

/// Счётчики аудита (10.8): отказы по причинам.
pub struct Audit {
    pub invalid: AtomicU64,
    pub revoked: AtomicU64,
    pub wrong_type: AtomicU64,
    pub denied: AtomicU64,
    pub other: AtomicU64,
}

pub static AUDIT: Audit = Audit {
    invalid: AtomicU64::new(0),
    revoked: AtomicU64::new(0),
    wrong_type: AtomicU64::new(0),
    denied: AtomicU64::new(0),
    other: AtomicU64::new(0),
};

/// Ошибка capability → код ABI, с учётом в аудите. Отозванная capability для программы
/// неотличима от закрытой: слот уже освобождён.
pub fn to_abi(e: CapError) -> Error {
    let (counter, err) = match e {
        CapError::InvalidHandle => (&AUDIT.invalid, Error::InvalidHandle),
        CapError::Revoked => (&AUDIT.revoked, Error::InvalidHandle),
        CapError::WrongType => (&AUDIT.wrong_type, Error::WrongType),
        CapError::AccessDenied => (&AUDIT.denied, Error::AccessDenied),
        CapError::Full | CapError::TooDeep => (&AUDIT.other, Error::NoResources),
        CapError::AlreadyBadged | CapError::Closed => (&AUDIT.other, Error::BadState),
        CapError::InvalidRights => (&AUDIT.other, Error::InvalidArgs),
    };
    counter.fetch_add(1, Ordering::Relaxed);
    err
}

/// Отложенное освобождение (раздел 6.1, рабочие элементы): ссылки, которые нельзя
/// отпустить на месте — под блокировками CSpace и таблицы объектов (например, capabilities
/// из сообщений закрытого канала). Разбор — без блокировок, в конце системного вызова;
/// вложенные объекты попадают сюда же — без рекурсии.
///
/// Ёмкость — по построению: отложенная ссылка до этого лежала в контейнере ядра (очереди
/// сообщений каналов с привязками концов к уведомлениям, слоты колец) и лежит ровно в одном
/// месте — в контейнере или здесь. Поэтому очередь не переполняется, сколько бы контейнеров
/// ни закрылось разом; новый контейнер capabilities обязан прибавить свою ёмкость.
const DEFERRED_MAX: usize = channel::DEFERRABLE + ring::DEFERRABLE;

/// Пустой элемент очереди (нули — очередь в .bss).
const NO_REF: ObjRef = ObjRef {
    kind: ObjKind::Null,
    id: 0,
};

struct Deferred {
    items: [ObjRef; DEFERRED_MAX],
    len: usize,
}

static DEFERRED: SpinLock<Deferred> = SpinLock::new(Deferred {
    items: [NO_REF; DEFERRED_MAX],
    len: 0,
});
/// Копия `Deferred::len` для быстрой проверки без блокировки: поток, отложивший
/// освобождение, сам увидит его в конце своего вызова.
static DEFERRED_LEN: AtomicUsize = AtomicUsize::new(0);

/// Отпустить ссылку позже.
pub fn defer_release(obj: ObjRef) {
    let mut d = DEFERRED.lock();
    if d.len == DEFERRED_MAX {
        // Не бывает по построению (DEFERRED_MAX): значит, у контейнера неучтённая ёмкость.
        panic!("очередь отложенных освобождений переполнена");
    }
    let i = d.len;
    d.items[i] = obj;
    d.len += 1;
    DEFERRED_LEN.store(d.len, Ordering::Release);
    note_pending();
}

/// Разбор с командами устройству и ожиданием (домен DMA, вектор прерывания) ждёт отложенной
/// работы (MDI-12): под блокировками CSpace и таблицы объектов его не делать.
static TEARDOWN: AtomicBool = AtomicBool::new(false);

/// Разборов, идущих сейчас (`user::run_teardowns`): отметку снимают до работы, поэтому «отметки
/// нет» ещё не значит «разобрано» — ждущий итога сверяет и этот счёт (`settle_teardowns`).
pub static TEARDOWN_ACTIVE: AtomicUsize = AtomicUsize::new(0);

/// Отложенный разбор поставлен (`dma`, `dev` — после своей отметки). SeqCst — в одном порядке
/// с `TEARDOWN_ACTIVE`: забравший отметку виден ждущему.
pub fn note_teardown() {
    TEARDOWN.store(true, Ordering::SeqCst);
    note_pending();
}

/// Забрать отметку отложенного разбора.
pub fn take_teardown() -> bool {
    TEARDOWN.swap(false, Ordering::SeqCst)
}

/// Есть отложенная работа любого вида — освобождения, разбор (`note_teardown`), процессы-сироты
/// (`process::release`): одна отметка на все, и проверка после каждого вызова и операции кольца
/// — одно слово (AID Labs, H9 и H14). Писатель ставит её после своей записи (Release),
/// разборщик снимает до разбора (`take_pending`, AcqRel): отметка бывает лишней (холостой
/// разбор), но не теряется — запись, сделанная до снятой отметки, видна разбору.
static PENDING: AtomicBool = AtomicBool::new(false);

/// Отложенная работа поставлена (после её записи).
pub fn note_pending() {
    PENDING.store(true, Ordering::Release);
}

/// Ждёт ли отложенная работа. Подсказка (синхронизирует `take_pending`), поэтому Relaxed:
/// горячий путь.
#[inline(always)]
pub fn work_pending() -> bool {
    PENDING.load(Ordering::Relaxed)
}

/// Снять отметку перед разбором: всё, что поставлено до неё, разбор увидит.
pub fn take_pending() -> bool {
    PENDING.swap(false, Ordering::AcqRel)
}

/// Разобрать отложенные освобождения; звать без блокировок.
pub fn drain_deferred() {
    if DEFERRED_LEN.load(Ordering::Acquire) == 0 {
        return;
    }
    loop {
        let next = {
            let mut d = DEFERRED.lock();
            if d.len == 0 {
                return;
            }
            d.len -= 1;
            DEFERRED_LEN.store(d.len, Ordering::Release);
            let i = d.len;
            core::mem::replace(&mut d.items[i], NO_REF)
        };
        if next != NO_REF {
            OBJECTS.lock().release(next);
        }
    }
}
