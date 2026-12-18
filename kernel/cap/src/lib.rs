// SPDX-License-Identifier: Apache-2.0
//! Capabilities AID (раздел 10) без unsafe: всякое действие требует capability —
//! неподделываемой ссылки на объект с правами.
//!
//! - Права можно только сужать (10.2); маска `rights::SAME` оставляет их как есть.
//! - Дескриптор в EL0 — `[поколение : 32−k | индекс слота : k]` (k по размеру CSpace; у ядра
//!   на 256 слотов — 24 бита поколения); поколение слота растёт
//!   при каждом освобождении, и протухший дескриптор не попадает в новую capability.
//! - Индекс из дескриптора маскируется против спекуляции (6.9) до обращения к таблице:
//!   `IndexGuard` — арифметика на хосте, `CMP + CSEL + CSDB` в ядре.
//! - Отзыв (10.4) — через эпохи отзывателей: O(1) на отзыв, протухшие capabilities
//!   отказывают при следующем использовании и убираются из слота лениво.
//! - Учёт ссылок на объекты ведёт ядро (`Objects`): CSpace сообщает о каждой
//!   появившейся и исчезнувшей capability.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::marker::PhantomData;

use aid_abi::{obj, rights as r};

/// Права capability (раздел 10.2); биты — из `aid_abi::rights`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rights(u32);

impl Rights {
    pub const NONE: Rights = Rights(0);
    pub const READ: Rights = Rights(r::READ);
    pub const WRITE: Rights = Rights(r::WRITE);
    pub const EXECUTE: Rights = Rights(r::EXECUTE);
    pub const MAP: Rights = Rights(r::MAP);
    pub const DUPLICATE: Rights = Rights(r::DUPLICATE);
    pub const TRANSFER: Rights = Rights(r::TRANSFER);
    pub const SIGNAL: Rights = Rights(r::SIGNAL);
    pub const WAIT: Rights = Rights(r::WAIT);
    pub const MANAGE: Rights = Rights(r::MANAGE);
    pub const INSPECT: Rights = Rights(r::INSPECT);
    pub const TERMINATE: Rights = Rights(r::TERMINATE);
    pub const ALL: Rights = Rights(r::ALL);

    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Права из битов; неизвестные биты — ошибка, а не молча отброшенное (19.4).
    pub const fn from_bits(bits: u32) -> Option<Rights> {
        if bits & !r::ALL == 0 {
            Some(Rights(bits))
        } else {
            None
        }
    }

    pub const fn contains(self, other: Rights) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn intersect(self, other: Rights) -> Rights {
        Rights(self.0 & other.0)
    }

    pub const fn union(self, other: Rights) -> Rights {
        Rights(self.0 | other.0)
    }

    /// Права без битов `other`.
    pub const fn without(self, other: Rights) -> Rights {
        Rights(self.0 & !other.0)
    }

    /// Права копии по маске из ABI: `SAME` — без изменений, иначе пересечение.
    pub const fn narrow(self, mask: u32) -> Option<Rights> {
        if mask == r::SAME {
            return Some(self);
        }
        match Rights::from_bits(mask) {
            Some(m) => Some(self.intersect(m)),
            None => None,
        }
    }
}

/// Тип объекта ядра (раздел 10.6); пополняется вместе с объектами.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ObjKind {
    /// Пустой слот: null-capability, как в seL4. Дескрипторам не выдаётся.
    Null = 0,
    Log = obj::LOG,
    Clock = obj::CLOCK,
    Topology = obj::TOPOLOGY,
    Revoker = obj::REVOKER,
    Thread = obj::THREAD,
    Process = obj::PROCESS,
    SchedCtx = obj::SCHED_CTX,
    SchedControl = obj::SCHED_CONTROL,
    Endpoint = obj::ENDPOINT,
    Notification = obj::NOTIFICATION,
    BootPackage = obj::BOOT_PACKAGE,
    MemObj = obj::MEMOBJ,
    Channel = obj::CHANNEL,
    Timer = obj::TIMER,
    Devices = obj::DEVICES,
    Mmio = obj::MMIO,
    Interrupt = obj::INTERRUPT,
    Dma = obj::DMA,
    Ring = obj::RING,
    DmaDomain = obj::DMA_DOMAIN,
    Port = obj::PORT,
    Power = obj::POWER,
    Trace = obj::TRACE,
    Pool = obj::POOL,
    Diag = obj::DIAG,
    Framebuffer = obj::FRAMEBUFFER,
}

impl ObjKind {
    /// Код типа для ABI (`aid_abi::obj`).
    pub const fn code(self) -> u16 {
        self as u16
    }
}

/// Ссылка на объект: тип и номер в таблице объектов ядра.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ObjRef {
    pub kind: ObjKind,
    pub id: u32,
}

/// Наибольшая длина цепочки отзывателей.
pub const CHAIN_MAX: usize = 4;

/// Звено цепочки: отзыватель и его эпоха в момент выдачи.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Link {
    pub revoker: u32,
    pub epoch: u32,
}

/// Цепочка отзывателей: capability жива, пока каждый из них в той же эпохе, что при
/// выдаче. При делегировании через отзыватель цепочка растёт и никогда не сокращается —
/// копия не может уйти из-под отзыва.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Chain {
    len: u8,
    links: [Link; CHAIN_MAX],
}

impl Chain {
    pub const EMPTY: Chain = Chain {
        len: 0,
        links: [Link {
            revoker: 0,
            epoch: 0,
        }; CHAIN_MAX],
    };

    pub fn links(&self) -> &[Link] {
        &self.links[..usize::from(self.len)]
    }

    /// Выдана без отзывателей: сверять нечего.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Добавить звено; тот же отзыватель второй раз глубину не тратит.
    pub fn push(&mut self, link: Link) -> Result<(), CapError> {
        if self.links().contains(&link) {
            return Ok(());
        }
        let slot = self
            .links
            .get_mut(usize::from(self.len))
            .ok_or(CapError::TooDeep)?;
        *slot = link;
        self.len += 1;
        Ok(())
    }
}

/// Capability: объект, права, бэдж (метка, вписанная выдающим) и цепочка отзыва.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cap {
    pub obj: ObjRef,
    pub rights: Rights,
    pub badge: u64,
    pub chain: Chain,
}

impl Cap {
    pub const NULL: Cap = Cap::new(
        ObjRef {
            kind: ObjKind::Null,
            id: 0,
        },
        Rights::NONE,
    );

    pub const fn new(obj: ObjRef, rights: Rights) -> Cap {
        Cap {
            obj,
            rights,
            badge: 0,
            chain: Chain::EMPTY,
        }
    }

    pub const fn is_null(&self) -> bool {
        matches!(self.obj.kind, ObjKind::Null)
    }

    /// Запечатанная копия (ADR 061): без `TRANSFER` — получатель не передаст её дальше.
    pub const fn sealed(self) -> Cap {
        Cap {
            rights: self.rights.without(Rights::TRANSFER),
            ..self
        }
    }

    pub const fn granted(&self) -> Granted {
        Granted {
            obj: self.obj,
            rights: self.rights,
            badge: self.badge,
        }
    }
}

/// Что действующая capability даёт вызову: объект, права и бэдж. Цепочку отзыва сверяет
/// сама проверка, а копия всей `Cap` с цепочкой дорога (AID Labs, гипотеза H8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Granted {
    pub obj: ObjRef,
    pub rights: Rights,
    pub badge: u64,
}

/// Дескриптор в пространстве пользователя (10.1): младшие `k` бит — индекс слота, старшие
/// `32 − k` — его поколение; `k` — сколько бит нужно индексу таблицы
/// (`CSpace::INDEX_BITS`): у CSpace ядра на 256 слотов поколение занимает 24 бита. Ноль
/// никогда не действителен: слот 0 не выдаётся.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Handle(pub u32);

impl Handle {
    pub const INVALID: Handle = Handle(0);

    /// Дескриптор из регистра: старшие 32 бита должны быть нулями.
    pub const fn from_raw(v: u64) -> Option<Handle> {
        if v >> 32 == 0 {
            Some(Handle(v as u32))
        } else {
            None
        }
    }

    pub const fn raw(self) -> u64 {
        self.0 as u64
    }

    /// Индекс слота при `bits` битах индекса — как есть, до маскирования (`IndexGuard`).
    pub const fn slot_index(self, bits: u32) -> usize {
        (self.0 & ((1 << bits) - 1)) as usize
    }

    /// Поколение слота при `bits` битах индекса.
    pub const fn generation(self, bits: u32) -> u32 {
        self.0 >> bits
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapError {
    InvalidHandle,
    WrongType,
    AccessDenied,
    /// Capability отозвана (и уже убрана из слота).
    Revoked,
    Full,
    /// Бэдж уже стоит: перевыпускать метку нельзя.
    AlreadyBadged,
    /// Цепочка отзывателей длиннее `CHAIN_MAX`.
    TooDeep,
    /// В маске прав неизвестные биты.
    InvalidRights,
    /// CSpace закрыта (`clear`: процесс разбирается) — класть в неё нельзя.
    Closed,
}

/// Маскирование индекса против спекуляции (раздел 6.9): `i`, если `i < len`, иначе 0 —
/// без условного перехода, чтобы спекулятивное исполнение не читало за таблицей.
pub trait IndexGuard {
    fn clamp(i: usize, len: usize) -> usize;
}

/// Переносимая версия: маска из знака разности. Годится для индексов меньше 2^63;
/// барьера CSDB у неё нет — ядро подставляет свою (`arch::Nospec`).
pub struct Arith;

impl IndexGuard for Arith {
    #[inline(always)]
    fn clamp(i: usize, len: usize) -> usize {
        let mask = ((i as isize).wrapping_sub(len as isize) >> (isize::BITS - 1)) as usize;
        i & mask
    }
}

/// Сторона ядра: учёт ссылок на объекты (10.5) и эпохи отзывателей (10.4).
pub trait Objects {
    /// Появилась ещё одна capability на объект.
    fn retain(&mut self, obj: ObjRef);
    /// Capability на объект исчезла; с последней объект уничтожается.
    fn release(&mut self, obj: ObjRef);
    /// Текущая эпоха живого отзывателя.
    fn revoker_epoch(&self, id: u32) -> Option<u32>;
}

#[derive(Clone, Copy, Default)]
struct RevokerSlot {
    epoch: u32,
    refs: u32,
}

/// Таблица отзывателей. Эпоха слота только растёт — и при отзыве, и при уничтожении
/// отзывателя, — поэтому повторно занятый слот не оживляет выданное раньше. Эпоха
/// `u32::MAX` означает, что слот исчерпан навсегда: переполнение тоже ничего не оживит.
pub struct Revokers<const N: usize> {
    slots: [RevokerSlot; N],
}

impl<const N: usize> Default for Revokers<N> {
    fn default() -> Self {
        Revokers::new()
    }
}

impl<const N: usize> Revokers<N> {
    pub const fn new() -> Revokers<N> {
        Revokers {
            slots: [RevokerSlot { epoch: 0, refs: 0 }; N],
        }
    }

    /// Новый отзыватель с одной ссылкой (на его первую capability).
    pub fn create(&mut self) -> Option<u32> {
        let i = self
            .slots
            .iter()
            .position(|s| s.refs == 0 && s.epoch != u32::MAX)?;
        self.slots[i].refs = 1;
        Some(i as u32)
    }

    fn live_slot(&mut self, id: u32) -> Option<&mut RevokerSlot> {
        self.slots.get_mut(id as usize).filter(|s| s.refs > 0)
    }

    pub fn retain(&mut self, id: u32) {
        if let Some(s) = self.live_slot(id) {
            s.refs += 1;
        }
    }

    /// Последняя ссылка — отзыватель уничтожен, выданное через него недействительно.
    /// Отпустить ссылку; `true` — последняя: отзыватель уничтожен (слот свободен).
    pub fn release(&mut self, id: u32) -> bool {
        if let Some(s) = self.live_slot(id) {
            s.refs -= 1;
            if s.refs == 0 {
                s.epoch = s.epoch.saturating_add(1);
                return true;
            }
        }
        false
    }

    /// Отозвать всё выданное: O(1), протухшие capabilities откажут при использовании.
    pub fn revoke(&mut self, id: u32) -> bool {
        match self.live_slot(id) {
            Some(s) => {
                s.epoch = s.epoch.saturating_add(1);
                true
            }
            None => false,
        }
    }

    pub fn epoch(&self, id: u32) -> Option<u32> {
        let s = self.slots.get(id as usize)?;
        (s.refs > 0 && s.epoch != u32::MAX).then_some(s.epoch)
    }

    /// Живых отзывателей.
    pub fn live(&self) -> usize {
        self.slots.iter().filter(|s| s.refs > 0).count()
    }
}

#[derive(Clone, Copy)]
struct Slot {
    /// Поколение (`CSpace::GENERATION`) и бит над ним — признак скрытия (`CSpace::HIDDEN`):
    /// одно слово, скрытый слот не совпадает ни с одним дескриптором, и проверка
    /// дескриптора остаётся одним сравнением.
    tag: u32,
    cap: Cap,
}

/// Таблица capabilities процесса (раздел 10.1). Слот 0 не выдаётся: индекс вне
/// границ маскируется в 0 и попадает в пустой слот.
pub struct CSpace<const N: usize, G: IndexGuard = Arith> {
    slots: [Slot; N],
    used: usize,
    /// С какого слота (считая от 1) начинать поиск свободного: слоты занимаются по
    /// кругу, чтобы поколение одного слота переполнялось как можно реже.
    /// Начальное состояние таблицы — сплошь нули: статическая CSpace ложится в .bss.
    cursor: usize,
    /// Закрыта (`clear`, разбор процесса): `place` отказывает — ни одна вставка, скрытая
    /// вставка или перенос не положит capability в CSpace, которую унаследует следующий
    /// процесс в слоте (AUD-04). Открывает пустую `reopen` — новый процесс.
    closed: bool,
    guard: PhantomData<fn() -> G>,
}

impl<const N: usize, G: IndexGuard> Default for CSpace<N, G> {
    fn default() -> Self {
        CSpace::new()
    }
}

impl<const N: usize, G: IndexGuard> CSpace<N, G> {
    /// Бит индекса в дескрипторе — сколько нужно номеру последнего слота; поколению —
    /// остальные.
    pub const INDEX_BITS: u32 = usize::BITS - (N - 1).leading_zeros();
    /// Слот скрыт (`hide`): capability на месте, но ни один дескриптор её не находит.
    const HIDDEN: u32 = 1 << (32 - Self::INDEX_BITS);
    /// Поколение слота идёт по кругу в пределах этих бит.
    const GENERATION: u32 = Self::HIDDEN - 1;

    pub const fn new() -> Self {
        assert!(N >= 2 && N <= 1 << 24);
        CSpace {
            slots: [Slot {
                tag: 0,
                cap: Cap::NULL,
            }; N],
            used: 0,
            cursor: 0,
            closed: false,
            guard: PhantomData,
        }
    }

    pub const fn capacity(&self) -> usize {
        N - 1
    }

    pub const fn count(&self) -> usize {
        self.used
    }

    /// Закрыта ли (`clear`): вставки отказывают.
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Открыть для нового владельца; только пустую — непустая отдала бы ему чужие
    /// capabilities (`false`, CSpace не тронута).
    pub fn reopen(&mut self) -> bool {
        if self.used != 0 {
            return false;
        }
        self.closed = false;
        true
    }

    /// Слот по дескриптору; индекс маскируется до обращения к таблице.
    #[inline(always)]
    fn index(&self, h: Handle) -> Result<usize, CapError> {
        let i = G::clamp(h.slot_index(Self::INDEX_BITS), N);
        let slot = &self.slots[i];
        if i == 0 || slot.cap.is_null() || slot.tag != h.generation(Self::INDEX_BITS) {
            return Err(CapError::InvalidHandle);
        }
        Ok(i)
    }

    /// Освободить слот: поколение растёт (по кругу), старые копии номера протухают;
    /// признак скрытия снимается.
    fn take_slot(&mut self, i: usize) -> Cap {
        let slot = &mut self.slots[i];
        let cap = core::mem::replace(&mut slot.cap, Cap::NULL);
        slot.tag = (slot.tag & Self::GENERATION).wrapping_add(1) & Self::GENERATION;
        self.used -= 1;
        cap
    }

    /// Слот скрытой capability дескриптора `h` (`hide`): тот самый слот, всё ещё скрытый.
    fn hidden_slot(&self, h: Handle) -> Option<usize> {
        let i = G::clamp(h.slot_index(Self::INDEX_BITS), N);
        let slot = &self.slots[i];
        (i != 0 && !slot.cap.is_null() && slot.tag == h.generation(Self::INDEX_BITS) | Self::HIDDEN)
            .then_some(i)
    }

    /// Дескриптор слота `i` с поколением из `tag` (признак скрытия в номер не входит).
    const fn handle(i: usize, tag: u32) -> Handle {
        Handle(((tag & Self::GENERATION) << Self::INDEX_BITS) | i as u32)
    }

    /// Дескриптор действующей capability в слоте `i` (перечисление своих дескрипторов,
    /// `HANDLE_LIST`); пустой, скрытый или вне таблицы — `None`. Отзыв не сверяется (это дело
    /// `inspect`). `i` — курсор от программы: маска, как у индекса дескриптора (AUD-05) — за
    /// таблицей и спекулятивно читается слот 0.
    pub fn handle_at(&self, i: usize) -> Option<Handle> {
        if i >= N {
            return None;
        }
        let i = G::clamp(i, N);
        let slot = &self.slots[i];
        (i != 0 && !slot.cap.is_null() && slot.tag & Self::HIDDEN == 0).then(|| Self::handle(i, slot.tag))
    }

    /// Занять свободный слот; ссылку на объект вызывающий уже учёл.
    fn place(&mut self, cap: Cap) -> Result<usize, CapError> {
        if self.closed {
            return Err(CapError::Closed);
        }
        if cap.is_null() {
            return Err(CapError::InvalidHandle);
        }
        // nospec: индексы перебирает ядро, пользовательского ввода здесь нет.
        let i = (0..N - 1)
            .map(|k| 1 + (self.cursor + k) % (N - 1))
            .find(|&i| self.slots[i].cap.is_null())
            .ok_or(CapError::Full)?;
        self.slots[i].cap = cap;
        self.used += 1;
        self.cursor = i % (N - 1);
        Ok(i)
    }

    /// Положить capability; ссылку на объект вызывающий уже учёл.
    pub fn insert(&mut self, cap: Cap) -> Result<Handle, CapError> {
        let i = self.place(cap)?;
        // Свободный слот не скрыт: `take_slot` снимает признак.
        Ok(Self::handle(i, self.slots[i].tag))
    }

    /// Положить capability сразу скрытой, как после `hide`: слот занят, дескриптор её не
    /// находит до `unhide` (или `drop_hidden`); ссылку на объект вызывающий уже учёл. Так
    /// ядро держит место под дескриптор, который откроет только успех всего вызова.
    pub fn insert_hidden(&mut self, cap: Cap) -> Result<Handle, CapError> {
        let i = self.place(cap)?;
        self.slots[i].tag |= Self::HIDDEN;
        Ok(Self::handle(i, self.slots[i].tag))
    }

    /// Забрать capability из слота как есть — без проверки прав и отзыва и без учёта
    /// ссылок: ядро откатывает только что сделанную вставку (ссылка остаётся у
    /// вызывающего вместе с capability).
    pub fn remove(&mut self, h: Handle) -> Result<Cap, CapError> {
        let i = self.index(h)?;
        Ok(self.take_slot(i))
    }

    /// Capability как есть, без проверки отзыва (отладка, тесты).
    pub fn get(&self, h: Handle) -> Result<Cap, CapError> {
        Ok(self.slots[self.index(h)?].cap)
    }

    /// Слот действующей capability; отозванная убирается из слота (ленивая чистка 10.4), и
    /// дескриптор становится недействительным. Цепочка сверяется по месту, без копии.
    fn live_slot(&mut self, h: Handle, objs: &mut impl Objects) -> Result<usize, CapError> {
        let i = self.index(h)?;
        let alive = self.slots[i]
            .cap
            .chain
            .links()
            .iter()
            .all(|l| objs.revoker_epoch(l.revoker) == Some(l.epoch));
        if !alive {
            let cap = self.take_slot(i);
            objs.release(cap.obj);
            return Err(CapError::Revoked);
        }
        Ok(i)
    }

    /// Действующая capability целиком (с цепочкой — для выдачи копий и передачи).
    pub fn resolve(&mut self, h: Handle, objs: &mut impl Objects) -> Result<Cap, CapError> {
        let i = self.live_slot(h, objs)?;
        Ok(self.slots[i].cap)
    }

    /// Дескриптор жив, не отозван и даёт права `need` — без копии самой capability (посылка
    /// IPC проверяет capabilities сообщения, забирает их доставка; AID Labs H19).
    pub fn check(&mut self, h: Handle, need: Rights, objs: &mut impl Objects) -> Result<(), CapError> {
        let i = self.live_slot(h, objs)?;
        if !self.slots[i].cap.rights.contains(need) {
            return Err(CapError::AccessDenied);
        }
        Ok(())
    }

    /// Главная проверка каждого вызова: дескриптор жив, не отозван, тип и права верны.
    pub fn lookup(
        &mut self,
        h: Handle,
        kind: ObjKind,
        need: Rights,
        objs: &mut impl Objects,
    ) -> Result<Granted, CapError> {
        let i = self.live_slot(h, objs)?;
        let cap = &self.slots[i].cap;
        if cap.obj.kind != kind {
            return Err(CapError::WrongType);
        }
        if !cap.rights.contains(need) {
            return Err(CapError::AccessDenied);
        }
        Ok(cap.granted())
    }

    /// Проверка для быстрого пути IPC: то же, что `lookup`, но без таблицы отзывателей, и
    /// в ответе только объект и бэдж (саму capability с цепочкой не копировать). Capability
    /// с цепочкой отзыва (её надо сверить с эпохами) и любая ошибка — `None`: их разберёт
    /// обычный путь и сам сообщит об ошибке.
    #[inline(always)]
    pub fn lookup_fast(&self, h: Handle, kind: ObjKind, need: Rights) -> Option<(ObjRef, u64)> {
        let i = self.index(h).ok()?;
        let cap = &self.slots[i].cap;
        (cap.chain.is_empty() && cap.obj.kind == kind && cap.rights.contains(need))
            .then_some((cap.obj, cap.badge))
    }

    /// Проверка без таблицы объектов (10.5): у capability без цепочки отзыва сверять эпохи
    /// нечего. `Ok(Some)` — годна; `Ok(None)` — у неё цепочка, нужен `lookup`; ошибки — те
    /// же, что вернул бы `lookup` для такой capability.
    #[inline]
    pub fn lookup_simple(
        &self,
        h: Handle,
        kind: ObjKind,
        need: Rights,
    ) -> Result<Option<Granted>, CapError> {
        let i = self.index(h)?;
        let cap = &self.slots[i].cap;
        if !cap.chain.is_empty() {
            return Ok(None);
        }
        if cap.obj.kind != kind {
            return Err(CapError::WrongType);
        }
        if !cap.rights.contains(need) {
            return Err(CapError::AccessDenied);
        }
        Ok(Some(cap.granted()))
    }

    /// Закрыть дескриптор. Отозванный ведёт себя как уже закрытый.
    pub fn close(&mut self, h: Handle, objs: &mut impl Objects) -> Result<(), CapError> {
        self.resolve(h, objs)?;
        let i = self.index(h)?;
        let cap = self.take_slot(i);
        objs.release(cap.obj);
        Ok(())
    }

    /// Копия с правами по маске (нужно DUPLICATE).
    pub fn duplicate(
        &mut self,
        h: Handle,
        mask: u32,
        objs: &mut impl Objects,
    ) -> Result<Handle, CapError> {
        self.mint(h, mask, 0, None, objs)
    }

    /// Копия с бэджем и/или через отзыватель: нужно DUPLICATE у источника и MANAGE у
    /// отзывателя. Бэдж ставится один раз (0 — оставить как есть); цепочка отзыва
    /// наследуется и растёт.
    pub fn mint(
        &mut self,
        h: Handle,
        mask: u32,
        badge: u64,
        revoker: Option<Handle>,
        objs: &mut impl Objects,
    ) -> Result<Handle, CapError> {
        let src = self.resolve(h, objs)?;
        if !src.rights.contains(Rights::DUPLICATE) {
            return Err(CapError::AccessDenied);
        }
        let rights = src.rights.narrow(mask).ok_or(CapError::InvalidRights)?;
        let mut cap = Cap { rights, ..src };
        if badge != 0 {
            if src.badge != 0 {
                return Err(CapError::AlreadyBadged);
            }
            cap.badge = badge;
        }
        if let Some(rh) = revoker {
            let rv = self.lookup(rh, ObjKind::Revoker, Rights::MANAGE, objs)?;
            let epoch = objs.revoker_epoch(rv.obj.id).ok_or(CapError::Revoked)?;
            cap.chain.push(Link {
                revoker: rv.obj.id,
                epoch,
            })?;
        }
        let new = self.insert(cap)?;
        objs.retain(cap.obj);
        Ok(new)
    }

    /// Изъять capability для передачи (нужно TRANSFER): слот освобождается, а ссылка на
    /// объект уходит вместе с capability — в сообщение канала, к другому процессу.
    pub fn take(&mut self, h: Handle, objs: &mut impl Objects) -> Result<Cap, CapError> {
        let cap = self.resolve(h, objs)?;
        if !cap.rights.contains(Rights::TRANSFER) {
            return Err(CapError::AccessDenied);
        }
        let i = self.index(h)?;
        Ok(self.take_slot(i))
    }

    /// Тип объекта и права capability.
    pub fn inspect(
        &mut self,
        h: Handle,
        objs: &mut impl Objects,
    ) -> Result<(ObjKind, Rights), CapError> {
        let cap = self.resolve(h, objs)?;
        Ok((cap.obj.kind, cap.rights))
    }

    /// Скрыть действующую capability до решения (откат цепочки кольца, 11.4): дескриптор
    /// перестаёт находить её, как закрытую или переданную, но слот с ней не освобождается и
    /// не достаётся вставке. Права — как у операции, которую так откладывают (`TRANSFER` у
    /// передачи, никаких — у закрытия). В ответе — копия capability; её ссылку на объект
    /// держит по-прежнему слот. Дальше — `unhide` (вернуть как было) или `drop_hidden`.
    pub fn hide(
        &mut self,
        h: Handle,
        need: Rights,
        objs: &mut impl Objects,
    ) -> Result<Cap, CapError> {
        let i = self.live_slot(h, objs)?;
        let slot = &mut self.slots[i];
        if !slot.cap.rights.contains(need) {
            return Err(CapError::AccessDenied);
        }
        slot.tag |= Self::HIDDEN;
        Ok(slot.cap)
    }

    /// Скрытая capability дескриптора `h` — копия (слот её держит по-прежнему); `None` —
    /// слота уже нет или он не скрыт.
    pub fn hidden(&self, h: Handle) -> Option<Cap> {
        self.hidden_slot(h).map(|i| self.slots[i].cap)
    }

    /// Вернуть скрытую capability: дескриптор `h` снова действителен. `false` — слота уже
    /// нет (CSpace очистили).
    pub fn unhide(&mut self, h: Handle) -> bool {
        let Some(i) = self.hidden_slot(h) else {
            return false;
        };
        self.slots[i].tag &= !Self::HIDDEN;
        true
    }

    /// Скрытая capability уходит насовсем: слот освобождается, ссылка на объект
    /// отпускается. `false` — слота уже нет.
    pub fn drop_hidden(&mut self, h: Handle, objs: &mut impl Objects) -> bool {
        let Some(i) = self.hidden_slot(h) else {
            return false;
        };
        let cap = self.take_slot(i);
        objs.release(cap.obj);
        true
    }

    /// Закрыть всё (завершение процесса) и саму CSpace — до `reopen` в неё ничего не
    /// положить; возвращает число закрытых.
    pub fn clear(&mut self, objs: &mut impl Objects) -> usize {
        self.closed = true;
        let mut closed = 0;
        for i in 1..N {
            if !self.slots[i].cap.is_null() {
                let cap = self.take_slot(i);
                objs.release(cap.obj);
                closed += 1;
            }
        }
        closed
    }
}

/// Передать capability в другую CSpace (нужно TRANSFER). Ссылка на объект переезжает
/// вместе с ней; если в приёмнике нет места, capability остаётся у отправителя. `seal` —
/// приходит запечатанной (`Cap::sealed`, без TRANSFER; ADR 061).
pub fn transfer<const A: usize, const B: usize, G: IndexGuard, H: IndexGuard>(
    from: &mut CSpace<A, G>,
    h: Handle,
    to: &mut CSpace<B, H>,
    objs: &mut impl Objects,
    seal: bool,
) -> Result<Handle, CapError> {
    let cap = from.resolve(h, objs)?;
    if !cap.rights.contains(Rights::TRANSFER) {
        return Err(CapError::AccessDenied);
    }
    let new = to.insert(if seal { cap.sealed() } else { cap })?;
    let i = from.index(h)?;
    from.take_slot(i);
    Ok(new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const LOG: ObjRef = ObjRef {
        kind: ObjKind::Log,
        id: 0,
    };
    const CLOCK: ObjRef = ObjRef {
        kind: ObjKind::Clock,
        id: 0,
    };

    /// Объекты для тестов: отзыватели и счётчики ссылок на прочие объекты.
    #[derive(Default)]
    struct Objs {
        revokers: Revokers<8>,
        refs: [i64; 8],
    }

    impl Objects for Objs {
        fn retain(&mut self, o: ObjRef) {
            match o.kind {
                ObjKind::Revoker => self.revokers.retain(o.id),
                k => self.refs[k.code() as usize] += 1,
            }
        }
        fn release(&mut self, o: ObjRef) {
            match o.kind {
                ObjKind::Revoker => {
                    self.revokers.release(o.id);
                }
                k => self.refs[k.code() as usize] -= 1,
            }
        }
        fn revoker_epoch(&self, id: u32) -> Option<u32> {
            self.revokers.epoch(id)
        }
    }

    impl Objs {
        /// Положить capability на объект с учётом ссылки, как делает ядро.
        fn grant<const N: usize>(
            &mut self,
            cs: &mut CSpace<N>,
            obj: ObjRef,
            rights: Rights,
        ) -> Handle {
            let h = cs.insert(Cap::new(obj, rights)).unwrap();
            self.retain(obj);
            h
        }

        fn new_revoker<const N: usize>(&mut self, cs: &mut CSpace<N>) -> Handle {
            let id = self.revokers.create().unwrap();
            let obj = ObjRef {
                kind: ObjKind::Revoker,
                id,
            };
            cs.insert(Cap::new(obj, Rights::MANAGE.union(Rights::DUPLICATE)))
                .unwrap()
        }

        fn log_refs(&self) -> i64 {
            self.refs[ObjKind::Log.code() as usize]
        }
    }

    #[test]
    fn fast_lookup_matches_slow_and_skips_chains() {
        let mut cs = CSpace::<16>::new();
        let mut objs = Objs::default();
        let h = cs
            .insert(Cap::new(LOG, Rights::WRITE.union(Rights::DUPLICATE)))
            .unwrap();
        objs.retain(LOG);
        assert_eq!(
            cs.lookup_fast(h, ObjKind::Log, Rights::WRITE),
            cs.lookup(h, ObjKind::Log, Rights::WRITE, &mut objs)
                .ok()
                .map(|c| (c.obj, c.badge))
        );
        assert_eq!(
            cs.lookup_fast(h, ObjKind::Clock, Rights::WRITE),
            None,
            "тип"
        );
        assert_eq!(cs.lookup_fast(h, ObjKind::Log, Rights::READ), None, "права");
        assert_eq!(
            cs.lookup_fast(
                Handle(h.0 ^ (1 << CSpace::<16>::INDEX_BITS)),
                ObjKind::Log,
                Rights::WRITE
            ),
            None,
            "поколение"
        );
        let rv = objs.revokers.create().unwrap();
        let rh = cs
            .insert(Cap::new(
                ObjRef {
                    kind: ObjKind::Revoker,
                    id: rv,
                },
                Rights::MANAGE,
            ))
            .unwrap();
        let via = cs.mint(h, r::SAME, 0, Some(rh), &mut objs).unwrap();
        assert!(
            cs.lookup(via, ObjKind::Log, Rights::WRITE, &mut objs)
                .is_ok()
        );
        assert_eq!(
            cs.lookup_fast(via, ObjKind::Log, Rights::WRITE),
            None,
            "цепочку отзыва сверяет только обычный путь"
        );
    }

    #[test]
    fn check_matches_resolve_and_rights() {
        let mut cs = CSpace::<16>::new();
        let mut objs = Objs::default();
        let h = objs.grant(
            &mut cs,
            LOG,
            Rights::WRITE.union(Rights::TRANSFER).union(Rights::DUPLICATE),
        );
        let weak = objs.grant(&mut cs, LOG, Rights::WRITE);
        assert_eq!(cs.check(h, Rights::TRANSFER, &mut objs), Ok(()));
        assert_eq!(cs.check(weak, Rights::TRANSFER, &mut objs), Err(CapError::AccessDenied));
        assert_eq!(cs.check(Handle(0), Rights::NONE, &mut objs), Err(CapError::InvalidHandle));
        // Скрытую не находит, как `resolve`.
        cs.hide(h, Rights::TRANSFER, &mut objs).unwrap();
        assert_eq!(cs.check(h, Rights::NONE, &mut objs), Err(CapError::InvalidHandle));
        cs.unhide(h);
        // Отозванная — `Revoked`, слот освобождён и ссылка отпущена (ленивая чистка, как у
        // `resolve`).
        let rh = objs.new_revoker(&mut cs);
        let via = cs.mint(h, r::SAME, 0, Some(rh), &mut objs).unwrap();
        assert_eq!(cs.check(via, Rights::TRANSFER, &mut objs), Ok(()));
        let refs = objs.log_refs();
        let rv = cs.get(rh).unwrap().obj.id;
        objs.revokers.revoke(rv);
        assert_eq!(cs.check(via, Rights::TRANSFER, &mut objs), Err(CapError::Revoked));
        assert_eq!(objs.log_refs(), refs - 1, "ссылка отозванной отпущена");
        assert_eq!(cs.check(via, Rights::NONE, &mut objs), Err(CapError::InvalidHandle));
    }

    #[test]
    fn simple_lookup_matches_lookup_without_chains() {
        let mut cs = CSpace::<16>::new();
        let mut objs = Objs::default();
        let h = objs.grant(&mut cs, LOG, Rights::WRITE.union(Rights::DUPLICATE));
        for (kind, need) in [
            (ObjKind::Log, Rights::WRITE),
            (ObjKind::Clock, Rights::WRITE),
            (ObjKind::Log, Rights::READ),
        ] {
            assert_eq!(
                cs.lookup_simple(h, kind, need),
                cs.lookup(h, kind, need, &mut objs).map(Some),
                "{kind:?} {need:?}"
            );
        }
        let stale = Handle(h.0 ^ (1 << CSpace::<16>::INDEX_BITS));
        assert_eq!(
            cs.lookup_simple(stale, ObjKind::Log, Rights::WRITE),
            Err(CapError::InvalidHandle)
        );
        // С цепочкой отзыва — только обычный путь, и до проверки типа: порядок проверок
        // там другой (отозванная capability неотличима от закрытой).
        let rv = objs.revokers.create().unwrap();
        let rh = cs
            .insert(Cap::new(
                ObjRef {
                    kind: ObjKind::Revoker,
                    id: rv,
                },
                Rights::MANAGE,
            ))
            .unwrap();
        let via = cs.mint(h, r::SAME, 0, Some(rh), &mut objs).unwrap();
        assert_eq!(cs.lookup_simple(via, ObjKind::Log, Rights::WRITE), Ok(None));
        assert_eq!(
            cs.lookup_simple(via, ObjKind::Clock, Rights::WRITE),
            Ok(None)
        );
    }

    #[test]
    fn rights_only_narrow() {
        let (mut cs, mut o) = (CSpace::<8>::new(), Objs::default());
        let h = o.grant(&mut cs, LOG, Rights::WRITE.union(Rights::DUPLICATE));
        let w = cs.duplicate(h, r::READ | r::WRITE, &mut o).unwrap();
        assert_eq!(
            cs.get(w).unwrap().rights,
            Rights::WRITE,
            "READ не появилось"
        );
        assert!(cs.lookup(w, ObjKind::Log, Rights::WRITE, &mut o).is_ok());
        let same = cs.duplicate(h, r::SAME, &mut o).unwrap();
        assert_eq!(cs.get(same).unwrap().rights, cs.get(h).unwrap().rights);
        let none = cs.duplicate(h, 0, &mut o).unwrap();
        assert_eq!(
            cs.lookup(none, ObjKind::Log, Rights::WRITE, &mut o),
            Err(CapError::AccessDenied)
        );
        assert_eq!(
            cs.duplicate(none, r::SAME, &mut o),
            Err(CapError::AccessDenied)
        );
        assert_eq!(
            cs.duplicate(h, 1 << 20, &mut o),
            Err(CapError::InvalidRights)
        );
        assert_eq!(
            cs.duplicate(h, r::SAME | 1, &mut o),
            Err(CapError::InvalidRights)
        );
        assert_eq!(
            cs.lookup(h, ObjKind::Clock, Rights::NONE, &mut o),
            Err(CapError::WrongType)
        );
        assert_eq!(o.log_refs(), 4, "ссылка на каждую копию");
    }

    #[test]
    fn handles_go_stale() {
        let (mut cs, mut o) = (CSpace::<4>::new(), Objs::default());
        assert_eq!(cs.get(Handle::INVALID), Err(CapError::InvalidHandle));
        assert_eq!(Handle::from_raw(1 << 40), None);
        let a = o.grant(&mut cs, LOG, Rights::ALL);
        cs.close(a, &mut o).unwrap();
        assert_eq!(cs.get(a), Err(CapError::InvalidHandle));
        assert_eq!(
            cs.close(a, &mut o),
            Err(CapError::InvalidHandle),
            "двойное закрытие"
        );
        for _ in 0..3 {
            o.grant(&mut cs, CLOCK, Rights::READ);
        }
        assert_eq!(cs.count(), 3);
        assert_eq!(
            cs.insert(Cap::new(LOG, Rights::READ)),
            Err(CapError::Full),
            "слот 0 не выдаётся"
        );
        let k = CSpace::<4>::INDEX_BITS;
        let reused = CSpace::<4>::handle(a.slot_index(k), a.generation(k) + 1);
        assert!(cs.get(reused).is_ok(), "по кругу дошли до слота a");
        assert_ne!(reused, a, "слот переиспользован, поколение другое");
        assert_eq!(cs.get(a), Err(CapError::InvalidHandle));
        assert_eq!(cs.insert(Cap::NULL), Err(CapError::InvalidHandle));
        // Индекс за таблицей (её размер — не степень двойки) маскируется в пустой слот 0.
        let mut five = CSpace::<5>::new();
        o.grant(&mut five, LOG, Rights::ALL);
        assert_eq!(CSpace::<5>::INDEX_BITS, 3);
        assert_eq!(
            five.get(CSpace::<5>::handle(7, 0)),
            Err(CapError::InvalidHandle)
        );
    }

    #[test]
    fn generation_takes_bits_left_by_index() {
        assert_eq!(CSpace::<2>::INDEX_BITS, 1);
        assert_eq!(CSpace::<4>::INDEX_BITS, 2);
        assert_eq!(
            CSpace::<256>::INDEX_BITS,
            8,
            "у CSpace ядра поколение — 24 бита"
        );
        assert_eq!(CSpace::<257>::INDEX_BITS, 9);
        assert_eq!(CSpace::<{ 1 << 24 }>::INDEX_BITS, 24);
        // 8-битное поколение возвращало старый номер на 256-м занятии слота; теперь — нет.
        let (mut cs, mut o) = (CSpace::<2>::new(), Objs::default());
        let first = o.grant(&mut cs, LOG, Rights::ALL);
        let mut h = first;
        for _ in 0..300 {
            cs.close(h, &mut o).unwrap();
            h = o.grant(&mut cs, LOG, Rights::ALL);
            assert_ne!(h, first, "протухший номер не ожил");
        }
        assert_eq!(cs.get(first), Err(CapError::InvalidHandle));
        assert_eq!(
            (h.slot_index(1), h.generation(1)),
            (1, 300),
            "тот же слот, поколение 300"
        );
    }

    #[test]
    fn generation_wraps_within_its_bits() {
        type K = CSpace<256>;
        let (mut cs, mut o) = (K::new(), Objs::default());
        let h = o.grant(&mut cs, LOG, Rights::ALL);
        let i = h.slot_index(K::INDEX_BITS);
        // Последнее поколение слота: следующее — снова 0, а признак скрытия не задет.
        cs.slots[i].tag = K::GENERATION;
        let last = K::handle(i, K::GENERATION);
        assert_eq!(last.0 >> K::INDEX_BITS, (1 << 24) - 1, "24 бита поколения");
        cs.hide(last, Rights::NONE, &mut o).unwrap();
        assert!(cs.drop_hidden(last, &mut o));
        assert_eq!(cs.slots[i].tag, 0, "по кругу, без признака скрытия");
        assert_eq!(o.log_refs(), 0);
    }

    /// Остаточный риск поколения (10.1): устаревший дескриптор оживает, только когда его
    /// слот занят ровно через 2^24 освобождений (полный круг поколения); в любом другом
    /// поколении он недействителен. Круг воспроизводится сдвигом поколения свободного слота.
    #[test]
    fn stale_handle_revives_only_after_full_cycle() {
        type K = CSpace<256>;
        let (mut cs, mut o) = (K::new(), Objs::default());
        let old = o.grant(&mut cs, LOG, Rights::ALL);
        let i = old.slot_index(K::INDEX_BITS);
        let g = old.generation(K::INDEX_BITS);
        cs.close(old, &mut o).unwrap();
        // Слот снова занят через 1, 2^24 − 1 и 2^24 освобождений: только последнее — старый номер.
        for (cycles, revives) in [
            (1u32, false),
            (K::GENERATION, false),
            (K::GENERATION + 1, true),
        ] {
            cs.slots[i].tag = g.wrapping_add(cycles) & K::GENERATION;
            cs.cursor = i - 1;
            let new = o.grant(&mut cs, CLOCK, Rights::READ);
            assert_eq!(new.slot_index(K::INDEX_BITS), i);
            assert_eq!(cs.get(old).is_ok(), revives, "через {cycles} освобождений");
            if revives {
                assert_eq!(
                    cs.get(old).unwrap().obj,
                    CLOCK,
                    "оживший номер — чужая capability"
                );
            }
            cs.close(new, &mut o).unwrap();
        }
    }

    #[test]
    fn slots_rotate() {
        let (mut cs, mut o) = (CSpace::<4>::new(), Objs::default());
        let a = o.grant(&mut cs, LOG, Rights::ALL);
        cs.close(a, &mut o).unwrap();
        let b = o.grant(&mut cs, LOG, Rights::ALL);
        let k = CSpace::<4>::INDEX_BITS;
        assert_ne!(
            a.slot_index(k),
            b.slot_index(k),
            "свободные слоты занимаются по кругу"
        );
    }

    #[test]
    fn mint_badges_once() {
        let (mut cs, mut o) = (CSpace::<8>::new(), Objs::default());
        let h = o.grant(&mut cs, LOG, Rights::ALL);
        let b = cs.mint(h, r::SAME, 0xabcd, None, &mut o).unwrap();
        assert_eq!(cs.get(b).unwrap().badge, 0xabcd);
        assert_eq!(
            cs.mint(b, r::SAME, 1, None, &mut o),
            Err(CapError::AlreadyBadged)
        );
        let c = cs.mint(b, r::SAME, 0, None, &mut o).unwrap();
        assert_eq!(cs.get(c).unwrap().badge, 0xabcd, "копия хранит бэдж");
    }

    #[test]
    fn revocation_by_epoch() {
        let (mut cs, mut o) = (CSpace::<8>::new(), Objs::default());
        let h = o.grant(&mut cs, LOG, Rights::ALL);
        let rv = o.new_revoker(&mut cs);
        let g = cs
            .mint(h, r::WRITE | r::DUPLICATE, 0, Some(rv), &mut o)
            .unwrap();
        let copy = cs.duplicate(g, r::WRITE, &mut o).unwrap();
        assert!(cs.lookup(g, ObjKind::Log, Rights::WRITE, &mut o).is_ok());
        assert_eq!(o.log_refs(), 3);
        let id = cs.get(rv).unwrap().obj.id;
        assert!(o.revokers.revoke(id));
        assert_eq!(
            cs.lookup(g, ObjKind::Log, Rights::WRITE, &mut o),
            Err(CapError::Revoked)
        );
        assert_eq!(
            cs.lookup(g, ObjKind::Log, Rights::WRITE, &mut o),
            Err(CapError::InvalidHandle),
            "слот убран"
        );
        assert_eq!(
            cs.close(copy, &mut o),
            Err(CapError::Revoked),
            "копия отозвана вместе с оригиналом"
        );
        assert_eq!(o.log_refs(), 1, "ссылки отозванных отпущены");
        assert!(
            cs.lookup(h, ObjKind::Log, Rights::WRITE, &mut o).is_ok(),
            "исходная цела"
        );
        let again = cs.mint(h, r::WRITE, 0, Some(rv), &mut o).unwrap();
        assert!(
            cs.lookup(again, ObjKind::Log, Rights::WRITE, &mut o)
                .is_ok(),
            "выдача в новой эпохе"
        );
    }

    #[test]
    fn revoker_needs_manage() {
        let (mut cs, mut o) = (CSpace::<8>::new(), Objs::default());
        let h = o.grant(&mut cs, LOG, Rights::ALL);
        let rv = o.new_revoker(&mut cs);
        let weak = cs.duplicate(rv, r::DUPLICATE, &mut o).unwrap();
        assert_eq!(
            cs.mint(h, r::SAME, 0, Some(weak), &mut o),
            Err(CapError::AccessDenied)
        );
        assert_eq!(
            cs.mint(h, r::SAME, 0, Some(h), &mut o),
            Err(CapError::WrongType)
        );
    }

    #[test]
    fn chain_depth_is_bounded() {
        let (mut cs, mut o) = (CSpace::<16>::new(), Objs::default());
        let mut h = o.grant(&mut cs, LOG, Rights::ALL);
        let rvs: Vec<Handle> = (0..=CHAIN_MAX).map(|_| o.new_revoker(&mut cs)).collect();
        for rv in &rvs[..CHAIN_MAX] {
            h = cs.mint(h, r::SAME, 0, Some(*rv), &mut o).unwrap();
            h = cs.mint(h, r::SAME, 0, Some(*rv), &mut o).unwrap();
        }
        assert_eq!(
            cs.get(h).unwrap().chain.links().len(),
            CHAIN_MAX,
            "повтор звена бесплатен"
        );
        assert_eq!(
            cs.mint(h, r::SAME, 0, Some(rvs[CHAIN_MAX]), &mut o),
            Err(CapError::TooDeep)
        );
        let id = cs.get(rvs[0]).unwrap().obj.id;
        o.revokers.revoke(id);
        assert_eq!(
            cs.resolve(h, &mut o),
            Err(CapError::Revoked),
            "отзыв любого звена убивает"
        );
    }

    #[test]
    fn destroyed_revoker_stays_dead() {
        let (mut cs, mut o) = (CSpace::<8>::new(), Objs::default());
        let h = o.grant(&mut cs, LOG, Rights::ALL);
        let rv = o.new_revoker(&mut cs);
        let rv2 = cs.duplicate(rv, r::SAME, &mut o).unwrap();
        let g = cs.mint(h, r::SAME, 0, Some(rv), &mut o).unwrap();
        cs.close(rv, &mut o).unwrap();
        assert!(
            cs.resolve(g, &mut o).is_ok(),
            "одна ссылка на отзыватель ещё жива"
        );
        cs.close(rv2, &mut o).unwrap();
        assert_eq!(o.revokers.live(), 0);
        let fresh = o.new_revoker(&mut cs);
        assert_eq!(cs.get(fresh).unwrap().obj.id, 0, "тот же слот отзывателя");
        assert_eq!(
            cs.resolve(g, &mut o),
            Err(CapError::Revoked),
            "новый отзыватель не оживил старое"
        );
    }

    #[test]
    fn exhausted_epoch_never_wraps() {
        let mut rv = Revokers::<2>::new();
        let id = rv.create().unwrap();
        rv.slots[id as usize].epoch = u32::MAX - 1;
        assert_eq!(rv.epoch(id), Some(u32::MAX - 1));
        assert!(rv.revoke(id));
        assert_eq!(rv.epoch(id), None, "исчерпан: выдавать через него нельзя");
        assert!(rv.revoke(id));
        assert_eq!(rv.slots[id as usize].epoch, u32::MAX, "не переполнился в 0");
        rv.release(id);
        assert_eq!(rv.create(), Some(1), "исчерпанный слот не выдаётся снова");
    }

    #[test]
    fn transfer_needs_right_and_room() {
        let mut o = Objs::default();
        let (mut a, mut b) = (CSpace::<4>::new(), CSpace::<2>::new());
        let h = o.grant(&mut a, LOG, Rights::TRANSFER);
        let k = o.grant(&mut a, CLOCK, Rights::READ);
        assert_eq!(
            transfer(&mut a, k, &mut b, &mut o, false),
            Err(CapError::AccessDenied)
        );
        let moved = transfer(&mut a, h, &mut b, &mut o, false).unwrap();
        assert_eq!(
            a.get(h),
            Err(CapError::InvalidHandle),
            "у отправителя больше нет"
        );
        assert_eq!(b.get(moved).unwrap().obj, LOG);
        assert_eq!(o.log_refs(), 1, "ссылка переехала, а не размножилась");
        let h2 = o.grant(&mut a, LOG, Rights::TRANSFER);
        assert_eq!(transfer(&mut a, h2, &mut b, &mut o, false), Err(CapError::Full));
        assert!(a.get(h2).is_ok(), "при нехватке места capability остаётся");
    }

    #[test]
    fn sealed_transfer_arrives_without_transfer_right() {
        let mut o = Objs::default();
        let (mut a, mut b, mut c) = (CSpace::<4>::new(), CSpace::<4>::new(), CSpace::<4>::new());
        let rights = Rights::READ.union(Rights::DUPLICATE).union(Rights::TRANSFER);
        let h = o.grant(&mut a, LOG, rights);
        let moved = transfer(&mut a, h, &mut b, &mut o, true).unwrap();
        let got = b.get(moved).unwrap();
        assert_eq!(got.obj, LOG);
        assert_eq!(
            got.rights,
            Rights::READ.union(Rights::DUPLICATE),
            "запечатана: без TRANSFER, остальное — как было"
        );
        assert_eq!(
            transfer(&mut b, moved, &mut c, &mut o, false),
            Err(CapError::AccessDenied),
            "запечатанную дальше не передать"
        );
        let k = o.grant(&mut a, CLOCK, rights);
        let open = transfer(&mut a, k, &mut b, &mut o, false).unwrap();
        assert_eq!(b.get(open).unwrap().rights, rights, "без печати права те же");
        assert_eq!(
            Cap::new(LOG, Rights::ALL).sealed().rights,
            Rights::from_bits(r::ALL & !r::TRANSFER).unwrap()
        );
        assert_eq!(Cap::new(LOG, Rights::READ).sealed().rights, Rights::READ, "печать прав не добавляет");
        assert!(!Rights::ALL.without(Rights::READ).contains(Rights::READ));
    }

    #[test]
    fn take_moves_reference_out() {
        let (mut cs, mut o) = (CSpace::<8>::new(), Objs::default());
        let h = o.grant(&mut cs, LOG, Rights::TRANSFER);
        let k = o.grant(&mut cs, CLOCK, Rights::READ);
        assert_eq!(cs.take(k, &mut o), Err(CapError::AccessDenied));
        let cap = cs.take(h, &mut o).unwrap();
        assert_eq!(cap.obj, LOG);
        assert_eq!(cs.get(h), Err(CapError::InvalidHandle), "слот свободен");
        assert_eq!(
            o.log_refs(),
            1,
            "ссылка ушла вместе с capability, не отпущена"
        );
    }

    #[test]
    fn handle_at_lists_live_slots_only() {
        let (mut cs, mut o) = (CSpace::<8>::new(), Objs::default());
        assert_eq!(cs.handle_at(0), None, "слот 0 не выдаётся");
        let a = o.grant(&mut cs, LOG, Rights::TRANSFER);
        let b = o.grant(&mut cs, CLOCK, Rights::READ);
        let found: Vec<Handle> = (0..8).filter_map(|i| cs.handle_at(i)).collect();
        assert_eq!(found, [a, b]);
        cs.close(b, &mut o).unwrap();
        let c = o.grant(&mut cs, CLOCK, Rights::READ);
        assert_ne!(c, b, "новое поколение");
        assert!((0..8).filter_map(|i| cs.handle_at(i)).any(|h| h == c));
        cs.hide(a, Rights::TRANSFER, &mut o).unwrap();
        assert!(!(0..8).filter_map(|i| cs.handle_at(i)).any(|h| h == a), "скрытая не видна");
        assert_eq!(cs.handle_at(8), None);
        assert_eq!(cs.handle_at(usize::MAX), None);
    }

    #[test]
    fn hidden_slot_is_invisible_and_kept() {
        let (mut cs, mut o) = (CSpace::<4>::new(), Objs::default());
        let h = o.grant(&mut cs, LOG, Rights::TRANSFER);
        let k = o.grant(&mut cs, CLOCK, Rights::READ);
        assert_eq!(
            cs.hide(k, Rights::TRANSFER, &mut o),
            Err(CapError::AccessDenied)
        );
        assert_eq!(cs.hide(h, Rights::TRANSFER, &mut o).unwrap().obj, LOG);
        assert_eq!(
            cs.get(h),
            Err(CapError::InvalidHandle),
            "дескриптор не находит"
        );
        assert_eq!(
            cs.hidden(h).map(|c| c.obj),
            Some(LOG),
            "скрытую видит только ядро"
        );
        assert!(cs.hidden(k).is_none(), "нескрытая — не скрытая");
        assert_eq!(
            cs.hide(h, Rights::NONE, &mut o),
            Err(CapError::InvalidHandle),
            "дважды не скрыть"
        );
        // Скрытый слот не достаётся вставке: в CSpace на 3 слота ещё одна capability, и всё.
        let third = o.grant(&mut cs, CLOCK, Rights::READ);
        assert_eq!(
            cs.insert(Cap::new(CLOCK, Rights::READ)),
            Err(CapError::Full)
        );
        assert_eq!(cs.count(), 3);
        assert!(cs.unhide(h));
        assert!(!cs.unhide(h), "уже не скрыт");
        assert_eq!(
            cs.get(h).unwrap().obj,
            LOG,
            "прежний дескриптор снова годен"
        );
        assert_eq!(o.log_refs(), 1);
        cs.hide(h, Rights::NONE, &mut o).unwrap();
        assert!(cs.drop_hidden(h, &mut o));
        assert!(!cs.drop_hidden(h, &mut o));
        assert_eq!((cs.count(), o.log_refs()), (2, 0), "ссылка отпущена");
        let reused = cs.insert(Cap::new(LOG, Rights::READ)).unwrap();
        let k = CSpace::<4>::INDEX_BITS;
        assert_eq!(reused.slot_index(k), h.slot_index(k));
        assert_ne!(reused, h, "поколение выросло: старый номер протух");
        assert!(!cs.unhide(h));
        let _ = (k, third);
    }

    #[test]
    fn inserted_hidden_waits_for_decision() {
        let (mut cs, mut o) = (CSpace::<3>::new(), Objs::default());
        let h = cs.insert_hidden(Cap::new(LOG, Rights::ALL)).unwrap();
        o.retain(LOG);
        assert_eq!(
            cs.get(h),
            Err(CapError::InvalidHandle),
            "до решения не находится"
        );
        assert_eq!(cs.count(), 1, "слот уже занят");
        let g = cs.insert_hidden(Cap::new(CLOCK, Rights::READ)).unwrap();
        o.retain(CLOCK);
        assert_eq!(
            cs.insert(Cap::new(LOG, Rights::READ)),
            Err(CapError::Full),
            "скрытые держат места"
        );
        assert!(cs.unhide(h));
        assert_eq!(cs.get(h).unwrap().obj, LOG, "открыт под выданным номером");
        assert!(cs.drop_hidden(g, &mut o));
        assert_eq!(o.refs[ObjKind::Clock.code() as usize], 0, "ссылка отпущена");
        assert_eq!((cs.count(), o.log_refs()), (1, 1));
    }

    #[test]
    fn clear_takes_hidden_too() {
        let (mut cs, mut o) = (CSpace::<8>::new(), Objs::default());
        let h = o.grant(&mut cs, LOG, Rights::ALL);
        cs.hide(h, Rights::NONE, &mut o).unwrap();
        assert_eq!(cs.clear(&mut o), 1);
        assert_eq!((cs.count(), o.log_refs()), (0, 0));
        assert!(
            !cs.unhide(h) && !cs.drop_hidden(h, &mut o),
            "слота больше нет"
        );
    }

    #[test]
    fn clear_releases_everything() {
        let (mut cs, mut o) = (CSpace::<16>::new(), Objs::default());
        let h = o.grant(&mut cs, LOG, Rights::ALL);
        let rv = o.new_revoker(&mut cs);
        cs.mint(h, r::SAME, 7, Some(rv), &mut o).unwrap();
        cs.duplicate(rv, r::SAME, &mut o).unwrap();
        assert_eq!(cs.clear(&mut o), 4);
        assert_eq!((cs.count(), o.log_refs(), o.revokers.live()), (0, 0, 0));
    }

    /// Очищенная CSpace (разбор процесса) закрыта: ни вставка, ни скрытая вставка, ни
    /// перенос в неё capability не кладут (AUD-04: проход опроса кольца клал бы их в CSpace,
    /// которую унаследует следующий процесс в слоте); открывает её только новый процесс.
    #[test]
    fn cleared_cspace_is_closed_until_reopened() {
        let (mut cs, mut o) = (CSpace::<8>::new(), Objs::default());
        let mut other = CSpace::<8>::new();
        o.grant(&mut cs, LOG, Rights::ALL);
        let src = o.grant(&mut other, CLOCK, Rights::ALL);
        assert!(!cs.is_closed(), "новая CSpace открыта");
        cs.clear(&mut o);
        assert!(cs.is_closed());
        assert_eq!(cs.insert(Cap::new(LOG, Rights::ALL)), Err(CapError::Closed));
        assert_eq!(cs.insert_hidden(Cap::new(LOG, Rights::ALL)), Err(CapError::Closed));
        assert_eq!(transfer(&mut other, src, &mut cs, &mut o, false), Err(CapError::Closed));
        assert_eq!(other.get(src).unwrap().obj, CLOCK, "отказ переноса оставил её у отправителя");
        assert_eq!(cs.count(), 0);
        assert!(cs.reopen(), "пустую открывает новый процесс");
        assert!(!cs.is_closed());
        assert!(cs.insert(Cap::new(LOG, Rights::ALL)).is_ok());
    }

    /// Открыть можно только пустую: непустая CSpace осталась бы с чужими capabilities.
    #[test]
    fn reopen_refuses_nonempty() {
        let (mut cs, mut o) = (CSpace::<8>::new(), Objs::default());
        o.grant(&mut cs, LOG, Rights::ALL);
        assert!(!cs.reopen());
        cs.clear(&mut o);
        assert!(cs.reopen());
    }

    static CLAMPS: AtomicUsize = AtomicUsize::new(0);

    struct Counting;

    impl IndexGuard for Counting {
        fn clamp(i: usize, len: usize) -> usize {
            CLAMPS.fetch_add(1, Ordering::Relaxed);
            Arith::clamp(i, len)
        }
    }

    #[test]
    fn guard_masks_every_lookup() {
        assert_eq!(Arith::clamp(5, 8), 5);
        assert_eq!(Arith::clamp(8, 8), 0);
        assert_eq!(Arith::clamp((1 << 24) - 1, 256), 0);
        assert_eq!(Arith::clamp(0, 1), 0);
        let mut cs = CSpace::<4, Counting>::new();
        let mut o = Objs::default();
        let h = cs.insert(Cap::new(LOG, Rights::ALL)).unwrap();
        let before = CLAMPS.load(Ordering::Relaxed);
        let _ = cs.lookup(h, ObjKind::Log, Rights::READ, &mut o);
        let _ = cs.get(Handle(u32::MAX));
        assert!(
            CLAMPS.load(Ordering::Relaxed) >= before + 2,
            "поиск идёт через IndexGuard"
        );
    }
}
