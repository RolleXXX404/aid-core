// SPDX-License-Identifier: Apache-2.0
//! vblk — драйвер virtio-blk в EL0 (раздел 12.7), протокол `aid.block.Device`
//! (`aid_abi::blk`, раздел 20.3).
//!
//! Стартовые capabilities: журнал и управляющий канал от init. Первым сообщением по нему
//! приходит конфигурация: адрес отображённого объекта памяти драйвера (очередь и заголовки
//! запросов) и capabilities — регистры устройства, его прерывание, `Dma`, сам объект памяти
//! и конец клиентского канала.
//!
//! Данные запросов устройство читает и пишет прямо в окне клиента — объекте памяти, который
//! клиент отдаёт `ATTACH`, — без копий через драйвер. Запросов в полёте до
//! `blk::MAX_INFLIGHT`; пока дескрипторов или мест не хватает, новые запросы ждут в канале
//! (обратное давление). `ATTACH` и `FLUSH` — барьеры: пока прежние запросы не завершены,
//! канал не читается (`FLUSH` иначе ответил бы раньше записей, поданных до него). Всё ожидание — один порт: прерывание, клиент, управление.
//!
//! Клиент ушёл — запросы без ответа отменяются: устройство сбрасывается, его DMA остановлен,
//! и окно клиента можно освобождать (доверенный DMA, 12.5). Затем драйвер завершается.
//!
//! Устройство недоверенное (ADR 041): цепочки дескрипторов учитываются тенью (`aid_virtq`),
//! от устройства берутся только номера голов из used-кольца и они проверяются. Нарушение
//! протокола — устройство останавливается, запросы в полёте получают `INTERNAL`, драйвер
//! выходит с кодом 95. Сброс ждётся ограниченно; не подтвердился — DMA устройства не
//! доказанно остановлен, и драйвер не выходит (выход отпустил бы окно клиента и память
//! очередей): он отвечает `BAD_STATE` и сообщает супервизору `reset-failed`.
//!
//! Команды супервизора по управляющему каналу (проверочные): `reset-stall` — считать, что
//! устройство не подтверждает сброс; `fault-test` — точка останова (исключение уходит
//! обработчику процесса).
#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

use aid_abi::blk::{self, Reply, Request};
use aid_abi::volume::{self, Route};
use aid_abi::{Error, channel, obj, port, sys};
use aid_sys::{call1, exit, new_handle, ok, start_info, syscall, syscall8, write};
use aid_virtq::{Chains, Corrupt, watch::Watch};

/// Регистры virtio-mmio (virtio 1.x, 4.2.2).
const DEV_FEAT: u64 = 0x010;
const DEV_FEAT_SEL: u64 = 0x014;
const DRV_FEAT: u64 = 0x020;
const DRV_FEAT_SEL: u64 = 0x024;
const QUEUE_SEL: u64 = 0x030;
const QUEUE_NUM_MAX: u64 = 0x034;
const QUEUE_NUM: u64 = 0x038;
const QUEUE_READY: u64 = 0x044;
const QUEUE_NOTIFY: u64 = 0x050;
const INT_STATUS: u64 = 0x060;
const INT_ACK: u64 = 0x064;
const STATUS: u64 = 0x070;
const QUEUE_DESC: u64 = 0x080;
const QUEUE_DRIVER: u64 = 0x090;
const QUEUE_DEVICE: u64 = 0x0a0;
const CONFIG_GENERATION: u64 = 0x0fc;
/// Конфигурация virtio-blk (5.2.4): ёмкость (секторов по 512 байт) и размер блока.
const CFG_CAPACITY: u64 = 0x100;
const CFG_BLK_SIZE: u64 = 0x114;
/// Биты состояния устройства.
const ACKNOWLEDGE: u64 = 1;
const DRIVER: u64 = 2;
const DRIVER_OK: u64 = 4;
const FEATURES_OK: u64 = 8;
/// Функции virtio-blk (5.2.3), первое слово.
const F_RO: u64 = 1 << 5;
const F_BLK_SIZE: u64 = 1 << 6;
const F_FLUSH: u64 = 1 << 9;
/// Флаги дескриптора: продолжение цепочки, устройство пишет в буфер.
const DESC_NEXT: u16 = 1;
const DESC_WRITE: u16 = 2;
/// Типы запросов virtio-blk и статусы.
const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const S_OK: u8 = 0;
const S_UNSUPP: u8 = 2;

/// Дескрипторов в очереди.
const N: u16 = 64;
/// Куски данных — по 4 КиБ: страница объекта памяти не меньше, и кусок не пересекает
/// границу кадра.
const CHUNK: u64 = 4096;
/// Цепочка запроса: заголовок, куски данных (смещение в окне может быть невыровненным),
/// статус.
const MAX_CHAIN: usize = (blk::MAX_BYTES / CHUNK) as usize + 3;
const SLOTS: usize = blk::MAX_INFLIGHT;
/// Раскладка объекта памяти драйвера: дескрипторы, доступное и использованное кольца,
/// заголовки запросов (по 32 байта на место: 16 — заголовок, байт 16 — статус).
const DESC: u64 = 0x0000;
const AVAIL: u64 = 0x1000;
const USED: u64 = 0x2000;
const HDRS: u64 = 0x3000;

/// Ключи порта.
const KEY_IRQ: u64 = 1;
const KEY_CLIENT: u64 = 2;
const KEY_CONTROL: u64 = 3;
/// Код выхода: устройство нарушило протокол очереди (остановлено).
const EXIT_CORRUPT: u64 = 95;

/// Место запроса в полёте.
#[derive(Clone, Copy)]
struct Slot {
    used: bool,
    tag: u32,
    head: u16,
}

struct Dev {
    mmio: u64,
    irq: u64,
    dma: u64,
    mo: u64,
    /// Адрес объекта памяти драйвера в этом процессе.
    va: u64,
    client: u64,
    capacity: u64,
    block: u64,
    flags: u64,
    /// Окна разделов и отдельное окно прямого канала v0.
    windows: [Option<(u64, u64)>; volume::SESSIONS + 1],
    /// ATTACH или DETACH до завершения запросов в полёте. Нулевой объект
    /// означает снятие окна. Номер проверен при разборе Route.
    pending: Option<(usize, u32, u64, u64)>,
    /// `FLUSH`, ждущий завершения запросов в полёте (S2): сброс кэша устройства делает
    /// долговечным только уже завершённое — поданную раньше, а ещё не завершённую запись
    /// ответ `FLUSH` обогнал бы.
    held_flush: Option<Request>,
    /// Дескрипторы: свободные и цепочки у устройства (тень — в памяти драйвера).
    chains: Chains<{ N as usize }>,
    slots: [Slot; SLOTS],
    /// Место запроса по голове его цепочки.
    slot_of: [u8; N as usize],
    used_seen: u16,
    /// Заказ супервизора: устройство «не подтверждает» сброс.
    stall_reset: bool,
    #[cfg(debug_assertions)]
    hold_used: bool,
}

fn r32(d: &Dev, off: u64) -> u64 {
    syscall(sys::MMIO_READ, [d.mmio, off, 4, 0])[1]
}

fn w32(d: &Dev, off: u64, v: u64) {
    syscall(sys::MMIO_WRITE, [d.mmio, off, 4, v]);
}

/// Барьер перед уведомлением устройства и после чтения индекса, записанного им.
fn barrier() {
    // SAFETY: только упорядочивание обращений к памяти.
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
}

fn put16(d: &Dev, off: u64, v: u16) {
    // SAFETY: смещение — внутри отображённого объекта памяти драйвера (64 КиБ).
    unsafe { ((d.va + off) as *mut u16).write_volatile(v) }
}

fn get16(d: &Dev, off: u64) -> u16 {
    // SAFETY: как в put16.
    unsafe { ((d.va + off) as *const u16).read_volatile() }
}

fn get32(d: &Dev, off: u64) -> u32 {
    // SAFETY: как в put16.
    unsafe { ((d.va + off) as *const u32).read_volatile() }
}

fn put_bytes(d: &Dev, off: u64, b: &[u8]) {
    // SAFETY: как в put16; вызывающий держит `off + b.len()` в пределах объекта.
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), (d.va + off) as *mut u8, b.len()) }
}

fn get8(d: &Dev, off: u64) -> u8 {
    // SAFETY: как в put16.
    unsafe { ((d.va + off) as *const u8).read_volatile() }
}

/// Адрес для этого устройства: байт `off` объекта памяти `mo` (страница закрепляется).
/// Некогерентному устройству ядро адреса не даёт (ADR 041).
fn dma_addr(d: &Dev, mo: u64, off: u64) -> Option<u64> {
    let r = syscall(sys::DMA_ADDR, [d.dma, mo, off, d.mmio]);
    ok(r).then_some(r[1])
}

/// Дескриптор `i`: адрес, длина, флаги, следующий.
fn desc(d: &Dev, i: u16, addr: u64, len: u32, flags: u16, next: u16) {
    let off = DESC + 16 * u64::from(i);
    // SAFETY: таблица дескрипторов — внутри объекта памяти, 16 байт на дескриптор.
    unsafe {
        ((d.va + off) as *mut u64).write_volatile(addr);
        ((d.va + off + 8) as *mut u32).write_volatile(len);
        ((d.va + off + 12) as *mut u16).write_volatile(flags);
        ((d.va + off + 14) as *mut u16).write_volatile(next);
    }
}

/// Поле конфигурации в 64 бита — двумя чтениями, согласованными по поколению (4.2.2.2).
/// Устройство недоверенное (S5): поколение, меняющееся при каждом чтении, — не вечный цикл,
/// а отказ инициализации.
fn config64(d: &Dev, off: u64) -> Option<u64> {
    for _ in 0..CONFIG_TRIES {
        let g = r32(d, CONFIG_GENERATION);
        let v = r32(d, off) | (r32(d, off + 4) << 32);
        if r32(d, CONFIG_GENERATION) == g {
            return Some(v);
        }
    }
    None
}

/// Попыток согласованного чтения конфигурации.
const CONFIG_TRIES: u32 = 64;

/// Инициализация по спецификации (3.1.1): сброс, ACK, DRIVER, функции, очередь, DRIVER_OK.
fn init_device(d: &mut Dev) -> bool {
    if !reset(d) {
        return false;
    }
    w32(d, STATUS, ACKNOWLEDGE);
    w32(d, STATUS, ACKNOWLEDGE | DRIVER);
    w32(d, DEV_FEAT_SEL, 1);
    // VIRTIO_F_VERSION_1 (бит 32) обязателен для virtio 1.x.
    if r32(d, DEV_FEAT) & 1 == 0 {
        return false;
    }
    w32(d, DEV_FEAT_SEL, 0);
    let take = r32(d, DEV_FEAT) & (F_RO | F_BLK_SIZE | F_FLUSH);
    w32(d, DRV_FEAT_SEL, 0);
    w32(d, DRV_FEAT, take);
    w32(d, DRV_FEAT_SEL, 1);
    w32(d, DRV_FEAT, 1);
    w32(d, STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK);
    if r32(d, STATUS) & FEATURES_OK == 0 {
        return false;
    }
    let Some(capacity) = config64(d, CFG_CAPACITY) else {
        return false;
    };
    d.capacity = capacity;
    d.block = if take & F_BLK_SIZE != 0 {
        r32(d, CFG_BLK_SIZE)
    } else {
        blk::SECTOR
    };
    d.flags = if take & F_RO != 0 { blk::F_RO } else { 0 }
        | if take & F_FLUSH != 0 { blk::F_FLUSH } else { 0 };
    w32(d, QUEUE_SEL, 0);
    if r32(d, QUEUE_NUM_MAX) < u64::from(N) {
        return false;
    }
    w32(d, QUEUE_NUM, u64::from(N));
    for (reg, off) in [
        (QUEUE_DESC, DESC),
        (QUEUE_DRIVER, AVAIL),
        (QUEUE_DEVICE, USED),
    ] {
        let Some(a) = dma_addr(d, d.mo, off) else {
            return false;
        };
        w32(d, reg, a & 0xffff_ffff);
        w32(d, reg + 4, a >> 32);
    }
    w32(d, QUEUE_READY, 1);
    w32(d, STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
    r32(d, STATUS) & (DRIVER_OK | aid_virtio::STATUS_ERROR) == DRIVER_OK
}

/// Команда reset-stall от супервизора имитирует неподтверждённый сброс.
/// Сам сброс всё равно выполняется, чтобы проверка не оставляла активный DMA.
fn reset(d: &Dev) -> bool {
    aid_virtio::reset(d.mmio) && !d.stall_reset
}

fn reply(d: &Dev, tag: u32, status: i64, a: u64, b: u64) {
    let r = Reply {
        tag,
        status: status as i32,
        a,
        b,
    }
    .to_bytes();
    syscall8(
        sys::CHANNEL_WRITE,
        [d.client, r.as_ptr() as u64, r.len() as u64, 0, 0, 0, 0, 0],
    );
}

/// Читать ли канал: не ждёт `ATTACH` и хватит места на самый длинный запрос — дескрипторов
/// и свободного места запроса.
fn has_room(d: &Dev) -> bool {
    d.pending.is_none()
        && d.held_flush.is_none()
        && d.chains.available() >= MAX_CHAIN
        && d.slots.iter().any(|s| !s.used)
}

/// Придержанный `FLUSH` — когда в полёте ничего нет.
fn release_flush(d: &mut Dev) {
    if d.slots.iter().any(|s| s.used) {
        return;
    }
    if let Some(q) = d.held_flush.take()
        && let Err(e) = submit(d, &q, Route::DIRECT)
    {
        reply(d, q.tag, e.status(), 0, 0);
    }
}

/// Поставить цепочку `chain` (её дескрипторы уже заполнены) в доступное кольцо.
fn offer(d: &Dev, head: u16) {
    let idx = get16(d, AVAIL + 2);
    put16(d, AVAIL + 4 + 2 * u64::from(idx % N), head);
    barrier();
    put16(d, AVAIL + 2, idx.wrapping_add(1));
    barrier();
    w32(d, QUEUE_NOTIFY, 0);
}

/// Куски окна `[off, off + len)` для устройства: (адрес, длина), не больше `MAX_CHAIN − 2`.
fn chunks(d: &Dev, mo: u64, mut off: u64, mut len: u64, out: &mut [(u64, u32)]) -> Option<usize> {
    let mut n = 0;
    while len > 0 {
        let take = (CHUNK - off % CHUNK).min(len);
        *out.get_mut(n)? = (dma_addr(d, mo, off)?, take as u32);
        n += 1;
        off += take;
        len -= take;
    }
    Some(n)
}

/// Запрос к устройству: заголовок, данные (`write` — устройство пишет в окно), статус.
/// Ответ клиенту придёт с завершением; отказ до отправки — сразу.
fn submit(d: &mut Dev, q: &Request, slot: usize) -> Result<(), Error> {
    let (kind, data_len) = match q.op {
        blk::READ | blk::WRITE => {
            if q.count == 0 {
                return Err(Error::InvalidArgs);
            }
            let len = u64::from(q.count) * blk::SECTOR;
            if len > blk::MAX_BYTES {
                return Err(Error::InvalidArgs);
            }
            if q.sector
                .checked_add(u64::from(q.count))
                .is_none_or(|e| e > d.capacity)
            {
                return Err(Error::OutOfRange);
            }
            if q.op == blk::WRITE && d.flags & blk::F_RO != 0 {
                return Err(Error::AccessDenied);
            }
            (if q.op == blk::READ { T_IN } else { T_OUT }, len)
        }
        blk::FLUSH => {
            if d.flags & blk::F_FLUSH == 0 {
                return Err(Error::NotSupported);
            }
            (T_FLUSH, 0)
        }
        _ => return Err(Error::NotSupported),
    };
    let mut parts = [(0u64, 0u32); MAX_CHAIN - 2];
    let n = if data_len > 0 {
        let (mo, size) = d.windows[slot].ok_or(Error::BadState)?;
        if q.offset.checked_add(data_len).is_none_or(|e| e > size) {
            return Err(Error::OutOfRange);
        }
        chunks(d, mo, q.offset, data_len, &mut parts).ok_or(Error::Internal)?
    } else {
        0
    };
    let s = d
        .slots
        .iter()
        .position(|s| !s.used)
        .ok_or(Error::NoResources)?;
    if d.chains.available() < n + 2 {
        return Err(Error::NoResources);
    }
    // Заголовок запроса и байт статуса — в месте `s`.
    let hdr_off = HDRS + 32 * s as u64;
    let mut hdr = [0u8; 16];
    hdr[0..4].copy_from_slice(&kind.to_le_bytes());
    hdr[8..16].copy_from_slice(&q.sector.to_le_bytes());
    put_bytes(d, hdr_off, &hdr);
    put_bytes(d, hdr_off + 16, &[0xff]);
    let (Some(hdr_pa), Some(st_pa)) = (dma_addr(d, d.mo, hdr_off), dma_addr(d, d.mo, hdr_off + 16))
    else {
        return Err(Error::Internal);
    };
    // Дескрипторы цепочки; её связи запоминает и тень.
    let mut ids = [0u16; MAX_CHAIN];
    d.chains
        .issue(&mut ids[..n + 2])
        .ok_or(Error::NoResources)?;
    let data_flags = if kind == T_IN { DESC_WRITE } else { 0 };
    desc(d, ids[0], hdr_pa, 16, DESC_NEXT, ids[1]);
    for (k, &(addr, len)) in parts[..n].iter().enumerate() {
        desc(d, ids[k + 1], addr, len, data_flags | DESC_NEXT, ids[k + 2]);
    }
    desc(d, ids[n + 1], st_pa, 1, DESC_WRITE, 0);
    d.slots[s] = Slot {
        used: true,
        tag: q.tag,
        head: ids[0],
    };
    d.slot_of[usize::from(ids[0])] = s as u8;
    offer(d, ids[0]);
    Ok(())
}

/// Завершённые устройством запросы — ответы клиенту; дескрипторы и места — обратно.
/// Индекс и номера used-кольца пишет устройство: индекс не убегает дальше выданного, номер —
/// голова выданной цепочки (`aid_virtq`), иначе `Corrupt`.
fn complete(d: &mut Dev) -> Result<(), Corrupt> {
    let idx = get16(d, USED + 2);
    barrier();
    let fresh = d.chains.fresh(d.used_seen, idx)?;
    for _ in 0..fresh {
        let id = get32(d, USED + 4 + 8 * u64::from(d.used_seen % N));
        d.used_seen = d.used_seen.wrapping_add(1);
        let (head, _) = d.chains.complete(id)?;
        // Место по голове — память драйвера: у выданной цепочки оно всегда есть.
        let s = usize::from(d.slot_of[usize::from(head)]);
        let slot = d
            .slots
            .get(s)
            .copied()
            .filter(|x| x.used && x.head == head)
            .ok_or(Corrupt::NotHead)?;
        let status = match get8(d, HDRS + 32 * s as u64 + 16) {
            S_OK => 0,
            S_UNSUPP => Error::NotSupported.status(),
            _ => Error::Internal.status(),
        };
        d.slots[s].used = false;
        reply(d, slot.tag, status, 0, 0);
    }
    Ok(())
}

/// Устройство нарушило протокол очереди: остановить его, запросам в полёте — `INTERNAL`.
/// Остановилось — выход (супервизор перезапустит); нет — ждать супервизора, не отпуская
/// память DMA.
fn fail(d: &mut Dev, port: u64, ctl: u64, log: u64, why: Corrupt) -> ! {
    fail_device(
        d, port, ctl, log,
        match why {
            Corrupt::Id => "vblk: номер в used-кольце — за очередью; устройство остановлено",
            Corrupt::NotHead => {
                "vblk: в used-кольце не голова выданной цепочки; устройство остановлено"
            }
            Corrupt::Index => "vblk: used-кольцо убежало дальше выданного; устройство остановлено",
        },
    );
}

fn fail_device(d: &mut Dev, port: u64, ctl: u64, log: u64, reason: &str) -> ! {
    write(log, reason);
    let stopped = reset(d);
    // Запросам в полёте — отказ, только если устройство остановлено: иначе клиент отдал бы
    // окно, куда оно ещё может писать (как S6).
    for s in 0..SLOTS {
        if stopped && d.slots[s].used {
            d.slots[s].used = false;
            reply(d, d.slots[s].tag, Error::Internal.status(), 0, 0);
        }
    }
    // Придержанные барьеры тоже ждут ответа: иначе клиент ждал бы их вечно.
    if let Some(q) = d.held_flush.take() {
        reply(d, q.tag, Error::Internal.status(), 0, 0);
    }
    if let Some((_, tag, mo, _)) = d.pending.take() {
        if mo != 0 {
            call1(sys::HANDLE_CLOSE, mo);
        }
        reply(d, tag, Error::Internal.status(), 0, 0);
    }
    if stopped {
        exit(EXIT_CORRUPT)
    }
    park(d, port, ctl, log)
}

/// Сброс не подтвердился: не выходить. Запросы клиента — отказ `BAD_STATE`, супервизору —
/// `reset-failed`; его команды по-прежнему исполняются.
fn park(d: &mut Dev, port: u64, ctl: u64, log: u64) -> ! {
    write(
        log,
        "vblk: устройство не подтвердило сброс — память DMA удерживается, драйвер ждёт супервизора",
    );
    syscall8(
        sys::CHANNEL_WRITE,
        [ctl, b"reset-failed".as_ptr() as u64, 12, 0, 0, 0, 0, 0],
    );
    let mut buf = [0u8; channel::DATA_MAX];
    let mut caps = [0u32; channel::CAPS_MAX];
    loop {
        let [_, key, _, _] = syscall(sys::PORT_WAIT, [port, 0, 0, 0]);
        match key {
            KEY_IRQ => {
                syscall(sys::IRQ_ACK, [d.irq, 0, 0, 0]);
            }
            KEY_CONTROL => control(d, ctl, log),
            _ => loop {
                let r = syscall8(
                    sys::CHANNEL_READ,
                    [
                        d.client,
                        buf.as_mut_ptr() as u64,
                        buf.len() as u64,
                        caps.as_mut_ptr() as u64,
                        caps.len() as u64,
                        0,
                        0,
                        0,
                    ],
                );
                if r[0] != 0 {
                    break;
                }
                for &h in &caps[..r[2] as usize] {
                    call1(sys::HANDLE_CLOSE, u64::from(h));
                }
                let tag = Route::parse(&buf[..r[1] as usize]).map_or(0, |q| q.request.tag);
                reply(d, tag, Error::BadState.status(), 0, 0);
            },
        }
    }
}

/// Команды супервизора по управляющему каналу (проверочные).
fn control(d: &mut Dev, ctl: u64, log: u64) {
    let mut buf = [0u8; 32];
    loop {
        let r = syscall8(
            sys::CHANNEL_READ,
            [
                ctl,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
                0,
                0,
                0,
                0,
                0,
            ],
        );
        if r[0] != 0 {
            return;
        }
        match &buf[..r[1] as usize] {
            b"reset-stall" => d.stall_reset = true,
            #[cfg(debug_assertions)]
            b"hold-used" if d.chains.issued() == 0 => {
                d.hold_used = true;
                let _ = aid_sys::message::send(ctl, b"armed", &[]);
            }
            b"fault-test" => {
                write(
                    log,
                    "vblk: проверочная точка останова по команде супервизора",
                );
                // SAFETY: точка останова лишь передаёт управление обработчику исключений
                // процесса; память и регистры она не меняет.
                unsafe { asm!("brk #0x7c", options(nomem, nostack)) };
            }
            _ => {}
        }
    }
}

/// Запросы клиента — пока есть место на самый длинный и не ждёт `ATTACH`. `false` — клиент
/// ушёл.
fn serve(d: &mut Dev) -> bool {
    // Буферы — на любое сообщение канала: неверное не застрянет в очереди.
    let mut buf = [0u8; channel::DATA_MAX];
    let mut caps = [0u32; channel::CAPS_MAX];
    while has_room(d) {
        let r = syscall8(
            sys::CHANNEL_READ,
            [
                d.client,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
                caps.as_mut_ptr() as u64,
                caps.len() as u64,
                0,
                0,
                0,
            ],
        );
        if r[0] != 0 {
            return r[0] as i64 != Error::PeerClosed.status();
        }
        let got = &caps[..r[2] as usize];
        let route = Route::parse(&buf[..r[1] as usize]);
        // Capability несёт только ATTACH, и ровно одну; лишние — закрыть.
        let window = match (route, got) {
            (Some(r), &[mo]) if r.request.op == blk::ATTACH => Some(u64::from(mo)),
            _ => {
                for &h in got {
                    call1(sys::HANDLE_CLOSE, u64::from(h));
                }
                None
            }
        };
        let Some(Route { slot, request: q }) = route else {
            reply(d, 0, Error::InvalidArgs.status(), 0, 0);
            continue;
        };
        match q.op {
            blk::ATTACH => attach(d, &q, slot, window),
            volume::DETACH if slot != Route::DIRECT && got.is_empty() => {
                d.pending = Some((slot, q.tag, 0, 0));
                switch_window(d);
            }
            blk::INFO => reply(d, q.tag, 0, d.capacity, d.block | (d.flags << 32)),
            // Барьер, как `ATTACH`: подаётся устройству, когда прежние запросы завершены.
            blk::FLUSH if d.flags & blk::F_FLUSH != 0 && d.slots.iter().any(|s| s.used) => {
                d.held_flush = Some(q);
            }
            _ => {
                if let Err(e) = submit(d, &q, slot) {
                    reply(d, q.tag, e.status(), 0, 0);
                }
            }
        }
    }
    true
}

/// Окно клиента: объект памяти не меньше заявленного размера, с адресами для устройства.
/// Сменится оно, когда завершатся запросы в полёте (`switch_window`): они ещё пишут в
/// прежнее.
fn attach(d: &mut Dev, q: &Request, slot: usize, mo: Option<u64>) {
    let Some(mo) = mo else {
        return reply(d, q.tag, Error::InvalidArgs.status(), 0, 0);
    };
    let [st, size, _, _] = call1(sys::MEMOBJ_INFO, mo);
    let err = if st as i64 == Error::AccessDenied.status() {
        Some(Error::AccessDenied)
    } else if st != 0 || q.offset == 0 || q.offset > size {
        Some(Error::InvalidArgs)
    } else if dma_addr(d, mo, 0).is_none() {
        // Без MAP, READ и WRITE на объект адреса для устройства нет (12.5).
        Some(Error::AccessDenied)
    } else {
        None
    };
    if let Some(e) = err {
        call1(sys::HANDLE_CLOSE, mo);
        return reply(d, q.tag, e.status(), 0, 0);
    }
    d.pending = Some((slot, q.tag, mo, q.offset));
    switch_window(d);
}

/// Ждущий `ATTACH` — когда в полёте ничего нет: прежнее окно устройству больше не нужно.
fn switch_window(d: &mut Dev) {
    if d.slots.iter().any(|s| s.used) {
        return;
    }
    let Some((slot, tag, mo, size)) = d.pending.take() else {
        return;
    };
    if let Some((old, _)) = d.windows[slot].take() {
        call1(sys::HANDLE_CLOSE, old);
    }
    if mo != 0 {
        d.windows[slot] = Some((mo, size));
    }
    reply(d, tag, 0, 0, 0);
}

/// Точка входа: ядро передаёт в x0 адрес стартового сообщения.
///
/// # Safety
/// `start` указывает на стартовое сообщение (его кладёт в стек ядро, раздел 8.2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: адрес стартового сообщения — из x0, как обещает ядро.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let (Some(log), Some(ctl)) = (info.find(obj::LOG), info.find(obj::CHANNEL)) else {
        exit(91)
    };
    let (log, ctl) = (u64::from(log), u64::from(ctl));
    // Конфигурация: адрес объекта памяти и пять capabilities.
    let mut cfg = [0u8; 8];
    let mut caps = [0u32; channel::CAPS_MAX];
    let r = syscall8(
        sys::CHANNEL_READ,
        [
            ctl,
            cfg.as_mut_ptr() as u64,
            8,
            caps.as_mut_ptr() as u64,
            caps.len() as u64,
            channel::WAIT,
            0,
            0,
        ],
    );
    if !ok(r) || r[2] != 5 {
        exit(92);
    }
    aid_virtio::register_reset(u64::from(caps[0]), ctl);
    let mut d = Dev {
        mmio: u64::from(caps[0]),
        irq: u64::from(caps[1]),
        dma: u64::from(caps[2]),
        mo: u64::from(caps[3]),
        va: u64::from_le_bytes(cfg),
        client: u64::from(caps[4]),
        capacity: 0,
        block: blk::SECTOR,
        flags: 0,
        windows: [None; volume::SESSIONS + 1],
        pending: None,
        held_flush: None,
        chains: Chains::new(),
        slots: [Slot {
            used: false,
            tag: 0,
            head: 0,
        }; SLOTS],
        slot_of: [u8::MAX; N as usize],
        used_seen: 0,
        stall_reset: false,
        #[cfg(debug_assertions)]
        hold_used: false,
    };
    // Прерывание — до инициализации устройства: линия в DT — фронт, и фронт, пришедший
    // до включения линии, не повторился бы.
    let port = new_handle(call1(sys::PORT_CREATE, 0));
    if !ok(syscall(sys::PORT_BIND, [port, d.irq, KEY_IRQ, 0])) {
        write(log, "vblk: прерывание не привязано");
        aid_virtio::abort();
    }
    if !init_device(&mut d) {
        write(log, "vblk: устройство не приняло инициализацию");
        aid_virtio::abort();
    }
    syscall(sys::PORT_BIND, [port, d.client, KEY_CLIENT, 0]);
    syscall(sys::PORT_BIND, [port, ctl, KEY_CONTROL, 0]);
    write(log, "vblk: virtio-blk готов");
    syscall8(
        sys::CHANNEL_WRITE,
        [ctl, b"ready".as_ptr() as u64, 5, 0, 0, 0, 0, 0],
    );
    let mut watch = Watch::default();
    let mut reported = false;
    let mut irqs = 0u64;
    let mut rechecks = 0u64;
    loop {
        let timeout = Watch::timeout(d.chains.issued() != 0);
        let [st, key, info, _] = syscall(sys::PORT_WAIT, [port, timeout, 0, 0]);
        let timed = st as i64 == Error::TimedOut.status();
        if st != 0 && !timed {
            fail_device(&mut d, port, ctl, log, "vblk: ошибка ожидания порта");
        }
        let key = if timed { 0 } else { key };
        if key == KEY_IRQ || timed {
            // Сначала подтвердить, потом разбирать кольцо: завершение после подтверждения
            // поднимет прерывание снова. Сброс причины на устройстве
            // допустим и при пропущенном фронте. В GIC подтверждаем
            // исключительно пакет порта от этой линии.
            let isr = r32(&d, INT_STATUS);
            if isr != 0 {
                w32(&d, INT_ACK, isr);
                barrier();
            }
            if key == KEY_IRQ {
                if !ok(call1(sys::IRQ_ACK, d.irq)) {
                    fail_device(&mut d, port, ctl, log, "vblk: не подтверждено прерывание");
                }
                irqs = irqs.saturating_add(1);
            }
            if r32(&d, STATUS) & (DRIVER_OK | aid_virtio::STATUS_ERROR) != DRIVER_OK {
                fail_device(&mut d, port, ctl, log, "vblk: устройство требует сброса");
            }
        }
        if key == KEY_CONTROL {
            control(&mut d, ctl, log);
        }
        // Клиент ушёл — его запросы без ответа никому не нужны.
        if key == KEY_CLIENT && port::signals(info) & port::PEER_CLOSED != 0 {
            break;
        }
        // Стенд сохраняет обычное подтверждение IRQ, но проверяет
        // готовый ответ лишь при следующей проверке по сроку.
        #[cfg(debug_assertions)]
        if d.hold_used && d.chains.issued() != 0 && !timed {
            if !watch.progress(true, false) {
                fail_device(&mut d, port, ctl, log, "vblk: стенд не дождался срока проверки used");
            }
            continue;
        }
        let before = d.used_seen;
        if let Err(why) = complete(&mut d) {
            fail(&mut d, port, ctl, log, why);
        }
        let advanced = d.used_seen != before;
        if timed && advanced {
            rechecks += 1;
            #[cfg(debug_assertions)]
            if d.hold_used {
                d.hold_used = false;
                write(log, "@vblk-late checked=1");
            }
            if !reported {
                reported = true;
                write(log, "@vblk-recheck used=1 interval_ns=31250000");
            }
        }
        if !watch.progress(d.chains.issued() != 0, advanced) {
            fail_device(&mut d, port, ctl, log, "vblk: очередь не продвигается");
        }
        switch_window(&mut d);
        release_flush(&mut d);
        if !serve(&mut d) {
            break;
        }
    }
    // Сначала остановить DMA устройства — в окно клиента, — затем выйти.
    if !reset(&d) {
        park(&mut d, port, ctl, log);
    }
    aid_sys::write_parts(log, &[
        "@vblk-io irqs=", aid_sys::decimal(irqs, &mut [0; 20]),
        " rechecks=", aid_sys::decimal(rechecks, &mut [0; 20]),
    ]);
    write(
        log,
        "vblk: клиент закрыл канал — устройство сброшено, драйвер завершается",
    );
    exit(0)
}

/// Ошибка старта и паника проходят через один ограниченный сброс (ADR 041).
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    aid_virtio::abort()
}
