// SPDX-License-Identifier: Apache-2.0
//! vcon — драйвер virtio-console в EL0 (раздел 12.7, веха M3.4; Э3, ADR 062): устройство
//! терминала для сервера терминалов `tty` по протоколу `aid.term.Device`.
//!
//! Стартовые capabilities: журнал и управляющий канал от init. Первым сообщением по нему
//! приходит конфигурация: адрес отображённого объекта памяти (данные) и capabilities —
//! регистры устройства, его прерывание, `Dma`, сам объект памяти и конец канала Device (другой
//! его конец init отдаёт `tty`). Драйвер называет себя (`INFO`) и переносит байты как есть:
//! вывод `tty` (`OUTPUT`) — в очередь передачи устройства, принятое — `tty` (`INPUT`); на
//! `BARRIER` отвечает, когда устройство забрало все буферы передачи. Строку он не ведёт и вывод
//! не толкует: это дело `tty`. Между сообщениями вывода драйвер смотрит очередь приёма — Ctrl+C
//! не ждёт конца потока вывода. Всё ожидание — одно уведомление: бит 1 — прерывание
//! устройства, бит 2 — канал Device, бит 4 — команды init.
//!
//! Размера экрана устройство в QEMU не сообщает (`VIRTIO_CONSOLE_F_SIZE` не предлагается):
//! `INFO` несёт нули, `tty` считает 80 столбцов (остаток В-Э3-3, раздел 23).
//!
//! Буферы приёма выставляются устройству только по команде `rx-on`: ввод ждёт в устройстве,
//! пока к консоли не подключён потребитель (иначе его съел бы драйвер без клиента).
//! Команда `fault-test` — проверочная для супервизора: точка останова, исключение уходит
//! обработчику процесса, и тот решает судьбу драйвера.
//!
//! Устройство недоверенное (ADR 041): номера used-колец проверяются (в пределах очереди, у
//! устройства), нарушение — устройство останавливается, выход с кодом 95; так же кончается
//! нарушение протокола Device со стороны `tty`. `tty` закрыл канал — сначала сброс (буферы
//! приёма у устройства: без сброса оно писало бы в память, которую супервизор освободит), и
//! только подтверждённый сброс разрешает выход; не подтвердился — драйвер не выходит и сообщает
//! супервизору `reset-failed`.
#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

use aid_abi::term::device::{self, FromDriver, Info, ToDriver};
use aid_abi::term::{HEADER, INPUT_MAX};
use aid_abi::{Error, channel, obj, sys};
use aid_sys::{call1, exit, failed_with, new_handle, ok, start_info, syscall, syscall8, write};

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
/// Биты состояния устройства.
const ACKNOWLEDGE: u64 = 1;
const DRIVER: u64 = 2;
const DRIVER_OK: u64 = 4;
const FEATURES_OK: u64 = 8;
/// Флаги дескриптора: устройство пишет в буфер.
const DESC_WRITE: u16 = 2;

/// Размер очереди и буфера.
const N: u16 = 16;
const BUF: u64 = 256;

// Буфер приёма — одно сообщение `INPUT`.
const _: () = assert!(BUF as usize <= INPUT_MAX);
/// Раскладка объекта памяти: каждая структура — в своей странице (4 КиБ хватает всем).
const RX_DESC: u64 = 0x0000;
const RX_AVAIL: u64 = 0x1000;
const RX_USED: u64 = 0x2000;
const TX_DESC: u64 = 0x3000;
const TX_AVAIL: u64 = 0x4000;
const TX_USED: u64 = 0x5000;
const RX_BUFS: u64 = 0x6000;
const TX_BUFS: u64 = 0x8000;

const IRQ_BIT: u64 = 1;
const CLIENT_BIT: u64 = 2;
const CONTROL_BIT: u64 = 4;

struct Dev {
    mmio: u64,
    irq: u64,
    dma: u64,
    mo: u64,
    /// Адрес объекта памяти в этом процессе.
    va: u64,
    client: u64,
    rx_seen: u16,
    tx_seen: u16,
    tx_next: u16,
    /// Устройство не вернуло ни одного буфера передачи за `TX_WAITS` (S5) — для журнала.
    tx_stalled: bool,
    tx_free: [bool; N as usize],
    /// Буферы приёма уже у устройства (`rx-on` — один раз: индекс доступного кольца
    /// только растёт).
    rx_enabled: bool,
    /// Буфер приёма у устройства (его вернёт used-кольцо приёма).
    rx_posted: [bool; N as usize],
    /// Адреса для устройства страниц буферов приёма и передачи (каждая — 4 КиБ, целиком
    /// в одной странице объекта).
    rx_pa: u64,
    tx_pa: u64,
}

/// Устройство нарушило протокол очереди: остановлено, выход с этим кодом.
const EXIT_CORRUPT: u64 = 95;
/// Чтений STATUS в ожидании сброса (уступка ЦП-ядра через 64).
const RESET_POLLS: u32 = 100_000;
/// Уступок ЦП-ядра в ожидании свободного буфера передачи.
const TX_WAITS: u32 = 1_000_000;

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

/// Адрес для этого устройства: байт `off` объекта памяти. Некогерентному устройству ядро
/// адресов не даёт (ADR 041) — тогда и драйвер не работает.
fn pa(d: &Dev, off: u64) -> Option<u64> {
    let r = syscall(sys::DMA_ADDR, [d.dma, d.mo, off, d.mmio]);
    ok(r).then_some(r[1])
}

/// Сброс устройства: подтверждён — оно больше не трогает очереди и буферы (3.1.1).
fn reset(d: &Dev) -> bool {
    w32(d, STATUS, 0);
    for i in 0..RESET_POLLS {
        if r32(d, STATUS) == 0 {
            return true;
        }
        if i % 64 == 63 {
            call1(sys::THREAD_YIELD, 0);
        }
    }
    false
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

/// Дескриптор: адрес, длина, флаги.
fn desc(d: &Dev, table: u64, i: u16, addr: u64, len: u32, flags: u16) {
    let off = table + 16 * u64::from(i);
    // SAFETY: таблица дескрипторов — внутри объекта памяти, 16 байт на дескриптор.
    unsafe {
        ((d.va + off) as *mut u64).write_volatile(addr);
        ((d.va + off + 8) as *mut u32).write_volatile(len);
        ((d.va + off + 12) as *mut u16).write_volatile(flags);
        ((d.va + off + 14) as *mut u16).write_volatile(0);
    }
}

/// Поставить дескриптор `i` в доступное кольцо и сообщить устройству.
fn offer(d: &Dev, avail: u64, queue: u64, i: u16) {
    let idx = get16(d, avail + 2);
    put16(d, avail + 4 + 2 * u64::from(idx % N), i);
    barrier();
    put16(d, avail + 2, idx.wrapping_add(1));
    barrier();
    w32(d, QUEUE_NOTIFY, queue);
}

fn setup_queue(d: &Dev, q: u64, desc_off: u64, avail_off: u64, used_off: u64) -> bool {
    w32(d, QUEUE_SEL, q);
    if r32(d, QUEUE_NUM_MAX) < u64::from(N) {
        return false;
    }
    w32(d, QUEUE_NUM, u64::from(N));
    for (reg, off) in [
        (QUEUE_DESC, desc_off),
        (QUEUE_DRIVER, avail_off),
        (QUEUE_DEVICE, used_off),
    ] {
        let Some(a) = pa(d, off) else {
            return false;
        };
        w32(d, reg, a & 0xffff_ffff);
        w32(d, reg + 4, a >> 32);
    }
    w32(d, QUEUE_READY, 1);
    true
}

/// Инициализация по спецификации (3.1.1): сброс, ACK, DRIVER, функции, очереди, DRIVER_OK.
fn init_device(d: &mut Dev) -> bool {
    if !reset(d) {
        return false;
    }
    let (Some(rx), Some(tx)) = (pa(d, RX_BUFS), pa(d, TX_BUFS)) else {
        return false;
    };
    (d.rx_pa, d.tx_pa) = (rx, tx);
    w32(d, STATUS, ACKNOWLEDGE);
    w32(d, STATUS, ACKNOWLEDGE | DRIVER);
    w32(d, DEV_FEAT_SEL, 1);
    // VIRTIO_F_VERSION_1 (бит 32) обязателен для virtio 1.x; остальное не берём.
    if r32(d, DEV_FEAT) & 1 == 0 {
        return false;
    }
    w32(d, DRV_FEAT_SEL, 0);
    w32(d, DRV_FEAT, 0);
    w32(d, DRV_FEAT_SEL, 1);
    w32(d, DRV_FEAT, 1);
    w32(d, STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK);
    if r32(d, STATUS) & FEATURES_OK == 0 {
        return false;
    }
    if !setup_queue(d, 0, RX_DESC, RX_AVAIL, RX_USED)
        || !setup_queue(d, 1, TX_DESC, TX_AVAIL, TX_USED)
    {
        return false;
    }
    w32(d, STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
    true
}

/// Все буферы приёма — устройству: с этого момента консоль принимает ввод. Повторная
/// команда ничего не делает.
fn rx_on(d: &mut Dev) {
    if d.rx_enabled {
        return;
    }
    d.rx_enabled = true;
    let rx = d.rx_pa;
    d.rx_posted = [true; N as usize];
    for i in 0..N {
        desc(
            d,
            RX_DESC,
            i,
            rx + BUF * u64::from(i),
            BUF as u32,
            DESC_WRITE,
        );
        put16(d, RX_AVAIL + 4 + 2 * u64::from(i), i);
    }
    barrier();
    put16(d, RX_AVAIL + 2, N);
    barrier();
    w32(d, QUEUE_NOTIFY, 0);
}

fn ch_write(end: u64, data: &[u8]) -> [u64; 4] {
    syscall8(
        sys::CHANNEL_WRITE,
        [end, data.as_ptr() as u64, data.len() as u64, 0, 0, 0, 0, 0],
    )
}

/// Номер из used-кольца (его пишет устройство): в пределах очереди и у устройства, иначе
/// `None` — протокол нарушен.
fn used_id(raw: u32, at_device: &[bool; N as usize]) -> Option<u16> {
    u16::try_from(raw)
        .ok()
        .filter(|&i| i < N && at_device[usize::from(i)])
}

/// Сообщение `tty`; очередь полна — подождать места, но не вечно (как ввод в `drain_rx`).
fn tell(d: &Dev, m: FromDriver<'_>) {
    let mut msg = [0u8; 32];
    let Some(n) = m.encode(&mut msg) else { return };
    for _ in 0..1000 {
        if !failed_with(ch_write(d.client, &msg[..n]), Error::WouldBlock) {
            break;
        }
        call1(sys::THREAD_YIELD, 0);
    }
}

/// Принятое устройством — `tty`; буферы — обратно устройству. `false` — протокол нарушен.
fn drain_rx(d: &mut Dev) -> bool {
    loop {
        let used = get16(d, RX_USED + 2);
        barrier();
        if used == d.rx_seen {
            return true;
        }
        let e = RX_USED + 4 + 8 * u64::from(d.rx_seen % N);
        let Some(id) = used_id(get32(d, e), &d.rx_posted) else {
            return false;
        };
        d.rx_posted[usize::from(id)] = false;
        let len = (get32(d, e + 4) as u64).min(BUF);
        // SAFETY: буфер приёма `id` — внутри объекта памяти, len ≤ BUF.
        let data = unsafe {
            core::slice::from_raw_parts(
                (d.va + RX_BUFS + BUF * u64::from(id)) as *const u8,
                len as usize,
            )
        };
        // Принятое — `tty` как есть. Он не успевает — ждём его, но не вечно: консоль не теряет
        // ввод зря. Пустой буфер (устройство вернуло нулевую длину) — не сообщение.
        let mut msg = [0u8; HEADER + BUF as usize];
        if let Some(n) = FromDriver::Input(data).encode(&mut msg).filter(|_| !data.is_empty()) {
            for _ in 0..1000 {
                if !failed_with(ch_write(d.client, &msg[..n]), Error::WouldBlock) {
                    break;
                }
                call1(sys::THREAD_YIELD, 0);
            }
        }
        d.rx_seen = d.rx_seen.wrapping_add(1);
        d.rx_posted[usize::from(id)] = true;
        offer(d, RX_AVAIL, 0, id);
    }
}

/// Освободить буферы передачи, которые устройство уже отправило. `false` — протокол нарушен.
fn drain_tx(d: &mut Dev) -> bool {
    loop {
        let used = get16(d, TX_USED + 2);
        barrier();
        if used == d.tx_seen {
            return true;
        }
        let busy = d.tx_free.map(|f| !f);
        let Some(id) = used_id(get32(d, TX_USED + 4 + 8 * u64::from(d.tx_seen % N)), &busy) else {
            return false;
        };
        d.tx_free[usize::from(id)] = true;
        d.tx_seen = d.tx_seen.wrapping_add(1);
    }
}

/// Отправить байты клиента устройству кусками по `BUF`. `false` — протокол нарушен.
fn transmit(d: &mut Dev, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        let n = data.len().min(BUF as usize);
        // Буферы передачи возвращает устройство — недоверенное (S5): не вернуло ни одного за
        // `TX_WAITS` уступок ЦП-ядра — нарушение протокола, а не вечное ожидание.
        let mut waits = 0u32;
        let slot = loop {
            if !drain_tx(d) {
                return false;
            }
            let start = d.tx_next;
            if let Some(i) = (0..N)
                .map(|k| (start + k) % N)
                .find(|&i| d.tx_free[i as usize])
            {
                break i;
            }
            if waits == TX_WAITS {
                d.tx_stalled = true;
                return false;
            }
            waits += 1;
            call1(sys::THREAD_YIELD, 0);
        };
        d.tx_free[slot as usize] = false;
        d.tx_next = (slot + 1) % N;
        let off = TX_BUFS + BUF * u64::from(slot);
        // SAFETY: буфер передачи `slot` — внутри объекта памяти, n ≤ BUF.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), (d.va + off) as *mut u8, n) };
        let addr = d.tx_pa + BUF * u64::from(slot);
        desc(d, TX_DESC, slot, addr, n as u32, 0);
        offer(d, TX_AVAIL, 1, slot);
        data = &data[n..];
    }
    true
}

/// Дождаться, пока устройство вернёт все буферы передачи (барьер вывода). Устройство
/// недоверенное (S5): не вернуло за `TX_WAITS` уступок ЦП-ядра — `false`, как в `transmit`.
fn tx_idle(d: &mut Dev) -> bool {
    for _ in 0..=TX_WAITS {
        if !drain_tx(d) {
            return false;
        }
        if d.tx_free.iter().all(|&f| f) {
            return true;
        }
        call1(sys::THREAD_YIELD, 0);
    }
    d.tx_stalled = true;
    false
}

/// Устройство нарушило протокол очереди: остановить; остановилось — выход.
fn corrupt(d: &Dev, n: u64, ctl: u64, log: u64) -> ! {
    write(
        log,
        if d.tx_stalled {
            "vcon: устройство не возвращает буферы передачи — устройство остановлено"
        } else {
            "vcon: в used-кольце чужой номер — устройство остановлено"
        },
    );
    if reset(d) {
        exit(EXIT_CORRUPT)
    }
    park(n, ctl, log)
}

/// Сброс не подтвердился: не выходить (память буферов ещё может писать устройство),
/// супервизору — `reset-failed`; его команды по-прежнему исполняются.
fn park(n: u64, ctl: u64, log: u64) -> ! {
    write(
        log,
        "vcon: устройство не подтвердило сброс — память DMA удерживается, драйвер ждёт супервизора",
    );
    ch_write(ctl, b"reset-failed");
    loop {
        let bits = call1(sys::NOTIFY_WAIT, n)[1];
        if bits & CONTROL_BIT != 0 {
            park_control(ctl, log);
        }
    }
}

/// Команды супервизора драйверу, не подтвердившему сброс: только проверочная остановка.
fn park_control(ctl: u64, log: u64) {
    let mut buf = [0u8; 16];
    let mut none = [0u32; 1];
    loop {
        let r = syscall8(
            sys::CHANNEL_READ,
            [
                ctl,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
                none.as_mut_ptr() as u64,
                1,
                0,
                0,
                0,
            ],
        );
        if r[0] != 0 {
            return;
        }
        if &buf[..r[1] as usize] == b"fault-test" {
            write(
                log,
                "vcon: проверочная точка останова по команде супервизора",
            );
            // SAFETY: точка останова лишь передаёт управление обработчику исключений
            // процесса; память и регистры она не меняет.
            unsafe { asm!("brk #0x7c", options(nomem, nostack)) };
        }
    }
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
    PANIC_MMIO.store(u64::from(caps[0]), Ordering::Relaxed);
    PANIC_CTL.store(ctl, Ordering::Relaxed);
    let mut d = Dev {
        mmio: u64::from(caps[0]),
        irq: u64::from(caps[1]),
        dma: u64::from(caps[2]),
        mo: u64::from(caps[3]),
        va: u64::from_le_bytes(cfg),
        client: u64::from(caps[4]),
        rx_seen: 0,
        tx_seen: 0,
        tx_next: 0,
        tx_stalled: false,
        tx_free: [true; N as usize],
        rx_enabled: false,
        rx_posted: [false; N as usize],
        rx_pa: 0,
        tx_pa: 0,
    };
    // Прерывание — до инициализации устройства: линия в DT — фронт, и фронт, пришедший
    // до включения линии, не повторился бы.
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    if !ok(syscall(sys::IRQ_BIND, [d.irq, n, IRQ_BIT, 0])) {
        write(log, "vcon: прерывание не привязано");
        exit(94);
    }
    if !init_device(&mut d) {
        write(log, "vcon: устройство не приняло инициализацию");
        exit(93);
    }
    syscall(sys::CHANNEL_BIND, [d.client, n, CLIENT_BIT, 0]);
    syscall(sys::CHANNEL_BIND, [ctl, n, CONTROL_BIT, 0]);
    // Первым драйвер называет себя: за устройством — ANSI-терминал, размера оно не сообщает,
    // BREAK у него нет, порт с ядром не делится (кусок вывода — любой).
    tell(&d, FromDriver::Info(Info { kind: device::VIRTIO, flags: device::ANSI, cols: 0, rows: 0, chunk: 0 }));
    write(log, "vcon: virtio-console готов");
    ch_write(ctl, b"ready");
    let mut buf = [0u8; channel::DATA_MAX];
    // Буфер — на любое число capabilities (S7): с меньшим сообщение клиента с ними застряло
    // бы в очереди навсегда, а с одной она оседала бы в CSpace драйвера.
    let mut caps = [0u32; channel::CAPS_MAX];
    loop {
        let bits = call1(sys::NOTIFY_WAIT, n)[1];
        if bits & IRQ_BIT != 0 {
            let isr = r32(&d, INT_STATUS);
            w32(&d, INT_ACK, isr);
            syscall(sys::IRQ_ACK, [d.irq, 0, 0, 0]);
        }
        if !drain_rx(&mut d) || !drain_tx(&mut d) {
            corrupt(&d, n, ctl, log);
        }
        loop {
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
            // Capabilities в протоколе Device нет: закрыть (и это нарушение).
            let count = (r[2] as usize).min(caps.len());
            if r[0] == 0 {
                for &h in &caps[..count] {
                    call1(sys::HANDLE_CLOSE, u64::from(h));
                }
            } else {
                if r[0] as i64 == Error::PeerClosed.status() {
                    // Буферы приёма у устройства: выход — только после подтверждённого сброса.
                    if !reset(&d) {
                        park(n, ctl, log);
                    }
                    write(
                        log,
                        "vcon: tty закрыл канал — устройство сброшено, драйвер завершается",
                    );
                    exit(0);
                }
                break;
            }
            match device::parse_to_driver(&buf[..(r[1] as usize).min(buf.len())], count) {
                Ok(ToDriver::Output(data)) => {
                    if !transmit(&mut d, data) {
                        corrupt(&d, n, ctl, log);
                    }
                }
                // Барьер вывода: ответить, когда устройство забрало все буферы передачи.
                Ok(ToDriver::Barrier) => {
                    if !tx_idle(&mut d) {
                        corrupt(&d, n, ctl, log);
                    }
                    tell(&d, FromDriver::Barrier);
                }
                Err(_) => {
                    write(log, "vcon: tty нарушил протокол — устройство останавливается");
                    if !reset(&d) {
                        park(n, ctl, log);
                    }
                    exit(EXIT_CORRUPT);
                }
            }
            // Между сообщениями вывода — приём: ввод (Ctrl+C) не ждёт конца потока вывода.
            if !drain_rx(&mut d) {
                corrupt(&d, n, ctl, log);
            }
        }
        // Команды — после данных клиента: всё, что клиент успел отдать, уйдёт в устройство
        // раньше, чем команда (например, проверочная точка останова) изменит состояние.
        if bits & CONTROL_BIT != 0 {
            control(&mut d, ctl, log);
        }
    }
}

/// Команды init по управляющему каналу.
fn control(d: &mut Dev, ctl: u64, log: u64) {
    let mut buf = [0u8; 16];
    let mut none = [0u32; 1];
    loop {
        let r = syscall8(
            sys::CHANNEL_READ,
            [
                ctl,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
                none.as_mut_ptr() as u64,
                1,
                0,
                0,
                0,
            ],
        );
        if r[0] != 0 {
            return;
        }
        match &buf[..r[1] as usize] {
            b"rx-on" => rx_on(d),
            b"fault-test" => {
                write(
                    log,
                    "vcon: проверочная точка останова по команде супервизора",
                );
                // SAFETY: точка останова лишь передаёт управление обработчику исключений
                // процесса; память и регистры она не меняет.
                unsafe { asm!("brk #0x7c", options(nomem, nostack)) };
            }
            _ => {}
        }
    }
}

/// Регистры устройства и управляющий канал для обработчика паники (0 — ещё не получены).
static PANIC_MMIO: AtomicU64 = AtomicU64::new(0);
static PANIC_CTL: AtomicU64 = AtomicU64::new(0);

/// Паника (S6): DMA устройства остановить и здесь — ограниченный сброс. Подтвердился — выход
/// 95 (устройство сброшено, супервизор может отпустить память). Нет — как `park`: не выходить
/// (клиент по `PEER_CLOSED` отдал бы окно, куда устройство ещё пишет), супервизору —
/// `reset-failed`, и ждать вечно. До получения устройства сбрасывать нечего — выход 101.
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let mmio = PANIC_MMIO.load(Ordering::Relaxed);
    if mmio == 0 {
        exit(101)
    }
    syscall(sys::MMIO_WRITE, [mmio, STATUS, 4, 0]);
    for i in 0..RESET_POLLS {
        if syscall(sys::MMIO_READ, [mmio, STATUS, 4, 0])[1] == 0 {
            exit(95);
        }
        if i % 64 == 63 {
            call1(sys::THREAD_YIELD, 0);
        }
    }
    let ctl = PANIC_CTL.load(Ordering::Relaxed);
    let msg = b"reset-failed";
    syscall8(
        sys::CHANNEL_WRITE,
        [ctl, msg.as_ptr() as u64, msg.len() as u64, 0, 0, 0, 0, 0],
    );
    let [st, n, _, _] = call1(sys::NOTIFY_CREATE, 0);
    loop {
        if st == 0 {
            call1(sys::NOTIFY_WAIT, n);
        } else {
            // Уведомления нет — ждать уступками ЦП-ядра (выходить нельзя).
            call1(sys::THREAD_YIELD, 0);
        }
    }
}
