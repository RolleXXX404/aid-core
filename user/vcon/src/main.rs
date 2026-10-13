//! vcon — драйвер virtio-console в EL0 (раздел 12.7, веха M3.4).
//!
//! Стартовые capabilities: журнал и управляющий канал от init. Первым сообщением по нему
//! приходит конфигурация: адрес отображённого объекта памяти (данные) и capabilities —
//! регистры устройства, его прерывание, `Dma`, сам объект памяти и конец клиентского
//! канала. Дальше драйвер переносит байты: из клиентского канала — в очередь передачи
//! устройства, из очереди приёма — в клиентский канал. Всё ожидание — одно уведомление:
//! бит 1 — прерывание устройства, бит 2 — сообщения клиента, бит 4 — команды init.
//!
//! Буферы приёма выставляются устройству только по команде `rx-on`: ввод ждёт в устройстве,
//! пока к консоли не подключён потребитель (иначе его съел бы драйвер без клиента).
//! Команда `fault-test` — проверочная для супервизора: точка останова, исключение уходит
//! обработчику процесса, и тот решает судьбу драйвера.
#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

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
    tx_free: [bool; N as usize],
    /// Буферы приёма уже у устройства (`rx-on` — один раз: индекс доступного кольца
    /// только растёт).
    rx_enabled: bool,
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

fn pa(d: &Dev, off: u64) -> u64 {
    syscall(sys::DMA_ADDR, [d.dma, d.mo, off, 0])[1]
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
        let a = pa(d, off);
        w32(d, reg, a & 0xffff_ffff);
        w32(d, reg + 4, a >> 32);
    }
    w32(d, QUEUE_READY, 1);
    true
}

/// Инициализация по спецификации (3.1.1): сброс, ACK, DRIVER, функции, очереди, DRIVER_OK.
fn init_device(d: &Dev) -> bool {
    w32(d, STATUS, 0);
    while r32(d, STATUS) != 0 {
        core::hint::spin_loop();
    }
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
    let rx = pa(d, RX_BUFS);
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

/// Принятое устройством — клиенту; буферы — обратно устройству.
fn drain_rx(d: &mut Dev) {
    loop {
        let used = get16(d, RX_USED + 2);
        barrier();
        if used == d.rx_seen {
            break;
        }
        let e = RX_USED + 4 + 8 * u64::from(d.rx_seen % N);
        let id = (get32(d, e) as u16) % N;
        let len = (get32(d, e + 4) as u64).min(BUF);
        // SAFETY: буфер приёма `id` — внутри объекта памяти, len ≤ BUF.
        let data = unsafe {
            core::slice::from_raw_parts(
                (d.va + RX_BUFS + BUF * u64::from(id)) as *const u8,
                len as usize,
            )
        };
        // Клиент не успевает — ждём его, но не вечно: консоль не теряет ввод зря.
        for _ in 0..1000 {
            if !failed_with(ch_write(d.client, data), Error::WouldBlock) {
                break;
            }
            call1(sys::THREAD_YIELD, 0);
        }
        d.rx_seen = d.rx_seen.wrapping_add(1);
        offer(d, RX_AVAIL, 0, id);
    }
}

/// Освободить буферы передачи, которые устройство уже отправило.
fn drain_tx(d: &mut Dev) {
    loop {
        let used = get16(d, TX_USED + 2);
        barrier();
        if used == d.tx_seen {
            break;
        }
        let id = (get32(d, TX_USED + 4 + 8 * u64::from(d.tx_seen % N)) as u16) % N;
        d.tx_free[id as usize] = true;
        d.tx_seen = d.tx_seen.wrapping_add(1);
    }
}

/// Отправить байты клиента устройству кусками по `BUF`.
fn transmit(d: &mut Dev, mut data: &[u8]) {
    while !data.is_empty() {
        let n = data.len().min(BUF as usize);
        let slot = loop {
            drain_tx(d);
            let start = d.tx_next;
            if let Some(i) = (0..N)
                .map(|k| (start + k) % N)
                .find(|&i| d.tx_free[i as usize])
            {
                break i;
            }
            call1(sys::THREAD_YIELD, 0);
        };
        d.tx_free[slot as usize] = false;
        d.tx_next = (slot + 1) % N;
        let off = TX_BUFS + BUF * u64::from(slot);
        // SAFETY: буфер передачи `slot` — внутри объекта памяти, n ≤ BUF.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), (d.va + off) as *mut u8, n) };
        let addr = pa(d, off);
        desc(d, TX_DESC, slot, addr, n as u32, 0);
        offer(d, TX_AVAIL, 1, slot);
        data = &data[n..];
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
        tx_free: [true; N as usize],
        rx_enabled: false,
    };
    // Прерывание — до инициализации устройства: линия в DT — фронт, и фронт, пришедший
    // до включения линии, не повторился бы.
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    if !ok(syscall(sys::IRQ_BIND, [d.irq, n, IRQ_BIT, 0])) {
        write(log, "vcon: прерывание не привязано");
        exit(94);
    }
    if !init_device(&d) {
        write(log, "vcon: устройство не приняло инициализацию");
        exit(93);
    }
    syscall(sys::CHANNEL_BIND, [d.client, n, CLIENT_BIT, 0]);
    syscall(sys::CHANNEL_BIND, [ctl, n, CONTROL_BIT, 0]);
    write(log, "vcon: virtio-console готов");
    ch_write(ctl, b"ready");
    let mut buf = [0u8; channel::DATA_MAX];
    let mut none = [0u32; 1];
    loop {
        let bits = call1(sys::NOTIFY_WAIT, n)[1];
        if bits & IRQ_BIT != 0 {
            let isr = r32(&d, INT_STATUS);
            w32(&d, INT_ACK, isr);
            syscall(sys::IRQ_ACK, [d.irq, 0, 0, 0]);
        }
        drain_rx(&mut d);
        drain_tx(&mut d);
        loop {
            let r = syscall8(
                sys::CHANNEL_READ,
                [
                    d.client,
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
                if r[0] as i64 == Error::PeerClosed.status() {
                    write(log, "vcon: клиент закрыл канал — драйвер завершается");
                    exit(0);
                }
                break;
            }
            let len = r[1] as usize;
            transmit(&mut d, &buf[..len]);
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

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
