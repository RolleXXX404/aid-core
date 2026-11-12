//! uart — драйвер UART PL011 консоли в EL0 (веха M-b): оболочка на последовательном порту
//! платы. Ядро продолжает писать в тот же порт свой журнал; драйвер принимает ввод по
//! прерыванию и передаёт ответы клиента.
//!
//! Протокол — как у `vcon`, но без памяти очередей и DMA (UART они не нужны, супервизор их
//! не даёт): супервизор передаёт регистры, прерывание и конец канала клиента; клиент пишет
//! текст, получает строки ввода. Терминал по ту сторону порта сам ввод не отражает: драйвер
//! ведёт строку (`aid_term::Editor`: эхо, `Backspace`, `Enter`, escape-последовательности
//! клавиш) и отдаёт клиенту готовую строку с `\r` (как терминал по `Enter`): по нему оболочка
//! знает, что строка уже отражена. Вывод — через `aid_term::Output`: `\n` → `\r\n`,
//! управляющие байты отброшены, `@` в начале строки экранирован (строки `@aid:` — только у
//! ядра). В порт вывод уходит через ядро (`CONSOLE_WRITE`, ADR 054): тот же UART пишет журнал
//! ядра, и ядро передаёт куски драйвера и свои строки, не перемешивая. Приём — регистры
//! устройства напрямую; устройство недоверенное: разбор приёма за прерывание ограничен.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

use aid_abi::{Error, channel, console, obj, sys};
use aid_sys::{call1, exit, new_handle, ok, start_info, syscall, syscall8, write};
use aid_term::{ERASE, Editor, Input, Output};

const DR: u64 = 0x000;
const FR: u64 = 0x018;
const FR_RXFE: u64 = 1 << 4;
/// Писать драйверу можно только в маску и сброс прерываний (ADR 059): прочее — `ACCESS_DENIED`.
const IMSC: u64 = aid_abi::device::UART_IMSC;
const ICR: u64 = aid_abi::device::UART_ICR;
/// Прерывания приёма и тайм-аута приёма.
const RX_IRQS: u64 = (1 << 4) | (1 << 6);
/// Все источники прерываний PL011 (сброс того, что включила прошивка).
const ALL_IRQS: u64 = 0x7ff;

const IRQ_BIT: u64 = 1;
const CLIENT_BIT: u64 = 2;
const CONTROL_BIT: u64 = 4;

/// Байт приёма за одно прерывание: устройство, вечно сообщающее «FIFO не пуст», не вешает
/// драйвер; остаток поднимет прерывание снова.
const RX_BURST: u32 = 64;

/// Регистры устройства — для паники: замаскировать прерывания перед выходом.
static MMIO: AtomicU64 = AtomicU64::new(0);

struct Dev {
    mmio: u64,
    irq: u64,
    client: u64,
    editor: Editor,
    output: Output,
}

fn r32(mmio: u64, off: u64) -> u64 {
    syscall(sys::MMIO_READ, [mmio, off, 4, 0])[1]
}

fn w32(mmio: u64, off: u64, v: u64) {
    syscall(sys::MMIO_WRITE, [mmio, off, 4, v]);
}

fn ch_write(end: u64, data: &[u8]) -> [u64; 4] {
    syscall8(
        sys::CHANNEL_WRITE,
        [end, data.as_ptr() as u64, data.len() as u64, 0, 0, 0, 0, 0],
    )
}

/// Байты в порт — через ядро (`CONSOLE_WRITE`, ADR 054): тот же UART пишет журнал ядра, и
/// ядро не даёт их строкам перемешаться. Порт мёртв — ядро вернёт 0, вывод теряется (как у
/// ядра).
fn send(d: &Dev, bytes: &[u8]) {
    if !bytes.is_empty() {
        syscall(sys::CONSOLE_WRITE, [d.mmio, bytes.as_ptr() as u64, bytes.len() as u64, 0]);
    }
}

/// Текст в порт через фильтр вывода: кусками до `console::WRITE_MAX`, по возможности —
/// целыми строками (кусок ядро передаёт целиком; строку, длиннее куска, — частями, по
/// границам знаков: фильтр отдаёт знак UTF-8 целиком).
fn transmit(d: &mut Dev, data: &[u8]) {
    let mut out = [0u8; console::WRITE_MAX];
    let mut len = 0;
    let mut line_end = 0;
    for &b in data {
        let mut mapped = [0u8; aid_term::MAP_MAX];
        let n = d.output.map(b, &mut mapped);
        if len + n > out.len() {
            // Отдать до последней целой строки, остаток — в начало следующего куска.
            let cut = if line_end != 0 { line_end } else { len };
            send(d, &out[..cut]);
            out.copy_within(cut..len, 0);
            len -= cut;
            line_end = 0;
        }
        out[len..len + n].copy_from_slice(&mapped[..n]);
        len += n;
        if b == b'\n' {
            line_end = len;
        }
    }
    send(d, &out[..len]);
}

/// Принятый байт: правка строки и эхо; `Enter` — строка клиенту.
fn receive(d: &mut Dev, b: u8) {
    match d.editor.feed(b) {
        Input::Nothing => {}
        Input::Echo(c) => transmit(d, &[c]),
        Input::Erase => send(d, ERASE),
        Input::Enter => {
            transmit(d, b"\n");
            let line = d.editor.line();
            let mut out = [0u8; aid_term::LINE_MAX + 1];
            out[..line.len()].copy_from_slice(line);
            out[line.len()] = b'\r';
            ch_write(d.client, &out[..=line.len()]);
            d.editor.clear();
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
    // Конфигурация: адрес памяти (у UART не используется) и три capabilities.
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
    if !ok(r) || r[2] != 3 {
        exit(92);
    }
    let mut d = Dev {
        mmio: u64::from(caps[0]),
        irq: u64::from(caps[1]),
        client: u64::from(caps[2]),
        editor: Editor::new(),
        output: Output::new(),
    };
    MMIO.store(d.mmio, Ordering::Relaxed);
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    if !ok(syscall(sys::IRQ_BIND, [d.irq, n, IRQ_BIT, 0])) {
        write(log, "uart: прерывание не привязано");
        exit(94);
    }
    // Источники, включённые прошивкой (передача и прочие), — выключить: обработчик снимает
    // только приём.
    w32(d.mmio, ICR, ALL_IRQS);
    w32(d.mmio, IMSC, RX_IRQS);
    syscall(sys::CHANNEL_BIND, [d.client, n, CLIENT_BIT, 0]);
    syscall(sys::CHANNEL_BIND, [ctl, n, CONTROL_BIT, 0]);
    write(log, "uart: консоль PL011 готова");
    ch_write(ctl, b"ready");
    let mut buf = [0u8; channel::DATA_MAX];
    let mut caps = [0u32; channel::CAPS_MAX];
    loop {
        let bits = call1(sys::NOTIFY_WAIT, n)[1];
        if bits & IRQ_BIT != 0 {
            // Сначала снять прерывание, потом читать FIFO: байт, пришедший после последнего
            // чтения, поднимет тайм-аут приёма снова, а не застрянет до следующего нажатия.
            w32(d.mmio, ICR, RX_IRQS);
            for _ in 0..RX_BURST {
                if r32(d.mmio, FR) & FR_RXFE != 0 {
                    break;
                }
                let b = r32(d.mmio, DR) as u8;
                receive(&mut d, b);
            }
            syscall(sys::IRQ_ACK, [d.irq, 0, 0, 0]);
        }
        // Ответы клиента; capabilities в канале консоли не нужны — закрыть.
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
            if r[0] != 0 {
                if r[0] as i64 == Error::PeerClosed.status() {
                    // DMA у UART нет: сброс — только маска прерываний.
                    w32(d.mmio, IMSC, 0);
                    write(log, "uart: клиент закрыл канал — драйвер завершается");
                    exit(0);
                }
                break;
            }
            for &h in &caps[..r[2] as usize] {
                call1(sys::HANDLE_CLOSE, u64::from(h));
            }
            // Барьер вывода (`aid_term::BARRIER`): всё прежнее уже в FIFO порта — ответить.
            if r[1] == 0 {
                ch_write(d.client, aid_term::BARRIER);
                continue;
            }
            transmit(&mut d, &buf[..r[1] as usize]);
        }
        // Команд от супервизора у UART нет: прочитать и отбросить.
        if bits & CONTROL_BIT != 0 {
            let mut none = [0u32; 1];
            syscall8(
                sys::CHANNEL_READ,
                [ctl, buf.as_mut_ptr() as u64, buf.len() as u64, none.as_mut_ptr() as u64, 1, 0, 0, 0],
            );
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    // DMA у UART нет: «сброс» устройства — маска прерываний; после неё — код 95.
    let mmio = MMIO.load(Ordering::Relaxed);
    if mmio == 0 {
        exit(101)
    }
    w32(mmio, IMSC, 0);
    exit(95)
}
