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
//! ядра). Устройство недоверенное: ожидание места в FIFO и разбор приёма за прерывание
//! ограничены, порт, переставший передавать, выключается.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

use aid_abi::{Error, channel, obj, sys};
use aid_sys::{call1, exit, new_handle, ok, start_info, syscall, syscall8, write};
use aid_term::{ERASE, Editor, Input, Output};

const DR: u64 = 0x000;
const FR: u64 = 0x018;
const FR_RXFE: u64 = 1 << 4;
const FR_TXFF: u64 = 1 << 5;
const IMSC: u64 = 0x038;
const ICR: u64 = 0x044;
/// Прерывания приёма и тайм-аута приёма.
const RX_IRQS: u64 = (1 << 4) | (1 << 6);
/// Все источники прерываний PL011 (сброс того, что включила прошивка).
const ALL_IRQS: u64 = 0x7ff;

const IRQ_BIT: u64 = 1;
const CLIENT_BIT: u64 = 2;
const CONTROL_BIT: u64 = 4;

/// Опросов места в FIFO на символ: порт без тактирования не вешает драйвер.
const TX_POLLS: u32 = 100_000;
/// Подряд не переданных символов — и порт считается мёртвым (вывод выключается, как у ядра).
const DEAD_AFTER: u32 = 4;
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
    stalls: u32,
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

fn putc(d: &mut Dev, b: u8) {
    if d.stalls >= DEAD_AFTER {
        return;
    }
    for _ in 0..TX_POLLS {
        if r32(d.mmio, FR) & FR_TXFF == 0 {
            w32(d.mmio, DR, u64::from(b));
            d.stalls = 0;
            return;
        }
    }
    d.stalls += 1;
}

/// Текст в порт через фильтр вывода.
fn transmit(d: &mut Dev, data: &[u8]) {
    for &b in data {
        let mut out = [0u8; 2];
        let n = d.output.map(b, &mut out);
        for &c in &out[..n] {
            putc(d, c);
        }
    }
}

/// Принятый байт: правка строки и эхо; `Enter` — строка клиенту.
fn receive(d: &mut Dev, b: u8) {
    match d.editor.feed(b) {
        Input::Nothing => {}
        Input::Echo(c) => transmit(d, &[c]),
        Input::Erase => {
            for &c in ERASE {
                putc(d, c);
            }
        }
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
        stalls: 0,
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
