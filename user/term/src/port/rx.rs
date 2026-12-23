// SPDX-License-Identifier: Apache-2.0
//! Отложенная передача ввода PL011 серверу терминалов по aid.term.Device.

use aid_abi::term::{INPUT_MAX, device::FromDriver};

/// За один проход обслуживаем и приём PL011, и другие события порта.
pub const RX_BURST: usize = 64;

/// Возвращает true, если достигли лимита раньше, чем увидели пустую
/// FIFO. Следующий проход тогда обязателен и без нового IRQ. Считаем
/// все чтения DR, включая BREAK и байты с ошибкой кадра.
pub fn read_uart_burst(mut pop: impl FnMut() -> Option<u64>, mut deliver: impl FnMut(u64)) -> bool {
    for _ in 0..RX_BURST {
        let Some(word) = pop() else {
            return false;
        };
        deliver(word);
    }
    true
}

/// Канал ограничен числом сообщений. Одно сообщение в запасе позволяет
/// собрать малые чтения FIFO, пока tty освобождает место. Ждать на записи
/// нельзя — тот же поток обслуживает вывод и должен заметить BREAK.
pub struct UartInput {
    bytes: [u8; INPUT_MAX],
    len: usize,
    breaks: bool,
    klines: u32,
    barriers: u32,
}

impl UartInput {
    pub const fn new() -> Self {
        Self {
            bytes: [0; INPUT_MAX],
            len: 0,
            breaks: false,
            klines: 0,
            barriers: 0,
        }
    }

    /// Принять весь кусок или отказаться от него целиком.
    pub fn push(&mut self, data: &[u8]) -> bool {
        if self.breaks || data.len() > INPUT_MAX - self.len {
            return false;
        }
        let end = self.len + data.len();
        self.bytes[self.len..end].copy_from_slice(data);
        self.len = end;
        true
    }

    /// SAK прерывает ввод. Старые байты не должны дожить до нового сеанса,
    /// новые не идут в tty до передачи BREAK.
    pub fn break_line(&mut self) -> usize {
        self.breaks = true;
        self.bytes[..self.len].fill(0);
        core::mem::take(&mut self.len)
    }

    pub fn lines(&mut self, count: u32) {
        self.klines = self.klines.saturating_add(count);
    }

    pub fn barrier(&mut self) {
        self.barriers = self.barriers.saturating_add(1);
    }

    /// При отказе записи продолжаем с того же сообщения по WRITABLE.
    pub fn flush(&mut self, mut send: impl FnMut(FromDriver<'_>) -> bool) {
        if self.breaks {
            if !send(FromDriver::Break) {
                return;
            }
            self.breaks = false;
        }
        if self.klines != 0 {
            if !send(FromDriver::Klines(self.klines)) {
                return;
            }
            self.klines = 0;
        }
        while self.barriers != 0 {
            if !send(FromDriver::Barrier) {
                return;
            }
            self.barriers -= 1;
        }
        if self.len != 0 && send(FromDriver::Input(&self.bytes[..self.len])) {
            self.bytes[..self.len].fill(0);
            self.len = 0;
        }
    }
}

impl Default for UartInput {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use FromDriver::{Barrier, Break, Input, Klines};

    #[test]
    fn one_irq_can_cover_more_than_one_burst() {
        // PL011 продолжала принимать байты, пока драйвер читал FIFO.
        // Когда после 64 чтений оставалось 16 байт, нового IRQ не было.
        for n in [
            0,
            1,
            RX_BURST - 1,
            RX_BURST,
            RX_BURST + 16,
            3 * RX_BURST + 1,
        ] {
            let mut fifo = 0..n as u64;
            let mut got = Vec::new();
            let mut rounds = 0;
            let mut more = true;
            while more {
                let before = got.len();
                more = read_uart_burst(|| fifo.next(), |word| got.push(word));
                assert!(got.len() - before <= RX_BURST);
                rounds += 1;
                assert!(rounds <= n / RX_BURST + 1);
            }
            assert_eq!(rounds, n / RX_BURST + 1);
            assert_eq!(got, (0..n as u64).collect::<Vec<_>>());
        }
    }

    #[test]
    fn always_ready_fifo_cannot_monopolize_a_pass() {
        let mut count = 0;
        assert!(read_uart_burst(|| Some(0x400), |_| count += 1));
        assert_eq!(count, RX_BURST);
    }

    #[test]
    fn short_reads_survive_a_full_device_channel() {
        let mut rx = UartInput::new();
        // При очереди из 16 сообщений терялась середина «mon nope\nrun hog cpu».
        let paste = b"help\nuptime\ncores\ncpu\nmem\nproc\nirq\npool\ndev\nlog 5\ntrace 2\nmon caps\nmon nope\nrun hog cpu\n";
        let mut sent = Vec::new();
        for (i, chunk) in paste.chunks(4).enumerate() {
            assert!(rx.push(chunk));
            rx.flush(|m| {
                let Input(b) = m else { panic!() };
                if i < 16 {
                    sent.extend_from_slice(b);
                    true
                } else {
                    false
                }
            });
        }
        rx.flush(|m| {
            let Input(b) = m else { panic!() };
            sent.extend_from_slice(b);
            true
        });
        rx.flush(|_| panic!("повторная отправка"));
        assert_eq!(sent, paste);
    }

    #[test]
    fn break_discards_pending_input_and_precedes_other_messages() {
        let mut rx = UartInput::new();
        rx.lines(1);
        rx.lines(3);
        rx.barrier();
        assert!(rx.push(b"old"));
        rx.flush(|_| false);
        assert_eq!(rx.break_line(), 3);
        assert!(!rx.push(b"during"));
        rx.flush(|m| {
            assert_eq!(m, Break);
            false
        });
        assert!(!rx.push(b"still blocked"));
        rx.flush(|m| m == Break);
        assert!(rx.push(b"new"));
        for expected in [Klines(4), Barrier, Input(b"new")] {
            let mut first = true;
            rx.flush(|m| {
                if !first {
                    return false;
                }
                first = false;
                assert_eq!(m, expected);
                true
            });
            assert!(!first);
        }
        rx.flush(|_| panic!("лишнее сообщение"));
    }

    #[test]
    fn overflow_keeps_the_older_bytes_and_rejects_the_whole_burst() {
        let mut rx = UartInput::new();
        let data = [42; INPUT_MAX - 1];
        assert!(rx.push(&data));
        assert!(!rx.push(b"ij"));
        rx.flush(|m| {
            assert_eq!(m, Input(&data));
            true
        });
        assert!(rx.push(&[0; INPUT_MAX]));
        assert_eq!(rx.break_line(), INPUT_MAX);
    }
}
