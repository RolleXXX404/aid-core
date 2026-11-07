//! shell — простая оболочка AID на virtio-console (веха M3.6).
//!
//! Говорит с консолью через канал к драйверу vcon: читает строки, отражает команду в вывод
//! (у файлового ввода QEMU нет эха терминала) и выполняет. Команды: `help`, `echo`,
//! `uptime`, `cores`, `exit`. Права у оболочки — только те, что ей дали: канал консоли,
//! часы, топология и журнал.
#![no_std]
#![no_main]

use core::panic::PanicInfo;

use aid_abi::{channel, obj, power, sys};
use aid_sys::{call1, decimal, exit, start_info, syscall, syscall8, write};

/// Вывод в консоль (одним сообщением канала). Не влезшее отбрасывается по границе
/// символа — без обрывков UTF-8.
fn out(console: u64, parts: &[&str]) {
    let mut line = [0u8; 512];
    let mut len = 0;
    'fill: for p in parts {
        for c in p.chars() {
            let n = c.len_utf8();
            if len + n > line.len() {
                break 'fill;
            }
            c.encode_utf8(&mut line[len..len + n]);
            len += n;
        }
    }
    syscall8(
        sys::CHANNEL_WRITE,
        [console, line.as_ptr() as u64, len as u64, 0, 0, 0, 0, 0],
    );
}

impl Shell {
    /// Барьер вывода: пустое сообщение драйверу и ожидание пустого ответа (строки ввода в это
    /// время отбрасываются: система выключается); не дольше `limit_ns`.
    fn output_barrier(&self, limit_ns: u64) {
        out(self.console, &[]);
        let t0 = call1(sys::CLOCK_READ, self.clock)[1];
        let (mut buf, mut none) = ([0u8; 64], [0u32; 1]);
        while call1(sys::CLOCK_READ, self.clock)[1].saturating_sub(t0) < limit_ns {
            let r = syscall8(
                sys::CHANNEL_READ,
                [self.console, buf.as_mut_ptr() as u64, buf.len() as u64, none.as_mut_ptr() as u64, 1, 0, 0, 0],
            );
            if r[0] == 0 && r[1] == 0 {
                return;
            }
            if r[0] != 0 {
                let _ = aid_sys::sleep(self.clock, 1_000_000);
            }
        }
    }
}

struct Shell {
    console: u64,
    clock: u64,
    topo: u64,
    /// Право на питание системы (режим службы init); 0 — нет: `reboot`/`poweroff` недоступны.
    power: u64,
}

impl Shell {
    /// Выполнить строку; `false` — пора выходить.
    fn run(&self, line: &str) -> bool {
        let (cmd, rest) = line.split_once(' ').unwrap_or((line, ""));
        match cmd {
            "" => {}
            "help" => out(
                self.console,
                &[
                    "команды: help, echo <текст>, uptime, cores, exit",
                    if self.power != 0 { ", reboot, poweroff\n" } else { "\n" },
                ],
            ),
            "reboot" | "poweroff" if self.power != 0 => {
                out(self.console, &["система: ", cmd, "\n"]);
                // Барьер вывода (протокол консоли — `aid-term`): после команды ядро выключает
                // машину сразу, и вывод, ещё не отданный устройству, пропал бы (а байты драйвера
                // вклинились бы в итоговые строки ядра). Драйвер мёртв — ждать не дольше 2 с.
                self.output_barrier(2_000_000_000);
                let op = if cmd == "reboot" { power::REBOOT } else { power::OFF };
                // Не возвращается при успехе; вернулся — отказ.
                syscall(sys::POWER, [self.power, op, 0, 0]);
                out(self.console, &["не вышло\n"]);
            }
            "echo" => out(self.console, &[rest, "\n"]),
            "uptime" => {
                let ms = call1(sys::CLOCK_READ, self.clock)[1] / 1_000_000;
                let mut b = [0u8; 20];
                out(
                    self.console,
                    &["время работы: ", decimal(ms, &mut b), " мс\n"],
                );
            }
            "cores" => {
                let [_, online, total, _] = call1(sys::TOPOLOGY_INFO, self.topo);
                let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
                out(
                    self.console,
                    &[
                        "ЦП-ядер в сети: ",
                        decimal(online, &mut a),
                        " из ",
                        decimal(total, &mut b),
                        "\n",
                    ],
                );
            }
            "exit" => {
                out(self.console, &["до свидания\n"]);
                return false;
            }
            other => out(self.console, &["неизвестная команда: ", other, "\n"]),
        }
        true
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
    let (Some(log), Some(console), Some(clock), Some(topo)) = (
        info.find(obj::LOG),
        info.find(obj::CHANNEL),
        info.find(obj::CLOCK),
        info.find(obj::TOPOLOGY),
    ) else {
        exit(91)
    };
    let sh = Shell {
        console: u64::from(console),
        clock: u64::from(clock),
        topo: u64::from(topo),
        power: info.find(obj::POWER).map_or(0, u64::from),
    };
    write(u64::from(log), "shell: оболочка запущена");
    out(
        sh.console,
        &["оболочка AID — help для списка команд\n", "aid> "],
    );
    let mut line = [0u8; 256];
    let mut len = 0usize;
    let mut after_cr = false;
    let mut buf = [0u8; channel::DATA_MAX];
    let mut none = [0u32; 1];
    loop {
        let r = syscall8(
            sys::CHANNEL_READ,
            [
                sh.console,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
                none.as_mut_ptr() as u64,
                1,
                channel::WAIT,
                0,
                0,
            ],
        );
        if r[0] != 0 {
            // Консоль закрыта (драйвер ушёл) — выходить.
            exit(2);
        }
        for &b in &buf[..r[1] as usize] {
            // Конец строки — CR, LF или CRLF (одна строка, а не две).
            let lf_after_cr = after_cr && b == b'\n';
            after_cr = b == b'\r';
            if lf_after_cr {
                continue;
            }
            if b == b'\n' || b == b'\r' {
                let text = valid_prefix(&line[..len]);
                // Строку, завершённую `\n`, — отразить: у ввода из файла (virtio-console в
                // QEMU) эха нет. Завершённую `\r` драйвер терминала уже отразил сам (`uart`).
                if b == b'\n' {
                    out(sh.console, &[text, "\n"]);
                }
                if !sh.run(text.trim()) {
                    exit(0);
                }
                out(sh.console, &["aid> "]);
                len = 0;
            } else if len < line.len() {
                line[len] = b;
                len += 1;
            }
        }
    }
}

/// Строка из байтов ввода: длинная строка обрезана по байтам — отбросить обрывок символа
/// в конце, а не всю строку.
fn valid_prefix(bytes: &[u8]) -> &str {
    match core::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => core::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or(""),
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
