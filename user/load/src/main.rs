// SPDX-License-Identifier: Apache-2.0
//! `run load cpu|memory <мс>`. Один процесс на нагрузку. Время включает
//! вытеснения гостя и паузы ВМ. У процессора нет принудительной привязки.
#![no_std]
#![no_main]

use aid_abi::{args, obj, sys};
use aid_sys::{
    call1, decimal, exit,
    io::{Input, Io},
    start_info, write_parts,
};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

const LINES: usize = 16 * 1024;
#[repr(align(64))]
struct Line(AtomicU64);
static DATA: [Line; LINES] = [const { Line(AtomicU64::new(0)) }; LINES];

fn step(memory: bool, round: u64, mut x: u64) -> u64 {
    if memory {
        // Нечётный шаг обходит каждую строку 1 МиБ ровно один раз.
        // В следующем проходе проверяем записанное предыдущее значение.
        for i in 0..LINES {
            let at = (i * 97) & (LINES - 1);
            let old = DATA[at].0.load(Relaxed);
            if old != round {
                exit(96);
            }
            DATA[at].0.store(round + 1, Relaxed);
            x = x.wrapping_add(old);
        }
    } else {
        for _ in 0..LINES {
            x = x.rotate_left(13).wrapping_mul(31).wrapping_add(17);
        }
    }
    core::hint::black_box(x)
}

fn now(clock: u64) -> u64 {
    let [0, ns, ..] = call1(sys::CLOCK_READ, clock) else {
        exit(92)
    };
    ns
}

/// # Safety
/// Указатель на стартовое сообщение передаёт ядро в x0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: сообщение лежит на стеке основного потока до выхода.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let (Some(clock), Some(log)) = (info.find(obj::CLOCK), info.find(obj::LOG)) else {
        exit(91)
    };
    let clock = u64::from(clock);
    let mut io = Io::new();
    if !io.open(&info, 5_000_000_000) {
        exit(94);
    }
    let mut words = args::split(info.args());
    let mode = words.next().unwrap_or_default();
    let ms = words
        .next()
        .and_then(|b| core::str::from_utf8(b).ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    if !matches!(mode, b"cpu" | b"memory") || !(1..=60_000).contains(&ms) || words.next().is_some()
    {
        io.error(b"run load cpu|memory <1..60000 ms>\n");
        io.finish(1_000_000_000);
        exit(2)
    }
    let memory = mode == b"memory";
    let (ready, done) = if memory {
        ("load: memory ready\n", "load: memory done\n")
    } else {
        ("load: cpu ready\n", "load: cpu done\n")
    };
    if !io.write(ready.as_bytes()) {
        exit(129);
    }
    let begin = now(clock);
    let mut last = begin;
    let mut poll = begin;
    let mut peak = 0;
    let mut rounds = 0;
    let mut x = 1;
    while last.saturating_sub(begin) < ms * 1_000_000 {
        x = step(memory, rounds, x);
        rounds += 1;
        let current = now(clock);
        peak = peak.max(current.saturating_sub(last));
        last = current;
        if last.saturating_sub(poll) >= 8_000_000 {
            match io.poll() {
                Some(Input::Intr) => exit(130),
                Some(Input::Closed) => exit(129),
                _ => {}
            }
            poll = last;
        }
    }
    let (mut a, mut b, mut c, mut d) = ([0; 20], [0; 20], [0; 20], [0; 20]);
    write_parts(
        log.into(),
        &[
            "@load mode=",
            if memory { "memory" } else { "cpu" },
            " start_ns=",
            decimal(begin, &mut a),
            " elapsed_ns=",
            decimal(last.saturating_sub(begin), &mut b),
            " rounds=",
            decimal(rounds, &mut c),
            " peak_ns=",
            decimal(peak, &mut d),
        ],
    );
    if !io.write(done.as_bytes()) {
        exit(129);
    }
    io.finish(1_000_000_000);
    exit(0)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    exit(101)
}
