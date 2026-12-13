// SPDX-License-Identifier: Apache-2.0
//! ringcheck — проверка колец (11.4) из отдельного процесса. Память программы отображает
//! init, кольцо отдаёт ответом на `SETUP` — capability в сообщении (ADR 036). Режим — метка
//! ответа:
//! - `CHECK` — сценарии на своём кольце: пакет операций, ошибка в завершении и цепочка
//!   `LINK`, операция, которой в кольце нет, многократное ожидание и отмена, срок заявки,
//!   зарегистрированный дескриптор, IPC кольца с самим собой с capability в сообщении;
//! - `SHARED_A` — подготовить общее кольцо (группа буферов в своей памяти, слот `FIXED`,
//!   ждущий `IPC_RECV`) и завершиться;
//! - `SHARED_B` — второй процесс на том же кольце (занявший слот первого): память на месте
//!   буферов первого и его слот ему не достаются (`process::Ident`, ADR 036);
//! - `POLL` — поставить режим опроса общего кольца на ЦП-ядро, названное init, и завершиться,
//!   пока init подаёт заявки в то же кольцо (ADR 042).
//!
//! Итог — сообщением init (`REPORT`: пройдено, провалено) и кодом завершения (провалы).
#![no_std]
#![no_main]

use core::panic::PanicInfo;

use aid_abi::ipc::MsgInfo;
use aid_abi::{Error, obj, rights, ring, sys};
use aid_sys::{Ring, call1, exit, ipc, new_handle, ok, start_info, syscall, write_parts};

/// Метки сообщений init.
const SETUP: u32 = 1;
const ARMED: u32 = 2;
const READY: u32 = 3;
const REPORT: u32 = 4;
/// Режимы — метка ответа на `SETUP`.
const CHECK: u32 = 1;
const SHARED_A: u32 = 2;
const SHARED_B: u32 = 3;
/// Общее кольцо с живым владельцем чужой группы буферов (ADR 042).
const FOREIGN: u32 = 4;
/// Владелец опроса общего кольца завершается под подачей (ADR 042).
const POLL: u32 = 5;
/// Метка заявки чтения канала в проверке чужой группы.
const F_READ: u64 = 0xf0ed;
/// Метка ждущего `IPC_RECV` первого процесса общего кольца.
const A_RECV: u64 = 0xa5ec;
/// Узор памяти второго процесса на месте буферов первого.
const PATTERN: u64 = 0x5eed_5eed_5eed_5eed;
/// Группа 0: буферов и их размер.
const BUF: u64 = 128;
const BUFS: u64 = 4;

/// Счёт проверок; провал печатается сразу.
struct Checks {
    log: u64,
    passed: u64,
    failed: u64,
}

impl Checks {
    fn check(&mut self, name: &str, cond: bool) {
        if cond {
            self.passed += 1;
        } else {
            self.failed += 1;
            write_parts(self.log, &["ringcheck: ПРОВАЛ: ", name]);
        }
    }
}

fn word(base: u64, i: u64) -> u64 {
    // SAFETY: адреса — в регионах, которые init отобразил программе (кольцо, буферы).
    unsafe { (base as *const u64).add(i as usize).read_volatile() }
}

fn put(base: u64, i: u64, v: u64) {
    // SAFETY: как в `word`, регион отображён на запись.
    unsafe { (base as *mut u64).add(i as usize).write_volatile(v) }
}

fn sqe(op: u64, flags: u16, user_data: u64, args: [u64; 6]) -> ring::Sqe {
    ring::Sqe {
        op: op as u16,
        flags,
        deadline_us: 0,
        user_data,
        args,
    }
}

/// Следующее завершение: метка и статус совпали.
fn next_is(r: &mut Ring, user_data: u64, status: i64) -> bool {
    r.pop()
        .is_some_and(|c| c.user_data == user_data && i64::from(c.status) == status)
}

fn inspect(h: u64) -> [u64; 4] {
    call1(sys::HANDLE_INSPECT, h)
}

/// Слово метки сообщения: метка, число слов и capabilities.
fn info(label: u32, words: u8, caps: u8) -> u64 {
    MsgInfo { label, words, caps }.encode()
}

/// Сообщение IPC для операции кольца (`ring::MSG_BYTES`): номера capabilities — за словами.
fn msg(label: u32, words: &[u64], caps: &[u64]) -> [u64; 8] {
    let mut b = [0u64; 8];
    b[0] = info(label, words.len() as u8, caps.len() as u8);
    b[1..1 + words.len()].copy_from_slice(words);
    b[1 + words.len()..1 + words.len() + caps.len()].copy_from_slice(caps);
    b
}

/// Завершение `ud` с сообщением в буфере группы 0: слово метки, слова и право ответа; буфер
/// — обратно в группу.
fn take(r: &mut Ring, bufs: u64, ud: u64) -> Option<(u64, [u64; 7], u64)> {
    let c = r.pop()?;
    if c.user_data != ud || c.status != 0 || c.flags & ring::BUFFER == 0 {
        return None;
    }
    let at = bufs + c.values[1] * BUF;
    let mut w = [0u64; 7];
    for (i, x) in w.iter_mut().enumerate() {
        *x = word(at, ring::BUF_DATA / 8 + i as u64);
    }
    r.buf_return(0, 1 << c.values[1]);
    (word(at, 0) == c.values[0]).then_some((c.values[0], w, word(at, 2)))
}

/// Сценарии на своём кольце.
fn check(t: &mut Checks, r: &mut Ring, clock: u64, bufs: u64) {
    // Пакет: восемь чтений часов одним входом — восемь завершений по порядку.
    for i in 0..8 {
        r.push(&sqe(sys::CLOCK_READ, 0, 100 + i, [clock, 0, 0, 0, 0, 0]));
    }
    let e = r.enter(8, 8, 0);
    let mut in_order = ok(e) && e[1] == 8;
    for i in 0..8 {
        in_order &= r
            .pop()
            .is_some_and(|c| c.user_data == 100 + i && c.status == 0 && c.values[0] != 0);
    }
    t.check("пакет из восьми операций — завершения по порядку", in_order);

    // Ошибка операции — в её завершении, а вход успешен; звено за ней в цепочке отменено.
    r.push(&sqe(
        sys::CLOCK_READ,
        ring::LINK,
        110,
        [0xdead, 0, 0, 0, 0, 0],
    ));
    r.push(&sqe(sys::CLOCK_READ, 0, 111, [clock, 0, 0, 0, 0, 0]));
    let e = r.enter(2, 2, 0);
    let failed = next_is(r, 110, Error::InvalidHandle.status());
    let cancelled = next_is(r, 111, Error::Cancelled.status());
    t.check(
        "ошибка — в завершении, звено за ней — CANCELLED",
        ok(e) && failed && cancelled,
    );

    // Вызова, которого в кольце нет (выход потока), — NOT_SUPPORTED завершением.
    r.push(&sqe(sys::THREAD_EXIT, 0, 112, [0; 6]));
    r.enter(1, 1, 0);
    t.check(
        "THREAD_EXIT в кольце — NOT_SUPPORTED",
        next_is(r, 112, Error::NotSupported.status()),
    );

    // Многократное ожидание уведомления: каждый сигнал — завершение с MORE и битами; отмена —
    // последнее завершение, CANCELLED.
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    r.push(&sqe(
        sys::NOTIFY_WAIT,
        ring::MULTISHOT,
        120,
        [n, 0, 0, 0, 0, 0],
    ));
    r.enter(1, 0, 0);
    let mut shots = true;
    for bits in [1u64, 2] {
        syscall(sys::NOTIFY_SIGNAL, [n, bits, 0, 0]);
        r.enter(0, 1, 0);
        shots &= r.pop().is_some_and(|c| {
            c.user_data == 120 && c.status == 0 && c.more() && c.values[0] == bits
        });
    }
    r.cancel(120);
    let stopped = next_is(r, 120, Error::Cancelled.status());
    t.check(
        "многократное ожидание: два сигнала с MORE, отмена — CANCELLED",
        shots && stopped,
    );

    // Срок ждущей заявки: сигнала нет — TIMED_OUT (вход ждёт не дольше секунды).
    r.push(&ring::Sqe {
        deadline_us: 2000,
        ..sqe(sys::NOTIFY_WAIT, 0, 130, [n, 0, 0, 0, 0, 0])
    });
    r.enter(1, 1, 1_000_000_000);
    t.check(
        "срок заявки — TIMED_OUT",
        next_is(r, 130, Error::TimedOut.status()),
    );

    // Зарегистрированный дескриптор: операция берёт копию из слота; слот пуст — INVALID_HANDLE.
    let reg = ok(r.register(1, clock));
    r.push(&sqe(
        sys::CLOCK_READ,
        0,
        140,
        [ring::FIXED | 1, 0, 0, 0, 0, 0],
    ));
    r.enter(1, 1, 0);
    let used = next_is(r, 140, 0);
    r.register(1, 0);
    r.push(&sqe(
        sys::CLOCK_READ,
        0,
        141,
        [ring::FIXED | 1, 0, 0, 0, 0, 0],
    ));
    r.enter(1, 1, 0);
    let empty = next_is(r, 141, Error::InvalidHandle.status());
    t.check(
        "FIXED: копия из слота, пустой слот — INVALID_HANDLE",
        reg && used && empty,
    );

    // IPC кольца с самим собой: копия уведомления уезжает с вызовом и возвращается ответом —
    // номера новые, прежние недействительны, объект тот же.
    let grp = ok(r.buffers(0, bufs, BUF, BUFS));
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let sig_rights = u64::from(rights::SIGNAL | rights::TRANSFER);
    let sig = new_handle(syscall(sys::HANDLE_DUP, [n, sig_rights, 0, 0]));
    let q = msg(61, &[5], &[sig]);
    r.push(&sqe(sys::IPC_RECV, 0, 150, [ep, 0, 0, 0, 0, 0]));
    r.push(&sqe(
        sys::IPC_CALL,
        0,
        151,
        [ep, q.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(2, 1, 0);
    let req = take(r, bufs, 150);
    let got = req.map_or(0, |m| m.1[1]);
    // До ответа: ответ увезёт `got` обратно.
    t.check(
        "IPC кольца: вызов с capability принят, номер — свой",
        grp && req.is_some_and(|m| m.0 == info(61, 1, 1) && m.1[0] == 5)
            && inspect(got)[1] == u64::from(obj::NOTIFICATION),
    );
    let a = msg(62, &[], &[got]);
    r.push(&sqe(
        sys::IPC_REPLY,
        0,
        152,
        [req.map_or(0, |m| m.2), a.as_ptr() as u64, 0, 0, 0, 0],
    ));
    // Ответ, которого ядро не примет, оставит вызов ждать: не дольше секунды, затем снять.
    r.enter(1, 2, 1_000_000_000);
    let back = take(r, bufs, 151);
    let replied = next_is(r, 152, 0);
    if back.is_none() {
        r.cancel(151);
        while r.pop().is_some() {}
    }
    let home = back.map_or(0, |m| m.1[0]);
    t.check(
        "IPC кольца: ответ вернул capability",
        back.is_some_and(|m| m.0 == info(62, 0, 1)) && replied,
    );
    let signalled = ok(syscall(sys::NOTIFY_SIGNAL, [home, 4, 0, 0]));
    t.check(
        "IPC кольца: прежние номера недействительны, объект тот же",
        !ok(inspect(sig)) && !ok(inspect(got)) && signalled && call1(sys::NOTIFY_WAIT, n)[1] == 4,
    );
    for h in [home, ep, n] {
        call1(sys::HANDLE_CLOSE, h);
    }
}

/// Первый процесс общего кольца: группа буферов — в своей памяти, слот 0 — копия часов,
/// ждущий приём на точке входа `ep`; затем сказать init и завершиться. Код — 0, если всё
/// поставлено.
fn shared_a(r: &mut Ring, bufs: u64, ep: u64, clock: u64, ctl: u64) -> u64 {
    let set = ok(r.buffers(0, bufs, BUF, BUFS)) && ok(r.register(0, clock));
    r.push(&sqe(sys::IPC_RECV, 0, A_RECV, [ep, 0, 0, 0, 0, 0]));
    let e = r.enter(1, 0, 0);
    let armed = set && ok(e) && e[1] == 1 && r.pop().is_none();
    ipc(
        sys::IPC_CALL,
        ctl,
        ARMED,
        1,
        [u64::from(armed), 0, 0, 0, 0, 0, 0],
    );
    u64::from(!armed)
}

/// Второй процесс общего кольца: на месте буферов первого — своя память с узором. Пока
/// init отвечает на `READY`, он шлёт сообщение на точку входа, где ждёт приём первого.
fn shared_b(t: &mut Checks, r: &mut Ring, bufs: u64, ctl: u64) {
    let words = BUF * BUFS / 8;
    for i in 0..words {
        put(bufs, i, PATTERN);
    }
    let go = ipc(sys::IPC_CALL, ctl, READY, 0, [0; 7]);
    let intact = (0..words).all(|i| word(bufs, i) == PATTERN);
    t.check(
        "общее кольцо: память на месте буферов прежнего процесса не тронута",
        go.status == 0 && intact,
    );
    // Приём прежнего процесса кончился ошибкой: номер процесса группы уже не его.
    let gone = r
        .pop()
        .is_some_and(|c| c.user_data == A_RECV && c.status < 0);
    t.check("общее кольцо: приём прежнего процесса — ошибкой", gone);
    r.push(&sqe(sys::CLOCK_READ, 0, 160, [ring::FIXED, 0, 0, 0, 0, 0]));
    r.enter(1, 1, 0);
    t.check(
        "общее кольцо: слот FIXED прежнего процесса недоступен",
        next_is(r, 160, Error::InvalidHandle.status()),
    );
}

/// Чужая группа буферов общего кольца (ADR 042): группу 0 и слот `FIXED` 0 завёл init, он
/// жив. Заменить его группу, вернуть её буферы, перезаписать его слот этот процесс не может;
/// свои — заводит. Заявка на своей группе, которую сняли и завёл init, кончается
/// `BAD_STATE`: сообщение в буферы нового владельца не ложится.
fn foreign(t: &mut Checks, r: &mut Ring, bufs: u64, clock: u64, ch: u64, ctl: u64) {
    let denied = |st: u64| st as i64 == Error::AccessDenied.status();
    t.check(
        "общее кольцо: чужую группу буферов не заменить",
        denied(r.buffers(0, bufs, BUF, BUFS)[0]),
    );
    t.check(
        "общее кольцо: буферы чужой группы не вернуть",
        denied(r.buf_return(0, u64::MAX)[0]),
    );
    t.check(
        "общее кольцо: свою группу завести можно",
        ok(r.buffers(1, bufs, BUF, BUFS)),
    );
    t.check(
        "общее кольцо: чужой слот FIXED не перезаписать",
        denied(r.register(0, clock)[0]),
    );
    t.check(
        "общее кольцо: свой слот FIXED — можно",
        ok(r.register(2, clock)),
    );
    r.push(&sqe(
        sys::CHANNEL_READ,
        ring::MULTISHOT,
        F_READ,
        [ch, 1, 0, 0, 0, 0],
    ));
    let armed = ok(r.enter(1, 0, 0)) && r.pop().is_none();
    let removed = ok(r.buffers(1, 0, 0, 0));
    // init заводит группу 1 у себя и пишет в канал.
    let go = ipc(
        sys::IPC_CALL,
        ctl,
        ARMED,
        1,
        [u64::from(armed && removed), 0, 0, 0, 0, 0, 0],
    );
    r.enter(0, 1, 1_000_000_000);
    t.check(
        "общее кольцо: заявка не кладёт сообщение в группу нового владельца",
        go.status == 0 && armed && removed && next_is(r, F_READ, Error::BadState.status()),
    );
}

/// Владелец опроса: режим опроса кольца — на ЦП-ядро из ответа init на `READY` (`sc` —
/// `SchedControl`), затем `ARMED`; ответ на него — завершиться. Код — 0, если режим встал.
/// SQ пишет только init (мест в кольце больше `RC_ENTRIES`): обёртке нужен лишь дескриптор.
fn poll_owner(r: &Ring, sc: u64, ctl: u64) -> u64 {
    let go = ipc(sys::IPC_CALL, ctl, READY, 0, [0; 7]);
    let armed = go.status == 0 && ok(r.poll(sc, go.w[0], 0));
    ipc(
        sys::IPC_CALL,
        ctl,
        ARMED,
        1,
        [u64::from(armed), 0, 0, 0, 0, 0, 0],
    );
    u64::from(!armed)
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
    let (Some(log), Some(ctl), Some(clock)) = (
        info.find(obj::LOG),
        info.find(obj::ENDPOINT),
        info.find(obj::CLOCK),
    ) else {
        exit(91)
    };
    let (log, ctl, clock) = (u64::from(log), u64::from(ctl), u64::from(clock));
    // Ответ: x1 — адрес кольца, x2 — заявок, x3 — адрес буферов; за ними capability кольца
    // и (у `SHARED_A`) точки входа.
    let set = ipc(sys::IPC_CALL, ctl, SETUP, 0, [0; 7]);
    if set.status != 0 || set.caps() == 0 || set.words() != 3 {
        exit(92)
    }
    let (base, entries, bufs, rh) = (set.w[0] as *mut u8, set.w[1] as u32, set.w[2], set.w[3]);
    let mode = set.label();
    // SAFETY: init отобразил объект кольца по этому адресу (чтение и запись); других обёрток
    // кольца в программе нет, прежнему процессу общего кольца оно уже не нужно.
    let mut r = unsafe {
        if mode == SHARED_B || mode == FOREIGN || mode == POLL {
            Ring::attach(rh, base, entries)
        } else {
            Ring::new(rh, base, entries)
        }
    };
    let mut t = Checks {
        log,
        passed: 0,
        failed: 0,
    };
    match mode {
        CHECK => check(&mut t, &mut r, clock, bufs),
        SHARED_A => exit(shared_a(&mut r, bufs, set.w[4], clock, ctl)),
        SHARED_B => shared_b(&mut t, &mut r, bufs, ctl),
        FOREIGN => foreign(&mut t, &mut r, bufs, clock, set.w[4], ctl),
        POLL => exit(poll_owner(&r, set.w[4], ctl)),
        _ => exit(93),
    }
    ipc(
        sys::IPC_CALL,
        ctl,
        REPORT,
        2,
        [t.passed, t.failed, 0, 0, 0, 0, 0],
    );
    exit(t.failed)
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
