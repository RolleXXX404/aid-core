// SPDX-License-Identifier: Apache-2.0
//! Запуск сервера терминалов и обмен с его управляющим каналом.

use crate::runtime::*;
use aid_abi::{Error, channel, rights, sys};
use aid_sys::{call1, new_handle, ok, syscall};

/// Что пришло из канала в проверке `tty`.
pub enum Got {
    Msg(usize),
    /// Собеседник закрыл канал.
    Closed,
    /// За срок — ничего.
    Silent,
}

/// Срок ожидания сообщения в проверке `tty`: сторож зависания, не замер.
pub const TT_WAIT_NS: u64 = 20_000_000_000;

/// Сообщение из канала, не дольше `ns`.
pub fn tt_recv(clock: u64, end: u64, buf: &mut [u8], caps: &mut [u32], ns: u64) -> Got {
    let t0 = now(clock);
    loop {
        let [st, len, _, _] = ch_read(end, buf, caps, 0);
        if st == 0 {
            return Got::Msg(len as usize);
        }
        if st as i64 != Error::WouldBlock.status() {
            return Got::Closed;
        }
        if now(clock).saturating_sub(t0) > ns {
            return Got::Silent;
        }
        sleep_ns(clock, 200_000);
    }
}

pub fn tt_ctl(end: u64, m: aid_abi::term::control::ToTty) -> bool {
    let mut b = [0u8; 16];
    m.encode(&mut b)
        .is_some_and(|n| ok(ch_write(end, &b[..n], &[])))
}

/// Следующее сообщение `tty` для супервизора.
pub fn tt_ctl_next(clock: u64, end: u64) -> Option<aid_abi::term::control::FromTty> {
    let mut b = [0u8; 64];
    match tt_recv(clock, end, &mut b, &mut [], TT_WAIT_NS) {
        Got::Msg(n) => aid_abi::term::control::parse_from_tty(&b[..n], 0).ok(),
        _ => None,
    }
}

pub fn tt_cli(end: u64, m: aid_abi::term::session::FromClient<'_>, caps: &[u32]) -> bool {
    let mut b = [0u8; channel::DATA_MAX];
    m.encode(&mut b)
        .is_some_and(|n| ok(ch_write(end, &b[..n], caps)))
}

/// Следующее сообщение сеанса — ровно `want`.
pub fn tt_expect(clock: u64, end: u64, want: aid_abi::term::session::FromServer<'_>) -> bool {
    let mut b = [0u8; 4 + aid_abi::term::LINE_MAX];
    match tt_recv(clock, end, &mut b, &mut [], TT_WAIT_NS) {
        Got::Msg(n) => aid_abi::term::session::parse_from_server(&b[..n], 0) == Ok(want),
        _ => false,
    }
}

/// `tt_start` с квотами пула `tty` `quota`.
pub fn tt_start_with(
    log: u64,
    clock: u64,
    pkg: u64,
    extra: u64,
    stall: bool,
    quota: &[u32],
) -> Option<(u64, u64, u64)> {
    let [st, ours, theirs, _] = call1(sys::CHANNEL_CREATE, 0);
    if st != 0 {
        return None;
    }
    let lg = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let ck = new_handle(dup(clock, rights::READ | rights::TRANSFER));
    let caps = [lg as u32, ck as u32, theirs as u32, extra as u32];
    let n = if extra != 0 { 4 } else { 3 };
    let mut b = aid_abi::args::Builder::new();
    let args = if stall && b.push("--stall") {
        aid_abi::args::SpawnBlock::new(b.as_bytes())
    } else {
        None
    };
    let r = spawn_with_args(
        pkg,
        "tty",
        &caps[..n],
        0,
        0,
        DAEMON_LIMIT,
        quota,
        aid_abi::args::SpawnBlock::addr_or_zero(args.as_ref()),
        SEAL_ALL,
    );
    if !ok(r) {
        for h in [lg, ck, theirs, ours] {
            close(h);
        }
        return None;
    }
    Some((r[1], r[2], ours))
}

/// Отдать `tty` конец канала `end` запечатанным (`HANDLE_GIVE`): номер дескриптора у `tty`;
/// 0 — отказ, конец остался у родителя.
pub fn tt_hand(process: u64, end: u64) -> u32 {
    let g = syscall(sys::HANDLE_GIVE, [process, end, aid_abi::seal::GIVE, 0]);
    if ok(g) { g[1] as u32 } else { 0 }
}

/// Канал, один конец которого отдан `tty` запечатанным: (наш конец, номер дескриптора у `tty`).
pub fn tt_give(process: u64) -> (u64, u32) {
    let [st, ours, theirs, _] = call1(sys::CHANNEL_CREATE, 0);
    if st != 0 {
        return (0, 0);
    }
    let handle = tt_hand(process, theirs);
    if handle == 0 {
        close(theirs);
        close(ours);
        return (0, 0);
    }
    (ours, handle)
}
