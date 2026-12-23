// SPDX-License-Identifier: Apache-2.0
//! Старт однопоточной программы AID. Вводится как std::sys::aid.
use crate::sync::OnceLock;
use aid_abi::{StartInfo, obj, sys};
use aidfs_client::Reference;

static START: OnceLock<StartInfo> = OnceLock::new();
static ROOT: OnceLock<Reference> = OnceLock::new();

pub(crate) fn root() -> crate::io::Result<&'static Reference> {
    ROOT.get()
        .ok_or_else(|| crate::io::ErrorKind::PermissionDenied.into())
}

pub(crate) fn handle(kind: u16) -> u64 {
    START.get().and_then(|s| s.find(kind)).map_or(0, u64::from)
}

pub(crate) fn args() -> crate::vec::IntoIter<crate::ffi::OsString> {
    let a = START.get().map_or(&[][..], |s| s.args());
    let mut list = Vec::new();
    if let Ok(s) = core::str::from_utf8(a) {
        for arg in s.split_terminator('\0') {
            list.push(arg.into());
        }
    }
    list.into_iter()
}

pub(crate) fn now() -> crate::time::Instant {
    use core::num::niche_types::Nanoseconds;
    let [0, nanos, _, _] = aid_sys::call1(sys::CLOCK_READ, handle(obj::CLOCK)) else {
        panic!("AID: Clock unavailable");
    };
    crate::time::Instant {
        secs: (nanos / 1_000_000_000) as i64,
        nanos: Nanoseconds::new((nanos % 1_000_000_000) as u32).unwrap(),
    }
}

pub(crate) fn sleep(d: crate::time::Duration) {
    let h = handle(obj::CLOCK);
    let mut left = d.as_nanos();
    while left > 0 {
        let part = left.min(1_000_000_000);
        if !aid_sys::ok(aid_sys::sleep(h, part as u64)) {
            panic!("AID: CLOCK_SLEEP failed");
        }
        left -= part;
    }
}

pub(crate) fn write(bytes: &[u8]) -> crate::io::Result<usize> {
    use crate::io::ErrorKind;
    if bytes.is_empty() {
        return Ok(0);
    }
    let h = handle(obj::LOG);
    if h == 0 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let s = core::str::from_utf8(bytes).map_err(|_| ErrorKind::InvalidData)?;
    if !aid_sys::ok(aid_sys::write(h, s.strip_suffix('\n').unwrap_or(s))) {
        return Err(ErrorKind::BrokenPipe.into());
    }
    Ok(bytes.len())
}

unsafe extern "C" {
    fn main(argc: core::ffi::c_int, argv: *const *const u8) -> core::ffi::c_int;
}

/// # Safety
/// x0 поступает непосредственно от PROCESS_SPAWN и указывает на
/// полное сообщение StartInfo. В процесс допустим один вход.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: контракт входа в процесс AID.
    let Some(info) = (unsafe { aid_sys::start_info(start) }) else {
        aid_sys::exit(90)
    };
    if let Some(h) = info.find(obj::ENDPOINT) {
        let _ = ROOT.set(Reference::from_handle(u64::from(h)));
    }
    if START.set(info).is_err() {
        aid_sys::exit(91);
    }
    let args = [c"aid".as_ptr().cast::<u8>(), core::ptr::null()];
    // SAFETY: точку main генерирует rustc. Оба указателя живы до
    // её возврата. std::env::args получает аргументы из START.
    let code = unsafe { main(1, args.as_ptr()) };
    aid_sys::exit(code as u64)
}
