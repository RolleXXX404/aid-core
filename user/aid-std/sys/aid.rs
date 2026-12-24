// SPDX-License-Identifier: Apache-2.0
//! Старт процесса AID и получение запечатанной ссылки на себя.
use crate::sync::OnceLock;
use aid_abi::{StartInfo, obj, role, runtime, sys};
use aidfs_client::Reference;

static START: OnceLock<StartInfo> = OnceLock::new();
static ROOT: OnceLock<Reference> = OnceLock::new();
static OWNER: OnceLock<runtime::Start> = OnceLock::new();

pub(crate) fn owner() -> u64 {
    OWNER.get().map_or(0, |s| u64::from(s.owner))
}

pub(crate) fn parallelism() -> usize {
    OWNER.get().map_or(1, |s| s.parallelism as usize)
}

/// Канал начальной настройки только для чтения. Дескриптор уже
/// перемещён в процесс через HANDLE_GIVE с печатью.
fn connect(info: &StartInfo) -> Option<(runtime::Start, Option<u64>)> {
    let basic = runtime::Start {
        owner: 0,
        parallelism: 1,
    };
    let mut setup = None;
    let mut session = None;
    let mut roles = [false; 4];
    for cap in &info.caps[..info.count] {
        if cap.role != role::NONE {
            let seen = roles.get_mut(usize::from(cap.role))?;
            if cap.kind != obj::CHANNEL || core::mem::replace(seen, true) {
                return None;
            }
        } else if cap.kind == obj::CHANNEL {
            let end = u64::from(cap.handle);
            let [0, _, r, _] = aid_sys::call1(sys::HANDLE_INSPECT, end) else {
                return None;
            };
            let dst = if r == u64::from(runtime::RECEIVE) {
                &mut setup
            } else {
                &mut session
            };
            if dst.replace(end).is_some() {
                return None;
            }
        }
    }
    let Some(end) = setup else {
        return Some((basic, session));
    };
    let mut m = aid_sys::message::Message::new();
    let ok = m.read(end, true).is_ok();
    aid_sys::call1(sys::HANDLE_CLOSE, end);
    if !ok || !m.caps().is_empty() {
        return None;
    }
    let start = runtime::Start::decode(m.data())?;
    let h = u64::from(start.owner);
    let [0, kind, mask, 1] =
        aid_sys::syscall(sys::HANDLE_INSPECT, [h, aid_abi::inspect::SELF, 0, 0])
    else {
        return None;
    };
    (kind == u64::from(obj::PROCESS) && mask == u64::from(runtime::PROCESS))
        .then_some((start, session))
}

pub(crate) fn terminate(code: i32) -> ! {
    let h = owner();
    if h != 0 {
        aid_sys::syscall(sys::PROCESS_TERMINATE, [h, code as u64, 0, 0]);
    }
    aid_sys::exit(code as u64)
}

pub(crate) fn root() -> crate::io::Result<&'static Reference> {
    ROOT.get()
        .ok_or_else(|| crate::io::ErrorKind::PermissionDenied.into())
}

pub(crate) fn handle(kind: u16) -> u64 {
    START.get().and_then(|s| s.find(kind)).map_or(0, u64::from)
}

pub(crate) fn stream(role: u16) -> Option<u64> {
    Some(u64::from(START.get()?.find_role(role)?.handle))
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
    let [0, _, flags, _] = aid_sys::call1(sys::SYSTEM_INFO, 0) else {
        aid_sys::exit(91)
    };
    let need = aid_abi::features::THREAD_POINTER | aid_abi::features::PROCESS_IDENTITY;
    if flags & need != need {
        aid_sys::exit(92);
    }
    let Some((me, session)) = connect(&info) else {
        aid_sys::exit(93)
    };
    let _ = OWNER.set(me);
    if let Some(h) = info.find(obj::ENDPOINT) {
        let _ = ROOT.set(Reference::from_handle(u64::from(h)));
    }
    if START.set(info).is_err() {
        aid_sys::exit(91);
    }
    if !crate::sys::stdio::open(session) {
        aid_sys::exit(94);
    }
    let args = [c"aid".as_ptr().cast::<u8>(), core::ptr::null()];
    let code = crate::sys::thread_local::key::with_tls(|| {
        // SAFETY: точку main генерирует rustc. Оба указателя живы до
        // её возврата. std::env::args получает аргументы из START.
        unsafe { main(1, args.as_ptr()) }
    });
    crate::sys::stdio::finish();
    if me.owner != 0 && aid_sys::call1(sys::PROCESS_INFO, owner())[3] > 1 {
        terminate(code);
    }
    aid_sys::exit(code as u64)
}
