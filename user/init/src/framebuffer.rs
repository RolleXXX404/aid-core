// SPDX-License-Identifier: Apache-2.0
//! Э5. На прямой загрузке экрана нет, с GOP проверяем и возврат по
//! последней ссылке, и ограничение области записи.

use super::*;
use aid_abi::framebuffer::*;

pub fn test(t: &mut Checks, devs: u64) {
    let claim = |devs| call1(sys::FB_CLAIM, devs);
    let weak = new_handle(dup(devs, rights::INSPECT));
    t.check(
        "FB_CLAIM требует MANAGE",
        weak != 0 && failed_with(claim(weak), Error::AccessDenied),
    );
    close(weak);
    let r = claim(devs);
    if failed_with(r, Error::NotFound) {
        t.check(
            "FB_CLAIM без GOP",
            failed_with(call1(sys::FB_INFO, devs), Error::WrongType),
        );
        return;
    }
    let h = new_handle(r);
    let [st, w, rows, format] = call1(sys::FB_INFO, h);
    t.check(
        "FB_INFO и исключительное владение",
        h != 0
            && st == 0
            && w > 0
            && rows > 0
            && format == XRGB8888
            && failed_with(claim(devs), Error::Busy),
    );
    if h == 0 || w == 0 || rows == 0 {
        close(h);
        return;
    }
    let ro = new_handle(dup(h, rights::INSPECT));
    let px = 0x0012_3456u32;
    let draw = |nr, h, x, y, w, height, src| syscall8(nr, [h, x, y, w, height, src, 0, 0]);
    let ptr = (&px as *const u32) as u64;
    t.check(
        "FB_PRESENT и FB_FILL требуют WRITE",
        ro != 0
            && ok(call1(sys::FB_INFO, ro))
            && failed_with(
                draw(sys::FB_PRESENT, ro, 0, 0, 1, 1, ptr),
                Error::AccessDenied,
            )
            && failed_with(draw(sys::FB_FILL, ro, 0, 0, 1, 1, 0), Error::AccessDenied),
    );
    t.check(
        "FB_PRESENT и FB_FILL проверяют края, размер и адрес до вывода",
        failed_with(draw(sys::FB_FILL, h, w, 0, 1, 1, 0), Error::InvalidArgs)
            && failed_with(
                draw(sys::FB_PRESENT, h, 0, rows, 1, 1, ptr),
                Error::InvalidArgs,
            )
            && failed_with(
                draw(sys::FB_PRESENT, h, u64::MAX, 0, 2, 1, ptr),
                Error::InvalidArgs,
            )
            && failed_with(draw(sys::FB_FILL, h, 0, 0, 0, 1, 0), Error::InvalidArgs)
            && failed_with(
                draw(sys::FB_PRESENT, h, 0, 0, 1, 1, u64::MAX),
                Error::OutOfRange,
            )
            && ok(draw(sys::FB_PRESENT, h, w - 1, rows - 1, 1, 1, ptr))
            && ok(draw(sys::FB_FILL, h, w - 1, rows - 1, 1, 1, 0)),
    );
    close(h);
    let held = failed_with(claim(devs), Error::Busy);
    close(ro);
    let next = new_handle(claim(devs));
    t.check(
        "возврат экрана при закрытии последней копии",
        held && next != 0,
    );
    close(next);
}
