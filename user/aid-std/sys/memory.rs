// SPDX-License-Identifier: Apache-2.0
//! Частные отображения процесса для стека и аллокатора.
//! Адреса и размеры в ABI кратны 64 КиБ на обеих гранулах.
use super::aid::{handle, owner};
use crate::sync::Mutex;
use aid_abi::{obj, sys, vm};
use aid_sys::{call1, ok, syscall, syscall8};
use core::ptr;

pub const PAGE: usize = vm::ALIGN as usize;
const MAP_LO: usize = vm::MAP_BASE as usize;
const MAP_HI: usize = vm::MAP_END as usize;

#[derive(Clone, Copy)]
struct Span {
    base: usize,
    end: usize,
}
static USED: Mutex<[Option<Span>; 32]> = Mutex::new([None; 32]);

/// Возвращает указатель только после получения прав и отображения.
/// С двух сторон оставляем пустую область хотя бы в одну единицу ABI.
/// Для стека и крупных объектов этот зазор ловит выход за границу.
pub fn map(bytes: usize, align: usize) -> *mut u8 {
    let process = owner();
    let pool = handle(obj::POOL);
    if process == 0 || pool == 0 || bytes == 0 || !align.is_power_of_two() {
        return ptr::null_mut();
    }
    let Some(size) = bytes.checked_next_multiple_of(PAGE) else {
        return ptr::null_mut();
    };
    let mut used = USED.lock().unwrap_or_else(|e| e.into_inner());
    let Some(index) = used.iter().position(Option::is_none) else {
        return ptr::null_mut();
    };
    let mut start = MAP_LO + PAGE;
    let (base, end) = loop {
        let Some(base) = start.checked_next_multiple_of(align.max(PAGE)) else {
            return ptr::null_mut();
        };
        let Some(end) = base.checked_add(size).filter(|v| *v <= MAP_HI - PAGE) else {
            return ptr::null_mut();
        };
        if let Some(s) = used
            .iter()
            .flatten()
            .find(|s| base < s.end + PAGE && s.base < end + PAGE)
        {
            start = s.end + PAGE;
        } else {
            break (base, end);
        }
    };
    let [0, mo, _, _] = syscall(sys::MEMOBJ_CREATE, [pool, size as u64, 0, 0]) else {
        return ptr::null_mut();
    };
    let r = syscall8(
        sys::ASPACE_MAP,
        [
            process,
            mo,
            base as u64,
            0,
            size as u64,
            vm::PROT_READ | vm::PROT_WRITE,
            0,
            0,
        ],
    );
    call1(sys::HANDLE_CLOSE, mo);
    if !ok(r) {
        return ptr::null_mut();
    }
    used[index] = Some(Span { base, end });
    base as *mut u8
}

/// # Safety
/// После вызова данные отображения не используются ни одним потоком.
pub unsafe fn unmap(p: *mut u8, bytes: usize) -> bool {
    let Some(size) = bytes.checked_next_multiple_of(PAGE) else {
        return false;
    };
    let mut used = USED.lock().unwrap_or_else(|e| e.into_inner());
    let Some(entry) = used
        .iter_mut()
        .find(|s| s.is_some_and(|s| s.base == p.addr() && s.end - s.base == size))
    else {
        return false;
    };
    if !ok(syscall(
        sys::ASPACE_UNMAP,
        [owner(), p.addr() as u64, size as u64, 0],
    )) {
        return false;
    }
    *entry = None;
    true
}
