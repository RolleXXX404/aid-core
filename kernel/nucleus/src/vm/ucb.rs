// SPDX-License-Identifier: Apache-2.0
//! Страница UCB принадлежит исполняющемуся потоку. Она находится вне
//! окна ASPACE_MAP и остаётся закреплённой до последнего обращения к TCB.
#![forbid(unsafe_code)]

use super::{free_retired, granule, regions, store};
use crate::{arch, frames, pool, process, thread};
use aid_abi::{ABI_VERSION, Error, ucb};
use aid_mm::{Attrs, Retired};
use core::sync::atomic::Ordering;

const _: () = assert!(ucb::BASE + ucb::STRIDE * thread::MAX_THREADS as u64 <= 0x7fff_0000_0000);

/// Только для вызывающего потока. Номер проверяется обращением к TCB.
/// Параллельное снятие невозможно до возврата в планировщик своего ЦП.
pub fn enable(pid: u32, tid: u32) -> Result<[u64; 4], Error> {
    let t = thread::get(tid).ok_or(Error::BadState)?;
    if t.process.load(Ordering::Relaxed) != pid {
        return Err(Error::BadState);
    }
    let g = granule();
    let va = ucb::BASE + ucb::STRIDE * u64::from(tid);
    let result = [va, g, ucb::VERSION, 0];
    if t.ucb_va.load(Ordering::Acquire) != 0 {
        return Ok(result);
    }
    let pool_id = pool::of_process(pid);
    let mut retired = Retired::new();
    let lock = regions(pid)?;
    let guard = lock.lock();
    let mapper = process::mapper(pid);
    let mut s = store(pid);
    if mapper.translate(&s, va).is_some() {
        return Err(Error::AlreadyExists);
    }
    let pa = frames::alloc(0, pool_id).map_err(|_| Error::NoMemory)?;
    frames::zero(pa);
    let mapped = mapper.map(&mut s, va, pa, g, Attrs::USER_DATA);
    process::add_pages(pid, s.count as u64);
    if mapped.is_err() {
        // Отображалась одна отсутствующая страница. В середине пути
        // могли остаться пустые таблицы. Снять их до возврата денег.
        assert_eq!(mapper.unmap(&mut s, va, g, &mut retired), Ok(0));
        arch::tlb_flush_asid(process::asid(pid));
        drop(guard);
        free_retired(pid, &mut retired);
        frames::free(pa, 0, pool_id).expect("возврат кадра UCB");
        return Err(Error::NoMemory);
    }
    process::add_pages(pid, 1);
    arch::mapping_barrier();
    drop(guard);
    // Вся страница видна процессу. Истина о владельце хранится в TCB.
    let mut header = [0u8; 16];
    header[..4].copy_from_slice(&ABI_VERSION.to_le_bytes());
    header[4..8].copy_from_slice(&(ucb::VERSION as u32).to_le_bytes());
    header[8..12].copy_from_slice(&tid.to_le_bytes());
    header[12..].copy_from_slice(&t.incarnation.load(Ordering::Relaxed).to_le_bytes());
    if let Err(e) = crate::user::write_user(pid, va, &header) {
        remove(pid, va);
        return Err(e);
    }
    t.ucb_va.store(va, Ordering::Release);
    Ok(result)
}

/// Владение здесь уже исключительное. Асинхронный получатель IPC
/// удерживает Claims и завершает копирование до этого места.
pub fn release(t: &thread::Tcb, pid: u32) {
    let va = t.ucb_va.swap(0, Ordering::AcqRel);
    if va != 0 {
        remove(pid, va);
    }
}

fn remove(pid: u32, va: u64) {
    let mut retired = Retired::new();
    let pa = {
        let _guard = regions(pid).expect("процесс UCB").lock();
        let mapper = process::mapper(pid);
        let mut s = store(pid);
        let (pa, _) = mapper.translate(&s, va).expect("нет страницы UCB");
        assert_eq!(mapper.unmap(&mut s, va, granule(), &mut retired), Ok(1));
        arch::tlb_flush_asid(process::asid(pid));
        pa
    };
    free_retired(pid, &mut retired);
    frames::free(pa, 0, pool::of_process(pid)).expect("освобождение UCB");
    process::sub_pages(pid, 1);
}
