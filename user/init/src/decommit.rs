// SPDX-License-Identifier: Apache-2.0
//! Возврат памяти, повторная фиксация и разбор чужих таблиц (AUD-02).
#![forbid(unsafe_code)]

use super::*;

// Начало не совпадает с началом объекта. Диапазон длиннее одной
// пачки на обеих гранулах. По одной единице выравнивания с двух сторон.
const A: u64 = vm::ALIGN;
const LEN: u64 = 65 * A;
const END: u64 = A + LEN;
const SIZE: u64 = END + A;
const LIMIT_NS: u64 = 2_000_000_000;

static CHILD: AtomicU64 = AtomicU64::new(0);
static OBJECT: AtomicU64 = AtomicU64::new(0);
static READY: AtomicBool = AtomicBool::new(false);
static MASK: AtomicU32 = AtomicU32::new(0);

/// Пять пересечений: с кадром, без кадра, уже возвращённая страница
/// в конце, переход левой и правой границ. Шестой бит — оба соседа.
fn recommit(mo: u64) -> u32 {
    let mut mask = 0;
    let commit = |off, size| syscall(sys::MEMOBJ_COMMIT, [mo, off, size, 0]);
    let spans = [
        (A, A),
        (2 * A, A),
        (END - A, A),
        (0, 2 * A),
        (END - A, 2 * A),
    ];
    for (i, (off, size)) in spans.into_iter().enumerate() {
        if failed_with(commit(off, size), Error::Busy) {
            mask |= 1 << i;
        }
    }
    if call1(sys::MEMOBJ_INFO, mo)[3] == 0
        && ok(commit(0, A))
        && ok(commit(END, A))
        && call1(sys::MEMOBJ_INFO, mo) == [0, SIZE, A, 2 * A]
    {
        mask |= 32;
    }
    mask
}

/// Дождаться фактического списания таблиц с процесса. В отладочном
/// ядре после TLBI и списания открыто окно до возврата самих кадров.
extern "C" fn closer(clock: u64) -> ! {
    let child = CHILD.load(Ordering::Acquire);
    let mo = OBJECT.load(Ordering::Acquire);
    let before = aspace_frames(child);
    let start = now(clock);
    READY.store(true, Ordering::Release);
    let removed = loop {
        if aspace_frames(child) < before {
            break true;
        }
        if now(clock).saturating_sub(start) >= LIMIT_NS {
            break false;
        }
        sleep_ns(clock, 1_000_000);
    };
    if removed && call1(sys::MEMOBJ_INFO, mo) == [0, SIZE, A, 0] {
        MASK.store(recommit(mo), Ordering::Release);
    }
    // У процесса нет потоков: последняя ссылка запускает его разбор.
    let closed = ok(close(child));
    exit(u64::from(!removed || !closed))
}

pub(super) fn check(
    t: &mut Checks,
    log: u64,
    clock: u64,
    proc_h: u64,
    ctl: u64,
    online: u64,
    home: u64,
) {
    if online < 2 {
        return;
    }
    let cp = new_handle(pool_create(pool(), CHILD_LIMIT, 0, &CHILD_QUOTA));
    let view = new_handle(dup(cp, rights::INSPECT));
    let name = b"retire";
    let child = new_handle(syscall(
        sys::PROCESS_CREATE,
        [cp, name.as_ptr() as u64, name.len() as u64, 0],
    ));
    let mo = new_handle(memobj(SIZE));
    let holes = ok(syscall(sys::MEMOBJ_DECOMMIT, [mo, 0, A, 0]))
        && ok(syscall(sys::MEMOBJ_DECOMMIT, [mo, 3 * A, SIZE - 3 * A, 0]));
    // Вторая оплаченная часть остаётся без кадра.
    let flags = vm::PROT_READ | vm::PROT_WRITE | vm::POPULATE;
    let mapped = ok(aspace_map(child, mo, 1 << 40, A, A, flags));
    let with_tables = pool_used(view);
    CHILD.store(child, Ordering::Release);
    OBJECT.store(mo, Ordering::Release);
    READY.store(false, Ordering::Release);
    MASK.store(0, Ordering::Release);
    let (th, sc) = spawn_on(proc_h, ctl, 9, closer, clock, (home + 1) % online);
    let start = now(clock);
    while !READY.load(Ordering::Acquire) && now(clock).saturating_sub(start) < LIMIT_NS {
        call1(sys::THREAD_YIELD, 0);
    }
    let mut dec = syscall(
        sys::MEMOBJ_DECOMMIT,
        [mo, A, LEN, aid_abi::decommit_fault::PAUSE],
    );
    let paused = !failed_with(dec, Error::NotSupported);
    if !paused {
        dec = syscall(sys::MEMOBJ_DECOMMIT, [mo, A, LEN, 0]);
    }
    let closed = wait_dead(clock, &[th]) && thread_code(th) == 0;
    let back = pool_used(view);
    t.check(
        "DECOMMIT у процесса, разобранного посреди вызова: его таблицы — его пулу, пул пуст (AUD-02)",
        cp != 0 && child != 0 && holes && mapped && with_tables > 0 && ok(dec) && closed && back == 0,
    );
    if paused {
        let mask = MASK.load(Ordering::Acquire);
        t.check(
            "COMMIT во время DECOMMIT: пересечение с любым участком — BUSY, соседи доступны",
            mask == 63 && call1(sys::MEMOBJ_INFO, mo) == [0, SIZE, 0, 2 * A],
        );
        let mut n = [0; 20];
        write_parts(
            log,
            &["@decommit-range mask=", decimal(u64::from(mask), &mut n)],
        );
    }
    t.check(
        "COMMIT после DECOMMIT: весь диапазон оплачен без выдачи кадров",
        ok(syscall(sys::MEMOBJ_COMMIT, [mo, 0, SIZE, 0]))
            && call1(sys::MEMOBJ_INFO, mo) == [0, SIZE, 0, SIZE],
    );
    if back != 0 {
        let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
        write_parts(
            log,
            &[
                "@retire used_before=",
                decimal(with_tables, &mut a),
                " used_after=",
                decimal(back, &mut b),
            ],
        );
    }
    for h in [th, sc, mo, view, cp] {
        close(h);
    }
}
