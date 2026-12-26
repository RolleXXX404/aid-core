// SPDX-License-Identifier: Apache-2.0
//! Владение ASID и деревом таблиц. Завершение процесса после снятия последнего отображения.
#![forbid(unsafe_code)]

use super::{
    AtomicI64, FrameStore, Mapper, OBJECTS, Ordering, SpinLock, TEARDOWN, arch, cleanup, frames,
    mm, proc, publish_dead, sched, wait_aspace_users,
};

/// ASID свободны/заняты: 0 не выдаётся (так помечено «никакого»), 8 бит есть у всех
/// ЦП-ядер.
static ASIDS: SpinLock<[u64; 4]> = SpinLock::new([1, 0, 0, 0]);

pub fn asid_alloc() -> Option<u16> {
    let mut map = ASIDS.lock();
    for (w, word) in map.iter_mut().enumerate() {
        if *word != u64::MAX {
            let bit = (!*word).trailing_zeros() as usize;
            *word |= 1 << bit;
            return Some((w * 64 + bit) as u16);
        }
    }
    None
}

pub fn asid_release(asid: u16) {
    let (w, bit) = (usize::from(asid) / 64, usize::from(asid) % 64);
    if let Some(word) = ASIDS.lock().get_mut(w) {
        *word &= !(1 << bit);
    }
}

/// Последний поток ушёл: закрыть все capabilities процесса, разобрать адресное
/// пространство и сообщить о завершении.
pub(super) fn teardown(pid: u32) {
    finish(pid, proc(pid).exit_code(), true);
}

/// Разбор процесса без потоков: после ухода последнего (`teardown`, `self_ref` — отпустить ссылку
/// процесса на себя) или так и не запущенного по `PROCESS_TERMINATE` (`terminate`, своей ссылки у
/// него нет). Состояние уже `TEARDOWN` (записано под `Process::life`).
pub(super) fn finish(pid: u32, code: i64, self_ref: bool) {
    let p = proc(pid);
    // `TEARDOWN` уже записан под `Process::life`; повтор — на случай будущих вызывающих,
    // разбору он не вредит.
    p.state.store(TEARDOWN, Ordering::SeqCst);
    p.generation.fetch_add(1, Ordering::Release);
    let closed = p.cspace.lock().clear(&mut *OBJECTS.lock());
    // Разбор доменов DMA и линий, чью последнюю ссылку держал процесс (MDI-12), — до события
    // о завершении: супервизор, узнав о нём, сразу берёт устройство снова.
    crate::user::settle_teardowns();
    crate::excmsg::forget_process(pid);
    // Регионы — первыми: их кадры принадлежат объектам памяти, не процессу.
    let memory = crate::vm::Reclaim::begin(wait_aspace_users(pid));
    if self_ref && memory.is_long() {
        cleanup::defer(memory, code, closed);
        return;
    }
    finish_aspace(memory.finish(), code, closed, self_ref);
}

pub(super) fn finish_aspace(space: crate::vm::Unmapped, code: i64, closed: usize, self_ref: bool) {
    let pid = space.pid();
    let p = proc(pid);
    let leaked = free_aspace(space);
    // Объекты памяти, чьи последние ссылки держал процесс, — разобраны до события о выходе:
    // наблюдатель видит деньги пула уже возвращёнными (ADR 057).
    crate::vm::settle();
    // Строки о завершении — пока слот занят: новый процесс в нём их не обгонит (aidctl сверяет
    // запуск и завершение по номеру процесса).
    crate::user::on_process_exit(pid, code, closed, leaked);
    // Разбор кончен: снаружи процесс мёртв, его capabilities закрыты, ссылка разбора отпущена.
    publish_dead(p, pid, code, self_ref);
    exit_pause();
}

/// Проверка порядка (отладочное ядро, `aid.exit_pause=<мкс>`): после `publish_dead` наблюдателю
/// смерти процесса ждать нечего — пауза здесь растянула бы окно любого шага, перенесённого за
/// событие (так поймана бы и гонка ADR 061 без строк журнала в окне).
fn exit_pause() {
    let us = crate::bootargs::exit_pause_us();
    if us == 0 {
        return;
    }
    crate::sched::metrics::test_pause();
    let until = crate::timer::now_ns().saturating_add(u64::from(us) * 1_000);
    while crate::timer::now_ns() < until {
        core::hint::spin_loop();
    }
}

/// Разобрать адресное пространство: кадры страниц и таблиц — в пул, ASID — из TLB всех
/// ЦП-ядер. Расхождение с учтёнными кадрами (утечка или двойной учёт) — в ответе.
pub(super) fn free_aspace(space: crate::vm::Unmapped) -> i64 {
    let pid = space.pid();
    let p = proc(pid);
    let root = p.root.swap(0, Ordering::AcqRel);
    if root == 0 {
        return 0;
    }
    let asid = p.asid.swap(0, Ordering::AcqRel) as u16;
    // Ни одно ЦП-ядро не должно обходить таблицы, которые сейчас освободятся: это ЦП-ядро
    // могло только что исполнять поток процесса, простаивающие TTBR0 не держат.
    sched::forget_ttbr0(root | (u64::from(asid) << 48));
    // Сброс — до возврата кадров (ADR 056): кэш обхода таблиц ЦП-ядер, где шли потоки, ещё мог
    // помнить адреса таблиц, а заново его никто не наполнит — TTBR0 с этим ASID нигде нет.
    arch::tlb_flush_asid(asid);
    let freed = destroy_tree(root, crate::pool::of_process(pid));
    asid_release(asid);
    // У наблюдателя может остаться дескриптор мёртвого процесса.
    // После публикации DEAD счётчик PROCESS_INFO уже равен нулю,
    // а для сверки с фактом сохраняется прежнее число кадров.
    let leaked = p.pages.swap(0, Ordering::Relaxed) as i64 - freed as i64;
    LEAKED.fetch_add(leaked, Ordering::Relaxed);
    leaked
}

/// Кадров, не сошедшихся при разборе адресных пространств (должно быть 0).
static LEAKED: AtomicI64 = AtomicI64::new(0);

pub fn leaked_pages() -> i64 {
    LEAKED.load(Ordering::Relaxed)
}

/// Освободить дерево таблиц TTBR0 и все отображённые им кадры (страницы образа и стека,
/// таблицы — кадры пула `pool`, деньги — ему); сколько кадров вернулось.
pub fn destroy_tree(root: u64, pool: u16) -> u64 {
    let mm = mm::state();
    let mapper = Mapper {
        granule: mm.granule,
        va_bits: mm.va_bits,
        root,
    };
    let shift = frames::get().shift;
    let (mut pages, mut tables) = (0u64, 0u64);
    let store = FrameStore::new(mm.granule, mm.linear_offset);
    mapper.destroy(
        &store,
        |pa, size| {
            let order = (size >> shift).trailing_zeros() as usize;
            if frames::free(pa, order, pool).is_ok() {
                pages += 1 << order;
            }
        },
        |table| {
            if frames::free(table, 0, pool).is_ok() {
                tables += 1;
            }
        },
    );
    pages + tables
}
