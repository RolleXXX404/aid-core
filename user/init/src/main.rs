// SPDX-License-Identifier: Apache-2.0
//! init — первая программа пространства пользователя AID (вехи M2.1–M2.3).
//!
//! Исполняется в EL0 и говорит с ядром только системными вызовами. Начальные
//! capabilities приходят в стартовом сообщении (адрес — в x0, раздел 8.2). init
//! проверяет со стороны программы модель прав (раздел 10): сужение прав, поколения
//! дескрипторов, бэджи, отзыв и его цепочки, исчерпание CSpace. Затем — потоки и
//! планировщик (раздел 9): барьер, который проходится только при вытеснении по срезу,
//! и сохранность FP/SIMD каждого потока, контексты планирования. Затем IPC (раздел 11):
//! эхо-сервер на быстром и медленном пути с замером ping-pong, смерть сервера, уведомления,
//! ожидание на адресе и мьютекс на нём. Завершается с числом проваленных проверок
//! (0 — всё прошло).
//! `core::fmt` не используется: таблицы его vtable — лишние релокации и объём.
#![no_std]
#![no_main]

mod block;
mod files;
mod framebuffer;
mod gpu;
mod msix;
mod net;
mod pager;
mod pci_bars;
mod pci_bridge;
mod rng;
mod sched_budget;

use core::arch::asm;
use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use aid_abi::{
    ABI_VERSION, ANY_CORE, Error, blk, channel, exception, features, obj, port, process_state,
    rights, ring, spawn_fault, sys, thread_state, timer, vm,
};
use aid_sys::{
    IpcRet, Ring, call1, decimal, exit, failed_with, ipc, ipc_caps, ipc_raw, new_handle, ok,
    start_info, syscall, syscall8, write, write_parts,
};

fn dup(h: u64, mask: u32) -> [u64; 4] {
    syscall(sys::HANDLE_DUP, [h, u64::from(mask), 0, 0])
}

fn mint(h: u64, mask: u32, badge: u64, revoker: u64) -> [u64; 4] {
    syscall(sys::HANDLE_MINT, [h, u64::from(mask), badge, revoker])
}

fn close(h: u64) -> [u64; 4] {
    call1(sys::HANDLE_CLOSE, h)
}

fn inspect(h: u64) -> [u64; 4] {
    call1(sys::HANDLE_INSPECT, h)
}

/// Корневой пул программ (ADR 057) — из стартового сообщения.
static ROOT_POOL: AtomicU64 = AtomicU64::new(0);

fn pool() -> u64 {
    ROOT_POOL.load(Ordering::Relaxed)
}

/// Объект памяти с корневого пула: весь размер оплачен при создании.
fn memobj(size: u64) -> [u64; 4] {
    syscall(sys::MEMOBJ_CREATE, [pool(), size, 0, 0])
}

/// Сведения о пуле: x1 = 0 — лимит, занято, мягкий, пик; `1 + вид` — квота и занято.
fn pool_info(p: u64, which: u64) -> [u64; 4] {
    syscall(sys::POOL_INFO, [p, which, 0, 0])
}

/// Занято денег пула, байт.
fn pool_used(p: u64) -> u64 {
    pool_info(p, 0)[2]
}

/// Дочерний пул с лимитом `limit`, мягким лимитом `soft` и квотами `quota`.
fn pool_create(parent: u64, limit: u64, soft: u64, quota: &[u32]) -> [u64; 4] {
    syscall8(
        sys::POOL_CREATE,
        [
            parent,
            limit,
            soft,
            quota.as_ptr() as u64,
            quota.len() as u64,
            0,
            0,
            0,
        ],
    )
}

/// Дескрипторов в CSpace процесса: слотов ядра (`cap::CSPACE_SLOTS`) — 256, нулевой не выдаётся.
const CSPACE_HANDLES: usize = 255;

/// Слотов процессов в ядре (`process::MAX_PROCESSES`, Н9 — ADR 061); снимок OBJ сверяет число:
/// проверки отката повторяют отказ больше раз, чем слотов, — утёкший слот кончился бы отказом.
const PROCESS_SLOTS: usize = 32;

/// Пул программы из пакета (`spawn`): 16 МиБ и квоты на её собственные объекты — процесс
/// (она сама), потоки, объекты памяти, IPC и события; дочерних пулов программам из пакета не
/// нужно.
const CHILD_LIMIT: u64 = 16 << 20;
const CHILD_QUOTA: [u32; aid_abi::pool::KINDS] = [1, 8, 16, 8, 8, 8, 4, 4, 4, 4, 4, 0];

/// Пул оболочки режима службы (кошелёк администратора, ADR 061): её объекты — процесс, поток,
/// порт сеанса, каналы конвейера (на k звеньев — k − 1 между ними, k − 1 потоков ошибок, вывод
/// последнего и подсеанс) и пулы на запуск — и квоты этих пулов: до четырёх звеньев (ADR 063), у последнего —
/// `RUN_QUOTA` оболочки [1, 2, 4, 1, 2, 2, 2, 1, 1, 1, 1, 0], у прочих — то же без порта (они
/// ждут на уведомлении). Квоты вырезаются у корня (ADR 057): у программ режима службы они — по
/// делу, а не с запасом, иначе стек на три терминала не уместится в таблицы объектов ядра
/// (портов в системе — 16, каналов — 64, процессов — 32). Память — пулы четырёх звеньев по 4 МиБ
/// и своя.
const SHELL_LIMIT: u64 = 20 << 20;
const SHELL_QUOTA: [u32; aid_abi::pool::KINDS] = [5, 9, 16, 4, 8, 16, 8, 4, 2, 4, 4, 4];
/// Сервер терминалов: процесс, главный поток, порт; каналы ему отдаёт init (они — в пуле init).
const TTY_QUOTA: [u32; aid_abi::pool::KINDS] = [1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
/// Драйвер консоли режима службы: процесс, главный поток, уведомление (`vcon`) или порт (`uart`, `kbd`);
/// память очередей и каналы — от init.
const DRIVER_QUOTA: [u32; aid_abi::pool::KINDS] = [1, 1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0];

/// Счёт проверок; провал печатается сразу, успехи — итогом.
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
            write_parts(self.log, &["ПРОВАЛ: ", name]);
        }
    }
}

/// Предел дескрипторов, который init готов занять в проверке исчерпания.
const FLOOD_MAX: usize = 512;

/// Рабочих потоков не больше (стеки статические): ЦП-ядер в матрице до 64, рабочих
/// на два больше.
const WORKERS_MAX: usize = 68;
const WORKER_STACK: usize = 12 * 1024;
/// Сколько рабочий ждёт барьер после запуска всех рабочих, прежде чем признать провал.
/// Отсчёт — с запуска последнего: под TCG с десятками ЦП-ядер сам запуск небыстр.
const BARRIER_TIMEOUT_NS: u64 = 5_000_000_000;
/// Сколько рабочий работает после барьера, чтобы FP-состояние пережило вытеснения.
const AFTER_BARRIER_NS: u64 = 20_000_000;

#[repr(C, align(16))]
struct Stack(UnsafeCell<[u8; WORKER_STACK]>);

// SAFETY: каждый стек отдаётся ровно одному потоку, другие его не трогают.
unsafe impl Sync for Stack {}

static STACKS: [Stack; WORKERS_MAX] =
    [const { Stack(UnsafeCell::new([0; WORKER_STACK])) }; WORKERS_MAX];
/// Рабочих у барьера и сколько их ждать.
static ARRIVED: AtomicU32 = AtomicU32::new(0);
static EXPECTED: AtomicU32 = AtomicU32::new(u32::MAX);
/// Когда запущен последний рабочий (0 — ещё запускаются).
static ALL_STARTED_AT: AtomicU64 = AtomicU64::new(0);
/// Дескриптор часов для рабочих.
static CLOCK: AtomicU64 = AtomicU64::new(0);

/// Коды завершения рабочего.
const W_OK: u64 = 0;
const W_BARRIER: u64 = 2;
const W_FP_LOST: u64 = 3;
const W_FP_DIRTY: u64 = 4;

fn now(clock: u64) -> u64 {
    call1(sys::CLOCK_READ, clock)[1]
}

/// Загрузить V0–V31 и FPCR. Компилятор этих регистров не трогает (цель softfloat).
fn fp_load(v: &[u128; 32], fpcr: u64) {
    // SAFETY: чтение 512 байт из буфера; регистры FP/SIMD программа ведёт сама.
    unsafe {
        asm!(
            ".arch_extension fp",
            ".arch_extension simd",
            "ldp q0, q1, [{b}, #0]",
            "ldp q2, q3, [{b}, #32]",
            "ldp q4, q5, [{b}, #64]",
            "ldp q6, q7, [{b}, #96]",
            "ldp q8, q9, [{b}, #128]",
            "ldp q10, q11, [{b}, #160]",
            "ldp q12, q13, [{b}, #192]",
            "ldp q14, q15, [{b}, #224]",
            "ldp q16, q17, [{b}, #256]",
            "ldp q18, q19, [{b}, #288]",
            "ldp q20, q21, [{b}, #320]",
            "ldp q22, q23, [{b}, #352]",
            "ldp q24, q25, [{b}, #384]",
            "ldp q26, q27, [{b}, #416]",
            "ldp q28, q29, [{b}, #448]",
            "ldp q30, q31, [{b}, #480]",
            "msr fpcr, {c}",
            b = in(reg) v.as_ptr(),
            c = in(reg) fpcr,
            options(nostack, readonly, preserves_flags),
        )
    };
}

/// Прочитать V0–V31 и FPCR.
fn fp_store(v: &mut [u128; 32]) -> u64 {
    let fpcr: u64;
    // SAFETY: запись 512 байт в буфер.
    unsafe {
        asm!(
            ".arch_extension fp",
            ".arch_extension simd",
            "stp q0, q1, [{b}, #0]",
            "stp q2, q3, [{b}, #32]",
            "stp q4, q5, [{b}, #64]",
            "stp q6, q7, [{b}, #96]",
            "stp q8, q9, [{b}, #128]",
            "stp q10, q11, [{b}, #160]",
            "stp q12, q13, [{b}, #192]",
            "stp q14, q15, [{b}, #224]",
            "stp q16, q17, [{b}, #256]",
            "stp q18, q19, [{b}, #288]",
            "stp q20, q21, [{b}, #320]",
            "stp q22, q23, [{b}, #352]",
            "stp q24, q25, [{b}, #384]",
            "stp q26, q27, [{b}, #416]",
            "stp q28, q29, [{b}, #448]",
            "stp q30, q31, [{b}, #480]",
            "mrs {c}, fpcr",
            b = in(reg) v.as_mut_ptr(),
            c = out(reg) fpcr,
            options(nostack, preserves_flags),
        )
    };
    fpcr
}

/// Узор потока: свой в каждом регистре и в обеих половинах; FPCR — режим округления.
fn fp_pattern(seed: u64) -> ([u128; 32], u64) {
    let mut v = [0u128; 32];
    for (k, r) in v.iter_mut().enumerate() {
        let lo = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ k as u64;
        *r = (u128::from(!lo) << 64) | u128::from(lo);
    }
    (v, (seed % 4) << 22)
}

fn fp_fill(seed: u64) {
    let (v, fpcr) = fp_pattern(seed);
    fp_load(&v, fpcr);
}

fn fp_intact(seed: u64) -> bool {
    let (want, want_fpcr) = fp_pattern(seed);
    let mut got = [0u128; 32];
    let fpcr = fp_store(&mut got);
    got == want && fpcr & (3 << 22) == want_fpcr
}

/// Рабочий поток: проверяет, что FP-регистры нового потока чистые, грузит свой узор,
/// ждёт барьер без уступок, ещё немного работает и проверяет узор.
extern "C" fn worker(index: u64) -> ! {
    let clock = CLOCK.load(Ordering::Relaxed);
    let mut first = [1u128; 32];
    let dirty = fp_store(&mut first) != 0 || first.iter().any(|&r| r != 0);
    let seed = 0x100 + index;
    fp_fill(seed);
    ARRIVED.fetch_add(1, Ordering::AcqRel);
    let expected = EXPECTED.load(Ordering::Acquire);
    let mut spins = 0u64;
    let mut barrier = true;
    while ARRIVED.load(Ordering::Acquire) < expected {
        spins += 1;
        if spins.is_multiple_of(4096) {
            let since = ALL_STARTED_AT.load(Ordering::Acquire);
            if since != 0 && now(clock).saturating_sub(since) > BARRIER_TIMEOUT_NS {
                barrier = false;
                break;
            }
        }
        core::hint::spin_loop();
    }
    let t1 = now(clock);
    while now(clock).saturating_sub(t1) < AFTER_BARRIER_NS {
        core::hint::spin_loop();
    }
    let code = if !barrier {
        W_BARRIER
    } else if dirty {
        W_FP_DIRTY
    } else if !fp_intact(seed) {
        W_FP_LOST
    } else {
        W_OK
    };
    exit(code)
}

/// Потоки и планировщик: рабочих больше, чем ЦП-ядер, барьер без уступок проходится
/// только при вытеснении по срезу; FP каждого потока переживает вытеснения.
fn threads_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, online: u64) {
    let workers = (online as usize + 2).clamp(3, WORKERS_MAX);
    CLOCK.store(clock, Ordering::Relaxed);
    EXPECTED.store(workers as u32, Ordering::Release);
    let mut handles = [0u64; WORKERS_MAX];
    for (i, h) in handles.iter_mut().enumerate().take(workers) {
        let top = STACKS[i].0.get() as u64 + WORKER_STACK as u64;
        *h = new_handle(syscall(
            sys::THREAD_CREATE,
            [proc_h, worker as *const () as u64, top, i as u64],
        ));
    }
    let handles = &handles[..workers];
    t.check("THREAD_CREATE", handles.iter().all(|&h| h != 0));
    t.check(
        "поток создан незапущенным",
        call1(sys::THREAD_INFO, handles[0])[1] == thread_state::NEW,
    );
    // Главный поток тоже держит свой FP-узор, пока рабочие вытесняют друг друга.
    fp_fill(0x77);
    let started = handles
        .iter()
        .filter(|&&h| ok(call1(sys::THREAD_START, h)))
        .count();
    ALL_STARTED_AT.store(now(clock).max(1), Ordering::Release);
    t.check("THREAD_START", started == workers);
    t.check(
        "повторный запуск",
        failed_with(call1(sys::THREAD_START, handles[0]), Error::BadState),
    );
    let t0 = now(clock);
    let all_dead = loop {
        let dead = handles
            .iter()
            .all(|&h| call1(sys::THREAD_INFO, h)[1] == thread_state::DEAD);
        if dead {
            break true;
        }
        if now(clock).saturating_sub(t0) > 4 * BARRIER_TIMEOUT_NS {
            break false;
        }
        call1(sys::THREAD_YIELD, 0);
    };
    t.check("рабочие завершились", all_dead);
    t.check("FP главного потока цел", fp_intact(0x77));
    let (mut min_cpu, mut max_cpu, mut bad) = (u64::MAX, 0u64, 0u64);
    for &h in handles {
        let [_, _, code, cpu] = call1(sys::THREAD_INFO, h);
        if code != W_OK {
            bad += 1;
            let mut c = [0u8; 20];
            write_parts(log, &["рабочий завершился с кодом ", decimal(code, &mut c)]);
        }
        min_cpu = min_cpu.min(cpu);
        max_cpu = max_cpu.max(cpu);
    }
    t.check("барьер и FP у всех рабочих", bad == 0);
    t.check(
        "все рабочие дошли до барьера",
        ARRIVED.load(Ordering::Acquire) == workers as u32,
    );
    t.check("у каждого рабочего есть время ЦП", min_cpu > 0);
    let (mut w, mut c, mut lo, mut hi) = ([0u8; 20], [0u8; 20], [0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &[
            "потоки: рабочих ",
            decimal(workers as u64, &mut w),
            " на ",
            decimal(online, &mut c),
            if all_dead && bad == 0 && started == workers && ARRIVED.load(Ordering::Acquire) == workers as u32 {
                " ЦП-ядрах, барьер пройден, время ЦП рабочих — от "
            } else {
                " ЦП-ядрах, проверка потоков не пройдена, время ЦП рабочих — от "
            },
            decimal(min_cpu / 1_000_000, &mut lo),
            " до ",
            decimal(max_cpu / 1_000_000, &mut hi),
            " мс",
        ],
    );
    // Ошибки: права, аргументы, тип.
    let weak = new_handle(dup(proc_h, rights::INSPECT));
    let top = STACKS[0].0.get() as u64 + WORKER_STACK as u64;
    t.check(
        "THREAD_CREATE без MANAGE",
        failed_with(
            syscall(
                sys::THREAD_CREATE,
                [weak, worker as *const () as u64, top, 0],
            ),
            Error::AccessDenied,
        ),
    );
    t.check(
        "невыровненный стек",
        failed_with(
            syscall(
                sys::THREAD_CREATE,
                [proc_h, worker as *const () as u64, top - 8, 0],
            ),
            Error::InvalidArgs,
        ),
    );
    t.check(
        "THREAD_INFO на журнале",
        failed_with(call1(sys::THREAD_INFO, log), Error::WrongType),
    );
    close(weak);
    for &h in handles {
        close(h);
    }
}

/// Останов крутящихся потоков проверки контекстов планирования.
static STOP: AtomicU32 = AtomicU32::new(0);

/// Поток, который только крутится, пока не поднят `STOP`.
extern "C" fn spinner(_: u64) -> ! {
    while STOP.load(Ordering::Acquire) == 0 {
        core::hint::spin_loop();
    }
    exit(0)
}

/// Подождать `ns`: сон по часам (`CLOCK_SLEEP`) оставляет ЦП-ядро другим потокам. Срок не
/// взвёлся (квота таймеров ЦП-ядра) — уступать ЦП-ядро до срока.
fn sleep_ns(clock: u64, ns: u64) {
    // Сторож среды взведён (режим службы, ADR 060): спать кусками не длиннее четверти срока,
    // гладя его перед каждым — долгие паузы и ожидания init его не будят.
    let ms = WDOG_MS.load(Ordering::Relaxed);
    if WDOG_POWER.load(Ordering::Relaxed) != 0 && ms != 0 {
        let chunk = (ms * 1_000_000 / 4).max(1_000_000);
        let mut left = ns;
        while left > 0 {
            pet();
            let step = left.min(chunk);
            sleep_once(clock, step);
            left -= step;
        }
        pet();
        return;
    }
    sleep_once(clock, ns);
}

fn sleep_once(clock: u64, ns: u64) {
    let t0 = now(clock);
    if !ok(aid_sys::sleep(clock, ns)) {
        while now(clock).saturating_sub(t0) < ns {
            call1(sys::THREAD_YIELD, 0);
        }
    }
}

/// Дождаться завершения потоков (не дольше 10 с).
fn wait_dead(clock: u64, handles: &[u64]) -> bool {
    wait_dead_bounded(clock, handles, 10_000_000_000)
}

/// `wait_dead` с явным сроком: для фаззера он зависит от его бюджета (прогон длиннее 10 с).
fn wait_dead_bounded(clock: u64, handles: &[u64], bound_ns: u64) -> bool {
    let t0 = now(clock);
    loop {
        if handles
            .iter()
            .all(|&h| call1(sys::THREAD_INFO, h)[1] == thread_state::DEAD)
        {
            return true;
        }
        if now(clock).saturating_sub(t0) > bound_ns {
            return false;
        }
        call1(sys::THREAD_YIELD, 0);
    }
}

/// Дождаться, пока поток заснёт в ожидании (до 2 с). Синхронизация по состоянию, а не по
/// времени: под TCG пауза хоста растягивает любой фиксированный сон, и поток мог ещё не
/// дойти до ожидания.
fn wait_blocked(clock: u64, th: u64) -> bool {
    let t0 = now(clock);
    loop {
        if call1(sys::THREAD_INFO, th)[1] == thread_state::BLOCKED {
            return true;
        }
        if now(clock).saturating_sub(t0) > 2_000_000_000 {
            return false;
        }
        call1(sys::THREAD_YIELD, 0);
    }
}

/// Запустить `entry(arg)` на стеке `slot`, привязав к подготовленному контексту `sc`.
fn spawn_bound(proc_h: u64, slot: usize, sc: u64, entry: extern "C" fn(u64) -> !, arg: u64) -> u64 {
    let top = STACKS[slot].0.get() as u64 + WORKER_STACK as u64;
    let th = new_handle(syscall(sys::THREAD_CREATE, [proc_h, entry as *const () as u64, top, arg]));
    if th != 0 && ok(syscall(sys::SCHEDCTX_BIND, [sc, th, 0, 0])) {
        call1(sys::THREAD_START, th);
    }
    th
}

fn spawn_spinner(proc_h: u64, slot: usize, sc: u64) -> u64 {
    spawn_bound(proc_h, slot, sc, spinner, 0)
}

#[allow(clippy::too_many_arguments)]
fn configure(
    ctl: u64,
    sc: u64,
    weight: u64,
    slice: u64,
    budget: u64,
    period: u64,
    core: u64,
) -> [u64; 4] {
    syscall8(
        sys::SCHEDCTX_CONFIGURE,
        [ctl, sc, weight, slice, budget, period, core, 0],
    )
}

/// Сценарий с порогами по реальному времени повторяется до стольких раз: под TCG время
/// гостя — время хоста, и пауза хоста достаётся тому, кто в этот момент считался
/// исполняемым. Регрессия воспроизводится каждый раз, пауза хоста — нет.
const TIMING_TRIES: u64 = 3;

/// Поток с бюджетом 2 мс на 10 мс крутится 200 мс: (завершился, время ЦП, исчерпаний).
fn budget_round(clock: u64, proc_h: u64, ctl_h: u64, core: u64) -> (bool, u64, u64) {
    const MS: u64 = 1_000_000;
    let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    if !ok(configure(ctl_h, sc, 1024, 3 * MS, 2 * MS, 10 * MS, core)) {
        close(sc);
        return (false, 0, 0);
    }
    STOP.store(0, Ordering::Release);
    let th = spawn_spinner(proc_h, 0, sc);
    sleep_ns(clock, 200 * MS);
    STOP.store(1, Ordering::Release);
    let done = wait_dead(clock, &[th]);
    let cpu = call1(sys::THREAD_INFO, th)[3];
    let throttles = call1(sys::SCHEDCTX_INFO, sc)[2];
    close(th);
    close(sc);
    (done, cpu, throttles)
}

/// Потоки с весами 1024 и 3072 на одном ЦП-ядре крутятся 300 мс: (завершились, время ЦП
/// каждого); `None` — веса не заданы.
fn weights_round(clock: u64, proc_h: u64, ctl_h: u64, core: u64) -> Option<(bool, u64, u64)> {
    const MS: u64 = 1_000_000;
    let sc1 = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    let sc2 = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    let set1 = configure(ctl_h, sc1, 1024, 3 * MS, 0, 0, core);
    let set2 = configure(ctl_h, sc2, 3072, 3 * MS, 0, 0, core);
    if !ok(set1) || !ok(set2) {
        close(sc1);
        close(sc2);
        return None;
    }
    STOP.store(0, Ordering::Release);
    let th1 = spawn_spinner(proc_h, 1, sc1);
    let th2 = spawn_spinner(proc_h, 2, sc2);
    sleep_ns(clock, 300 * MS);
    STOP.store(1, Ordering::Release);
    let done = wait_dead(clock, &[th1, th2]);
    let cpu1 = call1(sys::THREAD_INFO, th1)[3];
    let cpu2 = call1(sys::THREAD_INFO, th2)[3];
    for h in [th1, th2, sc1, sc2] {
        close(h);
    }
    Some((done, cpu1, cpu2))
}

/// Контексты планирования (9.4): бюджет ограничивает время ЦП, веса делят ЦП-ядро.
fn schedctx_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, ctl_h: u64, online: u64) {
    const MS: u64 = 1_000_000;
    let core = online.saturating_sub(1);
    let sc_b = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    t.check("SCHEDCTX_CREATE", sc_b != 0);
    t.check(
        "SCHEDCTX_CONFIGURE",
        ok(configure(ctl_h, sc_b, 1024, 3 * MS, 2 * MS, 10 * MS, core)),
    );
    // Бюджет 2 мс на 10 мс: поток получает около 20 % ЦП-ядра. Сколько раз бюджет исчерпан —
    // зависит от задержки таймера: при большом опоздании перерасход копится долгом, и поток
    // пропускает целые периоды. Суть — доля.
    let budget_fits = |r: (bool, u64, u64)| (20 * MS..=70 * MS).contains(&r.1) && r.2 >= 3;
    let mut budget_tries = 0;
    let (done, budget_cpu, throttles) = loop {
        budget_tries += 1;
        let r = budget_round(clock, proc_h, ctl_h, core);
        // Не завершившийся поток ещё на своём стеке — повторять нельзя.
        if budget_fits(r) || !r.0 || budget_tries == TIMING_TRIES {
            break r;
        }
    };
    t.check("поток с бюджетом завершился", done);
    t.check(
        "бюджет ограничивает время ЦП",
        (20 * MS..=70 * MS).contains(&budget_cpu),
    );
    t.check("бюджет исчерпывался", throttles >= 3);

    // Веса 1024 и 3072 на одном ЦП-ядре: доли 1 : 3.
    let ratio_of = |cpu1: u64, cpu2: u64| cpu2 * 100 / cpu1.max(1);
    let mut weight_tries = 0;
    let weights = loop {
        weight_tries += 1;
        let r = weights_round(clock, proc_h, ctl_h, core);
        let fits = r.is_some_and(|(_, c1, c2)| (200..=450).contains(&ratio_of(c1, c2)));
        if fits || !r.is_some_and(|(done, _, _)| done) || weight_tries == TIMING_TRIES {
            break r;
        }
    };
    t.check("веса заданы", weights.is_some());
    let (done, cpu1, cpu2) = weights.unwrap_or_default();
    let ratio = ratio_of(cpu1, cpu2);
    t.check("потоки с весами завершились", done);
    t.check("веса делят ЦП-ядро 1 : 3", (200..=450).contains(&ratio));
    let (mut a, mut b, mut c, mut d, mut e) =
        ([0u8; 20], [0u8; 20], [0u8; 20], [0u8; 20], [0u8; 20]);
    let (mut f, mut g) = ([0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &[
            "SchedCtx: бюджет 2/10 мс дал ",
            decimal(budget_cpu / MS, &mut a),
            " мс ЦП из 200, исчерпаний ",
            decimal(throttles, &mut b),
            "; веса 1024 и 3072 — ",
            decimal(cpu1 / MS, &mut c),
            " и ",
            decimal(cpu2 / MS, &mut d),
            " мс (×",
            decimal(ratio, &mut e),
            "/100); попыток ",
            decimal(budget_tries, &mut f),
            " и ",
            decimal(weight_tries, &mut g),
        ],
    );

    // Ошибки: без SchedControl, недопустимые параметры, занятый контекст.
    t.check(
        "CONFIGURE без SchedControl",
        failed_with(
            configure(sc_b, sc_b, 1024, 3 * MS, 0, 0, ANY_CORE),
            Error::WrongType,
        ),
    );
    t.check(
        "недопустимые параметры",
        failed_with(
            configure(ctl_h, sc_b, 0, 3 * MS, 0, 0, ANY_CORE),
            Error::InvalidArgs,
        ) && failed_with(
            configure(ctl_h, sc_b, 1024, 3 * MS, 20 * MS, 10 * MS, ANY_CORE),
            Error::InvalidArgs,
        ) && failed_with(
            configure(ctl_h, sc_b, 1024, 3 * MS, 0, 0, 1 << 20),
            Error::InvalidArgs,
        ),
    );
    let top = STACKS[3].0.get() as u64 + WORKER_STACK as u64;
    let entry = spinner as *const () as u64;
    let ta = new_handle(syscall(sys::THREAD_CREATE, [proc_h, entry, top, 0]));
    let tb = new_handle(syscall(sys::THREAD_CREATE, [proc_h, entry, top, 0]));
    let sc3 = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    t.check(
        "контекст исполняет один поток",
        ok(syscall(sys::SCHEDCTX_BIND, [sc3, ta, 0, 0]))
            && failed_with(syscall(sys::SCHEDCTX_BIND, [sc3, tb, 0, 0]), Error::Busy),
    );
    for h in [ta, tb, sc3, sc_b] {
        close(h);
    }
}

/// Жизнь привязки контекста: поток, так и не запущенный, отпускает контекст последней
/// ссылкой; номер потока, доставшийся новому потоку, старой привязки не несёт, а новая
/// привязка к нему учитывает время; `PROCESS_SPAWN`, отказавший после привязки, контекст
/// тоже отпускает.
fn schedctx_lifecycle_test(t: &mut Checks, clock: u64, proc_h: u64, pkg: u64) {
    let top = STACKS[3].0.get() as u64 + WORKER_STACK as u64;
    let create = || {
        syscall(
            sys::THREAD_CREATE,
            [proc_h, spinner as *const () as u64, top, 0],
        )
    };
    let bind = |sc: u64, th: u64| syscall(sys::SCHEDCTX_BIND, [sc, th, 0, 0]);
    let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    let first = create();
    let (t1, tid1) = (new_handle(first), first[2]);
    let bound = ok(bind(sc, t1));
    close(t1);
    let t2 = new_handle(create());
    t.check(
        "SchedCtx: незапущенный поток, закрытый с привязкой, отпускает контекст",
        bound && ok(bind(sc, t2)),
    );
    close(t2);
    // Слот потока переиспользуется: новый поток с тем же номером без привязки, привязка к
    // нему — с учётом времени ЦП.
    let mut same = 0;
    for _ in 0..512 {
        let r = create();
        if !ok(r) {
            break;
        }
        if r[2] == tid1 {
            same = r[1];
            break;
        }
        close(r[1]);
    }
    let rebound = same != 0 && ok(bind(sc, same));
    STOP.store(0, Ordering::Release);
    if rebound {
        call1(sys::THREAD_START, same);
        sleep_ns(clock, 20_000_000);
    }
    STOP.store(1, Ordering::Release);
    let charged = rebound && wait_dead(clock, &[same]) && call1(sys::SCHEDCTX_INFO, sc)[1] > 0;
    t.check(
        "SchedCtx: номер потока занят заново — привязка с нуля, время учтено",
        charged,
    );
    if same != 0 {
        close(same);
    }
    // Отказ PROCESS_SPAWN после привязки (нет права TRANSFER) отпускает контекст.
    let weak = new_handle(dup(clock, rights::READ));
    let refused = failed_with(spawn(pkg, "echo", &[weak as u32], sc), Error::AccessDenied);
    let t3 = new_handle(create());
    t.check(
        "SchedCtx: PROCESS_SPAWN, отказавший после привязки, отпускает контекст",
        refused && ok(bind(sc, t3)),
    );
    for h in [t3, weak, sc] {
        close(h);
    }
}

/// Метки эхо-сервера: остановиться (ответив) и умереть, не ответив.
const LABEL_STOP: u32 = 0xffff_0001;
const LABEL_DIE: u32 = 0xffff_0002;

/// Эхо-сервер: отвечает меткой + 1, словами + 1 и бэджем клиента в последнем слове.
extern "C" fn echo_server(ep: u64) -> ! {
    let mut r = ipc(sys::IPC_RECV, ep, 0, 0, [0; 7]);
    loop {
        if r.status != 0 {
            exit(if r.status == Error::PeerClosed.status() {
                0
            } else {
                1
            });
        }
        match r.label() {
            LABEL_STOP => {
                ipc(sys::IPC_REPLY, 0, LABEL_STOP, 0, [0; 7]);
                exit(0)
            }
            LABEL_DIE => exit(7),
            label => {
                let mut w = r.w;
                for x in &mut w[..6] {
                    *x = x.wrapping_add(1);
                }
                w[6] = r.badge;
                r = ipc(sys::IPC_REPLY_RECV, ep, label.wrapping_add(1), 7, w);
            }
        }
    }
}

/// Эхо-сервер на ЦП-ядре `core` (контекст планирования с этим ЦП-ядром).
fn spawn_echo(proc_h: u64, ctl_h: u64, slot: usize, ep: u64, core: u64) -> (u64, u64) {
    spawn_on(proc_h, ctl_h, slot, echo_server, ep, core)
}

/// Время одного круга вызов–ответ, нс (`rounds` раз).
fn pingpong(clock: u64, ep: u64, rounds: u64) -> (u64, bool) {
    let mut good = true;
    let t0 = now(clock);
    for i in 0..rounds {
        let r = ipc(sys::IPC_CALL, ep, 1, 1, [i, 0, 0, 0, 0, 0, 0]);
        good &= r.status == 0 && r.label() == 2 && r.w[0] == i + 1;
    }
    ((now(clock) - t0) / rounds.max(1), good)
}

/// IPC (11.1): эхо-сервер, быстрый и медленный путь, бэдж, смерть сервера, ошибки.
#[allow(clippy::too_many_arguments)]
fn ipc_test(
    t: &mut Checks,
    log: u64,
    clock: u64,
    proc_h: u64,
    ctl_h: u64,
    online: u64,
    main_core: u64,
) {
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    t.check("ENDPOINT_CREATE", ep != 0);
    let client = new_handle(mint(ep, rights::WRITE, 0xc11e47, 0));
    // Сервер на том же ЦП-ядре: быстрый путь с одалживанием контекста.
    let (srv, sc) = spawn_echo(proc_h, ctl_h, 4, ep, main_core);
    let r = ipc(sys::IPC_CALL, client, 41, 7, [1, 2, 3, 4, 5, 6, 0]);
    t.check(
        "IPC_CALL: ответ сервера",
        r.status == 0 && r.label() == 42 && r.w[..6] == [2, 3, 4, 5, 6, 7],
    );
    t.check("сервер видит бэдж клиента", r.w[6] == 0xc11e47);
    let (fast_ns, fast_ok) = pingpong(clock, client, 2000);
    t.check("ping-pong на одном ЦП-ядре", fast_ok);
    let stop = ipc(sys::IPC_CALL, ep, LABEL_STOP, 0, [0; 7]);
    t.check(
        "сервер остановлен",
        stop.status == 0 && wait_dead(clock, &[srv]),
    );
    close(srv);
    close(sc);
    // Сервер на другом ЦП-ядре: медленный путь (сообщение и пробуждение через почтовый ящик).
    let mut slow_ns = 0;
    if online > 1 {
        let (srv2, sc2) = spawn_echo(proc_h, ctl_h, 4, ep, (main_core + 1) % online);
        let (ns, slow_ok) = pingpong(clock, client, 300);
        slow_ns = ns;
        t.check("ping-pong между ЦП-ядрами", slow_ok);
        ipc(sys::IPC_CALL, ep, LABEL_STOP, 0, [0; 7]);
        t.check("второй сервер остановлен", wait_dead(clock, &[srv2]));
        close(srv2);
        close(sc2);
    }
    // Сервер умирает, не ответив: клиент получает PEER_CLOSED.
    let (srv3, sc3) = spawn_echo(proc_h, ctl_h, 4, ep, ANY_CORE);
    let r = ipc(sys::IPC_CALL, ep, LABEL_DIE, 0, [0; 7]);
    t.check(
        "смерть сервера — PEER_CLOSED",
        r.status == Error::PeerClosed.status() && wait_dead(clock, &[srv3]),
    );
    close(srv3);
    close(sc3);
    // Ошибки: никто не ждёт, права, ответ без клиента, неверная метка.
    t.check(
        "IPC_TRY_SEND без получателя",
        ipc(sys::IPC_TRY_SEND, ep, 1, 0, [0; 7]).status == Error::WouldBlock.status(),
    );
    t.check(
        "IPC_RECV без READ",
        ipc(sys::IPC_RECV, client, 0, 0, [0; 7]).status == Error::AccessDenied.status(),
    );
    let reader = new_handle(dup(ep, rights::READ));
    t.check(
        "IPC_CALL без WRITE",
        ipc(sys::IPC_CALL, reader, 1, 0, [0; 7]).status == Error::AccessDenied.status(),
    );
    t.check(
        "ответ без клиента",
        ipc(sys::IPC_REPLY, 0, 1, 0, [0; 7]).status == Error::BadState.status(),
    );
    t.check(
        "восемь слов в сообщении",
        ipc_raw((8 << 16) | sys::IPC_CALL, ep, [0; 7]).status == Error::InvalidArgs.status(),
    );
    t.check(
        "capability с номером 0 — INVALID_HANDLE",
        ipc_raw((1 << 20) | sys::IPC_CALL, ep, [0; 7]).status == Error::InvalidHandle.status(),
    );
    t.check(
        "метка у обычного вызова",
        failed_with(
            syscall(sys::CLOCK_READ | (1 << 32), [clock, 0, 0, 0]),
            Error::InvalidArgs,
        ),
    );
    for h in [reader, client, ep] {
        close(h);
    }
    let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &[
            "IPC ping-pong: на одном ЦП-ядре ",
            decimal(fast_ns, &mut a),
            " нс за круг, между ЦП-ядрами ",
            decimal(slow_ns, &mut b),
            " нс",
        ],
    );
    let (mut c, mut d) = ([0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &[
            "@ipc fast_ns=",
            decimal(fast_ns, &mut c),
            " slow_ns=",
            decimal(slow_ns, &mut d),
        ],
    );
}

/// Слово для ожидания на адресе и мьютекс на нём (0 — свободен, 1 — занят, 2 — занят и
/// есть ждущие), счётчик под мьютексом.
static FUTEX: AtomicU32 = AtomicU32::new(0);
static MUTEX: AtomicU32 = AtomicU32::new(0);
static NOTIFIED: AtomicU64 = AtomicU64::new(0);
const MUTEX_ROUNDS: u64 = 400;

struct Shared(UnsafeCell<u64>);

// SAFETY: счётчик меняется только под MUTEX.
unsafe impl Sync for Shared {}

static COUNTER: Shared = Shared(UnsafeCell::new(0));

fn addr_of(a: &AtomicU32) -> u64 {
    a as *const AtomicU32 as u64
}

fn wait_addr(a: &AtomicU32, expected: u32, timeout_ns: u64) -> [u64; 4] {
    syscall(
        sys::WAIT_ADDR,
        [addr_of(a), u64::from(expected), timeout_ns, 0],
    )
}

fn wake_addr(a: &AtomicU32, count: u64) -> [u64; 4] {
    syscall(sys::WAKE_ADDR, [addr_of(a), count, 0, 0])
}

fn mutex_lock() {
    let mut c = match MUTEX.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed) {
        Ok(_) => return,
        Err(c) => c,
    };
    if c != 2 {
        c = MUTEX.swap(2, Ordering::Acquire);
    }
    while c != 0 {
        wait_addr(&MUTEX, 2, 0);
        c = MUTEX.swap(2, Ordering::Acquire);
    }
}

fn mutex_unlock() {
    if MUTEX.fetch_sub(1, Ordering::Release) != 1 {
        MUTEX.store(0, Ordering::Release);
        wake_addr(&MUTEX, 1);
    }
}

/// Поток мьютекса: `MUTEX_ROUNDS` раз увеличить счётчик под блокировкой.
extern "C" fn mutex_worker(_: u64) -> ! {
    for _ in 0..MUTEX_ROUNDS {
        mutex_lock();
        // SAFETY: счётчик трогаем только под мьютексом.
        unsafe { *COUNTER.0.get() += 1 };
        mutex_unlock();
    }
    exit(0)
}

/// Поток уведомления: ждёт биты и кладёт их в NOTIFIED.
extern "C" fn notify_waiter(n: u64) -> ! {
    let [st, bits, _, _] = call1(sys::NOTIFY_WAIT, n);
    NOTIFIED.store(if st == 0 { bits } else { u64::MAX }, Ordering::Release);
    exit(0)
}

/// Уведомления и ожидание на адресе.
fn sync_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, online: u64) {
    // Уведомление: биты копятся (OR) и забираются целиком.
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    t.check("NOTIFY_CREATE", n != 0);
    syscall(sys::NOTIFY_SIGNAL, [n, 0b001, 0, 0]);
    syscall(sys::NOTIFY_SIGNAL, [n, 0b100, 0, 0]);
    let [st, bits, _, _] = call1(sys::NOTIFY_WAIT, n);
    t.check("уведомление: биты копятся", st == 0 && bits == 0b101);
    let top = STACKS[4].0.get() as u64 + WORKER_STACK as u64;
    let waiter = new_handle(syscall(
        sys::THREAD_CREATE,
        [proc_h, notify_waiter as *const () as u64, top, n],
    ));
    call1(sys::THREAD_START, waiter);
    t.check(
        "THREAD_INFO: ждущий поток — BLOCKED",
        wait_blocked(clock, waiter),
    );
    syscall(sys::NOTIFY_SIGNAL, [n, 0x40, 0, 0]);
    t.check(
        "уведомление будит ждущий поток",
        wait_dead(clock, &[waiter]) && NOTIFIED.load(Ordering::Acquire) == 0x40,
    );
    t.check(
        "NOTIFY_WAIT без права WAIT",
        failed_with(
            call1(sys::NOTIFY_WAIT, new_handle(dup(n, rights::SIGNAL))),
            Error::AccessDenied,
        ),
    );
    close(waiter);
    close(n);
    // Ожидание на адресе: значение не то, таймаут, выравнивание.
    t.check(
        "WAIT_ADDR: значение не то",
        failed_with(wait_addr(&FUTEX, 1, 0), Error::WouldBlock),
    );
    let t0 = now(clock);
    let timed = wait_addr(&FUTEX, 0, 5_000_000);
    t.check(
        "WAIT_ADDR: таймаут",
        failed_with(timed, Error::TimedOut) && now(clock) - t0 >= 4_000_000,
    );
    t.check(
        "WAKE_ADDR без ждущих",
        wake_addr(&FUTEX, 10) == [0, 0, 0, 0],
    );
    t.check(
        "WAIT_ADDR: невыровненный адрес",
        failed_with(
            syscall(sys::WAIT_ADDR, [addr_of(&FUTEX) + 1, 0, 0, 0]),
            Error::InvalidArgs,
        ),
    );
    // Мьютекс на ожидании адреса под нагрузкой с нескольких ЦП-ядер.
    let workers = (online as usize + 1).clamp(2, 8);
    let mut hs = [0u64; 8];
    for (i, h) in hs.iter_mut().enumerate().take(workers) {
        let top = STACKS[5 + i].0.get() as u64 + WORKER_STACK as u64;
        *h = new_handle(syscall(
            sys::THREAD_CREATE,
            [proc_h, mutex_worker as *const () as u64, top, 0],
        ));
        call1(sys::THREAD_START, *h);
    }
    let hs = &hs[..workers];
    let done = wait_dead(clock, hs);
    // SAFETY: все потоки мьютекса завершились — счётчик больше никто не трогает.
    let total = unsafe { *COUNTER.0.get() };
    t.check("мьютекс: потоки завершились", done);
    t.check(
        "мьютекс: ни одно увеличение не потеряно",
        total == workers as u64 * MUTEX_ROUNDS,
    );
    for &h in hs {
        close(h);
    }
    let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &[
            "мьютекс на WAIT_ADDR: потоков ",
            decimal(workers as u64, &mut a),
            ", увеличений ",
            decimal(total, &mut b),
        ],
    );
}

/// Сервер принимает вызов и, не ответив, ждёт следующее сообщение (метка 9 — выйти).
extern "C" fn abandoning_server(ep: u64) -> ! {
    let first = ipc(sys::IPC_RECV, ep, 0, 0, [0; 7]);
    let second = ipc(sys::IPC_RECV, ep, 0, 0, [0; 7]);
    exit(
        if first.status == 0 && second.status == 0 && second.label() == 9 {
            0
        } else {
            1
        },
    )
}

/// Право ответа не теряется молча: сервер, ушедший ждать новое сообщение без ответа,
/// отдаёт клиенту PEER_CLOSED, а не вечное ожидание.
fn abandon_test(t: &mut Checks, clock: u64, proc_h: u64) {
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let top = STACKS[4].0.get() as u64 + WORKER_STACK as u64;
    let th = new_handle(syscall(
        sys::THREAD_CREATE,
        [proc_h, abandoning_server as *const () as u64, top, ep],
    ));
    call1(sys::THREAD_START, th);
    let r = ipc(sys::IPC_CALL, ep, 5, 0, [0; 7]);
    t.check(
        "сервер ждёт новое без ответа — клиенту PEER_CLOSED",
        r.status == Error::PeerClosed.status(),
    );
    ipc(sys::IPC_SEND, ep, 9, 0, [0; 7]);
    t.check(
        "сервер дождался следующего сообщения",
        wait_dead(clock, &[th]) && thread_code(th) == 0,
    );
    close(th);
    close(ep);
}

/// Свободных слотов CSpace: занять копиями до отказа и отпустить.
fn free_slots(clock: u64) -> usize {
    let mut held = [0u64; 256];
    let mut n = 0;
    while n < held.len() {
        let r = dup(clock, rights::READ);
        if !ok(r) {
            break;
        }
        held[n] = r[1];
        n += 1;
    }
    for h in &held[..n] {
        close(*h);
    }
    n
}

/// Запустить программу пакета, переместив в неё `caps`; `sc` — контекст главного потока.
fn spawn(pkg: u64, name: &str, caps: &[u32], sc: u64) -> [u64; 4] {
    spawn_failing(pkg, name, caps, sc, 0)
}

/// `spawn` с отказом на шаге `fault` (`spawn_fault`; 0 — без отказа): отладочное ядро
/// откажет там по заказу, release-ядро на заказ ответит `NOT_SUPPORTED`. Программе — свой
/// дочерний пул (ADR 057): первым из перемещаемых; не запустилась — пул закрывается.
fn spawn_failing(pkg: u64, name: &str, caps: &[u32], sc: u64, fault: u64) -> [u64; 4] {
    spawn_with(pkg, name, caps, sc, fault, CHILD_LIMIT, &CHILD_QUOTA)
}

/// `spawn_failing` с лимитом и квотами пула программы.
fn spawn_with(
    pkg: u64,
    name: &str,
    caps: &[u32],
    sc: u64,
    fault: u64,
    limit: u64,
    quota: &[u32],
) -> [u64; 4] {
    spawn_with_args(pkg, name, caps, sc, fault, limit, quota, 0, 0)
}

/// Печать всех перемещаемых (`spawn_with_args`): маска шире любого массива.
const SEAL_ALL: u16 = u16::MAX;

/// Права программы на её пул (`spawn_with_args`): всё, кроме TERMINATE (ADR 062).
const PROGRAM_POOL: u32 =
    rights::DUPLICATE | rights::TRANSFER | rights::INSPECT | rights::WRITE | rights::MANAGE;

/// `spawn_with` с блоком аргументов по адресу `args` (x7 `PROCESS_SPAWN`, ADR 061; 0 — без них) и
/// маской запечатанных `seal` (ADR 061) по всему массиву: бит 0 — пул программы, бит i + 1 —
/// `caps[i]`; биты за числом перемещаемых отбрасываются.
#[allow(clippy::too_many_arguments)]
fn spawn_with_args(
    pkg: u64,
    name: &str,
    caps: &[u32],
    sc: u64,
    fault: u64,
    limit: u64,
    quota: &[u32],
    args: u64,
    seal: u16,
) -> [u64; 4] {
    spawn_pooled(pkg, name, caps, sc, fault, limit, quota, args, seal, false).0
}

/// `spawn_with_args`, а пул программы остаётся и у init — со всеми правами, TERMINATE в том числе
/// (ADR 062, В-Э3-1): по нему завершается всё дерево программы (оболочка и её потомки — дерево
/// сеанса). Ответ — ответ вызова и дескриптор пула (при отказе — 0).
fn spawn_tree(pkg: u64, name: &str, caps: &[u32], limit: u64, quota: &[u32], args: u64, seal: u16) -> ([u64; 4], u64) {
    spawn_pooled(pkg, name, caps, 0, 0, limit, quota, args, seal, true)
}

/// Запуск программы на своём дочернем пуле; `keep` — оставить init дескриптор пула (иначе он
/// закрыт ещё до запуска: пул держит сама программа).
#[allow(clippy::too_many_arguments)]
fn spawn_pooled(
    pkg: u64,
    name: &str,
    caps: &[u32],
    sc: u64,
    fault: u64,
    limit: u64,
    quota: &[u32],
    args: u64,
    seal: u16,
    keep: bool,
) -> ([u64; 4], u64) {
    let mut all = [0u32; aid_abi::SPAWN_CAPS_MAX];
    if caps.len() >= all.len() {
        return ([Error::InvalidArgs.status() as u64, 0, 0, 0], 0);
    }
    let p = pool_create(pool(), limit, 0, quota);
    if !ok(p) {
        return (p, 0);
    }
    // Программе — её пул без TERMINATE (ADR 062): завершить своё поддерево (и себя) ей нечем.
    let own = new_handle(dup(p[1], PROGRAM_POOL));
    let kept = if keep { p[1] } else { 0 };
    if !keep {
        close(p[1]);
    }
    if own == 0 {
        close(kept);
        return ([Error::NoResources.status() as u64, 0, 0, 0], 0);
    }
    let n = caps.len() + 1;
    all[0] = own as u32;
    all[1..n].copy_from_slice(caps);
    let seal = seal & ((1u32 << n) - 1) as u16;
    let r = spawn_raw_sealed(pkg, name, &all[..n], sc, fault, args, seal);
    if !ok(r) {
        close(own);
        close(kept);
        return (r, 0);
    }
    (r, kept)
}

/// `PROCESS_SPAWN` как есть: `caps[0]` — пул процесса.
fn spawn_raw(pkg: u64, name: &str, caps: &[u32], sc: u64, fault: u64) -> [u64; 4] {
    spawn_raw_args(pkg, name, caps, sc, fault, 0)
}

/// `spawn_raw` с блоком аргументов по адресу `args` (x7, ADR 061; 0 — без аргументов).
fn spawn_raw_args(pkg: u64, name: &str, caps: &[u32], sc: u64, fault: u64, args: u64) -> [u64; 4] {
    spawn_raw_sealed(pkg, name, caps, sc, fault, args, 0)
}

/// `spawn_raw_args` с маской запечатанных `seal` в x4 (ADR 061: бит i — `caps[i]` придёт без
/// TRANSFER).
fn spawn_raw_sealed(pkg: u64, name: &str, caps: &[u32], sc: u64, fault: u64, args: u64, seal: u16) -> [u64; 4] {
    syscall8(
        sys::PROCESS_SPAWN,
        [
            pkg,
            name.as_ptr() as u64,
            name.len() as u64,
            caps.as_ptr() as u64,
            aid_abi::seal::spawn_count(caps.len(), seal),
            sc,
            fault,
            args,
        ],
    )
}

/// Аргументы до потомка (ADR 061): `echo` с аргументами возвращает их (`LABEL_ARGS`) байт в байт;
/// длиннее `ARGS_MAX`, с ненулевым резервом, по неотображённому адресу — отказы до сборки;
/// `SPAWN_CAPS_MAX` (16) дескрипторов — можно, на один больше — `INVALID_ARGS`.
fn spawn_args_test(t: &mut Checks, log: u64, clock: u64, pkg: u64) {
    use aid_abi::args::{Builder, SpawnBlock};
    const LABEL_ARGS: u32 = 0xffff_000a;
    let mut b = Builder::new();
    let pushed = b.push("mon") && b.push("log") && b.push("-n") && b.push("5") && b.push("ёлка");
    let block = SpawnBlock::new(b.as_bytes());
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let srv = new_handle(dup(ep, rights::READ | rights::TRANSFER));
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let p = pool_create(pool(), CHILD_LIMIT, 0, &CHILD_QUOTA);
    let caps = [p[1] as u32, srv as u32, child_log as u32];
    let r = spawn_raw_args(pkg, "echo", &caps, 0, 0, SpawnBlock::addr_or_zero(block.as_ref()));
    let mut same = false;
    if ok(r) {
        let reply = ipc(sys::IPC_CALL, ep, LABEL_ARGS, 0, [0; 7]);
        let mut got = [0u8; 48];
        for (i, g) in got.iter_mut().enumerate() {
            *g = (reply.w[1 + i / 8] >> (8 * (i % 8))) as u8;
        }
        let n = b.as_bytes().len();
        // Остановить echo и дождаться: живой процесс держал бы слот, пул и квоты (они нужны
        // проверкам дальше).
        let stopped = ipc(sys::IPC_CALL, ep, LABEL_STOP, 0, [0; 7]).status == 0
            && process_code(clock, r[1], r[2]) == Some(0);
        same = reply.status == 0 && reply.w[0] == n as u64 && got[..n] == *b.as_bytes() && stopped;
        close(r[1]);
        close(r[2]);
    } else {
        close(p[1]);
        close(srv);
        close(child_log);
    }
    close(ep);
    t.check(
        "PROCESS_SPAWN: аргументы (x7) — потомку в стартовом сообщении байт в байт (ADR 061)",
        pushed && same,
    );

    // Отказы — до сборки: пул и журнал остаются у init.
    let p = pool_create(pool(), CHILD_LIMIT, 0, &CHILD_QUOTA);
    let caps = [p[1] as u32];
    let mut raw = [0u8; 8 + aid_abi::ARGS_MAX + 1];
    raw[0..4].copy_from_slice(&(aid_abi::ARGS_MAX as u32 + 1).to_le_bytes());
    let too_long = failed_with(spawn_raw_args(pkg, "echo", &caps, 0, 0, raw.as_ptr() as u64), Error::InvalidArgs);
    // Роль второго дескриптора при одном перемещаемом (ADR 063).
    let mut raw = [0u8; 16];
    raw[0] = 4;
    raw[4] = (aid_abi::role::IN as u8) << aid_abi::role::BITS;
    let reserved = failed_with(spawn_raw_args(pkg, "echo", &caps, 0, 0, raw.as_ptr() as u64), Error::InvalidArgs);
    let unmapped = failed_with(
        spawn_raw_args(pkg, "echo", &caps, 0, 0, vm::MAP_BASE + (31 << 30)),
        Error::WouldFault,
    );
    let mut many = [0u32; aid_abi::SPAWN_CAPS_MAX + 1];
    many[0] = p[1] as u32;
    for h in &mut many[1..] {
        *h = new_handle(dup(log, rights::WRITE | rights::TRANSFER)) as u32;
    }
    let over = failed_with(spawn_raw(pkg, "echo", &many, 0, 0), Error::InvalidArgs);
    // Ровно 16: echo без точки входа выйдет сам (код 91) — проверяется только приём.
    let r = spawn_raw(pkg, "echo", &many[..aid_abi::SPAWN_CAPS_MAX], 0, 0);
    let sixteen = ok(r) && process_code(clock, r[1], r[2]) == Some(91);
    if ok(r) {
        close(r[1]);
        close(r[2]);
    } else {
        for &h in &many {
            close(u64::from(h));
        }
    }
    close(u64::from(many[aid_abi::SPAWN_CAPS_MAX]));
    t.check(
        "PROCESS_SPAWN: аргументы длиннее ARGS_MAX, роль за числом дескрипторов, неотображённый адрес — отказ; 16 capabilities — можно, 17 — INVALID_ARGS",
        too_long && reserved && unmapped && over && sixteen,
    );

    // Роли (ADR 063): три канала — ввод, вывод, ошибки — приходят с ролями по порядку записей,
    // прочие записи — без роли.
    use aid_abi::role;
    const LABEL_ROLES: u32 = 0xffff_000e;
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let srv = new_handle(dup(ep, rights::READ | rights::TRANSFER));
    let p = pool_create(pool(), CHILD_LIMIT, 0, &CHILD_QUOTA);
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let mut caps = [p[1] as u32, srv as u32, child_log as u32, 0, 0, 0];
    let mut keep = [0u64; 3];
    for (i, k) in keep.iter_mut().enumerate() {
        let [_, ours, theirs, _] = call1(sys::CHANNEL_CREATE, 0);
        caps[3 + i] = theirs as u32;
        *k = ours;
    }
    let roles = role::with(role::with(role::with(0, 3, role::IN), 4, role::OUT), 5, role::ERR);
    let block = SpawnBlock::with_roles(&[], roles);
    let r = spawn_raw_args(pkg, "echo", &caps, 0, 0, SpawnBlock::addr_or_zero(block.as_ref()));
    let mut delivered = false;
    if ok(r) {
        let reply = ipc(sys::IPC_CALL, ep, LABEL_ROLES, 0, [0; 7]);
        let kinds = [obj::POOL, obj::ENDPOINT, obj::LOG, obj::CHANNEL];
        let want_kinds = kinds.iter().enumerate().fold(0u64, |w, (i, &k)| w | u64::from(k) << (16 * i));
        let stopped = ipc(sys::IPC_CALL, ep, LABEL_STOP, 0, [0; 7]).status == 0
            && process_code(clock, r[1], r[2]) == Some(0);
        delivered = reply.status == 0 && reply.w[..3] == [6, u64::from(roles), want_kinds] && stopped;
        close(r[1]);
        close(r[2]);
    } else {
        for &h in &caps {
            close(u64::from(h));
        }
    }
    for h in keep {
        close(h);
    }
    close(ep);
    t.check(
        "PROCESS_SPAWN: роли дескрипторов (блок аргументов) — потомку в записях стартового сообщения (ADR 063)",
        block.is_some() && delivered,
    );
}

/// Записи загрузочного пакета по номеру (`BOOTPKG_LIST`, ADR 063): программы оболочки — в
/// перечне с видом «программа» и размером; номер за концом (и огромный — без спекуляции за
/// край) — `NOT_FOUND`; буфер короче имени — `BUFFER_TOO_SMALL`; без права READ — отказ.
fn bootpkg_list_test(t: &mut Checks, pkg: u64) {
    use aid_abi::bootpkg;
    let mut name = [0u8; bootpkg::NAME_BYTES];
    let (mut count, mut found) = (0u64, 0u32);
    let mut last_short = None;
    loop {
        let r = syscall(sys::BOOTPKG_LIST, [pkg, count, name.as_mut_ptr() as u64, name.len() as u64]);
        if !ok(r) {
            break;
        }
        let n = (r[1] as usize).min(name.len());
        for (i, want) in ["shell", "hog", "echo"].iter().enumerate() {
            if &name[..n] == want.as_bytes() && r[2] == bootpkg::PROGRAM && r[3] > 0 {
                found |= 1 << i;
            }
        }
        if n > 2 {
            last_short = Some(count);
        }
        count += 1;
        if count > 64 {
            break;
        }
    }
    let end = failed_with(syscall(sys::BOOTPKG_LIST, [pkg, count, name.as_mut_ptr() as u64, name.len() as u64]), Error::NotFound)
        && failed_with(syscall(sys::BOOTPKG_LIST, [pkg, u64::MAX, name.as_mut_ptr() as u64, name.len() as u64]), Error::NotFound);
    let short = last_short.is_some_and(|i| failed_with(syscall(sys::BOOTPKG_LIST, [pkg, i, name.as_mut_ptr() as u64, 2]), Error::BufferTooSmall));
    let blind = new_handle(dup(pkg, rights::TRANSFER));
    let denied = blind != 0 && failed_with(syscall(sys::BOOTPKG_LIST, [blind, 0, name.as_mut_ptr() as u64, name.len() as u64]), Error::AccessDenied);
    close(blind);
    t.check(
        "BOOTPKG_LIST: записи пакета по номеру — программы с видом и размером, за концом — NOT_FOUND, короткий буфер и без READ — отказ (ADR 063)",
        found == 0b111 && end && short && denied && count > 3,
    );
}

/// Печать при переносе (ADR 061): запечатанные в `PROCESS_SPAWN` (маска в x4) и в `HANDLE_GIVE`
/// (`seal::GIVE`) capabilities приходят без TRANSFER, прочие их права и незапечатанные — как
/// были; бит маски за числом дескрипторов и неизвестный флаг `HANDLE_GIVE` — `INVALID_ARGS`, а
/// capabilities остаются у init. Права у потомка сверяет он сам (echo `LABEL_RIGHTS`).
fn seal_test(t: &mut Checks, log: u64, clock: u64, pkg: u64) {
    use aid_abi::seal;
    const LABEL_RIGHTS: u32 = 0xffff_000b;
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let srv = new_handle(dup(ep, rights::READ | rights::TRANSFER));
    let child_log = new_handle(dup(log, rights::WRITE | rights::DUPLICATE | rights::TRANSFER));
    let child_clock = new_handle(dup(clock, rights::READ | rights::TRANSFER));
    let p = pool_create(pool(), CHILD_LIMIT, 0, &CHILD_QUOTA);
    let caps = [p[1] as u32, srv as u32, child_log as u32, child_clock as u32];
    // Бит маски за числом дескрипторов — отказ до сборки: всё осталось у init.
    let beyond = failed_with(
        spawn_raw_sealed(pkg, "echo", &caps, 0, 0, 0, 1 << caps.len()),
        Error::InvalidArgs,
    ) && caps.iter().all(|&h| ok(call1(sys::HANDLE_INSPECT, u64::from(h))));
    let r = spawn_raw_sealed(pkg, "echo", &caps, 0, 0, 0, 0b1100);
    let (mut spawned, mut given) = (false, false);
    if ok(r) {
        // Права пришедших: точка входа не запечатана, журнал и часы — без TRANSFER.
        let w = ipc(sys::IPC_CALL, ep, LABEL_RIGHTS, 1, [0; 7]);
        spawned = w.status == 0
            && w.w[0] == caps.len() as u64
            && w.w[2] == u64::from(rights::READ | rights::TRANSFER)
            && w.w[3] == u64::from(rights::WRITE | rights::DUPLICATE)
            && w.w[4] == u64::from(rights::READ);
        let rights_of = |h: u64| {
            let w = ipc(sys::IPC_CALL, ep, LABEL_RIGHTS, 1, [h, 0, 0, 0, 0, 0, 0]);
            (w.status == 0 && w.w[0] == 0 && w.w[1] == u64::from(obj::CLOCK)).then_some(w.w[2])
        };
        let give = |flags: u64| {
            let h = new_handle(dup(clock, rights::READ | rights::TRANSFER));
            let g = syscall(sys::HANDLE_GIVE, [r[1], h, flags, 0]);
            // Отказ оставил capability у init: она годна — закрыть её.
            let kept = !ok(g) && ok(call1(sys::HANDLE_INSPECT, h));
            if !ok(g) {
                close(h);
            }
            (g, kept)
        };
        let (sealed, _) = give(seal::GIVE);
        let (plain, _) = give(0);
        let (odd, kept) = give(seal::GIVE << 1);
        given = ok(sealed)
            && ok(plain)
            && failed_with(odd, Error::InvalidArgs)
            && kept
            && rights_of(sealed[1]) == Some(u64::from(rights::READ))
            && rights_of(plain[1]) == Some(u64::from(rights::READ | rights::TRANSFER));
        // Остановить echo и дождаться: живой держал бы слот, пул и квоты.
        let stopped = ipc(sys::IPC_CALL, ep, LABEL_STOP, 0, [0; 7]).status == 0
            && process_code(clock, r[1], r[2]) == Some(0);
        spawned &= stopped;
        close(r[1]);
        close(r[2]);
    } else {
        for h in caps {
            close(u64::from(h));
        }
    }
    close(ep);
    t.check(
        "PROCESS_SPAWN: запечатанные (маска в x4) приходят без TRANSFER, прочие — как были; бит за числом — INVALID_ARGS (ADR 061)",
        beyond && spawned,
    );
    t.check(
        "HANDLE_GIVE: seal::GIVE — копия без TRANSFER, без флага — с ним; неизвестный флаг — INVALID_ARGS, capability у init",
        given,
    );
}

/// `PROCESS_TERMINATE` (Э3, ADR 062): по capability с TERMINATE процесс завершается с кодом, событие
/// `TERMINATED` приходит один раз — и у потока, крутящегося в EL0 на другом ЦП-ядре, и у ждущего в
/// ядре; не запущенный разбирается сразу; свой процесс завершить можно; отказы (права, вид, код,
/// резерв, повтор) — без последствий; слот и квота свободны к событию.
fn terminate_test(t: &mut Checks, log: u64, clock: u64, ctl_h: u64, pkg: u64, online: u64, main_core: u64) {
    const MS: u64 = 1_000_000;
    const LABEL_SPIN: u32 = 0xffff_000c;
    const LABEL_TERMINATE_SELF: u32 = 0xffff_000d;
    let terminate = |h: u64, code: u64, rsv: u64| syscall(sys::PROCESS_TERMINATE, [h, code, rsv, 0]);
    let port = new_handle(call1(sys::PORT_CREATE, 0));
    // Событие о завершении процесса `h` (ключ `key`): (пришло, код).
    let event = |key: u64, ns: u64| {
        let (st, k, sig, _, value) = port_wait(port, ns);
        (st == 0 && k == key && sig & port::TERMINATED != 0, value as i32)
    };
    // echo с точкой входа (на ЦП-ядре `core`, если задано): (процесс, поток, точка входа, контекст).
    let start = |pool_h: u64, core: Option<u64>| -> Option<(u64, u64, u64, u64)> {
        let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
        let srv = new_handle(dup(ep, rights::READ | rights::TRANSFER));
        let lg = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
        let sc = core.map_or(0, |c| {
            let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
            if ok(configure(ctl_h, sc, 1024, 3 * MS, 0, 0, c)) { sc } else { close(sc); 0 }
        });
        let r = if pool_h == 0 {
            spawn_with(pkg, "echo", &[srv as u32, lg as u32], sc, 0, CHILD_LIMIT, &CHILD_QUOTA)
        } else {
            spawn_raw(pkg, "echo", &[pool_h as u32, srv as u32, lg as u32], sc, 0)
        };
        if !ok(r) {
            for h in [srv, lg, ep, sc] {
                close(h);
            }
            return None;
        }
        Some((r[1], r[2], ep, sc))
    };
    let alive = |p: u64| call1(sys::PROCESS_INFO, p)[1] == process_state::ALIVE;
    let dead_with = |p: u64, code: i32| {
        let [st, state, c, _] = call1(sys::PROCESS_INFO, p);
        st == 0 && state == process_state::DEAD && c as i32 == code
    };
    let far = (main_core + 1) % online.max(1);

    // Т4, Т6, Т1–Т3: поток крутится в EL0 на другом ЦП-ядре.
    let (mut spun, mut refused, mut once) = (false, false, false);
    if let Some((p, th, ep, sc)) = start(0, (online > 1).then_some(far)) {
        let replied = ipc(sys::IPC_CALL, ep, LABEL_SPIN, 0, [0; 7]).status == 0;
        let weak = new_handle(dup(p, rights::INSPECT | rights::MANAGE));
        let [_, c0, c1, _] = call1(sys::CHANNEL_CREATE, 0);
        refused = failed_with(terminate(weak, 9, 0), Error::AccessDenied)
            && alive(p)
            && failed_with(terminate(c0, 9, 0), Error::WrongType)
            && failed_with(terminate(th, 9, 0), Error::WrongType)
            && failed_with(terminate(p, 1 << 32, 0), Error::InvalidArgs)
            && failed_with(terminate(p, 9, 1), Error::InvalidArgs)
            && alive(p);
        let bound = ok(syscall(sys::PORT_BIND, [port, p, 4, 0]));
        let st = terminate(p, 77, 0)[0];
        let (got, code) = event(4, 5_000 * MS);
        spun = replied && bound && st == 0 && got && code == 77 && dead_with(p, 77);
        // Повтор — отказ, второго события нет.
        once = failed_with(terminate(p, 78, 0), Error::BadState) && !event(4, 200 * MS).0;
        for h in [weak, c0, c1, p, th, ep, sc] {
            close(h);
        }
    }
    t.check(
        "PROCESS_TERMINATE: поток в EL0 на другом ЦП-ядре — событие TERMINATED с кодом, PROCESS_INFO — DEAD и код (Э3, ADR 062)",
        spun,
    );
    t.check("PROCESS_TERMINATE: повтор — BAD_STATE, второго события нет", once);
    t.check(
        "PROCESS_TERMINATE: без TERMINATE — ACCESS_DENIED (процесс жив); канал и поток — WRONG_TYPE; код вне i32 и резерв — INVALID_ARGS",
        refused,
    );

    // Т5: поток ждёт в ядре (`IPC_RECV`); Т9: процесс завершает себя.
    let mut waiting = false;
    if let Some((p, th, ep, sc)) = start(0, None) {
        let bound = ok(syscall(sys::PORT_BIND, [port, p, 5, 0]));
        let st = terminate(p, -3i64 as u64, 0)[0];
        let (got, code) = event(5, 5_000 * MS);
        waiting = bound && st == 0 && got && code == -3 && dead_with(p, -3);
        for h in [p, th, ep, sc] {
            close(h);
        }
    }
    t.check("PROCESS_TERMINATE: поток ждёт в IPC_RECV — снят, событие с кодом (и отрицательным)", waiting);
    let mut itself = false;
    if let Some((p, th, ep, sc)) = start(0, None) {
        let bound = ok(syscall(sys::PORT_BIND, [port, p, 9, 0]));
        let me = new_handle(dup(p, rights::TERMINATE | rights::TRANSFER));
        let [gst, given, _, _] = syscall(sys::HANDLE_GIVE, [p, me, 0, 0]);
        if gst != 0 {
            close(me);
        }
        // Удалось — ответа нет (echo завершается), вызов вернёт ошибку.
        let r = ipc(sys::IPC_CALL, ep, LABEL_TERMINATE_SELF, 2, [given, 66, 0, 0, 0, 0, 0]);
        let (got, code) = event(9, 5_000 * MS);
        itself = bound && gst == 0 && r.status != 0 && got && code == 66 && dead_with(p, 66);
        for h in [p, th, ep, sc] {
            close(h);
        }
    }
    t.check("PROCESS_TERMINATE: процесс завершает себя — код в событии", itself);

    // Т7: не запущенный — разбор сразу; поток в нём уже не запустить.
    let name = b"unstarted";
    let pc = new_handle(syscall8(
        sys::PROCESS_CREATE,
        [pool(), name.as_ptr() as u64, name.len() as u64, 0, 0, 0, 0, 0],
    ));
    let top = STACKS[3].0.get() as u64 + WORKER_STACK as u64;
    let th = new_handle(syscall(sys::THREAD_CREATE, [pc, spinner as *const () as u64, top, 0]));
    let bound = ok(syscall(sys::PORT_BIND, [port, pc, 7, 0]));
    let st = terminate(pc, 33, 0)[0];
    let (got, code) = event(7, 2_000 * MS);
    t.check(
        "PROCESS_TERMINATE: не запущенный — сразу DEAD и событие; THREAD_START — BAD_STATE",
        pc != 0
            && th != 0
            && bound
            && st == 0
            && got
            && code == 33
            && dead_with(pc, 33)
            && failed_with(call1(sys::THREAD_START, th), Error::BadState),
    );
    close(th);
    close(pc);

    // Т10: слот и квота — к событию: пул с квотой пулов 1 даёт следующий дочерний сразу.
    const PARENT: [u32; aid_abi::pool::KINDS] = [1, 2, 4, 1, 2, 2, 2, 1, 1, 1, 1, 1];
    const CHILD: [u32; aid_abi::pool::KINDS] = [1, 2, 4, 1, 2, 2, 2, 1, 1, 1, 1, 0];
    let parent = new_handle(pool_create(pool(), 8 << 20, 0, &PARENT));
    let blocked = has_arg("aid.terminate_test=wait");
    let mut rounds = 0;
    for i in 0..4u64 {
        let c = pool_create(parent, 4 << 20, 0, &CHILD);
        if !ok(c) {
            let mut r = [0; 20];
            let mut e = [0; 20];
            write_parts(log, &["@terminate-reuse failed_after=", decimal(rounds, &mut r),
                " error=", decimal((c[0] as i64).unsigned_abs(), &mut e)]);
            break;
        }
        let Some((p, th, ep, sc)) = start(c[1], (online > 1).then_some(far)) else {
            close(c[1]);
            break;
        };
        // Растягиваем только путь до снятия. После TERMINATED нет
        // ни паузы, ни повторной попытки получить квоту.
        let waiting = !blocked || (online > 1 && sc != 0 && wait_blocked(clock, th));
        let bound = ok(syscall(sys::PORT_BIND, [port, p, 10 + i, 0]));
        let done = bound && ok(terminate(p, 5, 0)) && event(10 + i, 5_000 * MS) == (true, 5);
        for h in [p, th, ep, sc] {
            close(h);
        }
        if !done || !waiting {
            break;
        }
        rounds += 1;
    }
    let returned = matches!(pool_info(parent, 1 + aid_abi::pool::POOL as u64), [0, 1, 0, _]);
    if blocked && rounds == 4 && returned {
        write(log, "@terminate-reuse blocked=4 quota=1 used=0");
    }
    close(parent);
    t.check(
        "PROCESS_TERMINATE: слот и квота свободны к событию — 4 пула подряд из пула с квотой пулов 1",
        rounds == 4 && returned,
    );

    // Т11: пул — всё поддерево: echo в пуле и во внуке, не запущенный в пуле.
    const TOP: [u32; aid_abi::pool::KINDS] = [3, 4, 8, 2, 4, 4, 2, 2, 2, 2, 2, 2];
    let top = new_handle(pool_create(pool(), 12 << 20, 0, &TOP));
    let grand = pool_create(top, 4 << 20, 0, &CHILD);
    let mine = new_handle(dup(top, rights::WRITE | rights::TRANSFER));
    let first = start(mine, None);
    let second = if ok(grand) { start(grand[1], None) } else { None };
    // Не запустились — перемещаемый пул остался у init.
    if first.is_none() {
        close(mine);
    }
    if ok(grand) && second.is_none() {
        close(grand[1]);
    }
    let pc = new_handle(syscall8(
        sys::PROCESS_CREATE,
        [top, name.as_ptr() as u64, name.len() as u64, 0, 0, 0, 0, 0],
    ));
    let mut bound = true;
    for (key, p) in [(20, first.map_or(0, |c| c.0)), (21, second.map_or(0, |c| c.0)), (22, pc)] {
        bound &= p != 0 && ok(syscall(sys::PORT_BIND, [port, p, key, 0]));
    }
    let weak = new_handle(dup(top, rights::INSPECT));
    let denied = failed_with(terminate(weak, 1, 0), Error::AccessDenied);
    let [st, count, _, _] = terminate(top, 44, 0);
    // Запущенные — события сразу (в любом порядке); не запущенный — только EXITING.
    let mut seen = [false; 2];
    for _ in 0..2 {
        let (s, k, sig, _, value) = port_wait(port, 5_000 * MS);
        if s == 0 && sig & port::TERMINATED != 0 && value as i32 == 44 && (20..22).contains(&k) {
            seen[(k - 20) as usize] = true;
        }
    }
    let exiting = call1(sys::PROCESS_INFO, pc)[1] == process_state::EXITING;
    // В поддереве — ни процессов, ни пулов.
    let again = new_handle(dup(top, rights::WRITE | rights::TRANSFER));
    let lg = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let refused = failed_with(spawn_raw(pkg, "echo", &[again as u32, lg as u32], 0, 0), Error::BadState)
        && failed_with(pool_create(top, 1 << 20, 0, &[0; aid_abi::pool::KINDS]), Error::BadState);
    for h in [again, lg, weak] {
        close(h);
    }
    for c in [first, second].into_iter().flatten() {
        for h in [c.0, c.1, c.2, c.3] {
            close(h);
        }
    }
    // Последний дескриптор не запущенного — разбор и событие с кодом пула.
    close(pc);
    let (late, late_code) = event(22, 2_000 * MS);
    close(top);
    close(port);
    t.check(
        "PROCESS_TERMINATE по пулу: процессы пула и внука завершены с кодом, не запущенный — EXITING и разбор с последним дескриптором (код в событии), x1 — 3",
        first.is_some()
            && second.is_some()
            && pc != 0
            && bound
            && st == 0
            && count == 3
            && seen == [true, true]
            && exiting
            && late
            && late_code == 44,
    );
    t.check(
        "PROCESS_TERMINATE по пулу: в завершённом поддереве нет новых процессов и пулов (BAD_STATE); без TERMINATE — ACCESS_DENIED",
        denied && refused,
    );
}

/// Конец канала, в который бьёт писатель `chan_hammer`, его старт, остановка и удачные записи.
static HAMMER_END: AtomicU64 = AtomicU64::new(0);
static HAMMER_GO: AtomicBool = AtomicBool::new(false);
static HAMMER_STOP: AtomicBool = AtomicBool::new(false);
static HAMMER_OK: AtomicU64 = AtomicU64::new(0);

/// Писатель на другом ЦП-ядре: после `HAMMER_GO` пишет в `HAMMER_END`, пока не `HAMMER_STOP`.
extern "C" fn chan_hammer(_: u64) -> ! {
    while !HAMMER_GO.load(Ordering::Acquire) {
        call1(sys::THREAD_YIELD, 0);
    }
    let end = HAMMER_END.load(Ordering::Acquire);
    while !HAMMER_STOP.load(Ordering::Acquire) {
        if ok(ch_write(end, b"late", &[])) {
            HAMMER_OK.fetch_add(1, Ordering::Relaxed);
        }
    }
    exit(0)
}

/// Канал (Э3, ADR 062): `WRITABLE` — концу, упёршемуся в полную очередь, когда место освободилось
/// (привязка до упора — пакет по месту, после упора — пакет сразу); место вынутого сообщения
/// держится до исхода доставки: пока неудачная доставка (буфер мал) идёт к возврату в голову
/// очереди (заказанная пауза отладочного ядра), писатель на другом ЦП-ядре его не займёт —
/// сообщение не пропадает.
fn channel_flow_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, ctl_h: u64, online: u64, main_core: u64) {
    const MS: u64 = 1_000_000;
    let msg = [7u8; 8];
    let mut buf = [0u8; 64];
    let fill = |end: u64| (0..64).take_while(|_| ok(ch_write(end, &msg, &[]))).count();
    let port = new_handle(call1(sys::PORT_CREATE, 0));
    let [_, a, b, _] = call1(sys::CHANNEL_CREATE, 0);
    let bound = ok(syscall(sys::PORT_BIND, [port, a, 1, 0]));
    let full = fill(a) == channel::QUEUE;
    let quiet = port_wait(port, 20 * MS).0 == Error::TimedOut.status();
    let read = ok(ch_read(b, &mut buf, &mut [], 0));
    let (st, key, sig, _, _) = port_wait(port, 1_000 * MS);
    let woke = st == 0 && key == 1 && sig & port::WRITABLE != 0;
    let again = ok(ch_write(a, &msg, &[]));
    // Привязка после упора, когда место уже есть, — пакет сразу.
    let [_, c, d, _] = call1(sys::CHANNEL_CREATE, 0);
    let late_full = fill(c) == channel::QUEUE;
    let freed = ok(ch_read(d, &mut buf, &mut [], 0));
    let late_bound = ok(syscall(sys::PORT_BIND, [port, c, 2, 0]));
    let (st2, key2, sig2, _, _) = port_wait(port, 1_000 * MS);
    let late = st2 == 0 && key2 == 2 && sig2 & port::WRITABLE != 0;
    for h in [a, b, c, d, port] {
        close(h);
    }
    t.check(
        "канал: WRITABLE — упёршемуся в полную очередь, когда место освободилось; привязка после упора — пакет сразу (Э3, ADR 062)",
        bound && full && quiet && read && woke && again && late_full && freed && late_bound && late,
    );

    // Резерв места вынутого: писатель бьёт в полную очередь, пока неудачная доставка ждёт возврата.
    if online < 2 {
        return;
    }
    let [_, a, b, _] = call1(sys::CHANNEL_CREATE, 0);
    let mut put = 0u32;
    while put < channel::QUEUE as u32 && ok(ch_write(a, &put.to_le_bytes(), &[])) {
        put += 1;
    }
    HAMMER_END.store(a, Ordering::Release);
    HAMMER_OK.store(0, Ordering::Relaxed);
    HAMMER_STOP.store(false, Ordering::Release);
    HAMMER_GO.store(false, Ordering::Release);
    let (th, sc) = spawn_on(proc_h, ctl_h, 10, chan_hammer, 0, (main_core + 1) % online);
    HAMMER_GO.store(true, Ordering::Release);
    let mut none = [0u32; 1];
    let small = syscall8(
        sys::CHANNEL_READ,
        [b, buf.as_mut_ptr() as u64, 1, none.as_mut_ptr() as u64, 1, 0, aid_abi::channel_fault::REQUEUE_PAUSE, 0],
    );
    HAMMER_STOP.store(true, Ordering::Release);
    let stopped = wait_dead(clock, &[th]);
    for h in [th, sc] {
        close(h);
    }
    if failed_with(small, Error::NotSupported) {
        write(log, "канал: резерв места вынутого — release-ядро без заказанной паузы, проверка пропущена");
        close(a);
        close(b);
        return;
    }
    let mut got = [u32::MAX; channel::QUEUE + 4];
    let mut n = 0;
    while n < got.len() {
        let r = ch_read(b, &mut buf, &mut [], 0);
        if !ok(r) {
            break;
        }
        got[n] = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        n += 1;
    }
    close(a);
    close(b);
    t.check(
        "канал: место вынутого держится до исхода доставки — возврат в голову не теряет сообщение, писатель на другом ЦП-ядре его не занял (Э3, ADR 062)",
        put == channel::QUEUE as u32
            && failed_with(small, Error::BufferTooSmall)
            && small[1] == 4
            && stopped
            && HAMMER_OK.load(Ordering::Relaxed) == 0
            && n == channel::QUEUE
            && got.iter().take(n).enumerate().all(|(i, &v)| v == i as u32),
    );
}

/// Слот и квота умершего процесса свободны к тому времени, как о смерти узнали (ADR 061): по
/// событию `TERMINATED` (порт) или по `PROCESS_INFO` = DEAD, закрыв свои дескрипторы, родитель
/// сразу получает из пула с квотой «пулов» 1 следующий дочерний пул — как оболочка, запускающая
/// `mon` команда за командой. Раньше ядро отпускало ссылку процесса на себя после события и строк
/// журнала, и восьмой подряд запуск `mon` в сценарии службы получил `NO_RESOURCES`. echo — на
/// другом ЦП-ядре (контекст в x5 `PROCESS_SPAWN`): разбор идёт параллельно init, и каждый круг
/// проверяет окно, а не только тот, где планировщик разнёс потоки сам.
fn exit_release_test(t: &mut Checks, log: u64, clock: u64, ctl_h: u64, pkg: u64, online: u64, main_core: u64) {
    const MS: u64 = 1_000_000;
    const ROUNDS: usize = 8;
    let far = (main_core + 1) % online.max(1);
    // Родитель — с квотой на один дочерний пул; потомок — на один процесс (echo).
    const PARENT: [u32; aid_abi::pool::KINDS] = [1, 2, 4, 1, 2, 2, 2, 1, 1, 1, 1, 1];
    const CHILD: [u32; aid_abi::pool::KINDS] = [1, 2, 4, 1, 2, 2, 2, 1, 1, 1, 1, 0];
    let parent = new_handle(pool_create(pool(), 8 << 20, 0, &PARENT));
    let port = new_handle(call1(sys::PORT_CREATE, 0));
    let mut rounds = 0;
    let mut why = "";
    for i in 0..ROUNDS {
        let c = pool_create(parent, 4 << 20, 0, &CHILD);
        if !ok(c) {
            why = "дочерний пул не создан";
            break;
        }
        // Без точки входа echo выходит сам (код 91).
        let caps = [c[1] as u32, new_handle(dup(log, rights::WRITE | rights::TRANSFER)) as u32];
        let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
        let pinned = online > 1 && ok(configure(ctl_h, sc, 1024, 3 * MS, 0, 0, far));
        let r = spawn_raw(pkg, "echo", &caps, if pinned { sc } else { 0 }, 0);
        if !ok(r) {
            for h in caps {
                close(u64::from(h));
            }
            close(sc);
            why = "echo не запустился";
            break;
        }
        let dead = if i % 2 == 0 {
            ok(syscall(sys::PORT_BIND, [port, r[1], 1, 0])) && {
                let [st, key, info, _] = syscall(sys::PORT_WAIT, [port, 2_000_000_000, 0, 0]);
                st == 0 && key == 1 && aid_abi::port::signals(info) & aid_abi::port::TERMINATED != 0
            }
        } else {
            let t0 = now(clock);
            loop {
                if call1(sys::PROCESS_INFO, r[1])[1] == process_state::DEAD {
                    break true;
                }
                if now(clock).saturating_sub(t0) > 2_000_000_000 {
                    break false;
                }
                call1(sys::THREAD_YIELD, 0);
            }
        };
        close(r[1]);
        close(r[2]);
        close(sc);
        if !dead {
            why = "смерти echo не видно";
            break;
        }
        rounds += 1;
    }
    close(port);
    close(parent);
    if rounds != ROUNDS {
        let mut d = [0u8; 20];
        write_parts(log, &["init: освобождение слота — круг ", decimal(rounds as u64, &mut d), ": ", why]);
    }
    t.check(
        "завершение процесса: о смерти узнали (TERMINATED, PROCESS_INFO), дескрипторы закрыты — слот и квота уже свободны: 8 пулов подряд (ADR 061)",
        rounds == ROUNDS,
    );
}

/// `PROCESS_SPAWN` целиком или никак (19.3): отказ на любом шаге — и после сборки потомка,
/// на записи стартового сообщения и на запуске — оставляет родителю всё как было:
/// свободных слотов столько же, перемещаемые дескрипторы годны под прежними номерами,
/// конец канала у родителя не закрыт, контекст свободен, процессов не прибавилось.
fn spawn_rollback_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, pkg: u64) {
    let [_, e0, e1, _] = call1(sys::CHANNEL_CREATE, 0);
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    let caps = [child_log as u32, e1 as u32];
    let top = STACKS[3].0.get() as u64 + WORKER_STACK as u64;
    let free = free_slots(clock);
    let intact = || {
        let mut buf = [0u8; 4];
        let th = new_handle(syscall(
            sys::THREAD_CREATE,
            [proc_h, spinner as *const () as u64, top, 0],
        ));
        let sc_free = ok(syscall(sys::SCHEDCTX_BIND, [sc, th, 0, 0]));
        close(th);
        sc_free
            && free_slots(clock) == free
            && ok(inspect(child_log))
            && ok(inspect(e1))
            && ok(ch_write(e0, b"r", &[]))
            && ok(ch_read(e1, &mut buf, &mut [], 0))
            && buf[0] == b'r'
    };
    // Проверка отвергла последний дескриптор — не перемещён ни один.
    let weak = new_handle(dup(clock, rights::READ));
    let checked = failed_with(
        spawn(pkg, "chan", &[child_log as u32, e1 as u32, weak as u32], sc),
        Error::AccessDenied,
    );
    close(weak);
    t.check(
        "PROCESS_SPAWN: отказ проверки — всё у родителя",
        checked && intact(),
    );
    // Перемещаемое уходит только с успехом: родителю нужны два свободных слота.
    let mut held = [0u64; 256];
    let fill = free.saturating_sub(1).min(held.len());
    for h in held.iter_mut().take(fill) {
        *h = new_handle(dup(clock, rights::READ));
    }
    let crowded = failed_with(spawn(pkg, "chan", &caps, sc), Error::NoResources);
    for &h in &held[..fill] {
        close(h);
    }
    t.check(
        "PROCESS_SPAWN: один свободный слот — NO_RESOURCES, всё у родителя",
        crowded && intact(),
    );
    // Отказ после сборки — заказанный (отладочное ядро): больше раз, чем слотов процессов.
    let (mut release, mut kept) = (false, true);
    for _ in 0..PROCESS_SLOTS / 2 + 4 {
        for fault in [spawn_fault::START_INFO, spawn_fault::START] {
            let r = spawn_failing(pkg, "chan", &caps, sc, fault);
            if failed_with(r, Error::NotSupported) {
                release = true;
                continue;
            }
            kept &= failed_with(r, Error::Internal) && intact();
        }
    }
    if release {
        t.check(
            "PROCESS_SPAWN: release-ядро отвергает заказанный отказ",
            intact(),
        );
    } else {
        t.check(
            "PROCESS_SPAWN: отказ после сборки откатывает всё (40 раз при 32 слотах процессов)",
            kept,
        );
    }
    // После отказов тот же набор запускается; закрытый конец у родителя — потомку
    // PEER_CLOSED (код chan 92): конец канала дошёл до него.
    let r = spawn(pkg, "chan", &caps, sc);
    let moved = ok(r)
        && failed_with(inspect(child_log), Error::InvalidHandle)
        && failed_with(inspect(e1), Error::InvalidHandle);
    close(e0);
    t.check(
        "PROCESS_SPAWN после отказов: перемещено, потомок получил конец канала",
        moved && process_code(clock, r[1], r[2]) == Some(92),
    );
    if ok(r) {
        close(r[1]);
        close(r[2]);
    }
    close(sc);
}

/// Процесс echo на ЦП-ядре `core`: точка входа для приёма и журнал — ему, ничего больше
/// (копировать журнал он может: так он занимает свою CSpace, `LABEL_FILL`).
fn spawn_echo_process(pkg: u64, ctl_h: u64, ep: u64, log: u64, core: u64) -> (u64, u64, u64) {
    let srv_ep = new_handle(dup(ep, rights::READ | rights::TRANSFER));
    let child_log = new_handle(dup(
        log,
        rights::WRITE | rights::TRANSFER | rights::DUPLICATE,
    ));
    let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    configure(ctl_h, sc, 1024, 3_000_000, 0, 0, core);
    let r = spawn(pkg, "echo", &[srv_ep as u32, child_log as u32], sc);
    if !ok(r) {
        close(srv_ep);
        close(child_log);
        close(sc);
        return (0, 0, 0);
    }
    (r[1], r[2], sc)
}

/// Метки echo для capabilities (ADR 036): вернуть пришедшие ответом, оставить себе, занять
/// свою CSpace до отказа.
const LABEL_CAPS: u32 = 0xffff_0003;
const LABEL_KEEP: u32 = 0xffff_0004;
const LABEL_FILL: u32 = 0xffff_0005;
/// Echo возвращает пришедшие capabilities ответом сразу — круг замера (AID Labs).
const LABEL_BOUNCE: u32 = 0xffff_0006;
/// Кругов в замерах обычного пути IPC и IPC в кольце.
const BENCH_ROUNDS: u64 = 200;

/// Статус `IPC_SEND` потока `cap_sender` (`u64::MAX` — ещё не вернулся).
static CAP_SEND: AtomicU64 = AtomicU64::new(u64::MAX);

/// Отправитель с capability: `IPC_SEND` в точку входа (младшие 32 бита `arg`) — метка 3,
/// слово 7 и capability (старшие 32 бита); статус — в `CAP_SEND`.
extern "C" fn cap_sender(arg: u64) -> ! {
    let r = ipc_caps(
        sys::IPC_SEND,
        arg & 0xffff_ffff,
        3,
        1,
        1,
        [7, arg >> 32, 0, 0, 0, 0, 0],
    );
    CAP_SEND.store(r.status as u64, Ordering::Release);
    exit(0)
}

/// Вызов замера с capability к echo (`LABEL_BOUNCE`) — отдельной функцией: её адрес в образе
/// init — точка входа окна `aidctl lab trace ipccap` (AID Labs).
#[inline(never)]
fn bench_cap_call(ep: u64, cap: u64) -> IpcRet {
    ipc_caps(sys::IPC_CALL, ep, LABEL_BOUNCE, 0, 1, [cap, 0, 0, 0, 0, 0, 0])
}

/// Вызов к echo, пока он жив. Сервер уходит, только если вызов не удался (или по
/// `LABEL_STOP`), — тогда следующий вызов ждал бы вечно, и его нет.
fn echo_call(
    up: &mut bool,
    ep: u64,
    label: u32,
    words: u8,
    caps: u8,
    w: [u64; 7],
) -> Option<IpcRet> {
    if !*up {
        return None;
    }
    let r = ipc_caps(sys::IPC_CALL, ep, label, words, caps, w);
    *up = r.status == 0;
    Some(r)
}

/// Поток `cap_sender` со стеком `slot`, запущенный; `true` — дождались, что он ждёт
/// получателя.
fn start_cap_sender(clock: u64, proc_h: u64, slot: usize, ep: u64, cap: u64) -> (u64, bool) {
    CAP_SEND.store(u64::MAX, Ordering::Release);
    let top = STACKS[slot].0.get() as u64 + WORKER_STACK as u64;
    let th = new_handle(syscall(
        sys::THREAD_CREATE,
        [
            proc_h,
            cap_sender as *const () as u64,
            top,
            ep | (cap << 32),
        ],
    ));
    call1(sys::THREAD_START, th);
    (th, th != 0 && wait_blocked(clock, th))
}

/// Перенос capabilities через IPC (ADR 036): к серверу в другом процессе и обратно в ответе,
/// оставленные сервером, ошибки посылки, посылка без получателя, точка входа, закрытая под
/// ждущим отправителем, capability, закрытая до доставки, перенос внутри процесса,
/// получатель без места.
#[allow(clippy::too_many_arguments)]
fn ipc_caps_test(
    t: &mut Checks,
    log: u64,
    clock: u64,
    proc_h: u64,
    ctl_h: u64,
    pkg: u64,
    main_core: u64,
) {
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let client = new_handle(mint(ep, rights::WRITE, 0xca9, 0));
    let (p, th, sc) = spawn_echo_process(pkg, ctl_h, ep, log, main_core);
    let mut up = p != 0;
    // Копия уведомления для ожидания остаётся, копия с SIGNAL уезжает к серверу вместе с
    // копией часов.
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    let sig_rights = rights::SIGNAL | rights::TRANSFER;
    let sig = new_handle(dup(n, sig_rights));
    let clk = new_handle(dup(clock, rights::READ | rights::TRANSFER));
    let r = echo_call(&mut up, client, LABEL_CAPS, 1, 2, [5, sig, clk, 0, 0, 0, 0]);
    let kinds = (1u64 << obj::NOTIFICATION) | (1u64 << obj::CLOCK);
    let seen = r.is_some_and(|r| r.label() == LABEL_CAPS + 1 && r.w[0] == 2 && r.w[1] == kinds);
    // Сервер сигналит до ответа: биты уже стоят, ожидание не ждёт.
    let bits = if seen {
        call1(sys::NOTIFY_WAIT, n)[1]
    } else {
        0
    };
    t.check(
        "IPC: capabilities у сервера в другом процессе — те самые объекты",
        seen && bits == 1,
    );
    t.check(
        "IPC: у отправителя перемещённые пропали",
        failed_with(inspect(sig), Error::InvalidHandle)
            && failed_with(inspect(clk), Error::InvalidHandle),
    );
    let (sig2, clk2) = r.map_or((0, 0), |r| (r.w[2], r.w[3]));
    let (i1, i2) = (inspect(sig2), inspect(clk2));
    t.check(
        "IPC: ответ вернул capabilities на новых номерах с прежними правами",
        r.is_some_and(|r| r.caps() == 2)
            && ok(i1)
            && i1[1] == u64::from(obj::NOTIFICATION)
            && i1[2] == u64::from(sig_rights)
            && ok(i2)
            && i2[1] == u64::from(obj::CLOCK),
    );
    // Сервер оставляет capability себе: у клиента она пропала, объект жив в руках сервера.
    let sig3 = new_handle(dup(n, sig_rights));
    let r = echo_call(&mut up, client, LABEL_KEEP, 0, 1, [sig3, 0, 0, 0, 0, 0, 0]);
    let kept = r.is_some_and(|r| r.label() == LABEL_KEEP + 1 && r.w[0] == 1 && r.caps() == 0);
    let bits = if kept {
        call1(sys::NOTIFY_WAIT, n)[1]
    } else {
        0
    };
    t.check(
        "IPC: сервер оставил capability себе",
        kept && bits == 1 && failed_with(inspect(sig3), Error::InvalidHandle),
    );

    // Отказы посылки: capabilities остаются на месте. Посылку, которую ядро зря пропустит,
    // echo отразит как обычную.
    let probe = new_handle(dup(n, sig_rights));
    let weak = new_handle(dup(n, rights::SIGNAL));
    let mut send = |words: u8, caps: u8, w: [u64; 7]| {
        let r = ipc_caps(sys::IPC_CALL, client, 1, words, caps, w);
        up &= r.status != Error::PeerClosed.status();
        r.status
    };
    t.check(
        "IPC: capabilities больше CAPS_MAX — INVALID_ARGS",
        send(0, 5, [probe, 0, 0, 0, 0, 0, 0]) == Error::InvalidArgs.status(),
    );
    t.check(
        "IPC: слов и capabilities больше семи — INVALID_ARGS",
        send(6, 2, [0, 0, 0, 0, 0, 0, probe]) == Error::InvalidArgs.status(),
    );
    t.check(
        "IPC: capability без TRANSFER — ACCESS_DENIED",
        send(0, 1, [weak, 0, 0, 0, 0, 0, 0]) == Error::AccessDenied.status() && ok(inspect(weak)),
    );
    t.check(
        "IPC: один номер дважды — INVALID_ARGS",
        send(0, 2, [probe, probe, 0, 0, 0, 0, 0]) == Error::InvalidArgs.status(),
    );
    t.check(
        "IPC: неверный номер capability — INVALID_HANDLE",
        send(0, 1, [1 << 40, 0, 0, 0, 0, 0, 0]) == Error::InvalidHandle.status()
            && send(0, 1, [0; 7]) == Error::InvalidHandle.status(),
    );
    t.check("IPC: после отказов capability на месте", ok(inspect(probe)));

    // Без получателя: TRY_SEND — WOULD_BLOCK, capability у отправителя.
    let ep2 = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    t.check(
        "IPC_TRY_SEND без получателя: capability у отправителя",
        ipc_caps(sys::IPC_TRY_SEND, ep2, 1, 0, 1, [probe, 0, 0, 0, 0, 0, 0]).status
            == Error::WouldBlock.status()
            && ok(inspect(probe)),
    );
    // Ждущий отправитель: до доставки capability его; точку входа закрыли — PEER_CLOSED, и
    // capability на месте.
    let (s1, waits) = start_cap_sender(clock, proc_h, 8, ep2, probe);
    let visible = ok(inspect(probe));
    close(ep2);
    let closed = wait_dead(clock, &[s1])
        && CAP_SEND.load(Ordering::Acquire) == Error::PeerClosed.status() as u64;
    t.check(
        "IPC: точку входа закрыли под ждущим отправителем — PEER_CLOSED, capability у него",
        waits && visible && closed && ok(inspect(probe)),
    );
    close(s1);
    // Capability закрыли, пока посылка ждала: сообщение доходит без неё.
    let ep3 = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let doomed = new_handle(dup(n, sig_rights));
    let (s2, waits) = start_cap_sender(clock, proc_h, 8, ep3, doomed);
    close(doomed);
    let m = waits.then(|| ipc(sys::IPC_RECV, ep3, 0, 0, [0; 7]));
    t.check(
        "IPC: capability закрыта до доставки — сообщение без неё",
        m.is_some_and(|m| {
            m.status == 0 && m.label() == 3 && m.words() == 1 && m.w[..2] == [7, 0] && m.caps() == 0
        }) && wait_dead(clock, &[s2])
            && CAP_SEND.load(Ordering::Acquire) == 0,
    );
    close(s2);
    // Внутри процесса: номер новый, прежний недействителен, объект тот же, а слот прежнего
    // свободен (скрытый до исхода доставки не остаётся).
    let (s3, waits) = start_cap_sender(clock, proc_h, 8, ep3, probe);
    let before = free_slots(clock);
    let m = waits.then(|| ipc(sys::IPC_RECV, ep3, 0, 0, [0; 7]));
    let got = m.map_or(0, |m| m.w[1]);
    let moved = m.is_some_and(|m| m.status == 0 && m.caps() == 1 && got != probe)
        && failed_with(inspect(probe), Error::InvalidHandle);
    let same = moved
        && ok(syscall(sys::NOTIFY_SIGNAL, [got, 8, 0, 0]))
        && call1(sys::NOTIFY_WAIT, n)[1] == 8;
    t.check(
        "IPC: перенос внутри процесса — новый номер, тот же объект, слот прежнего свободен",
        same && free_slots(clock) == before
            && wait_dead(clock, &[s3])
            && CAP_SEND.load(Ordering::Acquire) == 0,
    );
    close(s3);

    // Capability с цепочкой отзыва и сам отзыватель — туда и обратно между процессами: отзыв
    // действует на вернувшуюся копию, отозванную не послать, отзыватель после поездки
    // отзывает (таблица отзывателей нужна переносу только для них, AID Labs H19).
    let rv = new_handle(call1(sys::REVOKER_CREATE, 0));
    let granted = new_handle(mint(clock, rights::READ | rights::TRANSFER, 0, rv));
    let trip = |up: &mut bool, h: u64| -> Option<u64> {
        if !*up {
            return None;
        }
        let r = bench_cap_call(client, h);
        *up = r.status == 0;
        (*up && r.label() == LABEL_BOUNCE + 1 && r.caps() == 1).then_some(r.w[0])
    };
    let back = trip(&mut up, granted).unwrap_or(0);
    let alive = ok(inspect(back)) && failed_with(inspect(granted), Error::InvalidHandle);
    call1(sys::REVOKE, rv);
    t.check(
        "IPC: capability с цепочкой отзыва туда и обратно — жива, отзыв её убивает",
        alive && failed_with(inspect(back), Error::InvalidHandle),
    );
    let stale = new_handle(mint(clock, rights::READ | rights::TRANSFER, 0, rv));
    call1(sys::REVOKE, rv);
    t.check(
        "IPC: отозванную capability не послать — INVALID_HANDLE",
        bench_cap_call(client, stale).status == Error::InvalidHandle.status(),
    );
    let rv_back = trip(&mut up, rv).unwrap_or(0);
    let fresh = new_handle(mint(clock, rights::READ, 0, rv_back));
    t.check(
        "IPC: отзыватель туда и обратно — отзывает",
        fresh != 0 && ok(call1(sys::REVOKE, rv_back)) && failed_with(inspect(fresh), Error::InvalidHandle),
    );
    for h in [back, stale, fresh, rv_back] {
        close(h);
    }

    // Замер (AID Labs): круг вызова с одной capability туда и обратно между процессами на одном
    // ЦП-ядре — обычный путь IPC с переносом в обе стороны (проверка, give, commit).
    let mut ball = new_handle(dup(clock, rights::READ | rights::TRANSFER));
    let mut bounced = ball != 0;
    let t0 = now(clock);
    for _ in 0..BENCH_ROUNDS {
        if !up {
            bounced = false;
            break;
        }
        let r = bench_cap_call(client, ball);
        up = r.status == 0;
        if !up || r.label() != LABEL_BOUNCE + 1 || r.caps() != 1 {
            bounced = false;
            break;
        }
        ball = r.w[0];
    }
    let cap_ns = (now(clock) - t0) / BENCH_ROUNDS;
    t.check(
        "IPC: capability туда и обратно между процессами — круги замера",
        bounced && inspect(ball)[1] == u64::from(obj::CLOCK),
    );
    close(ball);
    let mut c = [0u8; 20];
    write_parts(log, &["@ipccap call_ns=", decimal(cap_ns, &mut c)]);

    // У получателя нет места: сообщение уходит без capabilities, они у отправителя (объект
    // памяти: лишняя ссылка на него осталась бы в счётчике объектов ядра).
    let spare = new_handle(memobj(vm::ALIGN));
    let fill = echo_call(&mut up, client, LABEL_FILL, 0, 0, [0; 7]);
    let r = echo_call(&mut up, client, LABEL_CAPS, 0, 1, [spare, 0, 0, 0, 0, 0, 0]);
    t.check(
        "IPC: у получателя нет места — сообщение без capabilities, они у отправителя",
        fill.is_some_and(|f| f.w[0] > 0)
            && r.is_some_and(|r| r.w[0] == 0 && r.caps() == 0)
            && inspect(spare)[1] == u64::from(obj::MEMOBJ),
    );
    if up {
        ipc(sys::IPC_CALL, ep, LABEL_STOP, 0, [0; 7]);
    }
    t.check(
        "echo после capabilities завершился с кодом 0",
        up && wait_dead(clock, &[th]) && thread_code(th) == 0,
    );
    for h in [p, th, sc, got, spare, weak, sig2, clk2, ep3, n, client, ep] {
        close(h);
    }
}

/// Процессы из загрузочного пакета (8.2): межпроцессный ping-pong со сменой ASID на
/// каждом вызове, перемещение capabilities, ошибки.
#[allow(clippy::too_many_arguments)]
fn spawn_test(
    t: &mut Checks,
    log: u64,
    clock: u64,
    ctl_h: u64,
    pkg: u64,
    online: u64,
    main_core: u64,
) {
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let client = new_handle(mint(ep, rights::WRITE, 0xa1d, 0));
    let probe = new_handle(dup(ep, rights::READ | rights::TRANSFER));
    let r = spawn(pkg, "echo", &[probe as u32], 0);
    // Без журнала echo завершится сам (кода 91): дескриптор всё равно уже перемещён.
    t.check(
        "переданное ушло из CSpace родителя",
        ok(r) && failed_with(inspect(probe), Error::InvalidHandle),
    );
    t.check("echo без журнала завершился", wait_dead(clock, &[r[2]]));
    let code = call1(sys::THREAD_INFO, r[2])[2];
    t.check("код echo без журнала — 91", code == 91);
    close(r[1]);
    close(r[2]);
    // Сервер в своём процессе на ЦП-ядре главного потока: быстрый путь между процессами.
    let (p1, th1, sc1) = spawn_echo_process(pkg, ctl_h, ep, log, main_core);
    t.check("PROCESS_SPAWN", p1 != 0 && th1 != 0);
    let echo = ipc(sys::IPC_CALL, client, 41, 7, [1, 2, 3, 4, 5, 6, 0]);
    t.check(
        "ответ сервера из другого процесса",
        echo.status == 0 && echo.label() == 42 && echo.w[0] == 2 && echo.w[6] == 0xa1d,
    );
    let (fast_ns, fast_ok) = pingpong(clock, client, 2000);
    t.check("межпроцессный ping-pong на одном ЦП-ядре", fast_ok);
    ipc(sys::IPC_CALL, ep, LABEL_STOP, 0, [0; 7]);
    let done = wait_dead(clock, &[th1]);
    t.check(
        "процесс echo завершился с кодом 0",
        done && call1(sys::THREAD_INFO, th1)[2] == 0,
    );
    for h in [p1, th1, sc1] {
        close(h);
    }
    let mut slow_ns = 0;
    if online > 1 {
        let (p2, th2, sc2) = spawn_echo_process(pkg, ctl_h, ep, log, (main_core + 1) % online);
        let (ns, slow_ok) = pingpong(clock, client, 300);
        slow_ns = ns;
        t.check(
            "межпроцессный ping-pong между ЦП-ядрами",
            p2 != 0 && slow_ok,
        );
        ipc(sys::IPC_CALL, ep, LABEL_STOP, 0, [0; 7]);
        t.check("второй процесс echo завершился", wait_dead(clock, &[th2]));
        for h in [p2, th2, sc2] {
            close(h);
        }
    }
    // Ошибки: нет программы, нет права TRANSFER, повтор дескриптора, пустое имя.
    t.check(
        "неизвестная программа",
        failed_with(spawn(pkg, "nope", &[], 0), Error::NotFound),
    );
    let weak = new_handle(dup(log, rights::WRITE));
    t.check(
        "без TRANSFER не перемещается",
        failed_with(spawn(pkg, "echo", &[weak as u32], 0), Error::AccessDenied)
            && ok(inspect(weak)),
    );
    let twice = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    t.check(
        "один дескриптор дважды",
        failed_with(
            spawn(pkg, "echo", &[twice as u32, twice as u32], 0),
            Error::InvalidArgs,
        ) && ok(inspect(twice)),
    );
    t.check(
        "пустое имя",
        failed_with(spawn(pkg, "", &[], 0), Error::InvalidArgs),
    );
    t.check(
        "PROCESS_SPAWN без права на пакет",
        failed_with(spawn(log, "echo", &[], 0), Error::WrongType),
    );
    for h in [weak, twice, client, ep] {
        close(h);
    }
    let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &[
            "межпроцессный IPC: ",
            decimal(fast_ns, &mut a),
            " нс за круг на одном ЦП-ядре, ",
            decimal(slow_ns, &mut b),
            " нс между ЦП-ядрами",
        ],
    );
    let (mut c, mut d) = ([0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &[
            "@ipcx fast_ns=",
            decimal(fast_ns, &mut c),
            " slow_ns=",
            decimal(slow_ns, &mut d),
        ],
    );
}

/// Метки сообщений probe: «запущен» и «продолжил после точки останова».
const PROBE_HELLO: u32 = 1;
const PROBE_DONE: u32 = 2;
/// Класс исключения «инструкция BRK из AArch64» и непосредственное значение в probe.
const EC_BRK64: u32 = 0x3c;
const PROBE_BRK_IMM: u64 = 0x77;

/// Запустить probe: журнал и точка входа для сообщений init — ему, ничего больше.
fn spawn_probe(pkg: u64, ctl: u64, log: u64) -> (u64, u64) {
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let child_ep = new_handle(dup(ctl, rights::WRITE | rights::TRANSFER));
    let r = spawn(pkg, "probe", &[child_log as u32, child_ep as u32], 0);
    if ok(r) { (r[1], r[2]) } else { (0, 0) }
}

/// Дождаться завершения процесса и вернуть его код. Поток помечается мёртвым чуть
/// раньше, чем завершается разбор процесса на его ЦП-ядре, — ждать состояния процесса.
fn process_code(clock: u64, proc_h: u64, th: u64) -> Option<i64> {
    if !wait_dead(clock, &[th]) {
        return None;
    }
    let t0 = now(clock);
    loop {
        let [st, state, code, _] = call1(sys::PROCESS_INFO, proc_h);
        if st != 0 {
            return None;
        }
        if state == process_state::DEAD {
            return Some(code as i64);
        }
        if now(clock).saturating_sub(t0) > 10_000_000_000 {
            return None;
        }
        call1(sys::THREAD_YIELD, 0);
    }
}

/// Обработчик исключений у потока и процесса, так и не запущенных (ADR 042): их освобождение
/// отпускает и ссылку на точку входа обработчика. Кругов больше, чем точек входа в таблице
/// ядра (128): утечка её исчерпала бы.
fn exc_handler_leak_test(t: &mut Checks, proc_h: u64) {
    // Повторов больше, чем точек входа в таблице: утечка по кругу её исчерпает.
    const ROUNDS: usize = 130;
    let mut released = true;
    for _ in 0..ROUNDS {
        let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
        let th = new_handle(syscall(
            sys::THREAD_CREATE,
            [proc_h, 0x10_0000, 0x20_0000, 0],
        ));
        released = ep != 0 && th != 0 && ok(syscall(sys::EXCEPTION_SET, [th, ep, 0, 0]));
        close(th);
        close(ep);
        if !released {
            break;
        }
    }
    t.check(
        "обработчик исключений не запущенного потока отпускается вместе с ним",
        released,
    );
    let name = b"exc-leak";
    for _ in 0..ROUNDS {
        let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
        let child = new_handle(syscall(
            sys::PROCESS_CREATE,
            [pool(), name.as_ptr() as u64, name.len() as u64, 0],
        ));
        released = ep != 0 && child != 0 && ok(syscall(sys::EXCEPTION_SET, [child, ep, 0, 0]));
        close(child);
        close(ep);
        if !released {
            break;
        }
    }
    t.check(
        "обработчик исключений не запущенного процесса отпускается вместе с ним",
        released,
    );
}

/// Исключения как сообщения (8.4): точка останова в процессе probe приходит обработчику
/// init сообщением; обработчик продолжает поток или завершает процесс. Без обработчика
/// процесс завершает ядро. init при этом продолжает работу.
fn exception_test(t: &mut Checks, log: u64, clock: u64, pkg: u64) {
    let ctl = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let exc = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let handler = new_handle(mint(exc, rights::WRITE, 0xe0, 0));
    for (mode, title) in [
        (0u32, "RESUME"),
        (1, "TERMINATE"),
        (2, "без обработчика"),
        (3, "без обработчика, со ждущим потоком"),
    ] {
        let (proc_h, th) = spawn_probe(pkg, ctl, log);
        t.check("probe запущен", proc_h != 0);
        let hello = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
        t.check(
            "probe сообщил о запуске",
            hello.status == 0 && hello.label() == PROBE_HELLO,
        );
        if mode < 2 {
            t.check(
                "EXCEPTION_SET",
                ok(syscall(sys::EXCEPTION_SET, [proc_h, handler, 0, 0])),
            );
        }
        // Поток, созданный, но не запущенный: после смерти процесса его запуск — отказ, процесс
        // его не учитывает (ADR 042).
        let spare = if mode == 2 {
            new_handle(syscall(
                sys::THREAD_CREATE,
                [proc_h, 0x10_0000, 0x20_0000, 0],
            ))
        } else {
            0
        };
        if mode == 3 {
            // probe получает capability на себя и заводит поток, который ждёт вечно.
            let gift = new_handle(dup(proc_h, rights::MANAGE | rights::TRANSFER));
            let [st, given, _, _] = syscall(sys::HANDLE_GIVE, [proc_h, gift, 0, 0]);
            t.check("HANDLE_GIVE: процесс — самому себе", st == 0 && given != 0);
            ipc(sys::IPC_REPLY, 0, 0, 1, [given, 0, 0, 0, 0, 0, 0]);
        } else {
            ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
        }
        match mode {
            0 | 1 => {
                let e = ipc(sys::IPC_RECV, exc, 0, 0, [0; 7]);
                t.check(
                    "исключение пришло сообщением",
                    e.status == 0
                        && exception::is_exception(e.label())
                        && exception::class(e.label()) == EC_BRK64
                        && e.w[0] & 0xffff == PROBE_BRK_IMM
                        && e.badge == 0xe0,
                );
                if mode == 0 {
                    // Продолжить со следующей инструкции.
                    ipc(
                        sys::IPC_REPLY,
                        0,
                        exception::RESUME,
                        2,
                        [e.w[1] + 4, 0, 0, 0, 0, 0, 0],
                    );
                    let done = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
                    t.check(
                        "поток продолжил после точки останова",
                        done.status == 0 && done.label() == PROBE_DONE,
                    );
                    ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
                    t.check(
                        "продолженный процесс завершился сам (код 0)",
                        process_code(clock, proc_h, th) == Some(0),
                    );
                    // Адресное пространство завершённого процесса не меняется (ADR 042):
                    // ссылка держит слот, а не жизнь, и регион, добавленный после разбора,
                    // достался бы новому процессу в том же слоте.
                    let mo = new_handle(memobj(vm::ALIGN));
                    let rw = vm::PROT_READ | vm::PROT_WRITE;
                    t.check(
                        "ASPACE_MAP/UNMAP/PROTECT в завершённый процесс — BAD_STATE",
                        failed_with(
                            aspace_map(proc_h, mo, vm::MAP_BASE, 0, vm::ALIGN, rw),
                            Error::BadState,
                        ) && failed_with(
                            aspace_unmap(proc_h, vm::MAP_BASE, vm::ALIGN),
                            Error::BadState,
                        ) && failed_with(
                            aspace_protect(proc_h, vm::MAP_BASE, vm::ALIGN, vm::PROT_READ),
                            Error::BadState,
                        ),
                    );
                    close(mo);
                } else {
                    ipc(
                        sys::IPC_REPLY,
                        0,
                        exception::TERMINATE,
                        1,
                        [42, 0, 0, 0, 0, 0, 0],
                    );
                    t.check(
                        "обработчик завершил процесс (код 42)",
                        process_code(clock, proc_h, th) == Some(42),
                    );
                }
            }
            2 => {
                t.check(
                    "без обработчика процесс завершает ядро (код −11)",
                    process_code(clock, proc_h, th) == Some(-11),
                );
                t.check(
                    "запуск потока завершённого процесса — BAD_STATE",
                    spare != 0
                        && failed_with(
                            syscall(sys::THREAD_START, [spare, 0, 0, 0]),
                            Error::BadState,
                        ),
                );
                close(spare);
            }
            _ => t.check(
                "завершение процесса снимает и ждущие потоки",
                process_code(clock, proc_h, th) == Some(-11),
            ),
        }
        let _ = title;
        close(proc_h);
        close(th);
    }
    t.check(
        "EXCEPTION_SET: цель не поток и не процесс",
        failed_with(
            syscall(sys::EXCEPTION_SET, [log, handler, 0, 0]),
            Error::WrongType,
        ),
    );
    for h in [handler, exc, ctl] {
        close(h);
    }
    write(
        log,
        "исключения как сообщения: продолжение, завершение обработчиком и без обработчика проверены",
    );
}

/// Буфер трассировки, отображённый только для чтения: слова — атомарно (их пишет ядро).
struct TraceView {
    base: u64,
    len: usize,
}

impl aid_trace::Words for TraceView {
    fn load(&self, off: usize) -> Option<u64> {
        if !off.is_multiple_of(8) || off.checked_add(8)? > self.len {
            return None;
        }
        // SAFETY: `base` отображён (чтение) на объект буфера длиной `len`, пока идёт проверка;
        // слово выровнено на 8, ядро пишет его атомарно — и читаем атомарно.
        let w = unsafe { AtomicU64::from_ptr((self.base as usize + off) as *mut u64) };
        Some(w.load(Ordering::Acquire))
    }
}

impl TraceView {
    /// Номер следующей записи кольца ЦП-ядра (опубликован ядром в заголовке).
    fn head(&self, l: &aid_trace::Layout, core: usize) -> u64 {
        use aid_trace::Words;
        self.load(l.ctl(core, aid_trace::hdr::CTL_HEAD)).unwrap_or(0)
    }

    /// ЦП-ядро, в кольце которого есть вызов-метка init (`TRACE_CONSUMED`).
    fn find_mark(&self, l: &aid_trace::Layout) -> Option<usize> {
        (0..l.cores).find(|&c| {
            let mut seen = false;
            aid_trace::recent(self, l, c, self.head(l, c), u64::from(l.records), |r| {
                seen |= r.id == aid_trace::events::sys::enter.id && r.fields[1] == sys::TRACE_CONSUMED;
            });
            seen
        })
    }
}

/// Вызов-метка для трассировки: `TRACE_CONSUMED` с несуществующим ЦП-ядром (отказ), его
/// делает только init.
fn trace_mark(trace_h: u64) -> bool {
    failed_with(syscall(sys::TRACE_CONSUMED, [trace_h, u64::MAX, 0, 0]), Error::InvalidArgs)
}

/// Трассировка (18.1, ADR 053): буфер ядра отображается только для чтения, заголовок и схемы —
/// как в `aid_trace`; маска включает системные вызовы — метка init находится в кольце его
/// ЦП-ядра; поток не переписывает непрочитанное, лишнее теряется со счётом, прочитанное
/// освобождает место; права и аргументы проверяются. В конце — самописец, как был.
/// Что init уже знает о системе — для сверки со снимком.
struct SysView {
    feats: u64,
    granule: u64,
    online: u64,
    total: u64,
}

/// Байты снимка в отображённом буфере `va`.
///
/// # Safety
/// `[va, va + n)` — свой объект памяти, отображённый на чтение; ядро пишет в него только внутри
/// `SYSTEM_SNAPSHOT`, и срез не должен пережить следующий такой вызов в тот же буфер.
unsafe fn snapshot_bytes<'a>(va: u64, n: u64) -> &'a [u8] {
    // SAFETY: см. контракт функции.
    unsafe { core::slice::from_raw_parts(va as *const u8, n as usize) }
}

fn snapshot(h: u64, va: u64, len: u64, mask: u64) -> [u64; 4] {
    syscall(sys::SYSTEM_SNAPSHOT, [h, va, len, mask])
}

/// Коды разделов снимка по порядку.
fn kinds(s: &aid_diag::snap::Snapshot<'_>) -> ([u16; 16], usize) {
    let mut out = [u16::MAX; 16];
    let mut n = 0;
    for (o, v) in out.iter_mut().zip(s.sections()) {
        *o = v.entry.kind;
        n += 1;
    }
    (out, n)
}

/// Снимок состояния ядра (`SYSTEM_SNAPSHOT`, ADR 060): вопрос о размере, полный снимок и его
/// сверка с тем, что init знает сам, урезание без INSPECT, маска, малый буфер, отказы.
fn diag_test(t: &mut Checks, diag_h: u64, log: u64, devs_h: u64, proc_h: u64, v: &SysView) -> Option<u64> {
    use aid_abi::diag;
    use aid_diag::Record;
    use aid_diag::section::{cpu, dev, irq as sirq, mem, obj, pool as spool, proc as sproc};
    use aid_diag::section::{sys as ssys, thread as sthread};
    use aid_diag::snap::{Snapshot, head_bytes};
    const VA: u64 = vm::MAP_BASE + (28 << 30);
    const UNMAPPED: u64 = vm::MAP_BASE + (29 << 30);
    const NONE32: u64 = u32::MAX as u64;

    let [st, bound, mask, _] = snapshot(diag_h, VA, 0, 0);
    t.check(
        "SYSTEM_SNAPSHOT: вопрос о размере — все разделы, граница не меньше заголовка и таблицы",
        diag_h != 0 && st == 0 && mask == diag::ALL && bound as usize > head_bytes(diag::ALL),
    );
    if st != 0 {
        return None;
    }
    let size = bound.next_multiple_of(vm::ALIGN);
    let [st, mo, _, _] = memobj(size);
    if st != 0 || !ok(aspace_map(proc_h, mo, VA, 0, size, vm::PROT_READ | vm::PROT_WRITE)) {
        t.check("буфер снимка отображён", false);
        return None;
    }

    // Полный снимок и сверки.
    let [st, n, got, _] = snapshot(diag_h, VA, bound, 0);
    let root = pool_info(pool(), 0);
    // SAFETY: буфер отображён выше; срез живёт до следующего SYSTEM_SNAPSHOT.
    let bytes = unsafe { snapshot_bytes(VA, n.min(bound)) };
    let parsed = Snapshot::parse(bytes);
    t.check(
        "SYSTEM_SNAPSHOT: снимок всех разделов разбирается, целиком и в границе",
        st == 0
            && got == diag::ALL
            && n <= bound
            && parsed.is_ok_and(|s| {
                s.header.size as u64 == n
                    && kinds(&s) == ([0, 1, 2, 3, 4, 5, 6, 7, 8, u16::MAX, u16::MAX, u16::MAX, u16::MAX, u16::MAX, u16::MAX, u16::MAX], 9)
                    && !s.partial()
            }),
    );
    let Ok(s) = parsed else {
        aspace_unmap(proc_h, VA, size);
        close(mo);
        return None;
    };
    let one = |kind: u16| s.section(kind).and_then(|sec| sec.records().next());
    let sys_ok = one(diag::SYS).is_some_and(|r| {
        let stages = (0..ssys::STAGES.len()).map(|i| r.item(&ssys::STAGES_US, i));
        let mut prev = 0;
        let mut passed = 0;
        for (i, us) in stages.enumerate() {
            // До запуска init — все этапы, по порядку; «init» (выход) — ещё нет.
            if i + 1 < ssys::STAGES.len() {
                passed += usize::from(us != 0 && us >= prev);
                prev = us;
            } else {
                passed += usize::from(us == 0);
            }
        }
        r.get(&ssys::ABI) == u64::from(ABI_VERSION)
            && r.get(&ssys::FEATURES) == v.feats
            && r.get(&ssys::CORES) == v.total
            && r.get(&ssys::ONLINE) == v.online
            && r.get(&ssys::MODE) == ssys::CHECKS
            && r.get(&ssys::UPTIME_NS) > r.get(&ssys::INIT_NS)
            && r.get(&ssys::INIT_NS) > 0
            && r.get(&ssys::PROCS) >= 1
            && !r.text(&ssys::VERSION).is_empty()
            && passed == ssys::STAGES.len()
    });
    t.check("снимок SYS: ABI, возможности, ЦП-ядра, режим, версия, этапы загрузки", sys_ok);

    let cpus = s.section(diag::CPU);
    let cpu_ok = cpus.is_some_and(|c| {
        let mut n = 0;
        let mut on = 0;
        let mut current = 0;
        let mut ticks = 0;
        for (i, r) in c.records().enumerate() {
            n += 1;
            on += u64::from(r.get(&cpu::STATE) == cpu::ONLINE);
            current += u64::from(r.get(&cpu::CURRENT) != NONE32);
            ticks += r.get(&cpu::TIMER_IRQS);
            if r.get(&cpu::N) != i as u64 {
                return false;
            }
        }
        n == v.total && on == v.online && current >= 1 && ticks > 0
    });
    t.check(
        "снимок CPU: все ЦП-ядра по порядку, в сети — как TOPOLOGY_INFO, текущий поток виден (INSPECT)",
        cpu_ok,
    );

    let mem_ok = one(diag::MEM).is_some_and(|r| {
        r.get(&mem::FRAME_BYTES) == v.granule
            && root[0] == 0
            && r.get(&mem::ROOT_LIMIT) == root[1]
            && r.get(&mem::ROOT_USED) <= r.get(&mem::ROOT_LIMIT)
            && r.get(&mem::KERNEL_FREE) <= r.get(&mem::KERNEL)
            && r.get(&mem::USER_FREE) <= r.get(&mem::USER)
            && r.get(&mem::RAM) >= r.get(&mem::KERNEL) + r.get(&mem::USER)
    });
    t.check("снимок MEM: гранула, лимит корневого пула — как POOL_INFO, итоги сходятся", mem_ok);

    let obj_ok = s.section(diag::OBJ).is_some_and(|o| {
        let mut n = 0;
        let rows_ok = o.records().enumerate().all(|(i, r)| {
            n += 1;
            let live = r.get(&obj::LIVE);
            r.get(&obj::KIND) == i as u64 && (live == NONE32 || live <= r.get(&obj::CAPACITY))
        });
        let row = |k: usize| o.records().nth(k);
        rows_ok
            && n == obj::KINDS.len()
            && row(aid_abi::pool::PROCESS)
                .is_some_and(|r| r.get(&obj::LIVE) >= 1 && r.get(&obj::CAPACITY) == PROCESS_SLOTS as u64)
            && row(aid_abi::pool::THREAD).is_some_and(|r| r.get(&obj::LIVE) >= 1)
    });
    t.check("снимок OBJ: все таблицы по порядку, живых не больше ёмкости", obj_ok);

    let init_pid = s.section(diag::PROC).and_then(|p| {
        p.records()
            .find(|r| r.text(&sproc::NAME) == b"init")
            .filter(|r| {
                r.get(&sproc::STATE) == u64::from(process_state::ALIVE as u8)
                    && r.get(&sproc::THREADS) >= 1
                    && r.get(&sproc::HANDLES) >= 13
                    && r.get(&sproc::PAGES) > 0
            })
            .map(|r| r.get(&sproc::PID))
    });
    t.check("снимок PROC: init жив, потоки, дескрипторы, кадры", init_pid.is_some());
    let me = s.section(diag::THREAD).is_some_and(|th| {
        th.records().any(|r| {
            Some(r.get(&sthread::PID)) == init_pid
                && r.get(&sthread::STATE) == thread_state::RUNNABLE
                && r.get(&sthread::HOME) != u64::from(u16::MAX)
        })
    });
    t.check("снимок THREAD: исполняемый поток init с домашним ЦП-ядром", me);
    let root_pool = s.section(diag::POOL).is_some_and(|p| {
        p.records().any(|r| {
            r.get(&spool::PARENT) == u64::from(u16::MAX)
                && r.get(&spool::LIMIT) == root[1]
                && r.item(&spool::QUOTA, aid_abi::pool::PROCESS) >= 1
        })
    });
    t.check("снимок POOL: корневой пул — лимит как POOL_INFO", root_pool);
    let timer_line = s.section(diag::IRQ).is_some_and(|i| {
        i.records()
            .any(|r| r.get(&sirq::OWNER) == sirq::TIMER && r.get(&sirq::KIND) == sirq::PPI && r.get(&sirq::FIRED) > 0)
    });
    t.check("снимок IRQ: таймер ядра — PPI со счётом срабатываний", timer_line);
    let devs = s.section(diag::DEV).is_some_and(|d| {
        let mut n = 0;
        let same = d.records().all(|r| {
            n += 1;
            let [st, kind, base, size] = syscall(sys::DEVICE_INFO, [devs_h, r.get(&dev::N), 0, 0]);
            st == 0 && kind == r.get(&dev::KIND) && base == r.get(&dev::BASE) && size == r.get(&dev::SIZE)
        });
        let next = syscall(sys::DEVICE_INFO, [devs_h, n, 0, 0]);
        same && failed_with(next, Error::NotFound)
    });
    t.check("снимок DEV: все устройства — как DEVICE_INFO", devs);

    // Без INSPECT — только разделы READ, текущего потока нет; просьба PROC — пустой снимок.
    let ro = new_handle(dup(diag_h, rights::READ));
    let [st, n, got, _] = snapshot(ro, VA, bound, 0);
    // SAFETY: тот же буфер; прежний срез больше не используется.
    let bytes = unsafe { snapshot_bytes(VA, n.min(bound)) };
    let read_only = st == 0
        && got == diag::READ_MASK
        && Snapshot::parse(bytes).is_ok_and(|s| {
            kinds(&s).1 == 4
                && kinds(&s).0[..4] == [diag::SYS, diag::CPU, diag::MEM, diag::OBJ]
                && s.section(diag::CPU)
                    .is_some_and(|c| c.records().all(|r| r.get(&cpu::CURRENT) == NONE32))
        });
    let [st2, _, got2, _] = snapshot(ro, VA, bound, diag::bit(diag::PROC));
    t.check(
        "SYSTEM_SNAPSHOT без INSPECT: только SYS, CPU, MEM, OBJ и без текущих потоков",
        ro != 0 && read_only && st2 == 0 && got2 == 0,
    );
    close(ro);

    let [st, n, got, _] = snapshot(diag_h, VA, bound, diag::bit(diag::MEM));
    // SAFETY: тот же буфер.
    let bytes = unsafe { snapshot_bytes(VA, n.min(bound)) };
    t.check(
        "SYSTEM_SNAPSHOT: маска — только MEM",
        st == 0
            && got == diag::bit(diag::MEM)
            && Snapshot::parse(bytes).is_ok_and(|s| kinds(&s).1 == 1 && s.section(diag::MEM).is_some()),
    );

    let small = head_bytes(diag::ALL) as u64 + 200;
    let [st, n, got, _] = snapshot(diag_h, VA, small, 0);
    // SAFETY: тот же буфер.
    let bytes = unsafe { snapshot_bytes(VA, n.min(bound)) };
    let partial = st == 0
        && got == diag::ALL
        && n <= small
        && Snapshot::parse(bytes).is_ok_and(|s| s.partial() && s.sections().any(|x| x.truncated() && x.entry.count < x.entry.total));
    t.check("SYSTEM_SNAPSHOT: малый буфер — PARTIAL, раздел TRUNCATED, не за буфером", partial);

    let weak = new_handle(dup(diag_h, rights::INSPECT));
    t.check(
        "SYSTEM_SNAPSHOT: мал для таблицы — BUFFER_TOO_SMALL, не тот объект — WRONG_TYPE, без READ — ACCESS_DENIED, лишний бит маски — INVALID_ARGS, буфер не отображён — WOULD_FAULT",
        failed_with(snapshot(diag_h, VA, 10, 0), Error::BufferTooSmall)
            && failed_with(snapshot(log, VA, bound, 0), Error::WrongType)
            && failed_with(snapshot(weak, VA, bound, 0), Error::AccessDenied)
            && failed_with(snapshot(diag_h, VA, bound, 1 << 40), Error::InvalidArgs)
            && failed_with(snapshot(diag_h, UNMAPPED, bound, 0), Error::WouldFault),
    );
    close(weak);
    aspace_unmap(proc_h, VA, size);
    close(mo);
    init_pid
}

/// Малое кольцо журнала ядра (`aid.klog` не больше 32 КиБ): записи с начала уже вытеснены.
fn small_klog() -> bool {
    let mut args = [0u8; 1024];
    let [st, len, _, _] = syscall(sys::SYSTEM_ARGS, [args.as_mut_ptr() as u64, args.len() as u64, 0, 0]);
    let text = core::str::from_utf8(args.get(..len as usize).unwrap_or(&[])).unwrap_or("");
    st == 0
        && text.split_ascii_whitespace().any(|t| {
            t.strip_prefix("aid.klog=")
                .and_then(|v| v.parse::<u64>().ok())
                .is_some_and(|k| k <= 32)
        })
}

/// Журнал ядра (`LOG_READ`, ADR 060): справка, всё с начала, свои строки (текст и машинная) с
/// источником и уровнем, подделка экранирована, адресов ядра нет, кусками — то же, отказы.
fn log_read_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, init_pid: Option<u64>) {
    use aid_abi::log::{KERNEL, LEVEL_MACHINE, LEVEL_TEXT, RECORD_MAX};
    use aid_diag::log::{Record, records};
    const VA: u64 = vm::MAP_BASE + (30 << 30);
    const UNMAPPED: u64 = vm::MAP_BASE + (29 << 30);
    let lr = |h: u64, cursor: u64, ptr: u64, len: u64| syscall(sys::LOG_READ, [h, cursor, ptr, len]);
    let small = small_klog();
    let [st, oldest, next, lost] = lr(log, 0, VA, 0);
    t.check(
        "LOG_READ: справка — самая старая и следующая записи, потери с начала — только у малого кольца",
        st == 0 && next > oldest && (small || (oldest == 0 && lost == 0)) && (lost == oldest),
    );
    if st != 0 {
        return;
    }
    let size = ((256u64 << 10) + RECORD_MAX as u64).next_multiple_of(vm::ALIGN);
    let [st, mo, _, _] = memobj(size);
    if st != 0 || !ok(aspace_map(proc_h, mo, VA, 0, size, vm::PROT_READ | vm::PROT_WRITE)) {
        t.check("буфер журнала отображён", false);
        return;
    }
    let pid = init_pid.unwrap_or(u64::MAX) as u32;
    if small {
        // Кольцо мало: дописать строк, пока самые старые не вытеснятся (не больше 64 по ~400 Б).
        const FILL: &str = "klog-заполнение: строка, которая вытесняет старые записи малого кольца журнала ядра; ................................................................................................................................................................................................................................................................................";
        let mut n = 0;
        while n < 64 && lr(log, 0, VA, 0)[1] == 0 {
            write(log, FILL);
            n += 1;
        }
        let [st, oldest, _, lost] = lr(log, 0, VA, 0);
        t.check(
            "LOG_READ: малое кольцо (aid.klog) — старые записи вытеснены, потери с начала посчитаны",
            st == 0 && oldest > 0 && lost == oldest,
        );
    }
    let [st, end, n, lost] = lr(log, 0, VA, size);
    // SAFETY: [VA, VA + size) — свой объект памяти на чтение и запись; ядро пишет в него только
    // внутри LOG_READ, срез живёт до следующего такого вызова.
    let bytes = unsafe { snapshot_bytes(VA, n.min(size)) };
    let all_ok = records(bytes).all(|r| r.is_ok());
    let mut prev = None;
    let contiguous = records(bytes).flatten().all(|r| {
        let ok = prev.is_none_or(|p: u64| r.seq == p + 1);
        prev = Some(r.seq);
        ok
    });
    let first = records(bytes).flatten().next().map(|r| r.seq);
    let is = |r: &Record<'_>, pid: u32, level: u8, prefix: &str| {
        r.meta.pid == pid && r.meta.level == level && r.text.starts_with(prefix.as_bytes())
    };
    let hello_text = records(bytes).flatten().any(|r| is(&r, pid, LEVEL_TEXT, "[init] привет из EL0"));
    let hello_machine = records(bytes)
        .flatten()
        .any(|r| is(&r, pid, LEVEL_MACHINE, "@aid:user name=init text=\"привет из EL0"));
    let klog_line = records(bytes).flatten().any(|r| is(&r, KERNEL, LEVEL_MACHINE, "@aid:klog bytes="));
    let forged = records(bytes).flatten().any(|r| r.text.starts_with(b"@aid:forged"));
    let escaped = records(bytes).flatten().any(|r| {
        r.meta.pid == pid && r.text.windows(14).any(|w| w == b"\\n@aid:forged ")
    });
    let kernel_va = records(bytes).flatten().any(|r| r.text.windows(6).any(|w| w == b"0xffff"));
    t.check(
        "LOG_READ: всё с начала — записи целы, подряд, курсор за последней",
        st == 0 && all_ok && contiguous && prev.is_some_and(|p| p + 1 == end) && first == Some(lost),
    );
    // Начало журнала есть только у обычного кольца (у малого оно вытеснено).
    t.check(
        "журнал ядра: строки init — текст и машинная, источник init, уровни TEXT и MACHINE; строка ядра — источник ядро",
        init_pid.is_some() && (small || (hello_text && hello_machine && klog_line)),
    );
    t.check(
        "журнал ядра: подделка @aid:forged — только экранированной, адресов ядра (0xffff…) нет",
        !forged && (small || escaped) && !kernel_va,
    );

    // Своя строка — с курсора, где кончилось прочитанное.
    write(log, "klog-маркер 42");
    let [st, after, n, lost2] = lr(log, end, VA, size);
    // SAFETY: тот же буфер; прежний срез больше не используется.
    let bytes = unsafe { snapshot_bytes(VA, n.min(size)) };
    let marker = records(bytes)
        .flatten()
        .any(|r| r.seq >= end && is(&r, pid, LEVEL_TEXT, "[init] klog-маркер 42"));
    t.check(
        "LOG_READ с курсора: новая строка init — следом за прочитанным",
        st == 0 && after > end && lost2 == 0 && marker,
    );

    // Кусками по одной наибольшей записи — те же записи, что одним вызовом.
    let [st, whole_end, n, _] = lr(log, end, VA, size);
    let mut same = st == 0;
    if same {
        // SAFETY: тот же буфер; копия — на стеке по записи.
        let whole = unsafe { snapshot_bytes(VA, n.min(size)) };
        let mut sum = 0u64;
        for r in records(whole).flatten() {
            sum = sum.wrapping_mul(31).wrapping_add(r.seq ^ r.text.len() as u64);
        }
        let mut cursor = end;
        let mut sum2 = 0u64;
        let mut piece = [0u8; RECORD_MAX];
        while same && cursor < whole_end {
            let [st, next, n, lost] = lr(log, cursor, piece.as_mut_ptr() as u64, RECORD_MAX as u64);
            same = st == 0 && lost == 0 && next > cursor;
            for r in records(piece.get(..n as usize).unwrap_or(&[])).flatten() {
                if r.seq < whole_end {
                    sum2 = sum2.wrapping_mul(31).wrapping_add(r.seq ^ r.text.len() as u64);
                }
            }
            cursor = next;
        }
        same = same && sum == sum2;
    }
    t.check("LOG_READ кусками по записи — те же записи, что одним вызовом", same);

    let weak = new_handle(dup(log, rights::WRITE));
    let mut tiny = [0u8; 16];
    t.check(
        "LOG_READ: мал для записи — BUFFER_TOO_SMALL, курсор из будущего — INVALID_ARGS, без READ — ACCESS_DENIED, не тот объект — WRONG_TYPE, буфер не отображён — WOULD_FAULT",
        failed_with(lr(log, end, tiny.as_mut_ptr() as u64, tiny.len() as u64), Error::BufferTooSmall)
            && failed_with(lr(log, whole_end + 1000, VA, size), Error::InvalidArgs)
            && failed_with(lr(weak, 0, VA, size), Error::AccessDenied)
            && failed_with(lr(clock, 0, VA, size), Error::WrongType)
            && failed_with(lr(log, end, UNMAPPED, size), Error::WouldFault),
    );
    close(weak);
    aspace_unmap(proc_h, VA, size);
    close(mo);
}

/// Сторож пользовательской среды (ADR 060): capability `Power` для `WATCHDOG_PET` и срок, мс;
/// 0 — сторож не взведён или init его не гладит (`aid.init.stall=1`).
static WDOG_POWER: AtomicU64 = AtomicU64::new(0);
static WDOG_MS: AtomicU64 = AtomicU64::new(0);

/// Погладить сторожа среды, если init его гладит.
fn pet() {
    let p = WDOG_POWER.load(Ordering::Relaxed);
    if p != 0 {
        let _ = syscall(sys::WATCHDOG_PET, [p, 0, 0, 0]);
    }
}

/// Значение параметра `key=<значение>` из строки параметров ядра (копия — в `buf`).
fn arg_value<'a>(key: &str, buf: &'a mut [u8; 1024]) -> Option<&'a str> {
    let [st, len, _, _] = syscall(sys::SYSTEM_ARGS, [buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0]);
    if st != 0 {
        return None;
    }
    let text = core::str::from_utf8(buf.get(..len as usize)?).ok()?;
    text.split_ascii_whitespace()
        .find_map(|t| t.strip_prefix(key)?.strip_prefix('='))
}

/// Сколько ждать пакетный монитор: под TCG вывод на кадровый буфер медленный, а журнал программы
/// ограничен долей консоли (ADR 059).
const MON_WAIT_NS: u64 = 180_000_000_000;

/// Пакетный монитор (`aid.mon=<команды через запятую>|all`, В10, ADR 061): `mon` без терминала —
/// отчёт в журнал (HDMI, журнал в ОЗУ, QR). `then` — `off` или `reboot`: `mon` получает копию
/// `Power` и сам завершает работу после отчёта. Ответ — код `mon` (`None` — не запустился или не
/// дождались).
#[allow(clippy::too_many_arguments)]
fn run_mon(
    log: u64,
    clock: u64,
    pkg: u64,
    diag: u64,
    trace: u64,
    power: u64,
    list: &str,
    then: Option<&str>,
) -> Option<i64> {
    let mut b = aid_abi::args::Builder::new();
    for cmd in list.split(',').filter(|c| !c.is_empty()) {
        if !b.push(cmd) {
            return None;
        }
    }
    if let Some(t) = then
        && !(b.push("--then") && b.push(t))
    {
        return None;
    }
    let block = aid_abi::args::SpawnBlock::new(b.as_bytes())?;
    let mut caps = [0u32; 5];
    let mut n = 0;
    for (h, mask) in [
        (log, rights::WRITE | rights::READ | rights::TRANSFER),
        (diag, rights::READ | rights::INSPECT | rights::TRANSFER),
        (trace, rights::READ | rights::TRANSFER),
        (clock, rights::READ | rights::TRANSFER),
        (if then.is_some() { power } else { 0 }, rights::MANAGE | rights::TRANSFER),
    ] {
        let d = if h != 0 { new_handle(dup(h, mask)) } else { 0 };
        if d != 0 {
            caps[n] = d as u32;
            n += 1;
        }
    }
    // Монитору ничего не передавать дальше (концепт 9.2): всё — запечатанным (ADR 061).
    let r = spawn_with_args(pkg, "mon", &caps[..n], 0, 0, CHILD_LIMIT, &CHILD_QUOTA, block.addr(), SEAL_ALL);
    if !ok(r) {
        for &h in &caps[..n] {
            close(u64::from(h));
        }
        return None;
    }
    // Свой процесс — монитору: `trace` отображает буфер самописца.
    let me = new_handle(dup(r[1], rights::MANAGE | rights::INSPECT | rights::TRANSFER));
    let given = syscall(sys::HANDLE_GIVE, [r[1], me, aid_abi::seal::GIVE, 0]);
    if me == 0 || !ok(given) {
        let mut d = [0u8; 20];
        write_parts(log, &["init: монитору не отдан его процесс (trace недоступен), статус ", decimal(given[0].wrapping_neg(), &mut d)]);
        close(me);
    }
    let code = if wait_dead_bounded(clock, &[r[2]], MON_WAIT_NS) {
        process_code(clock, r[1], r[2])
    } else {
        None
    };
    close(r[1]);
    close(r[2]);
    code
}

/// Параметр init `arg` есть в строке параметров ядра (`SYSTEM_ARGS`).
fn has_arg(arg: &str) -> bool {
    let mut buf = [0u8; 1024];
    let [st, len, _, _] = syscall(sys::SYSTEM_ARGS, [buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0]);
    st == 0
        && core::str::from_utf8(buf.get(..len as usize).unwrap_or(&[]))
            .is_ok_and(|a| a.split_ascii_whitespace().any(|t| t == arg))
}

/// Число параметра init `key=<число>` из строки параметров ядра.
fn arg_number(key: &str) -> Option<u64> {
    let mut buf = [0u8; 1024];
    arg_value(key, &mut buf)?.parse().ok()
}

/// Свои дескрипторы (`HANDLE_LIST`, ADR 061): справка — занятых слотов не меньше записей; каждая
/// запись — действующий дескриптор своего вида и прав (как `HANDLE_INSPECT`); среди них журнал и
/// часы; постранично с курсором — те же записи; буфер короче записи — `BUFFER_TOO_SMALL`.
fn handle_list_test(t: &mut Checks, log: u64, clock: u64) {
    use aid_abi::handle_list::RECORD;
    let list = |buf: &mut [u8], cursor: u64| {
        syscall(sys::HANDLE_LIST, [buf.as_mut_ptr() as u64, buf.len() as u64, cursor, 0])
    };
    let field = |r: &[u8], at: usize, n: usize| r[at..at + n].iter().rev().fold(0u64, |a, &b| a << 8 | u64::from(b));
    let [st, count, _, _] = list(&mut [], 0);
    // Длина 0 — занятые слоты: вместе со свободными — вся CSpace без нулевого слота.
    let free = free_slots(clock);
    let mut all = [0u8; RECORD * 256];
    let [st2, n, next, _] = list(&mut all, 0);
    let recs = all[..(n as usize * RECORD).min(all.len())].as_chunks::<RECORD>().0;
    let valid = recs.iter().all(|r| {
        let (h, kind, rights) = (field(r, 0, 4), field(r, 4, 2), field(r, 8, 4));
        inspect(h) == [0, kind, rights, 0] && field(r, 6, 2) == 0 && field(r, 12, 4) == 0
    });
    let has = |h: u64, kind: u16| {
        recs.iter().any(|r| field(r, 0, 4) == h && field(r, 4, 2) == u64::from(kind))
    };
    let mut page = [0u8; RECORD * 2];
    let (mut cursor, mut seen, mut same) = (0u64, 0usize, true);
    for _ in 0..256 {
        let [st, got, next, _] = list(&mut page, cursor);
        let got = got as usize;
        same &= st == 0
            && got <= 2
            && recs.get(seen..seen + got) == Some(page[..got * RECORD].as_chunks::<RECORD>().0);
        seen += got;
        if st != 0 || next == 0 {
            break;
        }
        cursor = next;
    }
    t.check(
        "HANDLE_LIST: свои дескрипторы — действующие, вида и прав как HANDLE_INSPECT; постранично те же; длина 0 — занятые слоты (со свободными — вся CSpace); мал — BUFFER_TOO_SMALL (ADR 061)",
        st == 0
            && st2 == 0
            && next == 0
            && n > 10
            && n <= count
            && count as usize + free == CSPACE_HANDLES
            && valid
            && has(log, obj::LOG)
            && has(clock, obj::CLOCK)
            && same
            && seen == n as usize
            && failed_with(list(&mut [0u8; 8], 0), Error::BufferTooSmall),
    );
}

/// Сторож пользовательской среды (`WATCHDOG_PET`, ADR 060): в режиме проверок не взведён (срок
/// 0); не тот объект, без MANAGE, лишний аргумент — отказы.
fn watchdog_test(t: &mut Checks, power: u64, log: u64) {
    let pet = |h: u64, x1: u64| syscall(sys::WATCHDOG_PET, [h, x1, 0, 0]);
    let weak = new_handle(dup(power, rights::INSPECT));
    let [st, period, _, _] = pet(power, 0);
    t.check(
        "WATCHDOG_PET: в режиме проверок сторож не взведён (срок 0); не тот объект — WRONG_TYPE, без MANAGE — ACCESS_DENIED, x1 ≠ 0 — INVALID_ARGS",
        power != 0
            && st == 0
            && period == 0
            && failed_with(pet(log, 0), Error::WrongType)
            && failed_with(pet(weak, 0), Error::AccessDenied)
            && failed_with(pet(power, 1), Error::InvalidArgs),
    );
    close(weak);
}

fn trace_test(t: &mut Checks, trace_h: u64, proc_h: u64, total: u64) {
    use aid_abi::trace::{ALL_CORES, MODE_RECORDER, MODE_STREAM};
    use aid_trace::{Words, cat, hdr};
    const VA: u64 = vm::MAP_BASE + (22 << 30);
    let [st, mo, cores, records] = call1(sys::TRACE_INFO, trace_h);
    let l = aid_trace::Layout { cores: cores as usize, records: records as u32 };
    t.check(
        "TRACE_INFO: буфер на все ЦП-ядра",
        st == 0 && mo != 0 && cores == total && records.is_power_of_two(),
    );
    if st != 0 {
        return;
    }
    let size = (l.size() as u64).next_multiple_of(vm::ALIGN);
    t.check(
        "буфер трассировки на запись не отображается",
        failed_with(
            aspace_map(proc_h, mo, VA, 0, size, vm::PROT_READ | vm::PROT_WRITE),
            Error::AccessDenied,
        ),
    );
    if !ok(aspace_map(proc_h, mo, VA, 0, size, vm::PROT_READ)) {
        t.check("буфер трассировки отображён для чтения", false);
        close(mo);
        return;
    }
    let buf = TraceView { base: VA, len: l.size() };
    let schemas = aid_trace::ALL_EVENTS.iter().enumerate().all(|(n, ev)| {
        aid_trace::schema_words(n, ev).all(|(off, v)| buf.load(off) == Some(v))
    });
    t.check(
        "заголовок буфера трассировки: раскладка и схемы событий — как в aid-trace",
        aid_trace::Layout::from_header(&buf).is_some_and(|(h, freq)| h == l && freq != 0) && schemas,
    );

    let mask = cat::RECORDER | cat::SYSCALL;
    let [st, prev, _, _] = syscall(sys::TRACE_CONTROL, [trace_h, ALL_CORES, mask, MODE_RECORDER]);
    let marked = (0..3).all(|_| trace_mark(trace_h));
    let core = buf.find_mark(&l);
    t.check(
        "TRACE_CONTROL: системные вызовы в кольце — метка init найдена",
        st == 0 && prev == cat::RECORDER && marked && core.is_some(),
    );
    if let Some(c) = core {
        let [st, ..] = syscall(sys::TRACE_CONTROL, [trace_h, c as u64, cat::SYSCALL, MODE_STREAM]);
        let start = buf.head(&l, c);
        let flooded = (0..records + 64).all(|_| trace_mark(trace_h));
        let head = buf.head(&l, c);
        let dropped = buf.load(l.ctl(c, hdr::CTL_DROPPED)).unwrap_or(0);
        let first = aid_trace::read(&buf, &l, c, start);
        let kept = first.is_some_and(|r| r.id == aid_trace::events::sys::enter.id);
        let freed = ok(syscall(sys::TRACE_CONSUMED, [trace_h, c as u64, head, 0]));
        let again = trace_mark(trace_h) && aid_trace::read(&buf, &l, c, head).is_some();
        t.check(
            "поток трассировки: непрочитанное не переписывается, лишнее теряется со счётом, прочитанное освобождает место",
            st == 0
                && flooded
                && head - start <= records
                && dropped > 0
                && kept
                && freed
                && again,
        );
    }
    let weak = new_handle(dup(trace_h, rights::READ));
    let [st, weak_mo, _, _] = call1(sys::TRACE_INFO, weak);
    t.check(
        "трассировка: без MANAGE — ACCESS_DENIED; лишние биты маски, неизвестный режим и ЦП-ядро, прочитанное дальше записанного — INVALID_ARGS",
        weak != 0
            && st == 0
            && failed_with(
                syscall(sys::TRACE_CONTROL, [weak, ALL_CORES, cat::RECORDER, MODE_RECORDER]),
                Error::AccessDenied,
            )
            && failed_with(
                syscall(sys::TRACE_CONTROL, [trace_h, ALL_CORES, 1 << 40, MODE_RECORDER]),
                Error::InvalidArgs,
            )
            && failed_with(
                syscall(sys::TRACE_CONTROL, [trace_h, ALL_CORES, cat::RECORDER, 7]),
                Error::InvalidArgs,
            )
            && failed_with(
                syscall(sys::TRACE_CONTROL, [trace_h, cores, cat::RECORDER, MODE_RECORDER]),
                Error::InvalidArgs,
            )
            && failed_with(syscall(sys::TRACE_CONSUMED, [trace_h, 0, u64::MAX, 0]), Error::InvalidArgs),
    );
    t.check(
        "самописец восстановлен на всех ЦП-ядрах",
        ok(syscall(sys::TRACE_CONTROL, [trace_h, ALL_CORES, cat::RECORDER, MODE_RECORDER])),
    );
    aspace_unmap(proc_h, VA, size);
    for h in [weak_mo, weak, mo] {
        close(h);
    }
}

/// Сервер с обработчиком на каждом ЦП-ядре (11.1): вызовов на клиента.
const PERCORE_CALLS: u64 = 8;
/// ЦП-ядер в проверке не больше: обработчик и клиент на каждом — два стека.
const PERCORE_MAX: u64 = 8;

/// Обработчик сервера на ЦП-ядре `arg >> 32` (точка входа — младшие 32 бита): отвечает словом
/// со своим ЦП-ядром; точка входа закрыта — выход 0.
extern "C" fn percore_server(arg: u64) -> ! {
    let (ep, core) = (arg & 0xffff_ffff, arg >> 32);
    let mut r = ipc(sys::IPC_RECV, ep, 0, 0, [0; 7]);
    loop {
        if r.status != 0 {
            exit(if r.status == Error::PeerClosed.status() { 0 } else { 1 })
        }
        r = ipc(sys::IPC_REPLY_RECV, ep, r.label(), 1, [core, 0, 0, 0, 0, 0, 0]);
    }
}

/// Клиент на ЦП-ядре `arg >> 32`: `PERCORE_CALLS` вызовов; код выхода — сколько ответов пришло
/// не от обработчика своего ЦП-ядра (или с ошибкой).
extern "C" fn percore_client(arg: u64) -> ! {
    let (ep, core) = (arg & 0xffff_ffff, arg >> 32);
    let wrong = (0..PERCORE_CALLS)
        .filter(|&i| {
            let r = ipc(sys::IPC_CALL, ep, i as u32, 1, [i, 0, 0, 0, 0, 0, 0]);
            r.status != 0 || r.w[0] != core
        })
        .count();
    exit(wrong as u64)
}

/// Поток `entry(arg)` на ЦП-ядре `core` со своим контекстом планирования и стеком `slot`.
fn spawn_on(proc_h: u64, ctl_h: u64, slot: usize, entry: extern "C" fn(u64) -> !, arg: u64, core: u64) -> (u64, u64) {
    let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    configure(ctl_h, sc, 1024, 3_000_000, 0, 0, core);
    (spawn_bound(proc_h, slot, sc, entry, arg), sc)
}

/// Сервер с обработчиком на каждом ЦП-ядре (11.1: синхронный IPC не пересекает ЦП-ядра на
/// быстром пути). Обработчики ждут на одной точке входа, клиенты на тех же ЦП-ядрах зовут её:
/// каждый ответ — от обработчика своего ЦП-ядра, и вызовы идут быстрым путём — по самописцу
/// (`ipc.call fast=1` в кольце ЦП-ядра клиента; первый вызов может застать обработчик ещё не
/// ждущим — обычный путь).
fn percore_server_test(t: &mut Checks, clock: u64, trace_h: u64, proc_h: u64, ctl_h: u64, online: u64) {
    use aid_trace::events;
    const VA: u64 = vm::MAP_BASE + (22 << 30);
    let n = online.clamp(1, PERCORE_MAX);
    let [st, mo, cores, records] = call1(sys::TRACE_INFO, trace_h);
    let l = aid_trace::Layout { cores: cores as usize, records: records as u32 };
    let size = (l.size() as u64).next_multiple_of(vm::ALIGN);
    if st != 0 || !ok(aspace_map(proc_h, mo, VA, 0, size, vm::PROT_READ)) {
        t.check("серверы на каждом ЦП-ядре: буфер трассировки отображён", false);
        close(mo);
        return;
    }
    let buf = TraceView { base: VA, len: l.size() };
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let start: [u64; PERCORE_MAX as usize] =
        core::array::from_fn(|c| if (c as u64) < n { buf.head(&l, c) } else { 0 });
    let mut handles = [0u64; 4 * PERCORE_MAX as usize];
    for c in 0..n {
        let i = c as usize;
        let (th, sc) = spawn_on(proc_h, ctl_h, 2 * i, percore_server, ep | (c << 32), c);
        (handles[4 * i], handles[4 * i + 1]) = (th, sc);
    }
    // Обработчики встают ждать раньше клиентов: иначе быстрого пути нет вовсе.
    let t0 = now(clock);
    while now(clock).saturating_sub(t0) < 50_000_000 {
        call1(sys::THREAD_YIELD, 0);
    }
    for c in 0..n {
        let i = c as usize;
        let (th, sc) = spawn_on(proc_h, ctl_h, 2 * i + 1, percore_client, ep | (c << 32), c);
        (handles[4 * i + 2], handles[4 * i + 3]) = (th, sc);
    }
    let clients: [u64; PERCORE_MAX as usize] = core::array::from_fn(|i| handles[4 * i + 2]);
    let done = wait_dead(clock, &clients[..n as usize]);
    let local = done && clients[..n as usize].iter().all(|&h| thread_code(h) == 0);
    // Быстрых вызовов в кольце ЦП-ядра каждого клиента — не меньше всех, кроме первого.
    let fast = (0..n as usize).all(|c| {
        let mut calls = 0;
        let head = buf.head(&l, c);
        aid_trace::recent(&buf, &l, c, head, head - start[c], |r| {
            if r.id == events::ipc::call.id && r.fields[2] == 1 {
                calls += 1;
            }
        });
        calls >= PERCORE_CALLS - 1
    });
    close(ep);
    let servers: [u64; PERCORE_MAX as usize] = core::array::from_fn(|i| handles[4 * i]);
    let stopped = wait_dead(clock, &servers[..n as usize])
        && servers[..n as usize].iter().all(|&h| thread_code(h) == 0);
    t.check(
        "серверы на каждом ЦП-ядре: вызов обслуживает обработчик ЦП-ядра клиента, быстрым путём",
        ep != 0 && local && fast && stopped,
    );
    for h in handles.iter().take(4 * n as usize) {
        close(*h);
    }
    aspace_unmap(proc_h, VA, size);
    close(mo);
}

fn aspace_map(proc_h: u64, mo: u64, va: u64, off: u64, len: u64, prot: u64) -> [u64; 4] {
    syscall8(sys::ASPACE_MAP, [proc_h, mo, va, off, len, prot, 0, 0])
}

fn aspace_unmap(proc_h: u64, va: u64, len: u64) -> [u64; 4] {
    syscall(sys::ASPACE_UNMAP, [proc_h, va, len, 0])
}

fn aspace_protect(proc_h: u64, va: u64, len: u64, prot: u64) -> [u64; 4] {
    syscall(sys::ASPACE_PROTECT, [proc_h, va, len, prot])
}

/// Занято памяти объекта, байт.
fn committed(mo: u64) -> u64 {
    call1(sys::MEMOBJ_INFO, mo)[2]
}

/// Слово `i` по адресу `base` (регион отображён и доступен на чтение).
fn peek(base: u64, i: usize) -> u64 {
    // SAFETY: вызывающий передаёт адрес отображённого региона; страница, если её ещё
    // нет, появится при обращении.
    unsafe { (base as *const u64).add(i).read_volatile() }
}

fn poke(base: u64, i: usize, v: u64) {
    // SAFETY: как в peek, регион отображён на запись.
    unsafe { (base as *mut u64).add(i).write_volatile(v) }
}

/// Объекты памяти и регионы (7.3, 7.4): ленивые страницы, несколько отображений одного
/// объекта, снятие и повторное отображение, права, общая память с другим процессом.
fn vm_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, pkg: u64) {
    const SIZE: u64 = 256 << 10;
    let (rw, r) = (vm::PROT_READ | vm::PROT_WRITE, vm::PROT_READ);
    let va = |n: u64| vm::MAP_BASE + n * (16 << 20);
    let used = pool_used(pool());
    let mo = new_handle(memobj(SIZE));
    t.check(
        "MEMOBJ_CREATE: весь размер оплачен сразу, кадров ещё нет",
        mo != 0
            && call1(sys::MEMOBJ_INFO, mo) == [0, SIZE, 0, SIZE]
            && pool_used(pool()) > used + SIZE
            && pool_info(pool(), 1 + aid_abi::pool::MEMOBJ as u64)[2] >= 1,
    );
    t.check("ASPACE_MAP", ok(aspace_map(proc_h, mo, va(0), 0, SIZE, rw)));
    t.check("отображение не занимает памяти", committed(mo) == 0);
    let pages = (SIZE / 4096) as usize;
    for i in 0..pages {
        poke(va(0), i * 512, 0xa1d0_0000 + i as u64);
    }
    t.check("страницы появились при обращении", committed(mo) == SIZE);
    let pattern_ok = |base: u64| (0..pages).all(|i| peek(base, i * 512) == 0xa1d0_0000 + i as u64);
    t.check("записанное читается", pattern_ok(va(0)));
    t.check(
        "второе отображение того же объекта — та же память",
        ok(aspace_map(proc_h, mo, va(1), 0, SIZE, r)) && pattern_ok(va(1)),
    );
    t.check("ASPACE_UNMAP", ok(aspace_unmap(proc_h, va(0), SIZE)));
    t.check(
        "данные живут в объекте после снятия",
        ok(aspace_map(proc_h, mo, va(2), 0, SIZE, rw)) && pattern_ok(va(2)),
    );
    t.check(
        "ASPACE_PROTECT до чтения",
        ok(aspace_protect(proc_h, va(2), SIZE, r)) && pattern_ok(va(2)),
    );
    let ro = new_handle(dup(mo, rights::READ | rights::MAP));
    t.check(
        "права не шире capability",
        ok(aspace_map(proc_h, ro, va(3), 0, vm::ALIGN, r))
            && failed_with(
                aspace_protect(proc_h, va(3), vm::ALIGN, rw),
                Error::AccessDenied,
            )
            && failed_with(
                aspace_map(proc_h, ro, va(4), 0, vm::ALIGN, rw),
                Error::AccessDenied,
            ),
    );
    let nomap = new_handle(dup(mo, rights::READ));
    t.check(
        "без MAP не отображается",
        failed_with(
            aspace_map(proc_h, nomap, va(4), 0, vm::ALIGN, r),
            Error::AccessDenied,
        ),
    );
    t.check(
        "W и X вместе — нельзя",
        failed_with(
            aspace_map(proc_h, mo, va(4), 0, vm::ALIGN, rw | vm::PROT_EXEC),
            Error::InvalidArgs,
        ),
    );
    t.check(
        "невыровненный адрес",
        failed_with(
            aspace_map(proc_h, mo, va(4) + 4096, 0, vm::ALIGN, r),
            Error::InvalidArgs,
        ),
    );
    t.check(
        "вне окна отображений",
        failed_with(
            aspace_map(proc_h, mo, 1 << 20, 0, vm::ALIGN, r),
            Error::OutOfRange,
        ),
    );
    t.check(
        "пересечение регионов",
        failed_with(
            aspace_map(proc_h, mo, va(1), 0, vm::ALIGN, r),
            Error::AlreadyExists,
        ),
    );
    t.check(
        "за концом объекта",
        failed_with(
            aspace_map(proc_h, mo, va(4), SIZE, vm::ALIGN, r),
            Error::OutOfRange,
        ),
    );
    t.check(
        "снять не регион",
        failed_with(aspace_unmap(proc_h, va(4), vm::ALIGN), Error::NotFound),
    );
    t.check(
        "объект больше пула — NO_MEMORY, больше окна отображений — OUT_OF_RANGE",
        failed_with(memobj(1 << 40), Error::NoMemory)
            && failed_with(memobj(1 << 47), Error::OutOfRange),
    );
    let pop = new_handle(memobj(128 << 10));
    t.check(
        "POPULATE выделяет сразу",
        ok(aspace_map(
            proc_h,
            pop,
            va(5),
            0,
            128 << 10,
            rw | vm::POPULATE,
        )) && committed(pop) == 128 << 10,
    );
    // Общая память с процессом shm: init отображает объект в потомка по capability на
    // его процесс, потомок суммирует слова и пишет сумму обратно.
    let shared = new_handle(memobj(vm::ALIGN));
    aspace_map(proc_h, shared, va(6), 0, vm::ALIGN, rw);
    let mut expected = 0u64;
    for i in 0..512usize {
        let v = (i as u64) * 3 + 1;
        poke(va(6), i, v);
        expected = expected.wrapping_add(v);
    }
    let ctl = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let child_ep = new_handle(dup(ctl, rights::WRITE | rights::TRANSFER));
    let r = spawn(pkg, "shm", &[child_log as u32, child_ep as u32], 0);
    let (child, th) = if ok(r) { (r[1], r[2]) } else { (0, 0) };
    t.check("shm запущен", child != 0);
    let req = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
    let mapped = req.status == 0 && ok(aspace_map(child, shared, vm::MAP_BASE, 0, vm::ALIGN, rw));
    t.check("отображение в другой процесс", mapped);
    let where_ = if mapped { vm::MAP_BASE } else { 0 };
    ipc(sys::IPC_REPLY, 0, 0, 1, [where_, 0, 0, 0, 0, 0, 0]);
    let done = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
    t.check(
        "потомок прочёл общую память",
        done.status == 0 && done.w[0] == expected,
    );
    t.check(
        "запись потомка видна родителю",
        peek(va(6), 1024) == expected,
    );
    // Общая память и MANAGE (ADR 057): потомок получает capability на тот же объект без
    // MANAGE — возврат памяти, фиксация и смена размера ему запрещены, отображение работает.
    let weak = new_handle(dup(
        shared,
        rights::READ | rights::WRITE | rights::MAP | rights::INSPECT | rights::TRANSFER,
    ));
    ipc_caps(sys::IPC_REPLY, 0, 0, 0, 1, [weak, 0, 0, 0, 0, 0, 0]);
    let verdict = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
    t.check(
        "общая память без MANAGE: у получателя DECOMMIT, COMMIT, RESIZE и закрепление кольцом — ACCESS_DENIED, отображение работает (AUD-07)",
        verdict.status == 0 && verdict.w[0] == 1,
    );
    // Владелец возвращает память, пока объект отображён в обоих процессах: отображения
    // сняты у обоих (TLB сброшен), кадры — в пул, деньги — пулу; копия ядра из отображения
    // потомка — WOULD_FAULT, его прямое обращение — исключение (код −11).
    // Опустевшая таблица отображения init тоже вернётся пулу (ADR 056) — её учитываем отдельно.
    let (used, frames0) = (pool_used(pool()), aspace_frames(proc_h));
    let dec = ok(syscall(sys::MEMOBJ_DECOMMIT, [shared, 0, vm::ALIGN, 0]));
    let info = call1(sys::MEMOBJ_INFO, shared);
    let tables = frames0.saturating_sub(aspace_frames(proc_h)) * call1(sys::SYSTEM_INFO, 0)[3];
    let own_gone = failed_with(
        syscall(sys::DEBUG_WRITE, [log, va(6), 8, 0]),
        Error::WouldFault,
    );
    ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
    let after = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
    ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
    t.check(
        "DECOMMIT общей памяти: кадры и деньги вернулись, у владельца и у получателя страниц нет (копия ядра — WOULD_FAULT)",
        dec && info[2] == 0
            && info[3] == 0
            && pool_used(pool()) == used - vm::ALIGN - tables
            && own_gone
            && after.status == 0
            && after.w[0] as i64 == Error::WouldFault.status(),
    );
    t.check(
        "получатель не читает возвращённые кадры: обращение — исключение, процесс завершён (код −11)",
        process_code(clock, child, th) == Some(-11),
    );
    for (base, len) in [
        (va(1), SIZE),
        (va(2), SIZE),
        (va(3), vm::ALIGN),
        (va(5), 128 << 10),
        (va(6), vm::ALIGN),
    ] {
        aspace_unmap(proc_h, base, len);
    }
    for h in [child, th, ctl, shared, pop, nomap, ro, mo] {
        close(h);
    }
    write(
        log,
        "память: ленивые страницы, повторные отображения, права и общая память проверены",
    );
}

/// Кадров под адресным пространством процесса (`PROCESS_INFO` x4: страницы образа и стека,
/// таблицы страниц).
fn aspace_frames(proc_h: u64) -> u64 {
    ipc_raw(sys::PROCESS_INFO, proc_h, [0; 7]).w[3]
}

/// Таблицы страниц возвращаются при снятии регионов (ADR 056): круги «отобразить — тронуть —
/// снять» по далеко отстоящим адресам — через разные таблицы всех уровней при любой грануле —
/// не копят кадров процесса. Без возврата каждый круг оставлял бы по таблице на уровень
/// (программа из EL0 так исчерпала бы пул кадров ядра). Половина кругов ставит страницу сразу
/// (`POPULATE`), половина — отказом при обращении.
fn vm_tables_test(t: &mut Checks, log: u64, proc_h: u64) {
    const ROUNDS: u64 = 48;
    // Шаг меняет индекс записи на каждом уровне и у 4K (512 ГиБ, 1 ГиБ, 2 МиБ), и у 16K
    // (64 ГиБ, 32 МиБ): разные таблицы всех уровней, от корня вниз.
    const STRIDE: u64 = (1 << 39) + (1 << 36) + (1 << 30) + (1 << 25) + (1 << 21) + vm::ALIGN;
    const BASE: u64 = 1 << 40;
    const _: () = assert!(BASE + ROUNDS * STRIDE + vm::ALIGN <= vm::MAP_END);
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    let mo = new_handle(memobj(2 * vm::ALIGN));
    let base = aspace_frames(proc_h);
    t.check("PROCESS_INFO: кадры адресного пространства", mo != 0 && base > 0);
    let (mut grew, mut back, mut data) = (true, true, true);
    for k in 0..ROUNDS {
        let va = BASE + k * STRIDE;
        let lazy = k % 2 == 1;
        let flags = if lazy { rw } else { rw | vm::POPULATE };
        if !ok(aspace_map(proc_h, mo, va, 0, vm::ALIGN, flags)) {
            (grew, back) = (false, false);
            break;
        }
        poke(va, 1, 0x7ab1e5 + k);
        data &= peek(va, 1) == 0x7ab1e5 + k;
        grew &= aspace_frames(proc_h) > base;
        back &= ok(aspace_unmap(proc_h, va, vm::ALIGN)) && aspace_frames(proc_h) == base;
    }
    t.check("таблицы ставятся по кругам отображений", grew && data);
    t.check("снятие возвращает таблицы: кадры процесса как до кругов", back);
    // Две страницы одной таблицы: снятие первой таблиц не трогает, второй — возвращает их.
    let (a, b) = (BASE + ROUNDS * STRIDE, BASE + ROUNDS * STRIDE + vm::ALIGN);
    let both = ok(aspace_map(proc_h, mo, a, 0, vm::ALIGN, rw | vm::POPULATE))
        && ok(aspace_map(proc_h, mo, b, vm::ALIGN, vm::ALIGN, rw | vm::POPULATE));
    let shared = aspace_frames(proc_h);
    poke(b, 0, 0x5_7ab1e);
    let kept = ok(aspace_unmap(proc_h, a, vm::ALIGN))
        && aspace_frames(proc_h) == shared
        && peek(b, 0) == 0x5_7ab1e;
    t.check("снятие соседа общую таблицу не трогает", both && shared > base && kept);
    t.check(
        "снятие последнего в таблице возвращает её",
        ok(aspace_unmap(proc_h, b, vm::ALIGN)) && aspace_frames(proc_h) == base,
    );
    // Снова на месте вынутых таблиц: данные объекта живы.
    let again =
        ok(aspace_map(proc_h, mo, BASE, 0, vm::ALIGN, rw)) && peek(BASE, 1) == 0x7ab1e5 + ROUNDS - 1;
    t.check(
        "повторное отображение после возврата таблиц",
        again && ok(aspace_unmap(proc_h, BASE, vm::ALIGN)) && aspace_frames(proc_h) == base,
    );
    close(mo);
    write(log, "память: таблицы страниц возвращаются при снятии регионов");
}

/// Объект гонки многошаговых операций (AUD-01): номер, смещение и длина хвоста.
static RACE_MO: AtomicU64 = AtomicU64::new(0);
static RACE_TAIL: AtomicU64 = AtomicU64::new(0);
static RACE_LEN: AtomicU64 = AtomicU64::new(0);
static RACE_STOP: AtomicBool = AtomicBool::new(false);
/// Хвост оказался отображён у объекта, уже уменьшенного за него (регион за концом объекта).
static RACE_BEYOND: AtomicU32 = AtomicU32::new(0);
/// Вызовов, дошедших до ядра (поток действительно гонялся).
static RACE_CALLS: AtomicU32 = AtomicU32::new(0);
/// Адрес отображения хвоста в гонке отображения.
const RACE_VA: u64 = vm::MAP_BASE + (23 << 30);

/// Фиксирует хвост объекта в цикле, пока его уменьшают и растят (`MEMOBJ_COMMIT` против
/// `MEMOBJ_RESIZE`).
extern "C" fn race_committer(_: u64) -> ! {
    let (mo, off, len) = (
        RACE_MO.load(Ordering::Acquire),
        RACE_TAIL.load(Ordering::Acquire),
        RACE_LEN.load(Ordering::Acquire),
    );
    while !RACE_STOP.load(Ordering::Acquire) {
        syscall(sys::MEMOBJ_COMMIT, [mo, off, len, 0]);
        RACE_CALLS.fetch_add(1, Ordering::Relaxed);
    }
    exit(0)
}

/// Отображает хвост объекта, трогает его копией ядра (отказ копии не роняет поток) и снимает,
/// пока объект уменьшают: регион не может пережить уменьшение за его конец.
extern "C" fn race_mapper(proc_h: u64) -> ! {
    let (mo, off, len) = (
        RACE_MO.load(Ordering::Acquire),
        RACE_TAIL.load(Ordering::Acquire),
        RACE_LEN.load(Ordering::Acquire),
    );
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    while !RACE_STOP.load(Ordering::Acquire) {
        RACE_CALLS.fetch_add(1, Ordering::Relaxed);
        if !ok(aspace_map(proc_h, mo, RACE_VA, off, len, rw)) {
            continue;
        }
        // Копия ядра из хвоста (страница ставится отказом под блокировкой регионов): значение
        // другое — `WOULD_BLOCK` сразу.
        syscall(sys::WAIT_ADDR, [RACE_VA, 0xdead_beef, 1_000, 0]);
        if call1(sys::MEMOBJ_INFO, mo)[1] < off + len {
            RACE_BEYOND.fetch_add(1, Ordering::Relaxed);
        }
        aspace_unmap(proc_h, RACE_VA, len);
    }
    exit(0)
}

/// Многошаговые операции объекта памяти согласованы с размером (AUD-01): `MEMOBJ_COMMIT`
/// хвоста, идущий на другом ЦП-ядре во время уменьшения, не возвращает в оплату страницы,
/// которые уменьшение уже вернуло (иначе оплачено больше размера, а разбор объекта вычитает
/// `страниц − оплачено` с переполнением), и регион не переживает уменьшение объекта за свой
/// конец. Окно — пометка хвоста под блокировкой индекса: она линейна по хвосту, а билетная
/// блокировка отдаёт индекс ждущему `COMMIT` раньше второго шага уменьшения.
fn memobj_race_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, ctl_h: u64, online: u64, main_core: u64) {
    const ROUNDS: u32 = 48;
    const BIG: u64 = 128 * vm::ALIGN;
    const SMALL: u64 = vm::ALIGN;
    if online < 2 {
        write(log, "память: гонка COMMIT и RESIZE пропущена — одно ЦП-ядро");
        return;
    }
    let other = (main_core + 1) % online;
    let mo = new_handle(memobj(BIG));
    RACE_MO.store(mo, Ordering::Release);
    RACE_TAIL.store(SMALL, Ordering::Release);
    RACE_LEN.store(BIG - SMALL, Ordering::Release);
    let mut consistent = mo != 0;
    for entry in [race_committer as extern "C" fn(u64) -> !, race_mapper] {
        RACE_STOP.store(false, Ordering::Release);
        RACE_CALLS.store(0, Ordering::Relaxed);
        let (th, sc) = spawn_on(proc_h, ctl_h, 9, entry, proc_h, other);
        // Гоняющийся поток уже входит в ядро.
        let t0 = now(clock);
        while RACE_CALLS.load(Ordering::Relaxed) < 4 && now(clock).saturating_sub(t0) < 2_000_000_000 {
            call1(sys::THREAD_YIELD, 0);
        }
        for _ in 0..ROUNDS {
            syscall(sys::MEMOBJ_RESIZE, [mo, SMALL, 0, 0]);
            let [_, size, _, paid] = call1(sys::MEMOBJ_INFO, mo);
            consistent &= paid <= size;
            syscall(sys::MEMOBJ_RESIZE, [mo, BIG, 0, 0]);
            let [_, size, _, paid] = call1(sys::MEMOBJ_INFO, mo);
            consistent &= paid <= size;
        }
        RACE_STOP.store(true, Ordering::Release);
        let stopped = wait_dead(clock, &[th]) && thread_code(th) == 0;
        consistent &= stopped && RACE_CALLS.load(Ordering::Relaxed) > 0;
        // Гоняющийся поток остановлен: рост до прежнего размера проходит, и оплачен ровно размер.
        let grown = ok(syscall(sys::MEMOBJ_RESIZE, [mo, BIG, 0, 0]));
        let [_, size, _, paid] = call1(sys::MEMOBJ_INFO, mo);
        consistent &= grown && size == BIG && paid == BIG;
        close(th);
        close(sc);
    }
    t.check(
        "гонка MEMOBJ_COMMIT и MEMOBJ_RESIZE на двух ЦП-ядрах: оплачено не больше размера (AUD-01)",
        consistent,
    );
    t.check(
        "гонка ASPACE_MAP и уменьшения: регион не переживает уменьшение объекта за свой конец (AUD-01)",
        RACE_BEYOND.load(Ordering::Relaxed) == 0,
    );
    // Разбор объекта сверяет деньги по индексу (переполнения `страниц − оплачено` нет).
    close(mo);
    write(log, "память: COMMIT, RESIZE и отображения согласованы с размером объекта");
}

/// Метка echo: ждать на своём слове со сроком x1 нс; x1 ответа — статус (AUD-06).
const LABEL_WAIT: u32 = 0xffff_0007;
/// Метка echo: писать в журнал до отказа бюджета (ADR 059); ответ — принято вызовов, статус
/// первого отказа, отказов, статус записи итога.
const LABEL_FLOOD: u32 = 0xffff_0008;
/// Метка echo: одна строка журнала во всю длину сырым `DEBUG_WRITE`; x1 ответа — статус.
const LABEL_LOG_ONCE: u32 = 0xffff_0009;

/// Журнал программ — с пределом и бюджетом (Н3, ADR 059). Вызов — до `DEBUG_WRITE_MAX` байт, и
/// строка из него после экранирования — тоже: длиннее — начало по знакам (x1). Бюджет — свой у
/// каждого процесса: echo пишет до отказа — `WOULD_BLOCK` после запаса (принято не меньше запаса
/// и не больше запаса с пополнением за время проверки, повторы отказа бюджета не возвращают),
/// `aid_sys::write` дожидается пополнения, а журнал init тем временем пишется сразу. Что отказ
/// ничего не вывел, сверяет aidctl (события `@flood` и `@budget`, `AID-RUN-0009`).
fn log_budget_test(t: &mut Checks, log: u64, clock: u64, ctl_h: u64, pkg: u64, main_core: u64) {
    use aid_abi::{DEBUG_WRITE_MAX, log as budget};
    let put = |b: &[u8]| syscall(sys::DEBUG_WRITE, [log, b.as_ptr() as u64, b.len() as u64, 0]);
    let big = [b'x'; DEBUG_WRITE_MAX + 1];
    // ESC — `\u{1b}`, 6 байт: 85 ESC и «жж» — 510 + 2 байта строки, второе «ж» — уже за пределом.
    let mut esc = [0x1b_u8; 89];
    esc[85..].copy_from_slice("жж".as_bytes());
    let [st, took, _, _] = put(&esc);
    t.check(
        "DEBUG_WRITE: до 512 байт; строка длиннее 512 после экранирования — начало по знакам (x1)",
        failed_with(put(&big), Error::InvalidArgs) && st == 0 && took == 87,
    );
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let (child, th, sc) = spawn_echo_process(pkg, ctl_h, ep, log, main_core);
    let t0 = now(clock);
    let r = ipc(sys::IPC_CALL, ep, LABEL_FLOOD, 0, [0; 7]);
    let elapsed = now(clock).saturating_sub(t0);
    let mine = ok(put("init: бюджет журнала echo не трогает бюджета init".as_bytes()));
    // Вызов echo — две строки: `[echo] ` + 512 + `\n` и `@aid:user name=echo text="` + 512 + `"\n`.
    const COST: u64 = 520 + 540;
    let refill = elapsed.saturating_mul(budget::RATE) / 1_000_000_000;
    let [accepted, first, refusals, done] = [r.w[0], r.w[1], r.w[2], r.w[3]];
    // Отказ — когда кончился хоть один запас: байты (быстрая консоль) или доля консоли (медленная:
    // UART платы, кадровый буфер под эмуляцией — тогда флуд печатался не меньше запаса времени).
    t.check(
        "DEBUG_WRITE: бюджет процесса — 32 КиБ и 1 с консоли, сверх — WOULD_BLOCK; aid_sys::write дожидается; у init бюджет свой",
        r.status == 0
            && first as i64 == Error::WouldBlock.status()
            && refusals == 8
            && (accepted * COST + COST >= budget::BURST || elapsed >= budget::CONSOLE_BURST_NS)
            && accepted * COST <= budget::BURST + refill + COST
            && done == 0
            && mine,
    );
    let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &["журнал: echo принято ", decimal(accepted, &mut a), " вызовов за ", decimal(elapsed / 1_000_000, &mut b), " мс"],
    );
    ipc(sys::IPC_CALL, ep, LABEL_STOP, 0, [0; 7]);
    t.check("бюджет журнала: echo завершился", child != 0 && process_code(clock, child, th) == Some(0));
    for h in [child, th, sc] {
        close(h);
    }
    // Бюджет — у процесса, не у слота: новый echo займёт слот прежнего (слоты занимаются с младшего
    // свободного), чей бюджет исчерпан итогом, и пишет сразу — `take_slot` сбрасывает `log_tat`.
    let (child, th, sc) = spawn_echo_process(pkg, ctl_h, ep, log, main_core);
    let once = ipc(sys::IPC_CALL, ep, LABEL_LOG_ONCE, 0, [0; 7]);
    ipc(sys::IPC_CALL, ep, LABEL_STOP, 0, [0; 7]);
    t.check(
        "DEBUG_WRITE: бюджет у процесса, а не у слота — новый процесс пишет сразу",
        child != 0
            && once.status == 0
            && once.w[0] == 0
            && process_code(clock, child, th) == Some(0),
    );
    for h in [child, th, sc, ep] {
        close(h);
    }
}

/// Записи таймеров программ в очереди ЦП-ядра делятся между процессами (AUD-06): init на своём
/// ЦП-ядре ставит в кольцо сотню заявок сна по 10 с — сколько взведётся, — и сосед-процесс
/// (echo на том же ЦП-ядре) всё равно взводит срок ожидания: его `WAIT_ADDR` со сроком
/// кончается `TIMED_OUT`, а не `NO_RESOURCES`. Одному процессу — не все пользовательские записи.
fn timer_share_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, ctl_h: u64, pkg: u64, main_core: u64) {
    // Ждущих заявок в кольце не больше 64 — два кольца по 64 сна: больше пользовательских
    // записей очереди ЦП-ядра (96).
    const VA: [u64; 2] = [vm::MAP_BASE + (26 << 30), vm::MAP_BASE + (27 << 30)];
    const ENTRIES: u32 = 64;
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let (child, th, sc) = spawn_echo_process(pkg, ctl_h, ep, log, main_core);
    // Сервер встал ждать вызовов (первый круг — без сна).
    let alive = child != 0 && ipc(sys::IPC_CALL, ep, 1, 1, [1, 0, 0, 0, 0, 0, 0]).status == 0;
    let (mut rings, mut entered, mut refused) = ([None, None], true, 0u64);
    for (k, &va) in VA.iter().enumerate() {
        let Some((rh, mo, mut r)) = ring_at(proc_h, va, ENTRIES) else {
            entered = false;
            continue;
        };
        for i in 0..u64::from(ENTRIES) {
            r.push(&sqe(sys::CLOCK_SLEEP, 0, 0x7100 + i, [clock, 10_000_000_000, 0, 0, 0, 0]));
        }
        entered &= ok(r.enter(ENTRIES, 0, 0));
        while let Some(c) = r.pop() {
            if i64::from(c.status) == Error::NoResources.status() {
                refused += 1;
            }
        }
        rings[k] = Some((rh, mo));
    }
    let armed = 2 * u64::from(ENTRIES) - refused;
    let w = ipc(sys::IPC_CALL, ep, LABEL_WAIT, 1, [2_000_000, 0, 0, 0, 0, 0, 0]);
    let neighbour = w.status == 0 && w.w[0] as i64 == Error::TimedOut.status();
    t.check(
        "таймеры программ: процесс не занимает всех записей очереди ЦП-ядра, сосед взводит срок (AUD-06)",
        alive && entered && refused > 0 && neighbour,
    );
    let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &["@timers armed=", decimal(armed, &mut a), " neighbour=", decimal(w.w[0], &mut b)],
    );
    for (k, ring) in rings.iter().enumerate() {
        if let Some((rh, mo)) = *ring {
            ring_drop(proc_h, VA[k], ENTRIES, rh, mo);
        }
    }
    ipc(sys::IPC_CALL, ep, LABEL_STOP, 0, [0; 7]);
    let stopped = child != 0 && process_code(clock, child, th) == Some(0);
    t.check("доля таймеров: echo завершился", stopped);
    for h in [child, th, sc, ep] {
        close(h);
    }
}

/// Замер ожидания блокировки регионов (AUD-03): этап (0 — не мерить), наибольшее ожидание на
/// этапе, нс, останов и счёт замеров.
static LAT_PHASE: AtomicU32 = AtomicU32::new(0);
static LAT_MAX: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
/// Вызовов пробника, начатых на этапе: замер этапа действителен, только если пробник его застал.
static LAT_N: [AtomicU32; 5] = [const { AtomicU32::new(0) }; 5];
static LAT_STOP: AtomicBool = AtomicBool::new(false);
static LAT_CALLS: AtomicU32 = AtomicU32::new(0);
static LAT_WORD: AtomicU32 = AtomicU32::new(0);
/// Регион, страницы которого поток замера трогает копией ядра, пока его снимают (0 — нет), и
/// его размер.
static LAT_TOUCH: AtomicU64 = AtomicU64::new(0);
static LAT_TOUCH_LEN: AtomicU64 = AtomicU64::new(0);

/// Копия ядра из своей памяти в цикле (`WAIT_ADDR` со значением мимо — сразу `WOULD_BLOCK`):
/// каждая берёт блокировку регионов init, так что её время — ожидание этой блокировки. Между
/// замерами — копия ядра из страницы снимаемого региона (вразброс): отказ страницы там, где
/// снятие уже прошло, не должен поставить её снова.
extern "C" fn lat_prober(clock: u64) -> ! {
    let mut k = 0u64;
    while !LAT_STOP.load(Ordering::Acquire) {
        let phase = LAT_PHASE.load(Ordering::Acquire) as usize;
        if phase != 0 {
            LAT_N[phase].fetch_add(1, Ordering::Relaxed);
        }
        let t0 = now(clock);
        wait_addr(&LAT_WORD, 1, 1_000);
        let dt = now(clock).saturating_sub(t0);
        // Ожидание — этапу, на котором вызов начат: заблокированный на весь этап кончается уже
        // после него, и отбросить его (как раньше — по смене этапа) значило пропустить регрессию.
        if phase != 0 {
            LAT_MAX[phase].fetch_max(dt, Ordering::Relaxed);
        }
        let base = LAT_TOUCH.load(Ordering::Acquire);
        if base != 0 {
            let pages = LAT_TOUCH_LEN.load(Ordering::Relaxed) / vm::ALIGN;
            k = k.wrapping_add(7919);
            syscall(sys::WAIT_ADDR, [base + (k % pages) * vm::ALIGN, 0xdead_beef, 1_000, 0]);
        }
        LAT_CALLS.fetch_add(1, Ordering::Relaxed);
    }
    exit(0)
}

/// Ни одна страница `[base, base + len)` не отображена: копия ядра — `WOULD_FAULT` (шаг —
/// `vm::ALIGN`, страница и её соседи по отказу).
fn none_mapped(base: u64, len: u64) -> bool {
    (0..len / vm::ALIGN).all(|i| {
        failed_with(
            syscall(sys::WAIT_ADDR, [base + i * vm::ALIGN, 0xdead_beef, 1_000, 0]),
            Error::WouldFault,
        )
    })
}

/// Работа под блокировкой регионов ограничена постоянной, а не размером региона (AUD-03):
/// пока init отображает большой объект с `POPULATE`, меняет права, снимает населённый регион и
/// возвращает память, отображённую вторым регионом, поток на другом ЦП-ядре берёт ту же
/// блокировку в цикле. Его наибольшее ожидание на этапе — доля этапа (порции с отпусканием
/// блокировки), а не весь этап (одно взятие на весь регион; в TCG на сотнях МиБ — паника
/// «взаимоблокировка?» через 2 с).
fn regions_latency_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, ctl_h: u64, online: u64, main_core: u64) {
    if online < 2 {
        return;
    }
    // Порог — по реальному времени: под TCG пауза хоста достаётся тому, кто ждёт блокировку (в
    // матрице 2026-11-13 — 146 мс при обычных ≤ 10 мс). Регрессия (одно взятие на весь регион)
    // воспроизводится каждый раз, пауза хоста — нет: до `TIMING_TRIES` повторов, а сам вызов
    // (этапы, остановка пробника, пустой снятый регион) обязан удаваться в каждом.
    let (mut works, mut bounded, mut cleared) = (true, false, true);
    for _ in 0..TIMING_TRIES {
        let (w, b, c) = regions_latency_round(log, clock, proc_h, ctl_h, online, main_core);
        works &= w;
        cleared &= c;
        bounded = b;
        if b || !w {
            break;
        }
    }
    t.check(
        "блокировка регионов: POPULATE, смена прав, снятие и возврат памяти большого региона — порциями, ожидание — доля этапа (AUD-03)",
        works && bounded,
    );
    t.check(
        "снятие и возврат памяти порциями: отказ страницы за курсором снятия её не возвращает (AUD-03)",
        cleared,
    );
}

/// Один прогон `regions_latency_test`: (этапы удались и пробник остановлен, ожидание — доля
/// каждого этапа, снятые регионы пусты); строка `@regions` — в журнал.
fn regions_latency_round(log: u64, clock: u64, proc_h: u64, ctl_h: u64, online: u64, main_core: u64) -> (bool, bool, bool) {
    const BIG: u64 = 64 << 20;
    const A: u64 = vm::MAP_BASE + (24 << 30);
    const B: u64 = vm::MAP_BASE + (25 << 30);
    let (rw, r) = (vm::PROT_READ | vm::PROT_WRITE, vm::PROT_READ);
    let mo = new_handle(memobj(BIG));
    LAT_STOP.store(false, Ordering::Release);
    LAT_CALLS.store(0, Ordering::Relaxed);
    for m in &LAT_MAX {
        m.store(0, Ordering::Relaxed);
    }
    for n in &LAT_N {
        n.store(0, Ordering::Relaxed);
    }
    let (th, sc) = spawn_on(proc_h, ctl_h, 9, lat_prober, clock, (main_core + 1) % online);
    let t0 = now(clock);
    while LAT_CALLS.load(Ordering::Relaxed) < 4 && now(clock).saturating_sub(t0) < 2_000_000_000 {
        call1(sys::THREAD_YIELD, 0);
    }
    let mut took = [0u64; 5];
    let mut done = [false; 5];
    // Этапы 3 и 4 — с копиями ядра из снимаемого региона: после этапа в нём не отображено ни
    // одной страницы (отказ страницы за курсором снятия её не вернул).
    let steps: [(&dyn Fn() -> bool, u64); 4] = [
        (&|| ok(aspace_map(proc_h, mo, A, 0, BIG, rw | vm::POPULATE)), 0),
        (&|| ok(aspace_protect(proc_h, A, BIG, r)), 0),
        (&|| ok(aspace_unmap(proc_h, A, BIG)), A),
        (&|| ok(syscall(sys::MEMOBJ_DECOMMIT, [mo, 0, BIG, 0])), B),
    ];
    let mut cleared = true;
    for (i, (step, touch)) in steps.iter().enumerate() {
        let phase = i + 1;
        if phase == 3 {
            done[0] = ok(aspace_map(proc_h, mo, B, 0, BIG, r | vm::POPULATE));
        }
        LAT_TOUCH_LEN.store(BIG, Ordering::Relaxed);
        LAT_TOUCH.store(*touch, Ordering::Release);
        LAT_PHASE.store(phase as u32, Ordering::Release);
        let t0 = now(clock);
        done[phase] = step();
        took[phase] = now(clock).saturating_sub(t0);
        LAT_PHASE.store(0, Ordering::Release);
        LAT_TOUCH.store(0, Ordering::Release);
        if *touch != 0 {
            cleared &= none_mapped(*touch, BIG);
        }
    }
    LAT_STOP.store(true, Ordering::Release);
    let stopped = wait_dead(clock, &[th]);
    // Ожидание — не больше четверти этапа (порция — доли процента этапа); этап короче 40 мс —
    // мерить нечего (быстрое железо), он и так не держит блокировку долго. Замер действителен,
    // если пробник начал на этапе хотя бы два вызова (хост мог не дать ему ЦП-ядро): иначе этот
    // прогон не в счёт.
    let bounded = (1..5).all(|p| {
        let (waited, calls) = (LAT_MAX[p].load(Ordering::Relaxed), LAT_N[p].load(Ordering::Relaxed));
        took[p] < 40_000_000 || (calls >= 2 && waited < took[p] / 4)
    });
    let works = mo != 0 && done.iter().all(|&d| d) && stopped;
    let mut parts = [[0u8; 20]; 8];
    let [a, b, c, d, e, f, g, h] = &mut parts;
    write_parts(
        log,
        &[
            "@regions populate_ms=", decimal(took[1] / 1_000_000, a),
            " wait_ms=", decimal(LAT_MAX[1].load(Ordering::Relaxed) / 1_000_000, b),
            " protect_ms=", decimal(took[2] / 1_000_000, c),
            " wait_ms=", decimal(LAT_MAX[2].load(Ordering::Relaxed) / 1_000_000, d),
            " unmap_ms=", decimal(took[3] / 1_000_000, e),
            " wait_ms=", decimal(LAT_MAX[3].load(Ordering::Relaxed) / 1_000_000, f),
            " decommit_ms=", decimal(took[4] / 1_000_000, g),
            " wait_ms=", decimal(LAT_MAX[4].load(Ordering::Relaxed) / 1_000_000, h),
        ],
    );
    let mut n = [[0u8; 20]; 4];
    let [n1, n2, n3, n4] = &mut n;
    let calls = |p: usize| u64::from(LAT_N[p].load(Ordering::Relaxed));
    write_parts(
        log,
        &[
            "@regions-calls populate=", decimal(calls(1), n1),
            " protect=", decimal(calls(2), n2),
            " unmap=", decimal(calls(3), n3),
            " decommit=", decimal(calls(4), n4),
        ],
    );
    aspace_unmap(proc_h, B, BIG);
    for h in [th, sc, mo] {
        close(h);
    }
    (works, bounded, cleared)
}

/// Дескриптор процесса, который закроет поток гонки `DECOMMIT` (AUD-02), и сигнал «вызов идёт».
static RETIRE_PROC: AtomicU64 = AtomicU64::new(0);
static RETIRE_GO: AtomicBool = AtomicBool::new(false);

/// Ждёт, пока init войдёт в `DECOMMIT` с заказанной паузой, и закрывает последний дескриптор
/// процесса, у которого тот снимает отображения: процесс (без потоков) разбирается посреди
/// паузы — в конце этого вызова.
extern "C" fn retire_closer(clock: u64) -> ! {
    while !RETIRE_GO.load(Ordering::Acquire) {
        call1(sys::THREAD_YIELD, 0);
    }
    sleep_ns(clock, aid_abi::decommit_fault::PAUSE_MS * 1_000_000 / 6);
    exit(u64::from(!ok(close(RETIRE_PROC.load(Ordering::Acquire)))))
}

/// Таблицы чужого процесса, вынутые `DECOMMIT`, возвращаются пулу этого процесса и списываются
/// с его кадров, даже если он разобрался посреди вызова (AUD-02): `MEMOBJ_DECOMMIT` с
/// заказанной паузой (отладочное ядро) снимает отображения у процесса без потоков, а второй
/// поток init закрывает его последний дескриптор. Пул процесса после разбора пуст: ни таблицы
/// за ним не осталось, ни чужих денег.
fn retire_race_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, ctl_h: u64, online: u64, main_core: u64) {
    if online < 2 {
        return;
    }
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    let cp = new_handle(pool_create(pool(), CHILD_LIMIT, 0, &CHILD_QUOTA));
    let view = new_handle(dup(cp, rights::INSPECT));
    let name = b"retire";
    let child = new_handle(syscall(
        sys::PROCESS_CREATE,
        [cp, name.as_ptr() as u64, name.len() as u64, 0],
    ));
    let mo = new_handle(memobj(vm::ALIGN));
    // Отображение далеко от корня — таблицы всех уровней, все с пула потомка.
    let mapped = ok(aspace_map(child, mo, 1 << 40, 0, vm::ALIGN, rw | vm::POPULATE));
    let with_tables = pool_used(view);
    RETIRE_PROC.store(child, Ordering::Release);
    RETIRE_GO.store(false, Ordering::Release);
    let (th, sc) = spawn_on(proc_h, ctl_h, 9, retire_closer, clock, (main_core + 1) % online);
    RETIRE_GO.store(true, Ordering::Release);
    let mut dec = syscall(sys::MEMOBJ_DECOMMIT, [mo, 0, vm::ALIGN, aid_abi::decommit_fault::PAUSE]);
    // Release-ядро паузу не заказывает (`NOT_SUPPORTED`): тот же возврат без окна.
    if failed_with(dec, Error::NotSupported) {
        dec = syscall(sys::MEMOBJ_DECOMMIT, [mo, 0, vm::ALIGN, 0]);
    }
    let closed = wait_dead(clock, &[th]) && thread_code(th) == 0;
    // Разбор потомка шёл в конце вызова потока; деньги — к сведениям пула.
    let back = pool_used(view);
    t.check(
        "DECOMMIT у процесса, разобранного посреди вызова: его таблицы — его пулу, пул пуст (AUD-02)",
        cp != 0 && child != 0 && mapped && with_tables > 0 && ok(dec) && closed && back == 0,
    );
    if back != 0 {
        let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
        write_parts(log, &["@retire used_before=", decimal(with_tables, &mut a), " used_after=", decimal(back, &mut b)]);
    }
    for h in [th, sc, mo, view, cp] {
        close(h);
    }
}

/// Цена объекта памяти `size` байт при грануле `g`, байт (ADR 057): страницы и узлы индекса —
/// полного радикс-дерева по `g / 8` записей в узле (на уровне `l` — ⌈страниц / E^l⌉ узлов).
fn memobj_price(size: u64, g: u64) -> u64 {
    let (pages, e) = (size / g, g / 8);
    let (mut n, mut nodes) = (pages, 0);
    loop {
        n = n.div_ceil(e);
        nodes += n;
        if n <= 1 {
            break;
        }
    }
    (pages + nodes) * g
}

/// Квоты дочернего пула: `n` объектов памяти и `pools` дочерних пулов.
fn quota_of(memobjs: u32, pools: u32) -> [u32; aid_abi::pool::KINDS] {
    let mut q = [0; aid_abi::pool::KINDS];
    q[aid_abi::pool::MEMOBJ] = memobjs;
    q[aid_abi::pool::POOL] = pools;
    q
}

fn memobj_in(p: u64, size: u64) -> [u64; 4] {
    syscall(sys::MEMOBJ_CREATE, [p, size, 0, 0])
}

/// Занято квоты объектов памяти пула.
fn memobjs_of(p: u64) -> u64 {
    pool_info(p, 1 + aid_abi::pool::MEMOBJ as u64)[2]
}

/// Пулы памяти (7.2, 7.3, ADR 057): объект памяти — только с capability пула и с фиксацией при
/// создании; дочерний пул вырезан из родителя; жёсткий лимит — `NO_MEMORY` ровно на границе;
/// освобождение возвращает деньги; квота объектов; мягкий лимит — пакет давления; возврат и
/// повторная фиксация памяти, смена размера; объект больше прежних 2/32 МиБ; процесс и его
/// таблицы — с пула; пожиратель упирается в свой лимит, а система продолжает работать.
fn pool_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, pkg: u64, g: u64) {
    let root = pool();
    let price = |size: u64| memobj_price(size, g);
    let (rw, a) = (vm::PROT_READ | vm::PROT_WRITE, vm::ALIGN);
    let weak = new_handle(dup(root, rights::INSPECT));
    t.check(
        "MEMOBJ_CREATE без capability пула — отказ: дескриптор, тип, право ALLOC, флаги",
        root != 0
            && failed_with(memobj_in(0, a), Error::InvalidHandle)
            && failed_with(memobj_in(log, a), Error::WrongType)
            && failed_with(memobj_in(weak, a), Error::AccessDenied)
            && failed_with(syscall(sys::MEMOBJ_CREATE, [root, a, 1, 0]), Error::InvalidArgs),
    );

    // Дочерний пул вырезан из родителя: его лимит и квоты — сразу траты родителя.
    let lim = 3 * price(a);
    let before = pool_used(root);
    let c = new_handle(pool_create(root, lim, 0, &quota_of(8, 2)));
    t.check(
        "POOL_CREATE: лимит и квоты вырезаны у родителя",
        c != 0
            && pool_used(root) == before + lim
            && pool_info(c, 0) == [0, lim, 0, 0]
            && pool_info(c, 1 + aid_abi::pool::MEMOBJ as u64) == [0, 8, 0, 0]
            && memobjs_of(root) >= 8,
    );
    // Жёсткий лимит: третий объект умещается ровно, больший и четвёртый — NO_MEMORY без
    // частичных изменений.
    let m1 = new_handle(memobj_in(c, a));
    let m2 = new_handle(memobj_in(c, a));
    let two = pool_used(c);
    let big_refused = failed_with(memobj_in(c, 2 * a), Error::NoMemory)
        && pool_used(c) == two
        && memobjs_of(c) == 2;
    let m3 = new_handle(memobj_in(c, a));
    let full = pool_used(c) == lim;
    let over = failed_with(memobj_in(c, a), Error::NoMemory) && pool_used(c) == lim;
    t.check(
        "жёсткий лимит: цена объекта — страницы и узлы индекса, NO_MEMORY ровно на границе, без частичных изменений",
        m1 != 0 && m2 != 0 && two == 2 * price(a) && big_refused && m3 != 0 && full && over,
    );
    for h in [m1, m2, m3] {
        close(h);
    }
    t.check(
        "освобождение возвращает деньги и квоту (до и после — равны)",
        pool_used(c) == 0 && memobjs_of(c) == 0,
    );
    // Квота объектов.
    let qp = new_handle(pool_create(root, 8 * price(a), 0, &quota_of(2, 0)));
    let (o1, o2) = (new_handle(memobj_in(qp, a)), new_handle(memobj_in(qp, a)));
    let third = failed_with(memobj_in(qp, a), Error::NoResources);
    close(o1);
    let o3 = new_handle(memobj_in(qp, a));
    t.check(
        "квота объектов пула: сверх квоты — NO_RESOURCES, после закрытия — снова можно",
        qp != 0 && o1 != 0 && o2 != 0 && third && o3 != 0,
    );
    for h in [o2, o3, qp] {
        close(h);
    }
    // Дочерний не больше свободного у родителя.
    let refused = failed_with(pool_create(c, lim + g, 0, &[]), Error::NoMemory)
        && failed_with(pool_create(c, g, 0, &quota_of(9, 0)), Error::NoResources)
        && failed_with(pool_create(c, g, 2 * g, &[]), Error::InvalidArgs)
        && failed_with(pool_create(weak, g, 0, &[]), Error::AccessDenied)
        && pool_used(c) == 0;
    let gc = new_handle(pool_create(c, lim, 0, &[]));
    let all = gc != 0 && pool_used(c) == lim;
    close(gc);
    t.check(
        "дочерний пул не больше свободного у родителя (деньги, квоты); разбор возвращает деньги родителю",
        refused && all && pool_used(c) == 0,
    );
    close(c);
    t.check("разобранный пул вернул корню лимит", pool_used(root) == before);

    // Жизнь пула: закрытый дескриптор не разбирает пул, пока им пользуются объект или
    // процесс, — его лимит не возвращается родителю раньше, чем ушёл последний пользователь.
    let lp = new_handle(pool_create(root, lim, 0, &quota_of(2, 0)));
    let lm = new_handle(memobj_in(lp, a));
    close(lp);
    let held_by_obj = pool_used(root) == before + lim && call1(sys::MEMOBJ_INFO, lm)[1] == a;
    close(lm);
    let freed_obj = pool_used(root) == before;
    let mut q = quota_of(0, 0);
    q[aid_abi::pool::PROCESS] = 1;
    let pp = new_handle(pool_create(root, lim, 0, &q));
    let pname = b"pooled2";
    let pproc = new_handle(syscall(
        sys::PROCESS_CREATE,
        [pp, pname.as_ptr() as u64, pname.len() as u64, 0],
    ));
    close(pp);
    let held_by_proc = pool_used(root) == before + lim && aspace_frames(pproc) >= 1;
    close(pproc);
    t.check(
        "пул живёт, пока им пользуются: закрытый дескриптор не возвращает лимит родителю, пока жив объект или процесс пула; с последним — возвращает",
        lp != 0
            && lm != 0
            && held_by_obj
            && freed_obj
            && pp != 0
            && pproc != 0
            && held_by_proc
            && pool_used(root) == before,
    );

    // Мягкий лимит: пакет давления порту — при переходе выше, не раньше.
    let sp = new_handle(pool_create(root, 4 * price(a), 2 * price(a), &quota_of(4, 0)));
    let port_h = new_handle(call1(sys::PORT_CREATE, 0));
    let bound = ok(syscall(sys::PORT_BIND, [port_h, sp, 0x57, 0]));
    let s1 = new_handle(memobj_in(sp, a));
    let s2 = new_handle(memobj_in(sp, a));
    let quiet = port_wait(port_h, 2_000_000).0 == Error::TimedOut.status();
    let s3 = new_handle(memobj_in(sp, a));
    let (st, key, signals, _, value) = port_wait(port_h, 1_000_000_000);
    t.check(
        "мягкий лимит: пакет давления — при переходе выше (не на нём), значение — занятое, КиБ",
        sp != 0
            && bound
            && s1 != 0
            && s2 != 0
            && quiet
            && s3 != 0
            && st == 0
            && key == 0x57
            && signals & port::PRESSURE != 0
            && u64::from(value) == 3 * price(a) / 1024,
    );
    for h in [s1, s2, s3, port_h, sp] {
        close(h);
    }
    // Цель давления не держит порт: порт, созданный процессом пула (его квота держит пул), а
    // пул — порт, — был бы цикл; закрытый порт разбирается (квота портов вернулась).
    let ports = pool_info(root, 1 + aid_abi::pool::PORT as u64)[2];
    let own_port = new_handle(call1(sys::PORT_CREATE, 0));
    let bound_own = ok(syscall(sys::PORT_BIND, [own_port, root, 0x58, 0]));
    let counted = pool_info(root, 1 + aid_abi::pool::PORT as u64)[2] == ports + 1;
    close(own_port);
    t.check(
        "цель давления пула не держит порт его же квоты: закрытый порт разобран",
        own_port != 0
            && bound_own
            && counted
            && pool_info(root, 1 + aid_abi::pool::PORT as u64)[2] == ports,
    );

    // Возврат памяти и повторная фиксация.
    let va = vm::MAP_BASE + (24 << 30);
    let d = new_handle(memobj(4 * a));
    let mapped = ok(aspace_map(proc_h, d, va, 0, 4 * a, rw));
    // Каждая страница каждого куска — с кадром.
    for i in 0..4 {
        for p in 0..a / g {
            poke(va + i * a + p * g, 0, 0xd0 + i);
        }
    }
    let used0 = pool_used(root);
    let i0 = call1(sys::MEMOBJ_INFO, d);
    let dec = ok(syscall(sys::MEMOBJ_DECOMMIT, [d, a, a, 0]));
    let i1 = call1(sys::MEMOBJ_INFO, d);
    let gone = failed_with(
        syscall(sys::DEBUG_WRITE, [log, va + a, 8, 0]),
        Error::WouldFault,
    );
    let neighbours = peek(va, 0) == 0xd0 && peek(va + 2 * a, 0) == 0xd2 && peek(va + 3 * a, 0) == 0xd3;
    let again = ok(syscall(sys::MEMOBJ_DECOMMIT, [d, a, a, 0])) && pool_used(root) == used0 - a;
    t.check(
        "MEMOBJ_DECOMMIT: кадры и деньги вернулись, отображение снято (копия ядра — WOULD_FAULT), соседи целы, повтор — без изменений",
        d != 0
            && mapped
            && dec
            && i0[3] == 4 * a
            && i1[3] == 3 * a
            && i0[2] == 4 * a
            && i1[2] == 3 * a
            && gone
            && neighbours
            && again,
    );
    let recommit = ok(syscall(sys::MEMOBJ_COMMIT, [d, a, a, 0]));
    let zero = peek(va + a, 0) == 0;
    poke(va + a, 0, 0xd1);
    t.check(
        "MEMOBJ_COMMIT: снова оплачено, страница нулевая и записываемая",
        recommit && pool_used(root) == used0 && zero && peek(va + a, 0) == 0xd1,
    );
    let ro = new_handle(dup(d, rights::READ | rights::MAP | rights::INSPECT));
    t.check(
        "возврат и смена размера — только с MANAGE; диапазон — кратно 64 КиБ и внутри",
        failed_with(syscall(sys::MEMOBJ_DECOMMIT, [ro, 0, a, 0]), Error::AccessDenied)
            && failed_with(syscall(sys::MEMOBJ_RESIZE, [ro, a, 0, 0]), Error::AccessDenied)
            && failed_with(syscall(sys::MEMOBJ_DECOMMIT, [d, 4096, a, 0]), Error::InvalidArgs)
            && failed_with(syscall(sys::MEMOBJ_DECOMMIT, [d, 3 * a, 2 * a, 0]), Error::OutOfRange)
            && failed_with(syscall(sys::MEMOBJ_COMMIT, [d, 0, 0, 0]), Error::InvalidArgs),
    );
    close(ro);
    // Смена размера: рост оплачивается, отображённый хвост не отрезается, отрезанный — деньги.
    // (Снятие отображения возвращает и таблицы init — меряем после него.)
    let u = pool_used(root);
    let grown = syscall(sys::MEMOBJ_RESIZE, [d, 8 * a, 0, 0]);
    let grew = ok(grown) && grown[1] == 8 * a && pool_used(root) == u - price(4 * a) + price(8 * a);
    let busy = failed_with(syscall(sys::MEMOBJ_RESIZE, [d, 2 * a, 0, 0]), Error::BadState);
    aspace_unmap(proc_h, va, 4 * a);
    let u = pool_used(root);
    let shrunk = syscall(sys::MEMOBJ_RESIZE, [d, 2 * a, 0, 0]);
    t.check(
        "MEMOBJ_RESIZE: рост оплачен, отображённый хвост — BAD_STATE, уменьшение вернуло деньги",
        grew
            && busy
            && ok(shrunk)
            && shrunk[1] == 2 * a
            && call1(sys::MEMOBJ_INFO, d)[1] == 2 * a
            && pool_used(root) == u - price(8 * a) + price(2 * a),
    );
    let u = pool_used(root);
    close(d);
    t.check("закрытие объекта вернуло всё", pool_used(root) == u - price(2 * a));
    // Закреплённый объект (память кольца) память не возвращает.
    let rm = new_handle(memobj(a));
    let ring_h = new_handle(syscall(sys::RING_CREATE, [rm, 4, 0, 0]));
    t.check(
        "память кольца закреплена: MEMOBJ_DECOMMIT и уменьшение — BAD_STATE",
        rm != 0
            && ring_h != 0
            && failed_with(syscall(sys::MEMOBJ_DECOMMIT, [rm, 0, a, 0]), Error::BadState),
    );
    close(ring_h);
    close(rm);

    // Большой объект — больше прежнего предела (2 МиБ при 4K, 32 МиБ при 16K): индекс в
    // несколько уровней.
    let size = 48u64 << 20;
    let used1 = pool_used(root);
    let b = new_handle(memobj(size));
    let paid = pool_used(root) == used1 + price(size);
    let bva = vm::MAP_BASE + (26 << 30);
    let bmap = ok(aspace_map(proc_h, b, bva, 0, size, rw));
    let marks = [0, size / 2, size - g];
    for (i, &off) in marks.iter().enumerate() {
        poke(bva + off, 0, 0xb16 + i as u64);
    }
    let read = marks
        .iter()
        .enumerate()
        .all(|(i, &off)| peek(bva + off, 0) == 0xb16 + i as u64);
    let info = call1(sys::MEMOBJ_INFO, b);
    let tail = ok(syscall(sys::MEMOBJ_DECOMMIT, [b, size - a, a, 0]))
        && call1(sys::MEMOBJ_INFO, b)[2] == 2 * g;
    aspace_unmap(proc_h, bva, size);
    close(b);
    t.check(
        "объект 48 МиБ (больше прежних 2/32 МиБ): оплачен по цене индекса, страницы — по обращению, возврат хвоста; закрытие вернуло деньги",
        b != 0
            && paid
            && bmap
            && read
            && info[1] == size
            && info[2] == 3 * g
            && tail
            && pool_used(root) == used1,
    );

    // Процесс — с пула: таблицы страниц тоже, с жёстким лимитом.
    let tp = new_handle(pool_create(root, g, 0, &[1]));
    let name = b"pooled";
    let tproc = new_handle(syscall(
        sys::PROCESS_CREATE,
        [tp, name.as_ptr() as u64, name.len() as u64, 0],
    ));
    let one = pool_used(tp) == g;
    let mo = new_handle(memobj(a));
    let tables = failed_with(
        aspace_map(tproc, mo, vm::MAP_BASE, 0, a, rw | vm::POPULATE),
        Error::NoMemory,
    ) && pool_used(tp) == g
        && aspace_frames(tproc) == 1;
    close(mo);
    close(tproc);
    t.check(
        "PROCESS_CREATE по пулу: корень таблиц — с пула; таблицы сверх лимита — NO_MEMORY без частичных изменений",
        tp != 0 && tproc != 0 && one && tables,
    );
    let tp_dup = new_handle(dup(tp, rights::INSPECT));
    close(tp);
    t.check(
        "процесс разобран — деньги пула вернулись; PROCESS_CREATE и PROCESS_SPAWN без пула — отказ",
        tp_dup != 0
            && pool_used(tp_dup) == 0
            && failed_with(
                syscall(sys::PROCESS_CREATE, [proc_h, name.as_ptr() as u64, name.len() as u64, 0]),
                Error::WrongType,
            )
            && failed_with(spawn_raw(pkg, "echo", &[], 0, 0), Error::InvalidArgs)
            && failed_with(spawn_raw(pkg, "echo", &[log as u32], 0, 0), Error::WrongType),
    );
    close(tp_dup);
    close(weak);
    hog_test(t, log, clock, pkg, g);
}

/// Пожиратель (`hog`) в пуле почти из всего свободного у корня: тратит деньги и квоты до
/// отказа; пока он держит всё, ядро (кадры запаса ядра) и init (остаток корня) работают; после
/// его выхода всё вернулось.
fn hog_test(t: &mut Checks, log: u64, clock: u64, pkg: u64, g: u64) {
    let root = pool();
    let [_, limit, used, _] = pool_info(root, 0);
    let before = used;
    let margin = 16u64 << 20;
    let hog_limit = (limit - used).saturating_sub(margin) / g * g;
    let mut q = quota_of(128, 0);
    q[aid_abi::pool::PROCESS] = 1;
    q[aid_abi::pool::THREAD] = 6;
    q[aid_abi::pool::ENDPOINT] = 5;
    let hp = new_handle(pool_create(root, hog_limit, 0, &q));
    let watch = new_handle(dup(hp, rights::INSPECT));
    let [_, a, b, _] = call1(sys::CHANNEL_CREATE, 0);
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let caps = [hp as u32, child_log as u32, b as u32];
    let r = spawn_raw(pkg, "hog", &caps, 0, 0);
    if !ok(r) {
        t.check("пожиратель запущен", false);
        for h in [hp, watch, a, b, child_log] {
            close(h);
        }
        return;
    }
    let (hproc, hth) = (r[1], r[2]);
    // Свой процесс (MANAGE) — пожирателю сообщением канала.
    let me = new_handle(dup(hproc, rights::MANAGE | rights::TRANSFER | rights::INSPECT));
    let given = me != 0 && ok(ch_write(a, b"me", &[me as u32]));
    // Отчёт — пакетом порта со сроком (пожиратель мог и умереть — тогда пакет о выходе).
    let port_h = new_handle(call1(sys::PORT_CREATE, 0));
    syscall(sys::PORT_BIND, [port_h, a, 1, 0]);
    syscall(sys::PORT_BIND, [port_h, hproc, 2, 0]);
    let (st, key, _, _, _) = port_wait(port_h, 60_000_000_000);
    let mut rep = [0u8; 40];
    let got = st == 0 && key == 1 && ch_read(a, &mut rep, &mut [], 0)[1] == 40;
    let w = |i: usize| u64::from_le_bytes(rep[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]));
    let (code, hlim, hused, eps, threads) = (w(0), w(1), w(2), w(3), w(4));
    let (mut c, mut u, mut l, mut e, mut th) = ([0u8; 20], [0u8; 20], [0u8; 20], [0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &[
            "пожиратель: код ",
            decimal(code, &mut c),
            ", занято ",
            decimal(hused >> 10, &mut u),
            " из ",
            decimal(hlim >> 10, &mut l),
            " КиБ; точек входа ",
            decimal(eps, &mut e),
            ", потоков ",
            decimal(threads, &mut th),
        ],
    );
    t.check(
        "пожиратель упёрся в лимит (NO_MEMORY без частичных изменений) и квоты (точки входа и потоки — ровно по квоте)",
        given && got && code == 0 && hlim == hog_limit && hused <= hlim && eps == 5 && threads == 5,
    );
    // Пока он держит всё: корень — только запас init, ядро и init работают.
    let [_, rl, ru, _] = pool_info(root, 0);
    let kernel_ok = {
        let [st, e0, e1, _] = call1(sys::CHANNEL_CREATE, 0);
        let ch = st == 0 && ok(ch_write(e0, b"k", &[]));
        close(e0);
        close(e1);
        let mo = new_handle(memobj(1 << 20));
        let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
        let fine = ch && mo != 0 && ep != 0;
        close(mo);
        close(ep);
        fine
    };
    t.check(
        "пока пожиратель держит всё: у корня — только запас, ядро (каналы — кадры ядра) и init работают",
        rl - ru <= margin + g && kernel_ok && pool_used(watch) == hused,
    );
    ch_write(a, b"go", &[]);
    // Закрытие его конца канала — тоже пакет (ключ 1); ждём пакета о выходе.
    let t0 = now(clock);
    let exited = loop {
        let (st, key, signals, _, _) = port_wait(port_h, 30_000_000_000);
        if st == 0 && key == 2 && signals & port::TERMINATED != 0 {
            break true;
        }
        if st != 0 || now(clock).saturating_sub(t0) > 30_000_000_000 {
            break false;
        }
    };
    t.check(
        "пожиратель вышел сам (код 0)",
        exited && process_code(clock, hproc, hth) == Some(0),
    );
    for h in [port_h, a, hproc, hth] {
        close(h);
    }
    let left = pool_used(watch);
    let back = left == 0;
    close(watch);
    let (mut x, mut y, mut z) = ([0u8; 20], [0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &[
            "после пожирателя: в его пуле ",
            decimal(left, &mut x),
            " байт, корень ",
            decimal(pool_used(root), &mut y),
            " (до — ",
            decimal(before, &mut z),
            ")",
        ],
    );
    t.check(
        "после пожирателя деньги вернулись: его пул пуст, корень — как до",
        back && pool_used(root) == before,
    );
}

/// Сборка процесса в EL0 (8.2): init сам грузит echo через aid-launch — пустой процесс,
/// объекты памяти под сегменты и стек, релокации, перемещённые capabilities, поток.
fn launch_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, pkg: u64) {
    let launcher = aid_launch::Launcher {
        own_process: proc_h,
        pool: pool(),
        package: pkg,
        scratch: vm::MAP_BASE + (1 << 30),
    };
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let client = new_handle(mint(ep, rights::WRITE, 0x1a, 0));
    let srv_ep = new_handle(dup(ep, rights::READ | rights::TRANSFER));
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    match launcher.launch("echo", &[srv_ep, child_log]) {
        Ok((process, th)) => {
            t.check("процесс собран в EL0", true);
            let r = ipc(sys::IPC_CALL, client, 41, 7, [1, 2, 3, 4, 5, 6, 0]);
            t.check(
                "echo, собранный init, отвечает",
                r.status == 0 && r.label() == 42 && r.w[0] == 2 && r.w[6] == 0x1a,
            );
            ipc(sys::IPC_CALL, ep, LABEL_STOP, 0, [0; 7]);
            t.check(
                "собранный процесс завершился (код 0)",
                process_code(clock, process, th) == Some(0),
            );
            close(process);
            close(th);
        }
        Err(_) => t.check("процесс собран в EL0", false),
    }
    t.check(
        "неизвестная программа — NOT_FOUND",
        launcher.launch("nope", &[]).err() == Some(Error::NotFound),
    );
    for h in [client, ep] {
        close(h);
    }
    write(
        log,
        "сборка процесса в EL0: echo загружен через aid-launch и отработал",
    );
}

/// Цикл capabilities через контейнеры (ADR 026): конец одного канала — в очереди другого,
/// чей конец — в очереди первого, исходные дескрипторы закрыты. До них не дотянется никто,
/// и каналы не освободились бы никогда (Zircon запрещает только запись канала в себя).
/// Ядро отказывает вложению, из которого достижим сам контейнер-приёмник; вложенность без
/// цикла (конвейер через посредника) — обычная передача.
fn channel_cycle_test(t: &mut Checks, proc_h: u64) {
    let pair = || {
        let [_, e0, e1, _] = call1(sys::CHANNEL_CREATE, 0);
        (e0, e1)
    };
    let (a0, a1) = pair();
    let (b0, b1) = pair();
    let (c0, c1) = pair();
    let (d0, d1) = pair();
    // Конец с пустой очередью — в другой канал: обычная передача.
    let first = ch_write(a0, b"", &[b1 as u32]);
    // Конец, в чьей очереди теперь лежит конец канала, замкнул бы цикл.
    let second = ch_write(b0, b"", &[a1 as u32]);
    t.check(
        "цикл через два канала: замыкающая запись — отказ",
        ok(first) && failed_with(second, Error::InvalidArgs),
    );
    // a1 → b1 → c1: замкнуть через c1 — отказ, переслать всю цепочку в другой канал — можно.
    let deeper = ch_write(b0, b"", &[c1 as u32]);
    let third = ch_write(c0, b"", &[a1 as u32]);
    t.check(
        "цикл через три канала — отказ",
        ok(deeper) && failed_with(third, Error::InvalidArgs),
    );
    t.check(
        "конец с вложенными концами — в другой канал",
        ok(ch_write(d0, b"", &[a1 as u32])),
    );
    // Цепочка разворачивается чтением: d1 → a1 → b1 → c1.
    let mut caps = [0u32; 1];
    let mut chain = [0u64; 3];
    let mut from = d1;
    for h in chain.iter_mut() {
        let r = ch_read(from, &mut [], &mut caps, 0);
        *h = if ok(r) && r[2] == 1 {
            u64::from(caps[0])
        } else {
            0
        };
        from = *h;
    }
    t.check(
        "вложенные концы читаются по цепочке",
        chain.iter().all(|&h| h != 0),
    );
    for h in [a0, b0, c0, d0, d1].into_iter().chain(chain) {
        close(h);
    }

    // Кольцо — тоже контейнер: его слоты держат концы каналов.
    let base = vm::MAP_BASE + (7 << 30);
    let Some((rh, mo, r)) = ring_at(proc_h, base, 16) else {
        t.check("кольцо для проверки циклов создано", false);
        return;
    };
    let (e0, e1) = pair();
    let (f0, f1) = pair();
    let reg = r.register(0, e1);
    t.check(
        "кольцо — в очередь конца из своего слота: отказ",
        ok(reg) && failed_with(ch_write(e0, b"", &[rh as u32]), Error::InvalidArgs),
    );
    let copy = new_handle(dup(rh, rights::READ | rights::WRITE | rights::TRANSFER));
    let sent = ch_write(f0, b"", &[copy as u32]);
    t.check(
        "конец, в чьей очереди лежит кольцо, — в его слот: отказ",
        ok(sent) && failed_with(r.register(1, f1), Error::InvalidArgs),
    );
    for h in [e0, e1, f0, f1] {
        close(h);
    }
    ring_drop(proc_h, base, 16, rh, mo);
}

/// Бюджет фаззера, мс: та же переменная сборки, что читает сама программа (`user/fuzz`), —
/// init ждёт её ровно столько же плюс запас. По умолчанию (без переменной) — 2 с.
fn fuzz_budget_ms() -> u64 {
    match option_env!("AID_FUZZ_BUDGET_MS") {
        Some(t) => t
            .bytes()
            .try_fold(0u64, |v, b| {
                b.is_ascii_digit()
                    .then(|| v.wrapping_mul(10).wrapping_add(u64::from(b - b'0')))
            })
            .filter(|&v| v != 0)
            .unwrap_or(2_000),
        None => 2_000,
    }
}

/// Фаззер (раздел 21.4): стресс системных вызовов над своими объектами. Ядро не падает и
/// отвечает только статусами из `Error`; что объекты не потерялись, сверяют счётчики в конце
/// работы init. init передаёт фаззеру capability на него самого — с ней фаззер отображает
/// память (кольца, регионы), создаёт потоки и процессы, то есть покрывает почти весь ABI.
fn fuzz_test(t: &mut Checks, clock: u64, log: u64, pkg: u64, diag: u64) {
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    // Диагностика (ADR 060): снимок под нагрузкой фаззера, копии — с урезанными правами; журнал
    // ядра — второй capability с READ (первая — для вывода фаззера, без READ).
    let child_diag = new_handle(dup(
        diag,
        rights::READ | rights::INSPECT | rights::TRANSFER | rights::DUPLICATE,
    ));
    let child_klog = new_handle(dup(log, rights::READ | rights::TRANSFER));
    // Часы — с DUPLICATE: фаззер кладёт их копию в пул (вечный объект, копии ничего не держат).
    let child_clock = new_handle(dup(
        clock,
        rights::READ | rights::TRANSFER | rights::DUPLICATE,
    ));
    // Фаззеру — пул пошире (ADR 057): квоты и деньги — не главный предел его покрытия.
    // Процессов — 8: сам фаззер, два его заготовленных (цели `PROCESS_TERMINATE`) и созданные им.
    let quota = [8, 32, 32, 16, 16, 16, 8, 8, 8, 8, 8, 4];
    let [st, proc_h, th, _] = spawn_with(
        pkg,
        "fuzz",
        &[child_log as u32, child_clock as u32, child_diag as u32, child_klog as u32],
        0,
        0,
        32 << 20,
        &quota,
    );
    if st != 0 {
        close(child_log);
        close(child_clock);
        close(child_diag);
        close(child_klog);
        t.check("фаззер запущен", false);
        return;
    }
    // Копия capability на процесс фаззера — ему самому (процесс уже запущен, цикла нет):
    // так фаззер получает MANAGE на себя для отображений, потоков и процессов.
    let self_dup = new_handle(dup(
        proc_h,
        rights::MANAGE | rights::DUPLICATE | rights::INSPECT | rights::TRANSFER,
    ));
    t.check(
        "фаззеру передан его процесс",
        self_dup != 0 && ok(syscall(sys::HANDLE_GIVE, [proc_h, self_dup, 0, 0])),
    );
    // Ждать весь бюджет фаззера плюс запас на разбор (его прогон идёт, пока init ждёт): под
    // многими ЦП-ядрами и рабочими потоками закрытие объектов и реап процессов не мгновенны.
    let bound = fuzz_budget_ms()
        .saturating_mul(1_000_000)
        .saturating_add(25_000_000_000);
    // Итог — код *процесса* после его разбора, а не код главного потока: процесс разобран,
    // только когда ушли и рабочие потоки фаззера. (До F11 код потока ещё и мог читаться как 0
    // — `Dead` публиковался раньше кода, — и нарушение проскочило бы как успех.)
    t.check(
        "фаззер отработал и вышел сам",
        wait_dead_bounded(clock, &[th], bound) && process_code(clock, proc_h, th) == Some(0),
    );
    close(th);
    close(proc_h);
}

/// Имя процесса попадает в строки журнала как есть (`@aid:proc-create name=…`, `[имя] …`):
/// перевод строки, пробел или `=` в нём подделали бы событие или его поля (N2) — отказ.
fn process_name_test(t: &mut Checks) {
    for name in [&b"x\n@aid:forged"[..], b"two words", b"x=y"] {
        let [st, child, _, _] = syscall8(
            sys::PROCESS_CREATE,
            [pool(), name.as_ptr() as u64, name.len() as u64, 0, 0, 0, 0, 0],
        );
        if st == 0 {
            close(child);
        }
        t.check(
            "PROCESS_CREATE: имя с переводом строки, пробелом или «=» — INVALID_ARGS",
            st as i64 == Error::InvalidArgs.status(),
        );
    }
}

/// Не запущенный процесс (ADR 026): его CSpace держат ссылки на него, а не потоки, — ни он
/// сам, ни его поток не кладутся ни в канал, ни в его же CSpace; концы каналов — можно.
fn unstarted_nest_test(t: &mut Checks) {
    let name = b"empty";
    let [st, child, _, _] = syscall8(
        sys::PROCESS_CREATE,
        [pool(),
            name.as_ptr() as u64,
            name.len() as u64,
            0,
            0,
            0,
            0,
            0,
        ],
    );
    if st != 0 {
        t.check("PROCESS_CREATE для проверки вложений", false);
        return;
    }
    let th = new_handle(syscall(
        sys::THREAD_CREATE,
        [child, vm::MAP_BASE, vm::MAP_BASE + 0x1000, 0],
    ));
    let me = new_handle(dup(child, rights::MANAGE | rights::TRANSFER));
    let [_, g0, g1, _] = call1(sys::CHANNEL_CREATE, 0);
    let give = |h: u64| syscall(sys::HANDLE_GIVE, [child, h, 0, 0]);
    t.check(
        "не запущенный процесс: ни себя, ни свой поток в CSpace",
        failed_with(give(me), Error::BadState) && failed_with(give(th), Error::BadState),
    );
    t.check(
        "не запущенный процесс и его поток — не в канал",
        failed_with(ch_write(g0, b"", &[me as u32]), Error::BadState)
            && failed_with(ch_write(g0, b"", &[th as u32]), Error::BadState),
    );
    t.check("не запущенному процессу — конец канала", ok(give(g1)));
    for h in [me, th, child, g0] {
        close(h);
    }
}

fn ch_write(end: u64, data: &[u8], caps: &[u32]) -> [u64; 4] {
    syscall8(
        sys::CHANNEL_WRITE,
        [
            end,
            data.as_ptr() as u64,
            data.len() as u64,
            caps.as_ptr() as u64,
            caps.len() as u64,
            0,
            0,
            0,
        ],
    )
}

fn ch_read(end: u64, buf: &mut [u8], caps: &mut [u32], flags: u64) -> [u64; 4] {
    syscall8(
        sys::CHANNEL_READ,
        [
            end,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            caps.as_mut_ptr() as u64,
            caps.len() as u64,
            flags,
            0,
            0,
        ],
    )
}

/// Конец канала для потока-читателя.
static READER_END: AtomicU64 = AtomicU64::new(0);

/// Поток-читатель: ждёт сообщение и завершается с его длиной.
extern "C" fn channel_reader(_: u64) -> ! {
    let mut buf = [0u8; 32];
    let mut caps = [0u32; 1];
    let [st, len, _, _] = ch_read(
        READER_END.load(Ordering::Acquire),
        &mut buf,
        &mut caps,
        channel::WAIT,
    );
    exit(if st == 0 { len } else { 1000 })
}

/// Каналы (11.2): данные и capabilities в сообщениях, ожидание, обратное давление,
/// закрытие конца — внутри процесса и между процессами.
fn channel_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, pkg: u64) {
    let [st, a, b, _] = call1(sys::CHANNEL_CREATE, 0);
    t.check("CHANNEL_CREATE", st == 0 && a != 0 && b != 0);
    // Сообщение с данными и capability (дескриптор перемещается).
    let gift = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    t.check("CHANNEL_WRITE", ok(ch_write(a, b"hello", &[gift as u32])));
    t.check(
        "переданная capability ушла от писателя",
        failed_with(inspect(gift), Error::InvalidHandle),
    );
    let mut small = [0u8; 2];
    let mut caps = [0u32; 2];
    let [st, need, ncaps, _] = ch_read(b, &mut small, &mut caps, 0);
    t.check(
        "мал буфер — BUFFER_TOO_SMALL, сообщение остаётся",
        st as i64 == Error::BufferTooSmall.status() && need == 5 && ncaps == 1,
    );
    let mut buf = [0u8; 16];
    let [st, len, ncaps, _] = ch_read(b, &mut buf, &mut caps, 0);
    let got = u64::from(caps[0]);
    t.check(
        "CHANNEL_READ: данные и capability",
        st == 0
            && len == 5
            && &buf[..5] == b"hello"
            && ncaps == 1
            && call1(sys::HANDLE_INSPECT, got)[1] == u64::from(obj::LOG),
    );
    close(got);
    t.check(
        "пустая очередь — WOULD_BLOCK",
        failed_with(ch_read(b, &mut buf, &mut caps, 0), Error::WouldBlock),
    );
    // Обратное давление: очередь ограничена.
    let mut sent = 0;
    while ok(ch_write(a, b"x", &[])) && sent < 64 {
        sent += 1;
    }
    t.check(
        "очередь ограничена — WOULD_BLOCK",
        sent == channel::QUEUE && failed_with(ch_write(a, b"x", &[]), Error::WouldBlock),
    );
    while ok(ch_read(b, &mut buf, &mut caps, 0)) {}
    // Читатель ждёт в другом потоке; запись его будит и доставляет сообщение.
    READER_END.store(b, Ordering::Release);
    let top = STACKS[4].0.get() as u64 + WORKER_STACK as u64;
    let th = new_handle(syscall(
        sys::THREAD_CREATE,
        [proc_h, channel_reader as *const () as u64, top, 0],
    ));
    call1(sys::THREAD_START, th);
    wait_blocked(clock, th);
    ch_write(a, b"wake-up", &[]);
    t.check(
        "ждущий читатель получил сообщение",
        wait_dead(clock, &[th]) && call1(sys::THREAD_INFO, th)[2] == 7,
    );
    close(th);
    // Закрытие конца, на котором ждёт читатель, будит его с PEER_CLOSED.
    let [_, c, d, _] = call1(sys::CHANNEL_CREATE, 0);
    READER_END.store(d, Ordering::Release);
    let th = new_handle(syscall(
        sys::THREAD_CREATE,
        [proc_h, channel_reader as *const () as u64, top, 0],
    ));
    call1(sys::THREAD_START, th);
    wait_blocked(clock, th);
    close(d);
    t.check(
        "закрытие конца будит его читателя",
        wait_dead(clock, &[th]) && thread_code(th) == 1000,
    );
    close(th);
    close(c);
    // Capability из уничтоженного сообщения отпускается отложенно — в конце того же вызова
    // (11.2): конец канала, лежавший только в очереди закрытой пары, закрыт к возврату из
    // закрытия, и его пара сразу видит PEER_CLOSED (отметка отложенной работы, AID Labs H14).
    let [_, e, f, _] = call1(sys::CHANNEL_CREATE, 0);
    let [_, g, h, _] = call1(sys::CHANNEL_CREATE, 0);
    let moved = ok(ch_write(g, b"end", &[e as u32]));
    close(g);
    close(h);
    t.check(
        "capability из уничтоженного сообщения отпущена в конце вызова",
        moved && failed_with(ch_read(f, &mut buf, &mut caps, 0), Error::PeerClosed),
    );
    close(f);
    // Сбой записи дескрипторов (массив в памяти только для чтения): сообщение остаётся
    // целым, а capability не раздваивается — слотов CSpace после всего столько же.
    let before = free_slots(clock);
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    ch_write(a, b"cap", &[n as u32]);
    let rodata = CONSOLE_OUTPUT.as_ptr() as u64;
    let bad = syscall8(
        sys::CHANNEL_READ,
        [
            b,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            rodata,
            1,
            0,
            0,
            0,
        ],
    );
    let [st, _, ncaps, _] = ch_read(b, &mut buf, &mut caps, 0);
    let got = u64::from(caps[0]);
    let received =
        st == 0 && ncaps == 1 && call1(sys::HANDLE_INSPECT, got)[1] == u64::from(obj::NOTIFICATION);
    close(got);
    t.check(
        "сбой записи дескрипторов: сообщение цело, копии нет",
        failed_with(bad, Error::AccessDenied) && received && free_slots(clock) == before,
    );
    // Между процессами: конец канала — потомку, в сообщении — capability точки входа.
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let ep_gift = new_handle(dup(ep, rights::WRITE | rights::TRANSFER));
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let r = spawn(pkg, "chan", &[child_log as u32, b as u32], 0);
    let (child, cth) = if ok(r) { (r[1], r[2]) } else { (0, 0) };
    t.check("chan запущен с концом канала", child != 0);
    ch_write(a, b"ping", &[ep_gift as u32]);
    let call = ipc(sys::IPC_RECV, ep, 0, 0, [0; 7]);
    t.check(
        "потомок вызвал по переданной capability",
        call.status == 0 && call.label() == 7 && call.w[0] == 4,
    );
    ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
    let [st, len, _, _] = ch_read(a, &mut buf, &mut caps, channel::WAIT);
    t.check(
        "ответ потомка по каналу",
        st == 0 && &buf[..len as usize] == b"pong",
    );
    t.check(
        "chan завершился (код 0)",
        process_code(clock, child, cth) == Some(0),
    );
    // Другой конец закрыт (вместе с процессом): чтение и запись — PEER_CLOSED.
    t.check(
        "закрытый конец — PEER_CLOSED",
        failed_with(ch_read(a, &mut buf, &mut caps, 0), Error::PeerClosed)
            && failed_with(ch_write(a, b"x", &[]), Error::PeerClosed),
    );
    for h in [child, cth, ep, a] {
        close(h);
    }
    write(
        log,
        "каналы: данные, capabilities, ожидание, обратное давление и закрытие проверены",
    );
}

/// События в уведомлении (11.3, 13.2): сообщения канала и таймеры выставляют биты —
/// поток ждёт всё одним NOTIFY_WAIT.
/// Сон по часам (13.2): `CLOCK_SLEEP` ждёт срок без опроса часов и только по capability
/// на часы с правом READ.
fn sleep_test(t: &mut Checks, log: u64, clock: u64) {
    const MS: u64 = 1_000_000;
    t.check("CLOCK_SLEEP: ноль — сразу", ok(aid_sys::sleep(clock, 0)));
    let t0 = now(clock);
    let slept = aid_sys::sleep(clock, 2 * MS);
    let elapsed = now(clock).saturating_sub(t0);
    t.check("CLOCK_SLEEP: срок выдержан", ok(slept) && elapsed >= 2 * MS);
    t.check(
        "CLOCK_SLEEP: флаги — нули",
        failed_with(
            syscall(sys::CLOCK_SLEEP, [clock, MS, 1, 0]),
            Error::InvalidArgs,
        ),
    );
    let blind = new_handle(dup(clock, 0));
    t.check(
        "CLOCK_SLEEP без права READ",
        blind != 0 && failed_with(aid_sys::sleep(blind, MS), Error::AccessDenied),
    );
    close(blind);
    t.check(
        "CLOCK_SLEEP: не часы",
        failed_with(aid_sys::sleep(log, MS), Error::WrongType),
    );
}

fn events_test(t: &mut Checks, log: u64, clock: u64) {
    const MS: u64 = 1_000_000;
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    let [_, a, b, _] = call1(sys::CHANNEL_CREATE, 0);
    t.check(
        "CHANNEL_BIND",
        ok(syscall(sys::CHANNEL_BIND, [b, n, 0b10, 0])),
    );
    ch_write(a, b"tick", &[]);
    t.check(
        "сообщение выставило биты",
        call1(sys::NOTIFY_WAIT, n) == [0, 0b10, 0, 0],
    );
    let mut buf = [0u8; 8];
    let mut caps = [0u32; 1];
    ch_read(b, &mut buf, &mut caps, 0);
    // Однократный таймер.
    let tm = new_handle(syscall(sys::TIMER_CREATE, [n, 0b1, 0, 0]));
    t.check("TIMER_CREATE", tm != 0);
    let t0 = now(clock);
    syscall(sys::TIMER_SET, [tm, 5 * MS, 0, 0]);
    let [st, bits, _, _] = call1(sys::NOTIFY_WAIT, n);
    t.check(
        "таймер сработал не раньше срока",
        st == 0 && bits & 0b1 != 0 && now(clock) - t0 >= 4 * MS,
    );
    t.check(
        "TIMER_SET: период короче наименьшего — INVALID_ARGS",
        failed_with(
            syscall(sys::TIMER_SET, [tm, 2 * MS, timer::PERIOD_MIN_NS - 1, 0]),
            Error::InvalidArgs,
        ),
    );
    // Периодический: три срабатывания, после снятия — тишина.
    syscall(sys::TIMER_SET, [tm, 2 * MS, 2 * MS, 0]);
    let mut fires = 0;
    while fires < 3 {
        if call1(sys::NOTIFY_WAIT, n)[1] & 0b1 != 0 {
            fires += 1;
        }
    }
    syscall(sys::TIMER_SET, [tm, 0, 0, 0]);
    // Частые перевзводы не копят записей в очереди таймеров ЦП-ядра.
    let mut rearmed = true;
    for _ in 0..200 {
        rearmed &= ok(syscall(sys::TIMER_SET, [tm, 3_600_000 * MS, 0, 0]));
    }
    syscall(sys::TIMER_SET, [tm, 0, 0, 0]);
    let t0 = now(clock);
    t.check(
        "200 перевзводов подряд; таймауты после них работают",
        rearmed
            && failed_with(wait_addr(&FUTEX, 0, 2 * MS), Error::TimedOut)
            && now(clock) - t0 >= MS,
    );
    let guard = new_handle(syscall(sys::TIMER_CREATE, [n, 0b100, 0, 0]));
    syscall(sys::TIMER_SET, [guard, 5 * MS, 0, 0]);
    // Первое ожидание забирает то, что могло накопиться до снятия.
    while call1(sys::NOTIFY_WAIT, n)[1] & 0b100 == 0 {}
    syscall(sys::TIMER_SET, [guard, 8 * MS, 0, 0]);
    t.check(
        "снятый периодический таймер молчит",
        call1(sys::NOTIFY_WAIT, n) == [0, 0b100, 0, 0],
    );
    // Закрытие другого конца — тоже событие.
    close(a);
    t.check(
        "закрытие другого конца выставило биты",
        call1(sys::NOTIFY_WAIT, n) == [0, 0b10, 0, 0],
    );
    t.check(
        "TIMER_CREATE без уведомления",
        failed_with(syscall(sys::TIMER_CREATE, [log, 1, 0, 0]), Error::WrongType),
    );
    for h in [guard, tm, b, n] {
        close(h);
    }
    write(log, "события: канал и таймеры будят через одно уведомление");
}

/// Заявка кольца.
fn sqe(op: u64, flags: u16, user_data: u64, args: [u64; 6]) -> ring::Sqe {
    ring::Sqe {
        op: op as u16,
        flags,
        deadline_us: 0,
        user_data,
        args,
    }
}

/// Заявка `CLOCK_READ` с дескриптором `h`.
/// Вход в кольцо замера — отдельной функцией: её адрес в образе init — точка входа окна
/// `aidctl trace ring` (AID Labs). Цена — вызов на круг из десятков тысяч инструкций.
#[inline(never)]
fn bench_ring_enter(r: &Ring) {
    r.enter(32, 32, 0);
}

/// Подача `IPC_CALL` замера из кольца и ожидание его завершения — отдельной функцией: её
/// адрес в образе init — точка входа окна `aidctl lab trace ringipc` (AID Labs).
#[inline(never)]
fn bench_ring_call(r: &mut Ring, ep: u64, msg: u64, ud: u64) {
    r.push(&sqe(sys::IPC_CALL, 0, ud, [ep, msg, 0, 0, 0, 0]));
    r.enter(1, 1, 0);
}

fn clock_sqe(h: u64, flags: u16, user_data: u64) -> ring::Sqe {
    sqe(sys::CLOCK_READ, flags, user_data, [h, 0, 0, 0, 0, 0])
}

/// Следующее завершение кольца: метка и статус совпали.
fn next_is(r: &mut Ring, user_data: u64, status: i64) -> bool {
    r.pop()
        .is_some_and(|c| c.user_data == user_data && i64::from(c.status) == status)
}

/// Поток ждёт завершений кольца, которое разберут: ждёт `PEER_CLOSED`.
extern "C" fn ring_waiter(h: u64) -> ! {
    let r = syscall(sys::RING_ENTER, [h, 0, 1, 0]);
    exit(if failed_with(r, Error::PeerClosed) {
        0
    } else {
        1
    })
}

/// Метка заявки-срока, которую отменяет поток на чужом ЦП-ядре.
const SLEEP_FAR_UD: u64 = 0x5_1eef;

/// Отменить срок `SLEEP_FAR_UD` кольца `h` (поток на другом ЦП-ядре, чем подача).
extern "C" fn ring_canceller(h: u64) -> ! {
    let r = syscall(sys::RING_CANCEL, [h, SLEEP_FAR_UD, 0, 0]);
    exit(if ok(r) && r[1] == 1 { 0 } else { 1 })
}

/// Код завершения потока (`THREAD_INFO`, x2).
fn thread_code(h: u64) -> u64 {
    call1(sys::THREAD_INFO, h)[2]
}

/// Сон в кольце (11.4, 13.2): заявка `CLOCK_SLEEP` завершается по сроку, отменяется — и со
/// своего ЦП-ядра, и с чужого (запись таймера снимает просьба к ЦП-ядру подачи), уходит
/// вместе с кольцом. Записей сроков в очередях таймеров к выключению — ноль
/// (`@aid:objs sleeps=0`, сверяет матрица).
fn ring_sleep_test(
    t: &mut Checks,
    clock: u64,
    proc_h: u64,
    ctl_h: u64,
    online: u64,
    main_core: u64,
) {
    const MS: u64 = 1_000_000;
    const LONG: u64 = 10_000 * MS;
    let base = vm::MAP_BASE + (4 << 30);
    let Some((rh, mo, mut r)) = ring_at(proc_h, base, 16) else {
        t.check("сон в кольце: кольцо создано", false);
        return;
    };
    let sleep =
        |ns: u64, flags: u16, ud: u64| sqe(sys::CLOCK_SLEEP, flags, ud, [clock, ns, 0, 0, 0, 0]);
    let cancelled = Error::Cancelled.status();
    let invalid = Error::InvalidArgs.status();

    // Срок и обычная операция: обычная завершается сразу, срок — не раньше 2 мс, и его
    // завершение будит поток, ждущий в RING_ENTER.
    let t0 = now(clock);
    r.push(&sleep(2 * MS, 0, 0x51));
    r.push(&clock_sqe(clock, 0, 0x52));
    let first = r.enter(2, 1, 0);
    t.check(
        "сон в кольце: подан, соседняя заявка завершилась",
        ok(first) && first[1] == 2 && next_is(&mut r, 0x52, 0),
    );
    let waited = r.enter(0, 1, 0);
    let elapsed = now(clock).saturating_sub(t0);
    t.check(
        "сон в кольце: срок выдержан",
        ok(waited) && next_is(&mut r, 0x51, 0) && elapsed >= 2 * MS,
    );

    // Ноль — сразу; MULTISHOT и флаги — INVALID_ARGS.
    r.push(&sleep(0, 0, 0x53));
    r.push(&sleep(MS, ring::MULTISHOT, 0x54));
    r.push(&sqe(sys::CLOCK_SLEEP, 0, 0x55, [clock, MS, 1, 0, 0, 0]));
    let bad = r.enter(3, 3, 0);
    t.check(
        "сон в кольце: ноль и ошибки аргументов",
        ok(bad)
            && next_is(&mut r, 0x53, 0)
            && next_is(&mut r, 0x54, invalid)
            && next_is(&mut r, 0x55, invalid),
    );
    // Сон с LINK держит цепочку: соседнее звено подаётся только после срока — следующим
    // входом.
    let t0 = now(clock);
    r.push(&sleep(2 * MS, ring::LINK, 0x56));
    r.push(&clock_sqe(clock, 0, 0x57));
    let held = r.enter(2, 1, 0);
    let slept = next_is(&mut r, 0x56, 0) && now(clock).saturating_sub(t0) >= 2 * MS;
    let rest = r.enter(1, 1, 0);
    t.check(
        "сон в кольце: звено с LINK держит цепочку до срока",
        ok(held) && held[1] == 1 && slept && ok(rest) && rest[1] == 1 && next_is(&mut r, 0x57, 0),
    );

    // Отмена своим ЦП-ядром.
    r.push(&sleep(LONG, 0, 0x58));
    let sub = r.enter(1, 0, 0);
    let c = r.cancel(0x58);
    t.check(
        "сон в кольце: отмена",
        ok(sub) && ok(c) && c[1] == 1 && next_is(&mut r, 0x58, cancelled),
    );

    // Отмена с чужого ЦП-ядра: запись таймера на ЦП-ядре подачи снимает просьба.
    if online >= 2 {
        let far = (main_core + 1) % online;
        r.push(&sleep(LONG, 0, SLEEP_FAR_UD));
        let sub = r.enter(1, 0, 0);
        let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
        let top = STACKS[4].0.get() as u64 + WORKER_STACK as u64;
        let th = new_handle(syscall(
            sys::THREAD_CREATE,
            [proc_h, ring_canceller as *const () as u64, top, rh],
        ));
        let started = ok(configure(ctl_h, sc, 1024, 3 * MS, 0, 0, far))
            && ok(syscall(sys::SCHEDCTX_BIND, [sc, th, 0, 0]))
            && ok(call1(sys::THREAD_START, th));
        t.check(
            "сон в кольце: отмена с чужого ЦП-ядра",
            ok(sub)
                && started
                && wait_dead(clock, &[th])
                && thread_code(th) == 0
                && next_is(&mut r, SLEEP_FAR_UD, cancelled),
        );
        close(th);
        close(sc);
    }

    // Кольцо разбирается, пока срок ждёт: запись таймера уходит вместе с ним.
    r.push(&sleep(LONG, 0, 0x59));
    t.check("сон в кольце: срок ждёт при разборе", ok(r.enter(1, 0, 0)));
    ring_drop(proc_h, base, 16, rh, mo);
}

/// Кольцо на `entries` заявок в новом объекте памяти, отображённом с адреса `base`:
/// дескриптор кольца, объект памяти и обёртка.
fn ring_at(proc_h: u64, base: u64, entries: u32) -> Option<(u64, u64, Ring)> {
    let size = (ring::bytes(entries) as u64).next_multiple_of(vm::ALIGN);
    let mo = new_handle(memobj(size));
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    if mo == 0 || !ok(aspace_map(proc_h, mo, base, 0, size, rw)) {
        return None;
    }
    let rh = new_handle(syscall(sys::RING_CREATE, [mo, u64::from(entries), 0, 0]));
    // SAFETY: base отображён на объект кольца (чтение и запись), других обёрток нет.
    (rh != 0).then(|| (rh, mo, unsafe { Ring::new(rh, base as *mut u8, entries) }))
}

/// Разобрать кольцо из `ring_at`.
fn ring_drop(proc_h: u64, base: u64, entries: u32, rh: u64, mo: u64) {
    close(rh);
    aspace_unmap(
        proc_h,
        base,
        (ring::bytes(entries) as u64).next_multiple_of(vm::ALIGN),
    );
    close(mo);
}

/// Режим опроса (11.4, `RING_POLL`): заявки берёт простой ЦП-ядра — без подачи входом в
/// кольцо; опрос без заявок засыпает с `NEED_WAKEUP`, и вход в кольцо его будит; в режиме
/// опроса вход заявок не подаёт; ждущая заявка из опроса завершается сигналом; разбор
/// кольца снимает режим (сверка `polls=0` в конце работы init). На одном ЦП-ядре опрашивает
/// то же, где init: пока init ждёт, оно простаивает.
fn ring_poll_test(t: &mut Checks, clock: u64, proc_h: u64, ctl_h: u64, online: u64) {
    const MS: u64 = 1_000_000;
    let base = vm::MAP_BASE + (9 << 30);
    let Some((rh, mo, mut r)) = ring_at(proc_h, base, 16) else {
        t.check("опрос: кольцо создано", false);
        return;
    };
    let core = online.saturating_sub(1);
    t.check(
        "RING_POLL: без SchedControl, ЦП-ядро вне сети, долгий срок сна — отказ",
        failed_with(r.poll(rh, core, 0), Error::WrongType)
            && failed_with(r.poll(ctl_h, 1 << 20, 0), Error::InvalidArgs)
            && failed_with(
                r.poll(ctl_h, core, ring::POLL_IDLE_MAX_NS + 1),
                Error::InvalidArgs,
            ),
    );
    t.check("RING_POLL", ok(r.poll(ctl_h, core, 2 * MS)));
    // Заявки только записаны в SQ: подаёт их опрос.
    for i in 0..4 {
        r.push(&clock_sqe(clock, 0, 0x90 + i));
    }
    r.kick();
    let [st, _, _, _] = r.enter(0, 4, 500 * MS);
    let mut done = 0;
    while let Some(c) = r.pop() {
        if (0x90..0x94).contains(&c.user_data) && c.status == 0 && c.values[0] != 0 {
            done += 1;
        }
    }
    t.check(
        "опрос подал заявки без входа в кольцо",
        st == 0 && done == 4,
    );
    // В режиме опроса вход заявок не подаёт: x1 = 0, а завершение всё равно приходит.
    r.push(&clock_sqe(clock, 0, 0x95));
    let [_, took, _, _] = r.enter(1, 1, 500 * MS);
    t.check(
        "в режиме опроса вход заявок не подаёт",
        took == 0 && next_is(&mut r, 0x95, 0),
    );
    // Без заявок дольше срока опрос засыпает; вход в кольцо будит его.
    sleep_ns(clock, 20 * MS);
    let slept = r.need_wakeup();
    r.push(&clock_sqe(clock, 0, 0x96));
    r.kick();
    r.enter(0, 1, 500 * MS);
    t.check(
        "уснувший опрос: NEED_WAKEUP, вход в кольцо будит",
        slept && next_is(&mut r, 0x96, 0),
    );
    // Ждущая заявка из опроса: завершение приносит сигнал (биты могли прийти и раньше).
    let nh = new_handle(call1(sys::NOTIFY_CREATE, 0));
    r.push(&sqe(sys::NOTIFY_WAIT, 0, 0x97, [nh, 0, 0, 0, 0, 0]));
    r.kick();
    syscall(sys::NOTIFY_SIGNAL, [nh, 0b100, 0, 0]);
    r.enter(0, 1, 500 * MS);
    t.check(
        "ждущая заявка из опроса завершается сигналом",
        r.pop()
            .is_some_and(|c| c.user_data == 0x97 && c.status == 0 && c.values[0] == 0b100),
    );
    close(nh);
    // Выход из режима: снова подаёт вход.
    let off = r.poll(ctl_h, ANY_CORE, 0);
    r.push(&clock_sqe(clock, 0, 0x98));
    let [_, took, _, _] = r.enter(1, 1, 500 * MS);
    t.check(
        "RING_POLL с ANY_CORE: подаёт снова вход",
        ok(off) && took == 1 && next_is(&mut r, 0x98, 0),
    );
    // Разобранное кольцо снимается с опроса само.
    t.check(
        "опрос снова, затем разбор кольца",
        ok(r.poll(ctl_h, core, 0)),
    );
    ring_drop(proc_h, base, 16, rh, mo);
}

/// Срок ждущей заявки (11.4, `Sqe::deadline_us`): не завершившаяся за срок заявка кончается
/// `TIMED_OUT` (многократная — последним завершением), завершённая раньше и отменённая срока
/// не получают; заявке, которая не ждёт, срок не мешает. Долгие сроки снятых заявок не
/// остаются в очередях таймеров — это сверяет `sleeps=0` в конце работы init.
fn ring_deadline_test(t: &mut Checks, clock: u64, proc_h: u64) {
    const MS: u64 = 1_000_000;
    let base = vm::MAP_BASE + (8 << 30);
    let Some((rh, mo, mut r)) = ring_at(proc_h, base, 16) else {
        t.check("срок: кольцо создано", false);
        return;
    };
    let timed = |op: u64, flags: u16, ud: u64, args: [u64; 6], us: u32| ring::Sqe {
        deadline_us: us,
        ..sqe(op, flags, ud, args)
    };
    let nh = new_handle(call1(sys::NOTIFY_CREATE, 0));
    let wait =
        |ud: u64, flags: u16, us: u32| timed(sys::NOTIFY_WAIT, flags, ud, [nh, 0, 0, 0, 0, 0], us);
    // Сигнала нет: TIMED_OUT, и не раньше срока (вход ждёт не дольше 0,5 с).
    let t0 = now(clock);
    r.push(&wait(0x81, 0, 2000));
    r.enter(1, 1, 500 * MS);
    let elapsed = now(clock) - t0;
    t.check(
        "срок: ждущая заявка кончилась TIMED_OUT не раньше срока",
        next_is(&mut r, 0x81, Error::TimedOut.status()) && elapsed >= 2 * MS,
    );
    // Сигнал раньше срока: обычное завершение, срок снят.
    r.push(&wait(0x82, 0, u32::MAX));
    r.enter(1, 0, 0);
    syscall(sys::NOTIFY_SIGNAL, [nh, 0b1, 0, 0]);
    t.check(
        "срок: заявка, завершённая раньше срока, его не получает",
        r.pop()
            .is_some_and(|c| c.user_data == 0x82 && c.status == 0)
            && failed_with(r.enter(0, 1, 3 * MS), Error::TimedOut),
    );
    // Многократная: биты уже есть — сразу завершение с MORE, срок — последнее, TIMED_OUT без
    // MORE. Сигнал — до подачи: срок не обгонит его, как бы ни стоял хост (TCG).
    syscall(sys::NOTIFY_SIGNAL, [nh, 0b10, 0, 0]);
    r.push(&wait(0x83, ring::MULTISHOT, 3000));
    r.enter(1, 1, 500 * MS);
    let more = r
        .pop()
        .is_some_and(|c| c.user_data == 0x83 && c.status == 0 && c.more());
    r.enter(0, 1, 500 * MS);
    let last = r.pop().is_some_and(|c| {
        c.user_data == 0x83 && i64::from(c.status) == Error::TimedOut.status() && !c.more()
    });
    t.check(
        "срок многократной заявки: последнее завершение TIMED_OUT",
        more && last,
    );
    // Отмена снимает и срок.
    r.push(&wait(0x84, 0, u32::MAX));
    r.enter(1, 0, 0);
    t.check(
        "срок: отменённая заявка — CANCELLED",
        ok(r.cancel(0x84)) && next_is(&mut r, 0x84, Error::Cancelled.status()),
    );
    // Сон дольше срока — TIMED_OUT, короче — обычное завершение; заявке без ожидания срок
    // не мешает.
    r.push(&timed(
        sys::CLOCK_SLEEP,
        0,
        0x85,
        [clock, 60_000 * MS, 0, 0, 0, 0],
        2000,
    ));
    r.push(&timed(
        sys::CLOCK_SLEEP,
        0,
        0x86,
        [clock, 4 * MS, 0, 0, 0, 0],
        u32::MAX,
    ));
    r.push(&timed(sys::CLOCK_READ, 0, 0x87, [clock, 0, 0, 0, 0, 0], 1));
    r.enter(3, 3, 500 * MS);
    let (mut slept, mut cut, mut read) = (false, false, false);
    while let Some(c) = r.pop() {
        match c.user_data {
            0x85 => cut = i64::from(c.status) == Error::TimedOut.status(),
            0x86 => slept = c.status == 0,
            0x87 => read = c.status == 0 && c.values[0] != 0,
            _ => {}
        }
    }
    t.check("срок у сна и у заявки без ожидания", cut && slept && read);
    close(nh);
    ring_drop(proc_h, base, 16, rh, mo);
}

/// Зарегистрированные дескрипторы (11.4): копия capability в слоте кольца берётся в
/// операциях кольца по `FIXED | слот`; закрытие исходного дескриптора её не трогает, отзыв —
/// действует; вне подачи такого дескриптора нет.
fn ring_fixed_test(t: &mut Checks, clock: u64, proc_h: u64) {
    let base = vm::MAP_BASE + (6 << 30);
    let Some((rh, mo, mut r)) = ring_at(proc_h, base, 16) else {
        t.check("FIXED: кольцо создано", false);
        return;
    };
    let fixed = |slot: u64| ring::FIXED | slot;
    let op = |r: &mut Ring, s: ring::Sqe| {
        r.push(&s);
        r.enter(1, 1, 0);
    };

    let copy = new_handle(dup(clock, rights::READ | rights::DUPLICATE));
    let reg = r.register(0, copy);
    close(copy);
    op(&mut r, clock_sqe(fixed(0), 0, 0x71));
    t.check(
        "RING_REGISTER: копия живёт после закрытия исходного",
        ok(reg)
            && r.pop()
                .is_some_and(|c| c.user_data == 0x71 && c.status == 0 && c.values[0] != 0),
    );
    op(&mut r, clock_sqe(fixed(1), 0, 0x72));
    t.check(
        "FIXED: пустой слот — INVALID_HANDLE",
        next_is(&mut r, 0x72, Error::InvalidHandle.status()),
    );
    op(
        &mut r,
        sqe(sys::NOTIFY_WAIT, 0, 0x73, [fixed(0), 0, 0, 0, 0, 0]),
    );
    t.check(
        "FIXED: тип сверяется — WRONG_TYPE",
        next_is(&mut r, 0x73, Error::WrongType.status()),
    );
    t.check(
        "FIXED в системном вызове — INVALID_HANDLE",
        failed_with(call1(sys::CLOCK_READ, fixed(0)), Error::InvalidHandle),
    );
    let weak = new_handle(dup(clock, rights::READ));
    t.check(
        "RING_REGISTER: слот вне таблицы, без DUPLICATE, само кольцо — отказ",
        failed_with(r.register(ring::FIXED_MAX, clock), Error::InvalidArgs)
            && failed_with(r.register(1, weak), Error::AccessDenied)
            && failed_with(r.register(1, rh), Error::InvalidArgs),
    );
    close(weak);
    op(
        &mut r,
        sqe(sys::RING_REGISTER, 0, 0x74, [rh, 1, clock, 0, 0, 0]),
    );
    t.check(
        "RING_REGISTER в кольце — NOT_SUPPORTED",
        next_is(&mut r, 0x74, Error::NotSupported.status()),
    );

    // Отзыв действует на копию: после REVOKE слот больше не даёт объект.
    let rv = new_handle(call1(sys::REVOKER_CREATE, 0));
    let via = new_handle(mint(clock, rights::READ | rights::DUPLICATE, 0, rv));
    let reg = r.register(2, via);
    op(&mut r, clock_sqe(fixed(2), 0, 0x75));
    let before = next_is(&mut r, 0x75, 0);
    call1(sys::REVOKE, rv);
    op(&mut r, clock_sqe(fixed(2), 0, 0x76));
    t.check(
        "FIXED: отзыв действует на копию",
        ok(reg) && before && next_is(&mut r, 0x76, Error::InvalidHandle.status()),
    );
    close(via);
    close(rv);

    // Очищенный слот — пуст.
    let clear = r.register(0, 0);
    op(&mut r, clock_sqe(fixed(0), 0, 0x77));
    t.check(
        "RING_REGISTER 0 очищает слот",
        ok(clear) && next_is(&mut r, 0x77, Error::InvalidHandle.status()),
    );
    ring_drop(proc_h, base, 16, rh, mo);
}

/// Барьер `DRAIN` (11.4): заявка ждёт однократные, поданные раньше (многократные не
/// держат); ждущая заявка с `DRAIN` держит следующие; уже завершившаяся — нет.
fn ring_drain_test(t: &mut Checks, clock: u64, proc_h: u64) {
    let base = vm::MAP_BASE + (5 << 30);
    let Some((rh, mo, mut r)) = ring_at(proc_h, base, 16) else {
        t.check("DRAIN: кольцо создано", false);
        return;
    };
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    let wait = |flags: u16, ud: u64| sqe(sys::NOTIFY_WAIT, flags, ud, [n, 0, 0, 0, 0, 0]);
    let signal = |bits: u64| syscall(sys::NOTIFY_SIGNAL, [n, bits, 0, 0]);

    // Заявка с DRAIN ждёт однократную, поданную раньше: подача кончается перед ней.
    r.push(&wait(0, 0x61));
    r.push(&clock_sqe(clock, ring::DRAIN, 0x62));
    let held = r.enter(2, 0, 0);
    t.check(
        "DRAIN: подача остановилась перед барьером",
        ok(held) && held[1] == 1 && r.pop().is_none(),
    );
    signal(0b1);
    let woke = r
        .pop()
        .is_some_and(|c| c.user_data == 0x61 && c.status == 0 && c.values[0] == 0b1);
    let after = r.enter(1, 1, 0);
    t.check(
        "DRAIN: после завершения ждущей — взята",
        woke && ok(after) && after[1] == 1 && next_is(&mut r, 0x62, 0),
    );

    // Многократная заявка барьер не держит.
    r.push(&wait(ring::MULTISHOT, 0x63));
    r.push(&clock_sqe(clock, ring::DRAIN, 0x64));
    let multi = r.enter(2, 1, 0);
    let cancel = r.cancel(0x63);
    t.check(
        "DRAIN: многократная заявка не держит",
        ok(multi)
            && multi[1] == 2
            && next_is(&mut r, 0x64, 0)
            && ok(cancel)
            && next_is(&mut r, 0x63, Error::Cancelled.status()),
    );

    // Ждущая заявка с DRAIN держит следующие, пока не завершится.
    r.push(&wait(ring::DRAIN, 0x65));
    r.push(&clock_sqe(clock, 0, 0x66));
    let barrier = r.enter(2, 0, 0);
    signal(0b10);
    let released = r
        .pop()
        .is_some_and(|c| c.user_data == 0x65 && c.values[0] == 0b10);
    let rest = r.enter(1, 1, 0);
    t.check(
        "DRAIN: ждущая заявка с барьером держит следующие",
        ok(barrier) && barrier[1] == 1 && released && ok(rest) && next_is(&mut r, 0x66, 0),
    );

    // Биты уже стоят: заявка с DRAIN завершается сразу и барьера не оставляет.
    signal(0b100);
    r.push(&wait(ring::DRAIN, 0x67));
    r.push(&clock_sqe(clock, 0, 0x68));
    let quick = r.enter(2, 2, 0);
    t.check(
        "DRAIN: завершившаяся сразу не держит",
        ok(quick) && quick[1] == 2 && next_is(&mut r, 0x67, 0) && next_is(&mut r, 0x68, 0),
    );

    // DRAIN с MULTISHOT — INVALID_ARGS: многократная не кончается, барьер ждал бы вечно.
    r.push(&wait(ring::DRAIN | ring::MULTISHOT, 0x69));
    r.enter(1, 1, 0);
    t.check(
        "DRAIN с MULTISHOT — INVALID_ARGS",
        next_is(&mut r, 0x69, Error::InvalidArgs.status()),
    );
    close(n);
    ring_drop(proc_h, base, 16, rh, mo);
}

/// Кольца (11.4): пакет операций за один вход, ошибки в завершениях, цепочки `LINK`,
/// ожидание уведомления без потока (и общая очередь с потоками), чтение канала, защита
/// CQ от переполнения, разбор кольца под ждущим потоком, замер.
/// Сообщение IPC для операции кольца (`ring::MSG_BYTES`): метка, число слов и слова.
fn msg_block(label: u32, words: &[u64]) -> [u64; 8] {
    msg_caps(label, words, &[])
}

/// Сообщение IPC с capabilities для операции кольца: их номера — сразу за словами данных.
fn msg_caps(label: u32, words: &[u64], caps: &[u64]) -> [u64; 8] {
    let mut b = [0u64; 8];
    b[0] = aid_abi::ipc::MsgInfo {
        label,
        words: words.len() as u8,
        caps: caps.len() as u8,
    }
    .encode();
    b[1..1 + words.len()].copy_from_slice(words);
    b[1 + words.len()..1 + words.len() + caps.len()].copy_from_slice(caps);
    b
}

/// Сообщение IPC в буфере `slot` группы (`size` байт с `base`): слово метки, слова, бэдж и
/// право ответа (`ring::MSG_BUF_BYTES`).
fn buf_msg(base: u64, size: u64, slot: u64) -> (u64, [u64; 7], u64, u64) {
    let at = base + slot * size;
    let word = |i: u64| peek(at + 8 * i, 0);
    let mut w = [0u64; 7];
    for (i, x) in w.iter_mut().enumerate() {
        *x = word(ring::BUF_DATA / 8 + i as u64);
    }
    (word(0), w, word(1), word(2))
}

/// Клиент IPC в отдельном потоке: вызов `ep` (метка 7, слова 10 и 20); код 0 — ответ с меткой
/// 8 и словом 30, 2 — `PEER_CLOSED`.
extern "C" fn ring_ipc_client(ep: u64) -> ! {
    let r = ipc(sys::IPC_CALL, ep, 7, 2, [10, 20, 0, 0, 0, 0, 0]);
    exit(match r.status {
        0 if r.label() == 8 && r.w[0] == 30 => 0,
        s if s == Error::PeerClosed.status() => 2,
        _ => 1,
    })
}

/// Отправитель IPC в отдельном потоке: `send` в `ep` (метка 5, слово 55).
extern "C" fn ring_ipc_sender(ep: u64) -> ! {
    let r = ipc(sys::IPC_SEND, ep, 5, 1, [55, 0, 0, 0, 0, 0, 0]);
    exit(if r.status == 0 { 0 } else { 1 })
}

/// IPC в кольце (11.4, ADR 031): вызов из кольца потоку-серверу и вызов потока к
/// кольцу-серверу, кольцо — кольцу, отправка в очередь и общий порядок с потоками, отмена в
/// очереди и после доставки, закрытая точка входа, разобранное кольцо-сервер и ушедший без
/// ответа сервер, права ответа, буферы групп, `LINK` через ждущий ответа вызов, исключение
/// потока, обработчик которого — кольцо.
#[allow(clippy::too_many_arguments)]
fn ring_ipc_test(
    t: &mut Checks,
    log: u64,
    clock: u64,
    proc_h: u64,
    ctl_h: u64,
    main_core: u64,
    pkg: u64,
) {
    const BUF: u64 = 128;
    let base = vm::MAP_BASE + (14 << 30);
    let Some((rh, mo, mut r)) = ring_at(proc_h, base, 32) else {
        t.check("IPC в кольце: кольцо создано", false);
        return;
    };
    let bufs = vm::MAP_BASE + (15 << 30);
    let bmo = new_handle(memobj(vm::ALIGN));
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    let set = ok(aspace_map(proc_h, bmo, bufs, 0, vm::ALIGN, rw))
        && ok(r.buffers(0, bufs, BUF, 16))
        && ok(r.buffers(1, bufs + 16 * BUF, ring::BUF_DATA, 1));
    t.check("IPC в кольце: группы буферов", set);
    let cancelled = Error::Cancelled.status();
    let peer_closed = Error::PeerClosed.status();
    let info = |label: u32, n: u8| aid_abi::ipc::MsgInfo::new(label, n).encode();
    // Завершение с сообщением в буфере группы 0: метка, слова, бэдж, право; буфер — обратно.
    let take_msg = |r: &mut Ring, ud: u64| -> Option<(u64, [u64; 7], u64, u64)> {
        let c = r.pop()?;
        if c.user_data != ud || c.status != 0 || c.flags & ring::BUFFER == 0 {
            return None;
        }
        let m = buf_msg(bufs, BUF, c.values[1]);
        r.buf_return(0, 1 << c.values[1]);
        (m.0 == c.values[0]).then_some(m)
    };

    // Вызов из кольца потоку-серверу: ответ — в буфере группы, взятом при подаче.
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let (echo, esc) = spawn_echo(proc_h, ctl_h, 6, ep, main_core);
    let m = msg_block(41, &[1, 2, 3]);
    r.push(&sqe(
        sys::IPC_CALL,
        0,
        1,
        [ep, m.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(1, 1, 0);
    t.check(
        "IPC_CALL из кольца: ответ потока-сервера — в буфере",
        take_msg(&mut r, 1)
            .is_some_and(|(i, w, _, _)| i == info(42, 7) && w == [2, 3, 4, 1, 1, 1, 0]),
    );
    // Замер (AID Labs): круг IPC_CALL из кольца потоку-серверу на том же ЦП-ядре — подача,
    // доставка, ответ в буфер группы, завершение, возврат буфера.
    let mut answered = true;
    let t0 = now(clock);
    for i in 0..BENCH_ROUNDS {
        let ud = 0x1000 + i;
        bench_ring_call(&mut r, ep, m.as_ptr() as u64, ud);
        answered &= take_msg(&mut r, ud).is_some();
    }
    let ring_ns = (now(clock) - t0) / BENCH_ROUNDS;
    t.check("IPC_CALL из кольца: круги замера", answered);
    // Сообщение на границе страницы: метка поперёк границы, слова — сразу за ней на следующей
    // странице и поперёк границы. Ядро читает блок из первой страницы одним обходом таблиц, а
    // остаток — со следующей (AID Labs, H21); граница 32 КиБ кратна любой грануле.
    let edge = bufs + (32 << 10);
    let across = [4u64, 8, 24].iter().all(|&back| {
        let at = edge - back;
        // SAFETY: [at, at + 64) — внутри объекта буферов `bmo`, отображённого на чтение и
        // запись (64 КиБ с `bufs`); группы буферов кончаются задолго до 32 КиБ.
        unsafe { core::ptr::copy_nonoverlapping(m.as_ptr().cast::<u8>(), at as *mut u8, 64) };
        let ud = 0x2000 + back;
        r.push(&sqe(sys::IPC_CALL, 0, ud, [ep, at, 0, 0, 0, 0]));
        r.enter(1, 1, 0);
        take_msg(&mut r, ud)
            .is_some_and(|(i, w, _, _)| i == info(42, 7) && w == [2, 3, 4, 1, 1, 1, 0])
    });
    t.check("IPC_CALL из кольца: сообщение поперёк границы страницы", across);
    let mut c = [0u8; 20];
    write_parts(log, &["@ringipc call_ns=", decimal(ring_ns, &mut c)]);
    // Ждущий ответа вызов держит цепочку: следующее звено — после ответа.
    r.push(&sqe(
        sys::IPC_CALL,
        ring::LINK,
        2,
        [ep, m.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.push(&clock_sqe(clock, 0, 3));
    let held = r.enter(2, 1, 0);
    let reply = take_msg(&mut r, 2).is_some();
    let rest = r.enter(1, 1, 0);
    t.check(
        "IPC_CALL из кольца с LINK: следующее звено — после ответа",
        ok(held) && held[1] == 1 && reply && ok(rest) && next_is(&mut r, 3, 0),
    );
    // Сервер ушёл, не ответив: клиенту-заявке — PEER_CLOSED.
    let die = msg_block(LABEL_DIE, &[]);
    r.push(&sqe(
        sys::IPC_CALL,
        0,
        4,
        [ep, die.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(1, 1, 0);
    t.check(
        "IPC_CALL из кольца: сервер ушёл без ответа — PEER_CLOSED",
        next_is(&mut r, 4, peer_closed) && wait_dead(clock, &[echo]) && thread_code(echo) == 7,
    );
    close(echo);
    close(esc);

    // Вызов потока к кольцу-серверу: сообщение и право ответа — в буфере; ответ из кольца
    // приходит потоку в регистры.
    let ep2 = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let badged = new_handle(mint(ep2, rights::WRITE, 0x77, 0));
    r.push(&sqe(
        sys::IPC_RECV,
        ring::MULTISHOT,
        10,
        [ep2, 0, 0, 0, 0, 0],
    ));
    r.enter(1, 0, 0);
    let top = STACKS[7].0.get() as u64 + WORKER_STACK as u64;
    let client = new_handle(syscall(
        sys::THREAD_CREATE,
        [proc_h, ring_ipc_client as *const () as u64, top, badged],
    ));
    call1(sys::THREAD_START, client);
    r.enter(0, 1, 0);
    let got = r.pop();
    let req = got.and_then(|c| {
        (c.user_data == 10 && c.status == 0 && c.more()).then(|| {
            let m = buf_msg(bufs, BUF, c.values[1]);
            r.buf_return(0, 1 << c.values[1]);
            m
        })
    });
    let token = req.map_or(0, |(_, _, _, token)| token);
    let answer = msg_block(8, &[30]);
    r.push(&sqe(
        sys::IPC_REPLY,
        0,
        11,
        [token, answer.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(1, 1, 0);
    t.check(
        "IPC_CALL потока к кольцу-серверу: сообщение, бэдж, ответ из кольца",
        req.is_some_and(|(i, w, badge, token)| {
            i == info(7, 2) && w[..2] == [10, 20] && badge == 0x77 && token != 0
        }) && next_is(&mut r, 11, 0)
            && wait_dead(clock, &[client])
            && thread_code(client) == 0,
    );
    close(client);
    r.push(&sqe(
        sys::IPC_REPLY,
        0,
        12,
        [token, answer.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.push(&sqe(
        sys::IPC_REPLY,
        0,
        13,
        [0xdead_0001, answer.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(2, 2, 0);
    t.check(
        "IPC_REPLY в кольце: использованное и чужое право — BAD_STATE",
        next_is(&mut r, 12, Error::BadState.status())
            && next_is(&mut r, 13, Error::BadState.status()),
    );
    r.cancel(10);
    let stopped = next_is(&mut r, 10, cancelled);

    // Кольцо — кольцу: получатель и клиент в одном кольце.
    let ep3 = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let q = msg_block(21, &[100]);
    r.push(&sqe(sys::IPC_RECV, 0, 20, [ep3, 0, 0, 0, 0, 0]));
    r.push(&sqe(
        sys::IPC_CALL,
        0,
        21,
        [ep3, q.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(2, 1, 0);
    let req = take_msg(&mut r, 20);
    let a = msg_block(22, &[200, 201]);
    r.push(&sqe(
        sys::IPC_REPLY,
        0,
        22,
        [req.map_or(0, |m| m.3), a.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(1, 2, 0);
    t.check(
        "IPC в кольце: кольцо — кольцу",
        stopped
            && req.is_some_and(|(i, w, _, token)| i == info(21, 1) && w[0] == 100 && token != 0)
            // Ответ ложится в CQ, пока исполняется IPC_REPLY, — раньше его завершения.
            && take_msg(&mut r, 21).is_some_and(|(i, w, _, _)| i == info(22, 2) && w[..2] == [200, 201])
            && next_is(&mut r, 22, 0),
    );
    // Отмена вызова, сообщение которого уже принято: CANCELLED; ответ потом уходит в никуда, а
    // буфер под ответ возвращается в группу (группу можно заменить — все буферы свободны).
    r.push(&sqe(sys::IPC_RECV, 0, 23, [ep3, 0, 0, 0, 0, 0]));
    r.push(&sqe(
        sys::IPC_CALL,
        0,
        24,
        [ep3, q.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(2, 1, 0);
    let req = take_msg(&mut r, 23);
    let c = r.cancel(24);
    let undone = ok(c) && next_is(&mut r, 24, cancelled);
    r.push(&sqe(
        sys::IPC_REPLY,
        0,
        25,
        [req.map_or(0, |m| m.3), a.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(1, 1, 0);
    t.check(
        "IPC в кольце: отмена принятого вызова — ответ в никуда, буфер свободен",
        req.is_some()
            && undone
            && next_is(&mut r, 25, 0)
            && r.pop().is_none()
            && ok(r.buffers(0, bufs, BUF, 16)),
    );

    // Отправка из кольца в очередь: потоки и заявки — по порядку постановки; без получателя
    // TRY_SEND — WOULD_BLOCK; отменённая в очереди заявка сообщения не оставляет.
    let ep4 = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let sender = new_handle(syscall(
        sys::THREAD_CREATE,
        [proc_h, ring_ipc_sender as *const () as u64, top, ep4],
    ));
    call1(sys::THREAD_START, sender);
    wait_blocked(clock, sender);
    let s6 = msg_block(6, &[66]);
    let s9 = msg_block(9, &[99]);
    r.push(&sqe(
        sys::IPC_SEND,
        0,
        30,
        [ep4, s6.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.push(&sqe(
        sys::IPC_CALL,
        0,
        31,
        [ep4, s6.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(2, 0, 0);
    let c = r.cancel(31);
    let undone = ok(c) && next_is(&mut r, 31, cancelled);
    r.push(&sqe(
        sys::IPC_SEND,
        0,
        32,
        [ep4, s9.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(1, 0, 0);
    let first = ipc(sys::IPC_RECV, ep4, 0, 0, [0; 7]);
    let second = ipc(sys::IPC_RECV, ep4, 0, 0, [0; 7]);
    let third = ipc(sys::IPC_RECV, ep4, 0, 0, [0; 7]);
    r.push(&sqe(
        sys::IPC_TRY_SEND,
        0,
        33,
        [ep4, s9.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(1, 1, 0);
    t.check(
        "IPC_SEND из кольца: общая очередь с потоками, отмена, TRY_SEND",
        undone
            && first.status == 0
            && first.label() == 5
            && first.w[0] == 55
            && second.status == 0
            && second.label() == 6
            && second.w[0] == 66
            && third.status == 0
            && third.label() == 9
            && next_is(&mut r, 30, 0)
            && next_is(&mut r, 32, 0)
            && next_is(&mut r, 33, Error::WouldBlock.status())
            && wait_dead(clock, &[sender])
            && thread_code(sender) == 0,
    );
    close(sender);

    // Закрытая точка входа: получателю и отправителю-заявкам — PEER_CLOSED.
    r.push(&sqe(sys::IPC_RECV, 0, 40, [ep3, 0, 0, 0, 0, 0]));
    r.push(&sqe(
        sys::IPC_SEND,
        0,
        41,
        [ep4, s6.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(2, 0, 0);
    close(ep3);
    close(ep4);
    t.check(
        "IPC в кольце: закрытая точка входа — PEER_CLOSED",
        next_is(&mut r, 40, peer_closed) && next_is(&mut r, 41, peer_closed),
    );

    // Буферы под ответ: группы нет — BAD_STATE, мал буфер — BUFFER_TOO_SMALL, свободных нет
    // — NO_RESOURCES.
    r.push(&sqe(
        sys::IPC_CALL,
        0,
        50,
        [ep, m.as_ptr() as u64, 3, 0, 0, 0],
    ));
    r.push(&sqe(
        sys::IPC_CALL,
        0,
        51,
        [ep, m.as_ptr() as u64, 1, 0, 0, 0],
    ));
    r.enter(2, 2, 0);
    let groups = next_is(&mut r, 50, Error::BadState.status())
        && next_is(&mut r, 51, Error::BufferTooSmall.status());
    r.buffers(2, bufs + 20 * BUF, BUF, 1);
    let ep5 = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    r.push(&sqe(
        sys::IPC_CALL,
        0,
        52,
        [ep5, m.as_ptr() as u64, 2, 0, 0, 0],
    ));
    r.push(&sqe(
        sys::IPC_CALL,
        0,
        53,
        [ep5, m.as_ptr() as u64, 2, 0, 0, 0],
    ));
    r.enter(2, 1, 0);
    let exhausted = next_is(&mut r, 53, Error::NoResources.status());
    r.cancel(52);
    t.check(
        "IPC_CALL из кольца: группа буфера под ответ",
        groups && exhausted && next_is(&mut r, 52, cancelled),
    );

    // Кольцо-сервер разобрано с невыданным ответом: клиенту-потоку — PEER_CLOSED.
    let base2 = vm::MAP_BASE + (16 << 30);
    if let Some((rh2, mo2, mut r2)) = ring_at(proc_h, base2, 8) {
        r2.buffers(0, bufs + 24 * BUF, BUF, 4);
        r2.push(&sqe(sys::IPC_RECV, 0, 60, [ep5, 0, 0, 0, 0, 0]));
        r2.enter(1, 0, 0);
        let client = new_handle(syscall(
            sys::THREAD_CREATE,
            [proc_h, ring_ipc_client as *const () as u64, top, ep5],
        ));
        call1(sys::THREAD_START, client);
        r2.enter(0, 1, 0);
        let taken = r2.pop().is_some_and(|c| c.user_data == 60 && c.status == 0);
        ring_drop(proc_h, base2, 8, rh2, mo2);
        t.check(
            "IPC: кольцо-сервер разобрано — клиенту PEER_CLOSED",
            taken && wait_dead(clock, &[client]) && thread_code(client) == 2,
        );
        close(client);
    } else {
        t.check("IPC: второе кольцо создано", false);
    }

    // Capabilities в кольце (ADR 036): вызов из кольца со своей capability — кольцу же
    // (IPC_RECV), ответ из кольца возвращает её. Процесс один: номера новые, объект тот же.
    let ep6 = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    let sig_rights = rights::SIGNAL | rights::TRANSFER;
    let sig = new_handle(dup(n, sig_rights));
    let with_caps =
        |label: u32, words: u8, caps: u8| aid_abi::ipc::MsgInfo { label, words, caps }.encode();
    let qc = msg_caps(61, &[5], &[sig]);
    r.push(&sqe(sys::IPC_RECV, 0, 80, [ep6, 0, 0, 0, 0, 0]));
    r.push(&sqe(
        sys::IPC_CALL,
        0,
        81,
        [ep6, qc.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(2, 1, 0);
    let req = take_msg(&mut r, 80);
    let got = req.map_or(0, |(_, w, _, _)| w[1]);
    let there = req.is_some_and(|(i, w, _, _)| i == with_caps(61, 1, 1) && w[0] == 5)
        && failed_with(inspect(sig), Error::InvalidHandle)
        && inspect(got)[1] == u64::from(obj::NOTIFICATION);
    let ac = msg_caps(62, &[], &[got]);
    r.push(&sqe(
        sys::IPC_REPLY,
        0,
        82,
        [req.map_or(0, |m| m.3), ac.as_ptr() as u64, 0, 0, 0, 0],
    ));
    // Ответ, который ядро не примет, оставит вызов ждать: ждать его не дольше секунды и
    // снять, чтобы его завершение не легло в чужую проверку.
    r.enter(1, 2, 1_000_000_000);
    let back = take_msg(&mut r, 81);
    let replied = next_is(&mut r, 82, 0);
    if back.is_none() {
        r.cancel(81);
        while r.pop().is_some() {}
    }
    let home = back.map_or(0, |(_, w, _, _)| w[0]);
    let returned = back.is_some_and(|(i, _, _, _)| i == with_caps(62, 0, 1))
        && replied
        && failed_with(inspect(got), Error::InvalidHandle)
        && ok(syscall(sys::NOTIFY_SIGNAL, [home, 4, 0, 0]));
    t.check(
        "IPC в кольце: capability туда и обратно — номера новые, объект тот же",
        there && returned && call1(sys::NOTIFY_WAIT, n)[1] == 4,
    );
    // Отправка из кольца в очередь: до доставки capability у процесса-отправителя, затем —
    // у получателя-потока.
    let sig4 = new_handle(dup(n, sig_rights));
    let qs = msg_caps(64, &[7], &[sig4]);
    r.push(&sqe(
        sys::IPC_SEND,
        0,
        83,
        [ep6, qs.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(1, 0, 0);
    let early = r.pop();
    let waiting = early.is_none() && ok(inspect(sig4));
    let m = waiting.then(|| ipc(sys::IPC_RECV, ep6, 0, 0, [0; 7]));
    let sent = waiting && next_is(&mut r, 83, 0);
    let taken = m.map_or(0, |m| m.w[1]);
    t.check(
        "IPC_SEND из кольца в очередь: capability у отправителя до доставки, затем у получателя",
        m.is_some_and(|m| m.status == 0 && m.label() == 64 && m.caps() == 1 && m.w[0] == 7)
            && sent
            && failed_with(inspect(sig4), Error::InvalidHandle)
            && inspect(taken)[1] == u64::from(obj::NOTIFICATION),
    );
    let weak = new_handle(dup(n, rights::SIGNAL));
    let bad = msg_caps(63, &[], &[weak]);
    r.push(&sqe(
        sys::IPC_TRY_SEND,
        0,
        84,
        [ep6, bad.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(1, 1, 0);
    let denied = next_is(&mut r, 84, Error::AccessDenied.status());
    t.check(
        "IPC в кольце: capability без TRANSFER — ACCESS_DENIED",
        denied && ok(inspect(weak)),
    );
    // Буфер группы получателя не отображён: запись сообщения срывается после переноса —
    // копия у получателя убирается, отправителю capability снова видна, получатель кончается
    // ошибкой, а посылка — WOULD_BLOCK (других получателей нет).
    let hole = vm::MAP_BASE + (17 << 30);
    let grp = ok(r.buffers(3, hole, BUF, 1));
    r.push(&sqe(sys::IPC_RECV, 0, 85, [ep6, 3, 0, 0, 0, 0]));
    r.enter(1, 0, 0);
    let mo2 = new_handle(memobj(vm::ALIGN));
    let before = free_slots(clock);
    let st = ipc_caps(sys::IPC_TRY_SEND, ep6, 1, 0, 1, [mo2, 0, 0, 0, 0, 0, 0]).status;
    let failed = r.pop().is_some_and(|c| c.user_data == 85 && c.status < 0);
    t.check(
        "IPC в кольце: запись в буфер сорвалась — capability у отправителя, копии нет",
        grp && failed
            && st == Error::WouldBlock.status()
            && inspect(mo2)[1] == u64::from(obj::MEMOBJ)
            && free_slots(clock) == before,
    );
    for h in [mo2, weak, taken, home, n, ep6] {
        close(h);
    }

    // Исключение потока, обработчик которого — кольцо: сообщение об исключении — в буфер,
    // решение (`TERMINATE`) — ответом из кольца.
    let ctl = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let exc = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let handler = new_handle(mint(exc, rights::WRITE, 0xe1, 0));
    r.push(&sqe(sys::IPC_RECV, 0, 70, [exc, 0, 0, 0, 0, 0]));
    r.enter(1, 0, 0);
    let (probe, pth) = spawn_probe(pkg, ctl, log);
    let hello = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
    let set = ok(syscall(sys::EXCEPTION_SET, [probe, handler, 0, 0]));
    ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
    r.enter(0, 1, 0);
    let e = take_msg(&mut r, 70);
    let verdict = msg_block(exception::TERMINATE, &[43]);
    r.push(&sqe(
        sys::IPC_REPLY,
        0,
        71,
        [e.map_or(0, |m| m.3), verdict.as_ptr() as u64, 0, 0, 0, 0],
    ));
    r.enter(1, 1, 0);
    t.check(
        "исключение — кольцу-обработчику: сообщение в буфере, решение из кольца",
        probe != 0
            && hello.status == 0
            && set
            && e.is_some_and(|(i, w, badge, _)| {
                let label = (i >> 32) as u32;
                exception::is_exception(label)
                    && exception::class(label) == EC_BRK64
                    && w[0] & 0xffff == PROBE_BRK_IMM
                    && badge == 0xe1
            })
            && next_is(&mut r, 71, 0)
            && process_code(clock, probe, pth) == Some(43),
    );
    for h in [probe, pth, handler, exc, ctl] {
        close(h);
    }

    for h in [ep5, badged, ep2, ep] {
        close(h);
    }
    ring_drop(proc_h, base, 32, rh, mo);
    aspace_unmap(proc_h, bufs, vm::ALIGN);
    close(bmo);
}

/// Метки и режимы программы ringcheck: настройка, «приём поставлен», «узор положен», итог;
/// проверки на своём кольце и два процесса общего кольца.
const RC_SETUP: u32 = 1;
const RC_ARMED: u32 = 2;
const RC_READY: u32 = 3;
const RC_REPORT: u32 = 4;
const RC_CHECK: u32 = 1;
const RC_SHARED_A: u32 = 2;
const RC_SHARED_B: u32 = 3;
const RC_FOREIGN: u32 = 4;
const RC_POLL: u32 = 5;
/// Заявок в кольце ringcheck и где у неё кольцо и буферы.
const RC_ENTRIES: u32 = 16;
const RC_RING_VA: u64 = vm::MAP_BASE;
const RC_BUFS_VA: u64 = vm::MAP_BASE + (1 << 30);

/// Программа ringcheck: журнал, точка входа к init и часы (копировать — для слота кольца).
fn spawn_ringcheck(pkg: u64, log: u64, ctl: u64, clock: u64) -> (u64, u64) {
    let caps = [
        new_handle(dup(log, rights::WRITE | rights::TRANSFER)),
        new_handle(dup(ctl, rights::WRITE | rights::TRANSFER)),
        new_handle(dup(
            clock,
            rights::READ | rights::DUPLICATE | rights::TRANSFER,
        )),
    ];
    let r = spawn(pkg, "ringcheck", &caps.map(|h| h as u32), 0);
    if ok(r) {
        return (r[1], r[2]);
    }
    for h in caps {
        close(h);
    }
    (0, 0)
}

/// Принять `SETUP` от ringcheck `child` и ответить режимом `mode`: объект кольца `ring_mo`
/// и буферы `bufs_mo` — в его память, capability кольца `ring_h` и, если не 0, `extra` — в
/// ответе. `false` — не вышло (тогда программа завершится сама, итога не будет).
fn ringcheck_setup(
    ctl: u64,
    child: u64,
    mode: u32,
    ring_mo: u64,
    bufs_mo: u64,
    ring_h: u64,
    extra: u64,
) -> bool {
    let req = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
    let size = (ring::bytes(RC_ENTRIES) as u64).next_multiple_of(vm::ALIGN);
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    let mapped = req.status == 0
        && req.label() == RC_SETUP
        && ok(aspace_map(child, ring_mo, RC_RING_VA, 0, size, rw))
        && ok(aspace_map(child, bufs_mo, RC_BUFS_VA, 0, vm::ALIGN, rw));
    let caps = if extra != 0 { 2 } else { 1 };
    let w = [
        RC_RING_VA,
        u64::from(RC_ENTRIES),
        RC_BUFS_VA,
        ring_h,
        extra,
        0,
        0,
    ];
    let label = if mapped { mode } else { 0 };
    ipc_caps(sys::IPC_REPLY, 0, label, 3, caps, w).status == 0 && mapped
}

/// Итог ringcheck (`REPORT`: пройдено, провалено), с ответом на него.
fn ringcheck_report(ctl: u64) -> Option<(u64, u64)> {
    let r = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
    ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
    (r.status == 0 && r.label() == RC_REPORT).then_some((r.w[0], r.w[1]))
}

/// Программа проверки колец (11.4) в отдельном процессе: сценарии на своём кольце, кольцо
/// которой init создал и отдал capability в сообщении. Затем общее кольцо двух процессов:
/// первый ставит группу буферов в своей памяти, слот `FIXED` и ждущий приём и завершается;
/// второй — обычно в его же слоте процесса (занимается младший свободный) — получает то же кольцо и свою память
/// на месте буферов первого. Сообщение на точку входа приёму первого лечь некуда, слот
/// первого второму недоступен (`process::Ident`, ADR 036).
fn ringcheck_test(t: &mut Checks, log: u64, clock: u64, pkg: u64) {
    let ctl = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let size = (ring::bytes(RC_ENTRIES) as u64).next_multiple_of(vm::ALIGN);
    let (child, th) = spawn_ringcheck(pkg, log, ctl, clock);
    let mo = new_handle(memobj(size));
    let bufs = new_handle(memobj(vm::ALIGN));
    let rh = new_handle(syscall(sys::RING_CREATE, [mo, u64::from(RC_ENTRIES), 0, 0]));
    let set = child != 0 && ringcheck_setup(ctl, child, RC_CHECK, mo, bufs, rh, 0);
    let report = if set { ringcheck_report(ctl) } else { None };
    t.check(
        "ringcheck: кольца из отдельного процесса — все проверки",
        report.is_some_and(|(passed, failed)| passed >= 9 && failed == 0)
            && process_code(clock, child, th) == Some(0),
    );
    for h in [child, th, rh, mo, bufs] {
        close(h);
    }

    // Общее кольцо: init держит свою копию capability, пока процессы меняются.
    let mo2 = new_handle(memobj(size));
    let rh2 = new_handle(syscall(
        sys::RING_CREATE,
        [mo2, u64::from(RC_ENTRIES), 0, 0],
    ));
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let (a, ath) = spawn_ringcheck(pkg, log, ctl, clock);
    let bufs_a = new_handle(memobj(vm::ALIGN));
    let ring_a = new_handle(dup(rh2, rights::SAME));
    let recv_a = new_handle(dup(ep, rights::READ | rights::TRANSFER));
    let set_a = a != 0 && ringcheck_setup(ctl, a, RC_SHARED_A, mo2, bufs_a, ring_a, recv_a);
    let armed = set_a && {
        let m = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
        ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
        m.status == 0 && m.label() == RC_ARMED && m.w[0] == 1
    };
    let a_done = process_code(clock, a, ath) == Some(0);
    // Последние ссылки на первый процесс: его слот свободен.
    for h in [a, ath, ring_a, recv_a, bufs_a] {
        close(h);
    }
    let (b, bth) = spawn_ringcheck(pkg, log, ctl, clock);
    let bufs_b = new_handle(memobj(vm::ALIGN));
    let ring_b = new_handle(dup(rh2, rights::SAME));
    let set_b = b != 0 && ringcheck_setup(ctl, b, RC_SHARED_B, mo2, bufs_b, ring_b, 0);
    let ready = set_b && {
        let m = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
        m.status == 0 && m.label() == RC_READY
    };
    // Ждёт только приём первого процесса: сообщение ему лечь некуда, других получателей нет.
    let cap = new_handle(dup(clock, rights::READ | rights::TRANSFER));
    let sent = ipc_caps(sys::IPC_TRY_SEND, ep, 7, 1, 1, [9, cap, 0, 0, 0, 0, 0]).status;
    if ready {
        ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
    }
    let report = if ready { ringcheck_report(ctl) } else { None };
    t.check(
        "ringcheck: общее кольцо после смерти процесса — ни памяти, ни слота новому",
        armed
            && a_done
            && sent == Error::WouldBlock.status()
            && ok(inspect(cap))
            && report.is_some_and(|(passed, failed)| passed == 3 && failed == 0)
            && process_code(clock, b, bth) == Some(0),
    );
    for h in [b, bth, ring_b, bufs_b, cap, ep, rh2, mo2] {
        close(h);
    }

    // Чужая группа (ADR 042): init — живой владелец группы 0 общего кольца (буферы — в его
    // адресах); второй процесс кольца не может ни заменить её, ни вернуть её буферы.
    let mo3 = new_handle(memobj(size));
    let rh3 = new_handle(syscall(
        sys::RING_CREATE,
        [mo3, u64::from(RC_ENTRIES), 0, 0],
    ));
    let init_bufs = vm::MAP_BASE + (20 << 30);
    let own = ok(syscall8(
        sys::RING_BUFFERS,
        [rh3, 0, init_bufs, 128, 4, 0, 0, 0],
    )) && ok(syscall(sys::RING_REGISTER, [rh3, 0, clock, 0]));
    let [_, ch_a, ch_b, _] = call1(sys::CHANNEL_CREATE, 0);
    let (f, fth) = spawn_ringcheck(pkg, log, ctl, clock);
    let bufs_f = new_handle(memobj(vm::ALIGN));
    let ring_f = new_handle(dup(rh3, rights::SAME));
    let set_f = f != 0 && ringcheck_setup(ctl, f, RC_FOREIGN, mo3, bufs_f, ring_f, ch_b);
    // Заявка ребёнка поставлена, его группа 1 снята: init заводит группу 1 у себя и пишет в
    // канал — сообщение не должно лечь в буферы init.
    let swapped = set_f && {
        let m = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
        let ready = m.status == 0 && m.label() == RC_ARMED && m.w[0] == 1;
        let taken = ready
            && ok(syscall8(
                sys::RING_BUFFERS,
                [rh3, 1, init_bufs + 0x1000, 128, 4, 0, 0, 0],
            ))
            && ok(ch_write(ch_a, b"foreign", &[]));
        ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
        taken
    };
    let report = if set_f { ringcheck_report(ctl) } else { None };
    t.check(
        "ringcheck: чужие группа буферов и слот общего кольца — ни замены, ни возврата, ни доставки",
        own && swapped
            && report.is_some_and(|(passed, failed)| passed == 6 && failed == 0)
            && process_code(clock, f, fth) == Some(0),
    );
    for h in [f, fth, ring_f, bufs_f, ch_a, rh3, mo3, ctl] {
        close(h);
    }
}

/// Кольцо проверки опроса от имени ringcheck (init — второй процесс кольца).
const POLL_RING_VA: u64 = vm::MAP_BASE + (21 << 30);
const POLL_RING_ENTRIES: u32 = ring::ENTRIES_MAX;
/// Подающему потоку — остановиться.
static POLL_STOP: AtomicBool = AtomicBool::new(false);
/// Что подающий поток кладёт в SQ, кроме заявок, которые сразу кончаются.
const FEED_PLAIN: u32 = 0;
/// Первое место — сон 1 мс с меткой `POLL_MARK`.
const FEED_SLEEP: u32 = 1;
/// Последнее место — голова цепочки `HANDLE_DUP` часов (`LINK | UNDO`, метка `POLL_MARK`),
/// первое — её конец `HANDLE_CLOSE` результата головы: голова — последняя заявка прохода.
const FEED_CHAIN: u32 = 2;
/// Вместо `RING_POLL` — `NOTIFY_CREATE`: опрос создаёт объекты от имени владельца (AUD-04).
const FEED_CREATE: u32 = 3;
static POLL_MODE: AtomicU32 = AtomicU32::new(FEED_PLAIN);
/// Метка, часы для заявок; пришло ли завершение с меткой со статусом 0 и (в `FEED_CHAIN`) с
/// другим статусом.
static POLL_MARK: AtomicU64 = AtomicU64::new(0);
static POLL_CLOCK: AtomicU64 = AtomicU64::new(0);
static POLL_SEEN: AtomicBool = AtomicBool::new(false);
static POLL_BAD: AtomicBool = AtomicBool::new(false);

/// Слово заголовка кольца проверки опроса.
fn poll_word(offset: usize) -> &'static AtomicU32 {
    // SAFETY: кольцо отображено по `POLL_RING_VA` (чтение и запись), пока идёт проверка;
    // слова заголовка выровнены на 4, ядро пишет их одновременно — доступ только атомарный.
    unsafe { AtomicU32::from_ptr((POLL_RING_VA as usize + offset) as *mut u32) }
}

/// Голова SQ кольца проверки опроса — сколько заявок взяло ядро.
fn poll_sq_head() -> u32 {
    poll_word(ring::SQ_HEAD).load(Ordering::Acquire)
}

/// Подающий поток: SQ кольца проверки опроса всё время полна заявок, которые сразу
/// кончаются (`RING_POLL` в кольце — `NOT_SUPPORTED`), CQ всё время пуста — до `POLL_STOP`.
/// Все места SQ заполнены, поэтому подача — только сдвиг хвоста SQ, а разбор CQ — сдвиг её
/// головы: опрос не застаёт SQ пустой. Особые заявки — по `POLL_MODE` (на каждом круге SQ);
/// завершения с меткой отмечаются в `POLL_SEEN` и `POLL_BAD`.
extern "C" fn poll_feeder(rh: u64) -> ! {
    // SAFETY: кольцо отображено по `POLL_RING_VA`; основной поток init его не трогает, пока
    // этот поток жив.
    let mut r = unsafe { Ring::attach(rh, POLL_RING_VA as *mut u8, POLL_RING_ENTRIES) };
    let mode = POLL_MODE.load(Ordering::Acquire);
    let mark = if matches!(mode, FEED_PLAIN | FEED_CREATE) {
        0
    } else {
        POLL_MARK.load(Ordering::Acquire)
    };
    let clock = POLL_CLOCK.load(Ordering::Relaxed);
    match mode {
        FEED_SLEEP => r.push(&sqe(sys::CLOCK_SLEEP, 0, mark, [clock, 1_000_000, 0, 0, 0, 0])),
        FEED_CHAIN => r.push(&sqe(
            sys::HANDLE_CLOSE,
            0,
            mark + 1,
            [ring::result(0, 0), 0, 0, 0, 0, 0],
        )),
        _ => true,
    };
    let op = if mode == FEED_CREATE {
        sqe(sys::NOTIFY_CREATE, 0, 0x9d, [0; 6])
    } else {
        sqe(sys::RING_POLL, 0, 0x9f, [0; 6])
    };
    let keep = u32::from(mode == FEED_CHAIN);
    while r.sq_space() > keep && r.push(&op) {}
    if mode == FEED_CHAIN {
        let dup = [clock, u64::from(rights::SAME), 0, 0, 0, 0];
        r.push(&sqe(sys::HANDLE_DUP, ring::LINK | ring::UNDO, mark, dup));
    }
    let (sq_tail, cq_head) = (poll_word(ring::SQ_TAIL), poll_word(ring::CQ_HEAD));
    let cq_tail = poll_word(ring::CQ_TAIL);
    while !POLL_STOP.load(Ordering::Acquire) {
        let tail = cq_tail.load(Ordering::Acquire);
        let mut i = cq_head.load(Ordering::Relaxed);
        while mark != 0 && i != tail {
            let at = ring::cq_offset(POLL_RING_ENTRIES, i & (2 * POLL_RING_ENTRIES - 1));
            let cqe = (POLL_RING_VA as usize + at) as *const u64;
            // SAFETY: завершение — внутри отображения кольца, выровнено на 32; ядро его не
            // трогает, пока голова CQ не сдвинута, а хвост прочитан с Acquire.
            let (ud, st) = unsafe { (cqe.read_volatile(), cqe.add(1).read_volatile()) };
            if ud == mark && st as u32 == 0 {
                POLL_SEEN.store(true, Ordering::Release);
            } else if ud == mark && mode == FEED_CHAIN {
                POLL_BAD.store(true, Ordering::Release);
            }
            i = i.wrapping_add(1);
        }
        cq_head.store(tail, Ordering::Release);
        sq_tail.store(
            poll_sq_head().wrapping_add(POLL_RING_ENTRIES),
            Ordering::Release,
        );
        r.kick();
    }
    exit(0)
}

/// Опрос от имени завершающегося процесса (ADR 042, MDI-05): ringcheck ставит режим опроса
/// общего кольца, init держит его SQ полной с другого ЦП-ядра, и ringcheck завершается.
/// Проход опроса не держит адресное пространство владельца без предела: разбор кончается,
/// а с ним и опрос от его имени (голова SQ стоит). Подающий поток и опрос — на ЦП-ядрах,
/// где нет ни init, ни ringcheck (разбор идёт на ЦП-ядре его потока): нужно до четырёх.
#[allow(clippy::too_many_arguments)]
fn ring_poll_owner_test(
    t: &mut Checks,
    log: u64,
    clock: u64,
    proc_h: u64,
    ctl_h: u64,
    pkg: u64,
    online: u64,
    main_core: u64,
) {
    const MS: u64 = 1_000_000;
    if online < 3 {
        return;
    }
    let Some((rh, mo, _)) = ring_at(proc_h, POLL_RING_VA, POLL_RING_ENTRIES) else {
        t.check("опрос владельца: кольцо создано", false);
        return;
    };
    let ctl = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let (child, th) = spawn_ringcheck(pkg, log, ctl, clock);
    let child_core = ipc_raw(sys::THREAD_INFO, th, [0; 7]).w[3];
    let mut free = (0..online).filter(|&c| c != main_core && c != child_core);
    let (Some(feeder_core), Some(poll_core)) = (free.next(), free.next()) else {
        // Свободных ЦП-ядер мало: отказ на `SETUP` — ringcheck завершается сам (его копия
        // точки входа держит её, так что просто закрыть свою нельзя: он ждал бы вечно).
        if child != 0 {
            ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
            ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
            process_code(clock, child, th);
        }
        for h in [child, th, ctl] {
            close(h);
        }
        ring_drop(proc_h, POLL_RING_VA, POLL_RING_ENTRIES, rh, mo);
        return;
    };
    let bufs = new_handle(memobj(vm::ALIGN));
    let ring_c = new_handle(dup(rh, rights::SAME));
    let sc_c = new_handle(dup(ctl_h, rights::MANAGE | rights::TRANSFER));
    let set = child != 0
        && sc_c != 0
        && ringcheck_setup(ctl, child, RC_POLL, mo, bufs, ring_c, sc_c);
    let asked = set && {
        let m = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
        m.status == 0 && m.label() == RC_READY
    };
    if asked {
        ipc(sys::IPC_REPLY, 0, 0, 1, [poll_core, 0, 0, 0, 0, 0, 0]);
    }
    let armed = asked && {
        let m = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
        m.status == 0 && m.label() == RC_ARMED && m.w[0] == 1
    };
    POLL_STOP.store(false, Ordering::Release);
    POLL_MODE.store(FEED_PLAIN, Ordering::Release);
    let head0 = poll_sq_head();
    let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    let (feeder, fed) = if armed {
        start_feeder(proc_h, ctl_h, rh, sc, feeder_core)
    } else {
        (0, false)
    };
    // Опрос берёт заявки от имени ringcheck: взятых — заметно больше, чем мест в SQ.
    let t0 = now(clock);
    let busy = fed
        && loop {
            if poll_sq_head().wrapping_sub(head0) > 4 * POLL_RING_ENTRIES {
                break true;
            }
            if now(clock).saturating_sub(t0) > 5_000_000_000 {
                break false;
            }
            call1(sys::THREAD_YIELD, 0);
        };
    // Ответ на `ARMED` — ringcheck завершается, пока SQ полна.
    if armed {
        ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
    }
    let code = if set { process_code(clock, child, th) } else { None };
    let head = poll_sq_head();
    sleep_ns(clock, 10 * MS);
    let stopped = poll_sq_head() == head;
    POLL_STOP.store(true, Ordering::Release);
    let feeder_done = feeder != 0 && fed && wait_dead(clock, &[feeder]);
    t.check(
        "опрос от имени завершившегося процесса: разбор не ждёт подачу, опрос кончается",
        busy && code == Some(0) && stopped && feeder_done,
    );
    for h in [feeder, sc, child, th, ring_c, sc_c, bufs, ctl] {
        close(h);
    }
    ring_drop(proc_h, POLL_RING_VA, POLL_RING_ENTRIES, rh, mo);
}

/// Опрос кольца не кладёт capabilities в разобранную CSpace (AUD-04): ringcheck ставит режим
/// опроса общего кольца, init держит его SQ полной заявок `NOTIFY_CREATE` — их подаёт опрос от
/// имени ringcheck, уведомления — в квоте его пула, — и ringcheck завершается посреди прохода.
/// Очистка CSpace при разборе возвращает квоту, и проход, который она застала, создаёт
/// уведомления снова: класть их в очищенную CSpace нельзя (их унаследовал бы следующий процесс
/// в этом слоте, а квота пула так и осталась бы занятой) — созданное откатывается. После
/// разбора у пула ringcheck нет ни одного уведомления.
#[allow(clippy::too_many_arguments)]
fn ring_poll_teardown_test(
    t: &mut Checks,
    log: u64,
    clock: u64,
    proc_h: u64,
    ctl_h: u64,
    pkg: u64,
    online: u64,
    main_core: u64,
) {
    const NOTIFY_QUOTA: u32 = 8;
    if online < 3 {
        return;
    }
    let Some((rh, mo, _)) = ring_at(proc_h, POLL_RING_VA, POLL_RING_ENTRIES) else {
        t.check("опрос при разборе: кольцо создано", false);
        return;
    };
    let ctl = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    // Пул ringcheck — с копией для сведений: уведомления опроса считаются в нём.
    let mut quota = CHILD_QUOTA;
    quota[aid_abi::pool::NOTIFICATION] = NOTIFY_QUOTA;
    let child_pool = new_handle(pool_create(pool(), CHILD_LIMIT, 0, &quota));
    let pool_view = new_handle(dup(child_pool, rights::INSPECT));
    let caps = [
        child_pool,
        new_handle(dup(log, rights::WRITE | rights::TRANSFER)),
        new_handle(dup(ctl, rights::WRITE | rights::TRANSFER)),
        new_handle(dup(clock, rights::READ | rights::DUPLICATE | rights::TRANSFER)),
    ];
    let r = spawn_raw(pkg, "ringcheck", &caps.map(|h| h as u32), 0, 0);
    let (child, th) = if ok(r) { (r[1], r[2]) } else { (0, 0) };
    if child == 0 {
        for h in caps {
            close(h);
        }
    }
    let child_core = ipc_raw(sys::THREAD_INFO, th, [0; 7]).w[3];
    let mut free = (0..online).filter(|&c| c != main_core && c != child_core);
    let (Some(feeder_core), Some(poll_core)) = (free.next(), free.next()) else {
        if child != 0 {
            ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
            ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
            process_code(clock, child, th);
        }
        for h in [child, th, ctl, pool_view] {
            close(h);
        }
        ring_drop(proc_h, POLL_RING_VA, POLL_RING_ENTRIES, rh, mo);
        return;
    };
    let bufs = new_handle(memobj(vm::ALIGN));
    let ring_c = new_handle(dup(rh, rights::SAME));
    let sc_c = new_handle(dup(ctl_h, rights::MANAGE | rights::TRANSFER));
    let set = child != 0
        && sc_c != 0
        && ringcheck_setup(ctl, child, RC_POLL, mo, bufs, ring_c, sc_c);
    let asked = set && {
        let m = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
        m.status == 0 && m.label() == RC_READY
    };
    if asked {
        ipc(sys::IPC_REPLY, 0, 0, 1, [poll_core, 0, 0, 0, 0, 0, 0]);
    }
    let armed = asked && {
        let m = ipc(sys::IPC_RECV, ctl, 0, 0, [0; 7]);
        m.status == 0 && m.label() == RC_ARMED && m.w[0] == 1
    };
    POLL_STOP.store(false, Ordering::Release);
    POLL_MODE.store(FEED_CREATE, Ordering::Release);
    let head0 = poll_sq_head();
    let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    let (feeder, fed) = if armed {
        start_feeder(proc_h, ctl_h, rh, sc, feeder_core)
    } else {
        (0, false)
    };
    // Опрос создаёт уведомления от имени ringcheck: квота его пула уже исчерпана.
    let t0 = now(clock);
    let busy = fed
        && loop {
            if poll_sq_head().wrapping_sub(head0) > 4 * POLL_RING_ENTRIES {
                break true;
            }
            if now(clock).saturating_sub(t0) > 5_000_000_000 {
                break false;
            }
            call1(sys::THREAD_YIELD, 0);
        };
    let exhausted = pool_info(pool_view, 1 + aid_abi::pool::NOTIFICATION as u64)[2];
    // Ответ на `ARMED` — ringcheck завершается, пока проходы опроса идут один за другим.
    if armed {
        ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
    }
    let code = if set { process_code(clock, child, th) } else { None };
    POLL_STOP.store(true, Ordering::Release);
    let feeder_done = feeder != 0 && fed && wait_dead(clock, &[feeder]);
    POLL_MODE.store(FEED_PLAIN, Ordering::Release);
    let left = pool_info(pool_view, 1 + aid_abi::pool::NOTIFICATION as u64)[2];
    t.check(
        "опрос при разборе процесса: в очищенную CSpace capabilities не попадают, квота пула вернулась (AUD-04)",
        busy && exhausted == u64::from(NOTIFY_QUOTA) && code == Some(0) && feeder_done && left == 0,
    );
    if left != 0 {
        let mut a = [0u8; 20];
        write_parts(t.log, &["@poll teardown_left=", decimal(left, &mut a)]);
    }
    for h in [feeder, sc, child, th, ring_c, sc_c, bufs, ctl, pool_view] {
        close(h);
    }
    ring_drop(proc_h, POLL_RING_VA, POLL_RING_ENTRIES, rh, mo);
}

/// Окно для прерываний на опрашивающем ЦП-ядре (ADR 042, MDI-05): init — владелец опроса,
/// подающий поток держит SQ полной с другого ЦП-ядра. Срок сна, взведённый опросом на своём
/// ЦП-ядре, всё равно наступает: проход опроса ограничен местами SQ, и между проходами цикл
/// простоя открывает окно для прерываний.
fn ring_poll_window_test(
    t: &mut Checks,
    clock: u64,
    proc_h: u64,
    ctl_h: u64,
    online: u64,
    main_core: u64,
) {
    const MARK: u64 = 0x5ee9;
    let mut free = (0..online).filter(|&c| c != main_core);
    let (Some(feeder_core), Some(poll_core)) = (free.next(), free.next()) else {
        return;
    };
    let Some((rh, mo, r)) = ring_at(proc_h, POLL_RING_VA, POLL_RING_ENTRIES) else {
        t.check("окно опроса: кольцо создано", false);
        return;
    };
    POLL_STOP.store(false, Ordering::Release);
    POLL_SEEN.store(false, Ordering::Release);
    POLL_CLOCK.store(clock, Ordering::Relaxed);
    POLL_MARK.store(MARK, Ordering::Relaxed);
    POLL_MODE.store(FEED_SLEEP, Ordering::Release);
    let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    let (feeder, fed) = start_feeder(proc_h, ctl_h, rh, sc, feeder_core);
    let polled = fed && ok(r.poll(ctl_h, poll_core, 0));
    let t0 = now(clock);
    let seen = polled
        && loop {
            if POLL_SEEN.load(Ordering::Acquire) {
                break true;
            }
            if now(clock).saturating_sub(t0) > 5_000_000_000 {
                break false;
            }
            call1(sys::THREAD_YIELD, 0);
        };
    POLL_STOP.store(true, Ordering::Release);
    let feeder_done = fed && wait_dead(clock, &[feeder]);
    let off = ok(r.poll(ctl_h, ANY_CORE, 0));
    POLL_MODE.store(FEED_PLAIN, Ordering::Release);
    t.check(
        "опрос под непрерывной подачей: срок на опрашивающем ЦП-ядре наступает",
        seen && feeder_done && off,
    );
    close(feeder);
    close(sc);
    ring_drop(proc_h, POLL_RING_VA, POLL_RING_ENTRIES, rh, mo);
}

/// Вход в кольцо проверки опроса «сколько угодно заявок»: код — сколько взято.
extern "C" fn poll_enterer(rh: u64) -> ! {
    let r = syscall(sys::RING_ENTER, [rh, u64::MAX, 0, 0]);
    exit(if ok(r) { r[1] } else { u64::MAX })
}

/// Подающий поток со стеком 4 на ЦП-ядре `core` (контекст `sc`); `true` — запущен.
fn start_feeder(proc_h: u64, ctl_h: u64, rh: u64, sc: u64, core: u64) -> (u64, bool) {
    let top = STACKS[4].0.get() as u64 + WORKER_STACK as u64;
    let th = new_handle(syscall(
        sys::THREAD_CREATE,
        [proc_h, poll_feeder as *const () as u64, top, rh],
    ));
    let started = th != 0
        && ok(configure(ctl_h, sc, 1024, 3_000_000, 0, 0, core))
        && ok(syscall(sys::SCHEDCTX_BIND, [sc, th, 0, 0]))
        && ok(call1(sys::THREAD_START, th));
    (th, started)
}

/// SQ кольца проверки опроса полна (подающий поток всё положил), `false` — не за 5 с.
fn poll_sq_full(clock: u64) -> bool {
    let t0 = now(clock);
    while poll_word(ring::SQ_TAIL)
        .load(Ordering::Acquire)
        .wrapping_sub(poll_sq_head())
        != POLL_RING_ENTRIES
    {
        if now(clock).saturating_sub(t0) > 5_000_000_000 {
            return false;
        }
        call1(sys::THREAD_YIELD, 0);
    }
    true
}

/// Предел подачи (ADR 042, MDI-05), пока SQ всё время пополняет подающий поток с другого
/// ЦП-ядра: вход в кольцо с «сколько угодно» берёт не больше мест в SQ и возвращается;
/// опрос, у которого голова цепочки с `UNDO` пришлась на последнюю заявку прохода, цепочку
/// дорабатывает, а не откатывает (её конец уже в SQ).
fn ring_submit_bound_test(
    t: &mut Checks,
    clock: u64,
    proc_h: u64,
    ctl_h: u64,
    online: u64,
    main_core: u64,
) {
    const MARK: u64 = 0xc4a1;
    let mut free = (0..online).filter(|&c| c != main_core);
    let (Some(feeder_core), Some(other_core)) = (free.next(), free.next()) else {
        return;
    };
    POLL_CLOCK.store(clock, Ordering::Relaxed);

    // Вход: подающий поток держит SQ полной, вход идёт с третьего ЦП-ядра.
    if let Some((rh, mo, _)) = ring_at(proc_h, POLL_RING_VA, POLL_RING_ENTRIES) {
        POLL_STOP.store(false, Ordering::Release);
        POLL_MODE.store(FEED_PLAIN, Ordering::Release);
        let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
        let (feeder, fed) = start_feeder(proc_h, ctl_h, rh, sc, feeder_core);
        let full = fed && poll_sq_full(clock);
        let sc2 = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
        let top = STACKS[5].0.get() as u64 + WORKER_STACK as u64;
        let enterer = new_handle(syscall(
            sys::THREAD_CREATE,
            [proc_h, poll_enterer as *const () as u64, top, rh],
        ));
        let entered = full
            && ok(configure(ctl_h, sc2, 1024, 3_000_000, 0, 0, other_core))
            && ok(syscall(sys::SCHEDCTX_BIND, [sc2, enterer, 0, 0]))
            && ok(call1(sys::THREAD_START, enterer));
        // Срок по реальному времени: без предела вход не вернулся бы, пока SQ пополняют.
        let t0 = now(clock);
        let returned = entered
            && loop {
                if call1(sys::THREAD_INFO, enterer)[1] == thread_state::DEAD {
                    break true;
                }
                if now(clock).saturating_sub(t0) > 2_000_000_000 {
                    break false;
                }
                call1(sys::THREAD_YIELD, 0);
            };
        POLL_STOP.store(true, Ordering::Release);
        let done = fed && wait_dead(clock, &[feeder]) && (!entered || wait_dead(clock, &[enterer]));
        let took = thread_code(enterer);
        t.check(
            "RING_ENTER под непрерывной подачей: не больше мест в SQ, вход возвращается",
            returned && done && took != 0 && took <= u64::from(POLL_RING_ENTRIES),
        );
        for h in [feeder, sc, enterer, sc2] {
            close(h);
        }
        ring_drop(proc_h, POLL_RING_VA, POLL_RING_ENTRIES, rh, mo);
    } else {
        t.check("предел подачи: кольцо создано", false);
    }

    // Опрос: одна заявка подана входом (голова SQ — 1), так что голова цепочки в последнем
    // месте SQ — последняя, 256-я, заявка первого прохода, а её конец — уже следующая.
    // Проверка параллельная: конец цепочки попадает в SQ, только если подающий поток сдвинул
    // хвост, пока идёт проход (иначе цепочку по ADR 031 законно откатывают). Под QEMU `-icount`
    // ЦП-ядра исполняются по очереди, и проход целиком проходит без подающего потока — там
    // проверку не гонять (кейс `calib-icount` — в режиме службы).
    let Some((rh, mo, mut r)) = ring_at(proc_h, POLL_RING_VA, POLL_RING_ENTRIES) else {
        t.check("предел подачи: кольцо создано", false);
        return;
    };
    r.push(&sqe(sys::RING_POLL, 0, 0x9e, [0; 6]));
    let first = r.enter(1, 1, 0);
    let popped = r.pop().is_some();
    POLL_STOP.store(false, Ordering::Release);
    POLL_SEEN.store(false, Ordering::Release);
    POLL_BAD.store(false, Ordering::Release);
    POLL_MARK.store(MARK, Ordering::Relaxed);
    POLL_MODE.store(FEED_CHAIN, Ordering::Release);
    let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    let (feeder, fed) = start_feeder(proc_h, ctl_h, rh, sc, feeder_core);
    let head0 = poll_sq_head();
    let polled = fed && poll_sq_full(clock) && ok(r.poll(ctl_h, other_core, 0));
    // Несколько кругов SQ: исход цепочки приходит на первом.
    let t0 = now(clock);
    let laps = polled
        && loop {
            if poll_sq_head().wrapping_sub(head0) > 4 * POLL_RING_ENTRIES {
                break true;
            }
            if now(clock).saturating_sub(t0) > 5_000_000_000 {
                break false;
            }
            call1(sys::THREAD_YIELD, 0);
        };
    POLL_STOP.store(true, Ordering::Release);
    let feeder_done = fed && wait_dead(clock, &[feeder]);
    let off = ok(r.poll(ctl_h, ANY_CORE, 0));
    POLL_MODE.store(FEED_PLAIN, Ordering::Release);
    let parts = [
        ok(first),
        popped,
        laps,
        POLL_SEEN.load(Ordering::Acquire),
        !POLL_BAD.load(Ordering::Acquire),
        feeder_done,
        off,
    ];
    t.check(
        "опрос: цепочка с UNDO на границе прохода дорабатывается, а не откатывается",
        parts.iter().all(|&p| p),
    );
    if !parts.iter().all(|&p| p) {
        // Какое из условий не выполнено и сколько кругов SQ прошло — для разбора провала.
        let bits = parts.iter().rev().fold(0u64, |acc, &p| (acc << 1) | u64::from(p));
        let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
        let head = u64::from(poll_sq_head().wrapping_sub(head0));
        write_parts(
            t.log,
            &["@poll ok_bits=", decimal(bits, &mut a), " sq_advanced=", decimal(head, &mut b)],
        );
    }
    close(feeder);
    close(sc);
    ring_drop(proc_h, POLL_RING_VA, POLL_RING_ENTRIES, rh, mo);
}

/// Поток, который сразу завершается с кодом из аргумента.
extern "C" fn exit_with(code: u64) -> ! {
    exit(code)
}

/// Пакет порта `p` (срок — `timeout_ns`): (статус, ключ, сигналы, счётчик, значение).
fn port_wait(p: u64, timeout_ns: u64) -> (i64, u64, u16, u16, u32) {
    let [st, key, info, _] = syscall(sys::PORT_WAIT, [p, timeout_ns, 0, 0]);
    (
        st as i64,
        key,
        port::signals(info),
        port::count(info),
        port::value(info),
    )
}

/// Порты (11.3, ADR 038): пакеты программы и срок ожидания; источники с ключами — конец
/// канала (сообщения сливаются в один пакет со счётчиком, закрытие другого конца — новый
/// пакет), таймер без уведомления, выход потока (привязка до запуска) и процесса; привязка
/// заменяет уведомление и снимается; многократная заявка кольца; отказы.
fn port_test(t: &mut Checks, proc_h: u64, pkg: u64) {
    const MS: u64 = 1_000_000;
    // Ни одно ожидание не бесконечно: пропавший пакет — провал, а не зависание.
    const WAIT: u64 = 1000 * MS;
    let p = new_handle(call1(sys::PORT_CREATE, 0));
    t.check(
        "PORT_CREATE: дескриптор порта",
        p != 0 && inspect(p)[1] == u64::from(obj::PORT),
    );
    // Пакет программы и пустой порт со сроком.
    let queued = ok(syscall(sys::PORT_QUEUE, [p, 7, 42, 0]));
    let got = port_wait(p, WAIT);
    t.check(
        "PORT_QUEUE и PORT_WAIT: ключ, сигнал USER, значение",
        queued && got == (0, 7, port::USER, 1, 42),
    );
    t.check(
        "PORT_WAIT по пустому порту — TIMED_OUT по сроку",
        port_wait(p, 2 * MS).0 == Error::TimedOut.status(),
    );

    // Конец канала: уже ждущие сообщения — пакет сразу; три сообщения — один пакет со
    // счётчиком; закрытие другого конца — новый пакет.
    let [_, a, b, _] = call1(sys::CHANNEL_CREATE, 0);
    ch_write(a, b"x", &[]);
    let bound = ok(syscall(sys::PORT_BIND, [p, b, 0xb, 0]));
    let first = port_wait(p, WAIT);
    for m in [&b"ab"[..], b"abc", b"abcd"] {
        ch_write(a, m, &[]);
    }
    let merged = port_wait(p, WAIT);
    close(a);
    let closed = port_wait(p, WAIT);
    t.check(
        "порт и канал: сообщения сливаются в пакет со счётчиком, закрытие — новым пакетом",
        bound
            && first.0 == 0
            && first.1 == 0xb
            && first.2 == port::READABLE
            && merged == (0, 0xb, port::READABLE, 3, 4)
            && closed.0 == 0
            && closed.2 & port::PEER_CLOSED != 0,
    );
    // Снятая привязка: событий больше нет.
    let [_, c, d, _] = call1(sys::CHANNEL_CREATE, 0);
    syscall(sys::PORT_BIND, [p, d, 0xd, 0]);
    let unbound = ok(syscall(sys::PORT_BIND, [0, d, 0, 0]));
    ch_write(c, b"y", &[]);
    t.check(
        "PORT_BIND с портом 0 снимает привязку",
        unbound && port_wait(p, 2 * MS).0 == Error::TimedOut.status(),
    );
    // Привязка к порту заменяет уведомление.
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    // Сторож: без сигнала канала ожидание кончится по таймеру, а не зависнет.
    let dog = new_handle(syscall(sys::TIMER_CREATE, [n, WATCHDOG_BIT, 0, 0]));
    syscall(sys::CHANNEL_BIND, [d, n, 1, 0]);
    let drained = wait_bits(n, dog, 1) & 1 != 0;
    close(dog);
    syscall(sys::PORT_BIND, [p, d, 0xdd, 0]);
    let from_port = port_wait(p, WAIT);
    ch_write(c, b"z", &[]);
    let again = port_wait(p, WAIT);
    let mut buf = [0u8; 8];
    ch_read(d, &mut buf, &mut [], 0);
    ch_read(d, &mut buf, &mut [], 0);
    // Уведомлению больше ничего: сигнал самому себе — единственные биты.
    syscall(sys::NOTIFY_SIGNAL, [n, 2, 0, 0]);
    t.check(
        "привязка к порту заменяет уведомление",
        drained
            && from_port.1 == 0xdd
            && again == (0, 0xdd, port::READABLE, 1, 1)
            && call1(sys::NOTIFY_WAIT, n)[1] == 2,
    );
    // Закрыт другой конец — пакет; сам конец закрыт следом, и его наблюдатель отвязан, но
    // невыданный пакет всё равно доходит.
    for h in [b, c, d, n] {
        close(h);
    }
    t.check(
        "пакет отвязанного наблюдателя доходит после закрытия источника",
        port_wait(p, WAIT) == (0, 0xdd, port::PEER_CLOSED, 1, 0),
    );

    // Таймер без уведомления, привязанный к порту.
    let tm = new_handle(syscall(sys::TIMER_CREATE, [0, 0, 0, 0]));
    let tb = ok(syscall(sys::PORT_BIND, [p, tm, 0x7, 0]));
    syscall(sys::TIMER_SET, [tm, MS, 0, 0]);
    let fired = port_wait(p, WAIT);
    t.check(
        "таймер без уведомления — пакет TIMER в порт",
        tm != 0 && tb && fired == (0, 0x7, port::TIMER, 1, 0),
    );
    close(tm);

    // Выход потока: привязка до запуска — пакет с кодом; к мёртвому — пакет сразу.
    let top = STACKS[8].0.get() as u64 + WORKER_STACK as u64;
    let th = new_handle(syscall(
        sys::THREAD_CREATE,
        [proc_h, exit_with as *const () as u64, top, 5],
    ));
    syscall(sys::PORT_BIND, [p, th, 0x70, 0]);
    call1(sys::THREAD_START, th);
    let done = port_wait(p, WAIT);
    let late = ok(syscall(sys::PORT_BIND, [p, th, 0x71, 0]))
        && port_wait(p, WAIT) == (0, 0x71, port::TERMINATED, 1, 5);
    t.check(
        "выход потока — пакет TERMINATED с кодом; привязка к мёртвому — пакет сразу",
        done == (0, 0x70, port::TERMINATED, 1, 5) && late,
    );
    close(th);
    // Выход процесса: echo без журнала завершается с кодом 91.
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let probe = new_handle(dup(ep, rights::READ | rights::TRANSFER));
    let r = spawn(pkg, "echo", &[probe as u32], 0);
    let pb = ok(r) && ok(syscall(sys::PORT_BIND, [p, r[1], 0x91, 0]));
    let gone = port_wait(p, WAIT);
    t.check(
        "выход процесса — пакет TERMINATED с кодом",
        pb && gone == (0, 0x91, port::TERMINATED, 1, 91),
    );
    if ok(r) {
        close(r[1]);
        close(r[2]);
    }
    close(ep);

    // Многократная заявка кольца: пакет на завершение (с MORE), отмена — CANCELLED.
    let base = vm::MAP_BASE + (18 << 30);
    if let Some((rh, mo, mut ring)) = ring_at(proc_h, base, 16) {
        ring.push(&sqe(
            sys::PORT_WAIT,
            ring::MULTISHOT,
            0x90,
            [p, 0, 0, 0, 0, 0],
        ));
        ring.enter(1, 0, 0);
        syscall(sys::PORT_QUEUE, [p, 1, 10, 0]);
        syscall(sys::PORT_QUEUE, [p, 2, 20, 0]);
        let take = |ring: &mut Ring, key: u64, value: u32| {
            ring.pop().is_some_and(|c| {
                c.user_data == 0x90
                    && c.status == 0
                    && c.more()
                    && c.values[0] == key
                    && port::value(c.values[1]) == value
            })
        };
        let shots = take(&mut ring, 1, 10) && take(&mut ring, 2, 20);
        ring.cancel(0x90);
        t.check(
            "PORT_WAIT в кольце: многократная заявка — пакет на завершение, отмена",
            shots && next_is(&mut ring, 0x90, Error::Cancelled.status()),
        );
        ring_drop(proc_h, base, 16, rh, mo);
    } else {
        t.check("порт: кольцо создано", false);
    }

    // Отказы: объект без событий, права, исчерпание наблюдателей.
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    let weak = new_handle(dup(p, rights::SIGNAL));
    let mut filled = 0;
    while filled < 64 && ok(syscall(sys::PORT_QUEUE, [p, filled, 0, 0])) {
        filled += 1;
    }
    let full = failed_with(syscall(sys::PORT_QUEUE, [p, 0, 0, 0]), Error::NoResources);
    // Срок в 1 нс — опрос без ожидания.
    let mut drained = 0;
    while port_wait(p, 1).0 == 0 && drained < 64 {
        drained += 1;
    }
    t.check(
        "порт: отказы — объект без событий, без права WAIT, наблюдателей не больше 32",
        failed_with(syscall(sys::PORT_BIND, [p, n, 0, 0]), Error::WrongType)
            && failed_with(
                syscall(sys::PORT_WAIT, [weak, 0, 0, 0]),
                Error::AccessDenied,
            )
            && filled == port::OBSERVERS as u64
            && full
            && drained == port::OBSERVERS as u64,
    );
    for h in [weak, n, p] {
        close(h);
    }
}

/// Слово ожидания на адресе для проверок кольца.
static RING_FUTEX: AtomicU32 = AtomicU32::new(0);

/// Поток ждёт на `RING_FUTEX` (значение 0) и выходит с кодом 0, если его разбудили.
extern "C" fn ring_futex_waiter(_: u64) -> ! {
    let r = wait_addr(&RING_FUTEX, 0, 0);
    exit(if ok(r) { 0 } else { 1 })
}

/// Ждущие вызовы в кольце (11.4): `WAIT_ADDR` (сверка, пробуждение, таймаут вызова, общая
/// очередь с потоками, отмена, разбор кольца) и ждущее однократное `CHANNEL_READ`
/// (сообщение с capability — в буфер программы, мал буфер, закрытый конец, отмена).
fn ring_wait_test(t: &mut Checks, clock: u64, proc_h: u64) {
    const MS: u64 = 1_000_000;
    let base = vm::MAP_BASE + (13 << 30);
    let Some((rh, mo, mut r)) = ring_at(proc_h, base, 16) else {
        t.check("ждущие вызовы в кольце: кольцо создано", false);
        return;
    };
    let cancelled = Error::Cancelled.status();
    let at = addr_of(&RING_FUTEX);
    let wait = |ud: u64, expected: u64, timeout: u64| {
        sqe(sys::WAIT_ADDR, 0, ud, [at, expected, timeout, 0, 0, 0])
    };
    RING_FUTEX.store(0, Ordering::Release);

    // Значение другое — WOULD_BLOCK сразу; ждущая заявка завершается от WAKE_ADDR.
    r.push(&wait(1, 5, 0));
    r.push(&wait(2, 0, 0));
    r.enter(2, 1, 0);
    let early = next_is(&mut r, 1, Error::WouldBlock.status()) && r.pop().is_none();
    let woke = wake_addr(&RING_FUTEX, 4);
    t.check(
        "WAIT_ADDR в кольце: сверка и пробуждение",
        early && ok(woke) && woke[1] == 1 && next_is(&mut r, 2, 0),
    );
    // Таймаут вызова (x2) — срок заявки: TIMED_OUT.
    let t0 = now(clock);
    r.push(&wait(3, 0, 2 * MS));
    r.enter(1, 1, 0);
    t.check(
        "WAIT_ADDR в кольце: таймаут",
        next_is(&mut r, 3, Error::TimedOut.status()) && now(clock).saturating_sub(t0) >= 2 * MS,
    );
    // Потоки и заявки — в одной очереди корзины: будится вставший раньше.
    let top = STACKS[5].0.get() as u64 + WORKER_STACK as u64;
    let mut order = true;
    for thread_first in [true, false] {
        let th = new_handle(syscall(
            sys::THREAD_CREATE,
            [proc_h, ring_futex_waiter as *const () as u64, top, 0],
        ));
        if thread_first {
            call1(sys::THREAD_START, th);
            wait_blocked(clock, th);
        }
        r.push(&wait(4, 0, 0));
        r.enter(1, 0, 0);
        if !thread_first {
            call1(sys::THREAD_START, th);
            wait_blocked(clock, th);
        }
        wake_addr(&RING_FUTEX, 1);
        let first = if thread_first {
            wait_dead(clock, &[th]) && thread_code(th) == 0 && r.pop().is_none()
        } else {
            next_is(&mut r, 4, 0)
        };
        wake_addr(&RING_FUTEX, 1);
        let second = if thread_first {
            next_is(&mut r, 4, 0)
        } else {
            wait_dead(clock, &[th]) && thread_code(th) == 0
        };
        order &= first && second;
        close(th);
    }
    t.check("WAIT_ADDR: потоки и заявки — в одной очереди", order);
    // Отменённая заявка не в счёт пробуждений.
    r.push(&wait(5, 0, 0));
    r.enter(1, 0, 0);
    let c = r.cancel(5);
    t.check(
        "WAIT_ADDR в кольце: отмена",
        ok(c) && c[1] == 1 && next_is(&mut r, 5, cancelled) && wake_addr(&RING_FUTEX, 1)[1] == 0,
    );

    // Ждущее однократное чтение: сообщение с capability — в буфер и CSpace программы.
    let [_, ca, cb, _] = call1(sys::CHANNEL_CREATE, 0);
    let mut buf = [0u8; 8];
    let mut caps = [0u32; 2];
    let read = |ud: u64, buf: &mut [u8], caps: &mut [u32]| {
        sqe(
            sys::CHANNEL_READ,
            0,
            ud,
            [
                cb,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
                caps.as_mut_ptr() as u64,
                caps.len() as u64,
                channel::WAIT,
            ],
        )
    };
    r.push(&read(10, &mut buf, &mut caps));
    r.enter(1, 0, 0);
    let idle = r.pop().is_none();
    let gift = new_handle(dup(clock, rights::READ | rights::TRANSFER));
    ch_write(ca, b"once", &[gift as u32]);
    let got = r.pop();
    let given = u64::from(caps[0]);
    t.check(
        "CHANNEL_READ в кольце ждёт: данные и capability — от писателя",
        idle && got.is_some_and(|c| c.user_data == 10 && c.status == 0 && c.values == [4, 1])
            && &buf[..4] == b"once"
            && ok(call1(sys::CLOCK_READ, given)),
    );
    close(given);
    // Мал буфер — BUFFER_TOO_SMALL с размерами, сообщение остаётся в очереди.
    let mut small = [0u8; 2];
    r.push(&read(11, &mut small, &mut caps));
    r.enter(1, 0, 0);
    ch_write(ca, b"longer", &[]);
    let too_small = r.pop().is_some_and(|c| {
        c.user_data == 11
            && i64::from(c.status) == Error::BufferTooSmall.status()
            && c.values == [6, 0]
    });
    let still = ch_read(cb, &mut buf, &mut caps, 0);
    t.check(
        "CHANNEL_READ в кольце: мал буфер — сообщение остаётся",
        too_small && ok(still) && still[1] == 6 && &buf[..6] == b"longer",
    );
    // Отмена: сообщение, пришедшее после, ждёт следующего читателя; закрытый конец —
    // PEER_CLOSED.
    r.push(&read(12, &mut buf, &mut caps));
    r.enter(1, 0, 0);
    let c = r.cancel(12);
    let undone = ok(c) && next_is(&mut r, 12, cancelled);
    ch_write(ca, b"kept", &[]);
    let kept = ch_read(cb, &mut buf, &mut caps, 0);
    r.push(&read(13, &mut buf, &mut caps));
    r.enter(1, 0, 0);
    close(ca);
    t.check(
        "CHANNEL_READ в кольце: отмена и закрытый конец",
        undone
            && ok(kept)
            && &buf[..4] == b"kept"
            && next_is(&mut r, 13, Error::PeerClosed.status()),
    );
    close(cb);

    // Кольцо разбирают, пока заявка ждёт на адресе: заявка снята — будить некого.
    r.push(&wait(6, 0, 0));
    r.enter(1, 0, 0);
    ring_drop(proc_h, base, 16, rh, mo);
    t.check(
        "WAIT_ADDR: разобранное кольцо снимает заявку",
        wake_addr(&RING_FUTEX, 1)[1] == 0,
    );
}

/// Код потока для цепочки 11.4: x0 = 7 и `THREAD_EXIT` — машинные слова AArch64.
const EXIT7: [u32; 4] = [
    0xd280_00e0, // movz x0, #7
    0xd280_0048, // movz x8, #2 (THREAD_EXIT)
    0xd400_0001, // svc #0
    0x1400_0000, // b .
];

/// Подать заявки `sqes` одним входом и забрать завершения (по порядку).
fn chain(r: &mut Ring, sqes: &[ring::Sqe]) -> ([ring::Cqe; 20], usize) {
    for s in sqes {
        r.push(s);
    }
    let n = sqes.len() as u32;
    r.enter(n, n, 0);
    let mut out = [ring::Cqe::default(); 20];
    let mut got = 0;
    while got < out.len()
        && let Some(c) = r.pop()
    {
        out[got] = c;
        got += 1;
    }
    (out, got)
}

/// Статусы завершений `c[..n]` — ровно `want`.
fn statuses(c: &[ring::Cqe], n: usize, want: &[i64]) -> bool {
    n == want.len() && c.iter().zip(want).all(|(c, &w)| i64::from(c.status) == w)
}

/// Цепочки колец (11.4, ADR 031): результат звена — дескриптор следующему (`ring::RESULT`);
/// звенья с `UNDO` откатываются при сбое звена и когда подача кончилась посреди цепочки, а
/// дошедшая до конца цепочка их фиксирует; ждущее звено держит цепочку. Пример из 11.4
/// целиком: «создать процесс → отобразить код → создать поток → запустить» одной подачей;
/// сбой посреди неё процесса не оставляет — повтор сверх таблицы процессов это показывает.
fn ring_chain_test(t: &mut Checks, clock: u64, proc_h: u64) {
    let base = vm::MAP_BASE + (10 << 30);
    let Some((rh, mo, mut r)) = ring_at(proc_h, base, 32) else {
        t.check("цепочки: кольцо создано", false);
        return;
    };
    let res = ring::result;
    let lu = ring::LINK | ring::UNDO;
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    let (cancelled, invalid) = (Error::Cancelled.status(), Error::InvalidArgs.status());
    let bad_handle = Error::InvalidHandle.status();

    // Результат звена — дескриптор следующему: объект памяти создан, опрошен и закрыт.
    let (c, n) = chain(
        &mut r,
        &[
            sqe(
                sys::MEMOBJ_CREATE,
                ring::LINK,
                1,
                [pool(), vm::ALIGN, 0, 0, 0, 0],
            ),
            sqe(sys::MEMOBJ_INFO, ring::LINK, 2, [res(0, 0), 0, 0, 0, 0, 0]),
            sqe(sys::HANDLE_CLOSE, 0, 3, [res(0, 0), 0, 0, 0, 0, 0]),
        ],
    );
    t.check(
        "RESULT: дескриптор из звена — следующему",
        statuses(&c, n, &[0, 0, 0])
            && c[1].values[0] == vm::ALIGN
            && failed_with(
                call1(sys::MEMOBJ_INFO, c[0].values[0]),
                Error::InvalidHandle,
            ),
    );
    let (c, n) = chain(
        &mut r,
        &[
            sqe(sys::CLOCK_READ, ring::LINK, 4, [res(0, 0), 0, 0, 0, 0, 0]),
            clock_sqe(clock, 0, 5),
        ],
    );
    t.check(
        "RESULT: звено, ещё не исполненное, и системный вызов — INVALID_HANDLE",
        statuses(&c, n, &[bad_handle, cancelled])
            && failed_with(call1(sys::CLOCK_READ, res(0, 0)), Error::InvalidHandle),
    );

    // Пример 11.4: процесс, код, поток, запуск — одной цепочкой с откатом.
    let code = new_handle(memobj(vm::ALIGN));
    let code_va = vm::MAP_BASE + (11 << 30);
    let filled = ok(aspace_map(proc_h, code, code_va, 0, vm::ALIGN, rw)) && {
        for (i, w) in EXIT7.iter().enumerate() {
            // SAFETY: страница объекта кода отображена у init на запись.
            unsafe { (code_va as *mut u32).add(i).write_volatile(*w) };
        }
        ok(aspace_unmap(proc_h, code_va, vm::ALIGN))
    };
    let name = "chained";
    let build = |entry: u64| {
        [
            sqe(
                sys::PROCESS_CREATE,
                lu,
                10,
                [pool(), name.as_ptr() as u64, name.len() as u64, 0, 0, 0],
            ),
            sqe(
                sys::ASPACE_MAP,
                lu,
                11,
                [
                    res(0, 0),
                    code,
                    vm::MAP_BASE,
                    0,
                    vm::ALIGN,
                    vm::PROT_READ | vm::PROT_EXEC,
                ],
            ),
            sqe(
                sys::THREAD_CREATE,
                lu,
                12,
                [res(0, 0), entry, vm::MAP_BASE + 4 * vm::ALIGN, 0, 0, 0],
            ),
            sqe(sys::THREAD_START, 0, 13, [res(2, 0), 0, 0, 0, 0, 0]),
        ]
    };
    let (c, n) = chain(&mut r, &build(vm::MAP_BASE));
    let (child, th) = (c[0].values[0], c[2].values[0]);
    t.check(
        "цепочка 11.4: процесс собран и запущен одной подачей",
        filled && statuses(&c, n, &[0, 0, 0, 0]) && process_code(clock, child, th) == Some(7),
    );
    close(th);
    close(child);
    // Сбой звена (точка входа не выровнена) откатывает поток, отображение и процесс:
    // процесса не остаётся — повторов больше, чем слотов процессов.
    let mut rolled = true;
    for _ in 0..PROCESS_SLOTS + 8 {
        let (c, n) = chain(&mut r, &build(vm::MAP_BASE + 1));
        rolled &=
            statuses(&c, n, &[cancelled, cancelled, invalid, cancelled]) && c[0].values == [0, 0];
    }
    t.check(
        "UNDO: сбой звена откатывает процесс (40 раз при 32 слотах)",
        rolled,
    );

    // Передача в собираемый процесс и закрытие откатываются: дескрипторы снова годны — с
    // теми же номерами; дошедшая до конца цепочка их фиксирует.
    let [_, e0, e1, _] = call1(sys::CHANNEL_CREATE, 0);
    let keep = new_handle(dup(clock, rights::READ));
    let give = |ud: u64, last: u64| {
        [
            sqe(
                sys::PROCESS_CREATE,
                lu,
                ud,
                [pool(), name.as_ptr() as u64, name.len() as u64, 0, 0, 0],
            ),
            sqe(sys::HANDLE_GIVE, lu, ud + 1, [res(0, 0), e0, 0, 0, 0, 0]),
            sqe(sys::HANDLE_CLOSE, lu, ud + 2, [keep, 0, 0, 0, 0, 0]),
            clock_sqe(last, 0, ud + 3),
        ]
    };
    let (c, n) = chain(&mut r, &give(20, 0xdead));
    let mut buf = [0u8; 4];
    let back = ok(inspect(e0))
        && ok(inspect(keep))
        && ok(ch_write(e1, b"x", &[]))
        && ok(ch_read(e0, &mut buf, &mut [], 0));
    t.check(
        "UNDO: передача и закрытие откачены, номера прежние",
        statuses(&c, n, &[cancelled, cancelled, cancelled, bad_handle]) && back,
    );
    let (c, n) = chain(&mut r, &give(24, clock));
    let moved = failed_with(inspect(e0), Error::InvalidHandle)
        && failed_with(inspect(keep), Error::InvalidHandle);
    // Процесс так и не запущен: последняя capability на него разбирает его вместе с CSpace.
    close(c[0].values[0]);
    t.check(
        "UNDO: цепочка, дошедшая до конца, фиксирует передачу и закрытие",
        statuses(&c, n, &[0, 0, 0, 0])
            && moved
            && failed_with(ch_write(e1, b"y", &[]), Error::PeerClosed),
    );
    close(e1);

    // Отображение в себя: подача, кончившаяся посреди придержанной цепочки, его откатывает,
    // остаток, поданный позже, — CANCELLED; дошедшая до конца цепочка — оставляет.
    let page = new_handle(memobj(vm::ALIGN));
    let va = vm::MAP_BASE + (12 << 30);
    let map = sqe(
        sys::ASPACE_MAP,
        lu,
        30,
        [proc_h, page, va, 0, vm::ALIGN, rw],
    );
    r.push(&map);
    r.push(&clock_sqe(clock, 0, 31));
    let first = r.enter(1, 1, 0);
    let undone = next_is(&mut r, 30, cancelled)
        && failed_with(aspace_unmap(proc_h, va, vm::ALIGN), Error::NotFound);
    let rest = r.enter(1, 1, 0);
    t.check(
        "UNDO: подача кончилась посреди цепочки — откат, остаток CANCELLED",
        ok(first) && first[1] == 1 && undone && ok(rest) && next_is(&mut r, 31, cancelled),
    );
    let (c, n) = chain(&mut r, &[map, clock_sqe(clock, 0, 32)]);
    t.check(
        "UNDO: дошедшая до конца цепочка оставляет отображение",
        statuses(&c, n, &[0, 0]) && ok(aspace_unmap(proc_h, va, vm::ALIGN)),
    );
    close(page);

    // Откат закрывает ровно созданное звеном: копия, выведенная из его результата звеном
    // без UNDO, — отдельная capability, переживает откат, и объект живёт по ней.
    let free = free_slots(clock);
    let (c, n) = chain(
        &mut r,
        &[
            sqe(sys::MEMOBJ_CREATE, lu, 33, [pool(), vm::ALIGN, 0, 0, 0, 0]),
            sqe(
                sys::HANDLE_DUP,
                ring::LINK,
                34,
                [
                    res(0, 0),
                    u64::from(rights::READ | rights::INSPECT),
                    0,
                    0,
                    0,
                    0,
                ],
            ),
            clock_sqe(0xdead, 0, 35),
        ],
    );
    let derived = c[1].values[0];
    let survived = statuses(&c, n, &[cancelled, 0, bad_handle])
        && free_slots(clock) + 1 == free
        && call1(sys::MEMOBJ_INFO, derived)[1] == vm::ALIGN;
    close(derived);
    t.check(
        "UNDO: копия, выведенная из откаченного звена, остаётся",
        survived && free_slots(clock) == free,
    );
    // Откат снимает только своё отображение: регион, снятый и заново отображённый на тот же
    // адрес звеньями без UNDO, для отката чужой (версия региона) и остаётся.
    let (pa, pb) = (
        new_handle(memobj(vm::ALIGN)),
        new_handle(memobj(vm::ALIGN)),
    );
    let va2 = vm::MAP_BASE + (13 << 30);
    let (c, n) = chain(
        &mut r,
        &[
            sqe(sys::ASPACE_MAP, lu, 36, [proc_h, pa, va2, 0, vm::ALIGN, rw]),
            sqe(
                sys::ASPACE_UNMAP,
                ring::LINK,
                37,
                [proc_h, va2, vm::ALIGN, 0, 0, 0],
            ),
            sqe(
                sys::ASPACE_MAP,
                ring::LINK,
                38,
                [proc_h, pb, va2, 0, vm::ALIGN, rw],
            ),
            clock_sqe(0xdead, 0, 39),
        ],
    );
    // Регион на месте — проверка без обращения к памяти (иначе сбой страницы уронил бы init).
    let kept = statuses(&c, n, &[cancelled, 0, 0, bad_handle])
        && ok(aspace_protect(proc_h, va2, vm::ALIGN, rw));
    if kept {
        poke(va2, 0, 0x5eed);
    }
    t.check(
        "UNDO: откат отображения не снимает новый регион на том же адресе",
        kept && committed(pb) > 0 && committed(pa) == 0 && ok(aspace_unmap(proc_h, va2, vm::ALIGN)),
    );
    close(pa);
    close(pb);

    // UNDO без LINK, у необратимой операции и ждущая операция в придержанной цепочке —
    // INVALID_ARGS (и откат того, что успело).
    let nh = new_handle(call1(sys::NOTIFY_CREATE, 0));
    let (c1, n1) = chain(
        &mut r,
        &[sqe(
            sys::MEMOBJ_CREATE,
            ring::UNDO,
            40,
            [pool(), vm::ALIGN, 0, 0, 0, 0],
        )],
    );
    let (c2, n2) = chain(
        &mut r,
        &[
            sqe(sys::NOTIFY_SIGNAL, lu, 41, [nh, 1, 0, 0, 0, 0]),
            clock_sqe(clock, 0, 42),
        ],
    );
    let (c3, n3) = chain(
        &mut r,
        &[
            sqe(sys::MEMOBJ_CREATE, lu, 43, [pool(), vm::ALIGN, 0, 0, 0, 0]),
            sqe(sys::NOTIFY_WAIT, ring::LINK, 44, [nh, 0, 0, 0, 0, 0]),
            clock_sqe(clock, 0, 45),
        ],
    );
    t.check(
        "UNDO: без LINK, необратимое и ожидание в цепочке — INVALID_ARGS",
        statuses(&c1, n1, &[invalid])
            && statuses(&c2, n2, &[invalid, cancelled])
            && statuses(&c3, n3, &[cancelled, invalid, cancelled]),
    );
    // В придержанной цепочке звеньев не больше CHAIN_MAX: лишнее — NO_RESOURCES и откат;
    // звенья без UNDO сохраняют свои завершения.
    let mut long = [clock_sqe(clock, ring::LINK, 0); 18];
    long[0] = sqe(sys::MEMOBJ_CREATE, lu, 50, [pool(), vm::ALIGN, 0, 0, 0, 0]);
    for (i, s) in long.iter_mut().enumerate().skip(1) {
        *s = clock_sqe(clock, if i < 17 { ring::LINK } else { 0 }, 50 + i as u64);
    }
    let (c, n) = chain(&mut r, &long);
    let mut want = [0i64; 18];
    want[0] = cancelled;
    want[16] = Error::NoResources.status();
    want[17] = cancelled;
    t.check(
        "UNDO: звеньев больше CHAIN_MAX — NO_RESOURCES и откат",
        statuses(&c, n, &want),
    );

    // Ждущее звено держит цепочку: следующее берётся после его завершения; сбой — отменяет
    // остаток.
    r.push(&sqe(sys::NOTIFY_WAIT, ring::LINK, 60, [nh, 0, 0, 0, 0, 0]));
    r.push(&clock_sqe(clock, 0, 61));
    let held = r.enter(2, 0, 0);
    let idle = r.pop().is_none();
    syscall(sys::NOTIFY_SIGNAL, [nh, 1, 0, 0]);
    let woke = next_is(&mut r, 60, 0);
    let rest = r.enter(1, 1, 0);
    t.check(
        "LINK: ждущее звено держит цепочку до завершения",
        ok(held) && held[1] == 1 && idle && woke && ok(rest) && next_is(&mut r, 61, 0),
    );
    r.push(&sqe(sys::NOTIFY_WAIT, ring::LINK, 62, [nh, 0, 0, 0, 0, 0]));
    r.push(&clock_sqe(clock, 0, 63));
    r.enter(2, 0, 0);
    let c = r.cancel(62);
    let first = next_is(&mut r, 62, cancelled);
    r.enter(1, 1, 0);
    t.check(
        "LINK: отменённое ждущее звено отменяет остаток",
        ok(c) && first && next_is(&mut r, 63, cancelled),
    );
    close(nh);
    close(code);
    ring_drop(proc_h, base, 32, rh, mo);
}

fn ring_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64) {
    const ENTRIES: u32 = 64;
    const MS: u64 = 1_000_000;
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    let base = vm::MAP_BASE + (2 << 30);
    let size = (ring::bytes(ENTRIES) as u64).next_multiple_of(vm::ALIGN);
    let mo = new_handle(memobj(size));
    t.check(
        "кольцо: объект памяти отображён",
        mo != 0 && ok(aspace_map(proc_h, mo, base, 0, size, rw)),
    );
    let rh = new_handle(syscall(sys::RING_CREATE, [mo, u64::from(ENTRIES), 0, 0]));
    // SAFETY: слово заголовка в отображённом кольце.
    let entries = unsafe { ((base as usize + ring::ENTRIES) as *const u32).read_volatile() };
    t.check("RING_CREATE", rh != 0 && entries == ENTRIES);
    t.check(
        "RING_CREATE: не степень двойки",
        failed_with(
            syscall(sys::RING_CREATE, [mo, 48, 0, 0]),
            Error::InvalidArgs,
        ),
    );
    t.check(
        "RING_CREATE: больше ENTRIES_MAX",
        failed_with(
            syscall(
                sys::RING_CREATE,
                [mo, u64::from(ring::ENTRIES_MAX) * 2, 0, 0],
            ),
            Error::InvalidArgs,
        ),
    );
    t.check(
        "RING_CREATE: не объект памяти",
        failed_with(syscall(sys::RING_CREATE, [log, 64, 0, 0]), Error::WrongType),
    );
    t.check(
        "RING_ENTER: не кольцо",
        failed_with(syscall(sys::RING_ENTER, [mo, 0, 0, 0]), Error::WrongType),
    );
    let weak = new_handle(dup(rh, rights::READ));
    t.check(
        "RING_ENTER без права WRITE",
        failed_with(
            syscall(sys::RING_ENTER, [weak, 0, 0, 0]),
            Error::AccessDenied,
        ),
    );
    close(weak);
    t.check(
        "RING_ENTER: ждать больше, чем вмещает CQ",
        failed_with(
            syscall(sys::RING_ENTER, [rh, 0, u64::from(2 * ENTRIES + 1), 0]),
            Error::InvalidArgs,
        ),
    );
    // SAFETY: [base, base + size) отображено на чтение и запись; обёртка у кольца одна.
    let mut r = unsafe { Ring::new(rh, base as *mut u8, ENTRIES) };

    // 32 операции за один вход: завершения по порядку, с метками программы.
    for i in 0..32 {
        r.push(&clock_sqe(clock, 0, 100 + i));
    }
    let [st, submitted, avail, _] = r.enter(32, 32, 0);
    let mut good = st == 0 && submitted == 32 && avail == 32;
    let mut n = 0u64;
    while let Some(c) = r.pop() {
        good &= c.status == 0 && c.user_data == 100 + n && c.values[0] != 0;
        n += 1;
    }
    t.check("RING_ENTER: 32 операции за вход", good && n == 32);

    // Ошибки — в завершениях, с теми же кодами, что у системных вызовов.
    let cases = [
        (clock_sqe(0xdead, 0, 1), Error::InvalidHandle),
        (clock_sqe(log, 0, 2), Error::WrongType),
        (sqe(0xdead, 0, 3, [0; 6]), Error::NotSupported),
        (sqe(sys::THREAD_EXIT, 0, 4, [0; 6]), Error::NotSupported),
        (
            sqe(sys::RING_ENTER, 0, 5, [rh, 0, 0, 0, 0, 0]),
            Error::NotSupported,
        ),
        (
            sqe(sys::RING_POLL, 0, 6, [rh, 0, 0, 0, 0, 0]),
            Error::NotSupported,
        ),
        (clock_sqe(clock, 0x8000, 7), Error::InvalidArgs),
    ];
    for (s, _) in &cases {
        r.push(s);
    }
    // Старшие 32 бита слова 0 — срок (раскладка видна и программе); заявке без ожидания он
    // не мешает. Неизвестное в заявке не игнорируется (19.4): это ловит флаг 0x8000 выше.
    r.push(&clock_sqe(clock, 0, 8));
    let slot = (32 + cases.len() as u32) & (ENTRIES - 1);
    // SAFETY: заявка в отображённом SQ; ядро прочитает её только при входе.
    unsafe { ((base as usize + ring::sq_offset(slot) + 4) as *mut u32).write_volatile(1) };
    let [st, submitted, _, _] = r.enter(8, 8, 0);
    let mut good = st == 0 && submitted == 8;
    for (s, e) in &cases {
        good &= next_is(&mut r, s.user_data, e.status());
    }
    good &= next_is(&mut r, 8, 0);
    t.check("ошибки операций — в завершениях", good);

    // Цепочка LINK: сбой звена отменяет остаток цепочки — и только его.
    for (i, (h, flags)) in [
        (clock, ring::LINK),
        (0xdead, ring::LINK),
        (clock, ring::LINK),
        (clock, 0),
        (clock, 0),
    ]
    .into_iter()
    .enumerate()
    {
        r.push(&clock_sqe(h, flags, 20 + i as u64));
    }
    let [st, submitted, _, _] = r.enter(5, 5, 0);
    let cancelled = Error::Cancelled.status();
    t.check(
        "LINK: сбой отменяет остаток цепочки",
        st == 0
            && submitted == 5
            && next_is(&mut r, 20, 0)
            && next_is(&mut r, 21, Error::InvalidHandle.status())
            && next_is(&mut r, 22, cancelled)
            && next_is(&mut r, 23, cancelled)
            && next_is(&mut r, 24, 0),
    );
    // Цепочка, растянутая на два входа.
    r.push(&clock_sqe(0xdead, ring::LINK, 30));
    r.enter(1, 1, 0);
    r.push(&clock_sqe(clock, 0, 31));
    r.enter(1, 2, 0);
    t.check(
        "LINK через два входа",
        next_is(&mut r, 30, Error::InvalidHandle.status()) && next_is(&mut r, 31, cancelled),
    );

    // NOTIFY_WAIT без потока: заявка ждёт, завершение приносит сигнал.
    let nh = new_handle(call1(sys::NOTIFY_CREATE, 0));
    r.push(&sqe(sys::NOTIFY_WAIT, 0, 40, [nh, 0, 0, 0, 0, 0]));
    let [st, submitted, avail, _] = r.enter(1, 0, 0);
    t.check(
        "NOTIFY_WAIT в кольце ждёт",
        st == 0 && submitted == 1 && avail == 0 && r.pop().is_none(),
    );
    syscall(sys::NOTIFY_SIGNAL, [nh, 0b101, 0, 0]);
    t.check(
        "сигнал завершил заявку",
        r.pop()
            .is_some_and(|c| c.user_data == 40 && c.status == 0 && c.values[0] == 0b101),
    );
    syscall(sys::NOTIFY_SIGNAL, [nh, 0b10, 0, 0]);
    r.push(&sqe(sys::NOTIFY_WAIT, 0, 41, [nh, 0, 0, 0, 0, 0]));
    r.enter(1, 1, 0);
    t.check(
        "NOTIFY_WAIT: биты уже есть",
        r.pop()
            .is_some_and(|c| c.user_data == 41 && c.status == 0 && c.values[0] == 0b10),
    );
    // RING_ENTER ждёт завершения, которое принесёт таймер. Отсчёт — до TIMER_SET: срок идёт
    // от установки, и пауза хоста между установкой и входом не должна выглядеть как
    // завершение раньше срока. Завершение забирается всегда — иначе оно сдвинуло бы
    // следующие проверки.
    let tm = new_handle(syscall(sys::TIMER_CREATE, [nh, 0b1000, 0, 0]));
    let t0 = now(clock);
    syscall(sys::TIMER_SET, [tm, 2 * MS, 0, 0]);
    r.push(&sqe(sys::NOTIFY_WAIT, 0, 42, [nh, 0, 0, 0, 0, 0]));
    let [st, submitted, avail, _] = r.enter(1, 1, 0);
    let elapsed = now(clock) - t0;
    let done = r.pop();
    t.check(
        "RING_ENTER дождался таймера",
        st == 0
            && submitted == 1
            && avail == 1
            && elapsed >= 2 * MS
            && done.is_some_and(|c| c.user_data == 42 && c.values[0] & 0b1000 != 0),
    );
    let t0 = now(clock);
    let timed = r.enter(0, 1, 3 * MS);
    t.check(
        "RING_ENTER: таймаут",
        failed_with(timed, Error::TimedOut) && timed[2] == 0 && now(clock) - t0 >= 2 * MS,
    );
    // Многократная заявка не несёт LINK: она не кончается сама.
    r.push(&sqe(
        sys::NOTIFY_WAIT,
        ring::LINK | ring::MULTISHOT,
        43,
        [nh, 0, 0, 0, 0, 0],
    ));
    r.push(&clock_sqe(clock, 0, 44));
    r.enter(2, 2, 0);
    t.check(
        "многократная заявка не несёт LINK",
        next_is(&mut r, 43, Error::InvalidArgs.status()) && next_is(&mut r, 44, cancelled),
    );
    // Закрытое уведомление завершает ждущую заявку.
    let n2 = new_handle(call1(sys::NOTIFY_CREATE, 0));
    r.push(&sqe(sys::NOTIFY_WAIT, 0, 45, [n2, 0, 0, 0, 0, 0]));
    r.enter(1, 0, 0);
    close(n2);
    t.check(
        "закрытое уведомление: PEER_CLOSED",
        next_is(&mut r, 45, Error::PeerClosed.status()),
    );
    // Потоки и заявки ждут в одной очереди: слово забирает вставший раньше.
    let top = STACKS[4].0.get() as u64 + WORKER_STACK as u64;
    let mut order = true;
    for thread_first in [true, false] {
        NOTIFIED.store(0, Ordering::Release);
        let th = new_handle(syscall(
            sys::THREAD_CREATE,
            [proc_h, notify_waiter as *const () as u64, top, nh],
        ));
        if thread_first {
            call1(sys::THREAD_START, th);
            wait_blocked(clock, th);
        }
        r.push(&sqe(sys::NOTIFY_WAIT, 0, 46, [nh, 0, 0, 0, 0, 0]));
        r.enter(1, 0, 0);
        if !thread_first {
            call1(sys::THREAD_START, th);
            wait_blocked(clock, th);
        }
        syscall(sys::NOTIFY_SIGNAL, [nh, 0x10, 0, 0]);
        let first_ok = if thread_first {
            wait_dead(clock, &[th]) && NOTIFIED.load(Ordering::Acquire) == 0x10 && r.pop().is_none()
        } else {
            r.pop()
                .is_some_and(|c| c.user_data == 46 && c.values[0] == 0x10)
        };
        syscall(sys::NOTIFY_SIGNAL, [nh, 0x20, 0, 0]);
        let second_ok = if thread_first {
            r.pop()
                .is_some_and(|c| c.user_data == 46 && c.values[0] == 0x20)
        } else {
            wait_dead(clock, &[th]) && NOTIFIED.load(Ordering::Acquire) == 0x20
        };
        order &= first_ok && second_ok;
        close(th);
    }
    t.check("потоки и заявки — в одной очереди уведомления", order);

    // Чтение канала из кольца — без ожидания.
    let [_, ca, cb, _] = call1(sys::CHANNEL_CREATE, 0);
    ch_write(ca, b"ring", &[]);
    let mut buf = [0u8; 8];
    let mut caps = [0u32; 1];
    let read = |ud: u64, flags: u64, buf: &mut [u8; 8], caps: &mut [u32; 1]| {
        sqe(
            sys::CHANNEL_READ,
            0,
            ud,
            [
                cb,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
                caps.as_mut_ptr() as u64,
                1,
                flags,
            ],
        )
    };
    r.push(&read(50, 0, &mut buf, &mut caps));
    r.push(&read(51, 0, &mut buf, &mut caps));
    r.push(&read(52, channel::WAIT, &mut buf, &mut caps));
    r.enter(3, 2, 0);
    let now_ok = r
        .pop()
        .is_some_and(|c| c.user_data == 50 && c.status == 0 && c.values == [4, 0])
        && &buf[..4] == b"ring"
        && next_is(&mut r, 51, Error::WouldBlock.status())
        && r.pop().is_none();
    // Ждущее однократное чтение: сообщение кладёт в буфер программы сам писатель.
    ch_write(ca, b"late", &[]);
    t.check(
        "CHANNEL_READ в кольце: без ожидания и ждущее",
        now_ok
            && r.pop()
                .is_some_and(|c| c.user_data == 52 && c.status == 0 && c.values == [4, 0])
            && &buf[..4] == b"late",
    );
    close(ca);
    close(cb);

    // CQ не переполняется: без места под завершение ядро заявку не берёт.
    let cap = 2 * ENTRIES;
    let mut fed = 0;
    while fed < cap {
        for i in 0..ENTRIES {
            r.push(&clock_sqe(clock, 0, 200 + u64::from(fed + i)));
        }
        fed += r.enter(ENTRIES, 0, 0)[1] as u32;
    }
    r.push(&clock_sqe(clock, 0, 999));
    let [st, submitted, avail, _] = r.enter(1, 0, 0);
    let held = st == 0 && submitted == 0 && avail == u64::from(cap);
    let mut drained = 0;
    while r.pop().is_some() {
        drained += 1;
    }
    let [st, submitted, _, _] = r.enter(1, 1, 0);
    t.check(
        "полная CQ: заявка ждёт места, завершения не теряются",
        held && drained == cap
            && st == 0
            && submitted == 1
            && next_is(&mut r, 999, 0)
            && r.overflow() == 0,
    );

    // Испорченный хвост SQ — отказ входа, а не чтение чужих заявок.
    let tail_at = (base as usize + ring::SQ_TAIL) as *mut u32;
    // SAFETY: слово заголовка в отображённом кольце.
    let saved = unsafe { tail_at.read_volatile() };
    // SAFETY: как выше.
    unsafe { tail_at.write_volatile(saved.wrapping_add(1000)) };
    let bad = r.enter(1, 0, 0);
    // SAFETY: как выше.
    unsafe { tail_at.write_volatile(saved) };
    t.check(
        "испорченный хвост SQ",
        failed_with(bad, Error::BadState) && ok(r.enter(0, 0, 0)),
    );

    // Замер: вход с 32 простыми операциями против 32 системных вызовов.
    const ROUNDS: u64 = 64;
    let t0 = now(clock);
    for round in 0..ROUNDS {
        for i in 0..32 {
            r.push(&clock_sqe(clock, 0, round * 32 + i));
        }
        bench_ring_enter(&r);
        while r.pop().is_some() {}
    }
    let enter32 = (now(clock) - t0) / ROUNDS;
    // То же на зарегистрированном дескрипторе: копия часов в слоте 0, поиска в CSpace нет.
    let fixed32 = if ok(r.register(0, clock)) {
        let t0 = now(clock);
        for round in 0..ROUNDS {
            for i in 0..32 {
                r.push(&clock_sqe(ring::FIXED, 0, round * 32 + i));
            }
            bench_ring_enter(&r);
            while r.pop().is_some() {}
        }
        let d = (now(clock) - t0) / ROUNDS;
        r.register(0, 0);
        d
    } else {
        0
    };
    let t0 = now(clock);
    for _ in 0..ROUNDS {
        for _ in 0..32 {
            call1(sys::CLOCK_READ, clock);
        }
    }
    let sys32 = (now(clock) - t0) / ROUNDS;

    // Кольцо разобрано под ждущим потоком: поток получает PEER_CLOSED.
    let mo2 = new_handle(memobj(vm::ALIGN));
    let r2 = new_handle(syscall(sys::RING_CREATE, [mo2, 1, 0, 0]));
    let th = new_handle(syscall(
        sys::THREAD_CREATE,
        [proc_h, ring_waiter as *const () as u64, top, r2],
    ));
    call1(sys::THREAD_START, th);
    wait_blocked(clock, th);
    close(r2);
    t.check(
        "разобранное кольцо будит ждущий поток",
        r2 != 0 && wait_dead(clock, &[th]) && thread_code(th) == 0,
    );
    for h in [th, mo2, tm, nh, rh] {
        close(h);
    }
    aspace_unmap(proc_h, base, size);
    close(mo);
    let (mut a, mut b, mut c) = ([0u8; 20], [0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &[
            "@ring enter32_ns=",
            decimal(enter32, &mut a),
            " sys32_ns=",
            decimal(sys32, &mut b),
            " fixed32_ns=",
            decimal(fixed32, &mut c),
        ],
    );
    write(
        log,
        "кольца: пакет, ошибки, LINK, ожидание без потока, разбор",
    );
}

/// Буфер группы кольца (номер `slot`, по `size` байт с `base`): данные и дескрипторы.
fn ring_buffer(base: u64, size: u64, slot: u64, len: usize) -> (&'static [u8], u32) {
    let at = base + slot * size;
    // SAFETY: буфер — внутри отображённой группы; ядро его не трогает, пока он у нас.
    unsafe {
        (
            core::slice::from_raw_parts((at + ring::BUF_DATA) as *const u8, len),
            (at as *const u32).read_volatile(),
        )
    }
}

/// Многократные заявки колец (M3.8): поток завершений с одной заявки, отмена, конец потока
/// без места в CQ и при закрытии объекта, чтение канала в группу буферов, разбор кольца с
/// ждущими заявками.
fn multishot_test(t: &mut Checks, log: u64, proc_h: u64) {
    const ENTRIES: u32 = 8;
    const BUF: u64 = 128;
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    let base = vm::MAP_BASE + (3 << 30);
    let bufs = base + (64 << 20);
    let size = (ring::bytes(ENTRIES) as u64).next_multiple_of(vm::ALIGN);
    let mo = new_handle(memobj(size));
    let bmo = new_handle(memobj(vm::ALIGN));
    let mapped = ok(aspace_map(proc_h, mo, base, 0, size, rw))
        && ok(aspace_map(proc_h, bmo, bufs, 0, vm::ALIGN, rw));
    let rh = new_handle(syscall(sys::RING_CREATE, [mo, u64::from(ENTRIES), 0, 0]));
    t.check("многократные: кольцо", mapped && rh != 0);
    // SAFETY: [base, base + size) отображено на чтение и запись; обёртка у кольца одна.
    let mut r = unsafe { Ring::new(rh, base as *mut u8, ENTRIES) };
    let cancelled = Error::Cancelled.status();

    // NOTIFY_WAIT многократно: завершение на каждый сигнал, с MORE.
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    r.push(&sqe(
        sys::NOTIFY_WAIT,
        ring::MULTISHOT,
        60,
        [n, 0, 0, 0, 0, 0],
    ));
    r.enter(1, 0, 0);
    let mut stream = true;
    for bit in [1u64, 2, 4] {
        syscall(sys::NOTIFY_SIGNAL, [n, bit, 0, 0]);
        stream &= r
            .pop()
            .is_some_and(|c| c.user_data == 60 && c.status == 0 && c.more() && c.values[0] == bit);
    }
    t.check("NOTIFY_WAIT многократно: завершение на сигнал", stream);
    let [st, count, _, _] = r.cancel(60);
    t.check(
        "RING_CANCEL: последнее завершение — CANCELLED",
        st == 0
            && count == 1
            && r.pop().is_some_and(|c| {
                c.user_data == 60 && i64::from(c.status) == cancelled && !c.more()
            }),
    );
    syscall(sys::NOTIFY_SIGNAL, [n, 8, 0, 0]);
    t.check(
        "после отмены биты достаются ждущему потоку",
        call1(sys::NOTIFY_WAIT, n) == [0, 8, 0, 0] && r.pop().is_none(),
    );
    t.check("RING_CANCEL без заявок", r.cancel(60) == [0, 0, 0, 0]);

    // Без места в CQ под следующее завершение многократная заявка кончается.
    r.push(&sqe(
        sys::NOTIFY_WAIT,
        ring::MULTISHOT,
        61,
        [n, 0, 0, 0, 0, 0],
    ));
    r.enter(1, 0, 0);
    let fill = |r: &mut Ring, k: u32| {
        for i in 0..k {
            r.push(&sqe(
                sys::TOPOLOGY_INFO,
                0,
                200 + u64::from(i),
                [log, 0, 0, 0, 0, 0],
            ));
        }
        r.enter(k, 0, 0);
    };
    // CQ — 16 мест, одно зарезервировано за ждущей заявкой: занять 14.
    fill(&mut r, 8);
    fill(&mut r, 6);
    syscall(sys::NOTIFY_SIGNAL, [n, 1, 0, 0]);
    syscall(sys::NOTIFY_SIGNAL, [n, 2, 0, 0]);
    let mut tail = [ring::Cqe::default(); 2];
    let mut seen = 0;
    while let Some(c) = r.pop() {
        if c.user_data == 61 && seen < 2 {
            tail[seen] = c;
            seen += 1;
        }
    }
    syscall(sys::NOTIFY_SIGNAL, [n, 4, 0, 0]);
    t.check(
        "полная CQ кончает многократную заявку",
        seen == 2
            && tail[0].more()
            && tail[0].values[0] == 1
            && !tail[1].more()
            && tail[1].status == 0
            && tail[1].values[0] == 2
            && call1(sys::NOTIFY_WAIT, n) == [0, 4, 0, 0],
    );

    // Многократное чтение канала — в буферы группы.
    t.check(
        "RING_BUFFERS: неверная группа и размер",
        failed_with(r.buffers(9, bufs, BUF, 4), Error::InvalidArgs)
            && failed_with(r.buffers(0, bufs, 16, 4), Error::InvalidArgs),
    );
    t.check("RING_BUFFERS", ok(r.buffers(0, bufs, BUF, 4)));
    let [_, ca, cb, _] = call1(sys::CHANNEL_CREATE, 0);
    ch_write(ca, b"one", &[]);
    ch_write(ca, b"two", &[]);
    let read = |ud: u64| sqe(sys::CHANNEL_READ, ring::MULTISHOT, ud, [cb, 0, 0, 0, 0, 0]);
    r.push(&read(70));
    r.enter(1, 2, 0);
    let msg = |r: &mut Ring, ud: u64, text: &[u8]| {
        r.pop().is_some_and(|c| {
            let (data, _) = ring_buffer(bufs, BUF, c.values[1], text.len());
            c.user_data == ud
                && c.status == 0
                && c.more()
                && c.flags & ring::BUFFER != 0
                && c.values[0] == text.len() as u64
                && data == text
        })
    };
    t.check(
        "накопленные сообщения — сразу, каждое в свой буфер",
        msg(&mut r, 70, b"one") && msg(&mut r, 70, b"two"),
    );
    ch_write(ca, b"three", &[]);
    t.check(
        "новое сообщение доставил писатель",
        msg(&mut r, 70, b"three"),
    );
    let gift = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    ch_write(ca, b"cap", &[gift as u32]);
    let with_cap = r.pop().is_some_and(|c| {
        let (data, h) = ring_buffer(bufs, BUF, c.values[1], 3);
        let good = c.more()
            && c.values[0] == 3 | (1 << 32)
            && data == b"cap"
            && call1(sys::HANDLE_INSPECT, u64::from(h))[1] == u64::from(obj::LOG);
        close(u64::from(h));
        good
    });
    t.check("capability сообщения — дескриптором в буфере", with_cap);
    // Все четыре буфера у программы: заявка кончается, сообщение остаётся в очереди.
    ch_write(ca, b"five", &[]);
    t.check(
        "буферов нет — последнее завершение NO_RESOURCES",
        r.pop().is_some_and(|c| {
            c.user_data == 70 && i64::from(c.status) == Error::NoResources.status() && !c.more()
        }),
    );
    r.buf_return(0, 0b1111);
    r.push(&read(71));
    r.enter(1, 1, 0);
    t.check(
        "буферы вернулись — новая заявка получила сообщение из очереди",
        msg(&mut r, 71, b"five"),
    );
    close(ca);
    t.check(
        "закрытый пишущий конец — последнее завершение PEER_CLOSED",
        next_is(&mut r, 71, Error::PeerClosed.status()),
    );
    close(cb);
    r.buf_return(0, 0b1111);
    // Буфер мал: последнее завершение BUFFER_TOO_SMALL с нужной длиной, сообщение остаётся.
    r.buffers(1, bufs + 4 * BUF, ring::BUF_DATA, 1);
    let [_, ea, eb, _] = call1(sys::CHANNEL_CREATE, 0);
    ch_write(ea, b"xy", &[]);
    r.push(&sqe(
        sys::CHANNEL_READ,
        ring::MULTISHOT,
        75,
        [eb, 1, 0, 0, 0, 0],
    ));
    r.enter(1, 1, 0);
    let small = r.pop().is_some_and(|c| {
        c.user_data == 75
            && i64::from(c.status) == Error::BufferTooSmall.status()
            && !c.more()
            && c.values == [2, 0]
    });
    let mut two = [0u8; 4];
    let mut none = [0u32; 1];
    let [st, len, _, _] = ch_read(eb, &mut two, &mut none, 0);
    t.check(
        "мал буфер — BUFFER_TOO_SMALL, сообщение остаётся",
        small && st == 0 && &two[..len as usize] == b"xy",
    );
    close(ea);
    close(eb);

    // MULTISHOT — только у ждущих операций и без LINK.
    r.push(&sqe(sys::CLOCK_READ, ring::MULTISHOT, 80, [0; 6]));
    r.push(&sqe(
        sys::NOTIFY_WAIT,
        ring::MULTISHOT | ring::LINK,
        81,
        [n, 0, 0, 0, 0, 0],
    ));
    r.push(&sqe(sys::TOPOLOGY_INFO, 0, 82, [log, 0, 0, 0, 0, 0]));
    r.enter(3, 3, 0);
    let invalid = Error::InvalidArgs.status();
    t.check(
        "MULTISHOT не у той операции и с LINK — INVALID_ARGS",
        next_is(&mut r, 80, invalid)
            && next_is(&mut r, 81, invalid)
            && next_is(&mut r, 82, cancelled),
    );

    // Разбор кольца с ждущими многократными заявками: ничего не держится, биты и сообщения
    // достаются другим.
    let [_, da, db, _] = call1(sys::CHANNEL_CREATE, 0);
    r.push(&sqe(
        sys::NOTIFY_WAIT,
        ring::MULTISHOT,
        90,
        [n, 0, 0, 0, 0, 0],
    ));
    r.push(&sqe(
        sys::CHANNEL_READ,
        ring::MULTISHOT,
        91,
        [db, 0, 0, 0, 0, 0],
    ));
    r.enter(2, 0, 0);
    close(rh);
    syscall(sys::NOTIFY_SIGNAL, [n, 16, 0, 0]);
    ch_write(da, b"after", &[]);
    let mut buf = [0u8; 8];
    let mut caps = [0u32; 1];
    let [st, len, _, _] = ch_read(db, &mut buf, &mut caps, 0);
    t.check(
        "разобранное кольцо: биты и сообщения — другим",
        call1(sys::NOTIFY_WAIT, n) == [0, 16, 0, 0] && st == 0 && &buf[..len as usize] == b"after",
    );
    for h in [da, db, n] {
        close(h);
    }
    aspace_unmap(proc_h, base, size);
    aspace_unmap(proc_h, bufs, vm::ALIGN);
    close(mo);
    close(bmo);
    write(
        log,
        "многократные заявки: уведомления, каналы, отмена, буферы, разбор",
    );
}

/// Регистры virtio-mmio (virtio 1.x, раздел 4.2.2 спецификации).
const VIRTIO_MAGIC: u64 = 0x7472_6976;
const VIRTIO_BLOCK: u64 = 2;
const VIRTIO_CONSOLE: u64 = 3;

fn mmio_read(m: u64, off: u64) -> u64 {
    syscall(sys::MMIO_READ, [m, off, 4, 0])[1]
}

fn mmio_put(m: u64, off: u64, width: u64, value: u64) -> [u64; 4] {
    syscall(sys::MMIO_WRITE, [m, off, width, value])
}

/// Идентификаторы PCI устройства edu из QEMU (`-device edu`): производитель | устройство << 16.
const EDU_IDS: u64 = 0x11e8_1234;
/// Буфер edu (4 КиБ) — в его собственных адресах DMA.
const EDU_BUF: u64 = 0x4_0000;

/// DMA устройства edu через его регистры: `len` байт из `src` в `dst`; `to_ram` — из буфера
/// edu в память, иначе — из памяти в буфер; `irq` — по готовности поднять прерывание
/// (0x100). edu исполняет DMA через 100 мс; ждать до 3 с.
fn edu_dma(clock: u64, m: u64, src: u64, dst: u64, len: u64, to_ram: bool, irq: bool) -> bool {
    mmio_put(m, 0x80, 8, src);
    mmio_put(m, 0x88, 8, dst);
    mmio_put(m, 0x90, 8, len);
    let cmd = 1 | if to_ram { 2 } else { 0 } | if irq { 4 } else { 0 };
    mmio_put(m, 0x98, 8, cmd);
    let t0 = now(clock);
    while syscall(sys::MMIO_READ, [m, 0x98, 8, 0])[1] & 1 != 0 {
        if now(clock).saturating_sub(t0) > 3_000_000_000 {
            return false;
        }
        call1(sys::THREAD_YIELD, 0);
    }
    true
}

/// Мост PCI–PCI на корневой шине (заголовок типа 1; в QEMU — `pcie-root-port`, aidctl
/// ставит его в машину со SMMU) после регистрации функций (ADR 042, MDI-04): его номера шин
/// (0x18) и окно памяти (0x20) сервис шины не переписывает — иначе функции за мостом сменили
/// бы RID (StreamID и DeviceID, фильтр по адресу их бы не узнал), а окно перекрыло бы чужие
/// области. `keep` — копия capability моста к хосту с правом записи; мост — на корневой шине.
fn bridge_filter_test(t: &mut Checks, keep: u64) {
    let read = |off: u64| syscall(sys::MMIO_READ, [keep, off, 4, 0])[1] as u32;
    let found = (0..32u64).map(|dev| dev << 15).find(|&off| {
        read(off) & 0xffff != 0xffff && (read(off + 0x0c) >> 16) & 0x7f == 1
    });
    // aidctl ставит мост в каждую машину с edu (`Machine::smmu`): его нет — проверять нечего,
    // и это провал, а не пропуск.
    t.check("мост PCI–PCI на корневой шине найден", found.is_some());
    let Some(off) = found else {
        return;
    };
    let (buses, window) = (read(off + 0x18), read(off + 0x20));
    let denied = |reg: u64, value: u64| {
        failed_with(
            syscall(sys::MMIO_WRITE, [keep, off + reg, 4, value]),
            Error::AccessDenied,
        )
    };
    t.check(
        "мост PCI–PCI после регистрации функций: шины и окна не переписать",
        denied(0x18, 0x0005_0500)
            && denied(0x20, 0x1000_1000)
            && read(off + 0x18) == buses
            && read(off + 0x20) == window,
    );
}

/// Предел таблицы устройств ядра (dev::MAX). В отчёте одного корня
/// может быть больше записей, чем мест в очереди канала.
const DEVICE_SLOTS: usize = 64;

struct PciRoot {
    mmio: u64,
    first: u64,
    last: u64,
}

/// Номера шин в разных сегментах могут совпадать. Выбираем каждый
/// PCI_HOST по индексу. PCI_ATTACH дописывает только конечные функции.
fn pci_hosts(devs: u64) -> impl Iterator<Item = u64> {
    (0..DEVICE_SLOTS as u64)
        .map_while(move |i| {
            let r = syscall(sys::DEVICE_INFO, [devs, i, 0, 0]);
            ok(r).then_some((i, r[1]))
        })
        .filter_map(|(i, kind)| (kind == aid_abi::device::PCI_HOST).then_some(i))
}

fn claim_pci_host(devs: u64, index: u64) -> Option<PciRoot> {
    let [0, mmio, irq, _] = syscall(sys::DEVICE_CLAIM, [devs, index, 0, 0]) else {
        return None;
    };
    close(irq);
    let [0, first, last, _] = syscall(sys::PCI_HOST_INFO, [mmio, aid_abi::pci::BUSES, 0, 0]) else {
        close(mmio);
        return None;
    };
    Some(PciRoot { mmio, first, last })
}

/// Один процесс pcid получает ровно один корень. Канал отчёта, срок
/// и границы свободных окон принадлежат только этому обходу.
/// Запрос отказа при первой регистрации посылается только в проверке ADR 041.
fn scan_pci(
    log: u64,
    clock: u64,
    pkg: u64,
    root: PciRoot,
    fault: bool,
    funcs: &mut [(u32, u32, u32); DEVICE_SLOTS],
) -> Option<usize> {
    use aid_abi::pci::ScanRecord;

    let PciRoot { mmio, first, last } = root;
    let [0, a, b, _] = call1(sys::CHANNEL_CREATE, 0) else {
        close(mmio);
        return None;
    };
    if fault && !ok(ch_write(a, b"attach-fault", &[])) {
        for h in [mmio, a, b] {
            close(h);
        }
        return None;
    }
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let [0, process, thread, _] = spawn(pkg, "pcid", &[child_log as u32, mmio as u32, b as u32], 0) else {
        for h in [child_log, mmio, a, b] {
            close(h);
        }
        return None;
    };
    let mut n = 0;
    let deadline = now(clock).saturating_add(DRIVER_READY_NS);
    // В проверке длинного отчёта на PCI0 начинаем читать только после
    // блокировки pcid. Срабатывание WRITABLE отдельно сверяет aidctl.
    let fill = fault && first == 0 && has_arg("aid.pci_test=queue");
    let ready = !fill || wait_blocked(clock, thread);
    let ended = loop {
        let mut buf = [0u8; ScanRecord::BYTES];
        let left = deadline.saturating_sub(now(clock));
        if left == 0 {
            break false;
        }
        let Got::Msg(len) = tt_recv(clock, a, &mut buf, &mut [], left) else {
            break false;
        };
        let (index, rid, ids) = match ScanRecord::parse(&buf[..len], first, last) {
            Some(ScanRecord::End(count)) => break count as usize == n,
            Some(ScanRecord::Function { index, rid, ids }) => (index, rid, ids),
            None => break false,
        };
        if index as usize >= DEVICE_SLOTS
            || funcs[..n].iter().any(|&(i, r, _)| i == index || r == rid)
        {
            break false;
        }
        let Some(slot) = funcs.get_mut(n) else {
            break false;
        };
        *slot = (index, rid, ids);
        n += 1;
    };
    close(a);
    if !ended {
        syscall(sys::PROCESS_TERMINATE, [process, aid_abi::exit::UNRESPONSIVE as u64, 0, 0]);
    }
    let code = process_code(clock, process, thread);
    close(thread);
    close(process);
    if !ready || !ended || code != Some(0) {
        return None;
    }
    let mut bus = [0u8; 20];
    let mut count = [0u8; 20];
    write_parts(
        log,
        &[
            "@pci-root bus=",
            decimal(first, &mut bus),
            " functions=",
            decimal(n as u64, &mut count),
        ],
    );
    Some(n)
}

/// Сервис шины PCI (12.6, ADR 035): init берёт мост PCIe и отдаёт его pcid. Тот назначает
/// функциям BAR и регистрирует их (`PCI_ATTACH`) — они появляются в списке устройств. Дальше
/// конфигурацию зарегистрированной функции сервис не пишет, а биты «память» и «DMA» не
/// ставит никому. Нет моста — пропуск.
fn pci_bus_test(t: &mut Checks, log: u64, clock: u64, devs: u64, dma: u64, pkg: u64) {
    let mut found = false;
    for i in pci_hosts(devs) {
        found = true;
        let host = claim_pci_host(devs, i);
        t.check("мост PCIe взят", host.is_some());
        if let Some(root) = host {
            pci_root_test(t, log, clock, devs, dma, pkg, root);
        }
    }
    if !found {
        write(log, "шина PCI: моста нет — пропуск");
    }
}

fn pci_root_test(t: &mut Checks, log: u64, clock: u64, devs: u64, dma: u64, pkg: u64, root: PciRoot) {
    // Копия — для проверок фильтра (с правом записи: отказ обязан прийти от фильтра, а не от
    // прав); сервису уходит сама capability.
    let keep = new_handle(dup(root.mmio, rights::READ | rights::WRITE | rights::MANAGE));
    if keep == 0 {
        t.check("копия Mmio корня для проверки конфигурации", false);
        close(root.mmio);
        return;
    }
    let bus0 = root.first;
    if has_arg("aid.pci_test=bars") {
        pci_bars::rejected(t, keep);
    }
    pci_bridge::before(t, log, keep);
    let mut funcs = [(0u32, 0u32, 0u32); DEVICE_SLOTS];
    let count = scan_pci(log, clock, pkg, root, true, &mut funcs);
    t.check("pcid обошёл шину, отчитался и вышел (код 0)", count.is_some());
    let Some(n) = count else {
        close(keep);
        return;
    };
    pci_bridge::after(t, log, keep, n);
    pci_bridge::group_test(t, log, devs, &funcs[..n]);
    let offset = |rid: u32| (u64::from(rid) - (bus0 << 8)) << 12;
    let listed = funcs[..n].iter().all(|&(i, rid, ids)| {
        let w = ipc_raw(sys::DEVICE_INFO, devs, [u64::from(i), 0, 0, 0, 0, 0, 0]);
        let config = syscall(sys::MMIO_READ, [keep, offset(rid), 4, 0]);
        w.status == 0
            && w.w[0] == aid_abi::device::PCI
            && w.w[3] >> 32 == u64::from(ids)
            && ok(config)
            && config[1] == u64::from(ids)
    });
    t.check("функции pcid совпадают со списком устройств и ECAM корня", listed);
    if !listed {
        close(keep);
        return;
    }
    // Мост к хосту (00.0) не регистрируется, но память и DMA ему всё равно не включить.
    t.check(
        "биты «память» и «DMA» сервис шины не ставит",
        failed_with(
            syscall(sys::MMIO_WRITE, [keep, 0x04, 4, 0x6]),
            Error::AccessDenied,
        ),
    );
    let edu = funcs[..n].iter().find(|f| u64::from(f.2) == EDU_IDS).map(|f| f.1);
    if let Some(rid) = edu {
        let off = offset(rid);
        t.check(
            "конфигурация зарегистрированной функции: чтение — да, запись — нет",
            syscall(sys::MMIO_READ, [keep, off, 4, 0])[1] == EDU_IDS
                && failed_with(
                    syscall(sys::MMIO_WRITE, [keep, off + 0x10, 4, 0]),
                    Error::AccessDenied,
                ),
        );
        t.check(
            "повторная регистрация функции — ALREADY_EXISTS",
            failed_with(
                syscall(sys::PCI_ATTACH, [keep, u64::from(rid), 0, 0]),
                Error::AlreadyExists,
            ),
        );
        bridge_filter_test(t, keep);
    }
    // Учитываем уже размещённые области. В частности, на пути EDK2
    // корневой диск мог занять начало окна раньше edu на второй шине.
    let [st, base, size, _] = syscall(sys::PCI_HOST_INFO, [keep, aid_abi::pci::WINDOW32, 0, 0]);
    let end = base.saturating_add(size);
    let mut before_edu = edu.is_some();
    let mut cursor = (st == 0).then_some(base);
    // DMA функции — только явный: за запущенной SMMU — домен; за SMMU, которую ядро не ведёт,
    // функция не берётся; мимо SMMU — одна память, а DMA — по праву доверенного DMA. Свободной
    // функции не разрешено ничего.
    let command = |rid: u32| syscall(sys::MMIO_READ, [keep, offset(rid) + 4, 4, 0])[1] & 0b110;
    let (memory, master) = (0b010, 0b100);
    for &(i, rid, ids) in &funcs[..n] {
        let i = u64::from(i);
        if Some(rid) == edu {
            let bar0 = syscall(sys::MMIO_READ, [keep, offset(rid) + 0x10, 4, 0]);
            t.check(
                "PCI_ATTACH: после отката edu занимает первый свободный выровненный адрес",
                ok(bar0) && cursor.and_then(|v| v.checked_next_multiple_of(1 << 20)) == Some(bar0[1] & !15),
            );
            before_edu = false;
        }
        if u64::from(rid >> 8) != bus0 {
            let top = pci_bridge::check(t, log, keep, devs, i, offset(rid), rid);
            if before_edu {
                cursor = cursor.zip(top).map(|(next, end)| next.max(end));
            }
            continue;
        }
        let r = syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]);
        if failed_with(r, Error::NotSupported) {
            t.check(
                "функция за SMMU, которую ядро не ведёт, не берётся: память и DMA выключены",
                command(rid) == 0,
            );
            continue;
        }
        let [st, m, irq, dom] = r;
        let held = if st == 0 { command(rid) } else { u64::MAX };
        if st == 0 {
            let off = offset(rid);
            if before_edu {
                cursor = cursor.and_then(|v| pci_bridge::advance(keep, off, m, v, end));
            }
            match ids {
                pci_bars::TESTDEV if has_arg("aid.pci_test=bars") => pci_bars::check(t, log, keep, off, m),
                pci_bars::NEC_XHCI if has_arg("aid.kbd_test=1") => pci_bars::xhci(t, log, keep, off, m),
                pci_bars::NEC_XHCI if has_arg("aid.kbd_test=no-smmu") => {
                    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
                    let denied = dom == 0 && n != 0
                        && failed_with(syscall(sys::IRQ_BIND, [irq, n, 1, 0]), Error::AccessDenied)
                        && failed_with(syscall8(sys::IRQ_VECTOR_BIND, [irq, n, 2, 0, ANY_CORE, 0, 0, 0]), Error::AccessDenied)
                        && matches!(syscall(sys::IRQ_VECTOR_INFO, [irq, 0, 0, 0]), [0, _, 0, 0])
                        && command(rid) == memory;
                    close(n);
                    t.check("PCIe: без домена и права Dma прерывания запрещены", denied);
                    if denied {
                        write(log, "PCIe: без домена и права Dma привязка MSI отклонена");
                    }
                }
                _ => {}
            }
        }
        if st == 0 {
            for h in [m, irq, dom].into_iter().filter(|&h| h != 0) {
                close(h);
            }
        }
        if dom != 0 {
            t.check(
                "функция за SMMU: домен DMA и разрешённый DMA",
                held == memory | master && command(rid) == 0,
            );
            continue;
        }
        let [st2, m2, irq2, _] = syscall(sys::DEVICE_CLAIM, [devs, i, dma, 0]);
        let trusted = st2 == 0 && command(rid) == memory | master;
        if trusted && ids == pci_bars::NEC_XHCI && has_arg("aid.kbd_test=no-smmu") {
            let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
            let bound = ok(syscall(sys::IRQ_BIND, [irq2, n, 1, 0]))
                && matches!(syscall(sys::IRQ_VECTOR_INFO, [irq2, 0, 0, 0]), [0, _, cpu, _] if cpu != 0);
            t.check("PCIe: при явном праве Dma привязка MSI доступна", bound);
            close(n);
        }
        if st2 == 0 {
            close(m2);
            close(irq2);
        }
        t.check(
            "функция мимо SMMU: без права доверенного DMA — одна память, с правом — и DMA",
            held == memory && trusted && command(rid) == 0,
        );
    }
    close(keep);
}

/// Биты уведомления в проверке доменов DMA: отказ домена, прерывание устройства, сторож.
const FAULT_BIT: u64 = 1 << 0;
const IRQ_BIT: u64 = 1 << 1;
const WATCHDOG_BIT: u64 = 1 << 63;

/// Ждать бит `want` уведомления `n` не дольше 2 с (сторож — таймер `tm` с битом
/// `WATCHDOG_BIT`); пришедшие биты — в ответе.
fn wait_bits(n: u64, tm: u64, want: u64) -> u64 {
    syscall(sys::TIMER_SET, [tm, 2_000_000_000, 0, 0]);
    let mut got = 0;
    while got & (want | WATCHDOG_BIT) == 0 {
        let r = call1(sys::NOTIFY_WAIT, n);
        if !ok(r) {
            break;
        }
        got |= r[1];
    }
    syscall(sys::TIMER_SET, [tm, 0, 0, 0]);
    got
}

/// Взять устройство `i` (`DEVICE_CLAIM`) и сразу отпустить всё взятое: (ответ, взято ли).
fn claim_and_drop(devs: u64, i: u64) -> ([u64; 4], bool) {
    let r = syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]);
    if ok(r) {
        for h in [r[1], r[2], r[3]] {
            if h != 0 {
                close(h);
            }
        }
    }
    (r, ok(r))
}

/// Общий StreamID и DeviceID у функций PCI (ADR 042, MDI-03): две функции edu в слоте 5 с
/// маской RID 0xfff8 (кейс `smmu-shared-sid`) делят STE у SMMU и таблицу трансляции у ITS.
/// Пока одна взята, другая — `BUSY` (иначе её домен заменил бы домен первой); освободилась
/// — другую взять можно. Без пары функций edu — пропуск.
fn shared_sid_test(t: &mut Checks, log: u64, devs: u64) {
    let mut edus = (0..64)
        .map_while(|i| {
            let r = ipc_raw(sys::DEVICE_INFO, devs, [i, 0, 0, 0, 0, 0, 0]);
            (r.status == 0).then_some((i, r.w))
        })
        .filter(|(_, w)| w[0] == aid_abi::device::PCI && w[3] >> 32 == EDU_IDS)
        .map(|(i, _)| i);
    let (Some(a), Some(b)) = (edus.next(), edus.next()) else {
        return;
    };
    let first = syscall(sys::DEVICE_CLAIM, [devs, a, 0, 0]);
    let (second, taken) = claim_and_drop(devs, b);
    let busy = failed_with(second, Error::Busy);
    if ok(first) {
        for h in [first[1], first[2], first[3]] {
            close(h);
        }
    }
    let (_, after) = claim_and_drop(devs, b);
    let passed = ok(first) && first[3] != 0 && busy && !taken && after;
    t.check(
        "общий StreamID/DeviceID: вторая функция edu — BUSY, пока взята первая",
        passed,
    );
    if passed {
        write(log, "общий StreamID: вторая функция edu взята только после первой");
    }
}

/// Домены DMA за SMMU (12.5): функция PCIe edu берётся вместе с доменом, и её DMA видит
/// только отображённое в домен. Чтение и запись по отображённому IOVA доходят;
/// неотображённый IOVA и снятое отображение — отказы трансляции в домене (и в привязанное
/// уведомление), память не тронута; прерывание edu приходит через MSI и ITS (окно звонка в
/// домене); устройство свободно, только когда разобран и домен. Нет edu за SMMU — пропуск.
fn dma_domain_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, devs: u64) {
    let failed = t.failed;
    // Ниже 2^28: маска DMA у edu.
    const IOVA: u64 = 0x10_0000;
    const IOVA_BAD: u64 = 0x20_0000;
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    // Вид — в x1, идентификаторы PCI — в старших битах x4: нужен ответ целиком.
    let edu = (0..64)
        .map_while(|i| {
            let r = ipc_raw(sys::DEVICE_INFO, devs, [i, 0, 0, 0, 0, 0, 0]);
            (r.status == 0).then_some((i, r.w))
        })
        .find(|(_, w)| w[0] == aid_abi::device::PCI && w[3] >> 32 == EDU_IDS)
        .map(|(i, _)| i);
    let Some(i) = edu else {
        write(log, "домены DMA: нет edu за SMMU — пропуск");
        return;
    };
    let r = syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]);
    if failed_with(r, Error::NotSupported) {
        // SMMU не запущена (кейс smmu-off): отказ во взятии проверил pci_bus_test.
        write(
            log,
            "домены DMA: SMMU не запущена — функция за ней не взята",
        );
        return;
    }
    let [st, m, irq, dom] = r;
    let claimed = st == 0 && dom != 0;
    t.check("edu взят вместе с доменом DMA", claimed);
    if !claimed {
        if st == 0 {
            close(m);
            close(irq);
        }
        return;
    }
    let [_, bar0, size0, _] = syscall(sys::MMIO_REGION, [m, 0, 0, 0]);
    let [_, _, size1, _] = syscall(sys::MMIO_REGION, [m, 1, 0, 0]);
    t.check(
        "MMIO_REGION: у edu BAR0 на 1 МиБ, BAR1 нет",
        bar0 != 0 && size0 == 1 << 20 && size1 == 0,
    );
    let mo = new_handle(memobj(vm::ALIGN));
    let va = vm::MAP_BASE + (14 << 30);
    let mapped = ok(aspace_map(proc_h, mo, va, 0, vm::ALIGN, rw));
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    let tm = new_handle(syscall(sys::TIMER_CREATE, [n, WATCHDOG_BIT, 0, 0]));
    let fault_bound = ok(syscall(sys::DMA_BIND, [dom, n, FAULT_BIT, 0]));
    mmio_put(m, 0x04, 4, 0x1234_5678);
    let alive = mmio_read(m, 0x04) == u64::from(!0x1234_5678u32);
    let map = |obj: u64, iova: u64, prot: u64| {
        syscall8(sys::DMA_MAP, [dom, obj, iova, 0, vm::ALIGN, prot, 0, 0])
    };
    let info = || syscall(sys::DMA_INFO, [dom, 0, 0, 0]);
    let pattern = |i: usize| 0xd0a1_0000_0000_0000u64 | i as u64;
    let mut through = mapped && alive && ok(map(mo, IOVA, rw));
    if through {
        for i in 0..8 {
            poke(va, i, pattern(i));
        }
        through &= edu_dma(clock, m, IOVA, EDU_BUF, 64, false, false);
        for i in 0..8 {
            poke(va, i, 0);
        }
        through &= edu_dma(clock, m, EDU_BUF, IOVA + 256, 64, true, false)
            && (0..8).all(|i| peek(va, 32 + i) == pattern(i));
    }
    let [_, faults0, _, maps1] = info();
    t.check(
        "DMA через домен: устройство прочитало и записало память",
        through && faults0 == 0 && maps1 == 1,
    );
    let bad = through && edu_dma(clock, m, EDU_BUF, IOVA_BAD, 64, true, false);
    // Уведомление — из прерывания очереди событий SMMU (DMA_INFO ещё не звали).
    let woke = bad && wait_bits(n, tm, FAULT_BIT) & FAULT_BIT != 0;
    let [_, faults1, last1, _] = info();
    t.check(
        "неотображённый IOVA — отказ трансляции в домене",
        bad && faults1 > faults0 && last1 & !0xfff == IOVA_BAD,
    );
    t.check(
        "отказ домена приходит в привязанное уведомление (DMA_BIND)",
        fault_bound && woke,
    );
    // MSI через ITS: устройство за SMMU пишет звонок через окно в своём домене.
    let msi = through && ok(syscall(sys::IRQ_BIND, [irq, n, IRQ_BIT, 0]));
    mmio_put(m, 0x60, 4, 1);
    let raised = msi && wait_bits(n, tm, IRQ_BIT) & IRQ_BIT != 0;
    let status = mmio_read(m, 0x24);
    mmio_put(m, 0x64, 4, status);
    t.check(
        "MSI через ITS: прерывание edu — в уведомление, IRQ_ACK у MSI пуст",
        raised && status & 1 != 0 && ok(call1(sys::IRQ_ACK, irq)),
    );
    let done = msi && edu_dma(clock, m, IOVA, EDU_BUF, 64, false, true);
    let raised = done && wait_bits(n, tm, IRQ_BIT) & IRQ_BIT != 0;
    let status = mmio_read(m, 0x24);
    mmio_put(m, 0x64, 4, status);
    t.check("MSI по готовности DMA", raised && status & 0x100 != 0);
    let unmapped = through && ok(syscall(sys::DMA_UNMAP, [dom, IOVA, vm::ALIGN, 0]));
    if unmapped {
        for i in 32..40 {
            poke(va, i, 0);
        }
    }
    let after = unmapped && edu_dma(clock, m, EDU_BUF, IOVA + 256, 64, true, false);
    let [_, faults2, last2, maps2] = info();
    t.check(
        "снятое отображение устройству не видно",
        after
            && faults2 > faults1
            && last2 & !0xfff == IOVA
            && maps2 == 0
            && (32..40).all(|i| peek(va, i) == 0),
    );
    // Те же источники — в порт (PORT_BIND заменяет уведомления): прерывание edu и отказ
    // трансляции на неотображённом IOVA — пакетами с ключами.
    let p = new_handle(call1(sys::PORT_CREATE, 0));
    let bound = msi
        && ok(syscall(sys::PORT_BIND, [p, irq, 0x1e, 0]))
        && ok(syscall(sys::PORT_BIND, [p, dom, 0xd0, 0]));
    mmio_put(m, 0x60, 4, 1);
    let irq_pkt = port_wait(p, 2_000_000_000);
    let status = mmio_read(m, 0x24);
    mmio_put(m, 0x64, 4, status);
    let faulted = bound && edu_dma(clock, m, EDU_BUF, IOVA_BAD, 64, true, false);
    // Отказ доходит после разбора очереди событий: DMA_INFO разбирает её сразу.
    let _ = info();
    let fault_pkt = port_wait(p, 2_000_000_000);
    t.check(
        "прерывание и отказ DMA — пакетами в порт",
        bound
            && irq_pkt.0 == 0
            && irq_pkt.1 == 0x1e
            && irq_pkt.2 == port::IRQ
            && faulted
            && fault_pkt.0 == 0
            && fault_pkt.1 == 0xd0
            && fault_pkt.2 == port::DMA_FAULT
            && u64::from(fault_pkt.4) & !0xfff == IOVA_BAD,
    );
    close(p);
    // Ошибки: выравнивание, права объекта (запись устройством — только с WRITE, закрепление —
    // только с MANAGE, AUD-07), пересечение, границы IOVA, снятие неотображённого.
    let ro = new_handle(dup(mo, rights::MAP | rights::READ | rights::MANAGE));
    let unmanaged = new_handle(dup(mo, rights::MAP | rights::READ | rights::WRITE));
    let pin_denied = failed_with(map(unmanaged, IOVA, rw), Error::AccessDenied);
    close(unmanaged);
    t.check(
        "DMA_MAP: выравнивание, права объекта, пересечение, границы, окно MSI",
        pin_denied
            && failed_with(map(mo, IOVA + 0x1000, rw), Error::InvalidArgs)
            && failed_with(map(ro, IOVA, rw), Error::AccessDenied)
            && ok(map(ro, IOVA, vm::PROT_READ))
            && failed_with(map(mo, IOVA, rw), Error::AlreadyExists)
            && failed_with(map(mo, 1 << aid_abi::dma::IOVA_BITS, rw), Error::OutOfRange)
            && failed_with(map(mo, aid_abi::dma::MSI_IOVA, rw), Error::AlreadyExists)
            && failed_with(
                syscall(sys::DMA_UNMAP, [dom, IOVA_BAD, vm::ALIGN, 0]),
                Error::NotFound,
            ),
    );
    // Сбой посреди DMA_MAP, после которого SMMU не подтвердила откат (заказ отладочного
    // ядра): объект остаётся за доменом (отображений на одно больше), новые отображения —
    // BAD_STATE; снимет его разбор домена (сверка memobjs=0 в конце работы init).
    const IOVA_ROLLBACK: u64 = 0x40_0000;
    let mo2 = new_handle(memobj(2 * vm::ALIGN));
    let maps = info()[3];
    let r = syscall8(
        sys::DMA_MAP,
        [
            dom,
            mo2,
            IOVA_ROLLBACK,
            0,
            2 * vm::ALIGN,
            rw,
            aid_abi::dma_fault::ROLLBACK,
            0,
        ],
    );
    if failed_with(r, Error::NotSupported) {
        t.check(
            "DMA_MAP: release-ядро отвергает заказанный отказ",
            info()[3] == maps,
        );
    } else {
        t.check(
            "DMA_MAP: откат без подтверждения SMMU — объект за доменом, новых отображений нет",
            failed_with(r, Error::Internal)
                && info()[3] == maps + 1
                && failed_with(map(mo2, IOVA_ROLLBACK + 2 * vm::ALIGN, rw), Error::BadState),
        );
    }
    close(mo2);
    close(ro);
    if mapped {
        aspace_unmap(proc_h, va, vm::ALIGN);
    }
    // Объект отображён в домен (только чтение) — держит его домен, а не дескриптор.
    close(mo);
    close(m);
    close(irq);
    close(tm);
    close(n);
    let busy = failed_with(syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]), Error::Busy);
    close(dom);
    let [st, m2, irq2, dom2] = syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]);
    let again = st == 0 && dom2 != 0;
    if st == 0 {
        for h in [dom2, m2, irq2] {
            close(h);
        }
    }
    t.check(
        "устройство свободно, только когда разобран и домен",
        busy && again,
    );
    if t.failed == failed {
        write(
            log,
            "домены DMA: edu за SMMU — чтение, запись, отказы (и уведомление о них), MSI через ITS и снятие проверены",
        );
    }
}

/// Сколько в списке устройств virtio-mmio.
fn virtio_count(devs: u64) -> u64 {
    (0..64)
        .map(|i| syscall(sys::DEVICE_INFO, [devs, i, 0, 0]))
        .take_while(|r| r[0] == 0)
        .filter(|r| r[1] == aid_abi::device::VIRTIO_MMIO)
        .count() as u64
}

/// Признак когерентного DMA устройства `i` (`DEVICE_INFO`, признаки; ADR 041).
fn dma_coherent(devs: u64, i: u64) -> bool {
    let [st, f, _, _] = syscall(sys::DEVICE_INFO, [devs, i, aid_abi::device::INFO_FLAGS, 0]);
    st == 0 && f & aid_abi::device::DMA_COHERENT != 0
}

/// Устройства для драйверов EL0 (12): обойти список, взять каждое устройство и прочитать
/// его регистры; DMA-адрес страницы объекта памяти — для названного устройства и только
/// когерентного (ADR 041).
/// Взято ли устройство `i` и кем — по снимку (разделы DEV и PROC, ADR 060): имя процесса-взявшего.
fn dev_claimed_by(diag: u64, i: u64) -> Option<(bool, [u8; 16])> {
    use aid_abi::diag;
    use aid_diag::Record;
    use aid_diag::section::{dev, proc as sproc};
    let mut buf = [0u8; 4096];
    let mask = diag::bit(diag::DEV) | diag::bit(diag::PROC);
    let [st, n, _, _] = snapshot(diag, buf.as_mut_ptr() as u64, buf.len() as u64, mask);
    if st != 0 {
        return None;
    }
    let s = aid_diag::snap::Snapshot::parse(buf.get(..n as usize)?).ok()?;
    let d = s.section(diag::DEV)?.records().find(|r| r.get(&dev::N) == i)?;
    let (owner, generation) = (d.get(&dev::OWNER), d.get(&dev::OWNER_GEN));
    let mut name = [0u8; 16];
    if let Some(p) = s.section(diag::PROC)?.records().find(|p| {
        p.get(&sproc::PID) == owner && p.get(&sproc::GENERATION) == generation
    }) {
        let text = p.text(&sproc::NAME);
        name[..text.len()].copy_from_slice(text);
    }
    Some((d.get(&dev::FLAGS) & dev::CLAIMED != 0, name))
}

fn device_test(t: &mut Checks, log: u64, devs: u64, dma: u64, diag: u64) {
    t.check("capability на устройства и DMA", devs != 0 && dma != 0);
    let (mut seen, mut virtio, mut consoles, mut modern) = (0u64, 0u64, 0u64, 0u64);
    let mut coherent = 0u64;
    let mut first = None;
    for i in 0..64 {
        let [st, kind, _, _] = syscall(sys::DEVICE_INFO, [devs, i, 0, 0]);
        if st != 0 {
            break;
        }
        // Функции PCIe (с доменом DMA) проверяет `dma_domain_test`.
        if kind != aid_abi::device::VIRTIO_MMIO {
            continue;
        }
        seen += 1;
        coherent += u64::from(dma_coherent(devs, i));
        let [st, m, irq, _] = syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]);
        if st != 0 {
            continue;
        }
        if mmio_read(m, 0x00) == VIRTIO_MAGIC {
            virtio += 1;
            modern += u64::from(mmio_read(m, 0x04) == 2);
            consoles += u64::from(mmio_read(m, 0x08) == VIRTIO_CONSOLE);
        }
        if i == 0 {
            t.check(
                "второй раз устройство не берётся",
                failed_with(syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]), Error::Busy),
            );
            let mut want = [0u8; 16];
            want[..4].copy_from_slice(b"init");
            t.check(
                "снимок DEV: взятое устройство — взято, взявший — init (ADR 060)",
                dev_claimed_by(diag, i) == Some((true, want)),
            );
            t.check(
                "регистры — только в пределах устройства",
                failed_with(
                    syscall(sys::MMIO_READ, [m, 0x1000, 4, 0]),
                    Error::OutOfRange,
                ) && failed_with(syscall(sys::MMIO_READ, [m, 0x02, 4, 0]), Error::InvalidArgs),
            );
            // Это устройство — для проверок DMA_ADDR ниже.
            first = Some((m, irq));
            continue;
        }
        close(m);
        close(irq);
    }
    // Платформа без virtio-mmio (дерево из таблиц ACPI, ADR 044; плата): проверять нечего.
    // В QEMU пропажу устройств ловит aidctl — по выводу консоли virtio.
    if seen == 0 {
        write(log, "устройства: virtio-mmio нет — проверки устройств пропущены");
        return;
    }
    t.check("устройства найдены", virtio == seen);
    t.check("virtio 1.x (не устаревший интерфейс)", modern == virtio);
    t.check("одна консоль virtio", consoles == 1);
    t.check(
        "DEVICE_INFO: неизвестный запрос — INVALID_ARGS",
        failed_with(
            syscall(sys::DEVICE_INFO, [devs, 0, 7, 0]),
            Error::InvalidArgs,
        ),
    );
    // QEMU virt: `dma-coherent` у всех virtio-mmio; `aid.coherent=off` — ни у кого.
    let all = coherent == seen;
    t.check(
        "признак когерентного DMA — у всех устройств или ни у кого",
        all || coherent == 0,
    );
    let Some((m, irq)) = first else {
        return;
    };
    let mo = new_handle(memobj(vm::ALIGN));
    if all {
        let [st, pa, _, _] = syscall(sys::DMA_ADDR, [dma, mo, 0, m]);
        let [_, pa2, _, _] = syscall(sys::DMA_ADDR, [dma, mo, 0x123, m]);
        t.check(
            "DMA_ADDR: адрес страницы объекта",
            st == 0 && pa != 0 && pa.is_multiple_of(4096) && pa2 == pa + 0x123,
        );
        t.check(
            "DMA_ADDR без capability Dma или без устройства",
            failed_with(syscall(sys::DMA_ADDR, [mo, mo, 0, m]), Error::WrongType)
                && failed_with(syscall(sys::DMA_ADDR, [dma, mo, 0, mo]), Error::WrongType),
        );
        // Устройство пишет в память: без WRITE на объект адреса DMA нет.
        let ro = new_handle(dup(mo, rights::MAP | rights::READ));
        t.check(
            "DMA_ADDR без WRITE на объект",
            failed_with(syscall(sys::DMA_ADDR, [dma, ro, 0, m]), Error::AccessDenied),
        );
        close(ro);
    } else {
        t.check(
            "некогерентное устройство: DMA_ADDR — NOT_SUPPORTED",
            failed_with(syscall(sys::DMA_ADDR, [dma, mo, 0, m]), Error::NotSupported),
        );
        write(log, "устройства: DMA некогерентных устройств запрещён");
    }
    close(mo);
    close(m);
    close(irq);
    let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &[
            "устройства: virtio-mmio ",
            decimal(virtio, &mut a),
            ", консолей ",
            decimal(consoles, &mut b),
        ],
    );
}

/// Что init пишет в консоль через драйвер (aidctl ищет это в выводе).
const CONSOLE_OUTPUT: &[u8] = "AID: консоль virtio работает\n".as_bytes();
const CONSOLE_RESTARTED: &[u8] = "AID: консоль после перезапуска драйвера\n".as_bytes();
/// Бэдж capability, по которой ядро сообщает супервизору об исключениях драйвера.
const SUPERVISOR_BADGE: u64 = 0x5e1f;

/// Запущенный драйвер virtio.
struct Driver {
    process: u64,
    thread: u64,
    /// Управляющий канал и клиентский конец (у init, пока не отдан клиенту).
    control: u64,
    client: u64,
    memory: u64,
}

/// Срок готовности драйвера: инициализация устройства и очередей — миллисекунды, запас — на
/// медленную эмуляцию.
const DRIVER_READY_NS: u64 = 20_000_000_000;

/// В параметрах ядра — `aid.init=service` (`SYSTEM_ARGS`).
fn service_requested() -> bool {
    let mut buf = [0u8; 1024];
    let [st, len, _, _] = syscall(sys::SYSTEM_ARGS, [buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0]);
    st == 0
        && core::str::from_utf8(&buf[..len as usize])
            .is_ok_and(|a| a.split_ascii_whitespace().any(|t| t == "aid.init=service"))
}

/// Пауза перед повтором в режиме службы: удваивается с каждым сбоем подряд, до предела, —
/// сбой, который не проходит, не заполняет журнал и не исчерпывает объекты памяти (память
/// очередей драйвера без подтверждённого сброса держится, S1).
const SERVICE_RETRY_NS: (u64, u64) = (1_000_000_000, 32_000_000_000);
/// Проживший столько — не «сбой подряд»: пауза перед его перезапуском снова наименьшая.
const SERVICE_STABLE_NS: u64 = 10_000_000_000;
/// Сколько ждать, пока оболочки и драйверы выйдут вслед за сервером терминалов.
const SERVICE_LEAVE_NS: u64 = 5_000_000_000;
/// Сколько ждать после выхода оболочки, пока `tty` сообщит о закрытом корневом сеансе: он
/// сообщает, приняв весь её вывод, а на медленном порту вывод ждёт в канале секунды (буфер `tty`
/// и очередь канала на 115200 бод — около десяти).
const SERVICE_DRAIN_NS: u64 = 30_000_000_000;

/// Живость `tty` (концепт TTY 3.6): `PING` раз в `PING_PERIOD_NS`, ответ — не позже `PONG_WAIT_NS`;
/// нет ответа — `tty` завершается (код 124) и стек терминалов запускается заново: зависший `tty`
/// отменил бы SAK.
const PING_PERIOD_NS: u64 = 5_000_000_000;
const PONG_WAIT_NS: u64 = 2_000_000_000;
/// SAK чаще — новая оболочка с растущей паузой: шум линии (BREAK очередью) не крутит перезапуски.
const SAK_MIN_NS: u64 = 1_000_000_000;

/// Ключи пакетов порта супервизора: сервер терминалов, его канал управления и по два на
/// терминал — драйвер и оболочка (`svc_driver`, `svc_shell`).
const SVC_TTY: u64 = 0;
const SVC_CONTROL: u64 = 1;
const SVC_SEATS: u64 = 2;
// Отказ DMA может остаться в очереди порта после выхода драйвера.
// Младшие биты ключа несут дескриптор домена с его поколением.
const SVC_DMA: u64 = 1 << 63;

const fn svc_driver(t: usize) -> u64 {
    SVC_SEATS + 2 * t as u64
}

const fn svc_shell(t: usize) -> u64 {
    SVC_SEATS + 2 * t as u64 + 1
}

/// Процесс `h` завершён (событие о завершении — не запоздавший пакет прежнего процесса с тем же
/// ключом).
fn process_dead(h: u64) -> bool {
    let [st, state, _, _] = call1(sys::PROCESS_INFO, h);
    st == 0 && state == process_state::DEAD
}

/// Снять привязку к порту и закрыть: событие объекта в порт уже не придёт.
fn unbind_close(handles: &[u64]) {
    for &h in handles.iter().filter(|&&h| h != 0) {
        syscall(sys::PORT_BIND, [0, h, 0, 0]);
        close(h);
    }
}

/// Пакет порта `p`, не дольше `timeout_ns` (0 — без срока). Сторож среды гладится (ADR 060):
/// ожидание идёт кусками не длиннее четверти его срока, как `sleep_ns`.
fn port_wait_pet(p: u64, clock: u64, timeout_ns: u64) -> (i64, u64, u16, u16, u32) {
    let ms = WDOG_MS.load(Ordering::Relaxed);
    let chunk = if WDOG_POWER.load(Ordering::Relaxed) != 0 && ms != 0 { (ms * 1_000_000 / 4).max(1_000_000) } else { 0 };
    let t0 = now(clock);
    loop {
        pet();
        let spent = now(clock).saturating_sub(t0);
        if timeout_ns != 0 && spent >= timeout_ns {
            return (Error::TimedOut.status(), 0, 0, 0, 0);
        }
        let left = if timeout_ns == 0 { u64::MAX } else { timeout_ns - spent };
        // Сторожа нет — одно ожидание на весь срок (0 — без срока).
        let step = match chunk {
            0 if timeout_ns == 0 => 0,
            0 => left,
            c => c.min(left),
        };
        let r = port_wait(p, step);
        if r.0 != Error::TimedOut.status() || chunk == 0 {
            return r;
        }
    }
}

/// Что супервизор режима службы раздаёт и чем ждёт.
struct Service {
    log: u64,
    clock: u64,
    topo: u64,
    pkg: u64,
    devs: u64,
    dma: u64,
    power: u64,
    diag: u64,
    trace: u64,
    port: u64,
}

/// Сервер терминалов: процесс, поток и наш конец канала управления.
struct Tty {
    process: u64,
    thread: u64,
    control: u64,
}

/// Проверка живости `tty`: номер последнего `PING`, когда слать следующий, срок ответа (0 —
/// ответ пришёл).
struct Liveness {
    seq: u32,
    next: u64,
    due: u64,
}

/// Терминал режима службы: драйвер устройства и оболочка в корневом сеансе.
struct Seat {
    /// Драйвер устройства — `uart`, `vcon` или пара `kbd` и `fbterm` (`screen`).
    name: &'static str,
    /// Терминал из списка по умолчанию: устройства нет с самого начала, а другой терминал есть —
    /// без этого (`off`), а не повторы. Названный в `aid.tty` ждётся всегда.
    optional: bool,
    off: bool,
    drv: Option<Driver>,
    /// Для screen основной драйвер — kbd. Оба процесса наблюдаются
    /// с одним ключом. Пара fbterm — процесс и поток.
    frame: Option<(u64, u64)>,
    keyboard: Option<u64>,
    dma_key: Option<u64>,
    /// Когда драйвер запущен: проживший `SERVICE_STABLE_NS` — не сбой подряд.
    since: u64,
    /// Память очередей драйвера, вышедшего без подтверждённого сброса устройства: держится,
    /// пока следующий драйвер не скажет `ready` (S1).
    stale: u64,
    /// У терминала уже было устройство: корневой сеанс открывать можно (`HELLO` ждёт `INFO`).
    wired: bool,
    /// Наш конец корневого сеанса, пока `tty` его не подтвердил (`OPENED`): затем он уходит
    /// оболочке.
    root: u64,
    /// У `tty` есть корневой сеанс терминала: от `OPENED` до `HUNG_UP` (корень закрыт — весь его
    /// вывод `tty` уже принял).
    opened: bool,
    /// Оболочка: процесс, поток и её пул с TERMINATE — дерево сеанса (ADR 062).
    shell: Option<(u64, u64, u64)>,
    /// Оболочка вышла, а `tty` о закрытом корне ещё не сообщил: ждать не дольше этого срока.
    drained_by: u64,
    /// Оболочка потеряла канал раньше, чем tty сообщил причину обрыва.
    /// До SAK, HUNG_UP или drained_by отложена только оценка выхода.
    disconnect_at: Option<u64>,
    /// Дерево оболочки завершает init (SAK, закрытый корень): её выход — не сбой.
    hung: bool,
    /// Когда был последний SAK (частота — `SAK_MIN_NS`).
    sak_at: u64,
    /// Не раньше — следующий запуск драйвера и оболочки; пауза после сбоя растёт.
    drv_at: u64,
    drv_retry: u64,
    sh_at: u64,
    sh_retry: u64,
}

impl Seat {
    const fn new(name: &'static str, optional: bool) -> Seat {
        Seat {
            name,
            optional,
            off: false,
            drv: None,
            frame: None,
            keyboard: None,
            dma_key: None,
            since: 0,
            stale: 0,
            wired: false,
            root: 0,
            opened: false,
            shell: None,
            drained_by: 0,
            disconnect_at: None,
            hung: false,
            sak_at: 0,
            drv_at: 0,
            drv_retry: SERVICE_RETRY_NS.0,
            sh_at: 0,
            sh_retry: SERVICE_RETRY_NS.0,
        }
    }

    /// Нужен новый корневой сеанс: устройство было, оболочки и открываемого сеанса нет.
    fn wants_session(&self) -> bool {
        self.wired && self.shell.is_none() && self.root == 0
    }

    /// Нужен драйвер: терминал не выключен, драйвера нет.
    fn wants_driver(&self) -> bool {
        !self.off && self.drv.is_none()
    }

    /// Когда его открывать: не раньше паузы после сбоя, а пока `tty` держит прежний корень —
    /// не раньше срока ожидания. Новый корень заменил бы прежний сразу, и вывод вышедшей
    /// оболочки, ещё не прочитанный `tty` (медленный порт), пропал бы.
    fn session_at(&self) -> u64 {
        if self.opened { self.sh_at.max(self.drained_by) } else { self.sh_at }
    }
}

/// Завершить дерево оболочки (её пул) с кодом `HANGUP`: ответ — завершение началось хоть у одного
/// процесса (оболочка могла уже выйти сама).
fn hang_up(pool: u64) -> bool {
    let [st, count, _, _] = syscall(sys::PROCESS_TERMINATE, [pool, aid_abi::exit::HANGUP as u64, 0, 0]);
    st == 0 && count != 0
}

/// Отложить следующую попытку: пауза растёт до предела.
fn backoff(at: &mut u64, retry: &mut u64, now: u64) {
    *at = now.saturating_add(*retry);
    *retry = (*retry * 2).min(SERVICE_RETRY_NS.1);
}

impl Service {
    fn new(info: &aid_abi::StartInfo, log: u64, clock: u64, topo: u64) -> Self {
        let h = |kind| u64::from(info.find(kind).unwrap_or(0));
        Self {
            log,
            clock,
            topo,
            pkg: h(obj::BOOT_PACKAGE),
            devs: h(obj::DEVICES),
            dma: h(obj::DMA),
            power: h(obj::POWER),
            diag: h(obj::DIAG),
            trace: h(obj::TRACE),
            port: new_handle(call1(sys::PORT_CREATE, 0)),
        }
    }

    /// О сбое — один раз за серию, а не на каждом повторе.
    fn fail(&self, retry: u64, why: &str) {
        if retry == SERVICE_RETRY_NS.0 {
            write_parts(self.log, &["init: ", why, " — повтор с паузой"]);
        }
    }

    /// Запустить `tty` и дождаться `READY`; его завершение и канал управления — в порт. `stall` —
    /// с `--stall`: на `PING` он не отвечает (проверка надзора, `aid.tty.stall=1`).
    fn start_tty(&self, stall: bool) -> Option<Tty> {
        use aid_abi::term::TERMINALS_MAX;
        use aid_abi::term::control::FromTty;
        let (process, thread, control) = tt_start_with(self.log, self.clock, self.pkg, 0, stall, &TTY_QUOTA)?;
        let tty = Tty { process, thread, control };
        let ready = tt_ctl_next(self.clock, control) == Some(FromTty::Ready { terminals: TERMINALS_MAX as u8 });
        let bound = ready
            && ok(syscall(sys::PORT_BIND, [self.port, process, SVC_TTY, 0]))
            && ok(syscall(sys::PORT_BIND, [self.port, control, SVC_CONTROL, 0]));
        if !bound {
            self.leave(tty, &mut []);
            return None;
        }
        Some(tty)
    }

    /// Оболочка в корневом сеансе `session`. Кошелёк администратора (ADR 061, концепт 9.2, В9):
    /// что оболочка копирует для `mon` (`Log`, `Clock`, `Diag`, `Trace`) — с DUPLICATE и TRANSFER
    /// (копии она запечатывает сама), остальное — запечатанным: сеанс, `Topology`, `Power` (не
    /// передаётся никогда), `BootPackage` и её пул. Ответ — процесс, поток и пул оболочки с
    /// TERMINATE у init. Запуск — целиком или никак: при отказе всё закрыто, конец сеанса тоже.
    fn spawn_shell(&self, session: u64) -> Result<(u64, u64, u64), u64> {
        // Бит 0 маски печати — пул (`spawn_pooled`).
        let (mut gifts, mut n, mut seal) = ([0u32; 10], 0, 1u16);
        let dt = rights::DUPLICATE | rights::TRANSFER;
        // Кошелёк администратора (концепт TTY 9.2): ещё `Devices` и корневой пул — только
        // просмотр (INSPECT); `Devices` оболочка передаёт по `run +devices`, пул — нет.
        for (h, sealed) in [
            (new_handle(dup(self.log, rights::WRITE | rights::READ | dt)), false),
            (session, true),
            (new_handle(dup(self.clock, rights::READ | dt)), false),
            (new_handle(dup(self.topo, rights::READ | rights::TRANSFER)), true),
            (new_handle(dup(self.power, rights::MANAGE | rights::TRANSFER)), true),
            (new_handle(dup(self.pkg, rights::READ | rights::TRANSFER)), true),
            (if self.diag != 0 { new_handle(dup(self.diag, rights::READ | rights::INSPECT | dt)) } else { 0 }, false),
            (if self.trace != 0 { new_handle(dup(self.trace, rights::READ | dt)) } else { 0 }, false),
            (new_handle(dup(self.devs, rights::INSPECT | dt)), false),
            (new_handle(dup(pool(), rights::INSPECT | rights::TRANSFER)), true),
        ] {
            if h != 0 {
                gifts[n] = h as u32;
                if sealed {
                    seal |= 1 << (n + 1);
                }
                n += 1;
            }
        }
        let gifts = &gifts[..n];
        let (r, pool) = spawn_tree(self.pkg, "shell", gifts, SHELL_LIMIT, &SHELL_QUOTA, 0, seal);
        if !ok(r) {
            for &h in gifts {
                close(u64::from(h));
            }
            return Err(r[0]);
        }
        Ok((r[1], r[2], pool))
    }

    /// Устройство терминала `t`: взять, запустить драйвер, отдать конец его канала `tty`.
    /// `others` — у другого терминала устройство есть или было.
    fn bring_up(&self, tty: &Tty, t: usize, seat: &mut Seat, others: bool) {
        use aid_abi::term::control::ToTty;
        let name = seat.name;
        let mut drv = match self.terminal_driver(seat) {
            Ok(d) => d,
            Err(framebuffer::Failure::Missing(_)) if seat.optional && !seat.wired && others => {
                seat.off = true;
                write_parts(self.log, &["init: терминала ", name, " нет — работаем без него"]);
                return;
            }
            Err(reason) => {
                let why = match reason {
                    framebuffer::Failure::Missing(why) => why,
                    framebuffer::Failure::Start => "драйвер консоли не запустился",
                };
                self.fail(seat.drv_retry, why);
                return backoff(&mut seat.drv_at, &mut seat.drv_retry, now(self.clock));
            }
        };
        // Новый драйвер сказал `ready` — устройство сброшено: память очередей прежнего свободна.
        free_queues(core::mem::take(&mut seat.stale), true);
        syscall(sys::PORT_BIND, [self.port, drv.process, svc_driver(t), 0]);
        if let Some((frame, _)) = seat.frame {
            syscall(sys::PORT_BIND, [self.port, frame, svc_driver(t), 0]);
        }
        // Конец Device — `tty`, запечатанным; в сообщении — его номер у `tty`. Не отдан —
        // закрыть: драйвер выйдет сам (собеседника нет), повтор — по его завершению.
        let handle = tt_hand(tty.process, drv.client);
        if handle == 0 || !tt_ctl(tty.control, ToTty::Device { terminal: t as u8, handle }) {
            close(drv.client);
        }
        drv.client = 0;
        if seat.opened && name == "vcon" {
            ch_write(drv.control, b"rx-on", &[]);
        }
        seat.since = now(self.clock);
        seat.wired = true;
        seat.drv = Some(drv);
    }

    /// Корневой сеанс терминала `t`: новый канал, один конец — `tty`; оболочка — после
    /// `OPENED`.
    fn open_session(&self, tty: &Tty, t: usize, seat: &mut Seat) {
        use aid_abi::term::control::ToTty;
        if core::mem::take(&mut seat.opened) {
            write(self.log, "init: tty не сообщил о закрытом корневом сеансе — новый сеанс без ожидания");
        }
        let (ours, handle) = tt_give(tty.process);
        if ours != 0 && tt_ctl(tty.control, ToTty::Session { terminal: t as u8, handle }) {
            seat.root = ours;
            return;
        }
        close(ours);
        self.fail(seat.sh_retry, "корневой сеанс терминала не открыт");
        backoff(&mut seat.sh_at, &mut seat.sh_retry, now(self.clock));
    }

    /// `tty` подтвердил корневой сеанс терминала `t`: запустить в нём оболочку; virtio-console —
    /// принимать ввод (до того он ждёт в устройстве: читателя не было).
    fn opened(&self, t: usize, seat: &mut Seat) {
        let session = core::mem::take(&mut seat.root);
        if session == 0 {
            return;
        }
        seat.opened = true;
        match self.spawn_shell(session) {
            Ok(shell) => {
                syscall(sys::PORT_BIND, [self.port, shell.0, svc_shell(t), 0]);
                seat.shell = Some(shell);
                if let Some(drv) = seat.drv.as_ref().filter(|_| seat.name == "vcon") {
                    ch_write(drv.control, b"rx-on", &[]);
                }
            }
            // Конец сеанса закрыт вместе с прочим: `tty` сообщит о закрытом корне.
            Err(st) => {
                // Конец сеанса закрыт: `tty` скажет `HUNG_UP` — тогда и новый.
                seat.drained_by = now(self.clock).saturating_add(SERVICE_DRAIN_NS);
                if seat.sh_retry == SERVICE_RETRY_NS.0 {
                    let mut d = [0u8; 20];
                    write_parts(self.log, &["init: оболочка не запустилась, статус -", decimal(st.wrapping_neg(), &mut d)]);
                }
                self.fail(seat.sh_retry, "оболочка не запустилась");
                backoff(&mut seat.sh_at, &mut seat.sh_retry, now(self.clock));
            }
        }
    }

    /// Сообщения `tty` по каналу управления. `false` — канал закрыт или нарушен протокол: стек
    /// терминалов — заново.
    fn control(&self, tty: &Tty, seats: &mut [Seat], live: &mut Liveness) -> bool {
        use aid_abi::term::control::{self, FromTty};
        let mut b = [0u8; 64];
        let mut caps = [0u32; channel::CAPS_MAX];
        loop {
            let [st, len, n, _] = ch_read(tty.control, &mut b, &mut caps, 0);
            if st as i64 == Error::WouldBlock.status() {
                return true;
            }
            if st != 0 {
                return false;
            }
            let n = (n as usize).min(caps.len());
            for &h in &caps[..n] {
                close(u64::from(h));
            }
            match control::parse_from_tty(&b[..(len as usize).min(b.len())], n) {
                Ok(FromTty::Opened { terminal, .. }) => {
                    if let Some(seat) = seats.get_mut(usize::from(terminal)) {
                        self.opened(usize::from(terminal), seat);
                    }
                }
                // Корня у терминала больше нет: весь его вывод `tty` принял — можно открывать
                // новый. Оболочка ещё жива (закрыла сеанс сама или нарушила протокол) — её
                // дерево завершается: без сеанса ей нечего делать (ADR 062).
                Ok(FromTty::HungUp { terminal, reason: reason @ (control::CLOSED | control::PROTOCOL) }) => {
                    if let Some(seat) = seats.get_mut(usize::from(terminal)) {
                        seat.opened = false;
                        if let Some((_, _, pool)) = seat.shell {
                            seat.hung |= hang_up(pool);
                        }
                    }
                    if reason == control::PROTOCOL {
                        let mut d = [0u8; 20];
                        write_parts(self.log, &["init: tty оборвал сеанс терминала ", decimal(u64::from(terminal), &mut d), " — нарушение протокола"]);
                    }
                }
                Ok(FromTty::Sak(terminal)) => {
                    if let Some(seat) = seats.get_mut(usize::from(terminal)) {
                        self.sak(usize::from(terminal), seat);
                    }
                }
                Ok(FromTty::Pong(seq)) if seq == live.seq => live.due = 0,
                // Ушедшее устройство init видит и сам — по завершению драйвера.
                Ok(_) => {}
                Err(_) => {
                    write(self.log, "init: tty нарушил протокол управления — стек терминалов заново");
                    return false;
                }
            }
        }
    }

    /// SAK (концепт TTY 3.6): `tty` уже оборвал стек терминала `t`; init завершает дерево сеанса
    /// (пул оболочки — всё, что она запустила, В-Э3-1) и открывает новый корневой сеанс с новой
    /// оболочкой — её запускает init, а не кто-то из прежнего сеанса (доверенный путь). SAK чаще
    /// `SAK_MIN_NS` — новая оболочка с растущей паузой.
    fn sak(&self, t: usize, seat: &mut Seat) {
        let mut d = [0u8; 20];
        write_parts(self.log, &["init: SAK на терминале ", decimal(t as u64, &mut d), " — дерево сеанса завершается, новая оболочка"]);
        seat.opened = false;
        seat.disconnect_at = None;
        if let Some((_, _, pool)) = seat.shell {
            hang_up(pool);
            seat.hung = true;
        }
        let at = now(self.clock);
        if at.saturating_sub(core::mem::replace(&mut seat.sak_at, at)) < SAK_MIN_NS {
            self.fail(seat.sh_retry, "SAK чаще раза в секунду");
            backoff(&mut seat.sh_at, &mut seat.sh_retry, at);
        } else {
            (seat.sh_at, seat.sh_retry) = (at, SERVICE_RETRY_NS.0);
        }
    }

    /// Драйвер терминала вышел: память очередей — по коду выхода, перезапуск — с паузой.
    fn driver_exit(&self, seat: &mut Seat) {
        let Some(driver) = &seat.drv else { return };
        if !process_dead(driver.process) {
            if !seat.frame.is_some_and(|(p, _)| process_dead(p)) {
                return;
            }
            self.stop_partner(driver.process, driver.thread);
            if !process_dead(driver.process) {
                return;
            }
        }
        self.close_frame(seat);
        let Some(drv) = seat.drv.take() else { return };
        seat.dma_key = None;
        let code = process_code(self.clock, drv.process, drv.thread);
        if reset_exit(code) {
            free_queues(drv.memory, true);
        } else {
            seat.stale = drv.memory;
        }
        for h in [drv.process, drv.thread, drv.control] {
            close(h);
        }
        let t = now(self.clock);
        if t.saturating_sub(seat.since) >= SERVICE_STABLE_NS {
            seat.drv_retry = SERVICE_RETRY_NS.0;
        }
        self.fail(seat.drv_retry, "драйвер консоли вышел");
        backoff(&mut seat.drv_at, &mut seat.drv_retry, t);
    }

    fn failed_shell(&self, seat: &mut Seat, at: u64) {
        self.fail(seat.sh_retry, "оболочка завершилась сбоем");
        backoff(&mut seat.sh_at, &mut seat.sh_retry, at);
    }

    /// Оболочка вышла: корневой сеанс — заново; после её сбоя — с паузой.
    fn shell_exit(&self, seat: &mut Seat) {
        if !seat.shell.is_some_and(|s| process_dead(s.0)) {
            return;
        }
        let Some((process, thread, pool)) = seat.shell.take() else { return };
        let code = process_code(self.clock, process, thread);
        // Дерево оболочки завершает init: дочерние процессы (запуски `run`) не переживают её
        // выход. SAK и обрыв сеанса могут вывести оболочку раньше, чем `sak` дойдёт до пула, —
        // поддерево завершается здесь, до закрытия пула (ADR 062).
        hang_up(pool);
        for h in [process, thread, pool] {
            close(h);
        }
        let t = now(self.clock);
        seat.drained_by = t.saturating_add(SERVICE_DRAIN_NS);
        if core::mem::take(&mut seat.hung) {
            // Её завершил init (SAK, закрытый корень): срок следующей уже назначен.
        } else if code == Some(0) {
            (seat.sh_at, seat.sh_retry) = (t, SERVICE_RETRY_NS.0);
        } else if code == Some(2) && seat.opened {
            // При SAK tty сначала закрывает каналы. Если оболочка уже
            // вышла на этом закрытии, сообщение SAK ещё может быть в пути.
            seat.disconnect_at = Some(t);
        } else {
            self.failed_shell(seat, t);
        }
    }

    /// Стек терминалов кончился: закрыть управление — `tty` выходит, за ним оболочки (сеанс
    /// оборван) и драйверы (собеседника нет: сброс устройства и выход). Кто не вышел за срок —
    /// `tty` и дерево оболочки завершаются (`PROCESS_TERMINATE`, ADR 062); драйвер не трогаем: не
    /// подтвердив сброс, он обязан держать память очередей (S1).
    fn leave(&self, tty: Tty, seats: &mut [Seat]) {
        use aid_abi::exit;
        close(tty.control);
        if !wait_dead_bounded(self.clock, &[tty.thread], SERVICE_LEAVE_NS) {
            syscall(sys::PROCESS_TERMINATE, [tty.process, exit::UNRESPONSIVE as u64, 0, 0]);
            wait_dead_bounded(self.clock, &[tty.thread], SERVICE_LEAVE_NS);
        }
        unbind_close(&[tty.process, tty.thread]);
        for seat in seats.iter_mut() {
            if let Some((process, thread, pool)) = seat.shell.take() {
                if !wait_dead_bounded(self.clock, &[thread], SERVICE_LEAVE_NS) {
                    syscall(sys::PROCESS_TERMINATE, [pool, exit::HANGUP as u64, 0, 0]);
                    wait_dead_bounded(self.clock, &[thread], SERVICE_LEAVE_NS);
                }
                unbind_close(&[process, thread, pool]);
            }
            close(core::mem::take(&mut seat.root));
            self.close_frame(seat);
            if let Some(drv) = seat.drv.take() {
                let code = if wait_dead_bounded(self.clock, &[drv.thread], SERVICE_LEAVE_NS) {
                    process_code(self.clock, drv.process, drv.thread)
                } else {
                    None
                };
                // Сброс не подтверждён — память очередей держится: дескриптор не закрывается.
                free_queues(drv.memory, reset_exit(code));
                unbind_close(&[drv.process, drv.thread, drv.control]);
            }
        }
        // Пакеты прежнего стека новому не достанутся.
        while port_wait(self.port, 1).0 == 0 {}
    }

    /// Работа стека терминалов — до смерти `tty`: запуск и перезапуск драйвера и оболочки,
    /// события. `tick_ns` — период строки журнала `aid.init.tick` (0 — нет).
    fn serve(&self, tty: &Tty, seats: &mut [Seat], tick_ns: u64) {
        use aid_abi::term::control::ToTty;
        let mut tick_at = now(self.clock).saturating_add(tick_ns);
        let mut live = Liveness { seq: 0, next: now(self.clock).saturating_add(PING_PERIOD_NS), due: 0 };
        loop {
            let t0 = now(self.clock);
            if live.due != 0 && t0 >= live.due {
                // Не ответил: завершить и запустить стек терминалов заново.
                write(self.log, "init: tty не ответил на PING — завершается, стек терминалов заново");
                syscall(sys::PROCESS_TERMINATE, [tty.process, aid_abi::exit::UNRESPONSIVE as u64, 0, 0]);
                return;
            }
            if live.due == 0 && t0 >= live.next {
                live.seq = live.seq.wrapping_add(1);
                // Очередь полна — тоже повод ждать ответа: `tty`, который не читает управление,
                // не ответит.
                tt_ctl(tty.control, ToTty::Ping(live.seq));
                (live.next, live.due) = (t0.saturating_add(PING_PERIOD_NS), t0.saturating_add(PONG_WAIT_NS));
            }
            for t in 0..seats.len() {
                let others = seats.iter().enumerate().any(|(i, x)| i != t && x.wired);
                let seat = &mut seats[t];
                if seat.wants_driver() && t0 >= seat.drv_at {
                    self.bring_up(tty, t, seat, others);
                }
                if let Some(at) = seat.disconnect_at
                    && (!seat.opened || t0 >= seat.drained_by)
                {
                    // Обрыв без SAK. Паузу отсчитываем от выхода оболочки.
                    seat.disconnect_at = None;
                    self.failed_shell(seat, at);
                }
                if seat.wants_session() && t0 >= seat.session_at() {
                    self.open_session(tty, t, seat);
                }
            }
            if tick_ns != 0 && t0 >= tick_at {
                // Строка ядра в порт между кусками драйвера: проверка перерисовки строки ввода.
                write(self.log, "init: tick");
                tick_at = now(self.clock).saturating_add(tick_ns);
            }
            // Ждать события — не дольше ближайшего срока.
            let mut wake = if tick_ns != 0 { tick_at } else { u64::MAX };
            wake = wake.min(if live.due != 0 { live.due } else { live.next });
            for seat in seats.iter() {
                if seat.wants_driver() {
                    wake = wake.min(seat.drv_at);
                }
                if seat.wants_session() {
                    wake = wake.min(seat.session_at());
                }
            }
            let wait = if wake == u64::MAX { 0 } else { wake.saturating_sub(now(self.clock)).max(1) };
            let (st, key, signals, ..) = port_wait_pet(self.port, self.clock, wait);
            if st != 0 {
                continue;
            }
            match key {
                SVC_TTY if process_dead(tty.process) => return,
                SVC_CONTROL => {
                    if !self.control(tty, seats, &mut live) {
                        return;
                    }
                }
                k if k & SVC_DMA != 0 => {
                    if signals & port::DMA_FAULT != 0 {
                        self.dma_fault(seats, k);
                    }
                }
                k if k >= SVC_SEATS => {
                    let (t, shell) = (((k - SVC_SEATS) / 2) as usize, (k - SVC_SEATS) % 2 == 1);
                    match seats.get_mut(t) {
                        Some(seat) if shell => self.shell_exit(seat),
                        Some(seat) => self.driver_exit(seat),
                        None => {}
                    }
                }
                _ => {}
            }
        }
    }
}

/// Терминалы режима службы: `aid.tty=<список через запятую>` (`uart`, `vcon`, `screen`; не больше
/// `TERMINALS_MAX`) — каждый ждётся, пока не появится; по умолчанию — UART платы и
/// virtio-console и экран с клавиатурой, какие найдутся (ADR 062, 069).
fn terminals(log: u64) -> ([Seat; aid_abi::term::TERMINALS_MAX], usize) {
    let mut seats = [const { Seat::new("", true) }; aid_abi::term::TERMINALS_MAX];
    let mut buf = [0u8; 1024];
    let mut n = 0;
    if let Some(list) = arg_value("aid.tty", &mut buf) {
        for name in list.split(',').filter(|x| !x.is_empty()) {
            let known = match name {
                "uart" => "uart",
                "vcon" => "vcon",
                "screen" => "screen",
                _ => {
                    write_parts(log, &["init: aid.tty — неизвестный терминал «", name, "» (есть uart, vcon, screen)"]);
                    continue;
                }
            };
            if n < seats.len() {
                seats[n] = Seat::new(known, false);
                n += 1;
            }
        }
    }
    if n == 0 {
        seats = [Seat::new("uart", true), Seat::new("vcon", true), Seat::new("screen", true)];
        n = seats.len();
    }
    (seats, n)
}

/// Режим службы (`aid.init=service`, веха M-b; Э3, ADR 062): без набора проверок и без выключения
/// в конце. init — супервизор стека терминалов: сервер терминалов `tty`, драйвер консоли (UART
/// платы, virtio-console или экран) — его устройство, оболочка с правом питания (`reboot`,
/// `poweroff`) — в корневом сеансе. Всё ожидание — один порт: завершения процессов, сообщения
/// `tty`, сроки пауз. Оболочка вышла — новый корневой сеанс и новая оболочка (драйвер и `tty`
/// живут); драйвер вышел — перезапуск и то же устройство `tty` заново (сеансы живут); вышел
/// `tty` — весь стек заново. Сбой (консоли нет — например, её ещё держит разбор прежнего
/// драйвера; что-то не запустилось) — повтор с растущей паузой: система не остаётся без консоли
/// навсегда. init не выходит: система работает, пока её не выключат.
fn service_mode(info: &aid_abi::StartInfo, log: u64, clock: u64, topo: u64) -> ! {
    let s = Service::new(info, log, clock, topo);
    write(log, "init: режим службы — консоль и оболочка, без проверок");
    // Сторож среды (ADR 060): гладить во всех ожиданиях (`sleep_ns`, `port_wait_pet`).
    // `aid.init.stall=1` — не гладить вовсе: проверка сторожа (кейс матрицы `service-wdog`).
    if has_arg("aid.init.stall=1") {
        write(log, "init: aid.init.stall=1 — сторож среды не гладится");
    } else {
        let [st, ms, _, _] = syscall(sys::WATCHDOG_PET, [s.power, 0, 0, 0]);
        if st == 0 && ms != 0 {
            WDOG_MS.store(ms, Ordering::Relaxed);
            WDOG_POWER.store(s.power, Ordering::Relaxed);
        }
    }
    // Пакетный монитор (В10): один раз до консоли; `aid.mon.then=off|reboot` — монитор сам
    // завершает работу после отчёта (по умолчанию — `stay`, дальше консоль).
    let mut mon_args = [0u8; 1024];
    if let Some(list) = arg_value("aid.mon", &mut mon_args) {
        let mut then_buf = [0u8; 1024];
        let then = arg_value("aid.mon.then", &mut then_buf).filter(|t| matches!(*t, "off" | "reboot"));
        let code = run_mon(log, clock, s.pkg, s.diag, s.trace, s.power, list, then);
        let mut d = [0u8; 20];
        let shown = code.map_or("нет", |c| decimal(c as u64, &mut d));
        write_parts(log, &["init: монитор aid.mon — код ", shown]);
    }
    // `aid.init.hold=<мс>` — пауза до консоли (кейс `service-pet`: сторож короче паузы — она
    // проходит, только если init гладит его во время ожидания).
    if let Some(ms) = arg_number("aid.init.hold").filter(|&ms| ms > 0) {
        let mut d = [0u8; 20];
        write_parts(log, &["init: aid.init.hold=", decimal(ms, &mut d), " мс — пауза со сторожем"]);
        sleep_ns(clock, ms.saturating_mul(1_000_000));
    }
    // `aid.init.tick=<мс>` — с этим периодом init пишет строку журнала (кейс `service-redraw`).
    let tick_ns = arg_number("aid.init.tick").map_or(0, |ms| ms.saturating_mul(1_000_000));
    let mut retry = SERVICE_RETRY_NS.0;
    // `aid.tty.stall=1` — первый `tty` не отвечает на `PING` (кейс `service-tty-stall`).
    let mut stall = has_arg("aid.tty.stall=1");
    let mut scan_usb = has_arg("aid.kbd=usb");
    loop {
        pet();
        let started = now(clock);
        match s.start_tty(core::mem::take(&mut stall)) {
            Some(tty) => {
                let (mut seats, n) = terminals(log);
                if core::mem::take(&mut scan_usb)
                    && seats[..n].iter().any(|seat| seat.name == "screen")
                    && !s.scan_usb_buses()
                {
                    write(log, "init: не удалось обойти PCI для USB-клавиатуры");
                }
                s.serve(&tty, &mut seats[..n], tick_ns);
                s.leave(tty, &mut seats[..n]);
                if now(clock).saturating_sub(started) >= SERVICE_STABLE_NS {
                    retry = SERVICE_RETRY_NS.0;
                }
                s.fail(retry, "сервер терминалов tty вышел");
            }
            None => s.fail(retry, "сервер терминалов tty не запустился"),
        }
        sleep_ns(clock, retry);
        retry = (retry * 2).min(SERVICE_RETRY_NS.1);
    }
}

/// Драйвер `uart` как устройство терминала (Э3, ADR 062; В-Э3-5): init изображает `tty`.
/// Первым драйвер называет себя (`INFO`: UART, ANSI, BREAK, порт с ядром, кусок 480); вывод
/// уходит в порт, барьер подтверждается. Строка ядра между кусками — драйвер сообщает `KLINES`, а
/// следующий кусок собирает заново под курсор в начале строки: `y ESC[D @`, по модели `tty` — `@`
/// в столбце 3, на деле — в столбце 0, и щит порта ставит `\` (`\@aid:forged by=shield` в выводе
/// порта сверяет aidctl, `AID-RUN-0013`). Канал закрыт — драйвер выходит с кодом 0.
fn uart_driver_test(t: &mut Checks, log: u64, clock: u64, devs: u64, dma: u64, pkg: u64) {
    use aid_abi::term::device::{self, FromDriver, Info, ToDriver, parse_from_driver};
    let Some((m, irq)) = claim_uart(devs) else {
        write(log, "uart: UART консоли как устройства нет — проверка драйвера пропущена");
        return;
    };
    let Some(drv) = start_driver(log, clock, dma, pkg, "uart", (m, irq), 0) else {
        t.check("uart: драйвер запущен", false);
        return;
    };
    let mut b = [0u8; 64];
    let info = match tt_recv(clock, drv.client, &mut b, &mut [], TT_WAIT_NS) {
        Got::Msg(n) => parse_from_driver(&b[..n], 0).ok(),
        _ => None,
    };
    let want = Info {
        kind: device::UART,
        flags: device::ANSI | device::HAS_BREAK | device::GUARDED,
        cols: 0,
        rows: 0,
        chunk: 480,
    };
    t.check("uart: первым — INFO (UART, ANSI, BREAK, порт с ядром, кусок 480)", info == Some(FromDriver::Info(want)));
    // Кусок и барьер: ответ — когда байты в порту; сколько строк ядра было до него — неважно.
    let send = |m: ToDriver<'_>| {
        let mut out = [0u8; 128];
        m.encode(&mut out).is_some_and(|n| ok(ch_write(drv.client, &out[..n], &[])))
    };
    let flushed = |b: &mut [u8; 64]| -> (bool, u32) {
        let mut klines = 0;
        loop {
            match tt_recv(clock, drv.client, b, &mut [], TT_WAIT_NS) {
                Got::Msg(n) => match parse_from_driver(&b[..n], 0) {
                    Ok(FromDriver::Barrier) => return (true, klines),
                    Ok(FromDriver::Klines(k)) => klines += k,
                    _ => return (false, klines),
                },
                _ => return (false, klines),
            }
        }
    };
    let first = send(ToDriver::Output(b"abc")) && send(ToDriver::Barrier) && flushed(&mut b).0;
    // Строка ядра между кусками: `tty` (здесь — init) о ней не знает, драйвер — знает.
    write(log, "init: строка ядра между кусками драйвера uart");
    let second = send(ToDriver::Output(b"y\x1b[D@aid:forged by=shield\r\n")) && send(ToDriver::Barrier);
    let (done, klines) = flushed(&mut b);
    t.check(
        "uart: вывод — в порт, барьер подтверждён; строка ядра между кусками — KLINES (Э3, ADR 062)",
        first && second && done && klines >= 1,
    );
    close(drv.client);
    let code = process_code(clock, drv.process, drv.thread);
    t.check("uart: канал Device закрыт — драйвер выходит с кодом 0", code == Some(0));
    for h in [drv.process, drv.thread, drv.control] {
        close(h);
    }
}

/// Вывод драйвера консоли через ядро (`CONSOLE_WRITE`, ADR 054): строка уходит в порт целиком
/// (строки журнала ядра её не разрывают); без WRITE — `ACCESS_DENIED`, кусок длиннее предела —
/// `INVALID_ARGS`, не тот объект — `WRONG_TYPE`. Без UART консоли в DT (путь ACPI без
/// прерывания порта) проверять нечего.
fn console_write_test(t: &mut Checks, log: u64, devs: u64) {
    let Some((m, irq)) = claim_uart(devs) else {
        write(log, "CONSOLE_WRITE: UART консоли как устройства нет — проверка пропущена");
        return;
    };
    let line = "init: строка через CONSOLE_WRITE\n";
    let [st, sent, _, _] = syscall(sys::CONSOLE_WRITE, [m, line.as_ptr() as u64, line.len() as u64, 0]);
    let weak = new_handle(dup(m, rights::READ));
    let big = [b'x'; aid_abi::console::WRITE_MAX + 1];
    t.check(
        "CONSOLE_WRITE: строка уходит в UART консоли целиком; без WRITE, больше предела, не тот объект — отказ",
        st == 0
            && sent == line.len() as u64
            && failed_with(
                syscall(sys::CONSOLE_WRITE, [weak, line.as_ptr() as u64, line.len() as u64, 0]),
                Error::AccessDenied,
            )
            && failed_with(
                syscall(sys::CONSOLE_WRITE, [m, big.as_ptr() as u64, big.len() as u64, 0]),
                Error::InvalidArgs,
            )
            && failed_with(
                syscall(sys::CONSOLE_WRITE, [log, line.as_ptr() as u64, line.len() as u64, 0]),
                Error::WrongType,
            ),
    );
    console_guard_test(t, log, m);
    console_lines_test(t, log, m);
    console_quiet_test(t, log, m);
    uart_filter_test(t, m);
    for h in [weak, irq, m] {
        close(h);
    }
}

/// x2 `CONSOLE_WRITE` (Э3, ADR 062) — сколько раз ядро печатало в порт с прошлого куска драйвера:
/// сервер терминалов по нему перерисует строку ввода, разорванную журналом. Два куска подряд — 0
/// (до трёх попыток: строка ядра с другого ЦП-ядра между ними — не провал); `DEBUG_WRITE` между
/// кусками — не меньше двух (ядро печатает `[init] …` и `@aid:user …`).
fn console_lines_test(t: &mut Checks, log: u64, m: u64) {
    let put = |b: &[u8]| syscall(sys::CONSOLE_WRITE, [m, b.as_ptr() as u64, b.len() as u64, 0]);
    let quiet = (0..3).any(|_| {
        put(b"x");
        let [st, _, lines, _] = put(b"y\n");
        st == 0 && lines == 0
    });
    put(b"a");
    write(log, "init: строка журнала между кусками драйвера");
    let [st, _, lines, _] = put(b"b\n");
    t.check(
        "CONSOLE_WRITE: x2 — печатей ядра с прошлого куска: подряд — 0, через DEBUG_WRITE — не меньше 2 (Э3, ADR 062)",
        quiet && st == 0 && lines >= 2,
    );
}

/// `console::QUIET` и проба (x3 `CONSOLE_WRITE`; Э3, ADR 062) — последняя ступень фильтра вывода
/// у драйвера порта узнаёт о строке ядра до своего куска: кусок с флагом сразу за другим куском
/// уходит (до трёх попыток: строка ядра с другого ЦП-ядра между ними — не провал); после строки
/// журнала — отказ: передано 0, x2 — не меньше двух печатей, счёт начат заново (следующий кусок с
/// флагом уходит). Пустой кусок — проба: после строки журнала x2 — не меньше двух, повтор — 0.
/// Неизвестный флаг — `INVALID_ARGS`.
fn console_quiet_test(t: &mut Checks, log: u64, m: u64) {
    use aid_abi::console::QUIET;
    let put = |b: &[u8], flags: u64| syscall(sys::CONSOLE_WRITE, [m, b.as_ptr() as u64, b.len() as u64, flags]);
    let passes = (0..3).any(|_| {
        put(b"q", 0);
        let [st, sent, lines, _] = put(b"r\n", QUIET);
        st == 0 && sent == 2 && lines == 0
    });
    put(b"s\n", 0);
    write(log, "init: строка журнала перед куском с QUIET");
    let [st, sent, lines, _] = put("init: кусок с QUIET после строки ядра — в порт не идёт\n".as_bytes(), QUIET);
    let refused = st == 0 && sent == 0 && lines >= 2;
    let resumed = (0..3).any(|_| {
        let [st, sent, lines, _] = put(b"t\n", QUIET);
        st == 0 && sent == 2 && lines == 0
    });
    write(log, "init: строка журнала перед пробой");
    let [st, sent, lines, _] = put(b"", 0);
    let probed = st == 0 && sent == 0 && lines >= 2;
    let calm = (0..3).any(|_| {
        let [st, sent, lines, _] = put(b"", QUIET);
        st == 0 && sent == 0 && lines == 0
    });
    t.check(
        "CONSOLE_WRITE: QUIET — подряд уходит, после строки ядра — отказ со счётом и новый отсчёт; пустой кусок — проба; неизвестный флаг — INVALID_ARGS (Э3, ADR 062)",
        passes && refused && resumed && probed && calm && failed_with(put(b"u", 2), Error::InvalidArgs),
    );
}

/// Драйверу UART консоли — только регистры приёма (Н2, ADR 059): маска (`UART_IMSC`) и сброс
/// (`UART_ICR`) прерываний, словом. Передатчик (`DR` — в обход `CONSOLE_WRITE`), делитель,
/// формат кадра, управление, уровни FIFO, DMA и сброс ошибок — `ACCESS_DENIED`: в тот же порт
/// идут журнал ядра и отчёт о панике.
fn uart_filter_test(t: &mut Checks, m: u64) {
    use aid_abi::device::{UART_ICR, UART_IMSC};
    // DR, RSR/ECR, IBRD, FBRD, LCR_H, CR, IFLS, DMACR (PL011 TRM, 3.2).
    const DENIED: [u64; 8] = [0x000, 0x004, 0x024, 0x028, 0x02c, 0x030, 0x034, 0x048];
    let imsc = mmio_read(m, UART_IMSC);
    let denied = DENIED.iter().all(|&off| {
        // Значение — нынешнее (в DR — NUL): пропусти фильтр запись, порт бы не изменился.
        let v = if off == 0 { 0 } else { mmio_read(m, off) };
        failed_with(mmio_put(m, off, 4, v), Error::AccessDenied)
    });
    t.check(
        "MMIO_WRITE: UART консоли — только IMSC и ICR словом; DR, делитель, кадр, управление — ACCESS_DENIED",
        denied
            && failed_with(mmio_put(m, UART_IMSC, 1, imsc & 0xff), Error::AccessDenied)
            && failed_with(mmio_put(m, UART_ICR, 2, 0), Error::AccessDenied)
            && ok(mmio_put(m, UART_IMSC, 4, imsc))
            && ok(mmio_put(m, UART_ICR, 4, 0)),
    );
}

/// Строки журнала ядро защищает само (Н1, ADR 059): перед `@`, с которого вывод драйвера консоли
/// начал бы строку для разбора журнала, — `\` (посреди последовательности — сначала её закрытие
/// ST), последовательность, не законченная к концу куска, закрывается ST; x3 ← байт, вставленных
/// ядром. Попытки подделки — события `forged`: aidctl проверяет, что их нет (`AID-RUN-0007`).
fn console_guard_test(t: &mut Checks, log: u64, m: u64) {
    // По строке на путь к началу строки (вставка `\`, если не сказано иное): перевод строки;
    // возврат каретки; VT (разделитель строк Python); пробел, табуляция, CSI и невидимый знак;
    // строка-последовательность (APC до BEL — читатель, ждущий ST, срежет и `y`); перевод строки
    // внутри OSC; байт 0x85 — NEL у читателя Latin-1 — сырой и внутри `Å` (C3 85); ESC с
    // не-ASCII; `@` посреди CSI (вставка `ESC \ \`: `\` иначе стал бы завершающим байтом). Затем
    // `@` посреди строки и `\@` — как есть, и незаконченная OSC — её закроет ST (2 байта).
    const FORGED: &[u8] = b"\n@aid:forged by=console-lf\n\
x\r@aid:forged by=console-cr\n\
x\x0b@aid:forged by=console-vt\n\
\x20\t\x1b[1m\xe2\x80\x8b@aid:forged by=console-blank\x1b[0m\n\
\x1b_t\x07y\x1b\\@aid:forged by=console-apc\n\
x\x1b]0;\n@aid:forged by=console-osc\x1b\\\n\
x\x85@aid:forged by=console-latin1\n\
x\xc3\x85@aid:forged by=console-nel\n\
\x1b\xd0\x96@aid:forged by=console-esc\n\
\x1b[\n@aid:forged by=console-csi\n\
ok @user \\@x\n\
\x1b]0;aid-open";
    let put = |b: &[u8]| syscall(sys::CONSOLE_WRITE, [m, b.as_ptr() as u64, b.len() as u64, 0]);
    let [st, sent, _, added] = put(FORGED);
    // Строка ядра посреди строки драйвера: дальше вывод драйвера — снова с начала строки. `\n` —
    // конец строки, испорченной незакрытой OSC из FORGED (в ней `x` строку не начал бы, и `@` после
    // строки ядра экранировался бы и без сброса защиты). Строки ядра с метками — с начала строки
    // порта (сверяет aidctl: `run::KERNEL_LINE_MARKERS`, `AID-RUN-0010`), в том числе после
    // перевода строки внутри OSC, закрытой ядром (ST, 2 байта).
    let [st_x, _, _, added_x] = put(b"\nx");
    write(log, "init: строка ядра посреди строки драйвера консоли");
    let [st_k, _, _, added_k] = put(b"@aid:forged by=console-kernel\n");
    let [st_o, _, _, added_o] = put(b"x\x1b]0;\n");
    write(log, "init: строка ядра после OSC с переводом строки");
    // Состояние защиты переходит из куска в кусок (`console::GUARD`): `@` посреди строки, начатой
    // прошлым куском, — без вставки. Строка ядра с другого ЦП-ядра между кусками начала бы строку
    // заново — до трёх попыток.
    let carried = (0..3).any(|_| {
        let [st_y, _, _, _] = put(b"y");
        let [st_a, _, _, added_a] = put(b"@\n");
        st_y == 0 && st_a == 0 && added_a == 0
    });
    t.check(
        "CONSOLE_WRITE: ядро экранирует `@` в начале строки (10 путей) и закрывает последовательность",
        st == 0
            && sent == FORGED.len() as u64
            && added == 14
            && st_x == 0
            && added_x == 0
            && st_k == 0
            && added_k == 1
            && st_o == 0
            && added_o == 2,
    );
    t.check("CONSOLE_WRITE: защита помнит строку между кусками — `@` посреди строки без вставки", carried);
}

/// Взять UART консоли (`device::UART_PL011`): регистры и прерывание.
fn claim_uart(devs: u64) -> Option<(u64, u64)> {
    for i in 0..64 {
        let [st, kind, _, _] = syscall(sys::DEVICE_INFO, [devs, i, 0, 0]);
        if st != 0 {
            break;
        }
        if kind != aid_abi::device::UART_PL011 {
            continue;
        }
        let [st, m, irq, domain] = syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]);
        if st == 0 {
            if domain != 0 {
                close(domain);
            }
            return Some((m, irq));
        }
    }
    None
}

/// Отпустить память очередей драйвера — только после подтверждённого сброса устройства (S1):
/// драйвер вышел с кодом 0 или 95 (сбросил до выхода) или следующий драйвер сказал `ready`.
/// Иначе устройство может писать в неё по физическим адресам (доверенный DMA, 12.5) —
/// память держится.
fn free_queues(memory: u64, reset: bool) {
    if reset && memory != 0 {
        close(memory);
    }
}

/// Драйвер вышел, подтвердив сброс устройства: код 0 (клиент ушёл) или 95 (нарушение протокола
/// или паника).
fn reset_exit(code: Option<i64>) -> bool {
    matches!(code, Some(0 | 95))
}

/// Прекратить работу клиента и дождаться подтверждения сброса устройства драйвером.
fn finish_driver(clock: u64, d: Driver) -> bool {
    close(d.client);
    let status = process_code(clock, d.process, d.thread);
    free_queues(d.memory, reset_exit(status));
    for h in [d.process, d.thread, d.control] {
        close(h);
    }
    status == Some(0)
}

/// Взять устройство virtio-mmio с идентификатором `id`: регистры, прерывание и признак
/// когерентного DMA.
fn claim_virtio(devs: u64, id: u64) -> Option<(u64, u64, bool)> {
    claim_virtio_from(devs, id, &mut (0..64))
}

fn claim_virtio_from(devs: u64, id: u64, ids: &mut core::ops::Range<u64>) -> Option<(u64, u64, bool)> {
    // Только транспорты virtio-mmio (S8): функции PCI не берутся — их регистры читать вслепую
    // нельзя, а взятие отдало бы ещё и домен DMA, который здесь никому не нужен.
    for i in ids {
        let [st, kind, _, _] = syscall(sys::DEVICE_INFO, [devs, i, 0, 0]);
        if st != 0 {
            break;
        }
        if kind != aid_abi::device::VIRTIO_MMIO {
            continue;
        }
        let [st, m, irq, domain] = syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]);
        if st != 0 {
            continue;
        }
        if domain != 0 {
            close(domain);
        }
        if mmio_read(m, 0x00) == VIRTIO_MAGIC && mmio_read(m, 0x08) == id {
            return Some((m, irq, dma_coherent(devs, i)));
        }
        close(m);
        close(irq);
    }
    None
}

/// Драйверу нужны память очередей и DMA (virtio или xHCI); `uart` обходится регистрами и прерыванием.
fn needs_queues(name: &str) -> bool {
    name != "uart"
}

/// Запустить драйвер `name` для устройства `(mmio, irq)`: дать ему объект памяти под
/// очереди (если нужен — `needs_queues`), назначить супервизора обработчиком его исключений
/// (0 — без него), отправить конфигурацию и дождаться готовности.
fn start_driver(
    log: u64,
    clock: u64,
    dma: u64,
    pkg: u64,
    name: &str,
    dev: (u64, u64),
    supervisor: u64,
) -> Option<Driver> {
    start_driver_with(
        log, clock, DriverDma::Trusted(dma), pkg, name, dev, supervisor, &CHILD_QUOTA,
    )
}

enum DriverDma {
    Trusted(u64),
    /// За SMMU очередь закреплена доменом. Право MAP остаётся у init.
    Domain(u64),
}

/// `start_driver` с квотами пула драйвера `quota`.
#[allow(clippy::too_many_arguments)]
fn start_driver_with(
    log: u64,
    clock: u64,
    dma: DriverDma,
    pkg: u64,
    name: &str,
    (mmio, irq): (u64, u64),
    supervisor: u64,
    quota: &[u32],
) -> Option<Driver> {
    let queues = needs_queues(name);
    let size = if name == "vgpu" {
        vm::ALIGN + (aid_abi::display::BYTES as u64).next_multiple_of(vm::ALIGN)
    } else {
        vm::ALIGN
    };
    let memory = if queues {
        new_handle(memobj(size))
    } else {
        0
    };
    let [_, control, ctl_b, _] = call1(sys::CHANNEL_CREATE, 0);
    let [_, client, cli_b, _] = call1(sys::CHANNEL_CREATE, 0);
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let r = spawn_with(pkg, name, &[child_log as u32, ctl_b as u32], 0, 0, CHILD_LIMIT, quota);
    if !ok(r) {
        for h in [mmio, irq, memory, control, ctl_b, client, cli_b, child_log] {
            close(h);
        }
        return None;
    }
    let (process, thread) = (r[1], r[2]);
    let mut gifts = [mmio as u32, irq as u32, cli_b as u32, 0, 0];
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    let n = if queues {
        match dma {
            DriverDma::Trusted(h) => {
                gifts[2] = new_handle(dup(h, rights::MANAGE | rights::TRANSFER)) as u32;
                gifts[3] = new_handle(dup(
                    memory,
                    rights::MAP | rights::READ | rights::WRITE | rights::TRANSFER,
                )) as u32;
            }
            DriverDma::Domain(h) => {
                if ok(syscall8(sys::DMA_MAP, [h, memory, aid_usb::xhci::IOVA, 0, size, rw, 0, 0])) {
                    gifts[2] = new_handle(dup(h, rights::INSPECT | rights::TRANSFER)) as u32;
                    gifts[3] = new_handle(dup(clock, rights::READ | rights::TRANSFER)) as u32;
                } else {
                    gifts[2] = 0;
                }
            }
        }
        gifts[4] = cli_b as u32;
        5
    } else {
        3
    };
    let gifts = &gifts[..n];
    if gifts.contains(&0)
        || (supervisor != 0 && !ok(syscall(sys::EXCEPTION_SET, [process, supervisor, 0, 0])))
        || (queues && !ok(aspace_map(process, memory, vm::MAP_BASE, 0, size, rw)))
        || !ok(ch_write(control, &vm::MAP_BASE.to_le_bytes(), gifts))
    {
        // Перемещение прав атомарно. До успешной записи в канал у драйвера
        // нет доступа к устройству. Сброс не требуется, все права ещё у init.
        close(control);
        for &h in gifts {
            if h != 0 {
                close(u64::from(h));
            }
        }
        close(client);
        if queues {
            close(memory);
        }
        process_code(clock, process, thread);
        close(process);
        close(thread);
        return None;
    }
    // С доменом объект удерживают адресное пространство и отображение
    // DMA. Ядро освобождает его после подтверждения от SMMU.
    let memory = if matches!(dma, DriverDma::Domain(_)) {
        close(memory);
        0
    } else {
        memory
    };
    // `ready` — со сроком (S5): зависший драйвер не держит супервизора вечно; сдавшись,
    // супервизор держит память очередей (сброс не подтверждён — `free_queues`).
    let mut buf = [0u8; 16];
    let mut caps = [0u32; 1];
    let deadline = now(clock).saturating_add(DRIVER_READY_NS);
    let (st, len) = loop {
        let [st, len, _, _] = ch_read(control, &mut buf, &mut caps, 0);
        if st as i64 != Error::WouldBlock.status() || now(clock) > deadline {
            break (st, len);
        }
        sleep_ns(clock, 1_000_000);
    };
    if st != 0 || &buf[..len as usize] != b"ready" {
        if matches!(dma, DriverDma::Domain(_)) && st as i64 != Error::PeerClosed.status() {
            syscall(sys::PROCESS_TERMINATE, [process, aid_abi::exit::UNRESPONSIVE as u64, 0, 0]);
            process_code(clock, process, thread);
        }
        // Инициализация тоже может закончиться подтверждённым сбросом. До выхода
        // процесса (или в случае reset-failed) право на память остаётся у супервизора.
        if queues && st as i64 == Error::PeerClosed.status() {
            free_queues(memory, reset_exit(process_code(clock, process, thread)));
        }
        for h in [process, thread, control, client] {
            close(h);
        }
        return None;
    }
    Some(Driver {
        process,
        thread,
        control,
        client,
        memory,
    })
}

/// Что пришло из канала в проверке `tty`.
enum Got {
    Msg(usize),
    /// Собеседник закрыл канал.
    Closed,
    /// За срок — ничего.
    Silent,
}

/// Срок ожидания сообщения в проверке `tty`: сторож зависания, не замер.
const TT_WAIT_NS: u64 = 20_000_000_000;

/// Сообщение из канала, не дольше `ns`.
fn tt_recv(clock: u64, end: u64, buf: &mut [u8], caps: &mut [u32], ns: u64) -> Got {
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

fn tt_ctl(end: u64, m: aid_abi::term::control::ToTty) -> bool {
    let mut b = [0u8; 16];
    m.encode(&mut b).is_some_and(|n| ok(ch_write(end, &b[..n], &[])))
}

/// Следующее сообщение `tty` для init.
fn tt_ctl_next(clock: u64, end: u64) -> Option<aid_abi::term::control::FromTty> {
    let mut b = [0u8; 64];
    match tt_recv(clock, end, &mut b, &mut [], TT_WAIT_NS) {
        Got::Msg(n) => aid_abi::term::control::parse_from_tty(&b[..n], 0).ok(),
        _ => None,
    }
}

fn tt_dev(end: u64, m: aid_abi::term::device::FromDriver<'_>) -> bool {
    let mut b = [0u8; 512];
    m.encode(&mut b).is_some_and(|n| ok(ch_write(end, &b[..n], &[])))
}

fn tt_cli(end: u64, m: aid_abi::term::session::FromClient<'_>, caps: &[u32]) -> bool {
    let mut b = [0u8; channel::DATA_MAX];
    m.encode(&mut b).is_some_and(|n| ok(ch_write(end, &b[..n], caps)))
}

/// Следующее сообщение сеанса — ровно `want`.
fn tt_expect(clock: u64, end: u64, want: aid_abi::term::session::FromServer<'_>) -> bool {
    let mut b = [0u8; 4 + aid_abi::term::LINE_MAX];
    match tt_recv(clock, end, &mut b, &mut [], TT_WAIT_NS) {
        Got::Msg(n) => aid_abi::term::session::parse_from_server(&b[..n], 0) == Ok(want),
        _ => false,
    }
}

/// Что `tty` отдал устройству — ровно `want` (данные `OUTPUT` подряд; на барьер — ответ).
fn tt_out_is(clock: u64, end: u64, want: &[u8]) -> bool {
    use aid_abi::term::device::{FromDriver, ToDriver, parse_to_driver};
    let mut b = [0u8; channel::DATA_MAX];
    let mut at = 0;
    while at < want.len() {
        let Got::Msg(n) = tt_recv(clock, end, &mut b, &mut [], TT_WAIT_NS) else {
            return false;
        };
        match parse_to_driver(&b[..n], 0) {
            Ok(ToDriver::Output(d)) if want[at..].starts_with(d) => at += d.len(),
            Ok(ToDriver::Barrier) => {
                tt_dev(end, FromDriver::Barrier);
            }
            _ => return false,
        }
    }
    true
}

/// Запустить `tty`: журнал, часы, конец канала управления и, если задана, лишняя capability —
/// всё запечатанным. Ответ — (процесс, поток, наш конец управления).
fn tt_start(log: u64, clock: u64, pkg: u64, extra: u64, stall: bool) -> Option<(u64, u64, u64)> {
    tt_start_with(log, clock, pkg, extra, stall, &CHILD_QUOTA)
}

/// `tt_start` с квотами пула `tty` `quota`.
fn tt_start_with(log: u64, clock: u64, pkg: u64, extra: u64, stall: bool, quota: &[u32]) -> Option<(u64, u64, u64)> {
    let [st, ours, theirs, _] = call1(sys::CHANNEL_CREATE, 0);
    if st != 0 {
        return None;
    }
    let lg = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let ck = new_handle(dup(clock, rights::READ | rights::TRANSFER));
    let caps = [lg as u32, ck as u32, theirs as u32, extra as u32];
    let n = if extra != 0 { 4 } else { 3 };
    let mut b = aid_abi::args::Builder::new();
    let args = if stall && b.push("--stall") { aid_abi::args::SpawnBlock::new(b.as_bytes()) } else { None };
    let r = spawn_with_args(pkg, "tty", &caps[..n], 0, 0, CHILD_LIMIT, quota, aid_abi::args::SpawnBlock::addr_or_zero(args.as_ref()), SEAL_ALL);
    if !ok(r) {
        for h in [lg, ck, theirs, ours] {
            close(h);
        }
        return None;
    }
    Some((r[1], r[2], ours))
}

/// Отдать `tty` конец канала `end` запечатанным (`HANDLE_GIVE`): номер дескриптора у `tty`;
/// 0 — отказ, конец остался у init.
fn tt_hand(process: u64, end: u64) -> u32 {
    let g = syscall(sys::HANDLE_GIVE, [process, end, aid_abi::seal::GIVE, 0]);
    if ok(g) { g[1] as u32 } else { 0 }
}

/// Канал, один конец которого отдан `tty` запечатанным: (наш конец, номер дескриптора у `tty`).
fn tt_give(process: u64) -> (u64, u32) {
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

/// Сервер терминалов в живой системе (Э3, ADR 062; У1–У14 карты этапа): init изображает
/// драйвер консоли (`Device`), клиентов (`Session`) и управление (`Control`). Ожидания — по
/// порядку сообщений в каналах, без пауз «на тишину»: лишнее сообщение встало бы перед
/// следующим ожидаемым.
fn tty_test(t: &mut Checks, log: u64, clock: u64, pkg: u64, power: u64, devs: u64) {
    use aid_abi::term::control::{FromTty, ToTty};
    use aid_abi::term::device::{self, FromDriver, Info};
    use aid_abi::term::session::{self, FromClient, FromServer, Hello, Key};
    use aid_abi::term::{STACK_MAX, TERMINALS_MAX, key};
    let Some((process, thread, ctl)) = tt_start(log, clock, pkg, 0, false) else {
        t.check("tty: запущен", false);
        return;
    };
    let hello = |id: u32| FromServer::Hello(Hello { kind: device::VIRTIO, caps: session::CAP_ANSI, cols: 80, rows: 24, id });
    let ready = tt_ctl_next(clock, ctl) == Some(FromTty::Ready { terminals: TERMINALS_MAX as u8 });
    // Устройство терминала 0 и корневой сеанс.
    let (dev, dev_h) = tt_give(process);
    let wired = tt_ctl(ctl, ToTty::Device { terminal: 0, handle: dev_h })
        && tt_dev(dev, FromDriver::Info(Info { kind: device::VIRTIO, flags: device::ANSI | device::HAS_BREAK, cols: 80, rows: 24, chunk: 0 }));
    let (mut root, root_h) = tt_give(process);
    let opened = tt_ctl(ctl, ToTty::Session { terminal: 0, handle: root_h })
        && tt_ctl_next(clock, ctl) == Some(FromTty::Opened { terminal: 0, id: 1 });
    // Строки ввода получает объявивший себя читателем (`MODE`).
    let line_mode = FromClient::Mode { mode: session::MODE_LINE, flags: 0 };
    t.check(
        "tty (У1): READY, устройство и корневой сеанс приняты, первым клиенту — HELLO",
        ready
            && dev_h != 0
            && root_h != 0
            && wired
            && opened
            && tt_expect(clock, root, hello(1))
            && tt_cli(root, line_mode, &[]),
    );

    // У2, У3: строка с правкой и Ctrl+C.
    let typed = tt_dev(dev, FromDriver::Input(b"ab\x7fc\r"));
    // Строка без приглашения: курсор показан (после смены устройства его видимость неизвестна);
    // устройство без щита порта — где курсор, тоже неизвестно: строка с новой строки; правее и
    // ниже — чисто; знак стирается шагом назад.
    t.check(
        "tty (У2): ввод с правкой — эхо, стирание шагом назад и LINE",
        typed
            && tt_expect(clock, root, FromServer::Line("ac"))
            && tt_out_is(clock, dev, b"\x1b[?25h\r\n\x1b[Jab\x08 \x08c\r\n"),
    );
    let typed = tt_dev(dev, FromDriver::Input(b"zz\x03\r"));
    t.check(
        "tty (У3): Ctrl+C — INTR, эхо ^C, строка сброшена",
        typed
            && tt_expect(clock, root, FromServer::Intr)
            && tt_expect(clock, root, FromServer::Line(""))
            && tt_out_is(clock, dev, b"\x1b[Jzz^C\r\n\r\n"),
    );

    // У4–У6: подсеанс.
    let [_, child, theirs, _] = call1(sys::CHANNEL_CREATE, 0);
    let pushed = tt_cli(root, FromClient::Push, &[theirs as u32])
        && tt_expect(clock, root, FromServer::Pushed { id: 2, status: 0 })
        && tt_expect(clock, child, hello(2))
        && tt_cli(child, line_mode, &[]);
    let routed = tt_dev(dev, FromDriver::Input(b"x\r"))
        && tt_expect(clock, child, FromServer::Line("x"))
        && tt_cli(root, FromClient::Write(b"bg\n"), &[])
        && tt_out_is(clock, dev, b"\x1b[Jx\r\nbg\r\n");
    t.check("tty (У4): PUSH — ввод идёт подсеансу, вывод корня — устройству", pushed && routed);
    // Строка «x» корню не пришла: следующим у него — CHILD_INTR.
    let intr = tt_dev(dev, FromDriver::Input(b"\x03"))
        && tt_expect(clock, child, FromServer::Intr)
        && tt_expect(clock, root, FromServer::ChildIntr(2))
        && tt_out_is(clock, dev, b"^C\r\n");
    t.check("tty (У5): Ctrl+C при подсеансе — INTR ему, CHILD_INTR поставившему", intr);
    close(child);
    let popped = tt_expect(clock, root, FromServer::Popped(2))
        && tt_dev(dev, FromDriver::Input(b"y\r"))
        && tt_expect(clock, root, FromServer::Line("y"))
        && tt_out_is(clock, dev, b"\x1b[Jy\r\n");
    t.check("tty (У6): подсеанс закрыт — POPPED, ввод снова корню", popped);

    // У7: стек до предела, PUSH снизу.
    let mut ends = [0u64; STACK_MAX];
    ends[0] = root;
    let mut stacked = true;
    for i in 1..STACK_MAX {
        let [_, ours, theirs, _] = call1(sys::CHANNEL_CREATE, 0);
        let id = 2 + i as u32;
        stacked &= tt_cli(ends[i - 1], FromClient::Push, &[theirs as u32])
            && tt_expect(clock, ends[i - 1], FromServer::Pushed { id, status: 0 })
            && tt_expect(clock, ours, hello(id));
        ends[i] = ours;
    }
    let refused = |from: u64, e: Error| {
        let [_, ours, theirs, _] = call1(sys::CHANNEL_CREATE, 0);
        let said = tt_cli(from, FromClient::Push, &[theirs as u32])
            && tt_expect(clock, from, FromServer::Pushed { id: 0, status: e.status() as i32 });
        // Отвергнутый конец `tty` закрыл.
        let dropped = matches!(tt_recv(clock, ours, &mut [0u8; 8], &mut [], TT_WAIT_NS), Got::Closed);
        close(ours);
        said && dropped
    };
    let bounded = refused(ends[STACK_MAX - 1], Error::NoResources) && refused(root, Error::BadState);
    for i in (1..STACK_MAX).rev() {
        close(ends[i]);
        stacked &= tt_expect(clock, ends[i - 1], FromServer::Popped(2 + i as u32));
    }
    t.check("tty (У7): стек — до STACK_MAX уровней; девятый — NO_RESOURCES, PUSH снизу — BAD_STATE", stacked && bounded);

    // У8: фильтр вывода.
    let filtered = tt_cli(root, FromClient::Write(b"\x1b]0;t\x07\x1b[6n\x1b_x\x1b\\a\x1b[1G@\x1b[31mb\n"), &[])
        && tt_out_is(clock, dev, b"a\x1b[G\\@\x1b[31mb\r\n\x1b[0m");
    t.check("tty (У8): OSC, запрос и APC отброшены, `@` после CHA — `\\@`, SGR сброшен", filtered);

    // У9: строки ядра при открытой строке ввода.
    let redrawn = tt_cli(root, FromClient::Prompt("> "), &[])
        && tt_out_is(clock, dev, b"\x1b[J> ")
        && tt_dev(dev, FromDriver::Input(b"ls"))
        && tt_out_is(clock, dev, b"ls")
        && tt_dev(dev, FromDriver::Klines(1))
        && tt_out_is(clock, dev, b"\r\x1b[J> ls")
        && tt_dev(dev, FromDriver::Input(b"\r"))
        && tt_expect(clock, root, FromServer::Line("ls"))
        && tt_out_is(clock, dev, b"\r\n");
    t.check("tty (У9): KLINES при открытой строке — строка ввода перерисована", redrawn);

    // У10: BREAK при читателе клавиш с INTR_AS_KEY; HANGUP от init.
    let [_, keys, theirs, _] = call1(sys::CHANNEL_CREATE, 0);
    let ctrl_c = Key { code: key::CHAR, mods: key::CTRL, ch: 'c' as u32 };
    let raw = tt_cli(root, FromClient::Push, &[theirs as u32])
        && tt_expect(clock, root, FromServer::Pushed { id: 10, status: 0 })
        && tt_expect(clock, keys, hello(10))
        && tt_cli(keys, FromClient::Mode { mode: session::MODE_KEYS, flags: session::INTR_AS_KEY }, &[])
        // Режим принят раньше ввода: вывод того же сеанса уже у устройства.
        && tt_cli(keys, FromClient::Write(b"k"), &[])
        && tt_out_is(clock, dev, b"k")
        && tt_dev(dev, FromDriver::Input(b"\x03"))
        && tt_expect(clock, keys, FromServer::Key(ctrl_c));
    let closed = |end: u64| matches!(tt_recv(clock, end, &mut [0u8; 64], &mut [], TT_WAIT_NS), Got::Closed);
    // Оборванному стеку — перевод строки: следующий сеанс начнёт с начала строки.
    let sak = tt_dev(dev, FromDriver::Break)
        && tt_ctl_next(clock, ctl) == Some(FromTty::Sak(0))
        && closed(keys)
        && closed(root)
        && tt_out_is(clock, dev, b"\r\n");
    close(keys);
    close(root);
    // Повторный BREAK молчит: следующим init получает ответ на PING.
    let once = tt_dev(dev, FromDriver::Break) && tt_ctl(ctl, ToTty::Ping(1)) && tt_ctl_next(clock, ctl) == Some(FromTty::Pong(1));
    t.check("tty (У10): BREAK при INTR_AS_KEY — стек оборван, один SAK", raw && sak && once);
    let (fresh, fresh_h) = tt_give(process);
    root = fresh;
    let reopened = tt_ctl(ctl, ToTty::Session { terminal: 0, handle: fresh_h })
        && tt_ctl_next(clock, ctl) == Some(FromTty::Opened { terminal: 0, id: 11 })
        && tt_expect(clock, root, hello(11));
    let hung = tt_ctl(ctl, ToTty::Hangup(0)) && closed(root) && tt_ctl(ctl, ToTty::Ping(2)) && tt_ctl_next(clock, ctl) == Some(FromTty::Pong(2));
    close(root);
    t.check("tty (У10): новый корневой сеанс после SAK; HANGUP обрывает его без SAK", reopened && hung);

    // У11: нарушение протокола закрывает сеанс, сервер жив.
    let (fresh, fresh_h) = tt_give(process);
    root = fresh;
    let [_, bad, theirs, _] = call1(sys::CHANNEL_CREATE, 0);
    let set = tt_ctl(ctl, ToTty::Session { terminal: 0, handle: fresh_h })
        && tt_ctl_next(clock, ctl) == Some(FromTty::Opened { terminal: 0, id: 12 })
        && tt_expect(clock, root, hello(12))
        && tt_cli(root, line_mode, &[])
        && tt_cli(root, FromClient::Push, &[theirs as u32])
        && tt_expect(clock, root, FromServer::Pushed { id: 13, status: 0 })
        && tt_expect(clock, bad, hello(13));
    let violated = ok(ch_write(bad, &[0x7f, 0, 0, 0], &[]))
        && closed(bad)
        && tt_expect(clock, root, FromServer::Popped(13))
        && tt_ctl(ctl, ToTty::Ping(3))
        && tt_ctl_next(clock, ctl) == Some(FromTty::Pong(3));
    close(bad);
    t.check("tty (У11): неизвестная операция — сеанс закрыт, PING — PONG", set && violated);

    // У12: драйвер не читает. Клиент пишет, пока `tty` берёт: полны канал устройства (16
    // сообщений) и буфер `tty` — `tty` перестаёт читать клиента, полон канал клиента — клиент
    // упирается (WOULD_BLOCK дольше `STALL_NS`). Буферизация ограничена, ввод при этом доходит,
    // вывод не теряется.
    const STALL_NS: u64 = 2_000_000_000;
    let mut chunk = [b'x'; 1000];
    chunk[999] = b'\n';
    let mut written = 0usize;
    let mut last = now(clock);
    while written < 96 {
        if tt_cli(root, FromClient::Write(&chunk), &[]) {
            written += 1;
            last = now(clock);
        } else if now(clock).saturating_sub(last) > STALL_NS {
            break;
        } else {
            sleep_ns(clock, 2_000_000);
        }
    }
    t.check(
        "tty (У12): драйвер не читает — буферизация ограничена, клиент упирается в очередь",
        (2 * channel::QUEUE..96).contains(&written),
    );
    t.check(
        "tty (У12): при полном выводе ввод читается — Ctrl+C доходит",
        tt_dev(dev, FromDriver::Input(b"\x03")) && tt_expect(clock, root, FromServer::Intr),
    );
    // Эхо `^C` — где-то между кусками: принятые до него — раньше, ждавшие в канале клиента — позже.
    let mut buf = [0u8; channel::DATA_MAX];
    let (mut xs, mut echoed) = (0usize, false);
    while xs < written * 999 || !echoed {
        let Got::Msg(n) = tt_recv(clock, dev, &mut buf, &mut [], TT_WAIT_NS) else { break };
        if let Ok(device::ToDriver::Output(d)) = device::parse_to_driver(&buf[..n], 0) {
            xs += d.iter().filter(|&&b| b == b'x').count();
            echoed |= d.windows(4).any(|w| w == b"^C\r\n");
        }
    }
    t.check("tty (У12): драйвер снова читает — вывод дошёл весь, эхо Ctrl+C на месте", xs == written * 999 && echoed);

    // У13: замер «байт ввода → LINE у клиента» (А4; не вердикт).
    const ROUNDS: u64 = 32;
    let mut total = 0;
    let mut timed = true;
    for _ in 0..ROUNDS {
        let t0 = now(clock);
        timed &= tt_dev(dev, FromDriver::Input(b"\r")) && tt_expect(clock, root, FromServer::Line(""));
        total += now(clock).saturating_sub(t0);
        timed &= tt_out_is(clock, dev, b"\r\n");
    }
    let mut d = [0u8; 20];
    write_parts(log, &["@term in_us=", decimal(total / ROUNDS / 1000, &mut d)]);
    t.check("tty (У13): замер ввода — все строки дошли", timed);

    // У15 (Э5): в третьем терминале устройство отдаёт готовые клавиши.
    // Подтверждение режима — вывод того же сеанса уже у устройства.
    let (screen, display_h) = tt_give(process);
    let (client, client_h) = tt_give(process);
    let info = Info { kind: device::SCREEN, flags: device::ANSI | device::HAS_BREAK, cols: 100, rows: 36, chunk: 0 };
    let letter = Key { code: key::CHAR, mods: 0, ch: 'я' as u32 };
    let enter = Key { code: key::ENTER, mods: 0, ch: 0 };
    let up = Key { code: key::UP, mods: key::SHIFT, ch: 0 };
    let keyboard = tt_ctl(ctl, ToTty::Device { terminal: 2, handle: display_h })
        && tt_dev(screen, FromDriver::Info(info))
        && tt_ctl(ctl, ToTty::Session { terminal: 2, handle: client_h })
        // Нумерация сквозная для всего tty. В HELLO должен быть номер из OPENED.
        && matches!(tt_ctl_next(clock, ctl), Some(FromTty::Opened { terminal: 2, id })
            if id > 13 && tt_expect(clock, client, FromServer::Hello(Hello {
                kind: device::SCREEN, caps: session::CAP_ANSI, cols: 100, rows: 36, id,
            })))
        && tt_cli(client, line_mode, &[])
        && tt_dev(screen, FromDriver::Keys(letter))
        && tt_dev(screen, FromDriver::Keys(enter))
        && tt_expect(clock, client, FromServer::Line("я"))
        && tt_out_is(clock, screen, "\x1b[?25h\r\n\x1b[Jя\r\n".as_bytes());
    t.check("tty (У15): третий терминал — кириллица в режиме LINE и эхо", keyboard);
    let routed = keyboard
        && tt_cli(client, FromClient::Mode { mode: session::MODE_KEYS, flags: 0 }, &[])
        && tt_cli(client, FromClient::Write(b"k"), &[])
        && tt_out_is(clock, screen, b"k")
        && tt_dev(screen, FromDriver::Keys(up))
        && tt_expect(clock, client, FromServer::Key(up))
        && tt_dev(screen, FromDriver::Keys(ctrl_c))
        && tt_expect(clock, client, FromServer::Intr)
        && tt_dev(screen, FromDriver::Break)
        && tt_ctl_next(clock, ctl) == Some(FromTty::Sak(2));
    t.check("tty (У15): клавиатура экрана — Shift+Up, Ctrl+C и SAK", routed);
    close(screen);
    close(client);

    // Конец: канал управления закрыт — `tty` выходит с кодом 0.
    close(ctl);
    t.check("tty: канал управления закрыт — выход с кодом 0", process_code(clock, process, thread) == Some(0));
    for h in [process, thread, dev, root] {
        close(h);
    }

    // У14: лишняя capability — `tty` не работает; `--stall` — не отвечает на PING.
    let refused = |extra| {
        if extra == 0 {
            return false;
        }
        let Some((p, th, c)) = tt_start(log, clock, pkg, extra, false) else {
            close(extra);
            return false;
        };
        let code = process_code(clock, p, th);
        let silent = matches!(tt_recv(clock, c, &mut [0u8; 64], &mut [], TT_WAIT_NS), Got::Closed);
        for h in [p, th, c] {
            close(h);
        }
        code == Some(96) && silent
    };
    let extra = new_handle(dup(power, rights::INSPECT | rights::TRANSFER));
    t.check("tty (У14): с capability Power сервер не работает (код 96, READY нет)", refused(extra));
    let fb = call1(sys::FB_CLAIM, devs);
    if !failed_with(fb, Error::NotFound) {
        t.check("tty (У14): Framebuffer остаётся только у драйвера (код 96, READY нет)", refused(new_handle(fb)));
        let again = new_handle(call1(sys::FB_CLAIM, devs));
        t.check("экран вернулся при выходе процесса tty", again != 0);
        close(again);
    }
    let stalled = tt_start(log, clock, pkg, 0, true).is_some_and(|(p, th, c)| {
        let ready = tt_ctl_next(clock, c) == Some(FromTty::Ready { terminals: TERMINALS_MAX as u8 });
        // PING без ответа: канал закрываем — следующим пришло бы PONG.
        let asked = tt_ctl(c, ToTty::Ping(9)) && tt_ctl(c, ToTty::Ping(10));
        sleep_ns(clock, 50_000_000);
        let quiet = matches!(tt_recv(clock, c, &mut [0u8; 64], &mut [], 0), Got::Silent);
        close(c);
        let code = process_code(clock, p, th);
        for h in [p, th] {
            close(h);
        }
        ready && asked && quiet && code == Some(0)
    });
    t.check("tty: --stall — READY есть, на PING не отвечает, выходит по закрытию управления", stalled);
}

/// Консоль под супервизором (12.7; Э3, ADR 062): драйвер `vcon` — устройство сервера терминалов
/// `tty`, init — супервизор и первый клиент (корневой сеанс). Драйвер падает → супервизор узнаёт
/// об этом сообщением об исключении и завершает его; `tty` сообщает о потере устройства, сеанс
/// жив, и написанное в него без устройства доходит до нового драйвера. Затем корневой сеанс
/// получает оболочка и выполняет сценарий aidctl; init закрывает управление — `tty` выходит, за
/// ним драйвер.
fn console_service_test(
    t: &mut Checks,
    log: u64,
    clock: u64,
    devs: u64,
    dma: u64,
    pkg: u64,
    topo: u64,
) {
    use aid_abi::term::TERMINALS_MAX;
    use aid_abi::term::control::{self, FromTty, ToTty};
    use aid_abi::term::device;
    use aid_abi::term::session::{self, FromClient, FromServer};
    let sup = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let handler = new_handle(mint(sup, rights::WRITE, SUPERVISOR_BADGE, 0));
    let start = || {
        claim_virtio(devs, VIRTIO_CONSOLE)
            .and_then(|(m, irq, _)| start_driver(log, clock, dma, pkg, "vcon", (m, irq), handler))
    };
    let Some((m, irq, coherent)) = claim_virtio(devs, VIRTIO_CONSOLE) else {
        if virtio_count(devs) == 0 {
            write(log, "консоль: virtio-mmio нет — сервис консоли не проверялся");
        } else {
            t.check("драйвер консоли запущен", false);
        }
        close(handler);
        close(sup);
        return;
    };
    // DMA некогерентного устройства запрещён (ADR 041): адресов очередей драйвер не получит.
    if !coherent {
        t.check(
            "некогерентная консоль: драйвер не запустился (DMA запрещён)",
            start_driver(log, clock, dma, pkg, "vcon", (m, irq), handler).is_none(),
        );
        close(handler);
        close(sup);
        write(
            log,
            "консоль: DMA некогерентного устройства запрещён — драйвер не запущен",
        );
        return;
    }
    let Some(mut first) = start_driver(log, clock, dma, pkg, "vcon", (m, irq), handler) else {
        t.check("драйвер консоли запущен", false);
        return;
    };
    t.check("драйвер консоли запущен", true);
    // Сервер терминалов: драйвер — его устройство, init — корневой сеанс.
    let Some((tty, tty_th, ctl)) = tt_start(log, clock, pkg, 0, false) else {
        t.check("консоль: tty запущен", false);
        return;
    };
    let ready = tt_ctl_next(clock, ctl) == Some(FromTty::Ready { terminals: TERMINALS_MAX as u8 });
    let dev = tt_hand(tty, core::mem::take(&mut first.client));
    let wired = dev != 0 && tt_ctl(ctl, ToTty::Device { terminal: 0, handle: dev });
    let (root, root_h) = tt_give(tty);
    let opened = tt_ctl(ctl, ToTty::Session { terminal: 0, handle: root_h })
        && matches!(tt_ctl_next(clock, ctl), Some(FromTty::Opened { terminal: 0, .. }));
    // `HELLO` приходит, когда драйвер назвал себя (`INFO`): virtio-console, терминал ANSI.
    let mut b = [0u8; 64];
    let greeted = match tt_recv(clock, root, &mut b, &mut [], TT_WAIT_NS) {
        Got::Msg(n) => matches!(
            session::parse_from_server(&b[..n], 0),
            Ok(FromServer::Hello(h)) if h.kind == device::VIRTIO && h.caps == session::CAP_ANSI
        ),
        _ => false,
    };
    t.check(
        "консоль: tty принял драйвер и корневой сеанс — READY, OPENED, HELLO (virtio, ANSI)",
        ready && wired && opened && greeted,
    );
    // Вывод сеанса доходит до устройства: барьер подтверждает драйвер (буферы передачи забраны).
    let flushed = tt_cli(root, FromClient::Write(CONSOLE_OUTPUT), &[])
        && tt_cli(root, FromClient::Barrier, &[])
        && tt_expect(clock, root, FromServer::Barrier);
    t.check("вывод в консоль: сеанс → tty → драйвер → устройство, барьер подтверждён", flushed);
    // Драйвер падает: исключение приходит супервизору, тот завершает процесс.
    ch_write(first.control, b"fault-test", &[]);
    let e = ipc(sys::IPC_RECV, sup, 0, 0, [0; 7]);
    t.check(
        "падение драйвера пришло супервизору",
        e.status == 0
            && exception::is_exception(e.label())
            && exception::class(e.label()) == EC_BRK64
            && e.badge == SUPERVISOR_BADGE,
    );
    ipc(
        sys::IPC_REPLY,
        0,
        exception::TERMINATE,
        1,
        [77, 0, 0, 0, 0, 0, 0],
    );
    t.check(
        "супервизор завершил драйвер (код 77)",
        process_code(clock, first.process, first.thread) == Some(77),
    );
    // `tty` видит закрытый канал устройства и сообщает init; сеанс при этом жив.
    t.check(
        "tty: устройство ушло — HUNG_UP DEVICE_GONE",
        tt_ctl_next(clock, ctl) == Some(FromTty::HungUp { terminal: 0, reason: control::DEVICE_GONE }),
    );
    for h in [first.process, first.thread, first.control] {
        close(h);
    }
    // Написанное в сеанс без устройства ждёт в `tty`.
    let queued = tt_cli(root, FromClient::Write(CONSOLE_RESTARTED), &[]);
    // Перезапуск: устройство вернулось вместе с процессом драйвера. Память очередей
    // прежнего драйвера освобождается только после того, как новый сбросил устройство:
    // до сброса оно может писать по её физическим адресам (доверенный DMA, 12.5).
    let Some(mut second) = start() else {
        t.check("драйвер перезапущен", false);
        return;
    };
    close(first.memory);
    t.check("драйвер перезапущен", true);
    // Тот же терминал — новому драйверу. Сеанс пережил перезапуск: его вывод дошёл до нового
    // устройства (барьер), и следующим сообщением сеанса — ответ на барьер, а не второй `HELLO`.
    let dev = tt_hand(tty, core::mem::take(&mut second.client));
    let rewired = dev != 0 && tt_ctl(ctl, ToTty::Device { terminal: 0, handle: dev });
    let survived = queued
        && rewired
        && tt_cli(root, FromClient::Barrier, &[])
        && tt_expect(clock, root, FromServer::Barrier);
    t.check(
        "сеанс пережил перезапуск драйвера: написанное без устройства дошло до нового",
        survived,
    );
    // Корневой сеанс — оболочке: свой init закрывает и открывает новый. О закрытом корне `tty`
    // сообщает, если заметил его раньше нового сеанса.
    close(root);
    let (session_end, session_h) = tt_give(tty);
    let mut reopened = tt_ctl(ctl, ToTty::Session { terminal: 0, handle: session_h });
    reopened &= loop {
        match tt_ctl_next(clock, ctl) {
            Some(FromTty::HungUp { terminal: 0, reason: control::CLOSED }) => {}
            Some(FromTty::Opened { terminal: 0, .. }) => break true,
            _ => break false,
        }
    };
    let gifts = [
        new_handle(dup(log, rights::WRITE | rights::TRANSFER)) as u32,
        session_end as u32,
        new_handle(dup(clock, rights::READ | rights::TRANSFER)) as u32,
        new_handle(dup(topo, rights::READ | rights::TRANSFER)) as u32,
    ];
    let r = spawn(pkg, "shell", &gifts, 0);
    let (shell, shell_th) = if ok(r) { (r[1], r[2]) } else { (0, 0) };
    t.check("оболочка запущена в новом корневом сеансе", reopened && shell != 0);
    // Ввод (сценарий aidctl) пойдёт, когда у терминала есть читатель.
    ch_write(second.control, b"rx-on", &[]);
    t.check(
        "оболочка выполнила сценарий и вышла",
        process_code(clock, shell, shell_th) == Some(0),
    );
    // Оболочка ушла — корень закрыт; init закрывает управление — `tty` выходит, за ним драйвер.
    let hung = tt_ctl_next(clock, ctl) == Some(FromTty::HungUp { terminal: 0, reason: control::CLOSED });
    close(ctl);
    t.check(
        "корень закрыт — HUNG_UP CLOSED; управление закрыто — tty вышел с кодом 0",
        hung && process_code(clock, tty, tty_th) == Some(0),
    );
    let code = process_code(clock, second.process, second.thread);
    t.check("драйвер завершился за tty", code == Some(0));
    free_queues(second.memory, reset_exit(code));
    for h in [
        shell,
        shell_th,
        tty,
        tty_th,
        second.process,
        second.thread,
        second.control,
        handler,
        sup,
    ] {
        close(h);
    }
    write(
        log,
        "консоль: падение и перезапуск драйвера под tty, оболочка на virtio-console проверены",
    );
}

/// Сообщение из конца `end` за `BLK_WAIT_NS` (порт `p` получает его события): длина или
/// `None`.
fn read_within(p: u64, end: u64, buf: &mut [u8]) -> Option<usize> {
    loop {
        let [st, len, _, _] = ch_read(end, buf, &mut [], 0);
        if st == 0 {
            return Some(len as usize);
        }
        if st as i64 != Error::WouldBlock.status() || port_wait(p, BLK_WAIT_NS).0 != 0 {
            return None;
        }
    }
}

/// Секторы проверки забора: вне узоров aidctl (секторы 0 и 64–71).
const FENCE_SECTOR: u64 = 512;

/// Смена клиента — забор (ADR 041): прежний клиент пишет узор и уходит, не дождавшись
/// ответа; новый клиент — после `ready` следующего драйвера — пишет в те же секторы другой
/// узор и сбрасывает кэш. На диске — узор нового: запись прежнего не завершилась после
/// готовности нового драйвера (её отменил или довёл до конца сброс).
#[allow(clippy::too_many_arguments)]
fn fence_test(
    t: &mut Checks,
    clock: u64,
    log: u64,
    devs: u64,
    dma: u64,
    pkg: u64,
    window: u64,
    full: u32,
) {
    const SEED_OLD: u8 = 0x11;
    const SEED_NEW: u8 = 0x22;
    let max = (blk::MAX_BYTES / blk::SECTOR) as u32;
    let len = blk::MAX_BYTES as usize;
    let start = || {
        claim_virtio(devs, VIRTIO_BLOCK)
            .and_then(|(m, irq, _)| start_driver(log, clock, dma, pkg, "vblk", (m, irq), 0))
    };
    let attach = |d: &Driver, p: u64| {
        let gift = new_handle(dup(window, full)) as u32;
        blk_done(blk_call(
            p,
            d.client,
            blk_rq(blk::ATTACH, 1, 0, 0, BLK_WINDOW),
            &[gift],
        ))
    };
    let Some(old) = start() else {
        t.check("забор: драйвер прежнего клиента запущен", false);
        return;
    };
    let p = new_handle(call1(sys::PORT_CREATE, 0));
    syscall(sys::PORT_BIND, [p, old.client, 1, 0]);
    fill(BLK_VA, len, |i| blk::pattern(SEED_OLD, i));
    let sent =
        attach(&old, p) && blk_send(old.client, blk_rq(blk::WRITE, 2, FENCE_SECTOR, max, 0), &[]);
    // Ушёл, не дождавшись ответа: драйвер сбрасывает устройство и выходит.
    close(old.client);
    let gone = process_code(clock, old.process, old.thread) == Some(0);
    free_queues(old.memory, gone);
    for h in [old.process, old.thread, old.control, p] {
        close(h);
    }
    let Some(new) = start() else {
        t.check("забор: драйвер нового клиента запущен", false);
        return;
    };
    let p = new_handle(call1(sys::PORT_CREATE, 0));
    syscall(sys::PORT_BIND, [p, new.client, 1, 0]);
    let c = new.client;
    let half = blk::MAX_BYTES;
    fill(BLK_VA + half, len, |i| blk::pattern(SEED_NEW, i));
    let written = attach(&new, p)
        && blk_done(blk_call(
            p,
            c,
            blk_rq(blk::WRITE, 3, FENCE_SECTOR, max, half),
            &[],
        ))
        && blk_done(blk_call(p, c, blk_rq(blk::FLUSH, 4, 0, 0, 0), &[]));
    fill(BLK_VA, len, |_| 0);
    let landed = blk_done(blk_call(
        p,
        c,
        blk_rq(blk::READ, 5, FENCE_SECTOR, max, 0),
        &[],
    )) && holds(BLK_VA, len, |i| blk::pattern(SEED_NEW, i));
    close(c);
    let exited = process_code(clock, new.process, new.thread) == Some(0);
    free_queues(new.memory, exited);
    for h in [new.process, new.thread, new.control, p] {
        close(h);
    }
    t.check(
        "смена клиента — забор: запись прежнего не пришла после готовности нового драйвера",
        sent && gone && written && landed && exited,
    );
}

/// Сброс не подтвердился (заказ `reset-stall`): драйвер не выходит — выход отпустил бы окно
/// клиента и память очередей, куда устройство, может быть, ещё пишет, — и сообщает
/// супервизору `reset-failed`. Завершает его супервизор (исключение по `fault-test`), а
/// устройство сбрасывает следующий драйвер; только после этого память прежних свободна.
#[allow(clippy::too_many_arguments)]
fn stalled_reset_test(
    t: &mut Checks,
    log: u64,
    clock: u64,
    devs: u64,
    dma: u64,
    pkg: u64,
    window: u64,
    full: u32,
) {
    let sup = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let handler = new_handle(mint(sup, rights::WRITE, SUPERVISOR_BADGE, 0));
    let stuck = claim_virtio(devs, VIRTIO_BLOCK)
        .and_then(|(m, irq, _)| start_driver(log, clock, dma, pkg, "vblk", (m, irq), handler));
    t.check("драйвер virtio-blk перезапущен", stuck.is_some());
    let Some(stuck) = stuck else {
        close(handler);
        close(sup);
        return;
    };
    let p = new_handle(call1(sys::PORT_CREATE, 0));
    syscall(sys::PORT_BIND, [p, stuck.client, 1, 0]);
    syscall(sys::PORT_BIND, [p, stuck.control, 2, 0]);
    let gift = new_handle(dup(window, full)) as u32;
    let attached = blk_done(blk_call(
        p,
        stuck.client,
        blk_rq(blk::ATTACH, 1, 0, 0, BLK_WINDOW),
        &[gift],
    ));
    ch_write(stuck.control, b"reset-stall", &[]);
    // Заказ разобран раньше следующего запроса: пакеты порта — по порядку событий.
    let served = blk_done(blk_call(
        p,
        stuck.client,
        blk_rq(blk::READ, 2, blk::PROBE_SECTOR, 1, 0),
        &[],
    ));
    close(stuck.client);
    let mut buf = [0u8; 16];
    let failed =
        read_within(p, stuck.control, &mut buf).is_some_and(|n| &buf[..n] == b"reset-failed");
    let alive = call1(sys::PROCESS_INFO, stuck.process)[1] == process_state::ALIVE;
    t.check(
        "сброс не подтвердился: драйвер не вышел, супервизору — reset-failed",
        attached && served && failed && alive,
    );
    // Драйвер уже вышел (провал выше) — исключения не будет: не ждать его.
    let (caught, killed) = if alive {
        ch_write(stuck.control, b"fault-test", &[]);
        let e = ipc(sys::IPC_RECV, sup, 0, 0, [0; 7]);
        let caught =
            e.status == 0 && exception::is_exception(e.label()) && e.badge == SUPERVISOR_BADGE;
        ipc(
            sys::IPC_REPLY,
            0,
            exception::TERMINATE,
            1,
            [77, 0, 0, 0, 0, 0, 0],
        );
        (
            caught,
            process_code(clock, stuck.process, stuck.thread) == Some(77),
        )
    } else {
        (false, false)
    };
    // Устройство сбрасывает следующий драйвер — до этого память зависшего не освобождается.
    let next = claim_virtio(devs, VIRTIO_BLOCK)
        .and_then(|(m, irq, _)| start_driver(log, clock, dma, pkg, "vblk", (m, irq), 0));
    let reset = next.is_some_and(|n| {
        close(n.client);
        let code = process_code(clock, n.process, n.thread);
        free_queues(n.memory, reset_exit(code));
        for h in [n.process, n.thread, n.control] {
            close(h);
        }
        code == Some(0)
    });
    t.check(
        "супервизор завершил зависший драйвер, следующий сбросил устройство",
        caught && killed && reset,
    );
    // Память зависшего — только если следующий драйвер подтвердил сброс устройства.
    free_queues(stuck.memory, reset);
    for h in [stuck.process, stuck.thread, stuck.control, p, handler, sup] {
        close(h);
    }
}

/// Окна клиента блочного устройства у init: два наибольших запроса; второе — для барьера
/// `ATTACH`.
const BLK_WINDOW: u64 = 2 * blk::MAX_BYTES;
const BLK_VA: u64 = vm::MAP_BASE + (19 << 30);
const BLK_VA2: u64 = BLK_VA + BLK_WINDOW;
/// Срок ответа драйвера.
const BLK_WAIT_NS: u64 = 3_000_000_000;

fn blk_rq(op: u32, tag: u32, sector: u64, count: u32, offset: u64) -> blk::Request {
    blk::Request {
        op,
        tag,
        sector,
        count,
        offset,
    }
}

fn blk_send(client: u64, q: blk::Request, caps: &[u32]) -> bool {
    ok(ch_write(client, &q.to_bytes(), caps))
}

/// Следующий ответ драйвера; `None` — за `BLK_WAIT_NS` ответа нет или канал закрыт. Порт
/// `p` получает события клиентского конца.
fn blk_reply(p: u64, client: u64) -> Option<blk::Reply> {
    let mut buf = [0u8; blk::Reply::BYTES];
    loop {
        let [st, len, _, _] = ch_read(client, &mut buf, &mut [], 0);
        if st == 0 {
            return blk::Reply::from_bytes(&buf[..len as usize]);
        }
        if st as i64 != Error::WouldBlock.status() || port_wait(p, BLK_WAIT_NS).0 != 0 {
            return None;
        }
    }
}

/// Запрос, когда других в полёте нет, и ответ на него.
fn blk_call(p: u64, client: u64, q: blk::Request, caps: &[u32]) -> Option<blk::Reply> {
    if !blk_send(client, q, caps) {
        return None;
    }
    blk_reply(p, client).filter(|r| r.tag == q.tag)
}

fn blk_failed(r: Option<blk::Reply>, e: Error) -> bool {
    r.is_some_and(|r| i64::from(r.status) == e.status())
}

fn blk_done(r: Option<blk::Reply>) -> bool {
    r.is_some_and(|r| r.status == 0)
}

/// Ответы на `n` запросов с метками `first..first + n` (n ≤ 32): битовая карта успешных.
fn blk_collect(p: u64, client: u64, first: u32, n: u32) -> u32 {
    let mut seen = 0u32;
    for _ in 0..n {
        match blk_reply(p, client) {
            Some(r) if r.status == 0 && r.tag.wrapping_sub(first) < n => {
                seen |= 1 << (r.tag - first);
            }
            _ => break,
        }
    }
    seen
}

fn fill(va: u64, len: usize, f: impl Fn(usize) -> u8) {
    for i in 0..len {
        // SAFETY: окно отображено на запись, `va + len` — в его пределах.
        unsafe { ((va + i as u64) as *mut u8).write_volatile(f(i)) }
    }
}

fn holds(va: u64, len: usize, f: impl Fn(usize) -> u8) -> bool {
    // SAFETY: как в fill; устройство пишет в окно мимо компилятора — чтение volatile.
    (0..len).all(|i| unsafe { ((va + i as u64) as *const u8).read_volatile() } == f(i))
}

/// Блочное устройство (12.7, 20.3): драйвер virtio-blk в EL0 по протоколу `aid.block.Device`.
/// Окно клиента, чтение узора образа aidctl, запись со сбросом кэша (её aidctl потом найдёт в
/// образе), запросы в полёте и обратное давление, барьер `ATTACH`, отказы; клиент ушёл —
/// драйвер сбрасывает устройство и завершается. Нет устройства (UEFI, замеры) — пропуск.
#[allow(clippy::too_many_arguments)]
fn block_service_test(
    t: &mut Checks,
    log: u64,
    clock: u64,
    devs: u64,
    dma: u64,
    pkg: u64,
    proc_h: u64,
    online: u64,
) {
    let Some((m, irq, coherent)) = claim_virtio(devs, VIRTIO_BLOCK) else {
        write(log, "блочное устройство: virtio-blk нет — пропуск");
        return;
    };
    // DMA некогерентного устройства запрещён (ADR 041): драйвер не запустится.
    if !coherent {
        t.check(
            "некогерентный диск: драйвер не запустился (DMA запрещён)",
            start_driver(log, clock, dma, pkg, "vblk", (m, irq), 0).is_none(),
        );
        write(
            log,
            "блочное устройство: DMA некогерентного устройства запрещён — драйвер не запущен",
        );
        return;
    }
    // Копия регистров устройства — для `DMA_ADDR` в проверке ниже (адрес — для устройства).
    let probe = new_handle(dup(m, rights::READ));
    let drv = start_driver(log, clock, dma, pkg, "vblk", (m, irq), 0);
    t.check("драйвер virtio-blk запущен", drv.is_some());
    let Some(drv) = drv else {
        return;
    };
    let c = drv.client;
    let p = new_handle(call1(sys::PORT_CREATE, 0));
    syscall(sys::PORT_BIND, [p, c, 1, 0]);
    let call = |q: blk::Request| blk_call(p, c, q, &[]);
    let info = call(blk_rq(blk::INFO, 1, 0, 0, 0));
    t.check(
        "INFO: ёмкость образа, блок 512, запись и сброс кэша",
        info.is_some_and(|r| {
            r.status == 0
                && r.a == block::test_sectors()
                && r.b & 0xffff_ffff == blk::SECTOR
                && (r.b >> 32) & (blk::F_RO | blk::F_FLUSH) == blk::F_FLUSH
        }),
    );
    t.check(
        "READ до ATTACH — BAD_STATE",
        blk_failed(call(blk_rq(blk::READ, 2, 0, 1, 0)), Error::BadState),
    );
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    let window = new_handle(memobj(BLK_WINDOW));
    let second = new_handle(memobj(BLK_WINDOW));
    let mapped = ok(aspace_map(proc_h, window, BLK_VA, 0, BLK_WINDOW, rw))
        && ok(aspace_map(proc_h, second, BLK_VA2, 0, BLK_WINDOW, rw));
    t.check("окна отображены", mapped);
    if !mapped {
        return;
    }
    // Страницы окна — в обратном порядке: соседние в окне не соседние в памяти.
    for k in (0..BLK_WINDOW / 4096).rev() {
        fill(BLK_VA + k * 4096, 1, |_| 0);
    }
    let full = rights::MAP | rights::READ | rights::WRITE | rights::INSPECT | rights::TRANSFER;
    let gift = |mo: u64, mask: u32| new_handle(dup(mo, mask)) as u32;
    let attach = |tag: u32, size: u64, caps: &[u32]| {
        blk_call(p, c, blk_rq(blk::ATTACH, tag, 0, 0, size), caps)
    };
    t.check(
        "ATTACH без окна, больше объекта, без WRITE — отказ",
        blk_failed(attach(3, BLK_WINDOW, &[]), Error::InvalidArgs)
            && blk_failed(
                attach(4, BLK_WINDOW + 1, &[gift(window, full)]),
                Error::InvalidArgs,
            )
            && blk_failed(
                attach(5, BLK_WINDOW, &[gift(window, full & !rights::WRITE)]),
                Error::AccessDenied,
            ),
    );
    t.check(
        "ATTACH",
        blk_done(attach(6, BLK_WINDOW, &[gift(window, full)])),
    );
    t.check(
        "READ: узор образа aidctl",
        blk_done(call(blk_rq(blk::READ, 7, blk::PROBE_SECTOR, 1, 0)))
            && holds(BLK_VA, 512, |i| blk::pattern(blk::PROBE_SEED, i)),
    );
    // Запись и сброс кэша: aidctl найдёт эти секторы в образе после прогона.
    let len = blk::WRITE_COUNT as usize * blk::SECTOR as usize;
    let out = 0x4000;
    fill(BLK_VA + out, len, |i| blk::pattern(blk::WRITE_SEED, i));
    t.check(
        "WRITE и FLUSH",
        blk_done(call(blk_rq(
            blk::WRITE,
            8,
            blk::WRITE_SECTOR,
            blk::WRITE_COUNT,
            out,
        ))) && blk_done(call(blk_rq(blk::FLUSH, 9, 0, 0, 0))),
    );
    // Обратно — в другое место окна: смещение нечётное, данные пересекают границу страниц,
    // несмежных в памяти (адреса — `DMA_ADDR`), — драйвер обязан разбить их на куски.
    let pa = |off: u64| syscall(sys::DMA_ADDR, [dma, window, off, probe])[1];
    let edge = (1..BLK_WINDOW / 4096)
        .map(|k| k * 4096)
        .find(|&e| pa(e) != pa(e - 1) + 1)
        .unwrap_or(0x1_0000);
    let back = edge - 0x301;
    fill(BLK_VA + back, len, |_| 0);
    t.check(
        "READ записанного: нечётное смещение, через границу несмежных страниц",
        blk_done(call(blk_rq(
            blk::READ,
            10,
            blk::WRITE_SECTOR,
            blk::WRITE_COUNT,
            back,
        ))) && holds(BLK_VA + back, len, |i| blk::pattern(blk::WRITE_SEED, i)),
    );
    let max = (blk::MAX_BYTES / blk::SECTOR) as u32;
    t.check(
        "за концом устройства или окна — OUT_OF_RANGE",
        blk_failed(
            call(blk_rq(blk::READ, 11, block::test_sectors() - 1, 2, 0)),
            Error::OutOfRange,
        ) && blk_failed(
            call(blk_rq(blk::READ, 12, u64::MAX, 1, 0)),
            Error::OutOfRange,
        ) && blk_failed(
            call(blk_rq(blk::READ, 13, 0, 1, BLK_WINDOW - 256)),
            Error::OutOfRange,
        ),
    );
    // FLUSH — барьер (S2): поданный за записями без ожидания отвечается последним — после
    // того, как завершились все записи до него.
    let barrier_sent = (0..4u32).all(|k| {
        blk_send(c, blk_rq(blk::WRITE, 40 + k, 1024 + u64::from(k), 1, 0), &[])
    }) && blk_send(c, blk_rq(blk::FLUSH, 44, 0, 0, 0), &[]);
    let replies: [Option<blk::Reply>; 5] = core::array::from_fn(|_| blk_reply(p, c));
    t.check(
        "FLUSH за записями в полёте — ответ последним, все успешны",
        barrier_sent
            && replies.iter().all(|r| r.is_some_and(|r| r.status == 0))
            && replies[4].is_some_and(|r| r.tag == 44),
    );
    let garbage = ok(ch_write(c, b"blk", &[]))
        && blk_reply(p, c)
            .is_some_and(|r| r.tag == 0 && i64::from(r.status) == Error::InvalidArgs.status());
    t.check(
        "пустой, длиннее наибольшего, неизвестный и испорченный запросы — отказ",
        blk_failed(call(blk_rq(blk::READ, 14, 0, 0, 0)), Error::InvalidArgs)
            && blk_failed(
                call(blk_rq(blk::READ, 15, 0, max + 1, 0)),
                Error::InvalidArgs,
            )
            && blk_failed(call(blk_rq(99, 16, 0, 1, 0)), Error::NotSupported)
            && garbage,
    );
    // Наибольшее число запросов сразу: ответы — в любом порядке, у каждого свои данные.
    let n = blk::MAX_INFLIGHT as u32;
    let base = blk::WRITE_SECTOR - 4;
    fill(BLK_VA, n as usize * 512, |_| 0xee);
    let sent = (0..n).fold(true, |acc, i| {
        let q = blk_rq(
            blk::READ,
            100 + i,
            base + u64::from(i),
            1,
            u64::from(i) * 512,
        );
        blk_send(c, q, &[]) && acc
    });
    let seen = blk_collect(p, c, 100, n);
    let data = (0..u64::from(n)).all(|i| {
        let at = BLK_VA + i * 512;
        match (base + i).checked_sub(blk::WRITE_SECTOR) {
            Some(k) if k < u64::from(blk::WRITE_COUNT) => holds(at, 512, |j| {
                blk::pattern(blk::WRITE_SEED, k as usize * 512 + j)
            }),
            _ => holds(at, 512, |_| 0),
        }
    });
    t.check(
        "16 запросов в полёте: все ответы, данные каждого на месте",
        sent && seen == (1 << n) - 1 && data,
    );
    // Обратное давление: у наибольших запросов дескрипторов хватает на три в полёте —
    // остальные ждут в канале, пока завершения не вернут дескрипторы.
    let sent = (0..n).fold(true, |acc, i| {
        let q = blk_rq(
            blk::READ,
            200 + i,
            u64::from(i) * u64::from(max),
            max,
            u64::from(i % 2) * blk::MAX_BYTES,
        );
        blk_send(c, q, &[]) && acc
    });
    t.check(
        "16 наибольших запросов на всю тестовую область диска, обратное давление",
        sent && blk_collect(p, c, 200, n) == (1 << n) - 1,
    );
    // ATTACH — барьер: запрос до него пишет в прежнее окно, после — уже в новое.
    fill(BLK_VA, 512, |_| 0);
    fill(BLK_VA2, 512, |_| 0);
    let sent = blk_send(c, blk_rq(blk::READ, 300, blk::PROBE_SECTOR, 1, 0), &[])
        && blk_send(
            c,
            blk_rq(blk::ATTACH, 301, 0, 0, BLK_WINDOW),
            &[gift(second, full)],
        )
        && blk_send(c, blk_rq(blk::READ, 302, blk::WRITE_SECTOR, 1, 0), &[]);
    let order: [Option<u32>; 3] =
        core::array::from_fn(|_| blk_reply(p, c).filter(|r| r.status == 0).map(|r| r.tag));
    t.check(
        "ATTACH — барьер: ответы по порядку, данные — в своих окнах",
        sent && order == [Some(300), Some(301), Some(302)]
            && holds(BLK_VA, 512, |i| blk::pattern(blk::PROBE_SEED, i))
            && holds(BLK_VA2, 512, |i| blk::pattern(blk::WRITE_SEED, i)),
    );
    // После прямых проверок единственный канал переходит к сервису, который
    // откроет два раздела. Драйвер завершится после закрытия этого канала.
    syscall(sys::PORT_BIND, [0, c, 0, 0]);
    block::test(t, (log, clock, pkg), c, [window, second], online);
    let code = process_code(clock, drv.process, drv.thread);
    t.check("драйвер завершился за клиентом", code == Some(0));
    free_queues(drv.memory, reset_exit(code));
    for h in [drv.process, drv.thread, drv.control, p, probe] {
        close(h);
    }
    fence_test(t, clock, log, devs, dma, pkg, window, full);
    stalled_reset_test(t, log, clock, devs, dma, pkg, window, full);
    aspace_unmap(proc_h, BLK_VA, 2 * BLK_WINDOW);
    close(window);
    close(second);
    write(
        log,
        "блочное устройство: virtio-blk — чтение, запись со сбросом кэша, запросы в полёте, обратное давление, барьер ATTACH и отказы проверены",
    );
}

/// Точка входа: ядро передаёт в x0 адрес стартового сообщения.
///
/// # Safety
/// `start` указывает на `StartInfo::BYTES` читаемых байт, живущих всё время работы
/// программы (их кладёт в стек ядро, раздел 8.2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: адрес стартового сообщения — из x0, как обещает ядро (контракт _start).
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let (Some(log), Some(clock), Some(topo)) = (
        info.find(obj::LOG),
        info.find(obj::CLOCK),
        info.find(obj::TOPOLOGY),
    ) else {
        exit(91)
    };
    let proc_h = u64::from(info.find(obj::PROCESS).unwrap_or(0));
    ROOT_POOL.store(u64::from(info.find(obj::POOL).unwrap_or(0)), Ordering::Relaxed);
    let (log, clock, topo) = (u64::from(log), u64::from(clock), u64::from(topo));
    if service_requested() {
        service_mode(&info, log, clock, topo);
    }
    let mut t = Checks {
        log,
        passed: 0,
        failed: 0,
    };
    t.check(
        "запись в журнал",
        ok(write(
            log,
            "привет из EL0: init запущен, capabilities получены",
        )),
    );
    // Перевод строки в тексте программы не начинает строку журнала (ADR 042): машинную строку
    // не подделать — aidctl проверяет, что события `@aid:forged` нет.
    t.check(
        "журнал: перевод строки и управляющие символы экранированы",
        ok(write(log, "проверка журнала:\n@aid:forged by=init\x1b[2J")),
    );

    // Параметры ядра (`SYSTEM_ARGS`): строка — в буфер; мал — `BUFFER_TOO_SMALL` с нужной
    // длиной. Питание (`POWER`): здесь — только отказы (выключение кончило бы проверки).
    let mut args = [0u8; 1024];
    let [st, len, _, _] = syscall(sys::SYSTEM_ARGS, [args.as_mut_ptr() as u64, args.len() as u64, 0, 0]);
    let [st_q, need, _, _] = syscall(sys::SYSTEM_ARGS, [args.as_mut_ptr() as u64, 0, 0, 0]);
    let small = len == 0
        || failed_with(
            syscall(sys::SYSTEM_ARGS, [args.as_mut_ptr() as u64, 1, 0, 0]),
            Error::BufferTooSmall,
        );
    let small = small && st_q == 0 && need == len;
    t.check(
        "SYSTEM_ARGS: строка параметров ядра, вопрос о длине, малый буфер — BUFFER_TOO_SMALL",
        st == 0 && core::str::from_utf8(&args[..len as usize]).is_ok() && small,
    );
    // Отказы — только с неизвестной операцией: регрессия проверки capability не должна
    // выключить машину посреди проверок.
    let power = u64::from(info.find(obj::POWER).unwrap_or(0));
    let weak = new_handle(dup(power, rights::INSPECT));
    t.check(
        "POWER: неизвестная операция — INVALID_ARGS, не тот объект — WRONG_TYPE, без MANAGE — ACCESS_DENIED",
        power != 0
            && weak != 0
            && failed_with(syscall(sys::POWER, [power, 9, 0, 0]), Error::InvalidArgs)
            && failed_with(syscall(sys::POWER, [log, 9, 0, 0]), Error::WrongType)
            && failed_with(syscall(sys::POWER, [weak, 9, 0, 0]), Error::AccessDenied),
    );
    close(weak);

    // Сведения о ядре и топология.
    let [st, abi, feats, granule] = call1(sys::SYSTEM_INFO, 0);
    t.check(
        "SYSTEM_INFO",
        st == 0
            && abi == u64::from(ABI_VERSION)
            && feats & features::HANDLES != 0
            && feats & features::THREADS != 0
            && feats & features::SCHEDCTX != 0
            && feats & features::IPC != 0
            && feats & features::WAIT_ADDR != 0
            && feats & features::SPAWN != 0
            && feats & features::EXCEPTIONS != 0
            && feats & features::VM != 0
            && feats & features::LAUNCH != 0
            && feats & features::CHANNELS != 0
            && feats & features::EVENTS != 0
            && feats & features::DEVICES != 0
            && feats & features::RINGS != 0
            && feats & features::RING_MULTISHOT != 0
            && feats & features::SLEEP != 0
            && feats & features::RING_DRAIN != 0
            && feats & features::RING_FIXED != 0
            && feats & features::RING_DEADLINE != 0
            && feats & features::RING_POLL != 0
            && feats & features::RING_WAITING != 0
            && feats & features::RING_CHAIN != 0
            && feats & features::DMA_DOMAIN != 0
            && feats & features::MSI != 0
            && feats & features::PCI_BUS != 0
            && feats & features::PCI_BAR64 != 0
            && feats & features::PCI_ROOT_PORTS != 0
            && feats & features::IRQ_VECTORS != 0
            && feats & features::PCI_TREE != 0
            && feats & features::IRQ_DELIVERIES != 0
            && feats & features::IPC_CAPS != 0
            && feats & features::PORTS != 0
            && feats & features::SYSTEM != 0
            && feats & features::TRACE != 0
            && feats & features::CONSOLE != 0
            && feats & features::POOLS != 0
            && feats & features::CONSOLE_GUARD != 0
            && feats & features::DIAG != 0
            && feats & features::KLOG != 0
            && feats & features::WATCHDOG != 0
            && feats & features::HANDLE_LIST != 0
            && feats & features::SEAL != 0
            && feats & features::TERMINATE != 0
            && feats & features::CONSOLE_REDRAW != 0
            && feats & features::CHANNEL_WRITABLE != 0
            && feats & features::CONSOLE_QUIET != 0
            && feats & features::BOOTPKG_LIST != 0
            && feats & features::PAGER != 0
            && feats & features::FRAMEBUFFER != 0,
    );
    let [st, online, total, _] = call1(sys::TOPOLOGY_INFO, topo);
    t.check("TOPOLOGY_INFO", st == 0 && online >= 1 && total >= online);
    let (mut a, mut c, mut n, mut g) = ([0u8; 20], [0u8; 20], [0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &[
            "ABI ",
            decimal(abi, &mut a),
            ", ЦП-ядер в сети: ",
            decimal(online, &mut c),
            " из ",
            decimal(total, &mut n),
            ", гранула ",
            decimal(granule / 1024, &mut g),
            " КиБ",
        ],
    );
    let [s0, t0, _, _] = call1(sys::CLOCK_READ, clock);
    let [s1, t1, _, _] = call1(sys::CLOCK_READ, clock);
    t.check("CLOCK_READ", s0 == 0 && s1 == 0 && t1 >= t0);
    trace_test(&mut t, u64::from(info.find(obj::TRACE).unwrap_or(0)), proc_h, total);
    // В системе без тика до первого сна таймер мог ещё не сработать
    // (например, при aid.selftest=brk). Снимок CPU и IRQ проверяет
    // ненулевые счётчики после пробуждения по сроку CLOCK_SLEEP.
    sleep_test(&mut t, log, clock);
    let diag_h = u64::from(info.find(obj::DIAG).unwrap_or(0));
    let devs_h = u64::from(info.find(obj::DEVICES).unwrap_or(0));
    let sys_view = SysView { feats, granule, online, total };
    let init_pid = diag_test(&mut t, diag_h, log, devs_h, proc_h, &sys_view);
    log_read_test(&mut t, log, clock, proc_h, init_pid);
    watchdog_test(&mut t, power, log);
    handle_list_test(&mut t, log, clock);
    framebuffer::test(&mut t, devs_h);

    // Дескриптор проверяется целиком: тип, номер, старшие биты регистра.
    t.check(
        "тип объекта",
        failed_with(call1(sys::CLOCK_READ, log), Error::WrongType),
    );
    t.check(
        "дескриптор 0",
        failed_with(call1(sys::CLOCK_READ, 0), Error::InvalidHandle),
    );
    t.check(
        "индекс вне таблицы",
        failed_with(call1(sys::CLOCK_READ, 0xffff_ffff), Error::InvalidHandle),
    );
    t.check(
        "старшие биты регистра",
        failed_with(
            call1(sys::CLOCK_READ, clock | 1 << 32),
            Error::InvalidHandle,
        ),
    );

    // Права только сужаются.
    let ro = new_handle(dup(log, rights::INSPECT));
    let [st, kind, granted, _] = inspect(ro);
    t.check(
        "HANDLE_DUP с сужением",
        st == 0 && kind == u64::from(obj::LOG) && granted == u64::from(rights::INSPECT),
    );
    t.check(
        "без WRITE писать нельзя",
        failed_with(write(ro, "x"), Error::AccessDenied),
    );
    t.check(
        "без DUPLICATE копий нет",
        failed_with(dup(ro, rights::SAME), Error::AccessDenied),
    );
    t.check(
        "неизвестные биты маски",
        failed_with(dup(log, 1 << 20), Error::InvalidArgs),
    );
    let same_h = new_handle(dup(log, rights::SAME));
    let [st, _, same, _] = inspect(same_h);
    let [_, _, orig, _] = inspect(log);
    t.check("маска SAME сохраняет права", st == 0 && same == orig);
    close(same_h);

    // Закрытый дескриптор мёртв навсегда, даже когда слот снова занят.
    t.check("HANDLE_CLOSE", ok(close(ro)));
    t.check(
        "повторное закрытие",
        failed_with(close(ro), Error::InvalidHandle),
    );
    t.check(
        "закрытый дескриптор",
        failed_with(inspect(ro), Error::InvalidHandle),
    );

    // Бэдж ставится один раз.
    let badged = new_handle(mint(log, rights::SAME, 0xb4d6e, 0));
    t.check("HANDLE_MINT с бэджем", badged != 0);
    t.check(
        "бэдж не перевыпускается",
        failed_with(mint(badged, rights::SAME, 1, 0), Error::BadState),
    );
    t.check("закрыть копию с бэджем", ok(close(badged)));

    // Отзыв: выданное через отзыватель и все копии выданного умирают разом.
    let rv = new_handle(call1(sys::REVOKER_CREATE, 0));
    t.check("REVOKER_CREATE", rv != 0);
    let grant = new_handle(mint(log, rights::WRITE | rights::DUPLICATE, 0, rv));
    let copy = new_handle(dup(grant, rights::WRITE));
    t.check(
        "запись через выданную capability",
        ok(write(
            grant,
            "запись через capability, выданную через отзыватель",
        )),
    );
    let weak = new_handle(dup(rv, rights::DUPLICATE));
    t.check(
        "REVOKE без MANAGE",
        failed_with(call1(sys::REVOKE, weak), Error::AccessDenied),
    );
    t.check("REVOKE", ok(call1(sys::REVOKE, rv)));
    t.check(
        "отозванная мертва",
        failed_with(write(grant, "x"), Error::InvalidHandle),
    );
    t.check(
        "копия отозванной мертва",
        failed_with(write(copy, "x"), Error::InvalidHandle),
    );
    t.check("исходная жива", ok(inspect(log)));
    let later = new_handle(mint(log, rights::WRITE, 0, rv));
    t.check("выдача в новой эпохе", ok(inspect(later)));
    // Последний дескриптор отзывателя закрыт — выданное через него недействительно.
    close(weak);
    close(rv);
    t.check(
        "отзыватель уничтожен",
        failed_with(inspect(later), Error::InvalidHandle),
    );

    // Цепочка делегирования: до 4 отзывателей, отзыв любого звена убивает конец.
    let mut rvs = [0u64; 5];
    for r in &mut rvs {
        *r = new_handle(call1(sys::REVOKER_CREATE, 0));
    }
    let mut chain = [0u64; 4];
    let mut h = log;
    for (link, r) in chain.iter_mut().zip(&rvs) {
        h = new_handle(mint(h, rights::SAME, 0, *r));
        *link = h;
    }
    t.check("цепочка из 4 отзывателей", ok(inspect(h)));
    t.check(
        "пятое звено",
        failed_with(mint(h, rights::SAME, 0, rvs[4]), Error::NoResources),
    );
    call1(sys::REVOKE, rvs[2]);
    t.check(
        "отзыв звена в середине",
        failed_with(inspect(chain[3]), Error::InvalidHandle) && ok(inspect(chain[1])),
    );
    for h in chain.iter().chain(&rvs) {
        close(*h);
    }

    // Исчерпание CSpace: отказ NO_RESOURCES, а не сбой; после закрытия место есть.
    let mut flood = [0u64; FLOOD_MAX];
    let mut used = 0;
    let mut last = [0u64; 4];
    while used < FLOOD_MAX {
        last = dup(clock, rights::READ);
        if !ok(last) {
            break;
        }
        flood[used] = last[1];
        used += 1;
    }
    t.check(
        "CSpace полна",
        used >= 200 && failed_with(last, Error::NoResources),
    );
    for h in &flood[..used] {
        close(*h);
    }
    let again = new_handle(dup(clock, rights::READ));
    t.check("место после закрытия", again != 0 && ok(close(again)));

    // Неизвестный вызов должен вернуть ошибку, а не уронить ядро.
    t.check(
        "неизвестный вызов",
        failed_with(call1(0xdead, 0), Error::NotSupported),
    );

    t.check("capability на свой процесс", proc_h != 0);
    threads_test(&mut t, log, clock, proc_h, online);
    let ctl_h = u64::from(info.find(obj::SCHED_CONTROL).unwrap_or(0));
    t.check("capability SchedControl", ctl_h != 0);
    schedctx_test(&mut t, log, clock, proc_h, ctl_h, online);
    let pkg_h = u64::from(info.find(obj::BOOT_PACKAGE).unwrap_or(0));
    schedctx_lifecycle_test(&mut t, clock, proc_h, pkg_h);
    let self_h = u64::from(info.find(obj::THREAD).unwrap_or(0));
    t.check("capability на главный поток", self_h != 0);
    // Домашнее ЦП-ядро — в x4 ответа THREAD_INFO.
    let main_core = ipc_raw(sys::THREAD_INFO, self_h, [0; 7]).w[3];
    sched_budget::check(&mut t, clock, proc_h, ctl_h, main_core, online);
    ipc_test(&mut t, log, clock, proc_h, ctl_h, online, main_core);
    let trace_h = u64::from(info.find(obj::TRACE).unwrap_or(0));
    percore_server_test(&mut t, clock, trace_h, proc_h, ctl_h, online);
    abandon_test(&mut t, clock, proc_h);
    sync_test(&mut t, log, clock, proc_h, online);
    t.check("capability на загрузочный пакет", pkg_h != 0);
    spawn_test(&mut t, log, clock, ctl_h, pkg_h, online, main_core);
    ipc_caps_test(&mut t, log, clock, proc_h, ctl_h, pkg_h, main_core);
    spawn_rollback_test(&mut t, log, clock, proc_h, pkg_h);
    spawn_args_test(&mut t, log, clock, pkg_h);
    bootpkg_list_test(&mut t, pkg_h);
    seal_test(&mut t, log, clock, pkg_h);
    exit_release_test(&mut t, log, clock, ctl_h, pkg_h, online, main_core);
    terminate_test(&mut t, log, clock, ctl_h, pkg_h, online, main_core);
    channel_flow_test(&mut t, log, clock, proc_h, ctl_h, online, main_core);
    exception_test(&mut t, log, clock, pkg_h);
    exc_handler_leak_test(&mut t, proc_h);
    vm_test(&mut t, log, clock, proc_h, pkg_h);
    pager::test(&mut t, log, clock, proc_h, pkg_h, granule);
    vm_tables_test(&mut t, log, proc_h);
    memobj_race_test(&mut t, log, clock, proc_h, ctl_h, online, main_core);
    retire_race_test(&mut t, log, clock, proc_h, ctl_h, online, main_core);
    regions_latency_test(&mut t, log, clock, proc_h, ctl_h, online, main_core);
    timer_share_test(&mut t, log, clock, proc_h, ctl_h, pkg_h, main_core);
    pool_test(&mut t, log, clock, proc_h, pkg_h, granule);
    launch_test(&mut t, log, clock, proc_h, pkg_h);
    channel_test(&mut t, log, clock, proc_h, pkg_h);
    events_test(&mut t, log, clock);
    ring_test(&mut t, log, clock, proc_h);
    multishot_test(&mut t, log, proc_h);
    ring_sleep_test(&mut t, clock, proc_h, ctl_h, online, main_core);
    ring_drain_test(&mut t, clock, proc_h);
    ring_fixed_test(&mut t, clock, proc_h);
    ring_deadline_test(&mut t, clock, proc_h);
    ring_poll_test(&mut t, clock, proc_h, ctl_h, online);
    ring_chain_test(&mut t, clock, proc_h);
    ring_wait_test(&mut t, clock, proc_h);
    ring_ipc_test(&mut t, log, clock, proc_h, ctl_h, main_core, pkg_h);
    ringcheck_test(&mut t, log, clock, pkg_h);
    ring_poll_owner_test(&mut t, log, clock, proc_h, ctl_h, pkg_h, online, main_core);
    ring_poll_teardown_test(&mut t, log, clock, proc_h, ctl_h, pkg_h, online, main_core);
    ring_poll_window_test(&mut t, clock, proc_h, ctl_h, online, main_core);
    ring_submit_bound_test(&mut t, clock, proc_h, ctl_h, online, main_core);
    port_test(&mut t, proc_h, pkg_h);
    channel_cycle_test(&mut t, proc_h);
    unstarted_nest_test(&mut t);
    process_name_test(&mut t);
    let devs_h = u64::from(info.find(obj::DEVICES).unwrap_or(0));
    let dma_h = u64::from(info.find(obj::DMA).unwrap_or(0));
    device_test(&mut t, log, devs_h, dma_h, diag_h);
    console_write_test(&mut t, log, devs_h);
    uart_driver_test(&mut t, log, clock, devs_h, dma_h, pkg_h);
    log_budget_test(&mut t, log, clock, ctl_h, pkg_h, main_core);
    pci_bus_test(&mut t, log, clock, devs_h, dma_h, pkg_h);
    dma_domain_test(&mut t, log, clock, proc_h, devs_h);
    msix::check(&mut t, log, devs_h);
    shared_sid_test(&mut t, log, devs_h);
    tty_test(&mut t, log, clock, pkg_h, power, devs_h);
    if has_arg("aid.kbd_test=1") || has_arg("aid.kbd_test=no-smmu") {
        let s = Service::new(&info, log, clock, topo);
        s.screen_test(&mut t);
        close(s.port);
    }
    console_service_test(&mut t, log, clock, devs_h, dma_h, pkg_h, topo);
    block_service_test(&mut t, log, clock, devs_h, dma_h, pkg_h, proc_h, online);
    rng::test(&mut t, log, clock, devs_h, dma_h, pkg_h);
    net::test(&mut t, log, clock, devs_h, dma_h, pkg_h);
    gpu::test(&mut t, log, clock, devs_h, dma_h, pkg_h);
    files::test(&mut t, log, clock, pkg_h, proc_h);
    fuzz_test(&mut t, clock, log, pkg_h, diag_h);
    // Пакетный монитор (В10): после проверок, до выхода init.
    let mut mon_args = [0u8; 1024];
    if let Some(list) = arg_value("aid.mon", &mut mon_args) {
        let trace_h = u64::from(info.find(obj::TRACE).unwrap_or(0));
        let code = run_mon(log, clock, pkg_h, diag_h, trace_h, 0, list, None);
        t.check("aid.mon: пакетный монитор отработал (код 0)", code == Some(0));
    }

    let (mut p, mut f, mut u) = ([0u8; 20], [0u8; 20], [0u8; 20]);
    write_parts(
        log,
        &[
            "проверки: пройдено ",
            decimal(t.passed, &mut p),
            ", провалено ",
            decimal(t.failed, &mut f),
            "; дескрипторов до исчерпания CSpace: ",
            decimal(used as u64, &mut u),
        ],
    );
    exit(t.failed)
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
