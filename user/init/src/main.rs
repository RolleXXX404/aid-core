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

use core::arch::asm;
use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use aid_abi::{
    ABI_VERSION, ANY_CORE, Error, channel, exception, features, obj, process_state, rights, ring,
    sys, thread_state, timer, vm,
};
use aid_sys::{
    Ring, call1, decimal, exit, failed_with, ipc, ipc_raw, new_handle, ok, start_info, syscall,
    syscall8, write, write_parts,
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
            " ЦП-ядрах, барьер пройден; время ЦП рабочих — от ",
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

/// Ждать `ns`, уступая ЦП-ядро (вызова «сон» пока нет — таймеры придут в M3).
/// Подождать `ns`: сон по часам (`CLOCK_SLEEP`) оставляет ЦП-ядро другим потокам. Срок не
/// взвёлся (квота таймеров ЦП-ядра) — уступать ЦП-ядро до срока.
fn sleep_ns(clock: u64, ns: u64) {
    let t0 = now(clock);
    if !ok(aid_sys::sleep(clock, ns)) {
        while now(clock).saturating_sub(t0) < ns {
            call1(sys::THREAD_YIELD, 0);
        }
    }
}

/// Дождаться завершения потоков (не дольше 10 с).
fn wait_dead(clock: u64, handles: &[u64]) -> bool {
    let t0 = now(clock);
    loop {
        if handles
            .iter()
            .all(|&h| call1(sys::THREAD_INFO, h)[1] == thread_state::DEAD)
        {
            return true;
        }
        if now(clock).saturating_sub(t0) > 10_000_000_000 {
            return false;
        }
        call1(sys::THREAD_YIELD, 0);
    }
}

/// Поток-крутилка со стеком `slot`, привязанный к контексту `sc`, запущенный.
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

fn spawn_spinner(proc_h: u64, slot: usize, sc: u64) -> u64 {
    let top = STACKS[slot].0.get() as u64 + WORKER_STACK as u64;
    let th = new_handle(syscall(
        sys::THREAD_CREATE,
        [proc_h, spinner as *const () as u64, top, 0],
    ));
    if th != 0 && ok(syscall(sys::SCHEDCTX_BIND, [sc, th, 0, 0])) {
        call1(sys::THREAD_START, th);
    }
    th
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
    let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    configure(ctl_h, sc, 1024, 3_000_000, 0, 0, core);
    let top = STACKS[slot].0.get() as u64 + WORKER_STACK as u64;
    let th = new_handle(syscall(
        sys::THREAD_CREATE,
        [proc_h, echo_server as *const () as u64, top, ep],
    ));
    syscall(sys::SCHEDCTX_BIND, [sc, th, 0, 0]);
    call1(sys::THREAD_START, th);
    (th, sc)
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
        "capabilities в сообщении — пока нет",
        ipc_raw((1 << 20) | sys::IPC_CALL, ep, [0; 7]).status == Error::NotSupported.status(),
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
    syscall8(
        sys::PROCESS_SPAWN,
        [
            pkg,
            name.as_ptr() as u64,
            name.len() as u64,
            caps.as_ptr() as u64,
            caps.len() as u64,
            sc,
            0,
            0,
        ],
    )
}

/// Процесс echo на ЦП-ядре `core`: точка входа для приёма и журнал — ему, ничего больше.
fn spawn_echo_process(pkg: u64, ctl_h: u64, ep: u64, log: u64, core: u64) -> (u64, u64, u64) {
    let srv_ep = new_handle(dup(ep, rights::READ | rights::TRANSFER));
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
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
            2 => t.check(
                "без обработчика процесс завершает ядро (код −11)",
                process_code(clock, proc_h, th) == Some(-11),
            ),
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
    let mo = new_handle(call1(sys::MEMOBJ_CREATE, SIZE));
    t.check(
        "MEMOBJ_CREATE",
        mo != 0 && call1(sys::MEMOBJ_INFO, mo) == [0, SIZE, 0, 0],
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
        "слишком большой объект",
        failed_with(call1(sys::MEMOBJ_CREATE, 1 << 40), Error::OutOfRange),
    );
    let pop = new_handle(call1(sys::MEMOBJ_CREATE, 128 << 10));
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
    let shared = new_handle(call1(sys::MEMOBJ_CREATE, vm::ALIGN));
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
    ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]);
    t.check(
        "запись потомка видна родителю",
        peek(va(6), 1024) == expected,
    );
    t.check(
        "shm завершился (код 0)",
        process_code(clock, child, th) == Some(0),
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

/// Сборка процесса в EL0 (8.2): init сам грузит echo через aid-launch — пустой процесс,
/// объекты памяти под сегменты и стек, релокации, перемещённые capabilities, поток.
fn launch_test(t: &mut Checks, log: u64, clock: u64, proc_h: u64, pkg: u64) {
    let launcher = aid_launch::Launcher {
        own_process: proc_h,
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

/// Фаззер (раздел 21.4): случайные вызовы без ожидания над своими объектами. Ядро не падает
/// и отвечает только статусами из `Error`; что объекты не потерялись, сверяют счётчики в
/// конце работы init.
fn fuzz_test(t: &mut Checks, clock: u64, log: u64, pkg: u64) {
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let child_clock = new_handle(dup(clock, rights::READ | rights::TRANSFER));
    let [st, proc_h, th, _] = spawn(pkg, "fuzz", &[child_log as u32, child_clock as u32], 0);
    if st != 0 {
        close(child_log);
        close(child_clock);
        t.check("фаззер запущен", false);
        return;
    }
    t.check(
        "фаззер отработал и вышел сам",
        wait_dead(clock, &[th]) && thread_code(th) == 0,
    );
    close(th);
    close(proc_h);
}

/// Не запущенный процесс (ADR 026): его CSpace держат ссылки на него, а не потоки, — ни он
/// сам, ни его поток не кладутся ни в канал, ни в его же CSpace; концы каналов — можно.
fn unstarted_nest_test(t: &mut Checks, proc_h: u64) {
    let name = b"empty";
    let [st, child, _, _] = syscall8(
        sys::PROCESS_CREATE,
        [
            proc_h,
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
    let mo = new_handle(call1(sys::MEMOBJ_CREATE, size));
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
    let mut b = [0u64; 8];
    b[0] = aid_abi::ipc::MsgInfo::new(label, words.len() as u8).encode();
    b[1..1 + words.len()].copy_from_slice(words);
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
    let bmo = new_handle(call1(sys::MEMOBJ_CREATE, vm::ALIGN));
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
    r.push(&sqe(sys::IPC_CALL, 0, 1, [ep, m.as_ptr() as u64, 0, 0, 0, 0]));
    r.enter(1, 1, 0);
    t.check(
        "IPC_CALL из кольца: ответ потока-сервера — в буфере",
        take_msg(&mut r, 1).is_some_and(|(i, w, _, _)| i == info(42, 7) && w == [2, 3, 4, 1, 1, 1, 0]),
    );
    // Ждущий ответа вызов держит цепочку: следующее звено — после ответа.
    r.push(&sqe(sys::IPC_CALL, ring::LINK, 2, [ep, m.as_ptr() as u64, 0, 0, 0, 0]));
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
    r.push(&sqe(sys::IPC_CALL, 0, 4, [ep, die.as_ptr() as u64, 0, 0, 0, 0]));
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
    r.push(&sqe(sys::IPC_RECV, ring::MULTISHOT, 10, [ep2, 0, 0, 0, 0, 0]));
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
    r.push(&sqe(sys::IPC_REPLY, 0, 11, [token, answer.as_ptr() as u64, 0, 0, 0, 0]));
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
    r.push(&sqe(sys::IPC_REPLY, 0, 12, [token, answer.as_ptr() as u64, 0, 0, 0, 0]));
    r.push(&sqe(sys::IPC_REPLY, 0, 13, [0xdead_0001, answer.as_ptr() as u64, 0, 0, 0, 0]));
    r.enter(2, 2, 0);
    t.check(
        "IPC_REPLY в кольце: использованное и чужое право — BAD_STATE",
        next_is(&mut r, 12, Error::BadState.status()) && next_is(&mut r, 13, Error::BadState.status()),
    );
    r.cancel(10);
    let stopped = next_is(&mut r, 10, cancelled);

    // Кольцо — кольцу: получатель и клиент в одном кольце.
    let ep3 = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let q = msg_block(21, &[100]);
    r.push(&sqe(sys::IPC_RECV, 0, 20, [ep3, 0, 0, 0, 0, 0]));
    r.push(&sqe(sys::IPC_CALL, 0, 21, [ep3, q.as_ptr() as u64, 0, 0, 0, 0]));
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
    r.push(&sqe(sys::IPC_CALL, 0, 24, [ep3, q.as_ptr() as u64, 0, 0, 0, 0]));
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
        req.is_some() && undone && next_is(&mut r, 25, 0) && r.pop().is_none()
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
    r.push(&sqe(sys::IPC_SEND, 0, 30, [ep4, s6.as_ptr() as u64, 0, 0, 0, 0]));
    r.push(&sqe(sys::IPC_CALL, 0, 31, [ep4, s6.as_ptr() as u64, 0, 0, 0, 0]));
    r.enter(2, 0, 0);
    let c = r.cancel(31);
    let undone = ok(c) && next_is(&mut r, 31, cancelled);
    r.push(&sqe(sys::IPC_SEND, 0, 32, [ep4, s9.as_ptr() as u64, 0, 0, 0, 0]));
    r.enter(1, 0, 0);
    let first = ipc(sys::IPC_RECV, ep4, 0, 0, [0; 7]);
    let second = ipc(sys::IPC_RECV, ep4, 0, 0, [0; 7]);
    let third = ipc(sys::IPC_RECV, ep4, 0, 0, [0; 7]);
    r.push(&sqe(sys::IPC_TRY_SEND, 0, 33, [ep4, s9.as_ptr() as u64, 0, 0, 0, 0]));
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
    r.push(&sqe(sys::IPC_SEND, 0, 41, [ep4, s6.as_ptr() as u64, 0, 0, 0, 0]));
    r.enter(2, 0, 0);
    close(ep3);
    close(ep4);
    t.check(
        "IPC в кольце: закрытая точка входа — PEER_CLOSED",
        next_is(&mut r, 40, peer_closed) && next_is(&mut r, 41, peer_closed),
    );

    // Буферы под ответ: группы нет — BAD_STATE, мал буфер — BUFFER_TOO_SMALL, свободных нет
    // — NO_RESOURCES.
    r.push(&sqe(sys::IPC_CALL, 0, 50, [ep, m.as_ptr() as u64, 3, 0, 0, 0]));
    r.push(&sqe(sys::IPC_CALL, 0, 51, [ep, m.as_ptr() as u64, 1, 0, 0, 0]));
    r.enter(2, 2, 0);
    let groups = next_is(&mut r, 50, Error::BadState.status())
        && next_is(&mut r, 51, Error::BufferTooSmall.status());
    r.buffers(2, bufs + 20 * BUF, BUF, 1);
    let ep5 = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    r.push(&sqe(sys::IPC_CALL, 0, 52, [ep5, m.as_ptr() as u64, 2, 0, 0, 0]));
    r.push(&sqe(sys::IPC_CALL, 0, 53, [ep5, m.as_ptr() as u64, 2, 0, 0, 0]));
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
    let too_small = r
        .pop()
        .is_some_and(|c| c.user_data == 11 && i64::from(c.status) == Error::BufferTooSmall.status() && c.values == [6, 0]);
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
    n == want.len()
        && c.iter()
            .zip(want)
            .all(|(c, &w)| i64::from(c.status) == w)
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
            sqe(sys::MEMOBJ_CREATE, ring::LINK, 1, [vm::ALIGN, 0, 0, 0, 0, 0]),
            sqe(sys::MEMOBJ_INFO, ring::LINK, 2, [res(0, 0), 0, 0, 0, 0, 0]),
            sqe(sys::HANDLE_CLOSE, 0, 3, [res(0, 0), 0, 0, 0, 0, 0]),
        ],
    );
    t.check(
        "RESULT: дескриптор из звена — следующему",
        statuses(&c, n, &[0, 0, 0])
            && c[1].values[0] == vm::ALIGN
            && failed_with(call1(sys::MEMOBJ_INFO, c[0].values[0]), Error::InvalidHandle),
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
    let code = new_handle(call1(sys::MEMOBJ_CREATE, vm::ALIGN));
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
                [proc_h, name.as_ptr() as u64, name.len() as u64, 0, 0, 0],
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
    // процесса не остаётся — 12 повторов при 8 слотах процессов.
    let mut rolled = true;
    for _ in 0..12 {
        let (c, n) = chain(&mut r, &build(vm::MAP_BASE + 1));
        rolled &= statuses(&c, n, &[cancelled, cancelled, invalid, cancelled])
            && c[0].values == [0, 0];
    }
    t.check("UNDO: сбой звена откатывает процесс (12 раз при 8 слотах)", rolled);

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
                [proc_h, name.as_ptr() as u64, name.len() as u64, 0, 0, 0],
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
    let page = new_handle(call1(sys::MEMOBJ_CREATE, vm::ALIGN));
    let va = vm::MAP_BASE + (12 << 30);
    let map = sqe(sys::ASPACE_MAP, lu, 30, [proc_h, page, va, 0, vm::ALIGN, rw]);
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

    // UNDO без LINK, у необратимой операции и ждущая операция в придержанной цепочке —
    // INVALID_ARGS (и откат того, что успело).
    let nh = new_handle(call1(sys::NOTIFY_CREATE, 0));
    let (c1, n1) = chain(
        &mut r,
        &[sqe(sys::MEMOBJ_CREATE, ring::UNDO, 40, [vm::ALIGN, 0, 0, 0, 0, 0])],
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
            sqe(sys::MEMOBJ_CREATE, lu, 43, [vm::ALIGN, 0, 0, 0, 0, 0]),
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
    long[0] = sqe(sys::MEMOBJ_CREATE, lu, 50, [vm::ALIGN, 0, 0, 0, 0, 0]);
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
    let mo = new_handle(call1(sys::MEMOBJ_CREATE, size));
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
    let mo2 = new_handle(call1(sys::MEMOBJ_CREATE, vm::ALIGN));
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
    let mo = new_handle(call1(sys::MEMOBJ_CREATE, size));
    let bmo = new_handle(call1(sys::MEMOBJ_CREATE, vm::ALIGN));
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
const VIRTIO_CONSOLE: u64 = 3;

fn mmio_read(m: u64, off: u64) -> u64 {
    syscall(sys::MMIO_READ, [m, off, 4, 0])[1]
}

/// Устройства для драйверов EL0 (12): обойти список, взять каждое устройство и прочитать
/// его регистры; DMA-адрес страницы объекта памяти.
fn device_test(t: &mut Checks, log: u64, devs: u64, dma: u64) {
    t.check("capability на устройства и DMA", devs != 0 && dma != 0);
    let (mut seen, mut virtio, mut consoles, mut modern) = (0u64, 0u64, 0u64, 0u64);
    for i in 0..32 {
        let [st, kind, _, _] = syscall(sys::DEVICE_INFO, [devs, i, 0, 0]);
        if st != 0 {
            break;
        }
        seen += 1;
        let [st, m, irq, _] = syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]);
        if st != 0 || kind != aid_abi::device::VIRTIO_MMIO {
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
            t.check(
                "регистры — только в пределах устройства",
                failed_with(
                    syscall(sys::MMIO_READ, [m, 0x1000, 4, 0]),
                    Error::OutOfRange,
                ) && failed_with(syscall(sys::MMIO_READ, [m, 0x02, 4, 0]), Error::InvalidArgs),
            );
        }
        close(m);
        close(irq);
    }
    t.check("устройства найдены", seen > 0 && virtio == seen);
    t.check("virtio 1.x (не устаревший интерфейс)", modern == virtio);
    t.check("одна консоль virtio", consoles == 1);
    let mo = new_handle(call1(sys::MEMOBJ_CREATE, vm::ALIGN));
    let [st, pa, _, _] = syscall(sys::DMA_ADDR, [dma, mo, 0, 0]);
    let [_, pa2, _, _] = syscall(sys::DMA_ADDR, [dma, mo, 0x123, 0]);
    t.check(
        "DMA_ADDR: адрес страницы объекта",
        st == 0 && pa != 0 && pa.is_multiple_of(4096) && pa2 == pa + 0x123,
    );
    t.check(
        "DMA_ADDR без capability Dma",
        failed_with(syscall(sys::DMA_ADDR, [mo, mo, 0, 0]), Error::WrongType),
    );
    // Устройство пишет в память: без WRITE на объект адреса DMA нет.
    let ro = new_handle(dup(mo, rights::MAP | rights::READ));
    t.check(
        "DMA_ADDR без WRITE на объект",
        failed_with(syscall(sys::DMA_ADDR, [dma, ro, 0, 0]), Error::AccessDenied),
    );
    close(ro);
    close(mo);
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

/// Запущенный драйвер консоли.
struct Console {
    process: u64,
    thread: u64,
    /// Управляющий канал и клиентский конец (у init, пока не отдан оболочке).
    control: u64,
    client: u64,
    memory: u64,
}

/// Запустить драйвер virtio-console: взять устройство, дать драйверу объект памяти под
/// очереди, назначить супервизора обработчиком его исключений, отправить конфигурацию.
fn start_console(log: u64, devs: u64, dma: u64, pkg: u64, supervisor: u64) -> Option<Console> {
    let mut device = None;
    for i in 0..32 {
        let [st, m, irq, _] = syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]);
        if st != 0 {
            continue;
        }
        if device.is_none() && mmio_read(m, 0x08) == VIRTIO_CONSOLE {
            device = Some((m, irq));
        } else {
            close(m);
            close(irq);
        }
    }
    let (mmio, irq) = device?;
    let memory = new_handle(call1(sys::MEMOBJ_CREATE, vm::ALIGN));
    let [_, control, ctl_b, _] = call1(sys::CHANNEL_CREATE, 0);
    let [_, client, cli_b, _] = call1(sys::CHANNEL_CREATE, 0);
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let r = spawn(pkg, "vcon", &[child_log as u32, ctl_b as u32], 0);
    if !ok(r) {
        return None;
    }
    let (process, thread) = (r[1], r[2]);
    syscall(sys::EXCEPTION_SET, [process, supervisor, 0, 0]);
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    aspace_map(process, memory, vm::MAP_BASE, 0, vm::ALIGN, rw);
    let dma_gift = new_handle(dup(dma, rights::MANAGE | rights::TRANSFER));
    let mem_gift = new_handle(dup(
        memory,
        rights::MAP | rights::READ | rights::WRITE | rights::TRANSFER,
    ));
    let gifts = [
        mmio as u32,
        irq as u32,
        dma_gift as u32,
        mem_gift as u32,
        cli_b as u32,
    ];
    ch_write(control, &vm::MAP_BASE.to_le_bytes(), &gifts);
    let mut buf = [0u8; 16];
    let mut caps = [0u32; 1];
    let [st, len, _, _] = ch_read(control, &mut buf, &mut caps, channel::WAIT);
    (st == 0 && &buf[..len as usize] == b"ready").then_some(Console {
        process,
        thread,
        control,
        client,
        memory,
    })
}

/// Консоль под супервизором (12.7): драйвер падает → супервизор узнаёт об этом сообщением
/// об исключении, завершает драйвер и перезапускает его; клиенты видят PEER_CLOSED и
/// переподключаются. Затем консоль получает оболочка и выполняет сценарий aidctl.
fn console_service_test(
    t: &mut Checks,
    log: u64,
    clock: u64,
    devs: u64,
    dma: u64,
    pkg: u64,
    topo: u64,
) {
    let sup = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let handler = new_handle(mint(sup, rights::WRITE, SUPERVISOR_BADGE, 0));
    let Some(first) = start_console(log, devs, dma, pkg, handler) else {
        t.check("драйвер консоли запущен", false);
        return;
    };
    t.check("драйвер консоли запущен", true);
    t.check(
        "вывод в консоль",
        ok(ch_write(first.client, CONSOLE_OUTPUT, &[])),
    );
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
    t.check(
        "клиент видит PEER_CLOSED",
        failed_with(ch_write(first.client, b"x", &[]), Error::PeerClosed),
    );
    for h in [first.process, first.thread, first.control, first.client] {
        close(h);
    }
    // Перезапуск: устройство вернулось вместе с процессом драйвера. Память очередей
    // прежнего драйвера освобождается только после того, как новый сбросил устройство:
    // до сброса оно может писать по её физическим адресам (доверенный DMA, 12.5).
    let Some(second) = start_console(log, devs, dma, pkg, handler) else {
        t.check("драйвер перезапущен", false);
        return;
    };
    close(first.memory);
    t.check("драйвер перезапущен", true);
    ch_write(second.client, CONSOLE_RESTARTED, &[]);
    // Консоль — оболочке; ввод (сценарий aidctl) пойдёт, когда она подключена.
    let gifts = [
        new_handle(dup(log, rights::WRITE | rights::TRANSFER)) as u32,
        second.client as u32,
        new_handle(dup(clock, rights::READ | rights::TRANSFER)) as u32,
        new_handle(dup(topo, rights::READ | rights::TRANSFER)) as u32,
    ];
    let r = spawn(pkg, "shell", &gifts, 0);
    let (shell, shell_th) = if ok(r) { (r[1], r[2]) } else { (0, 0) };
    t.check("оболочка запущена", shell != 0);
    ch_write(second.control, b"rx-on", &[]);
    t.check(
        "оболочка выполнила сценарий и вышла",
        process_code(clock, shell, shell_th) == Some(0),
    );
    // Клиент (оболочка) ушёл — драйвер завершается сам.
    t.check(
        "драйвер завершился за клиентом",
        process_code(clock, second.process, second.thread) == Some(0),
    );
    for h in [
        shell,
        shell_th,
        second.process,
        second.thread,
        second.control,
        second.memory,
        handler,
        sup,
    ] {
        close(h);
    }
    write(
        log,
        "консоль: падение и перезапуск драйвера, оболочка на virtio-console проверены",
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
    let (log, clock, topo) = (u64::from(log), u64::from(clock), u64::from(topo));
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
            && feats & features::RING_POLL != 0,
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
    let self_h = u64::from(info.find(obj::THREAD).unwrap_or(0));
    t.check("capability на главный поток", self_h != 0);
    // Домашнее ЦП-ядро — в x4 ответа THREAD_INFO.
    let main_core = ipc_raw(sys::THREAD_INFO, self_h, [0; 7]).w[3];
    ipc_test(&mut t, log, clock, proc_h, ctl_h, online, main_core);
    abandon_test(&mut t, clock, proc_h);
    sync_test(&mut t, log, clock, proc_h, online);
    let pkg_h = u64::from(info.find(obj::BOOT_PACKAGE).unwrap_or(0));
    t.check("capability на загрузочный пакет", pkg_h != 0);
    spawn_test(&mut t, log, clock, ctl_h, pkg_h, online, main_core);
    exception_test(&mut t, log, clock, pkg_h);
    vm_test(&mut t, log, clock, proc_h, pkg_h);
    launch_test(&mut t, log, clock, proc_h, pkg_h);
    channel_test(&mut t, log, clock, proc_h, pkg_h);
    events_test(&mut t, log, clock);
    sleep_test(&mut t, log, clock);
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
    channel_cycle_test(&mut t, proc_h);
    unstarted_nest_test(&mut t, proc_h);
    let devs_h = u64::from(info.find(obj::DEVICES).unwrap_or(0));
    let dma_h = u64::from(info.find(obj::DMA).unwrap_or(0));
    device_test(&mut t, log, devs_h, dma_h);
    console_service_test(&mut t, log, clock, devs_h, dma_h, pkg_h, topo);
    fuzz_test(&mut t, clock, log, pkg_h);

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
