//! Калибровка ЦП-ядер при загрузке (раздел 4.4, ADR 052): класс ЦП-ядра — по измерениям, а
//! не по названию модели. ЦП-ядра в сети меряют себя по очереди (просьба `ipi::Work::Calibrate`,
//! прерывания замаскированы, ≈ 1 мс на ЦП-ядро; по очереди — чтобы замер не делил с соседями
//! питание и общий кэш). Микроядра на ассемблере (отладочная сборка их не искажает): зависимые
//! сложения — частота по тактам PMU против системного таймера и проверка самих тактов (сложение
//! — один такт), независимые сложения, FMA, обход указателей в L1, взятые ветвления — вектор
//! производительности. Каждое микроядро — `REPS` повторов: в замер идёт лучший, разброс — шум.
//! Классы, ёмкость, расхождения с декларацией — `aid_hwgraph::calib`.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU32, Ordering};

use aid_hwgraph::calib::{self, BRANCH, DIM_NAMES, DIMS, FP, INT, MEM, Sample, UNMEASURED};

use crate::smp::MAX_CORES;
use crate::{arch, kprintln, percore, smp};

/// Итераций микроядра (по 8–9 операций): десятки микросекунд на ЦП-ядре в гигагерцах.
const ITERS: u64 = 20_000;
/// Повторов каждого микроядра.
const REPS: usize = 3;
/// Сколько ждать замера одного ЦП-ядра (TCG в QEMU медленный).
const WAIT_S: u64 = 2;
/// Такты PMU — такты ядра, только если замеры по ним физически правдоподобны (× 100): зависимое
/// сложение — 0,90..1,25 такта (задержка АЛУ любого ядра Arm — такт), независимые — не медленнее
/// зависимых, FMA и взятых ветвлений — не меньше 0,25 за такт, загрузка из L1 — 2..10 тактов.
/// Иначе такты считает не ядро (QEMU — по виртуальным часам) и частота неизвестна.
const DEP_CPA_OK: core::ops::RangeInclusive<u32> = 90..=125;
const INT_PC_MIN: u32 = 95;
const FP_PC_MIN: u32 = 25;
const MEM_LAT_OK: core::ops::RangeInclusive<u32> = 200..=1000;
const BR_PC_MIN: u32 = 25;

/// Состояние PMU в замере.
const PMU_ABSENT: u32 = 0;
const PMU_OK: u32 = 1;
const PMU_SUSPECT: u32 = 2;

/// Цепочка обхода указателей (общая: все ЦП-ядра пишут в неё одни и те же значения).
static CHAIN: arch::Chain = arch::Chain::new();

/// Замер ЦП-ядра (пишет оно само, читает загрузочное после `done`).
struct Slot {
    done: AtomicU32,
    pmu: AtomicU32,
    mhz: AtomicU32,
    /// Тактов на зависимое сложение × 100.
    dep_cpa: AtomicU32,
    /// По составляющим: операций за такт × 100 (у памяти — тактов на загрузку × 100).
    per_cycle: [AtomicU32; DIMS],
    /// По составляющим: операций за микросекунду.
    perf: [AtomicU32; DIMS],
    noise: AtomicU32,
}

static SLOTS: [Slot; MAX_CORES] = [const {
    Slot {
        done: AtomicU32::new(0),
        pmu: AtomicU32::new(0),
        mhz: AtomicU32::new(0),
        dep_cpa: AtomicU32::new(0),
        per_cycle: [const { AtomicU32::new(0) }; DIMS],
        perf: [const { AtomicU32::new(0) }; DIMS],
        noise: AtomicU32::new(0),
    }
}; MAX_CORES];

/// Микроядро: вид и операций за итерацию.
#[derive(Clone, Copy)]
enum Kernel {
    DepAdd,
    Add,
    Fma,
    Chase,
    Branch,
}

impl Kernel {
    fn run(self, iters: u64) {
        match self {
            Kernel::DepAdd => arch::bench_dep_add(iters),
            Kernel::Add => arch::bench_indep_add(iters),
            Kernel::Fma => arch::bench_fma(iters),
            Kernel::Chase => arch::bench_chase(&CHAIN, iters),
            Kernel::Branch => arch::bench_branch(iters),
        }
    }

    fn ops(self) -> u64 {
        match self {
            Kernel::Branch => 9 * ITERS,
            _ => 8 * ITERS,
        }
    }
}

/// Лучший из повторов: (нс, такты PMU) и разброс в процентах.
fn best_of(k: Kernel) -> (u64, u64, u32) {
    k.run(ITERS / 20); // прогрев: кэш инструкций, предсказатель, строки цепочки
    let (mut best, mut cycles, mut worst) = (u64::MAX, 0, 0);
    for _ in 0..REPS {
        let (t0, c0) = (arch::counter(), arch::pmu_cycles());
        k.run(ITERS);
        let (t1, c1) = (arch::counter(), arch::pmu_cycles());
        let ticks = t1.wrapping_sub(t0).max(1);
        if ticks < best {
            (best, cycles) = (ticks, c1.wrapping_sub(c0));
        }
        worst = worst.max(ticks);
    }
    let noise = ((worst - best) * 100 / best).min(255) as u32;
    let ns = best.saturating_mul(1_000_000_000) / arch::counter_freq().max(1);
    (ns.max(1), cycles, noise)
}

/// Замерить себя (просьба `Work::Calibrate` или загрузочное ЦП-ядро; прерывания замаскированы).
pub fn measure_here(_: u32) {
    let Some(slot) = percore::current_index().and_then(|i| SLOTS.get(i)) else {
        return;
    };
    let pmu = arch::pmu_cycles_start();
    let (dep_ns, dep_cyc, mut noise) = best_of(Kernel::DepAdd);
    let dep_cpa = (dep_cyc * 100 / Kernel::DepAdd.ops()) as u32;
    let kinds = [(INT, Kernel::Add), (FP, Kernel::Fma), (MEM, Kernel::Chase), (BRANCH, Kernel::Branch)];
    let mut pc = [0u32; DIMS];
    for (dim, k) in kinds {
        let (ns, cyc, n) = best_of(k);
        noise = noise.max(n);
        slot.perf[dim].store((k.ops() * 1000 / ns) as u32, Ordering::Relaxed);
        pc[dim] = match dim {
            MEM => cyc * 100 / k.ops(),
            _ => (k.ops() * 100).checked_div(cyc).unwrap_or(0),
        } as u32;
    }
    let plausible = DEP_CPA_OK.contains(&dep_cpa)
        && pc[INT] >= INT_PC_MIN
        && pc[FP] >= FP_PC_MIN
        && MEM_LAT_OK.contains(&pc[MEM])
        && pc[BRANCH] >= BR_PC_MIN;
    let state = match (pmu, plausible) {
        (false, _) => PMU_ABSENT,
        (true, true) => PMU_OK,
        (true, false) => PMU_SUSPECT,
    };
    let mhz = if state == PMU_OK { dep_cyc * 1000 / dep_ns } else { 0 };
    for (slot_pc, &v) in slot.per_cycle.iter().zip(&pc) {
        slot_pc.store(if pmu { v } else { 0 }, Ordering::Relaxed);
    }
    slot.pmu.store(state, Ordering::Relaxed);
    slot.mhz.store(mhz as u32, Ordering::Relaxed);
    slot.dep_cpa.store(if pmu { dep_cpa } else { 0 }, Ordering::Relaxed);
    slot.noise.store(noise, Ordering::Relaxed);
    slot.done.store(1, Ordering::Release);
    arch::send_event();
}

/// Дождаться замера ЦП-ядра (не дольше `WAIT_S`). Ждёт в WFE, а не крутится: под QEMU
/// `-icount` время гостя идёт от инструкций всех ЦП-ядер, и цикл ожидания раздул бы замер
/// соседа; на железе — меньше помех общему питанию. Будит SEV замеряемого ЦП-ядра, срок
/// проверяется по событиям потока таймера (`arch::event_stream`, включает `run_all`).
fn wait_done(slot: &Slot) -> bool {
    let deadline = arch::counter() + arch::counter_freq() * WAIT_S;
    while slot.done.load(Ordering::Acquire) == 0 {
        if arch::counter() >= deadline {
            return false;
        }
        arch::wait_event();
    }
    true
}

/// Бит счётчика для потока событий: период 2^(бит + 1) тактов — 0,05–0,1 мс.
fn event_bit() -> u32 {
    let per_event = (arch::counter_freq() / 10_000).max(2);
    (63 - per_event.leading_zeros()).saturating_sub(1)
}

/// Откалибровать ЦП-ядра в сети по очереди, вывести замеры, классы и расхождения.
pub fn run_all() {
    let t = smp::table();
    let n = t.count.min(MAX_CORES);
    let me = percore::current_index();
    let online = |i: usize| percore::get(i).is_some_and(|c| c.online.load(Ordering::Acquire) != 0);
    let mut samples = [Sample::default(); MAX_CORES];
    arch::event_stream(Some(event_bit()));
    // Загрузочное ЦП-ядро — первым, затем остальные по таблице.
    let order = me.into_iter().chain((0..n).filter(|&i| Some(i) != me));
    for i in order {
        let (slot, cpu) = (&SLOTS[i], &t.cpus()[i]);
        if !online(i) {
            continue;
        }
        slot.done.store(0, Ordering::Relaxed);
        if Some(i) == me {
            let saved = arch::irq_save();
            measure_here(0);
            arch::irq_restore(saved);
        } else {
            crate::ipi::post(i, crate::ipi::Work::Calibrate, 0);
        }
        if !wait_done(slot) {
            kprintln!("@aid:calib core={i} mpidr={:#x} result=timeout", cpu.mpidr.0);
            continue;
        }
        samples[i] = Sample {
            declared: cpu.class,
            mhz: slot.mhz.load(Ordering::Relaxed),
            perf: core::array::from_fn(|d| slot.perf[d].load(Ordering::Relaxed)),
            noise_pct: slot.noise.load(Ordering::Relaxed).min(255) as u8,
        };
    }
    arch::event_stream(None);
    let mut class_of = [UNMEASURED; MAX_CORES];
    let m = calib::measured_classes(&samples[..n], &mut class_of[..n]);
    // Шум выше потолка: замер не различает классы — по принципу доверия (4.1) измерение важнее
    // декларации там, где их можно сравнить, а здесь нельзя: классы остаются по декларации.
    let reliable = u64::from(m.noise_max) <= calib::NOISE_CAP_PCT;
    for (i, c) in t.cpus().iter().enumerate().filter(|(i, _)| samples[*i].measured()) {
        print_core(i, c, &SLOTS[i], &samples[i], reliable.then_some(class_of[i]));
    }
    let declared_classes = t.cpus().iter().map(|c| usize::from(c.class) + 1).max().unwrap_or(0);
    if !reliable {
        kprintln!(
            "Аномалия: шум замера {} % (потолок {} %) — замер не различает классы, они остаются по декларации",
            m.noise_max,
            calib::NOISE_CAP_PCT
        );
        kprintln!(
            "@aid:hwmodel source=declared reason=noise classes={declared_classes} declared_classes={declared_classes} unmeasured={} noise_max={}",
            m.unmeasured,
            m.noise_max
        );
        return;
    }
    kprintln!("Классы ЦП-ядер по измерениям ({}; ёмкость 0..1024 от самого быстрого):", m.count);
    for (k, cl) in m.classes[..m.count].iter().enumerate() {
        let [int, fp, mem, br] = cl.perf;
        kprintln!(
            "  класс {k}: ЦП-ядер {}, ёмкость {}, {} МГц; за мкс: сложений {int}, FMA {fp}, загрузок из L1 {mem}, ветвлений {br} (по декларации — класс {})",
            cl.cores,
            cl.capacity,
            cl.mhz,
            cl.declared
        );
        kprintln!(
            "@aid:class n={k} cores={} capacity={} mhz={} int={int} fp={fp} mem={mem} br={br} declared={}",
            cl.cores,
            cl.capacity,
            cl.mhz,
            cl.declared
        );
    }
    let mixed = calib::mixed_groups(t.cpus().iter().zip(&class_of).map(|(c, &k)| (c.cluster, k)));
    if m.split {
        kprintln!("Заметка: один класс по декларации распался по замерам (та же модель, разные частота или ширина)");
    }
    if m.merged {
        kprintln!("Заметка: разные классы по декларации неотличимы по замерам");
    }
    if mixed != 0 {
        kprintln!("Аномалия: кластеров топологии с ЦП-ядрами разных классов по замерам — {mixed}");
    }
    kprintln!(
        "@aid:hwmodel source=measured classes={} declared_classes={declared_classes} unmeasured={} split={} merged={} mixed_clusters={mixed} noise_max={}",
        m.count,
        m.unmeasured,
        u8::from(m.split),
        u8::from(m.merged),
        m.noise_max
    );
}

/// Строка замера одного ЦП-ядра.
fn print_core(i: usize, c: &smp::Cpu, slot: &Slot, s: &Sample, class: Option<u8>) {
    let pmu = match slot.pmu.load(Ordering::Relaxed) {
        PMU_OK => "ok",
        PMU_SUSPECT => "suspect",
        _ => "absent",
    };
    let pc = |d: usize| Hundredths(slot.per_cycle[d].load(Ordering::Relaxed));
    let [int, fp, mem, br] = s.perf;
    let class = Class(class);
    kprintln!(
        "@aid:calib core={i} mpidr={:#x} declared={} class={class} pmu={pmu} mhz={} dep_cpa={} {}_pc={} {}_pc={} {}_lat={} {}_pc={} int={int} fp={fp} mem={mem} br={br} noise={}",
        c.mpidr.0,
        c.class,
        s.mhz,
        Hundredths(slot.dep_cpa.load(Ordering::Relaxed)),
        DIM_NAMES[INT],
        pc(INT),
        DIM_NAMES[FP],
        pc(FP),
        DIM_NAMES[MEM],
        pc(MEM),
        DIM_NAMES[BRANCH],
        pc(BRANCH),
        s.noise_pct
    );
}

/// Класс по замерам или «-» (замер недостоверен).
struct Class(Option<u8>);

impl core::fmt::Display for Class {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(c) => write!(f, "{c}"),
            None => f.write_str("-"),
        }
    }
}

/// Значение × 100 → «1.23».
struct Hundredths(u32);

impl core::fmt::Display for Hundredths {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{:02}", self.0 / 100, self.0 % 100)
    }
}
