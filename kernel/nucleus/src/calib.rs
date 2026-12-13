// SPDX-License-Identifier: Apache-2.0
//! Калибровка ЦП-ядер при загрузке (раздел 4.4, ADR 052): класс ЦП-ядра — по измерениям, а
//! не по названию модели. ЦП-ядра в сети меряют себя по очереди (просьба `ipi::Work::Calibrate`,
//! прерывания замаскированы, ≈ 1 мс на ЦП-ядро; по очереди — чтобы замер не делил с соседями
//! питание и общий кэш). Микроядра на ассемблере (отладочная сборка их не искажает): зависимые
//! сложения — частота по тактам PMU против системного таймера и проверка самих тактов (сложение
//! — один такт), независимые сложения, FMA, обход указателей в L1, взятые ветвления и
//! параллелизм загрузок (четыре цепочки в L1 подряд блоками зависимых загрузок, ADR 052b) —
//! вектор производительности. Каждое микроядро — `REPS` повторов: в замер идёт лучший, шум — медиана
//! против лучшего (один сбитый повтор шума не делает), по каждому микроядру отдельно.
//! Классы, ёмкость, расхождения с декларацией — `aid_hwgraph::calib`.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

use aid_hwgraph::calib::{self, BRANCH, DIM_NAMES, DIMS, FP, INT, MEM, MLP, Sample, UNMEASURED};

use crate::smp::MAX_CORES;
use crate::{arch, kprintln, percore, smp};

/// Итераций микроядра (по 8–16 операций): десятки–сотни микросекунд на ЦП-ядре в гигагерцах.
const ITERS: u64 = 20_000;
/// Повторов каждого микроядра.
const REPS: usize = 5;
/// Сколько ждать замера одного ЦП-ядра (TCG в QEMU медленный).
const WAIT_S: u64 = 2;

/// Состояние PMU в замере.
const PMU_ABSENT: u32 = 0;
const PMU_OK: u32 = 1;
const PMU_SUSPECT: u32 = 2;
/// По ID-регистрам PMU есть, но прошивка его не описала (или `aid.pmu=off`): не трогается —
/// доступ может перехватываться в EL3 (на Orange Pi 6 Plus так и было: перезагрузка по кругу).
const PMU_UNDESCRIBED: u32 = 3;

/// PMU описан прошивкой и не выключен параметром (`run_all`): только тогда замер его трогает.
static PMU_ALLOWED: AtomicBool = AtomicBool::new(false);

/// Цепочка обхода указателей (общая: все ЦП-ядра пишут в неё одни и те же значения).
static CHAIN: arch::Chain = arch::Chain::new();

/// Замер ЦП-ядра (пишет оно само, читает загрузочное после `done`).
struct Slot {
    done: AtomicU32,
    pmu: AtomicU32,
    mhz: AtomicU32,
    /// Часы замера: 1 — такты PMU, 0 — цепочка зависимых сложений (такт на сложение).
    clock_pmu: AtomicU32,
    /// Замер физически правдоподобен (такты — как у настоящего ядра): только такой — в классы.
    plausible: AtomicU32,
    /// Тактов на зависимое сложение × 100.
    dep_cpa: AtomicU32,
    /// По составляющим: операций за такт × 100 (у памяти и параллелизма загрузок — тактов на
    /// загрузку × 100).
    per_cycle: [AtomicU32; DIMS],
    /// По составляющим: операций за микросекунду.
    perf: [AtomicU32; DIMS],
    /// Шум по составляющим и зависимых сложений (по ним частота), процентов.
    noise: [AtomicU32; DIMS],
    noise_dep: AtomicU32,
}

/// Класс ЦП-ядра по замерам + 1 (0 — не измерен или замер не различает классы): для снимка.
static MEASURED: [AtomicU8; MAX_CORES] = [const { AtomicU8::new(0) }; MAX_CORES];

/// Класс ЦП-ядра `i` по замерам калибровки.
pub fn measured_class(i: usize) -> Option<u8> {
    MEASURED.get(i)?.load(Ordering::Relaxed).checked_sub(1)
}

/// Частота ЦП-ядра `i` по замеру, МГц (0 — нет замера).
pub fn mhz(i: usize) -> u32 {
    SLOTS.get(i).map_or(0, |s| s.mhz.load(Ordering::Relaxed))
}

static SLOTS: [Slot; MAX_CORES] = [const {
    Slot {
        done: AtomicU32::new(0),
        pmu: AtomicU32::new(0),
        mhz: AtomicU32::new(0),
        clock_pmu: AtomicU32::new(0),
        plausible: AtomicU32::new(0),
        dep_cpa: AtomicU32::new(0),
        per_cycle: [const { AtomicU32::new(0) }; DIMS],
        perf: [const { AtomicU32::new(0) }; DIMS],
        noise: [const { AtomicU32::new(0) }; DIMS],
        noise_dep: AtomicU32::new(0),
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
    ChasePar,
}

impl Kernel {
    fn run(self, iters: u64) {
        match self {
            Kernel::DepAdd => arch::bench_dep_add(iters),
            Kernel::Add => arch::bench_indep_add(iters),
            Kernel::Fma => arch::bench_fma(iters),
            Kernel::Chase => arch::bench_chase(&CHAIN, iters),
            Kernel::Branch => arch::bench_branch(iters),
            Kernel::ChasePar => arch::bench_chase_par(&CHAIN, iters),
        }
    }

    fn ops(self) -> u64 {
        match self {
            Kernel::Branch => 9 * ITERS,
            Kernel::ChasePar => 16 * ITERS,
            _ => 8 * ITERS,
        }
    }
}

/// Лучший из повторов: (нс, такты PMU — если `pmu`, иначе 0) и шум — медиана против лучшего,
/// процентов (один сбитый повтор — прерывание ниже EL2, перестройка предсказателя — шумом не
/// считается; скачущее микроядро — считается).
fn best_of(k: Kernel, pmu: bool) -> (u64, u64, u32) {
    k.run(ITERS / 20); // прогрев: кэш инструкций, предсказатель, строки цепочки
    let cycles_now = || if pmu { arch::pmu_cycles() } else { 0 };
    let (mut times, mut best, mut cycles) = ([0u64; REPS], u64::MAX, 0);
    for t in &mut times {
        let (t0, c0) = (arch::counter(), cycles_now());
        k.run(ITERS);
        let (t1, c1) = (arch::counter(), cycles_now());
        let ticks = t1.wrapping_sub(t0).max(1);
        if ticks < best {
            (best, cycles) = (ticks, c1.wrapping_sub(c0));
        }
        *t = ticks;
    }
    times.sort_unstable();
    let noise = ((times[REPS / 2] - best) * 100 / best).min(255) as u32;
    let ns = best.saturating_mul(1_000_000_000) / arch::counter_freq().max(1);
    (ns.max(1), cycles, noise)
}

/// Замерить себя (просьба `Work::Calibrate` или загрузочное ЦП-ядро; прерывания замаскированы).
pub fn measure_here(_: u32) {
    let Some(slot) = percore::current_index().and_then(|i| SLOTS.get(i)) else {
        return;
    };
    let present = arch::pmu_present();
    let pmu = present && PMU_ALLOWED.load(Ordering::Acquire) && arch::pmu_cycles_start();
    let dep_ops = Kernel::DepAdd.ops();
    let (dep_ns, dep_cyc, dep_noise) = best_of(Kernel::DepAdd, pmu);
    // Часы: такты PMU, а без него — цепочка зависимых сложений: задержка сложения у ядер Arm
    // — такт (архитектурно), так что такты любого замера — его время в «сложениях цепочки».
    let cycles = |ns: u64, cyc: u64| if pmu { cyc } else { ns * dep_ops / dep_ns };
    let dep_cpa = (cycles(dep_ns, dep_cyc) * 100 / dep_ops) as u32;
    let kinds = [
        (INT, Kernel::Add),
        (FP, Kernel::Fma),
        (MEM, Kernel::Chase),
        (BRANCH, Kernel::Branch),
        (MLP, Kernel::ChasePar),
    ];
    let mut pc = [0u32; DIMS];
    for (dim, k) in kinds {
        let (ns, cyc, n) = best_of(k, pmu);
        slot.noise[dim].store(n, Ordering::Relaxed);
        slot.perf[dim].store((k.ops() * 1000 / ns) as u32, Ordering::Relaxed);
        let cyc = cycles(ns, cyc);
        pc[dim] = match dim {
            MEM | MLP => cyc * 100 / k.ops(),
            _ => (k.ops() * 100).checked_div(cyc).unwrap_or(0),
        } as u32;
    }
    // Правдоподобие — и для тактов PMU, и для часов-цепочки: остальные замеры в её тактах тоже
    // должны выглядеть как у настоящего ядра (`calib::plausible`, хост-тесты).
    let plausible = calib::plausible(dep_cpa, &pc);
    let state = match (present, pmu, plausible) {
        (false, _, _) => PMU_ABSENT,
        (true, false, _) => PMU_UNDESCRIBED,
        (true, true, true) => PMU_OK,
        (true, true, false) => PMU_SUSPECT,
    };
    let mhz = if plausible { cycles(dep_ns, dep_cyc) * 1000 / dep_ns } else { 0 };
    for (slot_pc, &v) in slot.per_cycle.iter().zip(&pc) {
        slot_pc.store(v, Ordering::Relaxed);
    }
    slot.pmu.store(state, Ordering::Relaxed);
    slot.clock_pmu.store(u32::from(pmu), Ordering::Relaxed);
    slot.plausible.store(u32::from(plausible), Ordering::Relaxed);
    slot.mhz.store(mhz as u32, Ordering::Relaxed);
    slot.dep_cpa.store(dep_cpa, Ordering::Relaxed);
    slot.noise_dep.store(dep_noise, Ordering::Relaxed);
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
/// `pmu_described` — прошивка описала PMU (`Platform::pmu`): только тогда замер его трогает.
pub fn run_all(pmu_described: bool) {
    let allowed = pmu_described && !crate::bootargs::pmu_off();
    PMU_ALLOWED.store(allowed, Ordering::Release);
    if !allowed && arch::pmu_present() {
        kprintln!(
            "Калибровка: PMU есть по ID-регистрам, но {} — не трогается; частота — по цепочке зависимых сложений (такт на сложение)",
            if pmu_described { "выключен параметром aid.pmu=off" } else { "прошивка его не описала" }
        );
    }
    let t = smp::table();
    let n = t.count.min(MAX_CORES);
    let me = percore::current_index();
    let online = |i: usize| percore::get(i).is_some_and(|c| c.online.load(Ordering::Acquire) != 0);
    let mut samples = [Sample::default(); MAX_CORES];
    // В классы — только правдоподобные замеры: неправдоподобный (эмулятор, сломанный PMU) — как
    // без замера, но в журнале он есть.
    let mut input = [Sample::default(); MAX_CORES];
    let (mut timeouts, mut implausible) = (0usize, 0usize);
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
            timeouts += 1;
            continue;
        }
        samples[i] = Sample {
            declared: cpu.class,
            mhz: slot.mhz.load(Ordering::Relaxed),
            perf: core::array::from_fn(|d| slot.perf[d].load(Ordering::Relaxed)),
            noise: core::array::from_fn(|d| slot.noise[d].load(Ordering::Relaxed).min(255) as u8),
            mhz_noise: slot.noise_dep.load(Ordering::Relaxed).min(255) as u8,
        };
        if slot.plausible.load(Ordering::Relaxed) != 0 {
            input[i] = samples[i];
        } else {
            input[i].declared = cpu.class;
            implausible += 1;
        }
    }
    arch::event_stream(None);
    let mut class_of = [UNMEASURED; MAX_CORES];
    let m = calib::measured_classes(&input[..n], &mut class_of[..n]);
    // Шумная составляющая исключена из сравнения; не осталось пригодных — замер не различает
    // классы: по принципу доверия (4.1) измерение важнее декларации там, где их можно сравнить,
    // а здесь нельзя — классы остаются по декларации.
    let reliable = m.reliable();
    for (i, c) in t.cpus().iter().enumerate().filter(|(i, _)| samples[*i].measured()) {
        let class = Some(class_of[i]).filter(|&k| reliable && k != UNMEASURED);
        MEASURED[i].store(class.map_or(0, |k| k.saturating_add(1)), Ordering::Relaxed);
        print_core(i, c, &SLOTS[i], &samples[i], class);
    }
    if implausible != 0 {
        kprintln!(
            "Аномалия: замеров, неправдоподобных для настоящего ЦП-ядра (такты, FMA, L1, ветвления, параллелизм загрузок) — {implausible}: в классы по замерам они не идут"
        );
    }
    let declared_classes = t.cpus().iter().map(|c| usize::from(c.class) + 1).max().unwrap_or(0);
    if !reliable {
        let reason = if implausible != 0 && m.count == 0 { "implausible" } else { "noise" };
        kprintln!(
            "Классы ЦП-ядер остаются по декларации: {}",
            if reason == "noise" {
                "шум всех замеров выше потолка и частота неизвестна — замер не различает классы"
            } else {
                "правдоподобных замеров нет"
            }
        );
        kprintln!(
            "@aid:hwmodel source=declared reason={reason} classes={declared_classes} declared_classes={declared_classes} unmeasured={timeouts} implausible={implausible} noise_max={} excluded={}",
            m.noise_max,
            Excluded(&m.excluded)
        );
        return;
    }
    if m.excluded.iter().any(|&e| e) {
        kprintln!(
            "Заметка: из сравнения исключены (шум выше потолка {} %): {} — классы по остальным",
            calib::NOISE_CAP_PCT,
            Excluded(&m.excluded)
        );
    }
    kprintln!("Классы ЦП-ядер по измерениям ({}; ёмкость 0..1024 от самого быстрого):", m.count);
    for (k, cl) in m.classes[..m.count].iter().enumerate() {
        let [int, fp, mem, br, mlp] = cl.perf;
        kprintln!(
            "  класс {k}: ЦП-ядер {}, ёмкость {}, {} МГц; за мкс: сложений {int}, FMA {fp}, загрузок из L1 {mem}, ветвлений {br}, загрузок из четырёх цепочек {mlp} (по декларации — класс {})",
            cl.cores,
            cl.capacity,
            cl.mhz,
            cl.declared
        );
        kprintln!(
            "@aid:class n={k} cores={} capacity={} mhz={} int={int} fp={fp} mem={mem} br={br} mlp={mlp} declared={}",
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
        "@aid:hwmodel source=measured classes={} declared_classes={declared_classes} unmeasured={timeouts} implausible={implausible} split={} merged={} mixed_clusters={mixed} noise_max={} excluded={}",
        m.count,
        u8::from(m.split),
        u8::from(m.merged),
        m.noise_max,
        Excluded(&m.excluded)
    );
}

/// Строка замера одного ЦП-ядра.
fn print_core(i: usize, c: &smp::Cpu, slot: &Slot, s: &Sample, class: Option<u8>) {
    let pmu = match slot.pmu.load(Ordering::Relaxed) {
        PMU_OK => "ok",
        PMU_SUSPECT => "suspect",
        PMU_UNDESCRIBED => "undescribed",
        _ => "absent",
    };
    let clock = if slot.clock_pmu.load(Ordering::Relaxed) != 0 { "pmu" } else { "chain" };
    let pc = |d: usize| Hundredths(slot.per_cycle[d].load(Ordering::Relaxed));
    let [int, fp, mem, br, mlp] = s.perf;
    let class = Class(class);
    kprintln!(
        "@aid:calib core={i} mpidr={:#x} declared={} class={class} pmu={pmu} clock={clock} mhz={} dep_cpa={} {}_pc={} {}_pc={} {}_lat={} {}_pc={} {}_lat={} int={int} fp={fp} mem={mem} br={br} mlp={mlp} noise={}/{}/{}/{}/{}/{}",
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
        DIM_NAMES[MLP],
        pc(MLP),
        s.mhz_noise,
        s.noise[INT],
        s.noise[FP],
        s.noise[MEM],
        s.noise[BRANCH],
        s.noise[MLP]
    );
}

/// Исключённые составляющие через запятую или «-».
struct Excluded<'a>(&'a [bool; DIMS]);

impl core::fmt::Display for Excluded<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut first = true;
        for (d, _) in self.0.iter().enumerate().filter(|(_, e)| **e) {
            f.write_str(if first { "" } else { "," })?;
            f.write_str(DIM_NAMES[d])?;
            first = false;
        }
        if first {
            f.write_str("-")?;
        }
        Ok(())
    }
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
