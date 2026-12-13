// SPDX-License-Identifier: Apache-2.0
//! Классы ЦП-ядер по измерениям (раздел 4.4, ADR 052). Калибровка при загрузке даёт для
//! каждого ЦП-ядра частоту (счётчик тактов PMU против системного таймера) и вектор
//! производительности: независимые целочисленные сложения, независимые FMA, зависимые загрузки
//! из L1 (обход указателей), предсказанные взятые ветвления и параллелизм загрузок (четыре
//! независимые цепочки подряд блоками зависимых загрузок: внеочередное ядро находит следующие
//! цепочки само и ведёт их разом, упорядоченное встаёт на каждом блоке) — операций за
//! микросекунду.
//! ЦП-ядра, у которых частота и все составляющие в пределах допуска, — один класс; допуск
//! расширяется на шум замера (разброс повторов) своей составляющей, чтобы шум не плодил классы.
//! Составляющая, шум которой выше потолка, класс не различает — из сравнения и ёмкости она
//! исключается (на Orange Pi 6 Plus так скачут ветвления у A720), а не обесценивает остальные;
//! модель недостоверна, только если не осталось ни одной пригодной. Классы упорядочены
//! по ёмкости (0 — самый быстрый); ёмкость — 0..=1024, среднее геометрическое отношений
//! составляющих к самому быстрому классу (как сводный балл наборов тестов).
//! Измерение важнее декларации (4.1): класс по MIDR и L2 (`classify`) — декларация; её
//! расхождения с замером — заметки модели (`split`, `merged`).

/// Составляющие вектора производительности (номера в `Sample::perf`).
pub const INT: usize = 0;
pub const FP: usize = 1;
pub const MEM: usize = 2;
pub const BRANCH: usize = 3;
/// Параллелизм загрузок: сокрытие задержки внеочередным исполнением (ADR 052b).
pub const MLP: usize = 4;
pub const DIMS: usize = 5;
/// Имена составляющих в журнале.
pub const DIM_NAMES: [&str; DIMS] = ["int", "fp", "mem", "br", "mlp"];

/// Замер одного ЦП-ядра.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    /// Класс по декларации (MIDR и L2).
    pub declared: u8,
    /// Частота, МГц; 0 — неизвестна (PMU нет или его такты — не такты ядра).
    pub mhz: u32,
    /// Операций за микросекунду по составляющим; все нули — замера нет (ЦП-ядро не ответило),
    /// ноль в одной — микроядра этого вида у ЦП-ядра нет.
    pub perf: [u32; DIMS],
    /// Шум замера по составляющим: разброс повторов, процентов.
    pub noise: [u8; DIMS],
    /// Шум частоты (замера, по которому она посчитана), процентов.
    pub mhz_noise: u8,
}

impl Sample {
    pub fn measured(&self) -> bool {
        self.perf.iter().any(|&v| v != 0)
    }
}

/// Такты PMU (или часов-цепочки) — такты ядра, только если замеры в них физически
/// правдоподобны (значения × 100): зависимое сложение — 0,90..1,25 такта (задержка АЛУ любого
/// ядра Arm — такт), независимые — не медленнее зависимых, FMA и взятых ветвлений — не меньше
/// 0,25 за такт, загрузка из L1 — 2..10 тактов, загрузка из четырёх цепочек блоками —
/// 0,25..12 (четыре порта загрузки у самого широкого ядра; у упорядоченного — около ¾
/// задержки L1). Иначе такты считает не ядро (QEMU — по виртуальным часам или по инструкциям).
/// `per_cycle` — операций за такт, а у `MEM` и `MLP` — тактов на загрузку.
pub fn plausible(dep_cpa: u32, per_cycle: &[u32; DIMS]) -> bool {
    (90..=125).contains(&dep_cpa)
        && per_cycle[INT] >= 95
        && per_cycle[FP] >= 25
        && (200..=1000).contains(&per_cycle[MEM])
        && per_cycle[BRANCH] >= 25
        && (25..=1200).contains(&per_cycle[MLP])
}

/// Классов по замерам не больше.
pub const MAX_CLASSES: usize = 8;
/// Номер класса ЦП-ядра без замера.
pub const UNMEASURED: u8 = u8::MAX;
/// Допуск «тот же класс» при бесшумном замере, процентов.
pub const TOLERANCE_PCT: u64 = 5;
/// Шум расширяет допуск не больше чем на столько процентов: при большем шуме замер не
/// различает классы, и модель это показывает (`noise_max`), а не сливает всё в один.
pub const NOISE_CAP_PCT: u64 = 25;

/// Класс по замерам.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Class {
    pub cores: u16,
    /// Ёмкость относительно самого быстрого класса, 0..=1024.
    pub capacity: u16,
    /// Средние по классу.
    pub mhz: u32,
    pub perf: [u32; DIMS],
    /// Декларированный класс первого (самого быстрого) ЦП-ядра.
    pub declared: u8,
}

/// Итог классификации по замерам.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Model {
    pub classes: [Class; MAX_CLASSES],
    pub count: usize,
    /// ЦП-ядер без замера.
    pub unmeasured: usize,
    /// Один декларированный класс распался по замерам (как «prime»-ядро той же модели на большей
    /// частоте — по 4.4 это отдельный класс).
    pub split: bool,
    /// Разные декларированные классы по замерам неотличимы.
    pub merged: bool,
    /// Наибольший шум среди пригодных составляющих (и частоты), процентов.
    pub noise_max: u8,
    /// Составляющие, исключённые из сравнения и ёмкости: шум у какого-то ЦП-ядра выше потолка.
    pub excluded: [bool; DIMS],
    /// Частота сравнивается (известна и не шумит выше потолка у всех ЦП-ядер с замером).
    pub freq_used: bool,
}

impl Model {
    /// Замер различает классы: есть замеры, и осталась хоть одна пригодная составляющая или
    /// частота.
    pub fn reliable(&self) -> bool {
        self.count > 0 && (self.excluded.iter().any(|&e| !e) || self.freq_used)
    }
}

/// `a` и `b` отличаются больше `tol_pct` процентов (от большего).
fn differ(a: u64, b: u64, tol_pct: u64) -> bool {
    a.abs_diff(b) * 100 > tol_pct * a.max(b)
}

/// Допуск для пары замеров с шумом `a` и `b` (не выше потолка — иначе составляющая исключена).
fn tolerance(a: u8, b: u8) -> u64 {
    TOLERANCE_PCT + u64::from(a.max(b)).min(NOISE_CAP_PCT)
}

/// Замеры `a` и `b` — один класс (по пригодным составляющим модели `m`).
fn same_class(a: &Sample, b: &Sample, m: &Model) -> bool {
    let freq = !m.freq_used
        || a.mhz == 0
        || b.mhz == 0
        || !differ(u64::from(a.mhz), u64::from(b.mhz), tolerance(a.mhz_noise, b.mhz_noise));
    freq && (0..DIMS).filter(|&d| !m.excluded[d]).all(|d| match (a.perf[d], b.perf[d]) {
        (0, 0) => true,
        (0, _) | (_, 0) => false,
        (x, y) => !differ(u64::from(x), u64::from(y), tolerance(a.noise[d], b.noise[d])),
    })
}

/// Наибольшее `r`: `r^n ≤ x` (n ≥ 1, `r` < 2^32 при `x` < 2^(32·n)).
fn root(x: u128, n: u32) -> u64 {
    let (mut lo, mut hi) = (0u64, 1u64 << 32);
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        match u128::from(mid).checked_pow(n) {
            Some(p) if p <= x => lo = mid,
            _ => hi = mid,
        }
    }
    lo
}

/// Пригодные составляющие (`used`); исключены все — все (балл и ёмкость тогда хоть грубые).
fn used_dims(excluded: &[bool; DIMS]) -> [bool; DIMS] {
    if excluded.iter().all(|&e| e) { [true; DIMS] } else { excluded.map(|e| !e) }
}

/// Сводный балл вектора по составляющим `used`: среднее геометрическое (нуль считается
/// единицей — ЦП-ядро без вида операций сильно теряет, но балл не обнуляется). Произведение пяти
/// u32 не помещается в u128 — насыщается: балл только упорядочивает, а такие замеры (больше
/// 2^25 операций за мкс) неправдоподобны.
fn score(perf: &[u32; DIMS], used: &[bool; DIMS]) -> u64 {
    let n = used.iter().filter(|&&u| u).count().max(1) as u32;
    let prod = perf
        .iter()
        .zip(used)
        .filter(|(_, u)| **u)
        .fold(1u128, |p, (&v, _)| p.saturating_mul(u128::from(v.max(1))));
    root(prod, n)
}

/// Отношение составляющей к лучшему классу (Q16) не больше 256: класс может обгонять лучший в
/// одной составляющей (у лучшего там нет микроядра — единица), а произведение пяти
/// неограниченных отношений переполнило бы u128 (ограниченных — не больше 2^120).
const RATIO_MAX: u128 = 256 << 16;

/// Ёмкость `perf` относительно `best` по составляющим `used`: 1024 × среднее геометрическое
/// отношений (Q16 на составляющую — точнее, чем отношение округлённых баллов).
fn capacity(perf: &[u32; DIMS], best: &[u32; DIMS], used: &[bool; DIMS]) -> u16 {
    let n = used.iter().filter(|&&u| u).count().max(1) as u32;
    let prod = (0..DIMS).filter(|&d| used[d]).fold(1u128, |p, d| {
        p * ((u128::from(perf[d].max(1)) << 16) / u128::from(best[d].max(1))).clamp(1, RATIO_MAX)
    });
    ((u64::from(root(prod, n) as u32) * 1024) >> 16).min(1024) as u16
}

/// Классы по замерам: `class_of[i]` — класс `samples[i]` (`UNMEASURED` — без замера).
pub fn measured_classes(samples: &[Sample], class_of: &mut [u8]) -> Model {
    let mut m = Model::default();
    let n = samples.len().min(class_of.len()).min(256);
    // Что пригодно: составляющая — если шум ни у одного ЦП-ядра не выше потолка; частота —
    // если известна у всех и тоже не шумит.
    let measured = || samples[..n].iter().filter(|s| s.measured());
    let cap = NOISE_CAP_PCT as u8;
    for d in 0..DIMS {
        m.excluded[d] = measured().any(|s| s.noise[d] > cap);
    }
    m.freq_used = measured().next().is_some() && measured().all(|s| s.mhz != 0 && s.mhz_noise <= cap);
    for s in measured() {
        let used = (0..DIMS).filter(|&d| !m.excluded[d]).map(|d| s.noise[d]);
        let freq = if m.freq_used { s.mhz_noise } else { 0 };
        m.noise_max = m.noise_max.max(used.max().unwrap_or(0)).max(freq);
    }
    let used = used_dims(&m.excluded);
    // Порядок — от лучшего балла: представитель класса — его первое (самое быстрое) ЦП-ядро.
    let mut order = [0u16; 256];
    for (i, o) in order[..n].iter_mut().enumerate() {
        *o = i as u16;
    }
    // Без кучи — нестабильная сортировка; номер ЦП-ядра в ключе делает порядок однозначным.
    order[..n].sort_unstable_by_key(|&i| (core::cmp::Reverse(score(&samples[usize::from(i)].perf, &used)), i));
    let mut rep = [Sample::default(); MAX_CLASSES];
    let mut sums = [(0u64, [0u64; DIMS]); MAX_CLASSES];
    for &i in &order[..n] {
        let s = samples[usize::from(i)];
        if !s.measured() {
            class_of[usize::from(i)] = UNMEASURED;
            m.unmeasured += 1;
            continue;
        }
        let c = match (0..m.count).find(|&c| same_class(&rep[c], &s, &m)) {
            Some(c) => c,
            None if m.count < MAX_CLASSES => {
                rep[m.count] = s;
                m.classes[m.count].declared = s.declared;
                m.count += 1;
                m.count - 1
            }
            // Классов больше предела — в последний: модель грубее, но без паники.
            None => MAX_CLASSES - 1,
        };
        class_of[usize::from(i)] = c as u8;
        m.classes[c].cores += 1;
        sums[c].0 += u64::from(s.mhz);
        for (acc, &v) in sums[c].1.iter_mut().zip(&s.perf) {
            *acc += u64::from(v);
        }
    }
    for (cl, (mhz, perf)) in m.classes[..m.count].iter_mut().zip(&sums) {
        let cores = u64::from(cl.cores.max(1));
        cl.mhz = (mhz / cores) as u32;
        for (avg, &sum) in cl.perf.iter_mut().zip(perf) {
            *avg = (sum / cores) as u32;
        }
    }
    // Ёмкость — от класса с лучшим средним баллом; классы — по убыванию ёмкости.
    let best = m.classes[..m.count].iter().map(|c| c.perf).max_by_key(|p| score(p, &used)).unwrap_or_default();
    for cl in &mut m.classes[..m.count] {
        cl.capacity = capacity(&cl.perf, &best, &used);
    }
    let mut rank = [0u8; MAX_CLASSES];
    for (r, slot) in rank.iter_mut().enumerate() {
        *slot = r as u8;
    }
    rank[..m.count].sort_unstable_by_key(|&c| (core::cmp::Reverse(m.classes[usize::from(c)].capacity), c));
    let old = m.classes;
    let mut new_of = [0u8; MAX_CLASSES];
    for (new, &c) in rank[..m.count].iter().enumerate() {
        m.classes[new] = old[usize::from(c)];
        new_of[usize::from(c)] = new as u8;
    }
    for c in class_of[..n].iter_mut().filter(|c| **c != UNMEASURED) {
        *c = new_of[usize::from(*c)];
    }
    // Расхождения с декларацией: декларированный класс в двух классах по замерам и наоборот.
    for i in 0..n {
        for j in i + 1..n {
            let (ci, cj) = (class_of[i], class_of[j]);
            if ci == UNMEASURED || cj == UNMEASURED {
                continue;
            }
            let same_declared = samples[i].declared == samples[j].declared;
            m.split |= same_declared && ci != cj;
            m.merged |= !same_declared && ci == cj;
        }
    }
    m
}

/// Групп (кластеров), в которых ЦП-ядра разных классов: пары (группа, класс); группы с
/// номером ≥ 256 и класс `UNMEASURED` не учитываются. Кластер топологии с ЦП-ядрами разных
/// классов — противоречие источников (4.1).
pub fn mixed_groups(members: impl IntoIterator<Item = (u16, u8)>) -> usize {
    let mut first = [UNMEASURED; 256];
    let mut mixed = [false; 256];
    for (g, c) in members {
        let g = usize::from(g);
        if c == UNMEASURED || g >= first.len() {
            continue;
        }
        if first[g] == UNMEASURED {
            first[g] = c;
        } else if first[g] != c {
            mixed[g] = true;
        }
    }
    mixed.iter().filter(|m| **m).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ядро с частотой `mhz`, шириной целочисленного АЛУ `int` (сложений за такт), FMA `fp` за
    /// такт, задержкой L1 `l1` тактов, `br` взятых ветвлений за такт и `par` цепочками загрузок,
    /// которые оно ведёт разом (внеочередное — 4, упорядоченное — 1).
    fn core(declared: u8, mhz: u32, int: u32, fp: u32, l1: u32, br: u32, par: u32) -> Sample {
        Sample {
            declared,
            mhz,
            perf: [mhz * int, mhz * fp, mhz / l1, mhz * br, mhz * par / l1],
            noise: [0; DIMS],
            mhz_noise: 0,
        }
    }

    fn a720(mhz: u32) -> Sample {
        core(0, mhz, 4, 2, 4, 2, 4)
    }

    fn a520(mhz: u32) -> Sample {
        core(1, mhz, 3, 1, 3, 1, 1)
    }

    fn classes(v: &[Sample]) -> (Model, Vec<u8>) {
        let mut cls = vec![0u8; v.len()];
        let m = measured_classes(v, &mut cls);
        (m, cls)
    }

    #[test]
    fn big_little_board_gives_two_ordered_classes() {
        // 8 A720 на 2600 МГц, 4 A520 на 1800 МГц с разбросом в доли процента, A520 в середине.
        let mut v: Vec<Sample> = (0..8).map(|i| a720(2600 + i)).collect();
        v.splice(2..2, (0..4).map(|i| a520(1800 - i)));
        let (m, cls) = classes(&v);
        assert_eq!((m.count, m.unmeasured, m.split, m.merged), (2, 0, false, false));
        assert_eq!((m.classes[0].cores, m.classes[0].capacity, m.classes[0].declared), (8, 1024, 0));
        assert_eq!((m.classes[1].cores, m.classes[1].declared), (4, 1));
        // A520/A720: (0.519 · 0.346 · 0.923 · 0.346 · 0.231)^(1/5) ≈ 0.421 → ≈ 431.
        assert!((422..440).contains(&m.classes[1].capacity), "{}", m.classes[1].capacity);
        assert!(cls[2..6].iter().all(|&c| c == 1));
        assert!(cls[..2].iter().chain(&cls[6..]).all(|&c| c == 0));
        assert_eq!(m.classes[0].mhz, 2603);
        assert_eq!(m.classes[1].perf[INT], (1800 + 1799 + 1798 + 1797) * 3 / 4);
    }

    #[test]
    fn same_model_on_higher_clock_is_its_own_class() {
        // «Prime» (4.4): та же модель на 2600 против 2400 МГц (7,7 %) — отдельный класс.
        let v = [a720(2400), a720(2600), a720(2600), a720(2400), a520(1800)];
        let (m, cls) = classes(&v);
        assert_eq!((m.count, m.split, m.merged), (3, true, false));
        assert_eq!(cls, [1, 0, 0, 1, 2]);
        assert_eq!(m.classes[1].capacity, (2400 * 1024 / 2600) as u16);
        // Тот же вектор, но частота другая (другая микроархитектура) — тоже отдельный класс.
        let mut odd = a720(2400);
        odd.mhz = 3000;
        assert_eq!(classes(&[a720(2400), odd]).0.count, 2);
    }

    #[test]
    fn one_differing_component_splits_a_class() {
        // Те же частота и целочисленная ширина, но вдвое меньше FMA за такт — другой класс.
        let narrow = core(0, 2000, 4, 1, 4, 2, 4);
        let (m, cls) = classes(&[core(0, 2000, 4, 2, 4, 2, 4), narrow]);
        assert_eq!((m.count, m.split), (2, true));
        assert_eq!(cls, [0, 1]);
        // 1024 / 2^(1/5) ≈ 891: проигрыш в одной составляющей из пяти.
        assert!((889..=893).contains(&m.classes[1].capacity), "{}", m.classes[1].capacity);
        // Микроядра FP нет (0) — не тот же класс, что с ним.
        let mut no_fp = core(0, 2000, 4, 2, 4, 2, 4);
        no_fp.perf[FP] = 0;
        assert_eq!(classes(&[core(0, 2000, 4, 2, 4, 2, 4), no_fp]).0.count, 2);
        // Внеочередное и упорядоченное при прочих равных — разные классы.
        let in_order = core(0, 2000, 4, 2, 4, 2, 1);
        assert_eq!(classes(&[core(0, 2000, 4, 2, 4, 2, 4), in_order]).0.count, 2);
    }

    #[test]
    fn indistinguishable_declared_classes_merge() {
        let mut other = a720(2000);
        other.declared = 1;
        let (m, cls) = classes(&[a720(2000), other]);
        assert_eq!((m.count, m.split, m.merged), (1, false, true));
        assert_eq!(cls, [0, 0]);
        assert_eq!(m.classes[0].capacity, 1024);
    }

    #[test]
    fn noise_widens_tolerance_up_to_a_cap() {
        // Одинаковые ЦП-ядра под шумом (виртуальная машина): разброс 12 % при шуме 10 % — один
        // класс; без учёта шума — несколько.
        let noisy = |k: u32, noise: u8| {
            let mut s = a720(1000);
            s.mhz = 0;
            s.perf = s.perf.map(|v| v * (100 + k) / 100);
            s.noise = [noise; DIMS];
            s
        };
        let v = [noisy(0, 10), noisy(6, 10), noisy(12, 10)];
        let (m, _) = classes(&v);
        assert_eq!((m.count, m.noise_max, m.reliable()), (1, 10, true));
        assert!(classes(&[noisy(0, 0), noisy(6, 0), noisy(12, 0)]).0.count > 1);
        // Шум выше потолка во всём и частоты нет — замер ничего не различает: недостоверен.
        let (m, _) = classes(&[noisy(0, 200), noisy(50, 200)]);
        assert!(!m.reliable());
        assert_eq!(m.excluded, [true; DIMS]);
    }

    #[test]
    fn excluded_component_does_not_split_and_frequency_alone_is_enough() {
        // Ветвления шумят выше потолка и расходятся сильнее расширенного допуска (1500 и 2200 —
        // 32 %): исключённые, они класс не делят.
        let mk = |br: u32| Sample {
            declared: 0,
            mhz: 2000,
            perf: [8000, 4000, 500, br, 2000],
            noise: [0, 0, 0, 40, 0],
            mhz_noise: 0,
        };
        let (m, cls) = classes(&[mk(1500), mk(2200)]);
        assert_eq!((m.count, m.excluded[BRANCH]), (1, true));
        assert_eq!(cls, [0, 0]);
        // Все составляющие шумят, но частота точна — она одна и различает: достоверно.
        let only_freq = |mhz: u32| Sample { declared: 0, mhz, perf: [1000; DIMS], noise: [60; DIMS], mhz_noise: 0 };
        let (m, _) = classes(&[only_freq(2600), only_freq(1800)]);
        assert!(m.reliable() && m.freq_used);
        assert_eq!(m.count, 2);
        // Замеров нет — и частоты нет, и модель недостоверна.
        let (m, _) = classes(&[Sample::default()]);
        assert!(!m.freq_used && !m.reliable());
        assert!(!classes(&[]).0.reliable());
    }

    #[test]
    fn noisy_component_is_excluded_not_the_whole_model() {
        // Пятый запуск на Orange Pi 6 Plus (LOG-QR-5): A720 на 1500 МГц — ветвления скачут
        // (1623..2142 за мкс, шум до 32 %), остальное точно; A520 на 1800 МГц. Параллелизма
        // загрузок тогда не мерили — здесь оценка (тест о шуме, а не о нём).
        let a720 = |br: u32, noise: u8| Sample {
            declared: 0,
            mhz: 1500,
            perf: [5200, 2990, 373, br, 1200],
            noise: [0, 0, 0, noise, 0],
            mhz_noise: 0,
        };
        let a520 = Sample { declared: 1, mhz: 1800, perf: [3194, 3587, 446, 1798, 450], noise: [0; DIMS], mhz_noise: 0 };
        let mut v = vec![
            a720(2068, 27),
            a720(1623, 2),
            a720(1860, 16),
            a720(2065, 27),
            a720(1723, 4),
            a720(1867, 16),
            a720(2142, 32),
            a720(1662, 0),
        ];
        v.splice(2..2, [a520; 4]);
        let (m, cls) = classes(&v);
        assert!(m.reliable());
        assert_eq!(m.excluded, [false, false, false, true, false]);
        assert!(m.freq_used);
        assert_eq!((m.count, m.split, m.merged, m.noise_max), (2, false, false, 0));
        assert_eq!((m.classes[0].cores, m.classes[1].cores), (8, 4));
        assert!(cls[2..6].iter().all(|&c| c == cls[2]) && cls[0] != cls[2]);
        // Ёмкость — по целым, FMA, L1 и параллелизму загрузок (ветвления исключены): A720
        // впереди по сложениям и параллелизму, A520 — по FMA и L1 на своей частоте.
        let fastest = &m.classes[0];
        assert_eq!(fastest.capacity, 1024);
        assert!(m.classes[1].capacity < 1024);
    }

    #[test]
    fn in_order_core_loses_capacity_on_latency_hiding() {
        // Восьмой запуск на Orange Pi 6 Plus (LOG-QR-8, средние классов): по четырём узким
        // составляющим A520 на 1800 МГц не хуже A720 на 1500 МГц. Пятая — параллелизм загрузок:
        // четыре независимые цепочки в L1 подряд блоками по четыре зависимые загрузки.
        // Внеочередное A720 ведёт их разом (1,00 такта на загрузку при задержке 4), упорядоченное
        // A520 встаёт на каждом блоке (3,25 такта): 1498 против 553 за мкс.
        let a720 = Sample { declared: 0, mhz: 1499, perf: [5107, 2991, 374, 2031, 1498], noise: [0; DIMS], mhz_noise: 0 };
        let a520 = Sample { declared: 1, mhz: 1800, perf: [3196, 3590, 449, 1619, 553], noise: [0; DIMS], mhz_noise: 0 };
        let mut v = vec![a720; 8];
        v.splice(2..2, [a520; 4]);
        let (m, cls) = classes(&v);
        assert_eq!((m.count, m.split, m.merged), (2, false, false));
        assert!(cls[2..6].iter().all(|&c| c == 1) && cls[..2].iter().all(|&c| c == 0));
        assert_eq!(m.classes[0].capacity, 1024);
        // (0,626 · 1,200 · 1,201 · 0,797 · 0,369)^(1/5) ≈ 0,767 → 785, как на плате.
        assert_eq!(m.classes[1].capacity, 785);
        assert_eq!(m.classes[1].perf[MLP], 553);
        // Чередующиеся цепочки с использованием за загрузкой (первый вариант микроядра, седьмой
        // запуск) A520 перекрыл сам — 1,49 такта против 1,25 у A720, 1205 против 1198 за мкс:
        // такая составляющая классы не разводит, ёмкость A520 — почти 1024 (на плате — 1021).
        let interleaved = |perf: [u32; DIMS], declared: u8, mhz: u32| Sample { declared, mhz, perf, noise: [0; DIMS], mhz_noise: 0 };
        let mut v = vec![interleaved([5094, 2991, 374, 1653, 1198], 0, 1499); 8];
        v.splice(2..2, [interleaved([3196, 3590, 449, 1798, 1205], 1, 1799); 4]);
        assert_eq!(classes(&v).0.classes[1].capacity, 1021);
    }

    #[test]
    fn plausibility_of_real_and_emulated_cores() {
        // Восьмой запуск: A720 и A520 по тактам PMU (× 100).
        let a720 = [341, 199, 400, 142, 100];
        let a520 = [177, 199, 400, 89, 325];
        assert!(plausible(100, &a720) && plausible(100, &a520));
        // QEMU `-icount`: такт на инструкцию — L1 за такт, FMA как сложение.
        assert!(!plausible(100, &[100, 100, 100, 100, 92]));
        // Каждая граница — сама по себе.
        assert!(!plausible(89, &a720) && !plausible(126, &a720) && plausible(90, &a720) && plausible(125, &a720));
        let with = |d: usize, v: u32| {
            let mut pc = a720;
            pc[d] = v;
            plausible(100, &pc)
        };
        assert!(!with(INT, 94) && with(INT, 95));
        assert!(!with(FP, 24) && with(FP, 25));
        assert!(!with(MEM, 199) && with(MEM, 200) && with(MEM, 1000) && !with(MEM, 1001));
        assert!(!with(BRANCH, 24) && with(BRANCH, 25));
        assert!(!with(MLP, 24) && with(MLP, 25) && with(MLP, 1200) && !with(MLP, 1201));
    }

    #[test]
    fn classes_are_ordered_by_capacity() {
        // Медленные первыми во входе — номера классов всё равно от самого быстрого.
        let v = [a520(1800), a520(1800), a720(2600)];
        let (m, cls) = classes(&v);
        assert_eq!(cls, [1, 1, 0]);
        assert!(m.classes[0].capacity > m.classes[1].capacity);
        assert_eq!(m.classes[0].declared, 0);
    }

    #[test]
    fn unmeasured_and_unknown_frequency() {
        // Нет замера — не в классе; частота неизвестна (0 МГц) — по вектору.
        let mut a = a720(2000);
        a.mhz = 0;
        let (m, cls) = classes(&[a, a720(2000), Sample { declared: 1, ..Sample::default() }]);
        assert_eq!((m.count, m.unmeasured), (1, 1));
        assert_eq!(cls, [0, 0, UNMEASURED]);
        assert_eq!(m.classes[0].mhz, 1000, "среднее с неизвестной частотой как нулём");
        assert_eq!(measured_classes(&[], &mut []).count, 0);
        // Слишком много разных — не больше MAX_CLASSES, без паники.
        let many: Vec<Sample> = (0..20).map(|i| a720(1000 + 200 * i)).collect();
        let (m, cls) = classes(&many);
        assert_eq!(m.count, MAX_CLASSES);
        assert!(cls.iter().all(|&c| usize::from(c) < MAX_CLASSES));
    }

    #[test]
    fn missing_component_on_both_cores_is_still_one_class() {
        // У обоих ЦП-ядер нет микроядра FP — они одинаковы; ноль в одной составляющей — замер
        // есть (не UNMEASURED).
        let mut a = a720(2000);
        a.perf[FP] = 0;
        let (m, cls) = classes(&[a, a]);
        assert_eq!((m.count, m.unmeasured), (1, 0));
        assert_eq!(cls, [0, 0]);
        let mut no_int = a720(2000);
        no_int.perf[INT] = 0;
        let (m, cls) = classes(&[no_int]);
        assert_eq!((m.count, m.unmeasured, cls[0]), (1, 0, 0));
    }

    #[test]
    fn fastest_core_leads_its_class() {
        // 100, 96, 92 при допуске 5 %: от самого быстрого — {100, 96} и {92}; от медленного
        // вышло бы {92, 96} и {100}.
        let flat = |v: u32| Sample { declared: 0, mhz: 0, perf: [v; DIMS], noise: [0; DIMS], mhz_noise: 0 };
        let (m, cls) = classes(&[flat(92), flat(100), flat(96)]);
        assert_eq!(cls, [1, 0, 0]);
        assert_eq!((m.classes[0].cores, m.classes[1].cores), (2, 1));
    }

    #[test]
    fn class_numbers_follow_capacity_of_averages() {
        // Самое быстрое ЦП-ядро ведёт класс A, но его соседи на 5 % медленнее, и среднее A ниже,
        // чем у класса B с другим вектором (≈ 99): B — класс 0, номера ЦП-ядер перенумерованы.
        let flat = |v: u32| Sample { declared: 0, mhz: 0, perf: [v; DIMS], noise: [0; DIMS], mhz_noise: 0 };
        let b = Sample { declared: 1, mhz: 0, perf: [120, 80, 100, 100, 100], noise: [0; DIMS], mhz_noise: 0 };
        let v = [flat(100), flat(95), flat(95), flat(95), flat(95), flat(95), b];
        let (m, cls) = classes(&v);
        assert_eq!(m.count, 2);
        assert_eq!((m.classes[0].cores, m.classes[0].declared, m.classes[0].capacity), (1, 1, 1024));
        assert_eq!(cls, [1, 1, 1, 1, 1, 1, 0]);
    }

    #[test]
    fn cores_beyond_class_limit_join_the_slowest_class() {
        // Частоты через 10 %: каждое ЦП-ядро — свой класс, пока классов хватает.
        let many: Vec<Sample> = (0..20).map(|i| a720((1000.0 * 1.1f64.powi(i)) as u32)).collect();
        let (m, cls) = classes(&many);
        assert_eq!(m.count, MAX_CLASSES);
        assert_eq!(m.classes[0].cores, 1);
        assert_eq!(cls[19], 0, "самое быстрое — класс 0");
        assert_eq!(cls[0], (MAX_CLASSES - 1) as u8, "самое медленное — в последнем классе");
        assert_eq!(m.classes[MAX_CLASSES - 1].cores, 13);
    }

    #[test]
    fn root_and_score() {
        assert_eq!(root(0, 4), 0);
        assert_eq!(root(15, 4), 1);
        assert_eq!(root(16, 4), 2);
        assert_eq!(root(u128::from(u32::MAX).pow(4), 4), u64::from(u32::MAX));
        let all = [true; DIMS];
        assert_eq!(score(&[32, 1, 1, 1, 1], &all), 2);
        assert_eq!(score(&[0, 0, 0, 0, 32], &all), 2, "нуль считается единицей");
        assert_eq!(score(&[16, 1, 1, 1, 1000], &[true, true, true, true, false]), 2, "исключённая не считается");
        // Произведение пяти u32 переполнило бы u128 — насыщается, без паники.
        assert_eq!(score(&[u32::MAX; DIMS], &all), root(u128::MAX, 5));
        assert_eq!(capacity(&[1; DIMS], &[2; DIMS], &all), 512);
        assert_eq!(capacity(&[1, 1, 1, 9, 1], &[2, 2, 2, 1, 2], &[true, true, true, false, true]), 512);
        assert_eq!(used_dims(&[true; DIMS]), all, "исключены все — считать по всем");
        // Крайние значения — без переполнения: обгон лучшего ограничен, ёмкость — не выше 1024.
        assert_eq!(capacity(&[u32::MAX; DIMS], &[1; DIMS], &all), 1024);
        // (256 × (1/65536)⁴)^(1/5) (каждое отношение — не меньше одной 65536-й): ≈ 0,0004 → 0.
        assert_eq!(capacity(&[u32::MAX, 1, 1, 1, 1], &[1, u32::MAX, u32::MAX, u32::MAX, u32::MAX], &all), 0);
        assert_eq!(capacity(&[0; DIMS], &[u32::MAX; DIMS], &all), 0);
    }

    #[test]
    fn mixed_groups_counts_clusters_with_several_classes() {
        let pairs = [(0u16, 0u8), (0, 0), (1, 0), (1, 1), (2, 1), (2, UNMEASURED), (300, 0), (300, 1)];
        assert_eq!(mixed_groups(pairs), 1);
        assert_eq!(mixed_groups([(5, 2), (5, 3), (6, 1), (6, 2)]), 2);
        assert_eq!(mixed_groups([]), 0);
    }
}
