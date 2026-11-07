//! Классы ЦП-ядер по измерениям (раздел 4.4, ADR 052). Калибровка при загрузке даёт для
//! каждого ЦП-ядра частоту (счётчик тактов PMU против системного таймера) и вектор
//! производительности: независимые целочисленные сложения, независимые FMA, зависимые загрузки
//! из L1 (обход указателей), предсказанные взятые ветвления — операций за микросекунду.
//! ЦП-ядра, у которых частота и все составляющие в пределах допуска, — один класс; допуск
//! расширяется на шум замера (разброс повторов), чтобы шум не плодил классы. Классы упорядочены
//! по ёмкости (0 — самый быстрый); ёмкость — 0..=1024, среднее геометрическое отношений
//! составляющих к самому быстрому классу (как сводный балл наборов тестов).
//! Измерение важнее декларации (4.1): класс по MIDR и L2 (`classify`) — декларация; её
//! расхождения с замером — заметки модели (`split`, `merged`).

/// Составляющие вектора производительности (номера в `Sample::perf`).
pub const INT: usize = 0;
pub const FP: usize = 1;
pub const MEM: usize = 2;
pub const BRANCH: usize = 3;
pub const DIMS: usize = 4;
/// Имена составляющих в журнале.
pub const DIM_NAMES: [&str; DIMS] = ["int", "fp", "mem", "br"];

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
    /// Шум замера: разброс повторов, процентов.
    pub noise_pct: u8,
}

impl Sample {
    pub fn measured(&self) -> bool {
        self.perf.iter().any(|&v| v != 0)
    }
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
    /// Наибольший шум замера среди ЦП-ядер, процентов.
    pub noise_max: u8,
}

/// `a` и `b` отличаются больше `tol_pct` процентов (от большего).
fn differ(a: u64, b: u64, tol_pct: u64) -> bool {
    a.abs_diff(b) * 100 > tol_pct * a.max(b)
}

/// Замеры `a` и `b` — один класс.
fn same_class(a: &Sample, b: &Sample) -> bool {
    let tol = TOLERANCE_PCT + u64::from(a.noise_pct.max(b.noise_pct)).min(NOISE_CAP_PCT);
    let freq = a.mhz == 0 || b.mhz == 0 || !differ(u64::from(a.mhz), u64::from(b.mhz), tol);
    freq && a.perf.iter().zip(&b.perf).all(|(&x, &y)| match (x, y) {
        (0, 0) => true,
        (0, _) | (_, 0) => false,
        _ => !differ(u64::from(x), u64::from(y), tol),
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

/// Сводный балл вектора: среднее геометрическое составляющих (нуль считается единицей —
/// ЦП-ядро без вида операций сильно теряет, но балл не обнуляется).
fn score(perf: &[u32; DIMS]) -> u64 {
    root(perf.iter().fold(1u128, |p, &v| p * u128::from(v.max(1))), DIMS as u32)
}

/// Отношение составляющей к лучшему классу (Q16) не больше 256: класс может обгонять лучший в
/// одной составляющей (у лучшего там нет микроядра — единица), а произведение четырёх
/// неограниченных отношений переполнило бы u128.
const RATIO_MAX: u128 = 256 << 16;

/// Ёмкость `perf` относительно `best`: 1024 × среднее геометрическое отношений (Q16 на
/// составляющую — точнее, чем отношение округлённых баллов).
fn capacity(perf: &[u32; DIMS], best: &[u32; DIMS]) -> u16 {
    let prod = perf.iter().zip(best).fold(1u128, |p, (&v, &b)| {
        p * ((u128::from(v.max(1)) << 16) / u128::from(b.max(1))).clamp(1, RATIO_MAX)
    });
    ((u64::from(root(prod, DIMS as u32) as u32) * 1024) >> 16).min(1024) as u16
}

/// Классы по замерам: `class_of[i]` — класс `samples[i]` (`UNMEASURED` — без замера).
pub fn measured_classes(samples: &[Sample], class_of: &mut [u8]) -> Model {
    let mut m = Model::default();
    let n = samples.len().min(class_of.len()).min(256);
    // Порядок — от лучшего балла: представитель класса — его первое (самое быстрое) ЦП-ядро.
    let mut order = [0u16; 256];
    for (i, o) in order[..n].iter_mut().enumerate() {
        *o = i as u16;
    }
    // Без кучи — нестабильная сортировка; номер ЦП-ядра в ключе делает порядок однозначным.
    order[..n].sort_unstable_by_key(|&i| (core::cmp::Reverse(score(&samples[usize::from(i)].perf)), i));
    let mut rep = [Sample::default(); MAX_CLASSES];
    let mut sums = [(0u64, [0u64; DIMS]); MAX_CLASSES];
    for &i in &order[..n] {
        let s = samples[usize::from(i)];
        if !s.measured() {
            class_of[usize::from(i)] = UNMEASURED;
            m.unmeasured += 1;
            continue;
        }
        m.noise_max = m.noise_max.max(s.noise_pct);
        let c = match (0..m.count).find(|&c| same_class(&rep[c], &s)) {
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
    let best = m.classes[..m.count].iter().map(|c| c.perf).max_by_key(score).unwrap_or_default();
    for cl in &mut m.classes[..m.count] {
        cl.capacity = capacity(&cl.perf, &best);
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
    /// такт, задержкой L1 `l1` тактов и `br` взятых ветвлений за такт.
    fn core(declared: u8, mhz: u32, int: u32, fp: u32, l1: u32, br: u32) -> Sample {
        Sample { declared, mhz, perf: [mhz * int, mhz * fp, mhz / l1, mhz * br], noise_pct: 0 }
    }

    fn a720(mhz: u32) -> Sample {
        core(0, mhz, 4, 2, 4, 2)
    }

    fn a520(mhz: u32) -> Sample {
        core(1, mhz, 3, 1, 3, 1)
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
        // A520/A720: (0.519 · 0.346 · 0.923 · 0.346)^(1/4) ≈ 0.483 → ≈ 494.
        assert!((485..505).contains(&m.classes[1].capacity), "{}", m.classes[1].capacity);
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
        let narrow = core(0, 2000, 4, 1, 4, 2);
        let (m, cls) = classes(&[core(0, 2000, 4, 2, 4, 2), narrow]);
        assert_eq!((m.count, m.split), (2, true));
        assert_eq!(cls, [0, 1]);
        // 1024 / 2^(1/4) ≈ 861: проигрыш в одной составляющей из четырёх.
        assert!((858..=862).contains(&m.classes[1].capacity), "{}", m.classes[1].capacity);
        // Микроядра FP нет (0) — не тот же класс, что с ним.
        let mut no_fp = core(0, 2000, 4, 2, 4, 2);
        no_fp.perf[FP] = 0;
        assert_eq!(classes(&[core(0, 2000, 4, 2, 4, 2), no_fp]).0.count, 2);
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
            s.noise_pct = noise;
            s
        };
        let v = [noisy(0, 10), noisy(6, 10), noisy(12, 10)];
        let (m, _) = classes(&v);
        assert_eq!((m.count, m.noise_max), (1, 10));
        assert!(classes(&[noisy(0, 0), noisy(6, 0), noisy(12, 0)]).0.count > 1);
        // Шум выше потолка не сливает вдвое разные ЦП-ядра.
        let mut slow = noisy(0, 200);
        slow.perf = slow.perf.map(|v| v / 2);
        assert_eq!(classes(&[noisy(0, 200), slow]).0.count, 2);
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
        let flat = |v: u32| Sample { declared: 0, mhz: 0, perf: [v; DIMS], noise_pct: 0 };
        let (m, cls) = classes(&[flat(92), flat(100), flat(96)]);
        assert_eq!(cls, [1, 0, 0]);
        assert_eq!((m.classes[0].cores, m.classes[1].cores), (2, 1));
    }

    #[test]
    fn class_numbers_follow_capacity_of_averages() {
        // Самое быстрое ЦП-ядро ведёт класс A, но его соседи на 5 % медленнее, и среднее A ниже,
        // чем у класса B с другим вектором (≈ 99): B — класс 0, номера ЦП-ядер перенумерованы.
        let flat = |v: u32| Sample { declared: 0, mhz: 0, perf: [v; DIMS], noise_pct: 0 };
        let b = Sample { declared: 1, mhz: 0, perf: [120, 80, 100, 100], noise_pct: 0 };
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
        assert_eq!(score(&[16, 1, 1, 1]), 2);
        assert_eq!(score(&[0, 0, 0, 16]), 2, "нуль считается единицей");
        assert_eq!(capacity(&[1, 1, 1, 1], &[2, 2, 2, 2]), 512);
        // Крайние значения — без переполнения: обгон лучшего ограничен, ёмкость — не выше 1024.
        assert_eq!(capacity(&[u32::MAX; DIMS], &[1, 1, 1, 1]), 1024);
        // 256 × (1/65536)³ (каждое отношение — не меньше одной 65536-й): ≈ 0,001 → 1.
        assert_eq!(capacity(&[u32::MAX, 1, 1, 1], &[1, u32::MAX, u32::MAX, u32::MAX]), 1);
        assert_eq!(capacity(&[0; DIMS], &[u32::MAX; DIMS]), 0);
    }

    #[test]
    fn mixed_groups_counts_clusters_with_several_classes() {
        let pairs = [(0u16, 0u8), (0, 0), (1, 0), (1, 1), (2, 1), (2, UNMEASURED), (300, 0), (300, 1)];
        assert_eq!(mixed_groups(pairs), 1);
        assert_eq!(mixed_groups([(5, 2), (5, 3), (6, 1), (6, 2)]), 2);
        assert_eq!(mixed_groups([]), 0);
    }
}
