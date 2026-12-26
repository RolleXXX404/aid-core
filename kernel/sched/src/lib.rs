// SPDX-License-Identifier: Apache-2.0
//! Планировщик ЦП-ядра без unsafe (раздел 9): одна полоса EEVDF — «подходящий с
//! самым ранним виртуальным дедлайном».
//!
//! - У сущности (поток с контекстом планирования) есть вес и срез — размер запроса.
//!   Виртуальное время сущности растёт обратно весу: `Δv = Δt · W0 / w`.
//! - Виртуальное время очереди `V` — средневзвешенное `v` всех сущностей в очереди.
//!   Сущность подходит (eligible), если `v ≤ V`, то есть система ей не переплатила.
//! - Виртуальный дедлайн запроса — `v + срез · W0 / w`. Из подходящих исполняется
//!   сущность с самым ранним дедлайном: доля процессора пропорциональна весу, а
//!   задержка ограничена размером среза.
//! - Ушедшая из очереди (сон, выход) сущность уносит отставание (lag), ограниченное
//!   двумя срезами, и возвращается на `V − lag / w`: сон не даёт ни штрафа, ни
//!   накопленного права монополизировать ЦП-ядро.
//!
//! Очередь интрузивная: связи лежат в самих сущностях (у ядра — в TCB), очередь
//! ЦП-ядра — несколько слов. Поиск линейный: для десятков потоков на ЦП-ядро это
//! быстрее дерева; дополненное дерево — когда понадобятся тысячи.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod placement;

/// Вес сущности с QoS по умолчанию (как nice 0 в Linux).
pub const WEIGHT_DEFAULT: u32 = 1024;
pub const WEIGHT_MIN: u32 = 16;
pub const WEIGHT_MAX: u32 = 1 << 16;
/// Срез по умолчанию: размер запроса EEVDF.
pub const SLICE_DEFAULT_NS: u64 = 3_000_000;
pub const SLICE_MIN_NS: u64 = 100_000;
pub const SLICE_MAX_NS: u64 = 100_000_000;

/// Долг после `passed` полных периодов. К ранее списанным `prior` нс добавился один
/// непрерывный отрезок исполнения длиной `past` нс до последней границы. Время в новом
/// периоде списывается отдельно. Для контекста с ограничением 0 < бюджет < период.
pub fn budget_debt(budget: u64, period: u64, passed: u64, prior: u64, past: u64) -> u64 {
    debug_assert!(budget > 0 && budget < period);
    // Насыщаем только итог. Сумма списаний и покрытие могут быть больше u64,
    // даже если их разность мала.
    let credit = u128::from(passed) * u128::from(budget);
    let charged = u128::from(prior) + u128::from(past);
    let debt = u64::try_from(charged.saturating_sub(credit)).unwrap_or(u64::MAX);
    if passed <= 1 || past <= budget {
        return debt;
    }
    // Время до начала отрезка может погасить старый долг. Неизрасходованная часть
    // того бюджета сгорает. Сам отрезок покрывают полные периоды работы и часть
    // первого периода (не больше бюджета и не больше отработанного в нём).
    let covered = (past / period) * budget + (past % period).min(budget);
    debt.max(past - covered)
}

/// Опорный вес: в его единицах считается виртуальное время.
const W0: u64 = WEIGHT_DEFAULT as u64;
/// Когда `V` перерастает этот порог, виртуальное время сдвигается к нулю.
const REBASE_AT: u64 = 1 << 62;

/// `a · b / d` с насыщением: произведение помещается в u64 (для `ns · W0` — до 2^54 нс) —
/// аппаратное деление, иначе точная формула u128 (её деление — вызов на ≈100 инструкций; AID
/// Labs H18). Результат тот же до бита.
#[inline]
fn mul_div_sat(a: u64, b: u64, d: u64) -> u64 {
    match a.checked_mul(b) {
        Some(p) => p / d,
        None => u64::try_from(u128::from(a) * u128::from(b) / u128::from(d)).unwrap_or(u64::MAX),
    }
}

/// `n / d`, младшие 64 бита частного (как `as u64`): `n` помещается в u64 — аппаратное деление
/// (AID Labs H18).
#[inline]
fn div_wide(n: u128, d: u64) -> u64 {
    match u64::try_from(n) {
        Ok(n) => n / d,
        Err(_) => (n / u128::from(d)) as u64,
    }
}

/// Сущность планирования. Нулевая — пустая: вне очереди, вес не задан.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Entity {
    weight: u32,
    slice: u64,
    vruntime: u64,
    deadline: u64,
    /// Отставание при снятии с очереди: `w · (V − v)`, не больше двух срезов.
    lag: i64,
    /// Связи списка очереди: номер сущности + 1, 0 — нет.
    next: u32,
    prev: u32,
    queued: bool,
}

impl Entity {
    pub const EMPTY: Entity = Entity {
        weight: 0,
        slice: 0,
        vruntime: 0,
        deadline: 0,
        lag: 0,
        next: 0,
        prev: 0,
        queued: false,
    };

    /// Сущность с весом и срезом (оба приводятся к допустимым пределам).
    pub fn new(weight: u32, slice_ns: u64) -> Entity {
        Entity {
            weight: weight.clamp(WEIGHT_MIN, WEIGHT_MAX),
            slice: slice_ns.clamp(SLICE_MIN_NS, SLICE_MAX_NS),
            ..Entity::EMPTY
        }
    }

    pub const fn weight(&self) -> u32 {
        self.weight
    }

    pub const fn slice(&self) -> u64 {
        self.slice
    }

    pub const fn is_queued(&self) -> bool {
        self.queued
    }

    pub const fn vruntime(&self) -> u64 {
        self.vruntime
    }

    pub const fn deadline(&self) -> u64 {
        self.deadline
    }

    pub const fn lag(&self) -> i64 {
        self.lag
    }

    /// Виртуальная длина запроса.
    fn vslice(&self) -> u64 {
        self.slice * W0 / u64::from(self.weight)
    }

    /// Виртуальное время за `ns` реального исполнения.
    #[inline]
    fn vdelta(&self, ns: u64) -> u64 {
        if self.weight == WEIGHT_DEFAULT {
            return ns;
        }
        mul_div_sat(ns, W0, u64::from(self.weight))
    }

    /// Предел отставания: два среза, в единицах `w · v`.
    fn lag_limit(&self) -> i64 {
        (2 * self.slice * W0) as i64
    }
}

/// Где очередь берёт сущности: у ядра — поле TCB, в тестах — массив.
pub trait Store {
    fn entity(&self, id: u32) -> &Entity;
    fn entity_mut(&mut self, id: u32) -> &mut Entity;
}

/// Очередь готовых сущностей ЦП-ядра (вместе с исполняемой).
#[derive(Clone, Copy, Debug, Default)]
pub struct RunQueue {
    /// Первая сущность: номер + 1, 0 — очередь пуста.
    head: u32,
    len: u32,
    /// Уступившая до ближайшего выбора: номер + 1, 0 — никто.
    yielded: u32,
    sum_w: u64,
    /// `Σ w · v`: из него `V` без потери точности (u128 вмещает 2^16 сущностей).
    sum_wv: u128,
    /// `V` пустой очереди: сюда встанет следующая сущность.
    idle_v: u64,
}

impl RunQueue {
    pub const fn new() -> RunQueue {
        RunQueue {
            head: 0,
            len: 0,
            yielded: 0,
            sum_w: 0,
            sum_wv: 0,
            idle_v: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len as usize
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Суммарный вес очереди.
    pub const fn weight(&self) -> u64 {
        self.sum_w
    }

    /// Виртуальное время очереди `V`.
    pub fn vtime(&self) -> u64 {
        if self.sum_w == 0 {
            self.idle_v
        } else {
            div_wide(self.sum_wv, self.sum_w)
        }
    }

    /// Подходит ли сущность: `v ≤ V` без деления.
    fn eligible(&self, e: &Entity) -> bool {
        u128::from(e.vruntime) * u128::from(self.sum_w) <= self.sum_wv
    }

    /// Номера сущностей очереди.
    pub fn ids<'a>(&self, store: &'a impl Store) -> impl Iterator<Item = u32> + 'a {
        let mut cur = self.head;
        core::iter::from_fn(move || {
            let id = cur.checked_sub(1)?;
            cur = store.entity(id).next;
            Some(id)
        })
    }

    /// Поставить сущность в очередь: на `V` с поправкой на унесённое отставание.
    /// Сущность без веса или уже стоящая в очереди не ставится.
    pub fn enqueue(&mut self, store: &mut impl Store, id: u32) -> bool {
        let v_queue = self.vtime();
        let head = self.head;
        let e = store.entity_mut(id);
        if e.queued || e.weight == 0 {
            return false;
        }
        let shift = e.lag / i64::from(e.weight);
        e.vruntime = v_queue.saturating_add_signed(-shift);
        e.deadline = e.vruntime.saturating_add(e.vslice());
        e.lag = 0;
        e.queued = true;
        e.prev = 0;
        e.next = head;
        let (w, v) = (u64::from(e.weight), e.vruntime);
        if let Some(h) = head.checked_sub(1) {
            store.entity_mut(h).prev = id + 1;
        }
        self.head = id + 1;
        self.len += 1;
        self.sum_w += w;
        self.sum_wv += u128::from(w) * u128::from(v);
        true
    }

    /// Снять сущность с очереди (сон, выход, смена ЦП-ядра). Отставание сохраняется
    /// в сущности, ограниченное двумя срезами.
    pub fn dequeue(&mut self, store: &mut impl Store, id: u32) -> bool {
        let v_queue = self.vtime();
        let e = store.entity_mut(id);
        if !e.queued {
            return false;
        }
        let (w, v) = (u64::from(e.weight), e.vruntime);
        let lag = i128::from(w) * (i128::from(v_queue) - i128::from(v));
        let limit = i128::from(e.lag_limit());
        e.lag = lag.clamp(-limit, limit) as i64;
        e.queued = false;
        if self.yielded == id + 1 {
            self.yielded = 0;
        }
        let (prev, next) = (e.prev, e.next);
        e.prev = 0;
        e.next = 0;
        match prev.checked_sub(1) {
            Some(p) => store.entity_mut(p).next = next,
            None => self.head = next,
        }
        if let Some(n) = next.checked_sub(1) {
            store.entity_mut(n).prev = prev;
        }
        self.len -= 1;
        self.sum_w -= w;
        self.sum_wv -= u128::from(w) * u128::from(v);
        if self.sum_w == 0 {
            self.idle_v = v_queue;
        }
        true
    }

    /// Учесть `ns` реального исполнения сущности. `true` — её запрос исчерпан: начат
    /// новый с новым дедлайном, пора выбирать заново.
    pub fn charge(&mut self, store: &mut impl Store, id: u32, ns: u64) -> bool {
        let e = store.entity_mut(id);
        if !e.queued {
            return false;
        }
        // Даже при насыщении в сумму идёт ровно прибавка к v, иначе V перестанет
        // быть средним, а после снятия последнего потока в сумме останется хвост.
        let dv = e.vdelta(ns).min(u64::MAX - e.vruntime);
        e.vruntime += dv;
        let done = e.vruntime >= e.deadline;
        if done {
            e.deadline = e.vruntime.saturating_add(e.vslice());
        }
        self.sum_wv += u128::from(e.weight) * u128::from(dv);
        if self.needs_rebase() {
            self.rebase(store);
        }
        done
    }

    /// Вызывается только при списании с участника непустой очереди.
    /// floor(S / W) > R эквивалентно S >= (R + 1) * W при W > 0.
    #[inline]
    fn needs_rebase(&self) -> bool {
        debug_assert_ne!(self.sum_w, 0);
        self.sum_wv >= u128::from(REBASE_AT + 1) * u128::from(self.sum_w)
    }

    /// Сдвинуть виртуальное время всех сущностей очереди к нулю: важны только разности.
    fn rebase(&mut self, store: &mut impl Store) {
        let Some(min_v) = self.ids(store).map(|id| store.entity(id).vruntime).min() else {
            return;
        };
        let mut cur = self.head;
        while let Some(id) = cur.checked_sub(1) {
            let e = store.entity_mut(id);
            e.vruntime -= min_v;
            // Срез, для которого до сдвига не хватило разрядов, снова помещается.
            if e.deadline == u64::MAX {
                e.deadline = e.vruntime.saturating_add(e.vslice());
            } else {
                e.deadline -= min_v;
            }
            cur = e.next;
        }
        self.sum_wv -= u128::from(self.sum_w) * u128::from(min_v);
    }

    /// Следующая к исполнению: из подходящих — с самым ранним дедлайном (при равенстве —
    /// с меньшим виртуальным временем, затем с меньшим номером).
    /// Уступивший пропускает один выбор, если есть другой подходящий поток.
    pub fn pick(&mut self, store: &impl Store) -> Option<u32> {
        let yielded = core::mem::take(&mut self.yielded);
        let mut best: Option<(u64, u64, u32)> = None;
        let mut fallback: Option<(u64, u32)> = None;
        for id in self.ids(store) {
            let e = store.entity(id);
            if fallback.is_none_or(|(v, i)| (e.vruntime, id) < (v, i)) {
                fallback = Some((e.vruntime, id));
            }
            if id + 1 != yielded
                && self.eligible(e)
                && best.is_none_or(|b| (e.deadline, e.vruntime, id) < b)
            {
                best = Some((e.deadline, e.vruntime, id));
            }
        }
        // Если подходит только уступивший, он же имеет минимальное v.
        best.map(|b| b.2).or(fallback.map(|f| f.1))
    }

    /// Реальное время до конца текущего запроса сущности, нс.
    pub fn slice_left_ns(&self, store: &impl Store, id: u32) -> u64 {
        let e = store.entity(id);
        let dv = e.deadline.saturating_sub(e.vruntime);
        mul_div_sat(dv, u64::from(e.weight), W0)
    }

    /// Вытесняет ли поставленная в очередь `new` исполняемую `curr`: `new` подходит и
    /// её дедлайн раньше.
    pub fn preempts(&self, store: &impl Store, new: u32, curr: u32) -> bool {
        let (n, c) = (store.entity(new), store.entity(curr));
        n.queued && self.eligible(n) && n.deadline < c.deadline
    }

    /// Передать место в очереди: `to` (вне очереди) встаёт на место `from` — с его весом,
    /// срезом, виртуальным временем и дедлайном, — а `from` уходит из очереди без
    /// отставания. Суммы очереди не меняются: так сервер исполняется на сущности клиента
    /// (одалживание контекста при IPC, раздел 9.4) и возвращает её вместе с ответом.
    #[inline(always)]
    pub fn transfer(&mut self, store: &mut impl Store, from: u32, to: u32) -> bool {
        let f = *store.entity(from);
        if from == to || !f.queued || store.entity(to).queued {
            return false;
        }
        *store.entity_mut(to) = Entity { lag: 0, ..f };
        if self.yielded == from + 1 {
            self.yielded = to + 1;
        }
        let fe = store.entity_mut(from);
        fe.queued = false;
        fe.prev = 0;
        fe.next = 0;
        fe.lag = 0;
        match f.prev.checked_sub(1) {
            Some(p) => store.entity_mut(p).next = to + 1,
            None => self.head = to + 1,
        }
        if let Some(n) = f.next.checked_sub(1) {
            store.entity_mut(n).prev = to + 1;
        }
        true
    }

    /// Уступить остаток запроса. Следующий начинается от фактического v: сдвиг старого
    /// дедлайна на срез позволял накопить произвольно длинный срез повторными уступками.
    pub fn yield_entity(&mut self, store: &mut impl Store, id: u32) {
        let e = store.entity_mut(id);
        if e.queued {
            e.deadline = e.vruntime.saturating_add(e.vslice());
            self.yielded = id + 1;
        }
    }

    /// Сменить вес и срез; стоящая в очереди сущность переставляется с сохранением
    /// отставания.
    pub fn reweight(&mut self, store: &mut impl Store, id: u32, weight: u32, slice_ns: u64) {
        let queued = store.entity(id).queued;
        if queued {
            self.dequeue(store, id);
        }
        let e = store.entity_mut(id);
        let (old_w, lag) = (e.weight.max(1), e.lag);
        e.weight = weight.clamp(WEIGHT_MIN, WEIGHT_MAX);
        e.slice = slice_ns.clamp(SLICE_MIN_NS, SLICE_MAX_NS);
        // Отставание — в единицах w · v: пересчитать в новый вес и новый предел.
        let scaled = i128::from(lag) * i128::from(e.weight) / i128::from(old_w);
        let limit = i128::from(e.lag_limit());
        e.lag = scaled.clamp(-limit, limit) as i64;
        if queued {
            self.enqueue(store, id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_debt_matches_period_by_period_accounting() {
        // Эталон списывает исполнение и гасит долг на каждой границе по очереди.
        // Отрезок может начаться после простоя и захватить несколько полных периодов.
        for period in 2u64..=15 {
            for budget in 1..period {
                for prior in 0..=2 * period {
                    for passed in 1..=5 {
                        for past in 0..=passed * period {
                            let mut debt = prior;
                            for i in (0..passed).rev() {
                                let active = past.saturating_sub(i * period).min(period);
                                debt = (debt + active).saturating_sub(budget);
                            }
                            assert_eq!(
                                budget_debt(budget, period, passed, prior, past),
                                debt,
                                "{budget}/{period}, было {prior}, периодов {passed}, работа {past}"
                            );
                        }
                    }
                }
            }
        }
        assert_eq!(budget_debt(1, 2, 1, u64::MAX, 1), u64::MAX);
        assert_eq!(budget_debt(1, 2, 1, u64::MAX, 2), u64::MAX);
        assert_eq!(budget_debt(2, 3, u64::MAX, u64::MAX, 0), 0);
        assert_eq!(budget_debt(2, 3, u64::MAX, u64::MAX, 1), 0);
    }

    struct Arr(Vec<Entity>);

    impl Store for Arr {
        fn entity(&self, id: u32) -> &Entity {
            &self.0[id as usize]
        }
        fn entity_mut(&mut self, id: u32) -> &mut Entity {
            &mut self.0[id as usize]
        }
    }

    fn arr(weights: &[u32]) -> Arr {
        Arr(weights
            .iter()
            .map(|&w| Entity::new(w, SLICE_DEFAULT_NS))
            .collect())
    }

    /// Исполнять `total` нс: каждый раз — до конца запроса выбранной сущности.
    /// Возвращает время каждой и наибольшее ожидание между запусками.
    fn run(rq: &mut RunQueue, s: &mut Arr, total: u64) -> (Vec<u64>, Vec<u64>) {
        let n = s.0.len();
        let (mut got, mut wait, mut last) = (vec![0; n], vec![0; n], vec![0u64; n]);
        let mut t = 0;
        while t < total {
            let id = rq.pick(s).unwrap() as usize;
            wait[id] = wait[id].max(t - last[id]);
            let run = rq
                .slice_left_ns(s, id as u32)
                .clamp(SLICE_MIN_NS / 10, total - t);
            rq.charge(s, id as u32, run);
            got[id] += run;
            t += run;
            last[id] = t;
        }
        (got, wait)
    }

    fn share(got: &[u64], i: usize) -> f64 {
        got[i] as f64 / got.iter().sum::<u64>() as f64
    }

    #[test]
    fn equal_weights_share_equally_with_bounded_wait() {
        let mut s = arr(&[1024, 1024, 1024]);
        let mut rq = RunQueue::new();
        for id in 0..3 {
            assert!(rq.enqueue(&mut s, id));
        }
        let (got, wait) = run(&mut rq, &mut s, 1_000_000_000);
        for (i, w) in wait.iter().enumerate() {
            assert!((share(&got, i) - 1.0 / 3.0).abs() < 0.01, "{got:?}");
            assert!(*w <= 2 * SLICE_DEFAULT_NS + 1, "ожидание {w} нс");
        }
    }

    #[test]
    fn share_follows_weight() {
        let mut s = arr(&[256, 512, 1024, 2048]);
        let mut rq = RunQueue::new();
        for id in 0..4 {
            rq.enqueue(&mut s, id);
        }
        let (got, _) = run(&mut rq, &mut s, 3_000_000_000);
        let total_w = 256.0 + 512.0 + 1024.0 + 2048.0;
        for (i, w) in [256.0, 512.0, 1024.0, 2048.0].iter().enumerate() {
            assert!((share(&got, i) - w / total_w).abs() < 0.01, "{i}: {got:?}");
        }
    }

    #[test]
    fn single_entity_runs_alone() {
        let mut s = arr(&[1024]);
        let mut rq = RunQueue::new();
        assert_eq!(rq.pick(&s), None);
        rq.enqueue(&mut s, 0);
        assert!(!rq.enqueue(&mut s, 0), "повторно не ставится");
        assert_eq!(rq.pick(&s), Some(0));
        assert_eq!(rq.slice_left_ns(&s, 0), SLICE_DEFAULT_NS);
        assert!(rq.charge(&mut s, 0, SLICE_DEFAULT_NS), "запрос исчерпан");
        assert_eq!(rq.slice_left_ns(&s, 0), SLICE_DEFAULT_NS, "новый запрос");
        assert!(rq.dequeue(&mut s, 0));
        assert!(rq.is_empty() && rq.weight() == 0);
    }

    #[test]
    fn newcomer_neither_starves_nor_monopolizes() {
        let mut s = arr(&[1024, 1024, 1024]);
        let mut rq = RunQueue::new();
        rq.enqueue(&mut s, 0);
        rq.enqueue(&mut s, 1);
        run(&mut rq, &mut s, 500_000_000);
        rq.enqueue(&mut s, 2);
        assert_eq!(s.entity(2).vruntime(), rq.vtime(), "новичок встаёт на V");
        let (got, wait) = run(&mut rq, &mut s, 600_000_000);
        assert!((share(&got, 2) - 1.0 / 3.0).abs() < 0.02, "{got:?}");
        assert!(wait[2] <= 2 * SLICE_DEFAULT_NS + 1);
    }

    #[test]
    fn sleeper_lag_is_bounded() {
        let mut s = arr(&[1024, 1024]);
        let mut rq = RunQueue::new();
        rq.enqueue(&mut s, 0);
        rq.enqueue(&mut s, 1);
        run(&mut rq, &mut s, 100_000_000);
        // 1 «спит» долго, 0 тем временем работает один.
        rq.dequeue(&mut s, 1);
        assert!(s.entity(1).lag().abs() <= s.entity(1).lag_limit());
        run_single(&mut rq, &mut s, 0, 2_000_000_000);
        rq.enqueue(&mut s, 1);
        let back = s.entity(1).vruntime() as i128 - rq.vtime() as i128;
        assert!(
            back.abs() <= 2 * (SLICE_DEFAULT_NS as i128),
            "вернулся рядом с V: {back}"
        );
        let (got, _) = run(&mut rq, &mut s, 200_000_000);
        assert!(share(&got, 1) < 0.6, "сон не дал монополии: {got:?}");
    }

    fn run_single(rq: &mut RunQueue, s: &mut Arr, id: u32, total: u64) {
        let mut t = 0;
        while t < total {
            assert_eq!(rq.pick(s), Some(id));
            rq.charge(s, id, SLICE_DEFAULT_NS);
            t += SLICE_DEFAULT_NS;
        }
    }

    #[test]
    fn rebase_keeps_order_and_share() {
        let mut s = arr(&[1024, 3072]);
        let mut rq = RunQueue::new();
        rq.idle_v = REBASE_AT - 1_000_000;
        rq.enqueue(&mut s, 0);
        rq.enqueue(&mut s, 1);
        let (got, _) = run(&mut rq, &mut s, 1_000_000_000);
        assert!(rq.vtime() < REBASE_AT, "сдвиг произошёл");
        assert!((share(&got, 1) - 0.75).abs() < 0.01, "{got:?}");
    }

    #[test]
    fn preemption_and_reweight() {
        let mut s = arr(&[1024, 1024]);
        let mut rq = RunQueue::new();
        rq.enqueue(&mut s, 0);
        rq.charge(&mut s, 0, SLICE_DEFAULT_NS / 2);
        rq.enqueue(&mut s, 1);
        assert!(!rq.preempts(&s, 1, 0), "дедлайн новичка позже");
        rq.charge(&mut s, 0, SLICE_DEFAULT_NS);
        assert!(rq.preempts(&s, 1, 0), "текущая перебрала — новичок раньше");
        rq.reweight(&mut s, 1, 4096, SLICE_DEFAULT_NS);
        assert_eq!(s.entity(1).weight(), 4096);
        assert!(s.entity(1).is_queued());
        let (got, _) = run(&mut rq, &mut s, 1_000_000_000);
        assert!((share(&got, 1) - 0.8).abs() < 0.01, "{got:?}");
        assert!(rq.dequeue(&mut s, 0) && rq.dequeue(&mut s, 1) && !rq.dequeue(&mut s, 1));
    }

    #[test]
    fn transfer_keeps_place_and_sums() {
        let mut s = arr(&[1024, 2048, 1024, 512]);
        let mut rq = RunQueue::new();
        for id in 0..3 {
            rq.enqueue(&mut s, id);
        }
        rq.charge(&mut s, 1, 1_000_000);
        let (v, w, first) = (rq.vtime(), rq.weight(), rq.pick(&s));
        let before = *s.entity(1);
        assert!(rq.transfer(&mut s, 1, 3), "3 встаёт на место 1");
        assert!(!s.entity(1).is_queued() && s.entity(3).is_queued());
        assert_eq!(
            (rq.vtime(), rq.weight(), rq.len()),
            (v, w, 3),
            "суммы те же"
        );
        assert_eq!(s.entity(3).vruntime(), before.vruntime());
        assert_eq!(s.entity(3).deadline(), before.deadline());
        assert_eq!(s.entity(3).weight(), 2048, "вес клиента");
        assert_eq!(rq.pick(&s), first.map(|f| if f == 1 { 3 } else { f }));
        let mut ids: Vec<u32> = rq.ids(&s).collect();
        ids.sort();
        assert_eq!(ids, [0, 2, 3]);
        assert!(!rq.transfer(&mut s, 1, 0), "из-вне очереди нельзя");
        assert!(!rq.transfer(&mut s, 3, 0), "в занятую нельзя");
        rq.charge(&mut s, 3, 500_000);
        assert!(
            rq.transfer(&mut s, 3, 1),
            "и обратно — со списанным временем"
        );
        assert!(s.entity(1).vruntime() > before.vruntime());
        assert!(rq.dequeue(&mut s, 1) && rq.dequeue(&mut s, 0) && rq.dequeue(&mut s, 2));
        assert!(rq.is_empty() && rq.weight() == 0);
    }

    #[test]
    fn yielding_does_not_bank_slices() {
        let mut s = arr(&[1024, 1024]);
        let mut rq = RunQueue::new();
        rq.enqueue(&mut s, 0);
        // Пока сосед спит, цикл ожидания уступает много раз.
        for _ in 0..100 {
            rq.charge(&mut s, 0, 1000);
            rq.yield_entity(&mut s, 0);
            assert_eq!(rq.pick(&s), Some(0));
        }
        rq.enqueue(&mut s, 1);
        rq.yield_entity(&mut s, 0);
        assert_eq!(rq.pick(&s), Some(1));
        rq.charge(&mut s, 1, SLICE_DEFAULT_NS);
        assert_eq!(rq.pick(&s), Some(0));
        assert_eq!(rq.slice_left_ns(&s, 0), SLICE_DEFAULT_NS);
        assert!(rq.charge(&mut s, 0, SLICE_DEFAULT_NS));
    }

    #[test]
    fn yield_is_for_one_choice_even_with_different_weights() {
        let mut s = arr(&[4096, 1024]);
        let mut rq = RunQueue::new();
        rq.enqueue(&mut s, 0);
        rq.enqueue(&mut s, 1);
        assert_eq!(rq.pick(&s), Some(0));
        rq.yield_entity(&mut s, 0);
        assert_eq!(rq.pick(&s), Some(1), "сосед подходит, хотя его дедлайн позже");
        rq.yield_entity(&mut s, 1);
        assert_eq!(rq.pick(&s), Some(0));
        assert_eq!(rq.vtime(), 0, "уступка не списывает неиспользованное время");
    }

    #[test]
    fn yield_preserves_eligibility_and_does_not_follow_reused_slot() {
        let mut s = arr(&[1024, 1024]);
        let mut rq = RunQueue::new();
        rq.enqueue(&mut s, 0);
        rq.enqueue(&mut s, 1);
        rq.charge(&mut s, 1, SLICE_DEFAULT_NS);
        rq.yield_entity(&mut s, 0);
        assert_eq!(rq.pick(&s), Some(0), "других подходящих нет");
        rq.charge(&mut s, 0, SLICE_DEFAULT_NS);
        rq.yield_entity(&mut s, 0);
        rq.dequeue(&mut s, 0);
        rq.enqueue(&mut s, 0);
        assert_eq!(rq.pick(&s), Some(0), "уступка снятой сущности забыта");
    }

    #[test]
    fn saturated_charge_keeps_queue_sum_and_renews_slice() {
        let mut s = arr(&[WEIGHT_MIN]);
        let mut rq = RunQueue::new();
        rq.enqueue(&mut s, 0);
        rq.charge(&mut s, 0, 1);
        assert!(rq.charge(&mut s, 0, u64::MAX));
        assert_eq!(rq.vtime(), s.entity(0).vruntime());
        assert_eq!(rq.slice_left_ns(&s, 0), SLICE_DEFAULT_NS);
        rq.dequeue(&mut s, 0);
        assert_eq!(rq.sum_wv, 0);
    }

    #[test]
    fn yield_hands_over() {
        let mut s = arr(&[1024, 1024]);
        let mut rq = RunQueue::new();
        rq.enqueue(&mut s, 0);
        rq.enqueue(&mut s, 1);
        let first = rq.pick(&s).unwrap();
        rq.yield_entity(&mut s, first);
        assert_ne!(rq.pick(&s), Some(first), "уступивший не выбран снова");
    }

    /// Прежние формулы (деление u128): быстрые пути обязаны давать то же до бита.
    fn mul_div_u128(a: u64, b: u64, d: u64) -> u64 {
        u64::try_from(u128::from(a) * u128::from(b) / u128::from(d)).unwrap_or(u64::MAX)
    }

    #[test]
    fn accounting_rounds_identically_at_the_rebase_boundary() {
        for weight in [WEIGHT_MIN, WEIGHT_DEFAULT - 1, WEIGHT_DEFAULT,
                       WEIGHT_DEFAULT + 1, WEIGHT_MAX] {
            let e = Entity::new(weight, SLICE_DEFAULT_NS);
            for ns in [0, 1, u64::MAX / W0, u64::MAX / W0 + 1, u64::MAX] {
                assert_eq!(e.vdelta(ns), mul_div_u128(ns, W0, u64::from(weight)));
            }
            for n in [1, 2, 255, 256, 65536] {
                let w = u64::from(weight) * n;
                let boundary = u128::from(REBASE_AT + 1) * u128::from(w);
                for sum in [0, boundary - u128::from(w), boundary - 1, boundary,
                            boundary + 1, u128::from(u64::MAX) * u128::from(w)] {
                    let q = RunQueue { sum_w: w, sum_wv: sum, ..RunQueue::new() };
                    assert_eq!(q.needs_rebase(), q.vtime() > REBASE_AT, "S={sum} W={w}");
                }
            }
        }
    }

    #[test]
    fn arithmetic_matches_wide_formulas() {
        let mut seed = 0xdead_beef_cafe_f00du64;
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let edge = u64::MAX / W0;
        for (a, b, d) in [
            (0, W0, 1),
            (edge, W0, 16),
            (edge + 1, W0, 16),
            (u64::MAX, W0, u64::from(WEIGHT_MIN)),
            (u64::MAX, u64::from(WEIGHT_MAX), W0),
        ] {
            assert_eq!(mul_div_sat(a, b, d), mul_div_u128(a, b, d), "{a} {b} {d}");
        }
        for _ in 0..50_000 {
            let a = rand() >> (rand() % 64);
            let b = [W0, u64::from(WEIGHT_MIN), u64::from(WEIGHT_MAX), rand() % 70_000 + 1][(rand() % 4) as usize];
            let d = [W0, u64::from(WEIGHT_MIN), u64::from(WEIGHT_MAX), rand() % 70_000 + 1][(rand() % 4) as usize];
            assert_eq!(mul_div_sat(a, b, d), mul_div_u128(a, b, d), "{a} {b} {d}");
            let n = (u128::from(rand()) << (rand() % 65)) | u128::from(rand());
            let w = rand() >> (rand() % 64) | 1;
            assert_eq!(div_wide(n, w), (n / u128::from(w)) as u64, "{n} {w}");
        }
        assert_eq!(div_wide(u128::from(u64::MAX), 1), u64::MAX);
        assert_eq!(div_wide(u128::from(u64::MAX) + 1, 2), 1 << 63);
    }

    #[test]
    fn limits_are_enforced() {
        let e = Entity::new(0, 0);
        assert_eq!((e.weight(), e.slice()), (WEIGHT_MIN, SLICE_MIN_NS));
        let e = Entity::new(u32::MAX, u64::MAX);
        assert_eq!((e.weight(), e.slice()), (WEIGHT_MAX, SLICE_MAX_NS));
        let mut s = Arr(vec![Entity::EMPTY]);
        assert!(
            !RunQueue::new().enqueue(&mut s, 0),
            "без веса в очередь нельзя"
        );
    }
}
