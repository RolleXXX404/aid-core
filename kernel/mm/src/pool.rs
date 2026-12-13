// SPDX-License-Identifier: Apache-2.0
//! Пулы памяти (раздел 7.2, ADR 057): иерархические бюджеты без overcommit — вырезанием.
//!
//! Дочерний пул при создании забирает у родителя весь свой жёсткий лимит и свои квоты объектов
//! (не больше свободного у родителя); деньги и квоты возвращаются родителю, когда пул разобран
//! (ссылок не осталось). Поэтому сумма лимитов всех пулов не больше лимита корня, а он — не
//! больше ёмкости физического пула программ: любое списание в пределах лимита обеспечено кадрами
//! (резерв — весь вырезанный лимит), и списание касается только счётчика своего пула — O(1).
//!
//! Мягкий лимит: переход занятого выше него сообщается один раз (`charge` → `true`), повторно —
//! после того, как занятое опустилось до него. Квоты — число объектов ядра по видам (`KINDS`):
//! вырезаются так же, поэтому объект в пределах квоты всегда находит слот.

pub const MAX_POOLS: usize = 32;
/// Видов объектов с квотой (`aid_abi::pool::KINDS`: процесс, поток, объект памяти, точка
/// входа, уведомление, канал, таймер, кольцо, порт, контекст планирования, отзыватель, пул).
pub const KINDS: usize = 12;
/// Вид «пул»: дочерний пул занимает у родителя один такой объект (свой слот) и вырезает свою
/// квоту пулов.
pub const POOL_KIND: usize = KINDS - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pool {
    pub parent: Option<u16>,
    /// Жёсткий лимит, байт (вырезан у родителя).
    pub limit: u64,
    /// Мягкий лимит, байт (0 — нет).
    pub soft: u64,
    /// Занято: свои списания и лимиты дочерних пулов.
    pub used: u64,
    pub peak: u64,
    /// Квоты объектов по видам.
    pub quota: [u32; KINDS],
    /// Занято квот: свои объекты и квоты дочерних (у вида «пул» — ещё по слоту на дочерний).
    pub objs: [u32; KINDS],
    /// Ссылок: capabilities, объекты и процессы, списанные с пула, дочерние пулы.
    pub refs: u32,
    /// Занятое выше мягкого лимита — сообщено.
    pub pressure: bool,
    /// Завершается (`PROCESS_TERMINATE` по пулу, ADR 062) — навсегда: в его поддереве нет новых
    /// процессов и дочерних пулов.
    pub dying: bool,
}

impl Pool {
    pub const fn free(&self) -> u64 {
        self.limit - self.used
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolError {
    NoSuchPool,
    /// Жёсткий лимит этого пула исчерпан.
    LimitExceeded(u16),
    /// Квота вида исчерпана.
    QuotaExceeded(usize),
    TooManyPools,
    /// Мягкий лимит выше жёсткого или вид вне `KINDS`.
    InvalidArgs,
    /// Пул или его предок завершается (ADR 062).
    Dying,
}

pub struct Pools {
    items: [Option<Pool>; MAX_POOLS],
}

impl Default for Pools {
    fn default() -> Pools {
        Pools::new()
    }
}

impl Pools {
    pub const fn new() -> Pools {
        Pools {
            items: [None; MAX_POOLS],
        }
    }

    pub fn get(&self, id: u16) -> Option<&Pool> {
        self.items.get(usize::from(id))?.as_ref()
    }

    fn get_mut(&mut self, id: u16) -> Result<&mut Pool, PoolError> {
        self.items
            .get_mut(usize::from(id))
            .and_then(Option::as_mut)
            .ok_or(PoolError::NoSuchPool)
    }

    /// Живых пулов.
    pub fn live(&self) -> usize {
        self.items.iter().flatten().count()
    }

    fn slot(&self) -> Result<usize, PoolError> {
        self.items
            .iter()
            .position(Option::is_none)
            .ok_or(PoolError::TooManyPools)
    }

    /// Корень: лимит — ёмкость, квоты — слоты; одна ссылка (её держит тот, кто создал).
    pub fn create_root(&mut self, limit: u64, quota: [u32; KINDS]) -> Result<u16, PoolError> {
        let slot = self.slot()?;
        self.items[slot] = Some(Pool {
            parent: None,
            limit,
            soft: 0,
            used: 0,
            peak: 0,
            quota,
            objs: [0; KINDS],
            refs: 1,
            pressure: false,
            dying: false,
        });
        Ok(slot as u16)
    }

    /// Дочерний пул: лимит и квоты вырезаются у родителя (всё или ничего); одна ссылка — у
    /// создателя, ещё одну на родителя держит дочерний. Вырезанное — трата родителя: `true` во
    /// втором поле — его занятое только что перешло мягкий лимит (как у `charge`).
    pub fn create_child(
        &mut self,
        parent: u16,
        limit: u64,
        soft: u64,
        quota: [u32; KINDS],
    ) -> Result<(u16, bool), PoolError> {
        if soft > limit {
            return Err(PoolError::InvalidArgs);
        }
        let p = *self.get(parent).ok_or(PoolError::NoSuchPool)?;
        if self.dying(parent) {
            return Err(PoolError::Dying);
        }
        if p.used.checked_add(limit).is_none_or(|u| u > p.limit) {
            return Err(PoolError::LimitExceeded(parent));
        }
        let mut objs = p.objs;
        for (k, (o, &q)) in objs.iter_mut().zip(&quota).enumerate() {
            // Свой слот дочернего пула — объект вида «пул» у родителя.
            let need = if k == POOL_KIND { q.checked_add(1) } else { Some(q) };
            match need.and_then(|n| o.checked_add(n)) {
                Some(v) if v <= p.quota[k] => *o = v,
                _ => return Err(PoolError::QuotaExceeded(k)),
            }
        }
        let slot = self.slot()?;
        self.items[slot] = Some(Pool {
            parent: Some(parent),
            limit,
            soft,
            used: 0,
            peak: 0,
            quota,
            objs: [0; KINDS],
            refs: 1,
            pressure: false,
            dying: false,
        });
        let p = self.get_mut(parent)?;
        p.used += limit;
        p.peak = p.peak.max(p.used);
        p.objs = objs;
        p.refs += 1;
        let crossed = p.soft != 0 && p.used > p.soft && !p.pressure;
        if crossed {
            p.pressure = true;
        }
        Ok((slot as u16, crossed))
    }

    /// Пул `id` — `root` или его потомок (цепочка родителей не длиннее `MAX_POOLS`).
    pub fn in_subtree(&self, id: u16, root: u16) -> bool {
        let mut cur = Some(id);
        for _ in 0..MAX_POOLS {
            match cur {
                Some(c) if c == root => return true,
                Some(c) => cur = self.get(c).and_then(|p| p.parent),
                None => return false,
            }
        }
        false
    }

    /// Пул `id` или его предок завершается.
    pub fn dying(&self, id: u16) -> bool {
        let mut cur = Some(id);
        for _ in 0..MAX_POOLS {
            match cur.and_then(|c| self.get(c)) {
                Some(p) if p.dying => return true,
                Some(p) => cur = p.parent,
                None => return false,
            }
        }
        false
    }

    /// Пометить пул завершающимся — навсегда (ADR 062).
    pub fn mark_dying(&mut self, id: u16) -> Result<(), PoolError> {
        self.get_mut(id)?.dying = true;
        Ok(())
    }

    pub fn retain(&mut self, id: u16) -> Result<(), PoolError> {
        let p = self.get_mut(id)?;
        p.refs += 1;
        Ok(())
    }

    /// Отпустить ссылку. Последняя — пул разобран: лимит и квоты вернулись родителю, его
    /// ссылка отпущена (и так вверх, без рекурсии). В ответе — маска разобранных слотов.
    /// Пул с несписанными деньгами или объектами не разбирается (их держат объекты со своими
    /// ссылками — значит, это ошибка учёта): он остаётся, а в ответе — `Err`.
    pub fn release(&mut self, id: u16) -> Result<u32, PoolError> {
        let mut freed = 0u32;
        let mut cur = id;
        loop {
            let p = self.get_mut(cur)?;
            p.refs = p.refs.saturating_sub(1);
            if p.refs != 0 {
                return Ok(freed);
            }
            if p.used != 0 || p.objs.iter().any(|&o| o != 0) {
                p.refs = 1;
                return Err(PoolError::InvalidArgs);
            }
            let Pool {
                parent,
                limit,
                quota,
                ..
            } = *p;
            self.items[usize::from(cur)] = None;
            freed |= 1 << cur;
            let Some(parent) = parent else {
                return Ok(freed);
            };
            let pp = self.get_mut(parent)?;
            pp.used -= limit;
            for (k, (o, q)) in pp.objs.iter_mut().zip(quota).enumerate() {
                *o -= if k == POOL_KIND { q + 1 } else { q };
            }
            if pp.pressure && pp.used <= pp.soft {
                pp.pressure = false;
            }
            cur = parent;
        }
    }

    /// Списать `bytes`; `true` — занятое только что перешло мягкий лимит (сообщить).
    pub fn charge(&mut self, id: u16, bytes: u64) -> Result<bool, PoolError> {
        let p = self.get_mut(id)?;
        let used = p
            .used
            .checked_add(bytes)
            .filter(|&u| u <= p.limit)
            .ok_or(PoolError::LimitExceeded(id))?;
        p.used = used;
        p.peak = p.peak.max(used);
        let crossed = p.soft != 0 && used > p.soft && !p.pressure;
        if crossed {
            p.pressure = true;
        }
        Ok(crossed)
    }

    /// Вернуть `bytes`. Больше списанного — `Err` и ничего не меняется (ошибка учёта).
    pub fn uncharge(&mut self, id: u16, bytes: u64) -> Result<(), PoolError> {
        let p = self.get_mut(id)?;
        p.used = p.used.checked_sub(bytes).ok_or(PoolError::InvalidArgs)?;
        if p.pressure && p.used <= p.soft {
            p.pressure = false;
        }
        Ok(())
    }

    /// Занять объект вида `kind` в пределах квоты.
    pub fn charge_obj(&mut self, id: u16, kind: usize) -> Result<(), PoolError> {
        let p = self.get_mut(id)?;
        let (o, q) = match (p.objs.get(kind), p.quota.get(kind)) {
            (Some(&o), Some(&q)) => (o, q),
            _ => return Err(PoolError::InvalidArgs),
        };
        if o >= q {
            return Err(PoolError::QuotaExceeded(kind));
        }
        p.objs[kind] = o + 1;
        Ok(())
    }

    pub fn uncharge_obj(&mut self, id: u16, kind: usize) -> Result<(), PoolError> {
        let p = self.get_mut(id)?;
        let o = p.objs.get_mut(kind).ok_or(PoolError::InvalidArgs)?;
        *o = o.checked_sub(1).ok_or(PoolError::InvalidArgs)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const Q: [u32; KINDS] = [4; KINDS];

    fn root(limit: u64) -> (Pools, u16) {
        let mut p = Pools::new();
        let r = p.create_root(limit, [100; KINDS]).unwrap();
        (p, r)
    }

    #[test]
    fn dying_pool_covers_its_subtree_only() {
        let (mut p, r) = root(1000);
        // Внукам — квоты меньше: дочерний пул занимает у родителя свою квоту пулов и ещё слот.
        let q1 = [1; KINDS];
        let (a, _) = p.create_child(r, 300, 0, Q).unwrap();
        let (b, _) = p.create_child(a, 100, 0, q1).unwrap();
        let (c, _) = p.create_child(r, 100, 0, Q).unwrap();
        assert!(p.in_subtree(b, a) && p.in_subtree(a, a) && p.in_subtree(b, r));
        assert!(!p.in_subtree(c, a) && !p.in_subtree(r, a));
        assert!(!p.dying(b));
        p.mark_dying(a).unwrap();
        assert!(p.dying(a) && p.dying(b), "пометка наследуется поддеревом");
        assert!(!p.dying(r) && !p.dying(c), "соседи и предки не задеты");
        assert_eq!(p.create_child(b, 10, 0, [0; KINDS]).map(|v| v.0), Err(PoolError::Dying));
        assert!(p.create_child(c, 10, 0, q1).is_ok());
        assert_eq!(p.mark_dying(77), Err(PoolError::NoSuchPool));
        p.mark_dying(a).unwrap();
        assert!(p.dying(a), "повторная пометка — та же");
    }

    #[test]
    fn hard_limit_exact_boundary() {
        let (mut p, r) = root(1000);
        p.charge(r, 999).unwrap();
        p.charge(r, 1).unwrap();
        assert_eq!(p.charge(r, 1), Err(PoolError::LimitExceeded(r)));
        assert_eq!(p.get(r).unwrap().used, 1000, "отказ ничего не списал");
        p.uncharge(r, 1000).unwrap();
        assert_eq!(p.get(r).unwrap().used, 0);
        assert_eq!(p.get(r).unwrap().peak, 1000);
        assert_eq!(p.charge(r, u64::MAX), Err(PoolError::LimitExceeded(r)));
    }

    #[test]
    fn uncharge_more_than_used_is_refused() {
        let (mut p, r) = root(1000);
        p.charge(r, 10).unwrap();
        assert_eq!(p.uncharge(r, 11), Err(PoolError::InvalidArgs));
        assert_eq!(p.get(r).unwrap().used, 10);
    }

    #[test]
    fn child_is_carved_from_parent() {
        let (mut p, r) = root(1000);
        p.charge(r, 300).unwrap();
        assert_eq!(
            p.create_child(r, 701, 0, Q).map(|v| v.0),
            Err(PoolError::LimitExceeded(r)),
            "лимит дочернего больше свободного у родителя"
        );
        assert_eq!(p.get(r).unwrap().used, 300, "отказ ничего не вырезал");
        let c = p.create_child(r, 700, 0, Q).unwrap().0;
        assert_eq!(p.get(r).unwrap().used, 1000, "лимит вырезан целиком");
        assert_eq!(p.charge(r, 1), Err(PoolError::LimitExceeded(r)));
        // Списание дочернего — только его счётчик: деньги уже у него.
        p.charge(c, 700).unwrap();
        assert_eq!(p.charge(c, 1), Err(PoolError::LimitExceeded(c)));
        assert_eq!(p.get(r).unwrap().used, 1000);
        p.uncharge(c, 700).unwrap();
        // Разбор: последняя ссылка — деньги родителю.
        assert_eq!(p.release(c), Ok(1 << c));
        assert!(p.get(c).is_none());
        assert_eq!(p.get(r).unwrap().used, 300);
        assert_eq!(p.get(r).unwrap().refs, 1, "ссылка дочернего на родителя отпущена");
    }

    #[test]
    fn quotas_are_carved_and_returned() {
        let (mut p, r) = root(1000);
        let mut q = [0; KINDS];
        q[2] = 100;
        let c = p.create_child(r, 10, 0, q).unwrap().0;
        assert_eq!(p.get(r).unwrap().objs[2], 100);
        assert_eq!(p.get(r).unwrap().objs[POOL_KIND], 1, "слот дочернего пула");
        assert_eq!(p.charge_obj(r, 2), Err(PoolError::QuotaExceeded(2)));
        q[2] = 1;
        assert_eq!(
            p.create_child(r, 10, 0, q).map(|v| v.0),
            Err(PoolError::QuotaExceeded(2)),
            "квота больше свободной у родителя"
        );
        assert_eq!(p.get(r).unwrap().used, 10, "отказ квоты не вырезал денег");
        for _ in 0..100 {
            p.charge_obj(c, 2).unwrap();
        }
        assert_eq!(p.charge_obj(c, 2), Err(PoolError::QuotaExceeded(2)));
        assert_eq!(p.charge_obj(c, 3), Err(PoolError::QuotaExceeded(3)));
        assert_eq!(p.charge_obj(c, KINDS), Err(PoolError::InvalidArgs));
        for _ in 0..100 {
            p.uncharge_obj(c, 2).unwrap();
        }
        assert_eq!(p.uncharge_obj(c, 2), Err(PoolError::InvalidArgs));
        p.release(c).unwrap();
        assert_eq!(p.get(r).unwrap().objs, [0; KINDS]);
    }

    #[test]
    fn pool_quota_counts_child_slot_and_its_quota() {
        let mut p = Pools::new();
        let mut rq = [0; KINDS];
        rq[POOL_KIND] = 3;
        let r = p.create_root(100, rq).unwrap();
        let mut q = [0; KINDS];
        q[POOL_KIND] = 2;
        p.create_child(r, 1, 0, [0; KINDS]).unwrap();
        assert_eq!(
            p.create_child(r, 1, 0, q).map(|v| v.0),
            Err(PoolError::QuotaExceeded(POOL_KIND)),
            "1 занят + 1 слот + 2 квоты > 3"
        );
        q[POOL_KIND] = 1;
        let c = p.create_child(r, 1, 0, q).unwrap().0;
        let g = p.create_child(c, 0, 0, [0; KINDS]).unwrap().0;
        assert_eq!(
            p.create_child(c, 0, 0, [0; KINDS]).map(|v| v.0),
            Err(PoolError::QuotaExceeded(POOL_KIND))
        );
        assert_eq!(p.live(), 4);
        assert!(p.live() <= 1 + rq[POOL_KIND] as usize, "слотов хватает по построению");
        // Внук держит сына: отпустить сына — пул живёт, пока жив внук.
        assert_eq!(p.release(c), Ok(0));
        assert_eq!(p.release(g), Ok(1 << g | 1 << c), "разбор поднимается без рекурсии");
        assert_eq!(p.get(r).unwrap().objs[POOL_KIND], 1);
    }

    #[test]
    fn release_with_charges_is_refused() {
        let (mut p, r) = root(100);
        let c = p.create_child(r, 50, 0, Q).unwrap().0;
        p.charge(c, 1).unwrap();
        assert_eq!(p.release(c), Err(PoolError::InvalidArgs));
        assert!(p.get(c).is_some(), "пул с деньгами не разобран");
        p.uncharge(c, 1).unwrap();
        p.charge_obj(c, 0).unwrap();
        assert_eq!(p.release(c), Err(PoolError::InvalidArgs));
        p.uncharge_obj(c, 0).unwrap();
        assert_eq!(p.release(c), Ok(1 << c));
        assert_eq!(p.get(r).unwrap().used, 0);
    }

    #[test]
    fn soft_limit_fires_once_per_crossing() {
        let (mut p, r) = root(1000);
        let c = p.create_child(r, 100, 60, Q).unwrap().0;
        assert_eq!(p.charge(c, 60), Ok(false), "ровно на мягком — ещё не давление");
        assert_eq!(p.charge(c, 1), Ok(true));
        assert_eq!(p.charge(c, 10), Ok(false), "уже сообщено");
        p.uncharge(c, 11).unwrap();
        assert!(!p.get(c).unwrap().pressure);
        assert_eq!(p.charge(c, 1), Ok(true), "новый переход — снова");
        assert_eq!(
            p.create_child(r, 10, 11, Q).map(|v| v.0),
            Err(PoolError::InvalidArgs),
            "мягкий выше жёсткого"
        );
        let n = p.create_child(r, 10, 0, Q).unwrap().0;
        let (_, crossed) = p.create_child(c, 30, 0, [0; KINDS]).unwrap();
        assert!(!crossed, "занятое родителя уже выше мягкого — сообщено раньше");
        let m = p.create_child(r, 200, 100, Q).unwrap().0;
        assert_eq!(p.create_child(m, 100, 0, [0; KINDS]).map(|v| v.1), Ok(false));
        assert_eq!(
            p.create_child(m, 1, 0, [0; KINDS]).map(|v| v.1),
            Ok(true),
            "вырезание дочернего — трата родителя"
        );
        assert_eq!(p.charge(n, 10), Ok(false), "без мягкого лимита — без давления");
    }

    #[test]
    fn retain_keeps_pool_alive() {
        let (mut p, r) = root(100);
        let c = p.create_child(r, 10, 0, Q).unwrap().0;
        p.retain(c).unwrap();
        assert_eq!(p.release(c), Ok(0));
        assert_eq!(p.release(c), Ok(1 << c));
        assert_eq!(p.release(c), Err(PoolError::NoSuchPool));
        assert_eq!(p.retain(c), Err(PoolError::NoSuchPool));
    }

    #[test]
    fn too_many_pools() {
        let mut p = Pools::new();
        let r = p.create_root(u64::MAX / 2, [u32::MAX / 2; KINDS]).unwrap();
        for _ in 1..MAX_POOLS {
            p.create_child(r, 0, 0, [0; KINDS]).unwrap();
        }
        assert_eq!(
            p.create_child(r, 0, 0, [0; KINDS]).map(|v| v.0),
            Err(PoolError::TooManyPools)
        );
        assert_eq!(p.create_child(77, 0, 0, Q).map(|v| v.0), Err(PoolError::NoSuchPool));
        assert_eq!(p.charge(77, 1), Err(PoolError::NoSuchPool));
    }

    /// Модель: случайные операции над деревом пулов; после каждой — инварианты вырезания.
    #[test]
    fn model_invariants() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut p = Pools::new();
        let r = p.create_root(1 << 20, [64; KINDS]).unwrap();
        // Свои списания каждого пула (модель).
        let mut own = [0u64; MAX_POOLS];
        let mut own_objs = [[0u32; KINDS]; MAX_POOLS];
        let mut held = [false; MAX_POOLS];
        held[usize::from(r)] = true;
        for _ in 0..20_000 {
            let live: Vec<u16> = (0..MAX_POOLS as u16).filter(|&i| p.get(i).is_some()).collect();
            let id = live[(next() as usize) % live.len()];
            let i = usize::from(id);
            match next() % 7 {
                0 => {
                    let lim = next() % 4096;
                    let mut q = [0; KINDS];
                    for v in &mut q {
                        *v = (next() % 3) as u32;
                    }
                    if let Ok((c, _)) = p.create_child(id, lim, lim / 2, q) {
                        held[usize::from(c)] = true;
                    }
                }
                1 | 2 => {
                    let b = next() % 2048;
                    if p.charge(id, b).is_ok() {
                        own[i] += b;
                    }
                }
                3 => {
                    let b = own[i].min(next() % 2048);
                    p.uncharge(id, b).unwrap();
                    own[i] -= b;
                }
                4 => {
                    let k = (next() as usize) % (KINDS - 1);
                    if p.charge_obj(id, k).is_ok() {
                        own_objs[i][k] += 1;
                    }
                }
                5 => {
                    let k = (next() as usize) % (KINDS - 1);
                    if own_objs[i][k] > 0 {
                        p.uncharge_obj(id, k).unwrap();
                        own_objs[i][k] -= 1;
                    }
                }
                _ => {
                    // Отпустить «capability» дочернего, если свои списания вернулись.
                    if id != r && held[i] && own[i] == 0 && own_objs[i] == [0; KINDS] {
                        held[i] = false;
                        match p.release(id) {
                            Ok(mask) => {
                                for (s, &h) in held.iter().enumerate() {
                                    if mask & (1 << s) != 0 {
                                        assert!(!h || s == i);
                                    }
                                }
                            }
                            Err(e) => panic!("{e:?}"),
                        }
                    }
                }
            }
            // Инварианты: занятое = свои + лимиты дочерних; не больше лимита; квоты так же.
            for s in 0..MAX_POOLS as u16 {
                let Some(pool) = p.get(s) else { continue };
                let si = usize::from(s);
                let kids: Vec<&Pool> = (0..MAX_POOLS as u16)
                    .filter_map(|c| p.get(c))
                    .filter(|c| c.parent == Some(s))
                    .collect();
                let carved: u64 = kids.iter().map(|c| c.limit).sum();
                assert_eq!(pool.used, own[si] + carved);
                assert!(pool.used <= pool.limit);
                for (k, &mine) in own_objs[si].iter().enumerate() {
                    let kq: u32 = kids
                        .iter()
                        .map(|c| c.quota[k] + u32::from(k == POOL_KIND))
                        .sum();
                    assert_eq!(pool.objs[k], mine + kq);
                    assert!(pool.objs[k] <= pool.quota[k]);
                }
                assert_eq!(pool.pressure, pool.soft != 0 && pool.used > pool.soft);
            }
        }
    }
}
