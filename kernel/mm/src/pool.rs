//! Пулы памяти (раздел 7.2): иерархические бюджеты без overcommit. Списание идёт
//! по всей цепочке предков и либо проходит целиком, либо не меняет ничего.

pub const MAX_POOLS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pool {
    pub name: &'static str,
    pub parent: Option<u16>,
    /// Жёсткий лимит, байт.
    pub limit: u64,
    pub used: u64,
    pub peak: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolError {
    NoSuchPool,
    /// Лимит превышен в этом пуле (сам пул или предок).
    LimitExceeded(u16),
    TooManyPools,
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

    pub fn create(
        &mut self,
        name: &'static str,
        parent: Option<u16>,
        limit: u64,
    ) -> Result<u16, PoolError> {
        if let Some(p) = parent {
            self.get(p).ok_or(PoolError::NoSuchPool)?;
        }
        let slot = self
            .items
            .iter()
            .position(Option::is_none)
            .ok_or(PoolError::TooManyPools)?;
        self.items[slot] = Some(Pool {
            name,
            parent,
            limit,
            used: 0,
            peak: 0,
        });
        Ok(slot as u16)
    }

    /// Цепочка от пула к корню (глубина ограничена числом пулов — без циклов).
    fn chain(&self, id: u16) -> Result<([u16; MAX_POOLS], usize), PoolError> {
        let mut out = [0u16; MAX_POOLS];
        let mut n = 0;
        let mut cur = Some(id);
        while let Some(c) = cur {
            let pool = self.get(c).ok_or(PoolError::NoSuchPool)?;
            if n == MAX_POOLS {
                return Err(PoolError::NoSuchPool);
            }
            out[n] = c;
            n += 1;
            cur = pool.parent;
        }
        Ok((out, n))
    }

    /// Списать `bytes` с пула и всех предков.
    pub fn charge(&mut self, id: u16, bytes: u64) -> Result<(), PoolError> {
        let (chain, n) = self.chain(id)?;
        for &c in &chain[..n] {
            let p = self.get(c).ok_or(PoolError::NoSuchPool)?;
            if p.used.checked_add(bytes).is_none_or(|u| u > p.limit) {
                return Err(PoolError::LimitExceeded(c));
            }
        }
        for &c in &chain[..n] {
            if let Some(Some(p)) = self.items.get_mut(usize::from(c)) {
                p.used += bytes;
                p.peak = p.peak.max(p.used);
            }
        }
        Ok(())
    }

    /// Вернуть `bytes` пулу и предкам.
    pub fn uncharge(&mut self, id: u16, bytes: u64) -> Result<(), PoolError> {
        let (chain, n) = self.chain(id)?;
        for &c in &chain[..n] {
            if let Some(Some(p)) = self.items.get_mut(usize::from(c)) {
                p.used = p.used.saturating_sub(bytes);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hierarchy_limits_are_atomic() {
        let mut pools = Pools::new();
        let root = pools.create("система", None, 1000).unwrap();
        let apps = pools.create("приложения", Some(root), 700).unwrap();
        let kernel = pools.create("ядро", Some(root), 1000).unwrap();
        pools.charge(apps, 600).unwrap();
        assert_eq!(pools.charge(apps, 200), Err(PoolError::LimitExceeded(apps)));
        assert_eq!(
            pools.charge(kernel, 500),
            Err(PoolError::LimitExceeded(root)),
            "предок исчерпан"
        );
        assert_eq!(pools.get(root).unwrap().used, 600, "отказ ничего не списал");
        pools.charge(kernel, 400).unwrap();
        assert_eq!(pools.get(root).unwrap().used, 1000);
        pools.uncharge(apps, 600).unwrap();
        assert_eq!(
            (pools.get(root).unwrap().used, pools.get(root).unwrap().peak),
            (400, 1000)
        );
        assert_eq!(pools.get(apps).unwrap().used, 0);
    }

    #[test]
    fn errors() {
        let mut pools = Pools::new();
        assert_eq!(pools.create("x", Some(5), 1), Err(PoolError::NoSuchPool));
        assert_eq!(pools.charge(3, 1), Err(PoolError::NoSuchPool));
        for _ in 0..MAX_POOLS {
            pools.create("p", None, 1).unwrap();
        }
        assert_eq!(
            pools.create("лишний", None, 1),
            Err(PoolError::TooManyPools)
        );
        assert_eq!(pools.charge(0, u64::MAX), Err(PoolError::LimitExceeded(0)));
    }
}
