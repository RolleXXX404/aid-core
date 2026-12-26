// SPDX-License-Identifier: Apache-2.0
//! Владение таблицами домена и привязкой к потоку SMMU.
#![forbid(unsafe_code)]

use super::{
    ASIDS, Attrs, Block, CD_A, CD_AA64, CD_ASET, CD_EPD1, CD_R, CD_TTB0, CD_V, Error, FrameStore,
    Granule, IOVA_BITS, Mapper, Retired, STE_CFG_ABORT, STE_CFG_S1, STE_S1CTXPTR, STE_V, STE_WORDS,
    STE1_S1_WB_ISH, arch, frames, kprintln, mm, pte, with, write_ste,
};

/// Домен трансляции: своё пространство IOVA (таблицы страниц этапа 1) и ASID. Кадры,
/// отображённые в домен, ему не принадлежат: их держит объект памяти.
pub struct Domain {
    owner: u32,
    asid: u16,
    mapper: Mapper,
    cd: Block,
    /// Привязанных потоков: разбирать домен можно только без них.
    attached: u32,
    /// Таблиц страниц домена (кадров ядра), включая вынутые и ещё не возвращённые.
    pub tables: usize,
    /// Таблицы, вынутые снятием отображений (ADR 056): в пул — только после подтверждённого
    /// сброса TLB домена (`TLBI_NH_ASID` и `CMD_SYNC`), до него SMMU могла ходить по ним.
    retired: Retired,
}

impl Domain {
    pub fn new(owner: u32) -> Result<Domain, Error> {
        let (granule, ips, asid) = with(owner, |s| {
            let i = (1..ASIDS)
                .find(|&i| s.asids[i / 64] & (1 << (i % 64)) == 0)
                .ok_or(Error::NoResources)?;
            s.asids[i / 64] |= 1 << (i % 64);
            Ok((s.granule, s.ips, i as u16))
        })?;
        let release_asid = || {
            let _ = with(owner, |s| {
                s.asids[asid as usize / 64] &= !(1 << (asid % 64));
                Ok(())
            });
        };
        let mut store = FrameStore::new(granule, mm::state().linear_offset);
        let Ok(mapper) = Mapper::new(&mut store, granule, IOVA_BITS) else {
            release_asid();
            return Err(Error::NoMemory);
        };
        let Some(mut cd) = Block::for_bytes(64) else {
            let _ = frames::free(mapper.root, 0, frames::get().kernel_pool);
            release_asid();
            return Err(Error::NoMemory);
        };
        let tg0 = match granule {
            Granule::K4 => 0b00,
            Granule::K16 => 0b10,
        };
        let w0 = u64::from(64 - IOVA_BITS)
            | (tg0 << 6)
            | (1 << 8)
            | (1 << 10)
            | (3 << 12)
            | CD_EPD1
            | CD_V
            | (ips << 32)
            | CD_AA64
            | CD_R
            | CD_A
            | CD_ASET
            | (u64::from(asid) << 48);
        cd.write(1, mapper.root & CD_TTB0);
        cd.write(3, pte::MAIR);
        arch::dma_wmb();
        cd.write(0, w0);
        arch::dma_wmb();
        Ok(Domain {
            owner,
            asid,
            mapper,
            cd,
            attached: 0,
            tables: store.count,
            retired: Retired::new(),
        })
    }

    pub const fn owner(&self) -> u32 {
        self.owner
    }

    pub const fn asid(&self) -> u16 {
        self.asid
    }

    /// Страница домена (гранула его таблиц), байт.
    pub const fn page(&self) -> u64 {
        self.mapper.granule.size()
    }

    /// Отобразить `[iova, iova + len)` на кадры с `pa`: устройство читает, а при `write` —
    /// и пишет. Новые записи видны обходу таблиц SMMU до возврата.
    pub fn map(&mut self, iova: u64, pa: u64, len: u64, write: bool) -> Result<(), Error> {
        let attrs = if write {
            Attrs::USER_DATA
        } else {
            Attrs::USER_RODATA
        };
        self.map_attrs(iova, pa, len, attrs)
    }

    /// Отобразить регистры устройства (звонок MSI): Device-nGnRE, запись разрешена.
    pub fn map_device(&mut self, iova: u64, pa: u64, len: u64) -> Result<(), Error> {
        let attrs = Attrs {
            user: true,
            ..Attrs::DEVICE
        };
        self.map_attrs(iova, pa, len, attrs)
    }

    fn map_attrs(&mut self, iova: u64, pa: u64, len: u64, attrs: Attrs) -> Result<(), Error> {
        if iova.checked_add(len).is_none_or(|end| end > 1 << IOVA_BITS) {
            return Err(Error::OutOfRange);
        }
        let mut store = FrameStore::new(self.mapper.granule, mm::state().linear_offset);
        let r = self.mapper.map(&mut store, iova, pa, len, attrs);
        self.tables += store.count;
        arch::dma_wmb();
        r.map_err(|e| match e {
            aid_mm::MapError::Overlap => Error::AlreadyExists,
            aid_mm::MapError::NoTables => Error::NoMemory,
            _ => Error::InvalidArgs,
        })
    }

    /// Снять отображение `[iova, iova + len)` и сбросить TLB домена: после возврата
    /// устройство страниц не видит. Сколько страниц снято. Опустевшие таблицы уходят в пул
    /// только после подтверждённого сброса (`TLBI_NH_ASID` снимает и записи кэша обхода,
    /// `CMD_SYNC` ждёт исполнения); не подтвердился — остаются за доменом до его разбора.
    pub fn unmap(&mut self, iova: u64, len: u64) -> Result<usize, Error> {
        let mut store = FrameStore::new(self.mapper.granule, mm::state().linear_offset);
        let r = self.mapper.unmap(&mut store, iova, len, &mut self.retired);
        // Обнулённые записи видны SMMU раньше команды сброса.
        arch::dma_wmb();
        let asid = self.asid;
        with(self.owner, |s| s.invalidate_asid(asid))?;
        self.free_retired(&mut store);
        r.map_err(|_| Error::InvalidArgs)
    }

    /// Вернуть пулу вынутые таблицы; звать только после подтверждённого сброса TLB домена.
    fn free_retired(&mut self, store: &mut FrameStore) {
        let pool = frames::get().kernel_pool;
        while let Some(table) = self.retired.pop(store) {
            if frames::free(table, 0, pool).is_ok() {
                self.tables -= 1;
            }
        }
    }

    /// Привязанных потоков — и тех, чья привязка могла остаться в SMMU после отказа.
    #[cfg(debug_assertions)]
    pub const fn attached(&self) -> u32 {
        self.attached
    }

    /// Разобрать домен (без привязанных потоков): TLB домена сброшен, таблицы — в пул,
    /// ASID свободен. Привязанный или сброс TLB не подтверждён — `Err` с ним же: SMMU ещё
    /// может ходить по его таблицам и держать записи с его ASID, и ни таблицы, ни ASID
    /// отдавать нельзя (вызывающий удерживает домен навсегда).
    pub fn destroy(mut self) -> Result<(), Domain> {
        if self.attached != 0 {
            return Err(self);
        }
        let asid = self.asid;
        let flushed = with(self.owner, |s| {
            s.invalidate_asid(asid)?;
            s.asids[asid as usize / 64] &= !(1 << (asid % 64));
            Ok(())
        });
        if flushed.is_err() {
            return Err(self);
        }
        // Сброс подтверждён: и вынутые таблицы, и дерево SMMU больше не обходит.
        let mut store = FrameStore::new(self.mapper.granule, mm::state().linear_offset);
        self.free_retired(&mut store);
        let pool = frames::get().kernel_pool;
        // Кадры страниц принадлежат объектам памяти — освобождаются только таблицы.
        self.mapper.destroy(
            &store,
            |_, _| {},
            |table| {
                let _ = frames::free(table, 0, pool);
            },
        );
        Ok(())
    }
}

/// Привязать поток `sid` к домену: его транзакции идут через таблицы домена. Привязка
/// учитывается с первой записи STE: отказ после неё не доказывает, что SMMU её не видела.
/// При отказе поток возвращается в «abort»; не подтвердилось и это — домен остаётся
/// привязанным (`attached`), и разобрать его нельзя.
pub fn attach(sid: u32, d: &mut Domain) -> Result<(), Error> {
    if !with(d.owner, |s| Ok(sid >> s.sid_bits == 0))? {
        return Err(Error::OutOfRange);
    }
    let words = [
        STE_V | STE_CFG_S1 | (d.cd.pa() & STE_S1CTXPTR),
        STE1_S1_WB_ISH,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    d.attached += 1;
    let Err(e) = write_ste(d.owner, sid, words) else {
        return Ok(());
    };
    if write_ste(d.owner, sid, ABORT).is_ok() {
        d.attached -= 1;
    } else {
        kprintln!("SMMU: поток {sid} не вернулся в abort — домен удержан");
    }
    Err(e)
}

/// STE потока, транзакции которого отвергаются.
const ABORT: [u64; STE_WORDS] = [STE_V | STE_CFG_ABORT, 0, 0, 0, 0, 0, 0, 0];

/// Отвязать поток `sid` от домена `d`: дальше его транзакции отвергаются.
pub fn detach(sid: u32, d: &mut Domain) -> Result<(), Error> {
    write_ste(d.owner, sid, ABORT)?;
    d.attached = d.attached.saturating_sub(1);
    Ok(())
}
