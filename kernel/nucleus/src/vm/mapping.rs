// SPDX-License-Identifier: Apache-2.0
//! Публикация и изменение регионов процесса. Операции над одним регионом сериализованы.
#![forbid(unsafe_code)]

use super::{
    Error, NEXT_VERSION, OP_IDLE, OP_POPULATE, OP_PROTECT, OP_UNMAP, Ordering, Region, abi,
    check_prot, granule, obj, regions, retain, work,
};

/// Отобразить объект в процесс `pid`; в ответе — номер отображения (для `unmap_exact`).
#[allow(clippy::too_many_arguments)]
pub fn map(
    pid: u32,
    obj_id: u32,
    va: u64,
    offset: u64,
    len: u64,
    flags: u64,
    max_prot: u64,
    owner: Option<u32>,
) -> Result<u32, Error> {
    let prot = flags & !abi::POPULATE;
    check_prot(prot, max_prot)?;
    let aligned = |v: u64| v.is_multiple_of(abi::ALIGN);
    if len == 0 || !aligned(va) || !aligned(offset) || !aligned(len) {
        return Err(Error::InvalidArgs);
    }
    let end = va.checked_add(len).ok_or(Error::OutOfRange)?;
    if va < abi::MAP_BASE || end > abi::MAP_END {
        return Err(Error::OutOfRange);
    }
    let o = obj(obj_id)?;
    let obj_end = offset.checked_add(len).ok_or(Error::OutOfRange)?;
    let mut rs = regions(pid)?.lock();
    // Размер — под блокировкой регионов: уменьшение ставит `limit` до обхода регионов, так что
    // либо обход увидит этот регион (уменьшение — `BAD_STATE`), либо здесь виден новый предел.
    let g = granule();
    if obj_end > o.pages.load(Ordering::Relaxed) * g {
        return Err(Error::OutOfRange);
    }
    if obj_end > o.limit.load(Ordering::Relaxed) * g {
        return Err(Error::Busy);
    }
    if rs
        .iter()
        .any(|r| r.used && va < r.start + r.len && r.start < end)
    {
        return Err(Error::AlreadyExists);
    }
    let i = rs.iter().position(|r| !r.used).ok_or(Error::NoResources)?;
    retain(obj_id);
    let version = NEXT_VERSION.fetch_add(1, Ordering::Relaxed);
    rs[i] = Region {
        used: true,
        start: va,
        len,
        obj: obj_id,
        offset,
        prot,
        max_prot,
        version,
        op: if flags & abi::POPULATE != 0 {
            OP_POPULATE
        } else {
            OP_IDLE
        },
    };
    if flags & abi::POPULATE == 0 {
        return Ok(version);
    }
    drop(rs);
    work::Job::populate(pid, i, version).run(owner, len)?;
    Ok(version)
}

/// Снять регион `[va, va + len)` целиком.
pub fn unmap(pid: u32, va: u64, len: u64, owner: Option<u32>) -> Result<(), Error> {
    unmap_where(pid, va, len, None, owner)
}

/// Снять регион `[va, va + len)`, только если это отображение `version` (откат: регион
/// могли снять и отобразить заново — чужой не трогать).
pub fn unmap_exact(pid: u32, va: u64, len: u64, version: u32) -> Result<(), Error> {
    unmap_where(pid, va, len, Some(version), None)
}

/// Записи таблиц стираются, опустевшие таблицы вынимаются (ADR 056), и TLB сбрасывается ещё
/// под блокировкой регионов: отпусти её раньше — отказ страницы на другом ЦП-ядре поставил бы
/// на место вынутой таблицы новую до сброса, и в кэше обхода ещё жила бы прежняя (смена
/// действительной записи без break-before-make). Кадры таблиц — в пул после сброса, кадры
/// страниц — с последней ссылкой на объект (`release`). Порциями (`work::Job`, AUD-03);
/// регион, над которым идёт другая операция, — `BUSY`.
fn unmap_where(
    pid: u32,
    va: u64,
    len: u64,
    version: Option<u32>,
    owner: Option<u32>,
) -> Result<(), Error> {
    let (i, version) = {
        let mut rs = regions(pid)?.lock();
        let (i, r) = rs
            .iter_mut()
            .enumerate()
            .find(|(_, r)| {
                r.used && r.start == va && r.len == len && version.is_none_or(|v| r.version == v)
            })
            .ok_or(Error::NotFound)?;
        if r.op != OP_IDLE {
            return Err(Error::Busy);
        }
        r.op = OP_UNMAP;
        (i, r.version)
    };
    work::Job::remove(pid, i, version).run(owner, len)
}

/// Сменить права региона целиком (не шире данных при отображении). Порциями по `STEP_BUDGET`
/// шагов с отпусканием блокировки (AUD-03): запись региона получает новые права сразу (отказ
/// страницы между порциями ставит её уже с ними), записи таблиц меняются порцию за порцией, TLB
/// сбрасывается после каждой — к возврату права в таблицах, в TLB и в регионе одни. Отказа
/// части нет по построению (регион ставит только страницы, блоков в нём нет); регион, над
/// которым идёт другая операция, — `BUSY`.
pub fn protect(pid: u32, va: u64, len: u64, prot: u64, owner: Option<u32>) -> Result<(), Error> {
    let lock = regions(pid)?;
    let (i, version, id) = {
        let mut rs = lock.lock();
        let (i, r) = rs
            .iter_mut()
            .enumerate()
            .find(|(_, r)| r.used && r.start == va && r.len == len)
            .ok_or(Error::NotFound)?;
        if r.op != OP_IDLE {
            return Err(Error::Busy);
        }
        check_prot(prot, r.max_prot)?;
        r.op = OP_PROTECT;
        r.prot = prot;
        (i, r.version, r.obj)
    };
    // Изменение прав региона само по себе не делает файл грязным.
    // Разрешение записи в PTE пейджера выдаёт только отказ записи.
    let prot = if obj(id)?.paged.load(Ordering::Relaxed) {
        prot & !abi::PROT_WRITE
    } else {
        prot
    };
    work::Job::protect(pid, i, version, prot).run(owner, len)
}
