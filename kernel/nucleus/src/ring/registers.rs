// SPDX-License-Identifier: Apache-2.0
//! Регистрация и разрешение ссылок на объекты и результаты предшествующих звеньев.
#![forbid(unsafe_code)]

use super::{
    Cap, CapError, Error, FIXED_MAX, Fixed, Granted, Ident, ObjKind, ObjRef, Objects, Ordering,
    Rights, SUBMITTING, abi, arch, cap, get, nest, percore,
};

/// `RING_REGISTER`: положить в слот `slot` копию capability `cap` процесса `pid` (её ссылку
/// на объект вызывающий уже учёл) или очистить слот (`None`). Прежняя копия отпускается
/// отложенно — под блокировкой кольца объекты не освобождают. Пока идёт подача — `BUSY`:
/// операции подачи берут объекты слотов, не удерживая их. При ошибке ссылку `cap`
/// отпускает вызывающий.
pub fn register(id: u32, pid: u32, slot: usize, cap: Option<Cap>) -> Result<(), Error> {
    let r = get(id).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    if g.entries == 0 {
        return Err(Error::BadState);
    }
    if g.submitting {
        return Err(Error::Busy);
    }
    let f = g.fixed.get_mut(slot).ok_or(Error::InvalidArgs)?;
    let owner = Ident::of(pid);
    // Слот другого, ещё живого процесса общего кольца не трогать (ADR 042); слот ушедшего
    // процесса свободен для любого.
    if !f.cap.is_null() && f.owner != owner && f.owner.current() {
        return Err(Error::AccessDenied);
    }
    let old = core::mem::replace(f, cap.map_or(Fixed::EMPTY, |cap| Fixed { cap, owner }));
    if !old.cap.is_null() {
        cap::defer_release(old.cap.obj);
    }
    Ok(())
}

/// Контейнеры (концы каналов; колец в слотах не бывает) в слотах кольца `id` — каждый в
/// `f` (под блокировкой кольца: `f` блокировок не берёт).
pub fn nested(id: u32, mut f: impl FnMut(ObjRef)) {
    if let Some(r) = get(id) {
        let g = r.inner.lock();
        for s in g
            .fixed
            .iter()
            .filter(|s| nest::is_container(s.cap.obj.kind))
        {
            f(s.cap.obj);
        }
    }
}

/// Копия capability из слота `slot` кольца, чью подачу ведёт это ЦП-ядро, для операции
/// процесса `pid`: тип, права и цепочка отзыва сверяются, как у поиска в CSpace (отозванная
/// копия уходит из слота). Объект не удерживается — см. описание модуля. Вне подачи, пустой
/// слот, чужой процесс — `INVALID_HANDLE`.
pub fn fixed(pid: u32, slot: u64, kind: ObjKind, need: Rights) -> Result<Granted, Error> {
    let invalid = || cap::to_abi(CapError::InvalidHandle);
    let id = percore::current_index()
        .and_then(|c| SUBMITTING[c].load(Ordering::Relaxed).checked_sub(1))
        .ok_or_else(invalid)?;
    let slot = arch::index_nospec(slot, FIXED_MAX).ok_or_else(invalid)?;
    let r = get(id).ok_or_else(invalid)?;
    let me = Ident::of(pid);
    {
        let g = r.inner.lock();
        let f = &g.fixed[slot];
        if f.cap.is_null() || f.owner != me {
            return Err(invalid());
        }
        if f.cap.chain.is_empty() {
            return granted(&f.cap, kind, need);
        }
    }
    // Цепочка отзыва: эпохи отзывателей — в таблице объектов (порядок: она, затем кольцо).
    let objs = cap::OBJECTS.lock();
    let mut g = r.inner.lock();
    let f = g.fixed[slot];
    if f.cap.is_null() || f.owner != me {
        return Err(invalid());
    }
    let alive = f
        .cap
        .chain
        .links()
        .iter()
        .all(|l| objs.revoker_epoch(l.revoker) == Some(l.epoch));
    if !alive {
        g.fixed[slot] = Fixed::EMPTY;
        cap::defer_release(f.cap.obj);
        return Err(cap::to_abi(CapError::Revoked));
    }
    granted(&f.cap, kind, need)
}

/// Дескриптор из результата звена (`abi::RESULT`) для операции подачи, которую ведёт это
/// ЦП-ядро: звено этой же цепочки, исполненное раньше текущего (`abi::result`). Иначе —
/// `INVALID_HANDLE`. Проверку самого дескриптора делает вызывающий, как у любого другого.
pub fn result(v: u64) -> Result<u64, Error> {
    let invalid = || cap::to_abi(CapError::InvalidHandle);
    let index = v & !abi::RESULT;
    let link = arch::index_nospec(index >> 1, abi::CHAIN_MAX as usize).ok_or_else(invalid)?;
    let id = percore::current_index()
        .and_then(|c| SUBMITTING[c].load(Ordering::Relaxed).checked_sub(1))
        .ok_or_else(invalid)?;
    let r = get(id).ok_or_else(invalid)?;
    let g = r.inner.lock();
    if link as u64 >= u64::from(g.exec_pos) {
        return Err(invalid());
    }
    Ok(g.results[link][(index & 1) as usize])
}

/// Тип и права копии — в порядке поиска в CSpace (`CSpace::lookup`).
fn granted(cap: &Cap, kind: ObjKind, need: Rights) -> Result<Granted, Error> {
    if cap.obj.kind != kind {
        return Err(cap::to_abi(CapError::WrongType));
    }
    if !cap.rights.contains(need) {
        return Err(cap::to_abi(CapError::AccessDenied));
    }
    Ok(cap.granted())
}
