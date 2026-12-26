// SPDX-License-Identifier: Apache-2.0
//! Домены без подтверждения сброса. Объекты удерживаются до успешного снятия трансляций.
#![forbid(unsafe_code)]

use super::{AtomicU32, Error, MAX_HELD, MAX_MAPS, Map, Ordering, SpinLock, kprintln, smmu, vm};
#[cfg(debug_assertions)]
use super::{create, live, release};

/// Удержанный домен: поток, сам домен и отображения, чьи объекты памяти не отпущены.
pub(super) struct Held {
    pub(super) sid: u32,
    pub(super) domain: smmu::Domain,
    pub(super) maps: [Option<Map>; MAX_MAPS],
}

static HELD: SpinLock<[Option<Held>; MAX_HELD]> = SpinLock::new([const { None }; MAX_HELD]);
/// Удержанных сверх таблицы — забытых навсегда (не должно случаться: учёт для отчёта).
static LOST: AtomicU32 = AtomicU32::new(0);

pub(super) fn hold(h: Held) {
    kprintln!(
        "DMA: домен потока {} удержан — SMMU не подтвердила разбор",
        h.sid
    );
    let mut t = HELD.lock();
    match t.iter_mut().find(|x| x.is_none()) {
        Some(slot) => *slot = Some(h),
        None => {
            LOST.fetch_add(1, Ordering::Relaxed);
            core::mem::forget(h);
        }
    }
}

/// Удержанный домен потока `sid` — довести разбор до конца: «abort» с подтверждением,
/// снятие отображений (объекты отпускаются после подтверждённого), домен. Не вышло —
/// домен снова удержан (с тем, что не отпущено), `BAD_STATE`.
pub(super) fn recover(owner: u32, sid: u32) -> Result<(), Error> {
    let found = HELD
        .lock()
        .iter_mut()
        .find(|x| {
            x.as_ref()
                .is_some_and(|h| h.domain.owner() == owner && h.sid == sid)
        })
        .and_then(Option::take);
    let Some(h) = found else {
        return Ok(());
    };
    retire(h)?;
    kprintln!("DMA: удержанный домен потока {sid} разобран");
    Ok(())
}

/// Один порядок для первого снятия и повторной попытки. Частично
/// освобождённые отображения помечены None; их ссылки уже возвращены.
pub(super) fn retire(mut h: Held) -> Result<(), Error> {
    let mut safe = smmu::detach(h.sid, &mut h.domain).is_ok();
    for slot in h.maps.iter_mut() {
        let Some(m) = *slot else {
            continue;
        };
        safe = safe && h.domain.unmap(m.iova, m.len).is_ok();
        if !safe {
            break;
        }
        vm::release(m.obj);
        *slot = None;
    }
    if !safe {
        hold(h);
        return Err(Error::BadState);
    }
    match h.domain.destroy() {
        Ok(()) => Ok(()),
        Err(domain) => {
            hold(Held { domain, ..h });
            Err(Error::BadState)
        }
    }
}

/// Удержанных доменов (и забытых сверх таблицы).
pub fn held() -> (usize, u32) {
    let n = HELD.lock().iter().filter(|x| x.is_some()).count();
    (n, LOST.load(Ordering::Relaxed))
}

/// Самопроверка удержания (отладочное ядро, заказанные отказы SMMU): домен, чей поток не
/// вернулся в «abort», удержан; повторные взятия того же потока отказывают, не выделяя ни
/// доменов, ни ASID; команды снова исполняются — разбор доводится, и поток берётся.
#[cfg(debug_assertions)]
pub fn held_selftest(owner: u32, sid: u32) -> Result<(), &'static str> {
    const NO_DEV: u32 = u32::MAX;
    let base = (held().0, smmu::asids_in_use(), live());
    smmu::inject_failures(0, u32::MAX);
    let first = create(NO_DEV, owner, sid);
    let after_first = (held().0, smmu::asids_in_use());
    let mut refused = true;
    for _ in 0..3 {
        refused &= create(NO_DEV, owner, sid) == Err(Error::BadState);
    }
    let after_retries = (held().0, smmu::asids_in_use(), live());
    smmu::inject_failures(0, 0);
    if first.is_ok() || after_first.0 != base.0 + 1 || after_first.1 != base.1 + 1 {
        return Err("неподтверждённый отказ: домен не удержан");
    }
    if !refused || after_retries != (after_first.0, after_first.1, base.2) {
        return Err("повторные взятия потока с удержанным доменом выделяли домены или ASID");
    }
    let id = create(NO_DEV, owner, sid).map_err(|_| "после восстановления SMMU поток не взят")?;
    let recovered = held().0 == base.0;
    release(id);
    // Разбор последней ссылки отложен (MDI-12): самопроверка — вне вызова, доводит его сама
    // (и тот, что забрало ЦП-ядро в простое).
    crate::user::settle_teardowns();
    if !recovered || (held().0, smmu::asids_in_use(), live()) != base {
        return Err("удержанный домен не разобран после восстановления");
    }
    Ok(())
}
