// SPDX-License-Identifier: Apache-2.0
//! Проверка, подготовка и исход переноса прав. Две CSpace одновременно не удерживаются.
#![forbid(unsafe_code)]

use super::{Cap, Error, Handle, Ident, Msg, Objects, Rights, cap, cspace, handle_of, process};

/// CSpace процесса `who` под блокировкой — если номер всё ещё его.
fn with_cspace<R>(who: Ident, f: impl FnOnce(&mut cap::KCSpace) -> R) -> Option<R> {
    let mut cs = cspace(who.pid)?.lock();
    who.current().then(|| f(&mut cs))
}

/// Проверить capabilities сообщения процесса `pid` при посылке: их не больше `CAPS_MAX`,
/// вместе со словами данных — не больше семи, каждая есть и с правом `TRANSFER`, повторов
/// нет. Забирает их только доставка (`give`): до неё capabilities у отправителя.
pub fn check(pid: u32, msg: &Msg) -> Result<(), Error> {
    let caps = usize::from(msg.info.caps);
    if caps == 0 {
        return Ok(());
    }
    if caps > usize::from(aid_abi::ipc::CAPS_MAX)
        || usize::from(msg.info.words) + caps > msg.words.len()
    {
        return Err(Error::InvalidArgs);
    }
    let words = &msg.words[msg.cap_words()];
    let mut cs = cspace(pid).ok_or(Error::Internal)?.lock();
    // Без копии capability и без `OBJECTS` у capability без цепочки отзыва (AID Labs, H19).
    let mut objs = cap::LazyObjects::new();
    for (i, &w) in words.iter().enumerate() {
        let h = Handle::from_raw(w).ok_or(Error::InvalidHandle)?;
        cs.check(h, Rights::TRANSFER, &mut objs)
            .map_err(cap::to_abi)?;
        if words[..i].contains(&w) {
            return Err(Error::InvalidArgs);
        }
    }
    Ok(())
}

/// Перенести capabilities сообщения от отправителя `from` процессу-получателю `to`: у
/// отправителя они скрываются (слоты держатся, дескрипторы их не находят), копии ложатся в
/// CSpace получателя, их номера — в те же слова `msg`. Исход доставки решают `commit` и
/// `abort`. Взять не вышло (закрыты после посылки, процесса уже нет) или все не помещаются у
/// получателя — сообщение уходит без capabilities, и они остаются у отправителя.
///
/// Копии берут ссылки на объекты под блокировкой отправителя — объекты не уйдут, даже если он
/// тем временем умрёт, — а вставка идёт под блокировкой получателя: двух CSpace сразу нет.
pub(super) fn give(from: Ident, to: Ident, msg: &mut Msg) {
    if msg.info.caps == 0 {
        return;
    }
    let range = msg.cap_words();
    let n = range.len();
    // Только номера capabilities отправителя, а не всё сообщение: при отказе `strip` обнулит их
    // слова (и номера, которые успела записать вставка), прочие слова вставка не трогает. Копии
    // capabilities — `Option`: пустой массив — без заполнения 4 × `Cap` (AID Labs, H19).
    let mut handles = [0u64; CAPS];
    let mut caps: [Option<Cap>; CAPS] = [None; CAPS];
    let took = n <= CAPS && {
        for (h, &w) in handles.iter_mut().zip(&msg.words[range.clone()]) {
            *h = w;
        }
        hide_caps(from, &handles[..n], &mut caps[..n])
    };
    if took && insert_caps(to, &caps[..n], &mut msg.words[range]) {
        return;
    }
    if took {
        let mut objs = cap::LazyObjects::new();
        for c in caps[..n].iter().flatten() {
            objs.release(c.obj);
        }
        drop(objs);
        unhide_handles(from, &handles[..n]);
    }
    msg.strip();
}

/// Capabilities в сообщении не больше.
const CAPS: usize = aid_abi::ipc::CAPS_MAX as usize;

/// Скрыть capabilities `words` у отправителя — все или ни одной — и взять на их объекты по
/// ссылке для копий.
fn hide_caps(from: Ident, words: &[u64], caps: &mut [Option<Cap>]) -> bool {
    with_cspace(from, |cs| {
        let mut objs = cap::LazyObjects::new();
        for (k, &w) in words.iter().enumerate() {
            // Повтор не найдётся: первый такой же номер уже скрыт.
            match cs.hide(handle_of(w), Rights::TRANSFER, &mut objs) {
                Ok(c) => caps[k] = Some(c),
                Err(_) => {
                    for &u in &words[..k] {
                        cs.unhide(handle_of(u));
                    }
                    return false;
                }
            }
        }
        for c in caps.iter().flatten() {
            objs.retain(c.obj);
        }
        true
    })
    .unwrap_or(false)
}

/// Положить копии `caps` в CSpace процесса `to` — все или ни одной; их номера — в `words`.
fn insert_caps(to: Ident, caps: &[Option<Cap>], words: &mut [u64]) -> bool {
    let Some(p) = process::get(to.pid) else {
        return false;
    };
    let mut cs = p.cspace.lock();
    // Под блокировкой CSpace: ни разбираемому процессу, ни занявшему его номер.
    if !p.accepts_caps() || !to.current() || cs.capacity() - cs.count() < caps.len() {
        return false;
    }
    for (k, c) in caps.iter().enumerate() {
        match c.map(|c| cs.insert(c)) {
            Some(Ok(h)) => words[k] = h.raw(),
            // Место проверено выше; на всякий случай — откат вставленного.
            _ => {
                for &w in &words[..k] {
                    let _ = cs.remove(handle_of(w));
                }
                return false;
            }
        }
    }
    true
}

/// Отправителю снова видны capabilities сообщения `orig` (скрытые `give`).
fn unhide(from: Ident, orig: &Msg) {
    unhide_handles(from, &orig.words[orig.cap_words()]);
}

/// Отправителю снова видны capabilities с номерами `handles` (скрытые `give`).
fn unhide_handles(from: Ident, handles: &[u64]) {
    with_cspace(from, |cs| {
        for &w in handles {
            cs.unhide(handle_of(w));
        }
    });
}

/// Доставка состоялась: у отправителя скрытые capabilities уходят насовсем (ссылки на
/// объекты — у копий получателя). `orig` — сообщение отправителя, `out` — доставленное.
pub(super) fn commit(from: Ident, orig: &Msg, out: &Msg) {
    if out.info.caps == 0 {
        return;
    }
    with_cspace(from, |cs| {
        let mut objs = cap::LazyObjects::new();
        for &w in &orig.words[orig.cap_words()] {
            cs.drop_hidden(handle_of(w), &mut objs);
        }
    });
}

/// Доставка сорвалась после `give`: копии у получателя `to` (номера — в `out`) убираются,
/// отправителю capabilities снова видны — сообщение остаётся за ним (вернётся в очередь или
/// уйдёт другому получателю).
pub(super) fn abort(from: Ident, to: Ident, orig: &Msg, out: &Msg) {
    if out.info.caps == 0 {
        return;
    }
    with_cspace(to, |cs| {
        let mut objs = cap::LazyObjects::new();
        for &w in &out.words[out.cap_words()] {
            if let Ok(c) = cs.remove(handle_of(w)) {
                objs.release(c.obj);
            }
        }
    });
    unhide(from, orig);
}
