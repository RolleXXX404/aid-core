// SPDX-License-Identifier: Apache-2.0
//! Вложение capabilities в контейнеры (раздел 11.2, ADR 026).
//!
//! Контейнер — объект, который держит capabilities вне CSpace и живёт, пока на него есть
//! ссылки: конец канала (сообщения в его очереди) и кольцо (зарегистрированные
//! дескрипторы). Положить контейнер туда, откуда он сам достижим, — замкнуть цикл: когда
//! закроются последние дескрипторы снаружи, объекты цикла будут держать друг друга вечно.
//! Сборщика циклов нет (как `unix_gc` в Linux): цикл не допускается при вставке — из
//! вкладываемых контейнеров обходом ищется тот, куда их кладут (`reaches`). Обычный случай
//! дёшев: у конца без контейнеров в очереди обход кончается на нём самом.
//!
//! Обход верен, пока граф стоит: новые рёбра появляются только под `LOCK` — запись в канал
//! с контейнерами, `RING_REGISTER`, доставка сообщения с контейнерами (она вынимает его из
//! очереди и при неудаче возвращает обратно); изъятия рёбра только убирают.
//! Порядок блокировок: `LOCK` → CSpace → OBJECTS → канал или кольцо.
//!
//! CSpace ещё не запущенного процесса — тоже контейнер: её держат ссылки на процесс, а не
//! потоки (а поток держит свой процесс). Обходить чужие CSpace под блокировками вызова
//! нельзя, поэтому правило для них проще: capability на такой процесс или его поток не
//! кладётся ни в канал, ни в кольцо, ни в CSpace другого не запущенного процесса
//! (`movable`) — пути к нему нет, значит, нет и цикла через него.
#![forbid(unsafe_code)]

use core::sync::atomic::Ordering;

use aid_abi::Error;
use aid_cap::{Cap, ObjKind, ObjRef};

use crate::channel::MAX_CHANNELS;
use crate::lock::SpinLock;
use crate::ring::MAX_RINGS;
use crate::{channel, process, ring, thread};

/// Новые вложения контейнеров — по одному (см. описание модуля).
pub static LOCK: SpinLock<()> = SpinLock::ranked(crate::lock::rank::NEST, ());

/// Объект держит capabilities вне CSpace.
pub fn is_container(kind: ObjKind) -> bool {
    matches!(kind, ObjKind::Channel | ObjKind::Ring)
}

/// Capability можно положить в контейнер: она не ведёт к CSpace ещё не запущенного
/// процесса. Запущенный процесс незапущенным не станет, так что `LOCK` не нужен.
pub fn movable(c: &Cap) -> Result<(), Error> {
    let pid = match c.obj.kind {
        ObjKind::Process => c.obj.id,
        ObjKind::Thread => match thread::get(c.obj.id) {
            Some(t) => t.process.load(Ordering::Relaxed),
            None => return Ok(()),
        },
        _ => return Ok(()),
    };
    if process::unstarted(pid) {
        Err(Error::BadState)
    } else {
        Ok(())
    }
}

/// Узлов обхода: концы каналов и кольца.
const NODES: usize = 2 * MAX_CHANNELS + MAX_RINGS;
const _: () = assert!(2 * MAX_CHANNELS <= 128 && MAX_RINGS <= 128);

const NO_REF: ObjRef = ObjRef {
    kind: ObjKind::Null,
    id: 0,
};

/// Обход графа вложений в глубину — без рекурсии: пройденные узлы и стек неразобранных.
struct Walk {
    into: ObjRef,
    found: bool,
    ends: u128,
    rings: u128,
    stack: [ObjRef; NODES],
    top: usize,
}

impl Walk {
    /// Встретили `o`: цель — найдено; контейнер впервые — в стек. Номер вне таблиц и
    /// переполнение стека (по построению не бывает) считаются находкой: отказ надёжнее.
    fn push(&mut self, o: ObjRef) {
        if o == self.into {
            self.found = true;
            return;
        }
        let set = match o.kind {
            ObjKind::Channel => &mut self.ends,
            ObjKind::Ring => &mut self.rings,
            _ => return,
        };
        let Some(bit) = 1u128.checked_shl(o.id) else {
            self.found = true;
            return;
        };
        if *set & bit != 0 {
            return;
        }
        *set |= bit;
        match self.stack.get_mut(self.top) {
            Some(slot) => {
                *slot = o;
                self.top += 1;
            }
            None => self.found = true,
        }
    }
}

/// Достижим ли контейнер `into` из capabilities `from` (совпадение — тоже). Звать под
/// `LOCK`; берёт блокировки каналов и колец по одной.
pub fn reaches(from: &[Cap], into: ObjRef) -> bool {
    let mut w = Walk {
        into,
        found: false,
        ends: 0,
        rings: 0,
        stack: [NO_REF; NODES],
        top: 0,
    };
    for c in from {
        w.push(c.obj);
    }
    while !w.found && w.top > 0 {
        w.top -= 1;
        let o = w.stack[w.top];
        match o.kind {
            ObjKind::Channel => channel::nested(o.id, |x| w.push(x)),
            ObjKind::Ring => ring::nested(o.id, |x| w.push(x)),
            _ => {}
        }
    }
    w.found
}
