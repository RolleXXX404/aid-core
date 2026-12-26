// SPDX-License-Identifier: Apache-2.0
//! Записи прямого IPC и переключения на ЦП клиента.
#![forbid(unsafe_code)]

use super::{Checks, TraceView, aspace_map, aspace_unmap, close, trace_mark};
use aid_abi::{
    sys,
    trace::{MODE_RECORDER, MODE_STREAM},
    vm,
};
use aid_sys::{call1, ipc, ok, syscall, write};
use aid_trace::{Layout, Record, Words, cat, events, hdr};

const BOTH: u64 = cat::IPC | cat::SCHED;
const ROUNDS: u64 = 8;

struct View {
    buf: TraceView,
    layout: Layout,
    core: usize,
    trace: u64,
    ep: u64,
}

impl View {
    fn select(&self, mask: u64, mode: u64) -> bool {
        ok(syscall(
            sys::TRACE_CONTROL,
            [self.trace, self.core as u64, mask, mode],
        ))
    }

    fn head(&self) -> u64 {
        self.buf.head(&self.layout, self.core)
    }

    fn record(&self, index: u64) -> Option<Record> {
        aid_trace::read(&self.buf, &self.layout, self.core, index)
    }

    fn dropped(&self) -> Option<u64> {
        self.buf.load(self.layout.ctl(self.core, hdr::CTL_DROPPED))
    }

    fn calls(&self) -> bool {
        (0..ROUNDS).all(|i| {
            let r = ipc(sys::IPC_CALL, self.ep, 1, 1, [i, 0, 0, 0, 0, 0, 0]);
            r.status == 0 && r.label() == 2 && r.w[0] == i + 1
        })
    }

    fn window(&self, mask: u64, mode: u64) -> bool {
        if !self.select(mask, mode) {
            return false;
        }
        let start = self.head();
        let dropped = self.dropped();
        if !self.calls() || dropped.is_none() || self.dropped() != dropped {
            return false;
        }
        let end = self.head();
        if end < start || end - start > u64::from(self.layout.records) {
            return false;
        }
        let mut previous: Option<Record> = None;
        let mut ipc = [0; 2];
        let mut fast = [0; 2];
        let mut direct = [0; 2];
        for i in start..end {
            let Some(r) = self.record(i) else {
                return false;
            };
            if r.ts == 0 || previous.is_some_and(|p| p.ts > r.ts) || r.nfields != 3 {
                return false;
            }
            if r.id == events::sched::switch.id {
                if mask & cat::SCHED == 0 {
                    return false;
                }
                if matches!(r.fields[2], 2 | 3) {
                    let reply = r.fields[2] == 3;
                    direct[usize::from(reply)] += 1;
                    if mask & cat::IPC != 0 {
                        let event = if reply {
                            events::ipc::reply
                        } else {
                            events::ipc::call
                        };
                        let Some(p) = previous else { return false };
                        if p.id != event.id
                            || p.fields[2] != 1
                            || p.fields[0] != r.fields[0]
                            || (reply && p.fields[1] != r.fields[1])
                        {
                            return false;
                        }
                    }
                }
            } else if mask & cat::IPC != 0 && r.id == events::ipc::call.id {
                ipc[0] += 1;
                fast[0] += u64::from(r.fields[2] == 1);
            } else if mask & cat::IPC != 0 && r.id == events::ipc::reply.id {
                ipc[1] += 1;
                fast[1] += u64::from(r.fields[2] == 1);
            } else {
                return false;
            }
            previous = Some(r);
        }
        (mask & cat::IPC == 0 || ipc == [ROUNDS; 2])
            && (mask & cat::SCHED == 0 || direct.iter().all(|&n| n > 0))
            && (mask != BOTH || fast == direct)
    }

    /// Довести самописец до последнего слота. Сам TRACE_CONTROL
    /// оставляет sys.enter, следующий быстрый вызов должен дать
    /// ipc.call в последнем слоте, sched.switch — в нулевом.
    fn wrap(&self) -> bool {
        let size = u64::from(self.layout.records);
        if size < 4 * ROUNDS || !self.select(cat::SYSCALL, MODE_RECORDER) {
            return false;
        }
        let pad = (2 * size - 2 - self.head() % size) % size;
        if !(0..pad).all(|_| trace_mark(self.trace)) {
            return false;
        }
        let index = self.head() + 1;
        index % size == size - 1
            && self.window(BOTH, MODE_RECORDER)
            && self
                .record(index)
                .is_some_and(|r| r.id == events::ipc::call.id && r.fields[2] == 1)
            && self
                .record(index + 1)
                .is_some_and(|r| r.id == events::sched::switch.id && r.fields[2] == 2)
    }

    /// Оставить ровно одно место перед парой IPC и sched.switch.
    /// Смена маски в STREAM сама записывает последний sys.enter.
    fn last_slot(&self) -> bool {
        if !self.select(cat::SYSCALL, MODE_STREAM) {
            return false;
        }
        let first = self.head();
        let size = u64::from(self.layout.records);
        if size < 3 || !(0..size - 2).all(|_| trace_mark(self.trace)) {
            return false;
        }
        let saved = self.record(first);
        let Some(before) = self.dropped() else {
            return false;
        };
        if !self.select(BOTH, MODE_STREAM) || self.head() != first + size - 1 || !self.calls() {
            return false;
        }
        let head = self.head();
        head == first + size
            && saved.is_some()
            && self.record(first) == saved
            && self
                .record(head - 1)
                .is_some_and(|r| r.id == events::ipc::call.id)
            && self
                .dropped()
                .is_some_and(|n| n.saturating_sub(before) >= 4 * ROUNDS - 1)
            && ok(syscall(
                sys::TRACE_CONSUMED,
                [self.trace, self.core as u64, head, 0],
            ))
            && self.window(BOTH, MODE_STREAM)
    }
}

pub fn check(t: &mut Checks, trace: u64, proc_h: u64, ep: u64, core: u64) {
    const VA: u64 = vm::MAP_BASE + (22 << 30);
    let [st, mo, cores, records] = call1(sys::TRACE_INFO, trace);
    let layout = Layout {
        cores: cores as usize,
        records: records as u32,
    };
    let size = (layout.size() as u64).next_multiple_of(vm::ALIGN);
    if st != 0 || core >= cores || !ok(aspace_map(proc_h, mo, VA, 0, size, vm::PROT_READ)) {
        t.check("IPC: нет буфера самописца на ЦП клиента", false);
        close(mo);
        return;
    }
    let view = View {
        buf: TraceView {
            base: VA,
            len: layout.size(),
        },
        layout,
        core: core as usize,
        trace,
        ep,
    };
    let masks = [0, cat::IPC, cat::SCHED, BOTH]
        .into_iter()
        .all(|mask| view.window(mask, MODE_RECORDER));
    let wrapped = view.wrap();
    let stream = view.last_slot();
    let restored = view.select(cat::RECORDER, MODE_RECORDER);
    t.check(
        "прямой IPC: четыре маски и порядок записей переключения",
        masks,
    );
    t.check(
        "прямой IPC: вызов и переключение на границе кольца",
        wrapped,
    );
    t.check(
        "прямой IPC: последнее место STREAM, потери и продолжение",
        stream,
    );
    t.check("прямой IPC: восстановлен самописец", restored);
    aspace_unmap(proc_h, VA, size);
    close(mo);
    if masks && wrapped && stream && restored {
        write(t.log, "@ipc-trace masks=4 wrap=1 last_slot=1 resumed=1");
    }
}
