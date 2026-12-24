// SPDX-License-Identifier: Apache-2.0
//! Пейджер в init. Два независимых процесса читают один диапазон.
//! Обмен по каналам с пределом ожидания, отказ проверяет код процесса.

#![forbid(unsafe_code)]

use super::{
    CHILD_LIMIT, Checks, Error, Got, aspace_map, aspace_protect, aspace_unmap, call1, ch_write,
    close, committed, dup, failed_with, memobj, new_handle, ok, peek, poke, pool, pool_used,
    port_wait, process_code, rights, spawn_with, sys, syscall, syscall8, tt_recv, vm, wait_blocked,
    write,
};
use aid_abi::{pager::Request, port};

const BASE: u64 = vm::MAP_BASE + (17 << 30);
const SIZE: u64 = 4 * vm::ALIGN;
const DONOR: u64 = BASE + SIZE;
const RW: u64 = vm::PROT_READ | vm::PROT_WRITE;
const TIMEOUT: u64 = 5_000_000_000;
const QUOTA: [u32; aid_abi::pool::KINDS] = [1, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0];

struct Child {
    process: u64,
    thread: u64,
    end: u64,
    clock: u64,
}

impl Child {
    fn new(pkg: u64, clock: u64, mo: u64) -> Option<Self> {
        let [st, end, peer, _] = call1(sys::CHANNEL_CREATE, 0);
        if st != 0 {
            return None;
        }
        let [st, process, thread, _] =
            spawn_with(pkg, "shm", &[peer as u32], 0, 0, CHILD_LIMIT, &QUOTA);
        if st != 0 {
            close(end);
            close(peer);
            return None;
        }
        let c = Self {
            process,
            thread,
            end,
            clock,
        };
        (mo == 0 || ok(aspace_map(process, mo, vm::MAP_BASE, 0, SIZE, RW))).then_some(c)
    }
    fn begin(&self, off: u64, value: u64) -> bool {
        let mut op = [0; 16];
        op[..8].copy_from_slice(&off.to_le_bytes());
        op[8..].copy_from_slice(&value.to_le_bytes());
        let mut b = [0; 8];
        ok(ch_write(self.end, &op, &[]))
            && matches!(
                tt_recv(self.clock, self.end, &mut b, &mut [], TIMEOUT),
                Got::Msg(7)
            )
            && &b[..7] == b"entered"
    }
    fn reply(&self, expected: u64) -> bool {
        let mut b = [0; 8];
        matches!(
            tt_recv(self.clock, self.end, &mut b, &mut [], TIMEOUT),
            Got::Msg(8)
        ) && u64::from_le_bytes(b) == expected
    }
    fn finish(mut self) -> Option<i64> {
        close(self.end);
        self.end = 0;
        process_code(self.clock, self.process, self.thread)
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if self.end != 0 {
            close(self.end);
            syscall(sys::PROCESS_TERMINATE, [self.process, 1, 0, 0]);
            process_code(self.clock, self.process, self.thread);
        }
        close(self.process);
        close(self.thread);
    }
}

fn receive(port: u64, mo: u64) -> Option<Request> {
    let (st, key, signals, _, _) = port_wait(port, TIMEOUT);
    if st != 0 || key != 1 || signals != port::PAGER {
        return None;
    }
    let [st, a, b, _] = call1(sys::MEMOBJ_REQUEST, mo);
    if st != 0 {
        return None;
    }
    Request::decode([a, b])
}

fn supply(mo: u64, r: Request, src: u64, len: u64) -> [u64; 4] {
    syscall8(
        sys::MEMOBJ_SUPPLY,
        [mo, r.offset, src, 0, len, u64::from(r.ticket), 0, 0],
    )
}

fn complete(op: u64, mo: u64, r: Request) -> [u64; 4] {
    syscall(op, [mo, r.offset, r.len, u64::from(r.ticket)])
}

fn create(port: u64) -> u64 {
    new_handle(syscall(sys::MEMOBJ_PAGED, [pool(), SIZE, port, 1]))
}

fn evict(mo: u64, off: u64, len: u64) -> [u64; 4] {
    syscall(sys::MEMOBJ_EVICT, [mo, off, len, 0])
}

fn evict_ring(owner: u64, mo: u64, g: u64) -> bool {
    let base = BASE + 3 * SIZE;
    let Some((rh, w, mut r)) = super::ring_at(owner, base, 8) else {
        return false;
    };
    let op = super::sqe(sys::MEMOBJ_EVICT, 0, 0x107, [mo, 0, g, 0, 0, 0]);
    let done = r.push(&op)
        && ok(r.enter(1, 1, 0))
        && r.pop()
            .is_some_and(|c| c.status == 0 && c.user_data == 0x107 && c.values[..2] == [g, 0])
        && r.pop().is_none();
    super::ring_drop(owner, base, 8, rh, w);
    done
}

struct Fixture {
    port: u64,
    file: u64,
    source: u64,
    owner: u64,
    clock: u64,
    pkg: u64,
    granule: u64,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        aspace_unmap(self.owner, BASE, SIZE);
        aspace_unmap(self.owner, DONOR, SIZE);
        for h in [self.file, self.source, self.port] {
            close(h);
        }
    }
}

impl Fixture {
    fn run(&self, t: &mut Checks, log: u64) -> bool {
        let (p, mo, src, g) = (self.port, self.file, self.source, self.granule);
        if mo == 0
            || !ok(aspace_map(self.owner, mo, BASE, 0, SIZE, RW))
            || !ok(aspace_map(self.owner, src, DONOR, 0, SIZE, RW))
        {
            return false;
        }
        let before = call1(sys::MEMOBJ_INFO, mo);
        t.check(
            "пейджер оплачивает весь размер до первого кадра",
            before == [0, SIZE, 0, SIZE]
                && failed_with(call1(sys::MEMOBJ_REQUEST, mo), Error::WouldBlock),
        );
        t.check(
            "отсутствующая страница не подменяется нулевой при копировании и POPULATE",
            failed_with(
                syscall(sys::DEBUG_WRITE, [log, BASE, 4, 0]),
                Error::WouldFault,
            ) && failed_with(
                aspace_map(self.owner, mo, BASE + 2 * SIZE, 0, SIZE, RW | vm::POPULATE),
                Error::WouldFault,
            ) && committed(mo) == 0,
        );
        let weak = new_handle(dup(mo, rights::READ | rights::WRITE | rights::MAP));
        let manager = new_handle(dup(mo, rights::MANAGE));
        t.check(
            "вытеснение требует Paged, MANAGE и WRITE, диапазон до 16 целых гранул",
            manager != 0
                && failed_with(evict(weak, 0, g), Error::AccessDenied)
                && failed_with(evict(manager, 0, g), Error::AccessDenied)
                && failed_with(evict(src, 0, g), Error::BadState)
                && failed_with(evict(mo, 0, 0), Error::InvalidArgs)
                && failed_with(evict(mo, 1, g), Error::InvalidArgs)
                && failed_with(evict(mo, 0, g - 1), Error::InvalidArgs)
                && failed_with(evict(mo, SIZE, g), Error::OutOfRange)
                && failed_with(evict(mo, 0, 17 * g), Error::OutOfRange)
                && failed_with(
                    syscall8(sys::MEMOBJ_EVICT, [mo, 0, g, 0, 0, 0, 0, 1]),
                    Error::InvalidArgs,
                )
                && evict(mo, 0, g) == [0; 4],
        );
        close(manager);
        t.check(
            "полномочия пейджера отделены от доступа к данным",
            weak != 0
                && failed_with(call1(sys::MEMOBJ_REQUEST, weak), Error::AccessDenied)
                && failed_with(call1(sys::MEMOBJ_DETACH, weak), Error::AccessDenied)
                && failed_with(
                    syscall(sys::MEMOBJ_DECOMMIT, [mo, 0, SIZE, 0]),
                    Error::BadState,
                )
                && failed_with(
                    syscall(sys::MEMOBJ_COMMIT, [mo, 0, SIZE, 0]),
                    Error::BadState,
                )
                && failed_with(
                    syscall(sys::MEMOBJ_RESIZE, [mo, 2 * SIZE, 0, 0]),
                    Error::BadState,
                )
                && failed_with(syscall(sys::RING_CREATE, [mo, 8, 0, 0]), Error::BadState),
        );
        close(weak);

        let Some(a) = Child::new(self.pkg, self.clock, mo) else {
            return false;
        };
        let Some(b) = Child::new(self.pkg, self.clock, mo) else {
            return false;
        };
        if !a.begin(0, 0)
            || !b.begin(0, 0)
            || !wait_blocked(self.clock, a.thread)
            || !wait_blocked(self.clock, b.thread)
            || evict(mo, 0, g) != [0; 4]
        {
            return false;
        }
        let Some(r) = receive(p, mo) else {
            return false;
        };
        t.check(
            "один запрос чтения на два ожидающих процесса",
            !r.dirty
                && !r.write
                && r.offset == 0
                && r.len == g
                && r.ahead > 0
                && failed_with(evict(mo, 0, g), Error::Busy)
                && failed_with(call1(sys::MEMOBJ_REQUEST, mo), Error::Busy),
        );
        let bad = Request {
            ticket: r.ticket + 1,
            ..r
        };
        poke(DONOR, 0, 0xabad1dea);
        t.check(
            "устаревший билет, неполный донор и неверная длина не перемещают кадры",
            failed_with(supply(mo, bad, src, g), Error::BadState)
                && failed_with(supply(mo, r, src, g - 1), Error::InvalidArgs)
                && failed_with(complete(sys::MEMOBJ_MARK_CLEAN, mo, r), Error::BadState)
                && failed_with(supply(mo, r, src, g * 2), Error::BadState)
                && committed(mo) == 0
                && committed(src) == g
                && peek(DONOR, 0) == 0xabad1dea,
        );
        poke(DONOR + g, 0, 0x7755);
        let paid = call1(sys::MEMOBJ_INFO, src)[3];
        let result = supply(mo, r, src, g * 2);
        if !ok(result) {
            return false;
        }
        let moved = committed(src) == 0
            && committed(mo) == g * 2
            && call1(sys::MEMOBJ_INFO, src)[3] == paid
            && peek(DONOR, 0) == 0
            && peek(DONOR + g, 0) == 0
            && a.reply(0xabad1dea)
            && b.reply(0xabad1dea)
            && a.begin(g, 0)
            && a.reply(0x7755)
            && peek(BASE + g, 0) == 0x7755;
        t.check(
            "поставка двух кадров, повторное обращение донора и упреждающее чтение",
            moved,
        );
        if !moved {
            return false;
        }

        // Запись в последнюю из двух страниц не позволяет частично
        // сбросить чистую первую. С выданным билетом сброс также запрещён.
        if !b.begin(g, 0x7766)
            || !b.reply(0x7766)
            || !failed_with(evict(mo, 0, 2 * g), Error::Busy)
            || committed(mo) != 2 * g
            || peek(BASE, 0) != 0xabad1dea
        {
            return false;
        }
        let Some(dirty) = receive(p, mo) else {
            return false;
        };
        if !dirty.dirty
            || dirty.offset != g
            || !failed_with(evict(mo, 0, 2 * g), Error::Busy)
            || !ok(complete(sys::MEMOBJ_MARK_CLEAN, mo, dirty))
        {
            return false;
        }
        // В двух процессах и у пейджера есть PTE страницы 0. После
        // снятия все трое должны получить новый кадр. Страница g цела.
        if !evict_ring(self.owner, mo, g)
            || call1(sys::MEMOBJ_INFO, mo) != [0, SIZE, g, SIZE]
            || !failed_with(
                syscall(sys::DEBUG_WRITE, [log, BASE, 4, 0]),
                Error::WouldFault,
            )
            || peek(BASE + g, 0) != 0x7766
            || !a.begin(0, 0)
            || !b.begin(0, 0)
            || !wait_blocked(self.clock, a.thread)
            || !wait_blocked(self.clock, b.thread)
        {
            return false;
        }
        let Some(again) = receive(p, mo) else {
            return false;
        };
        poke(DONOR, 0, 0xface);
        if again.dirty
            || again.offset != 0
            || again.ticket == r.ticket
            || !ok(supply(mo, again, src, g))
            || !a.reply(0xface)
            || !b.reply(0xface)
            || peek(BASE, 0) != 0xface
            || committed(mo) != 2 * g
        {
            return false;
        }

        if !a.begin(0, 0x8811) || !a.reply(0x8811) {
            return false;
        }
        let Some(first) = receive(p, mo) else {
            return false;
        };
        let observed =
            first.dirty && first.offset == 0 && first.len == g && peek(BASE, 0) == 0x8811;
        t.check("запись в прочитанный кадр доставлена пейджеру", observed);
        if !observed {
            return false;
        }
        // Возврат W всему региону не должен обойти контроль записи
        // даже для уже присутствующего и прочитанного кадра.
        if !b.begin(0, 0)
            || !b.reply(0x8811)
            || !ok(aspace_protect(b.process, vm::MAP_BASE, SIZE, vm::PROT_READ))
            || !ok(aspace_protect(b.process, vm::MAP_BASE, SIZE, RW))
            || !b.begin(0, 0x8822)
            || !b.reply(0x8822)
            || !ok(complete(sys::MEMOBJ_MARK_CLEAN, mo, first))
        {
            return false;
        }
        let Some(second) = receive(p, mo) else {
            return false;
        };
        t.check(
            "запись во время сброса не потеряна, старое подтверждение отклонено",
            second.dirty
                && second.offset == 0
                && second.ticket != first.ticket
                && failed_with(complete(sys::MEMOBJ_MARK_CLEAN, mo, first), Error::BadState)
                && peek(BASE, 0) == 0x8822,
        );
        if !ok(complete(sys::MEMOBJ_FAIL, mo, second)) {
            return false;
        }
        let Some(retry) = receive(p, mo) else {
            return false;
        };
        t.check(
            "отказ записи даёт повторную выдачу, после подтверждения очередь пуста",
            retry.dirty
                && retry.offset == 0
                && retry.ticket != second.ticket
                && ok(complete(sys::MEMOBJ_MARK_CLEAN, mo, retry))
                && failed_with(call1(sys::MEMOBJ_REQUEST, mo), Error::WouldBlock),
        );
        if !a.begin(0, 0x8833) || !a.reply(0x8833) {
            return false;
        }
        let Some(again) = receive(p, mo) else {
            return false;
        };
        t.check(
            "первая запись после очистки отслеживается снова",
            again.dirty && again.offset == 0 && ok(complete(sys::MEMOBJ_MARK_CLEAN, mo, again)),
        );
        if !b.begin(2 * vm::ALIGN, 0x9955) {
            return false;
        }
        let Some(need) = receive(p, mo) else {
            return false;
        };
        // Первая страница донора уже перешла к получателю при
        // повторной поставке после вытеснения. Подготовить её заново.
        poke(DONOR, 0, 0x7700);
        let written = need.write
            && !need.dirty
            && need.offset == 2 * vm::ALIGN
            && ok(supply(mo, need, src, g))
            && b.reply(0x9955)
            && receive(p, mo).is_some_and(|job| {
                job.dirty
                    && job.offset == need.offset
                    && ok(complete(sys::MEMOBJ_MARK_CLEAN, mo, job))
            });
        t.check(
            "запись в отсутствующую страницу запрашивает кадр и помечает данные",
            written,
        );
        if !written || !a.begin(3 * vm::ALIGN, 0) {
            return false;
        }
        let Some(missing) = receive(p, mo) else {
            return false;
        };
        let failed = !missing.dirty
            && missing.offset == 3 * vm::ALIGN
            && ok(complete(sys::MEMOBJ_FAIL, mo, missing))
            && a.finish() == Some(-11)
            && b.begin(0, 0)
            && b.reply(0x8833);
        t.check(
            "отказ поставки завершает только обратившийся процесс",
            failed,
        );
        if !failed || evict(mo, missing.offset, g) != [0, 0, 1, 0] || !b.begin(missing.offset, 0) {
            return false;
        }
        let Some(recovered) = receive(p, mo) else {
            return false;
        };
        poke(DONOR, 0, 0x7799);
        let reloaded = !recovered.dirty
            && recovered.offset == missing.offset
            && ok(supply(mo, recovered, src, g))
            && b.reply(0x7799);
        if reloaded {
            write(log, "@pager-evict readers=2 ring=1 dirty_busy=1 retry=1");
        }
        reloaded && b.finish() == Some(0)
    }
}

/// Читатель FAT32 не получает право запроса или записи в объект памяти.
/// При первом чтении ядро будит файловый сервис, а тот обращается к block.
pub(super) fn mapped_file(clock: u64, pkg: u64, h: u64) -> bool {
    let Some(c) = Child::new(pkg, clock, 0) else {
        return false;
    };
    let expected = |start: usize| {
        let mut b = [0; 8];
        for (i, dst) in b.iter_mut().enumerate() {
            if start + i < 801 {
                *dst = aid_abi::blk::pattern(0x89, start + i);
            }
        }
        u64::from_le_bytes(b)
    };
    let g = call1(sys::SYSTEM_INFO, 0)[3];
    let len = vm::ALIGN;
    let read = committed(h) == 0
        && failed_with(call1(sys::MEMOBJ_REQUEST, h), Error::AccessDenied)
        && failed_with(
            aspace_map(c.process, h, vm::MAP_BASE, 0, len, RW),
            Error::AccessDenied,
        )
        && ok(aspace_map(
            c.process,
            h,
            vm::MAP_BASE,
            0,
            len,
            vm::PROT_READ,
        ))
        && [504usize, 512, 800]
            .into_iter()
            .all(|i| c.begin(i as u64, 0) && c.reply(expected(i)))
        && committed(h) == g
        && c.begin(len - 8, 0)
        && c.reply(0)
        && committed(h) == (2 * g).min(len);
    read && c.finish() == Some(0)
}

enum Cancel {
    Detach,
    Close,
    Unmap,
    Exit,
}

/// Пейджер прерван между запросом и поставкой. Последняя ссылка на
/// порт и выход владельца проверяются раздельно.
fn cancellation(pkg: u64, clock: u64, how: Cancel) -> bool {
    let owner = if matches!(how, Cancel::Exit) {
        Child::new(pkg, clock, 0)
    } else {
        None
    };
    let (mo, p) = if let Some(c) = owner.as_ref() {
        let mut b = [0; 8];
        let mut caps = [0; 2];
        if !ok(ch_write(c.end, b"offer", &[]))
            || !matches!(
                tt_recv(clock, c.end, &mut b, &mut caps, TIMEOUT),
                Got::Msg(5)
            )
        {
            return false;
        }
        (u64::from(caps[0]), u64::from(caps[1]))
    } else {
        let p = new_handle(call1(sys::PORT_CREATE, 0));
        (create(p), p)
    };
    let mut open = true;
    let passed = mo != 0
        && Child::new(pkg, clock, mo).is_some_and(|c| {
            if !c.begin(0, 0) || receive(p, mo).is_none() {
                return false;
            }
            let gone = match how {
                Cancel::Detach => ok(call1(sys::MEMOBJ_DETACH, mo)),
                Cancel::Close => {
                    open = false;
                    ok(close(p))
                }
                Cancel::Unmap => ok(aspace_unmap(c.process, vm::MAP_BASE, SIZE)),
                Cancel::Exit => owner.is_some_and(|s| s.finish() == Some(0)),
            };
            gone && c.finish() == Some(-11)
        });
    close(mo);
    if open {
        close(p);
    }
    passed
}

pub(super) fn test(t: &mut Checks, log: u64, clock: u64, owner: u64, pkg: u64, granule: u64) {
    let used = pool_used(pool());
    let port = new_handle(call1(sys::PORT_CREATE, 0));
    let f = Fixture {
        port,
        file: create(port),
        source: new_handle(memobj(SIZE)),
        owner,
        clock,
        pkg,
        granule,
    };
    let started = f.file != 0;
    t.check("ядро создало объект с пейджером в EL0", started);
    if !started {
        return;
    }
    let passed = f.run(t, log);
    drop(f);
    t.check("пейджер обслужил обращения двух процессов", passed);
    let mut clean = true;
    for (how, case) in [
        (Cancel::Detach, "отключение пейджера снимает ожидание"),
        (Cancel::Close, "закрытие порта пейджера снимает ожидание"),
        (Cancel::Unmap, "снятие региона во время ожидания пейджера"),
        (
            Cancel::Exit,
            "уход пейджера снимает ожидание при живом порте",
        ),
    ] {
        let done = cancellation(pkg, clock, how);
        t.check(case, done);
        clean &= done;
    }
    t.check("пейджер вернул память и квоты", pool_used(pool()) == used);
    if passed && clean {
        write(
            log,
            "пейджер EL0 проверен на поставке кадров, записи и отмене",
        );
    }
}
