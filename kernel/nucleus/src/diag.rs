// SPDX-License-Identifier: Apache-2.0
//! Снимок состояния ядра (ADR 060, концепт TTY 7–8): сборщик разделов (`aid_diag::section`) и
//! приёмники — буфер программы (`SYSTEM_SNAPSHOT`) и консоль (аварийная сводка).
//!
//! Запись снимается под блокировкой своего объекта в малую локальную (`Rec`, не больше 128 Б),
//! блокировка отпускается, и только потом запись уходит приёмнику: `write_user` под блокировкой
//! объекта нельзя (страница программы может потребовать регионы, объекты памяти и кадры — порядок
//! рангов). Аварийный путь (`Mode::Crash`) берёт блокировки только `try_lock`: занятая — раздел
//! `BUSY`, сводка не виснет и не паникует второй раз; побочных действий (`vm::settle`,
//! `percore::stack_peaks`, `pool::sweep`) нет. В снимке нет адресов ядра и программ, содержимого
//! памяти и чужих дескрипторов (концепт 7.3).
#![forbid(unsafe_code)]

use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering::{Acquire, Relaxed};

use aid_abi::{Error, diag};
use aid_diag::field::Rec;
use aid_diag::section::{self as sec, Section, cpu, dev, irq as sirq, mem, obj, pool as spool};
use aid_diag::section::{proc as sproc, sys, thread as sthread};
use aid_diag::snap::{self, Builder};
use aid_diag::text::Line;
use aid_time::Clock;

use crate::lock::Busy;
use crate::smp::{self, ProbeState};
use crate::thread::State;
use crate::{arch, bootargs, frames, kprintln, percore, process, summary, thread, timer, user, wait};

/// Как собирать.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Вызов программы: блокировки — обычным порядком; `inspect` — право INSPECT.
    Live { inspect: bool },
    /// Аварийная сводка: только `try_lock`, без побочных действий; всё, что есть.
    Crash,
}

impl Mode {
    fn crash(self) -> bool {
        self == Mode::Crash
    }

    fn inspect(self) -> bool {
        matches!(self, Mode::Crash | Mode::Live { inspect: true })
    }
}

/// Приёмник записей.
pub trait Sink {
    /// Начать раздел; `false` — раздел не нужен (не в маске).
    fn begin(&mut self, s: &'static Section) -> bool;
    fn record(&mut self, s: &'static Section, r: &Rec) -> Result<(), Error>;
    /// Раздел кончился: записей было `total`, флаги (`diag::BUSY`).
    fn end(&mut self, s: &'static Section, total: u32, flags: u32) -> Result<(), Error>;
}

/// Записи раздела, пока он открыт.
struct Out<'a> {
    sink: &'a mut dyn Sink,
    s: &'static Section,
    total: u32,
    flags: u32,
}

impl Out<'_> {
    fn put(&mut self, r: &Rec) -> Result<(), Error> {
        self.total += 1;
        self.sink.record(self.s, r)
    }

    fn busy(&mut self) {
        self.flags |= diag::BUSY;
    }
}

/// Собрать разделы маски `mask` в приёмник (по возрастанию кода).
pub fn collect(mask: u64, mode: Mode, sink: &mut dyn Sink) -> Result<(), Error> {
    for s in sec::ALL {
        if mask & diag::bit(s.kind) == 0 || !sink.begin(s) {
            continue;
        }
        let (total, flags) = {
            let mut o = Out {
                sink: &mut *sink,
                s,
                total: 0,
                flags: 0,
            };
            match s.kind {
                diag::SYS => sys_section(&mut o, mode)?,
                diag::CPU => cpu_section(&mut o, mode)?,
                diag::MEM => mem_section(&mut o, mode)?,
                diag::OBJ => obj_section(&mut o, mode)?,
                diag::PROC => proc_section(&mut o, mode)?,
                diag::THREAD => thread_section(&mut o)?,
                diag::POOL => pool_section(&mut o, mode)?,
                diag::IRQ => irq_section(&mut o, mode)?,
                diag::DEV => dev_section(&mut o, mode)?,
                _ => {}
            }
            (o.total, o.flags)
        };
        sink.end(s, total, flags)?;
    }
    Ok(())
}

/// Часы счётчика — по CNTFRQ, а не по `timer::clock()`: сводка бывает и до `timer::init`.
fn clock() -> Clock {
    Clock::new(arch::counter_freq().max(1))
}

fn n(a: &AtomicU64) -> u64 {
    a.load(Relaxed)
}

/// Записей раздела не больше (вопрос о размере снимка).
fn capacity(kind: u16) -> u32 {
    let n = match kind {
        diag::CPU => smp::table().count,
        diag::OBJ => obj::KINDS.len(),
        diag::PROC => process::MAX_PROCESSES,
        diag::THREAD => thread::MAX_THREADS,
        diag::POOL => aid_mm::pool::MAX_POOLS,
        diag::IRQ => crate::irq::MAX_HANDLERS + crate::irq::USER_MAX + crate::irq::LPI_MAX,
        diag::DEV => crate::dev::MAX,
        _ => 1,
    };
    n as u32
}

/// ЦП-ядер в сети.
fn online() -> usize {
    (0..smp::MAX_CORES)
        .filter(|&i| percore::get(i).is_some_and(|c| c.online.load(Acquire) != 0))
        .count()
}

fn sys_section(o: &mut Out, mode: Mode) -> Result<(), Error> {
    let c = clock();
    let entry = summary::entry();
    let since = |at: u64| if at == 0 { 0 } else { c.ns(at.saturating_sub(entry)) };
    let t = smp::table();
    let mut r = Rec::new();
    r.set(&sys::UPTIME_NS, c.ns(arch::counter()));
    r.set(&sys::ENTRY_NS, c.ns(entry));
    r.set(&sys::INIT_NS, since(summary::stage_ticks(8)));
    r.set(&sys::FEATURES, user::features());
    r.set(&sys::ABI, u64::from(aid_abi::ABI_VERSION));
    r.set(&sys::CORES, t.count as u64);
    r.set(&sys::ONLINE, online() as u64);
    let classes = t.cpus().iter().filter(|c| c.state.ok()).map(|c| u64::from(c.class) + 1).max();
    r.set(&sys::CLASSES, classes.unwrap_or(0));
    r.set(&sys::MODE, if bootargs::service_mode() { sys::SERVICE } else { sys::CHECKS });
    r.set(&sys::PROCS, process::live() as u64);
    r.set(&sys::THREADS, u64::from(thread::live()));
    r.set(&sys::LOG_REFUSED, user::log_refused());
    let (next, lost) = crate::klog::stats(mode.crash()).unwrap_or((0, 0));
    r.set(&sys::KLOG_NEXT, next);
    r.set(&sys::KLOG_LOST, lost);
    r.set_text(&sys::VERSION, crate::VERSION.as_bytes());
    for i in 0..sys::STAGES.len() {
        let us = since(summary::stage_ticks(i)) / 1000;
        r.set_item(&sys::STAGES_US, i, us.min(u64::from(u32::MAX)));
    }
    o.put(&r)
}

/// Состояние ЦП-ядра `i` для раздела CPU.
fn cpu_state(i: usize, c: &smp::Cpu, mode: Mode) -> u64 {
    if !c.state.ok() {
        return match c.state {
            ProbeState::OnFailed(_) | ProbeState::Timeout => cpu::FAILED,
            _ => cpu::ABSENT,
        };
    }
    let Some(pc) = percore::get(i) else {
        return cpu::ABSENT;
    };
    if pc.stopped.load(Acquire) != 0 {
        return cpu::STOPPED;
    }
    // «Стоп» разослан, а это ЦП-ядро в сети не отметилось: висит в ядре с маской IRQ.
    let online = pc.online.load(Acquire) != 0;
    if mode.crash() && crate::ipi::stop_sent() && online && percore::current_index() != Some(i) {
        return cpu::RUNNING;
    }
    if online {
        cpu::ONLINE
    } else if pc.start.load(Acquire) == percore::START_CANCELLED {
        cpu::LATE
    } else {
        cpu::PROBED
    }
}

fn cpu_section(o: &mut Out, mode: Mode) -> Result<(), Error> {
    let c = clock();
    for (i, cpu) in smp::table().cpus().iter().enumerate() {
        let mut r = Rec::new();
        r.set(&cpu::N, i as u64);
        r.set(&cpu::CLUSTER, u64::from(cpu.cluster));
        r.set(&cpu::CLASS, u64::from(cpu.class));
        r.set(&cpu::STATE, cpu_state(i, cpu, mode));
        r.set(&cpu::MCLASS, crate::calib::measured_class(i).map_or(u64::from(u8::MAX), u64::from));
        r.set(&cpu::MPIDR, cpu.mpidr.affinity());
        r.set(&cpu::MIDR, cpu.regs.midr & 0xffff_ffff);
        r.set(&cpu::MHZ, u64::from(crate::calib::mhz(i)));
        let mut current = u64::from(u32::MAX);
        if let Some(pc) = percore::get(i) {
            let (switches, direct) = pc.switch_counts();
            r.set(&cpu::SWITCHES, switches);
            r.set(&cpu::PREEMPTIONS, n(&pc.preemptions));
            r.set(&cpu::WAKEUPS, n(&pc.wakeups));
            r.set(&cpu::IDLE_NS, c.ns(n(&pc.idle_ticks)));
            r.set(&cpu::TIMER_IRQS, n(&pc.timer_irqs));
            r.set(&cpu::IPIS, n(&pc.ipis));
            r.set(&cpu::IPC_FAST, direct);
            r.set(&cpu::IPC_SLOW, n(&pc.ipc_slow));
            r.set(&cpu::FP_SWITCHES, n(&pc.fp_switches));
            r.set(&cpu::THROTTLES, n(&pc.throttles));
            r.set(&cpu::LOAD, u64::from(pc.load.load(Relaxed)));
            r.set(&cpu::STACK_PEAK, pc.stack_peak.load(Relaxed) as u64);
            // Текущий поток чужого ЦП-ядра — только с INSPECT (концепт 7.3).
            if mode.inspect() {
                current = match pc.running.load(Relaxed) {
                    0 => current,
                    t => u64::from(t - 1),
                };
            }
        }
        r.set(&cpu::CURRENT, current);
        o.put(&r)?;
    }
    Ok(())
}

fn mem_section(o: &mut Out, mode: Mode) -> Result<(), Error> {
    let Some(f) = frames::try_get() else {
        // Аллокатор ещё не запущен (паника в начале загрузки): записи нет.
        return Ok(());
    };
    let frame = 1u64 << f.shift;
    let mut r = Rec::new();
    r.set(&mem::FRAME_BYTES, frame);
    r.set(&mem::RAM, crate::mm::try_state().map_or(0, |m| m.ram.total()));
    r.set(&mem::KERNEL, f.kernel_frames * frame);
    r.set(&mem::USER, f.user_frames * frame);
    match frames::stats(mode.crash(), crate::pool::root()) {
        Ok(Some(s)) => {
            r.set(&mem::KERNEL_FREE, s.kernel_free * frame);
            r.set(&mem::USER_FREE, s.user_free * frame);
            r.set(&mem::KERNEL_USED, s.kernel_used);
            if let Some((limit, used)) = s.root {
                r.set(&mem::ROOT_LIMIT, limit);
                r.set(&mem::ROOT_USED, used);
            }
        }
        Ok(None) => {}
        Err(Busy) => o.busy(),
    }
    r.set(&mem::MEMOBJS, crate::vm::live() as u64);
    r.set(&mem::WIRED, crate::vm::wired() as u64);
    o.put(&r)
}

fn obj_section(o: &mut Out, mode: Mode) -> Result<(), Error> {
    use crate::pool::capacity;
    use aid_abi::pool as k;
    let crash = mode.crash();
    let revokers = crate::cap::OBJECTS.peek(crash, |t| t.live_revokers());
    let pools = (0..aid_mm::pool::MAX_POOLS as u16).try_fold(0usize, |acc, id| {
        frames::pool(id, crash).map(|p| acc + usize::from(p.is_some()))
    });
    let lines = crate::irq::user_lines(crash);
    let rows: [(usize, Result<usize, Busy>, usize); 16] = [
        (k::PROCESS, Ok(process::live()), capacity(k::PROCESS)),
        (k::THREAD, Ok(thread::live() as usize), capacity(k::THREAD)),
        (k::MEMOBJ, Ok(crate::vm::live()), capacity(k::MEMOBJ)),
        (k::ENDPOINT, Ok(crate::ipc::live()), capacity(k::ENDPOINT)),
        (k::NOTIFICATION, Ok(crate::notify::live()), capacity(k::NOTIFICATION)),
        (k::CHANNEL, Ok(crate::channel::live()), capacity(k::CHANNEL)),
        (k::TIMER, Ok(crate::ktimer::live()), capacity(k::TIMER)),
        (k::RING, Ok(crate::ring::live()), capacity(k::RING)),
        (k::PORT, Ok(crate::port::live()), capacity(k::PORT)),
        (k::SCHED_CTX, Ok(crate::schedctx::live()), capacity(k::SCHED_CTX)),
        (k::REVOKER, revokers, capacity(k::REVOKER)),
        (k::POOL, pools, capacity(k::POOL)),
        (obj::DEVICE as usize, crate::dev::claimed_peek(crash), crate::dev::count()),
        (obj::DMA_DOMAIN as usize, Ok(crate::dma::live()), crate::dma::MAX_DOMAINS),
        (obj::SPI as usize, lines.map(|l| l.0), crate::irq::USER_MAX),
        (obj::LPI as usize, lines.map(|l| l.1), crate::irq::LPI_MAX),
    ];
    for (kind, live, cap) in rows {
        let mut r = Rec::new();
        r.set(&obj::KIND, kind as u64);
        match live {
            Ok(n) => r.set(&obj::LIVE, n as u64),
            Err(Busy) => {
                o.busy();
                r.set(&obj::LIVE, u64::from(u32::MAX));
            }
        }
        r.set(&obj::CAPACITY, cap as u64);
        o.put(&r)?;
    }
    Ok(())
}

/// Код потока для раздела THREAD (`aid_abi::thread_state`; 0 — свободен).
fn thread_code(s: State) -> u64 {
    match s {
        State::New => aid_abi::thread_state::NEW,
        State::Runnable => aid_abi::thread_state::RUNNABLE,
        State::Blocked => aid_abi::thread_state::BLOCKED,
        State::Dead => aid_abi::thread_state::DEAD,
        State::Free => 0,
    }
}

fn proc_section(o: &mut Out, mode: Mode) -> Result<(), Error> {
    let crash = mode.crash();
    for pid in 0..process::MAX_PROCESSES as u32 {
        let Some(s) = process::slot(pid) else {
            continue;
        };
        // Живые потоки процесса (ушедшие уже в `s.cpu_ns`).
        let live_ns: u64 = (0..thread::MAX_THREADS as u32)
            .filter_map(thread::get)
            .filter(|t| matches!(t.state(), State::New | State::Runnable | State::Blocked))
            .filter(|t| t.process.load(Relaxed) == pid)
            .map(thread::Tcb::cpu_ns)
            .sum();
        let mut r = Rec::new();
        r.set(&sproc::PID, u64::from(pid));
        r.set(&sproc::GENERATION, u64::from(s.generation));
        r.set(&sproc::STATE, s.state);
        r.set(&sproc::THREADS, u64::from(s.threads));
        r.set_signed(&sproc::EXIT_CODE, s.exit_code);
        r.set(&sproc::PAGES, s.pages);
        r.set(&sproc::CPU_NS, s.cpu_ns.saturating_add(live_ns));
        r.set(&sproc::POOL, u64::from(crate::pool::of_process(pid)));
        match process::handles(pid, crash) {
            Ok(h) => r.set(&sproc::HANDLES, (h as u64).min(u64::from(u16::MAX - 1))),
            Err(Busy) => {
                o.busy();
                r.set(&sproc::HANDLES, u64::from(u16::MAX));
            }
        }
        match process::name_peek(pid, crash) {
            Ok(name) => r.set_text(&sproc::NAME, &name),
            Err(Busy) => o.busy(),
        }
        o.put(&r)?;
    }
    Ok(())
}

fn thread_section(o: &mut Out) -> Result<(), Error> {
    for tid in 0..thread::MAX_THREADS as u32 {
        let Some(t) = thread::get(tid) else {
            break;
        };
        let state = t.state();
        if state == State::Free {
            continue;
        }
        let mut r = Rec::new();
        r.set(&sthread::TID, u64::from(tid));
        r.set(&sthread::PID, u64::from(t.process.load(Relaxed)));
        r.set(&sthread::STATE, thread_code(state));
        let kind = t.block.load(Acquire) as u32;
        let (wait, on) = if state == State::Blocked {
            let wait = if kind == wait::CLAIMED { sthread::CLAIMED } else { u64::from(kind) };
            // Номер объекта — у ожиданий на объекте; у адреса ключ — корзина адреса, у сна — 0.
            let on = match kind {
                wait::ADDR | wait::SLEEP | wait::NONE | wait::CLAIMED => u32::MAX,
                _ => t.blocked_on.load(Relaxed),
            };
            (wait, on)
        } else {
            (0, u32::MAX)
        };
        r.set(&sthread::WAIT, wait);
        r.set(&sthread::BLOCKED_ON, u64::from(on));
        r.set(&sthread::HOME, t.home().map_or(u64::from(u16::MAX), |h| h as u64));
        r.set(&sthread::SC, u64::from(t.sc.load(Relaxed)));
        r.set(&sthread::CPU_NS, t.cpu_ns());
        let mut flags = 0;
        if t.replenish_timer.load(Relaxed) != 0 {
            flags |= sthread::THROTTLED;
        }
        if t.in_exception.load(Relaxed) {
            flags |= sthread::IN_EXCEPTION;
        }
        r.set(&sthread::FLAGS, flags);
        r.set_signed(&sthread::EXIT_CODE, t.exit_code.load(Relaxed));
        o.put(&r)?;
    }
    Ok(())
}

fn pool_section(o: &mut Out, mode: Mode) -> Result<(), Error> {
    for id in 0..aid_mm::pool::MAX_POOLS as u16 {
        let p = match frames::pool(id, mode.crash()) {
            Ok(Some(p)) => p,
            Ok(None) => continue,
            Err(Busy) => {
                // Блокировка кадров одна на все пулы: остальные тоже заняты.
                o.busy();
                break;
            }
        };
        let mut r = Rec::new();
        r.set(&spool::ID, u64::from(id));
        r.set(&spool::PARENT, p.parent.map_or(u64::from(u16::MAX), u64::from));
        r.set(&spool::REFS, u64::from(p.refs));
        r.set(&spool::LIMIT, p.limit);
        r.set(&spool::SOFT, p.soft);
        r.set(&spool::USED, p.used);
        r.set(&spool::PEAK, p.peak);
        r.set(&spool::PRESSURE, u64::from(p.pressure));
        for k in 0..aid_mm::pool::KINDS {
            r.set_item(&spool::QUOTA, k, u64::from(p.quota[k]));
            r.set_item(&spool::OBJS, k, u64::from(p.objs[k]));
        }
        o.put(&r)?;
    }
    Ok(())
}

/// Вид линии по INTID.
fn line_kind(intid: u32) -> u64 {
    match intid {
        0..16 => sirq::SGI,
        16..32 => sirq::PPI,
        crate::irq::LPI_BASE.. => sirq::LPI,
        _ => sirq::SPI,
    }
}

fn irq_section(o: &mut Out, mode: Mode) -> Result<(), Error> {
    let line = |intid: u32, owner: u64, device: u32, fired: u64| {
        let mut r = Rec::new();
        r.set(&sirq::INTID, u64::from(intid));
        r.set(&sirq::KIND, line_kind(intid));
        r.set(&sirq::OWNER, owner);
        r.set(&sirq::DEVICE, u64::from(device));
        r.set(&sirq::FIRED, fired);
        r
    };
    for k in 0..crate::irq::MAX_HANDLERS {
        let Some((intid, fired)) = crate::irq::kernel_handler(k) else {
            break;
        };
        let (owner, fired) = if intid == timer::intid() {
            (sirq::TIMER, percore::total(|c| &c.timer_irqs))
        } else if intid == crate::ipi::DOORBELL_SGI {
            (sirq::IPI, percore::total(|c| &c.ipis))
        } else if intid == crate::ipi::STOP_SGI {
            // «Стоп» принимается не больше раза: счёт — остановленные ЦП-ядра.
            let stopped = (0..smp::MAX_CORES)
                .filter_map(percore::get)
                .filter(|c| c.stopped.load(Acquire) != 0)
                .count();
            (sirq::STOP, stopped as u64)
        } else {
            (sirq::KERNEL, fired)
        };
        o.put(&line(intid, owner, u32::MAX, fired))?;
    }
    for lpi in [false, true] {
        let max = if lpi { crate::irq::LPI_MAX } else { crate::irq::USER_MAX };
        for i in 0..max {
            let got = if lpi {
                crate::irq::lpi_line(i, mode.crash())
            } else {
                crate::irq::user_line(i, mode.crash())
            };
            match got {
                Ok(Some(l)) => o.put(&line(l.intid, sirq::DEVICE_OWNED, l.device, l.fired))?,
                Ok(None) => {}
                Err(Busy) => {
                    o.busy();
                    break;
                }
            }
        }
    }
    Ok(())
}

fn dev_section(o: &mut Out, mode: Mode) -> Result<(), Error> {
    for i in 0..crate::dev::count() as u32 {
        let Some(e) = crate::dev::info(i) else {
            continue;
        };
        let mut flags = 0;
        if crate::dev::coherent(&e) {
            flags |= dev::COHERENT;
        }
        if e.pci.is_some() {
            flags |= dev::PCI;
        }
        if e.bridge.is_some() {
            flags |= dev::BRIDGE;
        }
        let mut r = Rec::new();
        r.set(&dev::N, u64::from(i));
        r.set(&dev::KIND, e.dev.kind);
        r.set(&dev::BASE, e.dev.base);
        r.set(&dev::SIZE, e.dev.size);
        r.set(&dev::INTID, u64::from(e.dev.intid));
        r.set(&dev::IDS, u64::from(e.pci.map_or(0, |p| p.ids)));
        let mut owner = (u32::MAX, 0);
        match crate::dev::claim_info(i, mode.crash()) {
            Ok((claimed, by)) => {
                if claimed {
                    flags |= dev::CLAIMED;
                }
                if let Some(id) = by {
                    owner = (id.pid, id.generation());
                }
            }
            Err(Busy) => o.busy(),
        }
        r.set(&dev::FLAGS, flags);
        r.set(&dev::OWNER, u64::from(owner.0));
        r.set(&dev::OWNER_GEN, u64::from(owner.1));
        o.put(&r)?;
    }
    Ok(())
}

/// Приёмник аварийной сводки: по машинной строке `@aid:diag section=…` на запись, у занятого
/// раздела — `@aid:diag event=busy`.
struct ConsoleSink {
    sections: u32,
    records: u32,
    busy: u32,
}

impl Sink for ConsoleSink {
    fn begin(&mut self, _: &'static Section) -> bool {
        self.sections += 1;
        true
    }

    fn record(&mut self, s: &'static Section, r: &Rec) -> Result<(), Error> {
        kprintln!("{}", Line(s, r));
        self.records += 1;
        Ok(())
    }

    fn end(&mut self, s: &'static Section, _total: u32, flags: u32) -> Result<(), Error> {
        if flags & diag::BUSY != 0 {
            self.busy += 1;
            kprintln!("@aid:diag event=busy section={}", s.name);
        }
        // Самопроверка `diagabort`: паника посреди сводки — отчёт обязан дойти до итога.
        if s.kind == diag::CPU && bootargs::selftests() & bootargs::SELFTEST_DIAGABORT != 0 {
            panic!("самопроверка: паника в аварийной сводке");
        }
        Ok(())
    }
}

/// Аварийная сводка (паника, конец работы init, сторож; ADR 060): разделы `aid.dump` машинными
/// строками в консоль. Звать на завершающем ЦП-ядре после MMU (блокировки — `try_lock`).
pub fn dump(reason: &str) {
    let mask = bootargs::dump_mask();
    if mask == 0 {
        return;
    }
    kprintln!("@aid:diag event=begin reason={reason} mask={mask:#x}");
    let mut sink = ConsoleSink {
        sections: 0,
        records: 0,
        busy: 0,
    };
    let _ = collect(mask, Mode::Crash, &mut sink);
    kprintln!(
        "@aid:diag event=end reason={reason} sections={} records={} busy={}",
        sink.sections,
        sink.records,
        sink.busy
    );
}

/// Приёмник `SYSTEM_SNAPSHOT`: записи — прямо в буфер программы по плану `Builder`.
struct UserSink {
    pid: u32,
    ptr: u64,
    b: Builder,
}

impl UserSink {
    fn write(&self, at: usize, bytes: &[u8]) -> Result<(), Error> {
        let va = self.ptr.checked_add(at as u64).ok_or(Error::OutOfRange)?;
        user::write_user(self.pid, va, bytes)
    }
}

impl Sink for UserSink {
    fn begin(&mut self, s: &'static Section) -> bool {
        self.b.begin(s)
    }

    fn record(&mut self, s: &'static Section, r: &Rec) -> Result<(), Error> {
        match self.b.record() {
            Some(at) => self.write(at, r.bytes(s.stride as usize)),
            None => Ok(()),
        }
    }

    fn end(&mut self, _: &'static Section, total: u32, flags: u32) -> Result<(), Error> {
        match self.b.end(total, flags) {
            Some((at, entry)) => self.write(at, &entry),
            None => Ok(()),
        }
    }
}

/// `SYSTEM_SNAPSHOT` (право READ проверено вызывающим, `inspect` — есть ли INSPECT): снимок в
/// буфер `ptr`, `len` процесса `pid`; маска `want` (0 — все разрешённые). Ответ — записано байт
/// и маска вошедших разделов; при длине 0 — верхняя граница размера и маска.
pub fn snapshot(pid: u32, inspect: bool, ptr: u64, len: u64, want: u64) -> Result<[u64; 4], Error> {
    if want & !diag::ALL != 0 {
        return Err(Error::InvalidArgs);
    }
    let allowed = diag::READ_MASK | if inspect { diag::INSPECT_MASK } else { 0 };
    let mask = if want == 0 { allowed } else { want & allowed };
    if len == 0 {
        return Ok([snap::bound(mask, capacity) as u64, mask, 0, 0]);
    }
    let cap = usize::try_from(len).unwrap_or(usize::MAX);
    let b = Builder::new(cap, mask).ok_or(Error::BufferTooSmall)?;
    // Разбор объектов без ссылок, идущий на других ЦП-ядрах, — до сведений о памяти и пулах.
    if mask & (diag::bit(diag::MEM) | diag::bit(diag::POOL)) != 0 {
        crate::vm::settle();
    }
    let mut sink = UserSink { pid, ptr, b };
    collect(mask, Mode::Live { inspect }, &mut sink)?;
    let head = sink.b.finish(timer::now_ns());
    sink.write(0, &head)?;
    Ok([sink.b.size() as u64, mask, 0, 0])
}
