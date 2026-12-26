// SPDX-License-Identifier: Apache-2.0
//! Продолжения операций над собственным адресным пространством.
//! Во время переключения остаются только номер процесса, слот региона,
//! его версия и прогресс. Ни ссылки на таблицы, ни блокировки не переживают шаг.
#![forbid(unsafe_code)]

use super::*;
use crate::{thread, timer};
use core::task::Poll;

pub(crate) const TARGET_NS: u64 = 10_000;
const TABLE_STEPS: usize = 32;
const FILL_LIMIT: u64 = 64 << 10;
const EXEC_BYTES: u64 = 32 << 10;

enum Phase {
    Populate,
    Protect(u64),
    Remove,
    Rollback(Error),
    Teardown,
}

pub(super) struct Job {
    pid: u32,
    slot: usize,
    version: u32,
    offset: u64,
    phase: Phase,
    #[cfg(debug_assertions)]
    probes: u8,
}

struct Pending {
    ready: AtomicBool,
    job: SpinLock<Option<Job>>,
}
static PENDING: [Pending; thread::MAX_THREADS] = [const {
    Pending {
        ready: AtomicBool::new(false),
        job: SpinLock::new(None),
    }
}; thread::MAX_THREADS];

static STARTED: AtomicU64 = AtomicU64::new(0);
static COMPLETED: AtomicU64 = AtomicU64::new(0);
static CANCELLED: AtomicU64 = AtomicU64::new(0);
static STEPS: AtomicU64 = AtomicU64::new(0);
static PEAK_NS: AtomicU64 = AtomicU64::new(0);
static LATE: AtomicU64 = AtomicU64::new(0);
static WINDOWS: AtomicU64 = AtomicU64::new(0);
static TICKS: AtomicU64 = AtomicU64::new(0);
static PROBES: AtomicU64 = AtomicU64::new(0);
static ROLLBACKS: AtomicU64 = AtomicU64::new(0);
static TEARDOWN_FLUSHES: AtomicU64 = AtomicU64::new(0);
static TEARDOWN_JOINED: AtomicU64 = AtomicU64::new(0);

pub fn report() {
    let n = |v: &AtomicU64| v.load(Ordering::Acquire);
    crate::kprintln!(
        "@aid:vm-tlbi flushes={} joined={}",
        n(&TEARDOWN_FLUSHES),
        n(&TEARDOWN_JOINED)
    );
    crate::kprintln!(
        "@aid:vm-work started={} completed={} cancelled={} steps={} windows={} peak_ns={} over_10us={} timers={} probes={} rollbacks={}",
        n(&STARTED),
        n(&COMPLETED),
        n(&CANCELLED),
        n(&STEPS),
        n(&WINDOWS),
        n(&PEAK_NS),
        n(&LATE),
        n(&TICKS),
        n(&PROBES),
        n(&ROLLBACKS)
    );
}

impl Pending {
    fn put(&self, job: Job) {
        let prior = self.job.lock().replace(job);
        assert!(prior.is_none(), "второе продолжение VM потока");
        self.ready.store(true, Ordering::Release);
    }
    fn take(&self) -> Job {
        self.ready.store(false, Ordering::Release);
        self.job.lock().take().expect("нет продолжения VM")
    }
}

#[inline(always)]
pub fn ready(tid: u32) -> bool {
    PENDING
        .get(tid as usize)
        .is_some_and(|p| p.ready.load(Ordering::Acquire))
}

impl Job {
    fn new(pid: u32, slot: usize, version: u32, phase: Phase) -> Self {
        Self {
            pid,
            slot,
            version,
            phase,
            offset: 0,
            #[cfg(debug_assertions)]
            probes: 0,
        }
    }
    pub(super) fn populate(pid: u32, slot: usize, version: u32) -> Self {
        Self::new(pid, slot, version, Phase::Populate)
    }
    pub(super) fn protect(pid: u32, slot: usize, version: u32, prot: u64) -> Self {
        Self::new(pid, slot, version, Phase::Protect(prot))
    }
    pub(super) fn remove(pid: u32, slot: usize, version: u32) -> Self {
        Self::new(pid, slot, version, Phase::Remove)
    }
    pub(super) fn teardown(pid: u32, slot: usize, version: u32) -> Self {
        Self::new(pid, slot, version, Phase::Teardown)
    }

    pub(super) fn teardown_step(&mut self) -> bool {
        assert!(matches!(self.phase, Phase::Teardown));
        self.step(None)
            .expect("снятие региона при завершении")
            .is_ready()
    }

    /// Только обычный вызов над своим процессом может оставить работу
    /// планировщику. Чужое адресное пространство закреплено до возврата
    /// вызова. В кольце и при откате нет потока-владельца.
    pub(super) fn run(mut self, owner: Option<u32>, len: u64) -> Result<(), Error> {
        if let Some(tid) = owner
            && len > abi::ALIGN
        {
            let t = thread::get(tid).expect("владелец операции VM");
            assert_eq!(t.process.load(Ordering::Relaxed), self.pid);
            PENDING[tid as usize].put(self);
            STARTED.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        loop {
            match self.step(None)? {
                Poll::Pending => (),
                Poll::Ready(()) => return Ok(()),
            }
        }
    }

    fn step(&mut self, mut deadline: Option<aid_time::StepLimit>) -> Result<Poll<()>, Error> {
        let pid = self.pid;
        let slot = self.slot;
        let mut rs = regions(pid)?.lock();
        let r = rs[slot];
        #[cfg(debug_assertions)]
        if self.offset == 0
            && deadline.is_some()
            && r.start == abi::STEPS_BASE
            && r.len == abi::STEPS_LEN
            && crate::bootargs::cmdline()
                .split_ascii_whitespace()
                .any(|a| a == "aid.vm_steps=1")
        {
            self.probes = 8;
        }
        let op = match self.phase {
            Phase::Populate => OP_POPULATE,
            Phase::Protect(_) => OP_PROTECT,
            _ => OP_UNMAP,
        };
        assert!(
            r.used && r.version == self.version && r.op == op,
            "смена региона во время операции"
        );
        let g = granule();
        let mapper = process::mapper(pid);
        let budget = if deadline.is_some() || matches!(self.phase, Phase::Teardown) {
            TABLE_STEPS
        } else {
            STEP_BUDGET
        };
        match self.phase {
            Phase::Populate => {
                let limit = if deadline.is_some() {
                    (FILL_LIMIT / g).max(1)
                } else {
                    POPULATE_CHUNK
                };
                for _ in 0..limit {
                    if let Err(e) = install(pid, &mapper, &r, r.start + self.offset) {
                        // Начиная с этого шага неисправный регион больше не
                        // принимает отказы. Снимаем и поставленное другими ЦП.
                        rs[slot].op = OP_UNMAP;
                        self.offset = 0;
                        self.phase = Phase::Rollback(e);
                        if deadline.is_some() {
                            ROLLBACKS.fetch_add(1, Ordering::Relaxed);
                        }
                        return Ok(Poll::Pending);
                    }
                    self.offset += g;
                    if self.offset == r.len {
                        rs[slot].op = OP_IDLE;
                        return Ok(Poll::Ready(()));
                    }
                    // Срок проверяем после каждой страницы. На следующую
                    // оставляем не меньше времени, чем заняла предыдущая.
                    if let Some(limit) = deadline.as_mut()
                        && !limit.can_continue(timer::now_ns())
                    {
                        break;
                    }
                }
            }
            Phase::Protect(prot) => {
                let exec = prot & abi::PROT_EXEC != 0;
                let limit = if exec && deadline.is_some() {
                    (EXEC_BYTES / g).max(1) as usize
                } else {
                    budget
                };
                let part = mapper.protect_part(
                    &mut store(pid),
                    r.start,
                    r.len,
                    self.offset,
                    limit,
                    attrs(prot),
                    |pa| {
                        if exec {
                            let p = mm::phys_to_virt(pa as usize);
                            arch::sync_icache(p, p + g as usize);
                        }
                    },
                );
                let (next, failed) = match part {
                    Ok((next, _)) => (next, false),
                    Err(_) => {
                        debug_assert!(false, "блок в регионе процесса {pid}");
                        (r.len, true)
                    }
                };
                if next >= r.len {
                    rs[slot].op = OP_IDLE;
                }
                drop(rs);
                arch::tlb_flush_asid(process::asid(pid));
                if failed {
                    return Err(Error::Internal);
                }
                if next >= r.len {
                    pager::changed(pid, r.obj, r.offset, r.len);
                    return Ok(Poll::Ready(()));
                }
                self.offset = next;
            }
            Phase::Remove | Phase::Rollback(_) | Phase::Teardown => {
                let mut retired = Retired::new();
                let part = mapper.unmap_part(
                    &mut store(pid),
                    r.start,
                    r.len,
                    self.offset,
                    budget,
                    &mut retired,
                );
                let (next, failed) = match part {
                    Ok((next, _)) => (next, false),
                    Err(_) => {
                        debug_assert!(false, "блок в регионе процесса {pid}");
                        (r.len, true)
                    }
                };
                if next >= r.len {
                    rs[slot].used = failed;
                    rs[slot].op = OP_IDLE;
                }
                // Только у разбираемого процесса нет потоков, новых
                // закреплений и повторного использования адресов.
                // Пока таблиц на возврат нет и регион удерживает объект,
                // сброс можно объединить со следующим. При параллельном
                // возврате данных unmap_everywhere видит ещё занятый
                // регион и сам сбрасывает TLB под этой же блокировкой.
                // До возврата таблицы и до удаления региона сброс обязателен.
                let teardown = matches!(self.phase, Phase::Teardown);
                if teardown && next < r.len && retired.is_empty() {
                    TEARDOWN_JOINED.fetch_add(1, Ordering::Relaxed);
                } else {
                    arch::tlb_flush_asid(process::asid(pid));
                    if teardown {
                        TEARDOWN_FLUSHES.fetch_add(1, Ordering::Relaxed);
                    }
                }
                drop(rs);
                free_retired(pid, &mut retired);
                if failed {
                    return Err(Error::Internal);
                }
                if next >= r.len {
                    if !matches!(self.phase, Phase::Teardown) {
                        pager::changed(pid, r.obj, r.offset, r.len);
                    }
                    release(r.obj);
                    if let Phase::Rollback(e) = self.phase {
                        return Err(e);
                    }
                    return Ok(Poll::Ready(()));
                }
                self.offset = next;
            }
        }
        Ok(Poll::Pending)
    }
}

/// С выбранным потоком работает только домашнее ЦП-ядро. Вызов идёт
/// после возврата заёма планировщика, с замаскированными IRQ.
#[inline(never)]
pub fn advance(tid: u32) -> Poll<Result<(), Error>> {
    use crate::profile::Kind;
    let slot = &PENDING[tid as usize];
    let mut job = slot.take();
    // При отказе заполнения step меняет фазу на откат. Текущий
    // интервал относится к фазе, с которой шаг начался.
    let kind = match job.phase {
        Phase::Populate => Kind::Populate,
        Phase::Protect(_) => Kind::Protect,
        Phase::Remove => Kind::Remove,
        Phase::Rollback(_) => Kind::Rollback,
        Phase::Teardown => unreachable!("отложенный разбор у process::cleanup"),
    };
    let start = timer::now_ns();
    let result = job.step(Some(aid_time::StepLimit::new(start, TARGET_NS)));
    let spent = timer::now_ns().saturating_sub(start);
    crate::profile::elapsed(kind, spent);
    STEPS.fetch_add(1, Ordering::Relaxed);
    PEAK_NS.fetch_max(spent, Ordering::Relaxed);
    if spent > TARGET_NS {
        LATE.fetch_add(1, Ordering::Relaxed);
    }
    if matches!(result, Ok(Poll::Pending)) {
        slot.put(job);
        WINDOWS.fetch_add(1, Ordering::Relaxed);
        Poll::Pending
    } else {
        COMPLETED.fetch_add(1, Ordering::Relaxed);
        if matches!(job.phase, Phase::Remove | Phase::Rollback(_)) {
            settle();
        }
        Poll::Ready(result.map(|_| ()))
    }
}

/// В тесте однократный таймер просит планировщик уступить текущий
/// срез. Стимул не переходит к другой операции или новому потоку.
#[cfg(debug_assertions)]
fn preempt(_: aid_time::TimerId, token: u64) {
    let tid = token as u32;
    if crate::sched::current() == Some(tid)
        && ready(tid)
        && thread::get(tid)
            .is_some_and(|t| t.incarnation.load(Ordering::Acquire) == (token >> 32) as u32)
    {
        PROBES.fetch_add(1, Ordering::Relaxed);
        crate::sched::yield_now();
    }
}

/// IRQ разрешаются только после сохранения продолжения и возврата
/// ссылок на TCB. Обработчик может снять этот поток и вернуть его слот.
pub fn window(_tid: u32) {
    #[cfg(debug_assertions)]
    let stimulus = {
        let arm = {
            let mut slot = PENDING[_tid as usize].job.lock();
            if let Some(job) = slot.as_mut()
                && job.probes != 0
            {
                job.probes -= 1;
                true
            } else {
                false
            }
        };
        if arm {
            let generation = thread::get(_tid)
                .expect("поток продолжения")
                .incarnation
                .load(Ordering::Acquire);
            let token = (u64::from(generation) << 32) | u64::from(_tid);
            timer::add_with(1, 0, 0, preempt, token)
        } else {
            None
        }
    };
    let before = timer::irqs_here();
    crate::sched::metrics::irq_window();
    #[cfg(debug_assertions)]
    if let Some(id) = stimulus {
        timer::cancel(id);
    }
    let fired = timer::irqs_here().wrapping_sub(before);
    if fired != 0 {
        TICKS.fetch_add(fired, Ordering::Relaxed);
    }
}

/// Умирающий процесс не отдаёт недоделанный регион другим операциям.
/// Объект остаётся за регионом. После ухода последнего потока и всех
/// обращений извне Reclaim снимет его от начала до конца.
pub fn cancel(tid: u32, pid: u32) {
    if !ready(tid) {
        return;
    }
    let job = PENDING[tid as usize].take();
    assert_eq!(job.pid, pid);
    let mut rs = regions(pid).expect("умирающий процесс").lock();
    let r = &mut rs[job.slot];
    assert!(r.used && r.version == job.version && r.op != OP_IDLE);
    r.op = OP_ABANDONED;
    CANCELLED.fetch_add(1, Ordering::Relaxed);
}
