// SPDX-License-Identifier: Apache-2.0
//! ЦП-ядра: список из DT, топология из `cpu-map`, зондирование (этап S1).

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::Ordering;

use aid_fdt::{Fdt, Node};
use aid_hwgraph::{IdRegs, Mpidr};

use aid_hwgraph::BootMode;

use crate::arch::psci::{self, Conduit};
use crate::arch::{self, aid_probe_entry, aid_secondary_entry};
use crate::racy::RacyCell;
use crate::{frames, kprintln, mm, percore};

/// Предел ЦП-ядер в M0 (статические таблицы; динамические появятся в M1).
pub const MAX_CORES: usize = 128;
/// Признак «слот заполнен», который пишет aid_probe_entry.
pub const PROBE_DONE: u32 = 0xa1d0_0001;

/// Слот зондирования. Раскладка — контракт с boot.S (смещения через offset_of!).
#[repr(C)]
pub struct ProbeSlot {
    pub regs: IdRegs,
    /// 1 — PSCI через SMC, 0 — через HVC.
    pub conduit: u64,
    pub status: u64,
}

impl ProbeSlot {
    const EMPTY: ProbeSlot = ProbeSlot {
        regs: IdRegs::ZERO,
        conduit: 0,
        status: 0,
    };
}

/// Итог зондирования ЦП-ядра.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeState {
    Pending,
    /// Загрузочное ЦП-ядро: регистры сняты на месте.
    Boot,
    Probed,
    /// `enable-method` не PSCI.
    NoMethod,
    /// В DT нет узла `/psci`.
    NoPsci,
    /// Вход в EL2, а PSCI через HVC — вызов попал бы в наш же EL2.
    ConduitConflict,
    OnFailed(i64),
    Timeout,
}

impl ProbeState {
    pub const fn ok(self) -> bool {
        matches!(self, ProbeState::Boot | ProbeState::Probed)
    }

    pub const fn name(self) -> &'static str {
        match self {
            ProbeState::Pending => "pending",
            ProbeState::Boot => "boot",
            ProbeState::Probed => "probed",
            ProbeState::NoMethod => "no-method",
            ProbeState::NoPsci => "no-psci",
            ProbeState::ConduitConflict => "conduit-conflict",
            ProbeState::OnFailed(_) => "cpu-on-failed",
            ProbeState::Timeout => "timeout",
        }
    }
}

/// ЦП-ядро в таблице.
#[derive(Clone, Copy)]
pub struct Cpu {
    pub mpidr: Mpidr,
    pub psci: bool,
    pub socket: u16,
    pub cluster: u16,
    /// Домен близости из DT или SRAT. Его номер не связан с номером кластера.
    pub numa: Option<u32>,
    pub class: u8,
    pub state: ProbeState,
    pub regs: IdRegs,
}

impl Cpu {
    const EMPTY: Cpu = Cpu {
        mpidr: Mpidr(0),
        psci: false,
        socket: 0,
        cluster: 0,
        numa: None,
        class: 0,
        state: ProbeState::Pending,
        regs: IdRegs::ZERO,
    };
}

/// Таблица ЦП-ядер.
pub struct CpuTable {
    pub count: usize,
    /// В DT больше ЦП-ядер, чем MAX_CORES.
    pub truncated: bool,
    /// Топология взята из `cpu-map` (иначе — из полей MPIDR).
    pub from_cpu_map: bool,
    /// Раскладка MPIDR, по которой кластеры угаданы без `cpu-map`.
    pub scheme: Option<aid_hwgraph::topology::MpidrScheme>,
    pub clusters: usize,
    pub cpus: [Cpu; MAX_CORES],
}

impl CpuTable {
    pub fn cpus(&self) -> &[Cpu] {
        &self.cpus[..self.count]
    }
}

static SLOTS: RacyCell<[ProbeSlot; MAX_CORES]> = RacyCell::new([ProbeSlot::EMPTY; MAX_CORES]);
static TABLE: RacyCell<CpuTable> = RacyCell::new(CpuTable {
    count: 0,
    truncated: false,
    from_cpu_map: false,
    scheme: None,
    clusters: 0,
    cpus: [Cpu::EMPTY; MAX_CORES],
});

pub fn table() -> &'static CpuTable {
    // SAFETY: таблицу меняют только discover/probe/set_classes на загрузочном
    // ЦП-ядре, до того как кто-либо её читает.
    unsafe { &*TABLE.get() }
}

fn table_mut() -> &'static mut CpuTable {
    // SAFETY: см. table(); вызывается только на загрузочном ЦП-ядре.
    unsafe { &mut *TABLE.get() }
}

/// Список ЦП-ядер из `/cpus` и их топология.
pub fn discover(fdt: &Fdt<'static>) {
    let t = table_mut();
    let Some(cpus) = fdt.find_node("/cpus") else {
        return;
    };
    for node in cpus.children() {
        if node.device_type() != Some("cpu") || !node.is_enabled() {
            continue;
        }
        let Some((mpidr, _)) = node.reg().next() else {
            continue;
        };
        if t.count == MAX_CORES {
            t.truncated = true;
            break;
        }
        let psci = node.property("enable-method").and_then(|p| p.as_str()) == Some("psci");
        t.cpus[t.count] = Cpu {
            mpidr: Mpidr(mpidr),
            psci,
            numa: node.property("numa-node-id").and_then(|p| p.as_u32()),
            ..Cpu::EMPTY
        };
        t.count += 1;
    }
    t.from_cpu_map = !crate::bootargs::cpumap_off()
        && cpus
            .child("cpu-map")
            .is_some_and(|map| apply_cpu_map(fdt, map, t));
    if !t.from_cpu_map {
        cluster_by_mpidr(t);
    } else {
        t.scheme = None;
    }
    let mut seen = [false; MAX_CORES];
    for c in t.cpus() {
        if let Some(s) = seen.get_mut(c.cluster as usize) {
            *s = true;
        }
    }
    t.clusters = seen.iter().filter(|s| **s).count();
}

/// Без `cpu-map`: кластеры по раскладке MPIDR (`aid_hwgraph::topology` — SMT, DynamIQ,
/// классическая).
fn cluster_by_mpidr(t: &mut CpuTable) {
    let mut mpidrs = [Mpidr(0); MAX_CORES];
    let mut ids = [0u16; MAX_CORES];
    for (m, c) in mpidrs.iter_mut().zip(t.cpus()) {
        *m = c.mpidr;
    }
    let n = t.count;
    let (scheme, _) = aid_hwgraph::topology::clusters_by_mpidr(&mpidrs[..n], &mut ids[..n]);
    for (c, &id) in t.cpus[..n].iter_mut().zip(&ids[..n]) {
        c.cluster = id;
    }
    t.scheme = Some(scheme);
}

/// `cpu-map`: [socketN/] clusterN [/clusterM] / coreN [/threadN] → `cpu = <phandle>`.
/// Обход вложенными циклами — правило ядра: без рекурсии (раздел 15.4).
fn apply_cpu_map(fdt: &Fdt<'static>, map: Node<'static>, t: &mut CpuTable) -> bool {
    let mut next_cluster = 0u16;
    let mut any = false;
    let named = |prefix: &'static str| move |n: &Node<'static>| n.name().starts_with(prefix);
    if map.children().any(|n| named("socket")(&n)) {
        for (socket, node) in map.children().filter(named("socket")).enumerate() {
            any |= walk_clusters(fdt, node, socket as u16, &mut next_cluster, t);
        }
    } else {
        any = walk_clusters(fdt, map, 0, &mut next_cluster, t);
    }
    any
}

fn walk_clusters(
    fdt: &Fdt<'static>,
    parent: Node<'static>,
    socket: u16,
    next: &mut u16,
    t: &mut CpuTable,
) -> bool {
    let mut any = false;
    for cluster in parent
        .children()
        .filter(|n| n.name().starts_with("cluster"))
    {
        if cluster.children().any(|n| n.name().starts_with("cluster")) {
            for inner in cluster
                .children()
                .filter(|n| n.name().starts_with("cluster"))
            {
                any |= walk_cores(fdt, inner, socket, *next, t);
                *next += 1;
            }
        } else {
            any |= walk_cores(fdt, cluster, socket, *next, t);
            *next += 1;
        }
    }
    any
}

fn walk_cores(
    fdt: &Fdt<'static>,
    cluster: Node<'static>,
    socket: u16,
    id: u16,
    t: &mut CpuTable,
) -> bool {
    let mut any = false;
    for core in cluster.children().filter(|n| n.name().starts_with("core")) {
        if core.property("cpu").is_some() {
            any |= assign(fdt, core, socket, id, t);
        } else {
            for thread in core.children().filter(|n| n.name().starts_with("thread")) {
                any |= assign(fdt, thread, socket, id, t);
            }
        }
    }
    any
}

fn assign(
    fdt: &Fdt<'static>,
    leaf: Node<'static>,
    socket: u16,
    cluster: u16,
    t: &mut CpuTable,
) -> bool {
    let Some(phandle) = leaf.property("cpu").and_then(|p| p.as_u32()) else {
        return false;
    };
    let Some((mpidr, _)) = fdt.node_by_phandle(phandle).and_then(|n| n.reg().next()) else {
        return false;
    };
    let count = t.count;
    match t.cpus[..count].iter_mut().find(|c| c.mpidr.0 == mpidr) {
        Some(cpu) => {
            cpu.socket = socket;
            cpu.cluster = cluster;
            true
        }
        None => false,
    }
}

/// Снять ID-регистры всех ЦП-ядер: своё — на месте, остальные — через
/// PSCI CPU_ON → aid_probe_entry → CPU_OFF, по одному.
pub fn probe(entry_el: u8) {
    let t = table_mut();
    let slots = SLOTS.get().cast::<ProbeSlot>();
    let me = Mpidr(arch::mpidr());
    let conduit = psci::conduit();
    let second = arch::counter_freq().max(1);
    for i in 0..t.count {
        let cpu = &mut t.cpus[i];
        if cpu.mpidr.affinity() == me.affinity() {
            cpu.regs = arch::read_id_regs();
            cpu.state = ProbeState::Boot;
            continue;
        }
        if !cpu.psci {
            cpu.state = ProbeState::NoMethod;
            continue;
        }
        let Some(conduit) = conduit else {
            cpu.state = ProbeState::NoPsci;
            continue;
        };
        if entry_el == 2 && conduit == Conduit::Hvc {
            cpu.state = ProbeState::ConduitConflict;
            continue;
        }
        // SAFETY: i < MAX_CORES; вторичное ЦП-ядро ещё не запущено, слот наш.
        let slot = unsafe { slots.add(i) };
        // SAFETY: slot указывает внутрь SLOTS; пишем volatile, пока ЦП-ядро выключено.
        unsafe {
            write_volatile(&raw mut (*slot).conduit, u64::from(conduit == Conduit::Smc));
            write_volatile(&raw mut (*slot).status, 0);
        }
        let ret = psci::cpu_on(
            cpu.mpidr,
            aid_probe_entry as *const () as usize,
            slot as usize,
        );
        if ret != psci::SUCCESS {
            cpu.state = ProbeState::OnFailed(ret);
            continue;
        }
        cpu.state = ProbeState::Timeout;
        let deadline = arch::counter() + second;
        while arch::counter() < deadline {
            // SAFETY: слот пишет только вторичное ЦП-ядро; читаем volatile.
            if unsafe { read_volatile(&raw const (*slot).status) } == u64::from(PROBE_DONE) {
                cpu.regs = unsafe { read_volatile(&raw const (*slot).regs) };
                cpu.state = ProbeState::Probed;
                break;
            }
            core::hint::spin_loop();
        }
        if cpu.state == ProbeState::Probed {
            // Дождаться фактического выключения (AFFINITY_INFO = OFF), не дольше 100 мс.
            let deadline = arch::counter() + second / 10;
            while psci::affinity_info(cpu.mpidr) != 1 && arch::counter() < deadline {
                core::hint::spin_loop();
            }
        }
    }
}

/// Записать предварительные классы ЦП-ядер (по индексам успешно опрошенных).
pub fn set_classes(class_of_probed: &[u8]) {
    let t = table_mut();
    let count = t.count;
    for (cpu, class) in t.cpus[..count]
        .iter_mut()
        .filter(|c| c.state.ok())
        .zip(class_of_probed)
    {
        cpu.class = *class;
    }
}

/// Параметры входа вторичного ЦП-ядра (boot.S, `aid_secondary_entry`).
/// Раскладка — контракт с asm через `offset_of!`.
#[repr(C)]
pub struct SecondaryBoot {
    /// 0 — режим H, 1 — K, 2 — E.
    pub mode: u64,
    pub mair: u64,
    pub tcr: u64,
    pub ttbr0: u64,
    pub ttbr1: u64,
    pub sctlr: u64,
    /// Продолжение по VA: `extern "C" fn(index) -> !`.
    pub entry: u64,
    /// Вершина стека (VA).
    pub stack: u64,
    pub index: u64,
    /// Заказанная задержка входа, тики счётчика (`aid.smp_delay`, отладочное ядро): ЦП-ядро
    /// ждёт её до чтения остальных полей — так проверяется опоздавшее ЦП-ядро (AUD2-03).
    pub delay: u64,
}

impl SecondaryBoot {
    const ZERO: SecondaryBoot = SecondaryBoot {
        mode: 0,
        mair: 0,
        tcr: 0,
        ttbr0: 0,
        ttbr1: 0,
        sctlr: 0,
        entry: 0,
        stack: 0,
        index: 0,
        delay: 0,
    };
}

/// Блок параметров — свой у каждого ЦП-ядра (AUD2-03): ЦП-ядро, опоздавшее дольше срока,
/// читает свой блок, а не параметры следующего (общий блок перезаписывался — два ЦП-ядра на
/// одном стеке). Нули — в .bss.
static SECONDARY: [RacyCell<SecondaryBoot>; MAX_CORES] =
    [const { RacyCell::new(SecondaryBoot::ZERO) }; MAX_CORES];

/// Стек вторичного ЦП-ядра (ровно размер слота окна стеков, ADR 039).
const STACK_BYTES: u64 = aid_mm::layout::STACK_SIZE;

/// Номер загрузочного ЦП-ядра в таблице.
pub fn boot_index() -> usize {
    table()
        .cpus()
        .iter()
        .position(|c| c.state == ProbeState::Boot)
        .unwrap_or(0)
}

/// Итог запуска вторичных ЦП-ядер.
pub struct SmpResult {
    pub online: usize,
    pub failed: usize,
    /// ЦП-ядер, чьи стеки и данные удержаны навсегда (AUD2-04): CPU_ON принят, а в сети ЦП-ядро
    /// не появилось — оно ещё может прийти (и запарковаться) на них.
    pub held: usize,
}

/// Запустить опрошенные вторичные ЦП-ядра в ядро — по одному, ожидая каждое.
pub fn start_secondaries(mode: BootMode, entry: extern "C" fn(usize) -> !) -> SmpResult {
    let mm = mm::state();
    let pool = frames::get().kernel_pool;
    let order = ((STACK_BYTES >> frames::get().shift) as usize).trailing_zeros() as usize;
    let overflow_order = (arch::OVERFLOW_STACK_SIZE >> frames::get().shift)
        .max(1)
        .next_power_of_two()
        .trailing_zeros() as usize;
    let second = arch::counter_freq().max(1);
    let mut result = SmpResult {
        online: 1,
        failed: 0,
        held: 0,
    };
    for (i, cpu) in table().cpus().iter().enumerate() {
        if cpu.state != ProbeState::Probed {
            continue;
        }
        let (Some(core), Some(ctx)) = (percore::get(i), SECONDARY.get(i).map(RacyCell::get)) else {
            result.failed += 1;
            continue;
        };
        // До `CPU_ON` ЦП-ядро заведомо не исполняет ничего нашего: на отказах здесь кадры
        // возвращаются (AUD2-04).
        let Ok(pa) = frames::alloc(order, pool) else {
            result.failed += 1;
            continue;
        };
        let Ok(spare) = frames::alloc(overflow_order, pool) else {
            let _ = frames::free(pa, order, pool);
            result.failed += 1;
            continue;
        };
        // Стек — в окне стеков, над неотображённой защитной половиной; запасной стек для
        // отчёта о переполнении — в линейном отображении (ADR 039).
        let mapped = percore::attach_data(i).ok().and_then(|()| mm::map_stack(i, pa));
        let Some((lo, hi)) = mapped else {
            let _ = frames::free(pa, order, pool);
            let _ = frames::free(spare, overflow_order, pool);
            result.failed += 1;
            continue;
        };
        arch::set_overflow_stack(
            i,
            mm::phys_to_virt(spare as usize) + arch::OVERFLOW_STACK_SIZE,
        );
        percore::paint_stack(lo, hi);
        core.stack_lo.store(lo, Ordering::Relaxed);
        core.stack_hi.store(hi, Ordering::Relaxed);
        core.online.store(0, Ordering::Release);
        core.start.store(percore::START_WAIT, Ordering::Release);
        let delay = match crate::bootargs::smp_delay() {
            Some(k) if k == i => second + second / 2,
            _ => 0,
        };
        let boot = SecondaryBoot {
            mode: match mode {
                BootMode::Vhe => 0,
                BootMode::Classic => 1,
                BootMode::El1Only => 2,
            },
            mair: mm.mair,
            tcr: mm.tcr,
            ttbr0: mm.idmap.root,
            ttbr1: mm.kernel.root,
            sctlr: arch::SCTLR_MMU_ON,
            entry: entry as usize as u64,
            stack: hi as u64,
            index: i as u64,
            delay,
        };
        // SAFETY: блок этого ЦП-ядра; его ещё не запускали (CPU_ON — ниже), читает блок только
        // оно.
        unsafe { ctx.write(boot) };
        // Вторичное ЦП-ядро прочитает это с выключенным MMU — мимо кэша.
        arch::dcache_clean(
            ctx as usize,
            ctx as usize + core::mem::size_of::<SecondaryBoot>(),
        );
        let entry_pa = mm::image_phys(aid_secondary_entry as *const () as usize);
        if psci::cpu_on(cpu.mpidr, entry_pa, mm::image_phys(ctx as usize)) != psci::SUCCESS {
            // Отказ CPU_ON не гарантирует, что ЦП-ядро выключено (ALREADY_ON, ON_PENDING), а
            // стек уже в окне стеков ядра: удержать (AUD2-04).
            result.failed += 1;
            result.held += 1;
            continue;
        }
        let online = |extra: u64| {
            let deadline = arch::counter() + extra;
            while core.online.load(Ordering::Acquire) == 0 && arch::counter() < deadline {
                core::hint::spin_loop();
            }
            core.online.load(Ordering::Acquire) != 0
        };
        // Не пришло за секунду — отменить встречу. Отмена принята — ЦП-ядро, если ещё придёт,
        // запаркуется на своём (удержанном) стеке; не принята — оно уже в Rust: ждать «в сети».
        if online(second) || (!core.cancel_start() && online(second)) {
            result.online += 1;
        } else {
            result.failed += 1;
            result.held += 1;
        }
    }
    result
}

/// Вторичное ЦП-ядро вошло в Rust: `true` — встреча состоялась; `false` — загрузочное ЦП-ядро
/// его уже не ждёт (опоздало): дальше только парковка (`park_late`).
pub fn arrive(index: usize) -> bool {
    percore::get(index).is_some_and(percore::PerCore::arrive)
}

/// Опоздавшее ЦП-ядро: отчёт и вечное ожидание с замаскированными прерываниями — в
/// планировщик оно не входит, стек и данные его удержаны загрузочным (AUD2-03).
pub fn park_late(index: usize) -> ! {
    kprintln!("ЦП-ядро {index} пришло после срока — запарковано");
    kprintln!("@aid:smp-late index={index}");
    loop {
        arch::wait_event();
    }
}
