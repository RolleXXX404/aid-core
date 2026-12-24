// SPDX-License-Identifier: Apache-2.0
//! ЦП-ядра: список из DT, топология из `cpu-map`, зондирование (этап S1).

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aid_fdt::{Fdt, Node};
use aid_hwgraph::{FeatureSet, IdRegs, Mpidr};

use aid_hwgraph::BootMode;

use crate::arch::psci::{self, Conduit};
use crate::arch::{self, aid_probe_entry, aid_secondary_entry};
use crate::racy::RacyCell;
use crate::{frames, kprintln, mm, percore};

/// Верхняя граница статических таблиц ядра.
pub const MAX_CORES: usize = 128;
/// Признак «слот заполнен», который пишет aid_probe_entry.
pub const PROBE_DONE: u32 = 0xa1d0_0001;

/// Слот зондирования. Раскладка — контракт с boot.S (смещения через offset_of!).
#[repr(C)]
pub struct ProbeSlot {
    pub regs: IdRegs,
    /// 1 — PSCI через SMC, 0 — через HVC.
    pub conduit: u64,
    pub status: AtomicU64,
}

impl ProbeSlot {
    const fn new() -> Self {
        Self {
            regs: IdRegs::ZERO,
            conduit: 0,
            status: AtomicU64::new(0),
        }
    }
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

static SLOTS: RacyCell<[ProbeSlot; MAX_CORES]> =
    RacyCell::new([const { ProbeSlot::new() }; MAX_CORES]);
static TABLE_READY: AtomicBool = AtomicBool::new(false);
static TABLE: RacyCell<CpuTable> = RacyCell::new(CpuTable {
    count: 0,
    truncated: false,
    from_cpu_map: false,
    scheme: None,
    clusters: 0,
    cpus: [Cpu::EMPTY; MAX_CORES],
});

pub fn table() -> &'static CpuTable {
    assert!(
        TABLE_READY.load(Ordering::Acquire),
        "таблица ЦП-ядер ещё строится"
    );
    // SAFETY: после Release таблица не изменяется. Ранний писатель
    // завершил заимствование до публикации.
    unsafe { &*TABLE.get() }
}

/// Собрать и классифицировать все ЦП-ядра до первой публикации.
///
/// # Safety
/// Единственный вход с BSP до MMU. Вспомогательные ЦП-ядра в этой
/// фазе пишут исключительно в собственные ProbeSlot.
pub unsafe fn initialize(fdt: &Fdt<'static>, entry_el: u8) -> (FeatureSet, usize) {
    assert!(
        !TABLE_READY.load(Ordering::Relaxed),
        "повторный опрос ЦП-ядер"
    );
    // SAFETY: контракт входа. Заимствование не покидает assemble.
    let result = assemble(unsafe { &mut *TABLE.get() }, fdt, entry_el);
    TABLE_READY.store(true, Ordering::Release);
    result
}

fn assemble(t: &mut CpuTable, fdt: &Fdt<'static>, entry_el: u8) -> (FeatureSet, usize) {
    discover(t, fdt);
    if crate::bootargs::bsp_last() && t.count > 1 {
        let me = Mpidr(arch::mpidr()).affinity();
        if let Some(i) = t.cpus().iter().position(|c| c.mpidr.affinity() == me) {
            t.cpus.swap(i, t.count - 1);
        }
    }
    probe(t, entry_el);
    crate::summary::stage("probe");

    // Вторая таблица снимков заняла бы 22 КиБ загрузочного стека.
    // Оба обхода и set_classes используют один порядок опрошенных ЦП.
    let regs = t.cpus().iter().filter(|c| c.state.ok()).map(|c| &c.regs);
    let system = aid_hwgraph::system_features(regs.clone());
    let mut class_of = [0u8; MAX_CORES];
    let classes = aid_hwgraph::classify(regs, &mut class_of);
    set_classes(t, &class_of);
    (system, classes)
}

/// Список ЦП-ядер из `/cpus` и их топология.
fn discover(t: &mut CpuTable, fdt: &Fdt<'static>) {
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
fn probe(t: &mut CpuTable, entry_el: u8) {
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
        // SAFETY: общее заимствование только атомарного поля, без regs.
        let status = unsafe { &(*slot).status };
        status.store(0, Ordering::Relaxed);
        // SAFETY: slot указывает внутрь SLOTS; пишем volatile, пока ЦП-ядро выключено.
        unsafe {
            write_volatile(&raw mut (*slot).conduit, u64::from(conduit == Conduit::Smc));
        }
        // Параметры должны дойти до точки когерентности до CPU_ON.
        arch::dsb_sy();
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
            if status.load(Ordering::Acquire) == u64::from(PROBE_DONE) {
                // SAFETY: STLR в aid_probe_entry завершил запись regs.
                // Слот не переиспользуется даже при опоздании.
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
fn set_classes(t: &mut CpuTable, class_of_probed: &[u8]) {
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

/// План S9 не копируется. Создать его можно только после закрытия
/// построителя карты и очистки кэша всех блоков SecondaryBoot.
#[must_use]
pub struct Prepared {
    ready: [bool; MAX_CORES],
    refused: usize,
    entry_pa: usize,
    mm: mm::CpuEntry,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    Stack,
    Spare,
    Data,
    Map,
}

impl Failure {
    fn name(self) -> &'static str {
        match self {
            Self::Stack => "stack",
            Self::Spare => "spare",
            Self::Data => "data",
            Self::Map => "map",
        }
    }

    fn requested(index: usize) -> Option<Self> {
        if !cfg!(debug_assertions) {
            return None;
        }
        crate::bootargs::cmdline()
            .split_ascii_whitespace()
            .find_map(|arg| {
                let (stage, cpu) = arg.strip_prefix("aid.smp_fail=")?.split_once(':')?;
                if cpu.parse::<usize>().ok()? != index {
                    return None;
                }
                match stage {
                    "stack" => Some(Self::Stack),
                    "spare" => Some(Self::Spare),
                    "data" => Some(Self::Data),
                    "map" => Some(Self::Map),
                    _ => None,
                }
            })
    }
}

/// Все три блока до commit принадлежат локальным значениям. Ошибка
/// не оставляет ни адреса CoreData, ни стека, ни ссылки из TTBR1.
fn reserve_cpu(
    i: usize,
    core: &percore::PerCore,
    builder: &mut mm::StackBuilder,
    before: u64,
) -> Result<u64, (Failure, u64)> {
    let fault = Failure::requested(i);
    let fail = |stage| (stage, before.saturating_sub(frames::free_split().0));
    let reserve = |stage, bytes| {
        if fault == Some(stage) {
            return Err(fail(stage));
        }
        frames::Block::for_bytes(bytes).ok_or_else(|| fail(stage))
    };
    let mut stack = reserve(Failure::Stack, STACK_BYTES as usize)?;
    let spare = reserve(Failure::Spare, arch::OVERFLOW_STACK_SIZE)?;
    if fault == Some(Failure::Data) {
        return Err(fail(Failure::Data));
    }
    let data = percore::reserve_data(i).map_err(|_| fail(Failure::Data))?;
    let pa = stack.pa();
    let (lo, hi) = builder
        .map_stack(i, pa, fault == Some(Failure::Map))
        .ok_or_else(|| fail(Failure::Map))?;
    // После публикации дескрипторов стек удерживается даже при отказе
    // PSCI. Ядро ещё может запуститься и прочитать блок параметров.
    let top = spare.pa().wrapping_add(builder.linear_offset()) as usize + arch::OVERFLOW_STACK_SIZE;
    percore::paint_secondary(&mut stack);
    core::mem::forget(stack);
    core::mem::forget(spare);
    data.install();
    arch::set_overflow_stack(i, top);
    core.stack_lo.store(lo, Ordering::Relaxed);
    core.stack_hi.store(hi, Ordering::Relaxed);
    core.online.store(0, Ordering::Release);
    Ok(pa)
}

/// Фаза 1. Единственный построитель принадлежит BSP. До окончания
/// цикла не выполняется ни одного CPU_ON этапа S9.
pub fn prepare_secondaries(mode: BootMode, entry: extern "C" fn(usize) -> !) -> Prepared {
    let mut builder = mm::begin_stacks();
    let mut mapped = [None; MAX_CORES];
    let mut refused = 0;
    for (i, cpu) in table().cpus().iter().enumerate() {
        if cpu.state != ProbeState::Probed {
            continue;
        }
        let core = percore::get(i).expect("индекс за пределами таблицы ЦП-ядер");
        let before = frames::free_split().0;
        let charged = frames::pool_used(frames::get().kernel_pool);
        let tables = builder.tables();
        match reserve_cpu(i, core, &mut builder, before) {
            Ok(pa) => mapped[i] = Some(pa),
            Err((stage, returned)) => {
                refused += 1;
                // Сравнение точное: до первого CPU_ON параллельных
                // потребителей кадров нет, прерывания BSP замаскированы.
                let after = frames::free_split().0;
                let restored = before == after
                    && charged == frames::pool_used(frames::get().kernel_pool)
                    && tables == builder.tables()
                    && builder.slot(i, None)
                    && core.stack().is_none()
                    && percore::data_of(i).is_none();
                kprintln!(
                    "@aid:smp-rollback index={i} stage={} before={before} after={after} returned={returned} restored={}",
                    stage.name(),
                    u8::from(restored)
                );
                assert!(restored, "SMP: неполный возврат памяти ЦП-ядра {i}");
            }
        }
    }
    let prepared = mapped.iter().flatten().count();
    let mut ready = [false; MAX_CORES];
    let mut guards = 0;
    for (i, cpu) in table().cpus().iter().enumerate() {
        if cpu.state != ProbeState::Probed {
            continue;
        }
        assert!(
            builder.slot(i, mapped[i]),
            "SMP: изменён стек или защитные страницы ЦП-ядра {i}"
        );
        let stack = percore::get(i).and_then(percore::PerCore::stack);
        let bounds = aid_mm::layout::stack_slot(i as u64);
        ready[i] = stack == Some((bounds.0 as usize, bounds.1 as usize))
            && percore::data_of(i).is_some();
        assert_eq!(ready[i], mapped[i].is_some(), "SMP: неполная подготовка стека");
        guards += usize::from(ready[i]);
    }
    let tables = builder.tables();
    let mm = builder.seal();
    let second = arch::counter_freq().max(1);
    for (i, ctx) in SECONDARY.iter().enumerate().filter(|(i, _)| ready[*i]) {
        let core = percore::get(i).expect("нет подготовленного ЦП-ядра");
        let (_, stack) = core.stack().expect("нет подготовленного стека");
        let delay = if crate::bootargs::smp_delay() == Some(i) {
            second + second / 2
        } else {
            0
        };
        let boot = SecondaryBoot {
            mode: match mode {
                BootMode::Vhe => 0,
                BootMode::Classic => 1,
                BootMode::El1Only => 2,
            },
            mair: mm.regs.mair,
            tcr: mm.regs.tcr,
            ttbr0: mm.regs.ttbr0,
            ttbr1: mm.regs.ttbr1,
            sctlr: mm.regs.sctlr,
            entry: entry as usize as u64,
            stack: stack as u64,
            index: i as u64,
            delay,
        };
        let ptr = ctx.get();
        // SAFETY: BSP единолично заполняет отдельные блоки входа до
        // запуска первого ЦП-ядра. После публикации записи в них нет.
        unsafe { ptr.write(boot) };
        arch::dcache_clean(
            ptr as usize,
            ptr as usize + core::mem::size_of::<SecondaryBoot>(),
        );
        // CAS встречи с Acquire видит закрытую карту, данные ЦП-ядра
        // и его блок входа. До MMU asm читает очищенный блок по PA.
        core.start.store(percore::START_WAIT, Ordering::Release);
    }
    assert!(mm::sealed(), "карта ядра не закрыта");
    kprintln!(
        "@aid:smp-plan sealed=1 prepared={prepared} guards={guards} refused={refused} tables={tables}"
    );
    let entry_pa = mm.image_phys(aid_secondary_entry as *const () as usize);
    Prepared {
        ready,
        refused,
        entry_pa,
        mm,
    }
}

/// Фаза 2. Только готовые параметры по значению и уже созданные
/// стеки. После попытки CPU_ON освобождать стек небезопасно.
pub fn start_secondaries(plan: Prepared) -> SmpResult {
    let second = arch::counter_freq().max(1);
    let mut result = SmpResult {
        online: 1,
        failed: plan.refused,
        held: 0,
    };
    for (i, cpu) in table().cpus().iter().enumerate() {
        if !plan.ready[i] {
            continue;
        }
        let core = percore::get(i).expect("нет подготовленного ЦП-ядра");
        let ctx = SECONDARY[i].get() as usize;
        if psci::cpu_on(cpu.mpidr, plan.entry_pa, plan.mm.image_phys(ctx)) != psci::SUCCESS {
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
