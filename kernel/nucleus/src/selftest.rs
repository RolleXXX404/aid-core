// SPDX-License-Identifier: Apache-2.0
//! Самопроверки при загрузке (`aid.selftest=…`): векторы исключений, путь паники,
//! соблюдение W^X таблицами страниц (`rodata`, `nx`) и SMMU (`smmu`).

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use aid_time::TimerId;

use crate::console::Quoted;
use crate::frames::Block;
use crate::ipi::{self, Message};
use crate::mmio::Window;
use crate::smp::MAX_CORES;
use crate::{arch, bootargs, dev, frames, irq, kprintln, mm, percore, smmu, timer};

/// Метка BRK, которую диспетчер исключений считает самопроверкой.
pub const BRK_IMM: u16 = 0xa1d0;

static BRK_HITS: AtomicU32 = AtomicU32::new(0);

/// Неизменяемое — лежит в .rodata (страница только для чтения).
static RO_PROBE: u64 = 0x5afe_5afe;
/// Инструкция `ret` в .data: если страница исполнима, переход сюда просто вернётся.
static NX_PROBE: AtomicU32 = AtomicU32::new(0xd65f_03c0);

/// Зовётся из диспетчера исключений. Без RMW-атомиков (MMU выключен).
pub fn on_brk() {
    BRK_HITS.store(BRK_HITS.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
}

pub fn run() {
    let tests = bootargs::selftests();
    if tests & bootargs::SELFTEST_BRK != 0 {
        let before = BRK_HITS.load(Ordering::Relaxed);
        // SAFETY: BRK уходит в наш вектор синхронных исключений, тот узнаёт метку,
        // сдвигает ELR на следующую инструкцию и возвращается. Память asm может
        // менять (обработчик пишет BRK_HITS), поэтому без `nomem`.
        unsafe { asm!("brk #{imm}", imm = const BRK_IMM, options(nostack)) };
        let ok = BRK_HITS.load(Ordering::Relaxed) == before + 1;
        kprintln!(
            "Самопроверка brk: {}",
            if ok {
                "исключение поймано, обработано, возврат выполнен"
            } else {
                "ОШИБКА"
            }
        );
        kprintln!(
            "@aid:selftest name=brk result={}",
            if ok { "ok" } else { "fail" }
        );
    }
    if tests & bootargs::SELFTEST_LOCKRANK != 0 {
        lock_rank_violation();
    }
    if tests & bootargs::SELFTEST_DIAGBUSY != 0 {
        diag_busy();
    }
    if tests & bootargs::SELFTEST_DIAGABORT != 0 {
        kprintln!("Самопроверка diagabort: паника, затем паника в сводке — отчёт обязан дойти до итога");
        panic!("самопроверка: паника перед сводкой");
    }
    if tests & bootargs::SELFTEST_DEADLOCK != 0 {
        deadlock();
    }
    if tests & bootargs::SELFTEST_UNDEF != 0 {
        kprintln!("Самопроверка undef: ожидается отчёт о неопределённой инструкции");
        // SAFETY: UDF вызывает синхронное исключение; диспетчер завершит загрузку отчётом.
        unsafe { asm!("udf #0", options(noreturn, nostack)) };
    }
    if tests & bootargs::SELFTEST_FRAMES != 0 {
        let result = frames_check();
        match result {
            Ok(()) => kprintln!(
                "Самопроверка frames: блоки выданы, проверены узором, возвращены; инварианты целы"
            ),
            Err(why) => kprintln!("Самопроверка frames: ОШИБКА — {why}"),
        }
        match result {
            Ok(()) => kprintln!("@aid:selftest name=frames result=ok"),
            Err(why) => kprintln!(
                "@aid:selftest name=frames result=fail reason={}",
                Quoted(why)
            ),
        }
    }
    if tests & bootargs::SELFTEST_MEM != 0 {
        let result = mem_check();
        match result {
            Ok(()) => kprintln!(
                "Самопроверка mem: memcpy и memset ядра совпали с эталоном на всех сдвигах и длинах"
            ),
            Err(why) => kprintln!("Самопроверка mem: ОШИБКА — {why}"),
        }
        match result {
            Ok(()) => kprintln!("@aid:selftest name=mem result=ok"),
            Err(why) => kprintln!(
                "@aid:selftest name=mem result=fail reason={}",
                Quoted(why)
            ),
        }
    }
    if tests & bootargs::SELFTEST_IRQ != 0 {
        match irq_check().and_then(|late| its_fault_paths().map(|its| (late, its))) {
            Ok((late_us, its)) => {
                kprintln!(
                    "Самопроверка irq: таймер (INTID {}) пришёл через GICv{}, опоздание {late_us} мкс; ITS: {its}",
                    timer::intid(),
                    irq::version()
                );
                kprintln!(
                    "@aid:selftest name=irq result=ok latency_us={late_us} handled={} spurious={} its={its}",
                    irq::handled(),
                    irq::spurious()
                );
            }
            Err(why) => {
                kprintln!("Самопроверка irq: ОШИБКА — {why}");
                kprintln!("@aid:selftest name=irq result=fail reason={}", Quoted(why));
            }
        }
    }
    #[cfg(debug_assertions)]
    if tests & bootargs::SELFTEST_LPI != 0 {
        match lpi_check() {
            Ok(n) => kprintln!("@aid:selftest name=lpi result=ok delivered={n}"),
            Err(why) => kprintln!("@aid:selftest name=lpi result=fail reason={}", Quoted(why)),
        }
    }
    if tests & bootargs::SELFTEST_TIMERS != 0 {
        match timers_check() {
            Ok((irqs, idle)) => {
                kprintln!(
                    "Самопроверка timers: 3 таймера за {irqs} прерыв., порядок верный, без тика ({idle} за 10 мс простоя), периодический отменился сам"
                );
                kprintln!("@aid:selftest name=timers result=ok irqs={irqs} idle_irqs={idle}");
            }
            Err(why) => {
                kprintln!("Самопроверка timers: ОШИБКА — {why}");
                kprintln!(
                    "@aid:selftest name=timers result=fail reason={}",
                    Quoted(why)
                );
            }
        }
    }
    if tests & bootargs::SELFTEST_SMP != 0 {
        match smp_check() {
            Ok((peers, us)) => {
                let (received, rings, dropped) = ipi::stats();
                kprintln!(
                    "Самопроверка smp: {peers} ЦП-ядер ответили на ping через почтовые ящики и SGI за {us} мкс"
                );
                kprintln!(
                    "@aid:selftest name=smp result=ok peers={peers} rtt_us={us} received={received} rings={rings} dropped={dropped}"
                );
            }
            Err(why) => {
                kprintln!("Самопроверка smp: ОШИБКА — {why}");
                kprintln!("@aid:selftest name=smp result=fail reason={}", Quoted(why));
            }
        }
    }
    if tests & bootargs::SELFTEST_PORTS != 0 {
        match crate::port::selftest().and_then(|()| crate::process::selftest()) {
            Ok(()) => {
                kprintln!(
                    "Самопроверка ports: закрытие с забранным потоком в очереди не отдаёт слот; у наблюдателя одна выдача, исход — по поколению; цель-уведомление — с поколением; пересоздание процесса не теряет закрепления его памяти"
                );
                kprintln!("@aid:selftest name=ports result=ok");
            }
            Err(why) => {
                kprintln!("Самопроверка ports: ОШИБКА — {why}");
                kprintln!(
                    "@aid:selftest name=ports result=fail reason={}",
                    Quoted(why)
                );
            }
        }
    }
    if tests & bootargs::SELFTEST_SMMU != 0 {
        match smmu_check() {
            Ok(r) => {
                kprintln!(
                    "Самопроверка smmu: edu (StreamID {}) прочитал и записал память через домен (ASID {}), отказы трансляции — {} (неотображённый IOVA и снятое отображение)",
                    r.sid,
                    r.asid,
                    r.faults
                );
                kprintln!(
                    "@aid:selftest name=smmu result=ok sid={} asid={} faults={} tables={} overflows={}",
                    r.sid,
                    r.asid,
                    r.faults,
                    r.tables,
                    smmu::overflows()
                );
            }
            Err(why) => {
                kprintln!("Самопроверка smmu: ОШИБКА — {why}");
                kprintln!("@aid:selftest name=smmu result=fail reason={}", Quoted(why));
            }
        }
    }
    if tests & bootargs::SELFTEST_RODATA != 0 {
        kprintln!("Самопроверка rodata: запись в .rodata — ожидается отказ доступа (W^X)");
        let target = (&raw const RO_PROBE) as usize;
        // SAFETY: намеренная запись в страницу только для чтения: при верных таблицах
        // это отказ доступа, и диспетчер завершит загрузку отчётом.
        unsafe { asm!("str {v}, [{p}]", v = in(reg) 1u64, p = in(reg) target, options(nostack)) };
        kprintln!("@aid:selftest name=rodata result=fail");
    }
    if tests & bootargs::SELFTEST_NX != 0 {
        kprintln!("Самопроверка nx: переход в .data — ожидается отказ исполнения (W^X)");
        let target = (&raw const NX_PROBE) as usize;
        // SAFETY: намеренный переход на страницу данных (PXN): при верных таблицах
        // это отказ исполнения; иначе там `ret`, и выполнение вернётся сюда.
        unsafe { asm!("blr {}", in(reg) target, out("x30") _, options(nostack)) };
        kprintln!("@aid:selftest name=nx result=fail");
    }
    if tests & bootargs::SELFTEST_PANIC != 0 {
        kprintln!("Самопроверка panic: ожидается паника с бэктрейсом");
        selftest_panic();
    }
    if tests & bootargs::SELFTEST_STACKEND != 0 {
        kprintln!("Самопроверка stackend: метка конца стека стёрта — ожидается паника");
        crate::percore::clobber_stack_end();
        crate::percore::check_stack_end();
        kprintln!("@aid:selftest name=stackend result=fail");
    }
    if tests & bootargs::SELFTEST_STACKGUARD != 0 {
        stack_guard();
    }
}

/// Самопроверка `stackguard` (ADR 039): запись под стеком ЦП-ядра. Есть вторичное ЦП-ядро —
/// переполняется его стек (окно стеков, запасной стек из кадров) по просьбе
/// `ipi::Work::StackProbe`, иначе — свой (загрузочный, в образе). Отчёт о переполнении
/// останавливает машину; не пришёл за 5 с — провал.
fn stack_guard() {
    let me = crate::percore::current_index();
    let other = (0..crate::smp::MAX_CORES).find(|&i| {
        Some(i) != me
            && crate::percore::get(i).is_some_and(|c| c.online.load(Ordering::Acquire) != 0)
    });
    let Some(core) = other else {
        kprintln!(
            "Самопроверка stackguard: запись под стеком ЦП-ядра — ожидается отчёт о переполнении"
        );
        overflow_own_stack(0);
    };
    kprintln!(
        "Самопроверка stackguard: запись под стеком ЦП-ядра {core} — ожидается отчёт о переполнении"
    );
    ipi::post(core, ipi::Work::StackProbe, 0);
    let deadline = arch::counter() + 5 * arch::counter_freq();
    while arch::counter() < deadline {
        core::hint::spin_loop();
    }
    kprintln!("@aid:selftest name=stackguard result=fail");
}

/// Переполнить стек текущего ЦП-ядра (`ipi::Work::StackProbe` и самопроверка).
pub fn overflow_own_stack(_: u32) -> ! {
    let (lo, _) = crate::percore::current()
        .and_then(crate::percore::PerCore::stack)
        .unwrap_or_else(arch::boot_stack);
    overflow_stack_at(lo)
}

/// Указатель стека — на низ стека ЦП-ядра `lo`, и запись под ним: она попадает в защитную
/// страницу, вход исключения видит переполнение и отчитывается с запасного стека (ADR 039).
#[inline(never)]
fn overflow_stack_at(lo: usize) -> ! {
    // SAFETY: намеренный выход за стек: запись в неотображённую защитную страницу даёт
    // исключение, из которого ядро не возвращается (отчёт о переполнении и остановка).
    unsafe {
        asm!(
            "mov sp, {lo}",
            "str xzr, [sp, #-16]!",
            "b .",
            lo = in(reg) lo,
            options(noreturn)
        )
    }
}

/// Итог самопроверки SMMU.
struct SmmuReport {
    sid: u32,
    asid: u16,
    faults: usize,
    tables: usize,
}

/// Регистры и константы устройства edu из QEMU (`-device edu`, docs/specs/edu.rst).
const EDU_VENDOR: u16 = 0x1234;
const EDU_DEVICE: u16 = 0x11e8;
const EDU_LIVENESS: usize = 0x04;
const EDU_DMA_SRC: usize = 0x80;
const EDU_DMA_DST: usize = 0x88;
const EDU_DMA_CNT: usize = 0x90;
const EDU_DMA_CMD: usize = 0x98;
const EDU_DMA_RUN: u64 = 1;
const EDU_DMA_TO_RAM: u64 = 1 << 1;
/// Буфер edu (4 КиБ) — в его собственных адресах DMA.
const EDU_BUF: u64 = 0x4_0000;

/// DMA edu: `len` байт из `src` в `dst`; `to_ram` — из буфера edu в память, иначе — из
/// памяти в буфер. edu исполняет его через 100 мс виртуального времени.
fn edu_dma(regs: &Window, src: u64, dst: u64, len: u64, to_ram: bool) -> bool {
    regs.write64(EDU_DMA_SRC, src);
    regs.write64(EDU_DMA_DST, dst);
    regs.write64(EDU_DMA_CNT, len);
    regs.write64(
        EDU_DMA_CMD,
        EDU_DMA_RUN | if to_ram { EDU_DMA_TO_RAM } else { 0 },
    );
    let deadline = timer::now_ns() + 3_000_000_000;
    while regs.read64(EDU_DMA_CMD) & EDU_DMA_RUN != 0 {
        if timer::now_ns() > deadline {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// Новые отказы потока `sid` по странице `iova` с отметки `before` (очередь событий могло
/// разобрать и прерывание — сводка общая).
fn new_faults(owner: u32, before: u64, sid: u32, iova: u64, page: u64) -> usize {
    crate::dma::drain();
    let (n, last_sid, last) = smmu::faults(owner);
    if last_sid == sid && last & !(page - 1) == iova {
        (n - before) as usize
    } else {
        0
    }
}

/// SMMU (12.5): устройство edu на PCIe делает DMA через домен. Чтение памяти и запись в
/// неё по отображённому IOVA доходят; по неотображённому и после снятия отображения —
/// отказ трансляции в очереди событий, а память не тронута.
/// Пути отказа ITS (AUD2-02, отладочное ядро): заведение вектора, которое ITS «не исполнил» и
/// откат которого тоже не подтвердился, — отказ, а ITT и LPI удержаны (не отдаются следующему);
/// следующий вектор заводится на другом LPI и снимается как обычно. ITS нет — `absent`.
fn its_fault_paths() -> Result<&'static str, &'static str> {
    use crate::irq::its;
    if !its::running() {
        return Ok("absent");
    }
    if !cfg!(debug_assertions) {
        return Ok("release");
    }
    #[cfg(debug_assertions)]
    {
        // DeviceID — последний в таблице устройств: функций PCI с ним нет.
        let dev = its::last_device().ok_or("нет DeviceID")?;
        let held = its::held();
        its::inject_failures(2);
        let failed = its::map_vector(dev);
        its::inject_failures(0);
        let Err(_) = failed else {
            return Err("ITS: вектор заведён, хотя команды не подтверждены");
        };
        if its::held() != held + 1 {
            return Err("ITS: неподтверждённый откат не удержал ITT и LPI");
        }
        let lost = its::last_held_lpi().ok_or("ITS: нет удержанного LPI")?;
        let v = its::map_vector(dev).map_err(|_| "ITS: вектор после отказа не заведён")?;
        let reused = v.lpi == lost;
        its::unmap_vector(v);
        if reused {
            return Err("ITS: удержанный LPI выдан снова");
        }
        if its::held() != held + 1 {
            return Err("ITS: подтверждённое снятие удержало вектор");
        }
    }
    Ok("held")
}

#[cfg(debug_assertions)]
static TEST_LPI: AtomicU32 = AtomicU32::new(0);
#[cfg(debug_assertions)]
static LPI_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);

#[cfg(debug_assertions)]
pub fn on_lpi(intid: u32) -> bool {
    if TEST_LPI.load(Ordering::Acquire) != intid {
        return false;
    }
    LPI_CPU.store(percore::current_index().unwrap_or(MAX_CORES), Ordering::Release);
    true
}

/// Отказ при добавлении второго события не должен уничтожить первую
/// привязку. Затем проверяем последний индекс и исчерпание всего пула.
#[cfg(debug_assertions)]
fn vector_limits(id: u32) -> Result<(), &'static str> {
    use irq::its;
    let before = its::held();
    let mut group = its::Device::new(id, 2048).map_err(|_| "нет ITT на 2048 событий")?;
    let first = group.add(0, None).map_err(|_| "нет первого вектора")?;
    its::inject_failures(1);
    let fail = group.add(1, None);
    its::inject_failures(0);
    if !matches!(fail, Err(aid_abi::Error::Internal))
        || group.failed() || group.get(1).is_some()
        || group.get(0).is_none_or(|v| v.lpi != first.lpi)
    {
        return Err("откат второго события потерял первое");
    }
    let top = group.add(2047, None).map_err(|_| "нет последнего вектора")?;
    if top.lpi == first.lpi || !group.discard(top) || group.get(2047).is_some()
        || !matches!(group.add(2048, None), Err(aid_abi::Error::OutOfRange))
        || !matches!(group.add(0, None), Err(aid_abi::Error::AlreadyExists))
    {
        return Err("граница ITT или снятие отдельного события");
    }
    let available = irq::LPI_MAX.saturating_sub(before as usize);
    for event in 1..available {
        group.add(event as u16, None).map_err(|_| "LPI закончились раньше предела")?;
    }
    if !matches!(group.add(2047, None), Err(aid_abi::Error::NoResources))
        || group.vectors().count() != available || !group.remove()
        || its::held() != before
    {
        return Err("нарушен учёт при исчерпании LPI");
    }
    kprintln!("@aid:its-test events=2048 allocated={available} rollback=ok");
    Ok(())
}

/// До запуска драйверов используем свободный DeviceID в конце таблицы.
/// Ожидание ограничено счётчиком. На другом ЦП-ядре прерывание не будит
/// загрузочное, поэтому ждать его в WFI здесь нельзя.
#[cfg(debug_assertions)]
fn lpi_check() -> Result<usize, &'static str> {
    use irq::its;
    let dev = its::last_device().ok_or("ITS не запущен")? - 1;
    let before = its::held();
    vector_limits(dev)?;
    let mut total = 0;
    for cpu in 0..MAX_CORES {
        if !percore::get(cpu).is_some_and(|c| c.online.load(Ordering::Acquire) != 0) {
            continue;
        }
        let v = its::map_on(dev, Some(cpu)).map_err(|_| "нет вектора для ЦП-ядра")?;
        LPI_CPU.store(usize::MAX, Ordering::Relaxed);
        TEST_LPI.store(v.lpi, Ordering::Release);
        let sent = its::send_test(&v).is_ok();
        let limit = arch::counter().saturating_add(arch::counter_freq().saturating_mul(2));
        arch::irq_enable();
        while sent && LPI_CPU.load(Ordering::Acquire) == usize::MAX && arch::counter() < limit {
            core::hint::spin_loop();
        }
        arch::irq_disable();
        TEST_LPI.store(0, Ordering::Release);
        its::unmap_vector(v);
        if !sent || LPI_CPU.load(Ordering::Acquire) != cpu || before != its::held() {
            return Err("нет подтверждения доставки или снятия LPI на выбранном ЦП-ядре");
        }
        total += 1;
    }
    if total == 0 || total != its::count() {
        return Err("не все коллекции ITS проверены");
    }
    Ok(total)
}

fn smmu_check() -> Result<SmmuReport, &'static str> {
    // Ниже 2^28: маска DMA у edu.
    const IOVA: u64 = 0x10_0000;
    const IOVA_BAD: u64 = 0x20_0000;
    const PATTERN: u64 = 0xa1d0_5eed_0000_0000;
    // До init: шиной ещё никто не распоряжается — окно BAR0 назначает сама самопроверка,
    // а после неё функция снова выключена (BAR назначит сервис шины).
    let (host, f) = dev::hosts()
        .find_map(|h| h.ecam.find(EDU_VENDOR, EDU_DEVICE).map(|f| (h, f)))
        .ok_or("нет устройства edu (QEMU -device edu)")?;
    let (owner, sid) = host
        .host
        .stream(f.rid())
        .ok_or("edu мимо SMMU (нет iommu-map)")?;
    if !smmu::supports(owner, sid) {
        return Err("нет маршрута SMMU к edu");
    }
    let (bar, size) = host.ecam.assign_bar0(f).ok_or("BAR0 edu не назначен")?;
    let regs = host.bar0(bar, size).ok_or("BAR0 edu вне отображённого окна хоста")?;
    #[cfg(debug_assertions)]
    if mm::ioremap(bar, size).is_some() {
        return Err("после завершения построения разрешена новая карта MMIO");
    }
    let off = |on: bool| host.ecam.enable(f, on, on);
    off(true);
    regs.write32(EDU_LIVENESS, 0x5a5a_1234);
    if regs.read32(EDU_LIVENESS) != !0x5a5a_1234 {
        off(false);
        return Err("edu не отвечает");
    }
    let Some(mut page) = Block::alloc(0) else {
        off(false);
        return Err("нет кадра");
    };
    let Ok(mut d) = smmu::Domain::new(owner) else {
        off(false);
        return Err("домен SMMU не создан");
    };
    let len = d.page();
    // Слова 0..8 — источник, 32..40 (байт 256) — приёмник.
    let check = |page: &mut Block, d: &mut smmu::Domain| -> Result<usize, &'static str> {
        smmu::attach(sid, d).map_err(|_| "поток не привязан к домену")?;
        d.map(IOVA, page.pa(), len, true)
            .map_err(|_| "IOVA не отображён")?;
        crate::dma::drain();
        let before = smmu::faults(owner).0;
        for i in 0..8 {
            page.write(i, PATTERN | i as u64);
        }
        if !edu_dma(&regs, IOVA, EDU_BUF, 64, false) {
            return Err("DMA из памяти не завершился");
        }
        for i in 0..8 {
            page.write(i, 0);
        }
        if !edu_dma(&regs, EDU_BUF, IOVA + 256, 64, true) {
            return Err("DMA в память не завершился");
        }
        if (0..8).any(|i| page.read(32 + i) != PATTERN | i as u64) {
            return Err("данные не прошли через домен");
        }
        crate::dma::drain();
        if smmu::faults(owner).0 != before {
            return Err("отказы трансляции на отображённом IOVA");
        }
        // Неотображённый IOVA: отказ и ни байта в память.
        if !edu_dma(&regs, EDU_BUF, IOVA_BAD, 64, true) {
            return Err("DMA на неотображённый IOVA не завершился");
        }
        let mut faults = new_faults(owner, before, sid, IOVA_BAD, len);
        if faults == 0 {
            return Err("нет отказа трансляции на неотображённом IOVA");
        }
        let before = smmu::faults(owner).0;
        // Снятое отображение: TLB домена сброшен — устройство страницу больше не видит.
        d.unmap(IOVA, len).map_err(|_| "отображение не снято")?;
        for i in 32..40 {
            page.write(i, 0);
        }
        if !edu_dma(&regs, EDU_BUF, IOVA + 256, 64, true) {
            return Err("DMA после снятия не завершился");
        }
        let after = new_faults(owner, before, sid, IOVA, len);
        if after == 0 || (32..40).any(|i| page.read(i) != 0) {
            return Err("снятое отображение осталось доступным устройству");
        }
        faults += after;
        Ok(faults)
    };
    let result = check(&mut page, &mut d);
    off(false);
    let _ = smmu::detach(sid, &mut d);
    let (asid, tables) = (d.asid(), d.tables);
    if d.destroy().is_err() {
        return Err("домен не разобран");
    }
    drop(page);
    #[cfg(debug_assertions)]
    if result.is_ok() {
        smmu_fault_paths(owner, sid)?;
        crate::dma::held_selftest(owner, sid)?;
    }
    result.map(|faults| SmmuReport {
        sid,
        asid,
        faults,
        tables,
    })
}

/// Отказы команд SMMU (заказанные, отладочное ядро) на каждой подаче привязки и разбора:
/// домен, чей поток мог остаться в SMMU, и домен без подтверждённого сброса TLB не
/// разбираются — их таблицы и ASID не достаются другим.
#[cfg(debug_assertions)]
fn smmu_fault_paths(owner: u32, sid: u32) -> Result<(), &'static str> {
    use smmu::{Domain, attach, detach, inject_failures};
    let fresh = || Domain::new(owner).map_err(|_| "домен SMMU не создан");
    // У потока за концом таблицы нет STE. Домен должен остаться свободным.
    let mut d = fresh()?;
    let rejected = attach(1 << 16, &mut d) == Err(aid_abi::Error::OutOfRange);
    if !rejected || d.attached() != 0 || d.destroy().is_err() {
        return Err("недопустимый StreamID удержал домен");
    }
    // Поток уже в «abort» (V = 1): у привязки четыре подачи — снять, сбросить, записать,
    // сбросить.
    for skip in 0..4 {
        // Одна подача отказала — поток вернулся в «abort», домен разбирается.
        let mut d = fresh()?;
        let asid = d.asid();
        inject_failures(skip, 1);
        let r = attach(sid, &mut d);
        inject_failures(0, 0);
        if r.is_ok() || d.attached() != 0 {
            return Err("отказ подачи: поток не вернулся в abort");
        }
        if d.destroy().is_err() || smmu::asid_used(owner, asid) {
            return Err("отказ подачи: домен без потока не разобран");
        }
        // Подачи отказывают и дальше — abort не подтверждён: домен привязан, не разбирается,
        // его ASID занят, новый домен получает другой.
        let mut d = fresh()?;
        let asid = d.asid();
        inject_failures(skip, u32::MAX);
        let r = attach(sid, &mut d);
        inject_failures(0, 0);
        if r.is_ok() || d.attached() == 0 {
            return Err("неподтверждённый abort снял привязку");
        }
        let mut d = match d.destroy() {
            Ok(()) => return Err("разобран домен, поток которого мог остаться в SMMU"),
            Err(d) => d,
        };
        let other = fresh()?;
        let reused = !smmu::asid_used(owner, asid) || other.asid() == asid;
        if other.destroy().is_err() || reused {
            return Err("ASID удержанного домена отдан другому");
        }
        // Команды снова исполняются: abort с подтверждением, и домен разбирается.
        if detach(sid, &mut d).is_err() || d.destroy().is_err() || smmu::asid_used(owner, asid) {
            return Err("удержанный домен не разобран после подтверждения");
        }
    }
    // Сброс TLB не подтверждён: домен не разобран, его ASID занят.
    let d = fresh()?;
    let asid = d.asid();
    inject_failures(0, 1);
    let r = d.destroy();
    inject_failures(0, 0);
    let d = match r {
        Ok(()) => return Err("домен разобран без подтверждённого сброса TLB"),
        Err(d) => d,
    };
    if !smmu::asid_used(owner, asid) || d.destroy().is_err() || smmu::asid_used(owner, asid) {
        return Err("домен без подтверждённого сброса TLB: ASID отдан или не разобран");
    }
    Ok(())
}

#[inline(never)]
/// Заказанное нарушение порядка блокировок (`aid.selftest=lockrank`): старший ранг, затем
/// младший — отладочное ядро обязано паниковать в `lock::enter` (кейс матрицы `lock-rank`).
fn lock_rank_violation() {
    use crate::lock::{SpinLock, rank};
    static HIGH: SpinLock<()> = SpinLock::ranked(rank::CHANNEL, ());
    static LOW: SpinLock<()> = SpinLock::ranked(rank::NEST, ());
    kprintln!("Самопроверка lockrank: ожидается паника «порядок блокировок»");
    let high = HIGH.lock();
    let low = LOW.lock();
    drop((low, high));
    kprintln!("@aid:selftest name=lockrank result=fail reason=\"нарушение порядка не поймано\"");
}

#[inline(never)]
/// Заказанная взаимоблокировка (`aid.selftest=deadlock`): блокировка без ранга (порядок её не
/// проверяет) берётся второй раз на том же ЦП-ядре — очередь стоит, детектор `lock::wait_turn`
/// обязан паниковать через 2 с (кейс матрицы `lock-deadlock`).
fn deadlock() {
    use crate::lock::SpinLock;
    static L: SpinLock<()> = SpinLock::new(());
    kprintln!("Самопроверка deadlock: ожидается паника «очередь не продвигается»");
    let first = L.lock();
    let second = L.lock();
    drop((second, first));
    kprintln!("@aid:selftest name=deadlock result=fail reason=\"взаимоблокировка не поймана\"");
}

/// ЦП-ядро 1 держит блокировку кадров (`hold_frames`).
static HOLDING: AtomicU32 = AtomicU32::new(0);

/// Просьба `ipi::Work::Hold` на ЦП-ядре 1: взять блокировку кадров (с маской IRQ) и не отпускать
/// никогда — «стоп» паники это ЦП-ядро не примет.
pub fn hold_frames(_: u32) {
    frames::with_pools(|_| {
        HOLDING.store(1, Ordering::Release);
        loop {
            core::hint::spin_loop();
        }
    })
}

#[inline(never)]
/// Самопроверка `diagbusy` (ADR 060, кейс `deadlock-diag`): ЦП-ядро 1 держит кадры, загрузочное
/// паникует — сводка не виснет на блокировке: MEM и POOL — BUSY, ЦП-ядро 1 — `running`.
fn diag_busy() {
    kprintln!("Самопроверка diagbusy: ЦП-ядро 1 держит блокировку кадров, затем паника");
    let online = crate::percore::get(1).is_some_and(|c| c.online.load(Ordering::Acquire) != 0);
    if !online {
        kprintln!("@aid:selftest name=diagbusy result=fail reason=\"нужно второе ЦП-ядро в сети\"");
        return;
    }
    crate::ipi::post(1, crate::ipi::Work::Hold, 0);
    let deadline = arch::counter().saturating_add(arch::counter_freq());
    while HOLDING.load(Ordering::Acquire) == 0 && arch::counter() < deadline {
        core::hint::spin_loop();
    }
    if HOLDING.load(Ordering::Acquire) == 0 {
        kprintln!("@aid:selftest name=diagbusy result=fail reason=\"ЦП-ядро 1 не взяло кадры\"");
        return;
    }
    panic!("самопроверка: паника при занятых кадрах (ЦП-ядро 1)");
}

fn selftest_panic() -> ! {
    panic!("самопроверка: намеренная паника")
}

/// Блоки разных порядков: узор в первом и последнем слове каждого (настоящая память,
/// без пересечений), списание с пула, возврат, двойное освобождение, инварианты.
/// Буфер самопроверки `mem`: выровнен, чтобы сдвиги 0..7 дали все остатки по модулю 8.
#[repr(C, align(16))]
struct MemBuf([u8; MEM_BUF]);
const MEM_BUF: usize = 512;
/// Охранный байт вокруг области: копия и заполнение его не трогают.
const MEM_GUARD: u8 = 0xa5;
/// Длины сверх 0..=40: около пар `ldp/stp` (64, 128) и длинная.
const MEM_LONG: [usize; 7] = [63, 64, 65, 127, 128, 129, 300];

/// Первые `n` байт — охранные.
fn mem_guard(buf: &mut [u8; MEM_BUF], n: usize) {
    for b in buf.iter_mut().take(n) {
        *b = MEM_GUARD;
    }
}

/// Первые `n` байт совпали с `want(i)`.
fn mem_verify(buf: &[u8; MEM_BUF], n: usize, want: impl Fn(usize) -> u8) -> bool {
    buf.iter().take(n).enumerate().all(|(i, &b)| b == want(i))
}

/// Самопроверка `mem` (AID Labs, H22): memcpy и memset ядра (`arch/mem.S`) — против эталона
/// на всех сдвигах приёмника и источника (0..7: выровненный путь, побайтная голова и сборка
/// сдвигами) и длинах 0..=40 и `MEM_LONG`; байты за областью не тронуты. Копия и заполнение
/// с длиной, известной только при исполнении, — вызовы `memcpy` и `memset`.
fn mem_check() -> Result<(), &'static str> {
    let mut src = MemBuf([0; MEM_BUF]);
    let mut dst = MemBuf([0; MEM_BUF]);
    for (i, b) in src.0.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(131).wrapping_add(7);
    }
    let src = src;
    for len in (0..=40).chain(MEM_LONG) {
        // Длина — значение времени исполнения: иначе компилятор встроил бы копию сам.
        let len = core::hint::black_box(len);
        for d in 0..8 {
            let (end, window) = (d + len, d + len + 16);
            mem_guard(&mut dst.0, window);
            let c = (len as u8) ^ 0x3c;
            dst.0[d..end].fill(c);
            let set = |i: usize| if (d..end).contains(&i) { c } else { MEM_GUARD };
            if !mem_verify(&dst.0, window, set) {
                return Err("memset: байт не тот или задет соседний");
            }
            for s in 0..8 {
                mem_guard(&mut dst.0, window);
                dst.0[d..end].copy_from_slice(&src.0[s..s + len]);
                let copied = |i: usize| {
                    if (d..end).contains(&i) {
                        src.0[s + i - d]
                    } else {
                        MEM_GUARD
                    }
                };
                if !mem_verify(&dst.0, window, copied) {
                    return Err("memcpy: байт не тот или задет соседний");
                }
            }
        }
    }
    Ok(())
}

/// Ненулевой узор слева, на всей обнуляемой странице и справа.
/// У каждого из трёх кадров один владелец, адресов устройствам не давали.
fn frame_zero_check() -> Result<(), &'static str> {
    let mut block = frames::Block::alloc(2).ok_or("нет блока для проверки обнуления")?;
    let words = block.words() / 4;
    let pattern = |i: usize| !(i as u64);
    for i in 0..3 * words {
        block.write(i, pattern(i));
    }
    let bytes = words * 8;
    let step = frames::zero(block.pa() + bytes as u64);
    for i in 0..3 * words {
        let want = if (words..2 * words).contains(&i) { 0 } else { pattern(i) };
        if block.read(i) != want {
            return Err("обнуление кадра: неверное слово или задет сосед");
        }
    }
    kprintln!("@aid:frame-zero bytes={bytes} zva={step} guards=2");
    Ok(())
}

fn frames_check() -> Result<(), &'static str> {
    let pool = frames::get().kernel_pool;
    let shift = frames::get().shift;
    let words = |order: usize| ((1usize << order) << shift) / 8;
    let before = frames::free_frames();
    let pool_before = frames::pool_used(pool);
    frame_zero_check()?;
    if shift == aid_mm::Granule::K4.shift() {
        let mut oversized = mm::FrameStore::new(aid_mm::Granule::K16, mm::state().linear_offset);
        if aid_mm::TableStore::alloc_table(&mut oversized).is_some()
            || oversized.count != 0
            || frames::free_frames() != before
            || frames::pool_used(pool) != pool_before
        {
            return Err("таблица больше одного кадра изменила состояние пула");
        }
    }
    let mut got = [(0u64, 0usize); 5];
    for (slot, order) in got.iter_mut().zip([0usize, 1, 3, 5, 8]) {
        let pa = frames::alloc(order, pool).map_err(|_| "нет памяти")?;
        let va = mm::phys_to_virt(pa as usize) as *mut u64;
        // SAFETY: блок только что выдан нам и отображён линейно (RW).
        unsafe {
            va.write_volatile(pa);
            va.add(words(order) - 1).write_volatile(!pa);
        }
        *slot = (pa, order);
    }
    for &(pa, order) in &got {
        let va = mm::phys_to_virt(pa as usize) as *const u64;
        // SAFETY: блок наш до free ниже.
        let (head, tail) =
            unsafe { (va.read_volatile(), va.add(words(order) - 1).read_volatile()) };
        if head != pa || tail != !pa {
            return Err("узор испорчен — блоки пересекаются");
        }
    }
    if frames::pool_used(pool) <= pool_before {
        return Err("пул не списан");
    }
    for &(pa, order) in &got {
        frames::free(pa, order, pool).map_err(|_| "ошибка освобождения")?;
    }
    if frames::free_frames() != before {
        return Err("кадры не вернулись");
    }
    if frames::pool_used(pool) != pool_before {
        return Err("пул не вернулся к исходному значению");
    }
    if frames::free(got[0].0, got[0].1, pool).is_ok() {
        return Err("двойное освобождение не поймано");
    }
    // Аварийный путь снимка (ADR 060): блокировка кадров занята (своим же ЦП-ядром) — `Busy`
    // сразу, без ожидания и паники детектора; свободна — сведения.
    let busy = frames::with_pools(|_| frames::stats(true, crate::pool::root()).is_err());
    let free = frames::stats(true, crate::pool::root()).is_ok_and(|s| s.is_some());
    if !(busy && free) {
        return Err("try_lock кадров: занятая не отказала или свободная не взялась");
    }
    frames::check()
}

static FIRED_AT: AtomicU64 = AtomicU64::new(0);
static ORDER: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];
static ORDER_LEN: AtomicUsize = AtomicUsize::new(0);
/// Значение счётчика при каждом срабатывании (для разбора отказа самопроверки).
static ORDER_AT: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// Номер прерывания таймера своего ЦП-ядра, в котором сработал таймер: объединение
/// допуском — одинаковые номера (посторонние прерывания — сторож `wait_irq`, если хост
/// остановил ЦП-ядро дольше срока, — на это не влияют).
static ORDER_IRQ: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static PERIODIC: AtomicU32 = AtomicU32::new(0);

fn mark_fired(_: TimerId, _: u64) {
    FIRED_AT.store(arch::counter(), Ordering::Relaxed);
}

fn record(tag: u32) {
    let i = ORDER_LEN.fetch_add(1, Ordering::Relaxed);
    if let Some(slot) = ORDER.get(i) {
        slot.store(tag, Ordering::Relaxed);
    }
    if let Some(at) = ORDER_AT.get(i) {
        at.store(arch::counter(), Ordering::Relaxed);
    }
    if let Some(n) = ORDER_IRQ.get(i) {
        n.store(timer::irqs_here(), Ordering::Relaxed);
    }
}

fn first(_: TimerId, _: u64) {
    record(1);
}

fn second(_: TimerId, _: u64) {
    record(2);
}

fn third(_: TimerId, _: u64) {
    record(3);
}

fn periodic(id: TimerId, _: u64) {
    if PERIODIC.fetch_add(1, Ordering::Relaxed) + 1 == 3 {
        timer::cancel(id);
    }
}

fn wake(_: TimerId, _: u64) {}

/// Как в простое планировщика, проверка и WFI выполняются с маской IRQ.
/// Иначе ответ мог быть обработан между проверкой и засыпанием.
fn wait_irq(ms: u64, done: impl Fn() -> bool) -> bool {
    let freq = arch::counter_freq().max(1);
    let limit = arch::counter() + freq * ms / 1000;
    arch::irq_disable();
    let Some(guard) = timer::add(ms * 1_000_000, 0, 0, wake) else {
        return false;
    };
    while !done() && arch::counter() < limit {
        arch::wfi();
        arch::irq_enable();
        arch::irq_disable();
    }
    timer::cancel(guard);
    done()
}

/// Одиночный таймер через 1 мс через GIC: опоздание обработчика в мкс.
fn irq_check() -> Result<u64, &'static str> {
    let c = timer::clock();
    FIRED_AT.store(0, Ordering::Relaxed);
    let deadline = arch::counter() + c.ticks(1_000_000);
    timer::add(1_000_000, 0, 0, mark_fired).ok_or("очередь таймеров заполнена")?;
    if !wait_irq(2000, || FIRED_AT.load(Ordering::Relaxed) != 0) {
        return Err("прерывание таймера не пришло за 2 с");
    }
    Ok(c.ns(FIRED_AT.load(Ordering::Relaxed).saturating_sub(deadline)) / 1000)
}

/// Очередь таймеров: объединение по допуску, порядок, отсутствие тика, периодический таймер.
/// Возвращает (прерываний на три таймера, прерываний за 10 мс простоя).
fn timers_check() -> Result<(u64, u64), &'static str> {
    ORDER_LEN.store(0, Ordering::Relaxed);
    PERIODIC.store(0, Ordering::Relaxed);
    let all0 = timer::irqs();
    // Сроки — от одного снимка счётчика: пауза хоста между вызовами (TCG на загруженной
    // машине) не должна разводить пару, которую обязан объединить допуск.
    let c = timer::clock();
    let base = arch::counter();
    let add = |after_ns: u64, slack_ns: u64, callback: timer::Callback| {
        let at = base + c.ticks(after_ns);
        timer::add_at(timer::Class::Kernel, at, c.ticks(slack_ns), 0, callback, 0)
            .ok_or("очередь заполнена")
    };
    // Первый может ждать до 3 мс, второй обязывает к 2,5 мс — они придут одним прерыванием.
    add(2_000_000, 1_000_000, first)?;
    add(2_500_000, 0, second)?;
    add(6_000_000, 0, third)?;
    if !wait_irq(2000, || ORDER_LEN.load(Ordering::Relaxed) >= 3) {
        return Err("не все таймеры сработали за 2 с");
    }
    let order: [u32; 3] = core::array::from_fn(|i| ORDER[i].load(Ordering::Relaxed));
    if order != [1, 2, 3] {
        return Err("нарушен порядок срабатывания");
    }
    // Прерываний, в которых сработали таймеры теста: первые два — одним (допуск).
    let n: [u64; 3] = core::array::from_fn(|i| ORDER_IRQ[i].load(Ordering::Relaxed));
    let irqs = if n[2] == n[1] { 1 } else { 2 };
    if n[0] != n[1] {
        let us = |i: usize| c.ns(ORDER_AT[i].load(Ordering::Relaxed).saturating_sub(base)) / 1000;
        kprintln!(
            "Самопроверка timers: прерывания {}, {}, {} (всех ЦП-ядер за время — {}), срабатывания через {}, {}, {} мкс",
            n[0],
            n[1],
            n[2],
            timer::irqs() - all0,
            us(0),
            us(1),
            us(2)
        );
        return Err("допуск не объединил срабатывания");
    }
    if timer::pending() != 0 || timer::armed() {
        return Err("очередь пуста, а аппаратный таймер взведён");
    }
    // Проверяем CVAL при закрытых IRQ. Слишком далёкий срок не
    // должен выглядеть уже истёкшим при знаковом сравнении в таймере.
    for delta in [1u64 << 55, 1 << 56, 1 << 62, 1 << 63, u64::MAX] {
        let deadline = arch::counter().saturating_add(delta);
        let far = timer::add_at(timer::Class::Kernel, deadline, 0, 0, wake, 0)
            .ok_or("нет места для дальнего срока")?;
        let future = timer::armed() && !arch::timer_due();
        if !timer::cancel(far) || !future || timer::armed() {
            kprintln!("@aid:timer-early delta={delta}");
            return Err("дальний срок вызвал немедленное прерывание таймера");
        }
    }
    // Без тика: 10 мс с разрешёнными IRQ — ни одного прерывания таймера.
    let idle0 = timer::irqs_here();
    let freq = arch::counter_freq().max(1);
    let until = arch::counter() + freq / 100;
    arch::irq_enable();
    while arch::counter() < until {
        core::hint::spin_loop();
    }
    arch::irq_disable();
    let idle = timer::irqs_here() - idle0;
    if idle != 0 {
        return Err("прерывания таймера без таймеров — это тик");
    }
    timer::add(1_000_000, 0, 1_000_000, periodic).ok_or("очередь заполнена")?;
    if !wait_irq(2000, || PERIODIC.load(Ordering::Relaxed) >= 3) || timer::pending() != 0 {
        return Err("периодический таймер не отработал трижды и не отменился");
    }
    crate::thread::selftest_blocked()?;
    crate::schedctx::selftest()?;
    Ok((irqs, idle))
}

/// Ping всем ЦП-ядрам в сети, Pong назад: почтовые ящики, SGI, обработчики на каждом
/// ЦП-ядре. Возвращает (число собеседников, время до последнего ответа в мкс).
fn smp_check() -> Result<(usize, u64), &'static str> {
    let me = percore::current_index().ok_or("номер ЦП-ядра не задан")?;
    let online = |i: usize| percore::get(i).is_some_and(|c| c.online.load(Ordering::Acquire) != 0);
    let peers: usize = (0..MAX_CORES).filter(|&i| i != me && online(i)).count();
    let before = ipi::pongs();
    let start = arch::counter();
    for i in (0..MAX_CORES).filter(|&i| i != me && online(i)) {
        ipi::send(
            i,
            Message::Ping {
                from: me as u16,
                seq: i as u32,
            },
        )?;
    }
    if !wait_irq(5000, || ipi::pongs() - before >= peers as u64) {
        return Err("не все ЦП-ядра ответили за 5 с");
    }
    Ok((peers, timer::clock().ns(arch::counter() - start) / 1000))
}
