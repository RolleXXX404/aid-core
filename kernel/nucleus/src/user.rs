// SPDX-License-Identifier: Apache-2.0
//! Пространство пользователя (вехи M2.1–M2.4): загрузка ELF в адресное пространство
//! EL0, процессы из загрузочного пакета (init и `PROCESS_SPAWN`), системные вызовы через
//! capabilities, потоки, IPC.

use core::sync::atomic::{AtomicU64, Ordering};

use aid_abi::ipc::MsgInfo;
use aid_abi::{
    ABI_VERSION, DEBUG_WRITE_MAX, Error, SPAWN_CAPS_MAX, StartInfo, features, spawn_fault, sys,
    thread_state,
};
use aid_bootpkg::{Kind, Package};
use aid_cap::{Cap, CapError, Granted, Handle, ObjKind, ObjRef, Objects, Rights};
use aid_elf::{PF_W, PF_X, Program};
use aid_mm::physmap::{align_down, align_up};
use aid_mm::{Attrs, Mapper};

use crate::arch::exception::Vector;
use crate::arch::{self, TrapFrame};
use crate::cap::{self, AUDIT, OBJECTS};
use crate::console::{Escaped, Quoted};
use crate::ipc::{self, Flow};
use crate::mm::{self, FrameStore};
use crate::pool::Kind as Quota;
use crate::port::{self, Target};
use crate::racy::InitCell;
use crate::thread::{self, State};
use crate::{
    frames, kprintln, nest, notify, percore, process, sched, schedctx, smp, timer, waitaddr,
};

/// Загрузочный пакет: его принёс загрузчик, ядро проверило при запуске init.
static PKG: InitCell<Package<'static>> = InitCell::new();

fn package() -> Option<&'static Package<'static>> {
    PKG.get()
}

/// Пакет в памяти `[start, end)`, оставленной загрузчиком.
fn open_package(initrd: Option<(u64, u64)>) -> Result<Package<'static>, &'static str> {
    let (start, end) = initrd.ok_or("нет загрузочного пакета (в QEMU — -initrd)")?;
    // Границы — из DT (недоверенного): пакет обязан лежать в ОЗУ, иначе линейного
    // отображения под ним нет.
    let inside =
        aid_mm::Range::new(start, end - start).is_some_and(|r| mm::state().ram.contains(r));
    if !inside {
        return Err("загрузочный пакет вне ОЗУ");
    }
    let len = usize::try_from(end - start).map_err(|_| "пакет слишком велик")?;
    // SAFETY: диапазон — ОЗУ, исключённое из аллокатора кадров (mm::switch), отображён
    // линейно; ядро его не пишет и не освобождает — срез живёт всё время работы.
    let bytes =
        unsafe { core::slice::from_raw_parts(mm::phys_to_virt(start as usize) as *const u8, len) };
    Package::parse(bytes).map_err(|e| e.describe())
}

/// База образа программы (ASLR пространства пользователя — позже).
const IMAGE_BASE: u64 = 0x40_0000;
/// Вершина стека: ниже 2^47 — годится и для VA 47 бит (16K), и для 48 бит (4K).
const STACK_TOP: u64 = 0x7fff_fff0_0000;
const STACK_BYTES: u64 = 64 << 10;

/// Общие права начальных capabilities корневой задачи (10.7): init раздаёт их дальше.
const ROOT_RIGHTS: Rights = Rights::DUPLICATE
    .union(Rights::TRANSFER)
    .union(Rights::INSPECT);
/// Права capability нового отзывателя.
const REVOKER_RIGHTS: Rights = ROOT_RIGHTS.union(Rights::MANAGE);
/// Права capability новой точки входа: получать, посылать, раздавать.
const ENDPOINT_RIGHTS: Rights = ROOT_RIGHTS
    .union(Rights::READ)
    .union(Rights::WRITE)
    .union(Rights::MANAGE);
/// Права capability нового уведомления.
const NOTIFY_RIGHTS: Rights = ROOT_RIGHTS.union(Rights::SIGNAL).union(Rights::WAIT);
/// Права объекта памяти, нужные для адреса DMA: отображение в устройство на чтение и запись.
/// `DMA_ADDR`: закрепляет объект по праву `Dma` (доверенный DMA, 12.5 — драйвер в TCB), поэтому
/// `MANAGE` на объекте не нужно — супервизор отдаёт драйверу память очередей без него.
const DMA_RIGHTS: Rights = Rights::MAP.union(Rights::READ).union(Rights::WRITE);
/// Закрепить объект памяти кольцом или доменом DMA (AUD-07): страницы отдаются ядру или
/// устройству, возврат памяти и уменьшение объекта больше невозможны — распоряжение объектом.
const PIN_RIGHTS: Rights = Rights::READ.union(Rights::WRITE).union(Rights::MANAGE);
/// Права capability нового объекта памяти: W и X проверяются у каждого отображения; MANAGE —
/// вернуть память и сменить размер (`MEMOBJ_DECOMMIT`, `MEMOBJ_COMMIT`, `MEMOBJ_RESIZE`).
const MEMOBJ_RIGHTS: Rights = ROOT_RIGHTS
    .union(Rights::READ)
    .union(Rights::WRITE)
    .union(Rights::EXECUTE)
    .union(Rights::MAP)
    .union(Rights::MANAGE);
/// Права capability пула: тратить (`pool::ALLOC` = WRITE), вырезать дочерние и привязывать
/// давление (`pool::CHILD` = MANAGE), сведения (INSPECT в `ROOT_RIGHTS`).
/// Права пула: выделять, вырезать дочерние, сведения, а с ADR 062 — завершить поддерево
/// (`PROCESS_TERMINATE`; программе init отдаёт её пул без TERMINATE).
const POOL_RIGHTS: Rights = ROOT_RIGHTS
    .union(Rights::WRITE)
    .union(Rights::MANAGE)
    .union(Rights::TERMINATE);
/// Права capability конца канала.
const CHANNEL_RIGHTS: Rights = ROOT_RIGHTS
    .union(Rights::READ)
    .union(Rights::WRITE)
    .union(Rights::WAIT);
/// Права capability таймера.
const TIMER_RIGHTS: Rights = ROOT_RIGHTS.union(Rights::MANAGE);
/// Права capability кольца: входить в него — WRITE.
const RING_RIGHTS: Rights = ROOT_RIGHTS.union(Rights::READ).union(Rights::WRITE);
/// Права capability нового потока и процесса init на себя.
const THREAD_RIGHTS: Rights = ROOT_RIGHTS.union(Rights::MANAGE).union(Rights::TERMINATE);
/// Права домена DMA. MAP управляет картой, MANAGE и WAIT — разными целями отказов.
const DMA_DOMAIN_RIGHTS: Rights = ROOT_RIGHTS.union(Rights::MAP).union(Rights::MANAGE).union(Rights::WAIT);
/// Права capability порта: ждать пакеты, класть свои, привязывать источники.
const PORT_RIGHTS: Rights = ROOT_RIGHTS
    .union(Rights::WAIT)
    .union(Rights::SIGNAL)
    .union(Rights::MANAGE);

/// init: номер процесса и что делать после его завершения.
struct Init {
    pid: u32,
    exit: fn(i64) -> !,
}

static INIT: InitCell<Init> = InitCell::new();

fn init() -> Option<&'static Init> {
    INIT.get()
}

fn store() -> FrameStore {
    let mm = mm::state();
    FrameStore::new(mm.granule, mm.linear_offset)
}

/// VA ядра (линейное отображение) для байта пользователя по `va`; `need_user` —
/// требовать доступ EL0 (данные системного вызова), иначе — для загрузчика.
fn kernel_ptr(mapper: &Mapper, va: u64, need_user: bool) -> Option<*mut u8> {
    let (pa, attrs) = mapper.translate(&store(), va)?;
    if need_user && !attrs.user {
        return None;
    }
    Some(mm::phys_to_virt(pa as usize) as *mut u8)
}

/// Записать байты в память пользователя (загрузчик; права EL0 не проверяются).
fn copy_in(mapper: &Mapper, va: u64, bytes: &[u8]) -> Result<(), &'static str> {
    let g = mm::state().granule.size();
    let mut done = 0usize;
    while done < bytes.len() {
        let cur = va + done as u64;
        let chunk = ((g - cur % g) as usize).min(bytes.len() - done);
        let dst = kernel_ptr(mapper, cur, false).ok_or("страница образа не отображена")?;
        // SAFETY: кадр принадлежит этому адресному пространству и отображён линейно;
        // кусок не пересекает границу страницы.
        unsafe { core::ptr::copy_nonoverlapping(bytes[done..].as_ptr(), dst, chunk) };
        done += chunk;
    }
    Ok(())
}

/// Отобразить нулевые страницы `[start, end)`; число новых кадров копится в `pages`. Кадры
/// страниц и таблиц — с пула процесса (`s.pool`, ADR 057).
fn map_zeroed(
    mapper: &Mapper,
    s: &mut FrameStore,
    pages: &mut u64,
    start: u64,
    end: u64,
    attrs: Attrs,
) -> Result<(), &'static str> {
    let g = mm::state().granule.size();
    let pool = s.pool;
    let mut va = start;
    while va < end {
        let pa = frames::alloc(0, pool).map_err(|_| "нет памяти под страницу")?;
        // SAFETY: кадр только что выдан и отображён линейно.
        unsafe { core::ptr::write_bytes(mm::phys_to_virt(pa as usize) as *mut u8, 0, g as usize) };
        if mapper.map(s, va, pa, g, attrs).is_err() {
            let _ = frames::free(pa, 0, pool);
            return Err("ошибка таблиц пользователя");
        }
        *pages += 1;
        va += g;
    }
    Ok(())
}

/// Загрузить проверенную программу в новое адресное пространство: дерево, точка входа
/// и число занятых кадров (страницы и таблицы — с пула `pool`). При сбое всё занятое
/// возвращается.
fn load(prog: &Program<'_>, pool: u16) -> Result<(Mapper, u64, u64), &'static str> {
    // Образ — ниже окна отображений программы (`vm::MAP_BASE`): адреса сегментов из ELF
    // недоверенные, `IMAGE_BASE + vaddr` не должен ни переполниться, ни залезть в окно (MDI-08).
    let (_, hi) = prog.span();
    if IMAGE_BASE.checked_add(hi).is_none_or(|end| end > aid_abi::vm::MAP_BASE) {
        return Err("образ программы вне её окна адресов");
    }
    let mm = mm::state();
    let mut s = FrameStore::user(mm.granule, mm.linear_offset, pool);
    let mapper =
        Mapper::new(&mut s, mm.granule, mm.va_bits).map_err(|_| "нет памяти под таблицы")?;
    let mut pages = 0u64;
    match fill(prog, &mapper, &mut s, &mut pages) {
        Ok(entry) => Ok((mapper, entry, pages + s.count as u64)),
        Err(why) => {
            process::destroy_tree(mapper.root, pool);
            Err(why)
        }
    }
}

fn fill(
    prog: &Program<'_>,
    mapper: &Mapper,
    s: &mut FrameStore,
    pages: &mut u64,
) -> Result<u64, &'static str> {
    let mapper = *mapper;
    let g = mm::state().granule.size();
    for seg in prog.segments() {
        let attrs = match (seg.flags & PF_W != 0, seg.flags & PF_X != 0) {
            (true, _) => Attrs::USER_DATA,
            (false, true) => Attrs::USER_TEXT,
            (false, false) => Attrs::USER_RODATA,
        };
        let (start, end) = (
            align_down(IMAGE_BASE + seg.vaddr, g),
            align_up(IMAGE_BASE + seg.end(), g),
        );
        map_zeroed(&mapper, s, pages, start, end, attrs)?;
        copy_in(&mapper, IMAGE_BASE + seg.vaddr, prog.file_bytes(seg))?;
        if attrs.exec {
            let mut va = start;
            while va < end {
                if let Some(p) = kernel_ptr(&mapper, va, false) {
                    arch::sync_icache(p as usize, p as usize + g as usize);
                }
                va += g;
            }
        }
    }
    for (offset, addend) in prog.relocations() {
        copy_in(
            &mapper,
            IMAGE_BASE + offset,
            // RELATIVE — по модулю 2⁶⁴: это лишь данные программы (MDI-08).
            &IMAGE_BASE.wrapping_add(addend).to_le_bytes(),
        )?;
    }
    map_zeroed(
        &mapper,
        s,
        pages,
        STACK_TOP - STACK_BYTES,
        STACK_TOP,
        Attrs::USER_DATA,
    )?;
    // Точка входа — внутри исполняемого сегмента (`Program::parse`), образ — ниже `MAP_BASE`.
    Ok(IMAGE_BASE + prog.entry)
}

/// Проверить загрузочный пакет, загрузить из него init и отдать ЦП-ядро планировщику;
/// по завершении init — `exit(код)`.
pub fn run_init(initrd: Option<(u64, u64)>, exit: fn(i64) -> !) -> ! {
    let pkg = match open_package(initrd) {
        Ok(p) => p,
        Err(why) => {
            kprintln!("загрузочный пакет: {why}");
            exit(-1);
        }
    };
    if PKG.set(pkg).is_err() {
        kprintln!("загрузочный пакет: init уже запускали");
        exit(-1);
    }
    let bytes = initrd.map_or(0, |(s, e)| e - s);
    kprintln!(
        "Загрузочный пакет: записей {}, {} КиБ",
        pkg.len(),
        bytes.div_ceil(1024)
    );
    kprintln!("@aid:bootpkg entries={} bytes={bytes}", pkg.len());
    let Some(elf) = pkg.find("init").filter(|e| e.kind == Kind::Program) else {
        kprintln!("в загрузочном пакете нет программы init");
        exit(-1);
    };
    let prog = match Program::parse(elf.data) {
        Ok(p) => p,
        Err(e) => {
            kprintln!("init отвергнут загрузчиком: {}", e.describe());
            exit(-2);
        }
    };
    // Корневой пул программ (ADR 057): init и всё, что он запустит, — с его денег и квот.
    let root = match crate::pool::init_root() {
        Ok(r) => r,
        Err(e) => {
            kprintln!("init: корневой пул не создан: {}", e.name());
            exit(-4);
        }
    };
    let (mapper, entry, pages) = match load(&prog, root) {
        Ok(v) => v,
        Err(why) => {
            kprintln!("init не загружен: {why}");
            exit(-3);
        }
    };
    let Some(pid) =
        process::asid_alloc().and_then(|asid| process::create(mapper.root, asid, root).ok())
    else {
        kprintln!("init: нет слота процесса");
        exit(-4);
    };
    process::add_pages(pid, pages);
    process::set_name(pid, "init");
    // Стартовое сообщение — на вершине стека, SP — под ним (выровнен на 16).
    let info_va = STACK_TOP - align_up(StartInfo::BYTES as u64, 16);
    let start = thread::Start {
        entry,
        sp: info_va,
        arg: info_va,
    };
    // Ссылка главного потока — его capability в стартовом сообщении.
    let Some(tid) = thread::alloc(pid, 1, start) else {
        kprintln!("init: нет слота потока");
        exit(-4);
    };
    let info = match grant_initial(pid, tid) {
        Ok(info) => info,
        Err(e) => {
            kprintln!("init: начальные capabilities не выданы: {}", e.name());
            exit(-4);
        }
    };
    if let Err(why) = copy_in(&mapper, info_va, &info.to_bytes()) {
        kprintln!("init: стартовое сообщение не записано: {why}");
        exit(-3);
    }
    let (lo, hi) = prog.span();
    kprintln!(
        "init: {} байт ELF, образ {:#x}..{:#x}, вход {entry:#x}, стек {:#x}; capabilities: {}; главный поток {tid}",
        elf.data.len(),
        IMAGE_BASE + lo,
        IMAGE_BASE + hi,
        STACK_TOP,
        info.count
    );
    kprintln!(
        "@aid:init start elf_bytes={} entry={entry:#x} segments={} relocs={} caps={}",
        elf.data.len(),
        prog.segments().count(),
        prog.relocations().count(),
        info.count
    );
    if INIT.set(Init { pid, exit }).is_err() {
        kprintln!("init: уже запущен");
        exit(-4);
    }
    crate::summary::note_stage("init-start", arch::counter());
    // Сторож пользовательской среды (ADR 060) — с запуска init, в режиме службы.
    crate::watchdog::arm();
    if !sched::start(tid) {
        kprintln!("init: главный поток не запущен");
        exit(-4);
    }
    crate::watchdog::end_boot();
    sched::idle()
}

/// Биты возможностей ядра (`SYSTEM_INFO`, раздел SYS снимка).
pub fn features() -> u64 {
    features::HANDLES
        | features::THREADS
        | features::SCHEDCTX
        | features::IPC
        | features::WAIT_ADDR
        | features::SPAWN
        | features::EXCEPTIONS
        | features::VM
        | features::LAUNCH
        | features::CHANNELS
        | features::EVENTS
        | features::DEVICES
        | features::RINGS
        | features::RING_MULTISHOT
        | features::SLEEP
        | features::RING_DRAIN
        | features::RING_FIXED
        | features::RING_DEADLINE
        | features::RING_POLL
        | features::RING_WAITING
        | features::RING_CHAIN
        | features::DMA_DOMAIN
        | features::MSI
        | features::PCI_BUS
        | features::IPC_CAPS
        | features::PORTS
        | features::SYSTEM
        | features::TRACE
        | features::CONSOLE
        | features::POOLS
        | features::CONSOLE_GUARD
        | features::DIAG
        | features::KLOG
        | features::WATCHDOG
        | features::HANDLE_LIST
        | features::SEAL
        | features::TERMINATE
        | features::CONSOLE_REDRAW
        | features::CHANNEL_WRITABLE
        | features::CONSOLE_QUIET
        | features::BOOTPKG_LIST
        | features::PAGER
        | features::FRAMEBUFFER
        | features::PCI_BAR64
        | features::PCI_ROOT_PORTS
        | features::IRQ_VECTORS
        | features::PCI_TREE
        | features::IRQ_DELIVERIES
        | features::DMA_WATCH
        | features::THREAD_POINTER
        | features::PROCESS_IDENTITY
        | features::THREAD_UCB
        | features::IPC_EXTENDED
        | features::IRQ_VECTOR_ROUTE
        | features::PAGER_EVICT
}

/// Отказов `DEBUG_WRITE` по бюджету журнала (ADR 059).
pub fn log_refused() -> u64 {
    LOG_REFUSED.load(Ordering::Relaxed)
}

/// Строка параметров ядра — в буфер программы (`SYSTEM_ARGS`).
fn system_args(pid: u32, ptr: u64, len: u64) -> Result<[u64; 4], Error> {
    let args = crate::bootargs::cmdline().as_bytes();
    let need = args.len() as u64;
    // Пустой буфер — вопрос о длине.
    if len == 0 {
        return Ok([need, 0, 0, 0]);
    }
    if len < need {
        return Err(Error::BufferTooSmall);
    }
    write_user(pid, ptr, args)?;
    Ok([need, 0, 0, 0])
}

/// Питание системы (`POWER`): выключение — обычный конец работы ядра (`panic::finish`,
/// журнал на томе загрузки сохраняется), перезагрузка — `panic::reboot`.
fn power(pid: u32, h: u64, op: u64) -> Result<[u64; 4], Error> {
    lookup(pid, h, ObjKind::Power, Rights::MANAGE)?;
    match op {
        aid_abi::power::OFF => crate::panic::power(false, pid),
        aid_abi::power::REBOOT => crate::panic::power(true, pid),
        _ => Err(Error::InvalidArgs),
    }
}

/// Вывод драйвера консоли (`CONSOLE_WRITE`, ADR 054): только в UART консоли и только по его
/// `Mmio` с WRITE; байты копируются из памяти программы один раз. x1 ← передано, x2 ← печатей
/// ядра в порт с прошлого куска (ADR 062), x3 ← байт, вставленных защитой строк журнала
/// (ADR 059). Флаги — x3: `console::QUIET` (кусок — только если ядро не печатало); пустой кусок —
/// проба (только x2).
fn console_write(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    use aid_abi::console::{QUIET, WRITE_MAX};
    let mmio = lookup(pid, a[0], ObjKind::Mmio, Rights::WRITE)?;
    let e = crate::dev::info(mmio.obj.id).ok_or(Error::NotFound)?;
    if e.dev.kind != aid_abi::device::UART_PL011 {
        return Err(Error::NotSupported);
    }
    let len = usize::try_from(a[2]).ok().filter(|&l| l <= WRITE_MAX).ok_or(Error::InvalidArgs)?;
    if a[3] & !QUIET != 0 {
        return Err(Error::InvalidArgs);
    }
    let mut buf = [0u8; WRITE_MAX];
    read_user(pid, a[1], &mut buf[..len])?;
    if len != 0 && crate::console::uart_busy() {
        return Err(Error::WouldBlock);
    }
    let (sent, added, lines) = crate::console::el0_write(&buf[..len], a[3] & QUIET != 0);
    Ok([sent as u64, u64::from(lines), added as u64, 0])
}

/// Буферы трассировки (`TRACE_INFO`, ADR 053): новый дескриптор объекта буфера — только для
/// чтения и отображения (WRITE нет: отобразить на запись нельзя), ЦП-ядер, записей в кольце.
fn trace_info(pid: u32, h: u64) -> Result<[u64; 4], Error> {
    lookup(pid, h, ObjKind::Trace, Rights::READ)?;
    let (id, cores, records) = crate::trace::info()?;
    crate::vm::retain(id);
    let rights = ROOT_RIGHTS.union(Rights::READ).union(Rights::MAP);
    let [handle, ..] = grant_new(pid, ObjKind::MemObj, Some(id), rights)?;
    Ok([handle, cores, records, 0])
}

/// Начальные capabilities корневой задачи: журнал, часы, топология, сам процесс, его
/// главный поток, право распоряжаться процессорным временем, загрузочный пакет, устройства,
/// DMA, питание, трассировка и корневой пул программ (`Power`, `Trace` и корневой пул — только
/// у init; дальше — тому, кому init их отдаст, а программам — дочерние пулы).
fn grant_initial(pid: u32, tid: u32) -> Result<StartInfo, Error> {
    let p = process::get(pid).ok_or(Error::Internal)?;
    let mut cs = p.cspace.lock();
    let mut info = StartInfo::default();
    for (kind, id, rights) in [
        // Журнал: WRITE — всем, READ (`LOG_READ`, ADR 060) — только init и его администратору.
        (ObjKind::Log, 0, ROOT_RIGHTS.union(Rights::WRITE).union(Rights::READ)),
        (ObjKind::Clock, 0, ROOT_RIGHTS.union(Rights::READ)),
        (ObjKind::Topology, 0, ROOT_RIGHTS.union(Rights::READ)),
        (ObjKind::Process, pid, THREAD_RIGHTS),
        (ObjKind::SchedControl, 0, ROOT_RIGHTS.union(Rights::MANAGE)),
        (ObjKind::Thread, tid, THREAD_RIGHTS),
        (ObjKind::BootPackage, 0, ROOT_RIGHTS.union(Rights::READ)),
        (ObjKind::Devices, 0, ROOT_RIGHTS.union(Rights::MANAGE)),
        (ObjKind::Dma, 0, ROOT_RIGHTS.union(Rights::MANAGE)),
        (ObjKind::Power, 0, ROOT_RIGHTS.union(Rights::MANAGE)),
        (ObjKind::Trace, 0, ROOT_RIGHTS.union(Rights::READ).union(Rights::MANAGE)),
        (ObjKind::Pool, u32::from(crate::pool::root()), POOL_RIGHTS),
        // Диагностика (ADR 060): READ, и INSPECT — из `ROOT_RIGHTS`.
        (ObjKind::Diag, 0, ROOT_RIGHTS.union(Rights::READ)),
    ] {
        let obj = ObjRef { kind, id };
        let h = cs.insert(Cap::new(obj, rights)).map_err(cap::to_abi)?;
        // Ссылку главного потока уже учёл thread::alloc.
        if kind != ObjKind::Thread {
            OBJECTS.lock().retain(obj);
        }
        if !info.push(kind.code(), h.0) {
            return Err(Error::Internal);
        }
    }
    Ok(info)
}

/// Отложенная работа — в точке без блокировок, после каждого входа в ядро и в простое:
/// освобождения, которые нельзя было сделать под блокировками CSpace и таблицы
/// объектов, и процессы без последней capability.
///
/// Проверка — встроенная (одно слово, `cap::work_pending`), разбор — отдельной функцией: после
/// каждой операции кольца и каждого вызова работы обычно нет (AID Labs, H9 и H14).
#[inline(always)]
pub fn deferred_work() {
    if cap::work_pending() {
        deferred_slow();
    }
}

/// Разбор: отметка снимается до него — поставленное позже разберёт следующий; разбираются все
/// виды работы, даже если отметку снял другой ЦП-ядро (он разбирает параллельно).
#[inline(never)]
fn deferred_slow() {
    cap::take_pending();
    cap::drain_deferred();
    run_teardowns();
    process::reap();
    crate::vm::reap();
    crate::pool::fire_pending();
}

/// Отложенный разбор доменов DMA и векторов прерываний (MDI-12) — без блокировок.
pub fn run_teardowns() {
    cap::TEARDOWN_ACTIVE.fetch_add(1, Ordering::SeqCst);
    ipc::reap_payloads();
    if cap::take_teardown() {
        crate::dma::teardown();
        crate::dev::teardown_irqs();
    }
    cap::TEARDOWN_ACTIVE.fetch_sub(1, Ordering::SeqCst);
}

/// Довести отложенный разбор до конца — и тот, что идёт сейчас на другом ЦП-ядре: перед
/// событием о завершении процесса, итогами init и взятием устройства (иначе ложный `BUSY`).
/// Ожидание ограничено: при неисполняющей SMMU разбор долог, взятие тогда просто откажет.
pub fn settle_teardowns() {
    run_teardowns();
    let deadline = arch::counter().saturating_add(2 * arch::counter_freq());
    while cap::TEARDOWN_ACTIVE.load(Ordering::SeqCst) != 0 && arch::counter() < deadline {
        core::hint::spin_loop();
    }
}

/// Текущий поток и его процесс.
fn current() -> Option<(u32, u32)> {
    let tid = sched::current()?;
    let pid = thread::get(tid)?.process.load(Ordering::Relaxed);
    Some((tid, pid))
}

/// Быстрый путь IPC (6.4), до общего разбора исключения: `IPC_CALL` и `IPC_REPLY_RECV` в
/// общем случае. `None` — обычный путь. Отложенная работа ждёт — тоже обычный путь: он
/// её и разберёт.
#[inline(always)]
pub fn fast_syscall(frame: *mut TrapFrame) -> Option<*mut TrapFrame> {
    // SAFETY: кадр текущего потока этого ЦП-ядра; поток в ядре, других ссылок на кадр нет.
    let f = unsafe { &*frame };
    if (f.esr >> 26) & 0x3f != 0x15 || cap::work_pending() {
        return None;
    }
    let nr = aid_abi::ipc::syscall_nr(f.x[8]);
    if nr != sys::IPC_CALL && nr != sys::IPC_REPLY_RECV {
        return None;
    }
    let here = percore::here()?;
    let next = if nr == sys::IPC_CALL {
        ipc::fast_call(here, f)
    } else {
        ipc::fast_reply_recv(here, f)
    };
    // Прямые переключения считает сам планировщик (`ipc_fast`), здесь — отказы.
    if next.is_none()
        && let Some(c) = percore::get(here.index())
    {
        percore::bump(&c.ipc_slow);
    }
    next
}

/// Синхронное исключение из EL0: системный вызов, ловушка FP/SIMD или отказ.
pub fn on_sync(frame: *mut TrapFrame) {
    // SAFETY: кадр текущего потока этого ЦП-ядра; поток в ядре, других ссылок на кадр
    // нет. Копия снимается сразу: дальше поток может завершиться.
    let (esr, elr, far, nr, args) = unsafe {
        let f = &*frame;
        (
            f.esr,
            f.elr,
            f.far,
            f.x[8],
            [
                f.x[0], f.x[1], f.x[2], f.x[3], f.x[4], f.x[5], f.x[6], f.x[7],
            ],
        )
    };
    let ec = (esr >> 26) & 0x3f;
    match ec {
        0x15 => syscall(frame, nr, args),
        0x07 if sched::fp_trap() => {}
        0x20 | 0x24 if page_fault(esr, ec, far) => {}
        _ => fault(frame, ec, elr, far),
    }
}

/// Отказ трансляции в EL0 (инструкции — EC 0x20, данных — 0x24): страница региона
/// появляется при первом обращении. `true` — обработан, поток повторит инструкцию.
fn page_fault(esr: u64, ec: u64, far: u64) -> bool {
    let fsc = esr & 0x3f;
    // У Paged также первая запись в страницу, установленную для чтения.
    let write = ec == 0x24 && esr & (1 << 6) != 0;
    // В регионах программ только страницы L3, без блоков.
    let permission = write && fsc == 0x0f;
    if !(permission || (0x04..=0x07).contains(&fsc)) || esr & (1 << 10) != 0 {
        return false;
    }
    let Some((tid, pid)) = current() else {
        return false;
    };
    let handled = crate::vm::fault(tid, pid, far, write, ec == 0x20, permission);
    crate::trace::trace!(vm::fault { pid, far, write, handled });
    handled
}

/// FIQ или оставшиеся исключения AArch32 из EL0 — процесс завершается.
pub fn on_async(frame: *mut TrapFrame, vector: Vector) {
    // SAFETY: как в on_sync.
    let (elr, esr) = unsafe { ((*frame).elr, (*frame).esr) };
    kprintln!(
        "EL0: {} ({}), ELR {elr:#x}, ESR {esr:#x}",
        vector.class(),
        vector.source()
    );
    fault(frame, (esr >> 26) & 0x3f, elr, 0);
}

/// Исключение потока: сообщение обработчику (раздел 8.4); без обработчика процесс
/// завершается с кодом −11.
fn fault(frame: *mut TrapFrame, ec: u64, elr: u64, far: u64) {
    let Some((tid, pid)) = current() else {
        panic!("исключение из EL0 без текущего потока");
    };
    // SAFETY: кадр текущего потока этого ЦП-ядра; поток в ядре.
    let regs = unsafe {
        let f = &*frame;
        crate::excmsg::Regs {
            esr: f.esr,
            elr: f.elr,
            far: f.far,
            sp: f.sp_el0,
        }
    };
    if crate::excmsg::deliver(tid, pid, regs, ec) {
        kprintln!("@aid:exception-msg thread={tid} pid={pid} ec={ec:#x} elr={elr:#x}");
        return;
    }
    kprintln!(
        "поток {tid} процесса {pid}: исключение в EL0 — {} (EC {ec:#04x}), ELR {elr:#x}, FAR {far:#x}; процесс завершён",
        arch::exception::ec_name(ec)
    );
    let (name, n) = process::name(pid);
    let name = core::str::from_utf8(&name[..n]).unwrap_or("?");
    kprintln!(
        "@aid:user-fault name={name} pid={pid} thread={tid} ec={ec:#x} elr={elr:#x} far={far:#x}"
    );
    process::kill(pid, -11);
}

/// Процесс завершился (последний поток ушёл, capabilities закрыты).
pub fn on_process_exit(pid: u32, code: i64, closed: usize, leaked: i64) {
    crate::trace::trace!(proc::exit { pid, code });
    let Some(init) = init().filter(|i| i.pid == pid) else {
        kprintln!(
            "процесс {pid} завершён с кодом {code}: закрыто дескрипторов {closed}, адресное пространство разобрано{}",
            if leaked == 0 {
                ""
            } else {
                " — КАДРЫ НЕ СОШЛИСЬ"
            }
        );
        kprintln!("@aid:proc-exit pid={pid} code={code} closed={closed} leaked_pages={leaked}");
        return;
    };
    arch::disable_ttbr0();
    // Итоги — после отложенного разбора доменов и векторов init: иначе счётчики их ещё видят.
    settle_teardowns();
    // И после прочей отложенной работы: объекты памяти, чьи последние ссылки держали регионы
    // init, разбирает `vm::reap` (ADR 057) — до сверки объектов и пулов.
    deferred_slow();
    let revokers = OBJECTS.lock().live_revokers();
    let n = |c: &core::sync::atomic::AtomicU64| c.load(Ordering::Relaxed);
    let st = sched::stats();
    kprintln!(
        "init: закрыто дескрипторов {closed}, живых отзывателей {revokers}; отказы: дескриптор {}, отозвано {}, тип {}, права {}, прочее {}",
        n(&AUDIT.invalid),
        n(&AUDIT.revoked),
        n(&AUDIT.wrong_type),
        n(&AUDIT.denied),
        n(&AUDIT.other)
    );
    kprintln!(
        "Планировщик: переключений {}, перепланирований по таймеру {}, обменов FP {}, исчерпаний бюджета {}; потоков не разобрано {}",
        st.switches,
        st.preemptions,
        st.fp_switches,
        st.throttles,
        thread::live()
    );
    kprintln!(
        "@aid:caps closed={closed} revokers={revokers} invalid={} revoked={} wrong_type={} denied={} other={}",
        n(&AUDIT.invalid),
        n(&AUDIT.revoked),
        n(&AUDIT.wrong_type),
        n(&AUDIT.denied),
        n(&AUDIT.other)
    );
    kprintln!(
        "@aid:sched switches={} preemptions={} fp_switches={} throttles={} live_threads={}",
        st.switches,
        st.preemptions,
        st.fp_switches,
        st.throttles,
        thread::live()
    );
    kprintln!(
        "@aid:proc live={} leaked_pages={}",
        process::live(),
        process::leaked_pages()
    );
    process::cleanup::report();
    crate::vm::work::report();
    kprintln!("@aid:vm memobjs={} wired={}", crate::vm::live(), crate::vm::wired());
    let (pools, root_used, objs) = crate::pool::sweep(pid);
    let (kfree, ufree) = frames::free_split();
    let f = frames::get();
    // Сверка пулов (ADR 057): остался один корень, деньги и квоты вернулись, кадры пула
    // программ все свободны (`user_leaked` — не вернувшихся).
    kprintln!(
        "@aid:pools live={pools} root_used={root_used} objs={objs} user_leaked={} user_frames={} kernel_free={kfree} kernel_frames={}",
        f.user_frames as i64 - ufree as i64,
        f.user_frames,
        f.kernel_frames
    );
    let (peak, size, core) = percore::stack_peaks();
    kprintln!("@aid:stack peak={peak} size={size} core={core}");
    kprintln!(
        "@aid:ipc fast={} slow={} leased={} payload_pages={}",
        percore::total(|c| &c.ipc_fast),
        percore::total(|c| &c.ipc_slow),
        ipc::leased(),
        ipc::pages()
    );
    kprintln!(
        "@aid:objs channels={} timers={} rings={} sleeps={} polls={} dma_domains={} dma_held={} ports={} its_held={}",
        crate::channel::live(),
        crate::ktimer::live(),
        crate::ring::live(),
        crate::ring::sleep_timers(),
        crate::ring::polled(),
        crate::dma::live(),
        crate::dma::held().0 + crate::dma::held().1 as usize,
        port::live(),
        crate::irq::its::held()
    );
    kprintln!(
        "@aid:devices claimed={} irqs={}",
        crate::dev::claimed(),
        crate::irq::user_fired()
    );
    // Отказы бюджета журнала (ADR 059): `WOULD_BLOCK` без вывода — программа повторит позже.
    kprintln!("@aid:log refused={}", LOG_REFUSED.load(Ordering::Relaxed));
    kprintln!("@aid:init exit={code}");
    (init.exit)(code)
}

fn syscall(frame: *mut TrapFrame, x8: u64, a: [u64; 8]) {
    let Some((tid, pid)) = current() else {
        panic!("системный вызов без текущего потока");
    };
    let nr = aid_abi::ipc::syscall_nr(x8);
    crate::trace::trace!(sys::enter { tid, nr });
    if waiting_call(nr) {
        waiting_syscall(frame, tid, pid, nr, x8, a);
        return;
    }
    let result = if x8 >> 16 != 0 {
        Err(Error::InvalidArgs)
    } else if matches!(
        nr,
        sys::ASPACE_MAP | sys::ASPACE_PROTECT | sys::ASPACE_UNMAP
    ) {
        let v = region_call(pid, Some(tid), nr, a);
        if crate::vm::work::ready(tid) {
            debug_assert!(v.is_ok());
            return;
        }
        v
    } else if nr == sys::THREAD_UCB {
        if a != [0; 8] {
            Err(Error::InvalidArgs)
        } else {
            crate::vm::ucb::enable(pid, tid)
        }
    } else if nr == sys::THREAD_EXIT {
        // Отвечать некому: кадр уходит вместе с потоком.
        sched::exit_current(a[0] as i64);
        return;
    } else {
        call(pid, nr, a)
    };
    // SAFETY: поток жив и в ядре — кадр по-прежнему его, и ссылок на него нет.
    let f = unsafe { &mut *frame };
    finish_call(f, result)
}

fn finish_call(f: &mut TrapFrame, result: Result<[u64; 4], Error>) {
    match result {
        Ok(v) => {
            f.x[0] = 0;
            f.x[1..5].copy_from_slice(&v);
        }
        Err(e) => f.x[0] = e.status() as u64,
    }
}

/// Диспетчер продолжает системный вызов после выбора его потока.
/// Заём CoreSched окончен. В ветви Pending нет ссылок на кадры, таблицы
/// или регионы. IRQ может снять сам поток. После окна выбор повторяется.
#[inline(never)]
pub(super) fn resume_region_call(tid: u32) {
    assert_eq!(sched::current(), Some(tid));
    match crate::vm::work::advance(tid) {
        core::task::Poll::Pending => crate::vm::work::window(tid),
        core::task::Poll::Ready(result) => {
            // SAFETY: поток исполняется на своём ЦП, IRQ замаскированы.
            // С сохранения продолжения не было возврата в EL0, поток
            // не ждал в объекте. Кадр принадлежит только диспетчеру.
            let frame = unsafe { &mut *thread::frame_ptr(tid) };
            finish_call(frame, result.map(|()| [0; 4]));
        }
    }
    deferred_work();
}

/// Ждущий вызов: если поток не встал ждать, итог пишется в его кадр здесь. Отдельно от
/// `syscall`, чтобы запись сообщения не утяжеляла общий путь вызовов без ожидания.
#[inline(never)]
fn waiting_syscall(frame: *mut TrapFrame, tid: u32, pid: u32, nr: u64, x8: u64, a: [u64; 8]) {
    let flow = waiting(tid, pid, nr, x8, a);
    // Заблокированные SEND и CALL передают снимок очереди до принятия
    // запроса. У REPLY_RECV ожидание относится уже к следующему запросу.
    if x8 & aid_abi::ipc::EXTENDED != 0
        && (!matches!(flow, Ok(Flow::Blocked)) || nr == sys::IPC_REPLY_RECV)
    {
        ipc::release_thread(tid);
    }
    if matches!(flow, Ok(Flow::Blocked)) {
        return;
    }
    // SAFETY: поток не встал в ожидание — кадр по-прежнему его, других ссылок нет.
    let f = unsafe { &mut *frame };
    // По ссылке: итог с сообщением велик, перемещать его незачем.
    match &flow {
        Ok(out) => out.write(f),
        Err(e) => f.x[0] = e.status() as u64,
    }
}

/// Вызов, который завершается сразу (без ожидания), — общий для системного вызова и
/// операции кольца: одни и те же разбор и проверки (11.4).
fn call(pid: u32, nr: u64, a: [u64; 8]) -> Result<[u64; 4], Error> {
    match nr {
        sys::DEBUG_WRITE => debug_write(pid, a[0], a[1], a[2]),
        sys::SYSTEM_ARGS => system_args(pid, a[0], a[1]),
        sys::POWER => power(pid, a[0], a[1]),
        sys::TRACE_INFO => trace_info(pid, a[0]),
        sys::CONSOLE_WRITE => console_write(pid, a),
        sys::TRACE_CONTROL => lookup(pid, a[0], ObjKind::Trace, Rights::MANAGE)
            .and_then(|_| crate::trace::control(a[1], a[2], a[3]))
            .map(|prev| [prev, 0, 0, 0]),
        sys::TRACE_CONSUMED => lookup(pid, a[0], ObjKind::Trace, Rights::READ)
            .and_then(|_| crate::trace::consumed(a[1], a[2]))
            .map(|_| [0; 4]),
        sys::SYSTEM_INFO => Ok([u64::from(ABI_VERSION), features(), mm::state().granule.size(), 0]),
        sys::SYSTEM_SNAPSHOT => {
            let d = lookup(pid, a[0], ObjKind::Diag, Rights::READ)?;
            crate::diag::snapshot(pid, d.rights.contains(Rights::INSPECT), a[1], a[2], a[3])
        }
        sys::LOG_READ => lookup(pid, a[0], ObjKind::Log, Rights::READ)
            .and_then(|_| crate::klog::read(pid, a[1], a[2], a[3])),
        sys::WATCHDOG_PET => lookup(pid, a[0], ObjKind::Power, Rights::MANAGE).and_then(|_| {
            if a[1] != 0 {
                return Err(Error::InvalidArgs);
            }
            Ok([crate::watchdog::pet(), 0, 0, 0])
        }),
        sys::CLOCK_READ => {
            lookup(pid, a[0], ObjKind::Clock, Rights::READ).map(|_| [timer::now_ns(), 0, 0, 0])
        }
        sys::HANDLE_CLOSE => handle_close(pid, a[0]),
        sys::HANDLE_DUP => handle_mint(pid, a[0], a[1], 0, 0),
        sys::HANDLE_MINT => handle_mint(pid, a[0], a[1], a[2], a[3]),
        sys::HANDLE_INSPECT => handle_inspect(pid, a[0], a[1]),
        sys::HANDLE_LIST => handle_list(pid, a[0], a[1], a[2]),
        sys::REVOKER_CREATE => revoker_create(pid),
        sys::REVOKE => revoke(pid, a[0]),
        sys::TOPOLOGY_INFO => lookup(pid, a[0], ObjKind::Topology, Rights::READ).map(|_| {
            let online = (0..smp::MAX_CORES)
                .filter(|&i| percore::get(i).is_some_and(|c| c.online.load(Ordering::Relaxed) != 0))
                .count();
            [online as u64, smp::table().count as u64, 0, 0]
        }),
        sys::THREAD_CREATE => thread_create(pid, [a[0], a[1], a[2], a[3]]),
        sys::THREAD_START => lookup(pid, a[0], ObjKind::Thread, Rights::MANAGE).and_then(|c| {
            if sched::start(c.obj.id) {
                Ok([0; 4])
            } else {
                Err(Error::BadState)
            }
        }),
        sys::THREAD_YIELD => {
            sched::yield_now();
            Ok([0; 4])
        }
        sys::THREAD_INFO => thread_info(pid, a[0]),
        sys::SCHEDCTX_CREATE => schedctx_create(pid),
        sys::SCHEDCTX_CONFIGURE => schedctx_configure(pid, a),
        sys::SCHEDCTX_BIND => schedctx_bind(pid, a[0], a[1]),
        sys::PROCESS_SPAWN => process_spawn(pid, a),
        sys::EXCEPTION_SET => exception_set(pid, a[0], a[1]),
        sys::CHANNEL_CREATE => channel_create(pid),
        sys::CHANNEL_WRITE => channel_write(pid, a),
        sys::CHANNEL_BIND => channel_bind(pid, a),
        sys::TIMER_CREATE => timer_create(pid, a),
        sys::TIMER_SET => lookup(pid, a[0], ObjKind::Timer, Rights::MANAGE)
            .and_then(|c| crate::ktimer::set(pid, c.obj.id, a[1], a[2], a[3]))
            .map(|_| [0; 4]),
        sys::DEVICE_INFO => lookup(pid, a[0], ObjKind::Devices, Rights::INSPECT).and_then(|_| {
            let i = u32::try_from(a[1]).map_err(|_| Error::NotFound)?;
            match a[2] {
                0 => {}
                aid_abi::device::INFO_PCI_ROUTE => return crate::dev::route(i),
                aid_abi::device::INFO_FLAGS => {
                    let f = crate::dev::flags(i).ok_or(Error::NotFound)?;
                    return Ok([f, 0, 0, 0]);
                }
                _ => return Err(Error::InvalidArgs),
            }
            let e = crate::dev::info(i).ok_or(Error::NotFound)?;
            let ids = e.pci.map_or(0, |p| p.ids);
            Ok([
                e.dev.kind,
                e.dev.base,
                e.dev.size,
                u64::from(e.dev.intid) | (u64::from(ids) << 32),
            ])
        }),
        sys::DEVICE_CLAIM => device_claim(pid, a[0], a[1], a[2]),
        sys::FB_CLAIM => {
            lookup(pid, a[0], ObjKind::Devices, Rights::MANAGE)?;
            crate::console::frame::claim()?;
            grant_new(pid, ObjKind::Framebuffer, Some(0), ROOT_RIGHTS.union(Rights::WRITE))
        }
        sys::FB_INFO => {
            let _frame = lookup(pid, a[0], ObjKind::Framebuffer, Rights::INSPECT)?;
            crate::console::frame::info()
        }
        sys::FB_PRESENT | sys::FB_FILL => {
            let _frame = lookup(pid, a[0], ObjKind::Framebuffer, Rights::WRITE)?;
            crate::console::frame::draw(pid, a, nr == sys::FB_FILL)
        }
        sys::MMIO_READ => lookup(pid, a[0], ObjKind::Mmio, Rights::READ)
            .and_then(|c| crate::dev::mmio_read(c.obj.id, a[1], a[2]))
            .map(|v| [v, 0, 0, 0]),
        sys::MMIO_WRITE => lookup(pid, a[0], ObjKind::Mmio, Rights::WRITE)
            .and_then(|c| crate::dev::mmio_write(c.obj.id, a[1], a[2], a[3]))
            .map(|_| [0; 4]),
        sys::IRQ_BIND => irq_bind(pid, a[0], a[1], a[2]),
        sys::IRQ_VECTOR_BIND => irq_vector_bind(pid, a),
        sys::IRQ_VECTOR_ROUTE => {
            let irq = lookup(pid, a[0], ObjKind::Interrupt, Rights::MANAGE)?;
            if a[3..].iter().any(|&v| v != 0) {
                return Err(Error::InvalidArgs);
            }
            let event = u16::try_from(a[1]).map_err(|_| Error::OutOfRange)?;
            let cpu = crate::arch::index_nospec(a[2], smp::MAX_CORES).ok_or(Error::OutOfRange)?;
            crate::dev::irq_vector_route(irq.obj.id, event, cpu).map(|()| [0; 4])
        }
        sys::IRQ_VECTOR_INFO => {
            let irq = lookup(pid, a[0], ObjKind::Interrupt, Rights::INSPECT)?;
            let event = u16::try_from(a[1]).map_err(|_| Error::OutOfRange)?;
            let count=match a[2] {
                0=>false,
                aid_abi::irq::INFO_COUNT=>true,
                _=>return Err(Error::InvalidArgs),
            };
            crate::dev::irq_vector_info(irq.obj.id, event, count)
        }
        sys::IRQ_ACK => lookup(pid, a[0], ObjKind::Interrupt, Rights::MANAGE)
            .and_then(|c| crate::dev::irq_ack(c.obj.id))
            .map(|_| [0; 4]),
        // Устройство и читает, и пишет: права DMA не шире прав объекта (10.2, 12.5). Адрес —
        // для названного устройства: только когерентного и мимо SMMU (ADR 041).
        sys::DMA_ADDR => lookup(pid, a[0], ObjKind::Dma, Rights::MANAGE)
            .and_then(|_| lookup(pid, a[3], ObjKind::Mmio, Rights::READ))
            .and_then(|d| crate::dev::dma_direct(d.obj.id))
            .and_then(|()| lookup(pid, a[1], ObjKind::MemObj, DMA_RIGHTS))
            .and_then(|c| crate::vm::dma_addr(c.obj.id, a[2]))
            .map(|pa| [pa, 0, 0, 0]),
        sys::DMA_MAP => dma_map(pid, a),
        sys::DMA_UNMAP => lookup(pid, a[0], ObjKind::DmaDomain, Rights::MAP)
            .and_then(|c| crate::dma::unmap(c.obj.id, a[1], a[2]))
            .map(|_| {
                crate::vm::settle();
                [0; 4]
            }),
        sys::DMA_INFO => lookup(pid, a[0], ObjKind::DmaDomain, Rights::INSPECT)
            .and_then(|c| crate::dma::info(c.obj.id))
            .map(|(faults, last, maps)| [faults, last, maps, 0]),
        sys::DMA_BIND => dma_bind(pid, a[0], a[1], a[2]),
        sys::DMA_WATCH => dma_watch(pid, a),
        sys::PCI_HOST_INFO => lookup(pid, a[0], ObjKind::Mmio, Rights::READ)
            .and_then(|c| crate::dev::pci_host_info(c.obj.id, a[1]))
            .map(|(x, y, flags)| [x, y, flags, 0]),
        sys::PCI_ATTACH => {
            let host = lookup(pid, a[0], ObjKind::Mmio, Rights::MANAGE)?;
            let rid = u32::try_from(a[1]).map_err(|_| Error::OutOfRange)?;
            // Заказанный отказ (x2) — только отладочное ядро.
            let fault = match a[2] {
                0 => false,
                aid_abi::pci::ATTACH_FAULT if cfg!(debug_assertions) => true,
                _ => return Err(Error::NotSupported),
            };
            crate::dev::pci_attach(host.obj.id, rid, fault).map(|i| [u64::from(i), 0, 0, 0])
        }
        sys::MMIO_REGION => lookup(pid, a[0], ObjKind::Mmio, Rights::INSPECT)
            .and_then(|c| crate::dev::region(c.obj.id, a[1]))
            .map(|(base, size)| [base, size, 0, 0]),
        sys::PROCESS_CREATE => process_create(pid, a),
        sys::HANDLE_GIVE => handle_give(pid, a[0], a[1], a[2], false).map(|(v, _)| v),
        sys::BOOTPKG_READ => bootpkg_read(pid, a),
        sys::BOOTPKG_LIST => bootpkg_list(pid, a),
        sys::MEMOBJ_CREATE => memobj_create(pid, a),
        sys::MEMOBJ_PAGED => {
            let pool = lookup(pid, a[0], ObjKind::Pool, Rights::WRITE)?;
            let port = lookup(pid, a[2], ObjKind::Port, Rights::MANAGE)?;
            let id = crate::vm::pager::create(pid, pool.obj.id as u16, a[1], port.obj.id, a[3])?;
            grant_new(pid, ObjKind::MemObj, Some(id), MEMOBJ_RIGHTS)
        }
        sys::MEMOBJ_REQUEST => lookup(pid, a[0], ObjKind::MemObj, Rights::MANAGE)
            .and_then(|c| crate::vm::pager::request(c.obj.id)),
        sys::MEMOBJ_EVICT => {
            let mo = lookup(
                pid,
                a[0],
                ObjKind::MemObj,
                Rights::MANAGE.union(Rights::WRITE),
            )?;
            if a[3..].iter().any(|&v| v != 0) {
                return Err(Error::InvalidArgs);
            }
            crate::vm::pager::evict(mo.obj.id, a[1], a[2])
        }
        sys::MEMOBJ_SUPPLY => {
            let dst = lookup(pid, a[0], ObjKind::MemObj, Rights::MANAGE.union(Rights::WRITE))?;
            let src = lookup(pid, a[2], ObjKind::MemObj, PIN_RIGHTS)?;
            crate::vm::pager::supply(dst.obj.id, a[1], src.obj.id, a[3], a[4], a[5])?;
            Ok([0; 4])
        }
        sys::MEMOBJ_MARK_CLEAN | sys::MEMOBJ_FAIL => {
            let mo = lookup(pid, a[0], ObjKind::MemObj, Rights::MANAGE)?;
            crate::vm::pager::complete(mo.obj.id, a[1], a[2], a[3], nr == sys::MEMOBJ_FAIL)?;
            Ok([0; 4])
        }
        sys::MEMOBJ_DETACH => lookup(pid, a[0], ObjKind::MemObj, Rights::MANAGE)
            .and_then(|c| crate::vm::pager::detach(c.obj.id))
            .map(|()| [0; 4]),
        sys::MEMOBJ_INFO => lookup(pid, a[0], ObjKind::MemObj, Rights::INSPECT)
            .and_then(|c| crate::vm::info(c.obj.id))
            .map(|(size, present, committed)| [size, present, committed, 0]),
        sys::MEMOBJ_DECOMMIT => {
            // Заказанная пауза (x3) — только отладочное ядро.
            let pause = match a[3] {
                0 => false,
                aid_abi::decommit_fault::PAUSE if cfg!(debug_assertions) => true,
                _ => return Err(Error::NotSupported),
            };
            lookup(pid, a[0], ObjKind::MemObj, Rights::MANAGE)
                .and_then(|c| crate::vm::decommit(c.obj.id, a[1], a[2], pause))
                .map(|()| [0; 4])
        }
        sys::MEMOBJ_COMMIT => lookup(pid, a[0], ObjKind::MemObj, Rights::MANAGE)
            .and_then(|c| crate::vm::commit(c.obj.id, a[1], a[2]))
            .map(|()| [0; 4]),
        sys::MEMOBJ_RESIZE => lookup(pid, a[0], ObjKind::MemObj, Rights::MANAGE)
            .and_then(|c| crate::vm::resize(c.obj.id, a[1]))
            .map(|size| [size, 0, 0, 0]),
        sys::POOL_CREATE => pool_create(pid, a),
        sys::POOL_INFO => pool_info(pid, a[0], a[1]),
        sys::ASPACE_MAP | sys::ASPACE_UNMAP | sys::ASPACE_PROTECT => region_call(pid, None, nr, a),
        sys::PROCESS_TERMINATE => process_terminate(pid, a),
        sys::PROCESS_INFO => lookup(pid, a[0], ObjKind::Process, Rights::INSPECT).map(|c| {
            let (state, code, threads) = process::info(c.obj.id);
            [state, code as u64, u64::from(threads), process::pages(c.obj.id)]
        }),
        sys::ENDPOINT_CREATE => {
            let id = charged(pid, Quota::Endpoint, || ipc::create().ok_or(Error::NoResources))?;
            grant_new(pid, ObjKind::Endpoint, Some(id), ENDPOINT_RIGHTS)
        }
        sys::NOTIFY_CREATE => {
            let id = charged(pid, Quota::Notification, || {
                notify::create().ok_or(Error::NoResources)
            })?;
            grant_new(pid, ObjKind::Notification, Some(id), NOTIFY_RIGHTS)
        }
        sys::PORT_CREATE => {
            let id = charged(pid, Quota::Port, || port::create().ok_or(Error::NoResources))?;
            grant_new(pid, ObjKind::Port, Some(id), PORT_RIGHTS)
        }
        sys::PORT_BIND => port_bind(pid, a),
        sys::PORT_QUEUE => lookup(pid, a[0], ObjKind::Port, Rights::SIGNAL)
            .and_then(|p| port::queue(p.obj.id, a[1], a[2]).map(|()| [0; 4])),
        sys::NOTIFY_SIGNAL => lookup(pid, a[0], ObjKind::Notification, Rights::SIGNAL)
            .and_then(|c| notify::signal(c.obj.id, a[1]))
            .map(|_| [0; 4]),
        sys::WAKE_ADDR => {
            if !a[0].is_multiple_of(4) {
                Err(Error::InvalidArgs)
            } else {
                Ok([waitaddr::wake(pid, a[0], a[1]), 0, 0, 0])
            }
        }
        sys::SCHEDCTX_INFO => lookup(pid, a[0], ObjKind::SchedCtx, Rights::INSPECT).map(|c| {
            let (total, throttles) = schedctx::get(c.obj.id).map_or((0, 0), |ctx| ctx.stats());
            [total, throttles, 0, 0]
        }),
        sys::RING_CREATE => ring_create(pid, a[0], a[1]),
        sys::RING_CANCEL => lookup(pid, a[0], ObjKind::Ring, Rights::WRITE)
            .and_then(|r| crate::ring::cancel(r.obj.id, a[1]))
            .map(|n| [n, 0, 0, 0]),
        sys::RING_BUFFERS => lookup(pid, a[0], ObjKind::Ring, Rights::WRITE)
            .and_then(|r| crate::ring::set_buffers(r.obj.id, pid, a[1], a[2], a[3], a[4]))
            .map(|()| [0; 4]),
        sys::RING_BUF_RETURN => lookup(pid, a[0], ObjKind::Ring, Rights::WRITE)
            .and_then(|r| crate::ring::return_buffers(r.obj.id, pid, a[1], a[2]))
            .map(|()| [0; 4]),
        sys::RING_REGISTER => ring_register(pid, a[0], a[1], a[2]),
        sys::RING_POLL => ring_poll(pid, a),
        _ => Err(Error::NotSupported),
    }
}

/// Операция кольца (11.4): заявка — тот же вызов с теми же проверками, что системный.
/// Результат — статус и x1, x2 (в CQE больше не помещается; сообщение IPC — в буфер группы).
/// `Op::Wait` — операция встала ждать объект: её завершение положит в кольцо тот, кто её
/// разбудит, — потоков ядра, исполняющих операции, нет. `MULTISHOT` — у `NOTIFY_WAIT`,
/// `CHANNEL_READ` (x1 — группа буферов кольца, x2–x5 — нули) и `IPC_RECV`, с `LINK` нельзя.
/// `UNDO` — звено цепочки с откатом (`call_undo`). `may_wait = false` — звено придержанной
/// цепочки: её исход решается в этой же подаче, ждать нельзя.
pub fn ring_op(
    pid: u32,
    origin: crate::ring::Origin,
    sqe: &aid_abi::ring::Sqe,
    may_wait: bool,
) -> crate::ring::Op {
    use crate::ring::Op;
    use aid_abi::ring::{LINK, MULTISHOT, UNDO};
    let nr = u64::from(sqe.op);
    let link = sqe.flags & LINK != 0;
    let multishot = sqe.flags & MULTISHOT != 0;
    let mut a = [0u64; 8];
    a[..6].copy_from_slice(&sqe.args);
    let done = |r: Result<[u64; 4], Error>| match r {
        Ok(v) => Op::Done(0, [v[0], v[1]]),
        Err(e) => Op::fail(e),
    };
    if sqe.flags & UNDO != 0 {
        // Откат — у звена, за которым цепочка продолжается.
        if !link || multishot {
            return Op::fail(Error::InvalidArgs);
        }
        return match call_undo(pid, nr, a) {
            Ok((v, undo)) => {
                crate::ring::stage_undo(origin, undo);
                Op::Done(0, [v[0], v[1]])
            }
            Err(e) => Op::fail(e),
        };
    }
    if multishot
        && (link
            || !matches!(
                nr,
                sys::NOTIFY_WAIT | sys::CHANNEL_READ | sys::IPC_RECV | sys::PORT_WAIT
            ))
        || !may_wait && waits_in_ring(nr, &a, multishot)
    {
        return Op::fail(Error::InvalidArgs);
    }
    match nr {
        sys::NOTIFY_WAIT => {
            let n = match lookup(pid, a[0], ObjKind::Notification, Rights::WAIT) {
                Ok(c) => c,
                Err(e) => return Op::fail(e),
            };
            match crate::ring::arm_notify(origin, n.obj.id, multishot) {
                Ok(()) => Op::Wait(0),
                Err(e) => Op::fail(e),
            }
        }
        // Срок ожидания пакета (x1) — срок заявки.
        sys::PORT_WAIT => {
            if a[2..6].iter().any(|&x| x != 0) {
                return Op::fail(Error::InvalidArgs);
            }
            let p = match lookup(pid, a[0], ObjKind::Port, Rights::WAIT) {
                Ok(c) => c,
                Err(e) => return Op::fail(e),
            };
            match crate::ring::arm_port(origin, p.obj.id, multishot) {
                Ok(()) => Op::Wait(a[1]),
                Err(e) => Op::fail(e),
            }
        }
        sys::CLOCK_SLEEP => {
            if let Err(e) = lookup(pid, a[0], ObjKind::Clock, Rights::READ) {
                return Op::fail(e);
            }
            if a[2] != 0 {
                return Op::fail(Error::InvalidArgs);
            }
            if a[1] == 0 {
                return Op::Done(0, [0, 0]);
            }
            match crate::ring::arm_sleep(pid, origin, a[1]) {
                Ok(()) => Op::Wait(0),
                Err(e) => Op::fail(e),
            }
        }
        sys::CHANNEL_READ if multishot => {
            if a[2..6].iter().any(|&x| x != 0) {
                return Op::fail(Error::InvalidArgs);
            }
            let end = match lookup(pid, a[0], ObjKind::Channel, Rights::READ) {
                Ok(c) => c,
                Err(e) => return Op::fail(e),
            };
            match crate::ring::arm_channel(origin, end.obj.id, a[1], pid) {
                Ok(()) => Op::Wait(0),
                Err(e) => Op::fail(e),
            }
        }
        // Однократное чтение канала: сообщение — туда же, куда у вызова (буфер и
        // дескрипторы программы), результат с размерами и при ошибке. С `WAIT` на пустой
        // очереди заявка ждёт, и сообщение ей доставит писатель.
        sys::CHANNEL_READ => {
            let end = match lookup(pid, a[0], ObjKind::Channel, Rights::READ) {
                Ok(c) => c,
                Err(e) => return Op::fail(e),
            };
            let args = crate::channel::ReadArgs {
                buf: a[1],
                buf_len: a[2],
                caps: a[3],
                caps_len: a[4],
            };
            if a[5] & aid_abi::channel::WAIT == 0 {
                return match crate::channel::try_read(end.obj.id, pid, args) {
                    Ok((st, v)) => Op::Done(st as i32, v),
                    Err(e) => Op::fail(e),
                };
            }
            match crate::ring::arm_channel_once(origin, end.obj.id, args, pid) {
                Ok(()) => Op::Wait(0),
                Err(e) => Op::fail(e),
            }
        }
        // IPC (11.1) в кольце: сообщение — в памяти программы (`ring::MSG_BYTES`), принятое и
        // ответ — в буфер группы, право ответа на принятый `call` — метка в буфере.
        sys::IPC_SEND | sys::IPC_TRY_SEND | sys::IPC_CALL => {
            let call = nr == sys::IPC_CALL;
            // Группа под ответ — только у `IPC_CALL`; прочие аргументы — нули.
            if a[3..6].iter().any(|&x| x != 0) || !call && a[2] != 0 {
                return Op::fail(Error::InvalidArgs);
            }
            let msg = match ring_msg(pid, a[1]) {
                Ok(m) => m,
                Err(e) => return Op::fail(e),
            };
            let ep = match lookup(pid, a[0], ObjKind::Endpoint, Rights::WRITE) {
                Ok(c) => c,
                Err(e) => return Op::fail(e),
            };
            if nr == sys::IPC_TRY_SEND {
                return done(ipc::ring_try_send(ep.obj.id, ep.badge, pid, &msg).map(|()| [0; 4]));
            }
            let reply = call.then_some(a[2]);
            match crate::ring::arm_send(origin, pid, ep.obj.id, ep.badge, msg, reply) {
                Ok(()) => Op::Wait(0),
                Err(e) => Op::fail(e),
            }
        }
        sys::IPC_RECV => {
            if a[2..6].iter().any(|&x| x != 0) {
                return Op::fail(Error::InvalidArgs);
            }
            let ep = match lookup(pid, a[0], ObjKind::Endpoint, Rights::READ) {
                Ok(c) => c,
                Err(e) => return Op::fail(e),
            };
            match crate::ring::arm_recv(origin, ep.obj.id, a[1], pid, multishot) {
                Ok(()) => Op::Wait(0),
                Err(e) => Op::fail(e),
            }
        }
        // Ответ в кольце называет право ответа явно (x0 — метка из принятого сообщения): у
        // заявки нет своего потока, а принятых без ответа может быть много.
        sys::IPC_REPLY => {
            if a[2..6].iter().any(|&x| x != 0) {
                return Op::fail(Error::InvalidArgs);
            }
            done(ring_msg(pid, a[1]).and_then(|m| ipc::ring_reply(a[0], pid, &m).map(|()| [0; 4])))
        }
        // Ответить (x2 — право, 0 — без ответа; x3 — сообщение) и ждать следующее: x0 —
        // точка входа, x1 — группа. Ответ без клиента — не ошибка, как у вызова.
        sys::IPC_REPLY_RECV => {
            if a[4..6].iter().any(|&x| x != 0) {
                return Op::fail(Error::InvalidArgs);
            }
            let ep = match lookup(pid, a[0], ObjKind::Endpoint, Rights::READ) {
                Ok(c) => c,
                Err(e) => return Op::fail(e),
            };
            if a[2] != 0 {
                match ring_msg(pid, a[3]).and_then(|m| ipc::ring_reply(a[2], pid, &m)) {
                    Ok(()) | Err(Error::BadState) => {}
                    Err(e) => return Op::fail(e),
                }
            }
            match crate::ring::arm_recv(origin, ep.obj.id, a[1], pid, false) {
                Ok(()) => Op::Wait(0),
                Err(e) => Op::fail(e),
            }
        }
        // Ожидание на адресе — та же сверка, что у вызова; таймаут вызова (x2) — срок заявки.
        sys::WAIT_ADDR => {
            let Ok(expected) = u32::try_from(a[1]) else {
                return Op::fail(Error::InvalidArgs);
            };
            match crate::ring::arm_addr(origin, pid, a[0], expected) {
                Ok(()) => Op::Wait(a[2]),
                Err(e) => Op::fail(e),
            }
        }
        // У операции нет своего потока — выходить некому; подача не входит сама в себя и не
        // меняет свои слоты (`RING_REGISTER` — `BUSY` и вызовом) и режим опроса.
        sys::THREAD_EXIT | sys::THREAD_UCB | sys::RING_ENTER | sys::RING_REGISTER | sys::RING_POLL => {
            Op::fail(Error::NotSupported)
        }
        _ => done(call(pid, nr, a)),
    }
}

/// Сообщение IPC операции кольца из памяти программы (`ring::MSG_BYTES`, копия при подаче):
/// слово 0 — метка, число слов и capabilities, как старшие биты x8 у вызова (биты номера
/// вызова — нули), затем слова данных и номера capabilities. Capabilities проверяются сразу
/// (`ipc::check`), забирает их доставка.
fn ring_msg(pid: u32, va: u64) -> Result<ipc::RingMsg, Error> {
    // Метка и слова — одним обходом таблиц: из страницы `va` берётся сразу весь блок, сколько
    // его в ней (лишние байты той же страницы безвредны — она отображена); остаток блока за
    // границей страницы — как прежде, только нужный (AID Labs, H21).
    let mut raw = [0u8; aid_abi::ring::MSG_BYTES as usize];
    let mut got = read_user_page(pid, va, &mut raw)?;
    if got < 8 {
        let at = va.checked_add(got as u64).ok_or(Error::OutOfRange)?;
        read_user(pid, at, &mut raw[got..8])?;
        got = 8;
    }
    let head = u64::from_le_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]);
    let (info,extra) = MsgInfo::decode_extended(head)
        .filter(|_| head & 0xffff == 0)
        .ok_or(Error::InvalidArgs)?;
    let mut words = [0u64; 7];
    let n = usize::from(info.words) + usize::from(info.caps);
    if n > words.len() {
        return Err(Error::InvalidArgs);
    }
    let need = 8 + 8 * n;
    if got < need {
        let at = va.checked_add(got as u64).ok_or(Error::OutOfRange)?;
        read_user(pid, at, &mut raw[got..need])?;
    }
    for (w, b) in words.iter_mut().zip(raw[8..].as_chunks::<8>().0).take(n) {
        *w = u64::from_le_bytes(*b);
    }
    let msg = ipc::Msg { info, words, extra };
    ipc::check(pid, &msg)?;
    ipc::RingMsg::capture(pid, va, msg)
}

/// Операция может встать ждать в кольце (в придержанной цепочке такие нельзя).
fn waits_in_ring(nr: u64, a: &[u64; 8], multishot: bool) -> bool {
    match nr {
        sys::NOTIFY_WAIT
        | sys::PORT_WAIT
        | sys::WAIT_ADDR
        | sys::IPC_SEND
        | sys::IPC_CALL
        | sys::IPC_RECV
        | sys::IPC_REPLY_RECV => true,
        sys::CLOCK_SLEEP => a[1] != 0,
        sys::CHANNEL_READ => multishot || a[5] & aid_abi::channel::WAIT != 0,
        _ => false,
    }
}

/// Действие звена кольца с `UNDO` (11.4, ADR 031): что вернуть при откате цепочки и что
/// довести при её фиксации (`settle`).
#[derive(Clone, Copy, Debug)]
pub enum Undo {
    /// Новые capabilities в CSpace процесса (`*_CREATE`, `HANDLE_DUP`, `HANDLE_MINT`): откат
    /// их закрывает. 0 — второго дескриптора нет.
    Created { pid: u32, handles: [u32; 2] },
    /// `HANDLE_CLOSE`: capability скрыта (`CSpace::hide`) — откат возвращает её на место,
    /// фиксация закрывает.
    Closed { pid: u32, h: u32 },
    /// `ASPACE_MAP` в процесс `pid` (удержан до исхода): откат снимает это отображение.
    Mapped {
        pid: u32,
        va: u64,
        len: u64,
        version: u32,
    },
    /// `HANDLE_GIVE` в не запущенный процесс `to` (удержан до исхода): у отправителя
    /// capability скрыта, у приёмника — копия `copy`. Откат забирает копию и возвращает
    /// скрытую, фиксация освобождает скрытую.
    Given {
        from: u32,
        h: u32,
        to: u32,
        copy: u32,
    },
}

/// Звено с `UNDO`: та же операция, что `call`, и действие для отката. Откатываются только
/// действия, которые до конца цепочки видит одна программа: новые capabilities в её CSpace,
/// закрытие, отображение в себя или в процесс, который она собирает и ещё не запустила,
/// передача в такой процесс. Смену состояния общих объектов (привязки, права, параметры,
/// таймеры, захват устройства) могли увидеть другие — с `UNDO` это `INVALID_ARGS`.
fn call_undo(pid: u32, nr: u64, a: [u64; 8]) -> Result<([u64; 4], Undo), Error> {
    match nr {
        sys::ENDPOINT_CREATE
        | sys::NOTIFY_CREATE
        | sys::MEMOBJ_CREATE
        | sys::MEMOBJ_PAGED
        | sys::CHANNEL_CREATE
        | sys::TIMER_CREATE
        | sys::REVOKER_CREATE
        | sys::PORT_CREATE
        | sys::SCHEDCTX_CREATE
        | sys::RING_CREATE
        | sys::PROCESS_CREATE
        | sys::POOL_CREATE
        | sys::THREAD_CREATE
        | sys::HANDLE_DUP
        | sys::HANDLE_MINT => {
            let v = call(pid, nr, a)?;
            // Второй дескриптор — только у канала (у потока в x2 — его номер).
            let second = if nr == sys::CHANNEL_CREATE {
                v[1] as u32
            } else {
                0
            };
            Ok((
                v,
                Undo::Created {
                    pid,
                    handles: [v[0] as u32, second],
                },
            ))
        }
        sys::HANDLE_CLOSE => {
            let h = handle(a[0])?;
            cspace(pid)
                .lock()
                .hide(h, Rights::NONE, &mut *OBJECTS.lock())
                .map_err(cap::to_abi)?;
            Ok(([0; 4], Undo::Closed { pid, h: h.0 }))
        }
        sys::HANDLE_GIVE => {
            let (v, undo) = handle_give(pid, a[0], a[1], a[2], true)?;
            Ok((v, undo.ok_or(Error::Internal)?))
        }
        sys::ASPACE_MAP => {
            let (v, undo) = aspace_map(pid, a, true, None)?;
            Ok((v, undo.ok_or(Error::Internal)?))
        }
        _ => Err(Error::InvalidArgs),
    }
}

/// Исход звена с `UNDO`: `commit` — цепочка дошла до конца, иначе — откат. Звать без
/// блокировок (подача кольца между заявками). Шаг, который уже не применить (программа
/// сама закрыла дескриптор или сняла регион, приёмник распорядился копией или разобран),
/// пропускается: чужого ядро не трогает и capability не раздваивает.
pub fn settle(u: Undo, commit: bool) {
    match u {
        Undo::Created { pid, handles } => {
            if !commit {
                let mut cs = cspace(pid).lock();
                let mut objs = OBJECTS.lock();
                for h in handles.into_iter().filter(|&h| h != 0) {
                    let _ = cs.close(Handle(h), &mut *objs);
                }
            }
        }
        Undo::Closed { pid, h } => {
            let mut cs = cspace(pid).lock();
            if commit {
                cs.drop_hidden(Handle(h), &mut *OBJECTS.lock());
            } else {
                cs.unhide(Handle(h));
            }
        }
        Undo::Mapped {
            pid,
            va,
            len,
            version,
        } => {
            if !commit {
                // Процесс уже разбирается — его регионы снимет разбор.
                let _ = pinned(pid, || crate::vm::unmap_exact(pid, va, len, version));
            }
            process::release(pid);
        }
        Undo::Given { from, h, to, copy } => {
            {
                let (first, second) = if from < to { (from, to) } else { (to, from) };
                let mut a = cspace(first).lock();
                let mut b = cspace(second).lock();
                let (src, dst) = if from < to {
                    (&mut *a, &mut *b)
                } else {
                    (&mut *b, &mut *a)
                };
                let mut objs = OBJECTS.lock();
                // Копия у приёмника на месте — забрать её и вернуть скрытую; нет — передача
                // уже состоялась.
                let back = !commit
                    && match dst.remove(Handle(copy)) {
                        Ok(cap) => {
                            objs.release(cap.obj);
                            true
                        }
                        Err(_) => false,
                    };
                if back {
                    src.unhide(Handle(h));
                } else {
                    src.drop_hidden(Handle(h), &mut *objs);
                }
            }
            process::release(to);
        }
    }
}

/// Вызовы, которые могут уйти в ожидание и сами пишут регистры результата.
fn waiting_call(nr: u64) -> bool {
    matches!(
        nr,
        sys::IPC_CALL
            | sys::IPC_REPLY_RECV
            | sys::IPC_SEND
            | sys::IPC_RECV
            | sys::IPC_TRY_SEND
            | sys::IPC_REPLY
            | sys::NOTIFY_WAIT
            | sys::WAIT_ADDR
            | sys::CHANNEL_READ
            | sys::RING_ENTER
            | sys::CLOCK_SLEEP
            | sys::PORT_WAIT
    )
}

/// IPC, ожидание уведомления и адреса: результат кладёт сам вызов (или тот, кто
/// разбудит поток).
fn waiting(tid: u32, pid: u32, nr: u64, x8: u64, a: [u64; 8]) -> Result<Flow, Error> {
    let msg = || -> Result<ipc::Msg, Error> {
        let (info, extra) = MsgInfo::decode_extended(x8).ok_or(Error::InvalidArgs)?;
        // Поэлементно: копия среза — вызов `memcpy`, дороже самих семи слов.
        let words = [a[1], a[2], a[3], a[4], a[5], a[6], a[7]];
        let m = ipc::Msg { info, words, extra };
        // Capabilities сообщения проверяются при посылке (у ответа — до траты права
        // ответа); забирает их доставка.
        ipc::check(pid, &m)?;
        m.snapshot(tid)?;
        Ok(m)
    };
    let ipc_call = matches!(
        nr,
        sys::IPC_CALL | sys::IPC_SEND | sys::IPC_TRY_SEND | sys::IPC_REPLY_RECV | sys::IPC_REPLY
    );
    if !ipc_call && x8 >> 16 != 0 {
        return Err(Error::InvalidArgs);
    }
    match nr {
        sys::IPC_CALL | sys::IPC_SEND | sys::IPC_TRY_SEND => {
            let m = msg()?;
            let cap = lookup(pid, a[0], ObjKind::Endpoint, Rights::WRITE)?;
            let reply = nr == sys::IPC_CALL;
            let block = nr != sys::IPC_TRY_SEND;
            ipc::send(cap.obj.id, cap.badge, tid, m, reply, block)
        }
        sys::IPC_REPLY_RECV => {
            let m = msg()?;
            let cap = lookup(pid, a[0], ObjKind::Endpoint, Rights::READ)?;
            ipc::recv(cap.obj.id, tid, Some(m))
        }
        sys::IPC_RECV => {
            let cap = lookup(pid, a[0], ObjKind::Endpoint, Rights::READ)?;
            ipc::recv(cap.obj.id, tid, None)
        }
        sys::IPC_REPLY => ipc::reply(tid, msg()?),
        sys::NOTIFY_WAIT => {
            let cap = lookup(pid, a[0], ObjKind::Notification, Rights::WAIT)?;
            notify::wait_bits(cap.obj.id, tid)
        }
        sys::PORT_WAIT => {
            let cap = lookup(pid, a[0], ObjKind::Port, Rights::WAIT)?;
            port::wait(cap.obj.id, tid, a[1])
        }
        sys::WAIT_ADDR => {
            let expected = u32::try_from(a[1]).map_err(|_| Error::InvalidArgs)?;
            waitaddr::wait_on(tid, pid, a[0], expected, a[2])
        }
        sys::CHANNEL_READ => {
            let pause = match a[6] {
                0 => false,
                _ if !cfg!(debug_assertions) => return Err(Error::NotSupported),
                aid_abi::channel_fault::REQUEUE_PAUSE => true,
                _ => return Err(Error::InvalidArgs),
            };
            let end = lookup(pid, a[0], ObjKind::Channel, Rights::READ)?;
            let args = crate::channel::ReadArgs {
                buf: a[1],
                buf_len: a[2],
                caps: a[3],
                caps_len: a[4],
            };
            crate::channel::read(
                end.obj.id,
                pid,
                tid,
                args,
                a[5] & aid_abi::channel::WAIT != 0,
                pause,
            )
        }
        sys::CLOCK_SLEEP => {
            // Время — тоже ресурс по capability (ADR 007): спать можно по своим часам.
            let _clock = lookup(pid, a[0], ObjKind::Clock, Rights::READ)?;
            if a[2] != 0 {
                return Err(Error::InvalidArgs);
            }
            if a[1] == 0 {
                return Ok(Flow::OK);
            }
            crate::sleep::sleep(tid, a[1])
        }
        sys::RING_ENTER => {
            // Кольцо удержано на время входа: его память не уйдёт, даже если дескриптор
            // закроют посреди подачи.
            let ring = lookup(pid, a[0], ObjKind::Ring, Rights::WRITE)?;
            crate::ring::enter(ring.obj.id, tid, pid, a[1], a[2], a[3])
        }
        _ => Err(Error::NotSupported),
    }
}

/// Перебрать куски `[va, va + len)` в пределах страниц: (адрес в ядре, смещение, длина).
/// Каждый кусок — под блокировкой регионов процесса (`vm::with_user_page`): страницу
/// региона не снимут и не освободят, пока `f` с ней работает.
fn for_user_chunks(
    pid: u32,
    va: u64,
    len: usize,
    write: bool,
    mut f: impl FnMut(*mut u8, usize, usize),
) -> Result<(), Error> {
    let mm = mm::state();
    let g = mm.granule.size();
    let end = va.checked_add(len as u64).ok_or(Error::OutOfRange)?;
    if end > 1 << mm.va_bits {
        return Err(Error::OutOfRange);
    }
    let mut done = 0usize;
    while done < len {
        let cur = va + done as u64;
        let chunk = ((g - cur % g) as usize).min(len - done);
        crate::vm::with_user_page(pid, cur, write, |p| f(p, done, chunk))?;
        done += chunk;
    }
    Ok(())
}

/// Прочитать байты процесса `pid` (только из страниц EL0).
pub fn read_user(pid: u32, va: u64, buf: &mut [u8]) -> Result<(), Error> {
    let dst = buf.as_mut_ptr();
    for_user_chunks(pid, va, buf.len(), false, |src, off, n| {
        // SAFETY: src — страница EL0 процесса в линейном отображении, кусок не
        // пересекает её границу; dst[off..off + n] — внутри buf.
        unsafe { core::ptr::copy_nonoverlapping(src, dst.add(off), n) };
    })
}

/// Прочитать из памяти процесса `pid` начало `buf` — не дальше конца страницы `va` (один
/// обход таблиц); сколько байт прочитано (хотя бы один, если `buf` не пуст).
fn read_user_page(pid: u32, va: u64, buf: &mut [u8]) -> Result<usize, Error> {
    let mm = mm::state();
    let g = mm.granule.size();
    if va >= 1 << mm.va_bits {
        return Err(Error::OutOfRange);
    }
    let n = ((g - va % g) as usize).min(buf.len());
    if n == 0 {
        return Ok(0);
    }
    let dst = buf.as_mut_ptr();
    crate::vm::with_user_page(pid, va, false, |src| {
        // SAFETY: src — страница EL0 процесса в линейном отображении, `n` байт от `va` не
        // выходят за её конец; dst[..n] — внутри buf.
        unsafe { core::ptr::copy_nonoverlapping(src, dst, n) };
    })?;
    Ok(n)
}

/// Записать байты в память процесса `pid` (только в записываемые страницы EL0).
pub fn write_user(pid: u32, va: u64, bytes: &[u8]) -> Result<(), Error> {
    for_user_chunks(pid, va, bytes.len(), true, |dst, off, n| {
        // SAFETY: dst — записываемая страница EL0 процесса в линейном отображении, кусок
        // не пересекает её границу; bytes[off..off + n] — внутри среза.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr().add(off), dst, n) };
    })
}

/// Объект вида `kind` в квоте пула процесса `pid` (ADR 057): `create` выдаёт номер слота.
/// Разбираемому процессу объект не создаётся (его CSpace capability не примет, AUD-04);
/// проверка без блокировки — ранний отказ, решает вставка (`insert_new`), а она откатывает.
fn charged(
    pid: u32,
    kind: crate::pool::Kind,
    create: impl FnOnce() -> Result<u32, Error>,
) -> Result<u32, Error> {
    if !accepts_caps(pid) {
        return Err(Error::BadState);
    }
    crate::pool::charged(crate::pool::of_process(pid), kind, create)
}

/// Объект памяти с пула (`MEMOBJ_CREATE`, ADR 057): весь размер зафиксирован при создании.
fn memobj_create(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    let pool = lookup(pid, a[0], ObjKind::Pool, Rights::WRITE)?;
    if a[2] != 0 {
        return Err(Error::InvalidArgs);
    }
    let id = crate::vm::create(pool.obj.id as u16, a[1])?;
    grant_new(pid, ObjKind::MemObj, Some(id), MEMOBJ_RIGHTS)
}

/// Дочерний пул (`POOL_CREATE`): лимит и квоты вырезаются у родителя.
fn pool_create(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    use aid_abi::pool::KINDS;
    let parent = lookup(pid, a[0], ObjKind::Pool, Rights::MANAGE)?;
    let n = usize::try_from(a[4])
        .ok()
        .filter(|&n| n <= KINDS)
        .ok_or(Error::InvalidArgs)?;
    let mut raw = [0u8; 4 * KINDS];
    read_user(pid, a[3], &mut raw[..4 * n])?;
    let mut quota = [0u32; KINDS];
    for (q, b) in quota.iter_mut().zip(raw.as_chunks::<4>().0).take(n) {
        *q = u32::from_le_bytes(*b);
    }
    let id = crate::pool::create(parent.obj.id as u16, a[1], a[2], quota)?;
    grant_new(pid, ObjKind::Pool, Some(u32::from(id)), POOL_RIGHTS)
}

/// Сведения о пуле (`POOL_INFO`): деньги или квота вида `x1 − 1`.
fn pool_info(pid: u32, h: u64, which: u64) -> Result<[u64; 4], Error> {
    let p = lookup(pid, h, ObjKind::Pool, Rights::INSPECT)?;
    // Разбор объектов без ссылок, идущий на других ЦП-ядрах, — до сведений.
    crate::vm::settle();
    let info = crate::pool::info(p.obj.id)?;
    match which {
        0 => Ok([info.limit, info.used, info.soft, info.peak]),
        k => {
            // Вид — от программы: индекс в таблицы квот (AUD-05).
            let k = crate::arch::index_nospec(k - 1, info.quota.len().min(info.objs.len()))
                .ok_or(Error::InvalidArgs)?;
            Ok([u64::from(info.quota[k]), u64::from(info.objs[k]), 0, 0])
        }
    }
}

/// Процесс `pid` ещё принимает capabilities (не разбирается).
fn accepts_caps(pid: u32) -> bool {
    process::get(pid).is_some_and(process::Process::accepts_caps)
}

/// Положить новую capability в CSpace процесса `pid` (под её блокировкой). Разбираемому
/// процессу — отказ (`accepts_caps`); очищенная разбором CSpace отказала бы и сама
/// (`CapError::Closed`): иначе проход опроса кольца клал бы capabilities, которые унаследует
/// следующий процесс в слоте (AUD-04). На отказе объект отпускает вызывающий — откат: квота и
/// деньги возвращаются пулу.
fn insert_new(cs: &mut crate::cap::KCSpace, pid: u32, cap: Cap) -> Result<Handle, CapError> {
    if !accepts_caps(pid) {
        return Err(CapError::Closed);
    }
    cs.insert(cap)
}

/// Новый объект ядра с capability на него у процесса `pid`.
fn grant_new(pid: u32, kind: ObjKind, id: Option<u32>, rights: Rights) -> Result<[u64; 4], Error> {
    let id = id.ok_or(Error::NoResources)?;
    let obj = ObjRef { kind, id };
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    match insert_new(&mut cs, pid, Cap::new(obj, rights)) {
        Ok(h) => Ok([h.raw(), 0, 0, 0]),
        Err(e) => {
            objs.release(obj);
            Err(cap::to_abi(e))
        }
    }
}

/// Дескриптор из регистра: старшие 32 бита — нули. В операции кольца на его месте может
/// стоять результат звена цепочки (`ring::RESULT`).
fn handle(v: u64) -> Result<Handle, Error> {
    let v = if v & aid_abi::ring::RESULT != 0 {
        crate::ring::result(v)?
    } else {
        v
    };
    Handle::from_raw(v).ok_or_else(|| cap::to_abi(CapError::InvalidHandle))
}

fn cspace(pid: u32) -> &'static crate::lock::SpinLock<crate::cap::KCSpace> {
    match process::get(pid) {
        Some(p) => &p.cspace,
        None => panic!("нет процесса {pid}"),
    }
}

/// Capability с удержанным объектом: ссылка взята под блокировкой CSpace, пока
/// capability ещё держала объект, и отпускается вместе со значением. Пока оно живо,
/// закрытие дескриптора другим потоком не уничтожит объект и не отдаст его слот новому
/// — вызов не подействует на чужой объект. Копию из слота кольца (`ring::fixed`) держит
/// сам слот на время подачи — тогда своей ссылки нет.
pub struct Held {
    granted: Granted,
    owned: bool,
}

impl Held {
    fn owned(granted: Granted) -> Held {
        Held {
            granted,
            owned: true,
        }
    }

    fn borrowed(granted: Granted) -> Held {
        Held {
            granted,
            owned: false,
        }
    }
}

impl core::ops::Deref for Held {
    type Target = Granted;

    fn deref(&self) -> &Granted {
        &self.granted
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.owned {
            cap::release_held(self.granted.obj);
        }
    }
}

/// Проверка capability для вызова: тип, права, отзыв. Объект удержан, пока жив ответ, —
/// держать его до конца операции.
///
/// Глобальную таблицу объектов (`OBJECTS`) берёт только capability с цепочкой отзыва или на
/// отзыватель: эпохи и счётчики отзывателей живут в ней. Остальным хватает своей CSpace —
/// поколение слота она проверила, а объект удерживает собственный атомарный счётчик
/// (AID Labs, гипотеза H7).
fn lookup(pid: u32, h: u64, kind: ObjKind, need: Rights) -> Result<Held, Error> {
    // Зарегистрированный дескриптор и результат звена — только в операции кольца (вне
    // подачи — неверный); обычный дескриптор проверяется одним сравнением.
    let h = if h >> 32 != 0 {
        if h & aid_abi::ring::FIXED != 0 {
            return crate::ring::fixed(pid, h & !aid_abi::ring::FIXED, kind, need)
                .map(Held::borrowed);
        }
        handle(h)?
    } else {
        Handle(h as u32)
    };
    let mut cs = cspace(pid).lock();
    if kind != ObjKind::Revoker
        && let Some(granted) = cs.lookup_simple(h, kind, need).map_err(cap::to_abi)?
    {
        // Вечный объект (часы, журнал, …) ссылок не считает — удерживать нечего.
        if !cap::counted(kind) {
            return Ok(Held::borrowed(granted));
        }
        cap::retain_object(granted.obj);
        return Ok(Held::owned(granted));
    }
    let mut objs = OBJECTS.lock();
    let granted = cs.lookup(h, kind, need, &mut *objs).map_err(cap::to_abi)?;
    objs.retain(granted.obj);
    Ok(Held::owned(granted))
}

fn handle_close(pid: u32, h: u64) -> Result<[u64; 4], Error> {
    let h = handle(h)?;
    cspace(pid)
        .lock()
        .close(h, &mut *OBJECTS.lock())
        .map_err(cap::to_abi)?;
    // Последняя ссылка на объект памяти: деньги пулу — к концу этого вызова (ADR 057).
    crate::vm::settle();
    Ok([0; 4])
}

fn handle_mint(pid: u32, h: u64, mask: u64, badge: u64, revoker: u64) -> Result<[u64; 4], Error> {
    let h = handle(h)?;
    let mask = u32::try_from(mask).map_err(|_| cap::to_abi(CapError::InvalidRights))?;
    let revoker = match revoker {
        0 => None,
        v => Some(handle(v)?),
    };
    let mut cs = cspace(pid).lock();
    let new = cs
        .mint(h, mask, badge, revoker, &mut *OBJECTS.lock())
        .map_err(cap::to_abi)?;
    Ok([new.raw(), 0, 0, 0])
}

/// `HANDLE_LIST` (ADR 061): свои действующие capabilities записями `handle_list::RECORD` байт —
/// кусками по 16 под блокировками CSpace и таблицы объектов, `write_user` — без них.
fn handle_list(pid: u32, ptr: u64, len: u64, cursor: u64) -> Result<[u64; 4], Error> {
    use aid_abi::handle_list::RECORD;
    const CHUNK: usize = 16;
    let slots = crate::cap::CSPACE_SLOTS;
    if len == 0 {
        return Ok([cspace(pid).lock().count() as u64, 0, 0, 0]);
    }
    let room = usize::try_from(len / RECORD as u64).unwrap_or(usize::MAX);
    if room == 0 {
        return Err(Error::BufferTooSmall);
    }
    let mut index = usize::try_from(cursor).map_err(|_| Error::InvalidArgs)?.max(1);
    let mut written = 0usize;
    while index < slots && written < room {
        let mut recs = [0u8; RECORD * CHUNK];
        let mut n = 0;
        {
            let mut cs = cspace(pid).lock();
            let mut objs = OBJECTS.lock();
            while n < CHUNK && written + n < room && index < slots {
                if let Some(h) = cs.handle_at(index)
                    && let Ok((kind, rights)) = cs.inspect(h, &mut *objs)
                {
                    let r = &mut recs[n * RECORD..(n + 1) * RECORD];
                    r[0..4].copy_from_slice(&h.0.to_le_bytes());
                    r[4..6].copy_from_slice(&kind.code().to_le_bytes());
                    r[8..12].copy_from_slice(&rights.bits().to_le_bytes());
                    n += 1;
                }
                index += 1;
            }
        }
        let at = ptr
            .checked_add((written * RECORD) as u64)
            .ok_or(Error::OutOfRange)?;
        write_user(pid, at, &recs[..n * RECORD])?;
        written += n;
    }
    let next = if index >= slots { 0 } else { index as u64 };
    Ok([written as u64, next, 0, 0])
}

/// `PROCESS_TERMINATE` (ADR 062): код — `i32` в 64 битах со знаком, резерв x2–x3 — нули; цель —
/// `Process` с TERMINATE (уже завершается или мёртв — `BAD_STATE`) или `Pool` с TERMINATE — все
/// процессы его поддерева (x1 ← сколько начали завершаться).
fn process_terminate(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    let code = i32::try_from(a[1] as i64).map_err(|_| Error::InvalidArgs)?;
    if a[2] != 0 || a[3] != 0 {
        return Err(Error::InvalidArgs);
    }
    let target = match lookup(pid, a[0], ObjKind::Process, Rights::TERMINATE) {
        Err(Error::WrongType) => return pool_terminate(pid, a[0], code),
        r => r?,
    };
    let victim = target.obj.id;
    let started = process::terminate_begin(victim, i64::from(code)).ok_or(Error::BadState)?;
    crate::trace::trace!(proc::terminate { pid: victim, by: pid, code: code as u64 });
    kprintln!("процесс {victim}: завершается по capability процессом {pid}, код {code}");
    kprintln!("@aid:proc-terminate pid={victim} by={pid} code={code}");
    process::terminate_end(victim, i64::from(code), started);
    Ok([0; 4])
}

/// `PROCESS_TERMINATE` по пулу (ADR 062): пул помечается навсегда, процессы поддерева завершаются
/// (запущенные — снятием потоков, не запущенные — `EXITING`, разбор с последней ссылкой).
fn pool_terminate(pid: u32, h: u64, code: i32) -> Result<[u64; 4], Error> {
    let pool = lookup(pid, h, ObjKind::Pool, Rights::TERMINATE)?;
    let id = u16::try_from(pool.obj.id).map_err(|_| Error::BadState)?;
    let mut mask = crate::pool::terminate(id)?;
    let mut count = 0u64;
    while mask != 0 {
        let victim = mask.trailing_zeros();
        mask &= mask - 1;
        if process::terminate_in_pool(victim, i64::from(code)) {
            count += 1;
            crate::trace::trace!(proc::terminate { pid: victim, by: pid, code: code as u64 });
            kprintln!("@aid:proc-terminate pid={victim} by={pid} code={code} pool={id}");
        }
    }
    kprintln!("пул {id}: завершается по capability процессом {pid}, код {code}, процессов {count}");
    Ok([count, 0, 0, 0])
}

fn handle_inspect(pid: u32, h: u64, query: u64) -> Result<[u64; 4], Error> {
    let h = handle(h)?;
    let mut cs = cspace(pid).lock();
    let c = cs.resolve(h, &mut *OBJECTS.lock()).map_err(cap::to_abi)?;
    let own = query == aid_abi::inspect::SELF && c.obj.kind == ObjKind::Process && c.obj.id == pid;
    Ok([u64::from(c.obj.kind.code()), u64::from(c.rights.bits()), u64::from(own), 0])
}

/// `PORT_BIND`: события объекта `a[1]` — наблюдателю порта `a[0]` с ключом `a[2]`; порт 0 —
/// снять привязку. Прежняя цель объекта (уведомление или порт) отпускается.
fn port_bind(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    let port = match a[0] {
        0 => None,
        h => Some(lookup(pid, h, ObjKind::Port, Rights::MANAGE)?),
    };
    let kind = {
        let h = handle(a[1])?;
        let mut cs = cspace(pid).lock();
        cs.inspect(h, &mut *OBJECTS.lock()).map_err(cap::to_abi)?.0
    };
    let need = match kind {
        ObjKind::Channel => Rights::READ,
        ObjKind::Timer | ObjKind::Interrupt | ObjKind::DmaDomain => Rights::MANAGE,
        ObjKind::Thread | ObjKind::Process => Rights::INSPECT,
        ObjKind::Pool => Rights::MANAGE,
        _ => return Err(Error::WrongType),
    };
    let obj = lookup(pid, a[1], kind, need)?;
    // Прерывание без цели не бывает: снимает привязку только закрытие.
    if port.is_none() && kind == ObjKind::Interrupt {
        return Err(Error::InvalidArgs);
    }
    // Наблюдатель держит ссылку на порт; любой отказ ниже его отпускает.
    let to = match &port {
        Some(p) => Some(Target::Port(port::attach(p.obj.id, a[2])?)),
        None => None,
    };
    let id = obj.obj.id;
    let old = match kind {
        ObjKind::Channel => return bind_channel(id, to),
        ObjKind::DmaDomain => return bind_dma(id, crate::dma::Recipient::Owner, to),
        ObjKind::Interrupt => return bind_irq(id, to.ok_or(Error::Internal)?, crate::dev::IrqRequest::default()),
        ObjKind::Timer => crate::ktimer::rebind(id, to),
        ObjKind::Thread => crate::thread::watch_exit(id, to),
        ObjKind::Pool => crate::pool::watch(id, to),
        _ => process::watch_exit(id, to),
    };
    match old {
        Ok(old) => {
            if let Some(t) = old {
                t.release();
            }
            Ok([0; 4])
        }
        Err(e) => {
            if let Some(t) = to {
                t.release();
            }
            Err(e)
        }
    }
}

fn revoker_create(pid: u32) -> Result<[u64; 4], Error> {
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    let id = objs
        .create_revoker(crate::pool::of_process(pid))
        .ok_or(Error::NoResources)?;
    let obj = ObjRef {
        kind: ObjKind::Revoker,
        id,
    };
    match insert_new(&mut cs, pid, Cap::new(obj, REVOKER_RIGHTS)) {
        Ok(h) => Ok([h.raw(), 0, 0, 0]),
        Err(e) => {
            objs.release(obj);
            Err(cap::to_abi(e))
        }
    }
}

fn revoke(pid: u32, h: u64) -> Result<[u64; 4], Error> {
    let h = handle(h)?;
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    let rv = cs
        .lookup(h, ObjKind::Revoker, Rights::MANAGE, &mut *objs)
        .map_err(cap::to_abi)?;
    if !objs.revoke(rv.obj.id) {
        return Err(Error::Internal);
    }
    Ok([0; 4])
}

/// Новый поток в процессе (по capability на процесс с MANAGE); не запущен.
fn thread_create(pid: u32, a: [u64; 4]) -> Result<[u64; 4], Error> {
    let ph = handle(a[0])?;
    let (entry, sp, arg) = (a[1], a[2], a[3]);
    let user_top = 1u64 << mm::state().va_bits;
    if entry % 4 != 0 || entry >= user_top || sp % 16 != 0 || sp == 0 || sp > user_top {
        return Err(Error::InvalidArgs);
    }
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    let target = cs
        .lookup(ph, ObjKind::Process, Rights::MANAGE, &mut *objs)
        .map_err(cap::to_abi)?
        .obj
        .id;
    if !process::is_alive(target) {
        return Err(Error::BadState);
    }
    let tid =
        thread::alloc(target, 1, thread::Start { entry, sp, arg }).ok_or(Error::NoResources)?;
    let obj = ObjRef {
        kind: ObjKind::Thread,
        id: tid,
    };
    match insert_new(&mut cs, pid, Cap::new(obj, THREAD_RIGHTS)) {
        Ok(h) => Ok([h.raw(), u64::from(tid), 0, 0]),
        Err(e) => {
            objs.release(obj);
            Err(cap::to_abi(e))
        }
    }
}

fn thread_info(pid: u32, h: u64) -> Result<[u64; 4], Error> {
    let cap = lookup(pid, h, ObjKind::Thread, Rights::INSPECT)?;
    let t = thread::get(cap.obj.id).ok_or(Error::Internal)?;
    let state = match t.state() {
        State::New => thread_state::NEW,
        State::Runnable => thread_state::RUNNABLE,
        State::Blocked => thread_state::BLOCKED,
        State::Dead | State::Free => thread_state::DEAD,
    };
    Ok([
        state,
        t.exit_code.load(Ordering::Relaxed) as u64,
        t.cpu_ns.load(Ordering::Relaxed),
        t.home().map_or(u64::MAX, |h| h as u64),
    ])
}

/// `DEBUG_WRITE`, отказанных бюджетом журнала (ADR 059): итог `@aid:log`.
static LOG_REFUSED: AtomicU64 = AtomicU64::new(0);

/// Строка программы в журнал (`DEBUG_WRITE`): не длиннее `DEBUG_WRITE_MAX` ни до, ни после
/// экранирования (длиннее — начало по знакам, x1 ← принято), с бюджета процесса (ADR 059):
/// байты обеих строк журнала — до печати, время печати (доля консоли) — после; сверх бюджета —
/// `WOULD_BLOCK` до вывода.
fn debug_write(pid: u32, h: u64, va: u64, len: u64) -> Result<[u64; 4], Error> {
    lookup(pid, h, ObjKind::Log, Rights::WRITE)?;
    let len = usize::try_from(len)
        .ok()
        .filter(|&l| l <= DEBUG_WRITE_MAX)
        .ok_or(Error::InvalidArgs)?;
    let mut buf = [0u8; DEBUG_WRITE_MAX];
    read_user(pid, va, &mut buf[..len])?;
    let text = core::str::from_utf8(&buf[..len]).map_err(|_| Error::InvalidArgs)?;
    let text = crate::console::escaped_prefix(text, DEBUG_WRITE_MAX);
    let (name, n) = process::name(pid);
    let name = core::str::from_utf8(&name[..n]).unwrap_or("?");
    let cost = crate::console::measure(format_args!("[{name}] {}\n", Escaped(text)))
        + crate::console::measure(format_args!("@aid:user name={name} text={}\n", Quoted(text)));
    let start = timer::now_ns();
    if crate::console::uart_busy() || !process::log_admit(pid, cost as u64, start) {
        LOG_REFUSED.fetch_add(1, Ordering::Relaxed);
        return Err(Error::WouldBlock);
    }
    // Текст программы — с экранированными управляющими символами: новую строку журнала (и
    // поддельную машинную строку `@aid:`) он не начнёт.
    let source = crate::klog::Source::process(process::Ident::of(pid));
    let busy = crate::console::write_fmt_from(source, format_args!("[{name}] {}\n", Escaped(text)))
        + crate::console::write_fmt_from(
            source,
            format_args!("@aid:user name={name} text={}\n", Quoted(text)),
        );
    process::log_charge_busy(pid, start, busy);
    Ok([text.len() as u64, 0, 0, 0])
}

fn schedctx_create(pid: u32) -> Result<[u64; 4], Error> {
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    let id = charged(pid, Quota::SchedCtx, || {
        schedctx::create().ok_or(Error::NoResources)
    })?;
    let obj = ObjRef {
        kind: ObjKind::SchedCtx,
        id,
    };
    match insert_new(&mut cs, pid, Cap::new(obj, THREAD_RIGHTS)) {
        Ok(h) => Ok([h.raw(), 0, 0, 0]),
        Err(e) => {
            objs.release(obj);
            Err(cap::to_abi(e))
        }
    }
}

/// Параметры контекста: нужен `SchedControl` — процессорным временем распоряжается его
/// держатель.
fn schedctx_configure(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    lookup(pid, a[0], ObjKind::SchedControl, Rights::MANAGE)?;
    let sc = lookup(pid, a[1], ObjKind::SchedCtx, Rights::MANAGE)?;
    let cores = smp::table().count.clamp(1, smp::MAX_CORES);
    let p = schedctx::Params::from_abi(a[2], a[3], a[4], a[5], a[6], cores)
        .ok_or(Error::InvalidArgs)?;
    schedctx::configure(sc.obj.id, p);
    Ok([0; 4])
}

fn schedctx_bind(pid: u32, sc_h: u64, th: u64) -> Result<[u64; 4], Error> {
    let sc = lookup(pid, sc_h, ObjKind::SchedCtx, Rights::MANAGE)?;
    let th = lookup(pid, th, ObjKind::Thread, Rights::MANAGE)?;
    match schedctx::bind(sc.obj.id, th.obj.id) {
        Ok(()) => Ok([0; 4]),
        Err(schedctx::BindError::Busy) => Err(Error::Busy),
        Err(schedctx::BindError::NoSuchThread) => Err(Error::BadState),
    }
}

/// Новый процесс из программы загрузочного пакета (раздел 8.2): своё адресное
/// пространство и ASID, перемещённые родителем capabilities в стартовом сообщении —
/// и ничего больше. Целиком или никак (19.3): до запуска потомка ничего не публикуется, и
/// любой отказ возвращает родителю всё на прежних номерах.
fn process_spawn(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    let fault = match a[6] {
        0 => 0,
        _ if !cfg!(debug_assertions) => return Err(Error::NotSupported),
        f @ (spawn_fault::START_INFO | spawn_fault::START) => f,
        _ => return Err(Error::InvalidArgs),
    };
    lookup(pid, a[0], ObjKind::BootPackage, Rights::READ)?;
    // Аргументы (x7, ADR 061) — сразу в стартовое сообщение, роли дескрипторов (ADR 063) — к
    // записям: отказ — до всякой сборки.
    let mut info = StartInfo::default();
    let mut roles = 0u32;
    if a[7] != 0 {
        let mut head = [0u8; 8];
        read_user(pid, a[7], &mut head)?;
        let len = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
        roles = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
        if len > aid_abi::ARGS_MAX {
            return Err(Error::InvalidArgs);
        }
        let mut args = [0u8; aid_abi::ARGS_MAX];
        read_user(pid, a[7].checked_add(8).ok_or(Error::OutOfRange)?, &mut args[..len])?;
        info.set_args(&args[..len]);
    }
    let len = usize::try_from(a[2])
        .ok()
        .filter(|&l| l > 0 && l <= aid_bootpkg::NAME_BYTES)
        .ok_or(Error::InvalidArgs)?;
    let mut name = [0u8; aid_bootpkg::NAME_BYTES];
    read_user(pid, a[1], &mut name[..len])?;
    let name = core::str::from_utf8(&name[..len]).map_err(|_| Error::InvalidArgs)?;
    let elf = package()
        .and_then(|p| p.find(name))
        .filter(|e| e.kind == Kind::Program)
        .ok_or(Error::NotFound)?;
    let prog = Program::parse(elf.data).map_err(|_| Error::BadState)?;
    // x4: число дескрипторов, выше — маска запечатанных (ADR 061); бит за числом — отказ.
    let n = usize::try_from(a[4] & 0xffff_ffff)
        .ok()
        .filter(|&n| (1..=SPAWN_CAPS_MAX).contains(&n))
        .ok_or(Error::InvalidArgs)?;
    let sealed = a[4] >> aid_abi::seal::SPAWN_SHIFT;
    if sealed >> n != 0 || u64::from(roles) >> (aid_abi::role::BITS as usize * n) != 0 {
        return Err(Error::InvalidArgs);
    }
    let mut raw = [0u8; 4 * SPAWN_CAPS_MAX];
    read_user(pid, a[3], &mut raw[..4 * n])?;
    let mut handles = [Handle::INVALID; SPAWN_CAPS_MAX];
    for (h, b) in handles.iter_mut().zip(raw.as_chunks::<4>().0).take(n) {
        *h = Handle(u32::from_le_bytes(*b));
    }
    let handles = &handles[..n];
    // Первый перемещаемый — пул процесса (ADR 057): держим его, пока процесс не привязан.
    let pool = lookup(pid, u64::from(handles[0].0), ObjKind::Pool, Rights::WRITE)?;
    let pool_id = pool.obj.id as u16;
    let sc = match a[5] {
        0 => None,
        h => Some(lookup(pid, h, ObjKind::SchedCtx, Rights::MANAGE)?),
    };
    // Адресное пространство, процесс и главный поток — пока без capabilities.
    let asid = process::asid_alloc().ok_or(Error::NoResources)?;
    let (mapper, entry, pages) = match load(&prog, pool_id) {
        Ok(v) => v,
        Err(_) => {
            process::asid_release(asid);
            return Err(Error::NoMemory);
        }
    };
    let child = match process::create(mapper.root, asid, pool_id) {
        Ok(child) => child,
        Err(e) => {
            process::destroy_tree(mapper.root, pool_id);
            process::asid_release(asid);
            return Err(e);
        }
    };
    process::add_pages(child, pages);
    process::set_name(child, name);
    let info_va = STACK_TOP - align_up(StartInfo::BYTES as u64, 16);
    let start = thread::Start {
        entry,
        sp: info_va,
        arg: info_va,
    };
    let Some(tid) = thread::alloc(child, 1, start) else {
        process::discard(child);
        return Err(Error::NoResources);
    };
    // Отказ до сборки: последняя ссылка на поток уйдёт вместе с ним (и привязка контекста
    // с ней), а с ней — последняя ссылка на процесс; его разберёт `process::reap` (не здесь:
    // иначе разбор был бы двойным).
    let abort = |e: Error| {
        thread::release(tid);
        Err(e)
    };
    if let Some(sc) = &sc
        && schedctx::bind(sc.obj.id, tid).is_err()
    {
        return abort(Error::Busy);
    }
    let staged = {
        let mut pcs = cspace(pid).lock();
        let mut ccs = cspace(child).lock();
        let mut objs = OBJECTS.lock();
        stage_spawn(
            &mut pcs, &mut ccs, &mut objs, (handles, sealed, roles), child, tid, &mut info,
        )
    };
    let (ph, th) = match staged {
        Ok(v) => v,
        Err(e) => return abort(e),
    };
    // Дальше отказ откатывает собранное: ссылку на поток держит скрытый дескриптор.
    let wrote = fault != spawn_fault::START_INFO
        && copy_in(&process::mapper(child), info_va, &info.to_bytes()).is_ok();
    let started = wrote && fault != spawn_fault::START && sched::start(tid);
    {
        let mut pcs = cspace(pid).lock();
        let mut objs = OBJECTS.lock();
        if started {
            // Потомок работает: дескрипторы — родителю, перемещённое уходит от него насовсем.
            pcs.unhide(ph);
            pcs.unhide(th);
            for &h in handles {
                pcs.drop_hidden(h, &mut *objs);
            }
        } else {
            // Родителю — всё на прежних номерах; копии в CSpace потомка разберёт
            // `process::reap` вместе с ним (последняя ссылка уходит с дескрипторами).
            for &h in handles {
                pcs.unhide(h);
            }
            pcs.drop_hidden(th, &mut *objs);
            pcs.drop_hidden(ph, &mut *objs);
        }
    }
    if !started {
        if fault == 0 {
            kprintln!("процесс {child}: стартовое сообщение или запуск не удались — откат");
        } else {
            kprintln!("процесс {child}: заказанный отказ {fault} — откат");
        }
        return Err(Error::Internal);
    }
    kprintln!(
        "процесс {child} ({name}): {} байт ELF, кадров {pages}, передано capabilities {n}, главный поток {tid}",
        elf.data.len()
    );
    crate::trace::trace!(proc::spawn { pid: child, thread: tid });
    kprintln!("@aid:proc-spawn pid={child} name={name} caps={n} pages={pages} thread={tid}");
    Ok([ph.raw(), th.raw(), 0, 0])
}

/// Сборка `PROCESS_SPAWN` без публикации (19.3) под блокировками CSpace родителя, CSpace
/// потомка (её ещё никто не видит) и таблицы объектов. Перемещаемые capabilities родитель
/// скрывает (слоты держатся, дескрипторы их не находят), потомок получает копии — каждой
/// своя ссылка; дескрипторы процесса и потока ложатся родителю тоже скрытыми — ссылку на
/// поток переносит его дескриптор. Решает запуск: успех открывает дескрипторы и снимает
/// скрытое, отказ — наоборот. Отказ здесь возвращает всё, кроме ссылки на поток (её
/// отпускает вызывающий) и копий у потомка (их разберут с ним). Бит i `sealed` — копия i-й
/// приходит потомку запечатанной (без TRANSFER, ADR 061); скрытая у родителя — как была.
/// `roles` — роли записей стартового сообщения (`aid_abi::role`, ADR 063).
fn stage_spawn(
    pcs: &mut cap::KCSpace,
    ccs: &mut cap::KCSpace,
    objs: &mut cap::KernelObjects,
    (handles, sealed, roles): (&[Handle], u64, u32),
    child: u32,
    tid: u32,
    info: &mut StartInfo,
) -> Result<(Handle, Handle), Error> {
    for (i, &h) in handles.iter().enumerate() {
        let cap = pcs.resolve(h, objs).map_err(cap::to_abi)?;
        if !cap.rights.contains(Rights::TRANSFER) {
            return Err(Error::AccessDenied);
        }
        if handles[..i].contains(&h) {
            return Err(Error::InvalidArgs);
        }
    }
    // Перемещаемое уходит от родителя только с успехом: места под два дескриптора — свои.
    if pcs.capacity() - pcs.count() < 2 {
        return Err(Error::NoResources);
    }
    let proc_obj = ObjRef {
        kind: ObjKind::Process,
        id: child,
    };
    let th_obj = ObjRef {
        kind: ObjKind::Thread,
        id: tid,
    };
    let mut hidden = 0;
    let mut staged = Ok(());
    for (i, &h) in handles.iter().enumerate() {
        let cap = match pcs.hide(h, Rights::TRANSFER, objs) {
            Ok(cap) => cap,
            Err(e) => {
                staged = Err(cap::to_abi(e));
                break;
            }
        };
        hidden += 1;
        let cap = if sealed >> i & 1 != 0 { cap.sealed() } else { cap };
        match ccs.insert(cap) {
            Ok(ch) => {
                objs.retain(cap.obj);
                info.push_role(cap.obj.kind.code(), aid_abi::role::of(roles, i), ch.0);
            }
            Err(e) => {
                staged = Err(cap::to_abi(e));
                break;
            }
        }
    }
    let ph = staged.and_then(|()| {
        pcs.insert_hidden(Cap::new(proc_obj, THREAD_RIGHTS))
            .map_err(cap::to_abi)
    });
    if let Ok(ph) = ph {
        objs.retain(proc_obj);
        match pcs.insert_hidden(Cap::new(th_obj, THREAD_RIGHTS)) {
            Ok(th) => return Ok((ph, th)),
            Err(_) => {
                pcs.drop_hidden(ph, objs);
            }
        }
    }
    for &h in &handles[..hidden] {
        pcs.unhide(h);
    }
    Err(ph.err().unwrap_or(Error::NoResources))
}

/// Обработчик исключений потока или процесса (`ep` = 0 — снять).
fn exception_set(pid: u32, target: u64, ep: u64) -> Result<[u64; 4], Error> {
    let th = handle(target)?;
    let cap = {
        let mut cs = cspace(pid).lock();
        let mut objs = OBJECTS.lock();
        let cap = cs.resolve(th, &mut *objs).map_err(cap::to_abi)?;
        objs.retain(cap.obj);
        Held::owned(cap.granted())
    };
    // Сначала тип, затем права — как у всех вызовов (CSpace::lookup).
    let target = match cap.obj.kind {
        ObjKind::Thread => crate::excmsg::Target::Thread(cap.obj.id),
        ObjKind::Process => crate::excmsg::Target::Process(cap.obj.id),
        _ => return Err(cap::to_abi(CapError::WrongType)),
    };
    if !cap.rights.contains(Rights::MANAGE) {
        return Err(cap::to_abi(CapError::AccessDenied));
    }
    let handler = match ep {
        0 => None,
        h => Some(lookup(pid, h, ObjKind::Endpoint, Rights::WRITE)?),
    };
    crate::excmsg::set(target, handler.as_ref().map(|c| (c.obj.id, c.badge)));
    Ok([0; 4])
}

/// Отобразить объект памяти в процесс: права отображения не шире capability объекта.
/// Собственное адресное пространство живёт до конца текущего потока.
/// Чужое закрепляется на весь синхронный вызов. Кольцо не имеет потока.
fn region_call(pid: u32, caller: Option<u32>, nr: u64, a: [u64; 8]) -> Result<[u64; 4], Error> {
    if nr == sys::ASPACE_MAP {
        return aspace_map(pid, a, false, caller).map(|(v, _)| v);
    }
    let h = lookup(pid, a[0], ObjKind::Process, Rights::MANAGE)?;
    let target = h.obj.id;
    let owner = caller.filter(|_| target == pid);
    pinned(target, || match nr {
        sys::ASPACE_UNMAP => crate::vm::unmap(target, a[1], a[2], owner),
        sys::ASPACE_PROTECT => crate::vm::protect(target, a[1], a[2], a[3], owner),
        _ => Err(Error::InvalidArgs),
    })?;
    if nr == sys::ASPACE_UNMAP && !owner.is_some_and(crate::vm::work::ready) {
        crate::vm::settle();
    }
    Ok([0; 4])
}

/// `undo` — звено цепочки с откатом: только в себя или в процесс, которому ещё не запускали
/// поток (до конца цепочки отображение видит одна программа), с действием для отката.
fn aspace_map(
    pid: u32,
    a: [u64; 8],
    undo: bool,
    caller: Option<u32>,
) -> Result<([u64; 4], Option<Undo>), Error> {
    let target = lookup(pid, a[0], ObjKind::Process, Rights::MANAGE)?;
    let mo = lookup(pid, a[1], ObjKind::MemObj, Rights::MAP)?;
    let t = target.obj.id;
    if undo && t != pid && !process::unstarted(t) {
        return Err(Error::InvalidArgs);
    }
    let mut max = 0;
    for (right, prot) in [
        (Rights::READ, aid_abi::vm::PROT_READ),
        (Rights::WRITE, aid_abi::vm::PROT_WRITE),
        (Rights::EXECUTE, aid_abi::vm::PROT_EXEC),
    ] {
        if mo.rights.contains(right) {
            max |= prot;
        }
    }
    let version = pinned(t, || {
        crate::vm::map(
            t,
            mo.obj.id,
            a[2],
            a[3],
            a[4],
            a[5],
            max,
            caller.filter(|_| t == pid),
        )
    })?;
    let undo = undo.then(|| {
        process::retain(t);
        Undo::Mapped {
            pid: t,
            va: a[2],
            len: a[4],
            version,
        }
    });
    Ok(([0; 4], undo))
}

/// Изменить регионы процесса `pid` — с закреплённым адресным пространством. Ссылка на
/// процесс держит его слот, но не жизнь: без закрепления разбор (`vm::Reclaim`,
/// `free_aspace`) шёл бы одновременно, регион, добавленный после снятия регионов, достался
/// бы новому процессу в том же слоте, а страницы ложились бы в освобождаемые таблицы.
/// Процесс уже разбирается — `BAD_STATE`.
fn pinned<R>(pid: u32, f: impl FnOnce() -> Result<R, Error>) -> Result<R, Error> {
    if !process::pin_aspace(pid) {
        return Err(Error::BadState);
    }
    let r = f();
    process::unpin_aspace(pid);
    r
}

/// Имя для журнала из памяти программы: 1..=16 байт `[A-Za-z0-9_.-]`.
fn name_arg(
    pid: u32,
    ptr: u64,
    len: u64,
    buf: &mut [u8; process::NAME_MAX],
) -> Result<usize, Error> {
    let len = usize::try_from(len)
        .ok()
        .filter(|&l| l > 0 && l <= process::NAME_MAX)
        .ok_or(Error::InvalidArgs)?;
    read_user(pid, ptr, &mut buf[..len])?;
    // Имя печатается в строках журнала как есть (`@aid:proc-create name=…`, `[имя] …`):
    // перевод строки, пробел или `=` подделали бы событие или его поля (N2).
    if !buf[..len]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(Error::InvalidArgs);
    }
    Ok(len)
}

/// Пустой процесс: адресное пространство без отображений, пустая CSpace, без потоков.
fn process_create(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    let pool = lookup(pid, a[0], ObjKind::Pool, Rights::WRITE)?;
    let pool_id = pool.obj.id as u16;
    let mut name = [0u8; process::NAME_MAX];
    let len = name_arg(pid, a[1], a[2], &mut name)?;
    let name = core::str::from_utf8(&name[..len]).map_err(|_| Error::InvalidArgs)?;
    let asid = process::asid_alloc().ok_or(Error::NoResources)?;
    let mm = mm::state();
    let mut s = FrameStore::user(mm.granule, mm.linear_offset, pool_id);
    let Ok(mapper) = Mapper::new(&mut s, mm.granule, mm.va_bits) else {
        process::asid_release(asid);
        return Err(Error::NoMemory);
    };
    let child = match process::create(mapper.root, asid, pool_id) {
        Ok(child) => child,
        Err(e) => {
            process::destroy_tree(mapper.root, pool_id);
            process::asid_release(asid);
            return Err(e);
        }
    };
    process::add_pages(child, s.count as u64);
    process::set_name(child, name);
    let obj = ObjRef {
        kind: ObjKind::Process,
        id: child,
    };
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    match insert_new(&mut cs, pid, Cap::new(obj, THREAD_RIGHTS)) {
        Ok(h) => {
            objs.retain(obj);
            kprintln!("@aid:proc-create pid={child} name={name}");
            Ok([h.raw(), 0, 0, 0])
        }
        Err(e) => {
            drop(objs);
            drop(cs);
            process::discard(child);
            Err(cap::to_abi(e))
        }
    }
}

/// Переместить capability в CSpace процесса (обе CSpace — в порядке номеров процессов,
/// чтобы встречные передачи не заперли друг друга). `undo` — звено цепочки с откатом: только
/// в процесс, которому ещё не запускали поток; у отправителя capability не уходит, а
/// скрывается до исхода цепочки (`Undo::Given`).
fn handle_give(
    pid: u32,
    target_h: u64,
    h: u64,
    flags: u64,
    undo: bool,
) -> Result<([u64; 4], Option<Undo>), Error> {
    // x2: 0 или печать (ADR 061) — копия приходит без TRANSFER.
    let seal = match flags {
        0 => false,
        aid_abi::seal::GIVE => true,
        _ => return Err(Error::InvalidArgs),
    };
    let target_cap = lookup(pid, target_h, ObjKind::Process, Rights::MANAGE)?;
    let target = target_cap.obj.id;
    let h = handle(h)?;
    if target == pid {
        return Err(Error::InvalidArgs);
    }
    let (first, second) = if pid < target {
        (pid, target)
    } else {
        (target, pid)
    };
    let mut a = cspace(first).lock();
    let mut b = cspace(second).lock();
    let (from, to) = if pid < target {
        (&mut *a, &mut *b)
    } else {
        (&mut *b, &mut *a)
    };
    // Под блокировкой CSpace приёмника: разобранному процессу capability не отдаётся.
    if !process::get(target).is_some_and(process::Process::accepts_caps) {
        return Err(Error::BadState);
    }
    // CSpace ещё не запущенного приёмника — контейнер (`nest`).
    let unstarted = process::unstarted(target);
    if undo && !unstarted {
        return Err(Error::InvalidArgs);
    }
    if unstarted {
        nest::movable(&from.get(h).map_err(cap::to_abi)?)?;
    }
    let mut objs = OBJECTS.lock();
    if !undo {
        let new = aid_cap::transfer(from, h, to, &mut *objs, seal).map_err(cap::to_abi)?;
        return Ok(([new.raw(), 0, 0, 0], None));
    }
    let cap = from
        .hide(h, Rights::TRANSFER, &mut *objs)
        .map_err(cap::to_abi)?;
    match to.insert(if seal { cap.sealed() } else { cap }) {
        Ok(copy) => {
            // У копии своя ссылка на объект; скрытая держит свою до исхода цепочки.
            objs.retain(cap.obj);
            process::retain(target);
            Ok((
                [copy.raw(), 0, 0, 0],
                Some(Undo::Given {
                    from: pid,
                    h: h.0,
                    to: target,
                    copy: copy.0,
                }),
            ))
        }
        Err(e) => {
            from.unhide(h);
            Err(cap::to_abi(e))
        }
    }
}

/// Прочитать запись загрузочного пакета в память программы.
fn bootpkg_read(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    lookup(pid, a[0], ObjKind::BootPackage, Rights::READ)?;
    let mut name = [0u8; aid_bootpkg::NAME_BYTES];
    let len = usize::try_from(a[2])
        .ok()
        .filter(|&l| l > 0 && l <= aid_bootpkg::NAME_BYTES)
        .ok_or(Error::InvalidArgs)?;
    read_user(pid, a[1], &mut name[..len])?;
    let name = core::str::from_utf8(&name[..len]).map_err(|_| Error::InvalidArgs)?;
    let entry = package()
        .and_then(|p| p.find(name))
        .ok_or(Error::NotFound)?;
    let size = entry.data.len();
    let offset = usize::try_from(a[3])
        .ok()
        .filter(|&o| o <= size)
        .ok_or(Error::OutOfRange)?;
    let count = usize::try_from(a[5])
        .unwrap_or(usize::MAX)
        .min(size - offset);
    write_user(pid, a[4], &entry.data[offset..offset + count])?;
    Ok([count as u64, size as u64, 0, 0])
}

// Пределы пакета в ABI — те же, что у разборщика.
const _: () = assert!(
    aid_abi::bootpkg::NAME_BYTES == aid_bootpkg::NAME_BYTES
        && aid_abi::bootpkg::ENTRIES_MAX == aid_bootpkg::MAX_ENTRIES
        && aid_abi::bootpkg::PROGRAM == aid_bootpkg::Kind::Program as u64
        && aid_abi::bootpkg::MANIFEST == aid_bootpkg::Kind::Manifest as u64
        && aid_abi::bootpkg::DATA == aid_bootpkg::Kind::Data as u64
);

/// Запись пакета по номеру (`BOOTPKG_LIST`, ADR 063): имя — в буфер программы.
fn bootpkg_list(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    lookup(pid, a[0], ObjKind::BootPackage, Rights::READ)?;
    let pkg = package().ok_or(Error::NotFound)?;
    // Номер от программы — смещение записи в памяти пакета: без спекуляции за край (AUD-05).
    let entry = crate::arch::index_nospec(a[1], pkg.len())
        .and_then(|i| pkg.get(i))
        .ok_or(Error::NotFound)?;
    let name = entry.name.as_bytes();
    if usize::try_from(a[3]).map_or(true, |l| l < name.len()) {
        return Err(Error::BufferTooSmall);
    }
    write_user(pid, a[2], name)?;
    Ok([name.len() as u64, entry.kind as u64, entry.data.len() as u64, 0])
}

/// Канал: два конца — две capability у вызывающего.
fn channel_create(pid: u32) -> Result<[u64; 4], Error> {
    let e0 = charged(pid, Quota::Channel, || {
        crate::channel::create().map(|(e0, _)| e0 >> 1)
    })? << 1;
    let e1 = e0 | 1;
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    let obj = |id| ObjRef {
        kind: ObjKind::Channel,
        id,
    };
    match insert_new(&mut cs, pid, Cap::new(obj(e0), CHANNEL_RIGHTS)) {
        Ok(h0) => match insert_new(&mut cs, pid, Cap::new(obj(e1), CHANNEL_RIGHTS)) {
            Ok(h1) => Ok([h0.raw(), h1.raw(), 0, 0]),
            Err(e) => {
                let _ = cs.close(h0, &mut *objs);
                objs.release(obj(e1));
                Err(cap::to_abi(e))
            }
        },
        Err(e) => {
            objs.release(obj(e0));
            objs.release(obj(e1));
            Err(cap::to_abi(e))
        }
    }
}

/// Записать сообщение: capabilities изымаются из CSpace писателя только после того, как
/// сообщение встало в очередь (всё — под блокировкой CSpace).
fn channel_write(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    use aid_abi::channel::{CAPS_MAX, DATA_MAX};
    let len = usize::try_from(a[2])
        .ok()
        .filter(|&l| l <= DATA_MAX)
        .ok_or(Error::InvalidArgs)?;
    let n = usize::try_from(a[4])
        .ok()
        .filter(|&n| n <= CAPS_MAX)
        .ok_or(Error::InvalidArgs)?;
    let mut data = [0u8; DATA_MAX];
    read_user(pid, a[1], &mut data[..len])?;
    let mut raw = [0u8; 4 * CAPS_MAX];
    if n > 0 {
        read_user(pid, a[3], &mut raw[..4 * n])?;
    }
    let mut handles = [Handle::INVALID; CAPS_MAX];
    for (h, b) in handles.iter_mut().zip(raw.as_chunks::<4>().0).take(n) {
        *h = Handle(u32::from_le_bytes(*b));
    }
    let handles = &handles[..n];
    let end_h = handle(a[0])?;
    // Вложение контейнеров проверяется под `nest::LOCK`, а он берётся до CSpace: увидев
    // контейнер среди capabilities без него, проход начинается заново уже с ним.
    let mut nesting = None;
    let (held, pushed) = loop {
        let mut cs = cspace(pid).lock();
        let mut objs = OBJECTS.lock();
        let end_cap = cs
            .lookup(end_h, ObjKind::Channel, Rights::WRITE, &mut *objs)
            .map_err(cap::to_abi)?;
        let end = end_cap.obj;
        let mut caps = [Cap::NULL; CAPS_MAX];
        for (i, &h) in handles.iter().enumerate() {
            let c = cs.resolve(h, &mut *objs).map_err(cap::to_abi)?;
            if !c.rights.contains(Rights::TRANSFER) {
                return Err(Error::AccessDenied);
            }
            // Конец нельзя отправить в собственный канал; дескриптор — не дважды.
            if handles[..i].contains(&h)
                || c.obj.kind == ObjKind::Channel && c.obj.id >> 1 == end.id >> 1
            {
                return Err(Error::InvalidArgs);
            }
            nest::movable(&c)?;
            caps[i] = c;
        }
        let caps = &caps[..n];
        if caps.iter().any(|c| nest::is_container(c.obj.kind)) {
            if nesting.is_none() {
                drop(objs);
                drop(cs);
                nesting = Some(nest::LOCK.lock());
                continue;
            }
            // Сообщение ляжет в очередь другого конца: достижимый из передаваемых, он
            // замкнул бы цикл.
            let into = ObjRef {
                kind: ObjKind::Channel,
                id: end.id ^ 1,
            };
            if nest::reaches(caps, into) {
                return Err(Error::InvalidArgs);
            }
        }
        // Конец удержан до конца вызова: доставка читателю идёт уже без блокировок, и
        // канал не должен уйти из-под неё.
        objs.retain(end);
        let held = Held::owned(end_cap);
        let pushed = crate::channel::push_msg(end.id, &data[..len], caps)?;
        for &h in handles {
            // Проверено выше под той же блокировкой: изъятие не откажет.
            let _ = cs.take(h, &mut *objs);
        }
        break (held, pushed);
    };
    // Доставка ниже сама берёт `nest::LOCK` для сообщения с контейнерами.
    drop(nesting);
    let end = held.obj;
    if let Some(r) = pushed.reader {
        crate::channel::complete_for(end.id ^ 1, r);
    }
    if pushed.pump {
        crate::channel::pump(end.id ^ 1);
    }
    if let Some(t) = pushed.bind {
        t.fire(aid_abi::port::READABLE, len as u64);
    }
    Ok([0; 4])
}

/// Цель «уведомление `n`, биты `bits`» со своей ссылкой и поколением уведомления (ADR 042):
/// событие по устаревшей цели не попадёт в новое уведомление в том же слоте. Вызывающий
/// держит уведомление (`Held`), пока она создаётся.
fn notify_target(n: u32, bits: u64) -> Target {
    notify::retain(n);
    Target::Notify {
        id: n,
        bits,
        generation: notify::generation(n),
    }
}

/// Привязать конец канала к уведомлению (привязка держит ссылку на уведомление).
fn channel_bind(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    let end = lookup(pid, a[0], ObjKind::Channel, Rights::READ)?;
    let to = match a[1] {
        0 => None,
        h => {
            // Ссылку привязки — пока держим свою (`Held`): иначе закрытие дескриптора другим
            // потоком освободило бы уведомление до `retain`.
            let n = lookup(pid, h, ObjKind::Notification, Rights::SIGNAL)?;
            Some(notify_target(n.obj.id, a[2]))
        }
    };
    bind_channel(end.obj.id, to)
}

/// Конец канала `end` — к цели `to` (её ссылку вызывающий уже взял); уже верные сигналы —
/// новой цели сразу, прежняя привязка отпускается.
fn bind_channel(end: u32, to: Option<Target>) -> Result<[u64; 4], Error> {
    let (old, now) = match crate::channel::bind(end, to) {
        Ok(v) => v,
        Err(e) => {
            if let Some(t) = to {
                t.release();
            }
            return Err(e);
        }
    };
    if let Some(t) = old {
        t.release();
    }
    if let Some(t) = to.filter(|_| now != 0) {
        t.fire(now, 0);
    }
    Ok([0; 4])
}

/// Таймер, привязанный к уведомлению.
fn timer_create(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    // Без уведомления — таймер без цели: её даст `PORT_BIND`.
    let target = match a[0] {
        0 => None,
        h => {
            let n = lookup(pid, h, ObjKind::Notification, Rights::SIGNAL)?;
            Some(notify_target(n.obj.id, a[1]))
        }
    };
    match charged(pid, Quota::Timer, || crate::ktimer::create(target)) {
        Ok(id) => grant_new(pid, ObjKind::Timer, Some(id), TIMER_RIGHTS),
        Err(e) => {
            if let Some(t) = target {
                t.release();
            }
            Err(e)
        }
    }
}

/// Кольцо в объекте памяти; ссылку на объект держит кольцо.
/// `RING_REGISTER` (11.4): копия capability `h` (право `DUPLICATE`) — в слот `slot` кольца;
/// `h` = 0 — очистить слот. Кольцо в слот не кладётся: копия держит объект, и кольцо,
/// державшее себя — прямо или через другое кольцо, — не освободилось бы никогда.
fn ring_register(pid: u32, ring: u64, slot: u64, h: u64) -> Result<[u64; 4], Error> {
    // Вложение проверяется под `nest::LOCK` — он берётся до CSpace и держится до записи в
    // слот.
    let _nesting = (h != 0).then(|| nest::LOCK.lock());
    let ring = lookup(pid, ring, ObjKind::Ring, Rights::WRITE)?;
    let slot = crate::arch::index_nospec(slot, aid_abi::ring::FIXED_MAX as usize)
        .ok_or(Error::InvalidArgs)?;
    let copy = if h == 0 {
        None
    } else {
        let h = handle(h)?;
        let mut cs = cspace(pid).lock();
        let mut objs = OBJECTS.lock();
        let cap = cs.resolve(h, &mut *objs).map_err(cap::to_abi)?;
        if !cap.rights.contains(Rights::DUPLICATE) {
            return Err(cap::to_abi(CapError::AccessDenied));
        }
        if cap.obj.kind == ObjKind::Ring {
            return Err(Error::InvalidArgs);
        }
        nest::movable(&cap)?;
        // Конец канала, из которого достижимо само кольцо, замкнул бы цикл.
        if nest::reaches(core::slice::from_ref(&cap), ring.obj) {
            return Err(Error::InvalidArgs);
        }
        objs.retain(cap.obj);
        Some(cap)
    };
    if let Err(e) = crate::ring::register(ring.obj.id, pid, slot, copy) {
        if let Some(cap) = copy {
            cap::release_held(cap.obj);
        }
        return Err(e);
    }
    Ok([0; 4])
}

/// `RING_POLL`: режим опроса кольца на ЦП-ядре (ЦП-ядро — ресурс системы: нужна
/// `SchedControl`, как для привязки контекста планирования к ЦП-ядру).
fn ring_poll(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    let ring = lookup(pid, a[0], ObjKind::Ring, Rights::WRITE)?;
    lookup(pid, a[1], ObjKind::SchedControl, Rights::MANAGE)?;
    let target = if a[2] == aid_abi::ANY_CORE {
        None
    } else {
        let core = crate::arch::index_nospec(a[2], smp::MAX_CORES)
            .filter(|&c| {
                percore::get(c).is_some_and(|core| core.online.load(Ordering::Acquire) != 0)
                    && percore::data_of(c).is_some()
            })
            .ok_or(Error::InvalidArgs)?;
        let idle = match a[3] {
            0 => aid_abi::ring::POLL_IDLE_NS,
            ns if ns <= aid_abi::ring::POLL_IDLE_MAX_NS => ns,
            _ => return Err(Error::InvalidArgs),
        };
        Some((core, idle))
    };
    crate::ring::set_poll(ring.obj.id, pid, target)?;
    Ok([0; 4])
}

fn ring_create(pid: u32, mo: u64, entries: u64) -> Result<[u64; 4], Error> {
    let entries = u32::try_from(entries).map_err(|_| Error::InvalidArgs)?;
    // Страницы кольца отдаются ядру — объект закрепляется навсегда (возврат памяти и уменьшение
    // — `BAD_STATE`): это распоряжение объектом, нужно `MANAGE` (AUD-07). Получатель общей
    // памяти без `MANAGE` владельца так не обезоружит.
    let mo = lookup(pid, mo, ObjKind::MemObj, PIN_RIGHTS)?;
    // Квота — до ссылки на объект памяти: отказ квоты ничего не держит (ADR 057).
    let pool = crate::pool::of_process(pid);
    crate::pool::take(pool, Quota::Ring)?;
    // Своя ссылка кольца на объект памяти (`ring::create` отпустит её при отказе).
    crate::vm::retain(mo.obj.id);
    match crate::ring::create(mo.obj.id, entries) {
        Ok(id) => {
            crate::pool::bind(Quota::Ring, id, pool);
            grant_new(pid, ObjKind::Ring, Some(id), RING_RIGHTS)
        }
        Err(e) => {
            crate::pool::untake(pool, Quota::Ring);
            Err(e)
        }
    }
}

/// Взять устройство: capability на его регистры, на его прерывание и — у устройства за
/// SMMU — на его домен DMA.
fn device_claim(pid: u32, devs: u64, index: u64, dma: u64) -> Result<[u64; 4], Error> {
    // Устройство прежнего владельца свободно только после разбора его домена и линии (MDI-12).
    settle_teardowns();
    lookup(pid, devs, ObjKind::Devices, Rights::MANAGE)?;
    // Право доверенного DMA — явное решение политики для функции PCI мимо SMMU.
    let trusted = dma != 0;
    if trusted {
        lookup(pid, dma, ObjKind::Dma, Rights::MANAGE)?;
    }
    let i = u32::try_from(index).map_err(|_| Error::NotFound)?;
    let domain = crate::dev::claim(i, trusted, process::Ident::of(pid))?.map(|id| ObjRef {
        kind: ObjKind::DmaDomain,
        id,
    });
    let mmio = ObjRef {
        kind: ObjKind::Mmio,
        id: i,
    };
    let irq = ObjRef {
        kind: ObjKind::Interrupt,
        id: i,
    };
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    // Разбираемому процессу (его CSpace закрыта, AUD-04) или без места — откат взятия.
    let refused = if cs.is_closed() || !accepts_caps(pid) {
        Some(Error::BadState)
    } else if cs.capacity() - cs.count() < 2 + usize::from(domain.is_some()) {
        Some(Error::NoResources)
    } else {
        None
    };
    if let Some(e) = refused {
        drop(cs);
        objs.release(mmio);
        objs.release(irq);
        if let Some(d) = domain {
            objs.release(d);
        }
        return Err(e);
    }
    let rights = ROOT_RIGHTS
        .union(Rights::READ)
        .union(Rights::WRITE)
        .union(Rights::MANAGE);
    // Место и открытость CSpace проверены под её блокировкой: вставки не откажут.
    let hm = cs.insert(Cap::new(mmio, rights)).map_err(cap::to_abi)?;
    let hi = cs.insert(Cap::new(irq, rights)).map_err(cap::to_abi)?;
    let hd = match domain {
        Some(d) => cs
            .insert(Cap::new(d, DMA_DOMAIN_RIGHTS))
            .map_err(cap::to_abi)?
            .raw(),
        None => 0,
    };
    Ok([hm.raw(), hi.raw(), hd, 0])
}

/// Отказы домена DMA — в уведомление (привязка держит ссылку на него); 0 — снять.
fn dma_bind(pid: u32, dom_h: u64, notif_h: u64, bits: u64) -> Result<[u64; 4], Error> {
    let dom = lookup(pid, dom_h, ObjKind::DmaDomain, Rights::MANAGE)?;
    let target = match notif_h {
        0 => None,
        h => {
            let n = lookup(pid, h, ObjKind::Notification, Rights::SIGNAL)?;
            Some(notify_target(n.obj.id, bits))
        }
    };
    bind_dma(dom.obj.id, crate::dma::Recipient::Owner, target)
}

/// У драйвера нет MANAGE на домен. Замена его получателя не даёт
/// возможности отключить надзор. Все проверки до захвата ссылки на цель.
fn dma_watch(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    use aid_abi::dma::PORT;
    let domain = lookup(pid, a[0], ObjKind::DmaDomain, Rights::WAIT)?;
    if a[4..] != [0; 4] {
        return Err(Error::InvalidArgs);
    }
    let target = match (a[1], a[2], a[3]) {
        (0, 0, 0) => None,
        (0, _, _) | (_, 0, 0) => return Err(Error::InvalidArgs),
        (h, bits, 0) => {
            let n = lookup(pid, h, ObjKind::Notification, Rights::SIGNAL)?;
            Some(notify_target(n.obj.id, bits))
        }
        (h, key, PORT) => {
            let p = lookup(pid, h, ObjKind::Port, Rights::MANAGE)?;
            Some(Target::Port(port::attach(p.obj.id, key)?))
        }
        _ => return Err(Error::InvalidArgs),
    };
    bind_dma(domain.obj.id, crate::dma::Recipient::Driver, target)
}

/// Домен DMA `dom` — к цели `to` (её ссылку вызывающий уже взял); прежняя отпускается.
fn bind_dma(dom: u32, who: crate::dma::Recipient, to: Option<Target>) -> Result<[u64; 4], Error> {
    match crate::dma::bind(dom, who, to) {
        Ok(old) => {
            if let Some(t) = old {
                t.release();
            }
            Ok([0; 4])
        }
        Err(e) => {
            if let Some(t) = to {
                t.release();
            }
            Err(e)
        }
    }
}

/// Отобразить объект памяти в домен DMA: права устройства не шире прав capability объекта.
fn dma_map(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    let fault = match a[6] {
        0 => 0,
        _ if !cfg!(debug_assertions) => return Err(Error::NotSupported),
        f @ aid_abi::dma_fault::ROLLBACK => f,
        _ => return Err(Error::InvalidArgs),
    };
    let domain = lookup(pid, a[0], ObjKind::DmaDomain, Rights::MAP)?;
    let prot = a[5];
    let (read, write) = (aid_abi::vm::PROT_READ, aid_abi::vm::PROT_WRITE);
    if prot & !(read | write) != 0 || prot & read == 0 {
        return Err(Error::InvalidArgs);
    }
    // Страницы отдаются устройству — объект закрепляется (AUD-07): `MANAGE`, как у кольца.
    let mut need = Rights::MAP.union(Rights::READ).union(Rights::MANAGE);
    if prot & write != 0 {
        need = need.union(Rights::WRITE);
    }
    let mo = lookup(pid, a[1], ObjKind::MemObj, need)?;
    crate::dma::map(
        domain.obj.id,
        mo.obj.id,
        a[2],
        a[3],
        a[4],
        prot & write != 0,
        fault,
    )?;
    Ok([0; 4])
}

/// Привязать прерывание устройства к уведомлению (привязка держит ссылку на него).
fn irq_bind(pid: u32, irq_h: u64, notif_h: u64, bits: u64) -> Result<[u64; 4], Error> {
    let dev = lookup(pid, irq_h, ObjKind::Interrupt, Rights::MANAGE)?;
    let notif = lookup(pid, notif_h, ObjKind::Notification, Rights::SIGNAL)?;
    bind_irq(dev.obj.id, notify_target(notif.obj.id, bits), crate::dev::IrqRequest::default())
}

fn irq_vector_bind(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    let irq = lookup(pid, a[0], ObjKind::Interrupt, Rights::MANAGE)?;
    let event = u16::try_from(a[3]).map_err(|_| Error::OutOfRange)?;
    let cpu = if a[4] == aid_abi::ANY_CORE {
        None
    } else {
        Some(crate::arch::index_nospec(a[4], smp::MAX_CORES).ok_or(Error::OutOfRange)?)
    };
    let to = match a[5] {
        0 => {
            let n = lookup(pid, a[1], ObjKind::Notification, Rights::SIGNAL)?;
            notify_target(n.obj.id, a[2])
        }
        aid_abi::irq::PORT => {
            let p = lookup(pid, a[1], ObjKind::Port, Rights::MANAGE)?;
            Target::Port(port::attach(p.obj.id, a[2])?)
        }
        _ => return Err(Error::InvalidArgs),
    };
    bind_irq(irq.obj.id, to, crate::dev::IrqRequest { event, cpu, explicit: true })
}

/// Прерывание устройства `dev` — к цели `to` (её ссылку вызывающий уже взял); прежняя
/// отпускается.
fn bind_irq(dev: u32, to: Target, request: crate::dev::IrqRequest) -> Result<[u64; 4], Error> {
    match crate::dev::irq_bind(dev, to, request) {
        Ok(old) => {
            if let Some(t) = old {
                t.release();
            }
            Ok([0; 4])
        }
        Err(e) => {
            to.release();
            Err(e)
        }
    }
}
