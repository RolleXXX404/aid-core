// SPDX-License-Identifier: Apache-2.0
//! Пространство пользователя (вехи M2.1–M2.4): загрузка ELF в адресное пространство
//! EL0, процессы из загрузочного пакета (init и `PROCESS_SPAWN`), системные вызовы через
//! capabilities, потоки, IPC.

mod channels;
mod devices;
mod dispatch;
mod handles;
mod memory;
mod rings;
mod spawn;
mod tasks;

use channels::{bind_channel, notify_target};
use devices::{bind_dma, bind_irq};
use dispatch::{call, waiting, waiting_call};
use handles::{accepts_caps, cspace, grant_new, handle, insert_new, lookup};
use memory::{charged, region_call};
pub use rings::{Undo, ring_op, settle};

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
    let start = arch::counter();
    crate::summary::note_stage("init-start", start);
    crate::profile::start(start);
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
pub fn fast_syscall(here: percore::Here, frame: *mut TrapFrame) -> Option<sched::Selected> {
    // SAFETY: кадр текущего потока этого ЦП-ядра; поток в ядре, других ссылок на кадр нет.
    let f = unsafe { &*frame };
    if (f.esr >> 26) & 0x3f != 0x15 || cap::work_pending() {
        return None;
    }
    let nr = aid_abi::ipc::syscall_nr(f.x[8]);
    if nr != sys::IPC_CALL && nr != sys::IPC_REPLY_RECV {
        return None;
    }
    let next = if nr == sys::IPC_CALL {
        ipc::fast_call(here, f)
    } else {
        ipc::fast_reply_recv(here, f)
    };
    // Прямые переключения считает сам планировщик (`ipc_fast`), здесь — отказы.
    if next.is_none() {
        percore::bump(&here.core().ipc_slow);
    }
    next
}

/// Синхронное исключение из EL0: системный вызов, ловушка FP/SIMD или отказ.
pub fn on_sync(here: percore::Here, frame: *mut TrapFrame) {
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
        0x15 => syscall(here, frame, nr, args),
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
    kprintln!("@aid:poll-boundary extended={}", crate::ring::extended_passes());
    let (edges, rearmed, delayed) = crate::irq::edge_counts();
    kprintln!("@aid:spi-edge received={edges} rearmed={rearmed} delayed={delayed}");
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

fn syscall(here: percore::Here, frame: *mut TrapFrame, x8: u64, a: [u64; 8]) {
    let tid = sched::current_at(here, frame).expect("системный вызов без текущего потока");
    let pid = thread::get(tid).expect("нет текущего потока").process.load(Ordering::Relaxed);
    let nr = aid_abi::ipc::syscall_nr(x8);
    crate::trace::trace!(here => sys::enter { tid, nr });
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
        call(pid, nr, &a)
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
