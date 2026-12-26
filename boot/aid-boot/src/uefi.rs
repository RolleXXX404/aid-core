// SPDX-License-Identifier: Apache-2.0
//! Минимальные привязки UEFI (спецификация 2.10) — только то, что нужно загрузчику, и
//! безопасные обёртки над ними. Весь `unsafe` загрузчика — здесь: вызовы прошивки по
//! указателям из её таблиц и переход в ядро.

use core::ffi::c_void;
use core::ptr;

use aid_bootinfo::board;

pub type Handle = *mut c_void;
pub type Status = usize;

pub const SUCCESS: Status = 0;
const ERROR_BIT: usize = 1 << (usize::BITS - 1);
pub const LOAD_ERROR: Status = ERROR_BIT | 1;
pub const NOT_FOUND: Status = ERROR_BIT | 14;
pub const INVALID_PARAMETER: Status = ERROR_BIT | 2;

/// Код ошибки UEFI без старшего бита — для журнала (14 — NOT_FOUND).
pub fn status_code(status: Status) -> u64 {
    (status & !ERROR_BIT) as u64
}

pub const PAGE: usize = 4096;
/// Верхний адрес выделений загрузчика, если место есть (`allocate_typed`).
const LOW_MEMORY_TOP: u64 = 0xffff_ffff;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Guid(u32, u16, u16, [u8; 8]);

pub const DTB_TABLE: Guid = Guid(
    0xb1b6_21d5,
    0xf19c,
    0x41a5,
    [0x83, 0x0b, 0xd9, 0x15, 0x2c, 0x69, 0xaa, 0xe0],
);
pub const ACPI_20_TABLE: Guid = Guid(
    0x8868_e871,
    0xe4f1,
    0x11d3,
    [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
);
const LOADED_IMAGE: Guid = Guid(
    0x5b1b_31a1,
    0x9562,
    0x11d2,
    [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
const SIMPLE_FS: Guid = Guid(
    0x964e_5b22,
    0x6459,
    0x11d2,
    [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
const RNG: Guid = Guid(
    0x3152_bca5,
    0xeade,
    0x433d,
    [0x86, 0x2e, 0xc0, 0x1c, 0xdc, 0x29, 0x1f, 0x44],
);
const GOP: Guid = Guid(
    0x9042_a9de,
    0x23dc,
    0x4a38,
    [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a],
);

#[repr(C)]
struct TableHeader {
    signature: u64,
    revision: u32,
    header_size: u32,
    crc32: u32,
    reserved: u32,
}

#[repr(C)]
pub struct SystemTable {
    hdr: TableHeader,
    firmware_vendor: *const u16,
    firmware_revision: u32,
    console_in_handle: Handle,
    con_in: *mut c_void,
    console_out_handle: Handle,
    con_out: *mut TextOutput,
    standard_error_handle: Handle,
    std_err: *mut TextOutput,
    runtime_services: *mut RuntimeServices,
    boot_services: *mut BootServices,
    number_of_table_entries: usize,
    configuration_table: *const ConfigurationTable,
}

#[repr(C)]
struct ConfigurationTable {
    vendor_guid: Guid,
    vendor_table: *mut c_void,
}

#[repr(C)]
struct TextOutput {
    reset: usize,
    output_string: extern "efiapi" fn(*mut TextOutput, *const u16) -> Status,
}

/// Таблица Runtime Services: нужны `GetVariable` и `ResetSystem`.
#[repr(C)]
struct RuntimeServices {
    hdr: TableHeader,
    get_time: usize,
    set_time: usize,
    get_wakeup_time: usize,
    set_wakeup_time: usize,
    set_virtual_address_map: usize,
    convert_pointer: usize,
    get_variable:
        extern "efiapi" fn(*const u16, *const Guid, *mut u32, *mut usize, *mut c_void) -> Status,
    get_next_variable_name: usize,
    set_variable: usize,
    get_next_high_monotonic_count: usize,
    reset_system: extern "efiapi" fn(u32, Status, usize, *const c_void) -> Status,
}

/// Вид `ResetSystem`: выключение.
const RESET_SHUTDOWN: u32 = 2;
/// Вид `ResetSystem`: холодная перезагрузка.
pub const RESET_COLD: u32 = 0;
/// Вид `ResetSystem`: тёплая перезагрузка.
pub const RESET_WARM: u32 = 1;

/// Переменная MOR (TCG Platform Reset Attack Mitigation): бит 0 — прошивка очистит ОЗУ при
/// следующей загрузке.
const MOR_GUID: Guid = Guid(
    0xe209_39be,
    0x32d4,
    0x41be,
    [0xa1, 0x50, 0x89, 0x7f, 0x85, 0xd4, 0x98, 0x29],
);

/// Таблица Boot Services: неиспользуемые входы — `usize`, порядок — по спецификации.
#[repr(C)]
struct BootServices {
    hdr: TableHeader,
    raise_tpl: usize,
    restore_tpl: usize,
    allocate_pages: extern "efiapi" fn(u32, u32, usize, *mut u64) -> Status,
    free_pages: extern "efiapi" fn(u64, usize) -> Status,
    get_memory_map:
        extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> Status,
    allocate_pool: usize,
    free_pool: usize,
    create_event: usize,
    set_timer: usize,
    wait_for_event: usize,
    signal_event: usize,
    close_event: usize,
    check_event: usize,
    install_protocol_interface: usize,
    reinstall_protocol_interface: usize,
    uninstall_protocol_interface: usize,
    handle_protocol: extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    reserved: usize,
    register_protocol_notify: usize,
    locate_handle:
        extern "efiapi" fn(u32, *const Guid, *mut c_void, *mut usize, *mut Handle) -> Status,
    locate_device_path: usize,
    install_configuration_table: usize,
    load_image: usize,
    start_image: usize,
    exit: usize,
    unload_image: usize,
    exit_boot_services: extern "efiapi" fn(Handle, usize) -> Status,
    get_next_monotonic_count: usize,
    stall: extern "efiapi" fn(usize) -> Status,
    set_watchdog_timer: extern "efiapi" fn(usize, u64, usize, *const u16) -> Status,
    connect_controller: usize,
    disconnect_controller: usize,
    open_protocol: usize,
    close_protocol: usize,
    open_protocol_information: usize,
    protocols_per_handle: usize,
    locate_handle_buffer: usize,
    locate_protocol: extern "efiapi" fn(*const Guid, *mut c_void, *mut *mut c_void) -> Status,
}

const PCI_IO: Guid = Guid(
    0x4cf5_b200,
    0x68b8,
    0x4ca5,
    [0x9e, 0xec, 0xb2, 0x3e, 0x3f, 0x50, 0x02, 0x9a],
);

/// Префикс EFI_PCI_IO_PROTOCOL до GetLocation включительно.
/// Из конфигурационного пространства читаем только первые четыре слова.
#[repr(C)]
struct PciIo {
    poll: [usize; 2],
    mem: [usize; 2],
    io: [usize; 2],
    read: extern "efiapi" fn(*mut PciIo, u32, u32, usize, *mut c_void) -> Status,
    write: usize,
    copy_map_unmap_alloc_free_flush: [usize; 6],
    location:
        extern "efiapi" fn(*mut PciIo, *mut usize, *mut usize, *mut usize, *mut usize) -> Status,
}

const _: () = assert!(core::mem::offset_of!(PciIo, read) == 6 * size_of::<usize>());
const _: () = assert!(core::mem::offset_of!(PciIo, location) == 14 * size_of::<usize>());

#[repr(C)]
struct LoadedImage {
    revision: u32,
    parent_handle: Handle,
    system_table: *mut SystemTable,
    device_handle: Handle,
}

#[repr(C)]
struct SimpleFs {
    revision: u64,
    open_volume: extern "efiapi" fn(*mut SimpleFs, *mut *mut FileProtocol) -> Status,
}

#[repr(C)]
struct FileProtocol {
    revision: u64,
    open: extern "efiapi" fn(
        *mut FileProtocol,
        *mut *mut FileProtocol,
        *const u16,
        u64,
        u64,
    ) -> Status,
    close: extern "efiapi" fn(*mut FileProtocol) -> Status,
    delete: extern "efiapi" fn(*mut FileProtocol) -> Status,
    read: extern "efiapi" fn(*mut FileProtocol, *mut usize, *mut u8) -> Status,
    write: extern "efiapi" fn(*mut FileProtocol, *mut usize, *const u8) -> Status,
    get_position: extern "efiapi" fn(*mut FileProtocol, *mut u64) -> Status,
    set_position: extern "efiapi" fn(*mut FileProtocol, u64) -> Status,
    get_info: usize,
    set_info: usize,
    flush: extern "efiapi" fn(*mut FileProtocol) -> Status,
}

/// Режимы открытия файла.
const MODE_READ: u64 = 1;
const MODE_WRITE: u64 = 2;
const MODE_CREATE: u64 = 1 << 63;

#[repr(C)]
struct RngProtocol {
    get_info: usize,
    get_rng: extern "efiapi" fn(*mut RngProtocol, *const Guid, usize, *mut u8) -> Status,
}

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL`: нужен только текущий режим.
#[repr(C)]
struct GraphicsOutput {
    query_mode: usize,
    set_mode: usize,
    blt: usize,
    mode: *const GopMode,
}

#[repr(C)]
struct GopMode {
    max_mode: u32,
    mode: u32,
    info: *const GopModeInfo,
    size_of_info: usize,
    frame_buffer_base: u64,
    frame_buffer_size: usize,
}

#[repr(C)]
struct GopModeInfo {
    version: u32,
    horizontal_resolution: u32,
    vertical_resolution: u32,
    /// 0 — RGB по байту и резерв, 1 — BGR и резерв, 2 — маски, 3 — только Blt.
    pixel_format: u32,
    pixel_information: [u32; 4],
    pixels_per_scan_line: u32,
}

fn check(status: Status) -> Result<(), Status> {
    if status == SUCCESS {
        Ok(())
    } else {
        Err(status)
    }
}

/// Строка UCS-2 с нулём на конце (только ASCII; прочее — '?').
fn ucs2<const N: usize>(text: &str) -> [u16; N] {
    let mut out = [0u16; N];
    for (o, c) in out.iter_mut().zip(text.chars().take(N - 1)) {
        *o = if c.is_ascii() {
            c as u16
        } else {
            u16::from(b'?')
        };
    }
    out
}

/// Boot Services, пока они открыты.
pub struct Efi {
    image: Handle,
    st: &'static SystemTable,
    bs: &'static BootServices,
}

impl Efi {
    /// # Safety
    /// `st` — таблица, которую прошивка передала в `efi_main`; Boot Services ещё открыты.
    pub unsafe fn new(image: Handle, st: *const SystemTable) -> Efi {
        // SAFETY: контракт функции: таблица и Boot Services живут до ExitBootServices,
        // а `Efi` к ним после него не обращается (`exit` забирает его по значению).
        unsafe {
            let st = &*st;
            Efi {
                image,
                st,
                bs: &*st.boot_services,
            }
        }
    }

    pub fn print(&self, text: &str) {
        let con = self.st.con_out;
        if con.is_null() {
            return;
        }
        for line in text.split_inclusive('\n') {
            let mut buf = ucs2::<160>(line.trim_end_matches('\n'));
            let n = buf.iter().position(|&c| c == 0).unwrap_or(159);
            if line.ends_with('\n') && n + 2 < buf.len() {
                buf[n] = u16::from(b'\r');
                buf[n + 1] = u16::from(b'\n');
            }
            // SAFETY: con_out — протокол консоли из таблицы прошивки, строка — с нулём.
            let _ = unsafe { ((*con).output_string)(con, buf.as_ptr()) };
        }
    }

    /// Подождать `us` микросекунд (чтобы сообщение успели прочесть).
    pub fn stall(&self, us: usize) {
        let _ = (self.bs.stall)(us);
    }

    /// Выключить машину (`ResetSystem`). Возвращается только при отказе прошивки.
    pub fn shutdown(&self) -> Status {
        self.reset(RESET_SHUTDOWN)
    }

    /// `ResetSystem` вида `kind` (`RESET_COLD`, `RESET_WARM`). Возвращается только при отказе.
    pub fn reset(&self, kind: u32) -> Status {
        // SAFETY: таблица Runtime Services — из системной таблицы прошивки.
        unsafe { ((*self.st.runtime_services).reset_system)(kind, SUCCESS, 0, ptr::null()) }
    }

    /// Переменная MOR (`MemoryOverwriteRequestControl`): `None` — её нет или не прочесть.
    pub fn mor(&self) -> Option<u8> {
        let name = ucs2::<32>("MemoryOverwriteRequestControl");
        let mut value = 0u8;
        let mut size = 1usize;
        let mut attrs = 0u32;
        // SAFETY: имя — строка UCS-2 с нулём, GUID и буфер на 1 байт живут до конца вызова;
        // таблица — из системной таблицы прошивки, Boot Services открыты.
        let status = unsafe {
            ((*self.st.runtime_services).get_variable)(
                name.as_ptr(),
                &MOR_GUID,
                &mut attrs,
                &mut size,
                (&raw mut value).cast(),
            )
        };
        (status == SUCCESS && size == 1).then_some(value)
    }

    /// Страницы вида `memtype` с границами, кратными `align` (степень двойки, не меньше
    /// страницы; `bytes` — кратно странице), целиком ниже адреса `below` (`u64::MAX` — где
    /// угодно): у участка в карте памяти — те же границы, и соседние участки ядро не урежет
    /// при грануле до `align`. Свободный кусок с запасом находится выделением, отдаётся и
    /// занимается снова — по выровненному адресу.
    pub fn allocate_aligned(
        &self,
        bytes: usize,
        align: usize,
        memtype: u32,
        below: u64,
    ) -> Result<(u64, &'static mut [u8]), Status> {
        let pages = bytes / PAGE;
        let slack = pages + align / PAGE;
        let mut raw = below.wrapping_sub(1);
        // 1 — AllocateMaxAddress (последний байт не выше `raw`), 0 — AllocateAnyPages;
        // 2 — EfiLoaderData.
        let how = if below == u64::MAX { 0 } else { 1 };
        check((self.bs.allocate_pages)(how, 2, slack, &mut raw))?;
        check((self.bs.free_pages)(raw, slack))?;
        let mut aligned = raw.next_multiple_of(align as u64);
        // 2 — AllocateAddress: кусок только что был свободен.
        check((self.bs.allocate_pages)(2, memtype, pages, &mut aligned))?;
        // SAFETY: прошивка выдала `pages` страниц с `aligned`; карта тождественная.
        let slice = unsafe { core::slice::from_raw_parts_mut(aligned as *mut u8, bytes) };
        slice.fill(0);
        Ok((aligned, slice))
    }

    /// Занять участок ОЗУ `[addr, addr + len)` прошлого запуска (журнал ядра), пока его не
    /// взяли ни прошивка, ни мы сами: целиком в ОЗУ по карте памяти UEFI и свободен. `None` —
    /// нет (читать его нельзя: память прошивки может менять DMA, а страницы-сторожа её кучи —
    /// не отображены).
    ///
    /// Занятие — само выделение по адресу (`AllocateAddress`), без своих выделений до него:
    /// удалось — участок был свободной обычной памятью (ОЗУ, которое прошивка не держит), его
    /// можно читать. Отказ — статус прошивки: участок занят ею (или нами), не в ОЗУ, или лежит
    /// в её особом диапазоне (EDK2 не выдаёт по адресу страниц внутри них).
    pub fn claim_old(&self, addr: u64, len: usize) -> Result<OldRam, Status> {
        if !addr.is_multiple_of(PAGE as u64) || addr.checked_add(len as u64).is_none() {
            return Err(INVALID_PARAMETER);
        }
        // 2 — AllocateAddress, 2 — EfiLoaderData: свободен — теперь наш.
        let mut at = addr;
        let pages = len.div_ceil(PAGE);
        check((self.bs.allocate_pages)(2, 2, pages, &mut at))?;
        Ok(OldRam { addr, len })
    }

    /// Текущая карта памяти UEFI: записи подряд и шаг записи (не меньше 40 байт). Буфер —
    /// память загрузчика.
    pub fn memory_map(&self) -> Option<(&'static [u8], usize)> {
        let size = self.memory_map_size() + 4096;
        let (_, map) = self.allocate(size, PAGE).ok()?;
        let mut got = map.len();
        let (mut key, mut stride, mut version) = (0usize, 0usize, 0u32);
        check((self.bs.get_memory_map)(
            &mut got,
            map.as_mut_ptr(),
            &mut key,
            &mut stride,
            &mut version,
        ))
        .ok()?;
        let map: &'static [u8] = map;
        if stride < 40 || !got.is_multiple_of(stride) {
            return None;
        }
        Some((map.get(..got)?, stride))
    }

    /// Только до ExitBootServices. Карту получаем при первом запросе,
    /// не выделяем память на пути других DSDT. Ошибка тоже запоминается.
    pub fn nvs_reader(&self) -> impl FnMut(u64, usize, usize) -> Option<u8> + '_ {
        let mut snapshot = None;
        move |base, len, offset| {
            let (map, stride) = (*snapshot.get_or_insert_with(|| self.memory_map()))?;
            let addr = aid_acpidt::nvs_byte_address(map, stride, base, len, offset)?;
            // SAFETY: карта получена здесь от Boot Services, не из AML. Вся
            // область в EfiACPIMemoryNVS (ОЗУ, отображена тождественно на
            // AArch64 до ExitBootServices, UEFI §2.3.6). Читаем только нужный
            // байт без ссылок на изменяемые данные прошивки.
            Some(unsafe { ptr::read_volatile(addr as *const u8) })
        }
    }

    /// Только уже известные прошивке функции. Не подключаем драйверы,
    /// не меняем конфигурацию и не обращаемся к неописанным адресам ECAM.
    pub fn record_pci(&self, out: &mut board::Snapshot) -> bool {
        const BY_PROTOCOL: u32 = 2;
        let mut handles = [ptr::null_mut(); board::CAPACITY];
        let mut bytes = core::mem::size_of_val(&handles);
        let status = (self.bs.locate_handle)(
            BY_PROTOCOL,
            &PCI_IO,
            ptr::null_mut(),
            &mut bytes,
            handles.as_mut_ptr(),
        );
        const _: () = assert!(size_of::<Handle>() == 8);
        out.capture_pci(status as u64, bytes, |index| {
            let h = handles[index];
            if h.is_null() {
                return Err(board::PciFailure::NullHandle);
            }
            self.pci_info(h)
        })
    }

    fn pci_info(&self, h: Handle) -> Result<board::Function, board::PciFailure> {
        use board::PciFailure;
        const UINT32: u32 = 2;
        let mut p = ptr::null_mut();
        let status = (self.bs.handle_protocol)(h, &PCI_IO, &mut p);
        if status != SUCCESS || p.is_null() {
            return Err(PciFailure::Protocol(status as u64));
        }
        let io = p.cast::<PciIo>();
        let (mut segment, mut bus, mut dev, mut func) = (0, 0, 0, 0);
        let mut w = [0u32; 4];
        // SAFETY: Boot Services ещё доступны. Прошивка вернула протокол
        // PCI_IO на этом дескрипторе. Указатель не сохраняется. GetLocation
        // получает четыре UINTN, Pci.Read получает ровно четыре UINT32.
        let status = unsafe {
            ((*io).location)(io, &mut segment, &mut bus, &mut dev, &mut func)
        };
        if status != SUCCESS {
            return Err(PciFailure::Location(status as u64));
        }
        if segment > u16::MAX as usize || bus > 255 || dev >= 32 || func >= 8 {
            return Err(PciFailure::Invalid);
        }
        // SAFETY: тот же живой интерфейс PCI_IO; w выровнен на
        // UINT32 и вмещает запрошенные четыре слова.
        let status = unsafe { ((*io).read)(io, UINT32, 0, w.len(), w.as_mut_ptr().cast()) };
        if status != SUCCESS {
            return Err(PciFailure::Read(status as u64));
        }
        Ok(board::Function {
            segment: segment as u16,
            bus: bus as u8,
            device: dev as u8,
            function: func as u8,
            header: (w[3] >> 16) as u8,
            command: w[1] as u16,
            vendor: w[0] as u16,
            product: (w[0] >> 16) as u16,
            class_revision: w[2],
        })
    }

    /// Сторож прошивки (5 минут) не перезагрузит машину посреди загрузки.
    pub fn disable_watchdog(&self) {
        let _ = (self.bs.set_watchdog_timer)(0, 0, 0, ptr::null());
    }

    /// Страницы памяти загрузчика (EfiLoaderData), выровненные на `align` (степень двойки,
    /// не меньше страницы): физический адрес и срез.
    pub fn allocate(&self, bytes: usize, align: usize) -> Result<(u64, &'static mut [u8]), Status> {
        self.allocate_typed(bytes, align, 2)
    }

    /// Как `allocate`, но с видом памяти UEFI `memtype` (например, своим из диапазона ОС
    /// `0x7000_0000..`: в карте памяти для ядра он станет «резервом»).
    pub fn allocate_typed(
        &self,
        bytes: usize,
        align: usize,
        memtype: u32,
    ) -> Result<(u64, &'static mut [u8]), Status> {
        let extra = align.saturating_sub(PAGE);
        let pages = bytes
            .checked_add(extra)
            .and_then(|b| b.checked_next_multiple_of(PAGE))
            .ok_or(LOAD_ERROR)?
            / PAGE;
        // Сначала ниже 4 ГиБ (1 — AllocateMaxAddress): на CIX P1 верхний банк ОЗУ — с
        // 0x80_0000_0000, и проверка адреса входа CPU_ON в TF-A может его не знать (образ ядра
        // там же); нет места — где угодно (0 — AllocateAnyPages).
        let mut addr = LOW_MEMORY_TOP;
        if (self.bs.allocate_pages)(1, memtype, pages, &mut addr) != SUCCESS {
            addr = 0;
            check((self.bs.allocate_pages)(0, memtype, pages, &mut addr))?;
        }
        let aligned = addr.next_multiple_of(align as u64);
        // SAFETY: прошивка выдала `pages` страниц с `addr`; выровненный кусок `bytes` в них
        // помещается (запас `extra`); память наша, пока ядро её не возьмёт. Карта памяти
        // UEFI тождественная: физический адрес и есть указатель.
        let slice = unsafe { core::slice::from_raw_parts_mut(aligned as *mut u8, bytes) };
        slice.fill(0);
        Ok((aligned, slice))
    }

    /// Таблица прошивки по GUID: её адрес.
    pub fn config_table(&self, guid: &Guid) -> Option<u64> {
        // SAFETY: массив таблиц и его длина — из системной таблицы прошивки.
        let tables = unsafe {
            core::slice::from_raw_parts(
                self.st.configuration_table,
                self.st.number_of_table_entries,
            )
        };
        tables
            .iter()
            .find(|t| t.vendor_guid == *guid)
            .map(|t| t.vendor_table as u64)
    }

    /// Окно в физическую память прошивки (таблицы ACPI): `None` — нулевой адрес или
    /// переполнение.
    pub fn phys(addr: u64, len: usize) -> Option<&'static [u8]> {
        if addr == 0 || addr.checked_add(len as u64).is_none() {
            return None;
        }
        // SAFETY: адрес — из таблиц прошивки (RSDP, XSDT); Boot Services отображают память
        // тождественно, таблицы ACPI до выхода из них не меняются и не освобождаются.
        Some(unsafe { core::slice::from_raw_parts(addr as *const u8, len) })
    }

    /// DTB от прошивки (таблица конфигурации), проверенный по заголовку FDT.
    pub fn dtb(&self) -> Option<&'static [u8]> {
        let addr = self.config_table(&DTB_TABLE)?;
        // SAFETY: таблица DTB от прошивки; заголовок FDT — 40 байт.
        let head = unsafe { core::slice::from_raw_parts(addr as *const u8, 40) };
        if head[..4] != [0xd0, 0x0d, 0xfe, 0xed] {
            return None;
        }
        let total = u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize;
        if !(40..=16 << 20).contains(&total) {
            return None;
        }
        // SAFETY: блоб занимает `total` байт (поле заголовка FDT, проверено выше); память
        // прошивки, неизменна.
        Some(unsafe { core::slice::from_raw_parts(addr as *const u8, total) })
    }

    /// Кадровый буфер GOP в текущем режиме (ADR 046); `None` — протокола нет или пиксели не
    /// 32-битные RGB/BGR (маски, только Blt). Поля ядро проверит само.
    pub fn framebuffer(&self) -> Option<aid_bootinfo::Framebuffer> {
        let mut gop: *mut c_void = ptr::null_mut();
        if (self.bs.locate_protocol)(&GOP, ptr::null_mut(), &mut gop) != SUCCESS || gop.is_null() {
            return None;
        }
        // SAFETY: протокол найден прошивкой; режим и его описание — её структуры, указатели
        // проверены на нуль, размер описания — не меньше нашей раскладки.
        unsafe {
            let mode = (*gop.cast::<GraphicsOutput>()).mode;
            if mode.is_null()
                || (*mode).info.is_null()
                || (*mode).size_of_info < core::mem::size_of::<GopModeInfo>()
            {
                return None;
            }
            let info = &*(*mode).info;
            let format = match info.pixel_format {
                0 => aid_bootinfo::FB_RGBX,
                1 => aid_bootinfo::FB_BGRX,
                _ => return None,
            };
            Some(aid_bootinfo::Framebuffer {
                base: (*mode).frame_buffer_base,
                size: (*mode).frame_buffer_size as u64,
                width: info.horizontal_resolution,
                height: info.vertical_resolution,
                stride: info.pixels_per_scan_line,
                format,
            })
        }
    }

    /// Случайные байты от `EFI_RNG_PROTOCOL`; `false` — протокола нет.
    pub fn random(&self, out: &mut [u8]) -> bool {
        let mut rng: *mut c_void = ptr::null_mut();
        if (self.bs.locate_protocol)(&RNG, ptr::null_mut(), &mut rng) != SUCCESS || rng.is_null() {
            return false;
        }
        let rng = rng.cast::<RngProtocol>();
        // SAFETY: протокол найден прошивкой; буфер — наш, длина — его.
        unsafe { ((*rng).get_rng)(rng, ptr::null(), out.len(), out.as_mut_ptr()) == SUCCESS }
    }

    /// Корень тома, с которого загружен загрузчик.
    pub fn boot_volume(&self) -> Result<Dir, Status> {
        let mut loaded: *mut c_void = ptr::null_mut();
        check((self.bs.handle_protocol)(
            self.image,
            &LOADED_IMAGE,
            &mut loaded,
        ))?;
        // SAFETY: протокол загруженного образа от прошивки: поле `device_handle` — устройство,
        // с которого мы загружены.
        let device = unsafe { (*loaded.cast::<LoadedImage>()).device_handle };
        let mut fs: *mut c_void = ptr::null_mut();
        check((self.bs.handle_protocol)(device, &SIMPLE_FS, &mut fs))?;
        let fs = fs.cast::<SimpleFs>();
        let mut root: *mut FileProtocol = ptr::null_mut();
        // SAFETY: протокол файловой системы найден прошивкой.
        check(unsafe { ((*fs).open_volume)(fs, &mut root) })?;
        Ok(Dir(root))
    }

    /// Выйти из Boot Services: `on_map` получает карту памяти (байты, шаг записи) перед каждой
    /// попыткой; после неё память выделять нельзя — только переписывать уже выделенное.
    pub fn exit(
        self,
        map: &mut [u8],
        mut on_map: impl FnMut(&mut [u8], usize),
    ) -> Result<(), Status> {
        let mut status = LOAD_ERROR;
        for _ in 0..8 {
            let mut size = map.len();
            let (mut key, mut stride, mut version) = (0usize, 0usize, 0u32);
            check((self.bs.get_memory_map)(
                &mut size,
                map.as_mut_ptr(),
                &mut key,
                &mut stride,
                &mut version,
            ))?;
            let len = size.min(map.len());
            on_map(&mut map[..len], stride);
            status = (self.bs.exit_boot_services)(self.image, key);
            if status == SUCCESS {
                return Ok(());
            }
        }
        Err(status)
    }

    /// Сколько байт нужно карте памяти сейчас.
    pub fn memory_map_size(&self) -> usize {
        let mut size = 0usize;
        let (mut key, mut stride, mut version) = (0usize, 0usize, 0u32);
        let _ = (self.bs.get_memory_map)(
            &mut size,
            ptr::null_mut(),
            &mut key,
            &mut stride,
            &mut version,
        );
        size
    }
}

/// Участок ОЗУ прошлого запуска, занятый `Efi::claim_old`: теперь он наш.
pub struct OldRam {
    addr: u64,
    len: usize,
}

impl OldRam {
    pub fn bytes(&self) -> &'static [u8] {
        // SAFETY: участок — в ОЗУ по карте памяти UEFI и занят нами (`claim_old`): никто, кроме
        // нас, его не меняет; карта тождественная.
        unsafe { core::slice::from_raw_parts(self.addr as *const u8, self.len) }
    }
}

/// Каталог (открытый файл-каталог UEFI).
pub struct Dir(*mut FileProtocol);

impl Dir {
    fn open(&self, path: &str, mode: u64) -> Result<*mut FileProtocol, Status> {
        let name = ucs2::<128>(path);
        let mut file: *mut FileProtocol = ptr::null_mut();
        // SAFETY: каталог открыт прошивкой; имя — строка UCS-2 с нулём.
        check(unsafe { ((*self.0).open)(self.0, &mut file, name.as_ptr(), mode, 0) })?;
        Ok(file)
    }

    /// Файл `path` есть.
    pub fn exists(&self, path: &str) -> bool {
        match self.open(path, MODE_READ) {
            Ok(file) => {
                // SAFETY: файл открыт выше.
                let _ = unsafe { ((*file).close)(file) };
                true
            }
            Err(_) => false,
        }
    }

    /// Удалить файл `path` (его нет — тоже успех; прочие отказы открытия — отказ).
    pub fn delete(&self, path: &str) -> Result<(), Status> {
        let file = match self.open(path, MODE_READ | MODE_WRITE) {
            Ok(file) => file,
            Err(NOT_FOUND) => return Ok(()),
            Err(e) => return Err(e),
        };
        // SAFETY: файл открыт на запись; `Delete` закрывает его в любом случае.
        check(unsafe { ((*file).delete)(file) })
    }

    /// Записать файл `path` заново из частей `parts` (прежний — удаляется). Удалить прежний
    /// не вышло (файл не пуст после создания) — отказ: дописанное поверх оставило бы его хвост.
    pub fn write(&self, path: &str, parts: &[&[u8]]) -> Result<(), Status> {
        self.delete(path)?;
        let file = self.open(path, MODE_READ | MODE_WRITE | MODE_CREATE)?;
        let mut old = 0u64;
        // SAFETY: файл открыт выше; позиция u64::MAX — конец файла.
        let sized = unsafe {
            check(((*file).set_position)(file, u64::MAX))
                .and_then(|()| check(((*file).get_position)(file, &mut old)))
                .and_then(|()| check(((*file).set_position)(file, 0)))
        };
        if sized.is_err() || old != 0 {
            // SAFETY: файл открыт выше.
            let _ = unsafe { ((*file).close)(file) };
            return Err(LOAD_ERROR);
        }
        let result = parts.iter().try_for_each(|part| {
            let mut done = 0;
            while done < part.len() {
                let mut n = part.len() - done;
                // SAFETY: файл открыт на запись; пишем из своего среза, не дальше его конца.
                check(unsafe { ((*file).write)(file, &mut n, part[done..].as_ptr()) })?;
                if n == 0 {
                    return Err(LOAD_ERROR);
                }
                done += n;
            }
            Ok(())
        });
        // SAFETY: файл открыт выше; `Flush` — до закрытия, чтобы данные дошли до носителя.
        let flushed = unsafe { check(((*file).flush)(file)) };
        // SAFETY: файл открыт выше и больше не нужен.
        let closed = unsafe { check(((*file).close)(file)) };
        result.and(flushed).and(closed)
    }

    /// Прочитать файл `path` (ASCII, разделитель `\`) в новые страницы с выравниванием
    /// `align`; `room` — сколько байт выделить, если файла меньше (под .bss ядра); участок —
    /// длиной, кратной `align`. Ответ — адрес, срез под весь выделенный участок и длина файла.
    pub fn read(
        &self,
        efi: &Efi,
        path: &str,
        align: usize,
        room: usize,
    ) -> Result<(u64, &'static mut [u8], usize), Status> {
        let name = ucs2::<128>(path);
        let mut file: *mut FileProtocol = ptr::null_mut();
        // SAFETY: каталог открыт прошивкой; режим 1 — только чтение.
        check(unsafe { ((*self.0).open)(self.0, &mut file, name.as_ptr(), 1, 0) })?;
        let result = (|| {
            let mut len = 0u64;
            // SAFETY: файл открыт выше; позиция u64::MAX — конец файла.
            unsafe {
                check(((*file).set_position)(file, u64::MAX))?;
                check(((*file).get_position)(file, &mut len))?;
                check(((*file).set_position)(file, 0))?;
            }
            let len = usize::try_from(len).map_err(|_| LOAD_ERROR)?;
            let total = len
                .max(room)
                .checked_next_multiple_of(align)
                .ok_or(LOAD_ERROR)?;
            let (addr, buf) = efi.allocate(total, align)?;
            let mut done = 0;
            while done < len {
                let mut n = len - done;
                // SAFETY: файл открыт; читаем в свой буфер, не дальше его конца.
                check(unsafe { ((*file).read)(file, &mut n, buf[done..].as_mut_ptr()) })?;
                if n == 0 {
                    return Err(LOAD_ERROR);
                }
                done += n;
            }
            Ok((addr, buf, len))
        })();
        // SAFETY: файл открыт выше и больше не нужен.
        let _ = unsafe { ((*file).close)(file) };
        result
    }

    /// Маленький файл `path` — в `buf` без выделения памяти (до занятия участков прошлого
    /// запуска своих выделений быть не должно). Ответ — прочитано байт; файл длиннее буфера —
    /// `LOAD_ERROR`.
    pub fn read_small(&self, path: &str, buf: &mut [u8]) -> Result<usize, Status> {
        let name = ucs2::<128>(path);
        let mut file: *mut FileProtocol = ptr::null_mut();
        // SAFETY: каталог открыт прошивкой; режим 1 — только чтение.
        check(unsafe { ((*self.0).open)(self.0, &mut file, name.as_ptr(), 1, 0) })?;
        let mut done = 0;
        let result = loop {
            let mut n = buf.len() - done;
            if n == 0 {
                // Буфер полон: файл длиннее — не наш формат.
                let mut probe = [0u8; 1];
                let mut one = 1usize;
                // SAFETY: файл открыт; читаем 1 байт в свой массив.
                let more = unsafe { ((*file).read)(file, &mut one, probe.as_mut_ptr()) };
                break if more == SUCCESS && one == 0 { Ok(done) } else { Err(LOAD_ERROR) };
            }
            // SAFETY: файл открыт; читаем в свой буфер, не дальше его конца.
            if let Err(e) = check(unsafe { ((*file).read)(file, &mut n, buf[done..].as_mut_ptr()) }) {
                break Err(e);
            }
            if n == 0 {
                break Ok(done);
            }
            done += n;
        };
        // SAFETY: файл открыт выше и больше не нужен.
        let _ = unsafe { ((*file).close)(file) };
        result
    }
}

/// Очистить диапазон из кэшей данных до точки когерентности (clean + invalidate): ядро
/// начнёт с выключенными кэшами и не должно потом увидеть устаревшие строки.
pub fn flush_range(addr: u64, len: usize) {
    let ctr: u64;
    // SAFETY: чтение CTR_EL0 — без побочных эффектов.
    unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    let line = 4u64 << ((ctr >> 16) & 0xf);
    let mut p = addr & !(line - 1);
    let end = addr.saturating_add(len as u64);
    while p < end {
        // SAFETY: адрес — в нашей памяти (тождественная карта UEFI); операция кэша не меняет
        // её содержимого.
        unsafe { core::arch::asm!("dc civac, {}", in(reg) p, options(nostack)) };
        p += line;
    }
    // SAFETY: барьер.
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
}

/// Остановиться: после выхода из Boot Services вернуться некуда.
pub fn halt() -> ! {
    loop {
        // SAFETY: ожидание события, без побочных эффектов.
        unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
    }
}

/// Вызов PSCI из загрузчика (SMC или HVC — как указывает DT): ответ из w0 со знаком.
pub fn psci(hvc: bool, fid: u32, a1: u64) -> i64 {
    let mut x0 = u64::from(fid);
    // SAFETY: вызов прошивки по SMCCC v1.0: регистры x0–x17 считаются испорченными, память
    // загрузчика прошивка не трогает.
    unsafe {
        if hvc {
            core::arch::asm!(
                "hvc #0",
                inout("x0") x0, inout("x1") a1 => _, inout("x2") 0u64 => _,
                inout("x3") 0u64 => _,
                out("x4") _, out("x5") _, out("x6") _, out("x7") _, out("x8") _, out("x9") _,
                out("x10") _, out("x11") _, out("x12") _, out("x13") _, out("x14") _,
                out("x15") _, out("x16") _, out("x17") _,
                options(nostack),
            );
        } else {
            core::arch::asm!(
                "smc #0",
                inout("x0") x0, inout("x1") a1 => _, inout("x2") 0u64 => _,
                inout("x3") 0u64 => _,
                out("x4") _, out("x5") _, out("x6") _, out("x7") _, out("x8") _, out("x9") _,
                out("x10") _, out("x11") _, out("x12") _, out("x13") _, out("x14") _,
                out("x15") _, out("x16") _, out("x17") _,
                options(nostack),
            );
        }
    }
    i64::from(x0 as u32 as i32)
}

/// Текущий уровень исключений (1 или 2).
pub fn current_el() -> u32 {
    let el: u64;
    // SAFETY: чтение CurrentEL — без побочных эффектов.
    unsafe { core::arch::asm!("mrs {}, CurrentEL", out(reg) el, options(nomem, nostack)) };
    ((el >> 2) & 3) as u32
}

pub fn counter_freq() -> u64 {
    let hz: u64;
    // SAFETY: чтение частоты системного счётчика не изменяет состояние.
    unsafe {
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) hz,options(nomem,nostack,preserves_flags))
    };
    hz
}

core::arch::global_asm!(
    include_str!("sbsa.S"),
    ".global aid_boot_enter",
    "aid_boot_enter:",
    // x0 — вход ядра, x1 — BootInfo. Выключить MMU и кэш данных на своём уровне (протокол
    // arm64 Image: MMU выключен, образ очищен до точки когерентности).
    "    msr daifset, #0xf",
    "    mov x19, x0",
    "    mov x20, x1",
    "    mov x21, x2",
    "    mov x22, x3",
    "    mrs x2, CurrentEL",
    "    cmp x2, #8",
    "    b.ne 1f",
    "    mrs x3, sctlr_el2",
    "    bic x3, x3, #1",
    "    bic x3, x3, #4",
    "    msr sctlr_el2, x3",
    "    b 2f",
    "1:  mrs x3, sctlr_el1",
    "    bic x3, x3, #1",
    "    bic x3, x3, #4",
    "    msr sctlr_el1, x3",
    "2:  isb",
    "    ic iallu",
    "    dsb sy",
    "    isb",
    "    aid_arm_sbsa {marker}",
    "    mov x0, x20",
    "    mov x1, xzr",
    "    mov x2, xzr",
    "    mov x3, xzr",
    "    br x19",
    marker = const aid_bootinfo::early::MARKER,
);

unsafe extern "C" {
    fn aid_boot_enter(entry: u64, info: u64, control: u64, ticks: u64) -> !;
}

/// Перейти в ядро: `entry` — начало образа, в `x0` — BootInfo.
///
/// # Safety
/// Boot Services закрыты; образ ядра, блок BootInfo и загрузочный пакет очищены из кэшей
/// (`flush_range`); код загрузчика — в тождественной карте (UEFI), так что выключение MMU
/// не меняет адресов исполняемых инструкций. При ненулевом ticks контроллер
/// Sky1 подтверждён по GTDT и карте UEFI. Блок принадлежит загрузчику
/// до передачи управления ядру, смещение MARKER находится в заголовке.
pub unsafe fn enter(entry: u64, info: u64, ticks: u64) -> ! {
    let control = if ticks != 0 {
        aid_bootinfo::early::CONTROL
    } else {
        0
    };
    // SAFETY: контракт функции.
    unsafe { aid_boot_enter(entry, info, control, ticks) }
}
