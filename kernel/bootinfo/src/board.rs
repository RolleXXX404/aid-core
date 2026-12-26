// SPDX-License-Identifier: Apache-2.0
//! Снимок перед выходом из Boot Services. Для сверки ECAM в DT передаётся
//! список функций текущей загрузки. Файлы снимка читает только хост.
use crate::memlog::{SUM_INIT, sum};

const OLD_MAGIC: &[u8; 8] = b"AIDBRD01";
const USB_MAGIC: &[u8; 8] = b"AIDBRD02";
const MAGIC: &[u8; 8] = b"AIDBRD03";
const PREFIX: usize = 40;
const USB_HEADER: usize = 64;
const HEADER: usize = 96;
const ENTRY: usize = 16;
pub const CAPACITY: usize = 128;
pub const LIMIT: usize = HEADER + CAPACITY * ENTRY;
pub const PORTS: usize = 5;
const USB_FLAGS: usize = 13;
pub const FLAGS: usize = PORTS + USB_FLAGS;
pub const PCI_PROPERTY: &str = "aid,uefi-pci-v1";
pub const OBSERVE: &str = "aid.pci=observe";

/// Стадия, на которой остановился опрос одного EFI_PCI_IO_PROTOCOL.
/// Статус прошивки сохраняется отдельно. Адреса Handle в файл не попадают.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PciFailure {
    NullHandle,
    Protocol(u64),
    Location(u64),
    Read(u64),
    Invalid,
}

pub const PCI_STAGES: [&str; 8] = [
    "locate", "buffer", "null_handle", "protocol", "location", "config", "invalid", "duplicate",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capture {
    pub bytes: u64,
    pub handles: usize,
    pub failures: [u8; PCI_STAGES.len()],
    pub first_stage: Option<&'static str>,
    /// Индекс в результате LocateHandle, с нуля. Для общего отказа его нет.
    pub first_index: Option<usize>,
    pub first_status: u64,
}

impl Capture {
    fn parse(b: &[u8], saved: usize, complete: bool) -> Option<Self> {
        let handles = usize::from(b[65]);
        let first = usize::from(b[66]);
        let index = usize::from(b[67]);
        let failures: [u8; 8] = b[68..76].try_into().ok()?;
        let status = u64::from_le_bytes(b[80..88].try_into().ok()?);
        let bytes = u64::from_le_bytes(b[88..96].try_into().ok()?);
        let errors = failures.iter().map(|&n| usize::from(n)).sum::<usize>();
        if b[64] != 1 || b[76..80] != [0; 4] || handles > CAPACITY
            || complete != (errors == 0) || (first == 0) != complete
            || first > failures.len() || (first != 0 && failures[first - 1] == 0)
        {
            return None;
        }
        if first == 1 || first == 2 {
            // LocateHandle не дал обходить массив.
            if saved != 0 || handles != 0 || index != 0 || errors != 1
                || (first == 1) != (status != 0)
                || (first == 2 && bytes.is_multiple_of(8) && (8..=CAPACITY as u64 * 8).contains(&bytes))
            {
                return None;
            }
        } else if handles == 0 || bytes != handles as u64 * 8 || handles != saved + errors
            || failures[..2] != [0; 2] || (index == 0) != complete
            || index > saved + 1 || index > handles
            || (!matches!(first, 4..=6) && status != 0)
        {
            return None;
        }
        Some(Self {
            bytes, handles, failures,
            first_stage: first.checked_sub(1).map(|i| PCI_STAGES[i]),
            first_index: index.checked_sub(1),
            first_status: status,
        })
    }
}

/// Состояние запроса _STA на Sky1. Отсутствие значения не равно нулю.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flag {
    NotQueried,
    Unavailable,
    Read(u8),
}

/// Идентификация функции по уже существующему EFI_PCI_IO_PROTOCOL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Function {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub header: u8,
    pub command: u16,
    pub vendor: u16,
    pub product: u16,
    pub class_revision: u32,
}

impl Function {
    /// Смещение шины отсчитывается от начала окна, уже с учётом
    /// начального номера из MCFG. Для одной функции нужны 4 КиБ.
    pub fn ecam(self, segment: u16, first: u8, last: u8, start: u64) -> Option<u64> {
        if !self.valid()
            || self.segment != segment
            || self.bus < first
            || self.bus > last
            || start == 0
            || !start.is_multiple_of(1 << 20)
        {
            return None;
        }
        let size = (u64::from(last - first) + 1) << 20;
        start.checked_add(size)?;
        let off = (u64::from(self.bus - first) << 20)
            | (u64::from(self.device) << 15)
            | (u64::from(self.function) << 12);
        start.checked_add(off)
    }

    pub const fn ids(self) -> u32 {
        (self.product as u32) << 16 | self.vendor as u32
    }

    fn valid(self) -> bool {
        self.device < 32 && self.function < 8 && !matches!(self.vendor, 0 | 0xffff)
    }
    fn fields(self) -> [u8; ENTRY] {
        let mut b = [0; ENTRY];
        b[0..2].copy_from_slice(&self.segment.to_le_bytes());
        b[2..6].copy_from_slice(&[self.bus, self.device, self.function, self.header]);
        b[6..8].copy_from_slice(&self.command.to_le_bytes());
        b[8..10].copy_from_slice(&self.vendor.to_le_bytes());
        b[10..12].copy_from_slice(&self.product.to_le_bytes());
        b[12..].copy_from_slice(&self.class_revision.to_le_bytes());
        b
    }
    fn read(b: &[u8; ENTRY]) -> Self {
        Self {
            segment: u16::from_le_bytes([b[0], b[1]]),
            bus: b[2],
            device: b[3],
            function: b[4],
            header: b[5],
            command: u16::from_le_bytes([b[6], b[7]]),
            vendor: u16::from_le_bytes([b[8], b[9]]),
            product: u16::from_le_bytes([b[10], b[11]]),
            class_revision: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        }
    }
}

/// Массив 16-байтных записей little-endian. Один и тот же разбор на
/// хосте и в ядре. Других данных из PLATFORM.BIN ядро не получает.
#[derive(Clone, Copy, Debug)]
pub struct Inventory<'a>(&'a [[u8; ENTRY]]);

impl<'a> Inventory<'a> {
    pub fn parse(b: &'a [u8]) -> Option<Self> {
        let (functions, tail) = b.as_chunks::<ENTRY>();
        if !tail.is_empty() || functions.len() > CAPACITY {
            return None;
        }
        for (i, f) in functions.iter().enumerate() {
            if !Function::read(f).valid() || functions[..i].iter().any(|e| e[..5] == f[..5]) {
                return None;
            }
        }
        Some(Self(functions))
    }
    pub fn functions(self) -> impl ExactSizeIterator<Item = Function> + 'a {
        self.0.iter().map(Function::read)
    }
    pub fn bytes(self) -> &'a [u8] {
        self.0.as_flattened()
    }
    pub fn tag(self) -> u32 {
        sum(SUM_INIT, self.0.as_flattened())
    }
}

/// Первые поля идентифицируют конкретную выгрузку ACPI.BIN, в том числе
/// порядок таблиц. Контрольные суммы выявляют перепутанные файлы и обрывы.
pub struct Snapshot {
    data: [u8; LIMIT],
    count: usize,
}

impl Snapshot {
    pub fn new(parts: &[&[u8]]) -> Self {
        let mut data = [0; LIMIT];
        data[..8].copy_from_slice(MAGIC);
        let mut len = 0u64;
        let mut checksum = SUM_INIT;
        for bytes in parts {
            len = len.saturating_add(bytes.len() as u64);
            checksum = sum(checksum, bytes);
        }
        data[8..16].copy_from_slice(&len.to_le_bytes());
        data[16..20].copy_from_slice(&checksum.to_le_bytes());
        Self { data, count: 0 }
    }

    /// Отметить результат единственного разрешённого чтения. Если
    /// описание дублируется, неоднозначное значение не воспроизводим.
    pub fn note(&mut self, offset: usize, value: Option<u8>) {
        if let Some(i) = offset.checked_sub(18).filter(|&i| i < USB_FLAGS) {
            let mask = 1u8 << (i % 8);
            let seen = 40 + i / 8;
            let known = seen + 2;
            if self.data[seen] & mask != 0 {
                self.data[known] &= !mask;
                self.data[44 + i] = 0;
                return;
            }
            self.data[seen] |= mask;
            if let Some(v) = value {
                self.data[known] |= mask;
                self.data[44 + i] = v;
            }
            return;
        }
        let Some(i) = offset.checked_sub(13).filter(|&i| i < PORTS) else {
            return;
        };
        let mask = 1 << i;
        if self.data[20] & mask != 0 {
            self.data[21] &= !mask;
            self.data[22 + i] = 0;
            return;
        }
        self.data[20] |= mask;
        if let Some(v) = value {
            self.data[21] |= mask;
            self.data[22 + i] = v;
        }
    }

    pub fn push(&mut self, f: Function) -> bool {
        if self.count == CAPACITY || !f.valid() {
            return false;
        }
        let end = HEADER + ENTRY * self.count;
        let b = f.fields();
        if self.data[HEADER..end]
            .as_chunks::<ENTRY>()
            .0
            .iter()
            .any(|x| x[..5] == b[..5])
        {
            return false;
        }
        self.data[end..end + ENTRY].copy_from_slice(&b);
        self.count += 1;
        true
    }

    /// Обход AArch64 UEFI: каждый Handle занимает 8 байт. При некорректной
    /// длине не вызываем `read` даже для префикса массива. Частичный
    /// перечень нужен только для отчёта, публиковать его в DT нельзя.
    pub fn capture_pci(
        &mut self,
        status: u64,
        bytes: usize,
        mut read: impl FnMut(usize) -> Result<Function, PciFailure>,
    ) -> bool {
        if self.count != 0 || self.data[64] != 0 {
            return false;
        }
        self.data[64] = 1;
        self.data[88..96].copy_from_slice(&(bytes as u64).to_le_bytes());
        if status != 0 || bytes == 0 || !bytes.is_multiple_of(8) || bytes > CAPACITY * 8 {
            self.note_pci_failure(if status != 0 { 1 } else { 2 }, 0, status);
            return false;
        }
        self.data[65] = (bytes / 8) as u8;
        for i in 0..bytes / 8 {
            let (stage, status) = match read(i) {
                Err(PciFailure::NullHandle) => (3, 0),
                Err(PciFailure::Protocol(code)) => (4, code),
                Err(PciFailure::Location(code)) => (5, code),
                Err(PciFailure::Read(code)) => (6, code),
                Err(PciFailure::Invalid) => (7, 0),
                Ok(f) if !f.valid() => (7, 0),
                Ok(f) if !self.push(f) => (8, 0),
                Ok(_) => continue,
            };
            self.note_pci_failure(stage, i + 1, status);
        }
        self.data[66] == 0
    }

    fn note_pci_failure(&mut self, stage: usize, index: usize, status: u64) {
        if self.data[66] == 0 {
            self.data[66] = stage as u8;
            self.data[67] = index as u8;
            self.data[80..88].copy_from_slice(&status.to_le_bytes());
        }
        self.data[68 + stage - 1] += 1;
    }

    pub fn bind_tree(&mut self, dt: &[u8], from_acpi: bool) {
        self.data[27] = 2 | u8::from(from_acpi) << 2;
        self.data[32..36].copy_from_slice(&sum(SUM_INIT, dt).to_le_bytes());
    }

    pub fn inventory(&self) -> Inventory<'_> {
        Inventory(
            self.data[HEADER..HEADER + ENTRY * self.count]
                .as_chunks::<ENTRY>()
                .0,
        )
    }

    /// complete относится только к списку PCI-функций прошивки.
    pub fn finish(&mut self, complete: bool) -> &[u8] {
        self.data[27] = (self.data[27] & 6) | u8::from(complete && self.data[66] == 0);
        self.data[28..32].copy_from_slice(&(self.count as u32).to_le_bytes());
        let end = HEADER + self.count * ENTRY;
        let stamp = sum(sum(SUM_INIT, &self.data[..36]), &self.data[PREFIX..end]);
        self.data[36..40].copy_from_slice(&stamp.to_le_bytes());
        &self.data[..end]
    }
}

pub struct Report<'a> {
    header: &'a [u8],
    functions: &'a [[u8; ENTRY]],
    pub capture: Option<Capture>,
}

impl<'a> Report<'a> {
    pub fn parse(b: &'a [u8], acpi: &[u8]) -> Option<Self> {
        if !(PREFIX..=LIMIT).contains(&b.len()) {
            return None;
        }
        let header = if b[..8] == *OLD_MAGIC {
            PREFIX
        } else if b[..8] == *USB_MAGIC || b[..8] == *MAGIC {
            let size = if b[..8] == *MAGIC { HEADER } else { USB_HEADER };
            if b.len() < size {
                return None;
            }
            if b[41] & !31 != 0
                || b[42] & !b[40] != 0
                || b[43] & !b[41] != 0
                || b[57..64] != [0; 7]
                || (0..USB_FLAGS).any(|i| b[42 + i / 8] & (1 << (i % 8)) == 0 && b[44 + i] != 0)
            {
                return None;
            }
            size
        } else {
            return None;
        };
        if u64::from_le_bytes(b[8..16].try_into().ok()?) != acpi.len() as u64
            || u32::from_le_bytes(b[16..20].try_into().ok()?) != sum(SUM_INIT, acpi)
            || b[20] & !31 != 0
            || b[21] & !b[20] != 0
            || !matches!(b[27], 0..=3 | 6 | 7)
            || (b[27] & 2 == 0 && b[32..36] != [0; 4])
        {
            return None;
        }
        if (0..PORTS).any(|i| b[21] & (1 << i) == 0 && b[22 + i] != 0) {
            return None;
        }
        let stamp = sum(sum(SUM_INIT, &b[..36]), &b[PREFIX..]);
        if u32::from_le_bytes(b[36..40].try_into().ok()?) != stamp {
            return None;
        }
        let functions = Inventory::parse(&b[header..])?.0;
        if u32::from_le_bytes(b[28..32].try_into().ok()?) as usize != functions.len() {
            return None;
        }
        let capture = if header == HEADER && b[USB_HEADER..HEADER] != [0; HEADER - USB_HEADER] {
            Some(Capture::parse(b, functions.len(), b[27] & 1 != 0)?)
        } else {
            None
        };
        Some(Self {
            header: &b[..header],
            functions,
            capture,
        })
    }
    pub fn complete(&self) -> bool {
        self.header[27] & 1 != 0
    }
    pub fn matches_tree(&self, dt: &[u8]) -> bool {
        self.header[27] & 2 != 0 && self.header[32..36] == sum(SUM_INIT, dt).to_le_bytes()
    }
    pub fn has_tree(&self) -> bool {
        self.header[27] & 2 != 0
    }
    pub fn built_from_acpi(&self) -> bool {
        self.header[27] & 4 != 0
    }
    pub fn port(&self, i: usize) -> Flag {
        if i >= PORTS || self.header[20] & (1 << i) == 0 {
            Flag::NotQueried
        } else if self.header[21] & (1 << i) == 0 {
            Flag::Unavailable
        } else {
            Flag::Read(self.header[22 + i])
        }
    }
    pub fn pci(&self) -> impl ExactSizeIterator<Item = Function> + '_ {
        self.functions.iter().map(Function::read)
    }
    pub fn flags(&self) -> usize {
        if self.header.len() >= USB_HEADER {
            FLAGS
        } else {
            PORTS
        }
    }

    pub fn nvs(&self, offset: usize) -> Flag {
        let Some(i) = offset.checked_sub(13).filter(|&i| i < self.flags()) else {
            return Flag::NotQueried;
        };
        if i < PORTS {
            return self.port(i);
        }
        let i = i - PORTS;
        let mask = 1 << (i % 8);
        if self.header[40 + i / 8] & mask == 0 {
            Flag::NotQueried
        } else if self.header[42 + i / 8] & mask == 0 {
            Flag::Unavailable
        } else {
            Flag::Read(self.header[44 + i])
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const DEV: Function = Function {
        segment: 0,
        bus: 0xc1,
        device: 2,
        function: 1,
        header: 0,
        command: 6,
        vendor: 0x1234,
        product: 0x5678,
        class_revision: 0x0c033001,
    };
    fn seal(b: &mut [u8]) {
        if b.len() >= PREFIX {
            let hash = sum(sum(SUM_INIT, &b[..36]), &b[PREFIX..]);
            b[36..40].copy_from_slice(&hash.to_le_bytes());
        }
    }

    #[test]
    fn capture_reports_each_failure_and_does_not_publish_a_partial_inventory() {
        let mut s = Snapshot::new(&[b"tables"]);
        let failed = 0x8000_0000_0000_0007;
        let complete = s.capture_pci(0, 8 * 8, |i| match i {
            0 => Ok(DEV),
            1 => Err(PciFailure::Protocol(failed)),
            2 => Err(PciFailure::NullHandle),
            3 => Err(PciFailure::Location(2)),
            4 => Err(PciFailure::Read(3)),
            5 => Ok(Function { device: 32, ..DEV }),
            6 => Ok(DEV),
            _ => Ok(Function { device: 4, ..DEV }),
        });
        assert!(!complete);
        assert_eq!(s.inventory().functions().len(), 2);
        // Даже ошибочный аргумент finish не превращает неполный список в полный.
        let bytes = s.finish(true);
        let decoded = Report::parse(bytes, b"tables").unwrap();
        assert!(!decoded.complete());
        let c = decoded.capture.unwrap();
        assert_eq!((c.handles, c.bytes, c.first_index), (8, 64, Some(1)));
        assert_eq!(c.first_stage, Some("protocol"));
        assert_eq!(c.first_status, failed);
        assert_eq!(c.failures, [0, 0, 1, 1, 1, 1, 1, 1]);
        for (offset, value) in [(27, 1), (64, 0), (65, 7), (66, 9), (67, 6), (72, 0), (79, 3), (88, 56)] {
            let mut broken = bytes.to_vec();
            broken[offset] = value;
            seal(&mut broken);
            assert!(Report::parse(&broken, b"tables").is_none(), "{offset}");
        }
        aid_mutfuzz::run("pci-capture", &[bytes.to_vec()], 5000, |_, b| seal(b), |b| {
            if let Some(r) = Report::parse(b, b"tables")
                && let Some(c) = r.capture
            {
                assert!(c.handles <= CAPACITY);
                assert!(c.first_index.is_none_or(|i| i < c.handles));
                assert_eq!(c.first_stage.is_none(), r.complete());
                if c.handles != 0 {
                    assert_eq!(r.pci().len() + c.failures.iter().map(|&v| usize::from(v)).sum::<usize>(), c.handles);
                }
            }
        });
    }

    #[test]
    fn failed_locate_and_bad_size_never_call_firmware_reader() {
        for (status, bytes, stage) in [
            (5, 2048, "locate"), (0, 0, "buffer"), (0, 1, "buffer"),
            (0, (CAPACITY + 1) * 8, "buffer"), (0, usize::MAX, "buffer"),
        ] {
            let mut s = Snapshot::new(&[b"X"]);
            assert!(!s.capture_pci(status, bytes, |_| unreachable!()));
            let r = Report::parse(s.finish(false), b"X").unwrap();
            let c = r.capture.unwrap();
            assert!(!r.complete());
            assert_eq!(c.handles, 0);
            assert_eq!(c.first_stage, Some(stage));
            assert_eq!(c.first_status, status);
            assert_eq!(c.bytes, bytes as u64);
            assert_eq!(c.first_index, None);
        }
    }

    #[test]
    fn complete_capture_and_legacy_usb_snapshot() {
        let mut s = Snapshot::new(&[b"X"]);
        assert!(s.capture_pci(0, CAPACITY * 8, |i| Ok(Function { bus: i as u8, ..DEV })));
        s.note(30, Some(7));
        s.bind_tree(b"dt", true);
        let bytes = s.finish(true);
        let report = Report::parse(bytes, b"X").unwrap();
        assert_eq!(report.capture.unwrap().handles, CAPACITY);
        assert_eq!(report.capture.unwrap().first_stage, None);
        assert!(report.complete());
        let mut v2 = [&bytes[..USB_HEADER], &bytes[HEADER..]].concat();
        v2[..8].copy_from_slice(USB_MAGIC);
        seal(&mut v2);
        let old = Report::parse(&v2, b"X").unwrap();
        assert!(old.capture.is_none() && old.complete() && old.matches_tree(b"dt"));
        assert_eq!(old.nvs(30), Flag::Read(7));
        assert!(old.pci().eq(report.pci()));
    }

    #[test]
    fn inventory_checks_routes_duplicates_and_size() {
        let mut s = Snapshot::new(&[b"IORT"]);
        assert!(s.push(DEV));
        let mut data = s.inventory().bytes().to_vec();
        let table = Inventory::parse(&data).unwrap();
        assert!(table.functions().eq([DEV]));
        assert_eq!(DEV.ids(), 0x5678_1234);
        assert_eq!(DEV.ecam(0, 0xc0, 0xff, 0x2c00_0000), Some(0x2c11_1000));
        assert_eq!(DEV.ecam(1, 0xc0, 0xff, 0x2c00_0000), None);
        assert_eq!(DEV.ecam(0, 0xc2, 0xff, 0x2c00_0000), None);
        assert_eq!(DEV.ecam(0, 0xc0, 0xc0, 0x2c00_0000), None);
        assert_eq!(DEV.ecam(0, 0xc0, 0xff, 0x2c00_0001), None);
        assert_eq!(DEV.ecam(0, 0xc0, 0xff, 0xffff_ffff_fff0_0000), None);
        assert!(Inventory::parse(&data[1..]).is_none());
        data.extend_from_within(..);
        assert!(Inventory::parse(&data).is_none());
        let mut second = DEV;
        second.function = 2;
        assert!(s.push(second));
        let seeds = [s.inventory().bytes().to_vec(), data];
        aid_mutfuzz::run("boot-pci-list", &seeds, 2000, aid_mutfuzz::as_is, |v| {
            if let Some(t) = Inventory::parse(v) {
                assert_eq!(t.bytes(), v);
                assert!(t.functions().len() <= CAPACITY);
                for f in t.functions() {
                    let a = f.ecam(f.segment, 0, 255, 1 << 28).unwrap();
                    assert!((1 << 28..2 << 28).contains(&a) && a.is_multiple_of(4096));
                }
            }
        });
    }

    #[test]
    fn exact_tables_only_and_no_reuse_of_unknown_flags() {
        let mut s = Snapshot::new(&[b"XSDT", b"DSDT"]);
        s.note(12, Some(3));
        s.note(13, Some(0));
        s.note(14, None);
        s.note(15, Some(0xff));
        s.note(16, Some(1));
        s.note(16, Some(2));
        s.note(18, Some(1));
        s.note(23, None);
        s.note(28, Some(3));
        s.note(28, Some(0));
        s.note(30, Some(0));
        s.note(31, Some(0xff));
        assert!(s.push(DEV));
        assert!(!s.push(DEV));
        s.bind_tree(b"DTB", true);
        let b = s.finish(true);
        assert!(Report::parse(b, b"XSDTDXDT").is_none());
        let r = Report::parse(b, b"XSDTDSDT").unwrap();
        assert_eq!(r.port(0), Flag::Read(0));
        assert_eq!(r.port(1), Flag::Unavailable);
        assert_eq!(r.port(2), Flag::Read(0xff));
        assert_eq!(r.port(3), Flag::Unavailable);
        assert_eq!(r.port(4), Flag::NotQueried);
        assert_eq!(r.port(usize::MAX), Flag::NotQueried);
        assert_eq!(r.nvs(18), Flag::Read(1));
        assert_eq!(r.nvs(23), Flag::Unavailable);
        assert_eq!(r.nvs(28), Flag::Unavailable);
        assert_eq!(r.nvs(30), Flag::Read(0));
        assert_eq!(r.nvs(31), Flag::NotQueried);
        assert_eq!(r.nvs(usize::MAX), Flag::NotQueried);
        let mut old = [&b[..PREFIX], &b[HEADER..]].concat();
        old[..8].copy_from_slice(OLD_MAGIC);
        seal(&mut old);
        let v1 = Report::parse(&old, b"XSDTDSDT").unwrap();
        assert_eq!(v1.nvs(13), Flag::Read(0));
        assert_eq!(v1.nvs(18), Flag::NotQueried);
        assert_eq!(v1.pci().next(), Some(DEV));
        assert!(r.complete());
        assert!(r.matches_tree(b"DTB"));
        assert!(r.built_from_acpi());
        assert!(!r.matches_tree(b"DT"));
        assert_eq!(r.pci().next(), Some(DEV));
        for n in 0..b.len() {
            assert!(Report::parse(&b[..n], b"XSDTDSDT").is_none());
        }
    }

    #[test]
    fn checks_shape_even_with_valid_checksum() {
        let mut s = Snapshot::new(&[b"a"]);
        assert!(s.push(DEV));
        assert!(s.push(Function { function: 2, ..DEV }));
        let body = s.finish(false);
        for (off, v) in [
            (20, 128),
            (21, 3),
            (22, 255),
            (27, 4),
            (28, 0),
            (35, 1),
            (41, 0x20),
            (42, 0x01),
            (44, 0x01),
            (56, 0xff),
            (57, 1),
            (HEADER + 3, 32),
            (HEADER + 4, 8),
            (HEADER + ENTRY + 4, 1),
        ] {
            let mut b = body.to_vec();
            b[off] = v;
            seal(&mut b);
            assert!(Report::parse(&b, b"a").is_none());
        }
    }

    #[test]
    fn firmware_table_is_bounded_and_round_trips() {
        let mut s = Snapshot::new(&[b"tables"]);
        for bus in 0..CAPACITY {
            assert!(s.push(Function {
                bus: bus as u8,
                ..DEV
            }));
        }
        assert!(!s.push(DEV));
        let b = s.finish(false);
        assert_eq!(b.len(), LIMIT);
        let r = Report::parse(b, b"tables").unwrap();
        assert!(!r.complete());
        assert_eq!(r.pci().len(), CAPACITY);
        aid_mutfuzz::run(
            "firmware-report",
            &[b.to_vec()],
            1000,
            |_, v| seal(v),
            |v| {
                if let Some(r) = Report::parse(v, b"tables") {
                    assert!(r.pci().all(Function::valid));
                    let _ = r.port(0);
                }
            },
        );
    }
}
