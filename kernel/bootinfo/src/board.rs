// SPDX-License-Identifier: Apache-2.0
//! Снимок перед выходом из Boot Services. Потребитель — только
//! хостовая диагностика. Загрузчик не принимает этот файл на вход.
use crate::memlog::{SUM_INIT, sum};

const MAGIC: &[u8; 8] = b"AIDBRD01";
const HEADER: usize = 40;
const ENTRY: usize = 16;
pub const CAPACITY: usize = 128;
pub const LIMIT: usize = HEADER + CAPACITY * ENTRY;
pub const PORTS: usize = 5;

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

    pub fn bind_tree(&mut self, dt: &[u8], from_acpi: bool) {
        self.data[27] = 2 | u8::from(from_acpi) << 2;
        self.data[32..36].copy_from_slice(&sum(SUM_INIT, dt).to_le_bytes());
    }

    /// complete относится только к списку PCI-функций прошивки.
    pub fn finish(&mut self, complete: bool) -> &[u8] {
        self.data[27] = (self.data[27] & 6) | u8::from(complete);
        self.data[28..32].copy_from_slice(&(self.count as u32).to_le_bytes());
        let end = HEADER + self.count * ENTRY;
        let stamp = sum(sum(SUM_INIT, &self.data[..36]), &self.data[HEADER..end]);
        self.data[36..40].copy_from_slice(&stamp.to_le_bytes());
        &self.data[..end]
    }
}

pub struct Report<'a> {
    header: &'a [u8],
    functions: &'a [[u8; ENTRY]],
}

impl<'a> Report<'a> {
    pub fn parse(b: &'a [u8], acpi: &[u8]) -> Option<Self> {
        if !(HEADER..=LIMIT).contains(&b.len()) || b[..8] != *MAGIC {
            return None;
        }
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
        let stamp = sum(sum(SUM_INIT, &b[..36]), &b[HEADER..]);
        if u32::from_le_bytes(b[36..40].try_into().ok()?) != stamp {
            return None;
        }
        let (functions, tail) = b[HEADER..].as_chunks::<ENTRY>();
        if !tail.is_empty()
            || u32::from_le_bytes(b[28..32].try_into().ok()?) as usize != functions.len()
        {
            return None;
        }
        for (i, f) in functions.iter().enumerate() {
            if !Function::read(f).valid() || functions[..i].iter().any(|e| e[..5] == f[..5]) {
                return None;
            }
        }
        Some(Self {
            header: &b[..HEADER],
            functions,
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
        if b.len() >= HEADER {
            let hash = sum(sum(SUM_INIT, &b[..36]), &b[HEADER..]);
            b[36..40].copy_from_slice(&hash.to_le_bytes());
        }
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
