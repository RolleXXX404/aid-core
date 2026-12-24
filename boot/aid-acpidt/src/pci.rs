// SPDX-License-Identifier: Apache-2.0
//! PCIe на пути ACPI. MCFG описывает ECAM относительно шины 0. Окна PCI и шины
//! принадлежат конкретному корню из DSDT. ID функций проходят по цепочке IORT.
//! https://docs.kernel.org/PCI/acpi-info.html
//! https://developer.arm.com/documentation/den0049/latest/

use super::{ITS_PHANDLE, Name, Writer, aml, u16_at, u32_at, u64_at};

// Пределы platform::discover_io. Усечение карты могло бы оставить функцию без SMMU.
pub(super) const MAX_HOSTS: usize = 4;
const MAX_SMMUS: usize = 4;
const MAX_MAP: usize = 4;
const SMMU_PHANDLE: u32 = 0x20;
const MAX_NODES: usize = 128;
const MAX_RMR: usize = 16;
// Не пересекается с phandle ITS, SMMU и 256 ЦП-ядер.
const RMR_PHANDLE: u32 = 0x200;

pub(super) struct Root {
    segment: u16,
    first: u8,
    last: u8,
    cba: Option<u64>,
    coherent: bool,
    mem32: [u32; 7],
    mem64: Option<[u32; 7]>,
}

impl Root {
    /// Word/DWord/QWord Address Space (ACPI §6.4). Берём фиксированные окна
    /// с полным декодированием. Портов ввода-вывода ядро не выдаёт.
    pub(super) fn read(
        crs: &[u8],
        segment: u16,
        bbn: Option<u8>,
        cba: Option<u64>,
        coherent: bool,
    ) -> Option<Self> {
        let (mut buses, mut mem32, mut mem64) = (None, None, None);
        aml::resources(crs, |tag, d| {
            let width = match tag {
                0x88 => 2,
                0x87 => 4,
                0x8a => 8,
                _ => return None,
            };
            if d.len() != 3 + width * 5 || d[1] != 0x0c {
                return None;
            }
            let field = |i: usize| {
                let off = 3 + i * width;
                match width {
                    2 => u64::from(u16_at(d, off)),
                    4 => u64::from(u32_at(d, off)),
                    _ => u64_at(d, off),
                }
            };
            let (lo, hi, offset, size) = (field(1), field(2), field(3), field(4));
            if field(0) != 0 || size == 0 || hi.checked_sub(lo)? != size - 1 {
                return None;
            }
            match d[0] {
                2 if buses.is_none() && offset == 0 => {
                    buses = Some((u8::try_from(lo).ok()?, u8::try_from(hi).ok()?));
                }
                1 => {}
                0 if d[2] & 1 != 0 && d[2] & !7 == 0 => {
                    let cpu = lo.checked_add(offset)?;
                    cpu.checked_add(size)?;
                    let wide = hi > u64::from(u32::MAX);
                    let prefetch = d[2] & 6 == 6;
                    let flags = (if wide { 3 } else { 2 }) << 24 | (u32::from(prefetch) << 30);
                    let window = [
                        flags,
                        (lo >> 32) as u32,
                        lo as u32,
                        (cpu >> 32) as u32,
                        cpu as u32,
                        (size >> 32) as u32,
                        size as u32,
                    ];
                    if wide {
                        mem64.get_or_insert(window);
                    } else if !prefetch {
                        mem32.get_or_insert(window);
                    }
                }
                _ => return None,
            }
            Some(())
        })?;
        let (first, last) = buses?;
        if bbn.is_some_and(|b| b != first) {
            return None;
        }
        Some(Self {
            segment,
            first,
            last,
            cba,
            coherent,
            mem32: mem32?,
            mem64,
        })
    }

    fn ecam(&self, mcfg: &[u8]) -> Option<(u64, u64)> {
        let (entries, tail) = mcfg.get(44..)?.as_chunks::<16>();
        if !tail.is_empty() {
            return None;
        }
        let mut reg = None;
        for e in entries {
            if u16_at(e, 8) != self.segment || e[10] > self.last || e[11] < self.first {
                continue;
            }
            let base = u64_at(e, 0);
            if reg.is_some()
                || e[10] > self.first
                || e[11] < self.last
                || base == 0
                || !base.is_multiple_of(1 << 20)
                || self.cba.is_some_and(|c| c != base)
            {
                return None;
            }
            let start = base.checked_add(u64::from(self.first) << 20)?;
            let size = (u64::from(self.last - self.first) + 1) << 20;
            start.checked_add(size)?;
            reg = Some((start, size));
        }
        reg
    }

    fn write(&self, w: &mut Writer<'_>, ecam: (u64, u64), routes: &Routes) {
        w.begin(Name::new().at("pcie@", ecam.0).as_str());
        w.strs("compatible", &["pci-host-ecam-generic"]);
        w.strs("device_type", &["pci"]);
        w.cells("#address-cells", &[3]);
        w.cells("#size-cells", &[2]);
        w.reg(&[ecam]);
        w.cells("bus-range", &[u32::from(self.first), u32::from(self.last)]);
        w.cells("linux,pci-domain", &[u32::from(self.segment)]);
        if let Some(mem64) = self.mem64 {
            w.cells("ranges", [self.mem32, mem64].as_flattened());
        } else {
            w.cells("ranges", &self.mem32);
        }
        if self.coherent && routes.coherent {
            w.prop("dma-coherent", &[]);
        }
        routes.iommu.write(w, "iommu-map");
        routes.msi.write(w, "msi-map");
        w.end();
    }
}

/// Отображение входного диапазона в выходной без изменения его длины.
#[derive(Clone, Copy)]
struct Mapping {
    input: u32,
    output: u32,
    len: u32,
    reference: u32,
}

impl Mapping {
    fn read(b: &[u8]) -> Option<Self> {
        // Single Mapping меняет смысл остальных полей. Его здесь не допускаем.
        if u32_at(b, 16) != 0 {
            return None;
        }
        let input = u32_at(b, 0);
        let len = u32_at(b, 4).checked_add(1)?;
        let output = u32_at(b, 8);
        input.checked_add(len)?;
        output.checked_add(len)?;
        Some(Self {
            input,
            output,
            len,
            reference: u32_at(b, 12),
        })
    }

    /// Совместить выход предыдущего узла со входом следующего. Одно окно RID
    /// может пересекать несколько окон SID, каждое даёт свою часть карты MSI.
    fn then(self, next: Self) -> Option<Self> {
        let start = self.output.max(next.input);
        let end = (self.output + self.len).min(next.input + next.len);
        if start >= end {
            return None;
        }
        Some(Self {
            input: self.input + (start - self.output),
            output: next.output + (start - next.input),
            len: end - start,
            reference: next.reference,
        })
    }
}

#[derive(Default)]
struct Map {
    entries: [[u32; 4]; MAX_MAP],
    n: usize,
}

impl Map {
    fn push(&mut self, route: Mapping, phandle: u32) -> Option<()> {
        for &[base, _, _, len] in &self.entries[..self.n] {
            if base < route.input + route.len && route.input < base + len {
                return None;
            }
        }
        *self.entries.get_mut(self.n)? = [route.input, phandle, route.output, route.len];
        self.n += 1;
        Some(())
    }

    fn write(&self, w: &mut Writer<'_>, name: &str) {
        if self.n != 0 {
            w.cells(name, self.entries[..self.n].as_flattened());
        }
    }
}

#[derive(Default)]
struct Routes {
    coherent: bool,
    iommu: Map,
    msi: Map,
}

#[derive(Clone, Copy)]
struct Node<'a> {
    index: usize,
    data: &'a [u8],
}

impl<'a> Node<'a> {
    fn mappings(self, min: usize) -> Option<&'a [[u8; 20]]> {
        let count = u32_at(self.data, 8) as usize;
        let off = u32_at(self.data, 12) as usize;
        if off < min || !(1..=64).contains(&count) {
            return None;
        }
        self.data.get(off..)?.as_chunks::<20>().0.get(..count)
    }

    /// RMR (DEN0049). Описатели и список ID имеют независимые смещения
    /// относительно начала узла. Нельзя читать байты одного как поля другого.
    fn rmr(self) -> Option<&'a [[u8; 20]]> {
        let h = self.data.get(..28)?;
        let n = u32_at(h, 20) as usize;
        let off = u32_at(h, 24) as usize;
        if off < 28 || !off.is_multiple_of(4) || !(1..=MAX_RMR).contains(&n) {
            return None;
        }
        let ranges = self.data.get(off..)?.as_chunks::<20>().0.get(..n)?;
        let m = u32_at(h, 8) as usize;
        let start = u32_at(h, 12) as usize;
        if m > 0 && start < off + 20 * n && start.checked_add(m.checked_mul(20)?)? > off {
            return None;
        }
        Some(ranges)
    }

    fn phandle(self) -> u32 {
        SMMU_PHANDLE + self.index as u32
    }

    fn component_name(self) -> Option<&'a [u8]> {
        let off = u32_at(self.data, 12) as usize;
        let name = self.data.get(29..off)?;
        let end = name.iter().position(|&b| b == 0)?;
        (name.first()? == &b'\\').then_some(&name[..=end])
    }

    /// У Single Mapping вход игнорируется, а выход задаёт ровно один SID.
    fn stream(entry: &[u8; 20]) -> Option<[u32; 2]> {
        if u32_at(entry, 16) == 1 {
            return Some([u32_at(entry, 8), 1]);
        }
        let m = Mapping::read(entry)?;
        Some([m.output, m.len])
    }

    fn smmu(self) -> Option<Smmu> {
        let d = self.data.get(..68)?;
        let base = u64_at(d, 16);
        // Только стандартная SMMUv3 с проводными прерываниями. При DeviceID
        // Mapping Index одна из записей могла бы описывать саму SMMU.
        if d[0] != 4
            || u32_at(d, 40) != 0
            || u32_at(d, 24) & (1 << 4) != 0
            || base == 0
            || !base.is_multiple_of(0x1_0000)
        {
            return None;
        }
        base.checked_add(0x2_0000)?;
        let irqs = [u32_at(d, 44), u32_at(d, 48), u32_at(d, 56), u32_at(d, 52)];
        for (i, &irq) in irqs.iter().enumerate() {
            if irq == 0 && (i == 1 || i == 2) {
                continue;
            }
            if !(32..1020).contains(&irq) || irqs[..i].contains(&irq) {
                return None;
            }
        }
        Some(Smmu {
            base,
            irqs,
            phandle: self.phandle(),
            coherent: u32_at(d, 24) & 1 != 0,
        })
    }
}

struct Smmu {
    base: u64,
    irqs: [u32; 4],
    phandle: u32,
    coherent: bool,
}

impl Smmu {
    fn write(&self, w: &mut Writer<'_>) {
        w.begin(Name::new().at("iommu@", self.base).as_str());
        w.strs("compatible", &["arm,smmu-v3"]);
        w.reg(&[(self.base, 0x2_0000)]);
        w.cells("phandle", &[self.phandle]);
        w.cells("#iommu-cells", &[1]);
        if self.coherent {
            w.prop("dma-coherent", &[]);
        }
        let mut names = [""; 4];
        let mut irqs = [[0; 3]; 4];
        let mut n = 0;
        for (irq, name) in self
            .irqs
            .into_iter()
            .zip(["eventq", "priq", "cmdq-sync", "gerror"])
        {
            if irq != 0 {
                names[n] = name;
                irqs[n] = [0, irq - 32, 1];
                n += 1;
            }
        }
        w.strs("interrupt-names", &names[..n]);
        w.cells("interrupts", irqs[..n].as_flattened());
        w.end();
    }
}

type Span = (u64, u64);

/// Суммы для всех этих интервалов проверены при чтении таблиц.
fn overlaps((x, n): Span, (y, m): Span) -> bool {
    n != 0 && m != 0 && x < y + m && y < x + n
}

struct Protection {
    keep: [bool; MAX_NODES],
    smmus: [u64; MAX_SMMUS],
    reserved: [Span; MAX_RMR],
}

impl Protection {
    /// Даже контроллер, который не попадёт в DT, занимает место. Сравниваем
    /// окна в адресах ЦП, уже с учётом смещения из _CRS.
    fn conflicts(&self, root: &Root, ecam: Span) -> bool {
        let clash = |range| {
            self.reserved.iter().any(|&r| overlaps(range, r))
                || self
                    .smmus
                    .iter()
                    .any(|&base| base != 0 && overlaps(range, (base, 0x2_0000)))
        };
        let memory = |r: [u32; 7]| {
            let pair = |i: usize| (u64::from(r[i]) << 32) | u64::from(r[i + 1]);
            clash((pair(3), pair(5)))
        };
        clash(ecam) || memory(root.mem32) || root.mem64.is_some_and(memory)
    }
}

/// Ссылка IORT допустима только на начало узла. Обход ограничен цепочкой
/// RC → [SMMUv3 →] ITS. Рекурсии и переходов по циклу нет.
struct Iort<'a> {
    table: &'a [u8],
    offsets: [u32; MAX_NODES],
    n: usize,
}

impl<'a> Iort<'a> {
    fn read(t: &'a [u8]) -> Option<Self> {
        t.get(..48)?;
        let n = u32_at(t, 36) as usize;
        let mut off = u32_at(t, 40) as usize;
        if off < 48 || !(1..=MAX_NODES).contains(&n) {
            return None;
        }
        let mut offsets = [0; MAX_NODES];
        for slot in &mut offsets[..n] {
            let head = t.get(off..)?.get(..16)?;
            let len = usize::from(u16_at(head, 1));
            if len < 16 || len > t.len() - off {
                return None;
            }
            *slot = off as u32;
            off += len;
        }
        if off != t.len() {
            return None;
        }
        Some(Self {
            table: t,
            offsets,
            n,
        })
    }

    fn node(&self, i: usize) -> Node<'a> {
        let start = self.offsets[i] as usize;
        let len = usize::from(u16_at(self.table, start + 1));
        Node {
            index: i,
            data: &self.table[start..start + len],
        }
    }

    fn target(&self, reference: u32) -> Option<Node<'a>> {
        Some(self.node(self.offsets[..self.n].binary_search(&reference).ok()?))
    }

    /// Резервы важны и при выключенном PCI. Включённый дисплей может
    /// обращаться к памяти через другой контроллер ещё до запуска ядра.
    fn reserve(&self, w: &mut Writer<'_>) -> Result<[Span; MAX_RMR], &'static str> {
        let mut ranges = [(0u64, 0u64); MAX_RMR];
        let mut n = 0;
        for i in 0..self.n {
            let node = self.node(i);
            if node.data[0] != 6 {
                continue;
            }
            for d in node.rmr().ok_or("invalid IORT RMR descriptors")? {
                let (base, len) = (u64_at(d, 0), u64_at(d, 8));
                if len == 0 || base.checked_add(len).is_none_or(|end| end > 1 << 52) {
                    return Err("invalid IORT RMR range");
                }
                // Несколько устройств могут пользоваться одним резервом.
                if let Some(r) = ranges[..n].iter_mut().find(|r| r.0 == base) {
                    r.1 = r.1.max(len);
                    continue;
                }
                *ranges.get_mut(n).ok_or("too many IORT RMR ranges")? = (base, len);
                n += 1;
            }
        }
        if n != 0 {
            w.begin("reserved-memory");
            w.cells("#address-cells", &[2]);
            w.cells("#size-cells", &[2]);
            w.prop("ranges", &[]);
            for (i, range) in ranges[..n].iter().enumerate() {
                w.begin(Name::new().at("rmr@", range.0).as_str());
                w.reg(core::slice::from_ref(range));
                w.cells("phandle", &[RMR_PHANDLE + i as u32]);
                w.end();
            }
            w.end();
        }
        Ok(ranges)
    }

    /// Контроллер с потоками Named Component или RMR нельзя переинициализировать
    /// для PCI. Если ссылка неоднозначна, запрещаем передачу всех контроллеров.
    fn protected(&self, reserved: [Span; MAX_RMR]) -> Option<Protection> {
        let mut keep = [false; MAX_NODES];
        let mut bases = [0u64; MAX_SMMUS];
        let mut count = 0;
        for i in 0..self.n {
            let node = self.node(i);
            let min = match node.data[0] {
                0 | 2 => continue,
                4 => {
                    let base = node.smmu()?.base;
                    if bases[..count].iter().any(|b| b.abs_diff(base) < 0x2_0000)
                        || reserved.iter().any(|&r| overlaps((base, 0x2_0000), r))
                    {
                        return None;
                    }
                    *bases.get_mut(count)? = base;
                    count += 1;
                    continue;
                }
                1 => {
                    node.component_name()?;
                    31
                }
                6 => 28,
                _ => return None,
            };
            for entry in node.mappings(min)? {
                Node::stream(entry)?;
                let target = self.target(u32_at(entry, 12))?;
                if target.data[0] != 4 {
                    return None;
                }
                keep[target.index] = true;
            }
        }
        Some(Protection {
            keep,
            smmus: bases,
            reserved,
        })
    }

    /// Контроллер с действующими потребителями передаётся только для
    /// учёта. Номера потоков из IORT ничего не говорят о текущих STE.
    /// Поэтому нет совместимости с драйвером arm,smmu-v3 и нет выдачи
    /// доменов через iommu-map. Храним отдельный список у каждого узла.
    fn firmware(&self, w: &mut Writer<'_>, index: usize, p: &Protection) -> Option<()> {
        let s = self.node(index).smmu()?;
        w.begin(Name::new().at("iommu@", s.base).as_str());
        w.strs("compatible", &["aid,firmware-smmu-v3"]);
        w.strs("status", &["reserved"]);
        w.reg(&[(s.base, 0x2_0000)]);
        w.cells("phandle", &[s.phandle]);
        for i in 0..self.n {
            let node = self.node(i);
            let min = match node.data[0] {
                1 => 31,
                6 => 28,
                _ => continue,
            };
            let mut ids = [[0u32; 2]; 64];
            let mut n = 0;
            for entry in node.mappings(min)? {
                if u32_at(entry, 12) == self.offsets[index] {
                    ids[n] = Node::stream(entry)?;
                    n += 1;
                }
            }
            if n == 0 {
                continue;
            }
            w.begin(Name::new().num("client-", i as u64).as_str());
            w.cells("aid,stream-ranges", ids[..n].as_flattened());
            if node.data[0] == 1 {
                w.prop("aid,acpi-path", node.component_name()?);
            } else {
                let mut handles = [0; MAX_RMR];
                let descriptors = node.rmr()?;
                for (slot, d) in handles.iter_mut().zip(descriptors) {
                    let at = p
                        .reserved
                        .iter()
                        .position(|r| r.0 == u64_at(d, 0) && r.1 >= u64_at(d, 8))?;
                    *slot = RMR_PHANDLE + at as u32;
                }
                w.cells("memory-region", &handles[..descriptors.len()]);
                w.cells("aid,rmr-flags", &[u32_at(node.data, 16)]);
            }
            w.end();
        }
        w.end();
        Some(())
    }

    fn add_msi(&self, out: &mut Map, m: Mapping, its_ids: &[u32]) -> Option<()> {
        let d = self.target(m.reference)?.data;
        if d.len() < 24 || d[0] != 0 || u32_at(d, 8) != 0 {
            return None;
        }
        // Выбираем первый ITS, названный именно этой группой IORT.
        // Все члены группы должны однозначно находиться в MADT.
        let count = u32_at(d, 16) as usize;
        if !(1..=its_ids.len()).contains(&count) || d.len() != 20 + 4 * count {
            return None;
        }
        let mut seen = 0u32;
        let mut first = None;
        for id in d[20..].as_chunks::<4>().0 {
            let id = u32::from_le_bytes(*id);
            let mut candidates = its_ids.iter().enumerate().filter(|(_, v)| **v == id);
            let i = candidates.next()?.0;
            if candidates.next().is_some() || seen & (1 << i) != 0 {
                return None;
            }
            first.get_or_insert(i);
            seen |= 1 << i;
        }
        out.push(m, ITS_PHANDLE + first? as u32)
    }

    fn routes(&self, root: &Root, its_ids: &[u32]) -> Option<Routes> {
        let mut candidates = (0..self.n).map(|i| self.node(i)).filter(|n| {
            n.data[0] == 2 && n.data.len() >= 32 && u32_at(n.data, 28) == u32::from(root.segment)
        });
        let rc = candidates.next()?;
        if candidates.next().is_some() {
            return None;
        }
        let start = u32::from(root.first) << 8;
        let span = Mapping {
            input: start,
            output: start,
            len: (u32::from(root.last - root.first) + 1) << 8,
            reference: 0,
        };
        let mut out = Routes {
            coherent: u32_at(rc.data, 16) & 1 != 0,
            ..Routes::default()
        };
        for entry in rc.mappings(36)? {
            let Some(m) = span.then(Mapping::read(entry)?) else {
                continue;
            };
            let node = self.target(m.reference)?;
            match node.data[0] {
                0 => self.add_msi(&mut out.msi, m, its_ids)?,
                4 => {
                    let s = node.smmu()?;
                    out.iommu.push(m, s.phandle)?;
                    for e in node.mappings(68)? {
                        if let Some(msi) = m.then(Mapping::read(e)?) {
                            self.add_msi(&mut out.msi, msi, its_ids)?;
                        }
                    }
                }
                _ => return None,
            }
        }
        // Каждая запись в пределах span, пересечения исключены в Map::push.
        // Отсутствие записи не свидетельствует о прямом DMA.
        let covered: u32 = out.msi.entries.iter().map(|e| e[3]).sum();
        (covered == span.len).then_some(out)
    }
}

pub(super) fn write(
    w: &mut Writer<'_>,
    roots: &[Option<Root>],
    mcfg: &[u8],
    iort: &[u8],
    ids: &[u32],
) -> Result<(), &'static str> {
    let Some(iort) = Iort::read(iort) else {
        // В ревизиях с RMR нельзя молча потерять резерв при повреждении структуры.
        return if iort.get(8).is_some_and(|&revision| revision >= 5) {
            Err("invalid IORT node list")
        } else {
            Ok(())
        };
    };
    let reserved = iort.reserve(w)?;
    let Some(protection) = iort.protected(reserved) else {
        return Ok(());
    };
    let mut used = [false; MAX_NODES];
    for root in roots.iter().flatten() {
        let Some(ecam) = root.ecam(mcfg) else {
            continue;
        };
        if protection.conflicts(root, ecam) {
            continue;
        }
        let Some(routes) = iort.routes(root, ids) else {
            continue;
        };
        let streams = &routes.iommu.entries[..routes.iommu.n];
        if streams
            .iter()
            .any(|e| protection.keep[(e[1] - SMMU_PHANDLE) as usize])
        {
            continue;
        }
        for entry in streams {
            used[(entry[1] - SMMU_PHANDLE) as usize] = true;
        }
        root.write(w, ecam, &routes);
    }
    for (i, &enabled) in used[..iort.n].iter().enumerate() {
        if protection.keep[i] {
            iort.firmware(w, i, &protection)
                .ok_or("invalid IORT firmware ownership")?;
        } else if enabled && let Some(s) = iort.node(i).smmu() {
            s.write(w);
        }
    }
    Ok(())
}
