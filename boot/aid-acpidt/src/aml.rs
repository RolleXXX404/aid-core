// SPDX-License-Identifier: Apache-2.0
//! Статические описания устройств из AML (ACPI 6.6, гл. 20 и §6.4).
//! https://uefi.org/specs/ACPI/6.6/20_AML_Specification.html
//! Идём от границы терма к границе. Для вычисляемых ресурсов принимаем
//! только локальные выражения без обращений к устройствам и методам.
//! Неизвестный терм завершает разбор своего пакета. Следующий пакет от него независим.

use super::{Name, Writer, pci, u16_at, u32_at, u64_at};

pub(crate) mod calc;
mod sky1;

fn take<'a>(input: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (data, rest) = input.split_at_checked(n)?;
    *input = rest;
    Some(data)
}

fn byte(input: &mut &[u8]) -> Option<u8> {
    Some(take(input, 1)?[0])
}

/// Длина включает само поле PkgLength. Старшие два бита задают число следующих байтов.
fn package<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let lead = byte(input)?;
    let count = usize::from(lead >> 6);
    let mut len = usize::from(lead & 63);
    if count != 0 {
        if lead & 0x30 != 0 {
            return None;
        }
        for (i, &v) in take(input, count)?.iter().enumerate() {
            len |= usize::from(v) << (4 + 8 * i);
        }
    }
    take(input, len.checked_sub(1 + count)?)
}

/// Абсолютное имя или путь от текущего узла. Возврат к предку здесь не поддержан.
fn path<'a>(input: &mut &'a [u8]) -> Option<(bool, &'a [u8])> {
    let root = input.starts_with(b"\\");
    if root {
        byte(input)?;
    }
    let count = match input.first()? {
        0x2e => {
            byte(input)?;
            2
        }
        0x2f => {
            byte(input)?;
            usize::from(byte(input)?)
        }
        _ => 1,
    };
    let names = take(input, 4 * count)?;
    (count != 0
        && names.iter().enumerate().all(|(i, b)| {
            *b == b'_' || b.is_ascii_uppercase() || (i % 4 != 0 && b.is_ascii_digit())
        }))
    .then_some((root, names))
}

enum Value<'a> {
    Integer(u64),
    String(&'a [u8]),
    Buffer(&'a [u8]),
    Method(u8, &'a [u8]),
    Opaque,
}

fn integer(op: u8, input: &mut &[u8]) -> Option<u64> {
    Some(match op {
        0 | 1 => u64::from(op),
        0xff => u64::MAX,
        0x0a => u64::from(byte(input)?),
        0x0b => u64::from(u16_at(take(input, 2)?, 0)),
        0x0c => u64::from(u32_at(take(input, 4)?, 0)),
        0x0e => u64_at(take(input, 8)?, 0),
        _ => return None,
    })
}

fn value<'a>(input: &mut &'a [u8]) -> Option<Value<'a>> {
    let op = byte(input)?;
    Some(match op {
        0x0d => {
            let len = input.iter().position(|&b| b == 0)?;
            Value::String(&take(input, len + 1)?[..len])
        }
        0x11 => {
            let mut buf = package(input)?;
            let n = integer(byte(&mut buf)?, &mut buf)?;
            if n != buf.len() as u64 {
                return Some(Value::Opaque);
            }
            Value::Buffer(buf)
        }
        0x12 | 0x13 => {
            package(input)?;
            Value::Opaque
        }
        _ => Value::Integer(integer(op, input)?),
    })
}

enum Term<'a> {
    Scope(&'a [u8], &'a [u8]),
    Device(bool, &'a [u8], &'a [u8]),
    Binding(&'a [u8], Value<'a>),
    Other,
}

fn term<'a>(input: &mut &'a [u8]) -> Option<Term<'a>> {
    Some(match byte(input)? {
        0x10 => {
            let mut s = package(input)?;
            Term::Scope(path(&mut s)?.1, s)
        }
        0x5b => match byte(input)? {
            0x82 => {
                let mut d = package(input)?;
                let (root, name) = path(&mut d)?;
                Term::Device(root, name, d)
            }
            // Mutex и OperationRegion пропускаем только при известной длине.
            0x01 => {
                path(input)?;
                byte(input)?;
                Term::Other
            }
            0x80 => {
                path(input)?;
                byte(input)?;
                integer(byte(input)?, input)?;
                integer(byte(input)?, input)?;
                Term::Other
            }
            0x81 | 0x85 => {
                package(input)?; // Field, ThermalZone
                Term::Other
            }
            _ => return None,
        },
        // Объявления External в If (Zero) не создают активных устройств.
        0xa0 if package(input)?.first() == Some(&0) => Term::Other,
        0x08 => {
            let (false, name) = path(input)? else {
                return None;
            };
            Term::Binding(name, value(input)?)
        }
        0x14 => {
            let mut method = package(input)?;
            let (false, name) = path(&mut method)? else {
                return None;
            };
            let flags = byte(&mut method)?;
            Term::Binding(name, Value::Method(flags, method))
        }
        0xa3 => Term::Other,
        _ => return None,
    })
}

struct Device<'a> {
    hid: &'a [u8],
    coherent: bool,
    crs: &'a [u8],
    segment: u16,
    bbn: Option<u8>,
    cba: Option<u64>,
    flag: Option<usize>,
    usb: Option<sky1::UsbStatus>,
}

/// Обе ветви _STA состоят из Return с целой константой. Условие
/// тоже константа. Вызовов методов и чтения памяти здесь нет.
fn conditional_status(mut body: &[u8]) -> Option<u64> {
    if byte(&mut body)? != 0xa0 {
        return None;
    }
    let mut yes = package(&mut body)?;
    let predicate = integer(byte(&mut yes)?, &mut yes)?;
    if byte(&mut body)? != 0xa1 {
        return None;
    }
    let no = package(&mut body)?;
    let result = |mut branch: &[u8]| {
        if byte(&mut branch)? != 0xa4 {
            return None;
        }
        let value = integer(byte(&mut branch)?, &mut branch)?;
        branch.is_empty().then_some(value)
    };
    let (a, b) = (result(yes)?, result(no)?);
    body.is_empty()
        .then_some(if predicate != 0 { a } else { b })
}

/// Метод без аргументов с единственным Return(константа). Ещё одна
/// статическая форма _CRS — Name(RBUF, Buffer(...)) и сразу Return(RBUF).
fn constant<'a>(name: &[u8], val: Value<'a>, wide: bool) -> Value<'a> {
    let Value::Method(flags, body) = val else {
        return val;
    };
    if name == b"_STA"
        && flags & 7 == 0
        && let Some(n) = conditional_status(body)
    {
        return Value::Integer(n);
    }
    if wide
        && matches!(flags, 0 | 8)
        && matches!(name, b"_STA" | b"_SEG" | b"_BBN" | b"_CBA" | b"_CCA")
        && let Some(n) = calc::scalar(body)
    {
        return Value::Integer(n);
    }
    if flags & 7 == 0
        && let Some(mut expr) = body.strip_prefix(b"\xa4")
    {
        return value(&mut expr)
            .filter(|_| expr.is_empty())
            .unwrap_or(Value::Opaque);
    }
    if name == b"_CRS"
        && flags == 8
        && let Some(mut expr) = body.strip_prefix(b"\x08RBUF")
        && let Some(Value::Buffer(buf)) = value(&mut expr)
        && expr == b"\xa4RBUF"
    {
        return Value::Buffer(buf);
    }
    val
}

fn device<'a>(
    path: &[u8],
    mut body: &'a [u8],
    wide: bool,
    scratch: &'a mut [u8; calc::BUFFER],
) -> Option<Device<'a>> {
    let scope = body;
    let (mut has_sta, mut flag, mut shadow) = (false, None, false);
    let (mut uid, mut usb) = (None, None);
    let mut invalid_uid = false;
    let (mut hid, mut coherent, mut crs) = (None, None, None);
    let (mut segment, mut bbn, mut cba) = (None, None, None);
    while !body.is_empty() {
        let Term::Binding(name, value) = term(&mut body)? else {
            continue;
        };
        match (name, constant(name, value, wide)) {
            (b"_HID", Value::String(id)) if hid.is_none() => hid = Some(id),
            (b"_UID", Value::Integer(id)) if uid.is_none() => uid = Some(id),
            (b"_UID", _) => invalid_uid = true,
            // EISA ID PNP0A08 в целочисленной записи.
            (b"_HID", Value::Integer(0x080a_d041)) if hid.is_none() => hid = Some(b"PNP0A08"),
            (b"_CRS", val @ (Value::Buffer(_) | Value::Method(8, _))) if crs.is_none() => {
                crs = Some(val)
            }
            (b"_CCA", Value::Integer(v @ 0..=1)) if coherent.is_none() => coherent = Some(v == 1),
            (b"_SEG", Value::Integer(v)) if segment.is_none() => {
                segment = Some(u16::try_from(v).ok()?)
            }
            (b"_BBN", Value::Integer(v)) if bbn.is_none() => bbn = Some(u8::try_from(v).ok()?),
            (b"_CBA", Value::Integer(v)) if cba.is_none() => cba = Some(v),
            // При отсутствии _STA устройство считается присутствующим и включённым.
            (b"_STA", Value::Integer(v)) if !has_sta && v & 3 == 3 => has_sta = true,
            (b"_STA", Value::Method(8, body)) if !has_sta => {
                flag = Some(sky1::index(path, body)?);
                has_sta = true;
            }
            (b"_STA", Value::Method(0, body)) if !has_sta => {
                usb = Some(sky1::usb(path, body)?);
                has_sta = true;
            }
            (b"GETV", _) => shadow = true,
            (b"_STA" | b"_HID" | b"_CRS" | b"_CCA" | b"_SEG" | b"_BBN" | b"_CBA", _) => {
                return None;
            }
            _ => {}
        }
    }
    let hid = hid?;
    if flag.is_some() && (shadow || hid != b"PNP0A08") {
        return None;
    }
    if usb.is_some_and(|q| {
        shadow
            || invalid_uid
            || hid != b"PNP0D10"
            || uid != Some(u64::from(q.uid))
            || coherent.is_none()
    }) {
        return None;
    }
    let crs = match crs? {
        Value::Buffer(b) => b,
        Value::Method(8, b) if wide => calc::resources(b, scratch, scope)?,
        _ => return None,
    };
    Some(Device {
        hid,
        flag,
        usb,
        coherent: coherent.unwrap_or(false),
        crs,
        segment: segment.unwrap_or(0),
        bbn,
        cba,
    })
}

/// Только непосредственные дети системной шины. Пакеты вложенных устройств пропускаются.
fn visit(mut aml: &[u8], wide: bool, mut found: impl FnMut(Device<'_>)) {
    let mut scratch = [0; calc::BUFFER];
    while let Some(t) = term(&mut aml) {
        match t {
            Term::Scope(b"_SB_", mut body) => {
                while let Some(child) = term(&mut body) {
                    if let Term::Device(false, name, data) = child
                        && name.len() == 4
                        && let Some(d) = device(name, data, wide, &mut scratch)
                    {
                        found(d);
                    }
                }
            }
            Term::Device(_, name, data) if name.len() == 8 && name.starts_with(b"_SB_") => {
                if let Some(d) = device(&name[4..], data, wide, &mut scratch) {
                    found(d);
                }
            }
            _ => {}
        }
    }
}

/// Шаблон ресурсов (ACPI §6.4). При ненулевой сумме в EndTag проверяется весь буфер.
pub(super) fn resources(
    mut buf: &[u8],
    mut accept: impl FnMut(u8, &[u8]) -> Option<()>,
) -> Option<()> {
    let all = buf;
    loop {
        let tag = byte(&mut buf)?;
        if tag == 0x79 {
            let sum = byte(&mut buf)?;
            return (buf.is_empty()
                && (sum == 0 || all.iter().fold(0u8, |s, &b| s.wrapping_add(b)) == 0))
                .then_some(());
        }
        if tag == 0x55 {
            // Fixed DMA. Принимающий сам решает, разрешён ли этот ресурс.
            accept(tag, take(&mut buf, 5)?)?;
            continue;
        }
        if tag & 0x80 == 0 {
            return None;
        }
        let len = usize::from(u16_at(take(&mut buf, 2)?, 0));
        accept(tag, take(&mut buf, len)?)?;
    }
}

#[derive(Clone, Copy)]
struct Mmio {
    base: u32,
    size: u32,
    irq: u32,
    edge: bool,
    coherent: bool,
}

/// Pin Group Function в _CRS портов CIX. Проверяем поля смещений
/// от начала дескриптора, обе строки и отсутствие данных поставщика.
/// Назначение выводов UART, подготовленное прошивкой, не меняется.
fn pin_group_function(data: &[u8]) -> bool {
    if data.len() < 14
        || data[0] != 1
        || u16_at(data, 1) & !3 != 0
        || u16_at(data, 6) != 17
        || usize::from(u16_at(data, 10)) != data.len() + 3
        || u16_at(data, 12) != 0
    {
        return false;
    }
    let Some(offset) = usize::from(u16_at(data, 8)).checked_sub(3) else {
        return false;
    };
    let Some((head, label)) = data.split_at_checked(offset) else {
        return false;
    };
    let valid = |s: &[u8]| s.len() > 1 && s.last() == Some(&0) && !s[..s.len() - 1].contains(&0);
    head.get(14..).is_some_and(valid) && valid(label)
}

impl Device<'_> {
    fn mmio(&self) -> Option<Mmio> {
        let (mut reg, mut spi) = (None, None);
        let (mut pins, mut dma) = (false, 0u8);
        resources(self.crs, |tag, data| {
            match tag {
                // Эти дескрипторы только сопутствуют UART. Мост извлекает
                // GSIV для уже выбранной консоли и не выдаёт права на DMA.
                0x55 if self.hid == b"ARMH0011" && data[4] <= 5 && dma < 2 => dma += 1,
                0x91 if self.hid == b"ARMH0011" && !pins && pin_group_function(data) => pins = true,
                // Memory32Fixed, доступ на чтение и запись.
                0x86 if data.len() == 9 && data[0] == 1 && reg.is_none() => {
                    let (base, size) = (u32_at(data, 1), u32_at(data, 5));
                    if base == 0 || !base.is_multiple_of(4) || size < 0x100 {
                        return None;
                    }
                    base.checked_add(size - 1)?;
                    reg = Some((base, size));
                }
                // Extended Interrupt, ровно один выделенный SPI. GIC поддерживает
                // высокий уровень или нарастающий фронт.
                0x89 if data.len() == 6
                    && matches!(data[0], 1 | 3)
                    && data[1] == 1
                    && spi.is_none() =>
                {
                    let irq = u32_at(data, 2);
                    if !(32..1020).contains(&irq) {
                        return None;
                    }
                    spi = Some((irq, data[0] == 3));
                }
                _ => return None,
            }
            Some(())
        })?;
        let (base, size) = reg?;
        let (irq, edge) = spi?;
        Some(Mmio {
            base,
            size,
            irq,
            edge,
            coherent: self.coherent,
        })
    }
}

/// Инвентаризация встроенного xHCI. Само наличие в таблицах не
/// подтверждает возможность DMA и не передаёт контроллер драйверу.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbController {
    pub uid: u8,
    pub base: u32,
    pub size: u32,
    pub irq: u32,
    pub coherent: bool,
    pub enabled: Option<bool>,
    pub on: usize,
    pub other_role: Option<usize>,
}

/// Столько транспортов принимает platform::find_devices. У PL011 выбирается только
/// прерывание, сам порт определяют SPCR, DBG2 или параметры запуска.
#[derive(Default)]
pub(super) struct Devices {
    pub(super) wide: bool,
    pub(super) usb: [Option<UsbController>; 10],
    virtio: [Option<Mmio>; 32],
    ports: [Option<Mmio>; 8],
    pub(super) roots: [Option<pci::Root>; pci::MAX_HOSTS],
}

impl Devices {
    pub(super) fn read(&mut self, aml: &[u8]) {
        self.read_enabled(aml, false, |_| None);
    }

    pub(super) fn read_sky1(
        &mut self,
        aml: &[u8],
        mut read: impl FnMut(u64, usize, usize) -> Option<u8>,
    ) {
        let base = sky1::base(aml);
        // На этой прошивке каждый корень должен подтвердить свой индекс.
        // При потере _STA обычное правило «нет _STA — включён» неприменимо.
        self.read_enabled(aml, true, |i| base.and_then(|a| read(a, sky1::LEN, i)));
    }

    fn read_enabled(&mut self, aml: &[u8], sky1: bool, mut read: impl FnMut(usize) -> Option<u8>) {
        visit(aml, self.wide, |d| {
            let slots: &mut [_] = match d.hid {
                b"LNRO0005" => &mut self.virtio,
                b"ARMH0011" => &mut self.ports,
                b"PNP0D10" if sky1 => {
                    let (Some(q), Some(m)) = (d.usb, d.mmio()) else {
                        return;
                    };
                    if m.edge
                        || m.size != 0x8000
                        || !m.base.is_multiple_of(0x8000)
                        || self
                            .usb
                            .iter()
                            .flatten()
                            .any(|u| u.base == m.base || u.irq == m.irq)
                    {
                        return;
                    }
                    let on = read(q.on);
                    let role = q.other_role.map_or(Some(0), &mut read);
                    self.usb[usize::from(q.uid)] = Some(UsbController {
                        uid: q.uid,
                        base: m.base,
                        size: m.size,
                        irq: m.irq,
                        coherent: m.coherent,
                        enabled: on.zip(role).map(|(v, other)| v != 0 && other == 0),
                        on: q.on,
                        other_role: q.other_role,
                    });
                    return;
                }
                b"PNP0A08" => {
                    if let Some(root) = pci::Root::read(d.crs, d.segment, d.bbn, d.cba, d.coherent)
                        && if sky1 {
                            d.flag.and_then(&mut read).is_some_and(|v| v != 0)
                        } else {
                            d.flag.is_none()
                        }
                        && let Some(slot) = self.roots.iter_mut().find(|s| s.is_none())
                    {
                        *slot = Some(root);
                    }
                    return;
                }
                _ => return,
            };
            let Some(m) = d.mmio() else { return };
            if slots
                .iter()
                .flatten()
                .any(|s| s.base == m.base || s.irq == m.irq)
            {
                return;
            }
            if let Some(slot) = slots.iter_mut().find(|s| s.is_none()) {
                *slot = Some(m);
            }
        });
    }

    pub(super) fn pl011_irq(&self, base: u64) -> Option<u32> {
        self.ports
            .iter()
            .flatten()
            .find(|p| u64::from(p.base) == base && !p.edge)
            .map(|p| p.irq)
    }

    pub(super) fn write(&self, w: &mut Writer<'_>) {
        let mut name = Name::new();
        for m in self.virtio.iter().flatten() {
            let base = u64::from(m.base);
            w.begin(name.at("virtio_mmio@", base).as_str());
            w.strs("compatible", &["virtio,mmio"]);
            w.reg(&[(base, u64::from(m.size))]);
            w.cells("interrupts", &[0, m.irq - 32, if m.edge { 1 } else { 4 }]);
            if m.coherent {
                w.prop("dma-coherent", &[]);
            }
            w.end();
        }
    }
}
