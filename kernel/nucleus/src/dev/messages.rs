// SPDX-License-Identifier: Apache-2.0
//! Привязка сообщений PCIe. Таблица MSI-X и PBA всегда принадлежат
//! ядру, в том числе до первой привязки и после закрытия Interrupt.
#![forbid(unsafe_code)]

use aid_abi::{
    Error,
    pci::msi::{Msix, VECTOR_MASK},
};

use super::{Bdf, Claim, Entry, Pci, REGION_SHIFT, Target, dma, host, irq, its, window};
mod routes;
use routes::{Routes, Vector};

#[derive(Clone, Copy, Default)]
pub struct Request {
    pub event: u16,
    pub cpu: Option<usize>,
    /// При явном выборе вектора предпочтителен MSI-X. Старый ABI
    /// использует MSI при наличии у функции обоих механизмов.
    pub explicit: bool,
}

pub(super) struct Group {
    vectors: Routes,
    table: Option<Msix>,
    address: u64,
}

pub(super) fn check_access(e: &Entry, offset: u64, width: u64) -> Result<(), Error> {
    if let Some(table) = e.pci.and_then(|p| p.messages.msix) {
        let bar = (offset >> REGION_SHIFT) as usize;
        let off = offset & ((1 << REGION_SHIFT) - 1);
        if table.protected(bar, off, width) {
            return Err(Error::AccessDenied);
        }
    }
    Ok(())
}

fn entry(e: &Entry, table: Msix, event: u16) -> Result<(crate::mmio::Window, usize), Error> {
    let (bar, offset) = table.entry(event).ok_or(Error::OutOfRange)?;
    // При PCI_ATTACH проверен весь диапазон по размеру этого же BAR.
    window(e, ((bar as u64) << REGION_SHIFT) | offset, 4)
}

fn mask(e: &Entry, table: Msix, event: u16) -> bool {
    let Ok((m, off)) = entry(e, table, event) else {
        return false;
    };
    m.write32(off + 12, VECTOR_MASK);
    m.read32(off + 12) & VECTOR_MASK != 0
}

fn prepare(e: &Entry, table: Msix, event: u16, addr: u64, message: u16) -> Result<(), Error> {
    let (m, off) = entry(e, table, event)?;
    if m.read32(off + 12) & VECTOR_MASK == 0 {
        return Err(Error::BadState);
    }
    m.write32(off, addr as u32);
    m.write32(off + 4, (addr >> 32) as u32);
    m.write32(off + 8, u32::from(message));
    if m.read32(off) != addr as u32
        || m.read32(off + 4) != (addr >> 32) as u32
        || m.read32(off + 8) != u32::from(message)
    {
        return Err(Error::BadState);
    }
    Ok(())
}

impl Group {
    fn new(owner: u32, pci: Pci, c: &Claim, request: Request) -> Result<Self, Error> {
        let (controller, dev) = pci.devid.ok_or(Error::NotSupported)?;
        let caps = pci.messages;
        let table = if request.explicit || caps.msi.is_none() {
            caps.msix
        } else {
            None
        };
        if table.is_none() && caps.msi.is_none() {
            return Err(Error::NotSupported);
        }
        let count = table.map_or(1, |x| x.count);
        if request.event >= count {
            return Err(Error::OutOfRange);
        }
        if c.dma.is_none() && !c.trusted_dma {
            return Err(Error::AccessDenied);
        }
        let (bell, max_page, vectors) = if let Some(bell) = irq::v2m::doorbell(controller) {
            // Сначала исключительное владение страницей, затем её
            // отображение. Владение не снимается при закрытии одного IRQ.
            let d = irq::v2m::Device::new(owner, count, request.cpu)?;
            (bell, aid_fdt::v2m::SIZE, Routes::Frame(d))
        } else {
            if request
                .cpu
                .is_some_and(|cpu| !its::available(controller, cpu))
            {
                return Err(Error::OutOfRange);
            }
            let bell = its::doorbell(controller).ok_or(Error::NotSupported)?;
            (
                bell,
                64 << 10,
                Routes::Its(its::Device::at(controller, dev, count)?),
            )
        };
        let address = match (c.dma, pci.stream) {
            (Some(d), _) => dma::msi_doorbell(d, bell, max_page)?,
            (None, None) if c.trusted_dma => bell,
            (None, None) => return Err(Error::AccessDenied),
            (None, Some(_)) => return Err(Error::BadState),
        };
        Ok(Self {
            vectors,
            table,
            address,
        })
    }

    /// Прерывания функции разрешаются только после подготовки ITT, масок,
    /// адреса звонка и привязки. Ожидающее событие может прийти уже
    /// внутри записи, снимающей маску.
    fn program(&self, pci: Pci, e: &Entry, v: Vector, first: bool) -> Result<(), Error> {
        self.vectors.start(v)?;
        let event = v.event();
        let ecam = host(pci.host).ok_or(Error::NotSupported)?.ecam;
        let f = Bdf::from_rid(pci.rid);
        if let Some(x) = self.table {
            if first && (!ecam.msix_enable(f, x, true) || !(0..x.count).all(|n| mask(e, x, n))) {
                return Err(Error::BadState);
            }
            prepare(e, x, event, self.address, v.data())?;
            let (m, off) = entry(e, x, event)?;
            m.write32(off + 12, 0);
            if m.read32(off + 12) & VECTOR_MASK != 0 || (first && !ecam.msix_enable(f, x, false)) {
                return Err(Error::BadState);
            }
        } else {
            let m = pci.messages.msi.ok_or(Error::NotSupported)?;
            if !ecam.msi_enable(f, m, self.address, v.data()) {
                return Err(Error::BadState);
            }
        }
        Ok(())
    }

    /// Ссылку на устройство до конца разбора держит irq_refs.
    /// Вызывать без блокировок. Ссылки целей уходят после отсоединения
    /// их от таблицы обработчиков LPI.
    pub(super) fn shutdown(self, i: u32, e: &Entry) -> bool {
        let mut safe = e.pci.is_some_and(disable);
        if let Some(x) = self.table {
            self.vectors.each(|v| safe &= mask(e, x, v.event()));
        }
        self.vectors.each(|v| {
            if let Some(old) = irq::message_unbind(v.intid(), i) {
                old.release();
            }
        });
        // При неподтверждённом выключении источник может по-прежнему
        // посылать сообщения. В таком случае Drop удержит ITT и LPI.
        self.vectors.remove(safe)
    }
}

fn disable(pci: Pci) -> bool {
    host(pci.host).is_some_and(|h| {
        h.ecam
            .disable_messages(Bdf::from_rid(pci.rid), pci.messages)
    })
}

/// Старый вектор остаётся на своей коллекции при замене получателя.
/// Второй режим одновременно не включается.
pub(super) fn bind(
    i: u32,
    e: &Entry,
    c: &mut Claim,
    target: Target,
    request: Request,
) -> Result<Option<Target>, Error> {
    let pci = e.pci.ok_or(Error::NotSupported)?;
    if c.held || (c.dma.is_none() && pci.stream.is_some()) {
        return Err(Error::BadState);
    }
    let first = c.msi.is_none();
    if first {
        c.msi = Some(Group::new(i, pci, c, request)?);
    }
    let group = c.msi.as_mut().ok_or(Error::Internal)?;
    if group.vectors.failed() {
        return Err(Error::BadState);
    }
    if request.explicit && group.table.is_none() && pci.messages.msix.is_some() {
        return Err(Error::Busy);
    }
    let event = request.event;
    if let Some(v) = group.vectors.get(event) {
        if request.cpu.is_some_and(|cpu| cpu != v.cpu()) {
            return Err(Error::Busy);
        }
        return irq::message_bind(v.intid(), target, i);
    }
    let v = match group.vectors.add(event, request.cpu) {
        Ok(v) => v,
        Err(err) => {
            if first {
                c.held |= group.vectors.failed();
                c.msi = None;
            }
            return Err(err);
        }
    };
    let bound = irq::message_bind(v.intid(), target, i);
    let result = match bound {
        Ok(_) => group.program(pci, e, v, first),
        Err(err) => Err(err),
    };
    if let Err(err) = result {
        // Ответственность за ссылку на target при ошибке остаётся у
        // вызывающего. Сначала прекратить доставку в эту привязку.
        let safe = if first {
            disable(pci)
        } else {
            group.table.is_some_and(|x| mask(e, x, event))
        };
        if bound.is_ok() {
            irq::message_unbind(v.intid(), i);
        }
        let rolled_back = if first {
            c.msi.take().is_some_and(|g| g.vectors.remove(safe))
        } else {
            group.vectors.discard(v, safe)
        };
        if !rolled_back {
            c.held = true;
        }
        return Err(err);
    }
    bound
}

pub(super) fn route(pci: Pci, c: &mut Claim, event: u16, cpu: usize) -> Result<(), Error> {
    if c.held || (c.dma.is_none() && pci.stream.is_some()) {
        return Err(Error::BadState);
    }
    let group = c.msi.as_mut().ok_or(Error::NotFound)?;
    let result = group.vectors.route(event, cpu);
    c.held |= group.vectors.failed();
    result
}

pub(super) fn info(
    i: u32,
    e: &Entry,
    c: &Claim,
    event: u16,
    deliveries: bool,
) -> Result<[u64; 4], Error> {
    let caps = e.pci.ok_or(Error::NotSupported)?.messages;
    if c.held || c.msi.as_ref().is_some_and(|g| g.vectors.failed()) {
        return Err(Error::BadState);
    }
    let count = caps.msix.map_or(0, |x| x.count);
    if count == 0 && caps.msi.is_none() {
        return Err(Error::NotSupported);
    }
    if event >= count.max(1) {
        return Err(Error::OutOfRange);
    }
    let mut result = [u64::from(count), 0, 0, 0];
    if let Some(g) = &c.msi
        && let Some(v) = g.vectors.get(event)
    {
        let (last, fired) = irq::message_stats(v.intid(), i).ok_or(Error::BadState)?;
        result[1] = v.cpu() as u64 + 1;
        result[2] = last as u64;
        result[3] = if deliveries {
            fired
        } else if g.table.is_some() {
            aid_abi::irq::MSIX
        } else {
            aid_abi::irq::MSI
        };
    }
    Ok(result)
}
