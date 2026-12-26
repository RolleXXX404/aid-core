// SPDX-License-Identifier: Apache-2.0
//! Проверка прав ABI при получении устройства, привязке IRQ и работе с доменом DMA.
#![forbid(unsafe_code)]

use super::{
    Cap, DMA_DOMAIN_RIGHTS, Error, OBJECTS, ObjKind, ObjRef, Objects, ROOT_RIGHTS, Rights, Target,
    accepts_caps, cap, cspace, lookup, notify_target, port, process, settle_teardowns, smp,
};

/// Взять устройство: capability на его регистры, на его прерывание и — у устройства за
/// SMMU — на его домен DMA.
pub(super) fn device_claim(pid: u32, devs: u64, index: u64, dma: u64) -> Result<[u64; 4], Error> {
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
pub(super) fn dma_bind(pid: u32, dom_h: u64, notif_h: u64, bits: u64) -> Result<[u64; 4], Error> {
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
pub(super) fn dma_watch(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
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
pub(super) fn bind_dma(
    dom: u32,
    who: crate::dma::Recipient,
    to: Option<Target>,
) -> Result<[u64; 4], Error> {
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
pub(super) fn dma_map(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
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
pub(super) fn irq_bind(pid: u32, irq_h: u64, notif_h: u64, bits: u64) -> Result<[u64; 4], Error> {
    let dev = lookup(pid, irq_h, ObjKind::Interrupt, Rights::MANAGE)?;
    let notif = lookup(pid, notif_h, ObjKind::Notification, Rights::SIGNAL)?;
    bind_irq(
        dev.obj.id,
        notify_target(notif.obj.id, bits),
        crate::dev::IrqRequest::default(),
    )
}

pub(super) fn irq_vector_bind(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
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
    bind_irq(
        irq.obj.id,
        to,
        crate::dev::IrqRequest {
            event,
            cpu,
            explicit: true,
        },
    )
}

/// Прерывание устройства `dev` — к цели `to` (её ссылку вызывающий уже взял); прежняя
/// отпускается.
pub(super) fn bind_irq(
    dev: u32,
    to: Target,
    request: crate::dev::IrqRequest,
) -> Result<[u64; 4], Error> {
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
