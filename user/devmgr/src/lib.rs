// SPDX-License-Identifier: Apache-2.0
//! Поиск и получение устройства для поддерживаемого драйвера.
//! Сервис не получает BootPackage, Dma, Power или доступ к процессам.
#![no_std]
#![forbid(unsafe_code)]

use aid_abi::{
    Error, device,
    manager::{Class, Request},
    pci, sys,
};
use aid_sys::{call1, ipc_raw, message, syscall};

/// Владелец ответа до успешной передачи всех прав. На любой ошибке
/// освобождаются и устройство, и домен (включая случай закрытого канала).
#[derive(Default)]
pub struct Grant {
    pub slot: u8,
    caps: [u32; 3],
}

impl Grant {
    pub fn from_message(q: Request, slot: u8, packet: &mut message::Message) -> Option<Self> {
        let kinds = q.class.gifts();
        if packet.caps().len()!=kinds.len() || !packet.caps().iter().zip(kinds).all(|(&h,&kind)| {
            matches!(call1(sys::HANDLE_INSPECT,u64::from(h)),[0,k,_,_] if k==u64::from(kind))
        }) {return None;}
        let caps = match kinds.len() {
            1 => [packet.take_one()? as u32, 0, 0],
            2 => {
                let [a, b] = packet.take()?;
                [a, b, 0]
            }
            3 => packet.take()?,
            _ => return None,
        };
        Some(Self { slot, caps })
    }

    pub fn mmio(&self) -> u64 {
        u64::from(self.caps[0])
    }

    pub fn take(&mut self, index: usize) -> u64 {
        self.caps
            .get_mut(index)
            .map_or(0, |h| u64::from(core::mem::take(h)))
    }

    pub fn send(mut self, end: u64, request: Request) -> Result<(), Error> {
        let n = request.class.gifts().len();
        if self.caps[..n].contains(&0) {
            return Err(Error::BadState);
        }
        message::send(end, &request.reply(Ok(self.slot)), &self.caps[..n])?;
        self.caps[..n].fill(0);
        Ok(())
    }
}

impl Drop for Grant {
    fn drop(&mut self) {
        for h in self.caps.into_iter().filter(|h| *h != 0) {
            call1(sys::HANDLE_CLOSE, u64::from(h));
        }
    }
}

fn mmio(h: u64, off: u64) -> Result<u64, Error> {
    match syscall(sys::MMIO_READ, [h, off, 4, 0]) {
        [0, v, _, _] => Ok(v),
        _ => Err(Error::BadState),
    }
}

/// Проверку на том же пути может запустить init со своим Devices.
/// Функции PCI и транспорты MMIO никогда не опрашиваются как устройства
/// другого класса. Для PCIe прямой DMA не запрашиваем даже на пробу.
pub fn acquire(devices: u64, q: Request) -> Result<Grant, Error> {
    if q.class == Class::Screen {
        let [status, h, _, _] = call1(sys::FB_CLAIM, devices);
        if status != 0 {
            return Err(Error::from_status(status as i64).unwrap_or(Error::Internal));
        }
        return Ok(Grant {
            slot: 0,
            caps: [h as u32, 0, 0],
        });
    }
    let mut skipped = None;
    for slot in q.first..q.end {
        let id = u64::from(slot);
        let desc = ipc_raw(sys::DEVICE_INFO, devices, [id, 0, 0, 0, 0, 0, 0]);
        if desc.status == Error::NotFound.status() {
            break;
        }
        if desc.status != 0 {
            return Err(Error::from_status(desc.status).unwrap_or(Error::Internal));
        }
        let kind = desc.w[0];
        let candidate = match q.class {
            Class::Uart => kind == device::UART_PL011 && desc.w[3] as u32 >= 32,
            Class::UsbKeyboard => {
                kind == device::PCI && (desc.w[3] >> 32) == u64::from(pci::NEC_XHCI)
            }
            Class::PciHost => kind == device::PCI_HOST,
            _ => kind == device::VIRTIO_MMIO && q.class.virtio().is_some(),
        };
        if !candidate {
            continue;
        }
        let [st, m, i, d] = syscall(sys::DEVICE_CLAIM, [devices, id, 0, 0]);
        if st != 0 {
            let why = Error::from_status(st as i64).unwrap_or(Error::Internal);
            if why == Error::Busy && kind == device::VIRTIO_MMIO {
                // На другом транспорте может находиться искомое устройство.
                continue;
            }
            skipped = Some(why);
            continue;
        }
        let grant = Grant {
            slot,
            caps: [m as u32, i as u32, d as u32],
        };
        if let Some(expected) = q.class.virtio() {
            if mmio(m, 0)? != 0x7472_6976 || mmio(m, 8)? != expected {
                continue;
            }
            if d != 0
                || !matches!(syscall(sys::DEVICE_INFO,[devices,id,device::INFO_FLAGS,0]),[0,f,_,_] if f&device::DMA_COHERENT!=0)
            {
                return Err(Error::NotSupported);
            }
            // До замены памяти старых очередей нужен сброс именно этого
            // транспорта. Драйвер затем сам инициализирует устройство.
            if !aid_virtio::reset(m) {
                return Err(Error::TimedOut);
            }
        }
        if q.class == Class::UsbKeyboard && d == 0 {
            return Err(Error::NotSupported);
        }
        return Ok(grant);
    }
    Err(skipped.unwrap_or(Error::NotFound))
}
