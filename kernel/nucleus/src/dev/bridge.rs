// SPDX-License-Identifier: Apache-2.0
//! Защита маршрутов PCIe (ADR 042, 076). Все изменения топологии и
//! регистрация функций одного ECAM сериализованы его HOST_LOCKS.
//! После публикации путь неизменен, COMMAND меняет только взятие функции.
#![forbid(unsafe_code)]

use super::{Entry, Host, MAX, publish};
use crate::pcie::{self, Bdf, Ecam};
use crate::platform::PciHost;
use aid_abi::Error;
use aid_abi::pci::{Probe, Windows, bridge::*};

#[derive(Clone, Copy)]
struct Port {
    numbers: Buses,
    managed: bool,
    firmware: bool,
}

impl Port {
    const EMPTY: Self = Self {
        numbers: Buses {
            secondary: 0,
            subordinate: 0,
        },
        managed: false,
        firmware: false,
    };
}

/// Храним адреса на шине. При загрузке map_window уже исключил
/// пересечения окон и в адресах PCI, и в адресах ЦП.
pub(super) struct Fabric {
    ports: [Port; 256],
    used: BusMap,
    claims: [(u32, Resources); MAX],
    n: usize,
    failed: bool,
}

impl Fabric {
    pub(super) const fn new() -> Self {
        Self {
            ports: [Port::EMPTY; 256],
            used: BusMap::EMPTY,
            claims: [(0, Resources::EMPTY); MAX],
            n: 0,
            failed: false,
        }
    }

    /// Проверка до снятия декодирования. Если за живым мостом может
    /// быть дисплей или неизвестная иерархия, оставляем хост прошивке.
    pub(super) fn prepare(&mut self, ecam: &Ecam, host: &PciHost) -> bool {
        let root = host.bus_start;
        let mut functions = [false; 256];
        for dev in 0..32 {
            for func in 0..8 {
                let f = Bdf {
                    bus: root,
                    dev,
                    func,
                };
                if !present(ecam, f) {
                    if func == 0 {
                        break;
                    }
                    continue;
                }
                let header = (ecam.read32(f, pcie::HEADER) >> 16) as u8;
                let slot = (f.rid() & 255) as usize;
                let active = ecam.read32(f, pcie::COMMAND) & 6 != 0;
                match header & 0x7f {
                    0 => {
                        let display = ecam.read32(f, pcie::CLASS) >> 24 == 3;
                        if display && active {
                            return false;
                        }
                        functions[slot] = !display;
                    }
                    1 => {
                        let word = ecam.read32(f, BUS_NUMBERS);
                        let Some(numbers) = Buses::decode(root, host.bus_end, word) else {
                            return false;
                        };
                        let managed = ecam.port(f).is_some();
                        if !self.used.insert(numbers) || (active && !managed) {
                            return false;
                        }
                        if numbers.secondary != 0 {
                            let child = endpoint(numbers.secondary);
                            if active && present(ecam, child) && !ecam.single(child) {
                                return false;
                            }
                        } else if active {
                            return false;
                        }
                        self.ports[slot] = Port {
                            numbers,
                            managed,
                            firmware: numbers.secondary != 0,
                        };
                    }
                    _ => return false,
                }
                if func == 0 && header & 0x80 == 0 {
                    break;
                }
            }
        }
        // F12. Сначала конечная функция, затем пересылка моста.
        for (slot, &regular) in functions.iter().enumerate() {
            let f = root_function(root, slot);
            let port = self.ports[slot];
            if regular {
                let cmd = ecam.read32(f, pcie::COMMAND);
                if cmd & 6 != 0 {
                    ecam.enable(f, false, false);
                    if ecam.read32(f, pcie::COMMAND) & 6 != 0 {
                        return false;
                    }
                }
            } else if port.managed {
                if port.firmware {
                    let child = endpoint(port.numbers.secondary);
                    if present(ecam, child) && ecam.single(child) && !ecam.quiet_endpoint(child) {
                        return false;
                    }
                }
                if !ecam.quiet(f) {
                    return false;
                }
            }
        }
        true
    }

    pub(super) fn attached(&self, rid: u32) -> bool {
        self.claims[..self.n].iter().any(|&(r, _)| r == rid)
    }

    /// Вторая шина достижима только через единственный известный порт.
    /// За пределы одной непосредственно подключённой функции не выходим.
    pub(super) fn parent(&self, h: &Host, f: Bdf) -> Result<Option<Bdf>, Error> {
        if self.failed {
            return Err(Error::BadState);
        }
        if f.bus == h.host.bus_start {
            return Ok(None);
        }
        let (slot, port) = self
            .ports
            .iter()
            .enumerate()
            .find(|(_, p)| p.managed && p.numbers.secondary == f.bus && f.bus != 0)
            .ok_or(Error::NotSupported)?;
        let p = root_function(h.host.bus_start, slot);
        let word = h.ecam.read32(p, BUS_NUMBERS);
        if Buses::decode(h.host.bus_start, h.host.bus_end, word) != Some(port.numbers)
            || h.ecam.read32(p, pcie::COMMAND) & 7 != 0
            || !h.ecam.single(f)
        {
            return Err(Error::NotSupported);
        }
        Ok(Some(p))
    }

    /// До первой регистрации сервис может назначить номер неразмеченной
    /// шине и измерить два локальных BAR. Окнами, ACS и COMMAND ведает ядро.
    pub(super) fn configure(
        &mut self,
        h: &Host,
        f: Bdf,
        reg: usize,
        value: u32,
    ) -> Result<(), Error> {
        let first = h.host.bus_start;
        if self.failed || self.n != 0 || f.bus != first {
            return Err(Error::AccessDenied);
        }
        let port = &mut self.ports[(f.rid() & 255) as usize];
        if !port.managed || h.ecam.read32(f, pcie::COMMAND) & 7 != 0 {
            return Err(Error::AccessDenied);
        }
        if matches!(reg, 0x10 | 0x14) && port.numbers.secondary != 0 {
            h.ecam.write32(f, reg, value);
            return Ok(());
        }
        if reg != BUS_NUMBERS || port.firmware {
            return Err(Error::AccessDenied);
        }
        let old = h.ecam.read32(f, reg);
        let Some(next) = Buses::decode(first, h.host.bus_end, value) else {
            return Err(Error::OutOfRange);
        };
        let mut used = self.used;
        if value >> 24 != old >> 24 || next.secondary != next.subordinate {
            return Err(Error::InvalidArgs);
        }
        if port.numbers.secondary != 0 {
            if next.secondary != 0 {
                return Err(Error::Busy);
            }
            used.release(port.numbers.secondary);
        } else if !used.insert(next) {
            return Err(Error::Busy);
        }
        h.ecam.write32(f, reg, value);
        if h.ecam.read32(f, reg) != value {
            h.ecam.write32(f, reg, old);
            self.failed = h.ecam.read32(f, reg) != old;
            return Err(Error::BadState);
        }
        self.used = used;
        port.numbers = next;
        Ok(())
    }

    pub(super) fn commit(
        &mut self,
        h: &Host,
        e: Entry,
        probe: &Probe,
        windows: Windows,
        fault: bool,
    ) -> Result<u32, Error> {
        let pci = e.pci.ok_or(Error::Internal)?;
        let (resources, program) = if let Some(port) = pci.port {
            let caps = h.ecam.port(port).ok_or(Error::NotSupported)?;
            let local = h.ecam.probe_port(port).ok_or(Error::BadState)?;
            let plan = Forward::checked(windows, probe, &local, caps.wide)?;
            (plan.resources, Some((port, caps, plan.registers)))
        } else {
            (Resources::bars(probe, windows)?, None)
        };
        if self.claims[..self.n]
            .iter()
            .any(|(_, r)| r.overlaps(&resources))
        {
            return Err(Error::Busy);
        }
        let slot = self.claims.get_mut(self.n).ok_or(Error::NoResources)?;
        let finish = || {
            if fault {
                return Err(Error::NoResources);
            }
            publish(e).ok_or(Error::NoResources)
        };
        let index = if let Some((p, caps, registers)) = program {
            caps.install(
                |reg| h.ecam.read32(p, reg),
                |reg, value| h.ecam.write32(p, reg, value),
                registers,
                finish,
            )
            .map_err(|err| match err {
                InstallError::Rejected(reason) => reason,
                InstallError::Unconfirmed => {
                    self.failed = true;
                    Error::BadState
                }
            })?
        } else {
            finish()?
        };
        *slot = (pci.rid, resources);
        self.n += 1;
        Ok(index)
    }
}

fn present(ecam: &Ecam, f: Bdf) -> bool {
    !matches!(ecam.read32(f, 0) & 0xffff, 0 | 0xffff)
}

fn endpoint(bus: u8) -> Bdf {
    Bdf {
        bus,
        dev: 0,
        func: 0,
    }
}

fn root_function(bus: u8, slot: usize) -> Bdf {
    Bdf::from_rid((u32::from(bus) << 8) | slot as u32)
}
