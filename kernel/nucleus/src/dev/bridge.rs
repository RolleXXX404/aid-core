// SPDX-License-Identifier: Apache-2.0
//! Защита ветвей PCIe (ADR 042, 076, 079). HOST_LOCKS сериализует
//! нумерацию шин, изменение окон и включение пересылки одного хоста.
//! Все обходы ограничены числом шин, рекурсии на стеке ядра нет.
#![forbid(unsafe_code)]

use super::{Entry, Host, MAX, Pci, publish_pci};
use crate::pcie::{self, Bdf, Ecam};
use crate::platform::PciHost;
use aid_abi::Error;
use aid_abi::pci::{
    Probe, Windows,
    bridge::{
        BUS_NUMBERS, Buses, Forward, Port, Registers, Resources, conventional_rids, endpoint,
    },
    topology::{Kind, Link, Tree},
};

#[derive(Clone, Copy)]
struct Change {
    bridge: Bdf,
    caps: Port,
    before: Registers,
    plan: Forward,
}

/// У каждого моста есть до двух собственных BAR и два окна. Новое
/// назначение становится видимым только вместе с конечной функцией.
/// Журнал изменений сразу находится в статике, включая путь в 255 шин.
pub(super) struct Fabric {
    tree: Tree,
    roots: [bool; 256],
    active: [Option<Forward>; 256],
    changes: [Option<Change>; 256],
    claims: [(u32, Resources); MAX],
    n: usize,
    failed: bool,
}

fn function(bus: u8, slot: usize) -> Bdf {
    Bdf::from_rid((u32::from(bus) << 8) | slot as u32)
}

fn present(ecam: &Ecam, f: Bdf) -> bool {
    !matches!(ecam.read32(f, 0) & 0xffff, 0 | 0xffff)
}

fn command(ecam: &Ecam, f: Bdf) -> u32 {
    ecam.read32(f, pcie::COMMAND) & 7
}

/// Обычная нумерация функций 0…7. Скрытые ARI-функции и VF сюда
/// не попадают. Слот с неподдержанной функцией не разделяем.
fn member(ecam: &Ecam, f: Bdf) -> bool {
    f.dev == 0
        && endpoint(
            ecam.read32(f, 0),
            ecam.read32(f, pcie::HEADER),
            ecam.read32(f, pcie::CLASS),
        )
        && conventional_rids(|off| Some(ecam.read32(f, off)))
}

fn functions(ecam: &Ecam, bus: u8) -> impl Iterator<Item = Bdf> + '_ {
    let count = if ecam.read32(function(bus, 0), pcie::HEADER) & (1 << 23) != 0 {
        8
    } else {
        1
    };
    (0..count)
        .map(move |slot| function(bus, slot))
        .filter(move |&f| present(ecam, f))
}

impl Fabric {
    pub(super) const fn new() -> Self {
        Self {
            tree: Tree::new(0, 0),
            roots: [false; 256],
            active: [None; 256],
            changes: [None; 256],
            claims: [(0, Resources::EMPTY); MAX],
            n: 0,
            failed: false,
        }
    }

    fn firmware_port(&mut self, ecam: &Ecam, f: Bdf, kind: Kind) -> bool {
        let Some(last) = self.tree.bound(f.bus) else {
            return false;
        };
        let Some(b) = Buses::decode(f.bus, last, ecam.read32(f, BUS_NUMBERS)) else {
            return false;
        };
        if b.secondary == 0 {
            return command(ecam, f) & 6 == 0;
        }
        self.tree.reserve(f.rid() as u16, kind, b, true).is_ok()
    }

    /// Обход прошивки идёт от меньших номеров шин к большим. До
    /// завершения проверки дисплеев не меняем ни одного регистра.
    fn inspect_bus(&mut self, ecam: &Ecam, bus: u8, kind: Kind) -> bool {
        if kind == Kind::Reserved {
            return true;
        }
        if kind == Kind::Upstream {
            for dev in 0..32 {
                let f = function(bus, dev << 3);
                if !present(ecam, f) {
                    continue;
                }
                if ecam.port(f).is_none_or(|p| p.kind != Kind::Downstream)
                    || !self.firmware_port(ecam, f, Kind::Downstream)
                {
                    return false;
                }
            }
            return true;
        }
        let first = function(bus, 0);
        if !present(ecam, first) {
            return true;
        }
        if let Some(p) = ecam.port(first) {
            return p.kind == Kind::Upstream && self.firmware_port(ecam, first, p.kind);
        }
        functions(ecam, bus).all(|f| member(ecam, f))
    }

    pub(super) fn prepare(&mut self, ecam: &Ecam, host: &PciHost) -> bool {
        let first = host.bus_start;
        self.tree = Tree::new(first, host.bus_end);
        let mut ordinary = [false; 256];
        for dev in 0..32 {
            for func in 0..8 {
                let slot = (dev << 3) | func;
                let f = function(first, slot);
                if !present(ecam, f) {
                    if func == 0 {
                        break;
                    }
                    continue;
                }
                let header = (ecam.read32(f, pcie::HEADER) >> 16) as u8;
                let enabled = command(ecam, f) & 6 != 0;
                match header & 0x7f {
                    0 => {
                        let display = ecam.read32(f, pcie::CLASS) >> 24 == 3;
                        if display && enabled {
                            return false;
                        }
                        ordinary[slot] = !display;
                    }
                    1 => {
                        let managed = ecam.port(f).is_some_and(|p| p.kind == Kind::Root);
                        if !managed && enabled {
                            return false;
                        }
                        let kind = if managed { Kind::Root } else { Kind::Reserved };
                        if !self.firmware_port(ecam, f, kind) {
                            return false;
                        }
                        self.roots[slot] = managed;
                    }
                    _ => return false,
                }
                if func == 0 && header & 0x80 == 0 {
                    break;
                }
            }
        }
        for bus in first..=host.bus_end {
            if let Some(link) = self.tree.parent(bus)
                && !self.inspect_bus(ecam, bus, link.kind)
            {
                return false;
            }
        }
        // Сначала конечные функции и внутренние порты, затем корни.
        for bus in (first..=host.bus_end).rev() {
            let Some(link) = self.tree.parent(bus) else {
                continue;
            };
            if link.kind == Kind::Reserved {
                continue;
            }
            if link.kind == Kind::Upstream {
                for dev in 0..32 {
                    let f = function(bus, dev << 3);
                    if present(ecam, f) && !ecam.quiet(f) {
                        return false;
                    }
                }
            } else {
                for f in functions(ecam, bus) {
                    if member(ecam, f) {
                        if !ecam.quiet_endpoint(f) {
                            return false;
                        }
                    } else if !ecam.quiet(f) {
                        return false;
                    }
                }
            }
        }
        for (slot, &regular) in ordinary.iter().enumerate() {
            let f = function(first, slot);
            if regular && command(ecam, f) & 6 != 0 {
                ecam.enable(f, false, false);
                if command(ecam, f) & 6 != 0 {
                    return false;
                }
            }
            if self.roots[slot] && !ecam.quiet(f) {
                return false;
            }
        }
        true
    }

    pub(super) fn attached(&self, rid: u32) -> bool {
        self.claims[..self.n].iter().any(|&(r, _)| r == rid)
    }

    fn verified(&self, h: &Host, bus: u8, link: Link) -> Result<(Bdf, Port), Error> {
        let p = Bdf::from_rid(u32::from(link.rid));
        let caps = h.ecam.port(p).ok_or(Error::NotSupported)?;
        let b = Buses {
            secondary: bus,
            subordinate: link.end,
        };
        if caps.kind != link.kind
            || Buses::decode(p.bus, h.host.bus_end, h.ecam.read32(p, BUS_NUMBERS)) != Some(b)
        {
            return Err(Error::BadState);
        }
        if command(&h.ecam, p) != 0 {
            return Err(Error::Busy);
        }
        Ok((p, caps))
    }

    pub(super) fn parent(&self, h: &Host, f: Bdf) -> Result<Option<Bdf>, Error> {
        if self.failed {
            return Err(Error::BadState);
        }
        if f.bus == h.host.bus_start {
            return Ok(None);
        }
        let root = self.tree.root_port(f.bus).ok_or(Error::NotSupported)?;
        if !self
            .tree
            .parent(f.bus)
            .is_some_and(|l| l.kind.point_to_point())
            || !present(&h.ecam, function(f.bus, 0))
            || !member(&h.ecam, f)
            || (f.func != 0 && h.ecam.read32(function(f.bus, 0), pcie::HEADER) & (1 << 23) == 0)
            || !functions(&h.ecam, f.bus).all(|other| member(&h.ecam, other))
        {
            return Err(Error::NotSupported);
        }
        for (bus, edge) in self.tree.ancestors(f.bus) {
            self.verified(h, bus, edge)?;
        }
        Ok(Some(Bdf::from_rid(u32::from(root))))
    }

    /// До первой регистрации разрешены только номера динамических
    /// портов и их локальные BAR. Нельзя изменить резерв прошивки,
    /// пересечь диапазон соседа или отсечь уже назначенного потомка.
    pub(super) fn configure(
        &mut self,
        h: &Host,
        f: Bdf,
        reg: usize,
        value: u32,
    ) -> Result<(), Error> {
        let first = h.host.bus_start;
        if self.failed || self.n != 0 || command(&h.ecam, f) != 0 {
            return Err(Error::AccessDenied);
        }
        if f.bus == first && !self.roots[(f.rid() & 255) as usize] {
            return Err(Error::AccessDenied);
        }
        let port = h.ecam.port(f).ok_or(Error::AccessDenied)?;
        let rid = f.rid() as u16;
        let old = h.ecam.read32(f, BUS_NUMBERS);
        let before = Buses::decode(f.bus, h.host.bus_end, old).ok_or(Error::BadState)?;
        if self.tree.buses(rid).unwrap_or_default() != before {
            return Err(Error::BadState);
        }
        if matches!(reg, 0x10 | 0x14) && before.secondary != 0 {
            h.ecam.write32(f, reg, value);
            return Ok(());
        }
        if reg != BUS_NUMBERS {
            return Err(Error::AccessDenied);
        }
        let next = Buses::decode(f.bus, h.host.bus_end, value).ok_or(Error::OutOfRange)?;
        if value >> 24 != old >> 24 {
            return Err(Error::InvalidArgs);
        }
        let failed = &mut self.failed;
        self.tree.program(rid, port.kind, next, false, || {
            h.ecam.write32(f, reg, value);
            if h.ecam.read32(f, reg) != value {
                h.ecam.write32(f, reg, old);
                *failed = h.ecam.read32(f, reg) != old;
                return Err(Error::BadState);
            }
            Ok(())
        })
    }

    /// На одной шине не пересекаются BAR конечных функций, локальные
    /// области мостов и полные интервалы пересылки соседних ветвей.
    fn disjoint(&self, f: Bdf, candidate: &Resources) -> bool {
        !self.claims[..self.n]
            .iter()
            .any(|(rid, r)| *rid >> 8 == u32::from(f.bus) && r.overlaps(candidate))
            && !self.tree.links().any(|(bus, p)| {
                p.primary() == f.bus
                    && u32::from(p.rid) != f.rid()
                    && self.active[usize::from(bus)]
                        .as_ref()
                        .is_some_and(|x| x.resources.overlaps(candidate))
            })
    }

    /// Проверка и подготовка снимков идут от функции к корню. Каждая
    /// ступень включает окна уже опубликованных дочерних ветвей.
    fn stage(
        &mut self,
        h: &Host,
        f: Bdf,
        mut below: Resources,
        windows: Windows,
        path: &mut [u8; 256],
    ) -> Result<usize, Error> {
        if !self.disjoint(f, &below) {
            return Err(Error::Busy);
        }
        let mut depth = 0;
        for (bus, edge) in self.tree.ancestors(f.bus) {
            let (bridge, caps) = self.verified(h, bus, edge)?;
            let local = h.ecam.probe_port(bridge).ok_or(Error::BadState)?;
            if bridge.bus != h.host.bus_start {
                Resources::child(&local, windows)?;
            }
            let plan = Forward::extend(
                windows,
                self.active[usize::from(bus)].as_ref(),
                below,
                &local,
                caps.wide,
            )?;
            if !self.disjoint(bridge, &plan.resources) {
                return Err(Error::Busy);
            }
            let before = caps.snapshot(|reg| h.ecam.read32(bridge, reg));
            if let Some(old) = self.active[usize::from(bus)]
                && caps.desired(old.registers) != before
            {
                return Err(Error::BadState);
            }
            self.changes[usize::from(bus)] = Some(Change {
                bridge,
                caps,
                before,
                plan,
            });
            path[depth] = bus;
            depth += 1;
            below = plan.resources;
        }
        Ok(depth)
    }

    fn program(&self, h: &Host, bus: u8, restore: bool) -> bool {
        let Some(change) = self.changes[usize::from(bus)] else {
            return false;
        };
        let regs = if restore {
            change.before
        } else {
            change.caps.desired(change.plan.registers)
        };
        change.caps.apply(
            |r| h.ecam.read32(change.bridge, r),
            |r, v| h.ecam.write32(change.bridge, r, v),
            regs,
        )
    }

    pub(super) fn commit(
        &mut self,
        h: &Host,
        e: Entry,
        probe: &Probe,
        windows: Windows,
        fault: bool,
    ) -> Result<u32, Error> {
        if self.n >= self.claims.len() {
            return Err(Error::NoResources);
        }
        let pci = e.pci.ok_or(Error::Internal)?;
        let f = Bdf::from_rid(pci.rid);
        let resources = if pci.port.is_some() {
            Resources::child(probe, windows)?
        } else {
            Resources::bars(probe, windows)?
        };
        if pci.port.is_some() && resources == Resources::EMPTY {
            return Err(Error::InvalidArgs);
        }
        let mut path = [0u8; 256];
        let depth = self.stage(h, f, resources, windows, &mut path)?;
        if (depth != 0) != pci.port.is_some() {
            return Err(Error::BadState);
        }
        let mut touched = 0;
        let result = (|| {
            for &bus in &path[..depth] {
                touched += 1;
                if !self.program(h, bus, false) {
                    return Err(Error::BadState);
                }
            }
            if fault {
                return Err(Error::NoResources);
            }
            publish_pci(e)
        })();
        if result.is_err() {
            for &bus in path[..touched].iter().rev() {
                if !self.program(h, bus, true) {
                    self.failed = true;
                }
            }
            return if self.failed {
                Err(Error::BadState)
            } else {
                result
            };
        }
        for &bus in &path[..depth] {
            let idx = usize::from(bus);
            self.active[idx] = self.changes[idx].take().map(|stage| stage.plan);
        }
        self.claims[self.n] = (pci.rid, resources);
        self.n += 1;
        result
    }

    pub(super) fn depth(&self, bus: u8) -> usize {
        self.tree.ancestors(bus).count()
    }

    /// Пока группа занята, включена ровно одна функция её устройства
    /// или коммутатора. Запрещаем DMA начиная с конечной функции.
    fn close(&self, ecam: &Ecam, f: Bdf) -> bool {
        ecam.enable(f, false, false);
        let mut ok = command(ecam, f) == 0;
        for (_, link) in self.tree.ancestors(f.bus) {
            let bridge = Bdf::from_rid(u32::from(link.rid));
            ecam.enable(bridge, false, false);
            ok &= command(ecam, bridge) == 0;
        }
        ok
    }

    /// У коммутатора без ACS нельзя полагаться на то, что соседняя
    /// ветвь не отправляет P2P. До включения восходящего порта
    /// сверяем все нисходящие порты, включая ещё не занятые драйверами.
    fn downstream_quiet(&self, h: &Host, bus: u8, end: u8) -> bool {
        (0..32).all(|dev| {
            let f = function(bus, dev << 3);
            if !present(&h.ecam, f) {
                return true;
            }
            let actual = Buses::decode(bus, end, h.ecam.read32(f, BUS_NUMBERS));
            let registered = self.tree.buses(f.rid() as u16).unwrap_or_default();
            h.ecam.port(f).is_some_and(|p| p.kind == Kind::Downstream)
                && command(&h.ecam, f) == 0
                && actual == Some(registered)
        })
    }

    /// Включение пути идёт в обратном порядке. Проверки номеров шин,
    /// окон и ACS завершаются до установки первого COMMAND.
    pub(super) fn enable(&self, h: &Host, pci: Pci, memory: bool, master: bool) -> bool {
        let f = Bdf::from_rid(pci.rid);
        if !memory {
            return self.close(&h.ecam, f);
        }
        if !master
            || self.parent(h, f) != Ok(pci.port)
            || h.ecam.read32(f, 0) != pci.ids
            || h.ecam.interrupts(f) != Some(pci.messages)
            || functions(&h.ecam, f.bus).any(|other| command(&h.ecam, other) != 0)
        {
            return false;
        }
        let mut path = [0u16; 256];
        let mut depth = 0;
        for (bus, edge) in self.tree.ancestors(f.bus) {
            let bridge = Bdf::from_rid(u32::from(edge.rid));
            let (Some(port), Some(plan)) = (h.ecam.port(bridge), self.active[usize::from(bus)])
            else {
                return false;
            };
            if port.kind == Kind::Upstream && !self.downstream_quiet(h, bus, edge.end) {
                return false;
            }
            if port.snapshot(|r| h.ecam.read32(bridge, r)) != port.desired(plan.registers) {
                return false;
            }
            path[depth] = edge.rid;
            depth += 1;
        }
        for &rid in path[..depth].iter().rev() {
            let bridge = Bdf::from_rid(u32::from(rid));
            h.ecam.enable(bridge, true, true);
            if command(&h.ecam, bridge) != 6 {
                self.close(&h.ecam, f);
                return false;
            }
        }
        h.ecam.enable(f, true, true);
        if command(&h.ecam, f) == 6 {
            return true;
        }
        self.close(&h.ecam, f);
        false
    }
}
