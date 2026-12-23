// SPDX-License-Identifier: Apache-2.0
//! Ограниченный обход PCIe от корней к конечным устройствам (ADR 079).
//! Номера выбираются до PCI_ATTACH. Вложение выражено номерами шин,
//! а не глубиной стека сервиса.
#![forbid(unsafe_code)]

use super::{CLASS, COMMAND, Config, HEADER, Scan, Slot, assign, put, read, restore};
use aid_abi::pci::{
    Probe, Windows,
    bridge::{BUS_NUMBERS, Buses, Port, conventional_rids, endpoint},
    topology::{Kind, Tree},
};
use aid_sys::write;

#[derive(Clone, Copy, Default)]
struct Bus {
    original: u32,
    /// Ещё не посещённые нисходящие порты или один восходящий в слоте 0.
    branches: u32,
    members: u8,
    active: bool,
    wide: bool,
}

struct Discovery {
    tree: Tree,
    bus: [Bus; 256],
}

fn config(s: &Scan, rid: u16) -> Config {
    let base = u16::from(s.first) << 8;
    Config {
        host: s.host,
        off: u64::from(rid - base) << 12,
    }
}

fn port(s: &Scan, rid: u16) -> Option<Port> {
    let c = config(s, rid);
    Port::inspect(|at| read(c.host, c.off + at as u64))
}

fn ids(s: &Scan, rid: u16) -> Option<u32> {
    let c = config(s, rid);
    read(c.host, c.off)
}

fn present(ids: u32) -> bool {
    !matches!(ids & 0xffff, 0 | 0xffff)
}

fn bus_word(primary: u8, interval: Buses, original: u32) -> u32 {
    u32::from_le_bytes([
        primary,
        interval.secondary,
        interval.subordinate,
        (original >> 24) as u8,
    ])
}

impl Discovery {
    /// Регистрируем все заданные прошивкой интервалы сестринских
    /// портов до выбора номера для первого пустого.
    fn known(&mut self, s: &Scan, rid: u16, kind: Kind) -> Option<()> {
        let c = config(s, rid);
        let b = Buses::decode(
            (rid >> 8) as u8,
            s.last,
            read(c.host, c.off + BUS_NUMBERS as u64)?,
        )?;
        if b.secondary != 0 {
            self.tree.reserve(rid, kind, b, true).ok()?;
        }
        Some(())
    }

    fn set_range(
        &mut self,
        s: &Scan,
        rid: u16,
        kind: Kind,
        range: Buses,
        value: u32,
    ) -> Option<()> {
        let c = config(s, rid);
        let off = c.off + BUS_NUMBERS as u64;
        self.tree
            .program(rid, kind, range, false, || {
                if put(s.host, off, value) && read(s.host, off) == Some(value) {
                    Ok(())
                } else {
                    Err(aid_abi::Error::BadState)
                }
            })
            .ok()
    }

    /// Один переход. Динамическая шина получает свободный диапазон до
    /// завершения обхода потомков. Верхний резерв возвращается в finish.
    fn open(&mut self, s: &Scan, rid: u16) -> Option<Option<u8>> {
        let p = port(s, rid)?;
        let c = config(s, rid);
        if read(c.host, c.off + COMMAND)? & 7 != 0 {
            return Some(None);
        }
        let primary = (rid >> 8) as u8;
        let original = read(c.host, c.off + BUS_NUMBERS as u64)?;
        let before = Buses::decode(primary, s.last, original)?;
        let bus = if before.secondary == 0 {
            let Some(range) = self.tree.space(primary) else {
                write(s.log, "pcid: нет номера шины для порта коммутатора");
                return Some(None);
            };
            self.set_range(s, rid, p.kind, range, bus_word(primary, range, original))?;
            range.secondary
        } else {
            if self.tree.buses(rid) != Some(before) {
                return None;
            }
            before.secondary
        };
        let wide = p.wide && (primary == s.first || self.bus[usize::from(primary)].wide);
        let mut state = Bus {
            original,
            wide,
            ..Bus::default()
        };
        let base = u16::from(bus) << 8;
        if p.kind == Kind::Upstream {
            for dev in 0..32 {
                let child = base | (dev << 3);
                if !present(ids(s, child)?) {
                    continue;
                }
                let next = port(s, child).filter(|p| p.kind == Kind::Downstream)?;
                self.known(s, child, next.kind)?;
                state.branches |= 1 << dev;
            }
        } else if present(ids(s, base)?) {
            let off = config(s, base).off;
            let header = read(s.host, off + HEADER)?;
            if header >> 16 & 0x7f == 1 {
                if let Some(next) = port(s, base).filter(|p| p.kind == Kind::Upstream) {
                    self.known(s, base, next.kind)?;
                    state.branches = 1;
                }
            } else {
                let limit = if header & (1 << 23) != 0 { 8 } else { 1 };
                for fun in 0..limit {
                    let child = base | fun;
                    let id = ids(s, child)?;
                    if !present(id) {
                        continue;
                    }
                    let at = config(s, child).off;
                    if !endpoint(id, read(s.host, at + HEADER)?, read(s.host, at + CLASS)?)
                        || !conventional_rids(|off| read(s.host, at + off as u64))
                    {
                        state.members = 0;
                        break;
                    }
                    state.members |= 1 << fun;
                }
                state.active = state.members != 0;
            }
        }
        self.bus[usize::from(bus)] = state;
        Some(Some(bus))
    }

    fn finish(&mut self, s: &Scan, bus: u8) -> Option<u8> {
        let edge = self.tree.parent(bus)?;
        let state = self.bus[usize::from(bus)];
        if !edge.fixed {
            let end = self.tree.required_end(bus);
            let (range, word) = if !state.active && end == bus {
                (Buses::default(), state.original)
            } else {
                let range = Buses {
                    secondary: bus,
                    subordinate: end,
                };
                (range, bus_word(edge.primary(), range, state.original))
            };
            if range.subordinate != edge.end {
                self.set_range(s, edge.rid, edge.kind, range, word)?;
            }
        }
        if state.active && edge.primary() != s.first {
            self.bus[usize::from(edge.primary())].active = true;
        }
        Some(edge.primary())
    }

    fn walk(&mut self, s: &mut Scan, rid: u16) -> Option<()> {
        let Some(mut bus) = self.open(s, rid)? else {
            return Some(());
        };
        let root = bus;
        while bus != s.first {
            let branches = &mut self.bus[usize::from(bus)].branches;
            if *branches == 0 {
                bus = self.finish(s, bus)?;
            } else {
                let dev = branches.trailing_zeros() as u16;
                *branches &= *branches - 1;
                if let Some(child) = self.open(s, (u16::from(bus) << 8) | (dev << 3))? {
                    bus = child;
                }
            }
        }
        if self.bus[usize::from(root)].active {
            let cfg = config(s, rid);
            let saved = Probe::read_port(&cfg)?;
            let (at, free) = saved.place_port(s.windows)?;
            if !saved.program(&cfg, &at) {
                restore(s.log, &cfg, &saved);
                return None;
            }
            s.windows = free;
        }
        Some(())
    }

    /// Сначала рассчитываем расположение внутренних BAR в порядке
    /// обхода. Только на этом проходе разрешено менять конфигурацию
    /// портов. Следующий проход регистрирует функции в том же порядке.
    fn place_internal(
        &self,
        s: &Scan,
        slots: &[Slot; 256],
        floors: &mut [[u64; 2]; 256],
    ) -> Option<()> {
        if !self.tree.links().any(|(_, link)| link.primary() != s.first) {
            return Some(());
        }
        let mut free = s.windows;
        for (i, slot) in slots.iter().enumerate() {
            if let Slot::Root(_) = slot {
                predict(s, (u16::from(s.first) << 8) | i as u16, &mut free, None);
            }
        }
        for (bus, edge) in self.tree.links() {
            let state = self.bus[usize::from(bus)];
            if !state.active {
                continue;
            }
            if edge.primary() != s.first {
                let cfg = config(s, edge.rid);
                let local = Probe::read_port(&cfg)?;
                if local.bars().iter().any(|b| b.size != 0) {
                    let wide = self.bus[usize::from(edge.primary())].wide;
                    let (at, next) = local.place_behind(free, wide)?;
                    if !local.program(&cfg, &at) {
                        restore(s.log, &cfg, &local);
                        return None;
                    }
                    free = next;
                    floors[usize::from(bus)] = [free.low.base, free.high.base];
                }
            }
            for rid in state.rids(bus) {
                predict(s, rid, &mut free, Some(state.wide));
            }
        }
        Some(())
    }

    fn run(&mut self, s: &mut Scan, slots: &[Slot; 256]) -> Option<()> {
        let base = u16::from(s.first) << 8;
        for (i, slot) in slots.iter().enumerate() {
            let kind = match slot {
                Slot::Port { .. } => Kind::Root,
                Slot::Reserved => Kind::Reserved,
                _ => continue,
            };
            self.known(s, base | i as u16, kind)?;
        }
        for (i, slot) in slots.iter().enumerate() {
            if matches!(slot, Slot::Port { .. }) {
                self.walk(s, base | i as u16)?;
            }
        }
        let mut floors = [[0; 2]; 256];
        self.place_internal(s, slots, &mut floors)?;
        for (i, slot) in slots.iter().enumerate() {
            if let Slot::Root(id) = *slot {
                s.register(u32::from(base | i as u16), id, None);
            }
        }
        for (bus, _) in self.tree.links() {
            let state = self.bus[usize::from(bus)];
            let [low, high] = floors[usize::from(bus)];
            s.windows.low.base = s.windows.low.base.max(low);
            s.windows.high.base = s.windows.high.base.max(high);
            for rid in state.rids(bus) {
                let id = ids(s, rid)?;
                if !present(id) {
                    return None;
                }
                s.register(u32::from(rid), id, Some(state.wide));
            }
        }
        Some(())
    }
}

impl Bus {
    fn rids(self, bus: u8) -> impl Iterator<Item = u16> {
        (0..8)
            .filter(move |&i| self.members & (1 << i) != 0)
            .map(move |i| (u16::from(bus) << 8) | i)
    }
}

fn predict(s: &Scan, rid: u16, free: &mut Windows, behind: Option<bool>) {
    let cfg = config(s, rid);
    if let Some((saved, next)) = assign(s.log, &cfg, *free, behind) {
        restore(s.log, &cfg, &saved);
        *free = next;
    }
}

pub(super) fn scan(s: &mut Scan, slots: &[Slot; 256]) -> Option<()> {
    let mut discovery = Discovery {
        tree: Tree::new(s.first, s.last),
        bus: [Bus::default(); 256],
    };
    discovery.run(s, slots)
}
