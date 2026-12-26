// SPDX-License-Identifier: Apache-2.0
//! Таблица ITT на DeviceID и владение векторами до подтверждённого снятия.
#![forbid(unsafe_code)]

use super::{
    Block, CMD_DISCARD, CMD_INV, CMD_MAPD, CMD_MAPTI, CMD_MOVI, CMD_SYNC, CMD_VALID, Collection,
    Error, HELD, ITS, ITT_ADDR, LPI_BASE, LPI_ON, LPIS, Ordering, State, destination, kprintln,
};

#[derive(Clone, Copy)]
struct Route {
    event: u16,
    cpu: u16,
}

#[derive(Clone, Copy)]
pub struct Vector {
    pub lpi: u32,
    pub cpu: usize,
    pub event: u16,
}

/// Одна ITT на весь срок владения DeviceID. Слот маршрута индексируется
/// по LPI, поэтому таблица не растёт вместе с числом записей MSI-X в BAR.
pub struct Device {
    unit: usize,
    id: u32,
    itt: Option<Block>,
    events: u16,
    size: u32,
    routes: [Route; LPIS as usize],
    used: u64,
    failed: bool,
}

impl Device {
    #[cfg(debug_assertions)]
    pub fn new(id: u32, events: u16) -> Result<Self, Error> {
        let phandle = ITS.lock().first().ok_or(Error::NotSupported)?.phandle;
        Self::at(phandle, id, events)
    }
    pub fn at(phandle: u32, id: u32, events: u16) -> Result<Self, Error> {
        let g = ITS.lock();
        let s = g.lookup(phandle).ok_or(Error::NotSupported)?;
        if id >> s.dev_bits != 0 || !(1..=2048).contains(&events) {
            return Err(Error::OutOfRange);
        }
        let entries = events.max(2).next_power_of_two();
        let size = entries.ilog2() - 1;
        if size > s.id_bits {
            return Err(Error::NotSupported);
        }
        let itt = Block::for_bytes(s.itt_entry * usize::from(entries)).ok_or(Error::NoMemory)?;
        if itt.pa() & !ITT_ADDR != 0 {
            return Err(Error::OutOfRange);
        }
        Ok(Self {
            unit: s.unit,
            id,
            itt: Some(itt),
            events,
            size,
            routes: [Route { event: 0, cpu: 0 }; LPIS as usize],
            used: 0,
            failed: false,
        })
    }

    pub fn vectors(&self) -> impl Iterator<Item = Vector> + '_ {
        self.routes.iter().enumerate().filter_map(|(i, r)| {
            (self.used & (1 << i) != 0).then_some(Vector {
                lpi: LPI_BASE + i as u32,
                cpu: usize::from(r.cpu),
                event: r.event,
            })
        })
    }

    pub fn get(&self, event: u16) -> Option<Vector> {
        self.vectors().find(|r| r.event == event)
    }

    /// MAPD нужен только для первого события. При отказе следующего
    /// снимаем только новое событие, сохраняя действующие привязки.
    pub fn add(&mut self, event: u16, cpu: Option<usize>) -> Result<Vector, Error> {
        if self.failed {
            return Err(Error::BadState);
        }
        if event >= self.events {
            return Err(Error::OutOfRange);
        }
        if self.get(event).is_some() {
            return Err(Error::AlreadyExists);
        }
        let mut g = ITS.lock();
        let (s, pool) = g.pair(self.unit).ok_or(Error::NotSupported)?;
        if s.stalled {
            return Err(Error::BadState);
        }
        let i = (!pool.used).trailing_zeros();
        if i >= LPIS {
            return Err(Error::NoResources);
        }
        let (cpu, target) = s.choose(cpu)?;
        let itt = self.itt.as_ref().ok_or(Error::BadState)?;
        let dev = u64::from(self.id) << 32;
        let lpi = LPI_BASE + i;
        let ev = u64::from(event);
        let first = self.used == 0;
        let sync = [CMD_SYNC, 0, target.rd, 0];
        let commands = [
            [
                CMD_MAPD | dev,
                u64::from(self.size),
                CMD_VALID | itt.pa(),
                0,
            ],
            [
                CMD_MAPTI | dev,
                (u64::from(lpi) << 32) | ev,
                u64::from(target.id),
                0,
            ],
            [CMD_INV | dev, ev, 0, 0],
            sync,
        ];
        pool.used |= 1 << i;
        pool.set_lpi(i, LPI_ON);
        let result = s.run(&commands[usize::from(!first)..]);
        if result.is_err() {
            pool.set_lpi(i, 0);
            let undo = if first {
                [CMD_MAPD | dev, 0, 0, 0]
            } else {
                [CMD_DISCARD | dev, ev, 0, 0]
            };
            if s.run(&[undo, sync]).is_ok() {
                pool.used &= !(1 << i);
                return Err(Error::Internal);
            }
            // Неизвестно, видит ли ITS эту запись. Блокируем новые
            // назначения. Drop сохранит всю ITT и занятые номера.
            self.failed = true;
        }
        self.used |= 1 << i;
        self.routes[i as usize] = Route {
            event,
            cpu: cpu as u16,
        };
        result.map(|()| Vector { lpi, cpu, event })
    }

    pub fn failed(&self) -> bool {
        self.failed
    }

    /// Меняется только коллекция существующего события. Не освобождаем
    /// LPI и ITT, не меняем получателя или его статистику. Уже принятый
    /// старым ЦП сигнал может завершиться после переноса.
    pub fn route(&mut self, event: u16, cpu: usize) -> Result<(), Error> {
        if self.failed {
            return Err(Error::BadState);
        }
        if event >= self.events {
            return Err(Error::OutOfRange);
        }
        let v = self.get(event).ok_or(Error::NotFound)?;
        let old = destination(self.unit, v.cpu).ok_or(Error::BadState)?;
        let new = destination(self.unit, cpu).ok_or(Error::OutOfRange)?;
        let mut g = ITS.lock();
        let (s, _) = g.pair(self.unit).ok_or(Error::NotSupported)?;
        if s.stalled {
            return Err(Error::BadState);
        }
        if cpu == v.cpu {
            return Ok(());
        }
        // SYNC исходного редистрибьютора после MOVI. Ждём также
        // новый редистрибьютор, в том числе при обратном переносе.
        let move_to = |s: &mut State, from: Collection, to: Collection| {
            s.run(&[
                [
                    CMD_MOVI | (u64::from(self.id) << 32),
                    u64::from(event),
                    u64::from(to.id),
                    0,
                ],
                [CMD_SYNC, 0, from.rd, 0],
                [CMD_SYNC, 0, to.rd, 0],
            ])
        };
        if let Err(e) = move_to(s, old, new) {
            // Первая команда могла успеть изменить ITT. Если возврат
            // тоже не подтверждён, больше нельзя сообщать старую цель
            // как действующую или отдавать её номер другому устройству.
            if move_to(s, new, old).is_err() {
                self.failed = true;
            }
            return Err(e);
        }
        self.routes[(v.lpi - LPI_BASE) as usize].cpu = cpu as u16;
        Ok(())
    }

    /// Отменить только что добавленное событие. Последнюю запись
    /// снимает remove вместе с MAPD.
    pub fn discard(&mut self, v: Vector) -> bool {
        let Some(target) = destination(self.unit, v.cpu) else {
            return false;
        };
        if self.used.count_ones() < 2 || !self.get(v.event).is_some_and(|r| r.lpi == v.lpi) {
            return false;
        }
        let mut g = ITS.lock();
        let Some((s, pool)) = g.pair(self.unit) else {
            return false;
        };
        let i = v.lpi - LPI_BASE;
        pool.set_lpi(i, 0);
        let dev = u64::from(self.id) << 32;
        let done = s
            .run(&[
                [CMD_DISCARD | dev, u64::from(v.event), 0, 0],
                [CMD_SYNC, 0, target.rd, 0],
            ])
            .is_ok();
        if done {
            pool.used &= !(1 << i);
            self.used &= !(1 << i);
        } else {
            self.failed = true;
        }
        done
    }

    /// Функция уже замаскирована. Перед возвратом ITT ждём снятия
    /// каждой привязки на её редистрибьюторе и снятия самого DeviceID.
    pub fn remove(mut self) -> bool {
        if self.used == 0 {
            return true;
        }
        let mut g = ITS.lock();
        let Some((s, pool)) = g.pair(self.unit) else {
            return false;
        };
        let dev = u64::from(self.id) << 32;
        let mut last = None;
        let mut confirmed = !self.failed;
        for v in self.vectors() {
            pool.set_lpi(v.lpi - LPI_BASE, 0);
            let Some(target) = destination(self.unit, v.cpu) else {
                confirmed = false;
                continue;
            };
            let sync = [CMD_SYNC, 0, target.rd, 0];
            confirmed &= s
                .run(&[[CMD_DISCARD | dev, u64::from(v.event), 0, 0], sync])
                .is_ok();
            last = Some(sync);
        }
        if let Some(sync) = last {
            confirmed &= s.run(&[[CMD_MAPD | dev, 0, 0, 0], sync]).is_ok();
            if confirmed {
                pool.used &= !self.used;
                self.used = 0;
            }
        }
        self.used == 0
    }
}

/// Возвращать кадры при неподтверждённом откате или снятии нельзя.
/// Команды с ожиданием здесь не подаются, они выполняются в remove.
impl Drop for Device {
    fn drop(&mut self) {
        if self.used == 0 {
            return;
        }
        if let Some(itt) = self.itt.take() {
            core::mem::forget(itt);
        }
        HELD.fetch_add(self.used.count_ones(), Ordering::Relaxed);
        #[cfg(debug_assertions)]
        super::LAST_HELD.store(LPI_BASE + self.used.trailing_zeros(), Ordering::Relaxed);
        kprintln!(
            "ITS: снятие векторов устройства {} не подтверждено, ITT и {} LPI удержаны",
            self.id,
            self.used.count_ones()
        );
    }
}

#[cfg(debug_assertions)]
pub struct TestVector {
    pub lpi: u32,
    cpu: usize,
    device: Device,
}

#[cfg(debug_assertions)]
pub fn map_on(id: u32, cpu: Option<usize>) -> Result<TestVector, Error> {
    let mut device = Device::new(id, 1)?;
    let v = device.add(0, cpu)?;
    Ok(TestVector {
        lpi: v.lpi,
        cpu: v.cpu,
        device,
    })
}

#[cfg(debug_assertions)]
pub fn map_vector(id: u32) -> Result<TestVector, Error> {
    map_on(id, None)
}

#[cfg(debug_assertions)]
pub fn unmap_vector(v: TestVector) {
    v.device.remove();
}

/// Проверка коллекции без DMA. Событие принимает обычный диспетчер LPI.
#[cfg(debug_assertions)]
pub fn send_test(v: &TestVector) -> Result<(), Error> {
    const CMD_INT: u64 = 3;
    let target = destination(v.device.unit, v.cpu).ok_or(Error::BadState)?;
    ITS.lock()
        .pair(v.device.unit)
        .ok_or(Error::NotSupported)?
        .0
        .run(&[
            [CMD_INT | (u64::from(v.device.id) << 32), 0, 0, 0],
            [CMD_SYNC, 0, target.rd, 0],
        ])
}
