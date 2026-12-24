// SPDX-License-Identifier: Apache-2.0
//! Привязка события PCI к LPI через ITS или к SPI через GICv2m.
//! Программирование таблицы MSI-X и владение целью одинаковы.
#![forbid(unsafe_code)]

use super::{irq::v2m, its};
use aid_abi::Error;

pub(super) enum Routes {
    Its(its::Device),
    Frame(v2m::Device),
}

#[derive(Clone, Copy)]
pub(super) enum Vector {
    Lpi(its::Vector),
    Spi(v2m::Vector),
}

impl Vector {
    pub fn intid(self) -> u32 {
        match self {
            Self::Lpi(v) => v.lpi,
            Self::Spi(v) => v.intid,
        }
    }
    pub fn event(self) -> u16 {
        match self {
            Self::Lpi(v) => v.event,
            Self::Spi(v) => v.event,
        }
    }
    pub fn cpu(self) -> usize {
        match self {
            Self::Lpi(v) => v.cpu,
            Self::Spi(v) => v.cpu,
        }
    }
    /// ITS переводит номер события в LPI. В GICv2m готовый номер SPI
    /// передаётся самим устройством.
    pub fn data(self) -> u16 {
        match self {
            Self::Lpi(v) => v.event,
            Self::Spi(v) => v.intid as u16,
        }
    }
}

impl Routes {
    pub fn get(&self, event: u16) -> Option<Vector> {
        match self {
            Self::Its(d) => d.get(event).map(Vector::Lpi),
            Self::Frame(d) => d.get(event).map(Vector::Spi),
        }
    }

    pub fn each(&self, f: impl FnMut(Vector)) {
        match self {
            Self::Its(d) => d.vectors().map(Vector::Lpi).for_each(f),
            Self::Frame(d) => d.vectors().map(Vector::Spi).for_each(f),
        }
    }

    pub fn add(&mut self, event: u16, cpu: Option<usize>) -> Result<Vector, Error> {
        match self {
            Self::Its(d) => d.add(event, cpu).map(Vector::Lpi),
            Self::Frame(d) => d.add(event, cpu).map(Vector::Spi),
        }
    }

    pub fn start(&self, v: Vector) -> Result<(), Error> {
        match (self, v) {
            (Self::Frame(d), Vector::Spi(spi)) => d.start(spi.intid),
            (Self::Its(_), Vector::Lpi(_)) => Ok(()),
            _ => Err(Error::Internal),
        }
    }

    pub fn route(&mut self, event: u16, cpu: usize) -> Result<(), Error> {
        match self {
            Self::Its(d) => d.route(event, cpu),
            Self::Frame(d) => d.route(event, cpu),
        }
    }

    pub fn failed(&self) -> bool {
        match self {
            Self::Its(d) => d.failed(),
            Self::Frame(d) => d.failed(),
        }
    }

    pub fn discard(&mut self, v: Vector, safe: bool) -> bool {
        match (self, v) {
            (Self::Its(d), Vector::Lpi(v)) => safe && d.discard(v),
            (Self::Frame(d), Vector::Spi(v)) => d.discard(v) && safe,
            _ => false,
        }
    }

    pub fn remove(self, safe: bool) -> bool {
        // Если источник не остановился, ITS сохраняет ITT и векторы.
        // В GICv2m маскируем SPI даже при неподтверждённом выключении.
        match self {
            Self::Its(d) => safe && d.remove(),
            Self::Frame(d) => d.remove() && safe,
        }
    }
}
