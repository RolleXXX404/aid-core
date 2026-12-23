// SPDX-License-Identifier: Apache-2.0
//! Логика памяти AID без unsafe (раздел 7): гранулы, дескрипторы, таблицы
//! страниц, физическая карта, раскладка VA, buddy-аллокатор кадров, пулы и индекс страниц объекта памяти. Тестируется на хосте; доступ к
//! настоящей памяти даёт ядро через [`map::TableStore`].
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod buddy;
pub mod granule;
pub mod layout;
pub mod map;
pub mod pager;
pub mod pagetree;
pub mod physmap;
pub mod pool;
pub mod pte;
pub mod stack;

pub use buddy::{Buddy, FrameMeta, FreeError};
pub use granule::Granule;
pub use map::{MapError, Mapper, Retired, TableStore};
pub use physmap::{Range, RangeSet};
pub use pagetree::{NodeStore, PageTree};
pub use pool::{Pool, PoolError, Pools};
pub use pte::{Attrs, MemType};
