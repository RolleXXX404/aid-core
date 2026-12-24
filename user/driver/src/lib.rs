// SPDX-License-Identifier: Apache-2.0
//! Общие механизмы драйверов EL0 (раздел 12.7), без доступа к физической памяти.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod dma;
pub mod events;
pub mod registers;

/// Память кольца событий отдельна от всех очередей устройства.
/// Только супервизор знает объект с правом MAP.
pub const EVENT_BASE: u64 = aid_abi::vm::MAP_BASE + (16 << 20);
pub const ENTRIES: u32 = 16;
const _: () = assert!(aid_abi::ring::bytes(ENTRIES) <= 4096);
