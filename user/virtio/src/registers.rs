// SPDX-License-Identifier: Apache-2.0
//! Транспорт virtio 1.x MMIO, раздел 4.2.2. Вторая половина
//! адреса очереди записывается отдельным 32-битным обращением.
use aid_driver::registers::{Read, ReadWrite, Register, Write};
type R = Register<u32, Read>;
type W = Register<u32, Write>;
type Rw = Register<u32, ReadWrite>;
pub const MAGIC: R = R::at(0);
pub const VERSION: R = R::at(4);
pub const DEVICE_ID: R = R::at(8);
pub const DEVICE_FEATURES: R = R::at(0x10);
pub const DEVICE_SELECT: W = W::at(0x14);
pub const DRIVER_FEATURES: W = W::at(0x20);
pub const DRIVER_SELECT: W = W::at(0x24);
pub const SELECT: W = W::at(0x30);
pub const MAX: R = R::at(0x34);
pub const SIZE: W = W::at(0x38);
pub const READY: Rw = Rw::at(0x44);
pub const NOTIFY: W = W::at(0x50);
pub const IRQ_STATUS: R = R::at(0x60);
pub const IRQ_ACK: W = W::at(0x64);
pub const STATUS: Rw = Rw::at(0x70);
pub const DESC: (W, W) = (W::at(0x80), W::at(0x84));
pub const AVAIL: (W, W) = (W::at(0x90), W::at(0x94));
pub const USED: (W, W) = (W::at(0xa0), W::at(0xa4));
pub const CONFIG_GENERATION: R = R::at(0xfc);
