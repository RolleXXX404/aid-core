// SPDX-License-Identifier: Apache-2.0
//! Хостовые проверки и общая логика сервисов хранения в EL0.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod block;
pub mod fat;
pub mod fs;
pub mod ram;
