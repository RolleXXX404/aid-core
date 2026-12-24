// SPDX-License-Identifier: Apache-2.0
//! Внутрипроцессные ожидания на 32-битных словах AID.
use crate::sync::atomic::Atomic;
use crate::time::Duration;
use aid_abi::{Error, sys};
use aid_sys::{failed_with, syscall};
pub type Primitive = u32;
pub type SmallPrimitive = u32;
pub type Futex = Atomic<u32>;
pub type SmallFutex = Futex;

pub fn futex_wait(word: &Futex, expected: u32, timeout: Option<Duration>) -> bool {
    let ns = match timeout {
        Some(d) if d.is_zero() => return false,
        Some(d) => u64::try_from(d.as_nanos()).unwrap_or(u64::MAX),
        None => 0,
    };
    let r = syscall(
        sys::WAIT_ADDR,
        [word.as_ptr() as u64, u64::from(expected), ns, 0],
    );
    !failed_with(r, Error::TimedOut)
}
pub fn futex_wake(word: &Futex) -> bool {
    matches!(syscall(sys::WAKE_ADDR,[word.as_ptr() as u64,1,0,0]),[0,n,_,_] if n>0)
}
pub fn futex_wake_all(word: &Futex) {
    syscall(
        sys::WAKE_ADDR,
        [word.as_ptr() as u64, u64::from(u32::MAX), 0, 0],
    );
}
