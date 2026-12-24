// SPDX-License-Identifier: Apache-2.0
//! Признак терминала задаётся отдельно каждому стандартному потоку.
use crate::io::{Stderr, StderrLock, Stdin, StdinLock, Stdout, StdoutLock};
use aid_abi::role;

pub trait Descriptor {
    const ROLE: u16;
}
macro_rules! descriptor {
    ($role:expr => $($ty:ty),+) => {
        $(impl Descriptor for $ty { const ROLE: u16 = $role; })*
    }
}
descriptor!(role::IN => Stdin, StdinLock<'_>);
descriptor!(role::OUT => Stdout, StdoutLock<'_>);
descriptor!(role::ERR => Stderr, StderrLock<'_>);
descriptor!(role::NONE => crate::fs::File);
pub fn is_terminal<T: Descriptor>(_: &T) -> bool {
    T::ROLE != role::NONE && crate::sys::stdio::is_tty(T::ROLE)
}
