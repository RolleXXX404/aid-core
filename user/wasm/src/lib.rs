// SPDX-License-Identifier: Apache-2.0
//! Ограниченный хост WASI Preview 1. Один модуль, один Store, один процесс.
#![no_std]
#![forbid(unsafe_code)]

use wasmi::{
    Config, EnforcedLimits, Engine, Error, Linker, Module, Store, StoreLimits, StoreLimitsBuilder,
    TrapCode,
};

mod wasi;

#[cfg(test)]
extern crate std;
#[cfg(test)]
mod tests;

pub use wasi::{Errno, Rights};

pub const MAX_CODE: usize = 12 * 1024;
pub const MAX_MEMORY: usize = 512 * 1024;
pub const FUEL: u64 = 2_000_000;
pub const EXHAUSTED: u8 = 124;
pub const TRAP: u8 = 125;
pub const INVALID: u8 = 126;
pub const INTERRUPTED: u8 = 130;

/// Каждый Open относится к уже выданному каталогу. Реализация для AID
/// закрывает канал в Drop. В таблице гостя нет номеров дескрипторов AID.
pub trait Host {
    type Open;
    fn directory(&self) -> bool;
    fn open(&mut self, name: &str, rights: Rights) -> Result<Self::Open, Errno>;
    fn read(&mut self, file: &mut Self::Open, at: u64, bytes: &mut [u8]) -> Result<usize, Errno>;
    fn write(&mut self, file: &mut Self::Open, at: u64, bytes: &[u8]) -> Result<(), Errno>;
    fn size(&mut self, file: &mut Self::Open) -> Result<u64, Errno>;
    fn input(&mut self, bytes: &mut [u8]) -> Result<usize, Errno>;
    fn output(&mut self, err: bool, bytes: &[u8]) -> Result<(), Errno>;
    fn monotonic_ns(&self) -> Result<u64, Errno>;
    fn random(&mut self, bytes: &mut [u8]) -> Result<(), Errno>;
    fn interrupted(&mut self) -> bool;
}

struct State<'a, H: Host> {
    host: &'a mut H,
    args: &'a [&'a [u8]],
    limits: StoreLimits,
    files: [Option<wasi::File<H::Open>>; 4],
    closed: u8,
    remaining_io: usize,
    calls: u32,
}

/// Ошибки AID и Wasm не выходят из процесса с поднятым исключением.
/// Лимит топлива действует и до первого обращения к импорту.
pub fn run<H: Host>(host: &mut H, module: &[u8], args: &[&[u8]]) -> u8 {
    if module.len() > MAX_CODE
        || args.len() > 32
        || args.iter().any(|arg| arg.len() > 512 || arg.contains(&0))
    {
        return INVALID;
    }
    let mut config = Config::default();
    config
        .consume_fuel(true)
        .enforced_limits(EnforcedLimits::strict())
        .allow_start_fn(false)
        .set_max_recursion_depth(64)
        .set_max_stack_height(64 * 1024)
        .set_max_cached_stacks(0)
        .wasm_multi_memory(false)
        .ignore_custom_sections(true);
    let engine = Engine::new(&config);
    let Ok(module) = Module::new(&engine, module) else {
        return INVALID;
    };
    let limits = StoreLimitsBuilder::new()
        .memory_size(MAX_MEMORY)
        .table_elements(256)
        .instances(1)
        .tables(1)
        .memories(1)
        .build();
    let state = State {
        host,
        args,
        limits,
        closed: 0,
        files: core::array::from_fn(|_| None),
        remaining_io: 64 * 1024,
        calls: 512,
    };
    let mut store = Store::new(&engine, state);
    store.limiter(|state| &mut state.limits);
    let mut linker = Linker::new(&engine);
    if store.set_fuel(FUEL).is_err() || wasi::link(&mut linker).is_err() {
        return INVALID;
    }
    let Ok(instance) = linker.instantiate_and_start(&mut store, &module) else {
        return INVALID;
    };
    let Ok(start) = instance.get_typed_func::<(), ()>(&store, "_start") else {
        return INVALID;
    };
    match start.call(&mut store, ()) {
        Ok(()) => 0,
        Err(error) => exit_status(error),
    }
}

fn exit_status(error: Error) -> u8 {
    if let Some(status) = error.i32_exit_status() {
        return u8::try_from(status).unwrap_or(255);
    }
    if error.as_trap_code() == Some(TrapCode::OutOfFuel) {
        EXHAUSTED
    } else {
        TRAP
    }
}
