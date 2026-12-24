// SPDX-License-Identifier: Apache-2.0
//! Две независимые аренды читают через отказы страниц, третья пишет
//! через сообщения и окно. Оба отображения живы во время всех изменений.
#![forbid(unsafe_code)]

use super::{
    Failure, Kind, Reference, Status, aspace_map, aspace_unmap, failed_with, file, ok, sys,
    syscall, vm,
};
use crate::{Error, call1, committed, peek, poke};
use aid_sys::write_parts;

const A: u64 = vm::MAP_BASE + (58 << 30);
const B: u64 = A + vm::ALIGN;
const BUF: u64 = B + vm::ALIGN;
const OTHER: u64 = 16 << 10;
const RW: u64 = vm::PROT_READ | vm::PROT_WRITE;

struct Map {
    owner: u64,
    va: u64,
}
impl Map {
    fn new(owner: u64, h: u64, va: u64, prot: u64) -> Result<Self, Failure> {
        if !ok(aspace_map(owner, h, va, 0, vm::ALIGN, prot)) {
            return Err(Failure::BadReply);
        }
        Ok(Self { owner, va })
    }
}
impl Drop for Map {
    fn drop(&mut self) {
        aspace_unmap(self.owner, self.va, vm::ALIGN);
    }
}

fn expect(pass: bool) -> Result<(), Failure> {
    if pass { Ok(()) } else { Err(Failure::BadReply) }
}

fn both(at: u64, word: u64) -> bool {
    peek(A + at, 0) == word && peek(B + at, 0) == word
}

fn exercise(
    dir: &mut aidfs_client::Open,
    reference: &Reference,
    owner: u64,
    persistent: bool,
) -> Result<(), Failure> {
    let mut writer = reference.open()?;
    writer.write_at(0, b"original")?;
    writer.write_at(OTHER, b"old tail")?;
    let read = reference.restrict(file::READ | file::META_READ)?;
    let mut first = read.open()?;
    let mut second = dir
        .lookup("VIEW.BIN", file::READ | file::META_READ)?
        .open()?;
    let mut no_meta = reference.restrict(file::READ)?.open()?;
    expect(matches!(
        no_meta.view(0),
        Err(Failure::Service(Status::Denied))
    ))?;
    let buf = writer.window()?;
    let _buf = Map::new(owner, buf.handle(), BUF, RW)?;
    {
        let a = first.view(0)?;
        let b = second.view(0)?;
        let h = a.handle();
        let k = b.handle();
        expect(
            a.bytes == OTHER + 8
                && b.bytes == a.bytes
                && committed(h) == 0
                && committed(k) == 0
                && failed_with(
                    syscall(sys::MEMOBJ_EVICT, [h, 0, vm::ALIGN, 0]),
                    Error::AccessDenied,
                )
                && failed_with(
                    aspace_map(owner, h, A, 0, vm::ALIGN, RW),
                    Error::AccessDenied,
                ),
        )?;
        let _a = Map::new(owner, h, A, vm::PROT_READ)?;
        let _b = Map::new(owner, k, B, vm::PROT_READ)?;
        expect(
            both(0, u64::from_le_bytes(*b"original"))
                && both(OTHER, u64::from_le_bytes(*b"old tail"))
                && both(vm::ALIGN - 8, 0),
        )?;
        let current = |h: u64| call1(sys::MEMOBJ_INFO, h) == [0, vm::ALIGN, 0, vm::ALIGN];
        dir.rename("VIEW.BIN", "MOVED.BIN")?;
        writer.write_at(0, b"rewritten")?;
        expect(current(h) && current(k) && both(0, u64::from_le_bytes(*b"rewritte")))?;
        let mut bytes = [0; 9];
        expect(writer.read_at(0, &mut bytes)? == 9 && bytes == *b"rewritten")?;
        poke(BUF, 0, u64::from_le_bytes(*b"new tail"));
        writer.write_window(OTHER, 0, 8)?;
        expect(both(OTHER, u64::from_le_bytes(*b"new tail")))?;
        writer.resize(8)?;
        expect(both(OTHER, 0) && both(8, 0))?;
        expect(writer.append(b"appended")? == 8 && both(8, u64::from_le_bytes(*b"appended")))?;
        writer.resize(OTHER + 8)?;
        expect(both(OTHER, 0))?;
        writer.resize(16)?;
        if persistent {
            writer.sync()?;
        } else {
            expect(writer.sync() == Err(Failure::Service(Status::Unsupported)))?;
        }
    }
    let fresh = first.view(0)?;
    expect(fresh.bytes == 16 && writer.info()?.size == 16)
}

pub(super) fn check(log: u64, root: &Reference, owner: u64, mode: &str) -> Result<(), Failure> {
    let mut dir = root.open()?;
    let r = dir.create("VIEW.BIN", Kind::File, file::ALL)?;
    let persistent = mode != "ram";
    exercise(&mut dir, &r, owner, persistent)?;
    for _ in 0..16 {
        match dir.remove("MOVED.BIN") {
            Err(Failure::Service(Status::Busy)) => {
                call1(sys::THREAD_YIELD, 0);
            }
            Err(e) => return Err(e),
            Ok(()) => {
                if persistent {
                    dir.sync()?;
                } else {
                    expect(dir.sync() == Err(Failure::Service(Status::Unsupported)))?;
                }
                write_parts(
                    log,
                    &[
                        "@file-view volume=",
                        mode,
                        " readers=2 write=1 window=1 resize=1 append=1 rename=1",
                    ],
                );
                return Ok(());
            }
        }
    }
    Err(Failure::Service(Status::Busy))
}
