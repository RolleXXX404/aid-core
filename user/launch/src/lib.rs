// SPDX-License-Identifier: Apache-2.0
//! aid-launch — сборка процессов в EL0 (раздел 8.2): процесс собирается явно, из
//! capabilities, и ничего не наследует. Ядро даёт пустой процесс (`PROCESS_CREATE`),
//! объекты памяти и отображения (`MEMOBJ_*`, `ASPACE_MAP`), перемещение capabilities
//! (`HANDLE_GIVE`); всё остальное — загрузка ELF, релокации, стек и стартовое сообщение —
//! делает эта библиотека в процессе родителя. Процесс и его память — с пула, который даёт
//! родитель (ADR 057).
#![no_std]

use aid_abi::{Error, StartInfo, sys, vm};
use aid_elf::{PF_W, PF_X, Program};
use aid_sys::{call1, new_handle, ok, syscall, syscall8};

/// Адрес загрузки образа в новом процессе (ASLR в EL0 — позже).
pub const LOAD_BASE: u64 = vm::MAP_BASE;
/// Стек нового процесса: под верхом окна отображений.
pub const STACK_BYTES: u64 = vm::ALIGN;
pub const STACK_TOP: u64 = vm::MAP_END - vm::ALIGN;
/// Сегментов образа не больше.
const MAX_SEGMENTS: usize = 8;

/// Что нужно загрузчику от родителя.
pub struct Launcher {
    /// `Process` родителя (MANAGE): окно для временных отображений в собственном адресном
    /// пространстве.
    pub own_process: u64,
    /// `Pool` (`pool::ALLOC`): новый процесс привязан к нему, объекты памяти образа и стека —
    /// с него.
    pub pool: u64,
    pub package: u64,
    /// Начало свободного окна в адресном пространстве родителя (кратно 64 КиБ, 128 МиБ).
    pub scratch: u64,
}

fn status(r: [u64; 4]) -> Result<[u64; 4], Error> {
    if ok(r) {
        Ok(r)
    } else {
        Err(Error::from_status(r[0] as i64).unwrap_or(Error::Internal))
    }
}

fn align_up(v: u64) -> u64 {
    v.div_ceil(vm::ALIGN) * vm::ALIGN
}

fn map(process: u64, mo: u64, va: u64, len: u64, prot: u64) -> Result<(), Error> {
    status(syscall8(
        sys::ASPACE_MAP,
        [process, mo, va, 0, len, prot, 0, 0],
    ))
    .map(|_| ())
}

fn unmap(process: u64, va: u64, len: u64) {
    syscall(sys::ASPACE_UNMAP, [process, va, len, 0]);
}

fn memobj(pool: u64, len: u64) -> Result<u64, Error> {
    status(syscall(sys::MEMOBJ_CREATE, [pool, len, 0, 0])).map(|r| r[1])
}

fn close(h: u64) {
    call1(sys::HANDLE_CLOSE, h);
}

/// Сегмент образа в процессе: объект памяти и его место (в блоках по 64 КиБ).
#[derive(Clone, Copy, Default)]
struct Placed {
    mo: u64,
    lo: u64,
    hi: u64,
    prot: u64,
}

/// Временное у родителя: объекты памяти и отображения в окне. Закрываются и снимаются
/// при любом исходе загрузки — и при ошибке на полпути.
struct Scratch {
    own_process: u64,
    pool: u64,
    objs: [u64; MAX_SEGMENTS + 1],
    nobjs: usize,
    maps: [(u64, u64); MAX_SEGMENTS + 1],
    nmaps: usize,
}

impl Scratch {
    fn new(own_process: u64, pool: u64) -> Self {
        Scratch {
            own_process,
            pool,
            objs: [0; MAX_SEGMENTS + 1],
            nobjs: 0,
            maps: [(0, 0); MAX_SEGMENTS + 1],
            nmaps: 0,
        }
    }

    /// Новый объект памяти; закроется вместе с остальным временным.
    fn memobj(&mut self, len: u64) -> Result<u64, Error> {
        let h = memobj(self.pool, len)?;
        self.objs[self.nobjs] = h;
        self.nobjs += 1;
        Ok(h)
    }

    /// Отобразить у себя; снимется вместе с остальным временным.
    fn map(&mut self, mo: u64, va: u64, len: u64) -> Result<(), Error> {
        map(
            self.own_process,
            mo,
            va,
            len,
            vm::PROT_READ | vm::PROT_WRITE,
        )?;
        self.maps[self.nmaps] = (va, len);
        self.nmaps += 1;
        Ok(())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        for &(va, len) in &self.maps[..self.nmaps] {
            unmap(self.own_process, va, len);
        }
        for &h in &self.objs[..self.nobjs] {
            close(h);
        }
    }
}

/// Имя процесса для ядра: до 16 байт, по границе символа.
fn short_name(name: &str) -> &str {
    let mut end = name.len().min(16);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

impl Launcher {
    /// Запустить программу `name` из загрузочного пакета; `caps` *перемещаются* в
    /// новый процесс и приходят ему в стартовом сообщении. Возвращает (`Process`,
    /// главный `Thread`).
    pub fn launch(&self, name: &str, caps: &[u64]) -> Result<(u64, u64), Error> {
        // 1. Образ — из пакета в собственный объект памяти.
        let size = status(syscall8(
            sys::BOOTPKG_READ,
            [
                self.package,
                name.as_ptr() as u64,
                name.len() as u64,
                0,
                0,
                0,
                0,
                0,
            ],
        ))?[2];
        let image_len = align_up(size.max(1));
        let image = memobj(self.pool, image_len)?;
        let result = self.load(name, caps, image, image_len, size);
        unmap(self.own_process, self.scratch, image_len);
        close(image);
        result
    }

    fn load(
        &self,
        name: &str,
        caps: &[u64],
        image: u64,
        image_len: u64,
        size: u64,
    ) -> Result<(u64, u64), Error> {
        let prot_rw = vm::PROT_READ | vm::PROT_WRITE;
        map(self.own_process, image, self.scratch, image_len, prot_rw)?;
        status(syscall8(
            sys::BOOTPKG_READ,
            [
                self.package,
                name.as_ptr() as u64,
                name.len() as u64,
                0,
                self.scratch,
                size,
                0,
                0,
            ],
        ))?;
        // SAFETY: окно отображено (RW) на image_len ≥ size байт и принадлежит только нам.
        let bytes =
            unsafe { core::slice::from_raw_parts(self.scratch as *const u8, size as usize) };
        let prog = Program::parse(bytes).map_err(|_| Error::BadState)?;

        // 2. Пустой процесс.
        let short = short_name(name);
        let process = status(syscall8(
            sys::PROCESS_CREATE,
            [
                self.pool,
                short.as_ptr() as u64,
                short.len() as u64,
                0,
                0,
                0,
                0,
                0,
            ],
        ))?[1];
        match self.fill(&prog, process, caps) {
            Ok(thread) => Ok((process, thread)),
            Err(e) => {
                // Без потоков и последней capability процесс разберёт ядро.
                close(process);
                Err(e)
            }
        }
    }

    fn fill(&self, prog: &Program<'_>, process: u64, caps: &[u64]) -> Result<u64, Error> {
        let prot_rw = vm::PROT_READ | vm::PROT_WRITE;
        let window = self.scratch + (64 << 20);
        let mut tmp = Scratch::new(self.own_process, self.pool);
        // 3. Сегменты: каждый — свой объект в своих блоках по 64 КиБ.
        let mut placed = [Placed::default(); MAX_SEGMENTS];
        let mut n = 0;
        for seg in prog.segments() {
            let lo = seg.vaddr / vm::ALIGN * vm::ALIGN;
            let hi = align_up(seg.end());
            if n == MAX_SEGMENTS || placed[..n].iter().any(|p| lo < p.hi && p.lo < hi) {
                return Err(Error::NotSupported);
            }
            let prot = match (seg.flags & PF_W != 0, seg.flags & PF_X != 0) {
                (true, _) => prot_rw,
                (false, true) => vm::PROT_READ | vm::PROT_EXEC,
                (false, false) => vm::PROT_READ,
            };
            placed[n] = Placed {
                mo: tmp.memobj(hi - lo)?,
                lo,
                hi,
                prot,
            };
            n += 1;
        }
        let placed = &placed[..n];
        // Заполнить через временные отображения у себя; релокации — по месту.
        let mut at = window;
        for (p, seg) in placed.iter().zip(prog.segments()) {
            tmp.map(p.mo, at, p.hi - p.lo)?;
            let data = prog.file_bytes(seg);
            // SAFETY: временное окно отображено (RW) на hi − lo байт, сегмент в нём
            // помещается: lo ≤ vaddr, vaddr + filesz ≤ hi.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data.as_ptr(),
                    (at + (seg.vaddr - p.lo)) as *mut u8,
                    data.len(),
                )
            };
            at += p.hi - p.lo;
        }
        for (offset, addend) in prog.relocations() {
            let mut base = window;
            for p in placed {
                if (p.lo..p.hi).contains(&offset) {
                    // SAFETY: адрес — внутри временного окна сегмента, выровнен на 8
                    // (релокации проверил Program::parse).
                    unsafe {
                        ((base + offset - p.lo) as *mut u64).write_unaligned(LOAD_BASE + addend)
                    };
                    break;
                }
                base += p.hi - p.lo;
            }
        }
        for p in placed {
            map(process, p.mo, LOAD_BASE + p.lo, p.hi - p.lo, p.prot)?;
        }

        // 4. Capabilities — в CSpace процесса, их список — в стартовое сообщение.
        let mut info = StartInfo::default();
        for &h in caps {
            let kind = status(call1(sys::HANDLE_INSPECT, h))?[1] as u16;
            let given = status(syscall(sys::HANDLE_GIVE, [process, h, 0, 0]))?[1];
            if !info.push(kind, given as u32) {
                return Err(Error::InvalidArgs);
            }
        }

        // 5. Стек со стартовым сообщением на вершине (окно сегментов уже не нужно —
        // стек заполняется за ним).
        let stack = tmp.memobj(STACK_BYTES)?;
        let stack_lo = STACK_TOP - STACK_BYTES;
        let info_off = STACK_BYTES - StartInfo::BYTES.div_ceil(16) as u64 * 16;
        let stack_window = at;
        tmp.map(stack, stack_window, STACK_BYTES)?;
        let bytes = info.to_bytes();
        // SAFETY: окно стека отображено (RW), сообщение помещается под его вершиной.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                (stack_window + info_off) as *mut u8,
                bytes.len(),
            )
        };
        map(process, stack, stack_lo, STACK_BYTES, prot_rw)?;

        // 6. Главный поток: x0 — адрес стартового сообщения.
        let info_va = stack_lo + info_off;
        let r = syscall(
            sys::THREAD_CREATE,
            [process, LOAD_BASE + prog.entry, info_va, info_va],
        );
        let thread = new_handle(r);
        if thread == 0 {
            return Err(Error::from_status(r[0] as i64).unwrap_or(Error::Internal));
        }
        status(call1(sys::THREAD_START, thread))?;
        Ok(thread)
    }
}
