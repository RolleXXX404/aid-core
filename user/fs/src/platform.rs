// SPDX-License-Identifier: Apache-2.0
//! Только этот модуль работает с отображениями сервиса и кольцом.
//! Локальные объекты памяти создаются за счёт пула процесса. Клиенту
//! выдаётся копия окна без права отзыва страниц.

use aid_abi::{
    file::{self, Status},
    ipc::MsgInfo,
    rights, ring, sys, vm,
};
use aid_storage::{
    fat::volume::{self, Workspace},
    fs::{Aliases, Result},
};
use aid_sys::{Ring, call1, new_handle, ok, syscall, syscall8};

type DiskAliases = Aliases<{ volume::NODES }>;

const RING: u64 = vm::MAP_BASE;
const BUFS: u64 = RING + vm::ALIGN;
const WINDOWS: u64 = BUFS + vm::ALIGN;
const ENTRIES: u32 = 8;
const SLOT_BYTES: u64 = 128;
const _: () =
    assert!(ring::bytes(ENTRIES) as u64 <= vm::ALIGN && ring::MSG_BUF_BYTES <= SLOT_BYTES);

pub const WAIT: u64 = 1;
pub const CALL: u64 = 2;
pub const REPLY: u64 = 3;
pub const PAGE: u64 = 4;

pub fn close(h: u64) {
    if h != 0 {
        call1(sys::HANDLE_CLOSE, h);
    }
}

pub fn handle(r: [u64; 4]) -> Result<u64> {
    let h = new_handle(r);
    if h == 0 { Err(Status::Limit) } else { Ok(h) }
}

pub fn bind(port: u64, channel: u64, key: u64) -> Result<()> {
    if ok(syscall(sys::PORT_BIND, [port, channel, key, 0])) {
        Ok(())
    } else {
        Err(Status::Limit)
    }
}

#[derive(Clone, Copy)]
pub struct Memory {
    pub owner: u64,
    pub pool: u64,
}

impl Memory {
    fn map(self, va: u64) -> Result<u64> {
        self.map_size(va, vm::ALIGN)
    }

    fn map_size(self, va: u64, size: u64) -> Result<u64> {
        let mo = handle(syscall(sys::MEMOBJ_CREATE, [self.pool, size, 0, 0]))?;
        let rw = vm::PROT_READ | vm::PROT_WRITE;
        if !ok(syscall8(
            sys::ASPACE_MAP,
            [self.owner, mo, va, 0, size, rw, 0, 0],
        )) {
            close(mo);
            return Err(Status::Limit);
        }
        Ok(mo)
    }

    /// Таблица ссылок дискового тома и, только для режимов с индексом,
    /// его рабочая область в том же MemObj. Окна 0..LEASES занимают
    /// клиенты, затем идут раздел и донор пейджера.
    pub fn with_volume<T>(
        self,
        indexed: bool,
        use_volume: impl FnOnce(&mut DiskAliases, Option<&mut Workspace>) -> Result<T>,
    ) -> Result<T> {
        const AT: u64 = WINDOWS + (crate::server::LEASES as u64 + 2) * vm::ALIGN;
        const TABLE: u64 = (size_of::<DiskAliases>() as u64).next_multiple_of(vm::ALIGN);
        const INDEX: u64 = (size_of::<Workspace>() as u64).next_multiple_of(vm::ALIGN);
        const _: () = assert!(
            AT.is_multiple_of(align_of::<DiskAliases>() as u64)
                && (AT + TABLE).is_multiple_of(align_of::<Workspace>() as u64)
                && AT + TABLE + INDEX <= vm::MAP_END
        );
        let size = if indexed { TABLE + INDEX } else { TABLE };
        let object = self.map_size(AT, size)?;
        close(object);
        // SAFETY: новый MemObj отображён только здесь, копий не выдавали,
        // дескриптор закрыт. В первой выровненной области TABLE только числа.
        // Вторая создана только при indexed, расположена за первой, в пределах
        // size. Нули допустимы для чисел, bool и Phase в Workspace.
        // Замыкание не может вернуть ссылки на эти области.
        let result = unsafe {
            let aliases = &mut *(AT as *mut DiskAliases);
            let work = indexed.then(|| &mut *((AT + TABLE) as *mut Workspace));
            use_volume(aliases, work)
        };
        if !ok(syscall(sys::ASPACE_UNMAP, [self.owner, AT, size, 0])) {
            return Err(Status::Io);
        }
        result
    }

    pub fn window(self, index: usize) -> Result<Window> {
        if index > crate::server::LEASES + 1 {
            return Err(Status::Range);
        }
        let va = WINDOWS + index as u64 * vm::ALIGN;
        Ok(Window {
            va,
            owner: self.owner,
            mo: self.map(va)?,
        })
    }
}

/// Объект не может быть уменьшен клиентом. Копии прав выдаём без MANAGE.
pub struct Window {
    va: u64,
    owner: u64,
    mo: u64,
}

impl Window {
    pub fn object(&self) -> u64 {
        self.mo
    }

    pub fn grant(&self) -> Result<u64> {
        let mask = rights::READ | rights::WRITE | rights::MAP | rights::INSPECT | rights::TRANSFER;
        handle(syscall(sys::HANDLE_DUP, [self.mo, u64::from(mask), 0, 0]))
    }

    pub fn load(&self, pos: usize, out: &mut [u8]) -> Result<()> {
        if pos > file::WINDOW || out.len() > file::WINDOW - pos {
            return Err(Status::Range);
        }
        for (i, dst) in out.iter_mut().enumerate() {
            // SAFETY: отображение живо до Drop, граница проверена, байты клиента
            // могут меняться. Работаем только с локальной копией прочитанного.
            *dst = unsafe { ((self.va as usize + pos + i) as *const u8).read_volatile() };
        }
        Ok(())
    }

    pub fn store(&self, pos: usize, data: &[u8]) -> Result<()> {
        if pos > file::WINDOW || data.len() > file::WINDOW - pos {
            return Err(Status::Range);
        }
        for (i, byte) in data.iter().enumerate() {
            // SAFETY: те же границы и время жизни. Ссылок на общие байты нет.
            unsafe { ((self.va as usize + pos + i) as *mut u8).write_volatile(*byte) };
        }
        Ok(())
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        syscall(sys::ASPACE_UNMAP, [self.owner, self.va, vm::ALIGN, 0]);
        close(self.mo);
    }
}

pub struct Call {
    pub token: u64,
    pub badge: u64,
    pub meta: MsgInfo,
    pub words: [u64; 7],
}

pub struct Events(Ring);

impl Events {
    pub fn new(mem: Memory) -> Result<Self> {
        let mo = mem.map(RING)?;
        let h = handle(syscall(sys::RING_CREATE, [mo, u64::from(ENTRIES), 0, 0]))?;
        close(mo);
        close(mem.map(BUFS)?);
        // SAFETY: отображение только что созданного кольца живёт до выхода
        // сервиса. Вмещает ENTRIES. Податель и потребитель в процессе одни.
        let ring = unsafe { Ring::new(h, RING as *mut u8, ENTRIES) };
        if !ok(ring.buffers(0, BUFS, SLOT_BYTES, 1)) {
            return Err(Status::Limit);
        }
        Ok(Self(ring))
    }

    fn post(&mut self, op: u64, tag: u64, h: u64, arg: u64) -> Result<()> {
        if !self.0.push(&ring::Sqe {
            op: op as u16,
            user_data: tag,
            args: [h, arg, 0, 0, 0, 0],
            ..ring::Sqe::default()
        }) {
            return Err(Status::Limit);
        }
        let [status, issued, _, _] = self.0.enter(1, 0, 0);
        if status != 0 || issued != 1 {
            return Err(Status::Io);
        }
        Ok(())
    }

    pub fn receive(&mut self, ep: u64) -> Result<()> {
        self.post(sys::IPC_RECV, CALL, ep, 0)
    }

    pub fn listen(&mut self, port: u64) -> Result<()> {
        self.post(sys::PORT_WAIT, WAIT, port, 0)
    }

    pub fn pages(&mut self, port: u64) -> Result<()> {
        self.post(sys::PORT_WAIT, PAGE, port, 0)
    }

    pub fn next(&mut self) -> Result<ring::Cqe> {
        if let Some(c) = self.0.pop() {
            return Ok(c);
        }
        let r = self.0.enter(0, 1, 0);
        if !ok(r) || self.0.overflow() != 0 {
            return Err(Status::Io);
        }
        self.0.pop().ok_or(Status::Io)
    }

    pub fn request(&self, completion: &ring::Cqe) -> Result<Call> {
        if completion.status != 0 || completion.values[1] != 0 {
            return Err(Status::Io);
        }
        let mut b = [0u64; 11];
        for (i, v) in b.iter_mut().enumerate() {
            // SAFETY: единственный буфер группы доступен после завершения IPC_RECV
            // и до buf_return. Его длина SLOT_BYTES, выравнивание по грануле.
            *v = unsafe { (BUFS as *const u64).add(i).read_volatile() };
        }
        if !ok(self.0.buf_return(0, 1)) {
            return Err(Status::Io);
        }
        let meta = MsgInfo::decode(b[0]).ok_or(Status::Invalid)?;
        if meta.words + meta.caps > 7 || meta.caps > aid_abi::ipc::CAPS_MAX {
            return Err(Status::Invalid);
        }
        let mut words = [0; 7];
        words.copy_from_slice(&b[4..]);
        Ok(Call {
            token: b[2],
            badge: b[1],
            meta,
            words,
        })
    }

    pub fn answer(&mut self, token: u64, values: [u64; 3], cap: u64) -> Result<()> {
        let meta = MsgInfo {
            label: file::RESPONSE,
            words: 3,
            caps: u8::from(cap != 0),
        };
        let b = [meta.encode(), values[0], values[1], values[2], cap, 0, 0, 0];
        // Запись ответа целиком скопирована ядром до возврата RING_ENTER.
        self.post(sys::IPC_REPLY, REPLY, token, b.as_ptr() as u64)
    }
}
