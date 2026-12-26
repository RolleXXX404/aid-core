// SPDX-License-Identifier: Apache-2.0
//! Том в отдельном процессе. Супервизор запечатывает право отображения
//! в собственный процесс и сообщает его номер по каналу конфигурации.

#![no_std]
#![no_main]

mod disk;
mod pages;
mod platform;
mod server;

use aid_abi::{file, obj, rights, sys};
use aid_storage::{
    fat::volume::{Access, Format, Mounted},
    fs::{Aliases, Result},
    ram::{self, Ram},
};
use aid_sys::{call1, exit, message::Message, start_info, write};

struct Buffers {
    ram: Ram<64>,
    aliases: Aliases<{ ram::NODES }>,
    scratch: [u8; file::WINDOW],
}

static mut BUFFERS: Buffers = Buffers {
    ram: Ram::new(),
    aliases: Aliases::new(),
    scratch: [0; file::WINDOW],
};

fn serve(log: u64, admin: u64, pool: u64, buffers: &mut Buffers) -> Result<()> {
    let Buffers {
        ram,
        aliases,
        scratch,
    } = buffers;
    let bad = file::Status::Invalid;
    let mut m = Message::new();
    m.read(admin, true).map_err(|_| bad)?;
    let (mode, number) = m.data().split_at_checked(4).ok_or(bad)?;
    let owner = u64::from(u32::from_le_bytes(number.try_into().map_err(|_| bad)?));
    let [st, kind, mask, _] = call1(sys::HANDLE_INSPECT, owner);
    if st != 0 || kind != u64::from(obj::PROCESS) || mask & u64::from(rights::MANAGE) == 0 {
        return Err(bad);
    }
    let memory = platform::Memory { owner, pool };
    match mode {
        b"ram1" if m.caps().is_empty() => {
            server::run(ram, aliases, scratch, memory, admin, file::ALL)
        }
        b"fat1" => {
            let end = m.take_one().ok_or(bad)?;
            let disk = disk::Partition::new(log, end, memory, false)?;
            let mut fat = aid_storage::fat::Fat::mount(disk)?;
            memory.with_volume(false, |labels, _| {
                server::run(&mut fat, labels, scratch, memory, admin, file::READ_ONLY)
            })
        }
        b"fatw" | b"exf1" | b"exfw" => {
            let extended = mode != b"fatw";
            let writable = mode != b"exf1";
            let access = if writable {
                Access::ReadWrite
            } else {
                Access::ReadOnly
            };
            let rights = if writable { file::ALL } else { file::READ_ONLY };
            let format = if extended {
                Format::ExFat
            } else {
                Format::Fat32
            };
            let end = m.take_one().ok_or(bad)?;
            let disk = disk::Partition::new(log, end, memory, writable)?;
            memory.with_volume(true, |labels, workspace| {
                let workspace = workspace.ok_or(bad)?;
                let mut fs = Mounted::mount(disk, format, access, workspace)?;
                server::run(&mut fs, labels, scratch, memory, admin, rights)
            })
        }
        _ => Err(bad),
    }
}

/// # Safety
/// Сообщение передано ядром в x0. Вход единственный, других потоков нет.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: контракт точки входа совпадает с контрактом start_info.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let (Some(log), Some(admin), Some(pool)) = (
        info.find(obj::LOG),
        info.find(obj::CHANNEL),
        info.find(obj::POOL),
    ) else {
        exit(91)
    };
    let data = &raw mut BUFFERS;
    // SAFETY: единственный вход и один поток на весь срок жизни тома.
    // Дальше доступ только через эту ссылку. Буферы не занимают стек.
    let buffers = unsafe { &mut *data };
    if let Err(e) = serve(log.into(), admin.into(), pool.into(), buffers) {
        let why = match e {
            file::Status::Denied => "fs: режим тома не соответствует правам раздела или нет FLUSH",
            file::Status::Corrupt => "fs: повреждены метаданные или ответ раздела",
            file::Status::Limit => "fs: превышен предел тома или исчерпаны ресурсы",
            file::Status::Io => "fs: отказ ввода-вывода",
            _ => "fs: не удалось обслужить том",
        };
        write(log.into(), why);
        exit(100 + e as u64);
    }
    exit(0)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    exit(101)
}
