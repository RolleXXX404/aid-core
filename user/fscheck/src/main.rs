// SPDX-License-Identifier: Apache-2.0
//! Независимый клиент RAM-ФС. Из прав сервиса получает только ссылку на
//! корень тома. Доступ к устройствам и процессу сервера не требуется.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use aid_abi::{
    file::{self, Kind, Status},
    obj,
};
use aid_sys::{exit, start_info, write};
use aidfs_client::{Failure, Reference, Result};

/// Клиент тома получает только файл с правом записи и канал барьера.
/// После SYNC первый клиент будет снят родителем с открытым файлом.
fn writer(file: Reference, gate: u64) -> Result<()> {
    use aid_sys::message::{Message, send};
    let mut f = file.open()?;
    if f.read_at(0, &mut [0; 1]) != Err(Failure::Service(Status::Denied)) {
        return Err(Failure::BadReply);
    }
    send(gate, b"ready", &[])?;
    let mut request = Message::new();
    request.read(gate, true)?;
    let [tag @ (b'A' | b'B')] = request.data() else {
        return Err(Failure::BadReply);
    };
    if !request.caps().is_empty() { return Err(Failure::BadReply); }
    for i in 0..8 {
        let mut bytes = [0; 512];
        for (j, byte) in bytes.iter_mut().enumerate() {
            *byte = tag.wrapping_add((i * 13 + j) as u8);
        }
        f.write_at((i * bytes.len()) as u64, &bytes)?;
    }
    f.sync()?;
    send(gate, b"synced", &[])?;
    request.read(gate, true)?;
    if request.data() != b"close" || !request.caps().is_empty() {
        return Err(Failure::BadReply);
    }
    Ok(())
}

fn check(root: Reference) -> Result<()> {
    let mut dir = root.open()?;
    let docs = dir.create("папка", Kind::Directory, file::ALL)?;
    let mut files = docs.open()?;
    let file = files.create("текст", Kind::File, file::ALL)?;
    let mut open = file.open()?;
    open.write_at(4094, b"abcd")?;
    if open.append(b"e")? != 4098 {
        return Err(Failure::BadReply);
    }
    files.rename("текст", "данные")?;
    let read = root.resolve("папка/данные", file::READ | file::META_READ)?;
    let mut input = read.open()?;
    let mut buf = [0xff; 16];
    if input.write_at(0, b"x") != Err(Failure::Service(Status::Denied))
        || input.read_at(4092, &mut buf)? != 7
        || &buf[..7] != b"\0\0abcde"
    {
        return Err(Failure::BadReply);
    }
    let mut name = [0; file::NAME];
    let (cursor, kind, found) = files.enumerate(0, &mut name)?.ok_or(Failure::BadReply)?;
    if kind != Kind::File || found != "данные" || files.enumerate(cursor, &mut name)?.is_some()
    {
        return Err(Failure::BadReply);
    }
    open.resize(4096)?;
    open.resize(4100)?;
    if input.read_at(4094, &mut buf)? != 6 || &buf[..6] != b"ab\0\0\0\0" {
        return Err(Failure::BadReply);
    }
    files.remove("данные")?;
    if file.info() != Err(Failure::Service(Status::Missing))
        || open.info()?.size != 4100
        || !matches!(
            files.lookup("данные", file::READ),
            Err(Failure::Service(Status::Missing))
        )
    {
        return Err(Failure::BadReply);
    }
    let fresh = files.create("данные", Kind::File, file::ALL)?;
    let mut output = fresh.open()?;
    output.write_at(0, "проверено".as_bytes())?;
    if input.read_at(4094, &mut buf)? != 6 || &buf[..6] != b"ab\0\0\0\0" {
        return Err(Failure::BadReply);
    }
    Ok(())
}

/// # Safety
/// x0 указывает на сообщение, подготовленное ядром для старта программы.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: контракт входа совпадает с контрактом start_info.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    if let Some(gate) = info.find(obj::CHANNEL) {
        let Some(file) = info.find(obj::ENDPOINT) else { exit(91) };
        let result = writer(Reference::from_handle(file.into()), gate.into());
        exit(if result.is_ok() { 0 } else { 93 });
    }
    let (Some(log), Some(root)) = (info.find(obj::LOG), info.find(obj::ENDPOINT)) else {
        exit(91)
    };
    match check(Reference::from_handle(root.into())) {
        Ok(()) => write(
            log.into(),
            "клиент RAM-ФС проверил каталоги, запись и удаление открытого файла",
        ),
        Err(Failure::BadReply) => exit(92),
        Err(Failure::Service(e)) => exit(100 + e as u64),
        Err(Failure::Transport(e)) => exit(140 + e as u64),
    };
    exit(0)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    exit(101)
}
