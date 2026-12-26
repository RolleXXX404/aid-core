// SPDX-License-Identifier: Apache-2.0
//! Проверки файлового сервиса, включая отдельный процесс с одной ссылкой.

use super::{
    CHILD_LIMIT, Checks, Error, SEAL_ALL, aspace_map, aspace_unmap, ch_write, close, dup,
    failed_with, fill, holds, inspect, new_handle, ok, process_code, rights, spawn_with_args, sys,
    syscall, vm, write,
};
use aid_abi::file::{self, Kind, Status};
use aid_supervisor::mount::Mount;
use aid_sys::runtime::Setup;
use aidfs_client::{Failure, Reference};

mod concurrent;
mod stdio;
mod views;
pub(super) mod wasm;

const APP_QUOTA: [u32; aid_abi::pool::KINDS] = [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const SDK_QUOTA: [u32; aid_abi::pool::KINDS] = [1, 8, 24, 0, 2, 0, 0, 0, 1, 0, 0, 0];
const VA: u64 = vm::MAP_BASE + (20 << 30);

/// Проверочная программа SDK получает часы, журнал и при необходимости каталог.
/// Объекты раздела, драйвера и сервиса ей не передаются.
fn sdk(log: u64, clock: u64, pkg: u64, root: Option<&Reference>, mode: &str, online: u64) -> bool {
    if !super::has_arg("aid.std_test=1") {
        return true;
    }
    let mut args = aid_abi::args::Builder::new();
    if !args.push("stdcheck") || !args.push(mode) {
        return false;
    }
    let Some(mut peer_io) = stdio::Peer::open(mode) else {
        return false;
    };
    let first = 3 + usize::from(root.is_some());
    // spawn_with_args добавляет пул в слот 0 перед списком gifts.
    let Some(block) =
        aid_abi::args::SpawnBlock::with_roles(args.as_bytes(), peer_io.roles(first + 1))
    else {
        return false;
    };
    let Some((setup, receive)) = Setup::prepare() else {
        return false;
    };
    let handles = [
        root.map_or(0, |r| {
            new_handle(dup(r.handle(), rights::WRITE | rights::TRANSFER))
        }),
        new_handle(dup(clock, rights::READ | rights::TRANSFER)),
        new_handle(dup(log, rights::WRITE | rights::TRANSFER)),
        receive,
    ]
    .map(|h| h as u32);
    let mut list = [0; 7];
    list[..first].copy_from_slice(&handles[4 - first..]);
    let end_gifts = first + peer_io.gifts().len();
    list[first..end_gifts].copy_from_slice(peer_io.gifts());
    let gifts = &list[..end_gifts];
    if !gifts.contains(&0)
        && let [0, p, th, _] = spawn_with_args(
            pkg,
            "stdcheck",
            gifts,
            0,
            0,
            CHILD_LIMIT,
            &SDK_QUOTA,
            block.addr(),
            SEAL_ALL,
        )
    {
        peer_io.moved();
        let sent = setup.finish(p, online, SDK_QUOTA[aid_abi::pool::THREAD]);
        let io_ok = sent && peer_io.check(clock);
        drop(peer_io);
        let ok = process_code(clock, p, th) == Some(0) && io_ok;
        close(th);
        close(p);
        return ok;
    }
    for h in gifts[..first].iter().copied().filter(|h| *h != 0) {
        close(u64::from(h));
    }
    false
}

fn app(log: u64, clock: u64, pkg: u64, root: &Reference) -> Option<i64> {
    let child = new_handle(dup(root.handle(), rights::WRITE | rights::TRANSFER));
    let lg = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let p = spawn_with_args(
        pkg,
        "fscheck",
        &[child as u32, lg as u32],
        0,
        0,
        CHILD_LIMIT,
        &APP_QUOTA,
        0,
        SEAL_ALL,
    );
    if !ok(p) {
        close(lg);
        close(child);
        return None;
    }
    let result = process_code(clock, p[1], p[2]);
    close(p[1]);
    close(p[2]);
    result
}

fn window(t: &mut Checks, owner: u64, root: &Reference) -> bool {
    let Ok(mut dir) = root.open() else {
        return false;
    };
    let Ok(mut f) = dir
        .create("окно", Kind::File, file::ALL)
        .and_then(|r| r.open())
    else {
        return false;
    };
    let Ok(w) = f.window() else {
        return false;
    };
    let rw = vm::PROT_READ | vm::PROT_WRITE;
    if !ok(aspace_map(owner, w.handle(), VA, 0, vm::ALIGN, rw)) {
        return false;
    }
    t.check(
        "окно клиента ФС не даёт отозвать страницы сервиса",
        failed_with(
            syscall(sys::MEMOBJ_DECOMMIT, [w.handle(), 0, vm::ALIGN, 0]),
            Error::AccessDenied,
        ),
    );
    let pattern = |i: usize| (i as u8).wrapping_mul(17) ^ ((i >> 9) as u8);
    let len = file::WINDOW - 3;
    fill(VA + 3, len, pattern);
    let written = f.write_window(11, 3, len).is_ok();
    fill(VA, file::WINDOW, |_| 0xff);
    let read = f.read_window(11, 0, len) == Ok(len) && holds(VA, len, pattern);
    let unmapped = ok(aspace_unmap(owner, VA, vm::ALIGN));
    written && read && unmapped
}

fn permissions(t: &mut Checks, clock: u64, mount: &Mount, root: &Reference) -> bool {
    // Копия без TRANSFER остаётся вызываемой, но не уходит с сообщением.
    let sealed = new_handle(dup(root.handle(), rights::WRITE));
    let local = Reference::from_handle(sealed);
    t.check(
        "непередаваемая ссылка пригодна только для вызова",
        local.info().is_ok()
            && failed_with(
                ch_write(mount.control(), b"x", &[sealed as u32]),
                Error::AccessDenied,
            ),
    );
    let Ok(ro) = root.restrict(file::READ_ONLY) else {
        return false;
    };
    let Ok(mut dir) = ro.open() else { return false };
    let restricted = matches!(
        ro.restrict(file::ALL),
        Err(Failure::Service(Status::Denied))
    ) && matches!(
        dir.create("нельзя", Kind::File, file::READ_ONLY),
        Err(Failure::Service(Status::Denied))
    ) && matches!(
        dir.lookup("папка", file::ALL),
        Err(Failure::Service(Status::Denied))
    );
    t.check(
        "сужение ссылки необратимо и действует на потомков",
        restricted,
    );
    let Ok(file) = ro.resolve("папка/данные", file::READ | file::META_READ) else {
        return false;
    };
    let Ok(mut lease) = file.open() else {
        return false;
    };
    let mut bytes = [0; 64];
    let expected = "проверено".as_bytes();
    t.check(
        "результат отдельного клиента прочитан через корень",
        lease.read_at(0, &mut bytes) == Ok(expected.len()) && &bytes[..expected.len()] == expected,
    );
    if !ok(ch_write(mount.control(), b"revoke", &[])) {
        return false;
    }
    let Some(new_root) = mount.root(clock) else {
        return false;
    };
    let revoked = [root.handle(), local.handle(), ro.handle(), file.handle()]
        .into_iter()
        .all(|h| failed_with(inspect(h), Error::InvalidHandle));
    let closed = lease.info() == Err(Failure::Transport(Error::PeerClosed));
    t.check(
        "отзыв погасил исходные и производные ссылки, аренда закрыта",
        revoked && closed,
    );
    new_root
        .resolve("папка/данные", file::READ_ONLY)
        .and_then(|r| r.info())
        .is_ok_and(|info| info.size == expected.len() as u64)
}

/// Ещё до обычного клиента на пустом томе проверяем крайние слоты.
/// Пары «узел, права» с одним узлом не занимают места следующего файла.
fn capacity(root: &Reference) -> Result<(), Failure> {
    let mut dir = root.open()?;
    let name = |i: u8| [b'f', b'0' + i / 10, b'0' + i % 10];
    for i in 1..64 {
        let item = dir.create(file::name(&name(i))?, Kind::File, file::ALL)?;
        for mask in [
            file::WRITE | file::RESIZE | file::META_READ,
            file::APPEND,
            file::READ,
            file::META_READ,
        ] {
            item.restrict(mask)?;
        }
    }
    if !matches!(
        dir.create("overflow", Kind::File, file::ALL),
        Err(Failure::Service(Status::Limit))
    ) {
        return Err(Failure::BadReply);
    }
    let previous = dir.lookup("f63", file::META_READ)?;
    dir.remove("f63")?;
    let new = dir.create("f63", Kind::File, file::META_READ)?;
    if new.info()?.size != 0 || previous.info() != Err(Failure::Service(Status::Missing)) {
        return Err(Failure::BadReply);
    }
    for i in 1..64 {
        dir.remove(file::name(&name(i))?)?;
    }
    Ok(())
}

pub(super) fn test(t: &mut Checks, log: u64, clock: u64, pkg: u64, owner: u64, online: u64) {
    let Some(mount) = Mount::start(log, clock, pkg, b"ram1", &[]) else {
        t.check("сервис RAM-ФС запущен", false);
        return;
    };
    let ready = mount.root(clock);
    t.check("сервис RAM-ФС выдал ссылку на корень", ready.is_some());
    let mut passed = false;
    if let Some(root) = ready {
        if super::has_arg("aid.media_test=fat32") || super::has_arg("aid.media_test=exfat") {
            t.check(
                "63 файла RAM-ФС с разными наборами прав и повторным созданием",
                capacity(&root).is_ok(),
            );
        }
        let child = app(log, clock, pkg, &root) == Some(0);
        if super::has_arg("aid.std_test=1") {
            t.check(
                "std::fs через ссылку на RAM-ФС",
                sdk(log, clock, pkg, Some(&root), "ram", online)
                    && matches!(
                        root.resolve("Rust", file::META_READ),
                        Err(Failure::Service(Status::Missing))
                    ),
            );
            t.check(
                "std::fs без каталога возвращает PermissionDenied",
                sdk(log, clock, pkg, None, "unbound", online),
            );
            t.check(
                "std::io сохраняет байты, EOF и независимость stdout и stderr",
                sdk(log, clock, pkg, None, "streams", online),
            );
            t.check(
                "std::io обслуживает сеанс терминала из двух потоков",
                sdk(log, clock, pkg, None, "terminal", online),
            );
        }
        t.check("клиент RAM-ФС с одной ссылкой завершён успешно", child);
        let mapped = window(t, owner, &root);
        t.check("RAM-ФС записала и вернула через окно 65533 байта", mapped);
        let coherent = views::check(log, &root, owner, "ram").is_ok();
        t.check(
            "RAM-ФС — два отображения согласованы с записью, усечением и дополнением",
            coherent,
        );
        let rights = permissions(t, clock, &mount, &root);
        t.check("новая ссылка после отзыва ведёт к тому же файлу", rights);
        passed = child && mapped && rights && coherent;
    }
    let stopped = mount.stop(clock) == Some(0);
    t.check("RAM-ФС завершилась за супервизором", stopped);
    if passed && stopped {
        write(log, "RAM-ФС проверена через ссылки, каналы и окно данных");
    }
}

/// Следует сначала дождаться закрытия прежнего процесса fs. Каждая
/// проверка получает новый канал раздела и собственный объект окна.
pub(super) fn media(
    (log, clock, pkg, owner): (u64, u64, u64, u64),
    end: u64,
    extended: bool,
    read_only: bool,
    online: u64,
) -> bool {
    let report = |stage: &str, error: Failure| {
        let (source, code) = match error {
            Failure::BadReply => ("reply", 0),
            Failure::Transport(e) => ("transport", e.status().unsigned_abs()),
            Failure::Service(s) => ("fs", s as u64),
        };
        aid_sys::write_parts(log, &[
            "@media-error stage=", stage, " source=", source,
            " code=", aid_sys::decimal(code, &mut [0; 20]),
        ]);
    };
    let start = |ro| {
        let mode = match (extended, ro) {
            (false, true) => b"fat1",
            (false, false) => b"fatw",
            (true, true) => b"exf1",
            (true, false) => b"exfw",
        };
        let peer = new_handle(dup(end, rights::READ | rights::WRITE | rights::TRANSFER));
        if peer == 0 {
            return None;
        }
        let started = Mount::start(log, clock, pkg, mode, &[peer as u32]);
        if started.is_none() {
            close(peer);
        }
        started
    };
    // Канал только для чтения не позволяет открыть том с записью.
    // Режим чтения также отвергает лишнее право изменения раздела.
    let Some(wrong) = start(!read_only) else {
        return false;
    };
    let denied = wrong.root(clock).is_none();
    if wrong.stop(clock) != Some(100 + Status::Denied as i64) || !denied {
        return false;
    }
    let Some(mount) = start(read_only) else {
        return false;
    };
    let success = mount.root(clock).is_some_and(|root| {
        if read_only {
            verify_persistent(&root).inspect_err(|&e| report("verify", e)).is_ok()
                && concurrent::verify_pair(log, clock, &root)
                && (!super::has_arg("aid.std_test=1") || verify_std(&root).is_ok())
                && sdk(log, clock, pkg, Some(&root), "read", online)
        } else {
            write_persistent(&root).inspect_err(|&e| report("write", e)).is_ok()
                && concurrent::write_pair(log, clock, pkg, &root)
                && views::check(log, &root, owner, if extended { "exfat" } else { "fat32" })
                    .inspect_err(|&e| report("views", e)).is_ok()
                && sdk(log, clock, pkg, Some(&root), "write", online)
        }
    });
    let stopped = mount.stop(clock) == Some(0);
    success && stopped
}

/// После повторного монтирования читаем результат std::fs независимо
/// от клиента SDK, по исходному протоколу ссылок.
fn verify_std(root: &Reference) -> Result<(), Failure> {
    let mut f = root.resolve("Rust/данные.txt", file::READ_ONLY)?.open()?;
    let mut buf = [0xa5; 32];
    if f.info()?.size != 32
        || f.read_at(0, &mut buf)? != 32
        || buf[..11] != [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        || buf[11..20] != [0; 9]
        || &buf[20..] != "Запись".as_bytes()
    {
        return Err(Failure::BadReply);
    }
    Ok(())
}

const FILE_NAME: &str = "PERSIST.BIN";
fn write_persistent(root: &Reference) -> Result<(), Failure> {
    let mut dir = root.open()?;
    let initial = "Рабочая запись 📁.bin";
    let r = dir.create(initial, Kind::File, file::ALL)?;
    let mut f = r.open()?;
    f.write_at(0, b"AID!")?;
    // Занять физического соседа до расширения первого файла.
    let other = dir.create("BLOCK.BIN", Kind::File, file::ALL)?;
    other.open()?.write_at(0, b"other")?;
    f.write_at(4099, b"hello unneeded")?;
    f.resize(4104)?;
    if f.append(b"-AID")? != 4104 {
        return Err(Failure::BadReply);
    }
    dir.rename(initial, FILE_NAME)?;
    f.resize(4613)?;
    f.write_at(4612, b"Z")?;
    if dir.remove(FILE_NAME) != Err(Failure::Service(Status::Busy))
        || dir.rename(FILE_NAME, "BLOCK.BIN") != Err(Failure::Service(Status::Exists))
        || dir.lookup(initial, file::READ_ONLY).is_ok()
    {
        return Err(Failure::BadReply);
    }
    let stale = dir.create("каталог", Kind::Directory, file::ALL)?;
    dir.remove("каталог")?;
    let fresh = dir.create("каталог", Kind::Directory, file::ALL)?;
    if stale.info().is_ok() || fresh.info()?.kind != Kind::Directory {
        return Err(Failure::BadReply);
    }
    dir.remove("каталог")?;
    f.sync()?;
    dir.sync()
}

fn verify_persistent(root: &Reference) -> Result<(), Failure> {
    let mut f = root.resolve("persist.bin", file::READ_ONLY)?.open()?;
    let mut b = [0xa5; 1024];
    if f.info()?.size != 4613 || f.write_at(0, b"x") != Err(Failure::Service(Status::Denied)) {
        return Err(Failure::BadReply);
    }
    let mut off = 0;
    while off < 4613 {
        let n = f.read_at(off, &mut b)?;
        if n == 0 || off + n as u64 > 4613 {
            return Err(Failure::BadReply);
        }
        for (i, &v) in b[..n].iter().enumerate() {
            let at = off as usize + i;
            let expected = match at {
                0..=3 => b"AID!"[at],
                4099..=4107 => b"hello-AID"[at - 4099],
                4612 => b'Z',
                _ => 0,
            };
            if v != expected {
                return Err(Failure::BadReply);
            }
        }
        off += n as u64;
    }
    if f.read_at(off, &mut b)? != 0 {
        return Err(Failure::BadReply);
    }
    Ok(())
}

pub(super) fn fat(t: &mut Checks, log: u64, clock: u64, pkg: u64, end: u64) -> bool {
    let peer = new_handle(dup(end, rights::READ | rights::WRITE | rights::TRANSFER));
    if peer == 0 {
        return false;
    }
    let Some(mount) = Mount::start(log, clock, pkg, b"fat1", &[peer as u32]) else {
        close(peer);
        return false;
    };
    let read = mount.root(clock).is_some_and(|root| {
        let Ok(mut dir) = root.resolve("efi", file::READ_ONLY).and_then(|r| r.open()) else {
            return false;
        };
        let Ok(probe) = root.resolve("EFI/probe.bin", file::READ_ONLY) else {
            return false;
        };
        let Ok(mut f) = probe.open() else {
            return false;
        };
        let mut buf = [0xff; 1024];
        let crossed = f
            .info()
            .is_ok_and(|i| i.kind == Kind::File && i.size == 801)
            && f.read_at(491, &mut buf) == Ok(310)
            && buf[..310]
                .iter()
                .enumerate()
                .all(|(i, &v)| v == aid_abi::blk::pattern(0x89, i + 491))
            && f.read_at(801, &mut buf) == Ok(0);
        t.check(
            "FAT32 прочитала фрагментированный файл с произвольного смещения до конца",
            crossed,
        );
        let denied = f.write_at(0, b"x") == Err(Failure::Service(Status::Denied))
            && matches!(
                dir.lookup("probe.bin", file::WRITE),
                Err(Failure::Service(Status::Denied))
            );
        t.check("FAT32 выдаёт ссылки только на чтение", denied);
        let label = "из раздела FAT32".as_bytes();
        let mut names = [0; file::NAME];
        let long = dir
            .enumerate(0, &mut names)
            .is_ok_and(|e| e.is_some_and(|(cursor, _, s)| cursor == 3 && s == "PROBE.BIN"))
            && dir
                .enumerate(3, &mut names)
                .is_ok_and(|e| e.is_some_and(|(_, _, s)| s == "Отчёт загрузки.txt"))
            && ["Отчёт загрузки.txt", "report~1.txt"]
                .into_iter()
                .all(|name| {
                    dir.lookup(name, file::READ)
                        .and_then(|r| r.open())
                        .and_then(|mut f| f.read_at(0, &mut buf))
                        == Ok(label.len())
                        && &buf[..label.len()] == label
                });
        t.check(
            "FAT32 проверила длинное имя UTF-16 и короткий псевдоним",
            long,
        );
        drop(dir);
        let mapped = f.view(0).is_ok_and(|view| {
            view.bytes == 801 && super::pager::mapped_file(clock, pkg, view.handle())
        });
        t.check(
            "страницы файла FAT32 по запросу, только чтение и нули за концом",
            mapped,
        );
        // После закрытия дескриптора View окно живо у открытого файла.
        // Удерживаем все аренды до отказа следующей и запроса из последней.
        let mut others = [const { None }; 15];
        let full = others.iter_mut().all(|slot| {
            *slot = probe.open().ok();
            slot.as_mut()
                .is_some_and(|o| o.view(0).is_ok_and(|v| v.bytes == 801))
        }) && matches!(probe.open(), Err(Failure::Service(Status::Limit)))
            && others[14].as_mut().is_some_and(|o| {
                o.view(0)
                    .is_ok_and(|v| super::pager::mapped_file(clock, pkg, v.handle()))
            });
        t.check("FAT32 одновременно обслуживает 16 отображений", full);
        if mapped && full {
            write(
                log,
                "страницы файла FAT32 поставлены пейджером в другой процесс",
            );
        }
        crossed && denied && long && mapped && full
    });
    let done = mount.stop(clock) == Some(0);
    if done && read {
        write(
            log,
            "FAT32 проверена через отдельный раздел и клиент файлов",
        );
    }
    done && read
}
