// SPDX-License-Identifier: Apache-2.0
//! Каталог ESP платы, проверка воспроизводимости и сборка обычного файла диска.
use crate::{json::Json, report::Report};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
mod disk;
pub(crate) use disk::collect_reports;

pub(super) const FILES: [&str; 5] = [
    "EFI/BOOT/BOOTAA64.EFI",
    "AID/AID.IMG",
    "AID/BOOT.PKG",
    "AID/CMDLINE.TXT",
    "AID/FONTLIC.TXT",
];
const DIRS: [&str; 4] = ["", "EFI", "EFI/BOOT", "AID"];

fn invalid(why: impl Into<String>) -> io::Error {
    io::Error::other(why.into())
}

/// Для проверок со сбросом важна длина файла именно в FAT32.
/// Виртуальный каталог vvfat может сохранить на хосте хвост
/// предыдущего LOG.TXT после удаления и создания меньшего файла.
pub(crate) fn log_disk(esp: &Path) -> PathBuf {
    esp.join("media.img")
}

pub(crate) fn prepare_log_disk(esp: &Path, root: &Path) -> io::Result<()> {
    let license = fs::read(root.join("kernel/fbcon/FONT-LICENSE.txt"))?;
    let mut font = fs::File::create_new(esp.join(FILES[4]))?;
    std::io::Write::write_all(&mut font, &license)?;
    drop(font);
    layout(esp, true)?;
    disk::build(esp, &log_disk(esp))?;
    Ok(())
}

/// Рабочий каталог не должен быть старой флешкой с результатами.
fn layout(dir: &Path, complete: bool) -> io::Result<()> {
    for name in DIRS {
        let here = if name.is_empty() {
            dir.to_owned()
        } else {
            dir.join(name)
        };
        let meta = match fs::symlink_metadata(&here) {
            Ok(m) => m,
            Err(e) if !complete && e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if !meta.is_dir() {
            return Err(invalid(format!(
                "ожидался обычный каталог {}",
                here.display()
            )));
        }
        for entry in fs::read_dir(&here)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let path = entry.path();
            let known_dir = ty.is_dir() && DIRS.iter().skip(1).any(|s| path == dir.join(s));
            let known_file = ty.is_file() && FILES.iter().any(|s| path == dir.join(s));
            if !known_dir && !known_file {
                return Err(invalid(format!(
                    "посторонний файл или ссылка {}, выберите новый каталог",
                    path.display()
                )));
            }
        }
    }
    if complete {
        for name in FILES {
            let path = dir.join(name);
            let meta = fs::symlink_metadata(&path)?;
            if !meta.is_file() || (meta.len() == 0 && name != FILES[3]) {
                return Err(invalid(format!("нет данных {name}")));
            }
        }
    }
    Ok(())
}

pub fn prepare(
    dir: &Path,
    loader: &Path,
    kernel: &Path,
    pkg: &Path,
    cmdline: &str,
    font: &Path,
) -> io::Result<()> {
    if cmdline.len() > 4096 || cmdline.contains('\0') {
        return Err(invalid("параметры запуска не помещаются в CMDLINE.TXT"));
    }
    let leaf = dir
        .file_name()
        .ok_or_else(|| invalid("нужен каталог для ESP"))?;
    let parent = dir
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let dest = parent.join(leaf);
    let exists = match fs::symlink_metadata(&dest) {
        Ok(_) => {
            layout(&dest, false)?;
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    let tmp = parent.join(format!(".aid-esp-{}", std::process::id()));
    fs::create_dir(&tmp)?;
    let stage = tmp.join("new");
    let previous = tmp.join("previous");
    let result = (|| {
        crate::qemu::write_esp(&stage, loader, kernel, pkg, cmdline)?;
        fs::copy(font, stage.join(FILES[4]))?;
        layout(&stage, true)?;
        if exists {
            // До готовности всех файлов ничего в прежнем наборе не меняем.
            layout(&dest, false)?;
            fs::rename(&dest, &previous)?;
        }
        if let Err(e) = fs::rename(&stage, &dest) {
            if exists {
                fs::rename(&previous, &dest)?;
            }
            return Err(e);
        }
        if exists {
            layout(&previous, false)?;
            remove_layout(&previous)?;
        }
        Ok(())
    })();
    // Отказ отката оставляет previous целым. Произвольные каталоги
    // пользователя и неизвестные имена здесь не удаляются.
    if stage.is_dir() {
        let _ = remove_layout(&stage);
    }
    let _ = fs::remove_dir(&tmp);
    result
}

fn remove_layout(dir: &Path) -> io::Result<()> {
    for file in FILES {
        if let Err(e) = fs::remove_file(dir.join(file))
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(e);
        }
    }
    for name in DIRS.iter().rev() {
        if let Err(e) = fs::remove_dir(dir.join(name))
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(e);
        }
    }
    Ok(())
}

/// Входную копию нельзя брать из заменяемого при сборке каталога,
/// с устройства или по символьной ссылке. Гость видит только свой диск.
pub(crate) fn input_image(root: &Path, image: &Path) -> io::Result<PathBuf> {
    let metadata = fs::symlink_metadata(image)?;
    if !metadata.is_file() {
        return Err(invalid("ожидался обычный файл образа"));
    }
    // У второй жёсткой ссылки может быть имя заменяемого при сборке
    // файла. Канонизация пути такую связь не обнаруживает.
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&metadata) != 1 {
        return Err(invalid("нужна независимая копия образа без жёстких ссылок"));
    }
    let path = image.canonicalize()?;
    let target = root.join("target").canonicalize()?;
    for dir in ["aid", "aidctl", "kernel", "user", "debug", "release", "aarch64-unknown-uefi"] {
        let output = target.join(dir);
        if path.starts_with(output.canonicalize().unwrap_or(output)) {
            return Err(invalid("сохраните образ вне рабочих каталогов сборки и запуска"));
        }
    }
    Ok(path)
}

pub(crate) fn same(a: &Path, b: &Path) -> io::Result<u64> {
    let mut left = fs::File::open(a)?;
    let mut right = fs::File::open(b)?;
    let mut rest = left.metadata()?.len();
    let len = rest;
    if len != right.metadata()?.len() {
        return Err(invalid("разные длины файлов"));
    }
    let mut x = [0; 8192];
    let mut y = [0; 8192];
    while rest != 0 {
        let n = rest.min(x.len() as u64) as usize;
        left.read_exact(&mut x[..n])?;
        right.read_exact(&mut y[..n])?;
        if let Some(i) = x[..n].iter().zip(&y[..n]).position(|(a, b)| a != b) {
            return Err(invalid(format!(
                "различие по смещению {:#x}",
                len - rest + i as u64
            )));
        }
        rest -= n as u64;
    }
    if left.read(&mut x[..1])? != 0 || right.read(&mut y[..1])? != 0 {
        return Err(invalid("размер файла изменился во время сравнения"));
    }
    Ok(len)
}

pub fn compare(left: &Path, right: &Path) -> Report {
    let mut r = Report::new("compare-esp");
    let verify = || -> io::Result<()> {
        layout(left, true)?;
        layout(right, true)?;
        if left.canonicalize()? == right.canonicalize()? {
            return Err(invalid("выбран один и тот же каталог"));
        }
        Ok(())
    };
    if let Err(e) = verify() {
        r.error("AID-BLD-0008", e.to_string());
        return r;
    }
    let mut sizes = Json::obj();
    for file in FILES {
        match same(&left.join(file), &right.join(file)) {
            Ok(n) => {
                r.ok(file, format!("совпадают все {n} байт"));
                sizes.set(file, n);
            }
            Err(e) => {
                r.error("AID-BLD-0008", format!("{file} — {e}"));
            }
        }
    }
    r.data = sizes;
    r
}

pub fn image(dir: &Path, out: &Path) -> Report {
    let mut r = Report::new("image");
    match layout(dir, true).and_then(|_| disk::build(dir, out)) {
        Ok(bytes) => {
            r.ok(
                "FAT32",
                format!(
                    "{} — {bytes} байт, все файлы проверены после повторного монтирования",
                    out.display()
                ),
            );
            r.data = Json::obj()
                .with("image", out.display().to_string())
                .with("bytes", bytes)
                .with("files", FILES.len());
        }
        Err(e) => {
            r.error("AID-BLD-0009", format!("{} — {e}", out.display()));
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    fn trial(name: &str, f: impl FnOnce(&Path)) {
        let p = std::env::temp_dir().join(format!(
            "aid-esp-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&p).unwrap();
        f(&p);
        fs::remove_dir_all(p).unwrap();
    }
    fn sample(dir: &Path, cmd: &str) -> io::Result<()> {
        let src = dir.parent().unwrap().join("sample.bin");
        fs::write(&src, vec![0x5a; 65537])?;
        prepare(dir, &src, &src, &src, cmd, &src)
    }
    #[test]
    fn exact_contents_and_protected_diagnostics() {
        trial("compare", |root| {
            let (a, b) = (root.join("A"), root.join("копия B"));
            sample(&a, "abc").unwrap();
            sample(&b, "abc").unwrap();
            assert!(compare(&a, &b).findings.is_empty());
            assert!(!compare(&a, &a).findings.is_empty());
            sample(&b, "abd").unwrap();
            assert_eq!(compare(&a, &b).findings.len(), 1);
            let stop = b.join("AID/STOP.TXT");
            fs::write(&stop, b"stop").unwrap();
            assert!(sample(&b, "new").is_err());
            assert_eq!(fs::read(stop).unwrap(), b"stop");
            assert_eq!(fs::read(b.join(FILES[3])).unwrap(), b"abd");
            assert!(sample(&a, &"x".repeat(4097)).is_err());
            assert_eq!(fs::read(a.join(FILES[3])).unwrap(), b"abc");
        });
    }
    #[test]
    fn reports_follow_guest_file_lengths_and_leave_other_files_alone() {
        trial("reboot", |root| {
            let esp = root.join("esp");
            sample(&esp, "aid.log=esp").unwrap();
            let image = log_disk(&esp);
            disk::build(&esp, &image).unwrap();
            disk::write_test_reports(&image);
            collect_reports(&esp).unwrap();
            let log = esp.join("AID/LOG.TXT");
            assert_eq!(fs::read(&log).unwrap(), b"second");
            assert!(!esp.join("AID/EXTRA.TXT").exists());
            fs::write(&log, b"saved").unwrap();
            assert!(collect_reports(&esp).is_err());
            assert_eq!(fs::read(&log).unwrap(), b"saved");
            fs::remove_file(log).unwrap();
            fs::OpenOptions::new().write(true).open(image).unwrap().set_len(512).unwrap();
            assert!(collect_reports(&esp).is_err());
        });
    }

    #[test]
    fn verification_never_uses_an_input_from_the_guest_directory() {
        trial("image-check", |root| {
            let esp = root.join("target/aidctl/esp");
            fs::create_dir_all(&esp).unwrap();
            let image = root.join("board.img");
            let working = log_disk(&esp);
            fs::write(&image, b"board").unwrap();
            fs::copy(&image, &working).unwrap();
            assert!(input_image(root, &esp).is_err());
            assert!(input_image(root, &working).is_err());
            assert_eq!(same(&input_image(root, &image).unwrap(), &working).unwrap(), 5);
            #[cfg(unix)]
            {
                let alias = root.join("alias.img");
                std::os::unix::fs::symlink(&image, &alias).unwrap();
                assert!(input_image(root, &alias).is_err());
                fs::remove_file(&alias).unwrap();
                fs::hard_link(&working, &alias).unwrap();
                assert!(input_image(root, &alias).is_err());
            }
            fs::write(&working, b"boarD").unwrap();
            assert!(same(&image, &working).is_err());
            assert_eq!(fs::read(image).unwrap(), b"board");
        });
    }

    #[test]
    fn raw_image_never_overwrites_an_existing_file() {
        trial("image", |root| {
            let src = root.join("boot");
            sample(&src, "").unwrap();
            let out = root.join("boot.img");
            fs::write(&out, b"unchanged").unwrap();
            assert!(disk::build(&src, &out).is_err());
            assert_eq!(fs::read(&out).unwrap(), b"unchanged");
            let fresh = root.join("new.img");
            let bytes = disk::build(&src, &fresh).unwrap();
            assert_eq!(fs::metadata(fresh).unwrap().len(), bytes);
        });
    }
}
