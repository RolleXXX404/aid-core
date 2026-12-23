// SPDX-License-Identifier: Apache-2.0
//! Внешняя проверка совместимости. Включается AID_MEDIA_CHECK=1.
//! Использует только свежие обычные файлы в отдельном каталоге теста.
use aid_abi::file::{self, Kind, Status};
use aid_storage::{
    fat::{
        Disk, SECTOR,
        volume::{Access, Format, Mounted, Workspace},
    },
    fs::{Result, Volume},
};
use std::io::{Read, Seek, SeekFrom, Write};
use std::{fs, path::Path, process::Command};

struct Image(fs::File, u64);

impl Image {
    fn new(path: &Path) -> Self {
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        let size = f.metadata().unwrap().len() / 512;
        Self(f, size)
    }
}
impl Disk for Image {
    fn sectors(&self) -> u64 {
        self.1
    }
    fn read_sector(&mut self, sector: u64, out: &mut [u8; SECTOR]) -> Result<()> {
        assert!(sector < self.1);
        self.0.seek(SeekFrom::Start(sector * 512)).unwrap();
        self.0.read_exact(out).unwrap();
        Ok(())
    }
    fn write_sector(&mut self, sector: u64, data: &[u8; SECTOR]) -> Result<()> {
        assert!(sector < self.1);
        self.0.seek(SeekFrom::Start(sector * 512)).unwrap();
        self.0.write_all(data).unwrap();
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        self.0.sync_data().unwrap();
        Ok(())
    }
}

fn cmd(binary: &str, options: &[&str], path: &Path) {
    let out = Command::new(binary)
        .args(options)
        .arg(path)
        .output()
        .unwrap();
    println!(
        "{binary} {options:?} {}\n{}{}",
        path.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success());
}

const LARGE_FILES: [(&str, usize); 2] = [
    ("SYSTEM.IMG", 20 * file::WINDOW + 113),
    ("BOOT.PKG", 7 * file::WINDOW + 8001),
];

// Границы окна записи и чтения различаются. Соседние порции двух
// файлов чередуются, чтобы при росте появились разрывы в цепочках.
fn multi_window_files(v: &mut Mounted<'_, Image>, root: u64) {
    let ids = LARGE_FILES.map(|(name, size)| (v.create(root, name, Kind::File).unwrap(), size));
    let longest = ids.iter().map(|&(_, size)| size).max().unwrap();
    for start in (0..longest).step_by(file::WINDOW) {
        for (index, &(id, size)) in ids.iter().enumerate() {
            let len = size.saturating_sub(start).min(file::WINDOW);
            if len == 0 {
                continue;
            }
            let data: Vec<_> = (start..start + len).map(|p| sample(index, p)).collect();
            v.write(id, start as u64, &data).unwrap();
        }
    }
}

fn sample(index: usize, at: usize) -> u8 {
    ((at + (at / file::WINDOW) * 11 + index * 127) % 251) as u8
}

fn verify_multi_window_files(v: &mut Mounted<'_, Image>, root: u64) {
    let mut buffer = vec![0; file::WINDOW - 3];
    for (index, (name, size)) in LARGE_FILES.into_iter().enumerate() {
        let id = v.lookup(root, &name.to_ascii_lowercase()).unwrap();
        assert_eq!(v.info(id).unwrap().size, size as u64);
        let mut at = 0;
        while at < size {
            let count = v.read(id, at as u64, &mut buffer).unwrap();
            assert_eq!(count, (size - at).min(buffer.len()));
            for (i, &byte) in buffer[..count].iter().enumerate() {
                assert_eq!(byte, sample(index, at + i), "{name} @ {}", at + i);
            }
            at += count;
        }
        assert_eq!(v.read(id, at as u64, &mut buffer), Ok(0));
    }
}

fn roundtrip(path: &Path, format: Format, sector: &str, w: &mut Workspace) {
    // Оставляем FAT32 не менее 65 525 кластеров и при больших секторах.
    let len = if format == Format::Fat32 {
        (80 * 1024 * sector.parse::<u64>().unwrap()).max(64 << 20)
    } else {
        64u64 << 20
    };
    fs::File::create_new(path).unwrap().set_len(len).unwrap();
    let checker = match format {
        Format::Fat32 => {
            cmd(
                "mkfs.fat",
                &["-F", "32", "-s", "1", "-S", sector, "-n", "AIDTEST"],
                path,
            );
            "fsck.fat"
        }
        Format::ExFat => {
            cmd(
                "mkfs.exfat",
                &["-c", "4096", "-s", sector, "-L", "AIDTEST"],
                path,
            );
            "fsck.exfat"
        }
    };
    cmd(checker, &["-n"], path);
    let name = "Отчёт-📂-поездка на плату.bin";
    let moved = "другое имя длиннее прежнего — AID Core 32 📼.bin";
    let source: Vec<u8> = (0..file::WINDOW).map(|i| (i % 251 + 1) as u8).collect();
    {
        let mut v = Mounted::mount(Image::new(path), format, Access::ReadWrite, w).unwrap();
        let d = v.create(file::ROOT, "Журнал", Kind::Directory).unwrap();
        let a = v.create(d, name, Kind::File).unwrap();
        v.write(a, 0, b"start").unwrap();
        let b = v.create(d, "BLOCK.BIN", Kind::File).unwrap();
        v.write(b, 1, b"fragment").unwrap();
        v.write(a, 517, &source).unwrap();
        assert_eq!(v.remove(file::ROOT, "Журнал"), Err(Status::NotEmpty));
        v.rename(d, name, moved).unwrap();
        assert_eq!(v.lookup(d, moved), Ok(a));
        v.resize(a, 73023).unwrap();
        v.write(a, 73022, b"y").unwrap();
        for i in 0..68 {
            v.create(d, &format!("item-{i:03}-un autre nom"), Kind::File)
                .unwrap();
        }
        if sector == "512" {
            multi_window_files(&mut v, file::ROOT);
        }
        v.sync(a).unwrap();
    }
    cmd(checker, &["-n"], path);
    {
        let mut v = Mounted::mount(Image::new(path), format, Access::ReadWrite, w).unwrap();
        let d = v.lookup(file::ROOT, "Журнал").unwrap();
        let a = v.lookup(d, moved).unwrap();
        assert_eq!(v.lookup(d, name), Err(Status::Missing));
        let mut data = vec![0xcc; 80000];
        assert_eq!(v.read(a, 0, &mut data), Ok(73023));
        assert_eq!(&data[..5], b"start");
        assert!(data[5..517].iter().all(|&b| b == 0));
        assert_eq!(&data[517..517 + source.len()], &source);
        assert!(data[517 + source.len()..73022].iter().all(|&b| b == 0));
        assert_eq!(data[73022], b'y');
        let b = v.lookup(d, "block.bin").unwrap();
        assert_eq!(v.read(b, 0, &mut data), Ok(9));
        assert_eq!(&data[..9], b"\0fragment");
        v.resize(a, 2).unwrap();
        v.resize(a, 3000).unwrap();
        assert_eq!(v.read(a, 0, &mut data), Ok(3000));
        assert_eq!(&data[..2], b"st");
        assert!(data[2..3000].iter().all(|&b| b == 0));
        v.remove(d, "block.bin").unwrap();
        for i in 0..68 {
            v.remove(d, &format!("item-{i:03}-un autre nom")).unwrap();
        }
        v.sync(file::ROOT).unwrap();
    }
    cmd(checker, &["-n"], path);
    {
        let mut v = Mounted::mount(Image::new(path), format, Access::ReadOnly, w).unwrap();
        let d = v.lookup(file::ROOT, "Журнал").unwrap();
        let a = v.lookup(d, moved).unwrap();
        if sector == "512" {
            verify_multi_window_files(&mut v, file::ROOT);
        }
        assert_eq!(v.write(a, 10, b"bad"), Err(Status::Denied));
        assert_eq!(v.info(a).unwrap().size, 3000);
    }
    fs::remove_file(path).unwrap();
}

#[test]
fn independent_formatters_and_checkers() {
    if std::env::var("AID_MEDIA_CHECK").as_deref() != Ok("1") {
        return;
    }
    std::thread::Builder::new()
        .stack_size(32 << 20)
        .spawn(|| {
            let dir = std::env::temp_dir().join(format!("aid-volume-test-{}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            let mut w = Workspace::EMPTY;
            for format in [Format::Fat32, Format::ExFat] {
                for sector in ["512", "1024", "2048", "4096"] {
                    roundtrip(
                        &dir.join(format!("{format:?}-{sector}.img")),
                        format,
                        sector,
                        &mut w,
                    );
                }
            }
            fs::remove_dir(dir).unwrap();
        })
        .unwrap()
        .join()
        .unwrap();
}
