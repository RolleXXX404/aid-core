// SPDX-License-Identifier: Apache-2.0
//! Обычный файл с MBR и чистым разделом FAT32. Каталоги и цепочки
//! всех пяти файлов создаёт тот же код, что работает в EL0.
use super::{FILES, invalid};
use aid_abi::file::{self, Kind, Status};
use aid_storage::{
    fat::{
        Disk, Fat, SECTOR,
        volume::{Access, Format, Mounted, Workspace},
    },
    fs::Volume,
};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

const START: u32 = 2048;
const SECTORS: u32 = 160 * 2048;
const TOTAL: u64 = (START as u64 + SECTORS as u64) * SECTOR as u64;
const RESERVED: u32 = 32;
const FAT: u32 = 640;
const DATA: u32 = RESERVED + 2 * FAT;
const CLUSTER: u32 = 4;
const COUNT: u32 = (SECTORS - DATA) / CLUSTER;
const _: () = assert!(
    COUNT >= 65_525
        && (COUNT + 2) * 4 <= FAT * SECTOR as u32
        && (SECTORS - DATA).is_multiple_of(CLUSTER)
);

type Sector = [u8; SECTOR];
struct Partition<'a>(&'a mut File);
impl Partition<'_> {
    fn position(&mut self, sector: u64) -> Result<(), Status> {
        if sector >= self.sectors() {
            return Err(Status::Io);
        }
        self.0
            .seek(SeekFrom::Start((u64::from(START) + sector) * SECTOR as u64))
            .map_err(|_| Status::Io)?;
        Ok(())
    }
}
impl Disk for Partition<'_> {
    fn sectors(&self) -> u64 {
        u64::from(SECTORS)
    }
    fn read_sector(&mut self, sector: u64, b: &mut Sector) -> Result<(), Status> {
        self.position(sector)?;
        self.0.read_exact(b).map_err(|_| Status::Io)
    }
    fn write_sector(&mut self, sector: u64, b: &Sector) -> Result<(), Status> {
        self.position(sector)?;
        self.0.write_all(b).map_err(|_| Status::Io)
    }
    fn flush(&mut self) -> Result<(), Status> {
        self.0.sync_data().map_err(|_| Status::Io)
    }
}

fn word(b: &mut Sector, at: usize, n: u32) {
    b[at..at + 4].copy_from_slice(&n.to_le_bytes());
}
fn chs(lba: u32) -> [u8; 3] {
    let cyl = lba / (255 * 63);
    [
        (lba / 63 % 255) as u8,
        ((lba % 63 + 1) | ((cyl >> 2) & 0xc0)) as u8,
        cyl as u8,
    ]
}
fn mbr() -> Sector {
    let mut b = [0; SECTOR];
    b[440..444].copy_from_slice(b"AID1");
    b[446] = 0x80;
    b[447..450].copy_from_slice(&chs(START));
    b[450] = 0x0c;
    b[451..454].copy_from_slice(&chs(START + SECTORS - 1));
    word(&mut b, 454, START);
    word(&mut b, 458, SECTORS);
    b[510..].copy_from_slice(&[0x55, 0xaa]);
    b
}
fn format(part: &mut Partition<'_>) -> Result<(), Status> {
    let mut boot = [0; SECTOR];
    boot[..11].copy_from_slice(b"\xeb\x58\x90MSWIN4.1");
    boot[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    boot[13] = CLUSTER as u8;
    boot[14..16].copy_from_slice(&(RESERVED as u16).to_le_bytes());
    boot[16] = 2;
    boot[21] = 0xf8;
    boot[24] = 63;
    boot[26] = 255;
    word(&mut boot, 28, START);
    word(&mut boot, 32, SECTORS);
    word(&mut boot, 36, FAT);
    word(&mut boot, 44, 2);
    boot[48] = 1;
    boot[50] = 6;
    boot[64] = 0x80;
    boot[66] = 0x29;
    word(&mut boot, 67, 0x4149_4431);
    boot[71..82].copy_from_slice(b"AIDBOOT    ");
    boot[82..90].copy_from_slice(b"FAT32   ");
    boot[510..].copy_from_slice(&[0x55, 0xaa]);
    let mut fsinfo = [0; SECTOR];
    word(&mut fsinfo, 0, 0x4161_5252);
    word(&mut fsinfo, 484, 0x6141_7272);
    word(&mut fsinfo, 488, COUNT - 1);
    word(&mut fsinfo, 492, 3);
    word(&mut fsinfo, 508, 0xaa55_0000);
    for copy in [0, 6] {
        part.write_sector(copy, &boot)?;
        part.write_sector(copy + 1, &fsinfo)?;
    }
    let mut fat = [0; SECTOR];
    word(&mut fat, 0, 0x0fff_fff8);
    word(&mut fat, 4, 0x0fff_ffff);
    word(&mut fat, 8, 0x0fff_ffff);
    for base in [RESERVED, RESERVED + FAT] {
        part.write_sector(base.into(), &fat)?;
    }
    let mut root = [0; SECTOR];
    root[..11].copy_from_slice(&boot[71..82]);
    root[11] = 8;
    part.write_sector(DATA.into(), &root)?;
    part.flush()
}
fn fs_error(e: Status) -> io::Error {
    invalid(format!("ошибка FAT32 ({e:?})"))
}

fn payload(dir: &Path, f: &mut File) -> io::Result<()> {
    let mut w = Workspace::EMPTY;
    let mut data = vec![0; file::WINDOW];
    {
        let mut v = Mounted::mount(Partition(f), Format::Fat32, Access::ReadWrite, &mut w)
            .map_err(fs_error)?;
        let efi = v
            .create(file::ROOT, "EFI", Kind::Directory)
            .map_err(fs_error)?;
        let boot = v.create(efi, "BOOT", Kind::Directory).map_err(fs_error)?;
        let aid = v
            .create(file::ROOT, "AID", Kind::Directory)
            .map_err(fs_error)?;
        for name in FILES {
            let parent = if name.starts_with("EFI/") { boot } else { aid };
            let mut input = File::open(dir.join(name))?;
            let id = v
                .create(parent, name.rsplit('/').next().unwrap(), Kind::File)
                .map_err(fs_error)?;
            let len = input.metadata()?.len();
            if len > u64::from(SECTORS) * SECTOR as u64 {
                return Err(invalid(format!("{name} не помещается на том")));
            }
            let mut at = 0;
            while at < len {
                let n = (len - at).min(data.len() as u64) as usize;
                input.read_exact(&mut data[..n])?;
                v.write(id, at, &data[..n]).map_err(fs_error)?;
                at += n as u64;
            }
        }
        v.sync(file::ROOT).map_err(fs_error)?;
    }
    let mut v =
        Mounted::mount(Partition(f), Format::Fat32, Access::ReadOnly, &mut w).map_err(fs_error)?;
    let mut expected = vec![0; file::WINDOW - 1];
    for name in FILES {
        let mut id = file::ROOT;
        for comp in name.split('/') {
            id = v.lookup(id, comp).map_err(fs_error)?;
        }
        let mut input = File::open(dir.join(name))?;
        let size = input.metadata()?.len();
        let info = v.info(id).map_err(fs_error)?;
        if info.kind != Kind::File || info.size != size {
            return Err(invalid(format!("не совпал размер {name}")));
        }
        let mut at = 0;
        while at < size {
            let n = (size - at).min(expected.len() as u64) as usize;
            input.read_exact(&mut expected[..n])?;
            if v.read(id, at, &mut data[..n]).map_err(fs_error)? != n || expected[..n] != data[..n]
            {
                return Err(invalid(format!("различие в {name} с байта {at}")));
            }
            at += n as u64;
        }
    }
    Ok(())
}

pub(super) fn build(dir: &Path, out: &Path) -> io::Result<u64> {
    // create_new не открывает для записи существующий диск или файл.
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(out)?;
    let result = (|| {
        f.set_len(TOTAL)?;
        format(&mut Partition(&mut f)).map_err(fs_error)?;
        std::thread::scope(|s| {
            std::thread::Builder::new()
                .stack_size(32 << 20)
                .spawn_scoped(s, || payload(dir, &mut f))?
                .join()
                .map_err(|_| invalid("поток сборки FAT32 завершился аварийно"))?
        })?;
        // Таблица разделов с сигнатурой появляется только после проверки файлов.
        f.seek(SeekFrom::Start(0))?;
        f.write_all(&mbr())?;
        f.sync_all()?;
        Ok(TOTAL)
    })();
    drop(f);
    if result.is_err() {
        let _ = std::fs::remove_file(out);
    }
    result
}

/// Отчёты загружаются только после завершения QEMU. Имена на хосте
/// задаёт этот список. Ни один путь не берётся с гостевого диска.
pub(crate) fn collect_reports(esp: &Path) -> io::Result<()> {
    let mut f = File::open(super::log_disk(esp))?;
    let mut sector = [0; SECTOR];
    f.read_exact(&mut sector)?;
    if f.metadata()?.len() != TOTAL || sector != mbr() {
        return Err(invalid("изменились длина образа или таблица разделов ESP"));
    }
    let mut vol = Fat::mount(Partition(&mut f)).map_err(fs_error)?;
    let aid = vol.lookup(file::ROOT, "AID").map_err(fs_error)?;
    let reports = [
        "LOG.TXT", "STOP.TXT", "PENDING.TXT", "MEMMAP.TXT", "MEMMAP2.TXT",
        "BOARD.DTB", "ACPI.BIN", "PLATFORM.BIN",
    ];
    for name in reports.into_iter().chain(crate::run::RAMTEST_FILES) {
        let id = match vol.lookup(aid, name) {
            Ok(id) => id,
            Err(Status::Missing) => continue,
            Err(e) => return Err(fs_error(e)),
        };
        let info = vol.info(id).map_err(fs_error)?;
        let limit = if name == "ACPI.BIN" { 64 << 20 } else { 4 << 20 };
        if info.kind != Kind::File || info.size == 0 || info.size > limit {
            return Err(invalid(format!("тип или длина файла AID/{name}")));
        }
        let mut data = vec![0; info.size as usize];
        if vol.read(id, 0, &mut data).map_err(fs_error)? != data.len() {
            return Err(invalid(format!("неполный файл AID/{name}")));
        }
        File::create_new(esp.join("AID").join(name))?.write_all(&data)?;
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn write_test_reports(image: &Path) {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(32 << 20)
            .spawn_scoped(s, || {
                let mut f = OpenOptions::new().read(true).write(true).open(image).unwrap();
                let mut w = Workspace::EMPTY;
                let mut v = Mounted::mount(
                    Partition(&mut f),
                    Format::Fat32,
                    Access::ReadWrite,
                    &mut w,
                )
                .unwrap();
                let aid = v.lookup(file::ROOT, "AID").unwrap();
                let id = v.create(aid, "LOG.TXT", Kind::File).unwrap();
                v.write(id, 0, &[b'x'; 4111]).unwrap();
                v.resize(id, 0).unwrap();
                v.write(id, 0, b"second").unwrap();
                let extra = v.create(aid, "EXTRA.TXT", Kind::File).unwrap();
                v.write(extra, 0, b"guest").unwrap();
                v.sync(file::ROOT).unwrap();
            })
            .unwrap()
            .join()
            .unwrap();
    });
}
