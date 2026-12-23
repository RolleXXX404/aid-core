// SPDX-License-Identifier: Apache-2.0
use super::*;
use file::ROOT;
use std::{collections::BTreeMap, vec::Vec};

#[derive(Clone, Default)]
struct Image {
    blocks: BTreeMap<u64, Sector>,
    len: u64,
    writes: usize,
    fail: usize,
    persistent: bool,
    bad_read: Option<u64>,
}

impl Image {
    fn at(&mut self, sector: u64) -> &mut Sector {
        self.blocks.entry(sector).or_insert([0; SECTOR])
    }
    fn commit(&mut self) -> Result<()> {
        self.writes += 1;
        if self.fail != 0
            && (self.writes == self.fail || (self.persistent && self.writes > self.fail))
        {
            return Err(Status::Io);
        }
        Ok(())
    }
}
impl Disk for Image {
    fn sectors(&self) -> u64 {
        self.len
    }
    fn read_sector(&mut self, sector: u64, out: &mut Sector) -> Result<()> {
        assert!(sector < self.len);
        if self.bad_read == Some(sector) {
            return Err(Status::Io);
        }
        *out = self.blocks.get(&sector).copied().unwrap_or([0; SECTOR]);
        Ok(())
    }
    fn write_sector(&mut self, sector: u64, data: &Sector) -> Result<()> {
        assert!(sector < self.len);
        // Ошибка может прийти уже после записи сектора.
        *self.at(sector) = *data;
        self.commit()
    }
    fn flush(&mut self) -> Result<()> {
        self.commit()
    }
}

const START: u64 = 32 + 2 * 512;
const FCOUNT: u32 = 65_530;
fn fat() -> Image {
    let mut image = Image {
        len: START + u64::from(FCOUNT),
        ..Image::default()
    };
    let b = image.at(0);
    half(b, 11, 512);
    b[13] = 1;
    half(b, 14, 32);
    b[16] = 2;
    b[21] = 0xf8;
    put(b, 32, START as u32 + FCOUNT);
    put(b, 36, 512);
    put(b, 44, 2);
    half(b, 48, 1);
    half(b, 50, 6);
    half(b, 510, 0xaa55);
    *image.at(6) = *image.at(0);
    let fs = image.at(1);
    for (offset, number) in [
        (0, 0x4161_5252),
        (484, 0x6141_7272),
        (488, FCOUNT - 1),
        (492, 3),
        (508, 0xaa55_0000),
    ] {
        put(fs, offset, number);
    }
    *image.at(7) = *image.at(1);
    for (at, bits) in [(32, 0xa000_0000), (544, 0xc000_0000)] {
        let f = image.at(at);
        for (i, n) in [0x0fff_fff8, 0x0fff_ffff, 0x0fff_ffff, 0]
            .into_iter()
            .enumerate()
        {
            put(f, i * 4, n | bits);
        }
    }
    image
}

fn checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |s, b| s.rotate_right(1).wrapping_add(u32::from(*b)))
}

fn fix_boot(img: &mut Image) {
    for start in [0, 12] {
        let mut sum = 0u32;
        for i in 0..11 {
            for (p, &v) in img.at(start + i).iter().enumerate() {
                if i != 0 || !matches!(p, 106 | 107 | 112) {
                    sum = sum.rotate_right(1).wrapping_add(u32::from(v));
                }
            }
        }
        for i in (0..512).step_by(4) {
            put(img.at(start + 11), i, sum);
        }
    }
}
fn exfat() -> Image {
    let mut image = Image {
        len: 4096,
        ..Image::default()
    };
    for base in [0, 12] {
        let b = image.at(base);
        b[..11].copy_from_slice(b"\xeb\x76\x90EXFAT   ");
        put64(b, 72, 4096);
        for (off, v) in [(80, 24), (84, 32), (88, 64), (92, 2016), (96, 2)] {
            put(b, off, v);
        }
        half(b, 104, 0x0100);
        b[108..112].copy_from_slice(&[9, 1, 1, 0x80]);
        half(b, 510, 0xaa55);
        for i in 1..=8 {
            put(image.at(base + i), 508, 0xaa55_0000);
        }
    }
    fix_boot(&mut image);
    let table = image.at(24);
    put(table, 0, 0xffff_fff8);
    for i in 1..=4 {
        put(table, i * 4, u32::MAX);
    }
    let upper = image.at(68);
    for (i, n) in [0xffff, 97]
        .into_iter()
        .chain(65..91u16)
        .chain([0xffff, 65413])
        .enumerate()
    {
        half(upper, 2 * i, n);
    }
    let sum = checksum(&upper[..60]);
    let root = image.at(64);
    root[0] = 0x81;
    put(root, 20, 3);
    put(root, 24, 252);
    root[32] = 0x82;
    put(root, 36, sum);
    put(root, 52, 4);
    put(root, 56, 60);
    image.at(66)[0] = 7;
    image
}

const BOTH: [Format; 2] = [Format::Fat32, Format::ExFat];
fn blank(f: Format) -> Image {
    if f == Format::Fat32 { fat() } else { exfat() }
}
fn run(check: impl FnOnce(&mut Workspace) + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(32 << 20)
        .spawn(|| {
            let mut w = Workspace::EMPTY;
            check(&mut w)
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn rename_reuses_no_badges_and_never_escapes_parent() {
    run(|w| {
        for format in BOTH {
            let mut v = Mounted::mount(blank(format), format, Access::ReadWrite, w).unwrap();
            let init = v.free;
            let dir = v.create(ROOT, "папка", Kind::Directory).unwrap();
            assert_eq!(v.create(dir, "bad:name", Kind::File), Err(Status::Invalid));
            let short = "A.TXT";
            let a = v.create(dir, short, Kind::File).unwrap();
            v.retain(a).unwrap();
            v.write(a, 777, b"content").unwrap();
            let long = "a".repeat(252) + ".aa";
            v.rename(dir, short, &long).unwrap();
            assert_eq!(v.lookup(dir, &long), Ok(a));
            assert_eq!(
                v.create(dir, &long.to_uppercase(), Kind::File),
                Err(Status::Exists)
            );
            assert_eq!(v.remove(ROOT, "папка"), Err(Status::NotEmpty));
            assert_eq!(v.remove(dir, &long), Err(Status::Busy));
            let mut b = [0xcc; 128];
            assert_eq!(v.read(a, 773, &mut b), Ok(11));
            assert_eq!(&b[..11], b"\0\0\0\0content");
            v.release(a);
            assert_eq!(v.remove(dir, &long), Ok(a));
            let new = v.create(dir, &long, Kind::File).unwrap();
            assert_ne!(a, new);
            assert_eq!(v.info(a), Err(Status::Missing));
            assert_eq!(v.remove(dir, &long), Ok(new));
            assert_eq!(v.remove(ROOT, "папка"), Ok(dir));
            assert_eq!(v.free, init);
            assert!(v.enumerate(ROOT, 0, &mut b).unwrap().is_none());
            let img = v.into_disk();
            let mut ro = Mounted::mount(img, format, Access::ReadOnly, w).unwrap();
            assert_eq!(ro.create(ROOT, "file", Kind::File), Err(Status::Denied));
            assert_eq!(ro.sync(ROOT), Err(Status::Denied));
        }
    });
}

#[test]
fn mirrored_fat_preserves_high_bits_fsinfo_and_does_not_modify_inactive_copy() {
    run(|w| {
        let mut v = Mounted::mount(fat(), Format::Fat32, Access::ReadWrite, w).unwrap();
        let f = v.create(ROOT, "data.txt", Kind::File).unwrap();
        v.write(f, 0, &[7; 700]).unwrap();
        let mut img = v.into_disk();
        assert_eq!(dword(img.at(32), 12), 0xa000_0004);
        assert_eq!(dword(img.at(544), 12), 0xc000_0004);
        assert_eq!(dword(img.at(1), 488), FCOUNT - 3);
        let primary = *img.at(1);
        assert_eq!(primary, *img.at(7));
        for at in [0, 6] {
            half(img.at(at), 40, 0x81);
        }
        let keep = *img.at(32);
        let mut v = Mounted::mount(img, Format::Fat32, Access::ReadWrite, w).unwrap();
        let f = v.lookup(ROOT, "Data.Txt").unwrap();
        v.resize(f, 0).unwrap();
        let mut img = v.into_disk();
        assert_eq!(dword(img.at(544), 12), 0xc000_0000);
        assert_eq!(*img.at(32), keep);
    })
}

#[test]
fn exfat_converts_contiguous_stream_and_zeroes_invalid_bytes() {
    run(|w| {
        let mut v = Mounted::mount(exfat(), Format::ExFat, Access::ReadWrite, w).unwrap();
        let first = v.create(ROOT, "One", Kind::File).unwrap();
        v.write(first, 0, &[0x5a; 820]).unwrap();
        assert!(v.node(first).unwrap().1.flat);
        let barrier = v.create(ROOT, "BLOCK", Kind::File).unwrap();
        v.write(barrier, 0, b"keep").unwrap();
        v.resize(first, 4097).unwrap();
        let (_, n) = v.node(first).unwrap();
        assert!(!n.flat);
        // Ограничить ValidDataLength, оставив в кластере старое содержимое.
        let mut image = v.into_disk();
        let row = (n.pos + 1) as usize * 32;
        put64(image.at(64), row + 8, 3);
        fix_set(&mut image, 64, n.pos as usize);
        let mut v = Mounted::mount(image, Format::ExFat, Access::ReadWrite, w).unwrap();
        let one = v.lookup(ROOT, "ONE").unwrap();
        let mut b = [0xff; 900];
        assert_eq!(v.read(one, 0, &mut b), Ok(b.len()));
        assert!(b[3..].iter().all(|&c| c == 0));
        v.write(one, 800, b"y").unwrap();
        v.read(one, 0, &mut b).unwrap();
        assert_eq!(&b[..3], &[0x5a; 3]);
        assert!(b[3..800].iter().all(|&c| c == 0));
        assert_eq!(b[800], b'y');
        let block = v.lookup(ROOT, "block").unwrap();
        assert_eq!(v.read(block, 0, &mut b), Ok(4));
        assert_eq!(&b[..4], b"keep");
        assert_eq!(v.write(one, u64::MAX, b"overflow"), Err(Status::Range));
    })
}

// Считаем контрольную сумму по байтам диска независимо от records::Group.
fn fix_set(img: &mut Image, first: u64, pos: usize) {
    let rows = usize::from(img.at(first)[pos * 32 + 1]) + 1;
    let mut sum = 0u16;
    for i in 0..rows * 32 {
        if matches!(i, 2 | 3) {
            continue;
        }
        let byte = img.at(first + (pos * 32 + i) as u64 / SECTOR as u64)[(pos * 32 + i) % SECTOR];
        sum = sum.rotate_right(1).wrapping_add(u16::from(byte));
    }
    half(img.at(first), pos * 32 + 2, sum);
}

#[derive(Clone, Copy, Debug)]
enum Change {
    Create,
    Mkdir,
    Rename,
    Grow,
    Overwrite,
    Truncate,
    Delete,
}
const CHANGES: [Change; 7] = [
    Change::Create,
    Change::Mkdir,
    Change::Rename,
    Change::Grow,
    Change::Overwrite,
    Change::Truncate,
    Change::Delete,
];

fn populated(format: Format, w: &mut Workspace) -> Image {
    let mut v = Mounted::mount(blank(format), format, Access::ReadWrite, w).unwrap();
    let dir = v.create(ROOT, "directory", Kind::Directory).unwrap();
    let a = v.create(dir, "a.bin", Kind::File).unwrap();
    v.write(a, 0, &[0x31; 1537]).unwrap();
    let b = v.create(dir, "b.bin", Kind::File).unwrap();
    v.write(b, 0, &[0x72; 79]).unwrap();
    for i in 0..20 {
        v.create(dir, &format!("row-{i:02}"), Kind::File).unwrap();
    }
    let mut image = v.into_disk();
    image.writes = 0;
    image
}
fn change(v: &mut Mounted<'_, Image>, c: Change) -> Result<()> {
    let dir = v.lookup(ROOT, "directory")?;
    let a = v.lookup(dir, "a.bin")?;
    match c {
        Change::Create => v
            .create(
                dir,
                "A long new object with a different spelling",
                Kind::File,
            )
            .map(|_| ()),
        Change::Mkdir => v
            .create(dir, "a new directory with dot entries", Kind::Directory)
            .map(|_| ()),
        Change::Rename => v.rename(
            dir,
            "a.bin",
            "a much longer renamed object with UTF-16 📂 data",
        ),
        Change::Grow => v.write(a, 2031, &[0xc4; 2059]),
        Change::Overwrite => v.write(a, 37, &[0x19; 1100]),
        Change::Truncate => v.resize(a, 713),
        Change::Delete => v.remove(dir, "a.bin").map(|_| ()),
    }
}

fn snapshot(v: &mut Mounted<'_, Image>) -> Vec<(String, Kind, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pending = vec![(ROOT, String::new())];
    while let Some((id, path)) = pending.pop() {
        let mut cursor = 0;
        let mut name = [0; file::NAME];
        while let Some(e) = v.enumerate(id, cursor, &mut name).unwrap() {
            cursor = e.cursor;
            let name = std::str::from_utf8(&name[..e.len]).unwrap();
            let child = v.lookup(id, name).unwrap();
            let path = format!("{path}/{name}");
            let info = v.info(child).unwrap();
            let mut data = vec![0; info.size as usize];
            if info.kind == Kind::File {
                assert_eq!(v.read(child, 0, &mut data), Ok(data.len()));
                assert_eq!(v.read(child, info.size, &mut [0xff]), Ok(0));
            } else {
                pending.push((child, path.clone()));
            }
            out.push((path, info.kind, data));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
fn a_failed_write_or_flush_restores_live_data_and_allocation_at_each_step() {
    run(|w| {
        for format in BOTH {
            let image = populated(format, w);
            let mut before = Mounted::mount(image.clone(), format, Access::ReadWrite, w).unwrap();
            let old = snapshot(&mut before);
            let free = before.free;
            drop(before);
            for c in CHANGES {
                let mut baseline =
                    Mounted::mount(image.clone(), format, Access::ReadWrite, w).unwrap();
                change(&mut baseline, c).unwrap();
                let count = baseline.io.writes;
                assert!(count > 3, "{format:?} {c:?}");
                drop(baseline);
                for failed in 1..=count {
                    let mut disk = image.clone();
                    disk.fail = failed;
                    let mut v = Mounted::mount(disk, format, Access::ReadWrite, w).unwrap();
                    assert_eq!(
                        change(&mut v, c),
                        Err(Status::Io),
                        "{format:?} {c:?} at {failed}/{count}"
                    );
                    assert!(!v.poisoned, "{format:?} {c:?} at {failed}/{count}");
                    assert_eq!(v.free, free, "{format:?} {c:?} at {failed}/{count}");
                    assert_eq!(
                        snapshot(&mut v),
                        old,
                        "{format:?} {c:?} at {failed}/{count}"
                    );
                    let recovered = v.into_disk();
                    let mut mount =
                        Mounted::mount(recovered, format, Access::ReadWrite, w).unwrap();
                    assert_eq!(
                        mount.free, free,
                        "remount {format:?} {c:?} at {failed}/{count}"
                    );
                    assert_eq!(
                        snapshot(&mut mount),
                        old,
                        "remount {format:?} {c:?} at {failed}/{count}"
                    );
                }
            }
        }
    });
}

#[test]
fn persistent_io_failure_closes_the_mounted_instance() {
    run(|w| {
        for format in BOTH {
            let image = populated(format, w);
            let mut baseline = Mounted::mount(image.clone(), format, Access::ReadWrite, w).unwrap();
            change(&mut baseline, Change::Grow).unwrap();
            let count = baseline.io.writes;
            drop(baseline);
            for fail in 1..=count {
                let mut disk = image.clone();
                disk.fail = fail;
                disk.persistent = true;
                let mut v = Mounted::mount(disk, format, Access::ReadWrite, w).unwrap();
                assert_eq!(change(&mut v, Change::Grow), Err(Status::Io));
                assert!(v.poisoned, "{format:?} {fail}/{count}");
                assert_eq!(v.info(ROOT), Err(Status::Io));
                assert_eq!(v.create(ROOT, "unpublished", Kind::File), Err(Status::Io));
                assert_eq!(v.sync(ROOT), Err(Status::Io));
                assert_eq!(
                    v.enumerate(ROOT, 0, &mut [0; 255]).map(|e| e.is_some()),
                    Err(Status::Io)
                );
            }
        }
    });
}

fn assert_rejected(image: Image, format: Format, w: &mut Workspace) {
    match Mounted::mount(image, format, Access::ReadWrite, w) {
        Ok(_) => panic!("malformed {format:?} accepted"),
        Err(e) => assert!(
            matches!(
                e,
                Status::Corrupt | Status::Unsupported | Status::Limit | Status::Io
            ),
            "{e:?}"
        ),
    }
}

#[test]
fn malformed_geometry_and_system_files_fail_before_the_root_is_published() {
    run(|w| {
        for (off, value) in [(13, 3u8), (16, 0), (510, 0)] {
            let mut image = fat();
            image.at(0)[off] = value;
            assert_rejected(image, Format::Fat32, w);
        }
        for (sector, off, value) in [(32, 8, 2u32), (544, 8, 0), (1, 484, 0), (6, 44, 3)] {
            let mut image = fat();
            put(image.at(sector), off, value);
            assert_rejected(image, Format::Fat32, w);
        }
        let mut dirty = fat();
        for at in [32, 544] {
            dirty.at(at)[7] &= !8;
        }
        assert_rejected(dirty, Format::Fat32, w);
        for (sector, off, value) in [
            (0, 3, 0),
            (12, 105, 0),
            (1, 511, 0),
            (66, 0, 6),
            (64, 32, 0),
        ] {
            let mut image = exfat();
            image.at(sector)[off] = value;
            assert_rejected(image, Format::ExFat, w);
        }
        for (off, value) in [(84, 1u32), (88, 24), (92, 0), (96, 2018)] {
            let mut image = exfat();
            for sector in [0, 12] {
                put(image.at(sector), off, value);
            }
            fix_boot(&mut image);
            assert_rejected(image, Format::ExFat, w);
        }
        let mut dirty = exfat();
        dirty.at(0)[106] = 2;
        assert_rejected(dirty, Format::ExFat, w);
        let mut dup = exfat();
        let bitmap: Row = dup.at(64)[..32].try_into().unwrap();
        dup.at(64)[64..96].copy_from_slice(&bitmap);
        assert_rejected(dup, Format::ExFat, w);
    })
}

#[test]
fn cross_linked_clusters_and_damaged_entry_sets_are_rejected() {
    run(|w| {
        for format in BOTH {
            let mut v = Mounted::mount(blank(format), format, Access::ReadWrite, w).unwrap();
            let a = v.create(ROOT, "A", Kind::File).unwrap();
            let b = v.create(ROOT, "B", Kind::File).unwrap();
            v.write(a, 0, b"AAAA").unwrap();
            v.write(b, 0, b"BBBB").unwrap();
            let na = v.node(a).unwrap().1;
            let nb = v.node(b).unwrap().1;
            let original = v.into_disk();
            let root = if format == Format::Fat32 { START } else { 64 };
            let mut linked = original.clone();
            let row = nb.pos as usize * 32;
            if format == Format::Fat32 {
                half(linked.at(root), row + 26, na.first as u16);
                half(linked.at(root), row + 20, (na.first >> 16) as u16);
            } else {
                put(linked.at(root), row + 32 + 20, na.first);
                fix_set(&mut linked, root, nb.pos as usize);
            }
            assert_rejected(linked, format, w);
            if format == Format::ExFat {
                let mut bad = original.clone();
                bad.at(root)[na.pos as usize * 32 + 2] ^= 1;
                assert_rejected(bad, format, w);
                let mut range = original.clone();
                put(range.at(root), na.pos as usize * 32 + 32 + 20, 2017);
                put64(range.at(root), na.pos as usize * 32 + 32 + 24, 2048);
                fix_set(&mut range, root, na.pos as usize);
                assert_rejected(range, format, w);
            } else {
                let mut cycle = original.clone();
                for at in [32, 544] {
                    let raw = dword(cycle.at(at), na.first as usize * 4);
                    put(
                        cycle.at(at),
                        na.first as usize * 4,
                        (raw & 0xf000_0000) | na.first,
                    );
                }
                assert_rejected(cycle, format, w);
            }
        }
    });
}

#[test]
fn read_failures_and_plan_limits_do_not_publish_partial_changes() {
    run(|w| {
        for format in BOTH {
            let image = populated(format, w);
            let mut v = Mounted::mount(image, format, Access::ReadWrite, w).unwrap();
            let old = snapshot(&mut v);
            let free = v.free;
            let dir = v.lookup(ROOT, "directory").unwrap();
            let file = v.lookup(dir, "a.bin").unwrap();
            let parent = v.node(dir).unwrap().1;
            let sector = v.geo.layout.first(parent.first).unwrap();
            v.io.bad_read = Some(sector);
            assert_eq!(v.rename(dir, "a.bin", "renamed"), Err(Status::Io));
            assert_eq!(v.io.writes, 0);
            assert_eq!(v.free, free);
            v.io.bad_read = None;
            assert_eq!(snapshot(&mut v), old);
            assert_eq!(
                v.write(file, 0, &vec![0; file::WINDOW + 1]),
                Err(Status::Limit)
            );
            assert_eq!(v.io.writes, 0);
            let huge = (MAX_HOPS + 1) * v.geo.bytes();
            assert_eq!(v.resize(file, huge), Err(Status::Limit));
            assert_eq!(v.io.writes, 0);
            assert_eq!(v.free, free);
            assert_eq!(snapshot(&mut v), old);
        }
    });
}

#[test]
fn fuzz_mounted_geometry_and_metadata() {
    run(|w| {
        for format in BOTH {
            let mut v = Mounted::mount(blank(format), format, Access::ReadWrite, w).unwrap();
            let d = v
                .create(ROOT, "Fuzz data directory", Kind::Directory)
                .unwrap();
            let file = v
                .create(d, "Entry with a long VFAT name", Kind::File)
                .unwrap();
            v.write(file, 0, b"test-data").unwrap();
            let seed = v.into_disk();
            let pages: Vec<_> = seed.blocks.keys().copied().collect();
            let source: Vec<u8> = pages.iter().flat_map(|p| seed.blocks[p]).collect();
            let name = if format == Format::Fat32 {
                "fat-volume"
            } else {
                "exfat-volume"
            };
            let workspace = std::cell::RefCell::new(&mut *w);
            aid_mutfuzz::run(
                name,
                &[source],
                1200,
                |_, data| {
                    if format != Format::ExFat {
                        return;
                    }
                    // Обновляем обе контрольные суммы, чтобы изменения геометрии
                    // и записей каталогов доходили до проверки их структуры.
                    for base in [0u64, 12] {
                        let mut sum = 0u32;
                        for sector in base..base + 11 {
                            let Some(page) = pages.iter().position(|&n| n == sector) else {
                                continue;
                            };
                            for byte in 0..SECTOR {
                                if sector == base && matches!(byte, 106 | 107 | 112) {
                                    continue;
                                }
                                sum = sum.rotate_right(1).wrapping_add(u32::from(
                                    data.get(page * SECTOR + byte).copied().unwrap_or(0),
                                ));
                            }
                        }
                        let Some(page) = pages.iter().position(|&n| n == base + 11) else {
                            continue;
                        };
                        if let Some(dst) = data.get_mut(page * SECTOR..(page + 1) * SECTOR) {
                            for word in dst.as_chunks_mut::<4>().0 {
                                *word = sum.to_le_bytes();
                            }
                        }
                    }
                },
                |data| {
                    let mut image = Image {
                        len: seed.len,
                        ..Image::default()
                    };
                    for (i, &page) in pages.iter().enumerate() {
                        if let Some(b) = data.get(i * SECTOR..(i + 1) * SECTOR) {
                            *image.at(page) = b.try_into().unwrap();
                        } else if let Some(tail) = data.get(i * SECTOR..) {
                            image.at(page)[..tail.len()].copy_from_slice(tail);
                        }
                    }
                    let mut workspace = workspace.borrow_mut();
                    if let Ok(mut v) =
                        Mounted::mount(image, format, Access::ReadWrite, &mut workspace)
                    {
                        let old = snapshot(&mut v);
                        assert_eq!(v.io.writes, 0);
                        if v.search(0, "NEW-FUZZ.TXT").unwrap().is_none() {
                            let id = v.create(ROOT, "NEW-FUZZ.TXT", Kind::File);
                            if let Ok(id) = id {
                                v.write(id, 517, b"fresh").unwrap();
                                assert_eq!(v.remove(ROOT, "NEW-FUZZ.TXT"), Ok(id));
                                assert_eq!(v.info(id), Err(Status::Missing));
                                assert_eq!(snapshot(&mut v), old);
                            }
                        }
                    }
                },
            );
        }
    });
}

#[test]
fn changed_allocation_metadata_is_not_adopted_on_write() {
    run(|w| {
        for format in BOTH {
            let mut v = Mounted::mount(blank(format), format, Access::ReadWrite, w).unwrap();
            // До запроса меняется соседняя ячейка с описанием корня.
            if format == Format::Fat32 {
                put(v.io.at(32), 8, 3);
            } else {
                v.io.at(66)[0] ^= 1;
            }
            assert_eq!(v.create(ROOT, "DIR", Kind::Directory), Err(Status::Corrupt));
            assert_eq!(v.io.writes, 0);
            assert_eq!(v.info(ROOT), Err(Status::Io));
        }
    })
}

#[test]
fn empty_exfat_folder_and_unused_name_cells_survive_first_allocation() {
    run(|w| {
        let mut disk = exfat();
        // Записи файлового набора X на пустом томе, без кластера
        // каталога. В имени значим только один символ, остальное
        // заполняется единицами и участвует в контрольной сумме.
        let row = disk.at(64);
        row[64] = 0x85;
        row[65] = 2;
        row[68] = DIR;
        row[96] = 0xc0;
        row[97] = 1;
        row[99] = 1;
        half(row, 100, u16::from(b'X') / 2);
        row[128] = 0xc1;
        half(row, 130, u16::from(b'X'));
        row[132..160].fill(0xff);
        fix_set(&mut disk, 64, 2);
        let mut bad = disk.clone();
        put64(bad.at(64), 104, 1);
        fix_set(&mut bad, 64, 2);
        assert_rejected(bad, Format::ExFat, w);
        let mut ro = Mounted::mount(disk, Format::ExFat, Access::ReadOnly, w).unwrap();
        let d = ro.lookup(ROOT, "x").unwrap();
        assert_eq!(ro.info(d).unwrap().kind, Kind::Directory);
        assert!(ro.enumerate(d, 0, &mut [0; 16]).unwrap().is_none());
        let mut rw = Mounted::mount(ro.into_disk(), Format::ExFat, Access::ReadWrite, w).unwrap();
        let dir = rw.lookup(ROOT, "X").unwrap();
        let free = rw.free;
        let f = rw.create(dir, "child", Kind::File).unwrap();
        assert_eq!(rw.free + 1, free);
        rw.write(f, 0, b"ok").unwrap();
        let mut ro = Mounted::mount(rw.into_disk(), Format::ExFat, Access::ReadOnly, w).unwrap();
        let d = ro.lookup(ROOT, "x").unwrap();
        let f = ro.lookup(d, "CHILD").unwrap();
        let mut got = [0; 2];
        assert_eq!(ro.read(f, 0, &mut got), Ok(2));
        assert_eq!(&got, b"ok");
    });
}

#[test]
fn short_vfat_aliases_do_not_collide_or_contain_padding_before_suffix() {
    run(|w| {
        let mut rw = Mounted::mount(fat(), Format::Fat32, Access::ReadWrite, w).unwrap();
        for (i, c) in "абвгдежзийкл".chars().enumerate() {
            let name = format!("{c}.txt");
            let id = rw.create(ROOT, &name, Kind::File).unwrap();
            assert_eq!(rw.lookup(ROOT, &format!("_~{}.TXT", i + 1)), Ok(id));
        }
        let mut ro = Mounted::mount(rw.into_disk(), Format::Fat32, Access::ReadOnly, w).unwrap();
        assert_eq!(ro.lookup(ROOT, "й.txt"), ro.lookup(ROOT, "_~10.txt"));
    });
}

#[test]
fn exfat_name_length_takes_precedence_over_vfat_padding_rules() {
    run(|w| {
        let mut v = Mounted::mount(exfat(), Format::ExFat, Access::ReadWrite, w).unwrap();
        for name in ["foo.", "foo ", "foo\u{ffff}"] {
            v.create(ROOT, name, Kind::File).unwrap();
        }
        let mut ro = Mounted::mount(v.into_disk(), Format::ExFat, Access::ReadOnly, w).unwrap();
        for name in ["FOO.", "FOO ", "FOO\u{ffff}"] {
            assert!(ro.lookup(ROOT, name).is_ok());
        }
    })
}
