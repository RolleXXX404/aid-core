// SPDX-License-Identifier: Apache-2.0
use super::*;
use file::ROOT;

const START: u64 = 32 + 512;
const TOTAL: u64 = START + 65_530;
const ROW: usize = 32;
const TBL: usize = SECTOR;
const DIR: usize = 2 * SECTOR;

struct Image(Vec<u8>);

impl Disk for Image {
    fn sectors(&self) -> u64 {
        TOTAL
    }
    fn read_sector(&mut self, at: u64, out: &mut [u8; SECTOR]) -> Result<()> {
        assert!(at < TOTAL);
        let i = match at {
            0 => 0,
            32 => 1,
            START.. if at < START + 6 => 2 + (at - START) as usize,
            _ => return Err(Status::Io),
        };
        out.copy_from_slice(&self.0[i * SECTOR..(i + 1) * SECTOR]);
        Ok(())
    }
}

fn put(b: &mut [u8], p: usize, n: u32) {
    b[p..p + 4].copy_from_slice(&n.to_le_bytes());
}

fn sum(b: &[u8]) -> u8 {
    b[..11]
        .iter()
        .fold(0u8, |a, &v| a.rotate_right(1).wrapping_add(v))
}

fn image() -> Vec<u8> {
    let mut b = vec![0; SECTOR * 8];
    b[11..17].copy_from_slice(&[0, 2, 1, 32, 0, 1]);
    put(&mut b, 32, TOTAL as u32);
    put(&mut b, 36, 512);
    put(&mut b, 44, 2);
    b[510..512].copy_from_slice(&[0x55, 0xaa]);
    put(&mut b, TBL + 8, END);
    put(&mut b, TBL + 12, 0xf000_0006);
    put(&mut b, TBL + 24, END);
    b[DIR + ROW..DIR + ROW + 11].copy_from_slice(b"TEST~1  TXT");
    b[DIR + ROW + 26] = 3;
    put(&mut b, DIR + ROW + 28, 600);
    b[DIR] = 0x41;
    b[DIR + 11] = 15;
    b[DIR + 13] = sum(&b[DIR + ROW..]);
    let units = "Файл.txt"
        .encode_utf16()
        .chain([0])
        .chain(core::iter::repeat(0xffff));
    for (off, code) in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]
        .into_iter()
        .zip(units)
    {
        b[DIR + off..DIR + off + 2].copy_from_slice(&code.to_le_bytes());
    }
    b[3 * SECTOR..4 * SECTOR].fill(0x31);
    b[6 * SECTOR..7 * SECTOR].fill(0x32);
    b
}

#[test]
fn fragmented_file_by_long_and_short_name() {
    let mut fs = Fat::mount(Image(image())).unwrap();
    let id = fs.lookup(ROOT, "Файл.txt").unwrap();
    assert_eq!(fs.lookup(ROOT, "test~1.txt"), Ok(id));
    assert_eq!(fs.lookup(ROOT, ".."), Err(Status::Invalid));
    let mut b = [0; 200];
    let e = fs.enumerate(ROOT, 0, &mut b).unwrap().unwrap();
    assert_eq!(&b[..e.len], "Файл.txt".as_bytes());
    assert!(fs.enumerate(ROOT, e.cursor, &mut b).unwrap().is_none());
    assert_eq!(fs.read(id, 500, &mut b), Ok(100));
    assert!(b[..12].iter().all(|&v| v == 0x31));
    assert!(b[12..100].iter().all(|&v| v == 0x32));
    assert_eq!(fs.read(id, u64::MAX, &mut b), Ok(0));
    assert_eq!(fs.write(id, 0, &[]), Err(Status::Denied));
    assert_eq!(fs.lookup(id, "x"), Err(Status::NotDirectory));
}

#[test]
fn malformed_geometry_names_and_chains() {
    for (p, v) in [
        (13, 3),
        (13, 0),
        (16, 0),
        (32 + 2, 2),
        (36 + 1, 0),
        (40, 0x81),
        (42, 1),
        (44, 1),
        (510, 0),
    ] {
        let mut b = image();
        b[p] = v;
        assert!(Fat::mount(Image(b)).is_err(), "offset {p}");
    }
    for (p, v) in [(DIR, 0x55), (DIR + 13, 1), (DIR + 26, 2), (DIR + 2, 0xdc)] {
        let mut b = image();
        b[p] = v;
        let mut fs = Fat::mount(Image(b)).unwrap();
        assert_eq!(fs.lookup(ROOT, "Файл.txt"), Err(Status::Missing));
        assert!(fs.lookup(ROOT, "TEST~1.TXT").is_ok());
    }
    for link in [0, 1, 3, END - 1, END, TOTAL as u32] {
        let mut b = image();
        put(&mut b, TBL + 12, link);
        let mut fs = Fat::mount(Image(b)).unwrap();
        let id = fs.lookup(ROOT, "Файл.txt").unwrap();
        assert_eq!(fs.read(id, 0, &mut [0; 600]), Err(Status::Corrupt));
    }
    let mut b = image();
    put(&mut b, TBL + 8, 3);
    put(&mut b, TBL + 12, 2);
    b[DIR..4 * SECTOR].fill(0xe5);
    let mut fs = Fat::mount(Image(b)).unwrap();
    assert_eq!(fs.lookup(ROOT, "x"), Err(Status::Corrupt));
}

#[test]
fn active_fat_large_sectors_and_limits() {
    let mut b = image();
    b[11..13].copy_from_slice(&4096u16.to_le_bytes());
    b[13] = 2;
    b[16] = 2;
    b[40] = 0x81;
    put(&mut b, 36, 65);
    let count = 65_525;
    let end = 32 + 2 * 65 + count * 2;
    put(&mut b, 32, end);
    let sector: &[u8; SECTOR] = b[..SECTOR].try_into().unwrap();
    let available = 8 * u64::from(end);
    let l = Layout::parse(sector, available).unwrap();
    assert_eq!(l.table, 8 * (32 + 65));
    assert_eq!(l.stride, 16);
    assert_eq!(l.first(count + 1).unwrap() + l.stride, available);
    assert!(l.first(count + 2).is_err());
    assert!(Layout::parse(sector, available - 1).is_err());
    put(&mut b, 32, end - 1);
    assert!(Layout::parse(b[..SECTOR].try_into().unwrap(), available).is_err());
}

#[test]
fn directory_without_chain_does_not_expose_stale_entries() {
    let mut b = image();
    b[DIR + ROW + 11] = 16;
    put(&mut b, DIR + ROW + 28, 0);
    put(&mut b, TBL + 12, 0);
    b[3 * SECTOR..4 * SECTOR].fill(0);
    b[3 * SECTOR..3 * SECTOR + 11].copy_from_slice(b"OLD     BIN");
    let mut fs = Fat::mount(Image(b)).unwrap();
    let id = fs.lookup(ROOT, "test~1.txt").unwrap();
    assert_eq!(fs.lookup(id, "OLD.BIN"), Err(Status::Corrupt));
}

#[test]
fn fuzz_fat_volume() {
    let mut seeds = vec![image()];
    let mut other = image();
    other[DIR] = 0x54;
    seeds.push(other);
    let mut small = image();
    put(&mut small, 32, START as u32 + 65_524);
    seeds.push(small);
    aid_mutfuzz::run(
        "fat32",
        &seeds,
        3000,
        |_, b| {
            if b.len() >= 8 * SECTOR {
                b[DIR + 13] = sum(&b[DIR + ROW..]);
            }
        },
        |b| {
            if b.len() < 8 * SECTOR {
                return;
            }
            let Ok(mut v) = Fat::mount(Image(b.to_vec())) else {
                return;
            };
            let l = v.layout;
            assert!(l.total <= TOTAL && l.count >= 65_525 && l.count + 1 < u64::from(RESERVED));
            assert!(l.first(2).is_ok() && l.first(l.count as u32 + 2).is_err());
            assert!(l.first(l.count as u32 + 1).unwrap() + l.stride <= l.total);
            let mut name = [0; file::NAME];
            if let Ok(Some(e)) = v.enumerate(ROOT, 0, &mut name) {
                let s = file::name(&name[..e.len]).unwrap();
                if let Ok(id) = v.lookup(ROOT, s)
                    && let Ok(n) = v.read(id, 497, &mut [0; 64])
                {
                    assert!(n <= 64);
                }
            }
        },
    );
}
