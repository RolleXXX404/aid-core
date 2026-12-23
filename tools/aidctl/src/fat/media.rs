// SPDX-License-Identifier: Apache-2.0
//! Тестовые разделы с двумя защитными полосами. Геометрия известна
//! хосту заранее. Проверяем байты файла независимо от модуля EL0.
use super::{FAT, RES, START, Sector, contents, half, word};
use aid_abi::blk;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const START_LBA: u64 = blk::TEST_SECTORS + blk::MEDIA_GUARD;
const AFTER: u64 = START_LBA + blk::FAT_SECTORS;
const FAT_EX: u32 = 64;
const HEAP: u32 = 256;
const CLUSTERS: u32 = (blk::FAT_SECTORS as u32 - HEAP) / 8;

fn sum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |s, b| s.rotate_right(1).wrapping_add(u32::from(*b)))
}

fn exfat(mut put: impl FnMut(u32, &Sector) -> std::io::Result<()>) -> std::io::Result<()> {
    let mut boot = [[0u8; 512]; 12];
    let b = &mut boot[0];
    b[..11].copy_from_slice(b"\xeb\x76\x90EXFAT   ");
    b[64..72].copy_from_slice(&START_LBA.to_le_bytes());
    b[72..80].copy_from_slice(&blk::FAT_SECTORS.to_le_bytes());
    for (offset, n) in [
        (80, FAT_EX),
        (84, 128),
        (88, HEAP),
        (92, CLUSTERS),
        (96, 2),
        (100, 0x4149_4431),
    ] {
        word(b, offset, n);
    }
    half(b, 104, 0x0100);
    b[108..112].copy_from_slice(&[9, 3, 1, 0x80]);
    half(b, 510, 0xaa55);
    for ext in &mut boot[1..9] {
        word(ext, 508, 0xaa55_0000);
    }
    let mut crc = 0u32;
    for (i, &v) in boot[..11].iter().flatten().enumerate() {
        if !matches!(i, 106 | 107 | 112) {
            crc = crc.rotate_right(1).wrapping_add(u32::from(v));
        }
    }
    for i in (0..512).step_by(4) {
        word(&mut boot[11], i, crc);
    }
    for base in [0, 12] {
        for (i, b) in boot.iter().enumerate() {
            put(base + i as u32, b)?;
        }
    }
    let mut table = [0; 512];
    word(&mut table, 0, 0xffff_fff8);
    for i in 1..=4 {
        word(&mut table, i * 4, u32::MAX);
    }
    put(FAT_EX, &table)?;
    // Собственная таблица с обязательными ASCII-соответствиями
    // и одним непрерывным диапазоном тождественных преобразований.
    let mut upper = [0; 512];
    for ch in 0..128u8 {
        half(
            &mut upper,
            usize::from(ch) * 2,
            u16::from(ch.to_ascii_uppercase()),
        );
    }
    half(&mut upper, 256, u16::MAX);
    half(&mut upper, 258, 65_408);
    let mut root = [0; 512];
    root[0] = 0x81;
    word(&mut root, 20, 3);
    word(&mut root, 24, CLUSTERS.div_ceil(8));
    root[32] = 0x82;
    word(&mut root, 36, sum(&upper[..260]));
    word(&mut root, 52, 4);
    word(&mut root, 56, 260);
    put(HEAP, &root)?;
    let mut used = [0; 512];
    used[0] = 7;
    put(HEAP + 8, &used)?;
    put(HEAP + 16, &upper)
}

pub fn mode(args: &str) -> Option<bool> {
    args.split_ascii_whitespace().find_map(|s| match s {
        "aid.media_test=fat32" => Some(false),
        "aid.media_test=exfat" => Some(true),
        _ => None,
    })
}

pub fn prepare(path: &Path, extended: bool) -> std::io::Result<()> {
    let mut f = OpenOptions::new().write(true).open(path)?;
    f.set_len((AFTER + blk::MEDIA_GUARD) * blk::SECTOR)?;
    for (sector, value) in [(blk::TEST_SECTORS, 0x6a), (AFTER, 0x55)] {
        f.seek(SeekFrom::Start(sector * blk::SECTOR))?;
        f.write_all(&vec![value; (blk::MEDIA_GUARD * blk::SECTOR) as usize])?;
    }
    let mut write = |i: u32, b: &Sector| {
        f.seek(SeekFrom::Start((START_LBA + u64::from(i)) * blk::SECTOR))?;
        f.write_all(b)
    };
    if extended {
        exfat(write)
    } else {
        contents(|i, b| {
            let mut s = *b;
            if matches!(i, 0 | 6) {
                word(&mut s, 28, START_LBA as u32);
            }
            write(i, &s)
        })
    }
}

fn read_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn file_ok(part: &[u8], extended: bool) -> bool {
    let (heap, table, step) = if extended {
        (HEAP, FAT_EX, 8)
    } else {
        (START, RES, 1)
    };
    let dir = &part[heap as usize * 512..][..512];
    let root = dir.as_chunks::<32>().0;
    let mut found = None;
    if extended {
        if part[106] & 2 != 0 {
            return false;
        }
        for triple in root.windows(3) {
            let (base, stream, name) = (&triple[0], &triple[1], &triple[2]);
            if base[0] == 0x85
                && stream[0] == 0xc0
                && name[0] == 0xc1
                && stream[3] == 11
                && b"PERSIST.BIN"
                    .iter()
                    .enumerate()
                    .all(|(i, &b)| name[2 + i * 2..4 + i * 2] == [b, 0])
            {
                if stream[1] != 1
                    || read_u32(stream, 24) != 4613
                    || stream[28..32] != [0; 4]
                    || stream[8..16] != stream[24..32]
                    || found.is_some()
                {
                    return false;
                }
                found = Some(read_u32(stream, 20));
            }
        }
    } else {
        let at = table as usize * 512;
        let size = FAT as usize * 512;
        if part[at..at + size] != part[at + size..at + 2 * size] || part[at + 7] & 0x0c != 0x0c {
            return false;
        }
        for row in root {
            if &row[..11] == b"PERSIST BIN" {
                if read_u32(row, 28) != 4613 || found.is_some() {
                    return false;
                }
                found = Some(
                    u32::from(u16::from_le_bytes([row[26], row[27]]))
                        | u32::from(u16::from_le_bytes([row[20], row[21]])) << 16,
                );
            }
        }
    }
    let Some(mut cluster) = found else {
        return false;
    };
    let mut count = 0usize;
    let mut fragmented = false;
    let mut expected = [0u8; 4613];
    expected[..4].copy_from_slice(b"AID!");
    expected[4099..4108].copy_from_slice(b"hello-AID");
    expected[4612] = b'Z';
    loop {
        let max = if extended { CLUSTERS } else { super::N };
        if cluster < 2 || cluster >= max + 2 {
            return false;
        }
        let start = ((heap + (cluster - 2) * step) as usize) * 512;
        let len = (expected.len() - count).min(512 * step as usize);
        if part[start..start + len] != expected[count..count + len] {
            return false;
        }
        if extended {
            let offset = (cluster - 2) as usize;
            if part[(HEAP + 8) as usize * 512 + offset / 8] & (1 << (offset % 8)) == 0 {
                return false;
            }
        }
        let raw = read_u32(part, table as usize * 512 + cluster as usize * 4);
        let next = if extended { raw } else { raw & 0x0fff_ffff };
        count += len;
        if count == expected.len() {
            return fragmented && next == if extended { u32::MAX } else { 0x0fff_ffff };
        }
        fragmented |= next != cluster + 1;
        cluster = next;
    }
}

pub fn verify(path: &Path, extended: bool) -> std::io::Result<bool> {
    let mut f = std::fs::File::open(path)?;
    if f.metadata()?.len() != (AFTER + blk::MEDIA_GUARD) * blk::SECTOR {
        return Ok(false);
    }
    for (sector, value) in [(blk::TEST_SECTORS, 0x6a), (AFTER, 0x55)] {
        f.seek(SeekFrom::Start(sector * blk::SECTOR))?;
        let mut b = vec![0; (blk::MEDIA_GUARD * blk::SECTOR) as usize];
        f.read_exact(&mut b)?;
        if b.iter().any(|&v| v != value) {
            return Ok(false);
        }
    }
    f.seek(SeekFrom::Start(START_LBA * blk::SECTOR))?;
    let mut part = vec![0; (blk::FAT_SECTORS * blk::SECTOR) as usize];
    f.read_exact(&mut part)?;
    if !file_ok(&part, extended) {
        return Ok(false);
    }
    std::fs::write(
        path.with_file_name(if extended {
            "probe-exfat.img"
        } else {
            "probe-fat32.img"
        }),
        part,
    )?;
    Ok(true)
}
