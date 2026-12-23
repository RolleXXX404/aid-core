// SPDX-License-Identifier: Apache-2.0
//! Разреженный тестовый раздел FAT32. Образ строится независимо от читателя
//! EL0. Один файл фрагментирован, у второго длинное имя из двух записей VFAT.

pub mod media;

use aid_abi::blk;
use std::fs::OpenOptions;
use std::io::{Result, Seek, SeekFrom, Write};
use std::path::Path;

type Sector = [u8; 512];
const FAT: u32 = 516;
const RES: u32 = 32;
const START: u32 = RES + 2 * FAT;
const N: u32 = 66_000;
const _: () = assert!((START + N) as u64 == blk::FAT_SECTORS);

fn half(b: &mut [u8], off: usize, n: u16) {
    b[off..off + 2].copy_from_slice(&n.to_le_bytes());
}
fn word(b: &mut [u8], off: usize, n: u32) {
    b[off..off + 4].copy_from_slice(&n.to_le_bytes());
}

fn record(row: &mut [u8], name: &[u8; 11], attr: u8, cluster: u16, len: u32) {
    row[..11].copy_from_slice(name);
    row[11] = attr;
    half(row, 26, cluster);
    word(row, 28, len);
}

fn lfn(row: &mut [u8], name: &str, short: &[u8; 11]) {
    let mut chars = [0xffff; 26];
    let n = name.encode_utf16().count();
    assert!((14..26).contains(&n));
    for (i, c) in name.encode_utf16().enumerate() {
        chars[i] = c;
    }
    chars[n] = 0;
    let sum = short
        .iter()
        .fold(0u8, |acc, b| acc.rotate_right(1).wrapping_add(*b));
    for (i, e) in row[..64].as_chunks_mut::<32>().0.iter_mut().enumerate() {
        e[0] = if i == 0 { 0x42 } else { 1 };
        e[11] = 15;
        e[13] = sum;
        for (j, at) in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]
            .into_iter()
            .enumerate()
        {
            half(e, at, chars[13 * (1 - i) + j]);
        }
    }
}

pub fn append(path: &Path) -> Result<()> {
    let mut image = OpenOptions::new().write(true).open(path)?;
    image.set_len((blk::TEST_SECTORS + blk::FAT_SECTORS) * blk::SECTOR)?;
    contents(|index, b| {
        image.seek(SeekFrom::Start(
            (blk::TEST_SECTORS + u64::from(index)) * blk::SECTOR,
        ))?;
        image.write_all(b)
    })
}

/// После QEMU проверяем также промежутки между данными и пустой хвост.
/// В памяти только непустые секторы и один буфер чтения.
pub fn unchanged(path: &Path) -> Result<bool> {
    use std::io::Read;
    let mut image = std::fs::File::open(path)?;
    if image.metadata()?.len() != (blk::TEST_SECTORS + blk::FAT_SECTORS) * blk::SECTOR {
        return Ok(false);
    }
    image.seek(SeekFrom::Start(blk::TEST_SECTORS * blk::SECTOR))?;
    let mut expected = Vec::new();
    contents(|index, data| {
        expected.push((u64::from(index), *data));
        Ok(())
    })?;
    expected.sort_unstable_by_key(|e| e.0);
    let mut expected = expected.iter().peekable();
    let mut buffer = vec![0; 128 * 512];
    let mut cursor = 0;
    while cursor < blk::FAT_SECTORS {
        let count = (blk::FAT_SECTORS - cursor).min(128) as usize;
        let bytes = &mut buffer[..count * 512];
        image.read_exact(bytes)?;
        for got in bytes.as_chunks::<512>().0 {
            let want = expected
                .next_if(|(i, _)| *i == cursor)
                .map_or(&[0; 512], |(_, b)| b);
            if got != want {
                return Ok(false);
            }
            cursor += 1;
        }
    }
    Ok(expected.next().is_none())
}

fn contents(mut put: impl FnMut(u32, &Sector) -> Result<()>) -> Result<()> {
    let mut boot = [0; 512];
    boot[..11].copy_from_slice(b"\xeb\x58\x90MSWIN4.1");
    half(&mut boot, 11, 512);
    boot[13] = 1;
    half(&mut boot, 14, RES as u16);
    boot[16] = 2;
    boot[21] = 0xf8;
    half(&mut boot, 24, 63);
    half(&mut boot, 26, 255);
    word(&mut boot, 28, blk::TEST_SECTORS as u32);
    word(&mut boot, 32, START + N);
    word(&mut boot, 36, FAT);
    word(&mut boot, 44, 2);
    half(&mut boot, 48, 1);
    half(&mut boot, 50, 6);
    boot[64] = 0x80;
    boot[66] = 0x29;
    word(&mut boot, 67, 0xa1d0_1234);
    boot[71..82].copy_from_slice(b"AID TEST   ");
    boot[82..90].copy_from_slice(b"FAT32   ");
    half(&mut boot, 510, 0xaa55);
    let mut fsinfo = [0; 512];
    word(&mut fsinfo, 0, 0x4161_5252);
    word(&mut fsinfo, 484, 0x6141_7272);
    word(&mut fsinfo, 488, N - 5);
    word(&mut fsinfo, 492, 6);
    word(&mut fsinfo, 508, 0xaa55_0000);
    for copy in [0, 6] {
        put(copy, &boot)?;
        put(copy + 1, &fsinfo)?;
    }
    let mut table = [0; 512];
    word(&mut table, 0, 0x0fff_fff8);
    for c in [1, 2, 3, 5, 9] {
        word(&mut table, c * 4, 0x0fff_ffff);
    }
    word(&mut table, 4 * 4, 9);
    put(RES, &table)?;
    put(RES + FAT, &table)?;
    let mut root = [0; 512];
    record(&mut root, b"AID TEST   ", 8, 0, 0);
    record(&mut root[32..], b"EFI        ", 16, 3, 0);
    put(START, &root)?;
    let mut dir = [0; 512];
    record(&mut dir, b".          ", 16, 3, 0);
    record(&mut dir[32..], b"..         ", 16, 0, 0);
    record(&mut dir[64..], b"PROBE   BIN", 32, 4, 801);
    let short = b"REPORT~1TXT";
    let label = "из раздела FAT32".as_bytes();
    lfn(&mut dir[96..], "Отчёт загрузки.txt", short);
    record(&mut dir[160..], short, 32, 5, label.len() as u32);
    put(START + 1, &dir)?;
    let mut data = [0; 512];
    data[..label.len()].copy_from_slice(label);
    put(START + 3, &data)?;
    for (i, at) in [START + 2, START + 7].into_iter().enumerate() {
        for (j, v) in data.iter_mut().enumerate() {
            *v = blk::pattern(0x89, i * 512 + j);
        }
        put(at, &data)?;
    }
    Ok(())
}
