// SPDX-License-Identifier: Apache-2.0
//! У двух чистых носителей метка запуска может быть одинаковой.
//! Дополнительный признак — размещение буфера и проб в карте до ядра.
use aid_bootinfo::memlog::{self, parse_hex};

const PAGE: u64 = 4096;
const LOG_TYPE: u64 = 0x8000_4149;

pub(super) fn pending(p: &memlog::Pending) -> Vec<u64> {
    std::iter::once(p.addr)
        .chain(p.probes().iter().map(|&(base, _)| base))
        .collect()
}

/// Разбирается только вторая строка загрузчика, без текста программ.
pub(super) fn retention(bytes: &[u8], id: u64) -> Option<Vec<u64>> {
    let line = std::str::from_utf8(bytes.split(|&v| v == b'\n').nth(1)?).ok()?;
    let line = line.strip_prefix("aid-boot: RAM retention ")?;
    let (mark, regions) = line.split_once(": id=")?.1.split_once(" buffer ")?;
    if parse_hex(mark)? != id {
        return None;
    }
    let base = |s: &str| parse_hex(s.split_once(": ")?.0);
    let mut parts = regions.split("; ");
    let mut result = vec![base(parts.next()?)?];
    for part in parts {
        if part.starts_with("MOR ") || part.starts_with("MOR=") {
            break;
        }
        let addr = base(part.strip_prefix("probe ")?)?;
        if result.len() > memlog::PROBES_MAX || result.contains(&addr) {
            return None;
        }
        result.push(addr);
    }
    Some(result)
}

/// Объединённый дескриптор прошивки может содержать несколько проб.
/// Совпадение адресов — необходимое условие, само по себе оно не
/// доказывает, что файлы относятся к одной загрузке.
pub(super) fn in_map(map: &[u8], addresses: &[u64]) -> Option<bool> {
    if addresses.is_empty() || addresses.len() > memlog::PROBES_MAX + 1 {
        return None;
    }
    let mut lines = std::str::from_utf8(map).ok()?.lines();
    lines
        .next()?
        .strip_prefix("type base pages attr (UEFI memory map before the kernel")?;
    let mut found = [false; memlog::PROBES_MAX + 1];
    let mut has_reservations = false;
    for line in lines {
        let mut f = line.split_ascii_whitespace();
        if parse_hex(f.next()?)? != LOG_TYPE {
            continue;
        }
        let start = parse_hex(f.next()?)?;
        let size = parse_hex(f.next()?)?.checked_mul(PAGE)?;
        let end = start.checked_add(size)?;
        parse_hex(f.next()?)?;
        if size == 0 || !start.is_multiple_of(PAGE) || f.next().is_some() {
            return None;
        }
        has_reservations = true;
        for (i, &a) in addresses.iter().enumerate() {
            if (start..end).contains(&a) {
                if found[i] || !a.is_multiple_of(PAGE) {
                    return None;
                }
                found[i] = true;
            }
        }
    }
    has_reservations.then(|| found[..addresses.len()].iter().all(|v| *v))
}

#[cfg(test)]
mod tests {
    use super::*;
    const MAP: &str = "type base pages attr (UEFI memory map before the kernel)\n0x80004149 0xbfef0000 0x100 0xe\n0x80004149 0x7f9860000 0x10 0xe\n0x7 0x7f9870000 0x5 0xe\n";
    const REPORT: &str = "aid-boot: id=0x1 no kernel log at 0xbfef0000\n\
        aid-boot: RAM retention after the reset (pattern of the previous boot): id=0x1 buffer 0xbfef0000: 0% intact; probe 0x7f9860000: 0% intact; MOR absent\n";

    #[test]
    fn same_id_different_last_probe() {
        let current = retention(REPORT.as_bytes(), 1).unwrap();
        let marker = memlog::parse_pending(
            b"0xbfef0000 0x100000 0x1\nprobe 0x7f9870000 0x10000\n",
            1 << 20,
            64 << 10,
        )
        .unwrap();
        assert_eq!(current, [0xbfef0000, 0x7f9860000]);
        assert_eq!(in_map(MAP.as_bytes(), &current), Some(true));
        assert_eq!(in_map(MAP.as_bytes(), &pending(&marker)), Some(false));
        assert_eq!(
            in_map(MAP.as_bytes(), &[0xbfef0000, 0xbfef1000]),
            Some(true)
        );
        assert_eq!(retention(REPORT.as_bytes(), 2), None);
        assert_eq!(
            retention(REPORT.replace("0x7f9860000", "0xbfef0000").as_bytes(), 1),
            None
        );
        for bad in [
            MAP.replace("0x10 ", "0x0 "),
            MAP.replace("0x10 ", "0xffffffffffffffff "),
            MAP.replace("0x7f9860000", "0xfffffffffffff000"),
            MAP.replace("before the kernel", "after the reset"),
            format!("{MAP}0x80004149 0xbfef0000 0x100 0xe\n"),
        ] {
            assert_eq!(in_map(bad.as_bytes(), &current), None);
        }
        aid_mutfuzz::run(
            "board-retention",
            &[MAP.as_bytes().to_vec(), REPORT.as_bytes().to_vec()],
            1500,
            aid_mutfuzz::as_is,
            |b| {
                let _ = in_map(b, &current);
                if let Some(addrs) = retention(b, 1) {
                    assert!((1..=memlog::PROBES_MAX + 1).contains(&addrs.len()));
                    for (i, base) in addrs.iter().enumerate() {
                        assert!(!addrs[..i].contains(base));
                    }
                }
            },
        );
    }
}
