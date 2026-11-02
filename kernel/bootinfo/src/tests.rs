use super::*;

fn build(buf: &mut [u8]) -> usize {
    let mut b = Builder::new(buf, 0x4000_0000).unwrap();
    b.set_dtb(&[0xd0, 0x0d, 0xfe, 0xed, 1, 2, 3]).unwrap();
    b.set_cmdline("aid.selftest=none").unwrap();
    b.set_bundle(0x4800_0000, 0x1234);
    b.set_acpi_rsdp(0x5000_0000);
    b.set_rng_seed(&[7; 32]);
    b.set_flags(FLAG_UEFI);
    b.set_entry_el(2);
    let regions = [
        MemRegion {
            base: 0x4000_0000,
            size: 0x2000_0000,
            kind: MemKind::Usable,
        },
        MemRegion {
            base: 0x6000_0000,
            size: 0x10_0000,
            kind: MemKind::Firmware,
        },
    ];
    b.set_regions(regions.iter().copied()).unwrap();
    b.finish()
}

#[test]
fn roundtrip() {
    let mut buf = [0u8; 512];
    let size = build(&mut buf);
    let info = BootInfo::parse(&buf).unwrap();
    assert_eq!(info.size(), size);
    assert_eq!(info.flags(), FLAG_UEFI);
    assert_eq!(info.entry_el(), 2);
    assert_eq!(info.cmdline(), "aid.selftest=none");
    assert_eq!(info.bundle(), Some((0x4800_0000, 0x4800_1234)));
    assert_eq!(info.acpi_rsdp(), Some(0x5000_0000));
    assert_eq!(info.rng_seed(), [7; 32]);
    // DTB — копия в блоке: адрес — база блока плюс смещение копии.
    let dtb = info.dtb().unwrap() - 0x4000_0000;
    assert_eq!(
        &buf[dtb as usize..dtb as usize + 4],
        &[0xd0, 0x0d, 0xfe, 0xed]
    );
    let regions: Vec<_> = info.regions().collect();
    assert_eq!(regions.len(), 2);
    assert_eq!(regions[1].kind, MemKind::Firmware);
}

#[test]
fn regions_rewritten_in_place() {
    let mut buf = [0u8; 512];
    let mut b = Builder::new(&mut buf, 0).unwrap();
    let one = MemRegion {
        base: 1 << 30,
        size: 1 << 20,
        kind: MemKind::Usable,
    };
    b.set_regions([one, one, one].into_iter()).unwrap();
    // Повтор (карта UEFI изменилась): та же позиция, другое число записей.
    b.set_regions([one].into_iter()).unwrap();
    let size = b.finish();
    let info = BootInfo::parse(&buf[..size]).unwrap();
    assert_eq!(info.regions().count(), 1);
    assert_eq!(size, HEADER + REGION);
}

#[test]
fn rejects_damage() {
    let mut buf = [0u8; 512];
    let size = build(&mut buf);
    assert_eq!(
        BootInfo::parse(&buf[..HEADER - 1]).unwrap_err(),
        Error::Truncated
    );
    assert_eq!(
        BootInfo::parse(&buf[..size - 1]).unwrap_err(),
        Error::Truncated
    );
    let mut bad = buf;
    bad[0] ^= 1;
    assert_eq!(BootInfo::parse(&bad).unwrap_err(), Error::BadMagic);
    let mut bad = buf;
    bad[OFF_VERSION] = 9;
    assert_eq!(BootInfo::parse(&bad).unwrap_err(), Error::BadVersion);
    // Карта памяти за пределами блока и переполнение в счёте.
    let mut bad = buf;
    bad[OFF_MEM + 4..OFF_MEM + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(BootInfo::parse(&bad).unwrap_err(), Error::BadLayout);
    // Строка параметров залезает в заголовок.
    let mut bad = buf;
    bad[OFF_CMDLINE..OFF_CMDLINE + 4].copy_from_slice(&8u32.to_le_bytes());
    assert_eq!(BootInfo::parse(&bad).unwrap_err(), Error::BadLayout);
    // Не UTF-8.
    let mut bad = buf;
    let at = u32_at(&bad, OFF_CMDLINE) as usize;
    bad[at] = 0xff;
    assert_eq!(BootInfo::parse(&bad).unwrap_err(), Error::BadCmdline);
}

#[test]
fn unknown_kind_is_reserved_and_no_space_reported() {
    assert_eq!(MemKind::from_code(77), MemKind::Reserved);
    let mut small = [0u8; HEADER + 4];
    let mut b = Builder::new(&mut small, 0).unwrap();
    assert_eq!(b.set_cmdline("longer than four"), Err(Error::NoSpace));
    assert!(Builder::new(&mut [0u8; 8], 0).is_err());
}

#[test]
fn log_region_round_trip_and_limits() {
    let mut buf = [0u8; 512];
    let mut b = Builder::new(&mut buf, 0x4000_0000).unwrap();
    b.set_log(0x8000_0000, 1 << 20);
    b.set_regions(core::iter::empty()).unwrap();
    b.finish();
    let info = BootInfo::parse(&buf).unwrap();
    assert_eq!(info.log(), Some((0x8000_0000, 1 << 20)));
    // Без буфера, с буфером меньше заголовка и с переполнением адреса — нет журнала.
    for (base, size) in [
        (0, 1 << 20),
        (0x1000, memlog::HEADER as u64),
        (u64::MAX - 8, 4096),
        (0x1004, 4096),
    ] {
        let mut buf = [0u8; 512];
        let mut b = Builder::new(&mut buf, 0).unwrap();
        b.set_log(base, size);
        b.set_regions(core::iter::empty()).unwrap();
        b.finish();
        assert_eq!(
            BootInfo::parse(&buf).unwrap().log(),
            None,
            "{base:#x} {size:#x}"
        );
    }
}

#[test]
fn memlog_header_parse_and_sum() {
    let h = memlog::header(100);
    let f = memlog::parse(&h, 100).unwrap();
    assert_eq!(
        (f.len, f.cap, f.sum, f.state),
        (0, 100, memlog::SUM_INIT, memlog::STATE_RUNNING)
    );
    // Места меньше, чем заявлено, длина больше места, чужая магия — не журнал.
    assert_eq!(memlog::parse(&h, 99), None);
    let mut long = h;
    long[memlog::OFF_LEN..memlog::OFF_LEN + 4].copy_from_slice(&101u32.to_le_bytes());
    assert_eq!(memlog::parse(&long, 100), None);
    let mut bad = h;
    bad[0] = b'X';
    assert_eq!(memlog::parse(&bad, 100), None);
    // FNV-1a: известное значение и дописывание по частям.
    assert_eq!(memlog::sum(memlog::SUM_INIT, b"a"), 0xe40c_292c);
    assert_eq!(
        memlog::sum(memlog::sum(memlog::SUM_INIT, b"ab"), b"c"),
        memlog::sum(memlog::SUM_INIT, b"abc")
    );
}

/// 70 разрозненных участков в 64 места: отброшены самые мелкие, но не те, где BootInfo, пакет
/// и журнал; идущие подряд смежные — слиты до отбора (находка 7 запуска на плате).
#[test]
fn pack_ram_drops_smallest_but_keeps_boot_data() {
    let mut map: Vec<(u64, u64)> = (0..70u64)
        .map(|i| (0x1_0000_0000 + i * 0x100_0000, 0x10_0000 + i * 0x1000))
        .collect();
    // Самые мелкие участки — со страницей BootInfo (вверху карты) и смежная с ней пара.
    map.push((0x9_0000_0000, 0x1000));
    map.push((0x9_0000_1000, 0x1000));
    let mut out = [(0u64, 0u64); 64];
    let keep = [(0x9_0000_0800, 1), (0, 0), (0, 0)];
    let (n, dropped) = pack_ram(map.iter().copied(), &mut out, &keep);
    assert_eq!(n, 64);
    assert_eq!(dropped, 71 - 64);
    assert!(
        out[..n].contains(&(0x9_0000_0000, 0x2000)),
        "BootInfo со смежной страницей — на месте"
    );
    assert!(
        out[..n].windows(2).all(|w| w[0].0 < w[1].0),
        "по возрастанию адреса"
    );
    // Отброшены первые (самые мелкие) из 70.
    assert!(!out[..n].iter().any(|&(b, _)| b == 0x1_0000_0000));
    assert!(
        out[..n]
            .iter()
            .any(|&(b, _)| b == 0x1_0000_0000 + 69 * 0x100_0000)
    );
}

#[test]
fn pack_ram_merges_and_fits() {
    let map = [
        (0x1000, 0x1000),
        (0x2000, 0x1000),
        (0x5000, 0),
        (0x8000, 0x1000),
    ];
    let mut out = [(0u64, 0u64); 4];
    assert_eq!(pack_ram(map.iter().copied(), &mut out, &[]), (2, 0));
    assert_eq!(&out[..2], &[(0x1000, 0x2000), (0x8000, 0x1000)]);
}

/// Пустая запись `keep` (0, 0) участок по адресу 0 не защищает.
#[test]
fn pack_ram_empty_keep_protects_nothing() {
    let map = [(0, 0x1000), (0x10_0000, 0x10_0000)];
    let mut out = [(0u64, 0u64); 1];
    assert_eq!(pack_ram(map.iter().copied(), &mut out, &[(0, 0)]), (1, 1));
    assert_eq!(out[0], (0x10_0000, 0x10_0000));
}

/// Кадровый буфер GOP: годный читается как записан, испорченные поля — `None`.
#[test]
fn framebuffer_roundtrip_and_validation() {
    let fb = Framebuffer {
        base: 0x8480_0000,
        size: 1920 * 1080 * 4,
        width: 1920,
        height: 1080,
        stride: 1920,
        format: FB_BGRX,
    };
    let check = |f: Framebuffer| {
        let mut buf = [0u8; 4096];
        let mut b = Builder::new(&mut buf, 0x4000_0000).unwrap();
        b.set_framebuffer(f);
        let n = b.finish();
        BootInfo::parse(&buf[..n]).unwrap().framebuffer()
    };
    assert_eq!(check(fb), Some(fb));
    assert_eq!(check(Framebuffer { format: 3, ..fb }), None, "формат не 32 бита RGB");
    assert_eq!(check(Framebuffer { stride: 100, ..fb }), None, "строка короче ширины");
    assert_eq!(check(Framebuffer { size: 4096, ..fb }), None, "буфер меньше кадра");
    assert_eq!(
        check(Framebuffer { base: !0xfff, ..fb }),
        None,
        "переполнение адреса"
    );
    assert_eq!(check(Framebuffer { base: 0, ..fb }), None);
    assert_eq!(check(Framebuffer { base: fb.base + 2, ..fb }), None, "не выровнен на 4");
    assert_eq!(check(Framebuffer { width: 0, ..fb }), None);
    assert_eq!(check(Framebuffer { height: 0, ..fb }), None);
    assert_eq!(check(Framebuffer { size: 2 << 30, ..fb }), None, "больше 1 ГиБ");
    // stride × height × 4 переполнил бы u64 без предела сторон.
    let huge = Framebuffer { width: 0x8000_0000, height: 0x8000_0000, stride: 0x8000_0000, ..fb };
    assert_eq!(check(huge), None, "стороны больше предела");
}
