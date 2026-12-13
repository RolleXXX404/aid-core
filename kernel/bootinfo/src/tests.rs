// SPDX-License-Identifier: Apache-2.0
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

#[test]
fn ram_pattern_survives_only_where_untouched() {
    let base = 0x8_0000_0000u64;
    let mut buf = vec![0u8; 4096];
    memlog::fill_pattern(&mut buf, base, 7);
    let s = memlog::check_pattern(&buf, base, 7);
    assert_eq!((s.words, s.intact, s.zeros, s.ones, s.first_bad), (512, 512, 0, 0, None));
    // Другой запуск (метка) и другой адрес — узор не тот: старое содержимое за сохранность
    // не сходит.
    assert_eq!(memlog::check_pattern(&buf, base, 8).intact, 0);
    assert_eq!(memlog::check_pattern(&buf, base + 8, 7).intact, 0);
    // Нули (ОЗУ очищено) и единицы — не узор, и их видно отдельно.
    let z = memlog::check_pattern(&[0u8; 64], base, 7);
    assert_eq!((z.intact, z.zeros, z.ones), (0, 8, 0));
    let o = memlog::check_pattern(&[0xffu8; 64], base, 7);
    assert_eq!((o.intact, o.zeros, o.ones), (0, 0, 8));
    // Затёрт кусок в середине: первое несовпадение — смещение, ожидаемое и найденное слово.
    buf[1000..1100].fill(0xff);
    let s = memlog::check_pattern(&buf, base, 7);
    let off = 1000 / 8 * 8;
    let mut found = [0u8; 8];
    found.copy_from_slice(&buf[off..off + 8]);
    assert_eq!(
        s.first_bad,
        Some(memlog::Mismatch {
            offset: off as u64,
            expected: memlog::pattern_word(base + off as u64, 7),
            found: u64::from_le_bytes(found),
        })
    );
    assert_eq!(s.intact, 512 - 13);
    // Слова 125..=136 затёрты целиком, слово 137 — наполовину (не «единицы»).
    assert_eq!(s.ones, 12);
    assert_eq!(s.percent(), Some((512 - 13) * 100 / 512));
    // Хвост короче слова не проверяется и не портится; пусто — доли нет.
    let mut odd = vec![0xaau8; 21];
    memlog::fill_pattern(&mut odd, base, 1);
    assert_eq!(&odd[16..], &[0xaa; 5]);
    assert_eq!(memlog::check_pattern(&odd, base, 1).words, 2);
    assert_eq!(memlog::check_pattern(&[], base, 1).percent(), None);
}

#[test]
fn pending_parses_buffer_probes_and_ramtest_stage() {
    let text = b"0x80000000 0x100000 0x5\nprobe 0xf0000000 0x10000\nprobe 0x1f0000000 0x10000\nramtest reset2\n";
    let p = memlog::parse_pending(text, 1 << 20, 64 << 10).expect("PENDING");
    assert_eq!((p.addr, p.size, p.id), (0x8000_0000, 0x10_0000, 5));
    assert_eq!(p.probes(), &[(0xf000_0000, 0x1_0000), (0x1_f000_0000, 0x1_0000)]);
    assert_eq!(p.ramtest, Some(memlog::RamTest::Reset2));
    // Старый формат — одна строка.
    let old = memlog::parse_pending(b"0x80000000 0x100000 0x1\n", 1 << 20, 64 << 10).unwrap();
    assert_eq!((old.probes().len(), old.ramtest), (0, None));
}

#[test]
fn pending_rejects_or_skips_hostile_input() {
    let parse = |t: &[u8]| memlog::parse_pending(t, 1 << 20, 64 << 10);
    // Испорченная первая строка, буфер не по странице, размер вне пределов, переполнение.
    for bad in [
        &b""[..],
        b"zz 0x100000 0x1",
        b"0x80000001 0x100000 0x1",
        b"0x80000000 0x10 0x1",
        b"0x80000000 0x200000 0x1",
        b"0xfffffffffffff000 0x100000 0x1",
        b"\xff\xfe",
    ] {
        assert!(parse(bad).is_none(), "{bad:?}");
    }
    // Плохие участки пропускаются, лишние — тоже; неизвестный этап — не этап.
    let mut text = b"0x80000000 0x100000 0x1\nprobe 0x1000 0x0\nprobe 0x1001 0x1000\nprobe 0x2000 0x20000\nprobe 0xfffffffffffff000 0x10000\nprobe 0x3000\nramtest boom\n".to_vec();
    for i in 0..(memlog::PROBES_MAX + 3) {
        text.extend_from_slice(format!("probe {:#x} 0x1000\n", 0x10_0000 * (i + 1)).as_bytes());
    }
    let p = parse(&text).unwrap();
    assert_eq!(p.probes().len(), memlog::PROBES_MAX);
    assert_eq!(p.probes()[0], (0x10_0000, 0x1000));
    assert_eq!(p.ramtest, None);
}

#[test]
fn ramtest_stages_in_order() {
    use memlog::RamTest;
    let mut seen = Vec::new();
    let mut s = Some(RamTest::FIRST);
    while let Some(stage) = s {
        assert_eq!(RamTest::parse(stage.name()), Some(stage));
        seen.push(stage);
        s = stage.next();
    }
    assert_eq!(
        seen,
        [RamTest::UefiWarm, RamTest::Reset2, RamTest::PsciReset, RamTest::UefiCold]
    );
    assert_eq!(RamTest::parse("warm"), None);
}

/// Мутационный фаззер (S6): BootInfo, заголовок журнала в ОЗУ (его могла затереть прошивка) и
/// `PENDING.TXT` с тома — недоверенный ввод.
#[test]
fn mutational_fuzz_never_panics() {
    let mut buf = [0u8; 512];
    let n = build(&mut buf);
    aid_mutfuzz::run("bootinfo", &[buf[..n].to_vec()], 3000, aid_mutfuzz::as_is, |b| {
        if let Ok(i) = BootInfo::parse(b) {
            let _ = (i.size(), i.flags(), i.dtb(), i.acpi_rsdp(), i.bundle(), i.cmdline(), i.rng_seed());
            let _ = (i.entry_el(), i.framebuffer(), i.log(), i.regions().count());
        }
    });
    aid_mutfuzz::run("memlog", &[memlog::header(100).to_vec()], 2000, aid_mutfuzz::as_is, |h| {
        let _ = memlog::parse(h, 100);
    });
    let pending = b"0x40000000 0x100000 0x1234
probe 0x50000000 0x2000
ramtest uefi-warm
".to_vec();
    aid_mutfuzz::run("pending", &[pending], 3000, aid_mutfuzz::as_is, |f| {
        if let Some(p) = memlog::parse_pending(f, 1 << 24, 1 << 20) {
            let _ = p.probes().len();
        }
    });
}
