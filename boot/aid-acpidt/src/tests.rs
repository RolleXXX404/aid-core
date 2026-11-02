use super::*;
use aid_fdt::Fdt;

const BASE: u64 = 0x1000_0000;
const RSDP_AT: u64 = BASE;
const XSDT_AT: u64 = BASE + 0x100;

/// Память прошивки для теста: таблицы по своим адресам в одном буфере.
struct Mem(&'static [u8]);

impl Mem {
    fn phys(&self) -> impl Fn(u64, usize) -> Option<&'static [u8]> + '_ {
        |addr, len| {
            let off = usize::try_from(addr.checked_sub(BASE)?).ok()?;
            self.0.get(off..off.checked_add(len)?)
        }
    }
}

fn fix_sum(t: &mut [u8], at: usize) {
    t[at] = 0;
    t[at] = 0u8.wrapping_sub(t.iter().fold(0u8, |s, &b| s.wrapping_add(b)));
}

fn sdt(sig: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut t = vec![0u8; HEADER];
    t[..4].copy_from_slice(sig);
    t[8] = 2;
    t[10..16].copy_from_slice(b"AIDTST");
    t[16..24].copy_from_slice(b"BOARD   ");
    t.extend_from_slice(body);
    let len = t.len() as u32;
    t[4..8].copy_from_slice(&len.to_le_bytes());
    fix_sum(&mut t, 9);
    t
}

fn gicc(mpidr: u64, gicr: u64, gicc_base: u64) -> Vec<u8> {
    let mut e = vec![0u8; 80];
    e[0] = 0x0b;
    e[1] = 80;
    e[12..16].copy_from_slice(&1u32.to_le_bytes());
    e[32..40].copy_from_slice(&gicc_base.to_le_bytes());
    e[60..68].copy_from_slice(&gicr.to_le_bytes());
    e[68..76].copy_from_slice(&mpidr.to_le_bytes());
    e
}

fn gicd(base: u64, version: u8) -> Vec<u8> {
    let mut e = vec![0u8; 24];
    e[0] = 0x0c;
    e[1] = 24;
    e[8..16].copy_from_slice(&base.to_le_bytes());
    e[20] = version;
    e
}

fn gicr(base: u64, len: u32) -> Vec<u8> {
    let mut e = vec![0u8; 16];
    e[0] = 0x0e;
    e[1] = 16;
    e[4..12].copy_from_slice(&base.to_le_bytes());
    e[12..16].copy_from_slice(&len.to_le_bytes());
    e
}

fn madt(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![0u8; 8];
    for e in entries {
        body.extend_from_slice(e);
    }
    sdt(b"APIC", &body)
}

/// GTDT: таймеры — защищённый, обычный, виртуальный, EL2 (GSIV, флаги).
fn gtdt(timers: [(u32, u32); 4]) -> Vec<u8> {
    let mut body = vec![0u8; 44];
    for (k, (gsiv, flags)) in timers.iter().enumerate() {
        body[12 + 8 * k..16 + 8 * k].copy_from_slice(&gsiv.to_le_bytes());
        body[16 + 8 * k..20 + 8 * k].copy_from_slice(&flags.to_le_bytes());
    }
    sdt(b"GTDT", &body)
}

fn spcr(kind: u8, addr: u64, gsiv: u32) -> Vec<u8> {
    let mut body = vec![0u8; 44];
    body[0] = kind;
    body[8..16].copy_from_slice(&addr.to_le_bytes());
    body[16] = 8;
    body[18..22].copy_from_slice(&gsiv.to_le_bytes());
    sdt(b"SPCR", &body)
}

/// DBG2 с одним портом PL011 по адресу `addr`.
fn dbg2(addr: u64) -> Vec<u8> {
    let mut body = vec![0u8; 8];
    body[..4].copy_from_slice(&44u32.to_le_bytes());
    body[4..8].copy_from_slice(&1u32.to_le_bytes());
    let mut e = vec![0u8; 38];
    e[1..3].copy_from_slice(&38u16.to_le_bytes());
    e[3] = 1;
    e[12..14].copy_from_slice(&0x8000u16.to_le_bytes());
    e[14..16].copy_from_slice(&3u16.to_le_bytes());
    e[18..20].copy_from_slice(&22u16.to_le_bytes());
    e[20..22].copy_from_slice(&34u16.to_le_bytes());
    e[26..34].copy_from_slice(&addr.to_le_bytes());
    body.extend_from_slice(&e);
    sdt(b"DBG2", &body)
}

fn fadt(arch: u16) -> Vec<u8> {
    let mut body = vec![0u8; 276 - HEADER];
    body[129 - HEADER..131 - HEADER].copy_from_slice(&arch.to_le_bytes());
    sdt(b"FACP", &body)
}

/// RSDP, XSDT и таблицы — в одном буфере.
fn firmware(tables: &[Vec<u8>]) -> Mem {
    let mut mem = vec![0u8; 0x100];
    let mut at = XSDT_AT + (HEADER + 8 * tables.len()) as u64;
    at = at.next_multiple_of(16);
    let mut addrs = Vec::new();
    let mut blob = Vec::new();
    for t in tables {
        addrs.extend_from_slice(&at.to_le_bytes());
        blob.push((at, t.clone()));
        at = (at + t.len() as u64).next_multiple_of(16);
    }
    let xsdt = sdt(b"XSDT", &addrs);
    mem[..8].copy_from_slice(b"RSD PTR ");
    mem[15] = 2;
    mem[20..24].copy_from_slice(&36u32.to_le_bytes());
    mem[24..32].copy_from_slice(&XSDT_AT.to_le_bytes());
    let mut rsdp = mem[..36].to_vec();
    fix_sum(&mut rsdp[..20], 8);
    fix_sum(&mut rsdp, 32);
    mem[..36].copy_from_slice(&rsdp);
    mem.extend_from_slice(&xsdt);
    for (addr, t) in blob {
        let off = (addr - BASE) as usize;
        mem.resize(off, 0);
        mem.extend_from_slice(&t);
    }
    Mem(Box::leak(mem.into_boxed_slice()))
}

fn dt(mem: &Mem) -> Vec<u8> {
    let a = parse(&mem.phys(), RSDP_AT).expect("таблицы разбираются");
    let mut out = vec![0u8; 64 << 10];
    let n = a.build_dt(&mut out).expect("дерево строится");
    out.truncate(n);
    out
}

fn qemu_like() -> Vec<Vec<u8>> {
    let mut m = vec![gicd(0x0800_0000, 3), gicr(0x080a_0000, 0x0f6_0000)];
    m.extend((0..4).map(|i| gicc(i, 0, 0)));
    vec![
        madt(&m),
        gtdt([(29, 0), (30, 0), (27, 0), (26, 0)]),
        spcr(3, 0x0900_0000, 33),
        fadt(1),
    ]
}

#[test]
fn qemu_like_tables_give_kernel_tree() {
    let blob = dt(&firmware(&qemu_like()));
    let fdt = Fdt::new(&blob).expect("FDT разбирается");
    let root = fdt.root();
    assert_eq!(
        root.property("model").and_then(|p| p.as_str()),
        Some("ACPI: AIDTSTBOARD")
    );
    let gic = fdt.find_compatible("arm,gic-v3").expect("GICv3");
    let regs: Vec<_> = gic.reg().collect();
    assert_eq!(regs, [(0x0800_0000, 0x1_0000), (0x080a_0000, 0x0f6_0000)]);
    let cpus = root.child("cpus").expect("cpus");
    let mpidrs: Vec<_> = cpus
        .children()
        .filter_map(|c| c.reg().next())
        .map(|r| r.0)
        .collect();
    assert_eq!(mpidrs, [0, 1, 2, 3]);
    let psci = fdt.find_compatible("arm,psci-1.0").expect("psci");
    assert_eq!(
        psci.property("method").and_then(|p| p.as_str()),
        Some("smc")
    );
    let timer = fdt.find_compatible("arm,armv8-timer").expect("таймер");
    let irqs: Vec<_> = timer
        .property("interrupts")
        .expect("interrupts")
        .cells()
        .collect();
    assert_eq!(irqs, [1, 13, 4, 1, 14, 4, 1, 11, 4, 1, 10, 4]);
    let chosen = root.child("chosen").expect("chosen");
    assert_eq!(
        chosen.property("stdout-path").and_then(|p| p.as_str()),
        Some("/serial@9000000")
    );
    let uart = fdt.find_compatible("arm,pl011").expect("PL011");
    assert_eq!(uart.name(), "serial@9000000");
    assert_eq!(uart.reg().next(), Some((0x0900_0000, 0x1000)));
}

/// Как, вероятно, у прошивки производителя: структуры GICR нет, редистрибьюторы — в GICC
/// (12 ЦП-ядер, кадры GICv4 по 256 КиБ), HVC, таймеры с фронтом и низким уровнем.
#[test]
fn redistributors_from_gicc_only() {
    let mut m = vec![gicd(0x0e01_0000, 4)];
    m.extend((0..12u64).map(|i| gicc(i << 8, 0x0e09_0000 + i * 0x4_0000, 0)));
    let blob = dt(&firmware(&[
        madt(&m),
        gtdt([(29, 1), (30, 2), (27, 3), (0, 0)]),
        fadt(3),
    ]));
    let fdt = Fdt::new(&blob).expect("FDT разбирается");
    let gic = fdt.find_compatible("arm,gic-v3").expect("GICv3");
    let regs: Vec<_> = gic.reg().collect();
    assert_eq!(regs[1], (0x0e09_0000, 0x30_0000));
    assert_eq!(
        fdt.root().child("cpus").expect("cpus").children().count(),
        12
    );
    assert!(
        fdt.root()
            .child("cpus")
            .expect("cpus")
            .child("cpu@b00")
            .is_some()
    );
    let psci = fdt.find_compatible("arm,psci-0.2").expect("psci");
    assert_eq!(
        psci.property("method").and_then(|p| p.as_str()),
        Some("hvc")
    );
    let irqs: Vec<_> = fdt
        .find_compatible("arm,armv8-timer")
        .and_then(|t| t.property("interrupts"))
        .expect("interrupts")
        .cells()
        .collect();
    // Фронт, фронт низкий, уровень низкий; EL2 без номера — ППИ 10 по SBSA.
    assert_eq!(irqs, [1, 13, 1, 1, 14, 8, 1, 11, 2, 1, 10, 4]);
    // Консоли в ACPI нет — и `stdout-path` нет.
    assert!(fdt.find_compatible("arm,pl011").is_none());
}

#[test]
fn gicv2_tree() {
    let mut m = vec![gicd(0x0800_0000, 2)];
    m.extend((0..2).map(|i| gicc(i, 0, 0x0801_0000)));
    let blob = dt(&firmware(&[madt(&m), fadt(1)]));
    let fdt = Fdt::new(&blob).expect("FDT разбирается");
    let gic = fdt.find_compatible("arm,gic-400").expect("GICv2");
    let regs: Vec<_> = gic.reg().collect();
    assert_eq!(regs, [(0x0800_0000, 0x1000), (0x0801_0000, 0x2000)]);
}

#[test]
fn odd_tables_are_refused_or_skipped_without_panic() {
    // SPCR с адресом 0 — консоль выключена.
    let mut t = qemu_like();
    t[2] = spcr(3, 0, 33);
    let a = parse(&firmware(&t).phys(), RSDP_AT).expect("разбор");
    assert!(a.uart().is_none());
    // Версия 0 при участке GICR — GICv3; неизвестная версия — отказ.
    let mut t = qemu_like();
    t[0] = madt(&[
        gicd(0x0800_0000, 0),
        gicr(0x080a_0000, 0x2_0000),
        gicc(0, 0, 0),
    ]);
    assert_eq!(
        parse(&firmware(&t).phys(), RSDP_AT)
            .map(|a| a.gic_version)
            .ok(),
        Some(3)
    );
    t[0] = madt(&[gicd(0x0800_0000, 9), gicc(0, 0, 0)]);
    assert!(parse(&firmware(&t).phys(), RSDP_AT).is_err());
    // Охват редистрибьюторов у конца адресного пространства — отказ, не переполнение.
    t[0] = madt(&[
        gicd(0x0800_0000, 3),
        gicc(0, 0x1000, 0),
        gicc(1, u64::MAX, 0),
    ]);
    assert!(parse(&firmware(&t).phys(), RSDP_AT).is_err());
    // Участки GICR у конца адресов и нулевой длины: слияние без переполнения.
    t[0] = madt(&[
        gicd(0x0800_0000, 3),
        gicr(0x0, 0),
        gicr(u64::MAX - 0xff, 0x100),
        gicr(0, 0x100),
        gicc(0, 0, 0),
    ]);
    let a = parse(&firmware(&t).phys(), RSDP_AT).expect("разбор");
    assert_eq!(a.redist, (u64::MAX - 0xff, 0x100));
    // Запись MADT нулевой длины обрывает обход; ЦП-ядра до неё — учтены, повтор — один раз.
    let mut zero = gicc(5, 0, 0);
    zero[1] = 0;
    t[0] = madt(&[
        gicd(0x0800_0000, 2),
        gicc(1, 0, 0x0801_0000),
        gicc(1, 0, 0x0801_0000),
        zero,
        gicc(7, 0, 0),
    ]);
    let a = parse(&firmware(&t).phys(), RSDP_AT).expect("разбор");
    assert_eq!(&a.cpus[..a.ncpus], &[1]);
    // Без MADT — отказ; RSDP с испорченной суммой — отказ.
    assert!(parse(&firmware(&[fadt(1)]).phys(), RSDP_AT).is_err());
    let good = firmware(&qemu_like());
    let mut bad = good.0.to_vec();
    bad[8] ^= 1;
    let bad = Mem(Box::leak(bad.into_boxed_slice()));
    assert!(parse(&bad.phys(), RSDP_AT).is_err());
}

#[test]
fn raw_tables_list_xsdt_and_its_tables() {
    let mem = firmware(&qemu_like());
    let sigs: Vec<_> = raw_tables(&mem.phys(), RSDP_AT)
        .expect("таблицы")
        .map(|t| [t[0], t[1], t[2], t[3]])
        .collect();
    assert_eq!(sigs, [*b"XSDT", *b"APIC", *b"GTDT", *b"SPCR", *b"FACP"]);
}

/// DSDT — по ссылке из FADT (`X_DSDT`), её нет в XSDT; она тоже сохраняется.
#[test]
fn raw_tables_include_dsdt_from_fadt() {
    let dsdt = sdt(b"DSDT", b"\x10\x20AML");
    let mut t = qemu_like();
    let end = (BASE + firmware(&t).0.len() as u64).next_multiple_of(16);
    let mut body = vec![0u8; 276 - HEADER];
    body[129 - HEADER..131 - HEADER].copy_from_slice(&1u16.to_le_bytes());
    body[140 - HEADER..148 - HEADER].copy_from_slice(&end.to_le_bytes());
    t[3] = sdt(b"FACP", &body);
    let mut mem = firmware(&t).0.to_vec();
    mem.resize((end - BASE) as usize, 0);
    mem.extend_from_slice(&dsdt);
    let mem = Mem(Box::leak(mem.into_boxed_slice()));
    let second = raw_tables(&mem.phys(), RSDP_AT)
        .expect("таблицы")
        .nth(1)
        .expect("есть");
    assert_eq!(second, &dsdt[..]);
}

/// SPCR нет (эталон CIX снимает его перед загрузкой ОС) — консоль из DBG2; `aid.uart` —
/// поверх таблиц.
#[test]
fn console_from_dbg2_and_override() {
    let mut t = qemu_like();
    t[2] = dbg2(0x040d_0000);
    let mut a = parse(&firmware(&t).phys(), RSDP_AT).expect("разбор");
    assert_eq!(a.uart(), Some((0x040d_0000, "DBG2")));
    a.set_uart(0x040e_0000);
    assert_eq!(a.uart(), Some((0x040e_0000, "aid.uart")));
    assert_eq!(a.uart_irq(), None);
    a.set_uart_irq(330);
    assert_eq!(a.uart_irq(), Some(330));
    let mut out = vec![0u8; 64 << 10];
    let n = a.build_dt(&mut out).expect("дерево");
    let fdt = Fdt::new(&out[..n]).expect("FDT");
    let uart = fdt.find_compatible("arm,pl011").expect("PL011");
    assert_eq!(uart.reg().next(), Some((0x040e_0000, 0x1000)));
    // Прерывание вручную (`aid.uart_irq`): GSIV 330 — SPI 298.
    let irq: Vec<_> = uart.property("interrupts").expect("interrupts").cells().collect();
    assert_eq!(irq, [0, 298, 4]);
    // SPCR есть — он главнее DBG2.
    let mut t = qemu_like();
    t.push(dbg2(0x040d_0000));
    let a = parse(&firmware(&t).phys(), RSDP_AT).expect("разбор");
    assert_eq!(a.uart(), Some((0x0900_0000, "SPCR")));
}

/// Испорченные DBG2: длина записи 0, смещение за концом, GAS за концом записи, огромный счётчик
/// — консоли нет, паники нет.
#[test]
fn hostile_dbg2_without_panic() {
    let good = dbg2(0x040d_0000);
    // (таблица, ожидаемая консоль): испорченные записи — нет консоли; огромный счётчик —
    // первая запись годная, дальше обход обрывается на границе таблицы.
    let mut cases: Vec<(Vec<u8>, Option<(u64, &str)>)> = Vec::new();
    let mut zero_len = good.clone();
    zero_len[44 + 1] = 0;
    zero_len[44 + 2] = 0;
    cases.push((zero_len, None));
    let mut far = good.clone();
    far[36..40].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    cases.push((far, None));
    let mut gas_out = good.clone();
    gas_out[44 + 18..44 + 20].copy_from_slice(&0x7000u16.to_le_bytes());
    cases.push((gas_out, None));
    let mut many = good.clone();
    many[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    cases.push((many, Some((0x040d_0000, "DBG2"))));
    for (mut t, want) in cases {
        fix_sum(&mut t, 9);
        let mut tables = qemu_like();
        tables[2] = t;
        let a = parse(&firmware(&tables).phys(), RSDP_AT).expect("разбор");
        assert_eq!(a.uart(), want);
    }
}
