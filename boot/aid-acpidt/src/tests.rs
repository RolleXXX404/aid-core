// SPDX-License-Identifier: Apache-2.0
use super::*;
use aid_fdt::Fdt;

mod affinity;
mod devices;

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
    // У сохранённой XSDT меняются адреса таблиц, но OEM ID и OEM Table ID
    // нужны исходные. По ним real_board_tables выбирает проверки платы.
    let (oem, tables) = match tables.split_first() {
        Some((x, rest)) if x.starts_with(b"XSDT") => (x.get(10..24), rest),
        _ => (None, tables),
    };
    // В дампе физические адреса уже не действуют. DSDT лежит отдельно, по ссылке из FADT.
    let dsdt = tables.iter().find(|t| t.starts_with(b"DSDT"));
    let entries = tables.iter().filter(|t| !t.starts_with(b"DSDT"));
    let mut at = XSDT_AT + (HEADER + 8 * entries.clone().count()) as u64;
    at = at.next_multiple_of(16);
    let mut addrs = Vec::new();
    let mut blob = Vec::new();
    let dsdt_at = at;
    if let Some(t) = dsdt {
        blob.push((at, t.clone()));
        at = (at + t.len() as u64).next_multiple_of(16);
    }
    for mut t in entries.cloned() {
        if dsdt.is_some() && t.starts_with(b"FACP") && t.len() >= 148
            && t.iter().fold(0u8, |s, &b| s.wrapping_add(b)) == 0
        {
            t[140..148].copy_from_slice(&dsdt_at.to_le_bytes());
            fix_sum(&mut t, 9);
        }
        addrs.extend_from_slice(&at.to_le_bytes());
        let len = t.len();
        blob.push((at, t));
        at = (at + len as u64).next_multiple_of(16);
    }
    let mut xsdt = sdt(b"XSDT", &addrs);
    if let Some(oem) = oem {
        xsdt[10..24].copy_from_slice(oem);
        fix_sum(&mut xsdt, 9);
    }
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
    // (таблица, ожидаемая консоль: адрес и вид).
    type Case = (Vec<u8>, Option<(u64, &'static str)>);
    let mut cases: Vec<Case> = Vec::new();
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

const PKG: u32 = 1;
const UIDV: u32 = 2;
const THR: u32 = 4;
const LEAF: u32 = 8;
const IDENT: u32 = 16;

fn gicc_uid(mpidr: u64, uid: u32) -> Vec<u8> {
    let mut e = gicc(mpidr, 0, 0);
    e[8..12].copy_from_slice(&uid.to_le_bytes());
    e
}

fn its(base: u64, id: u32) -> Vec<u8> {
    let mut e = vec![0u8; 20];
    e[0] = 0x0f;
    e[1] = 20;
    e[4..8].copy_from_slice(&id.to_le_bytes());
    e[8..16].copy_from_slice(&base.to_le_bytes());
    e
}

/// PPTT из узлов процессорной иерархии (флаги, родитель — смещение в таблице, UID); узел —
/// 20 байт, k-й лежит по смещению 36 + 20·k.
fn pptt_raw(nodes: &[(u32, u32, u32)]) -> Vec<u8> {
    let mut body = Vec::new();
    for &(flags, parent, uid) in nodes {
        let mut n = vec![0u8; 20];
        n[1] = 20;
        n[4..8].copy_from_slice(&flags.to_le_bytes());
        n[8..12].copy_from_slice(&parent.to_le_bytes());
        n[12..16].copy_from_slice(&uid.to_le_bytes());
        body.extend_from_slice(&n);
    }
    sdt(b"PPTT", &body)
}

/// То же, родитель — номер узла (`None` — корень).
fn pptt(nodes: &[(u32, Option<usize>, u32)]) -> Vec<u8> {
    let raw: Vec<(u32, u32, u32)> = nodes
        .iter()
        .map(|&(f, p, u)| (f, p.map_or(0, |k| (HEADER + 20 * k) as u32), u))
        .collect();
    pptt_raw(&raw)
}

/// Как Orange Pi 6 Plus (CIX P1): 12 ЦП-ядер, UID 0..11, пакет и пять кластеров — пары A720
/// (UID 0–1, 6–7, 8–9, 10–11) и четвёрка A520 (UID 2–5); ITS 0x0e050000.
const CIX_MPIDR: [u64; 12] = [0xa00, 0xb00, 0x0, 0x100, 0x200, 0x300, 0x400, 0x500, 0x600, 0x700, 0x800, 0x900];

fn cix_pptt() -> Vec<u8> {
    let mut nodes = vec![(PKG | UIDV, None, 0)];
    nodes.extend((1..=5).map(|u| (UIDV | IDENT, Some(0), u)));
    let cluster_of = [1, 1, 2, 2, 2, 2, 3, 3, 4, 4, 5, 5];
    nodes.extend((0..12u32).map(|u| (UIDV | LEAF | IDENT, Some(cluster_of[u as usize]), u)));
    pptt(&nodes)
}

fn cix_like(pptt_table: Vec<u8>) -> Vec<Vec<u8>> {
    let mut m = vec![gicd(0x0e01_0000, 4), gicr(0x0e09_0000, 0x30_0000)];
    m.extend(CIX_MPIDR.iter().enumerate().map(|(i, &mp)| gicc_uid(mp, i as u32)));
    m.push(its(0x0e05_0000, 0));
    vec![madt(&m), pptt_table, gtdt([(29, 2), (30, 2), (27, 2), (26, 2)]), fadt(1)]
}

/// MPIDR ЦП-ядер каждого кластера из `cpu-map` (по фазандлам `cpu`).
fn clusters_of(fdt: &Fdt<'_>) -> Vec<Vec<u64>> {
    let map = fdt.find_node("/cpus/cpu-map/socket0").expect("socket0");
    map.children()
        .map(|cl| {
            cl.children()
                .map(|core| {
                    let ph = core.property("cpu").and_then(|p| p.as_u32()).expect("cpu");
                    fdt.node_by_phandle(ph).and_then(|n| n.reg().next()).expect("ЦП-ядро").0
                })
                .collect()
        })
        .collect()
}

#[test]
fn pptt_gives_cpu_map_and_madt_its_gives_msi_controller() {
    let mem = firmware(&cix_like(cix_pptt()));
    assert!(parse(&mem.phys(), RSDP_AT).unwrap().has_topology());
    let blob = dt(&mem);
    let fdt = Fdt::new(&blob).expect("FDT");
    assert_eq!(
        clusters_of(&fdt),
        [vec![0xa00, 0xb00], vec![0x0, 0x100, 0x200, 0x300], vec![0x400, 0x500], vec![0x600, 0x700], vec![0x800, 0x900]]
    );
    let its = fdt.find_compatible("arm,gic-v3-its").expect("ITS");
    assert_eq!(its.reg().next(), Some((0x0e05_0000, 0x2_0000)));
    assert!(its.property("msi-controller").is_some());
    // Без PPTT — дерево без cpu-map (ядро угадает по MPIDR), ITS остаётся.
    let mut no_pptt = cix_like(cix_pptt());
    no_pptt.remove(1);
    let blob = dt(&firmware(&no_pptt));
    let fdt = Fdt::new(&blob).unwrap();
    assert!(fdt.find_node("/cpus/cpu-map").is_none());
    assert!(fdt.find_compatible("arm,gic-v3-its").is_some());
}

#[test]
fn pptt_threads_become_thread_nodes() {
    // Пакет → два ядра (не листья) → по два потока-листа (UID 0..3); MPIDR с MT.
    let nodes = [
        (PKG, None, 0),
        (0, Some(0), 0),
        (0, Some(0), 0),
        (UIDV | LEAF | THR, Some(1), 0),
        (UIDV | LEAF | THR, Some(1), 1),
        (UIDV | LEAF | THR, Some(2), 2),
        (UIDV | LEAF | THR, Some(2), 3),
    ];
    let mt = 1u64 << 24;
    let mut m = vec![gicd(0x0800_0000, 3), gicr(0x080a_0000, 0x10_0000)];
    m.extend([mt, mt | 1, mt | 0x100, mt | 0x101].iter().enumerate().map(|(i, &mp)| gicc_uid(mp, i as u32)));
    let blob = dt(&firmware(&[madt(&m), pptt(&nodes), fadt(1)]));
    let fdt = Fdt::new(&blob).unwrap();
    for path in [
        "/cpus/cpu-map/socket0/cluster0/core0/thread0",
        "/cpus/cpu-map/socket0/cluster0/core0/thread1",
        "/cpus/cpu-map/socket0/cluster0/core1/thread1",
    ] {
        assert!(fdt.find_node(path).is_some(), "{path}");
    }
    assert!(fdt.find_node("/cpus/cpu-map/socket0/cluster1").is_none());
}

#[test]
fn hostile_pptt_falls_back_without_panic() {
    let leaf = UIDV | LEAF;
    let mut cases: Vec<Vec<u8>> = Vec::new();
    // Цикл родителей: кластер ↔ кластер, без пакета.
    let mut cyc = vec![(UIDV, (HEADER + 20) as u32, 100), (UIDV, HEADER as u32, 101)];
    cyc.extend((0..12u32).map(|u| (leaf, HEADER as u32, u)));
    cases.push(pptt_raw(&cyc));
    // Родитель за концом таблицы.
    cases.push(pptt_raw(&(0..12u32).map(|u| (leaf, 0xffff_0000, u)).collect::<Vec<_>>()));
    // У ЦП-ядра (UID 11) нет листа.
    cases.push(pptt(&(0..11u32).map(|u| (leaf, None, u)).collect::<Vec<_>>()));
    // Два листа без потоков на одном ядре? Нет — один лист на два UID: ЦП-ядра совпали.
    let mut dup = cix_pptt();
    // Лист UID 11 переименовать в UID 10: у UID 11 листа нет, а UID 10 — два листа.
    let off = dup.len() - 20 + 12;
    dup[off..off + 4].copy_from_slice(&10u32.to_le_bytes());
    fix_sum(&mut dup, 9);
    cases.push(dup);
    // Короткий узел (длина 8) — обход прерывается, листьев не хватает.
    let mut short = cix_pptt();
    short[HEADER + 1] = 8;
    fix_sum(&mut short, 9);
    cases.push(short);
    // Лист UID 11 без флага «UID действителен»: его UID не в счёт — у ЦП-ядра нет листа.
    let mut no_uid = cix_pptt();
    let off = no_uid.len() - 20 + 4;
    no_uid[off..off + 4].copy_from_slice(&LEAF.to_le_bytes());
    fix_sum(&mut no_uid, 9);
    cases.push(no_uid);
    // Родитель листьев — узел кэша (тип 1), а не процессорной иерархии.
    let mut cache_parent = pptt(&(0..12u32).map(|u| (leaf, Some(12), u)).collect::<Vec<_>>());
    let mut cache = vec![0u8; 24];
    cache[0] = 1;
    cache[1] = 24;
    cache_parent.extend_from_slice(&cache);
    let len = cache_parent.len() as u32;
    cache_parent[4..8].copy_from_slice(&len.to_le_bytes());
    fix_sum(&mut cache_parent, 9);
    cases.push(cache_parent);
    for (i, p) in cases.into_iter().enumerate() {
        let mem = firmware(&cix_like(p));
        let a = parse(&mem.phys(), RSDP_AT).expect("MADT разбирается");
        assert!(!a.has_topology(), "случай {i}");
        let blob = dt(&mem);
        assert!(Fdt::new(&blob).unwrap().find_node("/cpus/cpu-map").is_none(), "случай {i}");
    }
}

/// Для реального дампа требуем целые таблицы до конца файла.
/// Фаззер отдельно работает с произвольными префиксами через split.
fn board_firmware(blob: &[u8]) -> Mem {
    let tables = split(blob);
    assert!(tables.first().is_some_and(|x| x.starts_with(b"XSDT")));
    assert_eq!(tables.iter().map(Vec::len).sum::<usize>(), blob.len());
    for t in &tables {
        assert_eq!(t.iter().fold(0u8, |s, &b| s.wrapping_add(b)), 0, "ACPI {:?}", &t[..4]);
    }
    firmware(&tables)
}

#[test]
fn offline_dump_reuses_firmware_decoder_with_no_physical_pointers() {
    let mut seeds = Vec::new();
    for parts in [qemu_like(), cix_like(cix_pptt()), devices::pci_tables()] {
        let mem = firmware(&parts);
        let blob: Vec<_> = raw_tables(&mem.phys(), RSDP_AT)
            .unwrap()
            .flatten()
            .copied()
            .collect();
        let replay = parse_dump(&blob, |_, _, _| None).unwrap();
        let mut out = vec![0; 128 << 10];
        let n = replay.build_dt(&mut out).unwrap();
        assert_eq!(&out[..n], dt(&mem));
        for i in [0, 1, HEADER, blob.len() - 1] {
            assert!(parse_dump(&blob[..i], |_, _, _| None).is_err());
        }
        let mut bad = blob.clone();
        bad[9] ^= 1;
        assert!(parse_dump(&bad, |_, _, _| None).is_err());
        let mut bad = blob.clone();
        bad.extend_from_slice(&parts[0]);
        assert!(parse_dump(&bad, |_, _, _| None).is_err());
        seeds.push(blob);
    }
    if let Ok(path) = std::env::var("AID_ACPI_BIN") {
        let blob = std::fs::read(path).expect("ACPI.BIN");
        let replay = parse_dump(&blob, |_, _, _| None).expect("повтор ACPI.BIN");
        if replay.oem().starts_with(b"CIXTEK") {
            assert_eq!(replay.cpus().len(), 12);
            assert_eq!(replay.uart(), Some((0x040d_0000, "DBG2")));
            assert_eq!(replay.uart_irq(), Some(330));
            for i in 0..4 {
                let mut a = parse_dump(&blob, |_, _, _| None).unwrap();
                a.set_uart(0x040b_0000 + (i << 16));
                assert_eq!(a.uart_irq(), Some(328 + i as u32));
            }
            assert_eq!(
                replay.watchdog(),
                Some(Watchdog {
                    control: 0x1600_3000,
                    refresh: 0x1600_8000,
                    gsiv: 408,
                    flags: 0
                })
            );
        }
        seeds.push(blob);
    }
    aid_mutfuzz::run(
        "acpi-dump",
        &seeds,
        1000,
        |rng, b| fix_sums(rng, b),
        |blob| {
            if let Ok(a) = parse_dump(blob, |_, _, _| None) {
                let mut out = vec![0; 128 << 10];
                if let Ok(n) = a.build_dt(&mut out) {
                    Fdt::new(&out[..n]).unwrap();
                }
            }
        },
    );
}

#[test]
fn replay_preserves_the_xsdt_oem_used_for_board_checks() {
    let mem = firmware(&cix_like(cix_pptt()));
    let mut blob: Vec<u8> = raw_tables(&mem.phys(), RSDP_AT)
        .unwrap()
        .flatten()
        .copied()
        .collect();
    let len = u32_at(&blob, 4) as usize;
    blob[10..24].copy_from_slice(b"CIXTEKSKY1EDK2");
    fix_sum(&mut blob[..len], 9);
    let replay = board_firmware(&blob);
    let a = parse(&replay.phys(), RSDP_AT).unwrap();
    assert_eq!(&a.oem, b"CIXTEKSKY1EDK2");
    assert!(a.has_topology());
}

/// Мост на настоящих таблицах платы: `AID_ACPI_BIN=<ACPI.BIN>` (сохраняет `aid-boot` в режиме
/// журнала) и `cargo test -p aid-acpidt -- --ignored real_board`. Печатает итог; для Orange Pi 6
/// Plus сверяет пять кластеров и ITS.
#[test]
#[ignore]
fn real_board_tables() {
    let Ok(path) = std::env::var("AID_ACPI_BIN") else {
        return;
    };
    let blob = std::fs::read(path).expect("ACPI.BIN");
    let mem = board_firmware(&blob);
    let a = parse(&mem.phys(), RSDP_AT).expect("таблицы платы");
    println!("OEM {}", String::from_utf8_lossy(&a.oem));
    let dtb = dt(&mem);
    let fdt = Fdt::new(&dtb).unwrap();
    let clusters = clusters_of(&fdt);
    let its = fdt.find_compatible("arm,gic-v3-its").and_then(|n| n.reg().next());
    println!("топология: {}; кластеры: {clusters:x?}; ITS: {its:x?}", a.has_topology());
    for kind in ["virtio,mmio", "pci-host-ecam-generic", "arm,smmu-v3"] {
        let count = fdt.nodes().filter(|e| e.node.is_compatible(kind)).count();
        println!("{kind} — {count}");
    }
    let domains = fdt.nodes().filter(|e| e.node.property("numa-node-id").is_some()).count();
    println!("узлов DT с привязкой к NUMA — {domains}");
    if a.oem.starts_with(b"CIXTEK") {
        assert_eq!(
            clusters,
            [vec![0xa00, 0xb00], vec![0x0, 0x100, 0x200, 0x300], vec![0x400, 0x500], vec![0x600, 0x700], vec![0x800, 0x900]]
        );
        assert_eq!(its, Some((0x0e05_0000, 0x2_0000)));
        // PMU прошивка CIX описывает: прерывание 23 (PPI 7) у всех ЦП-ядер — узел есть.
        assert_eq!(pmu_node(&dtb), Some(vec![1, 7, 4]));
    }
}

#[test]
fn pptt_matches_cpus_by_madt_uid_not_by_order() {
    // GICC в MADT — в обратном порядке, UID — прежние: кластеры те же.
    let mut m = vec![gicd(0x0e01_0000, 4), gicr(0x0e09_0000, 0x30_0000)];
    m.extend(CIX_MPIDR.iter().enumerate().rev().map(|(i, &mp)| gicc_uid(mp, i as u32)));
    let blob = dt(&firmware(&[madt(&m), cix_pptt(), fadt(1)]));
    let mut got = clusters_of(&Fdt::new(&blob).unwrap());
    for c in &mut got {
        c.sort_unstable();
    }
    got.sort_unstable();
    let mut want = vec![vec![0x0, 0x100, 0x200, 0x300], vec![0x400, 0x500], vec![0x600, 0x700], vec![0x800, 0x900], vec![0xa00, 0xb00]];
    want.sort_unstable();
    assert_eq!(got, want);
    // Два ЦП-ядра с одним UID — на одном листе: PPTT противоречив, cpu-map нет.
    let mut m = vec![gicd(0x0e01_0000, 4), gicr(0x0e09_0000, 0x30_0000)];
    m.extend(CIX_MPIDR.iter().enumerate().map(|(i, &mp)| gicc_uid(mp, (i as u32).min(10))));
    let mem = firmware(&[madt(&m), cix_pptt(), fadt(1)]);
    assert!(!parse(&mem.phys(), RSDP_AT).unwrap().has_topology());
}

/// Таблицы подряд, включая заголовок XSDT. Предел взят из save_acpi загрузчика.
fn split(blob: &[u8]) -> Vec<Vec<u8>> {
    let mut tables = Vec::new();
    let mut off = 0;
    while off + HEADER <= blob.len() && tables.len() < 64 {
        let len = u32_at(blob, off + 4) as usize;
        if len < HEADER || off + len > blob.len() {
            break;
        }
        tables.push(blob[off..off + len].to_vec());
        off += len;
    }
    tables
}

/// Пересчитать суммы таблиц блоба (иначе мост отбросил бы почти всё на первой проверке); один
/// вход из восьми — с суммами как есть.
fn fix_sums(rng: &mut aid_mutfuzz::Rng, blob: &mut [u8]) {
    if rng.below(8) == 0 {
        return;
    }
    let mut off = 0;
    while off + HEADER <= blob.len() {
        let len = u32_at(blob, off + 4) as usize;
        if len < HEADER || off + len > blob.len() {
            break;
        }
        fix_sum(&mut blob[off..off + len], 9);
        off += len;
    }
}

/// Мутационный фаззер (S6): таблицы прошивки — недоверенный ввод; разбор, сборка дерева и разбор
/// дерева ядром (`aid-fdt`) не паникуют. Исходные — синтетика (QEMU, CIX, SMT) и, если дан,
/// `ACPI.BIN` платы (`AID_ACPI_BIN`).
#[test]
fn mutational_fuzz_bridge_without_panic() {
    let mut seeds: Vec<Vec<u8>> = [
        qemu_like(), cix_like(cix_pptt()), devices::virtio_tables(), devices::pci_tables(),
        affinity::tables(&[]),
    ].iter().map(|ts| ts.concat()).collect();
    if let Ok(path) = std::env::var("AID_ACPI_BIN") {
        seeds.push(std::fs::read(path).expect("ACPI.BIN"));
    }
    aid_mutfuzz::run("acpidt", &seeds, 3000, |rng, blob| fix_sums(rng, blob), |blob| {
        let mem = firmware(&split(blob));
        let Ok(a) = parse(&mem.phys(), RSDP_AT) else {
            return;
        };
        let mut out = vec![0u8; 64 << 10];
        if let Ok(n) = a.build_dt(&mut out) {
            let fdt = Fdt::new(&out[..n]).expect("мост строит разбираемое дерево");
            for e in fdt.nodes() {
                let _ = (e.node.reg().count(), e.node.compatible().count(), e.node.children().count());
            }
        }
    });
}

/// GICC с прерыванием PMU (Performance Interrupt GSIV, смещение 20).
fn gicc_pmu(mpidr: u64, gsiv: u32) -> Vec<u8> {
    let mut e = gicc(mpidr, 0, 0);
    e[20..24].copy_from_slice(&gsiv.to_le_bytes());
    e
}

/// Узел PMU в дереве моста: (совместимость, ячейки interrupts).
fn pmu_node(dtb: &[u8]) -> Option<Vec<u32>> {
    let fdt = Fdt::new(dtb).unwrap();
    let n = fdt.find_compatible("arm,armv8-pmuv3")?;
    Some(n.property("interrupts").map(|p| p.cells().collect()).unwrap_or_default())
}

#[test]
fn pmu_node_only_when_every_cpu_describes_it() {
    // QEMU: у всех GICC прерывание PMU 23 (PPI 7) — узел есть, уровень.
    let mut m = vec![gicd(0x0800_0000, 3), gicr(0x080a_0000, 0x0f6_0000)];
    m.extend((0..4).map(|i| gicc_pmu(i, 23)));
    let with = vec![madt(&m), gtdt([(29, 2), (30, 2), (27, 2), (26, 2)]), fadt(1)];
    assert_eq!(pmu_node(&dt(&firmware(&with))), Some(vec![1, 7, 4]));
    // Поле 0 у всех (синтетика CIX без PMU) — прошивка PMU не отдаёт, узла нет (ядро PMU не
    // трогает).
    assert_eq!(pmu_node(&dt(&firmware(&cix_like(cix_pptt())))), None);
    // Описан не у всех ЦП-ядер — тоже нет.
    let mut part = vec![gicd(0x0800_0000, 3), gicr(0x080a_0000, 0x0f6_0000)];
    part.extend((0..3).map(|i| gicc_pmu(i, 23)));
    part.push(gicc_pmu(3, 0));
    let partial = vec![madt(&part), gtdt([(29, 2), (30, 2), (27, 2), (26, 2)]), fadt(1)];
    assert_eq!(pmu_node(&dt(&firmware(&partial))), None);
    // Разные номера (SPI на ЦП-ядро) — узел есть, но без общего прерывания.
    let mut spi = vec![gicd(0x0800_0000, 3), gicr(0x080a_0000, 0x0f6_0000)];
    spi.extend((0..4).map(|i| gicc_pmu(i, 100 + i as u32)));
    let spis = vec![madt(&spi), gtdt([(29, 2), (30, 2), (27, 2), (26, 2)]), fadt(1)];
    assert_eq!(pmu_node(&dt(&firmware(&spis))), Some(vec![]));
}
