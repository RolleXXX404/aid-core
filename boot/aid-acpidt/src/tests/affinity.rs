// SPDX-License-Identifier: Apache-2.0
use super::*;

fn cpu(uid: u32, domain: u32) -> Vec<u8> {
    let mut e = vec![3, 18];
    e.extend_from_slice(&domain.to_le_bytes());
    e.extend_from_slice(&uid.to_le_bytes());
    e.extend_from_slice(&1u32.to_le_bytes());
    e.extend_from_slice(&0u32.to_le_bytes());
    e
}

fn memory(base: u64, size: u64, domain: u32, flags: u32) -> Vec<u8> {
    let mut e = vec![1, 40];
    e.extend_from_slice(&domain.to_le_bytes());
    e.extend_from_slice(&[0, 0]);
    e.extend_from_slice(&base.to_le_bytes());
    e.extend_from_slice(&size.to_le_bytes());
    e.extend_from_slice(&0u32.to_le_bytes());
    e.extend_from_slice(&flags.to_le_bytes());
    e.extend_from_slice(&0u64.to_le_bytes());
    e
}

pub(super) fn tables(extra: &[u8]) -> Vec<Vec<u8>> {
    let mut body = vec![0; 12];
    body[0] = 1;
    body.extend(cpu(99, 2));
    body.extend(cpu(42, 17));
    body.extend(memory(0x4000_0000, 0x1000_0000, 2, 1));
    body.extend(memory(0x1_8000_0000, 0x2000_0000, 17, 1));
    body.extend(memory(0x4000_0000, 0x1000_0000, 17, 0)); // выключена
    body.extend_from_slice(&[4, 12, 17, 0, 0, 0, 0, 0, 7, 0, 0, 0]);
    body.extend_from_slice(extra);
    let mut t = qemu_like();
    t[0] = madt(&[
        gicd(0x800_0000, 3),
        gicr(0x80a_0000, 0xf6_0000),
        gicc_uid(0x100, 42),
        gicc_uid(0x200, 99),
        its(0x808_0000, 7),
    ]);
    t.insert(0, sdt(b"SRAT", &body));
    t
}

#[test]
fn srat_domains_follow_madt_ids_and_enabled_memory() {
    let blob = dt(&firmware(&tables(&[])));
    let fdt = Fdt::new(&blob).unwrap();
    let domain = |n: aid_fdt::Node<'_>| n.property("numa-node-id").and_then(|p| p.as_u32());
    let cpus = fdt.find_node("/cpus").unwrap();
    assert_eq!(domain(cpus.child("cpu@100").unwrap()), Some(17));
    assert_eq!(domain(cpus.child("cpu@200").unwrap()), Some(2));
    assert_eq!(
        domain(fdt.find_compatible("arm,gic-v3-its").unwrap()),
        Some(17)
    );
    let memory: Vec<_> = fdt
        .root()
        .children()
        .filter(|n| n.device_type() == Some("memory"))
        .map(|n| (domain(n), n.reg().next().unwrap()))
        .collect();
    assert_eq!(
        memory,
        [
            (Some(2), (0x4000_0000, 0x1000_0000)),
            (Some(17), (0x1_8000_0000, 0x2000_0000)),
        ]
    );
}

#[test]
fn srat_is_optional_and_contradictions_discard_the_whole_map() {
    for extra in [
        cpu(42, 3),
        memory(0x4000_4000, 0x1000, 4, 1),
        memory(u64::MAX - 0xfff, 0x2000, 4, 1),
        vec![3, 0],
        vec![1, 40, 0],
    ] {
        let blob = dt(&firmware(&tables(&extra)));
        let fdt = Fdt::new(&blob).unwrap();
        assert!(fdt.find_node("/cpus/cpu@100").is_some());
        assert!(
            !fdt.nodes()
                .any(|e| e.node.property("numa-node-id").is_some())
        );
        assert!(!fdt.nodes().any(|e| e.node.device_type() == Some("memory")));
    }
}

#[test]
fn fuzz_srat_entries() {
    let seed = tables(&[]).remove(0);
    aid_mutfuzz::run("acpi-srat", &[seed], 2500, aid_mutfuzz::as_is, |t| {
        if let Some(a) = srat::Affinity::read(t, &[42, 99], &[7]) {
            assert!(a.cpus[0].is_some() && a.cpus[1].is_some());
            let mut out = [0; 16384];
            let mut w = Writer::new(&mut out);
            w.begin("");
            w.cells("#address-cells", &[2]);
            w.cells("#size-cells", &[2]);
            a.write_memory(&mut w);
            w.end();
            let n = w.finish().unwrap();
            for node in Fdt::new(&out[..n]).unwrap().root().children() {
                let (base, size) = node.reg().next().unwrap();
                assert!(size > 0 && base.checked_add(size).is_some());
            }
        }
    });
}
