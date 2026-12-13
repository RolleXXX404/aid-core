// SPDX-License-Identifier: Apache-2.0
//! Сборщик DTB для тестов (на хосте нет `dtc`, а блобы нужны точные).

pub struct Builder {
    structs: Vec<u8>,
    strings: Vec<u8>,
    reservations: Vec<(u64, u64)>,
}

impl Builder {
    pub fn new() -> Self {
        Builder {
            structs: Vec::new(),
            strings: Vec::new(),
            reservations: Vec::new(),
        }
    }

    fn word(&mut self, v: u32) {
        self.structs.extend_from_slice(&v.to_be_bytes());
    }

    fn pad(&mut self) {
        while !self.structs.len().is_multiple_of(4) {
            self.structs.push(0);
        }
    }

    pub fn begin(&mut self, name: &str) -> &mut Self {
        self.word(1);
        self.structs.extend_from_slice(name.as_bytes());
        self.structs.push(0);
        self.pad();
        self
    }

    pub fn reserve(&mut self, addr: u64, size: u64) -> &mut Self {
        self.reservations.push((addr, size));
        self
    }

    pub fn end(&mut self) -> &mut Self {
        self.word(2);
        self
    }

    pub fn nop(&mut self) -> &mut Self {
        self.word(4);
        self
    }

    pub fn prop(&mut self, name: &str, value: &[u8]) -> &mut Self {
        let off = self.string_offset(name);
        self.word(3);
        self.word(value.len() as u32);
        self.word(off);
        self.structs.extend_from_slice(value);
        self.pad();
        self
    }

    pub fn cells(&mut self, name: &str, cells: &[u32]) -> &mut Self {
        let bytes: Vec<u8> = cells.iter().flat_map(|c| c.to_be_bytes()).collect();
        self.prop(name, &bytes)
    }

    pub fn strs(&mut self, name: &str, list: &[&str]) -> &mut Self {
        let mut bytes = Vec::new();
        for s in list {
            bytes.extend_from_slice(s.as_bytes());
            bytes.push(0);
        }
        self.prop(name, &bytes)
    }

    fn string_offset(&mut self, name: &str) -> u32 {
        let off = self.strings.len() as u32;
        self.strings.extend_from_slice(name.as_bytes());
        self.strings.push(0);
        off
    }

    /// Готовый блоб версии 17.
    pub fn finish(&mut self) -> Vec<u8> {
        self.word(9);
        let off_rsv = 40u32;
        let rsv_len = 16 * (self.reservations.len() as u32 + 1);
        let off_struct = off_rsv + rsv_len;
        let off_strings = off_struct + self.structs.len() as u32;
        let total = off_strings + self.strings.len() as u32;
        let mut out = Vec::new();
        for v in [
            0xd00d_feed,
            total,
            off_struct,
            off_strings,
            off_rsv,
            17,
            16,
            0,
            self.strings.len() as u32,
            self.structs.len() as u32,
        ] {
            out.extend_from_slice(&u32::to_be_bytes(v));
        }
        for (addr, size) in &self.reservations {
            out.extend_from_slice(&addr.to_be_bytes());
            out.extend_from_slice(&size.to_be_bytes());
        }
        out.extend_from_slice(&[0u8; 16]); // завершающая пара (0, 0)
        out.extend_from_slice(&self.structs);
        out.extend_from_slice(&self.strings);
        out
    }
}

/// Дерево в духе QEMU `virt`: 2 ЦП-ядра в одном кластере, PL011, GICv3 + ITS.
pub fn qemu_virt_like() -> Vec<u8> {
    let mut b = Builder::new();
    b.begin("")
        .cells("#address-cells", &[2])
        .cells("#size-cells", &[2])
        .strs("compatible", &["linux,dummy-virt"])
        .strs("model", &["linux,dummy-virt"]);
    b.begin("chosen")
        .strs("stdout-path", &["/pl011@9000000"])
        .strs("bootargs", &["aid.selftest=brk,panic aid.halt=0"])
        .end();
    b.begin("aliases")
        .strs("serial0", &["/pl011@9000000"])
        .end();
    b.begin("psci")
        .strs("compatible", &["arm,psci-1.0", "arm,psci-0.2", "arm,psci"])
        .strs("method", &["smc"])
        .end();
    b.begin("memory@40000000")
        .strs("device_type", &["memory"])
        .cells("reg", &[0, 0x4000_0000, 0, 0x2000_0000])
        .end();
    b.begin("cpus")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[0]);
    b.begin("cpu-map").begin("socket0").begin("cluster0");
    b.begin("core0").cells("cpu", &[0x8001]).end();
    b.begin("core1").cells("cpu", &[0x8002]).end();
    b.end().end().end();
    for (i, ph) in [(0u32, 0x8001u32), (1, 0x8002)] {
        b.begin(&format!("cpu@{i}"))
            .strs("device_type", &["cpu"])
            .strs("compatible", &["arm,cortex-a53"])
            .cells("reg", &[i])
            .strs("enable-method", &["psci"])
            .cells("phandle", &[ph])
            .end();
    }
    b.end();
    b.begin("pl011@9000000")
        .strs("compatible", &["arm,pl011", "arm,primecell"])
        .cells("reg", &[0, 0x0900_0000, 0, 0x1000])
        .end();
    b.begin("intc@8000000")
        .strs("compatible", &["arm,gic-v3"])
        .cells("#address-cells", &[2])
        .cells("#size-cells", &[2])
        .cells(
            "reg",
            &[0, 0x0800_0000, 0, 0x1_0000, 0, 0x080a_0000, 0, 0xf6_0000],
        );
    b.nop();
    b.begin("its@8080000")
        .strs("compatible", &["arm,gic-v3-its"])
        .cells("reg", &[0, 0x0808_0000, 0, 0x2_0000])
        .end();
    b.end();
    b.begin("disabled@1").strs("status", &["disabled"]).end();
    b.end();
    b.finish()
}
