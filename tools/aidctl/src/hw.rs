// SPDX-License-Identifier: Apache-2.0
//! Сверка DT с калибровкой загрузки и рабочие точки ЦП (ADR 137, 138).
#![forbid(unsafe_code)]

use crate::{json::Json, report::Report};
use aid_fdt::{Fdt, Node, Prop};
use aid_hwgraph::{Mpidr, calib, topology::MAX_CORES};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

mod log;
pub mod opp;
#[cfg(test)]
mod tests;

/// Отчёт по снимку Device Tree и текстовому журналу ядра одной загрузки.
pub fn run(dtb: &Path, log: &Path) -> Report {
    let check = || {
        let tree = read(dtb, "DTB", aid_fdt::MAX_SIZE)?;
        let bytes = read(log, "журнал", 4 << 20)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| "ожидался журнал UTF-8")?;
        inspect(&tree, text)
    };
    check().unwrap_or_else(|e| {
        let mut r = Report::new("hw doctor");
        r.data.set("compared", 0usize);
        r.error("AID-HWG-0001", e);
        r
    })
}

fn read(path: &Path, name: &str, limit: usize) -> Result<Vec<u8>, String> {
    let meta = path.metadata().map_err(|e| format!("{name}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{name}: ожидался обычный файл"));
    }
    let f = std::fs::File::open(path).map_err(|e| format!("{name}: {e}"))?;
    let mut bytes = Vec::new();
    f.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{name}: {e}"))?;
    if bytes.len() > limit {
        return Err(format!("{name}: размер больше {limit} байт"));
    }
    Ok(bytes)
}

fn property<'a>(node: Node<'a>, name: &str) -> Result<Option<Prop<'a>>, String> {
    let mut props = node.properties().filter(|p| p.name == name);
    let first = props.next();
    if props.next().is_some() {
        return Err(format!("DT: повтор свойства {name}"));
    }
    Ok(first)
}

fn tree(blob: &[u8]) -> Result<Fdt<'_>, String> {
    let dt = Fdt::new(blob).map_err(|e| format!("DTB: {e}"))?;
    if blob[dt.total_size()..].iter().any(|&b| b != 0) {
        return Err("лишние данные после DTB".into());
    }
    Ok(dt)
}

fn enabled(node: Node<'_>) -> Result<bool, String> {
    match property(node, "status")?.map(|p| p.value) {
        None | Some(b"ok\0" | b"okay\0") => Ok(true),
        Some(b"disabled\0" | b"reserved\0" | b"fail\0") => Ok(false),
        _ => Err("DT: неизвестный status".into()),
    }
}

struct Declaration<'a> {
    dmips: u32,
    node: Node<'a>,
}

fn declarations(dt: Fdt<'_>) -> Result<BTreeMap<u64, Declaration<'_>>, String> {
    let mut roots = dt.root().children().filter(|n| n.base_name() == "cpus");
    let cpus = roots
        .next()
        .filter(|_| roots.next().is_none())
        .ok_or("DT: требуется один узел /cpus")?;
    let Some(width @ (1 | 2)) = property(cpus, "#address-cells")?.and_then(|p| p.as_u32()) else {
        return Err("DT: у /cpus ожидается #address-cells 1 или 2".into());
    };
    if property(cpus, "#size-cells")?.and_then(|p| p.as_u32()) != Some(0) {
        return Err("DT: у /cpus ожидается #size-cells 0".into());
    }

    let mut out = BTreeMap::new();
    for node in cpus.children() {
        if property(node, "device_type")?.is_none_or(|p| p.value != b"cpu\0") {
            if node.base_name() == "cpu" {
                return Err("DT: неверный device_type у ЦП".into());
            }
            continue;
        }
        if !enabled(node)? {
            continue;
        }
        let id = property(node, "reg")?
            .filter(|p| p.value.len() == width as usize * 4)
            .and_then(|p| p.as_u64())
            .filter(|&v| Mpidr(v).affinity() == v)
            .ok_or("DT: у ЦП ожидается один MPIDR в reg")?;
        let dmips = property(node, "capacity-dmips-mhz")?
            .and_then(|p| p.as_u32())
            .filter(|&n| n != 0)
            .ok_or_else(|| {
                format!("DT: MPIDR {id:#x} без положительного capacity-dmips-mhz (u32)")
            })?;
        if out.insert(id, Declaration { dmips, node }).is_some() || out.len() > MAX_CORES {
            return Err("DT: повтор MPIDR или превышен предел числа ЦП".into());
        }
    }
    Ok(out)
}

fn inspect(blob: &[u8], text: &str) -> Result<Report, String> {
    let measured = log::replay(text)?;
    let mut dt = declarations(tree(blob)?)?;
    if dt.len() < 2 {
        return Err("для сравнения относительной ёмкости нужны хотя бы два ЦП".into());
    }
    // Вся шкала опирается на максимум. Даже один пропуск может изменить
    // результат для всех ЦП, поэтому частичного сравнения нет.
    let mut rows = Vec::new();
    for cpu in measured.cpus {
        let dmips = dt
            .remove(&cpu.mpidr)
            .ok_or_else(|| format!("MPIDR {:#x} отсутствует в DT", cpu.mpidr))?
            .dmips;
        let score = u64::from(dmips) * u64::from(cpu.mhz);
        rows.push((cpu, dmips, score));
    }
    if !dt.is_empty() {
        return Err("в журнале отсутствуют ЦП из DT".into());
    }
    let max = u128::from(rows.iter().map(|r| r.2).max().ok_or("нет ЦП")?);
    let tolerance = calib::TOLERANCE_PCT + u64::from(measured.noise);
    let mut r = Report::new("hw doctor");
    r.ok(
        "калибровка",
        format!(
            "{} ЦП, частоты при загрузке, допуск {tolerance} %",
            rows.len()
        ),
    );
    let mut cpus = Vec::new();
    let mut anomalies = 0usize;
    for (core, (cpu, dmips, score)) in rows.into_iter().enumerate() {
        // Сравниваем с большей из двух величин, как в calib::differ.
        // До деления: даже u32::MAX × u32::MAX × 1024 × 100 помещается в u128.
        let a = u128::from(score) * 1024;
        let b = u128::from(cpu.capacity) * max;
        let delta = a.abs_diff(b);
        let anomalous = delta * 100 > a.max(b) * u128::from(tolerance);
        let predicted = ((a + max / 2) / max) as u32;
        let difference_bp = ((delta * 10000 + a.max(b) / 2) / a.max(b)) as u32;
        let label = format!("ЦП {core}, MPIDR {:#x}", cpu.mpidr);
        let detail = format!(
            "{} МГц ({}), DT {predicted}, замер {} из 1024, расхождение {}.{:02} %",
            cpu.mhz,
            cpu.clock,
            cpu.capacity,
            difference_bp / 100,
            difference_bp % 100
        );
        if anomalous {
            anomalies += 1;
            r.warn("AID-HWG-0002", format!("{label} — {detail}"));
        } else {
            r.ok(&label, detail);
        }
        cpus.push(
            Json::obj()
                .with("core", core)
                .with("mpidr", cpu.mpidr)
                .with("class", cpu.class)
                .with("clock", cpu.clock)
                .with("mhz", cpu.mhz)
                .with("capacity_dmips_mhz", dmips)
                .with("dt_capacity", predicted)
                .with("measured_capacity", cpu.capacity)
                .with("difference_bp", difference_bp)
                .with("anomaly", anomalous),
        );
    }
    r.data = Json::obj()
        .with("compared", cpus.len())
        .with("anomalies", anomalies)
        .with("noise_max", u32::from(measured.noise))
        .with("tolerance_pct", tolerance)
        .with("cpus", cpus);
    Ok(r)
}
