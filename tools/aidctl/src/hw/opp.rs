// SPDX-License-Identifier: Apache-2.0
//! Частотные домены и рабочие точки включённых ЦП из DT (ADR 138).

use super::{declarations, enabled, property, read, tree};
use crate::{json::Json, report::Report};
use aid_fdt::{Fdt, Node};
use aid_hwgraph::opp::{CapacityScale, CpuPeak, dynamic_microwatts};
use std::collections::BTreeMap;
use std::path::Path;

#[cfg(test)]
mod tests;

// Одна таблица может разворачиваться в отчёте для всех 128 ЦП.
const MAX_POINTS: usize = 128;

#[derive(Clone, Copy)]
struct Cpu {
    mpidr: u64,
    dmips: u32,
    coefficient: Option<u32>,
}

struct Table {
    phandle: u32,
    shared: bool,
    cpus: Vec<Cpu>,
    points: BTreeMap<u64, Option<u32>>,
    max_hz: u64,
}

pub fn run(dtb: &Path) -> Report {
    read(dtb, "DTB", aid_fdt::MAX_SIZE)
        .and_then(|blob| inspect(&blob))
        .unwrap_or_else(|e| {
            let mut r = Report::new("hw opp");
            r.error("AID-HWG-0003", e);
            r
        })
}

fn cell(node: Node<'_>, name: &str) -> Result<Option<u32>, String> {
    property(node, name)?
        .map(|p| {
            p.as_u32()
                .filter(|&v| v != 0)
                .ok_or_else(|| format!("DT: {name} требует одну положительную ячейку"))
        })
        .transpose()
}

fn flag(node: Node<'_>, name: &str) -> Result<bool, String> {
    match property(node, name)? {
        None => Ok(false),
        Some(p) if p.value.is_empty() => Ok(true),
        _ => Err(format!("DT: флаг {name} должен быть пустым")),
    }
}

fn voltage(node: Node<'_>) -> Result<Option<u32>, String> {
    let Some(p) = property(node, "opp-microvolt")? else {
        return Ok(None);
    };
    let mut cells = p.cells();
    let target = cells
        .next()
        .filter(|&v| v > 0)
        .ok_or("ожидался положительный opp-microvolt")?;
    match (p.value.len(), cells.next(), cells.next()) {
        (4, None, None) => (),
        (12, Some(min), Some(max)) if min > 0 && min <= target && target <= max => (),
        _ => {
            return Err(
                "нужен opp-microvolt одного питания (цель или цель, минимум, максимум)".into(),
            );
        }
    }
    // Выбор именованной кривой зависит от конкретного экземпляра кристалла.
    let named = node
        .properties()
        .any(|p| p.name.starts_with("opp-microvolt-"));
    Ok((!named).then_some(target))
}

// StrList пропускает повреждённые строки. Для выбора формата таблицы
// проверяем список целиком, в том числе строки после подходящей.
fn compatible(node: Node<'_>) -> Result<bool, String> {
    let list = property(node, "compatible")?
        .and_then(|p| p.value.strip_suffix(&[0]))
        .ok_or("ожидался список compatible с завершающим NUL")?;
    let mut matched = false;
    for name in list.split(|&v| v == 0) {
        if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
            return Err("некорректная строка в compatible".into());
        }
        matched |= name == b"operating-points-v2";
    }
    Ok(matched)
}

fn table(node: Node<'_>, phandle: u32, cpus: Vec<Cpu>) -> Result<Table, String> {
    if !enabled(node)? || !compatible(node)? {
        return Err("нужна включённая таблица operating-points-v2".into());
    }
    let shared = flag(node, "opp-shared")?;
    let mut points = BTreeMap::new();
    for opp in node.children() {
        if !enabled(opp)? || flag(opp, "turbo-mode")? {
            continue;
        }
        if property(opp, "opp-supported-hw")?.is_some() {
            return Err("выбор opp-supported-hw требует данных кристалла".into());
        }
        let hz = property(opp, "opp-hz")?
            .filter(|p| p.value.len() == 8)
            .and_then(|p| p.as_u64())
            .filter(|&v| v > 0)
            .ok_or("ожидался один положительный opp-hz (u64)")?;
        if points.insert(hz, voltage(opp)?).is_some() {
            return Err(format!("повтор частоты {hz} Гц"));
        }
        if points.len() > MAX_POINTS {
            return Err(format!("больше {MAX_POINTS} рабочих точек"));
        }
    }
    let (&max_hz, _) = points.last_key_value().ok_or("нет обычных рабочих точек")?;
    Ok(Table {
        phandle,
        shared,
        cpus,
        points,
        max_hz,
    })
}

fn tables(dt: Fdt<'_>) -> Result<Vec<Table>, String> {
    let mut refs: BTreeMap<u32, Vec<Cpu>> = BTreeMap::new();
    for (mpidr, cpu) in declarations(dt)? {
        let handle = cell(cpu.node, "operating-points-v2")?
            .filter(|&h| h != u32::MAX)
            .ok_or_else(|| format!("MPIDR {mpidr:#x} без ссылки operating-points-v2"))?;
        refs.entry(handle).or_default().push(Cpu {
            mpidr,
            dmips: cpu.dmips,
            coefficient: cell(cpu.node, "dynamic-power-coefficient")?,
        });
    }

    // Один обход независимо от числа ЦП. Запоминаем только нужные таблицы.
    let mut nodes = BTreeMap::new();
    let mut walk = dt.nodes();
    for entry in walk.by_ref() {
        let node = entry.node;
        let h = cell(node, "phandle")?;
        let legacy = cell(node, "linux,phandle")?;
        if h.is_some() && legacy.is_some() && h != legacy {
            return Err("DT: phandle расходится с linux,phandle".into());
        }
        if let Some(id) = h.or(legacy)
            && refs.contains_key(&id)
            && nodes.insert(id, node).is_some()
        {
            return Err(format!("DT: повтор phandle {id:#x}"));
        }
    }
    if !walk.is_complete() {
        return Err("DT: дерево слишком глубокое для проверки phandle".into());
    }
    let mut out = Vec::new();
    for (id, cpus) in refs {
        let node = nodes
            .get(&id)
            .ok_or_else(|| format!("DT: не найден phandle {id:#x}"))?;
        out.push(table(*node, id, cpus).map_err(|e| format!("OPP {id:#x}: {e}"))?);
    }
    Ok(out)
}

struct Point {
    hz: u64,
    microvolt: Option<u32>,
    capacity: u16,
    microwatt: Option<u64>,
}

struct Profile {
    cpu: Cpu,
    points: Vec<Point>,
}

struct Domain {
    phandle: u32,
    shared: bool,
    max_hz: u64,
    profiles: Vec<Profile>,
}

impl Table {
    fn peak(&self, cpu: Cpu) -> CpuPeak {
        CpuPeak {
            dmips: cpu.dmips,
            max_hz: self.max_hz,
        }
    }

    fn profile(&self, cpu: Cpu, scale: CapacityScale) -> Result<Profile, String> {
        let peak = self.peak(cpu);
        let mut points = Vec::with_capacity(self.points.len());
        for (&hz, &microvolt) in &self.points {
            let capacity = scale.capacity(peak, hz).ok_or("частота вне шкалы")?;
            let microwatt = match (cpu.coefficient, microvolt) {
                (Some(c), Some(v)) => Some(dynamic_microwatts(c, v, hz).ok_or_else(|| {
                    format!(
                        "MPIDR {:#x}, {hz} Гц: переполнение расчёта мощности",
                        cpu.mpidr
                    )
                })?),
                _ => None,
            };
            points.push(Point {
                hz,
                microvolt,
                capacity,
                microwatt,
            });
        }
        Ok(Profile { cpu, points })
    }
}

/// Сначала проверяем всю модель. Даже ошибка последней OPP исключает
/// публикацию доменов, рассчитанных по непроверенному общему максимуму.
fn model(blob: &[u8]) -> Result<Vec<Domain>, String> {
    let tables = tables(tree(blob)?)?;
    let scale = CapacityScale::new(
        tables
            .iter()
            .flat_map(|t| t.cpus.iter().map(|&cpu| t.peak(cpu))),
    )
    .ok_or("DT: нет ЦП для расчёта ёмкости")?;

    let mut domains = Vec::new();
    for t in tables {
        // Без opp-shared таблица задаёт одинаковые точки независимых доменов.
        let group = if t.shared { t.cpus.len() } else { 1 };
        for members in t.cpus.chunks(group) {
            let profiles = members
                .iter()
                .map(|&cpu| t.profile(cpu, scale))
                .collect::<Result<_, _>>()?;
            domains.push(Domain {
                phandle: t.phandle,
                shared: t.shared,
                max_hz: t.max_hz,
                profiles,
            });
        }
    }
    Ok(domains)
}

fn cpu_report(r: &mut Report, profile: Profile) -> Json {
    let cpu = profile.cpu;
    let mut opps = Vec::new();
    for Point {
        hz,
        microvolt,
        capacity,
        microwatt,
    } in profile.points
    {
        let voltage = microvolt.map_or_else(|| "—".into(), |v| format!("{v} мкВ"));
        let estimate = microwatt.map_or_else(|| "—".into(), |p| format!("{p} мкВт"));
        r.ok(
            &format!("MPIDR {:#x}", cpu.mpidr),
            format!("{hz} Гц, {voltage}, ёмкость DT {capacity}/1024, оценка {estimate}"),
        );
        opps.push(
            Json::obj()
                .with("hz", hz)
                .with("microvolt", microvolt)
                .with("dt_capacity", u32::from(capacity))
                .with("dynamic_microwatt", microwatt),
        );
    }
    Json::obj()
        .with("mpidr", cpu.mpidr)
        .with("capacity_dmips_mhz", cpu.dmips)
        .with("dynamic_power_coefficient", cpu.coefficient)
        .with("opps", opps)
}

fn inspect(blob: &[u8]) -> Result<Report, String> {
    let model = model(blob)?;
    let mut r = Report::new("hw opp");
    let mut domains = Vec::with_capacity(model.len());
    for d in model {
        r.ok(
            &format!("Домен {}", domains.len()),
            format!(
                "DT {:#x}, {} ЦП, максимум {} Гц, рабочих точек {}",
                d.phandle,
                d.profiles.len(),
                d.max_hz,
                d.profiles.first().map_or(0, |p| p.points.len())
            ),
        );
        let cpus = d
            .profiles
            .into_iter()
            .map(|p| cpu_report(&mut r, p))
            .collect::<Vec<_>>();
        domains.push(
            Json::obj()
                .with("phandle", d.phandle)
                .with("shared", d.shared)
                .with("max_hz", d.max_hz)
                .with("cpus", cpus),
        );
    }
    r.data.set("domains", domains);
    Ok(r)
}
