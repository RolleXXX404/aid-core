// SPDX-License-Identifier: Apache-2.0
//! Повторяем расчёт ядра по исходным векторам, прежде чем доверять @aid:class.
use aid_hwgraph::calib::{self, DIM_NAMES, DIMS, Sample};
use std::collections::BTreeMap;

/// Одна строка сравнения в порядке логических номеров ядра.
pub(super) struct Cpu<'a> {
    pub mpidr: u64,
    pub class: usize,
    pub capacity: u32,
    pub mhz: u32,
    pub clock: &'a str,
}

/// Проверенная модель и максимальный шум использованных измерений.
pub(super) struct Measurement<'a> {
    pub cpus: Vec<Cpu<'a>>,
    pub noise: u8,
}

struct Record<'a> {
    name: &'a str,
    fields: BTreeMap<&'a str, &'a str>,
}

impl<'a> Record<'a> {
    fn parse(name: &'a str, line: &'a str) -> Result<Self, String> {
        if line.len() > 4096 || line.chars().any(char::is_control) {
            return Err(format!(
                "{name}: слишком длинная строка или управляющий знак"
            ));
        }
        let mut fields = BTreeMap::new();
        for token in aid_diag::text::tokens(line) {
            let t = token.map_err(|_| format!("{name}: синтаксис поля"))?;
            if t.quoted && t.key != "model" {
                return Err(format!("{name}: неожиданное значение в кавычках"));
            }
            if t.value.is_empty() || fields.insert(t.key, t.value).is_some() {
                return Err(format!("{name}: пустое или повторное поле"));
            }
        }
        Ok(Self { name, fields })
    }

    fn get(&self, key: &str) -> Result<&'a str, String> {
        self.fields
            .get(key)
            .copied()
            .ok_or_else(|| format!("{}: нет поля {key}", self.name))
    }

    fn number<T: std::str::FromStr>(&self, key: &str) -> Result<T, String> {
        self.get(key)?
            .parse()
            .map_err(|_| format!("{}: неверное число {key}", self.name))
    }

    fn expect(&self, key: &str, want: impl ToString) -> Result<(), String> {
        let expected = want.to_string();
        if self.get(key)? != expected {
            return Err(format!("{}: ожидалось {key}={expected}", self.name));
        }
        Ok(())
    }

    fn vector(&self) -> Result<[u32; DIMS], String> {
        let mut v = [0; DIMS];
        for (x, key) in v.iter_mut().zip(DIM_NAMES) {
            *x = self.number(key)?;
        }
        Ok(v)
    }

    fn sample(&self) -> Result<Sample, String> {
        match (self.get("clock")?, self.get("pmu")?) {
            ("pmu", "ok") | ("chain", "absent" | "undescribed") => (),
            _ => return Err("calib: недостоверный источник частоты".into()),
        }
        let hundredths = |key| {
            let (whole, frac) = self
                .get(key)?
                .split_once('.')
                .ok_or("calib: ожидалось число с точкой")?;
            whole
                .parse::<u32>()
                .ok()
                .and_then(|n| n.checked_mul(100))
                .filter(|_| frac.len() == 2 && frac.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|n| n.checked_add(frac.parse().ok()?))
                .ok_or_else(|| format!("calib: неверное поле {key}"))
        };
        let pc = [
            hundredths("int_pc")?,
            hundredths("fp_pc")?,
            hundredths("mem_lat")?,
            hundredths("br_pc")?,
            hundredths("mlp_lat")?,
        ];
        if !calib::plausible(hundredths("dep_cpa")?, &pc) {
            return Err("calib: неправдоподобные значения на такт".into());
        }
        let mut noise = self.get("noise")?.split('/');
        let mut read = || {
            noise
                .next()
                .and_then(|s| s.parse::<u8>().ok())
                .ok_or("calib: неверный шум")
        };
        let mut sample = Sample {
            declared: self.number("declared")?,
            mhz: self.number("mhz")?,
            perf: self.vector()?,
            mhz_noise: read()?,
            ..Sample::default()
        };
        for v in &mut sample.noise {
            *v = read()?;
        }
        if noise.next().is_some() || !sample.measured() || sample.mhz == 0 {
            return Err("calib: неверный вектор, частота или шум".into());
        }
        Ok(sample)
    }
}

struct Log<'a> {
    cpus: Vec<Record<'a>>,
    samples: Vec<Record<'a>>,
    classes: Vec<Record<'a>>,
    summary: Record<'a>,
}

fn records(text: &str) -> Result<Log<'_>, String> {
    let (mut cpus, mut samples, mut classes) = (Vec::new(), Vec::new(), Vec::new());
    let mut summary = None;
    let mut boot = false;
    for raw in text.lines() {
        // Принимаем также точный префикс вывода aidctl run. Не ищем
        // подстроку в @aid:user или внутри произвольного вывода EL0.
        let line = raw.strip_prefix("│ ").unwrap_or(raw);
        let name = line.split_once(' ').map_or(line, |(s, _)| s);
        let rows = match name {
            "@aid:boot" if !boot && cpus.is_empty() && samples.is_empty() && summary.is_none() => {
                boot = true;
                continue;
            }
            "@aid:boot" => return Err("несколько загрузок в журнале".into()),
            "@aid:cpu" if samples.is_empty() && classes.is_empty() => &mut cpus,
            "@aid:calib" if classes.is_empty() => &mut samples,
            "@aid:class" => &mut classes,
            "@aid:hwmodel" if summary.is_none() => {
                summary = Some(Record::parse(name, line)?);
                continue;
            }
            "@aid:cpu" | "@aid:calib" | "@aid:hwmodel" => {
                return Err("повтор или нарушение порядка записей калибровки".into());
            }
            _ => continue,
        };
        if summary.is_some() || rows.len() >= aid_hwgraph::topology::MAX_CORES {
            return Err("лишние записи калибровки".into());
        }
        rows.push(Record::parse(name, line)?);
    }
    Ok(Log {
        cpus,
        samples,
        classes,
        summary: summary.ok_or("нет @aid:hwmodel")?,
    })
}

/// Воспроизвести классы ADR 052 и проверить записи ядра до сравнения с DT.
pub(super) fn replay(text: &str) -> Result<Measurement<'_>, String> {
    let Log {
        cpus,
        samples,
        classes,
        summary,
    } = records(text)?;
    if summary.get("source")? == "declared" {
        return Err("hwmodel: source=declared, нет надёжных классов по измерениям".into());
    }
    summary.expect("source", "measured")?;
    summary.expect("unmeasured", 0)?;
    summary.expect("implausible", 0)?;
    if cpus.is_empty() || cpus.len() != samples.len() || classes.len() > calib::MAX_CLASSES {
        return Err("неполный набор ЦП или слишком много классов".into());
    }
    let input = samples
        .iter()
        .map(Record::sample)
        .collect::<Result<Vec<_>, _>>()?;
    let declared = input
        .iter()
        .map(|s| usize::from(s.declared) + 1)
        .max()
        .unwrap_or(0);
    summary.expect("declared_classes", declared)?;
    let mut ids = vec![calib::UNMEASURED; input.len()];
    let model = calib::measured_classes(&input, &mut ids);
    if !model.freq_used || model.excluded.iter().all(|&x| x) {
        return Err("шум частоты или всех составляющих выше допуска".into());
    }
    summary.expect("classes", model.count)?;
    summary.expect("noise_max", model.noise_max)?;
    summary.expect("split", u8::from(model.split))?;
    summary.expect("merged", u8::from(model.merged))?;
    let excluded = DIM_NAMES
        .into_iter()
        .zip(model.excluded)
        .filter_map(|(name, skip)| skip.then_some(name))
        .collect::<Vec<_>>()
        .join(",");
    summary.expect(
        "excluded",
        if excluded.is_empty() { "-" } else { &excluded },
    )?;
    if classes.len() != model.count {
        return Err("неверное число строк @aid:class".into());
    }
    for (n, row) in classes.iter().enumerate() {
        let cl = &model.classes[n];
        row.expect("n", n)?;
        row.expect("cores", cl.cores)?;
        row.expect("capacity", cl.capacity)?;
        row.expect("mhz", cl.mhz)?;
        row.expect("declared", cl.declared)?;
        if row.vector()? != cl.perf {
            return Err(format!("не совпал вектор класса {n}"));
        }
    }

    let mut result = Vec::new();
    let mut clusters = Vec::new();
    let mut bsp = 0;
    for (i, cpu) in cpus.iter().enumerate() {
        cpu.expect("n", i)?;
        match cpu.get("state")? {
            "boot" => bsp += 1,
            "probed" => (),
            _ => return Err(format!("ЦП {i} не прошёл опрос")),
        }
        let mpidr = aid_bootinfo::memlog::parse_hex(cpu.get("mpidr")?).ok_or("неверный MPIDR")?;
        let class = usize::from(ids[i]);
        clusters.push((cpu.number("cluster")?, ids[i]));
        cpu.expect("class", input[i].declared)?;
        samples[i].expect("core", i)?;
        samples[i].expect("mpidr", format!("{mpidr:#x}"))?;
        samples[i].expect("class", class)?;
        result.push(Cpu {
            mpidr,
            class,
            capacity: u32::from(model.classes[class].capacity),
            mhz: input[i].mhz,
            clock: samples[i].get("clock")?,
        });
    }
    summary.expect("mixed_clusters", calib::mixed_groups(clusters))?;
    if bsp != 1 {
        return Err("ожидался один загрузочный ЦП".into());
    }
    Ok(Measurement {
        cpus: result,
        noise: model.noise_max,
    })
}
