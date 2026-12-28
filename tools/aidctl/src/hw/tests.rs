// SPDX-License-Identifier: Apache-2.0
use super::inspect;
use crate::{dt, json::Json};

// Порядок узлов DT противоположен номерам в журнале. Различается только Aff3.
fn tree(fast: u32, slow: u32) -> Vec<u8> {
    dt::Builder::new()
        .begin("")
        .begin("cpus")
        .cells("#address-cells", &[2])
        .cells("#size-cells", &[0])
        .begin("cpu@100000000")
        .strs("device_type", &["cpu"])
        .cells("reg", &[1, 0])
        .cells("capacity-dmips-mhz", &[slow])
        .end()
        .begin("cpu@0")
        .strs("device_type", &["cpu"])
        .cells("reg", &[0, 0])
        .cells("capacity-dmips-mhz", &[fast])
        .end()
        .begin("cpu@1")
        .strs("device_type", &["cpu"])
        .strs("status", &["disabled"])
        .cells("reg", &[0, 1])
        .end()
        .end()
        .end()
        .finish()
}

const LOG: &str = r#"@aid:boot ver=0.1.0
@aid:cpu n=0 mpidr=0x0 model="Arm test" state=boot cluster=0 class=0
@aid:cpu n=1 mpidr=0x100000000 state=probed cluster=1 class=1
@aid:calib core=0 mpidr=0x0 declared=0 class=0 pmu=ok clock=pmu mhz=2000 dep_cpa=1.00 int_pc=2.00 fp_pc=1.00 mem_lat=4.00 br_pc=1.00 mlp_lat=1.00 int=4000 fp=2000 mem=500 br=2000 mlp=2000 noise=0/0/0/0/0/0
@aid:calib core=1 mpidr=0x100000000 declared=1 class=1 pmu=absent clock=chain mhz=1000 dep_cpa=1.00 int_pc=2.00 fp_pc=1.00 mem_lat=4.00 br_pc=1.00 mlp_lat=1.00 int=2000 fp=1000 mem=250 br=1000 mlp=1000 noise=0/0/0/0/0/0
@aid:class n=0 cores=1 capacity=1024 mhz=2000 int=4000 fp=2000 mem=500 br=2000 mlp=2000 declared=0
@aid:class n=1 cores=1 capacity=512 mhz=1000 int=2000 fp=1000 mem=250 br=1000 mlp=1000 declared=1
@aid:hwmodel source=measured classes=2 declared_classes=2 unmeasured=0 implausible=0 split=0 merged=0 mixed_clusters=0 noise_max=0 excluded=-
@aid:user text="@aid:hwmodel source=declared"
"#;

#[test]
fn frequency_and_affinity_are_both_required() {
    let report = inspect(&tree(100, 100), LOG).unwrap();
    assert!(report.findings.is_empty());
    assert_eq!(report.data.get("compared"), Some(&Json::Int(2)));
    let Some(Json::Arr(cpus)) = report.data.get("cpus") else {
        panic!()
    };
    assert_eq!(cpus[1].get("mpidr"), Some(&Json::from(1u64 << 32)));
    assert_eq!(cpus[1].get("dt_capacity"), Some(&Json::Int(512)));
    assert_eq!(cpus[1].get("measured_capacity"), Some(&Json::Int(512)));
    assert_eq!(cpus[1].get("clock"), Some(&Json::from("chain")));
}

#[test]
fn compare_before_rounding_and_keep_measured_value() {
    for (slow, anomalous) in [(9500, false), (9499, true), (10526, false), (10527, true)] {
        let r = inspect(&tree(10000, slow), LOG).unwrap();
        assert_eq!(r.findings.len(), usize::from(anomalous));
        assert_eq!(r.exit_code(), 0);
        if anomalous {
            assert_eq!(r.findings[0].code, "AID-HWG-0002");
            assert!(r.findings[0].message.contains("0x100000000"));
        }
    }
}

#[test]
fn exclusion_and_noise_follow_the_kernel() {
    // Контроль ветвлений шумит у второго ЦП. Его вклад исключён в обоих классах.
    let log = LOG
        .replace("noise=0/0/0/0/0/0", "noise=1/0/0/0/0/0")
        .replace("mlp=1000 noise=1/0/0/0/0/0", "mlp=1000 noise=1/0/0/0/60/0")
        .replace("noise_max=0 excluded=-", "noise_max=1 excluded=br");
    let r = inspect(&tree(100, 94), &log).unwrap();
    assert_eq!(r.data.get("tolerance_pct"), Some(&Json::Int(6)));
    assert!(r.findings.is_empty());
    assert!(inspect(&tree(100, 94), &log.replace("excluded=br", "excluded=-")).is_err());
    let prefixed = log
        .lines()
        .map(|line| format!("│ {line}\r\n"))
        .collect::<String>();
    assert_eq!(inspect(&tree(100, 94), &prefixed).unwrap().data, r.data);
}

#[test]
fn only_complete_unambiguous_measurements_are_comparable() {
    let dtb = tree(100, 100);
    for (from, to) in [
        ("source=measured", "source=declared"),
        ("classes=2 declared", "classes=1 declared"),
        ("declared_classes=2", "declared_classes=1"),
        ("unmeasured=0", "unmeasured=1"),
        ("implausible=0", "implausible=1"),
        ("split=0", "split=1"),
        ("mixed_clusters=0", "mixed_clusters=1"),
        ("state=probed", "state=boot"),
        ("@aid:calib core=1", "@aid:user core=1"),
        ("core=1", "core=0"),
        ("n=1 mpidr=", "n=1 mpidr=0x0 mpidr="),
        ("0x100000000", "0x0"),
        ("core=1 mpidr=0x100000000", "core=1 mpidr=0x0"),
        ("class=1 pmu", "class=0 pmu"),
        ("pmu=ok", "pmu=suspect"),
        ("clock=pmu", "clock=chain"),
        ("mhz=1000", "mhz=0"),
        ("dep_cpa=1.00", "dep_cpa=42949673.00"),
        ("mem_lat=4.00", "mem_lat=0.01"),
        ("noise=0/0", "noise=26/0"),
        ("noise=0/0", "noise=0/0/0"),
        ("noise=0/0/0/0/0/0", "noise=0/26/26/26/26/26"),
        ("noise_max=0", "noise_max=9"),
        ("cores=1", "cores=2"),
        ("capacity=512", "capacity=1024"),
        ("capacity=512", "capacity=512 capacity=512"),
        ("capacity=512", "capacity=512 junk"),
        ("@aid:class n=1", "@aid:class n=0"),
        (
            "@aid:hwmodel source=measured",
            "print @aid:hwmodel source=measured",
        ),
        ("mlp=1000 noise", "mlp=2222 noise"),
        ("mlp=1000 declared", "mlp=2222 declared"),
    ] {
        let bad = LOG.replacen(from, to, 1);
        assert_ne!(bad, LOG);
        assert!(inspect(&dtb, &bad).is_err(), "{from} -> {to}");
    }
    for bad in [
        format!("{LOG}{LOG}"),
        format!("{LOG}@aid:boot ver=0.1.0"),
        format!("{LOG}@aid:hwmodel source=measured"),
        format!("{LOG}@aid:calib core=0"),
    ] {
        assert!(inspect(&dtb, &bad).is_err());
    }
}

fn one_cell(extra: impl FnOnce(&mut dt::Builder)) -> Vec<u8> {
    let mut b = dt::Builder::new();
    b.begin("")
        .begin("cpus")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[0])
        .begin("cpu@0")
        .strs("device_type", &["cpu"])
        .cells("reg", &[0])
        .cells("capacity-dmips-mhz", &[100])
        .end()
        .begin("cpu@100")
        .strs("device_type", &["cpu"]);
    extra(&mut b);
    b.end().end().end().finish()
}

#[test]
fn dt_requires_one_positive_cell_and_unique_affinity() {
    let log = LOG.replace("0x100000000", "0x100");
    let valid = one_cell(|b| {
        b.cells("reg", &[256]).cells("capacity-dmips-mhz", &[100]);
    });
    assert!(inspect(&valid, &log).is_ok());
    assert!(inspect(&valid, LOG).is_err());
    assert!(inspect(&tree(100, 0), LOG).is_err());
    assert!(inspect(&valid[..valid.len() - 1], &log).is_err());
    for dtb in [
        one_cell(|b| {
            b.cells("reg", &[256]);
        }),
        one_cell(|b| {
            b.cells("reg", &[256]).cells("capacity-dmips-mhz", &[1, 2]);
        }),
        one_cell(|b| {
            b.cells("reg", &[256])
                .cells("capacity-dmips-mhz", &[1])
                .cells("capacity-dmips-mhz", &[1]);
        }),
        one_cell(|b| {
            b.cells("reg", &[256])
                .cells("reg", &[256])
                .cells("capacity-dmips-mhz", &[1]);
        }),
        one_cell(|b| {
            b.cells("reg", &[0]).cells("capacity-dmips-mhz", &[1]);
        }),
        one_cell(|b| {
            b.cells("reg", &[0, 256]).cells("capacity-dmips-mhz", &[1]);
        }),
        one_cell(|b| {
            b.cells("reg", &[0x80000100])
                .cells("capacity-dmips-mhz", &[1]);
        }),
    ] {
        assert!(inspect(&dtb, &log).is_err());
    }
}

#[test]
fn wide_inputs_and_ratios_do_not_wrap() {
    let log = LOG
        .replace("mhz=2000", "mhz=4294967294")
        .replace("mhz=1000", "mhz=2147483647");
    let r = inspect(&tree(u32::MAX, u32::MAX), &log).unwrap();
    assert!(r.findings.is_empty());
    let r = inspect(&tree(1, u32::MAX), &log).unwrap();
    assert_eq!(r.data.get("anomalies"), Some(&Json::Int(2)));
}

#[test]
fn mutate_capacity_inputs() {
    let blob = tree(100, 100);
    aid_mutfuzz::run(
        "hw-dtb",
        std::slice::from_ref(&blob),
        1500,
        aid_mutfuzz::as_is,
        |bytes| {
            if let Ok(r) = inspect(bytes, LOG) {
                assert_eq!(r.data.get("compared"), Some(&Json::Int(2)));
                assert!(r.findings.len() <= 2);
            }
        },
    );
    // Обрыв после опроса ещё одного ЦП. Остальные замеры и их
    // сводка согласованы, так что повтор модели сам пропуск не выявит.
    let extra = LOG.replacen(
        "@aid:calib core=0",
        "@aid:cpu n=2 mpidr=0x200 state=probed cluster=1 class=1\n@aid:calib core=0",
        1,
    );
    assert!(inspect(&blob, &extra).is_err());
    aid_mutfuzz::run(
        "hw-log",
        &[LOG.as_bytes().to_vec(), extra.into_bytes()],
        1500,
        aid_mutfuzz::as_is,
        |bytes| {
            if let Ok(s) = std::str::from_utf8(bytes)
                && let Ok(r) = inspect(&blob, s)
            {
                assert_eq!(r.data.get("compared"), Some(&Json::Int(2)));
                assert!(r.findings.len() <= 2);
            }
        },
    );
}

#[test]
fn cli_rejects_missing_extra_and_duplicate_arguments() {
    for words in [
        "hw",
        "hw doctor",
        "hw doctor board.dtb",
        "hw doctor --log log",
        "hw doctor dtb --log",
        "hw doctor dtb --log a --log=b",
        "hw doctor dtb --log log --unknown",
        "hw doctor dtb extra --log log",
        "hw dump dtb --log log",
        "hw opp",
        "hw opp dtb extra",
        "hw opp dtb --log=log",
        "hw opp dtb --unknown",
    ] {
        let args = crate::Args {
            items: words.split_whitespace().map(str::to_owned).collect(),
        };
        assert!(
            crate::dispatch(std::path::Path::new("."), args, true).is_err(),
            "{words}"
        );
    }
}

#[test]
fn same_inputs_for_json_and_text_and_no_partial_result_on_error() {
    let dir = std::env::temp_dir().join(format!(
        "aid-hw-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let dtb = dir.join("board.dtb");
    let log = dir.join("boot.log");
    std::fs::write(&dtb, tree(100, 80)).unwrap();
    std::fs::write(&log, LOG).unwrap();
    for json in [true, false] {
        let args = crate::Args {
            items: ["hw", "doctor", "board.dtb", "--log=boot.log"]
                .map(str::to_owned)
                .into(),
        };
        let Ok(crate::Outcome::Report(r)) = crate::dispatch(&dir, args, json) else {
            panic!()
        };
        assert_eq!(r.data.get("anomalies"), Some(&Json::Int(1)));
        assert!(r.pretty_text().contains("AID-HWG-0002"));
        assert!(r.to_json().pretty().contains("AID-HWG-0002"));
    }
    for bad in [
        vec![0xff],
        LOG.replace("source=measured", "source=declared")
            .into_bytes(),
        [LOG.as_bytes(), &vec![b' '; 4 << 20]].concat(),
    ] {
        std::fs::write(&log, bad).unwrap();
        let r = super::run(&dtb, &log);
        assert_eq!(r.exit_code(), 1);
        assert_eq!(r.findings[0].code, "AID-HWG-0001");
        assert_eq!(r.data, Json::obj().with("compared", 0usize));
        assert!(r.checks.is_empty());
    }
    std::fs::remove_dir_all(dir).unwrap();
}
