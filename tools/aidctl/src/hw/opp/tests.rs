// SPDX-License-Identifier: Apache-2.0
use super::{MAX_POINTS, inspect};
use crate::{dt::Builder, json::Json};

fn cpu(b: &mut Builder, id: u32, table: u32, dmips: u32) -> &mut Builder {
    b.begin(&format!("cpu@{id:x}"))
        .strs("device_type", &["cpu"])
        .cells("reg", &[id])
        .cells("capacity-dmips-mhz", &[dmips])
        .cells("operating-points-v2", &[table])
}

fn base() -> Builder {
    let mut b = Builder::new();
    b.begin("")
        .begin("cpus")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[0]);
    b
}

fn point(b: &mut Builder, hz: u64) -> &mut Builder {
    b.begin(&format!("opp-{hz}"))
        .prop("opp-hz", &hz.to_be_bytes())
}

fn board(shared: bool) -> Vec<u8> {
    let mut b = base();
    cpu(&mut b, 2, 8, 1024)
        .cells("dynamic-power-coefficient", &[416])
        .end();
    cpu(&mut b, 1, 7, 530).end();
    cpu(&mut b, 0, 7, 530)
        .cells("dynamic-power-coefficient", &[228])
        .end();
    cpu(&mut b, 3, 99, 1024)
        .strs("status", &["disabled"])
        .end()
        .end();
    b.begin("gpu").cells("phandle", &[9]).end();
    b.begin("little")
        .strs("compatible", &["operating-points-v2"])
        .cells("phandle", &[7]);
    if shared {
        b.prop("opp-shared", &[]);
    }
    point(&mut b, 1_800_000_000)
        .cells("opp-microvolt", &[950000, 900000, 980000])
        .end();
    point(&mut b, 2_500_000_000).prop("turbo-mode", &[]).end();
    point(&mut b, 3_000_000_000)
        .strs("status", &["disabled"])
        .end();
    point(&mut b, 1_008_000_000).prop("opp-suspend", &[]).end();
    b.end()
        .begin("big")
        .strs("compatible", &["operating-points-v2"])
        .cells("linux,phandle", &[8]);
    point(&mut b, 2_400_000_000)
        .cells("opp-microvolt", &[1000000])
        .end();
    point(&mut b, 1_200_000_000)
        .cells("opp-microvolt", &[700000])
        .cells("opp-microvolt-slow", &[720000])
        .end();
    b.end().end().finish()
}

fn array<'a>(obj: &'a Json, key: &str) -> &'a [Json] {
    let Some(Json::Arr(rows)) = obj.get(key) else {
        panic!("{key}")
    };
    rows
}

#[test]
fn shared_clock_per_cpu_power_and_global_scale() {
    let report = inspect(&board(true)).unwrap();
    let ds = array(&report.data, "domains");
    assert_eq!(ds.len(), 2);
    assert_eq!(ds[0].get("max_hz"), Some(&Json::Int(1_800_000_000)));
    let cpus = array(&ds[0], "cpus");
    assert_eq!(cpus.len(), 2);
    assert_eq!(cpus[0].get("mpidr"), Some(&Json::Int(0)));
    let points = array(&cpus[0], "opps");
    assert_eq!(points.len(), 2);
    assert_eq!(points[0].get("hz"), Some(&Json::Int(1_008_000_000)));
    assert_eq!(points[0].get("dt_capacity"), Some(&Json::Int(223)));
    assert_eq!(points[0].get("dynamic_microwatt"), Some(&Json::Null));
    assert_eq!(points[1].get("dt_capacity"), Some(&Json::Int(398)));
    assert_eq!(points[1].get("dynamic_microwatt"), Some(&Json::Int(370386)));
    assert_eq!(
        array(&cpus[1], "opps")[1].get("dynamic_microwatt"),
        Some(&Json::Null)
    );
    let big = array(&array(&ds[1], "cpus")[0], "opps");
    assert_eq!(big[0].get("microvolt"), Some(&Json::Null));
    assert_eq!(big[0].get("dynamic_microwatt"), Some(&Json::Null));
    assert_eq!(big[1].get("dynamic_microwatt"), Some(&Json::Int(998400)));
    assert_eq!(big[1].get("dt_capacity"), Some(&Json::Int(1024)));
    assert!(report.pretty_text().contains("370386 мкВт"));
}

#[test]
fn same_table_does_not_imply_same_clock() {
    let report = inspect(&board(false)).unwrap();
    let ds = array(&report.data, "domains");
    assert_eq!(ds.len(), 3);
    for (i, d) in ds.iter().enumerate() {
        let cpus = array(d, "cpus");
        assert_eq!(cpus.len(), 1);
        assert_eq!(cpus[0].get("mpidr"), Some(&Json::from(i)));
        assert_eq!(d.get("shared"), Some(&Json::Bool(false)));
    }
}

fn one(points: impl FnOnce(&mut Builder)) -> Vec<u8> {
    let mut b = base();
    cpu(&mut b, 0, 1, 100).end().end();
    b.begin("table")
        .cells("phandle", &[1])
        .strs("compatible", &["operating-points-v2"]);
    points(&mut b);
    b.end().end().finish()
}

fn valid(b: &mut Builder) {
    point(b, 5_000_000_000).end();
}

#[test]
fn require_unambiguous_table_and_one_64_bit_frequency() {
    let report = inspect(&one(valid)).unwrap();
    assert_eq!(
        array(&report.data, "domains")[0].get("max_hz"),
        Some(&Json::Int(5_000_000_000))
    );
    for blob in [
        one(|b| {
            b.cells("linux,phandle", &[2]);
            valid(b);
        }),
        one(|b| {
            b.strs("status", &["disabled"]);
            valid(b);
        }),
        one(|b| {
            b.cells("opp-shared", &[1]);
            valid(b);
        }),
        one(|b| {
            valid(b);
            valid(b);
        }),
        one(|b| {
            point(b, 0).end();
        }),
        one(|b| {
            b.begin("opp").cells("opp-hz", &[100]).end();
        }),
        one(|b| {
            point(b, 100).prop("turbo-mode", &[]).end();
        }),
        one(|b| {
            point(b, 100).cells("opp-supported-hw", &[1]).end();
            valid(b);
        }),
    ] {
        assert!(inspect(&blob).is_err());
    }
}

#[test]
fn no_partial_model_when_a_reference_is_missing_or_ambiguous() {
    for handle in [0, 1, 2, u32::MAX] {
        let mut b = base();
        cpu(&mut b, 0, 1, 100).end();
        cpu(&mut b, 1, handle, 100).end().end();
        b.begin("table")
            .cells("phandle", &[1])
            .strs("compatible", &["operating-points-v2"]);
        valid(&mut b);
        b.end();
        if handle == 1 {
            b.begin("elsewhere").cells("phandle", &[1]).end();
        }
        assert!(inspect(&b.end().finish()).is_err());
    }
    let deep = one(|b| {
        valid(b);
        b.begin("unavailable").strs("status", &["disabled"]);
        for _ in 0..40 {
            b.begin("deep");
        }
        for _ in 0..40 {
            b.end();
        }
        b.end();
    });
    let Err(err) = inspect(&deep) else { panic!() };
    assert!(err.contains("глубокое"));
}

#[test]
fn reject_bad_voltage_and_bound_report_size() {
    for values in [
        &[0][..],
        &[1, 2],
        &[1, 2, 3],
        &[4, 2, 3],
        &[1, 1, 2, 2, 1, 2],
    ] {
        let blob = one(|b| {
            point(b, 1).cells("opp-microvolt", values).end();
        });
        assert!(inspect(&blob).is_err());
    }
    for n in [0, MAX_POINTS, MAX_POINTS + 1] {
        let blob = one(|b| {
            for hz in 1..=n {
                point(b, hz as u64).end();
            }
        });
        assert_eq!(inspect(&blob).is_ok(), n == MAX_POINTS);
    }
}

#[test]
fn validate_every_compatible_string_including_fallbacks() {
    let with_list = |list: &[u8]| {
        let mut b = base();
        cpu(&mut b, 0, 1, 100).end().end();
        b.begin("table")
            .cells("phandle", &[1])
            .prop("compatible", list);
        valid(&mut b);
        b.end().end().finish()
    };
    assert!(inspect(&with_list(b"vendor,table\0operating-points-v2\0")).is_ok());
    for list in [
        &b"operating-points-v2"[..],
        b"operating-points-v2\0\xff\0",
        b"\0operating-points-v2\0",
        b"operating-points-v2\0\0",
        b"other\0",
    ] {
        assert!(inspect(&with_list(list)).is_err());
    }
}

#[test]
fn late_overflow_does_not_publish_earlier_domains() {
    let mut b = base();
    cpu(&mut b, 0, 1, 100).end();
    cpu(&mut b, 1, 2, 100)
        .cells("dynamic-power-coefficient", &[u32::MAX])
        .end()
        .end();
    b.begin("first")
        .cells("phandle", &[1])
        .strs("compatible", &["operating-points-v2"]);
    valid(&mut b);
    b.end()
        .begin("last")
        .cells("phandle", &[2])
        .strs("compatible", &["operating-points-v2"]);
    valid(&mut b);
    point(&mut b, u64::MAX)
        .cells("opp-microvolt", &[u32::MAX])
        .end();
    let dir = std::env::temp_dir().join(format!("aid-opp-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("board.dtb");
    std::fs::write(&path, b.end().end().finish()).unwrap();
    let r = super::run(&path);
    std::fs::write(&path, board(true)).unwrap();
    let args = crate::Args {
        items: ["hw", "opp", "board.dtb"].map(str::to_owned).into(),
    };
    let result = crate::dispatch(&dir, args, true);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
    assert_eq!(r.exit_code(), 1);
    assert_eq!(r.findings[0].code, "AID-HWG-0003");
    assert!(r.findings[0].message.contains("MPIDR 0x1"));
    assert!(r.data == Json::obj() && r.checks.is_empty());
    let Ok(crate::Outcome::Report(ok)) = result else {
        panic!()
    };
    assert_eq!(array(&ok.data, "domains").len(), 2);
}

#[test]
fn mutate_opps() {
    aid_mutfuzz::run(
        "hw-opp",
        &[board(true), board(false)],
        1500,
        aid_mutfuzz::as_is,
        |blob| {
            let Ok(domains) = super::model(blob) else {
                return;
            };
            let mut ids = std::collections::BTreeSet::new();
            let mut peak = 0;
            for d in domains {
                assert!(!d.profiles.is_empty());
                if !d.shared {
                    assert_eq!(d.profiles.len(), 1);
                }
                let frequencies = d.profiles[0]
                    .points
                    .iter()
                    .map(|p| p.hz)
                    .collect::<Vec<_>>();
                assert!((1..=MAX_POINTS).contains(&frequencies.len()));
                assert!(frequencies.windows(2).all(|pair| pair[0] < pair[1]));
                assert_eq!(frequencies.last(), Some(&d.max_hz));
                for profile in d.profiles {
                    assert!(ids.insert(profile.cpu.mpidr));
                    assert!(
                        profile
                            .points
                            .iter()
                            .map(|p| p.hz)
                            .eq(frequencies.iter().copied())
                    );
                    let mut prev = 0;
                    for p in profile.points {
                        assert!((prev..=1024).contains(&p.capacity));
                        prev = p.capacity;
                        assert_eq!(
                            p.microwatt.is_some(),
                            p.microvolt.is_some() && profile.cpu.coefficient.is_some()
                        );
                    }
                    peak = peak.max(prev);
                }
            }
            assert_eq!(peak, 1024);
        },
    );
}
