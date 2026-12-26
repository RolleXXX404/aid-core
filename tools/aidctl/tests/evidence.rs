// SPDX-License-Identifier: Apache-2.0
//! Сравнение серий и приёмка входят в быстрые хостовые проверки.
#![forbid(unsafe_code)]

#[test]
fn evidence_archive_and_acceptance() {
    let python = std::env::var_os("AIDCTL_PYTHON").unwrap_or_else(|| "python3".into());
    let status = std::process::Command::new(python)
        .current_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))
        .args(["-B", "-m", "unittest", "-q", "test_evidence"])
        .status()
        .expect("не удалось запустить тесты архива");
    assert!(status.success());
}
