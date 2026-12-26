// SPDX-License-Identifier: Apache-2.0
//! `aidctl doctor`: окружение для сборки и запуска ядра.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::json::Json;
use crate::kbuild::TARGET;
use crate::qemu;
use crate::report::Report;
use crate::util;

/// Модели ЦП, которые использует матрица.
const WANTED_MODELS: [&str; 5] = [
    "cortex-a53",
    "cortex-a72",
    "cortex-a76",
    "neoverse-n2",
    "max",
];

pub fn run(_root: &Path) -> Report {
    let mut r = Report::new("doctor");
    let mut data = Json::obj();

    match util::tool_version("rustc", &["-V"]) {
        Some(line) => {
            let ver = util::parse_version(&line).unwrap_or((0, 0, 0));
            if ver >= (1, 88, 0) {
                r.ok("rustc", line.clone());
            } else {
                r.error("AID-ENV-0001", format!("{line} — нужен 1.88 или новее"));
            }
            data.set("rustc", line);
        }
        None => {
            r.error("AID-ENV-0001", "rustc не найден");
        }
    }

    let sysroot = util::capture(Command::new("rustc").args(["--print", "sysroot"]))
        .map(|o| PathBuf::from(util::first_line(&o.stdout)));
    match sysroot {
        Some(root) if root.join("lib/rustlib").join(TARGET).join("lib").is_dir() => {
            r.ok("цель ядра", TARGET);
        }
        _ => {
            r.error("AID-ENV-0002", format!("цель {TARGET} не установлена"));
        }
    }

    match qemu::version() {
        Some((ver, line)) => {
            if ver >= (7, 2, 0) {
                r.ok("QEMU", line.clone());
            } else {
                r.warn("AID-ENV-0007", format!("{line} — желательно 7.2 или новее"));
            }
            data.set("qemu", line);
            let gpu = qemu::gpu_available();
            data.set("virtio_gpu", gpu);
            if gpu {
                r.ok("QEMU virtio-gpu", "доступна модель virtio-gpu-device");
            } else {
                r.error(
                    "AID-ENV-0014",
                    "QEMU не открыл virtio-gpu-device для virtio-reset и max-granule-4k",
                );
            }
            let models = qemu::cpu_models().unwrap_or_default();
            let (have, miss): (Vec<&str>, Vec<&str>) = WANTED_MODELS
                .iter()
                .partition(|m| models.iter().any(|x| x == *m));
            if miss.is_empty() {
                r.ok("модели ЦП QEMU", have.join(", "));
            } else {
                r.warn(
                    "AID-TST-0004",
                    format!(
                        "в QEMU нет моделей: {} (есть: {})",
                        miss.join(", "),
                        have.join(", ")
                    ),
                );
            }
        }
        None => {
            r.error("AID-ENV-0003", format!("не найден {}", qemu::binary()));
        }
    }

    match util::tool_version("gdb", &["--version"])
        .or_else(|| util::tool_version("gdb-multiarch", &["--version"]))
    {
        Some(line) => r.ok("gdb", line),
        None => {
            r.warn("AID-ENV-0004", "gdb не найден — aidctl gdb недоступен");
        }
    }
    match util::tool_version("addr2line", &["--version"]) {
        Some(line) => r.ok("addr2line", line),
        None => {
            r.warn(
                "AID-ENV-0005",
                "addr2line не найден — бэктрейсы без символов",
            );
        }
    }

    // Разбор журнала QR-кодами (ADR 049): кейс матрицы uefi-qr и `aidctl qr`.
    let py = std::env::var("AIDCTL_PYTHON").unwrap_or_else(|_| "python3".to_string());
    let qr_ok = std::process::Command::new(&py)
        .args(["-c", "import zxingcpp, PIL"])
        .output()
        .is_ok_and(|o| o.status.success());
    if qr_ok {
        r.ok("разбор QR", format!("{py}: zxing-cpp и Pillow есть"));
    } else {
        r.warn(
            "AID-ENV-0012",
            format!("{py}: нет zxing-cpp или Pillow — кейс uefi-qr и aidctl qr не пройдут"),
        );
    }
    if util::tool_version("ffmpeg", &["-version"]).is_none() {
        r.warn("AID-ENV-0012", "ffmpeg не найден — aidctl qr не разберёт видео (снимки — разберёт)");
    }

    if let Some(mib) = util::mem_available_mib() {
        data.set("mem_available_mib", mib);
        if mib < 1536 {
            r.warn(
                "AID-ENV-0006",
                format!(
                    "доступно {mib} МиБ памяти; cargo будет запускаться с -j{}",
                    util::jobs()
                ),
            );
        } else {
            r.ok(
                "память",
                format!("доступно {mib} МиБ, cargo -j{}", util::jobs()),
            );
        }
    }
    if util::in_proot() {
        r.info(
            "AID-ENV-0008",
            "proot: KVM недоступен, QEMU работает в режиме TCG",
        );
        data.set("proot", true);
    } else if cfg!(all(target_arch = "aarch64", target_os = "linux")) {
        // Наличие host в -cpu help не означает, что пользователь может открыть KVM.
        // Права сеанса SSH и локального сеанса после перезапуска могут различаться.
        let access = std::fs::OpenOptions::new().read(true).write(true).open("/dev/kvm");
        data.set("kvm_access", access.is_ok());
        match access {
            Ok(_) => r.ok("KVM", "/dev/kvm доступен, проверка гостя — cargo aidctl test kvm"),
            Err(e) => {
                r.info("AID-ENV-0013", format!("нет доступа к /dev/kvm ({e}), доступен режим TCG"));
            }
        }
    }
    r.data = data;
    r
}
