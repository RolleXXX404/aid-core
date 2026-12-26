// SPDX-License-Identifier: Apache-2.0
//! Сборка ядра: cargo под aarch64-unknown-none-softfloat → плоский arm64 Image → проверки.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use aid_hwgraph::IsaLevel;

use crate::elf::{self, Elf};
use crate::json::Json;
use crate::report::Report;
use crate::util;

pub const TARGET: &str = "aarch64-unknown-none-softfloat";
/// Цель загрузчика UEFI (`aid-boot`, раздел 5.1): rustc сам выпускает PE/COFF.
pub const UEFI_TARGET: &str = "aarch64-unknown-uefi";

/// Собрать загрузчик UEFI; путь к `aid-boot.efi`.
pub fn build_loader(root: &Path, release: bool, r: &mut Report) -> Option<PathBuf> {
    let mut cmd = Command::new(util::cargo());
    cmd.current_dir(root)
        .args([
            "build",
            "-p",
            "aid-boot",
            "--target",
            UEFI_TARGET,
            "-j",
            &util::jobs().to_string(),
        ])
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .arg("--config")
        // PE получает время линковки, а идентификатор PDB зависит
        // от каталога. Оба поля лишние в переносимом загрузочном файле.
        .arg(rustflags_config(
            root,
            UEFI_TARGET,
            &["link-arg=/timestamp:0", "link-arg=/debug:none"],
        ));
    if release {
        cmd.arg("--release");
    }
    let Some(out) = util::capture(&mut cmd) else {
        r.error(
            "AID-ENV-0001",
            format!("не удалось запустить {}", util::cargo()),
        );
        return None;
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let code = if stderr.contains("target may not be installed") {
            "AID-ENV-0010"
        } else {
            "AID-BLD-0006"
        };
        r.error(code, "загрузчик aid-boot не собрался").details = util::error_lines(&stderr, 12);
        return None;
    }
    let profile = if release { "release" } else { "debug" };
    let path=root.join("target")
            .join(UEFI_TARGET)
            .join(profile)
            .join("aid-boot.efi");
    let bytes=match std::fs::read(&path){
        Ok(bytes)=>bytes,
        Err(e)=>{r.error("AID-BLD-0006",format!("нет файла загрузчика ({e})"));return None;}
    };
    (!local_paths(root, "BOOTAA64.EFI", &bytes, r)).then_some(path)
}

/// Собранный образ.
pub struct Built {
    pub level: IsaLevel,
    pub release: bool,
    pub elf: PathBuf,
    pub image: PathBuf,
    pub bytes: usize,
    pub image_size: u64,
    pub relocs: usize,
    /// Адрес связывания (из ELF): адреса бэктрейсов и символов — от него.
    pub link_base: u64,
    /// Размеры .text, .rodata, .data, .bss.
    pub sections: Vec<(&'static str, u64)>,
    /// Загрузочный пакет с программами EL0 (передаётся QEMU как `-initrd`).
    pub package: PathBuf,
}

impl Built {
    pub fn to_json(&self, root: &Path) -> Json {
        Json::obj()
            .with("level", self.level.name())
            .with("profile", if self.release { "release" } else { "debug" })
            .with("image", util::rel(root, &self.image))
            .with("elf", util::rel(root, &self.elf))
            .with("package", util::rel(root, &self.package))
            .with("bytes", self.bytes)
            .with("image_size", self.image_size)
            .with("relocations", self.relocs)
            .with("link_base", format!("{:#x}", self.link_base))
            .with(
                "sections",
                Json::Obj(
                    self.sections
                        .iter()
                        .map(|(n, s)| (n.to_string(), Json::from(*s)))
                        .collect(),
                ),
            )
    }
}

pub fn artifact_stem(level: IsaLevel, release: bool) -> String {
    let suffix = if release { "-release" } else { "" };
    format!("aid-{}{suffix}", level.name().to_ascii_lowercase())
}

/// Программы загрузочного пакета: пакет cargo и имя записи в пакете.
pub const PROGRAMS: [(&str, &str); 27] = [
    ("aid-init", "init"),
    ("aid-devmgr", "devmgr"),
    ("aid-supervisor", "supervisor"),
    ("aid-echo", "echo"),
    ("aid-probe", "probe"),
    ("aid-shm", "shm"),
    ("aid-chan", "chan"),
    ("aid-vcon", "vcon"),
    ("aid-uart", "uart"),
    ("aid-shell", "shell"),
    ("aid-fuzz", "fuzz"),
    ("aid-pcid", "pcid"),
    ("aid-ringcheck", "ringcheck"),
    ("aid-vblk", "vblk"),
    ("aid-block", "block"),
    ("aid-fs", "fs"),
    ("aid-fscheck", "fscheck"),
    ("aid-vrng", "vrng"),
    ("aid-vnet", "vnet"),
    ("aid-vgpu", "vgpu"),
    ("aid-kbd", "kbd"),
    ("aid-usbkbd", "usbkbd"),
    ("aid-fbterm", "fbterm"),
    ("aid-hog", "hog"),
    ("aid-load", "load"),
    ("aid-mon", "mon"),
    ("aid-tty", "tty"),
];

/// При явной проверке SDK добавляем к обычным программам клиент Rust std.
pub fn std_probe() -> Option<PathBuf> {
    std::env::var_os("AID_STD_PROBE").map(PathBuf::from)
}

pub fn wasm_probe() -> Option<PathBuf> {
    std::env::var_os("AID_WASM_PROBE").map(PathBuf::from)
}

/// Строка TOML в кавычках.
fn toml_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Переназначение путей (воспроизводимый образ без локальных путей, уроки LFD121): домашний
/// каталог → `~`, корень проекта → `.`, исходники цепочки инструментов → `/rustc/<хэш>` (так их
/// пишет сам дистрибутив Rust). Из нескольких подходящих rustc берёт последний — частные после
/// общего.
pub fn remap_flags(root: &Path) -> Vec<String> {
    let mut flags = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        flags.push(format!("--remap-path-prefix={home}=~"));
    }
    flags.push(format!("--remap-path-prefix={}=.", root.display()));
    let rustc = |args: &[&str]| {
        Command::new("rustc")
            .args(args)
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    let sysroot = rustc(&["--print", "sysroot"]);
    let hash = rustc(&["-vV"]).and_then(|v| {
        v.lines().find_map(|l| l.strip_prefix("commit-hash: ").map(str::to_string))
    });
    if let (Some(sysroot), Some(hash)) = (sysroot, hash) {
        flags.push(format!("--remap-path-prefix={sysroot}/lib/rustlib/src/rust=/rustc/{hash}"));
    }
    flags
}

/// `--config`, дописывающий к rustflags цели `target` из .cargo/config.toml (массивы конфигов
/// cargo склеивает) флаги `-C` и переназначение путей.
fn rustflags_config(root: &Path, target: &str, codegen: &[&str]) -> String {
    let mut flags: Vec<String> = codegen.iter().map(|f| format!("\"-C\", \"{f}\"")).collect();
    flags.extend(remap_flags(root).iter().map(|f| toml_str(f)));
    format!("target.{target}.rustflags=[{}]", flags.join(", "))
}

/// Локальные пути в собранном (`AID-BLD-0007`): образ с ними невоспроизводим из другого
/// каталога и выдаёт раскладку машины сборки.
fn local_paths(root: &Path, what: &str, data: &[u8], r: &mut Report) -> bool {
    let mut needles = vec![root.display().to_string()];
    if let Ok(home) = std::env::var("HOME") {
        needles.push(home);
    }
    let found: Vec<String> = needles
        .iter()
        .filter(|n| n.len() > 1)
        .filter_map(|n| {
            let count = data.windows(n.len()).filter(|w| *w == n.as_bytes()).count();
            (count != 0).then(|| format!("«{n}»: {count}"))
        })
        .collect();
    if !found.is_empty() {
        r.error("AID-BLD-0007", format!("{what}: локальные пути в собранном")).details = found;
        return true;
    }
    false
}

/// Собрать программы пространства пользователя (без флагов уровня ISA) и уложить их в
/// загрузочный пакет `target/aid/boot[-release].pkg`; путь и размер.
pub fn build_package(root: &Path, release: bool, r: &mut Report) -> Option<(PathBuf, usize)> {
    let target_dir = root.join("target").join("user");
    let mut cmd = Command::new(util::cargo());
    cmd.current_dir(root).arg("build");
    for (package, _) in PROGRAMS {
        cmd.args(["-p", package]);
    }
    cmd.args(["--target", TARGET, "-j", &util::jobs().to_string()])
        .arg("--target-dir")
        .arg(&target_dir)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    // Программы — код уровня A0 для любого ЦП-ядра, в том числе Cortex-A53.
    cmd.arg("--config").arg(rustflags_config(root, TARGET, IsaLevel::A0.errata_codegen()));
    if release {
        cmd.arg("--release");
    }
    let Some(out) = util::capture(&mut cmd) else {
        r.error(
            "AID-ENV-0001",
            format!("не удалось запустить {}", util::cargo()),
        );
        return None;
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        r.error(
            "AID-BLD-0001",
            "программы пространства пользователя не собрались",
        )
        .details = util::error_lines(&stderr, 12);
        return None;
    }
    let profile = if release { "release" } else { "debug" };
    let mut blobs = Vec::new();
    for (package, name) in PROGRAMS {
        let elf = target_dir.join(TARGET).join(profile).join(package);
        // В пакет — копия без отладочной информации (полный ELF остаётся для
        // символизации); без objcopy — полный файл.
        let stripped = elf.with_extension("stripped");
        let ok = util::capture(
            Command::new("objcopy")
                .arg("--strip-debug")
                .arg(&elf)
                .arg(&stripped),
        )
        .is_some_and(|o| o.status.success());
        match std::fs::read(if ok { &stripped } else { &elf }) {
            Ok(bytes) => blobs.push((name, bytes)),
            Err(e) => {
                r.error("AID-BLD-0002", format!("нет ELF {package}: {e}"));
                return None;
            }
        }
    }
    if let Some(path) = std_probe() {
        let bytes = match std::fs::read(path) {
            Ok(bytes) if aid_elf::Program::parse(&bytes).is_ok() => bytes,
            _ => {
                r.error(
                    "AID-BLD-0002",
                    "AID_STD_PROBE: требуется ELF программы AID для AArch64",
                );
                return None;
            }
        };
        if local_paths(root, "stdcheck", &bytes, r) {
            return None;
        }
        blobs.push(("stdcheck", bytes));
    }
    // Интерпретатор и модуль — разные записи. Бинарный код wasm32 не
    // является ELF и никогда не передаётся PROCESS_SPAWN как программа.
    let wasm = match (wasm_probe(), std::env::var_os("AID_WASM_MODULE")) {
        (None, None) => None,
        (Some(host), Some(module)) => {
            let Ok(bytes) = std::fs::read(host) else {
                r.error("AID-BLD-0002", "не прочитан AID_WASM_PROBE");
                return None;
            };
            if aid_elf::Program::parse(&bytes).is_err() {
                r.error("AID-BLD-0002", "AID_WASM_PROBE: требуется ELF AID для AArch64");
                return None;
            }
            if local_paths(root, "wasm", &bytes, r) { return None; }
            let Some(data) = std::fs::read(module).ok().filter(|v| {
                v.len() <= 12 * 1024 && v.starts_with(b"\0asm\x01\0\0\0")
            }) else {
                r.error("AID-BLD-0002", "AID_WASM_MODULE: требуется модуль wasm32 до 12 КиБ");
                return None;
            };
            blobs.push(("wasm", bytes));
            Some(data)
        }
        _ => {
            r.error("AID-BLD-0002", "AID_WASM_PROBE и AID_WASM_MODULE задаются вместе");
            return None;
        }
    };
    let mut entries: Vec<(&str, aid_bootpkg::Kind, &[u8])> = blobs
        .iter()
        .map(|(name, bytes)| (*name, aid_bootpkg::Kind::Program, bytes.as_slice()))
        .collect();
    if let Some(data) = wasm.as_deref() {
        entries.push(("wasi.wasm", aid_bootpkg::Kind::Data, data));
    }
    let pkg = match aid_bootpkg::build(&entries) {
        Ok(p) => p,
        Err(e) => {
            r.error(
                "AID-BLD-0002",
                format!("загрузочный пакет: {}", e.describe()),
            );
            return None;
        }
    };
    if local_paths(root, "BOOT.PKG", &pkg, r) {
        return None;
    }
    let suffix = if release { "-release" } else { "" };
    let path = root
        .join("target")
        .join("aid")
        .join(format!("boot{suffix}.pkg"));
    let written = std::fs::create_dir_all(path.parent().expect("есть родитель"))
        .and_then(|_| std::fs::write(&path, &pkg));
    if let Err(e) = written {
        r.error("AID-BLD-0001", format!("не удалось записать пакет: {e}"));
        return None;
    }
    Some((path, pkg.len()))
}

pub fn build(root: &Path, level: IsaLevel, release: bool, r: &mut Report) -> Option<Built> {
    let (package, package_bytes) = build_package(root, release, r)?;
    let lower = level.name().to_ascii_lowercase();
    let target_dir = root.join("target").join("kernel").join(&lower);
    let mut cmd = Command::new(util::cargo());
    cmd.current_dir(root)
        .args([
            "build",
            "-p",
            "aid-nucleus",
            "--target",
            TARGET,
            "-j",
            &util::jobs().to_string(),
        ])
        .arg("--target-dir")
        .arg(&target_dir)
        .env("AID_ISA_LEVEL", level.name())
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    if release {
        cmd.arg("--release");
    }
    let features = level.target_features();
    let mut codegen = level.errata_codegen().to_vec();
    let feature_flag = format!("target-feature={features}");
    if !features.is_empty() {
        codegen.push(&feature_flag);
    }
    cmd.arg("--config").arg(rustflags_config(root, TARGET, &codegen));
    let started = Instant::now();
    let Some(out) = util::capture(&mut cmd) else {
        r.error(
            "AID-ENV-0001",
            format!("не удалось запустить {}", util::cargo()),
        );
        return None;
    };
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        r.error(
            "AID-BLD-0001",
            format!("образ {} не собрался", level.name()),
        )
        .details = util::error_lines(&stderr, 12);
        return None;
    }
    let warnings: Vec<String> = stderr
        .lines()
        .filter(|l| {
            l.starts_with("warning:")
                && !l.contains("generated")
                && !l.contains(IsaLevel::KNOWN_WARNING)
        })
        .map(str::to_string)
        .collect();
    if !warnings.is_empty() {
        let message = format!(
            "образ {}: предупреждений компилятора — {}",
            level.name(),
            warnings.len()
        );
        r.warn("AID-BLD-0005", message).details = warnings.into_iter().take(10).collect();
    }

    let profile = if release { "release" } else { "debug" };
    let elf_path = target_dir.join(TARGET).join(profile).join("aid-nucleus");
    match crate::audit::inputs::verify(root, &elf_path) {
        Ok(n) => r.ok(
            "состав ядра",
            format!(
                "{} · сверено с Cargo, файлов Rust и ассемблера {n}",
                level.name()
            ),
        ),
        Err(e) => {
            r.error("AID-UNS-0007", e);
            return None;
        }
    }
    let data = match std::fs::read(&elf_path) {
        Ok(d) => d,
        Err(e) => {
            r.error(
                "AID-BLD-0002",
                format!("нет ELF {}: {e}", util::rel(root, &elf_path)),
            );
            return None;
        }
    };
    let elf = match Elf::parse(&data) {
        Ok(e) => e,
        Err(e) => {
            r.error("AID-BLD-0002", format!("ELF не разобран: {e}"));
            return None;
        }
    };
    if elf.kind != elf::ET_DYN || elf.machine != elf::EM_AARCH64 {
        r.error(
            "AID-BLD-0002",
            format!(
                "ELF: тип {} машина {} (нужно ET_DYN и AArch64)",
                elf.kind, elf.machine
            ),
        );
        return None;
    }
    if elf.segments.iter().any(|s| s.kind == elf::PT_INTERP) {
        r.error(
            "AID-BLD-0002",
            "в ELF есть PT_INTERP — ядру динамический загрузчик не нужен",
        );
    }
    let relocs = elf.rela_types();
    let bad: Vec<String> = relocs
        .iter()
        .filter(|(kind, _)| *kind != elf::R_AARCH64_RELATIVE)
        .map(|(kind, n)| format!("тип {kind}: {n} шт."))
        .collect();
    if !bad.is_empty() {
        r.error(
            "AID-BLD-0004",
            format!(
                "образ {}: релокации, которые boot.S не применит",
                level.name()
            ),
        )
        .details = bad;
    }
    let flat = match elf.flatten() {
        Ok(f) => f,
        Err(e) => {
            r.error("AID-BLD-0002", format!("плоский образ не собран: {e}"));
            return None;
        }
    };
    local_paths(root, &format!("образ {}", level.name()), &flat, r);
    let header = match elf::image_header(&flat) {
        Ok(h) => h,
        Err(e) => {
            r.error("AID-BLD-0003", e);
            return None;
        }
    };

    if header.image_size < elf.mem_size() {
        r.error(
            "AID-BLD-0003",
            format!(
                "image_size {:#x} не покрывает образ с .bss ({:#x})",
                header.image_size,
                elf.mem_size()
            ),
        );
        return None;
    }
    let sections: Vec<(&'static str, u64)> = [".text", ".rodata", ".data", ".bss"]
        .into_iter()
        .map(|name| (name, elf.section(name).map_or(0, |s| s.size)))
        .collect();

    let out_dir = root.join("target").join("aid");
    let stem = artifact_stem(level, release);
    let image = out_dir.join(format!("{stem}.img"));
    let elf_copy = out_dir.join(format!("{stem}.elf"));
    let written = std::fs::create_dir_all(&out_dir)
        .and_then(|_| std::fs::write(&image, &flat))
        .and_then(|_| std::fs::write(&elf_copy, &data));
    if let Err(e) = written {
        r.error("AID-BLD-0001", format!("не удалось записать образ: {e}"));
        return None;
    }
    let total: usize = relocs.iter().map(|(_, n)| n).sum();
    r.ok(
        &format!("сборка {}", level.name()),
        format!(
            "{} — {} КиБ, image_size {:#x}, релокаций {total}; пакет {} — программ {}, {} КиБ; {:.1} с",
            util::rel(root, &image),
            flat.len().div_ceil(1024),
            header.image_size,
            util::rel(root, &package),
            PROGRAMS.len() + usize::from(std_probe().is_some()) + usize::from(wasm_probe().is_some()),
            package_bytes.div_ceil(1024),
            started.elapsed().as_secs_f32()
        ),
    );
    Some(Built {
        level,
        release,
        elf: elf_copy,
        image,
        bytes: flat.len(),
        image_size: header.image_size,
        relocs: total,
        link_base: elf.origin().unwrap_or(0),
        sections,
        package,
    })
}

/// `aidctl build`.
pub fn run(root: &Path, levels: &[IsaLevel], release: bool) -> Report {
    let mut r = Report::new("build");
    let mut images = Vec::new();
    for &level in levels {
        if let Some(b) = build(root, level, release, &mut r) {
            images.push(b.to_json(root));
        }
    }
    r.data = Json::obj().with("images", images);
    r
}
