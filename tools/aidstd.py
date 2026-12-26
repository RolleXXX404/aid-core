#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Собирает программу EL0 с Rust std из локального rust-src в отдельном sysroot."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PORT = ROOT / "user" / "aid-std"
EXAMPLE = PORT / "examples" / "files.rs"
TARGET = "aarch64-unknown-aid"
LIBRARY = Path("lib/rustlib/src/rust/library")


def run_text(*args):
    return subprocess.check_output(args, text=True).strip()


def link_rest(src, dst, skip):
    for path in src.iterdir():
        if path.name not in skip:
            (dst / path.name).symlink_to(path)


def sysroot(work, toolchain):
    """Только std и манифесты требуют частной копии. rustup остаётся без изменений."""
    root = work / "sysroot"
    source, lib = toolchain / LIBRARY, root / LIBRARY
    if not (source / "std/src/sys").is_dir() or not (source / "vendor").is_dir():
        raise ValueError("понадобится rust-src с локальными зависимостями library/vendor")
    lib.mkdir(parents=True)
    link_rest(toolchain, root, {"lib"})
    link_rest(toolchain / "lib", root / "lib", {"rustlib"})
    link_rest(toolchain / "lib/rustlib", root / "lib/rustlib", {"src"})
    link_rest(source, lib, {"std", "Cargo.toml", "Cargo.lock"})
    for manifest in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(source / manifest, lib / manifest)
    shutil.copytree(source / "std", lib / "std", copy_function=shutil.copyfile)

    # Cargo узнаёт расположение исходников по rustc --print sysroot.
    wrapper = work / "rustc"
    wrapper.write_text(
        '#!/bin/sh\nroot=$(dirname "$0")/sysroot\n'
        'exec "$root/bin/rustc" --sysroot "$root" "$@"\n'
    )
    wrapper.chmod(0o700)
    return lib


def dependencies(lib):
    # При сборке самой std нет готового sysroot для её no_std-зависимостей.
    # Даём им тот же core и compiler_builtins, что и у std.
    crates = [
        ("aid-abi", "abi", []),
        ("aid-sys", "user/sys", ["aid-abi"]),
        ("aidfs-client", "user/aidfs-client", ["aid-abi", "aid-sys"]),
    ]
    for name, path, deps in crates:
        dst = lib / name
        dst.mkdir()
        (dst / "src").symlink_to(ROOT / path / "src")
        (dst / "Cargo.toml").write_text(
            f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2024"\n'
            '[dependencies]\ncore = { path = "../core" }\n'
            'compiler_builtins = { path = "../compiler-builtins/compiler-builtins", '
            'features = ["compiler-builtins"] }\n'
            + "".join(f'{dep} = {{ path = "../{dep}" }}\n' for dep in deps)
        )
    with (lib / "std/Cargo.toml").open("a") as f:
        f.write("\n[target.'cfg(target_os = \"aid\")'.dependencies]\n")
        for name, _, _ in crates:
            f.write(f'{name} = {{ path = "../{name}" }}\n')
        f.write('dlmalloc = { version = "0.2.14", features = ["rustc-dep-of-std"] }\n')


def replace(path, needle, replacement, count=1):
    content = path.read_text()
    if content.count(needle) != count:
        raise ValueError(f"неподдерживаемая версия rust-src, проверьте {path.name} ({needle!r})")
    path.write_text(content.replace(needle, replacement))


def platform(lib):
    """Регистрируем реализации в копии std, проверяя каждую точку подключения."""
    std = lib / "std"
    pal = std / "src/sys"
    for src, dst in [
        ("aid.rs", "aid.rs"), ("fs.rs", "fs/aid.rs"), ("alloc.rs", "alloc/aid.rs"),
        ("memory.rs", "aid_memory.rs"), ("tls.rs", "thread_local/key/aid.rs"),
        ("thread.rs", "thread/aid.rs"), ("futex.rs", "sync/futex/aid.rs"),
        ("stdio.rs", "stdio/aid.rs"), ("terminal.rs", "io/is_terminal/aid.rs"),
    ]:
        shutil.copyfile(PORT / "sys" / src, pal / dst)
    before = '|| target_os == "uefi"'
    replace(std / "build.rs", before, before + '\n        || target_os == "aid"')
    replace(pal / "mod.rs", "pub mod alloc;",
            'pub mod alloc;\n#[cfg(target_os = "aid")]\npub(crate) mod aid;\n'
            '#[cfg(target_os = "aid")]\npub(crate) mod aid_memory;')
    before = '#[cfg(target_os = "uefi")]'
    replace(pal / "env_consts.rs", before, '''#[cfg(target_os = "aid")]
pub mod os {
    pub const FAMILY: &str = "";
    pub const OS: &str = "aid";
    pub const DLL_PREFIX: &str = "";
    pub const DLL_SUFFIX: &str = "";
    pub const DLL_EXTENSION: &str = "";
    pub const EXE_SUFFIX: &str = "";
    pub const EXE_EXTENSION: &str = "";
}
''' + before)
    for service in ("alloc", "fs"):
        before = '    target_os = "uefi" => {'
        replace(pal / service / "mod.rs", before,
                '    target_os = "aid" => { mod aid; use aid as imp; }\n' + before)
    replace(pal / "io/error/mod.rs", 'any(target_os = "vexos", target_family = "wasm"',
            'any(target_os = "aid", target_os = "vexos", target_family = "wasm"')
    tls = pal / "thread_local/mod.rs"
    replace(tls, 'any(target_os = "hermit", target_os = "xous") => {',
            'any(target_os = "aid", target_os = "hermit", target_os = "xous") => {')
    replace(tls, 'pub(crate) mod key {\n    cfg_select! {',
            '''pub(crate) mod key {
    cfg_select! {
        target_os = "aid" => {
            mod aid;
            pub(super) use aid::{Key, LazyKey, get, set};
            pub(crate) use aid::with_tls;
        }''')
    for service in ("mutex", "once", "condvar", "rwlock", "thread_parking"):
        replace(pal / "sync" / service / "mod.rs", '        target_os = "hermit",',
                '        target_os = "aid",\n        target_os = "hermit",')
    for service in ("thread", "sync/futex"):
        replace(pal / service / "mod.rs", '    target_os = "hermit" => {',
                '    target_os = "aid" => { mod aid; pub use aid::*; }\n'
                '    target_os = "hermit" => {')
    replace(pal / "random/mod.rs", 'target_os = "vexos",',
            'target_os = "vexos", target_os = "aid",', 2)
    before = '        target_os = "hermit" => unsafe { hermit_abi::exit(code) },'
    replace(pal / "exit.rs", before,
            '        target_os = "aid" => crate::sys::aid::terminate(code),\n' + before)
    replace(pal / "pal/unsupported/common.rs", "core::intrinsics::abort_immediate();",
            "crate::sys::aid::terminate(101);")
    replace(pal / "time/unsupported.rs", 'panic!("time not implemented on this platform")\n}',
            'crate::sys::aid::now()\n}')
    (pal / "args/unsupported.rs").write_text(
        "pub type Args = crate::vec::IntoIter<crate::ffi::OsString>;\n"
        "pub fn args() -> Args { crate::sys::aid::args() }\n"
    )
    replace(pal / "stdio/mod.rs", '    target_os = "uefi" => {',
            '    target_os = "aid" => { mod aid; pub use aid::*; }\n'
            '    target_os = "uefi" => {')
    replace(pal / "io/mod.rs", '        target_os = "hermit" => {',
            '        target_os = "aid" => { mod aid; pub use aid::*; }\n'
            '        target_os = "hermit" => {')


def target_spec(work, rustc):
    # EL0 сохраняет FP/SIMD. Берём аппаратный ABI AArch64 и обе поправки A53.
    spec = json.loads(run_text(
        rustc, "-Zunstable-options", "--print=target-spec-json", "--target=aarch64-unknown-none"
    ))
    for key in ("metadata", "supported-sanitizers", "supports-xray"):
        spec.pop(key, None)
    spec["features"] += ",+fix-cortex-a53-835769"
    spec.update({
        "os": "aid",
        "relocation-model": "pie",
        "position-independent-executables": True,
        "static-position-independent-executables": True,
        "singlethread": False,
    })
    path = work / (TARGET + ".json")
    path.write_text(json.dumps(spec, indent=2) + "\n")
    return path


def project(work, toolchain, src):
    # Все абсолютные пути в диагностике std получают стабильные имена.
    # rustc выбирает последнюю подходящую замену.
    paths = {
        Path.home(): "/user",
        ROOT: "/aid",
        src.parent: "/app",
        toolchain: "/rust",
        work: "/aid-build",
    }
    flags = [
        "-Cforce-frame-pointers=yes",
        "-Clink-arg=--undefined=_start",
        "-Clink-arg=-pie",
        "-Clink-arg=--no-dynamic-linker",
        "-Clink-arg=-znotext",
        "-Clink-arg=-znorelro",
        "-Clink-arg=-zmax-page-size=65536",
    ]
    for old in sorted(paths, key=lambda p: len(p.parts)):
        if len(old.parts) > 1:
            flags.append(f"--remap-path-prefix={old}={paths[old]}")
    (work / ".cargo").mkdir()
    (work / ".cargo/config.toml").write_text(
        f'[build]\nrustc = {json.dumps(str(work / "rustc"), ensure_ascii=False)}\n'
        '[source.crates-io]\nreplace-with = "preinstalled"\n'
        '[source.preinstalled]\n'
        f'directory = {json.dumps(str(toolchain / LIBRARY / "vendor"), ensure_ascii=False)}\n'
        f'[target.{TARGET}]\nrustflags = {json.dumps(flags, ensure_ascii=False)}\n'
    )
    (work / "Cargo.toml").write_text(
        '[workspace]\n[package]\nname = "aidstd"\nedition = "2024"\nversion = "0.1.0"\n'
        '[[bin]]\nname = "aidstd"\n'
        f'path = {json.dumps(str(src), ensure_ascii=False)}\n'
        '[profile.dev]\npanic = "abort"\ndebug = 0\nincremental = false\nopt-level = 1\n'
    )
    return paths


def build(work, toolchain, src):
    lib = sysroot(work, toolchain)
    dependencies(lib)
    platform(lib)
    spec = target_spec(work, toolchain / "bin/rustc")
    paths = project(work, toolchain, src)
    env = os.environ.copy()
    for key in ("RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS",
                "CARGO_ENCODED_RUSTFLAGS", "CARGO_TARGET_DIR", "CARGO_BUILD_BUILD_DIR"):
        env.pop(key, None)
    subprocess.run([
        toolchain / "bin/cargo", "build", "--offline", "--target", spec,
        "-Zjson-target-spec", "-Zbuild-std=std,panic_abort",
        "-Zbuild-std-features=compiler-builtins-mem",
    ], cwd=work, env=env, check=True)
    elf = work / "target" / TARGET / "debug/aidstd"
    data = elf.read_bytes()
    for path in paths:
        if len(path.parts) > 1 and os.fsencode(path) in data:
            raise ValueError(f"локальный путь остался в ELF ({path})")
    return elf


def test(elf, label, version):
    required = ["fat32-write", "exfat-write", "service-std"]
    env = dict(os.environ, AID_STD_PROBE=str(elf), AID_STD_COMPILER=version)
    for key in ("AIDCTL_CASES", "AID_WASM_PROBE", "AID_WASM_MODULE"):
        env.pop(key, None)
    record = ["record", label, "--"] if label else []
    subprocess.run(["cargo", "aidctl", *record, "test", "sdk"], cwd=ROOT, env=env, check=True)
    # Отсутствие модели CPU в обычной матрице даёт предупреждение и пропуск.
    # Для подтверждения порта нужны файловые проверки и сценарий оболочки.
    if label:
        subprocess.run(["cargo", "aidctl", "verify", label, "--suite", "sdk"], cwd=ROOT, env=env, check=True)
        return
    report = json.loads((ROOT / "target/aidctl/last-report.json").read_text())
    cases = report.get("data", {}).get("cases", [])
    if report["command"] != "test sdk" or report["data"]["filtered"] \
            or [c.get("case") for c in cases] != required \
            or any(c.get("ok") is not True or c.get("skipped") for c in cases):
        raise ValueError("QEMU не подтвердил все проверки aid-std")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, help="исходник fn main() без внешних крейтов")
    parser.add_argument("--toolchain", default="nightly", help="установленный nightly с rust-src")
    parser.add_argument("--test", action="store_true", help="проверить пример files.rs в QEMU")
    parser.add_argument("--record", help="сохранить и сверить серию aidctl для --test")
    args = parser.parse_args()
    if args.test and args.source is not None:
        parser.error("--test запускает только встроенный пример files.rs")
    if args.record is not None and (not args.test or not args.record):
        parser.error("--record требует --test и непустую метку")
    src = args.source.resolve() if args.source is not None else EXAMPLE
    if not src.is_file():
        parser.error(f"нет исходника {src}")
    rustc = run_text("rustup", "which", "--toolchain", args.toolchain, "rustc")
    toolchain = Path(run_text(rustc, "--print", "sysroot"))
    version = run_text(rustc, "--version")
    if "nightly" not in version:
        parser.error("для сборки std нужен nightly с установленным rust-src")
    print(f"{TARGET} · {version}", flush=True)
    dest = ROOT / "target/aid-std"
    dest.mkdir(parents=True, exist_ok=True)
    output = dest / ("program.elf" if args.source is not None else "files.elf")
    with tempfile.TemporaryDirectory(prefix="build-", dir=dest) as tmp:
        elf = build(Path(tmp), toolchain, src)
        if args.test:
            test(elf, args.record, version)
        elf.replace(output)
    print(output.relative_to(ROOT))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"aid-std: {error}")
