#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Сборка отдельного хоста Wasmi и независимой программы WASI Preview 1."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-unknown-none-softfloat"
OUT = ROOT / "target/aid-wasm"
MANIFEST = ROOT / "user/wasm/Cargo.toml"
GUEST = OUT / "wasi.wasm"
BIN = OUT / TARGET / "debug/aid-wasm"
CASES = ["wasm-services", "service-wasm"]


def cargo(action, *args, offline=False, host=False, env=None, manifest=MANIFEST):
    command = ["cargo", action, "--locked", "--manifest-path", manifest, "--target-dir", OUT]
    if offline:
        command.append("--offline")
    if not host:
        command += ["--target", TARGET]
    subprocess.run(command + list(args), cwd=ROOT, env=env, check=True)


def build_workspace(work):
    """Cargo учитывает абсолютные пути локальных зависимостей вне workspace
    в идентификаторах крейтов. Переназначение путей rustc их уже не меняет.
    Для ELF все пять крейтов должны лежать под одним корнем (ADR 127).
    """
    local = ["abi", "user/sys", "user/aidfs-client", "tools/mutfuzz"]
    package, workspace = MANIFEST.read_text().split("[workspace]\n")
    _, common = (ROOT / "Cargo.toml").read_text().split("[workspace.package]\n")
    common = common.split("\n[", 1)[0]
    root = work / "Cargo.toml"
    root.write_text(
        '[workspace]\nmembers = ["user/wasm"]\n'
        f'exclude = {json.dumps(local)}\n{workspace}\n'
        f'[workspace.package]\n{common}\n'
    )
    shutil.copyfile(MANIFEST.with_name("Cargo.lock"), work / "Cargo.lock")
    for path in [*local, "user/wasm"]:
        dst = work / path
        dst.mkdir(parents=True)
        (dst / "src").symlink_to(ROOT / path / "src", target_is_directory=True)
        if path == "user/wasm":
            (dst / "Cargo.toml").write_text(package)
        else:
            shutil.copyfile(ROOT / path / "Cargo.toml", dst / "Cargo.toml")
    return root


def flags(work):
    # Уровень A0, как у остальных программ EL0 (aidctl::kbuild).
    # Последнее правило применяется первым. Временный каталог входит
    # в отладочные данные LLVM ещё до удаления символов из готового ELF.
    rustflags = ["-C", "target-feature=+fix-cortex-a53-835769",
                 "-C", "link-arg=--fix-cortex-a53-843419",
                 f"--remap-path-prefix={Path.home()}=~",
                 f"--remap-path-prefix={ROOT}=.",
                 f"--remap-path-prefix={work}=."]
    return f"target.{TARGET}.rustflags=" + json.dumps(rustflags, ensure_ascii=False)


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--test", action="store_true", help="проверить образец, ресурсы и терминал в QEMU")
    mode.add_argument("--check", action="store_true", help="тесты хоста, Clippy и сборка без QEMU")
    mode.add_argument("--console", action="store_true", help="оболочка AID с run wasm")
    parser.add_argument("--module", type=Path, help="свой бинарный модуль вместо проверочного")
    parser.add_argument("--offline", action="store_true", help="только кеш Cargo")
    parser.add_argument("--kvm", action="store_true", help="использовать KVM в проверках --test")
    parser.add_argument("--record", help="сохранить и сверить серию aidctl для --test")
    args = parser.parse_args()
    if (args.test or args.check) and args.module:
        parser.error("--test и --check рассчитаны на встроенный пример")
    if args.kvm and not args.test:
        parser.error("--kvm требует --test")
    if args.record is not None and (not args.test or not args.record):
        parser.error("--record требует --test и непустую метку")
    OUT.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "AID_STD_PROBE", "AIDCTL_CASES"):
        env.pop(key, None)
    if args.module:
        guest = args.module.resolve()
    else:
        guest = GUEST
        subprocess.run([
            "clang", "--target=wasm32-wasip1", "-std=c11", "-Wall", "-Wextra", "-Werror",
            "-Oz", "-nostdlib", "-ffreestanding", "-fno-builtin", "-Wl,--no-entry",
            "-Wl,--export-memory", "-Wl,--strip-all", "-Wl,-z,stack-size=32768",
            ROOT / "user/wasm/guest/probe.c", "-o", guest,
        ], check=True)
    if not 8 <= guest.stat().st_size <= 12288 or guest.read_bytes()[:8] != b"\0asm\1\0\0\0":
        parser.error("ожидается wasm32 до 12 КиБ")
    if args.test or args.check:
        cargo("test", "--lib", host=True, offline=args.offline, env=dict(env, AID_TEST_WASM=str(guest)))
        cargo("clippy", "--lib", "--tests", "--", "-D", "warnings", host=True, offline=args.offline, env=env)
        cargo("clippy", "--", "-D", "warnings", offline=args.offline, env=env)
    with tempfile.TemporaryDirectory(prefix="workspace-", dir=OUT) as tmp:
        manifest = build_workspace(Path(tmp))
        cargo("build", "--config", flags(manifest.parent), offline=args.offline, env=env, manifest=manifest)
        binary = BIN.read_bytes()
        if any(os.fsencode(p) in binary for p in (ROOT, tmp)):
            raise ValueError("в ELF хоста остался путь сборки")
    env.update(AID_WASM_PROBE=str(BIN), AID_WASM_MODULE=str(guest))
    if args.test:
        suite = "wasm-kvm" if args.kvm else "wasm"
        record = ["record", args.record, "--"] if args.record else []
        result = subprocess.run(["cargo", "aidctl", "--json", *record, "test", suite], env=env,
                                 cwd=ROOT, capture_output=True, text=True)
        if result.stderr:
            print(result.stderr, file=sys.stderr)
        if not result.stdout:
            raise SystemExit(result.returncode or 1)
        data = json.loads(result.stdout)
        if result.returncode or data["status"] != "ok":
            print(json.dumps(data.get("findings", data), ensure_ascii=False, indent=2), file=sys.stderr)
            raise SystemExit(1)
        if args.record:
            subprocess.run(["cargo", "aidctl", "verify", args.record, "--suite", suite],
                           env=env, cwd=ROOT, check=True)
            data = json.loads((ROOT / data["directory"] / "001/report.json").read_text())
        rows = data["data"]["cases"]
        if data["command"] != "test " + suite or data["data"]["filtered"] \
                or [row["case"] for row in rows] != CASES or not all(
                    row.get("ok") is True and not row.get("skipped") for row in rows):
            raise SystemExit("неполная проверка Wasm")
        print("WASI Preview 1: " + ", ".join(CASES) + " — успешно")
    elif args.console:
        subprocess.run(["cargo", "aidctl", "console"], cwd=ROOT, env=env, check=True)
    print(f"ELF: {BIN}\nWASI: {guest}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        sys.exit(f"aid-wasm: {exc}")
