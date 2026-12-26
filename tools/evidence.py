#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Серии aidctl: неизменяемые имена, проверяемые файлы и сопоставимые замеры."""

import argparse
import collections
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys


ROOT = Path.cwd()
OUT = ROOT / "target" / "aidctl"
ARCHIVE = OUT / "runs"
SCHEMA = 1
COMMANDS = {"doctor", "check", "build", "run", "test", "fuzz", "lab", "trace", "unsafe-audit"}
VARIABLES = ("AIDCTL_CASES", "AID_FUZZ_SEED", "AID_FUZZ_ITERS", "AID_FUZZ_THREADS",
             "AID_FUZZ_BUDGET_MS", "AID_MUTFUZZ_ITERS", "AID_MUTFUZZ_SEED", "AID_MEDIA_CHECK")
LEVELS = {"A0", "A1", "A2", "A3"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def unique(items):
    obj = {}
    for name, value in items:
        require(name not in obj, f"повтор поля JSON {name!r}")
        obj[name] = value
    return obj


def load(file):
    require(file.stat().st_size <= 256 << 20, f"слишком большой отчёт {file}")
    def nonfinite(_):
        raise ValueError("нечисловое значение JSON")
    return json.loads(file.read_text(encoding="utf-8"), object_pairs_hook=unique, parse_constant=nonfinite)


def save(file, data):
    with file.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write("\n")


def sha(file):
    h = hashlib.sha256()
    with file.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def sources(root):
    """Включаем код, конфигурации, сценарии и документы. Пропускаем результаты."""
    files = []
    for parent, dirs, leaves in os.walk(root, onerror=raise_error):
        dirs[:] = [d for d in dirs if d not in {".git", "target", "__pycache__", ".venv", ".claude"}]
        for d in dirs:
            require(not (Path(parent) / d).is_symlink(), f"неоднозначный каталог: {d}")
        for name in leaves:
            if name.endswith((".swp", ".swo", "~", ".pyc")):
                continue
            f = Path(parent) / name
            require(f.is_file() and not f.is_symlink(), f"необычный файл исходников: {f}")
            rel = f.relative_to(root).as_posix()
            require("\n" not in rel and "\r" not in rel, "перенос строки в пути")
            files.append(rel)
    return "".join(f"{sha(root / rel)}  {rel}\n" for rel in sorted(files, key=Path)).encode()


def raise_error(exc):
    raise exc


def output(*args):
    try:
        proc = subprocess.run(args, check=True, capture_output=True, timeout=20, text=True)
        return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def text(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def sensors():
    def snapshot(pattern, names):
        return {d.name: {key: text(d / key) for key in names} for d in sorted(Path("/sys").glob(pattern))}
    return {
        "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "thermal_millicelsius": snapshot("class/thermal/thermal_zone*", ("type", "temp")),
        "cpufreq_khz": snapshot("devices/system/cpu/cpufreq/policy*", (
            "affected_cpus", "scaling_cur_freq", "scaling_min_freq", "scaling_max_freq", "scaling_governor")),
    }


def toolchain():
    qemu = os.environ.get("AID_QEMU", "qemu-system-aarch64")
    return {
        "architecture": platform.machine(), "system": platform.system(), "kernel": platform.release(),
        "board": text("/sys/class/dmi/id/board_name") or text("/proc/device-tree/model"),
        "firmware": text("/sys/class/dmi/id/bios_version"),
        "cpu_count": os.cpu_count(),
        "affinity": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None,
        "rustc": output("rustc", "-vV"), "cargo": output("cargo", "-V"),
        "qemu": output(qemu, "--version"),
        "qemu_sha256": sha(Path(shutil.which(qemu))) if shutil.which(qemu) else None,
        "guests": {key: sha(Path(os.environ[key])) for key in ("AID_STD_PROBE", "AID_WASM_PROBE", "AID_WASM_MODULE")
                   if os.environ.get(key)},
    }


def run_path(name):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", name), "недопустимая метка серии")
    path = ARCHIVE / name
    require(not path.is_symlink(), "метка ведёт по символической ссылке")
    return path


def matrix_data(report):
    data = report["data"]
    return data.get("test integ", data.get("test kvm", data))


def validate(report, names, suite):
    require(report["tool"] == "aidctl" and report["status"] == "ok" and report["exit_code"] == 0,
            "команда завершилась с ошибкой")
    require(all(f["severity"] != "error" and f["code"] != "AID-TST-0015" for f in report["findings"]),
            "ошибка или неполная матрица")
    cmd = {"all": "run all", "integ": "test integ", "kvm": "test kvm"}[suite]
    require(report["command"] == cmd, f"нужен отчёт {cmd}")
    if suite == "all":
        data = report["data"]
        unit = data["check"]["test unit"]
        require(unit["failed"] == 0 and unit["passed"] > 0, "нет успешных модульных тестов")
        require("doctor" in data and "unsafe-audit" in data["check"] and "clippy" in data["check"],
                "не хватает результатов doctor/check")
        images = data["build"]["images"]
        require(len(images) == 4 and {i["level"] for i in images} == LEVELS
                and all(i["bytes"] > 0 and i["profile"] == "debug" for i in images),
                "нужны все четыре отладочных образа")
        require("test integ" in data, "нет вложенного test integ")
    table = matrix_data(report)
    require(names and len(names) == len(set(names)), "пустой или неоднозначный состав матрицы")
    require(table["filtered"] is False and table["expected"] == names, "состав матрицы изменён")
    rows = table["cases"]
    require([r["case"] for r in rows] == names, "пропущен, повторён или заменён сценарий")
    for row in rows:
        name = row["case"]
        require(row.get("ok") is True and row.get("skipped", False) is False, f"{name}: пропуск или отказ")
        require(row["level"] in LEVELS and row["profile"] == "debug", f"{name}: неверная сборка")
        require(row["machine"]["accelerator"] == ("kvm" if suite == "kvm" else "tcg"),
                f"{name}: другой ускоритель")
        require(row["data"]["timed_out"] is False and row["data"]["log"], f"{name}: нет журнала или таймаут")
    return len(rows)


def metrics(report):
    """Имена сеансов сохраняются. Замеры EL0 не участвуют в решении об успехе."""
    out = {}
    data = report["data"]
    if report["command"] == "lab bench":
        for key, n in data["metrics"].items():
            prefix = "count" if key in ("fast", "slow") else "instructions"
            out[f"{prefix}.{key}"] = n
    if report["command"] == "lab trace":
        for key in ("total", "kernel", "el0"):
            out[f"instructions.{key}"] = data[key]
    table = matrix_data(report)
    for row in table.get("cases", [{"case": "run", "data": data}]):
        case = row["case"]
        raw = row.get("data", {})
        for index, session in enumerate(raw.get("sessions", []), 1):
            for event, entries in session.items():
                for entry in entries:
                    part = entry.get("core", entry.get("name"))
                    base = f"{case}.{index}.{event}" + (f".{part}" if part is not None else "")
                    for k, value in entry.items():
                        if k not in {"core", "name", "uptime_ns", "ms"} and str(value).isascii() and str(value).isdigit():
                            out[f"{base}.{k}"] = int(value)
        # Только вложенные сообщения init. Не принимаем строки приложений
        # из терминала за машинные события ядра.
        index = 1
        for line in raw.get("log", []):
            if line.startswith("@aid:done "):
                index += 1
            found = re.fullmatch(r'@aid:user name=init text="@(ipc|ipcx|ipccap|ring|ringipc|nested-loan) ([^"]*)"', line)
            if found:
                for k, value in re.findall(r"(?:^| )(\w+)=(\d+)(?= |$)", found[2]):
                    if k.endswith("_ns"):
                        out[f"{case}.{index}.init.{found[1]}.{k}"] = int(value)
    return out


def config(report):
    data = report["data"]
    rows = matrix_data(report).get("cases", [{"case": "run", "machine": data.get("machine", {})}])
    result = []
    for r in rows:
        machine = dict(r.get("machine", {}))
        # Фактические пути к образам записаны в argv. При сравнении
        # оставляем параметры устройств и заменяем только корень проекта.
        if "argv" in machine:
            machine["argv"] = [s.replace(str(ROOT), "$ROOT") for s in machine["argv"]]
        level = r.get("level", data.get("level", data.get("image", {}).get("level")))
        profile = r.get("profile", data.get("build", data.get("image", {}).get("profile")))
        result.append([r["case"], level, profile, machine])
    return result


def artefacts(report, folder):
    """Только файлы известного назначения. Пути от гостя не открываем."""
    cmd = report["command"]
    data = report["data"]
    profiles = {(row["level"], row["profile"]) for row in matrix_data(report).get("cases", [])
                if "level" in row and "profile" in row}
    build = data["build"] if report["command"] == "run all" else data
    for image in build.get("images", []):
        profiles.add((image["level"], image["profile"]))
    if isinstance(data.get("image"), dict):
        profiles.add((data["image"]["level"], data["image"]["profile"]))
    hashes = {}
    for level, profile in sorted(profiles):
        require(level in LEVELS and profile in ("debug", "release"), "неверное имя образа")
        suffix = "-release" if profile == "release" else ""
        for name in (f"aid-{level.lower()}{suffix}.img", f"boot{suffix}.pkg"):
            file = ROOT / "target" / "aid" / name
            if file.is_file():
                hashes[name] = sha(file)
    if cmd == "lab trace" and report["status"] == "ok":
        for name in ("trace.txt", "trace-annot.txt", "trace-serial.log", "trace-gdb.log"):
            src = OUT / name
            if src.is_file():
                shutil.copyfile(src, folder / name)
    if cmd == "trace" and report["status"] == "ok":
        shutil.copyfile(data["out"], folder / "trace.json")
    return hashes


def record(args):
    command = args.command
    require(command and command[0] in COMMANDS, "укажите команду aidctl после --")
    require(1 <= args.repeat <= 100, "число повторов: 1…100")
    folder = run_path(args.label)
    folder.mkdir(parents=True, exist_ok=False)
    before = sources(ROOT)
    (folder / "source.sha256").write_bytes(before)
    digest = sha(folder / "source.sha256")
    rev = output("git", "rev-parse", "--verify", "HEAD") if (ROOT / ".git").exists() else None
    meta = {
        "schema": SCHEMA, "revision": rev, "source_sha256": digest, "command": command,
        "configuration": toolchain(), "environment": {k: os.environ[k] for k in VARIABLES if k in os.environ},
        "samples": [],
    }
    binary = os.environ["AIDCTL_BIN"]
    for i in range(1, args.repeat + 1):
        sample = folder / f"{i:03}"
        sample.mkdir()
        start = sensors()
        with (sample / "report.json").open("xb") as stdout, (sample / "stderr.log").open("xb") as stderr:
            rc = subprocess.run([binary, "--json", *command], stdout=stdout, stderr=stderr).returncode
        save(sample / "sensors.json", {"start": start, "end": sensors()})
        report = load(sample / "report.json")
        require(report["tool"] == "aidctl" and report["exit_code"] == rc, "неполный отчёт aidctl")
        raw = matrix_data(report).get("cases", [])
        ok = rc == 0 and report["status"] == "ok" and all(
            c.get("ok") is True and not c.get("skipped") for c in raw)
        save(sample / "metrics.json", metrics(report))
        binaries = artefacts(report, sample)
        files = {f.name: sha(f) for f in sorted(sample.iterdir())}
        meta["samples"].append({"ok": ok, "exit": rc, "files": files,
                                "binaries": binaries, "setup": config(report)})
        print(f"{args.label}/{i:03}: {report['command']} — {report['status']}, "
              f"{report['elapsed_ms']} мс, сценариев {len(raw)}", file=sys.stderr)
        for finding in report["findings"]:
            if finding["severity"] == "error":
                print(f"{finding['code']} {finding['message']!r}", file=sys.stderr)
        require(sources(ROOT) == before, "во время прогона изменились исходники, серия не завершена")
    save(folder / "manifest.json", meta)
    ok = all(row["ok"] for row in meta["samples"])
    return {"status": "ok" if ok else "fail", "directory": str(folder.relative_to(ROOT)),
            "source_sha256": digest, "revision": rev, "samples": args.repeat}


def read_series(label):
    folder = run_path(label)
    meta = load(folder / "manifest.json")
    require(meta["schema"] == SCHEMA and 1 <= len(meta["samples"]) <= 100, "версия или длина серии")
    require(sha(folder / "source.sha256") == meta["source_sha256"], "изменился манифест исходников")
    for i, row in enumerate(meta["samples"], 1):
        sample = folder / f"{i:03}"
        require(row["ok"] is True and row["exit"] == 0, f"{sample}: неудачная попытка")
        require({"report.json", "metrics.json", "sensors.json"} <= row["files"].keys(), "пропущены файлы серии")
        require(not sample.is_symlink(), "ссылка вместо каталога измерения")
        for name, expected in row["files"].items():
            require(Path(name).name == name and not (sample / name).is_symlink(), "недопустимый путь")
            require(sha(sample / name) == expected, f"{sample}/{name}: содержимое изменилось")
        report = load(sample / "report.json")
        require(report["status"] == "ok" and report["exit_code"] == 0, "в серии есть отказ")
        require(load(sample / "metrics.json") == metrics(report), "показатели расходятся с отчётом")
        require(row["setup"] == meta["samples"][0]["setup"], "разные конфигурации внутри серии")
        require(row["binaries"] == meta["samples"][0]["binaries"], "изменился образ внутри серии")
    return meta


def verify(args):
    meta = read_series(args.label)
    require(meta["source_sha256"] == hashlib.sha256(sources(ROOT)).hexdigest(),
            "отчёт относится к другому дереву исходников")
    require("AIDCTL_CASES" not in meta["environment"], "обнаружен фильтр AIDCTL_CASES")
    require(not meta["configuration"]["guests"], "SDK и внешние программы проверяются отдельно")
    key = "AIDCTL_KVM_MATRIX" if args.suite == "kvm" else "AIDCTL_TCG_MATRIX"
    names = os.environ[key].split(",")
    require(all(names), "нет перечня сценариев")
    for i, row in enumerate(meta["samples"], 1):
        report = load(run_path(args.label) / f"{i:03}" / "report.json")
        validate(report, names, args.suite)
        levels = {case["level"] for case in matrix_data(report)["cases"]}
        if args.suite == "all":
            levels |= LEVELS
        for name in ["boot.pkg", *(f"aid-{lev.lower()}.img" for lev in levels)]:
            require(name in row["binaries"], f"нет контрольной суммы {name}")
    return {"status": "ok", "suite": args.suite, "cases": len(names), "samples": len(meta["samples"]),
            "source_sha256": meta["source_sha256"]}


def distribution(numbers):
    s = sorted(numbers)
    def quantile(p):
        return s[(len(s) * p + 99) // 100 - 1]
    return {"n": len(s), "p50": quantile(50), "p95": quantile(95),
            "p99": quantile(99), "max": s[-1]}


def compare(args):
    left, right = read_series(args.base), read_series(args.new)
    for key in ("command", "configuration", "environment"):
        require(left[key] == right[key], f"различаются условия: {key}")
    require(left["samples"][0]["setup"] == right["samples"][0]["setup"], "различаются параметры гостя")
    def series(label, meta):
        result = collections.defaultdict(list)
        for i in range(1, len(meta["samples"]) + 1):
            for key, value in load(run_path(label) / f"{i:03}" / "metrics.json").items():
                require(type(value) is int and value >= 0, f"некорректный показатель: {key}")
                result[key].append(value)
        return result
    a, b = series(args.base, left), series(args.new, right)
    changes = {}
    missing = []
    for key in sorted(a.keys() | b.keys()):
        if len(a[key]) != len(left["samples"]) or len(b[key]) != len(right["samples"]):
            missing.append(key)
            continue
        old, new = distribution(a[key]), distribution(b[key])
        pct = None if old["p50"] == 0 else round(100 * (new["p50"] / old["p50"] - 1), 2)
        changes[key] = {"before": old, "after": new, "p50_change_pct": pct}
    require(changes, "нет общих измерений")
    return {"status": "ok", "before": left["source_sha256"], "after": right["source_sha256"],
            "missing": missing, "metrics": changes}


def main():
    parser = argparse.ArgumentParser(prog="cargo aidctl")
    parser.add_argument("--json", action="store_true")
    sub = parser.add_subparsers(required=True)
    p = sub.add_parser("record")
    p.add_argument("label")
    p.add_argument("--repeat", type=int, default=1)
    p.add_argument("command", nargs="+")
    p.set_defaults(func=record)
    p = sub.add_parser("compare")
    p.add_argument("base")
    p.add_argument("new")
    p.set_defaults(func=compare)
    p = sub.add_parser("verify")
    p.add_argument("label")
    p.add_argument("--suite", choices=("all", "integ", "kvm"), default="all")
    p.set_defaults(func=verify)
    args = parser.parse_args()
    try:
        result = args.func(args)
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError, OverflowError) as exc:
        result = {"status": "fail", "reason": str(exc)}
    print(json.dumps(result, ensure_ascii=False, indent=None if args.json else 2, allow_nan=False))
    return int(result["status"] != "ok")


if __name__ == "__main__":
    sys.exit(main())
