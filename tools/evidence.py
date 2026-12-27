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
SCHEMA = 3
HOST_SCHEMA = 1
METRICS_SCHEMA = 3
COMMANDS = {"doctor", "check", "build", "run", "test", "fuzz", "lab", "trace", "unsafe-audit", "board"}
VARIABLES = ("AIDCTL_CASES", "AID_FUZZ_SEED", "AID_FUZZ_ITERS", "AID_FUZZ_THREADS",
             "AID_FUZZ_BUDGET_MS", "AID_MUTFUZZ_ITERS", "AID_MUTFUZZ_SEED", "AID_MEDIA_CHECK", "AID_STD_COMPILER",
             "CI", "CARGO_INCREMENTAL", "CARGO_PROFILE_DEV_INCREMENTAL", "CARGO_PROFILE_RELEASE_INCREMENTAL",
             "CARGO_PROFILE_DEV_CODEGEN_UNITS", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS")
LEVELS = {"A0", "A1", "A2", "A3"}
APPS = {"sdk": ["fat32-write", "exfat-write", "service-std"],
        "wasm": ["wasm-services", "service-wasm"], "wasm-kvm": ["wasm-services", "service-wasm"]}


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
            if name == ".git" or name.endswith((".swp", ".swo", "~", ".pyc")):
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


def inventory(sysfs):
    """Доступные Linux атрибуты. Без чтения config, BAR, input, серийных номеров и дисков."""
    def link(d, name):
        p = d / name
        return p.resolve().name if p.is_symlink() else None
    def attrs(d, keys):
        return {key: text(d / key) for key in keys}
    acpi = {}
    pci = {}
    platform_devices = {}
    hid = []
    usb_irqs = collections.defaultdict(list)
    for d in sorted((sysfs / "kernel/irq").glob("[0-9]*")):
        for action in (text(d / "actions") or "").split(","):
            found = re.fullmatch(r"xhci-hcd:(usb[0-9]+)", action.strip())
            if found:
                usb_irqs[found[1]].append(dict(irq=d.name, hwirq=text(d / "hwirq")))
    for d in sorted((sysfs / "bus/acpi/devices").glob("*")):
        if d.name.startswith(("PNP0A08:", "PNP0D10:", "CIXH2030:", "CIXH2031:")):
            acpi[d.name] = attrs(d, ("path", "uid", "status"))
    for d in sorted((sysfs / "bus/pci/devices").glob("*")):
        pci[d.name] = dict(attrs(d, ("vendor", "device", "class", "revision")),
                           driver=link(d, "driver"), iommu_group=link(d, "iommu_group"))
    for d in sorted((sysfs / "bus/platform/devices").glob("*")):
        if d.name.startswith(("xhci-hcd.", "arm-smmu-v3.", "CIXH2030:", "CIXH2031:")):
            platform_devices[d.name] = {
                "driver": link(d, "driver"), "iommu_group": link(d, "iommu_group"),
                "parents": [s for s in d.resolve().parts[:-1] if s.startswith(("CIXH2030:", "CIXH2031:"))],
            }
    for d in sorted((sysfs / "bus/usb/devices").glob("*:*")):
        if text(d / "bInterfaceClass") == "03":
            parts = d.resolve().parts
            route = [s for s in parts if s.startswith(("CIXH2030:", "CIXH2031:", "xhci-hcd."))]
            bus = next((s for s in reversed(parts) if re.fullmatch(r"usb[0-9]+", s)), None)
            hid.append(dict(attrs(d, ("bInterfaceProtocol", "bInterfaceSubClass")),
                            route=route, bus=bus, interrupts=usb_irqs.get(bus, []), driver=link(d, "driver")))
    return {"scope": "linux-only", "acpi": acpi, "pci": pci, "platform": platform_devices,
            "hid_interfaces": hid, "aid_smmu_handoff": "unverified",
            "aid_usb_input": "unverified", "aid_nvme_io": "unverified"}


def correlate(observed, board):
    """Два наблюдения в разное время. Совпадение BDF или GSIV не даёт права на MMIO."""
    require(board["tool"] == "aidctl" and board["command"] == "board"
            and board["status"] == "ok" and board["exit_code"] == 0, "нужен успешный отчёт board")
    data = board["data"]
    esp = data.get("esp_log", {})
    require(not any(esp.get(k) is False for k in ("pending_matches_map", "log_matches_map", "same_probes"))
            and not (esp.get("pending") and esp.get("log") != "absent"),
            "возможны смешанные выгрузки: разделите снимки по загрузкам")
    matches = []
    seen = set()
    for function in data.get("functions", []):
        bdf = function["bdf"]
        require(bdf not in seen, "повтор BDF в отчёте платы")
        seen.add(bdf)
        dev = observed["pci"].get(bdf)
        linux_id = None
        if dev and dev.get("vendor") and dev.get("device"):
            linux_id = f"{int(dev['vendor'], 16):04x}:{int(dev['device'], 16):04x}"
        same = None
        if linux_id and dev.get("class"):
            same = linux_id == function["id"] and int(dev["class"], 16) == function["class"]
        matches.append({"bdf": bdf, "efi_id": function["id"], "linux_id": linux_id,
                        "same_id_class": same, "efi_bus_master": bool(function["command"] & 4),
                        "linux_group": dev.get("iommu_group") if dev else None})
    hid = []
    for device in observed["hid_interfaces"]:
        parents = [observed["acpi"][name] for name in device["route"]
                   if name.startswith("CIXH2030:") and name in observed["acpi"]]
        irqs = device["interrupts"]
        candidates = []
        if len(parents) == len(irqs) == 1:
            candidates = [u for u in data.get("xhci", []) if str(u["uid"]) == parents[0]["uid"]
                          and str(u["irq"]) == irqs[0]["hwirq"]]
        hid.append({"protocol": device["bInterfaceProtocol"], "linux_route": device["route"],
                    "linux_bus": device["bus"], "linux_interrupts": irqs,
                    "by_uid_gsiv": candidates[0] if len(candidates) == 1 else None})
    return {"scope": "separate-boots", "pci": matches, "linux_only_bdf": sorted(observed["pci"].keys() - seen),
            "efi_complete": data.get("pci_complete"), "aid_ecam_matches": data.get("pci_accepted"),
            "hid": hid, "aid_smmu_handoff": "unverified", "aid_usb_input": "unverified", "aid_nvme_io": "unverified"}


def host(args):
    require(platform.system() == "Linux", "нужен хост Linux")
    folder = run_path(args.label)
    observed = inventory(Path("/sys"))
    capture = {"schema": HOST_SCHEMA, "configuration": toolchain(), "sensors": sensors(), "inventory": observed}
    if args.board:
        require(args.board.is_file() and args.board.stat().st_size <= 256 << 20, "ожидался файл отчёта board")
        digest = sha(args.board)
        capture["comparison"] = dict(correlate(observed, load(args.board)), board_sha256=digest)
        require(digest == sha(args.board), "изменился файл board")
    folder.mkdir(parents=True, exist_ok=False)
    save(folder / "linux.json", capture)
    return {"status": "ok", "scope": observed["scope"], "path": str((folder / "linux.json").relative_to(ROOT)),
            "pci": len(observed["pci"]), "hid_interfaces": len(observed["hid_interfaces"]),
            "sha256": sha(folder / "linux.json")}


def qemu_modules():
    """Явно выбранный каталог модулей. Модель может быть и встроенной."""
    directory = os.environ.get("QEMU_MODULE_DIR")
    if not directory:
        return None
    gpu = Path(directory) / "hw-display-virtio-gpu.so"
    return {"path": str(gpu.parent.absolute()), "virtio_gpu_sha256": sha(gpu) if gpu.is_file() else None}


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
        "qemu_modules": qemu_modules(),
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


def firmware_stamp():
    """Путь выбирает aidctl тем же способом, что для QEMU. Из отчёта файлы не открываем."""
    path = os.environ.get("AIDCTL_EDK2")
    if path:
        try:
            return {"path": path, "sha256": sha(Path(path))}
        except OSError:
            pass  # Для запуска без UEFI установленная прошивка не нужна.
    return None


def boot_inputs(report):
    """Одна матрица не смешивает разные прошивки и профили загрузчика."""
    inputs = set()
    for row in matrix_data(report).get("cases", [report["data"]]):
        machine = row.get("machine", {})
        argv = machine.get("argv", [])
        if not machine.get("uefi"):
            require("-bios" not in argv, "прошивка указана для машины без UEFI")
            continue
        require(argv.count("-bios") == 1 and argv.index("-bios") + 1 < len(argv),
                "в параметрах машины UEFI нужен единственный -bios с путём")
        profile = row.get("profile") or row.get("image", {}).get("profile")
        require(profile in ("debug", "release"), "нет профиля загрузчика")
        inputs.add((argv[argv.index("-bios") + 1], profile))
    require(len(inputs) <= 1, "изменились прошивка или профиль загрузчика внутри матрицы")
    return next(iter(inputs), None)


def stamp_boot(meta, binaries, boot, before):
    if boot is None:
        return
    path, profile = boot
    require(before and before["path"] == path and firmware_stamp() == before,
            "прошивка EDK2 недоступна или изменилась во время прогона")
    meta["configuration"]["edk2"] = before
    loader = ROOT / "target" / "aarch64-unknown-uefi" / profile / "aid-boot.efi"
    require(loader.is_file() and loader.stat().st_size > 0, "нет собранного загрузчика UEFI")
    binaries["aid-boot.efi"] = sha(loader)


def check_boot(meta, binaries, report):
    """Проверка архива работает без доступа к машине, на которой он был записан."""
    boot = boot_inputs(report)
    firmware = meta.get("configuration", {}).get("edk2")
    if boot is None:
        require(firmware is None and "aid-boot.efi" not in binaries, "лишняя прошивка или загрузчик")
        return
    require(firmware and firmware["path"] == boot[0]
            and re.fullmatch("[0-9a-f]{64}", firmware["sha256"])
            and re.fullmatch("[0-9a-f]{64}", binaries.get("aid-boot.efi", "")),
            "не подтверждены прошивка и загрузчик UEFI")


def validate(report, names, suite):
    require(report["tool"] == "aidctl" and report["status"] == "ok" and report["exit_code"] == 0,
            "команда завершилась с ошибкой")
    require(all(f["severity"] != "error" and f["code"] != "AID-TST-0015" for f in report["findings"]),
            "ошибка или неполная матрица")
    cmd = {"all": "run all", "release": "build", "a2": "run",
           "kvm-release": "test kvm"}.get(suite, "test " + suite)
    require(report["command"] == cmd, f"нужен отчёт {cmd}")
    if suite == "a2":
        validate_a2(report)
        return 1
    if suite in ("release", "all"):
        data = report["data"]
        images = (data if suite == "release" else data["build"])["images"]
        profile = "release" if suite == "release" else "debug"
        require(len(images) == 4 and {i["level"] for i in images} == LEVELS
                and all(i["bytes"] > 0 and i["profile"] == profile for i in images),
                f"нужны все четыре образа {profile}")
        if suite == "release":
            return len(images)
        unit = data["check"]["test unit"]
        require(unit["failed"] == 0 and unit["passed"] > 0, "нет успешных модульных тестов")
        require("doctor" in data and "unsafe-audit" in data["check"] and "clippy" in data["check"],
                "не хватает результатов doctor/check")
        require("test integ" in data, "нет вложенного test integ")
    table = matrix_data(report)
    require(names and len(names) == len(set(names)), "пустой или неоднозначный состав матрицы")
    require(table["filtered"] is False and table["expected"] == names, "состав матрицы изменён")
    rows = table["cases"]
    require([r["case"] for r in rows] == names, "пропущен, повторён или заменён сценарий")
    for row in rows:
        name = row["case"]
        require(row.get("ok") is True and row.get("skipped", False) is False, f"{name}: пропуск или отказ")
        profile = "release" if suite == "kvm-release" else "debug"
        require(row["level"] in LEVELS and row["profile"] == profile, f"{name}: неверная сборка")
        require(row["machine"]["accelerator"] == ("kvm" if suite in ("kvm", "kvm-release", "wasm-kvm") else "tcg"),
                f"{name}: другой ускоритель")
        require(row["data"]["timed_out"] is False and row["data"]["log"], f"{name}: нет журнала или таймаут")
    return len(rows)


def validate_a2(report):
    """Проверка точного образа A2 с QR и повторным входом UEFI."""
    data = report["data"]
    m = data["machine"]
    require(data["image"]["profile"] == "release" and data["image"]["level"] == "A2"
            and m["accelerator"] == "tcg" and m["uefi"] is True and m["smp"] == 12
            and data["verified_image_bytes"] > 0 and data["timed_out"] is False
            and data["exit_code"] == 0 and data["done"]["status"] == "ok",
            "нужен успешный запуск копии A2 release в UEFI на 12 ЦП")
    required = {"контрольный образ", "журнал на ESP", "журнал QR-кодами", "virtio-console",
                "стек ядра", "загрузка"}
    require(required <= {c["name"] for c in report["checks"] if c["ok"] is True},
            "нет сверки образа, обоих журналов, консоли, стека или загрузки")
    # Нужны итоги ядра. Слова EL0, в том числе внутри @aid:user, не подходят.
    for event, expected in {
        "boot": {"image": "A2"},
        "smp": {"online": "12", "cores": "12", "failed": "0", "held": "0"},
        "mm": {"granule": "16K", "early": "1"},
        "policy": {"name": "baseline", "queue": "eevdf", "placement": "static", "migration": "0"},
        "caps": {"revokers": "0"},
        "sched": {"live_threads": "0"},
        "proc": {"live": "0", "leaked_pages": "0"},
        "ipc": {"leased": "0", "payload_pages": "0"},
        "vm": {"memobjs": "0"},
        "pools": {"live": "1", "root_used": "0", "objs": "0", "user_leaked": "0"},
        "objs": dict.fromkeys("channels timers rings sleeps polls dma_domains dma_held ports its_held".split(), "0"),
        "done": {"status": "ok"},
        "init": {"exit": "0"},
    }.items():
        rows = [s.split()[1:] for s in data["log"] if s.startswith(f"@aid:{event} ")]
        if event == "init":
            rows = [r for r in rows if any(t.startswith("exit=") for t in r)]
        require(len(rows) == 1, f"нужен ровно один итог {event}")
        for key, value in expected.items():
            require([t for t in rows[0] if t.startswith(key + "=")] == [f"{key}={value}"],
                    f"не подтверждено {event}.{key}={value}")


def metrics(report, version=METRICS_SCHEMA):
    """Имена сеансов сохраняются. Замеры EL0 не участвуют в решении об успехе."""
    require(version in (1, 2, METRICS_SCHEMA), "неизвестный формат показателей")
    out = {}
    data = report["data"]
    # При отказе до замера (например, нет QEMU) lab возвращает пустой
    # объект. Сохраняем исходную ошибку и не подставляем нулевой замер.
    if report.get("status") == "fail" and data == {}:
        return out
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
                    part = entry.get("core", entry.get("name", entry.get("rank")))
                    base = f"{case}.{index}.{event}" + (f".{part}" if part is not None else "")
                    for k, value in entry.items():
                        if k not in {"core", "name", "rank", "uptime_ns", "ms"} and str(value).isascii() and str(value).isdigit():
                            out[f"{base}.{k}"] = int(value)
        # Только вложенные сообщения init. Не принимаем строки приложений
        # из терминала за машинные события ядра.
        index = 1
        disk = 0
        probe = 0
        for line in raw.get("log", []):
            if line.startswith("@aid:done "):
                index += 1
                disk = 0
                probe = 0
            # Пробник повторяет весь опыт при паузе хоста. Не затираем
            # результаты первой попытки следующей, даже если она успешна.
            if version >= 3 and line.startswith('@aid:user name=init text="@regions-touch '):
                touch = re.fullmatch(
                    r'@aid:user name=init text="@regions-touch unmap_ns=(\d+) decommit_ns=(\d+) '
                    r'unmap_calls=(\d+) decommit_calls=(\d+)"', line)
                if touch:
                    probe += 1
                    base = f"{case}.{index}.init.regions-touch.{probe}"
                    for i, phase in enumerate(("unmap", "decommit"), 1):
                        calls = int(touch[i + 2])
                        out[f"{base}.{phase}_calls"] = calls
                        # На коротком этапе пробник мог не получить ЦП.
                        if calls:
                            out[f"{base}.{phase}_ns"] = int(touch[i])
            found = re.fullmatch(r'@aid:user name=init text="@(ipc|ipcx|ipccap|ring|ringipc|nested-loan|file-synced|file-remount|rng-burst) ([^"]*)"', line)
            if found:
                for k, value in re.findall(r"(?:^| )(\w+)=(\d+)(?= |$)", found[2]):
                    if k.endswith("_ns"):
                        out[f"{case}.{index}.init.{found[1]}.{k}"] = int(value)
            load_sample = re.fullmatch(r'@aid:user name=load text="@load mode=(cpu|memory) ([^"]*)"', line)
            if load_sample:
                for k, value in re.findall(r"(?:^| )(rounds|elapsed_ns|peak_ns)=(\d+)(?= |$)", load_sample[2]):
                    out[f"{case}.{index}.load.{load_sample[1]}.{k}"] = int(value)
            vblk = re.fullmatch(r'@aid:user name=vblk text="@vblk-io irqs=(\d+) rechecks=(\d+)"', line)
            if vblk and version >= 2:
                disk += 1
                out[f"{case}.{index}.vblk.{disk}.irqs"] = int(vblk[1])
                out[f"{case}.{index}.vblk.{disk}.rechecks"] = int(vblk[2])
    return out


def config(report, source_root=ROOT):
    # При чтении перенесённой серии корень нужен только для сравнения строк.
    # Ни один файл в прежнем рабочем каталоге не открываем.
    root = str(source_root)
    require(os.path.isabs(root), "нужен абсолютный путь к дереву исходников")
    data = report["data"]
    rows = matrix_data(report).get("cases", [{"case": "run", "machine": data.get("machine", {})}])
    result = []
    for r in rows:
        machine = dict(r.get("machine", {}))
        # Фактические пути к образам записаны в argv. При сравнении
        # оставляем параметры устройств и заменяем только корень проекта.
        if "argv" in machine:
            machine["argv"] = [s.replace(root, "$ROOT") for s in machine["argv"]]
            # В глубоком рабочем каталоге путь к сокету длиннее sun_path.
            # Временный HMP-сокет содержит PID именно этого aidctl. Имя
            # сценария и все остальные параметры монитора сохраняем.
            argv = machine["argv"]
            for i, arg in enumerate(argv):
                if i and argv[i - 1] == "-monitor":
                    short = re.fullmatch(r"unix:/.*/aidctl-[0-9]+-([a-z0-9-]+)\.sock,server=on,wait=off", arg)
                    if short:
                        argv[i] = f"unix:$ROOT/target/aidctl/{short[1]}/monitor.sock,server=on,wait=off"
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


def board_inputs(command):
    require(len(command) == 2 or (len(command) == 4 and command[2] == "--log"),
            "record: board КАТАЛОГ-AID [--log ФАЙЛ]")
    folder = Path(command[1])
    require(folder.is_dir() and not folder.is_symlink(), "нужен каталог одного запуска")
    files = {"ACPI.BIN", "BOARD.DTB", "PLATFORM.BIN", "PENDING.TXT", "STOP.TXT",
             "MEMMAP.TXT", "MEMMAP2.TXT", "LOG.TXT", "CMDLINE.TXT", "AID.IMG", "BOOT.PKG", "FONTLIC.TXT"}
    stamps = {}
    def stamp(name, path):
        require(name not in stamps and path.is_file() and not path.is_symlink()
                and path.stat().st_size <= 64 << 20, f"неоднозначный файл выгрузки {name}")
        stamps[name] = sha(path)
    for path in folder.iterdir():
        name = path.name.upper()
        if name in files:
            stamp(name, path)
    if len(command) == 4:
        stamp("kernel_log", Path(command[-1]))
    return stamps


def image_input(command):
    """Указанный файл никогда не передаётся гостю. Запоминаем, что сравнивали."""
    for i, token in enumerate(command):
        if token == "--verify-image":
            require(i + 1 < len(command), "требуется путь к образу")
            return Path(command[i + 1])
        if token.startswith("--verify-image="):
            return Path(token.split("=", 1)[1])
    return None


def git_state():
    if not (ROOT / ".git").exists():
        return None, None
    revision = output("git", "rev-parse", "--verify", "HEAD")
    return revision, bool(revision) and output("git", "status", "--porcelain") == ""


def run_environment():
    """Только параметры испытаний и сборки. CI влияет на выбор Cargo по умолчанию."""
    return {k: os.environ[k] for k in VARIABLES if k in os.environ}


def record(args):
    command = args.command
    require(command and command[0] in COMMANDS, "укажите команду aidctl после --")
    require(1 <= args.repeat <= 100, "число повторов: 1…100")
    folder = run_path(args.label)
    folder.mkdir(parents=True, exist_ok=False)
    before = sources(ROOT)
    (folder / "source.sha256").write_bytes(before)
    digest = sha(folder / "source.sha256")
    rev, clean = git_state()
    meta = {
        "schema": SCHEMA, "metrics_schema": METRICS_SCHEMA,
        "revision": rev, "clean": clean, "source_sha256": digest, "source_root": str(ROOT), "command": command,
        "configuration": toolchain(), "environment": run_environment(),
        "samples": [],
    }
    if command[0] == "board":
        # Ревизия и SHA исходников здесь относятся к анализатору. Образ
        # AID из другого запуска идентифицируют только сами входные файлы.
        meta["scope"] = "offline-board"
        meta["board_inputs"] = board_inputs(command)
    original = image_input(command) if command[0] == "run" else None
    if original:
        require(original.is_file() and not original.is_symlink(), "ожидался обычный файл образа")
        meta["image_sha256"] = sha(original)
    binary = os.environ["AIDCTL_BIN"]
    firmware = firmware_stamp() if command[0] in ("run", "test", "fuzz") else None
    for i in range(1, args.repeat + 1):
        sample = folder / f"{i:03}"
        sample.mkdir()
        start = sensors()
        with (sample / "report.json").open("xb") as stdout, (sample / "stderr.log").open("xb") as stderr:
            rc = subprocess.run([binary, "--json", *command], stdout=stdout, stderr=stderr).returncode
        save(sample / "sensors.json", {"start": start, "end": sensors()})
        report = load(sample / "report.json")
        require(report["tool"] == "aidctl" and report["exit_code"] == rc, "неполный отчёт aidctl")
        require(sha(sample / "report.json") == sha(OUT / "last-report.json"),
                "сохранённый отчёт расходится с выводом, проверьте одновременные запуски")
        raw = matrix_data(report).get("cases", [])
        ok = rc == 0 and report["status"] == "ok" and all(
            c.get("ok") is True and not c.get("skipped") for c in raw)
        if original:
            ok &= (report["data"].get("verified_image_bytes") == original.stat().st_size
                   and sha(original) == meta["image_sha256"])
        if report["command"] == "lab trace":
            ok &= report["data"].get("complete") is True
        save(sample / "metrics.json", metrics(report))
        binaries = artefacts(report, sample)
        if ok:
            stamp_boot(meta, binaries, boot_inputs(report), firmware)
        files = {f.name: sha(f) for f in sorted(sample.iterdir())}
        meta["samples"].append({"ok": ok, "exit": rc, "files": files,
                                "binaries": binaries, "setup": config(report)})
        print(f"{args.label}/{i:03}: {report['command']} — {report['status']}, "
              f"{report['elapsed_ms']} мс, сценариев {len(raw)}", file=sys.stderr)
        for finding in report["findings"]:
            if finding["severity"] == "error":
                print(f"{finding['code']} {finding['message']!r}", file=sys.stderr)
        require(sources(ROOT) == before, "во время прогона изменились исходники, серия не завершена")
        require(git_state() == (rev, clean), "во время прогона изменились ревизия или состояние Git")
        require(qemu_modules() == meta["configuration"]["qemu_modules"],
                "во время прогона изменился каталог модулей QEMU или virtio-gpu")
        if "board_inputs" in meta:
            require(board_inputs(command) == meta["board_inputs"], "изменились входные файлы платы")
    save(folder / "manifest.json", meta)
    ok = all(row["ok"] for row in meta["samples"])
    return {"status": "ok" if ok else "fail", "directory": str(folder.relative_to(ROOT)),
            "source_sha256": digest, "revision": rev, "samples": args.repeat}


def read_series(label):
    folder = run_path(label)
    meta = load(folder / "manifest.json")
    require(meta["schema"] in (1, 2, SCHEMA) and 1 <= len(meta["samples"]) <= 100, "версия или длина серии")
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
        if meta["schema"] >= 2:
            check_boot(meta, row["binaries"], report)
        if meta["schema"] >= 3:
            require(row["setup"] == config(report, meta["source_root"]),
                    "параметры машины расходятся с отчётом")
        require(load(sample / "metrics.json") == metrics(report, meta.get("metrics_schema", 1)),
                "показатели расходятся с отчётом")
        require(row["setup"] == meta["samples"][0]["setup"], "разные конфигурации внутри серии")
        require(row["binaries"] == meta["samples"][0]["binaries"], "изменился образ внутри серии")
    return meta


def verify(args):
    meta = read_series(args.label)
    require(meta["source_sha256"] == hashlib.sha256(sources(ROOT)).hexdigest(),
            "отчёт относится к другому дереву исходников")
    require("AIDCTL_CASES" not in meta["environment"], "обнаружен фильтр AIDCTL_CASES")
    if args.require_clean:
        require(meta.get("clean") is True and (meta["revision"], True) == git_state(),
                "для приёмки нужны текущая ревизия и чистое дерево Git при записи и сверке")
    require((args.image is not None) == (args.suite == "a2"), "--image требуется только для --suite a2")
    guests = set(meta["configuration"]["guests"])
    needed = set()
    if args.suite == "sdk":
        needed = {"AID_STD_PROBE"}
    elif args.suite in ("wasm", "wasm-kvm"):
        needed = {"AID_WASM_PROBE", "AID_WASM_MODULE"}
    require(guests == needed, "другой набор внешних программ")
    if args.suite == "a2":
        names = ["A2"]
        require(image_input(meta["command"]) is not None and args.image.is_file()
                and not args.image.is_symlink() and sha(args.image) == meta["image_sha256"],
                "не совпадает проверенный файл образа A2")
    elif args.suite == "release":
        names = sorted(LEVELS)
    elif args.suite in APPS:
        names = APPS[args.suite]
    else:
        key = "AIDCTL_KVM_MATRIX" if args.suite in ("kvm", "kvm-release") else "AIDCTL_TCG_MATRIX"
        names = os.environ[key].split(",")
        require(all(names), "нет перечня сценариев")
    for i, row in enumerate(meta["samples"], 1):
        report = load(run_path(args.label) / f"{i:03}" / "report.json")
        validate(report, names, args.suite)
        if args.suite == "a2":
            levels = {"A2"}
            require(report["data"]["verified_image_bytes"] == args.image.stat().st_size,
                    "проверен другой размер образа")
        else:
            levels = LEVELS if args.suite in ("all", "release") else {
                case["level"] for case in matrix_data(report)["cases"]}
        suffix = "-release" if args.suite in ("release", "a2", "kvm-release") else ""
        for name in [f"boot{suffix}.pkg", *(f"aid-{lev.lower()}{suffix}.img" for lev in levels)]:
            require(re.fullmatch("[0-9a-f]{64}", row["binaries"].get(name, "")),
                    f"нет контрольной суммы {name}")
    return {"status": "ok", "suite": args.suite, "cases": len(names), "samples": len(meta["samples"]),
            "source_sha256": meta["source_sha256"], "revision": meta.get("revision"), "clean": meta.get("clean")}


def distribution(numbers):
    s = sorted(numbers)
    def quantile(p):
        return s[(len(s) * p + 99) // 100 - 1]
    return {"n": len(s), "p50": quantile(50), "p95": quantile(95),
            "p99": quantile(99), "max": s[-1]}


def compare(args):
    left, right = read_series(args.base), read_series(args.new)
    require("board_inputs" not in left and "board_inputs" not in right,
            "повторный разбор прежней выгрузки не является новым измерением платы")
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
    p = sub.add_parser("host")
    p.add_argument("label")
    p.add_argument("--board", type=Path, help="отдельный JSON от cargo aidctl --json board")
    p.set_defaults(func=host)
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
    p.add_argument("--suite", choices=("all", "integ", "kvm", "kvm-release", "release", "a2", *APPS), default="all")
    p.add_argument("--image", type=Path)
    p.add_argument("--require-clean", action="store_true")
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
