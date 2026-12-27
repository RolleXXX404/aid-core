# SPDX-License-Identifier: Apache-2.0
"""Проверки архивов и критериев приёмки без запуска гостя."""

import copy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import evidence as ev


def report():
    names = ["one", "two"]
    rows = [{"case": name, "ok": True, "level": "A0", "profile": "debug",
             "machine": {"accelerator": "tcg"}, "data": {"log": ["ok"], "timed_out": False}}
            for name in names]
    return {
        "tool": "aidctl", "status": "ok", "exit_code": 0, "findings": [], "command": "run all",
        "data": {"doctor": {}, "check": {"test unit": {"passed": 1, "failed": 0},
                                         "unsafe-audit": {}, "clippy": {}},
                 "build": {"images": [{"bytes": 1, "profile": "debug", "level": f"A{i}"} for i in range(4)]},
                 "test integ": {"expected": names, "cases": rows, "filtered": False}},
    }


class Evidence(unittest.TestCase):
    def test_failed_lab_without_measurements_still_records_each_attempt(self):
        for command in (["lab", "bench"], ["lab", "trace", "ipc"]):
            failed = dict(tool="aidctl", status="fail", exit_code=1, elapsed_ms=0,
                          command=" ".join(command[:2]), data={},
                          findings=[dict(code="AID-ENV-0003", severity="error", message="нет QEMU")])
            with self.assertRaises(KeyError):
                ev.metrics(dict(failed, status="ok", exit_code=0))
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                out = root / "target/aidctl"

                def run(args, stdout, stderr):
                    self.assertEqual(args, ["aidctl", "--json", *command])
                    encoded = json.dumps(failed).encode()
                    stdout.write(encoded)
                    (out / "last-report.json").write_bytes(encoded)
                    return SimpleNamespace(returncode=1)

                with patch.multiple(ev, ROOT=root, OUT=out, ARCHIVE=out / "runs"), \
                     patch.dict(ev.os.environ, {"AIDCTL_BIN": "aidctl"}, clear=True), \
                     patch.object(ev, "toolchain", return_value={"qemu_modules": None}), \
                     patch.object(ev, "sensors", return_value={}), \
                     patch.object(ev.subprocess, "run", side_effect=run), patch("sys.stderr"):
                    result = ev.record(SimpleNamespace(label="missing", command=command, repeat=2))
                    self.assertEqual(result["status"], "fail")
                    folder = ev.run_path("missing")
                    samples = ev.load(folder / "manifest.json")["samples"]
                    self.assertEqual(len(samples), 2)
                    for i, sample in enumerate(samples, 1):
                        self.assertFalse(sample["ok"])
                        self.assertEqual(sample["exit"], 1)
                        self.assertEqual(ev.load(folder / f"{i:03}/metrics.json"), {})
                        self.assertEqual(ev.load(folder / f"{i:03}/report.json"), failed)
                    with self.assertRaisesRegex(ValueError, "неудачная попытка"):
                        ev.read_series("missing")

    def test_cargo_environment_is_part_of_the_comparison(self):
        args = SimpleNamespace(base="a", new="b")
        with patch.dict(ev.os.environ, {"UNRELATED": "not recorded"}, clear=True):
            blank = ev.run_environment()
            self.assertEqual(blank, {})
            for key in ("CI", "CARGO_INCREMENTAL", "CARGO_PROFILE_DEV_INCREMENTAL",
                        "CARGO_PROFILE_RELEASE_INCREMENTAL", "CARGO_PROFILE_DEV_CODEGEN_UNITS",
                        "CARGO_PROFILE_RELEASE_CODEGEN_UNITS"):
                with patch.dict(ev.os.environ, {key: "1"}):
                    changed = ev.run_environment()
                self.assertEqual(changed, {key: "1"})
                left = {"command": ["lab", "bench"], "configuration": {}, "environment": blank}
                right = dict(left, environment=changed)
                with patch.object(ev, "read_series", side_effect=[left, right]), \
                     self.assertRaisesRegex(ValueError, "environment"):
                    ev.compare(args)

    def test_explicit_qemu_module_directory_is_part_of_the_configuration(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(ev.os.environ, {"QEMU_MODULE_DIR": tmp}):
            gpu = Path(tmp) / "hw-display-virtio-gpu.so"
            self.assertEqual(ev.qemu_modules(), {"path": tmp, "virtio_gpu_sha256": None})
            gpu.write_bytes(b"gpu v1")
            stamp = ev.qemu_modules()
            self.assertEqual(stamp["virtio_gpu_sha256"], ev.sha(gpu))
            gpu.write_bytes(b"gpu v2")
            self.assertNotEqual(stamp, ev.qemu_modules())
            del ev.os.environ["QEMU_MODULE_DIR"]
            self.assertIsNone(ev.qemu_modules())

    def test_uefi_records_both_inputs_and_checks_the_actual_bios_argument(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(ev, "ROOT", Path(tmp)):
            bios = Path(tmp) / "QEMU_EFI.fd"
            bios.write_bytes(b"firmware v1")
            machine = {"uefi": True, "argv": ["-bios", str(bios)]}
            run = {"data": {"machine": machine, "image": {"profile": "release"}}}
            loader = Path(tmp) / "target/aarch64-unknown-uefi/release/aid-boot.efi"
            loader.parent.mkdir(parents=True)
            loader.write_bytes(b"release loader")
            meta, bins = {"configuration": {}}, {}
            with patch.dict(ev.os.environ, {"AIDCTL_EDK2": str(bios)}):
                before = ev.firmware_stamp()
                ev.stamp_boot(meta, bins, ev.boot_inputs(run), before)
                self.assertEqual(bins, {"aid-boot.efi": ev.sha(loader)})
                self.assertEqual(meta["configuration"]["edk2"]["sha256"], ev.sha(bios))
                bios.write_bytes(b"firmware v2")
                with self.assertRaises(ValueError):
                    ev.stamp_boot(meta, {}, ev.boot_inputs(run), before)
            # Анализ сохранённой серии не открывает пути из старого отчёта.
            bios.unlink()
            loader.unlink()
            ev.check_boot(meta, bins, run)
            with self.assertRaises(ValueError):
                ev.check_boot(meta, {}, run)
            with self.assertRaises(ValueError):
                ev.check_boot({"configuration": {}}, bins, run)
            for argv in ([], ["-bios"], ["-bios", "elsewhere"], machine["argv"] * 2):
                with patch.dict(machine, {"argv": argv}), self.assertRaises(ValueError):
                    ev.check_boot(meta, bins, run)

    def test_uefi_matrix_uses_one_loader_profile_and_one_firmware(self):
        r = report()
        rows = ev.matrix_data(r)["cases"]
        for row in rows:
            row["machine"].update(uefi=True, argv=["-bios", "board.fd"])
        self.assertEqual(ev.boot_inputs(r), ("board.fd", "debug"))
        with patch.dict(rows[0], {"profile": "release"}), self.assertRaises(ValueError):
            ev.boot_inputs(r)
        for changes in [{"uefi": False}, {"argv": ["-bios", "other.fd"]}]:
            with patch.dict(rows[1]["machine"], changes), self.assertRaises(ValueError):
                ev.boot_inputs(r)
        rows[0]["machine"] = {}
        self.assertEqual(ev.boot_inputs(r), ("board.fd", "debug"))

    def test_temporary_monitor_matches_its_normal_path_only(self):
        def capture(path, option="-monitor"):
            return ev.config({"data": {"machine": {"argv": [option, f"unix:{path},server=on,wait=off"]}}})
        saved = capture(f"{ev.ROOT}/target/aidctl/screen-usb/monitor.sock")
        for pid in (1, 2003):
            self.assertEqual(saved, capture(f"/tmp/aidctl-{pid}-screen-usb.sock"))
        self.assertNotEqual(saved, capture("/tmp/aidctl-34-screen.sock"))
        self.assertNotEqual(saved, capture("/tmp/aidctl-34-screen-usb.sock", "-chardev"))
        self.assertNotEqual(saved, capture("/tmp/other-34-screen-usb.sock"))

    def test_only_unambiguous_irq_and_uid_identify_a_controller_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub = root / "bus/acpi/devices/CIXH2030:06"
            irq = root / "kernel/irq/107"
            dev = root / "bus/pci/devices/0000:c0:00.0"
            interface = root / "bus/usb/devices/1-1:1.0"
            dest = root / "platform/CIXH2030:06/CIXH2031:06/xhci-hcd.8.auto/usb1/1-1:1.0"
            for path in [hub, irq, dev, interface.parent, dest]:
                path.mkdir(parents=True)
            interface.symlink_to(dest)
            (dest / "bInterfaceClass").write_text("03\n")
            (dest / "bInterfaceProtocol").write_text("01\n")
            (hub / "uid").write_text("6\n")
            (irq / "actions").write_text("xhci-hcd:usb1\n")
            (irq / "hwirq").write_text("272\n")
            for key, value in [("vendor", "0x1f6c"), ("device", "0x0001"), ("class", "0x060400")]:
                (dev / key).write_text(value)
            obs = ev.inventory(root)
        board = {"tool": "aidctl", "command": "board", "status": "ok", "exit_code": 0, "data": {
            "pci_complete": False, "functions": [{"bdf": dev.name, "id": "17cd:0100",
                                                 "class": 0x060400, "command": 7}],
            "xhci": [{"uid": 6, "irq": 272, "name": "USB0", "coherent": False}]}}
        got = ev.correlate(obs, board)
        self.assertEqual(got["scope"], "separate-boots")
        self.assertEqual(got["hid"][0]["by_uid_gsiv"]["name"], "USB0")
        self.assertFalse(got["pci"][0]["same_id_class"])
        self.assertTrue(got["pci"][0]["efi_bus_master"])
        self.assertIsNone(got["aid_ecam_matches"])
        self.assertEqual(got["aid_usb_input"], "unverified")
        for field in ("uid", "irq"):
            bad = copy.deepcopy(board)
            bad["data"]["xhci"][0][field] += 1
            self.assertIsNone(ev.correlate(obs, bad)["hid"][0]["by_uid_gsiv"])
        board["data"]["xhci"] *= 2
        self.assertIsNone(ev.correlate(obs, board)["hid"][0]["by_uid_gsiv"])
        board["data"]["esp_log"] = {"pending_matches_map": False}
        with self.assertRaises(ValueError):
            ev.correlate(obs, board)

    def test_offline_board_stamps_only_known_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "platform.bin").write_bytes(b"capture")
            (root / "private.txt").write_bytes(b"ignored")
            log = root / "QR-09.TXT"
            log.write_bytes(b"log")
            cmd = ["board", str(root), "--log", str(log)]
            self.assertEqual(ev.board_inputs(cmd),
                             {"PLATFORM.BIN": ev.sha(root / "platform.bin"), "kernel_log": ev.sha(log)})
            (root / "PLATFORM.BIN").write_bytes(b"duplicate")
            with self.assertRaises(ValueError):
                ev.board_inputs(cmd)

    def test_verified_disk_is_stamped_for_both_argument_forms(self):
        path = Path("builds/AID board.img")
        for options in [["--verify-image", str(path)], ["--verify-image=" + str(path)]]:
            self.assertEqual(ev.image_input(["run", "--qr", *options]), path)
        self.assertIsNone(ev.image_input(["run", "--esp-log"]))
        with self.assertRaises(ValueError):
            ev.image_input(["run", "--verify-image"])

    def test_image_acceptance_needs_both_logs_and_no_leaks(self):
        boot = {
            "tool": "aidctl", "command": "run", "status": "ok", "exit_code": 0, "findings": [],
            "checks": [{"name": n, "ok": True} for n in
                       ("контрольный образ", "журнал на ESP", "журнал QR-кодами", "virtio-console",
                        "стек ядра", "загрузка")],
            "data": {
                "machine": {"accelerator": "tcg", "uefi": True, "smp": 12},
                "image": {"level": "A2", "profile": "release"},
                "done": {"status": "ok"}, "exit_code": 0, "timed_out": False, "verified_image_bytes": 6,
                "log": [
                    "@aid:boot image=A2", "@aid:mm early=1 granule=16K",
                    "@aid:smp online=12 cores=12 failed=0 held=0",
                    "@aid:policy name=baseline queue=eevdf placement=static migration=0",
                    "@aid:init start", "@aid:caps revokers=0", "@aid:sched live_threads=0",
                    "@aid:proc live=0 leaked_pages=0", "@aid:ipc leased=0 payload_pages=0",
                    "@aid:vm memobjs=0", "@aid:pools live=1 root_used=0 objs=0 user_leaked=0",
                    "@aid:objs channels=0 timers=0 rings=0 sleeps=0 polls=0 dma_domains=0 dma_held=0 ports=0 its_held=0",
                    "@aid:init exit=0", "@aid:done status=ok",
                ],
            },
        }
        self.assertEqual(ev.validate(boot, ["A2"], "a2"), 1)
        for change in (
            lambda x: x["checks"].pop(1),
            lambda x: x["checks"][2].update(ok=False),
            lambda x: x["data"]["machine"].update(smp=4),
            lambda x: x["data"]["image"].update(profile="debug"),
            lambda x: x["data"].update(verified_image_bytes=0),
            lambda x: x["data"]["log"].append("@aid:init exit=1"),
            lambda x: x["data"]["log"].__setitem__(7, "@aid:proc live=0 leaked_pages=1"),
            lambda x: x["data"]["log"].__setitem__(5, '@aid:user name=init text="@aid:caps revokers=0"'),
            lambda x: x["data"]["log"].__setitem__(9, "@aid:vm memobjs=3 memobjs=0"),
        ):
            candidate = copy.deepcopy(boot)
            change(candidate)
            with self.assertRaises(ValueError):
                ev.validate(candidate, ["A2"], "a2")

    def test_acceptance_binds_a_clean_revision_to_the_supplied_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "copy.img"
            path.write_bytes(b"sample")
            args = SimpleNamespace(suite="a2", image=path, label="sample", require_clean=True)
            meta = {"source_sha256": ev.hashlib.sha256(b"src").hexdigest(), "configuration": {"guests": {}},
                    "clean": True, "revision": "new", "environment": {}, "image_sha256": ev.sha(path),
                    "command": ["run", "--verify-image", "original.img"],
                    "samples": [{"binaries": dict.fromkeys(("boot-release.pkg", "aid-a2-release.img"), "5" * 64)}]}
            with patch.object(ev, "read_series", return_value=meta), patch.object(ev, "sources", return_value=b"src"), \
                    patch.object(ev, "git_state", return_value=("new", True)), patch.object(ev, "validate"), \
                    patch.object(ev, "load", return_value={"data": {"verified_image_bytes": 6}}):
                self.assertEqual(ev.verify(args)["cases"], 1)
                for key, value in [("revision", "old"), ("clean", False), ("image_sha256", "5" * 64)]:
                    with patch.dict(meta, {key: value}), self.assertRaises(ValueError):
                        ev.verify(args)
                path.write_bytes(b"other!")
                with self.assertRaises(ValueError):
                    ev.verify(args)

    def test_linux_inventory_keeps_unknown_and_avoids_private_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pci = root / "bus/pci/devices/0000:c1:00.0"
            pci.mkdir(parents=True)
            (pci / "class").write_text("0x010802\n")
            (pci / "serial").write_text("private")
            irq = root / "bus/acpi/devices/PNP0D10:04"
            irq.mkdir(parents=True)
            (irq / "status").write_text("0")
            hid = root / "bus/usb/devices/1-2:1.0"
            hid.mkdir(parents=True)
            (hid / "bInterfaceClass").write_text("03")
            data = ev.inventory(root)
            self.assertEqual(data["scope"], "linux-only")
            self.assertEqual(data["aid_nvme_io"], "unverified")
            self.assertIsNone(data["pci"][pci.name]["iommu_group"])
            self.assertEqual(data["acpi"][irq.name]["status"], "0")
            self.assertEqual(len(data["hid_interfaces"]), 1)
            self.assertNotIn("private", str(data))

    def test_no_acceptance_by_exit_code_alone(self):
        names = ["one", "two"]
        self.assertEqual(ev.validate(report(), names, "all"), 2)
        for change in (
            lambda x: x["data"].pop("test integ"),
            lambda x: x["data"]["build"]["images"].pop(),
            lambda x: x["data"]["check"]["test unit"].update(failed=1),
            lambda x: x["findings"].append({"code": "AID-TST-0015", "severity": "warning"}),
            lambda x: x["data"]["test integ"].update(filtered=True),
            lambda x: ev.matrix_data(x)["cases"].pop(),
            lambda x: ev.matrix_data(x)["cases"][0].update(ok=1),
            lambda x: ev.matrix_data(x)["cases"][0].update(ok=False),
            lambda x: ev.matrix_data(x)["cases"][0].update(skipped=True),
            lambda x: ev.matrix_data(x)["cases"][1].update(case="one"),
            lambda x: ev.matrix_data(x)["cases"][0]["data"].update(timed_out=True),
            lambda x: ev.matrix_data(x)["cases"][0]["machine"].update(accelerator="kvm"),
        ):
            candidate = report()
            change(candidate)
            with self.assertRaises(ValueError):
                ev.validate(candidate, names, "all")

    def test_release_and_external_guests_have_separate_suites(self):
        r = report()
        r["command"] = "build"
        r["data"] = r["data"]["build"]
        with self.assertRaises(ValueError):
            ev.validate(r, [], "release")
        for image in r["data"]["images"]:
            image["profile"] = "release"
        self.assertEqual(ev.validate(r, [], "release"), 4)
        r = report()
        r["command"] = "test wasm"
        r["data"] = ev.matrix_data(r)
        r["data"]["expected"] = ev.APPS["wasm"]
        for name, case in zip(ev.APPS["wasm"], r["data"]["cases"]):
            case["case"] = name
        self.assertEqual(ev.validate(r, ev.APPS["wasm"], "wasm"), 2)
        r["command"] = "test wasm-kvm"
        with self.assertRaises(ValueError):
            ev.validate(r, ev.APPS["wasm-kvm"], "wasm-kvm")

    def test_kvm_profiles_are_distinct(self):
        r = report()
        r["command"] = "test kvm"
        r["data"] = ev.matrix_data(r)
        for case in r["data"]["cases"]:
            case["machine"]["accelerator"] = "kvm"
        names = r["data"]["expected"]
        self.assertEqual(ev.validate(r, names, "kvm"), 2)
        with self.assertRaises(ValueError):
            ev.validate(r, names, "kvm-release")
        for case in r["data"]["cases"]:
            case["profile"] = "release"
        self.assertEqual(ev.validate(r, names, "kvm-release"), 2)
        with self.assertRaises(ValueError):
            ev.validate(r, names, "kvm")

    def test_does_not_mix_boots_or_reread_stdout_as_kernel_data(self):
        values = {"sessions": [{"time": [{"kernel_ns": "4"}]}, {"time": [{"kernel_ns": "8"}]}],
                  "log": ['@aid:user name=init text="@ipc fast_ns=35"', "@aid:done status=ok",
                          '@aid:user name=other text="@ipc fast_ns=1"', "[init] @ipc fast_ns=1"]}
        self.assertEqual(ev.metrics({"data": values, "command": "run"}), {
            "run.1.time.kernel_ns": 4, "run.2.time.kernel_ns": 8, "run.1.init.ipc.fast_ns": 35})

    def test_driver_counters_are_separate_for_every_exit_and_reboot(self):
        text = '@aid:user name=vblk text="@vblk-io irqs=4 rechecks=1"'
        data = {"log": [text, text.replace("name=vblk", "name=other"),
                        text.replace("irqs=4", "irqs=0"), "@aid:done status=ok", text]}
        row = {"data": data, "command": "run"}
        self.assertEqual(ev.metrics(row, 1), {})
        with self.assertRaises(ValueError):
            ev.metrics(row, 4)
        self.assertEqual(ev.metrics(row), {
            "run.1.vblk.1.irqs": 4, "run.1.vblk.1.rechecks": 1,
            "run.1.vblk.2.irqs": 0, "run.1.vblk.2.rechecks": 1,
            "run.2.vblk.1.irqs": 4, "run.2.vblk.1.rechecks": 1,
        })

    def test_region_touches_preserve_retries_and_restart_at_each_boot(self):
        first = '@aid:user name=init text="@regions-touch unmap_ns=1 decommit_ns=7000 unmap_calls=2 decommit_calls=3"'
        data = {"log": [first, first.replace("name=init", "name=other"), first.replace("7000", "7"),
                        "@aid:done status=ok", first]}
        row = {"data": data, "command": "run"}
        self.assertEqual(ev.metrics(row, 2), {})
        got = ev.metrics(row)
        self.assertEqual(len(got), 12)
        self.assertEqual(got["run.1.init.regions-touch.1.decommit_ns"], 7000)
        self.assertEqual(got["run.1.init.regions-touch.2.decommit_ns"], 7)
        self.assertEqual(got["run.2.init.regions-touch.1.decommit_calls"], 3)
        data["log"] = [first.replace("decommit_calls=3", "decommit_calls=0").replace("7000", "0")]
        short = ev.metrics(row)
        self.assertEqual(short["run.1.init.regions-touch.1.decommit_calls"], 0)
        self.assertNotIn("run.1.init.regions-touch.1.decommit_ns", short)

    def test_quantiles_and_null_ratio(self):
        self.assertEqual(ev.distribution(list(range(99, -1, -1))),
                         {"n": 100, "p50": 49, "p95": 94, "p99": 98, "max": 99})
        series = {"command": ["lab", "bench"], "configuration": {}, "environment": {},
                  "samples": [{"setup": ["A0", "debug"]}], "source_sha256": "first"}
        new = copy.deepcopy(series)
        new["source_sha256"] = "second"
        args = SimpleNamespace(base="a", new="b")
        with patch.object(ev, "read_series", side_effect=[series, new]), \
             patch.object(ev, "load", side_effect=[{"x": 0}, {"x": 2, "y": 1}]):
            result = ev.compare(args)
            self.assertEqual(result["missing"], ["y"])
            self.assertIsNone(result["metrics"]["x"]["p50_change_pct"])
        new["samples"][0]["setup"][0] = "A2"
        with patch.object(ev, "read_series", side_effect=[series, new]), self.assertRaises(ValueError):
            ev.compare(args)

    def test_setup_is_reconstructed_after_moving_the_archive(self):
        source = Path("/old/tree with spaces")
        path = str(source / "target/aid/aid-a0.img")
        with tempfile.TemporaryDirectory() as tmp, patch.object(ev, "ARCHIVE", Path(tmp)):
            folder = ev.run_path("moved")
            sample = folder / "001"
            sample.mkdir(parents=True)
            raw = report()
            one, two = ev.matrix_data(raw)["cases"]
            one["machine"].update(cpu="cortex-a53", smp=1, argv=["-kernel", path])
            two["machine"].update(cpu="max", smp=4, argv=[
                "-monitor", "unix:/tmp/aidctl-1234-screen.sock,server=on,wait=off", "-kernel", path])
            ev.save(sample / "report.json", raw)
            ev.save(sample / "metrics.json", {})
            ev.save(sample / "sensors.json", {})
            (folder / "source.sha256").write_text("manifest\n")
            setup = ev.config(raw, source)
            self.assertEqual(setup[0][3]["argv"][1], "$ROOT/target/aid/aid-a0.img")
            row = {"ok": True, "exit": 0, "binaries": {}, "setup": setup,
                   "files": {p.name: ev.sha(p) for p in sample.iterdir()}}
            meta = {"schema": ev.SCHEMA, "source_sha256": ev.sha(folder / "source.sha256"),
                    "source_root": str(source), "samples": [row]}
            manifest = folder / "manifest.json"
            ev.save(manifest, meta)
            self.assertEqual(ev.read_series("moved")["samples"], [row])
            for change in (
                lambda m: m.update(source_root=None),
                lambda m: m.update(source_root="/different"),
                lambda m: m["samples"][0]["setup"].pop(),
                lambda m: m["samples"][0]["setup"][0].__setitem__(1, "A2"),
                lambda m: m["samples"][0]["setup"][1][3].update(cpu="host"),
                lambda m: m["samples"][0]["setup"][0][3]["argv"].append("-no-reboot"),
            ):
                bad = copy.deepcopy(meta)
                change(bad)
                manifest.unlink()
                ev.save(manifest, bad)
                with self.assertRaises(ValueError):
                    ev.read_series("moved")
            del meta["source_root"]
            for version in (1, 2):
                manifest.unlink()
                ev.save(manifest, dict(meta, schema=version))
                self.assertEqual(ev.read_series("moved")["samples"], [row])

    def test_archive_rejects_changes_and_invalid_names(self):
        for name in ("..", "a/b", "/absolute", "", "x\n"):
            with self.assertRaises(ValueError):
                ev.run_path(name)
        with tempfile.TemporaryDirectory() as tmp, patch.object(ev, "ARCHIVE", Path(tmp)):
            folder = ev.run_path("sample")
            sample = folder / "001"
            sample.mkdir(parents=True)
            raw = report()
            ev.save(sample / "report.json", raw)
            ev.save(sample / "metrics.json", {})
            ev.save(sample / "sensors.json", {})
            (folder / "source.sha256").write_text("manifest\n")
            files = {p.name: ev.sha(p) for p in sample.iterdir()}
            ev.save(folder / "manifest.json", {
                "schema": ev.SCHEMA, "source_sha256": ev.sha(folder / "source.sha256"),
                "source_root": str(ev.ROOT),
                "samples": [{"ok": True, "files": files, "exit": 0, "binaries": {}, "setup": ev.config(raw)}]})
            ev.read_series("sample")
            (sample / "report.json").write_text("{}")
            with self.assertRaises(ValueError):
                ev.read_series("sample")
            (sample / "metrics.json").write_text('{"ok":false,"ok":true}')
            with self.assertRaises(ValueError):
                ev.load(sample / "metrics.json")

    def test_stamp_includes_sources_and_excludes_products(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "target").mkdir()
            (root / "путь с пробелами").write_bytes(b"abc")
            before = ev.sources(root)
            (root / ".git").write_text("gitdir: ../repo/.git/worktrees/test\n")
            (root / "target" / "log").write_bytes(b"abc")
            self.assertEqual(before, ev.sources(root))
            (root / "путь с пробелами").write_bytes(b"xyz")
            self.assertNotEqual(before, ev.sources(root))
