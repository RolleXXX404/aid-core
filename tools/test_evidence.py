# SPDX-License-Identifier: Apache-2.0
"""Проверки архивов и критериев приёмки без запуска гостя."""

import copy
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

    def test_does_not_mix_boots_or_reread_stdout_as_kernel_data(self):
        values = {"sessions": [{"time": [{"kernel_ns": "4"}]}, {"time": [{"kernel_ns": "8"}]}],
                  "log": ['@aid:user name=init text="@ipc fast_ns=35"', "@aid:done status=ok",
                          '@aid:user name=other text="@ipc fast_ns=1"', "[init] @ipc fast_ns=1"]}
        self.assertEqual(ev.metrics({"data": values, "command": "run"}), {
            "run.1.time.kernel_ns": 4, "run.2.time.kernel_ns": 8, "run.1.init.ipc.fast_ns": 35})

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

    def test_archive_rejects_changes_and_invalid_names(self):
        for name in ("..", "a/b", "/absolute", "", "x\n"):
            with self.assertRaises(ValueError):
                ev.run_path(name)
        with tempfile.TemporaryDirectory() as tmp, patch.object(ev, "ARCHIVE", Path(tmp)):
            folder = ev.run_path("sample")
            sample = folder / "001"
            sample.mkdir(parents=True)
            ev.save(sample / "report.json", report())
            ev.save(sample / "metrics.json", {})
            ev.save(sample / "sensors.json", {})
            (folder / "source.sha256").write_text("manifest\n")
            files = {p.name: ev.sha(p) for p in sample.iterdir()}
            ev.save(folder / "manifest.json", {
                "schema": ev.SCHEMA, "source_sha256": ev.sha(folder / "source.sha256"),
                "samples": [{"ok": True, "files": files, "exit": 0, "binaries": {}, "setup": []}]})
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
            (root / "target" / "log").write_bytes(b"abc")
            self.assertEqual(before, ev.sources(root))
            (root / "путь с пробелами").write_bytes(b"xyz")
            self.assertNotEqual(before, ev.sources(root))
