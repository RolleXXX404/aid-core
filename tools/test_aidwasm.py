# SPDX-License-Identifier: Apache-2.0
"""Контракт временной рабочей области Wasmi без загрузки внешних крейтов."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import aidwasm


class WasmWorkspace(unittest.TestCase):
    def test_locked_graph_keeps_the_original_package_and_sources(self):
        def metadata(path):
            return json.loads(subprocess.check_output([
                "cargo", "metadata", "--manifest-path", path, "--format-version", "1",
                "--locked", "--offline", "--no-deps",
            ], cwd=aidwasm.ROOT))

        with tempfile.TemporaryDirectory(prefix="aid wasm ") as tmp:
            root = Path(tmp).resolve()
            generated = aidwasm.build_workspace(root)
            flags = json.loads(aidwasm.flags(root).partition("=")[2])
            self.assertEqual(flags[-1], f"--remap-path-prefix={root}=.")
            original = aidwasm.MANIFEST
            self.assertEqual(generated.with_name("Cargo.lock").read_bytes(),
                             original.with_name("Cargo.lock").read_bytes())
            expected, = metadata(original)["packages"]
            got, = metadata(generated)["packages"]
            for key in ("name", "version", "features", "edition", "rust_version", "license"):
                self.assertEqual(expected[key], got[key])
            self.assertEqual([Path(t["src_path"]).resolve() for t in got["targets"]],
                             [Path(t["src_path"]).resolve() for t in expected["targets"]])
            for dep in got["dependencies"]:
                if "path" in dep:
                    path = Path(dep["path"])
                    source = aidwasm.ROOT / path.relative_to(root)
                    self.assertEqual((path / "Cargo.toml").read_bytes(), (source / "Cargo.toml").read_bytes())
                    self.assertEqual((path / "src").resolve(), source / "src")
                    dep["path"] = str(source)
            self.assertEqual(got["dependencies"], expected["dependencies"])
            self.assertEqual(generated.read_text().split("[profile.dev]")[1].split("[workspace.package]")[0].strip(),
                             original.read_text().split("[profile.dev]")[1].strip())
