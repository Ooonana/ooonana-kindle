#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import validate

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


class PortabilityTests(unittest.TestCase):
    def setUp(self):
        self.registry = validate.read_json(HERE / "profiles.json")
        self.pw3 = dict(model="pw3", firmware="5.16.2.1.1",
                        kernel_release="3.0.35-lab126", machine=4091,
                        stock_version="#8 PREEMPT Tue Aug 1 12:49:59 UTC 2023")

    def check(self, observation, expected):
        self.assertEqual(validate.assess(self.registry, observation), expected)

    def test_registry_and_original_profile(self):
        validate.validate_registry(self.registry)
        original = validate.read_json(ROOT / "boot/profiles/pw3-5.16.2.1.1.json")
        p = self.registry["models"]["pw3"]
        for a, b in (("stock_release", "stock_kernel_release"),
                     ("stock_version", "stock_kernel_version"), ("machine", "machine")):
            self.assertEqual(p[a], original[b])
        self.check(self.pw3, (0, "research-tuple-match"))

    def test_all_experimental_hold(self):
        for model in ("pw4", "voyage", "oasis1"):
            p = self.registry["models"][model]
            obs = dict(model=model, firmware=p["firmware"], kernel_release=p["kernel"] + "-lab126")
            with self.subTest(model=model):
                self.check(obs, (2, "experimental-hold"))
                self.check(dict(obs, firmware="0.0"), (1, "firmware-mismatch"))
                self.check(dict(obs, kernel_release="9.9.9"), (1, "kernel-mismatch"))
                self.check(dict(obs, machine=4091, stock_version=self.pw3["stock_version"]),
                           (2, "experimental-hold"))

    def test_no_model_alias_or_firmware_fallback(self):
        for model in ("unknown", "PW3", "duet", "DP75SDI", "wario", "pw2"):
            self.check(dict(self.pw3, model=model), (1, "unknown-model"))
        for model in ("pw4", "voyage"):
            self.check(dict(self.pw3, model=model), (1, "firmware-mismatch"))
        self.check(dict(self.pw3, model="oasis1"), (2, "experimental-hold"))
        for firmware in ("5.16.2.1", "5.16.2.1.10", "5.18.1.1.1"):
            self.check(dict(self.pw3, firmware=firmware), (1, "firmware-mismatch"))

    def test_release_and_identity(self):
        for release in ("3.0.350-lab126", "4.1.15", "3.0.35.1", "3.0.35-lab126-pw3-android81"):
            self.assertEqual(validate.assess(self.registry, dict(self.pw3, kernel_release=release))[0], 1)
        for name in ("machine", "stock_version"):
            missing = dict(self.pw3)
            del missing[name]
            self.check(missing, (2, "incomplete-stock-identity"))
        self.check(dict(self.pw3, machine=1234), (1, "stock-identity-mismatch"))
        self.check(dict(self.pw3, stock_version="different"), (1, "stock-identity-mismatch"))

    def test_malformed_observations(self):
        for obs in ([], {}, dict(self.pw3, machine=True), dict(self.pw3, machine="4091"),
                    dict(self.pw3, model=["pw3"]), dict(self.pw3, serial="not accepted"),
                    dict(self.pw3, firmware="5.16.2.1.1 "), dict(self.pw3, model="pw3\n")):
            with self.subTest(obs=obs), self.assertRaises(ValueError):
                validate.assess(self.registry, obs)

    def test_registry_fail_closed(self):
        mutations = [
            lambda d: d.update(schema=True),
            lambda d: d["models"].pop("pw4"),
            lambda d: d["models"]["pw4"].update(status="supported"),
            lambda d: d["models"]["voyage"].update(stock_release="3.0.35-lab126"),
            lambda d: d["models"]["pw3"].update(machine=4092),
            lambda d: d["models"]["pw3"].update(firmware="5.13.6"),
            lambda d: d["models"]["pw4"].update(kernel="3.0.35"),
            lambda d: d["models"]["oasis1"].update(evidence=["unknown"]),
            lambda d: d["models"]["pw3"].update(ram_mib=True),
            lambda d: d["models"]["pw3"].update(display_px=[0, 1448]),
            lambda d: d["models"]["pw3"].update(storage_gib=[4, 4]),
            lambda d: d["sources"].update(porting="https://example.com/main/file"),
            lambda d: d["sources"].update(porting=validate.PIN + "../file"),
            lambda d: d["models"]["pw4"].update(install=True),
        ]
        for i, mutate in enumerate(mutations):
            bad = copy.deepcopy(self.registry)
            mutate(bad)
            with self.subTest(i=i), self.assertRaises(ValueError):
                validate.validate_registry(bad)

    def test_cli_and_privacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "observation.json"
            for content, status in (
                (json.dumps(self.pw3), 0),
                (json.dumps(dict(self.pw3, model="oasis1")), 2),
                (json.dumps(dict(self.pw3, model="private-marker")), 1),
                ('{"model":"pw3","model":"pw4"}', 1),
                ('{"machine":NaN}', 1),
                ("{" * 5000, 1),
                (" " * (validate.MAX_BYTES + 1), 1),
            ):
                path.write_text(content, encoding="utf-8")
                before = path.read_bytes()
                result = subprocess.run([sys.executable, str(HERE / "validate.py"), "check", str(path)],
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, status, result.stderr)
                report = json.loads(result.stdout)
                for field in ("installation_authorized", "build_authorized", "identity_attested"):
                    self.assertIs(report[field], False)
                self.assertNotIn("private-marker", result.stdout + result.stderr)
                self.assertEqual(path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
