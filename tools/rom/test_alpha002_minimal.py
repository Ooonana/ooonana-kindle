#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Offline synthetic tests of the inactive minimal lane's independent grants."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("alpha002_minimal_test", ROOT/"tools/cloud/alpha002-minimal.py")
minimal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(minimal)

PIN = "1"*64
CHECKOUT = "2"*40
NOW = 10000

def fixture(stage):
    recipe = {"synthetic": True}
    doc = minimal.authority(minimal.canonical({"schema": 1, "kind": "alpha002-minimal-authority",
                                               "recipes": [recipe]}))
    grant = {"checkout": CHECKOUT, "stage": stage, "run": 30,
             "recipe_sha256": minimal.digest(recipe), "rights_sha256": PIN,
             "expires": NOW+60, "preview": None, "control": None}
    ids = {"asset_sha256": PIN, "preview_sha256": PIN, "pixel_sha256": PIN,
           "normalized_svg_sha256": PIN, "preview_bytes": 1024}
    preview = {"stage": "preview", "checkout": CHECKOUT,
               "recipe_sha256": grant["recipe_sha256"], "rights_sha256": PIN,
               "run": 10, "job": 11, "receipt_sha256": "3"*64,
               "outputs": ids, "control": None}
    if stage != "preview":
        grant["preview"] = preview
    if stage == "alpha-002":
        control = copy.deepcopy(preview)
        control.update(stage="control", run=20, job=21, receipt_sha256="4"*64,
                       control={"raw_sha256": minimal.ORIGINAL, "packed_sha256": minimal.PACKED,
                                "qemu_checks": 15, "preview_receipt_sha256": preview["receipt_sha256"]})
        grant["control"] = control
    return doc, grant, recipe

def check(doc, grant):
    return minimal.admit(doc, grant, CHECKOUT, grant["stage"], 30, NOW)

class MinimalTests(unittest.TestCase):
    def test_committed_empty_authority_and_independent_denial(self):
        doc = minimal.authority((ROOT/minimal.AUTHORITY).read_bytes())
        self.assertEqual(doc["recipes"], [])
        _, grant, _ = fixture("preview")
        with self.assertRaisesRegex(ValueError, "recipe not approved"):
            check(doc, grant)
        self.assertIs(minimal.EXECUTION_ENABLED, False)
        with self.assertRaisesRegex(ValueError, "execution denied"):
            minimal.main()

    def test_exact_stage_grants(self):
        for stage in ("preview", "control", "alpha-002"):
            with self.subTest(stage=stage):
                doc, grant, recipe = fixture(stage)
                self.assertEqual(check(doc, grant), recipe)
        doc, grant, _ = fixture("preview")
        for key, value in (("checkout", "9"*40), ("run", 31), ("run", True),
                           ("rights_sha256", None), ("expires", NOW),
                           ("expires", NOW+361), ("recipe_sha256", "f"*64)):
            changed = dict(grant, **{key: value})
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                check(doc, changed)
        with self.assertRaisesRegex(ValueError, "exact stage grant"):
            minimal.admit(doc, grant, CHECKOUT, "alpha-001", 30, NOW)

    def test_preview_and_control_are_separate(self):
        doc, grant, _ = fixture("control")
        for key, value in (("checkout", "9"*40), ("run", 30), ("job", 0),
                           ("recipe_sha256", "8"*64), ("rights_sha256", "8"*64),
                           ("receipt_sha256", None), ("stage", "control"), ("control", {})):
            changed = copy.deepcopy(grant)
            changed["preview"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                check(doc, changed)
        with self.assertRaises(ValueError):
            check(doc, dict(grant, preview=None))
        with self.assertRaisesRegex(ValueError, "no prior control"):
            check(doc, dict(grant, control={}))
        doc, grant, _ = fixture("preview")
        with self.assertRaisesRegex(ValueError, "no prior stage"):
            check(doc, dict(grant, preview={}))

    def test_final_requires_exact_control_and_approved_art(self):
        doc, grant, _ = fixture("alpha-002")
        with self.assertRaises(ValueError):
            check(doc, dict(grant, control=None))
        for key, value in (("raw_sha256", "8"*64), ("packed_sha256", "8"*64),
                           ("qemu_checks", 14), ("preview_receipt_sha256", "8"*64)):
            changed = copy.deepcopy(grant)
            changed["control"]["control"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "same-checkout control"):
                check(doc, changed)
        changed = copy.deepcopy(grant)
        changed["control"]["outputs"]["asset_sha256"] = "8"*64
        with self.assertRaisesRegex(ValueError, "same-checkout control"):
            check(doc, changed)
        changed = copy.deepcopy(grant)
        changed["control"]["run"] = changed["preview"]["run"]
        with self.assertRaisesRegex(ValueError, "same-checkout control"):
            check(doc, changed)

    def test_output_hashes_and_size(self):
        _, grant, _ = fixture("control")
        ids = grant["preview"]["outputs"]
        minimal.outputs(ids)
        for key, value in (("asset_sha256", "wrong"), ("preview_bytes", True),
                           ("preview_bytes", 0), ("preview_bytes", 2*minimal.MIB+1)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                minimal.outputs(dict(ids, **{key: value}))
        with self.assertRaises(ValueError):
            minimal.outputs(dict(ids, unexpected="text"))

    def test_authority_exact_shape_and_duplicate_rejection(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            minimal.read_json(b'{"x":1,"x":2}')
        with self.assertRaises(ValueError):
            minimal.authority(b'{"schema":true,"kind":"alpha002-minimal-authority","recipes":[]}')
        with self.assertRaisesRegex(ValueError, "duplicate recipe"):
            minimal.authority(minimal.canonical({"schema": 1, "kind": "alpha002-minimal-authority",
                                                 "recipes": [{}, {}]}))
        with self.assertRaises(ValueError):
            minimal.authority(b'{"schema":1,"kind":"alpha002-minimal-authority","recipes":[],"grant":{}}')

if __name__ == "__main__":
    unittest.main()
