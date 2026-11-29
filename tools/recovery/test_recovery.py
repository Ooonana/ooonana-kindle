#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Small synthetic fixtures only; no device, build, download or image."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from recovery import (DATA, SYSTEM, RESERVE, PHASES, plan, read_state,
                      recover_phase, verify_candidate, json_object)

H = "a" * 64
STATE = {"schema": "1", "system": "ready v0.1.0 " + H, "data": "ready 1"}


def evidence():
    return dict(operation="upgrade", model="PW3", firmware="5.16.2.1.1",
                stock_identity_verified=True, stock_root_readonly=True,
                android_stopped=True, exclusive_access=True,
                filesystem_mapping_verified=True, crosslinks_absent=True,
                battery_percent=40, charging=False,
                free_bytes=RESERVE + SYSTEM + DATA + 10, payload_bytes=10,
                data_present=True, system_present=True, report_present=True,
                extents={"system.img": 1, "data.img": 1024, "report.bin": 1},
                data_bytes=DATA, data_format_verified=True,
                stock_documents_backup_verified=True, backup_verified_off_device=True,
                backup_identity_matches=True, data_backup_verified=True,
                app_signing_compatible=True, prior_release_verified=True,
                release_authenticated=True, transport_verified=True)


class RecoveryTests(unittest.TestCase):
    def test_review_only(self):
        result = plan(evidence(), STATE)
        self.assertEqual(result["decision"], "REVIEW_ONLY")
        self.assertFalse(result["writes_authorized"])
        self.assertTrue(result["preserve_data"])

    def test_gate_failures(self):
        for key, value in [
            ("firmware", "5.16.2.1"), ("model", "PW2"), ("battery_percent", None),
            ("battery_percent", 39), ("crosslinks_absent", None),
            ("filesystem_mapping_verified", False), ("exclusive_access", False),
            ("stock_root_readonly", False), ("android_stopped", False),
            ("stock_identity_verified", False), ("free_bytes", RESERVE + SYSTEM + DATA + 9),
            ("data_format_verified", False), ("backup_verified_off_device", False),
            ("backup_identity_matches", False), ("data_backup_verified", False),
            ("stock_documents_backup_verified", False), ("app_signing_compatible", False),
            ("prior_release_verified", False), ("release_authenticated", False),
            ("transport_verified", False), ("data_present", False),
        ]:
            with self.subTest(key=key):
                e = evidence()
                e[key] = value
                self.assertEqual(plan(e, STATE)["decision"], "STOP")

    def test_extent_boundaries(self):
        for name in ("system.img", "data.img", "report.bin"):
            for count in (0, 1023, 1024, 1025, None, True):
                with self.subTest(name=name, count=count):
                    e = evidence()
                    e["extents"][name] = count
                    result = plan(e, STATE)
                    expected = "REVIEW_ONLY" if count in (1023, 1024) else "STOP"
                    self.assertEqual(result["decision"], expected)

    def test_interrupted_and_legacy_state(self):
        for s in ({}, {"schema": "1", "data": "writing"},
                  dict(STATE, system="writing"), dict(STATE, data="writing"),
                  dict(STATE, data="ready 2")):
            self.assertEqual(plan(evidence(), s)["decision"], "STOP")

    def test_install_and_uninstall(self):
        e = evidence()
        e.update(operation="install", data_present=False, system_present=False,
                 report_present=False, free_bytes=RESERVE + SYSTEM + DATA + 10)
        self.assertEqual(plan(e, {})["decision"], "REVIEW_ONLY")
        self.assertEqual(plan(e, STATE)["decision"], "STOP")
        e = evidence()
        e["operation"] = "uninstall"
        self.assertEqual(plan(e, STATE)["decision"], "STOP")
        e["owner_confirmed_uninstall"] = True
        self.assertEqual(plan(e, STATE)["decision"], "REVIEW_ONLY")

    def test_fault_cuts_and_lost_backup(self):
        expected = ["KEEP_OLD"] * 3 + ["REVIEW_ROLLBACK"] * 2 + [
            "KEEP_CANDIDATE_RETAIN_BACKUP"] * 2
        for i, phase in enumerate(PHASES):
            with self.subTest(phase=phase):
                self.assertEqual(recover_phase(phase, True, True, True, i >= 5), expected[i])
                self.assertEqual(recover_phase(phase, True, True, False, True), "STOP_PRESERVE")
                self.assertEqual(recover_phase(phase, False, False, True, False), "STOP_PRESERVE")
                if i >= 5:
                    self.assertEqual(recover_phase(phase, True, False, True, True), "REVIEW_ROLLBACK")
                    self.assertEqual(recover_phase(phase, True, True, True, False), "REVIEW_ROLLBACK")

    def test_state_parser(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "state"
            self.assertEqual(read_state(p), {})
            p.write_text("schema=1\nsystem=ready v0.1.0 " + H + "\ndata=ready 1\n")
            self.assertEqual(read_state(p), STATE)
            for bad in ("schema=2\n", "schema=1", "schema=1\ndata=ready 1\n"
                        "data=writing\n", "schema=1\nsystem=ready v1 bad\n"):
                p.write_text(bad)
                with self.assertRaises(ValueError):
                    read_state(p)
            p.write_text('{"x":1,"x":2}')
            with self.assertRaises(ValueError):
                json_object(p)

    def test_transport_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            launcher = root / "Readom.sh"
            payload = root / "readom-system-v1.img.zst"
            launcher.write_bytes(b"fake entry")
            payload.write_bytes(b"fake packed bytes")
            def record(p):
                return {"name": p.name, "bytes": p.stat().st_size,
                        "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
            s = dict(record(payload), format="zstd", unpacked_bytes=SYSTEM, unpacked_sha256=H)
            data = {"name": "readom-data-v1.img.zst", "bytes": 10, "sha256": H,
                    "format": "zstd", "unpacked_bytes": DATA, "unpacked_sha256": H}
            m = dict(schema=4, data_format=1, version="v1", built_utc="fixture",
                     files={"system": s, "data": data}, boot_image_sha256=H)
            rec = record(launcher)
            receipt = dict(launcher=launcher.name, contains_device_data=False,
                           launcher_bytes=rec["bytes"], launcher_sha256=rec["sha256"],
                           installer=dict(version="v1", data_format=1, built_utc="fixture",
                                          payload=record(payload), data_template_sha256=H,
                                          boot_image_sha256=H))
            mp, rp = root / "manifest.json", root / "receipt.json"
            def write():
                mp.write_text(json.dumps(m))
                rp.write_text(json.dumps(receipt))
                return (hashlib.sha256(mp.read_bytes()).hexdigest(),
                        hashlib.sha256(rp.read_bytes()).hexdigest())
            pins = write()
            result = verify_candidate(root, mp, rp, *pins)
            self.assertFalse(result["raw_image_verified"])
            self.assertFalse(result["signature_verified"])
            with self.assertRaises(ValueError):
                verify_candidate(root, mp, rp, H, pins[1])
            payload.write_bytes(b"x" * payload.stat().st_size)
            with self.assertRaises(ValueError):
                verify_candidate(root, mp, rp, *pins)
            payload.write_bytes(b"fake packed bytes")
            receipt["installer"]["payload"]["sha256"] = H
            with self.assertRaises(ValueError):
                verify_candidate(root, mp, rp, *write())
            receipt["installer"]["payload"] = record(payload)
            m["files"]["system"]["name"] = "../bad"
            with self.assertRaises(ValueError):
                verify_candidate(root, mp, rp, *write())


if __name__ == "__main__":
    unittest.main()
