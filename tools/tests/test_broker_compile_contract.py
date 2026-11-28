#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Offline adapter regressions; never invoke a real compiler or SDK."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("broker", ROOT / "tools/cloud/broker-compile.py")
b = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(b)


class BrokerTests(unittest.TestCase):
    def test_authorization(self):
        b.authorize(b.GUARDS)
        for key in b.GUARDS:
            env = dict(b.GUARDS)
            del env[key]
            with self.assertRaises(ValueError):
                b.authorize(env)
        with self.assertRaises(ValueError):
            b.authorize(dict(b.GUARDS, GITHUB_REF="refs/heads/team/other"))

    def test_pins(self):
        self.assertEqual(b.TEAM3, "226de0b04ad4244b305327d5d8f1e21a8abd7717")
        self.assertEqual(b.TEAM5, "337511b88007a8a8639318af2843a91f04cfebb2")
        self.assertEqual(b.LOCK, "c3abf1965a8f164428b97d0e14699bc2aeff6d60ee5c91becb80d1a13b55dc1b")
        self.assertEqual((len(b.BROKER), len(b.POLICY), len(b.WIRE)), (11, 3, 2))
        self.assertEqual(len(b.expected_classes()), 16)
        self.assertNotIn("Pw3LifecycleFence", b.BROKER)
        self.assertNotIn("Pw3ForegroundProducer", b.BROKER)
        b.read_blob(ROOT, "tools/cloud/standalone-apk.py", b.COMPILER)

    def test_source_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            rom, eink = Path(tmp).resolve() / "rom", Path(tmp).resolve() / "eink"
            maps = []
            objects = {}
            for original, directory, root in (
                (b.BROKER, b.BROKER_DIR, rom), (b.POLICY, b.POLICY_DIR, eink),
                (b.WIRE, b.WIRE_DIR, eink),
            ):
                fixture = {}
                for name in original:
                    relative = directory + name + ".java"
                    data = name.encode()
                    p = root / relative
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(data)
                    fixture[name] = b.blob(data)
                    if root == eink:
                        objects[relative] = data
                    if original is b.WIRE:
                        peer = rom / relative
                        peer.parent.mkdir(parents=True, exist_ok=True)
                        peer.write_bytes(data)
                maps.append(fixture)
            with patch.multiple(b, BROKER=maps[0], POLICY=maps[1], WIRE=maps[2]), \
                 patch.object(b, "git", side_effect=lambda root, cmd, ref: objects[ref.split(":", 1)[1]]):
                self.assertEqual(len(b.inventory_sources(rom, eink)), 16)
                extra = rom / b.BROKER_DIR / "NotAnInput.java"
                extra.write_text("ignored explicit non-input")
                self.assertEqual(len(b.inventory_sources(rom, eink)), 16)
                p = rom / b.WIRE_DIR / "BrokerWire.java"
                p.write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    b.inventory_sources(rom, eink)
                p.write_bytes(objects[b.WIRE_DIR + "BrokerWire.java"])
                p.unlink()
                p.symlink_to(eink / b.WIRE_DIR / "BrokerWire.java")
                with self.assertRaises(ValueError):
                    b.inventory_sources(rom, eink)

    def test_output_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp).resolve()
            hashes = {}
            for name in b.expected_classes():
                p = out / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(name.encode())
                hashes[name] = hashlib.sha256(p.read_bytes()).hexdigest()
            b.validate_classes(out, hashes)
            name = next(iter(hashes))
            (out / name).write_bytes(b"changed")
            with self.assertRaises(ValueError):
                b.validate_classes(out, hashes)
            (out / name).write_bytes(name.encode())
            (out / "Unexpected.class").write_bytes(b"extra")
            hashes["Unexpected.class"] = hashlib.sha256(b"extra").hexdigest()
            with self.assertRaises(ValueError):
                b.validate_classes(out, hashes)

    def test_host_failure_prevents_compile(self):
        apk = Mock()
        apk.digest.return_value = b.LOCK
        with patch.object(b, "checkout"), patch.object(b, "inventory_sources", return_value={}), \
             patch.object(b, "host_gate", side_effect=ValueError("host failure")):
            with self.assertRaises(ValueError):
                b.compile_broker(Path("rom"), Path("eink"), Path("sdk"), Path("jdk"), apk)
        apk.prepare_java8.assert_not_called()
        apk.compile_java8.assert_not_called()

    def test_sdk_lock_failure_prevents_host(self):
        apk = Mock()
        apk.digest.return_value = "wrong"
        with patch.object(b, "checkout"), patch.object(b, "inventory_sources", return_value={}), \
             patch.object(b, "host_gate") as host:
            with self.assertRaises(ValueError):
                b.compile_broker(Path("rom"), Path("eink"), Path("sdk"), Path("jdk"), apk)
            host.assert_not_called()
        apk.prepare_java8.assert_not_called()


    def test_inactive_workflow_proposal(self):
        path = ROOT / "tools/cloud/broker-manual-workflow.yml"
        self.assertTrue(path.is_file())
        self.assertFalse((ROOT / ".github/workflows/broker-manual-workflow.yml").exists())
        source = path.read_text()
        expected = (
            "github.event_name == 'workflow_dispatch'",
            "github.repository_id == '1473245948'",
            "github.actor_id == '155229451'",
            "github.triggering_actor == github.repository_owner",
            "github.ref == 'refs/heads/main'",
            "github.run_attempt == '1'",
            "inputs.confirm_free_quota",
            "vars.CLOUD_BUILD_FREE_QUOTA_CONFIRMED == 'true'",
            "vars.BROKER_COMPILE_TRIAL_AUTHORIZED == 'true'",
            "vars.BROKER_COMPILE_APPROVED_SHA == inputs.expected_sha",
        )
        gate = next(line.strip()[4:] for line in source.splitlines() if line.startswith("    if: "))
        self.assertEqual(gate, " && ".join(expected))
        self.assertIn("runs-on: ubuntu-24.04", source)
        self.assertIn("    timeout-minutes: 10", source)
        self.assertIn("permissions:\n  contents: read", source)
        self.assertIn("default: false", source)
        self.assertIn("APPROVED_LOCK: '" + b.LOCK + "'", source)
        self.assertIn("ref: " + b.TEAM3 + "\n          path: rom", source)
        self.assertIn("ref: " + b.TEAM5 + "\n          path: eink", source)
        self.assertEqual(source.count("fetch-depth: 1"), 3)
        self.assertEqual(source.count("persist-credentials: false"), 3)
        self.assertEqual(source.count("uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"), 3)
        self.assertNotIn("sparse-checkout", source)
        self.assertNotIn("pull_request:", source)
        self.assertNotIn("upload-artifact", source)
        self.assertNotIn("sdkmanager", source)
        self.assertNotIn("actions/cache", source)
        self.assertLess(source.index('[[ "$SDK_LOCK" == "$APPROVED_LOCK" ]]'),
                        source.index("uses: actions/checkout"))
        self.assertLess(source.index('git -C rom fetch --no-tags --depth=1 --update-shallow "$PWD/eink" "$TEAM5"'),
                        source.index("python3 driver/tools/cloud/broker-compile.py"))
        self.assertIn('--expected-sha "$EXPECTED_SHA" --lock "$SDK_LOCK"', source)
        self.assertIn('test "$(git -C rom rev-parse HEAD)" = "$TEAM3"', source)
        self.assertIn('"$size" -le 524288', source)
        self.assertIn('"$available" -ge 2097152', source)


if __name__ == "__main__":
    unittest.main()
