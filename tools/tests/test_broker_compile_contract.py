#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Offline adapter regressions; never invoke a real compiler or SDK."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import subprocess
import os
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
        with self.assertRaises(ValueError):
            b.authorize(dict(b.GUARDS, GITHUB_RUN_ATTEMPT="2"))

    def test_pins(self):
        self.assertEqual(b.TEAM3, "60fc8c1b069bc1f8ae2489bef68d49a0316ff9cb")
        self.assertEqual(b.BROKER["ProtectedActuatorJournal"], "532a547d299aa61639ca37e2060505fe3db5c3b2")
        self.assertEqual(b.HOST, "tools/rom/test_managed_runtime.py")
        self.assertEqual(b.HOST_BLOB, "c47340af82a894a51ec033ceee9c7d990fad2cf3")
        self.assertEqual(b.NESTED_REGRESSION, "tools/rom/test_actuator_runtime.py")
        self.assertEqual(b.NESTED_REGRESSION_BLOB, "3fffd2737d210eb946d895ef821fce3fc46b6e96")
        self.assertEqual(b.COMPILER, "c99f23bacf0955e7e9ae4abd66dc1533aca695ba")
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
                journal = rom / b.BROKER_DIR / "ProtectedActuatorJournal.java"
                journal.write_bytes(b"wrong journal fixture")
                with self.assertRaises(ValueError):
                    b.inventory_sources(rom, eink)
                journal.write_bytes(b"ProtectedActuatorJournal")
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
             patch.object(b, "verify_host_objects", return_value={}), \
             patch.object(b, "verify_nested_regression"), \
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


    def test_checkout_ignored_untracked_and_hidden(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            def git(*args):
                return subprocess.check_output(["git", "-C", str(root), *args],
                                               stderr=subprocess.DEVNULL)
            git("init", "-q")
            (root / ".gitignore").write_text("ignored.tmp\n")
            (root / "tracked").write_text("fixture")
            git("add", ".")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture" + "@" + "example.invalid",
                "commit", "-qm", "synthetic fixture")
            pin = git("rev-parse", "HEAD").decode().strip()
            b.checkout(root, pin)
            for name in ("ignored.tmp", "untracked.tmp"):
                p = root / name
                p.write_text("fixture")
                with self.assertRaises(ValueError):
                    b.checkout(root, pin)
                p.unlink()
                b.checkout(root, pin)
            git("update-index", "--assume-unchanged", "tracked")
            with self.assertRaises(ValueError):
                b.checkout(root, pin)
            git("update-index", "--no-assume-unchanged", "tracked")
            git("update-index", "--skip-worktree", "tracked")
            with self.assertRaises(ValueError):
                b.checkout(root, pin)

    def test_transitive_objects(self):
        expected = dict(b.HOST_EXTRA)
        expected.update({b.POLICY_DIR + n + ".java": h for n, h in b.POLICY.items()})
        expected.update({b.WIRE_DIR + n + ".java": h for n, h in b.WIRE.items()})
        self.assertEqual(len(expected), 13)
        self.assertEqual(len(b.HOST_EXTRA), 8)
        def get(root, cmd, ref, *rest):
            if cmd == "cat-file":
                return b"commit\n"
            return ref.split(":", 1)[1].encode()
        with patch.object(b, "read_blob", side_effect=lambda root, path, h: path.encode()), \
             patch.object(b, "git", side_effect=get):
            self.assertEqual(b.verify_host_objects(Path("rom"), Path("eink")), expected)
        for missing in expected:
            def incomplete(root, cmd, ref, *rest):
                if cmd == "show" and ref == b.TEAM5 + ":" + missing:
                    raise subprocess.CalledProcessError(128, "git")
                return get(root, cmd, ref, *rest)
            with patch.object(b, "read_blob", side_effect=lambda root, path, h: path.encode()), \
                 patch.object(b, "git", side_effect=incomplete):
                with self.assertRaises(subprocess.CalledProcessError):
                    b.verify_host_objects(Path("rom"), Path("eink"))
        with patch.object(b, "git", return_value=b"blob\n"):
            with self.assertRaises(ValueError):
                b.verify_host_objects(Path("rom"), Path("eink"))

    def test_missing_object_stops_host(self):
        apk = Mock()
        apk.digest.return_value = b.LOCK
        with patch.object(b, "checkout"), patch.object(b, "inventory_sources", return_value={}), \
             patch.object(b, "verify_host_objects", side_effect=subprocess.CalledProcessError(128, "git")), \
             patch.object(b, "host_gate") as host:
            with self.assertRaises(subprocess.CalledProcessError):
                b.compile_broker(Path("rom"), Path("eink"), Path("sdk"), Path("jdk"), apk)
            host.assert_not_called()
        apk.prepare_java8.assert_not_called()

    def test_host_dirtiness_stops_compile(self):
        apk = Mock()
        apk.digest.return_value = b.LOCK
        with patch.object(b, "checkout", side_effect=[None, None, ValueError("dirty")]), \
             patch.object(b, "inventory_sources", return_value={}), \
             patch.object(b, "verify_host_objects", return_value={}), \
             patch.object(b, "verify_nested_regression"), \
             patch.object(b, "host_gate"):
            with self.assertRaises(ValueError):
                b.compile_broker(Path("rom"), Path("eink"), Path("sdk"), Path("jdk"), apk)
        apk.prepare_java8.assert_not_called()

    def test_mock_end_to_end_receipt_cleanup(self):
        # Exercise real staging, inventory validation, receipts and cleanup;
        # the compiler and actual host execution are deliberately mocked.
        initial = {}
        for group, directory, pin in (
            (b.BROKER, b.BROKER_DIR, b.TEAM3), (b.POLICY, b.POLICY_DIR, b.TEAM5),
            (b.WIRE, b.WIRE_DIR, b.TEAM5),
        ):
            for name in group:
                data = name.encode()
                initial[name] = (pin, directory + name + ".java", b.blob(data), data)
        actual = {"android_jar_sha256": "a" * 64}
        objects = {"synthetic-host-object": "b" * 40}
        roots = []
        def prepare(sdk, jdk, inventory, work):
            roots.append(work.parent)
            work.mkdir()
            return "mock-boot", work, set(), {"mock_canary": True}
        def compile_mock(jdk, boot, empty, out, sources, stubs):
            self.assertEqual(len(sources), 16)
            self.assertEqual({p.stem: p.read_bytes() for p in sources},
                             {n: row[3] for n, row in initial.items()})
            hashes = {}
            for name in b.expected_classes():
                p = out / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(name.encode())
                hashes[name] = hashlib.sha256(p.read_bytes()).hexdigest()
            return hashes
        apk = Mock()
        apk.inventory.return_value = actual
        apk.digest.return_value = b.LOCK
        apk.prepare_java8.side_effect = prepare
        apk.compile_java8.side_effect = compile_mock
        with patch.object(b, "checkout") as check, \
             patch.object(b, "inventory_sources", return_value=initial) as inventory, \
             patch.object(b, "verify_host_objects", return_value=objects) as verify, \
             patch.object(b, "verify_nested_regression") as nested, \
             patch.object(b, "host_gate") as host:
            receipt = b.compile_broker(Path("rom"), Path("eink"), Path("sdk"), Path("jdk"), apk)
            self.assertEqual(check.call_count, 6)
            self.assertEqual(inventory.call_count, 3)
            self.assertEqual(verify.call_count, 3)
            self.assertEqual(nested.call_count, 3)
            host.assert_called_once()
        self.assertEqual(set(receipt["sources"]), set(initial))
        self.assertEqual(set(receipt["classes"]), b.expected_classes())
        self.assertEqual(receipt["team5_host_git_blobs"], objects)
        self.assertTrue(receipt["host_suite_pass"])
        for name, row in initial.items():
            self.assertEqual(receipt["sources"][name]["sha256"], hashlib.sha256(row[3]).hexdigest())
        for key in ("apk_created", "broker_dex_created", "platform_compiled",
                    "hardware_verified", "production_authorized"):
            self.assertFalse(receipt[key])
        self.assertEqual(len(roots), 1)
        self.assertFalse(roots[0].exists())
        def nonclass(*args):
            hashes = compile_mock(*args)
            (args[3] / "unexpected.txt").write_text("synthetic")
            return hashes
        apk.compile_java8.side_effect = nonclass
        with patch.object(b, "checkout"), patch.object(b, "inventory_sources", return_value=initial), \
             patch.object(b, "verify_host_objects", return_value=objects), \
             patch.object(b, "verify_nested_regression"), patch.object(b, "host_gate"):
            with self.assertRaises(ValueError):
                b.compile_broker(Path("rom"), Path("eink"), Path("sdk"), Path("jdk"), apk)
        self.assertEqual(len(roots), 2)
        self.assertFalse(roots[1].exists())
        def symlink_output(*args):
            hashes = compile_mock(*args)
            (args[3] / "unexpected-directory").symlink_to(args[3], target_is_directory=True)
            return hashes
        for failure, error in ((symlink_output, ValueError),
                               (subprocess.CalledProcessError(1, "synthetic compiler"),
                                subprocess.CalledProcessError)):
            apk.compile_java8.side_effect = failure
            with patch.object(b, "checkout"), patch.object(b, "inventory_sources", return_value=initial), \
                 patch.object(b, "verify_host_objects", return_value=objects), \
             patch.object(b, "verify_nested_regression"), patch.object(b, "host_gate"):
                with self.assertRaises(error):
                    b.compile_broker(Path("rom"), Path("eink"), Path("sdk"), Path("jdk"), apk)
            self.assertFalse(roots[-1].exists())
        self.assertEqual(len(roots), 4)


    def test_shallow_sibling_transfer(self):
        # No remote/network or compiler. Two actual depth-one sibling clones
        # of a synthetic diverged repository, matching the inactive lane.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            origin = root / "origin"
            origin.mkdir()
            def git(repo, *args):
                return subprocess.check_output(
                    ["git", "-C", str(repo), *args], stderr=subprocess.DEVNULL,
                    env=dict(os.environ, GIT_ALLOW_PROTOCOL="file",
                             GIT_NO_LAZY_FETCH="1"), timeout=30)
            def commit(repo, message):
                git(repo, "add", ".")
                git(repo, "-c", "user.name=Fixture", "-c",
                    "user.email=fixture" + "@" + "example.invalid",
                    "commit", "-qm", message)
                return git(repo, "rev-parse", "HEAD").decode().strip()
            git(origin, "init", "-q")
            (origin / "common").write_text("common")
            base = commit(origin, "base")
            git(origin, "checkout", "-qb", "rom-fixture")
            (origin / "rom-only").write_text("rom")
            rom_pin = commit(origin, "rom")
            git(origin, "checkout", "-qb", "eink-fixture", base)
            # Generate every actual host-closure path, with synthetic content
            # and fresh fixture-specific digests; never use production pins.
            def write_group(directory, names):
                result = {}
                for name in names:
                    relative = directory + name + ".java"
                    data = ("fixture " + relative).encode()
                    target = origin / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
                    result[name] = b.blob(data)
                return result
            policy = write_group(b.POLICY_DIR, b.POLICY)
            wire = write_group(b.WIRE_DIR, b.WIRE)
            extra = {}
            for relative in b.HOST_EXTRA:
                data = ("fixture " + relative).encode()
                target = origin / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                extra[relative] = b.blob(data)
            expected = dict(extra)
            expected.update({b.POLICY_DIR + n + ".java": h for n, h in policy.items()})
            expected.update({b.WIRE_DIR + n + ".java": h for n, h in wire.items()})
            self.assertEqual(len(expected), 13)
            eink_pin = commit(origin, "eink")
            rom, eink = root / "rom", root / "eink"
            for branch, dest in (("rom-fixture", rom), ("eink-fixture", eink)):
                git(root, "clone", "-q", "--no-tags", "--depth=1", "--branch",
                    branch, origin.as_uri(), str(dest))
                self.assertEqual(git(dest, "rev-parse", "--is-shallow-repository").strip(), b"true")
            b.checkout(rom, rom_pin)
            b.checkout(eink, eink_pin)
            with patch.object(b, "TEAM5", eink_pin), \
                 patch.object(b, "POLICY", policy), patch.object(b, "WIRE", wire), \
                 patch.object(b, "HOST_EXTRA", extra):
                with self.assertRaises(subprocess.CalledProcessError):
                    b.verify_host_objects(rom, eink)
                git(rom, "fetch", "--no-tags", "--depth=1", "--update-shallow",
                    str(eink), eink_pin)
                self.assertEqual(b.git(rom, "cat-file", "-t", eink_pin).strip(), b"commit")
                self.assertEqual(b.git(rom, "rev-parse", "FETCH_HEAD").decode().strip(), eink_pin)
                self.assertEqual(b.verify_host_objects(rom, eink), expected)
                for relative, digest in expected.items():
                    self.assertEqual(b.blob(b.git(rom, "show", eink_pin + ":" + relative)), digest)
                # Correct commit/tree but one missing actual object. A fresh
                # object database receives only commit and trees, no blobs.
                incomplete = root / "incomplete"
                incomplete.mkdir()
                git(incomplete, "init", "-q")
                def copy_object(kind, oid):
                    raw = git(eink, "cat-file", kind, oid)
                    stored = subprocess.check_output(
                        ["git", "-C", str(incomplete), "hash-object", "-w", "-t", kind, "--stdin"],
                        input=raw, stderr=subprocess.DEVNULL, timeout=30)
                    self.assertEqual(stored.decode().strip(), oid)
                copy_object("commit", eink_pin)
                tree = git(eink, "rev-parse", eink_pin + "^{tree}").decode().strip()
                copy_object("tree", tree)
                for entry in git(eink, "ls-tree", "-r", "-t", "-z", eink_pin).split(b"\0"):
                    if entry:
                        meta, _, _ = entry.partition(b"\t")
                        _, kind, oid = meta.decode().split()
                        if kind == "tree":
                            copy_object(kind, oid)
                self.assertEqual(b.git(incomplete, "cat-file", "-t", eink_pin).strip(), b"commit")
                with self.assertRaises(subprocess.CalledProcessError):
                    b.verify_host_objects(incomplete, eink)
            b.checkout(rom, rom_pin)
            b.checkout(eink, eink_pin)


    def check_broker_workflow(self, source):
        self.assertEqual(source.split("on:\n", 1)[1].split("permissions:", 1)[0]
                         .splitlines()[0], "  workflow_dispatch:")
        self.assertEqual([line for line in source.split("on:\n", 1)[1].split("permissions:", 1)[0]
                          .splitlines() if line.startswith("  ") and not line.startswith("    ")],
                         ["  workflow_dispatch:"])
        expected = (
            "github.event_name == 'workflow_dispatch'",
            "github.run_attempt == '1'",
            "github.repository_id == '1473245948'",
            "github.actor_id == '155229451'",
            "github.triggering_actor == github.repository_owner",
            "github.ref == 'refs/heads/main'",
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
        self.assertEqual([line.strip() for line in source.splitlines()
                          if line.strip().startswith("TEAM3:")],
                         ["TEAM3: '" + b.TEAM3 + "'"])
        self.assertIn("ref: " + b.TEAM3 + "\n          path: rom", source)
        self.assertIn("ref: " + b.TEAM5 + "\n          path: eink", source)
        self.assertEqual(source.count("fetch-depth: 1"), 3)
        self.assertEqual(source.count("persist-credentials: false"), 3)
        self.assertEqual(source.count("uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"), 3)
        self.assertNotIn("sparse-checkout", source)
        self.assertNotIn("pull_request:", source)
        self.assertNotIn("upload-artifact", source)
        self.assertEqual(source.count("sdkmanager"), 1)
        # Exact bounded provisioning block; no extra packages, license acceptance,
        # fallback, retry, or bypass of the fixed adapter lock.
        provision = source[source.index("      - name: Provision only missing locked SDK packages"):
                           source.index("      - name: Compile exact closure after mandatory host suite")]
        self.assertEqual(provision, """      - name: Provision only missing locked SDK packages
        timeout-minutes: 4
        run: |
          set -euo pipefail
          sdk="${ANDROID_HOME:?}"
          jdk="${JAVA_HOME_17_X64:?}"
          export JAVA_HOME="$jdk"
          export PATH="$jdk/bin:$PATH"
          check_free() {
            for directory in "$GITHUB_WORKSPACE" "$sdk" "$RUNNER_TEMP"; do
              available=$(df -Pk "$directory" | awk 'NR==2 {print $4}')
              [[ "$available" =~ ^[0-9]+$ && "$available" -ge 2097152 ]]
            done
          }
          check_free
          if [[ ! -f "$sdk/platforms/android-27/android.jar" || ! -x "$sdk/build-tools/34.0.0/aapt2" ]]; then
            timeout 180s "$sdk/cmdline-tools/latest/bin/sdkmanager" --sdk_root="$sdk" --install 'platforms;android-27' 'build-tools;34.0.0' </dev/null
          fi
          test -f "$sdk/platforms/android-27/android.jar"
          test -f "$sdk/build-tools/34.0.0/core-lambda-stubs.jar"
          test -x "$sdk/build-tools/34.0.0/aapt2"
          test -x "$sdk/build-tools/34.0.0/d8"
          check_free
""")
        self.assertNotIn("actions/cache", source)
        self.assertIn('[[ "$SDK_LOCK" == "$APPROVED_LOCK" ]]', source)
        self.assertLess(source.index('[[ "$SDK_LOCK" == "$APPROVED_LOCK" ]]'),
                        source.index("uses: actions/checkout"))
        self.assertIn('git -C rom fetch --no-tags --depth=1 --update-shallow "$PWD/eink" "$TEAM5"', source)
        self.assertLess(source.index('git -C rom fetch --no-tags --depth=1 --update-shallow "$PWD/eink" "$TEAM5"'),
                        source.index("python3 driver/tools/cloud/broker-compile.py"))
        self.assertIn('--expected-sha "$EXPECTED_SHA" --lock "$SDK_LOCK"', source)
        self.assertIn('test "$(git -C rom rev-parse HEAD)" = "$TEAM3"', source)
        self.assertIn('"$size" -le 524288', source)
        self.assertEqual(source.count('"$available" -ge 2097152'), 2)
        self.assertIn("--untracked-files=all --ignored=matching", source)
        self.assertIn("GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=", source)
        self.assertIn('GIT_ALLOW_PROTOCOL=file GIT_NO_LAZY_FETCH=1 git -C rom fetch', source)
        self.assertIn('ref: '+ "$" + "{{ github.sha }}\n          path: driver", source)
        self.assertIn('[[ "$EXPECTED_SHA" =~ ^[0-9a-f]{40}$ && "$EXPECTED_SHA" == "$GITHUB_SHA" && "$EXPECTED_SHA" == "$HQ_SHA" ]]', source)
        self.assertEqual([line.strip() for line in source.splitlines()
                          if line.strip().startswith("timeout-minutes:")],
                         ["timeout-minutes: 10"] + ["timeout-minutes: 1"] * 5
                         + ["timeout-minutes: 4", "timeout-minutes: 6"])
        self.assertLess(source.index('printf \'BROKER_CHECKOUT_KIB'), source.index("sdkmanager"))
        self.assertLess(source.index("sdkmanager"), source.index("python3 driver/tools/cloud/broker-compile.py"))
        self.assertNotIn("download-artifact", source)
        self.assertNotIn("apksigner", source)
        self.assertEqual(b.GUARDS["GITHUB_RUN_ATTEMPT"], "1")


    def test_broker_manual_workflow(self):
        path = ROOT / ".github/workflows/broker-manual-workflow.yml"
        self.assertTrue(path.is_file())
        self.assertFalse((ROOT / "tools/cloud/broker-manual-workflow.yml").exists())
        source = path.read_text()
        self.check_broker_workflow(source)
        # Keep the previous structural contract, and make rejection of widened
        # provisioning, transfer, capacity and authority boundaries observable.
        for old, new in (
            ("github.run_attempt == '1'", "github.run_attempt == '2'"),
            ("github.actor_id == '155229451'", "github.actor_id != '155229451'"),
            (" && vars.BROKER_COMPILE_TRIAL_AUTHORIZED == 'true'", ""),
            (" && vars.BROKER_COMPILE_APPROVED_SHA == inputs.expected_sha", ""),
            (' && "$EXPECTED_SHA" == "$HQ_SHA"', ""),
            ('[[ "$SDK_LOCK" == "$APPROVED_LOCK" ]]', "true"),
            ("on:\n  workflow_dispatch:", "on:\n  push:\n  workflow_dispatch:"),
            ("timeout 180s", "timeout 181s"),
            ("'platforms;android-27'", "'platforms;android-28'"),
            ("'build-tools;34.0.0'", "'build-tools;35.0.0'"),
            ("</dev/null", "</dev/zero"),
            ("          check_free\n", "          true\n"),
            ('"$available" -ge 2097152', '"$available" -ge 1'),
            ('"$size" -le 524288', '"$size" -le 1048576'),
            ("ref: " + b.TEAM3, "ref: main"),
            ("TEAM3: '" + b.TEAM3 + "'", "TEAM3: 'main'"),
            ("ref: " + b.TEAM5, "ref: main"),
            ("fetch-depth: 1", "fetch-depth: 0"),
            ("persist-credentials: false", "persist-credentials: true"),
            ('GIT_ALLOW_PROTOCOL=file GIT_NO_LAZY_FETCH=1 git -C rom fetch',
             'git -C rom fetch'),
            ('--update-shallow "$PWD/eink" "$TEAM5"', '--update-shallow origin "$TEAM5"'),
            ('--ignored=matching', ''),
            ("          path: rom", "          path: rom\n          sparse-checkout: docs"),
            ('--expected-sha "$EXPECTED_SHA" --lock "$SDK_LOCK"', ''),
        ):
            changed = source.replace(old, new, 1)
            self.assertNotEqual(changed, source)
            with self.subTest(mutation=old), self.assertRaises(AssertionError):
                self.check_broker_workflow(changed)


    def test_reject_previous_rom_pins(self):
        with tempfile.TemporaryDirectory() as tmp:
            rom = Path(tmp).resolve()
            for prior in (
                "226de0b04ad4244b305327d5d8f1e21a8abd7717",
                "b8ac4294c6e28d16630a9e0b36b58d23cc5027ed",
                "d16abeb4fa17e872dd121565531438a21f46de50",
            ):
                def git(root, *args):
                    if args == ("rev-parse", "--show-toplevel"):
                        return os.fsencode(root) + b"\n"
                    if args == ("rev-parse", "HEAD"):
                        return prior.encode() + b"\n"
                    raise AssertionError("old pin must fail before further Git checks")
                apk = Mock()
                with self.subTest(pin=prior), patch.object(b, "git", side_effect=git), \
                     patch.object(b, "inventory_sources") as inventory, patch.object(b, "host_gate") as host:
                    with self.assertRaisesRegex(ValueError, "wrong checkout pin"):
                        b.compile_broker(rom, rom, rom, rom, apk)
                    inventory.assert_not_called()
                    host.assert_not_called()
                apk.prepare_java8.assert_not_called()
                apk.compile_java8.assert_not_called()
                workflow = (ROOT / ".github/workflows/broker-manual-workflow.yml").read_text()
                for old, new in (
                    ("TEAM3: '" + b.TEAM3 + "'", "TEAM3: '" + prior + "'"),
                    ("ref: " + b.TEAM3 + "\n          path: rom", "ref: " + prior + "\n          path: rom"),
                ):
                    changed = workflow.replace(old, new, 1)
                    self.assertNotEqual(changed, workflow)
                    with self.assertRaises(AssertionError):
                        self.check_broker_workflow(changed)

    def test_nested_regression_integrity(self):
        # Real pinned-file reader on synthetic bytes, not an execution of
        # the ROM regression itself.
        with tempfile.TemporaryDirectory() as tmp:
            rom = Path(tmp).resolve()
            path = rom / b.NESTED_REGRESSION
            path.parent.mkdir(parents=True)
            payload = b"synthetic approved regression"
            peer = rom / "peer"
            peer.write_bytes(payload)
            with patch.object(b, "NESTED_REGRESSION_BLOB", b.blob(payload)):
                with self.assertRaisesRegex(ValueError, "missing or symlinked"):
                    b.verify_nested_regression(rom)
                path.write_bytes(payload)
                b.verify_nested_regression(rom)
                path.write_bytes(b"wrong regression")
                with self.assertRaisesRegex(ValueError, "pinned blob mismatch"):
                    b.verify_nested_regression(rom)
                path.unlink()
                path.mkdir()
                with self.assertRaisesRegex(ValueError, "missing or symlinked"):
                    b.verify_nested_regression(rom)
                path.rmdir()
                path.symlink_to(peer)
                with self.assertRaisesRegex(ValueError, "missing or symlinked"):
                    b.verify_nested_regression(rom)
                path.unlink()
                moved = rom / "real-directory"
                path.parent.rename(moved)
                (moved / path.name).write_bytes(payload)
                path.parent.symlink_to(moved, target_is_directory=True)
                with self.assertRaisesRegex(ValueError, "missing or symlinked"):
                    b.verify_nested_regression(rom)

    def test_reject_historical_blob_identities(self):
        # Supply known historical digests at the hash boundary, not their
        # contents or a permissive fixture-specific expected production pin.
        with tempfile.TemporaryDirectory() as tmp:
            rom = Path(tmp).resolve()
            path = rom / b.NESTED_REGRESSION
            path.parent.mkdir(parents=True)
            path.write_bytes(b"synthetic regression")
            for prior in (
                "4f4f640ce9a3faa76827384a0b4548bb41cb6201",
                "f3c728be3e403f7c02bc624a1e2fc06a179ff482",
                "0" * 40,
            ):
                with self.subTest(blob=prior), patch.object(b, "blob", return_value=prior):
                    with self.assertRaisesRegex(ValueError, "pinned blob mismatch"):
                        b.verify_nested_regression(rom)
            journal = b.BROKER_DIR + "ProtectedActuatorJournal.java"
            path = rom / journal
            path.parent.mkdir(parents=True)
            path.write_bytes(b"synthetic journal")
            for prior in (
                "3f8e094fc039d42a5f8e41d3640a6b5f5ad0229f",
                "1e3b51d8a4cd0408babf2e9000e3021785bc3aa6",
                "0" * 40,
            ):
                with self.subTest(blob=prior), patch.object(b, "blob", return_value=prior):
                    with self.assertRaisesRegex(ValueError, "pinned blob mismatch"):
                        b.read_blob(rom, journal, b.BROKER["ProtectedActuatorJournal"])

    def test_host_environment_and_subprocess_failure(self):
        apk = Mock()
        # Match the shared compiler's inherited Python environment without
        # modifying that compiler or executing any host command.
        apk.compiler_env.side_effect = lambda: dict(os.environ)
        rom, jdk = Path("rom"), Path("jdk")
        with patch.dict(os.environ, {"PYTHONOPTIMIZE": "2"}), \
             patch.object(b, "read_blob") as pinned, patch.object(b.subprocess, "run") as run:
            b.host_gate(rom, jdk, apk)
            pinned.assert_called_once_with(rom, b.HOST, b.HOST_BLOB)
            args, kwargs = run.call_args
            self.assertEqual(args, ([b.sys.executable, str(rom / b.HOST)],))
            self.assertEqual(kwargs["cwd"], rom)
            self.assertIs(kwargs["check"], True)
            self.assertEqual(kwargs["timeout"], 240)
            self.assertNotIn("PYTHONOPTIMIZE", kwargs["env"])
            self.assertEqual(os.environ["PYTHONOPTIMIZE"], "2")
            self.assertEqual(kwargs["env"]["PYTHONDONTWRITEBYTECODE"], "1")
            self.assertEqual(kwargs["env"]["JAVA_HOME"], str(jdk))
            self.assertEqual(kwargs["env"]["PATH"], str(jdk / "bin") + os.pathsep + os.environ["PATH"])
            self.assertEqual(kwargs["env"]["GIT_ALLOW_PROTOCOL"], "")
            self.assertEqual(kwargs["env"]["GIT_NO_LAZY_FETCH"], "1")
            run.side_effect = subprocess.CalledProcessError(1, "synthetic host")
            with self.assertRaises(subprocess.CalledProcessError):
                b.host_gate(rom, jdk, apk)
            self.assertEqual(run.call_count, 2)

    def test_nested_regression_failure_stages(self):
        # Real nested digest checks and class/receipt logic. Mock only the
        # checkout, source/object inputs, host and SDK/compiler execution.
        # Simulate file corruption independently at each verification point.
        payload = b"synthetic approved regression"
        driver_sha = "a" * 40
        initial = {}
        for group, directory, pin in (
            (b.BROKER, b.BROKER_DIR, b.TEAM3), (b.POLICY, b.POLICY_DIR, b.TEAM5),
            (b.WIRE, b.WIRE_DIR, b.TEAM5),
        ):
            for name in group:
                data = name.encode()
                initial[name] = (pin, directory + name + ".java", b.blob(data), data)
        cases = [(None, None)] + [(stage, fault)
            for stage in ("prehost", "posthost", "postcompile")
            for fault in ("missing", "wrong", "symlink")]
        for stage, fault in cases:
            with self.subTest(stage=stage, fault=fault), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                rom, eink, sdk, jdk = (root / name for name in ("rom", "eink", "sdk", "jdk"))
                path = rom / b.NESTED_REGRESSION
                path.parent.mkdir(parents=True)
                path.write_bytes(payload)
                peer = root / "peer"
                peer.write_bytes(payload)
                def corrupt():
                    if fault == "wrong":
                        path.write_bytes(b"wrong regression")
                    else:
                        path.unlink()
                        if fault == "symlink":
                            path.symlink_to(peer)
                def host_mock(*args):
                    if stage == "posthost":
                        corrupt()
                def compile_mock(jdk, boot, empty, out, sources, stubs):
                    self.assertEqual(len(sources), 16)
                    hashes = {}
                    for name in b.expected_classes():
                        p = out / name
                        p.parent.mkdir(parents=True, exist_ok=True)
                        p.write_bytes(name.encode())
                        hashes[name] = hashlib.sha256(p.read_bytes()).hexdigest()
                    if stage == "postcompile":
                        corrupt()
                    return hashes
                apk = Mock()
                apk.inventory.return_value = {"android_jar_sha256": "a" * 64}
                apk.digest.return_value = b.LOCK
                apk.prepare_java8.return_value = ("mock-boot", root / "empty", set(), {})
                apk.compile_java8.side_effect = compile_mock
                if stage == "prehost":
                    corrupt()
                argv = ["broker-compile.py", "--rom", str(rom), "--eink", str(eink),
                        "--sdk", str(sdk), "--jdk", str(jdk), "--expected-sha", driver_sha,
                        "--lock", b.LOCK]
                with patch.dict(os.environ, dict(b.GUARDS, GITHUB_SHA=driver_sha)), \
                     patch.object(b.sys, "argv", argv), patch.object(b, "checkout"), \
                     patch.object(b, "load_compiler", return_value=apk), \
                     patch.object(b, "inventory_sources", return_value=initial), \
                     patch.object(b, "verify_host_objects", return_value={}), \
                     patch.object(b, "NESTED_REGRESSION_BLOB", b.blob(payload)), \
                     patch.object(b, "verify_nested_regression", wraps=b.verify_nested_regression) as verify, \
                     patch.object(b, "host_gate", side_effect=host_mock) as host, patch("builtins.print") as emit:
                    result = b.main()
                    expected_checks = {"prehost": 1, "posthost": 2, "postcompile": 3, None: 3}
                    self.assertEqual(verify.call_count, expected_checks[stage])
                    if stage is None:
                        self.assertEqual(result, 0)
                        emit.assert_called_once()
                        self.assertTrue(emit.call_args.args[0].startswith("REVIEWED_BROKER_COMPILE_ONLY_PASS "))
                    else:
                        self.assertEqual(result, 1)
                        emit.assert_called_once_with("REVIEWED_BROKER_COMPILE_ONLY_FAIL", file=b.sys.stderr)
                    if stage == "prehost":
                        host.assert_not_called()
                    else:
                        host.assert_called_once()
                    if stage in ("prehost", "posthost"):
                        apk.prepare_java8.assert_not_called()
                        apk.compile_java8.assert_not_called()
                    else:
                        apk.prepare_java8.assert_called_once()
                        apk.compile_java8.assert_called_once()


if __name__ == "__main__":
    unittest.main()
