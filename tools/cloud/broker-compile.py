#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Draft SDK-only broker compile adapter. No workflow invokes this yet.
Requires a separately authorized owner-only hosted lane, two exact full
checkouts (including Team5 objects in the Team3 git database), and the
approved SDK/JDK. Never stages platform modules, packages or runs classes.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
TEAM3 = "226de0b04ad4244b305327d5d8f1e21a8abd7717"
TEAM5 = "337511b88007a8a8639318af2843a91f04cfebb2"
LOCK = "c3abf1965a8f164428b97d0e14699bc2aeff6d60ee5c91becb80d1a13b55dc1b"
COMPILER = "c99f23bacf0955e7e9ae4abd66dc1533aca695ba"
BROKER_DIR = "docs/ooonana/rom/platform-candidate/"
POLICY_DIR = "apps/eink-center/src/org/ooonana/eink/"
WIRE_DIR = "apps/eink-center/platform-contract/src/org/ooonana/platform/epdc/wire/"
HOST = "tools/rom/test_managed_runtime.py"
HOST_BLOB = "c47340af82a894a51ec033ceee9c7d990fad2cf3"
BROKER = {
    "Pw3PlatformBroker": "68b5dee2869a1a6800dcc55b6c592ddf10d5408a",
    "FocusOrder": "44f9f61b09c5fa7942f60d492b4592b01b19ca12",
    "RefreshDelivery": "74d8fe6f7bb01bfc5dabedd11e162f62409bc553",
    "SessionDeadline": "5b888b4d3124f457414b726109fd3b87a3fdfc81",
    "SerializedActuator": "3627f41dd919490964b2f5b90e7b0709cfeeeacb",
    "ProtectedActuatorJournal": "3f8e094fc039d42a5f8e41d3640a6b5f5ad0229f",
    "DurableActuatorJournal": "0c8fd855c7f8159c19f852e5b3ceb801b4d17aa1",
    "AuthenticatedActuatorAnchor": "03218ea42f52d953cfeea74ebfa9f59899aeb06f",
    "RecoverySupervisor": "0ebf1fea5389b6d851b7822f8074fb8bde550ee5",
    "ActuatorBackendLifetime": "60054905bf2bfeec4da4ef7f947f74d580946870",
    "Hwc1BinderPort": "11a90f872fc938ff158ff781f22c949991daa91b",
}
POLICY = {
    "Policy": "019a17543576dbb11e83f31cb8e13a0231260e2f",
    "PropertyTransaction": "4827d8778c9696c2aec98fa22fde29b1c11ba7e6",
    "RecoveryRecord": "a94ac5ed8290159e36421f989e5fa5e1dc5ff685",
}
WIRE = {
    "BrokerWire": "510269db69a26bb45dfe2d41f5aa4e4b3da9dd1b",
    "AndroidParcelWire": "d981ab7b519193e05e278e897fb8c66513ff89e1",
}
GUARDS = {
    "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
    "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REPOSITORY_ID": "1473245948",
    "GITHUB_ACTOR_ID": "155229451", "GITHUB_TRIGGERING_ACTOR": "Ooonana",
    "GITHUB_REF": "refs/heads/main", "CLOUD_BUILD_FREE_QUOTA_CONFIRMED": "true",
    "BROKER_COMPILE_TRIAL_AUTHORIZED": "true",
}


def need(condition, message):
    if not condition:
        raise ValueError(message)


def authorize(env):
    need(all(env.get(k) == v for k, v in GUARDS.items()),
         "separate authorized owner-hosted broker lane required")


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args],
                                   stderr=subprocess.DEVNULL, timeout=30)


def checkout(root, pin):
    need(root.is_dir() and root.resolve() == root, "invalid checkout path")
    need(Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel").strip())) == root,
         "not exact checkout root")
    need(git(root, "rev-parse", "HEAD").decode().strip() == pin, "wrong checkout pin")
    need(not git(root, "status", "--porcelain", "--untracked-files=all"),
         "dirty checkout")


def blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def read_blob(root, relative, expected):
    p = root / relative
    need(p.is_file() and p.resolve() == p, "missing or symlinked pinned file")
    data = p.read_bytes()
    need(blob(data) == expected, "pinned blob mismatch")
    return data


def inventory_sources(rom, eink):
    """Exactly eleven broker, three policy, two wire classes; no glob inputs."""
    need((len(BROKER), len(POLICY), len(WIRE)) == (11, 3, 2), "closure counts")
    result = {}
    for group, directory, root, pin in (
        (BROKER, BROKER_DIR, rom, TEAM3), (POLICY, POLICY_DIR, eink, TEAM5),
        (WIRE, WIRE_DIR, eink, TEAM5),
    ):
        for name, expected in group.items():
            relative = directory + name + ".java"
            data = read_blob(root, relative, expected)
            if pin == TEAM5:
                need(git(rom, "show", TEAM5 + ":" + relative) == data,
                     "Team5 git object unavailable or mismatched")
            if group is WIRE:
                need(read_blob(rom, relative, expected) == data, "wire differs")
            need(name not in result, "duplicate class input")
            result[name] = (pin, relative, expected, data)
    return result


def expected_classes():
    return ({"org/ooonana/platform/epdc/" + n + ".class" for n in BROKER}
            | {"org/ooonana/eink/" + n + ".class" for n in POLICY}
            | {"org/ooonana/platform/epdc/wire/" + n + ".class" for n in WIRE})


def validate_classes(out, hashes):
    expected = expected_classes()
    actual = {p.relative_to(out).as_posix() for p in out.rglob("*.class")}
    need(actual == set(hashes) and expected <= actual, "missing or mismatched class inventory")
    for name in actual:
        p = out / name
        need(p.resolve() == p and p.is_file(), "invalid class path")
        need(name in expected or any(name.startswith(n[:-6] + "$") for n in expected),
             "unexpected class output")
        need(hashlib.sha256(p.read_bytes()).hexdigest() == hashes[name],
             "class digest mismatch")


def load_compiler():
    path = ROOT / "tools/cloud/standalone-apk.py"
    read_blob(ROOT, "tools/cloud/standalone-apk.py", COMPILER)
    spec = importlib.util.spec_from_file_location("locked_apk", path)
    apk = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(apk)
    return apk


def host_gate(rom, jdk, apk):
    read_blob(rom, HOST, HOST_BLOB)
    env = apk.compiler_env()
    env.update(JAVA_HOME=str(jdk), PATH=str(jdk / "bin") + os.pathsep + env["PATH"],
               PYTHONDONTWRITEBYTECODE="1")
    # Accepted managed source gate itself runs the native recovery, canonical
    # wire, interoperability, actuator and Oreo preflight host suites.
    subprocess.run([sys.executable, str(rom / HOST)], cwd=rom, env=env,
                   check=True, timeout=240)


def compile_broker(rom, eink, sdk, jdk, apk):
    checkout(rom, TEAM3)
    checkout(eink, TEAM5)
    initial = inventory_sources(rom, eink)
    actual = apk.inventory(sdk, jdk)
    need(apk.digest(actual) == LOCK, "approved SDK/JDK lock mismatch")
    host_gate(rom, jdk, apk)
    checkout(rom, TEAM3)
    checkout(eink, TEAM5)
    need(inventory_sources(rom, eink) == initial, "source changed during host gate")
    with tempfile.TemporaryDirectory(prefix="broker-sdk-compile-") as tmp:
        work = Path(tmp).resolve()
        source = work / "sources"
        out = work / "classes"
        source.mkdir()
        out.mkdir()
        inputs = []
        for name, (_, _, _, data) in initial.items():
            p = source / (name + ".java")
            p.write_bytes(data)
            inputs.append(p)
        boot, empty, stubs, compiler = apk.prepare_java8(sdk, jdk, actual, work / "compiler")
        classes = apk.compile_java8(jdk, boot, empty, out, inputs, stubs)
        validate_classes(out, classes)
        need(all(p.read_bytes() == initial[p.stem][3] for p in inputs),
             "staged sources changed")
        need(apk.inventory(sdk, jdk) == actual, "SDK/JDK changed during compilation")
        checkout(rom, TEAM3)
        checkout(eink, TEAM5)
        need(inventory_sources(rom, eink) == initial, "source changed during compilation")
        receipt = {
            "schema": 1, "kind": "broker-api27-sdk-compile-only",
            "team3": TEAM3, "team5": TEAM5, "sdk_lock_sha256": LOCK,
            "android_jar_sha256": actual["android_jar_sha256"],
            "sources": {name: {"commit": pin, "path": relative, "git_blob": expected,
                              "sha256": hashlib.sha256(data).hexdigest()}
                        for name, (pin, relative, expected, data) in initial.items()},
            "classes": classes, "compiler": compiler, "host_suite_pass": True,
            "apk_created": False, "broker_dex_created": False, "platform_compiled": False,
            "hardware_verified": False, "production_authorized": False,
        }
    return receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("rom", "eink", "sdk", "jdk"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--expected-sha", required=True)
    p.add_argument("--lock", required=True)
    a = p.parse_args()
    try:
        authorize(os.environ)
        need(len(a.expected_sha) == 40 and all(c in "0123456789abcdef" for c in a.expected_sha)
             and a.expected_sha == os.environ.get("GITHUB_SHA"), "driver SHA mismatch")
        checkout(ROOT, a.expected_sha)
        need(a.lock == LOCK, "unapproved lock")
        apk = load_compiler()
        receipt = compile_broker(a.rom.absolute(), a.eink.absolute(),
                                 a.sdk.resolve(), a.jdk.resolve(), apk)
        checkout(ROOT, a.expected_sha)
        read_blob(ROOT, "tools/cloud/standalone-apk.py", COMPILER)
        receipt["build_driver_commit"] = a.expected_sha
        print("REVIEWED_BROKER_COMPILE_ONLY_PASS " + json.dumps(receipt, sort_keys=True))
    except (ValueError, OSError, subprocess.SubprocessError):
        # Existing compiler runner emits its own diagnostics. No full paths or
        # environment dump in this adapter's failure receipt.
        print("REVIEWED_BROKER_COMPILE_ONLY_FAIL", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
