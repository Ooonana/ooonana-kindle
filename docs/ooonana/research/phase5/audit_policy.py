#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Read-only audit of the original release ramdisk policy; never loads policy on host.
Requires Team 2 verified extraction, Python and host SETools (seinfo/sesearch).
No target programs, network, devices, or private material are accessed.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[4]
RAMDISK_SHA = "718be3c42ab1b00bbc9279604d8367465a732b97a169ad87116e116cfff71491"
RAMDISK_SIZE = 1450298
FIELDS = ("fast", "a2", "dither", "direct_percent", "page_percent", "move_percent",
          "clean", "contrast", "exact", "full_every", "settle_ms")
DOMAINS = ("shell", "adbd", "untrusted_app", "untrusted_app_25", "platform_app",
           "priv_app", "system_app", "surfaceflinger", "init", "su",
           "ooonana_epdc_service")
CONTEXT = re.compile(r"u:object_r:([a-zA-Z0-9_]+):s0")

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def run(*args):
    p = subprocess.run([str(x) for x in args], text=True, capture_output=True,
                       timeout=20, check=True)
    need(not p.stderr.strip(), "unexpected SETools diagnostic: " + p.stderr[:500])
    return p.stdout.strip()

def parse_contexts(data, origin):
    result = []
    for line in data.decode("ascii").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        words = line.split()
        need(len(words) == 2, "unrecognized Oreo property context format")
        prefix, ctx = words
        match = CONTEXT.fullmatch(ctx)
        need(match is not None, "unsupported property context")
        result.append((prefix, match[1], origin))
    return result

def labels(rows):
    result = {}
    for suffix in FIELDS:
        key = "debug.pw3.epdc." + suffix
        matches = [(p,t,o) for p,t,o in rows if p == "*" or key.startswith(p)]
        need(matches, "no matching context for " + key)
        # Conservative: refuse a competing non-wildcard type rather than presume
        # Android's exact lookup precedence; default catch-all is not an override.
        specific = [x for x in matches if x[0] != "*"]
        need(specific and len({x[1] for x in specific}) == 1,
             "ambiguous/absent specific context: " + key)
        result[key] = {"type": specific[0][1], "matches": matches}
    return result

def type_exists(policy, name):
    result = run("seinfo", "--type=" + name, policy)
    m = re.search(r"Types:\s+(\d+)", result)
    need(m is not None and int(m[1]) in (0,1), "unexpected seinfo type output")
    return int(m[1]) == 1

def rules(policy, source, target, cls, perm):
    result = run("sesearch", "--allow", "-s", source, "-t", target,
                 "-c", cls, "-p", perm, policy)
    lines = [s.strip() for s in result.splitlines() if s.strip()]
    need(all(s.startswith("allow ") for s in lines), "unexpected sesearch output")
    # Conditional rules are not a proof of unconditional permission.
    unconditional = any("[" not in s and "]: " not in s for s in lines)
    return {"unconditional_allow_found": unconditional, "rules": lines}

def self_test():
    good = parse_contexts(b"debug. u:object_r:debug_prop:s0\n* u:object_r:default_prop:s0\n", "fixture")
    need(all(x["type"] == "debug_prop" for x in labels(good).values()), "fixture")
    for altered in (good + [("debug.pw3.epdc.a2", "other_prop", "fixture")],
                    [("*", "default_prop", "fixture")]):
        try:
            labels(altered)
        except ValueError:
            continue
        raise AssertionError("negative context fixture accepted")
    print("CONTEXT_FIXTURES_PASS 2 negative cases")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("ramdisk", type=Path, nargs="?")
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    if a.self_test:
        self_test()
    if a.ramdisk is None:
        need(a.self_test, "ramdisk required")
        return
    need(a.ramdisk.is_file() and not a.ramdisk.is_symlink() and
         a.ramdisk.stat().st_size == RAMDISK_SIZE, "ramdisk input size/type")
    data = a.ramdisk.read_bytes()
    need(sha(data) == RAMDISK_SHA, "exact reference ramdisk hash")
    spec = importlib.util.spec_from_file_location("policy_audit_pack", ROOT / "tools/preinit-pack/pack.py")
    pack = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = pack
    spec.loader.exec_module(pack)
    entries = {e.name: e for e in pack.read_ramdisk_bytes(data)}
    def member(name):
        e = entries.get(name)
        need(e is not None and stat.S_ISREG(e.mode) and 0 < len(e.data) <= 16*1024*1024,
             "missing/nonregular/oversize policy input: " + name)
        return e.data
    # On a non-Treble source build these are ramdisk files. A split-policy
    # release is unresolved until the image's platform/vendor files are audited.
    policy_bytes = member("sepolicy")
    need(policy_bytes[:4] == bytes.fromhex("8cff7cf9"), "not SELinux binary policy")
    contexts = {}
    rows = []
    for name in ("plat_property_contexts", "nonplat_property_contexts"):
        b = member(name)
        contexts[name] = sha(b)
        rows.extend(parse_contexts(b, name))
    matched = labels(rows)
    target_types = sorted({x["type"] for x in matched.values()})
    result = {"kind": "reference-ramdisk-monolithic-policy-inspection",
              "ramdisk_sha256": RAMDISK_SHA, "policy_sha256": sha(policy_bytes),
              "policy_bytes": len(policy_bytes), "contexts_sha256": contexts,
              "property_labels": matched, "queries": {},
              "system_split_policy_absence_verified": False,
              "runtime_authorization_verified": False,
              "device_tested": False}
    # Report only three security properties from an embedded regular defaults file.
    for name in ("default.prop", "prop.default"):
        e = entries.get(name)
        if e is not None and stat.S_ISREG(e.mode):
            result[name] = [line for line in e.data.decode("ascii", errors="replace").splitlines()
                            if re.match(r"^ro\.(secure|debuggable|adb\.secure)=", line)]
    with tempfile.TemporaryDirectory(prefix="epdc-policy-") as tmp:
        policy = Path(tmp) / "sepolicy"
        policy.write_bytes(policy_bytes)
        result["policy_summary"] = run("seinfo", policy)
        result["permissive_types"] = run("seinfo", policy, "--permissive")
        for domain in DOMAINS:
            if not type_exists(policy, domain):
                result["queries"][domain] = {"type_present": False}
                continue
            q = {"type_present": True, "properties": {}}
            for t in target_types:
                need(type_exists(policy, t), "property context type missing")
                q["properties"][t] = {
                    "set": rules(policy, domain, t, "property_service", "set"),
                    "read": rules(policy, domain, t, "file", "read"),
                    "open": rules(policy, domain, t, "file", "open")}
            q["init_connect"] = rules(policy, domain, "init", "unix_stream_socket", "connectto")
            if type_exists(policy, "property_socket"):
                q["property_socket_write"] = rules(policy, domain, "property_socket", "sock_file", "write")
            result["queries"][domain] = q
    print("EPDC_BINARY_POLICY " + json.dumps(result, sort_keys=True))
    print("EPDC_BINARY_POLICY_INSPECTED (static allow-rule evidence only; not runtime authorization)")

if __name__ == "__main__":
    main()
