#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Read-only offline transport checks and conservative recovery recommendations.

No device access, network, extraction, installation or deletion.
All input evidence must be collected independently while Android is stopped.
"""
import argparse
import json
import re
import sys
from pathlib import Path

# Reuse the frozen baseline verification primitives rather than fork them.
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "docs/ooonana/baseline"))
from verify import checked, need, sha, REFERENCE, SYSTEM, DATA

RESERVE = 64 << 20
HASH = r"[0-9a-f]{64}"
VERSION = r"[A-Za-z0-9][A-Za-z0-9._-]{0,47}"


def json_object(path):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate JSON key: " + key)
            result[key] = value
        return result
    need(path.is_file() and not path.is_symlink(), "nonregular metadata")
    need(path.stat().st_size <= 1024 * 1024, "metadata too large")
    result = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=pairs)
    need(isinstance(result, dict), "expected object")
    return result


def digest(value):
    need(isinstance(value, str) and re.fullmatch(HASH, value), "invalid digest")
    return value


def integer(value, low=0, high=(1 << 63) - 1):
    need(type(value) is int and low <= value <= high, "invalid integer")
    return value


def verify_reference(directory):
    for name, (size, expected) in REFERENCE.items():
        checked(directory / name, size, expected)
    return {"transport": "pinned-upstream-reference", "device_approved": False,
            "signature_verified": False}


def verify_candidate(directory, manifest_path, receipt_path, manifest_pin, receipt_pin):
    # Pins must come from a separately authenticated HQ channel, not the package.
    for path, pin in ((manifest_path, manifest_pin), (receipt_path, receipt_pin)):
        need(path.is_file() and not path.is_symlink(), "nonregular metadata")
        need(path.stat().st_size <= 1024 * 1024, "metadata too large")
        need(sha(path) == digest(pin), "metadata pin mismatch")
    manifest, receipt = json_object(manifest_path), json_object(receipt_path)
    need(manifest["schema"] == 4 and manifest["data_format"] == 1, "manifest schema/format")
    version = manifest["version"]
    need(isinstance(version, str) and re.fullmatch(VERSION, version), "invalid version")
    system, data = manifest["files"]["system"], manifest["files"]["data"]
    for role, rec, size in (("system", system, SYSTEM), ("data", data, DATA)):
        need(rec["name"] == f"readom-{role}-{version}.img.zst", "payload filename")
        need(rec["format"] == "zstd" and rec["unpacked_bytes"] == size, "image geometry")
        integer(rec["bytes"], 1, (1 << 32) - 1)
        digest(rec["sha256"])
        digest(rec["unpacked_sha256"])
    need(receipt["launcher"] == "Readom.sh" and receipt["contains_device_data"] is False,
         "launcher receipt")
    ir = receipt["installer"]
    need(ir["version"] == version and ir["data_format"] == 1 and
         ir["built_utc"] == manifest["built_utc"] and
         ir["payload"] == {k: system[k] for k in ("name", "bytes", "sha256")} and
         ir["data_template_sha256"] == data["sha256"] and
         ir["boot_image_sha256"] == digest(manifest["boot_image_sha256"]), "receipt binding")
    checked(directory / "Readom.sh", receipt["launcher_bytes"], receipt["launcher_sha256"])
    checked(directory / system["name"], system["bytes"], system["sha256"])
    return {"transport": "matches-supplied-pins", "version": version,
            "system_sha256": system["unpacked_sha256"],
            "device_approved": False, "signature_verified": False,
            "embedded_binary_binding_verified": False,
            "raw_image_verified": False}


def read_state(path):
    """Strict advisory parser; deliberately more conservative than install.c."""
    if not path.exists() and not path.is_symlink():
        return {}
    need(path.is_file() and not path.is_symlink(), "nonregular state")
    need(path.stat().st_size <= 4096, "state too large")
    raw = path.read_text(encoding="ascii")
    need(raw.endswith("\n"), "truncated state")
    state = {}
    patterns = {"schema": r"1", "system": rf"writing|ready {VERSION} {HASH}",
                "data": r"writing|ready [1-9][0-9]{0,9}", "boot": HASH,
                "compiling": r"1", "compiling_after": r"[0-9]{1,10}",
                "android": r"[0-9]{1,10}"}
    for line in raw.splitlines():
        key, sep, value = line.partition("=")
        need(sep and key in patterns and key not in state and
             re.fullmatch(patterns[key], value), "unknown, duplicate or malformed state")
        state[key] = value
    need(state.get("schema") == "1", "unknown state schema")
    return state


def plan(e, state):
    """Return a recommendation, never an executable action or permission token."""
    reasons = []
    def require(ok, why):
        if not ok:
            reasons.append(why)

    operation = e["operation"]
    need(operation in ("install", "upgrade", "rollback", "uninstall"), "unknown operation")
    require(e["model"] == "PW3" and e["firmware"] == "5.16.2.1.1", "E101 profile mismatch")
    for key in ("stock_identity_verified", "stock_root_readonly", "android_stopped",
                "exclusive_access", "filesystem_mapping_verified", "crosslinks_absent"):
        require(e.get(key) is True, "unverified: " + key)
    battery = e.get("battery_percent")
    require(type(battery) is int and 0 <= battery <= 100 and
            (battery >= 40 or e.get("charging") is True), "E102 unknown/low battery")
    free = integer(e["free_bytes"])
    packed = 0 if operation == "uninstall" else integer(e["payload_bytes"], 1, (1 << 32) - 1)
    data_present = e["data_present"]
    system_present = e["system_present"]
    need(type(data_present) is bool and type(system_present) is bool, "unknown image presence")
    extents = e["extents"]
    need(isinstance(extents, dict), "extent evidence")
    for name, present in (("system.img", system_present), ("data.img", data_present),
                          ("report.bin", e["report_present"])):
        need(type(present) is bool, "unknown file presence")
        if present:
            count = extents.get(name)
            require(type(count) is int and 1 <= count <= 1024, "unsafe/unknown extents: " + name)

    if data_present:
        require(state.get("data") == "ready 1" and e.get("data_bytes") == DATA and
                e.get("data_format_verified") is True, "E304 data identity ambiguous; preserve")
    else:
        require("data" not in state, "data missing after prior state; investigate, never recreate silently")
    if state.get("system") == "writing" or state.get("data") == "writing":
        require(False, "interrupted write; isolate and inspect before retry")
    if operation == "install":
        require(not data_present and not system_present and not state, "not a clean installation")
    else:
        require(system_present and state.get("system", "").startswith("ready "),
                "prior system unavailable or unverified")
        require(e.get("stock_documents_backup_verified") is True, "stock documents backup required")
        require(e.get("backup_verified_off_device") is True, "independent restorable backup required")
        require(e.get("backup_identity_matches") is True, "backup identity mismatch")
        if data_present:
            require(e.get("data_backup_verified") is True, "Android data backup required")
        if operation in ("upgrade", "rollback"):
            require(data_present, "missing Android data; investigate")
            require(e.get("app_signing_compatible") is True, "signed app migration unverified")
            require(e.get("prior_release_verified") is True, "rollback release unavailable")
    if operation != "uninstall":
        require(e.get("release_authenticated") is True, "release authentication absent")
        require(e.get("transport_verified") is True, "offline transport not verified")
        # Conservative headroom, no credit for overwrites or installer cleanup.
        needed = RESERVE + packed + SYSTEM + DATA
        # Full rollback retains original data and clones candidate data.
        # Detailed allocation/report/journal and independent backup floor: generation.storage_plan.
        require(free >= needed, "E401 conservative staging space insufficient")
    else:
        needed = RESERVE
        require(e.get("owner_confirmed_uninstall") is True, "explicit uninstall consent required")
        require(free >= needed, "E401 stock reserve insufficient")
    return {"decision": "STOP" if reasons else "REVIEW_ONLY", "operation": operation,
            "extent_diagnostics": {name: {"count": extents.get(name), "limit": 1024,
                "remaining": 1024 - extents[name] if type(extents.get(name)) is int and 1 <= extents[name] <= 1024 else None}
                for name, present in (("system.img", system_present), ("data.img", data_present),
                                      ("report.bin", e["report_present"])) if present},
            "minimum_free_bytes": needed, "reasons": reasons,
            "writes_authorized": False, "preserve_data": True}


# Model future transaction ordering; never writes real state or files.
PHASES = ("verified", "backup_durable", "candidate_durable", "switch_intent_durable",
          "candidate_selected", "boot_accepted", "cleanup_reviewed")


def recover_phase(phase, old_verified, candidate_verified, backup_verified, boot_accepted):
    need(phase in PHASES, "unknown transaction phase")
    if not backup_verified:
        return "STOP_PRESERVE"
    if phase in PHASES[:3]:
        return "KEEP_OLD" if old_verified else "STOP_PRESERVE"
    if phase in PHASES[3:5]:
        return "REVIEW_ROLLBACK" if old_verified else "STOP_PRESERVE"
    if candidate_verified and boot_accepted:
        return "KEEP_CANDIDATE_RETAIN_BACKUP"
    return "REVIEW_ROLLBACK" if old_verified else "STOP_PRESERVE"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    ref = sub.add_parser("reference")
    ref.add_argument("directory", type=Path)
    can = sub.add_parser("candidate")
    can.add_argument("directory", type=Path)
    can.add_argument("--manifest", type=Path, required=True)
    can.add_argument("--launcher-receipt", type=Path, required=True)
    can.add_argument("--manifest-sha256", required=True)
    can.add_argument("--receipt-sha256", required=True)
    pr = sub.add_parser("plan")
    pr.add_argument("evidence", type=Path)
    pr.add_argument("--state", type=Path, required=True)
    a = p.parse_args()
    if a.command == "reference":
        result = verify_reference(a.directory)
    elif a.command == "candidate":
        result = verify_candidate(a.directory, a.manifest, a.launcher_receipt,
                                  a.manifest_sha256, a.receipt_sha256)
    else:
        result = plan(json_object(a.evidence), read_state(a.state))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 2 if result.get("decision") == "STOP" else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, TypeError, OSError, UnicodeError) as exc:
        sys.exit("STOP: " + str(exc))
