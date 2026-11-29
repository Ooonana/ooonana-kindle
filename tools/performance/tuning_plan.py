#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline-only candidate/rollback planner. Deliberately no ADB or writer."""
import argparse
import json
from pathlib import Path

SOURCE = "0f38b4678ad21669dafe2efdd16a80b1dcb8a8ba"
# Source-supported knobs only. Experimental values are proposals, not defaults.
CANDIDATES = {"ram-pressure": ("swappiness", 80),
              "cpu-control": ("governor", "performance")}


def plan(snapshot, name):
    key, target = CANDIDATES[name]
    if snapshot.get("schema") != 1 or not snapshot.get("identity") or not snapshot.get("boot_epoch"):
        raise ValueError("missing identity, schema or boot")
    if not snapshot.get("boot_completed"):
        raise ValueError("boot not complete")
    old = snapshot.get(key)
    if key == "swappiness":
        if type(old) is not int or not 0 <= old <= 100:
            raise ValueError("unknown original swappiness")
        if (snapshot.get("zram_bytes") != 268435456 or not snapshot.get("swap_listing_readable")
                or snapshot.get("swap_non_zram_or_unparsed") is not False
                or snapshot.get("swap_devices") not in (["/dev/block/zram0"], ["/dev/zram0"])):
            raise ValueError("expected zram-only swap not proven")
    elif old not in ("ondemand", "performance") or not {old, target} <= set(snapshot.get("governors", [])):
        raise ValueError("governor unsupported or unknown")
    if old == target:
        raise ValueError("candidate equals original")
    return {"schema": 1, "source": SOURCE, "identity": snapshot["identity"],
            "boot_epoch": snapshot["boot_epoch"], "key": key, "original": old,
            "candidate": target, "apply_authorized": False,
            "rollback": {"expected_current": target, "restore": old},
            "requirements": ["HQ and owner approval", "Team 1 policy and Team 2 kernel review",
                             "same device/build/boot", "exclusive writer and readback",
                             "durable recovery record before change", "bounded test and restore"]}


def rollback_decision(record, snapshot):
    if record.get("apply_authorized") is not False or record.get("source") != SOURCE:
        raise ValueError("unrecognized plan")
    if not record.get("identity") or not record.get("boot_epoch") or any(
            snapshot.get(k) != record[k] for k in ("identity", "boot_epoch")):
        return "refuse_identity"
    key = record["key"]
    if (key, record["candidate"]) not in CANDIDATES.values():
        raise ValueError("unrecognized knob")
    original = record["original"]
    if key == "swappiness" and (type(original) is not int or not 0 <= original <= 100):
        raise ValueError("invalid original")
    if key == "governor" and original not in ("ondemand", "performance"):
        raise ValueError("invalid original")
    current = snapshot.get(key)
    if current == original and type(current) is type(original):
        return "already_original"
    if current == record["candidate"] and type(current) is type(record["candidate"]):
        return "restore_original_requires_approval"
    return "refuse_conflict_or_unreadable"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("candidate", choices=CANDIDATES)
    p.add_argument("snapshot", type=Path)
    a = p.parse_args()
    try:
        print(json.dumps(plan(json.loads(a.snapshot.read_text()), a.candidate), indent=2))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        p.exit(1, "plan refused: " + str(exc) + "\n")


if __name__ == "__main__":
    main()
