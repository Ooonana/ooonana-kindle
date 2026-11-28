# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Read-only USB-copy recovery evidence. No device writes or boot authorization."""
import argparse
import json
import sys
from pathlib import Path

from backup import NAMES, verify_backup
from recovery import (DATA, SYSTEM, RESERVE, checked, digest, integer, json_object,
                      need, read_state, sha)
from generation import JOURNAL_OVERHEAD, REPORT_BYTES

def pinned(path, expected):
    need(path.is_file() and not path.is_symlink(), "nonregular metadata")
    need(path.stat().st_size <= 1024 * 1024, "oversized metadata")
    need(sha(path) == digest(expected), "metadata pin mismatch")
    return json_object(path)


def fixed_record(path):
    need(path.is_file() and not path.is_symlink(), "nonregular source")
    n = integer(path.stat().st_size, 1)
    return {"bytes": n, "sha256": sha(path)}


def capture_snapshot(directory, transaction, role, *, system_size=SYSTEM, data_size=DATA):
    """Return manifest bytes as data; caller retains stdout independently."""
    need(directory.is_dir() and not directory.is_symlink(), "invalid source")
    need(isinstance(transaction, str) and 1 <= len(transaction) <= 48 and
         all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in transaction), "transaction")
    need(role in ("previous", "candidate"), "snapshot role")
    records = {name: fixed_record(directory / name) for name in NAMES}
    need(records["system.img"]["bytes"] == system_size and
         records["data.img"]["bytes"] == data_size, "image geometry")
    state = read_state(directory / "state")
    need(state.get("data") == "ready 1" and
         state.get("system", "").startswith("ready "), "not a ready generation")
    need(state["system"].split()[2] == records["system.img"]["sha256"], "state/system mismatch")
    # Repeat the byte read to detect changed inputs during collection; a
    # quiescent, exclusive owner-controlled source is still mandatory.
    need(records == {name: fixed_record(directory / name) for name in NAMES}, "source changed")
    return {"schema": 1, "data_format": 1, "transaction": transaction,
            "role": role, "files": records}


def verify_generation(directory, manifest, pin, entry_receipt, entry_pin,
                      launcher_receipt, launcher_pin, *, system_size=SYSTEM, data_size=DATA):
    """Bind actual schema-3 entry and schema-1/2 launcher receipts to snapshot."""
    snapshot = pinned(manifest, pin)
    verified = verify_backup(directory, manifest, pin, system_size=system_size, data_size=data_size)
    state = read_state(directory / "state")
    e, l = pinned(entry_receipt, entry_pin), pinned(launcher_receipt, launcher_pin)
    files = snapshot["files"]
    need(e["schema"] == 3 and e["entry"] == "release" and
         e["contains_device_data"] is False and l["schema"] in (1, 2) and
         l["contains_device_data"] is False, "entry/launcher schema")
    need(e["launcher"] == "launcher/Readom.sh" and l["launcher"] == "Readom.sh", "launcher name")
    need(e["system"] == {"path": "android/system.img", **files["system.img"]} and
         e["data"] == f"android/data.img:{data_size}" and
         l["data_path"] == "android/data.img" and l["data_size"] == data_size, "boot path/geometry")
    need(l["launcher_bytes"] == files["Readom.sh"]["bytes"] and
         l["launcher_sha256"] == files["Readom.sh"]["sha256"], "entry bytes")
    need(digest(e["kernel_sha256"]) == digest(l["kernel_sha256"]) and
         digest(e["public_initramfs"]["sha256"]) == digest(l["public_initramfs_sha256"]), "boot component binding")
    ir = l["installer"]
    need(ir == e["installer"] and ir["data_format"] == 1, "installer binding")
    need(ir["payload"]["name"] == "readom-system-" + ir["version"] + ".img.zst", "exact payload name")
    digest(ir["payload"]["sha256"])
    integer(ir["payload"]["bytes"], 1)
    need(state.get("system") == "ready " + ir["version"] + " " + files["system.img"]["sha256"] and
         state.get("data") == "ready 1" and state.get("boot") == digest(ir["boot_image_sha256"]), "state binding")
    need(isinstance(ir["build_incremental"], str) and 0 < len(ir["build_incremental"]) <= 128, "incremental")
    return {**verified, "boot_receipt_binding_verified": True, "embedded_binary_verified": False,
            "signature_verified": False, "transaction": snapshot["transaction"],
            "role": snapshot["role"], "snapshot_pin": pin,
            "entry_receipt_pin": entry_pin, "launcher_receipt_pin": launcher_pin,
            "system_sha256": files["system.img"]["sha256"], "data_sha256": files["data.img"]["sha256"],
            "entry_sha256": files["Readom.sh"]["sha256"], "incremental": ir["build_incremental"]}


def compare_transfer(source, backup, manifest, pin, *, system_size=SYSTEM, data_size=DATA):
    """Independent byte readback; separate paths/inodes are not physical proof."""
    result = verify_backup(source, manifest, pin, backup, system_size=system_size, data_size=data_size)
    snapshot = pinned(manifest, pin)
    return {**result, "source_and_copy_verified": True, "snapshot_pin": pin,
            "transaction": snapshot["transaction"], "role": snapshot["role"],
            "different_filesystem_observed": source.stat().st_dev != backup.stat().st_dev,
            "physical_media_independence_verified": False}


def capacity(free_bytes, offdevice_free, payload_bytes, entry_bytes, *,
             old_system_allocation_verified=False, payload_already_present=False,
             system_bytes=SYSTEM, data_bytes=DATA, allocation_unit=4096):
    """One local generation. Credit allocated old system only with verified mapping."""
    integer(free_bytes)
    integer(offdevice_free)
    integer(allocation_unit, 512, 1 << 20)
    need(allocation_unit & (allocation_unit - 1) == 0, "allocation unit")
    def rounded(n):
        return ((integer(n, 1) + allocation_unit - 1) // allocation_unit) * allocation_unit
    sys_bytes, dat_bytes = rounded(system_bytes), rounded(data_bytes)
    payload, entry = rounded(payload_bytes), rounded(entry_bytes)
    # No deletion/cleanup credit. Existing data is retained at its full size.
    required = (RESERVE + JOURNAL_OVERHEAD + rounded(REPORT_BYTES) + entry +
                (0 if payload_already_present is True else payload) +
                (0 if old_system_allocation_verified is True else sys_bytes))
    # Reserve both complete snapshots before trial; extra metadata, stock
    # backups and actual external filesystem overhead must also be assessed.
    backup_floor = 2 * (sys_bytes + dat_bytes + entry + JOURNAL_OVERHEAD) + payload
    return {"local_image_bytes": sys_bytes + dat_bytes, "additional_free_required": required,
            "offdevice_free_floor": backup_floor, "local_short_bytes": max(0, required-free_bytes),
            "offdevice_short_bytes": max(0, backup_floor-offdevice_free),
            "capacity_review_only": free_bytes >= required and offdevice_free >= backup_floor,
            "instant_rollback": False, "writes_authorized": False}


def restore_status(destination, backup, manifest, pin, *, system_size=SYSTEM, data_size=DATA):
    """Read back an interrupted manual restoration; no copying or deletion."""
    verify_backup(backup, manifest, pin, system_size=system_size, data_size=data_size)
    need(destination.is_dir() and not destination.is_symlink(), "invalid destination")
    need(destination.resolve() != backup.resolve(), "destination aliases backup")
    records = pinned(manifest, pin)["files"]
    statuses = {}
    for name in NAMES:
        p = destination / name
        if not p.exists() and not p.is_symlink():
            statuses[name] = "missing"
        elif not p.is_file() or p.is_symlink() or p.samefile(backup / name):
            statuses[name] = "unsafe"
        elif fixed_record(p) == records[name]:
            statuses[name] = "verified"
        else:
            statuses[name] = "different-or-partial"
    return {"members": statuses, "complete_readback": all(v == "verified" for v in statuses.values()),
            "boot_authorized": False, "writes_authorized": False}


def recovery_review(previous, candidate, live_data, *, previous_transfer, candidate_transfer,
                    media_confirmed, quiescent,
                    owner_consented, transaction):
    """A current candidate snapshot is required even after an interrupted trial.

    Inputs must come from verified snapshots, not a package's own assertions.
    No actual restore action is returned.
    """
    if not (media_confirmed is True and quiescent is True and owner_consented is True):
        return "STOP_PRESERVE"
    try:
        for evidence, transfer, role in ((previous, previous_transfer, "previous"),
                                          (candidate, candidate_transfer, "candidate")):
            need(evidence["transaction"] == transaction and evidence["role"] == role and
                 evidence["backup_bytes_verified"] is True and
                 evidence["boot_receipt_binding_verified"] is True, "snapshot identity")
            digest(evidence["snapshot_pin"])
            need(transfer["source_and_copy_verified"] is True and
                 transfer["snapshot_pin"] == evidence["snapshot_pin"] and
                 transfer["transaction"] == transaction and transfer["role"] == role,
                 "missing independent transfer readback")
        need(previous["snapshot_pin"] != candidate["snapshot_pin"], "snapshot alias")
        current = fixed_record(live_data)["sha256"]
        need(current == candidate["data_sha256"], "candidate backup is stale")
        if current != previous["data_sha256"]:
            return "PRESERVE_CANDIDATE_AND_RECONCILE"
        return "RESTORE_REVIEW_ONLY"
    except (KeyError, ValueError, TypeError, OSError):
        return "STOP_PRESERVE"


def capture_salvage(data, transaction, *, data_size=DATA):
    """Interrupted system state need not be ready to preserve raw data bytes."""
    need(isinstance(transaction, str) and 1 <= len(transaction) <= 48 and
         all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in transaction), "transaction")
    first = fixed_record(data)
    need(first["bytes"] == data_size and fixed_record(data) == first, "data changed/geometry")
    return {"schema": 1, "kind": "untrusted-raw-data-salvage",
            "transaction": transaction, "data": first}


def verify_salvage(source, copy, manifest, pin, *, data_size=DATA):
    m = pinned(manifest, pin)
    need(m["schema"] == 1 and m["kind"] == "untrusted-raw-data-salvage", "salvage schema")
    need(m["data"]["bytes"] == data_size, "salvage geometry")
    for p in (source, copy):
        checked(p, data_size, digest(m["data"]["sha256"]))
    need(not source.samefile(copy), "salvage aliases source")
    return {"raw_data_copy_verified": True, "data_sha256": m["data"]["sha256"],
            "transaction": m["transaction"], "snapshot_pin": pin,
            "physical_media_independence_verified": False,
            "filesystem_health_verified": False, "boot_authorized": False,
            "restore_authorized": False, "decision": "PRESERVE_AND_REVIEW_SALVAGE"}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    cap = sub.add_parser("capture")
    cap.add_argument("directory", type=Path)
    cap.add_argument("--transaction", required=True)
    cap.add_argument("--role", choices=("previous", "candidate"), required=True)
    salvage = sub.add_parser("capture-salvage")
    salvage.add_argument("source", type=Path)
    salvage.add_argument("--transaction", required=True)
    for command in ("transfer", "restore-status", "verify-salvage"):
        c = sub.add_parser(command)
        c.add_argument("source", type=Path)
        c.add_argument("backup", type=Path)
        c.add_argument("--manifest", type=Path, required=True)
        c.add_argument("--pin", required=True)
    bind = sub.add_parser("binding")
    bind.add_argument("directory", type=Path)
    for name in ("manifest", "entry-receipt", "launcher-receipt"):
        bind.add_argument("--" + name, type=Path, required=True)
    for name in ("pin", "entry-pin", "launcher-pin"):
        bind.add_argument("--" + name, required=True)
    a = p.parse_args()
    if a.command == "capture":
        result = capture_snapshot(a.directory, a.transaction, a.role)
    elif a.command == "capture-salvage":
        result = capture_salvage(a.source, a.transaction)
    elif a.command == "verify-salvage":
        result = verify_salvage(a.source, a.backup, a.manifest, a.pin)
    elif a.command == "transfer":
        result = compare_transfer(a.source, a.backup, a.manifest, a.pin)
    elif a.command == "restore-status":
        result = restore_status(a.source, a.backup, a.manifest, a.pin)
    else:
        result = verify_generation(a.directory, a.manifest, a.pin, a.entry_receipt,
                                   a.entry_pin, a.launcher_receipt, a.launcher_pin)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 2 if a.command == "restore-status" and not result["complete_readback"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, TypeError, OSError) as exc:
        sys.exit("STOP: " + str(exc))
