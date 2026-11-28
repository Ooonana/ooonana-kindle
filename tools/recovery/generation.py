# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Host integration contract. No production launcher, boot or device writes."""
import hashlib
import json
import os
import re
from pathlib import Path

from recovery import DATA, SYSTEM, RESERVE, checked, digest, integer, need, sha

PHASES = ("backup", "staged", "trial", "accepted")
JOURNAL_OVERHEAD = 1 << 20
# Both generations need a separate report.bin; count one additional report.
REPORT_BYTES = 65536


def storage_plan(free_bytes, payload_bytes, backup_free_bytes, allocation_unit=4096,
                 system_bytes=SYSTEM, data_bytes=DATA):
    """No overwrite credit, no sparse savings; payload not yet staged."""
    for n in (free_bytes, backup_free_bytes):
        integer(n)
    integer(allocation_unit, 512, 1 << 20)
    def rounded(n):
        return ((integer(n, 1) + allocation_unit - 1) // allocation_unit) * allocation_unit
    clone = rounded(system_bytes) + rounded(data_bytes)
    additional = clone + rounded(payload_bytes) + rounded(REPORT_BYTES) + JOURNAL_OVERHEAD + RESERVE
    # Entry, payload, state and other backup metadata separately sized by owner.
    backup_floor = clone + rounded(payload_bytes) + JOURNAL_OVERHEAD
    return {"additional_free_required": additional, "backup_free_floor": backup_floor,
            "retained_image_bytes": 2 * clone, "short_bytes": max(0, additional - free_bytes),
            "backup_short_bytes": max(0, backup_floor - backup_free_bytes),
            "review_only": free_bytes >= additional and backup_free_bytes >= backup_floor}


def record(tx, phase):
    need(phase in PHASES, "unknown phase")
    need(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,47}", tx["id"]), "transaction id")
    for key in ("old_system", "old_data", "new_system", "initial_data", "backup_pin",
                "old_entry", "new_entry"):
        digest(tx[key])
    need(tx["old_data"] == tx["initial_data"], "clone identity")
    need(tx["data_format"] == 1 and type(tx["data_format"]) is int, "data format")
    need(isinstance(tx["incremental"], str) and 0 < len(tx["incremental"]) <= 128,
         "incremental")
    body = json.dumps({"schema": 1, "phase": phase, "transaction": tx},
                      sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(body).hexdigest().encode() + b"\n" + body + b"\n"


def publish_fixture(journal_dir, tx, phase, hook=lambda _: None):
    """Real file operations for private host fixtures only.

    Caller provides a fresh exclusive directory. No concurrency/production
    filesystem guarantee; never invoke on a mounted device.
    """
    data = record(tx, phase)
    need(journal_dir.is_dir() and not journal_dir.is_symlink(), "journal directory")
    tmp, dst = journal_dir / (phase + ".tmp"), journal_dir / phase
    need(not dst.exists() and not dst.is_symlink(), "record exists")
    def step(name, fn):
        hook("before:" + name)
        fn()
        hook("after:" + name)
    with tmp.open("xb") as f:
        step("write", lambda: f.write(data))
        step("flush", f.flush)
        step("file-sync", lambda: os.fsync(f.fileno()))
    step("rename", lambda: os.rename(tmp, dst))
    with dst.open("rb") as f:
        step("renamed-sync", lambda: os.fsync(f.fileno()))
    fd = os.open(journal_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        step("directory-sync", lambda: os.fsync(fd))
    finally:
        os.close(fd)


def inspect_journal(journal_dir, tx):
    """Exact records checked against independently held transaction identity."""
    need(journal_dir.is_dir() and not journal_dir.is_symlink(), "journal directory")
    names = {p.name for p in journal_dir.iterdir()}
    need(names <= set(PHASES), "unexpected or unfinished record")
    count = 0
    for phase in PHASES:
        p = journal_dir / phase
        if phase not in names:
            break
        expected = record(tx, phase)
        checked(p, len(expected), hashlib.sha256(expected).hexdigest())
        count += 1
    need(count == len(names), "journal phase gap")
    return count


def select(journal_dir, tx, old, new, *, backup_verified, external_floor,
           acceptance=None):
    """Read-only selector advice; no token or executable boot path.

    External floor is an independent authenticated observation of the highest
    phase already committed. An absent floor is not evidence of no trial.
    Acceptance is a separately verified fresh receipt, not the journal alone.
    """
    if backup_verified is not True or type(external_floor) is not int or not 1 <= external_floor <= 4:
        return "STOP_PRESERVE"
    try:
        count = inspect_journal(journal_dir, tx)
        need(count >= external_floor, "journal regressed")
        need(old.resolve() != new.resolve(), "generations alias")
        for folder in (old, new):
            need(folder.is_dir() and not folder.is_symlink(), "invalid generation")
        for name, expected in (("system.img", tx["old_system"]), ("data.img", tx["old_data"])):
            p = old / name
            need(p.is_file() and not p.is_symlink() and sha(p) == expected, "old image changed")
        # Candidate data may legitimately change on its first boot. Its initial
        # hash is not a permanent identity, nor permission to overwrite changes.
        if count == 1:
            return "KEEP_OLD_REVIEW"
        for name in ("system.img", "data.img"):
            p = new / name
            need(p.is_file() and not p.is_symlink(), "candidate missing")
        for name in ("system.img", "data.img"):
            need(not (old / name).samefile(new / name), "generation images alias")
        need(sha(new / "system.img") == tx["new_system"], "candidate system mismatch")
        current = sha(new / "data.img")
        if count == 2:
            need(current == tx["initial_data"], "unexpected pretrial data change")
            return "TRIAL_REVIEW_ONLY"
        if count == 4 and acceptance == {"transaction": tx["id"], "incremental": tx["incremental"],
                    "system": tx["new_system"], "data": current, "stock_reboot": True,
                    "apps_ok": True, "fresh_verified": True}:
            return "KEEP_CANDIDATE_RETAIN_OLD"
        if current != tx["initial_data"]:
            return "RECONCILE_CANDIDATE_DATA"
        return "ROLLBACK_REVIEW_ONLY"
    except (ValueError, KeyError, TypeError, OSError):
        return "STOP_PRESERVE"


def uninstall_review(owned, observed, *, backup_verified, stock_boot_verified, consent):
    """Strict allowlist inventory; never returns an executable delete command."""
    allowed = {"system.img", "data.img", "state", "report.bin"}
    if (backup_verified is not True or stock_boot_verified is not True or consent is not True or
            not isinstance(owned, dict) or not isinstance(observed, dict) or
            not {"system.img", "data.img", "state"} <= set(owned) or
            not set(owned) <= allowed or owned != observed):
        return "STOP_PRESERVE"
    try:
        for value in owned.values():
            digest(value)
    except (TypeError, ValueError):
        return "STOP_PRESERVE"
    return "UNINSTALL_REVIEW_ONLY"
