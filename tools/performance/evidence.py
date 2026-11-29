#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Strict offline campaign preflight; reads only owner-local evidence files."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import uuid

import campaign as c

JSON_LIMIT = 1024 * 1024
EVIDENCE_LIMIT = 16 * 1024**3
GROUPS = ("launcher", "persistent_services", "lightweight_reader")
FAILURES = ("invalid", "timeout", "anr", "crash", "reboot", "charging",
            "wake_failure", "not_started", "aborted")


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(value):
    return isinstance(value, str) and c.HEX.fullmatch(value) is not None


def trial_id(value):
    try:
        parsed = uuid.UUID(value)
        return str(parsed) == value and parsed.version == 4
    except (TypeError, ValueError, AttributeError):
        return False


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def bad_constant(value):
    raise ValueError("non-finite JSON constant")


def decode(raw):
    value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=unique_object,
                       parse_constant=bad_constant)
    need(isinstance(value, dict), "JSON object required")
    return value


def verified_file(path, expected, *, structured=False, dir_fd=None):
    """POSIX regular files only; hash actual bytes, including large evidence by chunks."""
    need(digest(expected), "invalid SHA-256")
    limit = JSON_LIMIT if structured else EVIDENCE_LIMIT
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit,
             "nonregular, empty or oversized evidence")
        h = hashlib.sha256()
        data = bytearray()
        count = 0
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            count += len(chunk)
            need(count <= limit, "evidence exceeds size limit")
            h.update(chunk)
            if structured:
                data.extend(chunk)
        after = os.fstat(stream.fileno())
        need(count == before.st_size == after.st_size
             and before.st_mtime_ns == after.st_mtime_ns
             and before.st_ctime_ns == after.st_ctime_ns
             and h.hexdigest() == expected, "evidence bytes changed or SHA-256 mismatch")
    return decode(data) if structured else None


class Store:
    def __init__(self, fd):
        self.fd = fd
        self.used = set()

    def take(self, sha, structured=False):
        need(digest(sha) and sha not in self.used, "duplicate or invalid receipt/evidence SHA-256")
        data = verified_file(sha, sha, structured=structured, dir_fd=self.fd)
        self.used.add(sha)
        return data


def verify(schedule_path, schedule_sha, ledger_path, ledger_sha, store_path):
    """Schedule pin must predate collection; ledger pin retained independently afterward."""
    schedule = verified_file(schedule_path, schedule_sha, structured=True)
    ledger = verified_file(ledger_path, ledger_sha, structured=True)
    need(schedule.get("schema") == ledger.get("schema") == 1
         and trial_id(schedule.get("campaign_id"))
         and ledger.get("campaign_id") == schedule["campaign_id"]
         and ledger.get("schedule_sha256") == schedule_sha, "campaign or schedule mismatch")
    mode = schedule.get("mode")
    need(mode in ("launch", "standby-compare", "memory"), "unsupported verified mode")
    token = schedule.get("device_token")
    need(isinstance(token, str) and c.TOKEN.fullmatch(token), "invalid device token")
    builds = schedule.get("builds", {})
    expected_arms = {"candidate"} if mode == "memory" else {"baseline", "candidate"}
    need(set(builds) == expected_arms and all(digest(x) for x in builds.values())
         and len(set(builds.values())) == len(builds), "invalid build pins")
    conditions = schedule.get("conditions")
    need(isinstance(conditions, dict) and bool(conditions), "missing conditions")
    planned = schedule.get("trials")
    entries = ledger.get("receipts")
    need(isinstance(planned, list) and isinstance(entries, list)
         and 1 <= len(planned) <= 200 and len(entries) == len(planned),
         "missing/extra planned attempts")
    ids = set()
    sample_ids = set()
    # Different clock epochs are not comparable. Within a given identity use
    # conservative closed intervals, including the endpoint capture brackets.
    intervals = {}
    samples = set()
    statuses = []
    trials = []
    memory = {group: [] for group in GROUPS}
    fd = os.open(store_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        store = Store(fd)
        for i, (plan, entry) in enumerate(zip(planned, entries)):
            tid = plan.get("trial_id")
            need(trial_id(tid) and tid not in ids and entry.get("trial_id") == tid,
                 "duplicate, invalid, missing or reordered trial ID")
            ids.add(tid)
            arm = plan.get("arm")
            need(arm in builds, "invalid planned arm")
            if mode != "memory":
                need(arm == (("baseline", "candidate", "candidate", "baseline")[i % 4]),
                     "planned ABBA order mismatch")
            else:
                need(plan.get("group") in GROUPS, "invalid memory group")
            expected_samples = plan.get("endpoint_ids")
            if mode == "standby-compare":
                need(isinstance(expected_samples, list) and len(expected_samples) == 2,
                     "preassign two endpoint IDs")
                for sid in expected_samples:
                    need(trial_id(sid) and sid not in sample_ids and sid not in ids,
                         "duplicate or invalid endpoint ID")
                    sample_ids.add(sid)
            receipt = store.take(entry.get("receipt_sha256"), structured=True)
            need(receipt.get("schema") == 1 and receipt.get("trial_id") == tid
                 and receipt.get("campaign_id") == schedule["campaign_id"]
                 and receipt.get("schedule_sha256") == schedule_sha
                 and receipt.get("arm") == arm and receipt.get("device_token") == token
                 and receipt.get("build_sha256") == builds[arm]
                 and receipt.get("conditions") == conditions,
                 "receipt does not bind planned trial")
            status = receipt.get("status")
            need(status == "ok" or status in FAILURES, "unknown attempt status")
            evidence = receipt.get("evidence")
            need(isinstance(evidence, dict), "missing evidence references")
            if mode == "memory":
                need(receipt.get("group") == plan["group"], "memory group mismatch")
            if mode == "standby-compare":
                need(receipt.get("endpoint_ids") == expected_samples, "endpoint ID mismatch")
            span = receipt.get("interval")
            if status == "ok" or span is not None:
                need(isinstance(span, dict) and isinstance(span.get("epoch"), str)
                     and 0 < len(span["epoch"]) <= 128
                     and c.integer(span.get("start_ms")) and c.integer(span.get("end_ms"))
                     and span["start_ms"] < span["end_ms"], "invalid clock interval")
                key = (token, builds[arm], span["epoch"])
                lo, hi = span["start_ms"], span["end_ms"]
                need(all(hi < a or lo > b for a, b in intervals.get(key, [])),
                     "overlapping or reused interval")
                intervals.setdefault(key, []).append((lo, hi))
            trial = {"arm": arm, "conditions": conditions, "device_token": token,
                     "build_sha256": builds[arm], "status": status}
            if status != "ok":
                # A failed or unstarted attempt still needs its own retained
                # failure record; never replace it with a later successful run.
                need(set(evidence) == {"failure"}, "missing exclusive failure record")
                failure = store.take(evidence["failure"], structured=True)
                need(failure.get("trial_id") == tid and failure.get("status") == status
                     and isinstance(failure.get("reason"), str) and failure["reason"].strip(),
                     "failure record does not bind attempt")
                trial["status"] = "invalid"  # legacy numerical evaluator accepts this
            elif mode == "standby-compare":
                need(set(evidence) == {"begin", "end", "isolation", "isolation_record"},
                     "incomplete standby evidence")
                a = store.take(evidence["begin"], structured=True)
                b = store.take(evidence["end"], structured=True)
                proof = store.take(evidence["isolation"], structured=True)
                store.take(evidence["isolation_record"])
                need(proof.get("local_evidence_sha256") == evidence["isolation_record"],
                     "isolation record SHA-256 not bound")
                c.standby(a, b, proof)
                need(a["device_token"] == token and a["build_sha256"] == builds[arm]
                     and span == {"epoch": str(a["boot_count"]),
                                  "start_ms": a["elapsed_before_ms"],
                                  "end_ms": b["elapsed_after_ms"]},
                     "endpoint/clock interval mismatch")
                for point in (a, b):
                    # Reject semantic replay even with changed whitespace or extra fields.
                    sample = (point["device_token"], point["build_sha256"], point["boot_count"],
                              point["elapsed_before_ms"], point["elapsed_after_ms"])
                    need(sample not in samples, "duplicate endpoint sample")
                    samples.add(sample)
                trial.update({"begin": a, "end": b, "isolation": proof})
            elif mode == "launch":
                need(set(evidence) == {"capture"}, "launch capture required")
                capture = store.take(evidence["capture"], structured=True)
                need(capture.get("active_test") is True and capture.get("valid_timing") is True
                     and digest(capture.get("identity"))
                     and digest(capture.get("boot_epoch")) and capture["boot_epoch"] == span["epoch"]
                     and c.integer(capture.get("total_ms"), 1, 3600000)
                     and capture["total_ms"] <= span["end_ms"] - span["start_ms"],
                     "invalid launch capture or clock binding")
                trial["total_ms"] = capture["total_ms"]
            else:
                need(set(evidence) == {"capture"}, "memory capture required")
                capture = store.take(evidence["capture"], structured=True)
                need(capture.get("group") == plan["group"]
                     and digest(capture.get("boot_epoch")) and capture["boot_epoch"] == span["epoch"]
                     and c.integer(capture.get("pss_kib")), "invalid memory capture")
                memory[plan["group"]].append(capture["pss_kib"])
            statuses.append({"trial_id": tid, "arm": arm, "status": status,
                             "receipt_sha256": entry["receipt_sha256"]})
            trials.append(trial)
        need(not ids.intersection(sample_ids), "trial ID reused as endpoint ID")
        count = len(store.used)
    finally:
        os.close(fd)
    failures = sum(x["status"] != "ok" for x in statuses)
    if mode == "memory":
        result = {"budgets": c.memory_budget(memory)}
    else:
        need(len(trials) % 2 == 0, "incomplete paired trials")
        manifest = {"schema": 1, "device_token": token, "builds": builds,
                    "conditions": conditions,
                    "pairs": [trials[i:i+2] for i in range(0, len(trials), 2)]}
        result = (c.launch_comparison if mode == "launch" else c.standby_comparison)(manifest)
    if failures:
        result["within_proposed_guardrails"] = False
        # Memory numbers can still be descriptive, not an acceptance result.
    return {"campaign_id": schedule["campaign_id"], "mode": mode,
            "schedule_sha256": schedule_sha, "ledger_sha256": ledger_sha,
            "verified_unique_files": count, "attempts": statuses,
            "failed_or_unstarted_attempts": failures, "analysis": result,
            "evidence_bytes_verified": True, "owner_review_required": True,
            "release_approved": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("schedule", type=Path)
    p.add_argument("ledger", type=Path)
    p.add_argument("store", type=Path)
    p.add_argument("--schedule-sha256", required=True)
    p.add_argument("--ledger-sha256", required=True)
    args = p.parse_args()
    try:
        result = verify(args.schedule, args.schedule_sha256, args.ledger,
                        args.ledger_sha256, args.store)
        print(json.dumps(result, indent=2, allow_nan=False, sort_keys=True))
    except (ValueError, TypeError, KeyError, AttributeError, OSError, OverflowError) as exc:
        p.exit(1, "evidence refused: " + str(exc) + "\n")


if __name__ == "__main__":
    main()
