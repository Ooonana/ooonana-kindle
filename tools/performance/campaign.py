#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline acceptance evaluator. No ADB, settings or device access."""
import argparse
import json
import math
import re
import statistics
from pathlib import Path

HEX = re.compile(r"[0-9a-f]{64}\Z")
TOKEN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")


def integer(v, lo=0, hi=2**63-1):
    return type(v) is int and lo <= v <= hi


def endpoint(x):
    if (x.get("schema") != 1 or x.get("source") != "api27-offline-endpoint"
            or not TOKEN.fullmatch(x.get("device_token", ""))
            or not HEX.fullmatch(x.get("build_sha256", ""))
            or x.get("device") != "pw3" or x.get("sdk") != 27
            or not integer(x.get("boot_count"), 0, 2**31-1)
            or not integer(x.get("charge_uah"), 1, 10_000_000)
            or x.get("plugged") != 0 or type(x.get("plugged")) is not int
            or x.get("status") != 3):
        raise ValueError("invalid offline endpoint or charging")
    for k in ("elapsed_before_ms", "uptime_ms", "elapsed_after_ms"):
        if not integer(x.get(k)):
            raise ValueError("invalid device clock")
    lo, up, hi = (x[k] for k in ("elapsed_before_ms", "uptime_ms", "elapsed_after_ms"))
    if not up <= lo <= hi or hi-lo > 250:
        raise ValueError("endpoint clock bracket exceeds 250 ms")


def standby(a, b, evidence):
    """Require separate physical isolation evidence; never infer it from endpoints."""
    endpoint(a)
    endpoint(b)
    if any(a[k] != b[k] for k in ("device_token", "build_sha256", "boot_count")):
        raise ValueError("device/build/boot changed")
    lower = b["elapsed_before_ms"] - a["elapsed_after_ms"]
    upper = b["elapsed_after_ms"] - a["elapsed_before_ms"]
    awake = b["uptime_ms"] - a["uptime_ms"]
    used = a["charge_uah"] - b["charge_uah"]
    if lower < 3600000 or not 0 <= awake <= lower or used <= 0:
        raise ValueError("invalid interval/discharge")
    suspended_lower = 1 - awake/lower
    if suspended_lower < .9:
        raise ValueError("insufficient suspend")
    # Operator record, not cryptographic proof. Independent continuously observed
    # physical isolation (all charging paths) is mandatory for qualified analysis.
    if (evidence.get("method") != "continuous-independent-power-isolation"
            or evidence.get("all_charge_paths_isolated") is not True
            or evidence.get("no_cable_or_wireless_power") is not True
            or evidence.get("complete_interval") is not True
            or not HEX.fullmatch(evidence.get("local_evidence_sha256", ""))
            or evidence.get("device_token") != a["device_token"]
            or evidence.get("begin_elapsed_ms") != a["elapsed_before_ms"]
            or evidence.get("end_elapsed_ms") != b["elapsed_after_ms"]):
        raise ValueError("missing interval-bound independent isolation evidence")
    return {"elapsed_s_lower": lower/1000, "elapsed_s_upper": upper/1000,
            "suspended_fraction_lower": suspended_lower, "charge_used_uah": used,
            "current_ma_lower": used*3600/upper, "current_ma_upper": used*3600/lower,
            "eight_hour_duration_met": lower >= 28800000,
            "evidence_requires_owner_review": True, "release_approved": False}


def standby_comparison(manifest):
    """Conservative discharge comparison, independently reviewed isolation required."""
    if manifest.get("schema") != 1 or not TOKEN.fullmatch(manifest.get("device_token", "")):
        raise ValueError("invalid campaign")
    conditions = manifest.get("conditions", {})
    if any(conditions.get(k) is None or conditions[k] == "" for k in
           ("radio_state", "frontlight", "thermal_band", "battery_band", "workload")):
        raise ValueError("missing matched conditions")
    builds = manifest.get("builds", {})
    if set(builds) != {"baseline", "candidate"} or any(not HEX.fullmatch(x) for x in builds.values()) or builds["baseline"] == builds["candidate"]:
        raise ValueError("distinct fingerprint pins required")
    pairs = manifest.get("pairs", [])
    if not isinstance(pairs, list) or not 3 <= len(pairs) <= 20:
        raise ValueError("need 3–20 matched interval pairs")
    lower, upper = [], []
    failures = 0
    for i, pair in enumerate(pairs):
        order = ["baseline", "candidate"] if i % 2 == 0 else ["candidate", "baseline"]
        if len(pair) != 2 or [x.get("arm") for x in pair] != order:
            raise ValueError("incorrect order")
        for trial in pair:
            if trial.get("conditions") != conditions:
                raise ValueError("unmatched interval")
            if trial.get("status") != "ok":
                if trial.get("status") not in ("invalid", "reboot", "charging", "wake_failure"):
                    raise ValueError("unknown failure")
                failures += 1
                continue
            a, b = trial["begin"], trial["end"]
            if a.get("device_token") != manifest["device_token"] or a.get("build_sha256") != builds[trial["arm"]]:
                raise ValueError("unmatched endpoint identity")
            result = standby(a, b, trial["isolation"])
            if not result["eight_hour_duration_met"]:
                failures += 1
                continue
            if trial["arm"] == "baseline":
                lower.append(result["current_ma_lower"])
            else:
                upper.append(result["current_ma_upper"])
    if failures:
        return {"failures": failures, "within_proposed_guardrails": False, "release_approved": False}
    base, cand = statistics.median(lower), statistics.median(upper)
    return {"failures": 0, "baseline_current_ma_lower_median": base,
            "candidate_current_ma_upper_median": cand,
            "conservative_change_pct": 100*(cand-base)/base,
            "within_proposed_guardrails": cand <= base*1.05,
            "evidence_requires_owner_review": True, "release_approved": False}


def launch_comparison(manifest):
    """Matched pairs, all attempted trials retained; no silent exclusion."""
    condition_fields = ("workload", "app_sha256", "data_state", "launch_state",
                        "frontlight", "radio_state", "thermal_band", "settle_ms")
    if manifest.get("schema") != 1 or not TOKEN.fullmatch(manifest.get("device_token", "")):
        raise ValueError("missing campaign identity")
    builds = manifest.get("builds", {})
    if set(builds) != {"baseline", "candidate"} or any(
            not HEX.fullmatch(x) for x in builds.values()) or builds["baseline"] == builds["candidate"]:
        raise ValueError("distinct build pins required")
    rows = manifest.get("pairs", [])
    if not isinstance(rows, list) or not 5 <= len(rows) <= 100:
        raise ValueError("need 5–100 complete pairs")
    conditions = manifest.get("conditions", {})
    if any(k not in conditions or conditions[k] is None or conditions[k] == "" for k in condition_fields):
        raise ValueError("incomplete matched conditions")
    if not HEX.fullmatch(conditions["app_sha256"]) or not integer(conditions["settle_ms"], 1):
        raise ValueError("invalid app pin or settle duration")
    values = {"baseline": [], "candidate": []}
    failures = {"baseline": 0, "candidate": 0}
    for i, pair in enumerate(rows):
        expected_order = ["baseline", "candidate"] if i % 2 == 0 else ["candidate", "baseline"]
        if not isinstance(pair, list) or len(pair) != 2 or [x.get("arm") for x in pair] != expected_order:
            raise ValueError("missing pair or wrong ABBA order")
        for trial in pair:
            arm = trial["arm"]
            if (trial.get("build_sha256") != builds[arm] or trial.get("conditions") != conditions
                    or trial.get("device_token") != manifest["device_token"]):
                raise ValueError("unmatched trial")
            if trial.get("status") not in ("ok", "timeout", "anr", "crash", "invalid"):
                raise ValueError("unknown trial status")
            if trial["status"] != "ok":
                failures[arm] += 1
            elif not integer(trial.get("total_ms"), 1, 3600000):
                raise ValueError("invalid timing")
            else:
                values[arm].append(trial["total_ms"])
    out = {"attempts_per_arm": len(rows), "failures": failures,
           "within_proposed_guardrails": False, "release_approved": False}
    if any(failures.values()):
        return out
    a, b = values["baseline"], values["candidate"]
    def percentile(xs, p):
        return sorted(xs)[math.ceil(p * len(xs))-1]
    for key, fn in (("median", statistics.median),
                    ("p90", lambda xs: percentile(xs, .90)),
                    ("p95", lambda xs: percentile(xs, .95))):
        x, y = fn(a), fn(b)
        out[key+"_baseline_ms"], out[key+"_candidate_ms"] = x, y
        out[key+"_change_pct"] = 100*(y-x)/x
    out["paired_median_change_pct"] = statistics.median(
        100*(y-x)/x for x,y in zip(a,b))
    out["within_proposed_guardrails"] = (out["median_change_pct"] <= 5
                                         and out["p90_change_pct"] <= 10
                                         and out["paired_median_change_pct"] <= 5)
    return out


def memory_budget(record):
    """PSS KiB, distinct process groups; report steady and peak separately."""
    limits = {"launcher": 25*1024, "persistent_services": 10*1024, "lightweight_reader": 100*1024}
    out = {}
    for group, cap in limits.items():
        samples = record.get(group)
        if not isinstance(samples, list) or len(samples) < 5 or any(not integer(x) for x in samples):
            out[group] = {"status": "insufficient"}
            continue
        steady = statistics.median(samples)
        out[group] = {"median_kib": steady, "peak_kib": max(samples),
                      "proposed_cap_kib": cap, "status": "within" if steady <= cap else "exceeds"}
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("standby", "standby-compare", "launch", "memory"))
    p.add_argument("files", type=Path, nargs="+")
    args = p.parse_args()
    try:
        expected = 3 if args.mode == "standby" else 1
        if len(args.files) != expected:
            raise ValueError("wrong number of input files")
        inputs = [json.loads(x.read_text()) for x in args.files]
        result = {"standby": standby, "standby-compare": standby_comparison,
                  "launch": launch_comparison, "memory": memory_budget}[args.mode](*inputs)
        print(json.dumps({"analysis": result, "exploratory_only": True,
                          "evidence_bytes_verified": False, "release_approved": False},
                         indent=2, allow_nan=False))
    except (ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
        p.exit(1, "campaign refused: " + str(exc) + "\n")


if __name__ == "__main__":
    main()
