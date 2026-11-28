#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Offline research-profile validation. Never authorizes a build or installation."""
import argparse
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
BASELINE = "0f38b4678ad21669dafe2efdd16a80b1dcb8a8ba"
MODELS = ("pw3", "pw4", "voyage", "oasis1")
FIRMWARE = {"pw3": "5.16.2.1.1", "pw4": "5.18.1.1.1",
            "voyage": "5.13.6", "oasis1": "5.16.2.1.1"}
KERNEL = {"pw3": "3.0.35", "pw4": "4.1.15", "voyage": "3.0.35", "oasis1": "3.0.35"}
PROFILE_KEYS = {"name", "priority", "status", "firmware", "kernel", "stock_release",
                "stock_version", "machine", "soc", "cpu", "ram_mib", "display_px",
                "storage_gib", "defconfig", "vm_split", "wifi", "epdc", "evidence"}
OBS_KEYS = {"model", "firmware", "kernel_release", "stock_version", "machine"}
PIN = "https://github.com/Ooonana/ooonana-kindle/blob/" + BASELINE + "/"
MAX_BYTES = 65536


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out


def reject_constant(_):
    raise ValueError("nonstandard JSON number")


def read_json(path):
    with Path(path).open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("input exceeds size limit")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=reject_constant)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def safe_text(value):
    return (type(value) is str and 0 < len(value) <= 256 and value.isascii()
            and all(32 <= ord(c) < 127 for c in value) and value == value.strip())


def positive(value):
    return type(value) is int and 0 < value <= 2**31 - 1


def keys(value, expected):
    return type(value) is dict and set(value) == expected


def validate_registry(data):
    require(keys(data, {"schema", "baseline", "models", "sources"}), "registry fields")
    require(type(data["schema"]) is int and data["schema"] == 1 and
            data["baseline"] == BASELINE, "registry version or baseline")
    require(keys(data["models"], set(MODELS)), "registry model set")
    sources = data["sources"]
    require(type(sources) is dict and bool(sources), "missing sources")
    for key, url in sources.items():
        require(safe_text(key) and safe_text(url) and url.startswith(PIN) and
                re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", url[len(PIN):])
                and not any(x in (".", "..") for x in url[len(PIN):].split("/")),
                "source not pinned to baseline")
    for priority, model in enumerate(MODELS):
        p = data["models"][model]
        require(keys(p, PROFILE_KEYS), "profile fields")
        require(safe_text(p["name"]) and type(p["priority"]) is int and
                p["priority"] == priority, "profile name or priority")
        require(p["status"] == ("initial-target" if model == "pw3" else "experimental"),
                "support promotion prohibited")
        require(p["firmware"] == FIRMWARE[model] and p["kernel"] == KERNEL[model],
                "unreviewed model/firmware/kernel tuple")
        for field in ("stock_release", "stock_version", "soc", "cpu", "defconfig",
                      "vm_split", "wifi", "epdc"):
            require(p[field] is None or safe_text(p[field]), "invalid " + field)
        require(p["machine"] is None or positive(p["machine"]), "invalid machine")
        require(positive(p["ram_mib"]), "invalid RAM")
        require(type(p["display_px"]) is list and len(p["display_px"]) == 2 and
                all(positive(v) for v in p["display_px"]), "invalid display")
        require(p["storage_gib"] is None or
                (type(p["storage_gib"]) is list and bool(p["storage_gib"]) and
                 all(positive(v) for v in p["storage_gib"]) and
                 len(set(p["storage_gib"])) == len(p["storage_gib"])), "invalid storage")
        refs = p["evidence"]
        require(type(refs) is list and bool(refs) and
                all(type(x) is str and x in sources for x in refs) and
                len(set(refs)) == len(refs), "invalid evidence references")
        if model == "pw3":
            require((p["stock_release"], p["stock_version"], p["machine"]) ==
                    ("3.0.35-lab126", "#8 PREEMPT Tue Aug 1 12:49:59 UTC 2023", 4091),
                    "PW3 identity changed")
        else:
            require(all(p[x] is None for x in ("stock_release", "stock_version", "machine")),
                    "experimental stock identity not verified")
    return data


def assess(registry, observation):
    """Return (exit code, verdict); labels are not independently attested."""
    validate_registry(registry)
    require(type(observation) is dict and set(observation) <= OBS_KEYS and
            {"model", "firmware", "kernel_release"} <= set(observation), "observation fields")
    for name in ("model", "firmware", "kernel_release", "stock_version"):
        if name in observation:
            require(safe_text(observation[name]), "invalid observation field")
    if "machine" in observation:
        require(positive(observation["machine"]), "invalid machine")
    model = observation["model"]
    if model not in MODELS:
        return 1, "unknown-model"
    p = registry["models"][model]
    if observation["firmware"] != p["firmware"]:
        return 1, "firmware-mismatch"
    release = observation["kernel_release"]
    if not re.fullmatch(re.escape(p["kernel"]) + r"(?:[-+][A-Za-z0-9._+-]+)?", release):
        return 1, "kernel-mismatch"
    if model != "pw3":
        return 2, "experimental-hold"
    if release != p["stock_release"]:
        return 1, "stock-release-mismatch"
    for name in ("stock_version", "machine"):
        if name in observation and observation[name] != p[name]:
            return 1, "stock-identity-mismatch"
    if not {"stock_version", "machine"} <= set(observation):
        return 2, "incomplete-stock-identity"
    return 0, "research-tuple-match"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("lint")
    check = sub.add_parser("check")
    check.add_argument("observation", type=Path)
    args = parser.parse_args(argv)
    try:
        registry = validate_registry(read_json(HERE / "profiles.json"))
        if args.command == "lint":
            code, verdict = 0, "registry-valid"
        else:
            code, verdict = assess(registry, read_json(args.observation))
    except (OSError, ValueError, RecursionError) as exc:
        # Never echo potentially private observation content or input paths.
        code, verdict = 1, "invalid-input-or-registry"
    print(json.dumps({"verdict": verdict, "installation_authorized": False,
                      "build_authorized": False, "identity_attested": False}, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
