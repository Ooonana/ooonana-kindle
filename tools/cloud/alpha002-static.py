#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Fixed-input Alpha002 build-side SOURCE, not a live authority provider.

The workflow remains hard-disabled. Only the separately reviewed root platform
adapter can authenticate an actual prospective grant and create the worker
boundary. Pure validators check consistency, never authenticate their caller.
Do not use the guarded provider's receipts or weaken its admission predicates.
"""
import base64
import datetime
import fcntl
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[2]
AUTHORITY = "tools/rom/manifests/alpha002-static-authority.json"
WORKFLOW = ".github/workflows/alpha002-static.yml"
PLATFORM = "tools/cloud/alpha002-static-platform.py"
SESSION = Path("/run/alpha002-static/session.json")
RESULT_FD = 198
CHECKPOINT_FD = 199
CHECKED = SESSION.parent/"checked"
ORIGINAL_STRUCT = {"bytes": 264, "sha256": "8043feb56828a9bc64c01d1bd4d41018d099a6ff9ec9995296b82939a8bc4118"}
ORIGINAL_TEMPLATE = {"bytes": 60896, "sha256": "ed2c9c44393c9ac7768854567e6729c5d3d46939f9460e2c1008bc9c98fb2b2c"}
SVG = "docs/ooonana/branding/alpha-002/owner-sleep.svg"
CONTRACT = "docs/ooonana/branding/alpha-002/render-contract.json"
PLAN = "tools/rom/manifests/alpha-002-composition.json"
SVG_SHA = "965af85663d8e87271c7d062e424cf4d1f1cc91e9dd415d5bfc823d6de5efb54"
ORIGINAL = "968ca8e2b358107a17757770f80cc4291809d9bda0657753b6b5c3e5de74371a"
ALPHA001 = "f84d8ad1a369e2e2478cefd4e84ad75db17cb88ccfc96fe87681c44dc8eab227"
SLEEP_BEFORE = "d705a0bb0a95936f8177b55c9e11489550266cbbfbabd8252e9e9b0411ce8627"
ALPHA_MANIFEST = "tools/rom/manifests/alpha-001.json"
ALPHA_ANCESTOR = "e8573e1ca8bccb236f24366de7a63e08be32ce04"
FIXED_SOURCE_BLOBS = {
    SVG: "02eec31cb92851ca83b09f8af6887c3199d222f7",
    CONTRACT: "5601a88b26c2b185563b4f6332a2fe0a741da325",
    PLAN: "784a8b8f9eacbca76fe052330f2e90c351b74821",
    ALPHA_MANIFEST: "a4a78f8d9ba48a8cb29b0f65dfdb80548348610d",
}
BOOT = "1cdfe692c99f8ce09b21668a71f2d97e9d70404829015b5e8710494b3775afbb"
TARGET = "/usr/share/pw3/sleep-en.pgm"
INCREMENTAL = "ooonana.alpha.000100.00002"
RAW = 536870912
PGM = 1552273
MIB = 1 << 20
PACKAGE_CAP = 220 * MIB
CAPS = {"preview": 360, "control": 720, "alpha-002": 1080}
CORE = {"preview": 120, "control": 420, "alpha-002": 720}
CLEANUP = {"preview": 120, "control": 120, "alpha-002": 180}
OUTPUTS = {"asset_sha256", "preview_sha256", "pixel_sha256", "normalized_svg_sha256"}
FONT_PATHS = {name: "/fonts/" + name for name in ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf")}
RENDER_ROLES = {"python", "git", "rsvg-convert", "convert", "fc-match", "observer",
                "fontconfig", "magick_policy", *FONT_PATHS}
REFERENCE_DIR = Path("/mnt/build-share/reference")
TOOLCHAINS = Path("/mnt/build-share/toolchains")
BUILD_ROLES = {
    "readelf": "/usr/bin/arm-linux-gnueabi-readelf",
    "qemu": "/usr/bin/qemu-arm-static",
    "compiler": "/home/builder/toolchains/musl-arm/bin/musl-gcc",
    "ca": str(TOOLCHAINS / "cacert.pem"),
    "zstd_archive": str(TOOLCHAINS / "zstd-1.5.6.tar.gz"),
    "musl_archive": str(TOOLCHAINS / "musl-1.2.5.tar.gz"),
    "reference_launcher": str(REFERENCE_DIR / "Readom.sh"),
    "reference_packed": str(REFERENCE_DIR / "readom-system-v0.1.0.img.zst"),
}
FIXED_INPUTS = {
    "ca": (None, "a41b5d356aea97a529fe27e0f7316d2f9d946d75927476cf9cf1b90637d00505"),
    "zstd_archive": (None, "8c29e06cf42aacc1eafc4077ae2ec6c6fcb96a626157e0593d5e82a34fd403c1"),
    "musl_archive": (None, "a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4"),
    "reference_launcher": (7828380, "20a7f7e86860ccdb35d05cadf9d7e15e8c3204e952bebff94c828e28401c8ac1"),
    "reference_packed": (190831781, "497fc91910211839f83d1bff711ad05325fb6ad2778bcdd973feba58f054fc1f"),
}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def shape(value, fields):
    need(type(value) is dict and set(value) == set(fields), "exact static record fields")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def hexpin(value, length=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{%d}" % length, value) is not None


def integer(value, low=1, high=(1 << 63)-1):
    return type(value) is int and low <= value <= high


def canonical(value):
    # Independent bootstrap parser, before loading project modules.
    def walk(item, depth=0):
        need(depth <= 64, "static JSON depth")
        if type(item) is dict:
            need(all(type(k) is str for k in item), "static JSON keys")
            for v in item.values():
                walk(v, depth+1)
        elif type(item) is list:
            for v in item:
                walk(v, depth+1)
        else:
            need(type(item) in (str, int, bool, type(None)), "static JSON type")
    walk(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def json_value(raw):
    need(type(raw) is bytes and 0 < len(raw) <= 8*MIB, "static JSON bound")
    def pairs(items):
        value = {}
        for k, v in items:
            need(k not in value, "duplicate static JSON key")
            value[k] = v
        return value
    def reject(_):
        raise ValueError("unsupported static JSON number")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                       parse_float=reject, parse_constant=reject)
    canonical(value)
    return value


def parse(raw):
    value = json_value(raw)
    need(raw == canonical(value) + b"\n", "canonical static JSON document")
    return value


def digest(value):
    return sha(canonical(value))


def exact_member(items, value):
    need(sum(canonical(item) == canonical(value) for item in items) == 1,
         "exact independently reviewed static record missing or duplicated")


def authority_document(raw):
    value = parse(raw)
    shape(value, ("schema", "kind", "locks", "posttrial", "integration"))
    need(type(value["schema"]) is int and value["schema"] == 1 and
         value["kind"] == "alpha002-static-authority" and
         all(type(value[k]) is list and len(value[k]) <= 16
             for k in ("locks", "posttrial", "integration")), "static authority document")
    return value


def literal_path(path, absolute=False):
    need(type(path) is str and len(path) <= 512 and
         path.startswith("/") == absolute and
         re.fullmatch(r"[A-Za-z0-9_.+@/-]+", path) is not None,
         "static literal path")
    parts = path[1:].split("/") if absolute else path.split("/")
    need(0 < len(parts) <= 64 and all(p not in ("", ".", "..") and
         p.lower() != ".git" and len(p) <= 255 for p in parts), "static path components")
    return path


def inventory(files, source=False):
    need(type(files) is dict and 0 < len(files) <= (2048 if source else 16384),
         "static inventory count")
    total = 0
    for path, record in files.items():
        literal_path(path, not source)
        shape(record, ("bytes", "sha256", "mode", "blob") if source else
              ("bytes", "sha256", "mode"))
        need(integer(record["bytes"], 0 if source else 1, 8*MIB if source else PACKAGE_CAP) and
             hexpin(record["sha256"]) and type(record["mode"]) is int and
             record["mode"] in (0o644, 0o755, 0o444, 0o555), "static file pin")
        if source:
            need(record["mode"] in (0o644, 0o755) and hexpin(record["blob"], 40),
                 "static source blob")
        total += record["bytes"]
    need(total <= (64*MIB if source else 4 << 30), "static inventory byte bound")


def lock_shape(lock):
    shape(lock, ("schema", "kind", "source_commit", "source_files", "render_files",
                 "package_files", "render_roles", "package_roles", "plan_sha256",
                 "provisioning_sha256", "isolation_sha256", "bounds"))
    need(type(lock["schema"]) is int and lock["schema"] == 1 and
         lock["kind"] == "alpha002-static-lock" and hexpin(lock["source_commit"], 40) and
         all(hexpin(lock[k]) for k in ("plan_sha256", "provisioning_sha256", "isolation_sha256")),
         "static lock")
    files = lock["source_files"]
    inventory(files, True)
    need(AUTHORITY not in files and {WORKFLOW, PLATFORM, SVG, CONTRACT, PLAN, ALPHA_MANIFEST,
         "tools/cloud/alpha002-static.py", "tools/rom/alpha002_pango_observer.c",
         "source-lock.json"} <= set(files), "static source closure inventory")
    need(all(files[p]["blob"] == v for p, v in FIXED_SOURCE_BLOBS.items()) and
         files[SVG]["bytes"] == 1191 and files[SVG]["sha256"] == SVG_SHA, "frozen source/plan blob pins")
    inventory(lock["render_files"])
    inventory(lock["package_files"])
    need(all(lock["render_files"][p] == lock["package_files"][p]
             for p in set(lock["render_files"]) & set(lock["package_files"])),
         "conflicting host pins")
    shape(lock["render_roles"], RENDER_ROLES)
    shape(lock["package_roles"], BUILD_ROLES)
    for group in ("render", "package"):
        roles = lock[group+"_roles"]
        for path in roles.values():
            literal_path(path, True)
            need(path in lock[group+"_files"], "static role pin")
        need(len(set(roles.values())) == len(roles), "static role alias")
    need(all(lock["render_roles"][n] == p for n, p in FONT_PATHS.items()) and
         lock["package_roles"] == BUILD_ROLES, "fixed legacy paths")
    for role, (size, pin) in FIXED_INPUTS.items():
        record = lock["package_files"][BUILD_ROLES[role]]
        need(record["sha256"] == pin and (size is None or record["bytes"] == size),
             "fixed reference/tool archive pin")
    shape(lock["bounds"], CAPS)
    for stage, bound in lock["bounds"].items():
        shape(bound, ("seconds", "scratch_bytes", "entries", "memory_bytes",
                      "pids", "network_bytes", "cpu_millis"))
        need(type(bound["seconds"]) is int and bound["seconds"] == CAPS[stage] and
             type(bound["scratch_bytes"]) is int and
             bound["scratch_bytes"] == (64*MIB if stage == "preview" else 6 << 30) and
             all(integer(bound[k]) for k in ("entries", "memory_bytes", "pids",
                                             "network_bytes", "cpu_millis")),
             "whole-job bounds")
        if stage != "preview":
            need(bound["network_bytes"] >= 198660161, "reference pair aggregate bound")
    return lock


def scope_shape(scope, stage=None):
    shape(scope, ("repository_id", "actor_id", "triggering_actor_id", "event", "ref",
                  "run_id", "job_id", "attempt", "workflow_id", "workflow_blob",
                  "checkout", "stage"))
    need(all(integer(scope[k]) for k in ("repository_id", "actor_id", "triggering_actor_id",
                                         "run_id", "job_id", "attempt", "workflow_id")) and
         scope["repository_id"] == 1473245948 and
         scope["actor_id"] == scope["triggering_actor_id"] == 155229451 and
         scope["attempt"] == 1 and scope["event"] == "workflow_dispatch" and
         scope["ref"] == "refs/heads/main" and type(scope["stage"]) is str and
         scope["stage"] in CAPS and (stage is None or scope["stage"] == stage) and
         hexpin(scope["checkout"], 40) and hexpin(scope["workflow_blob"], 40), "static stage identity")


def output_shape(value):
    shape(value, OUTPUTS | {"preview_bytes"})
    need(all(hexpin(value[k]) for k in OUTPUTS) and integer(value["preview_bytes"], 1, 2*MIB)
         and value["asset_sha256"] != SLEEP_BEFORE, "actual static artwork identities")


def package_shape(value, stage):
    shape(value, ("raw_sha256", "packed_sha256", "launcher_sha256", "zip_sha256", "zip_bytes",
                  "qemu_checks", "incremental", "installer_bound", "hardware_verified",
                  "production_authorized"))
    need(all(hexpin(value[k]) for k in ("raw_sha256", "packed_sha256", "launcher_sha256", "zip_sha256"))
         and integer(value["zip_bytes"], 1, PACKAGE_CAP) and integer(value["qemu_checks"], 15, 15)
         and value["installer_bound"] is True and value["hardware_verified"] is False and
         value["production_authorized"] is False, "verified reference package evidence")
    if stage == "control":
        need(value["raw_sha256"] == ORIGINAL and value["packed_sha256"] == FIXED_INPUTS["reference_packed"][1] and
             value["incremental"] == "eng.builde.20261104.042050", "unchanged control identity")
    else:
        need(value["raw_sha256"] not in (ORIGINAL, ALPHA001) and value["incremental"] == INCREMENTAL,
             "distinct Alpha002 identity")


def terminal_shape(value, stage, lock):
    # Only an independent terminal reviewer can supply the accepted record.
    # A locally produced worker result is never a terminal acceptance.
    shape(value, ("schema", "kind", "scope", "source_commit", "lock_sha256",
                  "plan_sha256", "grant_sha256", "run_sha256", "jobs_sha256",
                  "log_sha256", "artifacts_sha256", "cleanup_sha256", "worker_sha256",
                  "status", "conclusion", "retained_artifacts", "outputs", "package"))
    scope_shape(value["scope"], stage)
    need(type(value["schema"]) is int and value["schema"] == 1 and
         value["kind"] == "alpha002-static-terminal-acceptance" and
         value["status"] == "completed" and value["conclusion"] == "success" and
         integer(value["retained_artifacts"], 0, 0) and
         value["source_commit"] == lock["source_commit"] and value["lock_sha256"] == digest(lock) and
         value["plan_sha256"] == lock["plan_sha256"] and
         value["scope"]["workflow_blob"] == lock["source_files"][WORKFLOW]["blob"] and
         all(hexpin(value[k]) for k in ("grant_sha256", "run_sha256", "jobs_sha256", "log_sha256",
                                       "artifacts_sha256", "cleanup_sha256", "worker_sha256")),
         "independent terminal acceptance consistency")
    output_shape(value["outputs"])
    if stage == "preview":
        need(value["package"] is None, "preview has no package")
    else:
        package_shape(value["package"], stage)
    return value


def validate_stage(authority, grant, observed, lock, prior, now):
    """Consistency only, AFTER external authentication of exact bytes and issuer.

    A run/job grant and same-checkout control acceptance are external to the
    committed document: committing them into their own checkout is circular.
    """
    lock_shape(lock)
    exact_member(authority["locks"], lock)
    shape(grant, ("schema", "kind", "scope", "authority_sha256", "lock_sha256", "plan_sha256",
                  "source_commit", "issued", "expires", "owner_approval_sha256", "hq_approval_sha256",
                  "rights_sha256", "free_quota_confirmed", "preview_disclosure", "retention",
                  "prior_preview_sha256", "prior_control_sha256"))
    scope_shape(grant["scope"])
    scope_shape(observed)
    stage = observed["stage"]
    need(type(grant["schema"]) is int and grant["schema"] == 1 and grant["kind"] == "alpha002-static-stage-grant" and
         canonical(grant["scope"]) == canonical(observed) and
         grant["authority_sha256"] == digest(authority) and grant["lock_sha256"] == digest(lock) and
         grant["plan_sha256"] == lock["plan_sha256"] and grant["source_commit"] == lock["source_commit"] and
         observed["checkout"] != lock["source_commit"] and
         observed["workflow_blob"] == lock["source_files"][WORKFLOW]["blob"] and
         integer(now) and integer(grant["issued"]) and integer(grant["expires"]) and
         grant["issued"] <= now < grant["expires"] <= grant["issued"]+CAPS[stage] and
         all(hexpin(grant[k]) for k in ("owner_approval_sha256", "hq_approval_sha256", "rights_sha256")) and
         grant["free_quota_confirmed"] is True and grant["retention"] is False and
         grant["preview_disclosure"] is (stage == "preview"), "static grant scope/expiry/rights/quota")
    shape(prior, ("preview", "control"))
    if stage == "preview":
        need(prior["preview"] is prior["control"] is grant["prior_preview_sha256"] is
             grant["prior_control_sha256"] is None, "preview cannot admit image work")
        return None
    preview = terminal_shape(prior["preview"], "preview", lock)
    need(grant["prior_preview_sha256"] == digest(preview) and
         preview["scope"]["checkout"] != observed["checkout"] and
         preview["scope"]["checkout"] != lock["source_commit"] and
         preview["scope"]["run_id"] != observed["run_id"] and
         preview["scope"]["job_id"] != observed["job_id"] and
         preview["scope"]["workflow_id"] == observed["workflow_id"], "prior preview identity")
    outputs = preview["outputs"]
    # Distinct static review and integration roles, no legacy manifest writes.
    reviewed = {"kind": "alpha002-static-posttrial", "preview_sha256": digest(preview),
                "source_commit": lock["source_commit"], "outputs": outputs,
                "owner_approval_sha256": grant["owner_approval_sha256"], "rights_sha256": grant["rights_sha256"]}
    integrated = {"kind": "alpha002-static-integration", "preview_sha256": digest(preview),
                  "source_commit": lock["source_commit"], "outputs": outputs, "target": TARGET,
                  "before_sha256": SLEEP_BEFORE, "incremental_before": "ooonana.alpha.000100.00001",
                  "incremental_after": INCREMENTAL, "hq_approval_sha256": grant["hq_approval_sha256"]}
    exact_member(authority["posttrial"], reviewed)
    exact_member(authority["integration"], integrated)
    if stage == "control":
        need(prior["control"] is None and grant["prior_control_sha256"] is None,
             "control cannot reuse earlier control")
    else:
        control = terminal_shape(prior["control"], "control", lock)
        need(grant["prior_control_sha256"] == digest(control) and
             control["scope"]["checkout"] == observed["checkout"] and
             control["scope"]["workflow_id"] == observed["workflow_id"] and
             len({control["scope"]["run_id"], preview["scope"]["run_id"], observed["run_id"]}) == 3 and
             len({control["scope"]["job_id"], preview["scope"]["job_id"], observed["job_id"]}) == 3 and
             canonical(control["outputs"]) == canonical(outputs), "same-checkout accepted control")
    return outputs


def terminal_evidence(mods, acceptance, lock, run, jobs, artifacts, log, files=None):
    """Validate independently retrieved actual terminal evidence.

    The platform terminal_record entrypoint authenticates the actual API,
    grant and independent supervisor evidence before calling this pure
    consistency validator. This function is not a self-approval path.
    """
    stage = acceptance["scope"]["stage"]
    terminal_shape(acceptance, stage, lock)
    scope = acceptance["scope"]
    need(type(log) is bytes and 0 < len(log) <= 8*MIB and sha(log) == acceptance["log_sha256"] and
         digest(run) == acceptance["run_sha256"] and digest(jobs) == acceptance["jobs_sha256"] and
         digest(artifacts) == acceptance["artifacts_sha256"], "actual static terminal bytes")
    need(all(integer(run[k]) for k in ("id", "workflow_id", "run_attempt")) and
         run["id"] == scope["run_id"] and run["workflow_id"] == scope["workflow_id"] and
         run["run_attempt"] == 1 and run["event"] == "workflow_dispatch" and run["head_branch"] == "main" and
         run["head_sha"] == scope["checkout"] and run["path"] in (WORKFLOW, WORKFLOW+"@main") and
         all(type(run[k]["id"]) is int and run[k]["id"] == 1473245948 for k in ("repository", "head_repository")) and
         all(type(run[k]["id"]) is int and run[k]["id"] == 155229451 for k in ("actor", "triggering_actor")) and
         run["status"] == "completed" and run["conclusion"] == "success", "actual static terminal run")
    need(integer(jobs["total_count"], 1, 1) and type(jobs["jobs"]) is list and len(jobs["jobs"]) == 1,
         "actual static terminal job count")
    job = jobs["jobs"][0]
    need(all(integer(job[k]) for k in ("id", "run_id", "run_attempt")) and
         job["id"] == scope["job_id"] and job["run_id"] == scope["run_id"] and job["run_attempt"] == 1 and
         job["head_sha"] == scope["checkout"] and job["name"] == "Static Alpha002 "+stage and
         job["status"] == "completed" and job["conclusion"] == "success", "actual static terminal job")
    steps = job["steps"]
    need(type(steps) is list and 0 < len(steps) <= 32 and
         all(integer(step["number"]) and step["status"] == "completed" and
             step["conclusion"] == "success" for step in steps) and
         len({step["number"] for step in steps}) == len(steps), "actual static terminal steps")
    required = ["Confirm exact reviewed checkout", "Run static stage"]
    need(all(sum(step["name"] == name for step in steps) == 1 for name in required) and
         next(step["number"] for step in steps if step["name"] == required[0]) <
         next(step["number"] for step in steps if step["name"] == required[1]), "static mandatory terminal steps")
    need(canonical(artifacts) == canonical({"total_count": 0, "artifacts": []}), "zero static artifacts")
    boundary = mods["alpha002_boundary"]
    records = {}
    common = {"ALPHA002_STATIC_WORKER_EVIDENCE", "ALPHA002_STATIC_RENDER_FACES", "ALPHA002_STATIC_CLEANUP"}
    preview = {"ALPHA002_PREVIEW_BYTES", "ALPHA002_PREVIEW_CLEANUP"}
    package = {"ALPHA002_STATIC_PACKAGE_EVIDENCE", "ALPHA002_STATIC_ARCHIVE_EVIDENCE"}
    allowed = common | (preview if stage == "preview" else package)
    for i, line in enumerate(log.decode("utf-8").splitlines()):
        line = re.sub(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z ", "", line)
        name, separator, body = line.partition(" ")
        if name.startswith(("ALPHA002_STATIC_", "ALPHA002_PREVIEW_")):
            need(name in allowed, "cross-stage or unknown static terminal record")
            need(separator and body, "malformed static terminal record")
            records.setdefault(name, []).append((i, body))
    def marker(name):
        rows = records.get(name, [])
        need(len(rows) == 1 and re.fullmatch(r"\{.*\}", rows[0][1]),
             "absent/duplicate static terminal marker")
        return boundary.strict_json(rows[0][1].encode())
    def position(name):
        need(len(records.get(name, [])) == 1, "absent/duplicate static terminal marker")
        return records[name][0][0]
    worker = marker("ALPHA002_STATIC_WORKER_EVIDENCE")
    shape(worker, ("schema", "kind", "scope", "outputs", "package", "evidence_sha256", "faces_sha256"))
    need(type(worker["schema"]) is int and worker["schema"] == 1 and
         worker["kind"] == "alpha002-static-worker-evidence" and
         canonical(worker["scope"]) == canonical(scope) and
         canonical(worker["outputs"]) == canonical(acceptance["outputs"]) and
         canonical(worker["package"]) == canonical(acceptance["package"]) and
         digest(worker) == acceptance["worker_sha256"], "actual static worker evidence")
    faces = marker("ALPHA002_STATIC_RENDER_FACES")
    need(digest(faces) == worker["faces_sha256"], "actual face evidence binding")
    verify_face_reports(mods["alpha002_observation"], faces)
    cleanup = marker("ALPHA002_STATIC_CLEANUP")
    need(canonical(cleanup) == canonical({"worker_sha256": acceptance["worker_sha256"],
         "scratch_removed": True, "children_reaped": True, "mounts_removed": True,
         "retained_artifacts": 0, "production_authorized": False}) and
         digest(cleanup) == acceptance["cleanup_sha256"], "independently observed static cleanup")
    if stage == "preview":
        need(files is not None and worker["evidence_sha256"] is None, "actual preview output inventory")
        boundary.preview_transport(log, artifacts, files)
        need(all(at < position("ALPHA002_PREVIEW_CLEANUP")
                 for at, _ in records.get("ALPHA002_PREVIEW_BYTES", [])),
             "preview transport precedes preview cleanup")
        need(position("ALPHA002_PREVIEW_CLEANUP") < position("ALPHA002_STATIC_CLEANUP"),
             "preview cleanup precedes static cleanup")
        art = mods["alpha002_artwork"]
        source = mods["alpha002_inputs"].read(ROOT/SVG, 1191, SVG_SHA)
        ids = output_ids(art, source, files["sleep-en.pgm"], files["sleep-preview.png"], files["sleep-normalized.svg"])
        need(canonical(ids) == canonical(acceptance["outputs"]), "actual accepted preview bytes")
    else:
        need(files is None and hexpin(worker["evidence_sha256"]), "package terminal scope")
        evidence = marker("ALPHA002_STATIC_PACKAGE_EVIDENCE")
        archive = marker("ALPHA002_STATIC_ARCHIVE_EVIDENCE")
        need(digest({"evidence": evidence, "archive": archive}) == worker["evidence_sha256"],
             "actual static package evidence digest")
        verify_package_evidence(mods, evidence, acceptance["package"], stage, scope["checkout"],
                                lock["plan_sha256"], acceptance["outputs"],
                                {p: lock["source_files"][p]["sha256"]
                                 for p in mods["alpha002_observation"].UNPACK_SOURCES})
        verify_archive_evidence(evidence, archive, acceptance["package"])
    # The final static cleanup record closes the entire allowlisted evidence
    # sequence. The outer adapter must actually clean up BEFORE disclosure.
    need(all(at < position("ALPHA002_STATIC_CLEANUP") for name, rows in records.items()
             if name != "ALPHA002_STATIC_CLEANUP" for at, _ in rows),
         "terminal cleanup follows worker evidence")
    return acceptance

def verify_face_reports(observation, reports):
    shape(reports, ("passes",))
    passes = reports["passes"]
    need(type(passes) is list and len(passes) == 2 and canonical(passes[0]) == canonical(passes[1]),
         "repeat actual face evidence")
    for entry in passes:
        shape(entry, ("sha256", "raw_base64", "runs"))
        encoded = entry["raw_base64"]
        need(type(encoded) is str and 0 < len(encoded) <= 87384, "face evidence bound")
        raw = base64.b64decode(encoded, validate=True)
        need(base64.b64encode(raw).decode() == encoded and sha(raw) == entry["sha256"] and
             canonical(observation.face_runs(raw, FONT_PATHS)) == canonical(entry["runs"]),
             "actual face evidence bytes")
    return reports


def decoded_evidence(value, limit):
    need(type(value) is str and 0 < len(value) <= 4*((limit+2)//3), "terminal evidence encoding bound")
    data = base64.b64decode(value, validate=True)
    need(0 < len(data) <= limit and base64.b64encode(data).decode() == value, "terminal evidence encoding")
    return data


def image_id(value, maximum):
    shape(value, ("bytes", "sha256"))
    need(integer(value["bytes"], 1, maximum) and hexpin(value["sha256"]), "terminal byte identity")
    return value


def verify_package_evidence(mods, evidence, summary, stage, checkout, plan_sha, outputs, sources):
    """Shared worker/terminal consistency checks, not independent binary reinspection."""
    package_shape(summary, stage)
    output_shape(outputs)
    shape(evidence, ("schema", "kind", "stage", "checkout", "image", "raw_sha256", "manifest",
                     "reference_bindings", "kernel_modules", "launcher_receipt", "compiled_release_identity",
                     "compiled_release_fields", "unpacker", "unpack_receipt", "qemu", "qemu_payloads",
                     "qemu_post_payloads", "qemu_post_unpacker", "qemu_log_base64", "manifest_base64",
                     "preinit_base64", "artwork", "commands", "aosp_compiled", "kernel_compiled",
                     "hardware_verified", "production_authorized", "installable"))
    commands = evidence["commands"]
    shape(commands, ("kind", "records"))
    need(commands["kind"] == "bounded-direct-diagnostic-only" and type(commands["records"]) is list and
         len(commands["records"]) <= 1024 and len(canonical(commands)) <= MIB,
         "bounded diagnostic command inventory")
    for row in commands["records"]:
        shape(row, ("argv", "exit", "stdout_sha256"))
        need(type(row["argv"]) is list and 0 < len(row["argv"]) <= 128 and
             all(type(arg) is str and len(arg.encode()) <= 4096 for arg in row["argv"]) and
             type(row["exit"]) is int and row["exit"] == 0 and hexpin(row["stdout_sha256"]),
             "bounded diagnostic command record")
    # This list does not establish a complete executed command history.
    # Actual independent execution observations are required by the external
    # platform terminal verifier, not inferred from worker diagnostics.
    raw_sha = summary["raw_sha256"]
    need(type(evidence["schema"]) is int and evidence["schema"] == 1 and
         evidence["kind"] == "alpha002-static-reference-worker-package" and stage in ("control", "alpha-002") and
         evidence["stage"] == stage and evidence["checkout"] == checkout and evidence["raw_sha256"] == raw_sha and
         all(evidence[k] is False for k in ("aosp_compiled", "kernel_compiled", "hardware_verified",
                                          "production_authorized", "installable")) and
         canonical(evidence["artwork"]) == canonical(outputs), "static package stage/artwork/flags")
    if stage == "control":
        need(evidence["image"] is None, "control must not edit image")
    else:
        expected_image = {"schema": 1, "kind": "alpha002-composed-image", "base_raw_sha256": ORIGINAL,
                          "alpha001_raw_sha256": ALPHA001, "raw_sha256": raw_sha, "raw_bytes": RAW,
                          "incremental": INCREMENTAL, "sleep_sha256": outputs["asset_sha256"],
                          "whole_image_diff_verified": True, "filesystem_metadata_unchanged": True,
                          "apk_bytes_unchanged": True, "installer_bound": False, "installable": False,
                          "hardware_verified": False}
        need(canonical(evidence["image"]) == canonical(expected_image), "terminal Alpha002 composition identity")
    need(hexpin(checkout, 40) and hexpin(plan_sha), "terminal package checkout/plan")
    version = "phase4-"+checkout[:12]+("-control" if stage == "control" else "-a002-"+plan_sha[:8])
    manifest = evidence["manifest"]
    shape(manifest, ("schema", "version", "built_utc", "built", "data_format", "boot_image_sha256", "files"))
    need(type(manifest["schema"]) is int and manifest["schema"] == 4 and
         type(manifest["data_format"]) is int and manifest["data_format"] == 1 and
         manifest["boot_image_sha256"] == BOOT and manifest["version"] == version and
         integer(manifest["built"], 1, 253402300799) and type(manifest["built_utc"]) is str and
         manifest["built_utc"] == datetime.datetime.fromtimestamp(
             manifest["built"], datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "terminal schema4 manifest identity")
    manifest_bytes = decoded_evidence(evidence["manifest_base64"], MIB)
    need(canonical(json_value(manifest_bytes)) == canonical(manifest), "terminal manifest bytes")
    shape(manifest["files"], ("system", "data"))
    system, data = manifest["files"]["system"], manifest["files"]["data"]
    payloads = {}
    for role, entry in manifest["files"].items():
        shape(entry, ("name", "bytes", "sha256", "unpacked_bytes", "unpacked_sha256", "format"))
        need(entry["name"] == "readom-"+role+"-"+version+".img.zst" and entry["format"] == "zstd" and
             integer(entry["unpacked_bytes"]) and hexpin(entry["unpacked_sha256"]), "terminal payload entry")
        payloads[entry["name"]] = image_id({k: entry[k] for k in ("bytes", "sha256")}, PACKAGE_CAP)
    need(system["unpacked_bytes"] == RAW and system["unpacked_sha256"] == raw_sha and
         system["sha256"] == summary["packed_sha256"] and
         (stage != "control" or system["bytes"] == FIXED_INPUTS["reference_packed"][0]),
         "terminal system packed/raw binding")
    need(data["unpacked_bytes"] == 1879048192 and data["bytes"] == ORIGINAL_TEMPLATE["bytes"] and
         data["sha256"] == ORIGINAL_TEMPLATE["sha256"] and
         data["unpacked_sha256"] == "414954ac6c405972fb6f6549cbeac94f596ad3785e2b62a26d3f47e1bbef065e",
         "terminal original data binding")
    packed_id, template_id = payloads[system["name"]], payloads[data["name"]]
    raw_id = {"bytes": RAW, "sha256": raw_sha}
    data_id = {"bytes": data["unpacked_bytes"], "sha256": data["unpacked_sha256"]}
    need(canonical(evidence["qemu_payloads"]) == canonical(payloads) ==
         canonical(evidence["qemu_post_payloads"]), "terminal QEMU payload inventory")
    unpacker = image_id(evidence["unpacker"], 16*MIB)
    unpack = evidence["unpack_receipt"]
    shape(unpack, ("schema", "binary", "bytes", "sha256", "zstd_version", "zstd_archive_sha256", "sources_sha256"))
    need(type(unpack["schema"]) is int and unpack["schema"] == 1 and unpack["binary"] == "pw3-unpack" and
         canonical({k: unpack[k] for k in unpacker}) == canonical(unpacker) ==
         canonical(evidence["qemu_post_unpacker"]) and unpack["zstd_version"] == "1.5.6" and
         unpack["zstd_archive_sha256"] == FIXED_INPUTS["zstd_archive"][1],
         "terminal unpacker identity")
    mods["alpha002_observation"].unpack_sources(unpack["sources_sha256"], sources)
    qemu = mods["alpha002_delivery"].qemu_log(decoded_evidence(evidence["qemu_log_base64"], MIB), manifest)
    need(canonical(qemu) == canonical(evidence["qemu"]) and qemu["checks"] == summary["qemu_checks"],
         "actual complete QEMU transcript")
    b = mods["reference"].b
    reference = evidence["reference_bindings"]
    shape(reference, ("schema", "kind", "upstream_launcher_sha256", "upstream_helper_sha256",
                      "kernel_release", "module_profile", "release_fields", "release_identity", "cmdline",
                      "contains_device_data", "independently_compiled", "files"))
    need(type(reference["schema"]) is int and reference["schema"] == 1 and
         reference["kind"] == "verified-upstream-boot-inputs" and
         reference["upstream_launcher_sha256"] == FIXED_INPUTS["reference_launcher"][1] and
         reference["upstream_helper_sha256"] == b.HELPER_SHA and type(reference["module_profile"]) is int and
         reference["module_profile"] == 1 and reference["contains_device_data"] is False and
         reference["independently_compiled"] is False, "terminal original reference provenance")
    original = reference["release_fields"]
    expected = {"packed": packed_id, "system": raw_id, "template": template_id, "data": data_id,
                "boot_image_sha256": BOOT, "built": manifest["built"]}
    need(canonical(evidence["compiled_release_fields"]) == canonical(expected),
         "terminal compiled release fields")
    need(canonical(original) == canonical(dict(expected, packed={"bytes": FIXED_INPUTS["reference_packed"][0],
         "sha256": FIXED_INPUTS["reference_packed"][1]}, system={"bytes": RAW, "sha256": ORIGINAL},
         built=original["built"])) and integer(original["built"]), "terminal original release binding")
    prior = reference["release_identity"]
    shape(prior, ("version", "payload_name", "incremental", "urls", "template_sha256", "ca_sha256"))
    # Original version, origins and CA are independently extracted by the
    # trusted supervisor from the pinned original ELF, not guessed here.
    need(type(prior["version"]) is str and 0 < len(prior["version"]) <= 1024 and
         all(32 <= ord(c) <= 126 for c in prior["version"]) and
         type(prior["urls"]) is list and 1 <= len(prior["urls"]) <= 4 and
         all(type(url) is str and 0 < len(url) <= 1024 and
             all(32 <= ord(c) <= 126 for c in url) for url in prior["urls"]) and
         hexpin(prior["ca_sha256"]) and
         prior["payload_name"] == "readom-system-v0.1.0.img.zst" and
         prior["incremental"] == "eng.builde.20261104.042050" and
         prior["template_sha256"] == data["sha256"], "terminal original installer identity")
    shape(reference["files"], set(b.SYMBOLS.values()) | {"cmdline.txt", "pw3-preinit-original.conf", "epdc.ko"})
    for entry in reference["files"].values():
        image_id(entry, PACKAGE_CAP)
    need(reference["files"]["original-release-struct.bin"] == ORIGINAL_STRUCT,
         "terminal original release structure pin")
    need(reference["files"]["data-template.img.zst"] == ORIGINAL_TEMPLATE and
         canonical(reference["files"]["data-template.img.zst"]) == canonical(template_id),
         "terminal original template file")
    modules = evidence["kernel_modules"]
    need(type(modules) is dict and bool(modules) and all(type(k) is str and k.endswith(".ko") and
         hexpin(v) for k, v in modules.items()), "terminal original kernel modules")
    url = "https://github.com/Ooonana/ooonana-kindle/releases/download/"+version+"/"+system["name"]
    identity = {"version": version, "payload_name": system["name"], "incremental": summary["incremental"],
                "urls": [url], "template_sha256": data["sha256"], "ca_sha256": FIXED_INPUTS["ca"][1]}
    need(canonical(evidence["compiled_release_identity"]) == canonical(identity),
         "terminal compiled release pointers")
    receipt = evidence["launcher_receipt"]
    shape(receipt, ("schema", "kind", "launcher", "launcher_bytes", "launcher_sha256", "helper_sha256",
                    "kernel_sha256", "public_initramfs_sha256", "cmdline", "data_path", "data_size",
                    "installer", "contains_device_data", "module_provenance"))
    need(type(receipt["schema"]) is int and receipt["schema"] == 2 and
         receipt["kind"] == "reference-derived-launcher-source-compiled" and receipt["launcher"] == "Readom.sh" and
         integer(receipt["launcher_bytes"], 1, 16*MIB) and receipt["launcher_sha256"] == summary["launcher_sha256"] and
         hexpin(receipt["helper_sha256"]) and receipt["contains_device_data"] is False and
         canonical(receipt["module_provenance"]) == canonical(reference) and
         receipt["kernel_sha256"] == reference["files"]["zImage"]["sha256"] and
         receipt["public_initramfs_sha256"] == reference["files"]["public-initramfs.cpio.gz"]["sha256"] and
         receipt["cmdline"] == reference["cmdline"] and type(receipt["cmdline"]) is str and
         receipt["data_path"] == "android/data.img" and integer(receipt["data_size"], 1879048192, 1879048192),
         "terminal launcher provenance")
    cmd = receipt["cmdline"].encode("ascii")
    need(canonical(reference["files"]["cmdline.txt"]) == canonical({"bytes": len(cmd)+1, "sha256": sha(cmd+b"\n")}),
         "terminal command line binding")
    installer = receipt["installer"]
    expected_installer = {"version": version, "built_utc": manifest["built_utc"], "data_format": 1,
                          "payload_urls": [url], "payload": {"name": system["name"], **packed_id},
                          "data_template_sha256": data["sha256"], "boot_image_sha256": BOOT,
                          "build_incremental": summary["incremental"], "screens_sha256": installer["screens_sha256"],
                          "screens_manifest_sha256": sha(manifest_bytes), "screens_payload_name": system["name"],
                          "screen_fonts_sha256": mods["alpha002_packaging"].FONTS,
                          "ca_bundle": "2026-09-25", "zstd": "1.5.6"}
    need(hexpin(installer["screens_sha256"]) and canonical(installer) == canonical(expected_installer),
         "terminal launcher installer/screen binding")
    conf = decoded_evidence(evidence["preinit_base64"], 16384)
    fields = b.fields(conf.decode("ascii"))
    shape(fields, ("schema", "system_path", "system_size", "system_sha256", "init_sha256",
                   "cmdline_sha256", "kernel_release", "adb_key_sha256"))
    need(fields["schema"] == "1" and fields["system_path"] == "android/system.img" and
         fields["system_size"] == str(RAW) and fields["system_sha256"] == raw_sha and
         hexpin(fields["init_sha256"]) and fields["cmdline_sha256"] == sha(cmd) and
         fields["kernel_release"] == reference["kernel_release"] and fields["adb_key_sha256"] == "none",
         "terminal preinit fields")
    # Existing reference extraction pins exact original config bytes. Reverse
    # only the permitted digest substitution, preserving order and framing.
    before = conf.replace(b"system_sha256="+raw_sha.encode()+b"\n",
                          b"system_sha256="+ORIGINAL.encode()+b"\n", 1)
    need(canonical(reference["files"]["pw3-preinit-original.conf"]) ==
         canonical({"bytes": len(before), "sha256": sha(before)}), "terminal original preinit binding")
    return evidence


def verify_archive_evidence(evidence, archive, package):
    # Independent summary reconstruction. With zero artifacts this does not
    # claim a second independent read of the actual (deleted) binary ZIP.
    shape(archive, ("name", "bytes", "sha256", "inventory"))
    manifest = evidence["manifest"]
    system = manifest["files"]["system"]
    receipt = evidence["launcher_receipt"]
    need(archive["name"] == manifest["version"]+"-NOT-A-RELEASE.zip" and
         archive["bytes"] == package["zip_bytes"] and archive["sha256"] == package["zip_sha256"],
         "terminal archive identity")
    ids = {"documents/Readom.sh": {"bytes": receipt["launcher_bytes"], "sha256": receipt["launcher_sha256"]},
           "documents/"+system["name"]: {k: system[k] for k in ("bytes", "sha256")}}
    for field, name in (("manifest_base64", "manifest.json"), ("preinit_base64", "pw3-preinit.conf")):
        encoded = evidence[field]
        need(type(encoded) is str and 0 < len(encoded) <= 2*MIB, "terminal archive metadata bound")
        data = base64.b64decode(encoded, validate=True)
        need(base64.b64encode(data).decode() == encoded and 0 < len(data) <= MIB, "terminal archive metadata")
        if name == "manifest.json":
            need(canonical(json_value(data)) == canonical(manifest), "terminal manifest bytes")
        ids[name] = {"bytes": len(data), "sha256": sha(data)}
    extra = {"PROVENANCE.json": canonical(evidence)+b"\n",
             "SHA256SUMS": "".join(ids[n]["sha256"]+"  "+n+"\n" for n in sorted(ids)).encode()}
    expected = {**ids, **{n: {"bytes": len(v), "sha256": sha(v)} for n, v in extra.items()}}
    need(canonical(archive["inventory"]) == canonical(expected), "terminal six-member archive inventory")
    # ZIP_STORED, no extra fields/comments/descriptors, local30+central46
    # bytes per member plus two ASCII names and 22-byte EOCD.
    size = 22 + sum(v["bytes"]+76+2*len(n.encode("ascii")) for n, v in expected.items())
    need(integer(archive["bytes"], 1, PACKAGE_CAP) and archive["bytes"] == size,
         "terminal stored ZIP envelope size")
    return expected


def sealed_session():
    """Read only the supervisor-installed state inside the actual worker root.

    Authentication is performed outside this process before project imports.
    Root ownership and the read-only mount/pipe are supplementary to that
    reviewed launcher; a locally fabricated file is not an authority.
    """
    reason = "HOLD: authenticated static platform approval and host boundary unavailable"
    need(sys.platform == "linux" and ROOT == Path("/repo") and os.getpid() == 1 and
         os.geteuid() == 65534 and os.getegid() == 65534 and sys.flags.isolated and
         sys.flags.optimize == 0 and sys.dont_write_bytecode and
         os.statvfs("/").f_flag & os.ST_RDONLY, reason)
    fd = None
    try:
        for name in ("uid_map", "gid_map"):
            need(Path("/proc/self", name).read_text().split() == ["0", "0", "4294967295"], reason)
        status = Path("/proc/self/status").read_text()
        need(re.search(r"(?m)^NoNewPrivs:\s+1$", status) and
             re.search(r"(?m)^Seccomp:\s+2$", status) and
             all(re.search(r"(?m)^"+k+r":\s+0+$", status)
                 for k in ("CapEff", "CapPrm", "CapBnd", "CapAmb", "CapInh")), reason)
        result = os.fstat(RESULT_FD)
        channel = os.fstat(CHECKPOINT_FD)
        need(stat.S_ISREG(result.st_mode) and result.st_uid == result.st_gid == 0 and
             result.st_size == 8*MIB+8 and fcntl.fcntl(RESULT_FD, fcntl.F_GET_SEALS) ==
             fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK and not os.get_inheritable(RESULT_FD) and
             stat.S_ISSOCK(channel.st_mode) and channel.st_uid == channel.st_gid == 0 and
             not os.get_inheritable(CHECKPOINT_FD), reason)
        for parent in (SESSION.parent.parent, SESSION.parent):
            st = parent.lstat()
            need(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022 and
                 os.statvfs(parent).f_flag & os.ST_RDONLY, reason)
        fd = os.open(SESSION, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            fd = None
            st = os.fstat(f.fileno())
            need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1 and
                 stat.S_IMODE(st.st_mode) == 0o444 and 0 < st.st_size <= 8*MIB, reason)
            raw = f.read(8*MIB+1)
            after = os.fstat(f.fileno())
            current = SESSION.lstat()
            ident = lambda x: (x.st_dev, x.st_ino, x.st_mode, x.st_uid, x.st_nlink, x.st_size,
                               x.st_mtime_ns, x.st_ctime_ns)
            need(len(raw) == st.st_size and ident(st) == ident(after) == ident(current), reason)
    except OSError as exc:
        raise ValueError(reason) from exc
    finally:
        if fd is not None:
            os.close(fd)
    value = parse(raw)
    shape(value, ("authority", "grant", "observed", "lock", "prior", "job_end_mono"))
    need(integer(value["job_end_mono"]) and value["job_end_mono"] > time.monotonic(), reason)
    return value


def admit_platform(authority):
    need(bool(authority["locks"]), "HOLD: no independently reviewed static lock")
    session = sealed_session()
    need(canonical(session["authority"]) == canonical(authority), "authenticated static authority bytes")
    validate_stage(authority, session["grant"], session["observed"], session["lock"],
                   session["prior"], int(time.time()))
    return session


def finish_platform(session, result):
    # Typed result pipe only. No public marker, self-issued cleanup receipt,
    # artifact retention or terminal acceptance in the worker.
    need(type(session) is dict and set(session) == {"authority", "grant", "observed", "lock", "prior", "job_end_mono"},
         "HOLD: independent static cleanup/terminal adapter unavailable")
    need(canonical(sealed_session()) == canonical(session) and
         time.monotonic() < session["job_end_mono"] and int(time.time()) < session["grant"]["expires"],
         "HOLD: independent static cleanup/terminal adapter unavailable")
    stage = session["observed"]["stage"]
    if stage == "preview":
        shape(result, ("outputs", "faces", "package", "preview_bytes"))
        need(result["package"] is None and type(result["preview_bytes"]) is list and
             all(type(line) is bytes for line in result["preview_bytes"]), "preview result scope")
        result = dict(result, preview_bytes=[line.decode("ascii") for line in result["preview_bytes"]])
    else:
        shape(result, ("outputs", "faces", "package", "evidence", "archive"))
    raw = canonical(result)+b"\n"
    need(0 < len(raw) <= 8*MIB, "bounded static worker result")
    # Root-created finite memfd, separate from inherited diagnostic stdout.
    # No descriptor passes to build/test subprocesses.
    frame = len(raw).to_bytes(8, "big")+raw
    offset = 0
    while offset < len(frame):
        wrote = os.pwrite(RESULT_FD, frame[offset:], offset)
        need(wrote > 0, "complete private result frame")
        offset += wrote
    os.close(RESULT_FD)
    os.close(CHECKPOINT_FD)


def load_helpers():
    """Only after trusted pre-import source/tool closure authentication."""
    sys.path.insert(0, str(ROOT / "tools/rom"))
    modules = {name: importlib.import_module(name) for name in (
        "alpha002_artwork", "alpha002_boundary", "alpha002_inputs", "alpha002_compose",
        "alpha002_render", "alpha002_runtime", "alpha002_observation", "alpha002_packaging",
        "alpha002_delivery", "edit_image", "candidate_intake")}
    spec = importlib.util.spec_from_file_location("static_reference_helpers", ROOT/"tools/cloud/reference-repack.py")
    helper = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = helper
    spec.loader.exec_module(helper)
    modules["reference"] = helper
    return modules


class Runner:
    """Bounded direct child captures, not an independent process-tree proof."""
    def __init__(self, end, env):
        self.end, self.env, self.trace = end, dict(env), []

    def remaining(self, cap):
        left = min(cap, self.end-time.monotonic())
        need(left > 0, "static stage deadline")
        return left

    def call(self, argv, cwd, cap=2*MIB, timeout=240, env=None):
        argv = [str(x) for x in argv]
        end = time.monotonic()+self.remaining(timeout)
        data, errors = bytearray(), bytearray()
        with subprocess.Popen(argv, cwd=cwd, env=self.env if env is None else env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True) as p:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(p.stdout, selectors.EVENT_READ, (data, cap))
                    selector.register(p.stderr, selectors.EVENT_READ, (errors, MIB))
                    while selector.get_map():
                        left = end-time.monotonic()
                        need(left > 0, "static child deadline")
                        for key, _ in selector.select(left):
                            block = os.read(key.fileobj.fileno(), 65536)
                            if not block:
                                selector.unregister(key.fileobj)
                            else:
                                buf, limit = key.data
                                need(len(buf)+len(block) <= limit, "static child output cap")
                                buf.extend(block)
                need(p.wait(timeout=max(0, end-time.monotonic())) == 0, "static child failed")
            except BaseException:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                p.wait(timeout=5)
                raise
        self.trace.append({"argv": argv, "exit": 0, "stdout_sha256": sha(data)})
        return bytes(data)


def verify_host(safe, lock, stage):
    files = dict(lock["render_files"])
    if stage != "preview":
        files.update(lock["package_files"])
    for path, record in files.items():
        need(safe.file_digest(Path(path), record["bytes"]) ==
             {k: record[k] for k in ("bytes", "sha256")} and
             stat.S_IMODE(os.stat(path, follow_symlinks=False).st_mode) == record["mode"],
             "materialized host input changed")
    need(str(Path(sys.executable).resolve()) == lock["render_roles"]["python"],
         "approved Python executable")


def verify_checkout(safe, runner, authority, grant, lock, prior):
    # Trusted outer adapter must first verify the actual immutable Git object
    # store/config and all imports. These checks revalidate selected bytes,
    # real ancestry and complete materialization, not hostile Git provenance.
    root = ROOT
    gitdir = root/".git"
    for name in ("objects/info/alternates", "objects/info/http-alternates", "info/grafts",
                 "refs/replace", "shallow", "commondir", "config.worktree"):
        need(not os.path.lexists(gitdir/name), "static Git object namespace")
    env = dict(runner.env, GIT_DIR=str(gitdir), GIT_WORK_TREE=str(root),
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null",
               GIT_CONFIG_COUNT="0", GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
               GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    def git(*args):
        return runner.call([lock["render_roles"]["git"], "--no-replace-objects", "--no-optional-locks",
                            "-c", "protocol.allow=never", "-c", "safe.directory="+str(root), *args],
                           root, cap=2*MIB, timeout=30, env=env)
    checkout = grant["scope"]["checkout"]
    source = lock["source_commit"]
    need(git("rev-parse", "HEAD").strip() == checkout.encode(), "exact static checkout")
    git("merge-base", "--is-ancestor", source, checkout)
    if prior["preview"] is not None:
        preview = prior["preview"]["scope"]["checkout"]
        git("merge-base", "--is-ancestor", source, preview)
        git("merge-base", "--is-ancestor", preview, checkout)
    def tree(revision):
        result = {}
        raw = git("ls-tree", "-rz", "--full-tree", revision)
        need(raw.endswith(b"\0"), "static Git tree framing")
        for line in raw[:-1].split(b"\0"):
            head, path = line.split(b"\t")
            mode, typ, blob = head.decode("ascii").split()
            name = path.decode("ascii")
            literal_path(name)
            need(typ == "blob" and mode in ("100644", "100755") and hexpin(blob, 40)
                 and name not in result, "static regular tree")
            result[name] = (int(mode[-3:], 8), blob)
        return result
    expected = {n: (v["mode"], v["blob"]) for n, v in lock["source_files"].items()}
    actual = tree(checkout)
    auth_entry = actual.pop(AUTHORITY)
    auth_bytes = safe.read(root/AUTHORITY, 8*MIB)
    need(canonical(authority_document(auth_bytes)) == canonical(authority) and
         auth_entry == (0o644, hashlib.sha1(b"blob "+str(len(auth_bytes)).encode()+b"\0"+auth_bytes).hexdigest()),
         "committed static authority bytes")
    ancestor = tree(source)
    ancestor.pop(AUTHORITY, None)
    need(actual == ancestor == expected, "identical reviewed static source closure")
    # Prior preview also has identical executable source, not merely a parent.
    if prior["preview"] is not None:
        previous = tree(prior["preview"]["scope"]["checkout"])
        previous.pop(AUTHORITY, None)
        need(previous == expected, "preview source closure")
    if grant["scope"]["stage"] != "preview":
        git("merge-base", "--is-ancestor", ALPHA_ANCESTOR, checkout)
    dirs = {str(parent) for p in (*expected, AUTHORITY) for parent in Path(p).parents}
    seen = set()
    for base, names, files in os.walk(root, followlinks=False):
        directory = Path(base)
        for name in list(names):
            p = directory/name
            if directory == root and name == ".git":
                need(not p.is_symlink() and p.is_dir(), "real Git directory")
                names.remove(name)
                continue
            need(not p.is_symlink() and p.relative_to(root).as_posix() in dirs, "extra source directory")
        for name in files:
            p = directory/name
            rel = p.relative_to(root).as_posix()
            need(rel == AUTHORITY or rel in expected, "extra materialized source file")
            if rel != AUTHORITY:
                rec = lock["source_files"][rel]
                raw = safe.read(p, rec["bytes"], rec["sha256"])
                need(len(raw) == rec["bytes"] and
                     hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest() == rec["blob"] and
                     stat.S_IMODE(p.lstat().st_mode) == rec["mode"], "materialized source blob/mode")
            seen.add(rel)
    need(seen == set(expected) | {AUTHORITY}, "complete source materialization")
    need(digest(safe.json_bytes(safe.read(root/PLAN, 16384))) == lock["plan_sha256"],
         "exact static composition plan")
    return int(git("show", "-s", "--format=%ct", checkout))


def output_ids(art, source, pgm, png, normalized):
    # art.output_ids transitively invokes guarded Git. Use its pure primitives.
    need(len(source) == 1191 and sha(source) == SVG_SHA and normalized == art.normalize(source),
         "exact static normalization")
    pixels = art.pixels(pgm)
    need(art.decode_preview(png) == pixels, "static PNG/PGM mismatch")
    ids = {"asset_sha256": sha(pgm), "preview_sha256": sha(png), "pixel_sha256": sha(pixels),
           "normalized_svg_sha256": sha(normalized), "preview_bytes": len(png)}
    output_shape(ids)
    return ids


def _render_twice(mods, lock, runner, scratch):
    art, boundary, safe, render, runtime, obs = (mods[k] for k in (
        "alpha002_artwork", "alpha002_boundary", "alpha002_inputs", "alpha002_render",
        "alpha002_runtime", "alpha002_observation"))
    roles = {k: Path(v) for k, v in lock["render_roles"].items()}
    need(set(p.name for p in Path("/fonts").iterdir()) == set(FONT_PATHS) and
         os.statvfs("/fonts").f_flag & os.ST_RDONLY, "exclusive readonly font mapping")
    safe.tree_bytes(Path("/fonts"), {n: safe.read(Path(p), 16*MIB,
                    lock["render_files"][p]["sha256"]) for n, p in FONT_PATHS.items()})
    source = safe.read(ROOT/SVG, 1191, SVG_SHA)
    need(safe.file_digest(ROOT/CONTRACT, 16384)["sha256"] == lock["source_files"][CONTRACT]["sha256"],
         "frozen artwork contract")
    normalized = art.normalize(source)
    template = b"<fontconfig><dir>@FONT_DIR@</dir><cachedir>@CACHE_DIR@</cachedir></fontconfig>"
    need(safe.read(roles["fontconfig"], 4096) == template, "isolated font configuration")
    deadline = time.monotonic()+runner.remaining(120)
    results, reports = [], []
    with tempfile.TemporaryDirectory(dir=scratch, prefix="render-") as temp:
        work = Path(temp)
        for index in range(2):
            lane = work/str(index)
            lane.mkdir(mode=0o700)
            env = dict(runner.env, HOME=str(lane), XDG_CACHE_HOME=str(lane/"cache"),
                       FONTCONFIG_FILE=str(lane/"fonts.conf"), FONTCONFIG_PATH=str(lane),
                       MAGICK_CONFIGURE_PATH=str(roles["magick_policy"].parent))
            cfg = template.replace(b"@FONT_DIR@", b"/fonts").replace(b"@CACHE_DIR@", str(lane/"cache").encode())
            with safe.exclusive_file(lane/"fonts.conf") as f:
                f.write(cfg)
            def run(argv, name, cap, seconds, extra=None):
                remaining = min(deadline-time.monotonic(), runner.remaining(seconds))
                need(remaining > 0, "static render deadline")
                actual = render.run_to(argv, lane/name, cap, lane, env if extra is None else extra, remaining)
                runner.trace.append({"argv": [str(x) for x in argv], "exit": 0, "stdout_sha256": sha(actual)})
                return actual
            for j, (family, name) in enumerate((("DejaVu Sans", "DejaVuSans.ttf"),
                                                 ("DejaVu Sans:style=Bold", "DejaVuSans-Bold.ttf"))):
                report = run([roles["fc-match"], "-f", "%{file}\n%{family}\n%{style}\n%{charset}\n", family],
                             "font"+str(j), 65536, 15)
                runtime.font_report(report, roles[name], j == 1, tuple(obs.TEXTS))
            with safe.exclusive_file(lane/"sleep.svg") as f:
                f.write(normalized)
            raster = run([roles["rsvg-convert"], "--format=png", "--background-color=white", lane/"sleep.svg"],
                         "raster.png", 8*MIB, 30,
                         dict(env, LD_PRELOAD=str(roles["observer"]), ALPHA002_FACE_REPORT=str(lane/"face-report.tsv")))
            boundary.opaque_raster(raster, art.W, art.H)
            face_raw = safe.read(lane/"face-report.tsv", 65536)
            reports.append({"sha256": sha(face_raw), "raw_base64": base64.b64encode(face_raw).decode(),
                            "runs": obs.face_runs(face_raw, FONT_PATHS)})
            need(safe.read(lane/"raster.png", 8*MIB) == raster, "opaque raster identity")
            pixels = run([roles["convert"], "-background", "white", lane/"raster.png", "-alpha", "off",
                          "-colorspace", "Gray", "-depth", "8", "gray:-"], "pixels", art.W*art.H, 45)
            pgm = mods["candidate_intake"].PGM + pixels
            png = art.preview_png(pixels)
            need(safe.read(lane/"sleep.svg", 16384) == normalized, "normalized bytes changed")
            ids = output_ids(art, source, pgm, png, normalized)
            results.append((pgm, png, normalized, ids))
            entries = list(work.rglob("*"))
            need(all(not p.is_symlink() and (p.is_file() or p.is_dir()) for p in entries) and
                 sum(p.stat().st_size for p in entries if p.is_file()) <= 64*MIB and
                 time.monotonic() < deadline, "render scratch/deadline")
    need(results[0] == results[1] and reports[0] == reports[1], "nonrepeatable artwork/actual glyphs")
    need(safe.read(ROOT/SVG, 1191, SVG_SHA) == source, "SVG changed")
    pgm, png, normalized, ids = results[0]
    faces = verify_face_reports(obs, {"passes": reports})
    return {"sleep-en.pgm": pgm, "sleep-preview.png": png, "sleep-normalized.svg": normalized}, ids, faces


def preview_lines(files):
    # For the independent outer adapter AFTER actual cleanup verification.
    # It must reconcile full terminal log bytes and zero artifact metadata.
    limits = {"sleep-en.pgm": PGM, "sleep-preview.png": 2*MIB, "sleep-normalized.svg": 16384}
    need(set(files) == set(limits) and all(type(v) is bytes and 0 < len(v) <= limits[k]
         for k, v in files.items()) and len(files["sleep-en.pgm"]) == PGM, "preview byte scope")
    lines = []
    for name, raw in sorted(files.items()):
        for i, offset in enumerate(range(0, len(raw), 3072)):
            lines.append(b"ALPHA002_PREVIEW_BYTES "+name.encode()+b" "+str(i).encode()+b" "+
                         base64.b64encode(raw[offset:offset+3072]))
    need(sum(len(line)+1 for line in lines) <= 8*MIB, "preview log byte cap")
    return lines


def sleep_layout(layout):
    # Legacy layout helper permits a slightly broader set; narrow the actual
    # pinned original to the reviewed metadata without changing that helper.
    _, _, info, _ = layout
    need(re.search(r"Mode:\s+0644\b", info) is not None and
         re.search(r"Flags:\s+0x80080\b", info) is not None and
         re.search(r"File ACL:\s+0\b", info) is not None, "exact original sleep metadata")
    return layout


def _compose_image(mods, original, asset, approved, scratch):
    safe, rom, intake, composition = (mods[k] for k in ("alpha002_inputs", "edit_image",
                                                        "candidate_intake", "alpha002_compose"))
    need(approved is not None and sha(asset) == approved["asset_sha256"] and len(asset) == PGM,
         "approved exact sleep bytes")
    manifest = safe.json_bytes(safe.read(ROOT/ALPHA_MANIFEST, 16384))
    need(safe.canonical(manifest) == composition.ALPHA_MANIFEST_SHA and
         manifest["asset_commit"] == ALPHA_ANCESTOR, "exact Alpha001 manifest")
    alpha, final = scratch/"alpha001.raw", scratch/"alpha002.raw"
    rom.edit_image(original, manifest, alpha, ORIGINAL, RAW)
    rom.checked(alpha, RAW, ALPHA001)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="composition-") as name:
        work = Path(name)
        prop = rom.read_file(alpha, work)
        old = intake.read_target(alpha, work)
        need(sha(prop) == composition.ALPHA_PROP_SHA and sha(old) == SLEEP_BEFORE and old != asset,
             "exact Alpha001 inputs")
        intake.pgm(old)
        intake.pgm(asset)
        p = rom.layout(alpha, prop)
        s = sleep_layout(intake.asset_layout(alpha, old))
        need(p[0] == s[0] and not set(p[1]).intersection(s[1]), "allocated block alias")
        union = composition.ranges(p, composition.incremental(prop))+composition.ranges(s, asset)
        composition.nonoverlap(union)
        staged = work/"candidate.raw"
        safe.snapshot(alpha, staged, RAW, ALPHA001)
        with staged.open("r+b") as stream:
            for offset, chunk in union:
                stream.seek(offset)
                need(stream.write(chunk) == len(chunk), "short composition write")
            stream.flush()
            os.fsync(stream.fileno())
        receipt = composition.verify_composition(original, alpha, staged, manifest, asset, work,
                                                 approved["asset_sha256"])
        need(receipt["installer_bound"] is False and receipt["installable"] is False and
             receipt["hardware_verified"] is False, "raw candidate not installer")
        safe.publish(staged, final, RAW, receipt["raw_sha256"])
    return final, receipt


def verify_compiled(mods, scratch, manifest, original_data, original_record, raw, raw_sha, incremental):
    safe, package, delivery, helper = (mods[k] for k in ("alpha002_inputs", "alpha002_packaging",
                                                        "alpha002_delivery", "reference"))
    b = helper.b
    manifest_bytes = safe.read(scratch/"payload/manifest.json", MIB)
    need(safe.json_bytes(manifest_bytes) == manifest and manifest["schema"] == 4 and
         manifest["data_format"] == 1 and manifest["boot_image_sha256"] == BOOT, "actual schema4 manifest")
    system, template = manifest["files"]["system"], manifest["files"]["data"]
    name = "readom-system-"+manifest["version"]+".img.zst"
    need(system["name"] == name and system["unpacked_sha256"] == raw_sha and
         system["unpacked_bytes"] == RAW and safe.file_digest(scratch/"payload"/name, PACKAGE_CAP) ==
         {k: system[k] for k in ("bytes", "sha256")}, "actual packed/raw identity")
    need(template["name"] == "readom-data-"+manifest["version"]+".img.zst" and
         safe.read(scratch/"payload"/template["name"], 64*MIB) == original_data["data-template.img.zst"] and
         original_record["release_fields"]["template"] == {k: template[k] for k in ("bytes", "sha256")} and
         original_record["release_fields"]["data"] ==
         {"bytes": template["unpacked_bytes"], "sha256": template["unpacked_sha256"]}, "original data identity")
    conf = safe.read(scratch/"pw3-preinit.conf", 16384)
    expected_conf = b.fields(original_data["pw3-preinit-original.conf"].decode())
    expected_conf.update(system_sha256=raw_sha, system_size=str(RAW))
    need(b.fields(conf.decode()) == expected_conf, "original preinit except system binding")
    first = safe.read(scratch/"launcher/Readom.sh", 16*MIB)
    elf = safe.read(scratch/"launcher/helper", 16*MIB)
    need(first == safe.read(scratch/"repeat/Readom.sh", 16*MIB) and
         elf == safe.read(scratch/"repeat/helper", 16*MIB) and
         first == delivery.expected_shell(safe.read(ROOT/"boot/launcher/launcher-template.sh", 65536), elf),
         "exact generated shell and repeat")
    launcher_sha = package.shell_helper(first, elf)
    screens = safe.read(scratch/"screens/screens.bin", 16*MIB)
    helper.launcher.validate_screen_binding(safe.json_bytes(safe.read(scratch/"screens/build-result.json", MIB)),
                                            manifest_bytes, screens)
    symbols = b.elf_symbols(elf, {**b.SYMBOLS, "pw3_screens": "screens.bin"})
    need(symbols["pw3_screens"] == screens, "actual compiled screen symbol")
    for key in ("module_payload", "kernel_payload", "public_initramfs_payload", "pw3_data_template"):
        need(symbols[key] == original_data[b.SYMBOLS[key]], "original compiled boot/data symbol")
    release = symbols["pw3_release"]
    expected = {"packed": {k: system[k] for k in ("bytes", "sha256")},
                "system": {"bytes": RAW, "sha256": raw_sha},
                "template": original_record["release_fields"]["template"],
                "data": original_record["release_fields"]["data"], "boot_image_sha256": BOOT,
                "built": manifest["built"]}
    compiled_fields = b.release_fields(release)
    need(compiled_fields == expected and elf.count(conf+b"\0") == 1, "compiled release/preinit")
    identity = b.release_identity(elf, release)
    url = "https://github.com/Ooonana/ooonana-kindle/releases/download/"+manifest["version"]+"/"+name
    need(identity == {"version": manifest["version"], "payload_name": name, "incremental": incremental,
                      "urls": [url], "template_sha256": template["sha256"], "ca_sha256": package.CA_SHA},
         "compiled release pointer/incremental binding")
    receipt = safe.json_bytes(safe.read(scratch/"launcher/build-result.json", MIB))
    need(receipt == safe.json_bytes(safe.read(scratch/"repeat/build-result.json", MIB)) and
         receipt["schema"] == 2 and receipt["kind"] == "reference-derived-launcher-source-compiled" and
         receipt["contains_device_data"] is False and receipt["launcher_sha256"] == launcher_sha and
         receipt["helper_sha256"] == sha(elf) and receipt["launcher_bytes"] == len(first) and
         receipt["module_provenance"] == original_record and
         receipt["kernel_sha256"] == original_record["files"]["zImage"]["sha256"] and
         receipt["public_initramfs_sha256"] == original_record["files"].get("public-initramfs.cpio.gz", {}).get("sha256") and
         sha((receipt["cmdline"]+"\n").encode()) == original_record["files"]["cmdline.txt"]["sha256"] and
         receipt["data_path"] == "android/data.img" and receipt["data_size"] == 1879048192,
         "actual complete launcher provenance")
    installer = receipt["installer"]
    need(installer["payload"] == {"name": name, **expected["packed"]} and
         installer["build_incremental"] == incremental and installer["payload_urls"] == [url] and
         installer["boot_image_sha256"] == BOOT and installer["data_template_sha256"] == template["sha256"] and
         installer["screens_manifest_sha256"] == sha(manifest_bytes) and installer["screen_fonts_sha256"] == package.FONTS and
         installer["screens_payload_name"] == name and installer["screens_sha256"] == sha(screens),
         "actual launcher installer/screen bindings")
    need(safe.file_digest(raw, RAW) == {"bytes": RAW, "sha256": raw_sha} and
         safe.read(scratch/"launcher/helper", 16*MIB) == elf and safe.read(scratch/"repeat/helper", 16*MIB) == elf and
         safe.read(scratch/"launcher/Readom.sh", 16*MIB) == first and
         safe.read(scratch/"repeat/Readom.sh", 16*MIB) == first, "compiled input recheck")
    return identity, receipt, compiled_fields


def final_zip(safe, delivery, scratch, manifest, evidence):
    system = manifest["files"]["system"]
    members = {"documents/Readom.sh": scratch/"launcher/Readom.sh",
               "documents/"+system["name"]: scratch/"payload"/system["name"],
               "manifest.json": scratch/"payload/manifest.json", "pw3-preinit.conf": scratch/"pw3-preinit.conf"}
    ids = {n: safe.file_digest(p, PACKAGE_CAP) for n, p in members.items()}
    content = {"PROVENANCE.json": canonical(evidence)+b"\n",
               "SHA256SUMS": "".join(ids[n]["sha256"]+"  "+n+"\n" for n in sorted(ids)).encode()}
    expected = {**ids, **{n: {"bytes": len(v), "sha256": sha(v)} for n, v in content.items()}}
    need(sum(v["bytes"] for v in expected.values())+16384 <= PACKAGE_CAP, "bounded delivery ZIP")
    target = scratch/(manifest["version"]+"-NOT-A-RELEASE.zip")
    with safe.exclusive_file(target) as stream:
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as z:
            for name in sorted(expected):
                info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                if name in content:
                    z.writestr(info, content[name])
                else:
                    with safe.regular(members[name], PACKAGE_CAP) as (source, _), z.open(info, "w") as dest:
                        shutil.copyfileobj(source, dest, 1*MIB)
    raw = safe.read(target, PACKAGE_CAP)
    actual = delivery.archive_inventory(raw, expected)
    return {"name": target.name, "bytes": len(raw), "sha256": sha(raw), "inventory": actual}


def build_diagnostic_argv(scratch, repo, python, stage, version):
    """Fixed five public diagnostic commands; all other stdout/argv is private.

    This is an expected argument contract, not execution evidence. The root
    observer independently reconciles actual traced processes against it.
    """
    s = str(scratch)
    prefix = [str(python), "-B"]
    def at(path):
        return s+"/"+path
    bindings = at("bindings")
    raw = at("original.raw" if stage == "control" else "alpha002.raw")
    build = prefix+[repo+"/boot/"+"build_launcher.py", "--reference-launcher", at("Readom.sh"),
                    "--module", bindings, "--kernel", bindings+"/zImage", "--public-initramfs",
                    bindings+"/public-initramfs.cpio.gz", "--cmdline", bindings+"/cmdline.txt",
                    "--preinit-conf", at("pw3-preinit.conf"), "--data", "android/data.img:1879048192",
                    "--name", "Readom.sh", "--title", "Readom", "--installer", at("payload"),
                    "--screens", at("screens"), "--system-image", raw, "--release-url",
                    "https://github.com/Ooonana/ooonana-kindle/releases/download/"+version,
                    "--ca-bundle", at("cacert.pem"), "--zstd-archive", at("zstd.tar.gz"),
                    "--readelf", BUILD_ROLES["readelf"]]
    return [
        prefix+[repo+"/installer/build_unpack.py", "--zstd-archive", at("zstd.tar.gz"),
                "--output", at("unpack"), "--readelf", BUILD_ROLES["readelf"]],
        prefix+[repo+"/installer/screens/render_screens.py", "--manifest", at("payload/manifest.json"),
                "--profile", repo+"/boot/profiles/pw3-5.16.2.1.1.json",
                "--cjk-font", at("fonts/NotoSansCJK-Regular.ttc"),
                "--latin-font", at("fonts/Roboto-Regular.ttf"),
                "--latin-title-font", at("fonts/Roboto-Medium.ttf"), "--output", at("screens")],
        build+["--output", at("launcher")], build+["--output", at("repeat")],
        prefix+[repo+"/installer/unpack/test_unpack.py", str(CHECKED/"unpack/pw3-unpack"),
                "--payload", str(CHECKED/"payload"), "--scratch", at("qemu-unpack")],
    ]


def public_build_diagnostics(trace, scratch, repo, python, stage, version):
    expected = build_diagnostic_argv(scratch, repo, python, stage, version)
    projected = build_diagnostic_argv("/scratch/stage", "/repo", python, stage, version)
    rows = []
    for argv, public in zip(expected, projected):
        matches = [r for r in trace if r["argv"] == argv]
        need(len(matches) == 1 and matches[0]["exit"] == 0 and hexpin(matches[0]["stdout_sha256"]),
             "exact mandatory diagnostic invocation")
        rows.append({"argv": public, "exit": 0, "stdout_sha256": matches[0]["stdout_sha256"]})
    return rows


def public_qemu_log(delivery, raw, manifest):
    """Exact validated projection, not raw stderr disclosure.

    Preserve all 15 required case identities/exits and bounded payload timing.
    The fixed test's no-space assertion remains mandatory and its numeric
    diagnostic is retained. Other stderr text is private and not published.
    """
    delivery.qemu_log(raw, manifest)
    lines = raw.decode("utf-8").splitlines()
    rows = ["ok "+name+" (exit "+str(code)+")" for name, code in delivery.QEMU_CASES]
    m = re.fullmatch(r"ok\s+"+re.escape(delivery.QEMU_CASES[11][0])+
                     r" \(exit 4, error 4 the store filled up while (?:writing|finishing the output) \(([1-9][0-9]{0,8}) more bytes needed\): No space left on device\)", lines[11])
    need(m is not None and 0 < int(m[1]) <= 30*MIB, "actual bounded QEMU no-space diagnostic")
    rows[11] = ("ok "+delivery.QEMU_CASES[11][0]+" (exit 4, error 4 the store filled up while writing ("+
                str(int(m[1]))+" more bytes needed): No space left on device)")
    for i, key in enumerate(("system", "data"), 13):
        f = manifest["files"][key]
        prefix = "payload "+key+": "+f["name"]+" -> "+str(f["unpacked_bytes"])+" bytes in "
        m = re.fullmatch(r"ok\s+"+re.escape(prefix)+r"([0-9]{1,4}) s under QEMU \(exit 0(?:, [^\r\n]*)?\)", lines[i])
        need(m is not None and int(m[1]) <= 1080, "actual bounded QEMU payload timing")
        rows.append("ok "+prefix+str(int(m[1]))+" s under QEMU (exit 0)")
    return ("\n".join(rows+["15 of 15 passed"])+"\n").encode("ascii")


def _build_package(mods, stage, checkout, plan, epoch, files, approved, scratch, runner):
    safe, package, delivery, helper, rom, obs = (mods[k] for k in (
        "alpha002_inputs", "alpha002_packaging", "alpha002_delivery", "reference", "edit_image", "alpha002_observation"))
    need(stage in ("control", "alpha-002") and approved is not None and
         sha(files["sleep-en.pgm"]) == approved["asset_sha256"], "package artwork approval")
    for source, name, cap, pin in ((Path(BUILD_ROLES["ca"]), "cacert.pem", 2*MIB, package.CA_SHA),
                                    (Path(BUILD_ROLES["zstd_archive"]), "zstd.tar.gz", 16*MIB, package.ZSTD_SHA)):
        rec = safe.file_digest(source, cap)
        need(rec["sha256"] == pin, "locked build input")
        safe.snapshot(source, scratch/name, rec["bytes"], pin)
    original, packed, base, bindings, original_data, record, data_sha = package.verify_reference_pair(
        REFERENCE_DIR, scratch, helper)
    boot = helper.boot_hash(base, scratch/"boot-original")
    modules = helper.module_hashes(base, scratch/"modules-original")
    need(boot == record["release_fields"]["boot_image_sha256"] == BOOT, "original ART boot")
    # No edits in the control. The only writing branch is exact Alpha002.
    image = None
    raw, raw_sha = base, ORIGINAL
    version, incremental = "phase4-"+checkout[:12]+"-control", "eng.builde.20261104.042050"
    if stage == "alpha-002":
        raw, image = _compose_image(mods, base, files["sleep-en.pgm"], approved, scratch)
        raw_sha = image["raw_sha256"]
        need(helper.boot_hash(raw, scratch/"boot-final") == boot and
             helper.module_hashes(raw, scratch/"modules-final") == modules, "final ART/modules")
        version, incremental = package.version(checkout, plan), INCREMENTAL
    need(helper.launcher.build_incremental(raw, raw_sha) == incremental, "actual image incremental")
    manifest = helper.emit_manifest(raw, raw_sha, bindings/"data-template.img.zst", data_sha, boot,
                                    version, epoch, scratch/"payload", original_packed=packed if stage == "control" else None)
    system = manifest["files"]["system"]
    if stage == "control":
        need(system["sha256"] == helper.b.PACKED_SHA and system["bytes"] == helper.b.PACKED_SIZE,
             "control packed identity")
    unpacked = scratch/"payload-check.raw"
    need(helper.bounded_unpack(scratch/"payload"/system["name"], unpacked, RAW, raw_sha) == raw_sha,
         "actual compressed roundtrip")
    unpacked.unlink()
    conf = helper.b.fields(original_data["pw3-preinit-original.conf"].decode())
    conf.update(system_sha256=raw_sha, system_size=str(RAW))
    confpath = scratch/"pw3-preinit.conf"
    with safe.exclusive_file(confpath) as f:
        f.write(original_data["pw3-preinit-original.conf"] if stage == "control" else
                "".join(k+"="+v+"\n" for k, v in conf.items()).encode())
    fonts = scratch/"fonts"
    fonts.mkdir(mode=0o700)
    for name, pin in package.FONTS.items():
        helper.dump(base, "/fonts/"+name, fonts/name)
        need(safe.file_digest(fonts/name, 64*MIB)["sha256"] == pin, "original screen font")
    # The approved host setup must build/provision the exact pinned musl
    # wrapper before this stage. Never substitute a precompiled unpacker.
    runner.call([sys.executable, "-B", ROOT/"installer/build_unpack.py", "--zstd-archive", scratch/"zstd.tar.gz",
                 "--output", scratch/"unpack", "--readelf", BUILD_ROLES["readelf"]], ROOT)
    binary = scratch/"unpack/pw3-unpack"
    unpack_id = safe.file_digest(binary, 16*MIB)
    unpack_receipt = safe.json_bytes(safe.read(scratch/"unpack/build-result.json", MIB))
    need(unpack_receipt["schema"] == 1 and unpack_receipt["binary"] == binary.name and
         {k: unpack_receipt[k] for k in ("bytes", "sha256")} == unpack_id and
         unpack_receipt["zstd_archive_sha256"] == package.ZSTD_SHA, "actual unpacker build")
    obs.unpack_sources(unpack_receipt["sources_sha256"], {p: safe.file_digest(ROOT/p, MIB)["sha256"]
                                                        for p in obs.UNPACK_SOURCES})
    runner.call([sys.executable, "-B", ROOT/"installer/screens/render_screens.py", "--manifest", scratch/"payload/manifest.json",
                 "--profile", ROOT/"boot/profiles/pw3-5.16.2.1.1.json", "--cjk-font", fonts/"NotoSansCJK-Regular.ttc",
                 "--latin-font", fonts/"Roboto-Regular.ttf", "--latin-title-font", fonts/"Roboto-Medium.ttf",
                 "--output", scratch/"screens"], ROOT, timeout=90)
    args = [sys.executable, "-B", ROOT/"boot/build_launcher.py", "--reference-launcher", original,
            "--module", bindings, "--kernel", bindings/"zImage", "--public-initramfs", bindings/"public-initramfs.cpio.gz",
            "--cmdline", bindings/"cmdline.txt", "--preinit-conf", confpath, "--data", "android/data.img:1879048192",
            "--name", "Readom.sh", "--title", "Readom", "--installer", scratch/"payload", "--screens", scratch/"screens",
            "--system-image", raw, "--release-url", "https://github.com/Ooonana/ooonana-kindle/releases/download/"+version,
            "--ca-bundle", scratch/"cacert.pem", "--zstd-archive", scratch/"zstd.tar.gz", "--readelf", BUILD_ROLES["readelf"]]
    for name in ("launcher", "repeat"):
        runner.call(args+["--output", scratch/name], ROOT)
    manifest_bytes = safe.read(scratch/"payload/manifest.json", MIB)
    def payload_ids():
        need(safe.json_bytes(manifest_bytes) == manifest, "actual QEMU manifest")
        result = {}
        for f in manifest["files"].values():
            rec = safe.file_digest(scratch/"payload"/f["name"], PACKAGE_CAP)
            need(rec == {k: f[k] for k in ("bytes", "sha256")}, "actual QEMU input")
            result[f["name"]] = rec
        return result
    before = payload_ids()
    qemu = scratch/"qemu-unpack"
    qemu.mkdir(mode=0o700)
    # Supervisor independently reads the exact compiled and payload bytes,
    # then exposes only readonly copies in the immutable execution root.
    request = canonical({"kind": "check-qemu-inputs", "scratch": str(scratch)})+b"\n"
    need(len(request) <= 1024 and os.write(CHECKPOINT_FD, request) == len(request) and
         os.read(CHECKPOINT_FD, 16) == b"CHECKED", "independent QEMU input checkpoint")
    checked_binary = CHECKED/"unpack/pw3-unpack"
    checked_payload = CHECKED/"payload"
    need(safe.file_digest(checked_binary, 16*MIB) == unpack_id and
         safe.read(checked_payload/"manifest.json", MIB) == manifest_bytes and
         all(safe.file_digest(checked_payload/n, PACKAGE_CAP) == v for n, v in before.items()),
         "exact readonly QEMU input copies")
    test_args = [sys.executable, "-B", ROOT/"installer/unpack/test_unpack.py", checked_binary,
                 "--payload", checked_payload, "--scratch", qemu]
    log = runner.call(test_args, ROOT, cap=MIB)
    log = public_qemu_log(delivery, log, manifest)
    qemu_result = delivery.qemu_log(log, manifest)
    after = payload_ids()
    unpack_after = safe.file_digest(binary, 16*MIB)
    need(safe.file_digest(checked_binary, 16*MIB) == unpack_id and
         all(safe.file_digest(checked_payload/n, PACKAGE_CAP) == v for n, v in after.items()),
         "actual readonly QEMU posthash")
    need(before == after and unpack_after == unpack_id and
         safe.read(scratch/"payload/manifest.json", MIB) == manifest_bytes and not list(qemu.iterdir()),
         "actual QEMU posthash/cleanup")
    identity, receipt, compiled_fields = verify_compiled(mods, scratch, manifest, original_data, record, raw, raw_sha, incremental)
    need(safe.file_digest(original, helper.b.LAUNCHER_BYTES) ==
         {"bytes": helper.b.LAUNCHER_BYTES, "sha256": helper.b.LAUNCHER_SHA} and
         safe.file_digest(packed, helper.b.PACKED_SIZE) ==
         {"bytes": helper.b.PACKED_SIZE, "sha256": helper.b.PACKED_SHA} and
         safe.file_digest(scratch/"cacert.pem", 2*MIB)["sha256"] == package.CA_SHA and
         safe.file_digest(scratch/"zstd.tar.gz", 16*MIB)["sha256"] == package.ZSTD_SHA,
         "reference and build input recheck")
    rom.checked(base, RAW, ORIGINAL)
    if stage == "alpha-002":
        # Run the unchanged independent full dual-base verifier again after
        # packaging tools have read the image, not just trust an old receipt.
        with tempfile.TemporaryDirectory(dir=scratch, prefix="verify-final-") as name:
            reproduced = mods["alpha002_compose"].verify_composition(
                base, scratch/"alpha001.raw", raw, safe.json_bytes(safe.read(ROOT/ALPHA_MANIFEST, 16384)),
                files["sleep-en.pgm"], Path(name), approved["asset_sha256"])
            need(reproduced == image, "final independent dual-base verification")
    evidence = {"schema": 1, "kind": "alpha002-static-reference-worker-package", "stage": stage,
                "checkout": checkout, "image": image, "raw_sha256": raw_sha, "manifest": manifest,
                "reference_bindings": record, "kernel_modules": modules, "launcher_receipt": receipt,
                "compiled_release_identity": identity, "compiled_release_fields": compiled_fields,
                "unpacker": unpack_id, "unpack_receipt": unpack_receipt,
                "qemu": qemu_result, "qemu_payloads": before, "qemu_post_payloads": after,
                "qemu_post_unpacker": unpack_after, "qemu_log_base64": base64.b64encode(log).decode(),
                "manifest_base64": base64.b64encode(manifest_bytes).decode(),
                "preinit_base64": base64.b64encode(safe.read(confpath, 16384)).decode(),
                "artwork": approved, "commands": {"kind": "bounded-direct-diagnostic-only",
                    "records": public_build_diagnostics(runner.trace, str(scratch), str(ROOT), sys.executable,
                                                         stage, manifest["version"])}, "aosp_compiled": False,
                "kernel_compiled": False, "hardware_verified": False, "production_authorized": False, "installable": False}
    archive = final_zip(safe, delivery, scratch, manifest, evidence)
    result = {"raw_sha256": raw_sha, "packed_sha256": system["sha256"], "launcher_sha256": receipt["launcher_sha256"],
              "zip_sha256": archive["sha256"], "zip_bytes": archive["bytes"], "qemu_checks": qemu_result["checks"],
              "incremental": incremental, "installer_bound": True, "hardware_verified": False,
              "production_authorized": False}
    verify_package_evidence(mods, evidence, result, stage, checkout, digest(plan), approved,
                            {p: safe.file_digest(ROOT/p, MIB)["sha256"] for p in obs.UNPACK_SOURCES})
    verify_archive_evidence(evidence, archive, result)
    return result, evidence, archive


def _run_worker():
    """Prospective internal worker after independently authenticated setup.

    The trusted platform adapter owns the live trust decision, hard aggregate
    quotas, effective executable/library policy, network closure and whole
    process-tree cleanup; this code is not a substitute for that boundary.
    """
    # No caller-supplied session or alternate entrypoint. Empty committed
    # authority and the literal workflow false gate keep engineering inactive.
    with (ROOT/AUTHORITY).open("rb") as stream:
        authority = authority_document(stream.read(8*MIB+1))
    if ROOT == Path("/repo") and os.getpid() == 1:
        for fd in (RESULT_FD, CHECKPOINT_FD):
            os.set_inheritable(fd, False)
    session = admit_platform(authority)
    need(canonical(session["authority"]) == canonical(authority), "authenticated static authority bytes")
    grant, observed, lock, prior = (session[k] for k in ("grant", "observed", "lock", "prior"))
    approved = validate_stage(authority, grant, observed, lock, prior, int(time.time()))
    stage = observed["stage"]
    if stage == "preview":
        need(not REFERENCE_DIR.exists(), "preview no reference image inputs")
    need(sys.platform == "linux" and os.geteuid() != 0 and sys.flags.optimize == 0 and
         sys.dont_write_bytecode and os.statvfs(ROOT).f_flag & os.ST_RDONLY and
         os.statvfs("/fonts").f_flag & os.ST_RDONLY, "unprivileged readonly static worker")
    status = Path("/proc/self/status").read_text()
    need(re.search(r"(?m)^NoNewPrivs:\s+1$", status) and
         all(re.search(r"(?m)^"+k+r":\s+0+$", status) for k in ("CapEff", "CapPrm", "CapBnd", "CapAmb", "CapInh")),
         "static worker privileges")
    # A local namespace check is supplementary; actual setup and network
    # isolation must be independently verified by the outer platform adapter.
    devices = Path("/proc/net/dev").read_text().splitlines()[2:]
    need(all(line.split(":")[0].strip() == "lo" for line in devices), "static worker network closed")
    scratch_root = Path("/scratch")
    vfs = os.statvfs(scratch_root)
    bounds = lock["bounds"][stage]
    need(vfs.f_blocks*vfs.f_frsize <= bounds["scratch_bytes"] and
         0 < vfs.f_files <= bounds["entries"], "actual scratch filesystem ceiling")
    # The external setup includes the time already spent provisioning. Do
    # not restart the whole-job deadline on worker entry.
    end = min(session["job_end_mono"]-CLEANUP[stage], time.monotonic()+CORE[stage],
              time.monotonic()+grant["expires"]-time.time())
    need(end > time.monotonic(), "remaining static core allocation")
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "TZ": "UTC", "LANG": "C", "HOME": "/home/builder",
           "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1", "PW3_KERNEL_JOBS": "2"}
    os.environ.clear()
    os.environ.update(env)
    mods = load_helpers()
    safe = mods["alpha002_inputs"]
    safe.private_directory(scratch_root)
    need(not list(scratch_root.iterdir()), "fresh static scratch")
    verify_host(safe, lock, stage)
    runner = Runner(end, env)
    epoch = verify_checkout(safe, runner, authority, grant, lock, prior)
    plan = safe.json_bytes(safe.read(ROOT/PLAN, 16384))
    need(plan == mods["alpha002_compose"].expected_plan(), "frozen composition plan")
    with tempfile.TemporaryDirectory(dir=scratch_root, prefix="alpha002-static-") as name:
        scratch = Path(name)
        tmp = scratch/"tmp"
        tmp.mkdir(mode=0o700)
        os.environ["TMPDIR"] = str(tmp)
        runner.env["TMPDIR"] = str(tmp)
        tempfile.tempdir = str(tmp)
        try:
            files, ids, faces = _render_twice(mods, lock, runner, scratch)
            if approved is not None:
                need(canonical(ids) == canonical(approved), "rerender differs from approved output")
            if stage == "preview":
                result = {"outputs": ids, "faces": faces, "package": None,
                          "preview_bytes": preview_lines(files)}
            else:
                package, evidence, archive = _build_package(mods, stage, observed["checkout"], plan, epoch,
                                                           files, approved, scratch, runner)
                result = {"outputs": ids, "faces": faces, "package": package,
                          "evidence": evidence, "archive": archive}
            verify_host(safe, lock, stage)
            need(verify_checkout(safe, runner, authority, grant, lock, prior) == epoch, "final source recheck")
            runner.remaining(CORE[stage])
            need(int(time.time()) < grant["expires"], "stage authorization expired")
        finally:
            tempfile.tempdir = None
    need(not list(scratch_root.iterdir()), "static scratch residue")
    # No success marker or disclosure here. Only the independent outer
    # platform adapter may transport the exact three preview files and
    # evidence after verifying full cleanup. Binary remains unretained.
    finish_platform(session, result)


def main():
    # Engineering workflow is hard-disabled. No CLI path/URL/command arguments.
    need(len(sys.argv) == 1, "static driver accepts no command-line inputs")
    need(sys.flags.optimize == 0, "unoptimized static driver")
    _run_worker()


if __name__ == "__main__":
    main()
