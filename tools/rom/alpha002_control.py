# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Same-checkout control evidence verifier; no network or workflow invocation.

The independent HQ digest must arrive through a separately authenticated channel.
Caller-supplied JSON/digests alone do not establish HQ authority. No current
production adapter supplies this trust input; this module is source-only.
"""
import re

import alpha002_inputs as safe
import alpha002_preflight as pre

OWNER = 155229451
REPO = 1473245948
WORKFLOW = ".github/workflows/phase4-reference-build.yml"
RAW = "968ca8e2b358107a17757770f80cc4291809d9bda0657753b6b5c3e5de74371a"
PACKED = "497fc91910211839f83d1bff711ad05325fb6ad2778bcdd973feba58f054fc1f"
ORIGINAL_INCREMENTAL = "eng.builde.20261104.042050"
BOOT = "1cdfe692c99f8ce09b21668a71f2d97e9d70404829015b5e8710494b3775afbb"


def marker(log, name):
    # GitHub job logs may prefix lines with a timestamp. Do not search for
    # substrings in arbitrary shell echo / JSON / multiline records.
    prefix = r"(?:[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z )?"
    found = []
    for line in log.splitlines():
        match = re.fullmatch(prefix + re.escape(name) + r" (\{.*\})", line)
        if match:
            found.append(safe.json_bytes(match.group(1).encode()))
    safe.need(len(found) == 1, "absent/duplicate control marker " + name)
    return found[0]


def positive_id(value):
    return type(value) is int and value > 0


def verify(checkout, approval, trusted_digest, run, jobs, artifacts, log_bytes,
           render_receipt, composition_sha, environment_sha):
    """Pure validation of actual future terminal evidence.

    The independent approval binds exact raw log bytes, canonical metadata,
    render receipt and expected checkout/workflow identity. A supplied digest
    is not itself evidence that the caller is authorized.
    """
    safe.need(re.fullmatch("[0-9a-f]{40}", checkout) and
              safe.hex256(trusted_digest) and safe.canonical(approval) == trusted_digest,
              "independently authenticated control approval required")
    keys = {"schema", "kind", "checkout", "workflow_path", "workflow_id", "workflow_blob",
            "run_id", "job_id", "run_sha256", "jobs_sha256", "artifacts_sha256",
            "log_sha256", "render_receipt_sha256"}
    safe.need(set(approval) == keys and type(approval["schema"]) is int and
              approval["schema"] == 1 and approval["kind"] == "alpha002-control-acceptance" and
              approval["checkout"] == checkout and approval["workflow_path"] == WORKFLOW and
              all(positive_id(approval[k]) for k in ("workflow_id", "run_id", "job_id")) and
              re.fullmatch("[0-9a-f]{40}", approval["workflow_blob"]),
              "control approval scope")
    safe.need(pre.git("rev-parse", "HEAD").decode().strip() == checkout, "control checkout")
    pre.pinned_git_blob(WORKFLOW, approval["workflow_blob"])
    safe.need(isinstance(log_bytes, bytes) and 0 < len(log_bytes) <= 8 << 20 and
              all(safe.canonical(obj) == approval[field] for obj, field in
                  ((run, "run_sha256"), (jobs, "jobs_sha256"), (artifacts, "artifacts_sha256"),
                   (render_receipt, "render_receipt_sha256"))) and
              pre.sha(log_bytes) == approval["log_sha256"], "control evidence digest")
    safe.need(run["id"] == approval["run_id"] and run["workflow_id"] == approval["workflow_id"] and
              type(run["run_attempt"]) is int and run["run_attempt"] == 1 and
              run["event"] == "workflow_dispatch" and run["head_sha"] == checkout and
              run["head_branch"] == "main" and run["path"] == WORKFLOW and
              run["repository"]["id"] == run["head_repository"]["id"] == REPO and
              run["actor"]["id"] == run["triggering_actor"]["id"] == OWNER and
              run["status"] == "completed" and run["conclusion"] == "success",
              "exact terminal control run")
    safe.need(jobs["total_count"] == 1 and len(jobs["jobs"]) == 1, "control job count")
    job = jobs["jobs"][0]
    safe.need(job["id"] == approval["job_id"] and job["run_id"] == run["id"] and
              type(job["run_attempt"]) is int and job["run_attempt"] == 1 and
              job["head_sha"] == checkout and job["name"] == "Reference control" and
              job["status"] == "completed" and job["conclusion"] == "success",
              "exact terminal control job")
    steps = job["steps"]
    for step in ("Confirm exact reviewed checkout before downloads",
                 "Render prospective sleep artwork", "Rebuild and verify installer"):
        matches = [x for x in steps if x["name"] == step]
        safe.need(len(matches) == 1 and matches[0]["status"] == "completed" and
                  matches[0]["conclusion"] == "success", "mandatory control step")
    safe.need(artifacts == {"total_count": 0, "artifacts": []}, "unexpected control artifacts")
    log = log_bytes.decode("utf-8", errors="strict")
    evidence = marker(log, "REFERENCE_REPACK_EVIDENCE")
    result = marker(log, "REFERENCE_CONTROL_REPACK_PASS")
    actual_render = marker(log, "ALPHA002_RENDER_EVIDENCE")
    safe.need(actual_render == render_receipt and
              render_receipt == {"schema": 1, "kind": "alpha002-prospective-sleep-render",
                                 "checkout": checkout, "stage": "control",
                                 "source_commit": "72ed339826ffd9804d0af70475451fba2cf8421b",
                                 "composition_sha256": composition_sha,
                                 "environment_sha256": environment_sha,
                                 "asset_sha256": pre.ART_SHA, "bytes": 1552273,
                                 "repeat_sha256": pre.ART_SHA},
              "control fresh render evidence")
    safe.need(evidence["schema"] == 1 and evidence["kind"] == "reference-derived-control-repack" and
              evidence["source_commit"] == checkout and
              evidence["upstream_system_sha256"] == evidence["raw_sha256"] == RAW and
              evidence["aosp_compiled"] is False and evidence["kernel_compiled"] is False and
              evidence["physical_boot_verified"] is False and evidence["functional_changes"] is False and
              evidence["image_edit_receipt"] is None and evidence["independent_image_verification"] is None and
              evidence["identity"] is None and evidence["boot_image_sha256"] == BOOT,
              "control reference provenance")
    bindings = evidence["reference_bindings"]
    safe.need(bindings["independently_compiled"] is False and bindings["contains_device_data"] is False and
              bindings["upstream_launcher_sha256"] ==
              "20a7f7e86860ccdb35d05cadf9d7e15e8c3204e952bebff94c828e28401c8ac1" and
              bindings["release_fields"]["system"] == {"bytes": 536870912, "sha256": RAW} and
              bindings["release_fields"]["packed"] == {"bytes": 190831781, "sha256": PACKED},
              "original control bindings")
    manifest = evidence["manifest"]
    version = "phase4-" + checkout[:12] + "-control"
    name = "readom-system-" + version + ".img.zst"
    system = manifest["files"]["system"]
    safe.need(manifest["schema"] == 4 and manifest["version"] == version and
              system["name"] == name and system["bytes"] == 190831781 and
              system["sha256"] == PACKED and system["unpacked_bytes"] == 536870912 and
              system["unpacked_sha256"] == RAW and manifest["boot_image_sha256"] == BOOT,
              "control payload identity")
    data = manifest["files"]["data"]
    safe.need(data["sha256"] == "ed2c9c44393c9ac7768854567e6729c5d3d46939f9460e2c1008bc9c98fb2b2c" and
              data["unpacked_sha256"] == "414954ac6c405972fb6f6549cbeac94f596ad3785e2b62a26d3f47e1bbef065e" and
              data["unpacked_bytes"] == 1879048192 and type(data["bytes"]) is int and data["bytes"] > 0 and
              data["name"] == "readom-data-" + version + ".img.zst" and
              bindings["release_fields"]["template"] == {"bytes": data["bytes"], "sha256": data["sha256"]} and
              bindings["release_fields"]["data"] == {"bytes": data["unpacked_bytes"], "sha256": data["unpacked_sha256"]},
              "control data template")
    url = "https://github.com/Ooonana/ooonana-kindle/releases/download/" + version + "/" + name
    launcher = evidence["launcher_receipt"]
    identity = evidence["compiled_release_identity"]
    safe.need(launcher["schema"] == 2 and launcher["kind"] == "reference-derived-launcher-source-compiled" and
              launcher["contains_device_data"] is False and
              launcher["installer"]["payload"] == {k: system[k] for k in ("name", "bytes", "sha256")} and
              launcher["installer"]["build_incremental"] == identity["incremental"] == ORIGINAL_INCREMENTAL and
              identity["version"] == version and identity["payload_name"] == name and
              identity["urls"] == launcher["installer"]["payload_urls"] == [url] and
              identity["template_sha256"] == manifest["files"]["data"]["sha256"] and
              identity["ca_sha256"] == "a41b5d356aea97a529fe27e0f7316d2f9d946d75927476cf9cf1b90637d00505",
              "control compiled identity")
    safe.need(set(result) == {"archive", "bytes", "sha256", "system_sha256", "launcher_sha256"} and
              result["archive"] == version + "-NOT-A-RELEASE.zip" and
              type(result["bytes"]) is int and 0 < result["bytes"] <= 220 << 20 and
              safe.hex256(result["sha256"]) and safe.hex256(result["launcher_sha256"]) and
              result["system_sha256"] == RAW and result["launcher_sha256"] == launcher["launcher_sha256"],
              "control result binding")
    # Future driver must emit this distinct actual verification marker after the
    # original 15/15 QEMU suite, two equal launcher builds and ZIP readback.
    final = marker(log, "ALPHA002_CONTROL_TERMINAL_EVIDENCE")
    safe.need(final == {"checkout": checkout, "run_id": run["id"], "job_id": job["id"],
                        "qemu_payload_checks": 15, "launcher_repeat_sha256": result["launcher_sha256"],
                        "zip_readback_sha256": result["sha256"],
                        "cleanup_verified": True, "production_authorized": False},
              "control terminal evidence")
    return {"checkout": checkout, "control_run_id": run["id"],
            "control_job_id": job["id"], "approval_sha256": trusted_digest,
            "control_receipt_sha256": safe.canonical(evidence)}
