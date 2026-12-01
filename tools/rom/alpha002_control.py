# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Same-checkout control evidence verifier; no network or workflow invocation.

The independent HQ digest must arrive through a separately authenticated channel.
Caller-supplied JSON/digests alone do not establish HQ authority. No current
production adapter supplies this trust input; this module is source-only.
"""
import re
import base64
import alpha002_delivery as delivery
import alpha002_admission as native
import alpha002_observation as observation
import alpha002_runtime as runtime

import alpha002_boundary as boundary
import alpha002_artwork as art
import alpha002_inputs as safe
import alpha002_preflight as pre

OWNER = 155229451
REPO = 1473245948
WORKFLOW = native.WORKFLOWS["control"]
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
           render_receipt, composition_sha, environment_sha, artwork,
           authority_record=None, authority_signature=None):
    """Pure validation of actual future terminal evidence.

    The independent approval binds exact raw log bytes, canonical metadata,
    render receipt and expected checkout/workflow identity. A supplied digest
    is not itself evidence that the caller is authorized.
    """
    safe.need(re.fullmatch("[0-9a-f]{40}", checkout) and
              safe.hex256(trusted_digest) and safe.canonical(approval) == trusted_digest,
              "independently authenticated control approval required")
    runtime.prior_acceptance({"kind":"alpha002-control-terminal-acceptance","checkout":checkout,
                             "approval_sha256":trusted_digest,"artwork_review_sha256":artwork["review_sha256"],
                             "composition_sha256":composition_sha,"environment_sha256":environment_sha})
    keys = {"schema", "kind", "checkout", "workflow_path", "workflow_id", "workflow_blob",
            "run_id", "job_id", "run_sha256", "jobs_sha256", "artifacts_sha256",
            "log_sha256", "render_receipt_sha256","supervisor_terminal_sha256","build_tools_sha256"}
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
              run["head_branch"] == "main" and run["path"].split("@")[0] == WORKFLOW and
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
    supervisor=marker(log,"ALPHA002_SUPERVISOR_TERMINAL")
    safe.need(set(supervisor)=={"record","observed","exec_trace","worker_sha256","ended_unix",
                               "scratch_removed","cgroup_removed","retained_artifacts","production_authorized",
                               "archive","qemu_binding"} and
              safe.canonical(supervisor)==approval["supervisor_terminal_sha256"] and
              supervisor["scratch_removed"] is True and supervisor["cgroup_removed"] is True and
              type(supervisor["retained_artifacts"]) is int and supervisor["retained_artifacts"]==0 and supervisor["production_authorized"] is False,
              "independent prior control supervisor terminal")
    stage=native.terminal_scope(supervisor["record"],supervisor["observed"],run,jobs,
                marker(log,"ALPHA002_STAGE_ADMISSION"),supervisor["ended_unix"],"control",checkout,
                composition_sha,environment_sha)
    safe.need(stage["workflow_blob"]==approval["workflow_blob"] and
              pre.sha(observation.build_worker_bytes(log_bytes))==supervisor["worker_sha256"],
              "prior control workflow and complete worker transcript")
    evidence = marker(log, "REFERENCE_REPACK_EVIDENCE")
    result = marker(log, "REFERENCE_CONTROL_REPACK_PASS")
    actual_render = marker(log, "ALPHA002_RENDER_EVIDENCE")
    safe.need(actual_render == render_receipt and safe.hex256(artwork["review_sha256"]),
              "actual control render evidence")
    art.receipt_shape(render_receipt, checkout, "control", artwork["source_commit"],
                      composition_sha, environment_sha, artwork)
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
    qemu=marker(log,"ALPHA002_QEMU_EVIDENCE")
    safe.need(set(qemu)=={"log_base64","log_sha256"} and type(qemu["log_base64"]) is str and
              len(qemu["log_base64"])<=2<<20,"control QEMU transcript")
    qemu_bytes=base64.b64decode(qemu["log_base64"],validate=True)
    qemu_verified=delivery.qemu_log(qemu_bytes,manifest)
    safe.need(qemu["log_sha256"]==qemu_verified["log_sha256"] and
              boundary.same(evidence["qemu"],qemu_verified),"control actual QEMU records")
    provenance=evidence["build_provenance"]
    safe.need(boundary.same(provenance,supervisor["exec_trace"]) and
              safe.canonical(provenance["tools"])==approval["build_tools_sha256"],
              "independent actual build trace")
    commands=evidence["build_commands"]
    scripts=["installer/build_unpack.py","installer/screens/render_screens.py",
             "boot/build_launcher.py","boot/build_launcher.py","installer/unpack/test_unpack.py"]
    safe.need(len(commands)==len(scripts),"mandatory build command set")
    for cmd,script in zip(commands,scripts):
        safe.need(set(cmd)=={"argv","script_sha256","stdout_sha256"} and len(cmd["argv"])>=3 and
                  cmd["argv"][2].endswith("/"+script) and
                  cmd["script_sha256"]==pre.sha(pre.committed(script)) and safe.hex256(cmd["stdout_sha256"]),
                  "actual build source identity")
    rows=observation.checked_build_trace(provenance,checkout,provenance["tools"],[x["argv"] for x in commands])
    unpack=evidence["unpacker"]; unpack_receipt=evidence["unpack_receipt"]
    observation.unpack_sources(unpack_receipt["sources_sha256"],
                               {path:pre.sha(pre.committed(path)) for path in observation.UNPACK_SOURCES})
    safe.need(unpack_receipt["schema"]==1 and unpack_receipt["binary"]=="pw3-unpack" and
              {k:unpack_receipt[k] for k in ("bytes","sha256")}==unpack and
              unpack_receipt["zstd_archive_sha256"]=="8c29e06cf42aacc1eafc4077ae2ec6c6fcb96a626157e0593d5e82a34fd403c1",
              "exact compiled unpacker receipt")
    observation.qemu_binding(evidence["qemu_binding"],manifest,unpack,rows,
                             provenance["tools"]["/usr/bin/qemu-arm-static"],qemu_verified["log_sha256"],commands[-1]["argv"])
    archive=marker(log,"ALPHA002_ARCHIVE_EVIDENCE")
    safe.need(set(archive)=={"inventory","manifest_base64","config_base64"} and
              len(archive["manifest_base64"])<=2<<20 and len(archive["config_base64"])<=32768,
              "actual archive evidence bound")
    manifest_bytes=base64.b64decode(archive["manifest_base64"],validate=True)
    config_bytes=base64.b64decode(archive["config_base64"],validate=True)
    expected_inventory=observation.package_inventory(evidence,manifest_bytes,config_bytes)
    from alpha002_packaging import FONTS
    safe.need(boundary.same(expected_inventory,archive["inventory"]) and
              result["bytes"]==observation.stored_archive_size(expected_inventory) and
              boundary.same(supervisor["archive"],{"inventory":expected_inventory,"sha256":result["sha256"],"bytes":result["bytes"]}) and
              boundary.same(supervisor["qemu_binding"],evidence["qemu_binding"]) and
              launcher["module_provenance"]==bindings and
              launcher["kernel_sha256"]==bindings["files"]["zImage"]["sha256"] and
              launcher["public_initramfs_sha256"]==bindings["files"]["public-initramfs.cpio.gz"]["sha256"] and
              pre.sha((launcher["cmdline"]+"\n").encode())==bindings["files"]["cmdline.txt"]["sha256"] and
              observation.file_id(config_bytes)==bindings["files"]["pw3-preinit-original.conf"] and
              launcher["data_path"]=="android/data.img" and launcher["data_size"]==1879048192 and
              launcher["installer"]["screens_manifest_sha256"]==pre.sha(manifest_bytes) and
              launcher["installer"]["screens_payload_name"]==name and
              launcher["installer"]["data_template_sha256"]==data["sha256"] and
              launcher["installer"]["boot_image_sha256"]==BOOT and
              launcher["installer"]["screen_fonts_sha256"]==FONTS and
              launcher["installer"]["version"]==manifest["version"] and
              launcher["installer"]["built_utc"]==manifest["built_utc"] and
              launcher["installer"]["data_format"]==manifest["data_format"]==1 and
              safe.hex256(launcher["installer"]["screens_sha256"]) and safe.hex256(launcher["helper_sha256"]),
              "complete control archive/compiled receipt")
    final = marker(log, "ALPHA002_CONTROL_TERMINAL_EVIDENCE")
    safe.need(set(final)=={"checkout","run_id","job_id","qemu_payload_checks","qemu_log_sha256",
                           "launcher_repeat_sha256","zip_readback_sha256","archive_inventory_sha256",
                           "build_provenance_sha256","cleanup_verified","production_authorized"} and
              safe.hex256(final["archive_inventory_sha256"]) and
              boundary.same(final,{"checkout":checkout,"run_id":run["id"],"job_id":job["id"],
                         "qemu_payload_checks":15,"qemu_log_sha256":qemu_verified["log_sha256"],
                         "launcher_repeat_sha256":result["launcher_sha256"],
                         "zip_readback_sha256":result["sha256"],
                         "archive_inventory_sha256":safe.canonical(expected_inventory),
                         "build_provenance_sha256":safe.canonical(provenance),
                         "cleanup_verified":True,"production_authorized":False}),
              "control terminal evidence")
    return {"checkout": checkout, "control_run_id": run["id"],
            "control_job_id": job["id"], "approval_sha256": trusted_digest,
            "control_receipt_sha256": safe.canonical(evidence),
            "artwork_review_sha256": artwork["review_sha256"]}
