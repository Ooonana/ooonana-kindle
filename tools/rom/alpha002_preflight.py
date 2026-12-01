# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Alpha 002 read-only intake prerequisites, not an executable packaging lane.

Narrow adaptations of PR14 candidate_intake and PR18 posttrial_preflight.
No CLI, image writer, signer, SDK invocation, installer, or acceptance receipt.
A successful prerequisite check never authorizes image editing or installation.
"""
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import xml.etree.ElementTree as ET
import zipfile

import alpha002_boundary as boundary
import alpha002_runtime as runtime
import alpha002_inputs as safe
import candidate_intake as intake
import edit_image as rom

ROOT = rom.ROOT
REVIEW = ROOT / "tools/rom/manifests/posttrial-review.json"
HANDOFF = ROOT / "docs/ooonana/rom/sleep-render-handoff.json"
BRANDING = ROOT / "docs/ooonana/rom/alpha-002-branding-receipt.json"
SDK_LOCK = "c3abf1965a8f164428b97d0e14699bc2aeff6d60ee5c91becb80d1a13b55dc1b"
ART_SOURCE = "765508cb4e06ee11f487e1942af45a7a900b35cf"
ART_SHA = "484db1119f21e2a4448ada6592bd4f0e837d6d9e1b56150e4e8436376efe6607"
ART_BEFORE = "d705a0bb0a95936f8177b55c9e11489550266cbbfbabd8252e9e9b0411ce8627"
PACKAGE = "org.ooonana.inputmethod.english"
SOURCE = "apps/english-keyboard"
SOURCE_MANIFEST = SOURCE + "/AndroidManifest.xml"
SOURCE_BLOBS = {
    "AndroidManifest.xml": "13180053771caf01862cc371b3768153e0e4fb56",
    "README.md": "a1113d79c67d1bd9dddf2b5252343d143260277a",
    "res/values/strings.xml": "65477dd7c954bb3c6e8c58ee7ec08b3ca2838004",
    "res/xml/method.xml": "c66ed22dfd4de4d42cde702d4d507886a5cf5cd9",
    "src/org/ooonana/inputmethod/english/EnglishImeService.java": "90767662b40f708b5c43e4da991b12f7da3a2758",
    "src/org/ooonana/inputmethod/english/KeyLayout.java": "0ccf2fcf9ab3ba15f5f003c1b7a82f3798cca85f",
    "tests/org/ooonana/inputmethod/english/KeyLayoutTest.java": "9a2e625406572e1d47274b5e9a3423b093ff82c2",
    "tests/run-host.sh": "7759b8e06faf91324bda187307caf7d5c4f88257",
}
NS = "{http://schemas.android.com/apk/res/android}"
MAX_APK = 16 << 20
MAX_EXPANDED = 64 << 20


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return safe.canonical(obj)


def git(*args):
    return runtime.git_read(ROOT,*args)


def committed(path, expected=None, revision="HEAD"):
    entry=git("ls-tree",revision,"--",path)
    match=re.fullmatch(rb"100644 blob ([0-9a-f]{40})\t"+re.escape(path.encode())+rb"\n",entry)
    rom.need(match is not None,"exact committed regular file")
    blob=match.group(1).decode()
    rom.need(expected is None or blob==expected,"wrong evidence blob")
    size=int(git("cat-file","-s",blob))
    rom.need(0<=size<=1<<20,"committed blob size")
    data=git("cat-file","blob",blob)
    rom.need(len(data)==size,"committed blob length")
    if revision=="HEAD":
        rom.need(safe.read(ROOT/path,1<<20)==data,"worktree evidence changed")
    return data


def pinned_git_blob(path, expected):
    return committed(path,expected)


def require_ancestor(commit):
    rom.need(isinstance(commit,str) and re.fullmatch("[0-9a-f]{40}",commit),"exact commit required")
    git("merge-base","--is-ancestor",commit,"HEAD")
    # Retain the legacy gate as an additional check in the enforced namespace.
    runtime.isolated()
    intake.require_ancestor(commit)


def approved(path, keys, lane, item):
    raw=committed(path)
    value=safe.json_bytes(raw)
    rom.need(set(value)=={"schema",*keys} and type(value["schema"]) is int and value["schema"]==1 and
             all(type(value[k]) is list for k in keys) and lane in keys and
             any(boundary.same(item,v) for v in value[lane]),"exact typed committed approval absent")
    return value


def review(lane,item):
    approved(REVIEW.relative_to(ROOT).as_posix(),("signed_apks","sleep_assets"),lane,item)


def require_integration(lane,item):
    approved("tools/rom/manifests/integration-approvals.json",("system_apks","sleep_assets"),lane,item)
    runtime.isolated()
    intake.require_review(lane,item)


def sleep_prerequisites(asset, manifest):
    pinned_git_blob(HANDOFF.relative_to(ROOT).as_posix(),
                    "4f5d585fdd58672ac3fc0fedabc60ca730fb6993")
    pinned_git_blob(BRANDING.relative_to(ROOT).as_posix(),
                    "9338c3485b339c3aa0daacb14ccba31faf90a478")
    handoff = safe.json_bytes(safe.read(HANDOFF, 1 << 20))
    branding = safe.json_bytes(safe.read(BRANDING, 1 << 20))
    expected = {"schema": 1, "kind": "equal-size-runtime-asset",
                "base_raw_sha256": intake.ALPHA, "raw_bytes": rom.SYSTEM,
                "target": intake.SLEEP, "before_sha256": ART_BEFORE,
                "after_sha256": ART_SHA, "asset_commit": ART_SOURCE}
    rom.need(manifest == expected == handoff["proposed_manifest"] and
             handoff["approved_for_image_edit"] is False and
             branding["approved_for_image_edit"] is False and
             handoff["same_worker_repeat_verified"] is True and
             branding["same_worker_repeat_verified"] is True and
             handoff["source_commit"] == branding["source_commit"] == ART_SOURCE and
             handoff["render"] == branding["render"]["files"]["sleep-en.pgm"] and
             handoff["preview"] == branding["previews"]["sleep.png"],
             "exact historical artwork handoff")
    review("sleep_assets", {"manifest": manifest,
                           "render_handoff_sha256": canonical(handoff)})
    # Existing image-edit approval is independent; never repurpose a sidecar gate.
    require_integration("sleep_assets",manifest)
    require_ancestor(ART_SOURCE)  # Historical HOLD, unchanged legacy ancestry.
    rom.need(asset.is_file() and not asset.is_symlink() and
             asset.stat().st_size == 1552273, "sleep file")
    rom.checked(asset, 1552273, ART_SHA)
    data = safe.read(asset, 1552273, ART_SHA)
    intake.pgm(data)
    pixels = data[len(intake.PGM):]
    rom.need(sha(data) == ART_SHA and min(pixels) <= 32 and max(pixels) == 255 and
             pixels.count(255) >= len(pixels) // 2 and
             all(p == 255 for p in pixels[:1072 * 100]), "sleep pixels")
    return {"status": "HOLD", "prerequisites_checked": True,
            "image_written": False, "installable": False,
            "remaining": ["approved Alpha 002 editor and whole-image verification",
                          "same-checkout control and packaging"]}


def keyboard_source(checkout, build_source=None):
    rom.need(re.fullmatch(r"[0-9a-f]{40}", checkout) and
             git("rev-parse", "HEAD").decode().strip() == checkout,
             "exact current checkout required")
    entries = git("ls-tree", "-rz", checkout, "--", SOURCE).split(b"\0")
    observed = {}
    for entry in entries:
        if not entry:
            continue
        meta, path = entry.split(b"\t", 1)
        mode, kind, blob = meta.decode("ascii").split(" ")
        name = path.decode("ascii")
        rom.need(mode == "100644" and kind == "blob" and name.startswith(SOURCE + "/"),
                 "keyboard source type")
        observed[name[len(SOURCE)+1:]] = blob
    rom.need(observed == SOURCE_BLOBS, "keyboard source closure")
    material = {name: pinned_git_blob(SOURCE + "/" + name, blob)
                for name, blob in SOURCE_BLOBS.items()}
    safe.tree_bytes(ROOT / SOURCE, material)
    if build_source is not None:
        require_ancestor(build_source)
        historical = git("ls-tree", "-rz", build_source, "--", SOURCE).split(b"\0")
        rom.need(historical == entries, "build source tree differs from reviewed materialization")
        for name, value in material.items():
            rom.need(git("show", build_source + ":" + SOURCE + "/" + name) == value,
                     "build source bytes")
    data = material["AndroidManifest.xml"]
    root = ET.fromstring(data)
    rom.need(root.tag == "manifest" and root.get("package") == PACKAGE and
             root.get(NS+"versionCode") == "1" and root.get(NS+"versionName") == "0.1.0-alpha" and
             set(root.attrib) == {"package", NS+"versionCode", NS+"versionName"} and
             not any(e.tag.startswith("uses-permission") or e.tag in
                     ("permission", "permission-tree", "permission-group", "instrumentation",
                      "overlay", "uses-library", "provider", "receiver", "activity",
                      "activity-alias") for e in root.iter()), "keyboard source privileges")
    sdk = root.findall("uses-sdk")
    app = root.findall("application")
    rom.need(len(sdk) == len(app) == 1 and
             sdk[0].get(NS+"minSdkVersion") == sdk[0].get(NS+"targetSdkVersion") == "27" and
             not any(app[0].get(NS+k) is not None for k in
                     ("persistent", "debuggable", "testOnly", "permission")),
             "keyboard source API/component")
    services = app[0].findall("service")
    rom.need(len(services) == 1 and services[0].get(NS+"name") == ".EnglishImeService" and
             services[0].get(NS+"exported") == "true" and
             services[0].get(NS+"permission") == "android.permission.BIND_INPUT_METHOD",
             "keyboard binding permission")
    return sha(data)


def payload(path, signed):
    return safe.apk_payload(safe.read(path, MAX_APK), signed)


def keyboard_prerequisites(unsigned, signed, receipt, manifest, checkout,
                           terminal, trusted_terminal_sha256, authority_record=None, authority_signature=None):
    # Separate authenticated HQ channel required; no current production adapter.
    # The build SHA is an ancestor of the later approval checkout, never a
    # self-referential build receipt committed into its own source.
    rom.need(safe.hex256(trusted_terminal_sha256) and
             canonical(terminal) == trusted_terminal_sha256 and
             set(terminal) == {"schema", "kind", "source_commit", "run_id", "job_id",
                               "attempt", "receipt_sha256", "sdk_lock_sha256",
                               "compiler_blob", "job_log_sha256", "artifact_manifest_sha256"} and
             type(terminal["schema"]) is int and terminal["schema"] == 1 and
             terminal["kind"] == "hq-reviewed-keyboard-terminal-evidence" and
             type(terminal["attempt"]) is int and terminal["attempt"] == 1 and
             all(type(terminal[k]) is int and terminal[k] > 0 for k in ("run_id", "job_id")) and
             terminal["receipt_sha256"] == canonical(receipt) and
             terminal["sdk_lock_sha256"] == SDK_LOCK and
             terminal["compiler_blob"] == "c99f23bacf0955e7e9ae4abd66dc1533aca695ba" and
             safe.hex256(terminal["job_log_sha256"]) and safe.hex256(terminal["artifact_manifest_sha256"]),
             "independently reviewed terminal evidence required")
    boundary.require_signed(authority_record,authority_signature,
                            {"kind":"alpha002-keyboard-terminal-acceptance","terminal":terminal})
    build_source = terminal["source_commit"]
    require_ancestor(build_source)
    # Sidecar-only review; never populate or use the system APK insertion list.
    rom.need(set(manifest) == {"schema", "package", "bytes", "sha256",
                             "certificate_sha256", "source_commit", "version_code", "version_name"} and
             type(manifest["schema"]) is int and manifest["schema"] == 1 and
             manifest["package"] == PACKAGE and
             type(manifest["version_code"]) is int and manifest["version_code"] == 1 and
             manifest["version_name"] == "0.1.0-alpha" and
             manifest["source_commit"] == build_source and
             re.fullmatch(r"[0-9a-f]{64}", manifest["certificate_sha256"]),
             "keyboard-only sidecar manifest")
    fields = {"schema", "kind", "app", "package", "source_commit", "source_path",
              "requested_permissions", "source_manifest_sha256", "toolchain_lock_sha256",
              "toolchain", "bytes", "sha256", "compiler", "ephemeral_signing_smoke_pass",
              "distribution_signed", "hardware_verified"}
    rom.need(set(receipt) == fields and type(receipt["schema"]) is int and
             receipt["schema"] == 1 and receipt["kind"] == "unsigned-standalone-apk" and
             receipt["app"] == "english-keyboard" and receipt["package"] == PACKAGE and
             receipt["source_commit"] == build_source and receipt["source_path"] == SOURCE and
             receipt["requested_permissions"] == [] and
             receipt["toolchain_lock_sha256"] == SDK_LOCK and
             canonical(receipt["toolchain"]) == SDK_LOCK and
             receipt["ephemeral_signing_smoke_pass"] is True and
             receipt["distribution_signed"] is False and
             receipt["hardware_verified"] is False, "keyboard build receipt")
    compiler = receipt["compiler"]
    rom.need(isinstance(compiler, dict) and
             compiler.get("stub_sha256") == "f0404cf634498aec268ad9a3967b5ae8f0005280de0504e264a2a65b8f19745e" and
             compiler.get("stub_definitions_excluded") is True and
             compiler.get("unlowered_lambda_bootstrap_excluded") is True and
             type(compiler.get("dex_class_count")) is int and compiler["dex_class_count"] > 0,
             "compiler isolation evidence")
    pinned_git_blob("tools/cloud/standalone-apk.py", "c99f23bacf0955e7e9ae4abd66dc1533aca695ba")
    review("signed_apks", {"build_receipt_sha256": canonical(receipt),
                          "signed_manifest": manifest, "terminal_evidence_sha256": trusted_terminal_sha256})
    rom.need(receipt["source_manifest_sha256"] == keyboard_source(checkout, build_source),
             "source manifest digest")
    observed = []
    for path, record in ((unsigned, receipt), (signed, manifest)):
        rom.need(type(record["bytes"]) is int and 0 < record["bytes"] <= MAX_APK and
                 safe.hex256(record["sha256"]), "APK identity")
        data = safe.read(path, MAX_APK, record["sha256"])
        rom.need(len(data) == record["bytes"], "APK length")
        observed.append(data)
    before, after = safe.apk_payload(observed[0], False), safe.apk_payload(observed[1], True)
    rom.need(before == after, "non-signature payload changed")
    for path, record in ((unsigned, receipt), (signed, manifest)):
        rom.need(safe.file_digest(path, MAX_APK) ==
                 {"bytes": record["bytes"], "sha256": record["sha256"]}, "APK changed")
    rom.need(receipt["source_manifest_sha256"] == keyboard_source(checkout, build_source), "source changed")
    # Terminal digest binds the reviewed record, not the authenticity of its
    # issuer; future authenticated authority and exact job log/artifact recheck
    # must be implemented before invocation. No caller assertion or smoke
    # certificate can establish actual signer trust.
    # Locked aapt/apksigner invocation, strict compiled manifest/permissions,
    # independently authenticated Actions receipt, collision and license review
    # are still mandatory. This function is not the final binary intake gate.
    return {"status": "HOLD", "payload_inventory_sha256": canonical(before),
            "api27_signature_verified": False, "image_written": False,
            "installation_authorized": False,
            "remaining": ["authenticated build receipt and immutable SDK tool closure",
                          "actual API27 signer and compiled manifest checks",
                          "signer/package collision and redistribution review"]}
