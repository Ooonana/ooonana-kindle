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
    return sha(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def pinned_git_blob(path, expected):
    # Read only the exact versioned evidence in HEAD, not a mutable caller file.
    data = git("show", "HEAD:" + path)
    rom.need(git("rev-parse", "HEAD:" + path).decode().strip() == expected,
             "wrong evidence blob")
    rom.need((ROOT / path).read_bytes() == data, "worktree evidence changed")
    return data


def review(lane, item):
    # Both review lists deliberately empty. Exact committed approval only.
    path = REVIEW.relative_to(ROOT).as_posix()
    raw = git("show", "HEAD:" + path)
    rom.need(REVIEW.read_bytes() == raw, "uncommitted review")
    value = rom.read_manifest(REVIEW)
    rom.need(set(value) == {"schema", "signed_apks", "sleep_assets"} and
             type(value["schema"]) is int and value["schema"] == 1 and
             all(isinstance(value[k], list) for k in ("signed_apks", "sleep_assets")),
             "review schema")
    rom.need(lane in ("signed_apks", "sleep_assets") and
             item in value[lane], "exact post-trial review absent")


def sleep_prerequisites(asset, manifest):
    pinned_git_blob(HANDOFF.relative_to(ROOT).as_posix(),
                    "4f5d585fdd58672ac3fc0fedabc60ca730fb6993")
    pinned_git_blob(BRANDING.relative_to(ROOT).as_posix(),
                    "9338c3485b339c3aa0daacb14ccba31faf90a478")
    handoff = rom.read_manifest(HANDOFF)
    branding = rom.read_manifest(BRANDING)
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
    approval = "tools/rom/manifests/integration-approvals.json"
    rom.need((ROOT / approval).read_bytes() == git("show", "HEAD:" + approval),
             "uncommitted integration approval")
    intake.require_review("sleep_assets", manifest)
    intake.require_ancestor(ART_SOURCE)  # Known HOLD on a single-parent main successor.
    rom.need(asset.is_file() and not asset.is_symlink() and
             asset.stat().st_size == 1552273, "sleep file")
    rom.checked(asset, 1552273, ART_SHA)
    data = asset.read_bytes()
    intake.pgm(data)
    pixels = data[len(intake.PGM):]
    rom.need(sha(data) == ART_SHA and min(pixels) <= 32 and max(pixels) == 255 and
             pixels.count(255) >= len(pixels) // 2 and
             all(p == 255 for p in pixels[:1072 * 100]), "sleep pixels")
    return {"status": "HOLD", "prerequisites_checked": True,
            "image_written": False, "installable": False,
            "remaining": ["approved Alpha 002 editor and whole-image verification",
                          "same-checkout control and packaging"]}


def keyboard_source(checkout):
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
    data = pinned_git_blob(SOURCE_MANIFEST, SOURCE_BLOBS["AndroidManifest.xml"])
    root = ET.fromstring(data)
    rom.need(root.tag == "manifest" and root.get("package") == PACKAGE and
             root.get(NS+"versionCode") == "1" and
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
    # Adapt PR18's payload comparison; bounded, no extraction.
    rom.need(path.is_file() and not path.is_symlink() and
             0 < path.stat().st_size <= MAX_APK, "APK file")
    entries, names = {}, set()
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        rom.need(0 < len(members) <= 1024 and
                 sum(i.file_size for i in members) <= MAX_EXPANDED, "APK expansion")
        for info in members:
            name = info.filename
            typ = stat.S_IFMT(info.external_attr >> 16)
            rom.need(name not in names and not name.startswith(("/", "lib/")) and
                     "\\" not in name and all(p not in ("", ".", "..") for p in
                     name.rstrip("/").split("/")) and not info.flag_bits & 1 and
                     typ in (0, stat.S_IFREG, stat.S_IFDIR) and
                     (typ != stat.S_IFDIR or info.is_dir()) and
                     not name.lower().endswith((".so", ".odex", ".vdex", ".oat")),
                     "unsafe APK member")
            names.add(name)
            sig = re.fullmatch(r"META-INF/(?:MANIFEST\.MF|[A-Za-z0-9_-]+\.(?:SF|RSA|DSA|EC))", name)
            if sig:
                rom.need(signed and not info.is_dir(), "unsigned contains signer material")
                continue
            if not info.is_dir():
                data = archive.read(info)
                rom.need(len(data) == info.file_size, "APK member length")
                entries[name] = {"sha256": sha(data), "bytes": len(data)}
    rom.need({"AndroidManifest.xml", "classes.dex", "resources.arsc"} <= set(entries),
             "compiled APK payload absent")
    return entries


def keyboard_prerequisites(unsigned, signed, receipt, manifest, checkout):
    # Sidecar-only review; never populate or use the system APK insertion list.
    rom.need(set(manifest) == {"schema", "package", "bytes", "sha256",
                             "certificate_sha256", "source_commit", "version_code"} and
             type(manifest["schema"]) is int and manifest["schema"] == 1 and
             manifest["package"] == PACKAGE and
             type(manifest["version_code"]) is int and manifest["version_code"] == 1 and
             manifest["source_commit"] == checkout and
             re.fullmatch(r"[0-9a-f]{64}", manifest["certificate_sha256"]),
             "keyboard-only sidecar manifest")
    rom.need(receipt["schema"] == 1 and receipt["kind"] == "unsigned-standalone-apk" and
             receipt["app"] == "english-keyboard" and receipt["package"] == PACKAGE and
             receipt["source_commit"] == checkout and receipt["source_path"] == SOURCE and
             receipt["requested_permissions"] == [] and
             receipt["toolchain_lock_sha256"] == SDK_LOCK and
             canonical(receipt["toolchain"]) == SDK_LOCK and
             receipt["ephemeral_signing_smoke_pass"] is True and
             receipt["distribution_signed"] is False and
             receipt["hardware_verified"] is False, "keyboard build receipt")
    review("signed_apks", {"build_receipt_sha256": canonical(receipt),
                          "signed_manifest": manifest})
    rom.need(receipt["source_manifest_sha256"] == keyboard_source(checkout),
             "source manifest digest")
    for path, record in ((unsigned, receipt), (signed, manifest)):
        rom.need(type(record["bytes"]) is int and 0 < record["bytes"] <= MAX_APK and
                 path.is_file() and not path.is_symlink(), "APK size/type")
        rom.checked(path, record["bytes"], record["sha256"])
    before, after = payload(unsigned, False), payload(signed, True)
    rom.need(before == after, "non-signature payload changed")
    rom.checked(unsigned, receipt["bytes"], receipt["sha256"])
    rom.checked(signed, manifest["bytes"], manifest["sha256"])
    # No caller assertions or smoke certificate can establish actual signer trust.
    # Locked aapt/apksigner invocation, strict compiled manifest/permissions,
    # independently authenticated Actions receipt, collision and license review
    # are still mandatory. This function is not the final binary intake gate.
    return {"status": "HOLD", "payload_inventory_sha256": canonical(before),
            "api27_signature_verified": False, "image_written": False,
            "installation_authorized": False,
            "remaining": ["authenticated build receipt and immutable SDK tool closure",
                          "actual API27 signer and compiled manifest checks",
                          "signer/package collision and redistribution review"]}
