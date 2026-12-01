# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Alpha 002 scratch packaging preparation and actual compiled binding checks.

No CLI, workflow, download, signing, release or automatic execution. A future
independently authorized driver must authenticate the control digest, immutable
runner/tool closure, all job deadlines and resource limits before invoking this.
The old reference-repack entrypoint is unchanged.
"""
import base64
import importlib.util
import os
from pathlib import Path
import re
import shutil
import sys

import alpha002_runtime as runtime
import alpha002_delivery as delivery
import alpha002_compose as composition
import alpha002_control as control
import alpha002_inputs as safe
import alpha002_preflight as pre
import alpha002_render as renderer
import candidate_intake as intake
import edit_image as rom

ROOT = rom.ROOT
MAX_PACKAGE = 220 << 20
CA_SHA = "a41b5d356aea97a529fe27e0f7316d2f9d946d75927476cf9cf1b90637d00505"
ZSTD_SHA = "8c29e06cf42aacc1eafc4077ae2ec6c6fcb96a626157e0593d5e82a34fd403c1"
FONTS = {
    "NotoSansCJK-Regular.ttc": "aea63eb09eb66980e12511d9502bd9a3fc030ab8ae319afb9d43d2cc4bfbe494",
    "Roboto-Regular.ttf": "797e35f7f5d6020a5c6ea13b42ecd668bcfb3bbc4baa0e74773527e5b6cb3174",
    "Roboto-Medium.ttf": "7984aafeaf437899ce89b251d2875fc5048cb7d290152eac070239cca7ff726c",
}


def version(checkout, plan):
    safe.need(re.fullmatch("[0-9a-f]{40}", checkout) and plan == composition.expected_plan(),
              "package identity")
    return "phase4-" + checkout[:12] + "-a002-" + safe.canonical(plan)[:8]


def legacy():
    pre.pinned_git_blob("tools/cloud/reference-repack.py", "51eb137ae636a0372573e40dc943838861474167")
    pre.pinned_git_blob("tools/cloud/reference-bindings.py", "9e857892fd541e95d42d8bbf6e81594264fea88c")
    spec = importlib.util.spec_from_file_location("alpha002_reference_helpers",
                                                ROOT / "tools/cloud/reference-repack.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def verify_reference_pair(reference, scratch, helper):
    b = helper.b
    original = scratch / b.LAUNCHER
    packed = scratch / "reference.img.zst"
    safe.snapshot(reference / b.LAUNCHER, original, b.LAUNCHER_BYTES, b.LAUNCHER_SHA)
    safe.snapshot(reference / "readom-system-v0.1.0.img.zst", packed, b.PACKED_SIZE, b.PACKED_SHA)
    data, record = b.extract(original)
    safe.need(record["independently_compiled"] is False and record["contains_device_data"] is False,
              "original boot provenance")
    raw = scratch / "original.raw"
    safe.need(helper.bounded_unpack(packed, raw, b.RAW_SIZE, b.RAW_SHA) == b.RAW_SHA,
              "original decompression")
    helper.ext4_check(raw, b.RAW_SIZE)
    bindings = scratch / "bindings"
    bindings.mkdir(mode=0o700)
    for name, value in data.items():
        safe.need(re.fullmatch("[A-Za-z0-9_.-]+", name), "binding name")
        (bindings / name).write_bytes(value)
    template = bindings / "data-template.img.zst"
    data_raw = scratch / "data.raw"
    data_sha = helper.bounded_unpack(template, data_raw, b.DATA_SIZE,
                                    record["release_fields"]["data"]["sha256"])
    helper.ext4_check(data_raw, b.DATA_SIZE, empty=True)
    data_raw.unlink()
    return original, packed, raw, bindings, data, record, data_sha


def prepare(reference, ca, zstd, checkout, environment, closure, evidence, scratch, artwork_evidence):
    """Actual future preparation implementation (never invoked by current CI).

    Only scratch outputs. Compiled launcher/QEMU/retention remain a separate
    reviewed driver stage. Caller must not substitute untrusted digest authority.
    """
    runtime.admit("alpha-002",checkout,safe.canonical(composition.expected_plan()),safe.canonical(environment))
    safe.need(os.environ.get("GITHUB_ACTIONS") == "true" and
              os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
              os.environ.get("GITHUB_SHA") == checkout and os.geteuid() != 0,
              "hosted builder environment")
    safe.private_directory(scratch)
    safe.need(not list(scratch.iterdir()) and shutil.disk_usage(scratch).free >= 10 << 30,
              "fresh bounded scratch admission")
    plan = composition.checked_plan()
    artwork = composition.output_admission(plan, environment, checkout, artwork_evidence)
    accepted = control.verify(checkout=checkout, composition_sha=safe.canonical(plan),
                              environment_sha=safe.canonical(environment), artwork=artwork, **evidence)
    helper = legacy()
    # Fixed source-lock pins; provisioned bytes only, no downloads or tool install.
    ca_id = safe.file_digest(ca, 2 << 20)
    zstd_id = safe.file_digest(zstd, 16 << 20)
    safe.need(ca_id["sha256"] == CA_SHA and zstd_id["sha256"] == ZSTD_SHA, "package tool inputs")
    safe.snapshot(ca, scratch / "cacert.pem", ca_id["bytes"], CA_SHA)
    safe.snapshot(zstd, scratch / "zstd.tar.gz", zstd_id["bytes"], ZSTD_SHA)
    original, packed, raw, bindings, data, original_record, data_sha = verify_reference_pair(
        reference, scratch, helper)
    boot = helper.boot_hash(raw, scratch / "boot-original")
    modules = helper.module_hashes(raw, scratch / "modules-original")
    safe.need(boot == original_record["release_fields"]["boot_image_sha256"] == control.BOOT,
              "original ART")
    asset, render = renderer.render_twice(plan, environment, closure, checkout, "alpha-002", scratch, artwork_evidence)
    stage = scratch / "compose"
    stage.mkdir(mode=0o700)
    receipt = composition.compose(raw, asset, environment, render, checkout, stage, evidence, artwork_evidence)
    safe.need(receipt["control"] == accepted, "control identity changed")
    final = stage / "alpha002.raw"
    final_sha = receipt["raw_sha256"]
    safe.need(helper.boot_hash(final, scratch / "boot-final") == boot and
              helper.module_hashes(final, scratch / "modules-final") == modules and
              helper.launcher.build_incremental(final, final_sha) == composition.INCREMENTAL,
              "final ART/module/incremental binding")
    epoch = int(pre.git("show", "-s", "--format=%ct", checkout).decode().strip())
    manifest = helper.emit_manifest(final, final_sha, bindings / "data-template.img.zst",
                                    data_sha, boot, version(checkout, plan), epoch,
                                    scratch / "payload")
    system = manifest["files"]["system"]
    compressed = scratch / "payload" / system["name"]
    safe.need(system["unpacked_sha256"] == final_sha and system["unpacked_bytes"] == rom.SYSTEM and
              safe.file_digest(compressed, MAX_PACKAGE) ==
              {"bytes": system["bytes"], "sha256": system["sha256"]}, "payload manifest")
    unpacked = scratch / "payload-check.raw"
    safe.need(helper.bounded_unpack(compressed, unpacked, rom.SYSTEM, final_sha) == final_sha,
              "payload roundtrip")
    unpacked.unlink()
    conf = helper.b.fields(data["pw3-preinit-original.conf"].decode())
    conf["system_sha256"] = final_sha
    conf["system_size"] = str(rom.SYSTEM)
    (scratch / "pw3-preinit.conf").write_text("".join(f"{k}={v}\n" for k, v in conf.items()))
    fonts = scratch / "fonts"
    fonts.mkdir(mode=0o700)
    for name, digest in FONTS.items():
        helper.dump(raw, "/fonts/" + name, fonts / name)
        safe.need(safe.file_digest(fonts / name, 64 << 20)["sha256"] == digest, "released font pin")
    safe.need(safe.file_digest(raw, rom.SYSTEM)["sha256"] == rom.RAW_SHA and
              safe.file_digest(final, rom.SYSTEM)["sha256"] == final_sha and
              safe.file_digest(reference / helper.b.LAUNCHER, helper.b.LAUNCHER_BYTES)["sha256"] ==
              helper.b.LAUNCHER_SHA and
              safe.file_digest(reference / "readom-system-v0.1.0.img.zst", helper.b.PACKED_SIZE)["sha256"] ==
              helper.b.PACKED_SHA, "reference/image recheck")
    return {"status": "HOLD", "checkout": checkout, "control": accepted,
            "composition": receipt, "render": render, "manifest": manifest,
            "reference_bindings": original_record, "kernel_modules": modules,
            "installer_bound": False, "installable": False, "production_authorized": False}


def shell_helper(script, helper):
    marker = b"\n__PW3_FIRST_KERNEL_HELPER_BASE64__\n"
    safe.need(script.count(marker) == 1, "launcher helper marker")
    head, body = script.split(marker)
    lines = body.splitlines()
    safe.need(bool(lines) and all(len(line) == 76 for line in lines[:-1]) and
              0 < len(lines[-1]) <= 76, "launcher base64 framing")
    encoded = b"".join(lines)
    safe.need(base64.b64encode(helper) == encoded and base64.b64decode(encoded, validate=True) == helper and
              b"\nSELF=/mnt/us/documents/Readom.sh\n" in head and pre.sha(helper).encode() in head,
              "launcher embedded helper")
    return pre.sha(script)


def verify_compiled(scratch, checkout, prepared, environment, evidence, artwork_evidence):
    """Verify actual future compiled output, never accept a fabricated build receipt.

    This does not compile, perform QEMU, authorize release or authenticate the
    future driver. A complete final terminal/ZIP/QEMU gate is still required.
    """
    runtime.admit("alpha-002",checkout,safe.canonical(composition.expected_plan()),safe.canonical(environment))
    safe.private_directory(scratch)
    plan = composition.checked_plan()
    artwork = composition.output_admission(plan, environment, checkout, artwork_evidence)
    accepted = control.verify(checkout=checkout, composition_sha=safe.canonical(plan),
                              environment_sha=safe.canonical(environment), artwork=artwork, **evidence)
    safe.need(prepared["checkout"] == checkout and prepared["control"] == accepted and
              prepared["composition"]["artwork_review_sha256"] == artwork["review_sha256"], "prepared identity")
    helper = legacy()
    b = helper.b
    raw, alpha, final = (scratch / "compose" / name
                         for name in ("reference.raw", "alpha001.raw", "alpha002.raw"))
    asset = composition.rendered_asset(scratch / "sleep-en.pgm", plan, environment,
                                       prepared["render"], checkout, "alpha-002", artwork_evidence)
    manifest001 = safe.json_bytes(pre.pinned_git_blob(
        composition.ALPHA_MANIFEST, "a4a78f8d9ba48a8cb29b0f65dfdb80548348610d"))
    safe.need(safe.canonical(manifest001) == composition.ALPHA_MANIFEST_SHA, "Alpha001 manifest")
    import tempfile
    with tempfile.TemporaryDirectory(dir=scratch, prefix="verify-final-") as name:
        image = composition.verify_composition(raw, alpha, final, manifest001, asset, Path(name), artwork["asset_sha256"])
        boot = helper.boot_hash(final, Path(name) / "boot")
        modules = helper.module_hashes(final, Path(name) / "modules")
    safe.need(modules == prepared["kernel_modules"] and boot == control.BOOT and
              image["raw_sha256"] == prepared["composition"]["raw_sha256"], "image/ART/module identity")
    raw_sha = image["raw_sha256"]
    manifest_bytes = safe.read(scratch / "payload/manifest.json", 1 << 20)
    manifest = safe.json_bytes(manifest_bytes)
    safe.need(manifest == prepared["manifest"] and manifest["schema"] == 4 and
              manifest["version"] == version(checkout, plan) and manifest["data_format"] == 1 and
              manifest["boot_image_sha256"] == boot, "manifest identity")
    system, template = manifest["files"]["system"], manifest["files"]["data"]
    name = "readom-system-" + manifest["version"] + ".img.zst"
    safe.need(system["name"] == name and system["unpacked_sha256"] == raw_sha and
              system["unpacked_bytes"] == rom.SYSTEM and
              safe.file_digest(scratch / "payload" / name, MAX_PACKAGE) ==
              {"bytes": system["bytes"], "sha256": system["sha256"]}, "packed image binding")
    with tempfile.TemporaryDirectory(dir=scratch, prefix="verify-packed-") as name_tmp:
        safe.need(helper.bounded_unpack(scratch / "payload" / name, Path(name_tmp) / "raw", rom.SYSTEM, raw_sha) == raw_sha,
                  "independent packed/raw verification")
    safe.need(safe.file_digest(scratch / b.LAUNCHER, b.LAUNCHER_BYTES) ==
              {"bytes": b.LAUNCHER_BYTES, "sha256": b.LAUNCHER_SHA}, "original launcher identity")
    data, original = b.extract(scratch / b.LAUNCHER)
    safe.need(original == prepared["reference_bindings"] and
              template["name"] == "readom-data-" + manifest["version"] + ".img.zst" and
              safe.read(scratch / "payload" / template["name"], 64 << 20) ==
              data["data-template.img.zst"] and
              original["release_fields"]["template"] ==
              {"bytes": template["bytes"], "sha256": template["sha256"]} and
              original["release_fields"]["data"] ==
              {"bytes": template["unpacked_bytes"], "sha256": template["unpacked_sha256"]},
              "unchanged original data template")
    before = b.fields(data["pw3-preinit-original.conf"].decode())
    before["system_sha256"] = raw_sha
    before["system_size"] = str(rom.SYSTEM)
    conf = safe.read(scratch / "pw3-preinit.conf", 16384)
    safe.need(b.fields(conf.decode()) == before and
              safe.read(scratch / "cacert.pem", 2 << 20, CA_SHA), "preinit/CA binding")
    first = safe.read(scratch / "launcher/Readom.sh", 16 << 20)
    repeat = safe.read(scratch / "repeat/Readom.sh", 16 << 20)
    elf = safe.read(scratch / "launcher/helper", 16 << 20)
    safe.need(first == repeat and elf == safe.read(scratch / "repeat/helper", 16 << 20),
              "launcher reproducibility")
    launcher_sha = shell_helper(first, elf)
    safe.need(first == delivery.expected_shell(pre.committed("boot/launcher/launcher-template.sh"),elf),
              "exact generated launcher template")
    screens_bin = safe.read(scratch / "screens/screens.bin", 16 << 20)
    screens = safe.json_bytes(safe.read(scratch / "screens/build-result.json", 1 << 20))
    helper.launcher.validate_screen_binding(screens, manifest_bytes, screens_bin)
    symbols = b.elf_symbols(elf, {**b.SYMBOLS,"pw3_screens":"screens.bin"})
    safe.need(symbols["pw3_screens"]==screens_bin,"compiled screen symbol")
    for key in ("module_payload", "kernel_payload", "public_initramfs_payload", "pw3_data_template"):
        safe.need(symbols[key] == data[b.SYMBOLS[key]], "original boot binding")
    release = symbols["pw3_release"]
    expected = {"packed": {k: system[k] for k in ("bytes", "sha256")},
                "system": {"bytes": rom.SYSTEM, "sha256": raw_sha},
                "template": original["release_fields"]["template"],
                "data": original["release_fields"]["data"],
                "boot_image_sha256": boot, "built": manifest["built"]}
    safe.need(b.release_fields(release) == expected and elf.count(conf + b"\0")==1,
              "compiled release/config")
    identity = b.release_identity(elf, release)
    url = "https://github.com/Ooonana/ooonana-kindle/releases/download/" + manifest["version"] + "/" + name
    safe.need(identity == {"version": manifest["version"], "payload_name": name,
                           "incremental": composition.INCREMENTAL, "urls": [url],
                           "template_sha256": template["sha256"], "ca_sha256": CA_SHA},
              "actual compiled pointer bindings")
    receipt = safe.json_bytes(safe.read(scratch / "launcher/build-result.json", 1 << 20))
    other = safe.json_bytes(safe.read(scratch / "repeat/build-result.json", 1 << 20))
    safe.need(receipt == other and receipt["schema"] == 2 and
              receipt["kind"] == "reference-derived-launcher-source-compiled" and
              receipt["launcher_sha256"] == launcher_sha and receipt["helper_sha256"] == pre.sha(elf) and
              receipt["launcher_bytes"] == len(first) and receipt["contains_device_data"] is False and
              receipt["installer"]["payload"] == {"name": name, **expected["packed"]} and
              receipt["installer"]["build_incremental"] == composition.INCREMENTAL and
              receipt["installer"]["payload_urls"] == [url] and
              receipt["installer"]["boot_image_sha256"] == boot and
              receipt["installer"]["screens_manifest_sha256"] == pre.sha(manifest_bytes) and
              receipt["installer"]["screen_fonts_sha256"] == FONTS and
              receipt["installer"]["screens_payload_name"] == name and
              safe.file_digest(scratch / "screens/screens.bin", 16 << 20)["sha256"] ==
              receipt["installer"]["screens_sha256"], "actual launcher receipt/screen binding")
    safe.need(safe.file_digest(final, rom.SYSTEM)["sha256"] == raw_sha and
              safe.file_digest(scratch / "payload" / name, MAX_PACKAGE) == expected["packed"] and
              safe.read(scratch / "launcher/Readom.sh", 16 << 20) == first and
              safe.read(scratch / "repeat/Readom.sh", 16 << 20) == repeat and
              safe.read(scratch / "launcher/helper", 16 << 20) == elf and
              safe.read(scratch / "repeat/helper", 16 << 20) == elf,
              "compiled input recheck")
    return {"status": "HOLD", "raw_sha256": raw_sha, "launcher_sha256": launcher_sha,
            "helper_sha256": pre.sha(elf), "compiled_release_identity": identity,
            "installer_bindings_checked": True, "qemu_verified": False, "zip_verified": False,
            "independently_compiled": False, "kernel_compiled": False, "aosp_compiled": False,
            "hardware_verified": False, "installable": False, "production_authorized": False}
