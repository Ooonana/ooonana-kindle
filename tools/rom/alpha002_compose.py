# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Isolated Alpha 002 composition. No CLI or workflow integration."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import tempfile

import alpha002_inputs as safe
import alpha002_preflight as pre
import candidate_intake as intake
import edit_image as rom

ROOT = rom.ROOT
SOURCE = "72ed339826ffd9804d0af70475451fba2cf8421b"
SVG = "docs/ooonana/branding/art/sleep.svg"
RENDERER = "docs/ooonana/branding/render_runtime.py"
PLAN = ROOT / "tools/rom/manifests/alpha-002-composition.json"
INCREMENTAL = "ooonana.alpha.000100.00002"
ALPHA_MANIFEST = "tools/rom/manifests/alpha-001.json"
ALPHA_MANIFEST_SHA = "db0a9c875565a3edd291d5621514a6f07fff4a710caad3408d204656be96534b"
ALPHA_PROP_SHA = "40a7438cfa50511996e675fbb19216bc4998758f40ad7f2f3bc6623764fb79ba"
PGM_BYTES = 1552273


def expected_plan():
    return {"schema": 1, "kind": "alpha-002-composition",
            "reference_raw_sha256": rom.RAW_SHA, "alpha001_raw_sha256": intake.ALPHA,
            "alpha001_manifest_sha256": ALPHA_MANIFEST_SHA, "raw_bytes": rom.SYSTEM,
            "incremental_before": rom.ALPHA_INCREMENTAL, "incremental_after": INCREMENTAL,
            "sleep": {"schema": 1, "kind": "equal-size-runtime-asset",
                      "base_raw_sha256": intake.ALPHA, "raw_bytes": rom.SYSTEM,
                      "target": intake.SLEEP, "before_sha256": pre.ART_BEFORE,
                      "after_sha256": pre.ART_SHA, "asset_commit": SOURCE},
            "render_source": {"commit": SOURCE, "svg": SVG,
                              "svg_blob": "2735ad1082075f10712e71cee326ce0f6e3821b",
                              "renderer": RENDERER,
                              "renderer_blob": "ad2055dbf208ef5532b951f23617a830ff878801"},
            "historical_render_commit": pre.ART_SOURCE}


def checked_plan():
    plan = safe.json_bytes(safe.read(PLAN, 16384))
    safe.need(plan == expected_plan() and type(plan["schema"]) is int and
              safe.read(PLAN, 16384) == pre.git("show", "HEAD:" + PLAN.relative_to(ROOT).as_posix()),
              "exact committed composition plan")
    return plan


def source_provenance(plan):
    safe.need(plan == expected_plan(), "composition plan")
    # This is a real ancestor, unlike the historical branch render commit.
    # Neither the historical receipt nor the original sleep lane is modified.
    intake.require_ancestor(SOURCE)
    handoff = safe.json_bytes(pre.pinned_git_blob(
        pre.HANDOFF.relative_to(ROOT).as_posix(), "4f5d585fdd58672ac3fc0fedabc60ca730fb6993"))
    evidence = safe.json_bytes(pre.pinned_git_blob(
        pre.BRANDING.relative_to(ROOT).as_posix(), "9338c3485b339c3aa0daacb14ccba31faf90a478"))
    safe.need(handoff["source_commit"] == evidence["source_commit"] == pre.ART_SOURCE and
              handoff["approved_for_image_edit"] is False and evidence["approved_for_image_edit"] is False and
              handoff["same_worker_repeat_verified"] is True and evidence["same_worker_repeat_verified"] is True,
              "historical evidence")
    for name, blob, digest in ((SVG, plan["render_source"]["svg_blob"], handoff["render"]["source_sha256"]),
                               (RENDERER, plan["render_source"]["renderer_blob"], handoff["renderer_source_sha256"])):
        current = pre.pinned_git_blob(name, blob)
        safe.need(pre.git("rev-parse", SOURCE + ":" + name).decode().strip() == blob and
                  pre.git("show", SOURCE + ":" + name) == current and pre.sha(current) == digest,
                  "prospective source differs from authenticated ancestor")
    return handoff


def render_admission(plan, environment):
    # Approval must precede render, and cannot contain a self-referential HEAD.
    # An independently reviewed complete render environment manifest is required;
    # this module does not provision/attest the host or launch a renderer.
    handoff = source_provenance(plan)
    safe.need(set(environment) == {"schema", "kind", "source_commit", "tools", "fonts",
                                   "closure_sha256", "adapter_sha256"} and
              type(environment["schema"]) is int and environment["schema"] == 1 and
              environment["kind"] == "alpha002-render-environment" and
              environment["source_commit"] == SOURCE and
              environment["tools"] == handoff["tools_sha256"] and
              environment["fonts"] == handoff["fonts"] and
              safe.hex256(environment["closure_sha256"]) and
              safe.hex256(environment["adapter_sha256"]),
              "render environment identity")
    record = {"kind": "alpha002-prospective-render", "composition_sha256": safe.canonical(plan),
              "environment_sha256": safe.canonical(environment),
              "historical_handoff_sha256": safe.canonical(handoff)}
    pre.review("sleep_assets", record)
    path = "tools/rom/manifests/integration-approvals.json"
    safe.need(safe.read(ROOT / path, 1 << 20) == pre.git("show", "HEAD:" + path),
              "uncommitted integration approvals")
    intake.require_review("sleep_assets", plan["sleep"])
    intake.require_ancestor(plan["sleep"]["asset_commit"])
    return record


def rendered_asset(asset, plan, environment, receipt, checkout, stage):
    admission = render_admission(plan, environment)
    safe.need(re.fullmatch("[0-9a-f]{40}", checkout) and
              pre.git("rev-parse", "HEAD").decode().strip() == checkout and
              stage in ("control", "alpha-002"), "render checkout/stage")
    expected = {"schema": 1, "kind": "alpha002-prospective-sleep-render",
                "checkout": checkout, "stage": stage, "source_commit": SOURCE,
                "composition_sha256": admission["composition_sha256"],
                "environment_sha256": admission["environment_sha256"],
                "asset_sha256": pre.ART_SHA, "bytes": PGM_BYTES,
                "repeat_sha256": pre.ART_SHA}
    safe.need(receipt == expected and type(receipt["schema"]) is int and
              type(receipt["bytes"]) is int, "fresh render receipt")
    data = safe.read(asset, PGM_BYTES, pre.ART_SHA)
    intake.pgm(data)
    pixels = data[len(intake.PGM):]
    safe.need(min(pixels) <= 32 and max(pixels) == 255 and
              pixels.count(255) >= len(pixels) // 2 and
              all(p == 255 for p in pixels[:1072 * 100]), "sleep pixels")
    # Caller/driver must independently authenticate that receipt from actual
    # execution; equality to this shape alone is never execution evidence.
    return data


def incremental(data):
    safe.need(b"\0" not in data and b"\r" not in data and data.endswith(b"\n"),
              "property encoding")
    before = intake.props(data)
    safe.need(before.get("ro.product.locale") == "en-US" and
              bool(before.get("ro.build.fingerprint")) and
              before.get("ro.build.version.incremental") == rom.ALPHA_INCREMENTAL,
              "Alpha001 properties")
    prefix = b"ro.build.version.incremental="
    old = prefix + rom.ALPHA_INCREMENTAL.encode() + b"\n"
    new = prefix + INCREMENTAL.encode() + b"\n"
    lines = data.splitlines(keepends=True)
    matches = [i for i, line in enumerate(lines) if line.lstrip().startswith(prefix)]
    safe.need(len(matches) == 1 and lines[matches[0]] == old and len(old) == len(new) and
              re.fullmatch(r"[\x21-\x7e]{1,40}", INCREMENTAL), "incremental-only edit")
    lines[matches[0]] = new
    result = b"".join(lines)
    after = intake.props(result)
    safe.need(after == dict(before, **{"ro.build.version.incremental": INCREMENTAL}) and
              len(result) == len(data), "property preservation")
    return result


def ranges(layout, data):
    bs, blocks, _, _ = layout
    result = [(offset, data[i * bs:(i + 1) * bs]) for i, offset in enumerate(blocks)]
    safe.need(all(chunk and offset >= bs and offset + len(chunk) <= rom.SYSTEM
                  for offset, chunk in result), "range bounds")
    return result


def nonoverlap(items):
    end = 0
    for offset, data in sorted(items):
        safe.need(offset >= end and bool(data), "overlapping target ranges")
        end = offset + len(data)


def verify_composition(original, alpha, final, manifest, asset, work):
    # Independent verification reconstructs both allowed unions from pinned inputs.
    safe.need(safe.file_digest(original, rom.SYSTEM) == {"bytes": rom.SYSTEM, "sha256": rom.RAW_SHA} and
              safe.file_digest(alpha, rom.SYSTEM) == {"bytes": rom.SYSTEM, "sha256": intake.ALPHA},
              "base identity")
    initial = safe.file_digest(final, rom.SYSTEM)
    safe.need(initial["bytes"] == rom.SYSTEM, "candidate geometry")
    a = rom.verify_existing(original, manifest, alpha, rom.RAW_SHA, rom.SYSTEM)
    safe.need(a["raw_sha256"] == intake.ALPHA, "Alpha001 independent reproduction")
    prop0 = rom.read_file(original, work)
    prop1 = rom.read_file(alpha, work)
    safe.need(pre.sha(prop1) == ALPHA_PROP_SHA, "Alpha001 build.prop digest")
    prop2 = incremental(prop1)
    sleep0 = intake.read_target(original, work)
    sleep1 = intake.read_target(alpha, work)
    safe.need(sleep0 == sleep1 and pre.sha(sleep1) == pre.ART_BEFORE, "sleep base")
    intake.pgm(sleep1)
    intake.pgm(asset)
    safe.need(pre.sha(asset) == pre.ART_SHA and len(asset) == len(sleep1), "sleep result")
    p0, p1 = rom.layout(original, prop0), rom.layout(alpha, prop1)
    s0, s1 = intake.asset_layout(original, sleep0), intake.asset_layout(alpha, sleep1)
    safe.need(p0 == p1 and s0 == s1, "derived base mapping/metadata")
    # Reject even a block-level cross-file alias; byte-range checks alone are not enough.
    safe.need(p1[0] == s1[0] and not set(p1[1]).intersection(s1[1]), "target block alias")
    union = ranges(p1, prop2) + ranges(s1, asset)
    nonoverlap(union)
    rom.exact_diff(alpha, final, union)
    rom.exact_diff(original, final, ranges(p0, prop2) + ranges(s0, asset))
    safe.need(rom.read_file(final, work) == prop2 and intake.read_target(final, work) == asset and
              rom.layout(final, prop2) == p1 and intake.asset_layout(final, asset) == s1,
              "final data/mapping/metadata")
    rom.fsck(final)
    rom.checked(original, rom.SYSTEM, rom.RAW_SHA)
    rom.checked(alpha, rom.SYSTEM, intake.ALPHA)
    final_id = safe.file_digest(final, rom.SYSTEM)
    safe.need(final_id == initial and final_id["bytes"] == rom.SYSTEM and final_id["sha256"] not in (rom.RAW_SHA, intake.ALPHA),
              "final identity")
    return {"schema": 1, "kind": "alpha002-composed-image", "base_raw_sha256": rom.RAW_SHA,
            "alpha001_raw_sha256": intake.ALPHA, "raw_sha256": final_id["sha256"],
            "raw_bytes": rom.SYSTEM, "incremental": INCREMENTAL,
            "sleep_sha256": pre.ART_SHA, "whole_image_diff_verified": True,
            "filesystem_metadata_unchanged": True, "apk_bytes_unchanged": True,
            "installer_bound": False, "installable": False, "hardware_verified": False}


def compose(reference, asset, environment, render_receipt, checkout, scratch, control_evidence):
    """Future authorized scratch-only operation; never called by current workflows.

    Requires exclusive trusted runner namespace and separately authenticated
    actual render evidence. No device access or persistent artifact publication.
    """
    safe.private_directory(scratch)
    safe.need(shutil.disk_usage(scratch).free >= 4 * rom.SYSTEM + (128 << 20), "scratch space")
    plan = checked_plan()
    import alpha002_control
    control = alpha002_control.verify(checkout=checkout, composition_sha=safe.canonical(plan),
                                      environment_sha=safe.canonical(environment), **control_evidence)
    data = rendered_asset(asset, plan, environment, render_receipt, checkout, "alpha-002")
    manifest = safe.json_bytes(pre.pinned_git_blob(ALPHA_MANIFEST, "a4a78f8d9ba48a8cb29b0f65dfdb80548348610d"))
    safe.need(safe.canonical(manifest) == ALPHA_MANIFEST_SHA, "Alpha001 manifest")
    intake.require_ancestor(manifest["asset_commit"])
    original, alpha, final = (scratch / name for name in ("reference.raw", "alpha001.raw", "alpha002.raw"))
    safe.snapshot(reference, original, rom.SYSTEM, rom.RAW_SHA)
    rom.edit_image(original, manifest, alpha, rom.RAW_SHA, rom.SYSTEM)
    rom.checked(alpha, rom.SYSTEM, intake.ALPHA)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="composition-") as d:
        work = Path(d)
        rom.verify_existing(original, manifest, alpha, rom.RAW_SHA, rom.SYSTEM)
        prop = rom.read_file(alpha, work)
        prior = intake.read_target(alpha, work)
        safe.need(pre.sha(prop) == ALPHA_PROP_SHA and pre.sha(prior) == pre.ART_BEFORE,
                  "exact Alpha001 inputs")
        p, s = rom.layout(alpha, prop), intake.asset_layout(alpha, prior)
        safe.need(p[0] == s[0] and not set(p[1]).intersection(s[1]), "target block alias")
        union = ranges(p, incremental(prop)) + ranges(s, data)
        nonoverlap(union)
        staged = work / "candidate.raw"
        safe.snapshot(alpha, staged, rom.SYSTEM, intake.ALPHA)
        with staged.open("r+b") as stream:
            for offset, chunk in union:
                stream.seek(offset)
                safe.need(stream.write(chunk) == len(chunk), "short write")
            stream.flush()
            os.fsync(stream.fileno())
        receipt = verify_composition(original, alpha, staged, manifest, data, work)
        safe.need(safe.read(asset, PGM_BYTES, pre.ART_SHA) == data and
                  safe.file_digest(reference, rom.SYSTEM) ==
                  {"bytes": rom.SYSTEM, "sha256": rom.RAW_SHA}, "source recheck")
        os.link(staged, final)
    return {**receipt, "control": control, "render_receipt_sha256": safe.canonical(render_receipt)}
