# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Isolated Alpha 002 composition. No CLI or workflow integration."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import tempfile

import alpha002_boundary as boundary
import alpha002_runtime as runtime
import alpha002_artwork as art
import alpha002_inputs as safe
import alpha002_preflight as pre
import candidate_intake as intake
import edit_image as rom

ROOT = rom.ROOT
SOURCE = "72ed339826ffd9804d0af70475451fba2cf8421b"  # Keyboard/frozen base only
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
                      "after_sha256": None, "asset_commit": None},
            "render_source": {"commit": None, "svg": art.SOURCE_PATH,
                              "svg_blob": art.SOURCE_BLOB, "svg_sha256": art.SOURCE_SHA,
                              "contract": art.CONTRACT_PATH, "contract_blob": art.CONTRACT_BLOB},
            "historical_render_commit": pre.ART_SOURCE}


def checked_plan():
    raw = pre.committed(PLAN.relative_to(ROOT).as_posix())
    safe.need(len(raw)<=16384,"plan byte bound")
    plan = safe.json_bytes(raw)
    safe.need(boundary.same(plan,expected_plan()),
              "exact committed composition plan")
    return plan


def render_admission(plan, environment):
    # Only source/normalizer/environment review here. First preview must not
    # require a runtime digest that cannot exist before actual rendering.
    safe.need(boundary.same(plan,expected_plan()) and set(environment) ==
              {"schema","kind","source_commit","tools","fonts","closure_sha256","adapter_sha256"} and
              type(environment["schema"]) is int and environment["schema"] == 2 and
              environment["kind"] == "alpha002-owner-render-environment" and
              set(environment["tools"]) == {"convert","fc-match","rsvg-convert"} and
              set(environment["fonts"]) == {"DejaVuSans.ttf","DejaVuSans-Bold.ttf"} and
              all(safe.hex256(v) for v in (*environment["tools"].values(),
                                           *environment["fonts"].values(),
                                           environment["closure_sha256"], environment["adapter_sha256"])),
              "reviewed render environment identity")
    art.source_provenance(environment["source_commit"])
    record = {"kind": "alpha002-owner-preview-render-admission",
              "source_commit": environment["source_commit"],
              "composition_sha256": safe.canonical(plan),
              "environment_sha256": safe.canonical(environment)}
    state=runtime.isolated()
    runtime.admit(state["record"]["stage"],state["record"]["checkout"],
                  record["composition_sha256"],record["environment_sha256"])
    if state["record"]["stage"]!="preview":
        pre.review("sleep_assets", record)
    return record


def output_admission(plan, environment, checkout, evidence):
    render_admission(plan, environment)
    approved = art.actual_review(plan, environment, checkout, evidence)
    manifest = dict(plan["sleep"], asset_commit=approved["source_commit"],
                    after_sha256=approved["asset_sha256"])
    safe.need(manifest["after_sha256"] != manifest["before_sha256"], "unchanged sleep asset")
    pre.require_integration("sleep_assets",manifest)
    pre.require_ancestor(manifest["asset_commit"])
    return approved


def rendered_asset(asset, plan, environment, receipt, checkout, stage, artwork_evidence):
    safe.need(stage in ("control", "alpha-002"), "preview never admits image input")
    approved = output_admission(plan, environment, checkout, artwork_evidence)
    safe.need(pre.git("rev-parse", "HEAD").decode().strip() == checkout, "render checkout")
    art.receipt_shape(receipt, checkout, stage, environment["source_commit"],
                      safe.canonical(plan), safe.canonical(environment), approved)
    data = safe.read(asset, PGM_BYTES, approved["asset_sha256"])
    preview = safe.read(asset.with_name("sleep-preview.png"), art.PNG_LIMIT, approved["preview_sha256"])
    normalized = safe.read(asset.with_name("sleep-normalized.svg"), 16384, approved["normalized_svg_sha256"])
    ids = art.output_ids(data, preview, normalized)
    safe.need(all(approved[k] == v for k,v in ids.items()) and
              len(preview) == approved["preview_bytes"], "fresh approved render bytes")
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


def verify_composition(original, alpha, final, manifest, asset, work, approved_asset_sha):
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
    safe.need(safe.hex256(approved_asset_sha) and pre.sha(asset) == approved_asset_sha and len(asset) == len(sleep1) and asset != sleep1, "sleep result")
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
            "sleep_sha256": approved_asset_sha, "whole_image_diff_verified": True,
            "filesystem_metadata_unchanged": True, "apk_bytes_unchanged": True,
            "installer_bound": False, "installable": False, "hardware_verified": False}


def compose(reference, asset, environment, render_receipt, checkout, scratch, control_evidence, artwork_evidence):
    """Future authorized scratch-only operation; never called by current workflows.

    Requires exclusive trusted runner namespace and separately authenticated
    actual render evidence. No device access or persistent artifact publication.
    """
    runtime.admit("alpha-002",checkout,safe.canonical(expected_plan()),safe.canonical(environment))
    safe.private_directory(scratch)
    safe.need(shutil.disk_usage(scratch).free >= 4 * rom.SYSTEM + (128 << 20), "scratch space")
    plan = checked_plan()
    approved = output_admission(plan, environment, checkout, artwork_evidence)
    import alpha002_control
    control = alpha002_control.verify(checkout=checkout, composition_sha=safe.canonical(plan),
                                      environment_sha=safe.canonical(environment), artwork=approved, **control_evidence)
    data = rendered_asset(asset, plan, environment, render_receipt, checkout, "alpha-002", artwork_evidence)
    manifest = safe.json_bytes(pre.pinned_git_blob(ALPHA_MANIFEST, "a4a78f8d9ba48a8cb29b0f65dfdb80548348610d"))
    safe.need(safe.canonical(manifest) == ALPHA_MANIFEST_SHA, "Alpha001 manifest")
    pre.require_ancestor(manifest["asset_commit"])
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
        receipt = verify_composition(original, alpha, staged, manifest, data, work, approved["asset_sha256"])
        safe.need(safe.read(asset, PGM_BYTES, approved["asset_sha256"]) == data and
                  safe.file_digest(reference, rom.SYSTEM) ==
                  {"bytes": rom.SYSTEM, "sha256": rom.RAW_SHA}, "source recheck")
        safe.publish(staged,final,rom.SYSTEM,receipt["raw_sha256"])
    return {**receipt, "control": control, "render_receipt_sha256": safe.canonical(render_receipt), "artwork_review_sha256": approved["review_sha256"]}
