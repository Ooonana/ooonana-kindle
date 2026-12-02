# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Owner-selected sleep artwork authority and actual output validation.

No execution or current production entrypoint. Committed exact HQ approval
records are required in addition to independently reviewed terminal evidence.
A first preview render is never image-edit authority.
"""
import hashlib
from pathlib import Path
import re
import struct
import xml.etree.ElementTree as ET
import zlib

import alpha002_boundary as boundary
import alpha002_runtime as runtime
import alpha002_admission as native
import alpha002_observation as observation
import alpha002_inputs as safe
import alpha002_preflight as pre
import candidate_intake as intake
import edit_image as rom

ROOT = rom.ROOT
SOURCE_PATH = "docs/ooonana/branding/alpha-002/owner-sleep.svg"
CONTRACT_PATH = "docs/ooonana/branding/alpha-002/render-contract.json"
SOURCE_BLOB = "02eec31cb92851ca83b09f8af6887c3199d222f7"
CONTRACT_BLOB = "5601a88b26c2b185563b4f6332a2fe0a741da325"
SOURCE_SHA = "965af85663d8e87271c7d062e424cf4d1f1cc91e9dd415d5bfc823d6de5efb54"
W, H = 1072, 1448
PGM_BYTES = 1552273
PNG_LIMIT = 2 << 20
NS = "http://www.w3.org/2000/svg"
OUTPUT_KEYS = ("asset_sha256", "preview_sha256", "pixel_sha256", "normalized_svg_sha256")
# This explicit local code closure must also be included in the independently
# reviewed complete interpreter/import/tool/loader/library/font closure.
LOCAL_PATHS = (SOURCE_PATH, CONTRACT_PATH, "tools/rom/alpha002_artwork.py",
               "tools/rom/alpha002_render.py", "tools/rom/alpha002_inputs.py",
               "tools/rom/alpha002_preflight.py", "tools/rom/alpha002_compose.py",
               "tools/rom/alpha002_control.py", "tools/rom/alpha002_boundary.py",
               "tools/rom/alpha002_runtime.py", "tools/rom/alpha002_driver.py",
               "tools/rom/alpha002_delivery.py", "tools/rom/alpha002_packaging.py", "tools/rom/candidate_intake.py",
               "tools/rom/alpha002_admission.py", "tools/rom/alpha002_observation.py",
               "tools/rom/alpha002_supervisor.py", "tools/rom/alpha002_namespace.py", "tools/rom/alpha002_preview_worker.py",
               "tools/rom/alpha002_pango_observer.c", native.WORKFLOW,
               "tools/rom/edit_image.py", "docs/ooonana/baseline/verify.py",
               "tools/rom/manifests/alpha-002-composition.json",
               "tools/rom/alpha002_provision.py", "tools/rom/alpha002_git_closure.py",
               "tools/rom/alpha002_dependency_closure.py", "tools/rom/alpha002_integration.py")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def source_bytes():
    data = pre.pinned_git_blob(SOURCE_PATH, SOURCE_BLOB)
    safe.need(len(data) == 1191 and sha(data) == SOURCE_SHA, "owner source bytes")
    return data


def source_provenance(source_commit):
    safe.need(isinstance(source_commit, str) and re.fullmatch("[0-9a-f]{40}", source_commit) and
              source_commit != pre.git("rev-parse", "HEAD").decode().strip(),
              "reviewed prior source ancestor required")
    pre.require_ancestor(source_commit)
    source_bytes()
    contract = safe.json_bytes(pre.pinned_git_blob(CONTRACT_PATH, CONTRACT_BLOB))
    safe.need(contract["source"]["sha256"] == SOURCE_SHA and
              contract["source"]["git_blob"] == SOURCE_BLOB and
              contract["source"]["bytes"] == 1191 and
              contract["source"]["owner_design_selected"] is True and
              all(contract["output"][k] is None for k in
                  ("pgm_sha256", "preview_sha256", "pixel_sha256",
                   "normalized_svg_sha256", "actual_render_receipt")) and
              contract["authority"]["owner_final_runtime_approval"] is None and
              contract["authority"]["hq_image_edit_approval"] is None,
              "source-only Team4 contract")
    for path in LOCAL_PATHS:
        data = safe.read(ROOT / path, 1 << 20)
        entry = pre.git("ls-tree", "HEAD", "--", path)
        safe.need(entry.startswith(b"100644 blob ") and
                  entry == pre.git("ls-tree", source_commit, "--", path) and
                  data == pre.git("show", source_commit + ":" + path) ==
                  pre.git("show", "HEAD:" + path), "reviewed ancestor closure: " + path)
    return contract


def normalize(source):
    # Exact digest and size pin precede parsing; no arbitrary SVG inputs.
    safe.need(len(source) == 1191 and sha(source) == SOURCE_SHA and
              b"<!" not in source and b"<?" not in source, "exact static owner SVG")
    root = ET.fromstring(source)
    safe.need(root.tag == "{" + NS + "}svg" and root.get("viewBox") == "0 0 360 486" and
              root.get("width") == "100%" and root.get("fill") == "currentColor" and
              root.get("style") == "color:rgb(237, 237, 237)" and
              root.get("font-weight") == "400", "owner root")
    nodes = list(root.iter())
    safe.need(len(nodes) == 11 and all(n.tag.startswith("{" + NS + "}") and
              n.tag.split("}")[-1] in ("svg", "rect", "g", "circle", "path", "text")
              for n in nodes), "static owner nodes")
    texts = [n for n in nodes if n.tag == "{" + NS + "}text"]
    safe.need([n.text for n in texts] == ["Ooonana Kindle", "Sleeping",
              "Press the power button to wake"] and
              all(n.get("font-family") == "sans-serif" for n in texts), "owner wording/font")
    for n in nodes:
        safe.need(all("href" not in k.lower() and not k.lower().startswith("on") and
                      "url(" not in v.lower() and (k != "style" or n is root)
                      for k, v in n.attrib.items()), "external SVG reference")
    root.set("width", str(W))
    root.set("height", str(H))
    root.set("preserveAspectRatio", "xMidYMid meet")
    root.set("font-family", "DejaVu Sans")
    root.set("fill", "#ededed")
    del root.attrib["style"]
    del root.attrib["data-d-component"]
    for n in texts:
        n.set("font-family", "DejaVu Sans")
    for n in nodes:
        attributes = sorted(n.attrib.items())
        n.attrib.clear()
        n.attrib.update(attributes)
    # Fixed namespace serialization and attribute order, no added text/geometry.
    ET.register_namespace("", NS)
    return ET.tostring(root, encoding="utf-8", short_empty_elements=True)


def pixels(pgm):
    intake.pgm(pgm)
    data = pgm[len(intake.PGM):]
    safe.need(len(pgm) == PGM_BYTES and min(data) <= 32 and max(data) == 255 and
              data.count(255) >= len(data)//2 and
              all(p == 255 for p in data[:W*100]) and
              all(data[i] == 255 for i in (0, W-1, W*(H-1), W*H-1)), "sleep pixels/corners")
    # Bounds derive from the owner mark/text positions, not the superseded design.
    # These are coarse nonblank checks, not proof of visual correctness.
    for start, end in ((350, 700), (810, 880), (915, 970), (1010, 1060)):
        safe.need(sum(p < 128 for p in data[start*W:end*W]) >= 50, "missing mark/text band")
    return data


def png_chunk(kind, content):
    return struct.pack(">I", len(content)) + kind + content + struct.pack(">I", zlib.crc32(kind+content))


def preview_png(data):
    safe.need(len(data) == W*H, "pixel length")
    rows = b"".join(b"\0"+data[i:i+W] for i in range(0,len(data),W))
    png = (b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR",struct.pack(">IIBBBBB",W,H,8,0,0,0,0)) +
           png_chunk(b"IDAT",zlib.compress(rows,9)) + png_chunk(b"IEND",b""))
    safe.need(len(png) <= PNG_LIMIT and decode_preview(png) == data, "preview roundtrip")
    return png


def decode_preview(png):
    safe.need(isinstance(png,bytes) and 0 < len(png) <= PNG_LIMIT and
              png.startswith(b"\x89PNG\r\n\x1a\n"), "PNG envelope")
    pos, chunks = 8, []
    for expected in (b"IHDR",b"IDAT",b"IEND"):
        safe.need(pos+12 <= len(png), "PNG chunk")
        size = struct.unpack_from(">I",png,pos)[0]
        end = pos+12+size
        safe.need(end <= len(png) and png[pos+4:pos+8] == expected, "PNG order/length")
        body = png[pos+8:end-4]
        safe.need(zlib.crc32(expected+body) == struct.unpack_from(">I",png,end-4)[0], "PNG CRC")
        chunks.append(body)
        pos = end
    safe.need(pos == len(png) and chunks[0] == struct.pack(">IIBBBBB",W,H,8,0,0,0,0)
              and chunks[2] == b"", "PNG format")
    decoder = zlib.decompressobj()
    expected = (W+1)*H
    rows = decoder.decompress(chunks[1], expected+1)
    safe.need(len(rows) == expected and decoder.eof and not decoder.unused_data and
              not decoder.unconsumed_tail and all(rows[i] == 0 for i in range(0,expected,W+1)),
              "PNG expansion/filter")
    return b"".join(rows[i+1:i+W+1] for i in range(0,expected,W+1))


def output_ids(pgm, png, normalized):
    data = pixels(pgm)
    safe.need(decode_preview(png) == data, "preview/PGM pixels")
    safe.need(normalized == normalize(source_bytes()), "normalized owner bytes")
    return {"asset_sha256":sha(pgm), "preview_sha256":sha(png), "pixel_sha256":sha(data),
            "normalized_svg_sha256":sha(normalized)}


def receipt_shape(receipt, checkout, stage, source_commit, composition_sha, environment_sha, approved=None):
    safe.need(set(receipt) == {"schema","kind","checkout","stage","source_commit","source_sha256",
              "composition_sha256","environment_sha256","bytes","preview_bytes","repeat_sha256",
              "repeat_preview_sha256","repeat_normalized_svg_sha256",*OUTPUT_KEYS} and
              type(receipt["schema"]) is int and receipt["schema"] == 2 and
              receipt["kind"] == "alpha002-owner-sleep-render" and receipt["checkout"] == checkout and
              receipt["stage"] == stage and stage in ("preview","control","alpha-002") and
              receipt["source_commit"] == source_commit and receipt["source_sha256"] == SOURCE_SHA and
              receipt["composition_sha256"] == composition_sha and receipt["environment_sha256"] == environment_sha and
              type(receipt["bytes"]) is int and receipt["bytes"] == PGM_BYTES and
              type(receipt["preview_bytes"]) is int and 0 < receipt["preview_bytes"] <= PNG_LIMIT and
              all(safe.hex256(receipt[k]) for k in OUTPUT_KEYS) and
              receipt["asset_sha256"] == receipt["repeat_sha256"] and
              receipt["preview_sha256"] == receipt["repeat_preview_sha256"] and
              receipt["normalized_svg_sha256"] == receipt["repeat_normalized_svg_sha256"],
              "owner render receipt identity")
    if approved is not None:
        safe.need(all(receipt[k] == approved[k] for k in (*OUTPUT_KEYS,"preview_bytes")),
                  "render differs from actual approved output")
    return {k:receipt[k] for k in (*OUTPUT_KEYS,"preview_bytes")}


def actual_review(plan, environment, checkout, evidence):
    """Require committed independent review AND actual authenticated preview evidence.

    The exact terminal log and API response hashes are pinned by the committed
    HQ review; the caller cannot mint an acceptance by supplying a digest.
    This validates supplied evidence, not the external transport itself.
    """
    import alpha002_control as control
    a = evidence["approval"]
    runtime.prior_acceptance({"kind":"alpha002-preview-terminal-acceptance","review":a})
    safe.need(set(evidence) == {"approval","run","jobs","artifacts","log_bytes","pgm","png","normalized",
                                    "owner_record","rights_record","font_notices","runtime_manifest"} and
              set(a) == {"kind","composition_sha256","environment_sha256","source_commit",
                         "preview_checkout","workflow_id","workflow_blob","run_id","job_id",
                         "run_sha256","jobs_sha256","artifacts_sha256","log_sha256","receipt",
                         "owner_approval_sha256","rights_notice_review_sha256","supervisor_terminal_sha256","runtime_manifest_sha256"} and
              a["kind"] == "alpha002-owner-runtime-review" and
              a["composition_sha256"] == safe.canonical(plan) and
              a["environment_sha256"] == safe.canonical(environment) and
              a["source_commit"] == environment["source_commit"] and
              all(safe.hex256(a[k]) for k in ("owner_approval_sha256","rights_notice_review_sha256","supervisor_terminal_sha256","runtime_manifest_sha256")) and
              all(control.positive_id(a[k]) for k in ("workflow_id","run_id","job_id")),
              "exact owner runtime review")
    pre.review("sleep_assets", a)
    prior = a["preview_checkout"]
    safe.need(prior != checkout and prior != a["source_commit"] and
              pre.git("rev-parse","HEAD").decode().strip() == checkout, "non-self-referential preview review")
    pre.require_ancestor(prior)
    pre.require_ancestor(a["source_commit"])
    pre.git("merge-base","--is-ancestor",a["source_commit"],prior)
    for path in LOCAL_PATHS:
        safe.need(pre.git("ls-tree",prior,"--",path) == pre.git("ls-tree",a["source_commit"],"--",path) and
                  pre.git("show",prior+":"+path) == pre.git("show",a["source_commit"]+":"+path),
                  "preview source closure: "+path)
    # The prior preview is admitted by the exact protected GitHub run, not
    # a pre-populated production approval list. Current committed review and
    # integration approval remain mandatory for subsequent image work.
    safe.need(re.fullmatch("[0-9a-f]{40}",a["workflow_blob"]) and
              pre.git("rev-parse",prior+":"+native.WORKFLOW).decode().strip() == a["workflow_blob"],
              "preview workflow identity")
    run,jobs,artifacts,log = (evidence[k] for k in ("run","jobs","artifacts","log_bytes"))
    safe.need(isinstance(log,bytes) and 0 < len(log) <= 8<<20 and sha(log) == a["log_sha256"] and
              all(safe.canonical(obj) == a[key] for obj,key in
                  ((run,"run_sha256"),(jobs,"jobs_sha256"),(artifacts,"artifacts_sha256"))),
              "actual preview terminal evidence bytes")
    safe.need(run["id"] == a["run_id"] and run["workflow_id"] == a["workflow_id"] and
              run["run_attempt"] == 1 and type(run["run_attempt"]) is int and
              run["event"] == "workflow_dispatch" and run["head_branch"] == "main" and
              run["head_sha"] == prior and run["path"].split("@")[0] == native.WORKFLOW and
              run["repository"]["id"] == run["head_repository"]["id"] == control.REPO and
              run["actor"]["id"] == run["triggering_actor"]["id"] == control.OWNER and
              run["status"] == "completed" and run["conclusion"] == "success" and
              jobs["total_count"] == 1 and len(jobs["jobs"]) == 1, "preview run identity")
    job = jobs["jobs"][0]
    safe.need(job["id"] == a["job_id"] and job["run_id"] == run["id"] and
              type(job["run_attempt"]) is int and job["run_attempt"] == 1 and
              job["head_sha"] == prior and job["name"] == "Alpha 002 artwork review" and
              job["status"] == "completed" and job["conclusion"] == "success", "preview job identity")
    for step in ("Confirm exact reviewed checkout before downloads","Render prospective sleep artwork"):
        matches = [s for s in job["steps"] if s["name"] == step]
        safe.need(len(matches)==1 and matches[0]["status"]=="completed" and
                  matches[0]["conclusion"]=="success", "preview required step")
    terminal=control.marker(log.decode("utf-8"),"ALPHA002_SUPERVISOR_TERMINAL")
    safe.need(set(terminal)=={"record","observed","exec_trace","worker_sha256","ended_unix","scratch_removed",
                             "cgroup_removed","retained_artifacts","production_authorized"} and
              safe.canonical(terminal)==a["supervisor_terminal_sha256"] and terminal["scratch_removed"] is True and
              terminal["cgroup_removed"] is True and type(terminal["retained_artifacts"]) is int and
              terminal["retained_artifacts"]==0 and terminal["production_authorized"] is False,
              "independently reviewed supervisor terminal")
    record=terminal["record"]
    native.terminal_scope(record,terminal["observed"],run,jobs,
                          control.marker(log.decode("utf-8"),"ALPHA002_STAGE_ADMISSION"),
                          terminal["ended_unix"],"preview",prior,a["composition_sha256"],a["environment_sha256"])
    raw_manifest=evidence["runtime_manifest"]
    safe.need(type(raw_manifest) is bytes and sha(raw_manifest)==a["runtime_manifest_sha256"]==
              record["runtime_manifest_sha256"] and record["workflow_blob"]==a["workflow_blob"],
              "actual reviewed runtime manifest")
    manifest=safe.json_bytes(raw_manifest)
    import base64
    trace=terminal["exec_trace"]
    actual_trace=base64.b64decode(trace["trace_base64"],validate=True)
    safe.need(boundary.same(observation.preview_exec_trace(actual_trace,manifest),trace),
              "actual preview trace reconciliation")
    worker=observation.worker_bytes(log)
    safe.need(sha(worker)==terminal["worker_sha256"],"complete actual worker transcript")
    obs_state={"record":record,"observed":terminal["observed"],
               "observer_sha256":manifest["files"][manifest["worker_roles"]["observer"][1:]]["sha256"]}
    observation.verify_preview_output(worker,obs_state,manifest,trace,environment["source_commit"])
    safe.need(control.marker(log.decode("utf-8"),"ALPHA002_RENDER_EVIDENCE") == a["receipt"],
              "actual preview receipt")
    accepted = receipt_shape(a["receipt"],prior,"preview",a["source_commit"],
                             a["composition_sha256"],a["environment_sha256"])
    ids = output_ids(evidence["pgm"],evidence["png"],evidence["normalized"])
    safe.need(all(accepted[k] == v for k,v in ids.items()) and
              accepted["preview_bytes"] == len(evidence["png"]), "reviewed actual output bytes")
    inventory = boundary.preview_transport(log,artifacts,{"sleep-en.pgm":evidence["pgm"],
                    "sleep-preview.png":evidence["png"],"sleep-normalized.svg":evidence["normalized"]})
    owner_raw,rights_raw,notices=(evidence[k] for k in ("owner_record","rights_record","font_notices"))
    safe.need(type(owner_raw) is bytes and len(owner_raw)<=16384 and
              type(rights_raw) is bytes and len(rights_raw)<=65536 and
              type(notices) is bytes and 0<len(notices)<=262144 and
              sha(owner_raw)==a["owner_approval_sha256"] and sha(rights_raw)==a["rights_notice_review_sha256"],
              "actual owner and rights evidence")
    owner=safe.json_bytes(owner_raw)
    rights=safe.json_bytes(rights_raw)
    safe.need(boundary.same(owner,{"kind":"owner-final-appearance-approval","issuer_id":control.OWNER,
                     "source_sha256":SOURCE_SHA,"outputs":ids,"preview_approved":True}),
              "owner appearance scope")
    safe.need(set(rights)=={"kind","issuer_id","source_sha256","outputs","source_license",
                          "derived_license","rights_confirmed","font_notices_sha256",
                          "font_hashes","notice_reviewed","distribution_approved"} and
              rights["kind"]=="artwork-rights-review" and type(rights["issuer_id"]) is int and
              rights["issuer_id"]>0 and rights["source_sha256"]==SOURCE_SHA and
              boundary.same(rights["outputs"],ids) and rights["rights_confirmed"] is True and
              rights["notice_reviewed"] is True and rights["distribution_approved"] is True and
              all(type(rights[k]) is str and 0<len(rights[k])<=256 for k in ("source_license","derived_license")) and
              boundary.same(rights["font_hashes"],environment["fonts"]) and
              rights["font_notices_sha256"]==sha(notices),"actual rights and font notice scope")
    # Independently accepted exact record in the native sealed stage bundle
    # attests issuer and legal review, not a caller-generated selfhash.
    return {**accepted,"source_commit":a["source_commit"],"review_sha256":safe.canonical(a)}
