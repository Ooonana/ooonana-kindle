# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Synthetic static Alpha002 contract tests: no render, network, compile or device."""
import ast
import base64
import copy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import zipfile

import alpha002_artwork as art
import alpha002_boundary as boundary
import alpha002_compose as composition
import alpha002_delivery as delivery
import alpha002_inputs as safe
import alpha002_observation as observation
import alpha002_packaging as packaging
import candidate_intake as intake
import edit_image as rom

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("static_alpha002_test",
                                              ROOT/"tools/cloud/alpha002-static.py")
static = importlib.util.module_from_spec(spec)
spec.loader.exec_module(static)
PIN = "a"*64
NOW = 10000
S, P, F = "1"*40, "2"*40, "3"*40
WORKFLOW_BLOB = "4"*40


def scope(stage, checkout, run):
    return {"repository_id": 1473245948, "actor_id": 155229451, "triggering_actor_id": 155229451,
            "event": "workflow_dispatch", "ref": "refs/heads/main", "run_id": run, "job_id": run+100,
            "attempt": 1, "workflow_id": 9, "workflow_blob": WORKFLOW_BLOB, "checkout": checkout, "stage": stage}


def independent_pins():
    # Read only the immutable, existing source inputs; do not derive the
    # expected values from the driver's constants or execute reference tools.
    raw = (ROOT/"source-lock.json").read_bytes()
    if static.hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest() != \
            "aa504b93f3c7114d92c113c355306793db0f433e":
        raise ValueError("unchanged source-lock blob")
    lock = json.loads(raw)
    ref = (ROOT/"tools/cloud/reference-bindings.py").read_bytes()
    if static.hashlib.sha1(b"blob "+str(len(ref)).encode()+b"\0"+ref).hexdigest() != \
            "9e857892fd541e95d42d8bbf6e81594264fea88c":
        raise ValueError("unchanged reference binding blob")
    names = {"LAUNCHER_BYTES", "LAUNCHER_SHA", "PACKED_SIZE", "PACKED_SHA"}
    values = {}
    for node in ast.parse(ref).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and \
                isinstance(node.targets[0], ast.Name) and node.targets[0].id in names:
            values[node.targets[0].id] = ast.literal_eval(node.value)
    return {"ca": (None, lock["installer_ca_bundle"]["sha256"]),
            "zstd_archive": (None, lock["installer_zstd"]["archive_sha256"]),
            "musl_archive": (None, lock["test_libc"]["archive_sha256"]),
            "reference_launcher": (values["LAUNCHER_BYTES"], values["LAUNCHER_SHA"]),
            "reference_packed": (values["PACKED_SIZE"], values["PACKED_SHA"])}


def lock_fixture():
    # Declaration-only test pins; never a real host or source inventory.
    paths = (static.WORKFLOW, static.SVG, static.CONTRACT, static.PLAN, static.ALPHA_MANIFEST,
             "tools/cloud/alpha002-static.py", "tools/rom/alpha002_pango_observer.c", "source-lock.json",
             *sorted(observation.UNPACK_SOURCES))
    source = {p: {"bytes": 1, "sha256": PIN, "mode": 0o644, "blob": WORKFLOW_BLOB} for p in paths}
    for path, blob in static.FIXED_SOURCE_BLOBS.items():
        source[path]["blob"] = blob
    source[static.SVG].update(bytes=1191, sha256=static.SVG_SHA)
    roles = {k: "/synthetic/"+k for k in static.RENDER_ROLES}
    roles.update(static.FONT_PATHS)
    host = {v: {"bytes": 1, "sha256": PIN, "mode": 0o644} for v in roles.values()}
    build = {v: {"bytes": 1, "sha256": PIN, "mode": 0o644} for v in static.BUILD_ROLES.values()}
    for role, (size, pin) in independent_pins().items():
        build[static.BUILD_ROLES[role]].update(bytes=size or 1, sha256=pin)
    bounds = {k: {"seconds": v, "scratch_bytes": 64*static.MIB if k == "preview" else 6<<30,
                  "entries": 4096, "memory_bytes": 2<<30, "pids": 128,
                  "network_bytes": 200000000, "cpu_millis": 1000} for k, v in static.CAPS.items()}
    return {"schema": 1, "kind": "alpha002-static-lock", "source_commit": S, "source_files": source,
            "render_files": host, "package_files": build, "render_roles": roles,
            "package_roles": dict(static.BUILD_ROLES), "plan_sha256": PIN,
            "provisioning_sha256": PIN, "isolation_sha256": PIN, "bounds": bounds}


def outputs_fixture():
    return {**{k: PIN for k in static.OUTPUTS}, "preview_bytes": 42}


def package_fixture(stage):
    return {"raw_sha256": static.ORIGINAL if stage == "control" else PIN,
            "packed_sha256": static.FIXED_INPUTS["reference_packed"][1] if stage == "control" else PIN,
            "launcher_sha256": PIN, "zip_sha256": PIN, "zip_bytes": 100, "qemu_checks": 15,
            "incremental": "eng.builde.20261104.042050" if stage == "control" else static.INCREMENTAL,
            "installer_bound": True, "hardware_verified": False, "production_authorized": False}


def terminal(lock, stage, checkout, run, outputs):
    value = {"schema": 1, "kind": "alpha002-static-terminal-acceptance", "scope": scope(stage, checkout, run),
             "source_commit": S, "lock_sha256": static.digest(lock), "plan_sha256": PIN,
             "status": "completed", "conclusion": "success", "retained_artifacts": 0,
             "outputs": outputs, "package": None if stage == "preview" else package_fixture(stage)}
    value.update({k: PIN for k in ("grant_sha256", "run_sha256", "jobs_sha256", "log_sha256",
                                  "artifacts_sha256", "cleanup_sha256", "worker_sha256")})
    return value


def fixture(stage):
    lock = lock_fixture()
    authority = {"schema": 1, "kind": "alpha002-static-authority", "locks": [lock],
                 "posttrial": [], "integration": []}
    observed = scope(stage, P if stage == "preview" else F, {"preview": 10, "control": 11, "alpha-002": 12}[stage])
    prior = {"preview": None, "control": None}
    outputs = outputs_fixture()
    if stage != "preview":
        preview = terminal(lock, "preview", P, 10, outputs)
        prior["preview"] = preview
        authority["posttrial"].append({"kind": "alpha002-static-posttrial", "preview_sha256": static.digest(preview),
                                       "source_commit": S, "outputs": outputs, "owner_approval_sha256": PIN,
                                       "rights_sha256": PIN})
        authority["integration"].append({"kind": "alpha002-static-integration", "preview_sha256": static.digest(preview),
                                         "source_commit": S, "outputs": outputs, "target": static.TARGET,
                                         "before_sha256": static.SLEEP_BEFORE,
                                         "incremental_before": "ooonana.alpha.000100.00001",
                                         "incremental_after": static.INCREMENTAL, "hq_approval_sha256": PIN})
        if stage == "alpha-002":
            prior["control"] = terminal(lock, "control", F, 11, outputs)
    grant = {"schema": 1, "kind": "alpha002-static-stage-grant", "scope": copy.deepcopy(observed),
             "authority_sha256": static.digest(authority), "lock_sha256": static.digest(lock), "plan_sha256": PIN,
             "source_commit": S, "issued": NOW-1, "expires": NOW+30, "owner_approval_sha256": PIN,
             "hq_approval_sha256": PIN, "rights_sha256": PIN, "free_quota_confirmed": True,
             "preview_disclosure": stage == "preview", "retention": False,
             "prior_preview_sha256": static.digest(prior["preview"]) if prior["preview"] else None,
             "prior_control_sha256": static.digest(prior["control"]) if prior["control"] else None}
    return authority, grant, observed, lock, prior


def check(values):
    return static.validate_stage(*values, NOW)


def artwork_fixture():
    # Deliberately synthetic pixels, not a production renderer receipt.
    source = (ROOT/static.SVG).read_bytes()
    pixels = bytearray(b"\xff"*(art.W*art.H))
    for y in (400, 840, 940, 1030):
        pixels[y*art.W+10:y*art.W+110] = b"\x00"*100
    pgm = intake.PGM+bytes(pixels)
    return source, {"sleep-en.pgm": pgm, "sleep-preview.png": art.preview_png(bytes(pixels)),
                    "sleep-normalized.svg": art.normalize(source)}


def artwork_ids(source, files):
    return static.output_ids(art, source, files["sleep-en.pgm"], files["sleep-preview.png"],
                             files["sleep-normalized.svg"])


def face_fixture():
    def line(text, font):
        return ("PANGO_LAYOUT\tshow\t"+text.encode().hex()+"\t"+font+"\t0\t0\t"+
                ",".join(["1"]*len(text))+"\t"+",".join(str(i) for i in range(len(text)))+"\n")
    raw = "".join(line(text, static.FONT_PATHS[role]) for text, role in observation.TEXTS.items()).encode()
    entry = {"sha256": static.sha(raw), "raw_base64": base64.b64encode(raw).decode(),
             "runs": observation.face_runs(raw, static.FONT_PATHS)}
    return raw, {"passes": [entry, copy.deepcopy(entry)]}


def package_terminal_fixture(stage):
    # Synthetic metadata only; no original image, ELF or actual run evidence.
    spec = importlib.util.spec_from_file_location("static_reference_test", ROOT/"tools/cloud/reference-bindings.py")
    binding = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(binding)
    lock = lock_fixture()
    outputs = outputs_fixture()
    accepted = terminal(lock, stage, F, 11 if stage == "control" else 12, outputs)
    scope_value, summary = accepted["scope"], accepted["package"]
    version = "phase4-"+F[:12]+("-control" if stage == "control" else "-a002-"+PIN[:8])
    system = {"name": "readom-system-"+version+".img.zst",
              "bytes": binding.PACKED_SIZE if stage == "control" else 1000,
              "sha256": summary["packed_sha256"], "unpacked_bytes": static.RAW,
              "unpacked_sha256": summary["raw_sha256"], "format": "zstd"}
    data = {"name": "readom-data-"+version+".img.zst", "bytes": 100,
            "sha256": "ed2c9c44393c9ac7768854567e6729c5d3d46939f9460e2c1008bc9c98fb2b2c",
            "unpacked_bytes": binding.DATA_SIZE,
            "unpacked_sha256": "414954ac6c405972fb6f6549cbeac94f596ad3785e2b62a26d3f47e1bbef065e",
            "format": "zstd"}
    manifest = {"schema": 4, "version": version, "built_utc": "1970-01-01T00:00:01Z",
                "built": 1, "data_format": 1, "boot_image_sha256": static.BOOT,
                "files": {"system": system, "data": data}}
    manifest_bytes = static.canonical(manifest)+b"\n"
    payloads = {v["name"]: {k: v[k] for k in ("bytes", "sha256")} for v in (system, data)}
    compiled_fields = {"packed": payloads[system["name"]],
                       "system": {"bytes": static.RAW, "sha256": summary["raw_sha256"]},
                       "template": payloads[data["name"]],
                       "data": {"bytes": data["unpacked_bytes"], "sha256": data["unpacked_sha256"]},
                       "boot_image_sha256": static.BOOT, "built": 1}
    cmd = "synthetic command line"
    conf = ("schema=1\nsystem_path=android/system.img\nsystem_size="+str(static.RAW)+
            "\nsystem_sha256="+summary["raw_sha256"]+"\ninit_sha256="+PIN+
            "\ncmdline_sha256="+static.sha(cmd.encode())+"\nkernel_release=synthetic\nadb_key_sha256=none\n").encode()
    original_conf = conf.replace(b"system_sha256="+summary["raw_sha256"].encode()+b"\n",
                                 b"system_sha256="+static.ORIGINAL.encode()+b"\n", 1)
    ref_files = {n: {"bytes": 1, "sha256": PIN} for n in set(binding.SYMBOLS.values()) |
                 {"cmdline.txt", "pw3-preinit-original.conf", "epdc.ko"}}
    ref_files.update({"cmdline.txt": {"bytes": len(cmd)+1, "sha256": static.sha((cmd+"\n").encode())},
                      "pw3-preinit-original.conf": {"bytes": len(original_conf), "sha256": static.sha(original_conf)},
                      "data-template.img.zst": payloads[data["name"]]})
    reference = {"schema": 1, "kind": "verified-upstream-boot-inputs",
                 "upstream_launcher_sha256": binding.LAUNCHER_SHA, "upstream_helper_sha256": binding.HELPER_SHA,
                 "kernel_release": "synthetic", "module_profile": 1,
                 "release_fields": dict(compiled_fields, packed={"bytes": binding.PACKED_SIZE, "sha256": binding.PACKED_SHA},
                                        system={"bytes": static.RAW, "sha256": static.ORIGINAL}),
                 "release_identity": {"payload_name": "readom-system-v0.1.0.img.zst",
                                      "incremental": "eng.builde.20261104.042050",
                                      "template_sha256": data["sha256"]},
                 "cmdline": cmd, "contains_device_data": False, "independently_compiled": False, "files": ref_files}
    url = "https://github.com/Ooonana/ooonana-kindle/releases/download/"+version+"/"+system["name"]
    installer = {"version": version, "built_utc": manifest["built_utc"], "data_format": 1,
                 "payload_urls": [url], "payload": {"name": system["name"], **payloads[system["name"]]},
                 "data_template_sha256": data["sha256"], "boot_image_sha256": static.BOOT,
                 "build_incremental": summary["incremental"], "screens_sha256": PIN,
                 "screens_manifest_sha256": static.sha(manifest_bytes), "screens_payload_name": system["name"],
                 "screen_fonts_sha256": dict(packaging.FONTS), "ca_bundle": "2026-09-25", "zstd": "1.5.6"}
    receipt = {"schema": 2, "kind": "reference-derived-launcher-source-compiled", "launcher": "Readom.sh",
               "launcher_bytes": 100, "launcher_sha256": summary["launcher_sha256"], "helper_sha256": PIN,
               "kernel_sha256": ref_files["zImage"]["sha256"], "public_initramfs_sha256": ref_files["public-initramfs.cpio.gz"]["sha256"],
               "cmdline": cmd, "data_path": "android/data.img", "data_size": binding.DATA_SIZE,
               "installer": installer, "contains_device_data": False, "module_provenance": copy.deepcopy(reference)}
    identity = {"version": version, "payload_name": system["name"], "incremental": summary["incremental"],
                "urls": [url], "template_sha256": data["sha256"], "ca_sha256": packaging.CA_SHA}
    unpacker = {"bytes": 42, "sha256": PIN}
    unpack_receipt = {"schema": 1, "binary": "pw3-unpack", **unpacker, "zstd_version": "1.5.6",
                      "zstd_archive_sha256": packaging.ZSTD_SHA,
                      "sources_sha256": {p: lock["source_files"][p]["sha256"] for p in observation.UNPACK_SOURCES}}
    rows = ["ok "+name+" (exit "+str(code)+")" for name, code in delivery.QEMU_CASES]
    rows.extend("ok payload "+k+": "+v["name"]+" -> "+str(v["unpacked_bytes"])+" bytes in 1 s under QEMU (exit 0)"
                for k, v in (("system", system), ("data", data)))
    log = ("\n".join(rows+["15 of 15 passed"])+"\n").encode()
    image = None if stage == "control" else {
        "schema": 1, "kind": "alpha002-composed-image", "base_raw_sha256": static.ORIGINAL,
        "alpha001_raw_sha256": static.ALPHA001, "raw_sha256": summary["raw_sha256"], "raw_bytes": static.RAW,
        "incremental": static.INCREMENTAL, "sleep_sha256": outputs["asset_sha256"],
        "whole_image_diff_verified": True, "filesystem_metadata_unchanged": True,
        "apk_bytes_unchanged": True, "installer_bound": False, "installable": False, "hardware_verified": False}
    evidence = {"schema": 1, "kind": "alpha002-static-reference-worker-package", "stage": stage, "checkout": F,
                "image": image, "raw_sha256": summary["raw_sha256"], "manifest": manifest,
                "reference_bindings": reference, "kernel_modules": {"synthetic.ko": PIN}, "launcher_receipt": receipt,
                "compiled_release_identity": identity, "compiled_release_fields": copy.deepcopy(compiled_fields),
                "unpacker": unpacker, "unpack_receipt": unpack_receipt,
                "qemu": delivery.qemu_log(log, manifest), "qemu_payloads": copy.deepcopy(payloads),
                "qemu_post_payloads": copy.deepcopy(payloads), "qemu_post_unpacker": dict(unpacker),
                "qemu_log_base64": base64.b64encode(log).decode(), "manifest_base64": base64.b64encode(manifest_bytes).decode(),
                "preinit_base64": base64.b64encode(conf).decode(), "artwork": dict(outputs), "commands": [],
                "aosp_compiled": False, "kernel_compiled": False, "hardware_verified": False,
                "production_authorized": False, "installable": False}
    run = {"id": scope_value["run_id"], "workflow_id": 9, "run_attempt": 1, "event": "workflow_dispatch",
           "head_branch": "main", "head_sha": F, "path": static.WORKFLOW,
           "repository": {"id": 1473245948}, "head_repository": {"id": 1473245948},
           "actor": {"id": 155229451}, "triggering_actor": {"id": 155229451},
           "status": "completed", "conclusion": "success"}
    job = {"id": scope_value["job_id"], "run_id": run["id"], "run_attempt": 1, "head_sha": F,
           "name": "Static Alpha002 "+stage, "status": "completed", "conclusion": "success",
           "steps": [{"number": i, "name": name, "status": "completed", "conclusion": "success"}
                     for i, name in enumerate(("Confirm exact reviewed checkout", "Run static stage"), 1)]}
    jobs, artifacts = {"total_count": 1, "jobs": [job]}, {"total_count": 0, "artifacts": []}
    mods = {"alpha002_boundary": boundary, "alpha002_observation": observation, "alpha002_delivery": delivery,
            "alpha002_packaging": packaging, "reference": SimpleNamespace(b=binding)}
    return rebind_package_terminal((mods, accepted, lock, run, jobs, artifacts, b"", None), evidence), evidence


def rebind_package_terminal(args, evidence, size_delta=0):
    # Independent synthetic archive summary, not a claimed real ZIP hash.
    # Recompute the inventory and every dependent terminal digest so mutations
    # test semantic reconciliation rather than a stale hash.
    mods, accepted, lock, run, jobs, artifacts, _, files = args
    accepted = copy.deepcopy(accepted)
    summary = accepted["package"]
    manifest = evidence["manifest"]
    system = manifest["files"]["system"]
    receipt = evidence["launcher_receipt"]
    ids = {"documents/Readom.sh": {"bytes": receipt["launcher_bytes"], "sha256": receipt["launcher_sha256"]},
           "documents/"+system["name"]: {k: system[k] for k in ("bytes", "sha256")}}
    for key, name in (("manifest_base64", "manifest.json"), ("preinit_base64", "pw3-preinit.conf")):
        raw = base64.b64decode(evidence[key])
        ids[name] = {"bytes": len(raw), "sha256": static.sha(raw)}
    provenance = static.canonical(evidence)+b"\n"
    sums = "".join(ids[n]["sha256"]+"  "+n+"\n" for n in sorted(ids)).encode()
    ids.update({"PROVENANCE.json": {"bytes": len(provenance), "sha256": static.sha(provenance)},
                "SHA256SUMS": {"bytes": len(sums), "sha256": static.sha(sums)}})
    size = 22+sum(v["bytes"]+76+2*len(n.encode("ascii")) for n, v in ids.items())+size_delta
    # A synthetic identity for the summary only, not a real binary hash.
    synthetic_zip_sha = static.digest({"synthetic_inventory": ids, "bytes": size})
    archive = {"name": manifest["version"]+"-NOT-A-RELEASE.zip", "bytes": size,
               "sha256": synthetic_zip_sha, "inventory": ids}
    summary.update(zip_bytes=size, zip_sha256=synthetic_zip_sha)
    _, faces = face_fixture()
    worker = {"schema": 1, "kind": "alpha002-static-worker-evidence", "scope": accepted["scope"],
              "outputs": accepted["outputs"], "package": summary, "faces_sha256": static.digest(faces),
              "evidence_sha256": static.digest({"evidence": evidence, "archive": archive})}
    cleanup = {"worker_sha256": static.digest(worker), "scratch_removed": True, "children_reaped": True,
               "mounts_removed": True, "retained_artifacts": 0, "production_authorized": False}
    lines = [(name+" ").encode()+static.canonical(value) for name, value in (
        ("ALPHA002_STATIC_WORKER_EVIDENCE", worker), ("ALPHA002_STATIC_RENDER_FACES", faces),
        ("ALPHA002_STATIC_PACKAGE_EVIDENCE", evidence), ("ALPHA002_STATIC_ARCHIVE_EVIDENCE", archive),
        ("ALPHA002_STATIC_CLEANUP", cleanup))]
    log = b"\n".join(lines)+b"\n"
    accepted.update(run_sha256=static.digest(run), jobs_sha256=static.digest(jobs),
                    artifacts_sha256=static.digest(artifacts), log_sha256=static.sha(log),
                    worker_sha256=static.digest(worker), cleanup_sha256=static.digest(cleanup))
    return mods, accepted, lock, run, jobs, artifacts, log, files


class StaticTests(unittest.TestCase):
    def test_empty_authority_and_live_bridge_denial_before_project_import(self):
        raw = (ROOT/static.AUTHORITY).read_bytes()
        authority = static.authority_document(raw)
        self.assertEqual(authority["locks"], [])
        self.assertEqual(authority["posttrial"], [])
        self.assertEqual(authority["integration"], [])
        with mock.patch.object(static, "load_helpers") as helpers, \
             mock.patch.object(static.subprocess, "Popen") as process, \
             mock.patch.object(static.sys, "argv", ["alpha002-static.py"]):
            with self.assertRaisesRegex(ValueError, "HOLD: no independently reviewed static lock"):
                static.main()
            helpers.assert_not_called()
            process.assert_not_called()
        nonempty = fixture("preview")[0]
        with self.assertRaisesRegex(ValueError, "authenticated static platform approval"):
            static.admit_platform(nonempty)
        with self.assertRaisesRegex(ValueError, "independent static cleanup"):
            static.finish_platform({}, {})

    def test_canonical_authority_and_strict_json(self):
        for raw in (b'{"a":1,"a":2}\n', b'{"a":1e999}\n', b'{"a":NaN}\n',
                    b'{"a":1.0}\n', b'{ "a":1}\n', b'{"a":1}', b'{"a":1}\n\n'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                static.parse(raw)
        for key, value in (("schema", True), ("kind", "guarded-provider"), ("locks", {}), ("grants", [])):
            auth = fixture("preview")[0]
            auth[key] = value
            with self.assertRaises(ValueError):
                static.authority_document(static.canonical(auth)+b"\n")

    def test_stage_consistency_positive_not_authority(self):
        self.assertIsNone(check(fixture("preview")))
        self.assertEqual(check(fixture("control")), outputs_fixture())
        self.assertEqual(check(fixture("alpha-002")), outputs_fixture())
        with self.assertRaises(ValueError):
            static.admit_platform(fixture("alpha-002")[0])

    def test_independent_fixed_input_pins(self):
        pins = independent_pins()
        self.assertEqual(static.FIXED_INPUTS, pins)
        self.assertTrue(all(static.hexpin(pin) for _, pin in pins.values()))
        for role in pins:
            with self.subTest(role=role):
                lock = lock_fixture()
                self.assertEqual(static.lock_shape(lock), lock)
                lock["package_files"][static.BUILD_ROLES[role]]["sha256"] = "0"*64
                with self.assertRaisesRegex(ValueError, "fixed reference/tool archive pin"):
                    static.lock_shape(lock)

    def test_stage_identity_and_attempt_mutations(self):
        for key, value in (("repository_id", 1), ("actor_id", 1), ("triggering_actor_id", 1),
                           ("attempt", True), ("attempt", 2), ("event", "push"), ("ref", "refs/heads/dev"),
                           ("run_id", 0), ("job_id", 0), ("workflow_id", 0), ("stage", "alpha-001"),
                           ("workflow_blob", "f"*40), ("checkout", S)):
            with self.subTest(key=key, value=value):
                values = fixture("preview")
                self.assertIsNone(check(values))
                values[1]["scope"][key] = value
                values[2][key] = value
                reason = "static grant scope/expiry/rights/quota" if key in ("workflow_blob", "checkout") else "static stage identity"
                with self.assertRaisesRegex(ValueError, reason):
                    check(values)
        values = fixture("preview")
        self.assertIsNone(check(values))
        values[1]["scope"]["run_id"] = 99
        with self.assertRaisesRegex(ValueError, "static grant scope/expiry/rights/quota"):
            check(values)

    def test_grant_expiry_quota_rights_and_pin_mutations(self):
        for key, value in (("expires", NOW), ("issued", NOW+1), ("expires", NOW+361),
                           ("free_quota_confirmed", 1), ("retention", True), ("preview_disclosure", False),
                           ("owner_approval_sha256", None), ("rights_sha256", ""), ("hq_approval_sha256", "bad"),
                           ("authority_sha256", "b"*64), ("lock_sha256", "b"*64),
                           ("plan_sha256", "b"*64), ("source_commit", P)):
            with self.subTest(key=key, value=value):
                values = fixture("preview")
                self.assertIsNone(check(values))
                values[1][key] = value
                with self.assertRaisesRegex(ValueError, "static grant scope/expiry/rights/quota"):
                    check(values)

    def test_closure_lock_and_fixed_reference_bounds(self):
        for change in ("missing-source", "authority-self-pin", "source-mode", "source-size", "role",
                       "font-path", "reference", "seconds", "scratch", "network", "boolean"):
            with self.subTest(change=change):
                lock = lock_fixture()
                self.assertEqual(static.lock_shape(lock), lock)
                reasons = {"missing-source": "static source closure inventory",
                           "authority-self-pin": "static source closure inventory",
                           "source-mode": "static file pin", "source-size": "static file pin",
                           "role": "static role pin", "font-path": "fixed legacy paths",
                           "reference": "fixed reference/tool archive pin", "seconds": "whole-job bounds",
                           "scratch": "whole-job bounds", "network": "reference pair aggregate bound",
                           "boolean": "whole-job bounds"}
                if change == "missing-source":
                    del lock["source_files"][static.WORKFLOW]
                elif change == "authority-self-pin":
                    lock["source_files"][static.AUTHORITY] = dict(lock["source_files"][static.SVG])
                elif change == "source-mode":
                    lock["source_files"][static.SVG]["mode"] = 0o7550
                elif change == "source-size":
                    lock["source_files"][static.SVG]["bytes"] = 8*static.MIB+1
                elif change == "role":
                    lock["render_roles"]["git"] = "/foreign/git"
                elif change == "font-path":
                    old = lock["render_roles"]["DejaVuSans.ttf"]
                    lock["render_files"]["/other/font"] = lock["render_files"].pop(old)
                    lock["render_roles"]["DejaVuSans.ttf"] = "/other/font"
                elif change == "reference":
                    lock["package_files"][static.BUILD_ROLES["reference_packed"]]["bytes"] -= 1
                elif change == "seconds":
                    lock["bounds"]["preview"]["seconds"] = 361
                elif change == "scratch":
                    lock["bounds"]["preview"]["scratch_bytes"] += 1
                elif change == "network":
                    lock["bounds"]["control"]["network_bytes"] = 1
                else:
                    lock["bounds"]["control"]["pids"] = True
                with self.assertRaisesRegex(ValueError, reasons[change]):
                    static.lock_shape(lock)
        self.assertIsNotNone(static.lock_shape(lock_fixture()))

    def test_distinct_static_review_roles_and_prior_control(self):
        for case in ("posttrial", "integration", "duplicate", "wrong-output", "wrong-control-checkout",
                     "wrong-control-attempt", "wrong-control-run", "wrong-control-terminal", "old-raw"):
            with self.subTest(case=case):
                authority, grant, observed, lock, prior = fixture("alpha-002")
                self.assertEqual(check((authority, grant, observed, lock, prior)), outputs_fixture())
                if case in ("posttrial", "integration"):
                    authority[case].clear()
                elif case == "duplicate":
                    authority["integration"].append(copy.deepcopy(authority["integration"][0]))
                elif case == "wrong-output":
                    authority["integration"][0]["outputs"] = dict(outputs_fixture(), asset_sha256="b"*64)
                elif case == "wrong-control-checkout":
                    prior["control"]["scope"]["checkout"] = P
                elif case == "wrong-control-attempt":
                    prior["control"]["scope"]["attempt"] = 2
                elif case == "wrong-control-run":
                    prior["control"]["scope"]["run_id"] = observed["run_id"]
                elif case == "wrong-control-terminal":
                    prior["control"]["conclusion"] = "failure"
                else:
                    prior["control"]["package"]["raw_sha256"] = static.ALPHA001
                grant["authority_sha256"] = static.digest(authority)
                grant["prior_control_sha256"] = static.digest(prior["control"])
                reason = {"wrong-control-checkout": "same-checkout accepted control",
                          "wrong-control-attempt": "static stage identity",
                          "wrong-control-run": "same-checkout accepted control",
                          "wrong-control-terminal": "independent terminal acceptance consistency",
                          "old-raw": "unchanged control identity"}.get(case, "exact independently reviewed static record")
                with self.assertRaisesRegex(ValueError, reason):
                    check((authority, grant, observed, lock, prior))

    def test_preview_never_admits_package_or_prior_output(self):
        values = fixture("preview")
        self.assertIsNone(check(values))
        values[4]["preview"] = terminal(values[3], "preview", P, 10, outputs_fixture())
        values[1]["prior_preview_sha256"] = static.digest(values[4]["preview"])
        with self.assertRaisesRegex(ValueError, "preview cannot admit image work"):
            check(values)
        with mock.patch.object(static, "_compose_image") as editor:
            with self.assertRaisesRegex(ValueError, "package artwork approval"):
                static._build_package({k: mock.Mock() for k in ("alpha002_inputs", "alpha002_packaging",
                    "alpha002_delivery", "reference", "edit_image", "alpha002_observation")},
                    "preview", P, {}, 1, {}, None, Path("/not-used"), mock.Mock())
            editor.assert_not_called()

    def test_actual_output_ids_use_pure_artwork_primitives(self):
        source, files = artwork_fixture()
        with mock.patch.object(art, "source_bytes", side_effect=AssertionError("guarded Git forbidden")):
            ids = artwork_ids(source, files)
            self.assertEqual(ids["asset_sha256"], static.sha(files["sleep-en.pgm"]))
            self.assertEqual(art.decode_preview(files["sleep-preview.png"]), art.pixels(files["sleep-en.pgm"]))
            for name in files:
                broken = dict(files)
                broken[name] += b"\0"
                with self.subTest(name=name), self.assertRaises(ValueError):
                    artwork_ids(source, broken)
            with self.assertRaises(ValueError):
                artwork_ids(source+b" ", files)

    def test_actual_glyph_trace_fallback_and_coverage(self):
        raw, faces = face_fixture()
        self.assertEqual(len(observation.face_runs(raw, static.FONT_PATHS)), 3)
        self.assertEqual(static.verify_face_reports(observation, faces), faces)
        bad = copy.deepcopy(faces)
        bad["passes"][1]["sha256"] = "b"*64
        with self.assertRaises(ValueError):
            static.verify_face_reports(observation, bad)
        for bad in (raw.replace(b"/fonts/", b"/other/", 1), raw.replace(b"\t0\t0\t", b"\t1\t0\t", 1),
                    raw.replace(b"\t1,1", b"\t0,1", 1), raw.splitlines()[0]+b"\n", raw+raw):
            with self.assertRaises(ValueError):
                observation.face_runs(bad, static.FONT_PATHS)

    def test_preview_transport_exact_bytes_and_cleanup(self):
        source, files = artwork_fixture()
        ids = artwork_ids(source, files)
        lock = lock_fixture()
        accepted = terminal(lock, "preview", P, 10, ids)
        scope_value = accepted["scope"]
        run = {"id": 10, "workflow_id": 9, "run_attempt": 1, "event": "workflow_dispatch",
               "head_branch": "main", "head_sha": P, "path": static.WORKFLOW,
               "repository": {"id": 1473245948}, "head_repository": {"id": 1473245948},
               "actor": {"id": 155229451}, "triggering_actor": {"id": 155229451},
               "status": "completed", "conclusion": "success"}
        job = {"id": 110, "run_id": 10, "run_attempt": 1, "head_sha": P, "name": "Static Alpha002 preview",
               "status": "completed", "conclusion": "success",
               "steps": [{"number": i, "name": name, "status": "completed", "conclusion": "success"}
                         for i, name in enumerate(("Confirm exact reviewed checkout", "Run static stage"), 1)]}
        jobs = {"total_count": 1, "jobs": [job]}
        artifacts = {"total_count": 0, "artifacts": []}
        _, faces = face_fixture()
        worker = {"schema": 1, "kind": "alpha002-static-worker-evidence", "scope": scope_value, "outputs": ids,
                  "package": None, "evidence_sha256": None, "faces_sha256": static.digest(faces)}
        cleanup = {"worker_sha256": static.digest(worker), "scratch_removed": True, "children_reaped": True,
                   "mounts_removed": True, "retained_artifacts": 0, "production_authorized": False}
        preview_cleanup = {"files": {k: {"bytes": len(v), "sha256": static.sha(v)} for k, v in files.items()},
                           "scratch_removed": True, "retained_artifacts": 0, "production_authorized": False}
        lines = static.preview_lines(files)
        lines.extend([b"ALPHA002_STATIC_WORKER_EVIDENCE "+static.canonical(worker),
                      b"ALPHA002_STATIC_RENDER_FACES "+static.canonical(faces),
                      b"ALPHA002_PREVIEW_CLEANUP "+static.canonical(preview_cleanup),
                      b"ALPHA002_STATIC_CLEANUP "+static.canonical(cleanup)])
        log = b"\n".join(lines)+b"\n"
        accepted.update(run_sha256=static.digest(run), jobs_sha256=static.digest(jobs),
                        artifacts_sha256=static.digest(artifacts), log_sha256=static.sha(log),
                        worker_sha256=static.digest(worker), cleanup_sha256=static.digest(cleanup))
        mods = {"alpha002_boundary": boundary, "alpha002_artwork": art, "alpha002_inputs": safe,
                "alpha002_observation": observation}
        self.assertEqual(static.terminal_evidence(mods, accepted, lock, run, jobs, artifacts, log, files), accepted)
        # Rebind synthetic hash to each malformed input so semantic checks,
        # not merely the outer digest comparison, reject it.
        for malformed in (log.replace(b"ALPHA002_PREVIEW_BYTES", b"OTHER_BYTES", 1),
                          log.replace(b'"scratch_removed":true', b'"scratch_removed":false', 1),
                          log+b"ALPHA002_STATIC_WORKER_EVIDENCE "+static.canonical(worker)+b"\n"):
            bad = dict(accepted, log_sha256=static.sha(malformed))
            with self.assertRaises(ValueError):
                static.terminal_evidence(mods, bad, lock, run, jobs, artifacts, malformed, files)
        # Reorder otherwise complete valid disclosure records and recompute
        # log digests; these mutations must reach the ordering predicate.
        moved = lines[len(static.preview_lines(files)):-2] + [lines[-1]] + \
                static.preview_lines(files) + [lines[-2]]
        for reordered in (moved, lines[:-2]+[lines[-1], lines[-2]]):
            badlog = b"\n".join(reordered)+b"\n"
            with self.assertRaisesRegex(ValueError, "preview cleanup precedes static cleanup"):
                static.terminal_evidence(mods, dict(accepted, log_sha256=static.sha(badlog)),
                                         lock, run, jobs, artifacts, badlog, files)
        for name in (b"ALPHA002_STATIC_PACKAGE_EVIDENCE", b"ALPHA002_STATIC_ARCHIVE_EVIDENCE",
                     b"ALPHA002_STATIC_UNEXPECTED"):
            badlog = log+name+b" {}\n"
            with self.assertRaisesRegex(ValueError, "cross-stage or unknown static terminal record"):
                static.terminal_evidence(mods, dict(accepted, log_sha256=static.sha(badlog)),
                                         lock, run, jobs, artifacts, badlog, files)
        badrun = dict(run, run_attempt=2)
        with self.assertRaises(ValueError):
            static.terminal_evidence(mods, dict(accepted, run_sha256=static.digest(badrun)), lock,
                                     badrun, jobs, artifacts, log, files)
        badjobs = copy.deepcopy(jobs)
        badjobs["jobs"][0]["steps"][1]["conclusion"] = "failure"
        with self.assertRaises(ValueError):
            static.terminal_evidence(mods, dict(accepted, jobs_sha256=static.digest(badjobs)), lock,
                                     run, badjobs, artifacts, log, files)
        badart = {"total_count": 1, "artifacts": [{}]}
        with self.assertRaises(ValueError):
            static.terminal_evidence(mods, dict(accepted, artifacts_sha256=static.digest(badart)), lock,
                                     run, jobs, badart, log, files)

    def test_exact_original_sleep_metadata(self):
        layout = (4096, [4096], "Mode: 0644\nFlags: 0x80080\nFile ACL: 0\n", "synthetic attrs")
        self.assertEqual(static.sleep_layout(layout), layout)
        for old, new in (("0644", "0600"), ("0x80080", "0x80000"), ("File ACL: 0", "File ACL: 1")):
            with self.assertRaises(ValueError):
                static.sleep_layout((layout[0], layout[1], layout[2].replace(old, new), layout[3]))

    def test_composition_wrong_asset_denied_before_editor(self):
        modules = {"alpha002_inputs": mock.Mock(), "edit_image": mock.Mock(),
                   "candidate_intake": mock.Mock(), "alpha002_compose": mock.Mock()}
        with self.assertRaisesRegex(ValueError, "approved exact sleep bytes"):
            static._compose_image(modules, Path("/never-read"), b"wrong", outputs_fixture(), Path("/never-written"))
        modules["edit_image"].edit_image.assert_not_called()
        modules["alpha002_inputs"].read.assert_not_called()

    def test_dual_base_range_slack_and_alias(self):
        with tempfile.TemporaryDirectory() as name:
            work = Path(name)
            original, alpha, final = (work/n for n in ("original", "alpha", "final"))
            original.write_bytes(b"abcdefgh")
            alpha.write_bytes(b"aXYdefgh")
            final.write_bytes(b"aXZdeUVh")
            # Same allowed full range union as the real composition verifier;
            # the final slack byte may not be changed.
            union = [(1, b"XZ"), (5, b"UV")]
            composition.nonoverlap(union)
            rom.exact_diff(original, final, union)
            rom.exact_diff(alpha, final, union)
            final.write_bytes(b"aXZdeUV!")
            for base in (original, alpha):
                with self.assertRaises(ValueError):
                    rom.exact_diff(base, final, union)
            with self.assertRaises(ValueError):
                composition.nonoverlap([(1, b"XZ"), (2, b"Z")])

    def test_distinct_package_and_qemu_identity(self):
        static.package_shape(package_fixture("control"), "control")
        static.package_shape(package_fixture("alpha-002"), "alpha-002")
        for key, value in (("raw_sha256", static.ALPHA001), ("incremental", "ooonana.alpha.000100.00001"),
                           ("qemu_checks", 14), ("installer_bound", False), ("hardware_verified", True),
                           ("production_authorized", True), ("zip_bytes", static.PACKAGE_CAP+1)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                static.package_shape(dict(package_fixture("alpha-002"), **{key: value}), "alpha-002")
        manifest = {"files": {"system": {"name": "system.img.zst", "unpacked_bytes": 512},
                              "data": {"name": "data.img.zst", "unpacked_bytes": 1024}}}
        rows = ["ok "+name+" (exit "+str(code)+")" for name, code in delivery.QEMU_CASES]
        rows.extend("ok payload "+k+": "+manifest["files"][k]["name"]+" -> "+
                    str(manifest["files"][k]["unpacked_bytes"])+" bytes in 1 s under QEMU (exit 0)"
                    for k in ("system", "data"))
        rows.append("15 of 15 passed")
        self.assertEqual(delivery.qemu_log(("\n".join(rows)+"\n").encode(), manifest)["checks"], 15)
        with self.assertRaises(ValueError):
            delivery.qemu_log(("\n".join(rows[1:])+"\n").encode(), manifest)

    def test_strict_new_delivery_zip_readback(self):
        with tempfile.TemporaryDirectory() as name:
            work = Path(name)
            (work/"launcher").mkdir()
            (work/"payload").mkdir()
            manifest = {"version": "phase4-test", "files": {"system": {"name": "readom-system-phase4-test.img.zst",
                        "bytes": 7, "sha256": static.sha(b"payload")}}}
            manifest_raw = static.canonical(manifest)+b"\n"
            shell = b"synthetic shell"
            for path, raw in (("launcher/Readom.sh", shell), ("payload/manifest.json", manifest_raw),
                              ("payload/readom-system-phase4-test.img.zst", b"payload"),
                              ("pw3-preinit.conf", b"conf")):
                (work/path).write_bytes(raw)
            evidence = {"kind": "synthetic only", "manifest": manifest,
                        "launcher_receipt": {"launcher_bytes": len(shell), "launcher_sha256": static.sha(shell)},
                        "manifest_base64": base64.b64encode(manifest_raw).decode(),
                        "preinit_base64": base64.b64encode(b"conf").decode()}
            result = static.final_zip(safe, delivery, work, manifest, evidence)
            package = {"zip_sha256": result["sha256"], "zip_bytes": result["bytes"]}
            self.assertEqual(static.verify_archive_evidence(evidence, result, package), result["inventory"])
            wrong = copy.deepcopy(result)
            wrong["inventory"]["SHA256SUMS"]["sha256"] = PIN
            with self.assertRaises(ValueError):
                static.verify_archive_evidence(evidence, wrong, package)
            data = (work/result["name"]).read_bytes()
            self.assertEqual(result["sha256"], static.sha(data))
            self.assertEqual(len(result["inventory"]), 6)
            self.assertEqual(delivery.archive_inventory(data, result["inventory"]), result["inventory"])
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                self.assertEqual(z.namelist(), sorted(result["inventory"]))
            for bad in (data+b"hidden", data[:-1]):
                with self.assertRaises(ValueError):
                    delivery.archive_inventory(bad, result["inventory"])
            wrong = copy.deepcopy(result["inventory"])
            wrong["manifest.json"]["sha256"] = PIN
            with self.assertRaises(ValueError):
                delivery.archive_inventory(data, wrong)

    def test_terminal_package_full_consistency(self):
        for stage in ("control", "alpha-002"):
            with self.subTest(stage=stage):
                args, _ = package_terminal_fixture(stage)
                self.assertEqual(static.terminal_evidence(*args), args[1])

    def test_terminal_package_contradictions_rebound(self):
        cases = (
            ("manifest raw", ("manifest", "files", "system", "unpacked_sha256"), "b"*64, "terminal system packed/raw binding"),
            ("manifest geometry", ("manifest", "files", "system", "unpacked_bytes"), 512, "terminal system packed/raw binding"),
            ("manifest version", ("manifest", "version"), "phase4-wrong", "terminal schema4 manifest identity"),
            ("manifest schema", ("manifest", "schema"), True, "terminal schema4 manifest identity"),
            ("manifest boot", ("manifest", "boot_image_sha256"), PIN, "terminal schema4 manifest identity"),
            ("manifest name", ("manifest", "files", "system", "name"), "wrong.img.zst", "terminal payload entry"),
            ("original data", ("manifest", "files", "data", "unpacked_sha256"), PIN, "terminal original data binding"),
            ("QEMU inventory", ("qemu_payloads",), {}, "terminal QEMU payload inventory"),
            ("QEMU post inventory", ("qemu_post_payloads",), {}, "terminal QEMU payload inventory"),
            ("QEMU unpacker after", ("qemu_post_unpacker", "sha256"), "b"*64, "terminal unpacker identity"),
            ("unpacker receipt", ("unpack_receipt", "bytes"), 43, "terminal unpacker identity"),
            ("unpacker source", ("unpack_receipt", "sources_sha256"), {}, "complete exact unpacker source set"),
            ("missing QEMU case", ("qemu_log_base64",), base64.b64encode(b"15 of 15 passed\n").decode(),
             "QEMU complete transcript"),
            ("compiled raw", ("compiled_release_fields", "system", "sha256"), "b"*64, "terminal compiled release fields"),
            ("compiled URL", ("compiled_release_identity", "urls"), [], "terminal compiled release pointers"),
            ("compiled CA", ("compiled_release_identity", "ca_sha256"), PIN, "terminal compiled release pointers"),
            ("launcher screen", ("launcher_receipt", "installer", "screens_manifest_sha256"), PIN, "terminal launcher installer/screen binding"),
            ("launcher template", ("launcher_receipt", "installer", "data_template_sha256"), PIN, "terminal launcher installer/screen binding"),
            ("launcher provenance", ("launcher_receipt", "kernel_sha256"), "b"*64, "terminal launcher provenance"),
            ("preinit", ("preinit_base64",), base64.b64encode(b"schema=1\n").decode(), "exact static record fields"),
            ("preinit original", ("reference_bindings", "files", "pw3-preinit-original.conf", "sha256"),
             "b"*64, "terminal original preinit binding"),
            ("artwork", ("artwork", "asset_sha256"), "b"*64, "static package stage/artwork/flags"),
            ("flags", ("aosp_compiled",), True, "static package stage/artwork/flags"),
            ("image", ("image", "sleep_sha256"), "b"*64, "terminal Alpha002 composition identity"),
        )
        for name, path, value, reason in cases:
            with self.subTest(case=name):
                args, evidence = package_terminal_fixture("alpha-002")
                self.assertEqual(static.terminal_evidence(*args), args[1])
                target = evidence
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                if path[0] == "reference_bindings":
                    evidence["launcher_receipt"]["module_provenance"] = copy.deepcopy(evidence["reference_bindings"])
                if path[0] == "manifest":
                    # Keep the recorded manifest bytes and its screen hash
                    # consistent; reject the semantic contradiction instead.
                    raw = static.canonical(evidence["manifest"])+b"\n"
                    evidence["manifest_base64"] = base64.b64encode(raw).decode()
                    evidence["launcher_receipt"]["installer"]["screens_manifest_sha256"] = static.sha(raw)
                rebound = rebind_package_terminal(args, evidence)
                with self.assertRaisesRegex(ValueError, reason):
                    static.terminal_evidence(*rebound)
        args, evidence = package_terminal_fixture("control")
        self.assertEqual(static.terminal_evidence(*args), args[1])
        evidence["image"] = {"unexpected": True}
        with self.assertRaisesRegex(ValueError, "control must not edit image"):
            static.terminal_evidence(*rebind_package_terminal(args, evidence))

    def test_terminal_package_transport_and_archive_denials(self):
        args, evidence = package_terminal_fixture("control")
        self.assertEqual(static.terminal_evidence(*args), args[1])
        for line in (b"ALPHA002_PREVIEW_BYTES sleep-en.pgm 0 YQ==\n",
                     b"ALPHA002_PREVIEW_CLEANUP {}\n"):
            bad = list(args)
            bad[6] = args[6]+line
            bad[1] = dict(args[1], log_sha256=static.sha(bad[6]))
            with self.assertRaisesRegex(ValueError, "cross-stage or unknown static terminal record"):
                static.terminal_evidence(*bad)
        # Rebind archive/worker/cleanup/acceptance to an impossible stored
        # envelope, preserving its entire independently derived inventory.
        with self.assertRaisesRegex(ValueError, "terminal stored ZIP envelope size"):
            static.terminal_evidence(*rebind_package_terminal(args, evidence, size_delta=1))
        lines = args[6].splitlines(keepends=True)
        bad = list(args)
        bad[6] = b"".join(lines[:-2]+[lines[-1], lines[-2]])
        bad[1] = dict(args[1], log_sha256=static.sha(bad[6]))
        with self.assertRaisesRegex(ValueError, "terminal cleanup follows worker evidence"):
            static.terminal_evidence(*bad)

    def test_true_ancestry_and_source_closure_fail_before_materialization(self):
        authority, grant, _, lock, prior = fixture("control")
        runner, inputs = mock.Mock(env={}), mock.Mock()
        runner.call.side_effect = [F.encode()+b"\n", b"", ValueError("synthetic ancestor denial")]
        with mock.patch.object(static.os.path, "lexists", return_value=False):
            with self.assertRaisesRegex(ValueError, "synthetic ancestor denial"):
                static.verify_checkout(inputs, runner, authority, grant, lock, prior)
        inputs.read.assert_not_called()
        self.assertEqual(runner.call.call_count, 3)
        # The ancestry alone cannot authorize changed executable source.
        authority, grant, _, lock, prior = fixture("preview")
        auth = static.canonical(authority)+b"\n"
        auth_blob = static.hashlib.sha1(b"blob "+str(len(auth)).encode()+b"\0"+auth).hexdigest()
        tree = b"".join(("100644 blob "+rec["blob"]+"\t"+path+"\0").encode()
                        for path, rec in lock["source_files"].items())
        current = tree+("100644 blob "+auth_blob+"\t"+static.AUTHORITY+"\0").encode()
        ancestor = tree.replace(WORKFLOW_BLOB.encode(), b"f"*40, 1)
        runner, inputs = mock.Mock(env={}), mock.Mock()
        runner.call.side_effect = [P.encode()+b"\n", b"", current, ancestor]
        inputs.read.return_value = auth
        with mock.patch.object(static.os.path, "lexists", return_value=False):
            with self.assertRaisesRegex(ValueError, "identical reviewed static source closure"):
                static.verify_checkout(inputs, runner, authority, grant, lock, prior)
        inputs.read.assert_called_once_with(static.ROOT/static.AUTHORITY, 8*static.MIB)

    def test_no_optimized_or_unexpected_cli_admission(self):
        with mock.patch.object(static.sys, "argv", ["alpha002-static.py", "--reference", "/foreign"]), \
             mock.patch.object(static, "_run_worker") as worker:
            with self.assertRaisesRegex(ValueError, "no command-line inputs"):
                static.main()
            worker.assert_not_called()
        with mock.patch.object(static, "sys", mock.Mock(argv=["alpha002-static.py"], flags=mock.Mock(optimize=1))), \
             mock.patch.object(static, "_run_worker") as worker:
            with self.assertRaisesRegex(ValueError, "unoptimized static driver"):
                static.main()
            worker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
