# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Synthetic Alpha 002 source contracts only. No renderer/SDK/image/device runs."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import alpha002_compose as compose
import alpha002_control as control
import alpha002_inputs as safe
import alpha002_packaging as package
import alpha002_preflight as pre
import candidate_intake as intake
import edit_image as rom


def archive(extra=(), signed=False):
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, data in (("AndroidManifest.xml", b"manifest"), ("classes.dex", b"dex"),
                           ("resources.arsc", b"resources"), *extra):
            z.writestr(name, data)
        if signed:
            z.writestr("META-INF/TEST.SF", b"synthetic signer metadata")
    return target.getvalue()


class InputTests(unittest.TestCase):
    def test_private_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            source = work / "source"
            source.write_bytes(b"abc")
            sha = hashlib.sha256(b"abc").hexdigest()
            safe.snapshot(source, work / "copy", 3, sha)
            self.assertEqual(safe.read(work / "copy", 3, sha), b"abc")
            with self.assertRaises(ValueError):
                safe.read(source, 2)
            with self.assertRaises(ValueError):
                safe.snapshot(source, work / "wrong", 3, "0"*64)

    def test_symlink_ancestor_and_leaf(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "actual").mkdir()
            (root / "actual/file").write_bytes(b"x")
            (root / "alias").symlink_to(root / "actual", target_is_directory=True)
            (root / "link").symlink_to(root / "actual/file")
            for path in (root / "alias/file", root / "link"):
                with self.subTest(path=path.name), self.assertRaises((OSError, ValueError)):
                    safe.read(path, 8)

    def test_hardlink_and_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "file"
            path.write_bytes(b"a")
            with self.assertRaises(ValueError):
                with safe.regular(path, 8):
                    path.write_bytes(b"b")
            os.link(path, path.with_name("alias"))
            with self.assertRaises(ValueError):
                safe.read(path, 8)

    def test_complete_materialization(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src/file").write_bytes(b"v")
            (root / "src/file").chmod(0o644)
            expected = {"src/file": b"v"}
            safe.tree_bytes(root, expected)
            for extra in ("unexpected", "ignored.extra"):
                (root / extra).write_bytes(b"x")
                with self.assertRaises(ValueError):
                    safe.tree_bytes(root, expected)
                (root / extra).unlink()
            (root / "src/file").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                safe.tree_bytes(root, expected)
            (root / "src/file").unlink()
            (root / "src/file").symlink_to(root / "other")
            with self.assertRaises(ValueError):
                safe.tree_bytes(root, expected)

    def test_duplicate_json_and_nonfinite(self):
        for value in (b'{"a":1,"a":2}', b'{"a":NaN}'):
            with self.assertRaises(ValueError):
                safe.json_bytes(value)


class ArchiveTests(unittest.TestCase):
    def test_payload_equivalence(self):
        a = safe.apk_payload(archive(), False)
        b = safe.apk_payload(archive(signed=True), True)
        self.assertEqual(a, b)
        with self.assertRaises(ValueError):
            safe.apk_payload(archive(signed=True), False)
        self.assertNotEqual(a, safe.apk_payload(archive((("res/extra", b"x"),)), False))

    def test_ambiguous_names(self):
        for items in ((("a", b"x"), ("a/b", b"y")),
                      (("a/b", b"x"), ("a", b"y")),
                      (("a/", b""), ("a", b"x")),
                      (("A/x", b"x"), ("a/y", b"y")),
                      (("../outside", b"x"),), (("a//b", b"x"),),
                      (("lib/x.so", b"x"),), (("res/a\\b", b"x"),)):
            with self.subTest(items=items), self.assertRaises((ValueError, zipfile.BadZipFile)):
                safe.apk_payload(archive(items), False)

    def test_nul_original_name(self):
        data = archive((("res/nulXname", b"x"),))
        data = data.replace(b"res/nulXname", b"res/nul\0name")
        with self.assertRaises((ValueError, zipfile.BadZipFile)):
            safe.apk_payload(data, False)

    def test_local_central_mismatch(self):
        data = bytearray(archive())
        data[30] = ord("Z")
        with self.assertRaises((ValueError, zipfile.BadZipFile)):
            safe.apk_payload(bytes(data), False)

    def test_false_declared_size(self):
        data = bytearray(archive())
        central = data.index(b"PK\x01\x02")
        struct.pack_into("<I", data, 22, 1)
        struct.pack_into("<I", data, central+24, 1)
        with self.assertRaises((ValueError, zipfile.BadZipFile)):
            safe.apk_payload(bytes(data), False)

    def test_no_hidden_bytes(self):
        for data in (b"x" + archive(), archive() + b"x"):
            with self.assertRaises((ValueError, zipfile.BadZipFile)):
                safe.apk_payload(data, False)


class CompositionTests(unittest.TestCase):
    def property_bytes(self):
        return ("ro.product.locale=en-US\nro.build.fingerprint=Readom/test\n"
                "ro.build.version.incremental=" + rom.ALPHA_INCREMENTAL + "\n").encode()

    def test_distinct_incremental(self):
        old = self.property_bytes()
        new = compose.incremental(old)
        self.assertEqual(len(new), len(old))
        self.assertEqual(new, old.replace(rom.ALPHA_INCREMENTAL.encode(), compose.INCREMENTAL.encode()))
        self.assertEqual(intake.props(new)["ro.build.fingerprint"], "Readom/test")

    def test_property_rejections(self):
        original = self.property_bytes()
        for value in (original.replace(b"en-US", b"zh-CN"),
                      original.replace(b"ro.build.fingerprint=Readom/test\n", b""),
                      original + original.splitlines(keepends=True)[-1],
                      original.replace(b"incremental=", b"incremental= "),
                      original.replace(b"\n", b"\r\n")):
            with self.assertRaises(ValueError):
                compose.incremental(value)

    def test_range_union_full_diff(self):
        # Synthetic bytes only; real ext4/layout/hash preservation is not tested.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b = root / "before", root / "after"
            a.write_bytes(b"abcdefghij")
            b.write_bytes(b"aXXdefYYij")
            edits = [(1, b"XX"), (6, b"YY")]
            compose.nonoverlap(edits)
            rom.exact_diff(a, b, edits)
            b.write_bytes(b"aXXdeZYYij")
            with self.assertRaises(ValueError):
                rom.exact_diff(a, b, edits)
            with self.assertRaises(ValueError):
                compose.nonoverlap([(1, b"XX"), (2, b"YY")])

    def test_exact_plan_and_empty_approval(self):
        plan = compose.checked_plan()
        self.assertEqual(plan, compose.expected_plan())
        self.assertEqual(plan["render_source"]["commit"], compose.SOURCE)
        self.assertNotEqual(plan["render_source"]["commit"], plan["historical_render_commit"])
        # Exact empty committed lists must block both prospective and historical routes.
        with self.assertRaises(ValueError):
            pre.review("sleep_assets", {"kind": "alpha002-prospective-render"})
        with self.assertRaises(ValueError):
            pre.review("signed_apks", {"kind": "synthetic"})
        with self.assertRaises(ValueError):
            intake.require_review("sleep_assets", plan["sleep"])

    def test_keyboard_source_closure(self):
        checkout = pre.git("rev-parse", "HEAD").decode().strip()
        self.assertEqual(pre.keyboard_source(checkout, compose.SOURCE),
                         pre.sha(safe.read(pre.ROOT / pre.SOURCE_MANIFEST, 1 << 20)))

    def test_keyboard_untrusted_receipt(self):
        with self.assertRaises(ValueError):
            pre.keyboard_prerequisites(Path("/no-file"), Path("/no-file"), {}, {},
                                       "a"*40, {}, "0"*64)

    def test_prospective_provenance(self):
        plan = compose.checked_plan()
        handoff = compose.source_provenance(plan)
        self.assertEqual(handoff["source_commit"], pre.ART_SOURCE)
        self.assertFalse(handoff["approved_for_image_edit"])
        env = {"schema":1, "kind":"alpha002-render-environment", "source_commit":compose.SOURCE,
               "tools":handoff["tools_sha256"], "fonts":handoff["fonts"],
               "closure_sha256":"1"*64, "adapter_sha256":"2"*64}
        with self.assertRaises(ValueError):
            compose.render_admission(plan, env)


class ControlTests(unittest.TestCase):
    # This fixture models authenticated evidence; it is NOT real Actions evidence.
    def fixture(self):
        checkout = "a"*40
        plan_sha = safe.canonical(compose.expected_plan())
        env_sha = "b"*64
        version = "phase4-" + checkout[:12] + "-control"
        name = "readom-system-" + version + ".img.zst"
        system = {"name":name, "bytes":190831781, "sha256":control.PACKED,
                  "unpacked_bytes":536870912, "unpacked_sha256":control.RAW}
        url = "https://github.com/Ooonana/ooonana-kindle/releases/download/" + version + "/" + name
        template_sha = "ed2c9c44393c9ac7768854567e6729c5d3d46939f9460e2c1008bc9c98fb2b2c"
        data_sha = "414954ac6c405972fb6f6549cbeac94f596ad3785e2b62a26d3f47e1bbef065e"
        render = {"schema":1, "kind":"alpha002-prospective-sleep-render",
                  "checkout":checkout, "stage":"control", "source_commit":compose.SOURCE,
                  "composition_sha256":plan_sha, "environment_sha256":env_sha,
                  "asset_sha256":pre.ART_SHA, "bytes":1552273, "repeat_sha256":pre.ART_SHA}
        evidence = {"schema":1, "kind":"reference-derived-control-repack",
                    "source_commit":checkout, "upstream_system_sha256":control.RAW,
                    "raw_sha256":control.RAW, "aosp_compiled":False, "kernel_compiled":False,
                    "physical_boot_verified":False, "functional_changes":False,
                    "image_edit_receipt":None, "independent_image_verification":None,
                    "identity":None, "boot_image_sha256":control.BOOT,
                    "reference_bindings":{"independently_compiled":False, "contains_device_data":False,
                      "upstream_launcher_sha256":"20a7f7e86860ccdb35d05cadf9d7e15e8c3204e952bebff94c828e28401c8ac1",
                      "release_fields":{"system":{"bytes":536870912,"sha256":control.RAW},
                                        "packed":{"bytes":190831781,"sha256":control.PACKED},
                                        "template":{"bytes":1234,"sha256":template_sha},
                                        "data":{"bytes":1879048192,"sha256":data_sha}}},
                    "manifest":{"schema":4,"version":version,"boot_image_sha256":control.BOOT,
                                "files":{"system":system,"data":{"name":"readom-data-"+version+".img.zst","bytes":1234,
                                                                  "sha256":template_sha,"unpacked_bytes":1879048192,
                                                                  "unpacked_sha256":data_sha}}},
                    "launcher_receipt":{"schema":2,"kind":"reference-derived-launcher-source-compiled",
                       "contains_device_data":False,"launcher_sha256":"d"*64,
                       "installer":{"payload":{k:system[k] for k in ("name","bytes","sha256")},
                                    "build_incremental":control.ORIGINAL_INCREMENTAL,"payload_urls":[url]}},
                    "compiled_release_identity":{"version":version,"payload_name":name,
                        "incremental":control.ORIGINAL_INCREMENTAL,"urls":[url],
                        "template_sha256":template_sha,"ca_sha256":package.CA_SHA}}
        result = {"archive":version+"-NOT-A-RELEASE.zip","bytes":198674006,"sha256":"e"*64,
                  "system_sha256":control.RAW,"launcher_sha256":"d"*64}
        terminal = {"checkout":checkout,"run_id":11,"job_id":12,"qemu_payload_checks":15,
                    "launcher_repeat_sha256":"d"*64,"zip_readback_sha256":"e"*64,
                    "cleanup_verified":True,"production_authorized":False}
        run = {"id":11,"workflow_id":13,"run_attempt":1,"event":"workflow_dispatch",
               "head_sha":checkout,"head_branch":"main","path":control.WORKFLOW,
               "repository":{"id":control.REPO},"head_repository":{"id":control.REPO},
               "actor":{"id":control.OWNER},"triggering_actor":{"id":control.OWNER},
               "status":"completed","conclusion":"success"}
        job = {"id":12,"run_id":11,"run_attempt":1,"head_sha":checkout,"name":"Reference control",
               "status":"completed","conclusion":"success",
               "steps":[{"name":n,"status":"completed","conclusion":"success"} for n in
                        ("Confirm exact reviewed checkout before downloads",
                         "Render prospective sleep artwork","Rebuild and verify installer")]}
        logs = "\n".join(k+" "+json.dumps(v) for k,v in
                        (("ALPHA002_RENDER_EVIDENCE",render),("REFERENCE_REPACK_EVIDENCE",evidence),
                         ("REFERENCE_CONTROL_REPACK_PASS",result),("ALPHA002_CONTROL_TERMINAL_EVIDENCE",terminal))).encode()
        return {"checkout":checkout,"run":run,"jobs":{"total_count":1,"jobs":[job]},
                "artifacts":{"total_count":0,"artifacts":[]},"log_bytes":logs,
                "render_receipt":render,"composition_sha":plan_sha,"environment_sha":env_sha}

    def invoke(self, values):
        a = {"schema":1,"kind":"alpha002-control-acceptance","checkout":values["checkout"],
             "workflow_path":control.WORKFLOW,"workflow_id":13,"workflow_blob":"f"*40,
             "run_id":11,"job_id":12,"run_sha256":safe.canonical(values["run"]),
             "jobs_sha256":safe.canonical(values["jobs"]),"artifacts_sha256":safe.canonical(values["artifacts"]),
             "log_sha256":pre.sha(values["log_bytes"]),"render_receipt_sha256":safe.canonical(values["render_receipt"])}
        with patch.object(pre,"git",return_value=values["checkout"].encode()), \
             patch.object(pre,"pinned_git_blob",return_value=b"synthetic"):
            return control.verify(approval=a,trusted_digest=safe.canonical(a),**values)

    def test_control_positive_synthetic(self):
        self.assertEqual(self.invoke(self.fixture())["control_run_id"],11)

    def test_control_semantic_rejections(self):
        for field, value in (("run_attempt",2),("head_sha","b"*40),("conclusion","failure"),
                             ("actor",{"id":1}),("triggering_actor",{"id":1}),("path","other"),
                             ("head_branch","feature")):
            d = self.fixture()
            d["run"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.invoke(d)
        d = self.fixture()
        d["artifacts"] = {"total_count":1,"artifacts":[{"id":1}]}
        with self.assertRaises(ValueError):
            self.invoke(d)
        d = self.fixture()
        d["jobs"]["jobs"][0]["steps"][1]["conclusion"] = "skipped"
        with self.assertRaises(ValueError):
            self.invoke(d)

    def test_control_marker_absence_and_duplicate(self):
        for duplicate in (False,True):
            d = self.fixture()
            lines = d["log_bytes"].splitlines()
            d["log_bytes"] = b"\n".join(lines+[lines[0]] if duplicate else lines[1:])
            with self.assertRaises(ValueError):
                self.invoke(d)

    def test_shell_embedded_helper(self):
        import base64
        elf = b"synthetic helper"
        script = (b"#!/bin/sh\nSELF=/mnt/us/documents/Readom.sh\n"+pre.sha(elf).encode()+
                  b"\n__PW3_FIRST_KERNEL_HELPER_BASE64__\n"+base64.b64encode(elf)+b"\n")
        self.assertEqual(package.shell_helper(script,elf),pre.sha(script))
        with self.assertRaises(ValueError):
            package.shell_helper(script,b"wrong helper")


if __name__ == "__main__":
    unittest.main()
