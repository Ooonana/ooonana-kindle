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

import alpha002_boundary as boundary
import alpha002_delivery as delivery
import alpha002_runtime as runtime
import alpha002_artwork as art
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
        signed = archive(signed=True)
        from test_alpha002_boundary import signed_block
        b = safe.apk_payload(signed_block(signed,0x7109871a), True)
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
        # Offline source fixture only; not a trusted Git or execution admission.
        def committed(path,*args,**kwargs):
            return safe.read(pre.ROOT/path,1<<20)
        with patch.object(pre,"committed",side_effect=committed):
            plan = compose.checked_plan()
            self.assertEqual(plan, compose.expected_plan())
            self.assertIsNone(plan["render_source"]["commit"])
            self.assertIsNone(plan["sleep"]["after_sha256"])
            self.assertIsNone(plan["sleep"]["asset_commit"])
            self.assertEqual(plan["render_source"]["svg_sha256"], art.SOURCE_SHA)
            for lane,item in (("sleep_assets",{"kind":"alpha002-owner-preview-render-admission"}),
                              ("signed_apks",{"kind":"synthetic"})):
                with self.assertRaises(ValueError):
                    pre.review(lane,item)
            with self.assertRaises(ValueError):
                pre.require_integration("sleep_assets",plan["sleep"])

    def test_keyboard_source_closure(self):
        # Exact materialized source byte/typed blob verification, synthetic Git
        # transport; this is not evidence of trusted Git namespace enforcement.
        checkout="a"*40
        material={n:safe.read(pre.ROOT/pre.SOURCE/n,1<<20) for n in pre.SOURCE_BLOBS}
        for n,data in material.items():
            self.assertEqual(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest(),
                             pre.SOURCE_BLOBS[n])
        entries=b"".join(("100644 blob "+pre.SOURCE_BLOBS[n]+"\t"+pre.SOURCE+"/"+n).encode()+b"\0"
                         for n in sorted(material))
        def git(*args):
            if args[:2]==("rev-parse","HEAD"):
                return checkout.encode()+b"\n"
            if args[:2]==("ls-tree","-rz"):
                return entries
            if args[0]=="show":
                return material[args[1].split(":"+pre.SOURCE+"/",1)[1]]
            raise ValueError("unexpected synthetic Git query")
        with patch.object(pre,"git",side_effect=git), \
             patch.object(pre,"pinned_git_blob",side_effect=lambda path,blob:material[path[len(pre.SOURCE)+1:]]), \
             patch.object(pre,"require_ancestor"):
            self.assertEqual(pre.keyboard_source(checkout,compose.SOURCE),pre.sha(material["AndroidManifest.xml"]))

    def test_keyboard_untrusted_receipt(self):
        with self.assertRaises(ValueError):
            pre.keyboard_prerequisites(Path("/no-file"), Path("/no-file"), {}, {},
                                       "a"*40, {}, "0"*64)

    def test_prospective_provenance(self):
        # Production Git/ancestor proof remains unavailable, never mocked as
        # actual authority. Offline file bytes still check exact owner identity.
        for commit in (None,"a"*40,compose.SOURCE,pre.ART_SOURCE):
            with self.subTest(commit=commit),self.assertRaises(ValueError):
                art.source_provenance(commit)
        with patch.object(pre,"pinned_git_blob",side_effect=lambda path,blob:safe.read(pre.ROOT/path,1<<20)):
            source=art.source_bytes()
            self.assertEqual(len(source),1191)
            self.assertEqual(pre.sha(source),art.SOURCE_SHA)

    def test_owner_normalization(self):
        import xml.etree.ElementTree as ET
        source=safe.read(pre.ROOT/art.SOURCE_PATH,1191,art.SOURCE_SHA)
        normalized=art.normalize(source)
        self.assertEqual(normalized,art.normalize(source))
        original=ET.fromstring(source)
        revised=ET.fromstring(normalized)
        self.assertEqual(len(list(original.iter())),11)
        self.assertEqual(len(list(revised.iter())),11)
        for index,(a,b) in enumerate(zip(original.iter(),revised.iter())):
            expected=dict(a.attrib)
            if index==0:
                expected.update(width="1072",height="1448",preserveAspectRatio="xMidYMid meet",
                                **{"font-family":"DejaVu Sans","fill":"#ededed"})
                del expected["style"]
                del expected["data-d-component"]
            elif a.tag.endswith("}text"):
                expected["font-family"]="DejaVu Sans"
            self.assertEqual((a.tag,a.text,a.tail,len(a),expected),(b.tag,b.text,b.tail,len(b),dict(b.attrib)))
        with self.assertRaises(ValueError):
            art.normalize(source+b" ")

    def test_owner_preview_codec(self):
        raw=bytearray(b"\xff"*(art.W*art.H))
        for y in (400,830,940,1030):
            raw[y*art.W+100:y*art.W+200]=b"\x00"*100
        pgm=intake.PGM+bytes(raw)
        png=art.preview_png(bytes(raw))
        self.assertEqual(art.decode_preview(png),bytes(raw))
        self.assertEqual(art.pixels(pgm),bytes(raw))
        source=safe.read(pre.ROOT/art.SOURCE_PATH,1191,art.SOURCE_SHA)
        with patch.object(art,"source_bytes",return_value=source):
            ids=art.output_ids(pgm,png,art.normalize(source))
        self.assertEqual(ids["asset_sha256"],pre.sha(pgm))
        for bad in (png+b"x",png[:-1],png[:20]+b"X"+png[21:]):
            with self.assertRaises(ValueError):
                art.decode_preview(bad)
        for index in (0,art.W*50+55):
            changed=bytearray(raw)
            changed[index]=0
            with self.assertRaises(ValueError):
                art.pixels(intake.PGM+bytes(changed))

    def test_preview_does_not_grant_edit(self):
        with self.assertRaises((ValueError,KeyError)):
            compose.output_admission(compose.expected_plan(),{},"a"*40,{})
        with self.assertRaises(ValueError):
            compose.rendered_asset(Path("/synthetic"),compose.expected_plan(),{},{},"a"*40,"preview",{})

    def test_missing_owner_rights_authority(self):
        # A caller cannot promote an approval selfhash into authority.
        fake={"approval":{},"authority_record":b"{}","authority_signature":b"fake"}
        with self.assertRaises(ValueError):
            art.actual_review(compose.expected_plan(),{},"a"*40,fake)

    def test_dual_base_ranges_and_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            before,alpha,final=(root/n for n in ("original","alpha001","alpha002"))
            before.write_bytes(b"abcdefghij")
            alpha.write_bytes(b"aXXdefghij")
            final.write_bytes(b"aYYdefZZij")
            rom.exact_diff(before,final,[(1,b"YY"),(6,b"ZZ")])
            rom.exact_diff(alpha,final,[(1,b"YY"),(6,b"ZZ")])
            with self.assertRaises(ValueError):
                compose.nonoverlap([(1,b"YY"),(2,b"ZZ")])
            final.write_bytes(b"aYYdeQZZij")
            for base in (before,alpha):
                with self.assertRaises(ValueError):
                    rom.exact_diff(base,final,[(1,b"YY"),(6,b"ZZ")])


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
        artwork = {"source_commit":"c"*40,"review_sha256":"9"*64,"asset_sha256":"1"*64,
                   "preview_sha256":"2"*64,"pixel_sha256":"3"*64,"normalized_svg_sha256":"4"*64,
                   "preview_bytes":1234}
        render = {"schema":2, "kind":"alpha002-owner-sleep-render",
                  "checkout":checkout, "stage":"control", "source_commit":artwork["source_commit"],
                  "source_sha256":art.SOURCE_SHA,"composition_sha256":plan_sha,
                  "environment_sha256":env_sha,"bytes":1552273,
                  **{k:artwork[k] for k in (*art.OUTPUT_KEYS,"preview_bytes")},
                  "repeat_sha256":artwork["asset_sha256"],
                  "repeat_preview_sha256":artwork["preview_sha256"],
                  "repeat_normalized_svg_sha256":artwork["normalized_svg_sha256"]}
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
        rows=["ok   "+name+" (exit "+str(code)+")" for name,code in delivery.QEMU_CASES]
        for key in ("system","data"):
            f=evidence["manifest"]["files"][key]
            rows.append("ok   payload "+key+": "+f["name"]+" -> "+str(f["unpacked_bytes"])+" bytes in 1 s under QEMU (exit 0)")
        qemu_log=("\n".join(rows+["15 of 15 passed"])+"\n").encode()
        import base64
        qemu={"log_base64":base64.b64encode(qemu_log).decode(),"log_sha256":pre.sha(qemu_log)}
        evidence["qemu"]=delivery.qemu_log(qemu_log,evidence["manifest"])
        evidence["build_provenance"]={"kind":"authenticated-exec-tree","checkout":checkout,"trace_sha256":"9"*64}
        terminal = {"checkout":checkout,"run_id":11,"job_id":12,"qemu_payload_checks":15,
                    "launcher_repeat_sha256":"d"*64,"zip_readback_sha256":"e"*64,
                    "cleanup_verified":True,"production_authorized":False,
                    "qemu_log_sha256":qemu["log_sha256"],"archive_inventory_sha256":"8"*64,
                    "build_provenance_sha256":safe.canonical(evidence["build_provenance"])}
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
                        (("ALPHA002_RENDER_EVIDENCE",render),("ALPHA002_QEMU_EVIDENCE",qemu),("REFERENCE_REPACK_EVIDENCE",evidence),
                         ("REFERENCE_CONTROL_REPACK_PASS",result),("ALPHA002_CONTROL_TERMINAL_EVIDENCE",terminal))).encode()
        return {"checkout":checkout,"run":run,"jobs":{"total_count":1,"jobs":[job]},
                "artifacts":{"total_count":0,"artifacts":[]},"log_bytes":logs,
                "render_receipt":render,"composition_sha":plan_sha,"environment_sha":env_sha,"artwork":artwork}

    def invoke(self, values):
        a = {"schema":1,"kind":"alpha002-control-acceptance","checkout":values["checkout"],
             "workflow_path":control.WORKFLOW,"workflow_id":13,"workflow_blob":"f"*40,
             "run_id":11,"job_id":12,"run_sha256":safe.canonical(values["run"]),
             "jobs_sha256":safe.canonical(values["jobs"]),"artifacts_sha256":safe.canonical(values["artifacts"]),
             "log_sha256":pre.sha(values["log_bytes"]),"render_receipt_sha256":safe.canonical(values["render_receipt"])}
        with patch.object(pre,"git",return_value=values["checkout"].encode()), \
             patch.object(pre,"pinned_git_blob",return_value=b"synthetic"), \
             patch.object(boundary,"require_signed"):
            # Injected signature authority: synthetic transport only.
            return control.verify(approval=a,trusted_digest=safe.canonical(a),**values)

    def test_control_positive_synthetic(self):
        self.assertEqual(self.invoke(self.fixture())["control_run_id"],11)

    def test_control_owner_output_mismatch(self):
        for field in (*art.OUTPUT_KEYS,"source_commit","preview_bytes"):
            d = self.fixture()
            d["artwork"][field] = 2345 if field == "preview_bytes" else "8"*(40 if field=="source_commit" else 64)
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.invoke(d)

    def test_receipt_stage_and_repeat(self):
        d = self.fixture()
        r = d["render_receipt"]
        args = (d["checkout"],"control",d["artwork"]["source_commit"],d["composition_sha"],d["environment_sha"],d["artwork"])
        self.assertEqual(art.receipt_shape(r,*args)["asset_sha256"],d["artwork"]["asset_sha256"])
        for key,value in (("stage","preview"),("repeat_sha256","0"*64),("source_sha256","0"*64),
                          ("schema",1),("repeat_preview_sha256","0"*64),("normalized_svg_sha256","0"*64)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                art.receipt_shape(dict(r,**{key:value}),*args)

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
