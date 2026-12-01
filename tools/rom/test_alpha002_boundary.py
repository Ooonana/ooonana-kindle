# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Offline synthetic-only validators. No real render, Git, QEMU, build or network."""
import base64
import io
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import zlib

import alpha002_boundary as b
import alpha002_delivery as delivery
import alpha002_inputs as safe
import alpha002_runtime as runtime
import alpha002_admission as native
import alpha002_observation as observation


def chunk(kind,body):
    return struct.pack(">I",len(body))+kind+body+struct.pack(">I",zlib.crc32(kind+body))


def raster(raw,color=6,extra=b"",width=2,height=2):
    return (b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",width,height,8,color,0,0,0))+
            extra+chunk(b"IDAT",zlib.compress(raw))+chunk(b"IEND",b""))


def zip_bytes(members,compression=zipfile.ZIP_STORED):
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w",compression=compression) as z:
        for name,data in members:
            info=zipfile.ZipInfo(name,(1980,1,1,0,0,0))
            info.create_system=3
            info.external_attr=(0o40755 if name.endswith("/") else 0o100644)<<16
            info.compress_type=compression
            z.writestr(info,data)
    return out.getvalue()


def apk(extra=(),compression=zipfile.ZIP_STORED):
    return zip_bytes([("AndroidManifest.xml",b"xml"),("classes.dex",b"dex"),
                      ("resources.arsc",b"res"),*extra],compression)


def signed_block(data,ident,payload=b"synthetic"):
    offset=struct.unpack_from("<I",data,len(data)-6)[0]
    pair=struct.pack("<QI",len(payload)+4,ident)+payload
    length=len(pair)+24
    block=struct.pack("<Q",length)+pair+struct.pack("<Q",length)+b"APK Sig Block 42"
    result=bytearray(data[:offset]+block+data[offset:])
    struct.pack_into("<I",result,len(result)-6,offset+len(block))
    return bytes(result)


def native_fixture(stage="preview",checkout="a"*40,plan="b"*64,environment="c"*64):
    # Pure synthetic API objects; not actual GitHub approval or execution.
    record={"schema":1,"kind":"alpha002-github-admission","stage":stage,"checkout":checkout,
            "workflow_id":13,"workflow_blob":"f"*40,"run_id":11,"attempt":1,"job_id":12,
            "owner_id":native.OWNER,"repository_id":native.REPO,"plan_sha256":plan,
            "environment_sha256":environment,"runtime_manifest_sha256":"1"*64,
            "supervisor_sha256":"2"*64,"expires_unix":2000,"log_retention_until_unix":3000000,
            "public_log_review_sha256":"3"*64,"prior_evidence_sha256":None if stage=="preview" else "4"*64,
            "environment_id":17,"retention_days":30}
    run={"id":11,"workflow_id":13,"run_attempt":1,"head_sha":checkout,"head_branch":"main",
         "path":native.WORKFLOWS[stage],"event":"workflow_dispatch","repository":{"id":native.REPO},
         "head_repository":{"id":native.REPO},"actor":{"id":native.OWNER},"triggering_actor":{"id":native.OWNER},
         "status":"in_progress","conclusion":None,"run_started_at":"1970-01-01T00:16:30Z"}
    job={"id":12,"run_id":11,"run_attempt":1,"head_sha":checkout,
         "name":{"preview":native.JOB,"control":"Reference control","alpha-002":"Alpha 002 packaging"}[stage],
         "status":"in_progress","conclusion":None,"started_at":"1970-01-01T00:16:35Z"}
    env={"id":17,"name":native.ENVIRONMENTS[stage],"can_admins_bypass":False,
         "deployment_branch_policy":{"protected_branches":False,"custom_branch_policies":True},
         "protection_rules":[{"type":"required_reviewers","prevent_self_review":False,
                              "reviewers":[{"type":"User","reviewer":{"id":native.OWNER}}]}]}
    history=[{"state":"approved","user":{"id":native.OWNER},"environments":[{"id":17,"name":native.ENVIRONMENTS[stage]}],
              "comment":"ALPHA002 "+b.sha(b.canonical_bytes(record))}]
    observed={"run":run,"jobs":{"total_count":1,"jobs":[job]},"workflow":{"id":13,"path":native.WORKFLOWS[stage],"state":"active"},
              "environment":env,"history":history,"branches":["main"],"admitted_at":1000}
    terminal_run=dict(run,status="completed",conclusion="success",updated_at="1970-01-01T00:17:00Z")
    terminal_job=dict(job,status="completed",conclusion="success",completed_at="1970-01-01T00:17:00Z")
    return record,observed,terminal_run,{"total_count":1,"jobs":[terminal_job]}


def trace_rows(rows):
    import json
    lines=[]
    for i,(argv,exit_code) in enumerate(rows,100):
        lines.extend((f'{i} execve({json.dumps(argv[0])}, {json.dumps(argv)}, 0x123 /* 0 vars */) = 0',
                      f'{i} exit_group({exit_code}) = ?'))
    return ("\n".join(lines)+"\n").encode()


class BoundaryTests(unittest.TestCase):
    def test_json_positive_typed(self):
        self.assertEqual(b.strict_json(b'{"x":[1,true,null]}'),{"x":[1,True,None]})
        self.assertFalse(b.same({"x":True},{"x":1}))

    def test_json_overflow_and_duplicate(self):
        for data in (b'{"x":1e999}',b'{"x":1.0}',b'{"x":NaN}',b'{"x":1,"x":2}'):
            with self.subTest(data=data),self.assertRaises(ValueError):
                b.strict_json(data)

    def test_json_depth_and_unsupported(self):
        for value in (1.5,{1:"x"},(1,2)):
            with self.assertRaises(ValueError):
                b.canonical_bytes(value)
        with self.assertRaises(ValueError):
            b.strict_json(b"["*65+b"0"+b"]"*65)

    def test_raster_rgb_and_opaque_rgba(self):
        rgb=b"\x01\x02\x03\x04\x05\x06"
        rgba=b"\x01\x02\x03\xff\x04\x05\x06\xff"
        self.assertEqual(b.opaque_raster(raster((b"\0"+rgb)*2,2),2,2),rgb*2)
        self.assertEqual(b.opaque_raster(raster((b"\0"+rgba)*2),2,2),rgb*2)

    def test_raster_filters(self):
        rgb=b"\x01\x02\x03\x04\x05\x06"
        rows={0:b"\0"+rgb,1:b"\1\x01\x02\x03\x03\x03\x03",
              2:b"\2"+rgb,3:b"\3\x01\x02\x03\x04\x04\x05",
              4:b"\4\x01\x02\x03\x03\x03\x03"}
        for mode,row in rows.items():
            with self.subTest(mode=mode):
                # One scanline: the previous row is all zero.
                self.assertEqual(b.opaque_raster(raster(row,2,height=1),2,1),rgb)

    def test_raster_transparency(self):
        row=b"\0\xff\xff\xff\xff\xff\xff\xff\xfe"
        with self.assertRaisesRegex(ValueError,"transparent"):
            b.opaque_raster(raster(row*2),2,2)

    def test_raster_malformed_and_multiframe(self):
        row=b"\0"+b"\xff"*8
        good=raster(row*2)
        for data in (good[:-1],good+b"x",good[:20]+b"X"+good[21:],
                     raster(row*2,extra=chunk(b"acTL",struct.pack(">II",2,0))),
                     raster(row),raster(row*3),raster(b"\5"+row[1:]+row)):
            with self.subTest(length=len(data)),self.assertRaises(ValueError):
                b.opaque_raster(data,2,2)

    def test_raster_rejects_transparency_metadata(self):
        with self.assertRaises(ValueError):
            b.opaque_raster(raster((b"\0"+b"\xff"*6)*2,2,chunk(b"tRNS",b"\0\xff"*3)),2,2)

    def transport(self):
        files={"sleep-en.pgm":b"a"*1552273,"sleep-preview.png":b"fake PNG",
               "sleep-normalized.svg":b"synthetic source"}
        inventory={k:{"bytes":len(v),"sha256":b.sha(v)} for k,v in files.items()}
        rows=[]
        for name,data in files.items():
            for i,at in enumerate(range(0,len(data),3072)):
                rows.append(b"ALPHA002_PREVIEW_BYTES "+name.encode()+b" "+str(i).encode()+b" "+
                            base64.b64encode(data[at:at+3072]))
        rows.append(b"ALPHA002_PREVIEW_CLEANUP "+b.canonical_bytes(
            {"files":inventory,"scratch_removed":True,"retained_artifacts":0,"production_authorized":False}))
        return files,inventory,rows

    def test_transport_exact(self):
        files,inventory,rows=self.transport()
        self.assertEqual(b.preview_transport(b"\n".join(rows),{"total_count":0,"artifacts":[]},files),inventory)

    def test_transport_extra_artifact(self):
        files,_,rows=self.transport()
        with self.assertRaises(ValueError):
            b.preview_transport(b"\n".join(rows),{"total_count":1,"artifacts":[{"id":1}]},files)

    def test_transport_missing_duplicate_and_cleanup(self):
        files,_,rows=self.transport()
        for bad in (rows[1:],rows+[rows[0]],rows[:-1],rows+[rows[-1]],
                    rows[:-1]+[rows[-1].replace(b'"scratch_removed":true',b'"scratch_removed":false')]):
            with self.assertRaises(ValueError):
                b.preview_transport(b"\n".join(bad),{"total_count":0,"artifacts":[]},files)

    def test_transport_wrong_bytes(self):
        files,_,rows=self.transport()
        files["sleep-preview.png"]=b"other"
        with self.assertRaises(ValueError):
            b.preview_transport(b"\n".join(rows),{"total_count":0,"artifacts":[]},files)

    def test_unprovisioned_authority_and_runtime(self):
        record=b.canonical_bytes({"kind":"self-approved"})
        with self.assertRaisesRegex(ValueError,"authority unavailable"):
            b.authenticate(record,bytes.fromhex(b.sha(record)))
        with self.assertRaisesRegex(ValueError,"runtime provider unavailable"):
            runtime.admit("preview","a"*40,"b"*64,"c"*64)
        with self.assertRaises(ValueError):
            runtime.require_face_resolution({}, {}, Path("/synthetic"))
        with self.assertRaises(ValueError):
            runtime.build_trace({}, [])

    def test_git_arguments(self):
        self.assertEqual(runtime.restricted_git_args(("show","HEAD:a/b")),("show","HEAD:a/b"))
        for args in (("fetch","origin"),("show","--help"),("show","HEAD:../x"),
                     ("show","HEAD~1:x"),("cat-file","blob","--batch"),("merge-base","--is-ancestor","main","HEAD")):
            with self.assertRaises(ValueError):
                runtime.restricted_git_args(args)
        with patch.object(runtime.subprocess,"Popen",side_effect=AssertionError("must not launch")):
            with self.assertRaises(ValueError):
                runtime.git_read(Path("/synthetic"),"rev-parse","HEAD")

    def test_font_report_coverage_and_fallback(self):
        path=Path("/fonts/DejaVuSans.ttf")
        good=b"/fonts/DejaVuSans.ttf\nDejaVu Sans\nBook\n20-7e\n"
        runtime.font_report(good,path,False,("Ooonana Kindle","Sleeping"))
        for bad in (good.replace(b"Book",b"Bold"),good.replace(b"20-7e",b"20-40"),
                    good.replace(b"DejaVuSans.ttf",b"fallback.ttf")):
            with self.assertRaises(ValueError):
                runtime.font_report(bad,path,False,("Ooonana Kindle","Sleeping"))

    def test_stage_wrong_nonce_and_expiry_synthetic(self):
        # Preserve prior method; native run-specific identity replaces nonce/RSA.
        record,api,_,_=native_fixture()
        state={"record":record,"observed":api}
        with patch.object(runtime,"isolated",return_value=state),patch.object(runtime.time,"time",return_value=1000):
            self.assertIs(runtime.admit("preview","a"*40,"b"*64,"c"*64),state)
            with self.assertRaises(ValueError):
                runtime.admit("control","a"*40,"b"*64,"c"*64)
            record["attempt"]=2
            with self.assertRaises(ValueError):
                runtime.admit("preview","a"*40,"b"*64,"c"*64)
        record["attempt"]=1
        with patch.object(runtime,"isolated",return_value=state),patch.object(runtime.time,"time",return_value=2001):
            with self.assertRaises(ValueError):
                runtime.admit("preview","a"*40,"b"*64,"c"*64)


class NativeAdmissionTests(unittest.TestCase):
    def check(self,record,api,now=1000):
        return native.run_scope(record,api["run"],api["jobs"],api["workflow"],api["environment"],api["history"],now)

    def test_native_exact_run_positive(self):
        record,api,run,jobs=native_fixture()
        self.assertEqual(self.check(record,api)["id"],record["job_id"])
        self.assertEqual(native.terminal_scope(record,api,run,jobs,native.marker_record(record,api),
                         1015,"preview",record["checkout"],record["plan_sha256"],record["environment_sha256"]),record)

    def test_native_wrong_run_attempt_owner_stage_expiry(self):
        import copy
        original,api,_,_=native_fixture()
        for field,value in (("id",12),("run_attempt",2),("actor",{"id":1}),("triggering_actor",{"id":1}),
                            ("head_sha","e"*40),("event","push")):
            data=copy.deepcopy(api)
            data["run"][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):
                self.check(original,data)
        for field,value in (("stage","control"),("run_id",99),("attempt",True),("job_id",99)):
            with self.subTest(field=field),self.assertRaises(ValueError):
                self.check(dict(original,**{field:value}),api)
        with self.assertRaises(ValueError):
            self.check(original,api,2001)

    def test_native_protection_and_approval_missing(self):
        import copy
        rec,api,_,_=native_fixture()
        for modify in (lambda x:x["environment"].update(can_admins_bypass=True),
                       lambda x:x["environment"].update(protection_rules=[]),
                       lambda x:x.update(history=[]),
                       lambda x:x["history"][0].update(comment="approved"),
                       lambda x:x["history"][0].update(user={"id":1})):
            broken=copy.deepcopy(api)
            modify(broken)
            with self.assertRaises(ValueError):
                self.check(rec,broken)

    def test_prior_terminal_replay_and_marker(self):
        rec,api,run,jobs=native_fixture()
        marker=native.marker_record(rec,api)
        args=(1015,"preview",rec["checkout"],rec["plan_sha256"],rec["environment_sha256"])
        for bad in (dict(marker,run_id=99),dict(marker,attempt=2),dict(marker,record_sha256="0"*64)):
            with self.assertRaises(ValueError):
                native.terminal_scope(rec,api,run,jobs,bad,*args)
        with self.assertRaises(ValueError):
            native.terminal_scope(rec,api,dict(run,id=99),jobs,marker,*args)

    def test_actual_face_observation_complete(self):
        fonts={"DejaVuSans.ttf":"/fonts/regular.ttf","DejaVuSans-Bold.ttf":"/fonts/bold.ttf"}
        lines=[]
        for text,name in observation.TEXTS.items():
            lines.append("\t".join(("PANGO_LAYOUT","show",text.encode().hex(),fonts[name],"0","0",
                                    ",".join(["12"]*len(text)),",".join(map(str,range(len(text)))))))
        raw=("\n".join(lines)+"\n").encode()
        self.assertEqual(len(observation.face_runs(raw,fonts)),3)
        for bad in (raw.replace(b"/fonts/bold.ttf",b"/fonts/fallback.ttf"),
                    raw.replace(b"\t12,",b"\t0,",1),("\n".join(lines[:-1])+"\n").encode()):
            with self.assertRaises(ValueError):
                observation.face_runs(bad,fonts)

    def test_actual_trace_completeness(self):
        argv=["/usr/bin/python3","-B","/repo/synthetic.py"]
        raw=trace_rows([(argv,0)])
        self.assertEqual(observation.exec_records(raw)[0][0]["argv"],argv)
        for bad in (raw.splitlines()[0]+b"\n",raw+b"unparsed event\n",raw.replace(b" = 0",b" = -1")):
            with self.assertRaises(ValueError):
                observation.exec_records(bad)

    def test_unpack_source_set_exact(self):
        records={path:"a"*64 for path in observation.UNPACK_SOURCES}
        observation.unpack_sources(records,dict(records))
        missing=dict(records)
        missing.pop(next(iter(missing)))
        with self.assertRaises(ValueError):
            observation.unpack_sources(missing,records)
        with self.assertRaises(ValueError):
            observation.unpack_sources(dict(records,extra="a"*64),records)

    def test_partial_outer_cleanup_and_no_boundary(self):
        import alpha002_supervisor as supervisor
        seen=[]
        def fail():
            seen.append("kill")
            raise RuntimeError("synthetic failed kill")
        with self.assertRaises(ValueError):
            supervisor.cleanup_all(fail,lambda:seen.append("unmount"))
        self.assertEqual(seen,["kill","unmount"])
        with self.assertRaises(ValueError):
            runtime.require_archive_memory()
        with self.assertRaises(ValueError):
            runtime.build_trace({},[])

    def test_complete_mount_options(self):
        sample="1 2 0:1 / / ro,nosuid - tmpfs tmpfs ro\n2 1 0:2 / /scratch rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n"
        self.assertEqual(runtime.mount_options(sample,"/"),{"ro","nosuid"})
        with self.assertRaises(ValueError):
            runtime.mount_options(sample,"/run/alpha002/admission.json")
        with self.assertRaises(ValueError):
            runtime.mount_options(sample+sample,"/")


    def test_complete_source_inventory_api_fixture(self):
        import alpha002_supervisor as supervisor
        commit={"sha":"a"*40,"tree":{"sha":"b"*40}}
        tree={"sha":"b"*40,"truncated":False,"tree":[{"path":"one.py","type":"blob","mode":"100644",
                                                      "sha":"c"*40,"size":3}]}
        material={"one.py":{"sha":"c"*40,"mode":"100644","size":3}}
        with patch.object(supervisor,"api_get",side_effect=[commit,tree]):
            self.assertEqual(supervisor.verify_repo("synthetic","a"*40,material),material)
        for wrong in ({},dict(material,extra={"sha":"d"*40,"mode":"100644","size":3})):
            with patch.object(supervisor,"api_get",side_effect=[commit,tree]),self.assertRaises(ValueError):
                supervisor.verify_repo("synthetic","a"*40,wrong)
        with patch.object(supervisor,"api_get",side_effect=[commit,dict(tree,truncated=True)]),self.assertRaises(ValueError):
            supervisor.verify_repo("synthetic","a"*40,material)

    def test_preview_actual_trace_observer_required(self):
        import json
        roles={"python":"/usr/bin/python3","git":"/usr/bin/git","observer":"/lib/observer.so",
               "rsvg-convert":"/usr/bin/rsvg-convert","convert":"/usr/bin/convert","fc-match":"/usr/bin/fc-match",
               "regular_font":"/fonts/DejaVuSans.ttf","bold_font":"/fonts/DejaVuSans-Bold.ttf"}
        host="/usr/bin/python3.12"
        seccomp="/usr/lib/x86_64-linux-gnu/libseccomp.so.2.5.4"
        manifest={"worker_roles":roles,"files":{p[1:]:{"sha256":"a"*64} for p in roles.values()},
                  "host_tools":{"python":{"path":host,"sha256":"b"*64},"seccomp":{"path":seccomp}},
                  "host_files":{seccomp:{"bytes":1,"sha256":"c"*64}}}
        rows=[([host,"-I","-B","/opt/alpha002/preview-root/repo/tools/rom/alpha002_namespace.py"],[seccomp]),
              ([roles["python"],"-I","-B","/repo/tools/rom/alpha002_preview_worker.py"],[]),
              ([roles["git"],"--no-replace-objects","--no-optional-locks","-c","protocol.allow=never",
                "-c","safe.directory=/repo","rev-parse","HEAD"],[])]
        for i in (0,1):
            lane="/scratch/alpha002-stage-synthetic/owner-sleep-render-synthetic/"+str(i)
            for family in ("DejaVu Sans","DejaVu Sans:style=Bold"):
                rows.append(([roles["fc-match"],"-f","%{file}\n%{family}\n%{style}\n%{charset}\n",family],[]))
            rows.append(([roles["rsvg-convert"],"--format=png","--background-color=white",lane+"/sleep.svg"],
                         [roles["observer"],roles["regular_font"],roles["bold_font"],lane+"/face-report.tsv"]))
            rows.append(([roles["convert"],"-background","white",lane+"/raster.png","-alpha","off",
                          "-colorspace","Gray","-depth","8","gray:-"],[]))
        lines=[]
        for pid,(argv,opens) in enumerate(rows,100):
            lines.append(f'{pid} execve({json.dumps(argv[0])}, {json.dumps(argv)}, 0x123 /* 0 vars */) = 0')
            for path in opens:
                lines.append(f'{pid} openat(AT_FDCWD, {json.dumps(path)}, O_RDONLY) = 3')
            lines.append(f'{pid} exit_group(0) = ?')
        raw=("\n".join(lines)+"\n").encode()
        self.assertEqual(observation.preview_exec_trace(raw,manifest)["kind"],"observed-preview-exec-tree")
        with self.assertRaises(ValueError):
            observation.preview_exec_trace(raw.replace(b'"/lib/observer.so"',b'"/lib/other.so"'),manifest)


class InputTests(unittest.TestCase):
    def test_snapshot_success_and_failure_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            src=root/"src"
            src.write_bytes(b"abc")
            safe.snapshot(src,root/"copy",3,b.sha(b"abc"))
            self.assertEqual((root/"copy").read_bytes(),b"abc")
            with self.assertRaises(ValueError):
                safe.snapshot(src,root/"wrong",3,"0"*64)
            self.assertFalse((root/"wrong").exists())
            with self.assertRaises(FileExistsError):
                safe.snapshot(src,root/"copy",3,b.sha(b"abc"))

    def test_exclusive_output_failure_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            out=root/"out"
            with self.assertRaises(RuntimeError):
                with safe.exclusive_file(out) as f:
                    f.write(b"partial")
                    raise RuntimeError("synthetic failure")
            self.assertFalse(out.exists())
            (root/"real").write_bytes(b"safe")
            out.symlink_to(root/"real")
            with self.assertRaises(OSError):
                with safe.exclusive_file(out):
                    pass
            self.assertEqual((root/"real").read_bytes(),b"safe")

    def test_publish_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            src=root/"src"
            dest=root/"dest"
            src.write_bytes(b"abc")
            dest.write_bytes(b"other")
            with self.assertRaises(FileExistsError):
                safe.publish(src,dest,3,b.sha(b"abc"))
            self.assertEqual(dest.read_bytes(),b"other")
            dest.unlink()
            safe.publish(src,dest,3,b.sha(b"abc"))
            self.assertEqual(dest.read_bytes(),b"abc")
            self.assertFalse(src.exists())

    def test_zip_positive_and_directory_inventory(self):
        a=safe.apk_payload(apk(),False)
        c=safe.apk_payload(apk(compression=zipfile.ZIP_DEFLATED),False)
        self.assertEqual(a,c)
        d=safe.apk_payload(apk((("res/",b""),)),False)
        self.assertNotEqual(a,d)
        self.assertTrue(d["res/"]["directory"])

    def test_zip_directory_alias_and_flags(self):
        for extra in ((("res//",b""),),(("a",b"x"),("a/b",b"y"))):
            with self.assertRaises(ValueError):
                safe.apk_payload(apk(extra),False)
        data=bytearray(apk())
        central=data.index(b"PK\x01\x02")
        struct.pack_into("<H",data,6,1)
        struct.pack_into("<H",data,central+8,1)
        with self.assertRaises(ValueError):
            safe.apk_payload(bytes(data),False)

    def test_zip_preparse_eocd_bounds(self):
        data=bytearray(apk())
        struct.pack_into("<HH",data,len(data)-14,1025,1025)
        with patch.object(safe.zipfile,"ZipFile",side_effect=AssertionError("must preparse")):
            with self.assertRaises(ValueError):
                safe.apk_payload(bytes(data),False)

    def test_zip_alignment(self):
        safe.extra_fields(struct.pack("<HHH",0xd935,2,4),32)
        with self.assertRaises(ValueError):
            safe.extra_fields(struct.pack("<HHH",0xd935,2,3),32)
        with self.assertRaises(ValueError):
            safe.extra_fields(struct.pack("<HHH",0xd935,3,4)+b"x",32)
        with self.assertRaises(ValueError):
            safe.extra_fields(b"\0",31)

    def test_zip_signing_block_structural_only(self):
        data=apk()
        good=signed_block(data,0x7109871a)
        self.assertEqual(safe.apk_payload(good,True),safe.apk_payload(data,False))
        for bad,signed in ((data,True),(good,False),(signed_block(data,0x12345678),True),
                           (signed_block(data,0xf05368c0),True)):
            with self.assertRaises(ValueError):
                safe.apk_payload(bad,signed)

    def test_zip_extra_content(self):
        data=apk(compression=zipfile.ZIP_DEFLATED)
        for bad in (b"x"+data,data+b"x"):
            with self.assertRaises(ValueError):
                safe.apk_payload(bad,False)


class DeliveryTests(unittest.TestCase):
    def test_qemu_transcript_synthetic(self):
        manifest={"files":{"system":{"name":"sys.zst","unpacked_bytes":12},
                           "data":{"name":"data.zst","unpacked_bytes":34}}}
        rows=["ok   "+name+" (exit "+str(code)+")" for name,code in delivery.QEMU_CASES]
        rows+=["ok   payload system: sys.zst -> 12 bytes in 1 s under QEMU (exit 0)",
               "ok   payload data: data.zst -> 34 bytes in 2 s under QEMU (exit 0)","15 of 15 passed"]
        log="\n".join(rows).encode()
        self.assertEqual(delivery.qemu_log(log,manifest)["checks"],15)
        for bad in (rows[1:],rows+[rows[0]],rows[:13]+[rows[14],rows[13],rows[15]],
                    [rows[0].replace("ok","FAIL",1)]+rows[1:]):
            with self.assertRaises(ValueError):
                delivery.qemu_log("\n".join(bad).encode(),manifest)

    def test_exact_shell_template(self):
        template=(b"# Name: PW3 First Kernel\nSELF=/mnt/us/documents/PW3-First-Kernel.sh\n"
                  b"@STOPPED_MESSAGE@\n@LOGPREFIX@\n@LOGPARENT@\n@HELPER_HASH@\n@BASE64@\n")
        result=delivery.expected_shell(template,b"helper")
        self.assertIn(b"# Name: Readom\n",result)
        self.assertIn(base64.b64encode(b"helper"),result)
        with self.assertRaises(ValueError):
            delivery.expected_shell(template.replace(b"@LOGPARENT@",b""),b"helper")

    def test_delivery_exact_inventory(self):
        members=[("a",b"a"),("b",b"b")]
        data=zip_bytes(members)
        expected={k:{"bytes":len(v),"sha256":b.sha(v)} for k,v in members}
        self.assertEqual(delivery.archive_inventory(data,expected),expected)
        for bad in (zip_bytes(members+[("c",b"c")]),zip_bytes(list(reversed(members))),
                    zip_bytes([("a",b"x"),("b",b"b")]),b"x"+data,data+b"x"):
            with self.assertRaises((ValueError,zipfile.BadZipFile)):
                delivery.archive_inventory(bad,expected)


if __name__=="__main__":
    unittest.main(verbosity=2)
