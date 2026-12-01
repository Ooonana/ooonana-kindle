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
        # Injected authority is synthetic and cannot establish real admission.
        claims={"workflow_id":1,"workflow_blob":"a"*40,"run_id":2,"job_id":3,"nonce":"4"*64,
                "expires_unix":100,"log_retention_until_unix":101}
        state={"claims":claims,"record":b"fake","signature":b"fake","consumed_nonce":"4"*64}
        with patch.object(runtime,"isolated",return_value=state),patch.object(b,"require_signed"), \
             patch.object(runtime.time,"time",return_value=99):
            self.assertIs(runtime.admit("preview","a"*40,"b"*64,"c"*64),state)
            state["consumed_nonce"]="5"*64
            with self.assertRaises(ValueError):
                runtime.admit("preview","a"*40,"b"*64,"c"*64)
        with patch.object(runtime,"isolated",return_value=state),patch.object(b,"require_signed"), \
             patch.object(runtime.time,"time",return_value=102):
            with self.assertRaises(ValueError):
                runtime.admit("preview","a"*40,"b"*64,"c"*64)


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
