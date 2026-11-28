#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cheap metadata regeneration test: tiny synthetic ext4, real extracted release object.
Not an installable image or full source build, no generated launcher execution.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("repack", HERE/"reference-repack.py")
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
b=r.b
p=argparse.ArgumentParser(description=__doc__)
p.add_argument("source",type=Path)
p.add_argument("--fonts",type=Path)
p.add_argument("--ca-bundle",type=Path)
p.add_argument("--zstd-archive",type=Path)
p.add_argument("--frozen",type=Path)
a=p.parse_args()
source=a.source
if any(x is not None for x in (a.fonts,a.ca_bundle,a.zstd_archive,a.frozen)) and not all(
        x is not None for x in (a.fonts,a.ca_bundle,a.zstd_archive,a.frozen)):
    p.error("screen fixture needs all four optional inputs")
extracted,record=b.extract(source)
original=record["release_fields"]
with tempfile.TemporaryDirectory(prefix="phase4-meta-") as tmp:
    d=Path(tmp)
    raw=d/"fixture.img"
    with raw.open("xb") as f: f.truncate(8<<20)
    r.run("mke2fs","-q","-F","-t","ext4","-b","4096",raw)
    prop=d/"build.prop"
    prop.write_text("ro.build.version.incremental=phase4-fixture\n")
    r.run("debugfs","-w","-R",f"write {prop} /build.prop",raw)
    digest=b.file_sha(raw)
    template=d/"data-template.img.zst"
    template.write_bytes(extracted["data-template.img.zst"])
    m=r.emit_manifest(raw,digest,template,original["data"]["sha256"],original["boot_image_sha256"],
                      "phase4-fixture",1700000000,d/"payload")
    b.need(m["schema"]==4 and m["data_format"]==1 and m["built"]==1700000000,"manifest fields")
    system=m["files"]["system"]
    compressed=d/"payload"/system["name"]
    b.need(system["sha256"]==b.file_sha(compressed) and system["unpacked_sha256"]==digest,"system binding")
    r.bounded_unpack(compressed,d/"roundtrip.img",8<<20,digest)
    b.need(r.launcher.build_incremental(raw,digest)=="phase4-fixture","incremental")
    b.need(m["files"]["data"]["sha256"]==original["template"]["sha256"],"original data template")
    try:
        r.launcher.build_incremental(raw,"0"*64)
    except SystemExit:
        pass
    else:
        raise AssertionError("wrong system hash accepted")
    before={"ro.product.locale":"zh-CN","ro.build.version.incremental":"eng.builde.20261104.042050","ro.build.fingerprint":"reference"}
    after=dict(before,**{"ro.product.locale":"en-US","ro.build.version.incremental":r.ALPHA_INCREMENTAL})
    b.need(r.check_alpha_identity(before,after)["fingerprint_unchanged"],"identity fixture")
    for bad in (dict(after,**{"ro.build.fingerprint":"changed"}),dict(after,**{"ro.build.version.incremental":before["ro.build.version.incremental"]})):
        try: r.check_alpha_identity(before,bad)
        except ValueError: pass
        else: raise AssertionError("bad identity accepted")
    print("ALPHA_IDENTITY_NEGATIVES_PASS")
    if a.fonts:
        root=HERE.parents[1]
        rs=r.load("screen_fixture_renderer",root/"installer/screens/render_screens.py")
        old=r.load("frozen_launcher",a.frozen/"boot/build_launcher.py")
        profile=root/"boot/profiles/pw3-5.16.2.1.1.json"
        out=d/"screens"
        mf=d/"payload/manifest.json"
        rs.render(SimpleNamespace(manifest=mf,profile=profile,cjk_font=a.fonts/"NotoSansCJK-Regular.ttc",
                  latin_font=a.fonts/"Roboto-Regular.ttf",latin_title_font=a.fonts/"Roboto-Medium.ttf",output=out))
        conf="system_path=android/system.img\nsystem_size="+str(system["unpacked_bytes"])+"\nsystem_sha256="+digest+"\n"
        args=SimpleNamespace(installer=d/"payload",screens=out,system_image=raw,ca_bundle=a.ca_bundle,
                  zstd_archive=a.zstd_archive,release_url=["https://github.com/Ooonana/ooonana-kindle/releases/download/phase4-fixture"])
        blobs,header,receipt=r.launcher.installer_inputs(args,conf,"android/data.img",original["data"]["bytes"])
        old_blobs,old_header,old_receipt=old.installer_inputs(args,conf,"android/data.img",original["data"]["bytes"])
        assert blobs==old_blobs and header==old_header
        assert all(receipt[k]==v for k,v in old_receipt.items())
        assert receipt["screens_manifest_sha256"]==b.file_sha(mf)
        assert receipt["screens_payload_name"]==system["name"]
        assert receipt["payload"]=={k:system[k] for k in ("name","bytes","sha256")}
        assert receipt["payload_urls"]==[args.release_url[0]+"/"+system["name"]]
        rp=out/"build-result.json";original_receipt=rp.read_bytes()
        for key in ("payload_name","manifest_sha256"):
            invalid=json.loads(original_receipt);invalid.pop(key)
            rp.write_text(json.dumps(invalid))
            try: r.launcher.installer_inputs(args,conf,"android/data.img",original["data"]["bytes"])
            except SystemExit: pass
            else: raise AssertionError("stale screen receipt accepted: "+key)
        rp.write_bytes(original_receipt)
        print("SCHEMA4_SCREEN_INSTALLER_INPUTS_PASS "+json.dumps({"manifest_sha256":b.file_sha(mf),
             "payload_name":system["name"],"release_header_sha256":b.sha(header.encode()),
             "frozen_release_header_equal":True,"frozen_blobs_equal":True,"stale_receipt_negatives":2,
             "receipt":receipt},sort_keys=True))
    # No installer or real bootable image produced. Exercise actual serializer and readback.
    print("METADATA_FIXTURE_PASS "+json.dumps({"synthetic_system":True,"schema":m["schema"],"raw_bytes":8<<20,
          "raw_sha256":digest,"packed_sha256":system["sha256"],"original_data_template_sha256":original["template"]["sha256"],
          "incremental":"phase4-fixture","wrong_raw_hash_rejected":True},sort_keys=True))
