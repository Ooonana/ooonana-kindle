#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build real payload/launcher metadata from a pinned upstream image, not an AOSP receipt."""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[2]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

b = load("bindings", ROOT/"tools/cloud/reference-bindings.py")
payload = load("payload_builder", ROOT/"installer/build_payload.py")
launcher = load("launcher_builder", ROOT/"boot/build_launcher.py")
def run(*args, **kw):
    return subprocess.run([str(x) for x in args], check=True, **kw)

def dump(img, path, dest):
    # Both command path and target name are controlled, never user debugfs commands.
    b.need(re.fullmatch(r"/[A-Za-z0-9_./-]+", path) and not {"..","."}.intersection(path.split("/")), "unsafe image path")
    b.need(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(dest)), "unsafe scratch path")
    run("debugfs", "-R", "dump "+path+" "+str(dest), img, stdout=subprocess.DEVNULL)
    b.need(dest.is_file() and dest.stat().st_size > 0, "missing image file: "+path)

def tree_dump(img, name, dest):
    dest.mkdir()
    b.need(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(dest)), "unsafe scratch path")
    run("debugfs", "-R", "rdump "+name+" "+str(dest), img, stdout=subprocess.DEVNULL)
    d = dest / name.rsplit("/",1)[-1]
    b.need(d.is_dir() and not d.is_symlink(), "missing image tree: "+name)
    return d

def boot_hash(img, scratch):
    folder = tree_dump(img, "/framework/arm", scratch)
    files = sorted(folder.glob("boot*"))
    b.need(bool(files) and all(p.is_file() and not p.is_symlink() for p in files), "boot files")
    h = hashlib.sha256()
    for p in files:
        h.update(f"{p.name} {b.file_sha(p)}\n".encode())
    return h.hexdigest()

def module_hashes(img, scratch):
    folder = tree_dump(img, "/vendor/lib/modules", scratch)
    fs = sorted(folder.glob("*.ko"))
    b.need(bool(fs) and all(p.is_file() and not p.is_symlink() for p in fs), "kernel modules")
    return {p.name:b.file_sha(p) for p in fs}

def bounded_unpack(packed, raw, size, digest=None):
    h = hashlib.sha256()
    count = 0
    with raw.open("xb") as out, subprocess.Popen(["zstd", "-q", "-d", "-c", str(packed)], stdout=subprocess.PIPE) as proc:
        try:
            for block in iter(lambda: proc.stdout.read(1<<20), b""):
                count += len(block)
                b.need(count <= size, "decompressed size exceeds expected")
                out.write(block)
                h.update(block)
        except BaseException:
            proc.kill()
            raise
        b.need(proc.wait() == 0 and count == size and (digest is None or h.hexdigest() == digest), "decompressed bytes/hash")
    return h.hexdigest()

def ext4_check(raw, size, empty=False):
    b.need(raw.stat().st_size == size, "raw size")
    with raw.open("rb") as f:
        f.seek(1024)
        sb=f.read(1024)
    b.need(sb[56:58] == b"\x53\xef", "ext4 magic")
    n, blocks=struct.unpack_from("<II",sb)
    block_size=1024 << struct.unpack_from("<I",sb,24)[0]
    b.need(block_size == 4096 and blocks*block_size == size, "ext4 geometry")
    if empty:
        b.need(n-struct.unpack_from("<I",sb,16)[0] == 11, "nonempty data template")
    run("e2fsck", "-fn", raw, timeout=90)

def emit_manifest(raw, raw_sha, template, data_sha, boot, version, epoch, out, original_packed=None):
    b.need(re.fullmatch(r"phase4-[a-z0-9-]{1,32}",version), "candidate version")
    out.mkdir()
    packed=out/load("reference_names",ROOT/"tools/cloud/reference-names.py").payload_name(version)
    data=out/f"readom-data-{version}.img.zst"
    if original_packed is not None:
        b.need(raw_sha==b.RAW_SHA and b.file_sha(original_packed)==b.PACKED_SHA,"control packed reference")
        shutil.copyfile(original_packed,packed)
    else:
        # Single-thread and explicit max window; verify the resulting frame.
        run("zstd","-q","-19","-T1","--long=23","-o",packed,raw,timeout=240)
    listing=subprocess.check_output(["zstd","-lv",str(packed)],text=True,stderr=subprocess.STDOUT)
    match=re.search(r"Window Size: .*\((\d+) B\)",listing)
    b.need(match is not None and int(match.group(1)) <= 8<<20,"zstd window")
    shutil.copyfile(template,data)
    manifest={"schema":4,"version":version,"built_utc":datetime.datetime.fromtimestamp(epoch,datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "built":epoch,"data_format":1,"boot_image_sha256":boot,
              "files":{"system":payload.entry(packed,raw,raw_sha),
                       "data":{"name":data.name,"bytes":data.stat().st_size,"sha256":b.file_sha(data),
                               "unpacked_bytes":b.DATA_SIZE,"unpacked_sha256":data_sha,"format":"zstd"}}}
    (out/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
    return manifest

ALPHA_MANIFEST="tools/rom/manifests/alpha-001.json"
ALPHA_MANIFEST_SHA="db0a9c875565a3edd291d5621514a6f07fff4a710caad3408d204656be96534b"
ALPHA_RAW_SHA="f84d8ad1a369e2e2478cefd4e84ad75db17cb88ccfc96fe87681c44dc8eab227"
ASSET_COMMIT="e8573e1ca8bccb236f24366de7a63e08be32ce04"
ALPHA_INCREMENTAL="ooonana.alpha.000100.00001"

def canonical_sha(obj):
    return b.sha(json.dumps(obj,sort_keys=True,separators=(",",":")).encode())

def build_props(img, dest):
    dump(img,"/build.prop",dest)
    props={}
    for line in dest.read_text().splitlines():
        if not line.lstrip().startswith("#") and "=" in line:
            k,v=line.split("=",1)
            k=k.strip()
            if k.startswith("ro."):
                b.need(k not in props or props[k]==v.strip(),"conflicting read-only property: "+k)
                props[k]=v.strip()
    return props

def check_alpha_identity(before, after):
    b.need(before.get("ro.product.locale")=="zh-CN" and after.get("ro.product.locale")=="en-US","locale identity")
    b.need(before.get("ro.build.version.incremental")=="eng.builde.20261104.042050" and
           after.get("ro.build.version.incremental")==ALPHA_INCREMENTAL,"incremental identity")
    b.need(bool(before.get("ro.build.fingerprint")),"missing original fingerprint")
    allowed={"ro.product.locale","ro.build.version.incremental"}
    b.need(before.keys()==after.keys() and all(before[k]==after[k] for k in before if k not in allowed),
           "unapproved build property change")
    return {"original_incremental":before["ro.build.version.incremental"],"incremental":after["ro.build.version.incremental"],
            "fingerprint_unchanged":True,"fingerprint":before["ro.build.fingerprint"]}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--reference",type=Path,required=True,help="directory with exact upstream pair")
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--edit-manifest",type=Path,help="Reviewed in-tree Team 3 property edit manifest (requires integrated verifier)")
    p.add_argument("--version",required=True)
    p.add_argument("--zstd-archive",type=Path,required=True)
    p.add_argument("--ca-bundle",type=Path,required=True)
    a=p.parse_args()
    b.need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.geteuid()!=0,"hosted builder only")
    # Never accept a premodified binary or a caller-provided verification receipt.
    # The reviewed Team 3 editor must generate and verify the image in this job.
    if a.edit_manifest:
        b.need((ROOT/"tools/rom/edit_image.py").is_file(),"Team 3 verified editor not integrated")
        b.need(a.edit_manifest.resolve()==ROOT/ALPHA_MANIFEST and not a.edit_manifest.is_symlink(),"only reviewed Alpha 001 manifest supported")
    source=a.reference.resolve()
    out=a.output.resolve()
    b.need(re.fullmatch(r"/[A-Za-z0-9_./-]+",str(out)), "scratch path")
    b.need(shutil.disk_usage(out.parent).free >= 6<<30,"need 6 GiB available scratch")
    out.mkdir(parents=False,exist_ok=False)
    original=source/b.LAUNCHER
    compressed=source/"readom-system-v0.1.0.img.zst"
    b.need(compressed.stat().st_size==b.PACKED_SIZE and b.file_sha(compressed)==b.PACKED_SHA,"packed reference pin")
    data, record=b.extract(original)
    bindings=out/"bindings"; bindings.mkdir()
    for n,v in data.items(): (bindings/n).write_bytes(v)
    (bindings/"reference-bindings.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
    raw=out/"system.raw.img"
    raw_sha=bounded_unpack(compressed,raw,b.RAW_SIZE,b.RAW_SHA)
    ext4_check(raw,b.RAW_SIZE)
    boot=boot_hash(raw,out/"boot-files")
    module_digests=module_hashes(raw,out/"modules")
    original_release=data["original-release-struct.bin"]
    original_fields=b.release_fields(original_release)
    b.need(boot==original_fields["boot_image_sha256"],"original ART boot binding")
    data_raw=out/"data.raw.img"
    template=bindings/"data-template.img.zst"
    data_sha=bounded_unpack(template,data_raw,b.DATA_SIZE)
    b.need(data_sha==original_fields["data"]["sha256"],"original data raw binding")
    ext4_check(data_raw,b.DATA_SIZE,empty=True)
    data_raw.unlink()
    edit_receipt=None
    independent=None
    identity=None
    if a.edit_manifest:
        # Import reviewed Team 3 implementation, execute it against the exact pinned source.
        editor=load("rom_editor",ROOT/"tools/rom/edit_image.py")
        reviewed=editor.read_manifest(a.edit_manifest)
        asset=reviewed["asset_commit"]
        b.need(asset==ASSET_COMMIT and canonical_sha(reviewed)==ALPHA_MANIFEST_SHA,"Alpha 001 exact reviewed manifest/asset pin")
        run("git","-c","safe.directory="+str(ROOT),"-C",ROOT,"merge-base","--is-ancestor",asset,"HEAD")
        candidate=out/"candidate.raw.img"
        edit_receipt=editor.edit_image(raw,reviewed,candidate,b.RAW_SHA,b.RAW_SIZE)
        independent=editor.verify_existing(raw,reviewed,candidate,b.RAW_SHA,b.RAW_SIZE)
        candidate_sha=b.file_sha(candidate)
        b.need(candidate_sha==ALPHA_RAW_SHA and independent["raw_sha256"]==candidate_sha and
               independent["base_raw_sha256"]==b.RAW_SHA and independent["manifest_sha256"]==ALPHA_MANIFEST_SHA and
               all(independent[k] is True for k in ("whole_image_diff_verified","filesystem_metadata_unchanged","apk_bytes_unchanged")),
               "independent Alpha 001 verification")
        identity=check_alpha_identity(build_props(raw,out/"original.prop"),build_props(candidate,out/"candidate.prop"))
        b.need(edit_receipt["kind"]=="reference-derived-image" and edit_receipt["base_raw_sha256"]==b.RAW_SHA and
               edit_receipt["raw_sha256"]==candidate_sha and candidate_sha!=b.RAW_SHA and
               edit_receipt["whole_image_diff_verified"] is True and edit_receipt["filesystem_metadata_unchanged"] is True and
               edit_receipt["apk_bytes_unchanged"] is True and edit_receipt["installer_bound"] is False,
               "Team 3 image evidence")
        ext4_check(candidate,b.RAW_SIZE)
        b.need(boot_hash(candidate,out/"candidate-boot")==boot and
               module_hashes(candidate,out/"candidate-modules")==module_digests,"boot or kernel modules changed")
        b.need(launcher.build_incremental(candidate,candidate_sha)!=launcher.build_incremental(raw,raw_sha),
               "changed image needs a distinct ro.build.version.incremental; Team 3 must extend verified edit lane")
        b.need(b.file_sha(raw)==b.RAW_SHA,"reference changed")
        raw,raw_sha=candidate,candidate_sha
    epoch=int(subprocess.check_output(["git","-c","safe.directory="+str(ROOT),"-C",str(ROOT),"show","-s","--format=%ct","HEAD"],text=True))
    manifest=emit_manifest(raw,raw_sha,template,data_sha,boot,a.version,epoch,out/"payload",
                           original_packed=None if edit_receipt else compressed)
    system=manifest["files"]["system"]
    conf=b.fields(data["pw3-preinit-original.conf"].decode())
    conf["system_sha256"]=raw_sha
    conf["system_size"]=str(raw.stat().st_size)
    confpath=out/"pw3-preinit.conf"
    confpath.write_text("".join(f"{k}={v}\n" for k,v in conf.items()))
    fonts=out/"fonts";fonts.mkdir()
    for n in ("NotoSansCJK-Regular.ttc","Roboto-Regular.ttf","Roboto-Medium.ttf"):
        dump(out/"system.raw.img","/fonts/"+n,fonts/n)
    print("REFERENCE_SCREEN_FONT_SHA256 "+json.dumps({n:b.file_sha(fonts/n) for n in ("NotoSansCJK-Regular.ttc","Roboto-Regular.ttf","Roboto-Medium.ttf")},sort_keys=True),flush=True)
    screens=out/"screens"
    run(sys.executable,ROOT/"installer/screens/render_screens.py","--manifest",out/"payload/manifest.json",
        "--profile",ROOT/"boot/profiles/pw3-5.16.2.1.1.json","--cjk-font",fonts/"NotoSansCJK-Regular.ttc",
        "--latin-font",fonts/"Roboto-Regular.ttf","--latin-title-font",fonts/"Roboto-Medium.ttf","--output",screens)
    args=[sys.executable,ROOT/"boot/build_launcher.py","--reference-launcher",original,
          "--module",bindings,"--kernel",bindings/"zImage","--public-initramfs",bindings/"public-initramfs.cpio.gz",
          "--cmdline",bindings/"cmdline.txt","--preinit-conf",confpath,"--data","android/data.img:1879048192",
          "--name","Readom.sh","--title","Readom","--installer",out/"payload","--screens",screens,
          "--system-image",raw,"--release-url","https://github.com/Ooonana/ooonana-kindle/releases/download/"+a.version,
          "--ca-bundle",a.ca_bundle,"--zstd-archive",a.zstd_archive,"--readelf","/usr/bin/arm-linux-gnueabi-readelf"]
    for name in ("launcher","repeat"):
        run(*args,"--output",out/name,timeout=240)
    first=out/"launcher/Readom.sh"
    b.need(b.file_sha(first)==b.file_sha(out/"repeat/Readom.sh"),"launcher not reproducible")
    receipt=json.loads((out/"launcher/build-result.json").read_text())
    b.need(receipt["schema"]==2 and receipt["kind"]=="reference-derived-launcher-source-compiled" and
           receipt["installer"]["payload"]=={k:system[k] for k in ("name","bytes","sha256")} and
           receipt["installer"]["boot_image_sha256"]==boot,"launcher receipt")
    # Run independently compiled unpacker on the actual generated system/data manifest.
    (out/"qemu-unpack").mkdir()
    run(sys.executable,ROOT/"installer/unpack/test_unpack.py","/mnt/build-share/cloud-unpack/pw3-unpack",
        "--payload",out/"payload","--scratch",out/"qemu-unpack",timeout=240)
    # Check compiled object carries regenerated metadata, not just a generated header.
    helper=(out/"launcher/helper").read_bytes()
    symbols=b.elf_symbols(helper,b.SYMBOLS)
    release=symbols["pw3_release"]
    for n in ("module_payload","kernel_payload","public_initramfs_payload","pw3_data_template"):
        b.need(symbols[n]==data[b.SYMBOLS[n]],"regenerated helper changed original boot/data input: "+n)
    actual=b.release_fields(release)
    expect={"packed":{k:system[k] for k in ("bytes","sha256")},
            "system":{"bytes":system["unpacked_bytes"],"sha256":raw_sha},
            "template":{k:manifest["files"]["data"][k] for k in ("bytes","sha256")},
            "data":{"bytes":b.DATA_SIZE,"sha256":data_sha},
            "boot_image_sha256":boot,"built":epoch}
    b.need(actual==expect,"regenerated release object field mismatch")
    actual_identity=b.release_identity(helper,release)
    expected_incremental=launcher.build_incremental(raw,raw_sha)
    b.need(actual_identity["version"]==a.version and actual_identity["payload_name"]==system["name"] and
           actual_identity["incremental"]==expected_incremental and actual_identity["urls"]==receipt["installer"]["payload_urls"] and
           actual_identity["template_sha256"]==manifest["files"]["data"]["sha256"] and
           actual_identity["ca_sha256"]==b.file_sha(a.ca_bundle),"compiled release pointer bindings")
    b.need(confpath.read_bytes()+b"\0" in helper,"regenerated config literal")
    b.need(b.file_sha(out/"system.raw.img")==b.RAW_SHA,"original reference mutated")
    b.need(b.file_sha(raw)==raw_sha,"raw image mutated")
    deliver=out/"delivery";deliver.mkdir()
    provenance={"schema":1,"kind":"reference-derived-edited-repack" if edit_receipt else "reference-derived-control-repack","source_commit":os.environ.get("GITHUB_SHA"),
        "upstream_system_sha256":b.RAW_SHA,"raw_sha256":raw_sha,"kernel_and_initramfs":"verified upstream reused",
        "launcher":"source-compiled","aosp_compiled":False,"kernel_compiled":False,"physical_boot_verified":False,
        "functional_changes":edit_receipt is not None,"image_edit_receipt":edit_receipt,"independent_image_verification":independent,"identity":identity,
        "compiled_release_identity":actual_identity,"kernel_modules":module_digests,"boot_image_sha256":boot,
        "reference_bindings":record,"launcher_receipt":receipt,"manifest":manifest}
    metadata=(json.dumps(provenance,indent=2,sort_keys=True)+"\n").encode()
    archive=deliver/(a.version+"-NOT-A-RELEASE.zip")
    members={"documents/Readom.sh":first,"documents/"+system["name"]:out/"payload"/system["name"],
             "manifest.json":out/"payload/manifest.json","pw3-preinit.conf":confpath}
    def info(n):
        zi=zipfile.ZipInfo(n,(1980,1,1,0,0,0));zi.create_system=3;zi.external_attr=0o100644<<16
        return zi
    sums="".join(f"{b.file_sha(f)}  {n}\n" for n,f in sorted(members.items()))
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_STORED) as z:
        for n,f in sorted(members.items()):
            with f.open("rb") as inp,z.open(info(n),"w") as dest: shutil.copyfileobj(inp,dest,1<<20)
        z.writestr(info("PROVENANCE.json"),metadata)
        z.writestr(info("SHA256SUMS"),sums)
    with zipfile.ZipFile(archive) as z:
        b.need(set(z.namelist())==set(members)|{"PROVENANCE.json","SHA256SUMS"} and z.testzip() is None,"ZIP integrity")
        for n,f in members.items():
            with z.open(n) as s: b.need(hashlib.file_digest(s,"sha256").hexdigest()==b.file_sha(f),"ZIP member hash")
        b.need(z.read("PROVENANCE.json")==metadata and z.read("SHA256SUMS")==sums.encode(),"ZIP metadata")
    b.need(archive.stat().st_size<=220*1024*1024,"artifact size cap")
    print("REFERENCE_REPACK_EVIDENCE "+json.dumps(provenance,sort_keys=True))
    print(("REFERENCE_EDITED_REPACK_PASS " if edit_receipt else "REFERENCE_CONTROL_REPACK_PASS ")+json.dumps({"archive":archive.name,"bytes":archive.stat().st_size,"sha256":b.file_sha(archive),
                                                       "system_sha256":raw_sha,"launcher_sha256":b.file_sha(first)}))

if __name__=="__main__":
    main()
