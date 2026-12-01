# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Isolated Alpha002 stage driver SOURCE. No CLI, workflow, acquisition or caller.

All real entrypoints require the unavailable independent hard runtime/authority
provider. A real run must never execute outside that boundary. The driver
rebuilds from pinned reference bytes and does not retain a candidate archive.
"""
import base64
import os
from pathlib import Path
import shutil
import tempfile
import zipfile

import alpha002_admission as native
import alpha002_observation as observation
import alpha002_artwork as art
import alpha002_boundary as boundary
import alpha002_compose as composition
import alpha002_control as control
import alpha002_delivery as delivery
import alpha002_inputs as safe
import alpha002_packaging as package
import alpha002_preflight as pre
import alpha002_render as renderer
import alpha002_runtime as runtime
import edit_image as rom

ROOT=rom.ROOT


def checked_tool_state(state):
    # Complete actual loader/interpreter/exec/config/namespace closure is an
    # outer provider responsibility. Check exact declared files again here.
    tools=state["tools"]
    safe.need(set(tools)=={"python","readelf","compiler","qemu","zstd"},"driver tools")
    for name,record in tools.items():
        safe.need(set(record)=={"path","bytes","sha256"} and
                  safe.file_digest(Path(record["path"]),record["bytes"])==
                  {"bytes":record["bytes"],"sha256":record["sha256"]},"driver tool identity")
    safe.need(tools["compiler"]["path"]=="/home/builder/toolchains/musl-arm/bin/musl-gcc" and
              tools["qemu"]["path"]=="/usr/bin/qemu-arm-static" and
              tools["readelf"]["path"]=="/usr/bin/arm-linux-gnueabi-readelf","legacy tool locations")
    return tools


def run_script(state, scratch, script, args, limit, timeout, trace):
    tools=checked_tool_state(state)
    source=pre.committed(script)
    argv=[tools["python"]["path"],"-B",str(ROOT/script),*map(str,args)]
    env=dict(state["execution_environment"],TMPDIR=str(scratch/"tmp"))
    safe.need(type(env) is dict and env["TMPDIR"]==str(scratch/"tmp") and
              env["LC_ALL"]=="C" and env["TZ"]=="UTC" and
              not any(k in env for k in ("PYTHONOPTIMIZE","PYTHONPATH","LD_PRELOAD","LD_LIBRARY_PATH")),
              "isolated driver environment")
    out=runtime.bounded_command(argv,ROOT,env,limit,timeout)
    safe.need(pre.committed(script)==source,"driver source changed")
    trace.append({"argv":argv,"script_sha256":pre.sha(source),"stdout_sha256":pre.sha(out)})
    return out


def control_prepare(reference,ca,zstd,checkout,environment,closure,scratch,artwork_evidence):
    helper=package.legacy()
    approval=composition.output_admission(composition.checked_plan(),environment,checkout,artwork_evidence)
    asset,render=renderer.render_twice(composition.checked_plan(),environment,closure,checkout,
                                      "control",scratch,artwork_evidence)
    safe.need(pre.sha(safe.read(asset,art.PGM_BYTES))==approval["asset_sha256"],"control artwork")
    for source,target,limit,digest in ((ca,"cacert.pem",2<<20,package.CA_SHA),
                                       (zstd,"zstd.tar.gz",16<<20,package.ZSTD_SHA)):
        rec=safe.file_digest(source,limit)
        safe.need(rec["sha256"]==digest,"control locked input")
        safe.snapshot(source,scratch/target,rec["bytes"],digest)
    original,packed,raw,bindings,data,record,data_sha=package.verify_reference_pair(reference,scratch,helper)
    boot=helper.boot_hash(raw,scratch/"boot-original")
    modules=helper.module_hashes(raw,scratch/"modules-original")
    safe.need(boot==control.BOOT==record["release_fields"]["boot_image_sha256"],"control ART")
    epoch=int(pre.git("show","-s","--format=%ct",checkout))
    manifest=helper.emit_manifest(raw,control.RAW,bindings/"data-template.img.zst",data_sha,boot,
                                  "phase4-"+checkout[:12]+"-control",epoch,scratch/"payload",
                                  original_packed=packed)
    with safe.exclusive_file(scratch/"pw3-preinit.conf") as out:
        out.write(data["pw3-preinit-original.conf"])
    fonts=scratch/"fonts"
    fonts.mkdir(mode=0o700)
    for name,digest in package.FONTS.items():
        helper.dump(raw,"/fonts/"+name,fonts/name)
        safe.need(safe.file_digest(fonts/name,64<<20)["sha256"]==digest,"control original font")
    return {"checkout":checkout,"manifest":manifest,"render":render,"reference_bindings":record,
            "kernel_modules":modules,"artwork_review_sha256":approval["review_sha256"]}


def compile_outputs(state,scratch,raw,manifest,trace):
    # Uses the actual existing build drivers, never a precompiled substitute.
    tmp=scratch/"tmp"
    tmp.mkdir(mode=0o700)
    run_script(state,scratch,"installer/build_unpack.py",
               ["--zstd-archive",scratch/"zstd.tar.gz","--output",scratch/"unpack",
                "--readelf",state["tools"]["readelf"]["path"]],1<<20,240,trace)
    binary=scratch/"unpack/pw3-unpack"
    unpack_id=safe.file_digest(binary,16<<20)
    receipt=safe.json_bytes(safe.read(scratch/"unpack/build-result.json",1<<20))
    safe.need(receipt["schema"]==1 and receipt["binary"]=="pw3-unpack" and
              receipt["bytes"]==unpack_id["bytes"] and receipt["sha256"]==unpack_id["sha256"] and
              receipt["zstd_archive_sha256"]==package.ZSTD_SHA,"actual unpacker build")
    sources={path:pre.sha(pre.committed(path)) for path in observation.UNPACK_SOURCES}
    observation.unpack_sources(receipt["sources_sha256"],sources)
    run_script(state,scratch,"installer/screens/render_screens.py",
               ["--manifest",scratch/"payload/manifest.json","--profile",ROOT/"boot/profiles/pw3-5.16.2.1.1.json",
                "--cjk-font",scratch/"fonts/NotoSansCJK-Regular.ttc",
                "--latin-font",scratch/"fonts/Roboto-Regular.ttf",
                "--latin-title-font",scratch/"fonts/Roboto-Medium.ttf",
                "--output",scratch/"screens"],1<<20,90,trace)
    args=["--reference-launcher",scratch/"Readom.sh","--module",scratch/"bindings",
          "--kernel",scratch/"bindings/zImage","--public-initramfs",scratch/"bindings/public-initramfs.cpio.gz",
          "--cmdline",scratch/"bindings/cmdline.txt","--preinit-conf",scratch/"pw3-preinit.conf",
          "--data","android/data.img:1879048192","--name","Readom.sh","--title","Readom",
          "--installer",scratch/"payload","--screens",scratch/"screens","--system-image",raw,
          "--release-url","https://github.com/Ooonana/ooonana-kindle/releases/download/"+manifest["version"],
          "--ca-bundle",scratch/"cacert.pem","--zstd-archive",scratch/"zstd.tar.gz",
          "--readelf",state["tools"]["readelf"]["path"]]
    for name in ("launcher","repeat"):
        run_script(state,scratch,"boot/build_launcher.py",args+["--output",scratch/name],2<<20,240,trace)
    qemu=scratch/"qemu-unpack"
    qemu.mkdir(mode=0o700)
    manifest_path=scratch/"payload/manifest.json"
    manifest_bytes=safe.read(manifest_path,1<<20)
    safe.need(boundary.same(safe.json_bytes(manifest_bytes),manifest),"QEMU exact manifest")
    def payload_ids():
        values={}
        for k in ("system","data"):
            f=manifest["files"][k]
            safe.need(safe.file_digest(scratch/"payload"/f["name"],package.MAX_PACKAGE)==
                      {x:f[x] for x in ("bytes","sha256")},"QEMU payload bytes")
            values[k]={x:f[x] for x in ("name","bytes","sha256","unpacked_bytes","unpacked_sha256")}
        return values
    before=payload_ids()
    log=run_script(state,scratch,"installer/unpack/test_unpack.py",
                   [binary,"--payload",scratch/"payload","--scratch",qemu],1<<20,240,trace)
    qemu_result=delivery.qemu_log(log,manifest)
    safe.need(not list(qemu.iterdir()) and safe.file_digest(binary,16<<20)==unpack_id,"QEMU cleanup/input")
    after=payload_ids()
    safe.need(boundary.same(before,after) and safe.read(manifest_path,1<<20)==manifest_bytes,"QEMU posthash")
    return log,qemu_result,unpack_id,receipt,before,after


def compiled_control(scratch,prepared):
    helper=package.legacy()
    b=helper.b
    raw=scratch/"original.raw"
    manifest=prepared["manifest"]
    system,template=manifest["files"]["system"],manifest["files"]["data"]
    safe.need(safe.file_digest(raw,b.RAW_SIZE)=={"bytes":b.RAW_SIZE,"sha256":b.RAW_SHA} and
              safe.file_digest(scratch/"payload"/system["name"],b.PACKED_SIZE)==
              {"bytes":b.PACKED_SIZE,"sha256":b.PACKED_SHA},"control raw/packed")
    original,record=b.extract(scratch/"Readom.sh")
    safe.need(record==prepared["reference_bindings"] and
              safe.read(scratch/"payload"/template["name"],64<<20)==original["data-template.img.zst"],
              "control template")
    first=safe.read(scratch/"launcher/Readom.sh",16<<20)
    elf=safe.read(scratch/"launcher/helper",16<<20)
    safe.need(first==safe.read(scratch/"repeat/Readom.sh",16<<20) and
              elf==safe.read(scratch/"repeat/helper",16<<20) and
              first==delivery.expected_shell(pre.committed("boot/launcher/launcher-template.sh"),elf),
              "control exact shell/repeat")
    symbols=b.elf_symbols(elf,{**b.SYMBOLS,"pw3_screens":"screens.bin"})
    for key in ("module_payload","kernel_payload","public_initramfs_payload","pw3_data_template"):
        safe.need(symbols[key]==original[b.SYMBOLS[key]],"control original compiled symbols")
    screens=safe.read(scratch/"screens/screens.bin",16<<20)
    manifest_raw=safe.read(scratch/"payload/manifest.json",1<<20)
    helper.launcher.validate_screen_binding(safe.json_bytes(safe.read(scratch/"screens/build-result.json",1<<20)),
                                            manifest_raw,screens)
    safe.need(symbols["pw3_screens"]==screens and
              safe.read(scratch/"pw3-preinit.conf",16384)==original["pw3-preinit-original.conf"] and
              elf.count(original["pw3-preinit-original.conf"]+b"\0")==1,"control config/screens")
    fields=b.release_fields(symbols["pw3_release"])
    expect=dict(record["release_fields"],built=manifest["built"])
    safe.need(fields==expect,"control compiled release")
    identity=b.release_identity(elf,symbols["pw3_release"])
    url="https://github.com/Ooonana/ooonana-kindle/releases/download/"+manifest["version"]+"/"+system["name"]
    safe.need(identity=={"version":manifest["version"],"payload_name":system["name"],
                        "incremental":control.ORIGINAL_INCREMENTAL,"urls":[url],
                        "template_sha256":template["sha256"],"ca_sha256":package.CA_SHA},
              "control release pointers")
    receipt=safe.json_bytes(safe.read(scratch/"launcher/build-result.json",1<<20))
    safe.need(receipt==safe.json_bytes(safe.read(scratch/"repeat/build-result.json",1<<20)) and
              receipt["schema"]==2 and receipt["kind"]=="reference-derived-launcher-source-compiled" and
              receipt["contains_device_data"] is False and receipt["helper_sha256"]==pre.sha(elf) and
              receipt["launcher_sha256"]==pre.sha(first) and receipt["launcher_bytes"]==len(first) and
              receipt["installer"]["payload"]=={k:system[k] for k in ("name","bytes","sha256")} and
              receipt["installer"]["build_incremental"]==control.ORIGINAL_INCREMENTAL and
              receipt["installer"]["payload_urls"]==[url] and
              receipt["installer"]["screen_fonts_sha256"]==package.FONTS and
              receipt["installer"]["screens_sha256"]==pre.sha(screens),"control launcher receipt")
    safe.need(receipt["module_provenance"]==record and receipt["kernel_sha256"]==record["files"]["zImage"]["sha256"] and
              receipt["public_initramfs_sha256"]==record["files"]["public-initramfs.cpio.gz"]["sha256"] and
              pre.sha((receipt["cmdline"]+"\n").encode())==record["files"]["cmdline.txt"]["sha256"] and
              receipt["data_path"]=="android/data.img" and receipt["data_size"]==1879048192 and
              receipt["installer"]["screens_manifest_sha256"]==pre.sha(manifest_raw) and
              receipt["installer"]["screens_payload_name"]==system["name"] and
              receipt["installer"]["data_template_sha256"]==template["sha256"] and
              receipt["installer"]["boot_image_sha256"]==control.BOOT,"complete control compiled provenance")
    return identity,receipt


def final_zip(scratch,manifest,provenance):
    system=manifest["files"]["system"]
    members={"documents/Readom.sh":scratch/"launcher/Readom.sh",
             "documents/"+system["name"]:scratch/"payload"/system["name"],
             "manifest.json":scratch/"payload/manifest.json",
             "pw3-preinit.conf":scratch/"pw3-preinit.conf"}
    ids={n:safe.file_digest(p,package.MAX_PACKAGE) for n,p in members.items()}
    content={"PROVENANCE.json":boundary.canonical_bytes(provenance)+b"\n",
             "SHA256SUMS":"".join(ids[n]["sha256"]+"  "+n+"\n" for n in sorted(ids)).encode()}
    expected={**ids,**{n:{"bytes":len(v),"sha256":pre.sha(v)} for n,v in content.items()}}
    target=scratch/(manifest["version"]+"-NOT-A-RELEASE.zip")
    with safe.exclusive_file(target) as stream:
        with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_STORED,allowZip64=False) as z:
            for name in sorted(expected):
                info=zipfile.ZipInfo(name,(1980,1,1,0,0,0))
                info.create_system=3
                info.external_attr=0o100644<<16
                if name in content:
                    z.writestr(info,content[name])
                else:
                    with safe.regular(members[name],package.MAX_PACKAGE) as (source,st),z.open(info,"w") as dest:
                        shutil.copyfileobj(source,dest,1<<20)
    # Two 220 MiB archive buffers plus Python/other live data are charged to
    # the future build memory boundary. Preview-only 512 MiB provider denies.
    runtime.require_archive_memory()
    data=safe.read(target,package.MAX_PACKAGE)
    inventory=delivery.archive_inventory(data,expected)
    return {"archive":target.name,"bytes":len(data),"sha256":pre.sha(data),
            "inventory_sha256":safe.canonical(inventory),"inventory":inventory}


def drive(stage,checkout,environment,closure,scratch_parent,reference=None,ca=None,zstd=None,
          artwork_evidence=None,control_evidence=None):
    """Future real stage, hard denied until independent authority/runtime exists.

    No persistent output or artifact upload. Terminal markers are emitted only
    after the entire private scratch directory has been removed.
    """
    safe.need(stage=="preview","HOLD: no admitted control/Alpha build supervisor")
    plan=composition.expected_plan()
    state=runtime.admit(stage,checkout,safe.canonical(plan),safe.canonical(environment))
    safe.private_directory(scratch_parent)
    safe.need(Path(scratch_parent)==Path(state["scratch_parent"]),"admitted scratch root")
    trace=[]
    lines=["ALPHA002_STAGE_ADMISSION "+boundary.canonical_bytes(native.marker_record(state["record"],state["observed"])).decode()]
    with tempfile.TemporaryDirectory(dir=scratch_parent,prefix="alpha002-stage-") as name:
        scratch=Path(name)
        if stage=="preview":
            safe.need(reference is ca is zstd is artwork_evidence is control_evidence is None,
                      "preview may not receive image/edit inputs")
            target,render=renderer.render_twice(plan,environment,closure,checkout,stage,scratch)
            files={"sleep-en.pgm":safe.read(target,art.PGM_BYTES),
                   "sleep-preview.png":safe.read(scratch/"sleep-preview.png",art.PNG_LIMIT),
                   "sleep-normalized.svg":safe.read(scratch/"sleep-normalized.svg",16384)}
            inventory={n:{"bytes":len(v),"sha256":pre.sha(v)} for n,v in files.items()}
            for filename,data in sorted(files.items()):
                for i,at in enumerate(range(0,len(data),3072)):
                    lines.append("ALPHA002_PREVIEW_BYTES "+filename+" "+str(i)+" "+base64.b64encode(data[at:at+3072]).decode())
            lines.append("ALPHA002_RENDER_EVIDENCE "+boundary.canonical_bytes(render).decode())
            lines.append("ALPHA002_RENDER_OBSERVATION "+safe.read(scratch/"renderer-observation.json",1<<20).decode())
        else:
            if stage=="control":
                safe.need(control_evidence is None,"control cannot reuse an earlier control")
                prepared=control_prepare(reference,ca,zstd,checkout,environment,closure,scratch,artwork_evidence)
                raw=scratch/"original.raw"
            else:
                prepared=package.prepare(reference,ca,zstd,checkout,environment,closure,control_evidence,scratch,artwork_evidence)
                raw=scratch/"compose/alpha002.raw"
            manifest=prepared["manifest"]
            log,qemu,unpack,unpack_receipt,qemu_before,qemu_after=compile_outputs(state,scratch,raw,manifest,trace)
            if stage=="control":
                identity,launcher=compiled_control(scratch,prepared)
                verified={"raw_sha256":control.RAW,"launcher_sha256":launcher["launcher_sha256"],
                          "compiled_release_identity":identity}
                evidence={"schema":1,"kind":"reference-derived-control-repack","source_commit":checkout,
                          "upstream_system_sha256":control.RAW,"raw_sha256":control.RAW,
                          "aosp_compiled":False,"kernel_compiled":False,"physical_boot_verified":False,
                          "functional_changes":False,"image_edit_receipt":None,
                          "independent_image_verification":None,"identity":None,
                          "reference_bindings":prepared["reference_bindings"],"boot_image_sha256":control.BOOT,
                          "kernel_modules":prepared["kernel_modules"],"manifest":manifest,
                          "launcher_receipt":launcher,"compiled_release_identity":identity}
            else:
                verified=package.verify_compiled(scratch,checkout,prepared,environment,control_evidence,artwork_evidence)
                evidence={"schema":1,"kind":"alpha002-verified-scratch-candidate","prepared":prepared,
                          "verified":verified,"installable":False,"production_authorized":False}
            # Actual exec-tree/source-tool evidence is independent of the
            # builder's self-reported receipt. No such observer exists today.
            provenance=runtime.build_trace(state,trace)
            evidence["build_provenance"]=provenance
            evidence["build_commands"]=trace
            evidence["qemu"]=qemu
            evidence["unpacker"]=unpack
            evidence["unpack_receipt"]=unpack_receipt
            actual=observation.checked_build_trace(provenance,checkout,state["observed_build_tools"],
                                                   [x["argv"] for x in trace])
            qrows=[r for r in actual if r["path"]=="/usr/bin/qemu-arm-static"]
            qbinding={"unpacker":unpack,"qemu_sha256":state["observed_build_tools"]["/usr/bin/qemu-arm-static"],
                      "manifest_sha256":safe.canonical(manifest),"payloads":qemu_before,"post_payloads":qemu_after,
                      "qemu_argv":[r["argv"] for r in qrows],"qemu_exits":[r["exit"] for r in qrows],
                      "log_sha256":qemu["log_sha256"]}
            observation.qemu_binding(qbinding,manifest,unpack,actual,qbinding["qemu_sha256"],qemu["log_sha256"],trace[-1]["argv"])
            evidence["qemu_binding"]=qbinding
            manifest_bytes=safe.read(scratch/"payload/manifest.json",1<<20)
            conf_bytes=safe.read(scratch/"pw3-preinit.conf",16384)
            zipped=final_zip(scratch,manifest,evidence)
            safe.need(boundary.same(zipped["inventory"],observation.package_inventory(evidence,manifest_bytes,conf_bytes)),
                      "independent six-member ZIP reconstruction")
            lines.append("ALPHA002_ARCHIVE_EVIDENCE "+boundary.canonical_bytes({
                "inventory":zipped["inventory"],"manifest_base64":base64.b64encode(manifest_bytes).decode(),
                "config_base64":base64.b64encode(conf_bytes).decode()}).decode())
            lines.extend(("ALPHA002_RENDER_EVIDENCE "+boundary.canonical_bytes(prepared["render"]).decode(),
                          "ALPHA002_QEMU_EVIDENCE "+boundary.canonical_bytes({"log_base64":base64.b64encode(log).decode(),
                            "log_sha256":qemu["log_sha256"]}).decode(),
                          "REFERENCE_REPACK_EVIDENCE "+boundary.canonical_bytes(evidence).decode()))
    safe.need(not os.path.lexists(name),"stage scratch cleanup")
    # Must be called within the hard boundary, including cleanup and output.
    runtime.isolated()
    if stage=="preview":
        lines.append("ALPHA002_PREVIEW_CLEANUP "+boundary.canonical_bytes({"files":inventory,"scratch_removed":True,
                     "retained_artifacts":0,"production_authorized":False}).decode())
        result={"stage":stage,"status":"HOLD","inventory":inventory}
    else:
        result={k:zipped[k] for k in ("archive","bytes","sha256")}
        result.update({"system_sha256":verified["raw_sha256"],"launcher_sha256":verified["launcher_sha256"]})
        lines.append(("REFERENCE_CONTROL_REPACK_PASS " if stage=="control" else "ALPHA002_REPACK_VERIFIED ")+
                     boundary.canonical_bytes(result).decode())
        claims=state["record"]
        terminal={"checkout":checkout,"run_id":claims["run_id"],"job_id":claims["job_id"],
                  "qemu_payload_checks":qemu["checks"],"qemu_log_sha256":qemu["log_sha256"],
                  "launcher_repeat_sha256":result["launcher_sha256"],"zip_readback_sha256":result["sha256"],
                  "archive_inventory_sha256":zipped["inventory_sha256"],
                  "build_provenance_sha256":safe.canonical(provenance),
                  "cleanup_verified":True,"production_authorized":False}
        lines.append(("ALPHA002_CONTROL_TERMINAL_EVIDENCE " if stage=="control" else "ALPHA002_TERMINAL_EVIDENCE ")+
                     boundary.canonical_bytes(terminal).decode())
    safe.need(sum(len(x.encode())+1 for x in lines)<=8<<20,"terminal log cap")
    for line in lines:
        print(line,flush=True)
    return {"status":"HOLD","stage":stage,"result":result,"retained_artifacts":0,"production_authorized":False}
