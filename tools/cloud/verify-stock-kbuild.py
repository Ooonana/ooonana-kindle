#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Read-only stock Kbuild ABI intake check, distinct from Android target footprint.
No compiler, downloads, module loading, device access or execution authorization.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import struct

ROOT=Path(__file__).resolve().parents[2]
PROFILE=ROOT/"boot/profiles/pw3-5.16.2.1.1.json"
spec=importlib.util.spec_from_file_location("bindings",ROOT/"tools/cloud/reference-bindings.py")
b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
spec=importlib.util.spec_from_file_location("stockgate",ROOT/"tools/cloud/stock-abi-gate.py")
g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)

def need(ok,msg):
    if not ok: raise ValueError(msg)

def record(p):
    need(p.is_file() and not p.is_symlink() and p.stat().st_size>0,"missing real Kbuild input: "+str(p))
    return {"bytes":p.stat().st_size,"sha256":b.file_sha(p)}

def sections(data):
    need(len(data)>=52 and data[:7]==b"\x7fELF\x01\x01\x01","not ARM32 LE ELF")
    need(struct.unpack_from("<HH",data,16)==(1,40),"not an ARM relocatable module")
    need(struct.unpack_from("<I",data,20)[0]==1 and struct.unpack_from("<H",data,40)[0]==52,"ELF header version/size")
    off=struct.unpack_from("<I",data,32)[0]
    size,num,names=struct.unpack_from("<HHH",data,46)
    need(size==40 and 0<names<num<4096 and off+size*num<=len(data),"ELF section table")
    entries=[struct.unpack_from("<10I",data,off+i*size) for i in range(num)]
    def content(h):
        need(h[1]!=8 and h[4]+h[5]<=len(data),"ELF section bounds")
        return data[h[4]:h[4]+h[5]]
    need(entries[names][1]==3,"invalid section name string table")
    strings=content(entries[names])
    found={}
    for h in entries:
        need(h[0]<len(strings),"section name")
        end=strings.find(b"\0",h[0]);need(end>=0,"section name terminator")
        name=strings[h[0]:end].decode("ascii")
        if name in (".modinfo","__versions"):
            need(name not in found,"duplicate section "+name)
            found[name]=content(h)
    return found

def module_abi(data):
    s=sections(data)
    need(".modinfo" in s,"module missing modinfo")
    need(s[".modinfo"].endswith(b"\0"),"unterminated modinfo")
    v=[x[len(b"vermagic="):].decode("ascii") for x in s[".modinfo"].split(b"\0") if x.startswith(b"vermagic=")]
    need(len(v)==1 and bool(v[0].strip()),"module vermagic")
    versions={}
    raw=s.get("__versions",b"")
    need(len(raw)%64==0,"ARM modversion record size")
    for at in range(0,len(raw),64):
        crc=struct.unpack_from("<I",raw,at)[0]
        symbol=raw[at+4:at+64]
        need(b"\0" in symbol,"unterminated modversion symbol")
        name=symbol.split(b"\0",1)[0].decode("ascii")
        need(bool(re.fullmatch(r"[A-Za-z0-9_.$]+",name)) and name not in versions,"invalid/duplicate modversion symbol")
        versions[name]=crc
    return {"vermagic":v[0],"versions":versions}

def symvers(text):
    out={}
    for line in text.splitlines():
        if not line.strip(): continue
        fields=line.split()
        need(len(fields)>=3 and re.fullmatch(r"0x[0-9a-fA-F]{8}",fields[0]),"invalid Module.symvers row")
        name=fields[1];crc=int(fields[0],16)
        need(name not in out or out[name]==crc,"conflicting symbol CRC: "+name)
        out[name]=crc
    need(bool(out),"empty Module.symvers")
    return out

def config(text):
    return {k:v for line in text.splitlines() if line.startswith("CONFIG_") and "=" in line
            for k,v in [line.split("=",1)]}

def verify_autoconf(cfg,header):
    flags=("CONFIG_MODULES","CONFIG_SMP","CONFIG_PREEMPT","CONFIG_MODULE_UNLOAD","CONFIG_MODVERSIONS")
    for flag in flags:
        definitions=re.findall(r"^#define[ \t]+"+flag+r"[ \t]+([^\n]+)$",header,re.M)
        need(definitions==(["1"] if cfg.get(flag)=="y" else []),"stale generated autoconf flag: "+flag)

def verify_abi(abi, cfg, generated, exports, release):
    flags={"CONFIG_SMP":"SMP","CONFIG_PREEMPT":"preempt","CONFIG_MODULE_UNLOAD":"mod_unload","CONFIG_MODVERSIONS":"modversions"}
    words=abi["vermagic"].split()
    need(words and words[0]==release,"vermagic kernel release mismatch")
    need(cfg.get("CONFIG_MODULES")==generated.get("CONFIG_MODULES")=="y","modules not enabled")
    for key,flag in flags.items():
        need(cfg.get(key)==generated.get(key),"stale generated config: "+key)
        need((cfg.get(key)=="y")==(flag in words),"stock vermagic flag mismatch: "+key)
    need(bool(abi["versions"])==(cfg.get("CONFIG_MODVERSIONS")=="y"),"modversion configuration mismatch")
    for name,crc in abi["versions"].items():
        need(exports.get(name)==crc,"stock module symbol CRC mismatch: "+name)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--reference-launcher",type=Path,required=True)
    ap.add_argument("--candidate-module",type=Path,help="Optional actual independently compiled module; no loading")
    ap.add_argument("--approved-manifest",type=Path,required=True,help="Independently HQ-approved stock input manifest")
    a=ap.parse_args()
    profile=json.loads(PROFILE.read_text())
    need(profile["module_profile"]==1 and profile["footprint_profile"]=="pw3","wrong stock profile")
    source=Path(profile["module_kernel_source"]);out=Path(profile["module_kernel_output"])
    need(source.is_dir() and out.is_dir() and source.resolve()!=out.resolve(),"missing/separate stock build trees required")
    need(source.resolve()==source and out.resolve()==out,"symlinked stock build tree")
    need("android-core" not in str(source) and "android-core" not in str(out),"target tree is not the stock ABI")
    # Stop before reading expensive inputs if HQ has approved nothing.
    registry=ROOT/"tools/cloud/stock-kbuild-approvals.json"
    approvals=json.loads(registry.read_text())
    need(a.approved_manifest.is_file() and not a.approved_manifest.is_symlink() and
         g.sha(a.approved_manifest) in approvals["approved_manifest_sha256"],"stock manifest not independently approved")
    files={name:out/name for name in (".config","include/config/auto.conf","include/config/kernel.release",
                "include/generated/autoconf.h","include/generated/utsrelease.h","include/generated/compile.h",
                "Module.symvers","vmlinux","System.map")}
    files["source/Makefile"]=source/"Makefile"
    files["source/include/linux/vermagic.h"]=source/"include/linux/vermagic.h"
    before={n:record(p) for n,p in files.items()}
    release=files["include/config/kernel.release"].read_text().strip()
    need(release==profile["stock_kernel_release"],"stock release mismatch")
    need('#define UTS_RELEASE "'+release+'"' in files["include/generated/utsrelease.h"].read_text().splitlines(),"generated release mismatch")
    cfg=config(files[".config"].read_text());generated=config(files["include/config/auto.conf"].read_text())
    verify_autoconf(cfg,files["include/generated/autoconf.h"].read_text())
    exports=symvers(files["Module.symvers"].read_text())
    extracted,_=b.extract(a.reference_launcher)
    original=extracted["pw3_first_kernel.ko"]
    abi=module_abi(original);verify_abi(abi,cfg,generated,exports,release)
    g.verify_geometry(cfg,generated,source,files["include/generated/compile.h"].read_text(),profile)
    def trees():
        return {"stock_source":g.tree_hash(source),"generated_headers":g.tree_hash(out/"include/generated"),
                "generated_config":g.tree_hash(out/"include/config"),
                "arch_generated":g.tree_hash(out/"arch/arm/include/generated") if (out/"arch/arm/include/generated").exists() else None}
    source_trees=trees()
    lock=json.loads((ROOT/"source-lock.json").read_text())
    actual={"schema":1,"kind":"approved-stock-kbuild","profile_sha256":b.file_sha(PROFILE),
            "reference_module_sha256":b.sha(original),"kernel_member_sha256":lock["kernel"]["member_sha256"],
            "compiler_archive_sha256":lock["cross_compiler"]["archive_sha256"],
            "stock_image_sha256":"3915c4c0d09566d674a8d2b4ca249292a056e882d5291fe3997f1dc6ca49e02d",
            "files":before,"trees":source_trees}
    approval=g.approved_manifest(a.approved_manifest,registry,actual)
    providers=g.exports(files["Module.symvers"].read_text())
    native,addresses=g.verify_native(files["vmlinux"].read_bytes(),files["System.map"].read_text(),profile)
    original_links=g.module_links(original)
    g.verify_providers(original_links,abi,providers,native,addresses,cfg.get("CONFIG_MODVERSIONS")=="y")
    candidate=None
    if a.candidate_module:
        candidate_record=record(a.candidate_module)
        candidate_bytes=a.candidate_module.read_bytes()
        need(b.sha(candidate_bytes)==candidate_record["sha256"] and len(candidate_bytes)==candidate_record["bytes"],"candidate changed during read")
        c=module_abi(candidate_bytes)
        need(c["vermagic"]==abi["vermagic"],"candidate full vermagic differs from upstream")
        verify_abi(c,cfg,generated,exports,release)
        links=g.module_links(candidate_bytes)
        g.verify_providers(links,c,providers,native,addresses,cfg.get("CONFIG_MODVERSIONS")=="y")
        need(record(a.candidate_module)==candidate_record,"candidate changed after ABI check")
        candidate={"file":candidate_record,"vermagic":c["vermagic"],"symbol_versions":c["versions"],"links":links}
    need(before=={n:record(p) for n,p in files.items()} and source_trees==trees(),"Kbuild inputs changed")
    need(g.approved_manifest(a.approved_manifest,registry,actual)==approval,"approval changed")
    result={"schema":2,"kind":"stock-kbuild-abi-intake","source_tree":str(source),"output_tree":str(out),
            "profile_sha256":b.file_sha(PROFILE),"files":before,"reference_module_sha256":b.sha(original),
            "reference_vermagic":abi["vermagic"],"reference_symbol_versions":abi["versions"],
            "candidate":candidate,"approval_manifest_sha256":approval,"source_trees":source_trees,
            "reference_links":original_links,"stock_vmlinux_function_hashes_verified":True,
            "stock_runtime_function_hashes_verified":False,"source_provenance_verified":False,
            "independently_reviewed_manifest_matched":True,"handoff_runtime_verified":False,"execute_allowed":False}
    print("STOCK_KBUILD_ABI_INTAKE_PASS "+json.dumps(result,sort_keys=True))

if __name__=="__main__": main()
