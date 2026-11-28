#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Synthetic parser and ABI comparison only, no stock build proof."""
import importlib.util
import struct
import hashlib
import json
import tempfile
from pathlib import Path
spec=importlib.util.spec_from_file_location("stock",Path(__file__).with_name("verify-stock-kbuild.py"))
s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
cfg={"CONFIG_MODULES":"y","CONFIG_PREEMPT":"y","CONFIG_MODULE_UNLOAD":"y","CONFIG_MODVERSIONS":"y"}
abi={"vermagic":"3.0.35-lab126 preempt mod_unload modversions ARMv7 ","versions":{"module_layout":0x12345678}}
exports=s.symvers("0x12345678\tmodule_layout\tvmlinux\tEXPORT_SYMBOL\n")
s.verify_abi(abi,cfg,cfg,exports,"3.0.35-lab126")
header="\n".join("#define "+k+" 1" for k,v in cfg.items() if v=="y")
s.verify_autoconf(cfg,header)
cases=[lambda:s.verify_autoconf(cfg,header+"\n#define CONFIG_SMP 1"),
       lambda:s.verify_autoconf(cfg,header.replace("#define CONFIG_PREEMPT 1","")),
       lambda:s.verify_abi(abi,cfg,cfg,exports,"3.0.35-other"),
       lambda:s.verify_abi(abi,cfg,dict(cfg,CONFIG_PREEMPT="n"),exports,"3.0.35-lab126"),
       lambda:s.verify_abi(abi,cfg,cfg,{"module_layout":0},"3.0.35-lab126"),
       lambda:s.verify_abi(dict(abi,versions={}),cfg,cfg,exports,"3.0.35-lab126"),
       lambda:s.verify_abi(dict(abi,vermagic="3.0.35-lab126 SMP preempt mod_unload modversions ARMv7"),cfg,cfg,exports,"3.0.35-lab126"),
       lambda:s.symvers("0x12345678 a vmlinux\n0x87654321 a vmlinux"),
       lambda:s.module_abi(b"not a module")]
# Construct only minimal synthetic ELF32 sections. This verifies the real parser,
# not just the downstream dictionary comparison; it is not an executable module.
def elf(modinfo,versions):
    names=b"\0.shstrtab\0.modinfo\0__versions\0"
    header=bytearray(52)
    header[:7]=b"\x7fELF\x01\x01\x01"
    struct.pack_into("<HHI",header,16,1,40,1)
    payload=bytearray(header)
    sections=[(0,)*10]
    for name,kind,content in ((b".shstrtab",3,names),(b".modinfo",1,modinfo),(b"__versions",1,versions)):
        sections.append((names.index(name),kind,0,0,len(payload),len(content),0,0,1,0))
        payload.extend(content)
    struct.pack_into("<I",payload,32,len(payload))
    struct.pack_into("<H",payload,40,52)
    struct.pack_into("<HHH",payload,46,40,len(sections),1)
    for section in sections: payload.extend(struct.pack("<10I",*section))
    return bytes(payload)
info=b"vermagic="+abi["vermagic"].encode()+b"\0"
version=struct.pack("<I",0x12345678)+b"module_layout".ljust(60,b"\0")
good=elf(info,version)
assert s.module_abi(good)==abi
def replace_at(data,off,value):
    return data[:off]+value+data[off+len(value):]
cases.extend([
    lambda:s.module_abi(good[:-1]),
    lambda:s.module_abi(replace_at(good,18,struct.pack("<H",62))),
    lambda:s.module_abi(replace_at(good,20,struct.pack("<I",0))),
    lambda:s.module_abi(elf(info[:-1],version)),
    lambda:s.module_abi(elf(info+info,version)),
    lambda:s.module_abi(elf(info,version[:-1])),
    lambda:s.module_abi(elf(info,version+version)),
    lambda:s.module_abi(elf(info,struct.pack("<I",0x12345678)+b"x"*60)),
])
for case in cases:
    try: case()
    except ValueError: pass
    else: raise AssertionError("invalid ABI fixture accepted")
# A minimal relocatable ELF with a genuine symbol and REL table exercises the
# new strong-import and relocation parser (not a real loadable module).
def linkelf(kind=28,offset=0,provider_index=1,binding=1):
    names=b"\0.shstrtab\0.strtab\0.symtab\0.text\0.rel.text\0"
    strings=b"\0imported\0"
    symbols=bytes(16)+struct.pack("<IIIBBH",1,0,0,binding<<4,0,0)
    payload=bytearray(52)
    payload[:7]=b"\x7fELF\x01\x01\x01"
    struct.pack_into("<HHI",payload,16,1,40,1)
    entries=[(0,)*10]
    for name,typ,data,link,info,entsize in ((b".shstrtab",3,names,0,0,0),
        (b".strtab",3,strings,0,0,0),(b".symtab",2,symbols,2,1,16),
        (b".text",1,bytes(4),0,0,0),(b".rel.text",9,struct.pack("<II",offset,(provider_index<<8)|kind),3,4,8)):
        entries.append((names.index(name),typ,0,0,len(payload),len(data),link,info,1,entsize))
        payload.extend(data)
    struct.pack_into("<I",payload,32,len(payload))
    struct.pack_into("<H",payload,40,52)
    struct.pack_into("<HHH",payload,46,40,len(entries),1)
    for h in entries: payload.extend(struct.pack("<10I",*h))
    return bytes(payload)
g=s.g
links=g.module_links(linkelf())
assert links=={"strong":["imported"],"weak":[],"relocations":[28]}
providers=g.exports("0x12345678 imported vmlinux EXPORT_SYMBOL\n")
native={"imported":[("imported",0xc0001000,4,1,2,1)],
        "__ksymtab_imported":[("__ksymtab_imported",0xc0002000,8,0,1,1)],
        "__crc_imported":[("__crc_imported",0x12345678,0,0,0,0xfff1)]}
addresses={"imported":{0xc0001000}}
module={"versions":{"imported":0x12345678}}
g.verify_providers(links,module,providers,native,addresses,True)
extra=[lambda:g.module_links(linkelf(kind=99)),lambda:g.module_links(linkelf(offset=1)),
       lambda:g.module_links(linkelf(provider_index=9)),lambda:g.module_links(linkelf(binding=2)),
       lambda:g.exports("0x12345678 imported vmlinux\n0x12345678 imported other\n"),
       lambda:g.verify_providers(links,module,{"imported":(0x12345678,"other")},native,addresses,True),
       lambda:g.verify_providers(links,{"versions":{}},providers,native,addresses,True),
       lambda:g.verify_providers(links,module,providers,native,{},True),
       lambda:g.verify_providers(links,module,providers,{k:v for k,v in native.items() if k!="__crc_imported"},addresses,True)]
for case in extra:
    try: case()
    except ValueError: pass
    else: raise AssertionError("unsafe strong import or relocation accepted")
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    manifest=root/"manifest.json"; allow=root/"allow.json"
    actual={"schema":1,"kind":"synthetic"}
    manifest.write_text(json.dumps(dict(actual,recipe_sha256="a"*64)))
    digest=hashlib.sha256(manifest.read_bytes()).hexdigest()
    allow.write_text(json.dumps({"schema":1,"approved_manifest_sha256":[]}))
    try: g.approved_manifest(manifest,allow,actual)
    except ValueError: pass
    else: raise AssertionError("unapproved manifest accepted")
    allow.write_text(json.dumps({"schema":1,"approved_manifest_sha256":[digest]}))
    assert g.approved_manifest(manifest,allow,actual)==digest
    try: g.approved_manifest(manifest,allow,{"schema":1,"kind":"changed"})
    except ValueError: pass
    else: raise AssertionError("changed inputs accepted")
    before=g.tree_hash(root)
    manifest.write_text("changed")
    assert before!=g.tree_hash(root)
assert json.loads((s.ROOT/"tools/cloud/stock-kbuild-approvals.json").read_text())["approved_manifest_sha256"]==[]
print("STOCK_KBUILD_ABI_FIXTURES_PASS negatives="+str(len(cases)+len(extra)+2)+" synthetic_only=true")
