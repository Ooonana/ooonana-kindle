#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Synthetic parser and ABI comparison only, no stock build proof."""
import importlib.util
import struct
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
print("STOCK_KBUILD_ABI_FIXTURES_PASS negatives="+str(len(cases))+" synthetic_only=true")
