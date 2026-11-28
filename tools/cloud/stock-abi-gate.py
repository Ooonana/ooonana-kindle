#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Strict stock-only ELF and independently approved Kbuild input checks.
This is offline static evidence, never permission to load or execute a module.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct

# The pinned ARM 3.0 module loader's reviewed non-Thumb relocation set.
RELOCS={0,1,2,28,29,40,42,43,44}
HEX=re.compile(r"[0-9a-f]{64}")

def need(ok,msg):
    if not ok: raise ValueError(msg)

def sha(path):
    with path.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()

def tree_hash(root):
    need(root.is_dir() and root.resolve()==root,"missing/noncanonical input tree")
    rows=[]
    for p in sorted(root.rglob("*")):
        relative=p.relative_to(root).as_posix()
        mode=p.lstat().st_mode
        if stat.S_ISLNK(mode):
            link=os.readlink(p)
            need(not Path(link).is_absolute() and p.resolve().is_relative_to(root),"escaping tree symlink")
            rows.append([relative,"symlink",link])
        elif stat.S_ISREG(mode):
            rows.append([relative,stat.S_IMODE(mode),p.stat().st_size,sha(p)])
        elif stat.S_ISDIR(mode):
            rows.append([relative,"directory",stat.S_IMODE(mode)])
        else: raise ValueError("unsupported input tree member")
    need(bool(rows),"empty input tree")
    return hashlib.sha256(json.dumps(rows,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()

def elf(data,kind):
    need(len(data)>=52 and data[:7]==b"\x7fELF\x01\x01\x01","expected ELF32 little-endian")
    need(struct.unpack_from("<HHI",data,16)==(kind,40,1),"wrong ARM ELF type")
    off=struct.unpack_from("<I",data,32)[0]
    ehsize=struct.unpack_from("<H",data,40)[0]
    size,num,names=struct.unpack_from("<HHH",data,46)
    need(ehsize==52 and size==40 and 0<names<num<4096 and off+size*num<=len(data),"ELF section bounds")
    sections=[struct.unpack_from("<10I",data,off+i*size) for i in range(num)]
    def area(i):
        need(0<=i<num,"ELF section index")
        h=sections[i]
        need(h[1]!=8 and h[4]+h[5]<=len(data),"ELF section content bounds")
        return data[h[4]:h[4]+h[5]]
    def string(table,offset):
        need(0<=offset<len(table),"ELF string offset")
        end=table.find(b"\0",offset)
        need(end>=0,"unterminated ELF string")
        return table[offset:end].decode("ascii")
    need(sections[names][1]==3,"invalid section string table")
    section_names=[string(area(names),h[0]) for h in sections]
    symtabs=[i for i,h in enumerate(sections) if h[1]==2]
    need(len(symtabs)==1,"expected one ELF symbol table")
    symtab=symtabs[0]; h=sections[symtab]
    need(h[9]==16 and h[5]%16==0 and 0<h[6]<num and sections[h[6]][1]==3,"ELF symbol table shape")
    strings=area(h[6]); body=area(symtab)
    symbols=[]
    for at in range(0,len(body),16):
        name,value,length,info,other,index=struct.unpack_from("<IIIBBH",body,at)
        need(index<num or index==0xfff1 or index==0xfff2,"unsupported symbol section")
        symbols.append((string(strings,name),value,length,info>>4,info&15,index))
    need(bool(symbols) and symbols[0]==("",0,0,0,0,0),"invalid null symbol")
    return sections,section_names,symtab,symbols,area

def module_links(data):
    sections,names,symtab,symbols,area=elf(data,1)
    strong=set();weak=set();relocs=set()
    for name,value,size,binding,typ,index in symbols[1:]:
        if index==0:
            need(bool(re.fullmatch(r"[A-Za-z0-9_.$]+",name)) and binding in (1,2),"invalid undefined module symbol")
            (strong if binding==1 else weak).add(name)
    need(not strong&weak and bool(strong),"missing/ambiguous strong imports")
    for i,h in enumerate(sections):
        need(h[1]!=4,"RELA unsupported by stock loader")
        if h[1]!=9: continue
        need(h[9]==8 and h[5]%8==0 and h[6]==symtab and 0<h[7]<len(sections),"invalid ARM REL table")
        target=sections[h[7]]
        for at in range(0,h[5],8):
            offset,info=struct.unpack_from("<II",area(i),at)
            kind=info&255;symbol=info>>8
            need(kind in RELOCS and symbol<len(symbols),"unsupported relocation or symbol index")
            need(offset+(4 if kind else 0)<=target[5],"relocation outside target section")
            relocs.add(kind)
    need(bool(relocs),"no module relocation evidence")
    return {"strong":sorted(strong),"weak":sorted(weak),"relocations":sorted(relocs)}

def exports(text):
    rows={}
    for line in text.splitlines():
        if not line.strip(): continue
        fields=line.split()
        need(len(fields) in (3,4) and re.fullmatch(r"0x[0-9a-fA-F]{8}",fields[0]) and
             re.fullmatch(r"[A-Za-z0-9_.$]+",fields[1]),"invalid symvers row")
        crc,name,provider=fields[:3]
        need(name not in rows,"duplicate or ambiguous export provider")
        rows[name]=(int(crc,16),provider)
    need(bool(rows),"empty exports")
    return rows

def map_symbols(text):
    rows={}
    for line in text.splitlines():
        fields=line.split()
        if not fields: continue
        need(len(fields)==3 and re.fullmatch(r"[0-9a-fA-F]+",fields[0]) and len(fields[1])==1,"invalid System.map row")
        rows.setdefault(fields[2],set()).add(int(fields[0],16))
    need(bool(rows),"empty System.map")
    return rows

def verify_native(vmlinux,system_map,profile):
    sections,names,symtab,symbols,area=elf(vmlinux,2)
    by_name={}
    for s in symbols:
        if s[0] and s[5]!=0: by_name.setdefault(s[0],[]).append(s)
    addresses=map_symbols(system_map)
    for name,expected in profile["stock_functions"].items():
        found=by_name.get(name,[])
        need(len(found)==1,"stock function symbol absent or ambiguous")
        _,value,size,binding,typ,index=found[0]
        need(0<index<len(sections) and typ==2 and size==expected["bytes"] and value%2==0,"stock function ABI layout")
        h=sections[index]; offset=value-h[3]
        need(offset>=0 and offset+size<=h[5] and addresses.get(name)=={value},"stock function map mismatch")
        need(hashlib.sha256(area(index)[offset:offset+size]).hexdigest()==expected["sha256"],"stock function bytes mismatch")
    return by_name,addresses

def verify_providers(links,abi,providers,native,addresses,modversions):
    strong=set(links["strong"])
    versions=abi["versions"]
    if modversions: need(strong<=set(versions),"strong import lacks modversion CRC")
    for name in strong|set(versions):
        need(name in providers and providers[name][1]=="vmlinux","unresolved or non-stock built-in provider")
        crc=providers[name][0]
        if name in versions: need(versions[name]==crc,"module CRC mismatch")
        defs=[s for s in native.get(name,[]) if s[3] in (1,2)]
        need(len(defs)==1 and addresses.get(name)=={defs[0][1]},"missing/ambiguous vmlinux export address")
        need(len(native.get("__ksymtab_"+name,[]))==1,"symbol not exported by actual vmlinux")
        if modversions:
            values=native.get("__crc_"+name,[])
            need(len(values)==1 and values[0][5]==0xfff1 and values[0][1]==crc,"actual vmlinux export CRC mismatch")

def verify_geometry(cfg,generated,source,compile_header,profile):
    need(cfg==generated,"complete .config and auto.conf assignment mismatch")
    for key in ("CONFIG_ARM","CONFIG_MODULES","CONFIG_CPU_V7"):
        need(cfg.get(key)=="y","missing stock ARM configuration")
    for key in ("CONFIG_SMP","CONFIG_ARM_LPAE","CONFIG_THUMB2_KERNEL"):
        need(cfg.get(key)!="y","incompatible stock architecture mode")
    need(int(cfg.get("CONFIG_PAGE_OFFSET","0"),0)==0xc0000000,"stock page offset mismatch")
    page=(source/"arch/arm/include/asm/page.h").read_text()
    need(re.findall(r"^\s*#\s*define\s+PAGE_SHIFT\s+([0-9]+)\b",page,re.M)==["12"],"stock 4 KiB page geometry not established")
    versions=re.findall(r'^#define[ \t]+UTS_VERSION[ \t]+"([^"]+)"\s*$',compile_header,re.M)
    need(versions==[profile["stock_kernel_version"]],"generated UTS_VERSION mismatch")

def approved_manifest(path,allow,actual):
    need(path.is_file() and not path.is_symlink(),"missing approval manifest")
    data=path.read_bytes(); digest=hashlib.sha256(data).hexdigest()
    approvals=json.loads(allow.read_text())
    need(set(approvals)=={"schema","approved_manifest_sha256"} and approvals["schema"]==1
         and isinstance(approvals["approved_manifest_sha256"],list)
         and all(isinstance(x,str) and HEX.fullmatch(x) for x in approvals["approved_manifest_sha256"]),"invalid approval registry")
    need(digest in approvals["approved_manifest_sha256"],"no independently approved stock Kbuild manifest")
    held=json.loads(data)
    need(isinstance(held,dict) and set(held)==set(actual)|{"recipe_sha256"} and
         isinstance(held["recipe_sha256"],str) and HEX.fullmatch(held["recipe_sha256"]),"invalid stock provenance manifest")
    need({k:v for k,v in held.items() if k!="recipe_sha256"}==actual,"approved Kbuild input differs from actual")
    need(sha(path)==digest,"approval manifest changed")
    return digest
