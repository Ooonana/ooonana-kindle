#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read exact public release ELF symbols; never execute or patch upstream binaries."""
import argparse
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
RELEASE = "https://github.com/hbyxabc/readom/releases/download/v0.1.0/"
LAUNCHER = "Readom.sh"
LAUNCHER_BYTES = 7828380
LAUNCHER_SHA = "20a7f7e86860ccdb35d05cadf9d7e15e8c3204e952bebff94c828e28401c8ac1"
HELPER_SHA = "8a1b057dbd3450a28bf75ecd5c811246ba08c85a91cefab198cd8afe23a665a6"
RAW_SHA = "968ca8e2b358107a17757770f80cc4291809d9bda0657753b6b5c3e5de74371a"
RAW_SIZE = 536870912
PACKED_SHA = "497fc91910211839f83d1bff711ad05325fb6ad2778bcdd973feba58f054fc1f"
PACKED_SIZE = 190831781
DATA_SIZE = 1879048192
SYMBOLS = {"module_payload": "pw3_first_kernel.ko", "kernel_payload": "zImage",
           "public_initramfs_payload": "public-initramfs.cpio.gz",
           "pw3_data_template": "data-template.img.zst", "pw3_release": "original-release-struct.bin"}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def file_sha(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

def elf_symbols(data, names, executable=True):
    """Strict ELF32 little-endian ARM section/symbol mapping, not a byte-pattern guess."""
    need(len(data) >= 52 and data[:7] == b"\x7fELF\x01\x01\x01", "ELF32 LE")
    header = struct.unpack_from("<16sHHIIIIIHHHHHH", data)
    _, typ, machine, _, _, phoff, shoff, _, ehsize, phsize, phnum, shsize, shnum, _ = header
    need(machine == 40 and typ in ((2, 3) if executable else (1,)), "ARM ELF type")
    need(ehsize == 52 and shsize == 40 and 0 < shnum < 4096 and shoff + shsize * shnum <= len(data), "section table")
    if executable:
        need(phsize == 32 and 0 < phnum < 100 and phoff + phnum * phsize <= len(data), "program headers")
        types = [struct.unpack_from("<I", data, phoff + i * phsize)[0] for i in range(phnum)]
        need(1 in types and 3 not in types, "static ELF")
    sections = [struct.unpack_from("<IIIIIIIIII", data, shoff + i * shsize) for i in range(shnum)]
    def section(i):
        need(0 < i < len(sections), "invalid section index")
        s = sections[i]
        need(s[1] != 8 and s[4] + s[5] <= len(data), "section bounds")
        return s, data[s[4]:s[4]+s[5]]
    found = {}
    for s in sections:
        if s[1] != 2:  # SHT_SYMTAB
            continue
        need(s[9] == 16 and s[5] % 16 == 0 and s[4] + s[5] <= len(data), "symbol table")
        _, strings = section(s[6])
        for off in range(s[4], s[4]+s[5], 16):
            n, value, size, info, other, index = struct.unpack_from("<IIIBBH", data, off)
            if n >= len(strings):
                raise ValueError("symbol string offset")
            end = strings.find(b"\0", n)
            need(end >= 0, "symbol name terminator")
            name = strings[n:end].decode("ascii", errors="replace")
            if name not in names:
                continue
            need(name not in found and size > 0 and info & 15 == 1, "duplicate or non-object symbol: " + name)
            sec, body = section(index)
            start = value - sec[3] if executable else value
            need(0 <= start and start + size <= len(body), "symbol bounds: " + name)
            found[name] = body[start:start+size]
    need(set(found) == set(names), "missing ELF symbols: " + str(set(names)-set(found)))
    return found

def release_fields(blob):
    """ARM EABI32 struct inst_release, four origins, 64-bit fields aligned to 8.
    Reject changed layout rather than searching for a digest anywhere in the object.
    """
    need(len(blob)==264,"release struct layout")
    need(struct.unpack_from("<I",blob,16)[0]==1,"data format")
    need(1<=struct.unpack_from("<i",blob,40)[0]<=4,"release origin count")
    def image(at):
        return {"bytes":struct.unpack_from("<Q",blob,at)[0],"sha256":blob[at+8:at+40].hex()}
    return {"packed":image(48),"system":image(88),"template":image(136),
            "data":image(176),"boot_image_sha256":blob[216:248].hex(),
            "built":struct.unpack_from("<q",blob,8)[0]}

def release_identity(elf, blob):
    """Resolve compiled pointers in the actual static ARM ELF PT_LOAD ranges."""
    release_fields(blob)
    phoff=struct.unpack_from("<I",elf,28)[0]
    phsize,phnum=struct.unpack_from("<HH",elf,42)
    ranges=[]
    for i in range(phnum):
        typ,off,addr,_,filesz,_,_,_=struct.unpack_from("<IIIIIIII",elf,phoff+i*phsize)
        if typ==1:
            need(off+filesz<=len(elf),"ELF segment bounds")
            ranges.append((addr,off,filesz))
    def pointer(at):
        return struct.unpack_from("<I",blob,at)[0]
    def read(addr,size=None):
        matches=[(off+addr-va,n-(addr-va)) for va,off,n in ranges if va<=addr<va+n]
        need(len(matches)==1,"release pointer outside/ambiguous load segment")
        off,available=matches[0]
        if size is None:
            body=elf[off:off+min(available,1024)]
            end=body.find(b"\0")
            need(end>0,"invalid release string")
            return body[:end].decode("ascii")
        need(0<size<=available,"release blob pointer bounds")
        return elf[off:off+size]
    n=struct.unpack_from("<i",blob,40)[0]
    return {"version":read(pointer(0)),"payload_name":read(pointer(20)),
            "urls":[read(pointer(24+i*4)) for i in range(n)],"incremental":read(pointer(248)),
            "template_sha256":sha(read(pointer(128),release_fields(blob)["template"]["bytes"])),
            "ca_sha256":sha(read(pointer(252),pointer(256)))}

def original_helper(path):
    script = path.read_bytes()
    need(len(script) == LAUNCHER_BYTES and sha(script) == LAUNCHER_SHA, "reference launcher pin")
    marker = b"\n__PW3_FIRST_KERNEL_HELPER_BASE64__\n"
    need(script.count(marker) == 1, "helper marker")
    head, body = script.split(marker)
    need(b"SELF=/mnt/us/documents/Readom.sh\n" in head, "launcher path")
    helper = base64.b64decode(b"".join(body.splitlines()), validate=True)
    need(sha(helper) == HELPER_SHA and HELPER_SHA.encode() in head, "reference helper pin")
    return helper

def fields(text):
    rows = text.splitlines()
    pairs = [x.split("=", 1) for x in rows]
    need(all(len(p) == 2 for p in pairs), "invalid preinit config")
    result = dict(pairs)
    need(len(result) == len(rows) and text.endswith("\n"), "duplicate or truncated config")
    return result

def extract(path):
    helper = original_helper(path)
    symbols = elf_symbols(helper, SYMBOLS)
    data = {filename: symbols[name] for name, filename in SYMBOLS.items()}
    mod = data["pw3_first_kernel.ko"]
    kernel = data["zImage"]
    public = data["public-initramfs.cpio.gz"]
    need(len(kernel) >= 48 and kernel[36:40] == b"\x18\x28\x6f\x01", "ARM zImage magic")
    need(mod[:7] == b"\x7fELF\x01\x01\x01" and struct.unpack_from("<HH", mod, 16) == (1,40), "ARM handoff module")
    # The exact source version's reviewed cmdline, validated in the original module and helper.
    entry = load("entry_contract", ROOT / "boot/build_entry.py")
    profile = json.loads(entry.PROFILE.read_text())
    cmd = " ".join([profile["cmdline_base"]] + entry.CMDLINE_ANDROID)
    need(cmd.encode()+b"\0" in helper and cmd.encode()+b"\0" in mod, "original command line binding")
    for payload in (kernel, public):
        need(bytes.fromhex(sha(payload)) in mod and bytes.fromhex(sha(payload)) in helper,
             "original module/helper payload digest")
    need(bytes.fromhex(sha(mod)) in helper, "original module hash")
    # The public configuration is a NUL-terminated literal, not a patched executable.
    pattern = rb"schema=1\nsystem_path=android/system\.img\nsystem_size=536870912\nsystem_sha256=" + RAW_SHA.encode() + rb"\ninit_sha256=[0-9a-f]{64}\ncmdline_sha256=[0-9a-f]{64}\nkernel_release=[^\x00\n]{1,128}\nadb_key_sha256=none\n\x00"
    confs = set(re.findall(pattern, helper))
    need(len(confs) == 1, "unique original public preinit config")
    conf = confs.pop()[:-1].decode("ascii")
    values = fields(conf)
    need(values["cmdline_sha256"] == sha(cmd.encode()), "cmdline digest")
    pack = load("reference_pack", ROOT / "tools/preinit-pack/pack.py")
    entries = pack.read_ramdisk_bytes(public)
    pack.verify_log_nodes(entries)
    mapping = {e.name: e for e in entries}
    need(not any(e.name.split("/")[0] in entry.PRIVATE for e in entries), "private ramdisk member")
    need(sha(mapping["init"].data) == values["init_sha256"], "init digest")
    need(pack.CURRENT_TESTFILE_CONTRACT in mapping["pw3-testfile-init.real"].data, "storage contract")
    epdc = mapping["pw3-handoff/mxc_epdc_fb.ko"].data
    need(b"vermagic="+values["kernel_release"].encode()+b" " in epdc, "EPDC vermagic")
    release = symbols["pw3_release"]
    bound=release_fields(release)
    identity=release_identity(helper,release)
    need(identity["payload_name"]=="readom-system-v0.1.0.img.zst" and identity["incremental"]=="eng.builde.20261104.042050", "original installer identity")
    need(identity["template_sha256"]==bound["template"]["sha256"],"original template pointer")
    need(bound["packed"]=={"bytes":PACKED_SIZE,"sha256":PACKED_SHA} and
         bound["system"]=={"bytes":RAW_SIZE,"sha256":RAW_SHA},"reference release system binding")
    template=data["data-template.img.zst"]
    need(bound["template"]=={"bytes":len(template),"sha256":sha(template)} and bound["data"]["bytes"]==DATA_SIZE,
         "reference release data binding")
    data["cmdline.txt"] = (cmd+"\n").encode()
    data["pw3-preinit-original.conf"] = conf.encode()
    data["epdc.ko"] = epdc
    return data, {"schema": 1, "kind": "verified-upstream-boot-inputs",
                  "upstream_launcher_sha256": LAUNCHER_SHA, "upstream_helper_sha256": HELPER_SHA,
                  "kernel_release": values["kernel_release"], "module_profile": 1, "release_fields":bound, "release_identity":identity,
                  "cmdline": cmd, "contains_device_data": False,
                  "independently_compiled": False,
                  "files": {n: {"bytes": len(v), "sha256": sha(v)} for n,v in sorted(data.items())}}

def validate_reuse(original, module, kernel, public, cmd, conf):
    data, record = extract(original)
    for name, actual in (("pw3_first_kernel.ko", module), ("zImage", kernel),
                         ("public-initramfs.cpio.gz", public), ("cmdline.txt", (cmd+"\n").encode())):
        need(actual == data[name], "reference input mismatch: "+name)
    before = fields(data["pw3-preinit-original.conf"].decode())
    after = fields(conf)
    need(before.keys() == after.keys(), "preinit fields changed")
    need(all(before[k] == after[k] for k in before if k not in ("system_size", "system_sha256")), "non-system preinit binding changed")
    need(after["system_size"] == str(RAW_SIZE) and re.fullmatch("[0-9a-f]{64}", after["system_sha256"]), "reference image geometry/digest")
    return record

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("launcher", type=Path)
    ap.add_argument("out", type=Path)
    a = ap.parse_args()
    data, receipt = extract(a.launcher)
    a.out.mkdir(parents=True, exist_ok=False)
    for n, v in data.items():
        (a.out/n).write_bytes(v)
    (a.out/"reference-bindings.json").write_text(json.dumps(receipt, sort_keys=True, indent=2)+"\n")
    print("REFERENCE_BINDINGS_PASS "+json.dumps(receipt, sort_keys=True))

if __name__ == "__main__":
    main()
