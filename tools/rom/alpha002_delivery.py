# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Pure delivery checks: exact shell, mandatory QEMU records and stored ZIP."""
import base64
import hashlib
import io
import re
import stat
import struct
import zipfile
import alpha002_boundary as boundary

QEMU_CASES = (
    ("zstd: unpacks to the image",0),
    ("zstd: a larger existing output is overwritten and cut",0),
    ("zstd: several frames and a skippable frame",0),
    ("zstd: a frame ending exactly at a full output buffer",0),
    ("zstd: a window over 8 MiB is refused",3),
    ("zstd: a short input is incomplete",1),
    ("zstd: a changed byte is corrupt",2),
    ("zstd: a wrong output SHA-256 is a payload defect",3),
    ("zstd: a larger manifest size is a payload defect",3),
    ("zstd: a smaller manifest size is a payload defect",3),
    ("zstd: a stream ending inside a frame is a payload defect",3),
    ("zstd: no space, and it says how much is missing",4),
    ("zstd: a missing input is incomplete",1),
)


def qemu_log(log, manifest):
    boundary.need(type(log) is bytes and 0<len(log)<=1<<20,"QEMU log bound")
    lines=log.decode("utf-8").splitlines()
    boundary.need(len(lines)==16 and lines[-1]=="15 of 15 passed","QEMU complete transcript")
    for line,(name,code) in zip(lines[:13],QEMU_CASES):
        boundary.need(re.fullmatch(r"ok\s+"+re.escape(name)+r" \(exit "+str(code)+r"(?:, [^\r\n]*)?\)",line),
                      "QEMU mandatory case")
    for i,key in enumerate(("system","data"),13):
        f=manifest["files"][key]
        prefix=f"payload {key}: {f['name']} -> {f['unpacked_bytes']} bytes in "
        boundary.need(re.fullmatch(r"ok\s+"+re.escape(prefix)+r"[0-9]+ s under QEMU \(exit 0(?:, [^\r\n]*)?\)",lines[i]),
                      "QEMU actual payload case")
    return {"checks":15,"log_sha256":boundary.sha(log)}


def expected_shell(template, helper):
    boundary.need(type(template) is bytes and len(template)<=65536 and
                  type(helper) is bytes and 0<len(helper)<=16<<20,"launcher bounds")
    text=template.decode("utf-8")
    encoded=base64.b64encode(helper).decode("ascii")
    encoded="\n".join(encoded[i:i+76] for i in range(0,len(encoded),76))
    replacements={"# Name: PW3 First Kernel":"# Name: Readom",
                  "SELF=/mnt/us/documents/PW3-First-Kernel.sh":"SELF=/mnt/us/documents/Readom.sh",
                  "@STOPPED_MESSAGE@":"ANDROID DID NOT START. FREE SOME SPACE ON THE KINDLE DRIVE AND TAP AGAIN.",
                  "@LOGPREFIX@":"/mnt/us/android/logs/","@LOGPARENT@":"/mnt/us/android/logs",
                  "@HELPER_HASH@":boundary.sha(helper),"@BASE64@":encoded}
    for old,new in replacements.items():
        boundary.need(text.count(old)>=1 and (old.startswith("@") or text.count(old)==1),"launcher template token")
        text=text.replace(old,new)
    boundary.need(not re.search(r"@[A-Z_]+@",text),"unresolved launcher token")
    return text.encode("utf-8")


def archive_inventory(data, expected):
    """Stored-only canonical ZIP verification. No extraction or hidden bytes."""
    boundary.need(type(data) is bytes and 0<len(data)<=220<<20 and 0<len(expected)<=16,"delivery ZIP bound")
    central,count=boundary.zip_eocd(data,count_limit=16,metadata_limit=16384)
    boundary.need(count==len(expected),"delivery count")
    pos=0
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        items=z.infolist()
        boundary.need([i.filename for i in items]==sorted(expected),"delivery exact unique order")
        actual={}
        for i in items:
            name=i.orig_filename
            boundary.need(name==i.filename and name in expected and
                          re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*",name) and
                          not {".",".."}.intersection(name.split("/")) and
                          i.header_offset==pos and i.compress_type==zipfile.ZIP_STORED and
                          i.flag_bits==0 and not i.extra and not i.comment and
                          i.create_system==3 and i.external_attr==0o100644<<16 and
                          i.date_time==(1980,1,1,0,0,0),"delivery member metadata")
            boundary.need(data[pos:pos+4]==b"PK\x03\x04","delivery local header")
            version,flags,method,mtime,mdate,crc,packed,size,n,e=struct.unpack_from("<5H3I2H",data,pos+4)
            start=pos+30
            pos=start+n+packed
            boundary.need(version==i.extract_version and flags==method==mtime==e==0 and mdate==33 and
                          crc==i.CRC and packed==size==i.file_size==i.compress_size and
                          data[start:start+n]==name.encode() and pos<=central,"delivery local fields")
            h=hashlib.sha256()
            total=0
            with z.open(i) as stream:
                while True:
                    chunk=stream.read(1<<20)
                    if not chunk:
                        break
                    h.update(chunk)
                    total+=len(chunk)
                    boundary.need(total<=i.file_size,"delivery expansion")
            actual[name]={"bytes":total,"sha256":h.hexdigest()}
        boundary.need(pos==central and boundary.same(actual,expected),"delivery content or hidden bytes")
    return actual
