# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Pure bounded validators. No I/O, renderer, build or authority provisioning."""
import base64
import hashlib
import hmac
import json
import re
import struct
import zlib


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def strict_json(data):
    need(type(data) is bytes and len(data) <= 8 << 20, "JSON bound")
    def pairs(items):
        result = {}
        for k, v in items:
            need(k not in result, "duplicate JSON key")
            result[k] = v
        return result
    def reject(value):
        raise ValueError("unsupported JSON number")
    value = json.loads(data.decode("utf-8"), object_pairs_hook=pairs,
                       parse_float=reject, parse_constant=reject)
    canonical_bytes(value)
    return value


def canonical_bytes(value):
    def walk(v, depth=0):
        need(depth <= 64, "JSON depth")
        if type(v) is dict:
            need(all(type(k) is str for k in v), "JSON keys")
            for item in v.values():
                walk(item, depth+1)
        elif type(v) is list:
            for item in v:
                walk(item, depth+1)
        else:
            need(type(v) in (str, int, bool, type(None)), "JSON type")
    walk(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def same(a, b):
    return canonical_bytes(a) == canonical_bytes(b)


def opaque_raster(png, width=1072, height=1448):
    """Strict single-frame RGB/RGBA8 PNG, full CRC, inflate and filter decoding."""
    need(type(png) is bytes and 0 < len(png) <= 8 << 20 and
         png[:8] == b"\x89PNG\r\n\x1a\n", "raster envelope")
    pos, channels, chunks, background = 8, 0, [], False
    ended = False
    while pos < len(png):
        need(pos+12 <= len(png), "raster chunk header")
        n = struct.unpack_from(">I", png, pos)[0]
        end = pos+12+n
        need(end <= len(png), "raster chunk length")
        kind, body = png[pos+4:pos+8], png[pos+8:end-4]
        need(zlib.crc32(kind+body) == struct.unpack_from(">I",png,end-4)[0], "raster CRC")
        if kind == b"IHDR":
            need(pos == 8 and n == 13, "raster IHDR")
            w,h,depth,color,comp,filt,interlace = struct.unpack(">IIBBBBB",body)
            need((w,h)==(width,height) and 0<w<=1072 and 0<h<=1448 and
                 depth==8 and color in (2,6) and comp==filt==interlace==0, "raster format")
            channels = 3 if color==2 else 4
        elif kind == b"bKGD":
            need(channels and not chunks and not background and body==b"\0\xff"*3, "raster background")
            background = True
        elif kind == b"IDAT":
            need(channels and 0<n and len(chunks)<1024, "raster data")
            chunks.append(body)
        elif kind == b"IEND":
            need(chunks and n==0 and end==len(png), "raster EOF")
            ended=True
        else:
            raise ValueError("unsupported raster chunk")
        pos=end
    need(ended, "missing raster end")
    stride=width*channels
    expected=(stride+1)*height
    decoder=zlib.decompressobj()
    raw=decoder.decompress(b"".join(chunks),expected+1)
    need(len(raw)==expected and decoder.eof and not decoder.unused_data and
         not decoder.unconsumed_tail, "raster expansion")
    prev=bytearray(stride)
    rgb=bytearray()
    for at in range(0,len(raw),stride+1):
        mode=raw[at]
        need(mode<=4, "raster filter")
        row=bytearray(raw[at+1:at+1+stride])
        if mode:
            for i in range(stride):
                a=row[i-channels] if i>=channels else 0
                b=prev[i]
                c=prev[i-channels] if i>=channels else 0
                if mode==1:
                    pred=a
                elif mode==2:
                    pred=b
                elif mode==3:
                    pred=(a+b)//2
                else:
                    p=a+b-c
                    pa,pb,pc=abs(p-a),abs(p-b),abs(p-c)
                    pred=a if pa<=pb and pa<=pc else b if pb<=pc else c
                row[i]=(row[i]+pred)&255
        if channels==4:
            need(all(v==255 for v in row[3::4]), "transparent raster")
            for i in range(0,stride,4):
                rgb.extend(row[i:i+3])
        else:
            rgb.extend(row)
        prev=row
    need(len(rgb)==width*height*3, "raster decoded length")
    return bytes(rgb)


def zip_eocd(data, count_limit=1024, metadata_limit=1<<20):
    need(type(data) is bytes and len(data)>=22 and data[-22:-18]==b"PK\x05\x06", "ZIP EOCD")
    disk,start,here,total,size,offset,comment=struct.unpack_from("<4H2IH",data,len(data)-18)
    need(disk==start==comment==0 and 0<here==total<=count_limit and
         46*total<=size<=metadata_limit and offset+size==len(data)-22, "ZIP metadata bounds")
    pos=offset
    for _ in range(total):
        need(pos+46<=len(data)-22 and data[pos:pos+4]==b"PK\x01\x02", "ZIP central header")
        n,e,c,disk_start=struct.unpack_from("<4H",data,pos+28)
        need(0<n<=256 and e<=4096 and c==disk_start==0, "ZIP central metadata")
        pos+=46+n+e+c
        need(pos<=len(data)-22, "ZIP central overrun")
    need(pos==len(data)-22, "ZIP central count")
    return offset,total


def preview_transport(log, artifacts, files):
    """Exact zero-artifact bounded terminal log transport, not upload permission."""
    need(same(artifacts,{"total_count":0,"artifacts":[]}), "preview artifact inventory")
    limits={"sleep-en.pgm":1552273,"sleep-preview.png":2<<20,"sleep-normalized.svg":16384}
    need(set(files)==set(limits) and type(log) is bytes and 0<len(log)<=8<<20, "preview transport")
    pieces={name:[] for name in limits}
    done=[]
    for line in log.splitlines():
        line=re.sub(rb"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z ",b"",line)
        if line.startswith(b"ALPHA002_PREVIEW_BYTES "):
            need(not done,"transport after cleanup")
            fields=line.split(b" ")
            need(len(fields)==4, "transport row")
            name=fields[1].decode("ascii")
            need(name in limits and fields[2]==str(len(pieces[name])).encode() and
                 len(fields[3])<=4096 and len(pieces[name])<1024, "transport sequence")
            raw=base64.b64decode(fields[3],validate=True)
            need(base64.b64encode(raw)==fields[3] and raw, "transport encoding")
            pieces[name].append(raw)
        elif line.startswith(b"ALPHA002_PREVIEW_CLEANUP "):
            done.append(strict_json(line.split(b" ",1)[1]))
    inventory={}
    for name,limit in limits.items():
        data=b"".join(pieces[name])
        need(0<len(data)<=limit and data==files[name], "transport byte reconciliation")
        inventory[name]={"bytes":len(data),"sha256":sha(data)}
    need(inventory["sleep-en.pgm"]["bytes"]==1552273, "transport PGM length")
    need(len(done)==1 and same(done[0],{"files":inventory,"scratch_removed":True,
                                       "retained_artifacts":0,"production_authorized":False}),
         "preview cleanup evidence")
    return inventory


# No independently provisioned HQ trust anchor exists. Never accept a caller
# supplied key or self-hash. A reviewed successor must pin the public key.
HQ_RSA_N = None
HQ_RSA_E = 65537


def authenticate(record, signature):
    """Verify signed canonical record with pinned RSA SHA256 PKCS#1 v1.5 root."""
    need(type(HQ_RSA_N) is int and HQ_RSA_N.bit_length()>=2048, "HQ authority unavailable")
    value=strict_json(record)
    need(record==canonical_bytes(value), "authority canonical encoding")
    k=(HQ_RSA_N.bit_length()+7)//8
    need(type(signature) is bytes and len(signature)==k and int.from_bytes(signature,"big")<HQ_RSA_N,
         "authority signature length")
    digestinfo=bytes.fromhex("3031300d060960864801650304020105000420")+hashlib.sha256(record).digest()
    expected=b"\0\1"+b"\xff"*(k-len(digestinfo)-3)+b"\0"+digestinfo
    actual=pow(int.from_bytes(signature,"big"),HQ_RSA_E,HQ_RSA_N).to_bytes(k,"big")
    need(hmac.compare_digest(actual,expected), "authority signature")
    return value


def require_signed(record, signature, expected):
    value=authenticate(record,signature)
    need(same(value,expected), "authority scope")
    return value
