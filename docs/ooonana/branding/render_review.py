#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate exact pixel-equivalent PNG review images and a repeatable receipt."""
import argparse
import base64
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zlib

from render_runtime import render, validate_pgm, sha, W, H

PACKAGES = ("imagemagick", "fontconfig", "fonts-dejavu-core", "librsvg2-bin")

def chunk(name, data):
    return struct.pack(">I",len(data)) + name + data + struct.pack(">I",zlib.crc32(name+data))

def png_from_gray(pixels, width, height):
    if len(pixels) != width*height:
        raise ValueError("incorrect pixel count")
    header = struct.pack(">IIBBBBB",width,height,8,0,0,0,0)
    rows = b"".join(b"\0"+pixels[i:i+width] for i in range(0,len(pixels),width))
    return (b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",header)+
            chunk(b"IDAT",zlib.compress(rows,9))+chunk(b"IEND",b""))

def decode_gray_png(data):
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("PNG signature")
    pos, pixels, geometry, ended = 8, bytearray(), None, False
    while pos < len(data):
        n = struct.unpack(">I",data[pos:pos+4])[0]
        kind, payload = data[pos+4:pos+8], data[pos+8:pos+8+n]
        crc = struct.unpack(">I",data[pos+8+n:pos+12+n])[0]
        if zlib.crc32(kind+payload)!=crc:
            raise ValueError("PNG CRC")
        pos += 12+n
        if kind==b"IHDR":
            width,height,depth,color,compression,filters,interlace=struct.unpack(">IIBBBBB",payload)
            if geometry or (depth,color,compression,filters,interlace)!=(8,0,0,0,0):
                raise ValueError("PNG encoding")
            geometry=width,height
        elif kind==b"IDAT":
            pixels.extend(payload)
        elif kind==b"IEND":
            if n or pos != len(data):
                raise ValueError("PNG trailing data")
            ended=True
        else:
            raise ValueError("unexpected PNG chunk")
    if not ended or geometry is None:
        raise ValueError("incomplete PNG")
    width,height=geometry
    rows=zlib.decompress(pixels)
    if len(rows)!=(width+1)*height or any(rows[i]!=0 for i in range(0,len(rows),width+1)):
        raise ValueError("PNG row encoding")
    return width,height,b"".join(rows[i+1:i+width+1] for i in range(0,len(rows),width+1))

def review(output):
    if output.exists():
        raise ValueError("new output directory required")
    output.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as tmp:
        work=Path(tmp)
        first, second = work/"first", work/"second"
        receipt=render(first)
        repeated=render(second)
        if receipt!=repeated:
            raise ValueError("non-repeatable render receipt")
        for name in receipt["files"]:
            if (first/name).read_bytes()!=(second/name).read_bytes():
                raise ValueError("non-repeatable render bytes: "+name)
        previews={}
        icon=(first/"icon.png").read_bytes()
        (output/"icon.png").write_bytes(icon)
        previews["icon.png"]={"bytes":len(icon),"sha256":sha(icon),
            "runtime_file":"icon.png","runtime_sha256":sha(icon),"width":256,"height":256,
            "relationship":"identical file"}
        for pgm,name in (("boot-preview.pgm","boot.png"),("sleep-en.pgm","sleep.png")):
            raw=(first/pgm).read_bytes()
            pixels=validate_pgm(raw)
            preview=png_from_gray(pixels,W,H)
            if decode_gray_png(preview)!=(W,H,pixels):
                raise ValueError("review preview pixel mismatch")
            (output/name).write_bytes(preview)
            previews[name]={"bytes":len(preview),"sha256":sha(preview),"runtime_file":pgm,
                 "runtime_sha256":sha(raw),"pixel_sha256":sha(pixels),"width":W,"height":H,
                 "relationship":"lossless pixel-equivalent grayscale PNG"}
        # Preserve exact render receipts, not binary system/installer files.
        result={"schema":1,"status":"visual-review-only","source_commit":os.environ.get("GITHUB_SHA"),
            "run_id":os.environ.get("GITHUB_RUN_ID"),"render":receipt,"previews":previews,
            "same_worker_repeat_verified":True,
            "packages":subprocess.check_output(["dpkg-query","-W",*PACKAGES],text=True).splitlines(),
            "python":sys.version.split()[0],"zlib":zlib.ZLIB_RUNTIME_VERSION,
            "renderer_source_sha256":sha((Path(__file__).parent/"render_runtime.py").read_bytes()),
            "review_source_sha256":sha(Path(__file__).read_bytes()),
            "boot_runtime_bound":False,"approved_for_image_edit":False}
        (output/"receipt.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--log-previews",action="store_true",help="bounded review PNG bytes in ordinary CI log; no Actions artifacts")
    args=p.parse_args()
    result=review(args.output)
    print("BRANDING_REVIEW_RECEIPT "+json.dumps(result,sort_keys=True),flush=True)
    if args.log_previews:
        for name in sorted(result["previews"]):
            data=(args.output/name).read_bytes()
            if len(data)>128*1024:
                raise ValueError("preview exceeds bounded log limit")
            encoded=base64.b64encode(data).decode("ascii")
            chunks=[encoded[i:i+3000] for i in range(0,len(encoded),3000)]
            for index,value in enumerate(chunks):
                print(f"BRANDING_REVIEW_PNG {name} {index+1}/{len(chunks)} {value}",flush=True)

if __name__=="__main__":
    main()
