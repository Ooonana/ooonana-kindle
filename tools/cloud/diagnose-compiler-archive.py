#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Read-only diagnosis of an already obtained historical GCC tar archive.
Tree equality alone does NOT authorize extraction or execution. No download.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import tarfile

ROOT=Path(__file__).resolve().parents[2]
REV="0390252b6bcc6217966ade31d07f8b12f6f78f89"
TREE="16d405c10f4c62b6b7d368640e89d6740ea7fcc2"

def need(ok,msg):
    if not ok: raise ValueError(msg)

def object_sha(kind,data):
    return hashlib.sha1(kind.encode()+b" "+str(len(data)).encode()+b"\0"+data).hexdigest()

def parts(name):
    p=PurePosixPath(name)
    need(not p.is_absolute() and p.parts and ".." not in p.parts and
         name==p.as_posix() and "\0" not in name and "\\" not in name,"unsafe/noncanonical path")
    return p.parts

def tree_hash(entries):
    root={}
    for row in entries:
        path=parts(row["path"])
        node=root
        for part in path[:-1]:
            node=node.setdefault(part,{})
            need(isinstance(node,dict),"path collision")
        need(path[-1] not in node,"duplicate path")
        need(row["mode"] in ("100644","100755","120000"),"unsupported Git mode")
        need(len(bytes.fromhex(row["sha"]))==20,"invalid blob hash")
        node[path[-1]]=(row["mode"],row["sha"])
    def walk(node):
        body=b""
        for name,v in sorted(node.items(),key=lambda p:p[0].encode()+(b"/" if isinstance(p[1],dict) else b"")):
            mode,sha=("40000",walk(v)) if isinstance(v,dict) else v
            body+=mode.encode()+b" "+name.encode()+b"\0"+bytes.fromhex(sha)
        return object_sha("tree",body)
    return walk(root)

def inspect(archive,expected):
    entries={x["path"]:x for x in expected}
    seen=set()
    total=0
    with tarfile.open(archive,"r|*") as tar:
        for member in tar:
            name=member.name
            parts(name)
            if member.isdir():
                need(any(p.startswith(name+"/") for p in entries),"unexpected directory")
                continue
            need(name in entries and name not in seen,"unexpected/duplicate member: "+name)
            row=entries[name];seen.add(name)
            if member.issym():
                mode="120000";data=member.linkname.encode()
                need(not PurePosixPath(member.linkname).is_absolute(),"absolute symlink")
                depth=len(parts(name))-1
                for part in PurePosixPath(member.linkname).parts:
                    depth+=-1 if part==".." else 1 if part!="." else 0
                    need(depth>=0,"escaping symlink")
            elif member.isfile():
                mode="100755" if member.mode&0o111 else "100644"
                need(member.size==row["bytes"],"member size mismatch")
                data=tar.extractfile(member).read(row["bytes"]+1)
            else: raise ValueError("unsupported tar member type")
            need(mode==row["mode"] and len(data)==row["bytes"] and object_sha("blob",data)==row["sha"],"blob mismatch: "+name)
            total+=len(data)
    need(seen==set(entries),"missing tree members")
    return total

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive",type=Path)
    a=p.parse_args()
    inv=json.loads((ROOT/"tools/cloud/compiler-tree-inventory.json").read_text())
    lock=json.loads((ROOT/"source-lock.json").read_text())["cross_compiler"]
    need(inv["revision"]==lock["revision"]==REV and inv["tree"]==TREE and tree_hash(inv["blobs"])==TREE,"inventory root mismatch")
    need(a.archive.is_file() and not a.archive.is_symlink() and 0<a.archive.stat().st_size<=200_000_000,"archive size/path")
    with a.archive.open("rb") as f: actual=hashlib.file_digest(f,"sha256").hexdigest()
    total=inspect(a.archive,inv["blobs"])
    with a.archive.open("rb") as f: need(hashlib.file_digest(f,"sha256").hexdigest()==actual,"archive changed")
    exact=actual==lock["archive_sha256"]
    print("COMPILER_ARCHIVE_DIAGNOSIS "+json.dumps({"revision":REV,"tree":TREE,"tree_content_verified":True,
          "blobs":len(inv["blobs"]),"uncompressed_blob_bytes":total,"archive_sha256":actual,
          "expected_archive_sha256":lock["archive_sha256"],"archive_pin_match":exact,"execute_allowed":False},sort_keys=True))
    if not exact: raise SystemExit("Tree matches but compressed archive pin does not; do not compile.")

if __name__=="__main__": main()
