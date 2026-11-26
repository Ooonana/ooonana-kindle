#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Read-only ext4 inventory, isolated hosted runner only; no execution from image."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

def run(*args):
    return subprocess.run(args,check=True,capture_output=True,text=True).stdout.strip()

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def snapshot(image, expected):
    if os.geteuid()!=0 or os.environ.get("GITHUB_ACTIONS")!="true":
        raise ValueError("only isolated GitHub runner root snapshot")
    if image.is_symlink() or not image.is_file() or not re.fullmatch("[0-9a-f]{64}",expected) or sha(image)!=expected:
        raise ValueError("image identity")
    entries={}
    with tempfile.TemporaryDirectory(prefix="rom-ro-") as d:
        root=Path(d);loop=None;mounted=False
        try:
            loop=run("losetup","--find","--show","--read-only",str(image))
            if not re.fullmatch("/dev/loop[0-9]+",loop):raise ValueError("loop device")
            run("mount","-t","ext4","-o","ro,noload,nosuid,nodev,noexec",loop,str(root));mounted=True
            opts=set(run("findmnt","--noheadings","--output","OPTIONS","--mountpoint",str(root)).split(","))
            if not {"ro","nosuid","nodev","noexec","norecovery"}<=opts:raise ValueError("mount protection")
            def item(path):
                st=path.lstat()
                attrs={key:os.getxattr(path,key,follow_symlinks=False).hex() for key in sorted(os.listxattr(path,follow_symlinks=False))}
                name="/"+str(path.relative_to(root)) if path!=root else "/"
                rec={"inode":st.st_ino,"mode":st.st_mode,"uid":st.st_uid,"gid":st.st_gid,
                     "links":st.st_nlink,"bytes":st.st_size,"blocks":st.st_blocks,"mtime":st.st_mtime_ns,
                     "ctime":st.st_ctime_ns,"atime":st.st_atime_ns,"xattrs":attrs}
                if stat.S_ISREG(st.st_mode):rec["sha256"]=sha(path)
                elif stat.S_ISLNK(st.st_mode):rec["link"]=os.readlink(path)
                elif not stat.S_ISDIR(st.st_mode):rec["rdev"]=st.st_rdev
                entries[name]=rec
            item(root)
            def error(e):raise e
            for directory,dirs,files in os.walk(root,followlinks=False,onerror=error):
                for name in sorted(dirs+files):item(Path(directory)/name)
        finally:
            try:
                if mounted:run("umount",str(root))
            finally:
                if loop:run("losetup","--detach",loop)
    if sha(image)!=expected:raise ValueError("image changed during snapshot")
    return entries

if __name__=="__main__":
    if len(sys.argv)!=3:raise SystemExit("image_snapshot.py IMAGE SHA256")
    print(json.dumps(snapshot(Path(sys.argv[1]),sys.argv[2]),sort_keys=True))
