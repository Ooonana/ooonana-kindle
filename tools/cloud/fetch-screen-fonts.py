#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Fetch only three source-pinned AOSP font blobs, no full tree or system image."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys

out=Path(sys.argv[1]);out.mkdir(exist_ok=False)
fonts=[("noto-fonts","82d8e4166512ebc404f146eb205a93fb03e4f47c","cjk","NotoSansCJK-Regular.ttc",32_000_000),
       ("roboto-fonts","a40bfa4b73e5e202b2613004b56893e1b2e7c5d4","","Roboto-Regular.ttf",2_000_000),
       ("roboto-fonts","a40bfa4b73e5e202b2613004b56893e1b2e7c5d4","","Roboto-Medium.ttf",2_000_000)]
def get(url,limit):
    return subprocess.check_output(["curl","--proto","=https","--tlsv1.2","-fsSL","--max-time","60",
                                     "--max-filesize",str(limit),url],timeout=65)
for repo,rev,directory,name,limit in fonts:
    root="https://android.googlesource.com/platform/external/"+repo+"/+/"+rev+"/"
    folder=root+(directory+"/" if directory else "")
    entries=json.loads(get(folder+"?format=JSON",1_000_000).split(b"\n",1)[1])["entries"]
    entry=next(e for e in entries if e["name"]==name and e["type"]=="blob")
    data=base64.b64decode(get(folder+name+"?format=TEXT",limit))
    actual=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
    if actual!=entry["id"]: raise SystemExit("font Git blob identity mismatch: "+name)
    (out/name).write_bytes(data)
    print("PINNED_AOSP_FONT "+json.dumps({"name":name,"revision":rev,"blob":actual,
          "bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()},sort_keys=True))
