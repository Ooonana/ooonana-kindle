#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Actual production Pillow/font rendering with synthetic manifest metadata."""
import argparse
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[2]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
rs=load("render","installer/screens/render_screens.py")
names=load("names","tools/cloud/reference-names.py")
launcher=load("launcher","boot/build_launcher.py")
from PIL import Image, ImageDraw
p=argparse.ArgumentParser()
for n in ("cjk-font","latin-font","latin-title-font"):
    p.add_argument("--"+n,type=Path,required=True)
p.add_argument("--commit",required=True)
args=p.parse_args()
fonts=rs.Fonts(args.cjk_font,args.latin_font,args.latin_title_font)
draw=ImageDraw.Draw(Image.new("L",(1,1)))
frozen="0f38b4678ad21669dafe2efdd16a80b1dcb8a8ba"
failed="readom-system-phase4-0f38b4678ad2-control.img.zst"
assert names.payload_name(names.version(frozen,"control"))==failed
widths=[draw.textlength(failed,font=f) for f in (fonts.cjk[rs.BODY_ZH],fonts.latin[rs.BODY_EN])]
assert max(widths)>rs.REGION_W, ("original failure not reproduced in pinned fonts",widths)
print("ORIGINAL_FILENAME_OVERFLOW "+str(widths))
profile=ROOT/"boot/profiles/pw3-5.16.2.1.1.json"
data=json.loads(profile.read_text())
supported=(data["supported_zh"],data["supported_en"])
seen=set()
def rejects(fn):
    try: fn()
    except (SystemExit,ValueError): return
    raise AssertionError("invalid geometry or alias accepted")
with tempfile.TemporaryDirectory(prefix="screen-regression-") as d:
    root=Path(d)
    for commit in dict.fromkeys((frozen,args.commit)):
        for stage in ("control","alpha-001"):
            v=names.version(commit,stage);name=names.payload_name(v)
            assert name not in seen
            seen.add(name)
            checked=set()
            for code,_,_,paragraphs,_,_ in rs.screens(191,name,supported):
                for zh,en in paragraphs:
                    for text,font,cjk in ((zh,fonts.cjk[rs.BODY_ZH],True),(en,fonts.latin[rs.BODY_EN],False)):
                        if name not in text: continue
                        lines=rs.wrap(draw,text,font,rs.REGION_W,cjk,name)
                        assert ''.join(lines).replace(' ','')==text.replace(' ',''), (code,lines)
                        assert name in ''.join(lines), (code,lines)
                        assert all(draw.textlength(x,font=font)<=rs.REGION_W for x in lines)
                        checked.add((code,cjk))
            assert checked=={(code,cjk) for code in ("E201","E202","E203") for cjk in (True,False)}
            manifest={"schema":4,"version":v,"files":{"system":{"name":name,"bytes":190831781,"sha256":"a"*64}}}
            mf=root/(v+".json");mf.write_text(json.dumps(manifest))
            output=root/v
            rs.render(SimpleNamespace(manifest=mf,profile=profile,cjk_font=args.cjk_font,
                      latin_font=args.latin_font,latin_title_font=args.latin_title_font,output=output))
            receipt=json.loads((output/"build-result.json").read_text())
            blob=(output/"screens.bin").read_bytes()
            launcher.validate_screen_binding(receipt,mf.read_bytes(),blob)
            assert receipt["payload_name"]==name
            assert receipt["region"][3]+rs.REGION_Y<=rs.SCREEN_H
            assert receipt["region"][2]==rs.REGION_W
            for code in ("E201","E202","E203"):
                with Image.open(output/"preview"/(code+".png")) as im:
                    assert im.size==(rs.SCREEN_W,rs.SCREEN_H)
            alias=dict(receipt,payload_name=name.replace("phase4-","phaseX-",1))
            rejects(lambda:launcher.validate_screen_binding(alias,mf.read_bytes(),blob))
            changed=json.loads(mf.read_bytes());changed["files"]["system"]["name"]=name.replace("phase4-","phaseX-",1)
            rejects(lambda:launcher.validate_screen_binding(receipt,json.dumps(changed).encode(),blob))
            rejects(lambda:launcher.validate_screen_binding(receipt,mf.read_bytes()+b"\n",blob))
            rejects(lambda:launcher.validate_screen_binding(receipt,mf.read_bytes(),blob+b"x"))
            print("RENDER_FILENAME_PASS "+json.dumps({"name":name,"stage":stage,"region":receipt["region"],
                   "fonts":receipt["fonts"],"screens_sha256":receipt["screens_bin"]["sha256"],
                   "preview_sha256":{k:receipt["previews_sha256"][k] for k in ("E201","E202","E203")}},sort_keys=True))
    bad="readom-system-"+("x"*200)+".img.zst"
    rejects(lambda:rs.filename_parts(draw,bad,fonts.cjk[rs.BODY_ZH],rs.REGION_W))
    rejects(lambda:rs.text_block(fonts,"检查","Checking",[("甲","X"*200)]))
print("RENDER_FILENAME_REGRESSION_PASS cases="+str(len(seen))+" synthetic_manifest=true actual_font_render=true")
