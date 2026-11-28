#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read-only/scratch screen geometry verifier for Team2's actual payload manifests.

No downloads, image extraction, build dispatch, filename changes or release approval.
Import the renderer from the candidate checkout being reviewed, never from a
different frozen version. Fonts must be supplied from Team2's verified reference.
"""
import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FILENAME_SCREENS = {"E201", "E202", "E302"}
FAILED_CONTROL = "readom-system-phase4-0f38b4678ad2-control.img.zst"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def candidate_versions(checkout, edit_bytes):
    """Advisory alternative only; Team2 owns the final naming policy."""
    if not re.fullmatch(r"[0-9a-f]{40}",checkout):
        raise ValueError("exact checkout SHA required")
    digest=sha(edit_bytes)
    return {stage:"phase4-"+marker+sha((stage+"\0"+checkout+"\0"+part).encode())[:12]
            for stage,marker,part in (("control","c",""),("alpha-001","a",digest))}

def exact_name(manifest):
    version=manifest["version"]
    if not re.fullmatch(r"phase4-[a-z0-9-]{1,32}",version):
        raise ValueError("invalid candidate version")
    name=manifest["files"]["system"]["name"]
    if name!="readom-system-"+version+".img.zst":
        raise ValueError("payload filename alias or mismatch")
    if type(manifest["files"]["system"]["bytes"]) is not int or manifest["files"]["system"]["bytes"]<=0:
        raise ValueError("invalid payload bytes")
    return name

def filename_occurrences(defs, name):
    """Exact filename must occur once in each language of all recovery screens."""
    hits={}
    for key,zh,en,paras,progress,number in defs:
        counts=[sum(text.count(name) for text in [zh]+[x[0] for x in paras]),
                sum(text.count(name) for text in [en]+[x[1] for x in paras])]
        if any(counts):
            if key in hits or counts!=[1,1]:
                raise ValueError("filename missing/duplicated: "+key)
            hits[key]=counts
    if set(hits)!=FILENAME_SCREENS:
        raise ValueError("unexpected recovery filename coverage")
    return hits

def load_renderer(path):
    spec=importlib.util.spec_from_file_location("candidate_render_screens",path)
    rs=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rs)
    return rs

def audit(rs, manifest, profile, fonts, generated=None):
    from PIL import Image, ImageDraw, ImageChops
    name=exact_name(manifest)
    supported=(profile["supported_zh"],profile["supported_en"])
    payload_mb=round(manifest["files"]["system"]["bytes"]/1e6)
    defs=rs.screens(payload_mb,name,supported)
    hits=filename_occurrences(defs,name)
    draw=ImageDraw.Draw(Image.new("L",(1,1)))
    widths={}
    for lang,font in (("zh",fonts.cjk[rs.BODY_ZH]),("en",fonts.latin[rs.BODY_EN])):
        advance=draw.textlength(name,font=font)
        bbox=draw.textbbox((0,0),name,font=font)
        widths[lang]={"advance_px":advance,"ink_bbox":list(bbox)}
        if advance>rs.REGION_W or bbox[0]<0 or bbox[2]>rs.REGION_W:
            raise ValueError("filename does not fit intact in "+lang+": "+name)
    glyph,chars,xs,ws=rs.glyphs(fonts)
    texts=[]
    metrics={}
    for key,zh,en,paras,progress,number in defs:
        # The existing renderer orders these rows Chinese-first. Preserve all
        # content and check actual ink bounds, not just nominal advance width.
        rows=[(zh,fonts.cjk[rs.TITLE_ZH],rs.TITLE_ZH,0),
              (en,fonts.latin_title,rs.TITLE_EN,rs.GAP_LANG)]
        for a,b in paras:
            for i,line in enumerate(rs.wrap(draw,a,fonts.cjk[rs.BODY_ZH],rs.REGION_W,True)):
                rows.append((line,fonts.cjk[rs.BODY_ZH],rs.BODY_ZH,rs.GAP_PARA if i==0 else 0))
            for i,line in enumerate(rs.wrap(draw,b,fonts.latin[rs.BODY_EN],rs.REGION_W,False)):
                rows.append((line,fonts.latin[rs.BODY_EN],rs.BODY_EN,rs.GAP_LANG if i==0 else 0))
        # A separate future English-first renderer needs an explicit matching
        # audit; comparing rendered bytes below prevents accidental acceptance.
        height=sum(round(size*rs.LINE)+gap for _,_,size,gap in rows)
        expected=Image.new("L",(rs.REGION_W,height),255)
        canvas=ImageDraw.Draw(expected)
        y=0
        max_advance=0
        for line,font,size,gap in rows:
            y+=gap
            ascent,descent=font.getmetrics()
            top=y+(round(size*rs.LINE)-(ascent+descent))//2
            bbox=canvas.textbbox((0,top),line,font=font)
            advance=canvas.textlength(line,font=font)
            if advance>rs.REGION_W or bbox[0]<0 or bbox[2]>rs.REGION_W or bbox[1]<0 or bbox[3]>height:
                raise ValueError(f"{key}: line geometry overflow {bbox}: {line}")
            canvas.text((0,top),line,font=font,fill=0)
            max_advance=max(max_advance,advance)
            y+=round(size*rs.LINE)
        img=rs.text_block(fonts,zh,en,paras)
        if img.size!=expected.size or img.tobytes()!=expected.tobytes():
            raise ValueError(key+": audited and rendered pixels differ")
        extra=(rs.BAR_GAP+rs.BAR_H+rs.NUMBER_GAP+glyph.height if progress else
               rs.NUMBER_GAP+glyph.height if number else 0)
        total=img.height+extra
        if rs.REGION_Y+total>rs.SCREEN_H:
            raise ValueError(key+": screen height overflow")
        metrics[key]={"text_height":img.height,"total_height":total,"max_line_advance":max_advance,
                      "text_sha256":sha(img.tobytes()),"progress":progress,"number":number}
        texts.append(img)
    region_h=max(x["total_height"] for x in metrics.values())
    report={"status":"geometry-only-not-release-approval","payload_name":name,
            "payload_mb":payload_mb,"filename_widths":widths,"filename_occurrences":hits,
            "region":[rs.REGION_X,rs.REGION_Y,rs.REGION_W,region_h],
            "remaining_vertical_px":rs.SCREEN_H-rs.REGION_Y-region_h,"screens":metrics,
            "generated_bytes_verified":False}
    if generated is not None:
        receipt=json.loads((generated/"build-result.json").read_text())
        if (receipt["payload_name"]!=name or receipt["payload_mb"]!=payload_mb or
                receipt["supported"]!=list(supported) or receipt["region"]!=report["region"] or
                receipt["screens"]!=[x[0] for x in defs]):
            raise ValueError("generated receipt identity or geometry mismatch")
        blob=(generated/"screens.bin").read_bytes()
        if receipt["screens_bin"]!={"bytes":len(blob),"sha256":sha(blob)}:
            raise ValueError("screens.bin mismatch")
        for header in ("screens.h","screens-data.h"):
            if sha((generated/header).read_bytes())!=receipt["headers_sha256"][header]:
                raise ValueError("generated header mismatch")
        hdr=(generated/"screens-data.h").read_text()
        # Parse the exact generated index table; do not accept extra frames,
        # gaps, overlap, missing glyph bitmap, or a differently packed screen.
        block=hdr.split("pw3_screen_text[PW3_SCREEN_COUNT] = {",1)[1].split("};",1)[0]
        records=re.findall(r"\{(\d+)u, (\d+)u, (\d+), (\d+)\}",block)
        gm=re.search(r"pw3_screen_glyphs = \{(\d+)u, (\d+)u, (\d+), (\d+)\};",hdr)
        if len(records)!=len(texts) or gm is None:
            raise ValueError("generated bitmap index mismatch")
        offset=0
        for rec,img in zip(records+[gm.groups()],texts+[glyph]):
            start,length,w,h=map(int,rec)
            if start!=offset or length<=0 or start+length>len(blob) or (w,h)!=img.size:
                raise ValueError("bitmap frame geometry/offset mismatch")
            frame=subprocess.check_output(["zstd","-q","-d","-c"],input=blob[start:start+length],timeout=20)
            if frame!=img.tobytes():
                raise ValueError("generated bitmap differs from audited pixels")
            offset+=length
        if offset!=len(blob):
            raise ValueError("unindexed screens bytes")
        for key, *_ in defs:
            png=generated/"preview"/(key+".png")
            if sha(png.read_bytes())!=receipt["previews_sha256"][key]:
                raise ValueError("preview digest mismatch: "+key)
            with Image.open(png) as image:
                if image.size!=(rs.SCREEN_W,rs.SCREEN_H):
                    raise ValueError("preview geometry mismatch: "+key)
                outside=image.convert("L")
                outside.paste(255,(rs.REGION_X,rs.REGION_Y,rs.REGION_X+rs.REGION_W,rs.REGION_Y+region_h))
                if ImageChops.difference(outside,Image.new("L",outside.size,255)).getbbox():
                    raise ValueError("preview ink outside region: "+key)
        report["generated_bytes_verified"]=True
        report["screens_bin_sha256"]=sha(blob)
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("manifest","profile","cjk-font","latin-font","latin-title-font"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--renderer",type=Path,default=ROOT/"installer/screens/render_screens.py")
    p.add_argument("--generated",type=Path,help="actual renderer output directory")
    a=p.parse_args()
    manifest=json.loads(a.manifest.read_text())
    profile=json.loads(a.profile.read_text())
    rs=load_renderer(a.renderer)
    fonts=rs.Fonts(a.cjk_font,a.latin_font,a.latin_title_font)
    report=audit(rs,manifest,profile,fonts,a.generated)
    report["font_sha256"]={x.name:sha(x.read_bytes()) for x in (a.cjk_font,a.latin_font,a.latin_title_font)}
    report["renderer_sha256"]=sha(a.renderer.read_bytes())
    report["manifest_sha256"]=sha(a.manifest.read_bytes())
    report["pillow"]=rs.Image.__version__
    if a.generated:
        receipt=json.loads((a.generated/"build-result.json").read_text())
        if sorted(receipt["fonts"].values())!=sorted(report["font_sha256"].values()) or receipt["pillow"]!=report["pillow"]:
            raise ValueError("generated receipt font/Pillow mismatch")
    print("INSTALLER_GEOMETRY_EVIDENCE "+json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
