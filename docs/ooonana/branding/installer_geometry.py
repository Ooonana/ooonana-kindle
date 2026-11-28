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
import inspect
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

def wrapped_filename(text, lines, name):
    """Recover original text exactly, allowing only existing spaces at line breaks.
    Breaks inside the filename must follow an existing '-' or '.'; no spaces
    may be inserted inside the name. Return the actual break offsets.
    """
    at=0
    breaks=[]
    spans=[(m.start(),m.end()) for m in re.finditer(re.escape(name),text)]
    for i,line in enumerate(lines):
        if not line or line!=line.strip(" "):
            raise ValueError("empty or padded wrapped line")
        while at<len(text) and text[at]==" ":
            at+=1
        if not text.startswith(line,at):
            raise ValueError("wrapped line changes original text")
        at+=len(line)
        if i+1<len(lines):
            for start,end in spans:
                if start<at<end:
                    if text[at-1] not in ".-":
                        raise ValueError("filename break outside existing separator")
                    breaks.append(at-start)
    if text[at:].strip(" "):
        raise ValueError("wrapped text is incomplete")
    return breaks

def call_wrap(rs, draw, text, font, width, cjk, name):
    if "payload_name" in inspect.signature(rs.wrap).parameters:
        return rs.wrap(draw,text,font,width,cjk,name)
    return rs.wrap(draw,text,font,width,cjk)

def call_text(rs, fonts, zh, en, paras, name):
    if "payload_name" in inspect.signature(rs.text_block).parameters:
        return rs.text_block(fonts,zh,en,paras,name)
    return rs.text_block(fonts,zh,en,paras)

def decode_boot_header(path):
    header=path.read_text()
    def number(key):
        match=re.search(r"^#define "+key+r" (\d+)u?$",header,re.M)
        if not match:
            raise ValueError("missing header constant: "+key)
        return int(match[1])
    w,h=number("PW3_START_W"),number("PW3_START_H")
    if (w,h,number("PW3_START_PANEL_W"),number("PW3_START_PANEL_H"),
            number("PW3_START_TOP"),number("PW3_START_PIXELS"))!=(944,1193,1072,1448,176,w*h):
        raise ValueError("original BOOT header geometry mismatch")
    data=header.split("pw3_start_runs[] = {",1)[1].split("};",1)[0]
    values=[int(x) for x in re.findall(r"\d+",data)]
    if len(values)%2:
        raise ValueError("odd BOOT RLE length")
    decoded=bytearray()
    for grey,count in zip(values[::2],values[1::2]):
        if grey not in range(0,256,17) or not 1<=count<=255 or len(decoded)+count>w*h:
            raise ValueError("invalid BOOT RLE pair")
        decoded.extend(bytes((grey,))*count)
    if len(decoded)!=w*h:
        raise ValueError("incomplete BOOT RLE")
    return (w,h),bytes(decoded)

def audit(rs, manifest, profile, fonts, generated=None, *, manifest_bytes=None,
          original_renderer=None, original_header=None, candidate_header=None):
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
        # Measure the intact name for diagnosis; the corrected renderer may
        # split it only at existing separators when it exceeds the region.
        widths[lang]["intact_fits"]=advance<=rs.REGION_W and bbox[0]>=0 and bbox[2]<=rs.REGION_W
    glyph,chars,xs,ws=rs.glyphs(fonts)
    if len(chars)!=len(xs) or len(chars)!=len(ws) or any(w<=0 for w in ws) or sum(ws)!=glyph.width:
        raise ValueError("numeric glyph geometry")
    if xs!=[sum(ws[:i]) for i in range(len(ws))]:
        raise ValueError("numeric glyph offsets")
    texts=[]
    metrics={}
    filename_breaks={}
    for key,zh,en,paras,progress,number in defs:
        # The existing renderer orders these rows Chinese-first. Preserve all
        # content and check actual ink bounds, not just nominal advance width.
        rows=[(zh,fonts.cjk[rs.TITLE_ZH],rs.TITLE_ZH,0),
              (en,fonts.latin_title,rs.TITLE_EN,rs.GAP_LANG)]
        for a,b in paras:
            for text,font,size,cjk,gap in ((a,fonts.cjk[rs.BODY_ZH],rs.BODY_ZH,True,rs.GAP_PARA),
                                           (b,fonts.latin[rs.BODY_EN],rs.BODY_EN,False,rs.GAP_LANG)):
                lines=call_wrap(rs,draw,text,font,rs.REGION_W,cjk,name)
                breaks=wrapped_filename(text,lines,name)
                if name in text:
                    lang="zh" if cjk else "en"
                    if breaks and widths[lang]["intact_fits"]:
                        raise ValueError(key+": fitting filename unnecessarily split")
                    if not breaks and sum(line.count(name) for line in lines)!=text.count(name):
                        raise ValueError(key+": filename missing or altered")
                    filename_breaks[key+"/"+lang]=breaks
                for i,line in enumerate(lines):
                    rows.append((line,font,size,gap if i==0 else 0))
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
        img=call_text(rs,fonts,zh,en,paras,name)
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
            "filename_separator_breaks":filename_breaks,
            "region":[rs.REGION_X,rs.REGION_Y,rs.REGION_W,region_h],
            "remaining_vertical_px":rs.SCREEN_H-rs.REGION_Y-region_h,"screens":metrics,
            "generated_bytes_verified":False}
    if set(filename_breaks)!={k+"/"+lang for k in FILENAME_SCREENS for lang in ("zh","en")}:
        raise ValueError("wrapped filename coverage incomplete")
    if original_renderer is not None:
        if original_header is None or candidate_header is None:
            raise ValueError("both BOOT headers required for baseline comparison")
        if original_header.read_bytes()!=candidate_header.read_bytes():
            raise ValueError("committed BOOT header changed")
        orig_defs=original_renderer.screens(payload_mb,name,supported)
        if orig_defs!=defs:
            raise ValueError("original recovery copy, screen flags or order changed")
        idx=next(i for i,x in enumerate(defs) if x[0]=="BOOT")
        _,zh,en,paras,_,_=defs[idx]
        original=original_renderer.text_block(fonts,zh,en,paras)
        actual=texts[idx]
        if original.size!=actual.size or original.tobytes()!=actual.tobytes():
            raise ValueError("BOOT bitmap changed relative to original renderer")
        quantised=bytes((v+8)//17*17 for v in actual.tobytes())
        geometry,committed=decode_boot_header(original_header)
        if geometry!=actual.size:
            raise ValueError("BOOT region differs from committed header")
        report["boot"]={"original_candidate_pixels_equal":True,
                        "committed_header_unchanged":True,"geometry":list(geometry),
                        "bitmap_sha256":sha(actual.tobytes()),
                        "quantised_sha256":sha(quantised),
                        "committed_header_sha256":sha(original_header.read_bytes()),
                        "committed_decoded_sha256":sha(committed),
                        "matches_committed_quantised_pixels":quantised==committed}
    if generated is not None:
        receipt=json.loads((generated/"build-result.json").read_text())
        if (manifest_bytes is None or receipt.get("manifest_sha256")!=sha(manifest_bytes)
                or receipt.get("schema")!=2 or receipt["payload_name"]!=name or receipt["payload_mb"]!=payload_mb or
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
        # Compare the generated previews against the exact existing renderer's
        # composition for every screen, including progress and numeric labels.
        samples={"DOWNLOAD":(370,None),"VERIFY":(820,None),"SYSTEM":(450,None),
                 "DATA":(90,None),"E401":(None,"812 MB")}
        for (key, _, _, _, progress, number),text in zip(defs,texts):
            p,n=samples.get(key,(None,None))
            expected=rs.compose(text,p if progress else None,
                n if number else ("%d%%"%(p//10) if progress else None),
                glyph,chars,xs,ws,region_h)
            png=generated/"preview"/(key+".png")
            if sha(png.read_bytes())!=receipt["previews_sha256"][key]:
                raise ValueError("preview digest mismatch: "+key)
            with Image.open(png) as image:
                if image.size!=(rs.SCREEN_W,rs.SCREEN_H):
                    raise ValueError("preview geometry mismatch: "+key)
                if image.convert("L").tobytes()!=expected.tobytes():
                    raise ValueError("preview pixels differ from audited composition: "+key)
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
    p.add_argument("--original-renderer",type=Path)
    p.add_argument("--original-header",type=Path)
    p.add_argument("--candidate-header",type=Path)
    a=p.parse_args()
    manifest_bytes=a.manifest.read_bytes()
    manifest=json.loads(manifest_bytes)
    profile=json.loads(a.profile.read_text())
    rs=load_renderer(a.renderer)
    fonts=rs.Fonts(a.cjk_font,a.latin_font,a.latin_title_font)
    report=audit(rs,manifest,profile,fonts,a.generated,manifest_bytes=manifest_bytes,
                 original_renderer=load_renderer(a.original_renderer) if a.original_renderer else None,
                 original_header=a.original_header,candidate_header=a.candidate_header)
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
