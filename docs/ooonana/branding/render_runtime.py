#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Render reviewed SVGs using explicitly provisioned librsvg, ImageMagick and DejaVu fonts."""
import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
W, H = 1072, 1448
PGM = f"P5\n{W} {H}\n255\n".encode("ascii")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def validate_pgm(data):
    if not data.startswith(PGM) or len(data) != len(PGM) + W * H:
        raise ValueError("bad PW3 P5 dimensions/length")
    pixels = data[len(PGM):]
    if min(pixels) > 32 or max(pixels) != 255 or pixels.count(255) < W * H // 2:
        raise ValueError("bad contrast/white area")
    return pixels

def render(output):
    output.mkdir(parents=True, exist_ok=True)
    magick = shutil.which("magick") or shutil.which("convert")
    fc = shutil.which("fc-match")
    rsvg = shutil.which("rsvg-convert")
    if not magick or not fc or not rsvg:
        raise RuntimeError("install imagemagick fontconfig fonts-dejavu-core librsvg2-bin (CI provisions them)")
    font = Path(subprocess.check_output([fc, "-f", "%{file}", "DejaVu Sans"], text=True))
    bold = Path(subprocess.check_output([fc, "-f", "%{file}", "DejaVu Sans:style=Bold"], text=True))
    if font.name != "DejaVuSans.ttf" or bold.name != "DejaVuSans-Bold.ttf" or not font.is_file() or not bold.is_file():
        raise RuntimeError("font resolution failed")
    receipt = {"schema": 1, "renderer": subprocess.check_output([magick, "-version"], text=True).strip(),
               "svg_renderer": subprocess.check_output([rsvg, "--version"], text=True).strip(),
               "tools_sha256": {Path(x).name: sha(Path(x).read_bytes()) for x in (magick, fc, rsvg)},
               "fonts": {str(x.name): sha(x.read_bytes()) for x in (font, bold)}, "files": {},
               "approval": "candidate only; no runtime installation"}
    with tempfile.TemporaryDirectory() as tmp:
        for name in ("icon", "boot", "sleep"):
            source = HERE / "art" / (name + ".svg")
            data = source.read_bytes()
            root = ET.fromstring(data)
            for el in root.iter():
                if el.tag.split("}")[-1] not in ("svg", "title", "rect", "g", "path", "circle", "text"):
                    raise ValueError("unsupported SVG element")
                if any("href" in k or k.startswith("on") or "url(" in v for k,v in el.attrib.items()):
                    raise ValueError("external SVG reference")
            w,h = (256,256) if name == "icon" else (W,H)
            if (root.get("width"), root.get("height")) != (str(w),str(h)):
                raise ValueError("unexpected SVG dimensions")
            # Generic sans in the approved concept is concretized to DejaVu
            # Sans on this runner; the font hashes accompany every receipt.
            # The source is never changed and no font is redistributed.
            svg = Path(tmp) / (name + ".svg")
            svg.write_bytes(data.replace(b'font-family="sans-serif"', b'font-family="DejaVu Sans"'))
            raster = Path(tmp) / (name + ".png")
            subprocess.run([rsvg, "--format=png", "--background-color=white", "--output", str(raster), str(svg)],
                           check=True, timeout=30)
            cmd = [magick, "-background", "white", str(raster),
                   "-alpha", "remove", "-alpha", "off", "-colorspace", "Gray", "-depth", "8"]
            raw = subprocess.check_output(cmd + ["gray:-"], timeout=45)
            if len(raw) != w*h or min(raw)>32 or max(raw)!=255:
                raise ValueError("renderer returned unexpected raster")
            if name == "icon":
                filename = "icon.png"
                target = output / filename
                subprocess.run([magick, "-size", f"{w}x{h}", "-depth", "8", "gray:-",
                                "-strip", "-define", "png:color-type=0", str(target)],
                               input=raw, check=True, timeout=30)
                content = target.read_bytes()
                if content[:8] != b"\x89PNG\r\n\x1a\n" or struct.unpack(">II", content[16:24]) != (w,h):
                    raise ValueError("invalid PNG")
                decoded = subprocess.check_output([magick, str(target), "-depth", "8", "gray:-"], timeout=30)
                if decoded != raw:
                    raise ValueError("PNG roundtrip mismatch")
            else:
                filename = "sleep-en.pgm" if name == "sleep" else "boot-preview.pgm"
                content = PGM + raw
                pixels = validate_pgm(content)
                # Assert both illustration and title/copy were rasterized;
                # an SVG converter silently omitting text must not pass.
                for start, end in ((350, 760), (790, 900), (900, 990), (990, 1080)):
                    if sum(p < 128 for p in pixels[start*W:end*W]) < 50:
                        raise ValueError("missing artwork/text in expected band")
                if name == "sleep" and any(p != 255 for p in pixels[:W*100]):
                    raise ValueError("sleep status-line space not reserved")
                (output / filename).write_bytes(content)
            receipt["files"][filename] = {"sha256": sha(content), "bytes": len(content),
                                          "source_sha256": sha(data), "width": w, "height": h}
    (output / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True)+"\n")
    return receipt

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(render(args.output), sort_keys=True))

if __name__ == "__main__":
    main()
