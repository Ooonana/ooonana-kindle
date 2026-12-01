# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Sleep-only prospective renderer. Source implementation; no current caller.

Requires a separately authenticated immutable hosted tool/loader/library/font
environment and committed approval before execution. The supplied closure is
verified byte-for-byte, but enumeration completeness and exclusive namespace
must be established by the future approved driver, not by this module.
"""
import os
from pathlib import Path
import resource
import subprocess
import tempfile
import time
import struct

import alpha002_boundary as boundary
import alpha002_runtime as runtime
import alpha002_artwork as art
import alpha002_inputs as safe
import alpha002_preflight as pre
import alpha002_compose as composition
import candidate_intake as intake


def verify_closure(environment, closure):
    safe.need(safe.canonical(closure) == environment["closure_sha256"] and
              set(closure) == {"schema", "files", "roles"} and
              type(closure["schema"]) is int and closure["schema"] == 1,
              "render closure approval")
    files = closure["files"]
    roles = closure["roles"]
    safe.need(isinstance(files, dict) and 0 < len(files) <= 4096 and
              set(roles) == {"convert", "fc-match", "rsvg-convert", "DejaVuSans.ttf",
                             "DejaVuSans-Bold.ttf", "fontconfig"}, "render roles")
    safe.need(len(set(roles.values())) == len(roles) and set(roles.values()) <= set(files),
              "render role identities")
    total = 0
    for path, record in sorted(files.items()):
        safe.need(set(record) == {"bytes", "sha256"} and type(record["bytes"]) is int and
                  0 < record["bytes"] <= 128 << 20 and safe.hex256(record["sha256"]),
                  "closure record")
        total += record["bytes"]
        safe.need(total <= 512 << 20 and
                  safe.file_digest(Path(path), record["bytes"]) == record, "closure bytes")
    for role, digest in {**environment["tools"], **environment["fonts"]}.items():
        safe.need(files[roles[role]]["sha256"] == digest, "reviewed tool/font pin")
    adapter = safe.read(Path(__file__).absolute(), 1 << 20, environment["adapter_sha256"])
    safe.need(adapter == pre.git("show", "HEAD:tools/rom/alpha002_render.py"), "render adapter identity")
    return {name: Path(path) for name, path in roles.items()}


def run_to(argv, target, limit, cwd, env, timeout):
    # File-backed bounded child output (no unbounded stdout/stderr capture).
    def limits():
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
    with safe.exclusive_file(target) as out:
        subprocess.run([str(x) for x in argv], check=True, cwd=cwd, env=env,
                       stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL,
                       timeout=timeout, preexec_fn=limits)
    return safe.read(target, limit)


def render_twice(plan, environment, closure, checkout, stage, scratch, artwork_evidence=None):
    state = runtime.admit(stage,checkout,safe.canonical(plan),safe.canonical(environment))
    safe.private_directory(scratch)
    safe.need(stage in ("preview", "control", "alpha-002") and
              pre.git("rev-parse", "HEAD").decode().strip() == checkout, "render checkout")
    admission = composition.render_admission(plan, environment)
    if stage == "preview":
        safe.need(artwork_evidence is None, "preview is not image edit authority")
        approved = None
    else:
        approved = composition.output_admission(plan, environment, checkout, artwork_evidence)
    deadline = time.monotonic() + 120
    tools = verify_closure(environment, closure)
    source = art.source_bytes()
    normalized = art.normalize(source)
    results = []
    face_reports=[]
    def run(argv, target, limit, cwd, env, timeout):
        remaining = deadline-time.monotonic()
        safe.need(remaining > 0, "render deadline")
        return run_to(argv,target,limit,cwd,env,min(timeout,remaining))
    with tempfile.TemporaryDirectory(dir=scratch, prefix="owner-sleep-render-") as name:
        work = Path(name)
        for i in range(2):
            # Distinct scratch and cache per render; exact same normalized bytes.
            lane = work / str(i)
            lane.mkdir(mode=0o700)
            env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC",
                   "HOME": str(lane), "XDG_CACHE_HOME": str(lane / "cache"),
                   "FONTCONFIG_FILE": str(tools["fontconfig"])}
            # Exactly two immutable font files; no host search dirs/includes.
            fonts=tools["DejaVuSans.ttf"].parent
            safe.need(tools["DejaVuSans-Bold.ttf"].parent==fonts,"exclusive font directory")
            safe.tree_bytes(fonts,{n:safe.read(tools[n],16<<20,environment["fonts"][n])
                                   for n in ("DejaVuSans.ttf","DejaVuSans-Bold.ttf")})
            template=b"<fontconfig><dir>@FONT_DIR@</dir><cachedir>@CACHE_DIR@</cachedir></fontconfig>"
            safe.need(safe.read(tools["fontconfig"],4096)==template,"approved isolated fontconfig template")
            config=template.replace(b"@FONT_DIR@",str(fonts).encode()).replace(b"@CACHE_DIR@",str(lane/"cache").encode())
            # Approved canonical per-lane config is the only config used.
            cfg=lane/"fonts.conf"
            with safe.exclusive_file(cfg) as f:
                f.write(config)
            env["FONTCONFIG_FILE"]=str(cfg)
            env["FONTCONFIG_PATH"]=str(lane)
            # No current actual Pango/librsvg glyph-face observer: deny before
            # any tool invocation until that separately reviewed provider exists.
            observer=runtime.require_face_resolution(state,environment,lane)
            safe.need(str(observer) in closure["files"] and
                      closure["files"][str(observer)]["sha256"]==state["observer_sha256"],
                      "actual observer in reviewed render closure")
            for j, (family, role) in enumerate((("DejaVu Sans", "DejaVuSans.ttf"),
                                                ("DejaVu Sans:style=Bold", "DejaVuSans-Bold.ttf"))):
                found = run([tools["fc-match"], "-f", "%{file}\n%{family}\n%{style}\n%{charset}\n", family],
                            lane / ("font" + str(j)), 65536, lane, env, 15)
                runtime.font_report(found,tools[role],j==1,("Ooonana Kindle","Sleeping","Press the power button to wake"))
            svg = lane / "sleep.svg"
            with safe.exclusive_file(svg) as f:
                f.write(art.normalize(source))
            safe.need(safe.read(svg,16384) == normalized, "normalized bytes changed")
            raster = lane / "raster.png"
            raster_env=dict(env,LD_PRELOAD=str(observer),ALPHA002_FACE_REPORT=str(lane/"face-report.tsv"))
            png = run([tools["rsvg-convert"], "--format=png", "--background-color=white", svg],
                      raster, 8 << 20, lane, raster_env, 30)
            boundary.opaque_raster(png,art.W,art.H)
            safe.need(safe.read(raster,8<<20)==png,"same opaque intermediate bytes")
            face_reports.append(runtime.observe_faces(state,lane,{n:str(tools[n]) for n in environment["fonts"]}))
            raw = run([tools["convert"], "-background", "white", raster, "-alpha", "off", "-colorspace", "Gray", "-depth", "8", "gray:-"],
                       lane / "pixels", art.W*art.H, lane, env, 45)
            pgm = intake.PGM + raw
            art.pixels(pgm)
            preview = art.preview_png(raw)
            ids = art.output_ids(pgm, preview, normalized)
            results.append((pgm,preview,normalized,ids))
            # Accounting of our regular scratch files; future outer driver must
            # enforce hard cumulative process, disk and network bounds.
            total = 0
            for p in work.rglob("*"):
                safe.need(not p.is_symlink() and (p.is_dir() or p.is_file()), "render scratch type")
                if p.is_file():
                    total += p.stat().st_size
            safe.need(total <= 64<<20 and time.monotonic() <= deadline, "render scratch/deadline")
        safe.need(results[0] == results[1] and boundary.same(face_reports[0],face_reports[1]),
                  "nonrepeatable owner artwork/observed glyphs")
        verify_closure(environment,closure)
        composition.render_admission(plan,environment)
        pgm,preview,normalized,ids = results[0]
        receipt = {"schema":2,"kind":"alpha002-owner-sleep-render","checkout":checkout,
                   "stage":stage,"source_commit":environment["source_commit"],
                   "source_sha256":art.SOURCE_SHA,"composition_sha256":admission["composition_sha256"],
                   "environment_sha256":admission["environment_sha256"],"bytes":len(pgm),
                   "preview_bytes":len(preview),"repeat_sha256":results[1][3]["asset_sha256"],
                   "repeat_preview_sha256":results[1][3]["preview_sha256"],
                   "repeat_normalized_svg_sha256":results[1][3]["normalized_svg_sha256"],**ids}
        art.receipt_shape(receipt,checkout,stage,environment["source_commit"],
                          admission["composition_sha256"],admission["environment_sha256"],approved)
        safe.need(time.monotonic() <= deadline, "render deadline")
        for filename,content in (("sleep-en.pgm",pgm),("sleep-preview.png",preview),
                                 ("sleep-normalized.svg",normalized)):
            with safe.exclusive_file(scratch/filename) as out:
                out.write(content)
                out.flush()
                os.fsync(out.fileno())
    target = scratch / "sleep-en.pgm"
    if stage != "preview":
        composition.rendered_asset(target,plan,environment,receipt,checkout,stage,artwork_evidence)
    else:
        # The first actual render provides bytes for review, never edit authority.
        safe.need(art.output_ids(safe.read(target,art.PGM_BYTES),
                  safe.read(scratch/"sleep-preview.png",art.PNG_LIMIT),
                  safe.read(scratch/"sleep-normalized.svg",16384)) == ids,"preview output recheck")
    # Return actual observed glyph telemetry separately from the historical
    # schema2 byte receipt; the root supervisor binds both passes.
    with safe.exclusive_file(scratch/"renderer-observation.json") as out:
        out.write(boundary.canonical_bytes({"passes":face_reports,"checkout":checkout,"stage":stage}))
    return target,receipt
