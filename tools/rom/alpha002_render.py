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
        safe.need(files[roles[role]]["sha256"] == digest, "historical tool/font pin")
    adapter = safe.read(Path(__file__).absolute(), 1 << 20, environment["adapter_sha256"])
    safe.need(adapter == pre.git("show", "HEAD:tools/rom/alpha002_render.py"), "render adapter identity")
    return {name: Path(path) for name, path in roles.items()}


def run_to(argv, target, limit, cwd, env, timeout):
    # File-backed bounded child output (no unbounded stdout/stderr capture).
    def limits():
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
    with target.open("xb") as out:
        subprocess.run([str(x) for x in argv], check=True, cwd=cwd, env=env,
                       stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL,
                       timeout=timeout, preexec_fn=limits)
    return safe.read(target, limit)


def render_twice(plan, environment, closure, checkout, stage, scratch):
    safe.private_directory(scratch)
    safe.need(stage in ("control", "alpha-002") and
              pre.git("rev-parse", "HEAD").decode().strip() == checkout, "render checkout")
    admission = composition.render_admission(plan, environment)
    tools = verify_closure(environment, closure)
    source = safe.read(composition.ROOT / composition.SVG, 1 << 20)
    safe.need(source == pre.git("show", composition.SOURCE + ":" + composition.SVG),
              "render source changed")
    results = []
    with tempfile.TemporaryDirectory(dir=scratch, prefix="sleep-render-") as name:
        work = Path(name)
        # Do not inherit host environment variables, user font caches or HOME.
        # The approved fontconfig and complete externally authenticated runtime
        # closure must match this deliberately narrow invocation.
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC",
               "HOME": str(work), "XDG_CACHE_HOME": str(work / "cache"),
               "FONTCONFIG_FILE": str(tools["fontconfig"])}
        for i, (family, role) in enumerate((("DejaVu Sans", "DejaVuSans.ttf"),
                                            ("DejaVu Sans:style=Bold", "DejaVuSans-Bold.ttf"))):
            found = run_to([tools["fc-match"], "-f", "%{file}", family],
                           work / ("font" + str(i)), 4096, work, env, 15)
            safe.need(found.decode("utf-8") == str(tools[role]), "font resolution")
        # Exact pinned SVG bytes; same generic-font concretization as historical renderer.
        svg = work / "sleep.svg"
        svg.write_bytes(source.replace(b'font-family="sans-serif"', b'font-family="DejaVu Sans"'))
        for i in range(2):
            raster = work / ("raster" + str(i) + ".png")
            # rsvg writes to stdout; no arbitrary filename argument.
            run_to([tools["rsvg-convert"], "--format=png", "--background-color=white", svg],
                   raster, 8 << 20, work, env, 30)
            raw = run_to([tools["convert"], "-background", "white", raster, "-alpha", "remove",
                          "-alpha", "off", "-colorspace", "Gray", "-depth", "8", "gray:-"],
                         work / ("pixels" + str(i)), 1072 * 1448, work, env, 45)
            safe.need(len(raw) == 1072 * 1448 and min(raw) <= 32 and max(raw) == 255 and
                      raw.count(255) >= len(raw) // 2 and
                      all(p == 255 for p in raw[:1072 * 100]), "render pixels")
            for start, end in ((350, 760), (790, 900), (900, 990), (990, 1080)):
                safe.need(sum(p < 128 for p in raw[start*1072:end*1072]) >= 50, "render text band")
            data = intake.PGM + raw
            safe.need(pre.sha(data) == pre.ART_SHA, "historical expected PGM")
            results.append(data)
        safe.need(results[0] == results[1], "nonrepeatable render")
        verify_closure(environment, closure)
        composition.source_provenance(plan)
        target = scratch / "sleep-en.pgm"
        with target.open("xb") as out:
            out.write(results[0])
            out.flush()
            os.fsync(out.fileno())
    receipt = {"schema": 1, "kind": "alpha002-prospective-sleep-render", "checkout": checkout,
               "stage": stage, "source_commit": composition.SOURCE,
               "composition_sha256": admission["composition_sha256"],
               "environment_sha256": admission["environment_sha256"], "asset_sha256": pre.ART_SHA,
               "bytes": len(results[0]), "repeat_sha256": pre.sha(results[1])}
    composition.rendered_asset(target, plan, environment, receipt, checkout, stage)
    return target, receipt
