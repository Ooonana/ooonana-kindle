# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Alpha 002 offline provisioning layer -- source candidate, no live entrypoint.

The future trusted Team3 bootstrap MUST independently authenticate the
run-specific approval, exact recipe and manifest pins, source/object transport,
Ubuntu signature/index/member evidence, runner and observer build evidence,
and enforce the whole-job watchdog/cgroup/storage/transport limits BEFORE
calling the private staging engine. A supplied digest is not authority.
No network, package extraction/install, subprocess, compilation, mount,
renderer, /opt publication or approval creation is implemented here.
"""
import contextlib
import os
from pathlib import Path
import re
import stat
import tempfile
import time

import alpha002_boundary as b
import alpha002_inputs as safe
import alpha002_git_closure as git
import alpha002_dependency_closure as deps

WORKFLOW = ".github/workflows/alpha002-guarded-preview.yml"
WORKFLOW_BLOB = "60a1d33a061f569913f3b1ae76a5952b393c8162"
OBSERVER_SOURCE = "tools/rom/alpha002_pango_observer.c"
REQUIRED_SOURCE = (
    "docs/ooonana/branding/alpha-002/owner-sleep.svg",
    "docs/ooonana/branding/alpha-002/render-contract.json",
    *("tools/rom/" + n for n in (
        "alpha002_artwork.py", "alpha002_render.py", "alpha002_inputs.py",
        "alpha002_preflight.py", "alpha002_compose.py", "alpha002_control.py",
        "alpha002_boundary.py", "alpha002_runtime.py", "alpha002_driver.py",
        "alpha002_delivery.py", "alpha002_packaging.py", "candidate_intake.py",
        "alpha002_admission.py", "alpha002_observation.py", "alpha002_supervisor.py",
        "alpha002_namespace.py", "alpha002_preview_worker.py",
        "alpha002_pango_observer.c", "edit_image.py",
        "manifests/alpha-002-composition.json",
        "alpha002_provision.py", "alpha002_git_closure.py",
        "alpha002_dependency_closure.py", "alpha002_integration.py")),
    WORKFLOW, "docs/ooonana/baseline/verify.py")
INPUTS = {"inputs/environment.json", "inputs/closure.json",
          "inputs/public-log-review.json", "inputs/observer-build.json"}
MOUNT = "run/alpha002/admission.json"
FONTCONFIG = "etc/alpha002-fontconfig.xml"
MAGICK_POLICY = "etc/ImageMagick-6/policy.xml"
# Candidate policy bytes, independently reviewed before any future use.
# Actual ImageMagick effective-policy semantics remain a provider gate.
POLICY = (b'<policymap><policy domain="delegate" rights="none" pattern="*"/>'
          b'<policy domain="filter" rights="none" pattern="*"/>'
          b'<policy domain="path" rights="none" pattern="@*"/>'
          b'<policy domain="coder" rights="none" pattern="*"/>'
          b'<policy domain="coder" rights="read" pattern="PNG"/>'
          b'<policy domain="coder" rights="write" pattern="GRAY"/></policymap>')
ROLE_KEYS = {"python", "git", "observer", "rsvg-convert", "convert", "fc-match",
             "regular_font", "bold_font"}
RENDER_KEYS = {"rsvg-convert", "convert", "fc-match", "DejaVuSans.ttf",
               "DejaVuSans-Bold.ttf", "fontconfig"}
MAX_FILE = 128 << 20
MAX_ROOT = 1 << 30
MAX_POOL = 1 << 30
MAX_PEAK = 2 << 30
MAX_FILES = 24000
MAX_JSON = 8 << 20
MAX_COMBINED_ENTRIES = 40000
BUILD_REQUIRED = (
    "/usr/include/pango-1.0/pango/pangocairo.h",
    "/usr/include/pango-1.0/pango/pangofc-font.h",
    "/usr/include/fontconfig/fontconfig.h", "/usr/include/cairo/cairo.h",
    *("/usr/include/"+name for name in ("dlfcn.h", "fcntl.h", "stdio.h",
                                         "stdlib.h", "string.h", "unistd.h")),
    *("/usr/lib/x86_64-linux-gnu/pkgconfig/"+name+".pc" for name in
      ("pangocairo", "pangoft2", "fontconfig")))

# Review ceilings only, not a granted execution budget. Outer enforcement is
# a mandatory provider dependency, not a claimed property of Python checks.
LIMITS = {"job_seconds": 480, "admission_seconds": 30, "transfer_seconds": 120,
          "seal_seconds": 90, "preview_seconds": 120, "preview_cleanup_seconds": 20,
          "outer_cleanup_seconds": 60, "overhead_seconds": 60,
          "git_body_bytes": 256 << 20, "ubuntu_body_bytes": 128 << 20,
          "api_body_bytes": 32 << 20, "api_requests": 32,
          "memory_bytes": 2 << 30, "swap_bytes": 0, "pids": 128,
          "cpu_micros_per_period": 100000, "cpu_period_micros": 100000,
          "scratch_bytes": MAX_PEAK, "free_disk_initial": 4 << 30,
          "free_disk_residual": 1 << 30, "free_inodes_initial": 50000,
          "free_inodes_residual": 8192}


def official_preview(*args, **kwargs):
    # No caller-supplied provider, boolean, fake receipt or digest opens this.
    raise ValueError("HOLD: authenticated provisioning supervisor not integrated")


def schema(value, keys, reason):
    b.need(type(value) is dict and set(value) == set(keys), reason)
    return value


def absolute(value):
    b.need(type(value) is str and value.startswith("/") and
           "/" + git.path(value[1:]) == value, "canonical absolute path")
    return value


def pin(rec):
    schema(rec, ("bytes", "sha256"), "file pin schema")
    b.need(type(rec["bytes"]) is int and 0 <= rec["bytes"] <= MAX_FILE and
           git.digest(rec["sha256"]), "exact file pin")
    return rec


def ident(rec):
    return pin({k: rec[k] for k in ("bytes", "sha256")})


def bindings(recipe_raw, manifest_raw, approved):
    """Check pins from the independent authority; does NOT authenticate it."""
    schema(approved, ("recipe_sha256", "manifest_sha256", "checkout", "ancestor",
                      "workflow_blob", "run_id", "job_id", "attempt"), "approved binding")
    b.need(all(type(v) is bytes and 0 < len(v) <= MAX_JSON
               for v in (recipe_raw, manifest_raw)) and
           b.sha(recipe_raw) == approved["recipe_sha256"] and
           b.sha(manifest_raw) == approved["manifest_sha256"] and
           approved["workflow_blob"] == WORKFLOW_BLOB and
           all(git.oid(approved[k]) for k in ("checkout", "ancestor")) and
           approved["checkout"] != approved["ancestor"] and
           all(type(approved[k]) is int and approved[k] > 0 for k in ("run_id", "job_id")) and
           type(approved["attempt"]) is int and approved["attempt"] == 1,
           "independently approved exact recipe/manifest scope")
    recipe = b.strict_json(recipe_raw)
    manifest = b.strict_json(manifest_raw)
    b.need(b.canonical_bytes(recipe) == recipe_raw and
           b.canonical_bytes(manifest) == manifest_raw, "canonical reviewed JSON")
    schema(recipe, ("schema", "kind", "runner_image", "runner_evidence",
                    "git_evidence", "repository", "packages", "runtime", "host",
                    "build", "graphs", "observer", "limits"), "recipe schema")
    schema(manifest, ("schema", "files", "directories", "host_tools",
                      "host_files", "worker_roles"), "supervisor manifest schema")
    b.need(type(recipe["schema"]) is int and recipe["schema"] == 1 and
           type(manifest["schema"]) is int and manifest["schema"] == 1 and
           recipe["kind"] == "alpha002-preview-provisioning" and
           type(recipe["runner_image"]) is str and
           re.fullmatch(r"[0-9]{8}\.[0-9]+\.[0-9]+", recipe["runner_image"]) and
           b.same(recipe["limits"], LIMITS), "recipe scope/limits")
    b.need(type(recipe["repository"]) is dict and
           all(recipe["repository"].get(k) == approved[k] for k in ("checkout", "ancestor")),
           "repository approval binding")
    return recipe, manifest


def manifest_shape(manifest):
    files, dirs = manifest["files"], manifest["directories"]
    b.need(type(files) is dict and 0 < len(files) <= MAX_FILES and
           type(dirs) is list and len(dirs) <= MAX_FILES and
           all(type(d) is str for d in dirs) and dirs == sorted(set(dirs)),
           "manifest entry bounds/order")
    total = 0
    for path, rec in files.items():
        git.path(path)
        schema(rec, ("bytes", "sha256", "mode"), "manifest file schema")
        ident(rec)
        b.need(type(rec["mode"]) is int and rec["mode"] in (0o444, 0o555, 0o644, 0o755),
               "manifest regular mode")
        total += rec["bytes"]
        b.need(total <= MAX_ROOT, "root byte ceiling")
    for path in dirs:
        git.path(path)
        b.need(path not in files, "file/directory conflict")
    return total


def parents(paths):
    result = set()
    for path in paths:
        parts = path.split("/")
        result.update("/".join(parts[:i]) for i in range(1, len(parts)))
        b.need(len(result) <= MAX_FILES, "directory ceiling")
    return result


def package_pins(packages):
    b.need(type(packages) is dict and len(packages) <= 128, "package count")
    result = []
    for name, rec in packages.items():
        schema(rec, ("version", "arch", "url", "archive", "release", "index",
                     "keyring", "license", "evidence"), "package pin schema")
        b.need(re.fullmatch(r"[a-z0-9][a-z0-9+.-]{0,127}", name) and
               type(rec["version"]) is str and
               re.fullmatch(r"[A-Za-z0-9.+:~_-]{1,128}", rec["version"]) and
               rec["arch"] in ("amd64", "all") and type(rec["url"]) is str and
               re.fullmatch(r"https://(?:archive|security|azure\.archive)\.ubuntu\.com/ubuntu/pool/[A-Za-z0-9_+./~-]+\.deb",
                            rec["url"]) and
               all(0 < len(part) <= 255 and part not in (".", "..")
                   for part in rec["url"].split("/ubuntu/pool/", 1)[1].split("/")),
               "pinned Ubuntu package origin/version")
        for key in ("archive", "release", "index", "keyring", "license", "evidence"):
            item = pin(rec[key])
            b.need(item["bytes"] > 0, "missing package provenance bytes")
            result.append(item)
    unique = {p["sha256"]: p for p in result}
    b.need(sum(p["bytes"] for p in unique.values()) <= LIMITS["ubuntu_body_bytes"],
           "package input ceiling")
    return result


def source_records(recipe):
    """Exact payload identities, origin and selection provenance."""
    packages = recipe["packages"]
    evidence = package_pins(packages)
    runner, members = {}, {name: {} for name in packages}
    sources = []
    for group in ("runtime", "host", "build"):
        table = recipe[group]
        b.need(type(table) is dict and 0 < len(table) <= MAX_FILES,
               "bounded source table")
        if group != "runtime":
            b.need(len(table) <= deps.MAX_NODES, "host/build closure entries")
        total = 0
        for name, rec in table.items():
            if group == "runtime":
                git.path(name)
                b.need(name.split("/")[0] in ("usr", "lib", "lib64", "bin", "etc", "fonts", "inputs") and
                       not name.lower().endswith((".img", ".raw", ".pgm", ".zst", ".zip", ".apk")) and
                       not name.endswith("Readom.sh"), "no ROM or unexpected runtime file")
            else:
                absolute(name)
            schema(rec, ("bytes", "sha256", "origin", "locator", "package"), "source pin")
            entry = ident(rec)
            sources.append(entry)
            total += entry["bytes"]
            b.need(total <= (MAX_ROOT if group == "runtime" else deps.MAX_BYTES),
                   "source table bytes")
            if rec["origin"] == "ubuntu-member":
                b.need(type(rec["package"]) is str and rec["package"] in packages,
                       "unapproved package")
                member = git.path(rec["locator"])
                previous = members[rec["package"]].setdefault(member, entry)
                b.need(previous == entry, "inconsistent package member alias")
            elif rec["origin"] == "runner-file":
                b.need(rec["package"] is None, "runner file provenance")
                locator = absolute(rec["locator"])
                previous = runner.setdefault(locator, entry)
                b.need(previous == entry and (group == "runtime" or name == locator),
                       "inconsistent runner file/host alias")
            elif rec["origin"] == "reviewed-config":
                b.need(group == "runtime" and rec["package"] is None and
                       rec["locator"] == name and
                       (name in INPUTS or name in (FONTCONFIG, MAGICK_POLICY)),
                       "reviewed config scope")
            elif rec["origin"] == "observer-output":
                b.need(group == "runtime" and rec["package"] is None and
                       rec["locator"] == name and name.endswith(".so"),
                       "observer output scope")
            else:
                raise ValueError("unapproved input origin")
    b.need(all(members.values()), "unused package provenance")
    evidence += [pin(recipe["runner_evidence"]), pin(recipe["git_evidence"])]
    observer = recipe["observer"]
    schema(observer, ("compiler", "linker", "pkg_config", "argv", "output", "evidence"),
           "observer recipe")
    evidence.append(pin(observer["evidence"]))
    return sources + evidence, runner, members


class Pool:
    """Private content-addressed input pool; no download or archive parser."""
    def __init__(self, root, records, checkpoint):
        self.root = Path(root)
        self.checkpoint = checkpoint
        safe.private_directory(self.root)
        self.expected = {}
        for rec in records:
            entry = ident(rec)
            old = self.expected.setdefault(entry["sha256"], entry)
            b.need(old == entry, "ambiguous content identity")
        self.total = sum(p["bytes"] for p in self.expected.values())
        b.need(0 < len(self.expected) <= 2*MAX_FILES and self.total <= MAX_POOL,
               "input pool bound")
        self.check_names()

    def check_names(self):
        self.checkpoint()
        with safe.directory(self.root) as fd:
            seen = set()
            with os.scandir(fd) as entries:
                for item in entries:
                    self.checkpoint()
                    b.need(item.name in self.expected and item.name not in seen,
                           "unexpected input pool file")
                    seen.add(item.name)
            b.need(seen == set(self.expected), "missing input pool file")

    def load(self, rec):
        self.checkpoint()
        entry = ident(rec)
        b.need(self.expected.get(entry["sha256"]) == entry, "unapproved pool read")
        with safe.regular(self.root / entry["sha256"], entry["bytes"]) as (f, st):
            b.need(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) in (0o400, 0o444) and
                   st.st_size == entry["bytes"], "private sealed input bytes")
            raw = f.read(entry["bytes"]+1)
            b.need(git.identity(raw) == entry, "input identity")
        self.checkpoint()
        return raw


def evidence_checks(recipe, pool, runner, members):
    def checked(rec, expected):
        raw = pool.load(rec)
        b.need(b.same(b.strict_json(raw), expected), "exact reviewed provenance evidence")
    checked(recipe["runner_evidence"],
            {"kind": "alpha002-runner-file-evidence", "image": recipe["runner_image"],
             "files": runner})
    r = recipe["repository"]
    checked(recipe["git_evidence"],
            {"kind": "alpha002-git-object-evidence", "checkout": r["checkout"],
             "ancestor": r["ancestor"], "tree": r["tree"],
             "objects_sha256": safe.canonical(r["objects"])})
    for name, rec in recipe["packages"].items():
        checked(rec["evidence"], {"kind": "alpha002-ubuntu-member-evidence",
                 "package": name, **{k: rec[k] for k in
                 ("version", "arch", "url", "archive", "release", "index", "keyring", "license")},
                 "members": members[name]})
    # These independently pinned statements and actual evidence bytes are
    # checked for scope, not a replacement for provider signature, extraction,
    # installed-file provenance or collision-detection verification.


def expected_observer_argv(observer, build):
    """Exact ordered source-only compiler contract, not evidence of a build."""
    compiler = absolute(observer["compiler"])
    output = absolute(observer["output"])
    b.need(all("@" not in v for v in (compiler, output)),
           "literal tool path, not response file")
    # Only pinned include roots; actual effective search resolution is a
    # separate provider gate. No caller-controlled arbitrary flag vector.
    includes = {"/usr/include"}
    for name in build:
        if name.startswith("/usr/include/") and name.endswith(".h"):
            parts = Path(name).relative_to("/usr/include").parts
            if len(parts) > 1:
                includes.add("/usr/include/"+parts[0])
        elif name.startswith("/usr/lib/x86_64-linux-gnu/") and name.endswith(".h"):
            includes.add(str(Path(name).parent))
    includes = sorted(includes)
    b.need(len(includes) <= 128 and all("@" not in name for name in includes),
           "bounded literal include paths")
    return [compiler, "-std=c11", "-fPIC", "-shared", "-O2", "-Wall", "-Wextra",
            "-Werror", "-Wl,-z,relro,-z,now,-z,defs",
            *("-I"+name for name in includes), "/repo/"+OBSERVER_SOURCE,
            "-lpangocairo-1.0", "-lpangoft2-1.0", "-lfontconfig", "-ldl",
            "-o", output]


def consumer_caps(manifest):
    files = manifest["files"]
    for path, cap in (("inputs/environment.json", 1 << 20),
                      ("inputs/closure.json", 1 << 20),
                      ("inputs/public-log-review.json", 16384),
                      ("inputs/observer-build.json", 16384),
                      ("repo/tools/rom/manifests/alpha-002-composition.json", 16384)):
        b.need(path in files and 0 < files[path]["bytes"] <= cap, "consumer input cap")
    b.need(0 < files[FONTCONFIG]["bytes"] <= 4096, "consumer fontconfig cap")
    roles = manifest["worker_roles"]
    for role, cap in (("observer", 16 << 20), ("git", 64 << 20),
                      ("regular_font", 1 << 20), ("bold_font", 1 << 20)):
        b.need(0 < files[roles[role][1:]]["bytes"] <= cap, "consumer worker cap")
    b.need(0 < manifest["host_tools"]["strace"]["bytes"] <= 32 << 20,
           "consumer static tracer cap")


def runtime_checks(recipe, manifest, paths, pool, checkpoint):
    runtime = recipe["runtime"]
    files = manifest["files"]
    roles = schema(manifest["worker_roles"], ROLE_KEYS, "worker roles")
    b.need(all(absolute(p)[1:] in runtime for p in roles.values()) and
           len(set(roles.values())) == len(roles) and roles["git"] == "/usr/bin/git" and
           re.fullmatch(r"/usr/bin/python3(?:\.[0-9]+)?", roles["python"]) and
           roles["regular_font"] == "/fonts/DejaVuSans.ttf" and
           roles["bold_font"] == "/fonts/DejaVuSans-Bold.ttf" and
           set(p for p in runtime if p.startswith("fonts/")) ==
           {"fonts/DejaVuSans.ttf", "fonts/DejaVuSans-Bold.ttf"} and
           {p for p in runtime if p.startswith("inputs/")} == INPUTS,
           "fixed preview roles/input/font scope")
    b.need(all(pool.load(runtime[roles[k][1:]]).startswith(b"\0\x01\0\0")
               for k in ("regular_font", "bold_font")), "TrueType font input")
    b.need({p for p, rec in runtime.items() if rec["origin"] == "observer-output"} ==
           {roles["observer"][1:]} and
           all(runtime[p]["origin"] == "reviewed-config" for p in INPUTS),
           "exact observer/config sources")
    b.need(all(name in runtime and runtime[name]["origin"] == "reviewed-config"
               for name in (FONTCONFIG, MAGICK_POLICY)) and
           pool.load(runtime[MAGICK_POLICY]) == POLICY and
           {name for name in runtime if name.rsplit("/", 1)[-1] == "policy.xml"} == {MAGICK_POLICY},
           "exact candidate ImageMagick policy input")
    host = recipe["host"]
    host_tools = schema(manifest["host_tools"], ("python", "strace", "seccomp"), "host tools")
    for role, rec in host_tools.items():
        schema(rec, ("path", "bytes", "sha256"), "host tool pin")
        p = absolute(rec["path"])
        b.need(p in host and ident(rec) == ident(host[p]), "host tool bytes")
    b.need(host_tools["strace"]["path"] == "/usr/bin/strace" and
           re.fullmatch(r"/usr/bin/python3(?:\.[0-9]+)?", host_tools["python"]["path"]) and
           re.fullmatch(r"/usr/lib/[A-Za-z0-9_.+-]+/libseccomp\.so\.[0-9.]+",
                        host_tools["seccomp"]["path"]) and
           b.same(manifest["host_files"], {p: ident(rec) for p, rec in host.items()}),
           "fixed host closure")
    graphs = schema(recipe["graphs"], ("worker", "host", "build"), "dependency graphs")
    worker = {"/"+p: rec for p, rec in runtime.items() if p not in INPUTS}
    wi = deps.graph(graphs["worker"], worker, pool.load,
                    [*roles.values(), "/"+FONTCONFIG], checkpoint)
    b.need("/"+MAGICK_POLICY in graphs["worker"]["nodes"][roles["convert"]]["extra"],
           "converter policy dependency")
    hi = deps.graph(graphs["host"], host, pool.load,
                    [x["path"] for x in host_tools.values()], checkpoint)
    for role in ROLE_KEYS-{"regular_font", "bold_font"}:
        b.need(wi[roles[role]] is not None and wi[roles[role]]["kind"] in (2, 3),
               "worker tool ELF required")
    for rec in host_tools.values():
        b.need(hi[rec["path"]] is not None and hi[rec["path"]]["kind"] in (2, 3),
               "host tool ELF required")
    observed = wi[roles["observer"]]
    b.need(observed["kind"] == 3 and observed["dynamic"] and observed["interp"] is None,
           "observer shared-object ABI")
    require_static_tracer(hi[host_tools["strace"]["path"]])
    observer = recipe["observer"]
    build = recipe["build"]
    required = [absolute(observer[k]) for k in ("compiler", "linker", "pkg_config")]
    b.need(set(BUILD_REQUIRED) <= set(build), "missing observer headers/pkg-config inputs")
    bi = deps.graph(graphs["build"], build, pool.load, required, checkpoint)
    b.need(all(bi[p] is not None and bi[p]["kind"] in (2, 3) for p in required), "actual build tool ELF pins")
    argv = observer["argv"]
    b.need(observer["output"] == roles["observer"] and
           type(argv) is list and len(argv) <= 256 and
           argv == expected_observer_argv(observer, build),
           "reviewed observer build argv")
    source = recipe["repository"]["objects"][paths[OBSERVER_SOURCE][1]]["sha256"]
    binary = runtime[roles["observer"][1:]]["sha256"]
    expected_build = {"schema": 1, "kind": "alpha002-pango-observer-build",
                      "source_sha256": source, "binary_sha256": binary,
                      "abi": "x86_64-linux-gnu",
                      "build_evidence_sha256": observer["evidence"]["sha256"]}
    def json_file(p):
        return b.strict_json(pool.load(runtime[p]))
    b.need(b.same(json_file("inputs/observer-build.json"), expected_build) and
           b.same(b.strict_json(pool.load(observer["evidence"])),
                  {"kind": "alpha002-observer-build-evidence", "source_sha256": source,
                   "binary_sha256": binary, "abi": "x86_64-linux-gnu", "argv": argv,
                   "inputs_sha256": safe.canonical(build), "exit": 0}),
           "independently reviewed observer binary/build evidence")
    # No build or rendering is performed. Provider must prove actual source
    # build/ABI and actual dependency resolution, not trust these declarations.
    env = schema(json_file("inputs/environment.json"),
                 ("schema", "kind", "source_commit", "tools", "fonts", "closure_sha256",
                  "adapter_sha256"), "render environment")
    render = schema(json_file("inputs/closure.json"), ("schema", "files", "roles"), "render closure")
    b.need(type(env["schema"]) is int and env["schema"] == 2 and
           env["kind"] == "alpha002-owner-render-environment" and
           env["source_commit"] == recipe["repository"]["ancestor"] and
           env["adapter_sha256"] == recipe["repository"]["objects"][
               paths["tools/rom/alpha002_render.py"][1]]["sha256"] and
           type(render["schema"]) is int and render["schema"] == 1 and
           safe.canonical(render) == env["closure_sha256"] and
           type(render["files"]) is dict and 0 < len(render["files"]) <= deps.MAX_NODES,
           "exact render closure/environment")
    rr = schema(render["roles"], RENDER_KEYS, "render roles")
    b.need(len(set(rr.values())) == len(rr) and all(p in worker for p in rr.values()) and
           all(rr[k] == roles[k] for k in ("rsvg-convert", "convert", "fc-match")) and
           rr["DejaVuSans.ttf"] == roles["regular_font"] and
           rr["DejaVuSans-Bold.ttf"] == roles["bold_font"] and
           rr["fontconfig"] == "/"+FONTCONFIG and
           pool.load(worker[rr["fontconfig"]]) ==
           b"<fontconfig><dir>@FONT_DIR@</dir><cachedir>@CACHE_DIR@</cachedir></fontconfig>",
           "exact render role mapping/configuration")
    expected_render = set(rr.values()) | {roles["observer"]}
    todo = list(expected_render)
    nodes = graphs["worker"]["nodes"]
    while todo:
        checkpoint()
        name = todo.pop()
        n = nodes[name]
        targets = list(n["needed"].values()) + n["extra"]
        if n["elf"] and n["elf"]["interp"]:
            targets.append(n["elf"]["interp"])
        for p in targets:
            if p not in expected_render:
                expected_render.add(p)
                todo.append(p)
    b.need("/"+MAGICK_POLICY in expected_render and
           set(render["files"]) == expected_render and
           b.same(render["files"], {p: ident(worker[p]) for p in expected_render}) and
           0 < sum(v["bytes"] for v in render["files"].values()) <= deps.MAX_BYTES and
           all(v["bytes"] > 0 for v in render["files"].values()),
           "complete declared renderer dependency closure")
    b.need(b.same(env["tools"], {k: worker[rr[k]]["sha256"] for k in
                                 ("convert", "fc-match", "rsvg-convert")}) and
           b.same(env["fonts"], {k: worker[rr[k]]["sha256"] for k in
                                 ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf")}),
           "renderer/font digests")
    # Consent is not granted here. Existing supervisor validates the exact
    # separately authenticated record and retention. Require bytes present.
    rights = schema(json_file("inputs/public-log-review.json"),
                    ("kind", "issuer_id", "checkout", "outputs", "public_log_approved",
                     "retention_until_unix", "distribution_approved"), "public-log input schema")
    b.need(type(rights["issuer_id"]) is int and rights["issuer_id"] == 155229451 and
           type(rights["retention_until_unix"]) is int and rights["retention_until_unix"] > 0 and
           rights.get("checkout") == recipe["repository"]["checkout"] and
           rights.get("kind") == "owner-public-preview-log-review" and
           rights.get("public_log_approved") is True and rights.get("distribution_approved") is False and
           rights.get("outputs") == ["sleep-en.pgm", "sleep-preview.png", "sleep-normalized.svg"],
           "reviewed public-log input scope")
    for name, rec in runtime.items():
        b.need(name in files and ident(files[name]) == ident(rec) and
               (rec["origin"] != "reviewed-config" or files[name]["mode"] in (0o444, 0o644)),
               "runtime file pin/mode")
    for role in ROLE_KEYS-{"regular_font", "bold_font", "observer"}:
        b.need(files[roles[role][1:]]["mode"] in (0o555, 0o755), "worker executable mode")
    # tree_bytes requires 0644; root ownership and a read-only mount remain
    # mandatory for live use, not a relaxation of the legacy check.
    for role in ("regular_font", "bold_font"):
        b.need(files[roles[role][1:]]["mode"] == 0o644, "exact font mode")
    consumer_caps(manifest)


def require_static_tracer(info):
    b.need(type(info) is dict and info["kind"] in (2, 3) and not info["dynamic"] and
           info["interp"] is None,
           "HOLD: static pinned tracer required until equivalent supervisor reviewed")


def space_guard(path, files=(), directories=0):
    # Stage-time prospective check, not a substitute for the independently
    # enforced filesystem quota and pre-acquisition whole-job free floors.
    v = os.statvfs(path)
    b.need(v.f_frsize > 0 and v.f_bavail >= 0 and v.f_favail >= 0,
           "filesystem counters")
    block = v.f_frsize
    reserve = sum(((n+block-1)//block)*block for n in files) + directories*block
    b.need(v.f_bavail*block >= LIMITS["free_disk_residual"]+reserve and
           v.f_favail >= LIMITS["free_inodes_residual"]+len(files)+directories,
           "staging free space/inode floor")


def checkpoint_for(deadline_ns):
    b.need(type(deadline_ns) is int and
           0 < deadline_ns-time.monotonic_ns() <= LIMITS["seal_seconds"]*10**9,
           "bounded seal deadline")
    def check():
        b.need(time.monotonic_ns() < deadline_ns, "seal deadline expired")
    return check


def _stage_verified(recipe_raw, manifest_raw, approved, input_pool, parent, deadline_ns):
    """Private context manager factory for future trusted integration.

    Staging only: no authority, no publication, no real supervisor handoff.
    Tests may exercise this engine with synthetic inputs. The live entrypoint
    remains hard denied. All failures propagate, including cleanup failure.
    """
    return _stage(recipe_raw, manifest_raw, approved, input_pool, parent, deadline_ns)


@contextlib.contextmanager
def _stage(recipe_raw, manifest_raw, approved, input_pool, parent, deadline_ns):
    check = checkpoint_for(deadline_ns)
    recipe, manifest = bindings(recipe_raw, manifest_raw, approved)
    total = manifest_shape(manifest)
    records, runner, members = source_records(recipe)
    r = recipe["repository"]
    records += list(git.records(r["objects"]).values())
    pool = Pool(input_pool, records, check)
    b.need(total + pool.total + len(recipe_raw) + len(manifest_raw) <= MAX_PEAK,
           "declared simultaneous payload ceiling")
    # Hash every required input before any output creation. No self-approved
    # manifest or optional missing input. Rehash again before each actual use.
    for rec in pool.expected.values():
        pool.load(rec)
    evidence_checks(recipe, pool, runner, members)
    paths = git.closure(r, pool.load, check, REQUIRED_SOURCE)
    b.need(paths[WORKFLOW] == ("100644", WORKFLOW_BLOB), "exact disabled workflow pin")
    runtime_checks(recipe, manifest, paths, pool, check)
    expected = set(recipe["runtime"]) | {"repo/"+p for p in paths} | {
        git.object_path(i) for i in r["objects"]} | {"repo/.git/HEAD", "repo/.git/config", MOUNT}
    files = manifest["files"]
    b.need(expected == set(files), "exact root file inventory")
    dirs = parents(expected | set(git.EMPTY_DIRS)) | set(git.EMPTY_DIRS) | {"scratch", "proc", "dev"}
    b.need(dirs == set(manifest["directories"]), "exact root directory inventory")
    b.need(len(pool.expected)+len(expected)+len(dirs)+4 <= MAX_COMBINED_ENTRIES,
           "combined staging inode-entry ceiling")
    parent = Path(parent)
    safe.private_directory(parent)
    b.need(parent != pool.root and parent not in pool.root.parents and
           pool.root not in parent.parents, "separate input/output roots")
    # Trusted parent must be exclusive and externally quota/watchdog protected.
    space_guard(parent, [rec["bytes"] for rec in files.values()], len(dirs)+1)
    with tempfile.TemporaryDirectory(prefix="alpha002-stage-", dir=parent) as name:
        root = Path(name)
        for path in sorted(dirs, key=lambda p: (p.count("/"), p)):
            check()
            target = root/path
            with safe.directory(target.parent) as fd:
                os.mkdir(target.name, mode=0o755, dir_fd=fd)
            with safe.directory(target) as child:
                os.fchmod(child, 0o755)
            space_guard(parent)
        written = 0
        def write(path, data, mode=None):
            nonlocal written
            check()
            rec = files[path]
            b.need(git.identity(data) == ident(rec) and
                   (mode is None or rec["mode"] == mode), "approved materialization bytes/mode")
            written += len(data)
            b.need(written <= total, "actual materialized byte ceiling")
            dest = root/path
            with safe.directory(dest.parent) as fd:
                parent_id = os.fstat(fd)
                out = os.open(dest.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                              os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
                with os.fdopen(out, "wb") as stream:
                    b.need(stream.write(data) == len(data), "short output write")
                    stream.flush()
                    os.fchmod(stream.fileno(), rec["mode"])
                    os.fsync(stream.fileno())
                    written_id = safe.identity(os.fstat(stream.fileno()))
                    b.need(written_id == safe.identity(os.stat(dest.name, dir_fd=fd,
                           follow_symlinks=False)), "staged output replaced")
                    with safe.directory(dest.parent) as again:
                        current = os.fstat(again)
                        b.need((current.st_dev, current.st_ino) ==
                               (parent_id.st_dev, parent_id.st_ino), "staged parent replaced")
                os.fsync(fd)
            space_guard(parent)
            check()
        for path, rec in sorted(recipe["runtime"].items()):
            write(path, pool.load(rec))
        for path, (mode, ident_) in sorted(paths.items()):
            write("repo/"+path, pool.load(r["objects"][ident_]),
                  0o555 if mode == "100755" else 0o444)
        for ident_, rec in sorted(r["objects"].items()):
            write(git.object_path(ident_), git.loose_object(ident_, rec, pool.load(rec)), 0o444)
        write("repo/.git/HEAD", (r["checkout"]+"\n").encode("ascii"), 0o444)
        write("repo/.git/config", git.CONFIG, 0o444)
        write(MOUNT, b"", 0o444)
        b.need(written == total, "complete root byte count")
        with safe.directory(root) as fd:
            os.fchmod(fd, 0o755)
            os.fsync(fd)
        verify_staged(root, manifest, check)
        pool.check_names()
        for rec in pool.expected.values():
            pool.load(rec)
        check()
        # No /opt publication. The future supervisor must atomically seal and
        # revalidate root/host closure under its independently enforced TCB.
        yield root
    check()


def verify_host_files(manifest, checkpoint):
    """Future pre-root/host recheck; never runs tools or authenticates the caller.

    The trusted bootstrap must already have independently approved these
    exact host identities before executing project code. No package install,
    path substitution, symlink traversal or use of an unverified host file.
    """
    b.need(os.geteuid() == 0, "trusted root host recheck required")
    host = manifest["host_files"]
    b.need(type(host) is dict and 0 < len(host) <= deps.MAX_NODES, "host inventory")
    total = 0
    for name, rec in sorted(host.items()):
        checkpoint()
        path = Path(absolute(name))
        pin(rec)
        total += rec["bytes"]
        b.need(total <= deps.MAX_BYTES, "host closure bytes")
        for ancestor in path.parents:
            st = ancestor.lstat()
            b.need(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and
                   not st.st_mode & 0o022, "trusted host ancestor")
        with safe.regular(path, rec["bytes"]) as (f, st):
            b.need(st.st_uid == 0 and not st.st_mode & 0o022 and
                   git.identity(f.read(rec["bytes"]+1)) == rec,
                   "actual approved host file bytes")
        checkpoint()


def verify_staged(root, manifest, checkpoint):
    """Exact descriptor-checked seal inventory, not a live mount handoff."""
    root = Path(root)
    seen, dirs, directory_ids = set(), set(), {}
    def traversal_error(exc):
        raise exc
    with safe.directory(root) as fd:
        root_id = os.fstat(fd)
    with safe.directory(root.parent) as fd:
        b.need(os.fstat(fd).st_dev == root_id.st_dev, "staging device boundary")
    for current, sub, names in os.walk(root, followlinks=False, onerror=traversal_error):
        checkpoint()
        current = Path(current)
        with safe.directory(current) as fd:
            st = os.fstat(fd)
            b.need(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o755 and
                   st.st_dev == root_id.st_dev and not os.path.ismount(current),
                   "owned exact staging directory")
            directory_ids[current] = (st.st_dev, st.st_ino)
            for d in sub:
                p = current/d
                rel = p.relative_to(root).as_posix()
                child = os.stat(d, dir_fd=fd, follow_symlinks=False)
                b.need(stat.S_ISDIR(child.st_mode) and child.st_dev == root_id.st_dev and
                       rel in manifest["directories"], "unexpected staging directory")
                dirs.add(rel)
            for n in names:
                p = current/n
                rel = p.relative_to(root).as_posix()
                b.need(rel in manifest["files"], "unexpected staging file")
                rec = manifest["files"][rel]
                with safe.regular(p, rec["bytes"]) as (f, st):
                    b.need(st.st_uid == os.geteuid() and st.st_dev == root_id.st_dev and
                           stat.S_IMODE(st.st_mode) == rec["mode"] and
                           git.identity(f.read(rec["bytes"]+1)) == ident(rec),
                           "staged identity")
                seen.add(rel)
    b.need(seen == set(manifest["files"]) and dirs == set(manifest["directories"]),
           "complete staged inventory")
    for path, expected in directory_ids.items():
        checkpoint()
        with safe.directory(path) as fd:
            st = os.fstat(fd)
            b.need((st.st_dev, st.st_ino) == expected and
                   st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o755,
                   "staged directory replaced")
    b.need(directory_ids.get(root) == (root_id.st_dev, root_id.st_ino),
           "staged root replaced")
