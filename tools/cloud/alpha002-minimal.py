#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Inactive, private reference-derived Alpha002 lane; trusted disposable host.

The signed provisioning recipe, private approval/receipt transport and actual
resource fit must be reviewed separately. No acquisition or delivery adapter
is implemented here. Never use an advanced session or its authority.
"""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import resource
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
BASE = "a4d96b18fba781cbcbd27ecfe96a11d1b59e4418"
REPO = "Ooonana/ooonana-kindle"
OWNER = 155229451
WORKFLOW = ".github/workflows/alpha002-minimal.yml"
AUTHORITY = "tools/rom/manifests/alpha002-minimal-authority.json"
PORT = Path("/mnt/port")
SHARE = Path("/mnt/build-share")
SCRATCH = SHARE / "minimal-scratch"
TOOLS = SHARE / "minimal-tools"
STATE = Path("/run/alpha002-minimal")
PROVISION = Path("/run/alpha002-minimal-provision.json")
CAPS = {"preview": 360, "control": 720, "alpha-002": 1080}
MIB = 1 << 20
ORIGINAL = "968ca8e2b358107a17757770f80cc4291809d9bda0657753b6b5c3e5de74371a"
PACKED = "497fc91910211839f83d1bff711ad05325fb6ad2778bcdd973feba58f054fc1f"
ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": "/nonexistent",
       "LC_ALL": "C", "LANG": "C", "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1",
       "PYTHONNOUSERSITE": "1", "PW3_KERNEL_JOBS": "2",
       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_OPTIONAL_LOCKS": "0"}
# Even removal of the workflow predicate is not a private delivery decision.
EXECUTION_ENABLED = False

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def shape(value, keys):
    need(type(value) is dict and set(value) == set(keys), "minimal record shape")

def pin(value, size=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{%d}" % size, value) is not None

def number(value):
    return type(value) is int and value > 0

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def sha(data):
    return hashlib.sha256(data).hexdigest()

def digest(value):
    return sha(canonical(value))

def read_json(raw):
    need(0 < len(raw) <= 2*MIB, "minimal JSON bound")
    def pairs(items):
        result = {}
        for k, v in items:
            need(k not in result, "duplicate minimal JSON key")
            result[k] = v
        return result
    return json.loads(raw, object_pairs_hook=pairs)

def authority(raw):
    value = read_json(raw)
    shape(value, ("schema", "kind", "recipes"))
    need(type(value["schema"]) is int and value["schema"] == 1 and
         value["kind"] == "alpha002-minimal-authority" and type(value["recipes"]) is list and
         len(value["recipes"]) <= 8, "minimal authority")
    need(len({digest(r) for r in value["recipes"]}) == len(value["recipes"]), "duplicate recipe")
    return value

def outputs(value):
    shape(value, ("asset_sha256", "preview_sha256", "pixel_sha256",
                  "normalized_svg_sha256", "preview_bytes"))
    need(all(pin(v) for k, v in value.items() if k != "preview_bytes") and
         number(value["preview_bytes"]) and value["preview_bytes"] <= 2*MIB,
         "minimal preview outputs")

def prior_record(value, stage, grant):
    shape(value, ("stage", "checkout", "recipe_sha256", "rights_sha256", "run", "job",
                  "receipt_sha256", "outputs", "control"))
    need(value["stage"] == stage and value["checkout"] == grant["checkout"] and
         value["recipe_sha256"] == grant["recipe_sha256"] and
         value["rights_sha256"] == grant["rights_sha256"] and
         number(value["run"]) and number(value["job"]) and value["run"] != grant["run"] and
         pin(value["receipt_sha256"]), "minimal prior approval identity")
    outputs(value["outputs"])
    if stage == "preview":
        need(value["control"] is None, "preview has no package")
    else:
        shape(value["control"], ("raw_sha256", "packed_sha256", "qemu_checks", "preview_receipt_sha256"))
        need(type(value["control"]["qemu_checks"]) is int and
             value["control"] == {"raw_sha256": ORIGINAL, "packed_sha256": PACKED,
             "qemu_checks": 15, "preview_receipt_sha256": grant["preview"]["receipt_sha256"]} and
             value["outputs"] == grant["preview"]["outputs"] and
             value["run"] != grant["preview"]["run"], "minimal same-checkout control")

def admit(document, grant, checkout, stage, run, now):
    shape(grant, ("checkout", "stage", "run", "recipe_sha256", "rights_sha256",
                  "expires", "preview", "control"))
    need(stage in CAPS and pin(checkout, 40) and grant["checkout"] == checkout and
         grant["stage"] == stage and number(run) and type(grant["run"]) is int and
         grant["run"] == run and pin(grant["recipe_sha256"]) and pin(grant["rights_sha256"]) and
         type(grant["expires"]) is int and now < grant["expires"] <= now+CAPS[stage],
         "minimal exact stage grant")
    recipes = [r for r in document["recipes"] if digest(r) == grant["recipe_sha256"]]
    need(len(recipes) == 1, "minimal recipe not approved")
    if stage == "preview":
        need(grant["preview"] is None and grant["control"] is None, "preview has no prior stage")
    else:
        prior_record(grant["preview"], "preview", grant)
        if stage == "control":
            need(grant["control"] is None, "control has no prior control")
        else:
            prior_record(grant["control"], "control", grant)
    return recipes[0]

def checked_file(path, record):
    shape(record, ("bytes", "sha256"))
    need(number(record["bytes"]) and record["bytes"] <= 256*MIB and pin(record["sha256"]),
         "minimal host file record")
    p = Path(path)
    need(p.is_absolute() and p.resolve(strict=True) == p, "minimal canonical host file")
    for parent in p.parents:
        st = parent.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
             "minimal immutable host ancestry")
    with os.fdopen(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022 and
             st.st_size == record["bytes"], "minimal immutable host file")
        h = hashlib.file_digest(f, "sha256").hexdigest()
        after = os.fstat(f.fileno())
        current = p.stat()
        need(h == record["sha256"] and
             (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) ==
             (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) and
             (current.st_dev, current.st_ino) == (st.st_dev, st.st_ino), "minimal host file digest")

def host_roles():
    return {"python": str(Path("/usr/bin/python3").resolve()),
            "git": str(Path("/usr/bin/git").resolve()),
            "rsvg-convert": str(Path("/usr/bin/rsvg-convert").resolve()),
            "convert": str(Path("/usr/bin/convert").resolve()),
            "fc-match": str(Path("/usr/bin/fc-match").resolve()),
            "observer": str(TOOLS/"observer.so"), "fontconfig": str(TOOLS/"fontconfig.xml"),
            "magick_policy": str(TOOLS/"policy.xml"),
            "DejaVuSans.ttf": "/fonts/DejaVuSans.ttf",
            "DejaVuSans-Bold.ttf": "/fonts/DejaVuSans-Bold.ttf"}

def command(argv, end, capture=False):
    left = end-time.monotonic()
    need(left > 0, "minimal host deadline")
    return subprocess.run([str(x) for x in argv], check=True, env=ENV,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=left).stdout

def git(root, end, *args):
    return command(["/usr/bin/git", "-c", "safe.directory="+str(root), "-C", root, *args], end, True)

def checkout_check(root, checkout, end):
    need(git(root, end, "rev-parse", "HEAD").strip().decode() == checkout and
         not git(root, end, "status", "--porcelain", "--untracked-files=all", "--ignored"),
         "minimal clean exact checkout")
    git(root, end, "merge-base", "--is-ancestor", BASE, "HEAD")

def verify_host(recipe, stage, end):
    # An approved prospective inventory is required; this is a trusted VM
    # readback, not a signature verifier or a hostile-host attestation.
    shape(recipe, ("base", "packages", "host_files", "render_roles", "signed_receipt_sha256"))
    need(recipe["base"] == BASE and pin(recipe["signed_receipt_sha256"]) and
         recipe["render_roles"] == host_roles(), "minimal reviewed render roles")
    files = recipe["host_files"]
    need(type(files) is dict and 0 < len(files) <= 4096 and
         set(host_roles().values()) <= set(files), "minimal host closure")
    required = ["/usr/bin/dpkg-query", "/usr/bin/git", "/usr/bin/mount", "/usr/bin/umount",
                "/usr/bin/unshare", "/usr/bin/setpriv", "/usr/bin/python3"]
    if stage != "preview":
        required += ["/usr/bin/zstd", "/usr/sbin/debugfs", "/usr/sbin/e2fsck",
                     "/usr/bin/arm-linux-gnueabi-readelf", "/usr/bin/arm-linux-gnueabi-gcc",
                     "/usr/bin/arm-linux-gnueabi-ar", "/usr/bin/arm-linux-gnueabi-ranlib",
                     "/usr/bin/make", "/usr/bin/qemu-arm-static",
                     "/home/builder/toolchains/musl-arm/bin/musl-gcc"]
    need({str(Path(p).resolve(strict=True)) for p in required} <= set(files), "minimal required tool pins")
    total = 0
    for path, record in sorted(files.items()):
        need(time.monotonic() < end, "minimal host inventory deadline")
        checked_file(path, record)
        total += record["bytes"]
        need(total <= 1024*MIB, "minimal host inventory bound")
    checked_file(str(PROVISION), {"bytes": PROVISION.stat().st_size,
                                "sha256": recipe["signed_receipt_sha256"]})
    packages = recipe["packages"]
    minimum = {"fontconfig", "fonts-dejavu-core", "imagemagick", "librsvg2-bin"}
    if stage != "preview":
        minimum |= {"gcc-arm-linux-gnueabi", "binutils-arm-linux-gnueabi", "make",
                    "qemu-user-static", "zstd", "e2fsprogs", "python3-pil"}
    need(type(packages) is dict and minimum <= set(packages) and len(packages) <= 256,
         "minimal reviewed package inventory")
    for name, version in sorted(packages.items()):
        need(re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", name) and type(version) is str and
             re.fullmatch(r"[A-Za-z0-9.+:~_-]+", version), "minimal package pin")
        actual = command(["/usr/bin/dpkg-query", "-W", "-f=${Version}", name], end, True)
        need(actual.decode() == version, "minimal signed provision version readback")
    need(os.statvfs("/fonts").f_flag & os.ST_RDONLY and
         {p.name for p in Path("/fonts").iterdir()} == {"DejaVuSans.ttf", "DejaVuSans-Bold.ttf"},
         "minimal readonly fonts")
    need(os.path.ismount(SCRATCH) and not list(SCRATCH.iterdir()), "minimal dedicated empty scratch")
    st = os.statvfs(SCRATCH)
    maximum = 64*MIB if stage == "preview" else 6*(1<<30)
    minimum_free = 60*MIB if stage == "preview" else 5*(1<<30)
    need(minimum_free <= st.f_bavail*st.f_frsize <= st.f_blocks*st.f_frsize <= maximum and
         0 < st.f_files <= 262144, "minimal scratch capacity")

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def api(token, suffix, end):
    need(time.monotonic() < end, "minimal admission deadline")
    req = urllib.request.Request("https://api.github.com/repos/"+REPO+suffix,
                                 headers={"Authorization": "Bearer "+token,
                                          "Accept": "application/vnd.github+json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(req, timeout=min(15, end-time.monotonic())) as response:
        return read_json(response.read(2*MIB+1))

def run_record(token, run, stage, checkout, end, prior=None):
    record = api(token, "/actions/runs/"+str(run), end)
    need(record["id"] == run and record["event"] == "workflow_dispatch" and
         record["run_attempt"] == 1 and record["head_branch"] == "main" and record["head_sha"] == checkout and
         record["head_repository"]["full_name"] == REPO and record["repository"]["id"] == 1473245948 and
         record["actor"]["id"] == OWNER and record["triggering_actor"]["id"] == OWNER and
         record["path"] in (WORKFLOW, WORKFLOW+"@main"), "minimal actual run identity")
    jobs = api(token, "/actions/runs/"+str(run)+"/attempts/1/jobs?per_page=100", end)
    need(jobs["total_count"] == 1 and len(jobs["jobs"]) == 1, "minimal one job")
    job = jobs["jobs"][0]
    need(job["name"] == "Minimal "+stage and job["head_sha"] == checkout and
         job["labels"] == ["ubuntu-24.04"], "minimal job identity")
    need(api(token, "/actions/runs/"+str(run)+"/artifacts?per_page=1", end)["total_count"] == 0,
         "minimal zero retention")
    if prior is None:
        need(record["status"] == job["status"] == "in_progress", "minimal actual running job")
    else:
        need(job["id"] == prior["job"] and record["status"] == job["status"] == "completed" and
             record["conclusion"] == job["conclusion"] == "success", "minimal successful prior job")
    return record

def builder_pids(uid):
    found = []
    for path in Path("/proc").iterdir():
        if path.name.isdecimal():
            try:
                row = next(s for s in (path/"status").read_text().splitlines() if s.startswith("Uid:"))
                if uid in [int(x) for x in row.split()[1:]]:
                    found.append(int(path.name))
            except (FileNotFoundError, ProcessLookupError, StopIteration):
                pass
    return found

def hosted():
    need(os.geteuid() == 0 and os.environ.get("GITHUB_ACTIONS") == "true" and
         os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and os.uname().machine == "x86_64" and
         os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_ACTOR_ID") == str(OWNER) and
         os.environ.get("GITHUB_RUN_ATTEMPT") == "1", "minimal hosted owner")
    stage, checkout = os.environ["MINIMAL_STAGE"], os.environ["EXPECTED_SHA"]
    need(stage in CAPS and pin(checkout, 40) and checkout == os.environ["GITHUB_SHA"], "minimal checkout")
    run = int(os.environ["GITHUB_RUN_ID"])
    end = int(time.monotonic())+CAPS[stage]-30
    checkout_check(ROOT, checkout, end)
    grant = read_json(os.environ.pop("MINIMAL_GRANT").encode())
    recipe = admit(authority((ROOT/AUTHORITY).read_bytes()), grant, checkout, stage, run, int(time.time()))
    token = os.environ.pop("MINIMAL_API_TOKEN")
    current = run_record(token, run, stage, checkout, end)
    active = api(token, "/actions/runs?event=workflow_dispatch&per_page=100", end)
    need(active["total_count"] <= 100 and
         [r["id"] for r in active["workflow_runs"] if r["status"] != "completed"] == [run],
         "minimal exclusive manual run")
    need(api(token, "/git/ref/heads/main", end)["object"]["sha"] == checkout, "minimal current main")
    previous = None
    for name in ("preview", "control"):
        prior = grant[name]
        if prior is not None:
            observed = run_record(token, prior["run"], name, checkout, end, prior)
            need(observed["updated_at"] < current["created_at"] and
                 (previous is None or previous < observed["created_at"]), "minimal prior chronology")
            previous = observed["updated_at"]
    del token
    end = min(end, int(time.monotonic())+grant["expires"]-int(time.time()))
    verify_host(recipe, stage, end)
    account = pwd.getpwnam("builder")
    need(account.pw_uid > 0 and not builder_pids(account.pw_uid), "minimal dedicated builder")
    need(SCRATCH.stat().st_uid == account.pw_uid and stat.S_IMODE(SCRATCH.stat().st_mode) == 0o700 and
         PORT.is_dir() and not PORT.is_symlink() and not os.path.ismount(PORT) and not list(PORT.iterdir()),
         "minimal prepared host paths")
    STATE.mkdir(mode=0o755)
    mounted = False
    try:
        state = {"grant": grant, "recipe": recipe, "end": end}
        with (STATE/"approved.json").open("xb") as stream:
            stream.write(canonical(state))
        (STATE/"approved.json").chmod(0o444)
        command(["/usr/bin/mount", "--bind", ROOT, PORT], end)
        mounted = True
        command(["/usr/bin/mount", "-o", "remount,bind,ro", PORT], end)
        command(["/usr/bin/unshare", "--net", "--", "/usr/bin/setpriv",
                 "--reuid="+str(account.pw_uid), "--regid="+str(account.pw_gid), "--clear-groups",
                 "--no-new-privs", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all",
                 "/usr/bin/python3", "-I", "-B", PORT/"tools/cloud/alpha002-minimal.py", "--worker"], end)
    finally:
        # Dedicated UID only; no concurrent builder job. Catchable failure
        # must not be accepted; disposable VM loss is not a cleanup proof.
        cleanup_end = time.monotonic()+15
        while builder_pids(account.pw_uid) and time.monotonic() < cleanup_end:
            for pid in builder_pids(account.pw_uid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            time.sleep(0.1)
        try:
            need(not builder_pids(account.pw_uid), "minimal surviving builder")
            need(not list(SCRATCH.iterdir()), "minimal scratch residue")
        finally:
            try:
                if mounted:
                    command(["/usr/bin/umount", PORT], cleanup_end)
            finally:
                (STATE/"approved.json").unlink(missing_ok=True)
                STATE.rmdir()
    checkout_check(ROOT, checkout, end)
    verify_host(recipe, stage, end)

def load_static():
    spec = importlib.util.spec_from_file_location("minimal_static_leaves", ROOT/"tools/cloud/alpha002-static.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module

def file_write(safe, path, data):
    with safe.exclusive_file(path) as stream:
        stream.write(data)

def package(s, mods, stage, checkout, plan, epoch, files, approved, work, runner):
    safe, packaging, delivery, helper, rom, obs = (mods[k] for k in (
        "alpha002_inputs", "alpha002_packaging", "alpha002_delivery", "reference",
        "edit_image", "alpha002_observation"))
    for role, name, cap in (("ca", "cacert.pem", 2*MIB), ("zstd_archive", "zstd.tar.gz", 16*MIB)):
        src = Path(s.BUILD_ROLES[role])
        rec = safe.file_digest(src, cap)
        need(rec["sha256"] == s.FIXED_INPUTS[role][1], "minimal locked build input")
        safe.snapshot(src, work/name, rec["bytes"], rec["sha256"])
    original, packed, base, bindings, original_data, record, data_sha = packaging.verify_reference_pair(
        s.REFERENCE_DIR, work, helper)
    boot = helper.boot_hash(base, work/"boot-original")
    modules = helper.module_hashes(base, work/"modules-original")
    need(boot == record["release_fields"]["boot_image_sha256"] == s.BOOT, "minimal original ART")
    image, raw, raw_sha = None, base, s.ORIGINAL
    version, incremental = "phase4-"+checkout[:12]+"-control", "eng.builde.20261104.042050"
    if stage == "alpha-002":
        raw, image = s._compose_image(mods, base, files["sleep-en.pgm"], approved, work)
        raw_sha = image["raw_sha256"]
        need(helper.boot_hash(raw, work/"boot-final") == boot and
             helper.module_hashes(raw, work/"modules-final") == modules, "minimal unchanged ART/modules")
        version, incremental = packaging.version(checkout, plan), s.INCREMENTAL
    need(helper.launcher.build_incremental(raw, raw_sha) == incremental, "minimal incremental")
    manifest = helper.emit_manifest(raw, raw_sha, bindings/"data-template.img.zst", data_sha,
                                    boot, version, epoch, work/"payload",
                                    original_packed=packed if stage == "control" else None)
    system = manifest["files"]["system"]
    if stage == "control":
        need(system["sha256"] == helper.b.PACKED_SHA and system["bytes"] == helper.b.PACKED_SIZE,
             "minimal unchanged control payload")
    check = work/"payload-check.raw"
    need(helper.bounded_unpack(work/"payload"/system["name"], check, s.RAW, raw_sha) == raw_sha,
         "minimal roundtrip")
    check.unlink()
    conf = helper.b.fields(original_data["pw3-preinit-original.conf"].decode())
    conf.update(system_sha256=raw_sha, system_size=str(s.RAW))
    confpath = work/"pw3-preinit.conf"
    file_write(safe, confpath, original_data["pw3-preinit-original.conf"] if stage == "control" else
               "".join(k+"="+v+"\n" for k, v in conf.items()).encode())
    fonts = work/"fonts"
    fonts.mkdir(mode=0o700)
    for name, expected in packaging.FONTS.items():
        helper.dump(base, "/fonts/"+name, fonts/name)
        need(safe.file_digest(fonts/name, 64*MIB)["sha256"] == expected, "minimal original font")
    # The reviewed signed preparation must build the pinned musl wrapper
    # from source; the unpacker and both launchers are built here.
    commands = s.build_diagnostic_argv(work, str(ROOT), sys.executable, stage, version)[:2]
    launch = [sys.executable, "-B", ROOT/"boot/build_launcher.py", "--reference-launcher", original,
              "--module", bindings, "--kernel", bindings/"zImage", "--public-initramfs",
              bindings/"public-initramfs.cpio.gz", "--cmdline", bindings/"cmdline.txt",
              "--preinit-conf", confpath, "--data", "android/data.img:1879048192",
              "--name", "Readom.sh", "--title", "Readom", "--installer", work/"payload",
              "--screens", work/"screens", "--system-image", raw, "--release-url",
              "https://github.com/Ooonana/ooonana-kindle/releases/download/"+version,
              "--ca-bundle", work/"cacert.pem", "--zstd-archive", work/"zstd.tar.gz",
              "--readelf", s.BUILD_ROLES["readelf"]]
    commands.extend(launch+["--output", work/name] for name in ("launcher", "repeat"))
    for argv in commands:
        runner.call(argv, ROOT)
    binary = work/"unpack/pw3-unpack"
    unpacker = safe.file_digest(binary, 16*MIB)
    unpack_receipt = safe.json_bytes(safe.read(work/"unpack/build-result.json", MIB))
    sources = {p: safe.file_digest(ROOT/p, MIB)["sha256"] for p in obs.UNPACK_SOURCES}
    obs.unpack_sources(unpack_receipt["sources_sha256"], sources)
    manifest_bytes = safe.read(work/"payload/manifest.json", MIB)
    def payload_ids():
        need(safe.read(work/"payload/manifest.json", MIB) == manifest_bytes and
             safe.json_bytes(manifest_bytes) == manifest, "minimal QEMU manifest")
        result = {}
        for entry in manifest["files"].values():
            rec = safe.file_digest(work/"payload"/entry["name"], s.PACKAGE_CAP)
            need(rec == {k: entry[k] for k in ("bytes", "sha256")}, "minimal QEMU payload")
            result[entry["name"]] = rec
        return result
    before = payload_ids()
    qemu = work/"qemu-unpack"
    qemu.mkdir(mode=0o700)
    test = [sys.executable, "-B", ROOT/"installer/unpack/test_unpack.py", binary,
            "--payload", work/"payload", "--scratch", qemu]
    commands.append(test)
    for p in (work/"payload").iterdir():
        p.chmod(0o400)
    binary.chmod(0o500)
    log = s.public_qemu_log(delivery, runner.call(test, ROOT, cap=MIB), manifest)
    qemu_result = delivery.qemu_log(log, manifest)
    after = payload_ids()
    need(before == after and safe.file_digest(binary, 16*MIB) == unpacker and not list(qemu.iterdir()),
         "minimal QEMU posthash/cleanup")
    identity, receipt, fields = s.verify_compiled(mods, work, manifest, original_data, record, raw, raw_sha, incremental)
    for path, role in ((original, "reference_launcher"), (packed, "reference_packed"),
                       (work/"cacert.pem", "ca"), (work/"zstd.tar.gz", "zstd_archive")):
        size, expected = s.FIXED_INPUTS[role]
        rec = safe.file_digest(path, size or 16*MIB)
        need(rec["sha256"] == expected and (size is None or rec["bytes"] == size), "minimal input recheck")
    rom.checked(base, s.RAW, s.ORIGINAL)
    if stage == "alpha-002":
        with tempfile.TemporaryDirectory(dir=work, prefix="verify-final-") as name:
            result = mods["alpha002_compose"].verify_composition(
                base, work/"alpha001.raw", raw, safe.json_bytes(safe.read(ROOT/s.ALPHA_MANIFEST, 16384)),
                files["sleep-en.pgm"], Path(name), approved["asset_sha256"])
            need(result == image, "minimal final dual-base verification")
    diagnostics = []
    for argv in commands:
        matches = [r for r in runner.trace if r["argv"] == [str(a) for a in argv]]
        need(len(matches) == 1 and matches[0]["exit"] == 0, "minimal direct command evidence")
        diagnostics.append({"argv": [str(a).replace(str(work), "/scratch/stage").replace(str(ROOT), "/repo")
                                      for a in argv], "exit": 0, "stdout_sha256": matches[0]["stdout_sha256"]})
    evidence = {"schema": 1, "kind": "alpha002-static-reference-worker-package", "stage": stage,
                "checkout": checkout, "image": image, "raw_sha256": raw_sha, "manifest": manifest,
                "reference_bindings": record, "kernel_modules": modules, "launcher_receipt": receipt,
                "compiled_release_identity": identity, "compiled_release_fields": fields,
                "unpacker": unpacker, "unpack_receipt": unpack_receipt, "qemu": qemu_result,
                "qemu_payloads": before, "qemu_post_payloads": after, "qemu_post_unpacker": unpacker,
                "qemu_log_base64": base64.b64encode(log).decode(),
                "manifest_base64": base64.b64encode(manifest_bytes).decode(),
                "preinit_base64": base64.b64encode(safe.read(confpath, 16384)).decode(), "artwork": approved,
                "commands": {"kind": "bounded-direct-diagnostic-only", "records": diagnostics},
                "aosp_compiled": False, "kernel_compiled": False, "hardware_verified": False,
                "production_authorized": False, "installable": False}
    target = work/(version+"-NOT-A-RELEASE.zip")
    try:
        archive = s.final_zip(safe, delivery, work, manifest, evidence)
        summary = {"raw_sha256": raw_sha, "packed_sha256": system["sha256"],
                   "launcher_sha256": receipt["launcher_sha256"], "zip_sha256": archive["sha256"],
                   "zip_bytes": archive["bytes"], "qemu_checks": qemu_result["checks"],
                   "incremental": incremental, "installer_bound": True,
                   "hardware_verified": False, "production_authorized": False}
        s.verify_package_evidence(mods, evidence, summary, stage, checkout, s.digest(plan), approved, sources)
        s.verify_archive_evidence(evidence, archive, summary)
        need(safe.file_digest(target, s.PACKAGE_CAP) == {"bytes": archive["bytes"], "sha256": archive["sha256"]},
             "minimal final ZIP readback")
        runner.remaining(CAPS[stage])
    finally:
        # No staging, disclosure, returned binary, or artifact transport.
        target.unlink(missing_ok=True)

def worker():
    need(ROOT == PORT and os.geteuid() != 0 and sys.flags.optimize == 0 and sys.dont_write_bytecode and
         os.statvfs(ROOT).f_flag & os.ST_RDONLY and os.statvfs("/fonts").f_flag & os.ST_RDONLY,
         "minimal readonly unprivileged worker")
    status = Path("/proc/self/status").read_text()
    need(re.search(r"(?m)^NoNewPrivs:\s+1$", status) and
         all(re.search(r"(?m)^"+k+r":\s+0+$", status) for k in ("CapEff", "CapPrm", "CapBnd", "CapAmb", "CapInh")) and
         all(row.split(":")[0].strip() == "lo" for row in Path("/proc/net/dev").read_text().splitlines()[2:]),
         "minimal offline worker")
    state_path = STATE/"approved.json"
    st = state_path.stat()
    need(st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o444 and not state_path.is_symlink(),
         "minimal host handoff")
    state = read_json(state_path.read_bytes())
    shape(state, ("grant", "recipe", "end"))
    grant, recipe, end = state["grant"], state["recipe"], state["end"]
    stage, checkout = grant["stage"], grant["checkout"]
    need(recipe == admit(authority((ROOT/AUTHORITY).read_bytes()), grant, checkout, stage,
                         grant["run"], int(time.time())) and time.monotonic() < end, "minimal worker grant")
    os.environ.clear()
    os.environ.update(ENV)
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2*(1<<30), 2*(1<<30)))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    s = load_static()
    for name, expected in s.FIXED_SOURCE_BLOBS.items():
        raw = (ROOT/name).read_bytes()
        need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest() == expected,
             "minimal frozen source blob")
    mods = s.load_helpers()
    safe = mods["alpha002_inputs"]
    plan = safe.json_bytes(safe.read(ROOT/s.PLAN, 16384))
    need(plan == mods["alpha002_compose"].expected_plan(), "minimal exact composition plan")
    safe.private_directory(SCRATCH)
    need(not list(SCRATCH.iterdir()), "minimal empty worker scratch")
    # Genuine independent approved render inventory, not an advanced session.
    render = {"render_roles": recipe["render_roles"], "render_files": recipe["host_files"],
              "source_files": {s.CONTRACT: safe.file_digest(ROOT/s.CONTRACT, 16384)}}
    with tempfile.TemporaryDirectory(dir=SCRATCH, prefix="stage-") as name:
        work = Path(name)
        tmp = work/"tmp"
        tmp.mkdir(mode=0o700)
        home = work/"home"
        home.mkdir(mode=0o700)
        os.environ["HOME"] = str(home)
        os.environ["TMPDIR"] = str(tmp)
        tempfile.tempdir = str(tmp)
        runner = s.Runner(end, dict(os.environ))
        try:
            files, ids, _faces = s._render_twice(mods, render, runner, work)
            if stage != "preview":
                approved = grant["preview"]["outputs"]
                need(ids == approved, "minimal exact approved rerender")
                epoch = int(git(ROOT, end, "show", "-s", "--format=%ct", "HEAD"))
                package(s, mods, stage, checkout, plan, epoch, files, approved, work, runner)
            runner.remaining(CAPS[stage])
            need(int(time.time()) < grant["expires"], "minimal expired stage")
        finally:
            tempfile.tempdir = None
    need(not list(SCRATCH.iterdir()), "minimal final scratch cleanup")

def main():
    # Private receipt transport and signed provisioning are deliberately
    # unimplemented. A separate reviewed activation must change this denial.
    need(EXECUTION_ENABLED, "minimal source only; execution denied")
    need(sys.argv[1:] in (["--hosted"], ["--worker"]), "minimal fixed entry")
    def interrupted(_signum, _frame):
        raise InterruptedError("minimal stage interrupted")
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, interrupted)
    if sys.argv[1] == "--hosted":
        hosted()
    else:
        worker()

if __name__ == "__main__":
    try:
        main()
    except Exception:
        # No inherited diagnostic stream or private binary disclosure.
        sys.stderr.write("Alpha002 minimal stage denied or failed\n")
        sys.exit(1)
