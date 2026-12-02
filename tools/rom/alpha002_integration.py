# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Offline contract for the next preview provider. No live authority.

Every validator here checks consistency of supplied review/capture records.
It cannot authenticate their producer, obtain GitHub approval, verify a
signature, mount a runtime, impose a kernel quota or observe a renderer.
No success value from this module is permission to execute project code.
The actual independently reviewed provider/bootstrap/watchdog is absent.
"""
import base64
import re

import alpha002_boundary as b
import alpha002_admission as native

MIB = 1 << 20
SECOND = 10**9
# The existing disabled workflow has a five-minute timeout. 480 seconds is
# only a proposed review ceiling, never an executable budget.
CURRENT_JOB_SECONDS = 300
PHASES = (("admission", 30), ("transfer", 120), ("seal", 90),
          ("preview", 100), ("preview_cleanup", 20), ("outer_cleanup", 60))
PROOFS = frozenset(("bootstrap", "host_startup", "github_transport",
                    "git_transport_fsck", "ubuntu_signed_index", "archive_members",
                    "runner_files", "loader_resolution", "observer_build",
                    "effective_policy", "outer_boundary", "handoff_protocol",
                    "capture_protocol", "cleanup_protocol"))
OUTPUTS = ("sleep-en.pgm", "sleep-preview.png", "sleep-normalized.svg")
METADATA = ("preview-output-identities", "resource-summary", "cleanup-summary",
            "evidence-digests")
RESOURCES = ("pool", "stage", "root", "manifest", "state", "scratch",
             "trace", "worker_cgroup", "outer_cgroup", "children", "mounts")
IDENTITY = ("checkout", "ancestor", "workflow_blob", "run_id", "job_id", "attempt")


def require_live_provider():
    # No injectable callback, boolean, synthetic record or self-hash is an
    # operational provider. The disabled workflow must not bypass this gate.
    raise ValueError("HOLD: runtime provider unavailable: independently authenticated preview provider unavailable")


def shape(value, keys, label):
    b.need(type(value) is dict and set(value) == set(keys), label)


def integer(value, low=0, high=None):
    return type(value) is int and low <= value and (high is None or value <= high)


def digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def raw_pin(raw, limit):
    b.need(type(raw) is bytes and 0 < len(raw) <= limit, "bounded evidence bytes")
    return {"bytes": len(raw), "sha256": b.sha(raw)}


def canonical(raw, limit):
    raw_pin(raw, limit)
    value = b.strict_json(raw)
    b.need(b.canonical_bytes(value) == raw, "exact canonical review bytes")
    return value


def scope_digest(record):
    b.need(type(record) is dict and type(record.get("schema")) is int and
           record["schema"] == 2 and record.get("stage") == "preview",
           "HOLD: versioned preview review required")
    return b.sha(b.canonical_bytes(record))


def review_admission(record, observed, recipe_raw, manifest_raw, provider_raw,
                     proofs, metadata_raw, plan_raw, environment_raw, rights_raw):
    """Pure pre-root binding contract; not authenticated API/provider access.

    Actual bootstrap must authenticate all inputs independently before using
    any project module. Never use this return value as a live admission.
    """
    import alpha002_provision as p
    binding_sha = scope_digest(record)
    shape(observed, ("run", "jobs", "workflow", "environment", "history",
                     "branches", "admitted_at"), "exact API observation")
    b.need(len(b.canonical_bytes(record)) <= 16384 and
           len(b.canonical_bytes(observed)) <= 2*MIB and
           observed["branches"] == ["main"], "admission observation scope")
    native.run_scope(record, observed["run"], observed["jobs"], observed["workflow"],
                     observed["environment"], observed["history"], observed["admitted_at"])
    approved = {key: record[key] for key in (*IDENTITY, "recipe_sha256")}
    approved["manifest_sha256"] = record["runtime_manifest_sha256"]
    recipe, manifest = p.bindings(recipe_raw, manifest_raw, approved)
    p.manifest_shape(manifest)
    p.consumer_caps(manifest)
    b.need(record["supervisor_sha256"] ==
           manifest["files"]["repo/tools/rom/alpha002_supervisor.py"]["sha256"],
           "approved supervisor source identity")
    b.need(record["limits_sha256"] == b.sha(b.canonical_bytes(recipe["limits"])),
           "approved resource limits")
    for raw, key, path, cap, canonical_hash in (
            (plan_raw, "plan_sha256", "repo/tools/rom/manifests/alpha-002-composition.json",
             16384, True),
            (environment_raw, "environment_sha256", "inputs/environment.json", MIB, True),
            (rights_raw, "public_log_review_sha256", "inputs/public-log-review.json", 16384, False)):
        pin = raw_pin(raw, cap)
        value = b.strict_json(raw)
        b.need(p.ident(manifest["files"][path]) == pin and
               record[key] == (b.sha(b.canonical_bytes(value)) if canonical_hash else pin["sha256"]),
               "admitted exact input bytes")
    env = b.strict_json(environment_raw)
    b.need(env["source_commit"] == record["ancestor"], "reviewed source ancestor binding")
    rights = b.strict_json(rights_raw)
    b.need(b.same(rights, {"kind": "owner-public-preview-log-review",
                           "issuer_id": native.OWNER, "checkout": record["checkout"],
                           "outputs": list(OUTPUTS), "public_log_approved": True,
                           "distribution_approved": False,
                           "retention_until_unix": record["log_retention_until_unix"]}),
           "exact preview rights")
    provider = canonical(provider_raw, MIB)
    shape(provider, ("kind", "scope", "recipe_sha256", "manifest_sha256", "proofs"),
          "exact provider evidence index")
    b.need(provider["kind"] == "alpha002-provider-review" and
           b.same(provider["scope"], {k: record[k] for k in IDENTITY}) and
           provider["recipe_sha256"] == record["recipe_sha256"] and
           provider["manifest_sha256"] == record["runtime_manifest_sha256"] and
           b.sha(provider_raw) == record["provider_evidence_sha256"],
           "owner-bound provider index")
    shape(proofs, PROOFS, "complete independent provider evidence")
    shape(provider["proofs"], PROOFS, "complete reviewed proof index")
    total = 0
    for key in PROOFS:
        actual = raw_pin(proofs[key], MIB)
        total += actual["bytes"]
        b.need(b.same(provider["proofs"][key], actual), "provider proof bytes")
    b.need(total <= 8*MIB and b.sha(proofs["bootstrap"]) == record["bootstrap_sha256"],
           "provider evidence bound/bootstrap identity")
    metadata = canonical(metadata_raw, 16384)
    b.need(b.sha(metadata_raw) == record["metadata_review_sha256"] and b.same(metadata, {
        "kind": "alpha002-owner-metadata-review", "issuer_id": native.OWNER,
        "checkout": record["checkout"], "run_id": record["run_id"], "job_id": record["job_id"],
        "retention_until_unix": record["log_retention_until_unix"],
        "disclosure": list(METADATA), "raw_trace": False, "raw_api": False,
        "distribution_approved": False}), "explicit minimal metadata review")
    # The real sealed state must fit the narrower consumer before handoff.
    state = {"record": record, "observed": observed, "checkout_root": "/repo",
             "scratch_parent": "/scratch",
             "git_sha256": manifest["files"]["usr/bin/git"]["sha256"],
             "observer_path": manifest["worker_roles"]["observer"],
             "observer_sha256": manifest["files"][manifest["worker_roles"]["observer"][1:]]["sha256"],
             "manifest_sha256": record["runtime_manifest_sha256"], "prior_acceptances": [],
             "recipe_sha256": record["recipe_sha256"], "ancestor": record["ancestor"],
             "provider_evidence_sha256": record["provider_evidence_sha256"]}
    b.need(len(b.canonical_bytes(state)) <= 2*MIB, "sealed worker state cap")
    return {"kind": "offline-preview-binding-review", "scope_sha256": binding_sha,
            "state_sha256": b.sha(b.canonical_bytes(state)),
            "provider_evidence_sha256": record["provider_evidence_sha256"]}


class TransportBudget:
    """Monotonic counters for a future trusted transport, not a downloader.

    Reserve every request before it is attempted; charge every received byte
    including headers, errors and partial results. No reset/retry credit.
    The provider must enforce these ceilings before buffering/ingestion.
    """
    CAPS = {"api": 32*MIB, "git": 256*MIB, "ubuntu": 128*MIB}

    def __init__(self):
        self.used = dict.fromkeys(self.CAPS, 0)
        self.api_requests = 0

    def begin(self, kind):
        b.need(kind in self.CAPS and self.remaining(kind) > 0, "transport exhausted")
        if kind == "api":
            b.need(self.api_requests < 32, "API request ceiling")
            self.api_requests += 1
        return self.remaining(kind)

    def remaining(self, kind):
        b.need(kind in self.CAPS, "unknown transport")
        return self.CAPS[kind]-self.used[kind]

    def charge(self, kind, count):
        b.need(integer(count, 0, self.remaining(kind)), "aggregate transport byte ceiling")
        self.used[kind] += count


def review_handoff(record, manifest_raw, seal, adopted, seal_end_ns, preview_start_ns):
    """Require matching independent seal/adoption identity, not perform a move."""
    scope = scope_digest(record)
    manifest = canonical(manifest_raw, 8*MIB)
    b.need(b.sha(manifest_raw) == record["runtime_manifest_sha256"],
           "exact handoff manifest bytes")
    keys = ("scope_sha256", "root", "dev", "ino", "uid", "mode",
            "manifest_sha256", "inventory_sha256", "host_sha256")
    shape(seal, keys, "seal observation")
    shape(adopted, (*keys, "mount_id", "mount_flags", "namespace_id",
                    "exclusive_evidence_sha256"), "adoption observation")
    b.need(seal["scope_sha256"] == scope and seal["manifest_sha256"] ==
           record["runtime_manifest_sha256"] and
           seal["inventory_sha256"] == b.sha(b.canonical_bytes(
               {"files": manifest["files"], "directories": manifest["directories"]})) and
           seal["host_sha256"] == b.sha(b.canonical_bytes(manifest["host_files"])) and
           integer(seal["dev"]) and integer(seal["ino"], 1) and
           type(seal["uid"]) is int and seal["uid"] == 0 and
           type(seal["mode"]) is int and seal["mode"] == 0o755 and
           type(seal["root"]) is str and
           re.fullmatch(r"/[A-Za-z0-9_./+@-]+/alpha002-stage-[A-Za-z0-9_-]+", seal["root"]) and
           all(part not in ("", ".", "..") for part in seal["root"][1:].split("/")),
           "exclusive root seal identity")
    b.need(adopted["root"] == "/opt/alpha002/preview-root" and
           b.same({k: adopted[k] for k in keys if k != "root"},
                  {k: seal[k] for k in keys if k != "root"}) and
           integer(adopted["mount_id"], 1) and integer(adopted["namespace_id"], 1) and
           adopted["mount_flags"] == ["nodev", "nosuid", "ro"] and
           digest(adopted["exclusive_evidence_sha256"]) and
           integer(seal_end_ns, 1) and integer(preview_start_ns, seal_end_ns),
           "exclusive immutable handoff")
    return b.sha(b.canonical_bytes({"seal": seal, "adopted": adopted,
                                      "seal_end_ns": seal_end_ns,
                                      "preview_start_ns": preview_start_ns}))


def review_resources(record, report):
    """Check observed aggregate accounting against stricter existing ceilings.

    Report authenticity, kernel controls and watchdog independence must be
    established by the provider; elapsed timestamps alone are not enforcement.
    """
    shape(report, ("scope_sha256", "start_ns", "deadline_ns", "start_unix", "ended_unix",
                   "phases", "transport", "api_requests", "initial_disk", "initial_inodes",
                   "residual_disk", "residual_inodes", "disk_peak", "inode_peak",
                   "scratch_peak", "scratch_inodes_peak", "outer", "worker"),
          "whole-job resource inventory")
    start, deadline = report["start_ns"], report["deadline_ns"]
    b.need(report["scope_sha256"] == scope_digest(record) and integer(start, 1) and
           integer(record["job_seconds"], 1, CURRENT_JOB_SECONDS) and
           integer(deadline, start+1, start+record["job_seconds"]*SECOND) and
           integer(report["start_unix"], 1) and
           integer(report["ended_unix"], report["start_unix"],
                   min(record["expires_unix"], report["start_unix"]+record["job_seconds"])),
           "whole-job deadline ceiling")
    phases = report["phases"]
    b.need(type(phases) is list and len(phases) == len(PHASES), "complete phase accounting")
    previous, gap = start, 0
    for phase, (name, cap) in zip(phases, PHASES):
        shape(phase, ("name", "start_ns", "end_ns"), "phase identity")
        a, z = phase["start_ns"], phase["end_ns"]
        b.need(phase["name"] == name and integer(a, previous, deadline) and
               integer(z, a, min(deadline, a+cap*SECOND)), "phase deadline")
        gap += a-previous
        previous = z
    preview, inner_cleanup, outer_cleanup = phases[-3:]
    b.need(gap <= 60*SECOND and
           inner_cleanup["end_ns"]-preview["start_ns"] <= 120*SECOND and
           inner_cleanup["start_ns"] <= preview["start_ns"]+100*SECOND and
           abs((report["ended_unix"]-report["start_unix"])*SECOND-(previous-start)) < SECOND and
           preview["end_ns"] <= deadline-80*SECOND and
           outer_cleanup["start_ns"] <= deadline-60*SECOND,
           "reserved independent cleanup time")
    shape(report["transport"], TransportBudget.CAPS, "complete transport accounting")
    b.need(integer(report["api_requests"], 0, 32) and
           all(integer(report["transport"][k], 0, cap)
               for k, cap in TransportBudget.CAPS.items()), "transport ceiling")
    for key, low, high in (("initial_disk", 4<<30, None), ("initial_inodes", 50000, None),
                           ("residual_disk", 1<<30, None), ("residual_inodes", 8192, None),
                           ("disk_peak", 0, 2<<30), ("inode_peak", 0, 40000),
                           ("scratch_peak", 0, 64*MIB), ("scratch_inodes_peak", 0, 4096)):
        b.need(integer(report[key], low, high), "actual storage/inode accounting")
    for key, memory, pids, cpu, elapsed in (
            ("outer", 2<<30, 128, 100000, previous-start),
            ("worker", 512*MIB, 48, 50000, inner_cleanup["end_ns"]-preview["start_ns"])):
        rec = report[key]
        shape(rec, ("memory_max", "memory_peak", "swap_max", "swap_peak", "pids_max",
                    "pids_peak", "cpu_max", "cpu_period", "cpu_usec", "oom_kills"),
              "cgroup accounting")
        b.need(b.same([rec["memory_max"], rec["swap_max"], rec["swap_peak"],
                       rec["pids_max"], rec["cpu_max"], rec["cpu_period"], rec["oom_kills"]],
                      [memory, 0, 0, pids, cpu, 100000, 0]) and
               integer(rec["memory_peak"], 0, memory) and integer(rec["pids_peak"], 0, pids) and
               integer(rec["cpu_usec"], 0, elapsed*cpu//(SECOND//10**6*100000)),
               "actual enclosing cgroup limits")
    b.need(report["worker"]["memory_peak"] <= report["outer"]["memory_peak"] and
           report["worker"]["cpu_usec"] <= report["outer"]["cpu_usec"],
           "nested resource accounting")
    return b.sha(b.canonical_bytes(report))


def review_capture(record, manifest, trace_raw, lineage, lanes, captured, published, source):
    """Cross-check independent capture bytes and process/file identities.

    This is a consistency verifier, not a recorder. The trusted recorder must
    observe lineage, exec/env/loader mappings and actual FD/inode writers and
    hold the bytes before scratch deletion. Never synthesize these from a
    worker transcript or grant authority from the result.
    """
    import alpha002_observation as obs
    import alpha002_artwork as art
    scope_digest(record)
    b.need(b.sha(b.canonical_bytes(manifest)) == record["runtime_manifest_sha256"] and
           b.same(raw_pin(source, 1191), {k: manifest["files"]["repo/"+art.SOURCE_PATH][k]
                  for k in ("bytes", "sha256")}), "admitted capture manifest/source")
    trace = obs.preview_exec_trace(trace_raw, manifest)
    rows = {r["pid"]: r for r in trace["records"]}
    b.need(len(rows) == len(trace["records"]) and type(lineage) is dict and
           set(lineage) == {str(pid) for pid in rows}, "complete observed process identity")
    roles = manifest["worker_roles"]
    host_python = manifest["host_tools"]["python"]["path"]
    launcher = next(r for r in rows.values() if r["path"] == host_python and
                    len(r["argv"]) >= 4 and r["argv"][3].endswith("/alpha002_namespace.py"))
    worker = next(r for r in rows.values() if r["path"] == roles["python"] and
                  r["argv"][1:] == ["-I", "-B", "/repo/tools/rom/alpha002_preview_worker.py"])
    for pid, row in rows.items():
        item = lineage[str(pid)]
        shape(item, ("parent", "exe_sha256", "environment", "env_sha256", "mapped"),
              "process capture identity")
        env = item["environment"]
        b.need(item["exe_sha256"] == row["sha256"] and type(env) is dict and
               all(type(k) is str and type(v) is str for k, v in env.items()) and
               len(b.canonical_bytes(env)) <= 16384 and
               item["env_sha256"] == b.sha(b.canonical_bytes(env)) and
               env.get("PATH") == "/usr/bin:/bin" and env.get("LC_ALL") == "C" and
               env.get("TZ") == "UTC" and
               not any(k in env for k in ("GH_TOKEN", "GITHUB_TOKEN", "LD_LIBRARY_PATH",
                                          "PYTHONPATH", "PYTHONHOME", "SSH_AUTH_SOCK")) and
               type(item["mapped"]) is dict and integer(item["parent"], 0),
               "actual executable/environment identity")
        expected_parent = 0 if pid == launcher["pid"] else (
            launcher["pid"] if pid == worker["pid"] else worker["pid"])
        b.need(item["parent"] == expected_parent, "unexpected process lineage")
        inventory = manifest["host_files"] if pid == launcher["pid"] else {
            "/"+p: v for p, v in manifest["files"].items()}
        b.need(item["mapped"].get(row["path"]) == row["sha256"] and
               all(path in inventory and digest(sha) and
                   sha == inventory[path]["sha256"] for path, sha in item["mapped"].items()),
               "actual mapped dependency identities")
        if pid == launcher["pid"]:
            b.need(manifest["host_tools"]["seccomp"]["path"] in item["mapped"],
                   "actual mapped host seccomp")
        if row["path"] == roles["rsvg-convert"]:
            lane = row["argv"][3].rsplit("/", 1)[0]
            b.need(roles["observer"] in item["mapped"] and env.get("LD_PRELOAD") == roles["observer"] and
                   env.get("ALPHA002_FACE_REPORT") == lane+"/face-report.tsv",
                   "actual mapped observer")
        else:
            b.need("LD_PRELOAD" not in env and "ALPHA002_FACE_REPORT" not in env,
                   "unexpected observer environment")
    # The legacy trace grammar does not establish fork lineage. At minimum
    # reject any unaccounted successful exit; no unknown process is accepted.
    # Require raw successful writer opens for report files, not read-only
    # existence checks. Raster/gray stdout descriptor provenance is supplied
    # separately by the independent capture provider.
    report_opens = set()
    for line in trace_raw.decode("ascii").splitlines():
        match = obs.EXIT.fullmatch(line)
        if match:
            b.need(int(match[1]) in rows, "unaccounted process exit")
        opened = re.fullmatch(r'\s*(\d+)\s+openat\([^,]+, "([^"]+/face-report\.tsv)", ([^,)]+)(?:, [^)]*)?\)\s+= (\d+)(?: .*)?', line)
        if opened:
            flags = set(opened[3].split("|"))
            if flags & {"O_WRONLY", "O_RDWR"}:
                b.need({"O_WRONLY", "O_APPEND", "O_CREAT", "O_NOFOLLOW", "O_CLOEXEC"} <= flags,
                       "actual observer report writer flags")
                report_opens.add((int(opened[1]), opened[2], int(opened[4])))
    b.need(type(lanes) is list and len(lanes) == 2 and
           type(captured) is list and len(captured) == 2, "two independent capture lanes")
    normalized = art.normalize(source)
    identities, reports, outputs, paths, inodes = [], [], [], set(), set()
    for lane, raw in zip(lanes, captured):
        shape(lane, ("path", "renderer_pid", "converter_pid", "files"), "capture lane")
        path = lane["path"]
        renderer, converter = rows[lane["renderer_pid"]], rows[lane["converter_pid"]]
        b.need(type(path) is str and path not in paths and
               renderer["path"] == roles["rsvg-convert"] and renderer["argv"][3] == path+"/sleep.svg" and
               converter["path"] == roles["convert"] and converter["argv"][3] == path+"/raster.png",
               "actual same-lane producer")
        paths.add(path)
        keys = ("sleep.svg", "raster.png", "pixels", "face-report.tsv")
        shape(lane["files"], keys, "exact captured file inventory")
        shape(raw, keys, "independent file bytes")
        for name, cap in (("sleep.svg", 16384), ("raster.png", 8*MIB),
                          ("pixels", art.W*art.H), ("face-report.tsv", 65536)):
            meta = lane["files"][name]
            shape(meta, ("path", "dev", "ino", "writer_pid", "fd", "bytes", "sha256",
                         "writer_evidence_sha256"), "actual captured file identity")
            writer = (worker["pid"] if name == "sleep.svg" else converter["pid"]
                      if name == "pixels" else renderer["pid"])
            inode = (meta["dev"], meta["ino"])
            b.need(meta["path"] == path+"/"+name and integer(meta["dev"]) and
                   integer(meta["ino"], 1) and inode not in inodes and
                   meta["writer_pid"] == writer and integer(meta["fd"], 0, 1023) and
                   digest(meta["writer_evidence_sha256"]) and
                   (name not in ("raster.png", "pixels") or meta["fd"] == 1) and
                   (name != "face-report.tsv" or (writer, meta["path"], meta["fd"]) in report_opens) and
                   b.same(raw_pin(raw[name], cap), {k: meta[k] for k in ("bytes", "sha256")}),
                   "independent writer/descriptor/byte binding")
            inodes.add(inode)
        b.need(raw["sleep.svg"] == normalized and len(raw["pixels"]) == art.W*art.H,
               "actual normalized SVG/gray length")
        b.opaque_raster(raw["raster.png"], art.W, art.H)
        fonts = {"DejaVuSans.ttf": roles["regular_font"], "DejaVuSans-Bold.ttf": roles["bold_font"]}
        reports.append(obs.face_runs(raw["face-report.tsv"], fonts))
        pgm = b"P5\n1072 1448\n255\n"+raw["pixels"]
        b.need(art.pixels(pgm) == raw["pixels"], "independent sleep pixel contract")
        outputs.append({"sleep-en.pgm": pgm, "sleep-preview.png": art.preview_png(raw["pixels"]),
                        "sleep-normalized.svg": normalized})
        identities.append({name: raw_pin(raw[name], 8*MIB) for name in keys})
    b.need(outputs[0] == outputs[1] == published and b.same(reports[0], reports[1]) and
           captured[0]["raster.png"] == captured[1]["raster.png"] and
           captured[0]["face-report.tsv"] == captured[1]["face-report.tsv"] and
           report_opens == {(lane["renderer_pid"], lane["path"]+"/face-report.tsv",
                             lane["files"]["face-report.tsv"]["fd"]) for lane in lanes},
           "independent repeated output/report reconciliation")
    return {"scope_sha256": scope_digest(record), "trace_sha256": trace["trace_sha256"],
            "lanes_sha256": b.sha(b.canonical_bytes(identities)),
            "outputs": {name: raw_pin(published[name], 8*MIB) for name in OUTPUTS}}


def public_preview_bytes(files):
    """Only the three explicitly reviewed output byte streams, no raw logs."""
    shape(files, OUTPUTS, "exact public preview outputs")
    limits = dict(zip(OUTPUTS, (1552273, 2*MIB, 16384)))
    lines = []
    for name in sorted(OUTPUTS):
        raw_pin(files[name], limits[name])
        for index, at in enumerate(range(0, len(files[name]), 3072)):
            lines.append(b"ALPHA002_PREVIEW_BYTES "+name.encode("ascii")+b" "+
                         str(index).encode("ascii")+b" "+base64.b64encode(files[name][at:at+3072]))
    b.need(len(files["sleep-en.pgm"]) == 1552273, "exact public PGM length")
    return b"\n".join(lines)+b"\n"


def review_terminal(record, observed, run, jobs, artifacts, binding_review, manifest_raw,
                    seal, adopted, capture, resources, cleanup, published, public_output):
    """Minimal private review, not an operational acceptance or log emitter."""
    scope = scope_digest(record)
    shape(binding_review, ("kind", "scope_sha256", "state_sha256", "provider_evidence_sha256"),
          "versioned admission review")
    b.need(binding_review["kind"] == "offline-preview-binding-review" and
           binding_review["scope_sha256"] == scope and digest(binding_review["state_sha256"]) and
           binding_review["provider_evidence_sha256"] == record["provider_evidence_sha256"],
           "versioned terminal binding")
    shape(cleanup, ("scope_sha256", "before", "remaining", "ended_unix",
                    "watchdog_evidence_sha256", "status"), "cleanup evidence")
    b.need(cleanup["scope_sha256"] == scope and cleanup["status"] == "complete" and
           digest(cleanup["watchdog_evidence_sha256"]) and
           integer(cleanup["ended_unix"], observed["admitted_at"], record["expires_unix"]),
           "bounded complete cleanup")
    shape(cleanup["before"], RESOURCES, "complete resource ownership inventory")
    shape(cleanup["remaining"], RESOURCES, "complete cleanup inventory")
    b.need(all(digest(cleanup["before"][key]) and cleanup["remaining"][key] == []
               for key in RESOURCES), "resource absence after cleanup")
    shape(capture, ("scope_sha256", "trace_sha256", "lanes_sha256", "outputs"),
          "independent capture summary")
    b.need(capture["scope_sha256"] == scope and resources["scope_sha256"] == scope and
           all(digest(capture[k]) for k in ("trace_sha256", "lanes_sha256")) and
           b.same(capture["outputs"], {name: raw_pin(published[name], 8*MIB) for name in OUTPUTS}) and
           public_output == public_preview_bytes(published) and
           b.same(artifacts, {"total_count": 0, "artifacts": []}),
           "independent terminal artifact/capture scope")
    native.run_scope(record, observed["run"], observed["jobs"], observed["workflow"],
                     observed["environment"], observed["history"], observed["admitted_at"])
    native.run_scope(record, run, jobs, observed["workflow"], observed["environment"],
                     observed["history"], observed["admitted_at"], terminal=True)
    b.need(native.epoch(observed["jobs"]["jobs"][0]["started_at"]) <= resources["start_unix"] <=
           observed["admitted_at"] <= cleanup["ended_unix"] == resources["ended_unix"] <=
           native.epoch(jobs["jobs"][0]["completed_at"]) <= resources["start_unix"]+record["job_seconds"],
           "cleanup before terminal job completion within job budget")
    resource_sha = review_resources(record, resources)
    phases = resources["phases"]
    b.need(resources["start_unix"]*SECOND+phases[0]["end_ns"]-resources["start_ns"] >=
           observed["admitted_at"]*SECOND and
           resources["start_unix"]*SECOND+phases[1]["start_ns"]-resources["start_ns"] >=
           observed["admitted_at"]*SECOND, "authority before acquisition")
    handoff_sha256 = review_handoff(record, manifest_raw, seal, adopted,
                                    phases[2]["end_ns"], phases[3]["start_ns"])
    # No raw API, trace, token, or private proof records in this summary.
    summary = {"kind": "offline-terminal-review", "scope_sha256": scope,
               "binding_sha256": b.sha(b.canonical_bytes(binding_review)),
               "handoff_sha256": handoff_sha256, "capture_sha256": b.sha(b.canonical_bytes(capture)),
               "resources_sha256": resource_sha, "cleanup_sha256": b.sha(b.canonical_bytes(cleanup)),
               "production_authorized": False}
    b.need(type(public_output) is bytes and len(public_output)+len(b.canonical_bytes(summary))+128
           <= 8*MIB, "combined public output cap")
    return summary
