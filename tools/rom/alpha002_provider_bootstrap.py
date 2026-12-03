# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Pre-root provider primitives. No CLI, credentials, activation or project imports.

An independently installed launcher MUST authenticate this module, interpreter,
stdlib/loader and policy digest BEFORE starting Python, on an immutable host,
under an independent whole-job watchdog/quota. Self-checks below do not create
that trust. No caller may use these results as runtime permission.
"""
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import struct
import sys
import time

MIB = 1 << 20
NS = 10**9
REPO = "Ooonana/ooonana-kindle"
OWNER_ID = 155229451
REPO_ID = 1473245948
WORKFLOW = ".github/workflows/alpha002-guarded-preview.yml"
WORKFLOW_BLOB = "60a1d33a061f569913f3b1ae76a5952b393c8162"
ENVIRONMENT = "alpha002-owner-preview"
OUTPUTS = ["sleep-en.pgm", "sleep-preview.png", "sleep-normalized.svg"]
METADATA = ["preview-output-identities", "resource-summary", "cleanup-summary",
            "evidence-digests"]
PROOFS = frozenset(("bootstrap", "host_startup", "github_transport",
                    "git_transport_fsck", "ubuntu_signed_index", "archive_members",
                    "runner_files", "loader_resolution", "observer_build",
                    "effective_policy", "outer_boundary", "handoff_protocol",
                    "capture_protocol", "cleanup_protocol"))
CAPS = {"api": 32*MIB, "git": 256*MIB, "ubuntu": 128*MIB}
# Legacy recipe review constant, never an executable job grant.
RECIPE_LIMITS = {"job_seconds": 480, "admission_seconds": 30, "transfer_seconds": 120,
    "seal_seconds": 90, "preview_seconds": 120, "preview_cleanup_seconds": 20,
    "outer_cleanup_seconds": 60, "overhead_seconds": 60, "git_body_bytes": 256*MIB,
    "ubuntu_body_bytes": 128*MIB, "api_body_bytes": 32*MIB, "api_requests": 32,
    "memory_bytes": 2<<30, "swap_bytes": 0, "pids": 128,
    "cpu_micros_per_period": 100000, "cpu_period_micros": 100000,
    "scratch_bytes": 2<<30, "free_disk_initial": 4<<30, "free_disk_residual": 1<<30,
    "free_inodes_initial": 50000, "free_inodes_residual": 8192}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def integer(value, low=0, high=None):
    return type(value) is int and value >= low and (high is None or value <= high)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def hexid(value, length=64):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{"+str(length)+"}", value) is not None


def canonical(value):
    def walk(v, depth=0):
        need(depth <= 64, "JSON depth")
        if type(v) is dict:
            need(all(type(k) is str for k in v), "JSON keys")
            for item in v.values():
                walk(item, depth+1)
        elif type(v) is list:
            for item in v:
                walk(item, depth+1)
        else:
            need(type(v) in (str, int, bool, type(None)), "JSON type")
    walk(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def parse(raw, cap=8*MIB, exact=False):
    need(type(raw) is bytes and 0 < len(raw) <= cap, "JSON byte bound")
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "duplicate JSON key")
            out[key] = value
        return out
    def reject(_):
        raise ValueError("unsupported JSON number")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                     parse_float=reject, parse_constant=reject)
    encoded = canonical(obj)
    need(not exact or encoded == raw, "noncanonical JSON")
    return obj


def keys(obj, expected, reason):
    need(type(obj) is dict and set(obj) == set(expected), reason)


def pin(raw, expected, cap=128*MIB):
    keys(expected, ("bytes", "sha256"), "exact byte pin")
    need(type(raw) is bytes and integer(expected["bytes"], 0, cap) and
         hexid(expected["sha256"]) and len(raw) == expected["bytes"] and
         sha(raw) == expected["sha256"], "pinned bytes mismatch")
    return raw


def identity(raw):
    return {"bytes": len(raw), "sha256": sha(raw)}


def relative(path):
    need(type(path) is str and 0 < len(path) <= 512 and
         re.fullmatch(r"[A-Za-z0-9_./+@~-]+", path) and
         all(0 < len(x) <= 255 and x not in (".", "..") for x in path.split("/")),
         "noncanonical literal path")
    return path


def absolute(path):
    need(type(path) is str and path.startswith("/"), "absolute path")
    relative(path[1:])
    return path


def open_trusted(path, expected, cap=128*MIB):
    """Open by descriptors; root-owned non-writable ancestors and regular inode.

    The external immutable mount/launcher is still required to exclude root
    mutation, bind substitution and pre-import interpreter compromise.
    """
    path = absolute(path)
    bits = path[1:].split("/")
    directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in bits[:-1]:
            nxt = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                          os.O_CLOEXEC, dir_fd=directory)
            os.close(directory)
            directory = nxt
            s = os.fstat(directory)
            need(s.st_uid == 0 and not s.st_mode & 0o022, "untrusted ancestor")
        fd = os.open(bits[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                     os.O_CLOEXEC, dir_fd=directory)
        try:
            a = os.fstat(fd)
            need(stat.S_ISREG(a.st_mode) and a.st_uid == 0 and a.st_nlink == 1 and
                 not a.st_mode & 0o022 and integer(a.st_size, 0, cap),
                 "untrusted file inode")
            with os.fdopen(os.dup(fd), "rb") as stream:
                raw = stream.read(cap+1)
            z = os.fstat(fd)
            need((a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns, a.st_ctime_ns) ==
                 (z.st_dev, z.st_ino, z.st_size, z.st_mtime_ns, z.st_ctime_ns) and
                 len(raw) == a.st_size, "unstable trusted file")
            pin(raw, expected, cap)
            os.lseek(fd, 0, os.SEEK_SET)
            return fd, raw
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(directory)


def trusted_bytes(path, expected, cap=128*MIB):
    fd, raw = open_trusted(path, expected, cap)
    os.close(fd)
    return raw


def static_elf(raw):
    need(len(raw) >= 64 and raw[:7] == b"\x7fELF\x02\x01\x01" and
         struct.unpack_from("<H", raw, 18)[0] == 62 and
         struct.unpack_from("<H", raw, 16)[0] in (2, 3), "static x86_64 tool")
    offset = struct.unpack_from("<Q", raw, 32)[0]
    size, count = struct.unpack_from("<HH", raw, 54)
    need(size == 56 and 0 < count <= 128 and offset >= 64 and
         offset+size*count <= len(raw), "tool program headers")
    kinds = [struct.unpack_from("<I", raw, offset+i*size)[0] for i in range(count)]
    need(1 in kinds and not {2, 3}.intersection(kinds),
         "HOLD: dynamic tool loader not independently enclosed")


def startup(policy_raw, expected_pin):
    """Verify actual startup files after independently authenticated launch.

    expected_pin MUST be supplied by the separately trusted launcher, never
    derived from candidate bytes. This function cannot verify its own launch.
    """
    pin(policy_raw, expected_pin, MIB)
    policy = parse(policy_raw, MIB, True)
    keys(policy, ("schema", "checkout", "recipe_sha256", "manifest_sha256",
                  "runner_image", "bootstrap_path", "host_files", "ca_path",
                  "endpoints", "service_uid", "tools", "ubuntu", "git_collision",
                  "deployment_id", "deployment_actor_id", "deployment_app_id",
                  "consumption_dir", "work_dir", "pool_dir"), "external bootstrap policy")
    need(type(policy["schema"]) is int and policy["schema"] == 1 and
         hexid(policy["checkout"], 40) and hexid(policy["recipe_sha256"]) and
         hexid(policy["manifest_sha256"]) and
         re.fullmatch(r"[0-9]{8}\.[0-9]+\.[0-9]+", policy["runner_image"]) and
         integer(policy["service_uid"], 1) and os.geteuid() == policy["service_uid"] and
         all(integer(policy[k], 1) for k in ("deployment_id", "deployment_actor_id",
                                             "deployment_app_id")), "dedicated pre-root bootstrap")
    for name in ("consumption_dir", "work_dir", "pool_dir"):
        fd = service_directory(policy[name], policy[name])
        os.close(fd)
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
         set(os.environ) <= {"PATH", "LANG", "LC_ALL", "TZ", "HOME"} and
         not any(k.startswith("alpha002_") and k != __name__ for k in sys.modules),
         "isolated trusted interpreter startup")
    host = policy["host_files"]
    need(type(host) is dict and 0 < len(host) <= 4096 and
         sum(x["bytes"] for x in host.values()) <= 512*MIB, "host startup inventory")
    actual = {str(Path(sys.executable).resolve()), str(Path(__file__).resolve())}
    for line in Path("/proc/self/maps").read_text().splitlines():
        fields = line.split(None, 5)
        if len(fields) == 6 and fields[5].startswith("/"):
            need(not fields[5].endswith(" (deleted)"), "deleted loaded mapping")
            actual.add(fields[5])
    for module in tuple(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name and os.path.isabs(name):
            actual.add(str(Path(name).resolve()))
        cached = getattr(module, "__cached__", None)
        if cached and Path(cached).is_file():
            actual.add(str(Path(cached).resolve()))
    need(str(Path(__file__).resolve()) == policy["bootstrap_path"] and
         actual <= set(host) and policy["ca_path"] in host,
         "actual startup/loader/import closure")
    for name, expected in sorted(host.items()):
        trusted_bytes(name, expected)
    return policy


class Deadline:
    """Monotonic ceiling clipped by authoritative UTC start, never extended."""
    def __init__(self, setup_wall_ns, setup_mono_ns, watchdog_end_ns):
        now = time.monotonic_ns()
        need(integer(setup_wall_ns, 1) and integer(setup_mono_ns, 1, now) and
             integer(watchdog_end_ns, now+1, setup_mono_ns+300*NS) and
             time.time_ns() >= setup_wall_ns, "trusted job setup clock")
        self.setup_wall_ns = setup_wall_ns
        self.setup_mono_ns = setup_mono_ns
        self.end_ns = min(watchdog_end_ns, setup_mono_ns+300*NS)
        self.admission_end_ns = min(self.end_ns-80*NS, setup_mono_ns+30*NS)
        self.transfer_end_ns = None
        self.job_started_unix = None

    def bind(self, started_unix, job_seconds, expires_unix):
        need(self.job_started_unix is None and integer(started_unix, 1) and
             integer(job_seconds, 1, 300) and integer(expires_unix, 1),
             "authoritative job deadline")
        wall, mono = time.time_ns(), time.monotonic_ns()
        need(started_unix*NS <= wall and wall >= self.setup_wall_ns and
             abs((wall-self.setup_wall_ns)-(mono-self.setup_mono_ns)) < NS,
             "job start or setup clock drift")
        # Earliest of setup clock and authenticated job start, never reset.
        origin = min(self.setup_mono_ns, mono-(wall-started_unix*NS))
        self.end_ns = min(self.end_ns, origin+job_seconds*NS,
                          mono+(expires_unix*NS-wall))
        self.admission_end_ns = min(self.admission_end_ns, origin+30*NS,
                                    self.end_ns-80*NS)
        self.job_started_unix = started_unix
        self.origin_ns = origin
        self.remaining("admission")

    def begin_transfer(self):
        need(self.job_started_unix is not None and self.transfer_end_ns is None,
             "transfer before authenticated admission or repeated transfer")
        self.remaining("admission")
        self.transfer_end_ns = min(time.monotonic_ns()+120*NS, self.end_ns-80*NS)
        self.remaining("transfer")

    def remaining(self, phase):
        limit = self.admission_end_ns if phase == "admission" else self.transfer_end_ns
        need(limit is not None and phase in ("admission", "transfer"),
             "unavailable phase deadline")
        mono = time.monotonic_ns()
        need(abs((time.time_ns()-self.setup_wall_ns)-(mono-self.setup_mono_ns)) < NS,
             "job clock drift")
        remaining = (limit-mono)/NS
        need(remaining > 0, "provider phase deadline")
        return remaining


class Budget:
    """Actual plaintext HTTP bytes, including framing and failed responses."""
    def __init__(self):
        self.used = dict.fromkeys(CAPS, 0)
        self.api_requests = 0
        self.failed = False
        self.requests = 0

    def begin(self, kind):
        need(not self.failed and kind in CAPS and self.left(kind) > 0,
             "transport unavailable")
        # One Git advertisement and pack, at most 128 packages x 3 requests.
        need(self.requests < 418, "total request ceiling")
        if kind == "api":
            need(self.api_requests < 32, "API request ceiling")
            self.api_requests += 1
        self.requests += 1

    def left(self, kind):
        return CAPS[kind]-self.used[kind]

    def receive(self, kind, stream, count, deadline, phase):
        # Never ask the socket for more than the remaining aggregate budget.
        n = min(count, self.left(kind), 65536)
        need(n > 0, "transport byte ceiling")
        stream.settimeout(min(10.0, deadline.remaining(phase)))
        raw = stream.recv(n)
        need(type(raw) is bytes and len(raw) <= n, "invalid transport read")
        self.used[kind] += len(raw)
        deadline.remaining(phase)
        return raw


class Wire:
    def __init__(self, stream, budget, kind, deadline, phase):
        self.stream, self.budget, self.kind = stream, budget, kind
        self.deadline, self.phase = deadline, phase
        self.buf = bytearray()

    def fill(self, count):
        raw = self.budget.receive(self.kind, self.stream, count, self.deadline, self.phase)
        need(raw, "truncated HTTP response")
        self.buf.extend(raw)

    def exact(self, count):
        need(integer(count, 0, CAPS[self.kind]), "HTTP read size")
        while len(self.buf) < count:
            self.fill(count-len(self.buf))
        raw = bytes(self.buf[:count])
        del self.buf[:count]
        return raw

    def line(self, cap):
        while True:
            at = self.buf.find(b"\r\n")
            if at >= 0:
                need(at+2 <= cap, "HTTP line ceiling")
                return self.exact(at+2)[:-2]
            need(len(self.buf) < cap, "HTTP line ceiling")
            self.fill(min(4096, cap-len(self.buf)))


def response(wire, body_cap):
    need(integer(body_cap, 1, CAPS[wire.kind]), "HTTP body cap")
    status = wire.line(4096)
    need(re.fullmatch(rb"HTTP/1\.[01] 200(?: [ -~]*)?", status),
         "HTTP status denied (no redirect/retry)")
    headers, total = {}, 0
    for _ in range(128):
        line = wire.line(8192)
        total += len(line)+2
        need(total <= 65536, "HTTP header cap")
        if not line:
            break
        name, sep, value = line.partition(b":")
        name = name.lower()
        need(sep and re.fullmatch(rb"[a-z0-9-]+", name) and name not in headers and
             all(32 <= c <= 126 or c == 9 for c in value), "HTTP header framing")
        headers[name] = value.strip()
    else:
        raise ValueError("HTTP header count")
    need(headers.get(b"content-encoding", b"identity") == b"identity" and
         b"link" not in headers, "compressed or paginated response denied")
    length, coding = headers.get(b"content-length"), headers.get(b"transfer-encoding")
    need((length is None) != (coding is None), "ambiguous HTTP body framing")
    if length is not None:
        need(re.fullmatch(rb"(?:0|[1-9][0-9]{0,9})", length) and
             int(length) <= body_cap, "HTTP content-length ceiling")
        raw = wire.exact(int(length))
    else:
        need(coding == b"chunked", "unsupported transfer encoding")
        body = bytearray()
        while True:
            size = wire.line(32)
            need(re.fullmatch(rb"[0-9A-Fa-f]{1,8}", size), "HTTP chunk framing")
            count = int(size, 16)
            if count == 0:
                need(wire.line(2) == b"", "HTTP trailers denied")
                break
            need(len(body)+count <= body_cap, "HTTP chunk body ceiling")
            body.extend(wire.exact(count))
            need(wire.exact(2) == b"\r\n", "HTTP chunk delimiter")
        raw = bytes(body)
    need(not wire.buf, "unexpected buffered HTTP bytes")
    # Require clean EOF; reject trailing data rather than accept a prefix.
    need(wire.budget.receive(wire.kind, wire.stream, 1, wire.deadline, wire.phase) == b"",
         "unexpected trailing HTTP bytes")
    return raw, headers


class Transport:
    """Narrow HTTPS transport. No proxy, DNS fallback, redirects or retries.

    Endpoints are independently reviewed literal IP addresses; TLS verifies
    the exact host with the independently pinned CA bytes. The actual socket
    ingress counts decrypted HTTP bytes; TLS overhead and kernel accounting
    require the enclosing external watchdog/network boundary.
    """
    def __init__(self, policy, deadline):
        self.policy, self.deadline = policy, deadline
        self.budget = Budget()
        self.ledger = []
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_verify_locations(cadata=trusted_bytes(
            policy["ca_path"], policy["host_files"][policy["ca_path"]], MIB).decode("ascii"))
        self.context.set_alpn_protocols(["http/1.1"])

    def request(self, kind, host, path, cap, phase, token=None, body=None, media=None):
        self.budget.begin(kind)
        before = self.budget.used[kind]
        started = time.monotonic_ns()
        outcome = "failed"
        result_pin = None
        try:
            allowed = {"api": {"api.github.com"}, "git": {"github.com"},
                       "ubuntu": {"archive.ubuntu.com", "security.ubuntu.com",
                                  "azure.archive.ubuntu.com"}}
            need(host in allowed[kind] and host in self.policy["endpoints"] and
                 type(path) is str and path.startswith("/") and len(path) <= 2048 and
                 re.fullmatch(r"/[A-Za-z0-9_./+@~?=&%-]*", path) and
                 not any(x in path.lower() for x in ("..", "%2e", "%2f", "%25")),
                 "unapproved HTTPS origin/path")
            need((kind == "api") == (token is not None) and
                 (token is None or (type(token) is str and
                  re.fullmatch(r"[A-Za-z0-9_.-]{1,4096}", token))) and
                 (body is None or (kind == "git" and type(body) is bytes and len(body) <= 4096)),
                 "transport credential/body scope")
            headers = ["POST" if body is not None else "GET", path, "HTTP/1.1"]
            head = [" ".join(headers), "Host: "+host, "Connection: close",
                    "User-Agent: alpha002-reviewed-provider", "Accept-Encoding: identity"]
            if token is not None:
                head.extend(("Authorization: Bearer "+token,
                             "Accept: application/vnd.github+json",
                             "X-GitHub-Api-Version: 2022-11-28"))
            if body is not None:
                need(media == "application/x-git-upload-pack-request", "Git request media")
                head.extend(("Content-Type: "+media, "Content-Length: "+str(len(body))))
            request = ("\r\n".join(head)+"\r\n\r\n").encode("ascii")+(body or b"")
            need(len(request) <= 16384, "HTTP request bound")
            ip = ipaddress.ip_address(self.policy["endpoints"][host])
            family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
            with socket.socket(family, socket.SOCK_STREAM) as raw:
                raw.settimeout(min(10.0, self.deadline.remaining(phase)))
                raw.connect((str(ip), 443))
                raw.settimeout(min(10.0, self.deadline.remaining(phase)))
                with self.context.wrap_socket(raw, server_hostname=host) as tls:
                    need(tls.selected_alpn_protocol() in (None, "http/1.1"), "HTTP protocol")
                    tls.settimeout(min(10.0, self.deadline.remaining(phase)))
                    tls.sendall(request)
                    value, fields = response(Wire(tls, self.budget, kind, self.deadline, phase), cap)
            self.deadline.remaining(phase)
            result_pin = identity(value)
            outcome = "complete"
            return value, fields
        except BaseException:
            self.budget.failed = True
            raise
        finally:
            # Private ledger: no outgoing Authorization header or token.
            self.ledger.append({"kind": kind, "host": host, "path": path,
                "start_ns": started, "end_ns": time.monotonic_ns(),
                "received": self.budget.used[kind]-before, "status": outcome,
                "response": result_pin})


def epoch(value):
    need(type(value) is str and value.endswith("Z"), "UTC timestamp required")
    return int(datetime.datetime.fromisoformat(value[:-1]+"+00:00").timestamp())


def admission_scope(record, observed, deployment, statuses, now):
    """Exact actual API predicates. Called only on internally retrieved data."""
    fields = ("schema", "kind", "stage", "checkout", "workflow_id", "workflow_blob",
              "run_id", "attempt", "job_id", "owner_id", "repository_id", "plan_sha256",
              "environment_sha256", "runtime_manifest_sha256", "supervisor_sha256",
              "expires_unix", "log_retention_until_unix", "public_log_review_sha256",
              "prior_evidence_sha256", "environment_id", "retention_days", "recipe_sha256",
              "ancestor", "provider_evidence_sha256", "bootstrap_sha256",
              "metadata_review_sha256", "limits_sha256", "job_seconds")
    keys(record, fields, "schema2 authority only")
    need(type(record["schema"]) is int and record["schema"] == 2 and
         record["kind"] == "alpha002-github-admission" and record["stage"] == "preview" and
         type(record["attempt"]) is int and record["attempt"] == 1 and
         record["owner_id"] == OWNER_ID and record["repository_id"] == REPO_ID and
         record["prior_evidence_sha256"] is None and record["workflow_blob"] == WORKFLOW_BLOB and
         hexid(record["checkout"], 40) and hexid(record["ancestor"], 40) and
         record["checkout"] != record["ancestor"] and
         all(hexid(record[k]) for k in fields if k.endswith("_sha256") and
             k != "prior_evidence_sha256") and
         all(integer(record[k], 1) for k in ("workflow_id", "run_id", "job_id",
             "environment_id", "expires_unix", "log_retention_until_unix")) and
         integer(record["retention_days"], 1, 90) and integer(record["job_seconds"], 1, 300) and
         now < record["expires_unix"] <= record["log_retention_until_unix"] and
         now+86400*record["retention_days"] <= record["log_retention_until_unix"],
         "exact owner approval scope")
    run, jobs, workflow, env, history = (observed[k] for k in
        ("run", "jobs", "workflow", "environment", "history"))
    need(run["id"] == record["run_id"] and run["workflow_id"] == record["workflow_id"] and
         type(run["run_attempt"]) is int and run["run_attempt"] == 1 and
         run["head_sha"] == record["checkout"] and run["head_branch"] == "main" and
         run["path"].split("@")[0] == WORKFLOW and run["event"] == "workflow_dispatch" and
         run["repository"]["id"] == run["head_repository"]["id"] == REPO_ID and
         run["actor"]["id"] == run["triggering_actor"]["id"] == OWNER_ID and
         run["status"] == "in_progress" and run["conclusion"] is None,
         "actual run identity")
    need(workflow["id"] == record["workflow_id"] and workflow["path"] == WORKFLOW and
         workflow["state"] == "active" and jobs["total_count"] == 1 and
         len(jobs["jobs"]) == 1, "actual workflow/job inventory")
    job = jobs["jobs"][0]
    need(job["id"] == record["job_id"] and job["run_id"] == run["id"] and
         type(job["run_attempt"]) is int and job["run_attempt"] == 1 and
         job["head_sha"] == record["checkout"] and job["name"] == "Alpha 002 artwork review" and
         job["status"] == "in_progress" and job["conclusion"] is None and
         epoch(run["run_started_at"]) <= epoch(job["started_at"]) <= now,
         "actual job identity")
    need(type(env["id"]) is int and env["id"] == record["environment_id"] and env["name"] == ENVIRONMENT and
         env["can_admins_bypass"] is False and env["deployment_branch_policy"] ==
         {"protected_branches": False, "custom_branch_policies": True} and
         observed["branches"] == ["main"], "protected environment")
    reviewers = [x for x in env["protection_rules"] if x["type"] == "required_reviewers"]
    need(len(reviewers) == 1 and reviewers[0]["prevent_self_review"] is False and
         len(reviewers[0]["reviewers"]) == 1 and reviewers[0]["reviewers"][0]["type"] == "User" and
         reviewers[0]["reviewers"][0]["reviewer"]["id"] == OWNER_ID,
         "actual owner reviewer")
    need(type(history) is list and len(history) == 1 and history[0]["state"] == "approved" and
         history[0]["user"]["id"] == OWNER_ID and len(history[0]["environments"]) == 1 and
         history[0]["environments"][0]["id"] == record["environment_id"] and
         history[0]["environments"][0]["name"] == ENVIRONMENT and
         history[0]["comment"] == "ALPHA002 "+sha(canonical(record)),
         "actual exact deployment approval history")
    # A run-level URL is not proof of the environment-gated job. If GitHub
    # cannot supply an exact job link on the actual deployment status, deny.
    job_url = "https://github.com/"+REPO+"/actions/runs/"+str(run["id"])+"/job/"+str(job["id"])
    need(deployment["sha"] == record["checkout"] and deployment["ref"] == "main" and
         deployment["environment"] == ENVIRONMENT and type(statuses) is list and statuses and
         statuses[0]["state"] == "in_progress" and statuses[0]["environment"] == ENVIRONMENT and
         statuses[0]["log_url"] == job_url and
         epoch(deployment["created_at"]) <= epoch(statuses[0]["created_at"]) <= now,
         "HOLD: actual deployment-to-job binding unavailable")
    return epoch(job["started_at"])


def approved_inputs(record, policy, policy_raw, recipe_raw, manifest_raw, provider_raw,
                    proofs, plan_raw, env_raw, rights_raw, metadata_raw):
    """Bind exact raw owner-approved bytes; independent proof producers separate."""
    recipe, manifest = parse(recipe_raw, exact=True), parse(manifest_raw, exact=True)
    keys(recipe, ("schema", "kind", "runner_image", "runner_evidence", "git_evidence",
                  "repository", "packages", "runtime", "host", "build", "graphs",
                  "observer", "limits"), "exact recipe keys")
    keys(manifest, ("schema", "files", "directories", "host_tools", "host_files",
                    "worker_roles"), "exact manifest keys")
    need(canonical(recipe["limits"]) == canonical(RECIPE_LIMITS), "unchanged recipe limits")
    files = manifest["files"]
    need(type(files) is dict and 0 < len(files) <= 24000 and
         sum(v["bytes"] for v in files.values()) <= 1<<30 and
         type(manifest["directories"]) is list and len(manifest["directories"]) <= 24000,
         "manifest inventory ceiling")
    for name, limit in (("inputs/environment.json", MIB), ("inputs/closure.json", MIB),
                        ("inputs/public-log-review.json", 16384),
                        ("inputs/observer-build.json", 16384),
                        ("repo/tools/rom/manifests/alpha-002-composition.json", 16384),
                        ("etc/alpha002-fontconfig.xml", 4096),
                        ("fonts/DejaVuSans.ttf", MIB), ("fonts/DejaVuSans-Bold.ttf", MIB),
                        ("usr/bin/git", 64*MIB)):
        need(integer(files[name]["bytes"], 1, limit), "stricter consumer byte cap")
    need(all(files[n]["mode"] == 0o644 for n in
             ("fonts/DejaVuSans.ttf", "fonts/DejaVuSans-Bold.ttf")) and
         integer(files[manifest["worker_roles"]["observer"][1:]]["bytes"], 1, 16*MIB) and
         integer(manifest["host_tools"]["strace"]["bytes"], 1, 32*MIB),
         "stricter consumer role cap")
    need(record["checkout"] == policy["checkout"] and
         record["bootstrap_sha256"] == sha(policy_raw) and
         record["recipe_sha256"] == policy["recipe_sha256"] == sha(recipe_raw) and
         record["runtime_manifest_sha256"] == policy["manifest_sha256"] == sha(manifest_raw) and
         type(recipe["schema"]) is int and type(manifest["schema"]) is int and
         recipe["schema"] == manifest["schema"] == 1 and
         recipe["kind"] == "alpha002-preview-provisioning" and
         recipe["runner_image"] == policy["runner_image"] and
         recipe["repository"]["checkout"] == record["checkout"] and
         recipe["repository"]["ancestor"] == record["ancestor"] and
         record["limits_sha256"] == sha(canonical(recipe["limits"])) and
         manifest["files"]["repo/tools/rom/alpha002_supervisor.py"]["sha256"] ==
         record["supervisor_sha256"], "independent bootstrap/recipe/manifest binding")
    for raw, name, field, cap, raw_digest in (
            (plan_raw, "repo/tools/rom/manifests/alpha-002-composition.json", "plan_sha256", 16384, False),
            (env_raw, "inputs/environment.json", "environment_sha256", MIB, False),
            (rights_raw, "inputs/public-log-review.json", "public_log_review_sha256", 16384, True)):
        obj = parse(raw, cap)
        expected = manifest["files"][name]
        pin(raw, {k: expected[k] for k in ("bytes", "sha256")}, cap)
        need(record[field] == sha(raw if raw_digest else canonical(obj)), "approved input")
    need(parse(env_raw, MIB)["source_commit"] == record["ancestor"] and
         canonical(parse(rights_raw, 16384)) == canonical({
             "kind": "owner-public-preview-log-review", "issuer_id": OWNER_ID,
             "checkout": record["checkout"], "outputs": OUTPUTS, "public_log_approved": True,
             "distribution_approved": False, "retention_until_unix": record["log_retention_until_unix"]}),
         "exact preview rights")
    index = parse(provider_raw, MIB, True)
    keys(index, ("kind", "scope", "recipe_sha256", "manifest_sha256", "proofs"), "provider index")
    need(index["kind"] == "alpha002-provider-review" and
         index["scope"] == {k: record[k] for k in ("checkout", "ancestor", "workflow_blob",
                                                  "run_id", "job_id", "attempt")} and
         index["recipe_sha256"] == record["recipe_sha256"] and
         index["manifest_sha256"] == record["runtime_manifest_sha256"] and
         sha(provider_raw) == record["provider_evidence_sha256"], "approved provider index")
    keys(proofs, PROOFS, "complete provider proofs")
    keys(index["proofs"], PROOFS, "complete provider proof pins")
    need(proofs["bootstrap"] == policy_raw and sum(len(v) for v in proofs.values()) <= 8*MIB,
         "bootstrap proof inventory")
    for key in PROOFS:
        pin(proofs[key], index["proofs"][key], MIB)
        need(proofs[key], "missing approved proof")
    need(sha(metadata_raw) == record["metadata_review_sha256"] and
         canonical(parse(metadata_raw, 16384, True)) == canonical({
             "kind": "alpha002-owner-metadata-review", "issuer_id": OWNER_ID,
             "checkout": record["checkout"], "run_id": record["run_id"], "job_id": record["job_id"],
             "retention_until_unix": record["log_retention_until_unix"], "disclosure": METADATA,
             "raw_trace": False, "raw_api": False, "distribution_approved": False}),
         "exact public metadata rights")
    return recipe, manifest


def private_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        need(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700,
             "exclusive service directory")
        return fd
    except BaseException:
        os.close(fd)
        raise


def service_directory(path, expected):
    """External policy fixes location; only the final directory is writable."""
    path = absolute(str(path))
    need(path == expected, "unapproved service directory")
    parts = path[1:].split("/")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in parts[:-1]:
            nxt = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                          os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = nxt
            st = os.fstat(fd)
            need(st.st_uid == 0 and not st.st_mode & 0o022, "untrusted service ancestor")
        out = os.open(parts[-1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                      os.O_CLOEXEC, dir_fd=fd)
        try:
            st = os.fstat(out)
            need(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700,
                 "exclusive service directory")
            return out
        except BaseException:
            os.close(out)
            raise
    finally:
        os.close(fd)


def consume(directory, record):
    """Local persistent service-owned one-use marker; never remove on failure.

    Cross-run durability and exclusive service UID are external prerequisites.
    """
    fd = private_directory(directory)
    try:
        name = "run-"+str(record["run_id"])+"-attempt-1"
        out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                      os.O_CLOEXEC, 0o600, dir_fd=fd)
        with os.fdopen(out, "wb") as stream:
            raw = canonical(record)
            need(stream.write(raw) == len(raw), "consumption write")
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(fd)
    finally:
        os.close(fd)


class Admission:
    """Future trusted service only; not a capability accepted by any live lane."""
    def __init__(self, policy_raw, external_pin, setup_wall_ns, setup_mono_ns, watchdog_end_ns):
        self.deadline = Deadline(setup_wall_ns, setup_mono_ns, watchdog_end_ns)
        self.policy = startup(policy_raw, external_pin)
        self.deadline.remaining("admission")
        self.policy_raw = policy_raw
        self.transport = Transport(self.policy, self.deadline)
        self.record = None
        self.failed = False
        self.started = False

    def authenticate(self, record_raw, token, consumption_dir, recipe_raw, manifest_raw,
                     provider_raw, proofs, plan_raw, env_raw, rights_raw, metadata_raw):
        need(not self.started and not self.failed, "admission already consumed")
        self.started = True
        try:
            record = parse(record_raw, 16384, True)
            need(record.get("schema") == 2 and record.get("stage") == "preview" and
                 integer(record.get("run_id"), 1) and integer(record.get("workflow_id"), 1) and
                 integer(record.get("job_id"), 1), "versioned preview only")
            base = "/repos/"+REPO
            observations = {}
            def get(label, path, cap=2*MIB):
                raw, headers = self.transport.request("api", "api.github.com", base+path,
                                                       cap, "admission", token=token)
                need(headers.get(b"content-type", b"").startswith(b"application/json"),
                     "actual API JSON")
                observations[label] = raw
                return parse(raw, cap)
            run_path = "/actions/runs/"+str(record["run_id"])
            run = get("run", run_path)
            jobs = get("jobs", run_path+"/attempts/1/jobs?per_page=100")
            need(jobs["total_count"] == 1 and len(jobs["jobs"]) == 1 and
                 jobs["jobs"][0]["id"] == record["job_id"], "exact authoritative job")
            self.deadline.bind(epoch(jobs["jobs"][0]["started_at"]),
                               record["job_seconds"], record["expires_unix"])
            workflow = get("workflow", "/actions/workflows/"+str(record["workflow_id"]))
            env = get("environment", "/environments/"+ENVIRONMENT)
            history = get("history", run_path+"/approvals")
            branches = get("branch_policy", "/environments/"+ENVIRONMENT+
                           "/deployment-branch-policies?per_page=100")
            need(branches["total_count"] == 1 and len(branches["branch_policies"]) == 1,
                 "exact branch policy")
            deployment_path = "/deployments/"+str(self.policy["deployment_id"])
            deployment = get("deployment", deployment_path)
            statuses = get("deployment_status", deployment_path+"/statuses?per_page=100")
            main = get("main", "/git/ref/heads/main")
            source = get("workflow_source", "/contents/"+WORKFLOW+"?ref="+record["checkout"])
            need(deployment["id"] == self.policy["deployment_id"] and
                 deployment["creator"]["id"] == self.policy["deployment_actor_id"] and
                 deployment["performed_via_github_app"]["id"] == self.policy["deployment_app_id"] and
                 statuses and statuses[0]["creator"]["id"] == self.policy["deployment_actor_id"] and
                 statuses[0]["performed_via_github_app"]["id"] == self.policy["deployment_app_id"] and
                 main["object"]["sha"] == record["checkout"] and source["sha"] == WORKFLOW_BLOB,
                 "actual main/deployment/workflow identity")
            now = int(time.time())
            observed = {"run": run, "jobs": jobs, "workflow": workflow, "environment": env,
                        "history": history, "branches": [x["name"] for x in branches["branch_policies"]],
                        "admitted_at": now}
            started = admission_scope(record, observed, deployment, statuses, now)
            need(started == self.deadline.job_started_unix and
                 len(canonical(observed)) <= 2*MIB, "admission time/state bound")
            recipe, manifest = approved_inputs(record, self.policy, self.policy_raw, recipe_raw,
                manifest_raw, provider_raw, proofs, plan_raw, env_raw, rights_raw, metadata_raw)
            state = {"record": record, "observed": observed, "checkout_root": "/repo",
                "scratch_parent": "/scratch",
                "git_sha256": manifest["files"]["usr/bin/git"]["sha256"],
                "observer_path": manifest["worker_roles"]["observer"],
                "observer_sha256": manifest["files"][manifest["worker_roles"]["observer"][1:]]["sha256"],
                "manifest_sha256": record["runtime_manifest_sha256"], "prior_acceptances": [],
                "recipe_sha256": record["recipe_sha256"], "ancestor": record["ancestor"],
                "provider_evidence_sha256": record["provider_evidence_sha256"]}
            state_raw = canonical(state)
            need(len(state_raw) <= 2*MIB, "complete sealed-state cap")
            approved = {k: record[k] for k in ("recipe_sha256", "checkout", "ancestor",
                                               "workflow_blob", "run_id", "job_id", "attempt")}
            approved["manifest_sha256"] = record["runtime_manifest_sha256"]
            self.deadline.remaining("admission")
            fd = service_directory(consumption_dir, self.policy["consumption_dir"])
            os.close(fd)
            consume(consumption_dir, record)
            self.deadline.begin_transfer()
            self.record, self.recipe, self.manifest = record, recipe, manifest
            self.observed = observed
            self.approved = approved
            self.state_raw = state_raw  # private compatibility bytes only; never mounted here
            self.recipe_raw, self.manifest_raw = recipe_raw, manifest_raw
            self.config_inputs = {"inputs/environment.json": env_raw,
                                  "inputs/public-log-review.json": rights_raw}
            # Private actual bytes, separate from prior owner-approved proof index.
            self.api_evidence = observations
            self.admitted_scope_sha256 = sha(canonical(record))
        except BaseException:
            self.failed = True
            raise
