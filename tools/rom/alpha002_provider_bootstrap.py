# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Pre-root provider primitives. No CLI, credentials, activation or project imports.

An independently installed launcher MUST authenticate this module, interpreter,
stdlib/loader and policy digest BEFORE starting Python, on an immutable host,
under an independent whole-job watchdog/quota. Self-checks below do not create
that trust. No caller may use these results as runtime permission.
"""
import base64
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
import zlib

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


def startup(policy_raw, expected_pin, *, checkpoint=None):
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
    policy_shape(policy)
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
        if checkpoint is not None:
            checkpoint()
        trusted_bytes(name, expected)
    if checkpoint is not None:
        checkpoint()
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

    def begin_transfer(self, *, seconds=120, reserve=0):
        need(self.job_started_unix is not None and self.transfer_end_ns is None,
             "transfer before authenticated admission or repeated transfer")
        self.remaining("admission")
        need(integer(seconds, 1, 120) and integer(reserve, 0, 220),
             "bounded transfer allocation")
        now = time.monotonic_ns()
        if reserve:
            need(now+(seconds+reserve+80)*NS <= self.end_ns, "HOLD: remaining whole-job allocation")
        self.transfer_end_ns = min(now+seconds*NS, self.end_ns-(80+reserve)*NS)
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
        self.active = None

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
        if self.active is not None:
            active_kind, end = self.active
            need(kind == active_kind, "transport response scope")
            n = min(n, end-self.used[kind])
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
    def __init__(self, policy, deadline, schedule, guard):
        self.policy, self.deadline = policy, deadline
        self.budget = Budget()
        self.ledger = []
        self.schedule, self.guard = schedule, guard
        self._snapshot = self.accounting()
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_verify_locations(cadata=trusted_bytes(
            policy["ca_path"], policy["host_files"][policy["ca_path"]], MIB).decode("ascii"))
        self.context.set_alpn_protocols(["http/1.1"])

    def accounting(self):
        return (self.budget.requests, self.budget.api_requests,
                tuple(sorted(self.budget.used.items())), self.budget.failed,
                sha(canonical(self.ledger)))

    def reject(self):
        # Poison before any fallible ledger inspection or serialization.
        self.budget.failed = True
        # One terminal denial, no caller strings, exception text or credentials.
        if not self.ledger or self.ledger[-1]["status"] == "complete":
            self.ledger.append({"status": "denied", "received": 0})
        self._snapshot = self.accounting()

    def request(self, kind, host, path, cap, phase, token=None, body=None, media=None):
        need(not self.budget.failed, "transport unavailable")
        before, reserved, at = 0, False, None
        started = time.monotonic_ns()
        outcome, result_pin = "failed", None
        failure = None
        try:
            need(self.accounting() == self._snapshot and self.budget.active is None,
                 "unchanged transport accounting")
            self.guard(phase)
            self.budget.begin(kind)
            reserved = True
            before = self.budget.used[kind]
            at = self.budget.requests-1
            need(at < len(self.schedule), "request schedule exhausted")
            row = self.schedule[at]
            need((kind, host, path, cap, phase, media) ==
                 tuple(row[k] for k in ("kind", "host", "path", "cap", "phase", "media"))
                 and type(cap) is int and
                 (body is None if row["body"] is None else
                  type(body) is bytes and body.hex() == row["body"])
                 and (kind == "api") == (token is not None)
                 and (token is None or (type(token) is str and
                      re.fullmatch(r"[A-Za-z0-9_.-]{1,4096}", token)))
                 and self.policy["endpoints"][host] == row["ip"],
                 "exact scheduled HTTPS operation")
            need(row["wire"] < self.budget.left(kind), "remaining response envelope")
            # Allow a single additional byte solely to distinguish EOF from
            # excess plaintext. It is charged and rejected if delivered.
            self.budget.active = (kind, before+row["wire"]+1)
            head = [("POST" if body is not None else "GET")+" "+path+" HTTP/1.1",
                    "Host: "+host, "Connection: close",
                    "User-Agent: alpha002-reviewed-provider", "Accept-Encoding: identity"]
            if token is not None:
                head.extend(("Authorization: Bearer "+token,
                             "Accept: application/vnd.github+json",
                             "X-GitHub-Api-Version: 2022-11-28"))
            if body is not None:
                head.extend(("Content-Type: "+media, "Content-Length: "+str(len(body))))
            request = ("\r\n".join(head)+"\r\n\r\n").encode("ascii")+(body or b"")
            need(len(request) <= 16384, "HTTP request bound")
            ip = ipaddress.ip_address(row["ip"])
            family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
            with socket.socket(family, socket.SOCK_STREAM) as raw:
                raw.settimeout(min(10.0, self.deadline.remaining(phase)))
                raw.connect((str(ip), 443))
                raw.settimeout(min(10.0, self.deadline.remaining(phase)))
                with self.context.wrap_socket(raw, server_hostname=host,
                                              suppress_ragged_eofs=False) as tls:
                    need(tls.selected_alpn_protocol() in (None, "http/1.1"), "HTTP protocol")
                    tls.settimeout(min(10.0, self.deadline.remaining(phase)))
                    tls.sendall(request)
                    value, fields = response(Wire(tls, self.budget, kind, self.deadline, phase),
                                             row["body_cap"])
            self.deadline.remaining(phase)
            need(self.budget.used[kind]-before <= row["wire"], "response envelope exceeded")
            content_type = fields.get(b"content-type", b"")
            expected = row["response_media"].encode("ascii")
            need((re.fullmatch(re.escape(expected)+rb"(?:; charset=utf-8)?", content_type)
                  if kind == "api" else content_type == expected), "exact response media")
            need(row["exact"] is None or len(value) == row["exact"], "exact response body extent")
            result_pin = identity(value)
            outcome = "complete"
            return value, fields
        except BaseException as exc:
            self.budget.failed = True
            failure = exc
            raise
        finally:
            self.budget.active = None
            try:
                if reserved:
                    self.ledger.append({"kind": kind, "operation": at,
                        "start_ns": started, "end_ns": time.monotonic_ns(),
                        "received": self.budget.used[kind]-before, "status": outcome,
                        "response": result_pin})
                else:
                    self.ledger.append({"status": "failed", "received": 0})
                self._snapshot = self.accounting()
            except BaseException:
                self.budget.failed = True
                if failure is None:
                    raise
                if hasattr(failure, "add_note"):
                    failure.add_note("transport accounting incomplete")


def epoch(value):
    need(type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value),
         "UTC timestamp required")
    return int(datetime.datetime.fromisoformat(value[:-1]+"+00:00").timestamp())


def record_scope(record, now):
    """Validate exact schema; the launcher separately authenticates the pin."""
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
         type(record["owner_id"]) is int and type(record["repository_id"]) is int and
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



def run_job_scope(record, run, jobs, now):
    need(all(integer(x, 1) for x in (run["id"], run["workflow_id"],
          run["repository"]["id"], run["head_repository"]["id"], run["actor"]["id"],
          run["triggering_actor"]["id"])) and
         run["id"] == record["run_id"] and run["workflow_id"] == record["workflow_id"] and
         type(run["run_attempt"]) is int and run["run_attempt"] == 1 and
         run["head_sha"] == record["checkout"] and run["head_branch"] == "main" and
         run["path"] in (WORKFLOW, WORKFLOW+"@refs/heads/main") and run["event"] == "workflow_dispatch" and
         run["repository"]["id"] == run["head_repository"]["id"] == REPO_ID and
         run["actor"]["id"] == run["triggering_actor"]["id"] == OWNER_ID and
         run["status"] == "in_progress" and run["conclusion"] is None,
         "actual run identity")
    need(integer(jobs["total_count"], 1, 1) and type(jobs["jobs"]) is list and
         len(jobs["jobs"]) == 1, "actual workflow/job inventory")
    job = jobs["jobs"][0]
    need(integer(job["id"], 1) and integer(job["run_id"], 1) and
         job["id"] == record["job_id"] and job["run_id"] == run["id"] and
         type(job["run_attempt"]) is int and job["run_attempt"] == 1 and
         job["head_sha"] == record["checkout"] and job["name"] == "Alpha 002 artwork review" and
         job["status"] == "in_progress" and job["conclusion"] is None and
         epoch(run["run_started_at"]) <= epoch(job["started_at"]) <= now,
         "actual job identity")
    return epoch(job["started_at"])


def admission_scope(record, observed, deployment, statuses, now):
    """Exact actual API predicates on internally retrieved observations."""
    record_scope(record, now)
    run, jobs, workflow, env, history = (observed[k] for k in
        ("run", "jobs", "workflow", "environment", "history"))
    started = run_job_scope(record, run, jobs, now)
    job = jobs["jobs"][0]
    need(integer(workflow["id"], 1) and workflow["id"] == record["workflow_id"] and
         workflow["path"] == WORKFLOW and workflow["state"] == "active",
         "actual workflow/job inventory")
    need(type(env["id"]) is int and env["id"] == record["environment_id"] and env["name"] == ENVIRONMENT and
         env["can_admins_bypass"] is False and canonical(env["deployment_branch_policy"]) ==
         canonical({"protected_branches": False, "custom_branch_policies": True}) and
         observed["branches"] == ["main"], "protected environment")
    reviewers = [x for x in env["protection_rules"] if x["type"] == "required_reviewers"]
    need(type(env["protection_rules"]) is list and len(env["protection_rules"]) == 1 and
         len(reviewers) == 1 and reviewers[0]["prevent_self_review"] is False and
         len(reviewers[0]["reviewers"]) == 1 and reviewers[0]["reviewers"][0]["type"] == "User" and
         reviewers[0]["reviewers"][0]["reviewer"]["id"] == OWNER_ID,
         "actual owner reviewer")
    need(type(history) is list and len(history) == 1 and history[0]["state"] == "approved" and
         history[0]["user"]["id"] == OWNER_ID and len(history[0]["environments"]) == 1 and
         integer(history[0]["environments"][0]["id"], 1) and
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
         epoch(deployment["created_at"]) <= started <= epoch(statuses[0]["created_at"]) <= now,
         "HOLD: actual deployment-to-job binding unavailable")
    return started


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
         canonical(index["scope"]) == canonical({k: record[k] for k in ("checkout", "ancestor", "workflow_blob",
                                                  "run_id", "job_id", "attempt")}) and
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


def marker_stat(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def marker_identity(fd, parent, size):
    st = os.fstat(fd)
    mount = mount_identity(fd)
    need(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and
         stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1 and
         st.st_dev == parent[0] and mount == parent[-1] and st.st_size == size,
         "consumption marker identity/device/mount")
    return marker_stat(st)+(mount,)


def verify_marker(directory, name, raw, expected):
    """Read and re-open the exact name while the original read FD is held.

    The second nofollow open, not just stat, detects a named mount change.
    These bounded checks do not establish atomicity or independent durability.
    """
    need(type(raw) is bytes and 0 < len(raw) <= 16384, "bounded consumption marker")
    parent = service_identity(directory)
    flags = os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
    fd = os.open(name, flags, dir_fd=directory)
    try:
        need(marker_identity(fd, parent, len(raw)) == expected, "consumed marker identity")
        need(os.read(fd, len(raw)+1) == raw, "consumed marker bytes")
        need(marker_identity(fd, parent, len(raw)) == expected, "consumed marker changed during read")
        named = os.open(name, flags, dir_fd=directory)
        try:
            need(marker_identity(named, parent, len(raw)) == expected and
                 marker_stat(os.stat(name, dir_fd=directory, follow_symlinks=False)) == expected[:-1] and
                 marker_identity(fd, parent, len(raw)) == expected and
                 service_identity(directory) == parent, "consumed marker named identity after read")
        finally:
            os.close(named)
    finally:
        os.close(fd)


def consume(directory, record):
    """Local persistent service-owned one-use marker; never remove on failure.

    Cross-run durability and exclusive service UID are external prerequisites.
    """
    need(integer(directory, 0), "retained consumption descriptor")
    fd = os.dup(directory)
    try:
        parent = service_identity(fd)
        name = "run-"+str(record["run_id"])+"-attempt-1"
        raw = canonical(record)
        need(0 < len(raw) <= 16384, "bounded consumption marker")
        out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                      os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=fd)
        directory_sync_attempted = False
        try:
            marker_identity(out, parent, 0)
            need(os.write(out, raw) == len(raw), "consumption write")
            os.fsync(out)
            marker = marker_identity(out, parent, len(raw))
            directory_sync_attempted = True
            os.fsync(fd)
            verify_marker(fd, name, raw, marker)
            need(marker_identity(out, parent, len(raw)) == marker and
                 service_identity(fd) == parent, "created consumption marker identity")
            return marker
        except BaseException as exc:
            # Preserve even a partially written marker. Attempt directory
            # persistence if not yet attempted; do not retry a failed sync.
            if not directory_sync_attempted:
                try:
                    os.fsync(fd)
                except BaseException:
                    if hasattr(exc, "add_note"):
                        exc.add_note("consumption directory sync incomplete")
            raise
        finally:
            os.close(out)
    finally:
        os.close(fd)


def ident(rec):
    return {k: rec[k] for k in ("bytes", "sha256")}


def declared_pin(rec, cap=128*MIB, positive=False):
    keys(rec, ("bytes", "sha256"), "declared byte pin")
    need(integer(rec["bytes"], int(positive), cap) and hexid(rec["sha256"]), "declared byte bound")
    return rec


def member_path(path):
    relative(path)
    need("~" not in path and len(path.split("/")) <= 64, "consumer path grammar")
    return path


def member_absolute(path):
    absolute(path)
    member_path(path[1:])
    return path


def policy_shape(policy):
    host = policy["host_files"]
    need(type(host) is dict and 0 < len(host) <= 4096, "host startup inventory")
    for name, rec in host.items():
        member_absolute(name)
        declared_pin(rec)
    need(sum(x["bytes"] for x in host.values()) <= 512*MIB and
         policy["bootstrap_path"] in host and policy["ca_path"] in host and
         0 < host[policy["ca_path"]]["bytes"] <= MIB, "host startup pins")
    endpoints = policy["endpoints"]
    need(type(endpoints) is dict and {"api.github.com", "github.com"} <= set(endpoints) <=
         {"api.github.com", "github.com", "archive.ubuntu.com", "security.ubuntu.com",
          "azure.archive.ubuntu.com"}, "literal HTTPS endpoints")
    for value in endpoints.values():
        need(type(value) is str and str(ipaddress.ip_address(value)) == value,
             "canonical endpoint address")
    keys(policy["tools"], ("git", "gpgv", "zstd"), "provider tool inventory")
    for role, rec in policy["tools"].items():
        keys(rec, ("path", "bytes", "sha256"), "provider tool pin")
        declared_pin(ident(rec), (64 if role == "git" else 32)*MIB, True)
        need(host.get(member_absolute(rec["path"])) == ident(rec), "tool host pin")
    collision = policy["git_collision"]
    keys(collision, ("path", "bytes", "sha256"), "collision fixture pin")
    declared_pin(ident(collision), MIB, True)
    need(host.get(member_absolute(collision["path"])) == ident(collision), "collision host pin")
    need(type(policy["ubuntu"]) is dict and len(policy["ubuntu"]) <= 128, "Ubuntu policy")
    dirs = [member_absolute(policy[k]) for k in ("consumption_dir", "work_dir", "pool_dir")]
    need(len(set(dirs)) == 3 and not any(a.startswith(b+"/") for a in dirs for b in dirs if a != b),
         "separate service paths")


# Declaration counterparts of unchanged provision/git/dependency consumers.
# No import of project code before the independently authenticated launch.
REQUIRED_SOURCE = (
    "docs/ooonana/branding/alpha-002/owner-sleep.svg",
    "docs/ooonana/branding/alpha-002/render-contract.json",
    *("tools/rom/"+n for n in (
        "alpha002_artwork.py", "alpha002_render.py", "alpha002_inputs.py",
        "alpha002_preflight.py", "alpha002_compose.py", "alpha002_control.py",
        "alpha002_boundary.py", "alpha002_runtime.py", "alpha002_driver.py",
        "alpha002_delivery.py", "alpha002_packaging.py", "candidate_intake.py",
        "alpha002_admission.py", "alpha002_observation.py", "alpha002_supervisor.py",
        "alpha002_namespace.py", "alpha002_preview_worker.py",
        "alpha002_pango_observer.c", "edit_image.py",
        "manifests/alpha-002-composition.json", "alpha002_provision.py",
        "alpha002_git_closure.py", "alpha002_dependency_closure.py", "alpha002_integration.py",
        "alpha002_provider_bootstrap.py", "alpha002_provider_acquisition.py")),
    WORKFLOW, "docs/ooonana/baseline/verify.py")
INPUTS = {"inputs/environment.json", "inputs/closure.json",
          "inputs/public-log-review.json", "inputs/observer-build.json"}
FONTCONFIG = "etc/alpha002-fontconfig.xml"
MAGICK_POLICY = "etc/ImageMagick-6/policy.xml"
ROLE_KEYS = {"python", "git", "observer", "rsvg-convert", "convert", "fc-match",
             "regular_font", "bold_font"}
EMPTY_DIRS = {"repo/.git/objects/info", "repo/.git/objects/pack",
              "repo/.git/refs/heads", "repo/.git/refs/tags"}
BUILD_REQUIRED = {"/usr/include/pango-1.0/pango/pangocairo.h",
                  "/usr/include/pango-1.0/pango/pangofc-font.h",
                  "/usr/include/fontconfig/fontconfig.h", "/usr/include/cairo/cairo.h",
                  *("/usr/include/"+n for n in ("dlfcn.h", "fcntl.h", "stdio.h", "stdlib.h", "string.h", "unistd.h")),
                  *("/usr/lib/x86_64-linux-gnu/pkgconfig/"+n+".pc" for n in ("pangocairo", "pangoft2", "fontconfig"))}


def elf_declaration(info):
    """Representable metadata of unchanged dependency_closure.elf, not ELF proof."""
    keys(info, ("kind", "interp", "needed", "soname", "rpath", "runpath", "dynamic"), "declared ELF shape")
    need(type(info["kind"]) is int and info["kind"] in (1, 2, 3) and
         type(info["dynamic"]) is bool and type(info["needed"]) is list and
         len(info["needed"]) <= 256 and
         all(type(v) is str and "/" not in v and member_path(v) == v for v in info["needed"]) and
         len(set(info["needed"])) == len(info["needed"]), "declared ELF fields")
    for k in ("soname", "rpath", "runpath"):
        value = info[k]
        need(value is None or type(value) is str and 1 <= len(value) <= 4096 and
             all(32 <= ord(c) <= 126 for c in value), "declared ELF string")
    interp = info["interp"]
    if interp is not None:
        need(type(interp) is str and 1 <= len(interp) <= 511 and
             member_absolute(interp) == interp, "declared ELF interpreter")
    if not info["dynamic"]:
        need(not info["needed"] and all(info[k] is None for k in ("soname", "rpath", "runpath")),
             "declared non-dynamic ELF metadata")
    if info["kind"] == 1:
        need(not info["dynamic"] and interp is None, "declared relocatable ELF metadata")


def graph_declaration(graph, inventory, roots, tick):
    keys(graph, ("roots", "nodes"), "dependency graph declaration")
    need(type(graph["roots"]) is list and type(graph["nodes"]) is dict and
         0 < len(inventory) <= 4096 and set(graph["nodes"]) == set(inventory) and
         0 < len(graph["roots"]) <= 4096 and len(set(graph["roots"])) == len(graph["roots"])
         and set(graph["roots"]) == set(roots) <= set(inventory)
         and sum(r["bytes"] for r in inventory.values()) <= 512*MIB, "declared graph inventory")
    edges, count = {}, 0
    for name, node in graph["nodes"].items():
        tick()
        member_absolute(name)
        keys(node, ("elf", "needed", "extra"), "declared graph node")
        info = node["elf"]
        if info is not None:
            elf_declaration(info)
        need(type(node["needed"]) is dict and type(node["extra"]) is list and
             len(node["extra"]) <= 4096 and len(set(node["extra"])) == len(node["extra"]) and
             set(node["needed"]) == set(info["needed"] if info else []), "declared dependencies")
        targets = list(node["needed"].values())+node["extra"]
        if info and info["interp"] is not None:
            targets.append(info["interp"])
        need(all(type(v) is str and v in inventory for v in targets), "declared graph target")
        edges[name] = targets
        count += len(targets)
        need(count <= 65536, "declared graph edge ceiling")
    for name, node in graph["nodes"].items():
        tick()
        for soname, target in node["needed"].items():
            info = graph["nodes"][target]["elf"]
            need(info is not None and info["kind"] == 3 and
                 (target.rsplit("/", 1)[-1] == soname or info["soname"] == soname), "declared dependency name")
        if node["elf"] and node["elf"]["interp"]:
            info = graph["nodes"][node["elf"]["interp"]]["elf"]
            need(info is not None and info["kind"] in (2, 3), "declared ELF loader")
    seen, todo = set(), list(roots)
    while todo:
        tick()
        name = todo.pop()
        if name not in seen:
            seen.add(name)
            todo.extend(edges[name])
    need(seen == set(inventory), "unreachable declared dependency entries")
    return edges


def packet(raw):
    return ("%04x" % (len(raw)+4)).encode("ascii")+raw


def request_schedule(record, policy, recipe, bounds):
    """Exact finite plan; later terminal API requests have no grant here."""
    base = "/repos/"+REPO
    run = "/actions/runs/"+str(record["run_id"])
    env = "/environments/"+ENVIRONMENT
    deploy = "/deployments/"+str(policy["deployment_id"])
    rows = []
    def add(kind, host, path, cap, media=None, body=None, exact=None, expected=None):
        need(host in policy["endpoints"], "missing scheduled endpoint")
        rows.append({"kind": kind, "host": host, "path": path, "cap": cap,
                     "phase": "admission" if kind == "api" else "transfer",
                     "media": media, "body": None if body is None else body.hex(),
                     "ip": policy["endpoints"][host], "exact": exact, "expected": expected})
    for path in (run, run+"/attempts/1/jobs?per_page=100",
                 "/actions/workflows/"+str(record["workflow_id"]), env,
                 run+"/approvals", env+"/deployment-branch-policies?per_page=100",
                 deploy, deploy+"/statuses?per_page=100", "/git/ref/heads/main",
                 "/contents/"+WORKFLOW+"?ref="+record["checkout"]):
        add("api", "api.github.com", base+path, 2*MIB)
    add("git", "github.com", "/"+REPO+".git/info/refs?service=git-upload-pack", MIB,
        expected="application/x-git-upload-pack-advertisement")
    want = packet(("want "+record["checkout"]+" ofs-delta\n").encode())+b"0000"+packet(b"done\n")
    add("git", "github.com", "/"+REPO+".git/git-upload-pack", 256*MIB,
        "application/x-git-upload-pack-request", want, expected="application/x-git-upload-pack-result")
    for name, rec in sorted(recipe["packages"].items()):
        p = policy["ubuntu"][name]
        host = p["host"]
        root = "/ubuntu/dists/"+p["suite"]+"/"
        for path, key in ((root+"InRelease", "release"), (root+p["index_path"], "index"),
                          (rec["url"][8+len(host):], "archive")):
            add("ubuntu", host, path, rec[key]["bytes"], exact=rec[key]["bytes"])
    need(type(bounds) is list and len(bounds) == len(rows) <= 396, "exact response bound inventory")
    sums = dict.fromkeys(CAPS, 0)
    for row, bound in zip(rows, bounds):
        keys(bound, ("body", "wire", "media"), "response envelope declaration")
        need(integer(bound["body"], 1, row["cap"]) and
             integer(bound["wire"], bound["body"]+32, CAPS[row["kind"]]-1) and
             (row["exact"] is None or row["exact"] == bound["body"]) and
             type(bound["media"]) is str and re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+", bound["media"]),
             "bounded response allowance")
        need((row["kind"] != "api" or bound["media"] in ("application/json", "application/vnd.github+json")) and
             (row["expected"] is None or row["expected"] == bound["media"]), "reviewed response media")
        row.update(body_cap=bound["body"], wire=bound["wire"], response_media=bound["media"])
        sums[row["kind"]] += bound["wire"]
    need(all(sums[k] < CAPS[k] for k in sums), "aggregate response envelope ceiling")
    return tuple(rows)


def checkout_declaration(paths, objects, files, tick):
    """Consumer expanded checkout bounds; count each path, not unique objects."""
    need(type(paths) is dict and 0 < len(paths) <= 24000, "declared checkout paths")
    directories, total = set(), 0
    for path, entry in paths.items():
        tick()
        member_path(path)
        need(all(p.lower() != ".git" for p in path.split("/")), "reserved repository path")
        need(type(entry) is list and len(entry) == 2 and entry[0] in ("100644", "100755") and
             objects[entry[1]]["type"] == "blob" and ident(files["repo/"+path]) == ident(objects[entry[1]])
             and files["repo/"+path]["mode"] == (0o555 if entry[0] == "100755" else 0o444),
             "declared repository path pin")
        total += objects[entry[1]]["bytes"]
        need(total <= 1<<30, "expanded checkout byte ceiling")
        bits = path.split("/")
        for i in range(1, len(bits)):
            tick()
            parent = "/".join(bits[:i])
            need(parent not in paths, "checkout file/directory conflict")
            directories.add(parent)
            need(len(paths)+len(directories) <= 24000, "expanded checkout entry ceiling")
    return directories, total


def provider_paths(policy, fit):
    # The acquisition source location is an exact independently pinned
    # feasibility field, not a discovered sibling or a path from an import.
    need("acquisition_path" in fit, "independent acquisition source path required")
    paths = {"alpha002_provider_bootstrap.py": policy["bootstrap_path"],
             "alpha002_provider_acquisition.py": fit["acquisition_path"]}
    for name, path in paths.items():
        need(member_absolute(path).rsplit("/", 1)[-1] == name and
             path in policy["host_files"], "independent provider source path")
        declared_pin(policy["host_files"][path], MIB, True)
    need(len(set(paths.values())) == 2, "distinct provider source paths")
    return paths


def declaration_preflight(record, policy, recipe, manifest, fit, tick):
    """Validate available declarations, not actual Git/ELF/archive provenance."""
    files, dirs = manifest["files"], manifest["directories"]
    need(type(files) is dict and 0 < len(files) <= 24000 and type(dirs) is list and
         len(dirs) <= 24000 and dirs == sorted(set(dirs)), "manifest declaration inventory")
    for path, rec in files.items():
        tick()
        member_path(path)
        keys(rec, ("bytes", "sha256", "mode"), "manifest file schema")
        declared_pin(ident(rec))
        need(type(rec["mode"]) is int and rec["mode"] in (0o444, 0o555, 0o644, 0o755), "manifest file mode")
    for path in dirs:
        member_path(path)
        need(path not in files, "manifest path conflict")
    packages = recipe["packages"]
    need(type(packages) is dict and set(packages) == set(policy["ubuntu"]) and len(packages) <= 128,
         "exact Ubuntu selection")
    pool, evidence, runner, members = {}, {}, {}, {name: {} for name in packages}
    def add(rec):
        declared_pin(rec)
        need(pool.setdefault(rec["sha256"], rec) == rec, "conflicting payload pin")
    for name, rec in packages.items():
        tick()
        keys(rec, ("version", "arch", "url", "archive", "release", "index", "keyring",
                   "license", "evidence"), "package pin schema")
        need(re.fullmatch(r"[a-z0-9][a-z0-9+.-]{0,127}", name) and
             type(rec["version"]) is str and re.fullmatch(r"[A-Za-z0-9.+:~_-]{1,128}", rec["version"])
             and rec["arch"] in ("amd64", "all") and type(rec["url"]) is str and
             re.fullmatch(r"https://(?:archive|security|azure\.archive)\.ubuntu\.com/ubuntu/pool/[A-Za-z0-9_+./~-]+\.deb", rec["url"]),
             "declared package origin/version")
        host, path = rec["url"][8:].split("/", 1)
        relative(path)
        p = policy["ubuntu"][name]
        keys(p, ("host", "suite", "codename", "component", "index_path", "keyring_path",
                 "signing_fingerprint", "license_member"), "Ubuntu policy declaration")
        need(host == p["host"] and host in policy["endpoints"] and
             all(re.fullmatch(r"[a-z0-9-]+", p[k]) for k in ("suite", "codename", "component")) and
             re.fullmatch(r"[0-9A-F]{40}", p["signing_fingerprint"]) and
             re.fullmatch(re.escape(p["component"])+r"/binary-amd64/Packages\.(?:xz|gz|zst)",
                          member_path(p["index_path"])) and
             policy["host_files"].get(member_absolute(p["keyring_path"])) == rec["keyring"],
             "Ubuntu origin/keyring/index declaration")
        member_path(p["license_member"])
        for key in ("archive", "release", "index", "keyring", "license", "evidence"):
            declared_pin(rec[key], MIB if key == "keyring" else 128*MIB, True)
            add(rec[key])
            evidence[rec[key]["sha256"]] = rec[key]
    need(sum(v["bytes"] for v in evidence.values()) <= 128*MIB, "unique package evidence cap")
    for group in ("runtime", "host", "build"):
        table = recipe[group]
        need(type(table) is dict and 0 < len(table) <= (24000 if group == "runtime" else 4096),
             "source table declaration")
        total = 0
        for name, rec in table.items():
            tick()
            keys(rec, ("bytes", "sha256", "origin", "locator", "package"), "source pin schema")
            p = ident(rec)
            add(p)
            total += p["bytes"]
            if group == "runtime":
                member_path(name)
                need(name.split("/")[0] in ("usr", "lib", "lib64", "bin", "etc", "fonts", "inputs")
                     and not name.lower().endswith((".img", ".raw", ".pgm", ".zst", ".zip", ".apk"))
                     and not name.endswith("Readom.sh") and name in files and ident(files[name]) == p,
                     "runtime declaration scope")
            else:
                member_absolute(name)
                need(policy["host_files"].get(name) == p, "independent installed source pin")
            origin = rec["origin"]
            if origin == "ubuntu-member":
                need(type(rec["package"]) is str and rec["package"] in members and
                     members[rec["package"]].setdefault(member_path(rec["locator"]), p) == p,
                     "package member declaration")
            elif origin == "runner-file":
                loc = member_absolute(rec["locator"])
                need(rec["package"] is None and (group == "runtime" or name == loc) and
                     runner.setdefault(loc, p) == p and policy["host_files"].get(loc) == p,
                     "runner source declaration")
            elif origin == "reviewed-config":
                need(group == "runtime" and rec["package"] is None and rec["locator"] == name and
                     name in INPUTS|{FONTCONFIG, MAGICK_POLICY} and files[name]["mode"] in (0o444, 0o644),
                     "reviewed config declaration")
            elif origin == "observer-output":
                need(group == "runtime" and rec["package"] is None and rec["locator"] == name and
                     name.endswith(".so"), "observer output declaration")
            else:
                raise ValueError("unapproved input origin")
        need(total <= (1<<30 if group == "runtime" else 512*MIB), "source byte ceiling")
    need(all(members.values()), "unused package declaration")
    for name, rec in packages.items():
        tick()
        license_name = policy["ubuntu"][name]["license_member"]
        need(license_name not in members[name] or members[name][license_name] == rec["license"],
             "package license/member alias pin")
    runtime, host, build = (recipe[k] for k in ("runtime", "host", "build"))
    roles = manifest["worker_roles"]
    keys(roles, ROLE_KEYS, "worker roles")
    need(all(member_absolute(p)[1:] in runtime for p in roles.values()) and
         len(set(roles.values())) == len(roles) and roles["git"] == "/usr/bin/git" and
         re.fullmatch(r"/usr/bin/python3(?:\.[0-9]+)?", roles["python"]) and
         roles["regular_font"] == "/fonts/DejaVuSans.ttf" and roles["bold_font"] == "/fonts/DejaVuSans-Bold.ttf"
         and {p for p in runtime if p.startswith("inputs/")} == INPUTS and
         {p for p in runtime if p.startswith("fonts/")} == {"fonts/DejaVuSans.ttf", "fonts/DejaVuSans-Bold.ttf"}
         and {p for p, v in runtime.items() if v["origin"] == "observer-output"} == {roles["observer"][1:]}
         and all(runtime[p]["origin"] == "reviewed-config" for p in INPUTS|{FONTCONFIG, MAGICK_POLICY})
         and {p for p in runtime if p.rsplit("/", 1)[-1] == "policy.xml"} == {MAGICK_POLICY},
         "fixed worker declaration")
    for role in ROLE_KEYS-{"regular_font", "bold_font", "observer"}:
        need(files[roles[role][1:]]["mode"] in (0o555, 0o755), "worker executable mode")
    tools = manifest["host_tools"]
    keys(tools, ("python", "strace", "seccomp"), "host tool declaration")
    for rec in tools.values():
        keys(rec, ("path", "bytes", "sha256"), "host tool pin")
        need(ident(host[member_absolute(rec["path"])]) == ident(rec), "host tool bytes")
    need(tools["strace"]["path"] == "/usr/bin/strace" and
         re.fullmatch(r"/usr/bin/python3(?:\.[0-9]+)?", tools["python"]["path"]) and
         re.fullmatch(r"/usr/lib/[A-Za-z0-9_.+-]+/libseccomp\.so\.[0-9.]+", tools["seccomp"]["path"]) and
         canonical(manifest["host_files"]) == canonical({p: ident(v) for p, v in host.items()}),
         "fixed host declaration")
    observer = recipe["observer"]
    keys(observer, ("compiler", "linker", "pkg_config", "argv", "output", "evidence"), "observer recipe")
    required = [member_absolute(observer[k]) for k in ("compiler", "linker", "pkg_config")]
    need(set(required)|BUILD_REQUIRED <= set(build) and observer["output"] == roles["observer"], "observer build declaration")
    includes = {"/usr/include"}
    for name in build:
        if name.startswith("/usr/include/") and name.endswith(".h"):
            parts = name[len("/usr/include/"):].split("/")
            if len(parts) > 1:
                includes.add("/usr/include/"+parts[0])
        elif name.startswith("/usr/lib/x86_64-linux-gnu/") and name.endswith(".h"):
            includes.add(name.rsplit("/", 1)[0])
    argv = [observer["compiler"], "-std=c11", "-fPIC", "-shared", "-O2", "-Wall",
            "-Wextra", "-Werror", "-Wl,-z,relro,-z,now,-z,defs",
            *("-I"+n for n in sorted(includes)), "/repo/tools/rom/alpha002_pango_observer.c",
            "-lpangocairo-1.0", "-lpangoft2-1.0", "-lfontconfig", "-ldl", "-o", observer["output"]]
    need(len(includes) <= 128 and all("@" not in n for n in includes|{argv[0], argv[-1]}) and
         observer["argv"] == argv and len(argv) <= 256, "observer argv declaration")
    graphs = recipe["graphs"]
    keys(graphs, ("worker", "host", "build"), "graph inventory")
    worker = {"/"+p: rec for p, rec in runtime.items() if p not in INPUTS}
    graph_declaration(graphs["worker"], worker, [*roles.values(), "/"+FONTCONFIG], tick)
    graph_declaration(graphs["host"], host, [r["path"] for r in tools.values()], tick)
    graph_declaration(graphs["build"], build, required, tick)
    need("/"+MAGICK_POLICY in graphs["worker"]["nodes"][roles["convert"]]["extra"], "converter policy declaration")
    for graph, names in ((graphs["worker"], [roles[k] for k in ROLE_KEYS-{"regular_font", "bold_font"}]),
                         (graphs["host"], [r["path"] for r in tools.values()]), (graphs["build"], required)):
        need(all(graph["nodes"][n]["elf"] is not None and graph["nodes"][n]["elf"]["kind"] in (2, 3)
                 for n in names), "declared tool ELF")
    info = graphs["worker"]["nodes"][roles["observer"]]["elf"]
    need(info["kind"] == 3 and info["dynamic"] and info["interp"] is None, "declared observer ABI")
    tracer = graphs["host"]["nodes"][tools["strace"]["path"]]["elf"]
    need(not tracer["dynamic"] and tracer["interp"] is None, "declared static tracer")
    repo = recipe["repository"]
    keys(repo, ("checkout", "ancestor", "tree", "objects", "zlib_version"), "repository declaration")
    objects = repo["objects"]
    need(repo["zlib_version"] == zlib.ZLIB_RUNTIME_VERSION and hexid(repo["tree"], 40) and
         type(objects) is dict and 0 < len(objects) <= 24000, "repository object inventory")
    for oid, rec in objects.items():
        tick()
        keys(rec, ("type", "bytes", "sha256"), "typed object declaration")
        need(hexid(oid, 40) and rec["type"] in ("commit", "tree", "blob"), "typed object identity")
        declared_pin(ident(rec), 128*MIB if rec["type"] == "blob" else MIB, rec["type"] == "commit")
        add(ident(rec))
    raw = sum(r["bytes"] for r in objects.values())
    need(raw <= 512*MIB and all(objects[repo[k]]["type"] == t for k, t in
         (("checkout", "commit"), ("ancestor", "commit"), ("tree", "tree"))), "repository scope")
    paths = fit["paths"]
    need(type(paths) is dict and 0 < len(paths) <= 24000 and set(REQUIRED_SOURCE) <= set(paths),
         "independently reviewed path declaration required")
    checkout_declaration(paths, objects, files, tick)
    need(paths[WORKFLOW] == ["100644", WORKFLOW_BLOB], "exact workflow declaration")
    ancestor = fit["ancestor_paths"]
    need(type(ancestor) is dict and set(ancestor) == set(REQUIRED_SOURCE) and
         all(paths[k][0] == "100644" and ancestor[k] == paths[k] for k in REQUIRED_SOURCE),
         "reviewed ancestor path declarations")
    # startup verified actual independently pinned host bytes. Bind BOTH
    # selected host source pins to the checkout and required ancestor entries
    # before any API request. Actual Git reachability remains a later check.
    for name, installed in provider_paths(policy, fit).items():
        need(ident(objects[paths["tools/rom/"+name][1]]) == policy["host_files"][installed],
             "provider "+("bootstrap" if name == "alpha002_provider_bootstrap.py" else "acquisition")+" declaration")
    loose = {"repo/.git/objects/"+oid[:2]+"/"+oid[2:] for oid in objects}
    need(all(files[p]["mode"] == 0o444 for p in loose), "declared loose object mode")
    for name, data in (("repo/.git/HEAD", (repo["checkout"]+"\n").encode("ascii")),
                       ("repo/.git/config", b"[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tfilemode = true\n"),
                       ("run/alpha002/admission.json", b"")):
        need(files[name]["mode"] == 0o444, "declared staging metadata mode")
        pin(data, ident(files[name]))
    expected = set(runtime)|{"repo/"+p for p in paths}|loose|{"repo/.git/HEAD", "repo/.git/config",
                                                                  "run/alpha002/admission.json"}
    need(expected == set(files), "exact declared root file inventory")
    parents = set(EMPTY_DIRS)|{"scratch", "proc", "dev"}
    for p in expected|EMPTY_DIRS:
        tick()
        bits = p.split("/")
        parents.update("/".join(bits[:i]) for i in range(1, len(bits)))
        need(len(parents) <= 24000, "declared directory ceiling")
    need(parents == set(dirs) and not parents.intersection(files), "exact declared root directories")
    for name, value in (("runner_evidence", {"kind": "alpha002-runner-file-evidence",
                                        "image": recipe["runner_image"], "files": runner}),
                    ("git_evidence", {"kind": "alpha002-git-object-evidence",
                                      "checkout": repo["checkout"], "ancestor": repo["ancestor"],
                                      "tree": repo["tree"], "objects_sha256": sha(canonical(objects))})):
        add(recipe[name])
        pin(canonical(value), recipe[name])
    for name, rec in packages.items():
        pin(canonical({"kind": "alpha002-ubuntu-member-evidence", "package": name,
                       **{k: rec[k] for k in ("version", "arch", "url", "archive", "release",
                                             "index", "keyring", "license")}, "members": members[name]}),
            rec["evidence"])
    add(observer["evidence"])
    need(sum(x["bytes"] for x in pool.values()) <= 1<<30, "declared pool cap")
    return pool, raw


def config_declarations(recipe, manifest, fit, env_raw, tick):
    """Exact independently reviewed config/evidence bytes, not a build receipt."""
    runtime, roles = recipe["runtime"], manifest["worker_roles"]
    configs = fit["configs"]
    names = ("inputs/closure.json", "inputs/observer-build.json", FONTCONFIG, MAGICK_POLICY,
             "observer_evidence")
    keys(configs, names, "independent configuration bytes")
    decoded = {}
    for name, cap in (("inputs/closure.json", MIB), ("inputs/observer-build.json", 16384),
                      (FONTCONFIG, 4096), (MAGICK_POLICY, 16384), ("observer_evidence", MIB)):
        tick()
        encoded = configs[name]
        need(type(encoded) is str and 0 < len(encoded) <= 4*((cap+2)//3),
             "bounded configuration encoding")
        raw = base64.b64decode(encoded, validate=True)
        need(base64.b64encode(raw).decode("ascii") == encoded, "canonical configuration encoding")
        pin(raw, recipe["observer"]["evidence"] if name == "observer_evidence" else
            ident(runtime[name]), cap)
        decoded[name] = raw
    need(decoded[FONTCONFIG] ==
         b"<fontconfig><dir>@FONT_DIR@</dir><cachedir>@CACHE_DIR@</cachedir></fontconfig>" and
         decoded[MAGICK_POLICY] ==
         (b'<policymap><policy domain="delegate" rights="none" pattern="*"/>'
          b'<policy domain="filter" rights="none" pattern="*"/>'
          b'<policy domain="path" rights="none" pattern="@*"/>'
          b'<policy domain="coder" rights="none" pattern="*"/>'
          b'<policy domain="coder" rights="read" pattern="PNG"/>'
          b'<policy domain="coder" rights="write" pattern="GRAY"/></policymap>'),
         "exact reviewed configuration bytes")
    paths, objects = fit["paths"], recipe["repository"]["objects"]
    source = objects[paths["tools/rom/alpha002_pango_observer.c"][1]]["sha256"]
    binary = runtime[roles["observer"][1:]]["sha256"]
    observer = recipe["observer"]
    expected_build = {"schema": 1, "kind": "alpha002-pango-observer-build",
                      "source_sha256": source, "binary_sha256": binary,
                      "abi": "x86_64-linux-gnu", "build_evidence_sha256": observer["evidence"]["sha256"]}
    need(canonical(parse(decoded["inputs/observer-build.json"], 16384)) == canonical(expected_build) and
         canonical(parse(decoded["observer_evidence"], MIB)) == canonical({
             "kind": "alpha002-observer-build-evidence", "source_sha256": source,
             "binary_sha256": binary, "abi": "x86_64-linux-gnu", "argv": observer["argv"],
             "inputs_sha256": sha(canonical(recipe["build"])), "exit": 0}),
         "reviewed observer declarations")
    env, render = parse(env_raw, MIB), parse(decoded["inputs/closure.json"], MIB)
    keys(env, ("schema", "kind", "source_commit", "tools", "fonts", "closure_sha256", "adapter_sha256"),
         "render environment declaration")
    keys(render, ("schema", "files", "roles"), "render closure declaration")
    rr = {k: roles[k] for k in ("rsvg-convert", "convert", "fc-match")}
    rr.update({"DejaVuSans.ttf": roles["regular_font"], "DejaVuSans-Bold.ttf": roles["bold_font"],
               "fontconfig": "/"+FONTCONFIG})
    need(type(env["schema"]) is int and env["schema"] == 2 and
         env["kind"] == "alpha002-owner-render-environment" and
         env["source_commit"] == recipe["repository"]["ancestor"] and
         env["adapter_sha256"] == objects[paths["tools/rom/alpha002_render.py"][1]]["sha256"] and
         type(render["schema"]) is int and render["schema"] == 1 and
         env["closure_sha256"] == sha(canonical(render)) and canonical(render["roles"]) == canonical(rr),
         "render closure scope")
    expected = set(rr.values())|{roles["observer"]}
    todo = list(expected)
    nodes = recipe["graphs"]["worker"]["nodes"]
    while todo:
        tick()
        node = nodes[todo.pop()]
        targets = list(node["needed"].values())+node["extra"]
        if node["elf"] and node["elf"]["interp"]:
            targets.append(node["elf"]["interp"])
        for target in targets:
            if target not in expected:
                expected.add(target)
                todo.append(target)
    need("/"+MAGICK_POLICY in expected and canonical(render["files"]) ==
         canonical({p: ident(runtime[p[1:]]) for p in expected}) and
         0 < sum(v["bytes"] for v in render["files"].values()) <= 512*MIB and
         all(v["bytes"] > 0 for v in render["files"].values()) and
         canonical(env["tools"]) == canonical({k: runtime[rr[k][1:]]["sha256"]
                                                for k in ("convert", "fc-match", "rsvg-convert")}) and
         canonical(env["fonts"]) == canonical({k: runtime[rr[k][1:]]["sha256"]
                                                for k in ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf")}),
         "complete declared render closure")


def feasibility(record, policy, recipe, manifest, fit, tick, local_bytes, env_raw):
    keys(fit, ("kind", "scope", "paths", "ancestor_paths", "configs", "responses",
               "allocation", "peaks", "acquisition_path"), "feasibility declaration")
    need(fit["kind"] == "alpha002-independent-feasibility-v1" and canonical(fit["scope"]) ==
         canonical({"record_sha256": sha(canonical(record)), "policy_sha256": record["bootstrap_sha256"],
                    "recipe_sha256": record["recipe_sha256"], "manifest_sha256": record["runtime_manifest_sha256"]}),
         "exact feasibility binding")
    pool, raw = declaration_preflight(record, policy, recipe, manifest, fit, tick)
    config_declarations(recipe, manifest, fit, env_raw, tick)
    schedule = request_schedule(record, policy, recipe, fit["responses"])
    allocation = fit["allocation"]
    keys(allocation, ("admission", "transfer", "seal", "preview", "overhead"), "phase allocation")
    need(all(integer(allocation[k], 1, v) for k, v in
             (("admission", 30), ("transfer", 120), ("seal", 90), ("preview", 100), ("overhead", 220)))
         and sum(allocation.values())+80 <= record["job_seconds"] <= 300, "whole-job phase allocation")
    peaks = fit["peaks"]
    keys(peaks, ("storage", "entries", "memory", "pids", "block_bytes", "additional_storage",
                 "additional_entries", "parent_memory"), "independent peak declaration")
    block = peaks["block_bytes"]
    need(integer(block, 512, 65536) and block & (block-1) == 0 and
         integer(peaks["additional_storage"], local_bytes, 2<<30) and
         integer(peaks["additional_entries"], 1, 40000) and
         integer(peaks["parent_memory"], local_bytes, 2<<30), "bounded declared overhead")
    n = len(recipe["repository"]["objects"])
    p = schedule[11]["body_cap"]-8
    need(p >= 32+9*n, "Git minimum PACK allowance")
    f = max(p, 1072+36*n)
    work = 4*f+p+raw+169*n+4*MIB+77824
    logical = sum(r["bytes"] for r in pool.values())+sum(r["bytes"] for r in manifest["files"].values())
    entries = len(pool)+len(manifest["files"])+len(manifest["directories"])+4+32
    api_bytes = sum(row["body_cap"] for row in schedule[:10])
    ubuntu_max = max((row["body_cap"] for row in schedule[12:]), default=0)
    # Conservative necessary allowances for known bulk buffers/spools; remaining
    # overlap and OS allocations must be independently assessed, not inferred.
    parent_floor = local_bytes+api_bytes+max(3*p+3*(raw+128*n),
                                            4*ubuntu_max+(512*MIB if ubuntu_max else 0))
    need(peaks["parent_memory"] >= parent_floor and
         peaks["additional_storage"] >= local_bytes+api_bytes+2*ubuntu_max+(256*MIB if ubuntu_max else 0) and
         integer(peaks["storage"], logical+work+entries*block+peaks["additional_storage"], 2<<30)
         and integer(peaks["entries"], entries+peaks["additional_entries"], 40000)
         and integer(peaks["memory"], peaks["parent_memory"]+768*MIB, 2<<30)
         and integer(peaks["pids"], 2, 128), "HOLD: declared whole-job resource fit")
    # Independently assessed additional peak must include Ubuntu spools and
    # decompression, evidence, mapped/startup bytes, rounded allocation and
    # parent/child overlap. These inequalities do not measure or enforce it.
    return schedule


def mount_identity(fd):
    with open("/proc/self/fdinfo/"+str(fd), "rb") as stream:
        raw = stream.read(4097)
    rows = re.findall(rb"(?m)^mnt_id:\s*([0-9]+)$", raw)
    need(len(raw) <= 4096 and len(rows) == 1, "service mount identity")
    return int(rows[0])


def service_identity(fd):
    st = os.fstat(fd)
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and
         stat.S_IMODE(st.st_mode) == 0o700, "service directory identity")
    return (st.st_dev, st.st_ino, st.st_uid, st.st_mode, mount_identity(fd))


def clock_identity(deadline):
    return tuple(getattr(deadline, k, None) for k in ("setup_wall_ns", "setup_mono_ns",
                 "end_ns", "admission_end_ns", "transfer_end_ns", "job_started_unix", "origin_ns"))


def strict_api_identity(record, policy, deployment, statuses, main, source, manifest, now, started):
    need(integer(deployment["id"], 1) and deployment["id"] == policy["deployment_id"] and
         type(statuses) is list and 0 < len(statuses) <= 100, "deployment inventory")
    ids, last = set(), None
    for row in statuses:
        t = epoch(row["created_at"])
        need(row["state"] in ("error", "failure", "inactive", "in_progress", "queued", "pending", "success") and
             integer(row["id"], 1) and row["id"] not in ids and row["environment"] == ENVIRONMENT and
             row["deployment_url"] == "https://api.github.com/repos/"+REPO+"/deployments/"+str(deployment["id"]) and
             epoch(deployment["created_at"]) <= t <= now and (last is None or t < last),
             "ordered exact deployment status history")
        ids.add(row["id"])
        last = t
    for row in (deployment, statuses[0]):
        need(integer(row["creator"]["id"], 1) and row["creator"]["id"] == policy["deployment_actor_id"]
             and integer(row["performed_via_github_app"]["id"], 1) and
             row["performed_via_github_app"]["id"] == policy["deployment_app_id"], "deployment actor/app identity")
    need(epoch(statuses[0]["created_at"]) >= started and main["ref"] == "refs/heads/main" and
         main["object"]["type"] == "commit" and main["object"]["sha"] == record["checkout"] and
         source["path"] == WORKFLOW and source["type"] == "file" and source["encoding"] == "base64" and
         source["sha"] == WORKFLOW_BLOB and integer(source["size"], 1, MIB),
         "actual main/deployment/workflow identity")
    need(type(source["content"]) is str and re.fullmatch(r"[A-Za-z0-9+/=\n]+", source["content"]),
         "workflow content encoding")
    raw = base64.b64decode(source["content"].replace("\n", ""), validate=True)
    need(len(raw) == source["size"] and
         hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest() == WORKFLOW_BLOB,
         "actual workflow blob bytes")
    pin(raw, ident(manifest["files"]["repo/"+WORKFLOW]), MIB)


class Admission:
    """Future independently authenticated service only; never runtime authority.

    The immutable launcher MUST authenticate all three pins before Python.
    The source only checks consistency, not the identity of their issuer.
    """
    def __init__(self, policy_raw, external_pin, setup_wall_ns, setup_mono_ns, watchdog_end_ns,
                 *, record_raw, record_pin, feasibility_raw, feasibility_pin):
        self.failed = False
        self.started = False
        self.acquisition_started = False
        self.record = None
        self.transport = None
        self._dirs, self._identities = {}, {}
        self.deadline = Deadline(setup_wall_ns, setup_mono_ns, watchdog_end_ns)
        self._deadline = self.deadline
        self._clock = clock_identity(self.deadline)
        pin(policy_raw, external_pin, MIB)
        pin(record_raw, record_pin, 16384)
        pin(feasibility_raw, feasibility_pin, 8*MIB)
        self._pins = tuple(canonical(p) for p in (external_pin, record_pin, feasibility_pin))
        self._raw = (policy_raw, record_raw, feasibility_raw)
        self.policy_raw = policy_raw
        self._record = parse(record_raw, 16384, True)
        record_scope(self._record, int(time.time()))
        self._fit = parse(feasibility_raw, 8*MIB, True)
        need(self._record["bootstrap_sha256"] == sha(policy_raw) and
             canonical(self._fit["scope"]) == canonical({
                 "record_sha256": sha(record_raw), "policy_sha256": sha(policy_raw),
                 "recipe_sha256": self._record["recipe_sha256"],
                 "manifest_sha256": self._record["runtime_manifest_sha256"]}),
             "exact externally pinned admission inputs")
        allocation = self._fit["allocation"]
        need(type(allocation) is dict and integer(allocation.get("admission"), 1, 30),
             "bounded admission allocation")
        self.deadline.admission_end_ns = min(self.deadline.admission_end_ns,
                                             self.deadline.setup_mono_ns+allocation["admission"]*NS)
        self._clock = clock_identity(self.deadline)
        self.deadline.remaining("admission")
        self.policy = startup(policy_raw, external_pin,
                              checkpoint=lambda: self.deadline.remaining("admission"))
        self.deadline.remaining("admission")
        try:
            for key in ("consumption_dir", "work_dir", "pool_dir"):
                fd = service_directory(self.policy[key], self.policy[key])
                self._dirs[key] = fd
                self._identities[key] = service_identity(fd)
            ids = [x[:2] for x in self._identities.values()]
            need(len(set(ids)) == 3 and ids[1][0] == ids[2][0], "separate accounted service directories")
            self._dir_bindings = tuple((k, self._dirs[k], self._identities[k]) for k in self._dirs)
        except BaseException as exc:
            self.failed = True
            try:
                self.close()
            except BaseException:
                if hasattr(exc, "add_note"):
                    exc.add_note("admission descriptor close incomplete")
            raise

    def poison(self, primary):
        """Monotone failure flags precede fallible diagnostic accounting."""
        self.failed = True
        try:
            # Prefer the originally bound transport/budget if present.
            transport = getattr(self, "_transport", self.transport)
            if hasattr(self, "_budget"):
                self._budget.failed = True
            if transport is not None:
                transport.budget.failed = True
                transport.reject()
        except BaseException:
            if hasattr(primary, "add_note"):
                primary.add_note("admission rejection accounting incomplete")

    def close(self):
        error = None
        for fd in tuple(self._dirs.values()):
            try:
                os.close(fd)
            except BaseException as exc:
                error = error or exc
        self._dirs.clear()
        if error is not None:
            self.poison(error)
            raise error

    def directory_fd(self, key):
        fd = self._dirs[key]
        need(service_identity(fd) == self._identities[key], "retained service directory")
        named = service_directory(self.policy[key], self.policy[key])
        try:
            need(service_identity(named) == self._identities[key], "substituted service directory")
        finally:
            os.close(named)
        return fd

    def check_inputs(self, phase):
        need(not self.failed and self.started and self.deadline is self._deadline and
             clock_identity(self.deadline) == self._clock and self.policy_raw == self._raw[0] and
             canonical(self.policy) == self._raw[0] and canonical(self._record) == self._raw[1] and
             canonical(self._fit) == self._raw[2], "unchanged independent admission binding")
        for raw, expected, cap in zip(self._raw, self._pins, (MIB, 16384, 8*MIB)):
            pin(raw, parse(expected, exact=True), cap)
        need(tuple((k, self._dirs[k], self._identities[k]) for k in self._dirs) == self._dir_bindings and
             set(self._dirs) == set(self._identities), "unchanged service directory bindings")
        for key in self._identities:
            self.directory_fd(key)
        self.deadline.remaining(phase)

    def check_binding(self, phase):
        self.check_inputs(phase)
        need(self.transport is self._transport and self.transport.deadline is self.deadline and
             self.transport.policy is self.policy and self.transport.budget is self._budget and
             self.transport.context is self._context and self.transport.guard == self.check_binding and
             self._context.check_hostname and self._context.verify_mode == ssl.CERT_REQUIRED and
             self._context.minimum_version == ssl.TLSVersion.TLSv1_2 and
             tuple(sorted(sha(v) for v in self._context.get_ca_certs(binary_form=True))) == self._ca_pins and
             canonical(list(self.transport.schedule)) == self._schedule_raw and
             self.transport.accounting() == self.transport._snapshot and not self._budget.failed,
             "unchanged admitted transport")
        need(canonical(self.recipe) == self.recipe_raw and canonical(self.manifest) == self.manifest_raw and
             (self.recipe_raw, self.manifest_raw) == self._inputs and
             canonical({k: identity(v) for k, v in self.config_inputs.items()}) == self._config_pins,
             "unchanged authenticated acquisition scope")
        if phase == "transfer":
            need(self.acquisition_started and self.record is not None and canonical(self.record) == self._raw[1] and
                 self.admitted_scope_sha256 == sha(self._raw[1]) and canonical(self.observed) == self._observed_raw and
                 self.state_raw == self._state_raw and canonical(self.approved) == self._approved_raw and
                 canonical({k: identity(v) for k, v in self.api_evidence.items()}) == self._api_pins,
                 "unchanged consumed admission state")
            directory = self.directory_fd("consumption_dir")
            verify_marker(directory, "run-"+str(self.record["run_id"])+"-attempt-1",
                          self._raw[1], self._marker)
            need(self.directory_fd("consumption_dir") == directory, "retained consumption directory")
        self.deadline.remaining(phase)

    def authenticate(self, record_raw, token, consumption_dir, recipe_raw, manifest_raw,
                     provider_raw, proofs, plan_raw, env_raw, rights_raw, metadata_raw):
        try:
            need(not self.started and not self.failed, "admission already consumed")
            self.started = True
            need(record_raw == self._raw[1] and consumption_dir == self.policy["consumption_dir"],
                 "exact independently pinned record and consumption scope")
            self.check_inputs("admission")
            record = self._record
            record_scope(record, int(time.time()))
            recipe, manifest = approved_inputs(record, self.policy, self.policy_raw, recipe_raw,
                manifest_raw, provider_raw, proofs, plan_raw, env_raw, rights_raw, metadata_raw)
            self.recipe, self.manifest = recipe, manifest
            self.recipe_raw, self.manifest_raw = recipe_raw, manifest_raw
            self._inputs = (recipe_raw, manifest_raw)
            self.config_inputs = {"inputs/environment.json": env_raw,
                                  "inputs/public-log-review.json": rights_raw}
            for name, raw in self.config_inputs.items():
                pin(raw, ident(recipe["runtime"][name]))
            self._config_pins = canonical({k: identity(v) for k, v in self.config_inputs.items()})
            local_bytes = sum(len(v) for v in (*self._raw, recipe_raw, manifest_raw, provider_raw,
                                               plan_raw, env_raw, rights_raw, metadata_raw, *proofs.values()))
            schedule = feasibility(record, self.policy, recipe, manifest, self._fit,
                                   lambda: self.deadline.remaining("admission"), local_bytes, env_raw)
            self.check_inputs("admission")
            self._schedule_raw = canonical(list(schedule))
            self.transport = Transport(self.policy, self.deadline, schedule, self.check_binding)
            self._transport = self.transport
            self._budget, self._context = self.transport.budget, self.transport.context
            self._ca_pins = tuple(sorted(sha(v) for v in self._context.get_ca_certs(binary_form=True)))
            self.deadline.admission_end_ns = min(self.deadline.admission_end_ns,
                self.deadline.setup_mono_ns+self._fit["allocation"]["admission"]*NS)
            self._clock = clock_identity(self.deadline)
            base = "/repos/"+REPO
            observations = {}
            def get(label, path, cap=2*MIB):
                raw, headers = self.transport.request("api", "api.github.com", base+path,
                                                       cap, "admission", token=token)
                observations[label] = raw
                return parse(raw, cap)
            run_path = "/actions/runs/"+str(record["run_id"])
            run = get("run", run_path)
            jobs = get("jobs", run_path+"/attempts/1/jobs?per_page=100")
            started = run_job_scope(record, run, jobs, int(time.time()))
            self.deadline.bind(started, record["job_seconds"], record["expires_unix"])
            self.deadline.admission_end_ns = min(self.deadline.admission_end_ns,
                self.deadline.origin_ns+self._fit["allocation"]["admission"]*NS)
            self._clock = clock_identity(self.deadline)
            workflow = get("workflow", "/actions/workflows/"+str(record["workflow_id"]))
            env = get("environment", "/environments/"+ENVIRONMENT)
            history = get("history", run_path+"/approvals")
            branches = get("branch_policy", "/environments/"+ENVIRONMENT+
                           "/deployment-branch-policies?per_page=100")
            need(integer(branches["total_count"], 1, 1) and type(branches["branch_policies"]) is list and
                 len(branches["branch_policies"]) == 1 and branches["branch_policies"][0]["type"] == "branch" and
                 integer(branches["branch_policies"][0]["id"], 1), "exact branch policy")
            deployment_path = "/deployments/"+str(self.policy["deployment_id"])
            deployment = get("deployment", deployment_path)
            statuses = get("deployment_status", deployment_path+"/statuses?per_page=100")
            main = get("main", "/git/ref/heads/main")
            source = get("workflow_source", "/contents/"+WORKFLOW+"?ref="+record["checkout"])
            now = int(time.time())
            observed = {"run": run, "jobs": jobs, "workflow": workflow, "environment": env,
                        "history": history, "branches": [x["name"] for x in branches["branch_policies"]],
                        "admitted_at": now}
            started = admission_scope(record, observed, deployment, statuses, now)
            strict_api_identity(record, self.policy, deployment, statuses, main, source, manifest, now, started)
            need(started == self.deadline.job_started_unix and len(canonical(observed)) <= 2*MIB,
                 "admission time/state bound")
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
            self.check_binding("admission")
            need(self._budget.requests == self._budget.api_requests == 10, "exact API schedule")
            for kind in ("git", "ubuntu"):
                need(sum(row["wire"] for row in schedule[10:] if row["kind"] == kind) <
                     self._budget.left(kind), "remaining transfer envelope")
            alloc = self._fit["allocation"]
            reserve = alloc["seal"]+alloc["preview"]+alloc["overhead"]
            need(time.monotonic_ns()+(alloc["transfer"]+reserve+80)*NS <= self.deadline.end_ns,
                 "HOLD: remaining whole-job allocation")
            fd = self.directory_fd("consumption_dir")
            self._marker = consume(fd, record)
            self.deadline.begin_transfer(seconds=alloc["transfer"], reserve=reserve)
            self._clock = clock_identity(self.deadline)
            need(self.deadline.transfer_end_ns >= time.monotonic_ns() and
                 self.deadline.transfer_end_ns <= self.deadline.end_ns-(80+reserve)*NS,
                 "bounded transfer grant")
            self.record = record
            self.observed = observed
            self.approved = approved
            self.state_raw = state_raw
            self.api_evidence = observations
            self.admitted_scope_sha256 = sha(record_raw)
            self._observed_raw = canonical(observed)
            self._state_raw = state_raw
            self._approved_raw = canonical(approved)
            self._api_pins = canonical({k: identity(v) for k, v in observations.items()})
        except BaseException as exc:
            try:
                self.poison(exc)
            finally:
                try:
                    self.close()
                except BaseException:
                    if hasattr(exc, "add_note"):
                        exc.add_note("admission descriptor close incomplete")
            raise
