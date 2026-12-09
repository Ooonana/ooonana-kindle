#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Zero-retention static Alpha002 platform. Engineering source, not activation.

The reviewed workflow embeds SHA256-checked chunks of these exact bytes as its privileged bootstrap.
The VM/kernel and bootstrap are trusted; the worker is not an authority.
No worker-supplied command, URL, credential, grant or terminal acceptance.
"""
import base64
import contextlib
import ctypes as C
import datetime
import errno
import fcntl
import hashlib
import importlib.util
import importlib.machinery
import io
import ipaddress
import json
import lzma
import os
import posixpath
from pathlib import Path, PurePosixPath
import re
import resource
import selectors
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

MIB = 1 << 20
REPO = "Ooonana/ooonana-kindle"
RID, OWNER = 1473245948, 155229451
WORKFLOW = ".github/workflows/alpha002-static.yml"
PLATFORM = "tools/cloud/alpha002-static-platform.py"
DRIVER = "tools/cloud/alpha002-static.py"
AUTHORITY = "tools/rom/manifests/alpha002-static-authority.json"
ENVIRONMENT = "alpha002-static"
CAPS = {"preview": 360, "control": 720, "alpha-002": 1080}
CORE = {"preview": 120, "control": 420, "alpha-002": 720}
CLEAN = {"preview": 120, "control": 120, "alpha-002": 180}
# Exact platform policy, not values learned by an admitted job.
BOUNDS = {s: {"seconds": CAP, "scratch_bytes": 64*MIB if s == "preview" else 6 << 30,
              "entries": 4096 if s == "preview" else 32768,
              "memory_bytes": 2 << 30 if s == "preview" else 6 << 30,
              "pids": 128 if s == "preview" else 256,
              "network_bytes": 512*MIB if s == "preview" else 1024*MIB,
              "cpu_millis": 2000 if s == "preview" else 3000}
          for s, CAP in CAPS.items()}
POOL_BYTES = {"preview": 4 << 30, "control": 5 << 30, "alpha-002": 5 << 30}
POOL_ENTRIES = 65536
TRACE_CAP = 64*MIB
RESULT_CAP = 8*MIB
RESULT_FD, CHECKPOINT_FD = 198, 199
CHECKED = "/run/alpha002-static/checked"
# RFC 2544 / IANA Benchmarking special-purpose range: source/destination
# and forwarding permitted, not globally reachable. A small isolated
# synthetic test link in the disposable VM, not a production benchmark or
# owner LAN; exact NAT and post-NAT guard prohibit external address leakage.
SYNTHETIC_NET = "198.18.0.0/30"
SYNTHETIC_HOST = "198.18.0.1"
SYNTHETIC_PEER = "198.18.0.2"
BOOTSTRAP_PINS = None
IMPORT_GUARD = None
CLEANUP_LIMIT = None
ZERO = {"total_count": 0, "artifacts": []}
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/nonexistent",
       "LC_ALL": "C", "LANG": "C", "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1",
       "PYTHONNOUSERSITE": "1"}
WORK_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": "/home/builder", "LC_ALL": "C",
            "LANG": "C", "TZ": "UTC", "TMPDIR": "/scratch",
            "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
            "PW3_KERNEL_JOBS": "2", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_CONFIG_COUNT": "0", "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "",
            "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}
ORIGINAL_STRUCT = {"bytes": 264, "sha256": "8043feb56828a9bc64c01d1bd4d41018d099a6ff9ec9995296b82939a8bc4118"}
ORIGINAL_TEMPLATE = {"bytes": 60896, "sha256": "ed2c9c44393c9ac7768854567e6729c5d3d46939f9460e2c1008bc9c98fb2b2c"}
FONTCONFIG = b"<fontconfig><dir>@FONT_DIR@</dir><cachedir>@CACHE_DIR@</cachedir></fontconfig>"
MAGICK = (b'<policymap><policy domain="delegate" rights="none" pattern="*"/>'
          b'<policy domain="filter" rights="none" pattern="*"/>'
          b'<policy domain="path" rights="none" pattern="@*"/>'
          b'<policy domain="coder" rights="none" pattern="*"/>'
          b'<policy domain="coder" rights="read" pattern="PNG"/>'
          b'<policy domain="coder" rights="write" pattern="GRAY"/></policymap>')


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def keys(value, expected):
    need(type(value) is dict and set(value) == set(expected), "platform record fields")


def number(value, low=1, high=(1 << 63)-1):
    return type(value) is int and low <= value <= high


def hexid(value, length=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{"+str(length)+"}", value) is not None


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()


def canonical(value):
    def visit(v, depth=0):
        need(depth <= 64, "platform JSON depth")
        if type(v) is dict:
            need(all(type(k) is str for k in v), "platform JSON keys")
            for child in v.values():
                visit(child, depth+1)
        elif type(v) is list:
            for child in v:
                visit(child, depth+1)
        else:
            need(type(v) in (str, int, bool, type(None)), "platform JSON type")
    visit(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def parse(raw, cap=8*MIB, exact=False):
    need(type(raw) is bytes and 0 < len(raw) <= cap, "platform JSON bound")
    def pairs(rows):
        out = {}
        for k, v in rows:
            need(k not in out, "duplicate platform JSON key")
            out[k] = v
        return out
    def reject(_):
        raise ValueError("unsupported platform JSON number")
    v = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                   parse_float=reject, parse_constant=reject)
    data = canonical(v)
    if exact:
        need(raw == data+b"\n", "canonical platform document")
    return v


def digest(v):
    return sha(canonical(v))


def epoch(value):
    need(type(value) is str and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z", value),
         "actual GitHub timestamp")
    return int(datetime.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())


def path_ok(value, absolute=False):
    need(type(value) is str and 0 < len(value) <= 512 and value.startswith("/") == absolute and
         re.fullmatch(r"[A-Za-z0-9_.+@/-]+", value), "literal platform path")
    parts = value[1:].split("/") if absolute else value.split("/")
    need(all(p not in ("", ".", "..") for p in parts), "platform path components")
    return value


def stable(path, cap, expected=None, *, single_link=True):
    """No links, special files or mutable parent aliases in reviewed material."""
    path = Path(path)
    need(path.is_absolute(), "absolute stable path")
    parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in path.parts[1:-1]:
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            os.close(parent)
            parent = fd
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        with os.fdopen(fd, "rb") as f:
            before = os.fstat(f.fileno())
            need(stat.S_ISREG(before.st_mode) and (before.st_nlink == 1 if single_link else before.st_nlink >= 1) and
                 0 <= before.st_size <= cap, "stable regular file")
            raw = f.read(cap+1)
            after = os.fstat(f.fileno())
        current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        ident = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid,
                           s.st_gid, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        need(len(raw) == before.st_size and ident(before) == ident(after) == ident(current),
             "stable file identity")
        if expected is not None:
            need(len(raw) == expected["bytes"] and sha(raw) == expected["sha256"] and
                 stat.S_IMODE(before.st_mode) == expected["mode"], "actual pinned file")
        return raw
    finally:
        os.close(parent)


def put(path, raw, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    need(all(not p.is_symlink() for p in path.parents), "materialization parent alias")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
        f.flush()
        os.fchmod(f.fileno(), mode)
    need(path.stat().st_nlink == 1, "materialized single-link file")


def read_small(path, cap=65536):
    with open(path, "rb") as f:
        raw = f.read(cap+1)
    need(len(raw) <= cap, "kernel read bound")
    return raw.decode("ascii")


def mount_count(path):
    # stat(2)-based ismount cannot detect all same-filesystem bind mounts.
    # Read the kernel mount table and compare exact decoded mountpoints.
    target = os.fsencode(str(path))
    raw = read_small("/proc/self/mountinfo", 2*MIB).encode("ascii")
    def unescape(field):
        return re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), field)
    return sum(unescape(line.split()[4]) == target for line in raw.splitlines())


def mount_present(path):
    return mount_count(path) > 0


def write_control(path, value):
    with open(path, "w", encoding="ascii") as f:
        f.write(str(value)+"\n")


def cleanup_deadline(end):
    # Emergency cleanup is still attempted if the original window is lost.
    # This does not extend authority, work, disclosure or terminal acceptance.
    if CLEANUP_LIMIT is not None:
        return CLEANUP_LIMIT
    return max(end, time.monotonic()+5)


def remaining(end):
    value = end-time.monotonic()
    need(value > 0, "whole-job deadline")
    return value


def binary(name):
    path = shutil.which(name, path=ENV["PATH"])
    need(path is not None, "required trusted runner primitive: "+name)
    actual = str(Path(path).resolve(strict=True))
    if BOOTSTRAP_PINS is not None:
        need(actual in BOOTSTRAP_PINS, "unapproved pre-use VM tool")
        stable(actual, BOOTSTRAP_PINS[actual]["bytes"], BOOTSTRAP_PINS[actual], single_link=False)
    return actual


def command(argv, end, *, data=None, cap=2*MIB, cwd="/", env=None, group=None,
            fds=(), observe=None, channel=None, checkpoint=None):
    """Bounded actual command capture; never streams child output to Actions."""
    remaining(end)
    if BOOTSTRAP_PINS is not None:
        actual = str(Path(argv[0]).resolve(strict=True))
        need(actual in BOOTSTRAP_PINS, "unapproved pre-use command")
        stable(actual, BOOTSTRAP_PINS[actual]["bytes"], BOOTSTRAP_PINS[actual], single_link=False)
    inp = os.fdopen(os.memfd_create("alpha002-command-input", os.MFD_CLOEXEC), "w+b") if data is not None else None
    if inp is not None:
        need(type(data) is bytes and len(data) <= 16*MIB, "command input cap")
        inp.write(data)
        inp.seek(0)
    def enter():
        # The trusted watchdog is OOM-protected, never its work children.
        if os.geteuid() == 0:
            write_control(Path("/proc/self/oom_score_adj"), 0)
        if group is not None:
            write_control(group/"cgroup.procs", os.getpid())
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024))
    out, err = bytearray(), bytearray()
    try:
        with subprocess.Popen([str(x) for x in argv], cwd=cwd,
                              env=ENV if env is None else env, stdin=inp or subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True, pass_fds=tuple(fds), preexec_fn=enter) as p:
            try:
                if observe is not None:
                    observe(p)
                with selectors.DefaultSelector() as sel:
                    sel.register(p.stdout, selectors.EVENT_READ, out)
                    sel.register(p.stderr, selectors.EVENT_READ, err)
                    if channel is not None:
                        sel.register(channel, selectors.EVENT_READ, None)
                    while sel.get_map():
                        for key, _ in sel.select(remaining(end)):
                            if key.data is None:
                                packet = channel.recv(1025)
                                if not packet:
                                    sel.unregister(channel)
                                else:
                                    need(checkpoint is not None and len(packet) <= 1024,
                                         "bounded private checkpoint packet")
                                    checkpoint(packet)
                                    channel.sendall(b"CHECKED")
                                continue
                            block = os.read(key.fileobj.fileno(), 65536)
                            if not block:
                                sel.unregister(key.fileobj)
                            else:
                                need(len(out)+len(err)+len(block) <= cap, "controlled command output bound")
                                key.data.extend(block)
                need(p.wait(timeout=remaining(end)) == 0, "controlled command failed")
            except BaseException:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                p.wait(timeout=5)
                raise
    finally:
        if inp is not None:
            inp.close()
    return bytes(out)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def allow_origin(host, end):
    """Resolve only the already authorized TLS origin inside the byte quota.

    Replace the kernel allowset for this one synchronous operation. A second
    DNS resolution by the HTTPS client/Git may fail closed if it changes.
    Nothing here opens the worker network or permits unrestricted port 443.
    """
    remaining(end)
    answers = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    ips = sorted({str(ipaddress.IPv4Address(row[4][0])) for row in answers})
    need(0 < len(ips) <= 16 and all(ipaddress.IPv4Address(ip).is_global for ip in ips),
         "actual bounded public IPv4 origin resolution")
    nft = binary("nft")
    script = ("flush set inet a2budget allowed_v4\n"
              "add element inet a2budget allowed_v4 { "+", ".join(ips)+" }\n").encode("ascii")
    command([nft, "-f", "-"], end, data=script)
    raw = command([nft, "-j", "list", "set", "inet", "a2budget", "allowed_v4"], end)
    records = [v["set"] for v in parse(raw)["nftables"] if "set" in v]
    need(len(records) == 1 and records[0]["family"] == "inet" and
         records[0]["table"] == "a2budget" and records[0]["name"] == "allowed_v4" and
         records[0]["type"] == "ipv4_addr" and sorted(records[0]["elem"]) == ips,
         "actual exact acquisition destination allowset")


class HTTPS:
    """Only fixed API/release/Noble origins; namespace quota counts IP traffic."""
    def __init__(self, token, end, *, confined=False):
        need(token is None or (type(token) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,4096}", token)),
             "read-only API token format")
        self.token, self.end, self.confined = token, end, confined
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                  NoRedirect(), urllib.request.HTTPSHandler(context=ctx))
        self.requests = 0

    def get(self, url, cap, *, api=False, redirect=False):
        need(number(cap, 1, 512*MIB), "HTTPS response cap")
        self.requests += 1
        need(self.requests <= 256, "controlled request count")
        for hop in range(3):
            p = urllib.parse.urlsplit(url)
            host = p.hostname
            need(p.scheme == "https" and p.port in (None, 443) and not p.username and
                 not p.password and not p.fragment and type(host) is str, "fixed HTTPS origin")
            allowed = {"api.github.com", "github.com", "release-assets.githubusercontent.com",
                       "objects.githubusercontent.com", "archive.ubuntu.com", "security.ubuntu.com",
                       "snapshot.ubuntu.com", "musl.libc.org", "curl.se", "www.zstd.net"}
            log_host = host.endswith(".blob.core.windows.net") or host.endswith(".actions.githubusercontent.com")
            need(host in allowed or (redirect and hop > 0 and log_host), "unapproved HTTPS host")
            if self.confined:
                allow_origin(host, self.end)
            headers = {"User-Agent": "ooonana-static-reviewed", "Accept-Encoding": "identity"}
            if api and host == "api.github.com":
                headers.update({"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
                if self.token:
                    headers["Authorization"] = "Bearer "+self.token
            try:
                response = self.opener.open(urllib.request.Request(url, headers=headers),
                                            timeout=min(10, remaining(self.end)))
            except urllib.error.HTTPError as exc:
                try:
                    need(redirect and exc.code in (301, 302, 303, 307, 308) and hop < 2,
                         "HTTPS status denied")
                    url = urllib.parse.urljoin(url, exc.headers["Location"])
                    # Never forward API credentials outside api.github.com.
                    need(urllib.parse.urlsplit(url).hostname != "api.github.com", "unexpected API redirect")
                finally:
                    exc.close()
                continue
            with response:
                need(response.status == 200 and response.headers.get("Content-Encoding", "identity") == "identity"
                     and response.headers.get("Link") is None, "HTTPS response scope")
                length = response.headers.get("Content-Length")
                need(length is None or (length.isdecimal() and int(length) <= cap), "HTTPS declared extent")
                result = bytearray()
                while True:
                    remaining(self.end)
                    chunk = response.read(min(65536, cap+1-len(result)))
                    if not chunk:
                        break
                    result.extend(chunk)
                    need(len(result) <= cap, "HTTPS actual extent")
                need(length is None or len(result) == int(length), "HTTPS truncated response")
                return bytes(result)
        raise ValueError("HTTPS redirect ceiling")

    def api(self, path, cap=4*MIB):
        need(path == "/repos/"+REPO or path.startswith("/repos/"+REPO+"/"), "fixed repository API scope")
        return parse(self.get("https://api.github.com"+path, cap, api=True), cap)

    def repo(self, suffix, cap=4*MIB):
        return self.api("/repos/"+REPO+suffix, cap)

    def comment(self, ident):
        need(number(ident), "actual issue comment ID")
        row = self.repo("/issues/comments/"+str(ident), MIB)
        need(row["id"] == ident and row["user"]["id"] == OWNER and
             row["issue_url"] == "https://api.github.com/repos/"+REPO+"/issues/6",
             "authenticated sole-owner issue6 comment")
        return row, parse(row["body"].encode(), MIB, exact=True)

    def blob(self, record, cap=8*MIB):
        keys(record, ("blob", "bytes", "sha256"))
        need(hexid(record["blob"], 40) and number(record["bytes"], 1, cap) and hexid(record["sha256"]),
             "prospective immutable blob pin")
        value = self.repo("/git/blobs/"+record["blob"], min(16*MIB, 2*cap+65536))
        need(value["sha"] == record["blob"] and value["encoding"] == "base64", "actual Git blob response")
        raw = base64.b64decode("".join(value["content"].splitlines()), validate=True)
        need(len(raw) == record["bytes"] == value["size"] and sha(raw) == record["sha256"] and
             git_blob(raw) == record["blob"], "actual immutable blob bytes")
        return raw


def approval_records(envelope, comment, run, jobs, approvals, workflow_blob, now, terminal):
    """Pure reconciliation of actual API data. API transport authenticates issuer."""
    keys(envelope, ("schema", "kind", "environment_id", "environment_name", "comment_id",
                    "grant", "bounds", "provisioning", "isolation", "owner_approval",
                    "hq_approval", "rights", "settings", "prior_comments"))
    g = envelope["grant"]
    keys(g, ("schema", "kind", "scope", "authority_sha256", "lock_sha256", "plan_sha256",
             "source_commit", "issued", "expires", "owner_approval_sha256", "hq_approval_sha256",
             "rights_sha256", "free_quota_confirmed", "preview_disclosure", "retention",
             "prior_preview_sha256", "prior_control_sha256"))
    need(type(g["schema"]) is int and g["schema"] == 1 and g["kind"] == "alpha002-static-stage-grant",
         "exact prospective stage grant")
    scope = g["scope"]
    stage = scope["stage"]
    need(type(envelope["schema"]) is int and envelope["schema"] == 1 and envelope["kind"] == "alpha002-static-owner-grant" and
         stage in CAPS and envelope["environment_name"] == ENVIRONMENT and
         number(envelope["environment_id"]) and envelope["comment_id"] == comment["id"] and
         comment["user"]["id"] == OWNER and envelope["bounds"] == BOUNDS[stage],
         "sole-owner grant envelope")
    keys(scope, ("repository_id", "actor_id", "triggering_actor_id", "event", "ref", "run_id",
                 "job_id", "attempt", "workflow_id", "workflow_blob", "checkout", "stage"))
    need(all(number(scope[k]) for k in ("repository_id", "actor_id", "triggering_actor_id",
             "run_id", "job_id", "attempt", "workflow_id")) and
         scope["repository_id"] == RID and scope["actor_id"] == scope["triggering_actor_id"] == OWNER and
         scope["event"] == "workflow_dispatch" and scope["ref"] == "refs/heads/main" and
         type(scope["attempt"]) is int and scope["attempt"] == 1 and
         hexid(scope["checkout"], 40) and scope["checkout"] != g["source_commit"] and
         hexid(workflow_blob, 40) and scope["workflow_blob"] == workflow_blob and
         number(scope["run_id"]) and number(scope["job_id"]) and number(scope["workflow_id"]),
         "prospective exact run/job/workflow identity")
    need(run["id"] == scope["run_id"] and run["workflow_id"] == scope["workflow_id"] and
         run["run_attempt"] == 1 and run["event"] == "workflow_dispatch" and
         run["head_branch"] == "main" and run["head_sha"] == scope["checkout"] and
         run["path"] in (WORKFLOW, WORKFLOW+"@main") and run["repository"]["id"] == run["head_repository"]["id"] == RID and
         run["actor"]["id"] == run["triggering_actor"]["id"] == OWNER and
         run["status"] == ("completed" if terminal else "in_progress") and
         (run["conclusion"] == "success" if terminal else run["conclusion"] is None),
         "actual GitHub run identity")
    need(jobs["total_count"] == 1 and len(jobs["jobs"]) == 1, "actual exclusive attempt job")
    j = jobs["jobs"][0]
    need(j["id"] == scope["job_id"] and j["run_id"] == run["id"] and j["run_attempt"] == 1 and
         j["head_sha"] == scope["checkout"] and j["name"] == "Static Alpha002 "+stage and
         j["status"] == ("completed" if terminal else "in_progress") and
         (j["conclusion"] == "success" if terminal else j["conclusion"] is None),
         "actual exact job identity")
    started = epoch(j["started_at"])
    need(number(g["issued"]) and number(g["expires"]) and
         g["issued"] <= epoch(comment["updated_at"]) <= started <= now and
         started < g["expires"] <= g["issued"]+CAPS[stage] and
         (terminal or now < g["expires"]), "prospective grant chronology and expiry")
    if terminal:
        need(started <= epoch(j["completed_at"]) <= min(g["expires"], started+CAPS[stage]),
             "completed within original grant/job window")
    expected = "alpha002-static grant "+str(comment["id"])+" sha256 "+digest(envelope)
    need(type(approvals) is list and 0 < len(approvals) <= 32, "actual environment approval history")
    matched = [row for row in approvals if any(e.get("id") == envelope["environment_id"] or
               e.get("name") == ENVIRONMENT for e in row["environments"])]
    need(len(matched) == 1 and matched[0]["state"] == "approved" and
         matched[0]["user"]["id"] == OWNER and matched[0]["comment"] == expected and
         len(matched[0]["environments"]) == 1 and
         matched[0]["environments"][0]["id"] == envelope["environment_id"] and
         matched[0]["environments"][0]["name"] == ENVIRONMENT, "exact owner environment approval digest")
    need(all(hexid(g[k]) for k in ("authority_sha256", "lock_sha256", "plan_sha256",
             "owner_approval_sha256", "hq_approval_sha256", "rights_sha256")) and
         hexid(g["source_commit"], 40), "prospective exact digest scope")
    for pin in (envelope["provisioning"], envelope["isolation"]):
        keys(pin, ("blob", "bytes", "sha256"))
        need(hexid(pin["blob"], 40) and number(pin["bytes"], 1, 8*MIB) and hexid(pin["sha256"]),
             "prospective immutable policy identity")
    need(g["free_quota_confirmed"] is True and g["retention"] is False and
         g["preview_disclosure"] is (stage == "preview"), "zero-retention grant")
    for name, field in (("owner_approval", "owner_approval_sha256"), ("hq_approval", "hq_approval_sha256"),
                        ("rights", "rights_sha256")):
        v = envelope[name]
        need(type(v) is dict and v.get("approved") is True and v.get("source_commit") == g["source_commit"]
             and digest(v) == g[field], "authenticated semantic approval content")
    # Same account, distinct content roles, not two-person control.
    need(envelope["owner_approval"].get("kind") == "alpha002-owner-approval" and
         envelope["hq_approval"].get("kind") == "alpha002-hq-approval" and
         envelope["rights"].get("kind") == "alpha002-zero-retention-rights" and
         envelope["rights"].get("public_evidence") is True and
         envelope["rights"].get("preview_bytes") is True and
         (stage == "preview" or envelope["rights"].get("reference_use") is True),
         "actual approved rights scope")
    settings = envelope["settings"]
    keys(settings, ("owner_only", "self_review_allowed", "main_only", "admin_bypass_disabled",
                    "no_environment_secrets", "standard_public_zero_cost", "reviewed_settings_sha256",
                    "reviewed_settings"))
    reviewed = settings["reviewed_settings"]
    keys(reviewed, ("kind", "repository_id", "environment_id", "reviewed_at",
                    "environment_readback_sha256", "billing_readback_sha256", "no_environment_secrets",
                    "admin_bypass_disabled", "standard_public_zero_cost"))
    need(all(settings[k] is True for k in settings if k not in ("reviewed_settings_sha256", "reviewed_settings")) and
         reviewed["kind"] == "owner-reviewed-platform-settings" and reviewed["repository_id"] == RID and
         reviewed["environment_id"] == envelope["environment_id"] and
         number(reviewed["reviewed_at"], 1, g["issued"]) and
         g["issued"]-reviewed["reviewed_at"] <= 3600 and
         all(hexid(reviewed[k]) for k in ("environment_readback_sha256", "billing_readback_sha256")) and
         all(reviewed[k] is True for k in ("no_environment_secrets", "admin_bypass_disabled", "standard_public_zero_cost")) and
         digest(reviewed) == settings["reviewed_settings_sha256"],
         "authenticated owner-reviewed settings and zero-cost evidence")
    keys(envelope["prior_comments"], ("preview", "control"))
    need((envelope["prior_comments"]["preview"] is None) == (stage == "preview") and
         (envelope["prior_comments"]["control"] is None) == (stage != "alpha-002") and
         all(v is None or (number(v) and v != comment["id"]) for v in envelope["prior_comments"].values()) and
         (g["prior_preview_sha256"] is None if stage == "preview" else hexid(g["prior_preview_sha256"])) and
         (hexid(g["prior_control_sha256"]) if stage == "alpha-002" else g["prior_control_sha256"] is None),
         "prior external review comment scope")
    return {"started": started, "approval_sha256": digest(matched[0]), "envelope_sha256": digest(envelope)}


def approval_comment(approvals):
    need(type(approvals) is list and 0 < len(approvals) <= 32, "actual protected approval history")
    rows = [row for row in approvals if any(e.get("name") == ENVIRONMENT for e in row["environments"])]
    need(len(rows) == 1 and rows[0]["state"] == "approved" and rows[0]["user"]["id"] == OWNER,
         "one actual sole-owner environment approval")
    match = re.fullmatch(r"alpha002-static grant ([1-9][0-9]{0,18}) sha256 [0-9a-f]{64}", rows[0]["comment"])
    need(match is not None, "exact prospective grant comment reference")
    return int(match[1])


def authenticate(api, run_id, comment_id=None, terminal=False):
    need(number(run_id), "exact requested run")
    approvals = api.repo("/actions/runs/"+str(run_id)+"/approvals")
    selected = approval_comment(approvals)
    need(comment_id is None or comment_id == selected, "actual approved grant comment reference")
    comment, envelope = api.comment(selected)
    scope = envelope["grant"]["scope"]
    need(scope["run_id"] == run_id, "exact requested run")
    run = api.repo("/actions/runs/"+str(run_id)+"/attempts/1")
    jobs = api.repo("/actions/runs/"+str(run_id)+"/attempts/1/jobs?per_page=100")
    wf = api.repo("/contents/"+WORKFLOW+"?ref="+scope["checkout"])
    result = approval_records(envelope, comment, run, jobs, approvals, wf["sha"], int(time.time()), terminal)
    # The protected environment is checked where the API exposes it; the
    # actual settings review digest is owner-attested, not a second principal.
    if not terminal:
        repo = api.api("/repos/"+REPO)
        need(repo["id"] == RID and repo["private"] is False and repo["visibility"] == "public" and
             repo["default_branch"] == "main" and repo["owner"]["id"] == OWNER, "actual public owner repository")
        env = api.repo("/environments/"+ENVIRONMENT)
        # The documented GET response omits some UI settings, including
        # bypass/secrets. Do not infer those from absence: the bound, fresh
        # owner review is required in approval_records. Reject an exposed
        # contradictory value. This is sole-owner trust, not second-person
        # settings attestation or proof of billing/redistribution rights.
        need(env["id"] == envelope["environment_id"] and env["name"] == ENVIRONMENT and
             ("can_admins_bypass" not in env or env["can_admins_bypass"] is False), "protected environment identity")
        rules = env["protection_rules"]
        reviewers = [r for r in rules if r["type"] == "required_reviewers"]
        need(len(reviewers) == 1 and len(rules) <= 2 and
             all(r["type"] in ("required_reviewers", "branch_policy") for r in rules) and
             reviewers[0]["prevent_self_review"] is False and
             len(reviewers[0]["reviewers"]) == 1 and reviewers[0]["reviewers"][0]["type"] == "User" and
             reviewers[0]["reviewers"][0]["reviewer"]["id"] == OWNER, "owner-only protected approval")
        need(env["deployment_branch_policy"] == {"protected_branches": False, "custom_branch_policies": True},
             "main-only environment policy")
        policies = api.repo("/environments/"+ENVIRONMENT+"/deployment-branch-policies?per_page=100")
        need(policies["total_count"] == 1 and len(policies["branch_policies"]) == 1 and
             policies["branch_policies"][0]["name"] == "main" and
             policies["branch_policies"][0]["type"] == "branch", "exact main deployment branch")
        # Bind the exposed settings to the owner's prospective review. This
        # projection is stable across authentication calls, unlike timestamps.
        projection = {"environment_id": env["id"], "name": env["name"],
                      "reviewers": [OWNER], "prevent_self_review": False,
                      "deployment_branch_policy": env["deployment_branch_policy"],
                      "branch_policies": [{"id": p["id"], "name": p["name"], "type": p["type"]}
                                          for p in policies["branch_policies"]]}
        need(digest(projection) == envelope["settings"]["reviewed_settings"]["environment_readback_sha256"],
             "actual exposed protected settings match prospective review")
        need(api.repo("/git/ref/heads/main")["object"]["sha"] == scope["checkout"], "live frozen main")
    return envelope, result, run, jobs


def tree(api, checkout):
    need(hexid(checkout, 40), "exact source commit")
    c = api.repo("/git/commits/"+checkout)
    need(c["sha"] == checkout, "actual Git commit")
    t = api.repo("/git/trees/"+c["tree"]["sha"]+"?recursive=1", 4*MIB)
    need(t["sha"] == c["tree"]["sha"] and t["truncated"] is False, "complete actual source tree")
    files = {}
    for entry in t["tree"]:
        if entry["type"] == "tree":
            continue
        p = path_ok(entry["path"])
        need(p not in files and entry["type"] == "blob" and entry["mode"] in ("100644", "100755") and
             hexid(entry["sha"], 40) and number(entry["size"], 0, 8*MIB), "actual regular source tree")
        files[p] = (entry["sha"], int(entry["mode"][-3:], 8), entry["size"])
    need(len(files) <= 2049, "source entry cap")
    return files


def authority_lock(api, envelope):
    g = envelope["grant"]
    actual = tree(api, g["scope"]["checkout"])
    b, mode, size = actual.pop(AUTHORITY)
    need(mode == 0o644 and size <= 8*MIB, "actual authority file")
    # Authority hash is canonical JSON, not raw-file digest.
    value = api.repo("/git/blobs/"+b, 16*MIB)
    raw = base64.b64decode("".join(value["content"].splitlines()), validate=True)
    need(value["sha"] == b and git_blob(raw) == b and len(raw) == size, "actual authority blob")
    authority = parse(raw, exact=True)
    need(digest(authority) == g["authority_sha256"], "approved authority bytes")
    locks = [x for x in authority["locks"] if digest(x) == g["lock_sha256"]]
    need(len(locks) == 1, "one exact prospective lock")
    lock = locks[0]
    expected = {p: (v["blob"], v["mode"], v["bytes"]) for p, v in lock["source_files"].items()}
    ancestor = tree(api, lock["source_commit"])
    ancestor.pop(AUTHORITY, None)
    need(actual == ancestor == expected and g["source_commit"] == lock["source_commit"] and
         lock["bounds"][g["scope"]["stage"]] == envelope["bounds"] and
         lock["provisioning_sha256"] == envelope["provisioning"]["sha256"] and
         lock["isolation_sha256"] == envelope["isolation"]["sha256"], "exact reviewed source and policy closure")
    ancestry = api.repo("/compare/"+lock["source_commit"]+"..."+g["scope"]["checkout"], 4*MIB)
    need(ancestry["merge_base_commit"]["sha"] == lock["source_commit"] and
         ancestry["status"] == "ahead", "actual reviewed source ancestor")
    return authority, lock, raw


def verify_source(root, lock):
    expected = set(lock["source_files"]) | {AUTHORITY}
    directories = {str(parent) for p in expected for parent in Path(p).parents}
    actual = set()
    for current, dirs, files in os.walk(root, followlinks=False):
        directory = Path(current)
        for name in list(dirs):
            p = directory/name
            if p == root/".git":
                need(not p.is_symlink() and p.is_dir(), "real source Git directory")
                dirs.remove(name)
                continue
            need(not p.is_symlink() and p.relative_to(root).as_posix() in directories,
                 "no extra executable source directory")
        for name in files:
            p = directory/name
            rel = p.relative_to(root).as_posix()
            need(rel in expected and not p.is_symlink(), "no extra executable source file")
            actual.add(rel)
    need(actual == expected, "complete materialized pre-import source")
    for p, rec in lock["source_files"].items():
        path_ok(p)
        raw = stable(root/p, rec["bytes"], rec)
        need(git_blob(raw) == rec["blob"], "actual pre-import source blob")


def load_static(root, lock):
    verify_source(root, lock)
    spec = importlib.util.spec_from_file_location("alpha002_static_verified", root/DRIVER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.lock_shape(lock)
    return mod


def git_materialize(root, api, envelope, lock, authority_raw, end):
    root.mkdir(mode=0o755)
    git = binary("git")
    env = dict(ENV, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
               GIT_CONFIG_SYSTEM="/dev/null", GIT_CONFIG_COUNT="0", GIT_NO_REPLACE_OBJECTS="1",
               GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https")
    def call(args, cap=2*MIB, data=None):
        return command([git, "-c", "core.hooksPath=/dev/null", "-c", "http.followRedirects=false",
                        "-c", "protocol.file.allow=never", "-C", root, *args], end,
                       env=env, cap=cap, data=data)
    checkout = envelope["grant"]["scope"]["checkout"]
    call(["init", "--template="])
    need(api.confined, "source acquisition inside actual byte quota")
    allow_origin("github.com", end)
    call(["fetch", "--no-tags", "--no-recurse-submodules", "https://github.com/"+REPO+".git", checkout])
    call(["update-ref", "--no-deref", "HEAD", checkout])
    need(call(["rev-parse", "HEAD"]).strip() == checkout.encode(), "actual Git checkout")
    call(["fsck", "--full", "--strict", "--no-reflogs"])
    call(["merge-base", "--is-ancestor", lock["source_commit"], checkout])
    expected = {p: (v["mode"], v["blob"]) for p, v in lock["source_files"].items()}
    def local_tree(revision):
        data = call(["ls-tree", "-rz", "--full-tree", revision])
        need(data.endswith(b"\0"), "actual Git tree framing")
        out = {}
        for line in data[:-1].split(b"\0"):
            head, p = line.split(b"\t", 1)
            mode, typ, blob = head.decode("ascii").split()
            name = path_ok(p.decode("ascii"))
            need(typ == "blob" and mode in ("100644", "100755") and name not in out, "actual source tree mode")
            out[name] = (int(mode[-3:], 8), blob)
        return out
    actual = local_tree(checkout)
    need(actual.pop(AUTHORITY) == (0o644, git_blob(authority_raw)), "exact checked-out authority")
    ancestor = local_tree(lock["source_commit"])
    ancestor.pop(AUTHORITY, None)
    need(actual == ancestor == expected, "local exact immutable source tree")
    need(sum(v["bytes"] for v in lock["source_files"].values()) <= 64*MIB, "source materialization cap")
    batch = b"".join(v["blob"].encode()+b"\n" for v in lock["source_files"].values())
    raw = call(["cat-file", "--batch"], 66*MIB, batch)
    at = 0
    for p, rec in lock["source_files"].items():
        line = raw.find(b"\n", at)
        need(line >= at, "Git batch framing")
        need(raw[at:line] == (rec["blob"]+" blob "+str(rec["bytes"])).encode(), "actual Git blob header")
        start, stop = line+1, line+1+rec["bytes"]
        body = raw[start:stop]
        need(raw[stop:stop+1] == b"\n" and sha(body) == rec["sha256"] and git_blob(body) == rec["blob"],
             "actual Git blob materialization")
        put(root/p, body, rec["mode"])
        at = stop+1
    need(at == len(raw), "Git batch trailing bytes")
    put(root/AUTHORITY, authority_raw, 0o644)
    gitdir = root/".git"
    for forbidden in ("objects/info/alternates", "objects/info/http-alternates", "info/grafts",
                      "refs/replace", "shallow", "commondir", "config.worktree"):
        need(not os.path.lexists(gitdir/forbidden), "Git namespace closure")
    for p in gitdir.rglob("*"):
        st = p.lstat()
        need(stat.S_ISDIR(st.st_mode) or (stat.S_ISREG(st.st_mode) and st.st_nlink == 1),
             "actual immutable Git object storage")
    verify_source(root, lock)


def paragraphs(raw, cap=256*MIB):
    need(len(raw) <= cap, "signed index extent")
    for section in raw.decode("utf-8").split("\n\n"):
        if not section.strip():
            continue
        row, name = {}, None
        for line in section.splitlines():
            if line.startswith((" ", "\t")):
                need(name is not None, "signed index continuation")
                row[name] += "\n"+line
            else:
                name, sep, value = line.partition(": ")
                need(sep and name not in row, "signed index fields")
                row[name] = value
        yield row


def checked_download(api, url, record, cap, redirect=False):
    keys(record, ("bytes", "sha256"))
    need(number(record["bytes"], 1, cap) and hexid(record["sha256"]), "prospective download pin")
    raw = api.get(url, record["bytes"], redirect=redirect)
    need(len(raw) == record["bytes"] and sha(raw) == record["sha256"], "actual downloaded input pin")
    return raw


def signed_packages(api, recipe, expected, root, pool, end, stage):
    """Verify signed Noble metadata -> exact index -> exact .deb -> regular bytes."""
    keys(recipe, ("schema", "kind", "bootstrap_files", "releases", "packages", "observer_compiler", "generated", "public_modules"))
    need(recipe["schema"] == 1 and recipe["kind"] == "alpha002-static-noble-provisioning" and
         type(recipe["public_modules"]) is dict and 0 < len(recipe["public_modules"]) <= 128 and
         all(re.fullmatch(r"[A-Za-z0-9_+-]{1,100}\.ko", name) and hexid(pin)
             for name, pin in recipe["public_modules"].items()),
         "prospective signed provisioning recipe and reviewed public module inventory")
    wanted = set(expected)
    need(type(recipe["generated"]) is dict and
         all(v in ("fixed-input", "fixed-config", "observer", "musl") for v in recipe["generated"].values()) and
         type(recipe["packages"]) is list and len(recipe["packages"]) <= 192, "prospective package/generated inventory")
    generated = {p: v for p, v in recipe["generated"].items() if p in wanted}
    indexes = {}
    need(type(recipe["releases"]) is list and 0 < len(recipe["releases"]) <= 8, "Noble release count")
    for n, row in enumerate(recipe["releases"]):
        if not any(p["release"] == n and stage in p["stages"] for p in recipe["packages"]):
            continue
        keys(row, ("base", "suite", "component", "index", "inrelease", "fingerprint", "index_pin"))
        base = row["base"]
        need(re.fullmatch(r"https://(?:archive\.ubuntu\.com/ubuntu|security\.ubuntu\.com/ubuntu|snapshot\.ubuntu\.com/ubuntu/\d{8}T\d{6}Z)", base)
             and row["suite"] in ("noble", "noble-updates", "noble-security") and
             row["component"] in ("main", "universe", "restricted", "multiverse") and
             row["index"] == row["component"]+"/binary-amd64/Packages.xz" and
             hexid(row["fingerprint"].lower(), 40), "fixed Noble metadata scope")
        raw = checked_download(api, base+"/dists/"+row["suite"]+"/InRelease", row["inrelease"], 2*MIB)
        src, dst = pool/("InRelease-"+str(n)), pool/("Release-"+str(n))
        put(src, raw)
        status = command([binary("gpgv"), "--status-fd", "1", "--keyring",
                          "/usr/share/keyrings/ubuntu-archive-keyring.gpg", "--output", dst, src], end)
        valid = [l.split() for l in status.decode("ascii").splitlines() if l.startswith("[GNUPG:] VALIDSIG ")]
        need(len(valid) == 1 and valid[0][-1].lower() == row["fingerprint"].lower(),
             "actual approved Ubuntu release signature")
        release = stable(dst, 2*MIB).decode("utf-8")
        from email.utils import parsedate_to_datetime
        dates = re.findall(r"(?m)^Date: (.+)$", release)
        expiry = re.findall(r"(?m)^Valid-Until: (.+)$", release)
        need(len(dates) == 1 and parsedate_to_datetime(dates[0]).timestamp() <= time.time() and
             len(expiry) <= 1 and (not expiry or time.time() <= parsedate_to_datetime(expiry[0]).timestamp()),
             "actual signed metadata validity")
        need(re.search(r"(?m)^Codename: noble$", release) and
             re.search(r"(?m)^Suite: "+re.escape(row["suite"])+r"$", release), "signed Noble suite")
        signed = release.split("\nSHA256:\n", 1)
        need(len(signed) == 2, "signed SHA256 index")
        block = signed[1].split("\nSHA", 1)[0]
        matches = [line.split() for line in block.splitlines() if len(line.split()) == 3 and
                   line.split()[2] == row["index"]]
        pin = row["index_pin"]
        need(len(matches) == 1 and matches[0][:2] == [pin["sha256"], str(pin["bytes"])],
             "signed exact Packages index")
        zipped = checked_download(api, base+"/dists/"+row["suite"]+"/"+row["index"], pin, 64*MIB)
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=128*MIB)
        data = dec.decompress(zipped, max_length=256*MIB+1)
        need(dec.eof and not dec.unused_data and len(data) <= 256*MIB, "bounded signed index expansion")
        # Retain only prospective package rows, not an unbounded index map.
        requests = [p for p in recipe["packages"] if p["release"] == n and stage in p["stages"]]
        index = {}
        for entry in paragraphs(data):
            ident = (entry.get("Package"), entry.get("Version"), entry.get("Architecture"))
            if any(ident == (p["name"], p["version"], p["arch"]) for p in requests):
                need(ident not in index, "unique signed package entry")
                index[ident] = entry
        indexes[n] = index
        src.unlink()
        dst.unlink()
        del data, zipped
    need(type(recipe["packages"]) is list and len(recipe["packages"]) <= 192, "prospective package count")
    seen = set()
    for n, p in enumerate(recipe["packages"]):
        keys(p, ("release", "name", "version", "arch", "filename", "pin", "members", "stages", "tar_cap"))
        if stage not in p["stages"]:
            continue
        need(p["arch"] in ("amd64", "all") and number(p["release"], 0, len(recipe["releases"])-1) and
             number(p["tar_cap"], 1, 512*MIB) and type(p["members"]) is dict, "signed package scope")
        entry = indexes[p["release"]][(p["name"], p["version"], p["arch"])]
        filename = path_ok(p["filename"])
        need(filename.startswith("pool/") and entry["Filename"] == filename and
             entry["SHA256"] == p["pin"]["sha256"] and entry["Size"] == str(p["pin"]["bytes"]),
             "signed exact package pin")
        deb = checked_download(api, recipe["releases"][p["release"]]["base"]+"/"+filename, p["pin"], 128*MIB)
        debpath = pool/("package-"+str(n)+".deb")
        put(debpath, deb)
        del deb
        raw = command([binary("dpkg-deb"), "--fsys-tarfile", debpath], end, cap=p["tar_cap"])
        mapping = {}
        for dest, member in p["members"].items():
            path_ok(dest, True)
            path_ok(member)
            need(dest in wanted and dest not in generated and dest not in seen, "unique approved installed target")
            mapping.setdefault(member, []).append(dest)
        found = set()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for i, member in enumerate(archive):
                need(i < 100000, "signed package member ceiling")
                name = member.name.removeprefix("./")
                if name not in mapping:
                    continue
                need(name not in found and member.isreg() and not member.issparse(),
                     "selected package regular member")
                found.add(name)
                for dest in mapping[name]:
                    rec = expected[dest]
                    need(member.size == rec["bytes"], "signed member size")
                    with archive.extractfile(member) as f:
                        body = f.read(rec["bytes"]+1)
                    need(len(body) == rec["bytes"] and sha(body) == rec["sha256"], "signed member byte pin")
                    put(root/dest[1:], body, rec["mode"])
                    seen.add(dest)
        need(found == set(mapping), "complete selected signed package members")
        debpath.unlink()
        del raw
    need(seen == wanted-set(generated), "complete signed package materialization")
    return generated


def verify_bootstrap(recipe, end, project_root=None, source_files=None):
    pins = recipe["bootstrap_files"]
    need(type(pins) is dict and 0 < len(pins) <= 4096, "prospective runner bootstrap closure")
    required = {binary(x) for x in ("python3", "git", "gpgv", "dpkg-deb", "strace", "ip", "nft",
                "mount", "umount", "losetup", "mkfs.ext4", "fallocate", "ldd", "readelf", "sysctl", "bash", "sh")}
    required |= {"/usr/share/keyrings/ubuntu-archive-keyring.gpg", "/etc/ssl/certs/ca-certificates.crt", "/etc/ld.so.cache",
                 str(Path("/usr/lib/git-core/git-remote-https").resolve(strict=True))}
    need(required <= set(pins), "complete bootstrap control roles")
    for p, rec in pins.items():
        path_ok(p, True)
        keys(rec, ("bytes", "sha256", "mode"))
        need(number(rec["bytes"], 1, 128*MIB) and hexid(rec["sha256"]) and
             rec["mode"] in (0o444, 0o555, 0o644, 0o755), "actual bootstrap byte pin")
        st = Path(p).lstat()
        need(st.st_uid == 0 and not st.st_mode & 0o022 and
             all(x.lstat().st_uid == 0 and not x.lstat().st_mode & 0o022 and
                 stat.S_ISDIR(x.lstat().st_mode) for x in Path(p).parents),
             "trusted bootstrap ownership and ancestor closure")
        # Existing trusted VM package aliases can share an inode; only the
        # independently materialized worker files must be single-link copies.
        stable(p, rec["bytes"], rec, single_link=False)
    # Loader inspection belongs to the trusted VM bootstrap, not execution
    # of a project module. Pin every resolved DSO and interpreter before
    # permitting any subsequent host tool or extension import. No ambient
    # preload, alternate loader environment or unpinned loader cache.
    need(not os.path.lexists("/etc/ld.so.preload") and
         not any(k.startswith("LD_") for k in os.environ), "fixed host loader policy")
    native = set(required) | {p for p in pins if re.search(r"\.so(?:\.[0-9]+)*$", p) or
                              pins[p]["mode"] in (0o555, 0o755)}
    for p in sorted(native):
        raw = stable(p, pins[p]["bytes"], pins[p], single_link=False)
        if not raw.startswith(b"\x7fELF"):
            continue
        headers = command([binary("readelf"), "-lW", p], min(end, time.monotonic()+15), cap=MIB)
        dynamic = command([binary("readelf"), "-dW", p], min(end, time.monotonic()+15), cap=MIB)
        interpreters = re.findall(rb"\[Requesting program interpreter: ([^]\n]+)\]", headers)
        for interpreter in interpreters:
            actual = str(Path(os.fsdecode(interpreter)).resolve(strict=True))
            need(actual in pins, "actual bootstrap interpreter pin")
        if b"(NEEDED)" in dynamic:
            # ldd's loader trace is a trusted VM introspection primitive.
            # No target program/module entrypoint is called by this check.
            linked = command([binary("ldd"), p], min(end, time.monotonic()+15), cap=MIB).decode("ascii")
            need("not found" not in linked and "not a dynamic executable" not in linked,
                 "actual bootstrap loader resolution")
            paths = [str(Path(n).resolve(strict=True)) for n in re.findall(r"(/[^\s()]+)", linked)]
            need(paths and all(n in pins for n in paths), "actual bootstrap library pin")
            for n in paths:
                stable(n, pins[n]["bytes"], pins[n], single_link=False)
    # The pre-import Python mappings are part of the trusted bootstrap closure.
    for line in Path("/proc/self/maps").read_text().splitlines():
        fields = line.split(None, 5)
        if len(fields) == 6 and fields[5].startswith("/"):
            actual = str(Path(fields[5]).resolve(strict=True))
            need(actual in pins or (project_root is not None and Path(actual).is_relative_to(project_root) and
                 Path(actual).relative_to(project_root).as_posix() in source_files),
                 "actual bootstrap loaded file closure")
    for mod in tuple(sys.modules.values()):
        p = getattr(mod, "__file__", None)
        if p and p.startswith("/") and not p.startswith("/run/alpha002-static-"):
            actual = Path(p).resolve()
            need(str(actual) in pins or (project_root is not None and actual.is_relative_to(project_root) and
                 actual.relative_to(project_root).as_posix() in source_files),
                 "actual bootstrap Python import closure")

    return native

class PinnedSourceLoader(importlib.machinery.SourceFileLoader):
    def __init__(self, fullname, path, record):
        super().__init__(fullname, path)
        self.record = record

    def get_code(self, fullname):
        # -B does not prevent reading an existing .pyc. Read and compile
        # only the exact prospective source bytes, not a bytecode cache.
        return self.source_to_code(stable(self.path, self.record["bytes"], self.record,
                                   single_link=False), self.path)


class PinnedImportGuard:
    """Pre-use host/project import closure after the reviewed VM bootstrap."""
    def __init__(self, pins, native, root, source_files):
        self.pins, self.native = pins, native
        self.root, self.sources = root, source_files

    def find_spec(self, fullname, path=None, target=None):
        # Only the standard file finder is permitted after builtins/frozen.
        spec = importlib.machinery.PathFinder.find_spec(fullname, path, target)
        if spec is None:
            return None
        need(type(spec.origin) is str and spec.origin.startswith("/"),
             "unapproved pre-use host import origin")
        actual = Path(spec.origin).resolve(strict=True)
        if actual.is_relative_to(self.root):
            rel = actual.relative_to(self.root).as_posix()
            need(rel in self.sources, "unapproved pre-use project import")
            record = self.sources[rel]
        else:
            need(str(actual) in self.pins, "unapproved pre-use host import")
            record = self.pins[str(actual)]
        stable(actual, record["bytes"], record, single_link=False)
        if isinstance(spec.loader, importlib.machinery.SourceFileLoader):
            spec.loader = PinnedSourceLoader(fullname, str(actual), record)
        else:
            need(isinstance(spec.loader, importlib.machinery.ExtensionFileLoader) and
                 str(actual) in self.native, "unapproved pre-use native import")
        return spec


def establish_import_closure(recipe, root, lock, end, native=None):
    global BOOTSTRAP_PINS, IMPORT_GUARD
    root = Path(root).resolve(strict=True)
    need(os.statvfs(root).f_flag & os.ST_RDONLY, "actual immutable reviewed source mount")
    if IMPORT_GUARD is not None:
        need(IMPORT_GUARD.root == root and IMPORT_GUARD.pins == recipe["bootstrap_files"] and
             IMPORT_GUARD.sources == lock["source_files"], "same prior pre-use import closure")
        return
    if native is None:
        native = verify_bootstrap(recipe, end)
    else:
        need(BOOTSTRAP_PINS == recipe["bootstrap_files"], "actual preverified VM control closure")
    verify_source(root, lock)
    guard = PinnedImportGuard(recipe["bootstrap_files"], native, root, lock["source_files"])
    # Ignore third-party finder hooks and cached unreviewed path importers.
    sys.path_importer_cache.clear()
    sys.path_hooks[:] = [importlib.machinery.FileFinder.path_hook(
        (importlib.machinery.SourceFileLoader, importlib.machinery.SOURCE_SUFFIXES),
        (importlib.machinery.ExtensionFileLoader, importlib.machinery.EXTENSION_SUFFIXES))]
    sys.meta_path[:] = [importlib.machinery.BuiltinImporter, importlib.machinery.FrozenImporter, guard]
    BOOTSTRAP_PINS, IMPORT_GUARD = recipe["bootstrap_files"], guard


# Linux primitives; the outer control process remains outside the sandbox.
LIBC = C.CDLL(None, use_errno=True)
LIBC.mount.argtypes = [C.c_char_p, C.c_char_p, C.c_char_p, C.c_ulong, C.c_char_p]
LIBC.unshare.argtypes = [C.c_int]
LIBC.prctl.argtypes = [C.c_int, C.c_ulong, C.c_ulong, C.c_ulong, C.c_ulong]
RDONLY, NOSUID, NODEV, NOEXEC, REMOUNT, BIND, REC, PRIVATE = 1, 2, 4, 8, 32, 4096, 16384, 1 << 18
NS_FLAGS = (0x20000, 0x2000000, 0x4000000, 0x8000000, 0x10000000, 0x20000000, 0x40000000)


def checked(code, reason):
    if code != 0:
        raise OSError(C.get_errno(), reason)


def mount(source, dest, kind=None, flags=0, data=None):
    enc = lambda v: None if v is None else os.fsencode(v)
    checked(LIBC.mount(enc(source), enc(dest), enc(kind), flags, enc(data)), "actual mount")


def prctl(option, value):
    checked(LIBC.prctl(option, value, 0, 0, 0), "actual process privilege boundary")


class ArgCmp(C.Structure):
    _fields_ = [("arg", C.c_uint), ("op", C.c_int), ("datum_a", C.c_uint64), ("datum_b", C.c_uint64)]


def seccomp(lib):
    lib.seccomp_init.argtypes, lib.seccomp_init.restype = [C.c_uint32], C.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes, lib.seccomp_syscall_resolve_name.restype = [C.c_char_p], C.c_int
    lib.seccomp_rule_add_array.argtypes = [C.c_void_p, C.c_uint32, C.c_int, C.c_uint, C.POINTER(ArgCmp)]
    lib.seccomp_load.argtypes, lib.seccomp_release.argtypes = [C.c_void_p], [C.c_void_p]
    ctx = lib.seccomp_init(0x7fff0000)
    need(ctx, "actual seccomp context")
    def rule(name, error=errno.EPERM, cmp=None):
        nr = lib.seccomp_syscall_resolve_name(name.encode())
        need(nr >= 0 and lib.seccomp_rule_add_array(ctx, 0x50000|error, nr, int(cmp is not None),
             C.byref(cmp) if cmp is not None else None) == 0, "actual seccomp rule")
    try:
        for name in ("unshare", "setns", "mount", "umount2", "pivot_root", "chroot", "socket",
                     "open_by_handle_at", "bpf", "ptrace", "perf_event_open", "io_uring_setup",
                     "keyctl", "add_key", "request_key", "init_module", "finit_module", "delete_module",
                     "kexec_load", "kexec_file_load", "userfaultfd", "execveat", "mknod", "mknodat"):
            rule(name)
        rule("clone3", errno.ENOSYS)
        for flag in NS_FLAGS:
            rule("clone", cmp=ArgCmp(0, 7, flag, flag))
        need(lib.seccomp_load(ctx) == 0, "actual seccomp load")
    finally:
        lib.seccomp_release(ctx)


def namespace_child(plan_path, ready_fd, permit_fd, result_fd=-1, checkpoint_fd=-1):
    need(os.geteuid() == 0, "root namespace launcher")
    plan = parse(stable(Path(plan_path), MIB), exact=True)
    keys(plan, ("root", "scratch", "mode", "argv", "seccomp", "entries"))
    root, scratch = Path(plan["root"]), Path(plan["scratch"])
    mode = plan["mode"]
    need(mode in ("worker", "observer", "musl") and root.name == "root" and scratch.name == "scratch",
         "fixed namespace mode")
    # No USER namespace: actual unprivileged UID/GID, no inherited capabilities.
    st = Path(plan_path).lstat()
    need(st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o400 and st.st_nlink == 1 and
         Path(plan_path).name == "namespace.json" and
         Path(plan_path).parent == root.parent and root.parent.parent == scratch.parent and
         type(plan["argv"]) is list and 1 <= len(plan["argv"]) <= 256 and
         all(type(x) is str and 0 < len(x) <= 4096 for x in plan["argv"]),
         "trusted fixed namespace plan")
    if mode == "worker":
        need(plan["argv"][1:] == ["-I", "-B", "/repo/"+DRIVER] and
             result_fd >= 3 and checkpoint_fd >= 3 and len({ready_fd, permit_fd, result_fd, checkpoint_fd}) == 4,
             "fixed worker entry and private descriptors")
    else:
        need(result_fd == checkpoint_fd == -1, "no provisioning result descriptors")
    if mode == "musl":
        need(plan["argv"] == ["/bin/bash", "/repo/tools/build-test-libc.sh"], "fixed musl entry")
    elif mode == "observer":
        need("/repo/tools/rom/alpha002_pango_observer.c" in plan["argv"] and
             plan["argv"][-2:] == ["-o", "/scratch/observer.so"], "fixed observer entry")
    cap_last = int(read_small("/proc/sys/kernel/cap_last_cap").strip())
    need(0 <= cap_last <= 63, "actual kernel capability ceiling")
    lib = C.CDLL(plan["seccomp"], use_errno=True)
    checked(LIBC.unshare(sum(x for x in NS_FLAGS if x != 0x10000000)), "actual namespaces")
    mount(None, "/", flags=REC|PRIVATE)
    checked(LIBC.sethostname(b"lima-pw3", 8), "private provisioning hostname")
    mount(root, root, flags=BIND)
    mount(None, root, flags=BIND|REMOUNT|RDONLY|NOSUID|NODEV)
    mount(scratch, root/"scratch", flags=BIND)
    mount(None, root/"scratch", flags=BIND|REMOUNT|NOSUID|NODEV|(NOEXEC if mode == "worker" else 0))
    if mode == "musl":
        mount(scratch/"home", root/"home/builder", flags=BIND)
        mount(None, root/"home/builder", flags=BIND|REMOUNT|NOSUID|NODEV)
    mount("tmpfs", root/"dev", "tmpfs", NOSUID|NOEXEC, "size=1m,nr_inodes=16,mode=0755")
    for name, minor in (("null", 3), ("zero", 5), ("random", 8), ("urandom", 9), ("full", 7)):
        os.mknod(root/"dev"/name, stat.S_IFCHR|0o666, os.makedev(1, minor))
        os.chmod(root/"dev"/name, 0o666)
    pid = os.fork()
    if pid:
        os.close(ready_fd)
        os.close(permit_fd)
        if mode == "worker":
            os.close(result_fd)
            os.close(checkpoint_fd)
        _, status = os.waitpid(pid, 0)
        code = os.waitstatus_to_exitcode(status)
        os._exit(code if code >= 0 else 128-code)
    mount("proc", root/"proc", "proc", RDONLY|NOSUID|NODEV|NOEXEC, "hidepid=2")
    os.chroot(root)
    os.chdir("/repo")
    for cap in range(cap_last+1):
        prctl(24, cap)
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    prctl(38, 1)
    seccomp(lib)
    # The supervisor observes the real UID, mounts, cgroup, caps and namespaces
    # BEFORE allowing the first project/tool exec in this child.
    os.write(ready_fd, b"R")
    need(os.read(permit_fd, 1) == b"G", "actual supervisor permit")
    os.close(ready_fd)
    os.close(permit_fd)
    limit = int(resource.getrlimit(resource.RLIMIT_NOFILE)[0])
    if mode == "worker":
        need(max(result_fd, checkpoint_fd, RESULT_FD, CHECKPOINT_FD) < limit and
             result_fd not in (RESULT_FD, CHECKPOINT_FD) and checkpoint_fd not in (RESULT_FD, CHECKPOINT_FD),
             "exclusive fixed result descriptors")
        os.dup2(result_fd, RESULT_FD, inheritable=True)
        os.dup2(checkpoint_fd, CHECKPOINT_FD, inheritable=True)
        os.closerange(3, RESULT_FD)
        os.closerange(CHECKPOINT_FD+1, limit)
    else:
        os.closerange(3, limit)
    os.execve(plan["argv"][0], plan["argv"], WORK_ENV)


def populated(group):
    return "populated 1" in read_small(group/"cgroup.events").splitlines()


def kill_group(group, end):
    write_control(group/"cgroup.kill", 1)
    cleanup_end = cleanup_deadline(end)
    while populated(group):
        remaining(cleanup_end)
        time.sleep(.02)
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
            if not pid:
                break
        except ChildProcessError:
            break
    need(not populated(group), "actual cgroup empty")


def external_boundary(group, child_root, mode, bounds, end):
    # Find the one paused unprivileged namespace PID1 from actual host proc.
    candidates = []
    for raw in read_small(group/"cgroup.procs").splitlines():
        p = Path("/proc")/raw
        try:
            s = (p/"status").read_text()
        except FileNotFoundError:
            continue
        if re.search(r"(?m)^Uid:\s+65534\s+65534\s+65534\s+65534$", s) and re.search(r"(?m)^NSpid:.*\s1$", s):
            candidates.append((p, s))
    need(len(candidates) == 1, "actual isolated PID1")
    p, status = candidates[0]
    need(re.search(r"(?m)^Gid:\s+65534\s+65534\s+65534\s+65534$", status) and
         re.search(r"(?m)^NoNewPrivs:\s+1$", status) and re.search(r"(?m)^Seccomp:\s+2$", status) and
         all(re.search(r"(?m)^"+k+r":\s+0+$", status) for k in ("CapEff", "CapPrm", "CapBnd", "CapAmb", "CapInh")),
         "actual unprivileged sandbox status")
    for name in ("mnt", "net", "pid", "uts", "ipc", "cgroup"):
        need(os.readlink(p/"ns"/name) != os.readlink(Path("/proc/self/ns")/name), "actual distinct namespace")
    need(os.stat(p/"root").st_ino == child_root.stat().st_ino and
         os.stat(p/"root").st_dev == child_root.stat().st_dev, "actual sandbox root")
    rows = [x.split() for x in (p/"mountinfo").read_text().splitlines()]
    allowed = {"/", "/scratch", "/dev", "/proc"} | ({"/home/builder"} if mode == "musl" else set())
    need({x[4] for x in rows} == allowed and len(rows) == len(allowed), "actual isolated mount inventory")
    opts = {x[4]: set(x[5].split(",")) for x in rows}
    need({"ro", "nosuid", "nodev"} <= opts["/"] and {"rw", "nosuid", "nodev"} <= opts["/scratch"] and
         (mode != "worker" or "noexec" in opts["/scratch"]) and
         {"ro", "nosuid", "nodev", "noexec"} <= opts["/proc"] and
         {"nosuid", "noexec"} <= opts["/dev"], "actual readonly/scratch mount flags")
    sv, dv = os.statvfs(p/"root/scratch"), os.statvfs(p/"root/dev")
    need(0 < sv.f_blocks*sv.f_frsize+dv.f_blocks*dv.f_frsize <= bounds["scratch_bytes"] and
         0 < sv.f_files+dv.f_files <= bounds["entries"], "actual aggregate scratch and pseudo-device quota")
    devs = (p/"root/dev")
    need({x.name for x in devs.iterdir()} == {"null", "zero", "random", "urandom", "full"},
         "actual private pseudo-device inventory")
    for name, minor in (("null", 3), ("zero", 5), ("random", 8), ("urandom", 9), ("full", 7)):
        st = (devs/name).stat()
        need(stat.S_ISCHR(st.st_mode) and st.st_rdev == os.makedev(1, minor), "actual safe pseudo-device")
    need(all(x.split(":")[0].strip() == "lo" for x in (p/"net/dev").read_text().splitlines()[2:]),
         "actual closed worker network")
    remaining(end)
    return {"uid": 65534, "gid": 65534, "caps": 0, "no_new_privs": True, "seccomp": 2,
            "private_namespaces": True, "readonly_root": True, "network_closed": True}


def trace_summary(trace, expected, roles, mode):
    files = sorted(trace.iterdir())
    need(0 < len(files) <= 2048 and all(re.fullmatch(r"trace\.\d+", p.name) for p in files),
         "actual trace file inventory")
    total, h, successes, failed, render_faces = 0, hashlib.sha256(), {}, 0, 0
    zero_exits = {}
    required_rows = []
    package_mode = mode == "worker" and "qemu" in roles
    for p in files:
        raw = stable(p, TRACE_CAP-total)
        total += len(raw)
        h.update(p.name.encode()+b"\0"+hashlib.sha256(raw).digest())
        original_lines = raw.decode("utf-8").splitlines()
        times = []
        lines = []
        for line in original_lines:
            timestamp = re.match(r"^([0-9]{1,12})\.([0-9]{6}) (.*)$", line)
            times.append(int(timestamp[1])*1000000+int(timestamp[2]) if timestamp else None)
            lines.append(timestamp[3] if timestamp else line)
        need(lines and re.fullmatch(r"\+\+\+ exited with [0-9]+ \+\+\+", lines[-1]),
             "complete actual trace process exit")
        paths = []
        opens = set()
        exit_code = int(re.fullmatch(r"\+\+\+ exited with ([0-9]+) \+\+\+", lines[-1])[1])
        for index, line in enumerate(lines):
            need("execveat(" not in line and "<unfinished ...>" not in line and "resumed>" not in line,
                 "unambiguous actual execution trace")
            if line.startswith("execve("):
                m = re.match(r'execve\(("(?:[^"\\]|\\.)*"), .* = (0|-1 [A-Z0-9]+ .*)$', line)
                need(m is not None, "actual exec trace framing")
                path = json.loads(m[1])
                if m[2] != "0":
                    failed += 1
                    continue
                need(type(path) is str and 0 < len(path) <= 512, "actual executable path")
                if mode == "worker":
                    need(path.startswith("/"), "actual absolute worker executable")
                elif not path.startswith("/"):
                    # The fixed musl source build may execute ./configure and
                    # generated source-controlled files within its bounded
                    # disposable build tree. No such exec is allowed later.
                    need(mode == "musl" and path.isascii() and all(32 <= ord(c) <= 126 for c in path), "actual provisioning relative executable")
                if path.startswith("/"):
                    # The GCC driver emits absolute internal paths containing
                    # '..'. The materialized root has no symlink aliases;
                    # normalize the actual syscall pathname, not a requested
                    # argv. Raw trace bytes remain hashed independently.
                    need(not path.startswith("//"), "actual single-root executable path")
                    path = posixpath.normpath(path)
                # Keep only mandatory package script, compiler-final-link and
                # QEMU argv privately. Raw trace is never emitted.
                if package_mode and path in (roles["python"], roles["compiler"], roles["qemu"]):
                    match = re.match(r'execve\("(?:[^"\\]|\\.)*", (\[(?:"(?:[^"\\]|\\.)*"(?:, )?)*\]), ', line)
                    need(match is not None and times[index] is not None, "complete actual mandatory argv trace")
                    argv = json.loads(match[1])
                    need(type(argv) is list and 0 < len(argv) <= 512 and
                         all(type(v) is str and len(v.encode()) <= 4096 for v in argv),
                         "bounded actual mandatory argv")
                    script = path == roles["python"] and len(argv) >= 3 and argv[2] in (
                        "/repo/installer/build_unpack.py", "/repo/installer/screens/render_screens.py",
                        "/repo/boot/build_launcher.py", "/repo/installer/unpack/test_unpack.py")
                    final_link = path == roles["compiler"] and len(argv) >= 3 and argv[-2] == "-o" and (
                        argv[-1].endswith("/unpack/pw3-unpack") or argv[-1].endswith(("/launcher/helper", "/repeat/helper")))
                    if script or final_link or path == roles["qemu"]:
                        required_rows.append({"at": times[index], "path": path, "argv": argv, "exit": exit_code})
                        need(len(required_rows) <= 32, "bounded mandatory package trace rows")
                paths.append(path)
                successes[path] = successes.get(path, 0)+1
                if path.startswith("/"):
                    approved = ((path in expected and expected[path]["mode"] in (0o555, 0o755)) or path == binary("python3") or
                                (path.startswith("/repo/") and path[6:] in roles["source_executables"]))
                    build_intermediate = mode == "musl" and path.startswith(("/scratch/", "/home/builder/"))
                    need(path not in {roles[k] for k in ("reference_launcher", "reference_packed", "ca",
                         "zstd_archive", "musl_archive") if k in roles} and
                         (approved or build_intermediate), "actual approved executable closure")
            elif line.startswith("openat(") and re.search(r" = [0-9]+(?:\s.*)?$", line):
                m = re.search(r'openat\([^,]+, ("(?:[^"\\]|\\.)*"),', line)
                if m:
                    opens.add(json.loads(m[1]))
        if paths and lines[-1] == "+++ exited with 0 +++":
            zero_exits[paths[-1]] = zero_exits.get(paths[-1], 0)+1
        if mode == "worker" and roles["rsvg-convert"] in paths:
            need(paths.count(roles["rsvg-convert"]) == 1 and
                 {roles["observer"], roles["DejaVuSans.ttf"], roles["DejaVuSans-Bold.ttf"]} <= opens,
                 "actual observer and both font opens")
            render_faces += 1
    need(0 < total <= TRACE_CAP and successes, "actual bounded execution observation")
    if mode == "worker":
        need(render_faces == 2 and successes.get(roles["rsvg-convert"]) == 2 and
             successes.get(roles["convert"]) == 2 and successes.get(roles["fc-match"]) == 4 and
             zero_exits.get(roles["rsvg-convert"]) == 2 and zero_exits.get(roles["convert"]) == 2 and
             zero_exits.get(roles["fc-match"]) == 4 and zero_exits.get(roles["git"], 0) > 0 and
             zero_exits.get(roles["python"], 0) >= 1,
             "actual successful double renderer execution")
        if "qemu" in roles:
            linkers = {p for p in expected if re.search(r"/(?:[^/]*-)?(?:ld|ld\.bfd)$", p)}
            need(successes.get(roles["qemu"], 0) == 15 and successes.get(roles["compiler"], 0) > 0 and
                 any(zero_exits.get(p, 0) > 0 for p in linkers),
                 "actual package compiler/linker and QEMU execution")
    report = {"trace_sha256": h.hexdigest(), "trace_bytes": total, "trace_files": len(files),
              "exec_counts": successes, "zero_exit_counts": zero_exits, "failed_execs": failed,
              "renderer_face_processes": render_faces}
    if package_mode:
        ordered = sorted(required_rows, key=lambda row: row["at"])
        need(len({r["at"] for r in ordered}) == len(ordered), "actual unambiguous mandatory invocation order")
        report["private_package_rows"] = ordered
    return report


def read_result_frame(fd):
    need(os.fstat(fd).st_size == RESULT_CAP+8, "fixed private result extent")
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE|fcntl.F_SEAL_SEAL)
    prefix = os.pread(fd, 8, 0)
    size = int.from_bytes(prefix, "big")
    need(0 < size <= RESULT_CAP, "bounded private result frame")
    raw = os.pread(fd, size, 8)
    need(len(raw) == size and not any(os.pread(fd, RESULT_CAP-size, 8+size)),
         "complete exclusive private result frame")
    parse(raw, exact=True)
    return raw


def sandbox(base, root, scratch, group, mode, argv, expected, roles, policy, end, checkpoint=None):
    need(not populated(group), "exclusive empty sandbox cgroup")
    trace = base/"trace"
    trace.mkdir(mode=0o700)
    plan = base/"namespace.json"
    fds = []
    result_fd = None
    local = remote = None
    try:
        mount("tmpfs", trace, "tmpfs", NOSUID|NODEV|NOEXEC, "size=64m,nr_inodes=2048,mode=0700")
        tv = os.statvfs(trace)
        need(0 < tv.f_blocks*tv.f_frsize <= TRACE_CAP and 0 < tv.f_files <= 2048,
             "actual independent trace quota")
        put(plan, canonical({"root": str(root), "scratch": str(scratch), "mode": mode, "argv": argv,
                             "seccomp": policy["seccomp"], "entries": policy["bounds"]["entries"]})+b"\n", 0o400)
        r, w = os.pipe()
        fds.extend((r, w))
        a, b = os.pipe()
        fds.extend((a, b))
        child_fds = [w, a]
        arguments = [str(w), str(a)]
        if mode == "worker":
            result_fd = os.memfd_create("alpha002-private-result", os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
            fds.append(result_fd)
            os.ftruncate(result_fd, RESULT_CAP+8)
            fcntl.fcntl(result_fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK)
            local, remote = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            child_fds.extend((result_fd, remote.fileno()))
            arguments.extend((str(result_fd), str(remote.fileno())))
        observed = {}
        def permit(_):
            if remote is not None:
                remote.close()
            with selectors.DefaultSelector() as sel:
                sel.register(r, selectors.EVENT_READ)
                need(sel.select(remaining(end)) and os.read(r, 1) == b"R", "trusted sandbox setup")
            observed.update(external_boundary(group, root, mode, policy["bounds"], end))
            os.write(b, b"G")
        diagnostic = command([binary("strace"), "-ff", "-ttt", "-v", "-s", "4096", "-e",
                              "trace=execve,execveat,openat,exit_group", "-e", "signal=none",
                              "-o", trace/"trace", binary("python3"), "-I", "-B", policy["adapter"],
                              "--namespace", plan, *arguments], end, cap=RESULT_CAP, group=group,
                             fds=tuple(child_fds), observe=permit, channel=local, checkpoint=checkpoint)
        need(not populated(group), "actual worker exited with no descendants")
        report = trace_summary(trace, expected, roles, mode)
        result = read_result_frame(result_fd) if mode == "worker" else diagnostic
        return result, {"boundary": observed, "execution": report}
    finally:
        for fd in fds:
            os.close(fd)
        if local is not None:
            local.close()
        if remote is not None:
            remote.close()
        kill_group(group, policy["hard_end"])
        if mount_present(trace):
            command([binary("umount"), trace], cleanup_deadline(policy["hard_end"]))
        need(not mount_present(trace), "actual trace unmount")
        trace.rmdir()
        if plan.exists():
            plan.unlink()



def remove_contents(path):
    for p in path.iterdir():
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        else:
            p.unlink()
    need(not list(path.iterdir()), "actual empty scratch")


def verify_host_root(root, expected):
    seen = set()
    for p in root.rglob("*"):
        rel = p.relative_to(root).as_posix()
        if rel == "repo" or rel.startswith("repo/"):
            continue
        st = p.lstat()
        need(not stat.S_ISLNK(st.st_mode), "no materialized tool aliases")
        if stat.S_ISDIR(st.st_mode):
            need(st.st_uid == 0 and not st.st_mode & 0o022, "immutable host directory")
            continue
        name = "/"+rel
        need(name in expected and st.st_uid == 0 and not st.st_mode & 0o022,
             "complete exact host file inventory")
        stable(p, expected[name]["bytes"], expected[name])
        seen.add(name)
    need(seen == set(expected), "actual complete host closure")


def public_provisioning(report, kind, compiler, expected):
    trace = report["execution"]
    counts = trace["exec_counts"]
    if kind == "observer":
        need(compiler in expected and counts.get(compiler, 0) > 0,
             "actual observer compiler execution")
        required = {"compiler": counts[compiler]}
    else:
        def count_role(name):
            return sum(n for p, n in counts.items() if p in expected and Path(p).name == name)
        required = {"compiler": count_role("arm-linux-gnueabi-gcc"), "make": count_role("make")}
        need(all(n > 0 for n in required.values()), "actual fixed musl compiler and make")
    # Do not disclose raw generated filenames or arbitrary process argv.
    return {"boundary": report["boundary"], "execution": {
        **{k: trace[k] for k in ("trace_sha256", "trace_bytes", "trace_files")},
        "required_execs": required}}


def observer_argv(compiler, expected):
    includes = {"/usr/include"}
    for p in expected:
        if p.startswith("/usr/include/") and p.endswith(".h") and len(PurePosixPath(p).parts) >= 5:
            includes.add("/usr/include/"+PurePosixPath(p).parts[3])
        elif p.startswith("/usr/lib/x86_64-linux-gnu/") and p.endswith(".h"):
            includes.add(str(PurePosixPath(p).parent))
    need(len(includes) <= 128 and {"/usr/include/pango-1.0", "/usr/include/cairo",
         "/usr/include/glib-2.0", "/usr/lib/x86_64-linux-gnu/glib-2.0/include"} <= includes,
         "fixed observer direct ABI include closure")
    link_dir = "/usr/lib/x86_64-linux-gnu"
    libraries = ("pangocairo-1.0", "pangoft2-1.0", "pango-1.0", "cairo", "gobject-2.0", "fontconfig")
    need(all(link_dir+"/lib"+name+".so" in expected for name in libraries),
         "exact prospective observer direct linker files")
    return [compiler, "-std=c11", "-fPIC", "-shared", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wl,-z,relro,-z,now,-z,defs", *("-I"+p for p in sorted(includes)),
            "/repo/tools/rom/alpha002_pango_observer.c", "-L"+link_dir,
            *("-l"+name for name in libraries), "-ldl", "-o", "/scratch/observer.so"]


def provision(api, recipe, policy, lock, stage, base, root, scratch, group, static, end):
    expected = dict(lock["render_files"])
    need(not any(p in static.BUILD_ROLES.values() or p.startswith(("/mnt/build-share/reference/",
             "/home/builder/toolchains/")) for p in expected), "preview render closure excludes package roles")
    need(set(recipe["generated"]) <= set(lock["render_files"]) | set(lock["package_files"]),
         "exact prospective generated path set")
    if stage != "preview":
        expected.update(lock["package_files"])
    roles = dict(lock["render_roles"])
    roles["source_executables"] = [p for p, r in lock["source_files"].items() if r["mode"] == 0o755]
    if stage != "preview":
        roles.update(lock["package_roles"])
    for f in static.FONT_PATHS.values():
        need(expected[f]["bytes"] <= MIB, "per-font 1MiB bound")
    # All non-package inputs are explicit reviewed generated/fixed sources.
    generated = signed_packages(api, recipe, expected, root, base, end, stage)
    fixed = {roles["fontconfig"]: FONTCONFIG, roles["magick_policy"]: MAGICK,
             "/etc/passwd": b"root:x:0:0:root:/nonexistent:/bin/sh\nbuilder:x:65534:65534:builder:/home/builder:/bin/sh\n",
             "/etc/group": b"root:x:0:\nbuilder:x:65534:\n",
             "/etc/nsswitch.conf": b"passwd: files\ngroup: files\nhosts: files\n"}
    # Fixed reference/archive bytes are acquired only in package stages.
    if stage != "preview":
        sl = parse(stable(root/"repo/source-lock.json", MIB))
        urls = {"ca": sl["installer_ca_bundle"]["source_url"],
                "zstd_archive": sl["installer_zstd"]["source_url"],
                "musl_archive": sl["test_libc"]["source_url"],
                "reference_launcher": "https://github.com/hbyxabc/readom/releases/download/v0.1.0/Readom.sh",
                "reference_packed": "https://github.com/hbyxabc/readom/releases/download/v0.1.0/readom-system-v0.1.0.img.zst"}
        for role, url in urls.items():
            p = roles[role]
            need(generated.get(p) == "fixed-input", "prospective fixed input materialization")
            rec = expected[p]
            need(rec["mode"] in (0o444, 0o644), "original data input is never executable")
            raw = checked_download(api, url, {k: rec[k] for k in ("bytes", "sha256")}, static.PACKAGE_CAP,
                                   redirect=True)
            put(root/p[1:], raw, rec["mode"])
    for p, raw in fixed.items():
        if p in expected:
            need(generated.get(p) == "fixed-config" and sha(raw) == expected[p]["sha256"] and
                 len(raw) == expected[p]["bytes"], "fixed approved configuration")
            put(root/p[1:], raw, expected[p]["mode"])
    for p in ("scratch", "dev", "proc", "run", "home/builder", "fonts"):
        (root/p).mkdir(parents=True, exist_ok=True)
    os.chown(scratch, 65534, 65534)
    os.chmod(scratch, 0o700)
    pending = {p for p, kind in generated.items() if kind in ("observer", "musl")}
    verify_host_root(root, {p: v for p, v in expected.items() if p not in pending})
    compiler = recipe["observer_compiler"]
    need(compiler in expected and expected[compiler]["mode"] in (0o555, 0o755) and
         generated.get(roles["observer"]) == "observer", "approved observer build role")
    argv = observer_argv(compiler, expected)
    _, observer_report = sandbox(base, root, scratch, group, "observer", argv, expected, roles, policy, end)
    need(observer_report["execution"]["exec_counts"].get(compiler, 0) > 0,
         "actual source observer compiler observation")
    rec = expected[roles["observer"]]
    raw = stable(scratch/"observer.so", rec["bytes"])
    need(len(raw) == rec["bytes"] and sha(raw) == rec["sha256"], "actual source-built observer pin")
    put(root/roles["observer"][1:], raw, rec["mode"])
    remove_contents(scratch)
    reports = {"observer": public_provisioning(observer_report, "observer", compiler, expected)}
    if stage != "preview":
        home = scratch/"home"
        home.mkdir(mode=0o700)
        os.chown(home, 65534, 65534)
        _, musl_report = sandbox(base, root, scratch, group, "musl",
                                 ["/bin/bash", "/repo/tools/build-test-libc.sh"], expected, roles, policy, end)
        prefix = "/home/builder/toolchains/musl-arm/"
        for p, kind in generated.items():
            if kind != "musl":
                continue
            need(p.startswith(prefix), "fixed generated musl prefix")
            rec = expected[p]
            src = (home/p.removeprefix("/home/builder/")).resolve(strict=True)
            need(src.is_relative_to(home.resolve()), "generated musl alias confinement")
            raw = stable(src, rec["bytes"])
            need(len(raw) == rec["bytes"] and sha(raw) == rec["sha256"], "actual source-built musl pin")
            put(root/p[1:], raw, rec["mode"])
        reports["musl"] = public_provisioning(musl_report, "musl", None, expected)
        remove_contents(scratch)
    verify_host_root(root, expected)
    return expected, roles, reports


def marker_lines(log, name):
    result = []
    for line in log.decode("utf-8").splitlines():
        line = re.sub(r"^\d{4}-\d\d-\d\dT[0-9:.]+Z ", "", line)
        if line.startswith(name+" "):
            result.append(line[len(name)+1:])
    return result


def one_marker(log, name):
    rows = marker_lines(log, name)
    need(len(rows) == 1, "one exact platform terminal marker")
    return parse(rows[0].encode())


def preview_files(lines):
    chunks = {}
    need(type(lines) is list and 0 < len(lines) <= 2048, "preview transport count")
    for line in lines:
        need(type(line) is str and len(line) <= 4200, "preview transport line")
        name, file, index, data = line.split(" ")
        need(name == "ALPHA002_PREVIEW_BYTES" and file in ("sleep-en.pgm", "sleep-preview.png",
             "sleep-normalized.svg") and re.fullmatch(r"(?:0|[1-9]\d{0,3})", index), "preview transport scope")
        rows = chunks.setdefault(file, [])
        raw = base64.b64decode(data, validate=True)
        need(int(index) == len(rows) and 0 < len(raw) <= 3072 and
             base64.b64encode(raw).decode() == data and (not rows or len(rows[-1]) == 3072),
             "preview exact chunk order")
        rows.append(raw)
    need(set(chunks) == {"sleep-en.pgm", "sleep-preview.png", "sleep-normalized.svg"}, "preview exact files")
    return {k: b"".join(v) for k, v in chunks.items()}


def semantic_approvals(envelope, prior, static):
    g = envelope["grant"]
    source = g["source_commit"]
    preview = prior["preview"]
    prior_hash = None if preview is None else digest(preview)
    expected_owner = {"kind": "alpha002-owner-approval", "approved": True, "source_commit": source,
                      "preview_sha256": prior_hash, "outputs": None if preview is None else preview["outputs"]}
    expected_hq = {"kind": "alpha002-hq-approval", "approved": True, "source_commit": source,
                   "preview_sha256": prior_hash, "target": None if preview is None else static.TARGET,
                   "before_sha256": None if preview is None else static.SLEEP_BEFORE,
                   "incremental_before": None if preview is None else "ooonana.alpha.000100.00001",
                   "incremental_after": None if preview is None else static.INCREMENTAL}
    need(envelope["owner_approval"] == expected_owner and envelope["hq_approval"] == expected_hq,
         "actual exact owner artwork and HQ edit approval content")
    rights = envelope["rights"]
    keys(rights, ("kind", "approved", "source_commit", "public_evidence", "preview_bytes",
                  "reference_use", "retention", "rights_review_sha256"))
    need(rights["retention"] is False and type(rights["reference_use"]) is bool and hexid(rights["rights_review_sha256"]),
         "actual zero-retention rights review content")


def terminal_record(api, run_id, comment_id, root, expected_lock=None, depth=0):
    need(depth <= 2, "bounded prior acceptance chain")
    envelope, auth, run, jobs = authenticate(api, run_id, comment_id, terminal=True)
    authority, lock, _ = authority_lock(api, envelope)
    need(expected_lock is None or digest(lock) == digest(expected_lock), "same exact prior lock")
    # Independent reviewer must execute the exact adapter from the reviewed
    # source closure, not a locally substituted evidence verifier.
    current = stable(Path(__file__), 512*1024)
    need(sha(current) == lock["source_files"][PLATFORM]["sha256"] and
         git_blob(current) == lock["source_files"][PLATFORM]["blob"], "exact terminal verifier source")
    recipe = parse(api.blob(envelope["provisioning"]), exact=True)
    establish_import_closure(recipe, root, lock, api.end)
    static = load_static(root, lock)
    prior = read_priors(api, envelope, root, lock, depth)
    g = envelope["grant"]
    semantic_approvals(envelope, prior, static)
    static.validate_stage(authority, g, g["scope"], lock, prior, auth["started"])
    artifacts = api.repo("/actions/runs/"+str(run_id)+"/artifacts?per_page=100")
    need(artifacts == ZERO, "actual zero retained artifacts")
    log = api.get("https://api.github.com/repos/"+REPO+"/actions/jobs/"+str(g["scope"]["job_id"])+"/logs",
                  8*MIB, api=True, redirect=True)
    platform = one_marker(log, "ALPHA002_PLATFORM_EVIDENCE")
    worker = one_marker(log, "ALPHA002_STATIC_WORKER_EVIDENCE")
    cleanup = one_marker(log, "ALPHA002_STATIC_CLEANUP")
    need(platform["scope"] == g["scope"] and platform["grant_sha256"] == digest(g) and
         platform["admission"] == auth and platform["bounds"] == envelope["bounds"] and
         auth["started"] <= platform["finished"] <= min(g["expires"], auth["started"]+CAPS[g["scope"]["stage"]]) and
         platform["worker_sha256"] == digest(worker) and platform["cleanup"] == cleanup,
         "authenticated terminal platform binding")
    need(platform["finished"] <= epoch(jobs["jobs"][0]["completed_at"]), "actual terminal chronology")
    lines = log.decode("utf-8").splitlines()
    platform_at = [i for i, l in enumerate(lines) if re.sub(r"^\d{4}-\d\d-\d\dT[0-9:.]+Z ", "", l).startswith("ALPHA002_PLATFORM_EVIDENCE ")]
    cleanup_at = [i for i, l in enumerate(lines) if re.sub(r"^\d{4}-\d\d-\d\dT[0-9:.]+Z ", "", l).startswith("ALPHA002_STATIC_CLEANUP ")]
    need(len(platform_at) == len(cleanup_at) == 1 and platform_at[0] < cleanup_at[0],
         "outer platform evidence before terminal cleanup closure")
    need(all(not re.sub(r"^\d{4}-\d\d-\d\dT[0-9:.]+Z ", "", l).startswith("ALPHA002_PLATFORM_")
             or re.sub(r"^\d{4}-\d\d-\d\dT[0-9:.]+Z ", "", l).startswith("ALPHA002_PLATFORM_EVIDENCE ")
             for l in lines), "no unknown platform terminal records")
    verify_platform_evidence(platform, envelope["bounds"], g["scope"]["stage"], lock)
    need(platform["bootstrap_python"] in recipe["bootstrap_files"], "actual terminal bootstrap executable pin")
    stage = g["scope"]["stage"]
    files = None
    if stage == "preview":
        files = preview_files(["ALPHA002_PREVIEW_BYTES "+s for s in marker_lines(log, "ALPHA002_PREVIEW_BYTES")])
    else:
        evidence = one_marker(log, "ALPHA002_STATIC_PACKAGE_EVIDENCE")
        roles = dict(lock["render_roles"], **lock["package_roles"])
        public_package_evidence(static, static.load_helpers(), evidence,
                                platform["worker_observation"]["package_execution"], recipe, roles, stage)
        need(platform["original_reference_sha256"] == digest(evidence["reference_bindings"]) and
             platform["original_identity"] == evidence["reference_bindings"]["release_identity"],
             "independently observed original six-field release identity")
    accepted = {"schema": 1, "kind": "alpha002-static-terminal-acceptance", "scope": g["scope"],
                "source_commit": lock["source_commit"], "lock_sha256": digest(lock),
                "plan_sha256": lock["plan_sha256"], "grant_sha256": digest(g), "run_sha256": digest(run),
                "jobs_sha256": digest(jobs), "log_sha256": sha(log), "artifacts_sha256": digest(artifacts),
                "cleanup_sha256": digest(cleanup), "worker_sha256": digest(worker), "status": "completed",
                "conclusion": "success", "retained_artifacts": 0, "outputs": worker["outputs"],
                "package": worker["package"]}
    return static.terminal_evidence(static.load_helpers(), accepted, lock, run, jobs, artifacts, log, files)


def read_priors(api, envelope, root, lock, depth=0):
    out = {"preview": None, "control": None}
    for stage in ("preview", "control"):
        ident = envelope["prior_comments"][stage]
        if ident is None:
            continue
        comment, doc = api.comment(ident)
        need(epoch(comment["updated_at"]) <= envelope["grant"]["issued"], "prior acceptance before prospective grant")
        keys(doc, ("kind", "grant_comment_id", "acceptance"))
        accepted = doc["acceptance"]
        need(doc["kind"] == "alpha002-static-reviewed-terminal" and
             accepted["scope"]["stage"] == stage and
             digest(accepted) == envelope["grant"]["prior_"+stage+"_sha256"],
             "prospective prior owner terminal acceptance")
        actual = terminal_record(api, accepted["scope"]["run_id"], doc["grant_comment_id"], root, lock, depth+1)
        job = api.repo("/actions/jobs/"+str(accepted["scope"]["job_id"]))
        need(job["id"] == accepted["scope"]["job_id"] and job["status"] == "completed" and
             job["conclusion"] == "success" and epoch(comment["created_at"]) >= epoch(job["completed_at"]) and
             actual == accepted, "independently retrieved exact prior terminal evidence")
        out[stage] = actual
    return out


def verify_platform_evidence(value, bounds, stage, lock=None):
    keys(value, ("schema", "kind", "scope", "grant_sha256", "admission", "bounds", "finished",
                 "worker_sha256", "worker_observation", "provisioning_observation", "original_reference_sha256",
                 "original_identity", "cleanup", "outer", "source_sha256", "host_sha256",
                 "provisioning_sha256", "isolation_sha256", "bootstrap_python"))
    need(type(value["schema"]) is int and value["schema"] == 1 and value["kind"] == "alpha002-static-platform-evidence" and
         value["bounds"] == bounds and hexid(value["grant_sha256"]) and hexid(value["worker_sha256"]) and
         all(hexid(value[k]) for k in ("source_sha256", "host_sha256", "provisioning_sha256", "isolation_sha256")) and
         path_ok(value["bootstrap_python"], True),
         "actual platform evidence identity")
    outer = value["outer"]
    keys(outer, ("memory_peak", "cpu_usec", "pids_limit", "network_bytes", "pool_removed",
                 "scratch_removed", "children_reaped", "mounts_removed", "network_removed",
                 "pool_capacity", "pool_inodes", "scratch_capacity", "scratch_inodes"))
    need(number(outer["memory_peak"], 1, bounds["memory_bytes"]) and
         number(outer["cpu_usec"], 0, bounds["seconds"]*bounds["cpu_millis"]*1000) and
         outer["pids_limit"] == bounds["pids"] and number(outer["network_bytes"], 0, bounds["network_bytes"]) and
         number(outer["pool_capacity"], 1, POOL_BYTES[stage]) and number(outer["pool_inodes"], 1, POOL_ENTRIES) and
         number(outer["scratch_capacity"], 1, bounds["scratch_bytes"]-MIB) and
         number(outer["scratch_inodes"], 1, bounds["entries"]-16) and
         all(outer[k] is True for k in ("pool_removed", "scratch_removed", "children_reaped",
                                        "mounts_removed", "network_removed")), "actual outer resource/cleanup evidence")
    obs = value["worker_observation"]
    need(obs["boundary"] == {"uid": 65534, "gid": 65534, "caps": 0, "no_new_privs": True, "seccomp": 2,
                             "private_namespaces": True, "readonly_root": True, "network_closed": True},
         "actual worker boundary evidence")
    keys(obs, ("boundary", "execution") if stage == "preview" else ("boundary", "execution", "package_execution"))
    trace = obs["execution"]
    keys(trace, ("trace_sha256", "trace_bytes", "trace_files", "exec_counts", "zero_exit_counts",
                 "failed_execs", "renderer_face_processes"))
    need(hexid(trace["trace_sha256"]) and number(trace["trace_bytes"], 1, TRACE_CAP) and
         number(trace["trace_files"], 1, 2048) and trace["renderer_face_processes"] == 2 and
         type(trace["exec_counts"]) is dict and bool(trace["exec_counts"]) and
         all(number(n, 1, 100000) for n in trace["exec_counts"].values()) and
         type(trace["zero_exit_counts"]) is dict and
         all(p in trace["exec_counts"] and number(n, 1, trace["exec_counts"][p])
             for p, n in trace["zero_exit_counts"].items()) and number(trace["failed_execs"], 0, 100000),
         "actual independent execution observation")
    need(set(value["provisioning_observation"]) == ({"observer"} if stage == "preview" else {"observer", "musl"}),
         "actual fixed provisioning observation")
    for kind, obs_build in value["provisioning_observation"].items():
        keys(obs_build, ("boundary", "execution"))
        keys(obs_build["execution"], ("trace_sha256", "trace_bytes", "trace_files", "required_execs"))
        required = obs_build["execution"]["required_execs"]
        keys(required, ("compiler",) if kind == "observer" else ("compiler", "make"))
        need(all(number(n, 1, 100000) for n in required.values()) and obs_build["boundary"] == obs["boundary"] and
             hexid(obs_build["execution"]["trace_sha256"]) and
             number(obs_build["execution"]["trace_bytes"], 1, TRACE_CAP) and
             number(obs_build["execution"]["trace_files"], 1, 2048),
             "actual independently observed provisioning boundary")
    need((value["original_identity"] is None and value["original_reference_sha256"] is None) if stage == "preview"
         else (type(value["original_identity"]) is dict and hexid(value["original_reference_sha256"])),
         "stage-scoped original reference observation")
    if lock is not None:
        expected = dict(lock["render_files"])
        roles = dict(lock["render_roles"])
        if stage != "preview":
            expected.update(lock["package_files"])
            roles.update(lock["package_roles"])
        need(value["source_sha256"] == digest(lock["source_files"]) and value["host_sha256"] == digest(expected) and
             value["provisioning_sha256"] == lock["provisioning_sha256"] and
             value["isolation_sha256"] == lock["isolation_sha256"], "actual terminal closure binding")
        counts = trace["exec_counts"]
        source_exec = {"/repo/"+p for p, r in lock["source_files"].items() if r["mode"] == 0o755}
        executable = {p for p, r in expected.items() if r["mode"] in (0o555, 0o755)}
        need(set(counts) <= executable | source_exec | {value["bootstrap_python"]},
             "actual terminal approved executable closure")
        need(counts.get(roles["rsvg-convert"]) == 2 and counts.get(roles["convert"]) == 2 and
             counts.get(roles["fc-match"]) == 4 and trace["zero_exit_counts"].get(roles["git"], 0) > 0 and
             trace["zero_exit_counts"].get(roles["python"], 0) >= 1 and
             all(trace["zero_exit_counts"].get(roles[k]) == n for k, n in
                 (("rsvg-convert", 2), ("convert", 2), ("fc-match", 4))) and
             (stage == "preview" or (counts.get(roles["qemu"], 0) == 15 and counts.get(roles["compiler"], 0) > 0 and
              any(re.search(r"/(?:[^/]*-)?(?:ld|ld\.bfd)$", p) and n > 0
                  for p, n in trace["zero_exit_counts"].items()))),
             "actual terminal observed required executions")
    return value


QEMU_EXITS = [0, 0, 0, 0, 3, 1, 2, 3, 3, 3, 3, 4, 1, 0, 0]


def snapshot_package_inputs(root, scratch, packet, static, mods, stage, reference_data, reference, lock):
    """A single fixed checkpoint; no caller-supplied command or destination.

    Supervisor-owned copies are readonly inside the already mounted worker
    root, and are charged to the existing finite materialization pool.
    """
    request = parse(packet, 1024, exact=True)
    keys(request, ("kind", "scratch"))
    name = request["scratch"]
    need(request["kind"] == "check-qemu-inputs" and type(name) is str and
         re.fullmatch(r"/scratch/alpha002-static-[A-Za-z0-9_-]{8}", name),
         "fixed package checkpoint path")
    live = scratch/Path(name).name
    dest = root/CHECKED[1:]
    need(not os.path.lexists(dest), "exclusive single QEMU checkpoint")
    manifest_bytes = stable(live/"payload/manifest.json", MIB)
    manifest = parse(manifest_bytes, MIB)
    keys(manifest, ("schema", "version", "built_utc", "built", "data_format", "boot_image_sha256", "files"))
    keys(manifest["files"], ("system", "data"))
    for role, f in manifest["files"].items():
        keys(f, ("name", "bytes", "sha256", "unpacked_bytes", "unpacked_sha256", "format"))
        need(f["name"] == "readom-"+role+"-"+manifest["version"]+".img.zst" and
             re.fullmatch(r"readom-(?:system|data)-phase4-[a-z0-9-]{1,32}\.img\.zst", f["name"]) and
             number(f["bytes"], 1, 220*MIB) and hexid(f["sha256"]), "fixed manifest payload extent")
    raw = live/("original.raw" if stage == "control" else "alpha002.raw")
    raw_sha = manifest["files"]["system"]["unpacked_sha256"]
    incremental = "eng.builde.20261104.042050" if stage == "control" else static.INCREMENTAL
    identity, receipt, fields = static.verify_compiled(mods, live, manifest, reference_data, reference,
                                                        raw, raw_sha, incremental)
    unpacker = stable(live/"unpack/pw3-unpack", 16*MIB)
    unpack_id = {"bytes": len(unpacker), "sha256": sha(unpacker)}
    unpack_receipt = parse(stable(live/"unpack/build-result.json", MIB))
    need({k: unpack_receipt[k] for k in unpack_id} == unpack_id and
         unpack_receipt["binary"] == "pw3-unpack" and unpack_receipt["zstd_archive_sha256"] ==
         static.FIXED_INPUTS["zstd_archive"][1], "actual independent unpacker receipt")
    mods["alpha002_observation"].unpack_sources(unpack_receipt["sources_sha256"],
        {p: lock["source_files"][p]["sha256"] for p in mods["alpha002_observation"].UNPACK_SOURCES})
    dest.mkdir(mode=0o755)
    # qemu-user checks guest ELF execute permission even though it reads the
    # ARM binary as data. The copy is root-owned and worker-readonly.
    put(dest/"unpack/pw3-unpack", unpacker, 0o555)
    put(dest/"payload/manifest.json", manifest_bytes, 0o444)
    payloads = {}
    for role, f in manifest["files"].items():
        data = stable(live/"payload"/f["name"], f["bytes"])
        need(len(data) == f["bytes"] and sha(data) == f["sha256"], "actual independent QEMU payload bytes")
        put(dest/"payload"/f["name"], data, 0o444)
        payloads[f["name"]] = {"bytes": len(data), "sha256": sha(data)}
    return {"scratch": name, "manifest": manifest, "manifest_sha256": sha(manifest_bytes),
            "unpacker": unpack_id, "unpack_receipt": unpack_receipt, "payloads": payloads,
            "launcher_receipt": receipt, "compiled_release_identity": identity, "compiled_release_fields": fields}


def checkpoint_recheck(root, checked):
    dest = root/CHECKED[1:]
    need(sha(stable(dest/"payload/manifest.json", MIB)) == checked["manifest_sha256"] and
         sha(stable(dest/"unpack/pw3-unpack", checked["unpacker"]["bytes"])) == checked["unpacker"]["sha256"],
         "actual immutable QEMU postcheck")
    for name, record in checked["payloads"].items():
        raw = stable(dest/"payload"/name, record["bytes"])
        need(len(raw) == record["bytes"] and sha(raw) == record["sha256"], "actual immutable QEMU payload postcheck")


def qemu_projection(rows, manifest, scratch, qemu):
    """Exactly the existing 13 unit and two payload invocations.

    Test driver is the unchanged pinned script, and release inputs are
    supervisor-owned readonly bytes, not a pathname-only assertion.
    Unit identities/relationships derive from the fixed deterministic source.
    """
    need(len(rows) == 15 and [r["exit"] for r in rows] == QEMU_EXITS,
         "actual 15 mandatory QEMU case exits")
    binary = CHECKED+"/unpack/pw3-unpack"
    actual = [row["argv"] for row in rows]
    need(all(len(a) == 8 and a[:2] == [qemu, binary] and
             re.fullmatch(r"(?:0|[1-9][0-9]{0,9})", a[3]) and
             re.fullmatch(r"(?:0|[1-9][0-9]{0,9})", a[6]) and
             hexid(a[4]) and hexid(a[7]) for a in actual),
         "exact actual QEMU executable and argument framing")
    unit_dir = actual[0][2].removesuffix("/a.zst")
    need(re.fullmatch(re.escape(scratch)+r"/tmp/pw3-unpack-test-[A-Za-z0-9_-]{8}", unit_dir),
         "fixed unit test scratch directory")
    import random
    rnd = random.Random(7)
    image = rnd.randbytes(3 << 20)+bytes(20 << 20)+rnd.randbytes(1 << 20)+b"end"
    image_id = sha(image)
    size = len(image)
    whole = bytes(20 << 20)
    far = rnd.randbytes(1 << 20)
    wide = far+bytes(12 << 20)+far
    good = actual[0][3:5]
    need(0 < int(good[0]) <= 32*MIB and actual[1] == actual[0], "actual repeated QEMU input")
    expected_output = [(size, image_id)]*3+[(len(whole), sha(whole)), (len(wide), sha(wide)),
        (size, image_id), (size, image_id), (size, sha(b"x")), (size+1, image_id),
        (size-1, image_id), (size, image_id), (size, image_id), (1, "0"*64)]
    for i, (a, (length, pin)) in enumerate(zip(actual[:13], expected_output)):
        need(a[2] == unit_dir+("/none" if i == 12 else "/a.zst") and
             a[5] == ("/dev/full" if i == 11 else unit_dir+"/out.img") and
             a[6:] == [str(length), pin] and 0 < int(a[3]) <= 32*MIB,
             "actual fixed QEMU unit case arguments")
        if i in (5, 6, 7, 8, 9, 11):
            need(a[3:5] == good, "actual same original unit stream identity")
        if i == 10:
            need(int(a[3]) == int(good[0])//3, "actual truncated frame input extent")
        if i == 12:
            need(a[3:5] == ["1", "0"*64], "actual missing QEMU input")
    release = []
    for row, role in zip(actual[-2:], ("system", "data")):
        f = manifest["files"][role]
        expected = [qemu, binary, CHECKED+"/payload/"+f["name"], str(f["bytes"]), f["sha256"],
                    scratch+"/qemu-unpack/payload-"+role+".img", str(f["unpacked_bytes"]), f["unpacked_sha256"]]
        need(row == expected, "actual exact QEMU release payload arguments")
        release.append(expected[:5]+["/scratch/stage/qemu-unpack/payload-"+role+".img"]+expected[6:])
    # Raw unit args and timestamps remain private; exact validated unit
    # cases are represented by fixed labels/exits plus the root trace digest.
    return release


def package_execution(static, mods, rows, roles, checked, stage, evidence):
    need(type(rows) is list and len(rows) == 23, "complete fixed package execution observation")
    scratch = checked["scratch"]
    expected = static.build_diagnostic_argv(scratch, "/repo", roles["python"], stage, checked["manifest"]["version"])
    scripts = [r for r in rows if r["path"] == roles["python"]]
    need([r["argv"] for r in scripts] == expected and all(r["exit"] == 0 for r in scripts),
         "actual exact mandatory build/test script arguments and exits")
    links = [r for r in rows if r["path"] == roles["compiler"]]
    need([r["argv"][-1] for r in links] == [scratch+"/unpack/pw3-unpack", scratch+"/launcher/helper",
          scratch+"/repeat/helper"] and all(r["exit"] == 0 and "-static" in r["argv"] and
          r["argv"][-2] == "-o" and r["argv"][0] == roles["compiler"] for r in links),
         "actual compiler link output bindings")
    qrows = [r for r in rows if r["path"] == roles["qemu"]]
    need(len(qrows) == 15 and links[0]["at"] < scripts[-1]["at"] and links[-1]["at"] < scripts[-1]["at"] <
         qrows[0]["at"], "actual build-before-QEMU ordering")
    release = qemu_projection(qrows, checked["manifest"], scratch, roles["qemu"])
    for key in ("manifest", "unpacker", "unpack_receipt", "launcher_receipt", "compiled_release_identity",
                "compiled_release_fields"):
        need(checked[key] == evidence[key], "actual independent compiled/checkpoint identity")
    need(checked["payloads"] == evidence["qemu_payloads"] == evidence["qemu_post_payloads"] and
         checked["unpacker"] == evidence["qemu_post_unpacker"] and
         sha(base64.b64decode(evidence["manifest_base64"], validate=True)) == checked["manifest_sha256"],
         "actual independent readonly QEMU evidence binding")
    return {"build_argv": static.build_diagnostic_argv("/scratch/stage", "/repo", roles["python"], stage,
                checked["manifest"]["version"]), "qemu_exits": QEMU_EXITS, "release_argv": release,
            "manifest_sha256": checked["manifest_sha256"], "unpacker": checked["unpacker"],
            "payloads": checked["payloads"], "launcher_sha256": checked["launcher_receipt"]["launcher_sha256"],
            "helper_sha256": checked["launcher_receipt"]["helper_sha256"],
            "qemu_sha256": evidence["qemu"]["log_sha256"]}


def public_package_evidence(static, mods, evidence, observation, recipe, roles, stage):
    """Permit only exact fixed public semantics, not arbitrary worker text."""
    manifest = evidence["manifest"]
    expected = static.build_diagnostic_argv("/scratch/stage", "/repo", roles["python"], stage, manifest["version"])
    commands = evidence["commands"]["records"]
    need([r["argv"] for r in commands] == expected and observation["build_argv"] == expected,
         "approved public diagnostic argv projection")
    raw = base64.b64decode(evidence["qemu_log_base64"], validate=True)
    need(static.public_qemu_log(mods["alpha002_delivery"], raw, manifest) == raw and
         observation["qemu_sha256"] == sha(raw), "exact public QEMU transcript projection")
    need(recipe["public_modules"] == evidence["kernel_modules"] and type(recipe["public_modules"]) is dict and
         0 < len(recipe["public_modules"]) <= 128 and
         all(re.fullmatch(r"[A-Za-z0-9_+-]{1,100}\.ko", n) and hexid(h)
             for n, h in recipe["public_modules"].items()), "prospectively reviewed public module identities")
    # Raw manifest bytes must have the exact formatting of the unchanged
    # emit_manifest helper. This prevents arbitrary whitespace/ordering text.
    ordered = {k: manifest[k] for k in ("schema", "version", "built_utc", "built", "data_format", "boot_image_sha256")}
    ordered["files"] = {role: {k: manifest["files"][role][k] for k in
        ("name", "bytes", "sha256", "unpacked_bytes", "unpacked_sha256", "format")} for role in ("system", "data")}
    need(base64.b64decode(evidence["manifest_base64"], validate=True) ==
         (json.dumps(ordered, indent=2)+"\n").encode(), "exact public manifest formatting")
    # Remaining free text is the independently extracted, prospectively
    # rights-approved original reference. Config has the exact original
    # digest binding in the shared validator, not arbitrary text fields.
    need(observation["launcher_sha256"] == evidence["launcher_receipt"]["launcher_sha256"] and
         observation["helper_sha256"] == evidence["launcher_receipt"]["helper_sha256"] and
         observation["unpacker"] == evidence["unpacker"] and observation["payloads"] == evidence["qemu_payloads"] and
         observation["manifest_sha256"] == sha(base64.b64decode(evidence["manifest_base64"], validate=True)),
         "actual public evidence checkpoint identity")
    verify_package_observation(observation, static, roles, evidence, stage)
    return evidence


def verify_package_observation(value, static, roles, evidence, stage):
    keys(value, ("build_argv", "qemu_exits", "release_argv", "manifest_sha256", "unpacker", "payloads",
                 "launcher_sha256", "helper_sha256", "qemu_sha256"))
    manifest = evidence["manifest"]
    need(value["build_argv"] == static.build_diagnostic_argv("/scratch/stage", "/repo", roles["python"], stage,
         manifest["version"]) and value["qemu_exits"] == QEMU_EXITS, "terminal actual mandatory build and QEMU exits")
    release = []
    for role in ("system", "data"):
        f = manifest["files"][role]
        release.append([roles["qemu"], CHECKED+"/unpack/pw3-unpack", CHECKED+"/payload/"+f["name"],
                        str(f["bytes"]), f["sha256"], "/scratch/stage/qemu-unpack/payload-"+role+".img",
                        str(f["unpacked_bytes"]), f["unpacked_sha256"]])
    need(value["release_argv"] == release, "terminal exact observed QEMU payload arguments")


def stage_work(base, envelope, admitted, token, end, group):
    global BOOTSTRAP_PINS
    stage = envelope["grant"]["scope"]["stage"]
    api = HTTPS(token, end-CLEAN[stage], confined=True)
    g = envelope["grant"]
    fresh, auth, _, _ = authenticate(api, g["scope"]["run_id"], envelope["comment_id"])
    need(fresh == envelope and auth == admitted and api.repo("/actions/runs/"+str(g["scope"]["run_id"])+
         "/artifacts?per_page=100") == ZERO, "stable actual admission and zero artifacts before acquisition")
    recipe = parse(api.blob(envelope["provisioning"]), exact=True)
    isolation = parse(api.blob(envelope["isolation"]), exact=True)
    keys(isolation, ("schema", "kind", "bounds", "pool_bytes", "pool_entries", "seccomp", "resolvers"))
    need(isolation["schema"] == 1 and isolation["kind"] == "alpha002-static-linux-isolation" and
         isolation["bounds"] == BOUNDS and isolation["pool_bytes"] == POOL_BYTES and
         isolation["pool_entries"] == POOL_ENTRIES and isolation["seccomp"] in recipe["bootstrap_files"] and
         re.fullmatch(r"/usr/lib/x86_64-linux-gnu/libseccomp\.so(?:\.[0-9]+)+", isolation["seccomp"]) and
         isolation["resolvers"] == resolver_ips(), "exact prospective isolation policy")
    native = verify_bootstrap(recipe, end-CLEAN[stage])
    BOOTSTRAP_PINS = recipe["bootstrap_files"]
    authority, lock, authority_raw = authority_lock(api, envelope)
    root, scratch = base/"pool/root", base/"scratch"
    root.mkdir(mode=0o755)
    tmp = base/"pool/tmp"
    tmp.mkdir(mode=0o700)
    ENV["TMPDIR"] = str(tmp)
    os.environ["TMPDIR"] = str(tmp)
    tempfile.tempdir = str(tmp)
    git_materialize(root/"repo", api, envelope, lock, authority_raw, end-CLEAN[stage])
    embedded = stable(Path(__file__), 512*MIB)
    need(sha(embedded) == lock["source_files"][PLATFORM]["sha256"] and
         git_blob(embedded) == lock["source_files"][PLATFORM]["blob"], "executing bootstrap equals approved source")
    # Trusted source is immutable before the first project import.
    checked(LIBC.unshare(NS_FLAGS[0]), "supervisor mount namespace")
    mount(None, "/", flags=REC|PRIVATE)
    mount(root/"repo", root/"repo", flags=BIND)
    mount(None, root/"repo", flags=BIND|REMOUNT|RDONLY|NOSUID|NODEV)
    establish_import_closure(recipe, root/"repo", lock, end-CLEAN[stage], native)
    static = load_static(root/"repo", lock)
    mods = static.load_helpers()
    actual_plan = parse(stable(root/"repo"/static.PLAN, 16384))
    need(digest(actual_plan) == lock["plan_sha256"] and actual_plan == mods["alpha002_compose"].expected_plan(),
         "actual frozen composition plan before package acquisition")
    prior = read_priors(api, envelope, root/"repo", lock)
    if prior["preview"] is not None:
        ancestry = api.repo("/compare/"+prior["preview"]["scope"]["checkout"]+"..."+g["scope"]["checkout"], 4*MIB)
        need(ancestry["merge_base_commit"]["sha"] == prior["preview"]["scope"]["checkout"] and
             ancestry["status"] == "ahead", "actual accepted preview ancestor")
    semantic_approvals(envelope, prior, static)
    approved = static.validate_stage(authority, g, g["scope"], lock, prior, int(time.time()))
    # Signed package acquisition and exact generated tool materialization.
    policy = {"seccomp": isolation["seccomp"], "adapter": str(Path(__file__)),
              "bounds": BOUNDS[stage], "hard_end": int(end)}
    expected, roles, build = provision(api, recipe, policy, lock, stage, base/"pool", root, scratch,
                                       group, static, end-CLEAN[stage])
    reference = None
    data = None
    if stage != "preview":
        data, reference = mods["reference"].b.extract(root/roles["reference_launcher"][1:])
        need({"bytes": len(data["original-release-struct.bin"]), "sha256": sha(data["original-release-struct.bin"])} ==
             ORIGINAL_STRUCT and {"bytes": len(data["data-template.img.zst"]), "sha256": sha(data["data-template.img.zst"])} ==
             ORIGINAL_TEMPLATE, "actual independent original release object/template")
    else:
        need(not (root/"mnt/build-share/reference").exists(), "preview reference inputs absent")
    fresh, auth2, _, _ = authenticate(api, g["scope"]["run_id"], envelope["comment_id"])
    need(fresh == envelope and auth2 == admitted and api.repo("/actions/runs/"+str(g["scope"]["run_id"])+
         "/artifacts?per_page=100") == ZERO, "stable actual grant and zero artifacts before worker")
    session = {"authority": authority, "grant": g, "observed": g["scope"], "lock": lock, "prior": prior,
               "job_end_mono": int(end)}
    session_path = root/"run/alpha002-static/session.json"
    put(session_path, canonical(session)+b"\n", 0o444)
    checked = {}
    def checkpoint(packet):
        need(stage != "preview" and not checked, "single package-only QEMU checkpoint")
        checked.update(snapshot_package_inputs(root, scratch, packet, static, mods, stage, data, reference, lock))
    raw, observation = sandbox(base/"pool", root, scratch, group, "worker",
                               [roles["python"], "-I", "-B", "/repo/"+DRIVER], expected, roles,
                               policy, min(end-CLEAN[stage], time.monotonic()+CORE[stage]), checkpoint=checkpoint)
    need(bool(checked) == (stage != "preview"), "actual mandatory QEMU checkpoint")
    if checked:
        checkpoint_recheck(root, checked)
        shutil.rmtree(root/CHECKED[1:])
    result = parse(raw, exact=True)
    need(not list(scratch.iterdir()) and not populated(group), "actual worker scratch/descendant absence")
    session_path.unlink()
    session_path.parent.rmdir()
    verify_host_root(root, expected)
    verify_source(root/"repo", lock)
    outputs, faces, package = result["outputs"], result["faces"], result["package"]
    static.output_shape(outputs)
    static.verify_face_reports(mods["alpha002_observation"], faces)
    if approved is not None:
        need(outputs == approved, "approved rerender identity")
    records = []
    files = None
    if stage == "preview":
        keys(result, ("outputs", "faces", "package", "preview_bytes"))
        need(package is None, "preview zero packaging")
        files = preview_files(result["preview_bytes"])
        art = mods["alpha002_artwork"]
        need(static.output_ids(art, stable(root/"repo"/static.SVG, 1191), files["sleep-en.pgm"],
             files["sleep-preview.png"], files["sleep-normalized.svg"]) == outputs, "actual preview output bytes")
        records.extend(result["preview_bytes"])
        evidence_hash = None
    else:
        keys(result, ("outputs", "faces", "package", "evidence", "archive"))
        evidence, archive = result["evidence"], result["archive"]
        need(evidence["reference_bindings"] == reference, "independent original reference extraction")
        static.verify_package_evidence(mods, evidence, package, stage, g["scope"]["checkout"],
                                      lock["plan_sha256"], outputs, {p: lock["source_files"][p]["sha256"]
                                      for p in mods["alpha002_observation"].UNPACK_SOURCES})
        static.verify_archive_evidence(evidence, archive, package)
        observation["package_execution"] = package_execution(static, mods,
            observation["execution"].pop("private_package_rows"), roles, checked, stage, evidence)
        public_package_evidence(static, mods, evidence, observation["package_execution"], recipe, roles, stage)
        evidence_hash = digest({"evidence": evidence, "archive": archive})
    worker = {"schema": 1, "kind": "alpha002-static-worker-evidence", "scope": g["scope"],
              "outputs": outputs, "package": package, "evidence_sha256": evidence_hash,
              "faces_sha256": digest(faces)}
    def marker(name, value):
        records.append(name+" "+canonical(value).decode())
    marker("ALPHA002_STATIC_WORKER_EVIDENCE", worker)
    marker("ALPHA002_STATIC_RENDER_FACES", faces)
    if files is not None:
        marker("ALPHA002_PREVIEW_CLEANUP", {"files": {p: {"bytes": len(v), "sha256": sha(v)} for p, v in files.items()},
               "scratch_removed": True, "retained_artifacts": 0, "production_authorized": False})
    else:
        marker("ALPHA002_STATIC_PACKAGE_EVIDENCE", evidence)
        marker("ALPHA002_STATIC_ARCHIVE_EVIDENCE", archive)
    fresh, last, _, _ = authenticate(api, g["scope"]["run_id"], envelope["comment_id"])
    need(fresh == envelope and last == admitted and api.repo("/actions/runs/"+str(g["scope"]["run_id"])+
         "/artifacts?per_page=100") == ZERO and int(time.time()) < g["expires"],
         "actual grant and zero artifacts before disclosure")
    verify_bootstrap(recipe, end, root/"repo", lock["source_files"])
    command([binary("umount"), root/"repo"], end)
    need(not mount_present(root/"repo"), "actual source unmount")
    need(not list(tmp.iterdir()), "actual controlled temporary spool absence")
    tmp.rmdir()
    # No public output here. Outer watchdog verifies entire VM-local cleanup.
    return {"records": records, "scope": g["scope"], "grant_sha256": digest(g), "admission": admitted,
            "bounds": BOUNDS[stage], "worker_sha256": digest(worker), "worker_observation": observation,
            "provisioning_observation": build, "original_reference_sha256": None if reference is None else digest(reference),
            "original_identity": None if reference is None else reference["release_identity"],
            "source_sha256": digest(lock["source_files"]), "host_sha256": digest(expected),
            "provisioning_sha256": lock["provisioning_sha256"], "isolation_sha256": lock["isolation_sha256"],
            "bootstrap_python": binary("python3")}


def resolver_ips():
    paths = (Path("/run/systemd/resolve/resolv.conf"), Path("/etc/resolv.conf"))
    for path in paths:
        if not path.exists():
            continue
        out = []
        for line in path.read_text().splitlines():
            if line.startswith("nameserver "):
                ip = ipaddress.ip_address(line.split()[1])
                if ip.version == 4 and not ip.is_loopback and not ip.is_link_local:
                    out.append(str(ip))
        if 0 < len(out) <= 2:
            return out
    raise ValueError("HOLD: independently reviewed routable resolver unavailable")


def synthetic_collision(routes, addresses, resolvers):
    net = ipaddress.IPv4Network(SYNTHETIC_NET)
    for r in routes:
        dest = r.get("dst", "default")
        if dest != "default":
            need(not net.overlaps(ipaddress.IPv4Network(dest, strict=False)), "synthetic route collision")
    for row in addresses:
        for a in row.get("addr_info", []):
            if a.get("family") == "inet":
                need(not net.overlaps(ipaddress.IPv4Network(a["local"]+"/"+str(a["prefixlen"]), strict=False)),
                     "synthetic address collision")
    need(all(ipaddress.IPv4Address(x) not in net for x in resolvers), "synthetic resolver collision")


class Network:
    """A private acquisition network with a shared kernel input/output quota."""
    def __init__(self, tag, bounds, end):
        self.name, self.host, self.peer = "a2s-"+tag, "a2h"+tag, "a2p"+tag
        self.table = "a2s_"+tag
        self.end, self.bounds = end, bounds
        self.resolvers = resolver_ips()
        self.conf = Path("/etc/netns")/self.name
        self.netns_parent = Path("/run/netns")
        self.netns_parent_existed = self.netns_parent.exists()
        self.netns_parent_mounts = mount_count(self.netns_parent)
        self.config_parent_existed = self.conf.parent.exists()
        self.forward = read_small("/proc/sys/net/ipv4/ip_forward").strip()
        self.created = self.link = self.nat = self.guard = self.config = self.changed_forward = False
        self.firewall_owned = False

    def host_call(self, argv, data=None):
        return command(argv, self.end, data=data)

    def inside(self, argv):
        return [binary("ip"), "netns", "exec", self.name, *argv]

    def setup(self):
        ip, nft = binary("ip"), binary("nft")
        synthetic_collision(parse(self.host_call([ip, "-4", "-j", "route", "show", "table", "all"])),
                            parse(self.host_call([ip, "-4", "-j", "address", "show"])), self.resolvers)
        need(not Path("/run/netns", self.name).exists() and not self.conf.exists() and
             not Path("/sys/class/net", self.host).exists() and not Path("/sys/class/net", self.peer).exists(),
             "exclusive acquisition network names")
        tables = parse(self.host_call([nft, "-j", "list", "tables"]))["nftables"]
        need(not any("table" in row and row["table"]["name"] == self.table for row in tables),
             "exclusive acquisition firewall table identities")
        try:
            self.host_call([ip, "netns", "add", self.name])
        finally:
            self.created = Path("/run/netns", self.name).exists()
        need(self.created, "actual acquisition namespace")
        self.conf.mkdir(parents=True, mode=0o700, exist_ok=False)
        self.config = True
        put(self.conf/"resolv.conf", "".join("nameserver "+s+"\n" for s in self.resolvers).encode(), 0o644)
        try:
            self.host_call([ip, "link", "add", self.host, "type", "veth", "peer", "name", self.peer])
        finally:
            self.link = Path("/sys/class/net", self.host).exists()
        need(self.link, "actual exclusive acquisition veth")
        self.host_call([ip, "link", "set", self.peer, "netns", self.name])
        self.host_call([ip, "addr", "add", SYNTHETIC_HOST+"/30", "dev", self.host])
        self.host_call([ip, "-n", self.name, "addr", "add", SYNTHETIC_PEER+"/30", "dev", self.peer])
        dns = ", ".join(self.resolvers)
        script = f"""table inet a2budget {{
 quota budget {{ over {self.bounds['network_bytes']} bytes; }}
 set allowed_v4 {{ type ipv4_addr; }}
 chain out {{ type filter hook output priority filter; policy drop;
  quota name budget drop
  oifname "lo" accept
  ip daddr {{ {dns} }} udp dport 53 accept
  ip daddr {{ {dns} }} tcp dport 53 accept
  ip daddr @allowed_v4 tcp dport 443 accept
 }}
 chain in {{ type filter hook input priority filter; policy drop;
  quota name budget drop
  iifname "lo" accept
  ct state established,related accept
 }}
}}
"""
        self.host_call(self.inside([binary("sysctl"), "-w", "net.ipv6.conf.all.disable_ipv6=1"]))
        self.host_call(self.inside([nft, "-f", "-"]), script.encode())
        need(self.used() == 0, "actual fresh kernel network quota")
        nat = f"""table ip {self.table} {{
 chain post {{ type nat hook postrouting priority srcnat; policy accept;
  ip saddr {SYNTHETIC_PEER} oifname != "{self.host}" masquerade
 }}
}}
table inet {self.table} {{
 chain input {{ type filter hook input priority -10; policy accept;
  iifname "{self.host}" drop
  ip saddr {SYNTHETIC_NET} drop
  ip daddr {SYNTHETIC_NET} drop
 }}
 chain forward {{ type filter hook forward priority -10; policy accept;
  iifname "{self.host}" ip saddr != {SYNTHETIC_PEER} drop
  iifname != "{self.host}" ip saddr {SYNTHETIC_NET} drop
  iifname "{self.host}" ip daddr {SYNTHETIC_NET} drop
  oifname != "{self.host}" ip daddr {SYNTHETIC_NET} drop
  iifname "{self.host}" ip daddr 169.254.0.0/16 drop
  oifname "{self.host}" ct state != established,related drop
 }}
 chain egress {{ type filter hook postrouting priority 110; policy accept;
  oifname != "{self.host}" ip saddr {SYNTHETIC_NET} drop
  oifname != "{self.host}" ip daddr {SYNTHETIC_NET} drop
 }}
}}
"""
        # One atomic nft transaction; no worker can access these control rules.
        self.firewall_owned = True  # preflight proved these exact names absent
        self.host_call([nft, "-f", "-"], nat.encode())
        self.nat = self.guard = True
        # The fixed atomic ruleset must actually be present before link-up.
        for family, chains in (("ip", {"post": ("postrouting", 100, "nat", 1)}),
                ("inet", {"input": ("input", -10, "filter", 3),
                          "forward": ("forward", -10, "filter", 6),
                          "egress": ("postrouting", 110, "filter", 2)})):
            records = parse(self.host_call([nft, "-j", "list", "table", family, self.table]))["nftables"]
            actual = {v["chain"]["name"]: v["chain"] for v in records if "chain" in v}
            need(set(actual) == set(chains), "actual isolated host firewall chain inventory")
            for name, (hook, priority, kind, count) in chains.items():
                row = actual[name]
                need(row["family"] == family and row["table"] == self.table and row["hook"] == hook and
                     row["prio"] == priority and row["type"] == kind and row["policy"] == "accept" and
                     sum(1 for v in records if "rule" in v and v["rule"]["chain"] == name) == count,
                     "actual isolated host firewall hooks and rules")
        if self.forward == "0":
            write_control(Path("/proc/sys/net/ipv4/ip_forward"), 1)
            self.changed_forward = True
        need(read_small("/proc/sys/net/ipv4/ip_forward").strip() == "1", "actual network forwarding")
        self.host_call([ip, "link", "set", self.host, "up"])
        self.host_call([ip, "-n", self.name, "link", "set", self.peer, "up"])
        self.host_call([ip, "-n", self.name, "link", "set", "lo", "up"])
        self.host_call([ip, "-n", self.name, "route", "add", "default", "via", SYNTHETIC_HOST])
        route = parse(self.host_call([ip, "-4", "-j", "route", "get", SYNTHETIC_PEER]))
        need(len(route) == 1 and route[0]["dev"] == self.host and route[0].get("prefsrc") == SYNTHETIC_HOST,
             "actual isolated synthetic host route")
        routes = parse(self.host_call([ip, "-n", self.name, "-4", "-j", "route", "show", "table", "main"]))
        need(len(routes) == 2 and any(r.get("dst") == SYNTHETIC_NET and r.get("dev") == self.peer for r in routes) and
             any(r.get("dst") == "default" and r.get("gateway") == SYNTHETIC_HOST and r.get("dev") == self.peer for r in routes),
             "exact isolated synthetic peer routes")
        self.used()

    def used(self):
        raw = self.host_call(self.inside([binary("nft"), "-j", "list", "quota", "inet", "a2budget", "budget"]))
        rows = [x["quota"] for x in parse(raw)["nftables"] if "quota" in x]
        need(len(rows) == 1 and rows[0]["bytes"] == self.bounds["network_bytes"] and
             rows[0].get("inv") is True and number(rows[0]["used"], 0, self.bounds["network_bytes"]),
             "actual shared kernel network quota")
        return rows[0]["used"]

    def close(self):
        self.end = cleanup_deadline(self.end)
        errors = []
        def attempt(fn):
            try:
                fn()
            except BaseException:
                errors.append(1)
        ip, nft = binary("ip"), binary("nft")
        if self.link:
            attempt(lambda: self.host_call([ip, "link", "del", self.host]))
        if self.created:
            attempt(lambda: self.host_call([ip, "netns", "del", self.name]))
        if self.firewall_owned:
            def remove_tables():
                tables = parse(self.host_call([nft, "-j", "list", "tables"]))["nftables"]
                for row in tables:
                    if "table" in row and row["table"]["name"] == self.table:
                        family = row["table"]["family"]
                        need(family in ("ip", "inet"), "actual exclusive firewall family")
                        self.host_call([nft, "delete", "table", family, self.table])
            attempt(remove_tables)
        if self.changed_forward:
            attempt(lambda: write_control(Path("/proc/sys/net/ipv4/ip_forward"), self.forward))
        if self.config:
            if (self.conf/"resolv.conf").exists():
                attempt(lambda: (self.conf/"resolv.conf").unlink())
            attempt(lambda: self.conf.rmdir())
        if not self.config_parent_existed and self.conf.parent.exists():
            attempt(lambda: self.conf.parent.rmdir())
        if self.netns_parent_mounts == 0 and mount_present(self.netns_parent):
            def remove_netns_mount():
                need(not list(self.netns_parent.iterdir()), "exclusive created netns parent mount")
                self.host_call([binary("umount"), self.netns_parent])
            attempt(remove_netns_mount)
        if not self.netns_parent_existed and self.netns_parent.exists():
            attempt(self.netns_parent.rmdir())
        attempt(lambda: need(mount_count(self.netns_parent) == self.netns_parent_mounts,
                             "actual acquisition parent mount restoration"))
        def verify_tables():
            tables = parse(self.host_call([nft, "-j", "list", "tables"]))["nftables"]
            need(not any("table" in row and row["table"]["name"] == self.table for row in tables),
                 "actual firewall table absence")
        if self.firewall_owned:
            attempt(verify_tables)
        if self.link:
            attempt(lambda: synthetic_collision(parse(self.host_call([ip, "-4", "-j", "route", "show", "table", "all"])),
                          parse(self.host_call([ip, "-4", "-j", "address", "show"])), self.resolvers))
        need(not errors and not Path("/run/netns", self.name).exists() and not self.conf.exists() and
             not Path("/sys/class/net", self.host).exists() and
             read_small("/proc/sys/net/ipv4/ip_forward").strip() == self.forward, "actual acquisition network cleanup")


class Volume:
    def __init__(self, base, name, size, entries, end, memory=False):
        self.path, self.image = base/name, base/(name+".img")
        self.size, self.entries, self.end, self.memory = size, entries, end, memory
        self.device = None
        self.mounted = False
        self.capacity = self.inodes = None

    def setup(self):
        self.path.mkdir(mode=0o700)
        if self.memory:
            mount("tmpfs", self.path, "tmpfs", NOSUID|NODEV, f"size={self.size},nr_inodes={self.entries},mode=0700")
        else:
            put(self.image, b"")
            command([binary("fallocate"), "-l", str(self.size), self.image], self.end)
            self.device = command([binary("losetup"), "--find", "--show", self.image], self.end).decode().strip()
            need(re.fullmatch(r"/dev/loop\d+", self.device), "exclusive actual backing loop")
            command([binary("mkfs.ext4"), "-q", "-F", "-m", "0", "-N", str(self.entries//2),
                     "-E", "lazy_itable_init=0,lazy_journal_init=0", self.device], self.end)
            mount(self.device, self.path, "ext4", NOSUID|NODEV)
        self.mounted = True
        if not self.memory:
            # mkfs.ext4 creates a root-owned lost+found entry. The scratch
            # contract is genuinely empty before any unprivileged work.
            lost = self.path/"lost+found"
            need(lost.is_dir() and not lost.is_symlink() and not list(lost.iterdir()),
                 "actual fresh finite filesystem")
            lost.rmdir()
        need(not list(self.path.iterdir()), "actual empty new volume")
        v = os.statvfs(self.path)
        need(0 < v.f_blocks*v.f_frsize <= self.size and 0 < v.f_files <= self.entries,
             "actual finite filesystem bytes/inodes")
        self.capacity, self.inodes = v.f_blocks*v.f_frsize, v.f_files

    def close(self):
        self.end = cleanup_deadline(self.end)
        errors = []
        def attempt(fn):
            try:
                fn()
            except BaseException:
                errors.append(1)
        if self.mounted or mount_present(self.path):
            attempt(lambda: command([binary("umount"), self.path], self.end))
        attempt(lambda: need(not mount_present(self.path), "actual bounded volume unmount"))
        if self.device is None and self.image.exists() and not self.memory:
            def discover():
                rows = command([binary("losetup"), "-j", self.image], self.end).decode().splitlines()
                need(len(rows) <= 1, "exclusive actual loop backing")
                if rows:
                    self.device = rows[0].split(":", 1)[0]
                    need(re.fullmatch(r"/dev/loop\d+", self.device), "actual partial loop device")
            attempt(discover)
        if self.device:
            attempt(lambda: command([binary("losetup"), "-d", self.device], self.end))
            attempt(lambda: need(not command([binary("losetup"), "-j", self.image], self.end).strip(),
                                 "actual loop detached"))
        if self.image.exists() and not errors:
            attempt(self.image.unlink)
        if self.path.exists():
            attempt(self.path.rmdir)
        need(not errors and not self.path.exists() and not self.image.exists(), "actual bounded volume removal")


def setup_cgroup(tag, bounds):
    root = Path("/sys/fs/cgroup")
    need({"cpu", "memory", "pids"} <= set(read_small(root/"cgroup.subtree_control").split()),
         "actual delegated cgroup v2 controllers")
    original = read_small("/proc/self/cgroup").splitlines()
    need(len(original) == 1 and original[0].startswith("0::/"), "actual original cgroup")
    prior = root/original[0][4:]
    outer = root/("alpha002-static-"+tag)
    outer.mkdir(mode=0o700)
    children = []
    try:
        return configure_cgroup(outer, prior, bounds, children)
    except BaseException:
        # Only remove directories exclusively created by this invocation.
        try:
            write_control(prior/"cgroup.procs", os.getpid())
        except OSError:
            pass
        for p in reversed(children):
            try:
                p.rmdir()
            except OSError:
                pass
        try:
            outer.rmdir()
        except OSError:
            pass
        raise


def configure_cgroup(outer, prior, bounds, children):
    for k, v in (("memory.max", bounds["memory_bytes"]), ("memory.swap.max", 0), ("memory.oom.group", 0),
                 ("pids.max", bounds["pids"]), ("cpu.max", str(bounds["cpu_millis"]*100)+" 100000")):
        write_control(outer/k, v)
        need(read_small(outer/k).strip() == str(v), "actual cgroup limit readback")
    write_control(outer/"cgroup.subtree_control", "+cpu +memory +pids")
    need({"cpu", "memory", "pids"} <= set(read_small(outer/"cgroup.subtree_control").split()),
         "actual aggregate child controller delegation")
    control, service, sandbox_group = (outer/name for name in ("control", "service", "sandbox"))
    for p in (control, service, sandbox_group):
        p.mkdir(mode=0o700)
        children.append(p)
        need((p/"cgroup.kill").exists() and not populated(p), "actual killable empty cgroup")
    write_control(Path("/proc/self/oom_score_adj"), -1000)
    need(read_small("/proc/self/oom_score_adj").strip() == "-1000", "OOM-independent trusted watchdog")
    write_control(control/"cgroup.procs", os.getpid())
    prctl(36, 1)  # PR_SET_CHILD_SUBREAPER
    return outer, control, service, sandbox_group, prior


class TerminationLatch:
    def __init__(self):
        self.cancelled = False
        self.cleaning = False

    def handle(self, _sig, _frame):
        self.cancelled = True
        if not self.cleaning:
            raise TimeoutError("actual outer watchdog termination")

    def begin_cleanup(self, end, reserve, now):
        self.cleaning = True
        return max(now+15, min(end, now+reserve))


def bootstrap(raw):
    """Reviewed workflow-owned entry. Outer watchdog, not worker-controlled."""
    global CLEANUP_LIMIT
    need(os.geteuid() == 0 and sys.platform == "linux" and sys.flags.isolated and sys.flags.optimize == 0 and
         sys.dont_write_bytecode, "trusted root bootstrap")
    os.umask(0o022)
    env = dict(os.environ)
    os.environ.clear()
    os.environ.update(ENV)
    token = env["STATIC_API_TOKEN"]
    run, attempt = int(env["GITHUB_RUN_ID"]), int(env["GITHUB_RUN_ATTEMPT"])
    stage, checkout = env["STATIC_STAGE"], env["EXPECTED_SHA"]
    need(number(run) and attempt == 1 and stage in CAPS and hexid(checkout, 40) and
         env["GITHUB_SHA"] == checkout and env["GITHUB_REPOSITORY"] == REPO and
         env["RUNNER_ENVIRONMENT"] == "github-hosted", "fixed workflow bootstrap routing")
    original_oom = read_small("/proc/self/oom_score_adj").strip()
    tag = hashlib.sha256(str(run).encode()).hexdigest()[:8]
    start_wall, start_mono = time.time(), time.monotonic()
    end = start_mono+CAPS[stage]
    bounds = BOUNDS[stage]
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024))
    resource.setrlimit(resource.RLIMIT_AS, (bounds["memory_bytes"], bounds["memory_bytes"]))
    cpu_seconds = (bounds["seconds"]*bounds["cpu_millis"])//1000
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
    base = Path("/var/tmp")/("alpha002-static-"+tag)
    adapter_dir = Path("/run")/("alpha002-static-"+tag)
    adapter = adapter_dir/"platform.py"
    outer = None
    base_owned = adapter_owned = False
    termination = TerminationLatch()
    for sig in (signal.SIGALRM, signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, termination.handle)
    signal.setitimer(signal.ITIMER_REAL, min(30, CAPS[stage]))
    network = None
    volumes = []
    result = None
    report = {}
    errors = []
    try:
        base.mkdir(mode=0o700)
        base_owned = True
        adapter_dir.mkdir(mode=0o700)
        adapter_owned = True
        need(len(raw) <= 512*1024, "fixed embedded adapter cap")
        put(adapter, raw, 0o400)
        outer, control, service, group, prior = setup_cgroup(tag, bounds)
        network = Network(tag, bounds, min(end, start_mono+30))
        network.setup()
        child_env = dict(ENV, STATIC_API_TOKEN=token)
        admitted = parse(command(network.inside([binary("python3"), "-I", "-B", adapter,
                         "--admission", str(run)]), min(end-CLEAN[stage], start_mono+30),
                         env=child_env, group=service, cap=4*MIB), exact=True)
        envelope, auth = admitted["envelope"], admitted["auth"]
        need(envelope["grant"]["scope"]["checkout"] == checkout and envelope["grant"]["scope"]["stage"] == stage and
             envelope["bounds"] == bounds and number(envelope["comment_id"]),
             "exact prospective workflow routing")
        # Authoritative start and expiry can only shorten the original timer.
        now, mono = time.time(), time.monotonic()
        need(abs((now-start_wall)-(mono-start_mono)) < 1, "actual trusted clock continuity")
        end = min(end, mono+auth["started"]+CAPS[stage]-now, mono+envelope["grant"]["expires"]-now)
        remaining(end-CLEAN[stage])
        signal.setitimer(signal.ITIMER_REAL, remaining(end))
        network.end = end
        scratch_size = bounds["scratch_bytes"]-MIB
        need(shutil.disk_usage(base).free >= POOL_BYTES[stage]+(0 if stage == "preview" else scratch_size)+MIB*512,
             "HOLD: finite runner filesystem capacity")
        for name, size, entries, memory in (("pool", POOL_BYTES[stage], POOL_ENTRIES, False),
                                            ("scratch", scratch_size, bounds["entries"]-16, stage == "preview")):
            volume = Volume(base, name, size, entries, end-CLEAN[stage], memory)
            volumes.append(volume)
            volume.setup()
            report[name+"_capacity"], report[name+"_inodes"] = volume.capacity, volume.inodes
        data = canonical({"envelope": envelope, "admitted": auth, "end_ns": int(end*10**9)})+b"\n"
        result = parse(command(network.inside([binary("python3"), "-I", "-B", adapter, "--stage",
                               base, group]), end-CLEAN[stage], data=data, env=child_env,
                               group=service, cap=RESULT_CAP), exact=True)
        need(not populated(service) and not populated(group), "actual no remaining controlled children")
    finally:
        # Catchable termination is latched. Cleanup has a single bounded
        # emergency horizon; subsequent signals cannot interrupt it or
        # renew the work grant. SIGKILL/VM loss cannot be attested.
        CLEANUP_LIMIT = termination.begin_cleanup(end, CLEAN[stage], time.monotonic())
        signal.setitimer(signal.ITIMER_REAL, 0)
        def attempt(fn):
            try:
                fn()
            except BaseException:
                errors.append(1)
        if outer is not None:
            attempt(lambda: kill_group(group, CLEANUP_LIMIT))
            attempt(lambda: kill_group(service, CLEANUP_LIMIT))
        for v in reversed(volumes):
            v.end = cleanup_deadline(end)
            attempt(v.close)
        # Last actual approval readback after all worker volumes are gone.
        # Only bounded root control state remains; no disclosure yet.
        if result is not None and not termination.cancelled and not errors and network is not None:
            def final_admission():
                again = parse(command(network.inside([binary("python3"), "-I", "-B", adapter,
                    "--admission", str(run)]), end, env=child_env, group=service, cap=4*MIB), exact=True)
                need(again == admitted and not populated(service), "actual final grant and zero artifacts")
                report["network_bytes"] = network.used()
            attempt(final_admission)
        if network is not None:
            network.end = cleanup_deadline(end)
            attempt(network.close)
        if adapter_owned:
            if adapter.exists():
                attempt(adapter.unlink)
            attempt(adapter_dir.rmdir)
        if base_owned:
            attempt(base.rmdir)
        if outer is not None:
            def counters():
                report["memory_peak"] = int(read_small(outer/"memory.peak"))
                stats = dict(line.split() for line in read_small(outer/"cpu.stat").splitlines())
                report["cpu_usec"] = int(stats["usage_usec"])
                report["pids_limit"] = int(read_small(outer/"pids.max"))
                events = dict(line.split() for line in read_small(outer/"memory.events").splitlines())
                need(int(events["oom_kill"]) == 0, "no aggregate OOM")
            attempt(counters)
            attempt(lambda: write_control(prior/"cgroup.procs", os.getpid()))
            for p in (group, service, control, outer):
                attempt(p.rmdir)
        attempt(lambda: write_control(Path("/proc/self/oom_score_adj"), original_oom))
        need(not errors and not base.exists() and not adapter_dir.exists() and
             (outer is None or not outer.exists()), "independent outer cleanup incomplete")
    need(not termination.cancelled and result is not None and int(time.time()) < envelope["grant"]["expires"] and time.monotonic() < end and
         abs((time.time()-start_wall)-(time.monotonic()-start_mono)) < 1, "actual original deadline before disclosure")
    report.update(pool_removed=True, scratch_removed=True, children_reaped=True, mounts_removed=True, network_removed=True)
    records = result.pop("records")
    cleanup = {"worker_sha256": result["worker_sha256"], "scratch_removed": True, "children_reaped": True,
               "mounts_removed": True, "retained_artifacts": 0, "production_authorized": False}
    platform = dict(result, schema=1, kind="alpha002-static-platform-evidence", finished=int(time.time()),
                    cleanup=cleanup, outer=report)
    verify_platform_evidence(platform, bounds, stage)
    records.extend(["ALPHA002_PLATFORM_EVIDENCE "+canonical(platform).decode(),
                    "ALPHA002_STATIC_CLEANUP "+canonical(cleanup).decode()])
    output = ("\n".join(records)+"\n").encode()
    need(not termination.cancelled and len(output) <= RESULT_CAP and time.monotonic() < end and
         int(time.time()) < envelope["grant"]["expires"], "bounded authorized public evidence")
    termination.cleaning = False
    signal.setitimer(signal.ITIMER_REAL, remaining(end))
    need(not termination.cancelled, "no disclosure after catchable termination")
    sys.stdout.buffer.write(output)
    sys.stdout.buffer.flush()
    signal.setitimer(signal.ITIMER_REAL, 0)


def main():
    need(sys.flags.isolated and sys.flags.optimize == 0 and sys.dont_write_bytecode,
         "trusted isolated platform interpreter")
    os.umask(0o022)
    if len(sys.argv) == 3 and sys.argv[1] == "--admission":
        need(os.geteuid() == 0, "trusted admission process")
        api = HTTPS(os.environ["STATIC_API_TOKEN"], time.monotonic()+30, confined=True)
        envelope, auth, _, _ = authenticate(api, int(sys.argv[2]))
        need(api.repo("/actions/runs/"+str(envelope["grant"]["scope"]["run_id"])+"/artifacts?per_page=100") == ZERO,
             "actual zero artifact inventory before admission")
        sys.stdout.buffer.write(canonical({"envelope": envelope, "auth": auth})+b"\n")
    elif len(sys.argv) == 4 and sys.argv[1] == "--stage":
        need(os.geteuid() == 0, "trusted stage process")
        data = parse(sys.stdin.buffer.read(4*MIB+1), 4*MIB, exact=True)
        keys(data, ("envelope", "admitted", "end_ns"))
        result = stage_work(Path(sys.argv[2]), data["envelope"], data["admitted"],
                            os.environ["STATIC_API_TOKEN"], data["end_ns"]/10**9, Path(sys.argv[3]))
        sys.stdout.buffer.write(canonical(result)+b"\n")
    elif len(sys.argv) in (5, 7) and sys.argv[1] == "--namespace":
        namespace_child(sys.argv[2], *(int(x) for x in sys.argv[3:]))
    elif len(sys.argv) == 4 and sys.argv[1] == "--review":
        # Separate trusted owner/HQ read-only review, not run by the worker.
        root = Path(__file__).resolve().parents[2]
        api = HTTPS(os.environ.get("STATIC_API_TOKEN"), time.monotonic()+180)
        accepted = terminal_record(api, int(sys.argv[2]), int(sys.argv[3]), root)
        sys.stdout.buffer.write(canonical({"kind": "alpha002-static-reviewed-terminal",
                                         "grant_comment_id": int(sys.argv[3]), "acceptance": accepted})+b"\n")
    else:
        raise ValueError("HOLD: direct platform execution denied")


if __name__ == "__main__":
    try:
        if "PLATFORM_RAW" in globals():
            bootstrap(PLATFORM_RAW)
        else:
            main()
    except BaseException:
        # No exception payload, token, arbitrary worker stdout or success marker.
        sys.stderr.write("HOLD: static platform boundary or evidence failed\n")
        raise SystemExit(1)
