# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Bounded acquisition primitives for the future independently launched provider.

No entrypoint. Import only from a separately authenticated bootstrap after its
startup checks. No renderer, compiler, mount, installer, worker or live provider
handoff. All external tools must be independently pinned static executables;
no ambient dynamic executable, PATH lookup, shell, helper or package install.
"""
import email.utils
import hashlib
import io
import lzma
import os
from pathlib import Path
import re
import resource
import selectors
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib

import alpha002_provider_bootstrap as boot

MIB = boot.MIB
MAX_FILE = 128*MIB
MAX_POOL = 1 << 30
MAX_OBJECTS = 24000
MAX_OBJECT_BYTES = 512*MIB
MAX_ENTRIES = 40000
MAX_PACK_BYTES = 256*MIB-8  # The upload-pack result includes the eight-byte NAK.
REPO = boot.REPO
ENV = {"PATH": "/nonexistent", "HOME": "/nonexistent", "LC_ALL": "C",
       "LANG": "C", "TZ": "UTC", "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
       "GIT_CONFIG_COUNT": "0", "GIT_NO_REPLACE_OBJECTS": "1",
       "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "",
       "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}


def ident(rec):
    return {k: rec[k] for k in ("bytes", "sha256")}


def check_pin(rec, cap=MAX_FILE):
    boot.keys(rec, ("bytes", "sha256"), "exact acquisition pin")
    boot.need(boot.integer(rec["bytes"], 0, cap) and boot.hexid(rec["sha256"]),
              "acquisition pin bound")
    return rec


def package_url(value):
    boot.need(type(value) is str and re.fullmatch(
        r"https://(?:archive|security|azure\.archive)\.ubuntu\.com/ubuntu/pool/[A-Za-z0-9_+./~-]+\.deb",
        value), "Ubuntu package URL")
    host, path = value[8:].split("/", 1)
    boot.relative(path)
    return host, "/"+path


def expected_pool(recipe):
    """Existing provision.Pool input inventory, without approving any bytes."""
    records = []
    for group in ("runtime", "host", "build"):
        records.extend(ident(v) for v in recipe[group].values())
    records.extend(ident(v) for v in recipe["repository"]["objects"].values())
    for package in recipe["packages"].values():
        records.extend(package[k] for k in
                       ("archive", "release", "index", "keyring", "license", "evidence"))
    records.extend((recipe["runner_evidence"], recipe["git_evidence"],
                    recipe["observer"]["evidence"]))
    expected = {}
    for rec in records:
        check_pin(rec)
        old = expected.setdefault(rec["sha256"], rec)
        boot.need(old == rec, "ambiguous pool pin")
    boot.need(0 < len(expected) <= MAX_ENTRIES and
              sum(v["bytes"] for v in expected.values()) <= MAX_POOL,
              "pool inventory ceiling")
    return expected


class PoolWriter:
    """Exclusive private content-addressed writes; no publication or handoff.

    Enclosing independently enforced quota includes all temporary copies,
    filesystem-rounded storage, inodes and the acquisition service itself.
    """
    def __init__(self, path, recipe, deadline, *, fd, guard):
        self.path = Path(path)
        self.fd = os.dup(fd)
        self.guard = guard
        try:
            self.guard("transfer")
            with os.scandir(self.fd) as entries:
                boot.need(next(entries, None) is None, "new empty input pool required")
            self.expected = expected_pool(recipe)
            self.deadline = deadline
            self.written = set()
        except BaseException:
            os.close(self.fd)
            raise

    def put(self, raw, rec):
        self.guard("transfer")
        self.deadline.remaining("transfer")
        boot.pin(raw, rec)
        digest = rec["sha256"]
        boot.need(self.expected.get(digest) == rec, "unapproved pool payload")
        if digest in self.written:
            fd = os.open(digest, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                         os.O_CLOEXEC, dir_fd=self.fd)
            with os.fdopen(fd, "rb") as f:
                st = os.fstat(f.fileno())
                boot.need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
                          st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o400 and
                          f.read(rec["bytes"]+1) == raw, "pool duplicate identity")
            return
        space = os.fstatvfs(self.fd)
        block = space.f_frsize
        boot.need(block > 0 and space.f_bavail*block >= (1<<30)+
                  ((len(raw)+block-1)//block)*block and space.f_favail >= 8193,
                  "pool residual space/inode floor")
        fd = os.open(digest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                     os.O_CLOEXEC, 0o400, dir_fd=self.fd)
        with os.fdopen(fd, "wb") as f:
            boot.need(f.write(raw) == len(raw), "short pool write")
            f.flush()
            os.fchmod(f.fileno(), 0o400)
            os.fsync(f.fileno())
        os.fsync(self.fd)
        self.written.add(digest)
        self.deadline.remaining("transfer")

    def missing(self):
        self.guard("transfer")
        boot.need(set(os.listdir(self.fd)) == self.written, "unexpected pool entry")
        return sorted(set(self.expected)-self.written)

    def close(self):
        os.close(self.fd)


def recheck_loaded(admission):
    """Actual acquired process mappings/imports, not a proof of pre-import safety."""
    actual = {str(Path(sys.executable).resolve()), str(Path(__file__).resolve()),
              str(Path(boot.__file__).resolve())}
    boot.need(not any(k.startswith("alpha002_") and k not in (__name__, boot.__name__)
                      for k in sys.modules), "unexpected project module in provider")
    for line in Path("/proc/self/maps").read_text().splitlines():
        fields = line.split(None, 5)
        if len(fields) == 6 and fields[5].startswith("/"):
            boot.need(not fields[5].endswith(" (deleted)"), "deleted provider mapping")
            actual.add(fields[5])
    for module in tuple(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name and os.path.isabs(name):
            actual.add(str(Path(name).resolve()))
        cached = getattr(module, "__cached__", None)
        if cached and Path(cached).is_file():
            actual.add(str(Path(cached).resolve()))
    host = admission.policy["host_files"]
    boot.need(actual <= set(host), "actual provider import/loader closure")
    for path in sorted(actual):
        boot.trusted_bytes(path, host[path])
    return {path: host[path] for path in sorted(actual)}


# These bindings are consistency checks inside the already admitted private
# service, not capabilities that authorize an arbitrary Python caller.
# A trusted mount namespace, /proc and exclusive service UID remain required.
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
GIT_STORE_NAME = "alpha002-git"
# Explicitly disable optional reverse-index output; the pinned Git build must
# independently demonstrate that it honors this exact private config.
GIT_CONFIG = (b"[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
              b"[pack]\n\twriteReverseIndex = false\n")
GIT_ENTRY_CAP = 32  # Existing work/cleanup entry ceiling, not a hard FS quota.
GIT_LAYOUT = (("objects", "objects"), ("objects/info", "info"),
              ("objects/pack", "pack"), ("refs", "refs"),
              ("refs/heads", "heads"), ("refs/tags", "tags"))


def mount_identity(fd):
    with open("/proc/self/fdinfo/"+str(fd), "rb") as stream:
        raw = stream.read(4097)
    rows = re.findall(rb"(?m)^mnt_id:\s*([0-9]+)$", raw)
    boot.need(len(raw) <= 4096 and len(rows) == 1, "private Git mount identity")
    return int(rows[0])


def directory_identity(fd):
    st = os.fstat(fd)
    boot.need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and
              stat.S_IMODE(st.st_mode) == 0o700, "private Git directory identity")
    return (st.st_dev, st.st_ino, st.st_uid, st.st_mode, mount_identity(fd))


def file_identity(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def git_names(parent, deadline):
    """Bound Python-side enumeration; never materialize an unbounded listdir."""
    deadline.remaining("transfer")
    names = set()
    with os.scandir(parent) as entries:
        for entry in entries:
            deadline.remaining("transfer")
            boot.need(len(names) < GIT_ENTRY_CAP, "private Git inventory ceiling")
            names.add(entry.name)
    deadline.remaining("transfer")
    return names


def git_digest(raw, algorithm, deadline=None):
    digest = hashlib.new(algorithm)
    view = memoryview(raw)
    for at in range(0, len(view), 65536):
        if deadline is not None:
            deadline.remaining("transfer")
        digest.update(view[at:at+65536])
    if deadline is not None:
        deadline.remaining("transfer")
    return digest.digest()


def checked_git_file_identity(fd, parent, cap):
    st = os.fstat(fd)
    boot.need(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and
              st.st_nlink == 1 and not st.st_mode & 0o7022 and
              st.st_dev == os.fstat(parent).st_dev and
              mount_identity(fd) == mount_identity(parent) and
              boot.integer(st.st_size, 0, cap), "private Git file identity/size")
    return file_identity(st)


def git_file(parent, name, cap, *, deadline, read=False, sha256=None):
    """Read/check one literal file relative to a retained directory descriptor."""
    deadline.remaining("transfer")
    boot.need("/" not in name and name not in ("", ".", ".."), "private Git file name")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                 dir_fd=parent)
    try:
        before = checked_git_file_identity(fd, parent, cap)
        data = bytearray()
        if read or sha256 is not None:
            digest = hashlib.sha256()
            left = before[6]
            while left:
                deadline.remaining("transfer")
                chunk = os.read(fd, min(left, 65536))
                boot.need(chunk, "truncated private Git file")
                left -= len(chunk)
                digest.update(chunk)
                if read:
                    data.extend(chunk)
            deadline.remaining("transfer")
            boot.need(not os.read(fd, 1) and
                      (sha256 is None or digest.hexdigest() == sha256),
                      "private Git file content")
        deadline.remaining("transfer")
        boot.need(checked_git_file_identity(fd, parent, cap) == before and
                  file_identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) == before,
                  "substituted private Git file")
        deadline.remaining("transfer")
        return before, bytes(data)
    finally:
        os.close(fd)

class GitWork:
    """Borrow acquire's retained, verified work FD; never reopen as authority."""
    def __init__(self, admission, work, fd):
        boot.need(boot.integer(fd, 0), "retained admitted Git work descriptor")
        self.admission, self.path, self.fd = admission, str(work), fd
        self.policy_raw = admission.policy_raw
        self.scope = boot.sha(boot.canonical(admission.record))
        self.identity = directory_identity(fd)
        self.store = None
        self.check(admission, work)

    @property
    def fd_path(self):
        return "/proc/self/fd/"+str(self.fd)

    def check(self, admission, work):
        admission.deadline.remaining("transfer")
        boot.need(admission is self.admission and str(work) == self.path and
                  admission.policy_raw == self.policy_raw and
                  boot.canonical(admission.policy) == self.policy_raw and
                  boot.sha(self.policy_raw) == admission.record["bootstrap_sha256"] and
                  self.scope == admission.admitted_scope_sha256 ==
                  boot.sha(boot.canonical(admission.record)) and
                  admission.policy["work_dir"] == self.path,
                  "exact admitted Git work scope")
        boot.need(directory_identity(self.fd) == self.identity,
                  "retained Git work identity")
        # Rewalk the approved name, compare with the retained descriptor.
        check = boot.service_directory(self.path, self.path)
        try:
            boot.need(directory_identity(check) == self.identity,
                      "substituted Git work destination")
        finally:
            os.close(check)
        admission.deadline.remaining("transfer")


class GitStore:
    """Exclusive service-created bare store, with no pathname fallback."""
    def __init__(self, work, checkout):
        self.work, self.checkout = work, checkout
        self.dirs, self.identities, self.metadata, self.outputs = {}, {}, {}, {}
        self.indexed = False
        self.closed = False
        self.deadline = work.admission.deadline
        # Fixed-name, bounded records only; no new payload files or retained
        # file descriptors. Identity records are not independent supervisor proof.
        self.dir_stages, self.metadata_stages, self.owned = {}, {}, {}
        self.output_stage = "not-started"
        self.cleanup_state = "pending"

    @property
    def fd(self):
        return self.dirs[""]

    @property
    def prefix(self):
        return ["--no-replace-objects", "--no-optional-locks",
                "--git-dir=/proc/self/fd/"+str(self.fd)]

    def parent(self, key):
        if not key:
            return self.work.fd, GIT_STORE_NAME
        parent, _, leaf = key.rpartition("/")
        return self.dirs[parent], leaf

    def tick(self):
        self.deadline.remaining("transfer")

    def create_dir(self, key):
        self.tick()
        parent, name = self.parent(key)
        if key:
            self.check_dir(key.rpartition("/")[0])
        else:
            self.work.check(self.work.admission, self.work.path)
        os.mkdir(name, mode=0o700, dir_fd=parent)
        self.dir_stages[key] = "mkdir"
        self.tick()
        created = os.stat(name, dir_fd=parent, follow_symlinks=False)
        fd = os.open(name, DIR_FLAGS, dir_fd=parent)
        try:
            self.dirs[key] = fd
        except BaseException:
            os.close(fd)
            raise
        self.dir_stages[key] = "opened"
        identity = directory_identity(fd)
        boot.need(identity[:4] == (created.st_dev, created.st_ino,
                                    created.st_uid, created.st_mode) and
                  identity[0] == self.work.identity[0] and
                  identity[4] == self.work.identity[4] and
                  identity[:2] != self.work.identity[:2] and
                  all(identity[:2] != x[:2] for x in self.identities.values()),
                  "aliased private Git directory")
        self.identities[key] = identity
        self.check_dir(key)
        self.dir_stages[key] = "verified"
        self.tick()

    def check_dir(self, key):
        self.tick()
        parent, name = self.parent(key)
        boot.need(key in self.identities, "incomplete private Git directory identity")
        identity = self.identities[key]
        boot.need(directory_identity(self.dirs[key]) == identity,
                  "retained private Git directory identity")
        fd = os.open(name, DIR_FLAGS, dir_fd=parent)
        try:
            boot.need(directory_identity(fd) == identity,
                      "substituted private Git directory")
        finally:
            os.close(fd)
        self.tick()

    def record_file(self, key, name, identity):
        """Record only an O_EXCL creation or independently checked output."""
        self.check_dir(key)
        actual, _ = git_file(self.dirs[key], name, identity[6], deadline=self.deadline)
        boot.need(actual == identity, "substituted private Git created file")
        record = (self.identities[key], identity)
        boot.need(len(self.owned) < 4 or (key, name) in self.owned,
                  "private Git created-file ledger ceiling")
        boot.need(self.owned.setdefault((key, name), record) == record,
                  "substituted private Git recorded file")

    def check_owned(self, key, name):
        self.check_dir(key)
        boot.need((key, name) in self.owned, "unattributed private Git cleanup file")
        parent_identity, identity = self.owned[(key, name)]
        boot.need(self.identities[key] == parent_identity, "private Git cleanup parent identity")
        actual, _ = git_file(self.dirs[key], name, identity[6], deadline=self.deadline)
        boot.need(actual == identity, "substituted private Git cleanup file")
        self.check_dir(key)

    def capture_metadata(self, name, fd, born, cap):
        # The held O_EXCL descriptor, not ownership or a plausible name,
        # attributes a short/failed write. No attribution if identity is lost.
        self.tick()
        identity = checked_git_file_identity(fd, self.fd, cap)
        boot.need(identity[:4] == born[:4] and identity[5] == born[5],
                  "substituted private Git metadata creation")
        self.record_file("", name, identity)
        self.metadata_stages[name] = "recorded"

    def create_metadata(self, name, raw):
        self.tick()
        self.check_dir("")
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=self.fd)
        try:
            self.metadata_stages[name] = "opened"
            born = checked_git_file_identity(fd, self.fd, len(raw))
            boot.need(born[6] == 0 and
                      file_identity(os.stat(name, dir_fd=self.fd, follow_symlinks=False)) == born,
                      "private Git metadata exclusive creation")
            self.metadata_stages[name] = "identified"
            try:
                self.tick()
                boot.need(os.write(fd, raw) == len(raw), "private Git metadata write")
                os.fchmod(fd, 0o600)
            except BaseException as exc:
                try:
                    self.capture_metadata(name, fd, born, len(raw))
                except BaseException:
                    if hasattr(exc, "add_note"):
                        exc.add_note("private Git partial metadata identity unavailable")
                raise
            self.capture_metadata(name, fd, born, len(raw))
        finally:
            os.close(fd)
        identity, actual = git_file(self.fd, name, len(raw), deadline=self.deadline, read=True)
        boot.need(actual == raw and identity[4] & 0o777 == 0o600 and
                  self.owned[("", name)] == (self.identities[""], identity),
                  "private Git metadata content")
        self.metadata[name] = (identity, raw)
        self.metadata_stages[name] = "accepted"
        self.tick()

    def __enter__(self):
        self.work.check(self.work.admission, self.work.path)
        boot.need(boot.hexid(self.checkout, 40) and
                  self.checkout == self.work.admission.record["checkout"], "exact private Git HEAD scope")
        boot.need(self.work.store is None and not self.closed and
                  not git_names(self.work.fd, self.deadline), "exclusive empty Git work namespace")
        self.work.store = self
        try:
            self.create_dir("")
            for key, _ in GIT_LAYOUT:
                self.tick()
                self.create_dir(key)
            for name, raw in (("HEAD", self.checkout.encode("ascii")+b"\n"),
                              ("config", GIT_CONFIG)):
                self.create_metadata(name, raw)
            self.check()
            return self
        except BaseException as exc:
            try:
                self.close()
            except BaseException:
                if hasattr(exc, "add_note"):
                    exc.add_note("private Git construction cleanup incomplete; supervisor required")
            raise

    def layout(self, pack_names):
        self.work.check(self.work.admission, self.work.path)
        boot.need(not self.closed and self.work.store is self and
                  git_names(self.work.fd, self.deadline) == {GIT_STORE_NAME},
                  "exclusive private Git store destination")
        boot.need(set(self.dirs) == {"", *(key for key, _ in GIT_LAYOUT)} and
                  set(self.dir_stages) == set(self.dirs) and
                  all(stage == "verified" for stage in self.dir_stages.values()),
                  "private Git directory inventory")
        for key in self.dirs:
            self.check_dir(key)
        expected = {"": {"HEAD", "config", "objects", "refs"},
                    "objects": {"info", "pack"}, "refs": {"heads", "tags"},
                    "objects/info": set(), "objects/pack": set(pack_names),
                    "refs/heads": set(), "refs/tags": set()}
        for key, names in expected.items():
            self.tick()
            boot.need(git_names(self.dirs[key], self.deadline) == names,
                      "unexpected private Git layout/output inventory")
        boot.need(set(self.metadata) == {"HEAD", "config"}, "private Git metadata inventory")
        for name, (identity, raw) in self.metadata.items():
            self.tick()
            boot.need(git_file(self.fd, name, len(raw), deadline=self.deadline, read=True) == (identity, raw),
                      "unexpected private Git configuration/HEAD")
            self.check_owned("", name)

    def check(self):
        self.layout(self.outputs)
        for name, identity in self.outputs.items():
            self.tick()
            actual, _ = git_file(self.dirs["objects/pack"], name, identity[6], deadline=self.deadline)
            boot.need(actual == identity, "substituted private Git output identity")
            self.check_owned("objects/pack", name)
        self.tick()

    def authorize(self, admission, work, binding, argv, indexing):
        boot.need(binding is self.work and admission is self.work.admission and
                  str(work) == self.work.path and self.work.store is self and
                  not self.closed and argv[:3] == self.prefix and
                  self.checkout == admission.record["checkout"] and
                  self.indexed is not indexing, "exact private Git store operation/destination")
        if not indexing:
            args = argv[3:]
            repo = admission.recipe["repository"]
            sources = ("tools/rom/alpha002_provider_bootstrap.py",
                       "tools/rom/alpha002_provider_acquisition.py")
            fixed = (["fsck", "--strict", "--full", "--no-reflogs", "--no-dangling"],
                     ["cat-file", "--batch-all-objects",
                      "--batch-check=%(objectname) %(objecttype) %(objectsize)"],
                     ["rev-list", "--objects", "--no-object-names", "HEAD"],
                     ["rev-parse", "HEAD^{tree}"],
                     ["merge-base", "--is-ancestor", repo["ancestor"], repo["checkout"]],
                     ["rev-parse", "HEAD:"+boot.WORKFLOW], ["cat-file", "--batch"])
            boot.need(args in fixed or
                      any(args == ["ls-tree", commit, "--", path]
                          for commit in (repo["checkout"], repo["ancestor"]) for path in sources) or
                      any(args == ["show", repo["checkout"]+":"+path] for path in sources),
                      "unreviewed private Git store command")
        self.check()

    def accept_outputs(self, pack, packed):
        """Check the exact pair, received pack bytes and bounded SHA-1 index."""
        self.tick()
        boot.need(not self.indexed, "private Git store already indexed")
        oid = pack[-20:].hex()
        boot.need(packed == b"pack\t"+oid.encode("ascii")+b"\n", "strict Git pack identity")
        base = "pack-"+oid
        pack_name, index_name = base+".pack", base+".idx"
        self.output_stage = "validating"
        self.layout({pack_name, index_name})
        parent = self.dirs["objects/pack"]
        n = int.from_bytes(pack[8:12], "big")
        index_cap = 8+1024+36*n+40
        p, _ = git_file(parent, pack_name, len(pack), deadline=self.deadline,
                        sha256=git_digest(pack, "sha256", self.deadline).hex())
        boot.need(p[6] == len(pack), "private Git pack size")
        # A byte-verified pack can be attributed separately even if index
        # verification fails. No attribution to unverified child residue.
        self.record_file("objects/pack", pack_name, p)
        self.output_stage = "pack-verified"
        i, index = git_file(parent, index_name, index_cap, deadline=self.deadline, read=True)
        boot.need(len(index) >= 1024+40 and index[-40:-20] == pack[-20:] and
                  git_digest(memoryview(index)[:-20], "sha1", self.deadline) == index[-20:],
                  "private Git index identity")
        if index.startswith(b"\xfftOc"):
            boot.need(len(index) >= 8+1024+40 and index[4:8] == b"\0\0\0\2",
                      "private Git index version")
            fanout = index[8:1032]
            extra = len(index)-(8+1024+28*n+40)
            boot.need(0 <= extra <= 8*n and extra % 8 == 0, "private Git index size")
        else:
            fanout = index[:1024]
            boot.need(len(index) == 1024+24*n+40, "private Git index size")
        counts = []
        for j in range(0, 1024, 4):
            self.tick()
            counts.append(int.from_bytes(fanout[j:j+4], "big"))
        boot.need(counts == sorted(counts) and counts[-1] == n, "private Git index count")
        self.record_file("objects/pack", index_name, i)
        self.tick()
        self.outputs = {pack_name: p, index_name: i}
        self.check()
        self.tick()
        self.indexed = True
        self.output_stage = "accepted"

    def close(self):
        """Authenticate the complete cleanup inventory before any deletion.

        Only the existing transfer deadline authorizes these checks/removals.
        On expiry or unsafe residue, stop deleting and close retained FDs.
        The separately trusted outer supervisor owns the cleanup reserve;
        this method cannot renew the clock or prove independent cleanup.
        """
        if self.closed:
            return
        error = None
        try:
            self.work.check(self.work.admission, self.work.path)
            boot.need(self.work.store is self and
                      set(self.dir_stages) == set(self.dirs) == set(self.identities) and
                      all(stage == "verified" for stage in self.dir_stages.values()),
                      "incomplete private Git directory creation")
            boot.need(all(stage in ("recorded", "accepted") and ("", name) in self.owned
                          for name, stage in self.metadata_stages.items()),
                      "incomplete private Git metadata creation")
            boot.need(git_names(self.work.fd, self.deadline) ==
                      ({GIT_STORE_NAME} if self.dirs else set()),
                      "unexpected private Git cleanup work namespace")
            # Preflight all directories and files, including partial construction.
            # Unknown entries (even plausible child filenames) are never unlinked.
            children = {key: set() for key in self.dirs}
            files = {key: set() for key in self.dirs}
            for key in self.dirs:
                self.tick()
                self.check_dir(key)
                if key:
                    parent, _, name = key.rpartition("/")
                    children[parent].add(name)
            for key, name in self.owned:
                self.tick()
                boot.need(key in files, "private Git cleanup ledger parent")
                files[key].add(name)
            for key in self.dirs:
                self.tick()
                boot.need(git_names(self.dirs[key], self.deadline) == children[key] | files[key],
                          "unattributed private Git cleanup inventory")
                for name in files[key]:
                    self.check_owned(key, name)
            # Recheck before each mutation, in the original reverse creation order.
            # Exclusive service UID/mount namespace is still mandatory across
            # the check/unlink and check/rmdir gaps.
            for key in reversed(tuple(self.dirs)):
                self.check_dir(key)
                fd = self.dirs[key]
                boot.need(git_names(fd, self.deadline) == files[key],
                          "changed private Git cleanup inventory")
                for name in sorted(files[key]):
                    self.check_owned(key, name)
                    self.tick()
                    os.unlink(name, dir_fd=fd)
                parent, name = self.parent(key)
                self.check_dir(key)
                boot.need(not git_names(fd, self.deadline), "nonempty private Git cleanup directory")
                self.tick()
                os.rmdir(name, dir_fd=parent)
            self.work.check(self.work.admission, self.work.path)
            boot.need(not git_names(self.work.fd, self.deadline),
                      "incomplete private Git final cleanup namespace")
        except BaseException as exc:
            error = exc
            self.cleanup_state = "inspection-or-removal-incomplete"
        finally:
            self.closed = True
            if self.work.store is self:
                self.work.store = None
            for fd in reversed(tuple(self.dirs.values())):
                try:
                    os.close(fd)
                except BaseException as exc:
                    if error is None:
                        error = exc
                        self.cleanup_state = "descriptor-close-incomplete"
                    elif hasattr(error, "add_note"):
                        error.add_note("private Git descriptor close failed")
            if error is not None:
                self.work.admission.failed = True
                self.work.admission.transport.budget.failed = True
            else:
                self.cleanup_state = "complete"
        if error is not None:
            raise error

    def __exit__(self, exc_type, exc, traceback):
        try:
            self.close()
        except BaseException:
            if exc is None:
                raise
            if hasattr(exc, "add_note"):
                exc.add_note("private Git cleanup incomplete; supervisor required")


def new_git_store(work, checkout):
    return GitStore(work, checkout)


def tool_file_limit(admission, role, argv, input_bytes, output_cap, file_cap,
                    extra_fds=(), allow_failure=False, *, work=None,
                    git_work=None, git_store=None):
    """No caller-selected filesystem relaxation; only exact index-pack may differ."""
    boot.need(role in ("git", "gpgv", "zstd") and
              boot.integer(output_cap, 1, MAX_OBJECT_BYTES+4*MIB) and
              boot.integer(file_cap, 1, MAX_OBJECT_BYTES+4*MIB),
              "explicit bounded tool filesystem limit")
    if role == "git" and "index-pack" in argv:
        boot.need(len(argv) == 6 and
                  argv[:2] == ["--no-replace-objects", "--no-optional-locks"] and
                  argv[2].startswith("--git-dir=") and len(argv[2]) > len("--git-dir=") and
                  argv[3:] == ["index-pack", "--strict", "--stdin"] and
                  output_cap == 4096 and not extra_fds and allow_failure is False,
                  "exact index-pack operation")
        repo = admission.recipe["repository"]
        boot.need(repo["checkout"] == admission.record["checkout"] and
                  repo["ancestor"] == admission.record["ancestor"], "approved Git scope")
        expected = git_index_plan(admission.recipe, admission.manifest, input_bytes,
                                  deadline=admission.deadline)["file_cap"]
    else:
        # All ordinary roles retain their previous per-file ceiling.
        expected = output_cap
    boot.need(file_cap == expected, "tool filesystem limit mismatch")
    indexing = role == "git" and "index-pack" in argv
    if indexing or git_store is not None:
        boot.need(role == "git" and type(git_work) is GitWork and
                  type(git_store) is GitStore and not extra_fds and
                  allow_failure is False, "required private Git destination binding")
        git_store.authorize(admission, work, git_work, argv, indexing)
    elif git_work is not None:
        boot.need(type(git_work) is GitWork and role == "git" and not extra_fds and
                  argv == ["hash-object", "-t", "blob", "--stdin"] and
                  git_work.store is None, "exact bound Git probe")
        git_work.check(admission, work)
        boot.need(not git_names(git_work.fd, admission.deadline), "exclusive empty Git work namespace")
    return expected


def run_tool(admission, role, argv, input_bytes, output_cap, work, extra_fds=(),
             allow_failure=False, *, file_cap=None, git_work=None, git_store=None):
    """Pinned static tool on verified FD; bounded stdout/stderr, no shell.

    File-backed input/output avoid pipe deadlock. A trusted outer process must
    enforce whole-job quotas, no-network child policy and hard kill/reap even
    if filesystem or kernel I/O blocks. This cooperative limit is not that TCB.
    """
    boot.need(admission.record is not None and not admission.failed and
              not admission.transport.budget.failed and role in ("git", "gpgv", "zstd") and
              type(argv) is list and len(argv) <= 32 and
              all(type(x) is str and 0 < len(x) <= 4096 and "\0" not in x for x in argv) and
              type(input_bytes) is bytes and len(input_bytes) <= 256*MIB and
              boot.integer(output_cap, 1, MAX_OBJECT_BYTES+4*MIB), "bounded tool input")
    admission.check_binding("transfer")
    filesystem_cap = tool_file_limit(admission, role, argv, input_bytes, output_cap,
                                     file_cap, extra_fds, allow_failure, work=work,
                                     git_work=git_work, git_store=git_store)
    # Only internally validated bindings extend child inheritance. No caller
    # can add arbitrary FDs to a store operation; no pathname fallback.
    # The non-Git operations also borrow the admitted retained work FD.
    # No live pathname fallback; the child inherits only the scoped work FD.
    if git_work is None:
        boot.need(str(work) == admission.policy["work_dir"], "exact admitted tool work scope")
        work_fd = admission.directory_fd("work_dir")
        child_work = "/proc/self/fd/"+str(work_fd)
    else:
        work_fd = git_work.fd
        child_work = git_work.fd_path
    binding_fds = (work_fd,) + (
        () if git_store is None else (git_store.fd,))
    deadline = admission.deadline
    deadline.remaining("transfer")
    tool = admission.policy["tools"][role]
    boot.keys(tool, ("path", "bytes", "sha256"), "independent tool pin")
    expected = check_pin(ident(tool), 64*MIB if role == "git" else 32*MIB)
    boot.need(admission.policy["host_files"].get(tool["path"]) == expected,
              "tool outside authenticated host closure")
    fd, raw = boot.open_trusted(tool["path"], expected, expected["bytes"])
    try:
        boot.static_elf(raw)
        boot.need(os.fstat(fd).st_mode & 0o111, "tool executable mode")
        del raw
        with tempfile.TemporaryFile(dir=child_work) as inp, tempfile.TemporaryFile(dir=child_work) as out:
            for at in range(0, len(input_bytes), 65536):
                deadline.remaining("transfer")
                chunk = memoryview(input_bytes)[at:at+65536]
                boot.need(inp.write(chunk) == len(chunk), "tool input write")
            deadline.remaining("transfer")
            inp.seek(0)
            def limits():
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                resource.setrlimit(resource.RLIMIT_AS, (768*MIB, 768*MIB))
                resource.setrlimit(resource.RLIMIT_CPU, (45, 55))
                resource.setrlimit(resource.RLIMIT_FSIZE, (filesystem_cap, filesystem_cap))
                resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024))
            admission.check_binding("transfer")
            if git_store is not None:
                git_store.authorize(admission, work, git_work, argv, "index-pack" in argv)
            elif git_work is not None:
                git_work.check(admission, work)
                boot.need(not git_names(git_work.fd, admission.deadline), "exclusive empty Git work namespace")
            if git_store is not None and "index-pack" in argv:
                git_store.output_stage = "launch-attempt"
            deadline.remaining("transfer")
            with subprocess.Popen([tool["path"], *argv], executable="/proc/self/fd/"+str(fd),
                                  stdin=inp, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  cwd=child_work, env=ENV, pass_fds=(fd, *extra_fds, *binding_fds),
                                  start_new_session=True, preexec_fn=limits) as proc:
                err, total = bytearray(), 0
                try:
                    with selectors.DefaultSelector() as sel:
                        sel.register(proc.stdout, selectors.EVENT_READ, "out")
                        sel.register(proc.stderr, selectors.EVENT_READ, "err")
                        while sel.get_map():
                            for key, _ in sel.select(deadline.remaining("transfer")):
                                data = os.read(key.fileobj.fileno(), 65536)
                                if not data:
                                    sel.unregister(key.fileobj)
                                    continue
                                if key.data == "out":
                                    total += len(data)
                                    boot.need(total <= output_cap and out.write(data) == len(data),
                                              "tool stdout bound")
                                else:
                                    boot.need(len(err)+len(data) <= 65536, "tool stderr bound")
                                    err.extend(data)
                    code = proc.wait(timeout=deadline.remaining("transfer"))
                    boot.need(code == 0 or allow_failure, "pinned tool failure")
                    out.seek(0)
                    result = out.read(output_cap+1)
                    boot.need(len(result) == total, "tool output stability")
                    deadline.remaining("transfer")
                    if git_store is not None:
                        if "index-pack" in argv:
                            git_store.accept_outputs(input_bytes, result)
                        else:
                            git_store.check()
                    elif git_work is not None:
                        git_work.check(admission, work)
                        boot.need(not git_names(git_work.fd, admission.deadline), "exclusive empty Git work namespace")
                    deadline.remaining("transfer")
                    return code, result, bytes(err)
                except BaseException:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait(timeout=5)
                    raise
    finally:
        os.close(fd)


def packet(payload):
    boot.need(type(payload) is bytes and 0 < len(payload) <= 65516, "Git packet bound")
    return ("%04x" % (len(payload)+4)).encode("ascii")+payload


def packets(raw):
    at = 0
    while at < len(raw):
        head = raw[at:at+4]
        boot.need(re.fullmatch(rb"[0-9a-f]{4}", head), "Git packet length")
        count = int(head, 16)
        at += 4
        if count == 0:
            yield None
            continue
        boot.need(4 < count <= 65520 and at+count-4 <= len(raw), "Git packet framing")
        yield raw[at:at+count-4]
        at += count-4


def advertised(raw, checkout):
    rows = list(packets(raw))
    boot.need(len(rows) >= 4 and rows[:2] == [b"# service=git-upload-pack\n", None] and
              rows[-1] is None and all(x is not None for x in rows[2:-1]),
              "Git smart HTTP advertisement")
    refs = {}
    for i, row in enumerate(rows[2:-1]):
        # The LF terminates the complete record, including first-ref capabilities.
        boot.need(row.endswith(b"\n") and b"\n" not in row[:-1] and
                  b"\r" not in row, "Git ref framing")
        row = row[:-1]
        if i == 0:
            row, sep, caps = row.partition(b"\0")
            boot.need(sep and re.fullmatch(rb"[!-~]+(?: [!-~]+)*", caps) and
                      b"ofs-delta" in caps.split(b" "), "reviewed Git capability")
        oid, sep, ref = row.partition(b" ")
        boot.need(sep and re.fullmatch(rb"[0-9a-f]{40}", oid) and
                  re.fullmatch(rb"[!-~]+", ref) and ref not in refs, "Git advertised ref")
        refs[ref] = oid
    boot.need(refs.get(b"refs/heads/main") == checkout.encode("ascii"),
              "actual advertised main changed")


def object_inventory(repo):
    boot.keys(repo, ("checkout", "ancestor", "tree", "objects", "zlib_version"), "repository scope")
    boot.need(type(repo["objects"]) is dict and 0 < len(repo["objects"]) <= MAX_OBJECTS and
              boot.hexid(repo["checkout"], 40) and boot.hexid(repo["ancestor"], 40) and
              boot.hexid(repo["tree"], 40) and repo["checkout"] != repo["ancestor"],
              "exact Git object inventory")
    total = 0
    for oid, rec in repo["objects"].items():
        boot.keys(rec, ("type", "bytes", "sha256"), "Git object record")
        boot.need(boot.hexid(oid, 40) and rec["type"] in ("commit", "tree", "blob"),
                  "Git object identity")
        check_pin(ident(rec), MAX_FILE if rec["type"] == "blob" else MIB)
        total += rec["bytes"]
        boot.need(total <= MAX_OBJECT_BYTES, "Git payload ceiling")
    return total


def pack_envelope(pack, repo, *, deadline=None):
    """Bound the SHA-1 PACK envelope, not physical object/delta validity."""
    total = object_inventory(repo)
    boot.need(type(pack) is bytes and 32 <= len(pack) <= MAX_PACK_BYTES and
              len(pack)+8 <= boot.CAPS["git"] and pack[:4] == b"PACK",
              "Git PACK envelope size/magic")
    version = int.from_bytes(pack[4:8], "big")
    count = int.from_bytes(pack[8:12], "big")
    boot.need(version in (2, 3), "Git PACK version")
    boot.need(0 < count <= MAX_OBJECTS and count == len(repo["objects"]),
              "Git PACK approved object count")
    # Each entry needs at least a type/size byte and a zlib stream. This
    # necessary minimum is not a parser for records or their delta bases.
    boot.need(len(pack) >= 32+9*count, "Git PACK record extent")
    # Ordinary SHA-1 checks transport framing only. The pinned collision-aware
    # index-pack/fsck and exact decoded inventory checks remain mandatory.
    boot.need(git_digest(memoryview(pack)[:-20], "sha1", deadline) == pack[-20:],
              "Git PACK trailer checksum")
    # v2 index: magic/version, fanout, SHA-1 names, CRCs, offsets, worst-case
    # large offsets, pack checksum and index checksum. Also bounds v1.
    index_bytes = 8+1024+36*count+40
    file_cap = max(len(pack), index_bytes)
    boot.need(file_cap <= MAX_PACK_BYTES, "Git PACK/index per-file ceiling")
    return {"pack_bytes": len(pack), "index_bytes": index_bytes,
            "object_count": count, "raw_bytes": total, "file_cap": file_cap}


def git_index_plan(recipe, manifest, pack, *, deadline=None):
    """Conservative logical peak reservation; not a hard quota or fit proof."""
    plan = pack_envelope(pack, recipe["repository"], deadline=deadline)
    pool = expected_pool(recipe)
    boot.need(type(manifest) is dict and type(manifest.get("files")) is dict and
              type(manifest.get("directories")) is list and
              all(type(rec) is dict and boot.integer(rec.get("bytes"), 0, 2<<30)
                  for rec in manifest["files"].values()), "Git work budget inventory")
    pool_bytes = sum(rec["bytes"] for rec in pool.values())
    root_bytes = sum(rec["bytes"] for rec in manifest["files"].values())
    entries = len(pool)+len(manifest["files"])+len(manifest["directories"])+4
    # Reserve four files at the actual shared child ceiling (pack/index and
    # one temporary pair), the input spool, stdout/stderr, later batch
    # input/output spools, a normal Git output spool and bare-store metadata.
    # Sum phases conservatively rather than assuming early deletion.
    count = plan["object_count"]
    work_bytes = (4*plan["file_cap"]+plan["pack_bytes"]+4096+65536+
                  plan["raw_bytes"]+128*count+41*count+4*MIB+2*4096)
    work_entries = 32
    boot.need(pool_bytes+root_bytes+work_bytes <= 2<<30 and
              entries+work_entries <= MAX_ENTRIES, "Git combined work/pool/root ceiling")
    plan.update(work_bytes=work_bytes, work_entries=work_entries,
                combined_bytes=pool_bytes+root_bytes+work_bytes,
                combined_entries=entries+work_entries)
    return plan


def object_edges(kind, body):
    if kind == "blob":
        return 0
    if kind == "commit":
        header, sep, _ = body.partition(b"\n\n")
        rows = header.splitlines()
        boot.need(sep and rows and re.fullmatch(rb"tree [0-9a-f]{40}", rows[0]),
                  "Git commit tree")
        parents = [row for row in rows if row.startswith(b"parent ")]
        boot.need(len(parents) <= 16 and len(set(parents)) == len(parents) and
                  all(re.fullmatch(rb"parent [0-9a-f]{40}", row) for row in parents),
                  "Git commit parent ceiling")
        return 1+len(parents)
    at, count, previous, names = 0, 0, None, set()
    while at < len(body):
        end = body.find(b"\0", at, min(at+522, len(body)))
        boot.need(end > at and end+21 <= len(body), "Git tree entry framing")
        mode, sep, name = body[at:end].partition(b" ")
        boot.need(sep and mode in (b"40000", b"100644", b"100755") and
                  re.fullmatch(rb"[A-Za-z0-9_.+@-]{1,255}", name) and
                  name not in (b".", b"..") and name.lower() != b".git",
                  "Git tree literal path/mode")
        order = name+(b"/" if mode == b"40000" else b"")
        boot.need(name not in names and (previous is None or previous < order),
                  "canonical Git tree order")
        names.add(name)
        previous = order
        at = end+21
        count += 1
        boot.need(count <= 200000, "Git tree edge ceiling")
    return count


def parse_object_batch(raw, objects, put, loose_check=None):
    stream = io.BytesIO(raw)
    edges = 0
    for oid, rec in sorted(objects.items()):
        head = stream.readline(128)
        expected = (oid+" "+rec["type"]+" "+str(rec["bytes"])+"\n").encode("ascii")
        boot.need(head == expected, "exact Git cat-file object header")
        body = stream.read(rec["bytes"])
        boot.pin(body, ident(rec))
        framed = (rec["type"]+" "+str(len(body))).encode("ascii")+b"\0"+body
        boot.need(hashlib.sha1(framed).hexdigest() == oid and stream.read(1) == b"\n",
                  "typed Git object identity/framing")
        edges += object_edges(rec["type"], body)
        boot.need(edges <= 200000, "complete Git edge ceiling")
        if loose_check is not None:
            loose_check(oid, framed)
        put(body, ident(rec))
    boot.need(stream.read(1) == b"", "extra Git object bytes")


def verify_git(admission, pool, work, *, work_fd=None):
    admission.check_binding("transfer")
    binding = GitWork(admission, work, work_fd)
    repo = admission.recipe["repository"]
    total = object_inventory(repo)
    boot.need(repo["checkout"] == admission.record["checkout"] and
              repo["ancestor"] == admission.record["ancestor"], "approved Git scope")
    collision = admission.policy["git_collision"]
    boot.keys(collision, ("path", "bytes", "sha256"), "independent SHA1DC test fixture")
    fixture = boot.trusted_bytes(collision["path"], ident(collision), MIB)
    boot.need(fixture, "HOLD: reviewed Git-framed SHA1 collision fixture missing")
    # Verify the actual pinned executable, not a version string or a claimed
    # SHA1DC feature. The fixture must be independently reviewed for Git's
    # typed blob framing; an ordinary raw SHA1 collision is insufficient.
    code, out, err = run_tool(admission, "git", ["hash-object", "-t", "blob", "--stdin"],
                              fixture, 4096, work, allow_failure=True, file_cap=4096,
                              git_work=binding)
    boot.need(code != 0 and not out and b"collision" in err.lower(),
              "HOLD: collision-aware Git negative probe failed")
    ordinary = b"alpha002 synthetic positive hash probe\n"
    code, out, err = run_tool(admission, "git", ["hash-object", "-t", "blob", "--stdin"],
                              ordinary, 4096, work, file_cap=4096, git_work=binding)
    expected = hashlib.sha1(b"blob "+str(len(ordinary)).encode()+b"\0"+ordinary).hexdigest()
    boot.need(out == expected.encode()+b"\n" and not err, "Git positive hash probe")
    raw, headers = admission.transport.request("git", "github.com",
        "/"+REPO+".git/info/refs?service=git-upload-pack", MIB, "transfer")
    boot.need(headers.get(b"content-type") == b"application/x-git-upload-pack-advertisement",
              "actual Git advertisement media")
    advertised(raw, repo["checkout"])
    want = packet(("want "+repo["checkout"]+" ofs-delta\n").encode())+b"0000"+packet(b"done\n")
    pack_raw, headers = admission.transport.request("git", "github.com",
        "/"+REPO+".git/git-upload-pack", 256*MIB, "transfer", body=want,
        media="application/x-git-upload-pack-request")
    boot.need(headers.get(b"content-type") == b"application/x-git-upload-pack-result" and
              pack_raw.startswith(b"0008NAK\nPACK"), "HOLD: unsupported Git pack framing")
    pack = pack_raw[8:]
    plan = git_index_plan(admission.recipe, admission.manifest, pack, deadline=admission.deadline)
    pack_sha256 = git_digest(pack, "sha256", admission.deadline).hex()
    advertisement_sha256 = git_digest(raw, "sha256", admission.deadline).hex()
    del pack_raw
    # No shallow/deepen/filter/sideband/promisor/alternate request, no thin
    # repair and no ambient config. The temporary bare store is exclusive.
    with new_git_store(binding, repo["checkout"]) as store:
        prefix = store.prefix
        def git(args, inp=b"", cap=4*MIB, quiet=True):
            _, out, err = run_tool(admission, "git", prefix+args, inp, cap, work,
                                   file_cap=cap, git_work=binding, git_store=store)
            boot.need(not quiet or not err, "Git unexpected stderr")
            return out
        _, packed, _ = run_tool(admission, "git", prefix+["index-pack", "--strict", "--stdin"],
                                pack, 4096, work, file_cap=plan["file_cap"],
                                git_work=binding, git_store=store)
        del pack
        boot.need(re.fullmatch(rb"pack\t[0-9a-f]{40}\n", packed) and store.indexed,
                  "strict Git pack identity")
        store.check()
        boot.need(git(["fsck", "--strict", "--full", "--no-reflogs", "--no-dangling"]) == b"",
                  "strict complete Git fsck")
        listed = git(["cat-file", "--batch-all-objects",
                      "--batch-check=%(objectname) %(objecttype) %(objectsize)"])
        expected_rows = [(oid+" "+rec["type"]+" "+str(rec["bytes"])).encode()
                         for oid, rec in repo["objects"].items()]
        boot.need(sorted(listed.splitlines()) == sorted(expected_rows),
                  "exact all-object inventory")
        reachable = git(["rev-list", "--objects", "--no-object-names", "HEAD"])
        boot.need(sorted(reachable.splitlines()) ==
                  sorted(oid.encode() for oid in repo["objects"]), "complete reachable history")
        boot.need(git(["rev-parse", "HEAD^{tree}"]) == repo["tree"].encode()+b"\n" and
                  git(["merge-base", "--is-ancestor", repo["ancestor"], repo["checkout"]]) == b"" and
                  git(["rev-parse", "HEAD:"+boot.WORKFLOW]) == boot.WORKFLOW_BLOB.encode()+b"\n",
                  "exact Git tree/ancestor/workflow")
        req = b"".join(oid.encode()+b"\n" for oid in sorted(repo["objects"]))
        batch = git(["cat-file", "--batch"], req, total+128*len(repo["objects"]))
        boot.need(repo["zlib_version"] == zlib.ZLIB_RUNTIME_VERSION,
                  "approved loose-object codec")
        def loose_check(oid, framed):
            path = "repo/.git/objects/"+oid[:2]+"/"+oid[2:]
            expected = admission.manifest["files"][path]
            boot.pin(zlib.compress(framed, level=6), ident(expected))
            boot.need(expected["mode"] == 0o444, "exact loose-object mode")
        store.check()
        parse_object_batch(batch, repo["objects"], pool.put, loose_check)
        # The bootstrap must come from an independently reviewed prior source
        # ancestor too, not from a self-authorizing checkout or mutable copy.
        for module in (boot, sys.modules[__name__]):
            path = "tools/rom/"+Path(module.__file__).name
            entry = git(["ls-tree", repo["checkout"], "--", path])
            boot.need(entry.startswith(b"100644 blob ") and
                      entry == git(["ls-tree", repo["ancestor"], "--", path]),
                      "provider source ancestor identity")
            payload = git(["show", repo["checkout"]+":"+path], cap=MIB)
            boot.need(payload == boot.trusted_bytes(str(Path(module.__file__).resolve()),
                      admission.policy["host_files"][str(Path(module.__file__).resolve())], MIB),
                      "actual installed provider source identity")
    # Pool declaration required by the old staging contract is NOT the
    # independent transport/fsck evidence. Keep actual evidence separately.
    old = boot.canonical({"kind": "alpha002-git-object-evidence", "checkout": repo["checkout"],
        "ancestor": repo["ancestor"], "tree": repo["tree"],
        "objects_sha256": boot.sha(boot.canonical(repo["objects"]))})
    pool.put(old, admission.recipe["git_evidence"])
    return {"pack": packed.decode("ascii").strip(), "pack_sha256": pack_sha256,
            "advertisement_sha256": advertisement_sha256, "inventory_sha256": boot.sha(listed),
            "reachability_sha256": boot.sha(reachable), "raw_objects": len(repo["objects"]),
            "raw_bytes": total, "collision_fixture_sha256": collision["sha256"],
            "git_sha256": admission.policy["tools"]["git"]["sha256"]}


def paragraphs(raw, cap):
    """Strict deb822 field parser (no duplicate fields or ignored paragraphs)."""
    boot.need(type(raw) is bytes and 0 < len(raw) <= cap and b"\0" not in raw and
              b"\r" not in raw, "deb822 byte bound")
    rows = raw.decode("utf-8").split("\n")
    out = {}
    field = None
    for line in rows:
        if not line:
            if out:
                yield out
                out, field = {}, None
            continue
        if line[0] in " \t":
            boot.need(field is not None, "orphan deb822 continuation")
            out[field] += "\n"+line[1:]
        else:
            name, sep, value = line.partition(":")
            field = name.lower()
            boot.need(sep and re.fullmatch(r"[A-Za-z0-9-]+", name) and
                      field not in out, "duplicate or invalid deb822 field")
            out[field] = value.strip()
    if out:
        yield out


def utc_date(value):
    value = email.utils.parsedate_to_datetime(value)
    boot.need(value.tzinfo is not None, "signed release timezone")
    return int(value.timestamp())


def release_index(release, index_path, index_pin, suite, codename, component, now):
    rows = list(paragraphs(release, MIB))
    boot.need(len(rows) == 1, "single signed Release")
    r = rows[0]
    boot.need(r["suite"] == suite and r["codename"] == codename and
              "amd64" in r["architectures"].split() and component in r["components"].split() and
              utc_date(r["date"]) <= now < utc_date(r["valid-until"]),
              "HOLD: signed Release scope or freshness unavailable")
    found = {}
    for line in r["sha256"].splitlines():
        if not line:
            continue
        fields = line.split()
        boot.need(len(fields) == 3 and boot.hexid(fields[0]) and
                  re.fullmatch(r"(?:0|[1-9][0-9]{0,9})", fields[1]),
                  "signed Release SHA256 record")
        path = boot.relative(fields[2])
        boot.need(path not in found, "duplicate signed index path")
        found[path] = {"sha256": fields[0], "bytes": int(fields[1])}
    boot.need(found.get(index_path) == index_pin, "index absent from signed Release")


def selected_package(index, name, package, base_host):
    selected = []
    for row in paragraphs(index, MAX_FILE):
        if (row.get("package"), row.get("version"), row.get("architecture")) == (
                name, package["version"], package["arch"]):
            selected.append(row)
            boot.need(len(selected) == 1, "ambiguous package index record")
    boot.need(len(selected) == 1, "package absent from authenticated index")
    row = selected[0]
    filename = boot.relative(row["filename"])
    boot.need(filename.startswith("pool/") and filename.endswith(".deb") and
              re.fullmatch(r"(?:0|[1-9][0-9]{0,9})", row["size"]) and
              {"bytes": int(row["size"]), "sha256": row["sha256"]} == package["archive"] and
              package["url"] == "https://"+base_host+"/ubuntu/"+filename,
              "signed package Filename/size/hash mismatch")
    return filename


def inflate(raw, kind, cap, zstd=None):
    boot.need(type(raw) is bytes and len(raw) <= MAX_FILE and boot.integer(cap, 1, MAX_FILE),
              "compressed input bound")
    if kind == "zst":
        boot.need(zstd is not None, "HOLD: pinned static zstd unavailable")
        result = zstd(raw, cap)
        boot.need(type(result) is bytes and len(result) <= cap, "zstd output ceiling")
        return result
    if kind == "xz":
        d = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=64*MIB)
        result = d.decompress(raw, max_length=cap+1)
        boot.need(d.eof and not d.unused_data and len(result) <= cap, "xz stream/expansion bound")
        return result
    if kind == "gz":
        d = zlib.decompressobj(16+zlib.MAX_WBITS)
        result = d.decompress(raw, cap+1)
        boot.need(d.eof and not d.unused_data and not d.unconsumed_tail and len(result) <= cap,
                  "gzip stream/expansion bound")
        return result
    raise ValueError("unsupported archive compression")


def deb_ar(raw):
    boot.need(type(raw) is bytes and raw.startswith(b"!<arch>\n") and len(raw) <= MAX_FILE,
              "Debian archive framing")
    at, entries = 8, {}
    while at < len(raw):
        head = raw[at:at+60]
        boot.need(len(head) == 60 and head[58:] == b"\x60\n", "ar header")
        name = head[:16].decode("ascii").rstrip()
        if name.endswith("/"):
            name = name[:-1]
        size = head[48:58].strip()
        boot.need(name not in entries and re.fullmatch(
            r"debian-binary|(?:control|data)\.tar\.(?:xz|gz|zst)", name) and
            re.fullmatch(rb"(?:0|[1-9][0-9]{0,9})", size), "ar member identity")
        count = int(size)
        at += 60
        boot.need(at+count <= len(raw), "ar member extent")
        entries[name] = raw[at:at+count]
        at += count
        if count & 1:
            boot.need(raw[at:at+1] == b"\n", "ar padding")
            at += 1
    boot.need(len(entries) == 3 and list(entries)[0] == "debian-binary" and
              entries["debian-binary"] == b"2.0\n" and
              list(entries)[1].startswith("control.") and list(entries)[2].startswith("data."),
              "exact Debian archive members")
    return entries


def tar_members(raw, wanted):
    """Read selected regular bytes only. Never extract paths or run scripts."""
    boot.need(type(raw) is bytes and 0 < len(raw) <= MAX_FILE and
              type(wanted) is set and len(wanted) <= MAX_OBJECTS, "member selection")
    result, seen, directories = {}, set(), set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for entry in archive:
            name = entry.name
            if name in (".", "./") and entry.isdir():
                continue
            if name.startswith("./"):
                name = name[2:]
            if entry.isdir():
                name = name.rstrip("/")
            boot.relative(name)
            boot.need(name not in seen and len(seen) < MAX_ENTRIES and
                      not entry.pax_headers and not getattr(entry, "sparse", None) and
                      (entry.isfile() or entry.isdir() or entry.issym() or entry.islnk()),
                      "unexpected archive member type/path")
            seen.add(name)
            if entry.isdir():
                directories.add(name)
            if name in wanted:
                boot.need(entry.isfile() and entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and
                          boot.integer(entry.size, 0, MAX_FILE), "selected member not regular")
                with archive.extractfile(entry) as stream:
                    value = stream.read(entry.size+1)
                boot.need(len(value) == entry.size, "truncated archive member")
                result[name] = value
    boot.need(set(result) == wanted, "missing selected archive member")
    for name in wanted:
        parts = name.split("/")
        boot.need(all("/".join(parts[:i]) not in seen or "/".join(parts[:i]) in directories
                      for i in range(1, len(parts))), "selected member has non-directory ancestor")
    return result


def verified_signature(status, fingerprint):
    """Check actual gpgv status (successful process exit checked by caller)."""
    boot.need(type(status) is bytes and len(status) <= 65536 and
              re.fullmatch(r"[0-9A-F]{40}", fingerprint), "signature status bound")
    statuses = [line.split() for line in status.splitlines() if line.startswith(b"[GNUPG:] ")]
    valid = [line for line in statuses if len(line) >= 3 and line[1] == b"VALIDSIG"]
    boot.need(len(valid) == 1 and len(valid[0]) in (11, 12) and
              valid[0][2] == fingerprint.encode() and valid[0][9] in (b"8", b"9", b"10") and
              sum(line[1] == b"NEWSIG" for line in statuses if len(line) >= 2) == 1 and
              not any(line[1] in (b"BADSIG", b"ERRSIG", b"NO_PUBKEY", b"EXPSIG",
                  b"EXPKEYSIG", b"REVKEYSIG", b"KEYEXPIRED", b"SIGEXPIRED")
                  for line in statuses if len(line) >= 2), "actual trusted Ubuntu signature")


def verify_ubuntu(admission, pool, work, name):
    admission.check_binding("transfer")
    recipe = admission.recipe
    package = recipe["packages"][name]
    external = admission.policy["ubuntu"][name]
    boot.keys(external, ("host", "suite", "codename", "component", "index_path",
                         "keyring_path", "signing_fingerprint", "license_member"),
              "independent Ubuntu acquisition policy")
    host, archive_path = package_url(package["url"])
    boot.need(host == external["host"] and
              all(re.fullmatch(r"[a-z0-9-]+", external[k]) for k in ("suite", "codename", "component")) and
              re.fullmatch(r"[0-9A-F]{40}", external["signing_fingerprint"]) and
              package["arch"] in ("amd64", "all"), "approved Ubuntu origin/signing identity")
    idx_path = boot.relative(external["index_path"])
    boot.need(re.fullmatch(re.escape(external["component"])+r"/binary-amd64/Packages\.(?:xz|gz|zst)",
                           idx_path), "exact signed index path")
    root = "/ubuntu/dists/"+external["suite"]+"/"
    def get(path, pin):
        check_pin(pin)
        raw, _ = admission.transport.request("ubuntu", host, path, max(1, pin["bytes"]), "transfer")
        boot.pin(raw, pin)
        return raw
    # Independent local keyring, NOT downloaded from the package or approved by
    # the same untrusted Release. Verify its actual bytes before gpgv.
    keypin = package["keyring"]
    boot.need(admission.policy["host_files"].get(external["keyring_path"]) == keypin,
              "HOLD: independently anchored Ubuntu keyring absent")
    keyfd, keyraw = boot.open_trusted(external["keyring_path"], keypin, MIB)
    try:
        pool.put(keyraw, keypin)
        signed = get(root+"InRelease", package["release"])
        admission.check_binding("transfer")
        with tempfile.TemporaryDirectory(prefix="alpha002-gpg-",
                dir="/proc/self/fd/"+str(admission.directory_fd("work_dir"))) as home:
            _, clear, status = run_tool(admission, "gpgv",
                ["--homedir", home, "--keyring", "/proc/self/fd/"+str(keyfd),
                 "--status-fd", "2", "--output", "-", "-"], signed, MIB, work,
                extra_fds=(keyfd,), file_cap=MIB)
        verified_signature(status, external["signing_fingerprint"])
    finally:
        os.close(keyfd)
    release_index(clear, idx_path, package["index"], external["suite"], external["codename"],
                  external["component"], int(time.time()))
    pool.put(signed, package["release"])
    idx = get(root+idx_path, package["index"])
    def zstd(raw, cap):
        _, out, err = run_tool(admission, "zstd", ["-d", "-c", "--no-progress"], raw, cap, work,
                               file_cap=cap)
        boot.need(not err, "zstd unexpected stderr")
        return out
    index = inflate(idx, idx_path.rsplit(".", 1)[1], MAX_FILE, zstd)
    selected_package(index, name, package, host)
    pool.put(idx, package["index"])
    del index, idx
    archive = get(archive_path, package["archive"])
    ar = deb_ar(archive)
    control_name, data_name = list(ar)[1:]
    control = tar_members(inflate(ar.pop(control_name), control_name.rsplit(".", 1)[1],
                                  8*MIB, zstd), {"control"})
    rows = list(paragraphs(control["control"], MIB))
    boot.need(len(rows) == 1 and
              (rows[0]["package"], rows[0]["version"], rows[0]["architecture"]) ==
              (name, package["version"], package["arch"]), "actual archive control identity")
    selected, installed = {}, {}
    for group in ("runtime", "host", "build"):
        for path, rec in recipe[group].items():
            if rec["origin"] == "ubuntu-member" and rec["package"] == name:
                member = boot.relative(rec["locator"])
                expected = ident(rec)
                boot.need(selected.setdefault(member, expected) == expected, "member alias pin")
                if group in ("host", "build"):
                    installed[path] = member
    boot.need(selected, "unused package")
    license_name = boot.relative(external["license_member"])
    wanted = set(selected)|{license_name}
    content = tar_members(inflate(ar.pop(data_name), data_name.rsplit(".", 1)[1],
                                  MAX_FILE, zstd), wanted)
    boot.pin(content[license_name], package["license"])
    for member, expected in selected.items():
        boot.pin(content[member], expected)
    pool.put(archive, package["archive"])
    del archive
    pool.put(content[license_name], package["license"])
    for member, expected in selected.items():
        pool.put(content[member], expected)
    for path, member in installed.items():
        boot.need(boot.trusted_bytes(path, selected[member]) == content[member],
                  "installed host/build member provenance")
    old = boot.canonical({"kind": "alpha002-ubuntu-member-evidence", "package": name,
        **{k: package[k] for k in ("version", "arch", "url", "archive", "release", "index",
                                  "keyring", "license")}, "members": selected})
    pool.put(old, package["evidence"])
    admission.acquisition_evidence["ubuntu:"+name+":gpg-status"] = status
    return {"signed_release_sha256": boot.sha(signed), "clear_release_sha256": boot.sha(clear),
            "gpg_status_sha256": boot.sha(status), "signing_fingerprint": external["signing_fingerprint"],
            "index_sha256": package["index"]["sha256"], "archive_sha256": package["archive"]["sha256"],
            "selected_members": selected, "installed": installed,
            "license_sha256": package["license"]["sha256"]}


def collect_runner(admission, pool):
    recipe = admission.recipe
    runner = {}
    for group in ("runtime", "host", "build"):
        for path, rec in recipe[group].items():
            if rec["origin"] != "runner-file":
                continue
            locator, expected = boot.absolute(rec["locator"]), ident(rec)
            boot.need(rec["package"] is None and (group == "runtime" or path == locator) and
                      runner.setdefault(locator, expected) == expected and
                      admission.policy["host_files"].get(locator) == expected,
                      "independently pinned actual runner file")
            admission.check_binding("transfer")
            pool.put(boot.trusted_bytes(locator, expected), expected)
    old = boot.canonical({"kind": "alpha002-runner-file-evidence",
                          "image": recipe["runner_image"], "files": runner})
    pool.put(old, recipe["runner_evidence"])
    return runner


def acquire(admission, pool_path, work):
    """Produce verified subset of the existing pool and private evidence.

    No success/permission marker. Observer output, effective loader policy,
    build evidence, reviewed configuration and full independent provider
    proofs still require their separately authorized producers. Pool is not
    handed to staging; it is incomplete until those exact pins are supplied.
    """
    # Reject foreign objects without reading attributes or closing their FDs.
    boot.need(type(admission) is boot.Admission, "authenticated one-use acquisition")
    pool = None
    primary = None
    try:
        # From here the actual Admission's retained FDs are our lifetime
        # responsibility, even if eligibility is already denied.
        boot.need(admission.record is not None and not admission.failed and
                  admission.transport is not None and not admission.transport.budget.failed and
                  not admission.acquisition_started, "authenticated one-use acquisition")
        admission.acquisition_started = True
        admission.check_binding("transfer")
        boot.need(str(work) == admission.policy["work_dir"] and
                  str(pool_path) == admission.policy["pool_dir"], "exact admitted acquisition destinations")
        # Admission owns all three descriptors. The pool duplicates its own
        # descriptor; GitWork borrows the retained work descriptor.
        fd = admission.directory_fd("work_dir")
        pfd = admission.directory_fd("pool_dir")
        v = os.fstatvfs(fd)
        boot.need(v.f_frsize == admission._fit["peaks"]["block_bytes"] and
                  v.f_bavail*v.f_frsize >= 4<<30 and v.f_favail >= 50000,
                  "initial storage/inode floor and admitted block size")
        # Both installed provider source identities must already match the
        # independently reviewed path/object declarations before acquisition.
        # Actual Git ancestry/byte equality is still verified by verify_git.
        paths = boot.provider_paths(admission.policy, admission._fit)
        for module, name in ((boot, "alpha002_provider_bootstrap.py"),
                             (sys.modules[__name__], "alpha002_provider_acquisition.py")):
            oid = admission._fit["paths"]["tools/rom/"+name][1]
            installed = str(Path(module.__file__).resolve())
            expected = ident(admission.recipe["repository"]["objects"][oid])
            boot.need(installed == paths[name] and expected == admission.policy["host_files"][installed],
                      "preflight installed provider source declaration")
            boot.trusted_bytes(installed, expected, MIB)
        startup_files = recheck_loaded(admission)
        admission.acquisition_evidence = {}
        pool = PoolWriter(pool_path, admission.recipe, admission.deadline,
                          fd=pfd, guard=admission.check_binding)
        manifest = admission.manifest
        boot.need(len(pool.expected)+len(manifest["files"])+len(manifest["directories"])+4
                  <= MAX_ENTRIES and
                  sum(x["bytes"] for x in pool.expected.values())+
                  sum(x["bytes"] for x in manifest["files"].values()) <= 2<<30,
                  "combined pool/root ceiling")
        for path, raw in admission.config_inputs.items():
            rec = admission.recipe["runtime"][path]
            boot.need(rec["origin"] == "reviewed-config" and rec["locator"] == path and
                      rec["package"] is None, "approved config input")
            pool.put(raw, ident(rec))
        boot.need(set(admission.recipe["packages"]) == set(admission.policy["ubuntu"]) and
                  len(admission.recipe["packages"]) <= 128, "exact Ubuntu selection")
        git = verify_git(admission, pool, work, work_fd=fd)
        packages = {name: verify_ubuntu(admission, pool, work, name)
                    for name in sorted(admission.recipe["packages"])}
        runner = collect_runner(admission, pool)
        missing = pool.missing()
        loaded = recheck_loaded(admission)
        admission.check_binding("transfer")
        budget = admission.transport.budget
        boot.need(budget.requests == len(admission.transport.schedule) and
                  budget.api_requests == 10, "complete exact request schedule")
        return {"kind": "private-acquisition-evidence-not-runtime-authority",
                "scope_sha256": boot.sha(boot.canonical(admission.record)),
                "recipe_sha256": boot.sha(admission.recipe_raw),
                "manifest_sha256": boot.sha(admission.manifest_raw),
                "ancestor": admission.record["ancestor"], "git": git, "ubuntu": packages,
                "runner_files": runner, "startup_files": startup_files,
                "final_loaded_files": loaded, "pool_missing": missing,
                "request_ledger": list(admission.transport.ledger),
                "private_evidence": {k: boot.identity(v) for k, v in admission.acquisition_evidence.items()},
                "api_bytes": {key: boot.identity(raw) for key, raw in admission.api_evidence.items()},
                "transport": dict(budget.used), "api_requests": budget.api_requests,
                "job_started_unix": admission.deadline.job_started_unix,
                "setup_wall_ns": admission.deadline.setup_wall_ns,
                "setup_mono_ns": admission.deadline.setup_mono_ns,
                "start_ns": admission.deadline.origin_ns,
                "deadline_ns": admission.deadline.end_ns, "production_authorized": False}
    except BaseException as exc:
        primary = exc
        admission.poison(exc)
        raise
    finally:
        try:
            if pool is not None:
                pool.close()
        except BaseException as exc:
            if primary is None:
                primary = exc
                admission.poison(exc)
                raise
            admission.poison(primary)
            if hasattr(primary, "add_note"):
                primary.add_note("pool descriptor close incomplete")
        finally:
            try:
                admission.close()
            except BaseException:
                if primary is None:
                    raise
                if hasattr(primary, "add_note"):
                    primary.add_note("admission descriptor close incomplete")
