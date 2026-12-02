# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Synthetic fixture definitions only: no network, sudo, Git, build or renderer.

The positive fixture uses invented ELF/data/package evidence, never actual
runtime qualification. The exact disabled workflow is read as source data.
"""
import contextlib
import copy
import hashlib
import os
from pathlib import Path
import struct
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import zlib

import alpha002_boundary as b
import alpha002_inputs as safe
import alpha002_git_closure as git
import alpha002_dependency_closure as deps
import alpha002_provision as p

ROOT = Path(__file__).resolve().parents[2]


def static_elf(kind=2):
    raw = bytearray(120)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", raw, 16, kind, 62, 1)
    struct.pack_into("<Q", raw, 32, 64)
    struct.pack_into("<HHH", raw, 52, 64, 56, 1)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, 0x400000, 0,
                     len(raw), len(raw), 4096)
    return bytes(raw)


def dynamic_elf(needed=(), soname=None, interp=None):
    raw = bytearray(1024)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", raw, 16, 3, 62, 1)
    struct.pack_into("<Q", raw, 32, 64)
    struct.pack_into("<HHH", raw, 52, 64, 56, 3 if interp else 2)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, 0x400000, 0,
                     len(raw), len(raw), 4096)
    strings = bytearray(b"\0")
    tags = []
    for tag, names in ((1, needed), (14, [soname] if soname else [])):
        for name in names:
            tags.append((tag, len(strings)))
            strings.extend(name.encode("ascii")+b"\0")
    tags.extend(((5, 0x400000+768), (10, len(strings)), (0, 0)))
    size = 16*len(tags)
    struct.pack_into("<IIQQQQQQ", raw, 120, 2, 4, 256, 0x400100, 0, size, size, 8)
    for i, (tag, val) in enumerate(tags):
        struct.pack_into("<qQ", raw, 256+16*i, tag, val)
    if interp:
        text = interp.encode("ascii")+b"\0"
        raw[640:640+len(text)] = text
        struct.pack_into("<IIQQQQQQ", raw, 176, 3, 4, 640, 0x400280, 0,
                         len(text), len(text), 1)
    raw[768:768+len(strings)] = strings
    return bytes(raw)


def commit(tree, parent=None, msg=b"synthetic"):
    # Split the fictitious identity to avoid a literal email in the source.
    who = b"Fixture <fixture" + b"@" + b"example.invalid> 1 +0000\n"
    return (b"tree "+tree.encode()+b"\n" +
            (b"parent "+parent.encode()+b"\n" if parent else b"") +
            b"author "+who+b"committer "+who+b"\n"+msg+b"\n")


class Fixture:
    def __init__(self, directory):
        self.pool = directory/"pool"
        self.parent = directory/"stage"
        self.pool.mkdir(mode=0o700)
        self.parent.mkdir(mode=0o700)
        self.objects = {}
        self.payloads = {}
        self.paths = {}
        self.tracked = {}
        for name in p.REQUIRED_SOURCE:
            raw = (ROOT/name).read_bytes() if name == p.WORKFLOW else (
                b"synthetic source "+name.encode())
            self.tracked[name] = raw
            self.paths[name] = self.object("blob", raw)
        self.tracked["empty.txt"] = b""
        self.paths["empty.txt"] = self.object("blob", b"")
        tree = self.tree(self.paths)
        ancestor = self.object("commit", commit(tree))
        checkout = self.object("commit", commit(tree, ancestor, b"successor"))
        self.repository = {"checkout": checkout, "ancestor": ancestor, "tree": tree,
                           "objects": self.objects, "zlib_version": zlib.ZLIB_RUNTIME_VERSION}
        self.runner = {}
        self.runtime = {}
        self.host = {}
        self.build = {}
        self.roles = {"python": "/usr/bin/python3", "git": "/usr/bin/git",
                      "observer": "/usr/lib/alpha002-observer.so",
                      "rsvg-convert": "/usr/bin/rsvg-convert", "convert": "/usr/bin/convert",
                      "fc-match": "/usr/bin/fc-match", "regular_font": "/fonts/DejaVuSans.ttf",
                      "bold_font": "/fonts/DejaVuSans-Bold.ttf"}
        self.worker_data, self.host_data, self.build_data = {}, {}, {}
        for role, path in self.roles.items():
            if role in ("regular_font", "bold_font"):
                continue
            raw = dynamic_elf(("libfontconfig.so.1",)) if role == "observer" else static_elf()
            self.runtime[path[1:]] = self.source(raw, path[1:] if role == "observer" else path,
                "observer-output" if role == "observer" else "runner-file")
            self.worker_data[path] = raw
        lib = "/usr/lib/libfontconfig.so.1"
        self.worker_data[lib] = dynamic_elf(soname="libfontconfig.so.1")
        self.runtime[lib[1:]] = self.source(self.worker_data[lib], lib)
        # Synthetic package provenance: bytes and statements are fake fixtures,
        # never signatures or evidence of actual upstream package extraction.
        package = {"version": "2.37-8", "arch": "all",
                   "url": "https://archive.ubuntu.com/ubuntu/pool/main/f/fonts-dejavu/synthetic.deb"}
        for key in ("archive", "release", "index", "keyring", "license"):
            package[key] = self.store(("synthetic "+key).encode())
        members = {}
        for role in ("regular_font", "bold_font"):
            path = self.roles[role]
            raw = b"\0\x01\0\0"+role.encode()
            member = "usr/share/fonts/"+path.rsplit("/", 1)[-1]
            rec = self.source(raw, member, "ubuntu-member", "fonts-dejavu-core")
            self.runtime[path[1:]] = rec
            self.worker_data[path] = raw
            members[member] = p.ident(rec)
        package["evidence"] = self.store(b.canonical_bytes({
            "kind": "alpha002-ubuntu-member-evidence", "package": "fonts-dejavu-core",
            **package, "members": members}))
        self.packages = {"fonts-dejavu-core": package}
        config = "/etc/alpha002-fontconfig.xml"
        raw = b"<fontconfig><dir>@FONT_DIR@</dir><cachedir>@CACHE_DIR@</cachedir></fontconfig>"
        self.worker_data[config] = raw
        self.runtime[config[1:]] = self.source(raw, config[1:], "reviewed-config")
        policy = "/"+p.MAGICK_POLICY
        self.worker_data[policy] = p.POLICY
        self.runtime[policy[1:]] = self.source(p.POLICY, policy[1:], "reviewed-config")
        plus_lib = "/usr/lib/libstdc++.so.6"
        self.worker_data[plus_lib] = dynamic_elf(soname="libstdc++.so.6")
        self.runtime[plus_lib[1:]] = self.source(self.worker_data[plus_lib], plus_lib)
        self.host_roles = {"python": "/usr/bin/python3", "strace": "/usr/bin/strace",
                           "seccomp": "/usr/lib/x86_64-linux-gnu/libseccomp.so.2.5.5"}
        for path in self.host_roles.values():
            self.host_data[path] = static_elf(3 if path.endswith(".5") else 2)
            self.host[path] = self.source(self.host_data[path], path)
        self.observer = {"compiler": "/usr/bin/gcc", "linker": "/usr/bin/ld",
                         "pkg_config": "/usr/bin/pkg-config", "output": self.roles["observer"]}
        for path in (self.observer["compiler"], self.observer["linker"], self.observer["pkg_config"],
                     *p.BUILD_REQUIRED):
            raw = static_elf() if path.startswith("/usr/bin/") else b"synthetic header or pc"
            self.build_data[path] = raw
            self.build[path] = self.source(raw, path)
        self.observer["argv"] = [self.observer["compiler"], "-std=c11", "-fPIC", "-shared",
            "-O2", "-Wall", "-Wextra", "-Werror", "-Wl,-z,relro,-z,now,-z,defs",
            "-I/usr/include", "-I/usr/include/cairo", "-I/usr/include/fontconfig",
            "-I/usr/include/pango-1.0", "/repo/"+p.OBSERVER_SOURCE,
            "-lpangocairo-1.0", "-lpangoft2-1.0", "-lfontconfig", "-ldl",
            "-o", self.observer["output"]]
        source = self.objects[self.paths[p.OBSERVER_SOURCE]]["sha256"]
        binary = self.runtime[self.roles["observer"][1:]]["sha256"]
        self.observer["evidence"] = self.store(b.canonical_bytes({
            "kind": "alpha002-observer-build-evidence", "source_sha256": source,
            "binary_sha256": binary, "abi": "x86_64-linux-gnu", "argv": self.observer["argv"],
            "inputs_sha256": safe.canonical(self.build), "exit": 0}))
        rr = {k: self.roles[k] for k in ("convert", "rsvg-convert", "fc-match")}
        rr.update({"DejaVuSans.ttf": self.roles["regular_font"],
                   "DejaVuSans-Bold.ttf": self.roles["bold_font"], "fontconfig": config})
        render_paths = set(rr.values()) | {self.roles["observer"], lib, policy, plus_lib}
        closure = {"schema": 1, "roles": rr,
                   "files": {x: p.ident(self.runtime[x[1:]]) for x in render_paths}}
        environment = {"schema": 2, "kind": "alpha002-owner-render-environment",
            "source_commit": ancestor, "tools": {k: self.runtime[rr[k][1:]]["sha256"]
            for k in ("convert", "rsvg-convert", "fc-match")}, "fonts": {
            k: self.runtime[rr[k][1:]]["sha256"] for k in ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf")},
            "closure_sha256": safe.canonical(closure),
            "adapter_sha256": self.objects[self.paths["tools/rom/alpha002_render.py"]]["sha256"]}
        configs = {"inputs/environment.json": environment, "inputs/closure.json": closure,
            "inputs/observer-build.json": {"schema": 1, "kind": "alpha002-pango-observer-build",
             "source_sha256": source, "binary_sha256": binary, "abi": "x86_64-linux-gnu",
             "build_evidence_sha256": self.observer["evidence"]["sha256"]},
            "inputs/public-log-review.json": {"kind": "owner-public-preview-log-review",
             "checkout": checkout, "issuer_id": 155229451, "public_log_approved": True,
             "distribution_approved": False, "retention_until_unix": 2000000000,
             "outputs": ["sleep-en.pgm", "sleep-preview.png", "sleep-normalized.svg"]}}
        for name, value in configs.items():
            self.runtime[name] = self.source(b.canonical_bytes(value), name, "reviewed-config")
        worker_graph = self.graph(self.worker_data)
        worker_graph["roots"] = sorted([*self.roles.values(), config])
        worker_graph["nodes"][self.roles["observer"]]["needed"] = {"libfontconfig.so.1": lib}
        worker_graph["nodes"][self.roles["convert"]]["extra"] = [policy, plus_lib]
        build_graph = self.graph(self.build_data)
        build_graph["roots"] = sorted(self.observer[k] for k in ("compiler", "linker", "pkg_config"))
        build_graph["nodes"][self.observer["compiler"]]["extra"] = sorted(
            path for path in p.BUILD_REQUIRED if path.endswith(".h"))
        build_graph["nodes"][self.observer["pkg_config"]]["extra"] = sorted(
            path for path in p.BUILD_REQUIRED if path.endswith(".pc"))
        self.recipe = {"schema": 1, "kind": "alpha002-preview-provisioning",
            "runner_image": "20000101.1.1", "repository": self.repository,
            "packages": self.packages, "runtime": self.runtime, "host": self.host,
            "build": self.build, "observer": self.observer, "limits": dict(p.LIMITS),
            "graphs": {"worker": worker_graph, "host": self.graph(self.host_data),
                       "build": build_graph},
            "runner_evidence": self.store(b.canonical_bytes({
                "kind": "alpha002-runner-file-evidence", "image": "20000101.1.1",
                "files": self.runner})),
            "git_evidence": self.store(b.canonical_bytes({"kind": "alpha002-git-object-evidence",
                "checkout": checkout, "ancestor": ancestor, "tree": tree,
                "objects_sha256": safe.canonical(self.objects)}))}
        self.files = {path: {**p.ident(rec), "mode": 0o555 if "/"+path in
                      {self.roles[k] for k in ("python", "git", "convert", "rsvg-convert", "fc-match")}
                      else 0o644 if path.startswith("fonts/") else 0o444}
                      for path, rec in self.runtime.items()}
        self.files.update({"repo/"+name: {**git.identity(raw), "mode": 0o444}
                           for name, raw in self.tracked.items()})
        for oid, rec in self.objects.items():
            raw = self.payloads[rec["sha256"]]
            packed = zlib.compress(git.framed(rec["type"], raw), 6)
            self.files[git.object_path(oid)] = {**git.identity(packed), "mode": 0o444}
        for name, raw in (("repo/.git/HEAD", (checkout+"\n").encode()),
                          ("repo/.git/config", git.CONFIG), (p.MOUNT, b"")):
            self.files[name] = {**git.identity(raw), "mode": 0o444}
        dirs = p.parents(set(self.files) | set(git.EMPTY_DIRS)) | set(git.EMPTY_DIRS) | {
            "scratch", "proc", "dev"}
        self.manifest = {"schema": 1, "files": self.files, "directories": sorted(dirs),
                         "worker_roles": self.roles, "host_files": {
                             k: p.ident(v) for k, v in self.host.items()},
                         "host_tools": {role: {"path": path, **p.ident(self.host[path])}
                                        for role, path in self.host_roles.items()}}

    def store(self, raw):
        rec = git.identity(raw)
        self.payloads[rec["sha256"]] = raw
        dest = self.pool/rec["sha256"]
        if not dest.exists():
            dest.write_bytes(raw)
            dest.chmod(0o400)
        return rec

    def object(self, kind, raw):
        ident = hashlib.sha1(git.framed(kind, raw)).hexdigest()
        self.objects[ident] = {"type": kind, **self.store(raw)}
        return ident

    def tree(self, paths):
        entries = []
        groups = {}
        for name, oid in paths.items():
            first, sep, rest = name.partition("/")
            if sep:
                groups.setdefault(first, {})[rest] = oid
            else:
                entries.append((first, "100644", oid))
        entries.extend((name, "40000", self.tree(values)) for name, values in groups.items())
        raw = b"".join((mode+" "+name).encode()+b"\0"+bytes.fromhex(oid)
            for name, mode, oid in sorted(entries, key=lambda row: row[0]+("/" if row[1]=="40000" else "")))
        return self.object("tree", raw)

    def source(self, raw, locator, origin="runner-file", package=None):
        entry = self.store(raw)
        if origin == "runner-file":
            self.runner[locator] = entry
        return {**entry, "locator": locator, "origin": origin, "package": package}

    @staticmethod
    def graph(data):
        return {"roots": sorted(data), "nodes": {name: {
            "elf": deps.elf(raw), "needed": {}, "extra": []} for name, raw in data.items()}}

    def parameters(self):
        recipe = b.canonical_bytes(self.recipe)
        manifest = b.canonical_bytes(self.manifest)
        approved = {"recipe_sha256": b.sha(recipe), "manifest_sha256": b.sha(manifest),
            "checkout": self.repository["checkout"], "ancestor": self.repository["ancestor"],
            "workflow_blob": p.WORKFLOW_BLOB, "run_id": 1, "job_id": 2, "attempt": 1}
        return recipe, manifest, approved

    @contextlib.contextmanager
    def stage(self, parameters=None):
        # Space counters are explicitly synthetic, so pure CI does not need
        # the operational runner quota. Real file operations remain local.
        v = SimpleNamespace(f_frsize=4096, f_bavail=2000000, f_favail=100000)
        with patch.object(p.os, "statvfs", return_value=v):
            with p._stage_verified(*(parameters or self.parameters()), self.pool, self.parent,
                                   time.monotonic_ns()+30*10**9) as root:
                yield root

    def check_runtime(self):
        pool = SimpleNamespace(load=lambda rec: self.payloads[rec["sha256"]])
        return p.runtime_checks(self.recipe, self.manifest,
            {path: ("100644", oid) for path, oid in self.paths.items()}, pool, lambda: None)


class ProvisionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.f = Fixture(Path(self.tmp.name))

    def rejected(self):
        with self.assertRaises((ValueError, OSError)):
            with self.f.stage():
                self.fail("unexpected staging")
        self.assertEqual(list(self.f.parent.iterdir()), [])

    def test_live_entrypoint_always_denies(self):
        with self.assertRaisesRegex(ValueError, "HOLD"):
            p.official_preview(self.f.parameters(), approved=True)

    def test_deterministic_full_synthetic_staging_and_cleanup(self):
        expected = self.f.manifest
        for _ in range(2):
            with self.f.stage() as root:
                p.verify_staged(root, expected, lambda: None)
                self.assertEqual((root/"repo/empty.txt").read_bytes(), b"")
                self.assertEqual((root/"repo/.git/config").read_bytes(), git.CONFIG)
                self.assertEqual((root/"repo/.git/HEAD").read_text(), self.f.repository["checkout"]+"\n")
                self.assertEqual((root/p.MOUNT).read_bytes(), b"")
                self.assertEqual(root.stat().st_mode & 0o777, 0o755)
            self.assertEqual(list(self.f.parent.iterdir()), [])

    def test_unapproved_recipe_and_manifest(self):
        recipe, manifest, approval = self.f.parameters()
        for raw, other in ((recipe+b"\n", manifest), (recipe, manifest+b"\n")):
            with self.subTest(raw=len(raw)), self.assertRaises(ValueError):
                p.bindings(raw, other, approval)

    def test_wrong_attempt_or_workflow_pin(self):
        recipe, manifest, approval = self.f.parameters()
        for key, value in (("attempt", True), ("attempt", 2), ("workflow_blob", "0"*40),
                           ("ancestor", approval["checkout"]), ("job_id", False)):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                p.bindings(recipe, manifest, dict(approval, **{key: value}))

    def test_duplicate_json_and_missing_pins(self):
        recipe, manifest, approval = self.f.parameters()
        raw = b'{"schema":1,"schema":1}'
        with self.assertRaises(ValueError):
            p.bindings(raw, manifest, dict(approval, recipe_sha256=b.sha(raw)))
        self.f.recipe["runner_evidence"] = None
        self.rejected()

    def test_package_origin_and_version_fail_closed(self):
        package = self.f.packages["fonts-dejavu-core"]
        original = copy.deepcopy(package)
        for key, value in (("url", "https://example.invalid/file.deb"),
                           ("url", "https://archive.ubuntu.com/ubuntu/pool/../file.deb"),
                           ("arch", "armhf"), ("version", None), ("release", None)):
            package.clear()
            package.update(original, **{key: value})
            with self.subTest(key=key), self.assertRaises(ValueError):
                p.package_pins(self.f.packages)

    def test_missing_package_evidence_payload(self):
        rec = self.f.packages["fonts-dejavu-core"]["release"]
        (self.f.pool/rec["sha256"]).unlink()
        self.rejected()

    def test_extra_pool_file(self):
        (self.f.pool/"unexpected").write_bytes(b"bad")
        self.rejected()

    def test_mutated_input_bytes(self):
        file = self.f.pool/self.f.runtime["fonts/DejaVuSans.ttf"]["sha256"]
        file.chmod(0o600)
        raw = file.read_bytes()
        file.write_bytes(bytes([raw[0]^1])+raw[1:])
        file.chmod(0o400)
        self.rejected()

    def test_symlink_or_hardlink_pool_input(self):
        digest = self.f.runtime["fonts/DejaVuSans.ttf"]["sha256"]
        dest = self.f.pool/digest
        raw = dest.read_bytes()
        outside = self.f.pool.parent/"outside"
        outside.write_bytes(raw)
        outside.chmod(0o400)
        dest.unlink()
        dest.symlink_to(outside)
        self.rejected()
        dest.unlink()
        os.link(outside, dest)
        self.rejected()

    def test_unverified_local_file_alias(self):
        self.f.host["/usr/bin/strace"]["locator"] = "/usr/bin/other"
        self.rejected()

    def test_root_bounds_and_canonical_paths(self):
        for value in ("../x", "/abs", "a//b", "a/./b"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                git.path(value)
        self.f.files["oversized"] = {"bytes": p.MAX_FILE+1, "sha256": "a"*64, "mode": 0o444}
        self.rejected()

    def test_manifest_extra_file_or_directory(self):
        self.f.manifest["directories"].append("unexpected")
        self.f.manifest["directories"].sort()
        self.rejected()
        self.f.manifest["directories"].remove("unexpected")
        self.f.files["etc/extra"] = {**git.identity(b""), "mode": 0o444}
        self.rejected()

    def test_object_missing_wrong_type_and_extra(self):
        r = copy.deepcopy(self.f.repository)
        load = lambda rec: self.f.payloads[rec["sha256"]]
        del r["objects"][r["ancestor"]]
        with self.assertRaises(ValueError):
            git.closure(r, load, lambda: None)
        r = copy.deepcopy(self.f.repository)
        r["objects"][r["tree"]]["type"] = "blob"
        with self.assertRaises(ValueError):
            git.closure(r, load, lambda: None)
        r = copy.deepcopy(self.f.repository)
        raw = b"unreachable"
        ident = hashlib.sha1(git.framed("blob", raw)).hexdigest()
        pin = self.f.store(raw)
        r["objects"][ident] = {"type": "blob", **pin}
        with self.assertRaisesRegex(ValueError, "reachable"):
            git.closure(r, load, lambda: None)

    def test_git_object_sha256_and_typed_identity(self):
        raw = b"payload"
        rec = {"type": "blob", **git.identity(raw)}
        ident = hashlib.sha1(git.framed("blob", raw)).hexdigest()
        self.assertEqual(git.checked_payload(ident, rec, raw), git.framed("blob", raw))
        for bad_id, bad_rec, data in (("0"*40, rec, raw),
                                      (ident, dict(rec, sha256="0"*64), raw),
                                      (ident, rec, b"payloae")):
            with self.subTest(bad_id=bad_id), self.assertRaises(ValueError):
                git.checked_payload(bad_id, bad_rec, data)

    def test_tree_modes_order_reserved_names(self):
        row = lambda mode, name: mode+b" "+name+b"\0"+b"x"*20
        for raw in (row(b"120000", b"link"), row(b"160000", b"gitlink"),
                    row(b"100644", b".git"), row(b"100644", b"z")+row(b"100644", b"a"),
                    row(b"100644", b"a")*2, b"100644 x\0"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                git.tree_edges(raw)

    def test_ancestor_closure_and_codec(self):
        r = copy.deepcopy(self.f.repository)
        load = lambda rec: self.f.payloads[rec["sha256"]]
        with self.assertRaises(ValueError):
            git.closure(dict(r, ancestor=r["checkout"]), load, lambda: None)
        with self.assertRaises(ValueError):
            git.closure(dict(r, zlib_version="unknown"), load, lambda: None)
        with self.assertRaisesRegex(ValueError, "ancestor source"):
            git.closure(r, load, lambda: None, ("absent.py",))

    def test_elf_needed_loader_and_relocation_shape(self):
        raw = dynamic_elf(("libx.so.1",), interp="/lib64/ld-linux-x86-64.so.2")
        info = deps.elf(raw)
        self.assertEqual(info["needed"], ["libx.so.1"])
        self.assertEqual(info["interp"], "/lib64/ld-linux-x86-64.so.2")
        self.assertFalse(deps.elf(static_elf())["dynamic"])
        with self.assertRaises(ValueError):
            deps.elf(raw[:70])
        malformed = bytearray(raw)
        struct.pack_into("<H", malformed, 18, 40)
        with self.assertRaises(ValueError):
            deps.elf(bytes(malformed))
        reloc = bytearray(128)
        reloc[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HHI", reloc, 16, 1, 62, 1)
        struct.pack_into("<Q", reloc, 40, 64)
        struct.pack_into("<HHHHHH", reloc, 52, 64, 0, 0, 64, 1, 0)
        self.assertEqual(deps.elf(bytes(reloc))["kind"], 1)

    def test_missing_dependency_and_wrong_declared_metadata(self):
        graph = self.f.recipe["graphs"]["worker"]
        node = graph["nodes"][self.f.roles["observer"]]
        node["needed"] = {}
        self.rejected()
        node["needed"] = {"libfontconfig.so.1": "/usr/lib/missing.so"}
        self.rejected()

    def test_unreachable_declared_dependency(self):
        graph = self.f.recipe["graphs"]["worker"]
        graph["roots"].remove("/etc/alpha002-fontconfig.xml")
        self.rejected()

    def test_static_tracer_gate(self):
        # Call the real ELF parser on a dynamic tracer; no tracer executed.
        raw = dynamic_elf()
        info = deps.elf(raw)
        self.assertTrue(info["dynamic"])
        with self.assertRaisesRegex(ValueError, "static pinned tracer"):
            p.require_static_tracer(info)
        p.require_static_tracer(deps.elf(static_elf()))
        # Change the approved structural declaration only, proving mismatch
        # rejection; complete dynamically pinned substitution remains denied.
        self.f.recipe["graphs"]["host"]["nodes"]["/usr/bin/strace"]["elf"] = info
        self.rejected()

    def test_missing_build_inputs_and_argv(self):
        header = p.BUILD_REQUIRED[0]
        self.f.check_runtime()
        saved = self.f.build.pop(header)
        with self.assertRaisesRegex(ValueError, "missing observer headers"):
            self.f.check_runtime()
        self.f.build[header] = saved
        self.f.observer["argv"].remove("-shared")
        with self.assertRaisesRegex(ValueError, "observer build argv"):
            self.f.check_runtime()

    def test_bad_observer_evidence(self):
        self.f.observer["evidence"] = self.f.recipe["git_evidence"]
        self.rejected()

    def test_deadline_and_resource_policy(self):
        with self.assertRaises(ValueError):
            p.checkpoint_for(time.monotonic_ns()-1)
        with self.assertRaises(ValueError):
            p.checkpoint_for(time.monotonic_ns()+1000*10**9)
        self.f.recipe["limits"]["job_seconds"] += 1
        self.rejected()

    def test_combined_staging_bounds(self):
        with patch.object(p, "MAX_PEAK", 1):
            self.rejected()
        with patch.object(p, "MAX_COMBINED_ENTRIES", 1):
            self.rejected()

    def test_space_inode_floor(self):
        for blocks, inodes in ((0, 100000), (2000000, 0)):
            with self.subTest(blocks=blocks), patch.object(p.os, "statvfs", return_value=
                    SimpleNamespace(f_frsize=4096, f_bavail=blocks, f_favail=inodes)):
                with self.assertRaisesRegex(ValueError, "floor"):
                    p.space_guard(self.f.parent, [4096], 1)

    def test_policy_and_plus_path(self):
        self.f.check_runtime()
        with self.f.stage() as root:
            self.assertEqual((root/p.MAGICK_POLICY).read_bytes(), p.POLICY)
            self.assertTrue((root/"usr/lib/libstdc++.so.6").is_file())
        del self.f.runtime[p.MAGICK_POLICY]
        with self.assertRaisesRegex(ValueError, "ImageMagick policy"):
            self.f.check_runtime()

    def test_write_failure_cleanup(self):
        with patch.object(p.os, "fsync", side_effect=OSError("synthetic write failure")):
            self.rejected()

    def test_failure_during_assembly_removes_partial_tree(self):
        # A mismatched independently expected output digest is only detected
        # at materialization of a deterministic loose object.
        path = git.object_path(self.f.repository["checkout"])
        self.f.files[path]["sha256"] = "0"*64
        self.rejected()

    def test_context_failure_cleanup_and_staged_mutation(self):
        with self.assertRaisesRegex(RuntimeError, "synthetic interruption"):
            with self.f.stage() as root:
                self.assertTrue(root.is_dir())
                raise RuntimeError("synthetic interruption")
        self.assertEqual(list(self.f.parent.iterdir()), [])
        with self.f.stage() as root:
            target = root/"repo/empty.txt"
            target.chmod(0o644)
            with self.assertRaises(ValueError):
                p.verify_staged(root, self.f.manifest, lambda: None)
        self.assertEqual(list(self.f.parent.iterdir()), [])


    def test_exact_font_mode_and_legacy_tree_contract(self):
        with self.f.stage() as root:
            files = {name: (root/"fonts"/name).read_bytes()
                     for name in ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf")}
            safe.tree_bytes(root/"fonts", files)
        for mode in (0o444, 0o555, 0o755):
            self.f.files["fonts/DejaVuSans.ttf"]["mode"] = mode
            with self.assertRaisesRegex(ValueError, "font mode"):
                self.f.check_runtime()

    def test_observer_order_and_extra_flags(self):
        argv = self.f.observer["argv"]
        self.assertEqual(argv, p.expected_observer_argv(self.f.observer, self.f.build))
        for extra in ("@args", "-fplugin=bad.so", "-specs=bad", "-B/tmp",
                      "-I/tmp", "-L/tmp", "-O0", "-Wl,-o,extra", "extra.c"):
            self.f.observer["argv"] = argv[:-2]+[extra]+argv[-2:]
            with self.assertRaisesRegex(ValueError, "observer build argv"):
                self.f.check_runtime()
        self.f.observer["argv"] = argv[:1]+list(reversed(argv[1:3]))+argv[3:]
        with self.assertRaisesRegex(ValueError, "observer build argv"):
            self.f.check_runtime()

    def test_literal_at_and_plus_path(self):
        path = self.f.parent/"literal+@.txt"
        path.write_bytes(b"literal")
        self.assertEqual(safe.read(path, 7), b"literal")
        self.assertEqual(git.path("lib/a+@.so"), "lib/a+@.so")
        alias = self.f.parent/"alias+@"
        alias.symlink_to(path)
        with self.assertRaises((ValueError, OSError)):
            safe.read(alias, 7)
        for bad in ("../a+@", "/a+@", "a//b@", "a/"+"x"*256):
            with self.assertRaises(ValueError):
                git.path(bad)

    def test_package_url_canonical_segments(self):
        self.f.packages["fonts-dejavu-core"]["url"] = (
            "https://archive.ubuntu.com/ubuntu/pool/main//synthetic.deb")
        with self.assertRaises(ValueError):
            p.package_pins(self.f.packages)

    def test_role_graph_rejects_arbitrary_roots(self):
        self.f.recipe["graphs"]["worker"]["roots"].append("/"+p.MAGICK_POLICY)
        self.rejected()

    def test_policy_must_be_converter_dependency(self):
        self.f.recipe["graphs"]["worker"]["nodes"][self.f.roles["convert"]]["extra"].remove(
            "/"+p.MAGICK_POLICY)
        self.rejected()

    def test_stricter_consumer_cap(self):
        self.f.files["inputs/observer-build.json"]["bytes"] = 16385
        with self.assertRaisesRegex(ValueError, "consumer input cap"):
            p.consumer_caps(self.f.manifest)

    def test_seal_directory_mode_and_traversal_failure(self):
        with self.f.stage() as root:
            (root/"fonts").chmod(0o700)
            with self.assertRaisesRegex(ValueError, "staging directory"):
                p.verify_staged(root, self.f.manifest, lambda: None)
            (root/"fonts").chmod(0o755)
            def denied(*args, **kwargs):
                kwargs["onerror"](OSError("synthetic traversal failure"))
                return iter(())
            with patch.object(p.os, "walk", side_effect=denied):
                with self.assertRaisesRegex(OSError, "traversal failure"):
                    p.verify_staged(root, self.f.manifest, lambda: None)

    def test_cleanup_failure_cannot_be_success(self):
        with patch.object(p.tempfile.TemporaryDirectory, "cleanup",
                          side_effect=OSError("synthetic cleanup failure")):
            with self.assertRaisesRegex(OSError, "cleanup failure"):
                with self.f.stage():
                    pass
        # The enclosing test fixture owns and removes any residual synthetic
        # directory. An operational provider would have to report HOLD.


class IntegrationTests(unittest.TestCase):
    """Synthetic review records; never a real admission, provider or render."""

    def setUp(self):
        import alpha002_integration as integration
        from test_alpha002_boundary import native_fixture
        self.i = integration
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.f = Fixture(Path(self.tmp.name))
        f = self.f
        self.plan = b.canonical_bytes({"synthetic": True})
        f.files["repo/tools/rom/manifests/alpha-002-composition.json"].update(git.identity(self.plan))
        from alpha002_artwork import SOURCE_PATH
        f.files["repo/"+SOURCE_PATH].update(git.identity((ROOT/SOURCE_PATH).read_bytes()))
        self.env = f.payloads[f.runtime["inputs/environment.json"]["sha256"]]
        self.rights = f.payloads[f.runtime["inputs/public-log-review.json"]["sha256"]]
        self.recipe, self.manifest, _ = f.parameters()
        self.record, self.observed, self.run, self.jobs = native_fixture(
            checkout=f.repository["checkout"], plan=b.sha(self.plan), environment=b.sha(self.env))
        self.proofs = {name: ("synthetic review "+name).encode() for name in integration.PROOFS}
        self.record.update(schema=2, recipe_sha256=b.sha(self.recipe),
            runtime_manifest_sha256=b.sha(self.manifest), ancestor=f.repository["ancestor"],
            workflow_blob=p.WORKFLOW_BLOB, job_seconds=300,
            bootstrap_sha256=b.sha(self.proofs["bootstrap"]),
            supervisor_sha256=f.files["repo/tools/rom/alpha002_supervisor.py"]["sha256"],
            limits_sha256=b.sha(b.canonical_bytes(p.LIMITS)),
            public_log_review_sha256=b.sha(self.rights), log_retention_until_unix=2000000000)
        self.provider = b.canonical_bytes({"kind": "alpha002-provider-review",
            "scope": {key: self.record[key] for key in integration.IDENTITY},
            "recipe_sha256": b.sha(self.recipe), "manifest_sha256": b.sha(self.manifest),
            "proofs": {key: git.identity(raw) for key, raw in self.proofs.items()}})
        self.metadata = b.canonical_bytes({"kind": "alpha002-owner-metadata-review",
            "issuer_id": self.record["owner_id"], "checkout": self.record["checkout"],
            "run_id": self.record["run_id"], "job_id": self.record["job_id"],
            "retention_until_unix": self.record["log_retention_until_unix"],
            "disclosure": list(integration.METADATA), "raw_trace": False, "raw_api": False,
            "distribution_approved": False})
        self.record.update(provider_evidence_sha256=b.sha(self.provider),
                           metadata_review_sha256=b.sha(self.metadata))
        self.approve_fixture()

    def approve_fixture(self):
        # Only a synthetic API object used to exercise pure predicates.
        self.observed["history"][0]["comment"] = "ALPHA002 "+b.sha(b.canonical_bytes(self.record))

    def binding(self, **changes):
        args = dict(record=self.record, observed=self.observed, recipe_raw=self.recipe,
                    manifest_raw=self.manifest, provider_raw=self.provider, proofs=self.proofs,
                    metadata_raw=self.metadata, plan_raw=self.plan, environment_raw=self.env,
                    rights_raw=self.rights)
        args.update(changes)
        return self.i.review_admission(**args)

    def handoff(self):
        scope = self.i.scope_digest(self.record)
        seal = {"scope_sha256": scope, "root": "/private/alpha002-stage-synthetic",
                "dev": 1, "ino": 2, "uid": 0, "mode": 0o755,
                "manifest_sha256": self.record["runtime_manifest_sha256"],
                "inventory_sha256": b.sha(b.canonical_bytes(
                    {"files": self.f.files, "directories": self.f.manifest["directories"]})),
                "host_sha256": b.sha(b.canonical_bytes(self.f.manifest["host_files"]))}
        adopted = dict(seal, root="/opt/alpha002/preview-root", mount_id=3, namespace_id=4,
                       mount_flags=["nodev", "nosuid", "ro"], exclusive_evidence_sha256="3"*64)
        return seal, adopted

    def resources(self):
        i = self.i
        start = 10*i.SECOND
        phases = []
        now = start
        for name, _ in i.PHASES:
            end = now+(5 if name == "admission" else 1)*i.SECOND
            phases.append({"name": name, "start_ns": now, "end_ns": end})
            now = end
        def group(memory, pids, cpu):
            return {"memory_max": memory, "memory_peak": 1024, "swap_max": 0, "swap_peak": 0,
                    "pids_max": pids, "pids_peak": 1, "cpu_max": cpu, "cpu_period": 100000,
                    "cpu_usec": 10, "oom_kills": 0}
        return {"scope_sha256": i.scope_digest(self.record), "start_ns": start,
                "deadline_ns": start+300*i.SECOND, "start_unix": 995, "ended_unix": 1005,
                "phases": phases, "transport": {"api": 100, "git": 200, "ubuntu": 300},
                "api_requests": 6, "initial_disk": 4<<30, "initial_inodes": 50000,
                "residual_disk": 1<<30, "residual_inodes": 8192, "disk_peak": 4096,
                "inode_peak": 10, "scratch_peak": 4096, "scratch_inodes_peak": 5,
                "outer": group(2<<30, 128, 100000), "worker": group(512<<20, 48, 50000)}

    def capture_fixture(self):
        import json
        import alpha002_artwork as art
        import alpha002_observation as obs
        f = self.f
        roles = f.roles
        host = f.host_roles["python"]
        seccomp = f.host_roles["seccomp"]
        # Invented opaque pixels with the required nonblank bands, never an
        # actual renderer invocation or owner appearance evidence.
        source = (ROOT/art.SOURCE_PATH).read_bytes()
        svg = art.normalize(source)
        gray = bytearray(b"\xff"*(art.W*art.H))
        for row in (400, 830, 940, 1030):
            gray[row*art.W+100:row*art.W+200] = b"\0"*100
        gray = bytes(gray)
        rgb = b"".join(b"\0"+b"".join(bytes([p])*3 for p in gray[at:at+art.W])
                       for at in range(0, len(gray), art.W))
        raster = (b"\x89PNG\r\n\x1a\n"+art.png_chunk(b"IHDR",
            struct.pack(">IIBBBBB", art.W, art.H, 8, 2, 0, 0, 0))+
            art.png_chunk(b"IDAT", zlib.compress(rgb))+
            art.png_chunk(b"IEND", b""))
        fonts = {"DejaVuSans.ttf": roles["regular_font"], "DejaVuSans-Bold.ttf": roles["bold_font"]}
        report = ("\n".join("\t".join(("PANGO_LAYOUT", "show", text.encode().hex(),
            fonts[font], "0", "0", ",".join(["1"]*len(text)),
            ",".join(str(j) for j in range(len(text))))) for text, font in obs.TEXTS.items())+"\n").encode()
        lines, lineage = [], {}
        def process(pid, argv, parent, opens=(), renderer_lane=None):
            path = argv[0]
            inventory = f.manifest["host_files"] if pid == 100 else {
                "/"+k: v for k, v in f.files.items()}
            digest = inventory[path]["sha256"]
            mapped = {path: digest}
            env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
            if pid == 100:
                mapped[seccomp] = inventory[seccomp]["sha256"]
            if renderer_lane:
                mapped[roles["observer"]] = inventory[roles["observer"]]["sha256"]
                env.update(LD_PRELOAD=roles["observer"],
                           ALPHA002_FACE_REPORT=renderer_lane+"/face-report.tsv")
            lineage[str(pid)] = {"parent": parent, "exe_sha256": digest, "environment": env,
                                 "env_sha256": b.sha(b.canonical_bytes(env)), "mapped": mapped}
            lines.append(f'{pid} execve({json.dumps(path)}, {json.dumps(argv)}, 0x123 /* 0 vars */) = 0')
            for name, flags, fd in opens:
                lines.append(f'{pid} openat(AT_FDCWD, {json.dumps(name)}, {flags}) = {fd}')
            lines.append(f'{pid} exit_group(0) = ?')
        process(100, [host, "-I", "-B", "/opt/alpha002/preview-root/repo/tools/rom/alpha002_namespace.py"],
                0, [(seccomp, "O_RDONLY", 3)])
        process(101, [roles["python"], "-I", "-B", "/repo/tools/rom/alpha002_preview_worker.py"], 100)
        process(102, [roles["git"], "--no-replace-objects", "--no-optional-locks", "-c",
                       "protocol.allow=never", "-c", "safe.directory=/repo", "rev-parse", "HEAD"], 101)
        lanes, captured = [], []
        for n in range(2):
            path = "/scratch/alpha002-stage-synthetic/owner-sleep-render-synthetic/"+str(n)
            pid = 110+4*n
            for j, family in enumerate(("DejaVu Sans", "DejaVu Sans:style=Bold")):
                process(pid+j, [roles["fc-match"], "-f", "%{file}\n%{family}\n%{style}\n%{charset}\n",
                                family], 101)
            process(pid+2, [roles["rsvg-convert"], "--format=png", "--background-color=white",
                            path+"/sleep.svg"], 101,
                    [(name, "O_RDONLY", 3) for name in (roles["observer"], roles["regular_font"],
                                                       roles["bold_font"])]+
                    [(path+"/face-report.tsv", "O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW|O_CLOEXEC, 0600", 4)],
                    renderer_lane=path)
            process(pid+3, [roles["convert"], "-background", "white", path+"/raster.png", "-alpha",
                            "off", "-colorspace", "Gray", "-depth", "8", "gray:-"], 101)
            raw = {"sleep.svg": svg, "raster.png": raster, "pixels": gray, "face-report.tsv": report}
            files = {}
            for j, (name, data) in enumerate(raw.items()):
                writer, fd = {"sleep.svg": (101, 3), "raster.png": (pid+2, 1),
                              "pixels": (pid+3, 1), "face-report.tsv": (pid+2, 4)}[name]
                files[name] = {"path": path+"/"+name, "dev": 1, "ino": 20+4*n+j,
                    "writer_pid": writer, "fd": fd, **git.identity(data),
                    "writer_evidence_sha256": "a"*64}
            lanes.append({"path": path, "renderer_pid": pid+2, "converter_pid": pid+3, "files": files})
            captured.append(raw)
        published = {"sleep-en.pgm": b"P5\n1072 1448\n255\n"+gray,
                     "sleep-preview.png": art.preview_png(gray), "sleep-normalized.svg": svg}
        return dict(record=self.record, manifest=f.manifest, trace_raw=("\n".join(lines)+"\n").encode(),
                    lineage=lineage, lanes=lanes, captured=captured, published=published, source=source)

    def test_versioned_binding_and_no_live_authority(self):
        review = self.binding()
        self.assertEqual(review["scope_sha256"], self.i.scope_digest(self.record))
        with self.assertRaisesRegex(ValueError, "HOLD"):
            self.i.require_live_provider()
        with self.assertRaisesRegex(ValueError, "versioned"):
            self.binding(record=dict(self.record, schema=1))

    def test_recipe_change_not_covered_by_approval(self):
        self.record["recipe_sha256"] = "0"*64
        with self.assertRaises(ValueError):
            self.binding()
        self.approve_fixture()
        with self.assertRaises(ValueError):
            self.binding()

    def test_ancestor_job_attempt_and_budget_binding(self):
        old = dict(self.record)
        for key, value in (("ancestor", old["checkout"]), ("job_id", 99), ("attempt", 2),
                           ("job_seconds", 480), ("job_seconds", True)):
            self.record.clear()
            self.record.update(old, **{key: value})
            self.approve_fixture()
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.binding()

    def test_missing_or_mutated_provider_proof(self):
        proof = self.proofs.pop("ubuntu_signed_index")
        with self.assertRaises(ValueError):
            self.binding()
        self.proofs["ubuntu_signed_index"] = proof+b"modified"
        with self.assertRaises(ValueError):
            self.binding()

    def test_wrong_bootstrap_supervisor_and_metadata(self):
        old = dict(self.record)
        for key in ("bootstrap_sha256", "supervisor_sha256", "metadata_review_sha256"):
            self.record.clear()
            self.record.update(old, **{key: "0"*64})
            self.approve_fixture()
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.binding()
        self.record.clear()
        self.record.update(old)
        raw = b.strict_json(self.metadata)
        raw["raw_trace"] = True
        self.metadata = b.canonical_bytes(raw)
        self.record["metadata_review_sha256"] = b.sha(self.metadata)
        self.approve_fixture()
        with self.assertRaisesRegex(ValueError, "metadata"):
            self.binding()

    def test_legacy_terminal_does_not_accept_versioned_record(self):
        import alpha002_admission as native
        with self.assertRaisesRegex(ValueError, "versioned"):
            native.terminal_scope(self.record, {}, {}, {}, {}, 1001, "preview",
                                  self.record["checkout"], self.record["plan_sha256"],
                                  self.record["environment_sha256"])

    def test_literal_git_paths_never_become_options(self):
        import alpha002_runtime as runtime
        for args in (("show", "HEAD:lib/a+@.so"), ("ls-tree", "HEAD", "--", "lib/a+@.so"),
                     ("ls-tree", "-rz", "HEAD", "--", "lib/a+@.so")):
            self.assertEqual(runtime.restricted_git_args(args), args)
        for args in (("show", "@args"), ("show", "HEAD:../a+@"),
                     ("ls-tree", "HEAD", "a+@", "--"), ("show", "HEAD:/a+@")):
            with self.assertRaises(ValueError):
                runtime.restricted_git_args(args)

    def test_transport_cumulative_and_request_ceiling(self):
        budget = self.i.TransportBudget()
        self.assertEqual(budget.begin("api"), 32<<20)
        budget.charge("api", 20<<20)
        self.assertEqual(budget.begin("api"), 12<<20)
        with self.assertRaises(ValueError):
            budget.charge("api", (12<<20)+1)
        budget.charge("api", 12<<20)
        with self.assertRaises(ValueError):
            budget.begin("api")
        budget = self.i.TransportBudget()
        for _ in range(32):
            budget.begin("api")
        with self.assertRaises(ValueError):
            budget.begin("api")

    def test_exclusive_handoff_identity_and_readonly(self):
        seal, adopted = self.handoff()
        self.i.review_handoff(self.record, self.manifest, seal, adopted, 10, 11)
        for key, bad in (("ino", 99), ("manifest_sha256", "0"*64),
                         ("mount_flags", ["nodev", "nosuid", "rw"]), ("uid", 65534),
                         ("root", "/tmp/other"), ("namespace_id", 0)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.i.review_handoff(self.record, self.manifest, seal, dict(adopted, **{key: bad}), 10, 11)
        with self.assertRaises(ValueError):
            self.i.review_handoff(self.record, self.manifest, seal, adopted, 11, 10)

    def test_resource_deadline_and_cleanup_reserve(self):
        report = self.resources()
        self.i.review_resources(self.record, report)
        report["deadline_ns"] = report["start_ns"]+480*self.i.SECOND
        with self.assertRaises(ValueError):
            self.i.review_resources(self.record, report)
        report = self.resources()
        report["deadline_ns"] = report["start_ns"]+6*self.i.SECOND
        with self.assertRaises(ValueError):
            self.i.review_resources(self.record, report)

    def test_resource_kernel_and_storage_caps(self):
        for group, key, value in (("outer", "memory_peak", (2<<30)+1),
                                  ("worker", "swap_peak", 1), ("worker", "pids_peak", 49),
                                  ("outer", "oom_kills", 1), ("worker", "cpu_usec", 10**9)):
            report = self.resources()
            report[group][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.i.review_resources(self.record, report)
        for key, value in (("scratch_peak", (64<<20)+1), ("scratch_inodes_peak", 4097),
                           ("disk_peak", (2<<30)+1), ("api_requests", 33), ("residual_inodes", 8191)):
            report = self.resources()
            report[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.i.review_resources(self.record, report)

    def test_independent_capture_reconciles_two_lanes(self):
        fixture = self.capture_fixture()
        summary = self.i.review_capture(**fixture)
        self.assertEqual(summary["outputs"]["sleep-en.pgm"],
                         git.identity(fixture["published"]["sleep-en.pgm"]))

    def test_capture_rejects_readonly_report_open_and_unmapped_observer(self):
        fixture = self.capture_fixture()
        raw = fixture["trace_raw"]
        fixture["trace_raw"] = raw.replace(
            b"O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW|O_CLOEXEC, 0600", b"O_RDONLY")
        with self.assertRaises(ValueError):
            self.i.review_capture(**fixture)
        fixture["trace_raw"] = raw
        pid = str(fixture["lanes"][0]["renderer_pid"])
        del fixture["lineage"][pid]["mapped"][self.f.roles["observer"]]
        with self.assertRaisesRegex(ValueError, "mapped observer"):
            self.i.review_capture(**fixture)

    def test_capture_rejects_unaccounted_exit_and_wrong_writer(self):
        fixture = self.capture_fixture()
        raw = fixture["trace_raw"]
        fixture["trace_raw"] = raw+b"999 exit_group(0) = ?\n"
        with self.assertRaisesRegex(ValueError, "unaccounted"):
            self.i.review_capture(**fixture)
        fixture["trace_raw"] = raw
        fixture["lanes"][0]["files"]["face-report.tsv"]["writer_pid"] = 101
        with self.assertRaisesRegex(ValueError, "writer"):
            self.i.review_capture(**fixture)

    def test_capture_rejects_mutated_bytes_and_worker_substitution(self):
        fixture = self.capture_fixture()
        original = fixture["captured"][0]["pixels"]
        fixture["captured"][0]["pixels"] = b"\0"+original[1:]
        with self.assertRaisesRegex(ValueError, "writer"):
            self.i.review_capture(**fixture)
        fixture["captured"][0]["pixels"] = original
        fixture["published"]["sleep-preview.png"] += b"x"
        with self.assertRaisesRegex(ValueError, "reconciliation"):
            self.i.review_capture(**fixture)

    def test_terminal_requires_cleanup_artifact_and_minimal_public_bytes(self):
        i = self.i
        fixture = self.capture_fixture()
        capture = i.review_capture(**fixture)
        published = fixture["published"]
        public = i.public_preview_bytes(published)
        seal, adopted = self.handoff()
        resources = self.resources()
        cleanup = {"scope_sha256": i.scope_digest(self.record), "status": "complete",
                   "before": {key: "1"*64 for key in i.RESOURCES},
                   "remaining": {key: [] for key in i.RESOURCES}, "ended_unix": 1005,
                   "watchdog_evidence_sha256": "a"*64}
        args = dict(record=self.record, observed=self.observed, run=self.run, jobs=self.jobs,
                    artifacts={"total_count": 0, "artifacts": []}, binding_review=self.binding(),
                    manifest_raw=self.manifest, seal=seal, adopted=adopted,
                    capture=capture, resources=resources, cleanup=cleanup, published=published,
                    public_output=public)
        self.assertFalse(i.review_terminal(**args)["production_authorized"])
        for key, bad in (("status", "runner-lost"), ("ended_unix", 2001),
                         ("remaining", dict(cleanup["remaining"], pool=["residual"]))):
            with self.subTest(key=key), self.assertRaises(ValueError):
                i.review_terminal(**dict(args, cleanup=dict(cleanup, **{key: bad})))
        for key, bad in (("public_output", public+b"private trace"),
                         ("artifacts", {"total_count": 1, "artifacts": [{}]})):
            with self.subTest(key=key), self.assertRaises(ValueError):
                i.review_terminal(**dict(args, **{key: bad}))


if __name__ == "__main__":
    unittest.main()
