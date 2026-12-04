# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Synthetic provider regressions; no network, real keys or external tools."""
import base64
import copy
import datetime
import hashlib
import io
import lzma
import os
from pathlib import Path
import stat
import struct
import tarfile
import tempfile
import unittest
from unittest import mock
import zlib

import alpha002_provider_bootstrap as boot
import alpha002_provider_acquisition as acq


class FakeDeadline:
    def remaining(self, phase):
        if phase not in ("admission", "transfer"):
            raise ValueError("phase")
        return 1.0


class FakeStream:
    def __init__(self, raw):
        self.raw = raw
        self.reads = []

    def settimeout(self, timeout):
        if timeout <= 0:
            raise ValueError("timeout")

    def recv(self, n):
        self.reads.append(n)
        chunk, self.raw = self.raw[:n], self.raw[n:]
        return chunk


def wire(raw, budget=None):
    return boot.Wire(FakeStream(raw), budget or boot.Budget(), "api",
                     FakeDeadline(), "admission")


def iso(seconds):
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def synthetic_authority():
    record = dict(schema=2, kind="alpha002-github-admission", stage="preview",
                  checkout="a"*40, ancestor="b"*40, workflow_id=12,
                  workflow_blob=boot.WORKFLOW_BLOB, run_id=13, attempt=1, job_id=14,
                  owner_id=boot.OWNER_ID, repository_id=boot.REPO_ID,
                  expires_unix=1200, log_retention_until_unix=100000, environment_id=15,
                  retention_days=1, job_seconds=200, prior_evidence_sha256=None)
    for field in ("plan_sha256", "environment_sha256", "runtime_manifest_sha256",
                  "supervisor_sha256", "public_log_review_sha256", "recipe_sha256",
                  "provider_evidence_sha256", "bootstrap_sha256", "metadata_review_sha256",
                  "limits_sha256"):
        record[field] = boot.sha(field.encode())
    owner = {"id": boot.OWNER_ID}
    repository = {"id": boot.REPO_ID}
    run = dict(id=13, workflow_id=12, run_attempt=1, head_sha=record["checkout"],
               head_branch="main", path=boot.WORKFLOW, event="workflow_dispatch",
               repository=repository, head_repository=repository, actor=owner,
               triggering_actor=owner, status="in_progress", conclusion=None, run_started_at=iso(990))
    job = dict(id=14, run_id=13, run_attempt=1, head_sha=record["checkout"],
               name="Alpha 002 artwork review", status="in_progress", conclusion=None,
               started_at=iso(995))
    env = dict(id=15, name=boot.ENVIRONMENT, can_admins_bypass=False,
               deployment_branch_policy={"protected_branches": False, "custom_branch_policies": True},
               protection_rules=[dict(type="required_reviewers", prevent_self_review=False,
                                      reviewers=[dict(type="User", reviewer=owner)])])
    history = [dict(state="approved", user=owner, environments=[dict(id=15, name=boot.ENVIRONMENT)],
                    comment="ALPHA002 "+boot.sha(boot.canonical(record)))]
    observed = dict(run=run, jobs={"total_count": 1, "jobs": [job]},
                    workflow=dict(id=12, path=boot.WORKFLOW, state="active"),
                    environment=env, history=history, branches=["main"], admitted_at=1000)
    deployment = dict(sha=record["checkout"], ref="main", environment=boot.ENVIRONMENT,
                      created_at=iso(990))
    statuses = [dict(state="in_progress", environment=boot.ENVIRONMENT,
                     log_url="https://github.com/"+boot.REPO+"/actions/runs/13/job/14",
                     created_at=iso(995))]
    return record, observed, deployment, statuses


def synthetic_tar(items):
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, value in items:
            entry = tarfile.TarInfo(name)
            if value is None:
                entry.type = tarfile.SYMTYPE
                entry.linkname = "other"
                archive.addfile(entry)
            else:
                entry.size = len(value)
                archive.addfile(entry, io.BytesIO(value))
    return result.getvalue()


def synthetic_ar(items):
    result = bytearray(b"!<arch>\n")
    for name, raw in items:
        head = (f"{name+'/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(raw):<10}"
                "\x60\n").encode("ascii")
        result.extend(head+raw+(b"\n" if len(raw) & 1 else b""))
    return bytes(result)


class ProviderTests(unittest.TestCase):
    def test_canonical_and_duplicate_rejection(self):
        raw = boot.canonical({"z": 2, "a": [True, None]})
        self.assertEqual(boot.parse(raw, exact=True), {"a": [True, None], "z": 2})
        with self.assertRaises(ValueError):
            boot.parse(b'{"a":1,"a":2}')
        with self.assertRaises(ValueError):
            boot.parse(b'{"a": 1}', exact=True)
        with self.assertRaises(ValueError):
            boot.parse(b'{"a":1.5}')

    def test_bootstrap_pin_mismatch_denies_before_host_access(self):
        with self.assertRaisesRegex(ValueError, "pinned bytes mismatch"):
            boot.startup(b"synthetic", boot.identity(b"other"))

    def test_static_tool_requires_no_dynamic_or_interpreter_segment(self):
        raw = bytearray(120)
        raw[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HH", raw, 16, 2, 62)
        struct.pack_into("<Q", raw, 32, 64)
        struct.pack_into("<HH", raw, 54, 56, 1)
        struct.pack_into("<I", raw, 64, 1)
        boot.static_elf(bytes(raw))
        struct.pack_into("<I", raw, 64, 3)
        with self.assertRaisesRegex(ValueError, "dynamic tool"):
            boot.static_elf(bytes(raw))

    def test_content_length_counts_headers_and_body(self):
        raw = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"
        budget = boot.Budget()
        budget.begin("api")
        self.assertEqual(boot.response(wire(raw, budget), 3)[0], b"abc")
        self.assertEqual(budget.used["api"], len(raw))
        self.assertEqual(budget.api_requests, 1)

    def test_chunk_framing_is_counted(self):
        raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
        budget = boot.Budget()
        budget.begin("api")
        self.assertEqual(boot.response(wire(raw, budget), 3)[0], b"abc")
        self.assertEqual(budget.used["api"], len(raw))
        with self.assertRaises(ValueError):
            boot.response(wire(raw.replace(b"3\r\nabc", b"4\r\nabc")), 3)

    def test_transport_rejects_redirect_ambiguous_and_paginated(self):
        for raw in (
                b"HTTP/1.1 302 Found\r\nLocation: https://example.invalid/\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\nx",
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nLink: next\r\n\r\nx",
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Encoding: gzip\r\n\r\nx"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                boot.response(wire(raw), 1)

    def test_http_prefix_with_trailing_bytes_denied(self):
        raw = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nxy"
        with self.assertRaises(ValueError):
            boot.response(wire(raw), 1)

    def test_transport_clips_actual_recv_at_remaining_cap(self):
        budget = boot.Budget()
        budget.used["api"] = boot.CAPS["api"]-2
        stream = FakeStream(b"abcd")
        self.assertEqual(budget.receive("api", stream, 100, FakeDeadline(), "admission"), b"ab")
        self.assertEqual(stream.reads, [2])
        self.assertEqual(budget.left("api"), 0)
        with self.assertRaisesRegex(ValueError, "transport byte ceiling"):
            budget.receive("api", stream, 100, FakeDeadline(), "admission")

    def test_request_count_and_failure_poisoning(self):
        budget = boot.Budget()
        for _ in range(32):
            budget.begin("api")
        with self.assertRaisesRegex(ValueError, "API request ceiling"):
            budget.begin("api")
        # Reject unapproved origin before opening any socket.
        transport = object.__new__(boot.Transport)
        transport.budget = boot.Budget()
        transport.policy = {"endpoints": {}}
        transport.ledger = []
        transport.deadline = FakeDeadline()
        transport.schedule = ({"kind": "api", "host": "api.github.com", "path": "/approved",
                               "cap": 1, "phase": "admission", "media": None, "body": None},)
        transport.guard = mock.Mock()
        transport._snapshot = transport.accounting()
        with mock.patch.object(boot.socket, "socket") as opened:
            with self.assertRaises(ValueError):
                transport.request("api", "example.invalid", "/x", 1, "admission")
            opened.assert_not_called()
        self.assertEqual(transport.ledger[0]["status"], "failed")
        self.assertEqual(transport.ledger[0]["received"], 0)
        self.assertEqual(transport.budget.api_requests, 1)
        with self.assertRaisesRegex(ValueError, "transport unavailable"):
            transport.budget.begin("git")

    def test_deadline_uses_earlier_authoritative_start(self):
        with mock.patch.object(boot.time, "time_ns", return_value=1000*boot.NS), \
             mock.patch.object(boot.time, "monotonic_ns", return_value=10*boot.NS):
            deadline = boot.Deadline(999*boot.NS, 9*boot.NS, 309*boot.NS)
            deadline.bind(995, 200, 1200)
            self.assertEqual(deadline.end_ns, 205*boot.NS)
            self.assertEqual(deadline.admission_end_ns, 35*boot.NS)
            deadline.begin_transfer()
            self.assertEqual(deadline.transfer_end_ns, 125*boot.NS)
            with self.assertRaises(ValueError):
                deadline.begin_transfer()

    def test_old_job_start_cannot_reset_admission_budget(self):
        with mock.patch.object(boot.time, "time_ns", return_value=1000*boot.NS), \
             mock.patch.object(boot.time, "monotonic_ns", return_value=100*boot.NS):
            deadline = boot.Deadline(999*boot.NS, 99*boot.NS, 399*boot.NS)
            with self.assertRaisesRegex(ValueError, "provider phase deadline"):
                deadline.bind(960, 300, 1300)

    def test_clock_discontinuity_denies(self):
        with mock.patch.object(boot.time, "time_ns", return_value=1000*boot.NS), \
             mock.patch.object(boot.time, "monotonic_ns", return_value=10*boot.NS):
            deadline = boot.Deadline(999*boot.NS, 9*boot.NS, 309*boot.NS)
            deadline.bind(995, 200, 1200)
            with mock.patch.object(boot.time, "time_ns", return_value=1010*boot.NS):
                with self.assertRaisesRegex(ValueError, "clock drift"):
                    deadline.remaining("admission")

    def test_actual_authority_shape_synthetic_positive(self):
        args = synthetic_authority()
        self.assertEqual(boot.admission_scope(*args, 1000), 995)

    def test_authority_rejects_run_level_deployment_link(self):
        record, observed, deployment, statuses = synthetic_authority()
        statuses[0]["log_url"] = "https://github.com/"+boot.REPO+"/actions/runs/13"
        with self.assertRaisesRegex(ValueError, "deployment-to-job"):
            boot.admission_scope(record, observed, deployment, statuses, 1000)

    def test_authority_rejects_extra_environment_and_mutation(self):
        record, observed, deployment, statuses = synthetic_authority()
        changed = copy.deepcopy(observed)
        changed["history"][0]["environments"].append({"id": 16, "name": "synthetic"})
        with self.assertRaisesRegex(ValueError, "approval history"):
            boot.admission_scope(record, changed, deployment, statuses, 1000)
        record["recipe_sha256"] = boot.sha(b"changed")
        with self.assertRaisesRegex(ValueError, "approval history"):
            boot.admission_scope(record, observed, deployment, statuses, 1000)

    def test_authority_rejects_legacy_attempt_and_bypass(self):
        for field, value in (("schema", 1), ("attempt", 2)):
            record, observed, deployment, statuses = synthetic_authority()
            record[field] = value
            with self.assertRaises(ValueError):
                boot.admission_scope(record, observed, deployment, statuses, 1000)
        record, observed, deployment, statuses = synthetic_authority()
        observed["environment"]["can_admins_bypass"] = True
        with self.assertRaisesRegex(ValueError, "protected environment"):
            boot.admission_scope(record, observed, deployment, statuses, 1000)

    def test_one_use_marker_is_exclusive_and_persistent(self):
        record, *_ = synthetic_authority()
        with tempfile.TemporaryDirectory() as path:
            fd = boot.private_directory(path)
            try:
                boot.consume(fd, record)
                marker = Path(path)/"run-13-attempt-1"
                self.assertEqual(marker.read_bytes(), boot.canonical(record))
                with self.assertRaises(FileExistsError):
                    boot.consume(fd, record)
                self.assertEqual(marker.read_bytes(), boot.canonical(record))
            finally:
                os.close(fd)

    def test_git_packet_advertisement_exact_checkout(self):
        head = b"a"*40
        raw = (acq.packet(b"# service=git-upload-pack\n")+b"0000"+
               acq.packet(head+b" HEAD\0ofs-delta\n")+
               acq.packet(head+b" refs/heads/main\n")+b"0000")
        acq.advertised(raw, head.decode())
        with self.assertRaisesRegex(ValueError, "advertised main changed"):
            acq.advertised(raw, "b"*40)
        with self.assertRaises(ValueError):
            list(acq.packets(b"0009xx"))

    def test_git_advertisement_first_record_multiple_capabilities(self):
        head = b"a"*40
        raw = (acq.packet(b"# service=git-upload-pack\n")+b"0000"+
               acq.packet(head+b" HEAD\0multi_ack ofs-delta agent=synthetic\n")+
               acq.packet(head+b" refs/heads/main\n")+b"0000")
        acq.advertised(raw, head.decode())

    def test_git_advertisement_rejects_malformed_first_record(self):
        head = b"a"*40
        prefix = acq.packet(b"# service=git-upload-pack\n")+b"0000"
        suffix = acq.packet(head+b" refs/heads/main\n")+b"0000"
        for row in (
                head+b" HEAD\0ofs-delta",
                head+b" HEAD\n\0ofs-delta\n",
                head+b" HEAD\0ofs-delta\n\n",
                head+b" HEAD\0ofs-delta\r\n",
                head+b" HEAD\0ofs-delta\0extra\n",
                head+b" HEAD\0ofs-delta\nextra\n",
                head+b" HEAD\0ofs-delta\textra\n",
                head+b" HEAD\0multi_ack\n",
                head+b" HEAD\0\n",
                head+b" HEAD ofs-delta\n",
                head+b" HE AD\0ofs-delta\n"):
            with self.subTest(row=row), self.assertRaises(ValueError):
                acq.advertised(prefix+acq.packet(row)+suffix, head.decode())

    def test_git_advertisement_rejects_malformed_later_records(self):
        head = b"a"*40
        prefix = (acq.packet(b"# service=git-upload-pack\n")+b"0000"+
                  acq.packet(head+b" HEAD\0ofs-delta\n"))
        main = acq.packet(head+b" refs/heads/main\n")
        for tail in (
                acq.packet(head+b" refs/heads/main")+b"0000",
                acq.packet(head+b" refs/heads/main\n\n")+b"0000",
                acq.packet(head+b" refs/heads/main\r\n")+b"0000",
                acq.packet(head+b" refs/heads/main\0ofs-delta\n")+b"0000",
                acq.packet(head+b" refs/heads/ma\nin\n")+b"0000",
                acq.packet(head+b" refs/heads/ma in\n")+b"0000",
                acq.packet(b"g"*40+b" refs/heads/main\n")+b"0000",
                main+main+b"0000",
                main,
                b"0000"+main+b"0000"):
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                acq.advertised(prefix+tail, head.decode())

    def synthetic_index_inputs(self, version=2, count=1, body=b"x"*8192):
        # Envelope fixture only: not an actual compressed Git record stream.
        pin = boot.identity(b"synthetic object")
        repo = dict(checkout="a"*40, ancestor="b"*40, tree="c"*40,
                    objects={"a"*40: {"type": "blob", **pin}}, zlib_version=zlib.ZLIB_RUNTIME_VERSION)
        recipe = dict(runtime={}, host={}, build={}, repository=repo, packages={},
                      runner_evidence=pin, git_evidence=pin, observer={"evidence": pin})
        manifest = dict(files={}, directories=[])
        raw = b"PACK"+struct.pack(">II", version, count)+body
        pack = raw+hashlib.sha1(raw).digest()
        admission = mock.Mock(recipe=recipe, manifest=manifest, failed=False,
                              record={"checkout": repo["checkout"], "ancestor": repo["ancestor"]},
                              deadline=FakeDeadline())
        admission.transport.budget.failed = False
        argv = ["--no-replace-objects", "--no-optional-locks", "--git-dir=/synthetic",
                "index-pack", "--strict", "--stdin"]
        return admission, pack, argv

    def synthetic_work_binding(self, admission):
        # Local synthetic fixtures only. The bootstrap's root-owned ancestor
        # walk is separately tested/reviewed, not asserted for a CI temp dir.
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        work = str(Path(temporary.name).resolve())
        fd = boot.private_directory(work)
        self.addCleanup(os.close, fd)
        policy = admission.policy if type(admission.policy) is dict else {}
        admission.policy = {**policy, "work_dir": work}
        admission.policy_raw = boot.canonical(admission.policy)
        admission.record["bootstrap_sha256"] = boot.sha(admission.policy_raw)
        admission.admitted_scope_sha256 = boot.sha(boot.canonical(admission.record))
        def local_service_directory(path, expected):
            boot.need(str(path) == expected, "unapproved synthetic work directory")
            return boot.private_directory(path)
        patcher = mock.patch.object(boot, "service_directory", side_effect=local_service_directory)
        patcher.start()
        self.addCleanup(patcher.stop)
        return acq.GitWork(admission, work, fd)

    def synthetic_store(self, admission):
        binding = self.synthetic_work_binding(admission)
        store = acq.new_git_store(binding, admission.record["checkout"])
        store.__enter__()
        self.addCleanup(store.close)
        return binding, store

    def synthetic_index_outputs(self, binding, pack):
        # An envelope/extent fixture, not a real Git index or compressed pack.
        root = Path(binding.path)/acq.GIT_STORE_NAME/"objects"/"pack"
        oid = pack[-20:].hex()
        packed = b"pack\t"+oid.encode("ascii")+b"\n"
        n = int.from_bytes(pack[8:12], "big")
        body = b"\xfftOc\0\0\0\2"+struct.pack(">I", n)*256+b"x"*(28*n)+pack[-20:]
        index = body+hashlib.sha1(body).digest()
        p, i = root/("pack-"+oid+".pack"), root/("pack-"+oid+".idx")
        p.write_bytes(pack)
        i.write_bytes(index)
        return p, i, index, packed

    def test_git_index_plan_independent_stdout_and_file_bounds(self):
        for version in (2, 3):
            admission, pack, argv = self.synthetic_index_inputs(version=version)
            plan = acq.git_index_plan(admission.recipe, admission.manifest, pack)
            self.assertEqual(plan["pack_bytes"], len(pack))
            self.assertEqual(plan["index_bytes"], 8+1024+36+40)
            self.assertEqual(plan["file_cap"], len(pack))
            self.assertGreater(plan["file_cap"], 4096)
            self.assertGreaterEqual(plan["work_bytes"], 4*len(pack)+len(pack)+4096+65536)
            self.assertLessEqual(plan["combined_bytes"], 2<<30)
            self.assertLessEqual(plan["combined_entries"], acq.MAX_ENTRIES)
            binding, store = self.synthetic_store(admission)
            argv = store.prefix+["index-pack", "--strict", "--stdin"]
            self.assertEqual(acq.tool_file_limit(admission, "git", argv, pack, 4096,
                                                 plan["file_cap"], work=binding.path,
                                                 git_work=binding, git_store=store), len(pack))
        admission, pack, argv = self.synthetic_index_inputs(body=b"x"*9)
        plan = acq.git_index_plan(admission.recipe, admission.manifest, pack)
        self.assertEqual(plan["file_cap"], plan["index_bytes"])
        self.assertGreater(plan["file_cap"], len(pack))

    def test_tool_filesystem_limits_reject_missing_wrong_and_oversize(self):
        admission, pack, argv = self.synthetic_index_inputs()
        binding, store = self.synthetic_store(admission)
        argv = store.prefix+["index-pack", "--strict", "--stdin"]
        for cap in (None, False, 0, 4096, len(pack)-1, len(pack)+1, 1<<30):
            with self.subTest(cap=cap), self.assertRaises(ValueError):
                acq.tool_file_limit(admission, "git", argv, pack, 4096, cap,
                                    work=binding.path, git_work=binding, git_store=store)
        for args, stdout, fds, failure in (
                (argv, 8192, (), False),
                (argv+["--fix-thin"], 4096, (), False),
                (argv[3:], 4096, (), False),
                (argv, 4096, (7,), False),
                (argv, 4096, (), True)):
            with self.subTest(args=args, stdout=stdout, fds=fds, failure=failure):
                with self.assertRaises(ValueError):
                    acq.tool_file_limit(admission, "git", args, pack, stdout, len(pack), fds, failure,
                                        work=binding.path, git_work=binding, git_store=store)
        for role, args, cap in (
                ("git", ["hash-object", "-t", "blob", "--stdin"], 4096),
                ("git", ["cat-file", "--batch"], 4*acq.MIB),
                ("gpgv", ["--status-fd", "2"], acq.MIB),
                ("zstd", ["-d", "-c", "--no-progress"], acq.MAX_FILE)):
            self.assertEqual(acq.tool_file_limit(None, role, args, b"", cap, cap), cap)
            for wrong in (None, cap-1, cap+1):
                with self.subTest(role=role, wrong=wrong), self.assertRaises(ValueError):
                    acq.tool_file_limit(None, role, args, b"", cap, wrong)

    def test_git_pack_envelope_rejects_malformed_records(self):
        admission, pack, _ = self.synthetic_index_inputs()
        repo = admission.recipe["repository"]
        def framed(magic, version, count, body):
            raw = magic+struct.pack(">II", version, count)+body
            return raw+hashlib.sha1(raw).digest()
        for bad in (b"", pack[:11], pack[:31], pack[:-1], pack+b"x",
                    framed(b"BAD!", 2, 1, b"x"*9),
                    framed(b"PACK", 1, 1, b"x"*9),
                    framed(b"PACK", 4, 1, b"x"*9),
                    framed(b"PACK", 2, 0, b"x"*9),
                    framed(b"PACK", 2, 2, b"x"*18),
                    framed(b"PACK", 2, acq.MAX_OBJECTS+1, b"x"*9),
                    framed(b"PACK", 2, 1, b"x"*8),
                    pack[:-1]+bytes([pack[-1]^1])):
            with self.subTest(size=len(bad), header=bad[:12]), self.assertRaises(ValueError):
                acq.pack_envelope(bad, repo)
        with mock.patch.object(acq, "MAX_PACK_BYTES", len(pack)-1):
            with self.assertRaisesRegex(ValueError, "size/magic"):
                acq.pack_envelope(pack, repo)
        with mock.patch.dict(boot.CAPS, {"git": len(pack)+7}):
            with self.assertRaisesRegex(ValueError, "size/magic"):
                acq.pack_envelope(pack, repo)
        missing = copy.deepcopy(repo)
        missing["objects"] = {}
        with self.assertRaises(ValueError):
            acq.pack_envelope(pack, missing)

    def test_git_index_plan_rejects_unavailable_aggregate_budget(self):
        admission, pack, _ = self.synthetic_index_inputs()
        recipe, manifest = admission.recipe, admission.manifest
        plan = acq.git_index_plan(recipe, manifest, pack)
        manifest["files"] = {"root": {"bytes": (2<<30)-plan["combined_bytes"]+1}}
        with self.assertRaisesRegex(ValueError, "combined work/pool/root"):
            acq.git_index_plan(recipe, manifest, pack)
        manifest["files"] = {}
        manifest["directories"] = ["d"+str(i) for i in range(acq.MAX_ENTRIES)]
        with self.assertRaisesRegex(ValueError, "combined work/pool/root"):
            acq.git_index_plan(recipe, manifest, pack)
        for bad in ({}, {"files": {"root": {"bytes": -1}}, "directories": []},
                    {"files": {}, "directories": None}):
            with self.subTest(manifest=bad), self.assertRaises(ValueError):
                acq.git_index_plan(recipe, bad, pack)

    def test_run_tool_validates_limit_before_open_and_wires_child_fsize(self):
        admission, pack, argv = self.synthetic_index_inputs()
        pin = boot.identity(b"synthetic static tool")
        admission.policy = {"tools": {"git": {"path": "/synthetic/git", **pin}},
                            "host_files": {"/synthetic/git": pin}}
        binding, store = self.synthetic_store(admission)
        argv = store.prefix+["index-pack", "--strict", "--stdin"]
        with mock.patch.object(boot, "open_trusted") as opened:
            with self.assertRaisesRegex(ValueError, "filesystem limit"):
                acq.run_tool(admission, "git", argv, pack, 4096, binding.path,
                             git_work=binding, git_store=store)
            with self.assertRaisesRegex(ValueError, "filesystem limit"):
                acq.run_tool(admission, "git", argv, pack, 4096, binding.path, file_cap=4096,
                             git_work=binding, git_store=store)
            opened.assert_not_called()
        def no_child(*args, **kwargs):
            kwargs["preexec_fn"]()
            raise ValueError("synthetic stop before child")
        # A local inert FD avoids mocking fstat/close on the real directory
        # descriptors. Popen and every setrlimit remain mocked.
        with tempfile.TemporaryFile() as inert:
            os.fchmod(inert.fileno(), 0o700)
            tool_fd = os.dup(inert.fileno())
            with mock.patch.object(boot, "open_trusted", return_value=(tool_fd, b"synthetic static tool")), \
                 mock.patch.object(boot, "static_elf"), \
                 mock.patch.object(acq.tempfile, "TemporaryFile", side_effect=lambda **kw: io.BytesIO()) as spool, \
                 mock.patch.object(acq.resource, "setrlimit") as limits, \
                 mock.patch.object(acq.subprocess, "Popen", side_effect=no_child) as child:
                with self.assertRaisesRegex(ValueError, "synthetic stop before child"):
                    acq.run_tool(admission, "git", argv, pack, 4096, binding.path, file_cap=len(pack),
                                 git_work=binding, git_store=store)
                child.assert_called_once()
                limits.assert_any_call(acq.resource.RLIMIT_FSIZE, (len(pack), len(pack)))
                limits.assert_any_call(acq.resource.RLIMIT_AS, (768*acq.MIB, 768*acq.MIB))
                limits.assert_any_call(acq.resource.RLIMIT_CPU, (45, 55))
                self.assertEqual(child.call_args.kwargs["cwd"], binding.fd_path)
                self.assertEqual(child.call_args.kwargs["pass_fds"], (tool_fd, binding.fd, store.fd))
                self.assertEqual(child.call_args.args[0][1:], argv)
                self.assertEqual(spool.call_args_list, [mock.call(dir=binding.fd_path)]*2)
            with self.assertRaises(OSError):
                os.fstat(tool_fd)

    def test_verify_git_preflight_and_index_pack_call_fail_closed(self):
        for invalid in (True, False):
            admission, pack, argv = self.synthetic_index_inputs()
            repo = admission.recipe["repository"]
            admission.policy = {"git_collision": {"path": "/synthetic/collision",
                                                  **boot.identity(b"fixture")}}
            head = repo["checkout"].encode()
            advertisement = (acq.packet(b"# service=git-upload-pack\n")+b"0000"+
                             acq.packet(head+b" HEAD\0ofs-delta\n")+
                             acq.packet(head+b" refs/heads/main\n")+b"0000")
            ordinary = b"alpha002 synthetic positive hash probe\n"
            oid = hashlib.sha1(b"blob "+str(len(ordinary)).encode()+b"\0"+ordinary).hexdigest()
            admission.transport.request.side_effect = [
                (advertisement, {b"content-type": b"application/x-git-upload-pack-advertisement"}),
                (b"0008NAK\n"+(pack[:-1] if invalid else pack),
                 {b"content-type": b"application/x-git-upload-pack-result"})]
            binding = self.synthetic_work_binding(admission)
            with mock.patch.object(boot, "trusted_bytes", return_value=b"fixture"), \
                 mock.patch.object(acq, "new_git_store", wraps=acq.new_git_store) as temporary, \
                 mock.patch.object(acq, "run_tool", side_effect=[
                     (1, b"", b"collision"), (0, oid.encode()+b"\n", b""),
                     ValueError("synthetic index failure")]) as tool:
                pool = mock.Mock()
                with self.assertRaisesRegex(ValueError, "PACK trailer" if invalid else "synthetic index failure"):
                    acq.verify_git(admission, pool, binding.path, work_fd=binding.fd)
                self.assertEqual(tool.call_count, 2 if invalid else 3)
                for call in tool.call_args_list[:2]:
                    self.assertEqual(call.kwargs["file_cap"], 4096)
                    self.assertEqual(call.kwargs["git_work"].fd, binding.fd)
                if invalid:
                    temporary.assert_not_called()
                else:
                    actual_binding = tool.call_args.kwargs["git_work"]
                    store = tool.call_args.kwargs["git_store"]
                    argv = store.prefix+["index-pack", "--strict", "--stdin"]
                    tool.assert_called_with(admission, "git", argv, pack, 4096, binding.path,
                                            file_cap=len(pack), git_work=actual_binding, git_store=store)
                    temporary.assert_called_once_with(actual_binding, repo["checkout"])
                    self.assertEqual(actual_binding.fd, binding.fd)
                    self.assertTrue(store.closed)
                    for fd in store.dirs.values():
                        with self.assertRaises(OSError):
                            os.fstat(fd)
                self.assertEqual(os.listdir(binding.fd), [])
                pool.put.assert_not_called()

    def test_git_destination_denies_wrong_work_store_path_and_identity_before_open(self):
        admission, pack, _ = self.synthetic_index_inputs()
        binding, store = self.synthetic_store(admission)
        other, _, _ = self.synthetic_index_inputs()
        other_binding, other_store = self.synthetic_store(other)
        argv = store.prefix+["index-pack", "--strict", "--stdin"]
        with mock.patch.object(boot, "open_trusted") as opened:
            for args, work, bound, dest in (
                    (argv, binding.path+"/.", binding, store),
                    (argv, other_binding.path, binding, store),
                    (argv, binding.path, other_binding, store),
                    (argv, binding.path, binding, other_store),
                    (argv, binding.path, binding, None),
                    (argv, binding.path, None, None),
                    (argv[:2]+["--git-dir="+other_binding.path]+argv[3:],
                     binding.path, binding, store),
                    (other_store.prefix+argv[3:], binding.path, binding, store)):
                with self.subTest(args=args, work=work), self.assertRaises(ValueError):
                    acq.run_tool(admission, "git", args, pack, 4096, work,
                                 file_cap=len(pack), git_work=bound, git_store=dest)
            original = binding.fd
            binding.fd = other_binding.fd
            try:
                with self.assertRaisesRegex(ValueError, "retained Git work identity"):
                    acq.run_tool(admission, "git", argv, pack, 4096, binding.path,
                                 file_cap=len(pack), git_work=binding, git_store=store)
            finally:
                binding.fd = original
            old = admission.policy["work_dir"]
            admission.policy["work_dir"] = other_binding.path
            try:
                with self.assertRaisesRegex(ValueError, "admitted Git work scope"):
                    acq.run_tool(admission, "git", argv, pack, 4096, binding.path,
                                 file_cap=len(pack), git_work=binding, git_store=store)
            finally:
                admission.policy["work_dir"] = old
            opened.assert_not_called()

    def test_git_destination_rejects_store_and_child_substitution_alias_and_mount_drift(self):
        admission, pack, _ = self.synthetic_index_inputs()
        binding, store = self.synthetic_store(admission)
        root = Path(binding.path)/acq.GIT_STORE_NAME
        # Replace the actual store name and the pack directory in turn.
        for path in (root, root/"objects"/"pack"):
            saved = path.with_name(path.name+"-saved")
            path.rename(saved)
            try:
                path.symlink_to(saved, target_is_directory=True)
                with self.assertRaises((ValueError, OSError)):
                    store.check()
                path.unlink()
                path.mkdir(mode=0o700)
                with self.assertRaises(ValueError):
                    store.check()
                path.rmdir()
            finally:
                if path.is_symlink():
                    path.unlink()
                elif path.exists():
                    path.rmdir()
                saved.rename(path)
            store.check()
        identity = acq.directory_identity
        def changed_mount(fd):
            actual = identity(fd)
            if fd == store.dirs["objects/pack"]:
                return actual[:4]+(actual[4]+1,)
            return actual
        with mock.patch.object(acq, "directory_identity", side_effect=changed_mount):
            with self.assertRaisesRegex(ValueError, "retained private Git directory identity"):
                store.check()

    def test_git_destination_rejects_existing_store_and_unexpected_metadata_layout(self):
        admission, _, _ = self.synthetic_index_inputs()
        binding = self.synthetic_work_binding(admission)
        root = Path(binding.path)/acq.GIT_STORE_NAME
        root.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "exclusive empty Git work"):
            with acq.new_git_store(binding, admission.record["checkout"]):
                self.fail("existing store accepted")
        self.assertTrue(root.is_dir())
        root.rmdir()
        with acq.new_git_store(binding, admission.record["checkout"]) as store:
            for name in ("objects/info/alternates", "objects/pack/unexpected",
                         "refs/heads/main", "shallow", "config.worktree"):
                path = root/name
                path.write_bytes(b"synthetic unexpected bytes")
                try:
                    with self.assertRaisesRegex(ValueError, "layout/output inventory"):
                        store.check()
                finally:
                    path.unlink()
                store.check()
            altered = acq.GIT_CONFIG+b"# unexpected configuration\n"
            (root/"config").write_bytes(altered)
            with self.assertRaises(ValueError):
                store.check()
            # A changed recorded file is no longer authorized cleanup residue.
            with self.assertRaises(ValueError):
                store.close()
            self.assertEqual((root/"config").read_bytes(), altered)
        self.assertEqual(os.listdir(binding.fd), [acq.GIT_STORE_NAME])
        self.assertTrue(store.closed)
        self.assertTrue(admission.failed)

    def test_git_destination_validates_exact_pack_and_index_output_inventory(self):
        admission, pack, _ = self.synthetic_index_inputs()
        binding, store = self.synthetic_store(admission)
        p, i, index, packed = self.synthetic_index_outputs(binding, pack)
        with self.assertRaisesRegex(ValueError, "strict Git pack identity"):
            store.accept_outputs(pack, b"pack\t"+b"0"*40+b"\n")
        extra = p.with_suffix(".rev")
        extra.write_bytes(b"x")
        try:
            with self.assertRaisesRegex(ValueError, "layout/output inventory"):
                store.accept_outputs(pack, packed)
        finally:
            extra.unlink()
        i.unlink()
        with self.assertRaisesRegex(ValueError, "layout/output inventory"):
            store.accept_outputs(pack, packed)
        i.write_bytes(index)
        for bad in (pack[:-1], pack+b"x", pack[:-1]+bytes([pack[-1]^1])):
            p.write_bytes(bad)
            with self.assertRaises(ValueError):
                store.accept_outputs(pack, packed)
        p.write_bytes(pack)
        for bad in (index[:-1], index+b"x"*64, index[:-1]+bytes([index[-1]^1])):
            i.write_bytes(bad)
            with self.assertRaises(ValueError):
                store.accept_outputs(pack, packed)
        i.write_bytes(index)
        # The verified pack has a recorded identity; the invalid index has
        # not been attributed. Do not reuse this failed cleanup namespace.
        self.assertFalse(store.indexed)
        with self.assertRaisesRegex(ValueError, "unattributed private Git cleanup"):
            store.close()
        self.assertEqual(p.read_bytes(), pack)
        self.assertEqual(i.read_bytes(), index)
        admission, pack, _ = self.synthetic_index_inputs()
        binding, store = self.synthetic_store(admission)
        p, i, index, packed = self.synthetic_index_outputs(binding, pack)
        with tempfile.TemporaryDirectory() as outside:
            alias = Path(outside)/"alias"
            os.link(p, alias)
            try:
                with self.assertRaisesRegex(ValueError, "file identity/size"):
                    store.accept_outputs(pack, packed)
            finally:
                alias.unlink()
            alias.write_bytes(pack)
            p.unlink()
            p.symlink_to(alias)
            try:
                with self.assertRaises((ValueError, OSError)):
                    store.accept_outputs(pack, packed)
            finally:
                p.unlink()
                p.write_bytes(pack)
        self.assertFalse(store.indexed)
        store.accept_outputs(pack, packed)
        self.assertTrue(store.indexed)
        store.check()
        self.assertEqual(set(store.outputs), {p.name, i.name})

    def test_git_destination_denies_post_index_substitution_and_unreviewed_commands(self):
        admission, pack, _ = self.synthetic_index_inputs()
        binding, store = self.synthetic_store(admission)
        p, _, _, packed = self.synthetic_index_outputs(binding, pack)
        store.accept_outputs(pack, packed)
        fsck = store.prefix+["fsck", "--strict", "--full", "--no-reflogs", "--no-dangling"]
        kw = dict(work=binding.path, git_work=binding, git_store=store)
        self.assertEqual(acq.tool_file_limit(admission, "git", fsck, b"", 4096, 4096, **kw), 4096)
        with self.assertRaisesRegex(ValueError, "unreviewed private Git store command"):
            acq.tool_file_limit(admission, "git", store.prefix+["config", "--list"], b"",
                                4096, 4096, **kw)
        with self.assertRaisesRegex(ValueError, "store operation/destination"):
            acq.tool_file_limit(admission, "git", store.prefix+["index-pack", "--strict", "--stdin"],
                                pack, 4096, len(pack), **kw)
        new = p.with_suffix(".replacement")
        new.write_bytes(pack)
        new.replace(p)
        with self.assertRaisesRegex(ValueError, "substituted private Git output"):
            store.check()
        with self.assertRaisesRegex(ValueError, "substituted private Git cleanup file"):
            store.close()
        self.assertEqual(p.read_bytes(), pack)
        self.assertTrue(store.closed)
        self.assertTrue(admission.failed)
        self.assertTrue(admission.transport.budget.failed)

    def test_git_destination_closes_descriptors_on_partial_creation_and_failure(self):
        admission, _, _ = self.synthetic_index_inputs()
        binding = self.synthetic_work_binding(admission)
        store = acq.new_git_store(binding, admission.record["checkout"])
        create = store.create_dir
        def partial(key):
            if key == "objects/info":
                raise ValueError("synthetic creation failure")
            create(key)
        with mock.patch.object(store, "create_dir", side_effect=partial):
            with self.assertRaisesRegex(ValueError, "synthetic creation failure"):
                with store:
                    self.fail("partial store accepted")
        self.assertTrue(store.closed)
        self.assertIsNone(binding.store)
        self.assertEqual(os.listdir(binding.fd), [])
        for fd in store.dirs.values():
            with self.assertRaises(OSError):
                os.fstat(fd)
        with self.assertRaisesRegex(ValueError, "synthetic index failure"):
            with acq.new_git_store(binding, admission.record["checkout"]) as second:
                raise ValueError("synthetic index failure")
        self.assertTrue(second.closed)
        self.assertIsNone(binding.store)
        self.assertEqual(os.listdir(binding.fd), [])
        for fd in second.dirs.values():
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_git_destination_cleanup_refuses_foreign_directory_without_following(self):
        admission, _, _ = self.synthetic_index_inputs()
        binding = self.synthetic_work_binding(admission)
        store = acq.new_git_store(binding, admission.record["checkout"])
        store.__enter__()
        with tempfile.TemporaryDirectory() as outside:
            marker = Path(outside)/"marker"
            marker.write_bytes(b"do not touch")
            alias = Path(binding.path)/acq.GIT_STORE_NAME/"refs"/"tags"/"alias"
            alias.symlink_to(outside, target_is_directory=True)
            with self.assertRaises((OSError, ValueError)):
                store.close()
            self.assertTrue(store.closed)
            self.assertIsNone(binding.store)
            self.assertEqual(marker.read_bytes(), b"do not touch")
            self.assertTrue(alias.is_symlink())
            for fd in store.dirs.values():
                with self.assertRaises(OSError):
                    os.fstat(fd)
            alias.unlink()

    def test_git_destination_rejects_substituted_work_name(self):
        admission, _, _ = self.synthetic_index_inputs()
        binding, store = self.synthetic_store(admission)
        path = Path(binding.path)
        saved = path.with_name(path.name+"-saved")
        path.rename(saved)
        try:
            path.symlink_to(saved, target_is_directory=True)
            with self.assertRaises((OSError, ValueError)):
                store.check()
            path.unlink()
            path.mkdir(mode=0o700)
            with self.assertRaisesRegex(ValueError, "substituted Git work destination"):
                store.check()
            path.rmdir()
        finally:
            if path.is_symlink():
                path.unlink()
            elif path.exists():
                path.rmdir()
            saved.rename(path)
        store.check()

    def test_git_destination_unverified_index_success_cannot_reach_pool(self):
        admission, pack, _ = self.synthetic_index_inputs()
        repo = admission.recipe["repository"]
        admission.policy = {"git_collision": {"path": "/synthetic/collision",
                                              **boot.identity(b"fixture")}}
        binding = self.synthetic_work_binding(admission)
        head = repo["checkout"].encode()
        advertisement = (acq.packet(b"# service=git-upload-pack\n")+b"0000"+
                         acq.packet(head+b" HEAD\0ofs-delta\n")+
                         acq.packet(head+b" refs/heads/main\n")+b"0000")
        ordinary = b"alpha002 synthetic positive hash probe\n"
        oid = hashlib.sha1(b"blob "+str(len(ordinary)).encode()+b"\0"+ordinary).hexdigest()
        admission.transport.request.side_effect = [
            (advertisement, {b"content-type": b"application/x-git-upload-pack-advertisement"}),
            (b"0008NAK\n"+pack, {b"content-type": b"application/x-git-upload-pack-result"})]
        packed = b"pack\t"+pack[-20:].hex().encode("ascii")+b"\n"
        pool = mock.Mock()
        with mock.patch.object(boot, "trusted_bytes", return_value=b"fixture"), \
             mock.patch.object(acq, "run_tool", side_effect=[
                 (1, b"", b"collision"), (0, oid.encode()+b"\n", b""), (0, packed, b"")]) as tool:
            with self.assertRaisesRegex(ValueError, "strict Git pack identity"):
                acq.verify_git(admission, pool, binding.path, work_fd=binding.fd)
            self.assertEqual(tool.call_count, 3)
            store = tool.call_args.kwargs["git_store"]
            self.assertFalse(store.indexed)
            self.assertTrue(store.closed)
            pool.put.assert_not_called()
        self.assertEqual(os.listdir(binding.fd), [])

    def test_git_cleanup_foreign_regular_and_primary_failure(self):
        for name in ("refs/tags/foreign", "objects/pack/temporary-pack"):
            with self.subTest(name=name):
                admission, _, _ = self.synthetic_index_inputs()
                binding = self.synthetic_work_binding(admission)
                store = acq.new_git_store(binding, admission.record["checkout"])
                root = Path(binding.path)/acq.GIT_STORE_NAME
                with self.assertRaisesRegex(ValueError, "synthetic primary failure"):
                    with store:
                        (root/name).write_bytes(b"foreign regular")
                        raise ValueError("synthetic primary failure")
                self.assertEqual((root/name).read_bytes(), b"foreign regular")
                self.assertEqual(store.cleanup_state, "inspection-or-removal-incomplete")
                self.assertTrue(store.closed)
                self.assertIsNone(binding.store)
                self.assertTrue(admission.failed)
                self.assertTrue(admission.transport.budget.failed)
                for fd in store.dirs.values():
                    with self.assertRaises(OSError):
                        os.fstat(fd)

    def test_git_cleanup_refuses_replaced_pack_index_and_config(self):
        for which in ("pack", "index", "config"):
            with self.subTest(which=which):
                admission, pack, _ = self.synthetic_index_inputs()
                binding, store = self.synthetic_store(admission)
                p, i, _, packed = self.synthetic_index_outputs(binding, pack)
                store.accept_outputs(pack, packed)
                path = {"pack": p, "index": i,
                        "config": Path(binding.path)/acq.GIT_STORE_NAME/"config"}[which]
                raw = path.read_bytes()
                new = path.with_name(path.name+"-replacement")
                new.write_bytes(raw)
                new.replace(path)
                with self.assertRaises(ValueError):
                    store.check()
                with self.assertRaisesRegex(ValueError, "substituted private Git cleanup file"):
                    store.close()
                self.assertEqual(path.read_bytes(), raw)
                self.assertTrue(store.closed)
                self.assertTrue(admission.failed)
                self.assertTrue(admission.transport.budget.failed)
                for fd in store.dirs.values():
                    with self.assertRaises(OSError):
                        os.fstat(fd)

    def test_git_cleanup_partial_mkdir_open_and_identity_failure(self):
        for key in ("", "objects/info"):
            for failure in ("open", "identity"):
                with self.subTest(key=key, failure=failure):
                    admission, _, _ = self.synthetic_index_inputs()
                    binding = self.synthetic_work_binding(admission)
                    store = acq.new_git_store(binding, admission.record["checkout"])
                    leaf = key.rpartition("/")[2] if key else acq.GIT_STORE_NAME
                    original_open = os.open
                    original_identity = acq.directory_identity
                    def fail_open(path, flags, *args, **kw):
                        if (failure == "open" and path == leaf and
                                store.dir_stages.get(key) == "mkdir"):
                            raise OSError("synthetic post-mkdir open failure")
                        return original_open(path, flags, *args, **kw)
                    def fail_identity(fd):
                        if (failure == "identity" and store.dirs.get(key) == fd and
                                store.dir_stages.get(key) == "opened"):
                            raise ValueError("synthetic post-open identity failure")
                        return original_identity(fd)
                    with mock.patch.object(acq.os, "open", side_effect=fail_open), \
                         mock.patch.object(acq, "directory_identity", side_effect=fail_identity):
                        with self.assertRaisesRegex((OSError, ValueError), "synthetic post-"):
                            with store:
                                self.fail("incomplete directory accepted")
                    root = Path(binding.path)/acq.GIT_STORE_NAME
                    self.assertTrue((root/key).is_dir())
                    self.assertEqual(store.dir_stages[key], "mkdir" if failure == "open" else "opened")
                    self.assertNotIn(key, store.identities)
                    self.assertTrue(store.closed)
                    self.assertIsNone(binding.store)
                    self.assertTrue(admission.failed)
                    self.assertTrue(admission.transport.budget.failed)
                    for fd in store.dirs.values():
                        with self.assertRaises(OSError):
                            os.fstat(fd)

    def test_git_cleanup_attributed_metadata_short_write_and_unknown_registration(self):
        for failure in ("short", "write", "registration"):
            with self.subTest(failure=failure):
                admission, _, _ = self.synthetic_index_inputs()
                binding = self.synthetic_work_binding(admission)
                store = acq.new_git_store(binding, admission.record["checkout"])
                original_write, original_open = os.write, os.open
                opened = []
                def capture_open(path, flags, *args, **kw):
                    fd = original_open(path, flags, *args, **kw)
                    if path == "HEAD" and flags & os.O_EXCL:
                        opened.append(fd)
                    return fd
                def write(fd, raw):
                    if failure == "registration":
                        return original_write(fd, raw)
                    count = original_write(fd, raw[:3])
                    if failure == "write":
                        raise OSError("synthetic metadata write failure")
                    return count
                original_record = store.record_file
                def record(key, name, identity):
                    if failure == "registration":
                        raise ValueError("synthetic registration failure")
                    return original_record(key, name, identity)
                with mock.patch.object(acq.os, "open", side_effect=capture_open), \
                     mock.patch.object(acq.os, "write", side_effect=write), \
                     mock.patch.object(store, "record_file", side_effect=record):
                    with self.assertRaisesRegex((OSError, ValueError), "metadata write|registration failure"):
                        with store:
                            self.fail("failed metadata accepted")
                self.assertEqual(len(opened), 1)
                for fd in (*opened, *store.dirs.values()):
                    with self.assertRaises(OSError):
                        os.fstat(fd)
                self.assertTrue(store.closed)
                self.assertIsNone(binding.store)
                if failure == "registration":
                    self.assertEqual(store.metadata_stages["HEAD"], "identified")
                    self.assertNotIn(("", "HEAD"), store.owned)
                    self.assertTrue((Path(binding.path)/acq.GIT_STORE_NAME/"HEAD").is_file())
                    self.assertTrue(admission.failed)
                    self.assertTrue(admission.transport.budget.failed)
                else:
                    self.assertEqual(store.metadata_stages["HEAD"], "recorded")
                    self.assertIn(("", "HEAD"), store.owned)
                    self.assertEqual(store.cleanup_state, "complete")
                    self.assertEqual(os.listdir(binding.fd), [])

    def test_git_cleanup_verified_partial_pack_and_unattributed_child_output(self):
        for remove_unknown in (False, True):
            with self.subTest(remove_unknown=remove_unknown):
                admission, pack, _ = self.synthetic_index_inputs()
                binding, store = self.synthetic_store(admission)
                p, i, index, packed = self.synthetic_index_outputs(binding, pack)
                i.write_bytes(index[:-1])
                with self.assertRaises(ValueError):
                    store.accept_outputs(pack, packed)
                self.assertFalse(store.indexed)
                self.assertEqual(store.output_stage, "pack-verified")
                self.assertIn(("objects/pack", p.name), store.owned)
                self.assertNotIn(("objects/pack", i.name), store.owned)
                if remove_unknown:
                    # Fixture-only removal, not a production cleanup allowance.
                    i.unlink()
                    store.close()
                    self.assertEqual(store.cleanup_state, "complete")
                    self.assertEqual(os.listdir(binding.fd), [])
                else:
                    with self.assertRaisesRegex(ValueError, "unattributed private Git cleanup"):
                        store.close()
                    self.assertEqual(p.read_bytes(), pack)
                    self.assertEqual(i.read_bytes(), index[:-1])
                    self.assertTrue(admission.failed)
                    self.assertTrue(admission.transport.budget.failed)

    def test_git_reverse_index_policy_is_exact_and_sidefile_is_not_cleaned(self):
        admission, pack, _ = self.synthetic_index_inputs()
        binding, store = self.synthetic_store(admission)
        root = Path(binding.path)/acq.GIT_STORE_NAME
        self.assertEqual((root/"config").read_bytes(),
                         b"[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
                         b"[pack]\n\twriteReverseIndex = false\n")
        argv = store.prefix+["index-pack", "--strict", "--stdin"]
        kw = dict(work=binding.path, git_work=binding, git_store=store)
        self.assertEqual(acq.tool_file_limit(admission, "git", argv, pack, 4096, len(pack), **kw),
                         len(pack))
        with mock.patch.object(boot, "open_trusted") as opened:
            for extra in ("--rev-index", "--no-rev-index"):
                with self.assertRaisesRegex(ValueError, "exact index-pack operation"):
                    acq.run_tool(admission, "git", argv+[extra], pack, 4096, binding.path,
                                 file_cap=len(pack), git_work=binding, git_store=store)
            opened.assert_not_called()
        p, i, _, packed = self.synthetic_index_outputs(binding, pack)
        rev = p.with_suffix(".rev")
        rev.write_bytes(b"unexpected sidefile")
        with self.assertRaisesRegex(ValueError, "layout/output inventory"):
            store.accept_outputs(pack, packed)
        with self.assertRaisesRegex(ValueError, "unattributed private Git cleanup"):
            store.close()
        self.assertEqual(rev.read_bytes(), b"unexpected sidefile")
        self.assertTrue(p.is_file())
        self.assertTrue(i.is_file())
        self.assertFalse(store.indexed)

    def test_git_cleanup_refuses_directory_and_mount_substitution(self):
        for failure in ("directory", "mount"):
            with self.subTest(failure=failure):
                admission, _, _ = self.synthetic_index_inputs()
                binding, store = self.synthetic_store(admission)
                path = Path(binding.path)/acq.GIT_STORE_NAME/"objects"/"pack"
                if failure == "directory":
                    saved = path.with_name("saved-pack")
                    path.rename(saved)
                    path.mkdir(mode=0o700)
                    (path/"marker").write_bytes(b"foreign directory")
                    with self.assertRaises(ValueError):
                        store.close()
                    self.assertEqual((path/"marker").read_bytes(), b"foreign directory")
                    self.assertTrue(saved.is_dir())
                else:
                    identity = acq.directory_identity
                    def changed_mount(fd):
                        result = identity(fd)
                        if fd == store.dirs["objects/pack"]:
                            return result[:4]+(result[4]+1,)
                        return result
                    with mock.patch.object(acq, "directory_identity", side_effect=changed_mount):
                        with self.assertRaisesRegex(ValueError, "retained private Git directory identity"):
                            store.close()
                    self.assertTrue(path.is_dir())
                self.assertTrue(store.closed)
                self.assertTrue(admission.failed)
                self.assertTrue(admission.transport.budget.failed)
                for fd in store.dirs.values():
                    with self.assertRaises(OSError):
                        os.fstat(fd)

    def test_git_inspection_enumeration_and_hash_deadline(self):
        deadline = FakeDeadline()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path/"a").write_bytes(b"x"*131072)
            (path/"b").write_bytes(b"y")
            fd = boot.private_directory(tmp)
            try:
                with mock.patch.object(deadline, "remaining",
                                       side_effect=[1.0, 1.0, ValueError("synthetic deadline")]):
                    with self.assertRaisesRegex(ValueError, "synthetic deadline"):
                        acq.git_names(fd, deadline)
                for n in range(acq.GIT_ENTRY_CAP):
                    (path/("extra-"+str(n))).write_bytes(b"")
                with self.assertRaisesRegex(ValueError, "inventory ceiling"):
                    acq.git_names(fd, deadline)
                actual_read = os.read
                reads = []
                def read_once(child_fd, count):
                    reads.append(child_fd)
                    return actual_read(child_fd, count)
                def remaining(phase):
                    if reads:
                        raise ValueError("synthetic hash deadline")
                    return 1.0
                with mock.patch.object(acq.os, "read", side_effect=read_once), \
                     mock.patch.object(deadline, "remaining", side_effect=remaining):
                    with self.assertRaisesRegex(ValueError, "synthetic hash deadline"):
                        acq.git_file(fd, "a", 131072, deadline=deadline, read=True)
                self.assertEqual(len(reads), 1)
                with self.assertRaises(OSError):
                    os.fstat(reads[0])
                with mock.patch.object(deadline, "remaining",
                                       side_effect=[1.0, ValueError("synthetic digest deadline")]):
                    with self.assertRaisesRegex(ValueError, "synthetic digest deadline"):
                        acq.git_digest(b"x"*131072, "sha256", deadline)
            finally:
                os.close(fd)

    def test_git_fresh_prelaunch_deadline_after_final_identity_check(self):
        admission, pack, _ = self.synthetic_index_inputs()
        pin = boot.identity(b"synthetic static tool")
        admission.policy = {"tools": {"git": {"path": "/synthetic/git", **pin}},
                            "host_files": {"/synthetic/git": pin}}
        binding, store = self.synthetic_store(admission)
        argv = store.prefix+["index-pack", "--strict", "--stdin"]
        authorize = store.authorize
        calls = []
        def checked(*args, **kw):
            authorize(*args, **kw)
            calls.append(True)
        def remaining(phase):
            if len(calls) == 2:
                raise ValueError("synthetic prelaunch deadline")
            return 1.0
        with tempfile.TemporaryFile() as inert:
            os.fchmod(inert.fileno(), 0o700)
            tool_fd = os.dup(inert.fileno())
            with mock.patch.object(store, "authorize", side_effect=checked), \
                 mock.patch.object(admission.deadline, "remaining", side_effect=remaining), \
                 mock.patch.object(boot, "open_trusted", return_value=(tool_fd, b"synthetic static tool")), \
                 mock.patch.object(boot, "static_elf"), \
                 mock.patch.object(acq.tempfile, "TemporaryFile", side_effect=lambda **kw: io.BytesIO()), \
                 mock.patch.object(acq.subprocess, "Popen") as child:
                with self.assertRaisesRegex(ValueError, "synthetic prelaunch deadline"):
                    acq.run_tool(admission, "git", argv, pack, 4096, binding.path,
                                 file_cap=len(pack), git_work=binding, git_store=store)
                child.assert_not_called()
            self.assertEqual(len(calls), 2)
            with self.assertRaises(OSError):
                os.fstat(tool_fd)

    def test_git_expired_cleanup_closes_fds_without_new_phase_or_unlink(self):
        admission, _, _ = self.synthetic_index_inputs()
        binding, store = self.synthetic_store(admission)
        root = Path(binding.path)/acq.GIT_STORE_NAME
        with mock.patch.object(admission.deadline, "remaining",
                               side_effect=ValueError("synthetic expired transfer")) as remaining, \
             mock.patch.object(acq.os, "unlink") as unlink, \
             mock.patch.object(acq.os, "rmdir") as rmdir:
            with self.assertRaisesRegex(ValueError, "synthetic expired transfer"):
                store.close()
            remaining.assert_called_once_with("transfer")
            unlink.assert_not_called()
            rmdir.assert_not_called()
        self.assertTrue((root/"HEAD").is_file())
        self.assertTrue(store.closed)
        self.assertIsNone(binding.store)
        self.assertTrue(admission.failed)
        self.assertTrue(admission.transport.budget.failed)
        self.assertEqual(store.cleanup_state, "inspection-or-removal-incomplete")
        for fd in store.dirs.values():
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_git_cleanup_attempts_all_descriptor_closes_after_failure(self):
        admission, _, _ = self.synthetic_index_inputs()
        binding, store = self.synthetic_store(admission)
        actual_close = os.close
        fds = list(reversed(tuple(store.dirs.values())))
        calls = []
        def close(fd):
            actual_close(fd)
            if fd in fds:
                calls.append(fd)
                if fd == fds[0]:
                    raise OSError("synthetic descriptor close failure")
        with mock.patch.object(acq.os, "close", side_effect=close):
            with self.assertRaisesRegex(OSError, "synthetic descriptor close failure"):
                store.close()
        self.assertEqual(calls, fds)
        self.assertTrue(store.closed)
        self.assertIsNone(binding.store)
        self.assertTrue(admission.failed)
        self.assertTrue(admission.transport.budget.failed)
        self.assertEqual(store.cleanup_state, "descriptor-close-incomplete")
        for fd in fds:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_git_batch_verifies_raw_and_typed_identity(self):
        raw = b"synthetic object"
        oid = hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
        objects = {oid: {"type": "blob", **boot.identity(raw)}}
        batch = (oid+" blob "+str(len(raw))+"\n").encode()+raw+b"\n"
        got = []
        acq.parse_object_batch(batch, objects, lambda body, rec: got.append((body, rec)))
        self.assertEqual(got, [(raw, boot.identity(raw))])
        for changed in (batch+b"x", batch[:-2]+b"z\n", batch.replace(b" blob ", b" tree ")):
            with self.assertRaises(ValueError):
                acq.parse_object_batch(changed, objects, lambda *_: None)

    def test_git_tree_literal_path_and_mode(self):
        self.assertEqual(acq.object_edges("tree", b"100644 a+@b\0"+b"x"*20), 1)
        for name in (b"..", b".git", b"a/b", b"@"):
            # A literal @ is allowed; no argument parsing is involved.
            if name == b"@":
                self.assertEqual(acq.object_edges("tree", b"100644 "+name+b"\0"+b"x"*20), 1)
            else:
                with self.assertRaises(ValueError):
                    acq.object_edges("tree", b"100644 "+name+b"\0"+b"x"*20)
        with self.assertRaises(ValueError):
            acq.object_edges("tree", b"120000 a\0"+b"x"*20)
        with self.assertRaises(ValueError):
            acq.object_edges("tree", b"100644 b\0"+b"x"*20+b"100644 a\0"+b"y"*20)

    def test_signature_status_requires_exact_fingerprint_and_no_errors(self):
        fingerprint = "A"*40
        status = (b"[GNUPG:] NEWSIG\n[GNUPG:] VALIDSIG "+fingerprint.encode()+
                  b" 1970-01-01 1000 0 4 0 1 8 01\n")
        acq.verified_signature(status, fingerprint)
        with self.assertRaises(ValueError):
            acq.verified_signature(status, "B"*40)
        with self.assertRaises(ValueError):
            acq.verified_signature(status+b"[GNUPG:] EXPKEYSIG synthetic\n", fingerprint)
        with self.assertRaises(ValueError):
            acq.verified_signature(status.replace(b" 1 8 01", b" 1 2 01"), fingerprint)

    def test_signed_release_index_scope_and_freshness(self):
        idx = boot.identity(b"synthetic index")
        path = "main/binary-amd64/Packages.xz"
        raw = ("Suite: noble\nCodename: noble\nArchitectures: amd64\nComponents: main\n"
               "Date: Thu, 01 Jan 1970 00:00:00 +0000\n"
               "Valid-Until: Thu, 01 Jan 1970 01:00:00 +0000\n"
               "SHA256:\n "+idx["sha256"]+" "+str(idx["bytes"])+" "+path+"\n").encode()
        acq.release_index(raw, path, idx, "noble", "noble", "main", 1000)
        with self.assertRaisesRegex(ValueError, "freshness"):
            acq.release_index(raw, path, idx, "noble", "noble", "main", 3600)
        with self.assertRaisesRegex(ValueError, "index absent"):
            acq.release_index(raw, path, boot.identity(b"other"), "noble", "noble", "main", 1000)

    def test_package_filename_is_signed_not_caller_redirect(self):
        archive = boot.identity(b"synthetic deb")
        name = "synthetic-package"
        filename = "pool/main/s/synthetic-package/synthetic-package_1_amd64.deb"
        raw = ("Package: "+name+"\nVersion: 1\nArchitecture: amd64\nFilename: "+filename+
               "\nSize: "+str(archive["bytes"])+"\nSHA256: "+archive["sha256"]+"\n").encode()
        package = dict(version="1", arch="amd64", archive=archive,
                       url="https://archive.ubuntu.com/ubuntu/"+filename)
        self.assertEqual(acq.selected_package(raw, name, package, "archive.ubuntu.com"), filename)
        package["url"] = "https://security.ubuntu.com/ubuntu/"+filename
        with self.assertRaisesRegex(ValueError, "Filename"):
            acq.selected_package(raw, name, package, "archive.ubuntu.com")
        with self.assertRaises(ValueError):
            acq.package_url("https://archive.ubuntu.com/ubuntu/pool/../wrong.deb")

    def test_deb822_duplicate_fields_denied(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            list(acq.paragraphs(b"Package: a\nPackage: b\n", 64))

    def test_deb_ar_bounds_and_duplicate_members(self):
        items = [("debian-binary", b"2.0\n"), ("control.tar.xz", b"c"), ("data.tar.xz", b"d")]
        raw = synthetic_ar(items)
        self.assertEqual(acq.deb_ar(raw), dict(items))
        with self.assertRaises(ValueError):
            acq.deb_ar(raw[:-1])
        with self.assertRaises(ValueError):
            acq.deb_ar(synthetic_ar(items+[items[1]]))

    def test_selected_tar_regular_only_no_path_alias(self):
        raw = synthetic_tar([("./usr/bin/tool", b"synthetic")])
        self.assertEqual(acq.tar_members(raw, {"usr/bin/tool"}), {"usr/bin/tool": b"synthetic"})
        for items, wanted in (
                ([("../bad", b"x")], {"bad"}),
                ([("tool", None)], {"tool"}),
                ([("dir", None), ("dir/tool", b"x")], {"dir/tool"}),
                ([("tool", b"a"), ("tool", b"b")], {"tool"})):
            with self.assertRaises(ValueError):
                acq.tar_members(synthetic_tar(items), wanted)

    def test_bounded_xz_and_gzip_decompression(self):
        raw = b"synthetic"*10
        xz = lzma.compress(raw)
        compressor = zlib.compressobj(wbits=16+zlib.MAX_WBITS)
        gz = compressor.compress(raw)+compressor.flush()
        for data, kind in ((xz, "xz"), (gz, "gz")):
            self.assertEqual(acq.inflate(data, kind, len(raw)), raw)
            with self.assertRaises(ValueError):
                acq.inflate(data, kind, len(raw)-1)
            with self.assertRaises(ValueError):
                acq.inflate(data+b"x", kind, len(raw))

    def test_pool_exact_deduplicated_inventory(self):
        r = boot.identity(b"synthetic")
        recipe = dict(runtime={"x": r}, host={"y": r}, build={"z": r},
                      repository={"objects": {"a"*40: {"type": "blob", **r}}},
                      packages={}, runner_evidence=r, git_evidence=r, observer={"evidence": r})
        self.assertEqual(acq.expected_pool(recipe), {r["sha256"]: r})


    def synthetic_admission_fixture(self, *, provider_mismatch=None):
        # Reuse the unchanged staging consumer's deliberately invented fixture.
        # No live launcher, approved external input, key, network or tool.
        import test_alpha002_provision as fixture
        p = fixture.p
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        plan_name = "tools/rom/manifests/alpha-002-composition.json"
        plan_raw = boot.canonical({"synthetic": True})
        original = fixture.Fixture.object
        def object_with_plan(f, kind, raw):
            if kind == "blob" and raw == b"synthetic source "+plan_name.encode():
                raw = plan_raw
                f.tracked[plan_name] = raw
            return original(f, kind, raw)
        with mock.patch.object(p, "REQUIRED_SOURCE", boot.REQUIRED_SOURCE), \
             mock.patch.object(fixture.Fixture, "object", object_with_plan):
            f = fixture.Fixture(root)
        recipe_raw, manifest_raw, _ = f.parameters()
        recipe, manifest = f.recipe, f.manifest
        record, observed, deployment, statuses = synthetic_authority()
        record.update(checkout=f.repository["checkout"], ancestor=f.repository["ancestor"],
                      recipe_sha256=boot.sha(recipe_raw), runtime_manifest_sha256=boot.sha(manifest_raw),
                      plan_sha256=boot.sha(plan_raw), limits_sha256=boot.sha(boot.canonical(recipe["limits"])),
                      supervisor_sha256=manifest["files"]["repo/tools/rom/alpha002_supervisor.py"]["sha256"],
                      log_retention_until_unix=2000000000)
        def payload(name):
            return f.payloads[recipe["runtime"][name]["sha256"]]
        env_raw, rights_raw = payload("inputs/environment.json"), payload("inputs/public-log-review.json")
        record["environment_sha256"] = boot.sha(boot.canonical(boot.parse(env_raw)))
        record["public_log_review_sha256"] = boot.sha(rights_raw)
        host = dict(f.runner)
        bootstrap_path = "/synthetic/provider/alpha002_provider_bootstrap.py"
        host[bootstrap_path] = boot.identity(f.tracked["tools/rom/alpha002_provider_bootstrap.py"])
        acquisition_path = "/synthetic/acquisition/alpha002_provider_acquisition.py"
        host[acquisition_path] = boot.identity(f.tracked["tools/rom/alpha002_provider_acquisition.py"])
        if provider_mismatch is not None:
            # Coherent independently pinned TEST policy but different bytes
            # from its declared repository source. No production authority.
            host[{"bootstrap": bootstrap_path, "acquisition": acquisition_path}[provider_mismatch]] = (
                boot.identity(b"synthetic different provider source"))
        ca_path, collision_path, keyring_path = "/synthetic/ca", "/synthetic/collision", "/synthetic/keyring"
        host[ca_path] = boot.identity(b"synthetic CA")
        host[collision_path] = boot.identity(b"synthetic collision")
        package = recipe["packages"]["fonts-dejavu-core"]
        host[keyring_path] = package["keyring"]
        tools = {}
        for role in ("git", "gpgv", "zstd"):
            name = "/synthetic/"+role
            host[name] = boot.identity(("synthetic "+role).encode())
            tools[role] = {"path": name, **host[name]}
        dirs = {}
        for role in ("consumption_dir", "work_dir", "pool_dir"):
            folder = root/role
            folder.mkdir(mode=0o700)
            dirs[role] = str(folder)
        policy = {"schema": 1, "checkout": record["checkout"], "recipe_sha256": record["recipe_sha256"],
                  "manifest_sha256": record["runtime_manifest_sha256"], "runner_image": recipe["runner_image"],
                  "bootstrap_path": bootstrap_path, "host_files": host, "ca_path": ca_path,
                  "endpoints": {"api.github.com": "192.0.2.1", "github.com": "192.0.2.2",
                                "archive.ubuntu.com": "192.0.2.3"},
                  "service_uid": os.geteuid(), "tools": tools,
                  "ubuntu": {"fonts-dejavu-core": {"host": "archive.ubuntu.com", "suite": "synthetic",
                      "codename": "synthetic", "component": "main", "index_path": "main/binary-amd64/Packages.xz",
                      "keyring_path": keyring_path, "signing_fingerprint": "A"*40,
                      "license_member": "usr/share/doc/fonts-dejavu-core/copyright"}},
                  "git_collision": {"path": collision_path, **host[collision_path]},
                  "deployment_id": 16, "deployment_actor_id": 17, "deployment_app_id": 18, **dirs}
        boot.policy_shape(policy)
        policy_raw = boot.canonical(policy)
        record["bootstrap_sha256"] = boot.sha(policy_raw)
        proofs = {key: ("synthetic review "+key).encode() for key in boot.PROOFS}
        proofs["bootstrap"] = policy_raw
        provider_raw = boot.canonical({"kind": "alpha002-provider-review",
            "scope": {k: record[k] for k in ("checkout", "ancestor", "workflow_blob", "run_id", "job_id", "attempt")},
            "recipe_sha256": record["recipe_sha256"], "manifest_sha256": record["runtime_manifest_sha256"],
            "proofs": {k: boot.identity(v) for k, v in proofs.items()}})
        record["provider_evidence_sha256"] = boot.sha(provider_raw)
        metadata_raw = boot.canonical({"kind": "alpha002-owner-metadata-review", "issuer_id": boot.OWNER_ID,
            "checkout": record["checkout"], "run_id": record["run_id"], "job_id": record["job_id"],
            "retention_until_unix": record["log_retention_until_unix"], "disclosure": boot.METADATA,
            "raw_trace": False, "raw_api": False, "distribution_approved": False})
        record["metadata_review_sha256"] = boot.sha(metadata_raw)
        record_raw = boot.canonical(record)
        observed["run"]["head_sha"] = record["checkout"]
        observed["jobs"]["jobs"][0]["head_sha"] = record["checkout"]
        observed["history"][0]["comment"] = "ALPHA002 "+boot.sha(record_raw)
        deployment.update(sha=record["checkout"], id=16, creator={"id": 17},
                          performed_via_github_app={"id": 18})
        statuses[0].update(id=19, creator={"id": 17}, performed_via_github_app={"id": 18},
            deployment_url="https://api.github.com/repos/"+boot.REPO+"/deployments/16")
        workflow_raw = f.tracked[boot.WORKFLOW]
        main = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": record["checkout"]}}
        source = {"path": boot.WORKFLOW, "type": "file", "encoding": "base64",
                  "sha": boot.WORKFLOW_BLOB, "size": len(workflow_raw),
                  "content": base64.b64encode(workflow_raw).decode("ascii")}
        api = [observed[k] for k in ("run", "jobs", "workflow", "environment", "history")]
        api += [{"total_count": 1, "branch_policies": [{"id": 20, "type": "branch", "name": "main"}]},
                deployment, statuses, main, source]
        bodies = [boot.canonical(v) for v in api]
        bounds = [{"body": len(raw), "wire": len(raw)+256, "media": "application/json"} for raw in bodies]
        bounds += [{"body": 8192, "wire": 8448, "media": "application/x-git-upload-pack-advertisement"},
                   {"body": boot.MIB, "wire": boot.MIB+256, "media": "application/x-git-upload-pack-result"}]
        bounds += [{"body": package[k]["bytes"], "wire": package[k]["bytes"]+256,
                    "media": "application/octet-stream"} for k in ("release", "index", "archive")]
        paths = {k: ["100644", v] for k, v in f.paths.items()}
        config = {k: payload(k) for k in ("inputs/closure.json", "inputs/observer-build.json",
                                        boot.FONTCONFIG, boot.MAGICK_POLICY)}
        config["observer_evidence"] = f.payloads[recipe["observer"]["evidence"]["sha256"]]
        fit = {"kind": "alpha002-independent-feasibility-v1",
               "acquisition_path": acquisition_path,
               "scope": {"record_sha256": boot.sha(record_raw), "policy_sha256": boot.sha(policy_raw),
                         "recipe_sha256": record["recipe_sha256"], "manifest_sha256": record["runtime_manifest_sha256"]},
               "paths": paths, "ancestor_paths": {k: paths[k] for k in boot.REQUIRED_SOURCE},
               "configs": {k: base64.b64encode(v).decode("ascii") for k, v in config.items()},
               "responses": bounds, "allocation": {"admission": 30, "transfer": 40, "seal": 20,
                                                     "preview": 20, "overhead": 5},
               "peaks": {"storage": 2<<30, "entries": 40000, "memory": 2<<30, "pids": 128,
                         "block_bytes": 4096, "additional_storage": 512*boot.MIB,
                         "additional_entries": 100, "parent_memory": 768*boot.MIB}}
        return dict(f=f, policy=policy, policy_raw=policy_raw, record=record, record_raw=record_raw,
                    recipe_raw=recipe_raw, manifest_raw=manifest_raw, provider_raw=provider_raw, proofs=proofs,
                    plan_raw=plan_raw, env_raw=env_raw, rights_raw=rights_raw, metadata_raw=metadata_raw,
                    fit=fit, bodies=bodies, api=api)

    def mocked_admission(self, f, *, fit=None, bodies=None):
        # Mock every actual network boundary; only private local fixture FDs
        # and the actual provider declaration/state logic are used.
        fit_raw = boot.canonical(f["fit"] if fit is None else fit)
        streams = []
        for body in f["bodies"] if bodies is None else bodies:
            stream = FakeStream(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "+
                                str(len(body)).encode()+b"\r\n\r\n"+body)
            tls = mock.MagicMock()
            tls.__enter__.return_value = tls
            tls.recv.side_effect = stream.recv
            tls.selected_alpn_protocol.return_value = "http/1.1"
            streams.append(tls)
        context = mock.Mock(check_hostname=True, verify_mode=boot.ssl.CERT_REQUIRED)
        context.get_ca_certs.return_value = [b"synthetic CA certificate"]
        context.wrap_socket.side_effect = streams
        patches = (
            mock.patch.object(boot.time, "time_ns", return_value=1000*boot.NS),
            mock.patch.object(boot.time, "time", return_value=1000),
            mock.patch.object(boot.time, "monotonic_ns", return_value=10*boot.NS),
            mock.patch.object(boot, "startup", side_effect=lambda raw, pin, **kw: boot.parse(raw, exact=True)),
            mock.patch.object(boot, "service_directory", side_effect=lambda path, expected: boot.private_directory(path)),
            mock.patch.object(boot, "trusted_bytes", return_value=b"synthetic CA"),
            mock.patch.object(boot.ssl, "SSLContext", return_value=context),
            mock.patch.object(boot.socket, "socket", return_value=mock.MagicMock()))
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        admission = boot.Admission(f["policy_raw"], boot.identity(f["policy_raw"]),
            999*boot.NS, 9*boot.NS, 309*boot.NS, record_raw=f["record_raw"],
            record_pin=boot.identity(f["record_raw"]), feasibility_raw=fit_raw,
            feasibility_pin=boot.identity(fit_raw))
        self.addCleanup(admission.close)
        args = (f["record_raw"], "synthetic-test-token", f["policy"]["consumption_dir"],
                f["recipe_raw"], f["manifest_raw"], f["provider_raw"], f["proofs"],
                f["plan_raw"], f["env_raw"], f["rights_raw"], f["metadata_raw"])
        return admission, args, context

    def test_admission_requires_separate_external_pins_before_host_access(self):
        with mock.patch.object(boot.time, "time_ns", return_value=1000*boot.NS), \
             mock.patch.object(boot.time, "monotonic_ns", return_value=10*boot.NS), \
             mock.patch.object(boot, "startup") as startup:
            for which in ("policy", "record", "feasibility"):
                values = {k: boot.identity(k.encode()) for k in ("policy", "record", "feasibility")}
                values[which] = boot.identity(b"wrong")
                with self.assertRaisesRegex(ValueError, "pinned bytes mismatch"):
                    boot.Admission(b"policy", values["policy"], 999*boot.NS, 9*boot.NS, 309*boot.NS,
                        record_raw=b"record", record_pin=values["record"], feasibility_raw=b"feasibility",
                        feasibility_pin=values["feasibility"])
            startup.assert_not_called()
            with self.assertRaises(TypeError):
                boot.Admission(b"policy", boot.identity(b"policy"), 999*boot.NS, 9*boot.NS, 309*boot.NS)

    def test_complete_declaration_preflight_matches_consumer_fixture(self):
        f = self.synthetic_admission_fixture()
        import alpha002_provision as p
        import alpha002_git_closure as git
        recipe, manifest = f["f"].recipe, f["f"].manifest
        tick = lambda: None
        pool, raw = boot.declaration_preflight(f["record"], f["policy"], recipe, manifest, f["fit"], tick)
        boot.config_declarations(recipe, manifest, f["fit"], f["env_raw"], tick)
        self.assertEqual(pool, acq.expected_pool(recipe))
        self.assertEqual(p.manifest_shape(manifest), sum(r["bytes"] for r in manifest["files"].values()))
        records, _, _ = p.source_records(recipe)
        self.assertTrue(records)
        p.consumer_caps(manifest)
        load = lambda rec: f["f"].payloads[rec["sha256"]]
        paths = git.closure(recipe["repository"], load, tick, p.REQUIRED_SOURCE)
        self.assertEqual({k: list(v) for k, v in paths.items()}, f["fit"]["paths"])
        p.runtime_checks(recipe, manifest, paths, mock.Mock(load=load), tick)
        self.assertEqual(raw, sum(r["bytes"] for r in recipe["repository"]["objects"].values()))

    def test_preflight_rejects_scope_graph_paths_and_configuration(self):
        f = self.synthetic_admission_fixture()
        for case in ("rom", "graph", "mode", "ancestor", "unused-package", "depth", "config"):
            with self.subTest(case=case):
                recipe, manifest = copy.deepcopy(f["f"].recipe), copy.deepcopy(f["f"].manifest)
                policy, fit = copy.deepcopy(f["policy"]), copy.deepcopy(f["fit"])
                if case == "rom":
                    recipe["runtime"]["inputs/foreign.img"] = recipe["runtime"]["inputs/environment.json"]
                elif case == "graph":
                    recipe["graphs"]["worker"]["roots"].append("/unknown")
                elif case == "mode":
                    manifest["files"]["usr/bin/git"]["mode"] = 0o644
                elif case == "ancestor":
                    fit["ancestor_paths"][boot.WORKFLOW] = ["100755", boot.WORKFLOW_BLOB]
                elif case == "unused-package":
                    recipe["packages"]["extra"] = recipe["packages"]["fonts-dejavu-core"]
                    policy["ubuntu"]["extra"] = policy["ubuntu"]["fonts-dejavu-core"]
                elif case == "depth":
                    name = "/".join(["d"]*65)
                    manifest["files"][name] = manifest["files"]["usr/bin/git"]
                else:
                    fit["configs"][boot.FONTCONFIG] = base64.b64encode(b"foreign").decode("ascii")
                with self.assertRaises(ValueError):
                    boot.declaration_preflight(f["record"], policy, recipe, manifest, fit, lambda: None)
                    boot.config_declarations(recipe, manifest, fit, f["env_raw"], lambda: None)

    def test_admission_exact_schedule_and_consumed_state_positive(self):
        f = self.synthetic_admission_fixture()
        admission, args, context = self.mocked_admission(f)
        admission.authenticate(*args)
        self.assertEqual(admission.transport.budget.api_requests, 10)
        self.assertEqual(admission.transport.budget.requests, 10)
        self.assertEqual(len(admission.transport.schedule), 15)
        self.assertEqual(len(boot.parse(admission.state_raw)), 12)
        self.assertEqual(len(admission.approved), 8)
        self.assertEqual(len(f["proofs"]), 14)
        self.assertEqual(context.wrap_socket.call_count, 10)
        for call in context.wrap_socket.call_args_list:
            self.assertEqual(call.kwargs, {"server_hostname": "api.github.com", "suppress_ragged_eofs": False})
        marker = Path(f["policy"]["consumption_dir"])/"run-13-attempt-1"
        self.assertEqual(marker.read_bytes(), f["record_raw"])
        self.assertEqual(admission.deadline.transfer_end_ns, 50*boot.NS)
        self.assertNotIn("synthetic-test-token", boot.canonical(admission.transport.ledger).decode())
        admission.acquisition_started = True
        admission.check_binding("transfer")
        admission.close()
        self.assertEqual(marker.read_bytes(), f["record_raw"])

    def test_admission_preflight_and_bad_api_fail_before_consumption(self):
        for case in ("phase-fit", "response-fit", "policy-mutation", "boolean-job-count", "wrong-status-order"):
            with self.subTest(case=case):
                f = self.synthetic_admission_fixture()
                fit = copy.deepcopy(f["fit"])
                bodies = list(f["bodies"])
                if case == "phase-fit":
                    fit["allocation"]["seal"] = 90
                elif case == "response-fit":
                    fit["responses"][11]["wire"] = boot.CAPS["git"]-1
                elif case == "boolean-job-count":
                    row = copy.deepcopy(f["api"][1])
                    row["total_count"] = True
                    bodies[1] = boot.canonical(row)
                    fit["responses"][1].update(body=len(bodies[1]), wire=len(bodies[1])+256)
                elif case == "wrong-status-order":
                    rows = copy.deepcopy(f["api"][7])
                    rows.append({**rows[0], "id": 99, "created_at": iso(996)})
                    bodies[7] = boot.canonical(rows)
                    fit["responses"][7].update(body=len(bodies[7]), wire=len(bodies[7])+256)
                admission, args, context = self.mocked_admission(f, fit=fit, bodies=bodies)
                fds = list(admission._dirs.values())
                if case == "policy-mutation":
                    admission.policy["endpoints"]["api.github.com"] = "192.0.2.99"
                with self.assertRaises(ValueError):
                    admission.authenticate(*args)
                if case in ("phase-fit", "response-fit", "policy-mutation"):
                    context.wrap_socket.assert_not_called()
                self.assertTrue(admission.failed)
                self.assertEqual(os.listdir(f["policy"]["consumption_dir"]), [])
                for fd in fds:
                    with self.assertRaises(OSError):
                        os.fstat(fd)

    def test_admission_mutation_and_reuse_fail_closed(self):
        for case in ("record", "recipe", "config", "observed", "state", "approved", "clock",
                     "transport", "counter", "directory", "reuse"):
            with self.subTest(case=case):
                f = self.synthetic_admission_fixture()
                admission, args, context = self.mocked_admission(f)
                admission.authenticate(*args)
                admission.acquisition_started = True
                if case == "record":
                    admission.record["job_id"] = 99
                elif case == "recipe":
                    admission.recipe["runner_image"] = "20000101.9.9"
                elif case == "config":
                    admission.config_inputs["inputs/environment.json"] = b"foreign"
                elif case == "observed":
                    admission.observed["admitted_at"] += 1
                elif case == "state":
                    admission.state_raw = b"{}"
                elif case == "approved":
                    admission.approved["attempt"] = 2
                elif case == "clock":
                    admission.deadline.end_ns += boot.NS
                elif case == "transport":
                    admission.transport.schedule[10]["path"] = "/foreign"
                elif case == "counter":
                    admission.transport.budget.used["git"] += 1
                elif case == "directory":
                    name = Path(f["policy"]["work_dir"])
                    name.rename(name.with_name("foreign-old-work"))
                    name.mkdir(mode=0o700)
                else:
                    with self.assertRaisesRegex(ValueError, "already consumed"):
                        admission.authenticate(*args)
                    self.assertTrue(admission.failed)
                    self.assertTrue(admission.transport.budget.failed)
                if case != "reuse":
                    with self.assertRaises(ValueError):
                        admission.check_binding("transfer")
                self.assertEqual(context.wrap_socket.call_count, 10)
                self.assertEqual((Path(f["policy"]["consumption_dir"])/"run-13-attempt-1").read_bytes(),
                                 f["record_raw"])
                admission.close()

    def test_transport_exact_operation_and_denial_ledger_bounded(self):
        for case in ("kind", "host", "path", "cap", "phase", "token", "body", "media", "order"):
            with self.subTest(case=case):
                f = self.synthetic_admission_fixture()
                schedule = boot.request_schedule(f["record"], f["policy"], f["f"].recipe, f["fit"]["responses"])
                t = object.__new__(boot.Transport)
                t.policy, t.deadline = f["policy"], FakeDeadline()
                t.budget, t.ledger, t.schedule = boot.Budget(), [], schedule
                t.guard = mock.Mock()
                t._snapshot = t.accounting()
                row = schedule[0]
                kwargs = {k: row[k] for k in ("kind", "host", "path", "cap", "phase", "media")}
                kwargs["token"] = "synthetic-test-token"
                if case == "order":
                    kwargs["path"] = schedule[1]["path"]
                else:
                    kwargs[case] = {"kind": "foreign", "host": "example.invalid", "path": "/foreign",
                                    "cap": 1, "phase": "transfer", "token": None,
                                    "body": b"foreign", "media": "foreign"}[case]
                with mock.patch.object(boot.socket, "socket") as opened:
                    with self.assertRaises(ValueError):
                        t.request(**kwargs)
                    self.assertEqual(len(t.ledger), 1)
                    self.assertTrue(t.budget.failed)
                    with self.assertRaisesRegex(ValueError, "transport unavailable"):
                        t.request(**kwargs)
                    self.assertEqual(len(t.ledger), 1)
                    opened.assert_not_called()
                self.assertNotIn("synthetic-test-token", boot.canonical(t.ledger).decode())

    def test_tls_ragged_close_is_failure_and_received_bytes_remain_charged(self):
        f = self.synthetic_admission_fixture()
        admission, args, context = self.mocked_admission(f)
        # A complete declared body followed by a TLS truncation, rather than
        # close_notify. No real SSL socket is created.
        tls = context.wrap_socket.side_effect.__next__()
        original = tls.recv.side_effect
        def ragged(n):
            data = original(n)
            if not data:
                raise boot.ssl.SSLEOFError("synthetic ragged EOF")
            return data
        tls.recv.side_effect = ragged
        context.wrap_socket.side_effect = [tls]
        with self.assertRaises(boot.ssl.SSLEOFError):
            admission.authenticate(*args)
        self.assertTrue(admission.failed)
        self.assertTrue(admission.transport.budget.failed)
        self.assertEqual(admission.transport.budget.api_requests, 1)
        self.assertGreater(admission.transport.budget.used["api"], len(f["bodies"][0]))
        self.assertEqual(admission.transport.ledger[0]["status"], "failed")
        self.assertEqual(os.listdir(f["policy"]["consumption_dir"]), [])

    def test_repeated_package_network_sum_not_unique_pool_sum(self):
        f = self.synthetic_admission_fixture()
        recipe, policy = copy.deepcopy(f["f"].recipe), copy.deepcopy(f["policy"])
        rec = recipe["packages"].pop("fonts-dejavu-core")
        spec = policy["ubuntu"].pop("fonts-dejavu-core")
        rec["index"] = {"bytes": boot.MIB, "sha256": "a"*64}
        for n in range(128):
            name = "synthetic-"+str(n)
            recipe["packages"][name] = rec
            policy["ubuntu"][name] = spec
        bounds = list(f["fit"]["responses"][:12])
        bounds.extend({"body": rec[k]["bytes"], "wire": rec[k]["bytes"]+256,
                       "media": "application/octet-stream"}
                      for _ in range(128) for k in ("release", "index", "archive"))
        self.assertEqual(len(bounds), 396)
        with self.assertRaisesRegex(ValueError, "aggregate response envelope"):
            boot.request_schedule(f["record"], policy, recipe, bounds)

    def test_typed_run_job_and_strict_workflow_bytes(self):
        f = self.synthetic_admission_fixture()
        record, policy, api = f["record"], f["policy"], f["api"]
        self.assertEqual(boot.run_job_scope(record, api[0], api[1], 1000), 995)
        jobs = copy.deepcopy(api[1])
        jobs["total_count"] = True
        with self.assertRaises(ValueError):
            boot.run_job_scope(record, api[0], jobs, 1000)
        boot.strict_api_identity(record, policy, api[6], api[7], api[8], api[9], f["f"].manifest, 1000, 995)
        source = dict(api[9], content=base64.b64encode(b"foreign").decode("ascii"))
        with self.assertRaisesRegex(ValueError, "workflow blob bytes"):
            boot.strict_api_identity(record, policy, api[6], api[7], api[8], source, f["f"].manifest, 1000, 995)

    def test_service_directory_alias_denied_before_transport(self):
        f = self.synthetic_admission_fixture()
        policy = copy.deepcopy(f["policy"])
        policy["pool_dir"] = policy["work_dir"]
        with self.assertRaisesRegex(ValueError, "separate service paths"):
            boot.policy_shape(policy)
        policy["pool_dir"] = policy["work_dir"]+"/nested"
        with self.assertRaisesRegex(ValueError, "separate service paths"):
            boot.policy_shape(policy)


    def test_both_provider_source_pins_and_explicit_path_before_api(self):
        for case in ("bootstrap", "acquisition", "missing-path", "foreign-path", "noncanonical-path"):
            with self.subTest(case=case):
                f = self.synthetic_admission_fixture(
                    provider_mismatch=case if case in ("bootstrap", "acquisition") else None)
                fit = copy.deepcopy(f["fit"])
                if case == "missing-path":
                    del fit["acquisition_path"]
                elif case == "foreign-path":
                    fit["acquisition_path"] = "/foreign/alpha002_provider_acquisition.py"
                elif case == "noncanonical-path":
                    fit["acquisition_path"] = "/synthetic/../acquisition/alpha002_provider_acquisition.py"
                admission, args, context = self.mocked_admission(f, fit=fit)
                fds = list(admission._dirs.values())
                diagnostic = ("provider "+case+" declaration" if case in ("bootstrap", "acquisition")
                              else "feasibility declaration" if case == "missing-path"
                              else "independent provider source path" if case == "foreign-path"
                              else "noncanonical literal path")
                with self.assertRaisesRegex(ValueError, diagnostic):
                    admission.authenticate(*args)
                boot.socket.socket.assert_not_called()
                context.wrap_socket.assert_not_called()
                self.assertTrue(admission.failed)
                self.assertEqual(os.listdir(f["policy"]["consumption_dir"]), [])
                for fd in fds:
                    with self.assertRaises(OSError):
                        os.fstat(fd)

    def test_acquisition_later_matches_exact_selected_module_paths_and_pins(self):
        for mismatch in (True, False):
            with self.subTest(mismatch=mismatch):
                f = self.synthetic_admission_fixture()
                admission, args, context = self.mocked_admission(f)
                admission.authenticate(*args)
                fds = list(admission._dirs.values())
                # Same source basename at a different installed location is
                # insufficient. No actual source import, tool or acquisition.
                selected = f["fit"]["acquisition_path"]
                actual = "/foreign/alpha002_provider_acquisition.py" if mismatch else selected
                with mock.patch.object(boot, "__file__", f["policy"]["bootstrap_path"]), \
                     mock.patch.object(acq, "__file__", actual), \
                     mock.patch.object(acq.os, "fstatvfs", return_value=mock.Mock(
                         f_frsize=4096, f_bavail=(4<<30)//4096, f_favail=50000)), \
                     mock.patch.object(acq, "recheck_loaded", side_effect=ValueError("synthetic stop before pool")) as loaded, \
                     mock.patch.object(acq, "PoolWriter") as pool, \
                     mock.patch.object(boot, "trusted_bytes", side_effect=lambda path, pin, cap: (
                         f["f"].tracked["tools/rom/"+Path(path).name])) as source:
                    with self.assertRaisesRegex(ValueError, "preflight installed provider source declaration"
                                                if mismatch else "synthetic stop before pool"):
                        acq.acquire(admission, f["policy"]["pool_dir"], f["policy"]["work_dir"])
                    pool.assert_not_called()
                    bootstrap = f["policy"]["bootstrap_path"]
                    source.assert_any_call(bootstrap, f["policy"]["host_files"][bootstrap], boot.MIB)
                    if mismatch:
                        loaded.assert_not_called()
                        self.assertEqual(source.call_count, 1)
                    else:
                        loaded.assert_called_once_with(admission)
                        source.assert_any_call(selected, f["policy"]["host_files"][selected], boot.MIB)
                        self.assertEqual(source.call_count, 2)
                self.assertEqual(context.wrap_socket.call_count, 10)
                self.assertTrue(admission.failed)
                self.assertTrue(admission.transport.budget.failed)
                self.assertEqual((Path(f["policy"]["consumption_dir"])/"run-13-attempt-1").read_bytes(),
                                 f["record_raw"])
                for fd in fds:
                    with self.assertRaises(OSError):
                        os.fstat(fd)

    def test_elf_declaration_consumer_parity_positive_boundaries(self):
        import test_alpha002_provision as fixture
        from alpha002_dependency_closure import elf
        static = elf(fixture.static_elf())
        boot.elf_declaration(static)
        boot.elf_declaration(elf(fixture.dynamic_elf(("libx.so.1",), soname="liby.so.1",
                                                     interp="/lib64/ld-linux-x86-64.so.2")))
        reloc = bytearray(128)
        reloc[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HHI", reloc, 16, 1, 62, 1)
        struct.pack_into("<Q", reloc, 40, 64)
        struct.pack_into("<HHHHHH", reloc, 52, 64, 0, 0, 64, 1, 0)
        boot.elf_declaration(elf(bytes(reloc)))
        # Actual consumer permits PT_INTERP even without PT_DYNAMIC.
        raw = bytearray(1024)
        raw[:120] = fixture.static_elf()
        struct.pack_into("<H", raw, 56, 2)
        struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, 0x400000, 0,
                         len(raw), len(raw), 4096)
        text = ("/"+"x"*254+"/"+"y"*255).encode("ascii")+b"\0"
        self.assertEqual(len(text), 512)
        raw[256:256+len(text)] = text
        struct.pack_into("<IIQQQQQQ", raw, 120, 3, 4, 256, 0x400100, 0, len(text), len(text), 1)
        info = elf(bytes(raw))
        self.assertFalse(info["dynamic"])
        self.assertEqual(len(info["interp"]), 511)
        boot.elf_declaration(info)
        # Declaration boundary checks only; not proof of a dynamic byte layout.
        info = dict(static, dynamic=True, needed=["lib"+str(i)+".so" for i in range(256)],
                    soname=" "*4096, rpath="~", runpath="!")
        boot.elf_declaration(info)

    def test_elf_impossible_declarations_and_needed_count(self):
        base = dict(kind=2, interp=None, needed=[], soname=None, rpath=None, runpath=None, dynamic=False)
        bad = [
            dict(base, dynamic=True, needed=["lib"+str(i)+".so" for i in range(257)]),
            dict(base, dynamic=True, needed=["libx.so", "libx.so"]),
            dict(base, kind=1, dynamic=True), dict(base, kind=1, interp="/loader"),
            dict(base, kind=1, needed=["libx.so"]), dict(base, kind=1, soname="libx.so"),
            dict(base, kind=1, rpath="/lib"), dict(base, kind=1, runpath="/lib"),
            dict(base, needed=["libx.so"]), dict(base, soname="libx.so"),
            dict(base, rpath="/lib"), dict(base, runpath="/lib"),
            dict(base, dynamic=True, soname=""), dict(base, dynamic=True, rpath="x"*4097),
            dict(base, dynamic=True, soname="nonascii-\u00e9"),
            dict(base, dynamic=True, runpath="x\x7f"), dict(base, dynamic=True, rpath="x\n"),
            dict(base, interp="loader"), dict(base, interp="/a/../loader"),
            dict(base, interp="/a//loader"), dict(base, interp="/a/~loader"),
            dict(base, interp="/\u00e9"), dict(base, interp="/"+"x"*255+"/"+"y"*255),
            dict(base, interp="/"+"/".join(["a"]*65)),
        ]
        for info in bad:
            with self.subTest(info=info), self.assertRaises(ValueError):
                boot.elf_declaration(info)
        # Integrate the 257-name bound with a reachable graph whose edges and
        # targets are otherwise consistent with the old declaration predicate.
        names = ["lib"+str(i)+".so" for i in range(257)]
        inventory = {"/root": boot.identity(b"synthetic root")}
        nodes = {"/root": {"elf": dict(base, dynamic=True, needed=names),
                            "needed": {n: "/"+n for n in names}, "extra": []}}
        for name in names:
            inventory["/"+name] = boot.identity(b"synthetic target")
            nodes["/"+name] = {"elf": dict(base, kind=3), "needed": {}, "extra": []}
        with self.assertRaisesRegex(ValueError, "declared ELF fields"):
            boot.graph_declaration({"roots": ["/root"], "nodes": nodes}, inventory, ["/root"], lambda: None)

    def test_non_dynamic_elf_metadata_denied_by_admission_preflight(self):
        f = self.synthetic_admission_fixture()
        # Exercise the actual declaration_preflight call in the consumer
        # fixture, not merely a detached metadata helper.
        recipe = copy.deepcopy(f["f"].recipe)
        recipe["graphs"]["worker"]["nodes"][f["f"].roles["git"]]["elf"]["rpath"] = "/lib"
        with self.assertRaisesRegex(ValueError, "non-dynamic ELF metadata"):
            boot.declaration_preflight(f["record"], f["policy"], recipe, f["f"].manifest, f["fit"], lambda: None)

    def test_expanded_checkout_combined_entries_bytes_and_prefix(self):
        oid = "a"*40
        rec = {"type": "blob", "bytes": 1, "sha256": "b"*64}
        objects = {oid: rec}
        entry = ["100644", oid]
        def check(paths):
            files = {"repo/"+name: {**boot.ident(rec), "mode": 0o444} for name in paths}
            return boot.checkout_declaration(paths, objects, files, lambda: None)
        paths = {"d"+str(i)+"/file": entry for i in range(12000)}
        dirs, total = check(paths)
        self.assertEqual(len(paths)+len(dirs), 24000)
        self.assertEqual(total, 12000)
        paths["overflow/file"] = entry
        with self.assertRaisesRegex(ValueError, "expanded checkout entry ceiling"):
            check(paths)
        rec["bytes"] = 128*boot.MIB
        aliases = {"file"+str(i): entry for i in range(8)}
        self.assertEqual(check(aliases)[1], 1<<30)
        aliases["overflow"] = entry
        with self.assertRaisesRegex(ValueError, "expanded checkout byte ceiling"):
            check(aliases)
        rec["bytes"] = 1
        for paths in ({"a": entry, "a/b": entry}, {"a/b": entry, "a": entry}):
            with self.assertRaisesRegex(ValueError, "checkout file/directory conflict"):
                check(paths)

    def test_package_license_member_alias_requires_identical_pin(self):
        f = self.synthetic_admission_fixture()
        recipe, policy = copy.deepcopy(f["f"].recipe), copy.deepcopy(f["policy"])
        name = "fonts-dejavu-core"
        font = recipe["runtime"]["fonts/DejaVuSans.ttf"]
        policy["ubuntu"][name]["license_member"] = font["locator"]
        with self.assertRaisesRegex(ValueError, "package license/member alias pin"):
            boot.declaration_preflight(f["record"], policy, recipe, f["f"].manifest, f["fit"], lambda: None)
        package = recipe["packages"][name]
        package["license"] = boot.ident(font)
        members = {rec["locator"]: boot.ident(rec) for group in ("runtime", "host", "build")
                   for rec in recipe[group].values() if rec["origin"] == "ubuntu-member" and rec["package"] == name}
        package["evidence"] = boot.identity(boot.canonical({"kind": "alpha002-ubuntu-member-evidence",
            "package": name, **{k: package[k] for k in ("version", "arch", "url", "archive", "release",
                                                        "index", "keyring", "license")}, "members": members}))
        pool, _ = boot.declaration_preflight(f["record"], policy, recipe, f["f"].manifest, f["fit"], lambda: None)
        self.assertEqual(pool, acq.expected_pool(recipe))
        self.assertEqual(pool[font["sha256"]], package["license"])

    def test_marker_creation_mount_short_write_readback_and_persistence(self):
        record, *_ = synthetic_authority()
        raw = boot.canonical(record)
        for case in ("mount", "short-write", "readback"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as path:
                fd = boot.private_directory(path)
                marker = Path(path)/"run-13-attempt-1"
                real_mount, real_write = boot.mount_identity, os.write
                real_open, real_dup = os.open, os.dup
                opened = []
                def opened_file(*args, **kw):
                    result = real_open(*args, **kw)
                    opened.append(result)
                    return result
                def duplicated(number):
                    result = real_dup(number)
                    opened.append(result)
                    return result
                def mount(number):
                    actual = real_mount(number)
                    return actual+1 if stat.S_ISREG(os.fstat(number).st_mode) else actual
                try:
                    if case == "mount":
                        patcher = mock.patch.object(boot, "mount_identity", side_effect=mount)
                    elif case == "short-write":
                        patcher = mock.patch.object(os, "write", side_effect=lambda n, v: real_write(n, v[:1]))
                    else:
                        patcher = mock.patch.object(os, "read", return_value=b"foreign")
                    with patcher, mock.patch.object(os, "open", side_effect=opened_file), \
                         mock.patch.object(os, "dup", side_effect=duplicated):
                        with self.assertRaisesRegex(ValueError, {"mount": "marker identity/device/mount",
                                                    "short-write": "consumption write",
                                                    "readback": "consumed marker bytes"}[case]):
                            boot.consume(fd, record)
                    self.assertTrue(marker.exists())
                    self.assertEqual(marker.read_bytes(), b"" if case == "mount" else
                                     raw[:1] if case == "short-write" else raw)
                    for number in set(opened):
                        with self.assertRaises(OSError):
                            os.fstat(number)
                    with self.assertRaises(FileExistsError):
                        boot.consume(fd, record)
                    self.assertTrue(marker.exists())
                finally:
                    os.close(fd)

    def test_marker_named_mount_and_replacement_after_read(self):
        record, *_ = synthetic_authority()
        raw = boot.canonical(record)
        for case in ("held-mount", "named-mount", "replacement"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as path:
                directory = boot.private_directory(path)
                marker = Path(path)/"run-13-attempt-1"
                expected = boot.consume(directory, record)
                boot.verify_marker(directory, marker.name, raw, expected)
                real_mount, real_open, real_read = boot.mount_identity, os.open, os.read
                opened, reads = [], []
                def mount(fd):
                    actual = real_mount(fd)
                    if stat.S_ISREG(os.fstat(fd).st_mode) and (
                            case == "held-mount" or case == "named-mount" and len(opened) == 2 and fd == opened[-1]):
                        return actual+1
                    return actual
                def open_named(name, flags, *args, **kw):
                    if name == marker.name and kw.get("dir_fd") == directory:
                        if case == "replacement" and len(opened) == 1:
                            marker.rename(marker.with_name("original-marker"))
                            # A foreign name with identical bytes is still not
                            # the originally authenticated inode.
                            out = real_open(name, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600, dir_fd=directory)
                            try:
                                os.write(out, raw)
                            finally:
                                os.close(out)
                        fd = real_open(name, flags, *args, **kw)
                        opened.append(fd)
                        return fd
                    return real_open(name, flags, *args, **kw)
                def read(fd, cap):
                    reads.append((fd, cap))
                    return real_read(fd, cap)
                try:
                    with mock.patch.object(boot, "mount_identity", side_effect=mount), \
                         mock.patch.object(os, "open", side_effect=open_named), \
                         mock.patch.object(os, "read", side_effect=read):
                        with self.assertRaises(ValueError):
                            boot.verify_marker(directory, marker.name, raw, expected)
                    self.assertEqual(len(opened), 1 if case == "held-mount" else 2)
                    self.assertEqual(reads, [] if case == "held-mount" else [(opened[0], len(raw)+1)])
                    for fd in opened:
                        with self.assertRaises(OSError):
                            os.fstat(fd)
                    self.assertEqual(marker.read_bytes(), raw)
                    with self.assertRaises(FileExistsError):
                        boot.consume(directory, record)
                finally:
                    os.close(directory)

    def test_initial_acquisition_denial_and_reject_exception_close_owned_fds(self):
        foreign = mock.Mock()
        with self.assertRaisesRegex(ValueError, "authenticated one-use acquisition"):
            acq.acquire(foreign, "/foreign", "/foreign")
        self.assertEqual(foreign.mock_calls, [])
        for case in ("unadmitted", "failed", "transport-poisoned", "already-started"):
            with self.subTest(case=case):
                f = self.synthetic_admission_fixture()
                admission, args, context = self.mocked_admission(f)
                fds = list(admission._dirs.values())
                if case != "unadmitted":
                    admission.authenticate(*args)
                    if case == "failed":
                        admission.failed = True
                    elif case == "transport-poisoned":
                        admission.transport.budget.failed = True
                    else:
                        admission.acquisition_started = True
                with mock.patch.object(boot.Transport, "reject", side_effect=RuntimeError("synthetic accounting failure")), \
                     mock.patch.object(acq, "PoolWriter") as pool, mock.patch.object(acq, "run_tool") as tool:
                    with self.assertRaisesRegex(ValueError, "authenticated one-use acquisition"):
                        acq.acquire(admission, f["policy"]["pool_dir"], f["policy"]["work_dir"])
                    pool.assert_not_called()
                    tool.assert_not_called()
                self.assertTrue(admission.failed)
                self.assertEqual(admission._dirs, {})
                if case != "unadmitted":
                    self.assertTrue(admission.transport.budget.failed)
                    self.assertEqual((Path(f["policy"]["consumption_dir"])/"run-13-attempt-1").read_bytes(),
                                     f["record_raw"])
                else:
                    self.assertIsNone(admission.transport)
                    self.assertEqual(os.listdir(f["policy"]["consumption_dir"]), [])
                self.assertEqual(context.wrap_socket.call_count, 0 if case == "unadmitted" else 10)
                for fd in fds:
                    with self.assertRaises(OSError):
                        os.fstat(fd)

    def test_authenticate_rejection_and_request_accounting_failure_close_fds(self):
        for case in ("reject-throws", "accounting-throws"):
            with self.subTest(case=case):
                f = self.synthetic_admission_fixture()
                admission, args, context = self.mocked_admission(f)
                fds = list(admission._dirs.values())
                original = boot.Transport.accounting
                def accounting(transport):
                    if transport.ledger:
                        raise RuntimeError("synthetic accounting failure")
                    return original(transport)
                if case == "reject-throws":
                    with mock.patch.object(boot, "run_job_scope", side_effect=ValueError("synthetic API denial")), \
                         mock.patch.object(boot.Transport, "reject", side_effect=RuntimeError("synthetic reject failure")):
                        with self.assertRaisesRegex(ValueError, "synthetic API denial"):
                            admission.authenticate(*args)
                    self.assertEqual(context.wrap_socket.call_count, 2)
                else:
                    with mock.patch.object(boot.Transport, "accounting", accounting):
                        with self.assertRaisesRegex(RuntimeError, "synthetic accounting failure"):
                            admission.authenticate(*args)
                    self.assertEqual(context.wrap_socket.call_count, 1)
                self.assertTrue(admission.failed)
                self.assertTrue(admission.transport.budget.failed)
                self.assertEqual(admission._dirs, {})
                self.assertEqual(os.listdir(f["policy"]["consumption_dir"]), [])
                for fd in fds:
                    with self.assertRaises(OSError):
                        os.fstat(fd)
        # Even malformed diagnostic storage cannot postpone transport poison.
        transport = object.__new__(boot.Transport)
        transport.budget, transport.ledger = boot.Budget(), [{}]
        with self.assertRaises(KeyError):
            transport.reject()
        self.assertTrue(transport.budget.failed)

    def test_pool_close_and_admission_close_failures_keep_primary_and_close_all(self):
        f = self.synthetic_admission_fixture()
        admission, args, context = self.mocked_admission(f)
        admission.authenticate(*args)
        fds = list(admission._dirs.values())
        real_close = os.close
        closed = []
        def close(fd):
            real_close(fd)
            if fd in fds:
                closed.append(fd)
                if fd == fds[0]:
                    raise OSError("synthetic retained close failure")
        pool = mock.Mock(expected=acq.expected_pool(admission.recipe))
        pool.put.side_effect = ValueError("synthetic primary pool failure")
        pool.close.side_effect = OSError("synthetic pool close failure")
        with mock.patch.object(boot, "__file__", f["policy"]["bootstrap_path"]), \
             mock.patch.object(acq, "__file__", f["fit"]["acquisition_path"]), \
             mock.patch.object(acq.os, "fstatvfs", return_value=mock.Mock(
                 f_frsize=4096, f_bavail=(4<<30)//4096, f_favail=50000)), \
             mock.patch.object(acq, "recheck_loaded", return_value={}), \
             mock.patch.object(acq, "PoolWriter", return_value=pool), \
             mock.patch.object(boot.Transport, "reject", side_effect=RuntimeError("synthetic reject failure")), \
             mock.patch.object(os, "close", side_effect=close):
            with self.assertRaisesRegex(ValueError, "synthetic primary pool failure"):
                acq.acquire(admission, f["policy"]["pool_dir"], f["policy"]["work_dir"])
        pool.close.assert_called_once()
        self.assertEqual(closed, fds)
        self.assertEqual(admission._dirs, {})
        self.assertTrue(admission.failed)
        self.assertTrue(admission.transport.budget.failed)
        self.assertEqual(context.wrap_socket.call_count, 10)
        for fd in fds:
            with self.assertRaises(OSError):
                os.fstat(fd)
        self.assertEqual((Path(f["policy"]["consumption_dir"])/"run-13-attempt-1").read_bytes(), f["record_raw"])


if __name__ == "__main__":
    unittest.main()
