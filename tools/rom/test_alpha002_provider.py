# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Synthetic provider regressions; no network, real keys or external tools."""
import copy
import datetime
import hashlib
import io
import lzma
from pathlib import Path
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
        with self.assertRaises(ValueError):
            transport.request("api", "example.invalid", "/x", 1, "admission")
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
            boot.consume(path, record)
            marker = Path(path)/"run-13-attempt-1"
            self.assertEqual(marker.read_bytes(), boot.canonical(record))
            with self.assertRaises(FileExistsError):
                boot.consume(path, record)
            self.assertEqual(marker.read_bytes(), boot.canonical(record))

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


if __name__ == "__main__":
    unittest.main()
