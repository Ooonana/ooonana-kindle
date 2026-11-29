# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Synthetic filesystem transaction model. Never opens a device or real image.

Directory links and file bytes have separate durability. The adversarial
crash variants are illustrative, not a complete VFAT implementation.
"""
import hashlib
import json
from copy import deepcopy

from recovery import need, integer, digest, RESERVE


def hash_bytes(data):
    return hashlib.sha256(data).hexdigest()


def identity(files):
    return {name: hash_bytes(data) for name, data in sorted(files.items())}


class Volume:
    def __init__(self, files):
        self.links = {name: i for i, name in enumerate(files)}
        self.bytes = dict(enumerate(files.values()))
        self.durable_links = dict(self.links)
        self.durable_bytes = dict(self.bytes)
        self.next_inode = len(files)

    def write(self, name, data):
        need(name not in self.links, "no overwrite")
        i = self.next_inode
        self.next_inode += 1
        self.links[name] = i
        self.bytes[i] = data

    def fsync(self, name):
        i = self.links[name]
        self.durable_bytes[i] = self.bytes[i]

    def rename(self, source, target):
        need(target not in self.links, "no replacement rename")
        self.links[target] = self.links.pop(source)

    def dirsync(self):
        self.durable_links = dict(self.links)

    def crash(self, mode):
        # Lost dirty namespace, persisted namespace with lost bytes, fully
        # persisted cache, or partially written new file contents.
        links = self.durable_links if mode == "lost" else self.links
        result = {}
        for name, i in links.items():
            if i in self.durable_bytes:
                result[name] = self.durable_bytes[i]
            elif mode == "early":
                result[name] = self.bytes[i]
            elif mode == "torn":
                result[name] = self.bytes[i][:len(self.bytes[i]) // 2]
            else:
                result[name] = b""
        return result


MODES = ("lost", "namespace", "early", "torn")
OLD = ("old/system.img", "old/data.img")
NEW = ("new/system.img", "new/data.img")
PROTECTED = ("stock", "documents", "jailbreak")


def journal(txid, phase, expected):
    body = json.dumps({"transaction": txid, "phase": phase, "files": expected},
                      sort_keys=True, separators=(",", ":")).encode()
    return hash_bytes(body).encode() + b"\n" + body


def valid_journal(data, txid, phase, expected):
    return data == journal(txid, phase, expected)


def matches(files, expected):
    return all(name in files and hash_bytes(files[name]) == h
               for name, h in expected.items())


def migration_allowed(source, target):
    """Exact app certificate and data format match; unknown means stop."""
    if type(source.get("format")) is not int or source["format"] != 1:
        return False
    if type(target.get("format")) is not int or target["format"] != 1:
        return False
    if not (source.get("verified") is True and target.get("verified") is True):
        return False
    old, new = source.get("apps"), target.get("apps")
    if not isinstance(old, dict) or not isinstance(new, dict):
        return False
    # Require inventories to be complete and every old app accounted for.
    if not old or not new:
        return False
    try:
        for package, cert in old.items():
            if not package or digest(cert) != digest(new.get(package)):
                return False
        for cert in new.values():
            digest(cert)
    except (ValueError, TypeError):
        return False
    return True


class Upgrade:
    """Two immutable generations + independent backup; no cleanup mutation."""
    def __init__(self, old_system, old_data, new_system, txid="fixture-1"):
        self.txid = txid
        self.old = dict(zip(OLD, (old_system, old_data)))
        self.new = dict(zip(NEW, (new_system, old_data)))
        self.protected = {name: name.encode() for name in PROTECTED}
        self.expected = identity(self.old | self.new)
        self.backup_expected = identity(self.old)
        self.store = Volume(self.old | self.protected)
        self.backup = Volume({})
        self.trace = []

    def step(self, volume, label, method, *args):
        self.trace.append((label, "before", deepcopy(self.store), deepcopy(self.backup)))
        getattr(volume, method)(*args)
        self.trace.append((label, "after", deepcopy(self.store), deepcopy(self.backup)))

    def publish(self, vol, name, content):
        tmp = name + ".tmp"
        for method, args in (("write", (tmp, content)), ("fsync", (tmp,)),
                             ("rename", (tmp, name)), ("fsync", (name,)),
                             ("dirsync", ())):
            self.step(vol, name + ":" + method + ":" + str(args[:1] if method != "write" else tmp),
                      method, *args)

    def record(self, phase):
        self.publish(self.store, "journal/" + phase, journal(self.txid, phase, self.expected))

    def run(self, free_bytes, extents, source, target, report):
        need(migration_allowed(source, target), "incompatible migration")
        need(integer(free_bytes) >= RESERVE + sum(map(len, self.new.values())), "staging space")
        for name in OLD + NEW:
            need(1 <= integer(extents.get(name), 1, 1024) <= 1024, "extent count")
        for name, data in self.old.items():
            self.publish(self.backup, name, data)
        need(matches(self.backup.crash("lost"), self.backup_expected), "backup not durable")
        self.record("backup")
        for name, data in self.new.items():
            self.publish(self.store, name, data)
        need(matches(self.store.crash("lost"), self.expected), "stage not durable")
        self.record("staged")
        self.record("intent")
        self.record("selected")
        # This models a fresh accepted report, NOT an Android implementation.
        if report != {"transaction": self.txid, "system": self.expected[NEW[0]],
                      "data": self.expected[NEW[1]], "stock_reboot": True,
                      "apps_ok": True}:
            return
        self.record("accepted")

    def recover(self, files, backup):
        if not matches(backup, self.backup_expected):
            return "STOP_PRESERVE"
        if not matches(files, identity(self.protected)):
            return "STOP_PRESERVE"
        # Refuse ambiguous journals, including missing predecessors.
        phases = ("backup", "staged", "intent", "selected", "accepted")
        seen_gap = False
        last = None
        for phase in phases:
            name = "journal/" + phase
            if name not in files:
                seen_gap = True
                continue
            if seen_gap or not valid_journal(files[name], self.txid, phase, self.expected):
                return "STOP_PRESERVE"
            last = phase
        if not matches(files, self.backup_expected):
            return "STOP_PRESERVE"
        if last == "accepted" and matches(files, self.expected):
            return "KEEP_NEW_RETAIN_OLD"
        if last in ("intent", "selected", "accepted"):
            return "REVIEW_ROLLBACK"
        return "KEEP_OLD"

    def crash_cases(self):
        for label, side, store, backup in self.trace:
            for a in MODES:
                for b in MODES:
                    yield label, side, a, b, store.crash(a), backup.crash(b)
