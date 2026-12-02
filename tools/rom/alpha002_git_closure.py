# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Offline Git object closure for Alpha 002 preview staging.

Every payload has an independently approved SHA-256 as well as a typed Git ID.
This module does not fetch, run Git, authenticate approvals or claim SHA1DC.
A future trusted provider must independently authenticate the Git transport and
collision-detecting object inventory. No shallow, promisor or pack fallback.
"""
import hashlib
import re
import zlib

import alpha002_boundary as b

MAX_OBJECTS = 24000
MAX_OBJECT_BYTES = 128 << 20
MAX_METADATA = 1 << 20
MAX_TOTAL = 512 << 20
MAX_EDGES = 200000
MAX_DEPTH = 64
CONFIG = b"[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tfilemode = true\n"
EMPTY_DIRS = ("repo/.git/objects/info", "repo/.git/objects/pack",
              "repo/.git/refs/heads", "repo/.git/refs/tags")


def oid(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def path(value):
    b.need(type(value) is str and 0 < len(value) <= 512 and
           re.fullmatch(r"[A-Za-z0-9_./+@-]+", value) and
           all(0 < len(p) <= 255 and p not in (".", "..") for p in value.split("/")) and
           len(value.split("/")) <= MAX_DEPTH, "canonical relative path")
    return value


def framed(kind, data):
    return kind.encode("ascii") + b" " + str(len(data)).encode("ascii") + b"\0" + data


def identity(data):
    return {"bytes": len(data), "sha256": b.sha(data)}


def records(value):
    b.need(type(value) is dict and 0 < len(value) <= MAX_OBJECTS, "object inventory")
    total = 0
    for ident, rec in value.items():
        b.need(oid(ident) and type(rec) is dict and
               set(rec) == {"type", "bytes", "sha256"} and
               rec["type"] in ("commit", "tree", "blob") and digest(rec["sha256"]) and
               type(rec["bytes"]) is int and 0 <= rec["bytes"] <= MAX_OBJECT_BYTES and
               (rec["type"] == "blob" or (rec["type"] == "tree" and
                rec["bytes"] <= MAX_METADATA) or
                (rec["type"] == "commit" and 0 < rec["bytes"] <= MAX_METADATA)),
               "exact typed object pin")
        total += rec["bytes"]
        b.need(total <= MAX_TOTAL, "object payload ceiling")
    return value


def checked_payload(ident, rec, data):
    b.need(type(data) is bytes and identity(data) ==
           {"bytes": rec["bytes"], "sha256": rec["sha256"]},
           "independently pinned object payload")
    frame = framed(rec["type"], data)
    # SHA1 is only the Git namespace ID, never the sole byte identity or
    # evidence of collision rejection. Provider SHA1DC proof remains required.
    b.need(hashlib.sha1(frame).hexdigest() == ident, "typed Git object ID")
    return frame


def commit_edges(data):
    head, sep, _ = data.partition(b"\n\n")
    b.need(sep and b"\0" not in head, "commit header framing")
    rows = head.split(b"\n")
    b.need(rows and re.fullmatch(rb"tree [0-9a-f]{40}", rows[0]), "commit root")
    tree = rows[0][5:].decode("ascii")
    parents = []
    at = 1
    while at < len(rows) and rows[at].startswith(b"parent "):
        b.need(re.fullmatch(rb"parent [0-9a-f]{40}", rows[at]), "commit parent")
        parents.append(rows[at][7:].decode("ascii"))
        at += 1
    b.need(len(parents) <= 16 and len(set(parents)) == len(parents) and
           all(not row.startswith((b"tree ", b"parent ")) for row in rows[at:]),
           "commit parent inventory")
    b.need(at+1 < len(rows) and
           re.fullmatch(rb"author [^\n]+ <[^<>\n]*> [0-9]+ [+-][0-9]{4}", rows[at]) and
           re.fullmatch(rb"committer [^\n]+ <[^<>\n]*> [0-9]+ [+-][0-9]{4}", rows[at+1]) and
           all(not row.startswith((b"author ", b"committer ")) for row in rows[at+2:]),
           "canonical commit identity headers")
    return tree, parents


def tree_edges(data):
    pos, result, previous, names = 0, [], None, set()
    while pos < len(data):
        nul = data.find(b"\0", pos, min(len(data), pos+522))
        b.need(nul > pos and nul+21 <= len(data), "canonical tree record")
        mode, sep, name = data[pos:nul].partition(b" ")
        b.need(sep and mode in (b"40000", b"100644", b"100755") and
               b"/" not in name, "supported Git mode/name")
        name = path(name.decode("ascii"))
        b.need(name.lower() != ".git" and name not in names, "reserved/duplicate tree name")
        key = name.encode("ascii") + (b"/" if mode == b"40000" else b"")
        b.need(previous is None or previous < key, "Git tree order")
        previous = key
        names.add(name)
        result.append((mode.decode("ascii"), name, data[nul+1:nul+21].hex()))
        b.need(len(result) <= MAX_EDGES, "tree edge ceiling")
        pos = nul+21
    return result


def closure(repo, load, checkpoint, required_paths=()):
    """Verify all pinned raw objects, full reachability and true ancestry.

    load(rec) returns bounded stable payload bytes by independent SHA-256.
    checkpoint() is a trusted monotonic deadline check, not an outer watchdog.
    Returns exact checkout path->(mode, blob) and no object payload cache.
    """
    b.need(type(repo) is dict and set(repo) ==
           {"checkout", "ancestor", "tree", "objects", "zlib_version"} and
           all(oid(repo[k]) for k in ("checkout", "ancestor", "tree")) and
           repo["checkout"] != repo["ancestor"] and
           repo["zlib_version"] == zlib.ZLIB_RUNTIME_VERSION, "repository scope/codec")
    objects = records(repo["objects"])
    edges, commits, trees = {}, {}, {}
    count = 0
    for ident, rec in sorted(objects.items()):
        checkpoint()
        data = load(rec)
        checked_payload(ident, rec, data)
        if rec["type"] == "commit":
            tree, parents = commit_edges(data)
            commits[ident] = (tree, parents)
            edges[ident] = [(tree, "tree")] + [(p, "commit") for p in parents]
        elif rec["type"] == "tree":
            rows = tree_edges(data)
            trees[ident] = rows
            edges[ident] = [(i, "tree" if m == "40000" else "blob") for m, _, i in rows]
        else:
            edges[ident] = []
        count += len(edges[ident])
        b.need(count <= MAX_EDGES, "aggregate object edge ceiling")
    b.need(repo["checkout"] in commits and commits[repo["checkout"]][0] == repo["tree"],
           "checkout root identity")
    for refs in edges.values():
        for ident, kind in refs:
            b.need(ident in objects and objects[ident]["type"] == kind, "missing/wrong object edge")
    # Iterative graph DFS, including cycle detection; no recursion on history.
    done, active = set(), set()
    todo = [(repo["checkout"], False)]
    while todo:
        checkpoint()
        ident, leaving = todo.pop()
        if leaving:
            active.remove(ident)
            done.add(ident)
        elif ident not in done:
            b.need(ident not in active, "cyclic object graph")
            active.add(ident)
            todo.append((ident, True))
            todo.extend((i, False) for i, _ in reversed(edges[ident]))
    b.need(done == set(objects) and repo["ancestor"] in commits and
           repo["ancestor"] in done, "complete reachable history/true ancestor")
    def flatten(root):
        paths, directories = {}, set()
        total = 0
        todo = [(root, "")]
        while todo:
            checkpoint()
            ident, prefix = todo.pop()
            for mode, name, child in trees[ident]:
                rel = path(prefix + name)
                b.need(rel not in paths and rel not in directories, "duplicate checkout path")
                if mode == "40000":
                    directories.add(rel)
                    todo.append((child, rel+"/"))
                else:
                    paths[rel] = (mode, child)
                    total += objects[child]["bytes"]
                b.need(len(paths)+len(directories) <= MAX_OBJECTS and total <= 1 << 30,
                       "expanded checkout bound")
        # The supervisor does not permit empty untracked tree directories.
        b.need(directories == {"/".join(p.split("/")[:i]) for p in paths
                               for i in range(1, len(p.split("/")))}, "empty Git tree directory")
        return paths
    paths = flatten(repo["tree"])
    previous = flatten(commits[repo["ancestor"]][0])
    for name in required_paths:
        b.need(name in paths and paths[name][0] == "100644" and
               previous.get(name) == paths[name], "reviewed ancestor source identity")
    return paths


def object_path(ident):
    b.need(oid(ident), "Git object name")
    return "repo/.git/objects/" + ident[:2] + "/" + ident[2:]


def loose_object(ident, rec, data):
    # Exact zlib runtime version is pinned in recipe; compressed output has
    # its own independently approved SHA-256 in the runtime manifest.
    return zlib.compress(checked_payload(ident, rec, data), level=6)
