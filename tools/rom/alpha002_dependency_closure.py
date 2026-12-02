# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Bounded structural ELF and declared dependency closure, not live loader proof."""
import struct

import alpha002_boundary as b
import alpha002_git_closure as git

MAX_NODES = 4096
MAX_BYTES = 512 << 20
MAX_EDGES = 65536


def elf(data):
    if not data.startswith(b"\x7fELF"):
        return None
    b.need(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01",
           "x86_64 ELF encoding")
    kind, machine, version = struct.unpack_from("<HHI", data, 16)
    offset = struct.unpack_from("<Q", data, 32)[0]
    ehsize, entsize, count = struct.unpack_from("<HHH", data, 52)
    b.need(machine == 62 and version == 1 and ehsize == 64, "ELF architecture")
    if kind == 1:
        # Linker inputs such as crt objects are data, not loadable tools.
        shoff = struct.unpack_from("<Q", data, 40)[0]
        shentsize, shnum, shstr = struct.unpack_from("<HHH", data, 58)
        b.need(offset == count == 0 and shentsize == 64 and
               0 < shnum <= 8192 and shstr < shnum and shoff >= 64 and
               shoff+shnum*shentsize <= len(data), "ELF relocatable section table")
        return {"kind": kind, "interp": None, "needed": [], "soname": None,
                "rpath": None, "runpath": None, "dynamic": False}
    b.need(kind in (2, 3) and entsize == 56 and 0 < count <= 128 and offset >= 64 and
           offset+count*entsize <= len(data), "ELF program headers")
    loads, interp, dyn = [], None, None
    for i in range(count):
        typ, _, start, addr, _, size, mem, _ = struct.unpack_from(
            "<IIQQQQQQ", data, offset+i*entsize)
        b.need(start <= len(data) and size <= len(data)-start, "ELF segment bounds")
        if typ == 1:
            b.need(size <= mem, "ELF load size")
            loads.append((addr, start, size))
        elif typ == 3:
            b.need(interp is None and 2 <= size <= 512 and
                   data[start+size-1] == 0, "ELF interpreter")
            interp = data[start:start+size-1].decode("ascii")
            b.need(interp.startswith("/") and "/" + git.path(interp[1:]) == interp,
                   "canonical ELF interpreter")
        elif typ == 2:
            b.need(dyn is None and 16 <= size <= 65536 and size % 16 == 0,
                   "ELF dynamic segment")
            dyn = (start, size)
    b.need(loads, "missing ELF load segment")
    needed, tags = [], {}
    if dyn is not None:
        start, size = dyn
        ended = False
        for at in range(start, start+size, 16):
            tag, val = struct.unpack_from("<qQ", data, at)
            if tag == 0:
                ended = True
                break
            if tag == 1:
                needed.append(val)
                b.need(len(needed) <= 256, "ELF needed count")
            elif tag in (5, 10, 14, 15, 29):
                b.need(tag not in tags, "duplicate ELF string tag")
                tags[tag] = val
        b.need(ended and 5 in tags and 10 in tags and 0 < tags[10] <= 1 << 20,
               "ELF dynamic string table")
        matches = [start+tags[5]-addr for addr, start, size in loads
                   if addr <= tags[5] and tags[5]-addr+tags[10] <= size]
        b.need(len(matches) == 1, "ambiguous ELF string table")
        strings = data[matches[0]:matches[0]+tags[10]]
        def string(at):
            b.need(0 <= at < len(strings), "ELF string offset")
            end = strings.find(b"\0", at, min(len(strings), at+4097))
            b.need(end > at, "ELF string bound")
            value = strings[at:end].decode("ascii")
            b.need(all(32 <= ord(c) <= 126 for c in value), "ELF string encoding")
            return value
        needed = [string(i) for i in needed]
        b.need(len(set(needed)) == len(needed) and all(
            "/" not in n and git.path(n) == n for n in needed), "ELF needed names")
        names = {k: string(tags[k]) if k in tags else None for k in (14, 15, 29)}
    else:
        names = {14: None, 15: None, 29: None}
    return {"kind": kind, "interp": interp, "needed": needed, "soname": names[14],
            "rpath": names[15], "runpath": names[29], "dynamic": dyn is not None}


def graph(graph, inventory, load, mandatory_roots, checkpoint):
    """Verify actual static ELF facts, explicit extra edges, exact graph coverage.

    inventory maps canonical absolute paths to independently pinned file records.
    Extra edges (imports, dlopen, modules, configuration, helpers) are reviewed
    expectations, not proof of actual resolution. The outer provider must prove
    actual loader semantics, observed accesses, interpreter/startup and child
    closure before execution; this layer never asserts that proof.
    """
    b.need(type(graph) is dict and set(graph) == {"roots", "nodes"} and
           type(graph["roots"]) is list and type(graph["nodes"]) is dict and
           0 < len(inventory) <= MAX_NODES and set(graph["nodes"]) == set(inventory) and
           0 < len(graph["roots"]) <= MAX_NODES and
           len(set(graph["roots"])) == len(graph["roots"]) and
           set(mandatory_roots) == set(graph["roots"]) <= set(inventory) and
           sum(r["bytes"] for r in inventory.values()) <= MAX_BYTES,
           "exact bounded dependency graph")
    infos, edges = {}, {}
    count = 0
    for name, rec in sorted(inventory.items()):
        checkpoint()
        b.need(name.startswith("/") and "/" + git.path(name[1:]) == name,
               "dependency path")
        info = elf(load(rec))
        infos[name] = info
        node = graph["nodes"][name]
        b.need(type(node) is dict and set(node) == {"elf", "needed", "extra"} and
               b.same(node["elf"], info) and type(node["needed"]) is dict and
               type(node["extra"]) is list and len(node["extra"]) <= MAX_NODES and
               len(set(node["extra"])) == len(node["extra"]),
               "observed static ELF/declared dependency inventory")
        b.need(set(node["needed"]) == set(info["needed"] if info else []),
               "complete DT_NEEDED names")
        targets = list(node["needed"].values()) + node["extra"]
        if info and info["interp"] is not None:
            targets.append(info["interp"])
        b.need(all(type(v) is str and v in inventory for v in targets),
               "unresolved dependency path")
        edges[name] = targets
        count += len(targets)
        b.need(count <= MAX_EDGES, "dependency edge ceiling")
    for name, node in graph["nodes"].items():
        for soname, target in node["needed"].items():
            info = infos[target]
            b.need(info is not None and info["kind"] == 3 and (target.rsplit("/", 1)[-1] == soname or
                   info["soname"] == soname), "dependency name/ELF mismatch")
        info = infos[name]
        if info and info["interp"]:
            b.need(infos[info["interp"]] is not None and
                   infos[info["interp"]]["kind"] in (2, 3), "missing ELF loader")
    seen, todo = set(), list(graph["roots"])
    while todo:
        checkpoint()
        name = todo.pop()
        if name not in seen:
            seen.add(name)
            todo.extend(edges[name])
    b.need(seen == set(inventory), "unreachable dependency entries")
    return infos
