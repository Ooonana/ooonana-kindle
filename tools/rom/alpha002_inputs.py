# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Bounded immutable-input helpers for the isolated Alpha 002 source lane.

Linux only. A trusted, exclusively owned job/scratch namespace is required;
these checks do not authenticate a hostile same-UID process or mount namespace.
No downloads, signing, device access or production entrypoint.
"""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import zlib
import zipfile


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def hex256(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def canonical(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                    allow_nan=False).encode()).hexdigest()


def absolute(path):
    path = Path(path)
    need(path.is_absolute() and ".." not in path.parts and
         re.fullmatch(r"/[A-Za-z0-9_./-]+", str(path)), "unsafe input path")
    return path


@contextlib.contextmanager
def directory(path):
    path = absolute(path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in path.parts[1:]:
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY |
                          os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = new
        yield fd
    finally:
        os.close(fd)


def identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)


@contextlib.contextmanager
def regular(path, limit):
    path = absolute(path)
    with directory(path.parent) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                     os.O_CLOEXEC, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
                 0 <= before.st_size <= limit, "input type/link/size")
            yield stream, before
            need(identity(os.fstat(stream.fileno())) == identity(before) and
                 identity(os.stat(path.name, dir_fd=parent, follow_symlinks=False)) ==
                 identity(before), "input mutated or replaced")
            # Reopen the ancestor chain to detect replacement at the original path.
            with directory(path.parent) as current:
                need(identity(os.stat(path.name, dir_fd=current, follow_symlinks=False)) ==
                     identity(before), "input ancestor changed")


def read(path, limit, expected=None):
    with regular(path, limit) as (stream, info):
        data = stream.read(limit + 1)
        need(len(data) == info.st_size <= limit, "input read length")
    if expected is not None:
        need(hex256(expected) and hashlib.sha256(data).hexdigest() == expected, "input hash")
    return data


def file_digest(path, limit):
    with regular(path, limit) as (stream, info):
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = stream.read(1 << 20)
            if not chunk:
                break
            total += len(chunk)
            need(total <= limit, "input overrun")
            h.update(chunk)
        need(total == info.st_size, "input read length")
    return {"bytes": total, "sha256": h.hexdigest()}


def private_directory(path):
    with directory(path) as fd:
        s = os.fstat(fd)
        need(s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o700,
             "exclusive private scratch required")


def snapshot(source, dest, size, digest):
    """Copy authenticated bytes, never use mutable caller input as tool input."""
    need(type(size) is int and size > 0 and hex256(digest), "snapshot identity")
    private_directory(dest.parent)
    need(source != dest, "snapshot alias")
    with regular(source, size) as (stream, info):
        need(info.st_size == size, "snapshot size")
        h = hashlib.sha256()
        total = 0
        with dest.open("xb") as out:
            os.fchmod(out.fileno(), 0o600)
            while True:
                chunk = stream.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                need(total <= size, "snapshot overrun")
                h.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        need(total == size and h.hexdigest() == digest, "snapshot digest")
    need(file_digest(source, size) == file_digest(dest, size) ==
         {"bytes": size, "sha256": digest}, "snapshot recheck")


def json_bytes(data):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            need(key not in value, "duplicate JSON key")
            value[key] = item
        return value
    def reject(value):
        raise ValueError("nonfinite JSON")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject)


def tree_bytes(root, expected):
    """Exact regular materialization, no extra files/dirs/symlinks or mode drift."""
    absolute(root)
    dirs = {str(Path(name).parent) for name in expected}
    dirs |= {str(p) for name in expected for p in Path(name).parents}
    seen = set()
    def visit(path, prefix):
        with directory(path) as fd:
            entries = sorted(os.listdir(fd))
            for name in entries:
                rel = prefix + name
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    need(rel in dirs, "unexpected source directory")
                    visit(path / name, rel + "/")
                else:
                    need(rel in expected and stat.S_ISREG(info.st_mode) and
                         stat.S_IMODE(info.st_mode) == 0o644, "unexpected source file/mode")
                    need(read(path / name, 1 << 20) == expected[rel], "source bytes changed")
                    seen.add(rel)
            need(entries == sorted(os.listdir(fd)), "source directory changed")
    visit(root, "")
    need(seen == set(expected), "missing source file")


def extra_fields(extra):
    # Only ordinary zero alignment padding and the Android alignment field.
    # Reject ZIP64, Unicode pathname, duplicate or other semantic extensions.
    seen = set()
    while extra:
        if not any(extra):
            return
        need(len(extra) >= 4, "truncated ZIP extra")
        tag, size = struct.unpack_from("<HH", extra)
        need(tag == 0xd935 and tag not in seen and size >= 2 and
             len(extra) >= 4 + size, "unsupported ZIP extra")
        seen.add(tag)
        extra = extra[4 + size:]


def local_payload(data, item, central):
    at = item.header_offset
    need(0 <= at <= central - 30 and data[at:at+4] == b"PK\x03\x04", "local ZIP header")
    _, flags, method, _, _, crc, packed, size, n, e = struct.unpack_from("<5H3I2H", data, at+4)
    start = at + 30
    end = start + n + e
    need(end <= central and data[start:start+n] == item.orig_filename.encode("ascii") and
         flags == item.flag_bits and method == item.compress_type, "local/central mismatch")
    extra_fields(data[start+n:end])
    extra_fields(item.extra)
    if flags & 8:
        need((crc, packed, size) in ((0, 0, 0), (item.CRC, item.compress_size, item.file_size)),
             "data descriptor local fields")
    else:
        need((crc, packed, size) == (item.CRC, item.compress_size, item.file_size), "local sizes/CRC")
    last = end + item.compress_size
    need(last <= central, "compressed member bounds")
    raw = data[end:last]
    if method == zipfile.ZIP_STORED:
        result = raw
    else:
        decoder = zlib.decompressobj(-15)
        result = decoder.decompress(raw, item.file_size + 1)
        need(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail,
             "ambiguous or overlong deflate stream")
    need(len(result) == item.file_size and zlib.crc32(result) == item.CRC, "actual ZIP size/CRC")
    if flags & 8:
        # Only a uniquely framed 32-bit data descriptor; no ZIP64.
        expected = struct.pack("<III", item.CRC, item.compress_size, item.file_size)
        if data[last:last+4] == b"PK\x07\x08":
            last += 4
        need(data[last:last+12] == expected and last + 12 <= central, "data descriptor")
        last += 12
    return result, (at, last)


def zip_envelope(data, archive, members, spans, signed):
    # Single-disk non-ZIP64 EOCD exactly at EOF; no prepended/trailing bytes.
    need(len(data) >= 22 and data[-22:-18] == b"PK\x05\x06", "ZIP end")
    disk, start_disk, here, total, size, offset, comment = struct.unpack_from("<4H2IH", data, len(data)-18)
    need(disk == start_disk == comment == 0 and here == total == len(members) and
         offset == archive.start_dir and offset + size == len(data)-22, "ZIP central directory")
    pos = offset
    for item in members:
        need(pos+46 <= len(data)-22 and data[pos:pos+4] == b"PK\x01\x02", "central header")
        n, e, c = struct.unpack_from("<HHH", data, pos+28)
        end = pos + 46 + n + e + c
        need(end <= len(data)-22 and c == 0 and
             data[pos+46:pos+46+n] == item.orig_filename.encode("ascii"), "central name/comment")
        pos = end
    need(pos == len(data)-22, "central directory trailing bytes")
    end = 0
    for start, stop in sorted(spans):
        need(start == end and stop > start, "overlap or hidden ZIP member")
        end = stop
    if end != offset:
        # Only a correctly framed APK signing block may sit outside ZIP entries.
        need(signed and offset-end >= 32 and data[offset-16:offset] == b"APK Sig Block 42",
             "unexpected ZIP gap")
        size = struct.unpack_from("<Q", data, end)[0]
        need(size == offset-end-8 == struct.unpack_from("<Q", data, offset-24)[0],
             "APK signing block length")
        at, ids = end+8, set()
        while at < offset-24:
            need(at+12 <= offset-24, "APK signing pair header")
            length, ident = struct.unpack_from("<QI", data, at)
            need(length >= 4 and at+8+length <= offset-24 and ident not in ids,
                 "APK signing pair bounds/duplicate")
            ids.add(ident)
            at += 8+length
        need(at == offset-24 and bool(ids), "APK signing block framing")


def apk_payload(data, signed):
    need(isinstance(data, bytes) and 0 < len(data) <= 16 << 20, "APK size")
    files, names, prefixes = {}, {}, {}
    total = declared = 0
    spans = []
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        need(0 < len(members) <= 1024 and not archive.comment, "APK directory bound")
        for item in members:
            name = item.orig_filename
            need(name == item.filename and len(name) <= 256 and
                 re.fullmatch(r"[A-Za-z0-9_.+/-]+", name) and
                 not name.startswith("/") and not name.lower().startswith("lib/") and
                 not name.lower().endswith((".so", ".odex", ".vdex", ".oat")),
                 "ambiguous/native APK name")
            parts = name.rstrip("/").split("/")
            need(all(p not in ("", ".", "..") for p in parts) and
                 name not in names and not item.flag_bits & ~0x80e and
                 item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
                 "unsafe APK member")
            # Reject case aliases, directory/file and implicit prefix collisions.
            for i in range(1, len(parts) + 1):
                key = "/".join(parts[:i])
                folded = key.lower()
                need(folded not in prefixes or prefixes[folded] == key, "case alias")
                prefixes[folded] = key
                if i < len(parts):
                    need(key not in names or names[key], "file prefix")
            key = "/".join(parts)
            need(key not in names and
                 (item.is_dir() or not any(p.startswith(key + "/") for p in prefixes.values())),
                 "directory/file collision")
            names[key] = item.is_dir()
            typ = stat.S_IFMT(item.external_attr >> 16)
            need(typ in (0, stat.S_IFREG, stat.S_IFDIR) and
                 (typ != stat.S_IFDIR or item.is_dir()) and
                 (typ != stat.S_IFREG or not item.is_dir()), "special APK entry")
            need(0 <= item.compress_size <= len(data) and
                 0 <= item.file_size <= 64 << 20, "member size")
            declared += item.file_size
            need(declared <= 64 << 20, "declared expansion")
            content, span = local_payload(data, item, archive.start_dir)
            spans.append(span)
            count = len(content)
            total += count
            need(total <= 64 << 20 and (not item.is_dir() or count == 0), "actual expansion")
            h = hashlib.sha256(content)
            sig = re.fullmatch(r"META-INF/(?:MANIFEST\.MF|[A-Za-z0-9_-]+\.(?:SF|RSA|DSA|EC))", name)
            if sig:
                need(signed and not item.is_dir(), "unsigned signer material")
            elif not item.is_dir():
                files[name] = {"sha256": h.hexdigest(), "bytes": count}
        zip_envelope(data, archive, members, spans, signed)
    need({"AndroidManifest.xml", "classes.dex", "resources.arsc"} <= set(files),
         "required APK payload")
    return files
