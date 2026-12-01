# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Pure observation validators; expected argv alone is never execution evidence."""
import base64
import json
import re
import alpha002_boundary as b

UNPACK_SOURCES=frozenset(("installer/unpack/unpack.c","installer/unpack/unpack.h",
                         "installer/unpack/main.c","boot/handoff/sha256.c","boot/handoff/sha256.h"))
TEXTS={"Ooonana Kindle":"DejaVuSans-Bold.ttf","Sleeping":"DejaVuSans.ttf",
       "Press the power button to wake":"DejaVuSans.ttf"}

def unpack_sources(receipt,expected):
    b.need(set(receipt)==UNPACK_SOURCES==set(expected) and b.same(receipt,expected),
           "complete exact unpacker source set")

def face_runs(raw,fonts):
    """Actual Pango layout call telemetry, after real Cairo call succeeded.

    Strict supported layout: exactly the three reviewed ASCII text runs,
    each single resolved actual font file and complete nonmissing glyphs.
    Unsupported splitting, fallback, synthetic styles or other render paths
    deny; fc-match by itself is never sufficient.
    """
    b.need(type(raw) is bytes and 0<len(raw)<=65536 and raw.endswith(b"\n"),"face trace bound")
    rows=[]
    for line in raw.splitlines():
        fields=line.decode("ascii").split("\t")
        b.need(len(fields)==8 and fields[0]=="PANGO_LAYOUT" and fields[1] in ("show","path"),
               "actual observed layout")
        text=bytes.fromhex(fields[2]).decode("ascii")
        b.need(text in TEXTS and fields[3]==fonts[TEXTS[text]] and fields[4]=="0" and
               fields[5]=="0","actual face/index/embolden")
        # Exact cluster coverage in logical ASCII byte order; no unknown,
        # empty or zero glyph. Observer reports actual glyph IDs and clusters.
        glyphs=fields[6].split(",")
        clusters=fields[7].split(",")
        b.need(len(glyphs)==len(clusters)==len(text) and
               all(re.fullmatch("[0-9]+",x) and 0<int(x)<0x0fffffff for x in glyphs) and
               clusters==[str(i) for i in range(len(text))],"actual glyph coverage")
        rows.append({"text":text,"face":fields[3],"call":fields[1],
                     "glyph_ids":[int(x) for x in glyphs],"clusters":[int(x) for x in clusters]})
    b.need(len(rows)==3 and {x["text"] for x in rows}==set(TEXTS),"complete actual text coverage")
    return rows

# strace -f -qq -s 8192 -e signal=none. Deliberately narrow grammar;
# ambiguous/unavailable tracing is not replaced by requested command lists.
EXEC=re.compile(r'^\s*(\d+)\s+execve\(("(?:[^"\\]|\\.)*"), (\[.*\]), (?:0x[0-9a-f]+|NULL)(?: /\* [0-9]+ vars \*/)?\) = 0$')
EXIT=re.compile(r'^\s*(\d+)\s+exit_group\(([0-9]+)\)\s+= \?$')
OPEN=re.compile(r'^\s*(\d+)\s+openat\(.*\)\s+= (-?[0-9]+)(?: .*)?$')

def exec_records(raw):
    b.need(type(raw) is bytes and 0<len(raw)<=8<<20 and raw.endswith(b"\n"),"actual trace bounds")
    rows=[]
    live={}
    opens={}
    # Interleaved strace syscall fragments must pair by PID and name.
    # No discarded or unmatched lines, including unfinished calls at EOF.
    pending={}
    ordered=[]
    for line in raw.decode("ascii").splitlines():
        m=re.fullmatch(r'\s*(\d+)\s+([a-z_][a-z_0-9]*)\((.*) <unfinished \.\.\.>',line)
        if m:
            pid=int(m[1])
            b.need(pid not in pending,"duplicate unfinished syscall")
            pending[pid]=(m[2],m[3],len(ordered))
            ordered.append(None)
            continue
        m=re.fullmatch(r'\s*(\d+)\s+<\.\.\. ([a-z_][a-z_0-9]*) resumed>(.*)',line)
        if m:
            pid=int(m[1])
            b.need(pid in pending and pending[pid][0]==m[2],"unpaired resumed syscall")
            name,body,index=pending.pop(pid)
            ordered[index]=str(pid)+" "+name+"("+body+m[3]
            continue
        ordered.append(line)
    b.need(not pending,"unfinished trace")
    for line in ordered:
        m=EXEC.fullmatch(line)
        if m:
            pid=int(m[1]); path=json.loads(m[2]); argv=json.loads(m[3])
            b.need(pid not in live and type(path) is str and path.startswith("/") and
                   type(argv) is list and argv and all(type(x) is str for x in argv),
                   "unambiguous actual exec")
            row={"pid":pid,"path":path,"argv":argv,"exit":None}
            rows.append(row); live[pid]=row
            continue
        m=EXIT.fullmatch(line)
        if m:
            pid=int(m[1]); code=int(m[2])
            if pid in live:
                live.pop(pid)["exit"]=code
            else:
                b.need(code==0,"unidentified nonzero process exit")
            continue
        m=OPEN.fullmatch(line)
        if m:
            # Only successful observed opens matter; parse exact pathname,
            # never infer library/font use from a failed lookup.
            if int(m[2])>=0:
                q=re.search(r'openat\([^,]+, ("(?:[^"\\]|\\.)*"),',line)
                b.need(q is not None,"ambiguous observed open")
                opens.setdefault(int(m[1]),set()).add(json.loads(q[1]))
            continue
        raise ValueError("unsupported/truncated process trace")
    b.need(rows and not live and all(x["exit"] is not None for x in rows),"complete actual exits")
    return rows,opens

def preview_exec_trace(raw,manifest):
    rows,opens=exec_records(raw)
    files=manifest["files"]
    observer=manifest["worker_roles"]["observer"]
    roles=manifest["worker_roles"]
    host_python=manifest["host_tools"]["python"]["path"]
    allowed={host_python,roles["python"],roles["git"],roles["rsvg-convert"],roles["convert"],roles["fc-match"]}
    b.need(all(x["path"] in allowed and x["exit"]==0 for x in rows),"unexpected preview process")
    launchers=[x for x in rows if x["path"]==host_python and len(x["argv"])>=4 and
               x["argv"][3]=="/opt/alpha002/preview-root/repo/tools/rom/alpha002_namespace.py"]
    workers=[x for x in rows if x["path"]==roles["python"] and x["argv"][1:]==
             ["-I","-B","/repo/tools/rom/alpha002_preview_worker.py"]]
    b.need(len(launchers)==len(workers)==1 and
           sum(x["path"] in {host_python,roles["python"]} for x in rows)==2 and
           sum(x["path"]==roles["rsvg-convert"] for x in rows)==2 and
           sum(x["path"]==roles["convert"] for x in rows)==2 and
           sum(x["path"]==roles["fc-match"] for x in rows)==4,"actual preview executions")
    host=set(manifest["host_files"])
    host_dirs={str(__import__("pathlib").PurePosixPath(p).parent) for p in host}
    host_dirs|={str(parent) for p in host for parent in __import__("pathlib").PurePosixPath(p).parents}
    from alpha002_runtime import restricted_git_args
    b.need(any(x["path"]==roles["git"] for x in rows),"actual trusted Git reads")
    lanes=[]
    converted=[]
    for row in rows:
        path=row["path"]
        if row in launchers:
            for p in opens.get(row["pid"],set()):
                b.need(p in host or p in host_dirs or p.startswith(("/proc/","/dev/","/run/alpha002-supervisor-",
                          "/opt/alpha002/preview-root/")),"unapproved actual host launcher file")
            b.need(manifest["host_tools"]["seccomp"]["path"] in opens.get(row["pid"],set()),
                   "actual loaded seccomp library")
        if path==roles["rsvg-convert"]:
            b.need(row["argv"][1:3]==["--format=png","--background-color=white"] and
                   len(row["argv"])==4 and re.fullmatch(r"/scratch/alpha002-stage-[A-Za-z0-9_-]+/owner-sleep-render-[A-Za-z0-9_-]+/[01]/sleep.svg",row["argv"][3]),
                   "actual raster command")
            lanes.append(row["argv"][3].rsplit("/",1)[0])
            actual=opens.get(row["pid"],set())
            b.need(observer in actual and roles["regular_font"] in actual and roles["bold_font"] in actual and
                   lanes[-1]+"/face-report.tsv" in actual,
                   "observer and actual font opens during renderer")
        if path==roles["convert"]:
            argv=row["argv"]
            b.need(len(argv)==11 and argv[1:3]==["-background","white"] and
                   argv[4:]==["-alpha","off","-colorspace","Gray","-depth","8","gray:-"] and
                   argv[3].endswith("/raster.png"),"actual grayscale command")
            converted.append(argv[3].rsplit("/",1)[0])
        if path==roles["fc-match"]:
            b.need(len(row["argv"])==4 and row["argv"][1:3]==["-f","%{file}\n%{family}\n%{style}\n%{charset}\n"] and
                   row["argv"][3] in ("DejaVu Sans","DejaVu Sans:style=Bold"),"actual font probe command")
        if path==roles["git"]:
            argv=row["argv"][1:]
            if argv[:6]==["--no-replace-objects","--no-optional-locks","-c","protocol.allow=never","-c","safe.directory=/repo"]:
                restricted_git_args(argv[6:])
            else:
                b.need(len(argv)==6 and argv[:4]==["-C","/repo","merge-base","--is-ancestor"] and
                       re.fullmatch("[0-9a-f]{40}",argv[4]) and argv[5]=="HEAD","actual legacy ancestry read")
        row["sha256"]=(manifest["host_tools"]["python"]["sha256"] if row in launchers
                       else files[path[1:]]["sha256"])
    b.need(len(set(lanes))==2 and sorted(lanes)==sorted(converted),"actual same-lane raster conversion")
    return {"kind":"observed-preview-exec-tree","records":rows,"trace_sha256":b.sha(raw),"trace_base64":base64.b64encode(raw).decode("ascii")}

def checked_build_trace(provenance,checkout,expected_tools,requested):
    """Validate an independently supplied observed execution tree (future build).
    Root observer must provide raw trace, not a requested argv echo.
    """
    b.need(set(provenance)=={"kind","checkout","trace_base64","trace_sha256","tools"} and
           provenance["kind"]=="authenticated-exec-tree" and provenance["checkout"]==checkout and
           b.same(provenance["tools"],expected_tools),"actual observed build closure")
    b.need(type(expected_tools) is dict and 0<len(expected_tools)<=128 and
           all(p.startswith("/") and ".." not in p.split("/") and type(h) is str and re.fullmatch("[0-9a-f]{64}",h)
               for p,h in expected_tools.items()),"approved tool inventory")
    raw=base64.b64decode(provenance["trace_base64"],validate=True)
    b.need(b.sha(raw)==provenance["trace_sha256"],"actual trace bytes")
    rows,_=exec_records(raw)
    b.need(all(x["path"] in expected_tools for x in rows),"unapproved observed executable")
    b.need(any(x["path"]=="/home/builder/toolchains/musl-arm/bin/musl-gcc" and x["exit"]==0 for x in rows) and
           any(re.search(r"/(?:[^/]*-)?(?:ld|ld\.bfd)$",x["path"]) and x["exit"]==0 for x in rows),
           "actual compiler and linker observations")
    for expected in requested:
        matches=[x for x in rows if x["argv"]==expected]
        b.need(len(matches)==1 and matches[0]["exit"]==0,"missing/duplicate actual command")
    return rows

def file_id(data):
    return {"bytes":len(data),"sha256":b.sha(data)}

def package_inventory(evidence,manifest_bytes,conf_bytes):
    """Reconstruct all six stored ZIP member identities independently."""
    manifest=b.strict_json(manifest_bytes)
    b.need(b.same(manifest,evidence["manifest"]),"exact manifest member")
    system=manifest["files"]["system"]
    launcher=evidence["launcher_receipt"]
    ids={"documents/Readom.sh":{"bytes":launcher["launcher_bytes"],"sha256":launcher["launcher_sha256"]},
         "documents/"+system["name"]:{k:system[k] for k in ("bytes","sha256")},
         "manifest.json":file_id(manifest_bytes),"pw3-preinit.conf":file_id(conf_bytes)}
    sums="".join(ids[n]["sha256"]+"  "+n+"\n" for n in sorted(ids)).encode()
    return {**ids,"SHA256SUMS":file_id(sums),
            "PROVENANCE.json":file_id(b.canonical_bytes(evidence)+b"\n")}

def qemu_binding(record,manifest,unpacker,rows,expected_qemu,expected_log,test_argv):
    b.need(set(record)=={"unpacker","qemu_sha256","manifest_sha256","payloads","post_payloads",
                         "qemu_argv","qemu_exits","log_sha256"} and b.same(record["unpacker"],unpacker) and
           record["qemu_sha256"]==expected_qemu and record["log_sha256"]==expected_log and
           record["manifest_sha256"]==b.sha(b.canonical_bytes(manifest)),"QEMU exact inputs/log")
    expected={k:{x:manifest["files"][k][x] for x in ("name","bytes","sha256","unpacked_bytes","unpacked_sha256")}
              for k in ("system","data")}
    b.need(b.same(record["payloads"],expected) and b.same(record["post_payloads"],expected),"QEMU posthash")
    actual=[x for x in rows if x["path"]=="/usr/bin/qemu-arm-static"]
    b.need(len(actual)==15 and b.same(record["qemu_argv"],[x["argv"] for x in actual]) and
           b.same(record["qemu_exits"],[x["exit"] for x in actual]) and
           record["qemu_exits"]==[0,0,0,0,3,1,2,3,3,3,3,4,1,0,0],"actual 15 QEMU processes/exits")
    b.need(len(test_argv)==8 and test_argv[4]=="--payload" and test_argv[6]=="--scratch" and
           test_argv[3].endswith("/unpack/pw3-unpack"),"exact test driver arguments")
    binary,payload,scratch=test_argv[3],test_argv[5],test_argv[7]
    for row in actual:
        argv=row["argv"]
        b.need(len(argv)==8 and argv[:2]==["/usr/bin/qemu-arm-static",binary] and
               argv[3].isdigit() and argv[6].isdigit() and
               re.fullmatch("[0-9a-f]{64}",argv[4]) and re.fullmatch("[0-9a-f]{64}",argv[7]),
               "every observed QEMU invocation uses exact compiled unpacker")
    for row,key in zip(actual[-2:],("system","data")):
        f=expected[key]
        argv=row["argv"]
        b.need(len(argv)==8 and argv[0]=="/usr/bin/qemu-arm-static" and argv[1].endswith("/unpack/pw3-unpack") and
               argv[2]==payload+"/"+f["name"] and argv[3]==str(f["bytes"]) and
               argv[4]==f["sha256"] and argv[5]==scratch+"/payload-"+key+".img" and
               argv[6]==str(f["unpacked_bytes"]) and argv[7]==f["unpacked_sha256"], "actual payload QEMU argv")
    return True


def worker_bytes(log):
    """Recover exact worker stream from timestamped GitHub log, no substring match."""
    lines=[]
    active=False
    finished=False
    for row in log.splitlines():
        row=re.sub(rb"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z ",b"",row)
        if row.startswith(b"ALPHA002_STAGE_ADMISSION "):
            b.need(not active and not finished,"duplicate stage marker")
            active=True
        if active:
            lines.append(row)
            if row.startswith(b"ALPHA002_PREVIEW_CLEANUP "):
                active=False; finished=True
    b.need(finished and not active,"complete worker transcript")
    return b"\n".join(lines)+b"\n"

def verify_preview_output(output,state,manifest,trace,source_commit):
    # Runs in the independent root supervisor after the entire worker exits.
    import alpha002_admission as a
    import alpha002_artwork as art
    b.need(type(output) is bytes and 0<len(output)<=8<<20 and output.endswith(b"\n"),"worker log bound")
    chunks={"sleep-en.pgm":[],"sleep-preview.png":[],"sleep-normalized.svg":[]}
    markers={}
    lines=output.splitlines()
    b.need(lines[0].startswith(b"ALPHA002_STAGE_ADMISSION ") and
           lines[-1].startswith(b"ALPHA002_PREVIEW_CLEANUP "),"exact worker marker order")
    for line in lines:
        key,rest=line.split(b" ",1)
        if key==b"ALPHA002_PREVIEW_BYTES":
            name,index,encoded=rest.split(b" ")
            name=name.decode("ascii")
            b.need(name in chunks and index==str(len(chunks[name])).encode() and
                   len(encoded)<=4096 and len(chunks[name])<1024,"preview chunk framing")
            chunks[name].append(base64.b64decode(encoded,validate=True))
        else:
            b.need(key in (b"ALPHA002_STAGE_ADMISSION",b"ALPHA002_RENDER_EVIDENCE",
                           b"ALPHA002_RENDER_OBSERVATION",b"ALPHA002_PREVIEW_CLEANUP") and
                   key not in markers,"unexpected worker log")
            markers[key]=b.strict_json(rest)
    b.need(len(markers)==4 and b.same(markers[b"ALPHA002_STAGE_ADMISSION"],
           a.marker_record(state["record"],state["observed"])),"worker admission binding")
    files={n:b"".join(p) for n,p in chunks.items()}
    b.preview_transport(output,{"total_count":0,"artifacts":[]},files)
    rec=state["record"]; receipt=markers[b"ALPHA002_RENDER_EVIDENCE"]
    art.receipt_shape(receipt,rec["checkout"],"preview",source_commit,
                      rec["plan_sha256"],rec["environment_sha256"])
    pgm=files["sleep-en.pgm"]; png=files["sleep-preview.png"]; svg=files["sleep-normalized.svg"]
    pixels=art.pixels(pgm)
    b.need(art.decode_preview(png)==pixels and svg==art.normalize((art.ROOT/art.SOURCE_PATH).read_bytes()),
           "supervisor independent output verification")
    ids={"asset_sha256":b.sha(pgm),"preview_sha256":b.sha(png),"pixel_sha256":b.sha(pixels),
         "normalized_svg_sha256":b.sha(svg)}
    b.need(all(receipt[k]==v for k,v in ids.items()) and receipt["preview_bytes"]==len(png),"output receipt")
    observed=markers[b"ALPHA002_RENDER_OBSERVATION"]
    roles=manifest["worker_roles"]
    fonts={"DejaVuSans.ttf":roles["regular_font"],"DejaVuSans-Bold.ttf":roles["bold_font"]}
    b.need(set(observed)=={"passes","checkout","stage"} and observed["checkout"]==rec["checkout"] and
           observed["stage"]=="preview" and len(observed["passes"])==2 and
           b.same(*observed["passes"]),"two actual glyph observations")
    for pass_ in observed["passes"]:
        raw=base64.b64decode(pass_["report_base64"],validate=True)
        b.need(set(pass_)=={"report_base64","report_sha256","runs","observer_sha256"} and
               pass_["observer_sha256"]==state["observer_sha256"] and b.sha(raw)==pass_["report_sha256"] and
               b.same(pass_["runs"],face_runs(raw,fonts)),"observed actual glyph bytes")
    b.need(trace["kind"]=="observed-preview-exec-tree","actual process observation")
    return ids


def stored_archive_size(inventory):
    b.need(len(inventory)==6,"six archive members")
    return 22+sum(76+2*len(name.encode("ascii"))+rec["bytes"] for name,rec in inventory.items())

def build_worker_bytes(log):
    out=[]
    active=False
    done=False
    for row in log.splitlines():
        row=re.sub(rb"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z ",b"",row)
        if row.startswith(b"ALPHA002_STAGE_ADMISSION "):
            b.need(not active and not done,"duplicate build admission marker")
            active=True
        if active:
            out.append(row)
            if row.startswith(b"ALPHA002_CONTROL_TERMINAL_EVIDENCE "):
                done=True; active=False
    b.need(done and not active,"complete actual control worker transcript")
    return b"\n".join(out)+b"\n"
