# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Nested checks of the root supervisor's sealed read-only admission state.
Direct calls outside the actual unprivileged namespace deny. No key system,
environment flag or caller-supplied digest is an admission.
"""
import hashlib
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import time

import alpha002_boundary as checks
import alpha002_admission as native
import alpha002_observation as observed

GIT = Path("/usr/bin/git")
GIT_CONFIG = b"[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tfilemode = true\n"
OWNER = 155229451
REPO = 1473245948
WORKFLOW = native.WORKFLOW


STATE=Path("/run/alpha002/admission.json")

def mount_options(text,path):
    rows=[line.split(" ") for line in text.splitlines()]
    matches=[row for row in rows if len(row)>6 and row[4]==path]
    checks.need(len(matches)==1,"unique mount boundary")
    return set(matches[0][5].split(","))

def isolated():
    # Only the reviewed root supervisor supplies this root-owned bind-mounted
    # record. Worker cannot mount or rewrite it and has no credentials.
    from alpha002_integration import require_live_provider
    require_live_provider()
    checks.need(os.geteuid()==65534 and os.getegid()==65534 and os.getpid()==1 and STATE.is_file(),
                "HOLD: runtime provider unavailable")
    from alpha002_inputs import read
    st=STATE.lstat()
    checks.need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o444,
                "sealed supervisor state")
    mounts=Path("/proc/self/mountinfo").read_text()
    status=Path("/proc/self/status").read_text()
    checks.need("ro" in mount_options(mounts,"/") and "ro" in mount_options(mounts,str(STATE)) and
                {"rw","nosuid","nodev","noexec"}<=mount_options(mounts,"/scratch") and
                all(re.search(r"^"+k+r":\s+0+$",status,re.M) for k in ("CapEff","CapPrm","CapBnd","CapAmb","CapInh")) and
                re.search(r"^NoNewPrivs:\s+1$",status,re.M) and re.search(r"^Seccomp:\s+2$",status,re.M),
                "immutable unprivileged mount boundary")
    v=os.statvfs("/scratch")
    checks.need(v.f_blocks*v.f_frsize<=64<<20 and v.f_files<=4096,"scratch quota")
    state=checks.strict_json(read(STATE,2<<20))
    checks.need(set(state)=={"record","observed","checkout_root","scratch_parent","git_sha256",
                            "observer_path","observer_sha256","manifest_sha256","prior_acceptances"} and
                state["checkout_root"]=="/repo" and state["scratch_parent"]=="/scratch","sealed state schema")
    rec=state["record"]; api=state["observed"]
    native.run_scope(rec,api["run"],api["jobs"],api["workflow"],api["environment"],api["history"],api["admitted_at"])
    checks.need(api["branches"]==["main"] and state["manifest_sha256"]==rec["runtime_manifest_sha256"] and
                int(time.time())<rec["expires_unix"],"sealed admission expired")
    return state

def admit(stage,checkout,plan_sha,environment_sha):
    state=isolated()
    rec=state["record"]
    checks.need(rec["stage"]==stage and rec["checkout"]==checkout and
                rec["plan_sha256"]==plan_sha and rec["environment_sha256"]==environment_sha and
                type(rec["attempt"]) is int and rec["attempt"]==1 and
                int(time.time())<rec["expires_unix"],"admitted stage scope")
    # Nested checks do NOT consume again. The root supervisor consumes the
    # specific platform run/attempt before setting up the namespace.
    return state

def prior_acceptance(record):
    state=isolated()
    checks.need(state["record"]["stage"] in ("control","alpha-002") and
                state["record"]["prior_evidence_sha256"]==checks.sha(checks.canonical_bytes(state["prior_acceptances"])) and
                any(checks.same(record,v) for v in state["prior_acceptances"]),
                "independent prior terminal acceptance unavailable")
    return record

def restricted_git_args(args):
    args=tuple(args)
    rev=r"(?:HEAD|[0-9a-f]{40})"
    path=r"[A-Za-z0-9_.+@-]+(?:/[A-Za-z0-9_.+@-]+)*"
    def revision(s):
        return re.fullmatch(rev,s) is not None
    def literal_path(value):
        return (re.fullmatch(path,value) is not None and len(value)<=512 and
                len(value.split("/"))<=64 and all(0<len(p)<=255 and p not in (".","..")
                                                for p in value.split("/")))
    def object_path(s):
        if ":" not in s:
            return False
        a,b=s.split(":",1)
        return revision(a) and literal_path(b)
    if len(args)==2 and args[0] in ("show","rev-parse"):
        ok=object_path(args[1]) or (args[0]=="rev-parse" and revision(args[1]))
    elif len(args)==4 and args[:3]==("show","-s","--format=%ct"):
        ok=revision(args[3])
    elif len(args)==4 and args[:2]==("merge-base","--is-ancestor"):
        ok=revision(args[2]) and revision(args[3])
    elif len(args)==4 and args[0]=="ls-tree" and args[2]=="--":
        ok=revision(args[1]) and literal_path(args[3])
    elif len(args)==5 and args[:2]==("ls-tree","-rz") and args[3]=="--":
        ok=revision(args[2]) and literal_path(args[4])
    elif len(args)==3 and args[0]=="cat-file" and args[1] in ("-s","blob"):
        ok=re.fullmatch("[0-9a-f]{40}",args[2])
    else:
        ok=False
    checks.need(ok,"unsupported Git read operation")
    return args


def bounded_command(argv, cwd, env, limit, timeout):
    # Additional per-call cap; NOT the enclosing hard aggregate boundary.
    isolated()
    end=time.monotonic()+timeout
    data=bytearray()
    errors=bytearray()
    with subprocess.Popen([str(v) for v in argv],cwd=cwd,env=env,
                          stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,start_new_session=True) as p:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout,selectors.EVENT_READ,(data,limit))
                sel.register(p.stderr,selectors.EVENT_READ,(errors,65536))
                while sel.get_map():
                    remaining=end-time.monotonic()
                    checks.need(remaining>0,"child deadline")
                    for key,_ in sel.select(remaining):
                        chunk=os.read(key.fileobj.fileno(),65536)
                        if not chunk:
                            sel.unregister(key.fileobj)
                            continue
                        dest,cap=key.data
                        checks.need(len(dest)+len(chunk)<=cap,"child output cap")
                        dest.extend(chunk)
            checks.need(p.wait(timeout=max(0,end-time.monotonic()))==0,"child failure")
        except BaseException:
            try:
                os.killpg(p.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
            raise
    return bytes(data)


def git_read(root,*args):
    import alpha002_inputs as safe
    state=isolated()
    args=restricted_git_args(args)
    checks.need(Path(root)==Path(state["checkout_root"]) and
                safe.hex256(state["git_sha256"]) and safe.file_digest(GIT,64<<20)["sha256"]==state["git_sha256"],
                "trusted Git executable/checkout unavailable")
    gitdir=root/".git"
    with safe.directory(gitdir):
        checks.need(safe.read(gitdir/"config",4096)==GIT_CONFIG,"Git config")
        for name in ("objects/info/alternates","objects/info/http-alternates","info/grafts",
                     "refs/replace","shallow","commondir","config.worktree"):
            checks.need(not os.path.lexists(gitdir/name),"Git object namespace")
    # Complete immutable object store closure and no promisor/packed replacement
    # refs are independently enforced by the preview root inventory.
    env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","LANG":"C","LC_ALL":"C","TZ":"UTC",
         "GIT_DIR":str(gitdir),"GIT_WORK_TREE":str(root),"GIT_CONFIG_NOSYSTEM":"1",
         "GIT_CONFIG_GLOBAL":"/dev/null","GIT_CONFIG_SYSTEM":"/dev/null",
         "GIT_CONFIG_COUNT":"0","GIT_NO_REPLACE_OBJECTS":"1","GIT_NO_LAZY_FETCH":"1",
         "GIT_ALLOW_PROTOCOL":"","GIT_TERMINAL_PROMPT":"0","GIT_OPTIONAL_LOCKS":"0"}
    return bounded_command([GIT,"--no-replace-objects","--no-optional-locks",
                            "-c","protocol.allow=never","-c","safe.directory=/repo",*args],root,env,1<<20,30)


def require_face_resolution(state,environment,lane):
    from alpha002_inputs import file_digest
    checks.need(checks.same(state,isolated()),"sealed observer admission")
    path=Path(state["observer_path"])
    checks.need(path.is_absolute() and path.is_file() and
                file_digest(path,16<<20)["sha256"]==state["observer_sha256"],
                "actual observer binary unavailable")
    return path

def observe_faces(state,lane,fonts):
    from alpha002_inputs import read
    checks.need(checks.same(state,isolated()),"sealed post-render observation")
    raw=read(lane/"face-report.tsv",65536)
    return {"report_base64":__import__("base64").b64encode(raw).decode("ascii"),
            "report_sha256":checks.sha(raw),"runs":observed.face_runs(raw,fonts),
            "observer_sha256":state["observer_sha256"]}

def build_trace(state,requested):
    # The only new root supervisor is preview-only. Whole build process-tree
    # observation needs an outer root driver that can verify outputs after
    # the entire child exits, not a worker requesting its own retrospective
    # evidence. Until separately supplied no build stage may run.
    raise ValueError("HOLD: build observer/supervisor not admitted")

def require_archive_memory():
    # Preview has a finite 512MiB cgroup and no ROM inputs. Future build
    # provider must reserve archive readback copies plus live image/build
    # allocations and verify a separate larger hard memory limit.
    raise ValueError("HOLD: build archive memory boundary unavailable")


def font_report(report,path,bold,strings):
    """Exact candidate face and glyph coverage; actual renderer trace is separate."""
    checks.need(type(report) is bytes and len(report)<=65536,"font report bound")
    rows=report.decode("utf-8").splitlines()
    checks.need(len(rows)==4 and rows[:3]==[str(path),"DejaVu Sans","Bold" if bold else "Book"],
                "font fallback or synthetic face")
    covered=set()
    for field in rows[3].split():
        checks.need(re.fullmatch(r"[0-9a-f]{1,6}(?:-[0-9a-f]{1,6})?",field),"font charset")
        ends=field.split("-")
        lo,hi=int(ends[0],16),int(ends[-1],16)
        checks.need(0<=lo<=hi<=0x10ffff,"font charset range")
        covered.update(cp for cp in {ord(ch) for text in strings for ch in text} if lo<=cp<=hi)
    checks.need(covered=={ord(ch) for text in strings for ch in text},"missing artwork glyph")
