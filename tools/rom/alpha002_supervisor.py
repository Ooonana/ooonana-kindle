# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Root preview supervisor. Existing reviewed runtime ONLY; no provisioner.

The environment gate is outside the worker. The workflow bootstrap verifies
this file and its two local imports against the dispatched GitHub tree before
root execution. Linux root, cgroup v2, tmpfs, namespaces, libseccomp, strace and an exact
pre-existing rootfs are mandatory. No capabilities are assumed on Actions.
"""
import base64
import contextlib
import ctypes
import struct
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request

# -I -B at trusted bootstrap. Verified modules are preloaded from exact source.
# No project import path is enabled before complete tree verification.
import alpha002_boundary as b
import alpha002_admission as admission

REPO="Ooonana/ooonana-kindle"
API="https://api.github.com/repos/"+REPO
ROOT=Path("/opt/alpha002/preview-root")
MANIFEST=Path("/opt/alpha002/preview-manifest.json")
CGROUP=Path("/sys/fs/cgroup")
CONTROL_FILES={"strace":"/usr/bin/strace","python":str(Path(sys.executable).resolve())}
LIBC=ctypes.CDLL(None,use_errno=True)
LIBC.mount.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_ulong,ctypes.c_char_p]
LIBC.umount2.argtypes=[ctypes.c_char_p,ctypes.c_int]
MAX_ROOT_BYTES=1<<30
MAX_FILES=24000
SCRATCH_BYTES=64<<20
SCRATCH_INODES=4096
MEMORY_BYTES=512<<20
PIDS=48
LOG_LIMIT=8<<20
TRACE_LIMIT=8<<20
WALL=120
CLEANUP_RESERVE=20
ENV={"PATH":"/usr/bin:/bin","LC_ALL":"C","LANG":"C","TZ":"UTC","HOME":"/nonexistent"}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError("unexpected API redirect")

def api_get(token,path,limit=2<<20):
    b.need(path.startswith("/") and ".." not in path and type(token) is str and 0<len(token)<=4096,
           "authenticated API input")
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    req=urllib.request.Request(API+path,headers={"Authorization":"Bearer "+token,
           "Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"})
    with opener.open(req,timeout=10) as r:
        b.need(r.status==200 and not r.headers.get("Link"),"complete single-page API result")
        raw=r.read(limit+1)
    b.need(len(raw)<=limit,"API byte cap")
    return b.strict_json(raw)

def stable_bytes(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        a=os.fstat(f.fileno())
        b.need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1 and
               not a.st_mode&0o022 and 0<=a.st_size<=limit,"root-owned immutable input")
        data=f.read(limit+1)
        z=os.fstat(f.fileno())
        b.need(len(data)==a.st_size and (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
               (z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),"input stability")
    return data

def root_dir(path):
    # Every ancestor is root-owned, non-writable to the runner, no symlinks.
    for p in reversed((path,*path.parents)):
        st=p.lstat()
        b.need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,"root directory boundary")

def collect_root(manifest):
    b.need(set(manifest)=={"schema","files","directories","host_tools","host_files","worker_roles"} and
           manifest["schema"]==1 and type(manifest["schema"]) is int,"runtime manifest")
    files=manifest["files"]
    dirs=manifest["directories"]
    b.need(type(files) is dict and 0<len(files)<=MAX_FILES and type(dirs) is list and
           len(dirs)<=MAX_FILES and len(set(dirs))==len(dirs),"root inventory bounds")
    root_dir(ROOT)
    b.need(not any(line.split(" ")[4].startswith(str(ROOT)+"/") for line in Path("/proc/self/mountinfo").read_text().splitlines()),
           "no nested runtime mounts")
    seen_files,seen_dirs=set(),set()
    total=0
    git_objects={}
    for current,ds,fs in os.walk(ROOT,followlinks=False):
        current=Path(current)
        root_dir(current)
        rel=current.relative_to(ROOT).as_posix()
        if rel!=".":
            seen_dirs.add(rel)
        b.need(len(seen_dirs)<=len(dirs),"unexpected runtime directory")
        for name in ds:
            b.need(not (current/name).is_symlink(),"runtime directory symlink")
        for name in fs:
            path=current/name
            rel=path.relative_to(ROOT).as_posix()
            b.need(rel in files and rel not in seen_files and re.fullmatch(r"[A-Za-z0-9_./+@-]+",rel),
                   "unexpected runtime file")
            rec=files[rel]
            b.need(set(rec)=={"bytes","sha256","mode"} and type(rec["bytes"]) is int and
                   0<=rec["bytes"]<=128<<20 and type(rec["mode"]) is int and rec["mode"] in (0o444,0o555,0o644,0o755),
                   "runtime entry")
            total+=rec["bytes"]
            b.need(total<=MAX_ROOT_BYTES,"runtime total bound")
            data=stable_bytes(path,rec["bytes"])
            b.need(len(data)==rec["bytes"] and b.sha(data)==rec["sha256"] and
                   stat.S_IMODE(path.lstat().st_mode)==rec["mode"],"runtime byte identity")
            if not rel.startswith("repo/"):
                b.need(rel.split("/")[0] in {"usr","lib","lib64","bin","etc","fonts","inputs","run"} and
                       not rel.lower().endswith((".img",".raw",".pgm",".zst",".zip",".apk")) and not rel.endswith("Readom.sh"),
                       "no reference/ROM input in runtime")
            if rel.startswith("repo/") and not rel.startswith("repo/.git/"):
                git_objects[rel[5:]]={"sha":hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest(),
                                      "mode":"100755" if rec["mode"]&0o111 else "100644","size":len(data)}
            seen_files.add(rel)
    b.need(seen_files==set(files) and seen_dirs==set(dirs),"complete root inventory")
    # All tools/interpreter/libs/config/fonts/imports visible in the sandbox
    # are part of this inventory. No ambient host /usr, /etc or home bind.
    b.need(set(manifest["host_tools"])==set(CONTROL_FILES)|{"seccomp"},"host supervisor tools")
    for role,path in CONTROL_FILES.items():
        rec=manifest["host_tools"][role]
        b.need(set(rec)=={"path","bytes","sha256"} and rec["path"]==path and
               b.sha(stable_bytes(Path(path),rec["bytes"]))==rec["sha256"],"host tool pin")
    seccomp=manifest["host_tools"]["seccomp"]
    b.need(set(seccomp)=={"path","bytes","sha256"} and re.fullmatch(r"/usr/lib/[A-Za-z0-9_.+-]+/libseccomp\.so\.[0-9.]+",seccomp["path"]) and
           b.sha(stable_bytes(Path(seccomp["path"]),seccomp["bytes"]))==seccomp["sha256"],"exact seccomp library")
    host=manifest["host_files"]
    b.need(type(host) is dict and 0<len(host)<=4096,"host closure inventory")
    host_total=0
    for path,rec in host.items():
        b.need(path.startswith("/") and set(rec)=={"bytes","sha256"} and type(rec["bytes"]) is int and
               0<=rec["bytes"]<=128<<20,"host closure record")
        host_total+=rec["bytes"]
        b.need(host_total<=512<<20 and b.sha(stable_bytes(Path(path),rec["bytes"]))==rec["sha256"],"host closure bytes")
    verify_host_loaded(host)
    # A static tracer avoids an unobserved dynamic host tracer loader. No
    # fallback to an arbitrary installed dynamic executable.
    verify_static_tracer(stable_bytes(Path(CONTROL_FILES["strace"]),32<<20))
    roles=manifest["worker_roles"]
    b.need(set(roles)=={"python","git","observer","rsvg-convert","convert","fc-match","regular_font","bold_font"} and all(p.startswith("/") and p[1:] in files for p in roles.values()),
           "worker roles")
    b.need(roles["git"]=="/usr/bin/git" and re.fullmatch(r"/usr/bin/python3(?:\.[0-9]+)?",roles["python"]) and
           roles["observer"].endswith(".so") and roles["regular_font"].endswith("/DejaVuSans.ttf") and
           roles["bold_font"].endswith("/DejaVuSans-Bold.ttf"),"fixed worker tools/fonts")
    # No alternate stores, promisor objects, grafts, shallow history or
    # replacement refs. Packed refs not needed in this exact detached store.
    for rel in seen_files|seen_dirs:
        if rel.startswith("repo/.git/"):
            b.need(not any(x in rel for x in ("alternates","grafts","refs/replace","promisor","packed-refs",
                                             "commondir","config.worktree","shallow")),"Git object namespace")
    for p in ("scratch","proc","dev"):
        b.need(p in seen_dirs and not any(x.startswith(p+"/") for x in seen_files),"empty mount target")
    b.need("run/alpha002" in seen_dirs and set(p for p in seen_files if p.startswith("run/alpha002/"))==
           {"run/alpha002/admission.json"} and files["run/alpha002/admission.json"]["bytes"]==0,"sealed state mount target")
    # The manifest explicitly excludes all reference/ROM inputs; the preview
    # worker accepts only environment/closure JSON and the exact in-tree SVG.
    b.need(set(p for p in seen_files if p.startswith("inputs/"))==
           {"inputs/environment.json","inputs/closure.json","inputs/public-log-review.json","inputs/observer-build.json"},"preview input scope")
    return git_objects

def verify_repo(token,checkout,observed):
    commit=api_get(token,"/git/commits/"+checkout)
    b.need(commit["sha"]==checkout,"actual checkout commit")
    tree=api_get(token,"/git/trees/"+commit["tree"]["sha"]+"?recursive=1",4<<20)
    b.need(tree["truncated"] is False and tree["sha"]==commit["tree"]["sha"],"complete Git tree")
    expected={}
    for item in tree["tree"]:
        if item["type"]=="tree":
            continue
        b.need(item["type"]=="blob" and item["mode"] in ("100644","100755") and
               item["path"] not in expected,"Git source inventory")
        expected[item["path"]]={k:item[k] for k in ("sha","mode","size")}
    b.need(b.same(expected,observed),"complete exact checkout source inventory")
    return expected

def verify_host_loaded(host):
    actual=set()
    for line in Path("/proc/self/maps").read_text().splitlines():
        fields=line.split(None,5)
        if len(fields)==6 and fields[5].startswith("/"):
            actual.add(fields[5])
    for mod in list(sys.modules.values()):
        path=getattr(mod,"__file__",None)
        if path and os.path.isabs(path) and not path.startswith(str(ROOT)+"/"):
            actual.add(str(Path(path).resolve()))
            cached=getattr(mod,"__cached__",None)
            if cached and Path(cached).is_file():
                actual.add(str(Path(cached).resolve()))
    b.need(all(p in host for p in actual if not p.startswith(str(ROOT)+"/")),
           "actual host interpreter/import/loader closure")

def verify_static_tracer(data):
    b.need(data[:6]==b"\x7fELF\x02\x01" and len(data)>=64,"64-bit static tracer ELF")
    offset=struct.unpack_from("<Q",data,32)[0]
    entsize,count=struct.unpack_from("<HH",data,54)
    b.need(entsize==56 and 0<count<=128 and offset+entsize*count<=len(data),"tracer program headers")
    b.need(not any(struct.unpack_from("<I",data,offset+i*entsize)[0] in (2,3) for i in range(count)),
           "HOLD: static pinned host tracer unavailable")

def mount_scratch(path):
    # 63 MiB / 4080 inodes here + 1 MiB / 16 inodes private /dev.
    result=LIBC.mount(b"tmpfs",os.fsencode(path),b"tmpfs",2|4|8,
                      b"size=63m,nr_inodes=4080,mode=0700")
    if result:
        raise OSError(ctypes.get_errno(),"tmpfs scratch quota")

def unmount_scratch(path):
    if LIBC.umount2(os.fsencode(path),0):
        raise OSError(ctypes.get_errno(),"scratch unmount")

def put(path,value):
    with open(path,"w",encoding="ascii") as f:
        f.write(str(value)+"\n")

def cgroup_empty(cg):
    return "populated 0" in (cg/"cgroup.events").read_text().splitlines()

@contextlib.contextmanager
def bounded_runtime(record, hard_end):
    """Actual cgroup and finite tmpfs; fail before child if kernel rejects any."""
    b.need(os.geteuid()==0 and (CGROUP/"cgroup.controllers").is_file(),"cgroup v2 root required")
    controllers=set((CGROUP/"cgroup.subtree_control").read_text().split())
    b.need({"cpu","memory","pids"}<=controllers,"delegated controllers unavailable")
    cg=CGROUP/("alpha002-"+str(record["run_id"])+"-"+str(record["job_id"]))
    cg.mkdir(mode=0o700)  # exclusive, no reuse
    mountdir=None
    mounted=False
    try:
        for name,value in (("memory.max",MEMORY_BYTES),("memory.swap.max",0),("memory.oom.group",1),
                           ("pids.max",PIDS),("cpu.max","50000 100000")):
            put(cg/name,value)
            b.need((cg/name).read_text().strip()==str(value),"kernel limit readback")
        b.need((cg/"cgroup.kill").exists() and cgroup_empty(cg),"killable empty cgroup")
        mountdir=Path(tempfile.mkdtemp(prefix="alpha002-supervisor-",dir="/run"))
        mount_scratch(mountdir)
        mounted=True
        v=os.statvfs(mountdir)
        b.need(v.f_blocks*v.f_frsize<=SCRATCH_BYTES-(1<<20) and v.f_files<=SCRATCH_INODES-16,"actual scratch quota")
        work=mountdir/"work"
        work.mkdir(mode=0o700)
        os.chown(work,65534,65534)
        yield cg,mountdir,work
    finally:
        # Independent cleanup attempts even if an earlier action fails.
        # No success marker on any failure; a killed runner is consumed.
        # Reserve the remaining deadline for cleanup instead of disabling
        # the alarm before potentially blocking kernel/filesystem operations.
        # This cooperative alarm is not an independent whole-job watchdog.
        remaining = hard_end-time.monotonic()
        # Even an already expired deadline does not justify skipping kill.
        signal.setitimer(signal.ITIMER_REAL, max(.001, remaining))
        def kill_tree():
            if not cgroup_empty(cg):
                put(cg/"cgroup.kill",1)
            deadline=min(hard_end,time.monotonic()+5)
            while not cgroup_empty(cg) and time.monotonic()<deadline:
                time.sleep(.05)
            b.need(cgroup_empty(cg),"process tree cleanup failed")
            cg.rmdir()
        def remove_mount():
            if mounted:
                unmount_scratch(mountdir)
                b.need(not os.path.ismount(mountdir),"scratch unmount failed")
            if mountdir is not None:
                mountdir.rmdir()
        cleanup_all(kill_tree,remove_mount)
        b.need(time.monotonic()<=hard_end,"cleanup deadline exhausted")

def cleanup_all(*actions):
    failed=False
    for action in actions:
        try:
            action()
        except BaseException:
            failed=True
    b.need(not failed,"outer boundary cleanup failed")


def worker(state,manifest,cg,mountdir,work,deadline):
    state_path=mountdir/"admission.json"
    sealed = b.canonical_bytes(state)
    b.need(len(sealed)<=2<<20,"sealed worker state cap")
    state_path.write_bytes(sealed)
    state_path.chmod(0o444)
    # State and trace are root-owned; worker sees only read-only state file and
    # its own writable work directory. No token, host network or host device.
    argv=[CONTROL_FILES["strace"],"-f","-qq","-s","8192","-e","trace=execve,execveat,exit_group,openat",
          "-e","signal=none","-o",str(mountdir/"exec.trace"),CONTROL_FILES["python"],"-I","-B",
          str(ROOT/"repo/tools/rom/alpha002_namespace.py"),str(mountdir),manifest["worker_roles"]["python"],
          manifest["host_tools"]["seccomp"]["path"]]
    def enter():
        put(cg/"cgroup.procs",os.getpid()) # before executing any external code
        resource.setrlimit(resource.RLIMIT_FSIZE,(TRACE_LIMIT,TRACE_LIMIT))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        resource.setrlimit(resource.RLIMIT_NOFILE,(1024,1024))
    out=bytearray()
    with subprocess.Popen(argv,env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,preexec_fn=enter,start_new_session=True) as proc:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout,selectors.EVENT_READ)
                while sel.get_map():
                    left=deadline-time.monotonic()
                    b.need(left>0,"whole worker deadline")
                    for key,_ in sel.select(left):
                        data=os.read(key.fileobj.fileno(),65536)
                        if not data:
                            sel.unregister(key.fileobj)
                            continue
                        b.need(len(out)+len(data)<=LOG_LIMIT,"aggregate output cap")
                        out.extend(data)
            b.need(proc.wait(timeout=max(.001,deadline-time.monotonic()))==0,"actual worker failure")
        except BaseException:
            put(cg/"cgroup.kill",1)
            proc.wait(timeout=5)
            raise
    b.need(cgroup_empty(cg),"unexpected surviving child")
    trace=stable_bytes(mountdir/"exec.trace",TRACE_LIMIT)
    b.need(trace and b"execve(" in trace and b"execveat(" not in trace,
           "unambiguous bounded exec observation")
    # Worker output is held until supervisor validation and complete cleanup.
    # Actual exec records are parsed by a strict reviewed observer, not merely
    # hashed requested argv. Unsupported strace output fails closed.
    from alpha002_observation import preview_exec_trace,verify_preview_output
    report=preview_exec_trace(trace,manifest)
    env=b.strict_json(stable_bytes(ROOT/"inputs/environment.json",1<<20))
    verify_preview_output(bytes(out),state,manifest,report,env["source_commit"])
    verify_host_loaded(manifest["host_files"])
    b.need(not list(work.iterdir()),"worker scratch not empty")
    return bytes(out),report

def main():
    # No authenticated live provider, pre-root bootstrap or outer watchdog
    # exists. Keep this path denied even if called outside the disabled YAML.
    from alpha002_integration import require_live_provider
    require_live_provider()
    start=time.monotonic()
    def interrupted(*_):
        raise TimeoutError("supervisor interrupted or wall deadline")
    for sig in (signal.SIGALRM,signal.SIGTERM,signal.SIGINT):
        signal.signal(sig,interrupted)
    signal.alarm(WALL-CLEANUP_RESERVE)
    resource.setrlimit(resource.RLIMIT_AS,(768<<20,768<<20))
    resource.setrlimit(resource.RLIMIT_CPU,(45,55))
    signal.signal(signal.SIGXCPU,interrupted)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    envelope=b.strict_json(sys.stdin.buffer.read(65537))
    b.need(set(envelope)=={"token","record","retention_days","context","deadline_ns"},"supervisor input")
    end_ns=envelope["deadline_ns"]
    b.need(type(end_ns) is int and 0<end_ns-time.monotonic_ns()<=WALL*10**9,"whole admission deadline")
    hard_end=end_ns/10**9
    signal.alarm(max(1,int(hard_end-time.monotonic()-CLEANUP_RESERVE)))
    record=envelope["record"]
    b.need(b.same(envelope["context"],{"run_id":record["run_id"],"attempt":1,
            "checkout":record["checkout"],"workflow_sha":record["checkout"],"repository_id":admission.REPO,
            "actor_id":admission.OWNER,"event":"workflow_dispatch","ref":"refs/heads/main"}),
           "actual workflow context")
    token=envelope.pop("token")
    b.need(record["stage"]=="preview" and envelope["retention_days"]==record["retention_days"],
           "official preview only / retention")
    # Authenticated API observations. No worker credentials.
    run_id=record["run_id"]
    b.need(admission.ident(run_id) and admission.ident(record["workflow_id"]),"positive API IDs")
    base="/actions/runs/"+str(run_id)
    run=api_get(token,base)
    jobs=api_get(token,base+"/attempts/1/jobs?per_page=100")
    workflow=api_get(token,"/actions/workflows/"+str(record["workflow_id"]))
    env=api_get(token,"/environments/"+admission.ENVIRONMENT)
    history=api_get(token,base+"/approvals")
    policies=api_get(token,"/environments/"+admission.ENVIRONMENT+"/deployment-branch-policies?per_page=100")
    branches=[x["name"] for x in policies["branch_policies"]]
    b.need(policies["total_count"]==1 and branches==["main"],"main-only deployment policy")
    now=int(time.time())
    admission.run_scope(record,run,jobs,workflow,env,history,now)
    # The platform run+attempt+single environment-gated job is the durable
    # admission identity. No replay on another run ID or attempt. This local
    # exclusive marker prevents reentry inside this runner; never retry.
    consumed=Path("/run")/("alpha002-consumed-"+str(run_id)+"-1")
    fd=os.open(consumed,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as out:
        out.write(b.canonical_bytes(record))
        out.flush()
        os.fsync(out.fileno())
    root_dir(MANIFEST.parent)
    raw=stable_bytes(MANIFEST,8<<20)
    b.need(b.sha(raw)==record["runtime_manifest_sha256"],"approved exact root manifest")
    manifest=b.strict_json(raw)
    source_inventory=collect_root(manifest)
    source=verify_repo(token,record["checkout"],source_inventory)
    sys.path.insert(0,str(ROOT/"repo/tools/rom"))
    b.need(source[admission.WORKFLOW]["sha"]==record["workflow_blob"],"exact workflow blob")
    # All repo files are exact committed source; no external ROM inputs.
    # Historical in-tree artwork is source evidence, not a render input.
    b.need(b.sha(stable_bytes(Path(__file__),1<<20))==record["supervisor_sha256"],"supervisor identity")
    # No future repository metadata or token is passed into the child.
    # Prove the reviewed source ancestor through authenticated API metadata,
    # not only the local object store. This is not a source download.
    source_environment=b.strict_json(stable_bytes(ROOT/"inputs/environment.json",1<<20))
    ancestor=source_environment["source_commit"]
    b.need(type(ancestor) is str and re.fullmatch("[0-9a-f]{40}",ancestor) and ancestor!=record["checkout"],"prior source ancestor")
    ancestry=api_get(token,"/compare/"+ancestor+"..."+record["checkout"],8<<20)
    b.need(ancestry["merge_base_commit"]["sha"]==ancestor and ancestry["status"]=="ahead" and
           ancestry["behind_by"]==0 and type(ancestry["ahead_by"]) is int and ancestry["ahead_by"]>0,
           "authenticated source ancestry")
    del token
    sys.stdin.close()
    # Required actual observer source identity. The separately reviewed
    # runtime manifest pins the compiled ELF, whose build receipt must be
    # independently reviewed before admission (no compilation here).
    b.need("repo/tools/rom/alpha002_pango_observer.c" in manifest["files"],"observer source closure")
    environment=b.strict_json(stable_bytes(ROOT/"inputs/environment.json",1<<20))
    b.need(b.same(environment,source_environment),"immutable admitted environment")
    observer_build=b.strict_json(stable_bytes(ROOT/"inputs/observer-build.json",16384))
    observer_path=manifest["worker_roles"]["observer"]
    b.need(set(observer_build)=={"schema","kind","source_sha256","binary_sha256","abi","build_evidence_sha256"} and
           type(observer_build["schema"]) is int and observer_build["schema"]==1 and
           observer_build["kind"]=="alpha002-pango-observer-build" and
           observer_build["source_sha256"]==manifest["files"]["repo/tools/rom/alpha002_pango_observer.c"]["sha256"] and
           observer_build["binary_sha256"]==manifest["files"][observer_path[1:]]["sha256"] and
           observer_build["abi"]=="x86_64-linux-gnu" and type(observer_build["build_evidence_sha256"]) is str and
           re.fullmatch("[0-9a-f]{64}",observer_build["build_evidence_sha256"]),
           "exact reviewed observer build identity")
    # The owner approval binds the full runtime manifest, including this record.
    # Independently reviewing the actual build/ABI evidence remains mandatory.
    plan=b.strict_json(stable_bytes(ROOT/"repo/tools/rom/manifests/alpha-002-composition.json",16384))
    rights=stable_bytes(ROOT/"inputs/public-log-review.json",16384)
    b.need(b.sha(rights)==record["public_log_review_sha256"] and b.same(b.strict_json(rights),
           {"kind":"owner-public-preview-log-review","issuer_id":admission.OWNER,
            "checkout":record["checkout"],"outputs":["sleep-en.pgm","sleep-preview.png","sleep-normalized.svg"],
            "public_log_approved":True,"retention_until_unix":record["log_retention_until_unix"],
            "distribution_approved":False}),"explicit public log rights")
    b.need(b.sha(b.canonical_bytes(environment))==record["environment_sha256"] and
           b.sha(b.canonical_bytes(plan))==record["plan_sha256"],"approved environment/plan")
    observed={"run":run,"jobs":jobs,"workflow":workflow,"environment":env,"history":history,
              "branches":branches,"admitted_at":now}
    closure=b.strict_json(stable_bytes(ROOT/"inputs/closure.json",1<<20))
    b.need(b.sha(b.canonical_bytes(closure))==environment["closure_sha256"],"approved closure")
    for role,key in (("rsvg-convert","rsvg-convert"),("convert","convert"),("fc-match","fc-match"),
                     ("regular_font","DejaVuSans.ttf"),("bold_font","DejaVuSans-Bold.ttf")):
        b.need(manifest["worker_roles"][role]==closure["roles"][key],"observed renderer role binding")
    for file,identity in closure["files"].items():
        b.need(file.startswith("/") and file[1:] in manifest["files"] and
               b.same(identity,{k:manifest["files"][file[1:]][k] for k in ("bytes","sha256")}),
               "render closure inside exact root")
    state={"record":record,"observed":observed,"checkout_root":"/repo","scratch_parent":"/scratch",
           "git_sha256":manifest["files"]["usr/bin/git"]["sha256"],
           "observer_path":manifest["worker_roles"]["observer"],
           "observer_sha256":manifest["files"][manifest["worker_roles"]["observer"][1:]]["sha256"],
           "manifest_sha256":record["runtime_manifest_sha256"],"prior_acceptances":[]}
    # Cap entire root/worker stage; reserve time for kill/unmount/cleanup.
    deadline=min(hard_end-CLEANUP_RESERVE,time.monotonic()+max(0,record["expires_unix"]-time.time()-CLEANUP_RESERVE))
    b.need(deadline>time.monotonic(),"admission deadline exhausted")
    try:
        with bounded_runtime(record, hard_end) as (cg,mountdir,work):
            output,trace=worker(state,manifest,cg,mountdir,work,deadline)
    finally:
        signal.alarm(0)
    ended=int(time.time())
    b.need(ended<=record["expires_unix"] and time.monotonic()<=hard_end,"terminal deadline")
    # Only root supervisor prints terminal acceptance after actual cleanup.
    terminal={"record":record,"observed":observed,"exec_trace":trace,
              "worker_sha256":b.sha(output),"ended_unix":ended,"scratch_removed":True,
              "cgroup_removed":True,"retained_artifacts":0,"production_authorized":False}
    encoded=b.canonical_bytes(terminal)
    b.need(len(output)+len(encoded)+128<=LOG_LIMIT,"complete public log bound")
    sys.stdout.buffer.write(output+b"ALPHA002_SUPERVISOR_TERMINAL "+encoded+b"\n")
    sys.stdout.buffer.flush()

if __name__=="__main__":
    main()
