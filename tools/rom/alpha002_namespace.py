# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Trusted root namespace launcher, observed from before exec by supervisor.

No user-namespace UID remapping: root owns sealed state, worker is actual
UID/GID 65534 with zero capability sets. Every kernel operation is mandatory.
No acquisition or standalone project worker admission.
"""
import ctypes as C
import errno
import os
from pathlib import Path
import re
import resource
import signal
import stat
import sys

libc=C.CDLL(None,use_errno=True)
libc.mount.argtypes=[C.c_char_p,C.c_char_p,C.c_char_p,C.c_ulong,C.c_char_p]
libc.unshare.argtypes=[C.c_int]
libc.prctl.argtypes=[C.c_int,C.c_ulong,C.c_ulong,C.c_ulong,C.c_ulong]
MS_RDONLY,MS_NOSUID,MS_NODEV,MS_NOEXEC=1,2,4,8
MS_REMOUNT,MS_BIND,MS_REC,MS_PRIVATE=32,4096,16384,1<<18
NEWNS,NEWCGROUP,NEWUTS,NEWIPC,NEWUSER,NEWPID,NEWNET=(0x00020000,0x02000000,0x04000000,
                                                       0x08000000,0x10000000,0x20000000,0x40000000)
PR_CAPBSET_DROP=24
PR_SET_NO_NEW_PRIVS=38

def need(ok,message):
    if not ok:
        raise ValueError(message)

def checked(result,name):
    if result!=0:
        raise OSError(C.get_errno(),name)

def mount(source,target,kind=None,flags=0,data=None):
    enc=lambda x:None if x is None else os.fsencode(x)
    checked(libc.mount(enc(source),enc(target),enc(kind),flags,enc(data)),"mount boundary")

def prctl(option,value):
    checked(libc.prctl(option,value,0,0,0),"process capability boundary")

class ArgCmp(C.Structure):
    _fields_=[("arg",C.c_uint),("op",C.c_int),("datum_a",C.c_uint64),("datum_b",C.c_uint64)]

def filter_network_namespace(lib):
    # Load before chroot from exact reviewed host library. Worker cannot
    # acquire a new namespace, mount, use sockets or ptrace the observer.
    lib.seccomp_init.argtypes=[C.c_uint32]
    lib.seccomp_init.restype=C.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes=[C.c_char_p]
    lib.seccomp_syscall_resolve_name.restype=C.c_int
    lib.seccomp_rule_add_array.argtypes=[C.c_void_p,C.c_uint32,C.c_int,C.c_uint,C.POINTER(ArgCmp)]
    lib.seccomp_load.argtypes=[C.c_void_p]
    lib.seccomp_release.argtypes=[C.c_void_p]
    ctx=lib.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    need(ctx,"seccomp context")
    def rule(name,err,cmp=None):
        nr=lib.seccomp_syscall_resolve_name(name.encode())
        need(nr>=0,"unsupported seccomp syscall "+name)
        result=lib.seccomp_rule_add_array(ctx,0x00050000|err,nr,int(cmp is not None),
                                          C.byref(cmp) if cmp is not None else None)
        need(result==0,"seccomp rule "+name)
    try:
        for name in ("unshare","setns","mount","umount2","pivot_root","chroot",
                     "open_by_handle_at","bpf","ptrace","perf_event_open","socket",
                     "io_uring_setup","keyctl","init_module","finit_module","delete_module",
                     "kexec_load","kexec_file_load","userfaultfd"):
            rule(name,errno.EPERM)
        # clone3's argument struct is not safely filterable by classic BPF.
        # ENOSYS permits ordinary libc clone fallback; namespace flags deny.
        rule("clone3",errno.ENOSYS)
        for flag in (NEWNS,NEWCGROUP,NEWUTS,NEWIPC,NEWUSER,NEWPID,NEWNET):
            rule("clone",errno.EPERM,ArgCmp(0,7,flag,flag)) # SCMP_CMP_MASKED_EQ
        need(lib.seccomp_load(ctx)==0,"seccomp load")
    finally:
        lib.seccomp_release(ctx)

def main():
    # The legacy direct launcher cannot stand in for a verified handoff.
    raise ValueError("HOLD: authenticated exclusive runtime handoff unavailable")
    need(sys.platform=="linux" and os.geteuid()==0 and len(sys.argv)==4,"root namespace launch")
    runtime=Path(sys.argv[1])
    need(runtime.parent==Path("/run") and re.fullmatch("alpha002-supervisor-[A-Za-z0-9_-]+",runtime.name),
         "fixed supervisor scratch")
    python=sys.argv[2]
    need(re.fullmatch(r"/usr/bin/python3(?:\.[0-9]+)?",python),"fixed worker interpreter")
    seccomp=Path(sys.argv[3])
    need(seccomp.is_absolute() and seccomp.is_file(),"pinned host seccomp library")
    lib=C.CDLL(str(seccomp),use_errno=True)
    cap_last=int(Path("/proc/sys/kernel/cap_last_cap").read_text())
    need(0<=cap_last<=63,"kernel capability set")
    root=runtime/"root"
    root.mkdir(mode=0o700)
    # No user namespace; actual UID/GID ownership retained. No host network.
    checked(libc.unshare(NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWPID|NEWNET),"kernel namespaces")
    mount(None,"/",flags=MS_REC|MS_PRIVATE)
    mount("/opt/alpha002/preview-root",root,flags=MS_BIND)
    mount(None,root,flags=MS_BIND|MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV)
    mount(runtime/"work",root/"scratch",flags=MS_BIND)
    mount(None,root/"scratch",flags=MS_BIND|MS_REMOUNT|MS_NOSUID|MS_NODEV|MS_NOEXEC)
    mount(runtime/"admission.json",root/"run/alpha002/admission.json",flags=MS_BIND)
    mount(None,root/"run/alpha002/admission.json",flags=MS_BIND|MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC)
    # Only four harmless pseudo devices. Count 1 MiB/16 inodes in aggregate
    # scratch cap; no host /dev, sysfs, proc or home directory bind.
    mount("tmpfs",root/"dev","tmpfs",MS_NOSUID|MS_NOEXEC,"size=1m,nr_inodes=16,mode=0755")
    for name,minor in (("null",3),("zero",5),("random",8),("urandom",9)):
        os.mknod(root/"dev"/name,stat.S_IFCHR|0o666,os.makedev(1,minor))
        os.chmod(root/"dev"/name,0o666)
    pid=os.fork()
    if pid:
        _,status=os.waitpid(pid,0)
        code=os.waitstatus_to_exitcode(status)
        os._exit(code if code>=0 else 128-code)
    # This child is PID1 in the private pid namespace. Mount new proc here.
    mount("proc",root/"proc","proc",MS_NOSUID|MS_NODEV|MS_NOEXEC,"hidepid=2")
    os.chroot(root)
    os.chdir("/repo")
    for cap in range(cap_last+1):
        prctl(PR_CAPBSET_DROP,cap)
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    prctl(PR_SET_NO_NEW_PRIVS,1)
    filter_network_namespace(lib)
    # Fixed clean environment; no GH_TOKEN, inherited user config or socket.
    env={"PATH":"/usr/bin:/bin","HOME":"/scratch","TMPDIR":"/scratch",
         "LC_ALL":"C","LANG":"C","TZ":"UTC","GIT_CONFIG_NOSYSTEM":"1",
         "GIT_CONFIG_GLOBAL":"/dev/null","GIT_CONFIG_COUNT":"1",
         "GIT_CONFIG_KEY_0":"safe.directory","GIT_CONFIG_VALUE_0":"/repo",
         "GIT_NO_REPLACE_OBJECTS":"1","GIT_NO_LAZY_FETCH":"1","GIT_ALLOW_PROTOCOL":""}
    os.closerange(3,int(resource.getrlimit(resource.RLIMIT_NOFILE)[0]))
    os.execve(python,[python,"-I","-B","/repo/tools/rom/alpha002_preview_worker.py"],env)

if __name__=="__main__":
    main()
