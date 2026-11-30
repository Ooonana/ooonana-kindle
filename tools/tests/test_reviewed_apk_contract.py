#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline gate/adapter/manifest fixtures. No SDK installation or compilation."""
import importlib.util
from pathlib import Path
import tempfile
import subprocess
import re
from unittest.mock import patch
from types import SimpleNamespace
import unittest
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[2]
SPEC=importlib.util.spec_from_file_location("reviewed",ROOT/"tools/cloud/reviewed-apk.py")
r=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(r)

EXPECTED_BACKEND="337511b88007a8a8639318af2843a91f04cfebb2"
EXPECTED_CHECKOUTS={
    "launcher":("0957744d32eb3c039d2f28c3bd8c705fda0f1771","apps/launcher"),
    "reader-hub":("4385997291d79468986a396321b8f6a0c9c6cd0f","apps/reader-hub"),
    "performance-endpoint":("d94a9919bd48fc266bf8011beff4ce98fd2dab1b","tools/performance"),
    "eink-backend-compile-only":(EXPECTED_BACKEND,"apps/eink-center"),
}

def checkout_contract(source,targets):
    # Bind each conditional checkout to its OWN ref and sparse scope, not a
    # global substring count that accepts refs swapped between two apps.
    pattern=r"^      - name: [^\n]+\n        if: inputs\.app == '([^']+)'\n        uses: actions/checkout@[0-9a-f]{40}\n        with:\n          ref: ([0-9a-f]{40})\n          path: \.reviewed-app\n          sparse-checkout: ([^\n]+)\n((?:            [^\n]+\n)*)(          sparse-checkout-cone-mode: false\n)?          persist-credentials: false$"
    rows=re.findall(pattern,source,re.M)
    assert len(rows)==len(EXPECTED_CHECKOUTS)
    assert set(targets)==set(EXPECTED_CHECKOUTS)
    assert {app for app,*_ in rows}==set(EXPECTED_CHECKOUTS)
    for app,sha,scope,patterns,noncone in rows:
        pin,sparse=EXPECTED_CHECKOUTS[app]
        assert sha==pin==targets[app][0]
        if app=="reader-hub":
            assert scope=="|" and noncone
            assert patterns.splitlines()==["            /apps/reader-hub/",
                                          "            /docs/ooonana/apps/inspect_apk.py"]
        elif app=="eink-backend-compile-only":
            assert scope=="|" and noncone
            assert patterns.splitlines()==["            /apps/eink-center/",
                                          "            /docs/ooonana/eink/integration.json"]
        else:
            assert scope==sparse and not patterns and not noncone
        assert targets[app][1]==sparse or targets[app][1].startswith(sparse+"/")
        assert targets[app][4].startswith(sparse+"/")

class ReviewedAPKTests(unittest.TestCase):
    def test_exact_pin_consistency(self):
        source=(ROOT/".github/workflows/reviewed-apk.yml").read_text()
        checkout_contract(source,r.TARGETS)
        stale_launcher="436a3badce91cc360ba31697096fd9afc779a6a7"
        with self.assertRaises(AssertionError):
            checkout_contract(source.replace(EXPECTED_CHECKOUTS["launcher"][0],stale_launcher),r.TARGETS)
        changed_launcher=dict(r.TARGETS)
        changed_launcher["launcher"]=(stale_launcher,*changed_launcher["launcher"][1:])
        with self.assertRaises(AssertionError):
            checkout_contract(source,changed_launcher)
        old="5cd3ac7af60d55d60df31d21a37c634642a02a6b"
        with self.assertRaises(AssertionError):
            checkout_contract(source.replace(EXPECTED_BACKEND,old),r.TARGETS)
        changed=dict(r.TARGETS)
        changed["eink-backend-compile-only"]=(old,*changed["eink-backend-compile-only"][1:])
        with self.assertRaises(AssertionError):
            checkout_contract(source,changed)
        with self.assertRaises(AssertionError):
            checkout_contract(source.replace(EXPECTED_BACKEND,"SWAP").replace(EXPECTED_CHECKOUTS["launcher"][0],EXPECTED_BACKEND).replace("SWAP",EXPECTED_CHECKOUTS["launcher"][0]),r.TARGETS)
        with self.assertRaises(AssertionError):
            checkout_contract(source.replace("/apps/eink-center/","/apps/eink-center/src/"),r.TARGETS)
        self.assertEqual(r.TARGETS["eink-backend-compile-only"][2:4],(None,None))
        for changed_scope in (
            source.replace("            /docs/ooonana/apps/inspect_apk.py\n",""),
            source.replace("/docs/ooonana/apps/inspect_apk.py","/docs/ooonana/apps/"),
            source.replace("/apps/reader-hub/","/apps/"),
            source.replace("          sparse-checkout-cone-mode: false\n",""),
            source.replace("            /apps/reader-hub/","            /apps/launcher/"),
            source.replace("            /docs/ooonana/eink/integration.json\n",""),
            source.replace("/docs/ooonana/eink/integration.json","/docs/ooonana/eink/"),
            source.replace("/apps/eink-center/","/apps/"),
            source.replace("            /apps/eink-center/","            /apps/reader-hub/"),
        ):
            with self.assertRaises(AssertionError):
                checkout_contract(changed_scope,r.TARGETS)

    def test_reader_sparse_closure(self):
        self.assertEqual(r.READER_INSPECTOR,"docs/ooonana/apps/inspect_apk.py")
        self.assertEqual(r.READER_INSPECTOR_BLOB,"858d96d630a7ed50a7110ac1a17ab1227b7a89fa")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            def git(*args):
                return r.git(root,*args)
            def write(path,content):
                p=root/path
                p.parent.mkdir(parents=True,exist_ok=True)
                p.write_text(content)
                return p
            git("init","-q")
            git("config","user.name","Synthetic Fixture")
            git("config","user.email","fixture"+chr(64)+"example.invalid")
            inspector=write(r.READER_INSPECTOR,"print('synthetic inspector')\n")
            write("docs/ooonana/apps/unrelated.py","raise AssertionError('not a dependency')\n")
            write("apps/launcher/unrelated.txt","not a Reader Hub input\n")
            write("apps/reader-hub/tests/run-host.sh",
                  'set -eu\ncd "$(dirname "$0")"\npython3 ../../../docs/ooonana/apps/inspect_apk.py --self-test\n')
            write("apps/reader-hub/.gitignore","ignored.txt\n")
            git("add",".")
            git("commit","-qm","Synthetic sparse fixture")
            sha=git("rev-parse","HEAD")
            digest=r.git_blob(inspector)
            targets=dict(r.TARGETS)
            targets["reader-hub"]=(sha,*targets["reader-hub"][1:])
            with patch.object(r,"TARGETS",targets), patch.object(r,"READER_INSPECTOR_BLOB",digest):
                git("sparse-checkout","set","--cone","apps/reader-hub")
                self.assertFalse(inspector.exists())
                with self.assertRaises(ValueError):
                    r.exact_checkout(root,"reader-hub")
                # Same anchored non-cone patterns as the pinned checkout action.
                git("sparse-checkout","set","--no-cone","/apps/reader-hub/",
                    "/docs/ooonana/apps/inspect_apk.py")
                app=r.exact_checkout(root,"reader-hub")
                self.assertFalse((root/"docs/ooonana/apps/unrelated.py").exists())
                self.assertFalse((root/"apps/launcher/unrelated.txt").exists())
                subprocess.run(r.host_command(root,"reader-hub"),check=True,timeout=10,
                               capture_output=True)
                self.assertEqual(r.exact_checkout(root,"reader-hub"),app)
                original=inspector.read_bytes()
                git("update-index","--assume-unchanged",r.READER_INSPECTOR)
                inspector.write_bytes(original+b"# modified\n")
                with self.assertRaises(ValueError):
                    r.exact_checkout(root,"reader-hub")
                inspector.unlink()
                with self.assertRaises(ValueError):
                    r.verify_reader_closure(root,app)
                target=write("alternate.py",original.decode())
                inspector.symlink_to(target)
                with self.assertRaises(ValueError):
                    r.verify_reader_closure(root,app)
                inspector.unlink()
                target.unlink()
                inspector.write_bytes(original)
                git("update-index","--no-assume-unchanged",r.READER_INSPECTOR)
                parent=inspector.parent
                moved=parent.with_name("alternate-apps")
                parent.rename(moved)
                parent.symlink_to(moved,target_is_directory=True)
                with self.assertRaises(ValueError):
                    r.verify_reader_closure(root,app)
                parent.unlink()
                moved.rename(parent)
                ignored=write("apps/reader-hub/ignored.txt","unexpected input")
                with self.assertRaises(ValueError):
                    r.exact_checkout(root,"reader-hub")
                ignored.unlink()
                self.assertEqual(r.exact_checkout(root,"reader-hub"),app)

    def test_fresh_reader_checkout_and_host_closure(self):
        with tempfile.TemporaryDirectory() as tmp:
            seed=Path(tmp).resolve()/"seed"
            root=Path(tmp).resolve()/"fresh"
            seed.mkdir()
            root.mkdir()
            def write(base,relative,data):
                path=base/relative
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(data)
                return path
            r.git(seed,"init","-q")
            r.git(seed,"config","user.name","Synthetic Fixture")
            r.git(seed,"config","user.email","fixture"+chr(64)+"example.invalid")
            content=b"print('synthetic inspector')\n"
            inspector_seed=write(seed,r.READER_INSPECTOR,content)
            runner="apps/reader-hub/tests/run-host.sh"
            runner_bytes=b'set -eu\ncd "$(dirname "$0")"\npython3 ../../../docs/ooonana/apps/inspect_apk.py --self-test\n'
            write(seed,runner,runner_bytes)
            write(seed,"apps/reader-hub/src/Fixture.java",b"synthetic source\n")
            write(seed,"docs/ooonana/apps/synthetic-excluded-sibling.txt",b"excluded sibling\n")
            write(seed,"apps/launcher/synthetic-excluded-app.txt",b"excluded app\n")
            r.git(seed,"add",".")
            r.git(seed,"commit","-qm","Synthetic fresh checkout")
            sha=r.git(seed,"rev-parse","HEAD")
            digest=r.git_blob(inspector_seed)
            # Local object transfer only. Mirror pinned checkout action:
            # initialize/fetch, configure sparse, append patterns, force checkout.
            r.git(root,"init","-q")
            r.git(root,"fetch","--no-tags",str(seed),sha)
            r.git(root,"config","core.sparseCheckout","true")
            sparse=root/r.git(root,"rev-parse","--git-path","info/sparse-checkout")
            sparse.parent.mkdir(parents=True,exist_ok=True)
            with sparse.open("a") as f:
                f.write("\n/apps/reader-hub/\n/docs/ooonana/apps/inspect_apk.py\n")
            r.git(root,"checkout","--force",sha)
            self.assertEqual({p.relative_to(root).as_posix() for p in root.rglob("*")
                              if p.is_file() and ".git" not in p.relative_to(root).parts},
                             {runner,"apps/reader-hub/src/Fixture.java",r.READER_INSPECTOR})
            inspector=root/r.READER_INSPECTOR
            adjacent=inspector.parent/"zipfile.py"
            exclude=root/".git/info/exclude"
            with exclude.open("a") as f:
                f.write("\n/docs/ooonana/apps/zipfile.py\n/docs/ooonana/apps/extra/\n")
            targets=dict(r.TARGETS)
            targets["reader-hub"]=(sha,*targets["reader-hub"][1:])
            with patch.object(r,"TARGETS",targets), patch.object(r,"READER_INSPECTOR_BLOB",digest):
                # Run the synthetic mandatory host command through the actual gate.
                r.checked_reader_host(root)
                r.git(root,"update-index","--assume-unchanged",r.READER_INSPECTOR,runner)
                def change(kind):
                    if kind=="missing":
                        inspector.unlink()
                    elif kind=="modified":
                        inspector.write_bytes(content+b"# changed\n")
                    elif kind=="symlink":
                        inspector.unlink()
                        inspector.symlink_to("absent")
                    elif kind=="hidden-app":
                        (root/runner).write_bytes(runner_bytes+b"# changed\n")
                    elif kind=="ignored-file":
                        adjacent.write_text("raise AssertionError('unexpected adjacent input')\n")
                        self.assertEqual(r.git(root,"status","--porcelain","--untracked-files=all"),"")
                    else:
                        (inspector.parent/"extra").mkdir()
                        self.assertEqual(r.git(root,"status","--porcelain","--untracked-files=all"),"")
                def restore():
                    if inspector.is_symlink() or inspector.exists():
                        inspector.unlink()
                    inspector.write_bytes(content)
                    (root/runner).write_bytes(runner_bytes)
                    if adjacent.exists():
                        adjacent.unlink()
                    if (inspector.parent/"extra").exists():
                        (inspector.parent/"extra").rmdir()
                for kind in ("missing","modified","symlink","hidden-app","ignored-file","ignored-directory"):
                    with self.subTest(kind=kind,phase="pre"):
                        change(kind)
                        try:
                            with patch.object(r.apk,"run") as host:
                                with self.assertRaises(ValueError):
                                    r.checked_reader_host(root)
                                host.assert_not_called()
                        finally:
                            restore()
                    with self.subTest(kind=kind,phase="post"):
                        def mutate_after_host(*args,**kwargs):
                            self.assertEqual(list(args),r.host_command(root,"reader-hub"))
                            change(kind)
                        try:
                            with patch.object(r.apk,"run",side_effect=mutate_after_host) as host:
                                with self.assertRaises(ValueError):
                                    r.checked_reader_host(root)
                                host.assert_called_once()
                        finally:
                            restore()
                r.git(root,"update-index","--no-assume-unchanged",r.READER_INSPECTOR,runner)
                r.checked_reader_host(root)

    def test_reader_host_failure_propagation(self):
        # Exercise the real reviewed main and unchanged shared compile_apk
        # up to its compiler canary, using only mocked SDK/process execution.
        class ReachedCanary(Exception):
            pass
        self.assertEqual(r.git_blob(ROOT/"tools/cloud/standalone-apk.py"),
                         "c99f23bacf0955e7e9ae4abd66dc1533aca695ba")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            sdk=root/"sdk"
            jdk=root/"jdk"
            inventory={"synthetic":True}
            lock=r.apk.digest(inventory)
            for app in ("reader-hub","launcher","performance-endpoint"):
                relative=r.TARGETS[app][1]
                source=root/relative
                (source/"src").mkdir(parents=True)
                (source/"src/Fixture.java").write_text("synthetic\n")
                path=root/r.TARGETS[app][4]
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_text("synthetic host\n")
                raw=r.host_command(root,app)
                scenarios=("bad-lock","host-failure","post-failure","success") if app=="reader-hub" else ("success",)
                for scenario in scenarios:
                    with self.subTest(app=app,scenario=scenario):
                        out=root/("out-"+app+"-"+scenario)
                        a=SimpleNamespace(app=app,review_root=root,sdk=sdk,jdk=jdk,lock=lock,output=out)
                        command=r.compiler_host_command(a,raw)
                        if app!="reader-hub":
                            self.assertIs(command,raw)
                        events=[]
                        def check_checkout(checked_root,checked_app):
                            self.assertEqual((checked_root,checked_app),(root,app))
                            events.append("check")
                            if scenario=="post-failure" and "host" in events:
                                raise ValueError("post-host fixture rejection")
                            return source
                        def run(*args,**kwargs):
                            if app=="reader-hub" and list(args)==command:
                                events.append("wrapper")
                                with patch.object(r.sys,"argv",[str(x) for x in command[1:]]):
                                    r.main()
                                return
                            self.assertEqual(list(args),raw)
                            events.append("host")
                            if scenario=="host-failure":
                                raise subprocess.CalledProcessError(1,raw)
                        def canary(*args,**kwargs):
                            events.append("canary")
                            raise ReachedCanary()
                        argv=["reviewed-apk.py","--app",app,"--review-root",str(root),
                              "--sdk",str(sdk),"--jdk",str(jdk),"--lock",
                              "0"*64 if scenario=="bad-lock" else lock,"--output",str(out)]
                        with patch.dict(r.os.environ,{"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted"}), \
                             patch.object(r.sys,"argv",argv), \
                             patch.object(r,"exact_checkout",side_effect=check_checkout), \
                             patch.object(r,"ordinary_manifest"), \
                             patch.object(r.apk,"inventory",return_value=inventory), \
                             patch.object(r.apk,"manifest",return_value="synthetic"), \
                             patch.object(r.apk,"run",side_effect=run), \
                             patch.object(r.apk,"prepare_java8",side_effect=canary) as prepare, \
                             patch.object(r.apk,"compile_java8") as javac:
                            error={"bad-lock":ValueError,"host-failure":subprocess.CalledProcessError,
                                   "post-failure":ValueError,"success":ReachedCanary}[scenario]
                            with self.assertRaises(error):
                                r.main()
                            self.assertEqual(events.count("host"),0 if scenario=="bad-lock" else 1)
                            self.assertEqual(events.count("wrapper"),int(app=="reader-hub" and scenario!="bad-lock"))
                            if scenario=="success":
                                prepare.assert_called_once()
                                self.assertEqual(events[-1],"canary")
                                if app=="reader-hub":
                                    self.assertEqual(events[-3:],["host","check","canary"])
                            else:
                                prepare.assert_not_called()
                                self.assertNotIn("canary",events)
                            javac.assert_not_called()
                            self.assertFalse((out/"receipt.json").exists())
                            self.assertFalse((out/(app+"-unsigned.apk")).exists())
            # Backend keeps the original mandatory command and separate compile path.
            backend=SimpleNamespace(app="eink-backend-compile-only")
            raw=["bash",root/"backend-fixture.sh"]
            self.assertIs(r.compiler_host_command(backend,raw),raw)

    def test_fresh_backend_checkout_and_compile_gate(self):
        self.assertEqual(r.BACKEND_INTEGRATION,"docs/ooonana/eink/integration.json")
        self.assertEqual(r.BACKEND_INTEGRATION_BLOB,"23123e9095d930a1175651044027b8c636d90683")
        self.assertEqual(r.BACKEND_APP_FILE_COUNT,60)
        self.assertEqual(r.git_blob(ROOT/"tools/cloud/standalone-apk.py"),
                         "c99f23bacf0955e7e9ae4abd66dc1533aca695ba")
        app="eink-backend-compile-only"
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp).resolve()
            seed=base/"seed"
            root=base/"fresh"
            seed.mkdir()
            root.mkdir()
            def write(relative,data):
                path=seed/relative
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(data)
                return path
            r.git(seed,"init","-q")
            r.git(seed,"config","user.name","Synthetic Fixture")
            r.git(seed,"config","user.email","fixture"+chr(64)+"example.invalid")
            relative=r.TARGETS[app][1]
            runner=r.TARGETS[app][4]
            json_bytes=b'{"synthetic": true}\n'
            runner_bytes=b"""set -eu
cd "$(dirname "$0")/.."
test "$(cat ../../docs/ooonana/eink/integration.json)" = '{"synthetic": true}'
"""
            fixture={}
            for name in r.BACKEND_BLOBS:
                path=write(relative+"/"+name,runner_bytes if relative+"/"+name==runner
                           else b"synthetic canonical input\n")
                fixture[name]=r.git_blob(path)
            app_extra=relative+"/synthetic-host-input.txt"
            app_bytes=b"synthetic ordinary input\n"
            write(app_extra,app_bytes)
            integration=write(r.BACKEND_INTEGRATION,json_bytes)
            integration_digest=r.git_blob(integration)
            write("docs/ooonana/eink/synthetic-excluded-sibling.txt",b"excluded\n")
            write("apps/launcher/synthetic-excluded-app.txt",b"excluded\n")
            write("synthetic-excluded-root.txt",b"excluded\n")
            r.git(seed,"add",".")
            r.git(seed,"commit","-qm","Synthetic backend checkout")
            sha=r.git(seed,"rev-parse","HEAD")
            # Action-equivalent initial fetch and non-cone setup before checkout.
            r.git(root,"init","-q")
            r.git(root,"fetch","--no-tags",str(seed),sha)
            r.git(root,"config","core.sparseCheckout","true")
            sparse=root/r.git(root,"rev-parse","--git-path","info/sparse-checkout")
            sparse.parent.mkdir(parents=True,exist_ok=True)
            with sparse.open("a") as f:
                f.write("\n/apps/eink-center/\n/docs/ooonana/eink/integration.json\n")
            r.git(root,"checkout","--force",sha)
            expected={relative+"/"+name for name in fixture}|{app_extra,r.BACKEND_INTEGRATION}
            self.assertEqual({p.relative_to(root).as_posix() for p in root.rglob("*")
                              if p.is_file() and ".git" not in p.relative_to(root).parts},expected)
            targets=dict(r.TARGETS)
            targets[app]=(sha,*targets[app][1:])
            source=root/relative
            integration=root/r.BACKEND_INTEGRATION
            extra=root/app_extra
            sibling=integration.parent/"synthetic-ignored.txt"
            ignored_app=source/"synthetic-ignored.txt"
            ignored_dir=root/"synthetic-ignored-dir"
            with (root/".git/info/exclude").open("a") as f:
                f.write("\nsynthetic-ignored.txt\n/synthetic-ignored-dir/\n")
            sdk=base/"sdk"
            jdk=base/"jdk"
            out=base/"output"
            inventory={"android_jar_sha256":"a"*64}
            lock=r.apk.digest(inventory)
            raw=r.host_command(root,app)
            actual_run=r.apk.run
            with patch.object(r,"TARGETS",targets), \
                 patch.object(r,"BACKEND_INTEGRATION_BLOB",integration_digest), \
                 patch.object(r,"BACKEND_APP_FILE_COUNT",len(fixture)+1), \
                 patch.object(r,"BACKEND_BLOBS",fixture):
                self.assertEqual(r.exact_checkout(root,app),source)
                r.git(root,"sparse-checkout","set","--cone",relative)
                self.assertFalse(integration.exists())
                with self.assertRaises(ValueError):
                    r.exact_checkout(root,app)
                r.git(root,"sparse-checkout","set","--no-cone","/apps/eink-center/",
                      "/docs/ooonana/eink/integration.json")
                self.assertEqual(r.exact_checkout(root,app),source)
                r.git(root,"update-index","--assume-unchanged",r.BACKEND_INTEGRATION,app_extra)
                def mutate(kind):
                    if kind=="missing":
                        integration.unlink()
                    elif kind=="modified":
                        integration.write_bytes(json_bytes+b" ")
                    elif kind=="hidden-app":
                        extra.write_bytes(app_bytes+b"changed")
                    elif kind=="symlink":
                        integration.unlink()
                        integration.symlink_to("synthetic-absent.txt")
                    elif kind=="ancestor-symlink":
                        integration.parent.rename(base/"saved-eink")
                        integration.parent.symlink_to(base/"saved-eink",target_is_directory=True)
                    elif kind=="ignored-sibling":
                        sibling.write_text("synthetic ignored sibling")
                    elif kind=="ignored-app":
                        ignored_app.write_text("synthetic ignored app file")
                    else:
                        ignored_dir.mkdir()
                    if kind.startswith("ignored-"):
                        self.assertEqual(r.git(root,"status","--porcelain","--untracked-files=all"),"")
                def restore():
                    if integration.parent.is_symlink():
                        integration.parent.unlink()
                        (base/"saved-eink").rename(integration.parent)
                    if integration.is_symlink() or integration.exists():
                        integration.unlink()
                    integration.write_bytes(json_bytes)
                    extra.write_bytes(app_bytes)
                    for p in (sibling,ignored_app):
                        if p.exists():
                            p.unlink()
                    if ignored_dir.exists():
                        ignored_dir.rmdir()
                def scenario(phase,kind=None):
                    events=[]
                    argv=["reviewed-apk.py","--app",app,"--review-root",str(root),
                          "--sdk",str(sdk),"--jdk",str(jdk),"--lock",
                          "0"*64 if phase=="bad-lock" else lock,"--output",str(out)]
                    def run(*args,**kwargs):
                        self.assertEqual(list(args),raw)
                        self.assertEqual(kwargs["env"]["JAVA_HOME"],str(jdk))
                        self.assertEqual(kwargs["env"]["APPROVED_ANDROID_JAR_SHA256"],inventory["android_jar_sha256"])
                        events.append("host")
                        if phase=="host-failure":
                            raise subprocess.CalledProcessError(1,raw)
                        actual_run(*args,**kwargs)
                        if phase=="post":
                            mutate(kind)
                    def compile_backend(*args):
                        self.assertEqual(args,(source,sdk,jdk,inventory))
                        events.append("compile")
                        if phase=="postcompile":
                            mutate(kind)
                        return {"synthetic":True}
                    try:
                        if phase=="pre":
                            mutate(kind)
                        with patch.dict(r.os.environ,{"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted",
                                                     "GITHUB_SHA":sha}), \
                             patch.object(r.sys,"argv",argv), \
                             patch.object(r.apk,"inventory",return_value=inventory), \
                             patch.object(r.apk,"run",side_effect=run) as host, \
                             patch.object(r,"compile_pinned_backend",side_effect=compile_backend) as compiler, \
                             patch.object(r.apk,"compile_apk") as packaging, \
                             patch("builtins.print") as printed:
                            if phase=="success":
                                r.main()
                                self.assertEqual(events,["host","compile"])
                                host.assert_called_once()
                                compiler.assert_called_once()
                                receipts=[call.args[0] for call in printed.call_args_list if call.args and
                                          str(call.args[0]).startswith("REVIEWED_BACKEND_COMPILE_ONLY_PASS ")]
                                self.assertEqual(len(receipts),1)
                                for marker in ('"apk_created": false','"hardware_verified": false',
                                               '"production_authorized": false'):
                                    self.assertIn(marker,receipts[0])
                            else:
                                with self.assertRaises(subprocess.CalledProcessError if phase=="host-failure" else ValueError):
                                    r.main()
                                self.assertEqual(events,[] if phase in ("pre","bad-lock") else
                                                 ["host","compile"] if phase=="postcompile" else ["host"])
                                if phase!="postcompile":
                                    compiler.assert_not_called()
                                self.assertFalse(any(call.args and str(call.args[0]).startswith(
                                    "REVIEWED_BACKEND_COMPILE_ONLY_PASS ") for call in printed.call_args_list))
                            packaging.assert_not_called()
                            self.assertFalse(out.exists())
                    finally:
                        restore()
                for kind in ("missing","modified","hidden-app","symlink","ancestor-symlink",
                             "ignored-sibling","ignored-app","ignored-directory"):
                    for phase in ("pre","post"):
                        with self.subTest(kind=kind,phase=phase):
                            scenario(phase,kind)
                scenario("bad-lock")
                scenario("host-failure")
                scenario("postcompile","modified")
                scenario("success")
                r.git(root,"update-index","--no-assume-unchanged",r.BACKEND_INTEGRATION,app_extra)
                self.assertEqual(r.exact_checkout(root,app),source)

    def test_canonical_backend_closure(self):
        expected={
            "BrokerWire.java":"510269db69a26bb45dfe2d41f5aa4e4b3da9dd1b",
            "AndroidParcelWire.java":"d981ab7b519193e05e278e897fb8c66513ff89e1",
            "BrokerWireTest.java":"e37548dc22ff06cae355ace37d679ef577bb4337",
            "platform-contract/run-host.sh":"99307df187b04d2408584d50a75b7f5c5f88e6f5",
            "service-candidate/check-api27.sh":"bdde2298f9c1032db38fdd42964d4a1e917f7fee",
            "tests/run-host.sh":"85c15fd7c57e7c4fa1631608c69d916b9f38331d",
        }
        actual={p if p.endswith(".sh") else Path(p).name:h for p,h in r.BACKEND_BLOBS.items()}
        self.assertEqual(actual,expected)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            fixture={}
            for p in r.BACKEND_BLOBS:
                path=root/p
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(p.encode())
                fixture[p]=r.git_blob(path)
            self.assertEqual(r.git_blob(root/"tests/run-host.sh"),fixture["tests/run-host.sh"])
            with patch.object(r,"BACKEND_BLOBS",fixture):
                self.assertEqual(r.verify_backend_closure(root),fixture)
                extra=root/"platform-contract/src/Extra.java"
                extra.write_text("synthetic")
                with self.assertRaises(ValueError): r.verify_backend_closure(root)
                extra.unlink()
                path=root/"tests/run-host.sh"
                data=path.read_bytes()
                path.write_bytes(data+b"x")
                with self.assertRaises(ValueError): r.verify_backend_closure(root)
                path.unlink()
                with self.assertRaises(ValueError): r.verify_backend_closure(root)

    def test_workflow_contract(self):
        source=(ROOT/".github/workflows/reviewed-apk.yml").read_text()
        for app,(sha,relative,package,activity,host) in r.TARGETS.items():
            self.assertEqual(source.count("ref: "+sha),1)
            self.assertEqual(source.count("if: inputs.app == '"+app+"'"),1)
        self.assertIn("vars.REVIEWED_APK_TRIAL_AUTHORIZED == 'true'",source)
        self.assertIn("github.actor_id == '155229451'",source)
        self.assertIn("github.triggering_actor == github.repository_owner",source)
        self.assertIn("github.ref == 'refs/heads/main'",source)
        self.assertLess(source.index("EXPECTED_SHA:"),source.index("uses: actions/checkout"))
        self.assertIn('[[ "$SDK_LOCK" =~ ^[0-9a-f]{64}$ ]]',source)
        self.assertNotIn("upload-artifact",source)
        self.assertNotIn("pull_request",source)
        self.assertEqual(r.TARGETS["launcher"][4],"apps/launcher/tests/test_launcher.py")
        self.assertEqual(r.TARGETS["performance-endpoint"][4],"tools/performance/test_diagnostics.py")

    def test_host_adapters(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            for app,(_,_,_,_,host) in r.TARGETS.items():
                with self.assertRaises(ValueError):
                    r.host_command(root,app)
                p=root/host
                p.parent.mkdir(parents=True,exist_ok=True)
                p.write_text("synthetic fixture")
                cmd=r.host_command(root,app)
                self.assertEqual(cmd[1],p)
                self.assertEqual(cmd[0],"bash" if p.suffix==".sh" else r.sys.executable)

    def test_manifests(self):
        n=r.apk.NS
        for app,filters in r.FILTERS.items():
            with tempfile.TemporaryDirectory() as tmp:
                p=Path(tmp)/"AndroidManifest.xml"
                package,activity=r.TARGETS[app][2:4]
                m=ET.Element("manifest",{"package":package})
                ET.SubElement(m,"uses-sdk",{n+"minSdkVersion":"27",n+"targetSdkVersion":"27"})
                a=ET.SubElement(m,"application",{n+"allowBackup":"false"})
                act=ET.SubElement(a,"activity",{n+"name":activity,n+"exported":"true"})
                for action,cats in filters:
                    f=ET.SubElement(act,"intent-filter")
                    ET.SubElement(f,"action",{n+"name":action})
                    for cat in cats:
                        ET.SubElement(f,"category",{n+"name":cat})
                def validate():
                    ET.ElementTree(m).write(p)
                    r.ordinary_manifest(p,app)
                validate()
                perm=ET.SubElement(m,"uses-permission",{n+"name":"android.permission.INTERNET"})
                with self.assertRaises(ValueError): validate()
                m.remove(perm)
                act.set(n+"exported","false")
                with self.assertRaises(ValueError): validate()
                act.set(n+"exported","true")
                extra=ET.SubElement(a,"service",{n+"name":".Unexpected",n+"exported":"false"})
                with self.assertRaises(ValueError): validate()
                a.remove(extra)
                f=act.find("intent-filter")
                ET.SubElement(f,"data",{n+"scheme":"file"})
                with self.assertRaises(ValueError): validate()

if __name__=="__main__": unittest.main()
