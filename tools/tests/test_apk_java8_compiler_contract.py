#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline synthetic compiler boundary fixtures; no real SDK or compilation."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("apk",ROOT/"tools/cloud/standalone-apk.py")
apk=importlib.util.module_from_spec(spec)
spec.loader.exec_module(apk)

class CompilerContract(unittest.TestCase):
    def test_locked_stub_intake(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdk=Path(tmp)
            bt=sdk/"build-tools"/apk.BUILD_TOOLS
            bt.mkdir(parents=True)
            jar=sdk/"platforms"/apk.PLATFORM/"android.jar"
            jar.parent.mkdir(parents=True); jar.write_bytes(b"synthetic platform")
            stub=bt/"core-lambda-stubs.jar"
            def inventory():
                return {"build_tools_tree_sha256":apk.tree_hash(bt),"android_jar_sha256":apk.sha(jar)}
            (bt/"source.properties").write_text("synthetic")
            with self.assertRaises(ValueError): apk.lambda_input(sdk,inventory())
            with zipfile.ZipFile(stub,"w") as z: z.writestr("Wrong.class",b"synthetic")
            with self.assertRaises(ValueError): apk.lambda_input(sdk,inventory())
            with zipfile.ZipFile(stub,"w") as z: z.writestr(apk.LAMBDA_CLASS,b"bad")
            with self.assertRaises(ValueError): apk.lambda_input(sdk,inventory())
            with zipfile.ZipFile(stub,"w") as z:
                z.writestr(apk.LAMBDA_CLASS,b"\xca\xfe\xba\xbe"+"synthetic".encode())
                z.writestr("java/lang/invoke/MethodType.class",b"synthetic")
            actual=inventory()
            _,data,names,identity=apk.lambda_input(sdk,actual)
            self.assertEqual(identity,apk.sha(stub))
            self.assertEqual(len(names),2)
            self.assertTrue(data.startswith(b"\xca\xfe\xba\xbe"))
            with zipfile.ZipFile(stub,"a") as z: z.writestr("changed",b"changed")
            with self.assertRaises(ValueError): apk.lambda_input(sdk,actual)
    def test_bootclasspath_and_environment(self):
        command=apk.javac_command(Path("/locked/jdk"),"/scratch/overlay.jar"+os.pathsep+"/locked/android.jar",
                                  Path("/empty"),Path("/out"),[Path("/src/One.java")])
        self.assertEqual(command[command.index("-source")+1],"8")
        self.assertEqual(command[command.index("-target")+1],"8")
        self.assertEqual(command[command.index("-bootclasspath")+1],"/scratch/overlay.jar"+os.pathsep+"/locked/android.jar")
        self.assertEqual(command[command.index("-classpath")+1],Path("/empty"))
        self.assertEqual(command[command.index("-sourcepath")+1],Path("/empty"))
        self.assertIn("-proc:none",command)
        with patch.dict(os.environ,{"CLASSPATH":"bad","JDK_JAVAC_OPTIONS":"bad","JAVA_TOOL_OPTIONS":"bad","_JAVA_OPTIONS":"bad","JDK_JAVA_OPTIONS":"bad"}):
            self.assertFalse(set(apk.compiler_env()) & {"CLASSPATH","JDK_JAVAC_OPTIONS","JAVA_TOOL_OPTIONS","_JAVA_OPTIONS","JDK_JAVA_OPTIONS"})
    def test_overlay_and_canary_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); jdk=root/"jdk"
            actual={}
            for key,rel in (("java_sha256","bin/java"),("javac_sha256","bin/javac"),
                            ("jdk_modules_sha256","lib/modules")):
                p=jdk/rel; p.parent.mkdir(parents=True,exist_ok=True)
                p.write_bytes(b"synthetic"); actual[key]=apk.sha(p)
            jar=root/"android.jar"; jar.write_bytes(b"synthetic")
            payload=b"synthetic bootstrap class"
            classes={apk.LAMBDA_CLASS,"java/lang/invoke/MethodType.class"}
            def positive(*args,**kwargs):
                out=args[args.index("-d")+1]
                (out/"LambdaProbe.class").write_bytes(b"synthetic")
            with (patch.object(apk,"lambda_input",return_value=(jar,payload,classes,"synthetic")),
                  patch.object(apk,"check_lambda_signatures"), patch.object(apk,"run",side_effect=positive),
                  patch.object(apk,"lower_lambda_canary",return_value={"class_count":3}),
                  patch.object(apk.subprocess,"run") as negative):
                negative.return_value.returncode=1
                negative.return_value.stdout="error: package does not exist"
                boot,empty,_,receipt=apk.prepare_java8(root,jdk,actual,root/"scratch")
                overlay=Path(boot.split(os.pathsep)[0])
                with zipfile.ZipFile(overlay) as z:
                    self.assertEqual(z.namelist(),[apk.LAMBDA_CLASS])
                    self.assertEqual(z.read(apk.LAMBDA_CLASS),payload)
                self.assertEqual(boot.split(os.pathsep)[1],str(jar))
                self.assertTrue(empty.is_dir())
                self.assertTrue(receipt["desktop_api_rejected"])
                self.assertEqual(negative.call_count,2)
                negative.return_value.returncode=0
                with self.assertRaises(ValueError):
                    apk.prepare_java8(root,jdk,actual,root/"unsafe")
    def test_stub_definitions_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)
            (out/"App.class").write_bytes(b"synthetic")
            self.assertEqual(apk.check_compiler_classes(out,{apk.LAMBDA_CLASS}),["App.class"])
            stub=out/apk.LAMBDA_CLASS
            stub.parent.mkdir(parents=True); stub.write_bytes(b"synthetic")
            with self.assertRaises(ValueError): apk.check_compiler_classes(out,{apk.LAMBDA_CLASS})
    def test_required_signatures(self):
        good=("public final class java.lang.invoke.LambdaMetafactory {\n"
              "public static java.lang.invoke.CallSite metafactory(java.lang.Object);\n descriptor: "+apk.METAFACTORY+"\n"
              "public static java.lang.invoke.CallSite altMetafactory(java.lang.Object);\n descriptor: "+apk.ALT_METAFACTORY+"\n}")
        with patch.object(apk.subprocess,"check_output",return_value=good):
            apk.check_lambda_signatures(Path("/jdk"),Path("/explicit.class"))
        with patch.object(apk.subprocess,"check_output",return_value=good.replace(apk.METAFACTORY,"()V")):
            with self.assertRaises(ValueError): apk.check_lambda_signatures(Path("/jdk"),Path("/explicit.class"))
    def test_dex_stub_exclusion(self):
        def fixture(desc):
            data=bytearray(152)
            data[:8]=b"dex\n035\x00"
            def put(i,v): data[i:i+4]=v.to_bytes(4,"little")
            put(36,112); put(40,0x12345678)
            for i,v in ((56,1),(60,112),(64,1),(68,116),(96,1),(100,120),(112,152)):
                put(i,v)
            data.extend(bytes([len(desc)])+desc+b"\0")
            put(32,len(data))
            return data
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"classes.dex"
            path.write_bytes(fixture(b"Lexample/App;"))
            self.assertEqual(apk.verify_dex_no_stubs(path,{apk.LAMBDA_CLASS}),1)
            path.write_bytes(fixture(apk.LAMBDA_DESCRIPTOR.encode()))
            with self.assertRaises(ValueError): apk.verify_dex_no_stubs(path,{apk.LAMBDA_CLASS})
            path.write_bytes(b"broken")
            with self.assertRaises(ValueError): apk.verify_dex_no_stubs(path,{apk.LAMBDA_CLASS})
    def test_d8_canary_program_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); canary=root/"canary"; canary.mkdir()
            (canary/"LambdaProbe.class").write_bytes(b"synthetic")
            sdk=root/"sdk"; jdk=root/"jdk"
            def fake_d8(*args,**kw):
                self.assertEqual(args[1:5],("--min-api","27","--lib",sdk/"platforms"/apk.PLATFORM/"android.jar"))
                self.assertEqual(args[-1],root/"lambda-canary.jar")
                with zipfile.ZipFile(args[-1]) as z:
                    self.assertEqual(z.namelist(),["LambdaProbe.class"])
                (args[-2]/"classes.dex").write_bytes(b"synthetic")
            with (patch.object(apk,"run",side_effect=fake_d8),
                  patch.object(apk,"verify_dex_no_stubs",return_value=3)):
                result=apk.lower_lambda_canary(sdk,jdk,root,canary,{apk.LAMBDA_CLASS})
                self.assertEqual(result["class_count"],3)
                self.assertTrue(result["stub_definitions_excluded"])

    def test_packaging_and_backend_boundaries(self):
        source=(ROOT/"tools/cloud/standalone-apk.py").read_text()
        self.assertIn('run(bt/"d8","--min-api","27","--lib",jar,"--output",w/"dex",w/"classes.jar"',source)
        self.assertIn("verify_dex_no_stubs(dex[0],stub_classes)",source)
        self.assertIn("digest(actual)==lock",source)
        self.assertIn("validate_badging",source)
        self.assertIn('run(bt/"apksigner","sign"',source)
        reviewed=(ROOT/"tools/cloud/reviewed-apk.py").read_text()
        self.assertIn("compile_pinned_backend(source,a.sdk,a.jdk,actual)",reviewed)
        self.assertIn("verify_backend_closure(source)==closure and not a.output.exists()",reviewed)
        self.assertIn("actual==BACKEND_JAVA_BLOBS",reviewed)
        self.assertIn("backend_source_groups(source)==groups",reviewed)

if __name__=="__main__": unittest.main()
