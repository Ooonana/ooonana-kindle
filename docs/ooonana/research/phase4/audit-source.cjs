// SPDX-License-Identifier: Apache-2.0
// Baseline evidence anchor check, not an APK/image integrity verifier.
// Usage: node docs/ooonana/research/phase4/audit-source.cjs [repository-root]
const fs=require("node:fs"), path=require("node:path");
const anchors=[
  [
    "device/amazon/pw3/pw3.mk",
    "PRODUCT_LOCALES := zh_CN en_US"
  ],
  [
    "device/amazon/pw3/pw3.mk",
    "PRODUCT_BRAND := Readom"
  ],
  [
    "device/amazon/pw3/pw3.mk",
    "PRODUCT_DEVICE := pw3"
  ],
  [
    "device/amazon/pw3/pw3.mk",
    "PRODUCT_DEX_PREOPT_DEFAULT_COMPILER_FILTER := speed"
  ],
  [
    "device/amazon/pw3/pw3.mk",
    "PRODUCT_DEFAULT_DEV_CERTIFICATE := $(PW3_RELEASE_KEY_DIR)/releasekey"
  ],
  [
    "device/amazon/pw3/pw3.mk",
    "DEVICE_PACKAGE_OVERLAYS += $(LOCAL_PATH)/overlay"
  ],
  [
    "device/amazon/pw3/apps/BrowserName/AndroidManifest.xml",
    "android:targetPackage=\"info.plateaukao.einkbro\""
  ],
  [
    "device/amazon/pw3/apps/BrowserName/AndroidManifest.xml",
    "android:isStatic=\"true\""
  ],
  [
    "device/amazon/pw3/apps/EinkBro/Android.mk",
    "LOCAL_CERTIFICATE := PRESIGNED"
  ],
  [
    "device/amazon/pw3/apps/PinyinIME/Android.mk",
    "LOCAL_CERTIFICATE := shared"
  ],
  [
    "device/amazon/pw3/apps/PinyinIME/res/xml/method.xml",
    "android:imeSubtypeLocale=\"zh_CN\""
  ],
  [
    "device/amazon/pw3/apps/PinyinIME/src/com/android/inputmethod/pinyin/InputModeSwitcher.java",
    "private int mPreviousInputMode = MODE_SKB_CHINESE;"
  ],
  [
    "device/amazon/pw3/sepolicy-private/keys.conf",
    "USER : $DEFAULT_SYSTEM_DEV_CERTIFICATE/releasekey.x509.pem"
  ],
  [
    "boot/build_entry.py",
    "not a complete public export"
  ],
  [
    "boot/build_entry.py",
    "the system image carries kernel modules other than --kernel"
  ],
  [
    "boot/build_entry.py",
    "('system_sha256', system['sha256'])"
  ],
  [
    "boot/build_module.py",
    "target_public_initramfs_sha256"
  ],
  [
    "boot/build_module.py",
    "the footprint is of another kernel than --kernel"
  ],
  [
    "boot/build_launcher.py",
    "the payload is not this entry"
  ],
  [
    "boot/build_launcher.py",
    "the module was built for another kernel, initramfs or command line"
  ],
  [
    "boot/build_launcher.py",
    "BUILD_PREINIT_CONF"
  ],
  [
    "boot/build_launcher.py",
    "ro.build.version.incremental"
  ],
  [
    "boot/build_launcher.py",
    "@HELPER_HASH@"
  ],
  [
    "installer/build_payload.py",
    "'schema': 4"
  ],
  [
    "installer/build_payload.py",
    "EMPTY_INODES = 11"
  ],
  [
    "installer/build_payload.py",
    "WINDOW = 8 << 20"
  ],
  [
    "tools/export-aosp-images.py",
    "'build_completed': True"
  ],
  [
    "tools/export-aosp-images.py",
    "boot_image.update("
  ]
];
function audit(anchors,source){return anchors.map(([path,needle])=>{const f=source[path];if(!f||!f.content)throw Error("missing source: "+path);const line=f.content.split("\n").findIndex(x=>x.includes(needle))+1;if(!line)throw Error("missing anchor: "+path+": "+needle);return {path,line,needle}})}
function selfCheck(anchors,source){const cases=[["missing locale input",s=>delete s["device/amazon/pw3/pw3.mk"]],["changed signing declaration",s=>s["device/amazon/pw3/apps/EinkBro/Android.mk"].content=s["device/amazon/pw3/apps/EinkBro/Android.mk"].content.replace("LOCAL_CERTIFICATE := PRESIGNED","LOCAL_CERTIFICATE := testkey")],["removed integrity diagnostic",s=>s["boot/build_launcher.py"].content=s["boot/build_launcher.py"].content.replace("the module was built for another kernel, initramfs or command line","wrong")],["changed data template",s=>s["installer/build_payload.py"].content=s["installer/build_payload.py"].content.replace("EMPTY_INODES = 11","EMPTY_INODES = 12")],["missing static overlay",s=>s["device/amazon/pw3/apps/BrowserName/AndroidManifest.xml"].content=s["device/amazon/pw3/apps/BrowserName/AndroidManifest.xml"].content.replace('android:isStatic="true"','android:isStatic="false"')]];return cases.map(([name,mutate])=>{const copy=JSON.parse(JSON.stringify(source));mutate(copy);try{audit(anchors,copy)}catch(e){return {name,rejected:true,reason:e.message}}throw Error("negative accepted: "+name)})}
const root=path.resolve(process.argv[2]||".");
const source=Object.fromEntries([...new Set(anchors.map(x=>x[0]))].map(p=>[p,{content:fs.readFileSync(path.join(root,p),"utf8")}]));
console.log(JSON.stringify({anchors:audit(anchors,source),negative_tests:selfCheck(anchors,source)},null,2));
