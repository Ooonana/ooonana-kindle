# Phase 4 source evidence index

Pinned main: 7a0c7a33f70d6a3e961f60b259d7650e9b29c164; tree 6039e9bf80f1f574a47e99d8e19cd12afab3d72f. 28 anchors across 12 actual GitHub files. Git blob IDs are not file SHA-256. First matching line shown. Anchor checks are not semantic proof and intentionally expect the baseline. Actual JS logic executed against retrieved source and five negative mutations; CLI wrapper not run by Actions.

| Source path | Line | Anchor | Git blob |
|---|---:|---|---|
| `device/amazon/pw3/pw3.mk` | 246 | `PRODUCT_LOCALES := zh_CN en_US` | `1a0d1802a508c7bed6a578061a20980dc265a4d9` |
| `device/amazon/pw3/pw3.mk` | 233 | `PRODUCT_BRAND := Readom` | `1a0d1802a508c7bed6a578061a20980dc265a4d9` |
| `device/amazon/pw3/pw3.mk` | 227 | `PRODUCT_DEVICE := pw3` | `1a0d1802a508c7bed6a578061a20980dc265a4d9` |
| `device/amazon/pw3/pw3.mk` | 291 | `PRODUCT_DEX_PREOPT_DEFAULT_COMPILER_FILTER := speed` | `1a0d1802a508c7bed6a578061a20980dc265a4d9` |
| `device/amazon/pw3/pw3.mk` | 307 | `PRODUCT_DEFAULT_DEV_CERTIFICATE := $(PW3_RELEASE_KEY_DIR)/releasekey` | `1a0d1802a508c7bed6a578061a20980dc265a4d9` |
| `device/amazon/pw3/pw3.mk` | 311 | `DEVICE_PACKAGE_OVERLAYS += $(LOCAL_PATH)/overlay` | `1a0d1802a508c7bed6a578061a20980dc265a4d9` |
| `device/amazon/pw3/apps/BrowserName/AndroidManifest.xml` | 10 | `android:targetPackage="info.plateaukao.einkbro"` | `751ee1960ed1214ab05c98e3b6909a4b7869e29d` |
| `device/amazon/pw3/apps/BrowserName/AndroidManifest.xml` | 11 | `android:isStatic="true"` | `751ee1960ed1214ab05c98e3b6909a4b7869e29d` |
| `device/amazon/pw3/apps/EinkBro/Android.mk` | 10 | `LOCAL_CERTIFICATE := PRESIGNED` | `8e75e82b7c3d54321532122f63fda9eef0809f94` |
| `device/amazon/pw3/apps/PinyinIME/Android.mk` | 16 | `LOCAL_CERTIFICATE := shared` | `3ad31a3524d6eb2ce2ec0a6f0193f8f184fb5e6a` |
| `device/amazon/pw3/apps/PinyinIME/res/xml/method.xml` | 36 | `android:imeSubtypeLocale="zh_CN"` | `036c6a6986b2adc3f5bd78cd5bf6fd3326f2b303` |
| `device/amazon/pw3/apps/PinyinIME/src/com/android/inputmethod/pinyin/InputModeSwitcher.java` | 223 | `private int mPreviousInputMode = MODE_SKB_CHINESE;` | `71671826e53370092139abc6a7b49c4eef834dc7` |
| `device/amazon/pw3/sepolicy-private/keys.conf` | 15 | `USER : $DEFAULT_SYSTEM_DEV_CERTIFICATE/releasekey.x509.pem` | `e172e24c2461e26fb03533b8178c5097edb45580` |
| `boot/build_entry.py` | 144 | `not a complete public export` | `7d61112dac1f700352051325592ba2f7e9994554` |
| `boot/build_entry.py` | 165 | `the system image carries kernel modules other than --kernel` | `7d61112dac1f700352051325592ba2f7e9994554` |
| `boot/build_entry.py` | 215 | `('system_sha256', system['sha256'])` | `7d61112dac1f700352051325592ba2f7e9994554` |
| `boot/build_module.py` | 50 | `target_public_initramfs_sha256` | `1ce35b7c9a864f41a077f324da5522cbc9961bcd` |
| `boot/build_module.py` | 94 | `the footprint is of another kernel than --kernel` | `1ce35b7c9a864f41a077f324da5522cbc9961bcd` |
| `boot/build_launcher.py` | 243 | `the payload is not this entry` | `85c36e3537ceacdcd31c3a87da03ad40cf0201d0` |
| `boot/build_launcher.py` | 356 | `the module was built for another kernel, initramfs or command line` | `85c36e3537ceacdcd31c3a87da03ad40cf0201d0` |
| `boot/build_launcher.py` | 388 | `BUILD_PREINIT_CONF` | `85c36e3537ceacdcd31c3a87da03ad40cf0201d0` |
| `boot/build_launcher.py` | 183 | `ro.build.version.incremental` | `85c36e3537ceacdcd31c3a87da03ad40cf0201d0` |
| `boot/build_launcher.py` | 491 | `@HELPER_HASH@` | `85c36e3537ceacdcd31c3a87da03ad40cf0201d0` |
| `installer/build_payload.py` | 134 | `'schema': 4` | `e7796b9f3b2eb389bc67549bd9bff224395479e8` |
| `installer/build_payload.py` | 40 | `EMPTY_INODES = 11` | `e7796b9f3b2eb389bc67549bd9bff224395479e8` |
| `installer/build_payload.py` | 41 | `WINDOW = 8 << 20` | `e7796b9f3b2eb389bc67549bd9bff224395479e8` |
| `tools/export-aosp-images.py` | 169 | `'build_completed': True` | `6e988d7e968d4fd94d8058008ca9361624ffb5a5` |
| `tools/export-aosp-images.py` | 167 | `boot_image.update(` | `6e988d7e968d4fd94d8058008ca9361624ffb5a5` |

Negative fixtures: missing locale input rejected; changed signing declaration rejected; removed integrity diagnostic rejected; changed data template rejected; missing static overlay rejected.
