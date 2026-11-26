# Team 3 build interface (proposed, not yet cloud-validated)

Team 3 owns functionality/branding; Team 2 owns host CI and build receipts. Do not change shared build paths without coordination. No functional Android change is part of Team 2.

- Target: PW3 Android 8.1.0_r81, ARM32, kernel android-core, same upstream device and patch layout. Put changes in the existing device/amazon/pw3 and patches/projects.txt structure, not directly in a synced AOSP checkout. Keep prebuilt URLs, byte sizes and SHA256 in device/amazon/pw3/apps/prebuilts.json; license/source inventory in apps/sources.json and NOTICE.
- Kernel outputs: /mnt/build-share/android-core-kernel/{zImage,uImage,modules.tar.gz,kernel.config,kernel.release,build-result.json}. Kernel receipt identifies patch set; AOSP prepare-kernel-hardware refuses stale modules.
- AOSP: /home/builder/android-src/out/target/product/pw3/{system.img,ramdisk.img,module-info.json}; use tools/run-aosp-build-job.sh and tools/export-aosp-images.py, not a naked make. The former writes /mnt/build-share/logs/aosp-system-job.json. Set PW3_AOSP_INSTALLCLEAN=1 for changed product packages.
- Development output: /mnt/build-share/cloud-RUN-ATTEMPT/package/ contains Readom.sh (upstream name until Team 3 changes it), packed images, manifest and SHA256SUMS; private Actions artifact only, userdebug. No secrets or device data.
- Preserve upstream installer data format (1), image-path contract and module/boot-image hash checks unless an explicit migration is approved. App changes should use the full AOSP build path; host tests alone are not a packaging or boot success. Coordinate with Team 1 for security/compatibility, and HQ for any signed release.
