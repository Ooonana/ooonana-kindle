<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
     SPDX-License-Identifier: Apache-2.0 -->
# API 27 source compatibility and minimal framework access review

Source review, not SDK compilation or authorization. Frozen main unchanged; HQ #6 holds SDK inventory/manual APK dispatch until publication decision. Separate compile-only script remains unexecuted. All four barriers and unavailable provider/port preserved.

Exact pinned source: aosp-mirror/platform_frameworks_base at 7e7ea0991020d15cdb69c5da933c282c92f884ef. KeyguardManager.java blob 54f74b15c50127e3297b0622b8648279fbda17d4, ContextImpl.java 5f3432264ca0b392f8c98549f14efc81c84adc5a, SystemServiceRegistry.java ab70f0e71216196ef74ff59991d545564ad07dec, UserHandle.java e8ebf6312cdd0c434f7dd8b866323c7b9f911a07, ServiceConnection.java 6ff4900212ffc9d74f0e97e0ca00c04347bb210f. Public source methods confirmed: getUserHandleForUid(int), onBindingDied(ComponentName), createConfirmDeviceCredentialIntent(CharSequence,CharSequence), isDeviceSecure(), isDeviceLocked(). The API27 android.jar compile remains mandatory; source public visibility alone is not proof of SDK export.

Oreo Binder.java blob 3aeafab2fb30a60fab28326ed6769f0abff9ae11 execTransact obtains Parcel wrappers for both dataObj and replyObj before calling onTransact, even with FLAG_ONEWAY. Parcel.java blob 7da3e1fded30b5509ce4cf26470c42405836d935 obtain(long) returns a wrapper; Java non-null reply is not a rejection criterion for remote one-way calls. Fixed Team5 callback; matching Team3 broker needs same correction. Never write a reply or trust transact(true) as acknowledgment. Correlate explicit snapshot/marker receipts; reject wrong UID/flag/size/nonce/sequence; authenticated malformed traffic closes session. A one-way failure may not reach sender.

Exact policy source: aosp-mirror-neo/platform_system_sepolicy 35d0550022a1a3ea3e077b3292065688c90bf98c private/service_contexts blob a82243ffb8423229b51adfea67bf75cd9ba777b5.

| Service name | SELinux service type | Source necessity |
|---|---|---|
| activity | activity_service | Keyguard constructor uses ActivityManager.getService; UI launch, bind/unbind and application lifecycle |
| package | package_service | PackageManager via ActivityThread; signer, exact UID, permission, component and credential-intent resolution |
| window | window_service | Keyguard constructor calls WindowManagerGlobal.getWindowManagerService; Activity window |
| trust | trust_service | KeyguardManager constructor ServiceManager.getServiceOrThrow(TRUST_SERVICE); isDeviceSecure/isDeviceLocked |
| power | power_service | SystemServiceRegistry PowerManager lookup; actual screen interactivity |
| content | content_service | Candidate framework/content-provider dependency; determine actual direct lookup vs ActivityManager mediated provider acquisition |
| settings | settings_service | Exact source label exists; Settings.Global boot_count uses SettingsProvider, not proof this direct service lookup is needed |

Five direct source-derived lookup candidates are activity/package/window/trust/power. Not a complete app startup permission list. UI/input/graphics, content provider, framework package load and binder/fd interactions must be inspected with Team1; identify exact selected runtime contexts and compile/run least-privilege negatives. No grant of these types in this branch, no app_api_service attribute or privileged/shared UID, no blanket 95 missing service-manager groups. Credential confirmation keeps secure device requirement. KeyguardManager.isDeviceSecure returns false on RemoteException; isDeviceLocked returns false on RemoteException, so false alone is NOT proof of an unlocked device. Require actual trusted credential result, current challenge and independent platform awake/unlocked state for positive automatic operations. Review real runtime behavior, especially owner UI and recovery. Actual broker signature permission owner, dedicated domain and independent one-use owner lease source still require approval.

Provisional broker v2: callback sequence orders transitions, equal elapsed millisecond allowed (do not fabricate clock values); requested snapshot must be observed at/after request issue, within freshness/deadline. An already-applied profile may retain only within owner session and approved ordered feed, active-only 30s safety bound, no write from retention. No positive boot evidence from callback. No permanent ADB, no idle polling. All runtime selection gates remain false.
