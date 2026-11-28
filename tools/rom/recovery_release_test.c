// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
#include "../../device/amazon/pw3/preinit/RecoveryRelease.h"
#include "../../device/amazon/pw3/preinit/ManagedDiagnostics.h"
#include "../../device/amazon/pw3/preinit/BootLifecycle.h"
#include <assert.h>
#include <stdio.h>
int main(void){
    char a[65],b[65],u[33],line[1024],bad[1024];
    memset(a,'a',64);a[64]=0;memset(b,'b',64);b[64]=0;memset(u,'c',32);u[32]=0;
    int n=snprintf(line,sizeof(line),"PW3-RECOVERY-TRIAL-1 %s %s 5 %s %s 536870912 1879048192 %s %s %s %s %s \n",a,b,b,a,u,a,a,b,b);
    assert(n>0&&(size_t)n<sizeof(line));
    struct pw3_recovery_release r;
    assert(pw3_recovery_parse(line,(size_t)n,&r));
    assert(r.sequence==5);
    assert(pw3_recovery_bind(&r,"android/system.img","android/data.img",536870912,1879048192,r.system,r.uuid));
    assert(!pw3_recovery_bind(&r,"other/system.img","android/data.img",536870912,1879048192,r.system,r.uuid));
    assert(!pw3_recovery_bind(&r,"android/system.img","android/data.img",536870912,1879048193,r.system,r.uuid));
    unsigned char wrong[32]={0};assert(!pw3_recovery_bind(&r,"android/system.img","android/data.img",536870912,1879048192,wrong,r.uuid));
    assert(!pw3_recovery_parse(line,(size_t)n-1,&r));
    memcpy(bad,line,(size_t)n);bad[n-1]='x';assert(!pw3_recovery_parse(bad,(size_t)n,&r));
    memcpy(bad,line,(size_t)n);bad[0]='X';assert(!pw3_recovery_parse(bad,(size_t)n,&r));
    memcpy(bad,line,(size_t)n);bad[21]='A';assert(!pw3_recovery_parse(bad,(size_t)n,&r));
    memcpy(bad,line,(size_t)n);bad[21]='\0';assert(!pw3_recovery_parse(bad,(size_t)n,&r));
    memcpy(bad,line,(size_t)n+1);char *seq=strstr(bad," 5 ");assert(seq);seq[1]='0';assert(!pw3_recovery_parse(bad,(size_t)n,&r));
    const char boot[]="12345678-1234-1234-1234-123456789abc";
    const char stale[]="22345678-1234-1234-1234-123456789abc";
    const char zero[]="00000000-0000-0000-0000-000000000000";
    n=snprintf(line,sizeof(line),"managed_recovery_evidence=1 %s %s 5 %s %s %s\n",a,b,b,a,boot);
    assert(n>0&&(size_t)n<sizeof(line));
    assert(pw3_recovery_evidence_valid(line,(size_t)n,boot,36));
    assert(!pw3_recovery_evidence_valid(line,(size_t)n,stale,36));
    assert(!pw3_recovery_evidence_valid(line,(size_t)n,zero,36));
    assert(!pw3_recovery_evidence_valid(line,(size_t)n-1,boot,36));
    assert(strcmp(pw3_managed_hash_failure(true,true),pw3_managed_hash_failure(true,false)));
    assert(strstr(pw3_managed_hash_failure(true,false),"could not be read through"));
    assert(strstr(pw3_managed_hash_failure(false,true),"checkpoint SHA256 mismatch"));
    assert(strstr(pw3_managed_format_failure(false),"could not be read"));
    assert(strstr(pw3_managed_format_failure(true),"format rejected"));
    struct pw3_boot_requirements boot_plan={0};
    assert(pw3_boot_plan(boot_plan)==PW3_BOOT_DENY);
    boot_plan.authority=boot_plan.legacy_excluded=boot_plan.generation_bound=boot_plan.entry_bound=
        boot_plan.geometry_bound=boot_plan.fresh_boot_authorized=boot_plan.system_verified=
        boot_plan.data_format_uuid_verified=true;
    boot_plan.restore_pending=boot_plan.one_use_release=true;
    assert(pw3_boot_plan(boot_plan)==PW3_BOOT_DENY);
    boot_plan.checkpoint_verified=true;
    assert(pw3_boot_plan(boot_plan)==PW3_BOOT_RESTORE_TRIAL);
    boot_plan.accepted_generation=true;
    assert(pw3_boot_plan(boot_plan)==PW3_BOOT_DENY);
    boot_plan.restore_pending=boot_plan.one_use_release=boot_plan.checkpoint_verified=false;
    assert(pw3_boot_plan(boot_plan)==PW3_BOOT_ACCEPTED);
    boot_plan.legacy_excluded=false;
    assert(pw3_boot_plan(boot_plan)==PW3_BOOT_DENY);
    boot_plan.legacy_excluded=true;boot_plan.authority=false;
    assert(pw3_boot_plan(boot_plan)==PW3_BOOT_DENY);
    puts("RECOVERY RELEASE NATIVE FIXTURES PASS");
}
