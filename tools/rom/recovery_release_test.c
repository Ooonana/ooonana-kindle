// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
#include "../../device/amazon/pw3/preinit/RecoveryRelease.h"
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
    memcpy(bad,line,(size_t)n);char *seq=strstr(bad," 5 ");assert(seq);seq[1]='0';assert(!pw3_recovery_parse(bad,(size_t)n,&r));
    puts("RECOVERY RELEASE NATIVE FIXTURES PASS");
}
