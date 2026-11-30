// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// Proposed shared v1 recovery release wire format, exact LF and fixed field order.
// A record is NOT authority: independent expected digest + one-use external
// phase floor are required before accepting it. No storage writes here.
#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stddef.h>
#include <limits.h>
#define PW3_RECOVERY_RELEASE_PATH "/pw3-user/android/recovery-release"
#define PW3_RECOVERY_RELEASE_MAX 1024
struct pw3_recovery_release {
    unsigned char transaction[32], generation[32], challenge[32], system[32],
                  data[32], config[32], entry[32], previous[32], uuid[16];
    uint64_t sequence, system_size, data_size;
};
static inline bool pw3_rr_hex(const char **p,const char *end,unsigned char *out,size_t n) {
    if((size_t)(end-*p)<2*n+1)return false;
    unsigned nonzero=0;
    for(size_t i=0;i<n;i++){
        unsigned v=0;
        for(unsigned j=0;j<2;j++){
            unsigned char c=(unsigned char)*(*p)++;
            if(c>='0'&&c<='9')v=v*16+c-'0';
            else if(c>='a'&&c<='f')v=v*16+c-'a'+10;
            else return false;
        }
        out[i]=(unsigned char)v;nonzero|=v;
    }
    return nonzero!=0 && *(*p)++==' ';
}
static inline bool pw3_rr_num(const char **p,const char *end,uint64_t *out) {
    if(*p==end||**p<'1'||**p>'9')return false;
    uint64_t v=0;
    while(*p<end&&**p>='0'&&**p<='9'){
        unsigned d=(unsigned)(*(*p)++-'0');
        if(v>(UINT64_MAX-d)/10)return false;
        v=v*10+d;
    }
    if(*p==end||*(*p)++!=' ')return false;
    *out=v;return true;
}
static inline bool pw3_recovery_parse(const char *text,size_t n,struct pw3_recovery_release *out) {
    const char prefix[]="PW3-RECOVERY-TRIAL-1 ";
    struct pw3_recovery_release r;
    memset(&r,0,sizeof(r));
    memset(out,0,sizeof(*out));
    if(!text||n<=sizeof(prefix)||n>=PW3_RECOVERY_RELEASE_MAX||memcmp(text,prefix,sizeof(prefix)-1)||text[n-1]!='\n')return false;
    // Final field has a literal space delimiter before the LF. Canonical only.
    const char *p=text+sizeof(prefix)-1,*end=text+n-1;
    if(!pw3_rr_hex(&p,end,r.transaction,32)||!pw3_rr_hex(&p,end,r.generation,32)||
       !pw3_rr_num(&p,end,&r.sequence)||!pw3_rr_hex(&p,end,r.challenge,32)||
       !pw3_rr_hex(&p,end,r.system,32)||!pw3_rr_num(&p,end,&r.system_size)||
       !pw3_rr_num(&p,end,&r.data_size)||!pw3_rr_hex(&p,end,r.uuid,16)||
       !pw3_rr_hex(&p,end,r.data,32)||!pw3_rr_hex(&p,end,r.config,32)||
       !pw3_rr_hex(&p,end,r.entry,32)||!pw3_rr_hex(&p,end,r.previous,32)||p!=end)return false;
    if((r.system_size&511)||(r.data_size&511)||!memcmp(r.transaction,r.challenge,32))return false;
    *out=r;return true;
}
static inline bool pw3_recovery_bind(const struct pw3_recovery_release *r,
        const char *system_path,const char *data_path,uint64_t system_size,uint64_t data_size,
        const unsigned char system[32],const unsigned char uuid[16]) {
    return !strcmp(system_path,"android/system.img")&&!strcmp(data_path,"android/data.img")&&
        r->system_size==system_size&&r->data_size==data_size&&!memcmp(r->system,system,32)&&
        !memcmp(r->uuid,uuid,16);
}

#define PW3_RECOVERY_EVIDENCE_PATH "/pw3-recovery-evidence"
#define PW3_RECOVERY_EVIDENCE_MAX 384
static inline bool pw3_recovery_bootid(const char *s,size_t n) {
    if(n!=36)return false;
    unsigned nonzero=0;
    for(size_t i=0;i<n;i++){
        unsigned char c=(unsigned char)s[i];
        if(i==8||i==13||i==18||i==23){if(c!='-')return false;}
        else{
            if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;
            nonzero|=(unsigned)(c!='0');
        }
    }
    return nonzero!=0;
}
static inline void pw3_rr_encode(const unsigned char *d,size_t n,char *out) {
    const char h[]="0123456789abcdef";
    for(size_t i=0;i<n;i++){out[2*i]=h[d[i]>>4];out[2*i+1]=h[d[i]&15];}
    out[2*n]=0;
}
// The report is diagnostic evidence only. The stock verifier must separately
// compare all fields to its independently retained one-use challenge and pins.
static inline bool pw3_recovery_evidence_valid(const char *text,size_t n,const char *boot,size_t bn) {
    const char prefix[]="managed_recovery_evidence=1 ";
    unsigned char tx[32],gen[32],challenge[32],digest[32];uint64_t seq;
    if(!text||n<=sizeof(prefix)||n>=PW3_RECOVERY_EVIDENCE_MAX||
       memcmp(text,prefix,sizeof(prefix)-1)||text[n-1]!='\n'||
       !pw3_recovery_bootid(boot,bn))return false;
    const char *p=text+sizeof(prefix)-1,*end=text+n-1;
    return pw3_rr_hex(&p,end,tx,32)&&pw3_rr_hex(&p,end,gen,32)&&
           pw3_rr_num(&p,end,&seq)&&pw3_rr_hex(&p,end,challenge,32)&&
           pw3_rr_hex(&p,end,digest,32)&&memcmp(tx,challenge,32)!=0&&
           end-p==36&&memcmp(p,boot,36)==0;
}
