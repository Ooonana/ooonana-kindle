/* SPDX-License-Identifier: Apache-2.0 */
/* A visible marker is a STOP, never a release. Absence is not an independent
 * phase floor. Shared by updated stock installer and legacy preinit. */
#ifndef PW3_RECOVERY_INHIBIT_H
#define PW3_RECOVERY_INHIBIT_H
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
static inline int pw3_recovery_inhibited(const char *user) {
    int root=open(user,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(root<0)return 1;
    int dir=openat(root,"android",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    int why=errno;
    close(root);
    if(dir<0)return why!=ENOENT;
    static const char *const names[]={"recovery-inhibit","recovery-release","recovery-journal"};
    struct stat st;
    int blocked=0;
    for(unsigned i=0;i<sizeof(names)/sizeof(names[0]);++i){
        if(fstatat(dir,names[i],&st,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT){blocked=1;break;}
    }
    close(dir);return blocked;
}
#define PW3_MANAGED_STOP_PREFIX "managed recovery "
#define PW3_MANAGED_EVIDENCE_PREFIX "managed_recovery_evidence=1 "
#endif
