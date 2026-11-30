// SPDX-License-Identifier: Apache-2.0
// No writes, wake alarms or automatic suspend. Owner-approved target trial
// needed separately. This checks capability, not behavior across sleep.
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <sys/timerfd.h>
#include <poll.h>
#include <unistd.h>
static int probe(void) {
    struct timespec boot, mono, after;
    if(clock_gettime(CLOCK_BOOTTIME,&boot)||clock_gettime(CLOCK_MONOTONIC,&mono)||
       boot.tv_sec<0||boot.tv_nsec<0||boot.tv_nsec>=1000000000||
       (boot.tv_sec==0&&boot.tv_nsec==0))return 1;
    int fd=timerfd_create(CLOCK_BOOTTIME,TFD_CLOEXEC|TFD_NONBLOCK);
    if(fd<0)return 2;
    struct itimerspec spec={{0,0},boot};
    spec.it_value.tv_nsec+=50000000;
    if(spec.it_value.tv_nsec>=1000000000){spec.it_value.tv_nsec-=1000000000;spec.it_value.tv_sec++;}
    int rc=3;
    if(timerfd_settime(fd,TFD_TIMER_ABSTIME,&spec,0)==0){
        struct pollfd p={fd,POLLIN,0};uint64_t count=0;
        if(poll(&p,1,1000)==1&&(p.revents&POLLIN)&&read(fd,&count,sizeof(count))==(ssize_t)sizeof(count)&&count==1&&
           !clock_gettime(CLOCK_BOOTTIME,&after)&&
           (after.tv_sec>spec.it_value.tv_sec||(after.tv_sec==spec.it_value.tv_sec&&after.tv_nsec>=spec.it_value.tv_nsec)))rc=0;
    }
    close(fd);return rc;
}
int main(void){int rc=probe();puts(rc?"PW3_BOOTTIME_PROBE_FAIL":"PW3_BOOTTIME_PROBE_PASS non-wakeup absolute timer; suspend untested");return rc;}
