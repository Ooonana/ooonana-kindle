// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** A dispatch is bound to a specific foreground package/policy epoch. Fresh
 * observations of the same package/profile extend the short observation window;
 * any ambiguity/change invalidates in-flight forward writes. Recovery is separate. */
public final class FocusFence {
    private long epoch=0,time=-1;
    private String pkg;
    private Policy desired;
    public synchronized void update(long observed,String packageName,Policy policy){updateInternal(observed,packageName,policy,false);}
    /** Only after strict event sequence verification; same elapsed millisecond is legitimate. */
    public synchronized void updateOrdered(long observed,String packageName,Policy policy){updateInternal(observed,packageName,policy,true);}
    private void updateInternal(long observed,String packageName,Policy policy,boolean ordered){
        if(observed<0||(ordered?observed<time:observed<=time)||packageName==null||policy==null){invalidate();return;}
        if(!packageName.equals(pkg)||!policy.equals(desired))advance();
        pkg=packageName;desired=policy;time=observed;
    }
    private void advance(){if(epoch==Long.MAX_VALUE)throw new IllegalStateException("Focus epoch exhausted");epoch++;}
    public synchronized void invalidate(){advance();pkg=null;desired=null;}
    public synchronized long capture(Policy policy,long now){
        return allows(epoch,policy,now)?epoch:-1;
    }
    public synchronized boolean allows(long captured,Policy policy,long now){
        return captured>0&&captured==epoch&&pkg!=null&&policy!=null&&policy.equals(desired)&&time>=0&&now>=time&&now-time<2000;
    }
}
