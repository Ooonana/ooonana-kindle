// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc.wire;

import android.os.IBinder;
import android.os.Parcel;

/** Both endpoints use this exact Oreo Parcel adapter, not a separate layout.
 * Caller must bound dataSize before decoding and recycle its own Parcel.
 * No one-way reply is read or written. */
public final class AndroidParcelWire implements BrokerWire.Input<IBinder>,BrokerWire.Output<IBinder> {
    private final Parcel p;
    public AndroidParcelWire(Parcel p){if(p==null)throw new IllegalArgumentException("parcel");this.p=p;}
    public void enforce(String descriptor){p.enforceInterface(descriptor);}
    public void token(String descriptor){p.writeInterfaceToken(descriptor);}
    private void require(int bytes){if(p.dataAvail()<bytes)throw new IllegalArgumentException("truncated parcel");}
    public long readLong(){require(8);return p.readLong();}
    public int readInt(){require(4);return p.readInt();}
    public String readString(){require(4);return p.readString();}
    public IBinder readBinder(){require(4);return p.readStrongBinder();}
    public boolean exhausted(){return p.dataAvail()==0;}
    public void putLong(long v){p.writeLong(v);}
    public void putInt(int v){p.writeInt(v);}
    public void putString(String v){p.writeString(v);}
    public void putBinder(IBinder v){p.writeStrongBinder(v);}
}
