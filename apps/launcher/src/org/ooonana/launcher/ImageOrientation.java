// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.launcher;
import java.io.*;

/** Bounded EXIF reader for JPEG APP1, PNG eXIf and WebP EXIF. */
final class ImageOrientation {
    private static final int LIMIT = 65536;
    static int read(File file, String mime) throws IOException {
        try (RandomAccessFile in = new RandomAccessFile(file, "r")) {
            long size = in.length();
            if (size < 12 || size > LauncherModel.MAX_SOURCE_BYTES) return 1;
            if ("image/jpeg".equals(mime)) {
                if (in.readUnsignedShort() != 0xffd8) return 1;
                while (in.getFilePointer()+4 <= size) {
                    if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException("EXIF cancelled");
                    if (in.readUnsignedByte() != 255) return 1;
                    int marker;
                    do { marker = in.readUnsignedByte(); } while (marker == 255);
                    if (marker == 0xda || marker == 0xd9 || marker == 0) return 1;
                    if (marker == 1 || (marker >= 0xd0 && marker <= 0xd7)) continue;
                    int n = in.readUnsignedShort()-2;
                    long start = in.getFilePointer();
                    if (n < 0 || n > size-start) return 1;
                    if (marker == 0xe1 && n >= 6 && n <= LIMIT) {
                        byte[] b = new byte[n]; in.readFully(b);
                        if (prefix(b)) return tiff(b,6);
                    }
                    in.seek(start+n);
                }
            } else if ("image/png".equals(mime)) {
                if (in.readLong() != 0x89504e470d0a1a0aL) return 1;
                while (in.getFilePointer()+12 <= size) {
                    if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException("EXIF cancelled");
                    long n = Integer.toUnsignedLong(in.readInt());
                    int type = in.readInt(); long start = in.getFilePointer();
                    if (n > size-start-4) return 1;
                    if (type == 0x65584966 && n <= LIMIT) {
                        byte[] b = new byte[(int)n]; in.readFully(b); return tiff(b,0);
                    }
                    if (type == 0x49454e44) return 1;
                    in.seek(start+n+4);
                }
            } else if ("image/webp".equals(mime)) {
                if (in.readInt() != 0x52494646) return 1;
                long declared = Integer.toUnsignedLong(Integer.reverseBytes(in.readInt()))+8;
                if (declared != size || in.readInt() != 0x57454250) return 1;
                while (in.getFilePointer()+8 <= size) {
                    if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException("EXIF cancelled");
                    int type = in.readInt();
                    long n = Integer.toUnsignedLong(Integer.reverseBytes(in.readInt()));
                    long start = in.getFilePointer(), padded = n+(n&1);
                    if (padded > size-start) return 1;
                    if (type == 0x45584946 && n <= LIMIT) {
                        byte[] b = new byte[(int)n]; in.readFully(b); return tiff(b,prefix(b)?6:0);
                    }
                    in.seek(start+padded);
                }
            }
        } catch (EOFException ignored) { return 1; }
        return 1;
    }
    private static boolean prefix(byte[] b) {
        return b.length >= 6 && b[0]=='E' && b[1]=='x' && b[2]=='i' && b[3]=='f' && b[4]==0 && b[5]==0;
    }
    private static long number(byte[] b, int p, int n, boolean le) {
        if (p < 0 || p > b.length-n) return -1;
        long v=0;
        for(int i=0;i<n;i++) v=(v<<8)|(b[p+(le?n-1-i:i)]&255);
        return v;
    }
    static int tiff(byte[] b,int base) {
        if (base<0 || base>b.length-8) return 1;
        boolean le=b[base]=='I' && b[base+1]=='I';
        if (!le && !(b[base]=='M' && b[base+1]=='M')) return 1;
        if (number(b,base+2,2,le)!=42) return 1;
        long offset=number(b,base+4,4,le);
        if(offset<8 || offset>b.length-base-2) return 1;
        int pos=base+(int)offset;
        long count=number(b,pos,2,le); pos+=2;
        if(count<0 || count>(b.length-pos)/12) return 1;
        for(int i=0;i<count;i++,pos+=12) {
            if(number(b,pos,2,le)==274 && number(b,pos+2,2,le)==3 && number(b,pos+4,4,le)==1) {
                long o=number(b,pos+8,2,le); return o>=1 && o<=8?(int)o:1;
            }
        }
        return 1;
    }
}
