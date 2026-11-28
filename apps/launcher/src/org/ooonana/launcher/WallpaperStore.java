// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.launcher;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Matrix;
import java.util.function.BooleanSupplier;
import android.net.Uri;
import android.os.Process;
import android.provider.DocumentsContract;
import android.util.AtomicFile;
import java.io.*;
import static org.ooonana.launcher.LauncherModel.*;

/** All operations run on the Activity's single worker; never retain source grants. */
final class WallpaperStore {
    private static final Object LOCK = new Object();
    private static AtomicFile file(Context c) {
        return new AtomicFile(new File(c.getFilesDir(), "wallpaper.jpg"));
    }
    static Bitmap importImage(Context c, Uri uri, BooleanSupplier current) throws IOException {
        synchronized (LOCK) { return importLocked(c, uri, current); }
    }
    private static Bitmap importLocked(Context c, Uri uri, BooleanSupplier current) throws IOException {
        ImportScratch.check(current);
        ImportScratch.cleanup(c.getCacheDir());
        // URI must be a real SAF document and have a current read grant.
        if (!validDocumentUri(uri.toString()) || !DocumentsContract.isDocumentUri(c, uri)
                || c.checkUriPermission(uri, Process.myPid(), Process.myUid(),
                    Intent.FLAG_GRANT_READ_URI_PERMISSION) != PackageManager.PERMISSION_GRANTED)
            throw new IOException("document grant");
        String declared = c.getContentResolver().getType(uri);
        if (!imageType(declared)) throw new IOException("image MIME");
        File tmp = File.createTempFile("wallpaper-import-", ".tmp", c.getCacheDir());
        Bitmap bitmap = null;
        boolean saved = false;
        try {
            try (InputStream in = c.getContentResolver().openInputStream(uri);
                 OutputStream out = new FileOutputStream(tmp)) {
                if (in == null) throw new IOException("missing document");
                byte[] buf = new byte[16384];
                long total = 0;
                int n;
                while ((n = in.read(buf)) != -1) {
                    ImportScratch.check(current);
                    if (n == 0 || !withinInputLimit(total, n)) throw new IOException("image input limit");
                    out.write(buf, 0, n); total += n;
                }
            }
            ImportScratch.check(current);
            BitmapFactory.Options bounds = new BitmapFactory.Options();
            bounds.inJustDecodeBounds = true;
            BitmapFactory.decodeFile(tmp.getPath(), bounds);
            if (!imageTypesMatch(declared, bounds.outMimeType)) throw new IOException("image format mismatch");
            BitmapFactory.Options options = new BitmapFactory.Options();
            options.inSampleSize = imageSample(bounds.outWidth, bounds.outHeight);
            options.inPreferredConfig = Bitmap.Config.RGB_565;
            options.inScaled = false;
            bitmap = BitmapFactory.decodeFile(tmp.getPath(), options);
            if (bitmap == null || !decodedSize(bitmap.getWidth(), bitmap.getHeight(), bitmap.getAllocationByteCount()))
                throw new IOException("decoded image limit");
            int orientation = ImageOrientation.read(tmp, declared);
            ImportScratch.check(current);
            if (orientation != 1) {
                Matrix transform = new Matrix(); transform.setValues(orientationMatrix(orientation));
                Bitmap rotated = Bitmap.createBitmap(bitmap, 0, 0, bitmap.getWidth(), bitmap.getHeight(), transform, false);
                if (rotated != bitmap) { bitmap.recycle(); bitmap = rotated; }
                if (!decodedSize(bitmap.getWidth(), bitmap.getHeight(), bitmap.getAllocationByteCount()))
                    throw new IOException("oriented image limit");
            }
            synchronized (LOCK) {
                ImportScratch.check(current);
                AtomicFile target = file(c);
                FileOutputStream output = target.startWrite();
                try {
                    if (!bitmap.compress(Bitmap.CompressFormat.JPEG, 85, output))
                        throw new IOException("image encoding");
                    ImportScratch.check(current);
                    target.finishWrite(output);
                    saved = true;
                } finally {
                    if (!saved) target.failWrite(output);
                }
            }
            return bitmap;
        } finally {
            if (!saved && bitmap != null) bitmap.recycle();
            tmp.delete();
        }
    }
    static Bitmap load(Context c, BooleanSupplier current) throws IOException {
        synchronized (LOCK) {
            ImportScratch.check(current);
            ImportScratch.cleanup(c.getCacheDir());
            AtomicFile target = file(c);
            BitmapFactory.Options bounds = new BitmapFactory.Options();
            bounds.inJustDecodeBounds = true;
            try (InputStream in = target.openRead()) { BitmapFactory.decodeStream(in, null, bounds); }
            catch (FileNotFoundException e) { return null; }
            if (!"image/jpeg".equals(bounds.outMimeType)) throw new IOException("stored image format");
            BitmapFactory.Options options = new BitmapFactory.Options();
            options.inSampleSize = imageSample(bounds.outWidth, bounds.outHeight);
            options.inPreferredConfig = Bitmap.Config.RGB_565;
            options.inScaled = false;
            Bitmap bitmap;
            try (InputStream in = target.openRead()) { bitmap = BitmapFactory.decodeStream(in, null, options); }
            if (bitmap == null || !decodedSize(bitmap.getWidth(), bitmap.getHeight(), bitmap.getAllocationByteCount())) {
                if (bitmap != null) bitmap.recycle();
                throw new IOException("stored image dimensions");
            }
            try { ImportScratch.check(current); } catch (IOException cancelled) { bitmap.recycle(); throw cancelled; }
            return bitmap;
        }
    }
    static void remove(Context c, BooleanSupplier current) throws IOException {
        synchronized (LOCK) { ImportScratch.check(current); ImportScratch.cleanup(c.getCacheDir()); file(c).delete(); }
    }
}
