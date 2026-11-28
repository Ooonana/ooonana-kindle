// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.launcher;
import android.graphics.*;
import android.graphics.drawable.Drawable;

/** Render into the viewport without allocating a full-screen bitmap. */
final class WallpaperDrawable extends Drawable {
    private final Bitmap image;
    private final int paper;
    private final boolean crop;
    private final Paint paint = new Paint(Paint.FILTER_BITMAP_FLAG);
    private final RectF destination = new RectF();
    WallpaperDrawable(Bitmap image, int paper, boolean crop) {
        this.image = image; this.paper = paper; this.crop = crop;
        ColorMatrix matrix = new ColorMatrix(); matrix.setSaturation(0);
        paint.setColorFilter(new ColorMatrixColorFilter(matrix));
    }
    @Override protected void onBoundsChange(Rect bounds) {
        float[] r = LauncherModel.wallpaperRect(image.getWidth(), image.getHeight(),
                bounds.width(), bounds.height(), crop);
        destination.set(bounds.left+r[0], bounds.top+r[1], bounds.left+r[2], bounds.top+r[3]);
    }
    @Override public void draw(Canvas canvas) {
        Rect b = getBounds();
        int save = canvas.save();
        canvas.clipRect(b); canvas.drawColor(paper);
        canvas.drawBitmap(image, null, destination, paint);
        canvas.restoreToCount(save);
    }
    @Override public void setAlpha(int alpha) { paint.setAlpha(alpha); invalidateSelf(); }
    @Override public void setColorFilter(ColorFilter filter) { /* monochrome invariant */ }
    @Override public int getOpacity() { return PixelFormat.OPAQUE; }
}
