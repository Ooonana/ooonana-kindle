/* SPDX-License-Identifier: Apache-2.0 */
/* SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors */
/* Preview-only observer. Exact shared-library build/ABI and real renderer
 * call coverage must be demonstrated before admission. Unsupported layout
 * or font backend fails closed; this file is NOT a compiled observer. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pango/pangocairo.h>
#include <pango/pangofc-font.h>
#include <fontconfig/fontconfig.h>

static void fail(void) { _exit(93); }

static void report(PangoLayout *layout, const char *call) {
    const char *text = pango_layout_get_text(layout);
    const char *path = getenv("ALPHA002_FACE_REPORT");
    size_t size = text ? strlen(text) : 0;
    if (!path || strncmp(path,"/scratch/",9) || !size || size > 128) fail();
    for (size_t i=0;i<size;i++) if ((unsigned char)text[i]<32 || (unsigned char)text[i]>126) fail();
    PangoLayoutIter *it = pango_layout_get_iter(layout);
    PangoLayoutRun *run = pango_layout_iter_get_run_readonly(it);
    if (!run || run->item->offset!=0 || (size_t)run->item->length!=size ||
        run->glyphs->num_glyphs!=(int)size || !PANGO_IS_FC_FONT(run->item->analysis.font)) fail();
    FcPattern *pat = pango_fc_font_get_pattern(PANGO_FC_FONT(run->item->analysis.font));
    FcChar8 *file = NULL;
    int index = -1;
    FcBool embolden = FcFalse;
    if (!pat || FcPatternGetString(pat,FC_FILE,0,&file)!=FcResultMatch ||
        FcPatternGetInteger(pat,FC_INDEX,0,&index)!=FcResultMatch || index!=0 ||
        (FcPatternGetBool(pat,FC_EMBOLDEN,0,&embolden)==FcResultMatch && embolden) ||
        !file || strncmp((char*)file,"/fonts/",7) || strpbrk((char*)file,"\t\r\n")) fail();
    int fd=open(path,O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0) fail();
    FILE *out=fdopen(fd,"a");
    if(!out) fail();
    if(fprintf(out,"PANGO_LAYOUT\t%s\t",call)<0) fail();
    for(size_t i=0;i<size;i++) if(fprintf(out,"%02x",(unsigned char)text[i])<0) fail();
    if(fprintf(out,"\t%s\t%d\t0\t",file,index)<0) fail();
    for(size_t i=0;i<size;i++) {
        PangoGlyph g=run->glyphs->glyphs[i].glyph;
        if(!g || g>=0x0fffffff || run->glyphs->log_clusters[i]!=(int)i) fail();
        if(fprintf(out,"%s%u",i?",":"",(unsigned)g)<0) fail();
    }
    if(fputc('\t',out)==EOF) fail();
    for(size_t i=0;i<size;i++) if(fprintf(out,"%s%d",i?",":"",run->glyphs->log_clusters[i])<0) fail();
    /* Any second nonempty run is unsupported. */
    while(pango_layout_iter_next_run(it)) if(pango_layout_iter_get_run_readonly(it)) fail();
    pango_layout_iter_free(it);
    if(fputc('\n',out)==EOF || fflush(out) || fsync(fd) || fclose(out)) fail();
}
typedef void (*layout_fn)(cairo_t *,PangoLayout *);
static __thread int active;
static void call_layout(cairo_t *cr,PangoLayout *layout,const char *symbol,const char *kind) {
    layout_fn real=(layout_fn)dlsym(RTLD_NEXT,symbol);
    if(!real) fail();
    int outer=!active++;
    real(cr,layout);
    --active;
    if(cairo_status(cr)!=CAIRO_STATUS_SUCCESS) fail();
    if(outer) report(layout,kind);
}
void pango_cairo_show_layout(cairo_t *cr,PangoLayout *layout) {
    call_layout(cr,layout,"pango_cairo_show_layout","show");
}
void pango_cairo_layout_path(cairo_t *cr,PangoLayout *layout) {
    call_layout(cr,layout,"pango_cairo_layout_path","path");
}
