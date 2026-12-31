/* SPDX-License-Identifier: MIT */
/*
 * GlassOptTweak.m — Glitch-free system-wide Liquid Glass ("Solarium") GPU pass-cutte
 * dylib for Honor 90 (iOS 27.2.1 / arm64e).
 *
 * v5 (Track 2 pass-cutter):
 *   1. Liquid Glass `glassBackground` capture scale unification (`<= 0.25` for >= 44x32 pt,
 *      covering full-screen, cards, tab bars, and Control Centre circular toggles).
 *   2. Liquid Glass `glassBackground` blur mip-pyramid collapse (`ONEIOS_GLASS_MIP_CUT=2`):
 *      Collapses `inputBlurOpacity1..4` into `inputBlurOpacity0` (folding 0.5*op1 into op0
 *      to preserve frosted density) so every glassBackground runs 1 blur mip pass instead of 3.
 *   3. Tighter `glassBackground` blur kernel cap (`inputBlurRadius <= 3.0`, dropping 15/23/27-tap
 *      separable blur kernels down to 7/11-tap) + dead `inputRingShadowBlurRadius` trim.
 *   4. Offscreen group-opacity FBO elimination (`ONEIOS_GLASS_GROUP_OP=1`):
 *      Disables `allowsGroupOpacity` on plain fading container `CALayer`s (strictly skipping
 *      subclasses, filters, masks, compositingFilters, rasterized layers, and direct
 *      CABackdropLayer/CASDFLayer parents) so fade-in/fade-out animations across Control Centre,
 *      Folders, App Library, and app sheets do not allocate extra offscreen FBO render passes.
 *   5. Pure classic blur optimization (`inputQuality="low"`, `inputDither=NO`, scale caps).
 *
 * Instant file rollback switches:
 *   /private/var/db/glass-opt.off       disable entire dylib
 *   /private/var/db/glass-scale.off     disable glassBackground 0.25 scale cap
 *   /private/var/db/glass-mip.off       disable 3-mip blur collapse
 *   /private/var/db/glass-radius.off    disable inputBlurRadius cap & ring trim
 *   /private/var/db/glass-group-op.off  disable plain container allowsGroupOpacity=NO
 *   /private/var/db/glass-blur.off      disable pure-blur optimization
 */

#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include "glass_opt_policy.h"

#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ---- Global config ---- */
static BOOL gGlassScaleOpt = YES;
static BOOL gSdfScaleOpt = YES;
static BOOL gSdfCullOpt = YES;
static BOOL gSbAnimCapOpt = YES;
static BOOL gRadiusCapOpt = YES;
static BOOL gPureBlurOpt = YES;
static BOOL gGroupOpOpt = YES;
static BOOL gNoAberr = YES;
static BOOL gNoBleed = YES;
static BOOL gIsSpringBoard = NO;
static BOOL gLogEnabled = NO;
static int gMipCutLevel = 2;         /* 0=off, 1=drop mip 2..4, 2=drop mip 1..4 (1-level blur) */
static double gMaxBlurRadius = 3.0;  /* drops 15/23/27-tap narrow_blur down to 7/11-tap */
static double gSdfScaleCap = 0.25;   /* Home/Today/App Library UISDFBackdropView capture scale cap */

/* Per-CAFilter optimization tag set once attached to a known CALayer owner:
 *   1 = FilterOptFrosted   (br >= 2.0 or non-protected frosted glass)
 *   2 = FilterOptSdf       (UIKit.UISDFBackdropView / GlassGroupLayerView, br >= 0.5)
 *   3 = FilterOptProtected (Lock Screen prominent clock/poster glass: stay 100% Apple-native)
 */
static char kGlassOptFilterModeKey;
enum {
    FilterOptUnknown = 0,
    FilterOptFrosted = 1,
    FilterOptSdf = 2,
    FilterOptProtected = 3,
};

/* ---- Stats & logging ---- */
static int gLogFd = -1;
static unsigned gStatGlassFilters = 0;
static unsigned gStatGlassScaleClamps = 0;
static unsigned gStatMipCollapsed = 0;
static unsigned gStatRadiusCaps = 0;
static unsigned gStatRingTrimmed = 0;
static unsigned gStatGroupOpDisabled = 0;
static unsigned gStatSdfCulled = 0;
static unsigned gStatSbAnimCapped = 0;
static unsigned gStatPureBlurFilters = 0;
static unsigned gStatPureBlurClamps = 0;
static unsigned gStatLayerDumps = 0;

typedef struct {
    BOOL hasView;
    BOOL isProtected;
    BOOL isSdfBackdrop;
    BOOL isCoverSheetWin;
    BOOL isControlCenterWin;
} LayerOwnerInfo;

static LayerOwnerInfo inspectLayerOwner(CALayer *layer)
{
    LayerOwnerInfo info = {NO, NO, NO, NO, NO};
    if (!layer)
        return info;

    UIView *v = nil;
    id del = layer.delegate;
    if (del && [del isKindOfClass:UIView.class]) {
        v = (UIView *)del;
    } else {
        CALayer *cur = layer.superlayer;
        for (int d = 0; cur && d < 6; d++, cur = cur.superlayer) {
            id cd = cur.delegate;
            if (cd && [cd isKindOfClass:UIView.class]) {
                v = (UIView *)cd;
                break;
            }
        }
    }
    if (!v)
        return info;

    info.hasView = YES;
    UIView *curV = v;
    for (int d = 0; curV && d < 8; d++, curV = curV.superview) {
        const char *cls = object_getClassName(curV);
        if (glass_opt_is_protected_owner_class(cls))
            info.isProtected = YES;
        if (glass_opt_is_sdf_backdrop_class(cls))
            info.isSdfBackdrop = YES;
    }
    UIWindow *win = v.window;
    if (win) {
        const char *wcls = object_getClassName(win);
        if (glass_opt_is_protected_owner_class(wcls))
            info.isProtected = YES;
        if (wcls && strstr(wcls, "CoverSheet") != NULL)
            info.isCoverSheetWin = YES;
        if (wcls && strstr(wcls, "ControlCenter") != NULL)
            info.isControlCenterWin = YES;
    }
    /* Protect any non-SDF backdrop inside SBCoverSheetWindow (e.g. Lock Screen clock). */
    if (info.isCoverSheetWin && !info.isSdfBackdrop)
        info.isProtected = YES;
    return info;
}

static int filterOptModeOf(id filter)
{
    if (!filter)
        return FilterOptUnknown;
    NSNumber *n = objc_getAssociatedObject(filter, &kGlassOptFilterModeKey);
    return n ? n.intValue : FilterOptUnknown;
}

static void setFilterOptMode(id filter, int mode)
{
    if (!filter)
        return;
    objc_setAssociatedObject(filter, &kGlassOptFilterModeKey, @(mode), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static void describeLayerOwner(CALayer *layer, char *buf, size_t bufLen)
{
    if (!buf || bufLen == 0)
        return;
    buf[0] = '\0';
    if (!layer)
        return;
    const char *winCls = "-";
    const char *v1 = "-";
    const char *v2 = "-";
    const char *v3 = "-";
    id del = layer.delegate;
    if (del && [del isKindOfClass:UIView.class]) {
        UIView *v = (UIView *)del;
        v1 = object_getClassName(v);
        if (v.superview) {
            v2 = object_getClassName(v.superview);
            if (v.superview.superview)
                v3 = object_getClassName(v.superview.superview);
        }
        if (v.window)
            winCls = object_getClassName(v.window);
    } else {
        CALayer *cur = layer.superlayer;
        for (int d = 0; cur && d < 6; d++, cur = cur.superlayer) {
            id cd = cur.delegate;
            if (cd && [cd isKindOfClass:UIView.class]) {
                UIView *v = (UIView *)cd;
                v1 = object_getClassName(v);
                if (v.superview)
                    v2 = object_getClassName(v.superview);
                if (v.window)
                    winCls = object_getClassName(v.window);
                break;
            }
        }
    }
    snprintf(buf, bufLen, "win=%s v=%s/%s/%s", winCls, v1, v2, v3);
}

static void glassLog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void glassLog(const char *fmt, ...)
{
    if (!gLogEnabled)
        return;
    if (gLogFd < 0) {
        NSString *path = gIsSpringBoard
                             ? @"/tmp/oneios-glass-opt-sb.log"
                             : [NSTemporaryDirectory() stringByAppendingPathComponent:@"glass-opt.log"];
        gLogFd = open(path.UTF8String, O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    if (gLogFd < 0)
        return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    va_end(ap);
    if (n <= 0)
        return;
    if ((size_t)n >= sizeof(buf) - 1)
        n = (int)(sizeof(buf) - 2);
    buf[n++] = '\n';
    (void)write(gLogFd, buf, (size_t)n);
}

static BOOL envDisabled(const char *envName, const char *offFile)
{
    if (offFile && access(offFile, F_OK) == 0)
        return YES;
    if (envName) {
        const char *v = getenv(envName);
        if (v && strcmp(v, "0") == 0)
            return YES;
    }
    return NO;
}

static double envDouble(const char *envName, double fallback, double lo, double hi)
{
    const char *v = getenv(envName);
    if (!v || !v[0])
        return fallback;
    char *end = NULL;
    double d = strtod(v, &end);
    if (!end || end == v || !isfinite(d))
        return fallback;
    if (d < lo)
        d = lo;
    if (d > hi)
        d = hi;
    return d;
}

static int envInt(const char *envName, int fallback, int lo, int hi)
{
    const char *v = getenv(envName);
    if (!v || !v[0])
        return fallback;
    char *end = NULL;
    long x = strtol(v, &end, 10);
    if (!end || end == v)
        return fallback;
    if (x < lo)
        x = lo;
    if (x > hi)
        x = hi;
    return (int)x;
}

static void glassAfter(double seconds, dispatch_block_t block)
{
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(seconds * (double)NSEC_PER_SEC)),
                   dispatch_get_main_queue(), block);
}

/* ---- Runtime-checked dynamic property ABI descriptors ---- */
typedef enum {
    ArgNone = 0,
    ArgFloat = 1,
    ArgDouble = 2,
    ArgBool = 3,
} PropArgKind;

typedef struct {
    SEL sel;
    PropArgKind kind;
} CheckedProp;

static CheckedProp resolveSetter(Class cls, const char *selName)
{
    CheckedProp cp = {NULL, ArgNone};
    if (!cls || !selName)
        return cp;
    SEL sel = sel_registerName(selName);
    Method m = class_getInstanceMethod(cls, sel);
    if (!m || method_getNumberOfArguments(m) != 3)
        return cp;
    char ret[16] = {0}, arg[16] = {0};
    method_getReturnType(m, ret, sizeof(ret));
    method_getArgumentType(m, 2, arg, sizeof(arg));
    if (ret[0] != 'v')
        return cp;
    if (arg[0] == 'd')
        cp = (CheckedProp){sel, ArgDouble};
    else if (arg[0] == 'f')
        cp = (CheckedProp){sel, ArgFloat};
    else if (arg[0] == 'B' || arg[0] == 'c')
        cp = (CheckedProp){sel, ArgBool};
    return cp;
}

static CheckedProp resolveGetter(Class cls, const char *selName)
{
    CheckedProp cp = {NULL, ArgNone};
    if (!cls || !selName)
        return cp;
    SEL sel = sel_registerName(selName);
    Method m = class_getInstanceMethod(cls, sel);
    if (!m || method_getNumberOfArguments(m) != 2)
        return cp;
    char ret[16] = {0};
    method_getReturnType(m, ret, sizeof(ret));
    if (ret[0] == 'd')
        cp = (CheckedProp){sel, ArgDouble};
    else if (ret[0] == 'f')
        cp = (CheckedProp){sel, ArgFloat};
    else if (ret[0] == 'B' || ret[0] == 'c')
        cp = (CheckedProp){sel, ArgBool};
    return cp;
}

/* ---- Resolved classes & selectors ---- */
static Class gCaLayerClass;
static Class gBackdropClass;
static Class gSdfLayerClass;
static Class gFilterClass;
static CheckedProp gSetScale;
static CheckedProp gGetScale;
static CheckedProp gGetCaptureOnly;
static CheckedProp gSetSdfCull;
static CheckedProp gGetSdfCull;
static SEL gFilterTypeSel;
static _Thread_local BOOL gInGlassOpt = NO;

/* ---- SpringBoard boot-loop safety guard ---- */
static BOOL checkSpringBoardBootGuard(void)
{
    if (!gIsSpringBoard)
        return NO;
    const char *p = "/private/var/mobile/Library/oneios-glass-opt.starts";
    char b[2] = {'0', 0};
    int fd = open(p, O_RDWR | O_CREAT, 0644);
    if (fd < 0)
        return NO;
    if (read(fd, b, 1) != 1 || b[0] < '0' || b[0] > '9')
        b[0] = '0';
    int n = b[0] - '0';
    b[0] = (char)(n < 9 ? (n + '1') : '9');
    (void)pwrite(fd, b, 1, 0);
    close(fd);

    glassAfter(40.0, ^{
        int f = open(p, O_WRONLY);
        if (f >= 0) {
            (void)pwrite(f, "0", 1, 0);
            close(f);
        }
    });

    if (n >= 2) {
        glassLog("glass-opt v5: SpringBoard boot-loop guard tripped (%d short starts <40s); disabled", n);
        return YES;
    }
    return NO;
}

static BOOL isTorchLayer(CALayer *layer)
{
    if (!gIsSpringBoard || !layer)
        return NO;
    CALayer *cur = layer;
    for (int depth = 0; cur && depth < 6; depth++, cur = cur.superlayer) {
        NSString *name = cur.name;
        if (name && ([name containsString:@"Flashlight"] || [name containsString:@"flashlight"])) {
            return YES;
        }
    }
    return NO;
}

static NSString *filterTypeOf(id filter)
{
    if (!filter)
        return nil;
    if (gFilterTypeSel && [filter respondsToSelector:gFilterTypeSel]) {
        return ((id (*)(id, SEL))objc_msgSend)(filter, gFilterTypeSel);
    }
    @try {
        id t = [filter valueForKey:@"type"];
        return [t isKindOfClass:NSString.class] ? (NSString *)t : nil;
    } @catch (__unused id e) {
        return nil;
    }
}

static BOOL isBackdropCaptureOnly(CALayer *bd)
{
    if (!bd || gGetCaptureOnly.kind != ArgBool)
        return NO;
    return ((BOOL (*)(id, SEL))objc_msgSend)(bd, gGetCaptureOnly.sel);
}

static double getBackdropScale(CALayer *bd)
{
    if (!bd)
        return 0.0;
    if (gGetScale.kind == ArgDouble)
        return ((double (*)(id, SEL))objc_msgSend)(bd, gGetScale.sel);
    if (gGetScale.kind == ArgFloat)
        return (double)((float (*)(id, SEL))objc_msgSend)(bd, gGetScale.sel);
    return 0.0;
}

typedef void (*FilterSetValFn)(id, SEL, id, NSString *);
typedef void (*LayerSetValKeyPathFn)(id, SEL, id, NSString *);
typedef void (*LayerSetFiltersFn)(id, SEL, NSArray *);
typedef void (*LayerAddAnimFn)(id, SEL, CAAnimation *, NSString *);
typedef void (*LayerSetOpacityFn)(id, SEL, float);
typedef void (*SetScaleDoubleFn)(id, SEL, double);
typedef void (*SetScaleFloatFn)(id, SEL, float);
typedef void (*SetBoundsFn)(id, SEL, CGRect);
typedef void (*SdfSetEffectFn)(id, SEL, id);

static FilterSetValFn origFilterSetVal;
static LayerSetValKeyPathFn origLayerSetValKeyPath;
static LayerSetFiltersFn origLayerSetFilters;
static LayerAddAnimFn origLayerAddAnim;
static LayerSetOpacityFn origLayerSetOpacity;
static SetScaleDoubleFn origBackdropSetScaleD;
static SetScaleFloatFn origBackdropSetScaleF;
static SetBoundsFn origBackdropSetBounds;
static SdfSetEffectFn origSdfSetEffect;
static SetBoundsFn origSdfSetBounds;

static void maybeOptimizeSdfLayer(CALayer *layer)
{
    if (!layer || gInGlassOpt || !gSdfLayerClass ||
        ![layer isKindOfClass:gSdfLayerClass] || isTorchLayer(layer))
        return;

    LayerOwnerInfo owner = inspectLayerOwner(layer);
    if (!owner.hasView || owner.isProtected || owner.isCoverSheetWin)
        return;

    if (gSdfCullOpt && gSetSdfCull.kind == ArgBool && gGetSdfCull.kind == ArgBool) {
        if (!((BOOL (*)(id, SEL))objc_msgSend)(layer, gGetSdfCull.sel)) {
            BOOL prev = gInGlassOpt;
            gInGlassOpt = YES;
            ((void (*)(id, SEL, BOOL))objc_msgSend)(layer, gSetSdfCull.sel, YES);
            gInGlassOpt = prev;
            gStatSdfCulled++;
        }
    }
}

static void hookSdfSetEffect(CALayer *self, SEL _cmd, id effect)
{
    origSdfSetEffect(self, _cmd, effect);
    if (!gInGlassOpt && NSThread.isMainThread) {
        maybeOptimizeSdfLayer(self);
    }
}

static void hookSdfSetBounds(CALayer *self, SEL _cmd, CGRect bounds)
{
    origSdfSetBounds(self, _cmd, bounds);
    if (!gInGlassOpt && NSThread.isMainThread &&
        bounds.size.width >= 32.0 && bounds.size.height >= 32.0) {
        maybeOptimizeSdfLayer(self);
    }
}

static void setBackdropScaleDirect(CALayer *bd, double val)
{
    if (!bd)
        return;
    if (gSetScale.kind == ArgDouble && origBackdropSetScaleD)
        origBackdropSetScaleD(bd, gSetScale.sel, val);
    else if (gSetScale.kind == ArgFloat && origBackdropSetScaleF)
        origBackdropSetScaleF(bd, gSetScale.sel, (float)val);
    else if (gSetScale.kind == ArgDouble)
        ((void (*)(id, SEL, double))objc_msgSend)(bd, gSetScale.sel, val);
    else if (gSetScale.kind == ArgFloat)
        ((void (*)(id, SEL, float))objc_msgSend)(bd, gSetScale.sel, (float)val);
}

typedef enum {
    BackdropKindNone = 0,
    BackdropKindPureBlur = 1,
    BackdropKindGlassBg = 2,
    BackdropKindGlassFg = 3,
} BackdropKind;

static BackdropKind classifyFilters(NSArray *filters)
{
    if (!filters || filters.count == 0)
        return BackdropKindNone;
    BOOL hasBlur = NO;
    BOOL hasGlassFg = NO;
    for (id f in filters) {
        NSString *t = filterTypeOf(f);
        if (!t)
            continue;
        if ([t isEqualToString:@"glassBackground"])
            return BackdropKindGlassBg;
        if ([t isEqualToString:@"glassForeground"])
            hasGlassFg = YES;
        else if ([t isEqualToString:@"gaussianBlur"] || [t isEqualToString:@"variableBlur"])
            hasBlur = YES;
    }
    if (hasGlassFg)
        return BackdropKindGlassFg;
    return hasBlur ? BackdropKindPureBlur : BackdropKindNone;
}

static double glassBackgroundBlurRadius(NSArray *filters)
{
    if (!filters)
        return 0.0;
    for (id f in filters) {
        NSString *t = filterTypeOf(f);
        if (t && [t isEqualToString:@"glassBackground"]) {
            @try {
                id br = [f valueForKey:@"inputBlurRadius"];
                if ([br isKindOfClass:NSNumber.class])
                    return ((NSNumber *)br).doubleValue;
            } @catch (__unused id e) {
            }
        }
    }
    return 0.0;
}

static void clampBackdropScaleForCurrentBounds(CALayer *bd, BackdropKind kind, CGRect b, NSArray *filters)
{
    if (!bd || isTorchLayer(bd) || isBackdropCaptureOnly(bd))
        return;
    if (b.size.width < 32.0 || b.size.height < 32.0)
        return;
    double curScale = getBackdropScale(bd);
    if (curScale <= 0.25)
        return;

    double cap = curScale;
    if (kind == BackdropKindGlassBg && gGlassScaleOpt) {
        LayerOwnerInfo owner = inspectLayerOwner(bd);
        if (owner.isProtected)
            return;
        double br = glassBackgroundBlurRadius(filters);
        int allowSdf = (gSdfScaleOpt && owner.isSdfBackdrop && !owner.isCoverSheetWin)
                           ? (owner.isControlCenterWin ? 2 : 1)
                           : 0;
        cap = glass_opt_glass_scale_cap_ex(b.size.width, b.size.height, curScale, br, allowSdf, gSdfScaleCap);
        if (cap < curScale - 0.01) {
            BOOL prev = gInGlassOpt;
            gInGlassOpt = YES;
            setBackdropScaleDirect(bd, cap);
            gInGlassOpt = prev;
            gStatGlassScaleClamps++;
            if (gLogEnabled && gStatGlassScaleClamps <= 60) {
                glassLog("glassScale %dx%d %.2f->%.2f br=%.2f sdf=%d",
                         (int)b.size.width, (int)b.size.height, curScale, cap, br, allowSdf);
            }
        } else if (gLogEnabled && gStatLayerDumps < 120) {
            gStatLayerDumps++;
            char ownerStr[256];
            describeLayerOwner(bd, ownerStr, sizeof(ownerStr));
            glassLog("glassSkip %dx%d sc=%.2f br=%.2f sdf=%d %s",
                     (int)b.size.width, (int)b.size.height, curScale, br, allowSdf, ownerStr);
        }
    } else if (kind == BackdropKindPureBlur && gPureBlurOpt) {
        cap = glass_opt_pure_blur_scale_cap(b.size.width, b.size.height, curScale);
        if (cap < curScale - 0.01) {
            BOOL prev = gInGlassOpt;
            gInGlassOpt = YES;
            setBackdropScaleDirect(bd, cap);
            gInGlassOpt = prev;
            gStatPureBlurClamps++;
            if (gLogEnabled && gStatPureBlurClamps <= 60) {
                glassLog("pureBlurScale %dx%d %.2f->%.2f",
                         (int)b.size.width, (int)b.size.height, curScale, cap);
            }
        } else if (gLogEnabled && gStatLayerDumps < 120) {
            gStatLayerDumps++;
            char ownerStr[256];
            describeLayerOwner(bd, ownerStr, sizeof(ownerStr));
            glassLog("pureBlurSkip %dx%d sc=%.2f %s",
                     (int)b.size.width, (int)b.size.height, curScale, ownerStr);
        }
    }
}

static double filterBlurRadius(id filter)
{
    if (!filter)
        return 0.0;
    @try {
        id br = [filter valueForKey:@"inputBlurRadius"];
        if ([br isKindOfClass:NSNumber.class])
            return ((NSNumber *)br).doubleValue;
    } @catch (__unused id e) {
    }
    return 0.0;
}

static BOOL trimGlassBackgroundFilter(id filter, LayerOwnerInfo owner)
{
    if (!filter || !origFilterSetVal)
        return NO;

    if (owner.isProtected) {
        setFilterOptMode(filter, FilterOptProtected);
        return NO;
    }

    int isSdf = (owner.isSdfBackdrop && !owner.isCoverSheetWin) ? 1 : 0;
    setFilterOptMode(filter, isSdf ? FilterOptSdf : FilterOptFrosted);
    gStatGlassFilters++;

    BOOL modified = NO;
    BOOL prev = gInGlassOpt;
    gInGlassOpt = YES;
    @try {
        double brVal = filterBlurRadius(filter);
        int doMipCut = glass_opt_should_collapse_glass_mips(brVal, isSdf);
        if (gLogEnabled && gStatGlassFilters <= 60) {
            id op0 = [filter valueForKey:@"inputBlurOpacity0"];
            id op1 = [filter valueForKey:@"inputBlurOpacity1"];
            id op2 = [filter valueForKey:@"inputBlurOpacity2"];
            double d0 = [op0 isKindOfClass:NSNumber.class] ? ((NSNumber *)op0).doubleValue : -1.0;
            double d1 = [op1 isKindOfClass:NSNumber.class] ? ((NSNumber *)op1).doubleValue : -1.0;
            double d2 = [op2 isKindOfClass:NSNumber.class] ? ((NSNumber *)op2).doubleValue : -1.0;
            glassLog("glassFilter#%u br=%.2f sdf=%d mip=%d op0=%.2f op1=%.2f op2=%.2f",
                     gStatGlassFilters, brVal, isSdf, doMipCut, d0, d1, d2);
        }
        if (gMipCutLevel > 0 && doMipCut) {
            if (gMipCutLevel >= 2) {
                id op1 = [filter valueForKey:@"inputBlurOpacity1"];
                if ([op1 isKindOfClass:NSNumber.class] && ((NSNumber *)op1).doubleValue > 1e-6) {
                    id op0 = [filter valueForKey:@"inputBlurOpacity0"];
                    double v0 = [op0 isKindOfClass:NSNumber.class] ? ((NSNumber *)op0).doubleValue : 0.0;
                    double folded = glass_opt_folded_blur_opacity0(v0, ((NSNumber *)op1).doubleValue);
                    if (folded > v0 + 1e-4) {
                        origFilterSetVal(filter, @selector(setValue:forKey:), @(folded), @"inputBlurOpacity0");
                    }
                    origFilterSetVal(filter, @selector(setValue:forKey:), @0, @"inputBlurOpacity1");
                    gStatMipCollapsed++;
                    modified = YES;
                }
            }
            static NSArray<NSString *> *hiMips = nil;
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                hiMips = @[ @"inputBlurOpacity2", @"inputBlurOpacity3", @"inputBlurOpacity4" ];
            });
            for (NSString *k in hiMips) {
                id cur = [filter valueForKey:k];
                if ([cur isKindOfClass:NSNumber.class] && ((NSNumber *)cur).doubleValue > 1e-6) {
                    origFilterSetVal(filter, @selector(setValue:forKey:), @0, k);
                    gStatMipCollapsed++;
                    modified = YES;
                }
            }
        }
        if (gRadiusCapOpt && gMaxBlurRadius > 0.0) {
            id br = [filter valueForKey:@"inputBlurRadius"];
            if ([br isKindOfClass:NSNumber.class]) {
                double r = ((NSNumber *)br).doubleValue;
                double capped = glass_opt_cap_blur_radius(r, gMaxBlurRadius);
                if (capped < r - 0.05) {
                    origFilterSetVal(filter, @selector(setValue:forKey:), @(capped), @"inputBlurRadius");
                    gStatRadiusCaps++;
                    modified = YES;
                }
            }
            id rop = [filter valueForKey:@"inputRingShadowOpacity"];
            id rbr = [filter valueForKey:@"inputRingShadowBlurRadius"];
            if ([rop isKindOfClass:NSNumber.class] && fabs(((NSNumber *)rop).doubleValue) < 1e-6 &&
                [rbr isKindOfClass:NSNumber.class] && fabs(((NSNumber *)rbr).doubleValue) > 1e-6) {
                origFilterSetVal(filter, @selector(setValue:forKey:), @0, @"inputRingShadowBlurRadius");
                gStatRingTrimmed++;
                modified = YES;
            }
        }
        if (gNoAberr) {
            static NSArray<NSString *> *aberrKeys = nil;
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                aberrKeys = @[ @"inputAberrationAmount", @"inputAberrationHeight", @"inputAberrationOffset" ];
            });
            for (NSString *k in aberrKeys) {
                id cur = [filter valueForKey:k];
                if ([cur isKindOfClass:NSNumber.class] && fabs(((NSNumber *)cur).doubleValue) > 1e-6) {
                    origFilterSetVal(filter, @selector(setValue:forKey:), @0, k);
                    modified = YES;
                }
            }
        }
        if (gNoBleed) {
            static NSArray<NSString *> *bleedKeys = nil;
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                bleedKeys = @[ @"inputBleedAmount", @"inputBleedOpacity", @"inputBleedBlurRadius", @"inputBleedHeight" ];
            });
            for (NSString *k in bleedKeys) {
                id cur = [filter valueForKey:k];
                if ([cur isKindOfClass:NSNumber.class] && fabs(((NSNumber *)cur).doubleValue) > 1e-6) {
                    origFilterSetVal(filter, @selector(setValue:forKey:), @0, k);
                    modified = YES;
                }
            }
        }
    } @catch (__unused id e) {
    }
    gInGlassOpt = prev;
    return modified;
}

static void inspectAndOptimizeFilters(CALayer *layer, NSArray *filters, BOOL recommitIfModified)
{
    if (!filters || filters.count == 0 || isTorchLayer(layer))
        return;

    BackdropKind kind = classifyFilters(filters);

    if (kind == BackdropKindGlassBg) {
        LayerOwnerInfo owner = inspectLayerOwner(layer);
        CGRect b = layer.bounds;
        if (gLogEnabled && gStatLayerDumps < 120) {
            gStatLayerDumps++;
            char ownerStr[256];
            describeLayerOwner(layer, ownerStr, sizeof(ownerStr));
            double sc = (gBackdropClass && [layer isKindOfClass:gBackdropClass]) ? getBackdropScale(layer) : -1.0;
            BOOL capOnly = (gBackdropClass && [layer isKindOfClass:gBackdropClass]) ? isBackdropCaptureOnly(layer) : NO;
            glassLog("layerGlass#%u cls=%s %.0fx%.0f sc=%.2f cap=%d br=%.2f prot=%d sdf=%d %s",
                     gStatLayerDumps, object_getClassName(layer), b.size.width, b.size.height, sc, (int)capOnly,
                     glassBackgroundBlurRadius(filters), (int)owner.isProtected, (int)owner.isSdfBackdrop, ownerStr);
        }
        /* Defer unattached 0x0 layers (e.g. Lock Screen clock before attaching to CSProminentTimeView)
         * until setBounds: or sweepAllWindows reveals their actual owner. */
        if (!owner.hasView && b.size.width < 1.0 && b.size.height < 1.0)
            return;
        BOOL modified = NO;
        for (id f in filters) {
            if (gFilterClass && ![f isKindOfClass:gFilterClass])
                continue;
            NSString *t = filterTypeOf(f);
            if (t && [t isEqualToString:@"glassBackground"]) {
                if (trimGlassBackgroundFilter(f, owner))
                    modified = YES;
            }
        }
        if (recommitIfModified && modified && origLayerSetFilters) {
            BOOL prev = gInGlassOpt;
            gInGlassOpt = YES;
            origLayerSetFilters(layer, @selector(setFilters:), filters);
            gInGlassOpt = prev;
        }
        if (gBackdropClass && [layer isKindOfClass:gBackdropClass]) {
            clampBackdropScaleForCurrentBounds(layer, BackdropKindGlassBg, b, filters);
        }
    } else if (kind == BackdropKindPureBlur && gPureBlurOpt && origFilterSetVal &&
               gBackdropClass && [layer isKindOfClass:gBackdropClass] && !isBackdropCaptureOnly(layer)) {
        if (gLogEnabled && gStatLayerDumps < 120 &&
            layer.bounds.size.width >= 32.0 && layer.bounds.size.height >= 32.0) {
            gStatLayerDumps++;
            char ownerStr[256];
            describeLayerOwner(layer, ownerStr, sizeof(ownerStr));
            CGRect b = layer.bounds;
            glassLog("layerBlur#%u cls=%s %.0fx%.0f sc=%.2f %s",
                     gStatLayerDumps, object_getClassName(layer), b.size.width, b.size.height,
                     getBackdropScale(layer), ownerStr);
        }
        BOOL prev = gInGlassOpt;
        gInGlassOpt = YES;
        BOOL modified = NO;
        for (id f in filters) {
            if (gFilterClass && ![f isKindOfClass:gFilterClass])
                continue;
            NSString *t = filterTypeOf(f);
            if (t && ([t isEqualToString:@"gaussianBlur"] || [t isEqualToString:@"variableBlur"])) {
                @try {
                    BOOL changed = NO;
                    id curQ = [f valueForKey:@"inputQuality"];
                    if (![curQ isKindOfClass:NSString.class] || ![((NSString *)curQ) isEqualToString:@"low"]) {
                        origFilterSetVal(f, @selector(setValue:forKey:), @"low", @"inputQuality");
                        changed = YES;
                    }
                    id curD = [f valueForKey:@"inputDither"];
                    if (![curD isKindOfClass:NSNumber.class] || ((NSNumber *)curD).boolValue) {
                        origFilterSetVal(f, @selector(setValue:forKey:), @NO, @"inputDither");
                        changed = YES;
                    }
                    if (changed) {
                        gStatPureBlurFilters++;
                        modified = YES;
                    }
                } @catch (__unused id e) {
                }
            }
        }
        if (recommitIfModified && modified && origLayerSetFilters) {
            origLayerSetFilters(layer, @selector(setFilters:), filters);
        }
        gInGlassOpt = prev;
        clampBackdropScaleForCurrentBounds(layer, BackdropKindPureBlur, layer.bounds, filters);
    }
}

/* ---- Plain fading container group-opacity FBO elimination ---- */
static void maybeDisableGroupOpacity(CALayer *layer)
{
    if (!gGroupOpOpt || !layer || gInGlassOpt)
        return;
    /* Only plain CALayer instances (never CABackdropLayer, CASDFLayer, CAShapeLayer, etc.). */
    if (object_getClass(layer) != gCaLayerClass)
        return;
    if (!layer.allowsGroupOpacity || layer.shouldRasterize || layer.mask || layer.compositingFilter)
        return;
    if (layer.filters.count > 0 || isTorchLayer(layer))
        return;
    NSArray<CALayer *> *subs = layer.sublayers;
    if (subs.count < 2)
        return;
    /* Skip any container that directly hosts a backdrop/SDF/blend-isolated child. */
    for (CALayer *sub in subs) {
        if ((gBackdropClass && [sub isKindOfClass:gBackdropClass]) ||
            (gSdfLayerClass && [sub isKindOfClass:gSdfLayerClass]) ||
            sub.compositingFilter != nil) {
            return;
        }
    }
    BOOL prev = gInGlassOpt;
    gInGlassOpt = YES;
    layer.allowsGroupOpacity = NO;
    gInGlassOpt = prev;
    gStatGroupOpDisabled++;
}

/* ---- Swizzled IMPs ---- */
static void hookFilterSetValue(id self, SEL _cmd, id value, NSString *key)
{
    if (!gInGlassOpt && key && [value isKindOfClass:NSNumber.class]) {
        /* Only enforce mip/radius/trim policy after the filter has been classified on a known
         * non-protected CALayer owner. Unattached filters (and protected Lock Screen clock
         * filters) pass through untouched so op0 folding and native clock glass stay intact. */
        int mode = filterOptModeOf(self);
        if (mode == FilterOptFrosted || mode == FilterOptSdf) {
            const char *k = key.UTF8String;
            int isSdf = (mode == FilterOptSdf) ? 1 : 0;
            if (gMipCutLevel > 0 && glass_opt_should_zero_blur_mip(k, gMipCutLevel)) {
                if (glass_opt_should_collapse_glass_mips(filterBlurRadius(self), isSdf)) {
                    double v = ((NSNumber *)value).doubleValue;
                    if (v > 1e-6) {
                        gStatMipCollapsed++;
                        origFilterSetVal(self, _cmd, @0, key);
                        return;
                    }
                }
            } else if (gRadiusCapOpt && gMaxBlurRadius > 0.0 && strcmp(k, "inputBlurRadius") == 0) {
                double r = ((NSNumber *)value).doubleValue;
                double capped = glass_opt_cap_blur_radius(r, gMaxBlurRadius);
                if (capped < r - 0.05) {
                    gStatRadiusCaps++;
                    origFilterSetVal(self, _cmd, @(capped), key);
                    return;
                }
            } else if (glass_opt_is_glass_trim_key(k, gNoAberr ? 1 : 0, gNoBleed ? 1 : 0)) {
                double v = ((NSNumber *)value).doubleValue;
                if (fabs(v) > 1e-6) {
                    origFilterSetVal(self, _cmd, @0, key);
                    return;
                }
            }
        }
    }
    origFilterSetVal(self, _cmd, value, key);
}

static void hookLayerSetValueForKeyPath(CALayer *self, SEL _cmd, id value, NSString *keyPath)
{
    if (!gInGlassOpt && keyPath && [value isKindOfClass:NSNumber.class]) {
        const char *kp = keyPath.UTF8String;
        if (strncmp(kp, "filters.", 8) == 0) {
            const char *lastDot = strrchr(kp + 8, '.');
            if (lastDot && lastDot[1] != '\0' && classifyFilters(self.filters) == BackdropKindGlassBg) {
                LayerOwnerInfo owner = inspectLayerOwner(self);
                if (!owner.isProtected) {
                    const char *leaf = lastDot + 1;
                    int isSdf = (owner.isSdfBackdrop && !owner.isCoverSheetWin) ? 1 : 0;
                    if (gMipCutLevel > 0 && glass_opt_should_zero_blur_mip(leaf, gMipCutLevel) &&
                        glass_opt_should_collapse_glass_mips(glassBackgroundBlurRadius(self.filters), isSdf)) {
                        if (((NSNumber *)value).doubleValue > 1e-6) {
                            gStatMipCollapsed++;
                            origLayerSetValKeyPath(self, _cmd, @0, keyPath);
                            return;
                        }
                    } else if (gRadiusCapOpt && gMaxBlurRadius > 0.0 &&
                               strcmp(leaf, "inputBlurRadius") == 0) {
                        double r = ((NSNumber *)value).doubleValue;
                        double capped = glass_opt_cap_blur_radius(r, gMaxBlurRadius);
                        if (capped < r - 0.05) {
                            gStatRadiusCaps++;
                            origLayerSetValKeyPath(self, _cmd, @(capped), keyPath);
                            return;
                        }
                    } else if (glass_opt_is_layer_filter_trim_keypath(kp, gNoAberr ? 1 : 0, gNoBleed ? 1 : 0)) {
                        if (fabs(((NSNumber *)value).doubleValue) > 1e-6) {
                            origLayerSetValKeyPath(self, _cmd, @0, keyPath);
                            return;
                        }
                    }
                }
            }
        }
    }
    origLayerSetValKeyPath(self, _cmd, value, keyPath);
}

static CAAnimation *glassOptZeroedAnimation(CAAnimation *anim)
{
    if ([anim isKindOfClass:CABasicAnimation.class]) {
        CABasicAnimation *zeroed = (CABasicAnimation *)[anim copy];
        zeroed.fromValue = @0;
        zeroed.toValue = @0;
        zeroed.byValue = nil;
        if ([zeroed isKindOfClass:CASpringAnimation.class]) {
            ((CASpringAnimation *)zeroed).initialVelocity = 0.0;
        }
        return zeroed;
    }
    if ([anim isKindOfClass:CAKeyframeAnimation.class]) {
        CAKeyframeAnimation *zeroed = (CAKeyframeAnimation *)[anim copy];
        NSArray *vals = zeroed.values;
        if (vals && vals.count > 0) {
            NSMutableArray *zvals = [NSMutableArray arrayWithCapacity:vals.count];
            for (id v in vals) {
                [zvals addObject:[v isKindOfClass:NSNumber.class] ? @0 : v];
            }
            zeroed.values = zvals;
            return zeroed;
        }
    }
    return nil;
}

static void hookLayerAddAnimation(CALayer *self, SEL _cmd, CAAnimation *anim, NSString *key)
{
    if (!gInGlassOpt && anim) {
        /* Cap the infinite 90 FPS cellular "searching-*" dot pulse in SBStatusBarWindow
         * (STUIStatusBarCellularSignalView, 3x3 pt layers) to ~5 Hz so an unregistered SIM
         * does not keep backboardd/GPU/KMS compositing full-screen at 90 FPS forever at idle. */
        if (gSbAnimCapOpt && gIsSpringBoard && key && [key hasPrefix:@"searching-"] &&
            anim.repeatCount > 100.0f &&
            self.bounds.size.width <= 12.0 && self.bounds.size.height <= 12.0 &&
            [anim respondsToSelector:@selector(setPreferredFrameRateRange:)]) {
            CAAnimation *paced = [anim copy];
            paced.preferredFrameRateRange = CAFrameRateRangeMake(4.0f, 6.0f, 5.0f);
            gStatSbAnimCapped++;
            origLayerAddAnim(self, _cmd, paced, key);
            return;
        }
        if ([anim isKindOfClass:CAPropertyAnimation.class]) {
            NSString *kp = ((CAPropertyAnimation *)anim).keyPath;
            if (kp) {
                const char *kpc = kp.UTF8String;
                if (gGroupOpOpt && strcmp(kpc, "opacity") == 0 && NSThread.isMainThread) {
                    maybeDisableGroupOpacity(self);
                } else if (strncmp(kpc, "filters.", 8) == 0 &&
                           classifyFilters(self.filters) == BackdropKindGlassBg) {
                    LayerOwnerInfo owner = inspectLayerOwner(self);
                    if (!owner.isProtected) {
                        const char *lastDot = strrchr(kpc + 8, '.');
                        int isSdf = (owner.isSdfBackdrop && !owner.isCoverSheetWin) ? 1 : 0;
                        if (lastDot && ((gMipCutLevel > 0 &&
                                         glass_opt_should_zero_blur_mip(lastDot + 1, gMipCutLevel) &&
                                         glass_opt_should_collapse_glass_mips(glassBackgroundBlurRadius(self.filters), isSdf)) ||
                                        glass_opt_is_layer_filter_trim_keypath(kpc, gNoAberr ? 1 : 0, gNoBleed ? 1 : 0))) {
                            /* Never drop a CAAnimation whose delegate tracks UIKit transition
                             * completion (e.g. UIViewAnimationState / UIViewPropertyAnimator /
                             * CCUIContentModuleContainerPresentationController): swallowing
                             * addAnimation:forKey: prevents animationDidStop:finished: from
                             * firing and leaves expanded Control Centre modules (such as the
                             * Brightness slider) stuck rejecting all touches. Submit a 0->0
                             * copy instead so the trimmed filter key stays pinned at 0 while
                             * Core Animation still delivers completion callbacks on schedule. */
                            CAAnimation *zeroed = glassOptZeroedAnimation(anim);
                            if (zeroed) {
                                origLayerAddAnim(self, _cmd, zeroed, key);
                                return;
                            }
                            if (anim.delegate == nil) {
                                return;
                            }
                        }
                    }
                }
            }
        } else if (gGroupOpOpt && [anim isKindOfClass:CAAnimationGroup.class] && NSThread.isMainThread) {
            maybeDisableGroupOpacity(self);
        }
    }
    origLayerAddAnim(self, _cmd, anim, key);
}

static void hookLayerSetOpacity(CALayer *self, SEL _cmd, float opacity)
{
    if (!gInGlassOpt && gGroupOpOpt && opacity > 0.001f && opacity < 0.999f && NSThread.isMainThread) {
        maybeDisableGroupOpacity(self);
    }
    origLayerSetOpacity(self, _cmd, opacity);
}

static void hookLayerSetFilters(CALayer *self, SEL _cmd, NSArray *filters)
{
    if (!gInGlassOpt && filters && filters.count > 0 && NSThread.isMainThread) {
        inspectAndOptimizeFilters(self, filters, NO);
    }
    origLayerSetFilters(self, _cmd, filters);
}

static double clampScaleForBackdrop(CALayer *bd, double scale)
{
    if (gInGlassOpt || scale <= 0.25 || !NSThread.isMainThread)
        return scale;
    if (isTorchLayer(bd) || isBackdropCaptureOnly(bd))
        return scale;
    CGRect b = bd.bounds;
    if (b.size.width < 32.0 || b.size.height < 32.0)
        return scale;

    NSArray *filters = bd.filters;
    BackdropKind kind = classifyFilters(filters);
    if (kind == BackdropKindGlassBg && gGlassScaleOpt) {
        LayerOwnerInfo owner = inspectLayerOwner(bd);
        if (owner.isProtected)
            return scale;
        double br = glassBackgroundBlurRadius(filters);
        int allowSdf = (gSdfScaleOpt && owner.isSdfBackdrop && !owner.isCoverSheetWin)
                           ? (owner.isControlCenterWin ? 2 : 1)
                           : 0;
        double cap = glass_opt_glass_scale_cap_ex(b.size.width, b.size.height, scale, br, allowSdf, gSdfScaleCap);
        if (cap < scale - 0.01) {
            gStatGlassScaleClamps++;
            return cap;
        }
    } else if (kind == BackdropKindPureBlur && gPureBlurOpt) {
        double cap = glass_opt_pure_blur_scale_cap(b.size.width, b.size.height, scale);
        if (cap < scale - 0.01) {
            gStatPureBlurClamps++;
            return cap;
        }
    }
    return scale;
}

static void hookBackdropSetScaleD(CALayer *self, SEL _cmd, double scale)
{
    double eff = clampScaleForBackdrop(self, scale);
    origBackdropSetScaleD(self, _cmd, eff);
}

static void hookBackdropSetScaleF(CALayer *self, SEL _cmd, float scale)
{
    float eff = (float)clampScaleForBackdrop(self, (double)scale);
    origBackdropSetScaleF(self, _cmd, eff);
}

static void hookBackdropSetBounds(CALayer *self, SEL _cmd, CGRect bounds)
{
    origBackdropSetBounds(self, _cmd, bounds);
    if (!gInGlassOpt && NSThread.isMainThread &&
        bounds.size.width >= 32.0 && bounds.size.height >= 32.0) {
        NSArray *filters = self.filters;
        BackdropKind kind = classifyFilters(filters);
        if (kind == BackdropKindGlassBg) {
            /* If this layer was deferred at setFilters: time (0x0 unattached), classify and
             * trim its filters now that bounds and owner are known. */
            BOOL needsTrim = NO;
            for (id f in filters) {
                NSString *t = filterTypeOf(f);
                if (t && [t isEqualToString:@"glassBackground"] && filterOptModeOf(f) == FilterOptUnknown) {
                    needsTrim = YES;
                    break;
                }
            }
            if (needsTrim) {
                inspectAndOptimizeFilters(self, filters, YES);
            } else if (getBackdropScale(self) > 0.25) {
                clampBackdropScaleForCurrentBounds(self, BackdropKindGlassBg, bounds, filters);
            }
        } else if (kind == BackdropKindPureBlur && getBackdropScale(self) > 0.25) {
            clampBackdropScaleForCurrentBounds(self, BackdropKindPureBlur, bounds, filters);
        }
    }
}

/* ---- Layer-tree sweep ---- */
static void sweepLayerTree(CALayer *layer)
{
    if (!layer)
        return;
    NSArray *filters = layer.filters;
    if (filters && filters.count > 0) {
        inspectAndOptimizeFilters(layer, filters, YES);
    }
    if (gSdfLayerClass && [layer isKindOfClass:gSdfLayerClass]) {
        maybeOptimizeSdfLayer(layer);
    }
    for (CALayer *sub in layer.sublayers) {
        sweepLayerTree(sub);
    }
}

static void sweepAllWindows(const char *reason)
{
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class])
            continue;
        for (UIWindow *win in ((UIWindowScene *)scene).windows) {
            sweepLayerTree(win.layer);
        }
    }
    glassLog("sweep(%s) proc=%s glass=%u gScale=%u mipCut=%u rCap=%u ring=%u grpOp=%u sdfCull=%u sbAnim=%u blurF=%u blurClamp=%u",
             reason, getprogname(), gStatGlassFilters, gStatGlassScaleClamps, gStatMipCollapsed,
             gStatRadiusCaps, gStatRingTrimmed, gStatGroupOpDisabled, gStatSdfCulled,
             gStatSbAnimCapped, gStatPureBlurFilters, gStatPureBlurClamps);
}

static void schedulePeriodicStats(int remaining)
{
    if (!gLogEnabled || remaining <= 0)
        return;
    glassAfter(20.0, ^{
        glassLog("stats proc=%s glass=%u gScale=%u mipCut=%u rCap=%u ring=%u grpOp=%u sdfCull=%u sbAnim=%u blurF=%u blurClamp=%u",
                 getprogname(), gStatGlassFilters, gStatGlassScaleClamps, gStatMipCollapsed,
                 gStatRadiusCaps, gStatRingTrimmed, gStatGroupOpDisabled, gStatSdfCulled,
                 gStatSbAnimCapped, gStatPureBlurFilters, gStatPureBlurClamps);
        schedulePeriodicStats(remaining - 1);
    });
}

static BOOL swizzleInstance(Class cls, const char *selName, IMP replacement, IMP *origOut)
{
    if (!cls || !selName)
        return NO;
    SEL sel = sel_registerName(selName);
    Method m = class_getInstanceMethod(cls, sel);
    if (!m)
        return NO;
    if (origOut)
        *origOut = method_getImplementation(m);
    const char *types = method_getTypeEncoding(m);
    if (!class_addMethod(cls, sel, replacement, types))
        method_setImplementation(m, replacement);
    return YES;
}

__attribute__((constructor))
static void initializeGlassOpt(void)
{
    @autoreleasepool {
        if (envDisabled("ONEIOS_GLASS_OPT", "/private/var/db/glass-opt.off"))
            return;

        const char *prog = getprogname();
        gIsSpringBoard = (prog && strcmp(prog, "SpringBoard") == 0);

        const char *logEnv = getenv("ONEIOS_GLASS_LOG");
        if (logEnv && strcmp(logEnv, "1") == 0)
            gLogEnabled = YES;

        if (checkSpringBoardBootGuard())
            return;

        gGlassScaleOpt = !envDisabled("ONEIOS_GLASS_SCALE", "/private/var/db/glass-scale.off");
        gSdfScaleOpt = !envDisabled("ONEIOS_GLASS_HOME_SCALE", "/private/var/db/glass-home-scale.off");
        gSdfScaleCap = envDouble("ONEIOS_GLASS_HOME_SCALE", 0.25, 0.20, 1.0);
        gSdfCullOpt = !envDisabled("ONEIOS_GLASS_SDF_CULL", "/private/var/db/glass-sdf-cull.off");
        gSbAnimCapOpt = !envDisabled("ONEIOS_GLASS_SB_ANIM", "/private/var/db/glass-sb-anim.off");
        gRadiusCapOpt = !envDisabled("ONEIOS_GLASS_RADIUS", "/private/var/db/glass-radius.off");
        gPureBlurOpt = !envDisabled("ONEIOS_GLASS_BLUR", "/private/var/db/glass-blur.off");
        gGroupOpOpt = !envDisabled("ONEIOS_GLASS_GROUP_OP", "/private/var/db/glass-group-op.off");
        gNoAberr = !envDisabled("ONEIOS_GLASS_NO_ABERR", "/private/var/db/glass-aberr.off");
        gNoBleed = !envDisabled("ONEIOS_GLASS_NO_BLEED", "/private/var/db/glass-bleed.off");
        gMipCutLevel = envDisabled("ONEIOS_GLASS_MIP_CUT", "/private/var/db/glass-mip.off")
                           ? 0
                           : envInt("ONEIOS_GLASS_MIP_CUT", 2, 0, 2);
        gMaxBlurRadius = envDouble("ONEIOS_GLASS_MAX_BLUR", 3.0, 0.0, 20.0);
        if (gMaxBlurRadius <= 0.0)
            gRadiusCapOpt = NO;

        gCaLayerClass = CALayer.class;
        gBackdropClass = objc_getClass("CABackdropLayer");
        gSdfLayerClass = objc_getClass("CASDFLayer");
        gFilterClass = objc_getClass("CAFilter");
        if (!gFilterClass) {
            glassLog("glass-opt v5: CAFilter not found in %s; skipping", prog ? prog : "?");
            return;
        }

        gFilterTypeSel = sel_registerName("type");
        if (gBackdropClass) {
            gSetScale = resolveSetter(gBackdropClass, "setScale:");
            gGetScale = resolveGetter(gBackdropClass, "scale");
            gGetCaptureOnly = resolveGetter(gBackdropClass, "captureOnly");
        }
        if (gSdfLayerClass) {
            gSetSdfCull = resolveSetter(gSdfLayerClass, "setExperimentalCulling:");
            gGetSdfCull = resolveGetter(gSdfLayerClass, "experimentalCulling");
        }

        BOOL gotFilterVal = swizzleInstance(gFilterClass, "setValue:forKey:",
                                            (IMP)hookFilterSetValue, (IMP *)&origFilterSetVal);
        BOOL gotLayerKP = swizzleInstance(gCaLayerClass, "setValue:forKeyPath:",
                                          (IMP)hookLayerSetValueForKeyPath, (IMP *)&origLayerSetValKeyPath);
        BOOL gotLayerFilters = swizzleInstance(gCaLayerClass, "setFilters:",
                                               (IMP)hookLayerSetFilters, (IMP *)&origLayerSetFilters);
        BOOL gotLayerAnim = swizzleInstance(gCaLayerClass, "addAnimation:forKey:",
                                            (IMP)hookLayerAddAnimation, (IMP *)&origLayerAddAnim);
        BOOL gotOpacity = NO;
        if (gGroupOpOpt) {
            gotOpacity = swizzleInstance(gCaLayerClass, "setOpacity:",
                                         (IMP)hookLayerSetOpacity, (IMP *)&origLayerSetOpacity);
        }
        BOOL gotSdfEff = NO;
        BOOL gotSdfBnd = NO;
        if (gSdfCullOpt && gSdfLayerClass) {
            gotSdfEff = swizzleInstance(gSdfLayerClass, "setEffect:",
                                        (IMP)hookSdfSetEffect, (IMP *)&origSdfSetEffect);
            gotSdfBnd = swizzleInstance(gSdfLayerClass, "setBounds:",
                                        (IMP)hookSdfSetBounds, (IMP *)&origSdfSetBounds);
        }

        BOOL gotScale = NO;
        BOOL gotBounds = NO;
        if (gBackdropClass && (gGlassScaleOpt || gPureBlurOpt)) {
            if (gSetScale.kind == ArgDouble) {
                gotScale = swizzleInstance(gBackdropClass, "setScale:",
                                           (IMP)hookBackdropSetScaleD, (IMP *)&origBackdropSetScaleD);
            } else if (gSetScale.kind == ArgFloat) {
                gotScale = swizzleInstance(gBackdropClass, "setScale:",
                                           (IMP)hookBackdropSetScaleF, (IMP *)&origBackdropSetScaleF);
            }
            gotBounds = swizzleInstance(gBackdropClass, "setBounds:",
                                        (IMP)hookBackdropSetBounds, (IMP *)&origBackdropSetBounds);
        }

        glassLog("glass-opt v12 init proc=%s sb=%d hooks(fval=%d lkp=%d lfilt=%d lanim=%d op=%d scale=%d bounds=%d sdf=%d/%d) "
                 "cfg(gScale=%d sdfScale=%d(%.2f) sdfCull=%d sbAnim=%d mipCut=%d maxBlur=%.1f grpOp=%d blur=%d)",
                 prog ? prog : "?", (int)gIsSpringBoard,
                 gotFilterVal, gotLayerKP, gotLayerFilters, gotLayerAnim, gotOpacity, gotScale, gotBounds,
                 gotSdfEff, gotSdfBnd,
                 (int)gGlassScaleOpt, (int)gSdfScaleOpt, gSdfScaleCap, (int)gSdfCullOpt,
                 (int)gSbAnimCapOpt,
                 gMipCutLevel, gMaxBlurRadius, (int)gGroupOpOpt, (int)gPureBlurOpt);

        glassAfter(gIsSpringBoard ? 6.0 : 1.5, ^{
            sweepAllWindows("initial");
        });
        if (gLogEnabled) {
            schedulePeriodicStats(12);
        }
    }
}
