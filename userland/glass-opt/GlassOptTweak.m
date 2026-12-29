/* SPDX-License-Identifier: MIT */
/*
 * GlassOptTweak.m — Glitch-free system-wide Liquid Glass ("Solarium") GPU pass-cutter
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
static BOOL gRadiusCapOpt = YES;
static BOOL gPureBlurOpt = YES;
static BOOL gGroupOpOpt = YES;
static BOOL gNoAberr = YES;
static BOOL gNoBleed = YES;
static BOOL gIsSpringBoard = NO;
static BOOL gLogEnabled = NO;
static int gMipCutLevel = 2;         /* 0=off, 1=drop mip 2..4, 2=drop mip 1..4 (1-level blur) */
static double gMaxBlurRadius = 3.0;  /* drops 15/23/27-tap narrow_blur down to 7/11-tap */

/* ---- Stats & logging ---- */
static int gLogFd = -1;
static unsigned gStatGlassFilters = 0;
static unsigned gStatGlassScaleClamps = 0;
static unsigned gStatMipCollapsed = 0;
static unsigned gStatRadiusCaps = 0;
static unsigned gStatRingTrimmed = 0;
static unsigned gStatGroupOpDisabled = 0;
static unsigned gStatPureBlurFilters = 0;
static unsigned gStatPureBlurClamps = 0;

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

static FilterSetValFn origFilterSetVal;
static LayerSetValKeyPathFn origLayerSetValKeyPath;
static LayerSetFiltersFn origLayerSetFilters;
static LayerAddAnimFn origLayerAddAnim;
static LayerSetOpacityFn origLayerSetOpacity;
static SetScaleDoubleFn origBackdropSetScaleD;
static SetScaleFloatFn origBackdropSetScaleF;
static SetBoundsFn origBackdropSetBounds;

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
        double br = glassBackgroundBlurRadius(filters);
        cap = glass_opt_glass_scale_cap(b.size.width, b.size.height, curScale, br);
        if (cap < curScale - 0.01) {
            BOOL prev = gInGlassOpt;
            gInGlassOpt = YES;
            setBackdropScaleDirect(bd, cap);
            gInGlassOpt = prev;
            gStatGlassScaleClamps++;
            if (gLogEnabled && gIsSpringBoard && gStatGlassScaleClamps <= 40) {
                glassLog("glassScale %dx%d %.2f->%.2f br=%.2f",
                         (int)b.size.width, (int)b.size.height, curScale, cap, br);
            }
        }
    } else if (kind == BackdropKindPureBlur && gPureBlurOpt) {
        cap = glass_opt_pure_blur_scale_cap(b.size.width, b.size.height, curScale);
        if (cap < curScale - 0.01) {
            BOOL prev = gInGlassOpt;
            gInGlassOpt = YES;
            setBackdropScaleDirect(bd, cap);
            gInGlassOpt = prev;
            gStatPureBlurClamps++;
            if (gLogEnabled && gIsSpringBoard && gStatPureBlurClamps <= 40) {
                glassLog("pureBlurScale %dx%d %.2f->%.2f",
                         (int)b.size.width, (int)b.size.height, curScale, cap);
            }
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

static void trimGlassBackgroundFilter(id filter)
{
    if (!filter || !origFilterSetVal)
        return;
    gStatGlassFilters++;

    BOOL prev = gInGlassOpt;
    gInGlassOpt = YES;
    @try {
        double brVal = filterBlurRadius(filter);
        int isFrosted = glass_opt_is_frosted_glass(brVal);
        if (gLogEnabled && gIsSpringBoard && gStatGlassFilters <= 40) {
            id op0 = [filter valueForKey:@"inputBlurOpacity0"];
            id op1 = [filter valueForKey:@"inputBlurOpacity1"];
            id op2 = [filter valueForKey:@"inputBlurOpacity2"];
            double d0 = [op0 isKindOfClass:NSNumber.class] ? ((NSNumber *)op0).doubleValue : -1.0;
            double d1 = [op1 isKindOfClass:NSNumber.class] ? ((NSNumber *)op1).doubleValue : -1.0;
            double d2 = [op2 isKindOfClass:NSNumber.class] ? ((NSNumber *)op2).doubleValue : -1.0;
            glassLog("glassFilter#%u br=%.2f frosted=%d op0=%.2f op1=%.2f op2=%.2f",
                     gStatGlassFilters, brVal, isFrosted, d0, d1, d2);
        }
        if (gMipCutLevel > 0 && isFrosted) {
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
                }
            }
            id rop = [filter valueForKey:@"inputRingShadowOpacity"];
            id rbr = [filter valueForKey:@"inputRingShadowBlurRadius"];
            if ([rop isKindOfClass:NSNumber.class] && fabs(((NSNumber *)rop).doubleValue) < 1e-6 &&
                [rbr isKindOfClass:NSNumber.class] && fabs(((NSNumber *)rbr).doubleValue) > 1e-6) {
                origFilterSetVal(filter, @selector(setValue:forKey:), @0, @"inputRingShadowBlurRadius");
                gStatRingTrimmed++;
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
                }
            }
        }
    } @catch (__unused id e) {
    }
    gInGlassOpt = prev;
}

static void inspectAndOptimizeFilters(CALayer *layer, NSArray *filters)
{
    if (!filters || filters.count == 0 || isTorchLayer(layer))
        return;

    BackdropKind kind = classifyFilters(filters);

    if (kind == BackdropKindGlassBg) {
        for (id f in filters) {
            if (gFilterClass && ![f isKindOfClass:gFilterClass])
                continue;
            NSString *t = filterTypeOf(f);
            if (t && [t isEqualToString:@"glassBackground"]) {
                trimGlassBackgroundFilter(f);
            }
        }
        if (gBackdropClass && [layer isKindOfClass:gBackdropClass]) {
            clampBackdropScaleForCurrentBounds(layer, BackdropKindGlassBg, layer.bounds, filters);
        }
    } else if (kind == BackdropKindPureBlur && gPureBlurOpt && origFilterSetVal &&
               gBackdropClass && [layer isKindOfClass:gBackdropClass] && !isBackdropCaptureOnly(layer)) {
        BOOL prev = gInGlassOpt;
        gInGlassOpt = YES;
        for (id f in filters) {
            if (gFilterClass && ![f isKindOfClass:gFilterClass])
                continue;
            NSString *t = filterTypeOf(f);
            if (t && ([t isEqualToString:@"gaussianBlur"] || [t isEqualToString:@"variableBlur"])) {
                @try {
                    origFilterSetVal(f, @selector(setValue:forKey:), @"low", @"inputQuality");
                    origFilterSetVal(f, @selector(setValue:forKey:), @NO, @"inputDither");
                    gStatPureBlurFilters++;
                } @catch (__unused id e) {
                }
            }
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
        const char *k = key.UTF8String;
        if (gMipCutLevel > 0 && glass_opt_should_zero_blur_mip(k, gMipCutLevel)) {
            NSString *t = filterTypeOf(self);
            if (t && [t isEqualToString:@"glassBackground"] &&
                glass_opt_is_frosted_glass(filterBlurRadius(self))) {
                double v = ((NSNumber *)value).doubleValue;
                if (v > 1e-6) {
                    gStatMipCollapsed++;
                    origFilterSetVal(self, _cmd, @0, key);
                    return;
                }
            }
        } else if (gRadiusCapOpt && gMaxBlurRadius > 0.0 && strcmp(k, "inputBlurRadius") == 0) {
            NSString *t = filterTypeOf(self);
            if (t && [t isEqualToString:@"glassBackground"]) {
                double r = ((NSNumber *)value).doubleValue;
                double capped = glass_opt_cap_blur_radius(r, gMaxBlurRadius);
                if (capped < r - 0.05) {
                    gStatRadiusCaps++;
                    origFilterSetVal(self, _cmd, @(capped), key);
                    return;
                }
            }
        } else if (glass_opt_is_glass_trim_key(k, gNoAberr ? 1 : 0, gNoBleed ? 1 : 0)) {
            NSString *t = filterTypeOf(self);
            if (t && glass_opt_should_zero_filter_key(t.UTF8String, k, gNoAberr ? 1 : 0, gNoBleed ? 1 : 0)) {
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
            if (lastDot && lastDot[1] != '\0') {
                const char *leaf = lastDot + 1;
                if (gMipCutLevel > 0 && glass_opt_should_zero_blur_mip(leaf, gMipCutLevel) &&
                    classifyFilters(self.filters) == BackdropKindGlassBg &&
                    glass_opt_is_frosted_glass(glassBackgroundBlurRadius(self.filters))) {
                    if (((NSNumber *)value).doubleValue > 1e-6) {
                        gStatMipCollapsed++;
                        origLayerSetValKeyPath(self, _cmd, @0, keyPath);
                        return;
                    }
                } else if (gRadiusCapOpt && gMaxBlurRadius > 0.0 &&
                           strcmp(leaf, "inputBlurRadius") == 0 &&
                           classifyFilters(self.filters) == BackdropKindGlassBg) {
                    double r = ((NSNumber *)value).doubleValue;
                    double capped = glass_opt_cap_blur_radius(r, gMaxBlurRadius);
                    if (capped < r - 0.05) {
                        gStatRadiusCaps++;
                        origLayerSetValKeyPath(self, _cmd, @(capped), keyPath);
                        return;
                    }
                } else if (glass_opt_is_layer_filter_trim_keypath(kp, gNoAberr ? 1 : 0, gNoBleed ? 1 : 0) &&
                           classifyFilters(self.filters) == BackdropKindGlassBg) {
                    if (fabs(((NSNumber *)value).doubleValue) > 1e-6) {
                        origLayerSetValKeyPath(self, _cmd, @0, keyPath);
                        return;
                    }
                }
            }
        }
    }
    origLayerSetValKeyPath(self, _cmd, value, keyPath);
}

static void hookLayerAddAnimation(CALayer *self, SEL _cmd, CAAnimation *anim, NSString *key)
{
    if (!gInGlassOpt && anim) {
        if ([anim isKindOfClass:CAPropertyAnimation.class]) {
            NSString *kp = ((CAPropertyAnimation *)anim).keyPath;
            if (kp) {
                const char *kpc = kp.UTF8String;
                if (gGroupOpOpt && strcmp(kpc, "opacity") == 0 && NSThread.isMainThread) {
                    maybeDisableGroupOpacity(self);
                } else if (strncmp(kpc, "filters.", 8) == 0 &&
                           classifyFilters(self.filters) == BackdropKindGlassBg) {
                    const char *lastDot = strrchr(kpc + 8, '.');
                    if (lastDot && ((gMipCutLevel > 0 &&
                                     glass_opt_should_zero_blur_mip(lastDot + 1, gMipCutLevel) &&
                                     glass_opt_is_frosted_glass(glassBackgroundBlurRadius(self.filters))) ||
                                    glass_opt_is_layer_filter_trim_keypath(kpc, gNoAberr ? 1 : 0, gNoBleed ? 1 : 0))) {
                        return;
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
    if (gGroupOpOpt && !gInGlassOpt && opacity > 0.001f && opacity < 0.999f && NSThread.isMainThread) {
        maybeDisableGroupOpacity(self);
    }
    origLayerSetOpacity(self, _cmd, opacity);
}

static void hookLayerSetFilters(CALayer *self, SEL _cmd, NSArray *filters)
{
    if (!gInGlassOpt && filters && filters.count > 0 && NSThread.isMainThread) {
        inspectAndOptimizeFilters(self, filters);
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
        double br = glassBackgroundBlurRadius(filters);
        double cap = glass_opt_glass_scale_cap(b.size.width, b.size.height, scale, br);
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
        bounds.size.width >= 32.0 && bounds.size.height >= 32.0 &&
        getBackdropScale(self) > 0.25) {
        NSArray *filters = self.filters;
        BackdropKind kind = classifyFilters(filters);
        if (kind == BackdropKindGlassBg || kind == BackdropKindPureBlur) {
            clampBackdropScaleForCurrentBounds(self, kind, bounds, filters);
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
        inspectAndOptimizeFilters(layer, filters);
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
    glassLog("sweep(%s) proc=%s glass=%u gScale=%u mipCut=%u rCap=%u ring=%u grpOp=%u blurF=%u blurClamp=%u",
             reason, getprogname(), gStatGlassFilters, gStatGlassScaleClamps, gStatMipCollapsed,
             gStatRadiusCaps, gStatRingTrimmed, gStatGroupOpDisabled, gStatPureBlurFilters, gStatPureBlurClamps);
}

static void schedulePeriodicStats(int remaining)
{
    if (!gLogEnabled || remaining <= 0)
        return;
    glassAfter(20.0, ^{
        glassLog("stats proc=%s glass=%u gScale=%u mipCut=%u rCap=%u ring=%u grpOp=%u blurF=%u blurClamp=%u",
                 getprogname(), gStatGlassFilters, gStatGlassScaleClamps, gStatMipCollapsed,
                 gStatRadiusCaps, gStatRingTrimmed, gStatGroupOpDisabled, gStatPureBlurFilters, gStatPureBlurClamps);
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

        glassLog("glass-opt v5 init proc=%s sb=%d hooks(fval=%d lkp=%d lfilt=%d lanim=%d op=%d scale=%d bounds=%d) "
                 "cfg(gScale=%d mipCut=%d maxBlur=%.1f grpOp=%d blur=%d)",
                 prog ? prog : "?", (int)gIsSpringBoard,
                 gotFilterVal, gotLayerKP, gotLayerFilters, gotLayerAnim, gotOpacity, gotScale, gotBounds,
                 (int)gGlassScaleOpt, gMipCutLevel, gMaxBlurRadius, (int)gGroupOpOpt, (int)gPureBlurOpt);

        glassAfter(gIsSpringBoard ? 6.0 : 1.5, ^{
            sweepAllWindows("initial");
        });
        if (gLogEnabled) {
            schedulePeriodicStats(12);
        }
    }
}
