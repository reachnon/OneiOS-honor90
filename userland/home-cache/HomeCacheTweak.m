/* SPDX-License-Identifier: MIT */
/*
 * HomeCacheTweak.m — SpringBoard performance & anti-eviction dylib for Honor 90 (iOS 27.2.1).
 *
 * v21 (SpringBoardHome + Control Centre + App Library/Today/Switcher + Idle & Torch):
 *   1. Home / Dock / Today View / App Library anti-eviction:
 *      - Keeps Home pages, Dock, and Today View at cellVisibility=0 (All) and Home/Dock/Today
 *        (once warmed) at contentVisibility=0 (Normal) with settled prefetching enabled.
 *      - Keeps already-populated App Library pod lists (_SBHLibraryPodIconListView and
 *        populated SBHLibraryCategoryPodIconListView cells) alive across Home Page 1 <-> 2
 *        swipes without touching boot init or contentVisibility (eliminates the 64 ms
 *        SBHLibraryCategoryPodIconView recycle hitch while preserving category group taps).
 *      - Maps Home/Dock contentVisibility=1 (Occluded) -> 0, keeps Home Screen Liquid Glass
 *        alive across app-launch hidden transitions (UIView -_invalidateBackgroundForVisibilityChange
 *        inside hidden SBIconContentView), and sets _setInvisibilitySuppressesGlass:2 on
 *        SBControlCenterWindow and its CCUIIconListView pages so closing Control Centre keeps
 *        all 27 tile GlassGroupLayerViews alive (CC close rmV 358->42, CC open addV 214->2,
 *        open turn 195 ms->53 ms, zero idle GPU cost).
 *   2. Control Centre status bar reuse, deferred makeKeyAndVisible & boot pre-warm:
 *      - Reuses portrait CCUIStatusBar and STUIStatusBar_Wrapper instances across openings
 *        and defers SBControlCenterWindow makeKeyAndVisible by 1.2 s so first-frame
 *        presentation skips keyboard/responder machinery.
 *      - Keeps CCUIIconListView pages (Favorites / Media / Connectivity) populated at
 *        cellVisibility=0 with no-op setContentVisibility: short-circuited and boot pre-warmed.
 *      - Boot-time Control Centre module pre-warm (boot + 11 s, 150 ms stagger while hidden).
 *      - Settled Control Centre backdrop freeze & shared grouping (cc-bg + cc-bd-group):
 *        captures physical display pixels via kCASnapshotModeExcludeContextList, downsamples
 *        2x to 400x888, applies vImage blur + exact runtime CAColorMatrix off-main-thread,
 *        and mounts an opaque static CALayer at SBControlCenterWindow.layer[0] (stationary in
 *        screen coordinates so it never slides up with CCUIOverlayBackgroundView) togethe
 *        with one shared captureOnly CABackdropLayer (scale=0.25, groupName="oneios.cc.bg")
 *        grouping all 27 CC grid glass backdrops into 1 capture/frame. Thaws the static pic
 *        immediately on bottom-edge dismiss touch-down or wgt<0.999 so native 0.25x
 *        MTMaterialView handles close unblur smoothly with zero slide-up and zero tile
 *        flicker, and resets stale dismiss transforms on off-screen CC pages so Connectivity
 *        never drifts vertically.
 *   3. Home Screen App Switcher / App-Close backdrop cache (hs-bg, opt-in via ONEIOS_HOME_CACHE_HS_BG=1):
 *      Disabled by default so App Switcher and App Close use the live native 0.25x blurred
 *      SBHomeScreenBackdropView (never stale or shifted after preceding transitions).
 *   4. App Library / Today View / Spotlight blur optimizations:
 *      - Clamps MTMaterialLayer setScale: (>0.25 -> 0.25 for full-screen >=380x700, 16x fewe
 *        blur pixels; >0.50 -> 0.50 for frosted pods >=120x120 when POD_BLUR=1, 4x fewer pixels).
 *      - Covers SBSearchBackdropView on bare Home with an opaque static CALayer rendered via
 *        CARenderServerSnapshot (logical WxH IncludeContextList) + vImageBoxConvolve_ARGB8888,
 *        rejecting pure-black frames, pre-warming reliably on SBCoverSheetWindow unlock, and
 *        auto-invalidating on UIUserInterfaceStyle / time / wallpaper / CoverSheet changes (with
 *        non-destructive 10-minute background refresh instead of destructive TTL expiry).
 *   5. Idle CPU & thermal cuts:
 *      - Disables Home Screen parallax (_UIMotionEffectEngine -_shouldGenerateUpdates -> NO).
 *      - Switches Clock app icon from 90 Hz sweep to 1 Hz tick (sweepsSecondHand -> NO).
 *   6. Boot-time off-screen Today View pre-warm (boot + 15 s, 5 s settled) + widget VC keep-warm.
 *   7. Dynamic Island Flashlight CAPackage GPU optimization:
 *      Caps the animating 2796x3472 container's rasterizationScale to 0.70 (1:1 at @2x, ~2x
 *      fewer FBO pixels while preserving overlayBlendMode/plusL isolation), downscales the
 *      full-res variableBlur (1182x1067 @ 1.0 -> 0.25) and bloom CABackdropLayers (1.0 -> 0.35),
 *      and switches stacked gaussianBlur filters to low quality / no dither inside
 *      Flashlight-Dynamic.ca & Flashlight-Leading-Expanded-D83.ca.
 *   8. Boot-loop safety guard: 2 consecutive SpringBoard starts ending within 40 s auto-disable
 *      all hooks on the next start; counter resets cleanly after 40 s of uptime.
 *
 * Environment / rollback controls (forwarded by ikernel):
 *   ONEIOS_HOME_CACHE_MODE=0..3     Home/Dock/Today anti-eviction mode (default: 3)
 *   ONEIOS_HOME_CACHE_CC=0          disable Control Centre module pre-warm
 *   ONEIOS_HOME_CACHE_CC_LIST=0     disable CCUIIconListView anti-eviction & 3-page boot pre-warm
 *   ONEIOS_HOME_CACHE_CC_BG=0       disable settled Control Centre opaque backdrop freeze
 *   ONEIOS_HOME_CACHE_CC_BD_GROUP=0 disable shared Control Centre captureOnly backdrop grouping
 *   ONEIOS_HOME_CACHE_CC_BARS=0     disable Control Centre status bar reuse & deferred key window
 *   ONEIOS_HOME_CACHE_BLUR=0        disable full-screen MTMaterialLayer/CABackdropLayer 0.25 cap
 *   ONEIOS_HOME_CACHE_POD_BLUR=0    disable medium/pod blurred layer 0.50 scale cap
 *   ONEIOS_HOME_CACHE_LB_FREEZE=0   disable settled SBSearchBackdropView static opaque freeze
 *   ONEIOS_HOME_CACHE_LB_SLIDE=0    disable interactive cached-wallpaper blur fade on Today/AppLib
 *   ONEIOS_HOME_CACHE_HOME_OCC=0    disable Home/Dock occluded (vis=1 -> 0) anti-eviction
 *   ONEIOS_HOME_CACHE_HS_BG=0       disable SBHomeScreenBackdropView App Switcher / App-Close cache
 *   ONEIOS_HOME_CACHE_GLASS_KEEP=0  disable Home Screen Liquid Glass retention across app launches
 *   ONEIOS_HOME_CACHE_APPLIB_KEEP=0 disable App Library pod cell anti-eviction
 *   ONEIOS_HOME_CACHE_IDLE=0        disable parallax-off & Clock 1 Hz tick
 *   ONEIOS_HOME_CACHE_TODAY_WARM=0  disable boot+15s off-screen Today View pre-warm
 *   ONEIOS_HOME_CACHE_TODAY_KEEP=0  disable Today View contentVisibility keep-warm
 *   ONEIOS_HOME_CACHE_TODAY_VC=0    disable Today View widget VC keep-appeared optimization
 *   ONEIOS_HOME_CACHE_TORCH=0       disable Dynamic Island Flashlight CAPackage GPU optimization
 *   ONEIOS_HOME_CACHE_LOG=1         enable diagnostic log at /tmp/oneios-home-cache.log
 *
 * File rollback switches (instant, no rebuild):
 *   /private/var/db/oneios-home-cache.off   disable entire dylib
 *   /private/var/db/hc-cc.off               disable CC module pre-warm
 *   /private/var/db/hc-cc-list.off          disable CCUIIconListView anti-eviction & pre-warm
 *   /private/var/db/hc-cc-bg.off            disable settled CC opaque backdrop freeze
 *   /private/var/db/hc-cc-bd-group.off      disable shared CC captureOnly backdrop grouping
 *   /private/var/db/ccb.off                 disable CC status bar reuse & deferred key window
 *   /private/var/db/hc-blur.off             disable MTMaterialLayer scale cap
 *   /private/var/db/lb.off                  disable settled SBSearchBackdropView freeze
 *   /private/var/db/lb-slide.off            disable interactive cached-wallpaper blur fade
 *   /private/var/db/hc-home-occ.off         disable Home/Dock occluded anti-eviction
 *   /private/var/db/hc-hs-bg.off            disable SBHomeScreenBackdropView App Switcher / App-Close cache
 *   /private/var/db/hc-glass-keep.off       disable Home Screen Liquid Glass retention
 *   /private/var/db/hc-applib-keep.off      disable App Library pod cell anti-eviction
 *   /private/var/db/hc-idle.off             disable parallax-off & Clock 1 Hz tick
 *   /private/var/db/hc-today-warm.off       disable Today View boot pre-warm
 *   /private/var/db/hc-torch.off            disable Dynamic Island Flashlight optimization
 */

#import <Accelerate/Accelerate.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>
#import <QuartzCore/QuartzCore.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <dlfcn.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ---- Global configuration & logging ---- */
static int gMode = 3;
static BOOL gCcEnabled = YES;
static BOOL gCcBarsEnabled = YES;
static BOOL gBlurEnabled = YES;
static BOOL gPodBlurEnabled = YES;
static BOOL gLbFreezeEnabled = YES;
static BOOL gLbSlideEnabled = YES;
static BOOL gIdleEnabled = YES;
static BOOL gTodayWarmEnabled = YES;
static BOOL gTodayKeepWarm = YES;
static BOOL gTodayVcKeepWarm = YES;
static BOOL gAppLibKeepWarm = YES;
static BOOL gCcListKeepWarm = YES;
static BOOL gCcBgFreezeEnabled = YES;
static BOOL gCcBdGroupEnabled = YES;
static BOOL gHomeOccKeepWarm = YES;
static BOOL gHsBgEnabled = NO;
static BOOL gGlassKeepEnabled = YES;
static BOOL gSbReady = NO;
static BOOL gTodayReady = NO;
static BOOL gTodayLatching = NO;
static BOOL gTorchEnabled = YES;

static int gLogFd = -1;
static int gLogEnabled = 0;
static int gVisLogs = 0;
static int gCellLogs = 0;

static void hcLog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void hcLog(const char *fmt, ...)
{
    if (!gLogEnabled)
        return;
    if (gLogFd < 0) {
        gLogFd = open("/tmp/oneios-home-cache.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    if (gLogFd < 0)
        return;
    char buf[768];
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

static double hcNow(void);
static Method checkedClassMethodN(Class cls, SEL sel, const char *retEnc, unsigned int wantArgs);
static void installMethod(Class cls, SEL sel, Method m, IMP replacement);
static BOOL hookInstanceMethod(Class cls, const char *selName, IMP replacement, IMP *origOut);

typedef void (*VcBeginAppearFn)(id, SEL, BOOL, BOOL);
typedef void (*VcVoidFn)(id, SEL);
typedef void (*CcWinSetHiddenFn)(id, SEL, BOOL);
typedef void (*CcWinSendEventFn)(id, SEL, UIEvent *);
static CcWinSetHiddenFn origCcWinSetHidden;
static CcWinSendEventFn origCcWinSendEvent;
static CcWinSetHiddenFn origCsWinSetHidden;
static void hookCcWinSetHidden(UIWindow *self, SEL _cmd, BOOL hidden);
static void hookCcWinSendEvent(UIWindow *self, SEL _cmd, UIEvent *event);
static void hookCsWinSetHidden(UIWindow *self, SEL _cmd, BOOL hidden);

static BOOL envEnabledOptIn(const char *envName)
{
    if (!envName)
        return NO;
    const char *v = getenv(envName);
    return (v && strcmp(v, "1") == 0);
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

static void hcAfter(double seconds, dispatch_block_t block)
{
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(seconds * (double)NSEC_PER_SEC)),
                   dispatch_get_main_queue(), block);
}

static double hcNow(void)
{
    typedef double (*MediaTimeFn)(void);
    static MediaTimeFn fn;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        fn = (MediaTimeFn)dlsym(RTLD_DEFAULT, "CACurrentMediaTime");
    });
    return fn ? fn() : 0.0;
}

static BOOL typePrefix(const char *actual, const char *expected)
{
    if (!actual || !expected)
        return NO;
    return strncmp(actual, expected, strlen(expected)) == 0;
}

static Method checkedMethodN(Class cls, SEL sel, const char *retEnc, unsigned int wantArgs)
{
    if (!cls || !sel)
        return NULL;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m)
        return NULL;
    if (method_getNumberOfArguments(m) != wantArgs)
        return NULL;
    char ret[32] = {0};
    method_getReturnType(m, ret, sizeof(ret));
    if (!typePrefix(ret, retEnc))
        return NULL;
    return m;
}

static Method checkedClassMethodN(Class cls, SEL sel, const char *retEnc, unsigned int wantArgs)
{
    if (!cls || !sel)
        return NULL;
    Method m = class_getClassMethod(cls, sel);
    if (!m)
        return NULL;
    if (method_getNumberOfArguments(m) != wantArgs)
        return NULL;
    char ret[32] = {0};
    method_getReturnType(m, ret, sizeof(ret));
    if (!typePrefix(ret, retEnc))
        return NULL;
    return m;
}

static void installMethod(Class cls, SEL sel, Method m, IMP replacement)
{
    const char *types = method_getTypeEncoding(m);
    if (!class_addMethod(cls, sel, replacement, types))
        method_setImplementation(m, replacement);
}

static BOOL hookInstanceMethod(Class cls, const char *selName, IMP replacement, IMP *origOut)
{
    if (!cls || !selName)
        return NO;
    SEL sel = sel_registerName(selName);
    Method m = class_getInstanceMethod(cls, sel);
    if (!m)
        return NO;
    if (origOut)
        *origOut = method_getImplementation(m);
    method_setImplementation(m, replacement);
    return YES;
}

/* ---- Boot-loop safety guard ---- */
static BOOL checkBootLoopGuard(void)
{
    const char *p = "/private/var/mobile/Library/oneios-home-cache.starts";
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

    hcAfter(40.0, ^{
        int f = open(p, O_WRONLY);
        if (f >= 0) {
            (void)pwrite(f, "0", 1, 0);
            close(f);
        }
    });

    if (n >= 2) {
        hcLog("home-cache v4: boot-loop guard tripped (%d short starts <40s); disabling hooks this boot", n);
        return YES;
    }
    return NO;
}

/* ============================================================================
 * PART 1: Home / Dock / Today View anti-eviction (proven v3)
 * ============================================================================ */

typedef enum {
    HCListNone = 0,
    HCListHomePage = 1,
    HCListDock = 2,
    HCListToday = 3,
    HCListAppLib = 4,
    HCListCC = 5,
    HCListAppLibPod = 6,
} HCListKind;

static BOOL hasLibraryAncestor(UIView *view)
{
    UIView *cur = view;
    for (int d = 0; cur && d < 8; d++, cur = cur.superview) {
        const char *ac = object_getClassName(cur);
        if (ac && strstr(ac, "Library") != NULL)
            return YES;
    }
    return NO;
}

static HCListKind classifyList(UIView *view)
{
    if (!view)
        return HCListNone;
    const char *cls = object_getClassName(view);
    if (!cls)
        return HCListNone;
    CGRect f = view.frame;
    if (strcmp(cls, "SBDockIconListView") == 0) {
        return (f.size.width >= 300.0 && f.size.height >= 60.0) ? HCListDock : HCListNone;
    }
    if (strcmp(cls, "SBIconListView") == 0) {
        // Home Screen icon pages (~400x888 on Honor 90 @2x).
        if (f.size.width >= 380.0 && f.size.height >= 700.0 && f.size.height <= 960.0) {
            return HCListHomePage;
        }
        // Today View widget/icon list (~393x960..2400).
        if (f.size.width >= 350.0 && f.size.height > 960.0) {
            return HCListToday;
        }
    }
    if (gAppLibKeepWarm && access("/private/var/db/hc-applib-keep.off", F_OK) != 0) {
        if (strcmp(cls, "_SBHLibraryPodIconListView") == 0 &&
            f.size.width >= 300.0 && f.size.height >= 400.0 && hasLibraryAncestor(view)) {
            return HCListAppLib;
        }
        if (strcmp(cls, "SBHLibraryCategoryPodIconListView") == 0 && hasLibraryAncestor(view)) {
            return HCListAppLibPod;
        }
    }
    if (gCcListKeepWarm && strcmp(cls, "CCUIIconListView") == 0) {
        return HCListCC;
    }
    return HCListNone;
}

static BOOL shouldKeepCellsPopulated(HCListKind kind)
{
    if (gMode >= 3)
        return kind == HCListHomePage || kind == HCListDock || kind == HCListToday ||
               (gAppLibKeepWarm && kind == HCListAppLib) ||
               (gCcListKeepWarm && kind == HCListCC);
    if (gMode >= 2)
        return kind == HCListHomePage || kind == HCListDock;
    return NO;
}

static BOOL shouldKeepContentWarm(HCListKind kind)
{
    if (gMode >= 3 && gTodayKeepWarm && kind == HCListToday && (gTodayReady || gTodayLatching))
        return YES;
    if (gMode >= 3 && gAppLibKeepWarm && kind == HCListAppLib)
        return YES;
    if (gMode >= 1)
        return kind == HCListHomePage || kind == HCListDock;
    return NO;
}

static NSUInteger currentListContentVis(UIView *v)
{
    static SEL cvSel = NULL;
    if (!cvSel)
        cvSel = sel_registerName("contentVisibility");
    if (v && [v respondsToSelector:cvSel])
        return ((NSUInteger (*)(id, SEL))objc_msgSend)(v, cvSel);
    return 99;
}

static NSInteger currentListCellVis(UIView *v)
{
    static SEL cellSel = NULL;
    if (!cellSel)
        cellSel = sel_registerName("cellVisibility");
    if (v && [v respondsToSelector:cellSel])
        return ((NSInteger (*)(id, SEL))objc_msgSend)(v, cellSel);
    return -1;
}

typedef void (*IntFn)(id, SEL, NSUInteger);
typedef void (*SignedIntFn)(id, SEL, NSInteger);
typedef void (*BoolFn)(id, SEL, BOOL);
typedef void (*CellVisFn)(id, SEL, NSInteger, id, id);

static IntFn origListSetContentVis;
static BoolFn origListSetOccluded;
static SignedIntFn origListSetCellVis;
static CellVisFn origListSetCellVisFull;
static BoolFn origFolderSetAllowsPrefetch;

static void hookListSetContentVis(id self, SEL _cmd, NSUInteger vis)
{
    UIView *v = (UIView *)self;
    HCListKind kind = classifyList(v);
    if (kind == HCListToday && vis == 0 && v.subviews.count > 0) {
        gTodayReady = YES;
    }
    NSUInteger effective = vis;
    BOOL keepWarm = shouldKeepContentWarm(kind);
    if (keepWarm && (vis == 2 || vis == 3)) {
        effective = 0;
    } else if (gMode >= 3 && gHomeOccKeepWarm && vis == 1 &&
               (kind == HCListHomePage || kind == HCListDock) &&
               access("/private/var/db/hc-home-occ.off", F_OK) != 0) {
        effective = 0;
    }
    // Short-circuit redundant 0->0 calls on already-warm populated lists so SBRootFolderView's
    // per-scroll-frame visibility updates (and Today View's x=397/x=400 2->0->2 thrash) cost 0 ms,
    // and skip redundant no-op visibility updates (3->3 / 2->2 / 0->0) on Control Centre pages.
    if (v.subviews.count > 0) {
        NSUInteger curVis = currentListContentVis(v);
        if ((keepWarm && effective == 0 && curVis == 0) || (kind == HCListCC && curVis == effective)) {
            return;
        }
    }
    if (gVisLogs < 30 && kind != HCListNone) {
        gVisLogs++;
        hcLog("list(k=%d) %p setContentVisibility:%lu->%lu frame=(%.0f,%.0f,%.0fx%.0f) subviews=%lu",
              (int)kind, self,
              (unsigned long)vis, (unsigned long)effective,
              v.frame.origin.x, v.frame.origin.y, v.frame.size.width, v.frame.size.height,
              (unsigned long)v.subviews.count);
    }
    origListSetContentVis(self, _cmd, effective);
}

static void hookListSetOccluded(id self, SEL _cmd, BOOL occluded)
{
    origListSetOccluded(self, _cmd, occluded);
}

static void hookListSetCellVis(id self, SEL _cmd, NSInteger vis)
{
    UIView *v = (UIView *)self;
    HCListKind kind = classifyList(v);
    NSInteger effective = vis;
    BOOL keepCells = shouldKeepCellsPopulated(kind) ||
                     (gMode >= 3 && gAppLibKeepWarm && kind == HCListAppLibPod && v.subviews.count > 0);
    if (keepCells && vis != 0) {
        effective = 0;
    }
    if (keepCells && effective == 0 && v.subviews.count > 0 && currentListCellVis(v) == 0) {
        return;
    }
    if (gCellLogs < 30 && kind != HCListNone) {
        gCellLogs++;
        hcLog("list(k=%d) %p setCellVisibility:%ld->%ld frame=(%.0f,%.0f,%.0fx%.0f) subviews=%lu",
              (int)kind, self, (long)vis, (long)effective,
              v.frame.origin.x, v.frame.origin.y, v.frame.size.width, v.frame.size.height,
              (unsigned long)v.subviews.count);
    }
    origListSetCellVis(self, _cmd, effective);
}

static void hookListSetCellVisFull(id self, SEL _cmd, NSInteger vis, id visibleIdx, id prefetchIdx)
{
    UIView *v = (UIView *)self;
    HCListKind kind = classifyList(v);
    NSInteger effective = vis;
    id effVis = visibleIdx;
    id effPref = prefetchIdx;
    BOOL keepCells = shouldKeepCellsPopulated(kind) ||
                     (gMode >= 3 && gAppLibKeepWarm && kind == HCListAppLibPod && v.subviews.count > 0);
    if (keepCells && vis != 0) {
        effective = 0;
        effVis = nil;
        effPref = nil;
    }
    if (keepCells && effective == 0 && v.subviews.count > 0 && currentListCellVis(v) == 0) {
        return;
    }
    if (gCellLogs < 30 && kind != HCListNone) {
        gCellLogs++;
        NSUInteger vCnt = [visibleIdx isKindOfClass:NSIndexSet.class] ? [(NSIndexSet *)visibleIdx count] : 0;
        NSUInteger pCnt = [prefetchIdx isKindOfClass:NSIndexSet.class] ? [(NSIndexSet *)prefetchIdx count] : 0;
        hcLog("list(k=%d) %p setCellVisFull:%ld->%ld visIdx=%lu prefIdx=%lu frame=(%.0f,%.0f,%.0fx%.0f) subviews=%lu",
              (int)kind, self, (long)vis, (long)effective,
              (unsigned long)vCnt, (unsigned long)pCnt,
              v.frame.origin.x, v.frame.origin.y, v.frame.size.width, v.frame.size.height,
              (unsigned long)v.subviews.count);
    }
    origListSetCellVisFull(self, _cmd, effective, effVis, effPref);
}

static void hookFolderSetAllowsPrefetch(id self, SEL _cmd, BOOL allows)
{
    BOOL effective = (gMode >= 1) ? YES : allows;
    origFolderSetAllowsPrefetch(self, _cmd, effective);
}

static void inspectAndWarmTree(UIView *view, int *lists, int *folders)
{
    if (!view)
        return;
    const char *cls = object_getClassName(view);
    if (cls) {
        if (strcmp(cls, "SBIconListView") == 0 || strcmp(cls, "SBDockIconListView") == 0) {
            (*lists)++;
            HCListKind kind = classifyList(view);
            NSUInteger beforeSubs = view.subviews.count;
            NSUInteger cvis = 99;
            NSInteger cellVis = -1;
            SEL cvSel = sel_registerName("contentVisibility");
            SEL setCvSel = sel_registerName("setContentVisibility:");
            SEL cellSel = sel_registerName("cellVisibility");
            SEL setCellSel = sel_registerName("setCellVisibility:");
            SEL layoutIconsSel = sel_registerName("layoutIconsNow");

            if ([view respondsToSelector:cvSel])
                cvis = ((NSUInteger (*)(id, SEL))objc_msgSend)(view, cvSel);
            if ([view respondsToSelector:cellSel])
                cellVis = ((NSInteger (*)(id, SEL))objc_msgSend)(view, cellSel);

            if (shouldKeepContentWarm(kind) && (cvis == 2 || cvis == 3) && [view respondsToSelector:setCvSel]) {
                ((void (*)(id, SEL, NSUInteger))objc_msgSend)(view, setCvSel, 0);
                if ([view respondsToSelector:cvSel])
                    cvis = ((NSUInteger (*)(id, SEL))objc_msgSend)(view, cvSel);
            }
            if (shouldKeepCellsPopulated(kind) && cellVis != 0 && [view respondsToSelector:setCellSel]) {
                ((void (*)(id, SEL, NSInteger))objc_msgSend)(view, setCellSel, 0);
                if ([view respondsToSelector:layoutIconsSel]) {
                    ((void (*)(id, SEL))objc_msgSend)(view, layoutIconsSel);
                } else {
                    [view setNeedsLayout];
                    [view layoutIfNeeded];
                }
                if ([view respondsToSelector:cellSel])
                    cellVis = ((NSInteger (*)(id, SEL))objc_msgSend)(view, cellSel);
            }
            hcLog("warm list #%d(k=%d) %s %p frame=(%.0f,%.0f,%.0fx%.0f) subviews=%lu->%lu cvis=%lu cellVis=%ld",
                  *lists, (int)kind, cls, view,
                  view.frame.origin.x, view.frame.origin.y,
                  view.frame.size.width, view.frame.size.height,
                  (unsigned long)beforeSubs, (unsigned long)view.subviews.count,
                  (unsigned long)cvis, (long)cellVis);
        } else if (strcmp(cls, "SBRootFolderView") == 0 || strcmp(cls, "SBFolderView") == 0) {
            (*folders)++;
            SEL apSel = sel_registerName("allowsPrefetchingIconsWhileSettled");
            SEL setApSel = sel_registerName("setAllowsPrefetchingIconsWhileSettled:");
            BOOL ap = [view respondsToSelector:apSel]
                          ? ((BOOL (*)(id, SEL))objc_msgSend)(view, apSel)
                          : NO;
            if (gMode >= 1 && !ap && [view respondsToSelector:setApSel]) {
                ((void (*)(id, SEL, BOOL))objc_msgSend)(view, setApSel, YES);
                ap = YES;
            }
            hcLog("warm folder #%d %s %p allowsPrefetch=%d", *folders, cls, view, (int)ap);
        }
    }
    for (UIView *sub in view.subviews) {
        inspectAndWarmTree(sub, lists, folders);
    }
}

static void warmAllWindows(const char *reason)
{
    int lists = 0, folders = 0;
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class])
            continue;
        UIWindowScene *ws = (UIWindowScene *)scene;
        for (UIWindow *win in ws.windows) {
            inspectAndWarmTree(win, &lists, &folders);
        }
    }
    hcLog("warmAllWindows(%s): mode=%d lists=%d folders=%d",
          reason, gMode, lists, folders);
}

/* ============================================================================
 * PART 2: Control Centre status bar reuse, deferred key window & boot pre-warm
 *
 * Note: UIView -_traitCollectionDidChangeInternal: / -_updateBackground glass
 * skipping was removed because changedTraitsFromTraitCollection: only compares
 * public traits; suppressing _updateBackground after boot+11s hidden pre-warm o
 * private glass-trait updates caused Favorites ("heart") tab Liquid Glass blobs
 * to disappear. Keeping status bar reuse, deferred makeKeyAndVisible, and boot
 * pre-warm preserves first-open smoothness with 100% reliable Liquid Glass.
 * ============================================================================ */

static Class gCcWindowClass;

/* Control Centre status bar reuse & deferred makeKeyAndVisible */
static int gCcInBegin = 0;
static int gCcInBar = 0;
static long gCcOrientationHint = 1;
static UIView *gKeptCcBar = nil;
static UIView *gKeptCcWrapper = nil;
static __weak id gKeptCcScene = nil;

typedef void *(*CcBarInitRawFn)(void *, SEL, CGRect, id);
typedef void *(*CcWrapperInitRawFn)(void *, SEL, CGRect, BOOL, BOOL, id);
typedef void (*CcHeaderModeFn)(id, SEL, unsigned long, long);
typedef id (*CcBeginPresentFn)(id, SEL, BOOL, BOOL);
typedef void (*CcMakeKeyFn)(id, SEL);

static CcBarInitRawFn origCcBarInit;
static CcWrapperInitRawFn origCcWrapperInit;
static CcHeaderModeFn origCcHeaderMode;
static CcBeginPresentFn origCcBeginPresent;
static CcMakeKeyFn origCcMakeKey;

static BOOL ccBarsDisabledNow(void)
{
    return !gCcBarsEnabled || access("/private/var/db/ccb.off", F_OK) == 0;
}

static BOOL reuseStatusBarView(UIView *v, CGRect f)
{
    if (!v || v.superview || gCcOrientationHint != 1 || ccBarsDisabledNow())
        return NO;
    v.transform = CGAffineTransformIdentity;
    v.frame = f;
    v.alpha = 1.0;
    v.hidden = NO;
    return YES;
}

static __attribute__((ns_returns_retained)) id
hookCcBarInit(__attribute__((ns_consumed)) id self, SEL _cmd, CGRect frame, id scene)
{
    if (scene && gKeptCcScene == scene && reuseStatusBarView(gKeptCcBar, frame)) {
        return gKeptCcBar;
    }
    gCcInBar++;
    id res = (__bridge_transfer id)origCcBarInit((__bridge_retained void *)self, _cmd, frame, scene);
    gCcInBar--;
    if (gCcOrientationHint == 1 && [res isKindOfClass:UIView.class]) {
        gKeptCcBar = (UIView *)res;
        gKeptCcScene = scene;
    }
    return res;
}

static __attribute__((ns_returns_retained)) id
hookCcWrapperInit(__attribute__((ns_consumed)) id self, SEL _cmd, CGRect frame,
                  BOOL showFg, BOOL wantsServer, id provider)
{
    BOOL mine = (gCcInBegin > 0 && gCcInBar == 0 && NSThread.isMainThread);
    if (mine && reuseStatusBarView(gKeptCcWrapper, frame)) {
        return gKeptCcWrapper;
    }
    id res = (__bridge_transfer id)origCcWrapperInit((__bridge_retained void *)self, _cmd,
                                                     frame, showFg, wantsServer, provider);
    if (mine && gCcOrientationHint == 1 && [res isKindOfClass:UIView.class]) {
        gKeptCcWrapper = (UIView *)res;
    }
    return res;
}

static void hookCcHeaderMode(id self, SEL _cmd, unsigned long mode, long orientHint)
{
    if (mode != 0)
        gCcOrientationHint = orientHint;
    origCcHeaderMode(self, _cmd, mode, orientHint);
}

static id hookCcBeginPresent(id self, SEL _cmd, BOOL animated, BOOL interactive)
{
    gCcInBegin++;
    id r = origCcBeginPresent(self, _cmd, animated, interactive);
    gCcInBegin--;
    return r;
}

static void hookCcMakeKeyAndVisible(UIWindow *self, SEL _cmd)
{
    if (ccBarsDisabledNow()) {
        origCcMakeKey(self, _cmd);
        return;
    }
    self.hidden = NO;
    __weak UIWindow *weakWin = self;
    hcAfter(1.2, ^{
        UIWindow *win = weakWin;
        if (win && !win.hidden && !win.isKeyWindow) {
            origCcMakeKey(win, _cmd);
        }
    });
}

static unsigned gGlassKeepSkipHome = 0;
static unsigned gGlassKeepPass = 0;
typedef void (*GlassVisInvFn)(id, SEL);
static GlassVisInvFn origInvalidateBgForVis;

static BOOL isInsideHiddenHomeIconContent(UIView *v, UIWindow *homeWin)
{
    int d = 0;
    for (UIView *p = v; p && p != homeWin && d < 24; p = p.superview, d++) {
        if (p.hidden) {
            const char *pc = object_getClassName(p);
            if (pc && strcmp(pc, "SBIconContentView") == 0)
                return YES;
        }
    }
    return NO;
}

static void hookInvalidateBgForVis(UIView *self, SEL _cmd)
{
    if (gGlassKeepEnabled && gSbReady && NSThread.isMainThread &&
        access("/private/var/db/hc-glass-keep.off", F_OK) != 0 &&
        !UIAccessibilityIsReduceTransparencyEnabled()) {
        UIWindow *w = self.window;
        const char *wc = w ? object_getClassName(w) : NULL;
        if (wc && strstr(wc, "SBHomeScreenWindow") != NULL &&
            isInsideHiddenHomeIconContent(self, w)) {
            gGlassKeepSkipHome++;
            return;
        }
    }
    gGlassKeepPass++;
    origInvalidateBgForVis(self, _cmd);
}

static void installCcHooks(void)
{
    gCcWindowClass = objc_getClass("SBControlCenterWindow");

    BOOL gotBar = NO, gotWrap = NO, gotMode = NO, gotBeg = NO, gotKey = NO;
    if (gCcBarsEnabled && gCcWindowClass) {
        gotBar = hookInstanceMethod(objc_getClass("CCUIStatusBar"), "initWithFrame:windowScene:",
                                    (IMP)hookCcBarInit, (IMP *)&origCcBarInit);
        gotWrap = hookInstanceMethod(objc_getClass("STUIStatusBar_Wrapper"),
                                     "_initWithFrame:showForegroundView:wantsServer:inProcessStateProvider:",
                                     (IMP)hookCcWrapperInit, (IMP *)&origCcWrapperInit);
        gotMode = hookInstanceMethod(objc_getClass("CCUIHeaderPocketView"), "setMode:orientationHint:",
                                     (IMP)hookCcHeaderMode, (IMP *)&origCcHeaderMode);
        gotBeg = hookInstanceMethod(objc_getClass("CCUIMainViewController"),
                                    "_beginPresentationAnimated:interactive:",
                                    (IMP)hookCcBeginPresent, (IMP *)&origCcBeginPresent);
        SEL keySel = sel_registerName("makeKeyAndVisible");
        Method m = class_getInstanceMethod(gCcWindowClass, keySel);
        if (m) {
            origCcMakeKey = (CcMakeKeyFn)method_getImplementation(m);
            installMethod(gCcWindowClass, keySel, m, (IMP)hookCcMakeKeyAndVisible);
            gotKey = YES;
        }
    }
    if ((gCcBgFreezeEnabled || gCcBdGroupEnabled || gCcListKeepWarm || gGlassKeepEnabled) && gCcWindowClass) {
        SEL hidSel = sel_registerName("setHidden:");
        Method hm = class_getInstanceMethod(gCcWindowClass, hidSel);
        if (hm) {
            origCcWinSetHidden = (CcWinSetHiddenFn)method_getImplementation(hm);
            installMethod(gCcWindowClass, hidSel, hm, (IMP)hookCcWinSetHidden);
        }
        if (gCcBgFreezeEnabled) {
            SEL evSel = sel_registerName("sendEvent:");
            Method em = class_getInstanceMethod(gCcWindowClass, evSel);
            if (em) {
                origCcWinSendEvent = (CcWinSendEventFn)method_getImplementation(em);
                installMethod(gCcWindowClass, evSel, em, (IMP)hookCcWinSendEvent);
            }
        }
    }

    if (gLbFreezeEnabled || gHsBgEnabled) {
        Class csWinCls = objc_getClass("SBCoverSheetWindow");
        if (csWinCls) {
            SEL hidSel = sel_registerName("setHidden:");
            Method hm = class_getInstanceMethod(csWinCls, hidSel);
            if (hm) {
                origCsWinSetHidden = (CcWinSetHiddenFn)method_getImplementation(hm);
                installMethod(csWinCls, hidSel, hm, (IMP)hookCsWinSetHidden);
            }
        }
    }

    BOOL gotGlassKeep = NO;
    if (gGlassKeepEnabled) {
        gotGlassKeep = hookInstanceMethod(UIView.class, "_invalidateBackgroundForVisibilityChange",
                                          (IMP)hookInvalidateBgForVis, (IMP *)&origInvalidateBgForVis);
    }

    hcLog("cc hooks: bars(bar=%d wrap=%d mode=%d beg=%d key=%d) prewarm=%d glassKeep=%d",
          gotBar, gotWrap, gotMode, gotBeg, gotKey, (int)gCcEnabled, (int)gotGlassKeep);
}

static int vcAppearState(id vc)
{
    SEL s = sel_registerName("_appearState");
    if (![vc respondsToSelector:s])
        return -1;
    return ((int (*)(id, SEL))objc_msgSend)(vc, s);
}

static void collectCcModules(UIViewController *vc, NSMutableArray<UIViewController *> *out)
{
    Class containerCls = objc_getClass("CCUIContentModuleContainerViewController");
    for (UIViewController *child in vc.childViewControllers) {
        if (containerCls && [child isKindOfClass:containerCls]) {
            [out addObjectsFromArray:child.childViewControllers];
        } else {
            collectCcModules(child, out);
        }
    }
}

static void warmNextCcModule(NSMutableArray<UIViewController *> *mods, UIWindow *win, double spent)
{
    if (mods.count == 0 || !win || !win.hidden) {
        hcLog("cc pre-warm finished in %.0f ms (%lu modules left, hidden=%d)",
              spent * 1e3, (unsigned long)mods.count, win ? (int)win.hidden : -1);
        return;
    }
    UIViewController *k = mods.firstObject;
    [mods removeObjectAtIndex:0];
    double t0 = hcNow();
    @try {
        if (vcAppearState(k) == 0 && k.isViewLoaded) {
            [k beginAppearanceTransition:YES animated:NO];
            [k.view setNeedsLayout];
            [k.view layoutIfNeeded];
            [k endAppearanceTransition];
            [k beginAppearanceTransition:NO animated:NO];
            [k endAppearanceTransition];
        }
    } @catch (NSException *e) {
        hcLog("cc pre-warm module %s threw: %s", object_getClassName(k), e.reason.UTF8String);
    }
    double dt = hcNow() - t0;
    hcAfter(0.15, ^{
        warmNextCcModule(mods, win, spent + dt);
    });
}

static void collectCcIconLists(UIView *view, NSMutableArray<UIView *> *out)
{
    if (!view)
        return;
    if (strcmp(object_getClassName(view), "CCUIIconListView") == 0) {
        [out addObject:view];
        return;
    }
    for (UIView *sub in view.subviews) {
        collectCcIconLists(sub, out);
    }
}

static void warmNextCcListPage(NSMutableArray<UIView *> *pages, UIWindow *win, dispatch_block_t done)
{
    if (pages.count == 0 || !win || !win.hidden) {
        if (done)
            done();
        return;
    }
    UIView *page = pages.firstObject;
    [pages removeObjectAtIndex:0];
    if (page.subviews.count == 0) {
        double t0 = hcNow();
        SEL setCellSel = sel_registerName("setCellVisibility:");
        SEL layoutIconsSel = sel_registerName("layoutIconsNow");
        @try {
            if ([page respondsToSelector:setCellSel]) {
                ((void (*)(id, SEL, NSInteger))objc_msgSend)(page, setCellSel, 0);
            }
            if ([page respondsToSelector:layoutIconsSel]) {
                ((void (*)(id, SEL))objc_msgSend)(page, layoutIconsSel);
            } else {
                [page setNeedsLayout];
                [page layoutIfNeeded];
            }
            hcLog("cc pre-warm: populated CCUIIconListView %p frame=(%.0f,%.0f,%.0fx%.0f) subviews=0->%lu in %.0f ms",
                  page, page.frame.origin.x, page.frame.origin.y, page.frame.size.width, page.frame.size.height,
                  (unsigned long)page.subviews.count, (hcNow() - t0) * 1e3);
        } @catch (NSException *e) {
            hcLog("cc pre-warm: page %p threw: %s", page, e.reason.UTF8String);
        }
        hcAfter(0.30, ^{
            warmNextCcListPage(pages, win, done);
        });
        return;
    }
    warmNextCcListPage(pages, win, done);
}

static void startCcPrewarm(void)
{
    if (!gCcEnabled || !gCcWindowClass)
        return;
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (![s isKindOfClass:UIWindowScene.class])
            continue;
        for (UIWindow *w in ((UIWindowScene *)s).windows) {
            if ([w isKindOfClass:gCcWindowClass] && w.hidden) {
                dispatch_block_t warmModules = ^{
                    if (!w.hidden)
                        return;
                    NSMutableArray<UIViewController *> *mods = [NSMutableArray new];
                    if (w.rootViewController)
                        collectCcModules(w.rootViewController, mods);
                    hcLog("cc pre-warm: starting for %lu modules", (unsigned long)mods.count);
                    warmNextCcModule(mods, w, 0.0);
                    if (!gKeptCcBar && !ccBarsDisabledNow() && origCcBarInit) {
                        Class barCls = objc_getClass("CCUIStatusBar");
                        if (barCls) {
                            id primed = hookCcBarInit([barCls alloc],
                                                      sel_registerName("initWithFrame:windowScene:"),
                                                      CGRectZero, s);
                            (void)primed;
                        }
                    }
                };
                if (gCcListKeepWarm && gMode >= 3) {
                    NSMutableArray<UIView *> *pages = [NSMutableArray new];
                    collectCcIconLists(w, pages);
                    hcLog("cc pre-warm: found %lu CCUIIconListView pages", (unsigned long)pages.count);
                    warmNextCcListPage(pages, w, warmModules);
                } else {
                    warmModules();
                }
                return;
            }
        }
    }
}

/* ============================================================================
 * PART 3: App Library & Spotlight blur scale cap + settled backdrop freeze
 * ============================================================================ */

typedef void (*SetScaleFn)(id, SEL, double);
static SetScaleFn origMaterialSetScale;
static int gMatClampLogs = 0;

static BOOL layerHasBlurFilter(CALayer *l)
{
    NSArray *filters = l.filters;
    if (!filters || filters.count == 0)
        return NO;
    for (id f in filters) {
        @try {
            NSString *t = [f valueForKey:@"type"];
            if (t && ([t isEqualToString:@"gaussianBlur"] || [t isEqualToString:@"variableBlur"])) {
                return YES;
            }
        } @catch (__unused id e) {
        }
    }
    return NO;
}

static void hookMaterialSetScale(CALayer *self, SEL _cmd, double scale)
{
    double eff = scale;
    if (gBlurEnabled) {
        CGRect b = self.bounds;
        if (b.size.width >= 380.0 && b.size.height >= 700.0 && scale > 0.25) {
            eff = 0.25;
        } else if (gPodBlurEnabled && b.size.width >= 120.0 && b.size.height >= 120.0 && scale > 0.50) {
            eff = 0.50;
        }
        if (gLogEnabled && gMatClampLogs < 30 && fabs(scale - eff) > 0.01) {
            gMatClampLogs++;
            hcLog("mat-scale: %s %.0fx%.0f %.2f->%.2f",
                  object_getClassName(self), b.size.width, b.size.height, scale, eff);
        }
    }
    origMaterialSetScale(self, _cmd, eff);
}

/* Dynamic symbol table for settled SBSearchBackdropView freeze (zero extra link stubs) */
typedef IOSurfaceRef (*IOSurfaceCreateFn)(CFDictionaryRef);
typedef kern_return_t (*IOSurfaceLockFn)(IOSurfaceRef, IOSurfaceLockOptions, uint32_t *);
typedef kern_return_t (*IOSurfaceUnlockFn)(IOSurfaceRef, IOSurfaceLockOptions, uint32_t *);
typedef void *(*IOSurfaceBaseFn)(IOSurfaceRef);
typedef size_t (*IOSurfaceDimFn)(IOSurfaceRef);
typedef int (*CARenderServerSnapshotFn)(int, CFDictionaryRef);
typedef vImage_Error (*VImageBoxConvolveFn)(const vImage_Buffer *, const vImage_Buffer *, void *,
                                            vImagePixelCount, vImagePixelCount, uint32_t, uint32_t,
                                            const Pixel_8888, vImage_Flags);
typedef CGColorSpaceRef (*CGColorSpaceCreateWithNameFn)(CFStringRef);
typedef void (*CGColorSpaceReleaseFn)(CGColorSpaceRef);
typedef CGDataProviderRef (*CGDataProviderCreateWithCFDataFn)(CFDataRef);
typedef void (*CGDataProviderReleaseFn)(CGDataProviderRef);
typedef CGImageRef (*CGImageCreateFn)(size_t, size_t, size_t, size_t, size_t, CGColorSpaceRef,
                                      CGBitmapInfo, CGDataProviderRef, const CGFloat *, bool,
                                      CGColorRenderingIntent);

static struct {
    BOOL resolved;
    BOOL ok;
    IOSurfaceCreateFn surfCreate;
    IOSurfaceLockFn surfLock;
    IOSurfaceUnlockFn surfUnlock;
    IOSurfaceBaseFn surfBase;
    IOSurfaceDimFn surfW;
    IOSurfaceDimFn surfH;
    IOSurfaceDimFn surfBpr;
    CARenderServerSnapshotFn caSnapshot;
    VImageBoxConvolveFn boxConvolve;
    CGColorSpaceCreateWithNameFn csCreate;
    CGColorSpaceReleaseFn csRelease;
    CGDataProviderCreateWithCFDataFn dpCreate;
    CGDataProviderReleaseFn dpRelease;
    CGImageCreateFn imgCreate;
    id kSurfWidth;
    id kSurfHeight;
    id kSurfBpe;
    id kSurfPixFmt;
    id kSnapMode;
    id kSnapModeInclude;
    id kSnapModeExclude;
    id kSnapContextList;
    id kSnapDest;
    id kSnapDisplayName;
    id kSnapFormatOpaque;
    CFStringRef kCsSRGB;
    NSString *kGravityResize;
    id kEaseOut;
    Class caLayerCls;
    Class caTransactionCls;
    Class caBasicAnimCls;
    Class caTimingFnCls;
} gLbSym;

static id loadGlobalObj(const char *sym)
{
    void **p = (void **)dlsym(RTLD_DEFAULT, sym);
    return (p && *p) ? (__bridge id)(*p) : nil;
}

static BOOL resolveLbSymbols(void)
{
    if (gLbSym.resolved)
        return gLbSym.ok;
    gLbSym.resolved = YES;
    gLbSym.surfCreate = (IOSurfaceCreateFn)dlsym(RTLD_DEFAULT, "IOSurfaceCreate");
    gLbSym.surfLock = (IOSurfaceLockFn)dlsym(RTLD_DEFAULT, "IOSurfaceLock");
    gLbSym.surfUnlock = (IOSurfaceUnlockFn)dlsym(RTLD_DEFAULT, "IOSurfaceUnlock");
    gLbSym.surfBase = (IOSurfaceBaseFn)dlsym(RTLD_DEFAULT, "IOSurfaceGetBaseAddress");
    gLbSym.surfW = (IOSurfaceDimFn)dlsym(RTLD_DEFAULT, "IOSurfaceGetWidth");
    gLbSym.surfH = (IOSurfaceDimFn)dlsym(RTLD_DEFAULT, "IOSurfaceGetHeight");
    gLbSym.surfBpr = (IOSurfaceDimFn)dlsym(RTLD_DEFAULT, "IOSurfaceGetBytesPerRow");
    gLbSym.caSnapshot = (CARenderServerSnapshotFn)dlsym(RTLD_DEFAULT, "CARenderServerSnapshot");
    gLbSym.boxConvolve = (VImageBoxConvolveFn)dlsym(RTLD_DEFAULT, "vImageBoxConvolve_ARGB8888");
    gLbSym.csCreate = (CGColorSpaceCreateWithNameFn)dlsym(RTLD_DEFAULT, "CGColorSpaceCreateWithName");
    gLbSym.csRelease = (CGColorSpaceReleaseFn)dlsym(RTLD_DEFAULT, "CGColorSpaceRelease");
    gLbSym.dpCreate = (CGDataProviderCreateWithCFDataFn)dlsym(RTLD_DEFAULT, "CGDataProviderCreateWithCFData");
    gLbSym.dpRelease = (CGDataProviderReleaseFn)dlsym(RTLD_DEFAULT, "CGDataProviderRelease");
    gLbSym.imgCreate = (CGImageCreateFn)dlsym(RTLD_DEFAULT, "CGImageCreate");

    gLbSym.kSurfWidth = loadGlobalObj("kIOSurfaceWidth");
    gLbSym.kSurfHeight = loadGlobalObj("kIOSurfaceHeight");
    gLbSym.kSurfBpe = loadGlobalObj("kIOSurfaceBytesPerElement");
    gLbSym.kSurfPixFmt = loadGlobalObj("kIOSurfacePixelFormat");
    gLbSym.kSnapMode = loadGlobalObj("kCASnapshotMode");
    gLbSym.kSnapModeInclude = loadGlobalObj("kCASnapshotModeIncludeContextList");
    gLbSym.kSnapModeExclude = loadGlobalObj("kCASnapshotModeExcludeContextList");
    gLbSym.kSnapContextList = loadGlobalObj("kCASnapshotContextList");
    gLbSym.kSnapDest = loadGlobalObj("kCASnapshotDestination");
    gLbSym.kSnapDisplayName = loadGlobalObj("kCASnapshotDisplayName");
    gLbSym.kSnapFormatOpaque = loadGlobalObj("kCASnapshotFormatOpaque");
    void **csPtr = (void **)dlsym(RTLD_DEFAULT, "kCGColorSpaceSRGB");
    gLbSym.kCsSRGB = (csPtr && *csPtr) ? (CFStringRef)(*csPtr) : NULL;
    gLbSym.kGravityResize = (NSString *)loadGlobalObj("kCAGravityResize");
    gLbSym.kEaseOut = loadGlobalObj("kCAMediaTimingFunctionEaseOut");
    gLbSym.caLayerCls = objc_getClass("CALayer");
    gLbSym.caTransactionCls = objc_getClass("CATransaction");
    gLbSym.caBasicAnimCls = objc_getClass("CABasicAnimation");
    gLbSym.caTimingFnCls = objc_getClass("CAMediaTimingFunction");

    gLbSym.ok = (gLbSym.surfCreate && gLbSym.surfLock && gLbSym.surfUnlock &&
                 gLbSym.surfBase && gLbSym.surfW && gLbSym.surfH && gLbSym.surfBpr &&
                 gLbSym.caSnapshot && gLbSym.boxConvolve &&
                 gLbSym.csCreate && gLbSym.csRelease && gLbSym.dpCreate &&
                 gLbSym.dpRelease && gLbSym.imgCreate &&
                 gLbSym.kSurfWidth && gLbSym.kSurfHeight && gLbSym.kSurfBpe &&
                 gLbSym.kSurfPixFmt && gLbSym.kSnapMode && gLbSym.kSnapModeInclude &&
                 gLbSym.kSnapContextList && gLbSym.kSnapDest && gLbSym.kSnapDisplayName &&
                 gLbSym.kSnapFormatOpaque && gLbSym.kCsSRGB &&
                 gLbSym.caLayerCls && gLbSym.caTransactionCls);
    if (!gLbSym.ok) {
        hcLog("lb: missing dynamic symbols (snap=%p vimg=%p surf=%p cg=%p)",
              (void *)gLbSym.caSnapshot, (void *)gLbSym.boxConvolve,
              (void *)gLbSym.surfCreate, (void *)gLbSym.imgCreate);
    }
    return gLbSym.ok;
}

static char kLbPicKey;
static char kLbGenKey;
static char kLbPendingKey;
static char kLbMatHiddenKey;
static char kHcKeepMatHiddenKey;
typedef void (*MatSetHiddenFn)(id, SEL, BOOL);
static MatSetHiddenFn origMatViewSetHidden;

static void hcSetMatForceHidden(UIView *mat, BOOL forceHidden)
{
    if (!mat)
        return;
    if (forceHidden) {
        objc_setAssociatedObject(mat, &kHcKeepMatHiddenKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        if (!mat.hidden)
            mat.hidden = YES;
    } else {
        objc_setAssociatedObject(mat, &kHcKeepMatHiddenKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        if (mat.hidden)
            mat.hidden = NO;
    }
}

static void hookMatViewSetHidden(UIView *self, SEL _cmd, BOOL hidden)
{
    if (!hidden && NSThread.isMainThread &&
        objc_getAssociatedObject(self, &kHcKeepMatHiddenKey) != nil) {
        if (!self.hidden)
            origMatViewSetHidden(self, _cmd, YES);
        return;
    }
    origMatViewSetHidden(self, _cmd, hidden);
}
static NSUInteger gLbGenSeq = 0;
static NSHashTable<UIView *> *gLbViews = nil;
static id gLbCachedImg = nil;
static int gLbCachedW = 0;
static int gLbCachedH = 0;
static UIUserInterfaceStyle gLbCachedStyle = UIUserInterfaceStyleUnspecified;
static double gLbCachedAt = 0.0;
static BOOL gLbCapturing = NO;
static int gLbSlideLogs = 0;
static int gLbLastState = -1;
static dispatch_source_t gLbTimer = nil;
static BOOL gLbTimerActive = NO;

static double safeDoubleForKey(id obj, NSString *key, double fallback)
{
    @try {
        id v = [obj valueForKey:key];
        return v ? [v doubleValue] : fallback;
    } @catch (__unused id e) {
        return fallback;
    }
}

static BOOL lbDisabledNow(void)
{
    return !gLbFreezeEnabled || access("/private/var/db/lb.off", F_OK) == 0;
}

static BOOL lbSlideDisabledNow(void)
{
    return !gLbSlideEnabled || lbDisabledNow() || access("/private/var/db/lb-slide.off", F_OK) == 0;
}

static BOOL lbIsWallpaperBackdrop(UIView *v)
{
    if (!v || !v.superview)
        return NO;
    const char *supCls = object_getClassName(v.superview);
    if (!supCls || strstr(supCls, "SBHomeScreenWindow") == NULL)
        return NO;
    CGRect b = v.bounds;
    return (b.size.width >= 380.0 && b.size.height >= 700.0);
}

static int gLbMovedLogs = 0;
static int gLbBailLogs = 0;

static UIView *findMaterialSubviewDepth(UIView *v, Class matCls, int depth)
{
    if (!v || depth > 4)
        return nil;
    for (UIView *sub in v.subviews) {
        if (matCls && [sub isKindOfClass:matCls])
            return sub;
        if (sub.layer.filters.count > 0 && layerHasBlurFilter(sub.layer))
            return sub;
        UIView *nested = findMaterialSubviewDepth(sub, matCls, depth + 1);
        if (nested)
            return nested;
    }
    return nil;
}

static UIView *findMaterialSubview(UIView *v)
{
    Class matCls = objc_getClass("MTMaterialView");
    return findMaterialSubviewDepth(v, matCls, 0);
}

static int lbState(void)
{
    if (!gSbReady)
        return 4;
    int r = 0;
    @try {
        for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
            if (![s isKindOfClass:UIWindowScene.class])
                continue;
            for (UIWindow *w in ((UIWindowScene *)s).windows) {
                if (!w.hidden && w.alpha > 0.01 && strstr(object_getClassName(w), "CoverSheet")) {
                    r |= 1;
                    break;
                }
            }
        }
        SEL frontSel = sel_registerName("_accessibilityFrontMostApplication");
        if ([UIApplication.sharedApplication respondsToSelector:frontSel] &&
            ((id (*)(id, SEL))objc_msgSend)(UIApplication.sharedApplication, frontSel) != nil) {
            r |= 2;
        }
    } @catch (__unused id e) {
        return 4;
    }
    return r;
}

static void lbSetTimerRunning(BOOL wantRunning)
{
    if (!NSThread.isMainThread || !gLbTimer || gLbTimerActive == wantRunning)
        return;
    if (wantRunning) {
        dispatch_resume(gLbTimer);
    } else {
        dispatch_suspend(gLbTimer);
    }
    gLbTimerActive = wantRunning;
}

static void lbRestoreMatIfHidden(UIView *v)
{
    if (!v)
        return;
    UIView *hiddenMat = objc_getAssociatedObject(v, &kLbMatHiddenKey);
    if (hiddenMat) {
        hcSetMatForceHidden(hiddenMat, NO);
        objc_setAssociatedObject(v, &kLbMatHiddenKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
}

static void lbThaw(UIView *v)
{
    if (!v)
        return;
    objc_setAssociatedObject(v, &kLbGenKey, @(++gLbGenSeq), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    lbRestoreMatIfHidden(v);
    CALayer *pic = objc_getAssociatedObject(v, &kLbPicKey);
    if (pic && gLbSym.caTransactionCls) {
        ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("begin"));
        ((void (*)(id, SEL, BOOL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("setDisableActions:"), YES);
        [pic removeFromSuperlayer];
        ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
        objc_setAssociatedObject(v, &kLbPicKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
}

static IOSurfaceRef lbCaptureSnapshotWithMode(NSArray<NSNumber *> *ctxIds, id modeObj, int w, int h)
{
    NSDictionary *props = @{
        gLbSym.kSurfWidth : @(w),
        gLbSym.kSurfHeight : @(h),
        gLbSym.kSurfBpe : @4,
        gLbSym.kSurfPixFmt : @(0x42475241), /* 'BGRA' */
    };
    IOSurfaceRef surf = gLbSym.surfCreate((__bridge CFDictionaryRef)props);
    if (!surf)
        return NULL;

    NSMutableArray *ctxList = [NSMutableArray arrayWithCapacity:ctxIds.count];
    for (NSNumber *cid in ctxIds) {
        [ctxList addObject:@{@"contextId" : cid}];
    }
    NSDictionary *opts = @{
        gLbSym.kSnapMode : modeObj,
        gLbSym.kSnapContextList : ctxList,
        gLbSym.kSnapDest : (__bridge id)surf,
        gLbSym.kSnapDisplayName : @"LCD",
        gLbSym.kSnapFormatOpaque : @YES,
    };

    int rc = 0;
    @try {
        rc = gLbSym.caSnapshot(0, (__bridge CFDictionaryRef)opts);
    } @catch (id e) {
        hcLog("lb: snapshot threw: %s", [[e description] UTF8String]);
        CFRelease(surf);
        return NULL;
    }
    // CARenderServerSnapshot returns BOOL (non-zero = success, 0 = failure).
    if (rc == 0) {
        hcLog("lb: snapshot failed rc=0 (ctxs=%lu)", (unsigned long)ctxIds.count);
        CFRelease(surf);
        return NULL;
    }
    return surf;
}

static IOSurfaceRef lbCaptureSnapshot(NSArray<NSNumber *> *ctxIds, int w, int h)
{
    return lbCaptureSnapshotWithMode(ctxIds, gLbSym.kSnapModeInclude, w, h);
}

static CGImageRef lbBlurAndColorize(IOSurfaceRef surf, int scaleDiv, double sigma, double sat, double bri)
{
    int sw = (int)gLbSym.surfW(surf);
    int sh = (int)gLbSym.surfH(surf);
    if (sw <= 0 || sh <= 0)
        return NULL;
    if (scaleDiv < 1)
        scaleDiv = 1;
    int w = sw / scaleDiv;
    int h = sh / scaleDiv;
    if (w <= 0 || h <= 0)
        return NULL;
    size_t row = (size_t)w * 4;
    size_t bytes = row * (size_t)h;
    uint8_t *a = (uint8_t *)malloc(bytes);
    uint8_t *b = (uint8_t *)malloc(bytes);
    if (!a || !b) {
        free(a);
        free(b);
        return NULL;
    }

    gLbSym.surfLock(surf, kIOSurfaceLockReadOnly, NULL);
    const uint8_t *src = (const uint8_t *)gLbSym.surfBase(surf);
    size_t srcBpr = gLbSym.surfBpr(surf);
    if (!src || srcBpr < (size_t)sw * 4) {
        gLbSym.surfUnlock(surf, kIOSurfaceLockReadOnly, NULL);
        free(a);
        free(b);
        return NULL;
    }
    uint8_t maxRGB = 0;
    if (scaleDiv == 1) {
        for (int y = 0; y < h; y++) {
            const uint8_t *rp = src + (size_t)y * srcBpr;
            uint8_t *dst = a + (size_t)y * row;
            memcpy(dst, rp, row);
            if ((y & 7) == 0) {
                for (int x = 0; x < w; x += 8) {
                    size_t o = (size_t)x * 4;
                    if (dst[o] > maxRGB) maxRGB = dst[o];
                    if (dst[o + 1] > maxRGB) maxRGB = dst[o + 1];
                    if (dst[o + 2] > maxRGB) maxRGB = dst[o + 2];
                }
            }
        }
    } else if (scaleDiv == 2) {
        for (int y = 0; y < h; y++) {
            const uint8_t *r0 = src + (size_t)(y * 2) * srcBpr;
            const uint8_t *r1 = r0 + srcBpr;
            uint8_t *dst = a + (size_t)y * row;
            for (int x = 0; x < w; x++) {
                size_t sx = (size_t)x * 8;
                size_t dx = (size_t)x * 4;
                uint8_t b0 = (uint8_t)((r0[sx + 0] + r0[sx + 4] + r1[sx + 0] + r1[sx + 4] + 2) >> 2);
                uint8_t g0 = (uint8_t)((r0[sx + 1] + r0[sx + 5] + r1[sx + 1] + r1[sx + 5] + 2) >> 2);
                uint8_t c0 = (uint8_t)((r0[sx + 2] + r0[sx + 6] + r1[sx + 2] + r1[sx + 6] + 2) >> 2);
                dst[dx + 0] = b0;
                dst[dx + 1] = g0;
                dst[dx + 2] = c0;
                dst[dx + 3] = 255;
                if (b0 > maxRGB) maxRGB = b0;
                if (g0 > maxRGB) maxRGB = g0;
                if (c0 > maxRGB) maxRGB = c0;
            }
        }
    } else {
        int area = scaleDiv * scaleDiv;
        int half = area / 2;
        for (int y = 0; y < h; y++) {
            uint8_t *dst = a + (size_t)y * row;
            for (int x = 0; x < w; x++) {
                int s0 = 0, s1 = 0, s2 = 0;
                for (int dy = 0; dy < scaleDiv; dy++) {
                    const uint8_t *rp = src + (size_t)(y * scaleDiv + dy) * srcBpr + (size_t)(x * scaleDiv) * 4;
                    for (int dx = 0; dx < scaleDiv; dx++) {
                        s0 += rp[dx * 4 + 0];
                        s1 += rp[dx * 4 + 1];
                        s2 += rp[dx * 4 + 2];
                    }
                }
                uint8_t b0 = (uint8_t)((s0 + half) / area);
                uint8_t g0 = (uint8_t)((s1 + half) / area);
                uint8_t c0 = (uint8_t)((s2 + half) / area);
                dst[(size_t)x * 4 + 0] = b0;
                dst[(size_t)x * 4 + 1] = g0;
                dst[(size_t)x * 4 + 2] = c0;
                dst[(size_t)x * 4 + 3] = 255;
                if (b0 > maxRGB) maxRGB = b0;
                if (g0 > maxRGB) maxRGB = g0;
                if (c0 > maxRGB) maxRGB = c0;
            }
        }
    }
    gLbSym.surfUnlock(surf, kIOSurfaceLockReadOnly, NULL);

    /* Reject pure-black snapshots (e.g. Wallpaper poster mid-transition or not yet rendered)
     * so App Library / Today View never cache a black background; live MTMaterialView stays visible. */
    if (maxRGB <= 4) {
        free(a);
        free(b);
        return NULL;
    }

    if (sigma > 0.3) {
        vImage_Buffer bufA = {a, (vImagePixelCount)h, (vImagePixelCount)w, row};
        vImage_Buffer bufB = {b, (vImagePixelCount)h, (vImagePixelCount)w, row};
        uint32_t d = (uint32_t)floor(sigma * 3.0 * sqrt(2.0 * M_PI) / 4.0 + 0.5) | 1u;
        if (d < 3u)
            d = 3u;
        gLbSym.boxConvolve(&bufA, &bufB, NULL, 0, 0, d, d, NULL, kvImageEdgeExtend);
        gLbSym.boxConvolve(&bufB, &bufA, NULL, 0, 0, d, d, NULL, kvImageEdgeExtend);
        gLbSym.boxConvolve(&bufA, &bufB, NULL, 0, 0, d, d, NULL, kvImageEdgeExtend);
        uint8_t *tmp = a;
        a = b;
        b = tmp;
    }
    free(b);

    float satF = (float)sat;
    float bri255 = (float)(bri * 255.0);
    for (size_t i = 0; i < bytes; i += 4) {
        float B = a[i];
        float G = a[i + 1];
        float R = a[i + 2];
        float luma = 0.2126f * R + 0.7152f * G + 0.0722f * B;
        float c[3] = {B, G, R};
        for (int j = 0; j < 3; j++) {
            float val = luma + (c[j] - luma) * satF + bri255;
            a[i + j] = (uint8_t)(val < 0.0f ? 0.0f : (val > 255.0f ? 255.0f : val + 0.5f));
        }
        a[i + 3] = 255;
    }

    CGColorSpaceRef cs = gLbSym.csCreate(gLbSym.kCsSRGB);
    if (!cs) {
        free(a);
        return NULL;
    }
    NSData *data = [NSData dataWithBytesNoCopy:a length:bytes freeWhenDone:YES];
    CGDataProviderRef dp = gLbSym.dpCreate((__bridge CFDataRef)data);
    if (!dp) {
        gLbSym.csRelease(cs);
        return NULL;
    }
    CGImageRef img = gLbSym.imgCreate((size_t)w, (size_t)h, 8, 32, row, cs,
                                      kCGBitmapByteOrder32Little | kCGImageAlphaNoneSkipFirst,
                                      dp, NULL, true, kCGRenderingIntentDefault);
    gLbSym.dpRelease(dp);
    gLbSym.csRelease(cs);
    return img;
}

static void lbSettle(UIView *v, id gen);

static void hsBgThawAll(void);

static void lbInvalidateWallpaperCache(const char *reason)
{
    gLbCachedImg = nil;
    gLbCachedW = 0;
    gLbCachedH = 0;
    gLbCachedStyle = UIUserInterfaceStyleUnspecified;
    gLbCachedAt = 0.0;
    hsBgThawAll();
    if (gLbViews) {
        for (UIView *v in gLbViews.allObjects) {
            if (lbIsWallpaperBackdrop(v))
                lbThaw(v);
        }
    }
    if (reason)
        hcLog("lb-slide: invalidated wallpaper cache (%s)", reason);
}

static BOOL lbWallpaperCacheValid(UIView *v, int W, int H)
{
    if (!gLbCachedImg || gLbCachedW != W || gLbCachedH != H)
        return NO;
    UIUserInterfaceStyle st = v ? v.traitCollection.userInterfaceStyle : UIUserInterfaceStyleUnspecified;
    if (st != gLbCachedStyle)
        return NO;
    /* Keep cached wallpaper valid until style/time/wallpaper/CoverSheet changes; if older than
     * 10 minutes, schedule a non-destructive background refresh without dropping the current image. */
    return YES;
}

static BOOL lbWallpaperCacheNeedsBgRefresh(void)
{
    return (gLbCachedImg != nil && gLbCachedAt > 0.0 && (hcNow() - gLbCachedAt) > 600.0);
}

static void lbPrewarmWallpaperCacheForce(UIView *v, BOOL forceRefresh)
{
    if (gLbCapturing || lbSlideDisabledNow() || !resolveLbSymbols() || !v || !v.window)
        return;
    if (lbState() != 0 || UIAccessibilityIsReduceTransparencyEnabled())
        return;
    CGRect scr = v.window.screen.bounds;
    int W = (int)ceil(scr.size.width);
    int H = (int)ceil(scr.size.height);
    if (W <= 0 || H <= 0)
        return;
    if (!forceRefresh && lbWallpaperCacheValid(v, W, H))
        return;
    UIUserInterfaceStyle style = v.traitCollection.userInterfaceStyle;

    NSMutableArray<NSNumber *> *ctxIds = [NSMutableArray new];
    SEL ctxSel = sel_registerName("_contextId");
    for (UIWindow *w in v.window.windowScene.windows) {
        if (!w.hidden && w.windowLevel < v.window.windowLevel && [w respondsToSelector:ctxSel]) {
            [ctxIds addObject:@(((unsigned (*)(id, SEL))objc_msgSend)(w, ctxSel))];
        }
    }
    if (ctxIds.count == 0)
        return;

    double radius = 9.0, sat = 1.10, bri = -0.020;
    UIView *mat = findMaterialSubview(v);
    double curWgt = mat ? safeDoubleForKey(mat, @"weighting", 0.0) : 0.0;
    if (mat && curWgt >= 0.99 && mat.layer.filters.count > 0) {
        for (id f in mat.layer.filters) {
            NSString *t = [f valueForKey:@"type"];
            if ([t isEqual:@"gaussianBlur"]) {
                double r = safeDoubleForKey(f, @"inputRadius", 0.0);
                if (r > 1.0) radius = r;
            } else if ([t isEqual:@"colorSaturate"]) {
                sat = safeDoubleForKey(f, @"inputAmount", 1.10);
            } else if ([t isEqual:@"colorBrightness"]) {
                bri = safeDoubleForKey(f, @"inputAmount", -0.020);
            }
        }
    }

    /* kCASnapshotModeIncludeContextList renders the included wallpaper context into
     * logical W x H (400x888), unlike ExcludeContextList which renders physical pixels. */
    gLbCapturing = YES;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        IOSurfaceRef surf = lbCaptureSnapshot(ctxIds, W, H);
        CGImageRef imgRef = surf ? lbBlurAndColorize(surf, 1, radius, sat, bri) : NULL;
        if (surf) CFRelease(surf);
        id imgObj = imgRef ? CFBridgingRelease(imgRef) : nil;
        dispatch_async(dispatch_get_main_queue(), ^{
            gLbCapturing = NO;
            if (imgObj) {
                gLbCachedImg = imgObj;
                gLbCachedW = W;
                gLbCachedH = H;
                gLbCachedStyle = style;
                gLbCachedAt = hcNow();
                hcLog("lb-slide: cached blurred wallpaper %dx%d (style=%ld blur=%.1f sat=%.2f bri=%.3f refresh=%d)",
                      W, H, (long)style, radius, sat, bri, (int)forceRefresh);
            }
        });
    });
}

static void lbPrewarmWallpaperCache(UIView *v)
{
    lbPrewarmWallpaperCacheForce(v, NO);
}

static void hsScheduleHomeScreenCapture(UIView *matOpt, double delaySec, BOOL forceRefresh);

static BOOL lbApplySlideCache(UIView *v)
{
    if (!v || !lbIsWallpaperBackdrop(v) || lbSlideDisabledNow() || !resolveLbSymbols())
        return NO;
    if (!v.window || lbState() != 0 || UIAccessibilityIsReduceTransparencyEnabled()) {
        lbRestoreMatIfHidden(v);
        return NO;
    }
    CGRect scr = v.window.screen.bounds;
    int W = (int)ceil(scr.size.width);
    int H = (int)ceil(scr.size.height);
    if (!lbWallpaperCacheValid(v, W, H)) {
        if (gLbCachedImg)
            lbInvalidateWallpaperCache("style-change");
        lbRestoreMatIfHidden(v);
        lbPrewarmWallpaperCache(v);
        return NO;
    }
    if (lbWallpaperCacheNeedsBgRefresh()) {
        lbPrewarmWallpaperCacheForce(v, YES);
    }
    UIView *mat = findMaterialSubview(v);
    if (!mat)
        return NO;
    double wgt = safeDoubleForKey(mat, @"weighting", -1.0);
    if (wgt < 0.0)
        return NO;

    CALayer *pic = objc_getAssociatedObject(v, &kLbPicKey);
    if (wgt <= 0.001) {
        if (pic && !pic.hidden) {
            ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("begin"));
            ((void (*)(id, SEL, BOOL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("setDisableActions:"), YES);
            pic.hidden = YES;
            pic.opacity = 0.0f;
            ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
            hsScheduleHomeScreenCapture(nil, 0.55, NO);
        }
        lbRestoreMatIfHidden(v);
        return YES;
    }

    if (wgt > 1.0)
        wgt = 1.0;
    BOOL newPic = (pic == nil);
    if (!pic) {
        pic = ((id (*)(id, SEL))objc_msgSend)(gLbSym.caLayerCls, sel_registerName("layer"));
        if (gLbSym.kGravityResize)
            pic.contentsGravity = gLbSym.kGravityResize;
        objc_setAssociatedObject(v, &kLbPicKey, pic, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        /* Invalidate any in-flight lbSettle scheduled on the first frame before gLbCachedImg
         * finished warming so lbSettle never stacks a second opaque pic over lb-slide's pic. */
        objc_setAssociatedObject(v, &kLbGenKey, @(++gLbGenSeq), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("begin"));
    ((void (*)(id, SEL, BOOL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("setDisableActions:"), YES);
    if (pic.contents != gLbCachedImg)
        pic.contents = gLbCachedImg;
    pic.frame = [v.layer convertRect:CGRectMake(0, 0, (CGFloat)W, (CGFloat)H) fromLayer:v.window.layer];
    pic.hidden = NO;
    pic.opaque = (wgt >= 0.999);
    pic.opacity = (float)wgt;
    if (newPic || pic.superlayer != v.layer) {
        [v.layer addSublayer:pic];
    }
    ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));

    if (!mat.hidden || objc_getAssociatedObject(mat, &kHcKeepMatHiddenKey) == nil) {
        hcSetMatForceHidden(mat, YES);
        objc_setAssociatedObject(v, &kLbMatHiddenKey, mat, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        if (gLogEnabled && gLbSlideLogs < 24) {
            gLbSlideLogs++;
            hcLog("lb-slide: active %p wgt=%.3f %dx%d (live MTMaterialView hidden)", v, wgt, W, H);
        }
    }
    gLbLastState = 0;
    lbSetTimerRunning(YES);
    return YES;
}

static void lbMoved(UIView *v)
{
    if (!v)
        return;
    if (!gLbViews) {
        gLbViews = [NSHashTable weakObjectsHashTable];
    }
    [gLbViews addObject:v];
    if (lbIsWallpaperBackdrop(v) && !lbSlideDisabledNow() && lbState() == 0 &&
        gLbCachedW > 0 && lbWallpaperCacheValid(v, gLbCachedW, gLbCachedH)) {
        // Wallpaper backdrop stays on static cached pic throughout the swipe (opacity tracks
        // MTMaterialView weighting in hookLb_* post-call) -> 0 live blur passes & 0 GMEM splits.
        return;
    }
    // Fast path during interactive swipes: only thaw if a frozen pic layer is actually mounted,
    // and coalesce settle timers so 60-90 Hz setTransitionProgress: calls do not enqueue 60+ blocks.
    if (objc_getAssociatedObject(v, &kLbPicKey) != nil) {
        lbThaw(v);
    } else {
        objc_setAssociatedObject(v, &kLbGenKey, @(++gLbGenSeq), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    if (gLogEnabled && gLbMovedLogs < 15) {
        gLbMovedLogs++;
        hcLog("lb: moved %s %p frame=(%.0f,%.0f,%.0fx%.0f) subviews=%lu",
              object_getClassName(v), v,
              v.frame.origin.x, v.frame.origin.y, v.frame.size.width, v.frame.size.height,
              (unsigned long)v.subviews.count);
    }
    if (lbDisabledNow() || !resolveLbSymbols()) {
        lbSetTimerRunning(NO);
        return;
    }
    if (objc_getAssociatedObject(v, &kLbPendingKey) != nil) {
        return;
    }
    objc_setAssociatedObject(v, &kLbPendingKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    __weak UIView *weakV = v;
    void (^scheduleCheck)(void) = nil;
    __block void (^checkBlock)(NSNumber *prevGen);
    checkBlock = ^(NSNumber *prevGen) {
        UIView *strongV = weakV;
        if (!strongV) {
            checkBlock = nil;
            return;
        }
        NSNumber *curGen = objc_getAssociatedObject(strongV, &kLbGenKey);
        if (curGen && prevGen && ![curGen isEqualToNumber:prevGen]) {
            // Still moving: wait another 0.35 s without spawning duplicate timers.
            hcAfter(0.35, ^{ checkBlock(curGen); });
            return;
        }
        objc_setAssociatedObject(strongV, &kLbPendingKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        lbSettle(strongV, curGen);
        checkBlock = nil;
    };
    (void)scheduleCheck;
    NSNumber *gen0 = objc_getAssociatedObject(v, &kLbGenKey);
    hcAfter(0.35, ^{ checkBlock(gen0); });
}

static void lbLogBail(const char *reason, UIView *v, int st, double w)
{
    if (gLogEnabled && gLbBailLogs < 25) {
        gLbBailLogs++;
        hcLog("lb: bail(%s) %p state=%d weighting=%.3f alpha=%.2f hidden=%d",
              reason, v, st, w, v.alpha, (int)v.hidden);
    }
}

static void lbSettle(UIView *v, id gen)
{
    int st = lbState();
    if (st != 0 || lbDisabledNow()) {
        lbLogBail("state", v, st, -1.0);
        lbSetTimerRunning(NO);
        return;
    }
    if (lbIsWallpaperBackdrop(v) && !lbSlideDisabledNow() &&
        ((gLbCachedW > 0 && lbWallpaperCacheValid(v, gLbCachedW, gLbCachedH)) ||
         objc_getAssociatedObject(v, &kLbPicKey) != nil)) {
        return;
    }
    UIView *mat = findMaterialSubview(v);
    if (objc_getAssociatedObject(v, &kLbGenKey) != gen) {
        return;
    }
    if (!v.window || !mat || UIAccessibilityIsReduceTransparencyEnabled()) {
        lbLogBail(!v.window ? "no-win" : (!mat ? "no-mat" : "reduce-transp"), v, st, -1.0);
        lbSetTimerRunning(NO);
        return;
    }
    for (UIView *p = v; p; p = p.superview) {
        if (p.hidden || p.alpha < 0.999) {
            lbLogBail("anc-hidden-alpha", v, st, p.alpha);
            lbSetTimerRunning(NO);
            return;
        }
    }
    double wgt = safeDoubleForKey(mat, @"weighting", 1.0);
    if (wgt < 0.999) {
        lbLogBail("weighting", v, st, wgt);
        lbSetTimerRunning(NO);
        return;
    }

    NSArray *filters = mat.layer.filters;
    if (filters.count == 0) {
        lbLogBail("no-filters", v, st, wgt);
        lbSetTimerRunning(NO);
        return;
    }
    double radius = 0.0, sat = 1.0, bri = 0.0;
    for (id f in filters) {
        NSString *t = [f valueForKey:@"type"];
        if ([t isEqual:@"gaussianBlur"])
            radius = safeDoubleForKey(f, @"inputRadius", 0.0);
        else if ([t isEqual:@"colorSaturate"])
            sat = safeDoubleForKey(f, @"inputAmount", 1.0);
        else if ([t isEqual:@"colorBrightness"])
            bri = safeDoubleForKey(f, @"inputAmount", 0.0);
        else {
            hcLog("lb: unsupported filter %s, leaving live", t.UTF8String);
            lbSetTimerRunning(NO);
            return;
        }
    }

    NSMutableArray<NSNumber *> *ctxIds = [NSMutableArray new];
    SEL ctxSel = sel_registerName("_contextId");
    for (UIWindow *w in v.window.windowScene.windows) {
        if (!w.hidden && w.windowLevel < v.window.windowLevel && [w respondsToSelector:ctxSel]) {
            [ctxIds addObject:@(((unsigned (*)(id, SEL))objc_msgSend)(w, ctxSel))];
        }
    }
    if (ctxIds.count == 0) {
        for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
            if (![s isKindOfClass:UIWindowScene.class])
                continue;
            for (UIWindow *w in ((UIWindowScene *)s).windows) {
                if (!w.hidden && w.windowLevel < v.window.windowLevel && [w respondsToSelector:ctxSel]) {
                    [ctxIds addObject:@(((unsigned (*)(id, SEL))objc_msgSend)(w, ctxSel))];
                }
            }
        }
    }
    if (ctxIds.count == 0) {
        lbSetTimerRunning(NO);
        return;
    }

    CGRect scr = v.window.screen.bounds;
    int W = (int)ceil(scr.size.width);
    int H = (int)ceil(scr.size.height);
    if (W <= 0 || H <= 0)
        return;
    UIUserInterfaceStyle style = v.traitCollection.userInterfaceStyle;

    __weak UIView *weakV = v;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        IOSurfaceRef surf = lbCaptureSnapshot(ctxIds, W, H);
        if (!surf)
            return;
        CGImageRef imgRef = lbBlurAndColorize(surf, 1, radius, sat, bri);
        CFRelease(surf);
        if (!imgRef)
            return;
        id imgObj = CFBridgingRelease(imgRef);

        dispatch_async(dispatch_get_main_queue(), ^{
            UIView *u = weakV;
            if (!u || objc_getAssociatedObject(u, &kLbGenKey) != gen || !u.window || lbState() != 0)
                return;
            if (lbIsWallpaperBackdrop(u) && !lbSlideDisabledNow() &&
                objc_getAssociatedObject(u, &kLbPicKey) != nil)
                return;
            CALayer *oldPic = objc_getAssociatedObject(u, &kLbPicKey);
            CALayer *pic = ((id (*)(id, SEL))objc_msgSend)(gLbSym.caLayerCls, sel_registerName("layer"));
            pic.contents = imgObj;
            pic.opaque = YES;
            if (gLbSym.kGravityResize)
                pic.contentsGravity = gLbSym.kGravityResize;
            ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("begin"));
            ((void (*)(id, SEL, BOOL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("setDisableActions:"), YES);
            if (oldPic)
                [oldPic removeFromSuperlayer];
            pic.frame = [u.layer convertRect:CGRectMake(0, 0, (CGFloat)W, (CGFloat)H) fromLayer:u.window.layer];
            [u.layer addSublayer:pic];
            ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
            objc_setAssociatedObject(u, &kLbPicKey, pic, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            if (lbIsWallpaperBackdrop(u)) {
                gLbCachedImg = imgObj;
                gLbCachedW = W;
                gLbCachedH = H;
                gLbCachedStyle = style;
                gLbCachedAt = hcNow();
            }
            gLbLastState = 0;
            lbSetTimerRunning(YES);
            hcLog("lb: frozen opaque backdrop %dx%d (blur=%.1f sat=%.2f bri=%.3f)", W, H, radius, sat, bri);
        });
    });
}

static void lbTick(void)
{
    if (!gLbViews || gLbViews.count == 0) {
        lbSetTimerRunning(NO);
        return;
    }
    int st = lbState();
    if (st == gLbLastState)
        return;
    int prevSt = gLbLastState;
    gLbLastState = st;
    if (st & 1) {
        // CoverSheet appeared: invalidate wallpaper cache in case user edits wallpaper or day/night shifted.
        lbInvalidateWallpaperCache("coversheet");
    }
    NSArray<UIView *> *views = gLbViews.allObjects;
    if (views.count == 0) {
        lbSetTimerRunning(NO);
        return;
    }
    for (UIView *v in views) {
        if (!v.window)
            continue;
        if (st != 0) {
            lbThaw(v);
        } else if ((prevSt & 1) && lbIsWallpaperBackdrop(v)) {
            __weak UIView *weakV = v;
            hcAfter(0.60, ^{
                UIView *sv = weakV;
                if (sv && lbState() == 0)
                    lbPrewarmWallpaperCache(sv);
            });
        } else {
            lbMoved(v);
        }
    }
}

#define DEFINE_LB_HOOK(NAME, ARG_T)                                           \
    static void (*origLb_##NAME)(id, SEL, ARG_T);                             \
    static void hookLb_##NAME(UIView *self, SEL _cmd, ARG_T arg)              \
    {                                                                         \
        lbMoved(self);                                                        \
        origLb_##NAME(self, _cmd, arg);                                       \
        if (lbIsWallpaperBackdrop(self)) {                                    \
            lbApplySlideCache(self);                                          \
        }                                                                     \
    }

DEFINE_LB_HOOK(tp, double)
DEFINE_LB_HOOK(sw, double)
DEFINE_LB_HOOK(ct, BOOL)
DEFINE_LB_HOOK(ci, BOOL)
DEFINE_LB_HOOK(pb, BOOL)
DEFINE_LB_HOOK(pt, long)

/* ---- Control Centre settled full-screen background blur freeze (cc-bg-freeze) ----
 * Replaces SBControlCenterWindow's full-screen live MTMaterialLayer (gaussianBlur +
 * colorMatrix) with an opaque static CALayer once the open blur animation settles,
 * occlusion-culling the entire Home Screen / app behind Control Centre during all
 * Favorites <-> Music <-> Connectivity swipes, and thawing immediately on close. */
static char kCcBgPicKey;
static char kCcBgCapKey;
static char kCcBgGenKey;
static char kCcOrigGrpKey;
static char kCcPinnedGrpKey;
static NSUInteger gCcBgGenSeq = 0;
static NSHashTable<UIView *> *gCcBgFrozenViews = nil;
static NSHashTable<UIView *> *gCcBgCapHosts = nil;
static NSHashTable<CALayer *> *gCcGroupedBackdrops = nil;
static BOOL gInCcGrpUpdate = NO;

typedef void (*CcMatWeightFn)(id, SEL, double);
static CcMatWeightFn origCcMatSetWeighting;
typedef void (*CcSetObjFn)(id, SEL, id);
static CcSetObjFn origBdSetGroupName;

static BOOL ccBgDisabledNow(void)
{
    return !gCcBgFreezeEnabled || lbDisabledNow() || access("/private/var/db/hc-cc-bg.off", F_OK) == 0;
}

static BOOL ccBdGroupDisabledNow(void)
{
    return !gCcBdGroupEnabled || lbDisabledNow() || access("/private/var/db/hc-cc-bd-group.off", F_OK) == 0;
}

static BOOL ccLayerIsInCcGrid(CALayer *l)
{
    id del = l.delegate;
    if (!del || ![del isKindOfClass:UIView.class])
        return NO;
    UIView *v = (UIView *)del;
    UIWindow *w = v.window;
    if (!w)
        return NO;
    const char *wcls = object_getClassName(w);
    if (!wcls || strstr(wcls, "ControlCenter") == NULL)
        return NO;
    SEL capSel = sel_registerName("captureOnly");
    if ([l respondsToSelector:capSel] && ((BOOL (*)(id, SEL))objc_msgSend)(l, capSel))
        return NO;
    int d = 0;
    for (UIView *p = v.superview; p && p != w && d < 24; p = p.superview, d++) {
        const char *pc = object_getClassName(p);
        if (pc && strstr(pc, "CCUIIconListView") != NULL)
            return YES;
    }
    return NO;
}

static void hookBdSetGroupName(CALayer *self, SEL _cmd, id grp)
{
    if (!gInCcGrpUpdate && NSThread.isMainThread && !ccBdGroupDisabledNow()) {
        NSString *pinned = objc_getAssociatedObject(self, &kCcPinnedGrpKey);
        if (pinned) {
            if (!grp || ![grp isEqual:pinned]) {
                objc_setAssociatedObject(self, &kCcOrigGrpKey, grp ? grp : (id)NSNull.null,
                                         OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                origBdSetGroupName(self, _cmd, pinned);
                return;
            }
        } else if (gCcBgCapHosts && gCcBgCapHosts.count > 0 &&
                   [grp isKindOfClass:NSString.class] &&
                   [(NSString *)grp hasPrefix:@"_GlassGroup-"] &&
                   ccLayerIsInCcGrid(self)) {
            NSString *target = @"oneios.cc.bg";
            objc_setAssociatedObject(self, &kCcOrigGrpKey, grp, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            objc_setAssociatedObject(self, &kCcPinnedGrpKey, target, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            if (!gCcGroupedBackdrops)
                gCcGroupedBackdrops = [NSHashTable weakObjectsHashTable];
            [gCcGroupedBackdrops addObject:self];
            origBdSetGroupName(self, _cmd, target);
            return;
        }
    }
    origBdSetGroupName(self, _cmd, grp);
}

static void ccSetBackdropGroupName(CALayer *bd, NSString *grp)
{
    if (!bd)
        return;
    SEL s = sel_registerName("setGroupName:");
    if ([bd respondsToSelector:s]) {
        ((void (*)(id, SEL, id))objc_msgSend)(bd, s, grp);
    }
}

static NSString *ccGetBackdropGroupName(CALayer *bd)
{
    if (!bd)
        return nil;
    SEL s = sel_registerName("groupName");
    if ([bd respondsToSelector:s]) {
        id r = ((id (*)(id, SEL))objc_msgSend)(bd, s);
        return [r isKindOfClass:NSString.class] ? (NSString *)r : nil;
    }
    return nil;
}

static BOOL ccLayerHasGlassBgFilter(CALayer *l)
{
    NSArray *filts = l.filters;
    for (id f in filts) {
        @try {
            id t = [f valueForKey:@"type"];
            if ([t isKindOfClass:NSString.class] && [(NSString *)t isEqualToString:@"glassBackground"])
                return YES;
        } @catch (__unused id e) {
        }
    }
    return NO;
}

static void ccCollectGridGlassBackdrops(CALayer *layer, Class bdCls, BOOL inList,
                                        NSMutableArray<CALayer *> *out, int depth)
{
    if (!layer || depth > 34)
        return;
    BOOL nowInList = inList;
    if (!nowInList && layer.delegate && [layer.delegate isKindOfClass:UIView.class]) {
        const char *vc = object_getClassName(layer.delegate);
        if (vc && strstr(vc, "CCUIIconListView") != NULL) {
            nowInList = YES;
        }
    }
    if (nowInList && bdCls && [layer isKindOfClass:bdCls]) {
        BOOL capOnly = NO;
        SEL capSel = sel_registerName("captureOnly");
        if ([layer respondsToSelector:capSel]) {
            capOnly = ((BOOL (*)(id, SEL))objc_msgSend)(layer, capSel);
        }
        if (!capOnly && ccLayerHasGlassBgFilter(layer)) {
            [out addObject:layer];
        }
    }
    for (CALayer *sub in layer.sublayers) {
        ccCollectGridGlassBackdrops(sub, bdCls, nowInList, out, depth + 1);
    }
}

static void ccBdGroupUngroupAll(void)
{
    if (!gCcGroupedBackdrops)
        return;
    gInCcGrpUpdate = YES;
    for (CALayer *bd in gCcGroupedBackdrops.allObjects) {
        objc_setAssociatedObject(bd, &kCcPinnedGrpKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        id orig = objc_getAssociatedObject(bd, &kCcOrigGrpKey);
        if (orig) {
            ccSetBackdropGroupName(bd, [orig isKindOfClass:NSString.class] ? (NSString *)orig : nil);
            objc_setAssociatedObject(bd, &kCcOrigGrpKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
    }
    gInCcGrpUpdate = NO;
    [gCcGroupedBackdrops removeAllObjects];
}

static int ccBdGroupAttach(UIWindow *ccWin, NSString *groupName)
{
    if (!ccWin || ccBdGroupDisabledNow())
        return 0;
    Class bdCls = objc_getClass("CABackdropLayer");
    if (!bdCls)
        return 0;
    NSMutableArray<CALayer *> *bds = [NSMutableArray new];
    ccCollectGridGlassBackdrops(ccWin.layer, bdCls, NO, bds, 0);
    if (!gCcGroupedBackdrops)
        gCcGroupedBackdrops = [NSHashTable weakObjectsHashTable];
    int n = 0;
    int changed = 0;
    int nonNilOrig = 0;
    gInCcGrpUpdate = YES;
    for (CALayer *bd in bds) {
        if (objc_getAssociatedObject(bd, &kCcOrigGrpKey) == nil) {
            NSString *orig = ccGetBackdropGroupName(bd);
            if (orig)
                nonNilOrig++;
            objc_setAssociatedObject(bd, &kCcOrigGrpKey, orig ? (id)orig : (id)NSNull.null,
                                     OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
        objc_setAssociatedObject(bd, &kCcPinnedGrpKey, groupName, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        NSString *cur = ccGetBackdropGroupName(bd);
        if (!cur || ![cur isEqualToString:groupName]) {
            ccSetBackdropGroupName(bd, groupName);
            changed++;
        }
        [gCcGroupedBackdrops addObject:bd];
        n++;
    }
    gInCcGrpUpdate = NO;
    if (changed > 0) {
        hcLog("cc-bd-group: attached %d grid glass backdrops to '%s' (changed=%d origNonNil=%d)",
              n, groupName.UTF8String, changed, nonNilOrig);
    }
    return n;
}

static BOOL ccIsFullScreenMatInCcWindow(UIView *v)
{
    if (!v || !v.window || !v.superview)
        return NO;
    const char *wcls = object_getClassName(v.window);
    if (!wcls || strstr(wcls, "ControlCenter") == NULL)
        return NO;
    CGRect b = v.bounds;
    return (b.size.width >= 380.0 && b.size.height >= 700.0);
}

static BOOL ccViewAncestorsVisible(UIView *v)
{
    for (UIView *p = v; p; p = p.superview) {
        if (p.hidden || p.alpha < 0.99)
            return NO;
    }
    return YES;
}

static void ccCollectFullScreenMats(UIView *view, Class matCls, NSMutableArray<UIView *> *out)
{
    if (!view)
        return;
    if (matCls && [view isKindOfClass:matCls]) {
        CGRect b = view.bounds;
        if (b.size.width >= 380.0 && b.size.height >= 700.0 && layerHasBlurFilter(view.layer)) {
            [out addObject:view];
        }
        return;
    }
    for (UIView *sub in view.subviews) {
        ccCollectFullScreenMats(sub, matCls, out);
    }
}

static void ccBgSetCapsHidden(UIWindow *ccWin, BOOL hidden)
{
    if (!gCcBgCapHosts || gCcBgCapHosts.count == 0 || !gLbSym.caTransactionCls)
        return;
    BOOL began = NO;
    for (UIView *mat in gCcBgCapHosts.allObjects) {
        if (ccWin && mat.window && mat.window != ccWin)
            continue;
        CALayer *cap = objc_getAssociatedObject(mat, &kCcBgCapKey);
        if (cap && cap.hidden != hidden) {
            if (!began) {
                ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("begin"));
                ((void (*)(id, SEL, BOOL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("setDisableActions:"), YES);
                began = YES;
            }
            cap.hidden = hidden;
        }
    }
    if (began) {
        ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
    }
}

/* Thaws ONLY the frozen static backdrop image (pic) and un-hides the live MTMaterialView
 * so the next CC open animation captures the current screen fresh, while keeping the
 * shared captureOnly CABackdropLayer (cap) and 27 grouped grid backdrops intact. This
 * avoids a synchronous 27-layer groupName teardown stall (~130 ms) and keeps CC open/close
 * at 1 backdrop capture/frame instead of 15 separate R800x1776 restarts/frame. */
static void ccBgThawPicOnly(UIWindow *ccWin)
{
    if (ccWin) {
        objc_setAssociatedObject(ccWin, &kCcBgGenKey, @(++gCcBgGenSeq), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    if (!gCcBgFrozenViews || gCcBgFrozenViews.count == 0)
        return;
    for (UIView *mat in gCcBgFrozenViews.allObjects) {
        if (ccWin && mat.window && mat.window != ccWin)
            continue;
        hcSetMatForceHidden(mat, NO);
        CALayer *pic = objc_getAssociatedObject(mat, &kCcBgPicKey);
        if (pic && gLbSym.caTransactionCls) {
            ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("begin"));
            ((void (*)(id, SEL, BOOL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("setDisableActions:"), YES);
            [pic removeAnimationForKey:@"oneios.cc.fade"];
            [pic removeFromSuperlayer];
            ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
            objc_setAssociatedObject(mat, &kCcBgPicKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
    }
    [gCcBgFrozenViews removeAllObjects];
}

/* Full teardown (pic + shared captureOnly backdrop + original groupName restoration).
 * Used when an expanded-module overlay activates or when cc-bg / cc-bd-group is disabled. */
static void ccBgThawAll(UIWindow *ccWin)
{
    ccBgThawPicOnly(ccWin);
    ccBdGroupUngroupAll();
    if (!gCcBgCapHosts)
        return;
    for (UIView *mat in gCcBgCapHosts.allObjects) {
        if (ccWin && mat.window && mat.window != ccWin)
            continue;
        CALayer *cap = objc_getAssociatedObject(mat, &kCcBgCapKey);
        if (cap && gLbSym.caTransactionCls) {
            ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("begin"));
            ((void (*)(id, SEL, BOOL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("setDisableActions:"), YES);
            [cap removeFromSuperlayer];
            ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
            objc_setAssociatedObject(mat, &kCcBgCapKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
    }
    [gCcBgCapHosts removeAllObjects];
}

static CGImageRef ccBlurAndApplyMatrices(IOSurfaceRef surf, int scaleDiv, double sigma,
                                         const float (*mats)[20], int nMats)
{
    int sw = (int)gLbSym.surfW(surf);
    int sh = (int)gLbSym.surfH(surf);
    if (sw <= 0 || sh <= 0)
        return NULL;
    if (scaleDiv < 1)
        scaleDiv = 1;
    int w = sw / scaleDiv;
    int h = sh / scaleDiv;
    if (w <= 0 || h <= 0)
        return NULL;
    size_t row = (size_t)w * 4;
    size_t bytes = row * (size_t)h;
    uint8_t *a = (uint8_t *)malloc(bytes);
    uint8_t *b = (uint8_t *)malloc(bytes);
    if (!a || !b) {
        free(a);
        free(b);
        return NULL;
    }

    gLbSym.surfLock(surf, kIOSurfaceLockReadOnly, NULL);
    const uint8_t *src = (const uint8_t *)gLbSym.surfBase(surf);
    size_t srcBpr = gLbSym.surfBpr(surf);
    if (!src || srcBpr < (size_t)sw * 4) {
        gLbSym.surfUnlock(surf, kIOSurfaceLockReadOnly, NULL);
        free(a);
        free(b);
        return NULL;
    }
    if (scaleDiv == 1) {
        for (int y = 0; y < h; y++) {
            memcpy(a + (size_t)y * row, src + (size_t)y * srcBpr, row);
        }
    } else if (scaleDiv == 2) {
        for (int y = 0; y < h; y++) {
            const uint8_t *r0 = src + (size_t)(y * 2) * srcBpr;
            const uint8_t *r1 = r0 + srcBpr;
            uint8_t *dst = a + (size_t)y * row;
            for (int x = 0; x < w; x++) {
                size_t sx = (size_t)x * 8;
                size_t dx = (size_t)x * 4;
                dst[dx + 0] = (uint8_t)((r0[sx + 0] + r0[sx + 4] + r1[sx + 0] + r1[sx + 4] + 2) >> 2);
                dst[dx + 1] = (uint8_t)((r0[sx + 1] + r0[sx + 5] + r1[sx + 1] + r1[sx + 5] + 2) >> 2);
                dst[dx + 2] = (uint8_t)((r0[sx + 2] + r0[sx + 6] + r1[sx + 2] + r1[sx + 6] + 2) >> 2);
                dst[dx + 3] = 255;
            }
        }
    } else {
        int area = scaleDiv * scaleDiv;
        int half = area / 2;
        for (int y = 0; y < h; y++) {
            uint8_t *dst = a + (size_t)y * row;
            for (int x = 0; x < w; x++) {
                int s0 = 0, s1 = 0, s2 = 0;
                for (int dy = 0; dy < scaleDiv; dy++) {
                    const uint8_t *rp = src + (size_t)(y * scaleDiv + dy) * srcBpr + (size_t)(x * scaleDiv) * 4;
                    for (int dx = 0; dx < scaleDiv; dx++) {
                        s0 += rp[dx * 4 + 0];
                        s1 += rp[dx * 4 + 1];
                        s2 += rp[dx * 4 + 2];
                    }
                }
                dst[(size_t)x * 4 + 0] = (uint8_t)((s0 + half) / area);
                dst[(size_t)x * 4 + 1] = (uint8_t)((s1 + half) / area);
                dst[(size_t)x * 4 + 2] = (uint8_t)((s2 + half) / area);
                dst[(size_t)x * 4 + 3] = 255;
            }
        }
    }
    gLbSym.surfUnlock(surf, kIOSurfaceLockReadOnly, NULL);

    if (sigma > 0.3) {
        vImage_Buffer bufA = {a, (vImagePixelCount)h, (vImagePixelCount)w, row};
        vImage_Buffer bufB = {b, (vImagePixelCount)h, (vImagePixelCount)w, row};
        uint32_t d = (uint32_t)floor(sigma * 3.0 * sqrt(2.0 * M_PI) / 4.0 + 0.5) | 1u;
        if (d < 3u)
            d = 3u;
        gLbSym.boxConvolve(&bufA, &bufB, NULL, 0, 0, d, d, NULL, kvImageEdgeExtend);
        gLbSym.boxConvolve(&bufB, &bufA, NULL, 0, 0, d, d, NULL, kvImageEdgeExtend);
        gLbSym.boxConvolve(&bufA, &bufB, NULL, 0, 0, d, d, NULL, kvImageEdgeExtend);
        uint8_t *tmp = a;
        a = b;
        b = tmp;
    }
    free(b);

    const float inv255 = 1.0f / 255.0f;
    for (size_t i = 0; i < bytes; i += 4) {
        float B = a[i] * inv255;
        float G = a[i + 1] * inv255;
        float R = a[i + 2] * inv255;
        for (int m = 0; m < nMats; m++) {
            const float *cm = mats[m];
            float nR = cm[0] * R + cm[1] * G + cm[2] * B + cm[3] + cm[4];
            float nG = cm[5] * R + cm[6] * G + cm[7] * B + cm[8] + cm[9];
            float nB = cm[10] * R + cm[11] * G + cm[12] * B + cm[13] + cm[14];
            R = nR;
            G = nG;
            B = nB;
        }
        float c[3] = {B * 255.0f, G * 255.0f, R * 255.0f};
        for (int j = 0; j < 3; j++) {
            float val = c[j];
            a[i + j] = (uint8_t)(val < 0.0f ? 0.0f : (val > 255.0f ? 255.0f : val + 0.5f));
        }
        a[i + 3] = 255;
    }

    CGColorSpaceRef cs = gLbSym.csCreate(gLbSym.kCsSRGB);
    if (!cs) {
        free(a);
        return NULL;
    }
    NSData *data = [NSData dataWithBytesNoCopy:a length:bytes freeWhenDone:YES];
    CGDataProviderRef dp = gLbSym.dpCreate((__bridge CFDataRef)data);
    if (!dp) {
        gLbSym.csRelease(cs);
        return NULL;
    }
    CGImageRef img = gLbSym.imgCreate((size_t)w, (size_t)h, 8, 32, row, cs,
                                      kCGBitmapByteOrder32Little | kCGImageAlphaNoneSkipFirst,
                                      dp, NULL, true, kCGRenderingIntentDefault);
    gLbSym.dpRelease(dp);
    gLbSym.csRelease(cs);
    return img;
}

static BOOL cmIsIdentity(const float cm[20])
{
    static const float idm[20] = {
        1, 0, 0, 0, 0,
        0, 1, 0, 0, 0,
        0, 0, 1, 0, 0,
        0, 0, 0, 1, 0,
    };
    for (int i = 0; i < 20; i++) {
        if (fabsf(cm[i] - idm[i]) > 1e-4f)
            return NO;
    }
    return YES;
}

static void ccEnsureSharedBackdropCap(UIWindow *ccWin, NSNumber *gen, int attempt)
{
    if (!ccWin || ccWin.hidden || ccBdGroupDisabledNow() || !resolveLbSymbols() ||
        UIAccessibilityIsReduceTransparencyEnabled()) {
        return;
    }
    NSNumber *curGen = objc_getAssociatedObject(ccWin, &kCcBgGenKey);
    if (!curGen || ![curGen isEqualToNumber:gen])
        return;

    Class matCls = objc_getClass("MTMaterialView");
    NSMutableArray<UIView *> *matsFound = [NSMutableArray new];
    ccCollectFullScreenMats(ccWin, matCls, matsFound);
    UIView *u = nil;
    for (UIView *m in matsFound) {
        if (ccViewAncestorsVisible(m) && safeDoubleForKey(m, @"weighting", 0.0) >= 0.99) {
            u = m;
            break;
        }
    }
    if (!u || !u.superview) {
        if (attempt < 3) {
            __weak UIWindow *weakWin = ccWin;
            hcAfter(0.20, ^{
                UIWindow *sw = weakWin;
                if (sw) ccEnsureSharedBackdropCap(sw, gen, attempt + 1);
            });
        }
        return;
    }

    CALayer *cap = objc_getAssociatedObject(u, &kCcBgCapKey);
    BOOL newCap = NO;
    if (!cap) {
        Class bdCls = objc_getClass("CABackdropLayer");
        if (!bdCls)
            return;
        cap = ((id (*)(id, SEL))objc_msgSend)(bdCls, sel_registerName("layer"));
        cap.frame = u.frame;
        SEL setCapSel = sel_registerName("setCaptureOnly:");
        if ([cap respondsToSelector:setCapSel])
            ((void (*)(id, SEL, BOOL))objc_msgSend)(cap, setCapSel, YES);
        SEL setScSel = sel_registerName("setScale:");
        Method scm = class_getInstanceMethod(bdCls, setScSel);
        if (scm) {
            char argt[16] = {0};
            method_getArgumentType(scm, 2, argt, sizeof(argt));
            if (argt[0] == 'd')
                ((void (*)(id, SEL, double))objc_msgSend)(cap, setScSel, 0.25);
            else if (argt[0] == 'f')
                ((void (*)(id, SEL, float))objc_msgSend)(cap, setScSel, 0.25f);
        }
        ccSetBackdropGroupName(cap, @"oneios.cc.bg");
        newCap = YES;
    }
    ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("begin"));
    ((void (*)(id, SEL, BOOL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("setDisableActions:"), YES);
    cap.frame = u.frame;
    cap.hidden = NO;
    if (cap.superlayer != u.superview.layer) {
        [u.superview.layer insertSublayer:cap above:u.layer];
    }
    ccBdGroupAttach(ccWin, @"oneios.cc.bg");
    ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
    if (newCap) {
        objc_setAssociatedObject(u, &kCcBgCapKey, cap, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        if (!gCcBgCapHosts)
            gCcBgCapHosts = [NSHashTable weakObjectsHashTable];
        [gCcBgCapHosts addObject:u];
        hcLog("cc-bd-group: mounted shared captureOnly cap above live 0.25x MTMaterialView %p", u);
    }
}

static void ccBgFreezeAttempt(UIWindow *ccWin, NSNumber *gen, int attempt)
{
    if (!ccWin || ccWin.hidden || ccBgDisabledNow() || !resolveLbSymbols() ||
        UIAccessibilityIsReduceTransparencyEnabled()) {
        return;
    }
    NSNumber *curGen = objc_getAssociatedObject(ccWin, &kCcBgGenKey);
    if (!curGen || ![curGen isEqualToNumber:gen])
        return;

    Class matCls = objc_getClass("MTMaterialView");
    NSMutableArray<UIView *> *matsFound = [NSMutableArray new];
    ccCollectFullScreenMats(ccWin, matCls, matsFound);
    UIView *targetMat = nil;
    for (UIView *m in matsFound) {
        BOOL vis = ccViewAncestorsVisible(m);
        double wgt = safeDoubleForKey(m, @"weighting", 0.0);
        const char *g1 = m.superview ? object_getClassName(m.superview) : "-";
        const char *g2 = (m.superview && m.superview.superview) ? object_getClassName(m.superview.superview) : "-";
        hcLog("cc-bg: scan %p %s/%s vis=%d wgt=%.2f anims=%lu",
              m, g1, g2, (int)vis, wgt, (unsigned long)m.layer.animationKeys.count);
        if (vis && wgt >= 0.99 && !targetMat) {
            targetMat = m;
        }
    }
    if (!targetMat) {
        if (attempt < 3) {
            __weak UIWindow *weakWin = ccWin;
            hcAfter(0.20, ^{
                UIWindow *sw = weakWin;
                if (sw) ccBgFreezeAttempt(sw, gen, attempt + 1);
            });
        }
        return;
    }
    if (objc_getAssociatedObject(targetMat, &kCcBgPicKey) != nil)
        return;
    /* Wait until open blur-in CAAnimation finishes so opening CC never snaps. */
    if (targetMat.layer.animationKeys.count > 0 && attempt < 4) {
        __weak UIWindow *weakWin = ccWin;
        hcAfter(0.18, ^{
            UIWindow *sw = weakWin;
            if (sw) ccBgFreezeAttempt(sw, gen, attempt + 1);
        });
        return;
    }

    UIView *mat = targetMat;
    double radius = 0.0;
    float mats[4][20];
    int nMats = 0;
    for (id f in mat.layer.filters) {
        @try {
            NSString *t = [f valueForKey:@"type"];
            if ([t isEqualToString:@"gaussianBlur"]) {
                radius = safeDoubleForKey(f, @"inputRadius", 0.0);
            } else if ([t isEqualToString:@"colorMatrix"] && nMats < 4) {
                id mv = [f valueForKey:@"inputColorMatrix"];
                if ([mv isKindOfClass:NSValue.class]) {
                    NSUInteger sz = 0;
                    NSGetSizeAndAlignment([mv objCType], &sz, NULL);
                    if (sz == sizeof(mats[0])) {
                        float tmp[20];
                        [mv getValue:tmp];
                        if (!cmIsIdentity(tmp)) {
                            memcpy(mats[nMats], tmp, sizeof(tmp));
                            nMats++;
                        }
                    }
                }
            }
        } @catch (__unused id e) {
        }
    }
    if (radius <= 0.5)
        return;

    /* Prefer ExcludeContextList (excluding SBControlCenterWindow and any SpringBoard window at
     * or above its level, e.g. Dynamic Island / alerts) so opening CC over ANY foreground app
     * (Settings, Safari, Photos, etc.) or Lock Screen captures that exact app behind CC. */
    BOOL useExclude = (gLbSym.kSnapModeExclude != nil);
    int curLbState = lbState();
    NSMutableArray<NSNumber *> *ctxIds = [NSMutableArray new];
    NSMutableArray<NSNumber *> *fallbackIds = [NSMutableArray new];
    SEL ctxSel = sel_registerName("_contextId");
    if (useExclude && [ccWin respondsToSelector:ctxSel]) {
        [ctxIds addObject:@(((unsigned (*)(id, SEL))objc_msgSend)(ccWin, ctxSel))];
    }
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (![s isKindOfClass:UIWindowScene.class])
            continue;
        for (UIWindow *w in ((UIWindowScene *)s).windows) {
            if (![w respondsToSelector:ctxSel])
                continue;
            if (useExclude && w != ccWin && !w.hidden && w.windowLevel >= ccWin.windowLevel) {
                [ctxIds addObject:@(((unsigned (*)(id, SEL))objc_msgSend)(w, ctxSel))];
            } else if (!w.hidden && w.alpha > 0.01 && w.windowLevel < ccWin.windowLevel) {
                [fallbackIds addObject:@(((unsigned (*)(id, SEL))objc_msgSend)(w, ctxSel))];
            }
        }
    }
    if (!useExclude) {
        if (curLbState & 2)
            return;
        ctxIds = fallbackIds;
    }
    if (ctxIds.count == 0)
        return;

    id snapMode = useExclude ? gLbSym.kSnapModeExclude : gLbSym.kSnapModeInclude;
    CGRect scr = ccWin.screen.bounds;
    int W = (int)ceil(scr.size.width);
    int H = (int)ceil(scr.size.height);
    if (W <= 0 || H <= 0)
        return;
    /* CARenderServerSnapshot renders the physical display pixels (W*scale x H*scale, e.g.
     * 800x1776 on Honor 90 @2x) starting at (0,0). Capturing at native physical dimensions
     * and box-downsampling by scaleDiv to W x H (400x888, 64B-aligned) frames the entire
     * screen 1:1 with zero top-left zoom/cropping and exact blur sigma in logical points. */
    int scaleDiv = (int)llround(ccWin.screen.scale);
    if (scaleDiv < 1) scaleDiv = 1;
    if (scaleDiv > 3) scaleDiv = 3;
    int capW = W * scaleDiv;
    int capH = H * scaleDiv;
    double scaledSigma = radius;

    NSData *matData = (nMats > 0) ? [NSData dataWithBytes:mats length:(size_t)nMats * sizeof(mats[0])] : nil;
    double t0 = hcNow();
    __weak UIView *weakMat = mat;
    __weak UIWindow *weakWin = ccWin;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        BOOL usedExcl = useExclude;
        int effDiv = useExclude ? scaleDiv : 1;
        int effW = useExclude ? capW : W;
        int effH = useExclude ? capH : H;
        IOSurfaceRef surf = lbCaptureSnapshotWithMode(ctxIds, snapMode, effW, effH);
        if (!surf && useExclude && fallbackIds.count > 0 && !(curLbState & 2)) {
            usedExcl = NO;
            effDiv = 1;
            effW = W;
            effH = H;
            surf = lbCaptureSnapshotWithMode(fallbackIds, gLbSym.kSnapModeInclude, effW, effH);
        }
        if (!surf)
            return;
        const float (*matPtr)[20] = matData ? (const float (*)[20])matData.bytes : NULL;
        CGImageRef imgRef = ccBlurAndApplyMatrices(surf, effDiv, scaledSigma, matPtr, nMats);
        CFRelease(surf);
        if (!imgRef)
            return;
        id imgObj = CFBridgingRelease(imgRef);

        dispatch_async(dispatch_get_main_queue(), ^{
            UIView *u = weakMat;
            UIWindow *sw = weakWin;
            if (!u || !sw || sw.hidden || !u.superview || u.window != sw)
                return;
            NSNumber *nowGen = objc_getAssociatedObject(sw, &kCcBgGenKey);
            if (!nowGen || ![nowGen isEqualToNumber:gen])
                return;
            if (!ccViewAncestorsVisible(u) || safeDoubleForKey(u, @"weighting", 0.0) < 0.99)
                return;
            CALayer *oldPic = objc_getAssociatedObject(u, &kCcBgPicKey);
            CALayer *cap = objc_getAssociatedObject(u, &kCcBgCapKey);
            BOOL newCap = NO;
            if (!cap && !ccBdGroupDisabledNow()) {
                Class bdCls = objc_getClass("CABackdropLayer");
                if (bdCls) {
                    cap = ((id (*)(id, SEL))objc_msgSend)(bdCls, sel_registerName("layer"));
                    cap.frame = u.frame;
                    SEL setCapSel = sel_registerName("setCaptureOnly:");
                    if ([cap respondsToSelector:setCapSel])
                        ((void (*)(id, SEL, BOOL))objc_msgSend)(cap, setCapSel, YES);
                    SEL setScSel = sel_registerName("setScale:");
                    Method scm = class_getInstanceMethod(bdCls, setScSel);
                    if (scm) {
                        char argt[16] = {0};
                        method_getArgumentType(scm, 2, argt, sizeof(argt));
                        if (argt[0] == 'd')
                            ((void (*)(id, SEL, double))objc_msgSend)(cap, setScSel, 0.25);
                        else if (argt[0] == 'f')
                            ((void (*)(id, SEL, float))objc_msgSend)(cap, setScSel, 0.25f);
                    }
                    ccSetBackdropGroupName(cap, @"oneios.cc.bg");
                    newCap = YES;
                }
            }
            CALayer *pic = ((id (*)(id, SEL))objc_msgSend)(gLbSym.caLayerCls, sel_registerName("layer"));
            pic.contents = imgObj;
            pic.opaque = YES;
            pic.opacity = 1.0f;
            if (gLbSym.kGravityResize)
                pic.contentsGravity = gLbSym.kGravityResize;
            ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("begin"));
            ((void (*)(id, SEL, BOOL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("setDisableActions:"), YES);
            if (oldPic)
                [oldPic removeFromSuperlayer];
            /* Mount pic at SBControlCenterWindow.layer[0] (stationary in screen coordinates)
             * rather than u.superview.layer so CC dismiss translations never drag pic upward. */
            pic.frame = sw.bounds;
            [sw.layer insertSublayer:pic atIndex:0];
            if (cap) {
                cap.frame = u.frame;
                cap.hidden = NO;
                if (cap.superlayer != u.superview.layer) {
                    [u.superview.layer insertSublayer:cap above:u.layer];
                }
                ccBdGroupAttach(sw, @"oneios.cc.bg");
            }
            hcSetMatForceHidden(u, YES);
            ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
            objc_setAssociatedObject(u, &kCcBgPicKey, pic, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            if (cap) {
                objc_setAssociatedObject(u, &kCcBgCapKey, cap, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                if (!gCcBgCapHosts)
                    gCcBgCapHosts = [NSHashTable weakObjectsHashTable];
                [gCcBgCapHosts addObject:u];
            }
            if (!gCcBgFrozenViews)
                gCcBgFrozenViews = [NSHashTable weakObjectsHashTable];
            [gCcBgFrozenViews addObject:u];
            hcLog("cc-bg: frozen opaque CC backdrop %p %dx%d (blur=%.1f mats=%d cap=%d newCap=%d excl=%d) in %.1f ms",
                  u, capW, capH, radius, nMats, cap != nil ? 1 : 0, (int)newCap, (int)usedExcl, (hcNow() - t0) * 1e3);
        });
    });
}

static char kHsBgPicKey;
static char kHsBgGenKey;
static NSUInteger gHsBgGenSeq = 0;
static NSHashTable<UIView *> *gHsBgViews = nil;
static int gHsBgLogs = 0;
static BOOL gHsUnlockPrewarmPending = NO;
static id gHsHomeImg = nil;
static int gHsHomeW = 0;
static int gHsHomeH = 0;
static UIUserInterfaceStyle gHsHomeStyle = UIUserInterfaceStyleUnspecified;
static double gHsHomeCapAt = 0.0;
static BOOL gHsCapturing = NO;
static NSUInteger gHsCapSeq = 0;
static __weak UIView *gHsTrackedMat = nil;

static BOOL hsBgDisabledNow(void)
{
    return !gHsBgEnabled || lbSlideDisabledNow() || access("/private/var/db/hc-hs-bg.off", F_OK) == 0;
}

static BOOL hsIsHomeBackdropMat(UIView *v)
{
    if (!v || !v.window || !v.superview)
        return NO;
    const char *scls = object_getClassName(v.superview);
    if (!scls || strstr(scls, "SBHomeScreenBackdropView") == NULL)
        return NO;
    const char *wcls = object_getClassName(v.window);
    if (!wcls || strstr(wcls, "SBHomeScreenWindow") == NULL)
        return NO;
    CGRect b = v.bounds;
    return (b.size.width >= 380.0 && b.size.height >= 700.0);
}

static UIImageView *hsFindSiblingImageView(UIView *mat)
{
    if (!mat || !mat.superview)
        return nil;
    for (UIView *sub in mat.superview.subviews) {
        if (sub != mat && [sub isKindOfClass:UIImageView.class])
            return (UIImageView *)sub;
    }
    return nil;
}

static UIView *hsFindHomeBackdropMatInScenes(void)
{
    UIView *tracked = gHsTrackedMat;
    if (tracked && tracked.window && hsIsHomeBackdropMat(tracked))
        return tracked;
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (![s isKindOfClass:UIWindowScene.class])
            continue;
        for (UIWindow *w in ((UIWindowScene *)s).windows) {
            const char *wc = object_getClassName(w);
            if (!wc || strstr(wc, "SBHomeScreenWindow") == NULL)
                continue;
            /* Walk shallowly to SBHomeScreenBackdropView -> MTMaterialView */
            NSMutableArray<UIView *> *q = [NSMutableArray arrayWithObject:w];
            while (q.count > 0) {
                UIView *cur = q.firstObject;
                [q removeObjectAtIndex:0];
                const char *cc = object_getClassName(cur);
                if (cc && strstr(cc, "SBHomeScreenBackdropView") != NULL) {
                    UIView *mat = findMaterialSubview(cur);
                    if (mat && hsIsHomeBackdropMat(mat)) {
                        gHsTrackedMat = mat;
                        return mat;
                    }
                } else if (cc && !strstr(cc, "SBIconContentView") && !strstr(cc, "Recycled")) {
                    [q addObjectsFromArray:cur.subviews];
                }
            }
        }
    }
    return nil;
}

static void hsBgThawView(UIView *mat)
{
    if (!mat)
        return;
    objc_setAssociatedObject(mat, &kHsBgGenKey, @(++gHsBgGenSeq), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    hcSetMatForceHidden(mat, NO);
    CALayer *pic = objc_getAssociatedObject(mat, &kHsBgPicKey);
    if (pic && gLbSym.caTransactionCls) {
        ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("begin"));
        ((void (*)(id, SEL, BOOL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("setDisableActions:"), YES);
        [pic removeAnimationForKey:@"oneios.hs.fade"];
        [pic removeFromSuperlayer];
        ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
        objc_setAssociatedObject(mat, &kHsBgPicKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
}

static void hsBgThawAll(void)
{
    gHsHomeImg = nil;
    gHsHomeW = 0;
    gHsHomeH = 0;
    gHsHomeStyle = UIUserInterfaceStyleUnspecified;
    gHsHomeCapAt = 0.0;
    gHsCapSeq++;
    if (!gHsBgViews || gHsBgViews.count == 0)
        return;
    for (UIView *mat in gHsBgViews.allObjects) {
        hsBgThawView(mat);
    }
    [gHsBgViews removeAllObjects];
}

/* Captures the ACTUAL Home Screen (wallpaper + Home icons/widgets/dock) while bare Home is
 * visible and settled (lbState() == 0, wgt <= 0.01) and blurs it off-main-thread at sigma=12.0
 * (matching native SBHomeScreenBackdropView gaussianBlur(12.00) in App Switcher!).
 * Non-destructive refresh: existing gHsHomeImg stays valid until the fresh capture completes,
 * and NEVER expires on a timer while the user stays inside an app. */
static void hsScheduleHomeScreenCapture(UIView *matOpt, double delaySec, BOOL forceRefresh)
{
    if (hsBgDisabledNow() || !resolveLbSymbols())
        return;
    UIView *mat = matOpt ? matOpt : hsFindHomeBackdropMatInScenes();
    if (!mat || !mat.window)
        return;
    gHsTrackedMat = mat;
    if (!forceRefresh && gHsHomeImg && (hcNow() - gHsHomeCapAt) < 1.2)
        return;
    NSUInteger mySeq = ++gHsCapSeq;
    __weak UIView *weakMat = mat;
    hcAfter(delaySec, ^{
        UIView *sm = weakMat;
        if (!sm || !sm.window || !sm.superview || mySeq != gHsCapSeq || gHsCapturing)
            return;
        if (hsBgDisabledNow() || UIAccessibilityIsReduceTransparencyEnabled())
            return;
        if (lbState() != 0)
            return;
        if (safeDoubleForKey(sm, @"weighting", 0.0) > 0.02)
            return;
        /* Skip if Control Centre is currently open over Home Screen. */
        if (gCcWindowClass) {
            for (UIWindow *w in sm.window.windowScene.windows) {
                if ([w isKindOfClass:gCcWindowClass] && !w.hidden)
                    return;
            }
        }

        CGRect scr = sm.window.screen.bounds;
        int W = (int)ceil(scr.size.width);
        int H = (int)ceil(scr.size.height);
        if (W <= 0 || H <= 0)
            return;
        UIUserInterfaceStyle style = sm.traitCollection.userInterfaceStyle;

        /* Use ExcludeContextList (excluding all windows ABOVE SBHomeScreenWindow) at physical
         * W*scale x H*scale -> 2x downsample to W x H (400x888), matching cc-bg's proven full
         * composite capture so Home icons, widgets, dock, and wallpaper are all captured in
         * exact z-order (unlike IncludeContextList where wallpaper can draw over icons). */
        BOOL useExclude = (gLbSym.kSnapModeExclude != nil);
        NSMutableArray<NSNumber *> *ctxIds = [NSMutableArray new];
        SEL ctxSel = sel_registerName("_contextId");
        UIWindow *homeWin = sm.window;
        for (UIScene *sc in UIApplication.sharedApplication.connectedScenes) {
            if (![sc isKindOfClass:UIWindowScene.class])
                continue;
            for (UIWindow *w in ((UIWindowScene *)sc).windows) {
                if (![w respondsToSelector:ctxSel])
                    continue;
                if (useExclude) {
                    if (!w.hidden && w.windowLevel > homeWin.windowLevel) {
                        [ctxIds addObject:@(((unsigned (*)(id, SEL))objc_msgSend)(w, ctxSel))];
                    }
                } else {
                    if (!w.hidden && w.alpha > 0.01 && w.windowLevel <= homeWin.windowLevel) {
                        [ctxIds addObject:@(((unsigned (*)(id, SEL))objc_msgSend)(w, ctxSel))];
                    }
                }
            }
        }
        int scaleDiv = useExclude ? (int)llround(homeWin.screen.scale) : 1;
        if (scaleDiv < 1) scaleDiv = 1;
        if (scaleDiv > 3) scaleDiv = 3;
        int capW = W * scaleDiv;
        int capH = H * scaleDiv;
        id snapMode = useExclude ? gLbSym.kSnapModeExclude : gLbSym.kSnapModeInclude;

        gHsCapturing = YES;
        double t0 = hcNow();
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            IOSurfaceRef surf = lbCaptureSnapshotWithMode(ctxIds, snapMode, capW, capH);
            /* Match native SBHomeScreenBackdropView App Switcher gaussianBlur(12.00) + slight dim. */
            CGImageRef imgRef = surf ? lbBlurAndColorize(surf, scaleDiv, 12.0, 1.0, -0.04) : NULL;
            if (surf) CFRelease(surf);
            id imgObj = imgRef ? CFBridgingRelease(imgRef) : nil;
            dispatch_async(dispatch_get_main_queue(), ^{
                gHsCapturing = NO;
                if (!imgObj)
                    return;
                gHsHomeImg = imgObj;
                gHsHomeW = W;
                gHsHomeH = H;
                gHsHomeStyle = style;
                gHsHomeCapAt = hcNow();
                if (gLogEnabled && gHsBgLogs < 40) {
                    gHsBgLogs++;
                    hcLog("hs-bg: cached blurred Home Screen %dx%d (excl=%d ctxs=%lu style=%ld sigma=12.0) in %.1f ms",
                          capW, capH, (int)useExclude, (unsigned long)ctxIds.count, (long)style,
                          (hcNow() - t0) * 1e3);
                }
            });
        });
    });
}

static BOOL hsHomeCacheValid(UIView *mat, int W, int H)
{
    if (!gHsHomeImg || gHsHomeW != W || gHsHomeH != H)
        return NO;
    UIUserInterfaceStyle st = mat ? mat.traitCollection.userInterfaceStyle : UIUserInterfaceStyleUnspecified;
    if (st != gHsHomeStyle)
        return NO;
    return YES;
}

static void hsHandleHomeBackdropWeighting(UIView *mat, double wgt)
{
    if (!mat || !mat.window || !mat.superview)
        return;
    gHsTrackedMat = mat;
    if (hsBgDisabledNow() || !resolveLbSymbols() || UIAccessibilityIsReduceTransparencyEnabled()) {
        hsBgThawView(mat);
        return;
    }
    int st = lbState();
    if (st & 1) {
        /* CoverSheet active: leave live, and schedule post-unlock pre-warm of BOTH wallpape
         * (for Today/AppLib) and blurred Home Screen (for App Switcher / App Close). */
        hsBgThawView(mat);
        if (!gHsUnlockPrewarmPending) {
            gHsUnlockPrewarmPending = YES;
            __weak UIView *weakMat = mat;
            hcAfter(1.20, ^{
                gHsUnlockPrewarmPending = NO;
                UIView *sm = weakMat;
                if (sm && lbState() == 0) {
                    lbPrewarmWallpaperCache(sm);
                    hsScheduleHomeScreenCapture(sm, 0.25, YES);
                }
            });
        }
        return;
    }

    CGRect scr = mat.window.screen.bounds;
    int W = (int)ceil(scr.size.width);
    int H = (int)ceil(scr.size.height);
    if (W <= 0 || H <= 0)
        return;

    if (!hsHomeCacheValid(mat, W, H)) {
        hsBgThawView(mat);
        if (wgt <= 0.001) {
            hsScheduleHomeScreenCapture(mat, 0.65, YES);
        }
        return;
    }

    if (!gHsBgViews)
        gHsBgViews = [NSHashTable weakObjectsHashTable];
    [gHsBgViews addObject:mat];

    CALayer *pic = objc_getAssociatedObject(mat, &kHsBgPicKey);
    BOOL newPic = (pic == nil);
    if (!pic) {
        pic = ((id (*)(id, SEL))objc_msgSend)(gLbSym.caLayerCls, sel_registerName("layer"));
        pic.contents = gHsHomeImg;
        if (gLbSym.kGravityResize)
            pic.contentsGravity = gLbSym.kGravityResize;
        pic.opacity = 0.0f;
        pic.hidden = YES;
        objc_setAssociatedObject(mat, &kHsBgPicKey, pic, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }

    NSNumber *gen = @(++gHsBgGenSeq);
    objc_setAssociatedObject(mat, &kHsBgGenKey, gen, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    CALayer *pres = pic.presentationLayer;
    float curOp = (!pic.hidden && pres) ? pres.opacity : (pic.hidden ? 0.0f : pic.opacity);

    ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("begin"));
    ((void (*)(id, SEL, BOOL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("setDisableActions:"), YES);
    if (pic.contents != gHsHomeImg)
        pic.contents = gHsHomeImg;
    pic.frame = mat.frame;
    if (newPic || pic.superlayer != mat.superview.layer) {
        /* Insert ABOVE MTMaterialView and BELOW sibling UIImageView so native App Switche
         * UIImageView always composites cleanly on top when visible. */
        [mat.superview.layer insertSublayer:pic above:mat.layer];
    }
    hcSetMatForceHidden(mat, YES);

    if (wgt <= 0.001) {
        if (curOp > 0.02f) {
            double dur = 0.24 * (double)curOp;
            if (dur < 0.06) dur = 0.06;
            if (dur > 0.24) dur = 0.24;
            Class animCls = gLbSym.caBasicAnimCls;
            id anim = animCls ? ((id (*)(id, SEL, id))objc_msgSend)(animCls, sel_registerName("animationWithKeyPath:"), @"opacity") : nil;
            if (anim) {
                ((void (*)(id, SEL, id))objc_msgSend)(anim, sel_registerName("setFromValue:"), @(curOp));
                ((void (*)(id, SEL, id))objc_msgSend)(anim, sel_registerName("setToValue:"), @(0.0f));
                ((void (*)(id, SEL, CFTimeInterval))objc_msgSend)(anim, sel_registerName("setDuration:"), dur);
                if (gLbSym.caTimingFnCls && gLbSym.kEaseOut) {
                    id tf = ((id (*)(id, SEL, id))objc_msgSend)(gLbSym.caTimingFnCls, sel_registerName("functionWithName:"), gLbSym.kEaseOut);
                    if (tf)
                        ((void (*)(id, SEL, id))objc_msgSend)(anim, sel_registerName("setTimingFunction:"), tf);
                }
            }
            [pic removeAnimationForKey:@"oneios.hs.fade"];
            pic.hidden = NO;
            pic.opaque = NO;
            pic.opacity = 0.0f;
            if (anim)
                [pic addAnimation:anim forKey:@"oneios.hs.fade"];
            ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
            __weak UIView *weakMat = mat;
            __weak CALayer *weakPic = pic;
            hcAfter(dur + 0.02, ^{
                UIView *sm = weakMat;
                CALayer *sp = weakPic;
                if (!sm || !sp || !gLbSym.caTransactionCls)
                    return;
                NSNumber *nowGen = objc_getAssociatedObject(sm, &kHsBgGenKey);
                if (!nowGen || ![nowGen isEqualToNumber:gen])
                    return;
                ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("begin"));
                ((void (*)(id, SEL, BOOL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("setDisableActions:"), YES);
                sp.hidden = YES;
                ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
                /* Refresh blurred Home Screen quietly after returning home so any widget/page
                 * updates are reflected on the next app launch. */
                hsScheduleHomeScreenCapture(sm, 0.50, NO);
            });
            return;
        }
        [pic removeAnimationForKey:@"oneios.hs.fade"];
        pic.opaque = NO;
        pic.opacity = 0.0f;
        pic.hidden = YES;
        ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
        hsScheduleHomeScreenCapture(mat, 0.50, NO);
        return;
    }

    UIImageView *imgV = hsFindSiblingImageView(mat);
    if (wgt >= 0.50) {
        /* App Open (wgt=1.0) or App Switcher (wgt=0.60): native MTMaterialView is 100% OPAQUE
         * (weighting scales blur radius, not alpha!). Keep our sigma=12.0 blurred Home Screen
         * 100% opaque so sharp icons never bleed through in App Switcher and zero live Gaussian
         * blur runs. If native UIImageView is visible on top, hide pic. */
        if (imgV && !imgV.hidden) {
            [pic removeAnimationForKey:@"oneios.hs.fade"];
            pic.hidden = YES;
            ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
            return;
        }
        if (curOp < 0.98f && wgt >= 0.99) {
            double dur = 0.20 * (1.0 - (double)curOp);
            if (dur < 0.05) dur = 0.05;
            if (dur > 0.20) dur = 0.20;
            Class animCls = gLbSym.caBasicAnimCls;
            id anim = animCls ? ((id (*)(id, SEL, id))objc_msgSend)(animCls, sel_registerName("animationWithKeyPath:"), @"opacity") : nil;
            if (anim) {
                ((void (*)(id, SEL, id))objc_msgSend)(anim, sel_registerName("setFromValue:"), @(curOp));
                ((void (*)(id, SEL, id))objc_msgSend)(anim, sel_registerName("setToValue:"), @(1.0f));
                ((void (*)(id, SEL, CFTimeInterval))objc_msgSend)(anim, sel_registerName("setDuration:"), dur);
                if (gLbSym.caTimingFnCls && gLbSym.kEaseOut) {
                    id tf = ((id (*)(id, SEL, id))objc_msgSend)(gLbSym.caTimingFnCls, sel_registerName("functionWithName:"), gLbSym.kEaseOut);
                    if (tf)
                        ((void (*)(id, SEL, id))objc_msgSend)(anim, sel_registerName("setTimingFunction:"), tf);
                }
            }
            [pic removeAnimationForKey:@"oneios.hs.fade"];
            pic.hidden = NO;
            pic.opaque = NO;
            pic.opacity = 1.0f;
            if (anim)
                [pic addAnimation:anim forKey:@"oneios.hs.fade"];
            ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
            __weak UIView *weakMat = mat;
            __weak CALayer *weakPic = pic;
            hcAfter(dur + 0.02, ^{
                UIView *sm = weakMat;
                CALayer *sp = weakPic;
                if (!sm || !sp || !gLbSym.caTransactionCls)
                    return;
                NSNumber *nowGen = objc_getAssociatedObject(sm, &kHsBgGenKey);
                if (!nowGen || ![nowGen isEqualToNumber:gen])
                    return;
                ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("begin"));
                ((void (*)(id, SEL, BOOL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("setDisableActions:"), YES);
                sp.opaque = YES;
                ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
            });
            return;
        }
        [pic removeAnimationForKey:@"oneios.hs.fade"];
        pic.hidden = NO;
        pic.opaque = YES;
        pic.opacity = 1.0f;
        ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
        return;
    }

    /* Interactive unblur (0.001 < wgt < 0.50): smooth opacity cross-fade back to crisp Home. */
    [pic removeAnimationForKey:@"oneios.hs.fade"];
    pic.hidden = NO;
    pic.opaque = NO;
    pic.opacity = (float)(wgt / 0.50);
    ((void (*)(id, SEL))objc_msgSend)(gLbSym.caTransactionCls, sel_registerName("commit"));
}

static BOOL gCcHasBeenOpened = NO;
static BOOL gCcInvGlassRetained = NO;

static void ccSetGlassInvisibilityRetained(UIWindow *ccWin, BOOL retain)
{
    if (!ccWin || gCcInvGlassRetained == retain)
        return;
    SEL s = sel_registerName("_setInvisibilitySuppressesGlass:");
    if (![ccWin respondsToSelector:s])
        return;
    NSUInteger val = retain ? 2 : 0;
    NSMutableArray<UIView *> *pages = [NSMutableArray new];
    collectCcIconLists(ccWin, pages);
    ((void (*)(id, SEL, NSUInteger))objc_msgSend)(ccWin, s, val);
    for (UIView *page in pages) {
        if ([page respondsToSelector:s]) {
            ((void (*)(id, SEL, NSUInteger))objc_msgSend)(page, s, val);
        }
    }
    gCcInvGlassRetained = retain;
    hcLog("glass-keep: set _setInvisibilitySuppressesGlass:%lu on ccWin + %lu pages",
          (unsigned long)val, (unsigned long)pages.count);
}

static void ccResetCcIconTransforms(UIWindow *ccWin, BOOL offscreenOnly)
{
    if (!ccWin || !gCcListKeepWarm)
        return;
    NSMutableArray<UIView *> *pages = [NSMutableArray new];
    collectCcIconLists(ccWin, pages);
    int fixed = 0;
    for (UIView *page in pages) {
        if (offscreenOnly && page.frame.origin.y <= 10.0)
            continue;
        for (UIView *sub in page.subviews) {
            if (!CGAffineTransformIsIdentity(sub.transform) || sub.alpha < 0.99) {
                sub.transform = CGAffineTransformIdentity;
                sub.alpha = 1.0;
                fixed++;
            }
        }
    }
    if (fixed > 0) {
        hcLog("cc-list: reset %d stale CC IconView dismiss transforms (offscreenOnly=%d)", fixed, (int)offscreenOnly);
    }
}

static void hookCcMatSetWeighting(UIView *self, SEL _cmd, double wgt)
{
    origCcMatSetWeighting(self, _cmd, wgt);
    if (!NSThread.isMainThread)
        return;
    if (hsIsHomeBackdropMat(self)) {
        hsHandleHomeBackdropWeighting(self, wgt);
        return;
    }
    if (!ccIsFullScreenMatInCcWindow(self))
        return;
    UIWindow *ccWin = self.window;
    if (ccBgDisabledNow() && ccBdGroupDisabledNow()) {
        ccBgThawAll(ccWin);
        return;
    }
    if (gCcBgCapHosts && gCcBgCapHosts.count > 0 && ![gCcBgCapHosts containsObject:self] && wgt > 0.01) {
        /* Another full-screen CC material (e.g. expanded-module zoom overlay) activated. */
        ccBgThawAll(ccWin);
        return;
    }
    if (gCcBgFrozenViews && gCcBgFrozenViews.count > 0) {
        if ([gCcBgFrozenViews containsObject:self]) {
            if (wgt >= 0.999) {
                /* Still open or close reversed back to open: keep opaque static backdrop. */
                ccBgSetCapsHidden(ccWin, NO);
                return;
            }
            /* wgt < 0.999: CC started closing. Thaw static pic immediately so native 0.25x
             * MTMaterialView unblurs smoothly in screen space (zero slide-up or flicker). */
            ccBgThawPicOnly(ccWin);
            return;
        } else if (wgt > 0.01) {
            ccBgThawAll(ccWin);
        }
        return;
    }
    if (wgt < 0.99) {
        NSNumber *gen = @(++gCcBgGenSeq);
        objc_setAssociatedObject(ccWin, &kCcBgGenKey, gen, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        if (wgt > 0.001) {
            ccBgSetCapsHidden(ccWin, NO);
        }
        return;
    }
    ccBgSetCapsHidden(ccWin, NO);
    NSNumber *gen = @(++gCcBgGenSeq);
    objc_setAssociatedObject(ccWin, &kCcBgGenKey, gen, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    __weak UIWindow *weakWin = ccWin;
    hcAfter(0.42, ^{
        UIWindow *sw = weakWin;
        if (!sw)
            return;
        if (!ccBgDisabledNow()) {
            ccBgFreezeAttempt(sw, gen, 0);
        } else if (!ccBdGroupDisabledNow()) {
            ccEnsureSharedBackdropCap(sw, gen, 0);
        }
    });
}

static void hookCcWinSendEvent(UIWindow *self, SEL _cmd, UIEvent *event)
{
    if (NSThread.isMainThread && event && event.type == UIEventTypeTouches &&
        gCcBgFrozenViews && gCcBgFrozenViews.count > 0 && !ccBgDisabledNow()) {
        CGFloat h = self.bounds.size.height;
        if (h >= 700.0) {
            for (UITouch *t in event.allTouches) {
                if (t.phase == UITouchPhaseBegan) {
                    CGPoint pt = [t locationInView:self];
                    if (pt.y >= h - 96.0) {
                        /* Bottom-edge swipe-up dismiss: thaw static pic before the first
                         * drag pixel so native 0.25x MTMaterialView unblurs live from frame 0.
                         * If the user cancels and CC stays settled open, re-freeze quietly. */
                        ccBgThawPicOnly(self);
                        NSNumber *gen = @(++gCcBgGenSeq);
                        objc_setAssociatedObject(self, &kCcBgGenKey, gen, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                        __weak UIWindow *weakWin = self;
                        hcAfter(0.75, ^{
                            UIWindow *sw = weakWin;
                            if (sw && !sw.hidden && !ccBgDisabledNow()) {
                                ccBgFreezeAttempt(sw, gen, 0);
                            }
                        });
                        break;
                    }
                }
            }
        }
    }
    origCcWinSendEvent(self, _cmd, event);
}

static void hookCsWinSetHidden(UIWindow *self, SEL _cmd, BOOL hidden)
{
    origCsWinSetHidden(self, _cmd, hidden);
    if (!NSThread.isMainThread)
        return;
    if (!hidden) {
        lbInvalidateWallpaperCache("coversheet-show");
    } else {
        hcAfter(0.85, ^{
            if (lbState() != 0)
                return;
            UIView *hsMat = hsFindHomeBackdropMatInScenes();
            if (hsMat)
                hsScheduleHomeScreenCapture(hsMat, 0.05, YES);
            if (gLbViews) {
                for (UIView *v in gLbViews.allObjects) {
                    if (lbIsWallpaperBackdrop(v)) {
                        lbPrewarmWallpaperCache(v);
                        break;
                    }
                }
            } else if (hsMat) {
                lbPrewarmWallpaperCache(hsMat);
            }
        });
    }
}

static void hookCcWinSetHidden(UIWindow *self, SEL _cmd, BOOL hidden)
{
    if (!hidden && NSThread.isMainThread) {
        gCcHasBeenOpened = YES;
        if (ccBdGroupDisabledNow()) {
            ccBgThawAll(self);
        } else {
            ccBgSetCapsHidden(self, NO);
            ccResetCcIconTransforms(self, YES);
        }
    }
    if (hidden && NSThread.isMainThread && gCcHasBeenOpened) {
        BOOL wantKeep = (gGlassKeepEnabled && gSbReady &&
                         access("/private/var/db/hc-glass-keep.off", F_OK) != 0 &&
                         !UIAccessibilityIsReduceTransparencyEnabled());
        ccSetGlassInvisibilityRetained(self, wantKeep);
    }
    origCcWinSetHidden(self, _cmd, hidden);
    if (hidden && NSThread.isMainThread) {
        if (ccBdGroupDisabledNow()) {
            ccBgThawAll(self);
        } else {
            ccBgThawPicOnly(self);
            ccBgSetCapsHidden(self, YES);
        }
        ccResetCcIconTransforms(self, NO);
        hsScheduleHomeScreenCapture(nil, 0.55, NO);
        if (gLogEnabled) {
            hcLog("glass-keep: stats skipHome=%u pass=%u ccRetain=%d",
                  gGlassKeepSkipHome, gGlassKeepPass, (int)gCcInvGlassRetained);
        }
    }
}

static void installBlurHooks(void)
{
    BOOL gotMatScale = NO;
    if (gBlurEnabled) {
        Class matLayerCls = objc_getClass("MTMaterialLayer");
        SEL scaleSel = sel_registerName("setScale:");
        Method m = matLayerCls ? class_getInstanceMethod(matLayerCls, scaleSel) : NULL;
        if (m) {
            origMaterialSetScale = (SetScaleFn)method_getImplementation(m);
            installMethod(matLayerCls, scaleSel, m, (IMP)hookMaterialSetScale);
            gotMatScale = YES;
        }
    }

    int gotLb = 0;
    if (gLbFreezeEnabled) {
        Class sbCls = objc_getClass("SBSearchBackdropView");
        if (sbCls) {
            gotLb += hookInstanceMethod(sbCls, "setTransitionProgress:", (IMP)hookLb_tp, (IMP *)&origLb_tp);
            gotLb += hookInstanceMethod(sbCls, "setSpotlightBackgroundWeighting:", (IMP)hookLb_sw, (IMP *)&origLb_sw);
            gotLb += hookInstanceMethod(sbCls, "completeTransitionSuccessfully:", (IMP)hookLb_ct, (IMP *)&origLb_ct);
            gotLb += hookInstanceMethod(sbCls, "completeIncrementalTransitionSuccessfully:", (IMP)hookLb_ci, (IMP *)&origLb_ci);
            gotLb += hookInstanceMethod(sbCls, "prepareForTransitionToBlurred:", (IMP)hookLb_pb, (IMP *)&origLb_pb);
            gotLb += hookInstanceMethod(sbCls, "prepareForTransitionType:", (IMP)hookLb_pt, (IMP *)&origLb_pt);
        }
        gLbTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
        dispatch_source_set_timer(gLbTimer, DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC, 150 * NSEC_PER_MSEC);
        dispatch_source_set_event_handler(gLbTimer, ^{
            lbTick();
        });
        NSNotificationCenter *nc = NSNotificationCenter.defaultCenter;
        [nc addObserverForName:UIApplicationSignificantTimeChangeNotification
                        object:nil
                         queue:NSOperationQueue.mainQueue
                    usingBlock:^(__unused NSNotification *n) {
                        lbInvalidateWallpaperCache("time-change");
                    }];
        [nc addObserverForName:@"SBFWallpaperDidChangeNotification"
                        object:nil
                         queue:NSOperationQueue.mainQueue
                    usingBlock:^(__unused NSNotification *n) {
                        lbInvalidateWallpaperCache("wallpaper-change");
                    }];
    }

    BOOL gotCcBgWgt = NO;
    BOOL gotMatHidden = NO;
    BOOL gotBdGrp = NO;
    if (gCcBgFreezeEnabled || gCcBdGroupEnabled || gHsBgEnabled || gLbSlideEnabled) {
        Class matViewCls = objc_getClass("MTMaterialView");
        if (matViewCls) {
            if (gCcBgFreezeEnabled || gCcBdGroupEnabled || gHsBgEnabled) {
                gotCcBgWgt = hookInstanceMethod(matViewCls, "setWeighting:",
                                                (IMP)hookCcMatSetWeighting, (IMP *)&origCcMatSetWeighting);
            }
            gotMatHidden = hookInstanceMethod(matViewCls, "setHidden:",
                                              (IMP)hookMatViewSetHidden, (IMP *)&origMatViewSetHidden);
        }
        if (gCcBdGroupEnabled) {
            Class bdCls = objc_getClass("CABackdropLayer");
            if (bdCls) {
                gotBdGrp = hookInstanceMethod(bdCls, "setGroupName:",
                                              (IMP)hookBdSetGroupName, (IMP *)&origBdSetGroupName);
            }
        }
    }

    hcLog("blur hooks: MTMaterialLayer.setScale=%d podBlur=%d SBSearchBackdropView=%d/6 ccBg=%d matHide=%d bdGrp=%d",
          gotMatScale, gPodBlurEnabled, gotLb, (int)gotCcBgWgt, (int)gotMatHidden, (int)gotBdGrp);
}

/* ============================================================================
 * PART 3B: Dynamic Island Flashlight CAPackage GPU optimization
 * ============================================================================ */

typedef id (*CAPackageWithURLFn)(id, SEL, NSURL *, NSString *, NSDictionary *, NSError **);
static CAPackageWithURLFn origCAPackageWithURL;

typedef struct {
    int backdrops;
    int blurFilters;
    int rasterCapped;
    int edgeAaOff;
} TorchOptStats;

static void optimizeFlashlightLayerTree(CALayer *layer, Class backdropCls, BOOL isDynamic, TorchOptStats *st)
{
    if (!layer)
        return;

    CGRect b = layer.bounds;
    // Keep shouldRasterize=YES on the 2796x3472 container so overlayBlendMode / plusL sublayers
    // stay isolated (no color bleed/vignette), but cap rasterizationScale to 0.70 (matches @2x
    // display density at transform=0.35..0.46 with ~2x fewer offscreen FBO pixels and zero pixelation).
    if (layer.shouldRasterize && isDynamic && b.size.width >= 1000.0 && b.size.height >= 1000.0) {
        if (layer.rasterizationScale > 0.70) {
            layer.rasterizationScale = 0.70;
            st->rasterCapped++;
        }
    }

    if (backdropCls && [layer isKindOfClass:backdropCls]) {
        if (layer.allowsEdgeAntialiasing) {
            layer.allowsEdgeAntialiasing = NO;
            st->edgeAaOff++;
        }
        SEL getScaleSel = sel_registerName("scale");
        SEL setScaleSel = sel_registerName("setScale:");
        if ([layer respondsToSelector:getScaleSel] && [layer respondsToSelector:setScaleSel]) {
            double cur = ((double (*)(id, SEL))objc_msgSend)(layer, getScaleSel);
            double target = cur;
            if (isDynamic && b.size.width >= 500.0 && b.size.height >= 500.0 && cur > 0.25) {
                // unified variable blur (1182x1067 @ scale=1.0 -> 0.25: 16x fewer pixels).
                target = 0.25;
            } else if (!isDynamic && cur > 0.35) {
                // Flashlight-Leading-Expanded-D83 bloom @ 10/20/30px (scale=1.0 -> 0.35: ~8x fewer pixels).
                target = 0.35;
            }
            if (fabs(target - cur) > 0.005) {
                ((void (*)(id, SEL, double))objc_msgSend)(layer, setScaleSel, target);
                st->backdrops++;
            }
        }
    }

    NSArray *filters = layer.filters;
    if (filters && filters.count > 0) {
        BOOL mutated = NO;
        for (id f in filters) {
            @try {
                NSString *t = [f valueForKey:@"type"];
                if (t && [t isEqualToString:@"gaussianBlur"]) {
                    [f setValue:@"low" forKey:@"inputQuality"];
                    [f setValue:@NO forKey:@"inputDither"];
                    mutated = YES;
                    st->blurFilters++;
                }
            } @catch (__unused id e) {
            }
        }
        if (mutated) {
            layer.filters = filters;
        }
    }

    NSArray<CALayer *> *subs = layer.sublayers;
    for (CALayer *sub in subs) {
        optimizeFlashlightLayerTree(sub, backdropCls, isDynamic, st);
    }
}

static id hookCAPackageWithURL(id self, SEL _cmd, NSURL *url, NSString *type,
                               NSDictionary *options, NSError **error)
{
    id pkg = origCAPackageWithURL(self, _cmd, url, type, options, error);
    if (!gTorchEnabled || !pkg || !url)
        return pkg;

    NSString *last = url.lastPathComponent;
    if (!last)
        return pkg;
    BOOL isDynamic = [last isEqualToString:@"Flashlight-Dynamic.ca"];
    BOOL isExpanded = !isDynamic && [last isEqualToString:@"Flashlight-Leading-Expanded-D83.ca"];
    if (!isDynamic && !isExpanded)
        return pkg;

    SEL rootSel = sel_registerName("rootLayer");
    if ([pkg respondsToSelector:rootSel]) {
        Class caLayerCls = objc_getClass("CALayer");
        CALayer *root = ((id (*)(id, SEL))objc_msgSend)(pkg, rootSel);
        if (caLayerCls && [root isKindOfClass:caLayerCls]) {
            TorchOptStats st = {0, 0, 0, 0};
            Class backdropCls = objc_getClass("CABackdropLayer");
            optimizeFlashlightLayerTree(root, backdropCls, isDynamic, &st);
            hcLog("torch-ca: optimized %s (backdrops=%d blurs=%d rast=%d aa=%d)",
                  last.UTF8String, st.backdrops, st.blurFilters, st.rasterCapped, st.edgeAaOff);
        }
    }
    return pkg;
}

static void installTorchHooks(void)
{
    if (!gTorchEnabled)
        return;
    BOOL gotPkg = NO;
    Class caPkgCls = objc_getClass("CAPackage");
    SEL pkgSel = sel_registerName("packageWithContentsOfURL:type:options:error:");
    Method m = checkedClassMethodN(caPkgCls, pkgSel, "@", 6);
    if (m) {
        origCAPackageWithURL = (CAPackageWithURLFn)method_getImplementation(m);
        installMethod(object_getClass(caPkgCls), pkgSel, m, (IMP)hookCAPackageWithURL);
        gotPkg = YES;
    }
    hcLog("torch hooks: CAPackage.packageWithContentsOfURL=%d", gotPkg);
}

/* ============================================================================
 * PART 4: Idle CPU & thermal cuts (parallax off + Clock icon 1 Hz tick)
 * ============================================================================ */

static BOOL hookReturnNO(__unused id self, __unused SEL _cmd)
{
    return NO;
}

static void installIdleHooks(void)
{
    if (!gIdleEnabled)
        return;

    BOOL gotParallax = NO;
    Class motionCls = objc_getClass("_UIMotionEffectEngine");
    if (motionCls) {
        SEL sel = sel_registerName("_shouldGenerateUpdates");
        Method m = checkedMethodN(motionCls, sel, @encode(BOOL), 2);
        if (m) {
            installMethod(motionCls, sel, m, (IMP)hookReturnNO);
            gotParallax = YES;
        }
    }

    int gotClock = 0;
    SEL sweepSel = sel_registerName("sweepsSecondHand");
    const char *clockClasses[] = {
        "SBHClockApplicationIconImageView",
        "SBClockApplicationIconImageView",
    };
    for (size_t i = 0; i < sizeof(clockClasses) / sizeof(clockClasses[0]); i++) {
        Class cls = objc_getClass(clockClasses[i]);
        if (!cls)
            continue;
        Method im = checkedMethodN(cls, sweepSel, @encode(BOOL), 2);
        if (im) {
            installMethod(cls, sweepSel, im, (IMP)hookReturnNO);
            gotClock++;
            hcLog("idle: hooked -[%s sweepsSecondHand] -> NO", clockClasses[i]);
        }
        Method cm = checkedClassMethodN(cls, sweepSel, @encode(BOOL), 2);
        if (cm) {
            Class meta = object_getClass(cls);
            installMethod(meta, sweepSel, cm, (IMP)hookReturnNO);
            gotClock++;
            hcLog("idle: hooked +[%s sweepsSecondHand] -> NO", clockClasses[i]);
        }
    }

    hcLog("idle hooks: parallax=%d clock1Hz=%d", gotParallax, gotClock);
}

/* ============================================================================
 * PART 5: Boot-time off-screen Today View pre-warm (boot + 15 s)
 * ============================================================================ */

typedef id (*NewTodayVcFn)(id, SEL, id, id, id, long) __attribute__((ns_returns_retained));
static NewTodayVcFn origNewTodayVc;

static BOOL todayVcIsOnScreen(UIViewController *vc)
{
    if (!vc.isViewLoaded)
        return NO;
    UIWindow *w = vc.view.window;
    if (!w)
        return NO;
    CGRect r = [vc.view convertRect:vc.view.bounds toView:nil];
    return CGRectIntersectsRect(CGRectInset(r, 20.0, 20.0), w.bounds);
}

static BOOL appIsIgnoringEvents(void)
{
    SEL s = sel_registerName("isIgnoringInteractionEvents");
    UIApplication *app = UIApplication.sharedApplication;
    return [app respondsToSelector:s] ? ((BOOL (*)(id, SEL))objc_msgSend)(app, s) : NO;
}

static void warmTodayIconLists(UIView *view)
{
    if (!view)
        return;
    if (classifyList(view) == HCListToday) {
        SEL setCvSel = sel_registerName("setContentVisibility:");
        if ([view respondsToSelector:setCvSel] && currentListContentVis(view) != 0) {
            ((void (*)(id, SEL, NSUInteger))objc_msgSend)(view, setCvSel, 0);
            hcLog("today-warm: latched HCListToday %p contentVisibility=0 subviews=%lu",
                  view, (unsigned long)view.subviews.count);
        }
    }
    for (UIView *sub in view.subviews) {
        warmTodayIconLists(sub);
    }
}

/* Keep Home Screen Today View widget view controllers appeared once warmed so widgets
 * are immediately visible from pixel 1 of Home -> Today swipes (instead of popping in at
 * endAppearanceTransition) and leaving Today -> Home avoids 42-69 ms VC churn. */
static char kHcSkippedAppearKey;
static VcBeginAppearFn origWStackBegin;
static VcVoidFn origWStackEnd;
static VcBeginAppearFn origWContBegin;
static VcVoidFn origWContEnd;
static unsigned gStatTodayVcKept = 0;

static BOOL isHomeTodayWidgetVc(UIViewController *vc)
{
    if (!vc || !vc.isViewLoaded || !vc.parentViewController)
        return NO;
    UIWindow *w = vc.view.window;
    if (!w)
        return NO;
    const char *wcls = object_getClassName(w);
    if (!wcls || strstr(wcls, "SBHomeScreenWindow") == NULL)
        return NO;
    UIViewController *p = vc.parentViewController;
    for (int d = 0; p && d < 10; d++, p = p.parentViewController) {
        const char *pcls = object_getClassName(p);
        if (pcls && strstr(pcls, "TodayViewController") != NULL)
            return YES;
    }
    UIView *v = vc.view.superview;
    for (int d = 0; v && d < 12; d++, v = v.superview) {
        if (classifyList(v) == HCListToday)
            return YES;
    }
    return NO;
}

static BOOL shouldSkipTodayWidgetBeginAppear(UIViewController *self, BOOL appearing)
{
    if (!gTodayReady || !gTodayKeepWarm || !gTodayVcKeepWarm || !NSThread.isMainThread)
        return NO;
    if (!isHomeTodayWidgetVc(self))
        return NO;
    /* Only keep already-appeared (_appearState == 2) Home Today widgets appeared across
     * Today <-> Home swipes; newly added widgets (_appearState == 0) appear normally, and
     * widgets being removed (parentViewController == nil) disappear normally. */
    if (vcAppearState(self) != 2)
        return NO;
    objc_setAssociatedObject(self, &kHcSkippedAppearKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    gStatTodayVcKept++;
    if (gLogEnabled && gStatTodayVcKept <= 18) {
        hcLog("today-vc: kept %s appeared (appearing=%d)",
              object_getClassName(self), (int)appearing);
    }
    return YES;
}

static BOOL shouldSkipTodayWidgetEndAppear(UIViewController *self)
{
    if (objc_getAssociatedObject(self, &kHcSkippedAppearKey) == nil)
        return NO;
    objc_setAssociatedObject(self, &kHcSkippedAppearKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    return YES;
}

static void hookWStackBeginAppear(UIViewController *self, SEL _cmd, BOOL appearing, BOOL anim)
{
    if (shouldSkipTodayWidgetBeginAppear(self, appearing))
        return;
    origWStackBegin(self, _cmd, appearing, anim);
}

static void hookWStackEndAppear(UIViewController *self, SEL _cmd)
{
    if (shouldSkipTodayWidgetEndAppear(self))
        return;
    origWStackEnd(self, _cmd);
}

static void hookWContBeginAppear(UIViewController *self, SEL _cmd, BOOL appearing, BOOL anim)
{
    if (shouldSkipTodayWidgetBeginAppear(self, appearing))
        return;
    origWContBegin(self, _cmd, appearing, anim);
}

static void hookWContEndAppear(UIViewController *self, SEL _cmd)
{
    if (shouldSkipTodayWidgetEndAppear(self))
        return;
    origWContEnd(self, _cmd);
}

static void installTodayWidgetVcHooks(void)
{
    if (!gTodayKeepWarm || !gTodayVcKeepWarm)
        return;
    Class stackCls = objc_getClass("SBHWidgetStackViewController");
    Class contCls = objc_getClass("SBHWidgetContainerViewController");
    SEL begSel = sel_registerName("beginAppearanceTransition:animated:");
    SEL endSel = sel_registerName("endAppearanceTransition");
    int gotStack = 0, gotCont = 0;

    if (stackCls && [stackCls isSubclassOfClass:UIViewController.class]) {
        Method mb = checkedMethodN(stackCls, begSel, @encode(void), 4);
        Method me = checkedMethodN(stackCls, endSel, @encode(void), 2);
        if (mb && me) {
            origWStackBegin = (VcBeginAppearFn)method_getImplementation(mb);
            origWStackEnd = (VcVoidFn)method_getImplementation(me);
            installMethod(stackCls, begSel, mb, (IMP)hookWStackBeginAppear);
            installMethod(stackCls, endSel, me, (IMP)hookWStackEndAppear);
            gotStack = 1;
        }
    }
    if (contCls && [contCls isSubclassOfClass:UIViewController.class] &&
        (!stackCls || (contCls != stackCls && ![contCls isSubclassOfClass:stackCls] && ![stackCls isSubclassOfClass:contCls]))) {
        Method mb = checkedMethodN(contCls, begSel, @encode(void), 4);
        Method me = checkedMethodN(contCls, endSel, @encode(void), 2);
        if (mb && me) {
            origWContBegin = (VcBeginAppearFn)method_getImplementation(mb);
            origWContEnd = (VcVoidFn)method_getImplementation(me);
            installMethod(contCls, begSel, mb, (IMP)hookWContBeginAppear);
            installMethod(contCls, endSel, me, (IMP)hookWContEndAppear);
            gotCont = 1;
        }
    }
    hcLog("today-vc hooks: stack=%d cont=%d", gotStack, gotCont);
}

static void warmTodayViewController(UIViewController *vc)
{
    if (!gTodayWarmEnabled || !vc || !vc.isViewLoaded || !vc.view.window ||
        todayVcIsOnScreen(vc) || appIsIgnoringEvents()) {
        return;
    }
    double t0 = hcNow();
    @try {
        [vc beginAppearanceTransition:YES animated:NO];
        if (gMode >= 3 && gTodayKeepWarm) {
            gTodayLatching = YES;
            warmTodayIconLists(vc.view);
            gTodayLatching = NO;
        }
        [vc.view layoutIfNeeded];
        [vc endAppearanceTransition];
        if (gMode >= 3 && gTodayKeepWarm) {
            gTodayReady = YES;
        }
        hcLog("today-warm: warmed off-screen in %.0f ms (keepWarm=%d vcKeep=%d)",
              (hcNow() - t0) * 1e3, (int)gTodayKeepWarm, (int)gTodayVcKeepWarm);
    } @catch (NSException *e) {
        gTodayLatching = NO;
        hcLog("today-warm: appear threw: %s", e.reason.UTF8String);
        return;
    }
    __weak UIViewController *weakVc = vc;
    hcAfter(5.0, ^{
        UIViewController *strongVc = weakVc;
        if (!strongVc || todayVcIsOnScreen(strongVc)) {
            hcLog("today-warm: visible at +5s, leaving active");
            return;
        }
        @try {
            [strongVc beginAppearanceTransition:NO animated:NO];
            [strongVc endAppearanceTransition];
        } @catch (__unused NSException *e) {
        }
    });
}

static __attribute__((ns_returns_retained)) id
hookNewTodayVc(id self, SEL _cmd, id iconMgr, id listModel, id rootFolder, long location)
{
    id vc = origNewTodayVc(self, _cmd, iconMgr, listModel, rootFolder, location);
    if (gTodayWarmEnabled && vc && location == 1 && [vc isKindOfClass:UIViewController.class]) {
        __weak UIViewController *weakVc = (UIViewController *)vc;
        hcAfter(15.0, ^{
            UIViewController *strongVc = weakVc;
            if (strongVc)
                warmTodayViewController(strongVc);
        });
    }
    return vc;
}

static void installEarlyHooks(void)
{
    // Install blur, backdrop freeze, torch CAPackage, and Today VC factory hooks immediately in cto
    // so they are in place before SpringBoard constructs Home/Today/App Library/SystemAperture controllers.
    installBlurHooks();
    installTorchHooks();

    BOOL gotToday = NO;
    if (gTodayWarmEnabled) {
        Class homeCtrlCls = objc_getClass("SBHomeScreenController");
        gotToday = hookInstanceMethod(
            homeCtrlCls,
            "_newTodayViewControllerWithIconManager:iconListModel:rootFolder:location:",
            (IMP)hookNewTodayVc,
            (IMP *)&origNewTodayVc);
    }
    hcLog("early hooks: todayFactory=%d", gotToday);

    hcAfter(8.0, ^{
        gSbReady = YES;
    });
    hcAfter(11.0, ^{
        startCcPrewarm();
    });
}

static void installMainQueueHooks(void)
{
    hcLog("home-cache v4: installing main-queue hooks (mode=%d cc=%d ccbars=%d blur=%d lb=%d idle=%d today=%d)",
          gMode, gCcEnabled, gCcBarsEnabled, gBlurEnabled, gLbFreezeEnabled, gIdleEnabled, gTodayWarmEnabled);

    Class listCls = objc_getClass("SBIconListView");
    if (listCls && [listCls isSubclassOfClass:UIView.class]) {
        Method m;
        SEL cvSel = sel_registerName("setContentVisibility:");
        if ((m = checkedMethodN(listCls, cvSel, @encode(void), 3))) {
            origListSetContentVis = (IntFn)method_getImplementation(m);
            installMethod(listCls, cvSel, m, (IMP)hookListSetContentVis);
        }
        SEL occSel = sel_registerName("setOccluded:");
        if ((m = checkedMethodN(listCls, occSel, @encode(void), 3))) {
            origListSetOccluded = (BoolFn)method_getImplementation(m);
            installMethod(listCls, occSel, m, (IMP)hookListSetOccluded);
        }
        SEL cellSel = sel_registerName("setCellVisibility:");
        if ((m = checkedMethodN(listCls, cellSel, @encode(void), 3))) {
            origListSetCellVis = (SignedIntFn)method_getImplementation(m);
            installMethod(listCls, cellSel, m, (IMP)hookListSetCellVis);
        }
        SEL cellFullSel = sel_registerName("setCellVisibility:visibleGridCellIndexes:prefetchedGridCellIndexes:");
        if ((m = checkedMethodN(listCls, cellFullSel, @encode(void), 5))) {
            origListSetCellVisFull = (CellVisFn)method_getImplementation(m);
            installMethod(listCls, cellFullSel, m, (IMP)hookListSetCellVisFull);
        }
    }

    Class folderCls = objc_getClass("SBFolderView");
    if (folderCls && [folderCls isSubclassOfClass:UIView.class]) {
        Method m;
        SEL apSel = sel_registerName("setAllowsPrefetchingIconsWhileSettled:");
        if ((m = checkedMethodN(folderCls, apSel, @encode(void), 3))) {
            origFolderSetAllowsPrefetch = (BoolFn)method_getImplementation(m);
            installMethod(folderCls, apSel, m, (IMP)hookFolderSetAllowsPrefetch);
        }
    }

    hcLog("home-cache v4: list hooks (cvis=%d occ=%d cell=%d cellFull=%d prefetch=%d)",
          origListSetContentVis != NULL, origListSetOccluded != NULL,
          origListSetCellVis != NULL, origListSetCellVisFull != NULL,
          origFolderSetAllowsPrefetch != NULL);

    installCcHooks();
    installIdleHooks();
    installTodayWidgetVcHooks();

    hcAfter(5.0, ^{
        warmAllWindows("boot+5s");
    });
    hcAfter(12.0, ^{
        warmAllWindows("boot+12s");
    });
}

__attribute__((constructor))
static void initialize(void)
{
    @autoreleasepool {
        NSString *bundleId = [NSBundle mainBundle].bundleIdentifier;
        if (!bundleId || [bundleId caseInsensitiveCompare:@"com.apple.springboard"] != NSOrderedSame)
            return;

        const char *logEnv = getenv("ONEIOS_HOME_CACHE_LOG");
        if (logEnv && strcmp(logEnv, "1") == 0)
            gLogEnabled = 1;

        if (access("/private/var/db/oneios-home-cache.off", F_OK) == 0) {
            hcLog("home-cache v4: disabled via /private/var/db/oneios-home-cache.off");
            return;
        }
        if (checkBootLoopGuard())
            return;

        const char *modeEnv = getenv("ONEIOS_HOME_CACHE_MODE");
        if (modeEnv && *modeEnv)
            gMode = atoi(modeEnv);

        gCcEnabled = !envDisabled("ONEIOS_HOME_CACHE_CC", "/private/var/db/hc-cc.off");
        gCcBarsEnabled = !envDisabled("ONEIOS_HOME_CACHE_CC_BARS", "/private/var/db/ccb.off");
        gBlurEnabled = !envDisabled("ONEIOS_HOME_CACHE_BLUR", "/private/var/db/hc-blur.off");
        gPodBlurEnabled = !envDisabled("ONEIOS_HOME_CACHE_POD_BLUR", "/private/var/db/hc-pod-blur.off");
        gLbFreezeEnabled = !envDisabled("ONEIOS_HOME_CACHE_LB_FREEZE", "/private/var/db/lb.off");
        gLbSlideEnabled = !envDisabled("ONEIOS_HOME_CACHE_LB_SLIDE", "/private/var/db/lb-slide.off");
        gIdleEnabled = !envDisabled("ONEIOS_HOME_CACHE_IDLE", "/private/var/db/hc-idle.off");
        gTodayWarmEnabled = !envDisabled("ONEIOS_HOME_CACHE_TODAY_WARM", "/private/var/db/hc-today-warm.off");
        gTodayKeepWarm = !envDisabled("ONEIOS_HOME_CACHE_TODAY_KEEP", "/private/var/db/hc-today-keep.off");
        gTodayVcKeepWarm = !envDisabled("ONEIOS_HOME_CACHE_TODAY_VC", "/private/var/db/hc-today-vc.off");
        gAppLibKeepWarm = !envDisabled("ONEIOS_HOME_CACHE_APPLIB_KEEP", "/private/var/db/hc-applib-keep.off");
        gCcListKeepWarm = !envDisabled("ONEIOS_HOME_CACHE_CC_LIST", "/private/var/db/hc-cc-list.off");
        gCcBgFreezeEnabled = !envDisabled("ONEIOS_HOME_CACHE_CC_BG", "/private/var/db/hc-cc-bg.off");
        gCcBdGroupEnabled = !envDisabled("ONEIOS_HOME_CACHE_CC_BD_GROUP", "/private/var/db/hc-cc-bd-group.off");
        gHomeOccKeepWarm = !envDisabled("ONEIOS_HOME_CACHE_HOME_OCC", "/private/var/db/hc-home-occ.off");
        gHsBgEnabled = envEnabledOptIn("ONEIOS_HOME_CACHE_HS_BG") &&
                       access("/private/var/db/hc-hs-bg.off", F_OK) != 0;
        gGlassKeepEnabled = !envDisabled("ONEIOS_HOME_CACHE_GLASS_KEEP", "/private/var/db/hc-glass-keep.off");
        gTorchEnabled = !envDisabled("ONEIOS_HOME_CACHE_TORCH", "/private/var/db/hc-torch.off");

        hcLog("home-cache v21: loaded in %s (pid=%d, mode=%d, podBlur=%d, lbSlide=%d, todayKeep=%d, todayVc=%d, appLibKeep=%d, ccList=%d, ccBg=%d, ccBdGrp=%d, homeOcc=%d, hsBg=%d, glassKeep=%d, torch=%d)",
              bundleId.UTF8String, getpid(), gMode, (int)gPodBlurEnabled, (int)gLbSlideEnabled,
              (int)gTodayKeepWarm, (int)gTodayVcKeepWarm, (int)gAppLibKeepWarm, (int)gCcListKeepWarm,
              (int)gCcBgFreezeEnabled, (int)gCcBdGroupEnabled, (int)gHomeOccKeepWarm, (int)gHsBgEnabled,
              (int)gGlassKeepEnabled, (int)gTorchEnabled);

        installEarlyHooks();
        dispatch_async(dispatch_get_main_queue(), ^{
            installMainQueueHooks();
        });
    }
}
