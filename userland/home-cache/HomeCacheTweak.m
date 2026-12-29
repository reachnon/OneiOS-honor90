/* SPDX-License-Identifier: MIT */
/*
 * HomeCacheTweak.m — SpringBoard performance & anti-eviction dylib for Honor 90 (iOS 27.2.1).
 *
 * v4 (Pack 1 — SpringBoardHome + Control Centre + App Library/Spotlight + Idle cuts):
 *   1. Home / Dock / Today View anti-eviction (proven v3):
 *      Keeps Home pages, Dock, and Today View at cellVisibility=0 (All) and Home/Dock at
 *      contentVisibility=0 (Normal) with settled prefetching enabled, leaving Today View
 *      contentVisibility native so widgets slide in smoothly without staying blank.
 *   2. Control Centre Liquid Glass retention:
 *      Suppresses redundant UIView -_updateBackground glass rebuilds inside
 *      SBControlCenterWindow when -_traitCollectionDidChangeInternal: carries no public
 *      trait changes, while invalidating on Reduce Transparency / Darker System Colors /
 *      Glass Legibility / Glass Tint changes.
 *   3. Control Centre status bar reuse & deferred makeKeyAndVisible:
 *      Reuses portrait CCUIStatusBar and STUIStatusBar_Wrapper instances across openings
 *      and makes SBControlCenterWindow visible immediately while deferring makeKeyAndVisible
 *      by 1.2 s so first-frame presentation skips keyboard/responder machinery.
 *   4. Boot-time Control Centre module pre-warm (boot + 11 s, 150 ms stagger while hidden).
 *   5. App Library / Spotlight blur optimizations:
 *      - Clamps MTMaterialLayer setScale: (>0.25 -> 0.25 for full-screen >=380x700, 16x fewer
 *        blur pixels; >0.50 -> 0.50 for frosted pods >=120x120 when POD_BLUR=1, 4x fewer pixels).
 *      - Covers settled SBSearchBackdropView on bare Home with an opaque static CALayer
 *        rendered once via CARenderServerSnapshot + vImageBoxConvolve_ARGB8888, thawing
 *        immediately on any transition, CoverSheet, or foreground app.
 *   6. Idle CPU & thermal cuts:
 *      - Disables Home Screen parallax (_UIMotionEffectEngine -_shouldGenerateUpdates -> NO).
 *      - Switches Clock app icon from 90 Hz sweep to 1 Hz tick (sweepsSecondHand -> NO).
 *   7. Boot-time off-screen Today View pre-warm (boot + 15 s, 5 s settled).
 *   8. Dynamic Island Flashlight CAPackage GPU optimization:
 *      Caps the animating 2796x3472 container's rasterizationScale to 0.70 (1:1 at @2x, ~2x
 *      fewer FBO pixels while preserving overlayBlendMode/plusL isolation), downscales the
 *      full-res variableBlur (1182x1067 @ 1.0 -> 0.25) and bloom CABackdropLayers (1.0 -> 0.35),
 *      and switches stacked gaussianBlur filters to low quality / no dither inside
 *      Flashlight-Dynamic.ca & Flashlight-Leading-Expanded-D83.ca.
 *   9. Boot-loop safety guard: 2 consecutive SpringBoard starts ending within 40 s auto-disable
 *      all hooks on the next start; counter resets cleanly after 40 s of uptime.
 *
 * Environment / rollback controls (forwarded by ikernel):
 *   ONEIOS_HOME_CACHE_MODE=0..3     Home/Dock/Today anti-eviction mode (default: 3)
 *   ONEIOS_HOME_CACHE_CC=0          disable Control Centre glass retention & module pre-warm
 *   ONEIOS_HOME_CACHE_CC_BARS=0     disable Control Centre status bar reuse & deferred key window
 *   ONEIOS_HOME_CACHE_BLUR=0        disable full-screen MTMaterialLayer/CABackdropLayer 0.25 cap
 *   ONEIOS_HOME_CACHE_POD_BLUR=0    disable medium/pod blurred layer 0.50 scale cap
 *   ONEIOS_HOME_CACHE_LB_FREEZE=0   disable settled SBSearchBackdropView static opaque freeze
 *   ONEIOS_HOME_CACHE_IDLE=0        disable parallax-off & Clock 1 Hz tick
 *   ONEIOS_HOME_CACHE_TODAY_WARM=0  disable boot+15s off-screen Today View pre-warm
 *   ONEIOS_HOME_CACHE_TORCH=0       disable Dynamic Island Flashlight CAPackage GPU optimization
 *   ONEIOS_HOME_CACHE_LOG=1         enable diagnostic log at /tmp/oneios-home-cache.log
 *
 * File rollback switches (instant, no rebuild):
 *   /private/var/db/oneios-home-cache.off   disable entire dylib
 *   /private/var/db/hc-cc.off               disable CC glass retention & pre-warm
 *   /private/var/db/ccb.off                 disable CC status bar reuse & deferred key window
 *   /private/var/db/hc-blur.off             disable MTMaterialLayer scale cap
 *   /private/var/db/lb.off                  disable settled SBSearchBackdropView freeze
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
    if (gAppLibKeepWarm && (strstr(cls, "IconListView") != NULL) && hasLibraryAncestor(view)) {
        return HCListAppLib;
    }
    return HCListNone;
}

static BOOL shouldKeepCellsPopulated(HCListKind kind)
{
    if (gMode >= 3)
        return kind == HCListHomePage || kind == HCListDock || kind == HCListToday ||
               (gAppLibKeepWarm && kind == HCListAppLib);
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
    }
    // Short-circuit redundant 0->0 calls on already-warm populated lists so SBRootFolderView's
    // per-scroll-frame visibility updates (and Today View's x=397/x=400 2->0->2 thrash) cost 0 ms.
    if (keepWarm && effective == 0 && v.subviews.count > 0 && currentListContentVis(v) == 0) {
        return;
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
    BOOL keepCells = shouldKeepCellsPopulated(kind);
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
    BOOL keepCells = shouldKeepCellsPopulated(kind);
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
 * public traits; suppressing _updateBackground after boot+11s hidden pre-warm or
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

    hcLog("cc hooks: bars(bar=%d wrap=%d mode=%d beg=%d key=%d) prewarm=%d",
          gotBar, gotWrap, gotMode, gotBeg, gotKey, (int)gCcEnabled);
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

static void startCcPrewarm(void)
{
    if (!gCcEnabled || !gCcWindowClass)
        return;
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (![s isKindOfClass:UIWindowScene.class])
            continue;
        for (UIWindow *w in ((UIWindowScene *)s).windows) {
            if ([w isKindOfClass:gCcWindowClass] && w.hidden) {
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
    id kSnapContextList;
    id kSnapDest;
    id kSnapDisplayName;
    id kSnapFormatOpaque;
    CFStringRef kCsSRGB;
    NSString *kGravityResize;
    Class caLayerCls;
    Class caTransactionCls;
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
    gLbSym.kSnapContextList = loadGlobalObj("kCASnapshotContextList");
    gLbSym.kSnapDest = loadGlobalObj("kCASnapshotDestination");
    gLbSym.kSnapDisplayName = loadGlobalObj("kCASnapshotDisplayName");
    gLbSym.kSnapFormatOpaque = loadGlobalObj("kCASnapshotFormatOpaque");
    void **csPtr = (void **)dlsym(RTLD_DEFAULT, "kCGColorSpaceSRGB");
    gLbSym.kCsSRGB = (csPtr && *csPtr) ? (CFStringRef)(*csPtr) : NULL;
    gLbSym.kGravityResize = (NSString *)loadGlobalObj("kCAGravityResize");
    gLbSym.caLayerCls = objc_getClass("CALayer");
    gLbSym.caTransactionCls = objc_getClass("CATransaction");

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
static NSUInteger gLbGenSeq = 0;
static NSHashTable<UIView *> *gLbViews = nil;
static id gLbCachedImg = nil;
static int gLbCachedW = 0;
static int gLbCachedH = 0;
static BOOL gLbCapturing = NO;
static int gLbSlideLogs = 0;
static int gLbLastState = -1;
static BOOL gSbReady = NO;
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
        hiddenMat.hidden = NO;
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

static IOSurfaceRef lbCaptureSnapshot(NSArray<NSNumber *> *ctxIds, int w, int h)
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
        gLbSym.kSnapMode : gLbSym.kSnapModeInclude,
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

static CGImageRef lbBlurAndColorize(IOSurfaceRef surf, double sigma, double sat, double bri)
{
    int w = (int)gLbSym.surfW(surf);
    int h = (int)gLbSym.surfH(surf);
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
    if (!src || srcBpr < row) {
        gLbSym.surfUnlock(surf, kIOSurfaceLockReadOnly, NULL);
        free(a);
        free(b);
        return NULL;
    }
    for (int y = 0; y < h; y++) {
        memcpy(a + (size_t)y * row, src + (size_t)y * srcBpr, row);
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

static void lbPrewarmWallpaperCache(UIView *v)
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
    if (gLbCachedImg && gLbCachedW == W && gLbCachedH == H)
        return;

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

    gLbCapturing = YES;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        IOSurfaceRef surf = lbCaptureSnapshot(ctxIds, W, H);
        CGImageRef imgRef = surf ? lbBlurAndColorize(surf, radius, sat, bri) : NULL;
        if (surf) CFRelease(surf);
        id imgObj = imgRef ? CFBridgingRelease(imgRef) : nil;
        dispatch_async(dispatch_get_main_queue(), ^{
            gLbCapturing = NO;
            if (imgObj) {
                gLbCachedImg = imgObj;
                gLbCachedW = W;
                gLbCachedH = H;
                hcLog("lb-slide: cached blurred wallpaper %dx%d (blur=%.1f sat=%.2f bri=%.3f)",
                      W, H, radius, sat, bri);
            }
        });
    });
}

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
    if (!gLbCachedImg || gLbCachedW != W || gLbCachedH != H) {
        lbPrewarmWallpaperCache(v);
        return NO;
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

    if (!mat.hidden) {
        mat.hidden = YES;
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
    if (lbIsWallpaperBackdrop(v) && !lbSlideDisabledNow() && lbState() == 0 && gLbCachedImg) {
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
        (gLbCachedImg != nil || objc_getAssociatedObject(v, &kLbPicKey) != nil)) {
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

    __weak UIView *weakV = v;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        IOSurfaceRef surf = lbCaptureSnapshot(ctxIds, W, H);
        if (!surf)
            return;
        CGImageRef imgRef = lbBlurAndColorize(surf, radius, sat, bri);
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
        // CoverSheet appeared: invalidate wallpaper cache in case user edits wallpaper.
        gLbCachedImg = nil;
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
            lbPrewarmWallpaperCache(v);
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
    }

    hcLog("blur hooks: MTMaterialLayer.setScale=%d podBlur=%d SBSearchBackdropView=%d/6",
          gotMatScale, gPodBlurEnabled, gotLb);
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
    // Install blur, backdrop freeze, torch CAPackage, and Today VC factory hooks immediately in ctor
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
        gTorchEnabled = !envDisabled("ONEIOS_HOME_CACHE_TORCH", "/private/var/db/hc-torch.off");

        hcLog("home-cache v12: loaded in %s (pid=%d, mode=%d, podBlur=%d, lbSlide=%d, todayKeep=%d, todayVc=%d, appLibKeep=%d, torch=%d)",
              bundleId.UTF8String, getpid(), gMode, (int)gPodBlurEnabled, (int)gLbSlideEnabled,
              (int)gTodayKeepWarm, (int)gTodayVcKeepWarm, (int)gAppLibKeepWarm, (int)gTorchEnabled);

        installEarlyHooks();
        dispatch_async(dispatch_get_main_queue(), ^{
            installMainQueueHooks();
        });
    }
}
