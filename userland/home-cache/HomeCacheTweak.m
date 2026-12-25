/* SPDX-License-Identifier: MIT */
/*
 * HomeCacheTweak.m — SpringBoardHome anti-eviction & pre-population dylib for Honor 90.
 *
 * v3 (zero-rasterization + full cellVisibility retention):
 *   On iOS 27.2.1, SpringBoardHome sets cellVisibility=2 (None) and contentVisibility=2/3
 *   on off-screen Home pages (Page 2+) and Today View, destroying all their SBIconView
 *   subviews (subviews=0) until the user starts swiping. That teardown/recreation is what
 *   triggers cold Swipe #1 hitches and Home smoothness resets after Today View or apps.
 *
 *   v3 keeps Home pages, Dock, and Today View at cellVisibility=0 (All) and
 *   contentVisibility=0 (Normal) with settled prefetching enabled, without touching
 *   CALayer.shouldRasterize (preserving native Liquid Glass rendering and VRAM budget).
 *
 * Controlled via environment variables forwarded by ikernel:
 *   ONEIOS_HOME_CACHE_MODE=0  diagnostics only (no mutations)
 *   ONEIOS_HOME_CACHE_MODE=1  settled prefetching + contentVisibility=0 only
 *   ONEIOS_HOME_CACHE_MODE=2  same as 1 + cellVisibility=0 on Home pages & Dock (default)
 *   ONEIOS_HOME_CACHE_MODE=3  same as 2 + cellVisibility=0 on Today View too
 */

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int gMode = 3;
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

static void installMethod(Class cls, SEL sel, Method m, IMP replacement)
{
    const char *types = method_getTypeEncoding(m);
    if (!class_addMethod(cls, sel, replacement, types))
        method_setImplementation(m, replacement);
}

typedef enum {
    HCListNone = 0,
    HCListHomePage = 1,
    HCListDock = 2,
    HCListToday = 3,
} HCListKind;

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
        // Home Screen icon pages (~400x888).
        if (f.size.width >= 380.0 && f.size.height >= 700.0 && f.size.height <= 960.0) {
            return HCListHomePage;
        }
        // Today View widget/icon list (~393x960..2400).
        if (f.size.width >= 350.0 && f.size.height > 960.0) {
            return HCListToday;
        }
    }
    return HCListNone;
}

static BOOL shouldKeepCellsPopulated(HCListKind kind)
{
    if (gMode >= 3)
        return kind == HCListHomePage || kind == HCListDock || kind == HCListToday;
    if (gMode >= 2)
        return kind == HCListHomePage || kind == HCListDock;
    return NO;
}

static BOOL shouldKeepContentWarm(HCListKind kind)
{
    // Leave HCListToday contentVisibility native so Today View widgets slide in smoothly
    // during swipes and do not keep WidgetKit active off-screen.
    if (gMode >= 1)
        return kind == HCListHomePage || kind == HCListDock;
    return NO;
}

/* ---- Original IMP storage ---- */
typedef void (*IntFn)(id, SEL, NSUInteger);
typedef void (*SignedIntFn)(id, SEL, NSInteger);
typedef void (*BoolFn)(id, SEL, BOOL);
typedef void (*CellVisFn)(id, SEL, NSInteger, id, id);

static IntFn origListSetContentVis;
static BoolFn origListSetOccluded;
static SignedIntFn origListSetCellVis;
static CellVisFn origListSetCellVisFull;
static BoolFn origFolderSetAllowsPrefetch;

/* ---- SBIconListView hooks ---- */
static void hookListSetContentVis(id self, SEL _cmd, NSUInteger vis)
{
    UIView *v = (UIView *)self;
    HCListKind kind = classifyList(v);
    NSUInteger effective = vis;
    if (shouldKeepContentWarm(kind) && (vis == 2 || vis == 3)) {
        effective = 0;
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
    if (shouldKeepCellsPopulated(kind)) {
        // For Today View, only block full unload (vis==2) so incremental reveal (vis==1) works natively.
        if (kind == HCListToday) {
            if (vis == 2)
                effective = 0;
        } else if (vis != 0) {
            effective = 0;
        }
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
    if (shouldKeepCellsPopulated(kind)) {
        if (kind == HCListToday) {
            if (vis == 2) {
                effective = 0;
                effVis = nil;
                effPref = nil;
            }
        } else if (vis != 0) {
            effective = 0;
            effVis = nil;
            effPref = nil;
        }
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

/* ---- Warmup & diagnostics ---- */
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

static void installHooks(void)
{
    hcLog("home-cache v3: installing hooks (mode=%d, zero-raster, cellVis=0)", gMode);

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

    hcLog("home-cache v3: hooks installed (cvis=%d occ=%d cell=%d cellFull=%d prefetch=%d)",
          origListSetContentVis != NULL, origListSetOccluded != NULL,
          origListSetCellVis != NULL, origListSetCellVisFull != NULL,
          origFolderSetAllowsPrefetch != NULL);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
                       warmAllWindows("boot+5s");
                   });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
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
        const char *modeEnv = getenv("ONEIOS_HOME_CACHE_MODE");
        if (modeEnv && *modeEnv) {
            gMode = atoi(modeEnv);
        }
        const char *logEnv = getenv("ONEIOS_HOME_CACHE_LOG");
        if (logEnv && strcmp(logEnv, "1") == 0) {
            gLogEnabled = 1;
        }
        hcLog("home-cache v3: loaded in %s (pid=%d, mode=%d)",
              bundleId.UTF8String, getpid(), gMode);
        dispatch_async(dispatch_get_main_queue(), ^{ installHooks(); });
    }
}
