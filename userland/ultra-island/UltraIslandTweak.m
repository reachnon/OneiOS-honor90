/* SPDX-License-Identifier: MIT */
#import <Foundation/Foundation.h>
#import <QuartzCore/CALayer.h>
#import <UIKit/UIKit.h>
#import <notify.h>
#import <objc/runtime.h>

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "ultra_island_geometry.h"
#include "ultra_island_targets.h"

static NSString *const kOneiOSIslandPrefsPath = @"/private/var/mobile/Library/Preferences/com.oneios.island.plist";
static const char *const kOneiOSIslandStatusPath = "/private/var/mobile/Library/Preferences/oneios-island-status.txt";
static const struct sockaddr_un kIslandWake = {
    .sun_len = sizeof(struct sockaddr_un), .sun_family = AF_UNIX,
    .sun_path = "/private/var/mobile/Library/Preferences/.oneios-island.sock",
};
static const char *const kOneiOSIslandNotifyName = "org.oneios.island.changed";
static const char *const kOneiOSIslandAppliedName = "org.oneios.island.applied";

typedef void (*RectSetter)(UIView *, SEL, CGRect);
typedef void (*CenterSetter)(UIView *, SEL, CGPoint);
typedef void (*ObjectSetter)(id, SEL, id);
typedef void (*LayoutMethod)(id, SEL);
typedef CGRect (*RectGetter)(id, SEL);
typedef void (*AnyRectSetter)(id, SEL, CGRect);
typedef CGSize (*SizeGetter)(id, SEL);
typedef CGFloat (*FloatGetter)(id, SEL);
typedef BOOL (*BoolGetter)(id, SEL);
typedef void (*BoolSetter)(id, SEL, BOOL);

@interface OneiOSIslandAperture : NSObject
@property(nonatomic, weak) UIView *primary;
@property(nonatomic) OneiOSIslandContent content;
@property(nonatomic) BOOL compactCover;
@property(nonatomic, strong) UIView *backingPill;
@end

@implementation OneiOSIslandAperture
@end

@interface OneiOSIslandState : NSObject
@property(nonatomic) CGRect stockFrame;
@property(nonatomic) NSUInteger settingFrame;
@property(nonatomic) BOOL compactFrame;
@property(nonatomic, strong) UIView *offMask;
@property(nonatomic) BOOL curtain;
@property(nonatomic, weak) UIViewController *controller;
@end

@implementation OneiOSIslandState
@end

static RectSetter originalFrame;
static RectSetter originalCurtainFrame;
static RectSetter originalBounds;
static CenterSetter originalCenter;
static ObjectSetter originalElement;
static ObjectSetter originalCurtainUpdate;
static LayoutMethod originalLayout;
static IslandGetter currentElement;
static IslandGetter outgoingElement;
static NSHashTable<UIViewController *> *controllers;
static UIViewController *layoutController;
static OneiOSIslandTargets targets;
static BOOL reportedCompact;
static BOOL reportedBacking;
static BOOL isHonor90Model;
static BOOL honor90NativeMetrics;
static ultra_island_preferences preferences;
/* Native Jindo (SystemAperture) hooks used on Honor 90 so SpringBoard itself
 * owns the camera-fitted width, height, y-position, hit-test region, GPU fill,
 * and spring animations instead of stretching/popping in from 126x37 pt. */
static RectGetter origContextInertFrame;
static AnyRectSetter origContextSetInertFrame;
static AnyRectSetter origMutatorSetInertFrame;
static BoolGetter origDefaultsAlwaysFill;
static BoolGetter origDefaultsSuppress;
static BoolGetter origCtxDefaultsAlwaysFill;
static BoolSetter origCtxDefaultsSetAlwaysFill;
static BoolSetter origMutDefaultsSetAlwaysFill;
static BoolGetter origCtxDefaultsSuppress;
static BoolSetter origCtxDefaultsSetSuppress;
static BoolSetter origMutDefaultsSetSuppress;
static SizeGetter origMetricsSensorSize;
static FloatGetter origMetricsMinRadius;
static SizeGetter origMetricsMinMinimalSize;
static RectGetter origMetricsInterSensor;
static LayoutMethod controllerUpdatePreferences;
static LayoutMethod origCurtainVCLayout;
static IslandGetter curtainVCViewGetter;
static NSUInteger honor90BlankingHookCount;
static NSUInteger honor90BlankingHits;
static RectSetter origRecGainMapSetFrame;
static LayoutMethod origRecGainMapDidMoveToWindow;
static NSUInteger honor90InertGetHits;
static NSUInteger honor90InertSetHits;
static NSUInteger honor90FillHits;
static CGRect honor90LastOrigInert;
static CGRect honor90LastRefitInert;
static char stateKey, apertureKey;
static int notifyToken = NOTIFY_TOKEN_INVALID;
static int appliedToken = NOTIFY_TOKEN_INVALID;
static uint64_t pendingStamp;
static dispatch_source_t wakeSource;
static struct timespec lastPlistMtime;
static ino_t lastPlistIno;
static off_t lastPlistSize;
static BOOL hasLastPlistStat;

static OneiOSIslandAperture *apertureFor(UIViewController *controller)
{
    if (!controller)
        return nil;
    OneiOSIslandAperture *aperture = objc_getAssociatedObject(controller, &apertureKey);
    if (!aperture) {
        aperture = [OneiOSIslandAperture new];
        objc_setAssociatedObject(controller, &apertureKey, aperture, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [controllers addObject:controller];
    }
    return aperture;
}

static OneiOSIslandState *stateFor(UIView *view)
{
    return view ? objc_getAssociatedObject(view, &stateKey) : nil;
}

static OneiOSIslandState *track(UIView *view, UIViewController *controller, BOOL curtain)
{
    OneiOSIslandState *state = stateFor(view);
    if (!state) {
        state = [OneiOSIslandState new];
        state.stockFrame = view.frame;
        state.curtain = curtain;
        objc_setAssociatedObject(view, &stateKey, state, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    if (state.controller != controller)
        state.controller = controller;
    return state;
}

static CGRect honor90TargetInertRect(void)
{
    /* Honor 90 portrait logical display is 400x888 pt (both @2x and @3x).
     * Stock iPhone 18,2 inert pill is 126x37 pt at y=11 pt (center y=29.5 pt). */
    const ultra_island_rect stock = {(400.0 - 126.0) * 0.5, 11.0, 126.0, 37.0};
    if (preferences.mode == ULTRA_ISLAND_STANDARD)
        return CGRectMake(stock.x, stock.y, stock.width, stock.height);
    /* In punch_dot and off modes, refit the real inert container to the camera-aligned
     * dimensions so active transitions expand from and collapse back to the camera hole. */
    ultra_island_preferences p = preferences;
    p.mode = ULTRA_ISLAND_PUNCH_DOT;
    ultra_island_layout layout = ultra_island_compute(400.0, 888.0, stock, 1.0, false, p);
    return CGRectMake(layout.frame.x, layout.frame.y, layout.frame.width, layout.frame.height);
}

static BOOL honor90ShouldRefitRect(CGRect r)
{
    /* Refit only portrait top-center Jindo inert frames; leave landscape edges untouched. */
    return r.size.width > 0.0 && r.size.height > 0.0 &&
        r.size.width >= r.size.height &&
        r.origin.y >= 0.0 && r.origin.y < 80.0 &&
        fabs(CGRectGetMidX(r) - 200.0) <= 25.0;
}

static BOOL honor90IsStockRect(CGRect r)
{
    return fabs(r.size.width - 126.0) <= 2.0 &&
        fabs(r.size.height - 37.0) <= 2.0 &&
        fabs(r.origin.y - 11.0) <= 2.0 &&
        fabs(CGRectGetMidX(r) - 200.0) <= 5.0;
}

static BOOL honor90AlwaysFill(void)
{
    return preferences.mode != ULTRA_ISLAND_OFF;
}

static BOOL honor90SuppressCompletely(void)
{
    return preferences.mode == ULTRA_ISLAND_OFF && preferences.hide_active;
}

static void writeHonor90Status(const char *tag, UIViewController *controller)
{
    if (!isHonor90Model)
        return;
    CGRect target = honor90TargetInertRect();
    UIView *primary = controller ? islandPrimary(targets, controller) : nil;
    UIView *curtain = (controller && originalCurtainFrame) ? islandCover(targets, controller, targets.regular) : nil;
    CGRect pf = primary ? primary.frame : CGRectZero;
    CGRect cf = curtain ? curtain.frame : CGRectZero;
    char buf[768];
    int n = snprintf(buf, sizeof(buf),
        "tag=%s native=%d mode=%s offset=%.2f scale=%.2f hideActive=%d\n"
        "hooks=inertGet:%d inertSet:%d mutSet:%d defFill:%d ctxFill:%d ctxFillSet:%d mutFillSet:%d sensor:%d radius:%d minimal:%d inter:%d upd:%d blanking:%lu\n"
        "hits=inertGet:%lu inertSet:%lu fill:%lu blanking:%lu\n"
        "target=(%.2f,%.2f %.2fx%.2f) origInert=(%.2f,%.2f %.2fx%.2f) refitInert=(%.2f,%.2f %.2fx%.2f)\n"
        "primary=(%.2f,%.2f %.2fx%.2f a=%.2f h=%d) curtain=(%.2f,%.2f %.2fx%.2f a=%.2f h=%d)\n",
        tag ? tag : "?", honor90NativeMetrics ? 1 : 0,
        preferences.mode == ULTRA_ISLAND_STANDARD ? "standard" :
            (preferences.mode == ULTRA_ISLAND_OFF ? "off" : "punch_dot"),
        preferences.top_offset_pt, preferences.compact_scale, preferences.hide_active ? 1 : 0,
        origContextInertFrame != NULL, origContextSetInertFrame != NULL, origMutatorSetInertFrame != NULL,
        origDefaultsAlwaysFill != NULL, origCtxDefaultsAlwaysFill != NULL,
        origCtxDefaultsSetAlwaysFill != NULL, origMutDefaultsSetAlwaysFill != NULL,
        origMetricsSensorSize != NULL, origMetricsMinRadius != NULL,
        origMetricsMinMinimalSize != NULL, origMetricsInterSensor != NULL,
        controllerUpdatePreferences != NULL, (unsigned long)honor90BlankingHookCount,
        (unsigned long)honor90InertGetHits, (unsigned long)honor90InertSetHits,
        (unsigned long)honor90FillHits, (unsigned long)honor90BlankingHits,
        target.origin.x, target.origin.y, target.size.width, target.size.height,
        honor90LastOrigInert.origin.x, honor90LastOrigInert.origin.y,
        honor90LastOrigInert.size.width, honor90LastOrigInert.size.height,
        honor90LastRefitInert.origin.x, honor90LastRefitInert.origin.y,
        honor90LastRefitInert.size.width, honor90LastRefitInert.size.height,
        pf.origin.x, pf.origin.y, pf.size.width, pf.size.height,
        primary ? primary.alpha : -1.0, primary ? (int)primary.hidden : -1,
        cf.origin.x, cf.origin.y, cf.size.width, cf.size.height,
        curtain ? curtain.alpha : -1.0, curtain ? (int)curtain.hidden : -1);
    if (n <= 0)
        return;
    int fd = open(kOneiOSIslandStatusPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        (void)write(fd, buf, (size_t)(n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1));
        close(fd);
    }
}

static CGRect hookContextInertFrame(id self, SEL cmd)
{
    CGRect orig = origContextInertFrame(self, cmd);
    if (isHonor90Model && honor90ShouldRefitRect(orig)) {
        honor90InertGetHits++;
        if (preferences.mode != ULTRA_ISLAND_STANDARD && honor90IsStockRect(orig)) {
            CGRect refit = honor90TargetInertRect();
            honor90LastOrigInert = orig;
            honor90LastRefitInert = refit;
            return refit;
        }
    }
    return orig;
}

static void hookContextSetInertFrame(id self, SEL cmd, CGRect rect)
{
    if (isHonor90Model && honor90ShouldRefitRect(rect)) {
        honor90InertSetHits++;
        honor90LastOrigInert = rect;
        rect = honor90TargetInertRect();
        honor90LastRefitInert = rect;
    }
    origContextSetInertFrame(self, cmd, rect);
}

static void hookMutatorSetInertFrame(id self, SEL cmd, CGRect rect)
{
    if (isHonor90Model && honor90ShouldRefitRect(rect)) {
        honor90InertSetHits++;
        honor90LastOrigInert = rect;
        rect = honor90TargetInertRect();
        honor90LastRefitInert = rect;
    }
    origMutatorSetInertFrame(self, cmd, rect);
}

static BOOL hookDefaultsAlwaysFill(id self, SEL cmd)
{
    if (isHonor90Model) {
        honor90FillHits++;
        return honor90AlwaysFill();
    }
    return origDefaultsAlwaysFill(self, cmd);
}

static BOOL hookDefaultsSuppress(id self, SEL cmd)
{
    if (isHonor90Model)
        return honor90SuppressCompletely();
    return origDefaultsSuppress(self, cmd);
}

static BOOL hookCtxDefaultsAlwaysFill(id self, SEL cmd)
{
    if (isHonor90Model) {
        honor90FillHits++;
        return honor90AlwaysFill();
    }
    return origCtxDefaultsAlwaysFill(self, cmd);
}

static void hookCtxDefaultsSetAlwaysFill(id self, SEL cmd, BOOL value)
{
    if (isHonor90Model) {
        honor90FillHits++;
        value = honor90AlwaysFill();
    }
    origCtxDefaultsSetAlwaysFill(self, cmd, value);
}

static void hookMutDefaultsSetAlwaysFill(id self, SEL cmd, BOOL value)
{
    if (isHonor90Model) {
        honor90FillHits++;
        value = honor90AlwaysFill();
    }
    origMutDefaultsSetAlwaysFill(self, cmd, value);
}

static BOOL hookCtxDefaultsSuppress(id self, SEL cmd)
{
    if (isHonor90Model)
        return honor90SuppressCompletely();
    return origCtxDefaultsSuppress(self, cmd);
}

static void hookCtxDefaultsSetSuppress(id self, SEL cmd, BOOL value)
{
    if (isHonor90Model)
        value = honor90SuppressCompletely();
    origCtxDefaultsSetSuppress(self, cmd, value);
}

static void hookMutDefaultsSetSuppress(id self, SEL cmd, BOOL value)
{
    if (isHonor90Model)
        value = honor90SuppressCompletely();
    origMutDefaultsSetSuppress(self, cmd, value);
}

static CGSize hookMetricsSensorSize(id self, SEL cmd)
{
    CGSize orig = origMetricsSensorSize(self, cmd);
    if (isHonor90Model && preferences.mode != ULTRA_ISLAND_STANDARD && orig.width > 0.0 && orig.height > 0.0)
        return honor90TargetInertRect().size;
    return orig;
}

static CGFloat hookMetricsMinRadius(id self, SEL cmd)
{
    CGFloat orig = origMetricsMinRadius(self, cmd);
    if (isHonor90Model && preferences.mode != ULTRA_ISLAND_STANDARD)
        return honor90TargetInertRect().size.height * 0.5;
    return orig;
}

static CGSize hookMetricsMinMinimalSize(id self, SEL cmd)
{
    CGSize orig = origMetricsMinMinimalSize(self, cmd);
    if (isHonor90Model && preferences.mode != ULTRA_ISLAND_STANDARD && orig.width > 0.0 && orig.height > 0.0) {
        CGFloat h = honor90TargetInertRect().size.height;
        return CGSizeMake(fmin(orig.width, h), fmin(orig.height, h));
    }
    return orig;
}

static CGRect hookMetricsInterSensor(id self, SEL cmd)
{
    CGRect orig = origMetricsInterSensor(self, cmd);
    if (isHonor90Model && preferences.mode != ULTRA_ISLAND_STANDARD && honor90ShouldRefitRect(orig)) {
        ultra_island_rect lens = ultra_island_cutout(400.0, 888.0);
        if (lens.width > 0.0)
            return CGRectMake(lens.x, lens.y, lens.width, lens.height);
    }
    return orig;
}

static BOOL hookReturnNoForBlanking(id self, SEL cmd)
{
    (void)self;
    (void)cmd;
    honor90BlankingHits++;
    return NO;
}

static void maskBlankingView(UIView *view)
{
    if (!view || !isHonor90Model || !honor90NativeMetrics)
        return;
    honor90BlankingHits++;
    OneiOSIslandState *state = stateFor(view);
    if (!state) {
        state = [OneiOSIslandState new];
        state.stockFrame = view.frame;
        state.curtain = YES;
        objc_setAssociatedObject(view, &stateKey, state, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    state.offMask = islandUpdateOffMask(view, state.offMask, YES);
    if ([view isKindOfClass:UIWindow.class] && !view.hidden)
        view.hidden = YES;
}

static BOOL isBlankingWindow(UIWindow *window)
{
    if (!window)
        return NO;
    NSString *name = NSStringFromClass(window.class);
    return [name containsString:@"Blanking"];
}

static void maskRecGainMapViewsInTree(UIView *view, Class gainMapCls)
{
    if (!view || !gainMapCls)
        return;
    if ([view isKindOfClass:gainMapCls]) {
        maskBlankingView(view);
        view.hidden = YES;
        view.layer.opacity = 0.0f;
        return;
    }
    for (UIView *sub in view.subviews)
        maskRecGainMapViewsInTree(sub, gainMapCls);
}

static void hideHonor90BlankingWindows(void)
{
    if (!isHonor90Model || !honor90NativeMetrics)
        return;
    Class gainMapCls = objc_getClass("_SBRecordingIndicatorGainMapView");
    NSMutableArray<UIWindow *> *allWins = [NSMutableArray array];
    SEL allWinSel = sel_registerName("allWindowsIncludingInternalWindows:onlyVisibleWindows:");
    Method mAll = class_getClassMethod(UIWindow.class, allWinSel);
    if (mAll) {
        typedef NSArray *(*AllWinFn)(id, SEL, BOOL, BOOL);
        NSArray *arr = ((AllWinFn)method_getImplementation(mAll))(UIWindow.class, allWinSel, YES, NO);
        if ([arr isKindOfClass:NSArray.class])
            [allWins addObjectsFromArray:arr];
    }
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class])
            continue;
        for (UIWindow *window in ((UIWindowScene *)scene).windows) {
            if (![allWins containsObject:window])
                [allWins addObject:window];
        }
    }
    for (UIWindow *window in allWins) {
        if (!isBlankingWindow(window))
            continue;
        NSString *name = NSStringFromClass(window.class);
        if ([name isEqualToString:@"SBRecordingIndicatorAboveBlankingWindow"]) {
            /* Only hide the hardcoded 125.3x36.7 _SBRecordingIndicatorGainMapView pill
             * so any live recording indicator dot remains intact. */
            maskRecGainMapViewsInTree(window, gainMapCls);
            for (CALayer *sub in window.layer.sublayers) {
                if ([NSStringFromClass(sub.class) isEqualToString:@"CAGainMapLayer"] ||
                    sub.bounds.size.width > 80.0) {
                    sub.hidden = YES;
                    sub.opacity = 0.0f;
                    honor90BlankingHits++;
                }
            }
        } else {
            maskBlankingView(window);
        }
    }
}

static void hookRecGainMapSetFrame(UIView *view, SEL cmd, CGRect frame)
{
    origRecGainMapSetFrame(view, cmd, frame);
    if (isHonor90Model && honor90NativeMetrics) {
        maskBlankingView(view);
        view.hidden = YES;
        view.layer.opacity = 0.0f;
    }
}

static void hookRecGainMapDidMoveToWindow(id view, SEL cmd)
{
    origRecGainMapDidMoveToWindow(view, cmd);
    if (isHonor90Model && honor90NativeMetrics && [view isKindOfClass:UIView.class]) {
        UIView *v = (UIView *)view;
        maskBlankingView(v);
        v.hidden = YES;
        v.layer.opacity = 0.0f;
    }
}

static LayoutMethod origBlankingVCLayout;
static LayoutMethod origBlankingElemVCLayout;

static void hookBlankingVCLayout(id vc, SEL cmd)
{
    origBlankingVCLayout(vc, cmd);
    if ([vc isKindOfClass:UIViewController.class])
        maskBlankingView(((UIViewController *)vc).viewIfLoaded);
}

static void hookBlankingElemVCLayout(id vc, SEL cmd)
{
    origBlankingElemVCLayout(vc, cmd);
    if ([vc isKindOfClass:UIViewController.class])
        maskBlankingView(((UIViewController *)vc).viewIfLoaded);
}

static void hookCurtainVCLayout(id vc, SEL cmd)
{
    origCurtainVCLayout(vc, cmd);
    if (!isHonor90Model || !honor90NativeMetrics || !curtainVCViewGetter)
        return;
    UIView *cv = curtainVCViewGetter(vc, sel_registerName("curtainView"));
    if ([cv isKindOfClass:UIView.class]) {
        OneiOSIslandState *state = stateFor(cv);
        if (!state) {
            state = [OneiOSIslandState new];
            state.stockFrame = cv.frame;
            state.curtain = YES;
            objc_setAssociatedObject(cv, &stateKey, state, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
        state.offMask = islandUpdateOffMask(cv, state.offMask, YES);
    }
}

static void triggerHonor90PreferencesUpdate(UIViewController *controller)
{
    if (!isHonor90Model || !honor90NativeMetrics || !controller)
        return;
    if (controllerUpdatePreferences)
        controllerUpdatePreferences(controller, sel_registerName("_updatePreferences"));
    [controller.viewIfLoaded setNeedsLayout];
}

static ultra_island_layout layoutFor(UIView *view, OneiOSIslandState *state)
{
    CGRect stock = state.stockFrame;
    ultra_island_rect local = {stock.origin.x, stock.origin.y, stock.size.width, stock.size.height};
    // Geometry's alpha is a visibility multiplier. SpringBoard owns the actual
    // alpha, including a transition that starts at zero while the pill is idle.
    ultra_island_layout stockLayout = {local, 1.0};
    UIViewController *controller = state.controller;
    if (!controller)
        return stockLayout;
    /* When Honor 90 native Jindo metrics + alwaysRenderSystemApertureFillOnGPU are active,
     * SBSystemApertureContainerView (primary) natively draws, hit-tests, and animates the
     * refitted pill. Mask the redundant static magician's curtain covers (which sit at y=14)
     * in all modes so no second black pill peeks out behind/in front during resize or motion. */
    if (honor90NativeMetrics) {
        if (state.curtain)
            return (ultra_island_layout){local, 0.0};
        if (preferences.mode != ULTRA_ISLAND_OFF)
            return stockLayout;
    }
    if (preferences.mode == ULTRA_ISLAND_STANDARD)
        return stockLayout;

    OneiOSIslandAperture *aperture = apertureFor(controller);
    OneiOSIslandContent content = aperture.content;
    BOOL hasElement = NO;
    if (content == IslandUnknown) {
        // The first stack update can follow adoption of an already loaded window.
        // Until then leave any existing content, including a privacy light, alone.
        UIView *primary = state.curtain ? islandPrimary(targets, controller) : view;
        hasElement = primary && (currentElement(primary, @selector(elementViewController)) ||
            outgoingElement(primary, @selector(outgoingElementViewController)));
    }
    if (islandNeedsStock(content, hasElement, preferences.hide_active))
        return stockLayout;
    BOOL active = content == IslandActivity;

    UIView *parent = view.superview;
    UIWindowScene *scene = view.window.windowScene ?: controller.viewIfLoaded.window.windowScene;
    id<UICoordinateSpace> space = scene.screen.coordinateSpace;
    if (!space)
        return stockLayout;

    CGRect viewport = space.bounds;
    if (preferences.mode == ULTRA_ISLAND_OFF)
        return ultra_island_compute(viewport.size.width, viewport.size.height,
            local, 1.0, active, preferences);
    if (islandCoverOwnsIdleShape(content, state.curtain, aperture.compactCover))
        return (ultra_island_layout){local, 0.0};
    if (!parent || !view.window || !CGAffineTransformIsIdentity(view.transform))
        return stockLayout;
    CGRect inWindow = CGRectOffset([parent convertRect:stock toCoordinateSpace:space],
        -CGRectGetMinX(viewport), -CGRectGetMinY(viewport));
    ultra_island_rect input = {inWindow.origin.x, inWindow.origin.y, inWindow.size.width, inWindow.size.height};
    ultra_island_layout result = ultra_island_compute(viewport.size.width, viewport.size.height,
        input, 1.0, active, preferences);
    CGRect modified = CGRectMake(result.frame.x, result.frame.y, result.frame.width, result.frame.height);
    if (CGRectEqualToRect(inWindow, modified))
        return (ultra_island_layout){local, result.alpha};
    modified = CGRectOffset(modified, CGRectGetMinX(viewport), CGRectGetMinY(viewport));
    CGRect inParent = [parent convertRect:modified fromCoordinateSpace:space];
    result.frame = (ultra_island_rect){inParent.origin.x, inParent.origin.y,
        inParent.size.width, inParent.size.height};
    return result;
}

static CGRect layoutFrame(ultra_island_layout layout)
{
    return CGRectMake(layout.frame.x, layout.frame.y, layout.frame.width, layout.frame.height);
}

static void reportFrame(UIView *view, OneiOSIslandState *state)
{
    if (reportedCompact || !state.compactFrame || CGRectEqualToRect(view.frame, state.stockFrame))
        return;
    id<UICoordinateSpace> space = view.window.windowScene.screen.coordinateSpace;
    if (!space)
        return;
    CGRect actual = [view.superview convertRect:view.frame toCoordinateSpace:space];
    reportedCompact = YES;
    NSLog(@"oneios-island: compact %@ %.1fx%.1f pt at y=%.1f on %.0fx%.0f pt", NSStringFromClass(view.class),
        actual.size.width, actual.size.height, CGRectGetMinY(actual) - CGRectGetMinY(space.bounds),
        space.bounds.size.width, space.bounds.size.height);
}

static void apply(UIView *view, OneiOSIslandState *state)
{
    if (!state || state.settingFrame)
        return;
    ultra_island_layout layout = layoutFor(view, state);
    CGRect frame = layoutFrame(layout);
    BOOL compact = !CGRectEqualToRect(frame, state.stockFrame);
    BOOL hide = layout.alpha == 0;
    state.settingFrame++;
    if ((compact || state.compactFrame) && !CGRectEqualToRect(view.frame, frame)) {
        (state.curtain ? originalCurtainFrame : originalFrame)(view, @selector(setFrame:), frame);
        [view setNeedsLayout];
    }
    state.compactFrame = compact;
    if (hide || state.offMask)
        state.offMask = islandUpdateOffMask(view, state.offMask, hide);
    reportFrame(view, state);
    state.settingFrame--;
}

static void adjustFrame(UIView *view, SEL cmd, CGRect frame, RectSetter setter, OneiOSIslandState *state)
{
    if (!state || state.settingFrame) {
        setter(view, cmd, frame);
        return;
    }
    state.stockFrame = frame;
    CGRect adjusted = layoutFrame(layoutFor(view, state));
    state.settingFrame++;
    setter(view, cmd, adjusted);
    state.compactFrame = !CGRectEqualToRect(frame, adjusted);
    reportFrame(view, state);
    state.settingFrame--;
}

static void setFrame(UIView *view, SEL cmd, CGRect frame)
{
    adjustFrame(view, cmd, frame, originalFrame, stateFor(view));
}

static void setCurtainFrame(UIView *view, SEL cmd, CGRect frame)
{
    // 24B156 sets the regular and high-level curtain frames during host layout.
    // Neither is a container, and the high-level curtain can live in a second window.
    OneiOSIslandState *state = layoutController ? track(view, layoutController, YES) : stateFor(view);
    adjustFrame(view, cmd, frame, originalCurtainFrame, state);
    if (state && (honor90NativeMetrics || preferences.mode == ULTRA_ISLAND_OFF || state.offMask))
        apply(view, state);
}

static void setCenter(UIView *view, SEL cmd, CGPoint center)
{
    OneiOSIslandState *state = stateFor(view);
    if (!state || state.settingFrame || !CGAffineTransformIsIdentity(view.transform)) {
        originalCenter(view, cmd, center);
        return;
    }
    // The preferences stack writes contentCenter independently of contentBounds.
    CGRect stock = state.stockFrame;
    stock.origin = CGPointMake(center.x - stock.size.width * 0.5, center.y - stock.size.height * 0.5);
    state.stockFrame = stock;
    CGRect frame = layoutFrame(layoutFor(view, state));
    state.settingFrame++;
    originalCenter(view, cmd, CGPointMake(CGRectGetMidX(frame), CGRectGetMidY(frame)));
    state.settingFrame--;
    if (!CGSizeEqualToSize(frame.size, view.bounds.size))
        apply(view, state);
    else
        state.compactFrame = !CGRectEqualToRect(frame, stock);
}

static void setBounds(UIView *view, SEL cmd, CGRect bounds)
{
    OneiOSIslandState *state = stateFor(view);
    if (!state || state.settingFrame || !CGAffineTransformIsIdentity(view.transform)) {
        originalBounds(view, cmd, bounds);
        return;
    }

    if (CGSizeEqualToSize(view.bounds.size, bounds.size)) {
        originalBounds(view, cmd, bounds);
        return;
    }

    // UIKit holds the view's center fixed when a caller changes its bounds.
    CGRect stock = state.stockFrame;
    stock.origin.x += (stock.size.width - bounds.size.width) * 0.5;
    stock.origin.y += (stock.size.height - bounds.size.height) * 0.5;
    stock.size = bounds.size;
    state.stockFrame = stock;
    ultra_island_layout layout = layoutFor(view, state);
    state.settingFrame++;
    bounds.size = CGSizeMake(layout.frame.width, layout.frame.height);
    originalBounds(view, cmd, bounds);
    CGRect frame = layoutFrame(layout);
    BOOL compact = !CGRectEqualToRect(frame, stock);
    if (compact || state.compactFrame) {
        if (!CGRectEqualToRect(view.frame, frame))
            originalFrame(view, @selector(setFrame:), frame);
    } else {
        state.stockFrame = view.frame;
    }
    state.compactFrame = compact;
    reportFrame(view, state);
    state.settingFrame--;
}

static void setElement(UIView *view, SEL cmd, id element)
{
    OneiOSIslandState *state = stateFor(view);
    BOOL changed = state && currentElement(view, @selector(elementViewController)) != element;
    originalElement(view, cmd, element);
    // The stack settles the primary and any indicator later in the same update.
    // On older builds without that callback, retain the layout-based fallback.
    if (changed && !layoutController)
        [state.controller.viewIfLoaded setNeedsLayout];
}

static void syncHonor90BackingPill(UIViewController *controller, OneiOSIslandAperture *aperture)
{
    if (!isHonor90Model || !controller)
        return;
    /* When native Jindo metrics + alwaysRenderSystemApertureFillOnGPU are active,
     * SpringBoard renders its own real Dynamic Island pill natively—no separate backing view. */
    if (honor90NativeMetrics) {
        if (aperture.backingPill) {
            [aperture.backingPill removeFromSuperview];
            aperture.backingPill = nil;
        }
        return;
    }
    UIWindow *window = controller.viewIfLoaded.window;
    if (!window) {
        if (aperture.backingPill)
            aperture.backingPill.hidden = YES;
        return;
    }
    UIWindowScene *scene = window.windowScene;
    id<UICoordinateSpace> space = scene.screen.coordinateSpace;
    if (!space)
        return;

    CGRect viewport = space.bounds;
    ultra_island_rect lens = ultra_island_cutout(viewport.size.width, viewport.size.height);
    BOOL show = (lens.width > 0.0) && (preferences.mode != ULTRA_ISLAND_OFF);
    if (!show) {
        if (aperture.backingPill)
            aperture.backingPill.hidden = YES;
        return;
    }

    /* Stock iPhone 18,2 resting Dynamic Island pill (126x37 pt at y=11 pt, center y=29.5 pt).
     * On Honor 90 (lens center y=29.67 pt) this wraps the front camera almost dead-center.
     * In punch_dot mode, ultra_island_compute shrinks it to the exact camera-aligned compact pill. */
    const ultra_island_rect stockPill = {
        (viewport.size.width - 126.0) * 0.5, 11.0, 126.0, 37.0,
    };
    ultra_island_layout layout = ultra_island_compute(
        viewport.size.width, viewport.size.height, stockPill, 1.0, false, preferences);
    CGRect screenRect = CGRectMake(
        CGRectGetMinX(viewport) + layout.frame.x,
        CGRectGetMinY(viewport) + layout.frame.y,
        layout.frame.width,
        layout.frame.height);
    CGRect inWindow = [window convertRect:screenRect fromCoordinateSpace:space];

    UIView *pill = aperture.backingPill;
    if (!pill) {
        pill = [UIView new];
        pill.backgroundColor = UIColor.blackColor;
        pill.opaque = YES;
        pill.userInteractionEnabled = NO;
        pill.layer.cornerCurve = kCACornerCurveContinuous;
        pill.layer.masksToBounds = YES;
        aperture.backingPill = pill;
    }
    if (pill.superview != window) {
        [pill removeFromSuperview];
        /* Insert strictly behind SBSystemApertureViewController's subviews so active
         * Live Activities, music, calls, timers and privacy lights render cleanly on top,
         * while SpringBoard's idle alpha=0 fade never makes the pill disappear. */
        [window insertSubview:pill atIndex:0];
    }
    pill.hidden = NO;
    if (!CGRectEqualToRect(pill.frame, inWindow))
        pill.frame = inWindow;
    CGFloat radius = inWindow.size.height * 0.5;
    if (fabs(pill.layer.cornerRadius - radius) > 0.05)
        pill.layer.cornerRadius = radius;
    if (!reportedBacking) {
        reportedBacking = YES;
        NSLog(@"oneios-island: honor90 backing pill %.1fx%.1f pt at (%.1f, %.1f) on %.0fx%.0f pt",
            layout.frame.width, layout.frame.height, layout.frame.x, layout.frame.y,
            viewport.size.width, viewport.size.height);
    }
}

static NSUInteger syncAperture(UIViewController *controller)
{
    OneiOSIslandAperture *aperture = apertureFor(controller);
    syncHonor90BackingPill(controller, aperture);
    UIView *primary = islandPrimary(targets, controller);
    UIView *old = aperture.primary;
    if (old != primary) {
        OneiOSIslandState *state = stateFor(old);
        if (state && state.controller == controller) {
            // A primary can become a secondary. Give it back exactly as we found it.
            state.controller = nil;
            apply(old, state);
            objc_setAssociatedObject(old, &stateKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
        aperture.primary = primary;
    }

    UIView *views[] = {
        originalCurtainFrame ? islandCover(targets, controller, targets.regular) : nil,
        originalCurtainFrame ? islandCover(targets, controller, targets.highLevel) : nil,
        primary,
    };
    NSUInteger count = 0;
    BOOL applied = YES;
    aperture.compactCover = NO;
    for (unsigned i = 0; i < sizeof views / sizeof views[0]; ++i) {
        UIView *view = views[i];
        if (!view)
            continue;
        OneiOSIslandState *state = track(view, controller, view != primary);
        apply(view, state);
        if (!view.window)
            continue;
        if (state.curtain && state.compactFrame && !CGRectEqualToRect(view.frame, state.stockFrame))
            aperture.compactCover = YES;
        ++count;
        if (pendingStamp) {
            if (preferences.mode == ULTRA_ISLAND_OFF ||
                (honor90NativeMetrics && state.curtain) ||
                (!honor90NativeMetrics && preferences.mode == ULTRA_ISLAND_PUNCH_DOT &&
                    islandCoverOwnsIdleShape(aperture.content, state.curtain, aperture.compactCover)))
                applied &= state.offMask && view.maskView == state.offMask;
            else if (preferences.mode == ULTRA_ISLAND_PUNCH_DOT && !honor90NativeMetrics)
                applied &= state.compactFrame && !CGRectEqualToRect(view.frame, state.stockFrame);
            else
                applied &= !state.compactFrame && !state.offMask;
        }
    }
    if (isHonor90Model && count) {
        static BOOL loggedFirstSync;
        if (!loggedFirstSync) {
            loggedFirstSync = YES;
            writeHonor90Status("first_sync", controller);
        }
    }
    // A successful send only means the datagram was queued. Acknowledge this
    // particular save after it has reached the real, attached views.
    if (pendingStamp && count && applied && appliedToken != NOTIFY_TOKEN_INVALID &&
        notify_set_state(appliedToken, pendingStamp) == NOTIFY_STATUS_OK) {
        notify_post(kOneiOSIslandAppliedName);
        pendingStamp = 0;
    }
    return count;
}

static void updateCurtains(UIViewController *controller, SEL cmd, id sbPreferences)
{
    originalCurtainUpdate(controller, cmd, sbPreferences);
    // SpringBoard also runs this stack from its before-CA observer, with no
    // viewWillLayoutSubviews or setFrame: call when the window size is stable.
    OneiOSIslandContent content = islandContent(targets, sbPreferences);
    apertureFor(controller).content = content;
    if (content == IslandIndicator)
        hideHonor90BlankingWindows();
    if (controller != layoutController)
        syncAperture(controller);
}

static void willLayout(id controller, SEL cmd)
{
    UIViewController *previous = layoutController;
    layoutController = controller;
    originalLayout(controller, cmd);
    layoutController = previous;
    syncAperture(controller);
}

static void discoverControllers(void)
{
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class])
            continue;
        for (UIWindow *window in ((UIWindowScene *)scene).windows)
            apertureFor(islandControllerInWindow(targets, window));
    }
}

static BOOL recordPlistStat(void)
{
    struct stat st;
    if (stat(kOneiOSIslandPrefsPath.fileSystemRepresentation, &st) != 0) {
        BOOL changed = hasLastPlistStat;
        hasLastPlistStat = NO;
        return changed;
    }
    BOOL changed = !hasLastPlistStat ||
        st.st_ino != lastPlistIno ||
        st.st_size != lastPlistSize ||
        st.st_mtimespec.tv_sec != lastPlistMtime.tv_sec ||
        st.st_mtimespec.tv_nsec != lastPlistMtime.tv_nsec;
    lastPlistIno = st.st_ino;
    lastPlistSize = st.st_size;
    lastPlistMtime = st.st_mtimespec;
    hasLastPlistStat = YES;
    return changed;
}

static void reloadPreferences(NSString *source)
{
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ reloadPreferences(source); });
        return;
    }

    if (!recordPlistStat() && ![source isEqualToString:@"init"])
        return;
    NSURL *url = [NSURL fileURLWithPath:kOneiOSIslandPrefsPath];
    NSError *readErr = nil;
    NSDictionary *plist = [NSDictionary dictionaryWithContentsOfURL:url error:&readErr];
    const double defaultOffset = isHonor90Model ? ULTRA_ISLAND_HONOR90_DEFAULT_OFFSET : ULTRA_ISLAND_DEFAULT_OFFSET;
    const double defaultScale = isHonor90Model ? ULTRA_ISLAND_HONOR90_DEFAULT_SCALE : ULTRA_ISLAND_DEFAULT_SCALE;
    preferences = (ultra_island_preferences){
        ULTRA_ISLAND_PUNCH_DOT, defaultOffset, defaultScale, false,
    };
    id mode = plist[@"mode"];
    if ([mode isEqual:@"off"])
        preferences.mode = ULTRA_ISLAND_OFF;
    else if ([mode isEqual:@"standard"])
        preferences.mode = ULTRA_ISLAND_STANDARD;
    /* Ignore legacy Samsung Ultra (-5.5 pt) offsets staged in shared rootfs plists on Honor 90. */
    id profile = plist[@"deviceProfile"];
    BOOL legacySamsungProfile = isHonor90Model && [profile isKindOfClass:[NSString class]] &&
        [(NSString *)profile isEqualToString:@"samsung_ultra"];
    NSNumber *offset = plist[@"topOffsetPt"];
    NSNumber *scale = plist[@"compactScale"];
    NSNumber *hideActive = plist[@"hideActive"];
    if (!legacySamsungProfile && [offset isKindOfClass:[NSNumber class]])
        preferences.top_offset_pt = offset.doubleValue;
    if (!legacySamsungProfile && [scale isKindOfClass:[NSNumber class]])
        preferences.compact_scale = scale.doubleValue;
    if ([hideActive isKindOfClass:[NSNumber class]])
        preferences.hide_active = hideActive.boolValue;
    else if ([plist[@"expandOnLiveActivity"] isKindOfClass:[NSNumber class]])
        preferences.hide_active = ![plist[@"expandOnLiveActivity"] boolValue];

    reportedCompact = NO;
    reportedBacking = NO;
    NSNumber *stamp = plist[@"updatedAtMs"];
    pendingStamp = [stamp isKindOfClass:NSNumber.class] ? stamp.unsignedLongLongValue : 0;
    if (!controllers.count)
        discoverControllers();
    NSUInteger views = 0;
    UIViewController *firstController = nil;
    for (UIViewController *controller in controllers.allObjects) {
        if (!firstController)
            firstController = controller;
        triggerHonor90PreferencesUpdate(controller);
        views += syncAperture(controller);
    }
    writeHonor90Status(source ? source.UTF8String : "reload", firstController);

    NSLog(@"oneios-island: preferences reloaded (%@) mode=%@ offset=%.2f scale=%.2f hideActive=%d views=%lu native=%d plist=%@",
        source ?: @"unknown",
        preferences.mode == ULTRA_ISLAND_STANDARD ? @"standard" :
            (preferences.mode == ULTRA_ISLAND_OFF ? @"off" : @"punch_dot"),
        preferences.top_offset_pt, preferences.compact_scale, preferences.hide_active,
        (unsigned long)views, honor90NativeMetrics ? 1 : 0,
        plist ? @"ok" : (readErr ? readErr.localizedDescription : @"defaults"));
}

static void installWakeSocket(void)
{
    // iKernel implements socket readability but does not deliver EVFILT_VNODE.
    // The datagram is only a wakeup. Never accept settings from the sender.
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0)
        return;
    struct stat st;
    if (lstat(kIslandWake.sun_path, &st) == 0 && S_ISSOCK(st.st_mode) && st.st_uid == geteuid())
        unlink(kIslandWake.sun_path);
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
        bind(fd, (const struct sockaddr *)&kIslandWake, sizeof(kIslandWake)) < 0) {
        close(fd);
        return;
    }
    chmod(kIslandWake.sun_path, 0600);
    dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0,
        dispatch_get_main_queue());
    if (!src) {
        unlink(kIslandWake.sun_path);
        close(fd);
        return;
    }
    dispatch_source_set_event_handler(src, ^{
        char byte;
        while (recv(fd, &byte, sizeof(byte), MSG_DONTWAIT) >= 0) {}
        reloadPreferences(@"socket");
    });
    dispatch_source_set_cancel_handler(src, ^{ close(fd); });
    wakeSource = src;
    dispatch_resume(src);
}

/* Replace on the named class even when UIKit supplies the original method. */
static void installMethod(Class cls, SEL selector, Method method, IMP replacement)
{
    class_replaceMethod(cls, selector, replacement, method_getTypeEncoding(method));
}

@protocol OneiOSHomeMetrics
@property(nonatomic, readonly) NSUInteger columns, rows;
@property(nonatomic, readonly) CGSize iconSize;
@property(nonatomic) CGSize iconSpacing;
@property(nonatomic) UIEdgeInsets iconInsets;
@end

@protocol OneiOSHomeList
@property(nonatomic, readonly) NSString *iconLocation;
@end

static Class homeMetricsClass;
static IslandGetter originalMetrics;
static id (*originalOrientationMetrics)(id, SEL, NSInteger);
static id (*originalModelMetrics)(id, SEL, id);

/* SpringBoard computes both icon positions and touch regions from these
 * metrics. Adjust only the root page, after any automatic axis matching.
 * The same metrics can be returned again while layout is locked. The
 * corrected pitch no longer matches the compact geometry on that path. */
static id homeMetrics(UIView<OneiOSHomeList> *list, id result)
{
    if (![result isKindOfClass:homeMetricsClass])
        return result;
    NSString *location = list.iconLocation;
    if (![location isEqual:@"SBIconLocationRoot"] && ![location isEqual:@"SBIconLocationRootWithWidgets"])
        return result;
    id<OneiOSHomeMetrics> metrics = result;
    UIScreen *screen = list.window.windowScene.screen;
    if (!screen) {
        /* First layout can be cached before the list joins its window.
         * Only the primary display is eligible for this detached case. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        screen = UIScreen.mainScreen;
#pragma clang diagnostic pop
    }
    CGSize size = screen.bounds.size;
    CGSize spacing = metrics.iconSpacing;
    UIEdgeInsets insets = metrics.iconInsets;
    CGFloat pitch = metrics.iconSize.width + spacing.width;
    CGFloat expansion = ultra_home_grid_expansion(size.width, size.height, metrics.columns, metrics.rows,
        metrics.iconSize.width, spacing.width, insets.left, insets.right);
    if (!expansion) {
        static dispatch_once_t retained;
        dispatch_once(&retained, ^{
            NSLog(@"oneios-home: initial root %.0fx%.0f page %.2f grid %lux%lu icon %.2f pitch %.2f sides %.2f %.2f",
                size.width, size.height, list.bounds.size.width, (unsigned long)metrics.columns,
                (unsigned long)metrics.rows, metrics.iconSize.width, pitch, insets.left, insets.right);
        });
        return result;
    }
    insets.left -= expansion;
    insets.right -= expansion;
    spacing.width += expansion * 2 / 3;
    metrics.iconSpacing = spacing;
    metrics.iconInsets = insets;
    static dispatch_once_t logged;
    dispatch_once(&logged, ^{
        NSLog(@"oneios-home: %.0fx%.0f grid %lux%lu pitch %.2f -> %.2f side inset %.2f -> %.2f",
            size.width, size.height, (unsigned long)metrics.columns, (unsigned long)metrics.rows,
            pitch, pitch + expansion * 2 / 3, insets.left + expansion, insets.left);
    });
    return result;
}

static id listMetrics(id list, SEL selector)
{
    return homeMetrics(list, originalMetrics(list, selector));
}

static id orientationMetrics(id list, SEL selector, NSInteger orientation)
{
    id result = originalOrientationMetrics(list, selector, orientation);
    return orientation == UIInterfaceOrientationPortrait ? homeMetrics(list, result) : result;
}

static id modelMetrics(id list, SEL selector, id model)
{
    return homeMetrics(list, originalModelMetrics(list, selector, model));
}

static void installHomeGrid(void)
{
    Class list = objc_getClass("SBIconListView");
    homeMetricsClass = objc_getClass("SBIconListViewLayoutMetrics");
    SEL layout = sel_registerName("layoutMetrics");
    SEL orientation = sel_registerName("layoutMetricsForOrientation:");
    SEL model = sel_registerName("layoutMetricsForModel:");
    Method oriented = checkedMethod(list, orientation, @encode(id), @encode(NSInteger));
    Method modeled = checkedMethod(list, model, @encode(id), @encode(id));
    if (![list isSubclassOfClass:UIView.class] || !homeGridMethods(list, homeMetricsClass) ||
        !oriented || !modeled) {
        NSLog(@"oneios-home: stock grid retained, incompatible layout metrics ABI");
        return;
    }
    Method base = class_getInstanceMethod(list, layout);
    originalMetrics = (IslandGetter)method_getImplementation(base);
    originalOrientationMetrics = (id (*)(id, SEL, NSInteger))method_getImplementation(oriented);
    originalModelMetrics = (id (*)(id, SEL, id))method_getImplementation(modeled);
    installMethod(list, layout, base, (IMP)listMetrics);
    installMethod(list, orientation, oriented, (IMP)orientationMetrics);
    installMethod(list, model, modeled, (IMP)modelMetrics);
    NSLog(@"oneios-home: SpringBoard root layout adapter installed");
}

static void installHonor90NativeMetrics(Class controller)
{
    if (!isHonor90Model)
        return;

    Class saContext = objc_getClass("SBSAContext");
    Class saContextMut = objc_getClass("SBSAContextMutator");
    Class saDefaults = objc_getClass("SBSystemApertureDefaults");
    Class saDefaultsCtx = objc_getClass("SBSADefaultsContext");
    Class saDefaultsMut = objc_getClass("SBSADefaultsContextMutator");
    Class layoutMetrics = objc_getClass("SBUISystemApertureLayoutMetrics");

    SEL inertGetSel = sel_registerName("inertContainerFrame");
    SEL inertSetPrivSel = sel_registerName("_setInertContainerFrame:");
    SEL inertSetSel = sel_registerName("setInertContainerFrame:");
    SEL fillGetSel = sel_registerName("alwaysRenderSystemApertureFillOnGPU");
    SEL fillSetPrivSel = sel_registerName("_setAlwaysRenderSystemApertureFillOnGPU:");
    SEL fillSetSel = sel_registerName("setAlwaysRenderSystemApertureFillOnGPU:");
    SEL supGetSel = sel_registerName("suppressDynamicIslandCompletely");
    SEL supSetPrivSel = sel_registerName("_setSuppressDynamicIslandCompletely:");
    SEL supSetSel = sel_registerName("setSuppressDynamicIslandCompletely:");
    SEL sensorSizeSel = sel_registerName("sensorRegionSize");
    SEL minRadiusSel = sel_registerName("minimumContinuousCornerRadius");
    SEL minMinimalSel = sel_registerName("minimumMinimalSize");
    SEL interSensorSel = sel_registerName("interSensorRegionInWindowSpace");

    Method mInertGet = checkedMethod(saContext, inertGetSel, @encode(CGRect), NULL);
    Method mInertSet = checkedMethod(saContext, inertSetPrivSel, @encode(void), @encode(CGRect));
    Method mMutInertSet = checkedMethod(saContextMut, inertSetSel, @encode(void), @encode(CGRect));
    Method mDefFill = checkedMethod(saDefaults, fillGetSel, @encode(BOOL), NULL);
    Method mDefSup = checkedMethod(saDefaults, supGetSel, @encode(BOOL), NULL);
    Method mCtxFill = checkedMethod(saDefaultsCtx, fillGetSel, @encode(BOOL), NULL);
    Method mCtxFillSet = checkedMethod(saDefaultsCtx, fillSetPrivSel, @encode(void), @encode(BOOL));
    Method mMutFillSet = checkedMethod(saDefaultsMut, fillSetSel, @encode(void), @encode(BOOL));
    Method mCtxSup = checkedMethod(saDefaultsCtx, supGetSel, @encode(BOOL), NULL);
    Method mCtxSupSet = checkedMethod(saDefaultsCtx, supSetPrivSel, @encode(void), @encode(BOOL));
    Method mMutSupSet = checkedMethod(saDefaultsMut, supSetSel, @encode(void), @encode(BOOL));
    Method mSensorSize = checkedMethod(layoutMetrics, sensorSizeSel, @encode(CGSize), NULL);
    Method mMinRadius = checkedMethod(layoutMetrics, minRadiusSel, @encode(CGFloat), NULL);
    Method mMinMinimal = checkedMethod(layoutMetrics, minMinimalSel, @encode(CGSize), NULL);
    Method mInterSensor = checkedMethod(layoutMetrics, interSensorSel, @encode(CGRect), NULL);

    Method mUpd = checkedMethod(controller, sel_registerName("_updatePreferences"), @encode(void), NULL);
    if (!mUpd)
        mUpd = checkedMethod(controller, sel_registerName("_updatePreferencesIfNecessary"), @encode(void), NULL);
    if (mUpd)
        controllerUpdatePreferences = (LayoutMethod)method_getImplementation(mUpd);

    if (mInertGet) {
        origContextInertFrame = (RectGetter)method_getImplementation(mInertGet);
        installMethod(saContext, inertGetSel, mInertGet, (IMP)hookContextInertFrame);
    }
    if (mInertSet) {
        origContextSetInertFrame = (AnyRectSetter)method_getImplementation(mInertSet);
        installMethod(saContext, inertSetPrivSel, mInertSet, (IMP)hookContextSetInertFrame);
    }
    if (mMutInertSet) {
        origMutatorSetInertFrame = (AnyRectSetter)method_getImplementation(mMutInertSet);
        installMethod(saContextMut, inertSetSel, mMutInertSet, (IMP)hookMutatorSetInertFrame);
    }
    if (mDefFill) {
        origDefaultsAlwaysFill = (BoolGetter)method_getImplementation(mDefFill);
        installMethod(saDefaults, fillGetSel, mDefFill, (IMP)hookDefaultsAlwaysFill);
    }
    if (mDefSup) {
        origDefaultsSuppress = (BoolGetter)method_getImplementation(mDefSup);
        installMethod(saDefaults, supGetSel, mDefSup, (IMP)hookDefaultsSuppress);
    }
    if (mCtxFill) {
        origCtxDefaultsAlwaysFill = (BoolGetter)method_getImplementation(mCtxFill);
        installMethod(saDefaultsCtx, fillGetSel, mCtxFill, (IMP)hookCtxDefaultsAlwaysFill);
    }
    if (mCtxFillSet) {
        origCtxDefaultsSetAlwaysFill = (BoolSetter)method_getImplementation(mCtxFillSet);
        installMethod(saDefaultsCtx, fillSetPrivSel, mCtxFillSet, (IMP)hookCtxDefaultsSetAlwaysFill);
    }
    if (mMutFillSet) {
        origMutDefaultsSetAlwaysFill = (BoolSetter)method_getImplementation(mMutFillSet);
        installMethod(saDefaultsMut, fillSetSel, mMutFillSet, (IMP)hookMutDefaultsSetAlwaysFill);
    }
    if (mCtxSup) {
        origCtxDefaultsSuppress = (BoolGetter)method_getImplementation(mCtxSup);
        installMethod(saDefaultsCtx, supGetSel, mCtxSup, (IMP)hookCtxDefaultsSuppress);
    }
    if (mCtxSupSet) {
        origCtxDefaultsSetSuppress = (BoolSetter)method_getImplementation(mCtxSupSet);
        installMethod(saDefaultsCtx, supSetPrivSel, mCtxSupSet, (IMP)hookCtxDefaultsSetSuppress);
    }
    if (mMutSupSet) {
        origMutDefaultsSetSuppress = (BoolSetter)method_getImplementation(mMutSupSet);
        installMethod(saDefaultsMut, supSetSel, mMutSupSet, (IMP)hookMutDefaultsSetSuppress);
    }
    if (mSensorSize) {
        origMetricsSensorSize = (SizeGetter)method_getImplementation(mSensorSize);
        installMethod(layoutMetrics, sensorSizeSel, mSensorSize, (IMP)hookMetricsSensorSize);
    }
    if (mMinRadius) {
        origMetricsMinRadius = (FloatGetter)method_getImplementation(mMinRadius);
        installMethod(layoutMetrics, minRadiusSel, mMinRadius, (IMP)hookMetricsMinRadius);
    }
    if (mMinMinimal) {
        origMetricsMinMinimalSize = (SizeGetter)method_getImplementation(mMinMinimal);
        installMethod(layoutMetrics, minMinimalSel, mMinMinimal, (IMP)hookMetricsMinMinimalSize);
    }
    if (mInterSensor) {
        origMetricsInterSensor = (RectGetter)method_getImplementation(mInterSensor);
        installMethod(layoutMetrics, interSensorSel, mInterSensor, (IMP)hookMetricsInterSensor);
    }

    Class curtainVC = objc_getClass("SBSystemApertureCurtainViewController");
    Method mCurtainVCLayout = checkedMethod(curtainVC, @selector(viewWillLayoutSubviews), @encode(void), NULL);
    Method mCurtainVCView = checkedMethod(curtainVC, sel_registerName("curtainView"), @encode(id), NULL);
    if (mCurtainVCLayout && mCurtainVCView) {
        origCurtainVCLayout = (LayoutMethod)method_getImplementation(mCurtainVCLayout);
        curtainVCViewGetter = (IslandGetter)method_getImplementation(mCurtainVCView);
        installMethod(curtainVC, @selector(viewWillLayoutSubviews), mCurtainVCLayout, (IMP)hookCurtainVCLayout);
    }

    /* Disable iOS 27 Display Region Blanking on Honor 90: when Camera opens,
     * SDUDisplayRegionBlanking / SBDisplayRegionBlankingManager otherwise draws
     * a fixed 126x37 pt OLED anti-flare blanking pill above SBSystemApertureWindow
     * (designed for iPhone's under-display Face ID array), overriding Honor 90's
     * camera-fitted Dynamic Island. */
    const char *blankingClasses[] = {
        "SBDisplayRegionBlankingManager",
        "SDUDisplayRegionBlankingCoordinator",
        "SDUDisplayRegionBlankingController",
        "SDUDisplayRegionBlankingService",
        "SDUDisplayRegionBlankingServiceServer",
        "SDUDisplayRegionBlankingViewController",
        "SAUIBlankingRegionElementViewController",
        "SBSystemApertureViewController",
        "SBSystemApertureDefaults",
        "SBUISystemApertureLayoutMetrics",
        "SBRecordingIndicatorManager",
    };
    const char *blankingSels[] = {
        "supportsDisplayRegionBlanking",
        "hasBlankingRegionBehavior",
    };
    for (unsigned i = 0; i < sizeof blankingClasses / sizeof blankingClasses[0]; ++i) {
        Class cls = objc_getClass(blankingClasses[i]);
        if (!cls)
            continue;
        for (unsigned j = 0; j < sizeof blankingSels / sizeof blankingSels[0]; ++j) {
            SEL sel = sel_registerName(blankingSels[j]);
            Method m = checkedMethod(cls, sel, @encode(BOOL), NULL);
            if (m) {
                installMethod(cls, sel, m, (IMP)hookReturnNoForBlanking);
                honor90BlankingHookCount++;
            }
            Method cm = checkedMethod(object_getClass(cls), sel, @encode(BOOL), NULL);
            if (cm) {
                installMethod(object_getClass(cls), sel, cm, (IMP)hookReturnNoForBlanking);
                honor90BlankingHookCount++;
            }
        }
    }
    Class blankVC = objc_getClass("SDUDisplayRegionBlankingViewController");
    Method mBlankVCLayout = checkedMethod(blankVC, @selector(viewWillLayoutSubviews), @encode(void), NULL);
    if (mBlankVCLayout) {
        origBlankingVCLayout = (LayoutMethod)method_getImplementation(mBlankVCLayout);
        installMethod(blankVC, @selector(viewWillLayoutSubviews), mBlankVCLayout, (IMP)hookBlankingVCLayout);
        honor90BlankingHookCount++;
    }
    Class blankElemVC = objc_getClass("SAUIBlankingRegionElementViewController");
    Method mBlankElemVCLayout = checkedMethod(blankElemVC, @selector(viewWillLayoutSubviews), @encode(void), NULL);
    if (mBlankElemVCLayout) {
        origBlankingElemVCLayout = (LayoutMethod)method_getImplementation(mBlankElemVCLayout);
        installMethod(blankElemVC, @selector(viewWillLayoutSubviews), mBlankElemVCLayout, (IMP)hookBlankingElemVCLayout);
        honor90BlankingHookCount++;
    }
    /* Hide the hardcoded 125.3x36.7 _SBRecordingIndicatorGainMapView pill inside
     * SBRecordingIndicatorAboveBlankingWindow (lvl=1000) that otherwise overrides
     * Honor 90's refitted Dynamic Island whenever Camera opens. */
    Class recGainMap = objc_getClass("_SBRecordingIndicatorGainMapView");
    Method mRecGMFrame = checkedMethod(recGainMap, @selector(setFrame:), @encode(void), @encode(CGRect));
    if (mRecGMFrame) {
        origRecGainMapSetFrame = (RectSetter)method_getImplementation(mRecGMFrame);
        installMethod(recGainMap, @selector(setFrame:), mRecGMFrame, (IMP)hookRecGainMapSetFrame);
        honor90BlankingHookCount++;
    }
    Method mRecGMMove = checkedMethod(recGainMap, @selector(didMoveToWindow), @encode(void), NULL);
    if (mRecGMMove) {
        origRecGainMapDidMoveToWindow = (LayoutMethod)method_getImplementation(mRecGMMove);
        installMethod(recGainMap, @selector(didMoveToWindow), mRecGMMove, (IMP)hookRecGainMapDidMoveToWindow);
        honor90BlankingHookCount++;
    }

    BOOL haveInert = (origContextInertFrame != NULL) &&
        (origContextSetInertFrame != NULL || origMutatorSetInertFrame != NULL);
    BOOL haveFill = (origCtxDefaultsAlwaysFill != NULL || origDefaultsAlwaysFill != NULL);
    honor90NativeMetrics = haveInert && haveFill;
    NSLog(@"oneios-island: honor90 native Jindo metrics active=%d (inert=%d fill=%d sensor=%d upd=%d)",
        honor90NativeMetrics ? 1 : 0, haveInert ? 1 : 0, haveFill ? 1 : 0,
        origMetricsSensorSize != NULL, controllerUpdatePreferences != NULL);
}

static void installHooks(void)
{
    targets = islandTargets();
    Class container = targets.container;
    Class curtain = targets.curtain;
    Class controller = targets.controller;
    SEL updateSelector = sel_registerName("_handleCurtainUpdatesFromPreferences:");
    SEL layoutSelector = @selector(viewWillLayoutSubviews);
    SEL frameSelector = @selector(setFrame:);
    SEL boundsSelector = @selector(setBounds:);
    SEL centerSelector = @selector(setCenter:);
    SEL elementSelector = @selector(setElementViewController:);
    Method update = checkedMethod(controller, updateSelector, @encode(void), @encode(id));
    Method layout = checkedMethod(controller, layoutSelector, @encode(void), NULL);
    Method frame = checkedMethod(container, frameSelector, @encode(void), @encode(CGRect));
    Method curtainFrame = checkedMethod(curtain, frameSelector, @encode(void), @encode(CGRect));
    Method bounds = checkedMethod(container, boundsSelector, @encode(void), @encode(CGRect));
    Method center = checkedMethod(container, centerSelector, @encode(void), @encode(CGPoint));
    Method element = checkedMethod(container, elementSelector, @encode(void), @encode(id));
    Method current = checkedMethod(container, @selector(elementViewController), @encode(id), NULL);
    Method outgoing = checkedMethod(container, @selector(outgoingElementViewController), @encode(id), NULL);
    if (!targets.primary || !layout || !frame || !bounds || !element || !current || !outgoing) {
        NSLog(@"oneios-island: SpringBoard aperture ABI unavailable (container=%d controller=%d "
              @"primary=%d layout=%d frame=%d bounds=%d element=%d current=%d outgoing=%d)",
            container != Nil, controller != Nil, targets.primary != NULL, layout != NULL, frame != NULL,
            bounds != NULL, element != NULL, current != NULL, outgoing != NULL);
        return;
    }

    currentElement = (IslandGetter)method_getImplementation(current);
    outgoingElement = (IslandGetter)method_getImplementation(outgoing);
    originalLayout = (LayoutMethod)method_getImplementation(layout);
    originalFrame = (RectSetter)method_getImplementation(frame);
    originalBounds = (RectSetter)method_getImplementation(bounds);
    originalElement = (ObjectSetter)method_getImplementation(element);
    controllers = [NSHashTable weakObjectsHashTable];
    if (curtainFrame && [curtain isSubclassOfClass:UIView.class]) {
        originalCurtainFrame = (RectSetter)method_getImplementation(curtainFrame);
        installMethod(curtain, frameSelector, curtainFrame, (IMP)setCurtainFrame);
    }
    if (update) {
        originalCurtainUpdate = (ObjectSetter)method_getImplementation(update);
        installMethod(controller, updateSelector, update, (IMP)updateCurtains);
    }
    if (center) {
        originalCenter = (CenterSetter)method_getImplementation(center);
        installMethod(container, centerSelector, center, (IMP)setCenter);
    }
    installMethod(controller, layoutSelector, layout, (IMP)willLayout);
    installMethod(container, frameSelector, frame, (IMP)setFrame);
    installMethod(container, boundsSelector, bounds, (IMP)setBounds);
    if (!originalCurtainUpdate)
        installMethod(container, elementSelector, element, (IMP)setElement);
    installHonor90NativeMetrics(controller);

    uint32_t status = notify_register_dispatch(kOneiOSIslandNotifyName, &notifyToken,
        dispatch_get_main_queue(), ^(int unused) {
            (void)unused;
            reloadPreferences(@"notify");
        });
    notify_register_check(kOneiOSIslandAppliedName, &appliedToken);
    [NSNotificationCenter.defaultCenter addObserverForName:UIWindowDidBecomeVisibleNotification
        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) {
            if ([note.object isKindOfClass:UIWindow.class] && isBlankingWindow(note.object)) {
                hideHonor90BlankingWindows();
                return;
            }
            UIViewController *owner = islandControllerInWindow(targets, note.object);
            if (owner) {
                triggerHonor90PreferencesUpdate(owner);
                syncAperture(owner);
            }
        }];
    installWakeSocket();
    reloadPreferences(@"init");
    hideHonor90BlankingWindows();
    if (isHonor90Model && honor90NativeMetrics) {
        /* Second pass after SpringBoard finishes initial Jindo window setup so
         * even an early pre-hook context gets replaced with our refitted inertContainerFrame. */
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
            dispatch_get_main_queue(), ^{
                discoverControllers();
                hideHonor90BlankingWindows();
                UIViewController *first = nil;
                for (UIViewController *c in controllers.allObjects) {
                    if (!first) first = c;
                    triggerHonor90PreferencesUpdate(c);
                    syncAperture(c);
                }
                writeHonor90Status("post_init_2s", first);
            });
    }
    NSLog(@"oneios-island: SpringBoard aperture installed (curtain=%d notify=%u socket=%d stack=%d covers=%d)",
        originalCurtainFrame != NULL, status, wakeSource != nil, update != NULL,
        targets.regular != NULL && targets.highLevel != NULL);
}

__attribute__((constructor))
static void initialize(void)
{
    @autoreleasepool {
        NSString *bundleId = [NSBundle mainBundle].bundleIdentifier;
        if (!bundleId || [bundleId caseInsensitiveCompare:@"com.apple.springboard"] != NSOrderedSame)
            return;
        const char *model = getenv("ONEIOS_ULTRA_MODEL");
        if (!ultra_island_supported_model(model)) {
            NSLog(@"oneios-island: skipped in %@ (unsupported ONEIOS_ULTRA_MODEL=%s)",
                bundleId, model ? model : "(unset)");
            return;
        }
        isHonor90Model = ultra_island_is_honor90_model(model);
        if (ultra_home_grid_enabled(model, getenv("ONEIOS_HOME_GRID")))
            installHomeGrid();
        const char *gridOnly = getenv("ONEIOS_HOME_GRID_ONLY");
        if (gridOnly && !strcmp(gridOnly, "1"))
            return;
        NSLog(@"oneios-island: loaded in %@ (model=%s)", bundleId, model);
        dispatch_async(dispatch_get_main_queue(), ^{ installHooks(); });
    }
}
