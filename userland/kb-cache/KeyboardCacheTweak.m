/* SPDX-License-Identifier: MIT */
/*
 * KeyboardCacheTweak.m — Per-runloop-turn keyboard padding memoizer for Honor 90 (iOS 27.2.1).
 *
 * UIKit queries +[UIKeyboardImpl deviceSpecificPaddingForInterfaceOrientation:inputMode:]
 * and +[UIKeyboardImpl deviceSpecificStaticHitBufferForInterfaceOrientation:inputMode:]
 * dozens of times per layout pass, re-traversing keyboard window geometry each call.
 * Memoizing results for the active (window, size, safeAreaBottom, orientation, style,
 * inputMode) tuple within a single main-runloop turn cuts keyboard bring-up latency
 * without ever serving stale geometry across frames or rotations.
 *
 * Rollback switches:
 *   ONEIOS_KB_CACHE=0           disable via env (also IKERNEL_KB_CACHE=0 skips injection)
 *   /private/var/db/kb.off      disable via file
 *   ONEIOS_KB_CACHE_LOG=1       log hit/miss stats to app temp dir (kb-cache.log)
 */

#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <dlfcn.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef UIEdgeInsets (*KbPadFn)(id, SEL, NSInteger, id);

typedef struct {
    uintptr_t winPtr;
    CGSize size;
    double safeBottom;
    NSInteger orientation;
    NSInteger style;
    NSUInteger turn;
    UIEdgeInsets value;
} KbMemoEntry;

static KbMemoEntry gMemo[2][6];
static id gMemoMode[2][6];
static KbPadFn gOrigPad[2];
static NSUInteger gTurn = 1;
static Class gKbClass;
static int gDepth = 0;

static BOOL gLogEnabled = NO;
static unsigned gAsked = 0;
static unsigned gKept = 0;
static double gSpent = 0.0;

static double kbNow(void)
{
    typedef double (*MediaTimeFn)(void);
    static MediaTimeFn fn;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        fn = (MediaTimeFn)dlsym(RTLD_DEFAULT, "CACurrentMediaTime");
    });
    return fn ? fn() : 0.0;
}

static UIEdgeInsets kbMemoGet(int which, id self, SEL _cmd, NSInteger orientation, id mode)
{
    if (!NSThread.isMainThread || gDepth > 0) {
        return gOrigPad[which](self, _cmd, orientation, mode);
    }

    UIView *kb = ((id (*)(id, SEL))objc_msgSend)(gKbClass, sel_registerName("activeKeyboard"));
    UIWindow *win = kb.window;
    uintptr_t winPtr = (uintptr_t)(__bridge void *)win;
    CGSize size = win ? win.bounds.size : CGSizeZero;
    double safeBottom = win ? win.safeAreaInsets.bottom : 0.0;
    NSInteger style = kb ? (NSInteger)kb.traitCollection.userInterfaceStyle : 0;

    int freeIdx = -1;
    for (int i = 0; i < 6; i++) {
        KbMemoEntry *m = &gMemo[which][i];
        if (m->turn == gTurn &&
            m->winPtr == winPtr &&
            m->orientation == orientation &&
            m->style == style &&
            m->safeBottom == safeBottom &&
            CGSizeEqualToSize(m->size, size)) {
            id cachedMode = gMemoMode[which][i];
            if (cachedMode == mode || (cachedMode && mode && [cachedMode isEqual:mode])) {
                if (gLogEnabled)
                    gKept++;
                return m->value;
            }
        }
        if (m->turn != gTurn && freeIdx < 0) {
            freeIdx = i;
        }
    }

    double t0 = 0.0;
    if (gLogEnabled) {
        gAsked++;
        t0 = kbNow();
    }

    gDepth++;
    UIEdgeInsets val = gOrigPad[which](self, _cmd, orientation, mode);
    gDepth--;

    if (gLogEnabled) {
        gSpent += kbNow() - t0;
    }

    if (freeIdx < 0)
        freeIdx = 0;
    gMemo[which][freeIdx] = (KbMemoEntry){
        .winPtr = winPtr,
        .size = size,
        .safeBottom = safeBottom,
        .orientation = orientation,
        .style = style,
        .turn = gTurn,
        .value = val,
    };
    gMemoMode[which][freeIdx] = mode;
    return val;
}

static UIEdgeInsets hookKbPad0(id self, SEL _cmd, NSInteger orientation, id mode)
{
    return kbMemoGet(0, self, _cmd, orientation, mode);
}

static UIEdgeInsets hookKbPad1(id self, SEL _cmd, NSInteger orientation, id mode)
{
    return kbMemoGet(1, self, _cmd, orientation, mode);
}

__attribute__((constructor))
static void initializeKbCache(void)
{
    @autoreleasepool {
        if (access("/private/var/db/kb.off", F_OK) == 0)
            return;
        const char *envOff = getenv("ONEIOS_KB_CACHE");
        if (envOff && strcmp(envOff, "0") == 0)
            return;
        const char *logEnv = getenv("ONEIOS_KB_CACHE_LOG");
        if (logEnv && strcmp(logEnv, "1") == 0)
            gLogEnabled = YES;

        Class implCls = objc_getClass("UIKeyboardImpl");
        gKbClass = objc_getClass("UIKeyboard");
        if (!implCls || !gKbClass ||
            !class_getClassMethod(gKbClass, sel_registerName("activeKeyboard"))) {
            return;
        }

        const char *names[2] = {
            "deviceSpecificPaddingForInterfaceOrientation:inputMode:",
            "deviceSpecificStaticHitBufferForInterfaceOrientation:inputMode:",
        };
        IMP hooks[2] = {(IMP)hookKbPad0, (IMP)hookKbPad1};
        int hooked = 0;
        for (int i = 0; i < 2; i++) {
            Method m = class_getClassMethod(implCls, sel_registerName(names[i]));
            const char *enc = m ? method_getTypeEncoding(m) : NULL;
            if (m && enc && strncmp(enc, "{UIEdgeInsets=dddd}", 19) == 0) {
                gOrigPad[i] = (KbPadFn)method_setImplementation(m, hooks[i]);
                hooked++;
            }
        }
        if (hooked == 0)
            return;

        CFRunLoopObserverRef obs = CFRunLoopObserverCreateWithHandler(
            kCFAllocatorDefault,
            kCFRunLoopBeforeWaiting | kCFRunLoopAfterWaiting | kCFRunLoopBeforeTimers,
            true,
            -3000000,
            ^(CFRunLoopObserverRef __unused observer, CFRunLoopActivity activity) {
                gTurn++;
                if (activity == kCFRunLoopBeforeWaiting) {
                    for (int w = 0; w < 2; w++) {
                        for (int i = 0; i < 6; i++) {
                            gMemoMode[w][i] = nil;
                        }
                    }
                }
                if (gLogEnabled && (gAsked + gKept) > 40) {
                    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kb-cache.log"];
                    FILE *f = fopen(path.UTF8String, "a");
                    if (f) {
                        fprintf(f, "%.3f %s asked=%u kept=%u spent=%.1fms\n",
                                kbNow(), getprogname(), gAsked, gKept, gSpent * 1e3);
                        fclose(f);
                    }
                    gAsked = 0;
                    gKept = 0;
                    gSpent = 0.0;
                }
            });
        if (obs) {
            CFRunLoopAddObserver(CFRunLoopGetMain(), obs, kCFRunLoopCommonModes);
            CFRelease(obs);
        }
    }
}
