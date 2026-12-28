// SPDX-License-Identifier: BSD-2-Clause-Patent
// Ported from brunostjohn/ios-on-switch-lmao (drivers/SwitchAppleID/SwitchAppleID.mm,
// commit 9f681c3358, merged in 90764160f4).
// Store sign-in and download hooks ported from DenialOfGravity/ios-redfin (phone/store/sapd/libmescal.m), MIT License, Copyright (c) 2026 dipa-studio. https://github.com/DenialOfGravity/ios-redfin
// Apple ID and AMS compatibility hooks for a passcode-free guest:
//   - akd/accountsd: downgrade SecAccessControl and akpu keychain writes to cku via
//     AccountsDaemon ObjC hooks and SecItem interposing (no /var/jb or inline code patching).
//   - appstored/itunesstored/AppStore/amsaccountsd: return a frozen AMSBagValue for missing
//     absinthe-requests in ISAMSBagShim, and optionally bypass FairPlay device-type queries
//     in AMSUserAgent only when OneiOS's kernel 0118 FairPlayIOKit bridge is absent (or
//     explicitly requested via ONEIOS_APPLEID_BYPASS_FAIRPLAY=1).
//   - store role (appstored/itunesstored/AppStore/amsaccountsd/accountsd, from ios-redfin):
//     SSV FairPlay SAP signing to OneiOS's loopback sapd (http://127.0.0.1:8099/sign, env
//     ONEIOS_SAPD_URL), one consistent store User-Agent (env ONEIOS_STORE_UA), storefront
//     suffix normalization (,13 and ,32 -> ,29) on ACAccount and *.itunes.apple.com response headers,
//     and the APSR reverse-push disable; the STDRDL/STDQ purchase-download path lands behind
//     ONEIOS_STORE_DOWNLOAD=0 disables the STDQ/STDRDL store download path (default on).
// Apple-side contracts identified by oosexgang/hakios-xnu-kernel.
// AuthKit Anisette-v3 provider relay, the hardened no-poll loopback HTTP client, the FairPlay
// dead-XPC guard, and the IOKit tri-state / disabled.plist classifier are ported on top of this
// bridge from UniXNU/AppleAuthStore@ceacc01 (compat/AppleAuthStoreCompat.mm, SPDX MIT within an
// MPL-2.0 repo). The pure-C policy helpers live in compat_policy.h, oneios_anisette_http.h and
// fp_dead_xpc.h (all SPDX MIT); the ObjC++ glue below is OneiOS's (BSD-2-Clause-Patent).
#import "OneiOSAppleID.h"
#import "AbsintheBag.h"
#if !ONEIOS_APPLEID_TEST
#import "OneiOSGsaIdentity.h"
#import "OneiOSICloudSignIn.h"
#import "OneiOSSignInAnswer.h"
#import "OneiOSSignInCompat.h"
#import "OneiOSStoreGuid.h"
#import "OneiOSStoreMachine.h"
#import "OneiOSStoreSignIn.h"
#endif

#import <Security/Security.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/lock.h>
#include <os/log.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

#include "compat_policy.h"
#include "oneios_anisette_http.h"
#if !ONEIOS_APPLEID_TEST
#include <xpc/xpc.h>
#include "fp_dead_xpc.h"
#endif

static os_unfair_lock oneios_appleid_lock = OS_UNFAIR_LOCK_INIT;
static IMP oneios_original_acd_add;
static IMP oneios_original_acd_update;
static IMP oneios_original_acd_mgr_add;
static IMP oneios_original_acd_mgr_set;
static IMP oneios_original_array_for_key;
static IMP oneios_original_bag_value;
static Class oneios_bag_value_class;
static Class oneios_failing_bag_value_class;
static IMP oneios_frozen_bag_value_imp;
static BOOL oneios_acd_add_hooked;
static BOOL oneios_acd_update_hooked;
static BOOL oneios_acd_mgr_add_hooked;
static BOOL oneios_acd_mgr_set_hooked;
static BOOL oneios_bag_array_hooked;
static BOOL oneios_bag_value_hooked;
static BOOL oneios_fairplay_agent_hooked;

/* Store hooks (ported from ios-redfin libmescal.m). */
static IMP oneios_original_ssv_signature_with_data;
static IMP oneios_original_ssv_sign_data_completion;
static IMP oneios_original_ams_data_task_signpost;
static IMP oneios_original_ams_data_task_completion;
static IMP oneios_original_ams_data_task;
static IMP oneios_original_ams_create_data_task;
static IMP oneios_original_ac_set_storefront;
static IMP oneios_original_ac_set_storefront_media_type;
static IMP oneios_original_http_value_for_header_field;
static IMP oneios_original_http_all_header_fields;
static IMP oneios_original_reverse_push_sampling_percentage;
static IMP oneios_original_reverse_push_type;
static IMP oneios_original_pat_get;
static IMP oneios_original_pat_ids;
static IMP oneios_original_pat_chals;
static IMP oneios_original_store_protocol_decode;
static IMP oneios_original_store_protocol_decode_async;
static BOOL oneios_ssv_signature_with_data_hooked;
static BOOL oneios_ssv_sign_data_completion_hooked;
static BOOL oneios_ams_data_task_signpost_hooked;
static BOOL oneios_ams_data_task_completion_hooked;
static BOOL oneios_ams_data_task_hooked;
static BOOL oneios_ams_create_data_task_hooked;
static BOOL oneios_ac_set_storefront_hooked;
static BOOL oneios_ac_set_storefront_media_type_hooked;
static BOOL oneios_http_value_for_header_field_hooked;
static BOOL oneios_http_all_header_fields_hooked;
static BOOL oneios_reverse_push_sampling_percentage_hooked;
static BOOL oneios_reverse_push_type_hooked;
static BOOL oneios_pat_get_hooked;
static BOOL oneios_pat_ids_hooked;
static BOOL oneios_pat_chals_hooked;
static BOOL oneios_store_protocol_decode_hooked;
static BOOL oneios_store_protocol_decode_async_hooked;
/* Honor 90 iOS 27.2.1 App Store artwork (.heic->.webp + Placeholder.mill) & HTTP/3 disable on amp-api/mzstatic. */
static IMP oneios_orig_req_init_url;
static IMP oneios_orig_mreq_init_url;
static IMP oneios_orig_mreq_set_url;
static IMP oneios_orig_ams_result_data;
static BOOL oneios_req_init_url_hooked;
static BOOL oneios_mreq_init_url_hooked;
static BOOL oneios_mreq_set_url_hooked;
static BOOL oneios_ams_result_data_hooked;
static char oneios_icon_cache_key;
static BOOL oneios_is_appstore_proc;
/* Hooks refused for an unexpected ABI, by label: checked and logged once, not again at every image load. */
static NSMutableSet<NSString *> *oneios_refused_hooks;
static os_unfair_lock oneios_store_compat_cache_lock = OS_UNFAIR_LOCK_INIT;
static NSMutableDictionary<NSString *, NSString *> *oneios_store_compat_cache;
static char oneios_store_context_key;

#if !ONEIOS_APPLEID_TEST
static unsigned oneios_active_roles;
static BOOL oneios_active_anisette;
static BOOL oneios_active_signin_compat;
#endif

static constexpr NSUInteger kOneiOSAMSBagValueTypeArray = 0;

static NSError *oneios_appleid_error(NSString *reason)
{
    return [NSError errorWithDomain:@"org.oneios.compat.appleid"
                               code:1
                           userInfo:@{NSLocalizedDescriptionKey : reason}];
}

unsigned oneios_appleid_roles_for_process(const char *progname)
{
    return oneios_appleid_roles_for_process_c(progname);
}

BOOL oneios_appleid_should_bypass_fairplay_agent(BOOL kernelHasFairPlayBridge, const char *envOverride)
{
    return oneios_appleid_should_bypass_fairplay_agent_c(kernelHasFairPlayBridge ? 1 : 0, envOverride) != 0;
}

CFDictionaryRef oneios_appleid_downgrade_keychain_attributes(CFDictionaryRef attributes)
{
    if (!attributes)
        return NULL;
    int hasAcl = CFDictionaryGetValue(attributes, kSecAttrAccessControl) != NULL ? 1 : 0;
    CFTypeRef accessible = CFDictionaryGetValue(attributes, kSecAttrAccessible);
    int isAkpu = (accessible != NULL && CFGetTypeID(accessible) == CFStringGetTypeID() &&
                  CFEqual(accessible, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly))
                     ? 1
                     : 0;
    int action = oneios_appleid_keychain_action_c(hasAcl, isAkpu);
    if (action == kOneiOSKeychainKeep)
        return NULL;
    CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, attributes);
    if (!copy)
        return NULL;
    if (action == kOneiOSKeychainStripAccessControlSetCku)
        CFDictionaryRemoveValue(copy, kSecAttrAccessControl);
    CFDictionarySetValue(copy, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
    return copy;
}

static id oneios_downgrade_dictionary_if_needed(id dictionary)
{
    if (![dictionary isKindOfClass:NSDictionary.class])
        return dictionary;
    CFDictionaryRef fixed = oneios_appleid_downgrade_keychain_attributes((__bridge CFDictionaryRef)dictionary);
    return fixed ? CFBridgingRelease(fixed) : dictionary;
}

static id oneios_downgrade_accessibility_if_needed(id accessibility)
{
    if ([accessibility isKindOfClass:NSString.class] &&
        CFEqual((__bridge CFTypeRef)accessibility, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly)) {
        return (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
    }
    return accessibility;
}

NSArray *oneios_appleid_absinthe_requests(void)
{
    static NSArray *cached;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSData *data = [NSData dataWithBytesNoCopy:const_cast<char *>(kOneiOSAbsintheRequestsJson)
                                            length:strlen(kOneiOSAbsintheRequestsJson)
                                      freeWhenDone:NO];
        id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if ([parsed isKindOfClass:NSArray.class])
            cached = parsed;
    });
    return cached;
}

static BOOL oneios_is_absinthe_requests_key(id key)
{
    return [key isKindOfClass:NSString.class] && [key isEqualToString:@"absinthe-requests"];
}

static BOOL oneios_bag_value_is_missing(id result)
{
    if (!result)
        return YES;
    return oneios_failing_bag_value_class && [result isKindOfClass:oneios_failing_bag_value_class];
}

static id oneios_frozen_absinthe_bag_value(id key, NSUInteger valueType)
{
    if (valueType != kOneiOSAMSBagValueTypeArray || !oneios_bag_value_class || !oneios_frozen_bag_value_imp)
        return nil;
    NSArray *requests = oneios_appleid_absinthe_requests();
    if (!requests)
        return nil;
    SEL sel = sel_registerName("frozenBagValueWithKey:value:valueType:");
    auto fn = reinterpret_cast<id (*)(id, SEL, id, id, NSUInteger)>(oneios_frozen_bag_value_imp);
    return fn(oneios_bag_value_class, sel, key, requests, valueType);
}

static void oneios_acd_add_item(id self, SEL selector, id serviceName, id username, id accessGroup, id passwordData,
                                id options, NSError *__autoreleasing *error)
{
    auto original =
        reinterpret_cast<void (*)(id, SEL, id, id, id, id, id, NSError *__autoreleasing *)>(oneios_original_acd_add);
    id fixedOptions = oneios_downgrade_dictionary_if_needed(options);
    original(self, selector, serviceName, username, accessGroup, passwordData, fixedOptions, error);
}

static void oneios_acd_update_item(id self, SEL selector, id serviceName, id username, id accessGroup, id newValues,
                                   id options, NSError *__autoreleasing *error)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, id, id, id, id, NSError *__autoreleasing *)>(
        oneios_original_acd_update);
    id fixedValues = oneios_downgrade_dictionary_if_needed(newValues);
    id fixedOptions = oneios_downgrade_dictionary_if_needed(options);
    original(self, selector, serviceName, username, accessGroup, fixedValues, fixedOptions, error);
}

static void oneios_acd_mgr_add_item(id self, SEL selector, id item, id serviceName, id username, id accessGroup,
                                    id accessibility, BOOL syncable, BOOL requiresTouchID,
                                    NSError *__autoreleasing *error)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, id, id, id, id, BOOL, BOOL, NSError *__autoreleasing *)>(
        oneios_original_acd_mgr_add);
    id fixedAccessibility = oneios_downgrade_accessibility_if_needed(accessibility);
    (void)requiresTouchID;
    original(self, selector, item, serviceName, username, accessGroup, fixedAccessibility, syncable, NO, error);
}

static void oneios_acd_mgr_set_item(id self, SEL selector, id item, id serviceName, id username, id accessGroup,
                                    id accessibility, BOOL syncable, BOOL requiresTouchID, id options,
                                    NSError *__autoreleasing *error)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, id, id, id, id, BOOL, BOOL, id, NSError *__autoreleasing *)>(
        oneios_original_acd_mgr_set);
    id fixedAccessibility = oneios_downgrade_accessibility_if_needed(accessibility);
    id fixedOptions = oneios_downgrade_dictionary_if_needed(options);
    (void)requiresTouchID;
    original(self, selector, item, serviceName, username, accessGroup, fixedAccessibility, syncable, NO, fixedOptions,
             error);
}

static id oneios_array_for_key(id self, SEL selector, id key)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id)>(oneios_original_array_for_key);
    id result = original(self, selector, key);
    if (oneios_is_absinthe_requests_key(key) && oneios_bag_value_is_missing(result)) {
        id frozen = oneios_frozen_absinthe_bag_value(key, kOneiOSAMSBagValueTypeArray);
        if (frozen)
            return frozen;
    }
    return result;
}

static id oneios_bag_value_for_key(id self, SEL selector, id key, NSUInteger valueType)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id, NSUInteger)>(oneios_original_bag_value);
    id result = original(self, selector, key, valueType);
    if (valueType == kOneiOSAMSBagValueTypeArray && oneios_is_absinthe_requests_key(key) &&
        oneios_bag_value_is_missing(result)) {
        id frozen = oneios_frozen_absinthe_bag_value(key, valueType);
        if (frozen)
            return frozen;
    }
    return result;
}

static id oneios_fairplay_device_type(id self, SEL selector)
{
    (void)self;
    (void)selector;
    return nil;
}

static BOOL oneios_is_own_method(Class cls, Method method, SEL selector)
{
    Class superclass = class_getSuperclass(cls);
    return !superclass || method != class_getInstanceMethod(superclass, selector);
}

/* The ABI check of every hook below: the decisions are OneiOSCompatLogic.h's, which the host tests cover
 * (tools/sapd/compat/tests/test_compat_logic.c), so the phone and the host agree on what "BOOL", "INT" and
 * "@" accept. An object argument may be a block (`@?`, a completion handler) and an integer may be any
 * width: iOS 27.2.1 (24B156) declares AMSURLSession's signpostID `I` where earlier builds declare `Q`, and
 * a completion handler `@?` where the shim was written against `@`. */
static BOOL oneios_matches_signature(Method method, const char *expectedRet, const char *const *expectedArgs,
                                     unsigned argCount)
{
    if (method_getNumberOfArguments(method) != argCount)
        return NO;
    char *ret = method_copyReturnType(method);
    BOOL ok = oneios_type_matches_c(expectedRet, ret) ? YES : NO;
    free(ret);
    for (unsigned i = 0; ok && i < argCount; ++i) {
        char *arg = method_copyArgumentType(method, i);
        ok = oneios_type_matches_c(expectedArgs[i], arg) ? YES : NO;
        free(arg);
    }
    return ok;
}

static BOOL oneios_replace_method(Class target, const char *selectorName, const char *expectedRet,
                                  const char *const *expectedArgs, unsigned argCount, IMP replacement, IMP *originalOut,
                                  BOOL *hookedFlag, NSString *label, NSError **error)
{
    if (*hookedFlag)
        return YES;
    if ([oneios_refused_hooks containsObject:label])
        return YES; /* refused once with its encoding logged; the method is left as it is */
    SEL selector = sel_registerName(selectorName);
    Method method = class_getInstanceMethod(target, selector);
    if (!method || !oneios_is_own_method(target, method, selector))
        return YES;
    if (!oneios_matches_signature(method, expectedRet, expectedArgs, argCount)) {
        // The real type encoding, so a boot log says what the method is and not only that it did not fit. On
        // iOS 27.2.1 (24B156) +[AMSPurchaseProtocolHandler reversePushSamplingPercentageForTask:] still did not
        // fit the three-argument table this build expects (an S25 Ultra boot of 2026-12-10): this line names its
        // encoding, and the table follows from it.
        const char *encoding = method_getTypeEncoding(method);
        char expected[96];
        size_t used = (size_t)snprintf(expected, sizeof expected, "%s (", expectedRet);
        for (unsigned i = 0; i < argCount && used + 4 < sizeof expected; ++i) {
            used += (size_t)snprintf(expected + used, sizeof expected - used, "%s%s", i ? "," : "", expectedArgs[i]);
        }
        snprintf(expected + used, sizeof expected - used, ")");
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@: unexpected ABI: the method is \"%s\" (%u args), this build expects %s",
               label, encoding ? encoding : "(none)", method_getNumberOfArguments(method), expected);
        if (!oneios_refused_hooks)
            oneios_refused_hooks = [NSMutableSet set];
        [oneios_refused_hooks addObject:label];
        if (error)
            *error = oneios_appleid_error([NSString stringWithFormat:@"Unexpected %@ ABI", label]);
        return NO;
    }
    if (originalOut)
        __atomic_store_n(originalOut, method_getImplementation(method), __ATOMIC_RELEASE);
    class_replaceMethod(target, selector, replacement, method_getTypeEncoding(method));
    *hookedFlag = YES;
    return YES;
}

BOOL oneios_appleid_activate_keychain_classes(Class acdKeychain, Class acdKeychainManager, NSError **error)
{
    if (!acdKeychain && !acdKeychainManager)
        return YES;
    static const char *const kAcdItemArgs[] = {"@", ":", "@", "@", "@", "@", "@", "^@"};
    static const char *const kAcdMgrAddArgs[] = {"@", ":", "@", "@", "@", "@", "@", "BOOL", "BOOL", "^@"};
    static const char *const kAcdMgrSetArgs[] = {"@", ":", "@", "@", "@", "@", "@", "BOOL", "BOOL", "@", "^@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    if (acdKeychain) {
        Class meta = object_getClass(acdKeychain);
        ok = oneios_replace_method(
            meta, "addItemWithServiceName:username:accessGroup:passwordData:options:error:", "v", kAcdItemArgs,
            sizeof(kAcdItemArgs) / sizeof(kAcdItemArgs[0]), reinterpret_cast<IMP>(oneios_acd_add_item),
            &oneios_original_acd_add, &oneios_acd_add_hooked,
            @"+[ACDKeychain addItemWithServiceName:username:accessGroup:passwordData:options:error:]", error);
        if (ok) {
            ok = oneios_replace_method(
                meta, "updateItemForServiceName:username:accessGroup:newValues:options:error:", "v", kAcdItemArgs,
                sizeof(kAcdItemArgs) / sizeof(kAcdItemArgs[0]), reinterpret_cast<IMP>(oneios_acd_update_item),
                &oneios_original_acd_update, &oneios_acd_update_hooked,
                @"+[ACDKeychain updateItemForServiceName:username:accessGroup:newValues:options:error:]", error);
        }
    }
    if (ok && acdKeychainManager) {
        Class meta = object_getClass(acdKeychainManager);
        ok = oneios_replace_method(
            meta,
            "_keychainLock_addItem:forServiceName:username:accessGroup:accessibility:syncable:requiresTouchID:error:",
            "v", kAcdMgrAddArgs, sizeof(kAcdMgrAddArgs) / sizeof(kAcdMgrAddArgs[0]),
            reinterpret_cast<IMP>(oneios_acd_mgr_add_item), &oneios_original_acd_mgr_add, &oneios_acd_mgr_add_hooked,
            @"+[ACDKeychainManager _keychainLock_addItem:...]", error);
        if (ok) {
            ok = oneios_replace_method(
                meta,
                "_setItem:forServiceName:username:accessGroup:accessibility:syncable:requiresTouchID:options:error:",
                "v", kAcdMgrSetArgs, sizeof(kAcdMgrSetArgs) / sizeof(kAcdMgrSetArgs[0]),
                reinterpret_cast<IMP>(oneios_acd_mgr_set_item), &oneios_original_acd_mgr_set,
                &oneios_acd_mgr_set_hooked, @"+[ACDKeychainManager _setItem:...]", error);
        }
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    return ok;
}

BOOL oneios_appleid_activate_bag_shim(Class bagShim, Class bagValueClass, Class failingBagValueClass, NSError **error)
{
    if (!bagShim)
        return YES;
    static const char *const kArrayForKeyArgs[] = {"@", ":", "@"};
    static const char *const kBagValueForKeyArgs[] = {"@", ":", "@", "INT"};
    static const char *const kFrozenBagValueArgs[] = {"@", ":", "@", "@", "INT"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    if (bagValueClass) {
        Class meta = object_getClass(bagValueClass);
        SEL frozenSel = sel_registerName("frozenBagValueWithKey:value:valueType:");
        Method frozenMethod = class_getInstanceMethod(meta, frozenSel);
        if (frozenMethod) {
            if (!oneios_matches_signature(frozenMethod, "@", kFrozenBagValueArgs,
                                          sizeof(kFrozenBagValueArgs) / sizeof(kFrozenBagValueArgs[0]))) {
                if (error)
                    *error =
                        oneios_appleid_error(@"Unexpected +[AMSBagValue frozenBagValueWithKey:value:valueType:] ABI");
                ok = NO;
            } else {
                oneios_bag_value_class = bagValueClass;
                oneios_frozen_bag_value_imp = method_getImplementation(frozenMethod);
            }
        }
    }
    if (failingBagValueClass)
        oneios_failing_bag_value_class = failingBagValueClass;
    if (ok) {
        ok = oneios_replace_method(bagShim, "arrayForKey:", "@", kArrayForKeyArgs,
                                   sizeof(kArrayForKeyArgs) / sizeof(kArrayForKeyArgs[0]),
                                   reinterpret_cast<IMP>(oneios_array_for_key), &oneios_original_array_for_key,
                                   &oneios_bag_array_hooked, @"-[ISAMSBagShim arrayForKey:]", error);
    }
    if (ok) {
        ok = oneios_replace_method(bagShim, "_bagValueForKey:valueType:", "@", kBagValueForKeyArgs,
                                   sizeof(kBagValueForKeyArgs) / sizeof(kBagValueForKeyArgs[0]),
                                   reinterpret_cast<IMP>(oneios_bag_value_for_key), &oneios_original_bag_value,
                                   &oneios_bag_value_hooked, @"-[ISAMSBagShim _bagValueForKey:valueType:]", error);
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    return ok;
}

BOOL oneios_appleid_activate_fairplay_agent(Class userAgent, NSError **error)
{
    if (!userAgent)
        return YES;
    static const char *const kFairPlayArgs[] = {"@", ":"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = oneios_replace_method(
        userAgent, "_sharedComponentFairPlayDeviceType", "@", kFairPlayArgs,
        sizeof(kFairPlayArgs) / sizeof(kFairPlayArgs[0]), reinterpret_cast<IMP>(oneios_fairplay_device_type), NULL,
        &oneios_fairplay_agent_hooked, @"-[AMSUserAgent _sharedComponentFairPlayDeviceType]", error);
    os_unfair_lock_unlock(&oneios_appleid_lock);
    return ok;
}

/*
 * Store sign-in and download hooks, ported from DenialOfGravity/ios-redfin
 * (phone/store/sapd/libmescal.m, MIT, Copyright (c) 2026 dipa-studio). Their logic is kept;
 * functions renamed to the oneios_ style, decision helpers moved to OneiOSCompatLogic.h,
 * their file-flag switches replaced by ONEIOS_* environment variables, and every bounded
 * wait uses pthread_cond_timedwait (never a dispatch semaphore on the main thread).
 */
static NSString *const oneios_store_error_domain = @"org.oneios.compat.appleid.store";
/* Apple Configurator, as in ipatool. The sign-in and everything that uses its session name the same client: with a
 * sign-in as Configurator and a purchase as the Mac App Store, Apple answered MissingPasswordToken. */
static NSString *const oneios_store_default_user_agent =
    @"Configurator/2.21 (Macintosh; OS X 27.0.1; 26A434) AppleWebKit/0625.2.5.11.6";

static NSURL *oneios_sapd_url(void)
{
    static NSURL *url;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *env = getenv("ONEIOS_SAPD_URL");
        NSString *string =
            (env && env[0] != '\0') ? [NSString stringWithUTF8String:env] : @"http://127.0.0.1:8099/sign";
        url = [NSURL URLWithString:string];
    });
    return url;
}

static NSURLSession *oneios_sapd_session(void)
{
    static NSURLSession *session;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURLSessionConfiguration *configuration = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        configuration.connectionProxyDictionary = @{};
        configuration.URLCache = nil;
        configuration.HTTPCookieStorage = nil;
        configuration.HTTPMaximumConnectionsPerHost = 16;
        configuration.timeoutIntervalForRequest = 30.0;
        configuration.timeoutIntervalForResource = 30.0;
        session = [NSURLSession sessionWithConfiguration:configuration];
    });
    return session;
}

typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    int done;
    unsigned refs;
} oneios_wait_t;

static oneios_wait_t *oneios_wait_create(void)
{
    oneios_wait_t *wait = static_cast<oneios_wait_t *>(calloc(1, sizeof(*wait)));
    if (!wait)
        return NULL;
    pthread_mutex_init(&wait->mutex, NULL);
    pthread_cond_init(&wait->condition, NULL);
    wait->refs = 2;
    return wait;
}

static void oneios_wait_release(oneios_wait_t *wait)
{
    int destroy = 0;
    pthread_mutex_lock(&wait->mutex);
    if (--wait->refs == 0)
        destroy = 1;
    pthread_mutex_unlock(&wait->mutex);
    if (destroy) {
        pthread_cond_destroy(&wait->condition);
        pthread_mutex_destroy(&wait->mutex);
        free(wait);
    }
}

static struct timespec oneios_wait_deadline(NSTimeInterval seconds)
{
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += (time_t)seconds;
    return deadline;
}

static void oneios_sapd_sign_async_attempt(NSData *data, NSTimeInterval timeout, int attempt,
                                           void (^completion)(NSData *signature, NSError *error))
{
    NSData *payload = [data copy];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:oneios_sapd_url()];
    request.HTTPMethod = @"POST";
    request.timeoutInterval = timeout;
    request.HTTPBody = payload;
    [request setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];
    [[oneios_sapd_session() dataTaskWithRequest:request
                              completionHandler:^(NSData *body, NSURLResponse *response, NSError *taskError) {
                                  long status = [response isKindOfClass:NSHTTPURLResponse.class]
                                                    ? (long)(static_cast<NSHTTPURLResponse *>(response)).statusCode
                                                    : 0;
                                  if (status == 200 && body.length > 0) {
                                      completion([body copy], nil);
                                      return;
                                  }
                                  if (taskError &&
                                      oneios_sapd_should_retry_connect_c(taskError.domain.UTF8String,
                                                                         (long)taskError.code, attempt)) {
                                      dispatch_after(
                                          dispatch_time(DISPATCH_TIME_NOW,
                                                        (int64_t)ONEIOS_SAPD_CONNECT_RETRY_DELAY_MS * NSEC_PER_MSEC),
                                          dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                                              oneios_sapd_sign_async_attempt(payload, timeout, attempt + 1, completion);
                                          });
                                      return;
                                  }
                                  completion(
                                      nil,
                                      taskError ?: [NSError errorWithDomain:oneios_store_error_domain
                                                                       code:(status > 0 ? status : -1)
                                                                   userInfo:@{NSLocalizedDescriptionKey :
                                                                                  @"sapd unavailable"}]);
                              }] resume];
}

static void oneios_sapd_sign_async(NSData *data, NSTimeInterval timeout,
                                   void (^completion)(NSData *signature, NSError *error))
{
    oneios_sapd_sign_async_attempt(data, timeout, 0, completion);
}

static NSData *oneios_sapd_sign_sync(NSData *data, NSError *__autoreleasing *errorOut)
{
    NSData *signature = nil;
    NSError *error = nil;
    for (int attempt = 0; attempt < ONEIOS_SAPD_CONNECT_RETRY_MAX; ++attempt) {
        __block NSData *result = nil;
        __block NSError *resultError = nil;
        oneios_wait_t *wait = oneios_wait_create();
        if (!wait)
            return nil;
        oneios_sapd_sign_async_attempt(data, 20.0, ONEIOS_SAPD_CONNECT_RETRY_MAX - 1,
                                       ^(NSData *sig, NSError *err) {
                                           pthread_mutex_lock(&wait->mutex);
                                           result = sig;
                                           resultError = err;
                                           wait->done = 1;
                                           pthread_cond_signal(&wait->condition);
                                           pthread_mutex_unlock(&wait->mutex);
                                           oneios_wait_release(wait);
                                       });
        struct timespec deadline = oneios_wait_deadline(22.0);
        pthread_mutex_lock(&wait->mutex);
        while (!wait->done) {
            if (pthread_cond_timedwait(&wait->condition, &wait->mutex, &deadline) != 0)
                break;
        }
        signature = result;
        error = resultError;
        pthread_mutex_unlock(&wait->mutex);
        oneios_wait_release(wait);
        if (signature.length > 0)
            return signature;
        if (error && oneios_sapd_should_retry_connect_c(error.domain.UTF8String, (long)error.code, attempt)) {
            usleep(ONEIOS_SAPD_CONNECT_RETRY_DELAY_MS * 1000);
            continue;
        }
        break;
    }
    if (!signature && errorOut) {
        *errorOut = error ?: [NSError errorWithDomain:oneios_store_error_domain
                                                 code:-3
                                             userInfo:@{NSLocalizedDescriptionKey : @"sapd timeout"}];
    }
    return signature;
}

static NSURLSession *oneios_store_session(void)
{
    static NSURLSession *session;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURLSessionConfiguration *configuration = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        configuration.connectionProxyDictionary = @{};
        configuration.URLCache = nil;
        configuration.HTTPCookieStorage = nil;
        configuration.HTTPMaximumConnectionsPerHost = 8;
        configuration.timeoutIntervalForRequest = 15.0;
        configuration.timeoutIntervalForResource = 25.0;
        session = [NSURLSession sessionWithConfiguration:configuration];
    });
    return session;
}

static NSData *oneios_store_http_sync(NSURLRequest *request, NSTimeInterval timeout, NSHTTPURLResponse **responseOut,
                                      NSError **errorOut)
{
    __block NSData *result = nil;
    __block NSHTTPURLResponse *response = nil;
    __block NSError *error = nil;
    oneios_wait_t *wait = oneios_wait_create();
    if (!wait)
        return nil;
    [[oneios_store_session() dataTaskWithRequest:request
                               completionHandler:^(NSData *body, NSURLResponse *taskResponse, NSError *taskError) {
                                   result = [body copy];
                                   if ([taskResponse isKindOfClass:NSHTTPURLResponse.class])
                                       response = static_cast<NSHTTPURLResponse *>(taskResponse);
                                   error = taskError;
                                   pthread_mutex_lock(&wait->mutex);
                                   wait->done = 1;
                                   pthread_cond_signal(&wait->condition);
                                   pthread_mutex_unlock(&wait->mutex);
                                   oneios_wait_release(wait);
                               }] resume];
    struct timespec deadline = oneios_wait_deadline(timeout + 2.0);
    pthread_mutex_lock(&wait->mutex);
    while (!wait->done) {
        if (pthread_cond_timedwait(&wait->condition, &wait->mutex, &deadline) != 0)
            break;
    }
    int timedOut = !wait->done;
    pthread_mutex_unlock(&wait->mutex);
    oneios_wait_release(wait);
    if (timedOut) {
        error = [NSError errorWithDomain:oneios_store_error_domain
                                    code:-10
                                userInfo:@{NSLocalizedDescriptionKey : @"store http timeout"}];
    }
    if (responseOut)
        *responseOut = response;
    if (errorOut)
        *errorOut = error;
    return timedOut ? nil : result;
}

static NSString *oneios_store_user_agent(void)
{
    static NSString *agent;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *env = getenv("ONEIOS_STORE_UA");
        agent = (env && env[0] != '\0') ? [NSString stringWithUTF8String:env] : oneios_store_default_user_agent;
    });
    return agent;
}

static BOOL oneios_store_download_enabled(void)
{
    const char *env = getenv("ONEIOS_STORE_DOWNLOAD");
    return !(env && strcmp(env, "0") == 0);
}

static oneios_os_version_t oneios_store_device_os_version(void)
{
    oneios_os_version_t version = {0, 0, 0};
    const char *env = getenv("ONEIOS_STORE_OS_VERSION");
    if (env && env[0] != '\0' && oneios_os_version_parse_c(env, &version))
        return version;
    // In the guest the daemon's own OS version is the guest's, which is the right target.
    NSOperatingSystemVersion os = [[NSProcessInfo processInfo] operatingSystemVersion];
    version.major = static_cast<long>(os.majorVersion);
    version.minor = static_cast<long>(os.minorVersion);
    version.patch = static_cast<long>(os.patchVersion);
    return version;
}

static NSString *oneios_store_clean_external_version(id value)
{
    if (!value || value == [NSNull null])
        return nil;
    NSString *string =
        [[value description] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (string.length == 0 || [string isEqualToString:@"0"])
        return nil;
    return string;
}

static NSString *oneios_store_normalized_storefront(NSString *storefront)
{
    if (![storefront isKindOfClass:NSString.class])
        return storefront;
    const char *text = storefront.UTF8String;
    const char *platform = oneios_store_mac_platform_c(text);
    if (!platform)
        return storefront;
    /* Everything up to the platform is ASCII, so its byte offset is its character offset. */
    NSString *fixed = [storefront stringByReplacingCharactersInRange:NSMakeRange(platform - text, 3) withString:@",29"];
    os_log(OS_LOG_DEFAULT, "OneiOSAppleID: normalized storefront %{public}@ -> %{public}@", storefront, fixed);
    return fixed;
}

static NSDictionary<NSString *, NSString *> *oneios_store_normalized_headers(NSDictionary *headers)
{
    if (![headers isKindOfClass:NSDictionary.class])
        return nil;
    NSMutableDictionary *fixed = nil;
    for (NSString *key in headers) {
        if (![key isKindOfClass:NSString.class])
            continue;
        id value = headers[key];
        if (![value isKindOfClass:NSString.class])
            continue;
        if (oneios_store_header_is_store_front_c(key.UTF8String)) {
            if (!fixed)
                fixed = [headers mutableCopy];
            fixed[key] = oneios_store_normalized_storefront(value);
        }
    }
    return fixed ? [fixed copy] : headers;
}

/* What a store request carries: a plist, or JSON at confirmBuy when iOS's bag says so. AppleMediaServices may have
 * compressed it already (Content-Encoding: gzip). */
static NSDictionary *oneios_store_request_body(NSURLRequest *request)
{
    static const SEL decompress = NSSelectorFromString(@"ams_decompressedData");
    NSData *data = request.HTTPBody;
    if (oneios_data_is_gzip_c(data.bytes, data.length)) {
        if (![data respondsToSelector:decompress])
            return nil;
        id plain = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(data, decompress);
        data = [plain isKindOfClass:NSData.class] ? static_cast<NSData *>(plain) : nil;
    }
    if (data.length == 0)
        return nil;
    id parsed = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil]
                    ?: [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    return [parsed isKindOfClass:NSDictionary.class] ? static_cast<NSDictionary *>(parsed) : nil;
}

/* The server that has the account's apps: the one the request goes to already, or the one its cookies name. */
static NSString *oneios_store_buy_host(NSURLRequest *request)
{
    NSString *host = request.URL.host;
    if ([host hasSuffix:@"-buy.itunes.apple.com"])
        return host;
    const int pod = oneios_store_pod_c([request valueForHTTPHeaderField:@"Cookie"].UTF8String);
    return pod ? [NSString stringWithFormat:@"p%d-buy.itunes.apple.com", pod] : @"buy.itunes.apple.com";
}

/* The store GUID AppleMediaServices names in this process (OneiOSStoreGuid.mm). */
static NSString *oneios_store_device_guid(void)
{
    static const SEL selector = NSSelectorFromString(@"deviceGUID");
    Class device = objc_getClass("AMSDevice");
    if (![device respondsToSelector:selector])
        return nil;
    id guid = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(device, selector);
    return [guid isKindOfClass:NSString.class] ? static_cast<NSString *>(guid) : nil;
}

static NSDictionary *oneios_store_context_for_request(NSURLRequest *request, NSDictionary *body, NSString *userAgent)
{
    NSString *adamId = body ? [body[@"salableAdamId"] description] : nil;
    NSString *guid = body ? [body[@"guid"] description] : nil;
    if (guid.length == 0 && request.URL) {
        NSURLComponents *components = [NSURLComponents componentsWithURL:request.URL resolvingAgainstBaseURL:NO];
        for (NSURLQueryItem *item in components.queryItems) {
            if ([item isKindOfClass:NSURLQueryItem.class] && [item.name isEqualToString:@"guid"] &&
                item.value.length > 0) {
                guid = item.value;
                break;
            }
        }
    }
    NSString *pricingParameters = body ? [body[@"pricingParameters"] description] : nil;
    NSString *externalVersionId =
        body ? (oneios_store_clean_external_version(body[@"appExtVrsId"]) ?:
                       oneios_store_clean_external_version(body[@"externalVersionId"]))
             : nil;
    NSString *productType = body ? [body[@"productType"] description] : nil;
    BOOL isIAP = (body && body[@"offerName"] != nil) ||
                 (productType.length > 0 && ![productType isEqualToString:@"C"]);

    NSMutableDictionary *context = [NSMutableDictionary dictionary];
    if (adamId.length > 0)
        context[@"adamId"] = adamId;
    if (guid.length > 0)
        context[@"guid"] = guid;
    if (pricingParameters.length > 0)
        context[@"pricingParameters"] = pricingParameters;
    if (externalVersionId.length > 0)
        context[@"appExtVrsId"] = externalVersionId;
    if (request.URL.host.length > 0)
        context[@"host"] = request.URL.host;
    context[@"query"] = request.URL.query.length ? [NSString stringWithFormat:@"?%@", request.URL.query] : @"";
    context[@"userAgent"] =
        userAgent ?: [request valueForHTTPHeaderField:@"User-Agent"] ?: oneios_store_default_user_agent;
    if (request.allHTTPHeaderFields)
        context[@"headers"] = oneios_store_normalized_headers(request.allHTTPHeaderFields);
    context[@"isIAP"] = @(isIAP);
    return [context copy];
}

static NSString *oneios_store_compat_cache_get(NSString *key)
{
    if (!key)
        return nil;
    os_unfair_lock_lock(&oneios_store_compat_cache_lock);
    NSString *value = oneios_store_compat_cache ? oneios_store_compat_cache[key] : nil;
    os_unfair_lock_unlock(&oneios_store_compat_cache_lock);
    return value;
}

static void oneios_store_compat_cache_set(NSString *key, NSString *value)
{
    if (!key || !value)
        return;
    os_unfair_lock_lock(&oneios_store_compat_cache_lock);
    if (!oneios_store_compat_cache)
        oneios_store_compat_cache = [NSMutableDictionary dictionary];
    if (oneios_store_compat_cache.count > 256)
        [oneios_store_compat_cache removeAllObjects];
    oneios_store_compat_cache[key] = value;
    os_unfair_lock_unlock(&oneios_store_compat_cache_lock);
}

static uint16_t oneios_store_read_u16_le(const uint8_t *bytes)
{
    return static_cast<uint16_t>(static_cast<uint16_t>(bytes[0]) | (static_cast<uint16_t>(bytes[1]) << 8));
}

static uint32_t oneios_store_read_u32_le(const uint8_t *bytes)
{
    return static_cast<uint32_t>(bytes[0]) | (static_cast<uint32_t>(bytes[1]) << 8) |
           (static_cast<uint32_t>(bytes[2]) << 16) | (static_cast<uint32_t>(bytes[3]) << 24);
}

static uint64_t oneios_store_read_u64_le(const uint8_t *bytes)
{
    return static_cast<uint64_t>(oneios_store_read_u32_le(bytes)) |
           (static_cast<uint64_t>(oneios_store_read_u32_le(bytes + 4)) << 32);
}

static int oneios_store_parse_content_range(NSHTTPURLResponse *response, uint64_t *startOut, uint64_t *totalOut)
{
    if (!response)
        return 0;
    NSString *range = [response valueForHTTPHeaderField:@"Content-Range"];
    if (![range isKindOfClass:NSString.class] || ![range hasPrefix:@"bytes "])
        return 0;
    unsigned long long start = 0, end = 0, total = 0;
    if (sscanf(range.UTF8String + 6, "%llu-%llu/%llu", &start, &end, &total) == 3 && total > 0) {
        if (startOut)
            *startOut = static_cast<uint64_t>(start);
        if (totalOut)
            *totalOut = static_cast<uint64_t>(total);
        return 1;
    }
    return 0;
}

static NSData *oneios_store_fetch_http_range(NSURL *url, NSString *rangeHeader, NSHTTPURLResponse **responseOut)
{
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = @"GET";
    request.timeoutInterval = 12.0;
    [request setValue:rangeHeader forHTTPHeaderField:@"Range"];
    [request setValue:@"identity" forHTTPHeaderField:@"Accept-Encoding"];
    NSHTTPURLResponse *response = nil;
    NSData *data = oneios_store_http_sync(request, 14.0, &response, NULL);
    if (responseOut)
        *responseOut = response;
    if (!response || (response.statusCode != 206 && response.statusCode != 200) || data.length == 0)
        return nil;
    return data;
}

static int oneios_store_is_main_app_info_plist(const char *name, size_t length)
{
    static const char kPrefix[] = "Payload/";
    static const char kSuffix[] = ".app/Info.plist";
    const size_t prefixLength = sizeof(kPrefix) - 1;
    const size_t suffixLength = sizeof(kSuffix) - 1;
    if (length <= prefixLength + suffixLength)
        return 0;
    if (memcmp(name, kPrefix, prefixLength) != 0)
        return 0;
    if (memcmp(name + length - suffixLength, kSuffix, suffixLength) != 0)
        return 0;
    for (size_t i = prefixLength; i < length - suffixLength; ++i) {
        if (name[i] == '/')
            return 0;
    }
    return 1;
}

static NSData *oneios_store_inflate_raw_deflate(const uint8_t *input, size_t inputLength, size_t expectedOutput)
{
    if (!input || inputLength == 0)
        return nil;
    const size_t kMaxOutput = 4 * 1024 * 1024;
    size_t capacity = expectedOutput > 0 ? expectedOutput : 65536;
    if (capacity < 4096)
        capacity = 4096;
    if (capacity > kMaxOutput)
        capacity = kMaxOutput;

    NSMutableData *output = [NSMutableData dataWithLength:capacity];
    z_stream stream;
    memset(&stream, 0, sizeof(stream));
    stream.next_in = const_cast<Bytef *>(input);
    stream.avail_in = static_cast<uInt>(inputLength);

    if (inflateInit2(&stream, -MAX_WBITS) != Z_OK)
        return nil;

    int result = Z_OK;
    while (result != Z_STREAM_END) {
        if (stream.total_out >= output.length) {
            if (output.length >= kMaxOutput) {
                inflateEnd(&stream);
                return nil;
            }
            size_t nextLength = output.length * 2;
            if (nextLength > kMaxOutput)
                nextLength = kMaxOutput;
            [output setLength:nextLength];
        }
        stream.next_out = static_cast<Bytef *>(output.mutableBytes) + stream.total_out;
        stream.avail_out = static_cast<uInt>(output.length - stream.total_out);
        result = inflate(&stream, Z_NO_FLUSH);
        if (result == Z_STREAM_END)
            break;
        if (result == Z_BUF_ERROR && stream.avail_in == 0)
            break;
        if (result != Z_OK && result != Z_BUF_ERROR) {
            inflateEnd(&stream);
            return nil;
        }
    }
    size_t finalLength = static_cast<size_t>(stream.total_out);
    inflateEnd(&stream);
    if (finalLength == 0)
        return nil;
    [output setLength:finalLength];
    return output;
}

/* Reads MinimumOSVersion out of Payload/<App>.app/Info.plist inside the IPA, over HTTP Range
 * requests plus a raw-deflate inflate of the ZIP entry (ios-redfin's fetch_ipa_min_os_version). */
static NSString *oneios_store_fetch_ipa_min_os_version(NSString *ipaUrlString)
{
    if (![ipaUrlString isKindOfClass:NSString.class] || ipaUrlString.length == 0)
        return nil;
    NSURL *url = [NSURL URLWithString:ipaUrlString];
    if (!url)
        return nil;

    NSHTTPURLResponse *tailResponse = nil;
    NSData *tail = oneios_store_fetch_http_range(url, @"bytes=-65536", &tailResponse);
    if (!tail || tail.length < 22)
        return nil;

    uint64_t tailStart = 0;
    uint64_t fileSize = static_cast<uint64_t>(tail.length);
    if (tailResponse.statusCode == 206 && !oneios_store_parse_content_range(tailResponse, &tailStart, &fileSize))
        return nil;

    const uint8_t *tailBytes = static_cast<const uint8_t *>(tail.bytes);
    size_t tailLength = tail.length;
    ssize_t eocdPosition = -1;
    for (ssize_t position = static_cast<ssize_t>(tailLength) - 22; position >= 0; --position) {
        if (oneios_store_read_u32_le(tailBytes + position) == 0x06054b50U) {
            uint16_t commentLength = oneios_store_read_u16_le(tailBytes + position + 20);
            if (static_cast<size_t>(position) + 22 + commentLength == tailLength) {
                eocdPosition = position;
                break;
            }
        }
    }
    if (eocdPosition < 0)
        return nil;

    uint64_t centralSize = oneios_store_read_u32_le(tailBytes + eocdPosition + 12);
    uint64_t centralOffset = oneios_store_read_u32_le(tailBytes + eocdPosition + 16);

    /* ZIP64 end-of-central-directory handling. */
    if ((centralOffset == 0xFFFFFFFFULL || centralSize == 0xFFFFFFFFULL) && eocdPosition >= 20 &&
        oneios_store_read_u32_le(tailBytes + eocdPosition - 20) == 0x07064b50U) {
        uint64_t zip64Offset = oneios_store_read_u64_le(tailBytes + eocdPosition - 20 + 8);
        const uint8_t *zip64 = NULL;
        NSData *zip64Data = nil;
        if (zip64Offset >= tailStart && (zip64Offset - tailStart) + 56 <= tailLength) {
            zip64 = tailBytes + static_cast<size_t>(zip64Offset - tailStart);
        } else {
            NSString *range = [NSString stringWithFormat:@"bytes=%llu-%llu", zip64Offset, zip64Offset + 55];
            zip64Data = oneios_store_fetch_http_range(url, range, NULL);
            if (zip64Data.length >= 56)
                zip64 = static_cast<const uint8_t *>(zip64Data.bytes);
        }
        if (zip64 && oneios_store_read_u32_le(zip64) == 0x06064b50U) {
            centralSize = oneios_store_read_u64_le(zip64 + 40);
            centralOffset = oneios_store_read_u64_le(zip64 + 48);
        }
    }

    if (centralSize == 0 || centralSize > 16ULL * 1024 * 1024 || centralOffset + centralSize > fileSize)
        return nil;

    NSData *centralData = nil;
    if (centralOffset >= tailStart && (centralOffset - tailStart) + centralSize <= tailLength) {
        centralData = [tail subdataWithRange:NSMakeRange(static_cast<NSUInteger>(centralOffset - tailStart),
                                                          static_cast<NSUInteger>(centralSize))];
    } else {
        NSString *range =
            [NSString stringWithFormat:@"bytes=%llu-%llu", centralOffset, centralOffset + centralSize - 1];
        centralData = oneios_store_fetch_http_range(url, range, NULL);
    }
    if (!centralData || centralData.length < 46)
        return nil;

    const uint8_t *central = static_cast<const uint8_t *>(centralData.bytes);
    size_t centralLength = centralData.length;
    size_t offset = 0;
    int found = 0;
    uint16_t method = 0;
    uint64_t compressedSize = 0;
    uint64_t uncompressedSize = 0;
    uint64_t localOffset = 0;
    uint16_t foundNameLength = 0;

    while (offset + 46 <= centralLength) {
        if (oneios_store_read_u32_le(central + offset) != 0x02014b50U)
            break;
        uint16_t entryMethod = oneios_store_read_u16_le(central + offset + 10);
        uint64_t entryCompressed = oneios_store_read_u32_le(central + offset + 20);
        uint64_t entryUncompressed = oneios_store_read_u32_le(central + offset + 24);
        uint16_t nameLength = oneios_store_read_u16_le(central + offset + 28);
        uint16_t extraLength = oneios_store_read_u16_le(central + offset + 30);
        uint16_t commentLength = oneios_store_read_u16_le(central + offset + 32);
        uint64_t entryLocalOffset = oneios_store_read_u32_le(central + offset + 42);
        size_t nextOffset = offset + 46 + nameLength + extraLength + commentLength;
        if (nextOffset > centralLength)
            break;

        if (oneios_store_is_main_app_info_plist(reinterpret_cast<const char *>(central + offset + 46), nameLength)) {
            if (entryCompressed == 0xFFFFFFFFULL || entryUncompressed == 0xFFFFFFFFULL ||
                entryLocalOffset == 0xFFFFFFFFULL) {
                const uint8_t *extra = central + offset + 46 + nameLength;
                size_t extraOffset = 0;
                while (extraOffset + 4 <= extraLength) {
                    uint16_t fieldId = oneios_store_read_u16_le(extra + extraOffset);
                    uint16_t fieldSize = oneios_store_read_u16_le(extra + extraOffset + 2);
                    extraOffset += 4;
                    if (extraOffset + fieldSize > extraLength)
                        break;
                    if (fieldId == 0x0001) {
                        size_t position = 0;
                        if (entryUncompressed == 0xFFFFFFFFULL && position + 8 <= fieldSize) {
                            entryUncompressed = oneios_store_read_u64_le(extra + extraOffset + position);
                            position += 8;
                        }
                        if (entryCompressed == 0xFFFFFFFFULL && position + 8 <= fieldSize) {
                            entryCompressed = oneios_store_read_u64_le(extra + extraOffset + position);
                            position += 8;
                        }
                        if (entryLocalOffset == 0xFFFFFFFFULL && position + 8 <= fieldSize) {
                            entryLocalOffset = oneios_store_read_u64_le(extra + extraOffset + position);
                            position += 8;
                        }
                        break;
                    }
                    extraOffset += fieldSize;
                }
            }
            found = 1;
            method = entryMethod;
            compressedSize = entryCompressed;
            uncompressedSize = entryUncompressed;
            localOffset = entryLocalOffset;
            foundNameLength = nameLength;
            break;
        }
        offset = nextOffset;
    }

    if (!found || (method != 0 && method != 8) || compressedSize == 0 || compressedSize > 4ULL * 1024 * 1024 ||
        uncompressedSize > 8ULL * 1024 * 1024 || localOffset >= fileSize)
        return nil;

    uint64_t fetchEnd = localOffset + 30 + foundNameLength + 1024 + compressedSize - 1;
    if (fetchEnd >= fileSize)
        fetchEnd = fileSize - 1;
    NSString *localRange = [NSString stringWithFormat:@"bytes=%llu-%llu", localOffset, fetchEnd];
    NSData *localData = oneios_store_fetch_http_range(url, localRange, NULL);
    if (!localData || localData.length < 30)
        return nil;

    const uint8_t *local = static_cast<const uint8_t *>(localData.bytes);
    if (oneios_store_read_u32_le(local) != 0x04034b50U)
        return nil;
    uint16_t localNameLength = oneios_store_read_u16_le(local + 26);
    uint16_t localExtraLength = oneios_store_read_u16_le(local + 28);
    uint64_t payloadRelative = 30ULL + localNameLength + localExtraLength;

    NSData *compressedData = nil;
    if (payloadRelative + compressedSize <= localData.length) {
        compressedData = [localData subdataWithRange:NSMakeRange(static_cast<NSUInteger>(payloadRelative),
                                                                 static_cast<NSUInteger>(compressedSize))];
    } else if (localOffset + payloadRelative + compressedSize <= fileSize) {
        NSString *payloadRange = [NSString stringWithFormat:@"bytes=%llu-%llu", localOffset + payloadRelative,
                                                            localOffset + payloadRelative + compressedSize - 1];
        compressedData = oneios_store_fetch_http_range(url, payloadRange, NULL);
    }
    if (!compressedData || compressedData.length < compressedSize)
        return nil;

    NSData *plistData = (method == 0)
                            ? compressedData
                            : oneios_store_inflate_raw_deflate(static_cast<const uint8_t *>(compressedData.bytes),
                                                               static_cast<size_t>(compressedSize),
                                                               static_cast<size_t>(uncompressedSize));
    if (!plistData)
        return nil;

    id plist = [NSPropertyListSerialization propertyListWithData:plistData options:0 format:NULL error:nil];
    if (![plist isKindOfClass:NSDictionary.class])
        return nil;
    id minimumOS = static_cast<NSDictionary *>(plist)[@"MinimumOSVersion"];
    if (!minimumOS || minimumOS == [NSNull null])
        return nil;
    NSString *minimumString = [[minimumOS description]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    return minimumString.length > 0 ? minimumString : nil;
}

static NSString *oneios_store_extract_song_min_os(NSDictionary *song)
{
    if (![song isKindOfClass:NSDictionary.class])
        return nil;
    NSDictionary *metadata = [song[@"metadata"] isKindOfClass:NSDictionary.class] ? song[@"metadata"] : nil;
    id metadataMin = metadata[@"minimumOsVersion"] ?: metadata[@"MinimumOSVersion"];
    if (metadataMin && metadataMin != [NSNull null]) {
        NSString *string = [[metadataMin description]
            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        oneios_os_version_t parsed;
        if (oneios_os_version_parse_c(string.UTF8String, &parsed))
            return string;
    }
    NSString *ipaUrl = [song[@"URL"] isKindOfClass:NSString.class] ? song[@"URL"] : nil;
    return oneios_store_fetch_ipa_min_os_version(ipaUrl);
}

static int oneios_store_song_list_valid(NSDictionary *dictionary)
{
    if (![dictionary isKindOfClass:NSDictionary.class])
        return 0;
    NSArray *songList = [dictionary[@"songList"] isKindOfClass:NSArray.class] ? dictionary[@"songList"] : nil;
    if (songList.count == 0 || ![songList[0] isKindOfClass:NSDictionary.class])
        return 0;
    NSString *url = [songList[0][@"URL"] isKindOfClass:NSString.class] ? songList[0][@"URL"] : nil;
    return url.length > 0;
}

static NSDictionary *oneios_store_fetch_volume_download(NSDictionary *context, NSString *externalVersionId,
                                                        NSData **rawDataOut)
{
    NSString *adamId = context[@"adamId"];
    NSString *guid = context[@"guid"];
    NSString *host = context[@"host"] ?: @"p11-buy.itunes.apple.com";
    NSString *query = context[@"query"] ?: @"";
    NSString *userAgent = context[@"userAgent"] ?: oneios_store_default_user_agent;
    NSDictionary *headers = context[@"headers"];

    if (adamId.length == 0 || guid.length == 0)
        return nil;

    NSString *urlString = [NSString
        stringWithFormat:@"https://%@/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct%@", host, query];
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url)
        return nil;

    NSMutableDictionary *bodyDictionary = [NSMutableDictionary
        dictionaryWithDictionary:@{ @"salableAdamId" : adamId, @"guid" : guid, @"creditDisplay" : @"" }];
    NSString *cleanVersion = oneios_store_clean_external_version(externalVersionId);
    if (cleanVersion.length > 0)
        bodyDictionary[@"externalVersionId"] = cleanVersion;

    NSData *body = [NSPropertyListSerialization dataWithPropertyList:bodyDictionary
                                                              format:NSPropertyListXMLFormat_v1_0
                                                             options:0
                                                               error:nil];
    if (body.length == 0)
        return nil;

    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = @"POST";
    request.HTTPBody = body;
    request.timeoutInterval = 15.0;

    if ([headers isKindOfClass:NSDictionary.class]) {
        for (NSString *key in headers) {
            if (![key isKindOfClass:NSString.class])
                continue;
            if (oneios_store_name_equals_case_insensitive_c(key.UTF8String, "Content-Length") ||
                oneios_store_name_equals_case_insensitive_c(key.UTF8String, "Content-Encoding") ||
                oneios_store_name_equals_case_insensitive_c(key.UTF8String, "X-Apple-ActionSignature") ||
                oneios_store_name_equals_case_insensitive_c(key.UTF8String, "Host")) {
                continue;
            }
            id value = headers[key];
            if ([value isKindOfClass:NSString.class])
                [request setValue:static_cast<NSString *>(value) forHTTPHeaderField:key];
        }
    }
    [request setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
    [request setValue:[NSString stringWithFormat:@"%lu", static_cast<unsigned long>(body.length)]
        forHTTPHeaderField:@"Content-Length"];
    [request setValue:userAgent forHTTPHeaderField:@"User-Agent"];

    NSHTTPURLResponse *response = nil;
    NSError *failure = nil;
    NSData *data = oneios_store_http_sync(request, 16.0, &response, &failure);
    oneios_signin_note_answer(@"store download", response, data, failure);
    if (!response || response.statusCode != 200 || data.length == 0)
        return nil;

    id object = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil];
    if (![object isKindOfClass:NSDictionary.class])
        return nil;
    if (rawDataOut)
        *rawDataOut = data;
    return static_cast<NSDictionary *>(object);
}

/* Bounded exponential + binary search across softwareVersionExternalIdentifiers for the
 * newest build whose MinimumOSVersion fits the guest (ios-redfin's
 * resolve_compatible_download). */
static int oneios_store_resolve_compatible_download(NSDictionary *context, NSDictionary *initialDictionary,
                                                    NSData *initialData, NSDictionary **outDictionary,
                                                    NSData **outData)
{
    if (!oneios_store_song_list_valid(initialDictionary))
        return 0;
    NSDictionary *song = initialDictionary[@"songList"][0];
    NSDictionary *metadata = [song[@"metadata"] isKindOfClass:NSDictionary.class] ? song[@"metadata"] : nil;
    NSString *adamId = context[@"adamId"] ?: [metadata[@"itemId"] description] ?:
                                         [song[@"songId"] description] ?: @"?";
    NSString *currentVersion = oneios_store_clean_external_version(metadata[@"softwareVersionExternalIdentifier"]) ?:
                               @"?";
    NSString *currentShort = [metadata[@"bundleShortVersionString"] description] ?: @"?";

    oneios_os_version_t deviceVersion = oneios_store_device_os_version();
    NSString *currentMinOS = oneios_store_extract_song_min_os(song);
    os_log(OS_LOG_DEFAULT,
           "OneiOSAppleID: compat check adamId=%{public}@ ver=%{public}@ (v%{public}@) minOS=%{public}@ "
           "device=%ld.%ld.%ld",
           adamId, currentVersion, currentShort, currentMinOS ?: @"?", deviceVersion.major, deviceVersion.minor,
           deviceVersion.patch);

    if (!currentMinOS || oneios_os_version_is_compatible_c(currentMinOS.UTF8String, deviceVersion))
        return 0; /* already compatible (or unreadable -> do not interfere) */

    NSArray *rawVersions = [metadata[@"softwareVersionExternalIdentifiers"] isKindOfClass:NSArray.class]
                                ? metadata[@"softwareVersionExternalIdentifiers"]
                                : nil;
    if (rawVersions.count < 2) {
        /* An explicit externalVersionId may omit the full version list: refetch unfiltered. */
        NSDictionary *unfiltered = oneios_store_fetch_volume_download(context, nil, NULL);
        if (oneios_store_song_list_valid(unfiltered)) {
            NSDictionary *unfilteredMetadata =
                [unfiltered[@"songList"][0][@"metadata"] isKindOfClass:NSDictionary.class]
                    ? unfiltered[@"songList"][0][@"metadata"]
                    : nil;
            if ([unfilteredMetadata[@"softwareVersionExternalIdentifiers"] isKindOfClass:NSArray.class])
                rawVersions = unfilteredMetadata[@"softwareVersionExternalIdentifiers"];
        }
    }
    if (rawVersions.count < 2) {
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: compat adamId=%{public}@ has no older externalVersionIds", adamId);
        return 0;
    }

    NSMutableArray<NSString *> *versions = [NSMutableArray arrayWithCapacity:rawVersions.count];
    NSMutableSet<NSString *> *seen = [NSMutableSet setWithCapacity:rawVersions.count];
    for (id version in rawVersions) {
        NSString *cleaned = oneios_store_clean_external_version(version);
        if (cleaned && ![seen containsObject:cleaned]) {
            [seen addObject:cleaned];
            [versions addObject:cleaned];
        }
    }
    if (versions.count < 2)
        return 0;

    NSString *latestVersion = versions.lastObject;
    NSString *cacheKey = [NSString stringWithFormat:@"%@:%@@%ld.%ld.%ld", adamId, latestVersion, deviceVersion.major,
                                                    deviceVersion.minor, deviceVersion.patch];
    NSString *cachedVersion = oneios_store_compat_cache_get(cacheKey);
    if (cachedVersion.length > 0) {
        NSData *cachedData = nil;
        NSDictionary *cachedDictionary = oneios_store_fetch_volume_download(context, cachedVersion, &cachedData);
        if (oneios_store_song_list_valid(cachedDictionary)) {
            NSString *cachedMinOS = oneios_store_extract_song_min_os(cachedDictionary[@"songList"][0]);
            if (cachedMinOS && oneios_os_version_is_compatible_c(cachedMinOS.UTF8String, deviceVersion)) {
                os_log(OS_LOG_DEFAULT,
                       "OneiOSAppleID: compat cache hit adamId=%{public}@ extVrsId=%{public}@ minOS=%{public}@",
                       adamId, cachedVersion, cachedMinOS);
                if (outDictionary)
                    *outDictionary = cachedDictionary;
                if (outData)
                    *outData = cachedData;
                return 1;
            }
        }
    }

    NSInteger currentIndex = static_cast<NSInteger>(versions.count) - 1;
    NSUInteger foundCurrent = [versions indexOfObject:currentVersion];
    if (foundCurrent != NSNotFound)
        currentIndex = static_cast<NSInteger>(foundCurrent);
    if (currentIndex <= 0)
        return 0;

    const int kMaxProbes = 16;
    int probes = 0;
    NSInteger high = currentIndex; /* known incompatible */
    NSInteger low = -1;            /* highest known compatible */
    NSDictionary *bestDictionary = nil;
    NSData *bestData = nil;
    NSString *bestMinOS = nil;
    NSString *bestVersion = nil;
    NSString *bestShort = nil;
    NSMutableIndexSet *dead = [NSMutableIndexSet indexSet];

    /* Phase A: exponential backward search from the known-incompatible index. */
    NSInteger step = 1;
    while (high > 0 && probes < kMaxProbes) {
        NSInteger index = (high > step) ? (high - step) : 0;
        while (index > 0 && [dead containsIndex:static_cast<NSUInteger>(index)])
            --index;
        if ([dead containsIndex:static_cast<NSUInteger>(index)])
            break;

        NSString *versionId = versions[static_cast<NSUInteger>(index)];
        ++probes;
        NSData *probeData = nil;
        NSDictionary *probeDictionary = oneios_store_fetch_volume_download(context, versionId, &probeData);
        NSString *probeMinOS =
            oneios_store_song_list_valid(probeDictionary) ? oneios_store_extract_song_min_os(probeDictionary[@"songList"][0]) : nil;

        if (!probeMinOS) {
            [dead addIndex:static_cast<NSUInteger>(index)];
            if (index == 0)
                break;
            step = (step < 4) ? (step + 1) : (step * 2);
            continue;
        }
        if (oneios_os_version_is_compatible_c(probeMinOS.UTF8String, deviceVersion)) {
            low = index;
            bestDictionary = probeDictionary;
            bestData = probeData;
            bestMinOS = probeMinOS;
            bestVersion = versionId;
            NSDictionary *probeMetadata =
                [probeDictionary[@"songList"][0][@"metadata"] isKindOfClass:NSDictionary.class]
                    ? probeDictionary[@"songList"][0][@"metadata"]
                    : nil;
            bestShort = [probeMetadata[@"bundleShortVersionString"] description] ?: @"?";
            break;
        }
        high = index;
        if (index == 0)
            break;
        step *= 2;
    }

    /* Phase B: binary search in (low, high) for the newest compatible build. */
    while (low >= 0 && low + 1 < high && probes < kMaxProbes) {
        NSInteger middle = low + (high - low) / 2;
        if ([dead containsIndex:static_cast<NSUInteger>(middle)]) {
            NSInteger alternative = -1;
            for (NSInteger delta = 1; delta < (high - low); ++delta) {
                if (middle + delta < high && ![dead containsIndex:static_cast<NSUInteger>(middle + delta)]) {
                    alternative = middle + delta;
                    break;
                }
                if (middle - delta > low && ![dead containsIndex:static_cast<NSUInteger>(middle - delta)]) {
                    alternative = middle - delta;
                    break;
                }
            }
            if (alternative < 0)
                break;
            middle = alternative;
        }

        NSString *versionId = versions[static_cast<NSUInteger>(middle)];
        ++probes;
        NSData *probeData = nil;
        NSDictionary *probeDictionary = oneios_store_fetch_volume_download(context, versionId, &probeData);
        NSString *probeMinOS =
            oneios_store_song_list_valid(probeDictionary) ? oneios_store_extract_song_min_os(probeDictionary[@"songList"][0]) : nil;

        if (!probeMinOS) {
            [dead addIndex:static_cast<NSUInteger>(middle)];
            continue;
        }
        if (oneios_os_version_is_compatible_c(probeMinOS.UTF8String, deviceVersion)) {
            low = middle;
            bestDictionary = probeDictionary;
            bestData = probeData;
            bestMinOS = probeMinOS;
            bestVersion = versionId;
            NSDictionary *probeMetadata =
                [probeDictionary[@"songList"][0][@"metadata"] isKindOfClass:NSDictionary.class]
                    ? probeDictionary[@"songList"][0][@"metadata"]
                    : nil;
            bestShort = [probeMetadata[@"bundleShortVersionString"] description] ?: @"?";
        } else {
            high = middle;
        }
    }

    if (bestDictionary && bestData && bestVersion) {
        oneios_store_compat_cache_set(cacheKey, bestVersion);
        os_log(OS_LOG_DEFAULT,
               "OneiOSAppleID: resolved compatible adamId=%{public}@ extVrsId=%{public}@ (v%{public}@ "
               "minOS=%{public}@, probes=%d, replaced=%{public}@)",
               adamId, bestVersion, bestShort ?: @"?", bestMinOS ?: @"?", probes, currentVersion);
        if (outDictionary)
            *outDictionary = bestDictionary;
        if (outData)
            *outData = bestData;
        return 1;
    }

    os_log(OS_LOG_DEFAULT, "OneiOSAppleID: no iOS %ld.%ld.%ld-compatible build found for adamId=%{public}@ (probes=%d)",
           deviceVersion.major, deviceVersion.minor, deviceVersion.patch, adamId, probes);
    (void)initialData;
    return 0;
}

/* --- SSV FairPlay SAP signing -> loopback sapd (the Apple ID sign-in gap) --- */
static BOOL oneios_allow_native_mescal_fallback(void)
{
    return oneios_appleid_allow_native_mescal_fallback_c(getenv("ONEIOS_ALLOW_NATIVE_MESCAL_FALLBACK")) != 0;
}

static id oneios_ssv_signature_with_data(id self, SEL selector, id data, NSError *__autoreleasing *error)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id, NSError *__autoreleasing *)>(oneios_original_ssv_signature_with_data);
    if (![data isKindOfClass:NSData.class] || static_cast<NSData *>(data).length == 0)
        return original(self, selector, data, error);
    NSUInteger inputLength = static_cast<NSData *>(data).length;
    NSError *sapdError = nil;
    NSData *signature = oneios_sapd_sign_sync(static_cast<NSData *>(data), &sapdError);
    if (signature.length > 0) {
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: SSVFairPlaySAPSession signatureWithData %lu B -> sapd %lu B",
               static_cast<unsigned long>(inputLength), static_cast<unsigned long>(signature.length));
        if (error)
            *error = nil;
        return signature;
    }
    if (!oneios_allow_native_mescal_fallback()) {
        os_log_error(OS_LOG_DEFAULT,
                     "OneiOSAppleID: SSVFairPlaySAPSession signatureWithData %lu B -> sapd unavailable (%{public}@), "
                     "failing closed",
                     static_cast<unsigned long>(inputLength), sapdError);
        if (error)
            *error = sapdError;
        return nil;
    }
    os_log_error(OS_LOG_DEFAULT,
                 "OneiOSAppleID: SSVFairPlaySAPSession signatureWithData %lu B -> sapd unavailable (%{public}@), "
                 "falling back to native signing",
                 static_cast<unsigned long>(inputLength), sapdError);
    return original(self, selector, data, error);
}

static void oneios_ssv_sign_data_completion(id self, SEL selector, id data,
                                            void (^completionBlock)(NSData *, NSError *))
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, void (^)(NSData *, NSError *))>(
        oneios_original_ssv_sign_data_completion);
    if (![data isKindOfClass:NSData.class] || static_cast<NSData *>(data).length == 0 || !completionBlock) {
        original(self, selector, data, completionBlock);
        return;
    }
    NSUInteger inputLength = static_cast<NSData *>(data).length;
    oneios_sapd_sign_async(static_cast<NSData *>(data), 20.0, ^(NSData *signature, NSError *error) {
        if (signature.length > 0) {
            os_log(OS_LOG_DEFAULT, "OneiOSAppleID: SSVFairPlaySAPSession signData(async) %lu B -> sapd %lu B",
                   static_cast<unsigned long>(inputLength), static_cast<unsigned long>(signature.length));
            completionBlock(signature, nil);
            return;
        }
        if (!oneios_allow_native_mescal_fallback()) {
            os_log_error(OS_LOG_DEFAULT,
                         "OneiOSAppleID: SSVFairPlaySAPSession signData(async) %lu B -> sapd unavailable "
                         "(%{public}@), failing closed",
                         static_cast<unsigned long>(inputLength), error);
            completionBlock(nil, error);
            return;
        }
        os_log_error(OS_LOG_DEFAULT,
                     "OneiOSAppleID: SSVFairPlaySAPSession signData(async) %lu B -> sapd unavailable (%{public}@), "
                     "falling back to native signing",
                     static_cast<unsigned long>(inputLength), error);
        original(self, selector, data, completionBlock);
    });
}

/* --- Private Access Token (PAT) 30 s stall bypass for AMSMediaTokenService --- */
static id oneios_pat_get(id self, SEL selector, id challenge)
{
    Class cls = objc_getClass("AMSPromise");
    if (cls) {
        NSError *err = [NSError errorWithDomain:@"AMSErrorDomain"
                                           code:12
                                       userInfo:@{NSLocalizedDescriptionKey : @"PAT unavailable"}];
        id promise = reinterpret_cast<id (*)(id, SEL, id)>(objc_msgSend)(cls, sel_registerName("promiseWithError:"), err);
        if (promise)
            return promise;
    }
    auto original = reinterpret_cast<id (*)(id, SEL, id)>(oneios_original_pat_get);
    return original ? original(self, selector, challenge) : nil;
}

static id oneios_pat_ids(id self, SEL selector)
{
    (void)self;
    (void)selector;
    return nil;
}

static id oneios_pat_chals(id self, SEL selector)
{
    (void)self;
    (void)selector;
    return nil;
}

/* What a purchase or a download carries is written down: only whether each part is there, never its value. */
static void oneios_store_note_sent(NSString *what, NSURLRequest *request, NSString *guid)
{
    oneios_signin_note([NSString
        stringWithFormat:@"%@: sent to %@ (token %d, account %d, cookies %d, store machine %d, GUID %d)", what,
                         request.URL.path, [request valueForHTTPHeaderField:@"X-Token"].length > 0,
                         [request valueForHTTPHeaderField:@"X-Dsid"].length > 0,
                         [request valueForHTTPHeaderField:@"Cookie"].length > 0,
                         [request valueForHTTPHeaderField:@"X-Apple-AMD"].length > 0, guid.length > 0]);
}

/* An app's purchase goes to the address Configurator uses (ipatool). */
static void oneios_store_prepare_purchase(NSMutableURLRequest *request, NSDictionary *body)
{
    NSString *address = request.URL.absoluteString;
    if (body && !body[@"offerName"] && [address containsString:@"/MZBuy.woa/wa/buyProduct"])
        request.URL = [NSURL URLWithString:[address stringByReplacingOccurrencesOfString:@"/MZBuy.woa/"
                                                                              withString:@"/MZFinance.woa/"]];
    oneios_store_note_sent(@"store purchase", request, [body[@"guid"] description]);
}

/* --- One consistent store User-Agent, with the opt-in STDRDL download rewrite --- */
static id oneios_maybe_rewrite_store_request(id request)
{
    if (![request isKindOfClass:NSURLRequest.class])
        return request;
    NSURLRequest *originalRequest = static_cast<NSURLRequest *>(request);
    NSString *host = originalRequest.URL.host;
    NSString *path = originalRequest.URL.path;

    BOOL isBuy = [host isEqualToString:@"buy.itunes.apple.com"] || [host hasSuffix:@"-buy.itunes.apple.com"] ||
                 [path containsString:@"buyProduct"] || [path containsString:@"volumeStoreDownloadProduct"];
    BOOL wantsUserAgent = isBuy ||
                          [host isEqualToString:@"pd.itunes.apple.com"] ||
                          [host isEqualToString:@"entitlements.itunes.apple.com"] ||
                          [host isEqualToString:@"ts.itunes.apple.com"] ||
                          ([host isEqualToString:@"auth.itunes.apple.com"] && [path hasPrefix:@"/auth/v1/native"]);
    BOOL isConfirmBuy = [host isEqualToString:@"buylite.itunes.apple.com"] &&
                        oneios_store_is_confirm_buy_c(path.UTF8String);
    if ((!wantsUserAgent && !isConfirmBuy) || oneios_store_is_account_wizard_c(path.UTF8String))
        return request;
    NSString *userAgent = oneios_store_user_agent();

    NSDictionary *body = oneios_store_request_body(originalRequest);
    NSString *adamId = body ? [body[@"salableAdamId"] description] : nil;
    NSString *guid = body ? [body[@"guid"] description] ?: oneios_store_device_guid() : nil;
    NSString *pricingParameters = body ? [body[@"pricingParameters"] description] : nil;
    if (isConfirmBuy && !body)
        oneios_signin_note([NSString stringWithFormat:@"store purchase: confirmBuy not understood (%@, %lu bytes)",
                                                      [originalRequest valueForHTTPHeaderField:@"Content-Type"],
                                                      static_cast<unsigned long>(originalRequest.HTTPBody.length)]);

    /* Opt-in (ONEIOS_STORE_DOWNLOAD=1): STDRDL buyProduct -> volumeStoreDownloadProduct without
     * the unprovisioned fairplayd.H2 kbsync, appExtVrsId forwarded as externalVersionId. */
    if (oneios_store_download_enabled() &&
        oneios_store_should_rewrite_stdrdl_c(path.UTF8String, pricingParameters.UTF8String, adamId.UTF8String,
                                             guid.UTF8String)) {
        NSString *externalVersionId = oneios_store_clean_external_version(body[@"appExtVrsId"]);
        NSString *query = originalRequest.URL.query.length
                              ? [NSString stringWithFormat:@"?%@", originalRequest.URL.query]
                              : [NSString stringWithFormat:@"?guid=%@", guid];
        NSString *urlString = [NSString
            stringWithFormat:@"https://%@/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct%@",
                             oneios_store_buy_host(originalRequest), query];
        NSMutableDictionary *newBody = [NSMutableDictionary
            dictionaryWithDictionary:@{ @"salableAdamId" : adamId, @"guid" : guid, @"creditDisplay" : @"" }];
        if (externalVersionId.length > 0)
            newBody[@"externalVersionId"] = externalVersionId;
        NSData *newBodyData = [NSPropertyListSerialization dataWithPropertyList:newBody
                                                                         format:NSPropertyListXMLFormat_v1_0
                                                                        options:0
                                                                          error:nil];
        if (newBodyData.length > 0) {
            NSMutableURLRequest *rewritten = [request isKindOfClass:NSMutableURLRequest.class]
                                                ? static_cast<NSMutableURLRequest *>(request)
                                                : [originalRequest mutableCopy];
            rewritten.URL = [NSURL URLWithString:urlString];
            rewritten.HTTPBody = newBodyData;
            [rewritten setValue:nil forHTTPHeaderField:@"X-Apple-ActionSignature"];
            [rewritten setValue:nil forHTTPHeaderField:@"Content-Encoding"];
            [rewritten setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
            [rewritten setValue:[NSString stringWithFormat:@"%lu", static_cast<unsigned long>(newBodyData.length)]
                  forHTTPHeaderField:@"Content-Length"];
            [rewritten setValue:userAgent forHTTPHeaderField:@"User-Agent"];
            NSMutableDictionary *context = [oneios_store_context_for_request(rewritten, body, userAgent) mutableCopy];
            context[@"guid"] = guid;
            objc_setAssociatedObject(rewritten, &oneios_store_context_key, [context copy],
                                     OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: rewrote STDRDL buyProduct -> volumeStoreDownloadProduct adamId=%{public}@ "
                   "extVrsId=%{public}@",
                   adamId, externalVersionId ?: @"(auto)");
            oneios_store_note_sent(@"store download", rewritten, guid);
            return rewritten;
        }
    }
    if (isConfirmBuy)
        return request;

    NSMutableURLRequest *rewritten = [request isKindOfClass:NSMutableURLRequest.class]
                                       ? static_cast<NSMutableURLRequest *>(request)
                                       : [originalRequest mutableCopy];
    [rewritten setValue:userAgent forHTTPHeaderField:@"User-Agent"];
    if (oneios_store_is_auth_native_c(originalRequest.HTTPMethod.UTF8String, host.UTF8String, path.UTF8String)) {
        [rewritten setValue:nil forHTTPHeaderField:@"X-Apple-I-MD-LU"];
        oneios_signin_note([NSString stringWithFormat:@"store sign-in: sent as Configurator (store machine %d, store GUID %d)",
                                                      [rewritten valueForHTTPHeaderField:@"X-Apple-AMD"].length > 0,
                                                      oneios_store_guid_known()]);
    }
    if ([path containsString:@"buyProduct"])
        oneios_store_prepare_purchase(rewritten, body);
    if (oneios_store_download_enabled() && body &&
        ([path containsString:@"buyProduct"] || [path containsString:@"volumeStoreDownloadProduct"])) {
        objc_setAssociatedObject(rewritten, &oneios_store_context_key,
                                 oneios_store_context_for_request(rewritten, body, userAgent),
                                 OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return rewritten;
}

static void oneios_store_attach_context(id task, id request)
{
    if (!task || !request)
        return;
    NSDictionary *context = objc_getAssociatedObject(request, &oneios_store_context_key);
    if (context)
        objc_setAssociatedObject(task, &oneios_store_context_key, context, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

/* The signpostID is passed through unchanged. The method's own width varies by build (`I` on iOS 27.2.1,
 * `Q` on earlier ones), and this replacement reads it as the widest one: on arm64 an integer argument
 * arrives in a register whose low 32 bits are the value a 32-bit parameter carries, and the original reads
 * those same low bits back, so a narrower declared width does not change what the caller sees. The hook
 * never uses the value itself. */
static id oneios_ams_data_task_signpost(id self, SEL selector, id request, unsigned long long signpostID,
                                        id completionHandler)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id, unsigned long long, id)>(oneios_original_ams_data_task_signpost);
    id rewritten = oneios_maybe_rewrite_store_request(request);
    id task = original(self, selector, rewritten, signpostID, completionHandler);
    oneios_store_attach_context(task, rewritten);
    return task;
}

static id oneios_ams_data_task_completion(id self, SEL selector, id request, id completionHandler)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id, id)>(oneios_original_ams_data_task_completion);
    id rewritten = oneios_maybe_rewrite_store_request(request);
    id task = original(self, selector, rewritten, completionHandler);
    oneios_store_attach_context(task, rewritten);
    return task;
}

static id oneios_ams_data_task(id self, SEL selector, id request)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id)>(oneios_original_ams_data_task);
    id rewritten = oneios_maybe_rewrite_store_request(request);
    id task = original(self, selector, rewritten);
    oneios_store_attach_context(task, rewritten);
    return task;
}

/* iOS 27.3 (24C69) makes every AMS task here: the three methods above end in this one, and the request promises, which
 * the store sign-in uses, call only this one. A request that was already rewritten above stays as it is. */
static void oneios_ams_create_data_task(id self, SEL selector, id request, unsigned long long signpostID, id activity,
                                        id creationHandler, id completionHandler)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, unsigned long long, id, id, id)>(
        oneios_original_ams_create_data_task);
    if (oneios_store_signin_refuse(request, completionHandler))
        return;
    id rewritten = oneios_maybe_rewrite_store_request(request);
    /* The task only exists later, in this handler. It gets what the purchase was for, which the answer needs. */
    void (^created)(id, void *) = creationHandler;
    void (^attach)(id, void *) = ^(id task, void *rest) {
        oneios_store_attach_context(task, rewritten);
        if (created)
            created(task, rest);
    };
    original(self, selector, rewritten, signpostID, activity, attach,
             oneios_store_signin_completion(self, rewritten, completionHandler));
}

/* --- Storefront suffix normalization (,13, ,32 and ,34 -> ,29) --- */
static void oneios_ac_set_storefront(id self, SEL selector, id storefront)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id)>(oneios_original_ac_set_storefront);
    original(self, selector, oneios_store_normalized_storefront(storefront));
}

static void oneios_ac_set_storefront_media_type(id self, SEL selector, id storefront, id mediaType)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, id)>(oneios_original_ac_set_storefront_media_type);
    original(self, selector, oneios_store_normalized_storefront(storefront), mediaType);
}

static id oneios_http_value_for_header_field(id self, SEL selector, id field)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id)>(oneios_original_http_value_for_header_field);
    id value = original(self, selector, field);
    if ([field isKindOfClass:NSString.class] &&
        oneios_store_header_is_store_front_c(static_cast<NSString *>(field).UTF8String) &&
        [self isKindOfClass:NSHTTPURLResponse.class]) {
        NSHTTPURLResponse *response = static_cast<NSHTTPURLResponse *>(self);
        if (oneios_store_host_is_itunes_c(response.URL.host.UTF8String))
            return oneios_store_normalized_storefront(value);
    }
    return value;
}

static id oneios_http_all_header_fields(id self, SEL selector)
{
    auto original = reinterpret_cast<id (*)(id, SEL)>(oneios_original_http_all_header_fields);
    id headers = original(self, selector);
    if (![headers isKindOfClass:NSDictionary.class] || ![self isKindOfClass:NSHTTPURLResponse.class])
        return headers;
    NSHTTPURLResponse *response = static_cast<NSHTTPURLResponse *>(self);
    if (!oneios_store_host_is_itunes_c(response.URL.host.UTF8String))
        return headers;
    NSDictionary *dictionary = static_cast<NSDictionary *>(headers);
    for (NSString *key in dictionary) {
        if ([key isKindOfClass:NSString.class] && oneios_store_header_is_store_front_c(key.UTF8String) &&
            [dictionary[key] isKindOfClass:NSString.class]) {
            return oneios_store_normalized_headers(dictionary);
        }
    }
    return headers;
}

/* --- APSR reverse-push disable (kills a 30 s IDS timeout on buyProduct) --- */
static double oneios_reverse_push_sampling_percentage(id self, SEL selector, id task)
{
    (void)self;
    (void)selector;
    (void)task;
    return 0.0;
}

/* 1 is "disabled by caller" to -[AMSURLSession shouldEnableReversePushForTask:]'s switch (iOS 27.3, 24C69). 0 only means
 * that the caller did not say, and the sampling then turned it on. */
static long long oneios_reverse_push_type(id self, SEL selector)
{
    (void)self;
    (void)selector;
    return 1;
}

/* --- Store download path (AMSURLProtocolHandler), gated behind ONEIOS_STORE_DOWNLOAD=1 --- */
static int oneios_store_status_is_zero(NSDictionary *dictionary)
{
    id status = dictionary[@"status"];
    if (!status || status == [NSNull null])
        return 0;
    if ([status isKindOfClass:NSNumber.class])
        return [static_cast<NSNumber *>(status) integerValue] == 0;
    if ([status isKindOfClass:NSString.class])
        return [static_cast<NSString *>(status) isEqualToString:@"0"];
    return 0;
}

/* What iOS gets for a purchase or a download the store answered with `decoded`: that, or the download it leads to. */
static id oneios_store_finish_answer(id decoded, id mutableData, id taskObject)
{
    if (!oneios_store_download_enabled())
        return decoded;

    NSURLSessionTask *task =
        [taskObject isKindOfClass:NSURLSessionTask.class] ? static_cast<NSURLSessionTask *>(taskObject) : nil;
    if (!task)
        return decoded;
    NSHTTPURLResponse *response = [task.response isKindOfClass:NSHTTPURLResponse.class]
                                      ? static_cast<NSHTTPURLResponse *>(task.response)
                                      : nil;
    if (!response)
        return decoded;

    NSString *host = response.URL.host;
    NSString *path = response.URL.path;
    BOOL isBuyProduct = [path containsString:@"buyProduct"];
    BOOL isVolumeDownload = [path containsString:@"volumeStoreDownloadProduct"];
    if ((!isBuyProduct && !isVolumeDownload) || !oneios_store_host_is_itunes_c(host.UTF8String))
        return decoded;
    oneios_signin_note_answer(isBuyProduct ? @"store purchase" : @"store download", response, mutableData, nil);
    if (response.statusCode != 200 || ![decoded isKindOfClass:NSDictionary.class])
        return decoded;
    NSDictionary *dictionary = static_cast<NSDictionary *>(decoded);

    NSURLRequest *currentRequest = task.currentRequest ?: task.originalRequest;

    NSDictionary *context = objc_getAssociatedObject(task, &oneios_store_context_key);
    if (!context && currentRequest) {
        context = oneios_store_context_for_request(currentRequest, oneios_store_request_body(currentRequest),
                                                   oneios_store_user_agent());
    }
    if (!context)
        return decoded;

    /* Overlay the freshest wire headers from the task's current request. */
    if (currentRequest.allHTTPHeaderFields.count > 0) {
        NSMutableDictionary *updated = [context mutableCopy];
        NSMutableDictionary *headers = [context[@"headers"] isKindOfClass:NSDictionary.class]
                                           ? [context[@"headers"] mutableCopy]
                                           : [NSMutableDictionary dictionary];
        [headers addEntriesFromDictionary:currentRequest.allHTTPHeaderFields];
        updated[@"headers"] = [headers copy];
        context = [updated copy];
    }

    /* Case A: STDQ free-app purchase succeeded (status=0, no dialog/failure, empty songList)
     * -> auto-issue volumeStoreDownloadProduct and return the populated songList. */
    if (isBuyProduct &&
        oneios_store_should_auto_download_stdq_c([context[@"isIAP"] boolValue] ? 1 : 0,
                                                 oneios_store_status_is_zero(dictionary),
                                                 dictionary[@"dialog"] != nil, dictionary[@"failureType"] != nil,
                                                 oneios_store_song_list_valid(dictionary),
                                                 [context[@"pricingParameters"] UTF8String])) {
        NSString *adamId = context[@"adamId"];
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: STDQ status=0 empty songList adamId=%{public}@ -> auto "
                               "volumeStoreDownloadProduct",
               adamId);
        NSDictionary *volumeDictionary = nil;
        NSData *volumeData = nil;
        const useconds_t autoDelays[3] = {0, 500000, 1000000};
        for (int attempt = 0; attempt < 3; ++attempt) {
            if (autoDelays[attempt] > 0)
                usleep(autoDelays[attempt]);
            NSData *data = nil;
            NSDictionary *candidate = oneios_store_fetch_volume_download(context, context[@"appExtVrsId"], &data);
            if (oneios_store_song_list_valid(candidate)) {
                volumeDictionary = candidate;
                volumeData = data;
                break;
            }
            id failureType = [candidate isKindOfClass:NSDictionary.class] ? candidate[@"failureType"] : nil;
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: STDQ auto-download attempt %d adamId=%{public}@ no songList (failureType=%{public}@)",
                   attempt + 1, adamId, failureType ?: @"nil");
            if (failureType && ![[failureType description] isEqualToString:@"9610"])
                break;
        }
        if (volumeDictionary && volumeData) {
            NSDictionary *finalDictionary = volumeDictionary;
            NSDictionary *compatDictionary = nil;
            NSData *compatData = nil;
            if (oneios_store_resolve_compatible_download(context, volumeDictionary, volumeData, &compatDictionary,
                                                         &compatData))
                finalDictionary = compatDictionary;
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: STDQ auto-download injected songList (count=%lu) adamId=%{public}@",
                   static_cast<unsigned long>([finalDictionary[@"songList"] isKindOfClass:NSArray.class]
                                                  ? static_cast<NSArray *>(finalDictionary[@"songList"]).count
                                                  : 0),
                   adamId);
            return finalDictionary;
        }
        return decoded;
    }

    /* Case B: volumeStoreDownloadProduct returned a songList -> ensure a guest-compatible
     * MinimumOSVersion build. */
    if (isVolumeDownload && oneios_store_song_list_valid(dictionary)) {
        NSData *originalData = [mutableData isKindOfClass:NSData.class] ? static_cast<NSData *>(mutableData) : nil;
        NSDictionary *compatDictionary = nil;
        NSData *compatData = nil;
        if (oneios_store_resolve_compatible_download(context, dictionary, originalData, &compatDictionary,
                                                     &compatData))
            return compatDictionary;
    }

    /* Case C: volumeStoreDownloadProduct transient failureType=5002 -> bounded retry with
     * short backoff and the full session headers. */
    if (isVolumeDownload && !oneios_store_song_list_valid(dictionary) && dictionary[@"failureType"] &&
        oneios_store_failure_type_is_transient_c([[dictionary[@"failureType"] description] UTF8String])) {
        NSString *adamId = context[@"adamId"] ?: @"?";
        const useconds_t retryDelays[3] = {500000, 1200000, 2000000};
        for (int attempt = 0; attempt < 3; ++attempt) {
            usleep(retryDelays[attempt]);
            NSData *retryData = nil;
            NSDictionary *retry = oneios_store_fetch_volume_download(context, context[@"appExtVrsId"], &retryData);
            id failureType = [retry isKindOfClass:NSDictionary.class] ? retry[@"failureType"] : nil;
            NSUInteger songCount = [retry[@"songList"] isKindOfClass:NSArray.class]
                                       ? static_cast<NSArray *>(retry[@"songList"]).count
                                       : 0;
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: volumeStoreDownloadProduct 5002 retry %d/3 adamId=%{public}@ -> songs=%lu "
                   "failureType=%{public}@",
                   attempt + 1, adamId, static_cast<unsigned long>(songCount), failureType ?: @"nil");
            if (oneios_store_song_list_valid(retry)) {
                NSDictionary *finalDictionary = retry;
                NSDictionary *compatDictionary = nil;
                NSData *compatData = nil;
                if (oneios_store_resolve_compatible_download(context, retry, retryData, &compatDictionary,
                                                             &compatData))
                    finalDictionary = compatDictionary;
                return finalDictionary;
            }
            if (failureType &&
                !oneios_store_failure_type_is_transient_c([[failureType description] UTF8String]))
                break;
        }
    }

    return decoded;
}

static id oneios_store_protocol_decode(id self, SEL selector, id mutableData, id taskObject,
                                       NSError *__autoreleasing *error)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id, id, NSError *__autoreleasing *)>(
        oneios_original_store_protocol_decode);
    id decoded = original(self, selector, mutableData, taskObject, error);
    return !decoded || (error && *error != nil) ? decoded : oneios_store_finish_answer(decoded, mutableData, taskObject);
}

/* iOS 27.3 (24C69) reads every answer here; the method above is for handlers that replace it. */
static void oneios_store_protocol_decode_async(id self, SEL selector, id mutableData, id taskObject,
                                               void (^completion)(id decoded, NSError *error))
{
    auto original =
        reinterpret_cast<void (*)(id, SEL, id, id, id)>(oneios_original_store_protocol_decode_async);
    if (!completion) {
        original(self, selector, mutableData, taskObject, nil);
        return;
    }
    original(self, selector, mutableData, taskObject, ^(id decoded, NSError *error) {
        completion(!decoded || error ? decoded : oneios_store_finish_answer(decoded, mutableData, taskObject), error);
    });
}

// One hook of an activator, tried whatever the others did. A selector whose ABI this build does not have must
// not keep the remaining hooks of the same activator from being installed: iOS 27.2.1 (24B156) changed three of
// them, and the old chain (the next hook only when the previous one succeeded) left the rest unhooked after the
// first refusal. The activator reports the first refusal; every hook that fits is installed.
static BOOL oneios_try_hook(BOOL *allOk, NSError **first, Class target, const char *selectorName,
                            const char *expectedRet, const char *const *expectedArgs, unsigned argCount,
                            IMP replacement, IMP *originalOut, BOOL *hookedFlag, NSString *label)
{
    NSError *one = nil;
    BOOL hooked = oneios_replace_method(target, selectorName, expectedRet, expectedArgs, argCount, replacement,
                                        originalOut, hookedFlag, label, &one);
    if (!hooked) {
        *allOk = NO;
        if (*first == nil)
            *first = one;
    }
    return hooked;
}

BOOL oneios_appleid_activate_store_signing(Class ssvFairPlaySAPSession, NSError **error)
{
    if (!ssvFairPlaySAPSession)
        return YES;
    static const char *const kSignatureArgs[] = {"@", ":", "@", "^@"};
    static const char *const kCompletionArgs[] = {"@", ":", "@", "@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    oneios_try_hook(&ok, &first, ssvFairPlaySAPSession, "signatureWithData:error:", "@", kSignatureArgs,
                    sizeof(kSignatureArgs) / sizeof(kSignatureArgs[0]),
                    reinterpret_cast<IMP>(oneios_ssv_signature_with_data), &oneios_original_ssv_signature_with_data,
                    &oneios_ssv_signature_with_data_hooked, @"-[SSVFairPlaySAPSession signatureWithData:error:]");
    oneios_try_hook(&ok, &first, ssvFairPlaySAPSession, "signData:completionBlock:", "v", kCompletionArgs,
                    sizeof(kCompletionArgs) / sizeof(kCompletionArgs[0]),
                    reinterpret_cast<IMP>(oneios_ssv_sign_data_completion), &oneios_original_ssv_sign_data_completion,
                    &oneios_ssv_sign_data_completion_hooked, @"-[SSVFairPlaySAPSession signData:completionBlock:]");
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

BOOL oneios_appleid_activate_store_user_agent(Class amsURLSession, NSError **error)
{
    if (!amsURLSession)
        return YES;
    static const char *const kDataTaskArgs[] = {"@", ":", "@"};
    static const char *const kDataTaskCompletionArgs[] = {"@", ":", "@", "@"};
    static const char *const kDataTaskSignpostArgs[] = {"@", ":", "@", "INT", "@"};
    static const char *const kCreateTaskArgs[] = {"@", ":", "@", "INT", "@", "@", "@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    oneios_try_hook(&ok, &first, amsURLSession, "dataTaskWithRequest:signpostID:completionHandler:", "@",
                    kDataTaskSignpostArgs, sizeof(kDataTaskSignpostArgs) / sizeof(kDataTaskSignpostArgs[0]),
                    reinterpret_cast<IMP>(oneios_ams_data_task_signpost), &oneios_original_ams_data_task_signpost,
                    &oneios_ams_data_task_signpost_hooked,
                    @"-[AMSURLSession dataTaskWithRequest:signpostID:completionHandler:]");
    oneios_try_hook(&ok, &first, amsURLSession, "dataTaskWithRequest:completionHandler:", "@",
                    kDataTaskCompletionArgs, sizeof(kDataTaskCompletionArgs) / sizeof(kDataTaskCompletionArgs[0]),
                    reinterpret_cast<IMP>(oneios_ams_data_task_completion), &oneios_original_ams_data_task_completion,
                    &oneios_ams_data_task_completion_hooked,
                    @"-[AMSURLSession dataTaskWithRequest:completionHandler:]");
    oneios_try_hook(&ok, &first, amsURLSession, "dataTaskWithRequest:", "@", kDataTaskArgs,
                    sizeof(kDataTaskArgs) / sizeof(kDataTaskArgs[0]), reinterpret_cast<IMP>(oneios_ams_data_task),
                    &oneios_original_ams_data_task, &oneios_ams_data_task_hooked,
                    @"-[AMSURLSession dataTaskWithRequest:]");
    oneios_try_hook(&ok, &first, amsURLSession,
                    "createDataTaskWithRequest:signpostID:activity:dataTaskCreationCompletionHandler:"
                    "requestCompletionHandler:",
                    "v", kCreateTaskArgs, sizeof(kCreateTaskArgs) / sizeof(kCreateTaskArgs[0]),
                    reinterpret_cast<IMP>(oneios_ams_create_data_task), &oneios_original_ams_create_data_task,
                    &oneios_ams_create_data_task_hooked, @"-[AMSURLSession createDataTaskWithRequest:signpostID:...]");
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

BOOL oneios_appleid_activate_storefront(Class account, Class httpURLResponse, NSError **error)
{
    if (!account && !httpURLResponse)
        return YES;
    static const char *const kSetterArgs[] = {"@", ":", "@"};
    static const char *const kSetterMediaArgs[] = {"@", ":", "@", "@"};
    static const char *const kGetterArgs[] = {"@", ":"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    if (account) {
        ok = oneios_replace_method(account, "ams_setStorefront:forMediaType:", "v", kSetterMediaArgs,
                                   sizeof(kSetterMediaArgs) / sizeof(kSetterMediaArgs[0]),
                                   reinterpret_cast<IMP>(oneios_ac_set_storefront_media_type),
                                   &oneios_original_ac_set_storefront_media_type,
                                   &oneios_ac_set_storefront_media_type_hooked,
                                   @"-[ACAccount ams_setStorefront:forMediaType:]", error);
        if (ok) {
            ok = oneios_replace_method(account, "ams_setStorefront:", "v", kSetterArgs,
                                       sizeof(kSetterArgs) / sizeof(kSetterArgs[0]),
                                       reinterpret_cast<IMP>(oneios_ac_set_storefront),
                                       &oneios_original_ac_set_storefront, &oneios_ac_set_storefront_hooked,
                                       @"-[ACAccount ams_setStorefront:]", error);
        }
    }
    if (ok && httpURLResponse) {
        ok = oneios_replace_method(httpURLResponse, "valueForHTTPHeaderField:", "@", kSetterArgs,
                                   sizeof(kSetterArgs) / sizeof(kSetterArgs[0]),
                                   reinterpret_cast<IMP>(oneios_http_value_for_header_field),
                                   &oneios_original_http_value_for_header_field,
                                   &oneios_http_value_for_header_field_hooked,
                                   @"-[NSHTTPURLResponse valueForHTTPHeaderField:]", error);
        if (ok) {
            ok = oneios_replace_method(httpURLResponse, "allHeaderFields", "@", kGetterArgs,
                                       sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                                       reinterpret_cast<IMP>(oneios_http_all_header_fields),
                                       &oneios_original_http_all_header_fields,
                                       &oneios_http_all_header_fields_hooked,
                                       @"-[NSHTTPURLResponse allHeaderFields]", error);
        }
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    return ok;
}

BOOL oneios_appleid_activate_reverse_push(Class purchaseProtocolHandler, Class urlRequestProperties, NSError **error)
{
    if (!purchaseProtocolHandler && !urlRequestProperties)
        return YES;
    static const char *const kGetterArgs[] = {"@", ":"};
    /* +[AMSPurchaseProtocolHandler reversePushSamplingPercentageForTask:] is a class method with the task
     * argument: (Class self, SEL _cmd, id task). The 2-argument getter table made it "Unexpected ABI" on
     * iOS 27.2.1 (24B156), where the method really carries three arguments. */
    static const char *const kTaskArgs[] = {"@", ":", "@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    /* iOS 27.3 (24C69) returns a promise here instead of a number; the type below is enough there. */
    Method sampling = purchaseProtocolHandler
                          ? class_getClassMethod(purchaseProtocolHandler, NSSelectorFromString(@"reversePushSamplingPercentageForTask:"))
                          : NULL;
    const char *samplingTypes = sampling ? method_getTypeEncoding(sampling) : NULL;
    if (samplingTypes && samplingTypes[0] == 'd') {
        oneios_try_hook(&ok, &first, object_getClass(purchaseProtocolHandler),
                        "reversePushSamplingPercentageForTask:", "d", kTaskArgs,
                        sizeof(kTaskArgs) / sizeof(kTaskArgs[0]),
                        reinterpret_cast<IMP>(oneios_reverse_push_sampling_percentage),
                        &oneios_original_reverse_push_sampling_percentage,
                        &oneios_reverse_push_sampling_percentage_hooked,
                        @"+[AMSPurchaseProtocolHandler reversePushSamplingPercentageForTask:]");
    }
    if (urlRequestProperties) {
        oneios_try_hook(&ok, &first, urlRequestProperties, "reversePushType", "q", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_reverse_push_type), &oneios_original_reverse_push_type,
                        &oneios_reverse_push_type_hooked, @"-[AMSURLRequestProperties reversePushType]");
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

BOOL oneios_appleid_activate_pat_bypass(Class mediaTokenService, Class bagProperties, NSError **error)
{
    if (!oneios_appleid_pat_bypass_enabled_c(getenv("ONEIOS_NO_PAT_BYPASS")))
        return YES;
    if (!mediaTokenService && !bagProperties)
        return YES;
    static const char *const kGetterArgs[] = {"@", ":"};
    static const char *const kChallengeArgs[] = {"@", ":", "@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    if (mediaTokenService) {
        oneios_try_hook(&ok, &first, mediaTokenService, "getPrivateAccessToken:", "@", kChallengeArgs,
                        sizeof(kChallengeArgs) / sizeof(kChallengeArgs[0]), reinterpret_cast<IMP>(oneios_pat_get),
                        &oneios_original_pat_get, &oneios_pat_get_hooked,
                        @"-[AMSMediaTokenService getPrivateAccessToken:]");
    }
    if (bagProperties) {
        oneios_try_hook(&ok, &first, bagProperties, "anonymousRateLimitingClientIds", "@", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]), reinterpret_cast<IMP>(oneios_pat_ids),
                        &oneios_original_pat_ids, &oneios_pat_ids_hooked,
                        @"-[AMSMediaTokenServiceBagProperties anonymousRateLimitingClientIds]");
        oneios_try_hook(&ok, &first, bagProperties, "anonymousRateLimitingClientChallenges", "@", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]), reinterpret_cast<IMP>(oneios_pat_chals),
                        &oneios_original_pat_chals, &oneios_pat_chals_hooked,
                        @"-[AMSMediaTokenServiceBagProperties anonymousRateLimitingClientChallenges]");
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

BOOL oneios_appleid_activate_store_download(Class amsURLProtocolHandler, NSError **error)
{
    /* Opt-in until the purchase/download flow is phone-proven on OneiOS. */
    if (!oneios_store_download_enabled())
        return YES;
    if (!amsURLProtocolHandler)
        return YES;
    static const char *const kDecodeArgs[] = {"@", ":", "@", "@", "^@"};
    static const char *const kDecodeAsyncArgs[] = {"@", ":", "@", "@", "@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    oneios_try_hook(&ok, &first, amsURLProtocolHandler, "decodeMutableData:task:error:", "@", kDecodeArgs,
                    sizeof(kDecodeArgs) / sizeof(kDecodeArgs[0]), reinterpret_cast<IMP>(oneios_store_protocol_decode),
                    &oneios_original_store_protocol_decode, &oneios_store_protocol_decode_hooked,
                    @"-[AMSURLProtocolHandler decodeMutableData:task:error:]");
    oneios_try_hook(&ok, &first, amsURLProtocolHandler, "decodeMutableData:task:completionHandler:", "v",
                    kDecodeAsyncArgs, sizeof(kDecodeAsyncArgs) / sizeof(kDecodeAsyncArgs[0]),
                    reinterpret_cast<IMP>(oneios_store_protocol_decode_async),
                    &oneios_original_store_protocol_decode_async, &oneios_store_protocol_decode_async_hooked,
                    @"-[AMSURLProtocolHandler decodeMutableData:task:completionHandler:]");
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

#if ONEIOS_APPLEID_TEST
void oneios_appleid_reset_for_test(void)
{
    os_unfair_lock_lock(&oneios_appleid_lock);
    oneios_original_acd_add = NULL;
    oneios_original_acd_update = NULL;
    oneios_original_acd_mgr_add = NULL;
    oneios_original_acd_mgr_set = NULL;
    oneios_original_array_for_key = NULL;
    oneios_original_bag_value = NULL;
    oneios_bag_value_class = Nil;
    oneios_failing_bag_value_class = Nil;
    oneios_frozen_bag_value_imp = NULL;
    [oneios_refused_hooks removeAllObjects];
    oneios_acd_add_hooked = NO;
    oneios_acd_update_hooked = NO;
    oneios_acd_mgr_add_hooked = NO;
    oneios_acd_mgr_set_hooked = NO;
    oneios_bag_array_hooked = NO;
    oneios_bag_value_hooked = NO;
    oneios_fairplay_agent_hooked = NO;
    oneios_original_ssv_signature_with_data = NULL;
    oneios_original_ssv_sign_data_completion = NULL;
    oneios_original_ams_data_task_signpost = NULL;
    oneios_original_ams_data_task_completion = NULL;
    oneios_original_ams_data_task = NULL;
    oneios_original_ams_create_data_task = NULL;
    oneios_original_ac_set_storefront = NULL;
    oneios_original_ac_set_storefront_media_type = NULL;
    oneios_original_http_value_for_header_field = NULL;
    oneios_original_http_all_header_fields = NULL;
    oneios_original_reverse_push_sampling_percentage = NULL;
    oneios_original_reverse_push_type = NULL;
    oneios_original_pat_get = NULL;
    oneios_original_pat_ids = NULL;
    oneios_original_pat_chals = NULL;
    oneios_original_store_protocol_decode = NULL;
    oneios_original_store_protocol_decode_async = NULL;
    oneios_ssv_signature_with_data_hooked = NO;
    oneios_ssv_sign_data_completion_hooked = NO;
    oneios_ams_data_task_signpost_hooked = NO;
    oneios_ams_data_task_completion_hooked = NO;
    oneios_ams_data_task_hooked = NO;
    oneios_ams_create_data_task_hooked = NO;
    oneios_ac_set_storefront_hooked = NO;
    oneios_ac_set_storefront_media_type_hooked = NO;
    oneios_http_value_for_header_field_hooked = NO;
    oneios_http_all_header_fields_hooked = NO;
    oneios_reverse_push_sampling_percentage_hooked = NO;
    oneios_reverse_push_type_hooked = NO;
    oneios_pat_get_hooked = NO;
    oneios_pat_ids_hooked = NO;
    oneios_pat_chals_hooked = NO;
    oneios_store_protocol_decode_hooked = NO;
    oneios_store_protocol_decode_async_hooked = NO;
    os_unfair_lock_lock(&oneios_store_compat_cache_lock);
    oneios_store_compat_cache = nil;
    os_unfair_lock_unlock(&oneios_store_compat_cache_lock);
    os_unfair_lock_unlock(&oneios_appleid_lock);
}
#else
/*
 * Probe whether OneiOS's hosted kernel FairPlayIOKit bridge (0118) is active.
 * Mirrors tools/sapd/fairplay_serve.c so this dylib stays decoupled from IOKit at link time.
 */
static BOOL oneios_kernel_has_fairplay_bridge(void)
{
    typedef void *(*matching_fn_t)(const char *);
    typedef mach_port_t (*get_service_fn_t)(mach_port_t, void *);
    typedef kern_return_t (*obj_release_fn_t)(mach_port_t);

    void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
    if (!iokit)
        return NO;
    auto fnMatching = reinterpret_cast<matching_fn_t>(dlsym(iokit, "IOServiceMatching"));
    auto fnGet = reinterpret_cast<get_service_fn_t>(dlsym(iokit, "IOServiceGetMatchingService"));
    auto fnRelease = reinterpret_cast<obj_release_fn_t>(dlsym(iokit, "IOObjectRelease"));
    if (!fnMatching || !fnGet || !fnRelease)
        return NO;

    static const char *const kDrivers[] = {"com_apple_driver_FairPlayIOKit", "AvpFairPlayDriver"};
    for (size_t i = 0; i < sizeof(kDrivers) / sizeof(kDrivers[0]); ++i) {
        void *match = fnMatching(kDrivers[i]);
        if (match) {
            mach_port_t svc = fnGet(MACH_PORT_NULL, match);
            if (MACH_PORT_VALID(svc)) {
                (void)fnRelease(svc);
                return YES;
            }
        }
    }
    return NO;
}

static OSStatus oneios_sec_item_add(CFDictionaryRef attributes, CFTypeRef *result)
{
    if (oneios_active_roles & kOneiOSAppleIDRoleKeychain) {
        CFDictionaryRef fixed = oneios_appleid_downgrade_keychain_attributes(attributes);
        if (fixed) {
            OSStatus status = SecItemAdd(fixed, result);
            CFRelease(fixed);
            return status;
        }
    }
    return SecItemAdd(attributes, result);
}

static OSStatus oneios_sec_item_update(CFDictionaryRef query, CFDictionaryRef attributesToUpdate)
{
    if (oneios_active_roles & kOneiOSAppleIDRoleKeychain) {
        CFDictionaryRef fixed = oneios_appleid_downgrade_keychain_attributes(attributesToUpdate);
        if (fixed) {
            OSStatus status = SecItemUpdate(query, fixed);
            CFRelease(fixed);
            return status;
        }
    }
    return SecItemUpdate(query, attributesToUpdate);
}

__attribute__((used)) static const struct {
    const void *replacement;
    const void *original;
} oneios_sec_interpose[] __attribute__((section("__DATA,__interpose"))) = {
    {reinterpret_cast<const void *>(oneios_sec_item_add), reinterpret_cast<const void *>(SecItemAdd)},
    {reinterpret_cast<const void *>(oneios_sec_item_update), reinterpret_cast<const void *>(SecItemUpdate)},
};

/* ============================================================================
 * AuthKit Anisette-v3 provider relay + Type-2 store AMD, over a hardened no-poll
 * loopback HTTP client. Ported on top of this bridge from
 * UniXNU/AppleAuthStore@ceacc01 (compat/AppleAuthStoreCompat.mm, SPDX MIT).
 *
 * The on-device provider is oneios-anisetted on 127.0.0.1:6969 (ONEIOS_ANISETTE_URL);
 * Type-2 store AMD comes from ONEIOS_AMD_URL (default <base>/store). Loopback-only is
 * enforced: a non-loopback URL is refused unless ONEIOS_ANISETTE_ALLOW_REMOTE=1.
 * ============================================================================ */

static pthread_mutex_t oneios_ani_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static oneios_provider_backoffs_t oneios_ani_cb;
static __thread int oneios_in_anisette_fetch = 0;

static BOOL oneios_is_main_thread(void)
{
    return (pthread_main_np() != 0) || [NSThread isMainThread];
}

static int oneios_anisette_allow_remote(void)
{
    const char *env = getenv("ONEIOS_ANISETTE_ALLOW_REMOTE");
    return (env && !strcmp(env, "1")) ? 1 : 0;
}

/* The configured, loopback-enforced Anisette base URL (no trailing slash), or nil when refused. */
static NSString *oneios_anisette_base_url(void)
{
    static NSString *url;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *env = getenv("ONEIOS_ANISETTE_URL");
        NSString *raw = (env && env[0] != '\0') ? [NSString stringWithUTF8String:env] : @"http://127.0.0.1:6969";
        const char *cstr = raw.UTF8String;
        if (cstr && oneios_anisette_url_allowed(cstr, oneios_anisette_allow_remote())) {
            url = [raw hasSuffix:@"/"] ? [raw substringToIndex:raw.length - 1] : raw;
        } else {
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: refusing non-loopback Anisette URL %{public}@ "
                   "(set ONEIOS_ANISETTE_ALLOW_REMOTE=1 to override)",
                   raw);
            url = nil;
        }
    });
    return url;
}

static NSString *oneios_amd_url(void)
{
    static NSString *url;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *env = getenv("ONEIOS_AMD_URL");
        if (env && env[0] != '\0') {
            NSString *raw = [NSString stringWithUTF8String:env];
            const char *cstr = raw.UTF8String;
            url = (cstr && oneios_anisette_url_allowed(cstr, oneios_anisette_allow_remote())) ? raw : nil;
        } else {
            NSString *base = oneios_anisette_base_url();
            url = base ? [base stringByAppendingString:@"/store"] : nil;
        }
    });
    return url;
}

static void oneios_set_sock_timeout_ms(int fd, int optname, int64_t ms)
{
    struct timeval tv;
    long sec = 0;
    int usec = 0;
    rw_sock_timeval_from_ms(ms, &sec, &usec);
    tv.tv_sec = sec;
    tv.tv_usec = usec;
    (void)setsockopt(fd, SOL_SOCKET, optname, &tv, sizeof(tv));
}

static void oneios_configure_loopback_socket(int fd, int connect_ms, int io_ms)
{
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
#ifdef TCP_CONNECTIONTIMEOUT
    int conn_sec = rw_loopback_connect_timeout_sec(connect_ms);
    (void)setsockopt(fd, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, &conn_sec, sizeof(conn_sec));
#endif
    int snd_ms = (connect_ms > 0 && (io_ms <= 0 || connect_ms < io_ms)) ? connect_ms : io_ms;
    oneios_set_sock_timeout_ms(fd, SO_SNDTIMEO, snd_ms > 0 ? snd_ms : 250);
    oneios_set_sock_timeout_ms(fd, SO_RCVTIMEO, io_ms > 0 ? io_ms : 250);
}

/*
 * Direct POSIX TCP HTTP/1.1 client for loopback (127.0.0.1 / localhost) endpoints.
 * Never touches NSURLSession / dispatch_semaphore_wait (so no trap=-36 / 0x8BADF00D main-thread
 * stalls), and uses blocking sockets + TCP_CONNECTIONTIMEOUT + SO_SNDTIMEO/SO_RCVTIMEO with ZERO
 * poll()/select() syscalls, because strict iOS Autobox profiles (akd denies SYS_poll=230) would
 * otherwise kill the request. Both attempts share one monotonic deadline (250 ms on the main
 * thread, see rw_sync_http_loopback_timeout_ms).
 */
static NSData *oneios_loopback_http_request(uint16_t port, const char *path, NSString *method,
                                            NSDictionary<NSString *, NSString *> *hdrs, NSData *reqBody, int connect_ms,
                                            int64_t deadline_ms, size_t max_body, long *status_out, int *connect_err_out)
{
    if (status_out)
        *status_out = 0;
    if (connect_err_out)
        *connect_err_out = 0;
    int64_t remaining_ms = deadline_ms - oneios_monotonic_ms();
    if (port == 0u || path == NULL || path[0] != '/' || remaining_ms <= 0 || max_body == 0u)
        return nil;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return nil;
    oneios_configure_loopback_socket(fd, connect_ms > 0 ? connect_ms : 100, (int)remaining_ms);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_len = sizeof(sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rc;
    do {
        rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    } while (rc < 0 && errno == EINTR && oneios_monotonic_ms() < deadline_ms);
    if (rc != 0) {
        if (connect_err_out)
            *connect_err_out = errno;
        close(fd);
        return nil;
    }

    NSString *mstr = (method != nil && method.length > 0) ? method : @"GET";
    NSMutableString *reqHdr = [NSMutableString
        stringWithFormat:@"%@ %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n", mstr, path, (unsigned)port];
    for (id k in hdrs) {
        if (![k isKindOfClass:[NSString class]])
            continue;
        NSString *ks = (NSString *)k;
        if ([ks caseInsensitiveCompare:@"Host"] == NSOrderedSame ||
            [ks caseInsensitiveCompare:@"Connection"] == NSOrderedSame ||
            [ks caseInsensitiveCompare:@"Content-Length"] == NSOrderedSame)
            continue;
        id v = hdrs[ks];
        if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0)
            [reqHdr appendFormat:@"%@: %@\r\n", ks, (NSString *)v];
    }
    if (reqBody.length > 0 || [mstr isEqualToString:@"POST"] || [mstr isEqualToString:@"PUT"])
        [reqHdr appendFormat:@"Content-Length: %lu\r\n", (unsigned long)reqBody.length];
    [reqHdr appendString:@"\r\n"];

    NSData *hdrData = [reqHdr dataUsingEncoding:NSUTF8StringEncoding];
    if (hdrData.length == 0) {
        close(fd);
        return nil;
    }
    __block int send_fd = fd;
    __block int64_t send_deadline = deadline_ms;
    BOOL (^send_buf)(const uint8_t *, size_t) = ^BOOL(const uint8_t *buf, size_t len) {
        size_t sent = 0u;
        while (sent < len) {
            int64_t rem = send_deadline - oneios_monotonic_ms();
            if (rem <= 0LL)
                return NO;
            oneios_set_sock_timeout_ms(send_fd, SO_SNDTIMEO, rem);
            ssize_t nw = send(send_fd, buf + sent, len - sent, 0);
            if (nw > 0) {
                sent += (size_t)nw;
                continue;
            }
            if (nw < 0 && errno == EINTR)
                continue;
            return NO;
        }
        return YES;
    };
    if (!send_buf((const uint8_t *)hdrData.bytes, hdrData.length) ||
        (reqBody.length > 0 && !send_buf((const uint8_t *)reqBody.bytes, reqBody.length))) {
        close(fd);
        return nil;
    }

    size_t raw_cap = max_body + 16384u;
    NSMutableData *raw = [NSMutableData dataWithCapacity:4096u];
    uint8_t chunk[4096];
    size_t hdr_end = 0u;
    BOOL parsed_hdr = NO;
    BOOL is_chunked = NO;
    BOOL has_cl = NO;
    size_t expected_cl = 0u;

    for (;;) {
        int64_t rem = deadline_ms - oneios_monotonic_ms();
        if (rem <= 0LL) {
            close(fd);
            return nil;
        }
        oneios_set_sock_timeout_ms(fd, SO_RCVTIMEO, rem);
        ssize_t nr = recv(fd, chunk, sizeof(chunk), 0);
        if (nr < 0 && errno == EINTR)
            continue;
        if (nr < 0) {
            close(fd);
            return nil;
        }
        if (nr == 0)
            break;
        if (raw.length + (size_t)nr > raw_cap) {
            close(fd);
            return nil;
        }
        [raw appendBytes:chunk length:(size_t)nr];
        if (!parsed_hdr && oneios_http_find_hdr_end((const char *)raw.bytes, raw.length, &hdr_end)) {
            parsed_hdr = YES;
            NSString *hs = [[NSString alloc] initWithBytes:raw.bytes
                                                    length:(hdr_end >= 4u ? hdr_end - 4u : hdr_end)
                                                  encoding:NSISOLatin1StringEncoding];
            if (hs != nil) {
                NSString *low = hs.lowercaseString;
                if ([low containsString:@"transfer-encoding: chunked"]) {
                    is_chunked = YES;
                } else {
                    const char *cs = low.UTF8String;
                    const char *p = cs ? strstr(cs, "content-length:") : NULL;
                    if (p != NULL) {
                        p += 15;
                        while (*p == ' ' || *p == '\t')
                            p++;
                        if (*p >= '0' && *p <= '9') {
                            unsigned long long v = strtoull(p, NULL, 10);
                            if (v <= max_body) {
                                has_cl = YES;
                                expected_cl = (size_t)v;
                            }
                        }
                    }
                }
            }
        }
        if (parsed_hdr && has_cl && !is_chunked && raw.length >= hdr_end + expected_cl)
            break;
    }
    close(fd);

    if (!parsed_hdr || hdr_end < 4u)
        return nil;
    const char *bytes = (const char *)raw.bytes;
    long code = 0;
    if (!oneios_http_parse_status_line(bytes, hdr_end - 4u, &code))
        return nil;
    if (status_out)
        *status_out = code;
    const uint8_t *bptr = (const uint8_t *)(bytes + hdr_end);
    size_t blen = raw.length - hdr_end;
    if (is_chunked) {
        size_t cap = (blen <= max_body) ? blen : max_body;
        uint8_t *dec = (uint8_t *)malloc(cap > 0u ? cap : 1u);
        if (dec == NULL)
            return nil;
        size_t out_len = 0u;
        BOOL ok = oneios_http_decode_chunked(bptr, blen, dec, cap, &out_len) ? YES : NO;
        NSData *out = (ok && out_len > 0u && out_len <= max_body) ? [NSData dataWithBytes:dec length:out_len] : nil;
        free(dec);
        return out;
    }
    if (has_cl && blen > expected_cl)
        blen = expected_cl;
    return (blen > 0u && blen <= max_body) ? [NSData dataWithBytes:bptr length:blen] : nil;
}

/*
 * GET a JSON body from the configured provider. Loopback URLs go through the no-poll POSIX client
 * (main thread capped at 250 ms, background at up to 12 s). A non-loopback URL is only reached when
 * ONEIOS_ANISETTE_ALLOW_REMOTE=1 is set, and then only off the main thread, via a bounded
 * NSURLSession sync (never on the main thread, to avoid the watchdog).
 */
static NSDictionary *oneios_provider_get_json(NSString *urlStr, oneios_provider_endpoint_t endpoint)
{
    if (urlStr == nil)
        return nil;
    if (oneios_in_anisette_fetch > 0)
        return nil;
    int64_t now_ms = oneios_monotonic_ms();
    pthread_mutex_lock(&oneios_ani_cb_mu);
    BOOL cbOpen = oneios_backoff_is_open(&oneios_ani_cb, endpoint, now_ms) ? YES : NO;
    pthread_mutex_unlock(&oneios_ani_cb_mu);
    if (cbOpen)
        return nil;

    const char *urlc = urlStr.UTF8String;
    BOOL is_main = oneios_is_main_thread();
    BOOL is_loopback = (urlc && oneios_anisette_is_loopback_url(urlc)) ? YES : NO;
    if (!is_loopback && is_main)
        return nil; /* never block the main thread on a remote request */

    long status = 0;
    NSData *respData = nil;
    oneios_in_anisette_fetch++;
    if (is_loopback) {
        char host[64] = "";
        char path[512] = "";
        uint16_t port = 0u;
        if (oneios_anisette_parse_http_endpoint(urlc, host, sizeof(host), &port, path, sizeof(path))) {
            int64_t deadline_ms = oneios_monotonic_ms() + rw_sync_http_loopback_timeout_ms(12, is_main);
            int conn_ms = is_main ? 80 : 1000;
            auto request = [&](int *connect_error) {
                return oneios_loopback_http_request(port, path, @"GET",
                                                    @{@"User-Agent": @"OneiOSAnisette/1.0",
                                                      @"Accept": @"application/json"},
                                                    nil, conn_ms, deadline_ms, 65536u, &status, connect_error);
            };
            int connect_error = 0;
            respData = request(&connect_error);
            if (oneios_anisette_should_retry_connect(is_main, connect_error, deadline_ms - oneios_monotonic_ms())) {
                usleep(ONEIOS_CONNECT_RETRY_MS * 1000);
                respData = request(NULL);
            }
        }
    } else {
        int64_t eff = oneios_sync_effective_timeout_sec(12, is_main);
        if (eff > 0) {
            NSURL *url = [NSURL URLWithString:urlStr];
            NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
            req.HTTPMethod = @"GET";
            req.timeoutInterval = (NSTimeInterval)eff;
            [req setValue:@"OneiOSAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
            [req setValue:@"application/json" forHTTPHeaderField:@"Accept"];
            NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
            cfg.timeoutIntervalForRequest = (NSTimeInterval)eff;
            cfg.timeoutIntervalForResource = (NSTimeInterval)eff;
            NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg];
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            __block NSData *body = nil;
            __block long st = 0;
            NSURLSessionDataTask *task = [session
                dataTaskWithRequest:req
                  completionHandler:^(NSData *b, NSURLResponse *resp, NSError *err) {
                      (void)err;
                      if ([resp isKindOfClass:[NSHTTPURLResponse class]])
                          st = (long)((NSHTTPURLResponse *)resp).statusCode;
                      body = (b.length > 0 && b.length <= 65536u) ? [b copy] : nil;
                      dispatch_semaphore_signal(sem);
                  }];
            [task resume];
            if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, eff * NSEC_PER_SEC)) == 0) {
                respData = body;
                status = st;
            } else {
                [task cancel];
            }
        }
    }
    oneios_in_anisette_fetch--;

    pthread_mutex_lock(&oneios_ani_cb_mu);
    oneios_backoff_record_result(&oneios_ani_cb, endpoint, status, oneios_monotonic_ms());
    pthread_mutex_unlock(&oneios_ani_cb_mu);
    if (status != 200 || respData == nil)
        return nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
    return [parsed isKindOfClass:[NSDictionary class]] ? (NSDictionary *)parsed : nil;
}

/* UniXNU/AppleAuthStore #10 (6721554, MIT). Keep the two device fields together.
 * Never cache a one-time header or export a private provider key. Reuse the normal
 * provider lookup so the AuthKit delegate does no I/O on its completion queue. */
static os_unfair_lock oneios_web_identity_lock = OS_UNFAIR_LOCK_INIT;
static NSDictionary<NSString *, NSString *> *oneios_web_identity;
static int64_t oneios_web_identity_until;

static BOOL oneios_web_field(NSString *value)
{
    return [value isKindOfClass:[NSString class]] &&
           oneios_icloud_field_c(value.UTF8String, [value lengthOfBytesUsingEncoding:NSUTF8StringEncoding]);
}

static void oneios_remember_web_identity(NSDictionary *provider)
{
    NSString *client = provider[@"X-Redwood-GSA-Client-Info"];
    NSString *device = provider[@"X-Redwood-GSA-Device-Id"];
    NSDictionary *fields = nil;
    if (oneios_web_field(client) && oneios_web_field(device)) {
        fields = @{@"X-MMe-Client-Info": client, @"X-Mme-Device-Id": device,
                   @"X-Apple-I-Provisioning-Device-Id": device};
    }
    int64_t until = oneios_monotonic_ms() + 30000;
    os_unfair_lock_lock(&oneios_web_identity_lock);
    oneios_web_identity = fields;
    oneios_web_identity_until = until;
    os_unfair_lock_unlock(&oneios_web_identity_lock);
}

/* Type-1 GrandSlam Anisette headers from the provider (X-Apple-I-MD*, ...). */
static NSDictionary *oneios_fetch_anisette_headers(void)
{
    NSString *base = oneios_anisette_base_url();
    if (base == nil)
        return nil;
    NSDictionary *dict = oneios_provider_get_json([base stringByAppendingString:@"/"], ONEIOS_PROVIDER_ACCOUNT);
    id otp = dict[@"X-Apple-I-MD"];
    id mid = dict[@"X-Apple-I-MD-M"];
    BOOL valid = [otp isKindOfClass:[NSString class]] && [(NSString *)otp length] > 0 &&
                 [mid isKindOfClass:[NSString class]] && [(NSString *)mid length] > 0;
    if (oneios_active_signin_compat)
        oneios_remember_web_identity(valid ? dict : nil);
    if (!valid)
        return nil;
    NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:12];
    static NSString *const kCopyKeys[] = {@"X-Apple-I-MD",      @"X-Apple-I-MD-M",     @"X-Apple-I-MD-RINFO",
                                          @"X-Apple-I-MD-LU",   @"X-Apple-I-SRL-NO",   @"X-Apple-I-Client-Time",
                                          @"X-Apple-I-TimeZone", @"X-Apple-Locale",    @"X-Mme-Device-Id"};
    for (size_t i = 0; i < sizeof(kCopyKeys) / sizeof(kCopyKeys[0]); i++) {
        id v = dict[kCopyKeys[i]];
        if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0)
            out[kCopyKeys[i]] = v;
        else if ([v isKindOfClass:[NSNumber class]])
            out[kCopyKeys[i]] = [(NSNumber *)v stringValue];
    }
    if (out[@"X-Apple-I-MD-RINFO"] == nil)
        out[@"X-Apple-I-MD-RINFO"] =
            [NSString stringWithFormat:@"%llu", (unsigned long long)ONEIOS_ANISETTE_DEFAULT_RINFO];
    return out;
}

/* Type-2 store AMD headers (X-Apple-AMD, X-Apple-AMD-M) from ONEIOS_AMD_URL. */
static NSDictionary *oneios_fetch_store_amd_headers(void)
{
    NSString *amd = oneios_amd_url();
    if (amd == nil)
        return oneios_fetch_anisette_headers();
    NSDictionary *dict = oneios_provider_get_json(amd, ONEIOS_PROVIDER_STORE);
    if (dict == nil)
        return nil;
    id otp = dict[@"X-Apple-AMD"];
    id mid = dict[@"X-Apple-AMD-M"];
    if (![otp isKindOfClass:[NSString class]] || [(NSString *)otp length] == 0 ||
        ![mid isKindOfClass:[NSString class]] || [(NSString *)mid length] == 0)
        return nil;
    return @{@"X-Apple-AMD": otp, @"X-Apple-AMD-M": mid};
}

/*
 * ARC-safe objc_msgSend wrappers for dynamically looked-up AuthKit classes (+alloc / -init /
 * -initWithDictionary:). Plain `id (*)(id, SEL)` casts lie to ARC: alloc/init return a +1 retained
 * object and init consumes its receiver, so omitting NS_RETURNS_RETAINED / ns_consumed leaks or
 * over-releases under -fobjc-arc.
 */
typedef NS_RETURNS_RETAINED id (*oneios_msg_alloc_t)(id, SEL);
typedef NS_RETURNS_RETAINED id (*oneios_msg_init_t)(__attribute__((ns_consumed)) id, SEL);
typedef NS_RETURNS_RETAINED id (*oneios_msg_init1_t)(__attribute__((ns_consumed)) id, SEL, id);

static id oneios_build_ak_anisette_data(NSDictionary *hdrs)
{
    if (hdrs == nil)
        return nil;
    Class cls = objc_getClass("AKAnisetteData");
    if (cls == Nil)
        return nil;
    id allocObj = ((oneios_msg_alloc_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
    id data = allocObj != nil ? ((oneios_msg_init_t)objc_msgSend)(allocObj, sel_registerName("init")) : nil;
    if (data == nil)
        return nil;
    NSString *mid = hdrs[@"X-Apple-I-MD-M"];
    NSString *otp = hdrs[@"X-Apple-I-MD"];
    NSString *rinfoStr = hdrs[@"X-Apple-I-MD-RINFO"];
    uint64_t rinfo = oneios_anisette_parse_rinfo(rinfoStr != nil ? rinfoStr.UTF8String : NULL);
    ((void (*)(id, SEL, id))objc_msgSend)(data, sel_registerName("setMachineID:"), mid);
    ((void (*)(id, SEL, id))objc_msgSend)(data, sel_registerName("setOneTimePassword:"), otp);
    ((void (*)(id, SEL, uint64_t))objc_msgSend)(data, sel_registerName("setRoutingInfo:"), rinfo);
    return data;
}

static id oneios_build_ak_attestation_data(NSDictionary *hdrs)
{
    if (hdrs == nil)
        return nil;
    Class cls = objc_getClass("AKAttestationData");
    if (cls == Nil)
        return nil;
    NSMutableDictionary *attDict = [NSMutableDictionary dictionaryWithCapacity:4];
    static NSString *const kAttKeys[] = {@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO",
                                         @"X-Apple-I-MD-LU"};
    for (size_t i = 0; i < sizeof(kAttKeys) / sizeof(kAttKeys[0]); i++) {
        id v = hdrs[kAttKeys[i]];
        if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0)
            attDict[kAttKeys[i]] = v;
    }
    if (attDict[@"X-Apple-I-MD"] == nil || attDict[@"X-Apple-I-MD-M"] == nil)
        return nil;
    id allocObj = ((oneios_msg_alloc_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
    return allocObj != nil
               ? ((oneios_msg_init1_t)objc_msgSend)(allocObj, sel_registerName("initWithDictionary:"), attDict)
               : nil;
}

static id oneios_build_ak_baa_attestation_data(NSDictionary *hdrs)
{
    id akd = oneios_build_ak_anisette_data(hdrs);
    if (akd == nil)
        return nil;
    Class cls = objc_getClass("AKBAAAttestationData");
    if (cls == Nil)
        return nil;
    id allocObj = ((oneios_msg_alloc_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
    id baa = allocObj != nil ? ((oneios_msg_init_t)objc_msgSend)(allocObj, sel_registerName("init")) : nil;
    if (baa == nil)
        return nil;
    SEL updSel = sel_registerName("updateFromAnisetteData:");
    if ([baa respondsToSelector:updSel]) {
        ((void (*)(id, SEL, id))objc_msgSend)(baa, updSel, akd);
    } else {
        NSString *mid = hdrs[@"X-Apple-I-MD-M"];
        NSString *otp = hdrs[@"X-Apple-I-MD"];
        NSString *rinfoStr = hdrs[@"X-Apple-I-MD-RINFO"];
        uint64_t rinfo = oneios_anisette_parse_rinfo(rinfoStr != nil ? rinfoStr.UTF8String : NULL);
        ((void (*)(id, SEL, id))objc_msgSend)(baa, sel_registerName("setMachineID:"), mid);
        ((void (*)(id, SEL, id))objc_msgSend)(baa, sel_registerName("setOneTimePassword:"), otp);
        ((void (*)(id, SEL, uint64_t))objc_msgSend)(baa, sel_registerName("setRoutingInfo:"), rinfo);
    }
    SEL exclSel = sel_registerName("setClientOrHostExcludesBAA:");
    if ([baa respondsToSelector:exclSel])
        ((void (*)(id, SEL, BOOL))objc_msgSend)(baa, exclSel, YES);
    return baa;
}

/* AKAppleIDServerResourceLoadDelegate signs first. Never treat failure as
 * success, change the callback queue, or add device fields to a different host. */
using OneiOSWebSignCompletion = void (^)(BOOL, NSError *);
static IMP oneios_orig_web_sign;
static BOOL oneios_web_sign_hooked;

static BOOL oneios_web_target(NSMutableURLRequest *request)
{
    if (![request isKindOfClass:[NSMutableURLRequest class]] || !request.URL)
        return NO;
    NSURLComponents *url = [NSURLComponents componentsWithURL:request.URL resolvingAgainstBaseURL:YES];
    NSString *host = url.percentEncodedHost.lowercaseString;
    return [host isEqualToString:request.URL.host.lowercaseString] &&
           oneios_icloud_signing_target_c(url.scheme.lowercaseString.UTF8String, host.UTF8String,
                                           url.port ? url.port.longLongValue : 443,
                                           url.user != nil || url.password != nil || url.fragment != nil);
}

static void oneios_web_sign(id self, SEL cmd, NSMutableURLRequest *request, OneiOSWebSignCompletion completion)
{
    using Sign = void (*)(id, SEL, NSMutableURLRequest *, OneiOSWebSignCompletion);
    auto original = reinterpret_cast<Sign>(__atomic_load_n(&oneios_orig_web_sign, __ATOMIC_ACQUIRE));
    if (!original) {
        if (completion)
            completion(NO, oneios_appleid_error(@"Missing AuthKit request signer"));
        return;
    }
    if (!completion || !oneios_web_target(request)) {
        original(self, cmd, request, completion);
        return;
    }
    original(self, cmd, request, ^(BOOL ok, NSError *error) {
        if (ok && !error && oneios_web_target(request)) {
            int64_t now = oneios_monotonic_ms();
            os_unfair_lock_lock(&oneios_web_identity_lock);
            NSDictionary *fields = now < oneios_web_identity_until ? oneios_web_identity : nil;
            os_unfair_lock_unlock(&oneios_web_identity_lock);
            for (NSString *name in fields)
                [request setValue:fields[name] forHTTPHeaderField:name];
        }
        completion(ok, error);
    });
}

/* --- AuthKit provider hooks. All completion-based; the relay runs off the main thread. --- */

static IMP oneios_orig_svc_att_req;
static IMP oneios_orig_svc_iatt_req;
static IMP oneios_orig_svc_att_dev;
static IMP oneios_orig_svc_fetch_ctx;
static IMP oneios_orig_nat_fetch;
static IMP oneios_orig_nat_att_req;
static IMP oneios_orig_apc_data_comp;
static IMP oneios_orig_apc_req_comp;
static BOOL oneios_svc_att_req_hooked;
static BOOL oneios_svc_iatt_req_hooked;
static BOOL oneios_svc_att_dev_hooked;
static BOOL oneios_svc_fetch_ctx_hooked;
static BOOL oneios_nat_fetch_hooked;
static BOOL oneios_nat_att_req_hooked;
static BOOL oneios_apc_data_comp_hooked;
static BOOL oneios_apc_req_comp_hooked;

/* AKAnisetteProvisioningService attestationDataForRequestData:completion: -> AKBAAAttestationData */
static void oneios_svc_att_req(id self, SEL _cmd, id reqData, void (^completion)(id, NSError *))
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, void (^)(id, NSError *))>(oneios_orig_svc_att_req);
    if (completion != nil && oneios_anisette_base_url() != nil) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                id baa = oneios_build_ak_baa_attestation_data(oneios_fetch_anisette_headers());
                if (baa != nil) {
                    cb(baa, nil);
                    return;
                }
                if (original != NULL)
                    original(self, _cmd, reqData, cb);
                else
                    cb(nil, nil);
            }
        });
        return;
    }
    if (original != NULL)
        original(self, _cmd, reqData, completion);
}

/* iOS 27 internal entry -[AKAnisetteProvisioningService _attestationDataForRequestData:completion:] */
static void oneios_svc_iatt_req(id self, SEL _cmd, id reqData, void (^completion)(id, NSError *))
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, void (^)(id, NSError *))>(oneios_orig_svc_iatt_req);
    if (completion != nil && oneios_anisette_base_url() != nil) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                id baa = oneios_build_ak_baa_attestation_data(oneios_fetch_anisette_headers());
                if (baa != nil) {
                    cb(baa, nil);
                    return;
                }
                if (original != NULL)
                    original(self, _cmd, reqData, cb);
                else
                    cb(nil, nil);
            }
        });
        return;
    }
    if (original != NULL)
        original(self, _cmd, reqData, completion);
}

/* AKAnisetteProvisioningService attestationDataForDevice:withRequest:completion: -> AKAttestationData */
static void oneios_svc_att_dev(id self, SEL _cmd, id device, id req, void (^completion)(id, NSError *))
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, id, void (^)(id, NSError *))>(oneios_orig_svc_att_dev);
    if (completion != nil && oneios_anisette_base_url() != nil) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                id att = oneios_build_ak_attestation_data(oneios_fetch_anisette_headers());
                if (att != nil) {
                    cb(att, nil);
                    return;
                }
                if (original != NULL)
                    original(self, _cmd, device, req, cb);
                else
                    cb(nil, nil);
            }
        });
        return;
    }
    if (original != NULL)
        original(self, _cmd, device, req, completion);
}

/* AKAnisetteProvisioningService fetchAnisetteDataForContext:provisionIfNecessary:withCompletion: */
static void oneios_svc_fetch_ctx(id self, SEL _cmd, id ctx, BOOL prov, void (^completion)(id, NSError *))
{
    auto original =
        reinterpret_cast<void (*)(id, SEL, id, BOOL, void (^)(id, NSError *))>(oneios_orig_svc_fetch_ctx);
    if (completion != nil && oneios_anisette_base_url() != nil) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                id akd = oneios_build_ak_anisette_data(oneios_fetch_anisette_headers());
                if (akd != nil) {
                    cb(akd, nil);
                    return;
                }
                if (original != NULL)
                    original(self, _cmd, ctx, prov, cb);
                else
                    cb(nil, nil);
            }
        });
        return;
    }
    if (original != NULL)
        original(self, _cmd, ctx, prov, completion);
}

/* AKNativeAnisetteService fetchAnisetteDataAndProvisionIfNecessary:withCompletion: */
static void oneios_nat_fetch(id self, SEL _cmd, BOOL prov, void (^completion)(id, NSError *))
{
    auto original = reinterpret_cast<void (*)(id, SEL, BOOL, void (^)(id, NSError *))>(oneios_orig_nat_fetch);
    if (completion != nil && oneios_anisette_base_url() != nil) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                id akd = oneios_build_ak_anisette_data(oneios_fetch_anisette_headers());
                if (akd != nil) {
                    cb(akd, nil);
                    return;
                }
                if (original != NULL)
                    original(self, _cmd, prov, cb);
                else
                    cb(nil, nil);
            }
        });
        return;
    }
    if (original != NULL)
        original(self, _cmd, prov, completion);
}

/* AKNativeAnisetteService fetchAttestationDataForRequestData:completion: */
static void oneios_nat_att_req(id self, SEL _cmd, id reqData, void (^completion)(id, NSError *))
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, void (^)(id, NSError *))>(oneios_orig_nat_att_req);
    if (completion != nil && oneios_anisette_base_url() != nil) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                id baa = oneios_build_ak_baa_attestation_data(oneios_fetch_anisette_headers());
                if (baa != nil) {
                    cb(baa, nil);
                    return;
                }
                if (original != NULL)
                    original(self, _cmd, reqData, cb);
                else
                    cb(nil, nil);
            }
        });
        return;
    }
    if (original != NULL)
        original(self, _cmd, reqData, completion);
}

/* AKAnisetteProvisioningController anisetteDataWithCompletion: (client-side AuthKit) */
static void oneios_apc_data_comp(id self, SEL _cmd, void (^completion)(id, NSError *))
{
    auto original = reinterpret_cast<void (*)(id, SEL, void (^)(id, NSError *))>(oneios_orig_apc_data_comp);
    if (completion != nil && oneios_anisette_base_url() != nil) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                id akd = oneios_build_ak_anisette_data(oneios_fetch_anisette_headers());
                if (akd != nil) {
                    cb(akd, nil);
                    return;
                }
                if (original != NULL)
                    original(self, _cmd, cb);
                else
                    cb(nil, nil);
            }
        });
        return;
    }
    if (original != NULL)
        original(self, _cmd, completion);
}

/* AKAnisetteProvisioningController anisetteDataForURLRequest:completion: */
static void oneios_apc_req_comp(id self, SEL _cmd, id req, void (^completion)(id, NSError *))
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, void (^)(id, NSError *))>(oneios_orig_apc_req_comp);
    if (completion != nil && oneios_anisette_base_url() != nil) {
        void (^cb)(id, NSError *) = [completion copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                id akd = oneios_build_ak_anisette_data(oneios_fetch_anisette_headers());
                if (akd != nil) {
                    cb(akd, nil);
                    return;
                }
                if (original != NULL)
                    original(self, _cmd, req, cb);
                else
                    cb(nil, nil);
            }
        });
        return;
    }
    if (original != NULL)
        original(self, _cmd, req, completion);
}

static BOOL oneios_appleid_activate_anisette(NSError **error)
{
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    static const char *const kComp1[] = {"@", ":", "@"};             /* data/req + completion block */
    static const char *const kComp2[] = {"@", ":", "@", "@"};        /* obj + completion block */
    static const char *const kFetchBool[] = {"@", ":", "BOOL", "@"}; /* BOOL + completion block */
    static const char *const kFetchCtx[] = {"@", ":", "@", "BOOL", "@"};
    static const char *const kAttDev[] = {"@", ":", "@", "@", "@"}; /* device + request + completion block */

    Class delegate = oneios_active_signin_compat ? objc_getClass("AKAppleIDServerResourceLoadDelegate") : Nil;
    if (delegate) {
        static const char *const kSignArgs[] = {"@", ":", "@", "@?"};
        oneios_try_hook(&ok, &first, delegate, "signRequest:withCompletionHandler:", "v", kSignArgs,
                        sizeof(kSignArgs) / sizeof(kSignArgs[0]), reinterpret_cast<IMP>(oneios_web_sign),
                        &oneios_orig_web_sign, &oneios_web_sign_hooked,
                        @"-[AKAppleIDServerResourceLoadDelegate signRequest:withCompletionHandler:]");
    }

    Class svc = objc_getClass("AKAnisetteProvisioningService");
    if (svc) {
        oneios_try_hook(&ok, &first, svc, "attestationDataForRequestData:completion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_svc_att_req),
                        &oneios_orig_svc_att_req, &oneios_svc_att_req_hooked,
                        @"-[AKAnisetteProvisioningService attestationDataForRequestData:completion:]");
        oneios_try_hook(&ok, &first, svc, "_attestationDataForRequestData:completion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_svc_iatt_req),
                        &oneios_orig_svc_iatt_req, &oneios_svc_iatt_req_hooked,
                        @"-[AKAnisetteProvisioningService _attestationDataForRequestData:completion:]");
        oneios_try_hook(&ok, &first, svc, "attestationDataForDevice:withRequest:completion:", "v", kAttDev,
                        sizeof(kAttDev) / sizeof(kAttDev[0]), reinterpret_cast<IMP>(oneios_svc_att_dev),
                        &oneios_orig_svc_att_dev, &oneios_svc_att_dev_hooked,
                        @"-[AKAnisetteProvisioningService attestationDataForDevice:withRequest:completion:]");
        oneios_try_hook(
            &ok, &first, svc, "fetchAnisetteDataForContext:provisionIfNecessary:withCompletion:", "v", kFetchCtx,
            sizeof(kFetchCtx) / sizeof(kFetchCtx[0]), reinterpret_cast<IMP>(oneios_svc_fetch_ctx),
            &oneios_orig_svc_fetch_ctx, &oneios_svc_fetch_ctx_hooked,
            @"-[AKAnisetteProvisioningService fetchAnisetteDataForContext:provisionIfNecessary:withCompletion:]");
    }

    Class nat = objc_getClass("AKNativeAnisetteService");
    if (nat) {
        oneios_try_hook(&ok, &first, nat, "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:", "v", kFetchBool,
                        sizeof(kFetchBool) / sizeof(kFetchBool[0]), reinterpret_cast<IMP>(oneios_nat_fetch),
                        &oneios_orig_nat_fetch, &oneios_nat_fetch_hooked,
                        @"-[AKNativeAnisetteService fetchAnisetteDataAndProvisionIfNecessary:withCompletion:]");
        oneios_try_hook(&ok, &first, nat, "fetchAttestationDataForRequestData:completion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_nat_att_req),
                        &oneios_orig_nat_att_req, &oneios_nat_att_req_hooked,
                        @"-[AKNativeAnisetteService fetchAttestationDataForRequestData:completion:]");
    }

    Class apc = objc_getClass("AKAnisetteProvisioningController");
    if (apc) {
        oneios_try_hook(&ok, &first, apc, "anisetteDataWithCompletion:", "v", kComp1,
                        sizeof(kComp1) / sizeof(kComp1[0]), reinterpret_cast<IMP>(oneios_apc_data_comp),
                        &oneios_orig_apc_data_comp, &oneios_apc_data_comp_hooked,
                        @"-[AKAnisetteProvisioningController anisetteDataWithCompletion:]");
        oneios_try_hook(&ok, &first, apc, "anisetteDataForURLRequest:completion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_apc_req_comp),
                        &oneios_orig_apc_req_comp, &oneios_apc_req_comp_hooked,
                        @"-[AKAnisetteProvisioningController anisetteDataForURLRequest:completion:]");
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

/* ============================================================================
 * Bridges for the GPL-3.0-or-later sign-in / sign-out compat hooks
 * (OneiOSSignInCompat.mm). The hook bodies stay in that GPL file (iauth code is
 * never laundered into this BSD-2-Clause-Patent file); these thin forwarders give
 * them OneiOS's ABI-checked method replacement and the on-device Anisette data so
 * nothing is duplicated.
 * ============================================================================ */

BOOL oneios_signin_replace_method(Class target, const char *selectorName, const char *expectedRet,
                                  const char *const *expectedArgs, unsigned argCount, IMP replacement,
                                  IMP *originalOut, BOOL *hookedFlag, NSString *label, NSError **error)
{
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = oneios_replace_method(target, selectorName, expectedRet, expectedArgs, argCount, replacement,
                                    originalOut, hookedFlag, label, error);
    os_unfair_lock_unlock(&oneios_appleid_lock);
    return ok;
}

BOOL oneios_signin_anisette_available(void)
{
    return oneios_anisette_base_url() != nil;
}

BOOL oneios_signin_launchd_label_disabled(const char *label)
{
    if (!label || !label[0])
        return NO;
    int fd;
    do {
        fd = open(RW_LAUNCHD_DISABLED_PLIST_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0)
        return NO;
    struct stat st;
    BOOL disabled = NO;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 &&
        (uint64_t)st.st_size <= (uint64_t)RW_LAUNCHD_DISABLED_PLIST_MAX_BYTES) {
        size_t target = (size_t)st.st_size;
        uint8_t *buf = (uint8_t *)malloc(target);
        if (buf) {
            size_t got = 0u;
            while (got < target) {
                ssize_t r = read(fd, buf + got, target - got);
                if (r < 0 && errno == EINTR)
                    continue;
                if (r <= 0)
                    break;
                got += (size_t)r;
            }
            if (got == target && rw_launchd_disabled_plist_label_state(buf, got, label) == 1)
                disabled = YES;
            free(buf);
        }
    }
    close(fd);
    return disabled;
}

NSDictionary *oneios_signin_provider_response(void)
{
    NSString *base = oneios_anisette_base_url();
    return base ? oneios_provider_get_json([base stringByAppendingString:@"/"], ONEIOS_PROVIDER_ACCOUNT) : nil;
}

NSDictionary *oneios_signin_anisette_headers(void)
{
    return oneios_fetch_anisette_headers();
}

NSDictionary<NSString *, NSString *> *oneios_signin_store_amd_headers(void)
{
    return oneios_amd_url() ? oneios_fetch_store_amd_headers() : nil;
}

NSDictionary *oneios_signin_provider_request(NSString *method, NSString *path, NSData *body, long *status)
{
    *status = 0;
    char host[64] = "", root[512] = "";
    uint16_t port = 0;
    const char *base = oneios_anisette_base_url().UTF8String;
    if (!base || !oneios_anisette_is_loopback_url(base) ||
        !oneios_anisette_parse_http_endpoint(base, host, sizeof(host), &port, root, sizeof(root)))
        return nil;
    const BOOL isMain = oneios_is_main_thread();
    int64_t deadline_ms = oneios_monotonic_ms() + rw_sync_http_loopback_timeout_ms(12, isMain);
    NSData *json = oneios_loopback_http_request(port, path.UTF8String, method, @{@"Accept": @"application/json"}, body,
                                                isMain ? 80 : 1000, deadline_ms, 65536u, status, NULL);
    id answer = json.length ? [NSJSONSerialization JSONObjectWithData:json options:0 error:nil] : nil;
    return [answer isKindOfClass:[NSDictionary class]] ? answer : nil;
}

NSData *oneios_signin_nac_signature(NSData *body)
{
    if (oneios_is_main_thread())
        return nil;
    long status = 0;
    int64_t deadline_ms = oneios_monotonic_ms() + 20000LL;
    NSData *signature = oneios_loopback_http_request((uint16_t)oneios_sapd_url().port.unsignedShortValue, "/nac/sign",
                                                     @"POST", @{@"Content-Type": @"application/octet-stream"}, body,
                                                     250, deadline_ms, 16384u, &status, NULL);
    return status == 200 ? signature : nil;
}

NSDictionary<NSString *, NSString *> *oneios_signin_machine(void)
{
    long status = 0;
    int64_t deadline_ms = oneios_monotonic_ms() + (oneios_is_main_thread() ? 250LL : 1000LL);
    NSData *json = oneios_loopback_http_request((uint16_t)oneios_sapd_url().port.unsignedShortValue, "/identity",
                                                @"GET", nil, nil, 100, deadline_ms, 1024u, &status, NULL);
    if (status != 200 || json.length == 0)
        return nil;
    id machine = [NSJSONSerialization JSONObjectWithData:json options:0 error:nil];
    return [machine isKindOfClass:[NSDictionary class]] ? machine : nil;
}

void oneios_signin_note(NSString *line)
{
    os_log(OS_LOG_DEFAULT, "OneiOSSignIn: %{public}@", line);
    NSData *body = [line dataUsingEncoding:NSUTF8StringEncoding];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        int64_t deadline_ms = oneios_monotonic_ms() + 2000LL;
        (void)oneios_loopback_http_request((uint16_t)oneios_sapd_url().port.unsignedShortValue, "/note", @"POST",
                                           @{@"Content-Type": @"text/plain"}, body, 250, deadline_ms, 256u, NULL, NULL);
    });
}

id oneios_signin_build_baa(NSDictionary *hdrs)
{
    return oneios_build_ak_baa_attestation_data(hdrs);
}

/* ============================================================================
 * FairPlay dead-XPC guard: when no fairplayd can ever answer (no kernel FairPlay
 * bridge, no Apple SEP hardware, and the fairplayd LaunchDaemons are absent or
 * disabled in disabled.plist), hand clients a cancelled XPC connection so AMS /
 * Music / App Store fail fast instead of hanging on a Mach service nobody serves.
 * OneiOS ships a working software FairPlayIOKit bridge by default, so the guard is
 * OFF unless the bridge is genuinely absent. ONEIOS_FP_DEAD_XPC=1/0 forces it.
 * ============================================================================ */

static rw_fp_hw_probe_t oneios_fp_probe_hw_iokit(void)
{
    typedef void *(*matching_fn_t)(const char *);
    typedef mach_port_t (*get_service_fn_t)(mach_port_t, void *);
    typedef kern_return_t (*release_fn_t)(mach_port_t);
    void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY | RTLD_LOCAL);
    void *h = iokit ? iokit : RTLD_DEFAULT;
    auto fnMatching = reinterpret_cast<matching_fn_t>(dlsym(h, "IOServiceMatching"));
    auto fnGet = reinterpret_cast<get_service_fn_t>(dlsym(h, "IOServiceGetMatchingService"));
    auto fnRelease = reinterpret_cast<release_fn_t>(dlsym(h, "IOObjectRelease"));
    if (!fnMatching || !fnGet || !fnRelease)
        return RW_FP_HW_PROBE_INDETERMINATE;
    auto exists = [&](const char *name) -> int {
        void *match = fnMatching(name);
        if (match == NULL)
            return -1;
        mach_port_t svc = fnGet(MACH_PORT_NULL, match); /* consumes match */
        if (MACH_PORT_VALID(svc)) {
            (void)fnRelease(svc);
            return 1;
        }
        return 0;
    };
    int has_res = exists("IOResources");
    if (has_res <= 0)
        return rw_fp_classify_hw_iokit(has_res, 0, 0);
    int has_sep = exists("AppleSEPManager");
    if (has_sep <= 0)
        return rw_fp_classify_hw_iokit(has_res, has_sep, 0);
    int has_fp = exists("com_apple_driver_FairPlayIOKit");
    if (has_fp == 0)
        has_fp = exists("FairPlayIOKit");
    return rw_fp_classify_hw_iokit(has_res, has_sep, has_fp);
}

static bool oneios_fp_daemon_plists_effectively_present(void)
{
    static const char *const kPaths[] = {
        "/System/Library/LaunchDaemons/com.apple.fairplayd.H2.plist",
        "/System/Library/LaunchDaemons/com.apple.fairplayd.A2.plist",
        "/System/Library/LaunchDaemons/com.apple.fairplayd.plist",
        "/System/Library/LaunchDaemons/com.apple.fairplayd.H2.dev.plist",
    };
    static const char *const kLabels[] = {
        "com.apple.fairplayd.H2",
        "com.apple.fairplayd.A2",
        "com.apple.fairplayd",
        "com.apple.fairplayd.H2.dev",
    };
    bool exists[sizeof(kPaths) / sizeof(kPaths[0])];
    bool any = false;
    for (size_t i = 0; i < sizeof(kPaths) / sizeof(kPaths[0]); i++) {
        exists[i] = (access(kPaths[i], F_OK) == 0);
        any = any || exists[i];
    }
    if (!any)
        return false;
    uint8_t stack_buf[8192];
    const uint8_t *dis_buf = NULL;
    size_t dis_len = 0u;
    int fd;
    do {
        fd = open(RW_LAUNCHD_DISABLED_PLIST_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
    } while (fd < 0 && errno == EINTR);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 &&
            (uint64_t)st.st_size <= (uint64_t)RW_LAUNCHD_DISABLED_PLIST_MAX_BYTES &&
            (size_t)st.st_size <= sizeof(stack_buf)) {
            size_t target = (size_t)st.st_size;
            size_t got = 0u;
            while (got < target) {
                ssize_t r = read(fd, stack_buf + got, target - got);
                if (r < 0 && errno == EINTR)
                    continue;
                if (r <= 0)
                    break;
                got += (size_t)r;
            }
            if (got == target) {
                dis_buf = stack_buf;
                dis_len = got;
            }
        }
        close(fd);
    }
    return rw_fp_daemons_effective_present(exists, kLabels, sizeof(kPaths) / sizeof(kPaths[0]), dis_buf, dis_len);
}

/* True when some fairplayd can actually answer (so the dead-XPC guard must stay OFF). */
static bool oneios_fp_native_daemon_available(void)
{
    const char *env = getenv("ONEIOS_FP_DEAD_XPC");
    if (env) {
        if (!strcmp(env, "1"))
            return false; /* force the guard on */
        if (!strcmp(env, "0"))
            return true; /* force the guard off */
    }
    /* OneiOS's software FairPlayIOKit bridge (0118) / real SEP both serve fairplayd via the kernel. */
    if (oneios_kernel_has_fairplay_bridge())
        return true;
    rw_fp_hw_probe_t hw = oneios_fp_probe_hw_iokit();
    if (hw == RW_FP_HW_PROBE_ABSENT)
        return false;
    /* INDETERMINATE or PRESENT: defer to the LaunchDaemon plists + disabled.plist. */
    return oneios_fp_daemon_plists_effectively_present();
}

static volatile int oneios_fp_guard_armed = 0; /* 0=unprobed, 1=armed, -1=off */

static bool oneios_fp_guard_is_armed(void)
{
    int cached = __atomic_load_n(&oneios_fp_guard_armed, __ATOMIC_ACQUIRE);
    if (cached != 0)
        return cached > 0;
    bool armed = !oneios_fp_native_daemon_available();
    __atomic_store_n(&oneios_fp_guard_armed, armed ? 1 : -1, __ATOMIC_RELEASE);
    if (armed)
        os_log(OS_LOG_DEFAULT,
               "OneiOSAppleID: FairPlay dead-XPC guard armed (no kernel FairPlay bridge, no SEP, "
               "fairplayd absent/disabled) -- fairplayd Mach clients will fail fast");
    return armed;
}

/*
 * xpc_connection_create_mach_service is SPI (marked unavailable on iOS in the public SDK). Reach
 * the real symbol through an asm alias so neither the call nor the interpose table references the
 * attributed declaration (the same technique AppleAuthStore uses).
 */
extern "C" xpc_connection_t oneios_orig_xpc_create_mach(const char *name, dispatch_queue_t targetq,
                                                        uint64_t flags) XPC_RETURNS_RETAINED
    __asm__("_xpc_connection_create_mach_service");

/*
 * Must carry XPC_RETURNS_RETAINED (ns_returns_retained) under -fobjc-arc + OS_OBJECT_USE_OBJC=1:
 * xpc_connection_create_mach_service returns a +1 owned object to every caller in iOS. Without
 * XPC_RETURNS_RETAINED here, Clang tail-calls objc_autoreleaseReturnValue, scheduling an extra
 * release on pool drain and crashing AppStore, akd, and Preferences with SIGSEGV or libdispatch
 * "API MISUSE: Over-release of an object" (#550, #608).
 */
static XPC_RETURNS_RETAINED xpc_connection_t oneios_xpc_connection_create_mach_service(const char *name,
                                                                                       dispatch_queue_t targetq,
                                                                                       uint64_t flags)
{
    if (name != NULL && strncmp(name, "com.apple.fairplayd", 19) == 0 &&
        (flags & XPC_CONNECTION_MACH_SERVICE_LISTENER) == 0 && oneios_fp_guard_is_armed()) {
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: FairPlay dead-XPC guard -> %{public}s returns a cancelled client", name);
        return rw_fp_create_dead_xpc_client();
    }
    return oneios_orig_xpc_create_mach(name, targetq, flags);
}

__attribute__((used)) static const struct {
    const void *replacement;
    const void *original;
} oneios_fp_xpc_interpose[] __attribute__((section("__DATA,__interpose"))) = {
    {reinterpret_cast<const void *>(oneios_xpc_connection_create_mach_service),
     reinterpret_cast<const void *>(oneios_orig_xpc_create_mach)},
};

/* --- AppStore artwork (Placeholder.mill -> artwork, .heic -> .webp) & HTTP/3 disable on amp-api/mzstatic --- */
static int oneios_fix_icons_walk(id obj, int depth)
{
    if (!obj || depth >= 32)
        return 0;
    int changed = 0;
    if ([obj isKindOfClass:NSDictionary.class]) {
        static NSString *const kIconKeys[4] = {
            @"iconArtwork", @"customIconArtwork", @"circularIconArtwork", @"ovalIconArtwork"};
        static NSString *const kArtKeys[4] = {@"artwork", @"customArtwork", @"circularArtwork", @"ovalArtwork"};
        NSDictionary *dict = static_cast<NSDictionary *>(obj);
        for (int i = 0; i < 4; ++i) {
            id ia = dict[kIconKeys[i]];
            id aw = dict[kArtKeys[i]];
            if ([ia isKindOfClass:NSMutableDictionary.class] && [aw isKindOfClass:NSDictionary.class]) {
                id iau = static_cast<NSDictionary *>(ia)[@"url"];
                id awu = static_cast<NSDictionary *>(aw)[@"url"];
                if ([iau isKindOfClass:NSString.class] && [awu isKindOfClass:NSString.class] &&
                    [static_cast<NSString *>(iau) containsString:@"Placeholder.mill"] &&
                    ![static_cast<NSString *>(awu) containsString:@"Placeholder.mill"]) {
                    static_cast<NSMutableDictionary *>(ia)[@"url"] = awu;
                    ++changed;
                }
            }
        }
        for (id val in dict.allValues)
            changed += oneios_fix_icons_walk(val, depth + 1);
    } else if ([obj isKindOfClass:NSArray.class]) {
        for (id item in static_cast<NSArray *>(obj))
            changed += oneios_fix_icons_walk(item, depth + 1);
    }
    return changed;
}

static id oneios_ams_result_data(id self, SEL selector)
{
    auto original = reinterpret_cast<id (*)(id, SEL)>(oneios_orig_ams_result_data);
    if (!original)
        return nil;
    NSData *data = original(self, selector);
    if (!oneios_is_appstore_proc || ![data isKindOfClass:NSData.class])
        return data;
    id cached = objc_getAssociatedObject(self, &oneios_icon_cache_key);
    if (cached)
        return cached == static_cast<id>(kCFBooleanFalse) ? data : cached;
    SEL respSel = sel_registerName("response");
    SEL urlSel = sel_registerName("URL");
    id resp = [self respondsToSelector:respSel] ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(self, respSel) : nil;
    NSURL *u =
        (resp && [resp respondsToSelector:urlSel]) ? reinterpret_cast<NSURL *(*)(id, SEL)>(objc_msgSend)(resp, urlSel)
                                                   : nil;
    NSString *us = u.absoluteString;
    NSData *patched = nil;
    if (us && [us containsString:@"amp-api"] && data.length >= 16 && data.length <= 4u * 1024u * 1024u &&
        memmem(data.bytes, data.length, "Placeholder.mill", 16) != NULL) {
        id root = [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingMutableContainers error:nil];
        if (root) {
            int n = oneios_fix_icons_walk(root, 0);
            if (n > 0)
                patched = [NSJSONSerialization dataWithJSONObject:root options:0 error:nil];
        }
    }
    objc_setAssociatedObject(self, &oneios_icon_cache_key,
                             patched ? static_cast<id>(patched) : static_cast<id>(kCFBooleanFalse),
                             OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    return patched ?: data;
}

static NSURL *oneios_rewrite_heic_artwork_url(NSURL *url)
{
    if (!oneios_is_appstore_proc || ![url isKindOfClass:NSURL.class])
        return url;
    NSString *host = url.host;
    NSString *path = url.path;
    if (!host || !path || ![host containsString:@"mzstatic.com"])
        return url;
    NSString *lowPath = path.lowercaseString;
    if (![lowPath hasSuffix:@".heic"] && ![lowPath hasSuffix:@".heif"])
        return url;
    NSURLComponents *comps = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    if (!comps || comps.path.length < 5)
        return url;
    comps.path = [[comps.path substringToIndex:comps.path.length - 5] stringByAppendingString:@".webp"];
    NSURL *rewritten = comps.URL;
    if (!rewritten)
        return url;
    static uint32_t heicCnt = 0;
    uint32_t n = __atomic_fetch_add(&heicCnt, 1u, __ATOMIC_RELAXED) + 1u;
    if (n <= 5u || (n % 50u) == 0u) {
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: AppStore mzstatic .heic->.webp #%u host=%{public}@", n, host);
    }
    return rewritten;
}

static void oneios_apply_store_req_flags(id req, NSURL *url)
{
    if (!req)
        return;
    NSString *host = url.host;
    if (host && ([host containsString:@"amp-api"] || [host containsString:@"mzstatic.com"])) {
        SEL h3Sel = sel_registerName("setAssumesHTTP3Capable:");
        if ([req respondsToSelector:h3Sel])
            reinterpret_cast<void (*)(id, SEL, BOOL)>(objc_msgSend)(req, h3Sel, NO);
    }
}

typedef id (*oneios_mreq_init_fn_t)(__attribute__((ns_consumed)) id, SEL, NSURL *, NSURLRequestCachePolicy,
                                    NSTimeInterval) __attribute__((ns_returns_retained));

__attribute__((ns_returns_retained))
static id oneios_req_init_url(__attribute__((ns_consumed)) id self, SEL selector, NSURL *url,
                              NSURLRequestCachePolicy policy, NSTimeInterval timeout)
{
    NSURL *effUrl = oneios_rewrite_heic_artwork_url(url);
    auto original = reinterpret_cast<oneios_mreq_init_fn_t>(oneios_orig_req_init_url);
    id r = original ? original(self, selector, effUrl, policy, timeout) : nil;
    oneios_apply_store_req_flags(r, effUrl);
    return r;
}

__attribute__((ns_returns_retained))
static id oneios_mreq_init_url(__attribute__((ns_consumed)) id self, SEL selector, NSURL *url,
                               NSURLRequestCachePolicy policy, NSTimeInterval timeout)
{
    NSURL *effUrl = oneios_rewrite_heic_artwork_url(url);
    auto original = reinterpret_cast<oneios_mreq_init_fn_t>(oneios_orig_mreq_init_url);
    id r = original ? original(self, selector, effUrl, policy, timeout) : nil;
    oneios_apply_store_req_flags(r, effUrl);
    return r;
}

static void oneios_mreq_set_url(id self, SEL selector, NSURL *url)
{
    NSURL *effUrl = oneios_rewrite_heic_artwork_url(url);
    auto original = reinterpret_cast<void (*)(id, SEL, NSURL *)>(oneios_orig_mreq_set_url);
    if (original)
        original(self, selector, effUrl);
    oneios_apply_store_req_flags(self, effUrl);
}

static BOOL oneios_appleid_activate_store_ui_media(NSError **error)
{
    static const char *const kArgs0[] = {"@", ":"};
    static const char *const kSetUrlArgs[] = {"@", ":", "@"};
    static const char *const kInitUrlArgs[] = {"@", ":", "@", "INT", "d"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    Class reqCls = objc_getClass("NSURLRequest");
    if (reqCls && oneios_is_appstore_proc) {
        oneios_try_hook(&ok, &first, reqCls, "initWithURL:cachePolicy:timeoutInterval:", "@", kInitUrlArgs,
                        sizeof(kInitUrlArgs) / sizeof(kInitUrlArgs[0]), reinterpret_cast<IMP>(oneios_req_init_url),
                        &oneios_orig_req_init_url, &oneios_req_init_url_hooked,
                        @"-[NSURLRequest initWithURL:cachePolicy:timeoutInterval:]");
    }
    Class mreqCls = objc_getClass("NSMutableURLRequest");
    if (mreqCls && oneios_is_appstore_proc) {
        oneios_try_hook(&ok, &first, mreqCls, "initWithURL:cachePolicy:timeoutInterval:", "@", kInitUrlArgs,
                        sizeof(kInitUrlArgs) / sizeof(kInitUrlArgs[0]), reinterpret_cast<IMP>(oneios_mreq_init_url),
                        &oneios_orig_mreq_init_url, &oneios_mreq_init_url_hooked,
                        @"-[NSMutableURLRequest initWithURL:cachePolicy:timeoutInterval:]");
        oneios_try_hook(&ok, &first, mreqCls, "setURL:", "v", kSetUrlArgs,
                        sizeof(kSetUrlArgs) / sizeof(kSetUrlArgs[0]), reinterpret_cast<IMP>(oneios_mreq_set_url),
                        &oneios_orig_mreq_set_url, &oneios_mreq_set_url_hooked, @"-[NSMutableURLRequest setURL:]");
    }
    if (oneios_is_appstore_proc) {
        Class resCls = objc_getClass("AMSURLResult");
        if (resCls) {
            oneios_try_hook(&ok, &first, resCls, "data", "@", kArgs0, sizeof(kArgs0) / sizeof(kArgs0[0]),
                            reinterpret_cast<IMP>(oneios_ams_result_data), &oneios_orig_ams_result_data,
                            &oneios_ams_result_data_hooked, @"-[AMSURLResult data]");
        }
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

static void oneios_appleid_apply(void)
{
    @autoreleasepool {
        NSError *error = nil;
        if (oneios_active_anisette) {
            error = nil;
            if (!oneios_appleid_activate_anisette(&error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            error = nil;
            if (!oneios_gsa_identity_activate(&error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID(gsa-identity): %{public}@", error);
            error = nil;
            if (!oneios_icloud_signin_activate(&error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID(icloud-signin): %{public}@", error);
        }
        if (oneios_active_anisette || (oneios_active_roles & kOneiOSAppleIDRoleStore)) {
            error = nil;
            if (!oneios_store_machine_activate(&error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID(store-machine): %{public}@", error);
        }
        if (oneios_active_signin_compat) {
            error = nil;
            if (!oneios_appleid_activate_signin_compat(&error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID(signin-compat): %{public}@", error);
        }
        error = nil;
        if ((oneios_active_roles & kOneiOSAppleIDRoleKeychain) &&
            !oneios_appleid_activate_keychain_classes(objc_getClass("ACDKeychain"), objc_getClass("ACDKeychainManager"),
                                                      &error)) {
            os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
        }
        error = nil;
        if ((oneios_active_roles & kOneiOSAppleIDRoleBagShim) &&
            !oneios_appleid_activate_bag_shim(objc_getClass("ISAMSBagShim"), objc_getClass("AMSBagValue"),
                                              objc_getClass("AMSFailingBagValue"), &error)) {
            os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
        }
        error = nil;
        if ((oneios_active_roles & kOneiOSAppleIDRoleFairPlay) &&
            !oneios_appleid_activate_fairplay_agent(objc_getClass("AMSUserAgent"), &error)) {
            os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
        }
        if (oneios_active_roles & kOneiOSAppleIDRoleStore) {
            /* 1. SSV FairPlay SAP signing -> loopback sapd (the Apple ID sign-in gap). */
            error = nil;
            if (!oneios_appleid_activate_store_signing(objc_getClass("SSVFairPlaySAPSession"), &error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            /* 2. One consistent store User-Agent across MZAuth, pd.itunes, entitlements.itunes
             *    and buyProduct (X-Token/UA binding). */
            error = nil;
            if (!oneios_appleid_activate_store_user_agent(objc_getClass("AMSURLSession"), &error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            error = nil;
            if (!oneios_store_guid_activate(&error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID(store-guid): %{public}@", error);
            error = nil;
            if (!oneios_store_signin_activate(&error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID(store-signin): %{public}@", error);
            /* 3. Storefront normalization (,13, ,32 and ,34 -> ,29): kills the storefront ping-pong
             *    bag-invalidation loop after MZAuth. */
            error = nil;
            if (!oneios_appleid_activate_storefront(objc_getClass("ACAccount"), objc_getClass("NSHTTPURLResponse"),
                                                    &error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            /* 4. APSR reverse-push disable (kills a 30 s IDS timeout on buyProduct). */
            error = nil;
            if (!oneios_appleid_activate_reverse_push(objc_getClass("AMSPurchaseProtocolHandler"),
                                                      objc_getClass("AMSURLRequestProperties"), &error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            /* 4b. Private Access Token (PAT) 30 s stall bypass for AMSMediaTokenService. */
            error = nil;
            if (!oneios_appleid_activate_pat_bypass(objc_getClass("AMSMediaTokenService"),
                                                    objc_getClass("AMSMediaTokenServiceBagProperties"), &error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            /* 5. Store download path (opt-in: ONEIOS_STORE_DOWNLOAD=1 until phone-proven). */
            error = nil;
            if (!oneios_appleid_activate_store_download(objc_getClass("AMSURLProtocolHandler"), &error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            /* 6. AppStore artwork (.heic->.webp + Placeholder.mill) & HTTP/3 disable on amp-api/mzstatic. */
            if (oneios_is_appstore_proc) {
                error = nil;
                if (!oneios_appleid_activate_store_ui_media(&error))
                    os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            }
        }
    }
}

static void oneios_appleid_image_added(const struct mach_header *header, intptr_t slide)
{
    (void)header;
    (void)slide;
    oneios_appleid_apply();
}

__attribute__((constructor)) static void oneios_appleid_start(void)
{
    const char *name = getprogname();
    oneios_is_appstore_proc = (name && strcmp(name, "AppStore") == 0) ? YES : NO;
    unsigned roles = oneios_appleid_roles_for_process(name);
    oneios_active_anisette = oneios_appleid_wants_anisette_c(name) ? YES : NO;
    /* The iOS-27 sign-in/sign-out compat hooks are on by default for the auth daemons, cdpd,
     * mobileactivationd, identityservicesd and the Settings sign-out UI; ONEIOS_APPLEID_SIGNIN_COMPAT=0
     * turns them off (documented rollback). */
    oneios_active_signin_compat = NO;
    if (oneios_appleid_wants_signin_compat_c(name)) {
        const char *sc = getenv("ONEIOS_APPLEID_SIGNIN_COMPAT");
        oneios_active_signin_compat = (sc && !strcmp(sc, "0")) ? NO : YES;
    }
    if (roles == kOneiOSAppleIDRoleNone && !oneios_active_anisette && !oneios_active_signin_compat)
        return;
    if (roles & kOneiOSAppleIDRoleFairPlay) {
        BOOL hasBridge = oneios_kernel_has_fairplay_bridge();
        const char *envOverride = getenv("ONEIOS_APPLEID_BYPASS_FAIRPLAY");
        if (!oneios_appleid_should_bypass_fairplay_agent(hasBridge, envOverride)) {
            roles &= ~kOneiOSAppleIDRoleFairPlay;
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: keeping native AMSUserAgent FairPlay device type in %{public}s "
                   "(kernel 0118 FairPlay bridge present=%d)",
                   name ? name : "?", hasBridge ? 1 : 0);
        }
    }
    oneios_active_roles = roles;
    if (oneios_active_roles == kOneiOSAppleIDRoleNone && !oneios_active_anisette && !oneios_active_signin_compat)
        return;
    _dyld_register_func_for_add_image(oneios_appleid_image_added);
}
#endif
