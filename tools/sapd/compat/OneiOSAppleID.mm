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
//     suffix normalization (,32 -> ,29) on ACAccount and *.itunes.apple.com response headers,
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
#import "OneiOSSignInCompat.h"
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
static IMP oneios_original_ams_create_data_task_signpost;
static IMP oneios_original_ams_data_task_completion;
static IMP oneios_original_ams_data_task;
static IMP oneios_original_ac_set_storefront;
static IMP oneios_original_ac_set_storefront_media_type;
static IMP oneios_original_http_value_for_header_field;
static IMP oneios_original_http_all_header_fields;
static IMP oneios_original_reverse_push_sampling_percentage;
static IMP oneios_original_set_reverse_push_type;
static IMP oneios_original_reverse_push_type;
static IMP oneios_original_ams_reverse_push_enabled;
static IMP oneios_original_ams_should_enable_rp;
static IMP oneios_original_store_protocol_decode;
static IMP oneios_original_store_protocol_decode_data;
static IMP oneios_original_purchase_proto_handle;
static BOOL oneios_ssv_signature_with_data_hooked;
static BOOL oneios_ssv_sign_data_completion_hooked;
static BOOL oneios_ams_data_task_signpost_hooked;
static BOOL oneios_ams_create_data_task_signpost_hooked;
static BOOL oneios_ams_data_task_completion_hooked;
static BOOL oneios_ams_data_task_hooked;
static BOOL oneios_ac_set_storefront_hooked;
static BOOL oneios_ac_set_storefront_media_type_hooked;
static BOOL oneios_http_value_for_header_field_hooked;
static BOOL oneios_http_all_header_fields_hooked;
static BOOL oneios_reverse_push_sampling_percentage_hooked;
static BOOL oneios_set_reverse_push_type_hooked;
static BOOL oneios_reverse_push_type_hooked;
static BOOL oneios_ams_reverse_push_enabled_hooked;
static BOOL oneios_ams_should_enable_rp_hooked;
static BOOL oneios_store_protocol_decode_hooked;
static BOOL oneios_store_protocol_decode_data_hooked;
static BOOL oneios_purchase_proto_handle_hooked;
/* Hooks refused for an unexpected ABI, by label: checked and logged once, not again at every image load. */
static NSMutableSet<NSString *> *oneios_refused_hooks;
static os_unfair_lock oneios_store_compat_cache_lock = OS_UNFAIR_LOCK_INIT;
static NSMutableDictionary<NSString *, NSString *> *oneios_store_compat_cache;
static char oneios_store_context_key;
static char oneios_store_decoded_key;

#if !ONEIOS_APPLEID_TEST
static unsigned oneios_active_roles;
static BOOL oneios_active_anisette;
static BOOL oneios_active_signin_compat;
static BOOL oneios_is_akd_proc;
static BOOL oneios_is_accountsd_proc;
static BOOL oneios_is_appstored_proc;
static BOOL oneios_is_appstore_proc;
static BOOL oneios_wants_icloud_align;

/* AppStore artwork (Placeholder.mill + .heic->.webp) & HTTP/3 disable on amp-api/mzstatic. */
static char oneios_icon_cache_key;
static IMP oneios_orig_ams_result_data;
static IMP oneios_orig_req_init_url;
static IMP oneios_orig_mreq_init_url;
static IMP oneios_orig_mreq_set_url;
static BOOL oneios_ams_result_data_hooked;
static BOOL oneios_req_init_url_hooked;
static BOOL oneios_mreq_init_url_hooked;
static BOOL oneios_mreq_set_url_hooked;

/* accountsd: block background itunescloudd Store credential-verify storm (avoids HTTP 429 on /auth/v1/native/fast). */
static IMP oneios_orig_ams_auth_verify;
static BOOL oneios_ams_auth_verify_hooked;

/* Store GUID alignment (persistent 12-hex hardware6 across accountsd/appstored/AppStore). */
static pthread_mutex_t oneios_store_guid_mu = PTHREAD_MUTEX_INITIALIZER;
static NSString *oneios_cached_store_guid;
static IMP oneios_orig_ams_device_guid;
static IMP oneios_orig_ams_unique_dev_id;
static IMP oneios_orig_ss_unique_dev_id;
static BOOL oneios_ams_device_guid_hooked;
static BOOL oneios_ams_unique_dev_id_hooked;
static BOOL oneios_ss_unique_dev_id_hooked;

/* PerformPurchaseTask dialog/auth helpers for appstored. */
static IMP oneios_orig_ppt_dialog;
static IMP oneios_orig_ppt_auth;
static BOOL oneios_ppt_dialog_hooked;
static BOOL oneios_ppt_auth_hooked;
static volatile int64_t oneios_last_auth_done_ms;

/* Lazy-loaded AMSMescal hooks for accountsd (AppleMediaServices is dlopen'd after startup). */
static char oneios_mescal_fp_stub_key;
static IMP oneios_orig_mescal_sign_err;
static IMP oneios_orig_mescal_sign_bag;
static IMP oneios_orig_mescal_sig_promise;
static IMP oneios_orig_mescal_fp_sign;
static IMP oneios_orig_mescal_fp_exchange;
static IMP oneios_orig_mescal_fp_verify_sig;
static IMP oneios_orig_mescal_fp_verify_prime;
static BOOL oneios_mescal_sign_err_hooked;
static BOOL oneios_mescal_sign_bag_hooked;
static BOOL oneios_mescal_sig_promise_hooked;
static BOOL oneios_mescal_fp_init_hooked;
static BOOL oneios_mescal_fp_sign_hooked;
static BOOL oneios_mescal_fp_exchange_hooked;
static BOOL oneios_mescal_fp_complete_hooked;
static BOOL oneios_mescal_fp_verify_sig_hooked;
static BOOL oneios_mescal_fp_verify_prime_hooked;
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
        *originalOut = method_getImplementation(method);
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
static NSString *const oneios_store_default_user_agent =
    @"AppStore/3.0 iOS/18.5 model/iPhone16,2 hwp/t8130 build/22F76 (6; dt:1) AMS/1";
static NSString *const oneios_store_mac_fast_user_agent =
    @"AppStore/3.0 iOS/18.5 model/iPhone16,2 hwp/t8130 build/22F76 (6; dt:1) AMS/1";
static NSString *const oneios_store_itunes_user_agent =
    @"iTunes/12.6.5 (Macintosh; OS X 10.13.6) AppleWebKit/605.1.15";
static NSString *const oneios_store_configurator_user_agent =
    @"Configurator/2.17 (Macintosh; OS X 15.5; 24F74) AppleWebKit/8614.3.7.1.5 AMS/1 (dt:1)";
static NSString *const oneios_store_ios_fallback_user_agent =
    @"AppStore/3.0 iOS/18.5 model/iPhone16,2 hwp/t8130 build/22F76 (6; dt:320) AMS/1";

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

static void oneios_sapd_sign_async(NSData *data, NSTimeInterval timeout,
                                   void (^completion)(NSData *signature, NSError *error))
{
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:oneios_sapd_url()];
    request.HTTPMethod = @"POST";
    request.timeoutInterval = timeout;
    request.HTTPBody = [data copy];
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
                                  completion(
                                      nil,
                                      taskError ?: [NSError errorWithDomain:oneios_store_error_domain
                                                                       code:(status > 0 ? status : -1)
                                                                   userInfo:@{NSLocalizedDescriptionKey :
                                                                                  @"sapd unavailable"}]);
                              }] resume];
}

static NSData *oneios_sapd_sign_sync(NSData *data, NSError *__autoreleasing *errorOut)
{
    __block NSData *result = nil;
    __block NSError *resultError = nil;
    oneios_wait_t *wait = oneios_wait_create();
    if (!wait)
        return nil;
    oneios_sapd_sign_async(data, 20.0, ^(NSData *signature, NSError *error) {
        pthread_mutex_lock(&wait->mutex);
        result = signature;
        resultError = error;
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
    NSData *signature = result;
    NSError *error = resultError;
    pthread_mutex_unlock(&wait->mutex);
    oneios_wait_release(wait);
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
    BOOL has32 = oneios_store_storefront_needs_normalization_c(storefront.UTF8String) != 0;
    BOOL has13 = [storefront containsString:@",13"];
    if (!has32 && !has13)
        return storefront;
    NSString *fixed = storefront;
    if (has32)
        fixed = [fixed stringByReplacingOccurrencesOfString:@",32" withString:@",29"];
    if (has13)
        fixed = [fixed stringByReplacingOccurrencesOfString:@",13" withString:@",29"];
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
    if (request.URL.path.length > 0)
        context[@"path"] = request.URL.path;
    context[@"query"] = request.URL.query.length ? [NSString stringWithFormat:@"?%@", request.URL.query] : @"";
    NSString *reqUA = [request valueForHTTPHeaderField:@"User-Agent"];
    if (reqUA.length > 0 && ![reqUA containsString:@"MacAppStore/"])
        context[@"nativeUserAgent"] = reqUA;
    context[@"userAgent"] = userAgent ?: reqUA ?: oneios_store_default_user_agent;
    if (request.allHTTPHeaderFields)
        context[@"headers"] = oneios_store_normalized_headers(request.allHTTPHeaderFields);
    if ([body isKindOfClass:NSDictionary.class])
        context[@"body"] = [body copy];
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

static NSDictionary *oneios_store_normalize_song_list(NSDictionary *dictionary)
{
    if (![dictionary isKindOfClass:NSDictionary.class])
        return nil;
    NSArray *list = [dictionary[@"songList"] isKindOfClass:NSArray.class] ? dictionary[@"songList"] : nil;
    BOOL fromItems = NO;
    if (list.count == 0 && [dictionary[@"items"] isKindOfClass:NSArray.class]) {
        list = dictionary[@"items"];
        fromItems = YES;
    }
    if (list.count == 0 || ![list[0] isKindOfClass:NSDictionary.class])
        return nil;
    NSDictionary *item0 = static_cast<NSDictionary *>(list[0]);
    NSString *url = [item0[@"URL"] isKindOfClass:NSString.class]
                        ? item0[@"URL"]
                        : ([item0[@"url"] isKindOfClass:NSString.class] ? item0[@"url"] : nil);
    if (url.length == 0)
        return nil;
    if (!fromItems && [item0[@"URL"] isKindOfClass:NSString.class])
        return dictionary;
    NSMutableDictionary *mut = [dictionary mutableCopy];
    NSMutableArray *mutList = [list mutableCopy];
    if (![item0[@"URL"] isKindOfClass:NSString.class]) {
        NSMutableDictionary *mutItem0 = [item0 mutableCopy];
        mutItem0[@"URL"] = url;
        mutList[0] = [mutItem0 copy];
    }
    mut[@"songList"] = [mutList copy];
    return [mut copy];
}

static int oneios_store_song_list_valid(NSDictionary *dictionary)
{
    return oneios_store_normalize_song_list(dictionary) != nil ? 1 : 0;
}

#if !ONEIOS_APPLEID_TEST
static BOOL oneios_is_main_thread(void);
static NSString *oneios_amd_url(void);
static NSDictionary *oneios_fetch_store_amd_headers(void);
#endif

static NSUInteger oneios_store_song_dp_len(NSDictionary *dictionary)
{
    if (![dictionary isKindOfClass:NSDictionary.class])
        return 0;
    NSArray *songList = [dictionary[@"songList"] isKindOfClass:NSArray.class] ? dictionary[@"songList"] : nil;
    if (songList.count == 0 || ![songList[0] isKindOfClass:NSDictionary.class])
        return 0;
    NSDictionary *item0 = static_cast<NSDictionary *>(songList[0]);
    id dp = item0[@"dpInfo"] ?: item0[@"dp-info"];
    if ([dp isKindOfClass:NSData.class])
        return static_cast<NSData *>(dp).length;
    if ([dp isKindOfClass:NSString.class])
        return static_cast<NSString *>(dp).length;
    return 0;
}

static void oneios_store_apply_cloned_headers(NSMutableURLRequest *request, NSDictionary *headers, NSURL *url,
                                              NSUInteger bodyLength, NSString *userAgent, BOOL keepThinning)
{
    BOOL hasCookie = NO;
    if ([headers isKindOfClass:NSDictionary.class]) {
        for (NSString *key in headers) {
            if (![key isKindOfClass:NSString.class])
                continue;
            if (oneios_store_name_equals_case_insensitive_c(key.UTF8String, "Content-Length") ||
                oneios_store_name_equals_case_insensitive_c(key.UTF8String, "X-Apple-ActionSignature") ||
                oneios_store_name_equals_case_insensitive_c(key.UTF8String, "Host")) {
                continue;
            }
            if (!keepThinning &&
                (oneios_store_name_equals_case_insensitive_c(key.UTF8String, "X-Apple-TA-Device") ||
                 oneios_store_name_equals_case_insensitive_c(key.UTF8String, "X-Apple-TA-OS-Version"))) {
                continue;
            }
            if (oneios_store_name_equals_case_insensitive_c(key.UTF8String, "Cookie"))
                hasCookie = YES;
            id value = headers[key];
            if ([value isKindOfClass:NSString.class])
                [request setValue:static_cast<NSString *>(value) forHTTPHeaderField:key];
        }
    }
    if (!hasCookie && url) {
        NSArray<NSHTTPCookie *> *cookies = [[NSHTTPCookieStorage sharedHTTPCookieStorage] cookiesForURL:url];
        if (cookies.count > 0) {
            NSDictionary<NSString *, NSString *> *ckHdrs = [NSHTTPCookie requestHeaderFieldsWithCookies:cookies];
            for (NSString *ckKey in ckHdrs) {
                [request setValue:ckHdrs[ckKey] forHTTPHeaderField:ckKey];
            }
        }
    }
#if !ONEIOS_APPLEID_TEST
    if (oneios_amd_url() != nil && !oneios_is_main_thread()) {
        NSDictionary *amd = oneios_fetch_store_amd_headers();
        if ([amd[@"X-Apple-AMD"] isKindOfClass:NSString.class] &&
            [amd[@"X-Apple-AMD-M"] isKindOfClass:NSString.class]) {
            [request setValue:amd[@"X-Apple-AMD"] forHTTPHeaderField:@"X-Apple-AMD"];
            [request setValue:amd[@"X-Apple-AMD-M"] forHTTPHeaderField:@"X-Apple-AMD-M"];
        }
    }
#endif
    [request setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
    [request setValue:[NSString stringWithFormat:@"%lu", static_cast<unsigned long>(bodyLength)]
        forHTTPHeaderField:@"Content-Length"];
    [request setValue:userAgent forHTTPHeaderField:@"User-Agent"];
}

static NSDictionary *oneios_store_fetch_volume_download_ua(NSDictionary *context, NSString *externalVersionId,
                                                           NSString *userAgentOverride, NSData **rawDataOut)
{
    NSString *adamId = context[@"adamId"];
    NSString *guid = context[@"guid"];
    NSString *host = context[@"host"] ?: @"p11-buy.itunes.apple.com";
    NSString *query = context[@"query"] ?: @"";
    NSString *userAgent = userAgentOverride ?: context[@"userAgent"] ?: oneios_store_default_user_agent;
    NSDictionary *headers = context[@"headers"];

    if (adamId.length == 0 || guid.length == 0)
        return nil;

    NSString *urlString = [NSString
        stringWithFormat:@"https://%@/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct%@", host, query];
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url)
        return nil;

    long long adamNum = [adamId longLongValue];
    NSMutableDictionary *bodyDictionary = [NSMutableDictionary dictionaryWithDictionary:@{
        @"salableAdamId" : (adamNum > 0 ? static_cast<id>(@(adamNum)) : static_cast<id>(adamId)),
        @"guid" : guid,
        @"creditDisplay" : @"",
        @"serialNumber" : @"0",
    }];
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

    oneios_store_apply_cloned_headers(request, headers, url, body.length, userAgent, NO);

    NSHTTPURLResponse *response = nil;
    NSData *data = oneios_store_http_sync(request, 16.0, &response, NULL);
    if (!response || response.statusCode != 200 || data.length == 0)
        return nil;

    id object = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil];
    if (![object isKindOfClass:NSDictionary.class])
        return nil;
    if (rawDataOut)
        *rawDataOut = data;
    return static_cast<NSDictionary *>(object);
}

static NSDictionary *oneios_store_fetch_volume_download(NSDictionary *context, NSString *externalVersionId,
                                                        NSData **rawDataOut)
{
    return oneios_store_fetch_volume_download_ua(context, externalVersionId, nil, rawDataOut);
}

static NSDictionary *oneios_store_fetch_redownload(NSDictionary *context, NSString *externalVersionId,
                                                   NSString *userAgentOverride, NSData **rawDataOut,
                                                   long *httpStatusOut)
{
    if (httpStatusOut)
        *httpStatusOut = 0;
    NSString *adamId = context[@"adamId"];
    NSString *guid = context[@"guid"];
    NSString *userAgent = userAgentOverride ?: context[@"userAgent"] ?: oneios_store_default_user_agent;
    if (adamId.length == 0 || guid.length == 0)
        return nil;

    NSString *urlString = [NSString stringWithFormat:@"https://downloaddispatch.itunes.apple.com/r/redownload?guid=%@",
                                                     guid];
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url)
        return nil;

    long long adamNum = [adamId longLongValue];
    NSMutableDictionary *bodyDict = [NSMutableDictionary dictionaryWithDictionary:@{
        @"salableAdamId" : (adamNum > 0 ? static_cast<id>(@(adamNum)) : static_cast<id>(adamId)),
        @"guid" : guid,
        @"creditDisplay" : @"",
        @"serialNumber" : @"0",
    }];
    NSString *cleanVersion = oneios_store_clean_external_version(externalVersionId);
    if (cleanVersion.length > 0)
        bodyDict[@"appExtVrsId"] = cleanVersion;

    NSData *bodyData = [NSPropertyListSerialization dataWithPropertyList:bodyDict
                                                                  format:NSPropertyListXMLFormat_v1_0
                                                                 options:0
                                                                   error:nil];
    if (bodyData.length == 0)
        return nil;

    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = @"POST";
    request.HTTPBody = bodyData;
    request.timeoutInterval = 16.0;
    oneios_store_apply_cloned_headers(request, context[@"headers"], url, bodyData.length, userAgent, NO);

    NSHTTPURLResponse *response = nil;
    NSData *data = oneios_store_http_sync(request, 16.0, &response, NULL);
    if (httpStatusOut)
        *httpStatusOut = response ? static_cast<long>(response.statusCode) : 0L;
    if (!response || response.statusCode != 200 || data.length == 0)
        return nil;

    id object = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil];
    if (![object isKindOfClass:NSDictionary.class])
        return nil;
    if (rawDataOut)
        *rawDataOut = data;
    return static_cast<NSDictionary *>(object);
}

static NSDictionary *oneios_store_clone_buy_product(NSDictionary *context, NSString *userAgent,
                                                    NSString *pathOverride, NSString *pricingOverride,
                                                    BOOL keepThinning, NSData **rawDataOut, long *httpStatusOut)
{
    if (httpStatusOut)
        *httpStatusOut = 0;
    NSDictionary *origBody = [context[@"body"] isKindOfClass:NSDictionary.class] ? context[@"body"] : nil;
    NSString *adamId = context[@"adamId"];
    NSString *guid = context[@"guid"];
    NSString *host = context[@"host"] ?: @"p11-buy.itunes.apple.com";
    NSString *path = pathOverride.length > 0
                         ? pathOverride
                         : ([context[@"path"] isKindOfClass:NSString.class] && [context[@"path"] length] > 0
                                ? context[@"path"]
                                : @"/WebObjects/MZBuy.woa/wa/buyProduct");
    NSString *query = context[@"query"] ?: @"";
    if (adamId.length == 0 || guid.length == 0 || !userAgent.length)
        return nil;

    NSString *urlString = [NSString stringWithFormat:@"https://%@%@%@", host, path, query];
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url)
        return nil;

    NSMutableDictionary *bodyDict = origBody ? [origBody mutableCopy] : [NSMutableDictionary dictionary];
    bodyDict[@"salableAdamId"] = adamId;
    bodyDict[@"guid"] = guid;
    bodyDict[@"needDiv"] = @"0";
    if (!bodyDict[@"productType"])
        bodyDict[@"productType"] = @"C";
    if (!bodyDict[@"creditDisplay"])
        bodyDict[@"creditDisplay"] = @"";
    if (pricingOverride.length > 0)
        bodyDict[@"pricingParameters"] = pricingOverride;
    [bodyDict removeObjectForKey:@"asn"];

    NSData *bodyData = [NSPropertyListSerialization dataWithPropertyList:bodyDict
                                                                  format:NSPropertyListXMLFormat_v1_0
                                                                 options:0
                                                                   error:nil];
    if (bodyData.length == 0)
        return nil;

    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = @"POST";
    request.HTTPBody = bodyData;
    request.timeoutInterval = 18.0;
    oneios_store_apply_cloned_headers(request, context[@"headers"], url, bodyData.length, userAgent, keepThinning);

    NSError *sigErr = nil;
    NSData *sig = oneios_sapd_sign_sync(bodyData, &sigErr);
    if (sig.length > 0) {
        [request setValue:[sig base64EncodedStringWithOptions:0] forHTTPHeaderField:@"X-Apple-ActionSignature"];
    }

    NSHTTPURLResponse *response = nil;
    NSData *data = oneios_store_http_sync(request, 18.0, &response, NULL);
    if (httpStatusOut)
        *httpStatusOut = response ? static_cast<long>(response.statusCode) : 0L;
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
static id oneios_ssv_signature_with_data(id self, SEL selector, id data, NSError *__autoreleasing *error)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id, NSError *__autoreleasing *)>(oneios_original_ssv_signature_with_data);
    NSUInteger inputLength = [data isKindOfClass:NSData.class] ? static_cast<NSData *>(data).length : 0;
    NSError *sapdError = nil;
    NSData *signature = oneios_sapd_sign_sync(data, &sapdError);
    if (signature.length > 0) {
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: SSVFairPlaySAPSession signatureWithData %lu B -> sapd %lu B",
               static_cast<unsigned long>(inputLength), static_cast<unsigned long>(signature.length));
        if (error)
            *error = nil;
        return signature;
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
    if (![data isKindOfClass:NSData.class] || !completionBlock) {
        original(self, selector, data, completionBlock);
        return;
    }
    NSUInteger inputLength = static_cast<NSData *>(data).length;
    oneios_sapd_sign_async(data, 20.0, ^(NSData *signature, NSError *error) {
        if (signature.length > 0) {
            os_log(OS_LOG_DEFAULT, "OneiOSAppleID: SSVFairPlaySAPSession signData(async) %lu B -> sapd %lu B",
                   static_cast<unsigned long>(inputLength), static_cast<unsigned long>(signature.length));
            completionBlock(signature, nil);
            return;
        }
        os_log_error(OS_LOG_DEFAULT,
                     "OneiOSAppleID: SSVFairPlaySAPSession signData(async) %lu B -> sapd unavailable (%{public}@), "
                     "falling back to native signing",
                     static_cast<unsigned long>(inputLength), error);
        original(self, selector, data, completionBlock);
    });
}

#if !ONEIOS_APPLEID_TEST
static BOOL oneios_get_cached_gsa_identity(NSString *__autoreleasing *ciOut, NSString *__autoreleasing *devIdOut,
                                           NSString *__autoreleasing *luOut);
#endif

/* --- One consistent store User-Agent, with /auth/v1/native/fast + opt-in STDRDL download rewrite --- */
static id oneios_maybe_rewrite_store_request(id request)
{
    if (![request isKindOfClass:NSURLRequest.class])
        return request;
    NSURLRequest *originalRequest = static_cast<NSURLRequest *>(request);
    NSString *host = originalRequest.URL.host;
    NSString *path = originalRequest.URL.path;

    /* Store auth: /auth/v1/native -> /auth/v1/native/fast + MacAppStore (dt:1) UA + X-Apple-I-MD-LU.
     * Live-verified on iOS 27.2.1 to return HTTP 200 (AS00) and pd.itunes HTTP 200 (ST00-PDC). */
    if ([originalRequest.HTTPMethod caseInsensitiveCompare:@"POST"] == NSOrderedSame &&
        [host caseInsensitiveCompare:@"auth.itunes.apple.com"] == NSOrderedSame &&
        [path isEqualToString:@"/auth/v1/native"]) {
        NSURLComponents *comps = [NSURLComponents componentsWithURL:originalRequest.URL resolvingAgainstBaseURL:NO];
        if (comps) {
            comps.path = @"/auth/v1/native/fast";
            NSURL *fastURL = comps.URL;
            if (fastURL) {
                NSMutableURLRequest *rewritten = [request isKindOfClass:NSMutableURLRequest.class]
                                                     ? static_cast<NSMutableURLRequest *>(request)
                                                     : [originalRequest mutableCopy];
                rewritten.URL = fastURL;
                [rewritten setValue:oneios_store_mac_fast_user_agent forHTTPHeaderField:@"User-Agent"];
#if !ONEIOS_APPLEID_TEST
                NSString *lu = nil;
                if (oneios_get_cached_gsa_identity(NULL, NULL, &lu) && lu.length > 0)
                    [rewritten setValue:lu forHTTPHeaderField:@"X-Apple-I-MD-LU"];
#endif
                os_log(OS_LOG_DEFAULT,
                       "OneiOSAppleID: rewrote POST /auth/v1/native -> /auth/v1/native/fast + AppStore/3.0 (dt:1)");
                return rewritten;
            }
        }
    }

    BOOL isBuy = [host isEqualToString:@"buy.itunes.apple.com"] || [host hasSuffix:@"-buy.itunes.apple.com"] ||
                 [path containsString:@"buyProduct"] || [path containsString:@"volumeStoreDownloadProduct"];
    BOOL wantsUserAgent = isBuy ||
                          [host isEqualToString:@"pd.itunes.apple.com"] ||
                          [host isEqualToString:@"entitlements.itunes.apple.com"] ||
                          ([host isEqualToString:@"auth.itunes.apple.com"] && [path hasPrefix:@"/auth/v1/native"]);
    if (!wantsUserAgent)
        return request;
    NSString *userAgent = oneios_store_user_agent();

    NSDictionary *body = nil;
    if (originalRequest.HTTPBody.length > 0) {
        id parsed = [NSPropertyListSerialization propertyListWithData:originalRequest.HTTPBody
                                                              options:0
                                                               format:NULL
                                                                error:nil];
        if ([parsed isKindOfClass:NSDictionary.class])
            body = static_cast<NSDictionary *>(parsed);
    }
    NSString *adamId = body ? [body[@"salableAdamId"] description] : nil;
    NSString *guid = body ? [body[@"guid"] description] : nil;
    NSString *pricingParameters = body ? [body[@"pricingParameters"] description] : nil;

    /* Opt-in (ONEIOS_STORE_DOWNLOAD=1): STDRDL buyProduct -> volumeStoreDownloadProduct without
     * the unprovisioned fairplayd.H2 kbsync, appExtVrsId forwarded as externalVersionId. */
    if (oneios_store_download_enabled() &&
        oneios_store_should_rewrite_stdrdl_c(path.UTF8String, pricingParameters.UTF8String, adamId.UTF8String,
                                             guid.UTF8String)) {
        NSString *externalVersionId = oneios_store_clean_external_version(body[@"appExtVrsId"]);
        NSString *query = originalRequest.URL.query.length
                              ? [NSString stringWithFormat:@"?%@", originalRequest.URL.query]
                              : @"";
        NSString *urlString = [NSString
            stringWithFormat:@"https://%@/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct%@",
                             host ?: @"p11-buy.itunes.apple.com", query];
        long long adamNum = [adamId longLongValue];
        NSMutableDictionary *newBody = [NSMutableDictionary dictionaryWithDictionary:@{
            @"salableAdamId" : (adamNum > 0 ? static_cast<id>(@(adamNum)) : static_cast<id>(adamId)),
            @"guid" : guid,
            @"creditDisplay" : @"",
            @"serialNumber" : @"0",
        }];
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
            NSDictionary *stdrdlCtx = oneios_store_context_for_request(originalRequest, body, userAgent);
            rewritten.URL = [NSURL URLWithString:urlString];
            rewritten.HTTPBody = newBodyData;
            [rewritten setValue:nil forHTTPHeaderField:@"X-Apple-ActionSignature"];
            [rewritten setValue:nil forHTTPHeaderField:@"X-Apple-TA-Device"];
            [rewritten setValue:nil forHTTPHeaderField:@"X-Apple-TA-OS-Version"];
            [rewritten setValue:[NSString stringWithFormat:@"%lu", static_cast<unsigned long>(newBodyData.length)]
                  forHTTPHeaderField:@"Content-Length"];
            [rewritten setValue:userAgent forHTTPHeaderField:@"User-Agent"];
            objc_setAssociatedObject(rewritten, &oneios_store_context_key, stdrdlCtx,
                                     OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: rewrote STDRDL buyProduct -> volumeStoreDownloadProduct adamId=%{public}@ "
                   "extVrsId=%{public}@",
                   adamId, externalVersionId ?: @"(auto)");
            return rewritten;
        }
    }

    NSMutableURLRequest *rewritten = [request isKindOfClass:NSMutableURLRequest.class]
                                       ? static_cast<NSMutableURLRequest *>(request)
                                       : [originalRequest mutableCopy];
    NSDictionary *buyCtx = nil;
    if (oneios_store_download_enabled() && body &&
        ([path containsString:@"buyProduct"] || [path containsString:@"volumeStoreDownloadProduct"])) {
        /* Capture nativeUserAgent BEFORE overwriting User-Agent on rewritten. */
        buyCtx = oneios_store_context_for_request(rewritten, body, userAgent);
    }
    [rewritten setValue:userAgent forHTTPHeaderField:@"User-Agent"];
    if (isBuy && ![userAgent hasPrefix:@"AppStore/"]) {
        [rewritten setValue:nil forHTTPHeaderField:@"X-Apple-TA-Device"];
        [rewritten setValue:nil forHTTPHeaderField:@"X-Apple-TA-OS-Version"];
    }
    if (isBuy && [path containsString:@"buyProduct"]) {
        NSString *bkeys = body ? [[[body allKeys] sortedArrayUsingSelector:@selector(caseInsensitiveCompare:)]
                                     componentsJoinedByString:@","]
                               : @"none";
        os_log(OS_LOG_DEFAULT,
               "OneiOSAppleID: buyProduct req host=%{public}@ adamId=%{public}@ guid=%{public}@ pp=%{public}@ "
               "sig=%lu taDev=%{public}@ bkeys=[%{public}@]",
               host ?: @"?", adamId ?: @"?", guid ?: @"?", pricingParameters ?: @"?",
               static_cast<unsigned long>([[rewritten valueForHTTPHeaderField:@"X-Apple-ActionSignature"] length]),
               [rewritten valueForHTTPHeaderField:@"X-Apple-TA-Device"] ?: @"none", bkeys);
    }
    if (buyCtx) {
        objc_setAssociatedObject(rewritten, &oneios_store_context_key, buyCtx, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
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

static void oneios_ams_create_data_task_signpost(id self, SEL selector, id request, unsigned long long signpostID,
                                                 id activity, id creationHandler, id requestCompletionHandler)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, unsigned long long, id, id, id)>(
        oneios_original_ams_create_data_task_signpost);
    id rewritten = oneios_maybe_rewrite_store_request(request);
    id effCreation = creationHandler;
    if (rewritten && objc_getAssociatedObject(rewritten, &oneios_store_context_key) != nil) {
        void (^origCreate)(id, id) = creationHandler ? [(void (^)(id, id))creationHandler copy] : nil;
        effCreation = ^(id task, id err) {
            if (task)
                oneios_store_attach_context(task, rewritten);
            if (origCreate)
                origCreate(task, err);
        };
    }
    if (original)
        original(self, selector, rewritten, signpostID, activity, effCreation, requestCompletionHandler);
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

/* --- Storefront suffix normalization (,32 -> ,29) --- */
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
    if ([self isKindOfClass:NSHTTPURLResponse.class]) {
        NSHTTPURLResponse *resp = static_cast<NSHTTPURLResponse *>(self);
        if (resp.statusCode == 429 && [resp.URL.host isEqualToString:@"auth.itunes.apple.com"]) {
            static uint32_t log429 = 0;
            uint32_t n = __atomic_fetch_add(&log429, 1u, __ATOMIC_RELAXED) + 1u;
            if (n <= 4u) {
                NSDictionary *d = [headers isKindOfClass:NSDictionary.class] ? static_cast<NSDictionary *>(headers) : nil;
                os_log(OS_LOG_DEFAULT,
                       "OneiOSAppleID: auth.itunes 429 #%u Retry-After=%{public}@ reason=%{public}@",
                       n, d[@"Retry-After"] ?: d[@"retry-after"] ?: @"none",
                       d[@"X-Apple-Reason"] ?: d[@"x-apple-reason"] ?: @"none");
            }
        }
    }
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

static id oneios_reverse_push_sampling_percentage_obj(id self, SEL selector, id task)
{
    (void)self;
    (void)selector;
    (void)task;
    /* iOS 27.2.1 returns AMSPromise<NSNumber *> (callers chain -thenWithBlock: on it). */
    Class promiseCls = objc_getClass("AMSPromise");
    SEL promiseSel = sel_registerName("promiseWithResult:");
    if (promiseCls && [static_cast<id>(promiseCls) respondsToSelector:promiseSel]) {
        return reinterpret_cast<id (*)(id, SEL, id)>(objc_msgSend)(static_cast<id>(promiseCls), promiseSel, @(0.0));
    }
    return @(0.0);
}

static long long oneios_ams_reverse_push_enabled(id self, SEL selector)
{
    (void)self;
    (void)selector;
    return 2; /* disabled */
}

static id oneios_ams_should_enable_rp(id self, SEL selector, id task)
{
    Class promiseCls = objc_getClass("AMSPromise");
    Class boolCls = objc_getClass("AMSBoolean");
    SEL boolSel = sel_registerName("booleanWithBool:");
    SEL promiseSel = sel_registerName("promiseWithResult:");
    if (promiseCls && boolCls && [static_cast<id>(boolCls) respondsToSelector:boolSel] &&
        [static_cast<id>(promiseCls) respondsToSelector:promiseSel]) {
        id noObj = reinterpret_cast<id (*)(id, SEL, BOOL)>(objc_msgSend)(static_cast<id>(boolCls), boolSel, NO);
        if (noObj) {
            id promise = reinterpret_cast<id (*)(id, SEL, id)>(objc_msgSend)(static_cast<id>(promiseCls), promiseSel,
                                                                             noObj);
            if (promise)
                return promise;
        }
    }
    auto original = reinterpret_cast<id (*)(id, SEL, id)>(oneios_original_ams_should_enable_rp);
    return original ? original(self, selector, task) : nil;
}

static void oneios_set_reverse_push_type(id self, SEL selector, long long type)
{
    (void)type;
    auto original = reinterpret_cast<void (*)(id, SEL, long long)>(oneios_original_set_reverse_push_type);
    original(self, selector, 0);
}

static long long oneios_reverse_push_type(id self, SEL selector)
{
    (void)self;
    (void)selector;
    return 0;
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

static id oneios_store_postprocess_decoded(id decoded, id rawData, id taskObject)
{
    if (!decoded || !oneios_store_download_enabled())
        return decoded;

    NSURLSessionTask *task =
        [taskObject isKindOfClass:NSURLSessionTask.class] ? static_cast<NSURLSessionTask *>(taskObject) : nil;
    if (!task)
        return decoded;
    if (objc_getAssociatedObject(task, &oneios_store_decoded_key) != nil)
        return decoded;
    NSHTTPURLResponse *response = [task.response isKindOfClass:NSHTTPURLResponse.class]
                                      ? static_cast<NSHTTPURLResponse *>(task.response)
                                      : nil;
    if (!response || response.statusCode != 200 || ![decoded isKindOfClass:NSDictionary.class])
        return decoded;

    NSString *host = response.URL.host;
    NSString *path = response.URL.path;
    BOOL isBuyProduct = [path containsString:@"buyProduct"];
    BOOL isVolumeDownload = [path containsString:@"volumeStoreDownloadProduct"];
    if ((!isBuyProduct && !isVolumeDownload) || !oneios_store_host_is_itunes_c(host.UTF8String))
        return decoded;
    objc_setAssociatedObject(task, &oneios_store_decoded_key, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    NSDictionary *dictionary = static_cast<NSDictionary *>(decoded);

    NSURLRequest *currentRequest = task.currentRequest ?: task.originalRequest;
    NSArray *songList = [dictionary[@"songList"] isKindOfClass:NSArray.class]
                            ? static_cast<NSArray *>(dictionary[@"songList"])
                            : nil;
    NSUInteger dpLen = 0;
    NSUInteger sinfCnt = 0;
    NSString *assetHost = @"none";
    if (songList.count > 0 && [songList[0] isKindOfClass:NSDictionary.class]) {
        NSDictionary *item0 = static_cast<NSDictionary *>(songList[0]);
        id dp = item0[@"dpInfo"] ?: item0[@"dp-info"];
        if ([dp isKindOfClass:NSData.class])
            dpLen = static_cast<NSData *>(dp).length;
        else if ([dp isKindOfClass:NSString.class])
            dpLen = static_cast<NSString *>(dp).length;
        id sinfs = item0[@"sinfs"];
        if ([sinfs isKindOfClass:NSArray.class])
            sinfCnt = static_cast<NSArray *>(sinfs).count;
        id au = item0[@"URL"] ?: item0[@"url"];
        if ([au isKindOfClass:NSString.class]) {
            NSURL *parsed = [NSURL URLWithString:static_cast<NSString *>(au)];
            if (parsed.host.length > 0)
                assetHost = parsed.host;
        }
    }
    NSString *dlgMsg = nil;
    NSString *dlgExpl = nil;
    if ([dictionary[@"dialog"] isKindOfClass:NSDictionary.class]) {
        NSDictionary *dlg = static_cast<NSDictionary *>(dictionary[@"dialog"]);
        if ([dlg[@"message"] isKindOfClass:NSString.class])
            dlgMsg = static_cast<NSString *>(dlg[@"message"]);
        if ([dlg[@"explanation"] isKindOfClass:NSString.class])
            dlgExpl = static_cast<NSString *>(dlg[@"explanation"]);
    }
    NSString *custMsg =
        [dictionary[@"customerMessage"] isKindOfClass:NSString.class] ? dictionary[@"customerMessage"] : nil;
    BOOL cancelBatch = [dictionary[@"cancel-purchase-batch"] respondsToSelector:@selector(boolValue)] &&
                       [dictionary[@"cancel-purchase-batch"] boolValue];
    os_log(OS_LOG_DEFAULT,
           "OneiOSAppleID: decode path=%{public}@ status=%{public}@ failureType=%{public}@ songs=%lu dp=%lu sinfs=%lu "
           "asset=%{public}@ dlg=%d cancel=%d msg=\"%{public}@\" expl=\"%{public}@\"",
           path ?: @"?", dictionary[@"status"] ?: @"nil", dictionary[@"failureType"] ?: @"nil",
           static_cast<unsigned long>(songList.count), static_cast<unsigned long>(dpLen),
           static_cast<unsigned long>(sinfCnt), assetHost, dictionary[@"dialog"] != nil ? 1 : 0,
           cancelBatch ? 1 : 0, dlgMsg ?: custMsg ?: @"none", dlgExpl ?: @"none");

    NSDictionary *context = objc_getAssociatedObject(task, &oneios_store_context_key);
    if (!context && currentRequest) {
        NSDictionary *body = nil;
        if (currentRequest.HTTPBody.length > 0) {
            id parsed = [NSPropertyListSerialization propertyListWithData:currentRequest.HTTPBody
                                                                  options:0
                                                                   format:NULL
                                                                    error:nil];
            if ([parsed isKindOfClass:NSDictionary.class])
                body = static_cast<NSDictionary *>(parsed);
        }
        context = oneios_store_context_for_request(currentRequest, body, oneios_store_user_agent());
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

    /* Case A2: buyProduct returned a songList with FairPlay dpInfo (dp > 0) -> try same-session
     * volumeStoreDownloadProduct to replace it with a plaintext (dp == 0) universal IPA. */
    if (isBuyProduct && oneios_store_song_list_valid(dictionary) && dpLen > 0) {
        NSString *adamId = context[@"adamId"] ?: @"?";
        NSData *vData = nil;
        NSDictionary *vDict = oneios_store_fetch_volume_download(context, context[@"appExtVrsId"], &vData);
        if (oneios_store_song_list_valid(vDict) && oneios_store_song_dp_len(vDict) == 0) {
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: replaced dp=%lu buyProduct with plaintext volumeStoreDownloadProduct adamId=%{public}@",
                   static_cast<unsigned long>(dpLen), adamId);
            NSDictionary *finalDict = vDict;
            NSDictionary *compatDict = nil;
            NSData *compatData = nil;
            if (oneios_store_resolve_compatible_download(context, vDict, vData, &compatDict, &compatData))
                finalDict = compatDict;
            return finalDict;
        }
    }

    /* Case B: volumeStoreDownloadProduct returned a songList -> ensure a guest-compatible
     * MinimumOSVersion build. */
    if (isVolumeDownload && oneios_store_song_list_valid(dictionary)) {
        NSData *originalData = [rawData isKindOfClass:NSData.class] ? static_cast<NSData *>(rawData) : nil;
        NSDictionary *compatDictionary = nil;
        NSData *compatData = nil;
        if (oneios_store_resolve_compatible_download(context, dictionary, originalData, &compatDictionary,
                                                     &compatData))
            return compatDictionary;
    }

    /* Case C: volumeStoreDownloadProduct transient failureType=5002 -> bounded retry (only on
     * transient 5002, never on auth errors like 2042/2071/2072). */
    if (isVolumeDownload && !oneios_store_song_list_valid(dictionary) && dictionary[@"failureType"] &&
        oneios_store_failure_type_is_transient_c([[dictionary[@"failureType"] description] UTF8String])) {
        NSString *adamId = context[@"adamId"] ?: @"?";
        const useconds_t retryDelays[2] = {500000, 1200000};
        for (int attempt = 0; attempt < 2; ++attempt) {
            usleep(retryDelays[attempt]);
            NSData *retryData = nil;
            NSDictionary *retry = oneios_store_fetch_volume_download(context, context[@"appExtVrsId"], &retryData);
            NSDictionary *norm = oneios_store_normalize_song_list(retry);
            id failureType = [retry isKindOfClass:NSDictionary.class] ? retry[@"failureType"] : nil;
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: volumeStoreDownloadProduct 5002 retry %d/2 adamId=%{public}@ -> songs=%d "
                   "failureType=%{public}@",
                   attempt + 1, adamId, norm != nil ? 1 : 0, failureType ?: @"nil");
            if (norm) {
                NSDictionary *finalDictionary = norm;
                NSDictionary *compatDictionary = nil;
                NSData *compatData = nil;
                if (oneios_store_resolve_compatible_download(context, norm, retryData, &compatDictionary,
                                                             &compatData))
                    finalDictionary = compatDictionary;
                return finalDictionary;
            }
            if (failureType &&
                !oneios_store_failure_type_is_transient_c([[failureType description] UTF8String]))
                break;
        }
    }
    (void)&oneios_store_fetch_redownload;

    /* Case D: buyProduct rejected with Mac-incompat ("not compatible with your Mac" / "requires macOS"):
     * only try same-session volumeStoreDownloadProduct (in case already owned); do NOT send mismatched-UA
     * buyProduct retries which trigger ft=2071 and invalidate the live Store session. */
    if (isBuyProduct && !oneios_store_song_list_valid(dictionary) && ![context[@"isIAP"] boolValue]) {
        NSString *combinedMsg = [NSString stringWithFormat:@"%@ %@ %@", dlgMsg ?: @"", dlgExpl ?: @"", custMsg ?: @""];
        NSString *lowMsg = combinedMsg.lowercaseString;
        BOOL isMacIncompat = [lowMsg containsString:@"compatible with your mac"] ||
                             [lowMsg containsString:@"requires macos"] ||
                             [lowMsg containsString:@"not compatible"] ||
                             (cancelBatch && ([lowMsg containsString:@"mac"] || [lowMsg containsString:@"compat"]));
        if (isMacIncompat) {
            NSString *adamId = context[@"adamId"] ?: @"?";
            NSData *vData = nil;
            NSDictionary *vDict = oneios_store_fetch_volume_download(context, context[@"appExtVrsId"], &vData);
            if (oneios_store_song_list_valid(vDict)) {
                os_log(OS_LOG_DEFAULT,
                       "OneiOSAppleID: Mac-incompat volumeStore HIT adamId=%{public}@ dp=%lu",
                       adamId, static_cast<unsigned long>(oneios_store_song_dp_len(vDict)));
                NSDictionary *finalDict = vDict;
                NSDictionary *compatDict = nil;
                NSData *compatData = nil;
                if (oneios_store_resolve_compatible_download(context, vDict, vData, &compatDict, &compatData))
                    finalDict = compatDict;
                return finalDict;
            }
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: Mac-incompat volumeStore miss adamId=%{public}@ ft=%{public}@",
                   adamId, [vDict isKindOfClass:NSDictionary.class] ? (vDict[@"failureType"] ?: @"nil") : @"nil");
        }
    }
    (void)oneios_store_itunes_user_agent;
    (void)oneios_store_configurator_user_agent;
    (void)oneios_store_ios_fallback_user_agent;
    (void)&oneios_store_clone_buy_product;

    return decoded;
}

static void oneios_log_store_non200(id rawData, id taskObject)
{
    if (![taskObject isKindOfClass:NSURLSessionTask.class])
        return;
    NSURLSessionTask *task = static_cast<NSURLSessionTask *>(taskObject);
    if (![task.response isKindOfClass:NSHTTPURLResponse.class])
        return;
    NSHTTPURLResponse *resp = static_cast<NSHTTPURLResponse *>(task.response);
    NSString *host = resp.URL.host ?: @"";
    NSString *path = resp.URL.path ?: @"/";
    BOOL interesting = [host isEqualToString:@"auth.itunes.apple.com"] ||
                       [path containsString:@"buyProduct"] ||
                       [path containsString:@"volumeStoreDownloadProduct"];
    if (!interesting || resp.statusCode == 200)
        return;
    NSMutableArray<NSString *> *rh = [NSMutableArray array];
    NSDictionary *hdrs = resp.allHeaderFields;
    if ([hdrs isKindOfClass:NSDictionary.class]) {
        for (id k in hdrs) {
            if (![k isKindOfClass:NSString.class])
                continue;
            NSString *ks = static_cast<NSString *>(k);
            if ([ks caseInsensitiveCompare:@"Set-Cookie"] == NSOrderedSame) {
                [rh addObject:[NSString stringWithFormat:@"Set-Cookie(len=%lu)",
                                                         static_cast<unsigned long>([hdrs[k] description].length)]];
            } else {
                [rh addObject:[NSString stringWithFormat:@"%@=%@", ks, [hdrs[k] description]]];
            }
        }
    }
    NSString *bodyPreview = @"(empty)";
    if ([rawData isKindOfClass:NSData.class] && static_cast<NSData *>(rawData).length > 0) {
        NSData *d = static_cast<NSData *>(rawData);
        NSUInteger take = MIN(d.length, static_cast<NSUInteger>(1536));
        NSString *s = [[NSString alloc] initWithBytes:d.bytes length:take encoding:NSUTF8StringEncoding];
        bodyPreview = s ?: [NSString stringWithFormat:@"(binary %lu B)", static_cast<unsigned long>(d.length)];
    }
    os_log(OS_LOG_DEFAULT,
           "OneiOSAppleID: store non-200 status=%ld host=%{public}@ path=%{public}@ hdrs=[%{public}@] body=%{public}@",
           static_cast<long>(resp.statusCode), host, path, [rh componentsJoinedByString:@"; "], bodyPreview);
}

static id oneios_store_protocol_decode(id self, SEL selector, id mutableData, id taskObject,
                                       NSError *__autoreleasing *error)
{
    oneios_log_store_non200(mutableData, taskObject);
    auto original = reinterpret_cast<id (*)(id, SEL, id, id, NSError *__autoreleasing *)>(
        oneios_original_store_protocol_decode);
    id decoded = original(self, selector, mutableData, taskObject, error);
    if (!decoded || (error && *error != nil))
        return decoded;
    return oneios_store_postprocess_decoded(decoded, mutableData, taskObject);
}

static id oneios_store_protocol_decode_data(id self, SEL selector, id data, id taskObject,
                                            NSError *__autoreleasing *error)
{
    oneios_log_store_non200(data, taskObject);
    auto original = reinterpret_cast<id (*)(id, SEL, id, id, NSError *__autoreleasing *)>(
        oneios_original_store_protocol_decode_data);
    id decoded = original(self, selector, data, taskObject, error);
    if (!decoded || (error && *error != nil))
        return decoded;
    return oneios_store_postprocess_decoded(decoded, data, taskObject);
}

static void oneios_purchase_proto_handle(id self, SEL selector, id task, id metrics, id decodedObject,
                                         id completionHandler)
{
    id effective = oneios_store_postprocess_decoded(decodedObject, nil, task);
    auto original = reinterpret_cast<void (*)(id, SEL, id, id, id, id)>(oneios_original_purchase_proto_handle);
    if (original)
        original(self, selector, task, metrics, effective, completionHandler);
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
    static const char *const kCreateDataTaskSignpostArgs[] = {"@", ":", "@", "INT", "@", "@", "@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    oneios_try_hook(&ok, &first, amsURLSession, "dataTaskWithRequest:signpostID:completionHandler:", "@",
                    kDataTaskSignpostArgs, sizeof(kDataTaskSignpostArgs) / sizeof(kDataTaskSignpostArgs[0]),
                    reinterpret_cast<IMP>(oneios_ams_data_task_signpost), &oneios_original_ams_data_task_signpost,
                    &oneios_ams_data_task_signpost_hooked,
                    @"-[AMSURLSession dataTaskWithRequest:signpostID:completionHandler:]");
    oneios_try_hook(&ok, &first, amsURLSession,
                    "createDataTaskWithRequest:signpostID:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:",
                    "v", kCreateDataTaskSignpostArgs,
                    sizeof(kCreateDataTaskSignpostArgs) / sizeof(kCreateDataTaskSignpostArgs[0]),
                    reinterpret_cast<IMP>(oneios_ams_create_data_task_signpost),
                    &oneios_original_ams_create_data_task_signpost, &oneios_ams_create_data_task_signpost_hooked,
                    @"-[AMSURLSession createDataTaskWithRequest:signpostID:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:]");
    oneios_try_hook(&ok, &first, amsURLSession, "dataTaskWithRequest:completionHandler:", "@",
                    kDataTaskCompletionArgs, sizeof(kDataTaskCompletionArgs) / sizeof(kDataTaskCompletionArgs[0]),
                    reinterpret_cast<IMP>(oneios_ams_data_task_completion), &oneios_original_ams_data_task_completion,
                    &oneios_ams_data_task_completion_hooked,
                    @"-[AMSURLSession dataTaskWithRequest:completionHandler:]");
    oneios_try_hook(&ok, &first, amsURLSession, "dataTaskWithRequest:", "@", kDataTaskArgs,
                    sizeof(kDataTaskArgs) / sizeof(kDataTaskArgs[0]), reinterpret_cast<IMP>(oneios_ams_data_task),
                    &oneios_original_ams_data_task, &oneios_ams_data_task_hooked,
                    @"-[AMSURLSession dataTaskWithRequest:]");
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
    static const char *const kSetterTypeArgs[] = {"@", ":", "INT"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    if (purchaseProtocolHandler) {
        Class meta = object_getClass(purchaseProtocolHandler);
        Method m = meta ? class_getInstanceMethod(meta, sel_registerName("reversePushSamplingPercentageForTask:")) : NULL;
        char *retType = m ? method_copyReturnType(m) : NULL;
        BOOL returnsObj = (retType != NULL && retType[0] == '@');
        free(retType);
        oneios_try_hook(&ok, &first, meta, "reversePushSamplingPercentageForTask:", returnsObj ? "@" : "d", kTaskArgs,
                        sizeof(kTaskArgs) / sizeof(kTaskArgs[0]),
                        returnsObj ? reinterpret_cast<IMP>(oneios_reverse_push_sampling_percentage_obj)
                                   : reinterpret_cast<IMP>(oneios_reverse_push_sampling_percentage),
                        &oneios_original_reverse_push_sampling_percentage,
                        &oneios_reverse_push_sampling_percentage_hooked,
                        @"+[AMSPurchaseProtocolHandler reversePushSamplingPercentageForTask:]");
    }
    if (urlRequestProperties) {
        oneios_try_hook(&ok, &first, urlRequestProperties, "setReversePushType:", "v", kSetterTypeArgs,
                        sizeof(kSetterTypeArgs) / sizeof(kSetterTypeArgs[0]),
                        reinterpret_cast<IMP>(oneios_set_reverse_push_type),
                        &oneios_original_set_reverse_push_type, &oneios_set_reverse_push_type_hooked,
                        @"-[AMSURLRequestProperties setReversePushType:]");
        oneios_try_hook(&ok, &first, urlRequestProperties, "reversePushType", "q", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_reverse_push_type), &oneios_original_reverse_push_type,
                        &oneios_reverse_push_type_hooked, @"-[AMSURLRequestProperties reversePushType]");
    }
    Class amsDefaults = objc_getClass("AMSDefaults");
    if (amsDefaults) {
        Class meta = object_getClass(amsDefaults);
        oneios_try_hook(&ok, &first, meta, "reversePushEnabled", "INT", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_ams_reverse_push_enabled),
                        &oneios_original_ams_reverse_push_enabled, &oneios_ams_reverse_push_enabled_hooked,
                        @"+[AMSDefaults reversePushEnabled]");
    }
    Class urlProtocolHandler = objc_getClass("AMSURLProtocolHandler");
    if (urlProtocolHandler) {
        oneios_try_hook(&ok, &first, urlProtocolHandler, "shouldEnableReversePushForTask:", "@", kTaskArgs,
                        sizeof(kTaskArgs) / sizeof(kTaskArgs[0]),
                        reinterpret_cast<IMP>(oneios_ams_should_enable_rp),
                        &oneios_original_ams_should_enable_rp, &oneios_ams_should_enable_rp_hooked,
                        @"-[AMSURLProtocolHandler shouldEnableReversePushForTask:]");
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
    static const char *const kDecodeArgs[] = {"@", ":", "@", "@", "^@"};
    static const char *const kProtoHandleArgs[] = {"@", ":", "@", "@", "@", "@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    if (amsURLProtocolHandler) {
        oneios_try_hook(&ok, &first, amsURLProtocolHandler, "decodeMutableData:task:error:", "@", kDecodeArgs,
                        sizeof(kDecodeArgs) / sizeof(kDecodeArgs[0]),
                        reinterpret_cast<IMP>(oneios_store_protocol_decode),
                        &oneios_original_store_protocol_decode, &oneios_store_protocol_decode_hooked,
                        @"-[AMSURLProtocolHandler decodeMutableData:task:error:]");
        oneios_try_hook(&ok, &first, amsURLProtocolHandler, "decodeData:task:error:", "@", kDecodeArgs,
                        sizeof(kDecodeArgs) / sizeof(kDecodeArgs[0]),
                        reinterpret_cast<IMP>(oneios_store_protocol_decode_data),
                        &oneios_original_store_protocol_decode_data, &oneios_store_protocol_decode_data_hooked,
                        @"-[AMSURLProtocolHandler decodeData:task:error:]");
    }
    Class purchaseProto = objc_getClass("AMSPurchaseProtocolHandler");
    if (purchaseProto) {
        oneios_try_hook(&ok, &first, purchaseProto, "handleCompletionWithTask:metrics:decodedObject:completionHandler:",
                        "v", kProtoHandleArgs, sizeof(kProtoHandleArgs) / sizeof(kProtoHandleArgs[0]),
                        reinterpret_cast<IMP>(oneios_purchase_proto_handle), &oneios_original_purchase_proto_handle,
                        &oneios_purchase_proto_handle_hooked,
                        @"-[AMSPurchaseProtocolHandler handleCompletionWithTask:metrics:decodedObject:completionHandler:]");
    }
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
    oneios_original_ams_create_data_task_signpost = NULL;
    oneios_original_ams_data_task_completion = NULL;
    oneios_original_ams_data_task = NULL;
    oneios_original_ac_set_storefront = NULL;
    oneios_original_ac_set_storefront_media_type = NULL;
    oneios_original_http_value_for_header_field = NULL;
    oneios_original_http_all_header_fields = NULL;
    oneios_original_reverse_push_sampling_percentage = NULL;
    oneios_original_set_reverse_push_type = NULL;
    oneios_original_reverse_push_type = NULL;
    oneios_original_ams_reverse_push_enabled = NULL;
    oneios_original_ams_should_enable_rp = NULL;
    oneios_original_store_protocol_decode = NULL;
    oneios_original_store_protocol_decode_data = NULL;
    oneios_original_purchase_proto_handle = NULL;
    oneios_ssv_signature_with_data_hooked = NO;
    oneios_ssv_sign_data_completion_hooked = NO;
    oneios_ams_data_task_signpost_hooked = NO;
    oneios_ams_create_data_task_signpost_hooked = NO;
    oneios_ams_data_task_completion_hooked = NO;
    oneios_ams_data_task_hooked = NO;
    oneios_ac_set_storefront_hooked = NO;
    oneios_ac_set_storefront_media_type_hooked = NO;
    oneios_http_value_for_header_field_hooked = NO;
    oneios_http_all_header_fields_hooked = NO;
    oneios_reverse_push_sampling_percentage_hooked = NO;
    oneios_set_reverse_push_type_hooked = NO;
    oneios_reverse_push_type_hooked = NO;
    oneios_ams_reverse_push_enabled_hooked = NO;
    oneios_ams_should_enable_rp_hooked = NO;
    oneios_store_protocol_decode_hooked = NO;
    oneios_store_protocol_decode_data_hooked = NO;
    oneios_purchase_proto_handle_hooked = NO;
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
static oneios_backoff_state_t oneios_ani_cb = {0u, 0LL};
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
 * otherwise kill the request. The whole exchange is bounded by `total_ms` (250 ms on the main
 * thread, see rw_sync_http_loopback_timeout_ms).
 */
static NSData *oneios_loopback_http_request(uint16_t port, const char *path, NSString *method,
                                            NSDictionary<NSString *, NSString *> *hdrs, NSData *reqBody, int connect_ms,
                                            int total_ms, size_t max_body, long *status_out, int *connect_err_out)
{
    if (status_out)
        *status_out = 0;
    if (connect_err_out)
        *connect_err_out = 0;
    if (port == 0u || path == NULL || path[0] != '/' || total_ms <= 0 || max_body == 0u)
        return nil;
    int64_t deadline_ms = oneios_monotonic_ms() + (int64_t)total_ms;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        if (connect_err_out)
            *connect_err_out = errno;
        return nil;
    }
    oneios_configure_loopback_socket(fd, connect_ms > 0 ? connect_ms : 100, total_ms);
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
static NSDictionary *oneios_provider_get_json(NSString *urlStr)
{
    if (urlStr == nil)
        return nil;
    if (oneios_in_anisette_fetch > 0)
        return nil;
    int64_t now_ms = oneios_monotonic_ms();
    pthread_mutex_lock(&oneios_ani_cb_mu);
    BOOL cbOpen = oneios_backoff_is_open(&oneios_ani_cb, now_ms) ? YES : NO;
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
            int64_t total_ms = rw_sync_http_loopback_timeout_ms(12, is_main);
            int conn_ms = is_main ? 80 : 1000;
            for (int attempt = 0;; attempt++) {
                status = 0;
                respData = oneios_loopback_http_request(port, path, @"GET",
                                                        @{@"User-Agent": @"OneiOSAnisette/1.0",
                                                          @"Accept": @"application/json"},
                                                        nil, conn_ms, (int)total_ms, 65536u, &status, NULL);
                if (is_main || !oneios_anisette_should_retry_connect(true, status, attempt))
                    break;
                usleep(100000);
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

    if (status == 0 || status == 503) {
        pthread_mutex_lock(&oneios_ani_cb_mu);
        (void)oneios_backoff_record_failure(&oneios_ani_cb, oneios_monotonic_ms(), 2000LL, 16000LL);
        pthread_mutex_unlock(&oneios_ani_cb_mu);
        return nil;
    }
    pthread_mutex_lock(&oneios_ani_cb_mu);
    oneios_backoff_record_success(&oneios_ani_cb);
    pthread_mutex_unlock(&oneios_ani_cb_mu);
    if (status != 200 || respData == nil)
        return nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
    return [parsed isKindOfClass:[NSDictionary class]] ? (NSDictionary *)parsed : nil;
}

/* Type-1 GrandSlam Anisette headers from the provider (X-Apple-I-MD*, ...).
 * When include_gsa_meta is YES, also retains X-Redwood-GSA-Client-Info / X-Redwood-GSA-Device-Id
 * for GSA/iCloud identity alignment (never returned to generic callers). */
static NSDictionary *oneios_fetch_anisette_headers_ex(BOOL include_gsa_meta, BOOL force_reprovision)
{
    NSString *base = oneios_anisette_base_url();
    if (base == nil)
        return nil;
    NSString *endpoint = force_reprovision ? [base stringByAppendingString:@"/reprovision"]
                                           : [base stringByAppendingString:@"/"];
    NSDictionary *dict = oneios_provider_get_json(endpoint);
    if (dict == nil)
        return nil;
    id otp = dict[@"X-Apple-I-MD"];
    id mid = dict[@"X-Apple-I-MD-M"];
    if (![otp isKindOfClass:[NSString class]] || [(NSString *)otp length] == 0 ||
        ![mid isKindOfClass:[NSString class]] || [(NSString *)mid length] == 0)
        return nil;
    NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:14];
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
    if (include_gsa_meta) {
        id gsaCi = dict[@"X-Redwood-GSA-Client-Info"];
        id gsaDevId = dict[@"X-Redwood-GSA-Device-Id"];
        if ([gsaCi isKindOfClass:[NSString class]] && [(NSString *)gsaCi length] > 0 &&
            [gsaDevId isKindOfClass:[NSString class]] && [(NSString *)gsaDevId length] > 0) {
            out[@"X-Redwood-GSA-Client-Info"] = gsaCi;
            out[@"X-Redwood-GSA-Device-Id"] = gsaDevId;
        }
    }
    if (out[@"X-Apple-I-MD-RINFO"] == nil)
        out[@"X-Apple-I-MD-RINFO"] =
            [NSString stringWithFormat:@"%llu", (unsigned long long)ONEIOS_ANISETTE_DEFAULT_RINFO];
    return out;
}

static NSDictionary *oneios_fetch_anisette_headers(void)
{
    return oneios_fetch_anisette_headers_ex(NO, NO);
}

static pthread_mutex_t oneios_gsa_id_mu = PTHREAD_MUTEX_INITIALIZER;
static NSString *oneios_gsa_cached_ci;
static NSString *oneios_gsa_cached_did;
static NSString *oneios_gsa_cached_lu;
static int64_t oneios_gsa_cache_ts_ms = 0;
static int64_t oneios_last_reprov_ms = 0;

static BOOL oneios_get_cached_gsa_identity(NSString *__autoreleasing *ciOut, NSString *__autoreleasing *didOut,
                                           NSString *__autoreleasing *luOut)
{
    int64_t now_ms = oneios_monotonic_ms();
    int64_t cached_ts = __atomic_load_n(&oneios_gsa_cache_ts_ms, __ATOMIC_ACQUIRE);
    if (cached_ts > 0 && (now_ms - cached_ts) >= 0 && (now_ms - cached_ts) < 60000LL) {
        pthread_mutex_lock(&oneios_gsa_id_mu);
        NSString *ci = oneios_gsa_cached_ci;
        NSString *did = oneios_gsa_cached_did;
        NSString *lu = oneios_gsa_cached_lu;
        pthread_mutex_unlock(&oneios_gsa_id_mu);
        if (ci.length > 0 && did.length > 0) {
            if (ciOut)
                *ciOut = ci;
            if (didOut)
                *didOut = did;
            if (luOut)
                *luOut = lu;
            return YES;
        }
    }
    NSDictionary *hdrs = oneios_fetch_anisette_headers_ex(YES, NO);
    id ciObj = hdrs[@"X-Redwood-GSA-Client-Info"];
    id didObj = hdrs[@"X-Redwood-GSA-Device-Id"];
    id luObj = hdrs[@"X-Apple-I-MD-LU"];
    if (![ciObj isKindOfClass:[NSString class]] || [(NSString *)ciObj length] == 0 ||
        ![didObj isKindOfClass:[NSString class]] || [(NSString *)didObj length] == 0)
        return NO;
    NSString *ciStr = [(NSString *)ciObj copy];
    NSString *didStr = [(NSString *)didObj copy];
    NSString *luStr =
        ([luObj isKindOfClass:[NSString class]] && [(NSString *)luObj length] > 0) ? [(NSString *)luObj copy] : nil;
    pthread_mutex_lock(&oneios_gsa_id_mu);
    oneios_gsa_cached_ci = ciStr;
    oneios_gsa_cached_did = didStr;
    oneios_gsa_cached_lu = luStr;
    pthread_mutex_unlock(&oneios_gsa_id_mu);
    __atomic_store_n(&oneios_gsa_cache_ts_ms, now_ms, __ATOMIC_RELEASE);
    if (ciOut)
        *ciOut = ciStr;
    if (didOut)
        *didOut = didStr;
    if (luOut)
        *luOut = luStr;
    return YES;
}

static uint32_t oneios_reprov_window_cnt = 0;
static int64_t oneios_reprov_window_start_ms = 0;

static BOOL oneios_trigger_anisette_reprovision(const char *reason)
{
    int64_t now_ms = oneios_monotonic_ms();
    int64_t win_start = __atomic_load_n(&oneios_reprov_window_start_ms, __ATOMIC_ACQUIRE);
    if (win_start == 0 || (now_ms - win_start) >= 30000LL) {
        __atomic_store_n(&oneios_reprov_window_start_ms, now_ms, __ATOMIC_RELEASE);
        __atomic_store_n(&oneios_reprov_window_cnt, 0u, __ATOMIC_RELEASE);
    }
    uint32_t cnt = __atomic_fetch_add(&oneios_reprov_window_cnt, 1u, __ATOMIC_RELAXED) + 1u;
    if (cnt > 2u) {
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: anisette reprovision loop guard (%{public}s, cnt=%u) -> stop retrying",
               reason ? reason : "?", cnt);
        return NO;
    }
    int64_t prev_ms = __atomic_load_n(&oneios_last_reprov_ms, __ATOMIC_ACQUIRE);
    if (prev_ms > 0 && (now_ms - prev_ms) < 15000LL)
        return oneios_fetch_anisette_headers_ex(NO, NO) != nil;
    if (!__atomic_compare_exchange_n(&oneios_last_reprov_ms, &prev_ms, now_ms, false, __ATOMIC_ACQ_REL,
                                     __ATOMIC_ACQUIRE))
        return oneios_fetch_anisette_headers_ex(NO, NO) != nil;
    __atomic_store_n(&oneios_gsa_cache_ts_ms, 0, __ATOMIC_RELEASE);
    NSDictionary *hdrs = oneios_fetch_anisette_headers_ex(YES, YES);
    os_log(OS_LOG_DEFAULT, "OneiOSAppleID: anisette reprovision (%{public}s) -> ok=%d", reason ? reason : "?",
           hdrs != nil ? 1 : 0);
    return hdrs != nil;
}

static BOOL oneios_url_wants_aligned_identity(const char *url)
{
    if (!url || url[0] == '\0')
        return NO;
    if (oneios_url_is_gsa_host_c(url))
        return YES;
    return oneios_wants_icloud_align && oneios_url_is_icloud_host_c(url);
}

static void oneios_dict_set_key_ci(NSMutableDictionary *dict, NSString *key, id val)
{
    if (!dict || !key)
        return;
    NSMutableArray<NSString *> *dups = nil;
    for (id ek in dict) {
        if ([ek isKindOfClass:[NSString class]] && [(NSString *)ek caseInsensitiveCompare:key] == NSOrderedSame &&
            ![(NSString *)ek isEqualToString:key]) {
            if (!dups)
                dups = [NSMutableArray arrayWithCapacity:2];
            [dups addObject:(NSString *)ek];
        }
    }
    for (NSString *dk in dups)
        [dict removeObjectForKey:dk];
    if (val != nil)
        dict[key] = val;
}

static uint32_t oneios_gsa_align_log_cnt = 0;

static void oneios_apply_gsa_identity_to_mreq(NSMutableURLRequest *mreq, NSDictionary *hdrs, const char *tag)
{
    if (!mreq)
        return;
    NSString *reqUrlStr = mreq.URL.absoluteString;
    if (!reqUrlStr || !oneios_url_wants_aligned_identity(reqUrlStr.UTF8String))
        return;
    BOOL isIcloud = oneios_url_is_icloud_host_c(reqUrlStr.UTF8String) ? YES : NO;
    NSString *gsaCi = nil;
    NSString *gsaDevId = nil;
    NSString *gsaLu = nil;
    if (hdrs) {
        id ciObj = hdrs[@"X-Redwood-GSA-Client-Info"];
        id didObj = hdrs[@"X-Redwood-GSA-Device-Id"];
        id luObj = hdrs[@"X-Apple-I-MD-LU"];
        if ([ciObj isKindOfClass:[NSString class]] && [(NSString *)ciObj length] > 0)
            gsaCi = (NSString *)ciObj;
        if ([didObj isKindOfClass:[NSString class]] && [(NSString *)didObj length] > 0)
            gsaDevId = (NSString *)didObj;
        if ([luObj isKindOfClass:[NSString class]] && [(NSString *)luObj length] > 0)
            gsaLu = (NSString *)luObj;
    }
    if (!gsaCi || !gsaDevId)
        (void)oneios_get_cached_gsa_identity(&gsaCi, &gsaDevId, &gsaLu);
    if (gsaCi.length == 0 || gsaDevId.length == 0)
        return;
    [mreq setValue:gsaCi forHTTPHeaderField:@"X-MMe-Client-Info"];
    [mreq setValue:gsaDevId forHTTPHeaderField:@"X-Mme-Device-Id"];
    [mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-I-Provisioning-Device-Id"];
    if (isIcloud) {
        [mreq setValue:gsaDevId forHTTPHeaderField:@"Device-UDID"];
        [mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-Device-Id"];
        if ([mreq valueForHTTPHeaderField:@"X-Client-UDID"] != nil)
            [mreq setValue:gsaDevId forHTTPHeaderField:@"X-Client-UDID"];
    }
    if (gsaLu.length > 0)
        [mreq setValue:gsaLu forHTTPHeaderField:@"X-Apple-I-MD-LU"];
    if ([mreq valueForHTTPHeaderField:@"X-Apple-I-SRL-NO"] != nil)
        [mreq setValue:@"0" forHTTPHeaderField:@"X-Apple-I-SRL-NO"];
    if (__atomic_fetch_add(&oneios_gsa_align_log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: aligned %{public}s host=%{public}@", tag ? tag : "?",
               mreq.URL.host ?: @"?");
    }
}

/* Loopback Absinthe/NAC sign against sapd-ios (POST http://127.0.0.1:8099/nac/sign). */
static pthread_mutex_t oneios_nac_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static oneios_backoff_state_t oneios_nac_cb = {0u, 0LL};
static uint32_t oneios_nac_log_cnt = 0;

static NSData *oneios_sapd_nac_sign(NSData *body)
{
    if (oneios_is_main_thread())
        return nil;
    int64_t now_ms = oneios_monotonic_ms();
    pthread_mutex_lock(&oneios_nac_cb_mu);
    BOOL cbOpen = oneios_backoff_is_open(&oneios_nac_cb, now_ms) ? YES : NO;
    pthread_mutex_unlock(&oneios_nac_cb_mu);
    if (cbOpen)
        return nil;
    NSData *payload = body ?: [NSData data];
    long status = 0;
    int conn_err = 0;
    NSData *resp = oneios_loopback_http_request(8099u, "/nac/sign", @"POST",
                                                @{@"Content-Type": @"application/octet-stream"}, payload, 250, 8000,
                                                65536u, &status, &conn_err);
    if (status == 200 && resp != nil && resp.length > 0u && resp.length <= 16384u) {
        pthread_mutex_lock(&oneios_nac_cb_mu);
        oneios_backoff_record_success(&oneios_nac_cb);
        pthread_mutex_unlock(&oneios_nac_cb_mu);
        if (__atomic_fetch_add(&oneios_nac_log_cnt, 1u, __ATOMIC_RELAXED) < 12u) {
            os_log(OS_LOG_DEFAULT, "OneiOSAppleID: sapd /nac/sign ok (in=%lu out=%lu)",
                   static_cast<unsigned long>(payload.length), static_cast<unsigned long>(resp.length));
        }
        return resp;
    }
    int64_t base_ms = 3000LL, max_ms = 30000LL;
    rw_sapd_backoff_bounds_ms(conn_err, &base_ms, &max_ms);
    pthread_mutex_lock(&oneios_nac_cb_mu);
    (void)oneios_backoff_record_failure(&oneios_nac_cb, oneios_monotonic_ms(), base_ms, max_ms);
    pthread_mutex_unlock(&oneios_nac_cb_mu);
    return nil;
}

/* Type-2 store AMD headers (X-Apple-AMD, X-Apple-AMD-M) from ONEIOS_AMD_URL. */
static NSDictionary *oneios_fetch_store_amd_headers(void)
{
    NSString *amd = oneios_amd_url();
    if (amd == nil)
        return oneios_fetch_anisette_headers();
    NSDictionary *dict = oneios_provider_get_json(amd);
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

/* --- AuthKit provider hooks. All completion-based; the relay runs off the main thread. --- */

static IMP oneios_orig_svc_att_req;
static IMP oneios_orig_svc_iatt_req;
static IMP oneios_orig_svc_att_dev;
static IMP oneios_orig_svc_fetch_ctx;
static IMP oneios_orig_svc_fetch_dev;
static IMP oneios_orig_svc_prov_ctx;
static IMP oneios_orig_svc_prov_dev;
static IMP oneios_orig_svc_sync_ctx;
static IMP oneios_orig_svc_sync_dev;
static IMP oneios_orig_svc_erase_dev;
static IMP oneios_orig_svc_reset_id;
static IMP oneios_orig_svc_time_adj;
static IMP oneios_orig_svc_legacy_dev;
static IMP oneios_orig_svc_legacy_ctx;
static IMP oneios_orig_nat_fetch;
static IMP oneios_orig_nat_prov;
static IMP oneios_orig_nat_sync;
static IMP oneios_orig_nat_erase;
static IMP oneios_orig_nat_legacy;
static IMP oneios_orig_nat_att_req;
static IMP oneios_orig_apc_data_err;
static IMP oneios_orig_apc_data_comp;
static IMP oneios_orig_apc_req_err;
static IMP oneios_orig_apc_req_comp;
static IMP oneios_orig_apc_fetch_err;
static IMP oneios_orig_apc_fetch_comp;
static IMP oneios_orig_apc_ifetch_err;
static IMP oneios_orig_apc_ifetch_comp;
static IMP oneios_orig_apc_prov_comp;
static IMP oneios_orig_apc_sync_comp;
static IMP oneios_orig_apc_erase_comp;
static IMP oneios_orig_apc_reset_id;
static IMP oneios_orig_apc_time_adj;
static IMP oneios_orig_apc_legacy_comp;
static IMP oneios_orig_ams_headers_type;
static IMP oneios_orig_ak_add_anisette_hdrs;
static IMP oneios_orig_ak_add_attest_hdrs;
static IMP oneios_orig_ak_add_client_info_hdr;
static IMP oneios_orig_ak_add_device_udid_hdr;
static IMP oneios_orig_ak_add_prov_udid_hdr;
static IMP oneios_orig_aa_add_devid_hdr;
static IMP oneios_orig_aias_req_with_url;
static IMP oneios_orig_ak_srl_sign_req;
static IMP oneios_orig_ak_srl_sign_req_comp;
static IMP oneios_orig_ak_srl_sign_common;
static IMP oneios_orig_rui_load_req;
static IMP oneios_orig_rui_load_req_main;
static IMP oneios_orig_aa_base_req_url_req;
static IMP oneios_orig_aa_login_delegates_url_req;
static IMP oneios_orig_aa_login_acct_url_req;
static IMP oneios_orig_aa_ctx_appleid_hdrs;
static IMP oneios_orig_aa_absinthe_hdrs;
static IMP oneios_orig_aa_resp_init_media;
static IMP oneios_orig_br_will_change;
static IMP oneios_orig_br_did_change;
static IMP oneios_orig_acd_renew;
static IMP oneios_orig_ak_sess_appleid_hdrs;
static IMP oneios_orig_ak_sess_appleid_hdrs_req;
static IMP oneios_orig_aa_dev_prov_info;
static IMP oneios_orig_aa_absinthe_signer_sig;
static IMP oneios_orig_ak_absinthe_sig_req;
static IMP oneios_orig_ak_absinthe_sig_req_comp;
static IMP oneios_orig_ak_public_aps_token;
static IMP oneios_orig_ak_should_process_push;
static IMP oneios_orig_ids_phone_auth_sig;

static BOOL oneios_svc_att_req_hooked;
static BOOL oneios_svc_iatt_req_hooked;
static BOOL oneios_svc_att_dev_hooked;
static BOOL oneios_svc_fetch_ctx_hooked;
static BOOL oneios_svc_fetch_dev_hooked;
static BOOL oneios_svc_prov_ctx_hooked;
static BOOL oneios_svc_prov_dev_hooked;
static BOOL oneios_svc_sync_ctx_hooked;
static BOOL oneios_svc_sync_dev_hooked;
static BOOL oneios_svc_erase_dev_hooked;
static BOOL oneios_svc_reset_id_hooked;
static BOOL oneios_svc_time_adj_hooked;
static BOOL oneios_svc_legacy_dev_hooked;
static BOOL oneios_svc_legacy_ctx_hooked;
static BOOL oneios_nat_fetch_hooked;
static BOOL oneios_nat_prov_hooked;
static BOOL oneios_nat_sync_hooked;
static BOOL oneios_nat_erase_hooked;
static BOOL oneios_nat_legacy_hooked;
static BOOL oneios_nat_att_req_hooked;
static BOOL oneios_apc_data_err_hooked;
static BOOL oneios_apc_data_comp_hooked;
static BOOL oneios_apc_req_err_hooked;
static BOOL oneios_apc_req_comp_hooked;
static BOOL oneios_apc_fetch_err_hooked;
static BOOL oneios_apc_fetch_comp_hooked;
static BOOL oneios_apc_ifetch_err_hooked;
static BOOL oneios_apc_ifetch_comp_hooked;
static BOOL oneios_apc_prov_comp_hooked;
static BOOL oneios_apc_sync_comp_hooked;
static BOOL oneios_apc_erase_comp_hooked;
static BOOL oneios_apc_reset_id_hooked;
static BOOL oneios_apc_time_adj_hooked;
static BOOL oneios_apc_legacy_comp_hooked;
static BOOL oneios_ams_headers_type_hooked;
static BOOL oneios_ak_add_anisette_hdrs_hooked;
static BOOL oneios_ak_add_attest_hdrs_hooked;
static BOOL oneios_ak_add_client_info_hdr_hooked;
static BOOL oneios_ak_add_device_udid_hdr_hooked;
static BOOL oneios_ak_add_prov_udid_hdr_hooked;
static BOOL oneios_aa_add_devid_hdr_hooked;
static BOOL oneios_aias_req_with_url_hooked;
static BOOL oneios_ak_srl_sign_req_hooked;
static BOOL oneios_ak_srl_sign_req_comp_hooked;
static BOOL oneios_ak_srl_sign_common_hooked;
static BOOL oneios_rui_load_req_hooked;
static BOOL oneios_rui_load_req_main_hooked;
static BOOL oneios_aa_base_req_url_req_hooked;
static BOOL oneios_aa_login_delegates_url_req_hooked;
static BOOL oneios_aa_login_acct_url_req_hooked;
static BOOL oneios_aa_ctx_appleid_hdrs_hooked;
static BOOL oneios_aa_absinthe_hdrs_hooked;
static BOOL oneios_aa_resp_init_media_hooked;
static BOOL oneios_br_will_change_hooked;
static BOOL oneios_br_did_change_hooked;
static BOOL oneios_acd_renew_hooked;
static BOOL oneios_ak_sess_appleid_hdrs_hooked;
static BOOL oneios_ak_sess_appleid_hdrs_req_hooked;
static BOOL oneios_aa_dev_prov_info_hooked;
static BOOL oneios_aa_absinthe_signer_sig_hooked;
static BOOL oneios_ak_absinthe_sig_req_hooked;
static BOOL oneios_ak_absinthe_sig_req_comp_hooked;
static BOOL oneios_ak_public_aps_token_hooked;
static BOOL oneios_ak_should_process_push_hooked;
static BOOL oneios_ids_phone_auth_sig_hooked;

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

static void oneios_reply_ok_bool_async(void (^completion)(BOOL, NSError *), BOOL ok)
{
    if (!completion)
        return;
    void (^cb)(BOOL, NSError *) = [completion copy];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        cb(ok, nil);
    });
}

static void oneios_reply_anisette_async(void (^completion)(id, NSError *))
{
    if (!completion)
        return;
    void (^cb)(id, NSError *) = [completion copy];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            id akd = oneios_build_ak_anisette_data(oneios_fetch_anisette_headers());
            if (akd != nil)
                cb(akd, nil);
            else
                cb(nil, [NSError errorWithDomain:@"AKAnisetteError" code:-8004 userInfo:nil]);
        }
    });
}

static void oneios_nat_prov(id, SEL, void (^completion)(BOOL, NSError *))
{
    if (!completion)
        return;
    void (^cb)(BOOL, NSError *) = [completion copy];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            id akd = oneios_build_ak_anisette_data(oneios_fetch_anisette_headers());
            cb(akd != nil, akd != nil ? nil : [NSError errorWithDomain:@"AKAnisetteError" code:-8004 userInfo:nil]);
        }
    });
}

static void oneios_nat_sync(id, SEL, id, void (^completion)(BOOL, NSError *))
{
    oneios_reply_ok_bool_async(completion, YES);
}

static void oneios_nat_erase(id, SEL, void (^completion)(BOOL, NSError *))
{
    if (!completion)
        return;
    void (^cb)(BOOL, NSError *) = [completion copy];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            BOOL ok = oneios_trigger_anisette_reprovision("erase");
            cb(ok, ok ? nil : [NSError errorWithDomain:@"AKAnisetteError" code:-8004 userInfo:nil]);
        }
    });
}

static void oneios_nat_legacy(id, SEL, id, void (^completion)(id, NSError *))
{
    oneios_reply_anisette_async(completion);
}

static void oneios_svc_fetch_dev(id, SEL, BOOL, id, void (^completion)(id, NSError *))
{
    oneios_reply_anisette_async(completion);
}

static void oneios_svc_prov_ctx(id self, SEL _cmd, id, void (^completion)(BOOL, NSError *))
{
    oneios_nat_prov(self, _cmd, completion);
}

static void oneios_svc_prov_dev(id self, SEL _cmd, id, void (^completion)(BOOL, NSError *))
{
    oneios_nat_prov(self, _cmd, completion);
}

static void oneios_svc_sync_ctx(id, SEL, id, id, void (^completion)(BOOL, NSError *))
{
    oneios_reply_ok_bool_async(completion, YES);
}

static void oneios_svc_sync_dev(id, SEL, id, id, void (^completion)(BOOL, NSError *))
{
    oneios_reply_ok_bool_async(completion, YES);
}

static void oneios_svc_erase_dev(id self, SEL _cmd, id, void (^completion)(BOOL, NSError *))
{
    oneios_nat_erase(self, _cmd, completion);
}

static void oneios_svc_reset_id(id, SEL, void (^completion)(NSError *))
{
    if (!completion)
        return;
    void (^cb)(NSError *) = [completion copy];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            (void)oneios_trigger_anisette_reprovision("reset_id");
            cb(nil);
        }
    });
}

static void oneios_svc_time_adj(id, SEL, id, void (^completion)(uint64_t, NSError *))
{
    if (!completion)
        return;
    void (^cb)(uint64_t, NSError *) = [completion copy];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        cb(1ULL, nil);
    });
}

static void oneios_svc_legacy_dev(id, SEL, id, id, void (^completion)(id, NSError *))
{
    oneios_reply_anisette_async(completion);
}

static void oneios_svc_legacy_ctx(id, SEL, id, id, void (^completion)(id, NSError *))
{
    oneios_reply_anisette_async(completion);
}

static id oneios_apc_data_err(id, SEL, NSError *__autoreleasing *error)
{
    id data = oneios_build_ak_anisette_data(oneios_fetch_anisette_headers());
    if (error)
        *error = data ? nil : [NSError errorWithDomain:@"AKAnisetteError" code:-8004 userInfo:nil];
    return data;
}

static id oneios_apc_req_err(id, SEL, id, NSError *__autoreleasing *error)
{
    id data = oneios_build_ak_anisette_data(oneios_fetch_anisette_headers());
    if (error)
        *error = data ? nil : [NSError errorWithDomain:@"AKAnisetteError" code:-8004 userInfo:nil];
    return data;
}

static id oneios_apc_fetch_err(id, SEL, BOOL, NSError *__autoreleasing *error)
{
    id data = oneios_build_ak_anisette_data(oneios_fetch_anisette_headers());
    if (error)
        *error = data ? nil : [NSError errorWithDomain:@"AKAnisetteError" code:-8004 userInfo:nil];
    return data;
}

static void oneios_apc_fetch_comp(id, SEL, BOOL, void (^completion)(id, NSError *))
{
    oneios_reply_anisette_async(completion);
}

/* NSMutableURLRequest AuthKit/AppleAccount GSA & iCloud identity alignment hooks. */
static void oneios_ak_add_anisette_hdrs(id self, SEL _cmd)
{
    if (oneios_anisette_base_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
        NSMutableURLRequest *mreq = static_cast<NSMutableURLRequest *>(self);
        NSString *urlStr = mreq.URL.absoluteString;
        BOOL wantAlign = (urlStr != nil && oneios_url_wants_aligned_identity(urlStr.UTF8String));
        NSDictionary *hdrs = oneios_fetch_anisette_headers_ex(wantAlign, NO);
        if (hdrs != nil) {
            for (NSString *k in hdrs) {
                if (![k isKindOfClass:[NSString class]] || [k hasPrefix:@"X-Redwood-"] ||
                    [k hasPrefix:@"X-Idroid-"] || [k hasPrefix:@"X-OneiOS-"])
                    continue;
                id v = hdrs[k];
                if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0)
                    [mreq setValue:(NSString *)v forHTTPHeaderField:k];
            }
            if (wantAlign)
                oneios_apply_gsa_identity_to_mreq(mreq, hdrs, "ak_addAnisette");
            return;
        }
    }
    if (oneios_orig_ak_add_anisette_hdrs)
        reinterpret_cast<void (*)(id, SEL)>(oneios_orig_ak_add_anisette_hdrs)(self, _cmd);
}

static void oneios_ak_add_attest_hdrs(id self, SEL _cmd)
{
    if (oneios_orig_ak_add_attest_hdrs)
        reinterpret_cast<void (*)(id, SEL)>(oneios_orig_ak_add_attest_hdrs)(self, _cmd);
    if (oneios_anisette_base_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
        NSMutableURLRequest *mreq = static_cast<NSMutableURLRequest *>(self);
        NSString *urlStr = mreq.URL.absoluteString;
        if (urlStr != nil && oneios_url_wants_aligned_identity(urlStr.UTF8String)) {
            NSDictionary *hdrs = oneios_fetch_anisette_headers_ex(YES, NO);
            if (hdrs != nil) {
                static NSString *const kKeys[] = {@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO",
                                                  @"X-Apple-I-MD-LU"};
                for (size_t i = 0; i < sizeof(kKeys) / sizeof(kKeys[0]); i++) {
                    id v = hdrs[kKeys[i]];
                    if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0)
                        [mreq setValue:(NSString *)v forHTTPHeaderField:kKeys[i]];
                }
                oneios_apply_gsa_identity_to_mreq(mreq, hdrs, "ak_addAttest");
            }
        }
    }
}

static void oneios_ak_add_client_info_hdr(id self, SEL _cmd)
{
    if (oneios_orig_ak_add_client_info_hdr)
        reinterpret_cast<void (*)(id, SEL)>(oneios_orig_ak_add_client_info_hdr)(self, _cmd);
    if (oneios_anisette_base_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
        NSMutableURLRequest *mreq = static_cast<NSMutableURLRequest *>(self);
        NSString *urlStr = mreq.URL.absoluteString;
        if (urlStr != nil && oneios_url_wants_aligned_identity(urlStr.UTF8String)) {
            NSString *gsaCi = nil;
            if (oneios_get_cached_gsa_identity(&gsaCi, NULL, NULL) && gsaCi.length > 0)
                [mreq setValue:gsaCi forHTTPHeaderField:@"X-MMe-Client-Info"];
        }
    }
}

static void oneios_ak_add_device_udid_hdr(id self, SEL _cmd)
{
    if (oneios_orig_ak_add_device_udid_hdr)
        reinterpret_cast<void (*)(id, SEL)>(oneios_orig_ak_add_device_udid_hdr)(self, _cmd);
    if (oneios_anisette_base_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]])
        oneios_apply_gsa_identity_to_mreq(static_cast<NSMutableURLRequest *>(self), nil, "ak_addDeviceUDID");
}

static void oneios_ak_add_prov_udid_hdr(id self, SEL _cmd)
{
    if (oneios_orig_ak_add_prov_udid_hdr)
        reinterpret_cast<void (*)(id, SEL)>(oneios_orig_ak_add_prov_udid_hdr)(self, _cmd);
    if (oneios_anisette_base_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
        NSMutableURLRequest *mreq = static_cast<NSMutableURLRequest *>(self);
        NSString *urlStr = mreq.URL.absoluteString;
        if (urlStr != nil && oneios_url_wants_aligned_identity(urlStr.UTF8String)) {
            NSString *gsaDevId = nil;
            if (oneios_get_cached_gsa_identity(NULL, &gsaDevId, NULL) && gsaDevId.length > 0)
                [mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-I-Provisioning-Device-Id"];
        }
    }
}

static void oneios_aa_add_devid_hdr(id self, SEL _cmd)
{
    if (oneios_orig_aa_add_devid_hdr)
        reinterpret_cast<void (*)(id, SEL)>(oneios_orig_aa_add_devid_hdr)(self, _cmd);
    if (oneios_wants_icloud_align && oneios_anisette_base_url() != nil &&
        [self isKindOfClass:[NSMutableURLRequest class]])
        oneios_apply_gsa_identity_to_mreq(static_cast<NSMutableURLRequest *>(self), nil, "aa_addDeviceID");
}

/* AppleIDAuthSupport AIASSession GsService2 identity alignment (strictly akd + GSA hosts). */
static __thread int oneios_in_aias_hook = 0;
static uint32_t oneios_aias_log_cnt = 0;

static id oneios_aias_request_with_url(id self, SEL _cmd, id url, id data, id clientInfo, id proxiedClientInfo,
                                       id companionClientInfo, id teamId, id clientId, id additionalHeaders)
{
    auto orig_fn = reinterpret_cast<id (*)(id, SEL, id, id, id, id, id, id, id, id)>(oneios_orig_aias_req_with_url);
    id effData = data;
    id effClientInfo = clientInfo;
    id effAddHdrs = additionalHeaders;

    if (oneios_in_aias_hook == 0 && oneios_is_akd_proc && oneios_anisette_base_url() != nil &&
        [url isKindOfClass:[NSURL class]]) {
        NSString *urlStr = static_cast<NSURL *>(url).absoluteString;
        if (urlStr != nil && oneios_url_is_gsa_host_c(urlStr.UTF8String)) {
            oneios_in_aias_hook++;
            NSDictionary *hdrs = oneios_fetch_anisette_headers_ex(YES, NO);
            id gsaCi = hdrs[@"X-Redwood-GSA-Client-Info"];
            id gsaDevId = hdrs[@"X-Redwood-GSA-Device-Id"];
            if ([gsaCi isKindOfClass:[NSString class]] && [(NSString *)gsaCi length] > 0 &&
                [gsaDevId isKindOfClass:[NSString class]] && [(NSString *)gsaDevId length] > 0) {
                effClientInfo = gsaCi;
                NSMutableDictionary *mHdrs = [additionalHeaders isKindOfClass:[NSDictionary class]]
                                                 ? [(NSDictionary *)additionalHeaders mutableCopy]
                                                 : [NSMutableDictionary dictionaryWithCapacity:8];
                oneios_dict_set_key_ci(mHdrs, @"X-MMe-Client-Info", gsaCi);
                oneios_dict_set_key_ci(mHdrs, @"X-Mme-Device-Id", gsaDevId);
                if (mHdrs[@"X-Apple-I-Provisioning-Device-Id"] != nil)
                    oneios_dict_set_key_ci(mHdrs, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
                static NSString *const kGsaAniKeys[] = {@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO",
                                                        @"X-Apple-I-MD-LU"};
                for (size_t i = 0; i < sizeof(kGsaAniKeys) / sizeof(kGsaAniKeys[0]); i++) {
                    id v = hdrs[kGsaAniKeys[i]];
                    if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0)
                        oneios_dict_set_key_ci(mHdrs, kGsaAniKeys[i], v);
                }
                effAddHdrs = [mHdrs copy];

                BOOL hasCpd = NO;
                if ([data isKindOfClass:[NSDictionary class]]) {
                    NSDictionary *dataDict = static_cast<NSDictionary *>(data);
                    id cpdObj = dataDict[@"cpd"];
                    if ([cpdObj isKindOfClass:[NSDictionary class]]) {
                        hasCpd = YES;
                        NSMutableDictionary *mData = [dataDict mutableCopy];
                        NSMutableDictionary *mCpd = [static_cast<NSDictionary *>(cpdObj) mutableCopy];
                        oneios_dict_set_key_ci(mCpd, @"X-Mme-Device-Id", gsaDevId);
                        if (mCpd[@"X-MMe-Client-Info"] != nil)
                            oneios_dict_set_key_ci(mCpd, @"X-MMe-Client-Info", gsaCi);
                        if (mCpd[@"X-Apple-I-Provisioning-Device-Id"] != nil)
                            oneios_dict_set_key_ci(mCpd, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
                        for (size_t i = 0; i < sizeof(kGsaAniKeys) / sizeof(kGsaAniKeys[0]); i++) {
                            NSString *k = kGsaAniKeys[i];
                            id v = hdrs[k];
                            if (![v isKindOfClass:[NSString class]] || [(NSString *)v length] == 0)
                                continue;
                            if ([k isEqualToString:@"X-Apple-I-MD-RINFO"] && [mCpd[k] isKindOfClass:[NSNumber class]]) {
                                uint64_t rv = oneios_anisette_parse_rinfo([(NSString *)v UTF8String]);
                                oneios_dict_set_key_ci(mCpd, k, @(rv));
                            } else {
                                oneios_dict_set_key_ci(mCpd, k, v);
                            }
                        }
                        mData[@"cpd"] = [mCpd copy];
                        effData = [mData copy];
                    }
                }
                if (__atomic_fetch_add(&oneios_aias_log_cnt, 1u, __ATOMIC_RELAXED) < 12u) {
                    os_log(OS_LOG_DEFAULT, "OneiOSAppleID: AIASSession aligned GSA identity (has_cpd=%d)",
                           hasCpd ? 1 : 0);
                }
            }
            oneios_in_aias_hook--;
        }
    }
    return orig_fn ? orig_fn(self, _cmd, url, effData, effClientInfo, proxiedClientInfo, companionClientInfo, teamId,
                             clientId, effAddHdrs)
                   : nil;
}

/* Align GSA/iCloud webview & server resource load requests (2FA / Terms / AKAppleIDServerResourceLoadDelegate). */
static void oneios_align_auth_request(NSMutableURLRequest *req, const char *tag)
{
    if (![req isKindOfClass:[NSMutableURLRequest class]] || req.URL == nil)
        return;
    const char *ustr = req.URL.absoluteString.UTF8String;
    if (!ustr || !oneios_url_wants_aligned_identity(ustr))
        return;
    NSDictionary *ani = oneios_fetch_anisette_headers_ex(YES, NO);
    if (!ani)
        return;
    static NSString *const kKeys[] = {@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-LU", @"X-Apple-I-MD-RINFO"};
    for (size_t i = 0; i < sizeof(kKeys) / sizeof(kKeys[0]); i++) {
        id v = ani[kKeys[i]];
        if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0)
            [req setValue:(NSString *)v forHTTPHeaderField:kKeys[i]];
    }
    oneios_apply_gsa_identity_to_mreq(req, ani, tag);
}

static void oneios_ak_srl_sign_req(id self, SEL _cmd, NSMutableURLRequest *req)
{
    if (oneios_orig_ak_srl_sign_req)
        reinterpret_cast<void (*)(id, SEL, NSMutableURLRequest *)>(oneios_orig_ak_srl_sign_req)(self, _cmd, req);
    oneios_align_auth_request(req, "AKServerResourceLoad.signRequest");
}

static void oneios_ak_srl_sign_req_comp(id self, SEL _cmd, NSMutableURLRequest *req,
                                        void (^completion)(BOOL, NSError *))
{
    auto orig_fn = reinterpret_cast<void (*)(id, SEL, NSMutableURLRequest *, void (^)(BOOL, NSError *))>(
        oneios_orig_ak_srl_sign_req_comp);
    if (orig_fn) {
        void (^cb)(BOOL, NSError *) = completion ? [completion copy] : nil;
        orig_fn(self, _cmd, req, ^(BOOL ok, NSError *err) {
            if (ok)
                oneios_align_auth_request(req, "AKServerResourceLoad.signRequestComp");
            if (cb)
                cb(ok, err);
        });
    } else {
        oneios_align_auth_request(req, "AKServerResourceLoad.signRequestComp");
        if (completion)
            completion(YES, nil);
    }
}

static void oneios_ak_srl_sign_common(id self, SEL _cmd, NSMutableURLRequest *req)
{
    if (oneios_orig_ak_srl_sign_common)
        reinterpret_cast<void (*)(id, SEL, NSMutableURLRequest *)>(oneios_orig_ak_srl_sign_common)(self, _cmd, req);
    oneios_align_auth_request(req, "AKServerResourceLoad.signCommon");
}

static void oneios_rui_load_req(id self, SEL _cmd, NSMutableURLRequest *req)
{
    oneios_align_auth_request(req, "RUIHTTPRequest.loadRequest");
    if (oneios_orig_rui_load_req)
        reinterpret_cast<void (*)(id, SEL, NSMutableURLRequest *)>(oneios_orig_rui_load_req)(self, _cmd, req);
}

static void oneios_rui_load_req_main(id self, SEL _cmd, NSMutableURLRequest *req)
{
    oneios_align_auth_request(req, "RUIHTTPRequest._loadRequestMain");
    if (oneios_orig_rui_load_req_main)
        reinterpret_cast<void (*)(id, SEL, NSMutableURLRequest *)>(oneios_orig_rui_load_req_main)(self, _cmd, req);
}

/* AppleAccount PET -> iCloud token-exchange identity alignment. */
static id oneios_align_aa_token_exchange_req(id reqObj, const char *tag)
{
    if (!reqObj || !oneios_wants_icloud_align || oneios_anisette_base_url() == nil ||
        ![reqObj isKindOfClass:[NSURLRequest class]])
        return reqObj;
    NSString *reqUrlStr = static_cast<NSURLRequest *>(reqObj).URL.absoluteString;
    if (!reqUrlStr || !oneios_url_is_aa_token_exchange_c(reqUrlStr.UTF8String))
        return reqObj;
    NSDictionary *hdrs = oneios_fetch_anisette_headers_ex(YES, NO);
    id ciObj = hdrs[@"X-Redwood-GSA-Client-Info"];
    id didObj = hdrs[@"X-Redwood-GSA-Device-Id"];
    id luObj = hdrs[@"X-Apple-I-MD-LU"];
    id mdObj = hdrs[@"X-Apple-I-MD"];
    id mdmObj = hdrs[@"X-Apple-I-MD-M"];
    if (![ciObj isKindOfClass:[NSString class]] || [(NSString *)ciObj length] == 0 ||
        ![didObj isKindOfClass:[NSString class]] || [(NSString *)didObj length] == 0)
        return reqObj;
    NSMutableURLRequest *mreq = [reqObj isKindOfClass:[NSMutableURLRequest class]]
                                    ? static_cast<NSMutableURLRequest *>(reqObj)
                                    : [static_cast<NSURLRequest *>(reqObj) mutableCopy];
    if (!mreq)
        return reqObj;
    [mreq setValue:(NSString *)ciObj forHTTPHeaderField:@"X-MMe-Client-Info"];
    [mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Mme-Device-Id"];
    [mreq setValue:(NSString *)didObj forHTTPHeaderField:@"Device-UDID"];
    [mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Apple-I-Provisioning-Device-Id"];
    if ([mreq valueForHTTPHeaderField:@"X-Client-UDID"] != nil)
        [mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Client-UDID"];
    if ([mreq valueForHTTPHeaderField:@"X-Apple-Device-Id"] != nil)
        [mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Apple-Device-Id"];
    if ([luObj isKindOfClass:[NSString class]] && [(NSString *)luObj length] > 0)
        [mreq setValue:(NSString *)luObj forHTTPHeaderField:@"X-Apple-I-MD-LU"];
    if ([mdObj isKindOfClass:[NSString class]] && [(NSString *)mdObj length] > 0 &&
        [mdmObj isKindOfClass:[NSString class]] && [(NSString *)mdmObj length] > 0) {
        [mreq setValue:(NSString *)mdObj forHTTPHeaderField:@"X-Apple-MD"];
        [mreq setValue:(NSString *)mdmObj forHTTPHeaderField:@"X-Apple-MD-M"];
    }
    if (__atomic_fetch_add(&oneios_gsa_align_log_cnt, 1u, __ATOMIC_RELAXED) < 16u)
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: aligned %{public}s host=%{public}@", tag, mreq.URL.host ?: @"?");
    return mreq;
}

static id oneios_aa_base_req_url_req(id self, SEL _cmd)
{
    id reqObj = oneios_orig_aa_base_req_url_req
                    ? reinterpret_cast<id (*)(id, SEL)>(oneios_orig_aa_base_req_url_req)(self, _cmd)
                    : nil;
    if (!reqObj || !oneios_wants_icloud_align || oneios_anisette_base_url() == nil ||
        ![reqObj isKindOfClass:[NSURLRequest class]])
        return reqObj;
    NSString *urlStr = static_cast<NSURLRequest *>(reqObj).URL.absoluteString;
    if (!urlStr || !oneios_url_is_icloud_host_c(urlStr.UTF8String))
        return reqObj;
    NSMutableURLRequest *mreq = [reqObj isKindOfClass:[NSMutableURLRequest class]]
                                    ? static_cast<NSMutableURLRequest *>(reqObj)
                                    : [static_cast<NSURLRequest *>(reqObj) mutableCopy];
    if (!mreq)
        return reqObj;
    oneios_apply_gsa_identity_to_mreq(mreq, nil, "AARequest");
    return mreq;
}

static id oneios_aa_login_delegates_url_req(id self, SEL _cmd)
{
    id reqObj = oneios_orig_aa_login_delegates_url_req
                    ? reinterpret_cast<id (*)(id, SEL)>(oneios_orig_aa_login_delegates_url_req)(self, _cmd)
                    : nil;
    return oneios_align_aa_token_exchange_req(reqObj, "AALoginDelegatesRequest");
}

static id oneios_aa_login_acct_url_req(id self, SEL _cmd)
{
    id reqObj = oneios_orig_aa_login_acct_url_req
                    ? reinterpret_cast<id (*)(id, SEL)>(oneios_orig_aa_login_acct_url_req)(self, _cmd)
                    : nil;
    return oneios_align_aa_token_exchange_req(reqObj, "AALoginAccountRequest");
}

static void oneios_aa_ctx_appleid_hdrs(id self, SEL _cmd, id session, id task, id response,
                                       void (^completionHandler)(BOOL, NSDictionary *))
{
    auto orig_fn = reinterpret_cast<void (*)(id, SEL, id, id, id, void (^)(BOOL, NSDictionary *))>(
        oneios_orig_aa_ctx_appleid_hdrs);
    if (!orig_fn) {
        if (completionHandler)
            completionHandler(NO, nil);
        return;
    }
    NSString *taskUrlStr = nil;
    BOOL hasClientUdid = NO;
    if (oneios_wants_icloud_align && oneios_anisette_base_url() != nil && completionHandler && task) {
        id req = nil;
        if ([task respondsToSelector:@selector(currentRequest)])
            req = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(task, @selector(currentRequest));
        if (!req && [task respondsToSelector:@selector(originalRequest)])
            req = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(task, @selector(originalRequest));
        if ([req isKindOfClass:[NSURLRequest class]]) {
            NSURLRequest *ureq = static_cast<NSURLRequest *>(req);
            taskUrlStr = ureq.URL.absoluteString;
            hasClientUdid = ([ureq valueForHTTPHeaderField:@"X-Client-UDID"] != nil);
        }
    }
    if (!taskUrlStr || !oneios_url_is_icloud_host_c(taskUrlStr.UTF8String)) {
        orig_fn(self, _cmd, session, task, response, completionHandler);
        return;
    }
    void (^cb)(BOOL, NSDictionary *) = [completionHandler copy];
    orig_fn(self, _cmd, session, task, response, ^(BOOL shouldRetry, NSDictionary *hdrsIn) {
        if (shouldRetry) {
            NSString *gsaCi = nil;
            NSString *gsaDevId = nil;
            NSString *gsaLu = nil;
            if (oneios_get_cached_gsa_identity(&gsaCi, &gsaDevId, &gsaLu) && gsaCi.length > 0 &&
                gsaDevId.length > 0) {
                NSMutableDictionary *m = [hdrsIn isKindOfClass:[NSDictionary class]]
                                             ? [hdrsIn mutableCopy]
                                             : [NSMutableDictionary dictionaryWithCapacity:10];
                oneios_dict_set_key_ci(m, @"X-MMe-Client-Info", gsaCi);
                oneios_dict_set_key_ci(m, @"X-Mme-Device-Id", gsaDevId);
                oneios_dict_set_key_ci(m, @"Device-UDID", gsaDevId);
                oneios_dict_set_key_ci(m, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
                oneios_dict_set_key_ci(m, @"X-Apple-Device-Id", gsaDevId);
                if (hasClientUdid)
                    oneios_dict_set_key_ci(m, @"X-Client-UDID", gsaDevId);
                if (gsaLu.length > 0)
                    oneios_dict_set_key_ci(m, @"X-Apple-I-MD-LU", gsaLu);
                cb(YES, [m copy]);
                return;
            }
        }
        cb(shouldRetry, hdrsIn);
    });
}

static uint32_t oneios_ak_sess_log_cnt = 0;

static NSDictionary *oneios_align_ak_session_headers(NSDictionary *hdrsIn, NSString *urlStr, const char *tag)
{
    if (!urlStr || !oneios_url_wants_aligned_identity(urlStr.UTF8String))
        return hdrsIn;
    NSDictionary *ani = oneios_fetch_anisette_headers_ex(YES, NO);
    if (!ani)
        return hdrsIn;
    NSString *gsaCi = [ani[@"X-Redwood-GSA-Client-Info"] isKindOfClass:[NSString class]]
                          ? ani[@"X-Redwood-GSA-Client-Info"]
                          : nil;
    NSString *gsaDevId = [ani[@"X-Redwood-GSA-Device-Id"] isKindOfClass:[NSString class]]
                             ? ani[@"X-Redwood-GSA-Device-Id"]
                             : nil;
    if (gsaCi.length == 0 || gsaDevId.length == 0)
        return hdrsIn;
    NSMutableDictionary *m = [hdrsIn isKindOfClass:[NSDictionary class]] ? [hdrsIn mutableCopy]
                                                                         : [NSMutableDictionary dictionaryWithCapacity:12];
    if (__atomic_fetch_add(&oneios_ak_sess_log_cnt, 1u, __ATOMIC_RELAXED) < 8u) {
        NSMutableString *keys = [NSMutableString string];
        for (id k in m) {
            if ([k isKindOfClass:[NSString class]]) {
                if (keys.length > 0)
                    [keys appendString:@","];
                [keys appendString:(NSString *)k];
            }
        }
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}s aligning host=%{public}@ inKeys=[%{public}@]", tag,
               [NSURL URLWithString:urlStr].host ?: @"?", keys);
    }
    static NSString *const kAniKeys[] = {@"X-Apple-I-MD",      @"X-Apple-I-MD-M",     @"X-Apple-I-MD-RINFO",
                                         @"X-Apple-I-MD-LU",   @"X-Apple-I-SRL-NO",   @"X-Apple-I-Client-Time",
                                         @"X-Apple-I-TimeZone", @"X-Apple-Locale"};
    for (size_t i = 0; i < sizeof(kAniKeys) / sizeof(kAniKeys[0]); i++) {
        id v = ani[kAniKeys[i]];
        if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0)
            oneios_dict_set_key_ci(m, kAniKeys[i], v);
    }
    oneios_dict_set_key_ci(m, @"X-MMe-Client-Info", gsaCi);
    oneios_dict_set_key_ci(m, @"X-Mme-Device-Id", gsaDevId);
    oneios_dict_set_key_ci(m, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
    if (oneios_url_is_icloud_host_c(urlStr.UTF8String)) {
        oneios_dict_set_key_ci(m, @"Device-UDID", gsaDevId);
        oneios_dict_set_key_ci(m, @"X-Apple-Device-Id", gsaDevId);
    }
    return [m copy];
}

static void oneios_ak_sess_appleid_hdrs(id self, SEL _cmd, id session, id task, id response,
                                        void (^completionHandler)(BOOL, NSDictionary *))
{
    auto orig_fn = reinterpret_cast<void (*)(id, SEL, id, id, id, void (^)(BOOL, NSDictionary *))>(
        oneios_orig_ak_sess_appleid_hdrs);
    if (!orig_fn) {
        if (completionHandler)
            completionHandler(NO, nil);
        return;
    }
    NSString *taskUrlStr = nil;
    if (oneios_anisette_base_url() != nil && completionHandler && task) {
        id req = nil;
        if ([task respondsToSelector:@selector(currentRequest)])
            req = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(task, @selector(currentRequest));
        if (!req && [task respondsToSelector:@selector(originalRequest)])
            req = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(task, @selector(originalRequest));
        if ([req isKindOfClass:[NSURLRequest class]])
            taskUrlStr = static_cast<NSURLRequest *>(req).URL.absoluteString;
    }
    if (!taskUrlStr || !oneios_url_wants_aligned_identity(taskUrlStr.UTF8String)) {
        orig_fn(self, _cmd, session, task, response, completionHandler);
        return;
    }
    void (^cb)(BOOL, NSDictionary *) = [completionHandler copy];
    NSString *urlCopy = [taskUrlStr copy];
    orig_fn(self, _cmd, session, task, response, ^(BOOL shouldRetry, NSDictionary *hdrsIn) {
        if (shouldRetry) {
            cb(YES, oneios_align_ak_session_headers(hdrsIn, urlCopy, "AKAppleIDSession.getHdrs"));
            return;
        }
        cb(shouldRetry, hdrsIn);
    });
}

static NSDictionary *oneios_ak_sess_appleid_hdrs_req(id self, SEL _cmd, id req)
{
    NSDictionary *hdrs = oneios_orig_ak_sess_appleid_hdrs_req
                             ? reinterpret_cast<NSDictionary *(*)(id, SEL, id)>(oneios_orig_ak_sess_appleid_hdrs_req)(
                                   self, _cmd, req)
                             : nil;
    if ([req isKindOfClass:[NSURLRequest class]] && oneios_anisette_base_url() != nil) {
        NSString *urlStr = static_cast<NSURLRequest *>(req).URL.absoluteString;
        return oneios_align_ak_session_headers(hdrs, urlStr, "AKAppleIDSession.forReq");
    }
    return hdrs;
}

static NSDictionary *oneios_aa_dev_prov_info(id self, SEL _cmd)
{
    if (oneios_anisette_base_url() != nil) {
        Class cls = object_getClass(self);
        Ivar dsid_ivar = cls ? class_getInstanceVariable(cls, "_dsid") : NULL;
        if (dsid_ivar != NULL && ivar_getOffset(dsid_ivar) > 0 && object_getIvar(self, dsid_ivar) == nil)
            return nil;
        NSDictionary *hdrs = oneios_fetch_anisette_headers();
        NSString *mid = [hdrs[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]] ? hdrs[@"X-Apple-I-MD-M"] : nil;
        NSString *otp = [hdrs[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] ? hdrs[@"X-Apple-I-MD"] : nil;
        if (mid.length > 0 && otp.length > 0)
            return @{@"mid_data": mid, @"otp_data": otp};
    }
    return oneios_orig_aa_dev_prov_info
               ? reinterpret_cast<NSDictionary *(*)(id, SEL)>(oneios_orig_aa_dev_prov_info)(self, _cmd)
               : nil;
}

static void oneios_aa_absinthe_hdrs(id self, SEL _cmd, id data, id flowID,
                                    void (^completion)(NSDictionary *, NSError *))
{
    (void)self;
    (void)_cmd;
    (void)flowID;
    if (!completion)
        return;
    void (^cb)(NSDictionary *, NSError *) = [completion copy];
    NSData *bodyCopy = [data isKindOfClass:[NSData class]] ? [static_cast<NSData *>(data) copy] : [NSData data];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            NSData *sig = oneios_sapd_nac_sign(bodyCopy);
            if (sig != nil && sig.length > 0u) {
                NSString *b64 = [sig base64EncodedStringWithOptions:0];
                cb(@{@"X-MMe-Nas-Qualify": b64}, nil);
            } else {
                os_log(OS_LOG_DEFAULT, "OneiOSAppleID: AAURLSessionContext skip Absinthe (omit X-MMe-Nas-E)");
                cb(nil, nil);
            }
        }
    });
}

typedef id (*oneios_aa_resp_init_fn_t)(__attribute__((ns_consumed)) id, SEL, id, id, id)
    __attribute__((ns_returns_retained));

static __attribute__((ns_returns_retained)) id oneios_aa_resp_init_media(__attribute__((ns_consumed)) id self,
                                                                         SEL _cmd, id httpResponse, id data,
                                                                         id mediaType)
{
    auto orig_fn = reinterpret_cast<oneios_aa_resp_init_fn_t>(oneios_orig_aa_resp_init_media);
    if (!orig_fn)
        return nil;
    id ret = orig_fn(self, _cmd, httpResponse, data, mediaType);
    if (ret && [httpResponse isKindOfClass:[NSHTTPURLResponse class]]) {
        NSHTTPURLResponse *hr = static_cast<NSHTTPURLResponse *>(httpResponse);
        NSString *host = hr.URL.host ?: @"?";
        NSString *path = hr.URL.path ?: @"/";
        long httpSt = static_cast<long>(hr.statusCode);
        long plistSt = -9999L;
        if ([ret respondsToSelector:sel_registerName("status")]) {
            id stObj = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(ret, sel_registerName("status"));
            if ([stObj respondsToSelector:@selector(integerValue)])
                plistSt = static_cast<long>([stObj integerValue]);
        }
        NSString *mmeErr = [hr valueForHTTPHeaderField:@"X-MMe-Error"] ?: @"none";
        NSString *reasonCode = [hr valueForHTTPHeaderField:@"x-apple-reason-code"]
                                   ?: [hr valueForHTTPHeaderField:@"X-Apple-Reason"]
                                   ?: [hr valueForHTTPHeaderField:@"X-MMe-Nas-Error"] ?: @"none";
        NSMutableString *bkeys = [NSMutableString string];
        if ([data isKindOfClass:[NSData class]] && static_cast<NSData *>(data).length > 0u &&
            static_cast<NSData *>(data).length < 131072u) {
            id pl = [NSPropertyListSerialization propertyListWithData:static_cast<NSData *>(data)
                                                              options:0
                                                               format:NULL
                                                                error:nil];
            if (![pl isKindOfClass:[NSDictionary class]])
                pl = [NSJSONSerialization JSONObjectWithData:static_cast<NSData *>(data) options:0 error:nil];
            if ([pl isKindOfClass:[NSDictionary class]]) {
                for (id k in static_cast<NSDictionary *>(pl)) {
                    if ([k isKindOfClass:[NSString class]]) {
                        if (bkeys.length > 0)
                            [bkeys appendString:@","];
                        [bkeys appendString:static_cast<NSString *>(k)];
                    }
                }
            }
        }
        os_log(OS_LOG_DEFAULT,
               "OneiOSAppleID: AAResponse host=%{public}@ path=%{public}@ http=%ld status=%ld bytes=%lu "
               "reason=%{public}@ mmeErr=%{public}@ bkeys=[%{public}@]",
               host, path, httpSt, plistSt,
               [data isKindOfClass:[NSData class]] ? static_cast<unsigned long>(static_cast<NSData *>(data).length)
                                                   : 0UL,
               reasonCode, mmeErr, bkeys.length > 0 ? bkeys : @"none");
    }
    return ret;
}

static BOOL oneios_br_will_change(id, SEL, id, int changeType, id, id)
{
    static uint32_t cnt = 0;
    uint32_t n = __atomic_fetch_add(&cnt, 1u, __ATOMIC_RELAXED) + 1u;
    if (n <= 4u)
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: BRAccountNotificationPlugin skip willChange #%u type=%d", n,
               changeType);
    return NO;
}

static void oneios_br_did_change(id, SEL, id, int changeType, id, id)
{
    static uint32_t cnt = 0;
    uint32_t n = __atomic_fetch_add(&cnt, 1u, __ATOMIC_RELAXED) + 1u;
    if (n <= 4u)
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: BRAccountNotificationPlugin skip didChange #%u type=%d", n, changeType);
}

static pthread_mutex_t oneios_aa_renew_mu = PTHREAD_MUTEX_INITIALIZER;
static time_t oneios_last_aa_renew_ok = 0;

static NSString *oneios_acct_type_ident(id account)
{
    if (!account || ![account respondsToSelector:sel_registerName("accountType")])
        return nil;
    id at = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(account, sel_registerName("accountType"));
    if (!at || ![at respondsToSelector:sel_registerName("identifier")])
        return nil;
    id ident = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(at, sel_registerName("identifier"));
    return [ident isKindOfClass:[NSString class]] ? static_cast<NSString *>(ident) : nil;
}

static NSString *oneios_acct_parent_type_ident(id account)
{
    if (!account || ![account respondsToSelector:sel_registerName("parentAccount")])
        return nil;
    id parent = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(account, sel_registerName("parentAccount"));
    return oneios_acct_type_ident(parent);
}

static void oneios_acd_renew(id self, SEL _cmd, id account, id options, id comp)
{
    auto orig_fn = reinterpret_cast<void (*)(id, SEL, id, id, id)>(oneios_orig_acd_renew);
    NSString *acctType = oneios_acct_type_ident(account);
    NSString *parentType = oneios_acct_parent_type_ident(account);
    BOOL isAA = [acctType isEqualToString:@"com.apple.account.AppleAccount"] ||
                [parentType isEqualToString:@"com.apple.account.AppleAccount"] ||
                [acctType isEqualToString:@"com.apple.account.CloudKit"] ||
                [acctType isEqualToString:@"com.apple.account.DeviceLocator"] ||
                [acctType isEqualToString:@"com.apple.account.FindMyFriends"];
    if (isAA) {
        id client = [self respondsToSelector:sel_registerName("client")]
                        ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(self, sel_registerName("client"))
                        : nil;
        NSString *bid = (client && [client respondsToSelector:sel_registerName("bundleID")])
                            ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(client, sel_registerName("bundleID"))
                            : nil;
        NSString *cname = (client && [client respondsToSelector:sel_registerName("name")])
                              ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(client, sel_registerName("name"))
                              : nil;
        NSString *clientTag = ([bid isKindOfClass:[NSString class]] && bid.length > 0)
                                  ? [bid copy]
                                  : (([cname isKindOfClass:[NSString class]] && cname.length > 0) ? [cname copy]
                                                                                                  : @"unknown");
        const char *cstr = clientTag.UTF8String ?: "unknown";
        BOOL isFindMy = (strstr(cstr, "findmy") != NULL || strstr(cstr, "searchpartyd") != NULL);
        BOOL isInteractive = (strstr(cstr, "Preferences") != NULL || strstr(cstr, "Setup") != NULL ||
                              strstr(cstr, "PurpleBuddy") != NULL);
        if (isFindMy) {
            static uint32_t fmfDrop = 0;
            uint32_t n = __atomic_fetch_add(&fmfDrop, 1u, __ATOMIC_RELAXED) + 1u;
            if (n <= 3u || (n % 200u) == 0u)
                os_log(OS_LOG_DEFAULT, "OneiOSAppleID: ACD renewCredentials blocked FindMy storm #%u client=%{public}s",
                       n, cstr);
            if (comp) {
                void (^cb)(NSNumber *, NSError *) = comp;
                cb(@(1), nil);
            }
            return;
        }
        if (!isInteractive) {
            time_t now = time(NULL);
            pthread_mutex_lock(&oneios_aa_renew_mu);
            BOOL recent = (oneios_last_aa_renew_ok != 0 && (now - oneios_last_aa_renew_ok) < 300);
            pthread_mutex_unlock(&oneios_aa_renew_mu);
            if (recent) {
                static uint32_t bgDrop = 0;
                uint32_t n = __atomic_fetch_add(&bgDrop, 1u, __ATOMIC_RELAXED) + 1u;
                if (n <= 5u || (n % 100u) == 0u)
                    os_log(OS_LOG_DEFAULT,
                           "OneiOSAppleID: ACD renewCredentials throttled bg #%u client=%{public}s type=%{public}@", n,
                           cstr, acctType ?: @"?");
                if (comp) {
                    void (^cb)(NSNumber *, NSError *) = comp;
                    cb(@(1), nil);
                }
                return;
            }
            if ([options isKindOfClass:[NSDictionary class]] && static_cast<NSDictionary *>(options)[@"ShouldForce"]) {
                NSMutableDictionary *m = [static_cast<NSDictionary *>(options) mutableCopy];
                [m removeObjectForKey:@"ShouldForce"];
                options = m;
            }
        }
        void (^origCb)(NSNumber *, NSError *) = comp;
        void (^wrap)(NSNumber *, NSError *) = ^(NSNumber *resObj, NSError *err) {
            long rv = [resObj respondsToSelector:@selector(longValue)] ? [resObj longValue] : -1L;
            if (rv == 0L) {
                pthread_mutex_lock(&oneios_aa_renew_mu);
                oneios_last_aa_renew_ok = time(NULL);
                pthread_mutex_unlock(&oneios_aa_renew_mu);
            }
            if (origCb)
                origCb(resObj, err);
        };
        if (orig_fn)
            orig_fn(self, _cmd, account, options, wrap);
        return;
    }
    if (orig_fn)
        orig_fn(self, _cmd, account, options, comp);
}

static void oneios_aa_absinthe_signer_sig(id self, SEL _cmd, NSData *data, void (^completion)(NSData *, NSError *))
{
    auto orig_fn =
        reinterpret_cast<void (*)(id, SEL, NSData *, void (^)(NSData *, NSError *))>(oneios_orig_aa_absinthe_signer_sig);
    if (completion && [data isKindOfClass:[NSData class]] && data.length > 0u) {
        void (^cb)(NSData *, NSError *) = [completion copy];
        NSData *bodyCopy = [data copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                NSData *sig = oneios_sapd_nac_sign(bodyCopy);
                if (sig != nil) {
                    cb(sig, nil);
                    return;
                }
                if (orig_fn)
                    orig_fn(self, _cmd, bodyCopy, cb);
                else
                    cb(nil, nil);
            }
        });
        return;
    }
    if (orig_fn)
        orig_fn(self, _cmd, data, completion);
}

static NSString *oneios_ak_absinthe_sig_req(id self, SEL _cmd, NSURLRequest *req)
{
    NSData *body = (req != nil && req.HTTPBody.length > 0u) ? [req.HTTPBody copy] : [NSData data];
    NSData *sig = oneios_sapd_nac_sign(body);
    if (sig != nil && sig.length > 0u)
        return [sig base64EncodedStringWithOptions:0];
    return oneios_orig_ak_absinthe_sig_req
               ? reinterpret_cast<NSString *(*)(id, SEL, NSURLRequest *)>(oneios_orig_ak_absinthe_sig_req)(self, _cmd,
                                                                                                           req)
               : nil;
}

static void oneios_ak_absinthe_sig_req_comp(id self, SEL _cmd, NSURLRequest *req,
                                            void (^completion)(NSString *, NSError *))
{
    auto orig_fn = reinterpret_cast<void (*)(id, SEL, NSURLRequest *, void (^)(NSString *, NSError *))>(
        oneios_orig_ak_absinthe_sig_req_comp);
    if (!completion)
        return;
    NSData *body = (req != nil && req.HTTPBody.length > 0u) ? [req.HTTPBody copy] : [NSData data];
    void (^cb)(NSString *, NSError *) = [completion copy];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            NSData *sig = oneios_sapd_nac_sign(body);
            if (sig != nil && sig.length > 0u) {
                cb([sig base64EncodedStringWithOptions:0], nil);
                return;
            }
            if (orig_fn)
                orig_fn(self, _cmd, req, cb);
            else
                cb(nil, nil);
        }
    });
}

/*
 * akd: -[AKAppleIDPushHelperService _publicAPSToken] fast-nil guard (from AppleAuthStoreCompat.mm, MIT).
 * Probes [_apsConnection publicToken] on _pushServiceQueue; if non-nil, passes straight through to orig;
 * if nil, returns nil immediately instead of blocking 30 seconds in APSTokenPopulate.
 */
static __thread int oneios_in_ak_aps_probe = 0;
static uint32_t oneios_ak_aps_skip_log_cnt = 0;

static NSData *oneios_ak_public_aps_token(id self, SEL _cmd)
{
    auto orig_fn = reinterpret_cast<NSData *(*)(id, SEL)>(oneios_orig_ak_public_aps_token);
    if (oneios_in_ak_aps_probe > 0 || self == nil)
        return orig_fn ? orig_fn(self, _cmd) : nil;
    Class cls = object_getClass(self);
    Ivar q_ivar = cls ? class_getInstanceVariable(cls, "_pushServiceQueue") : NULL;
    Ivar conn_ivar = cls ? class_getInstanceVariable(cls, "_apsConnection") : NULL;
    if (!q_ivar || !conn_ivar || ivar_getOffset(q_ivar) <= 0 || ivar_getOffset(conn_ivar) <= 0)
        return orig_fn ? orig_fn(self, _cmd) : nil;
    id q_obj = object_getIvar(self, q_ivar);
    if (!q_obj)
        return orig_fn ? orig_fn(self, _cmd) : nil;
    dispatch_queue_t q = static_cast<dispatch_queue_t>(q_obj);
    __block BOOL has_tok = NO;
    SEL pub_sel = sel_registerName("publicToken");

    oneios_in_ak_aps_probe++;
    const char *cur_lbl = dispatch_queue_get_label(DISPATCH_CURRENT_QUEUE_LABEL);
    const char *q_lbl = dispatch_queue_get_label(q);
    if (cur_lbl && q_lbl && q_lbl[0] != '\0' && strcmp(cur_lbl, q_lbl) == 0) {
        id conn = object_getIvar(self, conn_ivar);
        if (conn && [conn respondsToSelector:pub_sel])
            has_tok = (reinterpret_cast<NSData *(*)(id, SEL)>(objc_msgSend)(conn, pub_sel) != nil);
    } else {
        dispatch_sync(q, ^{
            id conn = object_getIvar(self, conn_ivar);
            if (conn && [conn respondsToSelector:pub_sel])
                has_tok = (reinterpret_cast<NSData *(*)(id, SEL)>(objc_msgSend)(conn, pub_sel) != nil);
        });
    }
    oneios_in_ak_aps_probe--;

    if (has_tok)
        return orig_fn ? orig_fn(self, _cmd) : nil;
    if (__atomic_fetch_add(&oneios_ak_aps_skip_log_cnt, 1u, __ATOMIC_RELAXED) < 8u)
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: _publicAPSToken fast-nil (skip 30s APSTokenPopulate wait)");
    return nil;
}

static BOOL oneios_ak_should_process_push(id self, SEL _cmd, id message, id account)
{
    if (oneios_is_akd_proc && message && oneios_anisette_base_url() != nil) {
        SEL cmd_sel = sel_registerName("command");
        if ([message respondsToSelector:cmd_sel]) {
            NSUInteger cmd = reinterpret_cast<NSUInteger (*)(id, SEL)>(objc_msgSend)(message, cmd_sel);
            if (cmd == 100u)
                return NO;
        }
    }
    return oneios_orig_ak_should_process_push
               ? reinterpret_cast<BOOL (*)(id, SEL, id, id)>(oneios_orig_ak_should_process_push)(self, _cmd, message,
                                                                                                  account)
               : NO;
}

/*
 * akd: -[IDSPhoneCertificateVendor generatePhoneAuthenticationSignatureOverData:withCompletion:]
 * Without CommCenter/SIM phone cert hardware, akd blocks 20 seconds right after Successful SRP
 * before timing out with IDSPhoneCertificateVendorErrorDomain Code=-3000 and proceeding to 2FA UI.
 * Return that same error immediately when running in akd without a SIM phone auth cert.
 */
static uint32_t oneios_ids_phone_log_cnt = 0;

static void oneios_ids_phone_auth_sig(id self, SEL _cmd, id data, void (^completion)(id, NSError *))
{
    (void)self;
    (void)_cmd;
    (void)data;
    if (!completion)
        return;
    if (__atomic_fetch_add(&oneios_ids_phone_log_cnt, 1u, __ATOMIC_RELAXED) < 8u)
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: IDSPhoneCertificateVendor fast-fail (skip 20s CommCenter wait)");
    void (^cb)(id, NSError *) = [completion copy];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSError *err = [NSError errorWithDomain:@"IDSPhoneCertificateVendorErrorDomain" code:-3000 userInfo:nil];
        cb(nil, err);
    });
}

/*
 * +[AMSAnisette _headersForRequest:account:type:] (store): type==2 gets the X-Apple-AMD* pair from
 * ONEIOS_AMD_URL; type==1 returns @{} immediately so appstored never blocks/fails (-45061) on
 * unprovisioned adid Store-V1 headers during back-to-back buyProduct attempts.
 */
static id oneios_ams_headers_type(id self, SEL _cmd, id request, id account, NSInteger type)
{
    auto original =
        reinterpret_cast<id (*)(id, SEL, id, id, NSInteger)>(oneios_orig_ams_headers_type);
    if (type == 2 && oneios_amd_url() != nil && !oneios_is_main_thread()) {
        NSDictionary *amd = oneios_fetch_store_amd_headers();
        if (amd[@"X-Apple-AMD"] != nil && amd[@"X-Apple-AMD-M"] != nil)
            return amd;
    }
    if (type == 1 && (oneios_active_roles & kOneiOSAppleIDRoleStore) && !oneios_is_accountsd_proc) {
        return @{};
    }
    return original != NULL ? original(self, _cmd, request, account, type) : nil;
}

static NSString *oneios_get_store_guid(void)
{
    pthread_mutex_lock(&oneios_store_guid_mu);
    NSString *cached = oneios_cached_store_guid;
    pthread_mutex_unlock(&oneios_store_guid_mu);
    if (cached.length == 12)
        return cached;
    if (oneios_is_main_thread() || oneios_anisette_base_url() == nil)
        return nil;
    NSString *lu = nil;
    NSString *did = nil;
    if (!oneios_get_cached_gsa_identity(NULL, &did, &lu))
        return nil;
    NSString *src = (lu.length >= 12) ? lu : did;
    if (!src.length)
        return nil;
    char hex[13];
    size_t n = 0;
    const char *s = src.UTF8String;
    for (size_t i = 0; s && s[i] && n < 12; ++i) {
        char c = s[i];
        if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
            hex[n++] = c;
        } else if (c >= 'a' && c <= 'f') {
            hex[n++] = static_cast<char>(c - 'a' + 'A');
        }
    }
    if (n != 12)
        return nil;
    hex[12] = '\0';
    NSString *guid = [NSString stringWithUTF8String:hex];
    pthread_mutex_lock(&oneios_store_guid_mu);
    oneios_cached_store_guid = [guid copy];
    pthread_mutex_unlock(&oneios_store_guid_mu);
    static uint32_t logged = 0;
    if (__atomic_exchange_n(&logged, 1u, __ATOMIC_RELAXED) == 0u) {
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: aligned Store GUID -> %{public}@ (12-hex hardware6)", guid);
    }
    return guid;
}

static id oneios_ams_device_guid(id self, SEL _cmd)
{
    NSString *g = oneios_get_store_guid();
    if (g.length == 12)
        return g;
    auto original = reinterpret_cast<id (*)(id, SEL)>(oneios_orig_ams_device_guid);
    return original ? original(self, _cmd) : nil;
}

static id oneios_ams_unique_dev_id(id self, SEL _cmd)
{
    NSString *g = oneios_get_store_guid();
    if (g.length == 12)
        return g;
    auto original = reinterpret_cast<id (*)(id, SEL)>(oneios_orig_ams_unique_dev_id);
    return original ? original(self, _cmd) : nil;
}

static id oneios_ss_unique_dev_id(id self, SEL _cmd)
{
    NSString *g = oneios_get_store_guid();
    if (g.length == 12)
        return g;
    auto original = reinterpret_cast<id (*)(id, SEL)>(oneios_orig_ss_unique_dev_id);
    return original ? original(self, _cmd) : nil;
}

static BOOL oneios_appleid_activate_store_amd(NSError **error)
{
    static const char *const kArgs0[] = {"@", ":"};
    static const char *const kComp1[] = {"@", ":", "@"};
    static const char *const kComp2[] = {"@", ":", "@", "@"};
    static const char *const kAaCtxArgs[] = {"@", ":", "@", "@", "@", "@"};
    static const char *const kAmsType[] = {"@", ":", "@", "@", "INT"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    Class ams = objc_getClass("AMSAnisette");
    if (ams) {
        oneios_try_hook(&ok, &first, object_getClass(ams), "_headersForRequest:account:type:", "@", kAmsType,
                        sizeof(kAmsType) / sizeof(kAmsType[0]), reinterpret_cast<IMP>(oneios_ams_headers_type),
                        &oneios_orig_ams_headers_type, &oneios_ams_headers_type_hooked,
                        @"+[AMSAnisette _headersForRequest:account:type:]");
    }
    Class amsDev = objc_getClass("AMSDevice");
    if (amsDev) {
        Class meta = object_getClass(amsDev);
        oneios_try_hook(&ok, &first, meta, "deviceGUID", "@", kArgs0, sizeof(kArgs0) / sizeof(kArgs0[0]),
                        reinterpret_cast<IMP>(oneios_ams_device_guid), &oneios_orig_ams_device_guid,
                        &oneios_ams_device_guid_hooked, @"+[AMSDevice deviceGUID]");
        oneios_try_hook(&ok, &first, meta, "uniqueDeviceId", "@", kArgs0, sizeof(kArgs0) / sizeof(kArgs0[0]),
                        reinterpret_cast<IMP>(oneios_ams_unique_dev_id), &oneios_orig_ams_unique_dev_id,
                        &oneios_ams_unique_dev_id_hooked, @"+[AMSDevice uniqueDeviceId]");
    }
    Class ssDev = objc_getClass("SSDevice");
    if (ssDev) {
        oneios_try_hook(&ok, &first, ssDev, "uniqueDeviceIdentifier", "@", kArgs0, sizeof(kArgs0) / sizeof(kArgs0[0]),
                        reinterpret_cast<IMP>(oneios_ss_unique_dev_id), &oneios_orig_ss_unique_dev_id,
                        &oneios_ss_unique_dev_id_hooked, @"-[SSDevice uniqueDeviceIdentifier]");
    }
    /* Align AuthKit/2FA GSA sheets inside AppStore/amsaccountsd (strictly gsa/gsas/idmsa hosts;
     * oneios_wants_icloud_align is NO for store processes so *.itunes.apple.com stays 100% native). */
    Class mreqCls = objc_getClass("NSMutableURLRequest");
    if (mreqCls && objc_getClass("AKAnisetteData") != Nil) {
        oneios_try_hook(&ok, &first, mreqCls, "ak_addAnisetteHeaders", "v", kArgs0,
                        sizeof(kArgs0) / sizeof(kArgs0[0]), reinterpret_cast<IMP>(oneios_ak_add_anisette_hdrs),
                        &oneios_orig_ak_add_anisette_hdrs, &oneios_ak_add_anisette_hdrs_hooked,
                        @"-[NSMutableURLRequest ak_addAnisetteHeaders]");
        oneios_try_hook(&ok, &first, mreqCls, "ak_addAttestationDataHeaders", "v", kArgs0,
                        sizeof(kArgs0) / sizeof(kArgs0[0]), reinterpret_cast<IMP>(oneios_ak_add_attest_hdrs),
                        &oneios_orig_ak_add_attest_hdrs, &oneios_ak_add_attest_hdrs_hooked,
                        @"-[NSMutableURLRequest ak_addAttestationDataHeaders]");
        oneios_try_hook(&ok, &first, mreqCls, "ak_addClientInfoHeader", "v", kArgs0,
                        sizeof(kArgs0) / sizeof(kArgs0[0]), reinterpret_cast<IMP>(oneios_ak_add_client_info_hdr),
                        &oneios_orig_ak_add_client_info_hdr, &oneios_ak_add_client_info_hdr_hooked,
                        @"-[NSMutableURLRequest ak_addClientInfoHeader]");
        oneios_try_hook(&ok, &first, mreqCls, "ak_addDeviceUDIDHeader", "v", kArgs0,
                        sizeof(kArgs0) / sizeof(kArgs0[0]), reinterpret_cast<IMP>(oneios_ak_add_device_udid_hdr),
                        &oneios_orig_ak_add_device_udid_hdr, &oneios_ak_add_device_udid_hdr_hooked,
                        @"-[NSMutableURLRequest ak_addDeviceUDIDHeader]");
        oneios_try_hook(&ok, &first, mreqCls, "ak_addProvisioningUDIDHeader", "v", kArgs0,
                        sizeof(kArgs0) / sizeof(kArgs0[0]), reinterpret_cast<IMP>(oneios_ak_add_prov_udid_hdr),
                        &oneios_orig_ak_add_prov_udid_hdr, &oneios_ak_add_prov_udid_hdr_hooked,
                        @"-[NSMutableURLRequest ak_addProvisioningUDIDHeader]");
    }
    Class srl = objc_getClass("AKAppleIDServerResourceLoadDelegate");
    if (srl) {
        oneios_try_hook(&ok, &first, srl, "signRequest:", "v", kComp1, sizeof(kComp1) / sizeof(kComp1[0]),
                        reinterpret_cast<IMP>(oneios_ak_srl_sign_req), &oneios_orig_ak_srl_sign_req,
                        &oneios_ak_srl_sign_req_hooked, @"-[AKAppleIDServerResourceLoadDelegate signRequest:]");
        oneios_try_hook(&ok, &first, srl, "signRequest:withCompletionHandler:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_ak_srl_sign_req_comp),
                        &oneios_orig_ak_srl_sign_req_comp, &oneios_ak_srl_sign_req_comp_hooked,
                        @"-[AKAppleIDServerResourceLoadDelegate signRequest:withCompletionHandler:]");
        oneios_try_hook(&ok, &first, srl, "signRequestWithCommonHeaders:", "v", kComp1,
                        sizeof(kComp1) / sizeof(kComp1[0]), reinterpret_cast<IMP>(oneios_ak_srl_sign_common),
                        &oneios_orig_ak_srl_sign_common, &oneios_ak_srl_sign_common_hooked,
                        @"-[AKAppleIDServerResourceLoadDelegate signRequestWithCommonHeaders:]");
    }
    Class akSess = objc_getClass("AKAppleIDSession");
    if (akSess) {
        oneios_try_hook(&ok, &first, akSess, "URLSession:task:getAppleIDHeadersForResponse:completionHandler:", "v",
                        kAaCtxArgs, sizeof(kAaCtxArgs) / sizeof(kAaCtxArgs[0]),
                        reinterpret_cast<IMP>(oneios_ak_sess_appleid_hdrs), &oneios_orig_ak_sess_appleid_hdrs,
                        &oneios_ak_sess_appleid_hdrs_hooked,
                        @"-[AKAppleIDSession URLSession:task:getAppleIDHeadersForResponse:completionHandler:]");
        oneios_try_hook(&ok, &first, akSess, "appleIDHeadersForRequest:", "@", kComp1,
                        sizeof(kComp1) / sizeof(kComp1[0]), reinterpret_cast<IMP>(oneios_ak_sess_appleid_hdrs_req),
                        &oneios_orig_ak_sess_appleid_hdrs_req, &oneios_ak_sess_appleid_hdrs_req_hooked,
                        @"-[AKAppleIDSession appleIDHeadersForRequest:]");
    }
    Class rui = objc_getClass("RUIHTTPRequest");
    if (rui) {
        oneios_try_hook(&ok, &first, rui, "loadRequest:", "v", kComp1, sizeof(kComp1) / sizeof(kComp1[0]),
                        reinterpret_cast<IMP>(oneios_rui_load_req), &oneios_orig_rui_load_req,
                        &oneios_rui_load_req_hooked, @"-[RUIHTTPRequest loadRequest:]");
        oneios_try_hook(&ok, &first, rui, "_loadRequestMain:", "v", kComp1, sizeof(kComp1) / sizeof(kComp1[0]),
                        reinterpret_cast<IMP>(oneios_rui_load_req_main), &oneios_orig_rui_load_req_main,
                        &oneios_rui_load_req_main_hooked, @"-[RUIHTTPRequest _loadRequestMain:]");
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

static BOOL oneios_appleid_activate_anisette(NSError **error)
{
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    static const char *const kArgs0[] = {"@", ":"};
    static const char *const kComp1[] = {"@", ":", "@"};             /* data/req + completion block */
    static const char *const kComp2[] = {"@", ":", "@", "@"};        /* obj + completion block */
    static const char *const kErr1[] = {"@", ":", "^@"};             /* NSError** */
    static const char *const kObjErr[] = {"@", ":", "@", "^@"};      /* obj, NSError** */
    static const char *const kBoolErr[] = {"@", ":", "BOOL", "^@"};  /* BOOL, NSError** */
    static const char *const kFetchBool[] = {"@", ":", "BOOL", "@"}; /* BOOL + completion block */
    static const char *const kFetchBoolObj[] = {"@", ":", "BOOL", "@", "@"};
    static const char *const kFetchCtx[] = {"@", ":", "@", "BOOL", "@"};
    static const char *const kAttDev[] = {"@", ":", "@", "@", "@"}; /* device + request + completion block */
    static const char *const kAaCtxArgs[] = {"@", ":", "@", "@", "@", "@"};
    static const char *const kAiasArgs[] = {"@", ":", "@", "CFDICT", "@", "@", "@", "@", "@", "@"};
    static const char *const kAmsType[] = {"@", ":", "@", "@", "INT"};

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
        oneios_try_hook(&ok, &first, svc, "fetchAnisetteDataAndProvisionIfNecessary:device:completion:", "v",
                        kFetchBoolObj, sizeof(kFetchBoolObj) / sizeof(kFetchBoolObj[0]),
                        reinterpret_cast<IMP>(oneios_svc_fetch_dev), &oneios_orig_svc_fetch_dev,
                        &oneios_svc_fetch_dev_hooked,
                        @"-[AKAnisetteProvisioningService fetchAnisetteDataAndProvisionIfNecessary:device:completion:]");
        oneios_try_hook(&ok, &first, svc, "provisionAnisetteForContext:withCompletion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_svc_prov_ctx),
                        &oneios_orig_svc_prov_ctx, &oneios_svc_prov_ctx_hooked,
                        @"-[AKAnisetteProvisioningService provisionAnisetteForContext:withCompletion:]");
        oneios_try_hook(&ok, &first, svc, "provisionAnisetteForDevice:completion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_svc_prov_dev),
                        &oneios_orig_svc_prov_dev, &oneios_svc_prov_dev_hooked,
                        @"-[AKAnisetteProvisioningService provisionAnisetteForDevice:completion:]");
        oneios_try_hook(&ok, &first, svc, "syncAnisetteForContext:withSIMData:completion:", "v", kAttDev,
                        sizeof(kAttDev) / sizeof(kAttDev[0]), reinterpret_cast<IMP>(oneios_svc_sync_ctx),
                        &oneios_orig_svc_sync_ctx, &oneios_svc_sync_ctx_hooked,
                        @"-[AKAnisetteProvisioningService syncAnisetteForContext:withSIMData:completion:]");
        oneios_try_hook(&ok, &first, svc, "syncAnisetteWithSIMData:device:completion:", "v", kAttDev,
                        sizeof(kAttDev) / sizeof(kAttDev[0]), reinterpret_cast<IMP>(oneios_svc_sync_dev),
                        &oneios_orig_svc_sync_dev, &oneios_svc_sync_dev_hooked,
                        @"-[AKAnisetteProvisioningService syncAnisetteWithSIMData:device:completion:]");
        oneios_try_hook(&ok, &first, svc, "eraseAnisetteForDevice:completion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_svc_erase_dev),
                        &oneios_orig_svc_erase_dev, &oneios_svc_erase_dev_hooked,
                        @"-[AKAnisetteProvisioningService eraseAnisetteForDevice:completion:]");
        oneios_try_hook(&ok, &first, svc, "resetDeviceIdentityWithCompletion:", "v", kComp1,
                        sizeof(kComp1) / sizeof(kComp1[0]), reinterpret_cast<IMP>(oneios_svc_reset_id),
                        &oneios_orig_svc_reset_id, &oneios_svc_reset_id_hooked,
                        @"-[AKAnisetteProvisioningService resetDeviceIdentityWithCompletion:]");
        oneios_try_hook(&ok, &first, svc, "setTimeAdjustmentWithServerTime:completion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_svc_time_adj),
                        &oneios_orig_svc_time_adj, &oneios_svc_time_adj_hooked,
                        @"-[AKAnisetteProvisioningService setTimeAdjustmentWithServerTime:completion:]");
        oneios_try_hook(&ok, &first, svc, "legacyAnisetteDataForDSID:device:completion:", "v", kAttDev,
                        sizeof(kAttDev) / sizeof(kAttDev[0]), reinterpret_cast<IMP>(oneios_svc_legacy_dev),
                        &oneios_orig_svc_legacy_dev, &oneios_svc_legacy_dev_hooked,
                        @"-[AKAnisetteProvisioningService legacyAnisetteDataForDSID:device:completion:]");
        oneios_try_hook(&ok, &first, svc, "legacyAnisetteDataForContext:DSID:withCompletion:", "v", kAttDev,
                        sizeof(kAttDev) / sizeof(kAttDev[0]), reinterpret_cast<IMP>(oneios_svc_legacy_ctx),
                        &oneios_orig_svc_legacy_ctx, &oneios_svc_legacy_ctx_hooked,
                        @"-[AKAnisetteProvisioningService legacyAnisetteDataForContext:DSID:withCompletion:]");
    }

    Class nat = objc_getClass("AKNativeAnisetteService");
    if (nat) {
        oneios_try_hook(&ok, &first, nat, "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:", "v", kFetchBool,
                        sizeof(kFetchBool) / sizeof(kFetchBool[0]), reinterpret_cast<IMP>(oneios_nat_fetch),
                        &oneios_orig_nat_fetch, &oneios_nat_fetch_hooked,
                        @"-[AKNativeAnisetteService fetchAnisetteDataAndProvisionIfNecessary:withCompletion:]");
        oneios_try_hook(&ok, &first, nat, "provisionAnisetteWithCompletion:", "v", kComp1,
                        sizeof(kComp1) / sizeof(kComp1[0]), reinterpret_cast<IMP>(oneios_nat_prov),
                        &oneios_orig_nat_prov, &oneios_nat_prov_hooked,
                        @"-[AKNativeAnisetteService provisionAnisetteWithCompletion:]");
        oneios_try_hook(&ok, &first, nat, "syncAnisetteWithSIMData:completion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_nat_sync),
                        &oneios_orig_nat_sync, &oneios_nat_sync_hooked,
                        @"-[AKNativeAnisetteService syncAnisetteWithSIMData:completion:]");
        oneios_try_hook(&ok, &first, nat, "eraseAnisetteWithCompletion:", "v", kComp1,
                        sizeof(kComp1) / sizeof(kComp1[0]), reinterpret_cast<IMP>(oneios_nat_erase),
                        &oneios_orig_nat_erase, &oneios_nat_erase_hooked,
                        @"-[AKNativeAnisetteService eraseAnisetteWithCompletion:]");
        oneios_try_hook(&ok, &first, nat, "legacyAnisetteDataForDSID:withCompletion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_nat_legacy),
                        &oneios_orig_nat_legacy, &oneios_nat_legacy_hooked,
                        @"-[AKNativeAnisetteService legacyAnisetteDataForDSID:withCompletion:]");
        oneios_try_hook(&ok, &first, nat, "fetchAttestationDataForRequestData:completion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_nat_att_req),
                        &oneios_orig_nat_att_req, &oneios_nat_att_req_hooked,
                        @"-[AKNativeAnisetteService fetchAttestationDataForRequestData:completion:]");
    }

    Class apc = objc_getClass("AKAnisetteProvisioningController");
    if (apc) {
        oneios_try_hook(&ok, &first, apc, "anisetteDataWithError:", "@", kErr1, sizeof(kErr1) / sizeof(kErr1[0]),
                        reinterpret_cast<IMP>(oneios_apc_data_err), &oneios_orig_apc_data_err,
                        &oneios_apc_data_err_hooked, @"-[AKAnisetteProvisioningController anisetteDataWithError:]");
        oneios_try_hook(&ok, &first, apc, "anisetteDataWithCompletion:", "v", kComp1,
                        sizeof(kComp1) / sizeof(kComp1[0]), reinterpret_cast<IMP>(oneios_apc_data_comp),
                        &oneios_orig_apc_data_comp, &oneios_apc_data_comp_hooked,
                        @"-[AKAnisetteProvisioningController anisetteDataWithCompletion:]");
        oneios_try_hook(&ok, &first, apc, "anisetteDataForURLRequest:error:", "@", kObjErr,
                        sizeof(kObjErr) / sizeof(kObjErr[0]), reinterpret_cast<IMP>(oneios_apc_req_err),
                        &oneios_orig_apc_req_err, &oneios_apc_req_err_hooked,
                        @"-[AKAnisetteProvisioningController anisetteDataForURLRequest:error:]");
        oneios_try_hook(&ok, &first, apc, "anisetteDataForURLRequest:completion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_apc_req_comp),
                        &oneios_orig_apc_req_comp, &oneios_apc_req_comp_hooked,
                        @"-[AKAnisetteProvisioningController anisetteDataForURLRequest:completion:]");
        oneios_try_hook(&ok, &first, apc, "fetchAnisetteDataAndProvisionIfNecessary:error:", "@", kBoolErr,
                        sizeof(kBoolErr) / sizeof(kBoolErr[0]), reinterpret_cast<IMP>(oneios_apc_fetch_err),
                        &oneios_orig_apc_fetch_err, &oneios_apc_fetch_err_hooked,
                        @"-[AKAnisetteProvisioningController fetchAnisetteDataAndProvisionIfNecessary:error:]");
        oneios_try_hook(&ok, &first, apc, "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:", "v", kFetchBool,
                        sizeof(kFetchBool) / sizeof(kFetchBool[0]), reinterpret_cast<IMP>(oneios_apc_fetch_comp),
                        &oneios_orig_apc_fetch_comp, &oneios_apc_fetch_comp_hooked,
                        @"-[AKAnisetteProvisioningController fetchAnisetteDataAndProvisionIfNecessary:withCompletion:]");
        oneios_try_hook(&ok, &first, apc, "_fetchAnisetteDataAndProvisionIfNecessary:error:", "@", kBoolErr,
                        sizeof(kBoolErr) / sizeof(kBoolErr[0]), reinterpret_cast<IMP>(oneios_apc_fetch_err),
                        &oneios_orig_apc_ifetch_err, &oneios_apc_ifetch_err_hooked,
                        @"-[AKAnisetteProvisioningController _fetchAnisetteDataAndProvisionIfNecessary:error:]");
        oneios_try_hook(&ok, &first, apc, "_fetchAnisetteDataAndProvisionIfNecessary:withCompletion:", "v", kFetchBool,
                        sizeof(kFetchBool) / sizeof(kFetchBool[0]), reinterpret_cast<IMP>(oneios_apc_fetch_comp),
                        &oneios_orig_apc_ifetch_comp, &oneios_apc_ifetch_comp_hooked,
                        @"-[AKAnisetteProvisioningController _fetchAnisetteDataAndProvisionIfNecessary:withCompletion:]");
        oneios_try_hook(&ok, &first, apc, "provisionWithCompletion:", "v", kComp1,
                        sizeof(kComp1) / sizeof(kComp1[0]), reinterpret_cast<IMP>(oneios_nat_prov),
                        &oneios_orig_apc_prov_comp, &oneios_apc_prov_comp_hooked,
                        @"-[AKAnisetteProvisioningController provisionWithCompletion:]");
        oneios_try_hook(&ok, &first, apc, "syncWithSIMData:completion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_nat_sync),
                        &oneios_orig_apc_sync_comp, &oneios_apc_sync_comp_hooked,
                        @"-[AKAnisetteProvisioningController syncWithSIMData:completion:]");
        oneios_try_hook(&ok, &first, apc, "eraseWithCompletion:", "v", kComp1,
                        sizeof(kComp1) / sizeof(kComp1[0]), reinterpret_cast<IMP>(oneios_nat_erase),
                        &oneios_orig_apc_erase_comp, &oneios_apc_erase_comp_hooked,
                        @"-[AKAnisetteProvisioningController eraseWithCompletion:]");
        oneios_try_hook(&ok, &first, apc, "resetDeviceIdentityWithCompletion:", "v", kComp1,
                        sizeof(kComp1) / sizeof(kComp1[0]), reinterpret_cast<IMP>(oneios_svc_reset_id),
                        &oneios_orig_apc_reset_id, &oneios_apc_reset_id_hooked,
                        @"-[AKAnisetteProvisioningController resetDeviceIdentityWithCompletion:]");
        oneios_try_hook(&ok, &first, apc, "setTimeAdjustmentWithServerTime:completion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_svc_time_adj),
                        &oneios_orig_apc_time_adj, &oneios_apc_time_adj_hooked,
                        @"-[AKAnisetteProvisioningController setTimeAdjustmentWithServerTime:completion:]");
        oneios_try_hook(&ok, &first, apc, "legacyAnisetteDataForDSID:withCompletion:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_nat_legacy),
                        &oneios_orig_apc_legacy_comp, &oneios_apc_legacy_comp_hooked,
                        @"-[AKAnisetteProvisioningController legacyAnisetteDataForDSID:withCompletion:]");
    }

    /* GSA & iCloud request identity alignment hooks (matches oneios-anisetted ADI identity). */
    Class mreqCls = objc_getClass("NSMutableURLRequest");
    if (mreqCls && objc_getClass("AKAnisetteData") != Nil) {
        oneios_try_hook(&ok, &first, mreqCls, "ak_addAnisetteHeaders", "v", kArgs0,
                        sizeof(kArgs0) / sizeof(kArgs0[0]), reinterpret_cast<IMP>(oneios_ak_add_anisette_hdrs),
                        &oneios_orig_ak_add_anisette_hdrs, &oneios_ak_add_anisette_hdrs_hooked,
                        @"-[NSMutableURLRequest ak_addAnisetteHeaders]");
        oneios_try_hook(&ok, &first, mreqCls, "ak_addAttestationDataHeaders", "v", kArgs0,
                        sizeof(kArgs0) / sizeof(kArgs0[0]), reinterpret_cast<IMP>(oneios_ak_add_attest_hdrs),
                        &oneios_orig_ak_add_attest_hdrs, &oneios_ak_add_attest_hdrs_hooked,
                        @"-[NSMutableURLRequest ak_addAttestationDataHeaders]");
        oneios_try_hook(&ok, &first, mreqCls, "ak_addClientInfoHeader", "v", kArgs0,
                        sizeof(kArgs0) / sizeof(kArgs0[0]), reinterpret_cast<IMP>(oneios_ak_add_client_info_hdr),
                        &oneios_orig_ak_add_client_info_hdr, &oneios_ak_add_client_info_hdr_hooked,
                        @"-[NSMutableURLRequest ak_addClientInfoHeader]");
        oneios_try_hook(&ok, &first, mreqCls, "ak_addDeviceUDIDHeader", "v", kArgs0,
                        sizeof(kArgs0) / sizeof(kArgs0[0]), reinterpret_cast<IMP>(oneios_ak_add_device_udid_hdr),
                        &oneios_orig_ak_add_device_udid_hdr, &oneios_ak_add_device_udid_hdr_hooked,
                        @"-[NSMutableURLRequest ak_addDeviceUDIDHeader]");
        oneios_try_hook(&ok, &first, mreqCls, "ak_addProvisioningUDIDHeader", "v", kArgs0,
                        sizeof(kArgs0) / sizeof(kArgs0[0]), reinterpret_cast<IMP>(oneios_ak_add_prov_udid_hdr),
                        &oneios_orig_ak_add_prov_udid_hdr, &oneios_ak_add_prov_udid_hdr_hooked,
                        @"-[NSMutableURLRequest ak_addProvisioningUDIDHeader]");
    }
    if (mreqCls && oneios_wants_icloud_align) {
        oneios_try_hook(&ok, &first, mreqCls, "aa_addDeviceIDHeader", "v", kArgs0,
                        sizeof(kArgs0) / sizeof(kArgs0[0]), reinterpret_cast<IMP>(oneios_aa_add_devid_hdr),
                        &oneios_orig_aa_add_devid_hdr, &oneios_aa_add_devid_hdr_hooked,
                        @"-[NSMutableURLRequest aa_addDeviceIDHeader]");
    }

    if (oneios_is_akd_proc) {
        Class aias = objc_getClass("AIASSession");
        if (aias) {
            oneios_try_hook(
                &ok, &first, aias,
                "requestWithURL:data:clientInfo:proxiedClientInfo:companionClientInfo:appleITeamId:appleIClientId:additionalHeaders:",
                "@", kAiasArgs, sizeof(kAiasArgs) / sizeof(kAiasArgs[0]),
                reinterpret_cast<IMP>(oneios_aias_request_with_url), &oneios_orig_aias_req_with_url,
                &oneios_aias_req_with_url_hooked, @"-[AIASSession requestWithURL:...additionalHeaders:]");
        }
        Class pushSvc = objc_getClass("AKAppleIDPushHelperService");
        if (pushSvc) {
            oneios_try_hook(&ok, &first, pushSvc, "_publicAPSToken", "@", kArgs0,
                            sizeof(kArgs0) / sizeof(kArgs0[0]), reinterpret_cast<IMP>(oneios_ak_public_aps_token),
                            &oneios_orig_ak_public_aps_token, &oneios_ak_public_aps_token_hooked,
                            @"-[AKAppleIDPushHelperService _publicAPSToken]");
            oneios_try_hook(&ok, &first, pushSvc, "_shouldProcessPushMessage:withAccount:", "BOOL", kComp2,
                            sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_ak_should_process_push),
                            &oneios_orig_ak_should_process_push, &oneios_ak_should_process_push_hooked,
                            @"-[AKAppleIDPushHelperService _shouldProcessPushMessage:withAccount:]");
        }
        Class idsCert = objc_getClass("IDSPhoneCertificateVendor");
        if (idsCert) {
            oneios_try_hook(&ok, &first, idsCert, "generatePhoneAuthenticationSignatureOverData:withCompletion:", "v",
                            kComp2, sizeof(kComp2) / sizeof(kComp2[0]),
                            reinterpret_cast<IMP>(oneios_ids_phone_auth_sig), &oneios_orig_ids_phone_auth_sig,
                            &oneios_ids_phone_auth_sig_hooked,
                            @"-[IDSPhoneCertificateVendor generatePhoneAuthenticationSignatureOverData:withCompletion:]");
        }
    }

    Class srl = objc_getClass("AKAppleIDServerResourceLoadDelegate");
    if (srl) {
        oneios_try_hook(&ok, &first, srl, "signRequest:", "v", kComp1, sizeof(kComp1) / sizeof(kComp1[0]),
                        reinterpret_cast<IMP>(oneios_ak_srl_sign_req), &oneios_orig_ak_srl_sign_req,
                        &oneios_ak_srl_sign_req_hooked, @"-[AKAppleIDServerResourceLoadDelegate signRequest:]");
        oneios_try_hook(&ok, &first, srl, "signRequest:withCompletionHandler:", "v", kComp2,
                        sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_ak_srl_sign_req_comp),
                        &oneios_orig_ak_srl_sign_req_comp, &oneios_ak_srl_sign_req_comp_hooked,
                        @"-[AKAppleIDServerResourceLoadDelegate signRequest:withCompletionHandler:]");
        oneios_try_hook(&ok, &first, srl, "signRequestWithCommonHeaders:", "v", kComp1,
                        sizeof(kComp1) / sizeof(kComp1[0]), reinterpret_cast<IMP>(oneios_ak_srl_sign_common),
                        &oneios_orig_ak_srl_sign_common, &oneios_ak_srl_sign_common_hooked,
                        @"-[AKAppleIDServerResourceLoadDelegate signRequestWithCommonHeaders:]");
    }

    Class akSess = objc_getClass("AKAppleIDSession");
    if (akSess) {
        oneios_try_hook(&ok, &first, akSess, "URLSession:task:getAppleIDHeadersForResponse:completionHandler:", "v",
                        kAaCtxArgs, sizeof(kAaCtxArgs) / sizeof(kAaCtxArgs[0]),
                        reinterpret_cast<IMP>(oneios_ak_sess_appleid_hdrs), &oneios_orig_ak_sess_appleid_hdrs,
                        &oneios_ak_sess_appleid_hdrs_hooked,
                        @"-[AKAppleIDSession URLSession:task:getAppleIDHeadersForResponse:completionHandler:]");
        oneios_try_hook(&ok, &first, akSess, "appleIDHeadersForRequest:", "@", kComp1,
                        sizeof(kComp1) / sizeof(kComp1[0]), reinterpret_cast<IMP>(oneios_ak_sess_appleid_hdrs_req),
                        &oneios_orig_ak_sess_appleid_hdrs_req, &oneios_ak_sess_appleid_hdrs_req_hooked,
                        @"-[AKAppleIDSession appleIDHeadersForRequest:]");
    }

    Class rui = objc_getClass("RUIHTTPRequest");
    if (rui) {
        oneios_try_hook(&ok, &first, rui, "loadRequest:", "v", kComp1, sizeof(kComp1) / sizeof(kComp1[0]),
                        reinterpret_cast<IMP>(oneios_rui_load_req), &oneios_orig_rui_load_req,
                        &oneios_rui_load_req_hooked, @"-[RUIHTTPRequest loadRequest:]");
        oneios_try_hook(&ok, &first, rui, "_loadRequestMain:", "v", kComp1, sizeof(kComp1) / sizeof(kComp1[0]),
                        reinterpret_cast<IMP>(oneios_rui_load_req_main), &oneios_orig_rui_load_req_main,
                        &oneios_rui_load_req_main_hooked, @"-[RUIHTTPRequest _loadRequestMain:]");
    }

    if (oneios_wants_icloud_align) {
        Class aaReq = objc_getClass("AARequest");
        if (aaReq) {
            oneios_try_hook(&ok, &first, aaReq, "urlRequest", "@", kArgs0, sizeof(kArgs0) / sizeof(kArgs0[0]),
                            reinterpret_cast<IMP>(oneios_aa_base_req_url_req), &oneios_orig_aa_base_req_url_req,
                            &oneios_aa_base_req_url_req_hooked, @"-[AARequest urlRequest]");
        }
        Class aaLd = objc_getClass("AALoginDelegatesRequest");
        if (aaLd) {
            oneios_try_hook(&ok, &first, aaLd, "urlRequest", "@", kArgs0, sizeof(kArgs0) / sizeof(kArgs0[0]),
                            reinterpret_cast<IMP>(oneios_aa_login_delegates_url_req),
                            &oneios_orig_aa_login_delegates_url_req, &oneios_aa_login_delegates_url_req_hooked,
                            @"-[AALoginDelegatesRequest urlRequest]");
        }
        Class aaLa = objc_getClass("AALoginAccountRequest");
        if (aaLa) {
            oneios_try_hook(&ok, &first, aaLa, "urlRequest", "@", kArgs0, sizeof(kArgs0) / sizeof(kArgs0[0]),
                            reinterpret_cast<IMP>(oneios_aa_login_acct_url_req), &oneios_orig_aa_login_acct_url_req,
                            &oneios_aa_login_acct_url_req_hooked, @"-[AALoginAccountRequest urlRequest]");
        }
        Class aaCtx = objc_getClass("AAURLSessionContext");
        if (aaCtx) {
            oneios_try_hook(&ok, &first, aaCtx, "URLSession:task:getAppleIDHeadersForResponse:completionHandler:", "v",
                            kAaCtxArgs, sizeof(kAaCtxArgs) / sizeof(kAaCtxArgs[0]),
                            reinterpret_cast<IMP>(oneios_aa_ctx_appleid_hdrs), &oneios_orig_aa_ctx_appleid_hdrs,
                            &oneios_aa_ctx_appleid_hdrs_hooked,
                            @"-[AAURLSessionContext URLSession:task:getAppleIDHeadersForResponse:completionHandler:]");
            oneios_try_hook(&ok, &first, aaCtx, "_additionalAbsintheHeadersForData:withFlowID:completion:", "v",
                            kAttDev, sizeof(kAttDev) / sizeof(kAttDev[0]),
                            reinterpret_cast<IMP>(oneios_aa_absinthe_hdrs), &oneios_orig_aa_absinthe_hdrs,
                            &oneios_aa_absinthe_hdrs_hooked,
                            @"-[AAURLSessionContext _additionalAbsintheHeadersForData:withFlowID:completion:]");
        }
        Class aaResp = objc_getClass("AAResponse");
        if (aaResp) {
            oneios_try_hook(&ok, &first, aaResp, "initWithHTTPResponse:data:mediaType:", "@", kAttDev,
                            sizeof(kAttDev) / sizeof(kAttDev[0]), reinterpret_cast<IMP>(oneios_aa_resp_init_media),
                            &oneios_orig_aa_resp_init_media, &oneios_aa_resp_init_media_hooked,
                            @"-[AAResponse initWithHTTPResponse:data:mediaType:]");
        }
        Class brPlugin = objc_getClass("BRAccountNotificationPlugin");
        if (brPlugin) {
            static const char *const kBrArgs[] = {"@", ":", "@", "INT", "@", "@"};
            oneios_try_hook(&ok, &first, brPlugin, "account:willChangeWithType:inStore:oldAccount:", "BOOL", kBrArgs,
                            sizeof(kBrArgs) / sizeof(kBrArgs[0]), reinterpret_cast<IMP>(oneios_br_will_change),
                            &oneios_orig_br_will_change, &oneios_br_will_change_hooked,
                            @"-[BRAccountNotificationPlugin account:willChangeWithType:inStore:oldAccount:]");
            oneios_try_hook(&ok, &first, brPlugin, "account:didChangeWithType:inStore:oldAccount:", "v", kBrArgs,
                            sizeof(kBrArgs) / sizeof(kBrArgs[0]), reinterpret_cast<IMP>(oneios_br_did_change),
                            &oneios_orig_br_did_change, &oneios_br_did_change_hooked,
                            @"-[BRAccountNotificationPlugin account:didChangeWithType:inStore:oldAccount:]");
        }
        Class acdStore = objc_getClass("ACDAccountStore");
        if (acdStore) {
            oneios_try_hook(&ok, &first, acdStore, "renewCredentialsForAccount:options:completion:", "v", kAttDev,
                            sizeof(kAttDev) / sizeof(kAttDev[0]), reinterpret_cast<IMP>(oneios_acd_renew),
                            &oneios_orig_acd_renew, &oneios_acd_renew_hooked,
                            @"-[ACDAccountStore renewCredentialsForAccount:options:completion:]");
        }
        Class aaProv = objc_getClass("AADeviceProvisioningSession");
        if (aaProv) {
            oneios_try_hook(&ok, &first, aaProv, "deviceProvisioningInfo", "@", kArgs0,
                            sizeof(kArgs0) / sizeof(kArgs0[0]), reinterpret_cast<IMP>(oneios_aa_dev_prov_info),
                            &oneios_orig_aa_dev_prov_info, &oneios_aa_dev_prov_info_hooked,
                            @"-[AADeviceProvisioningSession deviceProvisioningInfo]");
        }
        Class aaAbs = objc_getClass("AAAbsintheSigner");
        if (aaAbs) {
            oneios_try_hook(&ok, &first, aaAbs, "signatureForData:completion:", "v", kComp2,
                            sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_aa_absinthe_signer_sig),
                            &oneios_orig_aa_absinthe_signer_sig, &oneios_aa_absinthe_signer_sig_hooked,
                            @"-[AAAbsintheSigner signatureForData:completion:]");
        }
        Class akAbs = objc_getClass("AKAbsintheSigner");
        if (akAbs) {
            oneios_try_hook(&ok, &first, akAbs, "signatureForURLRequest:", "@", kComp1,
                            sizeof(kComp1) / sizeof(kComp1[0]), reinterpret_cast<IMP>(oneios_ak_absinthe_sig_req),
                            &oneios_orig_ak_absinthe_sig_req, &oneios_ak_absinthe_sig_req_hooked,
                            @"-[AKAbsintheSigner signatureForURLRequest:]");
            oneios_try_hook(&ok, &first, akAbs, "signatureForURLRequest:completionHandler:", "v", kComp2,
                            sizeof(kComp2) / sizeof(kComp2[0]), reinterpret_cast<IMP>(oneios_ak_absinthe_sig_req_comp),
                            &oneios_orig_ak_absinthe_sig_req_comp, &oneios_ak_absinthe_sig_req_comp_hooked,
                            @"-[AKAbsintheSigner signatureForURLRequest:completionHandler:]");
        }
    }

    Class ams = objc_getClass("AMSAnisette");
    if (ams) {
        Class meta = object_getClass(ams);
        oneios_try_hook(&ok, &first, meta, "_headersForRequest:account:type:", "@", kAmsType,
                        sizeof(kAmsType) / sizeof(kAmsType[0]), reinterpret_cast<IMP>(oneios_ams_headers_type),
                        &oneios_orig_ams_headers_type, &oneios_ams_headers_type_hooked,
                        @"+[AMSAnisette _headersForRequest:account:type:]");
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

NSDictionary *oneios_signin_anisette_headers(void)
{
    return oneios_fetch_anisette_headers();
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

/* --- Lazy-loaded AMSMescal hooks for accountsd (dlopen'd via AMSAccountAuthenticationPlugin) --- */
static id oneios_mescal_async_promise(id data, const char *label)
{
    Class promiseCls = objc_getClass("AMSPromise");
    if (!promiseCls || ![data isKindOfClass:NSData.class])
        return nil;
    NSData *payload = [static_cast<NSData *>(data) copy];
    NSUInteger inputLen = payload.length;
    SEL allocSel = sel_registerName("alloc");
    SEL initSel = sel_registerName("init");
    SEL finishResSel = sel_registerName("finishWithResult:");
    SEL finishErrSel = sel_registerName("finishWithError:");
    id promise = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(static_cast<id>(promiseCls), allocSel);
    promise = promise ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(promise, initSel) : nil;
    if (promise && [promise respondsToSelector:finishResSel] && [promise respondsToSelector:finishErrSel]) {
        oneios_sapd_sign_async(payload, 20.0, ^(NSData *sig, NSError *err) {
            if (sig.length > 0) {
                os_log(OS_LOG_DEFAULT, "OneiOSAppleID: accountsd %{public}s %lu B -> sapd %lu B", label,
                       static_cast<unsigned long>(inputLen), static_cast<unsigned long>(sig.length));
                reinterpret_cast<void (*)(id, SEL, id)>(objc_msgSend)(promise, finishResSel, sig);
            } else {
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: accountsd %{public}s %lu B -> sapd failed (%{public}@)",
                             label, static_cast<unsigned long>(inputLen), err);
                reinterpret_cast<void (*)(id, SEL, id)>(objc_msgSend)(
                    promise, finishErrSel, err ?: oneios_appleid_error(@"sapd unavailable"));
            }
        });
        return promise;
    }
    NSError *sapdErr = nil;
    NSData *sig = oneios_sapd_sign_sync(payload, &sapdErr);
    SEL promiseResSel = sel_registerName("promiseWithResult:");
    if (sig.length > 0 && [static_cast<id>(promiseCls) respondsToSelector:promiseResSel]) {
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: accountsd %{public}s (sync) %lu B -> sapd %lu B", label,
               static_cast<unsigned long>(inputLen), static_cast<unsigned long>(sig.length));
        return reinterpret_cast<id (*)(id, SEL, id)>(objc_msgSend)(static_cast<id>(promiseCls), promiseResSel, sig);
    }
    return nil;
}

static id oneios_mescal_sign_err(id self, SEL selector, id data, id bag, NSError *__autoreleasing *error)
{
    if ([data isKindOfClass:NSData.class]) {
        NSError *sapdErr = nil;
        NSData *sig = oneios_sapd_sign_sync(static_cast<NSData *>(data), &sapdErr);
        if (sig.length > 0) {
            os_log(OS_LOG_DEFAULT, "OneiOSAppleID: accountsd AMSMescalSession signData:bag:error: %lu B -> sapd %lu B",
                   static_cast<unsigned long>(static_cast<NSData *>(data).length),
                   static_cast<unsigned long>(sig.length));
            if (error)
                *error = nil;
            return sig;
        }
    }
    auto original = reinterpret_cast<id (*)(id, SEL, id, id, NSError *__autoreleasing *)>(oneios_orig_mescal_sign_err);
    return original ? original(self, selector, data, bag, error) : nil;
}

static id oneios_mescal_sign_bag(id self, SEL selector, id data, id bag)
{
    id promise = oneios_mescal_async_promise(data, "AMSMescalSession signData:bag:");
    if (promise)
        return promise;
    auto original = reinterpret_cast<id (*)(id, SEL, id, id)>(oneios_orig_mescal_sign_bag);
    return original ? original(self, selector, data, bag) : nil;
}

static id oneios_mescal_sig_promise(id self, SEL selector, id data, long long type, id bag)
{
    id promise = oneios_mescal_async_promise(data, "AMSMescal signaturePromiseFromData:");
    if (promise)
        return promise;
    auto original = reinterpret_cast<id (*)(id, SEL, id, long long, id)>(oneios_orig_mescal_sig_promise);
    return original ? original(self, selector, data, type, bag) : nil;
}

__attribute__((ns_returns_retained))
static id oneios_mescal_fp_init(__attribute__((ns_consumed)) id self, SEL selector, long long type, id logKey,
                                NSError *__autoreleasing *error)
{
    (void)selector;
    (void)type;
    (void)logKey;
    if (error)
        *error = nil;
    if (self)
        objc_setAssociatedObject(self, &oneios_mescal_fp_stub_key, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    return self;
}

static id oneios_mescal_fp_sign(id self, SEL selector, id data, NSError *__autoreleasing *error)
{
    if ([data isKindOfClass:NSData.class]) {
        NSError *sapdErr = nil;
        NSData *sig = oneios_sapd_sign_sync(static_cast<NSData *>(data), &sapdErr);
        if (sig.length > 0) {
            os_log(OS_LOG_DEFAULT, "OneiOSAppleID: accountsd AMSMescalFairPlay signData %lu B -> sapd %lu B",
                   static_cast<unsigned long>(static_cast<NSData *>(data).length),
                   static_cast<unsigned long>(sig.length));
            if (error)
                *error = nil;
            return sig;
        }
    }
    auto original = reinterpret_cast<id (*)(id, SEL, id, NSError *__autoreleasing *)>(oneios_orig_mescal_fp_sign);
    return original ? original(self, selector, data, error) : nil;
}

static id oneios_mescal_fp_exchange(id self, SEL selector, id data, NSError *__autoreleasing *error)
{
    if (objc_getAssociatedObject(self, &oneios_mescal_fp_stub_key)) {
        if (error)
            *error = [NSError errorWithDomain:@"AMSErrorDomain" code:204 userInfo:nil];
        return nil;
    }
    auto original = reinterpret_cast<id (*)(id, SEL, id, NSError *__autoreleasing *)>(oneios_orig_mescal_fp_exchange);
    return original ? original(self, selector, data, error) : nil;
}

static BOOL oneios_mescal_fp_is_complete(id self, SEL selector)
{
    (void)self;
    (void)selector;
    return YES;
}

static BOOL oneios_mescal_fp_verify_sig(id self, SEL selector, id sig, id data, NSError *__autoreleasing *error)
{
    if (objc_getAssociatedObject(self, &oneios_mescal_fp_stub_key)) {
        if (error)
            *error = nil;
        return YES;
    }
    auto original =
        reinterpret_cast<BOOL (*)(id, SEL, id, id, NSError *__autoreleasing *)>(oneios_orig_mescal_fp_verify_sig);
    return original ? original(self, selector, sig, data, error) : NO;
}

static BOOL oneios_mescal_fp_verify_prime(id self, SEL selector, id sig, NSError *__autoreleasing *error)
{
    if (objc_getAssociatedObject(self, &oneios_mescal_fp_stub_key)) {
        if (error)
            *error = nil;
        return YES;
    }
    auto original =
        reinterpret_cast<BOOL (*)(id, SEL, id, NSError *__autoreleasing *)>(oneios_orig_mescal_fp_verify_prime);
    return original ? original(self, selector, sig, error) : NO;
}

static void oneios_ams_auth_verify_creds(id self, SEL selector, id account, id accountStore, id options, id completion)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, id, id, id)>(oneios_orig_ams_auth_verify);
    id client = (accountStore && [accountStore respondsToSelector:sel_registerName("client")])
                    ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(accountStore, sel_registerName("client"))
                    : nil;
    NSString *cname = (client && [client respondsToSelector:sel_registerName("name")])
                          ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(client, sel_registerName("name"))
                          : nil;
    NSString *bid = (client && [client respondsToSelector:sel_registerName("bundleID")])
                        ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(client, sel_registerName("bundleID"))
                        : nil;
    BOOL isItunesCloud =
        ([cname isKindOfClass:NSString.class] && [cname containsString:@"itunescloudd"]) ||
        ([bid isKindOfClass:NSString.class] && [bid containsString:@"itunescloudd"]);
    if (isItunesCloud) {
        static uint32_t dropCnt = 0;
        uint32_t n = __atomic_fetch_add(&dropCnt, 1u, __ATOMIC_RELAXED) + 1u;
        if (n <= 5u || (n % 20u) == 0u)
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: blocked background itunescloudd Store verifyCredentials #%u (prevents 429)", n);
        if (completion) {
            void (^cb)(id, NSError *) = completion;
            cb(account, nil);
        }
        return;
    }
    if (original)
        original(self, selector, account, accountStore, options, completion);
}

static BOOL oneios_appleid_activate_accountsd_mescal(NSError **error)
{
    Class mescalSession = objc_getClass("AMSMescalSession");
    Class mescal = objc_getClass("AMSMescal");
    Class mescalFP = objc_getClass("AMSMescalFairPlay");
    Class authPlugin = objc_getClass("AMSAccountAuthenticationPlugin");
    if (!mescalSession && !mescal && !mescalFP && !authPlugin)
        return YES;
    static const char *const kArgs0[] = {"@", ":"};
    static const char *const kObjErr[] = {"@", ":", "@", "^@"};
    static const char *const kObjObj[] = {"@", ":", "@", "@"};
    static const char *const kObjObjErr[] = {"@", ":", "@", "@", "^@"};
    static const char *const kSigPromise[] = {"@", ":", "@", "INT", "@"};
    static const char *const kFpInit[] = {"@", ":", "INT", "@", "^@"};
    static const char *const kVerifyArgs[] = {"@", ":", "@", "@", "@", "@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    BOOL newlyInstalled = NO;
    if (authPlugin) {
        oneios_try_hook(&ok, &first, authPlugin, "verifyCredentialsForAccount:accountStore:options:completion:", "v",
                        kVerifyArgs, sizeof(kVerifyArgs) / sizeof(kVerifyArgs[0]),
                        reinterpret_cast<IMP>(oneios_ams_auth_verify_creds), &oneios_orig_ams_auth_verify,
                        &oneios_ams_auth_verify_hooked,
                        @"-[AMSAccountAuthenticationPlugin verifyCredentialsForAccount:accountStore:options:completion:]");
    }
    if (mescalSession) {
        BOOL was = oneios_mescal_sign_err_hooked;
        oneios_try_hook(&ok, &first, mescalSession, "signData:bag:error:", "@", kObjObjErr,
                        sizeof(kObjObjErr) / sizeof(kObjObjErr[0]), reinterpret_cast<IMP>(oneios_mescal_sign_err),
                        &oneios_orig_mescal_sign_err, &oneios_mescal_sign_err_hooked,
                        @"-[AMSMescalSession signData:bag:error:]");
        oneios_try_hook(&ok, &first, mescalSession, "signData:bag:", "@", kObjObj,
                        sizeof(kObjObj) / sizeof(kObjObj[0]), reinterpret_cast<IMP>(oneios_mescal_sign_bag),
                        &oneios_orig_mescal_sign_bag, &oneios_mescal_sign_bag_hooked,
                        @"-[AMSMescalSession signData:bag:]");
        if (!was && oneios_mescal_sign_err_hooked)
            newlyInstalled = YES;
    }
    if (mescal) {
        Class meta = object_getClass(mescal);
        oneios_try_hook(&ok, &first, meta, "signaturePromiseFromData:type:bag:", "@", kSigPromise,
                        sizeof(kSigPromise) / sizeof(kSigPromise[0]),
                        reinterpret_cast<IMP>(oneios_mescal_sig_promise), &oneios_orig_mescal_sig_promise,
                        &oneios_mescal_sig_promise_hooked, @"+[AMSMescal signaturePromiseFromData:type:bag:]");
    }
    if (mescalFP) {
        oneios_try_hook(&ok, &first, mescalFP, "initWithMescalType:logKey:error:", "@", kFpInit,
                        sizeof(kFpInit) / sizeof(kFpInit[0]), reinterpret_cast<IMP>(oneios_mescal_fp_init), NULL,
                        &oneios_mescal_fp_init_hooked, @"-[AMSMescalFairPlay initWithMescalType:logKey:error:]");
        oneios_try_hook(&ok, &first, mescalFP, "signData:error:", "@", kObjErr,
                        sizeof(kObjErr) / sizeof(kObjErr[0]), reinterpret_cast<IMP>(oneios_mescal_fp_sign),
                        &oneios_orig_mescal_fp_sign, &oneios_mescal_fp_sign_hooked,
                        @"-[AMSMescalFairPlay signData:error:]");
        oneios_try_hook(&ok, &first, mescalFP, "exchangeData:error:", "@", kObjErr,
                        sizeof(kObjErr) / sizeof(kObjErr[0]), reinterpret_cast<IMP>(oneios_mescal_fp_exchange),
                        &oneios_orig_mescal_fp_exchange, &oneios_mescal_fp_exchange_hooked,
                        @"-[AMSMescalFairPlay exchangeData:error:]");
        oneios_try_hook(&ok, &first, mescalFP, "isComplete", "BOOL", kArgs0, sizeof(kArgs0) / sizeof(kArgs0[0]),
                        reinterpret_cast<IMP>(oneios_mescal_fp_is_complete), NULL, &oneios_mescal_fp_complete_hooked,
                        @"-[AMSMescalFairPlay isComplete]");
        oneios_try_hook(&ok, &first, mescalFP, "verifySignature:forData:error:", "BOOL", kObjObjErr,
                        sizeof(kObjObjErr) / sizeof(kObjObjErr[0]),
                        reinterpret_cast<IMP>(oneios_mescal_fp_verify_sig), &oneios_orig_mescal_fp_verify_sig,
                        &oneios_mescal_fp_verify_sig_hooked, @"-[AMSMescalFairPlay verifySignature:forData:error:]");
        oneios_try_hook(&ok, &first, mescalFP, "verifyPrimeSignature:error:", "BOOL", kObjErr,
                        sizeof(kObjErr) / sizeof(kObjErr[0]), reinterpret_cast<IMP>(oneios_mescal_fp_verify_prime),
                        &oneios_orig_mescal_fp_verify_prime, &oneios_mescal_fp_verify_prime_hooked,
                        @"-[AMSMescalFairPlay verifyPrimeSignature:error:]");
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (newlyInstalled) {
        os_log(OS_LOG_DEFAULT,
               "OneiOSAppleID: installed lazy AMSMescal hooks in accountsd -> sapd (sign_err=%d sign_bag=%d "
               "sig_promise=%d fp_init=%d fp_sign=%d)",
               oneios_mescal_sign_err_hooked ? 1 : 0, oneios_mescal_sign_bag_hooked ? 1 : 0,
               oneios_mescal_sig_promise_hooked ? 1 : 0, oneios_mescal_fp_init_hooked ? 1 : 0,
               oneios_mescal_fp_sign_hooked ? 1 : 0);
    }
    if (!ok && error)
        *error = first;
    return ok;
}

/* --- appstored PerformPurchaseTask: auto-resolve ASN password-policy dialogs & space post-auth dialogs --- */
static NSString *oneios_pick_asn_policy_action_id(id req, NSString *__autoreleasing *outTitle)
{
    if (outTitle)
        *outTitle = nil;
    if (!req)
        return nil;
    SEL titleSel = sel_registerName("title");
    SEL btnsSel = sel_registerName("buttonActions");
    SEL defSel = sel_registerName("defaultAction");
    SEL buyParamsSel = sel_registerName("ams_buyParams");
    SEL styleSel = sel_registerName("style");
    SEL idSel = sel_registerName("identifier");

    NSString *reqTitle =
        [req respondsToSelector:titleSel] ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(req, titleSel) : nil;
    NSArray *btns =
        [req respondsToSelector:btnsSel] ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(req, btnsSel) : nil;
    id defAct = [req respondsToSelector:defSel] ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(req, defSel) : nil;

    BOOL isPolicy = NO;
    id preferBtn = nil;
    id firstNonCancel = nil;
    if ([reqTitle isKindOfClass:NSString.class]) {
        NSString *low = reqTitle.lowercaseString;
        if ([low containsString:@"require password for additional purchases"] ||
            [low containsString:@"save password"]) {
            isPolicy = YES;
        }
    }
    if ([btns isKindOfClass:NSArray.class]) {
        for (id b in btns) {
            NSString *bt =
                [b respondsToSelector:titleSel] ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(b, titleSel) : nil;
            NSString *bp = [b respondsToSelector:buyParamsSel]
                               ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(b, buyParamsSel)
                               : nil;
            NSInteger style =
                [b respondsToSelector:styleSel] ? reinterpret_cast<NSInteger (*)(id, SEL)>(objc_msgSend)(b, styleSel) : 0;
            if ([bp isKindOfClass:NSString.class] && [bp.lowercaseString containsString:@"asn="])
                isPolicy = YES;
            if ([bt isKindOfClass:NSString.class]) {
                NSString *low = bt.lowercaseString;
                if ([low containsString:@"15 minutes"]) {
                    isPolicy = YES;
                    preferBtn = b;
                } else if (!preferBtn && isPolicy && ([low isEqualToString:@"yes"] || [low containsString:@"save"])) {
                    preferBtn = b;
                }
            }
            if (!firstNonCancel && style != 2)
                firstNonCancel = b;
        }
    }
    if (!isPolicy)
        return nil;
    id chosen = preferBtn ?: (defAct ?: firstNonCancel);
    if (!chosen && [btns isKindOfClass:NSArray.class] && btns.count > 0)
        chosen = btns[0];
    if (!chosen)
        return nil;
    NSString *cid =
        [chosen respondsToSelector:idSel] ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(chosen, idSel) : nil;
    NSString *ctitle =
        [chosen respondsToSelector:titleSel] ? reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(chosen, titleSel) : nil;
    if (outTitle && [ctitle isKindOfClass:NSString.class])
        *outTitle = ctitle;
    return ([cid isKindOfClass:NSString.class] && cid.length > 0) ? cid : nil;
}

static void oneios_ppt_handle_dialog(id self, SEL selector, id req, id purchase, id queue, id completion)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, id, id, id)>(oneios_orig_ppt_dialog);
    NSString *chosenTitle = nil;
    NSString *policyActionId = oneios_pick_asn_policy_action_id(req, &chosenTitle);
    if (policyActionId.length > 0 && completion != nil) {
        Class resCls = objc_getClass("AMSDialogResult");
        SEL allocSel = sel_registerName("alloc");
        SEL initSel = sel_registerName("initWithOriginalRequest:selectedActionIdentifier:");
        if (resCls && [resCls instancesRespondToSelector:initSel]) {
            typedef id (*alloc_fn_t)(id, SEL) __attribute__((ns_returns_retained));
            typedef id (*init2_fn_t)(__attribute__((ns_consumed)) id, SEL, id, id) __attribute__((ns_returns_retained));
            id allocObj = reinterpret_cast<alloc_fn_t>(objc_msgSend)(static_cast<id>(resCls), allocSel);
            id dlgRes = allocObj ? reinterpret_cast<init2_fn_t>(objc_msgSend)(allocObj, initSel, req, policyActionId)
                                 : nil;
            if (dlgRes) {
                void (^origComp)(id, id) = [(void (^)(id, id))completion copy];
                NSString *titleCopy = [chosenTitle copy];
                NSString *idCopy = [policyActionId copy];
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100LL * NSEC_PER_MSEC),
                               dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                                   os_log(OS_LOG_DEFAULT,
                                          "OneiOSAppleID: PerformPurchaseTask auto-resolved ASN policy dialog -> "
                                          "\"%{public}@\" (%{public}@)",
                                          titleCopy ?: @"?", idCopy ?: @"?");
                                   origComp(dlgRes, nil);
                               });
                return;
            }
        }
    }
    int64_t lastAuth = __atomic_load_n(&oneios_last_auth_done_ms, __ATOMIC_ACQUIRE);
    int64_t sinceAuth = (lastAuth > 0) ? (oneios_monotonic_ms() - lastAuth) : -1;
    if (sinceAuth >= 0 && sinceAuth < 1800LL && original) {
        id compCopy = completion ? [(id)completion copy] : nil;
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: PerformPurchaseTask delaying dialog 1200ms after auth sheet");
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1200LL * NSEC_PER_MSEC),
                       dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                           original(self, selector, req, purchase, queue, compCopy);
                       });
        return;
    }
    if (original)
        original(self, selector, req, purchase, queue, completion);
}

static void oneios_ppt_handle_auth(id self, SEL selector, id req, id purchase, id queue, id completion)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, id, id, id)>(oneios_orig_ppt_auth);
    if (completion && original) {
        void (^origComp)(id, id) = [(void (^)(id, id))completion copy];
        void (^wrapped)(id, id) = ^(id res, id err) {
            __atomic_store_n(&oneios_last_auth_done_ms, oneios_monotonic_ms(), __ATOMIC_RELEASE);
            origComp(res, err);
        };
        original(self, selector, req, purchase, queue, wrapped);
        return;
    }
    if (original)
        original(self, selector, req, purchase, queue, completion);
}

static BOOL oneios_appleid_activate_appstored_purchase(NSError **error)
{
    Class ppt = objc_getClass("PerformPurchaseTask");
    if (!ppt)
        return YES;
    static const char *const kPptArgs[] = {"@", ":", "@", "@", "@", "@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    oneios_try_hook(&ok, &first, ppt, "handleDialogRequest:purchase:purchaseQueue:completion:", "v", kPptArgs,
                    sizeof(kPptArgs) / sizeof(kPptArgs[0]), reinterpret_cast<IMP>(oneios_ppt_handle_dialog),
                    &oneios_orig_ppt_dialog, &oneios_ppt_dialog_hooked,
                    @"-[PerformPurchaseTask handleDialogRequest:purchase:purchaseQueue:completion:]");
    oneios_try_hook(&ok, &first, ppt, "handleAuthenticateRequest:purchase:purchaseQueue:completion:", "v", kPptArgs,
                    sizeof(kPptArgs) / sizeof(kPptArgs[0]), reinterpret_cast<IMP>(oneios_ppt_handle_auth),
                    &oneios_orig_ppt_auth, &oneios_ppt_auth_hooked,
                    @"-[PerformPurchaseTask handleAuthenticateRequest:purchase:purchaseQueue:completion:]");
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

/* --- AppStore artwork (Placeholder.mill -> artwork) & HTTP/3 disable on amp-api/mzstatic --- */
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
    SEL ssoSel = sel_registerName("set_preventsAppSSO:");
    if ([req respondsToSelector:ssoSel])
        reinterpret_cast<void (*)(id, SEL, BOOL)>(objc_msgSend)(req, ssoSel, YES);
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
    if (mreqCls) {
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
            /* 3. Storefront normalization (,32 -> ,29): kills the storefront ping-pong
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
            /* 5. Store download path (opt-in: ONEIOS_STORE_DOWNLOAD=1 until phone-proven). */
            error = nil;
            if (!oneios_appleid_activate_store_download(objc_getClass("AMSURLProtocolHandler"), &error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            /* 6. Store Type-2 AMD headers from oneios-anisetted (/store) for AppStore/appstored/amsaccountsd. */
            error = nil;
            if (!oneios_appleid_activate_store_amd(&error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            /* 7. Lazy-loaded AMSMescal hooks for accountsd (AppleMediaServices loads on demand). */
            if (oneios_is_accountsd_proc) {
                error = nil;
                if (!oneios_appleid_activate_accountsd_mescal(&error))
                    os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            }
            /* 8. appstored PerformPurchaseTask ASN dialog auto-resolver & post-auth dialog spacing. */
            if (oneios_is_appstored_proc) {
                error = nil;
                if (!oneios_appleid_activate_appstored_purchase(&error))
                    os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            }
            /* 9. AppStore Placeholder.mill icon fix & amp-api/mzstatic HTTP/3 disable. */
            error = nil;
            if (!oneios_appleid_activate_store_ui_media(&error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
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
    unsigned roles = oneios_appleid_roles_for_process(name);
    oneios_active_anisette = oneios_appleid_wants_anisette_c(name) ? YES : NO;
    oneios_is_akd_proc = (name != NULL && strcmp(name, "akd") == 0) ? YES : NO;
    oneios_is_accountsd_proc = (name != NULL && strcmp(name, "accountsd") == 0) ? YES : NO;
    oneios_is_appstored_proc = (name != NULL && strcmp(name, "appstored") == 0) ? YES : NO;
    oneios_is_appstore_proc = (name != NULL && strcmp(name, "AppStore") == 0) ? YES : NO;
    oneios_wants_icloud_align = oneios_appleid_wants_icloud_align_c(name) ? YES : NO;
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
