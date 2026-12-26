// SPDX-License-Identifier: BSD-2-Clause-Patent
// Ported from brunostjohn/ios-on-switch-lmao (commit 9f681c3358, merged in 90764160f4).
// Store sign-in and download decision helpers ported from DenialOfGravity/ios-redfin
// (phone/store/sapd/libmescal.m), MIT License, Copyright (c) 2026 dipa-studio.
// https://github.com/DenialOfGravity/ios-redfin
// Pure C decision helpers shared by the OneiOS compatibility dylibs (OneiOSAppleID,
// OneiOSActivation, OneiOSLocation) and host-side C unit tests.
#pragma once

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

enum OneiOSAppleIDRole {
    kOneiOSAppleIDRoleNone = 0,
    kOneiOSAppleIDRoleKeychain = 1u << 0,
    kOneiOSAppleIDRoleBagShim = 1u << 1,
    kOneiOSAppleIDRoleFairPlay = 1u << 2,
    kOneiOSAppleIDRoleStore = 1u << 3,
};

enum OneiOSKeychainDowngradeAction {
    kOneiOSKeychainKeep = 0,
    kOneiOSKeychainStripAccessControlSetCku = 1,
    kOneiOSKeychainReplaceAkpuWithCku = 2,
};

static inline unsigned oneios_appleid_roles_for_process_c(const char *progname)
{
    if (!progname)
        return kOneiOSAppleIDRoleNone;
    // adid runs ADI/Anisette provisioning (a device-local keychain item, ADIProvisioning) after akd; without
    // the keychain downgrade it hits the same passcode-bound (akpu / kSecAttrAccessControl) write that made
    // akd fail. It carries only the keychain role (it is not a store daemon).
    if (!strcmp(progname, "akd") || !strcmp(progname, "adid"))
        return kOneiOSAppleIDRoleKeychain;
    // cdpd (Core Device Protection / iCloud Keychain escrow), cloudd (CloudKit) and apsd (APNs push)
    // all write device-local keychain items that hit the same passcode-bound (akpu /
    // kSecAttrAccessControl) path akd fails on, with no store/bag/FairPlay work: keychain-only
    // downgrade, matching the vendored rw_proc_needs_kc_compat roster (compat_policy.h).
    if (!strcmp(progname, "cdpd") || !strcmp(progname, "cloudd") || !strcmp(progname, "apsd"))
        return kOneiOSAppleIDRoleKeychain;
    // redfin's libmescal also injects into accountsd: the SSV signing and storefront
    // normalization run there alongside the keychain downgrade.
    if (!strcmp(progname, "accountsd"))
        return kOneiOSAppleIDRoleKeychain | kOneiOSAppleIDRoleStore;
    if (!strcmp(progname, "appstored") || !strcmp(progname, "itunesstored") || !strcmp(progname, "AppStore") ||
        !strcmp(progname, "amsaccountsd"))
        return kOneiOSAppleIDRoleBagShim | kOneiOSAppleIDRoleFairPlay | kOneiOSAppleIDRoleStore;
    return kOneiOSAppleIDRoleNone;
}

/*
 * Processes that get the AuthKit Anisette-v3 provider hooks (AKAnisetteProvisioningService /
 * AKNativeAnisetteService / AKAnisetteProvisioningController) and the Type-2 store AMD relay.
 * These are the AuthKit/BAA sign-in daemons; akd hosts the provisioning XPC services, the rest
 * drive AuthKit from AccountFramework. Kept separate from oneios_appleid_roles_for_process_c so
 * the keychain/store/bag/FairPlay roles (and their host tests) are unchanged.
 */
static inline int oneios_appleid_wants_anisette_c(const char *progname)
{
    if (!progname || progname[0] == '\0')
        return 0;
    return !strcmp(progname, "akd") || !strcmp(progname, "adid") || !strcmp(progname, "accountsd") ||
           !strcmp(progname, "appleaccountd") || !strcmp(progname, "Preferences");
}

/*
 * Processes that get the iOS-27 clean sign-in / sign-out compatibility hooks (the BAA attestation
 * exemption, the cdpd repair-loop guard, the IDSSignInController 180 s APNs stall kill, the Find-My
 * veto override, the fast legacy sign-out path, and the mobileactivationd local-activation state).
 * These daemons are exactly the ones iauth's AuthCompat injects the matching hooks into; the UI
 * sign-out flow runs in Preferences. Each hook is also class-gated (objc_getClass returns Nil where
 * the framework is not loaded) and ABI-checked by oneios_replace_method, so this predicate only
 * decides where the shim bothers to look. Kept separate from the anisette/keychain/store rosters so
 * their host tests are unchanged.
 */
static inline int oneios_appleid_wants_signin_compat_c(const char *progname)
{
    if (!progname || progname[0] == '\0')
        return 0;
    return !strcmp(progname, "akd") || !strcmp(progname, "adid") || !strcmp(progname, "accountsd") ||
           !strcmp(progname, "appleaccountd") || !strcmp(progname, "cdpd") ||
           !strcmp(progname, "mobileactivationd") || !strcmp(progname, "identityservicesd") ||
           !strcmp(progname, "Preferences");
}

/*
 * Decide whether to hook -[AMSUserAgent _sharedComponentFairPlayDeviceType] -> nil.
 * Unlike a FairPlay-less port, OneiOS ships a real kernel FairPlayIOKit bridge (hosted 0118)
 * that serves Apple's real fairplayd.H2. Keep AMSUserAgent native whenever 0118 is present
 * unless explicitly overridden with ONEIOS_APPLEID_BYPASS_FAIRPLAY=1 (or =0 to force off).
 */
static inline int oneios_appleid_should_bypass_fairplay_agent_c(int kernel_has_fairplay_bridge,
                                                                const char *env_override)
{
    if (env_override) {
        if (!strcmp(env_override, "1"))
            return 1;
        if (!strcmp(env_override, "0"))
            return 0;
    }
    return kernel_has_fairplay_bridge ? 0 : 1;
}

static inline int oneios_appleid_keychain_action_c(int has_access_control, int accessible_is_akpu)
{
    if (has_access_control)
        return kOneiOSKeychainStripAccessControlSetCku;
    if (accessible_is_akpu)
        return kOneiOSKeychainReplaceAkpuWithCku;
    return kOneiOSKeychainKeep;
}

static inline int oneios_activation_is_target_process_c(const char *progname)
{
    return progname != NULL && strcmp(progname, "mobileactivationd") == 0;
}

static inline int oneios_activation_forced_answer_cstr(const char *key, int *value)
{
    if (!key || !value)
        return 0;
    if (!strcmp(key, "CertificateProductionStatus") || !strcmp(key, "EffectiveProductionStatusAp")) {
        *value = 0;
        return 1;
    }
    if (!strcmp(key, "CertificateSecurityMode") || !strcmp(key, "EffectiveSecurityModeSEP")) {
        *value = 1;
        return 1;
    }
    return 0;
}

static inline int oneios_location_is_target_process_c(const char *progname)
{
    return progname != NULL && strcmp(progname, "locationd") == 0;
}

/* --- Store sign-in and download decisions (from ios-redfin libmescal.m) --- */

/* True for the *.itunes.apple.com store endpoints (strict suffix, as in redfin: the bare
 * "itunes.apple.com" and foreign hosts do not count). */
static inline int oneios_store_host_is_itunes_c(const char *host)
{
    static const char kSuffix[] = ".itunes.apple.com";
    const size_t suffixLength = sizeof(kSuffix) - 1;
    size_t length;
    if (!host || (length = strlen(host)) <= suffixLength)
        return 0;
    return strcmp(host + length - suffixLength, kSuffix) == 0;
}

static inline char oneios_store_lower_char_c(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static inline int oneios_store_name_equals_case_insensitive_c(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (oneios_store_lower_char_c(*a) != oneios_store_lower_char_c(*b))
            return 0;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static inline int oneios_store_header_is_store_front_c(const char *header_name)
{
    return oneios_store_name_equals_case_insensitive_c(header_name, "x-set-apple-store-front");
}

/* Storefront suffix normalization (,32 -> ,29): redfin's fix for the macOS/iOS storefront
 * ping-pong bag-invalidation loop after MZAuth. */
static inline int oneios_store_storefront_needs_normalization_c(const char *storefront)
{
    return storefront != NULL && strstr(storefront, ",32") != NULL;
}

/* OS version triple for the externalVersionId compatibility search (redfin's os_ver_t). */
typedef struct {
    long major;
    long minor;
    long patch;
} oneios_os_version_t;

/* Parses "16.7.16" (two optional parts). Fails (returns 0) when there is no leading major. */
static inline int oneios_os_version_parse_c(const char *string, oneios_os_version_t *out)
{
    char *end = NULL;
    long major, minor = 0, patch = 0;
    if (!string || !out || string[0] == '\0')
        return 0;
    major = strtol(string, &end, 10);
    if (end && *end == '.') {
        minor = strtol(end + 1, &end, 10);
        if (end && *end == '.')
            patch = strtol(end + 1, &end, 10);
    }
    out->major = major;
    out->minor = minor;
    out->patch = patch;
    return major > 0;
}

static inline int oneios_os_version_compare_c(oneios_os_version_t a, oneios_os_version_t b)
{
    if (a.major != b.major)
        return a.major < b.major ? -1 : 1;
    if (a.minor != b.minor)
        return a.minor < b.minor ? -1 : 1;
    if (a.patch != b.patch)
        return a.patch < b.patch ? -1 : 1;
    return 0;
}

/* An unreadable MinimumOSVersion counts as compatible: never interfere (redfin's contract). */
static inline int oneios_os_version_is_compatible_c(const char *minimum_os_version, oneios_os_version_t device)
{
    oneios_os_version_t required = {0, 0, 0};
    if (!oneios_os_version_parse_c(minimum_os_version, &required))
        return 1;
    return oneios_os_version_compare_c(required, device) <= 0;
}

/* Transient volumeStoreDownloadProduct failure: retried with a short bounded backoff. */
static inline int oneios_store_failure_type_is_transient_c(const char *failure_type)
{
    return failure_type != NULL && strcmp(failure_type, "5002") == 0;
}

/* STDRDL buyProduct -> MZFinance.woa/wa/volumeStoreDownloadProduct: redfin rewrites only when
 * the purchase body carries both salableAdamId and guid (and no unprovisioned fairplayd.H2
 * kbsync is asked for). */
static inline int oneios_store_should_rewrite_stdrdl_c(const char *path, const char *pricing_parameters,
                                                       const char *adam_id, const char *guid)
{
    if (!path || !strstr(path, "buyProduct"))
        return 0;
    if (!pricing_parameters || strcmp(pricing_parameters, "STDRDL") != 0)
        return 0;
    return adam_id && adam_id[0] != '\0' && guid && guid[0] != '\0';
}

/* One-tap STDQ: the purchase answered status=0 with no dialog, no failure and an empty
 * songList; pricing parameters empty (or STDQ) means the free app itself, so the download is
 * auto-issued (redfin's Case A). */
static inline int oneios_store_should_auto_download_stdq_c(int is_iap, int status_is_zero, int has_dialog,
                                                           int has_failure_type, int has_valid_song_list,
                                                           const char *pricing_parameters)
{
    if (is_iap || !status_is_zero || has_dialog || has_failure_type || has_valid_song_list)
        return 0;
    return pricing_parameters == NULL || pricing_parameters[0] == '\0' || strcmp(pricing_parameters, "STDQ") == 0;
}

/* --- Objective-C method type encodings: "is this the ABI the hook was written for?" --- */

/* BOOL: `B` (the modern bool) or `c` (char, what older frameworks declare). */
static inline int oneios_type_is_bool_c(const char *type)
{
    return type != NULL && (!strcmp(type, "B") || !strcmp(type, "c"));
}

/* Every integer encoding Apple's frameworks use for a count, an index, an id or a flag: char, short, int,
 * long and long long, signed and unsigned (`c C s S i I l L q Q`). A hook that expects "INT" has to accept
 * the width the framework really declares: AMSURLSession's signpostID is `I` on iOS 27.2.1 (24B156) where
 * it is `Q` on the builds the shim was written against, and matching the width alone made the whole
 * AMSURLSession hook fail with "Unexpected ABI" on a 24B156 boot. */
static inline int oneios_type_is_integer_c(const char *type)
{
    return type != NULL && type[0] != '\0' && type[1] == '\0' && strchr("cCsSiIlLqQ", type[0]) != NULL;
}

/* Does a method's argument or return type `actual` satisfy what a hook expects (`expected`)?
 *   "BOOL"  any bool encoding (above);
 *   "INT"   any integer encoding (above);
 *   "@"     an object: `@`, or a block `@?`. A completion handler is declared `@?`, and a hook that takes
 *           an `id` parameter passes the block through unchanged, so both are the same hook;
 *   else    the encoding itself, byte for byte (`:` for a selector, `^@` for an `NSError **`, `v`, `d`, `q`).
 * Leading ObjC method qualifiers (`r` const, `n` in, `N` inout, `o` out, `O` bycopy, `R` byref, `V` oneway)
 * are stripped from `actual` so `Vv` (`oneway void`, used on iOS 27.2.1 XPC service selectors like
 * `refreshBAADeviceTokenWithCompletion:` and `shouldPerformSilentEscrowRecordRepairWithContext:...`)
 * matches `"v"`. A NULL `actual` (the runtime gave no type) never matches. */
static inline int oneios_type_matches_c(const char *expected, const char *actual)
{
    if (expected == NULL || actual == NULL)
        return 0;
    while (*actual != '\0' && strchr("rnNoORV", *actual) != NULL && actual[1] != '\0')
        ++actual;
    if (!strcmp(expected, "BOOL"))
        return oneios_type_is_bool_c(actual);
    if (!strcmp(expected, "INT"))
        return oneios_type_is_integer_c(actual);
    if (!strcmp(expected, "@"))
        return !strcmp(actual, "@") || !strcmp(actual, "@?");
    if (!strcmp(expected, "CFDICT"))
        return !strcmp(actual, "@") || !strcmp(actual, "^{__CFDictionary=}");
    return !strcmp(expected, actual);
}

/* --- GSA & iCloud identity alignment classifiers (for oneios-anisetted ADI identity parity) --- */

static inline int oneios_appleid_wants_icloud_align_c(const char *progname)
{
    if (!progname || progname[0] == '\0')
        return 0;
    return !strcmp(progname, "akd") || !strcmp(progname, "accountsd") || !strcmp(progname, "appleaccountd") ||
           !strcmp(progname, "Preferences");
}

/* Extracts lowercase host and path pointer from an https:// URL. Returns host length (0 on invalid/non-https). */
static inline size_t oneios_https_url_host_c(const char *url, char *host_out, size_t host_cap, const char **path_out)
{
    if (path_out)
        *path_out = NULL;
    if (!url || !host_out || host_cap < 2u)
        return 0u;
    const char *p = url;
    if ((p[0] != 'h' && p[0] != 'H') || (p[1] != 't' && p[1] != 'T') || (p[2] != 't' && p[2] != 'T') ||
        (p[3] != 'p' && p[3] != 'P') || (p[4] != 's' && p[4] != 'S') || p[5] != ':' || p[6] != '/' || p[7] != '/')
        return 0u;
    p += 8;
    size_t len = 0u;
    while (*p != '\0' && *p != '/' && *p != ':' && *p != '?' && *p != '#') {
        if (len + 1u >= host_cap)
            return 0u;
        host_out[len++] = oneios_store_lower_char_c(*p++);
    }
    host_out[len] = '\0';
    while (*p != '\0' && *p != '/' && *p != '?' && *p != '#')
        ++p;
    if (path_out)
        *path_out = (*p == '/') ? p : "/";
    return len;
}

static inline int oneios_url_is_gsa_host_c(const char *url)
{
    char host[128];
    if (oneios_https_url_host_c(url, host, sizeof(host), NULL) == 0u)
        return 0;
    return !strcmp(host, "gsa.apple.com") || !strcmp(host, "gsas.apple.com") || !strcmp(host, "idmsa.apple.com");
}

static inline int oneios_url_is_icloud_host_c(const char *url)
{
    char host[128];
    size_t len = oneios_https_url_host_c(url, host, sizeof(host), NULL);
    if (len == 0u)
        return 0;
    if (!strcmp(host, "icloud.com") || !strcmp(host, "icloud.com.cn"))
        return 1;
    if (len > 11u && !strcmp(host + len - 11u, ".icloud.com"))
        return 1;
    if (len > 14u && !strcmp(host + len - 14u, ".icloud.com.cn"))
        return 1;
    return 0;
}

static inline int oneios_url_is_aa_token_exchange_c(const char *url)
{
    char host[128];
    const char *path = NULL;
    if (oneios_https_url_host_c(url, host, sizeof(host), &path) == 0u || !path)
        return 0;
    if (strcmp(host, "setup.icloud.com") != 0 && strcmp(host, "setup.icloud.com.cn") != 0)
        return 0;
    return !strncmp(path, "/setup/iosbuddy/loginDelegates", 30u) || !strncmp(path, "/setup/signin/v2/login", 22u) ||
           !strncmp(path, "/setup/account/loginOrCreateAccount", 35u);
}

#ifdef __cplusplus
}
#endif