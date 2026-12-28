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
#include <strings.h>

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
 * AKNativeAnisetteService / AKAnisetteProvisioningController) and the store machine (OneiOSStoreMachine.mm).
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

/* Apple's sign-in hosts, which check that the Anisette headers and the machine described beside them agree. An exact
 * match: App Store and iCloud hosts must keep iOS's own headers here. */
static inline int oneios_is_gsa_host_c(const char *host)
{
    return host && (!strcasecmp(host, "gsa.apple.com") || !strcasecmp(host, "gsas.apple.com") ||
                    !strcasecmp(host, "idmsa.apple.com"));
}

/* iCloud's account setup hosts: setup.icloud.com, and pNN-setup.icloud.com once an account has a partition. */
static inline int oneios_is_icloud_setup_host_c(const char *host)
{
    static const char kName[] = "setup.icloud.com";
    const size_t nameLength = sizeof(kName) - 1;
    const size_t length = host ? strlen(host) : 0;
    if (length < nameLength || strcasecmp(host + length - nameLength, kName))
        return 0;
    return length == nameLength || host[length - nameLength - 1] == '-';
}

/* The store sign-in, POST auth.itunes.apple.com/auth/v1/native. Anything below that path is left alone. */
static inline int oneios_store_is_auth_native_c(const char *method, const char *host, const char *path)
{
    return method && host && path && !strcasecmp(method, "POST") && !strcasecmp(host, "auth.itunes.apple.com") &&
           !strcmp(path, "/auth/v1/native");
}

/*
 * The pages that complete an account in the store (MZFinance.woa/wa/...convertWizard, signupWizard). They keep iOS's
 * own user agent: a Mac's gets the Mac's page, which iOS's bag leaves out and the App Store then drops.
 */
static inline int oneios_store_is_account_wizard_c(const char *path)
{
    return path && (strstr(path, "convertWizard") || strstr(path, "signupWizard") || strstr(path, "signUpWizard"));
}

/*
 * Seconds to wait before the store sign-in is sent again, or -1 for never. repeats is how many times this sign-in was
 * sent again already. Only answers that Apple's front door gives without looking at the account count (empty,
 * redirected, refused, no such address, unavailable, too many requests), so a repeat is not another try of the
 * password. Apple let one request in 30 to 50 s through per network address, and answered a repeat after 5 s with 429.
 */
#define ONEIOS_STORE_SIGNIN_REPEATS 2
static inline int oneios_store_signin_repeat_delay_c(long status, int repeats)
{
    if (repeats < 0 || repeats >= ONEIOS_STORE_SIGNIN_REPEATS)
        return -1;
    if (status == 429)
        return 50;
    const int redirected = status == 301 || status == 302 || status == 307 || status == 308;
    const int refused = status == 403 || status == 404 || (status >= 500 && status <= 599);
    return status == 204 || redirected || refused ? 30 : -1;
}

/*
 * Whether one more store sign-in may be sent at `now` (seconds of a clock that never goes back). When the store does
 * not take the session, iOS signs in again for every request that comes back with 401: 29 times in 80 s on one boot,
 * until Apple answered 429. A person needs two in a row (the account, then the password for a purchase).
 */
#define ONEIOS_STORE_SIGNIN_BURST 4
#define ONEIOS_STORE_SIGNIN_WINDOW 120
typedef struct {
    long long accepted[ONEIOS_STORE_SIGNIN_BURST];
    int next;
    int count;
} oneios_store_signin_budget_t;

static inline int oneios_store_signin_allowed_c(const oneios_store_signin_budget_t *budget, long long now)
{
    return budget->count < ONEIOS_STORE_SIGNIN_BURST ||
           now - budget->accepted[budget->next] >= ONEIOS_STORE_SIGNIN_WINDOW;
}

/* Only a sign-in the store answered counts. One that Apple's front door dropped has its own wait before the repeat. */
static inline void oneios_store_signin_accepted_c(oneios_store_signin_budget_t *budget, long long now)
{
    budget->accepted[budget->next] = now;
    budget->next = (budget->next + 1) % ONEIOS_STORE_SIGNIN_BURST;
    if (budget->count < ONEIOS_STORE_SIGNIN_BURST)
        ++budget->count;
}

/*
 * What may be written down of Apple's answer to a sign-in. The body can hold the account's name, address, number and
 * tokens, so only names and error codes pass: 1 to 64 of A-Z a-z 0-9 _ . - with at most six digits in all, which an
 * address, an account number, a token or a sentence does not fit.
 */
static inline int oneios_answer_code_is_loggable_c(const char *text)
{
    size_t length = 0, digits = 0;
    if (!text)
        return 0;
    for (; text[length]; ++length) {
        const char c = text[length];
        const int digit = c >= '0' && c <= '9';
        if (!digit && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && c != '_' && c != '.' && c != '-')
            return 0;
        digits += digit ? 1 : 0;
        if (length >= 64 || digits > 6)
            return 0;
    }
    return length > 0;
}

/* The keys whose value is an error code. Every other key is logged by name only. */
static inline int oneios_answer_key_is_code_c(const char *key)
{
    static const char *const kKeys[] = {"status",     "statusCode", "status-code", "error",       "errorCode",
                                        "error-code", "error_code", "code",        "ec",          "reason",
                                        "failureType", "localizedError"};
    for (size_t i = 0; key && i < sizeof(kKeys) / sizeof(kKeys[0]); ++i) {
        if (!strcmp(key, kKeys[i]))
            return 1;
    }
    return 0;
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

/* NSURLComponents supplies a lowercased percentEncodedHost. Never accept an escaped
 * delimiter, a lookalike suffix, an empty label or a non-default TLS port. */
static inline int oneios_icloud_signing_target_c(const char *scheme, const char *host, long long port,
                                                int has_userinfo_or_fragment)
{
    if (!scheme || strcmp(scheme, "https") || !host || port != 443 || has_userinfo_or_fragment)
        return 0;
    size_t len = strlen(host);
    if (!len || len > 253)
        return 0;
    for (const char *label = host;;) {
        if (!strcmp(label, "icloud.com") || !strcmp(label, "icloud.com.cn"))
            return 1;
        const char *end = strchr(label, '.');
        if (!end || end == label || end - label > 63 || *label == '-' || end[-1] == '-')
            return 0;
        for (const char *c = label; c < end; ++c) {
            if ((*c < 'a' || *c > 'z') && (*c < '0' || *c > '9') && *c != '-')
                return 0;
        }
        label = end + 1;
    }
}

/* Validate the byte count too. A JSON string may contain an embedded NUL. */
static inline int oneios_icloud_field_c(const char *value, size_t bytes)
{
    if (!value || !bytes || bytes > 1024)
        return 0;
    for (size_t i = 0; i < bytes; ++i) {
        if ((unsigned char)value[i] < 0x20 || (unsigned char)value[i] > 0x7e)
            return 0;
    }
    return value[0] != ' ' && value[bytes - 1] != ' ';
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

/*
 * Where a storefront ("143503-2,13 t:...") names a Mac store platform, ",13", ",32" or Apple Configurator's ",34", or
 * NULL. Apple answers a Mac store client with one, and iOS then drops its bag and fetches the Mac's. redfin's fix for
 * that loop, for ",32" only.
 */
static inline const char *oneios_store_mac_platform_c(const char *storefront)
{
    for (const char *at = storefront ? strchr(storefront, ',') : NULL; at; at = strchr(at + 1, ',')) {
        if ((!strncmp(at, ",13", 3) || !strncmp(at, ",32", 3) || !strncmp(at, ",34", 3)) &&
            !(at[3] >= '0' && at[3] <= '9'))
            return at;
    }
    return NULL;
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

/* Where iOS 27.3 first sends every purchase, and all of a download of an app that is already owned:
 * buylite.itunes.apple.com/buy/v1/confirmBuy. */
static inline int oneios_store_is_confirm_buy_c(const char *path)
{
    return path && !strcmp(path, "/buy/v1/confirmBuy");
}

/* The number of the account's store server ("itspod=55" in its cookies), or 0. */
static inline int oneios_store_pod_c(const char *cookies)
{
    for (const char *at = cookies ? strstr(cookies, "itspod=") : NULL; at; at = strstr(at + 1, "itspod=")) {
        if (at != cookies && at[-1] != ' ' && at[-1] != ';')
            continue;
        const long pod = strtol(at + 7, NULL, 10);
        return pod > 0 && pod < 10000 ? (int)pod : 0;
    }
    return 0;
}

/* STDRDL buyProduct -> MZFinance.woa/wa/volumeStoreDownloadProduct: redfin rewrites only when
 * the purchase body carries both salableAdamId and guid (and no unprovisioned fairplayd.H2
 * kbsync is asked for). */
static inline int oneios_store_should_rewrite_stdrdl_c(const char *path, const char *pricing_parameters,
                                                       const char *adam_id, const char *guid)
{
    if (!path || (!strstr(path, "buyProduct") && !oneios_store_is_confirm_buy_c(path)))
        return 0;
    if (!pricing_parameters || strcmp(pricing_parameters, "STDRDL") != 0)
        return 0;
    return adam_id && adam_id[0] != '\0' && guid && guid[0] != '\0';
}

/* Whether data starts as gzip does (RFC 1952). */
static inline int oneios_data_is_gzip_c(const void *data, size_t length)
{
    const unsigned char *bytes = (const unsigned char *)data;
    return bytes && length > 2 && bytes[0] == 0x1f && bytes[1] == 0x8b;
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

/* Loopback sapd transient connect-refused retry policy (e.g. while sapd is starting/respawning). */
#define ONEIOS_SAPD_CONNECT_RETRY_MAX 6
#define ONEIOS_SAPD_CONNECT_RETRY_DELAY_MS 500
#define ONEIOS_NSURL_ERROR_CANNOT_CONNECT_TO_HOST (-1004L)

static inline int oneios_sapd_should_retry_connect_c(const char *error_domain, long error_code, int attempt)
{
    if (!error_domain || attempt < 0 || attempt + 1 >= ONEIOS_SAPD_CONNECT_RETRY_MAX)
        return 0;
    return !strcmp(error_domain, "NSURLErrorDomain") && error_code == ONEIOS_NSURL_ERROR_CANNOT_CONNECT_TO_HOST;
}

/* Private Access Token (PAT) 30 s timeout bypass policy (enabled by default, ONEIOS_NO_PAT_BYPASS=1 disables). */
static inline int oneios_appleid_pat_bypass_enabled_c(const char *env_no_pat_bypass)
{
    return !(env_no_pat_bypass && !strcmp(env_no_pat_bypass, "1"));
}

/* Fail-closed SSV/Mescal policy: do not fall back to broken native FairPlay SAP crypto unless opted in. */
static inline int oneios_appleid_allow_native_mescal_fallback_c(const char *env_allow_fallback)
{
    return (env_allow_fallback && !strcmp(env_allow_fallback, "1")) ? 1 : 0;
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
 * A leading `V` (`oneway`) on `actual` is ignored: it is a declaration qualifier, not a type, and does not
 * change the calling convention. iOS 27.3 (24C69) declares AKAnisetteProvisioningService's
 * refreshBAADeviceTokenWithCompletion: as `Vv24@0:8@?16`.
 * A NULL `actual` (the runtime gave no type) never matches. */
static inline int oneios_type_matches_c(const char *expected, const char *actual)
{
    if (expected == NULL || actual == NULL)
        return 0;
    if (actual[0] == 'V')
        ++actual;
    if (!strcmp(expected, "BOOL"))
        return oneios_type_is_bool_c(actual);
    if (!strcmp(expected, "INT"))
        return oneios_type_is_integer_c(actual);
    if (!strcmp(expected, "@"))
        return !strcmp(actual, "@") || !strcmp(actual, "@?");
    return !strcmp(expected, actual);
}

#ifdef __cplusplus
}
#endif
