// SPDX-License-Identifier: BSD-2-Clause-Patent
// Ported from brunostjohn/ios-on-switch-lmao (commit 9f681c3358, merged in 90764160f4).
// Store sign-in and download decision helpers ported from DenialOfGravity/ios-redfin
// (phone/store/sapd/libmescal.m), MIT License, Copyright (c) 2026 dipa-studio.
// https://github.com/DenialOfGravity/ios-redfin
// Pure C decision helpers shared by the OneiOS compatibility dylibs (OneiOSAppleID,
// OneiOSActivation, OneiOSLocation) and host-side C unit tests.
#pragma once

#include <stddef.h>
#include <stdio.h>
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
    /* installd verifies decrypted Mach-O code signatures (OneiOSFairPlayCompat.mm). */
    kOneiOSAppleIDRoleInstall = 1u << 4,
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
    // cdpd (Core Device Protection / iCloud Keychain escrow), cloudd (CloudKit), apsd (APNs push),
    // and the Octagon / iCloud / Find My / AirPods MagicPairing daemons write device-local keychain
    // items that hit the same passcode-bound (akpu / kSecAttrAccessControl) path akd fails on:
    // keychain-only downgrade, matching the injected-compat roster in proc.rs.
    if (!strcmp(progname, "cdpd") || !strcmp(progname, "cloudd") || !strcmp(progname, "apsd") ||
        !strcmp(progname, "com.apple.sbd") || !strcmp(progname, "ProtectedCloudKeySyncing") ||
        !strcmp(progname, "TrustedPeersHelper") || !strcmp(progname, "bird") ||
        !strcmp(progname, "cloudphotod") || !strcmp(progname, "photolibraryd") ||
        !strcmp(progname, "dataaccessd") || !strcmp(progname, "calaccessd") ||
        !strcmp(progname, "ckdiscretionaryd") || !strcmp(progname, "fileproviderd") ||
        !strcmp(progname, "identityservicesd") || !strcmp(progname, "Passwords") ||
        !strcmp(progname, "appleaccountd") || !strcmp(progname, "Preferences") ||
        !strcmp(progname, "searchpartyd") || !strcmp(progname, "audioaccessoryd") ||
        !strcmp(progname, "cloudpaird"))
        return kOneiOSAppleIDRoleKeychain;
    // redfin's libmescal also injects into accountsd: the SSV signing and storefront
    // normalization run there alongside the keychain downgrade.
    if (!strcmp(progname, "accountsd"))
        return kOneiOSAppleIDRoleKeychain | kOneiOSAppleIDRoleStore;
    if (!strcmp(progname, "appstored") || !strcmp(progname, "itunesstored") || !strcmp(progname, "AppStore") ||
        !strcmp(progname, "amsaccountsd") || !strcmp(progname, "itunescloudd") || !strcmp(progname, "Music") ||
        !strcmp(progname, "amsengagementd") || !strcmp(progname, "storekitd"))
        return kOneiOSAppleIDRoleBagShim | kOneiOSAppleIDRoleFairPlay | kOneiOSAppleIDRoleStore;
    // installd gets only the offline FairPlay signature-verification fallback for binaries just
    // decrypted by oneios-fairplayd. It is class-gated on MICodeSigningVerifier.
    if (!strcmp(progname, "installd"))
        return kOneiOSAppleIDRoleInstall;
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

/* Either the native store sign-in path (/auth/v1/native) or its rewritten fast route (/auth/v1/native/fast),
 * so sign-in budget, coalescing, response logging, and front-door repeats track both identically while
 * leaving sub-paths like /auth/v1/native/challenge untouched. */
static inline int oneios_store_is_auth_native_endpoint_c(const char *method, const char *host, const char *path)
{
    if (!method || !host || !path || strcasecmp(method, "POST") != 0 ||
        strcasecmp(host, "auth.itunes.apple.com") != 0)
        return 0;
    return !strcmp(path, "/auth/v1/native") || !strcmp(path, "/auth/v1/native/fast");
}

/*
 * Whether the environment allows the MacAppStore dt:1 /auth/v1/native/fast profile (1, matching tiann/iauth & sapd
 * flavor=macos SAP-200) or asks for Configurator/2.21 on /auth/v1/native everywhere (0): ONEIOS_STORE_AUTH_FAST=0 or
 * ONEIOS_STORE_AUTH_MODE=configurator|native. oneios_store_request_use_fast_c picks the client of a request.
 */
static inline int oneios_store_auth_use_fast_c(const char *env_auth_mode, const char *env_auth_fast)
{
    if (env_auth_fast && !strcmp(env_auth_fast, "0"))
        return 0;
    if (env_auth_mode && (!strcasecmp(env_auth_mode, "configurator") || !strcasecmp(env_auth_mode, "native")))
        return 0;
    return 1;
}

/* The product a User-Agent starts with ("Music" in "Music/1.0 iOS/27.3 ...") is `name`, in any case. */
static inline int oneios_store_agent_is_c(const char *user_agent, const char *name)
{
    if (!user_agent || !name)
        return 0;
    const size_t len = strlen(name);
    if (strncasecmp(user_agent, name, len) != 0)
        return 0;
    return user_agent[len] == '\0' || user_agent[len] == '/' || user_agent[len] == ' ';
}

/*
 * Which client a store request speaks as: MacAppStore dt:1 (1) or Configurator/2.21 (0).
 *
 * Apple only takes a password token from the client that asked for it. Purchases have to go out as Configurator (the
 * Mac App Store refuses iOS-only apps), so a token from a MacAppStore sign-in made every buyProduct fail with
 * MZCommerce.BadPasswordToken (failureType 2002). Apple Music refuses Configurator's session. So the programs of the
 * App Store are Configurator throughout, and the others stay MacAppStore. accountsd signs in for all of them: a
 * sign-in that Music asked for is MacAppStore's, any other Configurator's. A request that was already rewritten keeps
 * its client, because more than one hook sees it and a dropped sign-in is sent again.
 *
 * ONEIOS_STORE_AUTH_MODE / ONEIOS_STORE_AUTH_FAST set one client for every program: configurator, native or 0, and
 * macappstore, fast or 1.
 */
static inline int oneios_store_request_use_fast_c(const char *env_auth_mode, const char *env_auth_fast,
                                                  const char *program, const char *path, const char *user_agent)
{
    static const char *const kStore[] = {"AppStore", "appstored", "itunesstored", "amsaccountsd",
                                         "StoreKitUIService"};
    static const char *const kMusic[] = {"Music", "com.apple.Music", "itunescloudd", "com.apple.itunescloudd"};
    if (!oneios_store_auth_use_fast_c(env_auth_mode, env_auth_fast))
        return 0;
    if ((env_auth_fast && !strcmp(env_auth_fast, "1")) ||
        (env_auth_mode && (!strcasecmp(env_auth_mode, "macappstore") || !strcasecmp(env_auth_mode, "fast"))))
        return 1;
    if (!program)
        return 1;
    for (size_t i = 0; i < sizeof(kStore) / sizeof(kStore[0]); ++i)
        if (!strcmp(program, kStore[i]))
            return 0;
    if (strcmp(program, "accountsd") != 0)
        return 1;
    if ((path && !strcmp(path, "/auth/v1/native/fast")) || oneios_store_agent_is_c(user_agent, "MacAppStore"))
        return 1;
    for (size_t i = 0; i < sizeof(kMusic) / sizeof(kMusic[0]); ++i)
        if (oneios_store_agent_is_c(user_agent, kMusic[i]))
            return 1;
    return 0;
}

/*
 * Local-user header (`X-Apple-I-MD-LU`) policy for the store sign-in. The MacAppStore/3.0 `dt:1`
 * fast route preserves an existing `X-Apple-I-MD-LU` and fills a missing one from the on-device
 * provider's GSA identity (matching tiann/iauth MacFast); rollback Configurator/2.21 keeps the
 * historical strip behavior.
 */
static inline int oneios_store_signin_should_strip_local_user_c(int use_fast)
{
    return use_fast ? 0 : 1;
}

static inline int oneios_store_signin_needs_provider_local_user_c(int use_fast, int has_local_user)
{
    return use_fast && !has_local_user;
}

/* The provider's store GUID is a 12-hex digit Mac hardware6 string (case-insensitive). */
static inline int oneios_store_guid_is_valid_c(const char *guid)
{
    if (!guid || strlen(guid) != 12u)
        return 0;
    for (size_t i = 0; i < 12u; ++i) {
        const unsigned char c = (unsigned char)guid[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return 0;
    }
    return 1;
}

/*
 * Target path for POST https://auth.itunes.apple.com/auth/v1/native when fast mode is active, or NULL
 * when no rewrite applies (fast mode disabled, already /auth/v1/native/fast, non-POST, non-https,
 * non-443 port, or another host/path). Never appends a trailing slash.
 */
static inline const char *oneios_store_auth_rewrite_path_c(int use_fast, const char *method, const char *scheme,
                                                           const char *host, long long port, const char *path)
{
    if (!use_fast || !scheme || strcasecmp(scheme, "https") != 0)
        return NULL;
    if (port != 0 && port != 443)
        return NULL;
    if (!oneios_store_is_auth_native_c(method, host, path))
        return NULL;
    return "/auth/v1/native/fast";
}

/*
 * FairPlay device type component for -[AMSUserAgent _sharedComponentFairPlayDeviceType] and
 * -[SSDevice _fairPlayDeviceTypeString]. Aligns session cookies/tokens (`mz_at0`, `X-Token`) with
 * sapd's `SapPlatform::macos` SAP-200 (`dt:1`), avoiding `-42184` and `3027 MZCommerce.NoAuthorization`.
 */
static inline const char *oneios_fairplay_device_type_c(void)
{
    return "dt:1";
}

/*
 * "Review" for an account that was never used in the store. The page needs the session of the store sign-in, which
 * went out as a Mac: asked for as an iPhone, the store answers "Sign In Required" and the App Store shows an error.
 */
static inline int oneios_store_is_convert_wizard_c(const char *path)
{
    return path && strstr(path, "convertWizard") != NULL;
}

/*
 * The page "Review" ends on. It needs the `iTunes` object of iOS's older account viewer (iTunesStoreUI), and Apple's bag
 * has no rule for it: the App Store does not route it, and the viewer refuses it ("Legacy web view not allowed").
 */
static inline int oneios_store_is_review_page_c(const char *host, const char *path)
{
    static const char kPage[] = "/account/convert";
    const size_t n = sizeof(kPage) - 1;
    return host && path && !strcasecmp(host, "finance-app.itunes.apple.com") && !strncmp(path, kPage, n) &&
           (path[n] == '\0' || path[n] == '/');
}

/*
 * The form of that page. Asked for as a Mac, the store sends the Mac's layout (address fields in groups, no billing
 * name of its own), which the iPhone page shows as empty rows.
 */
static inline int oneios_store_is_review_form_c(const char *path)
{
    static const char kForm[] = "/convertAccountFieldsSrv";
    const size_t n = sizeof(kForm) - 1;
    const size_t len = path ? strlen(path) : 0;
    return len >= n && !strcmp(path + len - n, kForm);
}

/* The pages that complete an account in the store (MZFinance.woa/wa/...convertWizard, signupWizard). */
static inline int oneios_store_is_account_wizard_c(const char *path)
{
    return path && (strstr(path, "convertWizard") || strstr(path, "signupWizard") || strstr(path, "signUpWizard"));
}

static inline int oneios_host_has_dot_suffix_c(const char *host, const char *suffix)
{
    if (!host || !suffix)
        return 0;
    const size_t hlen = strlen(host);
    const size_t slen = strlen(suffix);
    return hlen > slen && host[hlen - slen - 1] == '.' && !strcasecmp(host + hlen - slen, suffix);
}

/*
 * Match exact host `service` or a partitioned dash-prefixed host (`p42-buy.itunes.apple.com` for
 * `buy.itunes.apple.com`). Rejects bare leading `-service` and unseparated prefixes (`notbuy...`).
 */
static inline int oneios_host_is_or_dash_suffix_c(const char *host, const char *service)
{
    if (!host || !service)
        return 0;
    if (!strcasecmp(host, service))
        return 1;
    const size_t hlen = strlen(host);
    const size_t slen = strlen(service);
    return hlen > slen + 1 && host[hlen - slen - 1] == '-' && !strcasecmp(host + hlen - slen, service);
}

/*
 * True when an HTTP Cookie header carries an iTunes/Apple Music store auth cookie (`mz_at0-<dsid>=...`
 * or `mz_at_ssl-<dsid>=...`). Silent PET re-auth (`auth/v1/native`, ~3475 B) grants `clearToken`
 * without `passwordToken`, so iTunesCloud authenticates with `Cookie` + `X-Dsid` rather than `X-Token`.
 */
static inline int oneios_cookie_has_store_session_c(const char *cookie_hdr)
{
    if (!cookie_hdr || cookie_hdr[0] == '\0')
        return 0;
    static const char *const kPrefixes[] = {"mz_at0-", "mz_at_ssl-"};
    for (size_t i = 0; i < sizeof(kPrefixes) / sizeof(kPrefixes[0]); ++i) {
        const char *prefix = kPrefixes[i];
        const size_t plen = strlen(prefix);
        for (const char *at = strstr(cookie_hdr, prefix); at; at = strstr(at + 1, prefix)) {
            if (at != cookie_hdr && at[-1] != ' ' && at[-1] != ';' && at[-1] != '\t')
                continue;
            const char next = at[plen];
            if (next != '\0' && next != '=' && next != ';')
                return 1;
        }
    }
    return 0;
}

/*
 * Fast-path check for a non-empty `guid=` query parameter (case-insensitive name) in a URL query string.
 */
static inline int oneios_query_has_guid_param_c(const char *query)
{
    if (!query || query[0] == '\0')
        return 0;
    const char *p = query;
    while (*p) {
        if ((p == query || p[-1] == '&') && !strncasecmp(p, "guid=", 5)) {
            if (p[5] != '\0' && p[5] != '&')
                return 1;
        }
        const char *amp = strchr(p, '&');
        if (!amp)
            break;
        p = amp + 1;
    }
    return 0;
}

/*
 * Apple Media Platform API hosts (amp-api.media.apple.com, amp-api.music.apple.com, amp-api-edge.apps.apple.com,
 * etc.). These Daiquiri endpoints validate iOS platform=iphone and Bearer media tokens and return HTTP 403 when
 * rewritten to a macOS User-Agent.
 */
static inline int oneios_is_amp_api_host_c(const char *host)
{
    if (!host || !oneios_host_has_dot_suffix_c(host, "apple.com"))
        return 0;
    return !strncasecmp(host, "amp-api.", 8) || !strncasecmp(host, "amp-api-", 8);
}

/*
 * Store bag/init hosts that must always keep iOS's native User-Agent so Apple returns the iOS bag
 * rather than a macOS bag missing iOS keys.
 */
static inline int oneios_is_store_bag_host_c(const char *host)
{
    if (!host)
        return 0;
    return !strcasecmp(host, "bag.itunes.apple.com") || !strcasecmp(host, "init.itunes.apple.com");
}

/* Where iOS 27.3 first sends every purchase, and all of a download of an app that is already owned:
 * buylite.itunes.apple.com/buy/v1/confirmBuy. */
static inline int oneios_store_is_confirm_buy_c(const char *path)
{
    return path && !strcmp(path, "/buy/v1/confirmBuy");
}

/* iTunes / Apple Music /commerce/ endpoints on buy.itunes.apple.com (e.g.
 * /commerce/music/subscriptionStatus, /commerce/music/cloudLibrary/enable,
 * /commerce/account/subscription/offers/device) reject MacAppStore/3.0 UA with HTTP 500/400 and
 * succeed with HTTP 200 under iOS's native User-Agent (carrying dt:1) plus AMD headers and GUID. */
static inline int oneios_store_is_commerce_path_c(const char *path)
{
    return path && !strncmp(path, "/commerce/", 10);
}

/* Apple Music Cloud Library / Genius Match / DAAP sync hosts (genius-3, genius-upload,
 * genius-download, librarydaap on itunes.apple.com) and Apple telemetry (xp.apple.com) must keep
 * iOS's native User-Agent. Rewriting genius-download to MacAppStore/3.0 returns raw gzip without
 * Content-Encoding: gzip, breaking medialibraryd ML3SetCloudIDImportOperation and stalling
 * Cloud Library sync at 25%. */
static inline int oneios_is_music_library_sync_host_c(const char *host)
{
    if (!host)
        return 0;
    if (oneios_host_is_or_dash_suffix_c(host, "librarydaap.itunes.apple.com"))
        return 1;
    if (!strncasecmp(host, "genius-", 7) && host[7] != '\0' && host[7] != '.' &&
        oneios_host_has_dot_suffix_c(host, "itunes.apple.com"))
        return 1;
    return !strcasecmp(host, "xp.apple.com");
}

/*
 * Whether an HTTPS request should carry the macOS store session User-Agent instead of iOS's native UA.
 * Explicit store/buy/auth and Apple Music/iTunesCloud endpoints match even when `X-Token` is absent
 * (e.g. cookie-only `mz_at0-` / `mz_at_ssl-` sessions after a silent PET refresh without `passwordToken`).
 * Any other non-excluded `*.apple.com` host matches dynamically when `has_store_auth` is set (`X-Token`,
 * `X-Dsid`, or store session cookie). Loopback, GSA, iCloud, AMP API (`amp-api*.apple.com`), bag/init
 * hosts (`bag.itunes.apple.com`, `init.itunes.apple.com`), `client-api.itunes.apple.com` (StorePlatform
 * Music lookups), `genius-*.itunes.apple.com` / `librarydaap.itunes.apple.com` (Cloud Library Match/DAAP),
 * `xp.apple.com`, `buylite.itunes.apple.com` / `/buy/v1/confirmBuy`, `buy.itunes.apple.com/commerce/...`,
 * non-Apple hosts, the signup wizard and the form of the account review page always keep iOS's native User-Agent.
 */
static inline int oneios_store_request_needs_session_ua_c(const char *host, const char *path, int has_store_auth)
{
    if (!host || host[0] == '\0')
        return 0;
    if (!strcasecmp(host, "127.0.0.1") || !strcasecmp(host, "localhost") || !strcmp(host, "::1") ||
        !strcmp(host, "[::1]"))
        return 0;
    if (oneios_is_gsa_host_c(host))
        return 0;
    if (!strcasecmp(host, "icloud.com") || oneios_host_has_dot_suffix_c(host, "icloud.com"))
        return 0;
    if (oneios_is_amp_api_host_c(host))
        return 0;
    if (oneios_is_store_bag_host_c(host))
        return 0;
    if (oneios_store_is_account_wizard_c(path) && !oneios_store_is_convert_wizard_c(path))
        return 0;
    if (oneios_store_is_review_form_c(path))
        return 0;
    /* iOS 27.3 sends new app purchases and redownloads to buylite.itunes.apple.com/buy/v1/confirmBuy.
     * STDRDL redownloads are rewritten to volumeStoreDownloadProduct with Configurator/2.21 in
     * AMSURLSession; non-STDRDL purchases (e.g. iPhone-only apps like Strava) must keep iOS's native
     * User-Agent so Apple does not reject them with "This app is not compatible with your Mac". */
    if (oneios_host_is_or_dash_suffix_c(host, "buylite.itunes.apple.com") || oneios_store_is_confirm_buy_c(path))
        return 0;
    /* StorePlatform Music lookups (client-api.itunes.apple.com/WebObjects/MZStorePlatform.woa/wa/lookup)
     * return HTTP 403 when rewritten to MacAppStore/3.0 UA, and HTTP 200 with native iOS UA. */
    if (oneios_host_is_or_dash_suffix_c(host, "client-api.itunes.apple.com"))
        return 0;
    /* Apple Music Cloud Library / Genius Match / DAAP sync and telemetry keep native iOS UA. */
    if (oneios_is_music_library_sync_host_c(host))
        return 0;
    /* Apple Music /commerce/ endpoints on buy.itunes.apple.com return HTTP 500/400 with MacAppStore UA
     * and HTTP 200 with native iOS UA (carrying dt:1) + AMD headers + aligned GUID. */
    if (oneios_host_is_or_dash_suffix_c(host, "buy.itunes.apple.com") && oneios_store_is_commerce_path_c(path))
        return 0;

    const int is_apple = oneios_host_has_dot_suffix_c(host, "apple.com");
    if (!is_apple)
        return 0;

    if (oneios_host_is_or_dash_suffix_c(host, "buy.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "pd.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "entitlements.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "ts.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "musicstatus.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "radio.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "downloaddispatch.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "mzstorekit.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "sync.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "se2.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "play.itunes.apple.com"))
        return 1;
    if (!strcasecmp(host, "auth.itunes.apple.com") && path && !strncmp(path, "/auth/v1/native", 15))
        return 1;
    if (path && (strstr(path, "buyProduct") || strstr(path, "volumeStoreDownloadProduct")))
        return 1;
    return has_store_auth ? 1 : 0;
}

/*
 * Which User-Agent profile to use for an HTTPS request:
 *   - KeepNative (0): keep iOS's native User-Agent (bag/init, GSA, iCloud, AMP API, wizards, non-Apple).
 *   - iTunes (1): reserved for `iTunes/12.13 (Macintosh; OS X 14.5)` if explicitly selected.
 *   - Configurator (2): `Configurator/2.21` strictly for `volumeStoreDownloadProduct` / `buyProduct`
 *     purchases (so iOS-only apps opted out of Mac App Store still purchase/download), or for all
 *     store session requests when fast mode is disabled (`ONEIOS_STORE_AUTH_FAST=0` /
 *     `ONEIOS_STORE_AUTH_MODE=configurator`).
 *   - MacAppStore (3): `MacAppStore/3.0 TestFlight/4.4.0 (Macintosh; OS X 13.1; 22C65)
 *     AppleWebKit/8614.3.7.1.5 AMS/1 (dt:1)` for `POST /auth/v1/native/fast` and consumer Store /
 *     Apple Music / entitlements session requests, aligning `mz_at0` / `X-Token` with `dt:1` SAP-200.
 */
enum {
    kOneiOSStoreUAKeepNative = 0,
    kOneiOSStoreUAiTunes = 1,
    kOneiOSStoreUAConfigurator = 2,
    kOneiOSStoreUAMacAppStore = 3,
};

static inline int oneios_store_is_purchase_path_c(const char *path)
{
    return path != NULL && (strstr(path, "volumeStoreDownloadProduct") != NULL || strstr(path, "buyProduct") != NULL);
}

static inline int oneios_store_request_ua_mode_ex_c(const char *host, const char *path, int has_store_auth,
                                                    int use_fast)
{
    if (!oneios_store_request_needs_session_ua_c(host, path, has_store_auth))
        return kOneiOSStoreUAKeepNative;
    if (!use_fast || oneios_store_is_purchase_path_c(path))
        return kOneiOSStoreUAConfigurator;
    return kOneiOSStoreUAMacAppStore;
}

static inline int oneios_store_request_ua_mode_c(const char *host, const char *path, int has_store_auth)
{
    return oneios_store_request_ua_mode_ex_c(host, path, has_store_auth, 1);
}

static inline int oneios_store_is_entitlements_host_c(const char *host)
{
    return oneios_host_is_or_dash_suffix_c(host, "entitlements.itunes.apple.com") ||
           oneios_host_is_or_dash_suffix_c(host, "mzstorekit.itunes.apple.com");
}

static inline int oneios_store_request_ua_mode_for_program_c(const char *env_auth_mode, const char *env_auth_fast,
                                                             const char *program, const char *host, const char *path,
                                                             const char *user_agent, int has_store_auth)
{
    const int fast_for_req =
        (oneios_store_auth_use_fast_c(env_auth_mode, env_auth_fast) && oneios_store_is_entitlements_host_c(host))
            ? 1
            : oneios_store_request_use_fast_c(env_auth_mode, env_auth_fast, program, path, user_agent);
    return oneios_store_request_ua_mode_ex_c(host, path, has_store_auth, fast_for_req);
}

/*
 * True when an HTTPS Apple URL is a storefront API / media token endpoint whose JSON response
 * may carry a genuine storefront JWT (`token`, `mediaToken`, or `apiToken`).
 * Matches `sf-api-token-service.itunes.apple.com` (including `pNN-` partitions) and any
 * `*.apple.com` path containing `apiToken`. Rejects non-Apple hosts and loopback.
 */
static inline int oneios_is_api_token_url_c(const char *host, const char *path)
{
    if (!host || host[0] == '\0')
        return 0;
    if (!oneios_host_has_dot_suffix_c(host, "apple.com"))
        return 0;
    if (oneios_host_is_or_dash_suffix_c(host, "sf-api-token-service.itunes.apple.com"))
        return 1;
    return path != NULL && strstr(path, "apiToken") != NULL;
}

/* Reject the known poisoned placeholder token from older compatibility shims. */
static inline int oneios_media_token_is_poisoned_c(const char *tok, size_t len)
{
    static const char kPoison[] = "redwood-media-token";
    if (!tok)
        return 0;
    return len == (sizeof(kPoison) - 1u) && memcmp(tok, kPoison, sizeof(kPoison) - 1u) == 0;
}

/*
 * Validate a genuine Apple storefront JWT (`header.payload.signature`):
 *   - length in [40, 4095], never a poisoned placeholder
 *   - starts with "eyJ" (base64url-encoded JSON header)
 *   - exactly 3 base64url segments separated by 2 dots, each segment >= 8 chars
 *   - strictly base64url characters ([A-Za-z0-9_-=])
 */
static inline int oneios_media_token_is_valid_jwt_c(const char *tok, size_t len)
{
    if (!tok || len < 40u || len >= 4096u)
        return 0;
    if (oneios_media_token_is_poisoned_c(tok, len))
        return 0;
    if (memcmp(tok, "eyJ", 3u) != 0)
        return 0;
    size_t dots = 0u;
    size_t seg_start = 0u;
    for (size_t i = 0u; i < len; ++i) {
        const unsigned char c = (unsigned char)tok[i];
        if (c == '.') {
            if (i - seg_start < 8u || dots >= 2u)
                return 0;
            ++dots;
            seg_start = i + 1u;
            continue;
        }
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
              c == '='))
            return 0;
    }
    return (dots == 2u && (len - seg_start) >= 8u) ? 1 : 0;
}

/*
 * Extract a genuine storefront JWT from an `apiToken` JSON response body (`token`, `mediaToken`, or
 * `apiToken` at top level or inside nested objects such as `data` / `results`). Never fabricates or
 * returns non-JWT values: every match is validated with `oneios_media_token_is_valid_jwt_c`.
 */
static inline int oneios_extract_api_token_json_c(const char *json, size_t json_len, char *out, size_t out_cap)
{
    if (out && out_cap > 0u)
        out[0] = '\0';
    if (!json || json_len < 44u || json_len > 65536u || !out || out_cap < 41u)
        return 0;
    size_t i = 0u;
    while (i < json_len) {
        if (json[i] != '"') {
            ++i;
            continue;
        }
        const size_t key_start = ++i;
        int key_escaped = 0;
        while (i < json_len && json[i] != '"') {
            if (json[i] == '\\') {
                key_escaped = 1;
                i += 2u;
                continue;
            }
            ++i;
        }
        if (i >= json_len)
            break;
        const size_t key_len = i - key_start;
        ++i; /* consume closing '"' */

        size_t j = i;
        while (j < json_len && (json[j] == ' ' || json[j] == '\t' || json[j] == '\r' || json[j] == '\n'))
            ++j;
        if (j >= json_len || json[j] != ':')
            continue;
        const int key_matches =
            !key_escaped &&
            ((key_len == 5u && memcmp(json + key_start, "token", 5u) == 0) ||
             (key_len == 8u && memcmp(json + key_start, "apiToken", 8u) == 0) ||
             (key_len == 10u && memcmp(json + key_start, "mediaToken", 10u) == 0));
        if (!key_matches) {
            i = j + 1u;
            continue;
        }
        ++j; /* consume ':' */
        while (j < json_len && (json[j] == ' ' || json[j] == '\t' || json[j] == '\r' || json[j] == '\n'))
            ++j;
        if (j >= json_len || json[j] != '"') {
            i = j;
            continue;
        }
        const size_t val_start = ++j;
        int val_escaped = 0;
        while (j < json_len && json[j] != '"') {
            if (json[j] == '\\') {
                val_escaped = 1;
                j += 2u;
                continue;
            }
            ++j;
        }
        if (j >= json_len)
            break;
        const size_t val_len = j - val_start;
        i = j + 1u;
        if (!val_escaped && oneios_media_token_is_valid_jwt_c(json + val_start, val_len) && val_len + 1u <= out_cap) {
            memcpy(out, json + val_start, val_len);
            out[val_len] = '\0';
            return 1;
        }
    }
    return 0;
}

/*
 * Non-sensitive summary of Set-Cookie headers returned by a sign-in response (total count, expired count,
 * and whether live non-expired `mz_at0-<dsid>` / `mz_at_ssl-<dsid>` cookies were set). Never records
 * cookie values or account DSIDs.
 */
typedef struct {
    unsigned total;
    unsigned expired;
    int has_mz_at0;
    int has_mz_at_ssl;
} oneios_signin_cookie_summary_t;

static inline void oneios_signin_cookie_summary_add_c(oneios_signin_cookie_summary_t *summary, const char *name,
                                                      int is_expired)
{
    if (!summary || !name || name[0] == '\0')
        return;
    ++summary->total;
    if (is_expired) {
        ++summary->expired;
        return;
    }
    if (!strncmp(name, "mz_at0-", 7) && name[7] != '\0')
        summary->has_mz_at0 = 1;
    else if (!strncmp(name, "mz_at_ssl-", 10) && name[10] != '\0')
        summary->has_mz_at_ssl = 1;
}

/*
 * Whether an HTTPS store request needs Type-2 device-machine AMD headers (`X-Apple-AMD`, `X-Apple-AMD-M`)
 * supplied from oneios-anisetted because the client's native FairPlay/ADI path cannot generate them
 * (`ICFairPlayError -45061`) or AMS skips them on cookie/PET sessions.
 * Covers Apple Music / iTunesCloud endpoints (`musicstatus`, `downloaddispatch`, `radio`, `play`,
 * `sync`, `se2`, `mzstorekit`), `entitlements.itunes.apple.com`, and the store sign-in endpoints
 * (`auth.itunes.apple.com/auth/v1/native` and `/auth/v1/native/fast`) regardless of whether
 * `X-Token` is present. Never overwrites existing `X-Apple-AMD` headers and never touches bag/init,
 * GSA, iCloud, AMP API, or account wizard requests.
 */
static inline int oneios_store_request_needs_amd_headers_c(const char *host, const char *path, int has_store_auth,
                                                           int has_amd)
{
    (void)has_store_auth;
    if (!host || host[0] == '\0' || has_amd)
        return 0;
    if (oneios_store_is_account_wizard_c(path))
        return 0;
    if (oneios_store_is_auth_native_endpoint_c("POST", host, path))
        return 1;
    if (oneios_host_is_or_dash_suffix_c(host, "buy.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "musicstatus.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "entitlements.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "downloaddispatch.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "radio.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "play.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "sync.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "se2.itunes.apple.com") ||
        oneios_host_is_or_dash_suffix_c(host, "mzstorekit.itunes.apple.com"))
        return 1;
    return 0;
}

/*
 * akd -[AKAppleIDPushHelperService _publicAPSToken] fast-nil decision (ported from MIT AppleAuthStoreCompat.mm).
 * When _pushServiceQueue and _apsConnection ivars are present and [_apsConnection publicToken] is nil, return
 * fast-nil (1) so akd does not block _apsTokenSemaphore for 30 s per AuthKit request (APSTokenPopulate).
 * Passes through (0) whenever APNs has a real token, ivars are absent, or inside a re-entrant probe.
 */
static inline int oneios_akd_aps_token_should_fast_nil_c(int in_probe, int has_ivars, int has_queue, int has_conn,
                                                         int has_token)
{
    if (in_probe || !has_ivars || !has_queue)
        return 0;
    if (has_conn && has_token)
        return 0;
    return 1;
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
 * Short deduplication window for identical (account, credential) store sign-in bursts (e.g. appstored
 * verifying several subscription segments at once). Replaying the accepted HTTP 200 status=0 result avoids
 * hammering Apple with duplicate auth/v1/native calls (which causes Apple to return failureType on the 4th
 * call in ~10 s) and avoids refusing foreground PET verification with NSURLErrorResourceUnavailable (-1008),
 * which causes AMSAuthenticateTask in App Store and Music to wipe the stored PET and pop up a password prompt.
 */
#define ONEIOS_STORE_SIGNIN_COALESCE_WINDOW 30

static inline int oneios_store_signin_cache_eligible_c(long http_status, int plist_status_is_zero,
                                                       int has_failure_type, size_t data_len)
{
    return http_status == 200 && plist_status_is_zero && !has_failure_type && data_len > 0;
}

static inline int oneios_store_signin_can_replay_cache_c(int has_cached, int same_account, int same_credential,
                                                         int budget_allowed, long long cached_at, long long now)
{
    if (!has_cached || !same_account || now < cached_at)
        return 0;
    const long long age = now - cached_at;
    if (same_credential && age < ONEIOS_STORE_SIGNIN_COALESCE_WINDOW)
        return 1;
    if (!budget_allowed && age < ONEIOS_STORE_SIGNIN_WINDOW)
        return 1;
    return 0;
}

/*
 * Extended replay/cache-replacement policy that tracks whether the cached `auth/v1/native` answer carried
 * a `passwordToken` (versus a ~3475 B silent PET refresh that carries `clearToken` only).
 * - Identical `(account, credential)` bursts within 30 s still coalesce regardless of `passwordToken`.
 * - Budget-exhausted fallback across a different credential only replays when the cached answer carries
 *   `passwordToken`, so a token-less refresh never masks an interactive/password-token request.
 * - A still-fresh cached answer that has `passwordToken` is never overwritten by one that lacks it.
 */
static inline int oneios_store_signin_can_replay_cache_ex_c(int has_cached, int same_account, int same_credential,
                                                            int budget_allowed, int cached_has_password_token,
                                                            long long cached_at, long long now)
{
    if (!has_cached || !same_account || now < cached_at)
        return 0;
    const long long age = now - cached_at;
    if (same_credential && age < ONEIOS_STORE_SIGNIN_COALESCE_WINDOW)
        return 1;
    if (!budget_allowed && age < ONEIOS_STORE_SIGNIN_WINDOW && (same_credential || cached_has_password_token))
        return 1;
    return 0;
}

static inline int oneios_store_signin_should_replace_cache_c(int has_cached, int same_account,
                                                             int cached_has_password_token, int new_has_password_token,
                                                             long long cached_at, long long now)
{
    if (!has_cached || !same_account || now < cached_at || now - cached_at >= ONEIOS_STORE_SIGNIN_WINDOW)
        return 1;
    if (cached_has_password_token && !new_has_password_token)
        return 0;
    return 1;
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
                                        "failureType", "localizedError", "dialogId"};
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
 * devicecheckd honest non-SEP capability reporting (enabled by default; ONEIOS_DEVICECHECK_NATIVE=1
 * disables). Honor 90 has no Apple Secure Enclave, so reporting DeviceCheck / App Attest unsupported
 * stops apps from creating software ref-keys via AKS selector 43 that always fail attestKey while
 * keeping aks_soft intact for securityd/ctkd/TrustedPeersHelper/iCloud E2EE.
 */
static inline int oneios_appleid_wants_devicecheck_compat_c(const char *progname, const char *env_native)
{
    if (!progname || strcmp(progname, "devicecheckd") != 0)
        return 0;
    if (env_native && !strcmp(env_native, "1"))
        return 0;
    return 1;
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

/*
 * Require an effectively enabled fairplayd LaunchDaemon plist even when the kernel FairPlayIOKit
 * bridge is present (on native iKernel, `fairplay.rs` publishes `com_apple_driver_FairPlayIOKit`
 * while `launchd.rs` disables `com.apple.fairplayd.H2` in `disabled.plist`).
 */
static inline int oneios_appleid_should_bypass_fairplay_agent_with_daemons_c(int kernel_has_fairplay_bridge,
                                                                             int daemon_plists_present,
                                                                             const char *env_override)
{
    if (env_override) {
        if (!strcmp(env_override, "1"))
            return 1;
        if (!strcmp(env_override, "0"))
            return 0;
    }
    return (kernel_has_fairplay_bridge && daemon_plists_present) ? 0 : 1;
}

/*
 * Pure decision for `oneios_fp_native_daemon_available()` (dead-XPC guard): returns 1 only when a
 * native fairplayd can actually answer. `hw_probe_absent` is 1 when IOKit confirms no SEP/FairPlay
 * hardware; `env_dead_xpc` ("1"/"0") explicitly forces the guard on (return 0) or off (return 1).
 */
static inline int oneios_fp_daemon_effectively_available_c(int kernel_has_bridge, int hw_probe_absent,
                                                           int daemon_plists_present, const char *env_dead_xpc)
{
    if (env_dead_xpc) {
        if (!strcmp(env_dead_xpc, "1"))
            return 0;
        if (!strcmp(env_dead_xpc, "0"))
            return 1;
    }
    if (!daemon_plists_present)
        return 0;
    if (kernel_has_bridge)
        return 1;
    return hw_probe_absent ? 0 : 1;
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

/* STDQ auto-download volumeStoreDownloadProduct retry policy: right after buyProduct returns
 * status=0, Apple's volume download endpoint can transiently answer 9610 (entitlement propagation),
 * 5002 (transient store error), or an empty songList without failureType. */
static inline int oneios_store_stdq_auto_download_should_retry_c(const char *failure_type)
{
    if (failure_type == NULL || failure_type[0] == '\0')
        return 1;
    return strcmp(failure_type, "9610") == 0 || oneios_store_failure_type_is_transient_c(failure_type);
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

/*
 * True when a store POST is an app purchase request: either buyProduct directly, or a
 * post-authentication redirect on buy.itunes.apple.com / pNN-buy.itunes.apple.com (for example
 * /WebObjects/MZFinance.woa/wa/com.apple.jingle.app.finance.DirectAction/accountSummary after
 * failureType=2034 MZCommerce.ExpiredPasswordToken) whose plist body still carries salableAdamId
 * and pricingParameters.
 */
static inline int oneios_store_is_buy_request_c(const char *host, const char *path, int has_adam_id,
                                                int has_pricing_params)
{
    if (!path || path[0] == '\0')
        return 0;
    if (strstr(path, "buyProduct") != NULL)
        return 1;
    if (!has_adam_id || !has_pricing_params || !host || host[0] == '\0')
        return 0;
    return oneios_host_is_or_dash_suffix_c(host, "buy.itunes.apple.com") && strstr(path, "MZFinance.woa") != NULL;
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

static inline int oneios_store_should_rewrite_stdrdl_ex_c(const char *host, const char *path,
                                                          const char *pricing_parameters, const char *adam_id,
                                                          const char *guid)
{
    if (oneios_store_should_rewrite_stdrdl_c(path, pricing_parameters, adam_id, guid))
        return 1;
    if (!pricing_parameters || strcmp(pricing_parameters, "STDRDL") != 0)
        return 0;
    if (!adam_id || adam_id[0] == '\0' || !guid || guid[0] == '\0')
        return 0;
    return oneios_store_is_buy_request_c(host, path, 1, 1);
}

/*
 * True when a non-STDRDL, non-IAP app purchase POST (carrying salableAdamId and pricingParameters,
 * e.g. STDQ) was redirected by Apple's post-auth URL action (for example after failureType=2034
 * MZCommerce.ExpiredPasswordToken) to a non-purchase MZFinance.woa path such as
 * /WebObjects/MZFinance.woa/wa/com.apple.jingle.app.finance.DirectAction/accountSummary.
 * Posting a buyProduct plist there yields an empty 9-byte HTTP 200 ("Purchasing complete with no
 * items in the response"), leaving App Store stuck on a spinner. Rewriting the path back to
 * /WebObjects/MZFinance.woa/wa/buyProduct lets Apple execute the purchase with the fresh token.
 */
static inline int oneios_store_should_rewrite_post_auth_buy_c(const char *host, const char *path,
                                                              const char *pricing_parameters, const char *adam_id,
                                                              int is_iap)
{
    if (is_iap || !host || host[0] == '\0' || !path || path[0] == '\0')
        return 0;
    if (!adam_id || adam_id[0] == '\0' || !pricing_parameters || pricing_parameters[0] == '\0')
        return 0;
    if (strcmp(pricing_parameters, "STDRDL") == 0)
        return 0;
    if (strstr(path, "buyProduct") != NULL || strstr(path, "volumeStoreDownloadProduct") != NULL)
        return 0;
    if (oneios_store_is_account_wizard_c(path))
        return 0;
    return oneios_host_is_or_dash_suffix_c(host, "buy.itunes.apple.com") && strstr(path, "MZFinance.woa") != NULL;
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

/* --- Offline FairPlay daemon (oneios-fairplayd on 127.0.0.1:6968) helpers ---
 * The daemon HTTP API and URL/credential policy are shared by the GPL install hooks
 * (OneiOSFairPlayCompat.mm) and the host tests. */

#define ONEIOS_FAIRPLAY_PORT 6968
#define ONEIOS_FAIRPLAY_STATUS_PATH "/v1/fairplay/status"
#define ONEIOS_FAIRPLAY_ASSET_PATH "/v1/fairplay/asset"
#define ONEIOS_FAIRPLAY_ASSET_STATUS_PATH "/v1/fairplay/asset/status"
#define ONEIOS_FAIRPLAY_ASSET_REMOVE_PATH "/v1/fairplay/asset/remove"
#define ONEIOS_FAIRPLAY_VERIFIED_PATH "/v1/fairplay/verified"
#define ONEIOS_FAIRPLAY_SINF_CACHE_DIR "/private/var/tmp"

/* Loopback hosts the daemon-served package URLs use (iauth: 127.0.0.1, localhost, ::1). */
static inline int oneios_fairplay_is_loopback_host_c(const char *host)
{
    if (!host)
        return 0;
    return !strcasecmp(host, "127.0.0.1") || !strcasecmp(host, "localhost") || !strcasecmp(host, "::1") ||
           !strcasecmp(host, "[::1]");
}

/* Strict suffix match on an Apple Store/CDN host (same list as oneios-fairplayd's
 * is_apple_cdn_host: *.apple.com, *.mzstatic.com, *.cdn-apple.com). The bare domain does not count. */
static inline int oneios_fairplay_is_cdn_host_c(const char *host)
{
    static const char *const kSuffixes[] = {".apple.com", ".mzstatic.com", ".cdn-apple.com"};
    if (!host)
        return 0;
    for (size_t i = 0; i < sizeof(kSuffixes) / sizeof(kSuffixes[0]); ++i) {
        const size_t suffixLen = strlen(kSuffixes[i]);
        const size_t hostLen = strlen(host);
        if (hostLen > suffixLen && !strcasecmp(host + hostLen - suffixLen, kSuffixes[i]))
            return 1;
    }
    return 0;
}

/* The appstored hook only hands HTTPS Store/CDN package URLs to the daemon, never its own
 * loopback asset URLs. */
static inline int oneios_fairplay_source_url_eligible_c(const char *scheme, const char *host)
{
    return scheme && host && !strcasecmp(scheme, "https") && !oneios_fairplay_is_loopback_host_c(host) &&
           oneios_fairplay_is_cdn_host_c(host);
}

/* A daemon asset id is a short path/query token; never let a slash or query delimiter through. */
static inline int oneios_fairplay_asset_id_valid_c(const char *id)
{
    if (!id || id[0] == '\0')
        return 0;
    for (size_t i = 0; id[i]; ++i) {
        if (i >= 128)
            return 0;
        const char c = id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' ||
              c == '.'))
            return 0;
    }
    return 1;
}

static inline int oneios_fairplay_asset_url_c(char *out, size_t cap, const char *asset_id)
{
    if (!out || cap == 0 || !oneios_fairplay_asset_id_valid_c(asset_id))
        return 0;
    const int n = snprintf(out, cap, "http://127.0.0.1:%d/v1/fairplay/asset/%s", ONEIOS_FAIRPLAY_PORT, asset_id);
    return n > 0 && (size_t)n < cap;
}

static inline int oneios_fairplay_asset_status_path_c(char *out, size_t cap, const char *asset_id)
{
    if (!out || cap == 0 || !oneios_fairplay_asset_id_valid_c(asset_id))
        return 0;
    const int n = snprintf(out, cap, "/v1/fairplay/asset/status?id=%s", asset_id);
    return n > 0 && (size_t)n < cap;
}

static inline int oneios_fairplay_verified_path_c(char *out, size_t cap, const char *sha256_hex)
{
    if (!out || cap == 0 || !sha256_hex || strlen(sha256_hex) != 64)
        return 0;
    for (size_t i = 0; i < 64; ++i) {
        const char c = sha256_hex[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return 0;
    }
    const int n = snprintf(out, cap, "/v1/fairplay/verified?sha256=%s", sha256_hex);
    return n > 0 && (size_t)n < cap;
}

/* Content-Type the daemon's CSRF check requires: octet-stream for /v1/fairplay/import,
 * application/json for every other mutating POST; GET needs none. */
static inline const char *oneios_fairplay_request_content_type_c(const char *method, const char *path)
{
    if (!method || !path || strcasecmp(method, "POST") != 0)
        return NULL;
    if (!strcmp(path, "/v1/fairplay/import"))
        return "application/octet-stream";
    if (!strcmp(path, "/v1/fairplay/asset") || !strcmp(path, "/v1/fairplay/asset/remove") ||
        !strcmp(path, "/v1/fairplay/erase"))
        return "application/json";
    return NULL;
}

/* New disk_usage after replacing a compressed download with the daemon-served IPA: max(old, need),
 * where need is max(uncompressed, size + 50%), as iauth's dd_rewrite_package_asset computes it. */
static inline unsigned long long oneios_fairplay_disk_usage_c(unsigned long long old_disk,
                                                              unsigned long long file_size,
                                                              unsigned long long uncompressed_size)
{
    unsigned long long need = 0;
    if (file_size > 0) {
        const unsigned long long half = file_size / 2ULL;
        const unsigned long long est = file_size > ~0ULL - half ? ~0ULL : file_size + half;
        need = uncompressed_size > est ? uncompressed_size : est;
    }
    return need > old_disk ? need : old_disk;
}

/* Keys for the per-process caches (sinf/sinfs/asset id by item and by bundle). */
static inline int oneios_fairplay_cache_key_item_c(char *out, size_t cap, unsigned long long item_id)
{
    if (!out || cap == 0 || item_id == 0)
        return 0;
    const int n = snprintf(out, cap, "i:%llu", item_id);
    return n > 0 && (size_t)n < cap;
}

static inline int oneios_fairplay_cache_key_bundle_c(char *out, size_t cap, const char *bundle_id)
{
    if (!out || cap == 0 || !bundle_id || bundle_id[0] == '\0')
        return 0;
    const int n = snprintf(out, cap, "b:%s", bundle_id);
    return n > 0 && (size_t)n < cap;
}

/* --- Zero-VM FairPlay auto-enrollment trigger (appstored side, UniXNU/AppleAuthStore PR #12) ---
 * oneios-anisetted's /v1/fairplay/auto_enroll does the kbsync + commerce/machine/authorize +
 * keybag -> 16-byte .cred enrollment itself. appstored asks for it once per DSID when no credential
 * is armed yet and the store request carries an X-Token; this pure-C gate is the appstored decision. */
static inline int oneios_fp_should_auto_enroll_c(int is_appstored, int loopback, int armed_marker_exists,
                                                 unsigned long long dsid, int has_xtoken,
                                                 unsigned long long latched_done_dsid,
                                                 unsigned long long last_attempt_dsid, long long now_ms,
                                                 long long last_attempt_ms)
{
    if (!is_appstored || !loopback || armed_marker_exists || dsid == 0ULL || !has_xtoken)
        return 0;
    if (latched_done_dsid == dsid)
        return 0;
    if (last_attempt_dsid == dsid && last_attempt_ms > 0LL && now_ms >= last_attempt_ms &&
        (now_ms - last_attempt_ms) < 120000LL)
        return 0;
    return 1;
}

/* Build the /v1/fairplay/auto_enroll request JSON body (dsid, x_token, optional pod / storefront). */
static inline int oneios_fp_auto_enroll_json_c(char *out, size_t cap, unsigned long long dsid, const char *x_token,
                                               const char *pod, const char *storefront)
{
    if (!out || cap == 0 || dsid == 0ULL || !x_token || x_token[0] == '\0')
        return 0;
    int n = snprintf(out, cap, "{\"dsid\":%llu,\"x_token\":\"%s\"", dsid, x_token);
    if (n <= 0 || (size_t)n >= cap)
        return 0;
    if (pod && pod[0] != '\0') {
        int m = snprintf(out + n, cap - (size_t)n, ",\"pod\":\"%s\"", pod);
        if (m <= 0 || (size_t)m >= cap - (size_t)n)
            return 0;
        n += m;
    }
    if (storefront && storefront[0] != '\0') {
        int m = snprintf(out + n, cap - (size_t)n, ",\"storefront\":\"%s\"", storefront);
        if (m <= 0 || (size_t)m >= cap - (size_t)n)
            return 0;
        n += m;
    }
    int c = snprintf(out + n, cap - (size_t)n, "}");
    if (c <= 0 || (size_t)c >= cap - (size_t)n)
        return 0;
    return 1;
}

/* The armed marker oneios-anisetted/fpdec writes when a FairPlay credential is present. */
#define ONEIOS_FP_ARMED_MARKER_PATH "/private/var/containers/Bundle/Application/.fpdec_armed"
#define ONEIOS_FAIRPLAY_ANISETTE_PORT 6969

/* Is the host a Store buy host (buy.itunes.apple.com or pNN-buy.itunes.apple.com)? */
static inline int oneios_fp_is_buy_host_c(const char *host)
{
    if (!host || host[0] == '\0')
        return 0;
    if (!strcasecmp(host, "buy.itunes.apple.com"))
        return 1;
    const size_t hlen = strlen(host);
    static const char suffix[] = "-buy.itunes.apple.com";
    const size_t slen = sizeof(suffix) - 1u;
    return hlen > slen && !strcasecmp(host + hlen - slen, suffix);
}

/* Extract the pod number (`p11-buy.itunes.apple.com` -> `11`, `buy.itunes.apple.com` -> `none`). */
static inline int oneios_fairplay_enroll_pod_c(const char *host, char *out, size_t cap)
{
    if (out && cap > 0)
        out[0] = '\0';
    if (!host || !out || cap < 5 || !oneios_fp_is_buy_host_c(host))
        return 0;
    if (host[0] != 'p' && host[0] != 'P') {
        if (cap < 5)
            return 0;
        memcpy(out, "none", 5);
        return 1;
    }
    const char *p = host + 1;
    size_t d = 0;
    while (p[d] >= '0' && p[d] <= '9')
        d++;
    if (d == 0 || d >= cap)
        return 0;
    memcpy(out, p, d);
    out[d] = '\0';
    return 1;
}

/* Best-effort on-disk sinf cache for an item, to survive an appstored restart between download and
 * install. The in-memory cache is authoritative while appstored runs. */
static inline int oneios_fairplay_sinf_cache_path_c(char *out, size_t cap, unsigned long long item_id)
{
    if (!out || cap == 0 || item_id == 0)
        return 0;
    const int n = snprintf(out, cap, "%s/oneios-fairplay-sinf-%llu.bin", ONEIOS_FAIRPLAY_SINF_CACHE_DIR, item_id);
    return n > 0 && (size_t)n < cap;
}

/* Adaptive status polling interval (in microseconds) for fairplay_prepare_asset: snappy (250 ms)
 * for small/cached jobs, backing off to 500 ms and 1000 ms for multi-minute IPA downloads to avoid
 * accumulating thousands of loopback TIME_WAIT sockets. */
static inline unsigned oneios_fairplay_poll_interval_us_c(long long elapsed_ms)
{
    if (elapsed_ms < 3000LL)
        return 250000u;
    if (elapsed_ms < 15000LL)
        return 500000u;
    return 1000000u;
}

/* Convert live FairPlay daemon download bytes into an NSProgress completedUnitCount in [1%, 92%]
 * of expected_bytes (leaving 92%..100% for offline decryption and the final loopback transfer into
 * appstored). Returns 0 when expected_bytes == 0. */
static inline unsigned long long oneios_fairplay_progress_units_c(unsigned long long rx_delta,
                                                                  unsigned long long expected_bytes)
{
    if (expected_bytes == 0ULL)
        return 0ULL;
    const unsigned long long min_units = expected_bytes >= 100ULL ? (expected_bytes / 100ULL) : 1ULL;
    const unsigned long long max_units =
        expected_bytes >= 100ULL ? ((expected_bytes / 100ULL) * 92ULL) : expected_bytes;
    const unsigned long long scaled = rx_delta < expected_bytes ? rx_delta : expected_bytes;
    const unsigned long long mapped = (scaled / 100ULL) * 92ULL;
    if (mapped < min_units)
        return min_units;
    return mapped > max_units ? max_units : mapped;
}

/* Map live FairPlay daemon download bytes onto AppStoreDaemon's overall ASDProgress unit scale
 * (typically total_units = 1000 with a 60% download portion). Returns at least 1 unit immediately
 * so the App Store UI transitions out of the Waiting spinner into the circular progress ring,
 * advancing smoothly up to 57% (95% of the 60% download phase) while the subsequent loopback
 * transfer into appstored finishes 57% -> 60% -> Pending Install -> 100%. */
static inline long long oneios_fairplay_overall_progress_units_c(unsigned long long rx_delta,
                                                                 unsigned long long expected_bytes,
                                                                 long long total_units)
{
    if (total_units <= 0LL)
        total_units = 1000LL;
    const long long dl_cap = (total_units * 57LL) / 100LL;
    const long long max_u = dl_cap > 1LL ? dl_cap : 1LL;
    if (expected_bytes == 0ULL || rx_delta == 0ULL)
        return 1LL;
    unsigned long long num = rx_delta < expected_bytes ? rx_delta : expected_bytes;
    unsigned long long den = expected_bytes;
    const unsigned long long u_max = (unsigned long long)max_u;
    while (num > 0ULL && den > 1ULL && u_max > (~0ULL / num)) {
        num >>= 1;
        den >>= 1;
    }
    long long units = den > 0ULL ? (long long)((num * u_max) / den) : 1LL;
    if (units < 1LL)
        units = 1LL;
    if (units > max_u)
        units = max_u;
    return units;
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
