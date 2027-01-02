// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host unit tests for OneiOSCompatLogic.h and AbsintheBag.h (no Darwin SDK required).
#include "../AbsintheBag.h"
#include "../OneiOSCompatLogic.h"
#include "../../../../userland/anisette/auth_native.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_native_store_signin(void)
{
    const char *host = "auth.itunes.apple.com";
    const char *path = "/auth/v1/native";
    const char *target = oneios_auth_native_path(true, true, "POST", "https", host, 443, path, false);
    assert(target && !strcmp(target, "/auth/v1/native/fast"));
    // The short AMS entry point can delegate to the signpost variant. Never route twice.
    assert(!oneios_auth_native_path(true, true, "POST", "https", host, 443, target, false));
    assert(oneios_auth_native_path(true, true, "POST", "HTTPS", "AUTH.ITUNES.APPLE.COM", 443, path, false));
    assert(!oneios_auth_native_path(false, true, "POST", "https", host, 443, path, false));
    assert(!oneios_auth_native_path(true, false, "POST", "https", host, 443, path, false));
    assert(!oneios_auth_native_path(true, true, "GET", "https", host, 443, path, false));
    assert(!oneios_auth_native_path(true, true, "post", "https", host, 443, path, false));
    assert(!oneios_auth_native_path(true, true, NULL, "https", host, 443, path, false));
    assert(!oneios_auth_native_path(true, true, "POST", "http", host, 443, path, false));
    assert(!oneios_auth_native_path(true, true, "POST", "https", host, 8443, path, false));
    assert(!oneios_auth_native_path(true, true, "POST", "https", host, 443, path, true));
    const char *otherHosts[] = {NULL, "auth.itunes.apple.com.example", "buy.itunes.apple.com",
                                "auth%2Eitunes.apple.com", "idmsa.apple.com"};
    for (size_t i = 0; i < sizeof(otherHosts) / sizeof(*otherHosts); ++i)
        assert(!oneios_auth_native_path(true, true, "POST", "https", otherHosts[i], 443, path, false));
    const char *otherPaths[] = {NULL, "/auth/v1/native/", "/auth/v1/nativeExtra", "/auth/v1%2Fnative",
                                "/auth/v1/%6eative", "/auth/v1/native/challenge", "/buyProduct"};
    for (size_t i = 0; i < sizeof(otherPaths) / sizeof(*otherPaths); ++i)
        assert(!oneios_auth_native_path(true, true, "POST", "https", host, 443, otherPaths[i], false));
}

static void test_appleid_roles(void)
{
    assert(oneios_appleid_roles_for_process_c(NULL) == kOneiOSAppleIDRoleNone);
    assert(oneios_appleid_roles_for_process_c("SpringBoard") == kOneiOSAppleIDRoleNone);
    assert(oneios_appleid_roles_for_process_c("mobileactivationd") == kOneiOSAppleIDRoleNone);
    assert(oneios_appleid_roles_for_process_c("locationd") == kOneiOSAppleIDRoleNone);

    assert(oneios_appleid_roles_for_process_c("akd") == kOneiOSAppleIDRoleKeychain);
    // adid provisions ADI/Anisette after akd: the same passcode-bound keychain write, so the same downgrade.
    assert(oneios_appleid_roles_for_process_c("adid") == kOneiOSAppleIDRoleKeychain);
    // accountsd also carries the store role (redfin injects its libmescal there too:
    // SSV signing and storefront normalization happen alongside the keychain downgrade).
    assert(oneios_appleid_roles_for_process_c("accountsd") ==
           (kOneiOSAppleIDRoleKeychain | kOneiOSAppleIDRoleStore));

    unsigned store_roles = kOneiOSAppleIDRoleBagShim | kOneiOSAppleIDRoleFairPlay | kOneiOSAppleIDRoleStore;
    assert(oneios_appleid_roles_for_process_c("appstored") == store_roles);
    assert(oneios_appleid_roles_for_process_c("itunesstored") == store_roles);
    assert(oneios_appleid_roles_for_process_c("AppStore") == store_roles);
    assert(oneios_appleid_roles_for_process_c("amsaccountsd") == store_roles);
    assert(oneios_appleid_roles_for_process_c("itunescloudd") == store_roles);
    assert(oneios_appleid_roles_for_process_c("Music") == store_roles);
    assert(oneios_appleid_roles_for_process_c("amsengagementd") == store_roles);
    assert(oneios_appleid_roles_for_process_c("storekitd") == store_roles);

    // iCloud / Octagon / Find My / AirPods MagicPairing daemons get keychain-only downgrade.
    const char *kc_procs[] = {
        "cdpd",          "cloudd",           "apsd",          "com.apple.sbd",     "ProtectedCloudKeySyncing",
        "TrustedPeersHelper", "bird",        "cloudphotod",   "photolibraryd",     "dataaccessd",
        "calaccessd",    "ckdiscretionaryd", "fileproviderd", "identityservicesd", "Passwords",
        "appleaccountd", "Preferences",      "searchpartyd",  "audioaccessoryd",   "cloudpaird",
    };
    for (size_t i = 0; i < sizeof(kc_procs) / sizeof(*kc_procs); ++i)
        assert(oneios_appleid_roles_for_process_c(kc_procs[i]) == kOneiOSAppleIDRoleKeychain);
    // installd gets only the offline FairPlay signature-verification role.
    assert(oneios_appleid_roles_for_process_c("installd") == kOneiOSAppleIDRoleInstall);
}

static void test_store_session_ua_alignment(void)
{
    /* Cookie-based store session detection (silent PET refresh without passwordToken). */
    assert(oneios_cookie_has_store_session_c("mz_at0-12345678=abc"));
    assert(oneios_cookie_has_store_session_c("itspod=55; mz_at_ssl-12345678=xyz"));
    assert(oneios_cookie_has_store_session_c("foo=1;mz_at0-99=val"));
    assert(oneios_cookie_has_store_session_c("a=1;\tmz_at_ssl-1=v"));
    assert(!oneios_cookie_has_store_session_c("xmz_at0-12345678=abc"));
    assert(!oneios_cookie_has_store_session_c("mz_at0-=abc"));
    assert(!oneios_cookie_has_store_session_c("mz_at0-"));
    assert(!oneios_cookie_has_store_session_c("itspod=55; s_vi=abc"));
    assert(!oneios_cookie_has_store_session_c(""));
    assert(!oneios_cookie_has_store_session_c(NULL));

    /* URL query guid= fast-path check and partitioned host suffix helper. */
    assert(oneios_query_has_guid_param_c("guid=0F1B5EA46D9A"));
    assert(oneios_query_has_guid_param_c("a=1&GUID=0F1B5EA46D9A&b=2"));
    assert(!oneios_query_has_guid_param_c("myguid=0F1B5EA46D9A"));
    assert(!oneios_query_has_guid_param_c("guid=&b=2"));
    assert(!oneios_query_has_guid_param_c(""));
    assert(!oneios_query_has_guid_param_c(NULL));
    assert(oneios_host_is_or_dash_suffix_c("buy.itunes.apple.com", "buy.itunes.apple.com"));
    assert(oneios_host_is_or_dash_suffix_c("p42-buy.itunes.apple.com", "buy.itunes.apple.com"));
    assert(!oneios_host_is_or_dash_suffix_c("-buy.itunes.apple.com", "buy.itunes.apple.com"));
    assert(!oneios_host_is_or_dash_suffix_c("notbuy.itunes.apple.com", "buy.itunes.apple.com"));
    assert(!oneios_host_is_or_dash_suffix_c(NULL, "buy.itunes.apple.com"));

    /* Explicit store and Apple Music / iTunesCloud endpoints match even without X-Token (cookie-only sessions). */
    assert(oneios_store_request_needs_session_ua_c("buy.itunes.apple.com", "/WebObjects/MZBuy.woa/wa/buyProduct", 0));
    assert(oneios_store_request_needs_session_ua_c("p42-buy.itunes.apple.com", "/WebObjects/MZBuy.woa/wa/buyProduct", 0));
    assert(oneios_store_request_needs_session_ua_c("pd.itunes.apple.com", "/WebObjects/MZPurchaseDaap.woa/purchase/", 0));
    assert(oneios_store_request_needs_session_ua_c("entitlements.itunes.apple.com", "/v1/entitlements", 0));
    assert(oneios_store_request_needs_session_ua_c("ts.itunes.apple.com", "/v1/ts", 0));
    assert(oneios_store_request_needs_session_ua_c("auth.itunes.apple.com", "/auth/v1/native", 0));
    assert(oneios_store_request_needs_session_ua_c("musicstatus.itunes.apple.com", "/v1/status", 0));
    assert(oneios_store_request_needs_session_ua_c("musicstatus.itunes.apple.com", "/v1/status", 1));
    assert(oneios_store_request_needs_session_ua_c("radio.itunes.apple.com", "/WebObjects/MZStorePlatform.woa", 0));
    assert(oneios_store_request_needs_session_ua_c("downloaddispatch.itunes.apple.com", "/r/redownload", 0));
    assert(oneios_store_request_needs_session_ua_c("mzstorekit.itunes.apple.com", "/inApps/v1/history", 0));
    assert(oneios_store_request_needs_session_ua_c("sync.itunes.apple.com", "/WebObjects/MZDaap.woa/daap", 0));
    assert(oneios_store_request_needs_session_ua_c("p55-sync.itunes.apple.com", "/WebObjects/MZDaap.woa/daap", 0));
    assert(oneios_store_request_needs_session_ua_c("se2.itunes.apple.com", "/WebObjects/MZStoreElements.woa", 0));
    assert(oneios_store_request_needs_session_ua_c("play.itunes.apple.com", "/WebObjects/MZPlay.woa/wa/sub", 0));
    assert(oneios_store_request_needs_session_ua_c("p42-play.itunes.apple.com", "/WebObjects/MZPlay.woa/wa/sub", 0));

    /* Other *.apple.com store services match dynamically when carrying store auth (X-Token, X-Dsid, or cookie). */
    assert(!oneios_store_request_needs_session_ua_c("sf-api-token-service.itunes.apple.com", "/api/v1/token", 0));
    assert(oneios_store_request_needs_session_ua_c("sf-api-token-service.itunes.apple.com", "/api/v1/token", 1));

    /* Bag/init endpoints always keep iOS's native User-Agent even when X-Dsid or store cookies are present. */
    assert(!oneios_store_request_needs_session_ua_c("bag.itunes.apple.com", "/bag.xml", 0));
    assert(!oneios_store_request_needs_session_ua_c("bag.itunes.apple.com", "/bag.xml", 1));
    assert(!oneios_store_request_needs_session_ua_c("init.itunes.apple.com", "/bag.xml", 0));
    assert(!oneios_store_request_needs_session_ua_c("init.itunes.apple.com", "/bag.xml", 1));

    /* AMP API Daiquiri hosts (amp-api*.apple.com) enforce iOS platform=iphone and return HTTP 403 under a
     * macOS Configurator User-Agent, so they always keep iOS's native User-Agent even with store auth. */
    assert(oneios_is_amp_api_host_c("amp-api.media.apple.com"));
    assert(oneios_is_amp_api_host_c("AMP-API.MUSIC.APPLE.COM"));
    assert(oneios_is_amp_api_host_c("amp-api-edge.apps.apple.com"));
    assert(!oneios_is_amp_api_host_c("amp-api.evil.example"));
    assert(!oneios_is_amp_api_host_c("not-amp-api.music.apple.com"));
    assert(!oneios_is_amp_api_host_c(NULL));
    assert(!oneios_store_request_needs_session_ua_c("amp-api.music.apple.com", "/v1/me/social/profile", 0));
    assert(!oneios_store_request_needs_session_ua_c("amp-api.music.apple.com", "/v1/me/social/profile", 1));
    assert(!oneios_store_request_needs_session_ua_c("amp-api.media.apple.com", "/v1/engagement/in/engagement-data", 0));
    assert(!oneios_store_request_needs_session_ua_c("amp-api.media.apple.com", "/v1/engagement/in/engagement-data", 1));
    assert(!oneios_store_request_needs_session_ua_c("amp-api-edge.apps.apple.com", "/v1/editorial/in/groupings/1", 1));

    /* UA profile selection: MacAppStore/3.0 (dt:1) for /auth/v1/native(/fast) and consumer store/music
     * session endpoints, Configurator/2.21 strictly for volumeStoreDownloadProduct / buyProduct purchases
     * (and as rollback when use_fast=0), native iOS UA for excluded hosts. */
    assert(oneios_store_request_ua_mode_c("auth.itunes.apple.com", "/auth/v1/native", 1) ==
           kOneiOSStoreUAMacAppStore);
    assert(oneios_store_request_ua_mode_c("auth.itunes.apple.com", "/auth/v1/native/fast", 1) ==
           kOneiOSStoreUAMacAppStore);
    assert(oneios_store_request_ua_mode_c("musicstatus.itunes.apple.com", "/v1/status", 0) ==
           kOneiOSStoreUAMacAppStore);
    assert(oneios_store_request_ua_mode_c("radio.itunes.apple.com", "/libraryauth/token", 1) ==
           kOneiOSStoreUAMacAppStore);
    assert(oneios_store_request_ua_mode_c("sync.itunes.apple.com", "/BDSync/sync", 1) ==
           kOneiOSStoreUAMacAppStore);
    assert(oneios_store_request_ua_mode_c("se2.itunes.apple.com", "/WebObjects/MZStoreElements2.woa", 1) ==
           kOneiOSStoreUAMacAppStore);
    assert(oneios_store_request_ua_mode_c("entitlements.itunes.apple.com", "/inApps/v1/subsEntitlements", 1) ==
           kOneiOSStoreUAMacAppStore);
    assert(oneios_store_request_ua_mode_c("mzstorekit.itunes.apple.com", "/inApps/v2/history", 1) ==
           kOneiOSStoreUAMacAppStore);
    assert(oneios_store_request_ua_mode_c("downloaddispatch.itunes.apple.com", "/r/redownload", 1) ==
           kOneiOSStoreUAMacAppStore);
    /* Apple Music /commerce/ endpoints on buy.itunes.apple.com keep native iOS UA (with dt:1) while
     * still receiving AMD headers and aligned GUID (MacAppStore UA triggers HTTP 500/400). */
    assert(oneios_store_request_ua_mode_c("p25-buy.itunes.apple.com", "/commerce/account/subscription/offers/device",
                                          1) == kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_ua_mode_c("p25-buy.itunes.apple.com", "/commerce/music/subscriptionStatus",
                                          1) == kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_ua_mode_c("p25-buy.itunes.apple.com", "/commerce/music/cloudLibrary/enable",
                                          1) == kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_needs_amd_headers_c("p25-buy.itunes.apple.com", "/commerce/music/subscriptionStatus",
                                                    1, 0) == 1);
    assert(oneios_store_request_needs_amd_headers_c("p25-buy.itunes.apple.com", "/commerce/music/cloudLibrary/enable",
                                                    1, 0) == 1);
    /* StorePlatform Music lookups on client-api.itunes.apple.com keep native iOS UA (MacAppStore UA -> 403). */
    assert(oneios_store_request_ua_mode_c("client-api.itunes.apple.com", "/WebObjects/MZStorePlatform.woa/wa/lookup",
                                          1) == kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_ua_mode_c("p25-client-api.itunes.apple.com",
                                          "/WebObjects/MZStorePlatform.woa/wa/lookup", 1) == kOneiOSStoreUAKeepNative);
    /* Cloud Library / Genius Match / DAAP sync and telemetry keep native iOS UA. */
    assert(oneios_store_request_ua_mode_c("genius-3.itunes.apple.com",
                                          "/WebObjects/UCGovernor.woa/wa/requestCloudLibraryUpdate", 1) ==
           kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_ua_mode_c("genius-upload.itunes.apple.com", "/updateLibrary/", 1) ==
           kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_ua_mode_c("genius-download.itunes.apple.com", "/getLibraryUpdateResponse/", 1) ==
           kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_ua_mode_c("librarydaap.itunes.apple.com", "/WebObjects/MZDaap.woa/daap", 1) ==
           kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_ua_mode_c("p25-librarydaap.itunes.apple.com", "/WebObjects/MZDaap.woa/daap", 1) ==
           kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_ua_mode_c("xp.apple.com", "/report/2/xp_amp_music", 1) == kOneiOSStoreUAKeepNative);
    assert(!oneios_is_music_library_sync_host_c("genius-.itunes.apple.com"));
    assert(!oneios_is_music_library_sync_host_c("genius-download.example.com"));
    assert(oneios_store_request_ua_mode_c("sf-api-token-service.itunes.apple.com", "/apiToken", 1) ==
           kOneiOSStoreUAMacAppStore);
    assert(oneios_store_request_ua_mode_c("sf-api-token-service.itunes.apple.com", "/apiToken", 0) ==
           kOneiOSStoreUAKeepNative);
    /* Configurator/2.21 preserved strictly for iOS-only purchase / download endpoints. */
    assert(oneios_store_request_ua_mode_c("p25-buy.itunes.apple.com",
                                          "/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct", 1) ==
           kOneiOSStoreUAConfigurator);
    assert(oneios_store_request_ua_mode_c("p25-buy.itunes.apple.com", "/WebObjects/MZFinance.woa/wa/buyProduct", 1) ==
           kOneiOSStoreUAConfigurator);
    assert(oneios_store_request_ua_mode_c("p25-buy.itunes.apple.com", "/WebObjects/MZBuy.woa/wa/buyProduct", 1) ==
           kOneiOSStoreUAConfigurator);
    /* Rollback (use_fast=0): auth and general store session endpoints revert to Configurator/2.21. */
    assert(oneios_store_request_ua_mode_ex_c("auth.itunes.apple.com", "/auth/v1/native", 1, 0) ==
           kOneiOSStoreUAConfigurator);
    assert(oneios_store_request_ua_mode_ex_c("musicstatus.itunes.apple.com", "/v1/status", 0, 0) ==
           kOneiOSStoreUAConfigurator);
    assert(oneios_store_request_ua_mode_ex_c("entitlements.itunes.apple.com", "/inApps/v1/subsEntitlements", 1, 0) ==
           kOneiOSStoreUAConfigurator);
    /* Per-program UA alignment: entitlements/mzstorekit use MacAppStore(dt:1) even inside appstored
     * so subsEntitlements avoids 3027 MZCommerce.NoAuthorization, while purchases/downloads and auth/v1/native
     * stay on Configurator/2.21 for iOS-only apps. */
    assert(oneios_store_is_entitlements_host_c("entitlements.itunes.apple.com") == 1);
    assert(oneios_store_is_entitlements_host_c("p44-entitlements.itunes.apple.com") == 1);
    assert(oneios_store_is_entitlements_host_c("mzstorekit.itunes.apple.com") == 1);
    assert(oneios_store_is_entitlements_host_c("p25-mzstorekit.itunes.apple.com") == 1);
    assert(oneios_store_is_entitlements_host_c("buy.itunes.apple.com") == 0);
    assert(oneios_store_is_entitlements_host_c("auth.itunes.apple.com") == 0);
    assert(oneios_store_is_entitlements_host_c("notentitlements.itunes.apple.com") == 0);
    assert(oneios_store_is_entitlements_host_c(NULL) == 0);
    assert(oneios_store_request_ua_mode_for_program_c(NULL, NULL, "appstored", "entitlements.itunes.apple.com",
                                                      "/inApps/v1/subsEntitlements", "appstored/1.0", 1) ==
           kOneiOSStoreUAMacAppStore);
    assert(oneios_store_request_ua_mode_for_program_c(NULL, NULL, "appstored", "mzstorekit.itunes.apple.com",
                                                      "/inApps/v2/history", "appstored/1.0", 1) ==
           kOneiOSStoreUAMacAppStore);
    assert(oneios_store_request_ua_mode_for_program_c(NULL, NULL, "appstored", "p44-buy.itunes.apple.com",
                                                      "/WebObjects/MZFinance.woa/wa/buyProduct", "appstored/1.0",
                                                      1) == kOneiOSStoreUAConfigurator);
    assert(oneios_store_request_ua_mode_for_program_c(NULL, NULL, "appstored", "p44-buy.itunes.apple.com",
                                                      "/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct",
                                                      "appstored/1.0", 1) == kOneiOSStoreUAConfigurator);
    assert(oneios_store_request_ua_mode_for_program_c(NULL, NULL, "AppStore", "auth.itunes.apple.com",
                                                      "/auth/v1/native", "AppStore/3.0 iOS/27.2", 1) ==
           kOneiOSStoreUAConfigurator);
    assert(oneios_store_request_ua_mode_for_program_c(NULL, NULL, "accountsd", "auth.itunes.apple.com",
                                                      "/auth/v1/native", "AppStore/3.0 iOS/27.2", 1) ==
           kOneiOSStoreUAConfigurator);
    assert(oneios_store_request_ua_mode_for_program_c(NULL, "0", "appstored", "entitlements.itunes.apple.com",
                                                      "/inApps/v1/subsEntitlements", "appstored/1.0", 1) ==
           kOneiOSStoreUAConfigurator);
    assert(oneios_store_request_ua_mode_for_program_c("configurator", NULL, "appstored",
                                                      "entitlements.itunes.apple.com", "/inApps/v1/subsEntitlements",
                                                      "appstored/1.0", 1) == kOneiOSStoreUAConfigurator);
    assert(oneios_store_request_ua_mode_ex_c("bag.itunes.apple.com", "/bag.xml", 1, 0) == kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_ua_mode_c("bag.itunes.apple.com", "/bag.xml", 1) == kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_ua_mode_c("amp-api.music.apple.com", "/v1/me/social/profile", 1) ==
           kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_ua_mode_c("buy.itunes.apple.com", "/WebObjects/MZFinance.woa/wa/signupWizard", 1) ==
           kOneiOSStoreUAKeepNative);
    /* buylite confirmBuy (iOS 27.3 app purchases such as iPhone-only Strava) must keep native iOS UA so
     * NSURLSession does not rewrite it to MacAppStore and trigger "This app is not compatible with your Mac". */
    assert(!oneios_store_request_needs_session_ua_c("buylite.itunes.apple.com", "/buy/v1/confirmBuy", 0));
    assert(!oneios_store_request_needs_session_ua_c("buylite.itunes.apple.com", "/buy/v1/confirmBuy", 1));
    assert(!oneios_store_request_needs_session_ua_c("p25-buylite.itunes.apple.com", "/buy/v1/confirmBuy", 1));
    assert(oneios_store_request_ua_mode_c("buylite.itunes.apple.com", "/buy/v1/confirmBuy", 1) ==
           kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_ua_mode_ex_c("buylite.itunes.apple.com", "/buy/v1/confirmBuy", 1, 0) ==
           kOneiOSStoreUAKeepNative);

    /* Sign-in response Set-Cookie summary (non-sensitive counts and live mz_at0/mz_at_ssl flags). */
    oneios_signin_cookie_summary_t ck = {0u, 0u, 0, 0};
    oneios_signin_cookie_summary_add_c(&ck, NULL, 0);
    oneios_signin_cookie_summary_add_c(&ck, "", 0);
    assert(ck.total == 0u && ck.expired == 0u && ck.has_mz_at0 == 0 && ck.has_mz_at_ssl == 0);
    oneios_signin_cookie_summary_add_c(&ck, "itspod", 0);
    oneios_signin_cookie_summary_add_c(&ck, "mz_at0-", 0); /* bare prefix without DSID */
    oneios_signin_cookie_summary_add_c(&ck, "mz_at_ssl-", 0);
    assert(ck.total == 3u && ck.expired == 0u && ck.has_mz_at0 == 0 && ck.has_mz_at_ssl == 0);
    oneios_signin_cookie_summary_add_c(&ck, "mz_at_ssl-1168781276", 1); /* expired does not set live flag */
    assert(ck.total == 4u && ck.expired == 1u && ck.has_mz_at0 == 0 && ck.has_mz_at_ssl == 0);
    oneios_signin_cookie_summary_add_c(&ck, "mz_at0-1168781276", 0);
    oneios_signin_cookie_summary_add_c(&ck, "mz_at_ssl-1168781276", 0);
    assert(ck.total == 6u && ck.expired == 1u && ck.has_mz_at0 == 1 && ck.has_mz_at_ssl == 1);

    /* Device-machine AMD headers (X-Apple-AMD / X-Apple-AMD-M) fallback when native
     * FairPlay/ADI fails (-45061) or AMS skips them on cookie/PET sessions. */
    assert(oneios_store_request_needs_amd_headers_c("buy.itunes.apple.com", "/WebObjects/MZFinance.woa/wa/sagaAddComputer",
                                                    0, 0));
    assert(oneios_store_request_needs_amd_headers_c("p25-buy.itunes.apple.com", "/commerce/music/subscriptionStatus", 1,
                                                    0));
    assert(!oneios_store_request_needs_amd_headers_c("buy.itunes.apple.com", "/WebObjects/MZFinance.woa/wa/sagaAddComputer",
                                                     1, 1));
    assert(!oneios_store_request_needs_amd_headers_c("buy.itunes.apple.com", "/WebObjects/MZFinance.woa/wa/signupWizard",
                                                     1, 0));
    assert(oneios_store_request_needs_amd_headers_c("musicstatus.itunes.apple.com", "/v1/status", 0, 0));
    assert(oneios_store_request_needs_amd_headers_c("musicstatus.itunes.apple.com", "/v1/status", 1, 0));
    assert(!oneios_store_request_needs_amd_headers_c("musicstatus.itunes.apple.com", "/v1/status", 1, 1));
    assert(oneios_store_request_needs_amd_headers_c("entitlements.itunes.apple.com", "/inApps/v1/subsEntitlements", 0,
                                                    0));
    assert(oneios_store_request_needs_amd_headers_c("entitlements.itunes.apple.com", "/inApps/v1/subsEntitlements", 1,
                                                    0));
    assert(!oneios_store_request_needs_amd_headers_c("entitlements.itunes.apple.com", "/inApps/v1/subsEntitlements", 1,
                                                     1));
    assert(oneios_store_request_needs_amd_headers_c("downloaddispatch.itunes.apple.com", "/r/redownload", 0, 0));
    assert(!oneios_store_request_needs_amd_headers_c("downloaddispatch.itunes.apple.com", "/r/redownload", 1, 1));
    assert(oneios_store_request_needs_amd_headers_c("radio.itunes.apple.com", "/WebObjects/MZStorePlatform.woa", 0, 0));
    assert(oneios_store_request_needs_amd_headers_c("play.itunes.apple.com", "/WebObjects/MZPlay.woa/wa/sub", 0, 0));
    assert(oneios_store_request_needs_amd_headers_c("sync.itunes.apple.com", "/WebObjects/MZDaap.woa/daap", 0, 0));
    assert(oneios_store_request_needs_amd_headers_c("p55-sync.itunes.apple.com", "/WebObjects/MZDaap.woa/daap", 0, 0));
    assert(oneios_store_request_needs_amd_headers_c("se2.itunes.apple.com", "/WebObjects/MZStoreElements.woa", 0, 0));
    assert(oneios_store_request_needs_amd_headers_c("mzstorekit.itunes.apple.com", "/inApps/v1/history", 0, 0));
    assert(!oneios_store_request_needs_amd_headers_c("bag.itunes.apple.com", "/bag.xml", 1, 0));
    assert(!oneios_store_request_needs_amd_headers_c("init.itunes.apple.com", "/bag.xml", 1, 0));
    assert(!oneios_store_request_needs_amd_headers_c("pd.itunes.apple.com", "/WebObjects/MZPurchaseDaap.woa", 1, 0));
    assert(!oneios_store_request_needs_amd_headers_c("amp-api.media.apple.com", "/v1/engagement/in", 1, 0));
    assert(!oneios_store_request_needs_amd_headers_c("gsa.apple.com", "/grandslam/GsService2", 1, 0));
    assert(!oneios_store_request_needs_amd_headers_c("downloaddispatch.itunes.apple.com",
                                                     "/WebObjects/MZFinance.woa/wa/signupWizard", 1, 0));
    assert(!oneios_store_request_needs_amd_headers_c(NULL, "/v1/status", 1, 0));

    /* GSA, iCloud, account wizards, loopback, and non-Apple hosts are never rewritten even with store auth. */
    assert(!oneios_store_request_needs_session_ua_c("gsa.apple.com", "/grandslam/GsService2", 1));
    assert(!oneios_store_request_needs_session_ua_c("idmsa.apple.com", "/appleauth/auth", 1));
    assert(!oneios_store_request_needs_session_ua_c("setup.icloud.com", "/setup/authenticate", 1));
    assert(!oneios_store_request_needs_session_ua_c("p185-escrowproxy.icloud.com", "/escrowproxy/api", 1));
    assert(!oneios_store_request_needs_session_ua_c("buy.itunes.apple.com", "/WebObjects/MZFinance.woa/wa/signupWizard",
                                                    1));
    assert(!oneios_store_request_needs_session_ua_c("127.0.0.1", "/sign", 1));
    assert(!oneios_store_request_needs_session_ua_c("localhost", "/sign", 1));
    assert(!oneios_store_request_needs_session_ua_c("::1", "/sign", 1));
    assert(!oneios_store_request_needs_session_ua_c("[::1]", "/sign", 1));
    assert(!oneios_store_request_needs_session_ua_c("evilapple.com", "/x", 1));
    assert(!oneios_store_request_needs_session_ua_c("play.itunes.apple.com.evil.net", "/x", 1));
    assert(!oneios_store_request_needs_session_ua_c(NULL, "/x", 1));
}

static void test_fairplay_helpers(void)
{
    /* Source URL policy: HTTPS Apple CDN hosts only, never the daemon's own loopback asset. */
    assert(oneios_fairplay_source_url_eligible_c("https", "iosapps.itunes.apple.com") == 1);
    assert(oneios_fairplay_source_url_eligible_c("HTTPS", "IOSAPPS.ITUNES.APPLE.COM") == 1);
    assert(oneios_fairplay_source_url_eligible_c("https", "p25-content.mzstatic.com") == 1);
    assert(oneios_fairplay_source_url_eligible_c("https", "x.cdn-apple.com") == 1);
    assert(oneios_fairplay_source_url_eligible_c("http", "iosapps.itunes.apple.com") == 0);
    assert(oneios_fairplay_source_url_eligible_c("https", "127.0.0.1") == 0);
    assert(oneios_fairplay_source_url_eligible_c("https", "localhost") == 0);
    assert(oneios_fairplay_source_url_eligible_c("https", "::1") == 0);
    assert(oneios_fairplay_source_url_eligible_c("https", "apple.com") == 0);
    assert(oneios_fairplay_source_url_eligible_c("https", "evilexample.com") == 0);
    assert(oneios_fairplay_source_url_eligible_c("https", "iosapps.itunes.apple.com.evil.net") == 0);
    assert(oneios_fairplay_source_url_eligible_c(NULL, "iosapps.itunes.apple.com") == 0);
    assert(oneios_fairplay_source_url_eligible_c("https", NULL) == 0);
    assert(oneios_fairplay_is_loopback_host_c("127.0.0.1") == 1);
    assert(oneios_fairplay_is_loopback_host_c("localhost") == 1);
    assert(oneios_fairplay_is_loopback_host_c("::1") == 1);
    assert(oneios_fairplay_is_loopback_host_c("iosapps.itunes.apple.com") == 0);
    assert(oneios_fairplay_is_loopback_host_c(NULL) == 0);

    /* Asset id and URL/status/verified path building. */
    char buf[256] = "";
    assert(oneios_fairplay_asset_id_valid_c("abc123") == 1);
    assert(oneios_fairplay_asset_id_valid_c("a-b.c_d") == 1);
    assert(oneios_fairplay_asset_id_valid_c("") == 0);
    assert(oneios_fairplay_asset_id_valid_c(NULL) == 0);
    assert(oneios_fairplay_asset_id_valid_c("a/b") == 0);
    assert(oneios_fairplay_asset_id_valid_c("a?b") == 0);
    assert(oneios_fairplay_asset_url_c(buf, sizeof buf, "abc123") == 1);
    assert(!strcmp(buf, "http://127.0.0.1:6968/v1/fairplay/asset/abc123"));
    assert(oneios_fairplay_asset_url_c(buf, 10, "abc123") == 0);
    assert(oneios_fairplay_asset_status_path_c(buf, sizeof buf, "abc123") == 1);
    assert(!strcmp(buf, "/v1/fairplay/asset/status?id=abc123"));
    assert(oneios_fairplay_asset_status_path_c(buf, sizeof buf, "a/b") == 0);

    const char *sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert(oneios_fairplay_verified_path_c(buf, sizeof buf, sha) == 1);
    assert(!strcmp(buf, "/v1/fairplay/verified?sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    assert(oneios_fairplay_verified_path_c(buf, sizeof buf, "0123") == 0);
    assert(oneios_fairplay_verified_path_c(buf, sizeof buf, "zz23456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == 0);
    assert(oneios_fairplay_verified_path_c(buf, sizeof buf, NULL) == 0);
    assert(oneios_fairplay_verified_path_c(buf, sizeof buf, "ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789") == 1);

    /* Daemon CSRF content types: JSON for asset POSTs, octet-stream for import, none for GET. */
    assert(!strcmp(oneios_fairplay_request_content_type_c("POST", "/v1/fairplay/asset"), "application/json"));
    assert(!strcmp(oneios_fairplay_request_content_type_c("POST", "/v1/fairplay/asset/remove"), "application/json"));
    assert(!strcmp(oneios_fairplay_request_content_type_c("POST", "/v1/fairplay/import"), "application/octet-stream"));
    assert(oneios_fairplay_request_content_type_c("GET", "/v1/fairplay/asset") == NULL);
    assert(oneios_fairplay_request_content_type_c("POST", "/v1/fairplay/status") == NULL);

    /* disk_usage: max(old, max(uncompressed, size + 50%)). */
    assert(oneios_fairplay_disk_usage_c(0, 0, 0) == 0);
    assert(oneios_fairplay_disk_usage_c(100, 1000, 0) == 1500);
    assert(oneios_fairplay_disk_usage_c(100, 1000, 3000) == 3000);
    assert(oneios_fairplay_disk_usage_c(4000, 1000, 0) == 4000);
    assert(oneios_fairplay_disk_usage_c(100, 0, 5000) == 100);

    /* Cache keys. */
    assert(oneios_fairplay_cache_key_item_c(buf, sizeof buf, 12345) == 1);
    assert(!strcmp(buf, "i:12345"));
    assert(oneios_fairplay_cache_key_item_c(buf, sizeof buf, 0) == 0);
    assert(oneios_fairplay_cache_key_bundle_c(buf, sizeof buf, "com.example.app") == 1);
    assert(!strcmp(buf, "b:com.example.app"));
    assert(oneios_fairplay_cache_key_bundle_c(buf, sizeof buf, "") == 0);
    assert(oneios_fairplay_sinf_cache_path_c(buf, sizeof buf, 12345) == 1);
    assert(!strcmp(buf, "/private/var/tmp/oneios-fairplay-sinf-12345.bin"));
    assert(oneios_fairplay_sinf_cache_path_c(buf, sizeof buf, 0) == 0);
}

static void test_anisette_provider_procs(void)
{
    // The AuthKit Anisette-v3 provider hooks are scoped to the sign-in daemons.
    assert(oneios_appleid_wants_anisette_c("akd") == 1);
    assert(oneios_appleid_wants_anisette_c("adid") == 1);
    assert(oneios_appleid_wants_anisette_c("accountsd") == 1);
    assert(oneios_appleid_wants_anisette_c("appleaccountd") == 1);
    assert(oneios_appleid_wants_anisette_c("Preferences") == 1);
    assert(oneios_appleid_wants_anisette_c("appstored") == 0);
    assert(oneios_appleid_wants_anisette_c("SpringBoard") == 0);
    assert(oneios_appleid_wants_anisette_c("") == 0);
    assert(oneios_appleid_wants_anisette_c(NULL) == 0);
}

static void test_signin_compat_procs(void)
{
    // The iOS-27 sign-in / sign-out compatibility hooks are scoped to the auth daemons, cdpd,
    // mobileactivationd, identityservicesd and the Settings (Preferences) sign-out UI.
    assert(oneios_appleid_wants_signin_compat_c("akd") == 1);
    assert(oneios_appleid_wants_signin_compat_c("adid") == 1);
    assert(oneios_appleid_wants_signin_compat_c("accountsd") == 1);
    assert(oneios_appleid_wants_signin_compat_c("appleaccountd") == 1);
    assert(oneios_appleid_wants_signin_compat_c("cdpd") == 1);
    assert(oneios_appleid_wants_signin_compat_c("mobileactivationd") == 1);
    assert(oneios_appleid_wants_signin_compat_c("identityservicesd") == 1);
    assert(oneios_appleid_wants_signin_compat_c("Preferences") == 1);
    assert(oneios_appleid_wants_signin_compat_c("cloudd") == 0);
    assert(oneios_appleid_wants_signin_compat_c("SpringBoard") == 0);
    assert(oneios_appleid_wants_signin_compat_c("") == 0);
    assert(oneios_appleid_wants_signin_compat_c(NULL) == 0);

    /* devicecheckd honest non-SEP capability reporting (enabled unless ONEIOS_DEVICECHECK_NATIVE=1). */
    assert(oneios_appleid_wants_devicecheck_compat_c("devicecheckd", NULL) == 1);
    assert(oneios_appleid_wants_devicecheck_compat_c("devicecheckd", "") == 1);
    assert(oneios_appleid_wants_devicecheck_compat_c("devicecheckd", "0") == 1);
    assert(oneios_appleid_wants_devicecheck_compat_c("devicecheckd", "1") == 0);
    assert(oneios_appleid_wants_devicecheck_compat_c("appstored", NULL) == 0);
    assert(oneios_appleid_wants_devicecheck_compat_c("SpringBoard", NULL) == 0);
    assert(oneios_appleid_wants_devicecheck_compat_c("", NULL) == 0);
    assert(oneios_appleid_wants_devicecheck_compat_c(NULL, NULL) == 0);
}

static void test_gsa_hosts(void)
{
    assert(oneios_is_gsa_host_c("gsa.apple.com"));
    assert(oneios_is_gsa_host_c("GSAS.apple.com"));
    assert(oneios_is_gsa_host_c("idmsa.apple.com"));
    // The store and iCloud keep iOS's own headers, and a lookalike never gets the identity.
    assert(!oneios_is_gsa_host_c("auth.itunes.apple.com"));
    assert(!oneios_is_gsa_host_c("setup.icloud.com"));
    assert(!oneios_is_gsa_host_c("gsa.apple.com.example.org"));
    assert(!oneios_is_gsa_host_c(NULL));
}

static void test_icloud_setup_hosts(void)
{
    assert(oneios_is_icloud_setup_host_c("setup.icloud.com"));
    assert(oneios_is_icloud_setup_host_c("p52-Setup.icloud.com"));
    // Other iCloud services keep iOS's own headers, and a lookalike never gets the identity.
    assert(!oneios_is_icloud_setup_host_c("gateway.icloud.com"));
    assert(!oneios_is_icloud_setup_host_c("evilsetup.icloud.com"));
    assert(!oneios_is_icloud_setup_host_c("setup.icloud.com.example.org"));
    assert(!oneios_is_icloud_setup_host_c(NULL));
}

static void test_store_auth_native(void)
{
    assert(oneios_store_is_auth_native_c("POST", "auth.itunes.apple.com", "/auth/v1/native"));
    // An already rewritten request is not rewritten again, and other hosts and methods stay as they are.
    assert(!oneios_store_is_auth_native_c("POST", "auth.itunes.apple.com", "/auth/v1/native/fast"));
    assert(!oneios_store_is_auth_native_c("GET", "auth.itunes.apple.com", "/auth/v1/native"));
    assert(!oneios_store_is_auth_native_c("POST", "buy.itunes.apple.com", "/auth/v1/native"));
    assert(!oneios_store_is_auth_native_c(NULL, NULL, NULL));

    /* Endpoint matcher covers both /auth/v1/native and /auth/v1/native/fast (no trailing slash). */
    assert(oneios_store_is_auth_native_endpoint_c("POST", "auth.itunes.apple.com", "/auth/v1/native"));
    assert(oneios_store_is_auth_native_endpoint_c("POST", "auth.itunes.apple.com", "/auth/v1/native/fast"));
    assert(!oneios_store_is_auth_native_endpoint_c("POST", "auth.itunes.apple.com", "/auth/v1/native/fast/"));
    assert(!oneios_store_is_auth_native_endpoint_c("POST", "auth.itunes.apple.com", "/auth/v1/native/challenge"));
    assert(!oneios_store_is_auth_native_endpoint_c("GET", "auth.itunes.apple.com", "/auth/v1/native/fast"));
    assert(!oneios_store_is_auth_native_endpoint_c("POST", "buy.itunes.apple.com", "/auth/v1/native/fast"));

    /* Fast mode default on, with clean rollback opt-out. */
    assert(oneios_store_auth_use_fast_c(NULL, NULL) == 1);
    assert(oneios_store_auth_use_fast_c("", "") == 1);
    assert(oneios_store_auth_use_fast_c("fast", NULL) == 1);
    assert(oneios_store_auth_use_fast_c("macappstore", "1") == 1);
    assert(oneios_store_auth_use_fast_c(NULL, "0") == 0);
    assert(oneios_store_auth_use_fast_c("configurator", NULL) == 0);
    assert(oneios_store_auth_use_fast_c("CONFIGURATOR", NULL) == 0);
    assert(oneios_store_auth_use_fast_c("native", NULL) == 0);

    /* The App Store signs in and buys as one client (else buyProduct answers BadPasswordToken). */
    const char *const signin = "/auth/v1/native";
    const char *const store_programs[] = {"AppStore", "appstored", "itunesstored", "amsaccountsd",
                                          "StoreKitUIService"};
    for (size_t i = 0; i < sizeof(store_programs) / sizeof(store_programs[0]); ++i) {
        assert(!oneios_store_request_use_fast_c(NULL, NULL, store_programs[i], "/x", "AppStore/3.0 iOS/27.3"));
        assert(oneios_store_request_use_fast_c(NULL, "1", store_programs[i], "/x", NULL));
        assert(oneios_store_request_use_fast_c("macappstore", NULL, store_programs[i], "/x", NULL));
    }
    const char *const other_programs[] = {"Music", "itunescloudd", "amsengagementd", "storekitd", "appstored2"};
    for (size_t i = 0; i < sizeof(other_programs) / sizeof(other_programs[0]); ++i) {
        assert(oneios_store_request_use_fast_c(NULL, NULL, other_programs[i], "/x", NULL));
        assert(!oneios_store_request_use_fast_c(NULL, "0", other_programs[i], "/x", NULL));
        assert(!oneios_store_request_use_fast_c("configurator", NULL, other_programs[i], "/x", NULL));
    }
    assert(oneios_store_request_use_fast_c(NULL, NULL, NULL, signin, NULL));
    /* accountsd signs in for everyone: only Music's sign-in is MacAppStore's. */
    assert(!oneios_store_request_use_fast_c(NULL, NULL, "accountsd", signin, NULL));
    assert(!oneios_store_request_use_fast_c(NULL, NULL, "accountsd", signin, ""));
    assert(!oneios_store_request_use_fast_c(NULL, NULL, "accountsd", signin, "AppStore/3.0 iOS/27.3"));
    assert(!oneios_store_request_use_fast_c(NULL, NULL, "accountsd", signin, "MusicRecognition/1.0 iOS/27.3"));
    assert(oneios_store_request_use_fast_c(NULL, NULL, "accountsd", signin, "Music/1.0 iOS/27.3"));
    assert(oneios_store_request_use_fast_c(NULL, NULL, "accountsd", signin, "com.apple.music/1.0 iOS/27.3"));
    assert(oneios_store_request_use_fast_c(NULL, NULL, "accountsd", signin, "itunescloudd"));
    assert(!oneios_store_request_use_fast_c(NULL, "0", "accountsd", signin, "Music/1.0 iOS/27.3"));
    /* A request that was rewritten keeps its client when it is seen again or sent again. */
    assert(!oneios_store_request_use_fast_c(NULL, NULL, "accountsd", signin, "Configurator/2.21 (Macintosh)"));
    assert(oneios_store_request_use_fast_c(NULL, NULL, "accountsd", "/auth/v1/native/fast", "MacAppStore/3.0 (dt:1)"));
    assert(oneios_store_request_use_fast_c(NULL, NULL, "accountsd", "/auth/v1/native/fast", "custom"));
    assert(oneios_store_request_use_fast_c(NULL, NULL, "accountsd", "/v1/status", "MacAppStore/3.0 (dt:1)"));

    /* Path rewrite produces exact /auth/v1/native/fast (never trailing slash) and is idempotent. */
    const char *rw = oneios_store_auth_rewrite_path_c(1, "POST", "https", "auth.itunes.apple.com", 0, "/auth/v1/native");
    assert(rw && !strcmp(rw, "/auth/v1/native/fast"));
    assert(oneios_store_auth_rewrite_path_c(1, "POST", "HTTPS", "AUTH.ITUNES.APPLE.COM", 443, "/auth/v1/native") != NULL);
    assert(oneios_store_auth_rewrite_path_c(1, "POST", "https", "auth.itunes.apple.com", 443, "/auth/v1/native/fast") == NULL);
    assert(oneios_store_auth_rewrite_path_c(1, "POST", "https", "auth.itunes.apple.com", 443, "/auth/v1/native/") == NULL);
    assert(oneios_store_auth_rewrite_path_c(1, "POST", "https", "auth.itunes.apple.com", 8443, "/auth/v1/native") == NULL);
    assert(oneios_store_auth_rewrite_path_c(1, "POST", "http", "auth.itunes.apple.com", 443, "/auth/v1/native") == NULL);
    assert(oneios_store_auth_rewrite_path_c(1, "GET", "https", "auth.itunes.apple.com", 443, "/auth/v1/native") == NULL);
    assert(oneios_store_auth_rewrite_path_c(0, "POST", "https", "auth.itunes.apple.com", 443, "/auth/v1/native") == NULL);

    /* FairPlay device type aligns to dt:1 (SapPlatform::macos SAP-200). */
    assert(!strcmp(oneios_fairplay_device_type_c(), "dt:1"));

    /* MacAppStore/3.0 dt:1 fast sign-in keeps/fills X-Apple-I-MD-LU from the provider;
     * rollback Configurator/2.21 keeps the historical strip behavior. */
    assert(oneios_store_signin_should_strip_local_user_c(1) == 0);
    assert(oneios_store_signin_should_strip_local_user_c(0) == 1);
    assert(oneios_store_signin_needs_provider_local_user_c(1, 0) == 1);
    assert(oneios_store_signin_needs_provider_local_user_c(1, 1) == 0);
    assert(oneios_store_signin_needs_provider_local_user_c(0, 0) == 0);

    /* Store GUID validation: exactly 12 hex digits (case-insensitive). */
    assert(oneios_store_guid_is_valid_c("0F1B5EA46D9A") == 1);
    assert(oneios_store_guid_is_valid_c("aabbccddeeff") == 1);
    assert(oneios_store_guid_is_valid_c("0F1B5EA46D9") == 0);
    assert(oneios_store_guid_is_valid_c("0F1B5EA46D9AA") == 0);
    assert(oneios_store_guid_is_valid_c("0F1B5EA46D9G") == 0);
    assert(oneios_store_guid_is_valid_c("") == 0);
    assert(oneios_store_guid_is_valid_c(NULL) == 0);

    /* Store machine AMD headers are ensured on both sign-in endpoints (and absent on non-auth paths). */
    assert(oneios_store_request_needs_amd_headers_c("auth.itunes.apple.com", "/auth/v1/native", 0, 0) == 1);
    assert(oneios_store_request_needs_amd_headers_c("auth.itunes.apple.com", "/auth/v1/native/fast", 0, 0) == 1);
    assert(oneios_store_request_needs_amd_headers_c("auth.itunes.apple.com", "/auth/v1/native/fast", 1, 0) == 1);
    assert(oneios_store_request_needs_amd_headers_c("auth.itunes.apple.com", "/auth/v1/native/fast", 1, 1) == 0);
    assert(oneios_store_request_needs_amd_headers_c("auth.itunes.apple.com", "/auth/v1/native/challenge", 1, 0) == 0);
    assert(oneios_store_request_needs_amd_headers_c("auth.itunes.apple.com", "/WebObjects/MZFinance.woa/wa/signupWizard",
                                                    1, 0) == 0);
    assert(oneios_store_request_needs_amd_headers_c("pd.itunes.apple.com", "/auth/v1/native/fast", 0, 0) == 0);
}

static void test_media_token_jwt_capture(void)
{
    /* Storefront apiToken endpoint detection (Apple hosts only). */
    assert(oneios_is_api_token_url_c("sf-api-token-service.itunes.apple.com", "/apiToken") == 1);
    assert(oneios_is_api_token_url_c("sf-api-token-service.itunes.apple.com", "/api/v1/token") == 1);
    assert(oneios_is_api_token_url_c("p42-sf-api-token-service.itunes.apple.com", "/api/v1/token") == 1);
    assert(oneios_is_api_token_url_c("amp-api.music.apple.com", "/v1/apiToken") == 1);
    assert(oneios_is_api_token_url_c("buy.itunes.apple.com", "/WebObjects/MZBuy.woa/wa/buyProduct") == 0);
    assert(oneios_is_api_token_url_c("sf-api-token-service.itunes.apple.com.evil.net", "/apiToken") == 0);
    assert(oneios_is_api_token_url_c("127.0.0.1", "/apiToken") == 0);
    assert(oneios_is_api_token_url_c(NULL, "/apiToken") == 0);

    /* Genuine 3-segment base64url JWT validation; reject fake/poisoned or malformed tokens. */
    const char *good_jwt = "eyJhbGciOiJFUzI1NiIsImtpZCI6IjEyMzQ1NiJ9."
                           "eyJpc3MiOiJhcHBsZSIsImV4cCI6MTkwMDAwMDAwMCwic3ViIjoic3RvcmVmcm9udCJ9."
                           "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdEfGh";
    assert(oneios_media_token_is_valid_jwt_c(good_jwt, strlen(good_jwt)) == 1);
    assert(oneios_media_token_is_poisoned_c("redwood-media-token", 19) == 1);
    assert(oneios_media_token_is_poisoned_c(good_jwt, strlen(good_jwt)) == 0);
    assert(oneios_media_token_is_valid_jwt_c("redwood-media-token", 19) == 0);
    assert(oneios_media_token_is_valid_jwt_c("eyJshort.short.short", 20) == 0);
    assert(oneios_media_token_is_valid_jwt_c("notJwt1234567890.payload1234567890.sig1234567890", 48) == 0);
    assert(oneios_media_token_is_valid_jwt_c("eyJhbGciOiJFUzI1NiJ9.payload1234567890onlytwoparts", 50) == 0);
    assert(oneios_media_token_is_valid_jwt_c("eyJhbGciOiJFUzI1NiJ9.payload1234567890.sig12345678.extra1234", 58) == 0);
    assert(oneios_media_token_is_valid_jwt_c("eyJhbGc.payload12345678901234567890.sig1234567890", 49) == 0);
    assert(oneios_media_token_is_valid_jwt_c("eyJhbGciOiJFUzI1NiJ9.pay+load1234567890.sig1234567890", 53) == 0);
    assert(oneios_media_token_is_valid_jwt_c("eyJhbGciOiJFUzI1NiJ9.pay load1234567890.sig1234567890", 53) == 0);
    assert(oneios_media_token_is_valid_jwt_c(NULL, 100) == 0);

    /* JSON apiToken / token / mediaToken extraction (top-level & nested, never accepts poisoned fakes). */
    char out[512];
    char json[1024];
    snprintf(json, sizeof(json), "{\"token\":\"%s\"}", good_jwt);
    assert(oneios_extract_api_token_json_c(json, strlen(json), out, sizeof(out)) == 1);
    assert(!strcmp(out, good_jwt));

    snprintf(json, sizeof(json), "{\"mediaToken\": \"%s\"}", good_jwt);
    assert(oneios_extract_api_token_json_c(json, strlen(json), out, sizeof(out)) == 1);
    assert(!strcmp(out, good_jwt));

    snprintf(json, sizeof(json), "{\"data\":{\"apiToken\":\"%s\"}}", good_jwt);
    assert(oneios_extract_api_token_json_c(json, strlen(json), out, sizeof(out)) == 1);
    assert(!strcmp(out, good_jwt));

    /* Skips poisoned/invalid token and captures subsequent genuine mediaToken. */
    snprintf(json, sizeof(json), "{\"token\":\"redwood-media-token\",\"results\":{\"mediaToken\":\"%s\"}}", good_jwt);
    assert(oneios_extract_api_token_json_c(json, strlen(json), out, sizeof(out)) == 1);
    assert(!strcmp(out, good_jwt));

    /* Never matches a key embedded inside an escaped string literal value. */
    snprintf(json, sizeof(json), "{\"note\":\"\\\"token\\\":\\\"%s\\\"\"}", good_jwt);
    assert(oneios_extract_api_token_json_c(json, strlen(json), out, sizeof(out)) == 0);
    assert(out[0] == '\0');

    /* Rejects poisoned-only response and insufficient output buffer. */
    const char *fake_json = "{\"token\":\"redwood-media-token\",\"expiresIn\":36000}";
    assert(oneios_extract_api_token_json_c(fake_json, strlen(fake_json), out, sizeof(out)) == 0);
    snprintf(json, sizeof(json), "{\"token\":\"%s\"}", good_jwt);
    assert(oneios_extract_api_token_json_c(json, strlen(json), out, 48) == 0);
}

static void test_store_account_wizard(void)
{
    assert(oneios_store_is_account_wizard_c(
        "/WebObjects/MZFinance.woa/wa/com.apple.jingle.app.finance.DirectAction/convertWizard"));
    assert(oneios_store_is_account_wizard_c("/WebObjects/MZFinance.woa/wa/signupWizard"));
    // Purchases go on as the Mac store client.
    assert(!oneios_store_is_account_wizard_c("/WebObjects/MZBuy.woa/wa/buyProduct"));
    assert(!oneios_store_is_account_wizard_c(NULL));
    // Review needs the session of the store sign-in, so it goes out as the same client. A new account has none.
    const char *convert = "/WebObjects/MZFinance.woa/wa/com.apple.jingle.app.finance.DirectAction/convertWizard";
    assert(oneios_store_is_convert_wizard_c(convert));
    assert(!oneios_store_is_convert_wizard_c("/WebObjects/MZFinance.woa/wa/signupWizard"));
    assert(!oneios_store_is_convert_wizard_c(NULL));
    assert(oneios_store_request_ua_mode_c("buy.itunes.apple.com", convert, 0) == kOneiOSStoreUAMacAppStore);
    assert(oneios_store_request_ua_mode_c("p25-buy.itunes.apple.com", convert, 0) == kOneiOSStoreUAMacAppStore);
    assert(oneios_store_request_ua_mode_c("example.com", convert, 1) == kOneiOSStoreUAKeepNative);
    assert(oneios_answer_key_is_code_c("dialogId"));
    // The form of the page keeps iOS's user agent, and still gets the machine's headers.
    const char *form = "/WebObjects/MZFinance.woa/wa/convertAccountFieldsSrv";
    assert(oneios_store_is_review_form_c(form));
    assert(!oneios_store_is_review_form_c("/WebObjects/MZFinance.woa/wa/editAccountFieldsSrv"));
    assert(!oneios_store_is_review_form_c("/WebObjects/MZFinance.woa/wa/convertAccountFieldsSrvX"));
    assert(!oneios_store_is_review_form_c("Srv"));
    assert(!oneios_store_is_review_form_c(NULL));
    assert(oneios_store_request_ua_mode_c("p25-buy.itunes.apple.com", form, 0) == kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_ua_mode_c("p25-buy.itunes.apple.com", form, 1) == kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_ua_mode_ex_c("p25-buy.itunes.apple.com", form, 1, 0) == kOneiOSStoreUAKeepNative);
    assert(oneios_store_request_needs_amd_headers_c("p25-buy.itunes.apple.com", form, 0, 0));
    // The page Review ends on, and nothing else on that host or elsewhere.
    assert(oneios_store_is_review_page_c("finance-app.itunes.apple.com", "/account/convert"));
    assert(oneios_store_is_review_page_c("finance-app.itunes.apple.com", "/account/convert/billing-info"));
    assert(!oneios_store_is_review_page_c("finance-app.itunes.apple.com", "/account/converted"));
    assert(!oneios_store_is_review_page_c("finance-app.itunes.apple.com", "/purchases"));
    assert(!oneios_store_is_review_page_c("finance-app.itunes.apple.com.example.com", "/account/convert"));
    assert(!oneios_store_is_review_page_c("example.com", "/account/convert"));
    assert(!oneios_store_is_review_page_c(NULL, "/account/convert"));
    assert(!oneios_store_is_review_page_c("finance-app.itunes.apple.com", NULL));
}

static void test_store_signin_repeat(void)
{
    assert(oneios_store_signin_repeat_delay_c(429, 0) >= 30);
    assert(oneios_store_signin_repeat_delay_c(301, 0) == 30);
    assert(oneios_store_signin_repeat_delay_c(403, 0) == 30);
    assert(oneios_store_signin_repeat_delay_c(404, 0) == 30);
    assert(oneios_store_signin_repeat_delay_c(503, 0) == 30);
    // An answer about the account, or none at all, is never followed by another request: the account could be locked.
    assert(oneios_store_signin_repeat_delay_c(200, 0) == -1);
    assert(oneios_store_signin_repeat_delay_c(304, 0) == -1);
    assert(oneios_store_signin_repeat_delay_c(400, 0) == -1);
    assert(oneios_store_signin_repeat_delay_c(401, 0) == -1);
    assert(oneios_store_signin_repeat_delay_c(409, 0) == -1);
    assert(oneios_store_signin_repeat_delay_c(0, 0) == -1);
    /* Empty and without an error is how Apple's front door most often drops it; the repeats stop. */
    assert(oneios_store_signin_repeat_delay_c(204, 0) == 30);
    assert(oneios_store_signin_repeat_delay_c(204, ONEIOS_STORE_SIGNIN_REPEATS) == -1);
    assert(oneios_store_signin_repeat_delay_c(429, 1) == 50);
}

static void test_store_signin_budget(void)
{
    // The loop seen on the phone: a sign-in every 1 to 2 s. Only the first few go out, then none until the window ends.
    oneios_store_signin_budget_t loop = {{0}, 0, 0};
    int sent = 0;
    for (long long at = 0; at < 80; at += 2) {
        if (!oneios_store_signin_allowed_c(&loop, at))
            continue;
        ++sent;
        oneios_store_signin_accepted_c(&loop, at);
    }
    assert(sent == ONEIOS_STORE_SIGNIN_BURST);
    assert(oneios_store_signin_allowed_c(&loop, ONEIOS_STORE_SIGNIN_WINDOW));

    // A person signing in now and then is never held back.
    oneios_store_signin_budget_t person = {{0}, 0, 0};
    for (long long at = 5; at < 2000; at += 45) {
        assert(oneios_store_signin_allowed_c(&person, at));
        oneios_store_signin_accepted_c(&person, at);
    }

    // Store sign-in cache eligibility: only HTTP 200 + status=0 + no failureType + non-empty body.
    assert(oneios_store_signin_cache_eligible_c(200, 1, 0, 3475) == 1);
    assert(oneios_store_signin_cache_eligible_c(200, 0, 0, 3475) == 0);
    assert(oneios_store_signin_cache_eligible_c(200, 1, 1, 326) == 0);
    assert(oneios_store_signin_cache_eligible_c(200, 1, 0, 0) == 0);
    assert(oneios_store_signin_cache_eligible_c(204, 1, 0, 3475) == 0);
    assert(oneios_store_signin_cache_eligible_c(429, 1, 0, 3475) == 0);

    // Coalesce identical (account, credential) bursts within 30 s, never mask a new credential while under budget,
    // and replay the same account's recent accepted session when the 4-per-120 s budget is exhausted instead of
    // returning -1008 (which wipes the stored PET).
    assert(oneios_store_signin_can_replay_cache_c(1, 1, 1, 1, 100, 105) == 1);
    assert(oneios_store_signin_can_replay_cache_c(1, 1, 1, 1, 100, 129) == 1);
    assert(oneios_store_signin_can_replay_cache_c(1, 1, 1, 1, 100, 130) == 0);
    assert(oneios_store_signin_can_replay_cache_c(1, 1, 0, 1, 100, 105) == 0);
    assert(oneios_store_signin_can_replay_cache_c(1, 0, 1, 1, 100, 105) == 0);
    assert(oneios_store_signin_can_replay_cache_c(0, 1, 1, 1, 100, 105) == 0);
    assert(oneios_store_signin_can_replay_cache_c(1, 1, 0, 0, 100, 219) == 1);
    assert(oneios_store_signin_can_replay_cache_c(1, 1, 1, 0, 100, 220) == 0);
    assert(oneios_store_signin_can_replay_cache_c(1, 0, 0, 0, 100, 105) == 0);
    assert(oneios_store_signin_can_replay_cache_c(1, 1, 1, 0, 200, 100) == 0);

    // Extended replay / cache-replacement policy for token-less (~3475 B) silent PET refreshes:
    // - Same (account, credential) coalesces within 30 s even without passwordToken.
    assert(oneios_store_signin_can_replay_cache_ex_c(1, 1, 1, 1, 0, 100, 110) == 1);
    assert(oneios_store_signin_can_replay_cache_ex_c(1, 1, 1, 0, 0, 100, 150) == 1);
    // - Under budget exhaustion, a token-less response never masks a DIFFERENT credential request,
    //   whereas a cached passwordToken response may still be replayed within the 120 s window.
    assert(oneios_store_signin_can_replay_cache_ex_c(1, 1, 0, 0, 0, 100, 150) == 0);
    assert(oneios_store_signin_can_replay_cache_ex_c(1, 1, 0, 0, 1, 100, 150) == 1);
    // - Never overwrite a fresh cached passwordToken response with a token-less (~3475 B) response.
    assert(oneios_store_signin_should_replace_cache_c(1, 1, 1, 0, 100, 150) == 0);
    assert(oneios_store_signin_should_replace_cache_c(1, 1, 1, 1, 100, 150) == 1);
    assert(oneios_store_signin_should_replace_cache_c(1, 1, 0, 0, 100, 150) == 1);
    assert(oneios_store_signin_should_replace_cache_c(1, 1, 0, 1, 100, 150) == 1);
    assert(oneios_store_signin_should_replace_cache_c(1, 1, 1, 0, 100, 220) == 1);
    assert(oneios_store_signin_should_replace_cache_c(1, 0, 1, 0, 100, 150) == 1);
    assert(oneios_store_signin_should_replace_cache_c(0, 1, 1, 0, 100, 150) == 1);
}

static void test_akd_aps_token_fast_nil(void)
{
    /* Missing token with valid ivars/queue -> fast-nil (skip 30 s APSTokenPopulate wait). */
    assert(oneios_akd_aps_token_should_fast_nil_c(0, 1, 1, 1, 0) == 1);
    assert(oneios_akd_aps_token_should_fast_nil_c(0, 1, 1, 0, 0) == 1);
    /* Real APNs token present -> pass through 100% to native implementation. */
    assert(oneios_akd_aps_token_should_fast_nil_c(0, 1, 1, 1, 1) == 0);
    /* Re-entrant probe or missing ivars/queue -> pass through safely. */
    assert(oneios_akd_aps_token_should_fast_nil_c(1, 1, 1, 1, 0) == 0);
    assert(oneios_akd_aps_token_should_fast_nil_c(0, 0, 1, 1, 0) == 0);
    assert(oneios_akd_aps_token_should_fast_nil_c(0, 1, 0, 1, 0) == 0);
}

static void test_gzip_body(void)
{
    const unsigned char gzip[] = {0x1f, 0x8b, 0x08};
    assert(oneios_data_is_gzip_c(gzip, sizeof(gzip)));
    assert(!oneios_data_is_gzip_c("<?xml", 5));
    assert(!oneios_data_is_gzip_c(gzip, 1));
    assert(!oneios_data_is_gzip_c(NULL, 0));
}

static void test_signin_answer_privacy(void)
{
    assert(oneios_answer_code_is_loggable_c("ICLOUD_UNSUPPORTED_DEVICE"));
    assert(oneios_answer_code_is_loggable_c("MZFinance.BadLogin.Configurator_message"));
    assert(oneios_answer_code_is_loggable_c("-5000"));
    // An address, an account number, a token, a sentence and nothing at all.
    assert(!oneios_answer_code_is_loggable_c("someone@example.com"));
    assert(!oneios_answer_code_is_loggable_c("12345678901"));
    assert(!oneios_answer_code_is_loggable_c("AwIAAAECAAHYugAAAABl1234567890"));
    assert(!oneios_answer_code_is_loggable_c("Your account is locked"));
    assert(!oneios_answer_code_is_loggable_c(""));
    assert(!oneios_answer_code_is_loggable_c(NULL));

    assert(oneios_answer_key_is_code_c("failureType"));
    assert(!oneios_answer_key_is_code_c("passwordToken"));
    assert(!oneios_answer_key_is_code_c(NULL));
}

static void test_fairplay_agent_guard(void)
{
    // Kernel 0118 FairPlayIOKit bridge present -> keep AMSUserAgent native by default.
    assert(oneios_appleid_should_bypass_fairplay_agent_c(1, NULL) == 0);
    assert(oneios_appleid_should_bypass_fairplay_agent_c(1, "") == 0);
    // FairPlay-less kernel -> bypass AMSUserAgent by default.
    assert(oneios_appleid_should_bypass_fairplay_agent_c(0, NULL) == 1);
    assert(oneios_appleid_should_bypass_fairplay_agent_c(0, "") == 1);
    // Explicit env overrides win in both directions.
    assert(oneios_appleid_should_bypass_fairplay_agent_c(1, "1") == 1);
    assert(oneios_appleid_should_bypass_fairplay_agent_c(0, "0") == 0);
    assert(oneios_appleid_should_bypass_fairplay_agent_c(1, "0") == 0);
    assert(oneios_appleid_should_bypass_fairplay_agent_c(0, "1") == 1);

    // Effective daemon-plist gating: native iKernel publishes FairPlayIOKit (kernel_bridge=1) while
    // disabling com.apple.fairplayd.H2 in disabled.plist (daemon_plists=0). Both AMSUserAgent bypass
    // and the dead-XPC guard must treat kernel_bridge=1, daemon_plists=0 as FairPlay-unavailable.
    assert(oneios_appleid_should_bypass_fairplay_agent_with_daemons_c(1, 0, NULL) == 1);
    assert(oneios_appleid_should_bypass_fairplay_agent_with_daemons_c(1, 0, "") == 1);
    assert(oneios_appleid_should_bypass_fairplay_agent_with_daemons_c(1, 1, NULL) == 0);
    assert(oneios_appleid_should_bypass_fairplay_agent_with_daemons_c(0, 1, NULL) == 1);
    assert(oneios_appleid_should_bypass_fairplay_agent_with_daemons_c(0, 0, NULL) == 1);
    assert(oneios_appleid_should_bypass_fairplay_agent_with_daemons_c(1, 0, "0") == 0);
    assert(oneios_appleid_should_bypass_fairplay_agent_with_daemons_c(1, 1, "1") == 1);

    assert(oneios_fp_daemon_effectively_available_c(1, 0, 0, NULL) == 0);
    assert(oneios_fp_daemon_effectively_available_c(1, 1, 0, NULL) == 0);
    assert(oneios_fp_daemon_effectively_available_c(1, 0, 1, NULL) == 1);
    assert(oneios_fp_daemon_effectively_available_c(1, 1, 1, NULL) == 1);
    assert(oneios_fp_daemon_effectively_available_c(0, 1, 1, NULL) == 0);
    assert(oneios_fp_daemon_effectively_available_c(0, 0, 1, NULL) == 1);
    assert(oneios_fp_daemon_effectively_available_c(0, 0, 0, NULL) == 0);
    assert(oneios_fp_daemon_effectively_available_c(1, 0, 0, "0") == 1);
    assert(oneios_fp_daemon_effectively_available_c(1, 0, 1, "1") == 0);
}

static void test_keychain_downgrade_actions(void)
{
    assert(oneios_appleid_keychain_action_c(0, 0) == kOneiOSKeychainKeep);
    assert(oneios_appleid_keychain_action_c(0, 1) == kOneiOSKeychainReplaceAkpuWithCku);
    assert(oneios_appleid_keychain_action_c(1, 0) == kOneiOSKeychainStripAccessControlSetCku);
    assert(oneios_appleid_keychain_action_c(1, 1) == kOneiOSKeychainStripAccessControlSetCku);
}

static void test_activation_mg_filter(void)
{
    int value = -1;
    assert(oneios_activation_is_target_process_c("mobileactivationd") == 1);
    assert(oneios_activation_is_target_process_c("SpringBoard") == 0);
    assert(oneios_activation_is_target_process_c(NULL) == 0);

    assert(oneios_activation_forced_answer_cstr("CertificateProductionStatus", &value) == 1 && value == 0);
    value = -1;
    assert(oneios_activation_forced_answer_cstr("EffectiveProductionStatusAp", &value) == 1 && value == 0);
    value = -1;
    assert(oneios_activation_forced_answer_cstr("CertificateSecurityMode", &value) == 1 && value == 1);
    value = -1;
    assert(oneios_activation_forced_answer_cstr("EffectiveSecurityModeSEP", &value) == 1 && value == 1);

    value = 42;
    assert(oneios_activation_forced_answer_cstr("ProductType", &value) == 0 && value == 42);
    assert(oneios_activation_forced_answer_cstr("EffectiveSecurityModeAp", &value) == 0 && value == 42);
    assert(oneios_activation_forced_answer_cstr(NULL, &value) == 0);
    assert(oneios_activation_forced_answer_cstr("CertificateProductionStatus", NULL) == 0);
}

static void test_location_target(void)
{
    assert(oneios_location_is_target_process_c("locationd") == 1);
    assert(oneios_location_is_target_process_c("akd") == 0);
    assert(oneios_location_is_target_process_c(NULL) == 0);
}

static void test_icloud_signing(void)
{
    assert(oneios_icloud_signing_target_c("https", "icloud.com", 443, 0));
    assert(oneios_icloud_signing_target_c("https", "setup.icloud.com.cn", 443, 0));
    assert(oneios_icloud_signing_target_c("https", "p01-web.app.icloud.com", 443, 0));
    const char *bad[] = {NULL, "", ".icloud.com", "-id.icloud.com", "a-.icloud.com", "a..icloud.com",
                         "xicloud.com", "icloud.com.evil.test", "icloud.com.cn.evil.test", "icloud.com.",
                         "a%2e.icloud.com", "x@a.icloud.com", "foo/icloud.com", "x:443.icloud.com",
                         "0123456789012345678901234567890123456789012345678901234567890123.icloud.com"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i)
        assert(!oneios_icloud_signing_target_c("https", bad[i], 443, 0));
    assert(!oneios_icloud_signing_target_c("http", "icloud.com", 443, 0));
    assert(!oneios_icloud_signing_target_c(NULL, "icloud.com", 443, 0));
    assert(!oneios_icloud_signing_target_c("https", "icloud.com", 8443, 0));
    assert(!oneios_icloud_signing_target_c("https", "icloud.com", 443, 1));
    assert(oneios_icloud_field_c("<Client 1>", 10));
    assert(!oneios_icloud_field_c(NULL, 0));
    assert(!oneios_icloud_field_c("", 0));
    assert(!oneios_icloud_field_c("a\0b", 3));
    assert(!oneios_icloud_field_c("a\r\nb", 4));
    assert(!oneios_icloud_field_c(" a", 2));
    assert(!oneios_icloud_field_c("a ", 2));
    assert(!oneios_icloud_field_c("a", 1025));
    assert(oneios_type_matches_c("@?", "@?"));
    assert(!oneios_type_matches_c("@?", "@"));
}

static void test_store_host_and_headers(void)
{
    // Strict *.itunes.apple.com suffix, as in redfin's libmescal.
    assert(oneios_store_host_is_itunes_c("p11-buy.itunes.apple.com") == 1);
    assert(oneios_store_host_is_itunes_c("pd.itunes.apple.com") == 1);
    assert(oneios_store_host_is_itunes_c("itunes.apple.com") == 0);
    assert(oneios_store_host_is_itunes_c("notitunes.apple.com") == 0);
    assert(oneios_store_host_is_itunes_c("buy.itunes.apple.com.evil.example") == 0);
    assert(oneios_store_host_is_itunes_c("auth.itunes.apple.comx") == 0);
    assert(oneios_store_host_is_itunes_c(NULL) == 0);
    assert(oneios_store_host_is_itunes_c("") == 0);

    // Case-insensitive X-Set-Apple-Store-Front match, exact name only.
    assert(oneios_store_header_is_store_front_c("x-set-apple-store-front") == 1);
    assert(oneios_store_header_is_store_front_c("X-Set-Apple-Store-Front") == 1);
    assert(oneios_store_header_is_store_front_c("X-SET-APPLE-STORE-FRONT") == 1);
    assert(oneios_store_header_is_store_front_c("X-Set-Apple-Store-Front-Extra") == 0);
    assert(oneios_store_header_is_store_front_c("User-Agent") == 0);
    assert(oneios_store_header_is_store_front_c(NULL) == 0);
}

static void test_storefront_normalization(void)
{
    // A Mac platform (,13, ,32 or ,34) is found where it stands; iOS's own and plain storefronts pass through.
    assert(!strcmp(oneios_store_mac_platform_c("143503-2,13"), ",13"));
    assert(!strcmp(oneios_store_mac_platform_c("143465,32,17"), ",32,17"));
    // What Apple Configurator's sign-in answered on the phone.
    assert(!strcmp(oneios_store_mac_platform_c("143503-2,34"), ",34"));
    assert(!oneios_store_mac_platform_c("143503-2,29"));
    assert(!oneios_store_mac_platform_c("143441,130"));
    assert(!oneios_store_mac_platform_c("143441"));
    assert(!oneios_store_mac_platform_c(NULL));
}

static void test_os_version_helpers(void)
{
    oneios_os_version_t version = {0, 0, 0};
    assert(oneios_os_version_parse_c("16.7.16", &version) == 1);
    assert(version.major == 16 && version.minor == 7 && version.patch == 16);
    assert(oneios_os_version_parse_c("16.7", &version) == 1);
    assert(version.major == 16 && version.minor == 7 && version.patch == 0);
    assert(oneios_os_version_parse_c("26", &version) == 1);
    assert(version.major == 26 && version.minor == 0 && version.patch == 0);
    assert(oneios_os_version_parse_c("", &version) == 0);
    assert(oneios_os_version_parse_c("0.7", &version) == 0);
    assert(oneios_os_version_parse_c(NULL, &version) == 0);
    assert(oneios_os_version_parse_c("16.7.16", NULL) == 0);

    assert(oneios_os_version_compare_c(version, version) == 0);
    assert(oneios_os_version_compare_c((oneios_os_version_t){16, 7, 16}, (oneios_os_version_t){16, 8, 0}) == -1);
    assert(oneios_os_version_compare_c((oneios_os_version_t){17, 0, 0}, (oneios_os_version_t){16, 9, 9}) == 1);

    // An unreadable MinimumOSVersion counts as compatible (never interfere).
    assert(oneios_os_version_is_compatible_c(NULL, (oneios_os_version_t){16, 7, 16}) == 1);
    assert(oneios_os_version_is_compatible_c("garbage", (oneios_os_version_t){16, 7, 16}) == 1);
    assert(oneios_os_version_is_compatible_c("16.7.16", (oneios_os_version_t){16, 7, 16}) == 1);
    assert(oneios_os_version_is_compatible_c("16.7.17", (oneios_os_version_t){16, 7, 16}) == 0);
    assert(oneios_os_version_is_compatible_c("17.0", (oneios_os_version_t){16, 7, 16}) == 0);
    assert(oneios_os_version_is_compatible_c("12.0", (oneios_os_version_t){16, 7, 16}) == 1);
}

static void test_store_download_decisions(void)
{
    // failureType=5002 is the only transient, retried failure redfin retries.
    assert(oneios_store_failure_type_is_transient_c("5002") == 1);
    assert(oneios_store_failure_type_is_transient_c("9610") == 0);
    assert(oneios_store_failure_type_is_transient_c("50021") == 0);
    assert(oneios_store_failure_type_is_transient_c(NULL) == 0);

    // STDQ auto-download retries empty failureType, 9610, and transient 5002, but aborts on fatal failures.
    assert(oneios_store_stdq_auto_download_should_retry_c(NULL) == 1);
    assert(oneios_store_stdq_auto_download_should_retry_c("") == 1);
    assert(oneios_store_stdq_auto_download_should_retry_c("9610") == 1);
    assert(oneios_store_stdq_auto_download_should_retry_c("5002") == 1);
    assert(oneios_store_stdq_auto_download_should_retry_c("2002") == 0);
    assert(oneios_store_stdq_auto_download_should_retry_c("3027") == 0);

    // STDRDL buyProduct -> volumeStoreDownloadProduct needs buyProduct in the path, STDRDL
    // pricing, and both salableAdamId and guid in the body.
    assert(oneios_store_should_rewrite_stdrdl_c("/WebObjects/MZBuy.woa/wa/buyProduct", "STDRDL", "517661419",
                                                "0F1B5EA4-6D9A") == 1);
    assert(oneios_store_should_rewrite_stdrdl_c("/WebObjects/MZBuy.woa/wa/buyProduct", "STDQ", "517661419",
                                                "0F1B5EA4-6D9A") == 0);
    assert(oneios_store_should_rewrite_stdrdl_c("/WebObjects/MZBuy.woa/wa/buyProduct", "STDRDL", "",
                                                "0F1B5EA4-6D9A") == 0);
    assert(oneios_store_should_rewrite_stdrdl_c("/WebObjects/MZBuy.woa/wa/buyProduct", "STDRDL", "517661419", "") ==
           0);
    assert(oneios_store_should_rewrite_stdrdl_c("/WebObjects/MZBuy.woa/wa/buyProduct", "STDRDL", "517661419",
                                                NULL) == 0);
    assert(oneios_store_should_rewrite_stdrdl_c("/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct", "STDRDL",
                                                "517661419", "0F1B5EA4-6D9A") == 0);
    assert(oneios_store_should_rewrite_stdrdl_c(NULL, "STDRDL", "517661419", "0F1B5EA4-6D9A") == 0);

    // iOS 27.3 asks for an owned app at confirmBuy, not at buyProduct.
    assert(oneios_store_should_rewrite_stdrdl_c("/buy/v1/confirmBuy", "STDRDL", "517661419", "0F1B5EA4-6D9A") == 1);
    assert(oneios_store_should_rewrite_stdrdl_c("/buy/v1/confirmBuy", "STDQ", "517661419", "0F1B5EA4-6D9A") == 0);

    assert(oneios_store_pod_c("a=1; itspod=55; b=2") == 55);
    assert(oneios_store_pod_c("itspod=7") == 7);
    assert(oneios_store_pod_c("xitspod=9; b=2") == 0);
    assert(oneios_store_pod_c("itspod=evil.example") == 0);
    assert(oneios_store_pod_c(NULL) == 0);

    // Redirected post-auth purchase POST (e.g. failureType=2034 MZCommerce.ExpiredPasswordToken
    // -> DirectAction/accountSummary carrying salableAdamId + pricingParameters=STDQ).
    const char *acct_summary =
        "/WebObjects/MZFinance.woa/wa/com.apple.jingle.app.finance.DirectAction/accountSummary";
    assert(oneios_store_is_buy_request_c("p44-buy.itunes.apple.com", "/WebObjects/MZFinance.woa/wa/buyProduct", 0, 0) ==
           1);
    assert(oneios_store_is_buy_request_c("p44-buy.itunes.apple.com", acct_summary, 1, 1) == 1);
    assert(oneios_store_is_buy_request_c("buy.itunes.apple.com", acct_summary, 1, 1) == 1);
    assert(oneios_store_is_buy_request_c("p44-buy.itunes.apple.com", acct_summary, 1, 0) == 0);
    assert(oneios_store_is_buy_request_c("p44-buy.itunes.apple.com", acct_summary, 0, 1) == 0);
    assert(oneios_store_is_buy_request_c("pd.itunes.apple.com", acct_summary, 1, 1) == 0);
    assert(oneios_store_is_buy_request_c("p44-buy.itunes.apple.com", "/WebObjects/Other.woa/wa/summary", 1, 1) == 0);
    assert(oneios_store_should_rewrite_stdrdl_ex_c("p44-buy.itunes.apple.com", acct_summary, "STDRDL", "835599320",
                                                   "0F1B5EA46D9A") == 1);
    assert(oneios_store_should_rewrite_stdrdl_ex_c("p44-buy.itunes.apple.com", acct_summary, "STDQ", "835599320",
                                                   "0F1B5EA46D9A") == 0);

    // Non-STDRDL post-auth purchase redirects (e.g. failureType=2034 -> DirectAction/accountSummary
    // carrying salableAdamId + STDQ) must rewrite back to /WebObjects/MZFinance.woa/wa/buyProduct.
    assert(oneios_store_should_rewrite_post_auth_buy_c("p44-buy.itunes.apple.com", acct_summary, "STDQ", "835599320",
                                                       0) == 1);
    assert(oneios_store_should_rewrite_post_auth_buy_c("buy.itunes.apple.com", acct_summary, "STDQ", "835599320", 0) ==
           1);
    assert(oneios_store_should_rewrite_post_auth_buy_c("p44-buy.itunes.apple.com",
                                                       "/WebObjects/MZFinance.woa/wa/buyProduct", "STDQ", "835599320",
                                                       0) == 0);
    assert(oneios_store_should_rewrite_post_auth_buy_c(
               "p44-buy.itunes.apple.com", "/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct", "STDQ",
               "835599320", 0) == 0);
    assert(oneios_store_should_rewrite_post_auth_buy_c("p44-buy.itunes.apple.com", acct_summary, "STDRDL", "835599320",
                                                       0) == 0);
    assert(oneios_store_should_rewrite_post_auth_buy_c("p44-buy.itunes.apple.com", acct_summary, "STDQ", "835599320",
                                                       1) == 0);
    assert(oneios_store_should_rewrite_post_auth_buy_c("p44-buy.itunes.apple.com", acct_summary, "", "835599320", 0) ==
           0);
    assert(oneios_store_should_rewrite_post_auth_buy_c("p44-buy.itunes.apple.com", acct_summary, "STDQ", "", 0) == 0);
    assert(oneios_store_should_rewrite_post_auth_buy_c("p44-buy.itunes.apple.com",
                                                       "/WebObjects/MZFinance.woa/wa/signupWizard", "STDQ", "835599320",
                                                       0) == 0);
    assert(oneios_store_should_rewrite_post_auth_buy_c("pd.itunes.apple.com", acct_summary, "STDQ", "835599320", 0) ==
           0);

    // One-tap STDQ auto-download: purchase answered status=0, no dialog, no failure, empty
    // songList, and the pricing parameters name the free app (empty or STDQ).
    assert(oneios_store_should_auto_download_stdq_c(0, 1, 0, 0, 0, "STDQ") == 1);
    assert(oneios_store_should_auto_download_stdq_c(0, 1, 0, 0, 0, NULL) == 1);
    assert(oneios_store_should_auto_download_stdq_c(0, 1, 0, 0, 0, "") == 1);
    assert(oneios_store_should_auto_download_stdq_c(0, 1, 0, 0, 0, "STDRDL") == 0);
    assert(oneios_store_should_auto_download_stdq_c(1, 1, 0, 0, 0, "STDQ") == 0);
    assert(oneios_store_should_auto_download_stdq_c(0, 0, 0, 0, 0, "STDQ") == 0);
    assert(oneios_store_should_auto_download_stdq_c(0, 1, 1, 0, 0, "STDQ") == 0);
    assert(oneios_store_should_auto_download_stdq_c(0, 1, 0, 1, 0, "STDQ") == 0);
    assert(oneios_store_should_auto_download_stdq_c(0, 1, 0, 0, 1, "STDQ") == 0);

    // Adaptive FairPlay status polling and live download progress mapping.
    assert(oneios_fairplay_poll_interval_us_c(0) == 250000u);
    assert(oneios_fairplay_poll_interval_us_c(2999) == 250000u);
    assert(oneios_fairplay_poll_interval_us_c(3000) == 500000u);
    assert(oneios_fairplay_poll_interval_us_c(14999) == 500000u);
    assert(oneios_fairplay_poll_interval_us_c(15000) == 1000000u);

    assert(oneios_fairplay_progress_units_c(0, 0) == 0ULL);
    assert(oneios_fairplay_progress_units_c(0, 1000000ULL) == 10000ULL);        // 1% minimum once queued
    assert(oneios_fairplay_progress_units_c(500000ULL, 1000000ULL) == 460000ULL); // 50% rx -> 46% ring
    assert(oneios_fairplay_progress_units_c(1000000ULL, 1000000ULL) == 920000ULL); // 100% rx -> 92% cap
    assert(oneios_fairplay_progress_units_c(2000000ULL, 1000000ULL) == 920000ULL); // clamped at 92%
}

static void test_absinthe_bag_json(void)
{
    const char *json = kOneiOSAbsintheRequestsJson;
    assert(json != NULL);
    size_t len = strlen(json);
    assert(len > 100 && json[0] == '[' && json[len - 1] == ']');
    // Verify top-level JSON array has exactly 11 rule objects (matching upstream AbsintheBag.h).
    int depth = 0;
    int top_objects = 0;
    int in_string = 0;
    for (size_t i = 0; i < len; ++i) {
        char c = json[i];
        if (in_string) {
            if (c == '\\' && i + 1 < len) {
                ++i;
            } else if (c == '"') {
                in_string = 0;
            }
            continue;
        }
        if (c == '"') {
            in_string = 1;
        } else if (c == '[' || c == '{') {
            if (depth == 1 && c == '{')
                ++top_objects;
            ++depth;
        } else if (c == ']' || c == '}') {
            --depth;
        }
    }
    assert(!in_string && depth == 0);
    assert(top_objects == 11);
    assert(strstr(json, "\"/buyProduct\"") != NULL);
    assert(strstr(json, "X-Apple-I-Client-Time") != NULL);
    assert(strstr(json, "xp_app_install") != NULL);
}

static void test_type_matching(void)
{
    /* BOOL: both encodings Apple's frameworks use. */
    assert(oneios_type_is_bool_c("B") == 1);
    assert(oneios_type_is_bool_c("c") == 1);
    assert(oneios_type_is_bool_c("C") == 0);
    assert(oneios_type_is_bool_c("i") == 0);
    assert(oneios_type_is_bool_c("") == 0);
    assert(oneios_type_is_bool_c(NULL) == 0);

    /* INT: every integer width, signed and unsigned. iOS 27.2.1 (24B156) declares AMSURLSession's signpostID
     * `I` where earlier builds declare `Q`; the check this replaced accepted only q Q l L and made the whole
     * AMSURLSession hook fail with "Unexpected ABI". */
    const char *integers[] = {"c", "C", "s", "S", "i", "I", "l", "L", "q", "Q"};
    for (size_t i = 0; i < sizeof(integers) / sizeof(integers[0]); ++i)
        assert(oneios_type_is_integer_c(integers[i]) == 1);
    assert(oneios_type_is_integer_c("d") == 0);
    assert(oneios_type_is_integer_c("f") == 0);
    assert(oneios_type_is_integer_c("@") == 0);
    assert(oneios_type_is_integer_c("^@") == 0);
    assert(oneios_type_is_integer_c("qq") == 0);
    assert(oneios_type_is_integer_c("") == 0);
    assert(oneios_type_is_integer_c(NULL) == 0);

    /* An object argument: `@`, or a block `@?` (a completion handler, which the hooks pass through). */
    assert(oneios_type_matches_c("@", "@") == 1);
    assert(oneios_type_matches_c("@", "@?") == 1);
    assert(oneios_type_matches_c("@?", "@?") == 1);
    assert(oneios_type_matches_c("@?", "@") == 0);
    assert(oneios_type_matches_c("@", "^@") == 0);
    assert(oneios_type_matches_c("@", "v") == 0);
    assert(oneios_type_matches_c("@", NULL) == 0);

    /* The two keywords. */
    assert(oneios_type_matches_c("BOOL", "B") == 1);
    assert(oneios_type_matches_c("BOOL", "c") == 1);
    assert(oneios_type_matches_c("BOOL", "i") == 0);
    assert(oneios_type_matches_c("INT", "I") == 1);
    assert(oneios_type_matches_c("INT", "i") == 1);
    assert(oneios_type_matches_c("INT", "Q") == 1);
    assert(oneios_type_matches_c("INT", "@") == 0);

    /* Everything else is the encoding itself, byte for byte. */
    assert(oneios_type_matches_c(":", ":") == 1);
    assert(oneios_type_matches_c("^@", "^@") == 1);
    assert(oneios_type_matches_c("d", "d") == 1);
    assert(oneios_type_matches_c("q", "i") == 0);
    assert(oneios_type_matches_c("d", "f") == 0);
    /* `oneway void`, as iOS 27.3 (24C69) declares it: the qualifier is ignored, the type is still checked. */
    assert(oneios_type_matches_c("v", "Vv") == 1);
    assert(oneios_type_matches_c("@", "Vv") == 0);
    assert(oneios_type_matches_c("v", "V") == 0);
    assert(oneios_type_matches_c(NULL, "@") == 0);
    assert(oneios_type_matches_c("@", NULL) == 0);
}

static void test_fp_auto_enroll_gate(void)
{
    const unsigned long long dsid = 1234567890ULL;
    /* Only appstored + loopback + unarmed + positive DSID + X-Token. */
    assert(oneios_fp_should_auto_enroll_c(1, 1, 0, dsid, 1, 0ULL, 0ULL, 1000LL, 0LL));
    assert(!oneios_fp_should_auto_enroll_c(0, 1, 0, dsid, 1, 0ULL, 0ULL, 1000LL, 0LL));
    assert(!oneios_fp_should_auto_enroll_c(1, 0, 0, dsid, 1, 0ULL, 0ULL, 1000LL, 0LL));
    assert(!oneios_fp_should_auto_enroll_c(1, 1, 1, dsid, 1, 0ULL, 0ULL, 1000LL, 0LL));
    assert(!oneios_fp_should_auto_enroll_c(1, 1, 0, 0ULL, 1, 0ULL, 0ULL, 1000LL, 0LL));
    assert(!oneios_fp_should_auto_enroll_c(1, 1, 0, dsid, 0, 0ULL, 0ULL, 1000LL, 0LL));
    /* Latched DSID and the 120 s per-DSID cooldown. */
    assert(!oneios_fp_should_auto_enroll_c(1, 1, 0, dsid, 1, dsid, 0ULL, 1000LL, 0LL));
    assert(!oneios_fp_should_auto_enroll_c(1, 1, 0, dsid, 1, 0ULL, dsid, 1000LL, 1000LL));
    assert(!oneios_fp_should_auto_enroll_c(1, 1, 0, dsid, 1, 0ULL, dsid, 120999LL, 1000LL));
    assert(oneios_fp_should_auto_enroll_c(1, 1, 0, dsid, 1, 0ULL, dsid, 121000LL, 1000LL));
    assert(oneios_fp_should_auto_enroll_c(1, 1, 0, dsid, 1, 0ULL, dsid, 500LL, 1000LL));
    assert(oneios_fp_should_auto_enroll_c(1, 1, 0, dsid + 1ULL, 1, 0ULL, dsid, 1000LL, 1000LL));
    /* Request JSON. */
    char buf[256];
    assert(oneios_fp_auto_enroll_json_c(buf, sizeof buf, dsid, "tok", "11", "143441-1,29"));
    assert(strstr(buf, "\"dsid\":1234567890") != NULL);
    assert(strstr(buf, "\"x_token\":\"tok\"") != NULL);
    assert(strstr(buf, "\"pod\":\"11\"") != NULL);
    assert(strstr(buf, "\"storefront\":\"143441-1,29\"") != NULL);
    assert(oneios_fp_auto_enroll_json_c(buf, sizeof buf, dsid, "tok", NULL, NULL));
    assert(strcmp(buf, "{\"dsid\":1234567890,\"x_token\":\"tok\"}") == 0);
    assert(!oneios_fp_auto_enroll_json_c(buf, 8, dsid, "tok", NULL, NULL));
    assert(!oneios_fp_auto_enroll_json_c(buf, sizeof buf, 0ULL, "tok", NULL, NULL));
    assert(!oneios_fp_auto_enroll_json_c(buf, sizeof buf, dsid, NULL, NULL, NULL));
}

static void test_sapd_retry_and_pat_policy(void)
{
    /* Retry transient NSURLErrorCannotConnectToHost (-1004) up to ONEIOS_SAPD_CONNECT_RETRY_MAX attempts. */
    for (int attempt = 0; attempt < ONEIOS_SAPD_CONNECT_RETRY_MAX - 1; ++attempt)
        assert(oneios_sapd_should_retry_connect_c("NSURLErrorDomain", -1004, attempt) == 1);
    assert(oneios_sapd_should_retry_connect_c("NSURLErrorDomain", -1004, ONEIOS_SAPD_CONNECT_RETRY_MAX - 1) == 0);
    assert(oneios_sapd_should_retry_connect_c("NSURLErrorDomain", -1004, -1) == 0);
    assert(oneios_sapd_should_retry_connect_c("NSURLErrorDomain", -1001, 0) == 0);
    assert(oneios_sapd_should_retry_connect_c("org.oneios.compat.store", -1004, 0) == 0);
    assert(oneios_sapd_should_retry_connect_c(NULL, -1004, 0) == 0);

    /* PAT bypass is enabled by default; ONEIOS_NO_PAT_BYPASS=1 opts out. */
    assert(oneios_appleid_pat_bypass_enabled_c(NULL) == 1);
    assert(oneios_appleid_pat_bypass_enabled_c("") == 1);
    assert(oneios_appleid_pat_bypass_enabled_c("0") == 1);
    assert(oneios_appleid_pat_bypass_enabled_c("1") == 0);

    /* SSV/Mescal fails closed by default; ONEIOS_ALLOW_NATIVE_MESCAL_FALLBACK=1 opts into native fallback. */
    assert(oneios_appleid_allow_native_mescal_fallback_c(NULL) == 0);
    assert(oneios_appleid_allow_native_mescal_fallback_c("") == 0);
    assert(oneios_appleid_allow_native_mescal_fallback_c("0") == 0);
    assert(oneios_appleid_allow_native_mescal_fallback_c("1") == 1);

    /* ASDProgress overall unit mapping transitions off 0 immediately and caps at 57% of total_units. */
    assert(oneios_fairplay_overall_progress_units_c(0ULL, 100000000ULL, 1000LL) == 1LL);
    assert(oneios_fairplay_overall_progress_units_c(0ULL, 0ULL, 0LL) == 1LL);
    assert(oneios_fairplay_overall_progress_units_c(50000000ULL, 100000000ULL, 1000LL) == 285LL);
    assert(oneios_fairplay_overall_progress_units_c(100000000ULL, 100000000ULL, 1000LL) == 570LL);
    assert(oneios_fairplay_overall_progress_units_c(200000000ULL, 100000000ULL, 1000LL) == 570LL);
    assert(oneios_fairplay_overall_progress_units_c(1ULL << 60, 1ULL << 61, 1000000000LL) == 285000000LL);
}

int main(void)
{
    test_appleid_roles();
    test_store_session_ua_alignment();
    test_fairplay_helpers();
    test_fp_auto_enroll_gate();
    test_anisette_provider_procs();
    test_signin_compat_procs();
    test_native_store_signin();
    test_gsa_hosts();
    test_icloud_setup_hosts();
    test_store_auth_native();
    test_media_token_jwt_capture();
    test_store_account_wizard();
    test_store_signin_repeat();
    test_store_signin_budget();
    test_akd_aps_token_fast_nil();
    test_gzip_body();
    test_signin_answer_privacy();
    test_fairplay_agent_guard();
    test_keychain_downgrade_actions();
    test_type_matching();
    test_activation_mg_filter();
    test_location_target();
    test_icloud_signing();
    test_store_host_and_headers();
    test_storefront_normalization();
    test_os_version_helpers();
    test_store_download_decisions();
    test_sapd_retry_and_pat_policy();
    test_absinthe_bag_json();
    puts("test_compat_logic: ok");
    return 0;
}
