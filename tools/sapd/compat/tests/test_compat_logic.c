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

    // cdpd/cloudd/apsd get keychain-only downgrade (no store/bag/FairPlay), matching the vendored
    // rw_proc_needs_kc_compat roster used by the injected-compat port.
    assert(oneios_appleid_roles_for_process_c("cdpd") == kOneiOSAppleIDRoleKeychain);
    assert(oneios_appleid_roles_for_process_c("cloudd") == kOneiOSAppleIDRoleKeychain);
    assert(oneios_appleid_roles_for_process_c("apsd") == kOneiOSAppleIDRoleKeychain);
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
}

static void test_store_account_wizard(void)
{
    assert(oneios_store_is_account_wizard_c(
        "/WebObjects/MZFinance.woa/wa/com.apple.jingle.app.finance.DirectAction/convertWizard"));
    assert(oneios_store_is_account_wizard_c("/WebObjects/MZFinance.woa/wa/signupWizard"));
    // Purchases go on as the Mac store client.
    assert(!oneios_store_is_account_wizard_c("/WebObjects/MZBuy.woa/wa/buyProduct"));
    assert(!oneios_store_is_account_wizard_c(NULL));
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
}

int main(void)
{
    test_appleid_roles();
    test_anisette_provider_procs();
    test_signin_compat_procs();
    test_native_store_signin();
    test_gsa_hosts();
    test_icloud_setup_hosts();
    test_store_auth_native();
    test_store_account_wizard();
    test_store_signin_repeat();
    test_store_signin_budget();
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
