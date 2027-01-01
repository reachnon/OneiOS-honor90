// SPDX-License-Identifier: MIT
// Vendored from UniXNU/AppleAuthStore@ceacc01 (tests/test_compat_policy.c; SPDX MIT within an
// MPL-2.0 repo); adapted for OneiOS. Builds clean with
// gcc -Wall -Wextra -Werror; wired into kernel/tests/host.sh next to test_compat_logic.
// Host ASan+UBSan unit tests for compat/compat_policy.h:
//   - launchd disabled.plist XML + Apple bplist00 parser (exact keys, last-wins,
//     comments, whitespace, nesting, malformed/truncated fuzz inputs)
//   - rw_fp_daemons_effective_present() read-only APFS truth table
//   - AppleAuthStoreCompat process role classifiers (fp_guard_only, icloud_kc_only,
//     store_proc, needs_kc_compat)
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../compat_policy.h"
#include "../OneiOSLoopback.h"

/* Minimal bplist00 encoder for deterministic host testing (ASCII or UTF-16BE keys -> bool) */
static size_t
build_test_bplist(uint8_t *out, size_t cap,
    const char *const *keys, const bool *vals, const bool *utf16, size_t n,
    size_t off_size, size_t ref_size)
{
	assert(cap >= 512u && n <= 16u);
	assert(off_size == 1u || off_size == 2u);
	assert(ref_size == 1u || ref_size == 2u);

	size_t pos = 0u;
	memcpy(out + pos, "bplist00", 8u);
	pos += 8u;

	size_t offsets[64];
	size_t num_objs = 1u + 2u * n;
	assert(num_objs <= 64u);

	/* Object 0: top-level dictionary (0xD0 | n) */
	offsets[0] = pos;
	assert(n < 15u);
	out[pos++] = (uint8_t)(0xd0u | (uint8_t)n);
	for (size_t i = 0u; i < n; i++) {
		uint64_t ref = 1ULL + i;
		if (ref_size == 1u) {
			out[pos++] = (uint8_t)ref;
		} else {
			out[pos++] = (uint8_t)(ref >> 8);
			out[pos++] = (uint8_t)(ref & 0xffu);
		}
	}
	for (size_t i = 0u; i < n; i++) {
		uint64_t ref = 1ULL + n + i;
		if (ref_size == 1u) {
			out[pos++] = (uint8_t)ref;
		} else {
			out[pos++] = (uint8_t)(ref >> 8);
			out[pos++] = (uint8_t)(ref & 0xffu);
		}
	}

	/* Objects 1..n: keys (ASCII 0x50 or UTF-16BE 0x60) */
	for (size_t i = 0u; i < n; i++) {
		offsets[1u + i] = pos;
		size_t klen = strlen(keys[i]);
		uint8_t base = (utf16 != NULL && utf16[i]) ? 0x60u : 0x50u;
		if (klen < 15u) {
			out[pos++] = (uint8_t)(base | (uint8_t)klen);
		} else {
			out[pos++] = (uint8_t)(base | 0x0fu);
			out[pos++] = 0x10u; /* 1-byte int */
			out[pos++] = (uint8_t)klen;
		}
		if (base == 0x50u) {
			memcpy(out + pos, keys[i], klen);
			pos += klen;
		} else {
			for (size_t j = 0u; j < klen; j++) {
				out[pos++] = 0u;
				out[pos++] = (uint8_t)keys[i][j];
			}
		}
	}

	/* Objects (1+n)..(2n): booleans (0x08 false, 0x09 true) */
	for (size_t i = 0u; i < n; i++) {
		offsets[1u + n + i] = pos;
		out[pos++] = vals[i] ? 0x09u : 0x08u;
	}

	size_t off_table_off = pos;
	for (size_t i = 0u; i < num_objs; i++) {
		if (off_size == 1u) {
			assert(offsets[i] < 256u);
			out[pos++] = (uint8_t)offsets[i];
		} else {
			out[pos++] = (uint8_t)(offsets[i] >> 8);
			out[pos++] = (uint8_t)(offsets[i] & 0xffu);
		}
	}

	/* 32-byte trailer */
	memset(out + pos, 0, 32u);
	out[pos + 6u] = (uint8_t)off_size;
	out[pos + 7u] = (uint8_t)ref_size;
	for (unsigned b = 0u; b < 8u; b++) {
		out[pos + 8u + b] = (uint8_t)(((uint64_t)num_objs >> (56u - 8u * b)) & 0xffu);
		out[pos + 16u + b] = 0u; /* topObject = 0 */
		out[pos + 24u + b] = (uint8_t)(((uint64_t)off_table_off >> (56u - 8u * b)) & 0xffu);
	}
	pos += 32u;
	assert(pos <= cap);
	return pos;
}

static void
test_disabled_plist_xml(void)
{
	/* Exact compact single-line XML written by BootWatchdogPolicy.c */
	const char *compact_xml =
	    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
	    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
	    "<plist version=\"1.0\"><dict>"
	    "<key>com.apple.watchdogd</key><true/>"
	    "<key>com.apple.fairplayd.A2</key><true/>"
	    "<key>com.apple.fairplayd.H2</key><true/>"
	    "<key>com.apple.CommCenter</key><false/>"
	    "</dict></plist>\n";

	assert(rw_launchd_disabled_plist_label_state(
	    (const uint8_t *)compact_xml, strlen(compact_xml), "com.apple.fairplayd.H2") == 1);
	assert(rw_launchd_disabled_plist_label_state(
	    (const uint8_t *)compact_xml, strlen(compact_xml), "com.apple.fairplayd.A2") == 1);
	assert(rw_launchd_disabled_plist_label_state(
	    (const uint8_t *)compact_xml, strlen(compact_xml), "com.apple.CommCenter") == 0);
	/* Exact match only: prefix/suffix must not collide */
	assert(rw_launchd_disabled_plist_label_state(
	    (const uint8_t *)compact_xml, strlen(compact_xml), "com.apple.fairplayd") == -1);
	assert(rw_launchd_disabled_plist_label_state(
	    (const uint8_t *)compact_xml, strlen(compact_xml), "com.apple.fairplayd.H2.dev") == -1);

	/* Pretty-printed multi-line XML with comments, spaces before />, nested dict, and last-wins override */
	const char *pretty_xml =
	    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
	    "<plist version=\"1.0\">\n"
	    "<dict>\n"
	    "  <!-- nested dict must be ignored -->\n"
	    "  <key>nested</key>\n"
	    "  <dict>\n"
	    "    <key>com.apple.fairplayd</key>\n"
	    "    <true />\n"
	    "  </dict>\n"
	    "  <key>com.apple.fairplayd.H2</key>\n"
	    "  <!-- override test -->\n"
	    "  <true />\n"
	    "  <key>com.apple.fairplayd.A2</key>\n"
	    "  <true></true>\n"
	    "  <key>com.apple.fairplayd.H2</key>\n"
	    "  <false></false>\n"
	    "</dict>\n"
	    "</plist>\n";

	assert(rw_launchd_disabled_plist_label_state(
	    (const uint8_t *)pretty_xml, strlen(pretty_xml), "com.apple.fairplayd") == -1);
	assert(rw_launchd_disabled_plist_label_state(
	    (const uint8_t *)pretty_xml, strlen(pretty_xml), "com.apple.fairplayd.A2") == 1);
	assert(rw_launchd_disabled_plist_label_state(
	    (const uint8_t *)pretty_xml, strlen(pretty_xml), "com.apple.fairplayd.H2") == 0);

	/* Self-closing empty dict & malformed/truncated XML must fail closed without OOB reads */
	const char *empty_dict = "<plist version=\"1.0\"><dict/></plist>";
	assert(rw_launchd_disabled_plist_label_state(
	    (const uint8_t *)empty_dict, strlen(empty_dict), "com.apple.fairplayd.H2") == -1);

	const char *trunc_xml = "<dict><key>com.apple.fairplayd.H2</key><tru";
	assert(rw_launchd_disabled_plist_label_state(
	    (const uint8_t *)trunc_xml, strlen(trunc_xml), "com.apple.fairplayd.H2") == -1);

	const char *unclosed_comment = "<dict><!-- <key>com.apple.fairplayd.H2</key><true/>";
	assert(rw_launchd_disabled_plist_label_state(
	    (const uint8_t *)unclosed_comment, strlen(unclosed_comment), "com.apple.fairplayd.H2") == -1);
}

static void
test_disabled_plist_bplist(void)
{
	const char *const keys[] = {
		"com.apple.fairplayd.H2",
		"com.apple.fairplayd.A2",
		"com.apple.fairplayd",
		"com.apple.fairplayd.H2", /* duplicate -> last wins (false) */
	};
	const bool vals[] = { true, true, false, false };
	const bool utf16[] = { false, true, false, false };

	uint8_t bbuf[1024];
	size_t blen = build_test_bplist(bbuf, sizeof(bbuf), keys, vals, utf16, 4u, 2u, 2u);
	assert(rw_launchd_disabled_plist_label_state(bbuf, blen, "com.apple.fairplayd.H2") == 0);
	assert(rw_launchd_disabled_plist_label_state(bbuf, blen, "com.apple.fairplayd.A2") == 1);
	assert(rw_launchd_disabled_plist_label_state(bbuf, blen, "com.apple.fairplayd") == 0);
	assert(rw_launchd_disabled_plist_label_state(bbuf, blen, "com.apple.fairplayd.H2.dev") == -1);

	/* 1-byte offset/ref size encoding */
	const char *const keys1[] = { "com.apple.fairplayd.H2", "com.apple.fairplayd.A2" };
	const bool vals1[] = { true, true };
	size_t blen1 = build_test_bplist(bbuf, sizeof(bbuf), keys1, vals1, NULL, 2u, 1u, 1u);
	assert(rw_launchd_disabled_plist_label_state(bbuf, blen1, "com.apple.fairplayd.H2") == 1);
	assert(rw_launchd_disabled_plist_label_state(bbuf, blen1, "com.apple.fairplayd.A2") == 1);

	/* Truncated / corrupted bplist trailers must fail closed with zero ASan/UBSan hits */
	for (size_t cut = 0u; cut < blen1; cut++) {
		int rc = rw_launchd_disabled_plist_label_state(bbuf, cut, "com.apple.fairplayd.H2");
		assert(rc == -1);
	}
	uint8_t bad_tr[64];
	memset(bad_tr, 0, sizeof(bad_tr));
	memcpy(bad_tr, "bplist00", 8u);
	bad_tr[sizeof(bad_tr) - 32u + 6u] = 3u; /* invalid off_size */
	bad_tr[sizeof(bad_tr) - 32u + 7u] = 1u;
	assert(rw_launchd_disabled_plist_label_state(bad_tr, sizeof(bad_tr), "com.apple.fairplayd.H2") == -1);
}

static void
test_fp_daemon_effective_presence(void)
{
	static const char *const k_labels[4] = {
		"com.apple.fairplayd.H2",
		"com.apple.fairplayd.A2",
		"com.apple.fairplayd",
		"com.apple.fairplayd.H2.dev",
	};
	const char *both_disabled_xml =
	    "<plist version=\"1.0\"><dict>"
	    "<key>com.apple.fairplayd.H2</key><true/>"
	    "<key>com.apple.fairplayd.A2</key><true/>"
	    "</dict></plist>";

	/* 1. No plists on disk -> false */
	const bool none_exist[4] = { false, false, false, false };
	assert(!rw_fp_daemons_effective_present(none_exist, k_labels, 4u, NULL, 0u));

	/* 2. H2 + A2 exist on sealed APFS, BOTH disabled in disabled.plist -> false (IPC hooks activate!) */
	const bool h2_a2_exist[4] = { true, true, false, false };
	assert(!rw_fp_daemons_effective_present(
	    h2_a2_exist, k_labels, 4u,
	    (const uint8_t *)both_disabled_xml, strlen(both_disabled_xml)));

	/* 3. Same via binary plist (bplist00) -> false */
	const char *const bkeys[] = { "com.apple.fairplayd.H2", "com.apple.fairplayd.A2" };
	const bool bvals[] = { true, true };
	uint8_t bbuf[512];
	size_t blen = build_test_bplist(bbuf, sizeof(bbuf), bkeys, bvals, NULL, 2u, 1u, 1u);
	assert(!rw_fp_daemons_effective_present(h2_a2_exist, k_labels, 4u, bbuf, blen));

	/* 4. H2 disabled, but A2 present and NOT disabled -> true (active daemon) */
	const char *only_h2_disabled =
	    "<plist version=\"1.0\"><dict><key>com.apple.fairplayd.H2</key><true/></dict></plist>";
	assert(rw_fp_daemons_effective_present(
	    h2_a2_exist, k_labels, 4u,
	    (const uint8_t *)only_h2_disabled, strlen(only_h2_disabled)));

	/* 5. H2 explicitly re-enabled (<false/>) -> true */
	const char *h2_enabled =
	    "<plist version=\"1.0\"><dict>"
	    "<key>com.apple.fairplayd.H2</key><false/>"
	    "<key>com.apple.fairplayd.A2</key><true/>"
	    "</dict></plist>";
	assert(rw_fp_daemons_effective_present(
	    h2_a2_exist, k_labels, 4u,
	    (const uint8_t *)h2_enabled, strlen(h2_enabled)));

	/* 6. disabled.plist missing -> conservative fallback (true when plist exists) */
	assert(rw_fp_daemons_effective_present(h2_a2_exist, k_labels, 4u, NULL, 0u));
}

static void
test_fp_hw_probe_and_availability(void)
{
	/* IOKit hardware SEP + FairPlayIOKit tri-state classification */
	/* 1. Real Apple SEP hardware: IOResources + AppleSEPManager + FairPlayIOKit present */
	assert(rw_fp_classify_hw_iokit(1, 1, 1) == RW_FP_HW_PROBE_PRESENT);

	/* 2. UniXNU non-SEP board: IOResources present, AppleSEPManager absent */
	assert(rw_fp_classify_hw_iokit(1, 0, 0) == RW_FP_HW_PROBE_ABSENT);
	assert(rw_fp_classify_hw_iokit(1, 0, 1) == RW_FP_HW_PROBE_ABSENT);

	/* 3. Board with stub AppleSEPManager but no FairPlayIOKit kext -> still non-SEP */
	assert(rw_fp_classify_hw_iokit(1, 1, 0) == RW_FP_HW_PROBE_ABSENT);

	/* 4. Unreachable IOKit (IOResources == 0) or lookup errors (-1) -> indeterminate */
	assert(rw_fp_classify_hw_iokit(0, 0, 0) == RW_FP_HW_PROBE_INDETERMINATE);
	assert(rw_fp_classify_hw_iokit(-1, 0, 0) == RW_FP_HW_PROBE_INDETERMINATE);
	assert(rw_fp_classify_hw_iokit(1, -1, 0) == RW_FP_HW_PROBE_INDETERMINATE);
	assert(rw_fp_classify_hw_iokit(1, 1, -1) == RW_FP_HW_PROBE_INDETERMINATE);

	/* Top-level native FairPlay availability truth table */
	/* A. Non-SEP board with unixnu-fp-pager=0 (env unset/"0"), no /dev/unixnu_fp,
	 *    and fairplayd.H2 NOT listed in disabled.plist (disabled via kernel launch policy):
	 *    must return false so install_fp_ipc_hooks() stays active! */
	assert(!rw_fp_native_daemon_available(NULL, RW_FP_HW_PROBE_ABSENT, false, true));
	assert(!rw_fp_native_daemon_available("0", RW_FP_HW_PROBE_ABSENT, false, true));
	assert(!rw_fp_native_daemon_available("", RW_FP_HW_PROBE_ABSENT, false, true));

	/* B. Explicit UNIXNU_FP_INTERPOSE=1 short-circuits regardless of hardware/plist */
	assert(!rw_fp_native_daemon_available("1", RW_FP_HW_PROBE_PRESENT, false, true));
	assert(!rw_fp_native_daemon_available("1", RW_FP_HW_PROBE_INDETERMINATE, false, true));

	/* C. /dev/unixnu_fp present short-circuits even when IOKit is indeterminate or present */
	assert(!rw_fp_native_daemon_available(NULL, RW_FP_HW_PROBE_INDETERMINATE, true, true));
	assert(!rw_fp_native_daemon_available("0", RW_FP_HW_PROBE_PRESENT, true, true));

	/* D. Genuine Apple SEP hardware: no UNIXNU_FP_INTERPOSE, no /dev/unixnu_fp,
	 *    AppleSEPManager + FairPlayIOKit present -> defers to plist/disabled.plist */
	assert(rw_fp_native_daemon_available(NULL, RW_FP_HW_PROBE_PRESENT, false, true));
	assert(rw_fp_native_daemon_available("0", RW_FP_HW_PROBE_PRESENT, false, true));
	assert(!rw_fp_native_daemon_available(NULL, RW_FP_HW_PROBE_PRESENT, false, false));

	/* E. Indeterminate IOKit without env or /dev/unixnu_fp -> conservative plist fallback */
	assert(rw_fp_native_daemon_available(NULL, RW_FP_HW_PROBE_INDETERMINATE, false, true));
	assert(!rw_fp_native_daemon_available(NULL, RW_FP_HW_PROBE_INDETERMINATE, false, false));
}

static void
test_role_classifiers(void)
{
	/* FairPlay guard-only roster (5 original + 7 Apple Music / Media / Store daemons) */
	static const char *const k_fp_guard[] = {
		"itunescloudd",
		"amsondevicestoraged",
		"adprivacyd",
		"promotedcontentd",
		"absd",
		"Music",
		"MobileStore",
		"Podcasts",
		"musicd",
		"atc",
		"videosubscriptionsd",
		"askpermissiond",
		"Spotlight",
		"managedappdistributiond",
		"CategoriesService",
		"SeymourMetricsService",
		"clipserviced",
		"appstorecomponentsd",
		"AppStoreWidgetsExtension",
		"ProductPageExtension",
	};
	for (size_t i = 0u; i < sizeof(k_fp_guard) / sizeof(k_fp_guard[0]); i++) {
		assert(rw_proc_is_fp_guard_only(k_fp_guard[i]));
		assert(!rw_proc_is_store_proc(k_fp_guard[i]));
		assert(!rw_proc_is_icloud_kc_only(k_fp_guard[i]));
	}

	/* Store processes */
	static const char *const k_store[] = {
		"AppStore",
		"accountsd",
		"appstored",
		"amsaccountsd",
		"amsengagementd",
		"storekitd",
		"jetpackassetd",
		"itunesstored",
	};
	for (size_t i = 0u; i < sizeof(k_store) / sizeof(k_store[0]); i++) {
		assert(rw_proc_is_store_proc(k_store[i]));
		assert(!rw_proc_is_fp_guard_only(k_store[i]));
	}

	/* Passwords gets Keychain akpu->cku compat via icloud_kc_only (zero Store/Mescal/FP overhead) */
	assert(rw_proc_is_icloud_kc_only("Passwords"));
	assert(rw_proc_needs_kc_compat("Passwords"));
	assert(!rw_proc_is_store_proc("Passwords"));
	assert(!rw_proc_is_fp_guard_only("Passwords"));

	/* Existing iCloud & auth keychain processes preserved */
	assert(rw_proc_is_icloud_kc_only("cloudd"));
	assert(rw_proc_needs_kc_compat("cloudd"));
	assert(rw_proc_needs_kc_compat("akd"));
	assert(rw_proc_needs_kc_compat("Preferences"));
	assert(rw_proc_needs_kc_compat("AppStore"));
	assert(!rw_proc_needs_kc_compat("jetpackassetd"));
	assert(!rw_proc_needs_kc_compat("Music"));
	assert(!rw_proc_needs_kc_compat("MobileStore"));
	assert(!rw_proc_needs_kc_compat("Podcasts"));
	assert(!rw_proc_needs_kc_compat("managedappdistributiond"));
	assert(!rw_proc_needs_kc_compat("CategoriesService"));
	assert(!rw_proc_needs_kc_compat("SeymourMetricsService"));
	assert(!rw_proc_needs_kc_compat("clipserviced"));
	assert(!rw_proc_needs_kc_compat("appstorecomponentsd"));
	assert(!rw_proc_needs_kc_compat("AppStoreWidgetsExtension"));
	assert(!rw_proc_needs_kc_compat("ProductPageExtension"));

	/* Null/empty/unrelated safety */
	assert(!rw_proc_is_fp_guard_only(NULL));
	assert(!rw_proc_is_fp_guard_only(""));
	assert(!rw_proc_is_fp_guard_only("SpringBoard"));
	assert(!rw_proc_is_store_proc(NULL));
	assert(!rw_proc_is_store_proc(""));
	assert(!rw_proc_is_icloud_kc_only(NULL));
	assert(!rw_proc_needs_kc_compat(NULL));
	assert(!rw_proc_needs_kc_compat("SpringBoard"));
}

static void
test_appstore_sandbox_token_and_main_thread_policies(void)
{
	/* Anisette URL Seatbelt EPERM/EACCES fallback */
	assert(rw_anisette_open_err_uses_default(ENOENT));
	assert(rw_anisette_open_err_uses_default(EPERM));
	assert(rw_anisette_open_err_uses_default(EACCES));
	assert(!rw_anisette_open_err_uses_default(ELOOP));
	assert(!rw_anisette_open_err_uses_default(EISDIR));
	assert(!rw_anisette_open_err_uses_default(EIO));
	assert(!rw_anisette_open_err_uses_default(0));

	/* Media token JWT validation & fake-token poisoning rejection */
	const char *fake = "redwood-media-token";
	assert(rw_media_token_is_poisoned_fake(fake, strlen(fake)));
	assert(!rw_media_token_is_valid_jwt(fake, strlen(fake)));

	const char *good_jwt =
	    "eyJhbGciOiJFUzI1NiIsImtpZCI6IkFCQ0QxMjM0In0."
	    "eyJpc3MiOiJhcHBsZSIsImV4cCI6MTkwMDAwMDAwMH0."
	    "abcdefghijklmnopqrstuvwxyz0123456789-_ABCDEF";
	assert(!rw_media_token_is_poisoned_fake(good_jwt, strlen(good_jwt)));
	assert(rw_media_token_is_valid_jwt(good_jwt, strlen(good_jwt)));

	/* Reject non-JWT strings, error messages, spaces, wrong dot count, short segments */
	const char *err_msg = "Unauthorized request missing valid authentication token";
	assert(!rw_media_token_is_valid_jwt(err_msg, strlen(err_msg)));
	const char *two_seg = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJhcHBsZSIsImV4cCI6MTIzfQ";
	assert(!rw_media_token_is_valid_jwt(two_seg, strlen(two_seg)));
	const char *four_seg = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJhcHBsZSJ9.abcdefghijkl.mnopqrstuvwx";
	assert(!rw_media_token_is_valid_jwt(four_seg, strlen(four_seg)));
	const char *bad_prefix = "abcJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJhcHBsZSJ9.abcdefghijklmnopqrstuvwxyz";
	assert(!rw_media_token_is_valid_jwt(bad_prefix, strlen(bad_prefix)));
	const char *short_sig = "eyJhbGciOiJFUzI1NiIsImtpZCI6IjEifQ.eyJpc3MiOiJhcHBsZSJ9.abc";
	assert(!rw_media_token_is_valid_jwt(short_sig, strlen(short_sig)));
	assert(!rw_media_token_is_valid_jwt(NULL, 0u));

	/* Main-thread NSURLSession ban + bounded loopback timeout */
	assert(!rw_sync_http_allow_nsurlsession(true));
	assert(rw_sync_http_allow_nsurlsession(false));
	assert(rw_sync_http_loopback_timeout_ms(18LL, true) == 250LL);
	assert(rw_sync_http_loopback_timeout_ms(18LL, false) == 15000LL);
	assert(rw_sync_http_loopback_timeout_ms(4LL, false) == 4000LL);
	assert(rw_sync_http_loopback_timeout_ms(0LL, false) == 0LL);

	/* Dead port 8099 sapd backoff bounds */
	int64_t base_ms = 0LL, max_ms = 0LL;
	rw_sapd_backoff_bounds_ms(ECONNREFUSED, &base_ms, &max_ms);
	assert(base_ms == 30000LL && max_ms == 120000LL);
	rw_sapd_backoff_bounds_ms(EPERM, &base_ms, &max_ms);
	assert(base_ms == 30000LL && max_ms == 120000LL);
	rw_sapd_backoff_bounds_ms(ETIMEDOUT, &base_ms, &max_ms);
	assert(base_ms == 3000LL && max_ms == 30000LL);

	/* Late-hook completion for AppStore + existing daemons */
	assert(rw_store_should_register_late_hooks_v23(
	    false, false, false, false, true, false, false, false, false, false));
	assert(!rw_store_should_register_late_hooks_v23(
	    false, false, false, false, true, false, false, false, false, true));
	assert(!rw_store_should_register_late_hooks_v23(
	    false, false, false, true, false, false, false, false, true, false));
	assert(!rw_store_should_register_late_hooks_v23(
	    false, true, false, false, false, false, true, false, false, false));

	/* Blocking socket timeout helpers (zero-poll Autobox compatibility) */
	long tv_sec = -1;
	int tv_usec = -1;
	rw_sock_timeval_from_ms(0LL, &tv_sec, &tv_usec);
	assert(tv_sec == 0 && tv_usec == 1000);
	rw_sock_timeval_from_ms(-50LL, &tv_sec, &tv_usec);
	assert(tv_sec == 0 && tv_usec == 1000);
	rw_sock_timeval_from_ms(250LL, &tv_sec, &tv_usec);
	assert(tv_sec == 0 && tv_usec == 250000);
	rw_sock_timeval_from_ms(1500LL, &tv_sec, &tv_usec);
	assert(tv_sec == 1 && tv_usec == 500000);
	rw_sock_timeval_from_ms(999999LL, &tv_sec, &tv_usec);
	assert(tv_sec == 300 && tv_usec == 0);

	assert(rw_loopback_connect_timeout_sec(0LL) == 1);
	assert(rw_loopback_connect_timeout_sec(80LL) == 1);
	assert(rw_loopback_connect_timeout_sec(1000LL) == 1);
	assert(rw_loopback_connect_timeout_sec(1500LL) == 2);
	assert(rw_loopback_connect_timeout_sec(2000LL) == 2);
	assert(rw_loopback_connect_timeout_sec(60000LL) == 30);
}

static void
test_account_provider_transport(void)
{
	oneios_provider_backoffs_t states = {0};
	const oneios_provider_endpoint_t account = ONEIOS_PROVIDER_ACCOUNT;
	const oneios_provider_endpoint_t store = ONEIOS_PROVIDER_STORE;

	/* A Store 503 must not suppress an account request in the same daemon.
	 * Its successful response must not clear the Store cooldown either. */
	oneios_backoff_record_result(&states, store, 503, 10000);
	assert(oneios_backoff_is_open(&states, store, 10001));
	assert(!oneios_backoff_is_open(&states, account, 10001));
	oneios_backoff_record_result(&states, account, 200, 10002);
	assert(oneios_backoff_is_open(&states, store, 11999));
	assert(!oneios_backoff_is_open(&states, store, 12000));

	/* A transport failure advances only that endpoint's streak. */
	oneios_backoff_record_result(&states, store, 0, 12000);
	oneios_backoff_record_result(&states, account, 0, 12001);
	assert(oneios_backoff_is_open(&states, account, 14000));
	assert(!oneios_backoff_is_open(&states, account, 14001));
	assert(oneios_backoff_is_open(&states, store, 15999));
	assert(!oneios_backoff_is_open(&states, store, 16000));
	oneios_backoff_record_result(&states, account, 503, 16000);
	assert(!oneios_backoff_is_open(&states, store, 16001));
	oneios_backoff_record_result(&states, store, 200, 16002);
	assert(oneios_backoff_is_open(&states, account, 19999));
	assert(!oneios_backoff_is_open(&states, account, 20000));
	oneios_backoff_record_result(&states, account, 200, 20001);
	oneios_backoff_record_result(&states, account, 503, 20002);
	assert(!oneios_backoff_is_open(&states, account, 22002));

	/* A timed-out read has no connect error, even if no HTTP status arrived.
	 * The warm-up retry is off the main thread and consumes the same budget. */
	assert(!oneios_anisette_should_retry_connect(false, 0, 12000));
	assert(!oneios_anisette_should_retry_connect(false, 0, 0));
	assert(!oneios_anisette_should_retry_connect(true, ECONNREFUSED, 250));
	assert(!oneios_anisette_should_retry_connect(false, EACCES, 12000));
	assert(!oneios_anisette_should_retry_connect(false, ETIMEDOUT, 100));
	assert(oneios_anisette_should_retry_connect(false, ECONNREFUSED, 101));
	assert(oneios_anisette_should_retry_connect(false, ETIMEDOUT, 11000));
}

static int64_t test_now_ms;

static int64_t
test_clock_ms(void)
{
	return test_now_ms;
}

/* A bound port without a listener refuses the first connect deterministically.
 * Always run the deadline checks, including on builders that forbid sockets. */
static int
test_signin_listener(uint16_t *port)
{
	int listener = socket(AF_INET, SOCK_STREAM, 0);
	if (listener < 0) {
		assert(errno == EPERM || errno == EACCES || errno == EAFNOSUPPORT);
		puts("sign-in: loopback TCP skipped (IP sockets restricted), testing deadlines only");
		return -1;
	}
	struct sockaddr_in addr = {0};
#ifdef __APPLE__
	addr.sin_len = sizeof(addr);
#endif
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == 0);
	socklen_t addr_len = sizeof(addr);
	assert(getsockname(listener, (struct sockaddr *)&addr, &addr_len) == 0);
	*port = ntohs(addr.sin_port);
	assert(*port != 0);

	/* A transient refusal consumes part of the background GET's budget.
	 * Starting the listener must not reset that budget on the retry. */
	oneios_loopback_limits_t lookup = oneios_provider_limits(test_clock_ms, false);
	int err = 0;
	assert(oneios_loopback_connect(*port, lookup, &err) == -1);
	assert(err == ECONNREFUSED);
	assert(oneios_anisette_should_retry_connect(false, err, oneios_loopback_remaining_ms(lookup)));
	test_now_ms += ONEIOS_CONNECT_RETRY_MS;
	assert(listen(listener, 1) == 0);
	int retry = oneios_loopback_connect(*port, lookup, &err);
	assert(retry >= 0 && !err && oneios_loopback_remaining_ms(lookup) == 12000 - ONEIOS_CONNECT_RETRY_MS);
	int peer = accept(listener, NULL, NULL);
	assert(peer >= 0);
	close(peer);
	close(retry);
	return listener;
}

/* #639: exercise the shim's socket path after all of the old absolute
 * cutoffs. No provider, account data or wall-clock waits. */
static void
test_signin_loopback(void)
{
	test_now_ms = INT64_C(5000000000);
	uint16_t port = 0;
	int listener = test_signin_listener(&port);
	const int64_t began = test_now_ms;
	const struct {
		oneios_loopback_limits_t limits;
		int total_ms, connect_ms;
		size_t max_body;
		const char *request;
	} cases[] = {
		{oneios_provider_limits(test_clock_ms, true), 250, 80, 65536, "GET /md?dsid=1"},
		{oneios_provider_limits(test_clock_ms, false), 12000, 1000, 65536, "POST /store/start"},
		{oneios_nac_limits(test_clock_ms), 20000, 250, 16384, "POST /nac/sign"},
		{oneios_identity_limits(test_clock_ms), 250, 100, 1024, "GET /identity"},
		{oneios_note_limits(test_clock_ms), 2000, 250, 256, "POST /note"},
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
		oneios_loopback_limits_t limits = cases[i].limits;
		test_now_ms = began;
		assert(limits.connect_ms == cases[i].connect_ms && limits.max_body == cases[i].max_body);
		assert(oneios_loopback_remaining_ms(limits) == cases[i].total_ms);
		test_now_ms += cases[i].total_ms;
		assert(oneios_loopback_remaining_ms(limits) == 0);
		if (listener < 0)
			continue;
		test_now_ms = began + 10;
		int err = 0;
		int fd = oneios_loopback_connect(port, limits, &err);
		assert(fd >= 0 && !err);
		int peer = accept(listener, NULL, NULL);
		assert(peer >= 0);
		oneios_set_sock_timeout_ms(peer, SO_RCVTIMEO, 1000);
		assert(oneios_loopback_remaining_ms(limits) == cases[i].total_ms - 10);
		char request[128], buf[128];
		int n = snprintf(request, sizeof(request), "%s HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
		    cases[i].request);
		assert(n > 0 && (size_t)n < sizeof(request));
		assert(oneios_loopback_send(fd, limits, request, (size_t)n));
		assert(recv(peer, buf, (size_t)n, MSG_WAITALL) == n && memcmp(buf, request, (size_t)n) == 0);
		const char reply[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
		assert(send(peer, reply, sizeof(reply) - 1, 0) == (ssize_t)sizeof(reply) - 1);
		test_now_ms = began + cases[i].total_ms - 100;
		size_t received = 0;
		while (received < sizeof(reply) - 1) {
			ssize_t len = oneios_loopback_recv(fd, limits, buf + received, sizeof(buf) - received);
			assert(len > 0);
			received += (size_t)len;
		}
		long status = 0;
		assert(oneios_http_parse_status_line(buf, received, &status) && status == 200);
		assert(received == sizeof(reply) - 1 && memcmp(buf, reply, received) == 0);
		/* Even queued data cannot renew a spent deadline. */
		assert(send(peer, "!", 1, 0) == 1);
		test_now_ms = began + cases[i].total_ms - 1;
		assert(oneios_loopback_remaining_ms(limits) == 1);
		++test_now_ms;
		assert(!oneios_loopback_send(fd, limits, request, (size_t)n));
		assert(oneios_loopback_recv(fd, limits, buf, 1) == -1);
		err = ECONNREFUSED;
		assert(oneios_loopback_connect(port, limits, &err) == -1 && err == 0);
		close(peer);
		close(fd);
	}
	if (listener >= 0)
		close(listener);
}

static void
test_reprov_cooldown(void)
{
	assert(oneios_anisette_reprov_cooldown_allow(1000LL, 0LL, 15000LL));
	assert(oneios_anisette_reprov_cooldown_allow(1000LL, 5000LL, 15000LL));
	assert(oneios_anisette_reprov_cooldown_allow(1000LL, 900LL, 0LL));
	assert(!oneios_anisette_reprov_cooldown_allow(15999LL, 1000LL, 15000LL));
	assert(oneios_anisette_reprov_cooldown_allow(16000LL, 1000LL, 15000LL));
	assert(oneios_anisette_reprov_cooldown_allow(25000LL, 1000LL, 15000LL));
}

int
main(void)
{
	test_disabled_plist_xml();
	test_disabled_plist_bplist();
	test_fp_daemon_effective_presence();
	test_fp_hw_probe_and_availability();
	test_role_classifiers();
	test_appstore_sandbox_token_and_main_thread_policies();
	test_account_provider_transport();
	test_signin_loopback();
	test_reprov_cooldown();
	puts("PASS: test_compat_policy");
	return 0;
}
