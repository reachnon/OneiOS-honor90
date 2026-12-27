// SPDX-License-Identifier: MIT
// Vendored from UniXNU/AppleAuthStore@ceacc01 (MPL-2.0); adapted for OneiOS.
// Keep the native sign-in predicate usable by the AMS client without importing the daemon.
#pragma once

#include <stdbool.h>
#include <string.h>

typedef enum {
	RW_AUTH_NATIVE_OFF       = 0,
	RW_AUTH_NATIVE_FAST      = 1,
	RW_AUTH_NATIVE_ITUNES_UA = 2,
} rw_auth_native_mode_t;

static inline int
rw_ascii_tolower(int c)
{
	return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

static inline bool
rw_ascii_streq_ci(const char *a, const char *b)
{
	if (a == NULL || b == NULL) return false;
	while (*a != '\0' && *b != '\0') {
		if (rw_ascii_tolower((unsigned char)*a) != rw_ascii_tolower((unsigned char)*b)) {
			return false;
		}
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static inline rw_auth_native_mode_t
rw_auth_native_should_rewrite(
    bool is_accountsd,
    bool anisette_enabled,
    rw_auth_native_mode_t mode,
    const char *http_method,
    const char *host,
    const char *path)
{
	if (!is_accountsd || !anisette_enabled) return RW_AUTH_NATIVE_OFF;
	if (mode != RW_AUTH_NATIVE_FAST && mode != RW_AUTH_NATIVE_ITUNES_UA) return RW_AUTH_NATIVE_OFF;
	if (http_method == NULL || strcmp(http_method, "POST") != 0) return RW_AUTH_NATIVE_OFF;
	if (!rw_ascii_streq_ci(host, "auth.itunes.apple.com")) return RW_AUTH_NATIVE_OFF;
	if (path == NULL || strcmp(path, "/auth/v1/native") != 0) return RW_AUTH_NATIVE_OFF;
	return mode;
}

/* OneiOS only changes the path on a standard HTTPS origin. Use the encoded host and path
 * so aliases, escaped separators and a second trip through AMS cannot match. */
static inline const char *
oneios_auth_native_path(bool accountsd_compat, bool provider_enabled, const char *method,
    const char *scheme, const char *host, long long port, const char *path, bool has_userinfo_or_fragment)
{
	if (!rw_ascii_streq_ci(scheme, "https") || port != 443 || has_userinfo_or_fragment)
		return NULL;
	if (rw_auth_native_should_rewrite(accountsd_compat, provider_enabled, RW_AUTH_NATIVE_FAST,
	        method, host, path) != RW_AUTH_NATIVE_FAST)
		return NULL;
	return "/auth/v1/native/fast";
}
