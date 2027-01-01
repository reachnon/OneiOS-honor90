/* SPDX-License-Identifier: MIT */
/*
 * Vendored from UniXNU/AppleAuthStore@ceacc01 (anisetted/anisetted_http.h and
 * compat/AppleAuthStoreCompat.mm inline helpers; both SPDX MIT within an MPL-2.0 repo);
 * adapted for OneiOS. These are the client-side pure-C helpers the OneiOS compat shim
 * (tools/sapd/compat/OneiOSAppleID.mm) needs to talk to the on-device Anisette provider
 * oneios-anisetted over loopback without NSURLSession. The daemon side keeps its own copy
 * in userland/anisette/; the two build into separate binaries, so the helpers are
 * duplicated deliberately rather than cross-included.
 *
 * oneios_anisette_http.h -- zero-heap HTTP/1.1 response parsing, loopback URL parsing,
 * Anisette RoutingInfo parsing, a monotonic exponential backoff circuit breaker, and the
 * loopback-only URL policy. Pure C, Foundation-free, host ASan+UBSan testable.
 */
#ifndef ONEIOS_COMPAT_ANISETTE_HTTP_H
#define ONEIOS_COMPAT_ANISETTE_HTTP_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>

#include "compat_policy.h" /* rw_sync_http_allow_nsurlsession and the socket-timeout helpers */

#ifdef __cplusplus
extern "C" {
#endif

#define ONEIOS_ANISETTE_URL_PATH      "/private/var/db/unixnu-auth/anisette_url.txt"
#define ONEIOS_ANISETTE_DEFAULT_RINFO 17106176ULL

/* ============================================================================
 * HTTP/1.1 response parsing (zero heap) -- from anisetted_http.h
 * ============================================================================ */

static inline bool oneios_http_find_hdr_end(const char *buf, size_t len, size_t *hdr_end_out)
{
    if (hdr_end_out != NULL)
        *hdr_end_out = 0u;
    if (buf == NULL || len < 4u)
        return false;
    for (size_t i = 0u; i + 3u < len; i++) {
        if (buf[i] == '\r' && buf[i + 1u] == '\n' && buf[i + 2u] == '\r' && buf[i + 3u] == '\n') {
            if (hdr_end_out != NULL)
                *hdr_end_out = i + 4u;
            return true;
        }
    }
    return false;
}

static inline bool oneios_http_parse_status_line(const char *buf, size_t len, long *code_out)
{
    if (code_out != NULL)
        *code_out = 0L;
    if (buf == NULL || len < 12u)
        return false;
    if (memcmp(buf, "HTTP/1.", 7u) != 0 || (buf[7] != '0' && buf[7] != '1') || buf[8] != ' ')
        return false;
    size_t i = 8u;
    while (i < len && buf[i] == ' ')
        i++;
    if (i + 3u > len)
        return false;
    long code = 0L;
    for (size_t k = 0u; k < 3u; k++) {
        char c = buf[i + k];
        if (c < '0' || c > '9')
            return false;
        code = code * 10L + (long)(c - '0');
    }
    if (i + 3u < len && buf[i + 3u] != ' ' && buf[i + 3u] != '\r' && buf[i + 3u] != '\n')
        return false;
    if (code < 100L || code > 599L)
        return false;
    if (code_out != NULL)
        *code_out = code;
    return true;
}

static inline bool oneios_http_decode_chunked(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap,
                                              size_t *out_len)
{
    if (out_len != NULL)
        *out_len = 0u;
    if (src == NULL || (dst == NULL && dst_cap > 0u))
        return false;
    size_t pos = 0u;
    size_t out_pos = 0u;
    while (pos < src_len) {
        size_t crlf = pos;
        while (crlf + 1u < src_len && !(src[crlf] == '\r' && src[crlf + 1u] == '\n'))
            crlf++;
        if (crlf + 1u >= src_len)
            return false;
        size_t hex_end = pos;
        while (hex_end < crlf && src[hex_end] != ';' && src[hex_end] != ' ' && src[hex_end] != '\t')
            hex_end++;
        if (hex_end == pos || (hex_end - pos) > 8u)
            return false;
        uint64_t csz = 0ULL;
        for (size_t i = pos; i < hex_end; i++) {
            uint8_t c = src[i];
            uint64_t nib = 0ULL;
            if (c >= '0' && c <= '9')
                nib = (uint64_t)(c - '0');
            else if (c >= 'a' && c <= 'f')
                nib = (uint64_t)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                nib = (uint64_t)(c - 'A' + 10);
            else
                return false;
            if (csz > (UINT64_MAX >> 4))
                return false;
            csz = (csz << 4) | nib;
        }
        pos = crlf + 2u;
        if (csz == 0ULL) {
            if (out_len != NULL)
                *out_len = out_pos;
            return true;
        }
        if (csz > (uint64_t)(src_len - pos) || csz > (uint64_t)(dst_cap - out_pos))
            return false;
        if (dst != NULL)
            memcpy(dst + out_pos, src + pos, (size_t)csz);
        out_pos += (size_t)csz;
        pos += (size_t)csz;
        if (pos + 2u > src_len || src[pos] != '\r' || src[pos + 1u] != '\n')
            return false;
        pos += 2u;
    }
    return false;
}

/* ============================================================================
 * Anisette URL / RoutingInfo parsing + loopback policy -- from anisetted_http.h
 * ============================================================================ */

/* Sanitize a one-line http(s):// URL read from anisette_url.txt. "off" / "#..." / blank -> false. */
static inline bool oneios_anisette_sanitize_url(const char *raw, char *out, size_t cap)
{
    if (out != NULL && cap > 0u)
        out[0] = '\0';
    if (raw == NULL || out == NULL || cap < 16u)
        return false;

    const char *s = raw;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
        s++;
    if (*s == '\0' || *s == '#')
        return false;

    size_t len = 0u;
    while (s[len] != '\0' && s[len] != '\r' && s[len] != '\n')
        len++;
    while (len > 0u && (s[len - 1u] == ' ' || s[len - 1u] == '\t'))
        len--;
    if (len == 0u || len >= cap)
        return false;

    if (len == 3u && (s[0] == 'o' || s[0] == 'O') && (s[1] == 'f' || s[1] == 'F') && (s[2] == 'f' || s[2] == 'F'))
        return false;

    bool is_http = (len >= 10u && strncmp(s, "http://", 7u) == 0);
    bool is_https = (len >= 11u && strncmp(s, "https://", 8u) == 0);
    if (!is_http && !is_https)
        return false;

    size_t host_off = is_https ? 8u : 7u;
    if (host_off >= len || s[host_off] == '/' || s[host_off] == ' ')
        return false;

    for (size_t i = 0u; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch <= 0x20u || ch >= 0x7fu)
            return false;
    }

    memcpy(out, s, len);
    out[len] = '\0';
    return true;
}

static inline uint64_t oneios_anisette_parse_rinfo(const char *s)
{
    if (s == NULL || *s == '\0')
        return ONEIOS_ANISETTE_DEFAULT_RINFO;
    while (*s == ' ' || *s == '\t')
        s++;
    if (*s < '0' || *s > '9')
        return ONEIOS_ANISETTE_DEFAULT_RINFO;
    uint64_t val = 0ULL;
    while (*s >= '0' && *s <= '9') {
        uint64_t d = (uint64_t)(*s - '0');
        if (val > (UINT64_MAX - d) / 10ULL)
            return ONEIOS_ANISETTE_DEFAULT_RINFO;
        val = val * 10ULL + d;
        s++;
    }
    return val > 0ULL ? val : ONEIOS_ANISETTE_DEFAULT_RINFO;
}

/* Parse http://<host>[:<port>][/<path>] for direct POSIX TCP (https:// returns false). */
static inline bool oneios_anisette_parse_http_endpoint(const char *url, char *host_out, size_t host_cap,
                                                       uint16_t *port_out, char *path_out, size_t path_cap)
{
    if (host_out != NULL && host_cap > 0u)
        host_out[0] = '\0';
    if (path_out != NULL && path_cap > 0u)
        path_out[0] = '\0';
    if (port_out != NULL)
        *port_out = 0u;
    if (url == NULL || host_out == NULL || host_cap < 4u || port_out == NULL || path_out == NULL || path_cap < 2u)
        return false;
    if (strncmp(url, "http://", 7u) != 0)
        return false;
    const char *p = url + 7u;
    if (*p == '\0' || *p == '/' || *p == ':' || *p == '[')
        return false;

    const char *slash = strchr(p, '/');
    const char *auth_end = slash != NULL ? slash : (p + strlen(p));
    const char *colon = NULL;
    for (const char *c = p; c < auth_end; c++) {
        unsigned char ch = (unsigned char)*c;
        if (ch <= 0x20u || ch >= 0x7fu || ch == '@')
            return false;
        if (*c == ':') {
            if (colon != NULL)
                return false;
            colon = c;
        }
    }

    const char *host_end = colon != NULL ? colon : auth_end;
    size_t hlen = (size_t)(host_end - p);
    if (hlen == 0u || hlen >= host_cap)
        return false;

    uint32_t port = 80u;
    if (colon != NULL) {
        const char *pp = colon + 1u;
        if (pp >= auth_end)
            return false;
        port = 0u;
        for (; pp < auth_end; pp++) {
            if (*pp < '0' || *pp > '9')
                return false;
            port = port * 10u + (uint32_t)(*pp - '0');
            if (port > 65535u)
                return false;
        }
        if (port == 0u)
            return false;
    }

    const char *path = slash != NULL ? slash : "/";
    size_t plen = strlen(path);
    if (plen == 0u || plen >= path_cap)
        return false;
    for (size_t i = 0u; i < plen; i++) {
        unsigned char ch = (unsigned char)path[i];
        if (ch <= 0x20u || ch >= 0x7fu)
            return false;
    }

    memcpy(host_out, p, hlen);
    host_out[hlen] = '\0';
    *port_out = (uint16_t)port;
    memcpy(path_out, path, plen + 1u);
    return true;
}

/* A URL is loopback iff it is http:// to 127.0.0.1 or localhost with an explicit port. */
static inline bool oneios_anisette_is_loopback_url(const char *url)
{
    if (url == NULL)
        return false;
    return strncmp(url, "http://127.0.0.1:", 17u) == 0 || strncmp(url, "http://localhost:", 17u) == 0;
}

/*
 * Loopback-only policy (OneiOS, §2 of the integration plan): a configured Anisette/AMD URL is
 * refused unless it is loopback, or the operator explicitly set ONEIOS_ANISETTE_ALLOW_REMOTE=1.
 * `allow_remote` is 1 when that env is exactly "1". Returns true if the URL may be used.
 */
static inline bool oneios_anisette_url_allowed(const char *url, int allow_remote)
{
    if (url == NULL || url[0] == '\0')
        return false;
    if (oneios_anisette_is_loopback_url(url))
        return true;
    return allow_remote != 0;
}

/* ============================================================================
 * Monotonic exponential-backoff circuit breaker -- from AppleAuthStoreCompat.mm
 * ============================================================================ */

static inline int64_t oneios_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
        return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (int64_t)tv.tv_sec * 1000LL + (int64_t)(tv.tv_usec / 1000L);
}

typedef struct {
    uint32_t fail_streak;
    int64_t until_ms;
} oneios_backoff_state_t;

/* The provider serves account and Store lookups independently. Either can return
 * 503 while the other is healthy, even when both use the same listener. */
typedef enum {
    ONEIOS_PROVIDER_ACCOUNT,
    ONEIOS_PROVIDER_STORE,
    ONEIOS_PROVIDER_COUNT
} oneios_provider_endpoint_t;

typedef struct {
    oneios_backoff_state_t endpoint[ONEIOS_PROVIDER_COUNT];
} oneios_provider_backoffs_t;

static inline bool oneios_backoff_is_open(const oneios_provider_backoffs_t *states, oneios_provider_endpoint_t endpoint,
                                          int64_t now_ms)
{
    const oneios_backoff_state_t *b = &states->endpoint[endpoint];
    return b->fail_streak != 0u && now_ms < b->until_ms;
}

static inline int64_t oneios_backoff_record_failure(oneios_backoff_state_t *b, int64_t now_ms, int64_t base_ms,
                                                    int64_t max_ms)
{
    if (b == NULL || base_ms <= 0LL || max_ms < base_ms)
        return 0LL;
    if (b->fail_streak < 16u)
        b->fail_streak++;
    int64_t delay = base_ms;
    for (uint32_t i = 1u; i < b->fail_streak; i++) {
        if (delay >= max_ms / 2LL) {
            delay = max_ms;
            break;
        }
        delay *= 2LL;
    }
    if (delay > max_ms)
        delay = max_ms;
    b->until_ms = (now_ms <= INT64_MAX - delay) ? (now_ms + delay) : INT64_MAX;
    return delay;
}

static inline void oneios_backoff_record_result(oneios_provider_backoffs_t *states, oneios_provider_endpoint_t endpoint,
                                                long status, int64_t now_ms)
{
    oneios_backoff_state_t *b = &states->endpoint[endpoint];
    if (status == 0 || status == 503) {
        (void)oneios_backoff_record_failure(b, now_ms, 2000LL, 16000LL);
        return;
    }
    b->fail_streak = 0u;
    b->until_ms = 0LL;
}

/* NSURLSession fallback timeout cap: 0 means "never use NSURLSession here" (e.g. main thread). */
static inline int64_t oneios_sync_effective_timeout_sec(int64_t requested_sec, bool is_main_thread)
{
    if (requested_sec <= 0LL || !rw_sync_http_allow_nsurlsession(is_main_thread))
        return 0LL;
    if (requested_sec > 60LL)
        requested_sec = 60LL;
    return requested_sec;
}

/* A zero HTTP status also covers timeouts after sending. Only a failed connect
 * can safely be retried, once, within the original background request budget. */
enum { ONEIOS_CONNECT_RETRY_MS = 100 };
static inline bool oneios_anisette_should_retry_connect(bool main_thread, int connect_error, int64_t remaining_ms)
{
    return !main_thread && remaining_ms > ONEIOS_CONNECT_RETRY_MS &&
           (connect_error == ECONNREFUSED || connect_error == ETIMEDOUT || connect_error == EAGAIN ||
            connect_error == EINPROGRESS);
}

/* Rate-limit /reprovision triggers when AuthKit calls erase/reset repeatedly on a single 433. */
static inline bool oneios_anisette_reprov_cooldown_allow(int64_t now_ms, int64_t last_ms, int64_t cooldown_ms)
{
    if (cooldown_ms <= 0LL || last_ms <= 0LL || now_ms < last_ms)
        return true;
    return (now_ms - last_ms) >= cooldown_ms;
}

#ifdef __cplusplus
}
#endif

#endif /* ONEIOS_COMPAT_ANISETTE_HTTP_H */
