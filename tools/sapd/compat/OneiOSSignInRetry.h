// SPDX-License-Identifier: GPL-3.0-or-later
// Retry limits adapted from tiann/iauth@dc9228b5911317964c0e497ba459767aba7d352a.
// Callers serialize access and supply monotonic milliseconds. No credential or result is cached.
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

enum {
    ONEIOS_RETRY_WINDOW_MS = 60000,
    ONEIOS_RESET_LIMIT = 6,
    ONEIOS_RENEW_LIMIT = 6, /* initial request plus five repeats */
    ONEIOS_RENEW_ACCOUNTS = 16,
    ONEIOS_RENEW_ID_BYTES = 128
};

/* Off by default: pacing native Anisette erase/sync resets (1..16 s) and returning EAGAIN
 * after six calls can stall Apple ID sign-in and surface "An Unknown Error Occurred".
 * Opt in explicitly with ONEIOS_APPLEID_SIGNIN_RETRY_LIMIT=1. */
static inline bool oneios_signin_retry_limit_enabled(const char *env)
{
    return env != NULL && strcmp(env, "1") == 0;
}

typedef struct {
    uint64_t last_ms;
    unsigned count;
} oneios_reset_run;

/* Count both erase and sync orders. A new order after a successful local reset means
 * the server may have refused that reset. Denied calls cannot extend the cooldown. */
static inline int oneios_reset_begin(oneios_reset_run *run, uint64_t now_ms)
{
    if (now_ms - run->last_ms >= ONEIOS_RETRY_WINDOW_MS)
        run->count = 0;
    if (run->count >= ONEIOS_RESET_LIMIT)
        return -1;
    run->last_ms = now_ms;
    ++run->count;
    return run->count == 1 ? 0 : 1 << (run->count - 2);
}

/* A failure already ends AuthKit's retry. Deliver it intact on the original queue. */
static inline bool oneios_reset_defer(int seconds, bool ok, bool has_error)
{
    return seconds > 0 && ok && !has_error;
}

typedef struct {
    uint64_t start_ms;
    unsigned count;
    size_t length;
    char identifier[ONEIOS_RENEW_ID_BYTES];
} oneios_renew_window;

typedef struct {
    oneios_renew_window accounts[ONEIOS_RENEW_ACCOUNTS];
} oneios_renew_table;

/* Absent options read as 0. Unrecognized values read as -1 and always pass through. */
static inline bool oneios_renew_is_silent(int avoid_ui, int prompt, int force)
{
    return avoid_ui == 1 && prompt == 0 && force == 0;
}

/* Rate-limit starts, including concurrent calls. Every admitted request goes to accountsd.
 * Exact, length-delimited keys only. An untrackable account keeps the native behavior. */
static inline bool oneios_renew_admit(oneios_renew_table *table, const char *identifier, size_t length,
                                      uint64_t now_ms)
{
    if (!identifier || !length || length > ONEIOS_RENEW_ID_BYTES)
        return true;
    oneios_renew_window *unused = NULL;
    for (size_t i = 0; i < ONEIOS_RENEW_ACCOUNTS; ++i) {
        oneios_renew_window *slot = &table->accounts[i];
        if (slot->count && now_ms - slot->start_ms >= ONEIOS_RETRY_WINDOW_MS)
            memset(slot, 0, sizeof(*slot));
        if (!slot->count) {
            unused = slot;
        } else if (slot->length == length && !memcmp(slot->identifier, identifier, length)) {
            if (slot->count >= ONEIOS_RENEW_LIMIT)
                return false;
            ++slot->count;
            return true;
        }
    }
    if (unused) {
        unused->start_ms = now_ms;
        unused->count = 1;
        unused->length = length;
        memcpy(unused->identifier, identifier, length);
    }
    return true;
}
