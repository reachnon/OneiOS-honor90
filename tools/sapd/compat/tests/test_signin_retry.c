// SPDX-License-Identifier: GPL-3.0-or-later
// Deterministic retry policy checks. No clocks, framework calls, or account data.
#include "../OneiOSSignInRetry.h"

#include <assert.h>
#include <stdio.h>

static void test_retry_limit_gate(void)
{
    assert(!oneios_signin_retry_limit_enabled(NULL));
    assert(!oneios_signin_retry_limit_enabled(""));
    assert(!oneios_signin_retry_limit_enabled("0"));
    assert(!oneios_signin_retry_limit_enabled("2"));
    assert(!oneios_signin_retry_limit_enabled("true"));
    assert(oneios_signin_retry_limit_enabled("1"));
}

static void test_reset_backoff(void)
{
    oneios_reset_run service = {0}, other = {0};
    const int delays[] = {0, 1, 2, 4, 8, 16};
    uint64_t now = 0;
    for (size_t i = 0; i < sizeof(delays) / sizeof(delays[0]); ++i) {
        int seconds = oneios_reset_begin(&service, now);
        assert(seconds == delays[i]);
        assert(oneios_reset_defer(seconds, true, false) == (i > 0));
        assert(!oneios_reset_defer(seconds, false, false));
        assert(!oneios_reset_defer(seconds, false, true));
        assert(!oneios_reset_defer(seconds, true, true));
        now += (uint64_t)seconds * 1000;
    }
    assert(oneios_reset_begin(&service, now) == -1);
    assert(oneios_reset_begin(&other, now) == 0);
    assert(!oneios_reset_defer(-1, true, false));
    /* Last admitted request was at 15 s. A rejected call cannot extend the cooldown. */
    assert(oneios_reset_begin(&service, 74999) == -1);
    assert(oneios_reset_begin(&service, 75000) == 0);
    assert(oneios_reset_begin(&service, 75000) == 1);
    assert(oneios_reset_begin(&service, 135000) == 0);
}

static void test_renewal_limits(void)
{
    assert(oneios_renew_is_silent(1, 0, 0));
    assert(!oneios_renew_is_silent(0, 0, 0));
    assert(!oneios_renew_is_silent(1, 1, 0));
    assert(!oneios_renew_is_silent(1, 0, 1));
    assert(!oneios_renew_is_silent(-1, 0, 0));
    assert(!oneios_renew_is_silent(1, -1, 0));
    assert(!oneios_renew_is_silent(1, 0, -1));

    oneios_renew_table table = {0};
    for (int i = 0; i < 6; ++i)
        assert(oneios_renew_admit(&table, "a", 1, 0));
    assert(!oneios_renew_admit(&table, "a", 1, 0));
    assert(oneios_renew_admit(&table, "ab", 2, 1000));
    assert(oneios_renew_admit(&table, "a\0b", 3, 1000));
    assert(oneios_renew_admit(&table, "b", 1, 1000));
    assert(!oneios_renew_admit(&table, "a", 1, 59999));
    assert(oneios_renew_admit(&table, "a", 1, 60000));
    for (int i = 0; i < 5; ++i)
        assert(oneios_renew_admit(&table, "b", 1, 60000));
    assert(!oneios_renew_admit(&table, "b", 1, 60000));
    assert(oneios_renew_admit(&table, "b", 1, 61000));
}

static void test_renewal_capacity(void)
{
    oneios_renew_table table = {0};
    char key[ONEIOS_RENEW_ID_BYTES + 1] = {0};
    for (int i = 0; i < ONEIOS_RENEW_ACCOUNTS; ++i) {
        key[0] = (char)('a' + i);
        for (int j = 0; j < 6; ++j)
            assert(oneios_renew_admit(&table, key, ONEIOS_RENEW_ID_BYTES, 10));
    }
    /* Missing, oversize and overflow accounts go through without evicting another account. */
    for (int i = 0; i < 8; ++i) {
        assert(oneios_renew_admit(&table, NULL, 1, 11));
        assert(oneios_renew_admit(&table, "", 0, 11));
        assert(oneios_renew_admit(&table, key, sizeof(key), 11));
        assert(oneios_renew_admit(&table, "overflow", 8, 11));
    }
    assert(!oneios_renew_admit(&table, key, ONEIOS_RENEW_ID_BYTES, 11));
    for (int i = 0; i < 6; ++i)
        assert(oneios_renew_admit(&table, "overflow", 8, 60010));
    assert(!oneios_renew_admit(&table, "overflow", 8, 60010));
}

int main(void)
{
    test_retry_limit_gate();
    test_reset_backoff();
    test_renewal_limits();
    test_renewal_capacity();
    puts("PASS: test_signin_retry");
    return 0;
}
