// SPDX-License-Identifier: MIT
// The session owns the worker. Only that worker touches the WDS handle, the
// transport and the network snapshot. A change of epoch cancels every phase
// (including an already-established call) before a new owner can use mux 8.
#include "pdn.h"
#include "pdn_net.h"
#include "../qmi/qmux_proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { APN_SIZE = 101, ATTEMPTS = 3, RELEASE_WAIT_S = 3600 };
struct attach {
    int sub;
    bool mapped, sole;
    char apn[APN_SIZE];
};

struct br_pdn {
    pthread_mutex_t mu;
    pthread_cond_t changed;
    pthread_t worker;
    struct br_pdn_net guest_net;
    char *scratch;
    unsigned slot;
    struct attach by_slot[2];
    bool radio, enabled, guest, stopping, busy, release_failed, release_pending, slot_map_verified;
    int active_sub;
    unsigned active_slot;
    uint64_t epoch;
};

// Only the attach APN TLV, never a printable substring of another field.
// Accept plain and length-prefixed network names, including single labels.
static bool apn_bytes_valid(const uint8_t *v, size_t n) {
    if (!v || !n || n >= APN_SIZE) return false;
    size_t label = 0;
    for (size_t i = 0; i < n; ++i) {
        uint8_t c = v[i];
        if (c == '.') {
            if (!label || v[i - 1] == '-') return false;
            label = 0;
            continue;
        }
        bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if ((!alnum && !(c == '-' && label)) || ++label > 63) return false;
    }
    return label && v[n - 1] != '-';
}

static bool parse_apn(const uint8_t *v, size_t n, char out[APN_SIZE]) {
    if (!out) return false;
    if (!apn_bytes_valid(v, n)) {
        if (!v || !n || v[0] != n - 1 || !apn_bytes_valid(v + 1, n - 1)) return false;
        ++v;
        --n;
    }
    memcpy(out, v, n);
    out[n] = 0;
    return true;
}

// Called with mu held. Do not infer a choice from which proxy spoke first.
static const struct attach *wanted(const br_pdn *p) {
    if (!p->enabled || !p->radio || !p->slot_map_verified || p->stopping || p->guest || p->release_failed) return NULL;
    if (p->slot) {
        const struct attach *a = &p->by_slot[p->slot - 1];
        return a->mapped ? a : NULL;
    }
    for (unsigned i = 0; i < 2; i++)
        if (p->by_slot[i].mapped && p->by_slot[i].sole) return &p->by_slot[i];
    return NULL;
}

static void advance(br_pdn *p) {
    p->epoch++;
    pthread_cond_broadcast(&p->changed);
}

// Wait for cancellation, optionally with a monotonic deadline. Zero only
// checks ownership. No radio command is issued while the mutex is held.
static bool cancelled(br_pdn *p, uint64_t epoch, int seconds) {
    struct timespec until;
    if (seconds > 0) {
        clock_gettime(CLOCK_MONOTONIC, &until);
        until.tv_sec += seconds;
    }
    pthread_mutex_lock(&p->mu);
    while (seconds && p->epoch == epoch) {
        int rc = seconds < 0 ? pthread_cond_wait(&p->changed, &p->mu)
                             : pthread_cond_timedwait(&p->changed, &p->mu, &until);
        if (rc) break;
    }
    bool stop = p->epoch != epoch;
    pthread_mutex_unlock(&p->mu);
    return stop;
}

static bool usable_ip(const qmi_wds_settings *s) {
    struct in_addr ip;
    return s->have_ipv4 && inet_pton(AF_INET, s->ipv4, &ip) == 1 && ip.s_addr && ip.s_addr != INADDR_NONE;
}

static bool remember_queried_apn(br_pdn *p, uint64_t epoch, int sub, const char *apn) {
    pthread_mutex_lock(&p->mu);
    bool current = p->epoch == epoch && p->busy && p->active_sub == sub &&
                   p->active_slot >= 1 && p->active_slot <= 2;
    if (current) {
        struct attach *stored = &p->by_slot[p->active_slot - 1];
        current = stored->mapped && stored->sub == sub &&
                  (!stored->apn[0] || !strcmp(stored->apn, apn));
        if (current && !stored->apn[0]) memcpy(stored->apn, apn, strlen(apn) + 1);
    }
    pthread_mutex_unlock(&p->mu);
    return current;
}

static void set_release_pending(br_pdn *p, bool on) {
    pthread_mutex_lock(&p->mu);
    p->release_pending = on;
    pthread_cond_broadcast(&p->changed);
    pthread_mutex_unlock(&p->mu);
}

// During a 2G/CSFB call the network suspends packet data and the modem answers StopNetwork only when the call is
// over. The mux stays ours until then; nothing is sent again. True: released.
static bool late_release(br_pdn *p, qmi_client *c, uint16_t *err) {
    fprintf(stderr, "pdn: StopNetwork not answered yet, waiting (a voice call suspends data)\n");
    set_release_pending(p, true);
    int rc = -ETIMEDOUT;
    for (unsigned s = 0; rc == -ETIMEDOUT && s < RELEASE_WAIT_S; ++s) {
        pthread_mutex_lock(&p->mu);
        bool stop = p->stopping;
        pthread_mutex_unlock(&p->mu);
        if (stop) break;
        rc = qmi_wds_stop_network_late(c, 1000, err);
    }
    set_release_pending(p, false);
    return !rc;
}

static void host_call(br_pdn *p, uint64_t epoch, const struct attach *a) {
    for (unsigned attempt = 1; attempt <= ATTEMPTS; ++attempt) {
        if (cancelled(p, epoch, attempt == 1 ? 0 : 60)) return;
        uint16_t err = 0;
        int rc = 0;
        qmi_transport *t = qmi_qrtr_open();
        // qmi_client_open consumes t even on failure.
        qmi_client *c = t ? qmi_client_open(t, QMI_SVC_WDS, 1000, &rc) : NULL;
        if (!c) {
            fprintf(stderr, "pdn: WDS unavailable (%d), attempt %u\n", t ? rc : -errno, attempt);
            continue;
        }
        struct br_pdn_net net = {0};
        qmi_wds_started handle = {0};
        bool started = false, up = false, setup_failed = false;
        const char *step = "bind subscription";
        if (cancelled(p, epoch, 0) || qmi_bind_subscription(c, a->sub, &err)) goto release;
        step = "bind mux";
        if (cancelled(p, epoch, 0) || qmi_wds_bind_mux_data_port(c, 4, 1, (int)(qmux_data_mux_base() + 1), &err)) goto release;
        char apn[APN_SIZE];
        const char *selected_apn = a->apn;
        if (!selected_apn[0]) {
            uint16_t query_error = 0;
            step = "GetLTEAttachParameters";
            if (cancelled(p, epoch, 0)) goto release;
            int query_rc = qmi_wds_get_lte_attach_apn(c, apn, sizeof apn, &query_error);
            if (query_rc) {
                fprintf(stderr, "pdn: GetLTEAttachParameters rc=%d qmi=0x%04x\n", query_rc, query_error);
                err = query_error;
                goto release;
            }
            if (!remember_queried_apn(p, epoch, a->sub, apn)) goto release;
            selected_apn = apn;
        }
        step = "StartNetwork";
        if (cancelled(p, epoch, 0) || qmi_wds_start_network(c, 0, selected_apn, 0, &handle, &err)) goto release;
        started = true;
        step = "GetCurrentSettings";
        for (unsigned i = 0; i < 30; ++i) {
            qmi_wds_settings settings = {0};
            if (cancelled(p, epoch, i ? 2 : 0)) break;
            if (qmi_wds_get_current_settings(c, &settings, &err) || !usable_ip(&settings)) continue;
            if (cancelled(p, epoch, 0)) break;
            if (br_pdn_net_apply(&net, &settings, p->scratch)) {
                setup_failed = true;
                fprintf(stderr, "pdn: rmnet setup failed (%d)\n", errno);
                break;
            }
            up = true;
            fprintf(stderr, "pdn: PDN up on %s, subscription %d\n", qmux_pdn_netdev(), a->sub);
            cancelled(p, epoch, -1);
            break;
        }
    release:
        if (!up && !setup_failed && !cancelled(p, epoch, 0))
            fprintf(stderr, "pdn: %s failed (QMI 0x%04x), attempt %u\n", step, err, attempt);
        br_pdn_net_restore(&net);
        // Even cancellation between StartNetwork and GetCurrentSettings,
        // or a failed setup, must stop the exact handle on its owning client.
        // QMI_ERR_NO_EFFECT (0x001a) means the modem already dropped the bearer
        // (e.g. during LTE/5G NSA attach transition): the mux is already free.
        int stop_rc = started ? qmi_wds_stop_network(c, handle.handle, &err) : 0;
        bool failed = stop_rc && err != QMUX_ERR_NO_EFFECT && (stop_rc != -ETIMEDOUT || !late_release(p, c, &err));
        qmi_client_close(c);
        if (failed) {
            fprintf(stderr, "pdn: StopNetwork failed (QMI 0x%04x), mux unavailable\n", err);
            pthread_mutex_lock(&p->mu);
            p->release_failed = true;
            pthread_mutex_unlock(&p->mu);
            return;
        }
        if (started) fprintf(stderr, "pdn: host bearer released\n");
        if (up) return;
    }
}

static void *pdn_thread(void *opaque) {
    br_pdn *p = opaque;
    pthread_mutex_lock(&p->mu);
    uint64_t done = 0, reported = UINT64_MAX;
    while (!p->stopping) {
        const struct attach *a = wanted(p);
        if (!a || done == p->epoch) {
            if (reported != p->epoch) {
                fprintf(stderr, "pdn: wait radio=%u enabled=%u slot=%u apn1=%u apn2=%u guest=%u release_failed=%u\n",
                        p->radio, p->enabled, p->slot, p->by_slot[0].apn[0] != 0,
                        p->by_slot[1].apn[0] != 0, p->guest, p->release_failed);
                reported = p->epoch;
            }
            pthread_cond_wait(&p->changed, &p->mu);
            continue;
        }
        struct attach current = *a;
        done = p->epoch;
        p->busy = true;
        p->active_sub = a->sub;
        p->active_slot = (unsigned)(a - p->by_slot) + 1;
        pthread_mutex_unlock(&p->mu);
        host_call(p, done, &current);
        pthread_mutex_lock(&p->mu);
        p->busy = false;
        p->active_sub = -1;
        p->active_slot = 0;
        pthread_cond_broadcast(&p->changed);
    }
    pthread_mutex_unlock(&p->mu);
    return NULL;
}

br_pdn *br_pdn_create(const char *scratch, bool radio, bool enabled, unsigned slot) {
    if (!scratch || !*scratch || slot > 2) return NULL;
    br_pdn *p = calloc(1, sizeof *p);
    if (!p) return NULL;
    p->radio = radio;
    p->enabled = enabled;
    p->slot = slot;
    p->active_sub = -1;
    p->scratch = strdup(scratch);
    if (!p->scratch || pthread_mutex_init(&p->mu, NULL)) goto fail;
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr)) goto mutex;
    int rc = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    if (!rc) rc = pthread_cond_init(&p->changed, &attr);
    pthread_condattr_destroy(&attr);
    if (rc) goto mutex;
    if (!pthread_create(&p->worker, NULL, pdn_thread, p)) return p;
    pthread_cond_destroy(&p->changed);
mutex:
    pthread_mutex_destroy(&p->mu);
fail:
    free(p->scratch);
    free(p);
    return NULL;
}

void br_pdn_update_slot_map(br_pdn *p, unsigned primary_slot, unsigned secondary_slot, bool sole) {
    if (!p) return;
    pthread_mutex_lock(&p->mu);
    unsigned map[2] = { primary_slot, secondary_slot };
    bool valid = primary_slot <= 2 && secondary_slot <= 2 &&
                 (!primary_slot || !secondary_slot || primary_slot != secondary_slot);
    struct attach next[2] = {0};
    if (valid) {
        for (unsigned sub = 0; sub < 2; ++sub) {
            unsigned slot = map[sub];
            if (!slot) continue;
            next[slot - 1].sub = (int)sub;
            next[slot - 1].mapped = true;
            next[slot - 1].sole = sole && (!!primary_slot != !!secondary_slot);
            const struct attach *old = &p->by_slot[slot - 1];
            if (old->mapped && old->sub == (int)sub)
                memcpy(next[slot - 1].apn, old->apn, sizeof next[slot - 1].apn);
        }
    }
    bool changed = !p->slot_map_verified;
    for (unsigned i = 0; i < 2; ++i)
        if (next[i].sub != p->by_slot[i].sub || next[i].mapped != p->by_slot[i].mapped ||
            next[i].sole != p->by_slot[i].sole || strcmp(next[i].apn, p->by_slot[i].apn)) {
            changed = true;
            break;
        }
    if (changed) {
        memcpy(p->by_slot, next, sizeof next);
        advance(p);
    }
    p->slot_map_verified = true;
    pthread_mutex_unlock(&p->mu);
}

void br_pdn_invalidate_attach(br_pdn *p, int sub, unsigned slot) {
    if (!p || sub < 0 || sub > 1 || !slot || slot > 2) return;
    pthread_mutex_lock(&p->mu);
    struct attach *a = &p->by_slot[slot - 1];
    if (a->mapped && a->sub == sub) {
        bool had_apn = a->apn[0] != 0;
        bool selected = p->slot ? p->slot == slot : a->sole;
        bool active = p->busy && p->active_sub == sub && p->active_slot == slot;
        a->apn[0] = 0;
        if (active || (had_apn && selected)) advance(p);
    }
    pthread_mutex_unlock(&p->mu);
}

bool br_pdn_note_attach(br_pdn *p, int sub, unsigned slot, bool sole, const uint8_t *v, size_t n) {
    struct attach a = { .sub = sub, .mapped = true };
    if (!p || sub < 0 || sub > 1 || !slot || slot > 2 || !parse_apn(v, n, a.apn)) return false;
    pthread_mutex_lock(&p->mu);
    struct attach *old = &p->by_slot[slot - 1];
    a.sole = old->mapped && old->sub == sub && old->sole && sole;
    if (!p->radio || !p->slot_map_verified || p->guest || p->stopping || !old->mapped || old->sub != sub ||
        (old->sole == a.sole && !strcmp(old->apn, a.apn))) {
        pthread_mutex_unlock(&p->mu);
        return false;
    }
    const struct attach *previous = wanted(p);
    *old = a;
    if (previous != wanted(p) || previous == old) advance(p);
    pthread_mutex_unlock(&p->mu);
    return true;
}

void br_pdn_configure(br_pdn *p, bool radio, bool enabled, unsigned slot) {
    if (!p || slot > 2) return;
    pthread_mutex_lock(&p->mu);
    if (p->radio != radio || p->enabled != enabled || p->slot != slot) {
        if (!radio) {
            for (unsigned i = 0; i < 2; ++i) p->by_slot[i].apn[0] = 0;
            p->slot_map_verified = false;
        }
        if (!radio || !enabled || slot != p->slot) br_pdn_net_restore(&p->guest_net);
        p->radio = radio;
        p->enabled = enabled;
        p->slot = slot;
        advance(p);
    }
    pthread_mutex_unlock(&p->mu);
}

bool br_pdn_guest_start(br_pdn *p) {
    if (!p) return true;
    pthread_mutex_lock(&p->mu);
    bool taken = p->radio && p->enabled && !p->guest && !p->release_pending;
    if (taken) {
        p->guest = true;
        advance(p);
    }
    // The caller holds the proxy lock, so a release that waits for the end of a call must not block it:
    // hanging up goes through the same proxy. The guest is refused and the host keeps the data session.
    while (p->busy && !p->release_pending) pthread_cond_wait(&p->changed, &p->mu);
    if (p->busy) {
        if (taken) { p->guest = false; advance(p); }
        pthread_mutex_unlock(&p->mu);
        return false;
    }
    bool ok = p->guest && p->radio && p->enabled && !p->release_failed && !p->stopping;
    pthread_mutex_unlock(&p->mu);
    return ok;
}

// Only a successful guest StartNetwork on mux 8 needs the guest link.
// Never raise arbitrary rmnet interfaces in response to an IP packet.
void br_pdn_guest_link(br_pdn *p, bool up) {
    if (!p) return;
    pthread_mutex_lock(&p->mu);
    if (!up) br_pdn_net_restore(&p->guest_net);
    else if (p->guest && !p->busy && !p->release_failed && p->radio && p->enabled &&
             !p->guest_net.state && br_pdn_net_guest_up(&p->guest_net))
        fprintf(stderr, "pdn: guest link unavailable (%d)\n", errno);
    pthread_mutex_unlock(&p->mu);
}

void br_pdn_destroy(br_pdn *p) {
    if (!p) return;
    pthread_mutex_lock(&p->mu);
    p->stopping = true;
    advance(p);
    pthread_mutex_unlock(&p->mu);
    pthread_join(p->worker, NULL);
    br_pdn_net_restore(&p->guest_net);
    pthread_cond_destroy(&p->changed);
    pthread_mutex_destroy(&p->mu);
    free(p->scratch);
    free(p);
}
