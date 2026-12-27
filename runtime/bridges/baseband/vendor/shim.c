// SPDX-License-Identifier: MIT
// Private FFI: configuration is owned here, not exposed as a packed Rust struct.
#include "qmi/qmux_proxy.h"
#include <stdint.h>
#include <stdlib.h>

qmi_transport *br_bb_sim_open(void *ctx);
typedef void (*oneios_raw_fn)(void *, const uint8_t *, size_t);
typedef void (*oneios_calls_fn)(void *, int, unsigned, const qmux_call *);

struct oneios_qmux {
    qmux_proxy *proxy;
    oneios_calls_fn calls;
    void *ctx;
    FILE *log;
};

static void calls(void *opaque, const qmux_calls *status)
{
    struct oneios_qmux *q = opaque;
    if (q->calls) q->calls(q->ctx, status->subscription, status->n, status->call);
}

void *oneios_qmux_new(unsigned interface, bool simulated, bool block_euicc_management,
                      struct br_pdn *pdn, oneios_raw_fn out, oneios_calls_fn voice, void (*nas_available)(void *, bool), void *ctx)
{
    if (!out || (interface != 4 && interface != 5)) return NULL;
    struct oneios_qmux *q = calloc(1, sizeof *q);
    if (!q) return NULL;
    q->calls = voice;
    q->ctx = ctx;
    qmux_proxy_config cfg;
    qmux_proxy_config_default(&cfg);
    cfg.open_transport = simulated ? br_bb_sim_open : NULL;
    cfg.bind_subscription = interface == 4 ? QMUX_BIND_AUTO : QMUX_BIND_OTHER;
    cfg.pdn = simulated ? NULL : pdn;
    cfg.calls = calls;
    cfg.calls_ctx = q;
    cfg.nas_available = nas_available;
    cfg.block_euicc_management = block_euicc_management;
    // No raw traffic hex dump, no guest-supplied policy, and no disabling the default policy.
    // Opt-in privacy-safe per-proxy QMI metadata log (msg IDs and results only, never TLV payloads).
    const char *qlog = getenv("ONEIOS_QMUX_LOG");
    if (qlog && qlog[0]) {
        char path[256];
        snprintf(path, sizeof path, "%s.%u", qlog, interface);
        q->log = fopen(path, "a");
        cfg.log = q->log;
        cfg.name = interface == 4 ? "qmux1" : "qmux2";
    }
    cfg.max_clients_per_service = 64;
    q->proxy = qmux_proxy_create(&cfg, out, ctx);
    if (!q->proxy) { if (q->log) fclose(q->log); free(q); return NULL; }
    return q;
}

void oneios_qmux_refresh_slot_map(void *opaque)
{
    struct oneios_qmux *q = opaque;
    if (q) qmux_proxy_refresh_slot_map(q->proxy);
}

void oneios_qmux_push(void *opaque, const uint8_t *data, size_t len)
{
    struct oneios_qmux *q = opaque;
    qmux_proxy_from_guest(q->proxy, data, len);
}

void oneios_qmux_free(void *opaque)
{
    struct oneios_qmux *q = opaque;
    if (!q) return;
    qmux_proxy_destroy(q->proxy);
    if (q->log) fclose(q->log);
    free(q);
}

#include "baseband/celldata.h"
const char *oneios_pdn_netdev(void)
{
    return qmux_pdn_netdev();
}
void *oneios_data_new(br_cd_send_fn out, void *ctx)
{
    br_celldata_config cfg = { .first_netdev = qmux_data_mux_base() };
    return br_celldata_create(&cfg, out, ctx);
}
void oneios_data_push(void *p, unsigned unit, const uint8_t *bytes, size_t len)
{
    if (unit > qmux_data_mux_last() - qmux_data_mux_base()) return;
    br_celldata_from_guest(p, unit, bytes, len);
}
void oneios_data_free(void *p)
{
    br_celldata_destroy(p);
}
