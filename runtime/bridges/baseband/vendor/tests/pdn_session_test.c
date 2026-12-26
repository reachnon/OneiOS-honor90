// SPDX-License-Identifier: MIT
// Real QMUX endpoints and reader threads on simulated QRTR. Replace only the
// host WDS and network operations so setup can be paused at a specific step.
#define _GNU_SOURCE
#include <assert.h>
#include <unistd.h>
#include "../qmi/qmux_proxy.c"
#include "../baseband/pdn_net.h"

qmi_transport *br_bb_sim_open(void *ctx);
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t event = PTHREAD_COND_INITIALIZER;
static unsigned starts, stops, applies, restores, closes, binds;
static int subscription;
static bool pause_start, fail_bind, fail_stop, fail_apply, fail_query, fail_proxy_open;
static unsigned queries;
static qmi_transport transport;
static qmi_client *const client_token = (qmi_client *)&transport;

static void wait_for(unsigned *value, unsigned min) {
    pthread_mutex_lock(&lock);
    while (*value < min) pthread_cond_wait(&event, &lock);
    pthread_mutex_unlock(&lock);
}

static void signal_count(unsigned *value) {
    pthread_mutex_lock(&lock);
    ++*value;
    pthread_cond_broadcast(&event);
    pthread_mutex_unlock(&lock);
}

static qmi_transport *fake_open(void) { return &transport; }
static qmi_transport *proxy_open(void *ctx) { return fail_proxy_open ? NULL : br_bb_sim_open(ctx); }
static qmi_client *fake_client(qmi_transport *t, unsigned service, unsigned ms, int *err) {
    assert(t == &transport && service == QMI_SVC_WDS && ms && err);
    return client_token;
}
static void fake_close(qmi_client *c) {
    assert(c == client_token);
    signal_count(&closes);
}
static int fake_bind(qmi_client *c, int sub, uint16_t *err) {
    assert(c == client_token && err);
    subscription = sub;
    signal_count(&binds);
    return fail_bind ? -1 : 0;
}
static int fake_mux(qmi_client *c, uint32_t type, uint32_t iface, int mux, uint16_t *err) {
    assert(c == client_token && type == 4 && iface == 1 && mux == 8 && err);
    return 0;
}
static int fake_attach_apn(qmi_client *c, char *out, size_t size, uint16_t *err) {
    assert(c == client_token && out && size && err);
    signal_count(&queries);
    if (fail_query) { *err = 0x42; return -1; }
    snprintf(out, size, "%s", subscription ? "internet" : "broadband");
    return 0;
}

static int fake_start(qmi_client *c, int profile, const char *apn, int family, qmi_wds_started *out, uint16_t *err) {
    assert(c == client_token && !profile && !family && err);
    assert(!strcmp(apn, subscription ? "internet" : "broadband"));
    pthread_mutex_lock(&lock);
    out->handle = ++starts;
    pthread_cond_broadcast(&event);
    while (pause_start) pthread_cond_wait(&event, &lock);
    pthread_mutex_unlock(&lock);
    return 0;
}
static int fake_settings(qmi_client *c, qmi_wds_settings *s, uint16_t *err) {
    assert(c == client_token && err);
    *s = (qmi_wds_settings){ .have_ipv4 = true, .ipv4 = "192.0.2.3" };
    return 0;
}
static int fake_stop(qmi_client *c, uint32_t handle, uint16_t *err) {
    assert(c == client_token && handle == starts && err);
    signal_count(&stops);
    return fail_stop ? -1 : 0;
}

int br_pdn_net_apply(struct br_pdn_net *net, const qmi_wds_settings *s, const char *scratch) {
    assert(!net->state && s->have_ipv4 && !strcmp(scratch, "/mock"));
    if (fail_apply) { errno = EIO; return -1; }
    net->state = (struct br_pdn_state *)&transport;
    signal_count(&applies);
    return 0;
}
int br_pdn_net_guest_up(struct br_pdn_net *net) {
    assert(!net->state);
    net->state = (struct br_pdn_state *)&transport;
    return 0;
}
void br_pdn_net_restore(struct br_pdn_net *net) {
    if (net->state) signal_count(&restores);
    net->state = NULL;
}

#define qmi_qrtr_open fake_open
#define qmi_client_open fake_client
#define qmi_client_close fake_close
#define qmi_bind_subscription fake_bind
#define qmi_wds_bind_mux_data_port fake_mux
#define qmi_wds_start_network fake_start
#define qmi_wds_get_lte_attach_apn fake_attach_apn
#define qmi_wds_get_current_settings fake_settings
#define qmi_wds_stop_network fake_stop
#include "../baseband/pdn.c"

static void discard(void *ctx, const uint8_t *f, size_t n) { (void)ctx; (void)f; (void)n; }

static qmux_proxy *proxy(br_pdn *p, int bind) {
    qmux_proxy_config cfg;
    qmux_proxy_config_default(&cfg);
    cfg.open_transport = proxy_open;
    cfg.bind_subscription = bind;
    cfg.pdn = p;
    qmux_proxy *q = qmux_proxy_create(&cfg, discard, NULL);
    assert(q);
    return q;
}

static void *guest_request(void *data) {
    assert(br_pdn_guest_start(data));
    return NULL;
}

static void test_interfaces(void) {
    br_pdn *p = br_pdn_create("/mock", true, false, 0);
    assert(p);
    qmux_proxy *first = proxy(p, QMUX_BIND_AUTO);
    qmux_proxy *second = proxy(p, QMUX_BIND_OTHER);
    qmux_proxy *watcher = proxy(NULL, QMUX_BIND_AUTO);
    // The simulator has a GW secondary subscription in physical slot 1.
    assert(first->bind == 1 && first->slot_for_sub[1] == 1 && first->single_card);
    client wds = { .service = QMI_SVC_WDS, .wds_sub = first->bind };
    qmi_buf ind;
    qmi_msg_begin(&ind, QMI_INDICATION, 0, WDS_LTE_ATTACH_PARAMS_INDICATION);
    const uint8_t attach_valid[] = { 1 };
    qmi_tlv(&ind, 0x01, attach_valid, sizeof attach_valid);
    qmi_tlv(&ind, 0x10, "internet", 8);
    qmi_msg_end(&ind);
    pthread_mutex_lock(&first->mu);
    modem_packet(first, &wds, ind.data, ind.size);
    pthread_mutex_unlock(&first->mu);
    br_pdn_configure(p, true, true, 0);
    wait_for(&applies, 1);
    qmux_proxy_destroy(second);
    qmux_proxy_destroy(watcher);
    qmux_proxy_destroy(first);
    uint64_t mapped_epoch;
    pthread_mutex_lock(&p->mu);
    mapped_epoch = p->epoch;
    pthread_mutex_unlock(&p->mu);
    br_pdn_update_slot_map(p, 0, 1, true);
    br_pdn_update_slot_map(p, 0, 1, true); // second proxy's identical map is a no-op
    pthread_mutex_lock(&p->mu);
    assert(p->epoch == mapped_epoch);
    pthread_mutex_unlock(&p->mu);
    assert(subscription == 1 && starts == 1 && !stops && !restores);
    assert(br_pdn_guest_start(p));
    assert(stops == 1 && restores == 1 && closes == 1);
    assert(!br_pdn_note_attach(p, 1, 1, true, (const uint8_t *)"internet", 8));
    br_pdn_guest_link(p, true);
    br_pdn_configure(p, true, false, 1);
    assert(!br_pdn_guest_start(p) && restores == 2);
    br_pdn_destroy(p);
    assert(stops == 1 && restores == 2);
}

static void test_attach_invalidation(void) {
    unsigned start_base = starts, stop_base = stops, apply_base = applies;
    br_pdn *pdn = br_pdn_create("/mock", true, false, 2);
    assert(pdn);
    br_pdn_update_slot_map(pdn, 1, 2, false);
    qmux_proxy p = {0};
    p.cfg.pdn = pdn;
    p.slot_for_sub[1] = 2;
    client wds = { .service = QMI_SVC_WDS, .wds_sub = 1 };
    qmi_buf ind;
    const uint8_t valid[] = { 1 };
    qmi_msg_begin(&ind, QMI_INDICATION, 0, WDS_LTE_ATTACH_PARAMS_INDICATION);
    qmi_tlv(&ind, 0x01, valid, sizeof valid);
    qmi_tlv(&ind, 0x10, "internet", 8);
    qmi_msg_end(&ind);
    modem_packet(&p, &wds, ind.data, ind.size);
    br_pdn_configure(pdn, true, true, 2);
    wait_for(&applies, apply_base + 1);

    pthread_mutex_lock(&pdn->mu);
    assert(pdn->by_slot[1].apn[0]);
    uint64_t active_epoch = pdn->epoch;
    pthread_mutex_unlock(&pdn->mu);
    br_pdn_invalidate_attach(pdn, 0, 1); // a different subscription cannot preempt slot 2
    pthread_mutex_lock(&pdn->mu);
    assert(pdn->epoch == active_epoch && pdn->by_slot[1].apn[0]);
    pthread_mutex_unlock(&pdn->mu);
    fail_query = true;
    const uint8_t invalid[] = { 0 };
    qmi_msg_begin(&ind, QMI_INDICATION, 0, WDS_LTE_ATTACH_PARAMS_INDICATION);
    qmi_tlv(&ind, 0x01, invalid, sizeof invalid);
    qmi_msg_end(&ind);
    modem_packet(&p, &wds, ind.data, ind.size);
    pthread_mutex_lock(&pdn->mu);
    assert(!pdn->by_slot[1].apn[0]);
    pthread_mutex_unlock(&pdn->mu);
    br_pdn_configure(pdn, true, false, 2);
    wait_for(&stops, stop_base + 1);
    assert(starts == start_base + 1);
    fail_query = false;
    free(p.out);
    br_pdn_destroy(pdn);
}

static void test_radio_recovery_via_cached_proxy(void) {
    unsigned start_base = starts, stop_base = stops, apply_base = applies;
    br_pdn *pdn = br_pdn_create("/mock", true, true, 0);
    assert(pdn);
    qmux_proxy *q = proxy(pdn, QMUX_BIND_AUTO);
    assert(q && have_card_identities(q));
    assert(q->slot_for_sub[1] == 1 && q->single_card);
    wait_for(&applies, apply_base + 1);

    br_pdn_configure(pdn, false, true, 0);
    wait_for(&stops, stop_base + 1);
    pthread_mutex_lock(&pdn->mu);
    assert(!pdn->slot_map_verified && pdn->by_slot[0].mapped);
    pdn->by_slot[0].sub = 0; // simulate a stale subscription mapping retained across the radio cycle
    pthread_mutex_unlock(&pdn->mu);
    br_pdn_configure(pdn, true, true, 0);
    assert(starts == start_base + 1);
    q->slot_for_sub[1] = 2;
    q->single_card = false; // cached mapping is deliberately stale until UIM is queried again

    fail_proxy_open = true;
    qmux_proxy_refresh_slot_map(q);
    pthread_mutex_lock(&pdn->mu);
    assert(!pdn->slot_map_verified && !wanted(pdn));
    pthread_mutex_unlock(&pdn->mu);
    assert(starts == start_base + 1 && !have_card_identities(q));
    fail_proxy_open = false;

    qmi_buf b;
    qmi_msg request;
    qmi_msg_begin(&b, QMI_REQUEST, 1, BSP_ACTIVATION_REGISTER);
    qmi_msg_end(&b);
    assert(qmi_parse(b.data, b.size, &request));
    client activation = { .service = SVC_BSP, .cid = 1 };
    pthread_mutex_lock(&q->mu);
    assert(bsp_handle(q, &activation, &request));
    pthread_mutex_unlock(&q->mu);

    wait_for(&applies, apply_base + 2);
    pthread_mutex_lock(&pdn->mu);
    assert(pdn->slot_map_verified && pdn->by_slot[0].mapped && pdn->by_slot[0].sub == 1);
    pthread_mutex_unlock(&pdn->mu);
    pthread_mutex_lock(&q->mu);
    assert(q->slot_for_sub[1] == 1 && q->single_card);
    pthread_mutex_unlock(&q->mu);
    qmux_proxy_destroy(q);
    br_pdn_destroy(pdn);
    assert(stops == stop_base + 2);
}

static void test_radio_recovery_without_proxy(void) {
    unsigned start_base = starts, stop_base = stops, apply_base = applies;
    br_pdn *pdn = br_pdn_create("/mock", true, true, 0);
    assert(pdn);
    qmux_proxy *q = proxy(pdn, QMUX_BIND_AUTO);
    assert(q);
    wait_for(&applies, apply_base + 1);
    qmux_proxy_destroy(q);

    br_pdn_configure(pdn, false, true, 0);
    wait_for(&stops, stop_base + 1);
    br_pdn_configure(pdn, true, true, 0);
    assert(starts == start_base + 1);

    q = proxy(pdn, QMUX_BIND_AUTO); // no proxy existed at radio-on; creation performs read_cards
    assert(q);
    wait_for(&applies, apply_base + 2);
    pthread_mutex_lock(&pdn->mu);
    assert(pdn->slot_map_verified && pdn->by_slot[0].mapped && pdn->by_slot[0].sub == 1);
    pthread_mutex_unlock(&pdn->mu);
    qmux_proxy_destroy(q);
    br_pdn_destroy(pdn);
    assert(stops == stop_base + 2);
}

static void test_radio_recovery(void) {
    unsigned start_base = starts, stop_base = stops, apply_base = applies, query_base = queries;
    br_pdn *p = br_pdn_create("/mock", true, false, 0);
    assert(p);
    br_pdn_update_slot_map(p, 0, 1, true);
    assert(br_pdn_note_attach(p, 1, 1, true, (const uint8_t *)"internet", 8));
    br_pdn_configure(p, true, true, 0);
    wait_for(&applies, apply_base + 1);
    assert(subscription == 1);

    br_pdn_configure(p, false, true, 0);
    wait_for(&stops, stop_base + 1);
    pthread_mutex_lock(&p->mu);
    assert(p->by_slot[0].mapped && p->by_slot[0].sub == 1 && p->by_slot[0].sole);
    assert(!p->by_slot[0].apn[0] && !p->slot_map_verified && !wanted(p));
    pthread_mutex_unlock(&p->mu);
    br_pdn_configure(p, true, true, 0);
    pthread_mutex_lock(&p->mu);
    assert(!wanted(p));
    pthread_mutex_unlock(&p->mu);
    assert(starts == start_base + 1);
    br_pdn_update_slot_map(p, 0, 1, true);
    wait_for(&applies, apply_base + 2);
    assert(subscription == 1 && queries == query_base + 1);
    br_pdn_destroy(p);
    assert(stops == stop_base + 2);

    start_base = starts;
    stop_base = stops;
    apply_base = applies;
    query_base = queries;
    p = br_pdn_create("/mock", true, false, 2);
    assert(p);
    br_pdn_update_slot_map(p, 1, 2, false);
    assert(br_pdn_note_attach(p, 1, 2, false, (const uint8_t *)"internet", 8));
    br_pdn_configure(p, true, true, 2);
    wait_for(&applies, apply_base + 1);
    assert(subscription == 1);

    br_pdn_configure(p, false, true, 2);
    wait_for(&stops, stop_base + 1);
    pthread_mutex_lock(&p->mu);
    assert(p->by_slot[1].mapped && p->by_slot[1].sub == 1 && !p->by_slot[1].apn[0]);
    assert(!p->slot_map_verified && !wanted(p));
    pthread_mutex_unlock(&p->mu);
    br_pdn_configure(p, true, true, 2);
    assert(starts == start_base + 1);
    br_pdn_update_slot_map(p, 1, 2, false);
    wait_for(&applies, apply_base + 2);
    assert(subscription == 1 && queries == query_base + 1);
    br_pdn_destroy(p);
    assert(stops == stop_base + 2);
}

static void test_selection(void) {
    br_pdn *p = br_pdn_create("/mock", true, false, 0);
    assert(p);
    br_pdn_update_slot_map(p, 2, 1, false);
    assert(br_pdn_note_attach(p, 1, 1, false, (const uint8_t *)"internet", 8));
    assert(br_pdn_note_attach(p, 0, 2, false, (const uint8_t *)"broadband", 9));
    assert(!br_pdn_guest_start(p));
    br_pdn_configure(p, true, true, 0);
    pthread_mutex_lock(&p->mu);
    assert(!wanted(p));  // Two SIMs, no selection.
    pthread_mutex_unlock(&p->mu);
    br_pdn_configure(p, true, true, 2);
    wait_for(&applies, 2);
    assert(subscription == 0);
    br_pdn_configure(p, true, true, 1);
    wait_for(&applies, 3);
    assert(subscription == 1 && stops == 2);
    br_pdn_configure(p, true, false, 1);
    wait_for(&closes, 3);
    assert(stops == 3);
    br_pdn_configure(p, true, true, 1);
    wait_for(&applies, 4);
    br_pdn_configure(p, false, true, 1);
    wait_for(&closes, 4);
    assert(!br_pdn_guest_start(p));
    br_pdn_destroy(p);
    assert(starts == 4 && stops == starts);
}

static br_pdn *connecting(void) {
    br_pdn *p = br_pdn_create("/mock", true, false, 1);
    assert(p);
    br_pdn_update_slot_map(p, 0, 1, true);
    assert(br_pdn_note_attach(p, 1, 1, true, (const uint8_t *)"internet", 8));
    br_pdn_configure(p, true, true, 1);
    return p;
}

static void test_slot_map_and_attach_fallback(void) {
    unsigned start_base = starts, close_base = closes, query_base = queries, apply_base = applies;
    br_pdn *p = br_pdn_create("/mock", true, true, 2);
    assert(p);
    br_pdn_update_slot_map(p, 1, 2, false);
    pthread_mutex_lock(&p->mu);
    const struct attach *a = wanted(p);
    assert(a && a->sub == 1);
    pthread_mutex_unlock(&p->mu);
    wait_for(&starts, start_base + 1);
    wait_for(&queries, query_base + 1);
    wait_for(&applies, apply_base + 1);
    assert(subscription == 1);
    pthread_mutex_lock(&p->mu);
    uint64_t epoch = p->epoch;
    pthread_mutex_unlock(&p->mu);
    assert(!br_pdn_note_attach(p, 1, 2, false, (const uint8_t *)"internet", 8));
    pthread_mutex_lock(&p->mu);
    assert(p->epoch == epoch);
    pthread_mutex_unlock(&p->mu);

    br_pdn_update_slot_map(p, 2, 2, false); // duplicate mapping fails closed
    pthread_mutex_lock(&p->mu);
    assert(!wanted(p));
    pthread_mutex_unlock(&p->mu);
    br_pdn_configure(p, true, false, 2);
    wait_for(&closes, close_base + 1);
    br_pdn_destroy(p);

    fail_query = true;
    start_base = starts;
    close_base = closes;
    query_base = queries;
    p = br_pdn_create("/mock", true, true, 2);
    assert(p);
    br_pdn_update_slot_map(p, 0, 2, true);
    wait_for(&queries, query_base + 1);
    br_pdn_configure(p, true, false, 2);
    wait_for(&closes, close_base + 1);
    assert(starts == start_base && queries == query_base + 1);
    br_pdn_destroy(p);
    fail_query = false;
}

static void test_preemption(void) {
    pause_start = true;
    br_pdn *p = connecting();
    wait_for(&starts, 5);
    pthread_t guest;
    assert(!pthread_create(&guest, NULL, guest_request, p));
    pthread_mutex_lock(&p->mu);
    while (!p->guest) pthread_cond_wait(&p->changed, &p->mu);
    assert(p->busy);
    pthread_mutex_unlock(&p->mu);
    pthread_mutex_lock(&lock);
    pause_start = false;
    pthread_cond_broadcast(&event);
    pthread_mutex_unlock(&lock);
    pthread_join(guest, NULL);
    br_pdn_destroy(p);
    assert(applies == 4 && starts == 5 && stops == 5 && closes == 5);

    fail_bind = true;
    p = connecting();
    wait_for(&closes, 6);
    br_pdn_destroy(p);
    assert(starts == 5 && binds == 6);
    fail_bind = false;
    fail_apply = true;
    p = connecting();
    wait_for(&closes, 7);
    br_pdn_destroy(p);
    assert(stops == 6);
    fail_apply = false;
    fail_stop = true;
    p = connecting();
    wait_for(&applies, 5);
    assert(!br_pdn_guest_start(p));
    br_pdn_destroy(p);
    assert(stops == 7 && closes == 8);
    fail_stop = false;
    p = connecting();
    wait_for(&applies, 6);
    br_pdn_destroy(p);
    assert(starts == 8 && stops == 8 && closes == 9);
}

static void metadata_frame(qmux_proxy *p, unsigned service, uint8_t type, uint16_t msg, const char *note) {
    qmi_buf b;
    qmi_msg_begin(&b, type, 17, msg);
    if (type == QMI_RESPONSE) {
        const uint8_t result[] = { 1, 0, 0x42, 0 };
        qmi_tlv(&b, 0x02, result, sizeof result);
    }
    const char secret[] = "private-apn-and-subscriber";
    qmi_tlv(&b, 0x10, secret, sizeof secret - 1);
    qmi_msg_end(&b);
    uint8_t frame[QMI_BUF + 6] = { 1, 0, 0, 0, 0, 0 };
    frame[4] = (uint8_t)service;
    memcpy(frame + 6, b.data, b.size);
    trace_frame(p, type == QMI_RESPONSE ? '<' : '>', frame, b.size + 6, note);
}

static void test_pdn_attach_diagnostic_privacy(void) {
    br_pdn *pdn = br_pdn_create("/mock", true, false, 0);
    assert(pdn);
    qmux_proxy p = {0};
    p.cfg.pdn = pdn;
    p.slot_for_sub[1] = 2;
    br_pdn_update_slot_map(pdn, 0, 2, true);
    client wds = { .service = QMI_SVC_WDS, .wds_sub = 1 };
    qmi_buf ind;
    const char secret[] = "private.carrier.example";
    qmi_msg_begin(&ind, QMI_INDICATION, 0, WDS_LTE_ATTACH_PARAMS_INDICATION);
    const uint8_t valid[] = { 1 };
    qmi_tlv(&ind, 0x01, valid, sizeof valid);
    qmi_tlv(&ind, 0x10, secret, sizeof secret - 1);
    qmi_msg_end(&ind);

    FILE *log = tmpfile();
    assert(log);
    fflush(stderr);
    int saved = dup(STDERR_FILENO);
    assert(saved >= 0 && dup2(fileno(log), STDERR_FILENO) >= 0);
    modem_packet(&p, &wds, ind.data, ind.size);
    wds.wds_sub = -1;
    modem_packet(&p, &wds, ind.data, ind.size);
    wds.wds_sub = 1;
    qmi_msg_begin(&ind, QMI_INDICATION, 0, WDS_LTE_ATTACH_PARAMS_INDICATION);
    const uint8_t invalid[] = { 0 };
    qmi_tlv(&ind, 0x01, invalid, sizeof invalid);
    qmi_tlv(&ind, 0x10, secret, sizeof secret - 1);
    qmi_msg_end(&ind);
    modem_packet(&p, &wds, ind.data, ind.size);
    qmi_msg_begin(&ind, QMI_INDICATION, 0, WDS_LTE_ATTACH_PARAMS_INDICATION);
    qmi_tlv(&ind, 0x10, secret, sizeof secret - 1);
    qmi_msg_end(&ind);
    modem_packet(&p, &wds, ind.data, ind.size);
    qmi_msg_begin(&ind, QMI_INDICATION, 0, 0x00a5);
    qmi_tlv(&ind, 0x10, secret, sizeof secret - 1);
    qmi_msg_end(&ind);
    modem_packet(&p, &wds, ind.data, ind.size);
    fflush(stderr);
    assert(dup2(saved, STDERR_FILENO) >= 0);
    close(saved);

    rewind(log);
    char output[2048] = {0};
    assert(fread(output, 1, sizeof output - 1, log) > 0);
    assert(strstr(output, "pdn LTE attach sub=1 slot=2 single=0 valid=1 apn_present=1 accepted=1"));
    assert(strstr(output, "pdn LTE attach sub=-1 slot=0 single=0 valid=1 apn_present=1 accepted=0"));
    assert(strstr(output, "pdn LTE attach sub=1 slot=2 single=0 valid=0 apn_present=1 accepted=0"));
    assert(!strstr(output, "msg=0x00a5"));
    assert(!strstr(output, secret));
    fclose(log);
    free(p.out);
    br_pdn_destroy(pdn);
}

static void test_wds_metadata_privacy(void) {
    FILE *log = tmpfile();
    assert(log);
    qmux_proxy p = {0};
    p.cfg.wds_metadata_log = log;
    p.cfg.wds_metadata_interface = 5;
    metadata_frame(&p, QMI_SVC_WDS, QMI_REQUEST, WDS_START_NETWORK_INTERFACE, NULL);
    metadata_frame(&p, QMI_SVC_WDS, QMI_RESPONSE, 0xaf, "proxy bind, not forwarded");
    metadata_frame(&p, QMI_SVC_WDS, QMI_REQUEST, 0x22, NULL);
    metadata_frame(&p, SVC_UIM, QMI_REQUEST, WDS_START_NETWORK_INTERFACE, NULL);
    metadata_frame(&p, QMI_SVC_WDS, QMI_INDICATION, WDS_START_NETWORK_INTERFACE, NULL);
    const uint8_t short_frame[] = { 1, 0, 0, 0, QMI_SVC_WDS, 0 };
    trace_frame(&p, '>', short_frame, sizeof short_frame, NULL);
    assert(p.wds_metadata_count == 2);
    for (unsigned i = 0; i < 200; ++i)
        metadata_frame(&p, QMI_SVC_WDS, QMI_REQUEST, WDS_BIND_MUX_DATA_PORT, NULL);
    assert(p.wds_metadata_count == 128);
    assert(fseek(log, 0, SEEK_END) == 0);
    long size = ftell(log);
    assert(size > 0 && size < 16384);
    rewind(log);
    char output[16384] = {0};
    assert(fread(output, 1, (size_t)size, log) == (size_t)size);
    assert(strstr(output, "iface=5 > guest msg=0x0020 request"));
    assert(strstr(output, "iface=5 < proxy msg=0x00af result=1 error=0x0042"));
    assert(!strstr(output, "private-apn-and-subscriber"));
    assert(!strstr(output, "707269766174652d61706e"));
    assert(!strstr(output, "0x0022"));
    assert(strstr(output, "iface=5 metadata limit reached"));
    unsigned lines = 0;
    for (char *s = output; *s; ++s) if (*s == '\n') ++lines;
    assert(lines == 129);
    fclose(log);
}

int main(void) {
    alarm(15);
    assert(qmi_wds_subscription_id(0) == 1 && qmi_wds_subscription_id(1) == 2);
    assert(qmi_wds_subscription_id(-1) < 0 && qmi_wds_subscription_id(2) < 0);
    char apn[APN_SIZE];
    assert(parse_apn((const uint8_t *)"internet", 8, apn) && !strcmp(apn, "internet"));
    assert(parse_apn((const uint8_t *)"broadband", 9, apn) && !strcmp(apn, "broadband"));
    assert(parse_apn((const uint8_t *)"\017internet.mts.ru", 16, apn) && !strcmp(apn, "internet.mts.ru"));
    char long_apn[99];
    memset(long_apn, 'a', 63);
    long_apn[63] = '.';
    memset(long_apn + 64, 'b', 34);
    long_apn[98] = 0;
    assert(parse_apn((const uint8_t *)long_apn, sizeof long_apn - 1, apn));
    assert(!strcmp(apn, long_apn));
    assert(!parse_apn(NULL, 0, apn));
    assert(!parse_apn((const uint8_t *)"abc..def", 8, apn));
    assert(!parse_apn((const uint8_t *)"-bad", 4, apn));
    assert(!parse_apn((const uint8_t *)"apn\0bad", 7, apn));
    assert(!parse_apn((const uint8_t *)"\010short", 6, apn));
    test_wds_metadata_privacy();
    test_pdn_attach_diagnostic_privacy();
    test_interfaces();
    test_selection();
    test_preemption();
    test_slot_map_and_attach_fallback();
    test_attach_invalidation();
    test_radio_recovery_via_cached_proxy();
    test_radio_recovery_without_proxy();
    test_radio_recovery();
    puts("PDN session tests passed");
}
