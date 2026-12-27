/* SPDX-License-Identifier: MIT
 *
 * OneiOS `ikernel-gpsd`: real Android GNSS -> iOS `locationd` CoreGPS XPC daemon.
 *
 * Implements Mach service `com.apple.gpsd` (`NSXPCListener` + `@protocol GPSXPCProtocol`)
 * consumed by stock iOS 27.2.1 (`24B156`) `/usr/libexec/locationd` (`CLGnssProvider` ->
 * `CLCoreGPSClient` -> `CoreGPS.framework`).
 *
 * On-demand battery-saving & One UI-safe lifecycle:
 * - Starts idle when `locationd` connects (does NOT open `/dev/gnss` yet).
 * - Opens `/dev/gnss` lazily on `proto::gpsd::Request::START`, which triggers `xnuhost`'s
 *   `gnss_link.rs` to start Android's `android.hardware.gnss.IGnss/default` v3 HAL.
 * - Streams every 88-byte `OneiOSGnssFix` from `/dev/gnss` (event-driven via GCD
 *   `DISPATCH_SOURCE_TYPE_READ`, zero polling / zero sleep) as a `proto::gpsd::Indication`
 *   (`PVTM` + `Fix { Time, Position, Velocity }`) over `NSXPCConnection` to `locationd`.
 * - Closes `/dev/gnss` immediately when the last subscription stops or disconnects, or on
 *   `SIGTERM`/`SIGINT` so `xnuhost` calls `IGnss::stop()` + `close()` and One UI regains GPS.
 */

#import <Foundation/Foundation.h>
#import <objc/message.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <math.h>
#include <notify.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <unistd.h>

#include "coregps_proto.h"

#define GNSS_DEV_PATH "/dev/gnss"

/* Matches `GPSXPC.GPSXPCProtocol` (`_TtP6GPSXPC14GPSXPCProtocol_`): single `onData:` selector. */
@protocol GPSXPCProtocol
- (void)onData:(NSData *)data;
@end

/* Optional, read-only status selectors. locationd still owns authorization and
 * START/STOP. Never create a location manager or request location updates. */
@protocol OneiOSLocationStatus <NSObject>
+ (id)activeLocationClientsWithInfo;
+ (id)appsUsingLocationWithInfo;
+ (BOOL)isLocationActiveForLocationDictionary:(NSDictionary *)client;
@end

static uint32_t clients_accuracy(Class<OneiOSLocationStatus> manager, id clients) {
    if ([clients isKindOfClass:[NSDictionary class]]) clients = [clients allValues];
    if (![clients isKindOfClass:[NSArray class]]) return COREGPS_NO_HINT;
    BOOL checkActive = [manager respondsToSelector:@selector(isLocationActiveForLocationDictionary:)];
    uint32_t best = COREGPS_NO_HINT;
    for (NSDictionary *client in clients) {
        if (![client isKindOfClass:[NSDictionary class]]) continue;
        NSNumber *started = client[@"LocationTimeStarted"];
        NSNumber *stopped = client[@"LocationTimeStopped"];
        NSNumber *accuracy = client[@"LocationDesiredAccuracy"];
        if (![started isKindOfClass:[NSNumber class]] || (stopped && ![stopped isKindOfClass:[NSNumber class]])) {
            continue;
        }
        BOOL active = !checkActive || [manager isLocationActiveForLocationDictionary:client];
        double meters = [accuracy isKindOfClass:[NSNumber class]] ? accuracy.doubleValue : NAN;
        uint32_t hint = coregps_client_accuracy([client[@"isSystemService"] boolValue], active,
                                                started.doubleValue, stopped.doubleValue, meters);
        if (hint > best) best = hint;
        if (best == COREGPS_HIGH) break;
    }
    return best;
}

/* These calls can synchronously call back into locationd. Run off the XPC
 * service queue and send only the aggregate hint back, never client details. */
static uint32_t query_accuracy(void) {
    static Class<OneiOSLocationStatus> manager;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        if (dlopen("/System/Library/Frameworks/CoreLocation.framework/CoreLocation", RTLD_LAZY | RTLD_LOCAL)) {
            manager = (Class<OneiOSLocationStatus>)NSClassFromString(@"CLLocationManager");
        }
    });
    @try {
        uint32_t best = COREGPS_NO_HINT;
        if ([manager respondsToSelector:@selector(activeLocationClientsWithInfo)]) {
            best = clients_accuracy(manager, [manager activeLocationClientsWithInfo]);
        }
        if (best != COREGPS_HIGH && [manager respondsToSelector:@selector(appsUsingLocationWithInfo)]) {
            uint32_t hint = clients_accuracy(manager, [manager appsUsingLocationWithInfo]);
            if (hint > best) best = hint;
        }
        return best;
    } @catch (NSException *error) {
        /* Existing GPS daemon permissions may not grant access to status. */
        (void)error;
        return COREGPS_NO_HINT;
    }
}

static uint64_t now_mach_continuous_ns(void) {
    static mach_timebase_info_data_t tb = {0, 0};
    if (tb.denom == 0) {
        mach_timebase_info(&tb);
        if (tb.denom == 0) {
            tb.numer = 1;
            tb.denom = 1;
        }
    }
    uint64_t ticks = mach_continuous_time();
    return (ticks / tb.denom) * tb.numer + ((ticks % tb.denom) * tb.numer) / tb.denom;
}

static int64_t now_utc_ms(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) == 0) {
        return (int64_t)tv.tv_sec * 1000LL + (int64_t)(tv.tv_usec / 1000);
    }
    return 0;
}

@interface OneiOSGpsdService : NSObject <NSXPCListenerDelegate, GPSXPCProtocol>
@property (nonatomic, strong) dispatch_queue_t queue;
@property (nonatomic, strong) NSMapTable<NSXPCConnection *, NSNumber *> *clients;
@property (nonatomic, strong) dispatch_source_t gnssSource;
@property (nonatomic, assign) int gnssFd;
@property (nonatomic, assign) bool gnssActive;
@property (nonatomic, assign) uint64_t bootTimeNs;
@property (nonatomic, assign) uint64_t deviceStartNs;
@property (nonatomic, assign) uint64_t fixesSent;
@end

@implementation OneiOSGpsdService {
    uint8_t _rxBuf[sizeof(OneiOSGnssFix)];
    size_t _rxLen;
    int _statusToken;
    int _statusBarToken;
    uint64_t _accuracyRevision;
    uint32_t _accuracy;
    bool _queryPending;
}

- (instancetype)initWithQueue:(dispatch_queue_t)queue {
    self = [super init];
    if (self) {
        _queue = queue;
        _clients = [NSMapTable strongToStrongObjectsMapTable];
        _gnssFd = -1;
        _statusToken = _statusBarToken = -1;
        _gnssActive = false;
        _bootTimeNs = now_mach_continuous_ns();
        _deviceStartNs = _bootTimeNs;
        _fixesSent = 0;
        _rxLen = 0;
    }
    return self;
}

- (void)dealloc {
    [self stopGnssStream];
}

- (void)sendIndication:(NSData *)payload to:(NSXPCConnection *)conn {
    pid_t pid = conn.processIdentifier;
    id<GPSXPCProtocol> proxy = [conn remoteObjectProxyWithErrorHandler:^(NSError *err) {
        fprintf(stderr, "ikernel-gpsd: remote onData error pid=%d: %s\n",
                pid, err.localizedDescription.UTF8String);
    }];
    [proxy onData:payload];
}

- (uint8_t)activeSubscriptions {
    uint8_t active = 0;
    for (NSNumber *subscriptions in self.clients.objectEnumerator) {
        active |= subscriptions.unsignedCharValue;
    }
    return active;
}

- (void)applyAccuracy:(uint32_t)hint revision:(uint64_t)revision {
    if (!self.gnssActive) return;
    uint32_t next = coregps_session_accuracy([self activeSubscriptions], hint, revision, _accuracyRevision);
    if (next == COREGPS_NO_HINT || next == _accuracy) return;
    if (ioctl(self.gnssFd, ONEIOS_GNSS_IOC_SET_ACCURACY, &next) == 0) _accuracy = next;
}

- (void)refreshAccuracy {
    if (!self.gnssActive) return;
    uint64_t revision = ++_accuracyRevision;
    if ([self activeSubscriptions] != COREGPS_NORMAL || (_statusToken < 0 && _statusBarToken < 0)) {
        [self applyAccuracy:COREGPS_HIGH revision:revision];
        return;
    }
    /* Bound work to one outstanding query, coalescing concurrent status changes. */
    if (_queryPending) return;
    _queryPending = true;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        @autoreleasepool {
            uint32_t hint = query_accuracy();
            dispatch_async(self.queue, ^{
                self->_queryPending = false;
                if (self->_accuracyRevision != revision) {
                    [self refreshAccuracy];
                    return;
                }
                [self applyAccuracy:hint revision:revision];
            });
        }
    });
}

- (void)subscriptionsChangedAddingClient:(BOOL)added {
    if (![self activeSubscriptions]) {
        [self stopGnssStream];
        return;
    }
    /* A new owner must not inherit a prior owner's balanced preference. */
    if (added) [self applyAccuracy:COREGPS_HIGH revision:_accuracyRevision];
    [self refreshAccuracy];
}

- (void)sendStatusForRequest:(int32_t)reqType to:(NSXPCConnection *)conn {
    uint64_t nowNs = now_mach_continuous_ns();
    uint64_t gpsdUp = (nowNs >= self.bootTimeNs) ? (nowNs - self.bootTimeNs) : 0;
    uint64_t devUp = (self.gnssActive && nowNs >= self.deviceStartNs) ? (nowNs - self.deviceStartNs) : 0;
    uint8_t buf[128];
    size_t n = coregps_encode_status_indication(buf, sizeof(buf), reqType, nowNs, gpsdUp, devUp, true, self.gnssActive);
    if (n > 0) {
        [self sendIndication:[NSData dataWithBytes:buf length:n] to:conn];
    }
}

- (void)emitFix:(const OneiOSGnssFix *)fix {
    uint8_t buf[512];
    uint64_t nowNs = now_mach_continuous_ns();
    size_t n = coregps_encode_pvtm_indication(buf, sizeof(buf), fix, nowNs, now_utc_ms());
    if (n == 0) {
        return;
    }
    self.fixesSent++;
    if (self.fixesSent == 1) {
        fprintf(stderr,
                "ikernel-gpsd: first PVTM fix sent to locationd (h_acc=%.1fm v_acc=%.1fm sats=%u/%u bytes=%zu)\n",
                fix->h_accuracy_m, fix->v_accuracy_m, fix->satellites_used, fix->satellites_in_view, n);
    }
    NSData *payload = [NSData dataWithBytes:buf length:n];
    for (NSXPCConnection *conn in self.clients) {
        if ([self.clients objectForKey:conn].unsignedCharValue) {
            [self sendIndication:payload to:conn];
        }
    }
}

- (bool)startGnssStream {
    if (self.gnssActive && self.gnssFd >= 0) {
        return true;
    }
    int fd = open(GNSS_DEV_PATH, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "ikernel-gpsd: open(%s) failed: %s\n", GNSS_DEV_PATH, strerror(errno));
        return false;
    }
    dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, self.queue);
    if (!src) {
        close(fd);
        return false;
    }
    self.gnssFd = fd;
    self.gnssActive = true;
    _accuracy = COREGPS_HIGH;
    self.deviceStartNs = now_mach_continuous_ns();
    _rxLen = 0;

    fprintf(stderr, "ikernel-gpsd: GNSS started on demand (fd=%d, clients=%lu)\n",
            fd, (unsigned long)self.clients.count);

    /* xnuhost already streams any fresh replay. A second ioctl read could duplicate it. */
    __weak OneiOSGpsdService *weakSelf = self;
    void (^statusChanged)(int) = ^(int token) {
        OneiOSGpsdService *service = weakSelf;
        if (service && service.gnssFd == fd && (token == service->_statusToken || token == service->_statusBarToken)) {
            [service refreshAccuracy];
        }
    };
    if (notify_register_dispatch("com.apple.locationd.status", &_statusToken,
                                 self.queue, statusChanged) != NOTIFY_STATUS_OK) {
        _statusToken = -1;
    }
    if (notify_register_dispatch("com.apple.locationd.statusbar", &_statusBarToken,
                                 self.queue, statusChanged) != NOTIFY_STATUS_OK) {
        _statusBarToken = -1;
    }
    dispatch_source_set_event_handler(src, ^{
        OneiOSGpsdService *strongSelf = weakSelf;
        if (!strongSelf || strongSelf.gnssFd != fd) return;

        for (;;) {
            ssize_t r = read(strongSelf.gnssFd, strongSelf->_rxBuf + strongSelf->_rxLen,
                             sizeof(OneiOSGnssFix) - strongSelf->_rxLen);
            if (r > 0) {
                strongSelf->_rxLen += (size_t)r;
                if (strongSelf->_rxLen == sizeof(OneiOSGnssFix)) {
                    OneiOSGnssFix fix;
                    memcpy(&fix, strongSelf->_rxBuf, sizeof(fix));
                    strongSelf->_rxLen = 0;
                    [strongSelf emitFix:&fix];
                }
                continue;
            }
            if (r == 0) {
                fprintf(stderr, "ikernel-gpsd: /dev/gnss EOF; stopping stream\n");
                [strongSelf stopGnssStream];
                break;
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            fprintf(stderr, "ikernel-gpsd: /dev/gnss read error: %s\n", strerror(errno));
            [strongSelf stopGnssStream];
            break;
        }
    });
    int closeFd = fd;
    dispatch_source_set_cancel_handler(src, ^{
        close(closeFd);
    });
    self.gnssSource = src;
    dispatch_resume(src);
    return true;
}

- (void)stopGnssStream {
    bool wasActive = self.gnssActive;
    self.gnssActive = false;
    ++_accuracyRevision;
    if (_statusToken >= 0) notify_cancel(_statusToken);
    if (_statusBarToken >= 0) notify_cancel(_statusBarToken);
    _statusToken = _statusBarToken = -1;
    _rxLen = 0;
    if (self.gnssSource) {
        dispatch_source_t src = self.gnssSource;
        self.gnssSource = nil;
        self.gnssFd = -1;
        dispatch_source_cancel(src);
    } else if (self.gnssFd >= 0) {
        close(self.gnssFd);
        self.gnssFd = -1;
    }
    if (wasActive) {
        /* Read failure also ends this session. A later START cannot revive other owners. */
        for (NSXPCConnection *conn in self.clients.keyEnumerator.allObjects) {
            [self.clients setObject:@0 forKey:conn];
        }
        fprintf(stderr, "ikernel-gpsd: GNSS stopped and /dev/gnss closed (fixes=%llu)\n",
                (unsigned long long)self.fixesSent);
    }
}

/* ---- GPSXPCProtocol (client -> daemon) ---- */

- (void)handleRequestData:(NSData *)data from:(NSXPCConnection *)conn {
    NSNumber *current = [self.clients objectForKey:conn];
    if (!current || !data || data.length == 0) {
        return;
    }
    CoreGpsRequestHeader req;
    if (!coregps_decode_request((const uint8_t *)data.bytes, data.length, &req) || !req.has_type) {
        fprintf(stderr, "ikernel-gpsd: ignored undecodable Request (%lu bytes)\n",
                (unsigned long)data.length);
        return;
    }

    uint64_t nowNs = now_mach_continuous_ns();
    uint8_t reply[128];

    switch (req.type) {
        case COREGPS_REQ_START:
        case COREGPS_REQ_START_EMERGENCY_PREEMPTIVE:
        case COREGPS_REQ_START_EMERGENCY_POSITION: {
            bool ok = [self startGnssStream];
            uint8_t next = coregps_subscriptions(current.unsignedCharValue, req.type, ok);
            if (next != current.unsignedCharValue) {
                [self.clients setObject:@(next) forKey:conn];
                [self subscriptionsChangedAddingClient:YES];
            }
            int32_t rc = ok ? COREGPS_RESULT_SUCCESS : COREGPS_RESULT_UNAVAILABLE;
            size_t n = coregps_encode_start_completed(reply, sizeof(reply), req.type, nowNs, rc);
            if (n > 0) {
                [self sendIndication:[NSData dataWithBytes:reply length:n] to:conn];
            }
            [self sendStatusForRequest:req.type to:conn];
            break;
        }
        case COREGPS_REQ_STOP:
        case COREGPS_REQ_STOP_EMERGENCY_PREEMPTIVE:
        case COREGPS_REQ_STOP_EMERGENCY_POSITION:
        case COREGPS_REQ_RESET:
        case COREGPS_REQ_TERMINATION_IMMINENT:
        case COREGPS_REQ_EXIT: {
            uint8_t next = coregps_subscriptions(current.unsignedCharValue, req.type, false);
            if (next != current.unsignedCharValue) {
                [self.clients setObject:@(next) forKey:conn];
                [self subscriptionsChangedAddingClient:NO];
            }
            size_t n = coregps_encode_stop_completed(reply, sizeof(reply), req.type, nowNs, COREGPS_RESULT_SUCCESS);
            if (n > 0) {
                [self sendIndication:[NSData dataWithBytes:reply length:n] to:conn];
            }
            [self sendStatusForRequest:req.type to:conn];
            break;
        }
        case COREGPS_REQ_PING:
        case COREGPS_REQ_BUILD_DEVICE:
        case COREGPS_REQ_SET_PVTM_REPORT:
        case COREGPS_REQ_SET_NMEA_HANDLER:
            [self sendStatusForRequest:req.type to:conn];
            break;
        default:
            /* Assistance / config requests: acknowledge cleanly without powering on GNSS prematurely. */
            break;
    }
}

- (void)onData:(NSData *)data {
    /* Foundation only exposes the owner on the incoming XPC call stack. */
    NSXPCConnection *conn = [NSXPCConnection currentConnection];
    if (!conn) return;
    NSData *copy = [data copy];
    dispatch_async(self.queue, ^{
        [self handleRequestData:copy from:conn];
    });
}

/* ---- NSXPCListenerDelegate ---- */

- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)conn {
    (void)listener;
    NSXPCInterface *iface = [NSXPCInterface interfaceWithProtocol:@protocol(GPSXPCProtocol)];
    conn.exportedInterface = iface;
    conn.exportedObject = self;
    conn.remoteObjectInterface = iface;

    __weak OneiOSGpsdService *weakSelf = self;
    __weak NSXPCConnection *weakConn = conn;
    void (^onDisconnect)(void) = ^{
        OneiOSGpsdService *strongSelf = weakSelf;
        if (!strongSelf) return;
        dispatch_async(strongSelf.queue, ^{
            NSXPCConnection *strongConn = weakConn;
            if (!strongConn) return;
            NSNumber *subscriptions = [strongSelf.clients objectForKey:strongConn];
            if (!subscriptions) return;
            [strongSelf.clients removeObjectForKey:strongConn];
            fprintf(stderr, "ikernel-gpsd: client disconnected (remaining=%lu)\n",
                    (unsigned long)strongSelf.clients.count);
            if (subscriptions.unsignedCharValue) [strongSelf subscriptionsChangedAddingClient:NO];
        });
    };
    conn.interruptionHandler = onDisconnect;
    conn.invalidationHandler = onDisconnect;

    dispatch_async(self.queue, ^{
        [self.clients setObject:@0 forKey:conn];
        [conn resume];
        fprintf(stderr, "ikernel-gpsd: accepted locationd/CoreGPS client pid=%d (clients=%lu)\n",
                conn.processIdentifier, (unsigned long)self.clients.count);
        /* Announce device initialized & ready (idle until Request::START). */
        [self sendStatusForRequest:COREGPS_REQ_BUILD_DEVICE to:conn];
    });
    return YES;
}

@end

int main(int argc, const char *argv[]) {
    (void)argc;
    (void)argv;
    @autoreleasepool {
        dispatch_queue_t queue = dispatch_queue_create("com.apple.gpsd.ikernel", DISPATCH_QUEUE_SERIAL);
        OneiOSGpsdService *service = [[OneiOSGpsdService alloc] initWithQueue:queue];

        signal(SIGTERM, SIG_IGN);
        signal(SIGINT, SIG_IGN);

        dispatch_source_t sigTerm = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, queue);
        dispatch_source_set_event_handler(sigTerm, ^{
            fprintf(stderr, "ikernel-gpsd: SIGTERM received; releasing /dev/gnss\n");
            [service stopGnssStream];
            exit(0);
        });
        dispatch_resume(sigTerm);

        dispatch_source_t sigInt = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGINT, 0, queue);
        dispatch_source_set_event_handler(sigInt, ^{
            fprintf(stderr, "ikernel-gpsd: SIGINT received; releasing /dev/gnss\n");
            [service stopGnssStream];
            exit(0);
        });
        dispatch_resume(sigInt);

        /* NSXPCListener -initWithMachServiceName: is marked unavailable in iOS SDK headers
         * even though iOS Foundation implements it for LaunchDaemons (used by stock gpsd). */
        typedef NSXPCListener *(*InitMachServiceFn)(
            __attribute__((ns_consumed)) id, SEL, NSString *) __attribute__((ns_returns_retained));
        InitMachServiceFn initMach = (InitMachServiceFn)objc_msgSend;
        NSXPCListener *listener =
            initMach([NSXPCListener alloc], sel_registerName("initWithMachServiceName:"), @"com.apple.gpsd");
        listener.delegate = service;
        [listener resume];

        fprintf(stderr, "ikernel-gpsd: listening on Mach service com.apple.gpsd (lazy /dev/gnss)\n");
        dispatch_main();
    }
    return 0;
}
