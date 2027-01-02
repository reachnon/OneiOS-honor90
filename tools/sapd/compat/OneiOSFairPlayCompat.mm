// SPDX-License-Identifier: GPL-3.0-or-later
//
// Adapted from tiann/iauth@9e2a1e3 (GPL-3.0-or-later) src/auth_compat.mm (and
// src/idroid_fairplayd.mm's verification contract); adapted for OneiOS.
//
// Offline FairPlay install hooks for appstored and installd, talking to
// oneios-fairplayd on 127.0.0.1:6968 over OneiOS's no-poll loopback client:
//   - appstored: -[AppInstallDownloadTask mainWithCompletionHandler:] hands the
//     store HTTPS package URL and store SINF(s) to the daemon, waits for the
//     decrypted IPA, and points package_url at the daemon's loopback asset.
//     -[AppInstallInstallTask main] releases the asset and re-injects the cached
//     SINF into the package properties.
//   - installd: +[MICodeSigningVerifier _validateSignatureAndCopyInfoForURL:
//     withOptions:error:] falls back, only for a binary digest confirmed by the
//     daemon (/v1/fairplay/verified), to the MIS info dictionary reconstructed
//     from the binary's untouched LC_CODE_SIGNATURE.
// When oneios-fairplayd has no imported authorization the old path is unchanged.
//
// Kept GPL-3.0-or-later and separate from the BSD-2-Clause-Patent OneiOSAppleID.mm on
// purpose: iauth is GPL and its code is never laundered into a permissive file. The
// coupling is the thin BSD bridges declared in OneiOSFairPlayCompat.h.

#if defined(__APPLE__) && defined(__OBJC__)

#import "OneiOSFairPlayCompat.h"
#include "OneiOSCompatLogic.h"
#include "OneiOSLoopback.h"
#import "OneiOSSignInCompat.h"

#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <objc/message.h>
#include <os/lock.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

namespace {

constexpr uint16_t kFairplayPort = ONEIOS_FAIRPLAY_PORT;
constexpr const char *const kAssetPath = ONEIOS_FAIRPLAY_ASSET_PATH;
constexpr const char *const kAssetRemovePath = ONEIOS_FAIRPLAY_ASSET_REMOVE_PATH;
constexpr const char *const kStatusPath = ONEIOS_FAIRPLAY_STATUS_PATH;

int64_t monotonic_ms() {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec / 1000000L);
  struct timeval tv;
  gettimeofday(&tv, nullptr);
  return static_cast<int64_t>(tv.tv_sec) * 1000LL + static_cast<int64_t>(tv.tv_usec / 1000L);
}

unsigned long long parse_u64_obj(id obj) {
  if ([obj isKindOfClass:[NSNumber class]]) return [(NSNumber *)obj unsignedLongLongValue];
  if ([obj isKindOfClass:[NSString class]]) {
    const char *s = [(NSString *)obj UTF8String];
    return s ? strtoull(s, nullptr, 10) : 0ULL;
  }
  return 0ULL;
}

id get_ivar_obj(id obj, const char *name) {
  if (!obj || !name) return nil;
  Class cls = object_getClass(obj);
  while (cls) {
    Ivar iv = class_getInstanceVariable(cls, name);
    if (iv) return object_getIvar(obj, iv);
    cls = class_getSuperclass(cls);
  }
  return nil;
}

void set_property_values_ivar(id obj, id value) {
  if (!obj) return;
  Class cls = object_getClass(obj);
  while (cls) {
    Ivar iv = class_getInstanceVariable(cls, "_propertyValues");
    if (iv) {
      object_setIvar(obj, iv, value);
      return;
    }
    cls = class_getSuperclass(cls);
  }
}

NSData *fairplay_json_request(NSString *method, NSString *path, NSData *body, long *statusOut) {
  long status = 0;
  NSString *contentType = nil;
  const char *wanted = oneios_fairplay_request_content_type_c(method.UTF8String, path.UTF8String);
  if (wanted) contentType = [NSString stringWithUTF8String:wanted];
  NSData *response = oneios_fairplay_loopback_request(kFairplayPort, method, path, contentType, body, &status);
  if (statusOut) *statusOut = status;
  return response;
}

id parse_json_object(NSData *data) {
  if (data.length == 0) return nil;
  id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
  return [obj isKindOfClass:[NSDictionary class]] ? obj : nil;
}

// --- Caches keyed by item id and bundle id (small, per process) ------------------------------------

pthread_mutex_t g_fp_mu = PTHREAD_MUTEX_INITIALIZER;
NSMutableDictionary<NSString *, NSData *> *g_sinf_cache = nil;
NSMutableDictionary<NSString *, NSArray<NSData *> *> *g_sinfs_cache = nil;
NSMutableDictionary<NSString *, NSString *> *g_fp_asset_cache = nil;
id g_progress_cache = nil;
IMP g_orig_progress_cache_init = nullptr;
BOOL g_h_progress_cache_init = NO;

id hook_progress_cache_init(id self, SEL _cmd) {
  id res = g_orig_progress_cache_init
               ? reinterpret_cast<id (*)(id, SEL)>(g_orig_progress_cache_init)(self, _cmd)
               : nil;
  if (res != nil) {
    pthread_mutex_lock(&g_fp_mu);
    g_progress_cache = res;
    pthread_mutex_unlock(&g_fp_mu);
  }
  return res;
}

void fairplay_push_progress_cache(NSString *bid, unsigned long long rxBytes, unsigned long long expectedBytes,
                                  double throughputBps, BOOL logEvent) {
  if (![bid isKindOfClass:[NSString class]] || bid.length == 0) return;
  id cache = nil;
  pthread_mutex_lock(&g_fp_mu);
  cache = g_progress_cache;
  pthread_mutex_unlock(&g_fp_mu);
  if (!cache) {
    if (logEvent) {
      oneios_fairplay_note([NSString stringWithFormat:@"FairPlay progress cache unavailable bundle=%@", bid]);
    }
    return;
  }
  id qObj = get_ivar_obj(cache, "_dispatchQueue");
  if (!qObj) return;
  dispatch_queue_t q = (dispatch_queue_t)qObj;
  NSString *bidCopy = [bid copy];
  dispatch_async(q, ^{
    @autoreleasepool {
      id storeObj = get_ivar_obj(cache, "_progressStore");
      id nc = get_ivar_obj(cache, "_notificationCenter");
      id info = [storeObj isKindOfClass:[NSDictionary class]] ? ((NSDictionary *)storeObj)[bidCopy] : nil;
      id asd = info ? get_ivar_obj(info, "_asdProgress") : nil;
      if (!asd) {
        if (logEvent) {
          oneios_fairplay_note([NSString stringWithFormat:@"FairPlay progress cache miss bundle=%@ store=%d info=%d",
                                                          bidCopy, storeObj != nil ? 1 : 0, info != nil ? 1 : 0]);
        }
        return;
      }
      int64_t totalUnits = 1000LL;
      SEL selTotal = sel_registerName("totalUnitCount");
      if ([asd respondsToSelector:selTotal]) {
        const int64_t curTotal = reinterpret_cast<int64_t (*)(id, SEL)>(objc_msgSend)(asd, selTotal);
        if (curTotal > 0LL) totalUnits = curTotal;
      }
      const int64_t overallUnits = oneios_fairplay_overall_progress_units_c(rxBytes, expectedBytes, totalUnits);
      const int64_t dlTotal = (expectedBytes > 0ULL && expectedBytes <= static_cast<unsigned long long>(INT64_MAX))
                                  ? static_cast<int64_t>(expectedBytes)
                                  : 0LL;
      int64_t dlDone = (rxBytes <= static_cast<unsigned long long>(INT64_MAX)) ? static_cast<int64_t>(rxBytes)
                                                                                : dlTotal;
      if (dlTotal > 0LL && dlDone > dlTotal) dlDone = dlTotal;
      SEL selSetPhase = sel_registerName("setPhase:");
      SEL selSetCompleted = sel_registerName("setCompletedUnitCount:");
      SEL selSetTotal = sel_registerName("setTotalUnitCount:");
      SEL selSetDlDone = sel_registerName("setDownloadCompletedUnitCount:");
      SEL selSetDlTotal = sel_registerName("setDownloadTotalUnitCount:");
      SEL selSetThroughput = sel_registerName("setThroughput:");
      if ([asd respondsToSelector:selSetPhase])
        reinterpret_cast<void (*)(id, SEL, int64_t)>(objc_msgSend)(asd, selSetPhase, 2LL);
      if ([asd respondsToSelector:selSetTotal])
        reinterpret_cast<void (*)(id, SEL, int64_t)>(objc_msgSend)(asd, selSetTotal, totalUnits);
      if ([asd respondsToSelector:selSetCompleted])
        reinterpret_cast<void (*)(id, SEL, int64_t)>(objc_msgSend)(asd, selSetCompleted, overallUnits);
      if (dlTotal > 0LL && [asd respondsToSelector:selSetDlTotal])
        reinterpret_cast<void (*)(id, SEL, int64_t)>(objc_msgSend)(asd, selSetDlTotal, dlTotal);
      if (dlTotal > 0LL && [asd respondsToSelector:selSetDlDone])
        reinterpret_cast<void (*)(id, SEL, int64_t)>(objc_msgSend)(asd, selSetDlDone, dlDone);
      if (throughputBps >= 0.0 && [asd respondsToSelector:selSetThroughput])
        reinterpret_cast<void (*)(id, SEL, double)>(objc_msgSend)(asd, selSetThroughput, throughputBps);

      id snap = [asd respondsToSelector:@selector(copy)] ? [asd copy] : asd;
      id ncQueueObj = nc ? get_ivar_obj(nc, "_dispatchQueue") : nil;
      if (nc && ncQueueObj && snap) {
        dispatch_queue_t ncQueue = (dispatch_queue_t)ncQueueObj;
        dispatch_async(ncQueue, ^{
          @autoreleasepool {
            id clientsObj = get_ivar_obj(nc, "_notificationClients");
            NSArray *clients = [clientsObj isKindOfClass:[NSArray class]] ? [(NSArray *)clientsObj copy] : nil;
            NSArray *arr = @[ snap ];
            SEL selDeliver = sel_registerName("deliverProgress:withBarrierBlock:");
            // deliverProgress:withBarrierBlock: forwards the barrier block to libdispatch;
            // passing nil triggers _dispatch_bug_client ("NULL was passed where a block should have been").
            void (^noopBarrier)(void) = ^{};
            unsigned long sent = 0UL;
            for (id client in clients) {
              if ([client respondsToSelector:selDeliver]) {
                reinterpret_cast<void (*)(id, SEL, id, id)>(objc_msgSend)(client, selDeliver, arr, noopBarrier);
                sent++;
              }
            }
            if (logEvent) {
              oneios_fairplay_note([NSString stringWithFormat:
                                    @"FairPlay progress pushed bundle=%@ phase=2 units=%lld/%lld dl=%lld/%lld clients=%lu",
                                    bidCopy, overallUnits, totalUnits, dlDone, dlTotal, sent]);
            }
          }
        });
      }
    }
  });
}

NSString *item_cache_key(unsigned long long item_id) {
  char buf[64] = "";
  if (!oneios_fairplay_cache_key_item_c(buf, sizeof buf, item_id)) return nil;
  return [NSString stringWithUTF8String:buf];
}

NSString *bundle_cache_key(NSString *bid) {
  if (![bid isKindOfClass:[NSString class]] || bid.length == 0) return nil;
  char buf[256] = "";
  if (!oneios_fairplay_cache_key_bundle_c(buf, sizeof buf, bid.UTF8String)) return nil;
  return [NSString stringWithUTF8String:buf];
}

void cache_sinf(unsigned long long itemId, NSString *bid, NSData *sinf) {
  if (sinf.length == 0) return;
  NSString *ik = item_cache_key(itemId);
  NSString *bk = bundle_cache_key(bid);
  pthread_mutex_lock(&g_fp_mu);
  if (!g_sinf_cache) g_sinf_cache = [NSMutableDictionary dictionary];
  if (ik) g_sinf_cache[ik] = [sinf copy];
  if (bk) g_sinf_cache[bk] = [sinf copy];
  pthread_mutex_unlock(&g_fp_mu);
  if (itemId > 0) {
    char path[256] = "";
    if (oneios_fairplay_sinf_cache_path_c(path, sizeof path, itemId)) {
      int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
      if (fd >= 0) {
        ssize_t ignored = write(fd, sinf.bytes, sinf.length);
        (void)ignored;
        close(fd);
      }
    }
  }
}

NSData *load_sinf(unsigned long long itemId, NSString *bid) {
  NSString *ik = item_cache_key(itemId);
  NSString *bk = bundle_cache_key(bid);
  NSData *found = nil;
  pthread_mutex_lock(&g_fp_mu);
  if (g_sinf_cache) {
    if (ik) found = g_sinf_cache[ik];
    if (!found && bk) found = g_sinf_cache[bk];
  }
  pthread_mutex_unlock(&g_fp_mu);
  if (found.length > 0) return found;
  if (itemId > 0) {
    char path[256] = "";
    if (oneios_fairplay_sinf_cache_path_c(path, sizeof path, itemId)) {
      NSData *disk = [NSData dataWithContentsOfFile:[NSString stringWithUTF8String:path]];
      if (disk.length > 0) return disk;
    }
  }
  return nil;
}

NSArray<NSData *> *extract_sinfs_array(id sinfsObj) {
  if (![sinfsObj isKindOfClass:[NSArray class]]) return nil;
  NSArray *arr = (NSArray *)sinfsObj;
  BOOL allDictsWithId = arr.count > 1;
  if (allDictsWithId) {
    for (id entry in arr) {
      if (![entry isKindOfClass:[NSDictionary class]] || entry[@"id"] == nil) {
        allDictsWithId = NO;
        break;
      }
    }
  }
  NSArray *ordered = allDictsWithId
                         ? [arr sortedArrayUsingComparator:^NSComparisonResult(id a, id b) {
                             unsigned long long ia = parse_u64_obj(a[@"id"]);
                             unsigned long long ib = parse_u64_obj(b[@"id"]);
                             if (ia < ib) return NSOrderedAscending;
                             if (ia > ib) return NSOrderedDescending;
                             return NSOrderedSame;
                           }]
                         : arr;
  NSMutableArray<NSData *> *out = [NSMutableArray array];
  for (id entry in ordered) {
    if ([entry isKindOfClass:[NSData class]] && [(NSData *)entry length] > 0) {
      [out addObject:entry];
    } else if ([entry isKindOfClass:[NSDictionary class]] && [entry[@"sinf"] isKindOfClass:[NSData class]]) {
      NSData *s = (NSData *)entry[@"sinf"];
      if (s.length > 0) [out addObject:s];
    }
  }
  return out.count > 0 ? out : nil;
}

void cache_sinfs(unsigned long long itemId, NSString *bid, NSArray<NSData *> *sinfs) {
  if (sinfs.count == 0) return;
  NSArray<NSData *> *copy = [[NSArray alloc] initWithArray:sinfs copyItems:YES];
  NSString *ik = item_cache_key(itemId);
  NSString *bk = bundle_cache_key(bid);
  pthread_mutex_lock(&g_fp_mu);
  if (!g_sinfs_cache) g_sinfs_cache = [NSMutableDictionary dictionary];
  if (ik) g_sinfs_cache[ik] = copy;
  if (bk) g_sinfs_cache[bk] = copy;
  pthread_mutex_unlock(&g_fp_mu);
}

NSArray<NSData *> *load_sinfs(unsigned long long itemId, NSString *bid) {
  NSString *ik = item_cache_key(itemId);
  NSString *bk = bundle_cache_key(bid);
  NSArray<NSData *> *found = nil;
  pthread_mutex_lock(&g_fp_mu);
  if (g_sinfs_cache) {
    if (ik) found = g_sinfs_cache[ik];
    if (!found && bk) found = g_sinfs_cache[bk];
  }
  pthread_mutex_unlock(&g_fp_mu);
  return found.count > 0 ? found : nil;
}

extern "C" void oneios_fairplay_cache_song_list(NSDictionary *responseDict) {
  if (![responseDict isKindOfClass:[NSDictionary class]]) return;
  id list = responseDict[@"songList"];
  if (![list isKindOfClass:[NSArray class]]) return;
  for (id entry in (NSArray *)list) {
    if (![entry isKindOfClass:[NSDictionary class]]) continue;
    NSDictionary *song = (NSDictionary *)entry;
    NSDictionary *meta =
        [song[@"metadata"] isKindOfClass:[NSDictionary class]] ? (NSDictionary *)song[@"metadata"] : nil;
    unsigned long long itemId = parse_u64_obj(song[@"songId"] ?: song[@"itemId"] ?: meta[@"itemId"]);
    NSString *bid = nil;
    id rawBid = meta[@"softwareVersionBundleId"] ?: meta[@"bundleId"] ?: song[@"bundleId"];
    if ([rawBid isKindOfClass:[NSString class]] && [(NSString *)rawBid length] > 0) bid = (NSString *)rawBid;
    NSArray<NSData *> *sinfs = extract_sinfs_array(song[@"sinfs"]);
    if (sinfs.count == 0 && [song[@"sinf"] isKindOfClass:[NSData class]] && [(NSData *)song[@"sinf"] length] > 0)
      sinfs = @[ (NSData *)song[@"sinf"] ];
    if (sinfs.count == 0 || (itemId == 0 && bid.length == 0)) continue;
    cache_sinfs(itemId, bid, sinfs);
    cache_sinf(itemId, bid, sinfs[0]);
    oneios_fairplay_note([NSString stringWithFormat:@"FairPlay cached songList SINF item=%llu bundle=%@ count=%lu bytes=%lu",
                                                    itemId, bid ?: @"nil", static_cast<unsigned long>(sinfs.count),
                                                    static_cast<unsigned long>(sinfs[0].length)]);
  }
}

void fairplay_remove_asset_id(NSString *assetId) {
  if (assetId.length == 0 || !oneios_fairplay_asset_id_valid_c(assetId.UTF8String)) return;
  NSData *body = [NSJSONSerialization dataWithJSONObject:@{@"id" : assetId} options:0 error:nil];
  if (body.length == 0) return;
  (void)fairplay_json_request(@"POST", [NSString stringWithUTF8String:kAssetRemovePath], body, nullptr);
}

void fairplay_track_asset(unsigned long long itemId, NSString *bid, NSString *assetId) {
  if (assetId.length == 0) return;
  NSString *ik = item_cache_key(itemId);
  NSString *bk = bundle_cache_key(bid);
  NSString *prev = nil;
  pthread_mutex_lock(&g_fp_mu);
  if (!g_fp_asset_cache) g_fp_asset_cache = [NSMutableDictionary dictionary];
  if (ik) {
    prev = g_fp_asset_cache[ik];
    g_fp_asset_cache[ik] = [assetId copy];
  }
  if (bk) {
    if (prev.length == 0) prev = g_fp_asset_cache[bk];
    g_fp_asset_cache[bk] = [assetId copy];
  }
  pthread_mutex_unlock(&g_fp_mu);
  if (prev.length > 0 && ![prev isEqualToString:assetId]) fairplay_remove_asset_id(prev);
}

NSString *fairplay_pop_asset(unsigned long long itemId, NSString *bid) {
  NSString *ik = item_cache_key(itemId);
  NSString *bk = bundle_cache_key(bid);
  NSString *found = nil;
  pthread_mutex_lock(&g_fp_mu);
  if (g_fp_asset_cache) {
    if (ik) {
      found = g_fp_asset_cache[ik];
      if (found) [g_fp_asset_cache removeObjectForKey:ik];
    }
    if (bk) {
      NSString *byBid = g_fp_asset_cache[bk];
      NSString *byItem = found;
      if (byItem.length == 0) found = byBid;
      if (byBid && (byItem.length == 0 || [byBid isEqualToString:byItem]))
        [g_fp_asset_cache removeObjectForKey:bk];
    }
  }
  pthread_mutex_unlock(&g_fp_mu);
  return found;
}

// --- appstored: offline FairPlay download/install hooks --------------------------------------------

BOOL fairplay_available() {
  long status = 0;
  NSData *resp = fairplay_json_request(@"GET", [NSString stringWithUTF8String:kStatusPath], nil, &status);
  if (status != 200 || resp.length == 0) return NO;
  id obj = parse_json_object(resp);
  return obj && [obj[@"available"] boolValue] ? YES : NO;
}

unsigned long long fairplay_read_daemon_rx_bytes() {
  int64_t val = 0;
  size_t len = sizeof(val);
  if (sysctlbyname("kern.oneios.fairplayd_rx_bytes", &val, &len, nullptr, 0) == 0 && len == sizeof(val) && val > 0)
    return static_cast<unsigned long long>(val);
  return 0ULL;
}

BOOL fairplay_prepare_asset(id dlTask, NSString *sourceURL, NSArray<NSData *> *sinfs, unsigned long long itemId,
                            NSString *bid, unsigned long long expectedBytes, NSString *__autoreleasing *outURL,
                            unsigned long long *outSize, BOOL *outPlaintextVerified, BOOL *outPassthrough) {
  if (sourceURL.length == 0) return NO;
  const unsigned long long rxStart = fairplay_read_daemon_rx_bytes();
  NSMutableDictionary *req = [NSMutableDictionary dictionaryWithDictionary:@{
    @"url" : sourceURL,
    @"item_id" : [NSString stringWithFormat:@"%llu", itemId],
    @"bundle_id" : bid ?: @"",
  }];
  if (sinfs.count > 0) {
    NSMutableArray<NSString *> *b64 = [NSMutableArray arrayWithCapacity:sinfs.count];
    for (NSData *s in sinfs) {
      if ([s isKindOfClass:[NSData class]] && s.length > 0)
        [b64 addObject:[s base64EncodedStringWithOptions:0]];
    }
    if (b64.count > 0) req[@"sinfs"] = b64;
  }
  NSData *body = [NSJSONSerialization dataWithJSONObject:req options:0 error:nil];
  long st = 0;
  NSData *resp =
      body.length > 0 ? fairplay_json_request(@"POST", [NSString stringWithUTF8String:kAssetPath], body, &st) : nil;
  if (st != 200 || resp.length == 0) {
    oneios_fairplay_note([NSString stringWithFormat:@"FairPlay asset queue failed item=%llu status=%ld", itemId, st]);
    return NO;
  }
  id obj = parse_json_object(resp);
  NSString *assetId = obj ? obj[@"id"] : nil;
  if (![assetId isKindOfClass:[NSString class]] || !oneios_fairplay_asset_id_valid_c(assetId.UTF8String)) {
    oneios_fairplay_note([NSString stringWithFormat:@"FairPlay asset queue invalid response item=%llu", itemId]);
    return NO;
  }
  char statusPathC[256] = "";
  char assetURLC[256] = "";
  if (!oneios_fairplay_asset_status_path_c(statusPathC, sizeof statusPathC, assetId.UTF8String) ||
      !oneios_fairplay_asset_url_c(assetURLC, sizeof assetURLC, assetId.UTF8String))
    return NO;
  NSString *statusPath = [NSString stringWithUTF8String:statusPathC];

  id installInfo = get_ivar_obj(dlTask, "_installInfo");
  id rawProgress = get_ivar_obj(installInfo, "_downloadProgress");
  NSProgress *dlProgress = [rawProgress isKindOfClass:[NSProgress class]] ? (NSProgress *)rawProgress : nil;
  unsigned long long progressTotal = expectedBytes;
  if (progressTotal == 0ULL && dlProgress && dlProgress.totalUnitCount > 0)
    progressTotal = static_cast<unsigned long long>(dlProgress.totalUnitCount);
  unsigned long long lastReportedUnits = 0ULL;
  BOOL touchedProgress = NO;
  if (dlProgress && progressTotal > 0ULL && progressTotal <= static_cast<unsigned long long>(INT64_MAX)) {
    if (dlProgress.totalUnitCount <= 0) dlProgress.totalUnitCount = static_cast<int64_t>(progressTotal);
    const unsigned long long initial = oneios_fairplay_progress_units_c(0ULL, progressTotal);
    if (initial > 0ULL && dlProgress.completedUnitCount < static_cast<int64_t>(initial)) {
      dlProgress.completedUnitCount = static_cast<int64_t>(initial);
      lastReportedUnits = initial;
      touchedProgress = YES;
    }
  }
  oneios_fairplay_note([NSString stringWithFormat:@"FairPlay asset queued item=%llu id=%@ progress=%d expected=%llu",
                                                  itemId, assetId, dlProgress ? 1 : 0, progressTotal]);
  const int64_t startedMs = monotonic_ms();
  // Immediately transition App Store UI from Waiting spinner to Downloading circular progress ring.
  fairplay_push_progress_cache(bid, 0ULL, progressTotal, 0.0, YES);
  unsigned long long lastPushedRx = 0ULL;
  int64_t lastPushMs = startedMs;
  const int64_t deadline = startedMs + 15LL * 60LL * 1000LL;
  for (;;) {
    if (dlTask && [dlTask respondsToSelector:sel_registerName("isCancelled")] &&
        reinterpret_cast<BOOL (*)(id, SEL)>(objc_msgSend)(dlTask, sel_registerName("isCancelled"))) {
      oneios_fairplay_note([NSString stringWithFormat:@"FairPlay asset cancelled item=%llu id=%@", itemId, assetId]);
      if (touchedProgress && dlProgress) dlProgress.completedUnitCount = 0;
      fairplay_remove_asset_id(assetId);
      return NO;
    }
    const int64_t nowMs = monotonic_ms();
    if (nowMs >= deadline) {
      oneios_fairplay_note([NSString stringWithFormat:@"FairPlay asset timeout item=%llu id=%@", itemId, assetId]);
      if (touchedProgress && dlProgress) dlProgress.completedUnitCount = 0;
      fairplay_remove_asset_id(assetId);
      return NO;
    }
    long sst = 0;
    NSData *sr = fairplay_json_request(@"GET", statusPath, nil, &sst);
    if (sst != 200 || sr.length == 0) {
      oneios_fairplay_note([NSString stringWithFormat:@"FairPlay asset status failed item=%llu status=%ld", itemId, sst]);
      if (touchedProgress && dlProgress) dlProgress.completedUnitCount = 0;
      return NO;
    }
    id so = parse_json_object(sr);
    if (!so) {
      if (touchedProgress && dlProgress) dlProgress.completedUnitCount = 0;
      return NO;
    }
    NSDictionary *dict = (NSDictionary *)so;
    NSString *state = [dict[@"state"] isKindOfClass:[NSString class]] ? dict[@"state"] : nil;
    if ([state isEqualToString:@"ready"]) {
      fairplay_track_asset(itemId, bid, assetId);
      const unsigned long long readySize = parse_u64_obj(dict[@"bytes"]);
      if (outURL) *outURL = [NSString stringWithUTF8String:assetURLC];
      if (outSize) *outSize = readySize;
      if (outPlaintextVerified) *outPlaintextVerified = [dict[@"plaintext_verified"] boolValue] ? YES : NO;
      if (outPassthrough) *outPassthrough = [dict[@"passthrough"] boolValue] ? YES : NO;
      if (dlProgress && progressTotal > 0ULL && progressTotal <= static_cast<unsigned long long>(INT64_MAX)) {
        const unsigned long long nearDone =
            progressTotal >= 100ULL ? ((progressTotal / 100ULL) * 95ULL) : progressTotal;
        if (nearDone > lastReportedUnits) dlProgress.completedUnitCount = static_cast<int64_t>(nearDone);
      }
      const unsigned long long finalExpected = readySize > 0ULL ? readySize : progressTotal;
      fairplay_push_progress_cache(bid, finalExpected, finalExpected, 0.0, YES);
      return YES;
    }
    if ([state isEqualToString:@"failed"]) {
      NSString *err = [dict[@"error"] isKindOfClass:[NSString class]] ? dict[@"error"] : @"unknown";
      oneios_fairplay_note([NSString stringWithFormat:@"FairPlay asset failed item=%llu error=%@", itemId, err]);
      if (touchedProgress && dlProgress) dlProgress.completedUnitCount = 0;
      fairplay_remove_asset_id(assetId);
      return NO;
    }
    unsigned long long daemonExpected = parse_u64_obj(dict[@"expected_bytes"]);
    unsigned long long rxDelta = parse_u64_obj(dict[@"downloaded_bytes"]);
    if (daemonExpected > 0ULL && daemonExpected <= static_cast<unsigned long long>(INT64_MAX)) {
      progressTotal = daemonExpected;
      if (dlProgress && dlProgress.totalUnitCount != static_cast<int64_t>(progressTotal))
        dlProgress.totalUnitCount = static_cast<int64_t>(progressTotal);
    }
    if (rxDelta == 0ULL) {
      const unsigned long long rxNow = fairplay_read_daemon_rx_bytes();
      rxDelta = (rxNow >= rxStart) ? (rxNow - rxStart) : 0ULL;
    }
    if (dlProgress && progressTotal > 0ULL && progressTotal <= static_cast<unsigned long long>(INT64_MAX)) {
      const unsigned long long units = oneios_fairplay_progress_units_c(rxDelta, progressTotal);
      if (units > lastReportedUnits) {
        dlProgress.completedUnitCount = static_cast<int64_t>(units);
        lastReportedUnits = units;
        touchedProgress = YES;
      }
    }
    if (rxDelta > lastPushedRx || (nowMs - lastPushMs) >= 1000LL) {
      const double elapsedSec = static_cast<double>(nowMs > startedMs ? (nowMs - startedMs) : 1LL) / 1000.0;
      const double bps = elapsedSec > 0.0 ? (static_cast<double>(rxDelta) / elapsedSec) : 0.0;
      fairplay_push_progress_cache(bid, rxDelta, progressTotal, bps, NO);
      lastPushedRx = rxDelta;
      lastPushMs = nowMs;
    }
    usleep(oneios_fairplay_poll_interval_us_c(static_cast<long long>(nowMs - startedMs)));
  }
}

BOOL register_hook(Class target, const char *selectorName, const char *expectedRet, const char *const *expectedArgs,
                   unsigned argCount, IMP replacement, IMP *originalOut, BOOL *hookedFlag, NSString *label,
                   NSError **error);

// --- appstored: zero-VM FairPlay auto-enrollment trigger (UniXNU/AppleAuthStore PR #12) ---------
// oneios-anisetted's /v1/fairplay/auto_enroll runs kbsync + commerce/machine/authorize + keybag
// decryption itself and writes 16-byte .cred files (its fpdec reads them; this daemon mirrors them
// into its own credentials/ directory). Ask once per DSID on a buy-host store request when no
// credential is armed yet.
pthread_mutex_t g_fp_enroll_trigger_mu = PTHREAD_MUTEX_INITIALIZER;
unsigned long long g_fp_enroll_done_dsid = 0ULL;
unsigned long long g_fp_enroll_last_dsid = 0ULL;
int64_t g_fp_enroll_last_ms = 0LL;

}  // namespace

void oneios_fairplay_auto_enroll_done(unsigned long long dsid) {
  pthread_mutex_lock(&g_fp_enroll_trigger_mu);
  if (dsid != 0ULL) g_fp_enroll_done_dsid = dsid;
  pthread_mutex_unlock(&g_fp_enroll_trigger_mu);
}

void oneios_fairplay_auto_enroll_reset_for_test(void) {
  pthread_mutex_lock(&g_fp_enroll_trigger_mu);
  g_fp_enroll_done_dsid = 0ULL;
  g_fp_enroll_last_dsid = 0ULL;
  g_fp_enroll_last_ms = 0LL;
  pthread_mutex_unlock(&g_fp_enroll_trigger_mu);
}

void oneios_fairplay_auto_enroll_on_request(NSURLRequest *request) {
  if (![request isKindOfClass:[NSURLRequest class]]) return;
  const char *prog = getprogname();
  if (!prog || strcmp(prog, "appstored") != 0) return;
  NSURL *url = request.URL;
  NSString *host = url.host.lowercaseString;
  if (host.length == 0 || !oneios_fp_is_buy_host_c(host.UTF8String)) return;
  NSString *base = oneios_fairplay_anisette_base();
  if (base.length == 0 || !oneios_anisette_is_loopback_url(base.UTF8String)) return;
  NSString *tok = [request valueForHTTPHeaderField:@"X-Token"];
  NSString *dsidStr = [request valueForHTTPHeaderField:@"X-Dsid"];
  if (dsidStr.length == 0) dsidStr = [request valueForHTTPHeaderField:@"iCloud-DSID"];
  if (tok.length == 0 || tok.length > 4096 || dsidStr.length == 0) return;
  unsigned long long dsid = strtoull(dsidStr.UTF8String, nullptr, 10);
  if (dsid == 0ULL) return;
  const int armed = access(ONEIOS_FP_ARMED_MARKER_PATH, F_OK) == 0 ? 1 : 0;
  const int64_t now = monotonic_ms();
  pthread_mutex_lock(&g_fp_enroll_trigger_mu);
  const int go = oneios_fp_should_auto_enroll_c(1, 1, armed, dsid, 1, g_fp_enroll_done_dsid, g_fp_enroll_last_dsid,
                                                (long long)now, (long long)g_fp_enroll_last_ms);
  if (go) {
    g_fp_enroll_last_dsid = dsid;
    g_fp_enroll_last_ms = now;
  }
  pthread_mutex_unlock(&g_fp_enroll_trigger_mu);
  if (!go) return;
  char pod[16] = "";
  (void)oneios_fairplay_enroll_pod_c(host.UTF8String, pod, sizeof pod);
  NSString *podLabel = pod[0] ? [NSString stringWithUTF8String:pod] : @"none";
  NSString *sf = [request valueForHTTPHeaderField:@"X-Apple-Store-Front"];
  char body[4600];
  if (!oneios_fp_auto_enroll_json_c(body, sizeof body, dsid, tok.UTF8String, pod[0] ? pod : nullptr,
                                    sf.length > 0 ? sf.UTF8String : nullptr))
    return;
  NSData *payload = [NSData dataWithBytes:body length:strlen(body)];
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
    @autoreleasepool {
      long status = 0;
      (void)oneios_fairplay_loopback_request(ONEIOS_FAIRPLAY_ANISETTE_PORT, @"POST", @"/v1/fairplay/auto_enroll",
                                             @"application/json", payload, &status);
      if (status == 200 || status == 409) oneios_fairplay_auto_enroll_done(dsid);
      oneios_fairplay_note([NSString stringWithFormat:@"zero-VM fp auto_enroll dsid=%llu pod=%@ status=%ld", dsid,
                                                      podLabel, status]);
    }
  });
}

namespace {

BOOL rewrite_package_asset(id pkg, id pprops, NSString *urlStr, unsigned long long fileSize,
                           unsigned long long uncompressedSize, NSData *sinf, unsigned long long itemId,
                           NSString *bid) {
  NSURL *newURL = urlStr.length > 0 ? [NSURL URLWithString:urlStr] : nil;
  if (!newURL || ![pprops isKindOfClass:[NSDictionary class]]) return NO;
  NSMutableDictionary *mut = [pprops isKindOfClass:[NSMutableDictionary class]]
                                 ? (NSMutableDictionary *)pprops
                                 : [(NSDictionary *)pprops mutableCopy];
  const unsigned long long oldDisk = parse_u64_obj(mut[@"disk_usage"]);
  const unsigned long long newDisk = oneios_fairplay_disk_usage_c(oldDisk, fileSize, uncompressedSize);

  mut[@"package_url"] = newURL;
  [mut removeObjectForKey:@"dp_info"];
  [mut removeObjectForKey:@"clear_hash_array"];
  [mut removeObjectForKey:@"data_promise_id"];
  [mut removeObjectForKey:@"variant_id"];
  [mut removeObjectForKey:@"bytes_offset"];
  [mut removeObjectForKey:@"bytes_remaining"];
  [mut removeObjectForKey:@"delta_algorithm"];
  mut[@"compression"] = @0;
  mut[@"streaming_zip"] = @0;
  if (fileSize > 0)
    mut[@"bytes_total"] = @(fileSize);
  else
    [mut removeObjectForKey:@"bytes_total"];
  if (newDisk > 0) mut[@"disk_usage"] = @(newDisk);
  // No chunk hashes: the original hashes cannot describe the decrypted bytes.
  [mut removeObjectForKey:@"hash_array"];
  [mut removeObjectForKey:@"hash_size"];
  [mut removeObjectForKey:@"hash_type"];
  if (sinf.length > 0) {
    mut[@"sinf"] = sinf;
    cache_sinf(itemId, bid, sinf);
  }
  if (mut != pprops) set_property_values_ivar(pkg, mut);
  return YES;
}

IMP g_orig_app_dl_main = nullptr;
BOOL g_h_app_dl_main = NO;
__thread int t_in_app_dl = 0;

void hook_app_dl_main(id self, SEL _cmd, id handler) {
  if (t_in_app_dl == 0 && self != nil) {
    t_in_app_dl++;
    @autoreleasepool {
      id pkg = get_ivar_obj(self, "_package");
      id inst = get_ivar_obj(self, "_install");
      id pprops = get_ivar_obj(pkg, "_propertyValues");
      id iprops = get_ivar_obj(inst, "_propertyValues");
      unsigned long long itemId = 0;
      NSString *bid = nil;
      if ([iprops isKindOfClass:[NSDictionary class]]) {
        NSDictionary *idict = (NSDictionary *)iprops;
        itemId = parse_u64_obj(idict[@"item_id"] ?: idict[@"adam_id"]);
        if ([idict[@"bundle_id"] isKindOfClass:[NSString class]]) bid = idict[@"bundle_id"];
      }
      if (itemId > 0 && [pprops isKindOfClass:[NSDictionary class]]) {
        NSDictionary *pdict = (NSDictionary *)pprops;
        id pu = pdict[@"package_url"];
        NSString *us = nil;
        if ([pu isKindOfClass:[NSURL class]])
          us = [(NSURL *)pu absoluteString];
        else if ([pu isKindOfClass:[NSString class]])
          us = (NSString *)pu;
        NSURL *parsed = us.length > 0 ? [NSURL URLWithString:us] : nil;
        NSString *host = parsed.host.lowercaseString;
        const char *schemeC = parsed.scheme.UTF8String;
        const char *hostC = host.UTF8String;
        if (parsed && oneios_fairplay_source_url_eligible_c(schemeC, hostC) && fairplay_available()) {
          NSData *sinf = [pdict[@"sinf"] isKindOfClass:[NSData class]] ? (NSData *)pdict[@"sinf"] : nil;
          NSArray<NSData *> *listedSinfs = [pdict[@"sinfs"] isKindOfClass:[NSArray class]]
                                               ? extract_sinfs_array(pdict[@"sinfs"])
                                               : ([pdict[@"sinf"] isKindOfClass:[NSArray class]]
                                                      ? extract_sinfs_array(pdict[@"sinf"])
                                                      : nil);
          if (sinf.length == 0 && listedSinfs.count > 0) sinf = listedSinfs[0];
          NSArray<NSData *> *sinfsToSend = nil;
          NSArray<NSData *> *cached = load_sinfs(itemId, bid);
          if (listedSinfs.count > 0) {
            cache_sinfs(itemId, bid, listedSinfs);
            sinfsToSend = listedSinfs;
          } else if (sinf.length > 0) {
            if (cached.count > 0 && [cached[0] isEqualToData:sinf])
              sinfsToSend = cached;
            else
              sinfsToSend = @[ sinf ];
          } else if (cached.count > 0) {
            sinfsToSend = cached;
          } else {
            NSData *single = load_sinf(itemId, bid);
            if (single.length > 0) sinfsToSend = @[ single ];
          }
          NSString *localURL = nil;
          unsigned long long newSize = 0;
          BOOL verified = NO, passthrough = NO;
          const unsigned long long expectedBytes = parse_u64_obj(
              pdict[@"bytes_total"] ?: pdict[@"file_size"] ?: pdict[@"disk_usage"] ?: pdict[@"uncompressedSize"] ?:
              pdict[@"uncompressed_size"]);
          if (fairplay_prepare_asset(self, us, sinfsToSend, itemId, bid, expectedBytes, &localURL, &newSize, &verified,
                                     &passthrough)) {
            const unsigned long long uncompressedSize =
                parse_u64_obj(pdict[@"uncompressedSize"] ?: pdict[@"uncompressed_size"]);
            if (rewrite_package_asset(pkg, pprops, localURL, newSize, uncompressedSize, sinf, itemId, bid)) {
              oneios_fairplay_note([NSString stringWithFormat:
                                    @"FairPlay asset OK item=%llu bytes=%llu sinfs=%lu verified=%d passthrough=%d",
                                    itemId, newSize, static_cast<unsigned long>(sinfsToSend.count), verified ? 1 : 0,
                                    passthrough ? 1 : 0]);
            }
          } else {
            oneios_fairplay_note([NSString stringWithFormat:
                                  @"FairPlay asset unavailable item=%llu; keeping the original download path", itemId]);
          }
        }
      }
    }
    t_in_app_dl--;
  }
  if (g_orig_app_dl_main)
    reinterpret_cast<void (*)(id, SEL, id)>(g_orig_app_dl_main)(self, _cmd, handler);
}

IMP g_orig_app_inst_main = nullptr;
BOOL g_h_app_inst_main = NO;

void hook_app_inst_main(id self, SEL _cmd) {
  if (self != nil) {
    @autoreleasepool {
      id pkg = get_ivar_obj(self, "_package");
      id inst = get_ivar_obj(self, "_install");
      id pprops = get_ivar_obj(pkg, "_propertyValues");
      id iprops = get_ivar_obj(inst, "_propertyValues");
      unsigned long long itemId = 0;
      NSString *bid = nil;
      if ([iprops isKindOfClass:[NSDictionary class]]) {
        NSDictionary *idict = (NSDictionary *)iprops;
        itemId = parse_u64_obj(idict[@"item_id"] ?: idict[@"adam_id"]);
        if ([idict[@"bundle_id"] isKindOfClass:[NSString class]]) bid = idict[@"bundle_id"];
      }
      NSString *fpAssetId = fairplay_pop_asset(itemId, bid);
      if (fpAssetId.length > 0) {
        NSString *idCopy = [fpAssetId copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
          fairplay_remove_asset_id(idCopy);
        });
      }
      NSData *cachedSinf = load_sinf(itemId, bid);
      if (cachedSinf.length > 0 && [pprops isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *mut = [pprops isKindOfClass:[NSMutableDictionary class]]
                                       ? (NSMutableDictionary *)pprops
                                       : [(NSDictionary *)pprops mutableCopy];
        mut[@"sinf"] = cachedSinf;
        [mut removeObjectForKey:@"dp_info"];
        if (mut != pprops) set_property_values_ivar(pkg, mut);
        oneios_fairplay_note([NSString stringWithFormat:@"AppInstallInstallTask injected rewritten SINF item=%llu "
                                                              @"bundle=%@ sinf=%lu",
                                                              itemId, bid ?: @"nil",
                                                              static_cast<unsigned long>(cachedSinf.length)]);
      } else {
        oneios_fairplay_note([NSString stringWithFormat:@"AppInstallInstallTask main item=%llu bundle=%@", itemId,
                                                              bid ?: @"nil"]);
      }
    }
  }
  if (g_orig_app_inst_main) reinterpret_cast<void (*)(id, SEL)>(g_orig_app_inst_main)(self, _cmd);
}

// --- installd: FairPlay-decrypted binary verification support -------------------------------------
// After oneios-fairplayd decrypts an App Store IPA (setting cryptid=0 and verifying
// pre-encryption CodeDirectory hashes), the main CodeDirectory page hashes still reference
// the pre-decrypt ciphertext so libmis rejects the binary with 0xe8008019. Only for exact
// Mach-O SHA-256 digests freshly registered by oneios-fairplayd (/v1/fairplay/verified),
// extract the binary's own untouched LC_CODE_SIGNATURE metadata (SigningID, TeamID,
// Entitlements, CdHash, leaf certificate) so installd completes installation with the
// app's genuine Apple entitlements intact.

NSString *fp_resolve_macho_path_for_url(NSURL *url, NSString *__autoreleasing *outBundleId) {
  if (outBundleId) *outBundleId = nil;
  if (![url isKindOfClass:[NSURL class]] || !url.isFileURL || url.path.length == 0) return nil;
  NSString *path = url.path;
  BOOL isDir = NO;
  if (![[NSFileManager defaultManager] fileExistsAtPath:path isDirectory:&isDir]) return nil;
  if (!isDir) return path;
  NSDictionary *info =
      [NSDictionary dictionaryWithContentsOfFile:[path stringByAppendingPathComponent:@"Info.plist"]];
  if (![info isKindOfClass:[NSDictionary class]]) return nil;
  if (outBundleId && [info[@"CFBundleIdentifier"] isKindOfClass:[NSString class]])
    *outBundleId = info[@"CFBundleIdentifier"];
  NSString *exec = [info[@"CFBundleExecutable"] isKindOfClass:[NSString class]] ? info[@"CFBundleExecutable"] : nil;
  if (exec.length == 0 || [exec containsString:@"/"] || [exec isEqualToString:@".."]) return nil;
  return [path stringByAppendingPathComponent:exec];
}

BOOL fp_sha256_file_hex(NSString *path, char outHex[65]) {
  if (path.length == 0) return NO;
  int fd = open(path.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return NO;
  CC_SHA256_CTX ctx;
  CC_SHA256_Init(&ctx);
  uint8_t buf[65536];
  for (;;) {
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) {
      close(fd);
      return NO;
    }
    if (n == 0) break;
    CC_SHA256_Update(&ctx, buf, static_cast<CC_LONG>(n));
  }
  close(fd);
  uint8_t dig[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256_Final(dig, &ctx);
  static const char kHex[] = "0123456789abcdef";
  for (size_t i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i) {
    outHex[i * 2] = kHex[dig[i] >> 4];
    outHex[i * 2 + 1] = kHex[dig[i] & 0x0f];
  }
  outHex[64] = '\0';
  return YES;
}

BOOL fp_query_verified_binary(const char *sha256Hex) {
  char reqPath[128] = "";
  if (!oneios_fairplay_verified_path_c(reqPath, sizeof reqPath, sha256Hex)) return NO;
  long st = 0;
  NSData *resp = fairplay_json_request(@"GET", [NSString stringWithUTF8String:reqPath], nil, &st);
  if (st != 200 || resp.length == 0) return NO;
  id obj = parse_json_object(resp);
  return obj && [obj[@"verified"] boolValue] ? YES : NO;
}

uint32_t fp_be32(const uint8_t *p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

NSString *fp_read_cstr_bounded(const uint8_t *base, size_t len, size_t off) {
  if (off >= len) return nil;
  const size_t maxLen = len - off;
  const void *nul = memchr(base + off, 0, maxLen);
  if (!nul) return nil;
  const size_t slen = static_cast<const uint8_t *>(nul) - (base + off);
  if (slen == 0) return nil;
  return [[NSString alloc] initWithBytes:base + off length:slen encoding:NSUTF8StringEncoding];
}

NSData *fp_extract_leaf_cert_der(const uint8_t *cms, size_t cmsLen) {
  NSData *fallback = nil;
  for (size_t k = 0; k + 4 < cmsLen; ++k) {
    if (cms[k] != 0x30 || cms[k + 1] != 0x82) continue;
    const size_t bodyLen = (static_cast<size_t>(cms[k + 2]) << 8) | cms[k + 3];
    const size_t total = 4 + bodyLen;
    if (total < 64 || k + total > cmsLen) continue;
    NSData *cand = [NSData dataWithBytes:cms + k length:total];
    SecCertificateRef cert = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)cand);
    if (!cert) continue;
    CFStringRef subj = SecCertificateCopySubjectSummary(cert);
    NSString *s = subj ? (__bridge NSString *)subj : @"";
    const bool isAppStoreLeaf = [s isEqualToString:@"Apple iPhone OS Application Signing"];
    const bool isCA = [s containsString:@"Root CA"] || [s containsString:@"Certification Authority"];
    if (!fallback) fallback = cand;
    if (isAppStoreLeaf) {
      if (subj) CFRelease(subj);
      CFRelease(cert);
      return cand;
    }
    if (!isCA && fallback == cand) {
      // keep first non-CA cert as preferred fallback
    } else if (!isCA && fallback) {
      // prefer non-CA over earlier CA if any
      fallback = cand;
    }
    if (subj) CFRelease(subj);
    CFRelease(cert);
    k += total - 1;
  }
  return fallback;
}

NSDictionary *fp_extract_mis_info_from_macho(NSString *execPath, NSString *bundleIdFallback) {
  NSData *bin = [NSData dataWithContentsOfFile:execPath options:NSDataReadingMappedIfSafe error:nil];
  if (bin.length < sizeof(struct mach_header_64)) return nil;
  const uint8_t *base = static_cast<const uint8_t *>(bin.bytes);
  const size_t totalLen = bin.length;

  uint64_t sliceOff = 0;
  uint64_t sliceSize = totalLen;
  uint32_t magic = 0;
  memcpy(&magic, base, sizeof(magic));
  if (magic == FAT_CIGAM || magic == FAT_MAGIC) {
    const uint32_t nfat = fp_be32(base + 4);
    if (8ULL + static_cast<uint64_t>(nfat) * sizeof(struct fat_arch) > totalLen) return nil;
    bool picked = false;
    for (uint32_t i = 0; i < nfat; ++i) {
      const struct fat_arch *fa = reinterpret_cast<const struct fat_arch *>(base + 8 + i * sizeof(struct fat_arch));
      const uint32_t ct = OSSwapBigToHostInt32(fa->cputype);
      const uint32_t off = OSSwapBigToHostInt32(fa->offset);
      const uint32_t sz = OSSwapBigToHostInt32(fa->size);
      if (static_cast<uint64_t>(off) + sz > totalLen) continue;
      if (!picked || ct == CPU_TYPE_ARM64) {
        sliceOff = off;
        sliceSize = sz;
        picked = true;
        if (ct == CPU_TYPE_ARM64) break;
      }
    }
    if (!picked) return nil;
  } else if (magic == FAT_CIGAM_64 || magic == FAT_MAGIC_64) {
    const uint32_t nfat = fp_be32(base + 4);
    if (8ULL + static_cast<uint64_t>(nfat) * sizeof(struct fat_arch_64) > totalLen) return nil;
    bool picked = false;
    for (uint32_t i = 0; i < nfat; ++i) {
      const struct fat_arch_64 *fa =
          reinterpret_cast<const struct fat_arch_64 *>(base + 8 + i * sizeof(struct fat_arch_64));
      const uint32_t ct = OSSwapBigToHostInt32(fa->cputype);
      const uint64_t off = OSSwapBigToHostInt64(fa->offset);
      const uint64_t sz = OSSwapBigToHostInt64(fa->size);
      if (off > totalLen || sz > totalLen - off) continue;
      if (!picked || ct == CPU_TYPE_ARM64) {
        sliceOff = off;
        sliceSize = sz;
        picked = true;
        if (ct == CPU_TYPE_ARM64) break;
      }
    }
    if (!picked) return nil;
  }

  if (sliceOff > totalLen || sliceSize < sizeof(struct mach_header_64) || sliceSize > totalLen - sliceOff) return nil;
  const uint8_t *sp = base + sliceOff;
  const struct mach_header_64 *mh = reinterpret_cast<const struct mach_header_64 *>(sp);
  if (mh->magic != MH_MAGIC_64) return nil;
  if (sizeof(struct mach_header_64) + mh->sizeofcmds > sliceSize) return nil;

  uint32_t sigOff = 0, sigSize = 0;
  size_t lcPos = sizeof(struct mach_header_64);
  for (uint32_t i = 0; i < mh->ncmds; ++i) {
    if (lcPos + sizeof(struct load_command) > sizeof(struct mach_header_64) + mh->sizeofcmds) break;
    const struct load_command *lc = reinterpret_cast<const struct load_command *>(sp + lcPos);
    if (lc->cmdsize < sizeof(struct load_command) ||
        lcPos + lc->cmdsize > sizeof(struct mach_header_64) + mh->sizeofcmds) {
      break;
    }
    if (lc->cmd == LC_CODE_SIGNATURE && lc->cmdsize >= sizeof(struct linkedit_data_command)) {
      const struct linkedit_data_command *ld = reinterpret_cast<const struct linkedit_data_command *>(lc);
      sigOff = ld->dataoff;
      sigSize = ld->datasize;
      break;
    }
    lcPos += lc->cmdsize;
  }
  if (sigOff == 0 || sigSize < 12 || static_cast<uint64_t>(sigOff) + sigSize > sliceSize) return nil;

  const uint8_t *sb = sp + sigOff;
  if (fp_be32(sb) != 0xfade0cc0u) return nil;  // CSMAGIC_EMBEDDED_SIGNATURE
  const uint32_t sbLen = fp_be32(sb + 4);
  const uint32_t count = fp_be32(sb + 8);
  if (sbLen < 12 || sbLen > sigSize || count > (sbLen - 12) / 8) return nil;

  NSString *signingId = nil;
  NSString *teamId = nil;
  uint32_t sigVersion = 0;
  NSData *cdHash = nil;
  uint8_t bestHashType = 0;
  NSDictionary *entitlements = nil;
  NSData *leafCert = nil;

  for (uint32_t i = 0; i < count; ++i) {
    const uint32_t btype = fp_be32(sb + 12 + i * 8);
    const uint32_t boff = fp_be32(sb + 16 + i * 8);
    if (boff + 8 > sbLen) continue;
    const uint32_t bmagic = fp_be32(sb + boff);
    const uint32_t blen = fp_be32(sb + boff + 4);
    if (blen < 8 || boff + blen > sbLen) continue;
    const uint8_t *blob = sb + boff;

    if (bmagic == 0xfade0c02u && blen >= 44) {  // CSMAGIC_CODEDIRECTORY
      const uint32_t ver = fp_be32(blob + 8);
      const uint32_t identOff = fp_be32(blob + 20);
      const uint8_t hashType = blob[37];
      // Prefer SHA-256 CodeDirectory over SHA-1 if both exist.
      const bool prefer = (!cdHash) || (hashType >= 2 && bestHashType < 2);
      if (prefer) {
        bestHashType = hashType;
        sigVersion = ver;
        NSString *ident = fp_read_cstr_bounded(blob, blen, identOff);
        if (ident.length > 0) signingId = ident;
        if (ver >= 0x20200 && blen >= 52) {
          const uint32_t teamOff = fp_be32(blob + 48);
          if (teamOff > 0) {
            NSString *t = fp_read_cstr_bounded(blob, blen, teamOff);
            if (t.length > 0) teamId = t;
          }
        }
        if (hashType == 1) {
          uint8_t d1[CC_SHA1_DIGEST_LENGTH];
          CC_SHA1(blob, static_cast<CC_LONG>(blen), d1);
          cdHash = [NSData dataWithBytes:d1 length:sizeof(d1)];
        } else {
          uint8_t d2[CC_SHA256_DIGEST_LENGTH];
          CC_SHA256(blob, static_cast<CC_LONG>(blen), d2);
          cdHash = [NSData dataWithBytes:d2 length:20];
        }
      }
    } else if (bmagic == 0xfade7171u && blen > 8) {  // CSMAGIC_EMBEDDED_ENTITLEMENTS
      NSData *xml = [NSData dataWithBytes:blob + 8 length:blen - 8];
      id pl = [NSPropertyListSerialization propertyListWithData:xml options:0 format:NULL error:nil];
      if ([pl isKindOfClass:[NSDictionary class]]) entitlements = (NSDictionary *)pl;
    } else if ((btype == 0x10000u || bmagic == 0xfade0b01u) && blen > 8 && !leafCert) {
      leafCert = fp_extract_leaf_cert_der(blob + 8, blen - 8);
    }
  }

  if (signingId.length == 0) signingId = bundleIdFallback;
  if (teamId.length == 0 && entitlements) {
    id ti = entitlements[@"com.apple.developer.team-identifier"];
    if ([ti isKindOfClass:[NSString class]] && [(NSString *)ti length] > 0) {
      teamId = (NSString *)ti;
    } else if ([entitlements[@"application-identifier"] isKindOfClass:[NSString class]]) {
      NSString *ai = entitlements[@"application-identifier"];
      NSRange dot = [ai rangeOfString:@"."];
      if (dot.location != NSNotFound && dot.location > 0) teamId = [ai substringToIndex:dot.location];
    }
  }
  if (signingId.length == 0 || leafCert.length == 0 || cdHash.length == 0) return nil;

  NSMutableDictionary *info = [NSMutableDictionary dictionary];
  info[@"SignerType"] = @(4);  // MISSignerTypeAppStore -> MICodeSignerTypeAppStore
  info[@"ValidatedByProfile"] = @NO;
  info[@"ValidatedByUniversalProfile"] = @NO;
  info[@"ValidatedByLocalProfile"] = @NO;
  info[@"IsNativeForPlatform"] = @YES;
  info[@"SigningID"] = signingId;
  info[@"SignerCertificate"] = leafCert;
  info[@"CdHash"] = cdHash;
  if (sigVersion > 0) info[@"SignatureVersion"] = @(sigVersion);
  if (teamId.length > 0) info[@"TeamID"] = teamId;
  if (entitlements.count > 0) info[@"Entitlements"] = entitlements;
  return info;
}

// The return is either an autoreleased MIS info dictionary ("@") or BOOL ("B"/"c", as iauth's
// hook_method expects). Call through a raw function pointer and return the same bits, so ARC
// never retains or releases a BOOL encoded as a pointer.
typedef uintptr_t (*mi_validate_raw_fn_t)(id, SEL, NSURL *, NSDictionary *, NSError *__autoreleasing *);
IMP g_orig_mi_validate_sig = nullptr;
BOOL g_h_mi_validate_sig = NO;
BOOL g_mi_validate_returns_bool = NO;

id hook_mi_validate_sig(id self, SEL _cmd, NSURL *url, NSDictionary *options, NSError *__autoreleasing *errorOut) {
  NSError *origErr = nil;
  auto orig = reinterpret_cast<mi_validate_raw_fn_t>(g_orig_mi_validate_sig);
  const uintptr_t res = orig ? orig(self, _cmd, url, options, &origErr) : 0;
  if (res != 0) {
    if (errorOut) *errorOut = origErr;
    return (__bridge id)(void *)res;
  }
  if (url != nil) {
    @autoreleasepool {
      NSString *bundleId = nil;
      NSString *execPath = fp_resolve_macho_path_for_url(url, &bundleId);
      char shaHex[65] = "";
      if (execPath.length > 0 && fp_sha256_file_hex(execPath, shaHex) && fp_query_verified_binary(shaHex)) {
        NSDictionary *synth = fp_extract_mis_info_from_macho(execPath, bundleId);
        if (synth) {
          id team = synth[@"TeamID"];
          id ent = synth[@"Entitlements"];
          oneios_fairplay_note([NSString stringWithFormat:
                                @"installd FairPlay verified fallback name=%@ id=%@ team=%@ ent=%lu cert=%lu",
                                url.lastPathComponent ?: @"?", synth[@"SigningID"] ?: @"?", team ?: @"none",
                                static_cast<unsigned long>([ent isKindOfClass:[NSDictionary class]]
                                                                ? [(NSDictionary *)ent count]
                                                                : 0),
                                static_cast<unsigned long>([synth[@"SignerCertificate"] length])]);
          if (errorOut) *errorOut = nil;
          return g_mi_validate_returns_bool ? (__bridge id)(void *)(uintptr_t)1 : synth;
        }
        oneios_fairplay_note(
            [NSString stringWithFormat:@"installd FairPlay verified binary failed LC_CODE_SIGNATURE parse name=%@",
                                       url.lastPathComponent ?: @"?"]);
      }
    }
  }
  if (errorOut) *errorOut = origErr;
  return nil;
}

// --- store role: AMSKeybag & SSAccount kbsync + importKeybag fallback (AppleAuthStore PR #12) -----
__thread int t_in_kb_sync = 0;
__thread int t_in_kb_import = 0;
__thread int t_in_ss_kb_sync = 0;
IMP g_orig_kb_sync_acct = nullptr;
IMP g_orig_kb_sync_legacy = nullptr;
IMP g_orig_kb_sync_swift = nullptr;
BOOL g_h_kb_sync_acct = NO;
BOOL g_h_kb_sync_legacy = NO;
BOOL g_h_kb_sync_swift = NO;
IMP g_orig_kb_import = nullptr;
IMP g_orig_kb_import_with_data = nullptr;
BOOL g_h_kb_import = NO;
BOOL g_h_kb_import_with_data = NO;
IMP g_orig_ss_kb_sync = nullptr;
BOOL g_h_ss_kb_sync = NO;

unsigned long long extract_dsid(id accountID) {
  if ([accountID isKindOfClass:[NSNumber class]]) return [(NSNumber *)accountID unsignedLongLongValue];
  if ([accountID isKindOfClass:[NSString class]]) {
    const char *s = [(NSString *)accountID UTF8String];
    return s ? strtoull(s, nullptr, 10) : 0ULL;
  }
  return 0ULL;
}

unsigned long long extract_account_dsid(id account) {
  if (!account) return 0ULL;
  SEL uidSel = sel_registerName("uniqueIdentifier");
  if ([account respondsToSelector:uidSel]) {
    id uid = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(account, uidSel);
    const unsigned long long dsid = extract_dsid(uid);
    if (dsid > 0ULL) return dsid;
  }
  SEL amsSel = sel_registerName("ams_DSID");
  if ([account respondsToSelector:amsSel]) {
    id uid = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(account, amsSel);
    return extract_dsid(uid);
  }
  return 0ULL;
}

BOOL ss_block_takes_data_and_error(id block) {
  if (!block) return NO;
  static const char *(*signature_of)(void *) =
      reinterpret_cast<const char *(*)(void *)>(dlsym(RTLD_DEFAULT, "_Block_signature"));
  const char *types = signature_of ? signature_of((__bridge void *)block) : NULL;
  NSMethodSignature *signature = types ? [NSMethodSignature signatureWithObjCTypes:types] : nil;
  return signature.numberOfArguments == 3 && signature.methodReturnType[0] == 'v' &&
         [signature getArgumentTypeAtIndex:1][0] == '@' && [signature getArgumentTypeAtIndex:2][0] == '@';
}

NSData *fetch_local_kbsync(unsigned long long dsid) {
  if (dsid == 0ULL) return nil;
  NSString *path = [NSString stringWithFormat:@"/kbsync?dsid=%llu", dsid];
  long status = 0;
  NSDictionary *dict = oneios_signin_provider_request(@"GET", path, nil, &status);
  if (status != 200 || ![dict isKindOfClass:[NSDictionary class]]) return nil;
  id b64 = dict[@"kbsync"];
  if (![b64 isKindOfClass:[NSString class]] || [(NSString *)b64 length] < 64) return nil;
  NSData *pkt = [[NSData alloc] initWithBase64EncodedString:(NSString *)b64 options:0];
  return pkt.length >= 64 ? pkt : nil;
}

id hook_kb_sync_acct(id self, SEL _cmd, id accountID, unsigned int txType, NSError *__autoreleasing *error) {
  auto orig = reinterpret_cast<id (*)(id, SEL, id, unsigned int, NSError *__autoreleasing *)>(g_orig_kb_sync_acct);
  if (!orig || t_in_kb_sync > 0) return orig ? orig(self, _cmd, accountID, txType, error) : nil;
  NSError *origErr = nil;
  t_in_kb_sync++;
  id res = orig(self, _cmd, accountID, txType, &origErr);
  t_in_kb_sync--;
  if ([res isKindOfClass:[NSData class]] && [(NSData *)res length] > 0) {
    if (error) *error = origErr;
    return res;
  }
  NSData *pkt = fetch_local_kbsync(extract_dsid(accountID));
  if (pkt.length > 0) {
    oneios_fairplay_note([NSString stringWithFormat:@"AMSKeybag kbsync fallback dsid=%llu tx=%u bytes=%lu",
                                                    extract_dsid(accountID), txType, (unsigned long)pkt.length]);
    if (error) *error = nil;
    return pkt;
  }
  if (error) *error = origErr;
  return res;
}

id hook_kb_sync_legacy(id self, SEL _cmd, id accountID, unsigned int txType, NSError *__autoreleasing *error) {
  auto orig = reinterpret_cast<id (*)(id, SEL, id, unsigned int, NSError *__autoreleasing *)>(g_orig_kb_sync_legacy);
  if (!orig || t_in_kb_sync > 0) return orig ? orig(self, _cmd, accountID, txType, error) : nil;
  NSError *origErr = nil;
  t_in_kb_sync++;
  id res = orig(self, _cmd, accountID, txType, &origErr);
  t_in_kb_sync--;
  if ([res isKindOfClass:[NSData class]] && [(NSData *)res length] > 0) {
    if (error) *error = origErr;
    return res;
  }
  NSData *pkt = fetch_local_kbsync(extract_dsid(accountID));
  if (pkt.length > 0) {
    oneios_fairplay_note([NSString stringWithFormat:@"AMSKeybag kbsync(legacy) fallback dsid=%llu tx=%u bytes=%lu",
                                                    extract_dsid(accountID), txType, (unsigned long)pkt.length]);
    if (error) *error = nil;
    return pkt;
  }
  if (error) *error = origErr;
  return res;
}

id hook_kb_sync_swift(id self, SEL _cmd, id accountID, unsigned int txType, NSError *__autoreleasing *error) {
  auto orig = reinterpret_cast<id (*)(id, SEL, id, unsigned int, NSError *__autoreleasing *)>(g_orig_kb_sync_swift);
  if (!orig || t_in_kb_sync > 0) return orig ? orig(self, _cmd, accountID, txType, error) : nil;
  NSError *origErr = nil;
  t_in_kb_sync++;
  id res = orig(self, _cmd, accountID, txType, &origErr);
  t_in_kb_sync--;
  if ([res isKindOfClass:[NSData class]] && [(NSData *)res length] > 0) {
    if (error) *error = origErr;
    return res;
  }
  NSData *pkt = fetch_local_kbsync(extract_dsid(accountID));
  if (pkt.length > 0) {
    oneios_fairplay_note([NSString stringWithFormat:@"AMSKeybag kbsync(swift) fallback dsid=%llu tx=%u bytes=%lu",
                                                    extract_dsid(accountID), txType, (unsigned long)pkt.length]);
    if (error) *error = nil;
    return pkt;
  }
  if (error) *error = origErr;
  return res;
}

BOOL hook_kb_import_common(IMP origImp, id self, SEL _cmd, id data, NSError *__autoreleasing *error) {
  auto orig = reinterpret_cast<BOOL (*)(id, SEL, id, NSError *__autoreleasing *)>(origImp);
  if (!orig || t_in_kb_import > 0) return orig ? orig(self, _cmd, data, error) : NO;
  NSError *origErr = nil;
  t_in_kb_import++;
  BOOL ok = orig(self, _cmd, data, &origErr);
  t_in_kb_import--;
  if (ok) {
    if (error) *error = origErr;
    return YES;
  }
  if ([data isKindOfClass:[NSData class]] && [(NSData *)data length] > 0) {
    oneios_fairplay_note([NSString stringWithFormat:@"AMSKeybag importKeybag accepted bytes=%lu",
                                                    (unsigned long)[(NSData *)data length]]);
    if (error) *error = nil;
    return YES;
  }
  if (error) *error = origErr;
  return NO;
}

BOOL hook_kb_import(id self, SEL _cmd, id data, NSError *__autoreleasing *error) {
  return hook_kb_import_common(g_orig_kb_import, self, _cmd, data, error);
}

BOOL hook_kb_import_with_data(id self, SEL _cmd, id data, NSError *__autoreleasing *error) {
  return hook_kb_import_common(g_orig_kb_import_with_data, self, _cmd, data, error);
}

void hook_ss_account_kbsync(id self, SEL _cmd, long long type, id completionHandler) {
  auto orig = reinterpret_cast<void (*)(id, SEL, long long, id)>(g_orig_ss_kb_sync);
  if (!orig) return;
  if (t_in_ss_kb_sync > 0 || !ss_block_takes_data_and_error(completionHandler)) {
    orig(self, _cmd, type, completionHandler);
    return;
  }
  const unsigned long long dsid = extract_account_dsid(self);
  void (^origDone)(id, id) = [completionHandler copy];
  void (^wrapped)(id, id) = ^(id data, id err) {
    if ([data isKindOfClass:[NSData class]] && [(NSData *)data length] > 0) {
      origDone(data, err);
      return;
    }
    if (dsid > 0ULL) {
      dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
          NSData *pkt = fetch_local_kbsync(dsid);
          if (pkt.length > 0) {
            oneios_fairplay_note([NSString stringWithFormat:@"SSAccount kbsync fallback dsid=%llu type=%lld bytes=%lu",
                                                            dsid, type, (unsigned long)pkt.length]);
            origDone(pkt, nil);
          } else {
            origDone(data, err);
          }
        }
      });
      return;
    }
    origDone(data, err);
  };
  t_in_ss_kb_sync++;
  orig(self, _cmd, type, wrapped);
  t_in_ss_kb_sync--;
}

void activate_keybag_hooks(NSError **first) {
  static const char *const kSyncArgs[] = {"@", ":", "@", "INT", "^@"};
  static const char *const kImportArgs[] = {"@", ":", "@", "^@"};
  static const char *const kSSSyncArgs[] = {"@", ":", "INT", "@"};
  if (Class keybag = objc_getClass("AMSKeybag")) {
    if (class_getInstanceMethod(keybag, sel_registerName("keybagSyncDataWithAccountID:transactionType:error:"))) {
      (void)register_hook(keybag, "keybagSyncDataWithAccountID:transactionType:error:", "@", kSyncArgs, 5,
                          reinterpret_cast<IMP>(hook_kb_sync_acct), &g_orig_kb_sync_acct, &g_h_kb_sync_acct,
                          @"-[AMSKeybag keybagSyncDataWithAccountID:transactionType:error:]", first);
    }
    if (class_getInstanceMethod(keybag, sel_registerName("keybagSyncData:transactionType:outError:"))) {
      (void)register_hook(keybag, "keybagSyncData:transactionType:outError:", "@", kSyncArgs, 5,
                          reinterpret_cast<IMP>(hook_kb_sync_legacy), &g_orig_kb_sync_legacy, &g_h_kb_sync_legacy,
                          @"-[AMSKeybag keybagSyncData:transactionType:outError:]", first);
    }
    if (class_getInstanceMethod(keybag, sel_registerName("keybagSyncDataWithAccountID:transactionType:errorForSwift:"))) {
      (void)register_hook(keybag, "keybagSyncDataWithAccountID:transactionType:errorForSwift:", "@", kSyncArgs, 5,
                          reinterpret_cast<IMP>(hook_kb_sync_swift), &g_orig_kb_sync_swift, &g_h_kb_sync_swift,
                          @"-[AMSKeybag keybagSyncDataWithAccountID:transactionType:errorForSwift:]", first);
    }
    if (class_getInstanceMethod(keybag, sel_registerName("importKeybagData:outError:"))) {
      (void)register_hook(keybag, "importKeybagData:outError:", "BOOL", kImportArgs, 4,
                          reinterpret_cast<IMP>(hook_kb_import), &g_orig_kb_import, &g_h_kb_import,
                          @"-[AMSKeybag importKeybagData:outError:]", first);
    }
    if (class_getInstanceMethod(keybag, sel_registerName("importKeybagWithData:error:"))) {
      (void)register_hook(keybag, "importKeybagWithData:error:", "BOOL", kImportArgs, 4,
                          reinterpret_cast<IMP>(hook_kb_import_with_data), &g_orig_kb_import_with_data,
                          &g_h_kb_import_with_data, @"-[AMSKeybag importKeybagWithData:error:]", first);
    }
  }
  if (Class ssAccount = objc_getClass("SSAccount")) {
    if (class_getInstanceMethod(ssAccount, sel_registerName("getKeybagSyncDataWithType:completionHandler:"))) {
      (void)register_hook(ssAccount, "getKeybagSyncDataWithType:completionHandler:", "v", kSSSyncArgs, 4,
                          reinterpret_cast<IMP>(hook_ss_account_kbsync), &g_orig_ss_kb_sync, &g_h_ss_kb_sync,
                          @"-[SSAccount getKeybagSyncDataWithType:completionHandler:]", first);
    }
  }
}

// --- akd: self-2FA login code (AppleAuthStore PR #12, clean-room ADIGenerateOTPCode via /login_code)
// +[AKAppleIDCodeGenerator generateLoginCode:] returns the 6-digit code derived from the provider's
// GSA OTP; -[AKAppleIDPushHelperService _shouldProcessPushMessage:withAccount:] lets command 100
// (ShowLoginCode) through while self-2FA is active. The live code is never logged.
IMP g_orig_ak_codegen = nullptr;
BOOL g_h_ak_codegen = NO;
IMP g_orig_ak_push = nullptr;
BOOL g_h_ak_push = NO;

bool self_2fa_enabled() {
  return access("/private/var/oneios/disable_self_2fa", F_OK) != 0 && oneios_signin_anisette_available();
}

bool fetch_login_code(uint32_t *out_code) {
  if (out_code) *out_code = 0u;
  if (!out_code) return false;
  long status = 0;
  NSDictionary *dict = oneios_signin_provider_request(@"GET", @"/login_code", nil, &status);
  if (status != 200 || ![dict isKindOfClass:[NSDictionary class]]) return false;
  id codeObj = dict[@"code"];
  if (![codeObj isKindOfClass:[NSNumber class]]) return false;
  int64_t raw = [(NSNumber *)codeObj longLongValue];
  if (raw < 0 || raw > 999999) return false;
  *out_code = (uint32_t)raw;
  return true;
}

id hook_ak_generate_login_code(id self, SEL _cmd, NSError *__autoreleasing *errorOut) {
  auto orig = reinterpret_cast<id (*)(id, SEL, NSError *__autoreleasing *)>(g_orig_ak_codegen);
  if (self != nil && self_2fa_enabled()) {
    uint32_t code = 0u;
    if (fetch_login_code(&code)) {
      if (errorOut) *errorOut = nil;
      oneios_fairplay_note([NSString stringWithFormat:@"AKAppleIDCodeGenerator generateLoginCode -> local ADI ok"]);
      return [NSNumber numberWithUnsignedInt:code];
    }
    oneios_fairplay_note(@"AKAppleIDCodeGenerator local /login_code unavailable, delegating to orig");
  }
  return orig ? orig(self, _cmd, errorOut) : nil;
}

BOOL hook_ak_should_process_push(id self, SEL _cmd, id message, id account) {
  auto orig = reinterpret_cast<BOOL (*)(id, SEL, id, id)>(g_orig_ak_push);
  if (message != nil) {
    SEL cmd_sel = sel_registerName("command");
    if ([message respondsToSelector:cmd_sel]) {
      unsigned long long cmd = reinterpret_cast<unsigned long long (*)(id, SEL)>(objc_msgSend)(message, cmd_sel);
      bool ani_on = oneios_signin_anisette_available();
      bool self2fa = self_2fa_enabled();
      if (ani_on && !self2fa && cmd == 100ULL) {
        oneios_fairplay_note(@"suppress 2FA login-code push cmd=100 (self-2FA disabled)");
        return NO;
      }
    }
  }
  return orig ? orig(self, _cmd, message, account) : NO;
}

void activate_self_2fa_hooks(NSError **first) {
  Class gen = objc_getClass("AKAppleIDCodeGenerator");
  if (gen) {
    static const char *const kGenArgs[] = {"@", ":", "^@"};
    (void)register_hook(object_getClass(gen), "generateLoginCode:", "@", kGenArgs, 3,
                        reinterpret_cast<IMP>(hook_ak_generate_login_code), &g_orig_ak_codegen, &g_h_ak_codegen,
                        @"+[AKAppleIDCodeGenerator generateLoginCode:]", first);
  }
  Class push = objc_getClass("AKAppleIDPushHelperService");
  if (push) {
    static const char *const kPushArgs[] = {"@", ":", "@", "@"};
    (void)register_hook(push, "_shouldProcessPushMessage:withAccount:", "BOOL", kPushArgs, 4,
                        reinterpret_cast<IMP>(hook_ak_should_process_push), &g_orig_ak_push, &g_h_ak_push,
                        @"-[AKAppleIDPushHelperService _shouldProcessPushMessage:withAccount:]", first);
  }
}

// --- OneiOS bridge: class-gated and ABI-checked hook registration ----------------------------------

BOOL register_hook(Class target, const char *selectorName, const char *expectedRet, const char *const *expectedArgs,
                   unsigned argCount, IMP replacement, IMP *originalOut, BOOL *hookedFlag, NSString *label,
                   NSError **error) {
  if (!target) return YES;
  NSError *one = nil;
  if (oneios_fairplay_replace_method(target, selectorName, expectedRet, expectedArgs, argCount, replacement,
                                     originalOut, hookedFlag, label, &one)) {
    return YES;
  }
  oneios_fairplay_note([NSString stringWithFormat:@"hook refused: %@ (%@)", label, one.localizedDescription]);
  if (error && !*error) *error = one;
  return NO;
}

}  // namespace

BOOL oneios_appleid_activate_fairplay_install(NSError **error) {
  const char *name = getprogname();
  if (!name) return YES;
  const unsigned roles = oneios_appleid_roles_for_process_c(name);
  NSError *first = nil;
  BOOL ok = YES;
  @autoreleasepool {
    if ((roles & kOneiOSAppleIDRoleInstall) && strcmp(name, "installd") == 0) {
      // Class method: target the metaclass.
      Class verifier = objc_getClass("MICodeSigningVerifier");
      static const char *const kValidateArgs[] = {"@", ":", "@", "@", "^@"};
      if (verifier) {
        Method m = class_getClassMethod(verifier,
                                        sel_registerName("_validateSignatureAndCopyInfoForURL:withOptions:error:"));
        char *ret = m ? method_copyReturnType(m) : NULL;
        const BOOL isBool = ret && (ret[0] == 'B' || ret[0] == 'c');
        free(ret);
        g_mi_validate_returns_bool = isBool;
        ok &= register_hook(object_getClass(verifier), "_validateSignatureAndCopyInfoForURL:withOptions:error:",
                            isBool ? "BOOL" : "@", kValidateArgs, sizeof(kValidateArgs) / sizeof(kValidateArgs[0]),
                            reinterpret_cast<IMP>(hook_mi_validate_sig), &g_orig_mi_validate_sig,
                            &g_h_mi_validate_sig,
                            @"+[MICodeSigningVerifier _validateSignatureAndCopyInfoForURL:withOptions:error:]", &first);
      }
    }
    if (roles & kOneiOSAppleIDRoleStore) {
      activate_keybag_hooks(&first);
    }
    if (strcmp(name, "akd") == 0) {
      activate_self_2fa_hooks(&first);
    }
    if ((roles & kOneiOSAppleIDRoleStore) && strcmp(name, "appstored") == 0) {
      Class downloadTask = objc_getClass("AppInstallDownloadTask");
      static const char *const kDownloadArgs[] = {"@", ":", "@"};
      if (downloadTask) {
        ok &= register_hook(downloadTask, "mainWithCompletionHandler:", "v", kDownloadArgs,
                            sizeof(kDownloadArgs) / sizeof(kDownloadArgs[0]),
                            reinterpret_cast<IMP>(hook_app_dl_main), &g_orig_app_dl_main, &g_h_app_dl_main,
                            @"-[AppInstallDownloadTask mainWithCompletionHandler:]", &first);
      }
      Class installTask = objc_getClass("AppInstallInstallTask");
      static const char *const kInstallArgs[] = {"@", ":"};
      if (installTask) {
        ok &= register_hook(installTask, "main", "v", kInstallArgs,
                            sizeof(kInstallArgs) / sizeof(kInstallArgs[0]),
                            reinterpret_cast<IMP>(hook_app_inst_main), &g_orig_app_inst_main, &g_h_app_inst_main,
                            @"-[AppInstallInstallTask main]", &first);
      }
      Class progressCache = objc_getClass("ProgressCache");
      if (progressCache) {
        (void)register_hook(progressCache, "init", "@", kInstallArgs,
                            sizeof(kInstallArgs) / sizeof(kInstallArgs[0]),
                            reinterpret_cast<IMP>(hook_progress_cache_init), &g_orig_progress_cache_init,
                            &g_h_progress_cache_init, @"-[ProgressCache init]", &first);
      }
    }
  }
  if (first && error) *error = first;
  return ok;
}

#endif /* __APPLE__ && __OBJC__ */
