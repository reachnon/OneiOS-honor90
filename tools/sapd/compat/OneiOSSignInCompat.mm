// SPDX-License-Identifier: GPL-3.0-or-later
//
// Vendored from tiann/iauth@88c16e9be61b92914ad474b30f35a6ed5fa58670 (GPL-3.0-or-later); adapted for OneiOS.
// Reset and renewal limits adapted from tiann/iauth@dc9228b5911317964c0e497ba459767aba7d352a.
//
// iOS-27 clean sign-in / sign-out compatibility hooks, ported from iauth's src/auth_compat.mm
// (the AuthKit/BAA, CDP, IDSSignInController, AppleAccount sign-out and MobileActivation parts).
// On a hosted-XNU phone with no Apple SEP, no hardware APNs registration and missing cloud/backup
// daemons, iOS otherwise stalls Apple-ID sign-in for ~180 s (IDSSignInController), loops cdpd
// repair, blocks sign-out on absent dataclass daemons, and refuses AppleAccount removal
// (ACErrorDeniedByPlugin). These hooks make the no-Mac, on-device flow complete.
//
// This file is kept GPL-3.0-or-later and separate from the BSD-2-Clause-Patent OneiOSAppleID.mm on
// purpose: iauth is GPL and its code is never laundered into a permissive file. The only coupling is
// that OneiOSAppleID.mm exposes three thin bridges (oneios_signin_replace_method /
// oneios_signin_anisette_* / oneios_signin_build_baa) so these hooks reuse OneiOS's ABI check and
// on-device Anisette provider instead of duplicating them. Every hook goes through that ABI check and
// is class-gated, so it is a no-op where the framework is absent and refused-and-logged once on an
// unexpected ABI (OneiOS's "guarded, logged-once, never force-patched" rule).

#if defined(__APPLE__) && defined(__OBJC__)

#import "OneiOSSignInCompat.h"
#include "OneiOSSignInRetry.h"

#import <Accounts/ACAccountStore.h>
#import <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#import <objc/message.h>
#import <os/log.h>
#import <pthread.h>
#include <stdlib.h>
#include <time.h>

#define SIGNIN_LOG(fmt, ...) os_log(OS_LOG_DEFAULT, "OneiOSSignInCompat: " fmt, ##__VA_ARGS__)

namespace {

// Standard self/_cmd prefix tables for the ABI check.
const char *const kArgs0[] = {"@", ":"};
const char *const kArgs1Obj[] = {"@", ":", "@"};
const char *const kArgs3Obj[] = {"@", ":", "@", "@", "@"};              // obj, obj, completion
const char *const kArgsCtxForceComp[] = {"@", ":", "@", "BOOL", "@"};   // ctx, forceFetch, completion
const char *const kArgsCanRemove[] = {"@", ":", "@", "@", "^@"};        // account, store, NSError**
const char *const kArgsSignInCred[] = {"@", ":", "@", "@", "INT", "BOOL", "@"};
const char *const kArgsSignInUser[] = {"@", ":", "@", "INT", "BOOL", "@"};
const char *const kArgsExcludeBaa[] = {"@", ":", "@", "@", "@"};        // procName, hostName, completion
const char *const kArgsErase[] = {"@", ":", "@?"};
const char *const kArgsSync[] = {"@", ":", "@", "@?"};
const char *const kArgsRenew[] = {"@", ":", "@", "@", "@?"};

int64_t parse_u64_obj(id obj) {
  if ([obj isKindOfClass:[NSNumber class]]) return [(NSNumber *)obj unsignedLongLongValue];
  if ([obj isKindOfClass:[NSString class]]) return strtoull([(NSString *)obj UTF8String], nullptr, 10);
  return 0;
}

bool is_internal_key(NSString *k) {
  // The provider also returns GSA-scoped client-info / device-id helper keys; never forward those.
  return [k hasPrefix:@"X-Idroid-"] || [k hasPrefix:@"X-Redwood-"] || [k hasPrefix:@"X-OneiOS-"];
}

bool baa_has_mid_otp(id obj) {
  if (!obj) return false;
  SEL midSel = sel_registerName("machineID");
  SEL otpSel = sel_registerName("oneTimePassword");
  if (![obj respondsToSelector:midSel] || ![obj respondsToSelector:otpSel]) return false;
  id mid = ((id (*)(id, SEL))objc_msgSend)(obj, midSel);
  id otp = ((id (*)(id, SEL))objc_msgSend)(obj, otpSel);
  return [mid isKindOfClass:[NSString class]] && [(NSString *)mid length] > 0 &&
         [otp isKindOfClass:[NSString class]] && [(NSString *)otp length] > 0;
}

void baa_fill_from_hdrs(id baa, NSDictionary *hdrs) {
  if (!baa || !hdrs) return;
  id mid = hdrs[@"X-Apple-I-MD-M"];
  id otp = hdrs[@"X-Apple-I-MD"];
  if (![mid isKindOfClass:[NSString class]] || [(NSString *)mid length] == 0 ||
      ![otp isKindOfClass:[NSString class]] || [(NSString *)otp length] == 0) {
    return;
  }
  uint64_t rinfo = (uint64_t)parse_u64_obj(hdrs[@"X-Apple-I-MD-RINFO"]);
  SEL setMid = sel_registerName("setMachineID:");
  SEL setOtp = sel_registerName("setOneTimePassword:");
  SEL setRi = sel_registerName("setRoutingInfo:");
  SEL setExcl = sel_registerName("setClientOrHostExcludesBAA:");
  if ([baa respondsToSelector:setMid]) ((void (*)(id, SEL, id))objc_msgSend)(baa, setMid, mid);
  if ([baa respondsToSelector:setOtp]) ((void (*)(id, SEL, id))objc_msgSend)(baa, setOtp, otp);
  if ([baa respondsToSelector:setRi]) ((void (*)(id, SEL, uint64_t))objc_msgSend)(baa, setRi, rinfo);
  if ([baa respondsToSelector:setExcl]) ((void (*)(id, SEL, BOOL))objc_msgSend)(baa, setExcl, YES);
}

void reply_ok_bool_async(void (^completion)(BOOL, NSError *), BOOL ok) {
  if (!completion) return;
  void (^cb)(BOOL, NSError *) = [completion copy];
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ cb(ok, nil); });
}

void reply_ok_err_async(void (^completion)(NSError *)) {
  if (!completion) return;
  void (^cb)(NSError *) = [completion copy];
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ cb(nil); });
}

NSString *acct_type_ident(id account) {
  if (!account || ![account respondsToSelector:sel_registerName("accountType")]) return nil;
  id at = ((id (*)(id, SEL))objc_msgSend)(account, sel_registerName("accountType"));
  if (!at || ![at respondsToSelector:sel_registerName("identifier")]) return nil;
  id ident = ((id (*)(id, SEL))objc_msgSend)(at, sel_registerName("identifier"));
  return [ident isKindOfClass:[NSString class]] ? (NSString *)ident : nil;
}

// --- Bound AuthKit's reset loop and explicitly silent account renewals ------------------------

pthread_mutex_t g_retry_mu = PTHREAD_MUTEX_INITIALIZER;
NSMapTable<id, NSMutableData *> *g_reset_runs;
oneios_renew_table g_renewals;

uint64_t retry_now_ms() { return clock_gettime_nsec_np(CLOCK_MONOTONIC) / NSEC_PER_MSEC; }

NSError *retry_later() { return [NSError errorWithDomain:NSPOSIXErrorDomain code:EAGAIN userInfo:nil]; }

typedef void (^ResetCompletion)(BOOL, NSError *);

// The native service has no account argument. Scope its run to that instance, shared
// by erase and sync. Hooking the forwarding layers too would charge one request twice.
ResetCompletion guard_reset(id service, ResetCompletion completion) {
  if (!completion) return nil;
  pthread_mutex_lock(&g_retry_mu);
  if (!g_reset_runs) {
    g_reset_runs = [NSMapTable mapTableWithKeyOptions:NSPointerFunctionsWeakMemory |
                                                       NSPointerFunctionsObjectPointerPersonality
                                         valueOptions:NSPointerFunctionsStrongMemory];
  }
  NSMutableData *state = [g_reset_runs objectForKey:service];
  if (!state) {
    state = [NSMutableData dataWithLength:sizeof(oneios_reset_run)];
    [g_reset_runs setObject:state forKey:service];
  }
  int seconds = oneios_reset_begin(static_cast<oneios_reset_run *>(state.mutableBytes), retry_now_ms());
  pthread_mutex_unlock(&g_retry_mu);

  if (!seconds) return completion;
  dispatch_queue_t queue = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
  if (seconds < 0) {
    dispatch_async(queue, ^{ completion(NO, retry_later()); });
    return nil;
  }
  // Keep the real operation on the caller's queue. Only pace the successful
  // response that causes AuthKit to resubmit. Never schedule an erase for later.
  return ^(BOOL ok, NSError *error) {
    if (oneios_reset_defer(seconds, ok, error != nil)) {
      dispatch_after(dispatch_time(DISPATCH_TIME_NOW, seconds * (int64_t)NSEC_PER_SEC), queue, ^{
        completion(ok, error);
      });
    } else {
      completion(ok, error);
    }
  };
}

IMP g_orig_nat_erase = nullptr;
BOOL g_h_nat_erase = NO;
void hook_nat_erase(id self, SEL cmd, ResetCompletion completion) {
  auto orig = reinterpret_cast<decltype(&hook_nat_erase)>(__atomic_load_n(&g_orig_nat_erase, __ATOMIC_ACQUIRE));
  ResetCompletion guarded = guard_reset(self, completion);
  if (!completion || guarded) orig(self, cmd, guarded);
}

IMP g_orig_nat_sync = nullptr;
BOOL g_h_nat_sync = NO;
void hook_nat_sync(id self, SEL cmd, id simData, ResetCompletion completion) {
  auto orig = reinterpret_cast<decltype(&hook_nat_sync)>(__atomic_load_n(&g_orig_nat_sync, __ATOMIC_ACQUIRE));
  ResetCompletion guarded = guard_reset(self, completion);
  if (!completion || guarded) orig(self, cmd, simData, guarded);
}

// Use the loaded Accounts framework's own option keys. Missing keys, ambiguous
// options, prompts and forced renewals always go straight to the original method.
NSString *renew_key(const char *symbol) {
  auto key = static_cast<NSString *const __unsafe_unretained *>(dlsym(RTLD_DEFAULT, symbol));
  return key ? *key : nil;
}

int renew_option(id value) {
  if (!value || [@NO isEqual:value]) return 0;
  return [@YES isEqual:value] ? 1 : -1;
}

bool silent_renewal(id options) {
  if (![options isKindOfClass:[NSDictionary class]]) return false;
  static NSString *avoidUI, *prompt, *force;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    avoidUI = renew_key("kACRenewCredentialsShouldAvoidUIKey");
    prompt = renew_key("kACRenewCredentialsShouldPromptBeforeRenewKey");
    force = renew_key("kACRenewCredentialsShouldForceKey");
  });
  if (!avoidUI || !prompt || !force) return false;
  NSDictionary *opts = options;
  return oneios_renew_is_silent(renew_option(opts[avoidUI]), renew_option(opts[prompt]), renew_option(opts[force]));
}

IMP g_orig_acd_renew = nullptr;
BOOL g_h_acd_renew = NO;
// ACDAccountStore's private callback boxes the result. ACAccountStore's public one does not.
void hook_acd_renew(id self, SEL cmd, id account, id options, void (^completion)(NSNumber *, NSError *)) {
  auto orig = reinterpret_cast<decltype(&hook_acd_renew)>(__atomic_load_n(&g_orig_acd_renew, __ATOMIC_ACQUIRE));
  SEL identifier = sel_registerName("identifier");
  if (completion && silent_renewal(options) &&
      [acct_type_ident(account) isEqualToString:@"com.apple.account.AppleAccount"] &&
      [account respondsToSelector:identifier]) {
    id key = ((id (*)(id, SEL))objc_msgSend)(account, identifier);
    if ([key isKindOfClass:[NSString class]] && [(NSString *)key length] <= ONEIOS_RENEW_ID_BYTES) {
      NSData *bytes = [(NSString *)key dataUsingEncoding:NSUTF8StringEncoding];
      pthread_mutex_lock(&g_retry_mu);
      bool allowed = oneios_renew_admit(&g_renewals, static_cast<const char *>(bytes.bytes), bytes.length,
                                        retry_now_ms());
      pthread_mutex_unlock(&g_retry_mu);
      if (!allowed) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
          completion(@(ACAccountCredentialRenewResultFailed), retry_later());
        });
        return;
      }
    }
  }
  orig(self, cmd, account, options, completion);
}

// --- BAA attestation exemption ---------------------------------------------------------------

__thread int t_in_baa_hook = 0;

IMP g_orig_ak_device_strong_id = nullptr;
BOOL g_h_ak_device_strong_id = NO;
BOOL hook_ak_device_strong_id(id, SEL) { return NO; }

IMP g_orig_ak_should_exclude_baa = nullptr;
BOOL g_h_ak_should_exclude_baa = NO;
void hook_ak_should_exclude_baa(id, SEL, id, id, void (^completion)(BOOL, NSError *)) {
  if (!completion) return;
  void (^cb)(BOOL, NSError *) = [completion copy];
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ cb(YES, nil); });
}

IMP g_orig_nat_vm_baa_exempt = nullptr;
BOOL g_h_nat_vm_baa_exempt = NO;
BOOL hook_nat_vm_baa_exempt(id, SEL) { return YES; }

typedef void (*baa_update_fn)(id, SEL, id);
IMP g_orig_baa_update = nullptr;
BOOL g_h_baa_update = NO;
void hook_baa_update(id self, SEL _cmd, id anisetteData) {
  auto orig = reinterpret_cast<baa_update_fn>(g_orig_baa_update);
  if (t_in_baa_hook > 0) {
    if (orig) orig(self, _cmd, anisetteData);
    return;
  }
  t_in_baa_hook++;
  NSDictionary *hdrs = nil;
  id useData = anisetteData;
  if (!baa_has_mid_otp(useData) && oneios_signin_anisette_available()) {
    hdrs = oneios_signin_anisette_headers();
    id made = oneios_signin_build_baa(hdrs);  // an AKBAAAttestationData carrying the same mid/otp
    if (made) useData = made;
  }
  if (orig) orig(self, _cmd, useData);
  if (!baa_has_mid_otp(self)) {
    if (!hdrs) hdrs = oneios_signin_anisette_headers();
    baa_fill_from_hdrs(self, hdrs);
  }
  t_in_baa_hook--;
}

typedef void (*baa_encode_fn)(id, SEL, id);
IMP g_orig_baa_encode = nullptr;
BOOL g_h_baa_encode = NO;
void hook_baa_encode(id self, SEL _cmd, id coder) {
  auto orig = reinterpret_cast<baa_encode_fn>(g_orig_baa_encode);
  if (t_in_baa_hook == 0 && !baa_has_mid_otp(self) && oneios_signin_anisette_available()) {
    t_in_baa_hook++;
    baa_fill_from_hdrs(self, oneios_signin_anisette_headers());
    t_in_baa_hook--;
  }
  if (orig) orig(self, _cmd, coder);
}

typedef NSDictionary *(*baa_headers_fn)(id, SEL);
IMP g_orig_baa_headers = nullptr;
BOOL g_h_baa_headers = NO;
NSDictionary *hook_baa_headers(id self, SEL _cmd) {
  auto orig = reinterpret_cast<baa_headers_fn>(g_orig_baa_headers);
  if (t_in_baa_hook > 0) return orig ? orig(self, _cmd) : nil;
  t_in_baa_hook++;
  NSDictionary *hdrs = nil;
  if (!baa_has_mid_otp(self) && oneios_signin_anisette_available()) {
    hdrs = oneios_signin_anisette_headers();
    baa_fill_from_hdrs(self, hdrs);
  }
  NSDictionary *origDict = orig ? orig(self, _cmd) : nil;
  bool origIsDict = [origDict isKindOfClass:[NSDictionary class]];
  bool hasMd = origIsDict && [origDict[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] &&
               [(NSString *)origDict[@"X-Apple-I-MD"] length] > 0;
  bool hasMdm = origIsDict && [origDict[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]] &&
                [(NSString *)origDict[@"X-Apple-I-MD-M"] length] > 0;
  bool hasRinfo = origIsDict && origDict[@"X-Apple-I-MD-RINFO"] != nil;
  NSDictionary *res = origDict;
  if ((!origIsDict || !hasMd || !hasMdm || !hasRinfo) && oneios_signin_anisette_available()) {
    if (!hdrs) hdrs = oneios_signin_anisette_headers();
    if (hdrs) {
      NSMutableDictionary *merged =
          origIsDict ? [NSMutableDictionary dictionaryWithDictionary:origDict]
                     : [NSMutableDictionary dictionaryWithCapacity:hdrs.count];
      for (NSString *k in hdrs) {
        if (is_internal_key(k)) continue;
        id v = hdrs[k];
        if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) merged[k] = v;
      }
      res = merged;
    }
  }
  t_in_baa_hook--;
  return res;
}

IMP g_orig_svc_refresh_baa = nullptr;
BOOL g_h_svc_refresh_baa = NO;
void hook_svc_refresh_baa(id, SEL, void (^completion)(NSError *)) { reply_ok_err_async(completion); }

IMP g_orig_apc_refresh_baa = nullptr;
BOOL g_h_apc_refresh_baa = NO;
void hook_apc_refresh_baa(id, SEL, void (^completion)(NSError *)) { reply_ok_err_async(completion); }

// --- cdpd repair-loop prevention -------------------------------------------------------------

typedef void (*cdpd_state_fn)(id, SEL, id, id, void (^)(BOOL, BOOL, NSError *));
IMP g_orig_cdpd_handle_state = nullptr;
BOOL g_h_cdpd_handle_state = NO;
void hook_cdpd_handle_state(id self, SEL _cmd, id ctx, id uiProvider, void (^completion)(BOOL, BOOL, NSError *)) {
  auto orig = reinterpret_cast<cdpd_state_fn>(g_orig_cdpd_handle_state);
  if (uiProvider != nil) {
    SIGNIN_LOG("cdpd handleCloudDataProtectionState interactive -> short-circuit (YES,NO,nil)");
    if (completion) {
      void (^cb)(BOOL, BOOL, NSError *) = [completion copy];
      dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ cb(YES, NO, nil); });
    }
    return;
  }
  if (orig) orig(self, _cmd, ctx, uiProvider, completion);
}

typedef void (*cdpd_repair_fn)(id, SEL, id, id, void (^)(BOOL, NSError *));
IMP g_orig_cdpd_repair_cdp = nullptr;
BOOL g_h_cdpd_repair_cdp = NO;
void hook_cdpd_repair_cdp(id self, SEL _cmd, id ctx, id uiProvider, void (^completion)(BOOL, NSError *)) {
  auto orig = reinterpret_cast<cdpd_repair_fn>(g_orig_cdpd_repair_cdp);
  if (uiProvider != nil) {
    SIGNIN_LOG("cdpd repairCloudDataProtectionState interactive -> short-circuit");
    reply_ok_bool_async(completion, YES);
    return;
  }
  if (orig) orig(self, _cmd, ctx, uiProvider, completion);
}

IMP g_orig_cdpd_repair_pdp = nullptr;
BOOL g_h_cdpd_repair_pdp = NO;
void hook_cdpd_repair_pdp(id self, SEL _cmd, id ctx, id uiProvider, void (^completion)(BOOL, NSError *)) {
  auto orig = reinterpret_cast<cdpd_repair_fn>(g_orig_cdpd_repair_pdp);
  if (uiProvider != nil) {
    SIGNIN_LOG("cdpd repairPDPState interactive -> short-circuit");
    reply_ok_bool_async(completion, YES);
    return;
  }
  if (orig) orig(self, _cmd, ctx, uiProvider, completion);
}

IMP g_orig_cdpd_should_repair = nullptr;
BOOL g_h_cdpd_should_repair = NO;
void hook_cdpd_should_repair(id, SEL, id, BOOL, void (^completion)(BOOL, NSError *)) {
  reply_ok_bool_async(completion, NO);
}

IMP g_orig_cdpd_should_auth_repair = nullptr;
BOOL g_h_cdpd_should_auth_repair = NO;
void hook_cdpd_should_auth_repair(id, SEL, id, BOOL, void (^completion)(BOOL, NSError *)) {
  reply_ok_bool_async(completion, NO);
}

IMP g_orig_cdpd_should_silent = nullptr;
BOOL g_h_cdpd_should_silent = NO;
void hook_cdpd_should_silent(id, SEL, id, BOOL, void (^completion)(BOOL, NSError *)) {
  reply_ok_bool_async(completion, NO);
}

IMP g_orig_cdpd_allow_enroll = nullptr;
BOOL g_h_cdpd_allow_enroll = NO;
BOOL hook_cdpd_allow_enroll(id, SEL) { return NO; }

// --- IDSSignInController: avoid the 180 s APNs registration stall -----------------------------

typedef double (*ids_timeout_fn)(id, SEL);
IMP g_orig_ids_timeout = nullptr;
BOOL g_h_ids_timeout = NO;
double hook_ids_timeout(id self, SEL _cmd) {
  auto orig = reinterpret_cast<ids_timeout_fn>(g_orig_ids_timeout);
  double v = orig ? orig(self, _cmd) : 5.0;
  return (v > 5.0 || v <= 0.0) ? 5.0 : v;
}

typedef void (*ids_cred_fn)(id, SEL, id, id, unsigned long long, BOOL, id);
IMP g_orig_ids_cred = nullptr;
BOOL g_h_ids_cred = NO;
void hook_ids_cred(id self, SEL _cmd, id user, id cred, unsigned long long svc, BOOL waitReg, id comp) {
  auto orig = reinterpret_cast<ids_cred_fn>(g_orig_ids_cred);
  if (waitReg) SIGNIN_LOG("IDSSignInController svc=%llu waitUntilRegistered=1 -> NO (avoid 180s APNs stall)", svc);
  if (orig) orig(self, _cmd, user, cred, svc, NO, comp);
}

typedef void (*ids_user_fn)(id, SEL, id, unsigned long long, BOOL, id);
IMP g_orig_ids_user = nullptr;
BOOL g_h_ids_user = NO;
void hook_ids_user(id self, SEL _cmd, id user, unsigned long long svc, BOOL waitReg, id comp) {
  auto orig = reinterpret_cast<ids_user_fn>(g_orig_ids_user);
  if (waitReg) SIGNIN_LOG("IDSSignInController(noCred) svc=%llu waitUntilRegistered=1 -> NO", svc);
  if (orig) orig(self, _cmd, user, svc, NO, comp);
}

// --- Find-My veto override: ACDAccountNotifier canRemoveAccount ------------------------------

typedef BOOL (*acd_can_remove_fn)(id, SEL, id, id, NSError *__autoreleasing *);
IMP g_orig_acd_can_remove = nullptr;
BOOL g_h_acd_can_remove = NO;
BOOL hook_acd_can_remove(id self, SEL _cmd, id account, id store, NSError *__autoreleasing *error) {
  auto orig = reinterpret_cast<acd_can_remove_fn>(g_orig_acd_can_remove);
  NSError *localErr = nil;
  BOOL ok = orig ? orig(self, _cmd, account, store, &localErr) : YES;
  NSString *acctType = acct_type_ident(account);
  if (!ok) {
    // Missing Find-My SEP / backupd can make a notification plugin reject AppleAccount removal
    // with ACErrorDeniedByPlugin (17); override only that exact case.
    if ([acctType isEqualToString:@"com.apple.account.AppleAccount"] && localErr &&
        [localErr.domain isEqualToString:@"com.apple.accounts"] && localErr.code == 17L) {
      SIGNIN_LOG("ACDAccountNotifier.canRemoveAccount override AppleAccount ACErrorDeniedByPlugin -> YES");
      if (error) *error = nil;
      return YES;
    }
  }
  if (error) *error = localErr;
  return ok;
}

// --- Fast legacy sign-out path ---------------------------------------------------------------

IMP g_orig_aa_better_signout = nullptr;
BOOL g_h_aa_better_signout = NO;
BOOL hook_aa_better_signout(id, SEL) { return NO; }

IMP g_orig_aaui_signout_redesign = nullptr;
BOOL g_h_aaui_signout_redesign = NO;
BOOL hook_aaui_signout_redesign(id, SEL) { return NO; }

// Many dataclass daemons (backupd, homed, healthd, ...) are absent, so dataclassActionsForAccountDeletion:
// blocks for minutes. Returning empty @{} lets AAUISignOutController proceed to confirmation & removal.
IMP g_orig_aaui_so_dataclass = nullptr;
BOOL g_h_aaui_so_dataclass = NO;
id hook_aaui_so_dataclass(id, SEL) { return @{}; }

// --- MobileBackup disabled-daemon sign-out unblock (_completedRestoreFromiCloud:) ------------
// When com.apple.backupd is disabled in launchd's disabled.plist, MobileBackup's XPC check
// fails and _completedRestoreFromiCloud: invokes completion(NO), aborting Sign Out silently
// with com.apple.AppleAccount.Error Code=-12 ("restoring from iCloud").
volatile int g_backupd_disabled_state = 0;  // 0=unprobed, 1=disabled, -1=enabled
volatile int g_backupd_logged = 0;

bool backupd_is_disabled() {
  int cached = __atomic_load_n(&g_backupd_disabled_state, __ATOMIC_ACQUIRE);
  if (cached != 0) return cached > 0;
  bool dis = oneios_signin_launchd_label_disabled("com.apple.backupd") ? true : false;
  __atomic_store_n(&g_backupd_disabled_state, dis ? 1 : -1, __ATOMIC_RELEASE);
  if (dis && !__atomic_exchange_n(&g_backupd_logged, 1, __ATOMIC_ACQ_REL)) {
    SIGNIN_LOG("com.apple.backupd disabled in disabled.plist -> _completedRestoreFromiCloud: YES");
  }
  return dis;
}

typedef void (*completed_restore_fn)(id, SEL, void (^)(BOOL));
IMP g_orig_aaui_completed_restore = nullptr;
BOOL g_h_aaui_completed_restore = NO;
void hook_aaui_completed_restore(id self, SEL _cmd, void (^completion)(BOOL)) {
  if (backupd_is_disabled()) {
    if (completion) completion(YES);
    return;
  }
  auto orig = reinterpret_cast<completed_restore_fn>(g_orig_aaui_completed_restore);
  if (orig) orig(self, _cmd, completion);
}

IMP g_orig_aaui_conv_completed_restore = nullptr;
BOOL g_h_aaui_conv_completed_restore = NO;
void hook_aaui_conv_completed_restore(id self, SEL _cmd, void (^completion)(BOOL)) {
  if (backupd_is_disabled()) {
    if (completion) completion(YES);
    return;
  }
  auto orig = reinterpret_cast<completed_restore_fn>(g_orig_aaui_conv_completed_restore);
  if (orig) orig(self, _cmd, completion);
}

// --- Find My disabled-daemon sign-out unblock (AAUIDeviceLocatorService / FMDFMIPManager) ----
// When com.apple.icloud.findmydeviced is disabled in launchd's disabled.plist, FMDFMIPManager's
// XPC query fails and AAUIDeviceLocatorService stays in Unknown/Changing forever, graying out
// Settings -> Apple Account -> Sign Out with "a change in Find My Settings is still in progress".
// When findmydeviced is disabled, report settled FMDFMIPStateDisabled (3) so sign-out works cleanly.

constexpr NSUInteger kOneiOSFMDStateDisabled = 3;
volatile int g_findmy_disabled_state = 0;  // 0=unprobed, 1=disabled, -1=enabled
volatile int g_findmy_logged = 0;

bool findmydeviced_is_disabled() {
  int cached = __atomic_load_n(&g_findmy_disabled_state, __ATOMIC_ACQUIRE);
  if (cached != 0) return cached > 0;
  bool dis = oneios_signin_launchd_label_disabled("com.apple.icloud.findmydeviced") ? true : false;
  __atomic_store_n(&g_findmy_disabled_state, dis ? 1 : -1, __ATOMIC_RELEASE);
  if (dis && !__atomic_exchange_n(&g_findmy_logged, 1, __ATOMIC_ACQ_REL)) {
    SIGNIN_LOG("com.apple.icloud.findmydeviced disabled in disabled.plist -> reporting Find My Disabled/settled");
  }
  return dis;
}

typedef BOOL (*bool_fn)(id, SEL);

IMP g_orig_dl_changing = nullptr;
BOOL g_h_dl_changing = NO;
BOOL hook_dl_changing(id self, SEL _cmd) {
  if (findmydeviced_is_disabled()) return NO;
  auto orig = reinterpret_cast<bool_fn>(g_orig_dl_changing);
  return orig ? orig(self, _cmd) : NO;
}

IMP g_orig_dl_enabled = nullptr;
BOOL g_h_dl_enabled = NO;
BOOL hook_dl_enabled(id self, SEL _cmd) {
  if (findmydeviced_is_disabled()) return NO;
  auto orig = reinterpret_cast<bool_fn>(g_orig_dl_enabled);
  return orig ? orig(self, _cmd) : NO;
}

IMP g_orig_dl_state_known = nullptr;
BOOL g_h_dl_state_known = NO;
BOOL hook_dl_state_known(id self, SEL _cmd) {
  if (findmydeviced_is_disabled()) return YES;
  auto orig = reinterpret_cast<bool_fn>(g_orig_dl_state_known);
  return orig ? orig(self, _cmd) : YES;
}

typedef void (*dl_refresh_fn)(id, SEL, void (^)(NSUInteger));
IMP g_orig_dl_refresh = nullptr;
BOOL g_h_dl_refresh = NO;
void hook_dl_refresh(id self, SEL _cmd, void (^completion)(NSUInteger)) {
  if (findmydeviced_is_disabled()) {
    if (completion) {
      void (^cb)(NSUInteger) = [completion copy];
      dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        cb(kOneiOSFMDStateDisabled);
      });
    }
    return;
  }
  auto orig = reinterpret_cast<dl_refresh_fn>(g_orig_dl_refresh);
  if (orig) orig(self, _cmd, completion);
}

typedef void (*fmd_state_fn)(id, SEL, void (^)(NSUInteger, NSError *));
IMP g_orig_fmd_state = nullptr;
BOOL g_h_fmd_state = NO;
void hook_fmd_state(id self, SEL _cmd, void (^completion)(NSUInteger, NSError *)) {
  if (findmydeviced_is_disabled()) {
    if (completion) {
      void (^cb)(NSUInteger, NSError *) = [completion copy];
      dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        cb(kOneiOSFMDStateDisabled, nil);
      });
    }
    return;
  }
  auto orig = reinterpret_cast<fmd_state_fn>(g_orig_fmd_state);
  if (orig) orig(self, _cmd, completion);
}

// --- AKNetworkObserver reachability fallback -------------------------------------------------
// On hosted/iKernel boots, nw_path_monitor may not report satisfied even while bridged Wi-Fi
// (en0) or cellular (pdp_ip0) is up, causing Settings -> Apple Account -> Sign Out to show
// "Your iPhone must be connected to the Internet to sign out". Fall back to getifaddrs()
// when the native observer returns NO so real online interfaces unblock Sign Out while true
// offline / airplane mode still reports NO.

bool has_live_non_loopback_iface() {
  struct ifaddrs *list = nullptr;
  if (getifaddrs(&list) != 0 || !list) return false;
  bool live = false;
  for (struct ifaddrs *ifa = list; ifa != nullptr; ifa = ifa->ifa_next) {
    if (!ifa->ifa_addr) continue;
    unsigned int flags = ifa->ifa_flags;
    if ((flags & IFF_LOOPBACK) != 0) continue;
    if ((flags & (IFF_UP | IFF_RUNNING)) != (IFF_UP | IFF_RUNNING)) continue;
    int family = ifa->ifa_addr->sa_family;
    if (family == AF_INET) {
      const auto *sin = reinterpret_cast<const struct sockaddr_in *>(ifa->ifa_addr);
      uint32_t addr = ntohl(sin->sin_addr.s_addr);
      if (addr != 0 && (addr & 0xFFFF0000u) != 0xA9FE0000u) {  // non-zero, non-169.254.x.x
        live = true;
        break;
      }
    } else if (family == AF_INET6) {
      const auto *sin6 = reinterpret_cast<const struct sockaddr_in6 *>(ifa->ifa_addr);
      const uint8_t *b = sin6->sin6_addr.s6_addr;
      bool is_link_local = (b[0] == 0xFE && (b[1] & 0xC0) == 0x80);
      bool is_zero = true;
      for (int i = 0; i < 16; ++i) {
        if (b[i] != 0) {
          is_zero = false;
          break;
        }
      }
      if (!is_zero && !is_link_local) {
        live = true;
        break;
      }
    }
  }
  freeifaddrs(list);
  return live;
}

volatile int g_ak_net_logged = 0;
IMP g_orig_ak_net_reachable = nullptr;
BOOL g_h_ak_net_reachable = NO;
BOOL hook_ak_net_reachable(id self, SEL _cmd) {
  auto orig = reinterpret_cast<bool_fn>(g_orig_ak_net_reachable);
  if (orig && orig(self, _cmd)) return YES;
  if (has_live_non_loopback_iface()) {
    if (!__atomic_exchange_n(&g_ak_net_logged, 1, __ATOMIC_ACQ_REL)) {
      SIGNIN_LOG("AKNetworkObserver.isNetworkReachable NO -> YES (live non-loopback iface present)");
    }
    return YES;
  }
  return NO;
}

// --- mobileactivationd local activation state ------------------------------------------------

IMP g_orig_mad_should_hactivate = nullptr;
BOOL g_h_mad_should_hactivate = NO;
BOOL hook_mad_should_hactivate(id, SEL) { return YES; }

typedef void (*mad_get_state_fn)(id, SEL, void (^)(id, id));
IMP g_orig_mad_get_state = nullptr;
BOOL g_h_mad_get_state = NO;
void hook_mad_get_state(id self, SEL _cmd, void (^completion)(id, id)) {
  auto orig = reinterpret_cast<mad_get_state_fn>(g_orig_mad_get_state);
  if (!orig) {
    if (completion) completion(@"Activated", nil);
    return;
  }
  if (!completion) {
    orig(self, _cmd, completion);
    return;
  }
  void (^cb)(id, id) = [completion copy];
  orig(self, _cmd, ^(id state, id err) {
    if ([state isKindOfClass:[NSDictionary class]]) {
      NSDictionary *d = (NSDictionary *)state;
      id cur = d[@"ActivationState"];
      if ([cur isKindOfClass:[NSString class]] && [(NSString *)cur isEqualToString:@"Activated"] && !err) {
        cb(state, nil);
        return;
      }
      NSMutableDictionary *md = [d mutableCopy];
      md[@"ActivationState"] = @"Activated";
      cb(md, nil);
      return;
    }
    if ([state isKindOfClass:[NSString class]]) {
      cb(@"Activated", nil);
      return;
    }
    cb(state ?: @"Activated", state ? err : nil);
  });
}

// --- registration helpers --------------------------------------------------------------------

// Instance-method replacement through OneiOS's ABI check.
// Takes a __strong pointer (`firstError`) owned outside the @autoreleasepool so any ABI-refusal
// NSError survives the pool pop before being handed back through the __autoreleasing out-param.
void reg(Class target, const char *sel, const char *ret, const char *const *args, unsigned argc, IMP imp,
         IMP *origOut, BOOL *hooked, NSString *label, NSError *__strong *firstError) {
  if (!target) return;
  NSError *e = nil;
  if (!oneios_signin_replace_method(target, sel, ret, args, argc, imp, origOut, hooked, label, &e)) {
    if (firstError && !*firstError) *firstError = e;  // report the first refusal; keep installing the rest
  }
}

}  // namespace

BOOL oneios_appleid_activate_signin_compat(NSError **error) {
  NSError *firstError = nil;
  @autoreleasepool {
    // BAA attestation exemption.
    Class akDevice = objc_getClass("AKDevice");
    reg(akDevice, "isStrongDeviceIdentitySupported", "BOOL", kArgs0, 2,
        reinterpret_cast<IMP>(hook_ak_device_strong_id), &g_orig_ak_device_strong_id, &g_h_ak_device_strong_id,
        @"-[AKDevice isStrongDeviceIdentitySupported]", &firstError);

    Class signer = objc_getClass("AKStrongDeviceIdentitySigner");
    reg(signer, "_shouldExcludeBAAForProcessName:requestHostName:completion:", "v", kArgsExcludeBaa, 5,
        reinterpret_cast<IMP>(hook_ak_should_exclude_baa), &g_orig_ak_should_exclude_baa,
        &g_h_ak_should_exclude_baa,
        @"-[AKStrongDeviceIdentitySigner _shouldExcludeBAAForProcessName:requestHostName:completion:]", &firstError);

    Class nat = objc_getClass("AKNativeAnisetteService");
    reg(nat, "_isProcessExemptedFromVMBAA", "BOOL", kArgs0, 2, reinterpret_cast<IMP>(hook_nat_vm_baa_exempt),
        &g_orig_nat_vm_baa_exempt, &g_h_nat_vm_baa_exempt,
        @"-[AKNativeAnisetteService _isProcessExemptedFromVMBAA]", &firstError);

    const char *process = getprogname();
    if (oneios_signin_retry_limit_enabled(getenv("ONEIOS_APPLEID_SIGNIN_RETRY_LIMIT"))) {
      if (process && (!strcmp(process, "akd") || !strcmp(process, "adid"))) {
        reg(nat, "eraseAnisetteWithCompletion:", "v", kArgsErase, 3, reinterpret_cast<IMP>(hook_nat_erase),
            &g_orig_nat_erase, &g_h_nat_erase, @"-[AKNativeAnisetteService eraseAnisetteWithCompletion:]", &firstError);
        reg(nat, "syncAnisetteWithSIMData:completion:", "v", kArgsSync, 4, reinterpret_cast<IMP>(hook_nat_sync),
            &g_orig_nat_sync, &g_h_nat_sync, @"-[AKNativeAnisetteService syncAnisetteWithSIMData:completion:]",
            &firstError);
      }
      if (process && !strcmp(process, "accountsd")) {
        reg(objc_getClass("ACDAccountStore"), "renewCredentialsForAccount:options:completion:", "v", kArgsRenew, 5,
            reinterpret_cast<IMP>(hook_acd_renew), &g_orig_acd_renew, &g_h_acd_renew,
            @"-[ACDAccountStore renewCredentialsForAccount:options:completion:]", &firstError);
      }
    }

    Class baa = objc_getClass("AKBAAAttestationData");
    reg(baa, "updateFromAnisetteData:", "v", kArgs1Obj, 3, reinterpret_cast<IMP>(hook_baa_update),
        &g_orig_baa_update, &g_h_baa_update, @"-[AKBAAAttestationData updateFromAnisetteData:]", &firstError);
    reg(baa, "encodeWithCoder:", "v", kArgs1Obj, 3, reinterpret_cast<IMP>(hook_baa_encode), &g_orig_baa_encode,
        &g_h_baa_encode, @"-[AKBAAAttestationData encodeWithCoder:]", &firstError);
    reg(baa, "allHeaders", "@", kArgs0, 2, reinterpret_cast<IMP>(hook_baa_headers), &g_orig_baa_headers,
        &g_h_baa_headers, @"-[AKBAAAttestationData allHeaders]", &firstError);

    Class svc = objc_getClass("AKAnisetteProvisioningService");
    reg(svc, "refreshBAADeviceTokenWithCompletion:", "v", kArgs1Obj, 3,
        reinterpret_cast<IMP>(hook_svc_refresh_baa), &g_orig_svc_refresh_baa, &g_h_svc_refresh_baa,
        @"-[AKAnisetteProvisioningService refreshBAADeviceTokenWithCompletion:]", &firstError);
    Class apc = objc_getClass("AKAnisetteProvisioningController");
    reg(apc, "refreshBAADeviceTokenWithCompletion:", "v", kArgs1Obj, 3,
        reinterpret_cast<IMP>(hook_apc_refresh_baa), &g_orig_apc_refresh_baa, &g_h_apc_refresh_baa,
        @"-[AKAnisetteProvisioningController refreshBAADeviceTokenWithCompletion:]", &firstError);

    // cdpd repair-loop prevention (opt-in rollback only: ONEIOS_APPLEID_SKIP_CDP=1).
    // Leaving CoreCDP unhooked by default allows real Octagon / iCloud E2EE enrollment
    // (Settings -> "Resume Data Sync" / trusted-device passcode / recovery key).
    const char *skipCdpEnv = getenv("ONEIOS_APPLEID_SKIP_CDP");
    if (skipCdpEnv && !strcmp(skipCdpEnv, "1")) {
      Class cdpd = objc_getClass("CDPDClientHandler");
      reg(cdpd, "handleCloudDataProtectionStateWithContext:uiProvider:completion:", "v", kArgs3Obj, 5,
          reinterpret_cast<IMP>(hook_cdpd_handle_state), &g_orig_cdpd_handle_state, &g_h_cdpd_handle_state,
          @"-[CDPDClientHandler handleCloudDataProtectionStateWithContext:uiProvider:completion:]", &firstError);
      reg(cdpd, "repairCloudDataProtectionStateWithContext:uiProvider:completion:", "v", kArgs3Obj, 5,
          reinterpret_cast<IMP>(hook_cdpd_repair_cdp), &g_orig_cdpd_repair_cdp, &g_h_cdpd_repair_cdp,
          @"-[CDPDClientHandler repairCloudDataProtectionStateWithContext:uiProvider:completion:]", &firstError);
      reg(cdpd, "repairPDPStateWithContext:uiProvider:completion:", "v", kArgs3Obj, 5,
          reinterpret_cast<IMP>(hook_cdpd_repair_pdp), &g_orig_cdpd_repair_pdp, &g_h_cdpd_repair_pdp,
          @"-[CDPDClientHandler repairPDPStateWithContext:uiProvider:completion:]", &firstError);
      reg(cdpd, "shouldPerformRepairForContext:forceFetch:completion:", "v", kArgsCtxForceComp, 5,
          reinterpret_cast<IMP>(hook_cdpd_should_repair), &g_orig_cdpd_should_repair, &g_h_cdpd_should_repair,
          @"-[CDPDClientHandler shouldPerformRepairForContext:forceFetch:completion:]", &firstError);
      reg(cdpd, "shouldPerformAuthenticatedRepairForContext:forceFetch:completion:", "v", kArgsCtxForceComp, 5,
          reinterpret_cast<IMP>(hook_cdpd_should_auth_repair), &g_orig_cdpd_should_auth_repair,
          &g_h_cdpd_should_auth_repair,
          @"-[CDPDClientHandler shouldPerformAuthenticatedRepairForContext:forceFetch:completion:]", &firstError);
      reg(cdpd, "shouldPerformSilentEscrowRecordRepairWithContext:usingCache:completion:", "v", kArgsCtxForceComp,
          5, reinterpret_cast<IMP>(hook_cdpd_should_silent), &g_orig_cdpd_should_silent, &g_h_cdpd_should_silent,
          @"-[CDPDClientHandler shouldPerformSilentEscrowRecordRepairWithContext:usingCache:completion:]", &firstError);
      Class cdpsm = objc_getClass("CDPDStateMachine");
      reg(cdpsm, "shouldAllowCDPEnrollment", "BOOL", kArgs0, 2, reinterpret_cast<IMP>(hook_cdpd_allow_enroll),
          &g_orig_cdpd_allow_enroll, &g_h_cdpd_allow_enroll, @"-[CDPDStateMachine shouldAllowCDPEnrollment]",
          &firstError);
    }

    // IDSSignInController APNs stall kill.
    Class ids = objc_getClass("IDSSignInController");
    reg(ids, "signInTimeout", "d", kArgs0, 2, reinterpret_cast<IMP>(hook_ids_timeout), &g_orig_ids_timeout,
        &g_h_ids_timeout, @"-[IDSSignInController signInTimeout]", &firstError);
    reg(ids, "signInUsername:withProvidedCredential:onService:waitUntilRegistered:completion:", "v",
        kArgsSignInCred, 7, reinterpret_cast<IMP>(hook_ids_cred), &g_orig_ids_cred, &g_h_ids_cred,
        @"-[IDSSignInController signInUsername:withProvidedCredential:onService:waitUntilRegistered:completion:]",
        &firstError);
    reg(ids, "signInUsername:onService:waitUntilRegistered:withCompletion:", "v", kArgsSignInUser, 6,
        reinterpret_cast<IMP>(hook_ids_user), &g_orig_ids_user, &g_h_ids_user,
        @"-[IDSSignInController signInUsername:onService:waitUntilRegistered:withCompletion:]", &firstError);

    // Find-My veto override.
    Class notifier = objc_getClass("ACDAccountNotifier");
    reg(notifier, "canRemoveAccount:inStore:error:", "BOOL", kArgsCanRemove, 5,
        reinterpret_cast<IMP>(hook_acd_can_remove), &g_orig_acd_can_remove, &g_h_acd_can_remove,
        @"-[ACDAccountNotifier canRemoveAccount:inStore:error:]", &firstError);

    // Fast legacy sign-out path (class methods -> metaclass target).
    Class aaFlags = objc_getClass("AAFeatureFlags");
    if (aaFlags)
      reg(object_getClass(aaFlags), "isBetterSignOutEnabled", "BOOL", kArgs0, 2,
          reinterpret_cast<IMP>(hook_aa_better_signout), &g_orig_aa_better_signout, &g_h_aa_better_signout,
          @"+[AAFeatureFlags isBetterSignOutEnabled]", &firstError);
    Class aauiFlags = objc_getClass("AAUIFeatureFlags");
    if (aauiFlags)
      reg(object_getClass(aauiFlags), "isSignOutRedesignEnabled", "BOOL", kArgs0, 2,
          reinterpret_cast<IMP>(hook_aaui_signout_redesign), &g_orig_aaui_signout_redesign,
          &g_h_aaui_signout_redesign, @"+[AAUIFeatureFlags isSignOutRedesignEnabled]", &firstError);
    Class aauiSO = objc_getClass("AAUISignOutController");
    reg(aauiSO, "_dataclassOptions", "@", kArgs0, 2, reinterpret_cast<IMP>(hook_aaui_so_dataclass),
        &g_orig_aaui_so_dataclass, &g_h_aaui_so_dataclass, @"-[AAUISignOutController _dataclassOptions]",
        &firstError);

    // MobileBackup disabled-daemon sign-out unblock (prevents AAError -12 on tap).
    Class aauiSoDelegate = objc_getClass("AAUISignOutFlowControllerDelegate");
    reg(aauiSoDelegate, "_completedRestoreFromiCloud:", "v", kArgs1Obj, 3,
        reinterpret_cast<IMP>(hook_aaui_completed_restore), &g_orig_aaui_completed_restore,
        &g_h_aaui_completed_restore, @"-[AAUISignOutFlowControllerDelegate _completedRestoreFromiCloud:]",
        &firstError);
    Class aauiConvSoDelegate = objc_getClass("AAUIAccountConversionSignOutFlowControllerDelegate");
    reg(aauiConvSoDelegate, "_completedRestoreFromiCloud:", "v", kArgs1Obj, 3,
        reinterpret_cast<IMP>(hook_aaui_conv_completed_restore), &g_orig_aaui_conv_completed_restore,
        &g_h_aaui_conv_completed_restore,
        @"-[AAUIAccountConversionSignOutFlowControllerDelegate _completedRestoreFromiCloud:]", &firstError);

    // Find My disabled-daemon sign-out unblock (only overrides when findmydeviced is disabled in disabled.plist).
    Class dlSvc = objc_getClass("AAUIDeviceLocatorService");
    reg(dlSvc, "isChangingState", "BOOL", kArgs0, 2, reinterpret_cast<IMP>(hook_dl_changing), &g_orig_dl_changing,
        &g_h_dl_changing, @"-[AAUIDeviceLocatorService isChangingState]", &firstError);
    reg(dlSvc, "isEnabled", "BOOL", kArgs0, 2, reinterpret_cast<IMP>(hook_dl_enabled), &g_orig_dl_enabled,
        &g_h_dl_enabled, @"-[AAUIDeviceLocatorService isEnabled]", &firstError);
    reg(dlSvc, "isStateKnown", "BOOL", kArgs0, 2, reinterpret_cast<IMP>(hook_dl_state_known), &g_orig_dl_state_known,
        &g_h_dl_state_known, @"-[AAUIDeviceLocatorService isStateKnown]", &firstError);
    reg(dlSvc, "refreshCurrentState:", "v", kArgs1Obj, 3, reinterpret_cast<IMP>(hook_dl_refresh), &g_orig_dl_refresh,
        &g_h_dl_refresh, @"-[AAUIDeviceLocatorService refreshCurrentState:]", &firstError);
    Class fmdMgr = objc_getClass("FMDFMIPManager");
    reg(fmdMgr, "fmipStateWithCompletion:", "v", kArgs1Obj, 3, reinterpret_cast<IMP>(hook_fmd_state),
        &g_orig_fmd_state, &g_h_fmd_state, @"-[FMDFMIPManager fmipStateWithCompletion:]", &firstError);

    Class akNetObs = objc_getClass("AKNetworkObserver");
    reg(akNetObs, "isNetworkReachable", "BOOL", kArgs0, 2, reinterpret_cast<IMP>(hook_ak_net_reachable),
        &g_orig_ak_net_reachable, &g_h_ak_net_reachable, @"-[AKNetworkObserver isNetworkReachable]", &firstError);

    // mobileactivationd local activation state.
    Class devType = objc_getClass("DeviceType");
    reg(devType, "should_hactivate", "BOOL", kArgs0, 2, reinterpret_cast<IMP>(hook_mad_should_hactivate),
        &g_orig_mad_should_hactivate, &g_h_mad_should_hactivate, @"-[DeviceType should_hactivate]", &firstError);
    Class mad = objc_getClass("MobileActivationDaemon");
    reg(mad, "getActivationStateWithCompletionBlock:", "v", kArgs1Obj, 3,
        reinterpret_cast<IMP>(hook_mad_get_state), &g_orig_mad_get_state, &g_h_mad_get_state,
        @"-[MobileActivationDaemon getActivationStateWithCompletionBlock:]", &firstError);
  }
  if (error && firstError) *error = firstError;
  return firstError == nil;
}

void oneios_signin_compat_reset_for_test(void) {
  pthread_mutex_lock(&g_retry_mu);
  g_reset_runs = nil;
  g_renewals = {};
  pthread_mutex_unlock(&g_retry_mu);
  __atomic_store_n(&g_backupd_disabled_state, 0, __ATOMIC_RELEASE);
  __atomic_store_n(&g_backupd_logged, 0, __ATOMIC_RELEASE);
  __atomic_store_n(&g_findmy_disabled_state, 0, __ATOMIC_RELEASE);
  __atomic_store_n(&g_findmy_logged, 0, __ATOMIC_RELEASE);
  __atomic_store_n(&g_ak_net_logged, 0, __ATOMIC_RELEASE);
  BOOL *flags[] = {&g_h_ak_device_strong_id, &g_h_ak_should_exclude_baa, &g_h_nat_vm_baa_exempt, &g_h_baa_update,
                   &g_h_nat_erase, &g_h_nat_sync, &g_h_acd_renew,
                   &g_h_baa_encode, &g_h_baa_headers, &g_h_svc_refresh_baa, &g_h_apc_refresh_baa,
                   &g_h_cdpd_handle_state, &g_h_cdpd_repair_cdp, &g_h_cdpd_repair_pdp, &g_h_cdpd_should_repair,
                   &g_h_cdpd_should_auth_repair, &g_h_cdpd_should_silent, &g_h_cdpd_allow_enroll, &g_h_ids_timeout,
                   &g_h_ids_cred, &g_h_ids_user, &g_h_acd_can_remove, &g_h_aa_better_signout,
                   &g_h_aaui_signout_redesign, &g_h_aaui_so_dataclass, &g_h_aaui_completed_restore,
                   &g_h_aaui_conv_completed_restore, &g_h_dl_changing, &g_h_dl_enabled, &g_h_dl_state_known,
                   &g_h_dl_refresh, &g_h_fmd_state, &g_h_ak_net_reachable, &g_h_mad_should_hactivate,
                   &g_h_mad_get_state};
  for (BOOL *f : flags) *f = NO;
}

#endif /* __APPLE__ && __OBJC__ */
