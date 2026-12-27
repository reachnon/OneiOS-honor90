// SPDX-License-Identifier: GPL-3.0-or-later
//
// Adapted for OneiOS from tiann/iauth@88c16e9be61b92914ad474b30f35a6ed5fa58670 (GPL-3.0-or-later), src/auth_compat.mm:
// the AMSAnisette and AMSAnisetteProvisionTask hooks. Kept in a GPL file of its own, like OneiOSSignInCompat.mm.
//
// The store knows two machines: type 2 (X-Apple-AMD), one for the device, and type 1 (X-Apple-MD), one per account.
// When Apple does not know the machine it answers with an action: SP (provision), SM (sync) or RP (erase and start
// over). iOS runs these in CoreADI, which cannot finish a provisioning on this device (docs/userland.md 4e).
// oneios-anisetted can, and it already makes the headers, so both halves of a provisioning go to it.

#if defined(__APPLE__) && defined(__OBJC__)

#import "OneiOSStoreMachine.h"

#import <objc/message.h>
#import <os/lock.h>

#import "OneiOSSignInCompat.h"

namespace {

constexpr long kAccountMachine = 1;
constexpr long kDeviceMachine = 2;
constexpr CFTimeInterval kEraseInterval = 15;

template <typename R>
R get(id object, const char *selector) {
  SEL sel = sel_registerName(selector);
  return [object respondsToSelector:sel] ? reinterpret_cast<R (*)(id, SEL)>(objc_msgSend)(object, sel) : R{};
}

// The account's number, or 0. It goes to the loopback provider only, never to a log.
unsigned long long account_number(id account) {
  id number = get<id>(account, "ams_DSID");
  const long long value = [number respondsToSelector:@selector(longLongValue)] ? [number longLongValue] : 0;
  return value > 0 ? static_cast<unsigned long long>(value) : 0;
}

// The provider's path of one step for this machine, or nil when it cannot be this kind.
NSString *machine_path(long type, id account, NSString *step) {
  if (type == kDeviceMachine) return [@"/store" stringByAppendingString:step];
  const unsigned long long number = type == kAccountMachine ? account_number(account) : 0;
  return number ? [NSString stringWithFormat:@"/md%@?dsid=%llu", step, number] : nil;
}

NSString *text(id value) {
  if ([value isKindOfClass:[NSData class]]) return [value base64EncodedStringWithOptions:0];
  return [value isKindOfClass:[NSString class]] ? value : nil;
}

NSError *provisioning_error(long status) {
  return [NSError errorWithDomain:@"AMSErrorDomain"
                             code:307
                         userInfo:@{NSLocalizedDescriptionKey : @"Anisette Provisioning Failed",
                                    NSLocalizedFailureReasonErrorKey :
                                        [NSString stringWithFormat:@"the on-device provider answered %ld", status]}];
}

// --- +[AMSAnisette _headersForRequest:account:type:] ---------------------------------------------------------------

IMP g_orig_headers = nullptr;
BOOL g_h_headers = NO;

NSDictionary *account_machine_headers(id account) {
  NSString *path = machine_path(kAccountMachine, account, @"");
  if (!path) return @{};
  long status = 0;
  NSDictionary *answer = oneios_signin_provider_request(@"GET", path, nil, &status);
  // Not provisioned yet: without headers Apple answers SP, which starts it.
  if (status == 404) return @{};
  NSString *password = text(answer[@"X-Apple-MD"]), *machine = text(answer[@"X-Apple-MD-M"]);
  return password.length && machine.length ? @{@"X-Apple-MD" : password, @"X-Apple-MD-M" : machine} : nil;
}

id hook_headers(id self, SEL _cmd, id request, id account, long type) {
  NSDictionary *headers = nil;
  if (type == kDeviceMachine) headers = oneios_signin_store_amd_headers();
  if (type == kAccountMachine) headers = account_machine_headers(account);
  return headers ?: reinterpret_cast<id (*)(id, SEL, id, id, long)>(g_orig_headers)(self, _cmd, request, account, type);
}

// --- The RP and SM actions -----------------------------------------------------------------------------------------

IMP g_orig_erase = nullptr, g_orig_sync = nullptr;
BOOL g_h_erase = NO, g_h_sync = NO;

// At most once per kEraseInterval and type, so an answer that keeps asking cannot provision in a loop.
bool may_erase(long type) {
  static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
  static CFAbsoluteTime last[kDeviceMachine + 1];
  const CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
  os_unfair_lock_lock(&lock);
  const bool may = last[type] == 0 || now < last[type] || now - last[type] >= kEraseInterval;
  if (may) last[type] = now;
  os_unfair_lock_unlock(&lock);
  return may;
}

// Forget the machine and have iOS repeat the request; nil lets the answer stand.
id erase_and_retry(long type, id account) {
  NSString *path = machine_path(type, account, @"/erase");
  if (!path || !may_erase(type)) return nil;
  long status = 0;
  (void)oneios_signin_provider_request(@"POST", path, nil, &status);
  oneios_signin_note([NSString stringWithFormat:@"store machine: type %ld erased, provider %ld", type, status]);
  return status == 200 ? get<id>(objc_getClass("AMSURLAction"), "retryAction") : nil;
}

bool is_store_machine(long type) { return type == kAccountMachine || type == kDeviceMachine; }

id hook_erase(id self, SEL _cmd, long type, id account) {
  if (is_store_machine(type)) return erase_and_retry(type, account);
  return reinterpret_cast<id (*)(id, SEL, long, id)>(g_orig_erase)(self, _cmd, type, account);
}

id hook_sync(id self, SEL _cmd, id data, long type, id account, id bag) {
  if (is_store_machine(type)) return erase_and_retry(type, account);
  return reinterpret_cast<id (*)(id, SEL, id, long, id, id)>(g_orig_sync)(self, _cmd, data, type, account, bag);
}

// --- The SP action: -[AMSAnisetteProvisionTask performProvisioning]'s two CoreADI steps ----------------------------
// iOS itself sends the request between them.

IMP g_orig_start = nullptr, g_orig_finish = nullptr;
BOOL g_h_start = NO, g_h_finish = NO;

id hook_start(id self, SEL _cmd, uint32_t *session, NSError *__autoreleasing *error) {
  const long type = get<long>(self, "type");
  NSData *challenge = get<id>(self, "data");
  NSString *path = machine_path(type, get<id>(self, "account"), @"/start");
  if (!path || ![challenge isKindOfClass:[NSData class]] || challenge.length == 0)
    return reinterpret_cast<id (*)(id, SEL, uint32_t *, NSError *__autoreleasing *)>(g_orig_start)(self, _cmd, session,
                                                                                                   error);
  long status = 0;
  NSDictionary *answer = oneios_signin_provider_request(@"POST", path, challenge, &status);
  NSString *encoded = text(answer[@"cpim"]);
  NSData *client = encoded ? [[NSData alloc] initWithBase64EncodedString:encoded options:0] : nil;
  const uint32_t number = [answer[@"session_id"] isKindOfClass:[NSNumber class]] ? [answer[@"session_id"] unsignedIntValue]
                                                                                 : 0;
  const bool ok = client.length > 0 && number != 0;
  oneios_signin_note([NSString stringWithFormat:@"store machine: type %ld start, provider %ld, ok %d", type, status, ok]);
  if (session) *session = ok ? number : 0;
  if (error) *error = ok ? nil : provisioning_error(status);
  return ok ? client : nil;
}

// The keys to the store's key bag come with the machine.
void import_key_bag(id value) {
  NSData *data = [value isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:value options:0]
                                                        : value;
  id bag = get<id>(objc_getClass("AMSKeybag"), "sharedInstance");
  SEL sel = sel_registerName("importKeybagWithData:error:");
  if (![data isKindOfClass:[NSData class]] || data.length == 0 || ![bag respondsToSelector:sel]) return;
  NSError *error = nil;
  if (!reinterpret_cast<BOOL (*)(id, SEL, id, NSError *__autoreleasing *)>(objc_msgSend)(bag, sel, data, &error))
    oneios_signin_note([NSString stringWithFormat:@"store machine: key bag refused, %@/%ld", error.domain,
                                                  static_cast<long>(error.code)]);
}

BOOL hook_finish(id self, SEL _cmd, id result, uint32_t session, NSError *__autoreleasing *error) {
  const long type = get<long>(self, "type");
  NSString *path = machine_path(type, get<id>(self, "account"), @"/finish");
  if (!path || session == 0)
    return reinterpret_cast<BOOL (*)(id, SEL, id, uint32_t, NSError *__autoreleasing *)>(g_orig_finish)(
        self, _cmd, result, session, error);
  path = [path stringByAppendingFormat:@"%@session_id=%u", [path containsString:@"?"] ? @"&" : @"?", session];
  NSDictionary *object = get<id>(result, "object");
  if (![object isKindOfClass:[NSDictionary class]]) object = nil;
  NSString *setting = text(object[@"settingInfo"]), *key = text(object[@"transportKey"]);
  long status = 0;
  if (setting.length && key.length) {
    NSData *body = [NSJSONSerialization dataWithJSONObject:@{@"settingInfo" : setting, @"transportKey" : key}
                                                   options:0
                                                     error:nil];
    (void)oneios_signin_provider_request(@"POST", path, body, &status);
  }
  const BOOL ok = status == 200;
  oneios_signin_note([NSString stringWithFormat:@"store machine: type %ld finish, Apple's answer complete %d, "
                                                @"provider %ld",
                                                type, setting.length && key.length, status]);
  if (ok) import_key_bag(object[@"keybag"]);
  if (error) *error = ok ? nil : provisioning_error(status);
  return ok;
}

}  // namespace

BOOL oneios_store_machine_activate(NSError **error) {
  static const char *const kHeadersArgs[] = {"@", ":", "@", "@", "INT"};
  static const char *const kEraseArgs[] = {"@", ":", "INT", "@"};
  static const char *const kSyncArgs[] = {"@", ":", "@", "INT", "@", "@"};
  static const char *const kStartArgs[] = {"@", ":", "^I", "^@"};
  static const char *const kFinishArgs[] = {"@", ":", "@", "INT", "^@"};
  if (!oneios_signin_anisette_available()) return YES;
  BOOL ok = YES;
  if (Class anisette = objc_getClass("AMSAnisette")) {
    Class meta = object_getClass(anisette);
    ok &= oneios_signin_replace_method(meta, "_headersForRequest:account:type:", "@", kHeadersArgs, 5,
                                       reinterpret_cast<IMP>(hook_headers), &g_orig_headers, &g_h_headers,
                                       @"+[AMSAnisette _headersForRequest:account:type:]", error);
    ok &= oneios_signin_replace_method(meta, "_eraseProvisioningForType:account:", "@", kEraseArgs, 4,
                                       reinterpret_cast<IMP>(hook_erase), &g_orig_erase, &g_h_erase,
                                       @"+[AMSAnisette _eraseProvisioningForType:account:]", error);
    ok &= oneios_signin_replace_method(meta, "_syncMachineWithActionData:type:account:bag:", "@", kSyncArgs, 6,
                                       reinterpret_cast<IMP>(hook_sync), &g_orig_sync, &g_h_sync,
                                       @"+[AMSAnisette _syncMachineWithActionData:type:account:bag:]", error);
  }
  if (Class task = objc_getClass("AMSAnisetteProvisionTask")) {
    ok &= oneios_signin_replace_method(task, "_startProvisioningWithOutputSessionID:error:", "@", kStartArgs, 4,
                                       reinterpret_cast<IMP>(hook_start), &g_orig_start, &g_h_start,
                                       @"-[AMSAnisetteProvisionTask _startProvisioningWithOutputSessionID:error:]",
                                       error);
    ok &= oneios_signin_replace_method(task, "_processFinishProvisioningResult:sessionID:error:", "BOOL", kFinishArgs, 5,
                                       reinterpret_cast<IMP>(hook_finish), &g_orig_finish, &g_h_finish,
                                       @"-[AMSAnisetteProvisionTask _processFinishProvisioningResult:sessionID:error:]",
                                       error);
  }
  return ok;
}

#endif /* __APPLE__ && __OBJC__ */
