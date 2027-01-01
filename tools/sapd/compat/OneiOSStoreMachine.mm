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

#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <objc/message.h>
#import <os/lock.h>
#import <stdlib.h>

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

// --- iTunesCloud machine-data actions (SP / SM / RP) -> oneios-anisetted -------------------------------------------
// iTunesCloud handles X-Apple-Action: SP / SM / RP via ICMachineDataActionHandler and
// ICMachineData{Provision,Sync,Erase}Operation rather than AMSAnisette, failing with ICFairPlayError -43004
// when local CoreADI cannot finish provisioning. Route Type-2 store actions to oneios-anisetted's
// /store?reprovision=1 (rate-limited by may_erase) and Type-1 account actions to /md/erase?dsid=... when
// the DSID is known. Every selector is guarded by class_getInstanceMethod + ABI + _Block_signature checks.

enum class ICActionBlockKind { kUnsupported, kBoolError, kErrorOnly };

ICActionBlockKind ic_action_block_kind(id block) {
  if (!block) return ICActionBlockKind::kUnsupported;
  static const char *(*signature_of)(void *) =
      reinterpret_cast<const char *(*)(void *)>(dlsym(RTLD_DEFAULT, "_Block_signature"));
  const char *types = signature_of ? signature_of((__bridge void *)block) : NULL;
  NSMethodSignature *sig = types ? [NSMethodSignature signatureWithObjCTypes:types] : nil;
  if (!sig || sig.methodReturnType[0] != 'v') return ICActionBlockKind::kUnsupported;
  if (sig.numberOfArguments == 3) {
    const char arg1 = [sig getArgumentTypeAtIndex:1][0];
    const char arg2 = [sig getArgumentTypeAtIndex:2][0];
    if ((arg1 == 'B' || arg1 == 'c') && arg2 == '@') return ICActionBlockKind::kBoolError;
  } else if (sig.numberOfArguments == 2) {
    if ([sig getArgumentTypeAtIndex:1][0] == '@') return ICActionBlockKind::kErrorOnly;
  }
  return ICActionBlockKind::kUnsupported;
}

NSString *ic_http_header(id response, NSString *name) {
  if (!response || name.length == 0) return nil;
  if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
    NSHTTPURLResponse *http = static_cast<NSHTTPURLResponse *>(response);
    NSString *val = [http valueForHTTPHeaderField:name];
    if (val.length > 0) return val;
    NSDictionary *fields = http.allHeaderFields;
    for (id key in fields) {
      if ([key isKindOfClass:[NSString class]] &&
          [static_cast<NSString *>(key) caseInsensitiveCompare:name] == NSOrderedSame) {
        return [fields[key] description];
      }
    }
  }
  return nil;
}

BOOL ic_action_is_machine_data(NSString *action) {
  if (action.length == 0) return NO;
  return [action caseInsensitiveCompare:@"SP"] == NSOrderedSame ||
         [action caseInsensitiveCompare:@"SM"] == NSOrderedSame ||
         [action caseInsensitiveCompare:@"RP"] == NSOrderedSame;
}

unsigned long long ic_operation_dsid(id op) {
  id ctx = get<id>(op, "requestContext");
  id ident = get<id>(ctx, "identity");
  id raw = get<id>(ident, "accountDSID") ?: get<id>(ident, "DSID");
  if ([raw isKindOfClass:[NSNumber class]]) {
    const long long v = [static_cast<NSNumber *>(raw) longLongValue];
    return v > 0 ? static_cast<unsigned long long>(v) : 0ULL;
  }
  if ([raw isKindOfClass:[NSString class]]) {
    const char *s = static_cast<NSString *>(raw).UTF8String;
    return s ? strtoull(s, nullptr, 10) : 0ULL;
  }
  return 0ULL;
}

BOOL ic_provider_handle_store_action(NSString *action, long *statusOut) {
  long status = 0;
  BOOL didReprovision = NO;
  if (may_erase(kDeviceMachine)) {
    didReprovision = YES;
    (void)oneios_signin_provider_request(@"GET", @"/store?reprovision=1", nil, &status);
  } else {
    (void)oneios_signin_provider_request(@"GET", @"/store", nil, &status);
  }
  oneios_signin_note([NSString stringWithFormat:@"store machine (iTunesCloud): action %@ -> provider %ld "
                                                @"(reprovision=%d)",
                                                action ?: @"?", status, didReprovision ? 1 : 0]);
  if (statusOut) *statusOut = status;
  return status == 200;
}

BOOL ic_method_is_void_obj(Class cls, const char *selectorName) {
  Method m = class_getInstanceMethod(cls, sel_registerName(selectorName));
  if (!m || method_getNumberOfArguments(m) != 3) return NO;
  char ret[16] = "", arg2[16] = "";
  method_getReturnType(m, ret, sizeof(ret));
  method_getArgumentType(m, 2, arg2, sizeof(arg2));
  return ret[0] == 'v' && arg2[0] == '@';
}

IMP g_orig_ic_action_handler[2];
BOOL g_h_ic_action_handler[2];

template <size_t Slot>
void hook_ic_action_handler(id self, SEL _cmd, id response, id urlRequest, id completionHandler) {
  auto orig = reinterpret_cast<void (*)(id, SEL, id, id, id)>(g_orig_ic_action_handler[Slot]);
  NSString *action = ic_http_header(response, @"X-Apple-Action");
  const ICActionBlockKind kind = ic_action_block_kind(completionHandler);
  if (!ic_action_is_machine_data(action) || kind == ICActionBlockKind::kUnsupported ||
      !oneios_signin_anisette_available()) {
    orig(self, _cmd, response, urlRequest, completionHandler);
    return;
  }
  id cb = [completionHandler copy];
  NSString *actionCopy = [action copy];
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
    long status = 0;
    const BOOL ok = ic_provider_handle_store_action(actionCopy, &status);
    NSError *err = ok ? nil : provisioning_error(status);
    if (kind == ICActionBlockKind::kBoolError) {
      void (^boolCb)(BOOL, NSError *) = cb;
      boolCb(ok, err);
    } else {
      void (^errCb)(NSError *) = cb;
      errCb(err);
    }
  });
}

IMP g_orig_ic_op_execute[3];
BOOL g_h_ic_op_execute[3];
const char *const kICOpClasses[3] = {
    "ICMachineDataProvisionOperation",
    "ICMachineDataSyncOperation",
    "ICMachineDataEraseOperation",
};
const char *const kICOpNames[3] = {"SP", "SM", "RP"};

template <size_t Slot>
void hook_ic_op_execute(id self, SEL _cmd) {
  auto orig = reinterpret_cast<void (*)(id, SEL)>(g_orig_ic_op_execute[Slot]);
  if (!oneios_signin_anisette_available()) {
    orig(self, _cmd);
    return;
  }
  const long proto = get<long>(self, "protocolVersion");
  if (proto == kAccountMachine) {
    const unsigned long long dsid = ic_operation_dsid(self);
    if (dsid == 0ULL || Slot == 0) {
      orig(self, _cmd);
      return;
    }
    id op = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
      long status = 0;
      if (may_erase(kAccountMachine)) {
        NSString *path = [NSString stringWithFormat:@"/md/erase?dsid=%llu", dsid];
        (void)oneios_signin_provider_request(@"POST", path, nil, &status);
      } else {
        status = 200;
      }
      oneios_signin_note([NSString stringWithFormat:@"store machine (iTunesCloud): op %s type 1 -> provider %ld",
                                                    kICOpNames[Slot], status]);
      NSError *err = status == 200 ? nil : provisioning_error(status);
      reinterpret_cast<void (*)(id, SEL, id)>(objc_msgSend)(op, sel_registerName("_finishWithError:"), err);
    });
    return;
  }
  if (proto != 0 && proto != kDeviceMachine) {
    orig(self, _cmd);
    return;
  }
  id op = self;
  NSString *actionName = [NSString stringWithUTF8String:kICOpNames[Slot]];
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
    long status = 0;
    const BOOL ok = ic_provider_handle_store_action(actionName, &status);
    NSError *err = ok ? nil : provisioning_error(status);
    reinterpret_cast<void (*)(id, SEL, id)>(objc_msgSend)(op, sel_registerName("_finishWithError:"), err);
  });
}

const IMP kICOpHooks[3] = {
    reinterpret_cast<IMP>(hook_ic_op_execute<0>),
    reinterpret_cast<IMP>(hook_ic_op_execute<1>),
    reinterpret_cast<IMP>(hook_ic_op_execute<2>),
};

// --- iTunesCloud AMD header generation (ICADIUtilities, ICStoreURLRequest, ICMachineDataSession) -------------------
// iTunesCloud calls CoreADI directly in +[ICADIUtilities generateMachineDataForAccountID:returningMachineIDData:otpData:error:]
// and/or ICStoreURLRequest _addMachineDataHeadersToRequest:withAccountIdentifier:, failing with ICFairPlayError -45061
// (fatal ICError -7500 for ICRadioURLRequest getTracks before NSURLSession is reached). Supply Type-2 store machine
// headers (X-Apple-AMD / X-Apple-AMD-M) from oneios-anisetted.

IMP g_orig_ic_req_add_md = nullptr;
BOOL g_h_ic_req_add_md = NO;

BOOL ic_apply_store_amd_to_request(id request) {
  if (![request isKindOfClass:[NSMutableURLRequest class]] || !oneios_signin_anisette_available()) return NO;
  NSDictionary *amd = oneios_signin_store_amd_headers();
  if (amd.count == 0) return NO;
  NSMutableURLRequest *mut = static_cast<NSMutableURLRequest *>(request);
  for (NSString *key in amd) {
    NSString *val = text(amd[key]);
    if (val.length > 0) [mut setValue:val forHTTPHeaderField:key];
  }
  return YES;
}

void hook_ic_req_add_md_void(id self, SEL _cmd, id request, unsigned long long accountId) {
  if (ic_apply_store_amd_to_request(request)) return;
  reinterpret_cast<void (*)(id, SEL, id, unsigned long long)>(g_orig_ic_req_add_md)(self, _cmd, request, accountId);
}

BOOL hook_ic_req_add_md_bool(id self, SEL _cmd, id request, unsigned long long accountId) {
  if (ic_apply_store_amd_to_request(request)) return YES;
  return reinterpret_cast<BOOL (*)(id, SEL, id, unsigned long long)>(g_orig_ic_req_add_md)(self, _cmd, request,
                                                                                           accountId);
}

id hook_ic_req_add_md_obj(id self, SEL _cmd, id request, unsigned long long accountId) {
  if (ic_apply_store_amd_to_request(request)) return nil;
  return reinterpret_cast<id (*)(id, SEL, id, unsigned long long)>(g_orig_ic_req_add_md)(self, _cmd, request,
                                                                                         accountId);
}

IMP g_orig_ic_md_gen[2];
BOOL g_h_ic_md_gen[2];

BOOL ic_fill_store_amd_data(NSData *__autoreleasing *midOut, NSData *__autoreleasing *otpOut,
                            NSError *__autoreleasing *errOut) {
  if (!oneios_signin_anisette_available()) return NO;
  NSDictionary *amd = oneios_signin_store_amd_headers();
  NSString *otpB64 = text(amd[@"X-Apple-AMD"]);
  NSString *midB64 = text(amd[@"X-Apple-AMD-M"]);
  NSData *otpData = otpB64.length ? [[NSData alloc] initWithBase64EncodedString:otpB64 options:0] : nil;
  NSData *midData = midB64.length ? [[NSData alloc] initWithBase64EncodedString:midB64 options:0] : nil;
  if (otpData.length == 0 || midData.length == 0) return NO;
  if (midOut) *midOut = midData;
  if (otpOut) *otpOut = otpData;
  if (errOut) *errOut = nil;
  return YES;
}

template <size_t Slot>
BOOL hook_ic_md_gen_bool(id self, SEL _cmd, unsigned long long accountId, NSData *__autoreleasing *midOut,
                         NSData *__autoreleasing *otpOut, NSError *__autoreleasing *errOut) {
  if (ic_fill_store_amd_data(midOut, otpOut, errOut)) return YES;
  return reinterpret_cast<BOOL (*)(id, SEL, unsigned long long, NSData *__autoreleasing *, NSData *__autoreleasing *,
                                   NSError *__autoreleasing *)>(g_orig_ic_md_gen[Slot])(self, _cmd, accountId, midOut,
                                                                                        otpOut, errOut);
}

template <size_t Slot>
void hook_ic_md_gen_void(id self, SEL _cmd, unsigned long long accountId, NSData *__autoreleasing *midOut,
                         NSData *__autoreleasing *otpOut, NSError *__autoreleasing *errOut) {
  if (ic_fill_store_amd_data(midOut, otpOut, errOut)) return;
  reinterpret_cast<void (*)(id, SEL, unsigned long long, NSData *__autoreleasing *, NSData *__autoreleasing *,
                            NSError *__autoreleasing *)>(g_orig_ic_md_gen[Slot])(self, _cmd, accountId, midOut, otpOut,
                                                                                 errOut);
}

}  // namespace

BOOL oneios_store_machine_activate(NSError **error) {
  static const char *const kHeadersArgs[] = {"@", ":", "@", "@", "INT"};
  static const char *const kEraseArgs[] = {"@", ":", "INT", "@"};
  static const char *const kSyncArgs[] = {"@", ":", "@", "INT", "@", "@"};
  static const char *const kStartArgs[] = {"@", ":", "^I", "^@"};
  static const char *const kFinishArgs[] = {"@", ":", "@", "INT", "^@"};
  static const char *const kICActionArgs[] = {"@", ":", "@", "@", "@"};
  static const char *const kICExecArgs[] = {"@", ":"};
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
  if (Class icHandler = objc_getClass("ICMachineDataActionHandler")) {
    static const char *const kHandlerSels[2] = {
        "executeActionFromResponse:toURLRequest:withCompletionHandler:",
        "executeActionFromResponse:toRequest:withCompletionHandler:",
    };
    const IMP handlerHooks[2] = {
        reinterpret_cast<IMP>(hook_ic_action_handler<0>),
        reinterpret_cast<IMP>(hook_ic_action_handler<1>),
    };
    for (size_t i = 0; i < 2; ++i) {
      if (class_getInstanceMethod(icHandler, sel_registerName(kHandlerSels[i]))) {
        ok &= oneios_signin_replace_method(icHandler, kHandlerSels[i], "v", kICActionArgs, 5, handlerHooks[i],
                                           &g_orig_ic_action_handler[i], &g_h_ic_action_handler[i],
                                           [NSString stringWithFormat:@"-[ICMachineDataActionHandler %s]",
                                                                      kHandlerSels[i]],
                                           error);
      }
    }
  }
  for (size_t i = 0; i < 3; ++i) {
    Class opCls = objc_getClass(kICOpClasses[i]);
    if (opCls && class_getInstanceMethod(opCls, sel_registerName("execute")) &&
        ic_method_is_void_obj(opCls, "_finishWithError:")) {
      ok &= oneios_signin_replace_method(opCls, "execute", "v", kICExecArgs, 2, kICOpHooks[i], &g_orig_ic_op_execute[i],
                                         &g_h_ic_op_execute[i],
                                         [NSString stringWithFormat:@"-[%s execute]", kICOpClasses[i]], error);
    }
  }
  if (Class icReqCls = objc_getClass("ICStoreURLRequest")) {
    static const char *const kAddMDSel = "_addMachineDataHeadersToRequest:withAccountIdentifier:";
    Class target = icReqCls;
    Method m = class_getInstanceMethod(icReqCls, sel_registerName(kAddMDSel));
    if (!m) {
      target = object_getClass(icReqCls);
      m = class_getInstanceMethod(target, sel_registerName(kAddMDSel));
    }
    if (m && method_getNumberOfArguments(m) == 4 && !g_h_ic_req_add_md) {
      char ret[16] = "", arg2[16] = "", arg3[16] = "";
      method_getReturnType(m, ret, sizeof(ret));
      method_getArgumentType(m, 2, arg2, sizeof(arg2));
      method_getArgumentType(m, 3, arg3, sizeof(arg3));
      const char *arg3Spec = (arg3[0] == '@') ? "@" : "INT";
      const char *addMDArgs[4] = {"@", ":", "@", arg3Spec};
      const char *retSpec = nullptr;
      IMP hookImp = nullptr;
      if (ret[0] == 'v') {
        retSpec = "v";
        hookImp = reinterpret_cast<IMP>(hook_ic_req_add_md_void);
      } else if (ret[0] == 'B' || ret[0] == 'c') {
        retSpec = "BOOL";
        hookImp = reinterpret_cast<IMP>(hook_ic_req_add_md_bool);
      } else if (ret[0] == '@') {
        retSpec = "@";
        hookImp = reinterpret_cast<IMP>(hook_ic_req_add_md_obj);
      }
      if (arg2[0] == '@' && retSpec && hookImp) {
        ok &= oneios_signin_replace_method(
            target, kAddMDSel, retSpec, addMDArgs, 4, hookImp, &g_orig_ic_req_add_md, &g_h_ic_req_add_md,
            [NSString stringWithFormat:@"%s[ICStoreURLRequest %s]", target == icReqCls ? "-" : "+", kAddMDSel], error);
        if (g_h_ic_req_add_md) {
          oneios_signin_note([NSString stringWithFormat:@"store machine (iTunesCloud): hooked %s[ICStoreURLRequest %s] "
                                                        @"(ret=%s arg3=%s)",
                                                        target == icReqCls ? "-" : "+", kAddMDSel, ret, arg3]);
        }
      }
    }
  }
  static const char *const kGenClasses[2] = {"ICADIUtilities", "ICMachineDataSession"};
  const IMP genBoolHooks[2] = {
      reinterpret_cast<IMP>(hook_ic_md_gen_bool<0>),
      reinterpret_cast<IMP>(hook_ic_md_gen_bool<1>),
  };
  const IMP genVoidHooks[2] = {
      reinterpret_cast<IMP>(hook_ic_md_gen_void<0>),
      reinterpret_cast<IMP>(hook_ic_md_gen_void<1>),
  };
  static const char *const kGenSel = "generateMachineDataForAccountID:returningMachineIDData:otpData:error:";
  for (size_t i = 0; i < 2; ++i) {
    Class cls = objc_getClass(kGenClasses[i]);
    if (!cls || g_h_ic_md_gen[i]) continue;
    // Check class method first (+[ICADIUtilities generateMachineDataForAccountID:...]), then instance method.
    Class target = object_getClass(cls);
    Method m = class_getInstanceMethod(target, sel_registerName(kGenSel));
    if (!m) {
      target = cls;
      m = class_getInstanceMethod(target, sel_registerName(kGenSel));
    }
    if (!m || method_getNumberOfArguments(m) != 6) continue;
    char ret[16] = "", arg2[16] = "";
    method_getReturnType(m, ret, sizeof(ret));
    method_getArgumentType(m, 2, arg2, sizeof(arg2));
    const char *arg2Spec = (arg2[0] == '@') ? "@" : "INT";
    const char *genArgs[6] = {"@", ":", arg2Spec, "^@", "^@", "^@"};
    const char *retSpec = nullptr;
    IMP hookImp = nullptr;
    if (ret[0] == 'B' || ret[0] == 'c') {
      retSpec = "BOOL";
      hookImp = genBoolHooks[i];
    } else if (ret[0] == 'v') {
      retSpec = "v";
      hookImp = genVoidHooks[i];
    }
    if (!retSpec || !hookImp) continue;
    NSString *label =
        [NSString stringWithFormat:@"%s[%s %s]", target == cls ? "-" : "+", kGenClasses[i], kGenSel];
    ok &= oneios_signin_replace_method(target, kGenSel, retSpec, genArgs, 6, hookImp, &g_orig_ic_md_gen[i],
                                       &g_h_ic_md_gen[i], label, error);
    if (g_h_ic_md_gen[i]) {
      oneios_signin_note([NSString stringWithFormat:@"store machine (iTunesCloud): hooked %@ (%s)", label,
                                                    method_getTypeEncoding(m) ?: "?"]);
    }
  }
  return ok;
}

#endif /* __APPLE__ && __OBJC__ */
