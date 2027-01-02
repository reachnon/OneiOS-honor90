// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// How the store sign-in is sent, the few repeats it gets when Apple drops it with an empty body, and the limit on how
// often iOS may sign in again. It goes to iOS's own address as Apple Configurator (ipatool signs in this way), like the
// purchases after it, unless Music asked for it (oneios_store_request_use_fast_c). The clients that work use HTTP/2 or
// older, so the sign-in is kept off HTTP/3.

#if defined(__APPLE__) && defined(__OBJC__)

#import "OneiOSStoreSignIn.h"

#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <os/lock.h>
#import <objc/message.h>
#import <stdint.h>
#import <stdlib.h>
#import <string.h>
#import <time.h>

#import "OneiOSCompatLogic.h"
#import "OneiOSSignInAnswer.h"
#import "OneiOSSignInCompat.h"

@protocol OneiOSStoreSession <NSObject>
- (id)dataTaskPromiseWithRequest:(id)request;
@end

@protocol OneiOSStorePromise <NSObject>
- (void)addFinishBlock:(void (^)(id result, NSError *error))block;
@end

namespace {

// The seconds to wait before sending the sign-in again, or -1. The count is this process's own and not the request's,
// so it still ends the repeats if AppleMediaServices drops what a request carries. It starts over with each final answer.
int next_repeat(long status) {
  static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
  static int repeats;
  os_unfair_lock_lock(&lock);
  const int delay = oneios_store_signin_repeat_delay_c(status, repeats);
  repeats = delay < 0 ? 0 : repeats + 1;
  os_unfair_lock_unlock(&lock);
  return delay;
}

id property(id object, NSString *name) {
  return [object respondsToSelector:NSSelectorFromString(name)] ? [object valueForKey:name] : nil;
}

// void (^)(id, id): a block of any other shape must not be replaced by ours.
BOOL takes_result_and_error(id block) {
  static const char *(*signature_of)(void *) =
      reinterpret_cast<const char *(*)(void *)>(dlsym(RTLD_DEFAULT, "_Block_signature"));
  const char *types = signature_of ? signature_of((__bridge void *)block) : NULL;
  NSMethodSignature *signature = types ? [NSMethodSignature signatureWithObjCTypes:types] : nil;
  return signature.numberOfArguments == 3 && signature.methodReturnType[0] == 'v' &&
         [signature getArgumentTypeAtIndex:1][0] == '@' && [signature getArgumentTypeAtIndex:2][0] == '@';
}

os_unfair_lock g_budget_lock = OS_UNFAIR_LOCK_INIT;
oneios_store_signin_budget_t g_budget;
id g_cached_result;
NSString *g_cached_account;
uint64_t g_cached_cred_hash;
int g_cached_has_password_token;
long long g_cached_at;

long long now_seconds() { return static_cast<long long>(clock_gettime_nsec_np(CLOCK_MONOTONIC) / NSEC_PER_SEC); }

uint64_t fnv1a_utf8(NSString *value) {
  if (![value isKindOfClass:[NSString class]] || value.length == 0) return 0;
  NSData *utf8 = [value dataUsingEncoding:NSUTF8StringEncoding];
  const uint8_t *bytes = static_cast<const uint8_t *>(utf8.bytes);
  uint64_t hash = 14695981039346656037ULL;
  for (NSUInteger i = 0; i < utf8.length; ++i) {
    hash ^= bytes[i];
    hash *= 1099511628211ULL;
  }
  return hash ? hash : 1ULL;
}

// Extract the client with the normalized appleId (falling back to X-Dsid) and an in-memory credential fingerprint from
// the sign-in body (handling AMS gzip compression and plist or JSON encoding). Neither value is ever logged.
void signin_request_identity(id request, NSString *__autoreleasing *accountOut, uint64_t *credHashOut) {
  if (accountOut) *accountOut = nil;
  if (credHashOut) *credHashOut = 0;
  if (![request isKindOfClass:[NSURLRequest class]]) return;
  NSURLRequest *urlReq = static_cast<NSURLRequest *>(request);
  NSData *body = urlReq.HTTPBody;
  if (oneios_data_is_gzip_c(body.bytes, body.length)) {
    static const SEL decompress = sel_registerName("ams_decompressedData");
    if ([body respondsToSelector:decompress]) {
      id plain = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(body, decompress);
      body = [plain isKindOfClass:[NSData class]] ? static_cast<NSData *>(plain) : nil;
    } else {
      body = nil;
    }
  }
  NSString *accountKey = nil;
  if (body.length > 0) {
    id parsed = [NSPropertyListSerialization propertyListWithData:body options:0 format:NULL error:nil]
                    ?: [NSJSONSerialization JSONObjectWithData:body options:0 error:nil];
    if ([parsed isKindOfClass:[NSDictionary class]]) {
      NSDictionary *dict = static_cast<NSDictionary *>(parsed);
      id appleId = dict[@"appleId"];
      if ([appleId isKindOfClass:[NSString class]] && static_cast<NSString *>(appleId).length > 0) {
        accountKey = [static_cast<NSString *>(appleId) lowercaseString];
      }
      id password = dict[@"password"];
      if ([password isKindOfClass:[NSString class]] && credHashOut) {
        *credHashOut = fnv1a_utf8(static_cast<NSString *>(password));
      }
    }
  }
  if (!accountKey) {
    NSString *dsid = [urlReq valueForHTTPHeaderField:@"X-Dsid"];
    if (dsid.length > 0) accountKey = [NSString stringWithFormat:@"dsid:%@", dsid];
  }
  // The answer to one client's sign-in is of no use to the other.
  if (accountKey) {
    const int fast = oneios_store_request_use_fast_c(getenv("ONEIOS_STORE_AUTH_MODE"), getenv("ONEIOS_STORE_AUTH_FAST"),
                                                     getprogname(), urlReq.URL.path.UTF8String,
                                                     [urlReq valueForHTTPHeaderField:@"User-Agent"].UTF8String);
    accountKey = [(fast ? @"mac:" : @"configurator:") stringByAppendingString:accountKey];
  }
  if (accountOut) *accountOut = accountKey;
}

void inspect_signin_answer_plist(id result, id data, int *statusIsZeroOut, int *hasFailureTypeOut,
                                 int *hasPasswordTokenOut) {
  int statusIsZero = 0;
  int hasFailureType = 0;
  int hasPasswordToken = 0;
  id obj = property(result, @"object");
  if (![obj isKindOfClass:[NSDictionary class]] && [data isKindOfClass:[NSData class]] &&
      static_cast<NSData *>(data).length > 0) {
    obj = [NSPropertyListSerialization propertyListWithData:static_cast<NSData *>(data)
                                                    options:0
                                                     format:NULL
                                                      error:nil];
  }
  if ([obj isKindOfClass:[NSDictionary class]]) {
    NSDictionary *dict = static_cast<NSDictionary *>(obj);
    id failureType = dict[@"failureType"];
    if (failureType && failureType != [NSNull null]) hasFailureType = 1;
    id statusVal = dict[@"status"];
    if ([statusVal isKindOfClass:[NSNumber class]]) {
      statusIsZero = [static_cast<NSNumber *>(statusVal) integerValue] == 0 ? 1 : 0;
    } else if ([statusVal isKindOfClass:[NSString class]]) {
      statusIsZero = [static_cast<NSString *>(statusVal) isEqualToString:@"0"] ? 1 : 0;
    }
    id passwordToken = dict[@"passwordToken"];
    if ([passwordToken isKindOfClass:[NSString class]] && static_cast<NSString *>(passwordToken).length > 0) {
      hasPasswordToken = 1;
    }
  }
  if (statusIsZeroOut) *statusIsZeroOut = statusIsZero;
  if (hasFailureTypeOut) *hasFailureTypeOut = hasFailureType;
  if (hasPasswordTokenOut) *hasPasswordTokenOut = hasPasswordToken;
}

BOOL is_signin(id request) {
  if (![request isKindOfClass:[NSURLRequest class]]) return NO;
  NSURLRequest *sent = request;
  return oneios_store_is_auth_native_endpoint_c(sent.HTTPMethod.UTF8String, sent.URL.host.UTF8String,
                                                sent.URL.path.UTF8String);
}

NSMutableURLRequest *repeat_of(NSURLRequest *request) {
  NSMutableURLRequest *repeat = [request mutableCopy];
  // The one-time password may have run out during the wait.
  NSDictionary *machine = [repeat valueForHTTPHeaderField:@"X-Apple-AMD"] ? oneios_signin_store_amd_headers() : nil;
  for (NSString *name in machine) [repeat setValue:machine[name] forHTTPHeaderField:name];
  return repeat;
}

// Apple also answers a sign-in it did not take with an empty 200 (docs/sapd.md).
long front_door_status(id response, id data, NSError *error) {
  const long status = oneios_answer_status(response, error);
  const BOOL empty = ![data isKindOfClass:[NSData class]] || [data length] == 0;
  return status == 200 && !error && empty ? 204 : status;
}

IMP g_orig_session;
BOOL g_h_session;
IMP g_orig_session2;
BOOL g_h_session2;

id hook_session_common(id configuration) {
  static const SEL set = sel_registerName("set_allowsHTTP3:");
  id own = [configuration copy];
  if ([own respondsToSelector:set]) reinterpret_cast<void (*)(id, SEL, BOOL)>(objc_msgSend)(own, set, NO);
  return own;
}

id hook_session(id self, SEL _cmd, id configuration, id delegate, id queue) {
  id own = hook_session_common(configuration);
  return reinterpret_cast<id (*)(id, SEL, id, id, id)>(g_orig_session)(self, _cmd, own, delegate, queue);
}

id hook_session2(id self, SEL _cmd, id configuration) {
  id own = hook_session_common(configuration);
  return reinterpret_cast<id (*)(id, SEL, id)>(g_orig_session2)(self, _cmd, own);
}

}  // namespace

BOOL oneios_store_signin_activate(NSError **error) {
  static const char *const kArgs[] = {"@", ":", "@", "@", "@"};
  static const char *const kArgs2[] = {"@", ":", "@"};
  const char *name = getprogname();
  if (!name || strcmp(name, "accountsd")) return YES;
  BOOL ok = oneios_signin_replace_method(object_getClass([NSURLSession class]),
                                         "sessionWithConfiguration:delegate:delegateQueue:", "@", kArgs, 5,
                                         reinterpret_cast<IMP>(hook_session), &g_orig_session, &g_h_session,
                                         @"+[NSURLSession sessionWithConfiguration:delegate:delegateQueue:]", error);
  ok &= oneios_signin_replace_method(object_getClass([NSURLSession class]), "sessionWithConfiguration:", "@", kArgs2,
                                     3, reinterpret_cast<IMP>(hook_session2), &g_orig_session2, &g_h_session2,
                                     @"+[NSURLSession sessionWithConfiguration:]", error);
  return ok;
}

@protocol OneiOSStorePromiseClass
+ (id)promiseWithResult:(id)result;
@end

static IMP g_orig_open_url;
static BOOL g_h_open_url;
static IMP g_orig_type_for_url;
static BOOL g_h_type_for_url;

static BOOL is_review_page(id url) {
  if (![url isKindOfClass:[NSURL class]]) return NO;
  NSURL *page = url;
  return oneios_store_is_review_page_c(page.host.UTF8String, page.path.UTF8String) != 0;
}

// The App Store's own link to that viewer. The page's address goes in whole, so each of its separators is escaped.
static NSURL *review_link(NSURL *page) {
  NSURLComponents *parts = [NSURLComponents componentsWithURL:page resolvingAgainstBaseURL:YES];
  parts.scheme = @"https";
  NSCharacterSet *plain = [NSCharacterSet
      characterSetWithCharactersInString:@"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._"];
  NSString *address = [parts.string stringByAddingPercentEncodingWithAllowedCharacters:plain];
  if (address.length == 0) return nil;
  return [NSURL URLWithString:[@"itms-appss://apps.apple.com/?action=account&originalUrl="
                                  stringByAppendingString:address]];
}

static BOOL hook_open_standard_url(id self, SEL _cmd, id url) {
  id target = url;
  if (is_review_page(url)) {
    NSURL *link = review_link(url);
    oneios_signin_note(link ? @"account page: opening the review page in the account viewer"
                            : @"account page: the review page's address could not be passed on");
    if (link) target = link;
  }
  return reinterpret_cast<BOOL (*)(id, SEL, id)>(__atomic_load_n(&g_orig_open_url, __ATOMIC_ACQUIRE))(self, _cmd,
                                                                                                    target);
}

// 1 is the type the account viewer accepts.
static id hook_type_for_url(id self, SEL _cmd, id url) {
  if (is_review_page(url)) {
    Class promise = objc_getClass("AMSPromise");
    if ([promise respondsToSelector:@selector(promiseWithResult:)]) {
      oneios_signin_note(@"account page: the account viewer may show the review page");
      Class<OneiOSStorePromiseClass> maker = promise;
      return [maker promiseWithResult:@1];
    }
    oneios_signin_note(@"account page: no AMSPromise, so iOS decides on the review page");
  }
  return reinterpret_cast<id (*)(id, SEL, id)>(__atomic_load_n(&g_orig_type_for_url, __ATOMIC_ACQUIRE))(self, _cmd,
                                                                                                      url);
}

static IMP g_orig_script_sign;
static BOOL g_h_script_sign;

// What the account viewer's page calls to sign a step. iOS has no session to sign with when its bag lacks
// `account-flow-url-patterns`, and the page then sends the step unsigned.
static id hook_script_sign(id self, SEL _cmd, id text) {
  id signature = reinterpret_cast<id (*)(id, SEL, id)>(__atomic_load_n(&g_orig_script_sign, __ATOMIC_ACQUIRE))(
      self, _cmd, text);
  if ([signature isKindOfClass:[NSString class]] && [signature length] > 0) return signature;
  if (![text isKindOfClass:[NSString class]]) return signature;
  NSData *ours = oneios_signin_sap_signature([text dataUsingEncoding:NSUTF8StringEncoding]);
  oneios_signin_note(ours.length > 0 ? @"account page: signed a step for the page"
                                     : @"account page: a step could not be signed");
  return ours.length > 0 ? [ours base64EncodedStringWithOptions:0] : signature;
}

static IMP g_orig_script_open;
static BOOL g_h_script_open;

// iOS gives the page the object it signs with only while there is a session. hook_script_sign signs without one.
static BOOL hook_script_open(id self, SEL _cmd) {
  const BOOL open =
      reinterpret_cast<BOOL (*)(id, SEL)>(__atomic_load_n(&g_orig_script_open, __ATOMIC_ACQUIRE))(self, _cmd);
  if (!open) oneios_signin_note(@"account page: no signing session, so sapd signs for the page");
  return YES;
}

BOOL oneios_store_review_activate(NSError **error) {
  static const char *const kArgs[] = {"@", ":", "@"};
  Class opener = objc_getClass("AMSOpenURL");
  Class parser = objc_getClass("AMSURLParser");
  BOOL ok = YES;
  if (opener)
    ok &= oneios_signin_replace_method(object_getClass(opener), "openStandardURL:", "B", kArgs, 3,
                                       reinterpret_cast<IMP>(hook_open_standard_url), &g_orig_open_url, &g_h_open_url,
                                       @"+[AMSOpenURL openStandardURL:]", error);
  Class signer = objc_getClass("SUScriptFairPlayContext");
  if (signer) {
    ok &= oneios_signin_replace_method(signer, "isOpen", "B", kArgs, 2, reinterpret_cast<IMP>(hook_script_open),
                                       &g_orig_script_open, &g_h_script_open, @"-[SUScriptFairPlayContext isOpen]",
                                       error);
    ok &= oneios_signin_replace_method(signer, "signData:", "@", kArgs, 3, reinterpret_cast<IMP>(hook_script_sign),
                                       &g_orig_script_sign, &g_h_script_sign, @"-[SUScriptFairPlayContext signData:]",
                                       error);
  }
  if (parser)
    ok &= oneios_signin_replace_method(parser, "typeForURL:", "@", kArgs, 3,
                                       reinterpret_cast<IMP>(hook_type_for_url), &g_orig_type_for_url,
                                       &g_h_type_for_url, @"-[AMSURLParser typeForURL:]", error);
  return ok;
}

BOOL oneios_store_signin_refuse(id request, id completionHandler) {
  if (!completionHandler || !is_signin(request) || !takes_result_and_error(completionHandler)) return NO;
  NSString *accountKey = nil;
  uint64_t credHash = 0;
  signin_request_identity(request, &accountKey, &credHash);
  const long long now = now_seconds();
  id replay = nil;
  BOOL allowed = NO;
  os_unfair_lock_lock(&g_budget_lock);
  allowed = oneios_store_signin_allowed_c(&g_budget, now) != 0;
  const int hasCached = g_cached_result != nil ? 1 : 0;
  const int sameAccount =
      (hasCached && accountKey.length > 0 && g_cached_account.length > 0 &&
       [accountKey isEqualToString:g_cached_account])
          ? 1
          : 0;
  const int sameCred = (sameAccount && credHash != 0 && credHash == g_cached_cred_hash) ? 1 : 0;
  if (oneios_store_signin_can_replay_cache_ex_c(hasCached, sameAccount, sameCred, allowed ? 1 : 0,
                                                g_cached_has_password_token, g_cached_at, now)) {
    replay = g_cached_result;
  }
  os_unfair_lock_unlock(&g_budget_lock);
  if (replay != nil) {
    oneios_signin_note(allowed ? @"store sign-in: coalesced duplicate within 30 s"
                               : @"store sign-in: replayed recent accepted session (budget full)");
    void (^done)(id, id) = [completionHandler copy];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ done(replay, nil); });
    return YES;
  }
  if (allowed) return NO;
  oneios_signin_note([NSString stringWithFormat:@"store sign-in: not sent, %d accepted in the last %d s already",
                                                ONEIOS_STORE_SIGNIN_BURST, ONEIOS_STORE_SIGNIN_WINDOW]);
  void (^done)(id, id) = [completionHandler copy];
  NSError *error = [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorResourceUnavailable userInfo:nil];
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ done(nil, error); });
  return YES;
}

// The account page: what the store answered, and the page it led to (never the query, which names the account).
static id account_page_completion(id completionHandler) {
  void (^done)(id, id) = [completionHandler copy];
  return [^(id result, id error) {
    id response = property(result, @"response");
    oneios_signin_note_answer(@"account page", response, property(result, @"data"), error);
    if ([response isKindOfClass:[NSURLResponse class]]) {
      NSURL *page = static_cast<NSURLResponse *>(response).URL;
      oneios_signin_note([NSString stringWithFormat:@"account page: at %@%@", page.host, page.path]);
    }
    done(result, error);
  } copy];
}

static id entitlements_completion(id completionHandler) {
  void (^done)(id, id) = [completionHandler copy];
  return [^(id result, id error) {
    oneios_signin_note_answer(@"store entitlements", property(result, @"response"), property(result, @"data"), error);
    done(result, error);
  } copy];
}

id oneios_store_signin_completion(id session, id request, id completionHandler) {
  if (completionHandler && [request isKindOfClass:[NSURLRequest class]] &&
      oneios_store_is_convert_wizard_c(static_cast<NSURLRequest *>(request).URL.path.UTF8String) &&
      takes_result_and_error(completionHandler))
    return account_page_completion(completionHandler);
  if (completionHandler && [request isKindOfClass:[NSURLRequest class]] &&
      oneios_store_is_entitlements_host_c(static_cast<NSURLRequest *>(request).URL.host.UTF8String) &&
      takes_result_and_error(completionHandler))
    return entitlements_completion(completionHandler);
  if (!completionHandler || !is_signin(request) || !takes_result_and_error(completionHandler)) return completionHandler;
  void (^done)(id, id) = [completionHandler copy];
  const BOOL may_repeat = [session respondsToSelector:@selector(dataTaskPromiseWithRequest:)];
  NSURLRequest *sent = [request copy];
  NSString *accountKey = nil;
  uint64_t credHash = 0;
  signin_request_identity(sent, &accountKey, &credHash);
  return [^(id result, id error) {
    id response = property(result, @"response");
    id data = property(result, @"data");
    oneios_signin_note_answer(@"store sign-in", response, data, error);
    // An empty 204 comes without an error, and iOS then just shows the choice of sign-in method again.
    const long status = front_door_status(response, data, error);
    int plistStatusIsZero = 0;
    int hasFailureType = 0;
    int hasPasswordToken = 0;
    inspect_signin_answer_plist(result, data, &plistStatusIsZero, &hasFailureType, &hasPasswordToken);
    const size_t dataLen = [data isKindOfClass:[NSData class]] ? static_cast<NSData *>(data).length : 0;
    if (status == 200) {
      const long long now = now_seconds();
      os_unfair_lock_lock(&g_budget_lock);
      oneios_store_signin_accepted_c(&g_budget, now);
      if (oneios_store_signin_cache_eligible_c(status, plistStatusIsZero, hasFailureType, dataLen) &&
          result != nil && accountKey.length > 0) {
        const int hasCached = g_cached_result != nil ? 1 : 0;
        const int sameAccount =
            (hasCached && g_cached_account.length > 0 && [accountKey isEqualToString:g_cached_account]) ? 1 : 0;
        if (oneios_store_signin_should_replace_cache_c(hasCached, sameAccount, g_cached_has_password_token,
                                                       hasPasswordToken, g_cached_at, now)) {
          g_cached_result = result;
          g_cached_account = accountKey;
          g_cached_cred_hash = credHash;
          g_cached_has_password_token = hasPasswordToken;
          g_cached_at = now;
        }
      } else if (hasFailureType) {
        g_cached_result = nil;
        g_cached_account = nil;
        g_cached_cred_hash = 0;
        g_cached_has_password_token = 0;
        g_cached_at = 0;
      }
      os_unfair_lock_unlock(&g_budget_lock);
    } else if (status >= 400 && status != 429) {
      os_unfair_lock_lock(&g_budget_lock);
      g_cached_result = nil;
      g_cached_account = nil;
      g_cached_cred_hash = 0;
      g_cached_has_password_token = 0;
      g_cached_at = 0;
      os_unfair_lock_unlock(&g_budget_lock);
    }
    const int delay = may_repeat ? next_repeat(status) : -1;
    if (delay < 0) {
      done(result, error);
      return;
    }
    oneios_signin_note([NSString stringWithFormat:@"store sign-in: sent again in %d s", delay]);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delay * static_cast<int64_t>(NSEC_PER_SEC)),
                   dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                     id<OneiOSStorePromise> promise = [session dataTaskPromiseWithRequest:repeat_of(sent)];
                     if (![promise respondsToSelector:@selector(addFinishBlock:)]) {
                       done(result, error);
                       return;
                     }
                     // The promise only holds the session weakly.
                     __block id kept = session;
                     [promise addFinishBlock:^(id again, NSError *failure) {
                       (void)kept;
                       kept = nil;
                       done(again, failure);
                     }];
                   });
  } copy];
}

#endif /* __APPLE__ && __OBJC__ */
