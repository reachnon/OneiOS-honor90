// SPDX-License-Identifier: MIT
//
// Adapted for OneiOS from UniXNU/AppleAuthStore@6721554e (MIT), compat/AppleAuthStoreCompat.mm: the "AppleAccount
// PET->iCloud token exchange" alignment and the AAURLSessionContext / AAAbsintheSigner hooks.
//
// After the password and the code, AppleAccount trades the sign-in token for an iCloud one at
// setup.icloud.com/setup/signin/v2/login. The token was issued to the machine the on-device provider provisioned
// (OneiOSGsaIdentity.mm), so this request has to describe the same machine. It also carries a NAC signature, which
// iOS makes with FairPlay's hardware info: that fails here (-42184) and the failure is what gets sent. sapd has a
// NAC engine bound to the same provisioned machine; the signature comes from there.

#if defined(__APPLE__) && defined(__OBJC__)

#import "OneiOSICloudSignIn.h"

#import <dispatch/dispatch.h>
#import <os/log.h>

#import "OneiOSCompatLogic.h"
#import "OneiOSGsaIdentity.h"
#import "OneiOSSignInAnswer.h"
#import "OneiOSSignInCompat.h"

namespace {

bool is_setup_url(NSURL *url) {
  return [url.scheme.lowercaseString isEqualToString:@"https"] && oneios_is_icloud_setup_host_c(url.host.UTF8String);
}

bool is_gsa_url(NSURL *url) {
  return [url.scheme.lowercaseString isEqualToString:@"https"] && oneios_is_gsa_host_c(url.host.UTF8String);
}

// The requests that trade the sign-in token for an iCloud one.
BOOL is_token_exchange(NSURL *url) {
  NSArray *names = @[ @"login", @"loginDelegates", @"login_or_create_account" ];
  return is_setup_url(url) && [names containsObject:url.path.lastPathComponent ?: @""];
}

// The provider's machine under the names AppleAccount uses, or nil.
NSDictionary<NSString *, NSString *> *icloud_identity() {
  NSDictionary<NSString *, NSString *> *gsa = oneios_gsa_identity_headers();
  if (!gsa) return nil;
  NSMutableDictionary *identity = [gsa mutableCopy];
  // iCloud token exchange carries a NAC signature from sapd, so keep sapd's serial when available.
  if (NSString *nacSerial = oneios_signin_machine()[@"serial"]) identity[@"X-Apple-I-SRL-NO"] = nacSerial;
  NSString *device = gsa[@"X-Mme-Device-Id"];
  for (NSString *key in @[ @"Device-UDID", @"X-Client-UDID", @"X-Apple-Device-Id" ]) identity[key] = device;
  NSString *password = gsa[@"X-Apple-I-MD"], *machine = gsa[@"X-Apple-I-MD-M"];
  if (password && machine) {
    identity[@"X-Apple-MD"] = password;
    identity[@"X-Apple-MD-M"] = machine;
  }
  return identity;
}

NSArray *required_keys(BOOL login) {
  NSArray *keys = @[
    @"X-MMe-Client-Info", @"X-Mme-Device-Id", @"Device-UDID", @"X-Apple-I-Provisioning-Device-Id", @"X-Apple-I-MD-LU",
    @"X-Apple-I-SRL-NO"
  ];
  // The token exchange also proves the machine with the one-time password.
  return login ? [keys arrayByAddingObjectsFromArray:@[ @"X-Apple-MD", @"X-Apple-MD-M" ]] : keys;
}

// --- -[AARequest urlRequest] and the two token exchange requests that override it ----------------------------------

const char *const kRequests[] = {"AARequest", "AALoginAccountRequest", "AALoginDelegatesRequest"};
constexpr size_t kRequestCount = sizeof(kRequests) / sizeof(kRequests[0]);
IMP g_orig_request[kRequestCount];
BOOL g_h_request[kRequestCount];

template <size_t N>
id hook_url_request(id self, SEL _cmd) {
  id request = reinterpret_cast<id (*)(id, SEL)>(g_orig_request[N])(self, _cmd);
  if (![request isKindOfClass:[NSURLRequest class]]) return request;
  NSURL *url = [static_cast<NSURLRequest *>(request) URL];
  if (!is_setup_url(url)) return request;
  BOOL login = is_token_exchange(url);
  NSDictionary *identity = icloud_identity();
  if (login)
    oneios_signin_note([NSString stringWithFormat:@"iCloud token exchange: %s names the provider's machine %d, serial %d",
                                                  kRequests[N], identity != nil, identity[@"X-Apple-I-SRL-NO"] != nil]);
  if (!identity) return request;
  NSMutableURLRequest *aligned = [request mutableCopy];
  NSDictionary *fields = oneios_identity_aligned_fields(aligned.allHTTPHeaderFields, identity, required_keys(login));
  for (NSString *key in identity) {
    if (fields[key]) [aligned setValue:fields[key] forHTTPHeaderField:key];
  }
  return aligned;
}
const IMP kRequestHooks[kRequestCount] = {reinterpret_cast<IMP>(hook_url_request<0>),
                                          reinterpret_cast<IMP>(hook_url_request<1>),
                                          reinterpret_cast<IMP>(hook_url_request<2>)};

// --- -[AAURLSessionContext URLSession:task:getAppleIDHeadersForResponse:completionHandler:] ------------------------
// CFNetwork merges these headers over the request's own before it sends it.

typedef void (^headers_block)(BOOL, NSDictionary *);
IMP g_orig_session_headers = nullptr;
BOOL g_h_session_headers = NO;

void hook_session_headers(id self, SEL _cmd, id session, NSURLSessionTask *task, id response, headers_block done) {
  auto orig = reinterpret_cast<void (*)(id, SEL, id, id, id, headers_block)>(g_orig_session_headers);
  if (!done || !is_setup_url(task.currentRequest.URL ?: task.originalRequest.URL)) {
    orig(self, _cmd, session, task, response, done);
    return;
  }
  BOOL login = is_token_exchange(task.currentRequest.URL ?: task.originalRequest.URL);
  orig(self, _cmd, session, task, response, ^(BOOL retry, NSDictionary *headers) {
    NSDictionary *identity = retry ? icloud_identity() : nil;
    NSString *own = headers[@"X-Apple-I-SRL-NO"], *serial = identity[@"X-Apple-I-SRL-NO"];
    if (login && retry)
      oneios_signin_note([NSString
          stringWithFormat:@"iCloud token exchange: iOS's own serial %d, replaced %d", own != nil,
                           own && serial && ![own isEqual:serial]]);
    done(retry, identity ? oneios_identity_aligned_fields(headers, identity, required_keys(NO)) : headers);
  });
}

// --- -[AKAppleIDSession URLSession:task:getAppleID...ForResponse:completionHandler:] -------------------------------
// The web pages AppleAccount shows during the sign-in (iCloud's terms) use AuthKit's session context instead. It
// describes this phone, so the page got HTTP 401 with the token of the provider's machine, twice, and stayed empty.

typedef void (^headers_or_request_block)(BOOL, NSDictionary *, NSURLRequest *);
IMP g_orig_page_headers = nullptr;
BOOL g_h_page_headers = NO;

void hook_page_headers(id self, SEL _cmd, id session, NSURLSessionTask *task, id response,
                       headers_or_request_block done) {
  auto orig = reinterpret_cast<void (*)(id, SEL, id, id, id, headers_or_request_block)>(g_orig_page_headers);
  NSURL *url = task.currentRequest.URL ?: task.originalRequest.URL;
  BOOL setup = is_setup_url(url);
  BOOL gsa = !setup && is_gsa_url(url);
  if (!done || (!setup && !gsa)) {
    orig(self, _cmd, session, task, response, done);
    return;
  }
  const long status = [response isKindOfClass:[NSHTTPURLResponse class]] ? static_cast<long>([response statusCode]) : 0;
  orig(self, _cmd, session, task, response, ^(BOOL proceed, NSDictionary *headers, NSURLRequest *other) {
    // With another request in its place (a changed host) the headers come in a later call.
    NSDictionary *identity = proceed && !other ? (setup ? icloud_identity() : oneios_gsa_identity_headers()) : nil;
    if (setup) {
      oneios_signin_note([NSString stringWithFormat:@"iCloud page: %@ %ld, headers %d, provider's machine %d",
                                                    status ? @"answered" : @"first request", status, proceed,
                                                    identity != nil]);
    }
    NSArray *base = setup ? required_keys(NO)
                          : @[
                              @"X-MMe-Client-Info", @"X-Mme-Device-Id", @"X-Apple-I-Provisioning-Device-Id",
                              @"X-Apple-I-MD-LU"
                            ];
    NSArray *required = [base arrayByAddingObjectsFromArray:@[ @"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO" ]];
    done(proceed, identity ? oneios_identity_aligned_fields(headers, identity, required) : headers, other);
  });
}

// --- -[AAResponse initWithHTTPResponse:data:mediaType:]: what Apple answered to the token exchange -----------------
// iOS logs the answer as <private>; its codes tell a refused machine from a refused signature.

typedef id (*response_init)(__attribute__((ns_consumed)) id, SEL, id, id, id) __attribute__((ns_returns_retained));
IMP g_orig_response = nullptr;
BOOL g_h_response = NO;

__attribute__((ns_returns_retained)) id hook_response(__attribute__((ns_consumed)) id self, SEL _cmd, id http, id data,
                                                      id mediaType) {
  if ([http isKindOfClass:[NSHTTPURLResponse class]] && is_token_exchange([http URL]))
    oneios_signin_note_answer(@"iCloud token exchange", http, data, nil);
  return reinterpret_cast<response_init>(g_orig_response)(self, _cmd, http, data, mediaType);
}

// --- The NAC signature --------------------------------------------------------------------------------------------

// Never on the caller's queue: AppleAccount waits on it with dispatch_sync, and sapd's first signature needs Apple.
void sign_with_sapd(id data, void (^done)(NSData *signature)) {
  NSData *body = [data isKindOfClass:[NSData class]] ? [data copy] : [NSData data];
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
    NSData *signature = oneios_signin_nac_signature(body);
    os_log(OS_LOG_DEFAULT, "OneiOSICloudSignIn: NAC %lu bytes -> sapd %lu bytes", (unsigned long)body.length,
           (unsigned long)signature.length);
    done(signature);
  });
}

IMP g_orig_nac_headers = nullptr;
BOOL g_h_nac_headers = NO;

// Without a signature the header is left out: iOS would send its own failure code in X-MMe-Nas-E instead.
void hook_nac_headers(id, SEL, id data, id, void (^done)(NSDictionary *, NSError *)) {
  if (!done) return;
  sign_with_sapd(data, ^(NSData *signature) {
    done(signature ? @{@"X-MMe-Nas-Qualify" : [signature base64EncodedStringWithOptions:0]} : nil, nil);
  });
}

IMP g_orig_nac_signer = nullptr;
BOOL g_h_nac_signer = NO;

void hook_nac_signer(id, SEL, id data, void (^done)(NSData *, NSError *)) {
  if (!done) return;
  sign_with_sapd(data, ^(NSData *signature) { done(signature, nil); });
}

}  // namespace

BOOL oneios_icloud_signin_activate(NSError **error) {
  static const char *const kNoArgs[] = {"@", ":"};
  static const char *const kSignerArgs[] = {"@", ":", "@", "@"};
  static const char *const kNacHeaderArgs[] = {"@", ":", "@", "@", "@"};
  static const char *const kSessionArgs[] = {"@", ":", "@", "@", "@", "@"};
  BOOL ok = YES;
  for (size_t i = 0; i < kRequestCount; i++) {
    if (Class target = objc_getClass(kRequests[i]))
      ok &= oneios_signin_replace_method(target, "urlRequest", "@", kNoArgs, 2, kRequestHooks[i], &g_orig_request[i],
                                         &g_h_request[i],
                                         [NSString stringWithFormat:@"-[%s urlRequest]", kRequests[i]], error);
  }
  if (Class context = objc_getClass("AAURLSessionContext")) {
    ok &= oneios_signin_replace_method(context, "URLSession:task:getAppleIDHeadersForResponse:completionHandler:", "v",
                                       kSessionArgs, 6, reinterpret_cast<IMP>(hook_session_headers),
                                       &g_orig_session_headers, &g_h_session_headers,
                                       @"-[AAURLSessionContext URLSession:task:getAppleIDHeadersForResponse:...]",
                                       error);
    ok &= oneios_signin_replace_method(context, "_additionalAbsintheHeadersForData:withFlowID:completion:", "v",
                                       kNacHeaderArgs, 5, reinterpret_cast<IMP>(hook_nac_headers), &g_orig_nac_headers,
                                       &g_h_nac_headers, @"-[AAURLSessionContext _additionalAbsintheHeadersForData:...]",
                                       error);
  }
  if (Class context = objc_getClass("AKAppleIDSession")) {
    ok &= oneios_signin_replace_method(
        context, "URLSession:task:getAppleIDRequestOrHeadersForResponse:completionHandler:", "v", kSessionArgs, 6,
        reinterpret_cast<IMP>(hook_page_headers), &g_orig_page_headers, &g_h_page_headers,
        @"-[AKAppleIDSession URLSession:task:getAppleIDRequestOrHeadersForResponse:...]", error);
  }
  if (Class response = objc_getClass("AAResponse")) {
    ok &= oneios_signin_replace_method(response, "initWithHTTPResponse:data:mediaType:", "@", kNacHeaderArgs, 5,
                                       reinterpret_cast<IMP>(hook_response), &g_orig_response, &g_h_response,
                                       @"-[AAResponse initWithHTTPResponse:data:mediaType:]", error);
  }
  if (Class signer = objc_getClass("AAAbsintheSigner")) {
    ok &= oneios_signin_replace_method(signer, "signatureForData:completion:", "v", kSignerArgs, 4,
                                       reinterpret_cast<IMP>(hook_nac_signer), &g_orig_nac_signer, &g_h_nac_signer,
                                       @"-[AAAbsintheSigner signatureForData:completion:]", error);
  }
  return ok;
}

#endif /* __APPLE__ && __OBJC__ */
