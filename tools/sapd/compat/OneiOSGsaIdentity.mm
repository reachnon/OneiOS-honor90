// SPDX-License-Identifier: MIT
//
// Adapted for OneiOS from UniXNU/AppleAuthStore@6721554e (MIT), compat/AppleAuthStoreCompat.mm: the
// "GsService2 identity alignment" hooks.
//
// The one-time password (X-Apple-I-MD) belongs to the machine that the on-device provider provisioned: its client
// info, device id and local user hash. akd adds the password but describes this iPhone, so the server gets two
// machines in one request and may refuse it (ec -22410). These hooks replace the description, only on Apple's
// sign-in hosts. OneiOSICloudSignIn.mm does the same for iCloud's setup hosts; every other request (App Store, the rest
// of iCloud) keeps iOS's own headers.

#if defined(__APPLE__) && defined(__OBJC__)

#import "OneiOSGsaIdentity.h"

#import <os/log.h>
#import <stdlib.h>

#import "OneiOSCompatLogic.h"
#import "OneiOSSignInCompat.h"

namespace {

NSString *const kClientInfo = @"X-MMe-Client-Info";
NSString *const kDeviceID = @"X-Mme-Device-Id";
NSString *const kLocalUser = @"X-Apple-I-MD-LU";
NSString *const kSerial = @"X-Apple-I-SRL-NO";

bool is_gsa_url(id url) {
  if (![url isKindOfClass:[NSURL class]]) return false;
  NSURL *u = url;
  return [u.scheme.lowercaseString isEqualToString:@"https"] && oneios_is_gsa_host_c(u.host.UTF8String);
}

// --- -[AIASSession requestWithURL:data:...]: the SRP requests, headers and body ("cpd") ---------------------------

typedef id (*aias_request_fn)(id, SEL, id, id, id, id, id, id, id, id);
IMP g_orig_aias_request = nullptr;
BOOL g_h_aias_request = NO;

// `data` is a CFDictionaryRef, toll-free bridged.
id hook_aias_request(id self, SEL _cmd, id url, id data, id clientInfo, id proxied, id companion, id teamID,
                     id clientID, id headers) {
  auto orig = reinterpret_cast<aias_request_fn>(g_orig_aias_request);
  NSDictionary *identity = is_gsa_url(url) ? oneios_gsa_identity_headers() : nil;
  if (identity) {
    clientInfo = identity[kClientInfo];
    if (!headers || [headers isKindOfClass:[NSDictionary class]])
      headers = oneios_identity_aligned_fields(headers, identity, @[ kClientInfo, kDeviceID, kLocalUser ]);
    id cpd = [data isKindOfClass:[NSDictionary class]] ? data[@"cpd"] : nil;
    BOOL hasBody = [cpd isKindOfClass:[NSDictionary class]];
    if (hasBody) {
      NSMutableDictionary *body = [data mutableCopy];
      body[@"cpd"] = oneios_identity_aligned_fields(cpd, identity, @[ kDeviceID, kLocalUser ]);
      data = body;
    }
    os_log(OS_LOG_DEFAULT, "OneiOSGsaIdentity: sign-in request uses the provider's machine (cpd=%d)", hasBody);
  }
  return orig(self, _cmd, url, data, clientInfo, proxied, companion, teamID, clientID, headers);
}

// --- -[NSMutableURLRequest(AuthKit) ak_add...]: the sign-in web pages ---------------------------------------------

const char *const kAdders[] = {"ak_addAnisetteHeaders", "ak_addAttestationDataHeaders", "ak_addClientInfoHeader",
                               "ak_addDeviceUDIDHeader", "ak_addProvisioningUDIDHeader",
                               "ak_addDeviceSerialNumberHeader"};
constexpr size_t kAdderCount = sizeof(kAdders) / sizeof(kAdders[0]);
IMP g_orig_adder[kAdderCount];
BOOL g_h_adder[kAdderCount];

void align_request(NSMutableURLRequest *request) {
  if (!is_gsa_url(request.URL)) return;
  NSDictionary *identity = oneios_gsa_identity_headers();
  if (!identity) return;
  NSDictionary *fields =
      oneios_identity_aligned_fields(request.allHTTPHeaderFields, identity, @[ kClientInfo, kDeviceID, kLocalUser ]);
  for (NSString *key in identity) {
    if (fields[key]) [request setValue:fields[key] forHTTPHeaderField:key];
  }
}

template <size_t N>
void hook_adder(id self, SEL _cmd) {
  reinterpret_cast<void (*)(id, SEL)>(g_orig_adder[N])(self, _cmd);
  align_request(self);
}
const IMP kAdderHooks[kAdderCount] = {
    reinterpret_cast<IMP>(hook_adder<0>), reinterpret_cast<IMP>(hook_adder<1>), reinterpret_cast<IMP>(hook_adder<2>),
    reinterpret_cast<IMP>(hook_adder<3>), reinterpret_cast<IMP>(hook_adder<4>), reinterpret_cast<IMP>(hook_adder<5>)};

}  // namespace

NSDictionary<NSString *, NSString *> *oneios_gsa_identity_headers(void) {
  NSDictionary *raw = oneios_signin_provider_response();
  auto text = [raw](NSString *key) -> NSString * {
    id value = raw[key];
    return [value isKindOfClass:[NSString class]] && [value length] > 0 ? value : nil;
  };
  NSString *client = text(@"X-Redwood-GSA-Client-Info");
  NSString *device = text(@"X-Redwood-GSA-Device-Id");
  if (!client || !device) return nil;
  NSMutableDictionary *identity = [@{
    kClientInfo : client,
    kDeviceID : device,
    @"X-Apple-I-Provisioning-Device-Id" : device,
  } mutableCopy];
  // The password and its machine id come from the same response, so they are never a mixed pair.
  for (NSString *key in @[ @"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO", kLocalUser ]) {
    if (NSString *value = text(key)) identity[key] = value;
  }
  // iOS sends this phone's own serial; the NAC signature is made with the provisioned machine's.
  if (NSString *serial = oneios_signin_machine()[@"serial"]) identity[kSerial] = serial;
  return identity;
}

NSDictionary *oneios_identity_aligned_fields(NSDictionary *fields, NSDictionary<NSString *, NSString *> *identity,
                                             NSArray *required) {
  NSMutableDictionary *out = [NSMutableDictionary dictionaryWithDictionary:fields ?: @{}];
  for (NSString *key in identity) {
    BOOL present = NO, number = NO;
    for (id existing in fields) {
      if (![existing isKindOfClass:[NSString class]]) continue;
      if ([existing caseInsensitiveCompare:key] != NSOrderedSame) continue;
      present = YES;
      number = [fields[existing] isKindOfClass:[NSNumber class]];
      [out removeObjectForKey:existing];
    }
    if (!present && ![required containsObject:key]) continue;
    NSString *value = identity[key];
    out[key] = number ? (id) @(strtoull(value.UTF8String, nullptr, 10)) : value;
  }
  return out;
}

BOOL oneios_gsa_identity_activate(NSError **error) {
  static const char *const kNoArgs[] = {"@", ":"};
  // iOS 27.3 (24C69) declares `data` as a CFDictionaryRef: @80@0:8@16^{__CFDictionary=}24@32@40@48@56@64@72.
  static const char *const kRequestArgs[] = {"@", ":", "@", "^{__CFDictionary=}", "@", "@", "@", "@", "@", "@"};
  BOOL ok = YES;
  if (Class session = objc_getClass("AIASSession")) {
    ok &= oneios_signin_replace_method(
        session,
        "requestWithURL:data:clientInfo:proxiedClientInfo:companionClientInfo:appleITeamId:appleIClientId:"
        "additionalHeaders:",
        "@", kRequestArgs, 10, reinterpret_cast<IMP>(hook_aias_request), &g_orig_aias_request, &g_h_aias_request,
        @"-[AIASSession requestWithURL:data:clientInfo:...]", error);
  }
  for (size_t i = 0; i < kAdderCount; i++) {
    ok &= oneios_signin_replace_method([NSMutableURLRequest class], kAdders[i], "v", kNoArgs, 2, kAdderHooks[i],
                                       &g_orig_adder[i], &g_h_adder[i],
                                       [NSString stringWithFormat:@"-[NSMutableURLRequest %s]", kAdders[i]], error);
  }
  return ok;
}

#endif /* __APPLE__ && __OBJC__ */
