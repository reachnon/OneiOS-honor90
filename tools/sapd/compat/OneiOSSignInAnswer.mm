// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// What Apple answers to the two sign-in requests. iOS logs it as <private>, and the end of its log is lost when the
// session is stopped soon after, so the answer also goes to sapd's log.

#if defined(__APPLE__) && defined(__OBJC__)

#import "OneiOSSignInAnswer.h"

#import "OneiOSCompatLogic.h"
#import "OneiOSSignInCompat.h"

namespace {

constexpr NSUInteger kMaxBody = 256 * 1024;
constexpr NSUInteger kMaxNames = 24;

id decoded_body(id data) {
  if (![data isKindOfClass:[NSData class]] || [data length] == 0 || [data length] > kMaxBody) return nil;
  return [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:NULL]
             ?: [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
}

NSString *key_names(id body) {
  if (![body isKindOfClass:[NSDictionary class]]) return @"none";
  NSMutableArray *names = [NSMutableArray array];
  for (id key in body) {
    if (names.count == kMaxNames) break;
    BOOL loggable = [key isKindOfClass:[NSString class]] && oneios_answer_code_is_loggable_c([key UTF8String]);
    [names addObject:loggable ? key : @"?"];
  }
  return [[names sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","];
}

// The error codes, also those one or two levels down ({"service_errors": [{"code": ...}]}).
void collect_codes(id value, int depth, NSMutableArray *codes) {
  if ([value isKindOfClass:[NSArray class]] && depth > 0) {
    for (id item in value) collect_codes(item, depth - 1, codes);
  }
  if (![value isKindOfClass:[NSDictionary class]]) return;
  for (id key in value) {
    if (codes.count == kMaxNames) return;
    if (![key isKindOfClass:[NSString class]]) continue;
    id item = value[key];
    if ([item isKindOfClass:[NSArray class]] || [item isKindOfClass:[NSDictionary class]]) {
      if (depth > 0) collect_codes(item, depth - 1, codes);
      continue;
    }
    if (!oneios_answer_key_is_code_c([key UTF8String])) continue;
    NSString *text = [item description];
    [codes addObject:[NSString stringWithFormat:@"%@=%@", key,
                                                oneios_answer_code_is_loggable_c(text.UTF8String) ? text : @"?"]];
  }
}

NSString *error_chain(NSError *error) {
  NSMutableArray *chain = [NSMutableArray array];
  for (NSError *e = error; [e isKindOfClass:[NSError class]] && chain.count < 4; e = e.userInfo[NSUnderlyingErrorKey])
    [chain addObject:[NSString stringWithFormat:@"%@/%ld", e.domain, (long)e.code]];
  return chain.count ? [chain componentsJoinedByString:@" < "] : @"none";
}

NSString *header(NSHTTPURLResponse *http, NSString *name) {
  NSString *value = [http valueForHTTPHeaderField:name];
  if (!value) return @"none";
  return oneios_answer_code_is_loggable_c(value.UTF8String) ? value : @"?";
}

oneios_signin_cookie_summary_t cookie_summary(NSHTTPURLResponse *http) {
  oneios_signin_cookie_summary_t summary = {0u, 0u, 0, 0};
  if (!http || !http.URL || http.allHeaderFields.count == 0) return summary;
  NSArray<NSHTTPCookie *> *cookies = [NSHTTPCookie cookiesWithResponseHeaderFields:http.allHeaderFields
                                                                            forURL:http.URL];
  for (NSHTTPCookie *cookie in cookies) {
    NSDate *expires = cookie.expiresDate;
    const BOOL expired = (expires != nil && [expires timeIntervalSinceNow] <= 0.0);
    oneios_signin_cookie_summary_add_c(&summary, cookie.name.UTF8String, expired ? 1 : 0);
  }
  return summary;
}

}  // namespace

long oneios_answer_status(id response, NSError *error) {
  if ([response isKindOfClass:[NSHTTPURLResponse class]]) return static_cast<long>([response statusCode]);
  for (NSError *e = error; [e isKindOfClass:[NSError class]]; e = e.userInfo[NSUnderlyingErrorKey]) {
    id status = e.userInfo[@"AMSStatusCode"];
    if ([status respondsToSelector:@selector(integerValue)]) return static_cast<long>([status integerValue]);
  }
  return 0;
}

void oneios_signin_note_answer(NSString *what, id response, id data, NSError *error) {
  NSHTTPURLResponse *http = [response isKindOfClass:[NSHTTPURLResponse class]] ? response : nil;
  id body = decoded_body(data);
  NSMutableArray *codes = [NSMutableArray array];
  collect_codes(body, 2, codes);
  const oneios_signin_cookie_summary_t ck = cookie_summary(http);
  oneios_signin_note([NSString
      stringWithFormat:@"%@: HTTP %ld bytes=%lu reason=%@ nac=%@ ck=%u exp=%u mz_at0=%d mz_at_ssl=%d keys=[%@] "
                       @"codes=[%@] error=%@",
                       what, oneios_answer_status(response, error),
                       (unsigned long)([data isKindOfClass:[NSData class]] ? [data length] : 0),
                       header(http, @"x-apple-reason-code"), header(http, @"X-MMe-Nas-Error"), ck.total, ck.expired,
                       ck.has_mz_at0, ck.has_mz_at_ssl, key_names(body), [codes componentsJoinedByString:@" "],
                       error_chain(error)]);
}

#endif /* __APPLE__ && __OBJC__ */
