/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#pragma once

#ifdef __OBJC__
#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Whether `request` is a store sign-in that must not go out because too many just did. The handler then gets an error,
 * so iOS ends the request that asked for the sign-in instead of signing in over and over. */
BOOL oneios_store_signin_refuse(id request, id completionHandler);

/* The completion handler of an AMSURLSession task, wrapped when `request` is the store sign-in: Apple's answer is
 * recorded, and a refusal that did not look at the account is followed by a few more requests on `session`. Any other
 * request's handler, or one that does not take (result, error), comes back as it is. */
id oneios_store_signin_completion(id session, id request, id completionHandler);

/* accountsd, which sends the store sign-in, makes its URL sessions without HTTP/3. Other processes are left alone. */
BOOL oneios_store_signin_activate(NSError **error);

/* "Review" for an account never used in the store: its page opens in iOS's older account viewer, and its steps are
 * signed, in the processes that have those classes (AppStore and StoreKitUIService among them). */
BOOL oneios_store_review_activate(NSError **error);

#ifdef __cplusplus
}
#endif
#endif
