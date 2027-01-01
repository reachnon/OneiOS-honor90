/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#pragma once

#ifdef __OBJC__
#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Give AppleMediaServices the provisioned machine's store GUID (a Mac's: 12 hex digits) in place of this phone's
 * device identifier, so that the store sign-in, which goes out as a Mac store client, also names a Mac. Class-gated and
 * ABI-checked like the other sign-in hooks; safe to call again. */
BOOL oneios_store_guid_activate(NSError **error);

/* Whether this process has that GUID already. */
BOOL oneios_store_guid_known(void);

/* The provisioned machine's 12-hex store GUID, or nil until provisioned. */
NSString *oneios_store_guid_value(void);

#ifdef __cplusplus
}
#endif
#endif
