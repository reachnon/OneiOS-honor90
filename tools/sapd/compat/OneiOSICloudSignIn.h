/* SPDX-License-Identifier: MIT */
#pragma once

#ifdef __OBJC__
#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Make AppleAccount's requests to iCloud's setup hosts (oneios_is_icloud_setup_host_c) name the machine that the
 * on-device Anisette provider provisioned, and take their Absinthe/NAC signature from sapd. Class-gated and
 * ABI-checked like the other sign-in hooks; safe to call again. */
BOOL oneios_icloud_signin_activate(NSError **error);

#ifdef __cplusplus
}
#endif
#endif
