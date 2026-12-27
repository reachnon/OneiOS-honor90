/* SPDX-License-Identifier: MIT */
#pragma once

#ifdef __OBJC__
#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Make AuthKit's requests to Apple's sign-in hosts (oneios_is_gsa_host_c) name the machine that the on-device
 * Anisette provider provisioned. Class-gated and ABI-checked like the other sign-in hooks; safe to call again. */
BOOL oneios_gsa_identity_activate(NSError **error);

/* The provider's machine as header name -> value, all from one response, or nil when the provider names none. The
 * serial (X-Apple-I-SRL-NO) is the one sapd's NAC engine signs with, and is missing when sapd has none. */
NSDictionary<NSString *, NSString *> *oneios_gsa_identity_headers(void);

/* `fields` with every identity key it already has replaced, and the `required` ones added. Names match in any case;
 * a value that was a number stays one. */
NSDictionary *oneios_identity_aligned_fields(NSDictionary *fields, NSDictionary<NSString *, NSString *> *identity,
                                             NSArray *required);

#ifdef __cplusplus
}
#endif
#endif
