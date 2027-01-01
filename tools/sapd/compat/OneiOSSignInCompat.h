// SPDX-License-Identifier: BSD-2-Clause-Patent
// Declarations only (no ported logic): the iOS-27 clean sign-in / sign-out compatibility entry point
// and the thin bridges OneiOSAppleID.mm exposes to it. The hook bodies live in OneiOSSignInCompat.mm,
// which is GPL-3.0-or-later (vendored from tiann/iauth); keeping the declarations in this permissive
// header lets the BSD glue in OneiOSAppleID.mm call the entry point without pulling GPL code into it.
#pragma once

#ifdef __OBJC__
#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Implemented in OneiOSSignInCompat.mm (GPL-3.0-or-later): install the iOS-27 BAA-exemption,
 * cdpd repair-loop, IDSSignInController APNs-stall, Find-My veto, fast sign-out and
 * mobileactivationd activation-state hooks. Every hook is class-gated and goes through
 * oneios_signin_replace_method (OneiOS's ABI check), so it is a no-op where the framework is
 * absent and is refused-and-logged once on an unexpected ABI. */
BOOL oneios_appleid_activate_signin_compat(NSError **error);

/* For the host/reset path (parity with oneios_appleid_reset_for_test). */
void oneios_signin_compat_reset_for_test(void);

/* Bridges implemented in OneiOSAppleID.mm (BSD): give the GPL hooks OneiOS's ABI-checked method
 * replacement and the on-device Anisette data, without duplicating either. */
BOOL oneios_signin_replace_method(Class target, const char *selectorName, const char *expectedRet,
                                  const char *const *expectedArgs, unsigned argCount, IMP replacement,
                                  IMP *originalOut, BOOL *hookedFlag, NSString *label, NSError **error);
/* YES when an on-device Anisette provider base URL is configured/reachable (loopback-only). */
BOOL oneios_signin_anisette_available(void);
/* The provider's whole Type-1 response, with the internal X-Redwood-* keys, or nil. Never forward it as headers. */
NSDictionary *oneios_signin_provider_response(void);
/* The store's device machine (X-Apple-AMD, X-Apple-AMD-M) from the provider, or nil. */
NSDictionary<NSString *, NSString *> *oneios_signin_store_amd_headers(void);
/* One request to the provider's loopback API; its JSON object, or nil. `status` is 0 when it did not answer. */
NSDictionary *oneios_signin_provider_request(NSString *method, NSString *path, NSData *body, long *status);
/* The current Type-1 GrandSlam Anisette headers from the provider, or nil. */
NSDictionary *oneios_signin_anisette_headers(void);
/* sapd's Absinthe/NAC signature of `body`, or nil. Blocks for a network handshake: never call it on the main thread. */
NSData *oneios_signin_nac_signature(NSData *body);
/* sapd's FairPlay SAP signature of `data`, or nil. Waits for sapd on the loopback, as iOS's own signing does. */
NSData *oneios_signin_sap_signature(NSData *data);
/* The provisioned machine as sapd's NAC engine signs it (GET /identity): "serial", and "store_guid" when there is
 * one. nil before provisioning or without sapd. Bounded to 250 ms, so it may run on the main thread. */
NSDictionary<NSString *, NSString *> *oneios_signin_machine(void);
/* Write one line about a sign-in to iOS's log and, without waiting, to sapd's log (POST /note), which is still there
 * after the session. Never pass account data. */
void oneios_signin_note(NSString *line);
/* Build an AKBAAAttestationData (with setClientOrHostExcludesBAA:YES) from Anisette headers, or nil. */
id oneios_signin_build_baa(NSDictionary *hdrs);
/* YES when `label` is explicitly disabled (<true/>) in launchd's disabled.plist. */
BOOL oneios_signin_launchd_label_disabled(const char *label);

#ifdef __cplusplus
}
#endif

#endif /* __OBJC__ */
