// SPDX-License-Identifier: BSD-2-Clause-Patent
// Declarations only (no ported logic): the offline FairPlay install hooks entry point and
// the thin bridges OneiOSAppleID.mm exposes to them. The hook bodies live in
// OneiOSFairPlayCompat.mm, which is GPL-3.0-or-later (adapted from tiann/iauth); keeping the
// declaration in this permissive header lets BSD glue call the entry point without pulling GPL
// code into the BSD file.
#pragma once

#ifdef __OBJC__
#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Implemented in OneiOSFairPlayCompat.mm (GPL-3.0-or-later): install the appstored offline
 * FairPlay download/install hooks (AppInstallDownloadTask/AppInstallInstallTask) and the
 * installd MICodeSigningVerifier fallback for binaries just decrypted by oneios-fairplayd.
 * Class-gated and ABI-checked through oneios_fairplay_replace_method; every hook calls the
 * original exactly once and leaves the old path unchanged when the daemon is unavailable. */
BOOL oneios_appleid_activate_fairplay_install(NSError **error);

/* Bridges implemented in OneiOSAppleID.mm (BSD): OneiOS's ABI-checked method replacement,
 * the no-poll loopback HTTP client to oneios-fairplayd, and the log helper. */
BOOL oneios_fairplay_replace_method(Class target, const char *selectorName, const char *expectedRet,
                                    const char *const *expectedArgs, unsigned argCount, IMP replacement,
                                    IMP *originalOut, BOOL *hookedFlag, NSString *label, NSError **error);
NSData *oneios_fairplay_loopback_request(uint16_t port, NSString *method, NSString *path, NSString *contentType,
                                         NSData *body, long *status);
void oneios_fairplay_note(NSString *line);
NSString *oneios_fairplay_anisette_base(void);

/* Implemented in OneiOSFairPlayCompat.mm (GPL): observe a Store request for X-Dsid/X-Token and
 * trigger oneios-anisetted's zero-VM FairPlay auto-enrollment once per DSID when unarmed. */
void oneios_fairplay_auto_enroll_on_request(NSURLRequest *request);
/* Implemented in OneiOSFairPlayCompat.mm (GPL): record that the daemon accepted (dsid) or 409. */
void oneios_fairplay_auto_enroll_done(unsigned long long dsid);
/* Implemented in OneiOSFairPlayCompat.mm (GPL): cache songList SINFs from buyProduct /
 * volumeStoreDownloadProduct so AppInstallDownloadTask passes them to oneios-fairplayd. */
void oneios_fairplay_cache_song_list(NSDictionary *responseDict);

#ifdef __cplusplus
}
#endif

#endif /* __OBJC__ */
