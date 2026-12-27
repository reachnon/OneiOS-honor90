/* SPDX-License-Identifier: BSD-2-Clause-Patent
 * Declaration only; the hooks are in OneiOSStoreMachine.mm (GPL-3.0-or-later). */
#pragma once

#ifdef __OBJC__
#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Let the on-device provider be the machine that AppleMediaServices provisions for the store (types 1 and 2) in place
 * of iOS's own CoreADI, whose provisioning cannot finish here. Class-gated and ABI-checked; safe to call again. */
BOOL oneios_store_machine_activate(NSError **error);

#ifdef __cplusplus
}
#endif
#endif
