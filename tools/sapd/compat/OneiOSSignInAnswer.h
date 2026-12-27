/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#pragma once

#ifdef __OBJC__
#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Record what Apple answered to a sign-in request, in iOS's log and in sapd's (oneios_signin_note): the status, the
 * names of the body's keys and its error codes. Never another value: the body can hold account data and tokens
 * (oneios_answer_code_is_loggable_c in OneiOSCompatLogic.h decides). */
void oneios_signin_note_answer(NSString *what, id response, id data, NSError *error);

/* The HTTP status of an answer; from AppleMediaServices' error (AMSStatusCode) when that is all there is, else 0. */
long oneios_answer_status(id response, NSError *error);

#ifdef __cplusplus
}
#endif
#endif
