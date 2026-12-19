// SPDX-License-Identifier: GPL-3.0-or-later

//! The switches of changes taken over from iDroid that alter how iOS runs (xnuhost.conf `ikernel-features=LIST`,
//! passed on in `IKERNEL_FEATURES`). Each is on unless the list says `-name`; xnuhost puts what a phone's own default
//! turns off before what the user gave, and the last word counts.

use core::sync::atomic::{AtomicU32, Ordering};

#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Feature {
    /// A Mach send to a port with 1024 messages waits for room or times out, as in XNU (iDroid #3310).
    PortLimit = 0,
    /// A program's own handler gets its faults (SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE) (iDroid #3662).
    FaultHandlers = 1,
}

const NAMES: &[(Feature, &str)] = &[(Feature::PortLimit, "port-limit"), (Feature::FaultHandlers, "fault-handlers")];

const READ: u32 = 1 << 31;
static STATE: AtomicU32 = AtomicU32::new(0);

fn parse(list: &str) -> u32 {
    let mut on = NAMES.iter().fold(0, |m, (f, _)| m | 1 << *f as u32);
    for word in list.split(',').map(str::trim).filter(|w| !w.is_empty()) {
        let (name, set) = word.strip_prefix('-').map_or((word, true), |w| (w, false));
        match NAMES.iter().find(|(_, n)| *n == name) {
            Some((f, _)) if set => on |= 1 << *f as u32,
            Some((f, _)) => on &= !(1 << *f as u32),
            None => eprintln!("ikernel: IKERNEL_FEATURES: no feature {name}"),
        }
    }
    on
}

/// Reads the list. Called at the start of the first process; every other one is a fork of it.
pub fn init() {
    let list = std::env::var("IKERNEL_FEATURES").unwrap_or_default();
    STATE.store(parse(&list) | READ, Ordering::Relaxed);
}

pub fn on(feature: Feature) -> bool {
    let state = STATE.load(Ordering::Relaxed);
    // (not read: a host test)
    state & READ == 0 || state & (1 << feature as u32) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_word_on_a_feature_counts() {
        let bit = 1 << Feature::PortLimit as u32;
        assert_eq!(parse("") & bit, bit);
        assert_eq!(parse("-port-limit") & bit, 0);
        assert_eq!(parse("-port-limit, port-limit,nothing") & bit, bit);
        for (i, (f, _)) in NAMES.iter().enumerate() {
            assert_eq!(*f as usize, i);
        }
    }
}
