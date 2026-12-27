// SPDX-License-Identifier: MIT
//! Shared limits for the native Wi-Fi control protocol.

/// IO80211 on iOS 27.3 reserves 2048 bytes for information elements at offset
/// 140 in a 2280-byte scan result. The remaining fields include the timestamp.
pub const MAX_SCAN_IES: usize = 2048;

/// Keep the longest prefix made up of whole 802.11 information elements.
/// Both the control packet and the caller's scan buffer can limit the space.
pub fn scan_ies(ies: &[u8], room: usize) -> &[u8] {
    let limit = ies.len().min(room).min(MAX_SCAN_IES);
    let mut end = 0;
    while end + 2 <= limit {
        let next = end + 2 + usize::from(ies[end + 1]);
        if next > limit {
            break;
        }
        end = next;
    }
    &ies[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_elements_stop_before_an_incomplete_header_or_payload() {
        let ies = [0, 0, 1, 1, 12, 221, 3, 1, 2, 3];
        for (room, expected) in [0, 0, 2, 2, 2, 5, 5, 5, 5, 5, 10].into_iter().enumerate() {
            assert_eq!(scan_ies(&ies, room), &ies[..expected]);
            assert_eq!(scan_ies(&ies[..room], MAX_SCAN_IES), &ies[..expected]);
        }
    }
}
