// SPDX-License-Identifier: GPL-3.0-or-later

//! Pressure relief for RunningBoard-suspended iOS applications. The host return
//! reserve and ordinary daemon pressure tiers are independent of this policy.

use super::*;

const SECOND: i64 = 1_000_000_000;

#[derive(Debug, PartialEq, Eq)]
struct Retention {
    keep: usize,
    age: i64,
}

fn policy(total_kb: i64, pct: i64) -> Option<Retention> {
    if total_kb <= 0 {
        return None;
    }
    let floor = |mb: i64| (mb * 1024 * 100 - 1) / total_kb + 1;
    if pct < floor(600).clamp(6, 11) {
        Some(Retention { keep: 1, age: 15 * SECOND })
    } else if pct < floor(1200).max(12) {
        let rounded_gib = (total_kb + 512 * 1024) / (1024 * 1024);
        Some(Retention { keep: ((rounded_gib + 1) / 3).clamp(2, 6) as usize, age: 45 * SECOND })
    } else {
        None
    }
}

fn is_helper(path: &[u8]) -> Option<bool> {
    if find(path, b".app/").is_none()
        || find(path, b".appex/").is_some()
        || path.starts_with(b"/System/Library/")
        || protected_daemon(path)
    {
        return None;
    }
    let base = path.rsplit(|&b| b == b'/').next()?;
    if matches!(base, b"" | b"PosterBoard" | b"InputUI" | b"Spotlight" | b"SpringBoard" | b"Carousel") {
        return None;
    }
    let suffixes: &[&[u8]] = &[
        b"ViewService",
        b"UIService",
        b"UISceneService",
        b"UIServiceApp",
        b"Angel",
        b"RemoteAlert",
        b"RemoteAlerts",
        b"ExtensionContainer",
        b"WidgetContainer",
        b"ExtensionsWrapper",
    ];
    Some(
        path.starts_with(b"/Applications/")
            && (base.starts_with(b"WidgetRenderer_")
                || suffixes.iter().any(|s| base.ends_with(s))
                || matches!(
                    base,
                    b"StickerPickerService"
                        | b"SystemVoiceAssistant"
                        | b"MailCompositionService"
                        | b"ScreenshotServicesService"
                        | b"AuthorizationPromptService"
                        | b"DDActionsService"
                        | b"HomeControlService"
                        | b"PeopleMessageService"
                        | b"DiagnosticsService"
                        | b"GameCenterWidgets"
                        | b"AutoFillSuggestions"
                        | b"AccountAuthenticationDialog"
                )),
    )
}

#[derive(PartialEq, Eq)]
struct Suspended {
    helper: bool,
    since: i64,
    key: u64,
    pid: i32,
    host: libc::pid_t,
}

impl Suspended {
    fn capture(p: &Proc) -> Option<Self> {
        let since = p.held_since.load(Ordering::Acquire);
        if since <= 0 || p.pid <= 1 || p.kill_request.sender != 0 {
            return None;
        }
        let path = cbuf(&p.path).to_bytes();
        Some(Self { helper: is_helper(path)?, since, key: ShedHistory::key(path), pid: p.pid, host: p.host_pid })
    }
}

fn excess(list: &mut [Suspended], keep: usize) -> &[Suspended] {
    // Old helpers first, then the oldest user apps. Protect even a recently
    // suspended app that has yet to reach the minimum age for eviction.
    list.sort_unstable_by_key(|v| (!v.helper, v.since, v.pid));
    let helpers = list.partition_point(|v| v.helper);
    &list[..list.len().saturating_sub(keep).max(helpers)]
}

pub(super) fn shed(now: i64, total_kb: i64, pct: i64) {
    let Some(rule) = policy(total_kb, pct) else { return };
    let mut list = Vec::with_capacity(kMaxProcs);
    let t = table_ptr();
    // SAFETY: snapshot under the process lock, release before sorting and delivery.
    unsafe {
        let _hold = shm::Hold::new(&(*t).lock);
        for p in &(*t).procs {
            if p.used && !p.exited && p.host_pid > 0 {
                if let Some(app) = Suspended::capture(p) {
                    list.push(app)
                }
            }
        }
    }
    let mut history = SHED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut count = 0;
    for app in excess(&mut list, rule.keep) {
        if now.saturating_sub(app.since) < rule.age || history.pass(app.key, now, rule.keep == 1, false) != Some(false)
        {
            continue;
        }
        if send_kill_if(app.pid, Some(app.host), KillRequest::jetsam(), |p| Suspended::capture(p).as_ref() == Some(app))
            .is_ok()
        {
            history.record(app.key, now);
            count += 1;
            if count == 4 {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suspended_retention_uses_ram_floor_and_preserves_recovery() {
        const GIB: i64 = 1024 * 1024;
        assert_eq!(policy(12 * GIB, 12), None);
        assert_eq!(policy(12 * GIB, 11), Some(Retention { keep: 4, age: 45 * SECOND }));
        assert_eq!(policy(12 * GIB, 5), Some(Retention { keep: 1, age: 15 * SECOND }));
        assert_eq!(policy(6 * GIB, 19).unwrap().keep, 2);
        assert_eq!(policy(6 * GIB, 9).unwrap().keep, 1);
        assert_eq!(policy(24 * GIB, 10).unwrap().keep, 6);
        assert_eq!(policy(0, 0), None);
    }
    #[test]
    fn suspended_helpers_never_displace_user_apps_or_system_ui() {
        for path in [
            b"/Applications/X.app/Spotlight".as_slice(),
            b"/System/Library/A.app/A",
            b"/A.app/B.appex/B",
            b"/Applications/C.app/PosterBoard",
        ] {
            assert_eq!(is_helper(path), None);
        }
        assert_eq!(is_helper(b"/Applications/A.app/ExampleUIService"), Some(true));
        assert_eq!(is_helper(b"/Applications/A.app/WidgetRenderer_Large"), Some(true));
        assert_eq!(is_helper(b"/private/A.app/ExampleUIService"), Some(false));
        let item = |pid: i32, helper| Suspended { pid, helper, host: pid, since: i64::from(pid), key: pid as u64 };
        let mut list = [item(2, false), item(3, false), item(1, false), item(4, true)];
        assert_eq!(excess(&mut list, 2).iter().map(|v| v.pid).collect::<Vec<_>>(), [4, 1]);
        assert_eq!(excess(&mut list, 6).len(), 1);
    }
}
