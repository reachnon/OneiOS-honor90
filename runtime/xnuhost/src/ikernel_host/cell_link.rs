// SPDX-License-Identifier: MIT
//! The opt-in Android IRadio client for an exclusive ikernel session (`cell-iradio=1`, the base Galaxy S26 row's
//! default). The client reads the same SIM, operator, registration, signal and data-call state as hosted
//! `cell-iradio=1` and owns its callback registration through return.
//!
//! It also owns the session's mobile data when nothing else does (report 68, issue #474: SM-S942W, `data home,
//! LTE-CA` but `data calls 0` and the uplink's `cell=[down]`): with `system_server` and `com.android.phone` stopped,
//! nobody asks `rild` for a data call or gives `rmnet_data*` its address. Unless the native modem bridge owns the
//! bearer (`native-cellular`, its QMI PDN) or `ONEIOS_CELL_DATA=0`, a worker thread asks `rild` once for a default
//! internet call on the registered slot (`onecell::data::plan`), gives the interface the bearer's address and tells
//! the takeover uplink (`net_uplink.rs`) to replan its routes and DNS. The return deactivates that call and takes the
//! address back.

use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use onecell::client::RadioClient;
use onecell::data::{self, DataCallPlan, HostLink};
use onecell::iradio::{DataProfileInfo, DataRequestReason, RadioSlot};
use onecell::Snapshot;
use xh_core::{loge, logi};

use super::net_uplink::{run_ip, CellNotifier};

/// A `setupDataCall` answer normally comes in well under a second; the network may take a few on a fresh PDN.
const SETUP_TIMEOUT: Duration = Duration::from_secs(15);

fn select_slot(override_slot: Option<&str>, sim_states: &str) -> RadioSlot {
    if let Some(slot) = override_slot.and_then(|s| s.parse::<u8>().ok()).and_then(RadioSlot::from_number) {
        return slot;
    }
    let props = format!("[gsm.sim.state]: [{}]\n", sim_states.trim());
    match Snapshot::parse_session(&props, "").data_slot() {
        Some(1) => RadioSlot::Slot2,
        _ => RadioSlot::Slot1,
    }
}

/// What the session does about mobile data (from `bridge.rs`).
#[derive(Clone, Default)]
pub struct DataOptions {
    /// Bring the bearer up when no one else owns it (false while the native modem bridge runs).
    pub enabled: bool,
    /// Told when the bearer's interface has its address.
    pub notifier: Option<CellNotifier>,
}

impl DataOptions {
    /// The data bearer is this link's only when the native modem bridge does not run; `ONEIOS_CELL_DATA=0` is the
    /// rollback (the IRadio client then only reads, as before).
    pub fn new(native_baseband: bool, env: Option<&str>, notifier: Option<CellNotifier>) -> Self {
        Self { enabled: !native_baseband && env != Some("0"), notifier }
    }
}

/// The address the session added, taken back at the stop; `stopping` keeps a late bring-up from adding one after.
#[derive(Default)]
struct Owned {
    stopping: bool,
    link: Option<HostLink>,
}

pub struct CellLink {
    client: Option<Arc<RadioClient>>,
    data: Option<JoinHandle<()>>,
    owned: Arc<Mutex<Owned>>,
}

impl CellLink {
    pub fn start(options: DataOptions) -> Option<Self> {
        // Registering callbacks would replace One UI's own. Stay off unless both Android processes are gone.
        let exclusive = cfg!(target_os = "android")
            && ["system_server", "com.android.phone"].into_iter().all(|name| {
                super::supervisor::worker_command("pidof")
                    .arg(name)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.code() == Some(1))
            });
        if !exclusive {
            logi!("ikernel: cell: IRadio requires exclusive Android Takeover with system_server and com.android.phone stopped");
            return None;
        }

        let sim_states = super::supervisor::worker_command("getprop")
            .arg("gsm.sim.state")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .unwrap_or_default();
        let override_slot = std::env::var("ONEIOS_CELL_SLOT").ok();
        let slot = select_slot(override_slot.as_deref(), &sim_states);
        let client = match RadioClient::open(None, slot) {
            Ok(client) => Arc::new(client),
            Err(err) => {
                loge!("ikernel: cell: IRadio slot {}: {}", slot.number(), err);
                return None;
            }
        };
        let state = client.refresh_all(Duration::from_millis(500));
        logi!("ikernel: {}", state.summary_line());
        let owned = Arc::new(Mutex::new(Owned::default()));
        let data = if options.enabled {
            let (data_client, data_owned) = (Arc::clone(&client), Arc::clone(&owned));
            match std::thread::Builder::new()
                .name("oneios-cell-data".into())
                .spawn(move || bring_up(&data_client, &data_owned, options.notifier.as_ref()))
            {
                Ok(thread) => Some(thread),
                Err(e) => {
                    loge!("ikernel: cell: data: cannot start its thread: {e}");
                    client.close();
                    return None;
                }
            }
        } else {
            logi!("ikernel: cell: data: left to the native modem bridge or off (ONEIOS_CELL_DATA=0)");
            None
        };
        Some(Self { client: Some(client), data, owned })
    }

    pub fn stop(&mut self) {
        // No new address from here on; a bring-up still waiting on rild is woken by the close.
        self.owned.lock().unwrap_or_else(PoisonError::into_inner).stopping = true;
        if let Some(client) = &self.client {
            client.close();
        }
        if let Some(t) = self.data.take() {
            let _ = t.join();
        }
        if let Some(link) = self.owned.lock().unwrap_or_else(PoisonError::into_inner).link.take() {
            for cmd in data::link_down_commands(&link) {
                run_ip(&cmd);
            }
            logi!("ikernel: cell: data: {} {}/{} taken back", link.ifname, link.ipv4, link.prefix);
        }
        if self.client.take().is_some() {
            logi!("ikernel: cell: IRadio callbacks detached");
        }
    }
}

/// One attempt at the session start (event-driven: one request, one answer; no retry loop).
fn bring_up(client: &RadioClient, owned: &Mutex<Owned>, notifier: Option<&CellNotifier>) {
    let (call, already_active) = match data::plan(&client.state()) {
        DataCallPlan::Active(dc) => {
            logi!("ikernel: cell: data: rild already has active call cid {} on {}", dc.cid, dc.ifname);
            (dc, true)
        }
        DataCallPlan::Setup(network) => {
            // Empty: the network's default APN, which on LTE/NR is the attach bearer's. ONEIOS_CELL_APN names another.
            let apn = std::env::var("ONEIOS_CELL_APN").unwrap_or_default();
            let profile = DataProfileInfo::internet(&apn);
            match client.setup_data_call(network, &profile, false, DataRequestReason::Normal, SETUP_TIMEOUT) {
                Ok(dc) if dc.cause == 0 => (dc, false),
                Ok(dc) => {
                    logi!(
                        "ikernel: cell: data: setupDataCall ({network:?}, APN {}) refused: cause {} (retry hint {} ms)",
                        if apn.is_empty() { "the network's default" } else { "from ONEIOS_CELL_APN" },
                        dc.cause,
                        dc.suggested_retry_time
                    );
                    return;
                }
                Err(e) => {
                    loge!("ikernel: cell: data: setupDataCall ({network:?}): {e}");
                    return;
                }
            }
        }
        DataCallPlan::Skip(why) => {
            logi!("ikernel: cell: data: not set up: {why}");
            return;
        }
    };
    let link = match data::host_link(&call) {
        Ok(link) => link,
        Err(why) => {
            logi!("ikernel: cell: data: call cid {} not usable: {why}", call.cid);
            return;
        }
    };
    if already_active {
        // rild's existing bearer is untrusted until the uplink matches its name and IP to the live interface.
        // Do not add an address or claim cleanup ownership for a call that may be stale.
        let stopping = owned.lock().unwrap_or_else(PoisonError::into_inner).stopping;
        if !stopping {
            if let Some(n) = notifier {
                n.bearer_changed(link);
            }
        }
        return;
    }
    let mut g = owned.lock().unwrap_or_else(PoisonError::into_inner);
    if g.stopping {
        return;
    }
    let [up, addr] = <[Vec<String>; 2]>::try_from(data::link_up_commands(&link)).unwrap_or_default();
    let raised = run_ip(&up);
    let added = run_ip(&addr);
    if added {
        g.link = Some(link.clone());
    }
    drop(g);
    logi!(
        "ikernel: cell: data: {} {}/{} {} (cid {}, link {}, {} resolver(s), mtu {})",
        link.ifname,
        link.ipv4,
        link.prefix,
        if added { "added" } else { "not added (already there or refused)" },
        call.cid,
        if raised { "up" } else { "not raised" },
        link.dns.len(),
        link.mtu.map_or_else(|| "rild's".into(), |m| m.to_string())
    );
    if let Some(n) = notifier {
        n.bearer_changed(link);
    }
}

impl Drop for CellLink {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_selection_uses_explicit_override_then_ready_subscription() {
        assert_eq!(select_slot(None, "ABSENT,READY\n"), RadioSlot::Slot2);
        assert_eq!(select_slot(None, "PIN_REQUIRED,READY"), RadioSlot::Slot2);
        assert_eq!(select_slot(Some("1"), "ABSENT,READY"), RadioSlot::Slot1);
        assert_eq!(select_slot(Some("3"), "ABSENT,PIN_REQUIRED"), RadioSlot::Slot2);
        assert_eq!(select_slot(None, "ABSENT,ABSENT"), RadioSlot::Slot1);
    }

    #[test]
    fn the_bearer_is_ours_only_without_the_native_modem_bridge() {
        // Report 68's session: no native bridge, no override: the IRadio link brings the bearer up.
        assert!(DataOptions::new(false, None, None).enabled);
        assert!(DataOptions::new(false, Some("1"), None).enabled);
        // native-cellular / the QMI PDN owns it; ONEIOS_CELL_DATA=0 is the rollback.
        assert!(!DataOptions::new(true, None, None).enabled);
        assert!(!DataOptions::new(false, Some("0"), None).enabled);
        assert!(!DataOptions::default().enabled);
    }
}
