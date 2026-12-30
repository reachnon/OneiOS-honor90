// SPDX-License-Identifier: MIT
//! Native Wi-Fi + Cellular uplink manager for `xnuhost --mode ikernel` takeover sessions.
//!
//! During `ikernel` takeover on Galaxy S24 Ultra, OneOS stops Android `zygote`/`system_server`, which brings `wlan0`
//! DOWN and stops `wpa_supplicant` while `vendor.wifi_hal_legacy`/`ext` and `netd` remain alive. Because `ikernel`
//! processes use direct Linux sockets (zero VM-exit/virtio-net overhead), and iOS is a separate OS that must NOT
//! inherit or auto-join Android/One UI's saved Wi-Fi networks, this module:
//!
//! 1. Ensures `wlan0` exists (via [`onebridges::wifi::chip`]) and is UP, opens the vendor AIDL
//!    [`onebridges::wifi::supplicant::Supplicant`] to disconnect/clear any leftover Android networks, and flushes any
//!    stale Android IPv4 address so `wlan0` starts clean and unassociated (`LINK_IDLE`, powered ON).
//! 2. Discovers any active cellular data interface (`rmnet_data*` via [`onecell::uplink::kind_of`]) and installs
//!    policy routing in a dedicated routing table ([`TABLE_IKERNEL`] = 208, [`RULE_PRIORITY`] = 16015) with Wi-Fi at
//!    metric 100 (once iOS joins) and Cellular at metric 200 (automatic failover / primary while Wi-Fi is idle),
//!    never touching `netd`'s own rules or tables.
//! 3. Disables 802.11 power-save via nl80211 (`NL80211_CMD_SET_POWER_SAVE`, `NL80211_ATTR_PS_STATE = 93`), raises
//!    TCP/socket buffer ceilings (`rmem_max`/`wmem_max`/`tcp_rmem`/`tcp_wmem` to >= 16 MiB, default buffers >= 1 MiB,
//!    `netdev_max_backlog` >= 4096), and pins the WLAN PCIe device's runtime PM `on` for 300-400+ Mbps Wi-Fi 6/6E/7
//!    throughput, saving every prior value to restore cleanly in [`NetUplink::stop`].
//! 4. Atomically writes `<scratch>/resolv.conf`, `<scratch>/uplink.state`, and `<root_parent>/network-v4` so
//!    `ikernel` (`bsd_net.rs`, `bsd_if.rs`) and `idroid-dns` immediately see live Wi-Fi, Cellular, and DNS state.
//! 5. Immediately serves iOS's live Wi-Fi control on `<scratch>/wifi.sock` ([`WifiControl`], client
//!    `runtime/ikernel/src/wifi.rs`) so iOS (`wifid` + Settings -> Wi-Fi) has 100% exclusive control over power,
//!    scanning, joining (open, WPA2-PSK, WPA3-SAE, transition), RFC 2131 DHCPv4 acquisition and renewal, table 208 routing,
//!    disconnecting, and Darwin kernel events (`KEV_IEEE80211_CLASS`, `KEV_DL_LINK_ON/OFF`,
//!    `KEV_INET_NEW_ADDR/ADDR_DELETED`).
//!
//! Way back to One UI: never grabs side keys, never runs realtime threads, never writes `/sys/power`, and restores
//! every route, `ip rule`, power-save state, sysctl, PCIe runtime PM, and supplicant handle on `stop()` / `Drop`.

use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use super::awdl_link::{self, AwdlLink};
use super::bt_link::RadioCoex;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use onebridges::wifi::nl;
use onebridges::wifi::proto::{OwJoin, OW_SECURITY_AUTO, OW_SECURITY_OPEN};
use onebridges::wifi::supplicant::{security_parse, Event as SupEvent, SelectionEventFn, Supplicant};
use onebridges::wifi::{chip, wlan};
use onecell::data::HostLink;
use onecell::uplink::{kind_of, Kind as UplinkKind};
use xh_core::{loge, logi};
use xnuhost_abi::wifi::{scan_ies, MAX_SCAN_IES};

/// Dedicated Linux routing table owned exclusively by `ikernel` takeover sessions.
pub const TABLE_IKERNEL: u32 = 208;
/// Policy-routing rule priority: above Android `netd`'s default rules (19000/22000/32000), below `local` (0) and
/// explicit per-netId fwmark rules (10000..15000).
pub const RULE_PRIORITY: u32 = 16015;
/// Route metric for Wi-Fi (`wlan0`): preferred whenever Wi-Fi is up.
pub const WIFI_ROUTE_METRIC: u32 = 100;
/// Route metric for Cellular (`rmnet_data*`): failover behind Wi-Fi, or primary when Wi-Fi is down.
pub const CELL_ROUTE_METRIC: u32 = 200;
/// Minimum socket/TCP buffer ceiling (16 MiB) for 300-400+ Mbps Wi-Fi 6/6E/7 throughput across 30-80 ms WAN RTTs
/// (400 Mb/s x 80 ms = 4 MB in flight, with headroom for the receive window's overhead).
pub const HIGH_THROUGHPUT_BUF_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum default socket buffer (1 MiB): sockets that never set SO_RCVBUF/SO_SNDBUF (UDP, QUIC).
pub const DEFAULT_SOCKET_BUF_BYTES: u64 = 1024 * 1024;
/// Minimum `netdev_max_backlog` (packets queued per CPU before the stack takes them).
pub const NETDEV_BACKLOG_MIN: u64 = 4096;

/// Copied host Wi-Fi files that older switch scripts may stage into `<scratch>/`;
/// unlinked immediately on start and again on `NetUplink::stop` / `Drop` without ever reading them.
const SCRATCH_CRED_FILES: [&str; 4] =
    ["WifiConfigStore.xml", "WifiConfigStore-legacy.xml", "wpa_supplicant.conf", "host-wifi-snapshot"];
const PDN_DNS_STATE_NAME: &str = "pdn-dns.state";

// Generic netlink / nl80211 constants (<linux/netlink.h>, <linux/genetlink.h>, <linux/nl80211.h>).
const NETLINK_GENERIC: i32 = 16;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_MULTI: u16 = 2;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_HDRLEN: usize = 16;
const GENL_HDRLEN: usize = 4;
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;
const SOL_NETLINK: i32 = 270;
const NETLINK_ADD_MEMBERSHIP: i32 = 1;

const NL80211_CMD_GET_INTERFACE: u8 = 5;
const NL80211_CMD_GET_STATION: u8 = 17;
const NL80211_CMD_GET_SCAN: u8 = 32;
const NL80211_CMD_TRIGGER_SCAN: u8 = 33;
const NL80211_CMD_NEW_SCAN_RESULTS: u8 = 34;
const NL80211_CMD_SCAN_ABORTED: u8 = 35;
const NL80211_CMD_SET_POWER_SAVE: u8 = 61;
const NL80211_CMD_GET_POWER_SAVE: u8 = 62;
const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_MAC: u16 = 6;
const NL80211_ATTR_STA_INFO: u16 = 21;
const NL80211_ATTR_WIPHY_FREQ: u16 = 38;
const NL80211_ATTR_SCAN_SSIDS: u16 = 45;
const NL80211_ATTR_BSS: u16 = 47;
const NL80211_ATTR_SSID: u16 = 52;
const NL80211_ATTR_PS_STATE: u16 = 93;
const NL80211_ATTR_SCAN_FLAGS: u16 = 158;
const NL80211_SCAN_FLAG_LOW_PRIORITY: u32 = 1 << 0;
const NL80211_SCAN_FLAG_LOW_SPAN: u32 = 1 << 8;
const NL80211_BSS_BSSID: u16 = 1;
const NL80211_BSS_FREQUENCY: u16 = 2;
const NL80211_BSS_BEACON_INTERVAL: u16 = 4;
const NL80211_BSS_CAPABILITY: u16 = 5;
const NL80211_BSS_INFORMATION_ELEMENTS: u16 = 6;
const NL80211_BSS_SIGNAL_MBM: u16 = 7;
const NL80211_BSS_SEEN_MS_AGO: u16 = 10;
const NL80211_BSS_BEACON_IES: u16 = 11;
const NL80211_STA_INFO_SIGNAL: u16 = 7;
const NL80211_STA_INFO_TX_BITRATE: u16 = 8;
const NL80211_RATE_INFO_BITRATE: u16 = 1;
const NL80211_RATE_INFO_BITRATE32: u16 = 5;
const NL80211_PS_DISABLED: u32 = 0;
const NL80211_PS_ENABLED: u32 = 1;

/// Maximum wait for one active nl80211 scan to emit `NEW_SCAN_RESULTS` / `SCAN_ABORTED`.
const ACTIVE_SCAN_TIMEOUT: Duration = Duration::from_secs(6);

// AF_PACKET / DHCPv4 constants.
const ETH_P_IP: u16 = 0x0800;
const DHCP_MAGIC: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
const DHCP_DISCOVER: u8 = 1;
const DHCP_OFFER: u8 = 2;
const DHCP_REQUEST: u8 = 3;
const DHCP_ACK: u8 = 5;
const DHCP_NAK: u8 = 6;

const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCSIFFLAGS: u32 = 0x8914;
// <linux/sockios.h>: bionic and glibc share Linux's ifreq ABI.
const SIOCGIFADDR: u32 = 0x8915;
const SIOCGIFNETMASK: u32 = 0x891b;

/// Active IPv4 link parameters of one Linux network interface (`wlan0` or `rmnet_data*`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceLink {
    pub ifname: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub netmask: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub mac: Option<[u8; 6]>,
    pub mtu: u32,
    pub dns: Vec<Ipv4Addr>,
    pub ssid: Option<Vec<u8>>,
    pub bssid: Option<[u8; 6]>,
    pub freq_mhz: Option<u32>,
    pub rssi_dbm: Option<i32>,
    pub rate_mbps: Option<u32>,
}

/// One visible Wi-Fi BSS returned by an nl80211 scan (`NL80211_CMD_GET_SCAN`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScannedBss {
    /// The SSID element is up to 32 octets. Its bytes identify the network even when it isn't UTF-8.
    pub ssid: Vec<u8>,
    pub bssid: [u8; 6],
    pub rssi_dbm: i32,
    pub freq_mhz: u32,
    pub age_ms: u32,
    pub ies: Vec<u8>,
    /// Beacon interval (TU) and capability field (ESS, privacy, short slot ...) of the BSS.
    pub beacon_interval: u16,
    pub capability: u16,
}

/// Global IPv6 routing parameters learned from Linux Router Advertisements / kernel routes on a Wi-Fi interface.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WifiIpv6Route {
    /// On-link global/ULA prefix routes (`prefix/len`, e.g. `2401:4900:...::/64`) present on the interface.
    pub prefixes: Vec<(Ipv6Addr, u8)>,
    /// Default IPv6 gateway (typically link-local `fe80::...`) if present, or `None` for an on-link default.
    pub gateway: Option<Ipv6Addr>,
    /// Whether a global IPv6 default route (`default ... dev <ifname>`) exists on the interface.
    pub has_default: bool,
}

/// Chosen uplink routing and DNS plan for the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutePlan {
    pub wifi: Option<InterfaceLink>,
    pub cell: Option<InterfaceLink>,
    pub primary_ifname: Option<String>,
    pub dns: Vec<Ipv4Addr>,
}

/// Snapshot of the live session uplink written to `<scratch>/uplink.state` and exposed to `xnuhost`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UplinkInfo {
    pub wifi: Option<InterfaceLink>,
    pub cell: Option<InterfaceLink>,
    pub primary_ifname: Option<String>,
    pub dns: Vec<Ipv4Addr>,
    pub resolv_conf: String,
    pub uplink_state: String,
}

/// What [`NetUplink::stop`] must undo to leave One UI's networking completely clean.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestorePlan {
    pub scratch: String,
    pub installed_rule_v4: bool,
    pub installed_rule_v6: bool,
    pub assigned_wlan_ip: Option<(String, Ipv4Addr, u8)>,
    pub saved_allmulti: Option<(String, bool)>,
    pub saved_ps: Option<(String, u32)>,
    pub saved_sysctls: Vec<(String, String)>,
    /// The Wi-Fi PCIe device's runtime power management (`power/control`) before the session pinned it `on`.
    pub saved_runtime_pm: Vec<(String, String)>,
    pub started_chip: bool,
    pub wrote_network_v4: Option<String>,
    pub resolv_conf: String,
    pub uplink_state: String,
}
/// Tells the uplink's worker that the cellular bearer changed (one command, no polling). Weak: a notifier kept by
/// the cellular link never keeps a stopped control alive, and after the stop it does nothing.
#[derive(Clone)]
pub struct CellNotifier(CellNotifyTarget);
#[derive(Clone)]
enum CellNotifyTarget {
    Wifi(Weak<Ctl>),
    CellularOnly(Weak<PdnSignal>, std::thread::Thread),
}

impl CellNotifier {
    /// The bearer is up (or changed) with these IPv4 resolvers: replan routes, DNS and the guest's files.
    pub fn bearer_changed(&self, bearer: HostLink) {
        match &self.0 {
            CellNotifyTarget::Wifi(weak) => {
                if let Some(ctl) = weak.upgrade() {
                    if !ctl.stop.load(Ordering::Acquire) {
                        ctl.enqueue(Cmd::Cell(bearer));
                    }
                }
            }
            CellNotifyTarget::CellularOnly(weak, worker) => {
                if let Some(signal) = weak.upgrade() {
                    if !signal.stop.load(Ordering::Acquire) {
                        *signal.pending.lock().unwrap_or_else(PoisonError::into_inner) = Some(bearer);
                        worker.unpark();
                    }
                }
            }
        }
    }
}

/// Active `ikernel` takeover network uplink handle. Stops and restores host state on [`NetUplink::stop`] or `Drop`.
///
/// It starts unassociated and serves iOS's live Wi-Fi control (power, scan, join, leave and the IEEE 802.11
/// kernel events) on `<scratch>/wifi.sock` ([`WifiControl`]); the radio itself ([`RealRadio`]) lives on the control's
/// worker thread and comes back to [`NetUplink::stop`] for the restore.
pub struct NetUplink {
    resolv_conf: String,
    uplink_state: String,
    control: Option<WifiControl>,
    awdl: Option<AwdlLink>,
    pdn_only: Option<PdnOnly>,
    stopped: AtomicBool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CellOwner {
    Legacy,
    NativePdn,
    IRadio,
}

impl CellOwner {
    fn select_legacy_after_iradio_start_failure(&mut self, live_bearer: bool) -> bool {
        if *self != Self::IRadio || live_bearer {
            return false;
        }
        *self = Self::Legacy;
        true
    }
}

struct UplinkStart {
    ifname: String,
    owner: CellOwner,
}

impl UplinkStart {
    fn discover(root: &str, owner: CellOwner) -> Self {
        let ifname = onebridges::hw::treble::discover_wifi_iface(root).unwrap_or_else(|| "wlan0".to_owned());
        Self { ifname, owner }
    }
}

impl NetUplink {
    /// Starts the takeover uplink manager using the discovered primary Wi-Fi STA interface (falling back to `"wlan0"`),
    /// writing `<scratch>/resolv.conf` and `<scratch>/uplink.state` (and `<root_parent>/network-v4` when
    /// `root_parent` is given).
    pub fn start(scratch: &str, root_parent: Option<&str>, s24_ultra: bool) -> Option<Self> {
        Self::start_with_policy(scratch, root_parent, s24_ultra, CellOwner::Legacy)
    }

    pub(super) fn start_with_policy(
        scratch: &str,
        root_parent: Option<&str>,
        s24_ultra: bool,
        owner: CellOwner,
    ) -> Option<Self> {
        Self::start_resolved(UplinkStart::discover("", owner), scratch, root_parent, s24_ultra)
    }

    /// Starts the takeover uplink manager for a specific Wi-Fi interface name (normally `"wlan0"`).
    pub fn start_with_iface(ifname: &str, scratch: &str, root_parent: Option<&str>, s24_ultra: bool) -> Option<Self> {
        Self::start_resolved(
            UplinkStart { ifname: ifname.to_owned(), owner: CellOwner::Legacy },
            scratch,
            root_parent,
            s24_ultra,
        )
    }

    fn start_resolved(start: UplinkStart, scratch: &str, root_parent: Option<&str>, s24_ultra: bool) -> Option<Self> {
        let ifname = start.ifname.as_str();
        if scratch.is_empty() {
            return None;
        }
        if let Err(e) = std::fs::create_dir_all(scratch) {
            loge!("ikernel: net uplink: cannot create scratch {}: {}", scratch, e);
            return None;
        }

        let scratch_trimmed = scratch.trim_end_matches('/');
        if let Err(e) = clear_pdn_dns_state(scratch_trimmed) {
            loge!("ikernel: net uplink: cannot clear stale PDN DNS state: {e}");
            return None;
        }
        let mut restore = RestorePlan {
            scratch: scratch_trimmed.to_owned(),
            resolv_conf: format!("{scratch_trimmed}/resolv.conf"),
            uplink_state: format!("{scratch_trimmed}/uplink.state"),
            ..RestorePlan::default()
        };

        // 0. Scrub any host Wi-Fi credential/snapshot files staged into `<scratch>/` without ever reading them:
        //    iOS is a separate OS and must not inherit or auto-join Android/One UI's Wi-Fi networks.
        scrub_copied_wifi_files(scratch_trimmed);

        // 1. Ensure Wi-Fi netdev exists (if One UI had Wi-Fi off at the switch, IWifi HAL can start it).
        let mut wlan_exists = wlan::present(ifname);
        if !wlan_exists && chip::ensure(ifname, chip::START_MS, || wlan::present(ifname)) {
            restore.started_chip = true;
            wlan_exists = true;
        }

        // 2. Prepare `wlan0` clean and unassociated (`LINK_IDLE`, powered ON) for exclusive iOS control:
        //    bring UP, clear any leftover Android supplicant networks and IPv4 address, disable 802.11 power-save
        //    (re-applied after iOS joins), and pin PCIe runtime PM.
        let sink = SupSink::new();
        let mut supplicant: Option<Supplicant> = None;
        let mut ps = PsOutcome::default();
        let mut rtpm = "n/a";

        if wlan_exists {
            if !iface_is_admin_up(ifname) {
                if let Err(rc) = set_iface_up(ifname) {
                    loge!("ikernel: net uplink: cannot bring {} UP (errno {})", ifname, -rc);
                }
            }
            // Opening the supplicant disconnects and clears One UI's networks so iOS gets a clean radio.
            supplicant = Supplicant::open_for_joins(ifname, 8000, Some(sink.callback()));
            flush_iface_ipv4(ifname);
            ps = disable_power_save(ifname, &mut restore, false);
            rtpm = pin_wifi_runtime_pm(ifname, &mut restore);
        }

        // 3. Discover any active Cellular data interface (`rmnet_data*` / `v4-rmnet_data*`).
        let pdn_path = format!("{scratch_trimmed}/{PDN_DNS_STATE_NAME}");
        let (cell_link, discovery) = session_cellular_link(&pdn_path, start.owner, false, None);

        // 4. Collect Cellular DNS props (if active) and build the route/DNS plan (Wi-Fi starts idle for iOS).
        let extra_dns = cell_link.as_ref().filter(|_| !discovery.modem_record()).map(|c| {
            (c.ifname.clone(), c.ip, collect_android_dns_props(&["net.dns1", "net.dns2", "net.dns3", "net.dns4"]))
        });
        let plan = build_route_plan(None, cell_link, extra_dns.as_ref().map_or(&[][..], |(_, _, dns)| dns));

        // 5. Apply non-destructive TCP/socket throughput tuning (saved for restore on stop).
        let (saved_sysctls, tcp_tuned) = tune_tcp_sysctls();
        restore.saved_sysctls = saved_sysctls;

        // 6. Install dedicated policy routing (table 208, pref 16015) if Cellular is active now (re-applied when iOS
        //    joins Wi-Fi).
        let (installed, routes_ok) = reconcile_v4(&plan, &mut restore.installed_rule_v4, apply_route_plan, withdraw_v4);

        // 7. Write `<scratch>/resolv.conf`, `<scratch>/uplink.state`, and `<root_parent>/network-v4`.
        let (info, files_ok) = write_plan_files(&installed, &mut restore, root_parent);
        log_uplink_summary(&info, wlan_exists, &ps, tcp_tuned, rtpm);

        // 8. Start `<scratch>/wifi.sock` immediately with `wlan0` powered ON and unassociated (`LINK_IDLE`) so iOS
        //    (`wifid` + Settings -> Wi-Fi) has 100% exclusive control over scanning, joining, and disconnecting.
        let initial = LiveWifi::from_link(wlan_exists, None, false, read_mac(ifname), host_country());
        let resolv_conf = restore.resolv_conf.clone();
        let uplink_state = restore.uplink_state.clone();
        let sock_path = format!("{scratch_trimmed}/{CTL_SOCK_NAME}");
        let radio: Box<dyn Radio> = Box::new(RealRadio {
            ifname: ifname.to_owned(),
            pdn_path,
            owner: start.owner,
            iradio_bearer: None,
            discovery,
            pdn_marker: None,
            resolv_marker: file_marker(&restore.resolv_conf),
            uplink_marker: file_marker(&restore.uplink_state),
            retry_routes: !routes_ok,
            retry_files: !files_ok,
            installed,
            next_pdn_check: Instant::now() + PDN_CHECK_PERIOD,
            restore,
            supplicant,
            sink: sink.clone(),
            root_parent: root_parent.filter(|p| !p.is_empty()).map(str::to_owned),
            extra_dns,
            wifi_ipv6: WifiIpv6Route::default(),
            lease: None,
            acquiring: None,
            plan,
            torn_down: false,
        });
        let (control, pdn_only) = match WifiControl::start(&sock_path, radio, initial, Vec::new()) {
            Ok(c) => {
                sink.forward_to(&c.ctl);
                logi!("ikernel: wifi control: listening on {} (power, scan, join, leave, 802.11 events)", sock_path);
                (Some(c), None)
            }
            Err((e, radio)) => {
                // The Wi-Fi command socket is optional; a late native PDN still needs
                // its sole plan publisher. Never pass a resolver file back to baseband.
                loge!("ikernel: wifi control: cannot listen on {}: {}; using cellular-only replanner", sock_path, e);
                match PdnOnly::start(radio) {
                    Ok(poller) => (None, Some(poller)),
                    Err(e) => {
                        // Dropping the unstarted RealRadio restores its partial setup.
                        loge!("ikernel: net uplink: cannot start cellular replanner: {e}; no uplink published");
                        return None;
                    }
                }
            }
        };

        let awdl = control.as_ref().and_then(|control| {
            let mut mac = read_mac(ifname)?;
            mac[0] = (mac[0] | 2) & !1;
            mac[5] ^= 1;
            let ctl = control.ctl.clone();
            let state = move || {
                let live = ctl.live.lock().unwrap_or_else(PoisonError::into_inner);
                (live.powered, awdl_infra(&live))
            };
            match AwdlLink::start(
                ifname,
                scratch_trimmed,
                mac,
                host_country(),
                state,
                control.ctl.coex.clone(),
                s24_ultra,
            ) {
                Ok(link) => {
                    if let Some(link) = &link {
                        let _ = control.ctl.awdl_wake.set(link.wake.clone());
                        awdl_link::wake(link.wake.as_raw_fd());
                    }
                    link
                }
                Err(error) => {
                    loge!("ikernel: native awdl unavailable: {error}");
                    None
                }
            }
        });

        Some(Self { resolv_conf, uplink_state, control, awdl, pdn_only, stopped: AtomicBool::new(false) })
    }

    /// The live Wi-Fi state iOS sees (power, link, network, address).
    pub fn live(&self) -> Option<LiveWifi> {
        self.control.as_ref().map(|c| c.ctl.live_snapshot())
    }

    pub(super) fn radio_coex(&self) -> Option<Arc<RadioCoex>> {
        self.awdl.as_ref()?;
        self.control.as_ref().map(|control| control.ctl.coex.clone())
    }

    pub fn resolv_conf_path(&self) -> &str {
        &self.resolv_conf
    }

    pub fn uplink_state_path(&self) -> &str {
        &self.uplink_state
    }

    /// A handle `cell_link.rs` tells when the session's own cellular bearer comes up, including with only the cellular replanner.
    pub fn cell_notifier(&self) -> Option<CellNotifier> {
        self.control
            .as_ref()
            .map(|c| CellNotifier(CellNotifyTarget::Wifi(Arc::downgrade(&c.ctl))))
            .or_else(|| self.pdn_only.as_ref().map(PdnOnly::notifier))
    }

    /// Replans through legacy discovery only if IRadio failed before owning a live bearer.
    pub(super) fn iradio_start_failed(&self) {
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        if let Some(control) = &self.control {
            if !control.ctl.stop.load(Ordering::Acquire) {
                control.ctl.enqueue(Cmd::IRadioStartFailed);
            }
        } else if let Some(poller) = &self.pdn_only {
            poller.iradio_start_failed();
        }
    }

    /// Cleanly restores every route, `ip rule`, power-save setting, sysctl, and supplicant handle so One UI
    /// resumes Wi-Fi and Cellular seamlessly. Idempotent.
    pub fn stop(&mut self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        drop(self.awdl.take());
        // The control first: its worker owns the radio while it runs (and may be in a scan or a DHCP exchange).
        if let Some(control) = self.control.take() {
            control.stop().teardown();
        }
        if let Some(poller) = self.pdn_only.take() {
            poller.stop();
        }
        logi!("ikernel: net uplink: restored host routes, sysctls, and Wi-Fi state");
    }
}

impl Drop for NetUplink {
    fn drop(&mut self) {
        self.stop();
    }
}

fn log_uplink_summary(info: &UplinkInfo, wlan_exists: bool, ps: &PsOutcome, sysctl_tuned: bool, rtpm: &str) {
    let wifi = match &info.wifi {
        Some(w) => format!(
            "{} {}/{} gw={} ssid_len={}",
            w.ifname,
            w.ip,
            w.prefix,
            w.gateway.map_or_else(|| "direct".into(), |g| g.to_string()),
            w.ssid.as_ref().map_or(0, Vec::len)
        ),
        None if wlan_exists => "idle (iOS controlled)".into(),
        None => "down".into(),
    };
    let cell = match &info.cell {
        Some(c) => format!(
            "{} {}/{} gw={}",
            c.ifname,
            c.ip,
            c.prefix,
            c.gateway.map_or_else(|| "direct".into(), |g| g.to_string())
        ),
        None => "down".into(),
    };
    let dns: Vec<String> = info.dns.iter().map(ToString::to_string).collect();
    logi!(
        "ikernel: net uplink: primary={} wifi=[{}] cell=[{}] dns=[{}] ps_off={} tcp_tuned={} rtpm={}",
        info.primary_ifname.as_deref().unwrap_or("none"),
        wifi,
        cell,
        dns.join(","),
        ps.describe(),
        if sysctl_tuned { "yes" } else { "no" },
        rtpm,
    );
}

/// What the 802.11 power-save change came to (`ps_off=` in the summary line).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PsOutcome {
    /// Power save is off now (it was, or our set worked).
    pub off: bool,
    /// The driver's state before (`NL80211_PS_*`), `None` when the get failed.
    pub before: Option<u32>,
    /// The set's error (negative errno) when it failed; 0 when no set was needed or it worked.
    pub set_err: i32,
    /// The set worked only on the second try (after the link settled).
    pub retried: bool,
}

impl PsOutcome {
    pub fn describe(&self) -> String {
        if self.off {
            return if self.retried { "yes(retry)".into() } else { "yes".into() };
        }
        format!(
            "no(get={} set_errno={})",
            self.before.map_or_else(|| "failed".into(), |s| s.to_string()),
            -self.set_err
        )
    }
}

/// Turns 802.11 power save off on `ifname`, saving the previous state for the restore.
/// When `retry_on_busy` is true (right after iOS joins a network), a transient EBUSY/EAGAIN/ETIMEDOUT is retried
/// once after the driver's post-connect bookkeeping settles; the outcome names any errno on failure.
fn disable_power_save(ifname: &str, restore: &mut RestorePlan, retry_on_busy: bool) -> PsOutcome {
    let mut out = PsOutcome::default();
    let Some(ifindex) = ifindex_of(ifname) else {
        out.set_err = -libc::ENODEV;
        return out;
    };
    out.before = nl80211_get_power_save(ifindex);
    if out.before == Some(NL80211_PS_DISABLED) {
        out.off = true;
        return out;
    }
    let mut rc = nl80211_set_power_save(ifindex, NL80211_PS_DISABLED);
    if retry_on_busy && matches!(rc, Err(e) if e == -libc::EBUSY || e == -libc::EAGAIN || e == -libc::ETIMEDOUT) {
        std::thread::park_timeout(Duration::from_millis(300));
        rc = nl80211_set_power_save(ifindex, NL80211_PS_DISABLED);
        out.retried = rc.is_ok();
    }
    match rc {
        Ok(()) => {
            out.off = true;
            if restore.saved_ps.is_none() {
                restore.saved_ps = Some((ifname.to_owned(), out.before.unwrap_or(NL80211_PS_ENABLED)));
            }
        }
        Err(e) => out.set_err = e,
    }
    out
}

/// Acquires an IPv4 lease via RFC 2131 DHCPv4 on `ifname` after iOS joins a Wi-Fi network and returns the configured
/// Wi-Fi link. Never reuses Android snapshots or `dhcp.wlan0.*` properties.
fn acquire_wifi_link(
    ifname: &str,
    joined_ssid: &[u8],
    joined_bssid: Option<[u8; 6]>,
    supplicant: Option<&Supplicant>,
    restore: &mut RestorePlan,
    timer: &mut Option<LeaseTimer>,
    wait: &LeaseWait,
) -> Option<InterfaceLink> {
    let mut dhcp_dns: Vec<Ipv4Addr> = Vec::new();
    let mut cur_ip = query_iface_ipv4(ifname);
    let mut cur_gw = query_iface_gateway(ifname);

    if cur_ip.is_none() || cur_gw.is_none() {
        if let Some(mac) = read_mac(ifname) {
            let requested = cur_ip.map(|(ip, _, _)| ip);
            if let Some(lease) = run_dhcpv4(ifname, mac, requested, Duration::from_secs(6), wait) {
                if wait.cancelled() {
                    return None;
                }
                let prefix = netmask_to_prefix(lease.netmask);
                if cur_ip.map(|(ip, _, pfx)| (ip, pfx)) != Some((lease.ip, prefix)) {
                    if !assign_ipv4(ifname, lease.ip, prefix) {
                        return None;
                    }
                    restore.assigned_wlan_ip = Some((ifname.to_owned(), lease.ip, prefix));
                }
                *timer = LeaseTimer::from_ack(&lease, Instant::now());
                cur_ip = Some((lease.ip, lease.netmask, prefix));
                if let Some(gw) = lease.router {
                    cur_gw = Some(gw);
                }
                dhcp_dns.extend(lease.dns);
            }
        }
    }

    if wait.cancelled() {
        return None;
    }
    let (ip, netmask, prefix) = cur_ip?;
    let nl_info = ifindex_of(ifname).map(nl80211_get_link_info).unwrap_or_default();
    let sup_poll = supplicant.and_then(|s| s.status(4).ok()).map(|st| st.poll);
    let sup_freq = supplicant.map(Supplicant::frequency).filter(|&f| f > 0);
    let ssid = nl_info.ssid.or_else(|| (!joined_ssid.is_empty()).then(|| joined_ssid.to_owned()));
    let bssid = nl_info.bssid.or(joined_bssid);
    let freq_mhz =
        nl_info.freq_mhz.or_else(|| sup_poll.map(|p| p[4]).filter(|&f| f > 0).map(|f| f as u32)).or(sup_freq);
    let rssi_dbm = nl_info.rssi_dbm.or_else(|| sup_poll.map(|p| p[1]).filter(|&r| r < 0 && r > -127));
    let rate_mbps = nl_info.rate_mbps.or_else(|| sup_poll.map(|p| p[2].max(p[3])).filter(|&r| r > 0).map(|r| r as u32));
    Some(InterfaceLink {
        ifname: ifname.to_owned(),
        ip,
        prefix,
        netmask,
        gateway: cur_gw,
        mac: read_mac(ifname),
        mtu: read_mtu(ifname).unwrap_or(1500),
        dns: dhcp_dns,
        ssid,
        bssid,
        freq_mhz,
        rssi_dbm,
        rate_mbps,
    })
}

/// Writes `<scratch>/resolv.conf`, `<scratch>/uplink.state` and `<root_parent>/network-v4` for `plan`; returns the
/// matching [`UplinkInfo`].
fn write_plan_files(plan: &RoutePlan, restore: &mut RestorePlan, root_parent: Option<&str>) -> (UplinkInfo, bool) {
    let mut ok = true;
    let info = UplinkInfo {
        wifi: plan.wifi.clone(),
        cell: plan.cell.clone(),
        primary_ifname: plan.primary_ifname.clone(),
        dns: plan.dns.clone(),
        resolv_conf: restore.resolv_conf.clone(),
        uplink_state: restore.uplink_state.clone(),
    };
    if let Err(e) = write_atomic(&info.resolv_conf, format_resolv_conf(&info.dns).as_bytes()) {
        ok = false;
        loge!("ikernel: net uplink: failed writing {}: {}", info.resolv_conf, e);
    }
    if let Err(e) = write_atomic(&info.uplink_state, format_uplink_state(&info).as_bytes()) {
        ok = false;
        loge!("ikernel: net uplink: failed writing {}: {}", info.uplink_state, e);
    }
    if let Some(parent) = root_parent.filter(|p| !p.is_empty()) {
        let net_v4_path = format!("{}/network-v4", parent.trim_end_matches('/'));
        let blob = encode_network_v4(plan);
        if blob.is_empty() {
            if restore.wrote_network_v4.is_some() {
                match std::fs::remove_file(&net_v4_path) {
                    Ok(()) => restore.wrote_network_v4 = None,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => restore.wrote_network_v4 = None,
                    Err(e) => {
                        ok = false;
                        loge!("ikernel: net uplink: could not unlink network-v4: {e}");
                    }
                }
            }
        } else {
            match write_atomic(&net_v4_path, &blob) {
                Ok(()) => restore.wrote_network_v4 = Some(net_v4_path),
                Err(e) => {
                    ok = false;
                    loge!("ikernel: net uplink: failed writing network-v4: {e}");
                }
            }
        }
    }
    if ok {
        // Record what we actually wrote, not what DHCP/QMI desired. Do not log addresses,
        // network identities, or lookup names. This does not imply a successful guest lookup.
        let primary = if plan.wifi.is_some() {
            "wifi"
        } else if plan.cell.is_some() {
            "cellular"
        } else {
            "none"
        };
        logi!("ikernel: net uplink: published primary={primary} nameservers={}", info.dns.len());
    }
    (info, ok)
}

/// The regulatory country iOS is told (APPLE80211_IOC_COUNTRY_CODE): the vendor's Wi-Fi country property, else US.
fn host_country() -> [u8; 2] {
    for prop in ["ro.boot.wificountrycode", "persist.vendor.wifi.country_code", "gsm.operator.iso-country"] {
        if let Some(v) = getprop(prop) {
            let b = v.trim().as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1].is_ascii_alphabetic() {
                return [b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase()];
            }
        }
    }
    *b"US"
}

// ---------------------------------------------------------------- pure parsers & planners

fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let parts: Vec<&str> = text.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

fn is_usable_dns(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !ip.is_broadcast()
}

/// Selects the active routing and DNS plan from live Wi-Fi and Cellular interface snapshots.
/// Wi-Fi is preferred when up; Cellular stays active as metric-200 failover or becomes primary when Wi-Fi is down.
pub fn build_route_plan(wifi: Option<InterfaceLink>, cell: Option<InterfaceLink>, extra_dns: &[Ipv4Addr]) -> RoutePlan {
    let primary_ifname = wifi.as_ref().map(|w| w.ifname.clone()).or_else(|| cell.as_ref().map(|c| c.ifname.clone()));

    let mut dns: Vec<Ipv4Addr> = Vec::new();
    let mut push_unique = |ip: Ipv4Addr| {
        if is_usable_dns(ip) && !dns.contains(&ip) && dns.len() < 4 {
            dns.push(ip);
        }
    };
    if let Some(w) = &wifi {
        for &ip in &w.dns {
            push_unique(ip);
        }
    } else if let Some(c) = &cell {
        for &ip in &c.dns {
            push_unique(ip);
        }
        // These are Android cellular properties captured at takeover. They
        // must not receive queries for the Wi-Fi LAN or outlive the link.
        for &ip in extra_dns {
            push_unique(ip);
        }
    }

    RoutePlan { wifi, cell, primary_ifname, dns }
}

/// Renders standard `resolv.conf` contents from the selected DNS servers.
pub fn format_resolv_conf(dns: &[Ipv4Addr]) -> String {
    let mut out = String::from("# Generated by OneiOS ikernel net_uplink\n");
    // Leave an explicit, empty takeover file while offline. No inferred
    // resolver from a router address, stale secondary link or public list.
    for ip in dns {
        out.push_str(&format!("nameserver {ip}\n"));
    }
    out
}

/// Renders `<scratch>/uplink.state` so `ikernel` (`bsd_if.rs`, `bsd_net.rs`) and diagnostics can read the
/// live Wi-Fi and Cellular uplink parameters cleanly.
pub fn format_uplink_state(info: &UplinkInfo) -> String {
    let mut s = String::new();
    if let Some(primary) = &info.primary_ifname {
        s.push_str(&format!("primary={primary}\n"));
    }
    if let Some(w) = &info.wifi {
        s.push_str(&format!("wifi_ifname={}\n", w.ifname));
        s.push_str(&format!("wifi_ip={}\n", w.ip));
        s.push_str(&format!("wifi_mask={}\n", w.netmask));
        s.push_str(&format!("wifi_prefix={}\n", w.prefix));
        s.push_str(&format!("wifi_mtu={}\n", w.mtu));
        if let Some(gw) = w.gateway {
            s.push_str(&format!("wifi_gateway={gw}\n"));
        }
        if let Some(ssid) = &w.ssid {
            // Keep simple names readable by older guests. Never put arbitrary octets or
            // record delimiters in this line-oriented fallback file.
            if let Some(name) = std::str::from_utf8(ssid)
                .ok()
                .filter(|name| name.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_')))
            {
                s.push_str(&format!("wifi_ssid={name}\n"));
            } else {
                use std::fmt::Write;
                s.push_str("wifi_ssid_hex=");
                for b in ssid {
                    write!(s, "{b:02x}").unwrap();
                }
                s.push('\n');
            }
        }
        if let Some(bssid) = w.bssid {
            s.push_str(&format!(
                "wifi_bssid={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n",
                bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]
            ));
        }
        if let Some(freq) = w.freq_mhz {
            s.push_str(&format!("wifi_freq_mhz={freq}\n"));
        }
        if let Some(rssi) = w.rssi_dbm {
            s.push_str(&format!("wifi_rssi={rssi}\n"));
        }
        if let Some(rate) = w.rate_mbps {
            s.push_str(&format!("wifi_rate_mbps={rate}\n"));
        }
    }
    if let Some(c) = &info.cell {
        s.push_str(&format!("cell_ifname={}\n", c.ifname));
        s.push_str(&format!("cell_ip={}\n", c.ip));
        s.push_str(&format!("cell_mask={}\n", c.netmask));
        s.push_str(&format!("cell_prefix={}\n", c.prefix));
        s.push_str(&format!("cell_mtu={}\n", c.mtu));
        if let Some(gw) = c.gateway {
            s.push_str(&format!("cell_gateway={gw}\n"));
        }
    }
    for (i, ip) in info.dns.iter().enumerate() {
        s.push_str(&format!("dns{}={ip}\n", i + 1));
    }
    s
}

/// Encodes `network-v4` records (`[addr, mask, gateway, has_default]` as 4x big-endian/network-order `u32`, matching
/// `runtime/ikernel/src/bsd_if.rs`).
pub fn encode_network_v4(plan: &RoutePlan) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    for link in [plan.wifi.as_ref(), plan.cell.as_ref()].into_iter().flatten() {
        out.extend_from_slice(&link.ip.octets());
        out.extend_from_slice(&link.netmask.octets());
        out.extend_from_slice(&link.gateway.unwrap_or(Ipv4Addr::UNSPECIFIED).octets());
        out.extend_from_slice(&1u32.to_be_bytes());
    }
    out
}

/// Computes the network address (`ip & mask`) for connected subnet routing.
pub fn subnet_network(ip: Ipv4Addr, netmask: Ipv4Addr) -> Ipv4Addr {
    let a = u32::from(ip) & u32::from(netmask);
    Ipv4Addr::from(a)
}

pub fn prefix_to_netmask(prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        Ipv4Addr::UNSPECIFIED
    } else if prefix >= 32 {
        Ipv4Addr::BROADCAST
    } else {
        Ipv4Addr::from(!0u32 << (32 - prefix))
    }
}

pub fn netmask_to_prefix(mask: Ipv4Addr) -> u8 {
    u32::from(mask).leading_ones() as u8
}

fn cell_route_command(c: &InterfaceLink, standby: bool) -> Vec<String> {
    let metric = if standby { CELL_ROUTE_METRIC } else { WIFI_ROUTE_METRIC };
    let mut def = vec!["-4".into(), "route".into(), "replace".into(), "default".into()];
    if let Some(gw) = c.gateway {
        def.push("via".into());
        def.push(gw.to_string());
    }
    def.extend([
        "dev".into(),
        c.ifname.clone(),
        "src".into(),
        c.ip.to_string(),
        "metric".into(),
        metric.to_string(),
        "table".into(),
        TABLE_IKERNEL.to_string(),
    ]);
    def
}

/// Produces the exact `ip` invocations to install policy routing for `plan` into [`TABLE_IKERNEL`].
pub fn plan_ip_commands(plan: &RoutePlan) -> Vec<Vec<String>> {
    let table = TABLE_IKERNEL.to_string();
    let pref = RULE_PRIORITY.to_string();
    let mut cmds: Vec<Vec<String>> = Vec::new();
    cmds.push(vec!["-4".into(), "route".into(), "flush".into(), "table".into(), table.clone()]);

    if let Some(w) = &plan.wifi {
        if w.prefix > 0 && w.prefix < 32 {
            let net = subnet_network(w.ip, w.netmask);
            cmds.push(vec![
                "-4".into(),
                "route".into(),
                "replace".into(),
                format!("{net}/{}", w.prefix),
                "dev".into(),
                w.ifname.clone(),
                "proto".into(),
                "kernel".into(),
                "scope".into(),
                "link".into(),
                "src".into(),
                w.ip.to_string(),
                "table".into(),
                table.clone(),
            ]);
        }
        // Route IPv4 multicast (mDNS 224.0.0.251:5353, SSDP, AirPlay/RAOP discovery) on-link out wlan0 so
        // multicast packets never hit a gatewayed default route or fail policy lookup in table 208.
        cmds.push(vec![
            "-4".into(),
            "route".into(),
            "replace".into(),
            "224.0.0.0/4".into(),
            "dev".into(),
            w.ifname.clone(),
            "scope".into(),
            "link".into(),
            "src".into(),
            w.ip.to_string(),
            "metric".into(),
            WIFI_ROUTE_METRIC.to_string(),
            "table".into(),
            table.clone(),
        ]);
        let mut def = vec!["-4".into(), "route".into(), "replace".into(), "default".into()];
        if let Some(gw) = w.gateway {
            def.push("via".into());
            def.push(gw.to_string());
        }
        def.extend([
            "dev".into(),
            w.ifname.clone(),
            "src".into(),
            w.ip.to_string(),
            "metric".into(),
            WIFI_ROUTE_METRIC.to_string(),
            "table".into(),
            table.clone(),
        ]);
        cmds.push(def);
    }

    if let Some(c) = &plan.cell {
        cmds.push(cell_route_command(c, plan.wifi.is_some()));
    }

    if plan.wifi.is_some() || plan.cell.is_some() {
        // Remove any stale rule with our exact selector before adding ours.
        cmds.push(vec![
            "-4".into(),
            "rule".into(),
            "del".into(),
            "from".into(),
            "all".into(),
            "lookup".into(),
            table.clone(),
            "pref".into(),
            pref.clone(),
        ]);
        cmds.push(vec![
            "-4".into(),
            "rule".into(),
            "add".into(),
            "from".into(),
            "all".into(),
            "lookup".into(),
            table,
            "pref".into(),
            pref,
        ]);
    }

    cmds
}

/// Produces the exact `ip -6` invocations to route IPv6 link-local (`fe80::/64`), multicast (`ff00::/8`,
/// including Bonjour/mDNS `ff02::fb:5353`), and any learned global Wi-Fi IPv6 prefixes/default route out the active
/// Wi-Fi interface in [`TABLE_IKERNEL`] above Android `netd`'s rules. Returns an empty list while Wi-Fi is
/// idle/unassociated.
pub fn plan_ip6_commands(plan: &RoutePlan) -> Vec<Vec<String>> {
    plan_ip6_commands_with_routes(plan, None)
}

/// Like [`plan_ip6_commands`], additionally installing any global/ULA IPv6 on-link prefixes and default route
/// learned on `wlan0` into [`TABLE_IKERNEL`] so global IPv6 matches IPv4 policy routing instead of falling through
/// to Android `netd`'s tables.
pub fn plan_ip6_commands_with_routes(plan: &RoutePlan, ipv6: Option<&WifiIpv6Route>) -> Vec<Vec<String>> {
    let Some(w) = &plan.wifi else {
        return Vec::new();
    };
    let table = TABLE_IKERNEL.to_string();
    let pref = RULE_PRIORITY.to_string();
    let mut cmds = vec![
        vec!["-6".into(), "route".into(), "flush".into(), "table".into(), table.clone()],
        vec![
            "-6".into(),
            "route".into(),
            "replace".into(),
            "fe80::/64".into(),
            "dev".into(),
            w.ifname.clone(),
            "proto".into(),
            "kernel".into(),
            "metric".into(),
            "256".into(),
            "table".into(),
            table.clone(),
        ],
        vec![
            "-6".into(),
            "route".into(),
            "replace".into(),
            "ff00::/8".into(),
            "dev".into(),
            w.ifname.clone(),
            "metric".into(),
            "256".into(),
            "table".into(),
            table.clone(),
        ],
    ];
    if let Some(v6) = ipv6 {
        for &(net, prefix) in &v6.prefixes {
            cmds.push(vec![
                "-6".into(),
                "route".into(),
                "replace".into(),
                format!("{net}/{prefix}"),
                "dev".into(),
                w.ifname.clone(),
                "proto".into(),
                "kernel".into(),
                "metric".into(),
                "256".into(),
                "table".into(),
                table.clone(),
            ]);
        }
        if v6.has_default {
            let mut def = vec!["-6".into(), "route".into(), "replace".into(), "default".into()];
            if let Some(gw) = v6.gateway {
                def.push("via".into());
                def.push(gw.to_string());
            }
            def.extend([
                "dev".into(),
                w.ifname.clone(),
                "metric".into(),
                WIFI_ROUTE_METRIC.to_string(),
                "table".into(),
                table.clone(),
            ]);
            cmds.push(def);
        }
    }
    cmds.push(vec![
        "-6".into(),
        "rule".into(),
        "del".into(),
        "from".into(),
        "all".into(),
        "lookup".into(),
        table.clone(),
        "pref".into(),
        pref.clone(),
    ]);
    cmds.push(vec![
        "-6".into(),
        "rule".into(),
        "add".into(),
        "from".into(),
        "all".into(),
        "lookup".into(),
        table,
        "pref".into(),
        pref,
    ]);
    cmds
}

/// Parses `ip -6 route show table all dev <ifname>` output for global/ULA on-link prefixes and the default route,
/// skipping link-local/multicast/special entries and our own [`TABLE_IKERNEL`] table so expired RAs never loop back.
pub fn parse_ip6_routes(output: &str, ifname: &str) -> WifiIpv6Route {
    let mut out = WifiIpv6Route::default();
    let own_table = TABLE_IKERNEL.to_string();
    for line in output.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(&first) = words.first() else { continue };
        if matches!(
            first,
            "local"
                | "broadcast"
                | "anycast"
                | "multicast"
                | "unreachable"
                | "blackhole"
                | "prohibit"
                | "throw"
                | "nat"
        ) {
            continue;
        }
        if let Some(tbl) = words.iter().position(|&w| w == "table").and_then(|i| words.get(i + 1)) {
            if *tbl == own_table || *tbl == "local" {
                continue;
            }
        }
        let dev_matches =
            words.iter().position(|&w| w == "dev").and_then(|i| words.get(i + 1)).is_none_or(|&d| d == ifname);
        if !dev_matches {
            continue;
        }
        if first == "default" || first == "::/0" {
            out.has_default = true;
            if out.gateway.is_none() {
                if let Some(gw) = words.iter().position(|&w| w == "via").and_then(|i| words.get(i + 1)) {
                    if let Ok(ip) = gw.parse::<Ipv6Addr>() {
                        if !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() {
                            out.gateway = Some(ip);
                        }
                    }
                }
            }
            continue;
        }
        if let Some((addr_str, prefix_str)) = first.split_once('/') {
            if let (Ok(ip), Ok(prefix)) = (addr_str.parse::<Ipv6Addr>(), prefix_str.parse::<u8>()) {
                if (1..=128).contains(&prefix)
                    && !ip.is_unspecified()
                    && !ip.is_loopback()
                    && !ip.is_multicast()
                    && !ip.is_unicast_link_local()
                    && ip.to_ipv4_mapped().is_none()
                    && !out.prefixes.contains(&(ip, prefix))
                {
                    out.prefixes.push((ip, prefix));
                }
            }
        }
    }
    out
}

/// Produces the exact `ip` cleanup commands to undo [`plan_ip_commands`], [`plan_ip6_commands`], and any DHCP address
/// we added.
pub fn plan_cleanup_commands(restore: &RestorePlan) -> Vec<Vec<String>> {
    let table = TABLE_IKERNEL.to_string();
    let pref = RULE_PRIORITY.to_string();
    let mut cmds = Vec::new();
    if restore.installed_rule_v4 {
        cmds.push(vec![
            "-4".into(),
            "rule".into(),
            "del".into(),
            "from".into(),
            "all".into(),
            "lookup".into(),
            table.clone(),
            "pref".into(),
            pref.clone(),
        ]);
        cmds.push(vec!["-4".into(), "route".into(), "flush".into(), "table".into(), table.clone()]);
    }
    if restore.installed_rule_v6 {
        cmds.push(vec![
            "-6".into(),
            "rule".into(),
            "del".into(),
            "from".into(),
            "all".into(),
            "lookup".into(),
            table.clone(),
            "pref".into(),
            pref,
        ]);
        cmds.push(vec!["-6".into(), "route".into(), "flush".into(), "table".into(), table]);
    }
    if let Some((ref dev, ip, prefix)) = restore.assigned_wlan_ip {
        cmds.push(vec!["-4".into(), "addr".into(), "del".into(), format!("{ip}/{prefix}"), "dev".into(), dev.clone()]);
    }
    cmds
}

/// Parses the IPv4 default gateway for `ifname` from `ip -4 route show table all dev <ifname>` output.
pub fn parse_ip_route_gateway(output: &str, ifname: &str) -> Option<Ipv4Addr> {
    for line in output.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.first().copied() != Some("default") {
            continue;
        }
        let dev_matches =
            words.iter().position(|&w| w == "dev").and_then(|i| words.get(i + 1)).is_none_or(|&d| d == ifname);
        if !dev_matches {
            continue;
        }
        if let Some(gw) = words.iter().position(|&w| w == "via").and_then(|i| words.get(i + 1)) {
            if let Ok(ip) = gw.parse::<Ipv4Addr>() {
                if !ip.is_unspecified() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// Ensures a `tcp_rmem` / `tcp_wmem` `"min default max"` triplet has `max >= min_max_bytes` without lowering any
/// existing value. Returns `None` if already >= `min_max_bytes` or unparseable.
pub fn tune_tcp_mem_triplet(text: &str, min_max_bytes: u64) -> Option<String> {
    let nums: Vec<u64> = text.split_whitespace().filter_map(|w| w.parse::<u64>().ok()).collect();
    if nums.len() != 3 || nums[2] >= min_max_bytes {
        return None;
    }
    let default_val = nums[1].max(262_144).min(min_max_bytes);
    Some(format!("{} {} {}\n", nums[0], default_val, min_max_bytes))
}

/// Restores saved sysctl values in reverse order using the provided writer.
pub fn restore_sysctls_with(saved: &[(String, String)], mut write_fn: impl FnMut(&str, &str)) {
    for (path, orig) in saved.iter().rev() {
        write_fn(path, orig);
    }
}

// ---------------------------------------------------------------- built-in RFC 2131 DHCPv4 codec

/// Parsed DHCPv4 lease from an OFFER or ACK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpLease {
    pub msg_type: u8,
    pub xid: u32,
    pub ip: Ipv4Addr,
    pub server_id: Option<Ipv4Addr>,
    pub lifetime: Option<u32>,
    pub renewal: Option<u32>,
    pub rebinding: Option<u32>,
    pub netmask: Ipv4Addr,
    pub router: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

/// A joined network without an address has no lease to expire. Retry on the
/// existing radio worker's deadline, independently of T1/T2 and association.
#[derive(Clone, Copy, Debug)]
struct AcquireRetry {
    at: Instant,
    delay: Duration,
}

impl AcquireRetry {
    fn failed(previous: Option<Self>, now: Instant) -> Self {
        let delay = previous.map_or(Duration::from_millis(500), |p| (p.delay * 2).min(Duration::from_secs(15)));
        Self { at: now + delay, delay }
    }
}

#[derive(Clone, Copy, Debug)]
struct LeaseTimer {
    server: Option<Ipv4Addr>,
    next: Instant,
    rebind: Instant,
    expires: Instant,
}

impl LeaseTimer {
    fn from_ack(ack: &DhcpLease, now: Instant) -> Option<Self> {
        let secs = ack.lifetime?;
        if secs == u32::MAX || secs == 0 {
            return None;
        }
        let lifetime = Duration::from_secs(u64::from(secs));
        let (t1, t2) = match (ack.renewal, ack.rebinding) {
            (Some(a), Some(b)) if 0 < a && a < b && b < secs => {
                (Duration::from_secs(a.into()), Duration::from_secs(b.into()))
            }
            (Some(a), None) if a > 0 && Duration::from_secs(a.into()) < lifetime * 7 / 8 => {
                (Duration::from_secs(a.into()), lifetime * 7 / 8)
            }
            (None, Some(b)) if b > secs / 2 && b < secs => (lifetime / 2, Duration::from_secs(b.into())),
            _ => (lifetime / 2, lifetime * 7 / 8),
        };
        logi!("ikernel: wifi control: DHCP lease {}s, renew {}s, rebind {}s", secs, t1.as_secs(), t2.as_secs());
        Some(Self { server: ack.server_id, next: now + t1, rebind: now + t2, expires: now + lifetime })
    }

    fn retry(&mut self, sent: Instant) {
        let boundary = if sent < self.rebind { self.rebind } else { self.expires };
        self.next = boundary.min(sent + (boundary.saturating_duration_since(sent) / 2).max(Duration::from_secs(60)));
    }
}

fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, remainder) = data.as_chunks::<2>();
    for &chunk in chunks {
        sum += u32::from(u16::from_be_bytes(chunk));
    }
    if let Some(&last) = remainder.first() {
        sum += u32::from(last) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds an Ethernet + IPv4 + UDP (68 -> 67) DHCPv4 DISCOVER or REQUEST frame with the BOOTP BROADCAST flag set.
pub fn dhcp_build_frame(
    mac: [u8; 6],
    xid: u32,
    msg_type: u8,
    requested_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
) -> Vec<u8> {
    dhcp_build_frame_flags(mac, xid, msg_type, requested_ip, server_id, true)
}

/// Builds an Ethernet + IPv4 + UDP (68 -> 67) DHCPv4 DISCOVER or REQUEST frame.
/// Unicast (`broadcast = false`, BOOTP flags `0x0000`) lets APs deliver OFFER/ACK as 802.11-ACKed PTK/CCMP unicast
/// frames directly to `mac` (avoiding GTK/TKIP broadcast drops on mixed WPA/WPA2 routers), while `broadcast = true`
/// (`0x8000`) covers legacy servers that require broadcast replies.
fn dhcp_build_frame_flags(
    mac: [u8; 6],
    xid: u32,
    msg_type: u8,
    requested_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
    broadcast: bool,
) -> Vec<u8> {
    let mut bootp = vec![0u8; 240];
    bootp[0] = 1; // BOOTREQUEST
    bootp[1] = 1; // Ethernet
    bootp[2] = 6; // HLEN
    bootp[4..8].copy_from_slice(&xid.to_be_bytes());
    let flags: u16 = if broadcast { 0x8000 } else { 0x0000 };
    bootp[10..12].copy_from_slice(&flags.to_be_bytes());
    bootp[28..34].copy_from_slice(&mac);
    bootp[236..240].copy_from_slice(&DHCP_MAGIC);
    // Option 53: DHCP Message Type
    bootp.extend_from_slice(&[53, 1, msg_type]);
    // Option 61: Client Identifier (type 1 + MAC)
    bootp.extend_from_slice(&[61, 7, 1]);
    bootp.extend_from_slice(&mac);
    if let Some(ip) = requested_ip {
        bootp.extend_from_slice(&[50, 4]);
        bootp.extend_from_slice(&ip.octets());
    }
    if let Some(sid) = server_id {
        bootp.extend_from_slice(&[54, 4]);
        bootp.extend_from_slice(&sid.octets());
    }
    // Include lease lifetime, renewal time (T1) and rebinding time (T2).
    bootp.extend_from_slice(&[55, 7, 1, 3, 6, 26, 51, 58, 59]);
    bootp.push(255); // End
    if bootp.len() < 300 {
        bootp.resize(300, 0);
    }

    let udp_len = (8 + bootp.len()) as u16;
    let ip_len = 20 + udp_len;
    let mut frame = Vec::with_capacity(14 + usize::from(ip_len));
    frame.extend_from_slice(&[0xff; 6]); // Broadcast dst MAC
    frame.extend_from_slice(&mac);
    frame.extend_from_slice(&ETH_P_IP.to_be_bytes());
    // IPv4 header
    let ip_off = frame.len();
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&ip_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 64, 17, 0x00, 0x00]);
    frame.extend_from_slice(&[0, 0, 0, 0]);
    frame.extend_from_slice(&[255, 255, 255, 255]);
    let csum = ip_checksum(&frame[ip_off..ip_off + 20]);
    frame[ip_off + 10..ip_off + 12].copy_from_slice(&csum.to_be_bytes());
    // UDP header (68 -> 67, checksum 0 allowed for IPv4 UDP)
    frame.extend_from_slice(&68u16.to_be_bytes());
    frame.extend_from_slice(&67u16.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&bootp);
    frame
}

/// Parses an Ethernet + IPv4 + UDP (67 -> 68) DHCPv4 reply matching `expected_xid` and `expected_mac`.
pub fn dhcp_parse_reply(frame: &[u8], expected_xid: u32, expected_mac: [u8; 6]) -> Option<DhcpLease> {
    if frame.len() < 14 + 20 + 8 + 240 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETH_P_IP {
        return None;
    }
    let ip = &frame[14..];
    if (ip[0] >> 4) != 4 || ip[9] != 17 {
        return None;
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if ihl < 20 || total_len < ihl + 8 + 240 || total_len > ip.len() {
        return None;
    }
    let udp = &ip[ihl..total_len];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    if src_port != 67 || dst_port != 68 {
        return None;
    }
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    parse_bootp(udp.get(8..udp_len)?, expected_xid, expected_mac)
}

fn parse_bootp(bootp: &[u8], expected_xid: u32, expected_mac: [u8; 6]) -> Option<DhcpLease> {
    if bootp.len() < 240 || bootp[0] != 2 || bootp[236..240] != DHCP_MAGIC {
        return None;
    }
    let xid = u32::from_be_bytes(bootp[4..8].try_into().ok()?);
    if xid != expected_xid || bootp[28..34] != expected_mac {
        return None;
    }
    let yiaddr = Ipv4Addr::new(bootp[16], bootp[17], bootp[18], bootp[19]);
    let (mut lifetime, mut renewal, mut rebinding) = (None, None, None);
    let mut msg_type = 0u8;
    let mut server_id = None;
    let mut netmask = Ipv4Addr::new(255, 255, 255, 0);
    let mut router = None;
    let mut dns = Vec::new();
    let mut i = 240;
    while i < bootp.len() {
        let opt = bootp[i];
        i += 1;
        if opt == 0 {
            continue;
        }
        if opt == 255 {
            break;
        }
        if i >= bootp.len() {
            return None;
        }
        let olen = usize::from(bootp[i]);
        i += 1;
        if i + olen > bootp.len() {
            return None;
        }
        let data = &bootp[i..i + olen];
        match opt {
            53 if olen == 1 => msg_type = data[0],
            51 => lifetime = Some(u32::from_be_bytes(data.try_into().ok()?)),
            58 => renewal = Some(u32::from_be_bytes(data.try_into().ok()?)),
            59 => rebinding = Some(u32::from_be_bytes(data.try_into().ok()?)),
            54 if olen == 4 => server_id = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
            1 if olen == 4 => netmask = Ipv4Addr::new(data[0], data[1], data[2], data[3]),
            3 if olen >= 4 => router = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
            6 if olen >= 4 => {
                dns.extend(data.as_chunks::<4>().0.iter().copied().map(Ipv4Addr::from));
            }
            _ => {}
        }
        i += olen;
    }
    if msg_type == 0 || (msg_type != DHCP_NAK && (yiaddr.is_unspecified() || lifetime == Some(0))) {
        return None;
    }
    // An incomplete ACK must not turn a finite lease into an untracked address.
    // An explicit 0xffffffff lifetime is the permanent-lease case.
    if msg_type == DHCP_ACK && (lifetime.is_none() || server_id.is_none()) {
        return None;
    }
    Some(DhcpLease { msg_type, xid, ip: yiaddr, server_id, lifetime, renewal, rebinding, netmask, router, dns })
}

// ---------------------------------------------------------------- host Linux/Android I/O

fn write_atomic(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

fn run_cmd_stdout(bin: &str, args: &[&str]) -> Option<String> {
    let out = super::supervisor::worker_command(bin)
        .env("PATH", "/system/bin:/vendor/bin:/sbin:/usr/sbin:/bin:/usr/bin")
        .args(args)
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

pub(super) fn run_ip(args: &[String]) -> bool {
    super::supervisor::worker_command("ip")
        .env("PATH", "/system/bin:/vendor/bin:/sbin:/usr/sbin:/bin:/usr/bin")
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn getprop(name: &str) -> Option<String> {
    let text = run_cmd_stdout("getprop", &[name])?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn getprop_ipv4(name: &str) -> Option<Ipv4Addr> {
    getprop(name)?.parse::<Ipv4Addr>().ok().filter(|ip| !ip.is_unspecified())
}

fn collect_android_dns_props(names: &[&str]) -> Vec<Ipv4Addr> {
    names.iter().filter_map(|n| getprop_ipv4(n)).collect()
}

/// Removes a prior session's modem DNS record before this session can publish its own.
fn clear_pdn_dns_state(scratch: &str) -> std::io::Result<()> {
    match std::fs::remove_file(format!("{}/{PDN_DNS_STATE_NAME}", scratch.trim_end_matches('/'))) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Modem observations, not proof that a route exists. Only an exact live bearer may use these DNS servers.
#[derive(Debug)]
struct PdnDns<'a> {
    ifname: &'a str,
    ip: Ipv4Addr,
    dns: Vec<Ipv4Addr>,
}

fn valid_netdev_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < libc::IFNAMSIZ
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        && name != "."
        && name != ".."
}

fn usable_cell_ip(ip: Ipv4Addr) -> bool {
    is_usable_dns(ip) && !ip.is_link_local() && ip.octets()[0] != 0
}

/// A malformed record is ignored as a whole; absent DNS fields are valid and provide no override.
fn parse_pdn_dns_state(text: &str) -> Option<PdnDns<'_>> {
    let mut recorded_ifname = None;
    let mut recorded_ip = None;
    let mut dns = Vec::new();
    let mut seen_dns1 = false;
    let mut seen_dns2 = false;

    for line in text.lines() {
        let (key, value) = line.split_once('=')?;
        if value.is_empty() {
            return None;
        }
        match key {
            "ifname" if recorded_ifname.is_none() => recorded_ifname = Some(value),
            "ipv4" if recorded_ip.is_none() => recorded_ip = Some(value.parse::<Ipv4Addr>().ok()?),
            "dns1" if !seen_dns1 => {
                seen_dns1 = true;
                dns.push(value.parse::<Ipv4Addr>().ok().filter(|ip| is_usable_dns(*ip))?);
            }
            "dns2" if !seen_dns2 => {
                seen_dns2 = true;
                dns.push(value.parse::<Ipv4Addr>().ok().filter(|ip| is_usable_dns(*ip))?);
            }
            _ => return None,
        }
    }

    Some(PdnDns {
        ifname: recorded_ifname.filter(|name| valid_netdev_name(name))?,
        ip: recorded_ip.filter(|ip| usable_cell_ip(*ip))?,
        dns,
    })
}

/// Legacy discovery is for sessions with no modem-owned record. A present, unreadable,
/// malformed or stale record must not select an unrelated PDN (e.g. IMS or the second SIM).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CellDiscovery {
    Legacy { dump_errno: Option<i32> },
    IRadio { matched: bool },
    BadRecord,
    AwaitingPdn,
    ReadFailed { errno: Option<i32> },
    WrongClass,
    PdnDump,
    PdnIoctl { dump_errno: Option<i32> },
    NoMatchingPdn { dump_errno: Option<i32>, probe_errno: Option<i32> },
}
impl CellDiscovery {
    fn modem_record(self) -> bool {
        !matches!(self, Self::Legacy { .. } | Self::IRadio { .. })
    }

    fn confirmed_pdn(self) -> bool {
        matches!(self, Self::PdnDump | Self::PdnIoctl { .. })
    }
}

/// The IRadio producer is separate from the native QMI sidecar: never let either
/// select the other owner's rmnet, and never attach DNS to a similar-looking bearer.
fn session_cellular_link(
    path: &str,
    owner: CellOwner,
    previous_native: bool,
    bearer: Option<&HostLink>,
) -> (Option<InterfaceLink>, CellDiscovery) {
    match owner {
        CellOwner::IRadio => verified_iradio_link(bearer, discover_cellular_link, query_iface_gateway),
        CellOwner::NativePdn => current_cellular_link(path, true),
        CellOwner::Legacy => current_cellular_link(path, previous_native),
    }
}

fn verified_iradio_link(
    bearer: Option<&HostLink>,
    locate: impl FnOnce(Option<&PdnDns<'_>>) -> (Option<InterfaceLink>, CellDiscovery),
    gateway: impl FnOnce(&str) -> Option<Ipv4Addr>,
) -> (Option<InterfaceLink>, CellDiscovery) {
    let Some(b) = bearer else { return (None, CellDiscovery::IRadio { matched: false }) };
    // Same name-scoped UP, address and mask proof (including ioctl fallback) as QMI,
    // but RIL supplies its own per-call DNS; an empty list replaces an old one.
    let proof = PdnDns { ifname: &b.ifname, ip: b.ipv4, dns: b.dns.clone() };
    let (cell, _) = locate(Some(&proof));
    let cell = cell.filter(|c| c.ifname == b.ifname && c.ip == b.ipv4).map(|mut c| {
        c.gateway = gateway(&b.ifname);
        c.dns = b.dns.clone();
        c
    });
    let matched = cell.is_some();
    (cell, CellDiscovery::IRadio { matched })
}

// Once a verified link disappears its resolver identity must not be resurrected
// by an unrelated call reusing the very same name and address in a later poll.
fn forget_withdrawn_iradio(bearer: &mut Option<HostLink>, previous: CellDiscovery, next: CellDiscovery) {
    if matches!((previous, next), (CellDiscovery::IRadio { matched: true }, CellDiscovery::IRadio { matched: false })) {
        *bearer = None;
    }
}

fn current_cellular_link(path: &str, managed: bool) -> (Option<InterfaceLink>, CellDiscovery) {
    resolve_cellular_record(std::fs::read_to_string(path), managed, discover_cellular_link)
}

fn resolve_cellular_record(
    record: std::io::Result<String>,
    managed: bool,
    discover: impl FnOnce(Option<&PdnDns<'_>>) -> (Option<InterfaceLink>, CellDiscovery),
) -> (Option<InterfaceLink>, CellDiscovery) {
    match record {
        Ok(text) => parse_pdn_dns_state(&text).map_or((None, CellDiscovery::BadRecord), |pdn| discover(Some(&pdn))),
        // Before the first managed call and after teardown, an UP sibling can be IMS,
        // or the address can still belong to a previous call. Neither selects cellular.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && managed => (None, CellDiscovery::AwaitingPdn),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => discover(None),
        Err(e) => (None, CellDiscovery::ReadFailed { errno: e.raw_os_error() }),
    }
}

/// Unlinks any copied host Wi-Fi credential/snapshot files from `scratch`. Safe and idempotent.
pub fn scrub_copied_wifi_files(scratch: &str) {
    if scratch.is_empty() {
        return;
    }
    let dir = scratch.trim_end_matches('/');
    for name in SCRATCH_CRED_FILES {
        let _ = std::fs::remove_file(format!("{dir}/{name}"));
    }
}

fn ifindex_of(ifname: &str) -> Option<u32> {
    let c = CString::new(ifname).ok()?;
    // SAFETY: `c` is a valid NUL-terminated C string.
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (idx != 0).then_some(idx)
}

fn read_mac(ifname: &str) -> Option<[u8; 6]> {
    let text = std::fs::read_to_string(format!("/sys/class/net/{ifname}/address")).ok()?;
    parse_mac(&text)
}

fn read_mtu(ifname: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{ifname}/mtu")).ok()?.trim().parse::<u32>().ok()
}

fn iface_has_carrier(ifname: &str) -> bool {
    let oper = std::fs::read_to_string(format!("/sys/class/net/{ifname}/operstate")).unwrap_or_default();
    let carrier = std::fs::read_to_string(format!("/sys/class/net/{ifname}/carrier")).unwrap_or_default();
    oper.trim() == "up" && carrier.trim() == "1"
}

fn iface_is_admin_up(ifname: &str) -> bool {
    let Ok(fd) = open_sock(libc::AF_INET, libc::SOCK_DGRAM, 0) else { return false };
    let mut req = [0u8; 40];
    let n = ifname.len().min(15);
    req[..n].copy_from_slice(&ifname.as_bytes()[..n]);
    // SAFETY: valid AF_INET socket and 40-byte ifreq buffer for SIOCGIFFLAGS.
    if unsafe { libc::ioctl(fd.as_raw_fd(), SIOCGIFFLAGS as _, req.as_mut_ptr()) } != 0 {
        return false;
    }
    let flags = i16::from_ne_bytes([req[16], req[17]]);
    (i32::from(flags) & libc::IFF_UP) != 0
}

fn set_iface_up(ifname: &str) -> Result<(), i32> {
    let fd = open_sock(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
    let mut req = [0u8; 40];
    let n = ifname.len().min(15);
    req[..n].copy_from_slice(&ifname.as_bytes()[..n]);
    // SAFETY: valid AF_INET socket and 40-byte ifreq buffer for SIOCGIFFLAGS / SIOCSIFFLAGS.
    unsafe {
        if libc::ioctl(fd.as_raw_fd(), SIOCGIFFLAGS as _, req.as_mut_ptr()) != 0 {
            return Err(-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }
        let mut flags = i16::from_ne_bytes([req[16], req[17]]);
        flags |= (libc::IFF_UP | libc::IFF_MULTICAST) as i16;
        req[16..18].copy_from_slice(&flags.to_ne_bytes());
        if libc::ioctl(fd.as_raw_fd(), SIOCSIFFLAGS as _, req.as_mut_ptr()) != 0 {
            return Err(-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }
    }
    Ok(())
}

/// Sets or clears `IFF_ALLMULTI` on `ifname` (keeping `IFF_MULTICAST` set), returning the prior `IFF_ALLMULTI` state.
/// On Qualcomm WCN785x (`kiwi_v2`) while Android's `WifiManager.MulticastLock` is absent, enabling `IFF_ALLMULTI`
/// while Wi-Fi is associated ensures firmware RX multicast filters pass mDNS (`224.0.0.251`, `ff02::fb`) and AirPlay
/// advertisements to userland sockets; `RestorePlan` restores the prior state on leave/teardown.
fn set_iface_allmulti(ifname: &str, enable: bool) -> Result<bool, i32> {
    let fd = open_sock(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
    let mut req = [0u8; 40];
    let n = ifname.len().min(15);
    req[..n].copy_from_slice(&ifname.as_bytes()[..n]);
    // SAFETY: valid AF_INET socket and 40-byte ifreq buffer for SIOCGIFFLAGS / SIOCSIFFLAGS.
    unsafe {
        if libc::ioctl(fd.as_raw_fd(), SIOCGIFFLAGS as _, req.as_mut_ptr()) != 0 {
            return Err(-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }
        let mut flags = i16::from_ne_bytes([req[16], req[17]]);
        let was = (i32::from(flags) & libc::IFF_ALLMULTI) != 0;
        if enable {
            flags |= (libc::IFF_ALLMULTI | libc::IFF_MULTICAST) as i16;
        } else {
            flags &= !(libc::IFF_ALLMULTI as i16);
        }
        req[16..18].copy_from_slice(&flags.to_ne_bytes());
        if libc::ioctl(fd.as_raw_fd(), SIOCSIFFLAGS as _, req.as_mut_ptr()) != 0 {
            return Err(-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }
        Ok(was)
    }
}

fn open_sock(domain: i32, ty: i32, proto: i32) -> Result<OwnedFd, i32> {
    // SAFETY: creates a new socket with SOCK_CLOEXEC, owned by Returned OwnedFd.
    let fd = unsafe { libc::socket(domain, ty | libc::SOCK_CLOEXEC, proto) };
    if fd < 0 {
        return Err(-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
    }
    // SAFETY: `fd` is a newly created open file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn query_iface_ipv4(ifname: &str) -> Option<(Ipv4Addr, Ipv4Addr, u8)> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` initializes `list`; freed before returning.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return None;
    }
    let mut found = None;
    let mut cur = list;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node in the linked list returned by `getifaddrs`.
        let ia = unsafe { &*cur };
        cur = ia.ifa_next;
        if ia.ifa_name.is_null() || ia.ifa_addr.is_null() || ia.ifa_netmask.is_null() {
            continue;
        }
        // SAFETY: `ifa_name` is a valid NUL-terminated interface name from the kernel.
        let name = unsafe { CStr::from_ptr(ia.ifa_name) }.to_str().unwrap_or("");
        if name != ifname {
            continue;
        }
        // SAFETY: checked non-null `ifa_addr` and `ifa_netmask`.
        let family = unsafe { (*ia.ifa_addr).sa_family } as i32;
        if family != libc::AF_INET {
            continue;
        }
        // SAFETY: `family == AF_INET` guarantees `sockaddr_in` layout.
        let sin = unsafe { &*(ia.ifa_addr.cast::<libc::sockaddr_in>()) };
        // SAFETY: `family == AF_INET` guarantees netmask uses `sockaddr_in` layout.
        let mask_sin = unsafe { &*(ia.ifa_netmask.cast::<libc::sockaddr_in>()) };
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        if ip.is_unspecified() || ip.is_loopback() || ip.is_link_local() {
            continue;
        }
        let mask = Ipv4Addr::from(u32::from_be(mask_sin.sin_addr.s_addr));
        found = Some((ip, mask, netmask_to_prefix(mask)));
        break;
    }
    // SAFETY: matches the successful `getifaddrs` call above.
    unsafe { libc::freeifaddrs(list) };
    found
}

fn query_iface_gateway(ifname: &str) -> Option<Ipv4Addr> {
    let out = run_cmd_stdout("ip", &["-4", "route", "show", "table", "all", "dev", ifname])?;
    parse_ip_route_gateway(&out, ifname)
}

fn query_iface_ipv6_route(ifname: &str) -> WifiIpv6Route {
    run_cmd_stdout("ip", &["-6", "route", "show", "table", "all", "dev", ifname])
        .map(|out| parse_ip6_routes(&out, ifname))
        .unwrap_or_default()
}

fn assign_ipv4(ifname: &str, ip: Ipv4Addr, prefix: u8) -> bool {
    run_ip(&["-4".into(), "addr".into(), "replace".into(), format!("{ip}/{prefix}"), "dev".into(), ifname.into()])
}

/// Removes any leftover host IPv4 addresses on `ifname` so iOS starts with a clean, unassociated Wi-Fi interface.
fn flush_iface_ipv4(ifname: &str) {
    for _ in 0..8 {
        let Some((ip, _, prefix)) = query_iface_ipv4(ifname) else { break };
        if !run_ip(&["-4".into(), "addr".into(), "del".into(), format!("{ip}/{prefix}"), "dev".into(), ifname.into()]) {
            break;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CellAddress {
    ifname: String,
    ip: Ipv4Addr,
    mask: Ipv4Addr,
}

fn valid_cell_mask(mask: Ipv4Addr) -> bool {
    !mask.is_unspecified() && prefix_to_netmask(netmask_to_prefix(mask)) == mask
}

/// Prefer the live PDN identity over sorting every UP rmnet/CLAT link. Never transfer a
/// stale modem record to another address, even on the same interface.
fn choose_cell_address(
    mut live: Vec<CellAddress>,
    pdn: Option<&PdnDns<'_>>,
    dump_errno: Option<i32>,
    probe: impl FnOnce(&str) -> std::io::Result<Option<CellAddress>>,
) -> (Option<CellAddress>, CellDiscovery) {
    if let Some(pdn) = pdn {
        let matches = |c: &CellAddress| c.ifname == pdn.ifname && c.ip == pdn.ip && valid_cell_mask(c.mask);
        if let Some(c) = live.into_iter().find(&matches) {
            return (Some(c), CellDiscovery::PdnDump);
        }
        return match probe(pdn.ifname) {
            Ok(Some(c)) if matches(&c) => (Some(c), CellDiscovery::PdnIoctl { dump_errno }),
            result => (
                None,
                CellDiscovery::NoMatchingPdn { dump_errno, probe_errno: result.err().and_then(|e| e.raw_os_error()) },
            ),
        };
    }
    // Preserve CLAT precedence on legacy/IPv6-only setups without an explicit modem PDN.
    live.sort_by(|a, b| {
        b.ifname.starts_with("v4-").cmp(&a.ifname.starts_with("v4-")).then_with(|| a.ifname.cmp(&b.ifname))
    });
    (live.into_iter().next(), CellDiscovery::Legacy { dump_errno })
}

/// Some Android processes cannot get a complete RTM_GET* dump via bionic getifaddrs.
/// A read-only, name-scoped IPv4 ioctl can still prove that the PDN is UP with its real
/// address and mask. Never construct a route using only the sidecar. Linux ifreq starts
/// with IFNAMSIZ bytes, followed by its union (sockaddr_in for address operations).
fn probe_cell_address(name: &str) -> std::io::Result<Option<CellAddress>> {
    if !valid_netdev_name(name) {
        return Ok(None);
    }
    let fd = open_sock(libc::AF_INET, libc::SOCK_DGRAM, 0).map_err(|e| std::io::Error::from_raw_os_error(-e))?;
    let get = |op: u32| {
        let mut req = [0u8; 40];
        req[..name.len()].copy_from_slice(name.as_bytes());
        // SAFETY: the kernel copies the ifreq to/from this buffer; the interface name is terminated.
        if unsafe { libc::ioctl(fd.as_raw_fd(), op as _, req.as_mut_ptr()) } == 0 {
            Ok(req)
        } else {
            Err(std::io::Error::last_os_error())
        }
    };
    let flags = get(SIOCGIFFLAGS)?;
    if i32::from(i16::from_ne_bytes([flags[16], flags[17]])) & libc::IFF_UP == 0 {
        return Ok(None);
    }
    let addr = |op| -> std::io::Result<Option<Ipv4Addr>> {
        let req = get(op)?;
        // sockaddr_in: sa_family, port, then the four network-order address bytes.
        Ok((i32::from(u16::from_ne_bytes([req[16], req[17]])) == libc::AF_INET)
            .then(|| Ipv4Addr::new(req[20], req[21], req[22], req[23])))
    };
    let Some(ip) = addr(SIOCGIFADDR)?.filter(|ip| usable_cell_ip(*ip)) else { return Ok(None) };
    let Some(mask) = addr(SIOCGIFNETMASK)?.filter(|mask| valid_cell_mask(*mask)) else { return Ok(None) };
    Ok(Some(CellAddress { ifname: name.to_owned(), ip, mask }))
}

fn enumerate_cell_addresses(data_prefix: Option<&str>) -> std::io::Result<Vec<CellAddress>> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` initializes `list`; freed before returning.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut candidates = Vec::new();
    let mut cur = list;
    while !cur.is_null() {
        // SAFETY: valid node in `getifaddrs` list.
        let ia = unsafe { &*cur };
        cur = ia.ifa_next;
        if ia.ifa_name.is_null() || ia.ifa_addr.is_null() || ia.ifa_netmask.is_null() {
            continue;
        }
        if (ia.ifa_flags & libc::IFF_UP as u32) == 0 {
            continue;
        }
        // SAFETY: `ifa_name` is a NUL-terminated kernel string.
        let name = unsafe { CStr::from_ptr(ia.ifa_name) }.to_str().unwrap_or("");
        if !valid_netdev_name(name) || kind_of(name, data_prefix) != UplinkKind::Cellular {
            continue;
        }
        // SAFETY: `ifa_addr` is non-null.
        if unsafe { (*ia.ifa_addr).sa_family } as i32 != libc::AF_INET {
            continue;
        }
        // SAFETY: `AF_INET` guarantees `sockaddr_in` layout.
        let sin = unsafe { &*(ia.ifa_addr.cast::<libc::sockaddr_in>()) };
        // SAFETY: `AF_INET` netmask has `sockaddr_in` layout.
        let mask_sin = unsafe { &*(ia.ifa_netmask.cast::<libc::sockaddr_in>()) };
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        if !usable_cell_ip(ip) {
            continue;
        }
        let mask = Ipv4Addr::from(u32::from_be(mask_sin.sin_addr.s_addr));
        if valid_cell_mask(mask) {
            candidates.push(CellAddress { ifname: name.to_owned(), ip, mask });
        }
    }
    // SAFETY: matches the successful `getifaddrs` call above.
    unsafe { libc::freeifaddrs(list) };

    Ok(candidates)
}

fn discover_cellular_link(pdn: Option<&PdnDns<'_>>) -> (Option<InterfaceLink>, CellDiscovery) {
    let data_prefix = getprop("ril.data.intfprefix");
    if pdn.is_some_and(|p| {
        p.ifname == "lo"
            || kind_of(p.ifname, None) == UplinkKind::Wifi
            || kind_of(p.ifname, data_prefix.as_deref()) != UplinkKind::Cellular
    }) {
        return (None, CellDiscovery::WrongClass);
    }
    let (live, dump_errno) = match enumerate_cell_addresses(data_prefix.as_deref()) {
        Ok(rows) => (rows, None),
        Err(e) => (Vec::new(), e.raw_os_error()),
    };
    let (addr, discovery) = choose_cell_address(live, pdn, dump_errno, probe_cell_address);
    let Some(CellAddress { ifname, ip, mask: netmask }) = addr else { return (None, discovery) };
    let prefix = netmask_to_prefix(netmask);
    // Native QMI provisions a direct device default. Do not copy a stale gateway from
    // an Android or previous table, nor invent a peer for a /30 or /32 bearer.
    let (gateway, dns) = match pdn {
        Some(p) => (None, p.dns.clone()),
        None => (
            query_iface_gateway(&ifname),
            collect_android_dns_props(&[
                &format!("net.{ifname}.dns1"),
                &format!("net.{ifname}.dns2"),
                "vendor.ril.data.dns1",
                "vendor.ril.data.dns2",
            ]),
        ),
    };
    (
        Some(InterfaceLink {
            mtu: read_mtu(&ifname).unwrap_or(1500),
            ifname,
            ip,
            prefix,
            netmask,
            gateway,
            mac: None,
            dns,
            ssid: None,
            bssid: None,
            freq_mhz: None,
            rssi_dbm: None,
            rate_mbps: None,
        }),
        discovery,
    )
}

/// The first installation can encounter an absent table and an absent selector. Only those
/// documented "nothing to remove" responses are success; do not turn I/O/permission errors
/// into a published, but unreachable, cellular network.
fn checked_v4_plan_op(cmd: &[String]) -> Option<(&str, &str)> {
    let kind = cmd.get(1)?.as_str();
    let operation = cmd.get(2)?.as_str();
    if cmd.first()?.as_str() != "-4" {
        return None;
    }
    let has = |key, value| cmd.windows(2).any(|w| w[0] == key && w[1] == value);
    let table208 = cmd.windows(2).any(|w| w[0] == "table" && w[1].parse::<u32>().ok() == Some(TABLE_IKERNEL));
    let rule208 = has("from", "all")
        && cmd.windows(2).any(|w| w[0] == "lookup" && w[1].parse::<u32>().ok() == Some(TABLE_IKERNEL))
        && cmd.windows(2).any(|w| w[0] == "pref" && w[1].parse::<u32>().ok() == Some(RULE_PRIORITY));
    let route_replace = cmd.get(3).is_some_and(|target| {
        !target.is_empty() && !matches!(target.as_str(), "dev" | "via" | "src" | "metric" | "table" | "proto" | "scope")
    }) && cmd.windows(2).any(|w| w[0] == "dev" && !w[1].is_empty())
        && table208;
    let scoped = match (kind, operation) {
        ("route", "flush") => table208,
        ("route", "replace") => route_replace,
        ("rule", "add" | "del") => rule208,
        _ => false,
    };
    scoped.then_some((kind, operation))
}

fn run_v4_plan_op(cmd: &[String]) -> bool {
    let Some((kind, operation)) = checked_v4_plan_op(cmd) else {
        loge!(
            "ikernel: net uplink: refusing malformed table208 command kind={} operation={} argc={}",
            cmd.get(1).map(String::as_str).unwrap_or("<missing>"),
            cmd.get(2).map(String::as_str).unwrap_or("<missing>"),
            cmd.len()
        );
        return false;
    };
    let out = super::supervisor::worker_command("ip")
        .env("PATH", "/system/bin:/vendor/bin:/sbin:/usr/sbin:/bin:/usr/bin")
        .args(cmd)
        .output();
    let (status, errno) = match out {
        Ok(out) => {
            if out.status.success() {
                return true;
            }
            let err = String::from_utf8_lossy(&out.stderr);
            let missing = match (kind, operation) {
                ("route", "flush") => {
                    err.contains("FIB table does not exist") || err.contains("No such file or directory")
                }
                ("rule", "del") => err.contains("No such file or directory") || err.contains("No such process"),
                _ => false,
            };
            if missing {
                return true;
            }
            (out.status.code(), None)
        }
        Err(e) => (None, e.raw_os_error()),
    };
    static FAILURES: AtomicU64 = AtomicU64::new(0);
    let n = FAILURES.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    if n <= 4 || n.is_power_of_two() {
        let class = cmd.windows(2).find(|w| w[0] == "dev").map(|w| kind_of(&w[1], None));
        loge!(
            "ikernel: net uplink: table208 {} {} class={class:?} exit={status:?} errno={errno:?} failures={n}",
            kind,
            operation
        );
    }
    false
}

fn apply_route_plan(plan: &RoutePlan) -> bool {
    for cmd in plan_ip_commands(plan) {
        if !run_v4_plan_op(&cmd) {
            return false;
        }
    }
    true
}

fn withdraw_v4() -> bool {
    let cmds = plan_cleanup_commands(&RestorePlan { installed_rule_v4: true, ..RestorePlan::default() });
    // Always try both operations; both are scoped to our table/rule only.
    cmds.iter().map(|c| run_v4_plan_op(c)).fold(true, |ok, done| ok & done)
}

/// DNS-only updates on *already installed* routes must not flush table 208. Changing the
/// network (even an AP with the same IPv4), address, mask, gateway, or selected interface
/// still reconciles normally, as do an earlier failure and an incomplete withdrawal.
fn dns_only_refresh(installed: &RoutePlan, desired: &RoutePlan, rule_installed: bool, pending: bool) -> bool {
    if pending
        || !rule_installed
        || installed.primary_ifname.is_none()
        || installed.primary_ifname != desired.primary_ifname
    {
        return false;
    }
    fn same_link(old: Option<&InterfaceLink>, new: Option<&InterfaceLink>) -> bool {
        match (old, new) {
            (Some(old), Some(new)) => {
                // Compare the entire link so a new routing field cannot accidentally be ignored.
                old == new || old == &InterfaceLink { dns: old.dns.clone(), ..new.clone() }
            }
            (None, None) => true,
            _ => false,
        }
    }
    same_link(installed.wifi.as_ref(), desired.wifi.as_ref())
        && same_link(installed.cell.as_ref(), desired.cell.as_ref())
}

fn standby_addition(installed: &RoutePlan, desired: &RoutePlan) -> Option<Vec<String>> {
    let cell = desired.cell.as_ref()?;
    (installed.cell.is_none() && installed.wifi.is_some() && installed.wifi == desired.wifi)
        .then(|| cell_route_command(cell, true))
}

/// Return what we actually installed. Keep the desired Wi-Fi lease separately for
/// DHCP/retry. An unavailable standby PDN must not take down a working Wi-Fi primary.
fn reconcile_v4(
    desired: &RoutePlan,
    touched: &mut bool,
    mut apply: impl FnMut(&RoutePlan) -> bool,
    withdraw: impl FnOnce() -> bool,
) -> (RoutePlan, bool) {
    let active = desired.primary_ifname.is_some();
    if active {
        *touched = true; // a failed sequence can still have changed a route or the selector
        if apply(desired) {
            return (desired.clone(), true);
        }
        if desired.wifi.is_some() && desired.cell.is_some() {
            let wifi_only = build_route_plan(desired.wifi.clone(), None, &[]);
            if apply(&wifi_only) {
                return (wifi_only, false);
            }
        }
    }
    if *touched {
        *touched = !withdraw();
    }
    (build_route_plan(None, None, &[]), !active && !*touched)
}

fn apply_ip6_route_plan(plan: &RoutePlan, ipv6: Option<&WifiIpv6Route>) -> bool {
    let cmds = plan_ip6_commands_with_routes(plan, ipv6);
    if cmds.is_empty() {
        return false;
    }
    let mut ok = true;
    for cmd in cmds {
        let is_del = cmd.get(1).map(String::as_str) == Some("rule") && cmd.get(2).map(String::as_str) == Some("del");
        if !run_ip(&cmd) && !is_del {
            ok = false;
        }
    }
    ok
}

/// The scalar networking sysctls the session raises to at least these values (never lowers one), restored on stop:
/// 16 MiB socket buffer ceilings, 1 MiB default socket buffers (UDP/QUIC sockets that never ask for more), and a
/// 4096-packet receive backlog so a 300-400 Mb/s burst from the Wi-Fi driver's NAPI is not dropped before TCP sees
/// it.
pub const SYSCTL_FLOORS: [(&str, u64); 5] = [
    ("/proc/sys/net/core/rmem_max", HIGH_THROUGHPUT_BUF_BYTES),
    ("/proc/sys/net/core/wmem_max", HIGH_THROUGHPUT_BUF_BYTES),
    ("/proc/sys/net/core/rmem_default", DEFAULT_SOCKET_BUF_BYTES),
    ("/proc/sys/net/core/wmem_default", DEFAULT_SOCKET_BUF_BYTES),
    ("/proc/sys/net/core/netdev_max_backlog", NETDEV_BACKLOG_MIN),
];

/// The new text for a scalar sysctl that is below `floor`; None when it is at or above it (or unreadable).
pub fn raise_scalar_sysctl(text: &str, floor: u64) -> Option<String> {
    let v = text.trim().parse::<u64>().ok()?;
    (v < floor).then(|| format!("{floor}\n"))
}

fn tune_tcp_sysctls() -> (Vec<(String, String)>, bool) {
    let mut saved = Vec::new();
    let mut checked = 0u32;
    let mut ok = 0u32;
    for (path, floor) in SYSCTL_FLOORS {
        let Ok(orig) = std::fs::read_to_string(path) else { continue };
        checked += 1;
        match raise_scalar_sysctl(&orig, floor) {
            None => ok += u32::from(orig.trim().parse::<u64>().is_ok()),
            Some(new) => {
                if std::fs::write(path, &new).is_ok() {
                    saved.push((path.to_owned(), orig));
                    ok += 1;
                }
            }
        }
    }
    for path in ["/proc/sys/net/ipv4/tcp_rmem", "/proc/sys/net/ipv4/tcp_wmem"] {
        if let Ok(orig) = std::fs::read_to_string(path) {
            checked += 1;
            if let Some(tuned) = tune_tcp_mem_triplet(&orig, HIGH_THROUGHPUT_BUF_BYTES) {
                if std::fs::write(path, &tuned).is_ok() {
                    saved.push((path.to_owned(), orig));
                    ok += 1;
                }
            } else {
                let nums: Vec<u64> = orig.split_whitespace().filter_map(|w| w.parse::<u64>().ok()).collect();
                if nums.len() == 3 && nums[2] >= HIGH_THROUGHPUT_BUF_BYTES {
                    ok += 1;
                }
            }
        }
    }
    for path in ["/proc/sys/net/ipv4/tcp_window_scaling", "/proc/sys/net/ipv4/tcp_sack"] {
        if let Ok(orig) = std::fs::read_to_string(path) {
            if orig.trim() == "0" && std::fs::write(path, "1\n").is_ok() {
                saved.push((path.to_owned(), orig));
            }
        }
    }
    (saved, checked > 0 && ok == checked)
}

/// Pins the Wi-Fi PCIe device's runtime power management `on` for the session (its `power/control`, saved for the
/// restore). The WCN785x's driver otherwise runtime-suspends the PCIe link between bursts (`kiwi_v2: ... WLAN
/// triggered wakeup: BPF_ALLOW ... (RTPM Suspend)` in dmesg during ikernel boot 17), and each resume costs a burst's
/// latency. Not under /sys/power (the way-back rule): one device's own attribute. Returns what it did, for the log.
fn pin_wifi_runtime_pm(ifname: &str, restore: &mut RestorePlan) -> &'static str {
    let Ok(dev) = std::fs::canonicalize(format!("/sys/class/net/{ifname}/device")) else { return "n/a" };
    let control = dev.join("power/control");
    let Ok(orig) = std::fs::read_to_string(&control) else { return "n/a" };
    if orig.trim() == "on" {
        return "on";
    }
    let path = control.to_string_lossy().into_owned();
    if std::fs::write(&control, "on\n").is_ok() {
        restore.saved_runtime_pm.push((path, orig));
        "pinned"
    } else {
        "refused"
    }
}

// ---------------------------------------------------------------- built-in DHCPv4 over AF_PACKET

/// The worker owns the radio, so it cannot consume a leave command until
/// DHCP returns. Wake the very same poll that is waiting for the server.
/// Only the worker arms it, under the queue lock, once per association.
struct LeaseWait {
    fd: Option<OwnedFd>,
    selection: AtomicU64,
    cancelled: AtomicBool,
}

impl LeaseWait {
    fn new() -> Self {
        // SAFETY: a private nonblocking eventfd. If the descriptor limit
        // is exhausted, the ordinary DHCP retransmission deadline still bounds the wait.
        let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        // SAFETY: eventfd returns a fresh descriptor on success.
        let fd = (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw) });
        Self { fd, selection: AtomicU64::new(0), cancelled: AtomicBool::new(false) }
    }

    fn arm(&self, selection: u64) {
        if let Some(fd) = &self.fd {
            let mut count = 0u64;
            // SAFETY: a single nonblocking read consumes the entire previous counter.
            unsafe { libc::read(fd.as_raw_fd(), (&raw mut count).cast(), size_of::<u64>()) };
        }
        self.selection.store(selection, Ordering::Relaxed);
        self.cancelled.store(false, Ordering::Release);
    }

    fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            if let Some(fd) = &self.fd {
                awdl_link::wake(fd.as_raw_fd());
            }
        }
    }

    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Ok(false) is a retransmission timeout. An interrupt or socket
    /// failure ends the exchange, including any remaining retransmits.
    fn readable(&self, socket: RawFd, deadline: Instant) -> std::io::Result<bool> {
        let mut fds = [
            libc::pollfd { fd: socket, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: self.fd.as_ref().map_or(-1, AsRawFd::as_raw_fd), events: libc::POLLIN, revents: 0 },
        ];
        loop {
            if self.cancelled() {
                return Err(std::io::Error::from_raw_os_error(libc::ECANCELED));
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else { return Ok(false) };
            let ms = left.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
            match xh_core::fd::poll_slice(&mut fds, ms, false) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
                _ if self.cancelled() || fds[1].revents != 0 => {
                    return Err(std::io::Error::from_raw_os_error(libc::ECANCELED))
                }
                Ok(0) => return Ok(false),
                Ok(_) if fds[0].revents & libc::POLLIN != 0 => return Ok(true),
                Ok(_) => return Err(std::io::Error::from_raw_os_error(libc::EIO)),
            }
        }
    }
}

fn run_dhcpv4(
    ifname: &str,
    mac: [u8; 6],
    requested_ip: Option<Ipv4Addr>,
    timeout: Duration,
    wait: &LeaseWait,
) -> Option<DhcpLease> {
    let ifindex = ifindex_of(ifname)?;
    let fd = open_sock(libc::AF_PACKET, libc::SOCK_RAW, i32::from(ETH_P_IP.to_be())).ok()?;
    // SAFETY: zeroed sockaddr_ll bound to `ifindex` for ETH_P_IP.
    unsafe {
        let mut ll: libc::sockaddr_ll = std::mem::zeroed();
        ll.sll_family = libc::AF_PACKET as u16;
        ll.sll_protocol = ETH_P_IP.to_be();
        ll.sll_ifindex = ifindex as i32;
        if libc::bind(
            fd.as_raw_fd(),
            (&raw const ll).cast(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        ) != 0
        {
            return None;
        }
    }

    let mut xid_bytes = [0u8; 4];
    // SAFETY: fills 4 random bytes for the DHCP transaction id.
    let _ = unsafe { libc::getrandom(xid_bytes.as_mut_ptr().cast(), 4, 0) };
    let xid = u32::from_ne_bytes(xid_bytes).max(1);

    let send_raw = |frame: &[u8]| -> bool {
        // SAFETY: valid AF_PACKET socket and readable frame slice.
        unsafe { libc::send(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) == frame.len() as isize }
    };
    let wait_reply = |want_type: u8, deadline: Instant| -> std::io::Result<Option<DhcpLease>> {
        let mut buf = [0u8; 1600];
        while wait.readable(fd.as_raw_fd(), deadline)? {
            // SAFETY: reads one packet into `buf` from our AF_PACKET socket.
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
            if n <= 0 {
                continue;
            }
            if let Some(lease) = dhcp_parse_reply(&buf[..n as usize], xid, mac) {
                if lease.msg_type == want_type || (want_type == DHCP_ACK && lease.msg_type == DHCP_NAK) {
                    return Ok(Some(lease));
                }
            }
        }
        Ok(None)
    };

    // Event-driven DISCOVER with fast retransmit (handles the brief AP PTK-install window right after 4-way handshake).
    // Alternate unicast (0x0000, ACKed PTK/CCMP on Wi-Fi) first with broadcast (0x8000) fallback so both mixed
    // CCMP+TKIP routers and legacy broadcast-only DHCP servers reply cleanly over AF_PACKET.
    let start = Instant::now();
    let discover_end = start + (timeout * 3) / 5;
    let total_end = start + timeout;
    let discover_unicast = dhcp_build_frame_flags(mac, xid, DHCP_DISCOVER, requested_ip, None, false);
    let discover_bcast = dhcp_build_frame_flags(mac, xid, DHCP_DISCOVER, requested_ip, None, true);
    let mut offer = None;
    let retransmit = Duration::from_millis(750);
    let mut attempt: u32 = 0;
    while Instant::now() < discover_end {
        let frame = if attempt % 2 == 0 { &discover_unicast } else { &discover_bcast };
        attempt = attempt.wrapping_add(1);
        if wait.cancelled() || !send_raw(frame) {
            return None;
        }
        let step_end = (Instant::now() + retransmit).min(discover_end);
        if let Some(got) = wait_reply(DHCP_OFFER, step_end).ok()? {
            offer = Some(got);
            break;
        }
    }
    let offer = offer?;
    let request_unicast = dhcp_build_frame_flags(mac, xid, DHCP_REQUEST, Some(offer.ip), offer.server_id, false);
    let request_bcast = dhcp_build_frame_flags(mac, xid, DHCP_REQUEST, Some(offer.ip), offer.server_id, true);
    attempt = 0;
    while Instant::now() < total_end {
        let frame = if attempt % 2 == 0 { &request_unicast } else { &request_bcast };
        attempt = attempt.wrapping_add(1);
        if wait.cancelled() || !send_raw(frame) {
            return None;
        }
        let step_end = (Instant::now() + retransmit).min(total_end);
        if let Some(ack) = wait_reply(DHCP_ACK, step_end).ok()? {
            if ack.server_id == offer.server_id {
                return (ack.msg_type == DHCP_ACK && ack.ip == offer.ip).then_some(ack);
            }
        }
    }
    None // A server offer alone never grants the address.
}

fn renewal_payload(ip: Ipv4Addr, mac: [u8; 6], xid: u32) -> Vec<u8> {
    // Already configured: send from ciaddr, without a server identifier or a requested-IP option.
    let mut payload = dhcp_build_frame(mac, xid, DHCP_REQUEST, None, None).split_off(14 + 20 + 8);
    payload[10..12].fill(0);
    payload[12..16].copy_from_slice(&ip.octets());
    payload
}

fn renew_dhcpv4(
    link: &InterfaceLink,
    server: Option<Ipv4Addr>,
    budget: Duration,
    wait: &LeaseWait,
) -> Option<DhcpLease> {
    use std::net::UdpSocket;
    let mac = link.mac?;
    let name = CString::new(link.ifname.as_str()).ok()?;
    let fd = open_sock(libc::AF_INET, libc::SOCK_DGRAM, 0).ok()?;
    let mut xid = [0; 4];
    // SAFETY: both socket options read the indicated buffers. Bind only this interface on DHCP client port 68.
    unsafe {
        let reuse = 1i32;
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        addr.sin_family = libc::AF_INET as _;
        addr.sin_port = 68u16.to_be();
        if libc::getrandom(xid.as_mut_ptr().cast(), 4, 0) != 4
            || libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                name.as_bytes_with_nul().len() as _,
            ) != 0
            || libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, (&raw const reuse).cast(), 4) != 0
            || libc::bind(fd.as_raw_fd(), (&raw const addr).cast(), std::mem::size_of_val(&addr) as _) != 0
        {
            return None;
        }
    }
    let socket = UdpSocket::from(fd);
    let xid = u32::from_ne_bytes(xid);
    socket.set_broadcast(server.is_none()).ok()?;
    if wait.cancelled() {
        return None;
    }
    socket.set_nonblocking(true).ok()?;
    socket.send_to(&renewal_payload(link.ip, mac, xid), (server.unwrap_or(Ipv4Addr::BROADCAST), 67)).ok()?;
    let end = Instant::now() + budget;
    let mut buf = [0u8; 1600];
    loop {
        if !wait.readable(socket.as_raw_fd(), end).ok()? {
            return None;
        }
        let (len, source) = socket.recv_from(&mut buf).ok()?;
        if source.port() != 67 {
            continue;
        }
        if let Some(reply) = parse_bootp(&buf[..len], xid, mac) {
            if reply.server_id.is_some()
                && (server.is_none() || reply.server_id == server)
                && (reply.msg_type == DHCP_NAK || (reply.msg_type == DHCP_ACK && reply.ip == link.ip))
            {
                return Some(reply);
            }
        }
    }
}

// ---------------------------------------------------------------- lightweight nl80211 helpers

struct Genl {
    fd: OwnedFd,
    family: u16,
    scan_group: u32,
    seq: u32,
}

impl Genl {
    fn open_nl80211() -> Option<Self> {
        let fd = open_sock(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_GENERIC).ok()?;
        // SAFETY: zeroed sockaddr_nl bound to kernel-assigned pid.
        unsafe {
            let mut local: libc::sockaddr_nl = std::mem::zeroed();
            local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            if libc::bind(
                fd.as_raw_fd(),
                (&raw const local).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) != 0
            {
                return None;
            }
        }
        let mut g = Genl { fd, family: GENL_ID_CTRL, scan_group: 0, seq: 0 };
        let mut w = nl::Writer::new(64);
        w.attr(CTRL_ATTR_FAMILY_NAME, b"nl80211\0");
        let (mut fam, mut scan_group) = (0u16, 0u32);
        g.call_to(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 0, w.finish()?, |attrs| {
            for (k, v) in nl::attrs(attrs) {
                if k == CTRL_ATTR_FAMILY_ID {
                    fam = nl::u16_of(v).unwrap_or(fam);
                } else if k == CTRL_ATTR_MCAST_GROUPS {
                    for (_, grp) in nl::attrs(v) {
                        let (mut name_ok, mut id) = (false, 0u32);
                        for (gk, gv) in nl::attrs(grp) {
                            if gk == CTRL_ATTR_MCAST_GRP_NAME && gv == b"scan\0" {
                                name_ok = true;
                            } else if gk == CTRL_ATTR_MCAST_GRP_ID {
                                id = nl::u32_of(gv).unwrap_or(id);
                            }
                        }
                        if name_ok && id != 0 {
                            scan_group = id;
                        }
                    }
                }
            }
        })
        .ok()?;
        if fam == 0 {
            return None;
        }
        g.family = fam;
        g.scan_group = scan_group;
        Some(g)
    }

    fn open_scan_events(&self) -> Option<OwnedFd> {
        if self.scan_group == 0 {
            return None;
        }
        let fd = open_sock(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_GENERIC).ok()?;
        // SAFETY: binds NETLINK_GENERIC socket and subscribes to nl80211's "scan" multicast group.
        unsafe {
            let mut local: libc::sockaddr_nl = std::mem::zeroed();
            local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            if libc::bind(
                fd.as_raw_fd(),
                (&raw const local).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) != 0
            {
                return None;
            }
            if libc::setsockopt(
                fd.as_raw_fd(),
                SOL_NETLINK,
                NETLINK_ADD_MEMBERSHIP,
                (&raw const self.scan_group).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            ) != 0
            {
                return None;
            }
        }
        Some(fd)
    }

    fn call(&mut self, cmd: u8, flags: u16, attrs: &[u8], each: impl FnMut(&[u8])) -> Result<(), i32> {
        self.call_to(self.family, cmd, flags, attrs, each)
    }

    fn call_to(
        &mut self,
        family: u16,
        cmd: u8,
        flags: u16,
        attrs: &[u8],
        mut each: impl FnMut(&[u8]),
    ) -> Result<(), i32> {
        let len = NLMSG_HDRLEN + GENL_HDRLEN + attrs.len();
        self.seq = self.seq.wrapping_add(1);
        let mut msg = Vec::with_capacity(len);
        msg.extend_from_slice(&(len as u32).to_ne_bytes());
        msg.extend_from_slice(&family.to_ne_bytes());
        msg.extend_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
        msg.extend_from_slice(&self.seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&[cmd, 1, 0, 0]);
        msg.extend_from_slice(attrs);
        // SAFETY: sends netlink message over our open NETLINK_GENERIC socket.
        if unsafe { libc::send(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) } < 0 {
            return Err(-std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }

        let mut buf = vec![0u8; 32768];
        loop {
            let mut pfd = [libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
            match xh_core::fd::poll_slice(&mut pfd, 2000, false) {
                Ok(0) => return Err(-libc::ETIMEDOUT),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(-libc::EIO),
            }
            // SAFETY: reads netlink reply into `buf`.
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                return Err(-libc::EIO);
            }
            let mut rest = &buf[..n as usize];
            while rest.len() >= NLMSG_HDRLEN {
                let mlen = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
                if mlen < NLMSG_HDRLEN || mlen > rest.len() {
                    break;
                }
                let m = &rest[..mlen];
                let kind = u16::from_ne_bytes([m[4], m[5]]);
                let mflags = u16::from_ne_bytes([m[6], m[7]]);
                let seq = u32::from_ne_bytes(m[8..12].try_into().unwrap());
                let step = (mlen + 3) & !3;
                rest = if step >= rest.len() { &[] } else { &rest[step..] };
                if seq != self.seq {
                    continue;
                }
                if kind == NLMSG_DONE {
                    return Ok(());
                }
                if kind == NLMSG_ERROR {
                    let err = m.get(16..20).map_or(-libc::EPROTO, |b| i32::from_ne_bytes(b.try_into().unwrap()));
                    return if err == 0 { Ok(()) } else { Err(err) };
                }
                if m.len() >= NLMSG_HDRLEN + GENL_HDRLEN {
                    each(&m[NLMSG_HDRLEN + GENL_HDRLEN..]);
                }
                if mflags & NLM_F_MULTI == 0 {
                    return Ok(());
                }
            }
        }
    }
}

/// Encodes `NL80211_CMD_SET_POWER_SAVE` attributes (`NL80211_ATTR_IFINDEX = 3`, `NL80211_ATTR_PS_STATE = 93` as u32).
pub fn encode_power_save_attrs(ifindex: u32, state: u32) -> Option<Vec<u8>> {
    let mut w = nl::Writer::new(24);
    w.u32(NL80211_ATTR_IFINDEX, ifindex).u32(NL80211_ATTR_PS_STATE, state);
    w.finish().map(<[u8]>::to_vec)
}

/// Extracts `NL80211_ATTR_PS_STATE` (93, u32) from an `NL80211_CMD_GET_POWER_SAVE` reply's netlink attributes.
pub fn parse_power_save_reply(attrs: &[u8]) -> Option<u32> {
    nl::attrs(attrs).find(|(k, _)| *k == NL80211_ATTR_PS_STATE).and_then(|(_, v)| nl::u32_of(v))
}

fn nl80211_get_power_save(ifindex: u32) -> Option<u32> {
    let mut g = Genl::open_nl80211()?;
    let mut w = nl::Writer::new(16);
    w.u32(NL80211_ATTR_IFINDEX, ifindex);
    let mut state = None;
    g.call(NL80211_CMD_GET_POWER_SAVE, 0, w.finish()?, |attrs| {
        if let Some(s) = parse_power_save_reply(attrs) {
            state = Some(s);
        }
    })
    .ok()?;
    state
}

/// NL80211_CMD_SET_POWER_SAVE on `ifindex`; the kernel's error (negative errno) when it refuses.
fn nl80211_set_power_save(ifindex: u32, state: u32) -> Result<(), i32> {
    let mut g = Genl::open_nl80211().ok_or(-libc::ENOENT)?;
    let attrs = encode_power_save_attrs(ifindex, state).ok_or(-libc::EMSGSIZE)?;
    g.call(NL80211_CMD_SET_POWER_SAVE, NLM_F_ACK, &attrs, |_| {})
}

#[derive(Clone, Debug, Default)]
struct NlLinkInfo {
    ssid: Option<Vec<u8>>,
    bssid: Option<[u8; 6]>,
    freq_mhz: Option<u32>,
    rssi_dbm: Option<i32>,
    rate_mbps: Option<u32>,
}

fn nl80211_get_link_info(ifindex: u32) -> NlLinkInfo {
    let mut info = NlLinkInfo::default();
    let Some(mut g) = Genl::open_nl80211() else { return info };
    let mut w = nl::Writer::new(16);
    w.u32(NL80211_ATTR_IFINDEX, ifindex);
    let Some(attrs) = w.finish() else { return info };
    let _ = g.call(NL80211_CMD_GET_INTERFACE, 0, attrs, |a| {
        for (k, v) in nl::attrs(a) {
            if k == NL80211_ATTR_SSID && !v.is_empty() && v.len() <= 32 {
                info.ssid = Some(v.to_vec());
            } else if k == NL80211_ATTR_WIPHY_FREQ {
                info.freq_mhz = nl::u32_of(v).filter(|&f| f > 0);
            }
        }
    });
    // Query the associated AP's station entry for true AP BSSID, RSSI (dBm), and TX bitrate (Mbps).
    let _ = g.call(NL80211_CMD_GET_STATION, NLM_F_DUMP, attrs, |a| {
        if info.bssid.is_some() {
            return;
        }
        for (k, v) in nl::attrs(a) {
            if k == NL80211_ATTR_MAC && v.len() == 6 {
                info.bssid = Some(v.try_into().unwrap());
            } else if k == NL80211_ATTR_STA_INFO {
                for (sk, sv) in nl::attrs(v) {
                    if sk == NL80211_STA_INFO_SIGNAL && !sv.is_empty() {
                        let sig = sv[0] as i8 as i32;
                        if (-126..0).contains(&sig) {
                            info.rssi_dbm = Some(sig);
                        }
                    } else if sk == NL80211_STA_INFO_TX_BITRATE {
                        let mut rate100k = 0u32;
                        for (rk, rv) in nl::attrs(sv) {
                            if rk == NL80211_RATE_INFO_BITRATE32 {
                                rate100k = nl::u32_of(rv).unwrap_or(rate100k);
                            } else if rk == NL80211_RATE_INFO_BITRATE && rate100k == 0 {
                                rate100k = nl::u16_of(rv).map(u32::from).unwrap_or(rate100k);
                            }
                        }
                        if rate100k >= 10 {
                            info.rate_mbps = Some(rate100k / 10);
                        }
                    }
                }
            }
        }
    });
    info
}

fn extract_ssid_from_ies(ies: &[u8]) -> Option<&[u8]> {
    let mut i = 0;
    while i + 2 <= ies.len() {
        let (id, len) = (ies[i], ies[i + 1] as usize);
        if i + 2 + len > ies.len() {
            break;
        }
        if id == 0 && len > 0 && len <= 32 {
            let bytes = &ies[i + 2..i + 2 + len];
            if bytes.iter().any(|&b| b != 0) {
                return Some(bytes);
            }
        }
        i += 2 + len;
    }
    None
}

/// Chooses the BSS's information elements and non-empty SSID, falling back from
/// `NL80211_BSS_INFORMATION_ELEMENTS` to `NL80211_BSS_BEACON_IES` when the primary IEs are empty
/// or omit a usable SSID element while `beacon_ies` carry one.
fn select_bss_ies<'a>(ies: &'a [u8], beacon_ies: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    if !ies.is_empty() {
        if let Some(ssid) = extract_ssid_from_ies(ies) {
            return Some((ies, ssid));
        }
    }
    if !beacon_ies.is_empty() {
        if let Some(ssid) = extract_ssid_from_ies(beacon_ies) {
            return Some((beacon_ies, ssid));
        }
    }
    None
}

/// Compact, PII-free band and security summary of a scan result list (never logs SSID or BSSID).
pub fn scan_summary(list: &[ScannedBss]) -> String {
    let (mut b24, mut b5, mut b6) = (0usize, 0usize, 0usize);
    let (mut open, mut wpa2, mut wpa3, mut trans, mut pmf) = (0usize, 0usize, 0usize, 0usize, 0usize);
    for b in list {
        if b.freq_mhz >= 5925 {
            b6 += 1;
        } else if b.freq_mhz >= 4900 {
            b5 += 1;
        } else if b.freq_mhz > 0 {
            b24 += 1;
        }
        let s = security_parse(&b.ies);
        if s.pmf_required {
            pmf += 1;
        }
        if (!s.rsn && !s.wpa) || (s.owe && !s.psk && !s.psk_sha256 && !s.sae && !s.eap) {
            open += 1;
        } else if s.sae && (s.psk || s.psk_sha256) {
            trans += 1;
        } else if s.sae {
            wpa3 += 1;
        } else if s.psk || s.psk_sha256 {
            wpa2 += 1;
        }
    }
    format!("2.4G:{b24} 5G:{b5} 6G:{b6}; open:{open} wpa2:{wpa2} wpa3:{wpa3} trans:{trans} pmf:{pmf}")
}

fn nl80211_dump_scan(g: &mut Genl, ifindex: u32) -> Vec<ScannedBss> {
    let mut w = nl::Writer::new(16);
    w.u32(NL80211_ATTR_IFINDEX, ifindex);
    let Some(attrs) = w.finish() else { return Vec::new() };
    let mut found: Vec<ScannedBss> = Vec::new();
    let _ = g.call(NL80211_CMD_GET_SCAN, NLM_F_DUMP, attrs, |a| {
        for (_, bss) in nl::attrs(a).filter(|(k, _)| *k == NL80211_ATTR_BSS) {
            let mut ies: &[u8] = &[];
            let mut beacon_ies: &[u8] = &[];
            let mut rssi_dbm = -100i32;
            let mut freq_mhz = 0u32;
            let mut age_ms = u32::MAX;
            let mut bssid = None;
            let (mut beacon_interval, mut capability) = (100u16, 0u16);
            for (k, v) in nl::attrs(bss) {
                match k {
                    NL80211_BSS_BSSID if v.len() == 6 => bssid = Some(v.try_into().unwrap()),
                    NL80211_BSS_BEACON_INTERVAL => beacon_interval = nl::u16_of(v).unwrap_or(beacon_interval),
                    NL80211_BSS_CAPABILITY => capability = nl::u16_of(v).unwrap_or(capability),
                    NL80211_BSS_FREQUENCY => freq_mhz = nl::u32_of(v).unwrap_or(freq_mhz),
                    NL80211_BSS_SIGNAL_MBM => rssi_dbm = nl::u32_of(v).map_or(rssi_dbm, |m| m as i32 / 100),
                    NL80211_BSS_SEEN_MS_AGO => age_ms = nl::u32_of(v).unwrap_or(age_ms),
                    NL80211_BSS_INFORMATION_ELEMENTS => ies = v,
                    NL80211_BSS_BEACON_IES => beacon_ies = v,
                    _ => {}
                }
            }
            let Some(bssid) = bssid else { continue };
            if let Some((chosen_ies, ssid)) = select_bss_ies(ies, beacon_ies) {
                found.push(ScannedBss {
                    ssid: ssid.to_vec(),
                    bssid,
                    rssi_dbm,
                    freq_mhz,
                    age_ms,
                    ies: chosen_ies.to_vec(),
                    beacon_interval,
                    capability,
                });
            }
        }
    });
    found.sort_by_key(|b| std::cmp::Reverse(b.rssi_dbm));
    found
}

fn wait_nl80211_scan_done(events: &OwnedFd, family: u16, ifindex: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; 16384];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let ms = (deadline - now).as_millis().min(i32::MAX as u128) as i32;
        let mut pfd = [libc::pollfd { fd: events.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
        match xh_core::fd::poll_slice(&mut pfd, ms, false) {
            Ok(0) => return false,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
        // SAFETY: reads netlink multicast event datagram into `buf`.
        let n = unsafe { libc::recv(events.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if n <= 0 {
            continue;
        }
        let mut rest = &buf[..n as usize];
        while rest.len() >= NLMSG_HDRLEN {
            let mlen = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
            if mlen < NLMSG_HDRLEN || mlen > rest.len() {
                break;
            }
            let m = &rest[..mlen];
            let mtype = u16::from_ne_bytes([m[4], m[5]]);
            let step = (mlen + 3) & !3;
            rest = if step >= rest.len() { &[] } else { &rest[step..] };
            if mtype != family || m.len() < NLMSG_HDRLEN + GENL_HDRLEN {
                continue;
            }
            let cmd = m[NLMSG_HDRLEN];
            if cmd != NL80211_CMD_NEW_SCAN_RESULTS && cmd != NL80211_CMD_SCAN_ABORTED {
                continue;
            }
            let ev_ifindex = nl::attrs(&m[NLMSG_HDRLEN + GENL_HDRLEN..])
                .find(|(k, _)| *k == NL80211_ATTR_IFINDEX)
                .and_then(|(_, v)| nl::u32_of(v));
            if ev_ifindex.is_none_or(|idx| idx == ifindex) {
                return cmd == NL80211_CMD_NEW_SCAN_RESULTS;
            }
        }
    }
}

/// While joined, try low-impact scan flags first so the driver can pause or shorten off-channel dwells for active
/// traffic (`runtime/bridges/wifi/wlan.rs` `JOINED_SCAN_FLAGS`), falling back if the driver rejects a flag.
const JOINED_SCAN_FLAGS: [u32; 3] =
    [NL80211_SCAN_FLAG_LOW_PRIORITY | NL80211_SCAN_FLAG_LOW_SPAN, NL80211_SCAN_FLAG_LOW_PRIORITY, 0];

fn joined_scan_flags(joined: bool, mode: onebridges::switches::JoinedScan) -> &'static [u32] {
    if joined && mode != onebridges::switches::JoinedScan::Plain {
        &JOINED_SCAN_FLAGS
    } else {
        &[0]
    }
}

/// One active nl80211 scan on `ifindex` (the wildcard probe, plus each of `ssids` for hidden networks), waited for
/// on the nl80211 `"scan"` multicast group (no polling), then every BSS the kernel holds, strongest first. A scan
/// already running (EBUSY, another client's) is waited for and its results taken. -ETIMEDOUT when no result came.
fn nl80211_active_scan(ifindex: u32, ssids: &[&[u8]], flags_order: &[u32]) -> Result<Vec<ScannedBss>, i32> {
    let mut g = Genl::open_nl80211().ok_or(-libc::ENOENT)?;
    // Subscribe to nl80211 "scan" multicast group BEFORE triggering the scan so NEW_SCAN_RESULTS cannot race.
    let events = g.open_scan_events().ok_or(-libc::ENOTSUP)?;
    let mut probe = nl::Writer::new(160);
    probe.flag(1); // wildcard SSID probe
    for (i, s) in ssids.iter().enumerate().take(4) {
        probe.attr(2 + i as u16, s);
    }
    let probe = probe.finish().ok_or(-libc::EMSGSIZE)?;
    let candidates = if flags_order.is_empty() { &[0u32][..] } else { flags_order };
    let mut last_err = 0;
    let mut triggered = false;
    for &flags in candidates {
        let mut w = nl::Writer::new(240);
        w.u32(NL80211_ATTR_IFINDEX, ifindex).attr(NL80211_ATTR_SCAN_SSIDS, probe);
        if flags != 0 {
            w.u32(NL80211_ATTR_SCAN_FLAGS, flags);
        }
        let attrs = w.finish().ok_or(-libc::EMSGSIZE)?;
        match g.call(NL80211_CMD_TRIGGER_SCAN, NLM_F_ACK, attrs, |_| {}) {
            Ok(()) => {
                triggered = true;
                break;
            }
            Err(e) if e == -libc::EBUSY => {
                triggered = true;
                break;
            }
            Err(e) if flags != 0 && (e == -libc::EOPNOTSUPP || e == -libc::EINVAL) => {
                last_err = e;
            }
            Err(e) => return Err(e),
        }
    }
    if !triggered {
        return Err(last_err);
    }
    let done = wait_nl80211_scan_done(&events, g.family, ifindex, ACTIVE_SCAN_TIMEOUT);
    let scanned = nl80211_dump_scan(&mut g, ifindex);
    if !done && scanned.is_empty() {
        return Err(-libc::ETIMEDOUT);
    }
    Ok(scanned)
}

/// Checks if a file path exists (small helper for tests and callers).
#[allow(dead_code)]
fn path_exists(p: &str) -> bool {
    Path::new(p).exists()
}

// ---------------------------------------------------------------- live Wi-Fi control: <scratch>/wifi.sock
//
// iOS's wifid, configd and every other ikernel process reach the radio through this socket (runtime/ikernel/src/
// wifi.rs is the client; keep both sides' numbers in step). AF_UNIX SOCK_SEQPACKET, one message per packet, little
// endian:
//
//   request  u16 op, u16 0, u32 seq, payload
//   reply    u16 op | 0x8000, u16 0, u32 seq, i32 rc (0 or a negative Linux errno), payload
//
//   1  SUBSCRIBE   ()                                   no reply: the connection becomes a kernel-event socket, the
//                                                       server writes ready-made Darwin `kern_event_msg` packets to
//                                                       it (no header), those its filter takes
//   2  FILTER      u32 vendor, u32 class, u32 subclass  no reply (SIOCSKEVFILT); a new subscriber takes none, as XNU
//   10 GET_STATE   ()                     -> STATE (CTL_STATE_LEN bytes, [`LiveWifi::encode`])
//   11 SET_POWER   u8 on                  -> ()        POWER_CHANGED when it changes
//   12 SCAN        u8 len, [32] ssid      -> ()        SCAN_DONE when the radio's scan ends (-ENETDOWN: power off)
//   13 GET_SCAN    u32 start              -> u32 generation, u32 total, u32 start, u32 count, entries
//   14 JOIN        [`JoinRequest::encode`] -> ()       ASSOC_DONE / LINK_CHANGED ... when it ends (-ENXIO: off)
//   15 DISCONNECT  ()                     -> ()
//   16 SCAN_CLEAR  ()                     -> ()
//   19 CURRENT_BSS ()                     -> GET_SCAN page for the actual association only
//
// A GET_SCAN entry: [6] bssid, u8 ssid_len, [32] ssid, i16 rssi, i16 noise, u16 freq_mhz, u16 beacon_interval,
// u16 capability, u32 age_ms, u16 ie_len, ie_len bytes of whole information elements (at most MAX_SCAN_IES).

/// The control socket's name under the scratch folder.
pub const CTL_SOCK_NAME: &str = "wifi.sock";
pub const CTL_OP_SUBSCRIBE: u16 = 1;
pub const CTL_OP_FILTER: u16 = 2;
pub const CTL_OP_GET_STATE: u16 = 10;
pub const CTL_OP_SET_POWER: u16 = 11;
pub const CTL_OP_SCAN: u16 = 12;
pub const CTL_OP_GET_SCAN: u16 = 13;
pub const CTL_OP_JOIN: u16 = 14;
pub const CTL_OP_DISCONNECT: u16 = 15;
pub const CTL_OP_SCAN_CLEAR: u16 = 16;
const CTL_OP_CURRENT_BSS: u16 = 19;
pub const CTL_REPLY: u16 = 0x8000;
pub const CTL_HDR_LEN: usize = 8;
pub const CTL_REPLY_HDR_LEN: usize = 12;
pub const CTL_STATE_LEN: usize = 104;
pub const CTL_JOIN_LEN: usize = 106;
pub const CTL_SCAN_ENTRY_FIXED: usize = 55;
/// The largest packet either side sends (a GET_SCAN page is cut to fit).
pub const CTL_MAX_MSG: usize = 32 * 1024;

/// `LiveWifi::link`: the station's state (APPLE80211_IOC_STATE maps it).
pub const LINK_OFF: u8 = 0;
pub const LINK_IDLE: u8 = 1;
pub const LINK_SCANNING: u8 = 2;
pub const LINK_AUTH: u8 = 3;
pub const LINK_ASSOC: u8 = 4;
pub const LINK_UP: u8 = 5;

/// APPLE80211_IOC_ASSOCIATE_RESULT as IO80211.framework reads it (`OneiOSWifi.cpp`): 0 while the join runs, 1
/// joined, 9 a timeout, 21 a wrong password, anything else a failure.
pub const ASSOC_RUNNING: u8 = 0;
pub const ASSOC_OK: u8 = 1;
pub const ASSOC_FAILED: u8 = 2;
pub const ASSOC_TIMEOUT: u8 = 9;
pub const ASSOC_BAD_KEY: u8 = 21;

/// `JoinRequest::key_kind`.
pub const KEY_NONE: u8 = 0;
pub const KEY_PASSPHRASE: u8 = 1;
pub const KEY_PMK: u8 = 2;

// Darwin kernel events (bsd/sys/kern_event.h, bsd/net/net_kev.h) and the Apple80211 event codes (`OneiOSWifi.cpp`).
pub const KEV_ANY: u32 = 0;
pub const KEV_VENDOR_APPLE: u32 = 1;
pub const KEV_NETWORK_CLASS: u32 = 1;
pub const KEV_INET_SUBCLASS: u32 = 1;
pub const KEV_DL_SUBCLASS: u32 = 2;
pub const KEV_IEEE80211_CLASS: u32 = 6;
pub const KEV_APPLE80211_EVENT_SUBCLASS: u32 = 1;
pub const KEV_INET_NEW_ADDR: u32 = 1;
pub const KEV_INET_ADDR_DELETED: u32 = 3;
pub const KEV_DL_LINK_OFF: u32 = 12;
pub const KEV_DL_LINK_ON: u32 = 13;
pub const APPLE80211_M_POWER_CHANGED: u32 = 1;
pub const APPLE80211_M_SSID_CHANGED: u32 = 2;
pub const APPLE80211_M_BSSID_CHANGED: u32 = 3;
pub const APPLE80211_M_LINK_CHANGED: u32 = 4;
pub const APPLE80211_M_ASSOC_DONE: u32 = 9;
pub const APPLE80211_M_SCAN_DONE: u32 = 10;
pub const APPLE80211_M_RSSI_CHANGED: u32 = 39;
/// `kern_event_msg`'s header (`KEV_MSG_HEADER_SIZE`): total_size, vendor, class, subclass, id, event_code.
pub const KEV_MSG_HEADER_SIZE: usize = 24;
/// The 592-byte link quality record of APPLE80211_M_RSSI_CHANGED (24A446's CoreWiFi; `OneiOSWifi.cpp` kLqmSize).
pub const LQM_SIZE: usize = 0x250;
/// The 540-byte ASSOC_DONE record of the 656-byte association layout (`OneiOSWifi.cpp` assoc_event27).
pub const ASSOC_EVENT27_SIZE: usize = 540;

/// A request within this long of the end of the last good scan gets its records again (`OneiOSWifi.cpp` 8 s).
const SCAN_REUSE: Duration = Duration::from_secs(8);
/// While joined under `wifi-joined-scan=cache`, wildcard scans reuse the last good scan for 120 s (matching hosted
/// XNU `runtime/bridges/wifi/wlan.rs` `JOINED_SCAN_REUSE_S`) so `locationd`'s 6 s scans do not force 5+ s off-channel
/// full-band active scans every ~17.5 s during active traffic.
const JOINED_SCAN_REUSE: Duration = Duration::from_secs(120);

fn scan_reuse_window(joined: bool, mode: onebridges::switches::JoinedScan) -> Duration {
    if joined && mode == onebridges::switches::JoinedScan::Cache {
        JOINED_SCAN_REUSE
    } else {
        SCAN_REUSE
    }
}
/// The reused scan's SCAN_DONE comes this long after the request (IO80211 marks its scan pending around the ioctl).
const SCAN_REUSE_DELAY: Duration = Duration::from_millis(20);
/// A join with no result in this long fails as a timeout (DHCP is after the result).
const JOIN_TIMEOUT: Duration = Duration::from_secs(20);
// Give a selected AP one scan cycle. The remaining join time is available
// for ordinary supplicant selection if the AP disappeared before auth.
const AP_SEARCH: Duration = Duration::from_secs(6);
/// While joined: the signal and carrier are sampled this often (the hosted host's OW_STATE is every 2 s).
const SIGNAL_PERIOD: Duration = Duration::from_secs(3);
/// A new RSSI_CHANGED record when the RSSI moved by this many dB (or the rate by a quarter).
const RSSI_STEP_DB: i32 = 3;
/// Check for modem bearer changes even when Wi-Fi is idle.
const PDN_CHECK_PERIOD: Duration = Duration::from_secs(2);

fn put_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn le_u16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2).map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}
fn le_u32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// The live Wi-Fi state iOS sees (GET_STATE).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveWifi {
    pub powered: bool,
    pub link: u8,
    pub assoc_result: u8,
    pub keyed: bool,
    pub ssid: Vec<u8>,
    pub bssid: [u8; 6],
    pub freq_mhz: u32,
    pub rssi_dbm: i32,
    pub noise_dbm: i32,
    pub tx_rate_mbps: u32,
    pub ipv4: Option<(Ipv4Addr, u8)>,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub scan_gen: u32,
    /// Changes only on a power-off. Readers can miss both edges of an off/on cycle.
    pub power_cycle: u32,
    pub mac: [u8; 6],
    pub country: [u8; 2],
}

impl LiveWifi {
    fn from_link(
        radio_present: bool,
        link: Option<&InterfaceLink>,
        keyed: bool,
        mac: Option<[u8; 6]>,
        country: [u8; 2],
    ) -> Self {
        let mut s = LiveWifi {
            powered: radio_present,
            link: if radio_present { LINK_IDLE } else { LINK_OFF },
            noise_dbm: -95,
            mac: mac.unwrap_or_default(),
            country,
            ..LiveWifi::default()
        };
        if let Some(l) = link.filter(|_| radio_present) {
            s.set_up(l, keyed);
        }
        s
    }

    fn set_up(&mut self, l: &InterfaceLink, keyed: bool) {
        self.link = LINK_UP;
        self.assoc_result = ASSOC_OK;
        self.keyed = keyed;
        if let Some(ssid) = &l.ssid {
            self.ssid = ssid[..ssid.len().min(32)].to_vec();
        }
        if let Some(b) = l.bssid {
            self.bssid = b;
        }
        self.freq_mhz = l.freq_mhz.unwrap_or(self.freq_mhz);
        self.rssi_dbm = l.rssi_dbm.unwrap_or(self.rssi_dbm);
        self.tx_rate_mbps = l.rate_mbps.unwrap_or(self.tx_rate_mbps);
        self.ipv4 = Some((l.ip, l.prefix));
        self.gateway = l.gateway;
        self.dns = l.dns.iter().copied().take(4).collect();
        if let Some(mac) = l.mac {
            self.mac = mac;
        }
    }

    fn set_down(&mut self) {
        self.link = if self.powered { LINK_IDLE } else { LINK_OFF };
        self.assoc_result = 0;
        self.keyed = false;
        self.ssid.clear();
        self.bssid = [0; 6];
        self.freq_mhz = 0;
        self.rssi_dbm = 0;
        self.tx_rate_mbps = 0;
        self.ipv4 = None;
        self.gateway = None;
        self.dns.clear();
    }

    pub fn encode(&self) -> [u8; CTL_STATE_LEN] {
        let mut b = [0u8; CTL_STATE_LEN];
        b[0] = u8::from(self.powered);
        b[1] = self.link;
        b[2] = self.assoc_result;
        b[3] = u8::from(self.keyed);
        let n = self.ssid.len().min(32);
        b[4] = n as u8;
        b[5..5 + n].copy_from_slice(&self.ssid[..n]);
        b[37..43].copy_from_slice(&self.bssid);
        let dns: Vec<Ipv4Addr> = self.dns.iter().copied().take(4).collect();
        b[43] = dns.len() as u8;
        b[44..48].copy_from_slice(&self.freq_mhz.to_le_bytes());
        b[48..52].copy_from_slice(&self.rssi_dbm.to_le_bytes());
        b[52..56].copy_from_slice(&self.noise_dbm.to_le_bytes());
        b[56..60].copy_from_slice(&self.tx_rate_mbps.to_le_bytes());
        if let Some((ip, prefix)) = self.ipv4 {
            b[60..64].copy_from_slice(&ip.octets());
            b[64] = prefix;
        }
        if let Some(gw) = self.gateway {
            b[68..72].copy_from_slice(&gw.octets());
        }
        for (i, d) in dns.iter().enumerate() {
            b[72 + i * 4..76 + i * 4].copy_from_slice(&d.octets());
        }
        b[88..92].copy_from_slice(&self.scan_gen.to_le_bytes());
        b[92..98].copy_from_slice(&self.mac);
        b[98..100].copy_from_slice(&self.country);
        b[100..104].copy_from_slice(&self.power_cycle.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < CTL_STATE_LEN {
            return None;
        }
        let n = usize::from(b[4]).min(32);
        let ip = Ipv4Addr::new(b[60], b[61], b[62], b[63]);
        let gw = Ipv4Addr::new(b[68], b[69], b[70], b[71]);
        let dns = (0..usize::from(b[43]).min(4))
            .map(|i| Ipv4Addr::new(b[72 + i * 4], b[73 + i * 4], b[74 + i * 4], b[75 + i * 4]))
            .collect();
        Some(LiveWifi {
            powered: b[0] != 0,
            link: b[1],
            assoc_result: b[2],
            keyed: b[3] != 0,
            ssid: b[5..5 + n].to_vec(),
            bssid: b[37..43].try_into().ok()?,
            freq_mhz: le_u32(b, 44),
            rssi_dbm: le_u32(b, 48) as i32,
            noise_dbm: le_u32(b, 52) as i32,
            tx_rate_mbps: le_u32(b, 56),
            ipv4: (!ip.is_unspecified()).then_some((ip, b[64])),
            gateway: (!gw.is_unspecified()).then_some(gw),
            dns,
            scan_gen: le_u32(b, 88),
            power_cycle: le_u32(b, 100),
            mac: b[92..98].try_into().ok()?,
            country: [b[98], b[99]],
        })
    }
}

/// An iOS join (APPLE80211_IOC_ASSOCIATE's network) on the wire. The key is zeroed on drop.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JoinRequest {
    pub ssid: Vec<u8>,
    pub bssid: [u8; 6],
    pub key_kind: u8,
    pub key: Vec<u8>,
    /// The 656-byte association layout (24A446+): ASSOC_DONE carries the 540-byte result record.
    pub modern: bool,
}

impl Drop for JoinRequest {
    fn drop(&mut self) {
        for b in &mut self.key {
            // SAFETY: a valid, aligned byte of our own buffer.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

impl JoinRequest {
    pub fn encode(&self) -> [u8; CTL_JOIN_LEN] {
        let mut b = [0u8; CTL_JOIN_LEN];
        let n = self.ssid.len().min(32);
        b[0] = n as u8;
        b[1..1 + n].copy_from_slice(&self.ssid[..n]);
        b[33..39].copy_from_slice(&self.bssid);
        b[39] = self.key_kind;
        let k = self.key.len().min(64);
        b[40] = k as u8;
        b[41..41 + k].copy_from_slice(&self.key[..k]);
        b[105] = u8::from(self.modern);
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < CTL_JOIN_LEN {
            return None;
        }
        let n = usize::from(b[0]);
        let k = usize::from(b[40]);
        if n == 0 || n > 32 || k > 64 {
            return None;
        }
        Some(JoinRequest {
            ssid: b[1..1 + n].to_vec(),
            bssid: b[33..39].try_into().ok()?,
            key_kind: b[39],
            key: b[41..41 + k].to_vec(),
            modern: b[105] != 0,
        })
    }

    /// Checks the request the way the hosted driver's `join()` does: a 32-byte PMK, a passphrase of 8 to 63 bytes,
    /// or no key (open). Returns the supplicant's join or -EINVAL.
    pub fn to_ow_join(&self) -> Result<OwJoin, i32> {
        if self.ssid.is_empty() || self.ssid.len() > 32 {
            return Err(-libc::EINVAL);
        }
        let mut j = OwJoin { ssid_length: self.ssid.len() as u8, bssid: self.bssid, ..OwJoin::default() };
        j.ssid[..self.ssid.len()].copy_from_slice(&self.ssid);
        match (self.key_kind, self.key.len()) {
            (KEY_NONE, 0) => j.security = OW_SECURITY_OPEN,
            (KEY_PMK, 32) => {
                j.security = OW_SECURITY_AUTO;
                j.key_raw = 1;
                j.key_length = 32;
                j.key[..32].copy_from_slice(&self.key);
            }
            (KEY_PASSPHRASE, n) if (8..=63).contains(&n) => {
                j.security = OW_SECURITY_AUTO;
                j.key_length = n as u8;
                j.key[..n].copy_from_slice(&self.key);
            }
            _ => return Err(-libc::EINVAL),
        }
        Ok(j)
    }
}

/// One GET_SCAN entry's bytes.
fn encode_scan_entry(b: &ScannedBss, ies: &[u8], elapsed_ms: u32, out: &mut Vec<u8>) {
    out.extend_from_slice(&b.bssid);
    let ssid = &b.ssid;
    let n = ssid.len().min(32);
    out.push(n as u8);
    let mut s = [0u8; 32];
    s[..n].copy_from_slice(&ssid[..n]);
    out.extend_from_slice(&s);
    put_u16(out, (b.rssi_dbm.clamp(-127, 0) as i16) as u16);
    put_u16(out, (-95i16) as u16);
    put_u16(out, b.freq_mhz.min(u32::from(u16::MAX)) as u16);
    put_u16(out, b.beacon_interval);
    put_u16(out, b.capability);
    // Missing SEEN_MS_AGO: the dump is our first observation. Reserve MAX for unknown on the wire.
    let age_ms = if b.age_ms == u32::MAX { 0 } else { b.age_ms };
    put_u32(out, age_ms.saturating_add(elapsed_ms).min(u32::MAX - 1));
    put_u16(out, ies.len() as u16);
    out.extend_from_slice(ies);
}

/// One GET_SCAN page: as many entries from `start` as fit in a packet.
fn encode_scan_page(generation: u32, list: &[ScannedBss], start: usize, elapsed: Duration) -> Vec<u8> {
    let elapsed_ms = u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(4096);
    put_u32(&mut out, generation);
    put_u32(&mut out, list.len() as u32);
    put_u32(&mut out, start as u32);
    put_u32(&mut out, 0);
    let mut count = 0u32;
    for b in list.iter().skip(start) {
        let ies = scan_ies(&b.ies, MAX_SCAN_IES);
        let need = CTL_SCAN_ENTRY_FIXED + ies.len();
        if CTL_REPLY_HDR_LEN + out.len() + need > CTL_MAX_MSG {
            break;
        }
        encode_scan_entry(b, ies, elapsed_ms, &mut out);
        count += 1;
    }
    out[12..16].copy_from_slice(&count.to_le_bytes());
    out
}

/// A Darwin `kern_event_msg`: the 24-byte header and the data (`kev_post_msg`: total_size is the header plus the
/// data, no padding).
pub fn kev_message(id: u32, vendor: u32, class: u32, subclass: u32, code: u32, data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(KEV_MSG_HEADER_SIZE + data.len());
    put_u32(&mut m, (KEV_MSG_HEADER_SIZE + data.len()) as u32);
    put_u32(&mut m, vendor);
    put_u32(&mut m, class);
    put_u32(&mut m, subclass);
    put_u32(&mut m, id);
    put_u32(&mut m, code);
    m.extend_from_slice(data);
    m
}

/// An Apple80211 event's data: the 16-byte interface name ("en0"), then the event's record.
pub fn apple80211_event_data(payload: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; 16 + payload.len()];
    d[..3].copy_from_slice(b"en0");
    d[16..].copy_from_slice(payload);
    d
}

/// `struct net_event_data` of en0: IFNET_FAMILY_ETHERNET (2), unit 0, name "en".
pub fn net_event_data() -> [u8; 24] {
    let mut d = [0u8; 24];
    d[0..4].copy_from_slice(&2u32.to_le_bytes());
    d[8..10].copy_from_slice(b"en");
    d
}

/// `struct kev_in_data` of en0's IPv4 address (bsd/netinet/in_var.h): the link data, the address, its network,
/// netmask, subnet, subnet mask, broadcast and destination (network byte order addresses, host order masks).
pub fn kev_in_data(ip: Ipv4Addr, prefix: u8) -> [u8; 52] {
    let mut d = [0u8; 52];
    d[..24].copy_from_slice(&net_event_data());
    let mask = u32::from(prefix_to_netmask(prefix));
    let addr = u32::from(ip);
    let net = addr & mask;
    d[24..28].copy_from_slice(&ip.octets());
    d[28..32].copy_from_slice(&net.to_ne_bytes());
    d[32..36].copy_from_slice(&mask.to_ne_bytes());
    d[36..40].copy_from_slice(&net.to_ne_bytes());
    d[40..44].copy_from_slice(&mask.to_ne_bytes());
    d[44..48].copy_from_slice(&(addr | !mask).to_be_bytes());
    d
}

/// APPLE80211_M_LINK_CHANGED's 32-byte record (`OneiOSWifi.cpp` link_event).
pub fn link_event_payload(up: bool, rssi: i32, noise: i32, involuntary: bool, reason: u32) -> [u8; 32] {
    let mut d = [0u8; 32];
    d[0] = u8::from(!up);
    d[4..8].copy_from_slice(&rssi.to_le_bytes());
    d[8..10].copy_from_slice(&((rssi - noise) as u16).to_le_bytes());
    d[10..12].copy_from_slice(&(noise as u16).to_le_bytes());
    d[16] = u8::from(involuntary);
    d[20..24].copy_from_slice(&reason.to_le_bytes());
    d
}

/// APPLE80211_M_RSSI_CHANGED's 592-byte link quality record: RSSI valid (0x00) and RSSI (0x04), noise valid (0x0e)
/// and noise (0x10), transmit and receive rate in kb/s (0x90, 0x98).
pub fn lqm_payload(rssi: i32, noise: i32, rate_mbps: u32) -> Vec<u8> {
    let mut d = vec![0u8; LQM_SIZE];
    d[0x00] = 1;
    d[0x04..0x08].copy_from_slice(&rssi.to_le_bytes());
    d[0x0e] = 1;
    d[0x10..0x12].copy_from_slice(&(noise as i16).to_le_bytes());
    let kbps = rate_mbps.saturating_mul(1000);
    d[0x90..0x94].copy_from_slice(&kbps.to_le_bytes());
    d[0x98..0x9c].copy_from_slice(&kbps.to_le_bytes());
    d
}

/// ASSOC_DONE's 540-byte record of the 656-byte layout: the first attempt's BSSID, the result at 0x214 and its
/// validity at 0x218.
pub fn assoc_done_payload(result: u8, bssid: [u8; 6]) -> Vec<u8> {
    let mut d = vec![0u8; ASSOC_EVENT27_SIZE];
    d[..6].copy_from_slice(&bssid);
    d[0x214..0x218].copy_from_slice(&u32::from(result).to_le_bytes());
    d[0x218..0x21c].copy_from_slice(&1u32.to_le_bytes());
    d
}

/// An event socket's filter (SIOCSKEVFILT), matched as XNU's `kev_post_msg` does: vendor first, then class, then
/// subclass, each 0 meaning any. A new socket's vendor is 0xffffffff: no event until the filter is set (kev_attach).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KevFilter {
    pub vendor: u32,
    pub class: u32,
    pub subclass: u32,
}

impl Default for KevFilter {
    fn default() -> Self {
        KevFilter { vendor: u32::MAX, class: 0, subclass: 0 }
    }
}

impl KevFilter {
    pub fn matches(&self, vendor: u32, class: u32, subclass: u32) -> bool {
        if self.vendor == KEV_ANY {
            return true;
        }
        if self.vendor != vendor {
            return false;
        }
        if self.class == KEV_ANY {
            return true;
        }
        self.class == class && (self.subclass == KEV_ANY || self.subclass == subclass)
    }
}

/// What the radio does for the control (the phone's [`RealRadio`]; a fake in the tests). Called on the worker
/// thread only, one call at a time; a join's result comes back as [`SupEvent`]s through [`Ctl::enqueue`].
trait Radio: Send {
    /// Power on: the interface up, ready to scan. Power off: leave the network, drop its address and route.
    fn power(&mut self, on: bool) -> Result<(), i32>;
    /// One active scan (probing `ssid` too when given); every BSS seen. `joined` is whether the station is associated.
    fn scan(&mut self, ssid: Option<&[u8]>, joined: bool) -> Result<Vec<ScannedBss>, i32>;
    /// Starts a join; the result comes as `SupEvent::Joined` / `JoinFailed`.
    fn join(&mut self, join: &OwJoin, ies: Option<&[u8]>) -> Result<(), i32>;
    /// Identifies callbacks for the most recent selection, independent of the AP.
    fn selection(&self) -> u64 {
        0
    }
    /// Only while scanning for a selected AP, before authentication starts.
    fn reselect(&mut self) -> bool {
        false
    }
    /// Snapshot from the supplicant's completion, without waiting on IP setup.
    fn association(&self) -> Option<([u8; 6], u32)> {
        None
    }
    /// After `Joined`: address, routes, DNS, power save. The configured link, None without an address.
    fn configure(&mut self, ssid: &[u8], bssid: Option<[u8; 6]>, wait: &LeaseWait) -> Option<InterfaceLink>;
    fn lease_deadline(&self) -> Option<Instant> {
        None
    }
    /// A changed IP configuration, including loss of a lease while still associated.
    fn refresh_lease(&mut self, _state: &LiveWifi, _wait: &LeaseWait) -> Option<Option<InterfaceLink>> {
        None
    }
    fn pdn_deadline(&self) -> Option<Instant> {
        None
    }
    fn refresh_pdn(&mut self) {}
    /// Leaves the network (or the join under way) and drops the address and route.
    fn leave(&mut self);
    /// The link went away by itself: drop the address and route.
    fn link_lost(&mut self);
    /// Read the current AP too, since an ordinary roam can change bands.
    fn sample(&mut self) -> (bool, NlLinkInfo);
    /// The session's own cellular bearer came up (`cell_link.rs`): its resolvers, then the plan again with the
    /// cellular link as it is now (the start found none).
    fn cell_changed(&mut self, _bearer: HostLink) {}
    /// IRadio did not start; only an idle IRadio-owned route may switch to legacy discovery.
    fn iradio_start_failed(&mut self) {}
    /// The way back to One UI: restores everything this session changed.
    fn teardown(&mut self);
}

enum Cmd {
    Power(bool),
    Scan,
    ScanReused,
    Join(JoinRequest),
    Disconnect,
    Sup(u64, SupEvent),
    /// The cellular bearer changed ([`CellNotifier`]).
    Cell(HostLink),
    /// IRadio failed before taking ownership; allow only an idle IRadio plan to discover legacy cellular.
    IRadioStartFailed,
}

impl Cmd {
    fn ends_association(&self) -> bool {
        matches!(self, Self::Disconnect | Self::Power(false))
    }
}

#[derive(Default)]
struct ScanCache {
    // CURRENT_NETWORK must keep the associated AP's RSN and capabilities even when
    // a subsequent scan omits it or SCANCACHE_CLEAR clears the discovery list.
    current: Option<ScannedBss>,
    generation: u32,
    list: Vec<ScannedBss>,
    /// Only a fresh dump resets this anchor. Reuse advances generation, never the observation.
    stored_at: Option<Instant>,
    good_until: Option<Instant>,
    /// A scan is queued or running: another request gets its SCAN_DONE.
    busy: bool,
    /// Directed hidden-SSID probe requested for the pending/next scan.
    directed: Option<Vec<u8>>,
}

impl ScanCache {
    /// Whether a wildcard scan request at `now` can reuse the last good scan without taking the radio off-channel.
    fn can_reuse(&self, now: Instant, joined: bool, mode: onebridges::switches::JoinedScan) -> bool {
        if self.directed.is_some() || self.good_until.is_none() {
            return false;
        }
        if self.good_until.is_some_and(|t| now < t) {
            return true;
        }
        let window = scan_reuse_window(joined, mode);
        self.stored_at.is_some_and(|t| now.saturating_duration_since(t) < window)
    }

    /// Persist neither a network nor an AP here. Scope selection to this
    /// iOS request, keeping the chosen BSSID and its security IEs together.
    fn association<'a>(&'a self, req: &JoinRequest, now: Instant) -> (Option<&'a ScannedBss>, bool) {
        let wildcard = req.bssid == [0; 6] || req.bssid == [0xff; 6];
        let same = self.list.iter().filter(|b| b.ssid == req.ssid);
        let strongest = same.clone().filter(|b| wildcard || b.bssid == req.bssid).max_by_key(|b| b.rssi_dbm);
        let Some(reference) = strongest else { return (None, false) };
        let Some(stored) = self.stored_at.filter(|_| self.good_until.is_some_and(|end| now < end)) else {
            return (strongest, false);
        };
        let elapsed = now.saturating_duration_since(stored);
        let fresh = |b: &ScannedBss| {
            b.bssid != [0; 6]
                && b.bssid[0] & 1 == 0
                && !b.ies.is_empty()
                && (b.age_ms == u32::MAX || Duration::from_millis(b.age_ms.into()) + elapsed <= SCAN_REUSE)
        };
        if !wildcard {
            // A user or CoreWiFi choice wins, on any band. As on GET_SCAN,
            // a driver without SEEN_MS_AGO was first observed at dump time.
            return (strongest, fresh(reference));
        }
        let security = security_parse(&reference.ies);
        if req.key_kind == KEY_PMK && security.sae_only() {
            // An ESS can offer only SAE at 6 GHz and PSK on the other
            // bands. A wildcard PMK join is already a request for PSK.
            // Plan it against a matching AP, without pinning or retrying
            // with a different authentication method after a rejection.
            let compatible = same
                .filter(|b| {
                    if !fresh(b) || b.capability & 0x10 == 0 || b.freq_mhz >= 5925 {
                        return false;
                    }
                    let s = security_parse(&b.ies);
                    s.rsn && (s.psk || s.psk_sha256) && (s.ccmp || s.gcmp) && !s.eap && !s.owe && !s.wpa && !s.tkip
                })
                .max_by_key(|b| b.rssi_dbm);
            return (compatible.or(strongest), false);
        }
        // If iOS specified only the SSID, prefer a strong 5 GHz radio on
        // the same protected network. Leave weak, open, hidden, 6 GHz and
        // ambiguous security cases to the supplicant's normal scoring.
        if req.key_kind == KEY_NONE || same.clone().any(|b| b.freq_mhz >= 5925 && fresh(b)) {
            return (strongest, false);
        }
        if !security.rsn || !(security.psk || security.psk_sha256 || security.sae) || security.eap || security.owe {
            return (strongest, false);
        }
        let preferred = same
            .filter(|b| {
                (5000..5925).contains(&b.freq_mhz)
                    && (-65..0).contains(&b.rssi_dbm)
                    && fresh(b)
                    && b.capability & 0x10 != 0
                    && security_parse(&b.ies) == security
            })
            .max_by_key(|b| b.rssi_dbm);
        (preferred.or(strongest), preferred.is_some())
    }
}

/// Maximum concurrent guest clients on `<scratch>/wifi.sock`.
const MAX_CLIENTS: usize = 64;

struct Client {
    fd: OwnedFd,
    subscriber: bool,
    filter: KevFilter,
    dead: bool,
}

/// The control's shared state: the server thread, the worker thread and [`NetUplink`].
struct Ctl {
    live: Mutex<LiveWifi>,
    scan: Mutex<ScanCache>,
    queue: Mutex<VecDeque<Cmd>>,
    lease_wait: LeaseWait,
    cv: Condvar,
    clients: Mutex<Vec<Client>>,
    kev_id: AtomicU32,
    events_dropped: AtomicU32,
    stop: AtomicBool,
    awdl_wake: OnceLock<Arc<OwnedFd>>,
    coex: Arc<RadioCoex>,
}

fn awdl_infra(live: &LiveWifi) -> u16 {
    if live.link == LINK_UP {
        live.freq_mhz.try_into().unwrap_or(0)
    } else {
        0
    }
}

impl Ctl {
    fn new(initial: LiveWifi) -> Self {
        Ctl {
            live: Mutex::new(initial),
            scan: Mutex::new(ScanCache::default()),
            queue: Mutex::new(VecDeque::new()),
            lease_wait: LeaseWait::new(),
            cv: Condvar::new(),
            clients: Mutex::new(Vec::new()),
            kev_id: AtomicU32::new(0),
            events_dropped: AtomicU32::new(0),
            stop: AtomicBool::new(false),
            awdl_wake: OnceLock::new(),
            coex: Arc::new(RadioCoex::default()),
        }
    }

    fn live_snapshot(&self) -> LiveWifi {
        self.live.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn with_live<R>(&self, f: impl FnOnce(&mut LiveWifi) -> R) -> R {
        let mut live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
        let old = (live.powered, awdl_infra(&live));
        let result = f(&mut live);
        let new = (live.powered, awdl_infra(&live));
        if old != new {
            self.coex.infra.store(new.1, Ordering::Release);
            if let Some(wake) = self.awdl_wake.get() {
                awdl_link::wake(wake.as_raw_fd());
            }
        }
        result
    }

    fn enqueue(&self, cmd: Cmd) {
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if let Cmd::Sup(selection, SupEvent::Disconnected { .. } | SupEvent::Died) = &cmd {
            if *selection == self.lease_wait.selection.load(Ordering::Relaxed) {
                self.lease_wait.cancel();
            }
        }
        queue.push_back(cmd);
        drop(queue);
        self.cv.notify_all();
    }

    fn stop_worker(&self) {
        // Couple the stop flag to the condition variable's mutex so a
        // worker between checking the flag and waiting cannot miss the wake.
        let _queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        self.stop.store(true, Ordering::Release);
        self.lease_wait.cancel();
        self.cv.notify_all();
    }

    /// A single worker processes the commands in order. Any new join, leave
    /// or power-off supersedes this attempt. Keep admission and publication of
    /// the result mutually exclusive, including the nonblocking event send.
    /// Never hold this guard over a radio call, DHCP or another enqueue.
    fn join_publication(&self) -> Option<MutexGuard<'_, VecDeque<Cmd>>> {
        let queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        (!self.stop.load(Ordering::Acquire) && !queue.iter().any(|c| c.ends_association() || matches!(c, Cmd::Join(_))))
            .then_some(queue)
    }

    /// Acknowledge a guest power or disconnect request against the same state
    /// used by GET_STATE and CURRENT_BSS. The worker may be waiting for DHCP.
    /// The control thread never waits for the supplicant to dismantle a link.
    fn request_link_change(&self, power: Option<bool>) {
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if self.clear_link(power, false, 0) {
            self.lease_wait.cancel();
            queue.push_back(power.map_or(Cmd::Disconnect, Cmd::Power));
            drop(queue);
            self.cv.notify_all();
        }
    }

    /// Called under the command queue lock. None disconnects the current
    /// network but leaves the radio and the scan list available to iOS.
    fn clear_link(&self, power: Option<bool>, involuntary: bool, reason: u32) -> bool {
        let Some(old) = self.with_live(|live| {
            match power {
                Some(on) if live.powered == on => return None,
                None if !matches!(live.link, LINK_UP | LINK_AUTH | LINK_ASSOC) => return None,
                _ => {}
            }
            let old = live.clone();
            if let Some(on) = power {
                live.powered = on;
                if !on {
                    live.power_cycle = live.power_cycle.wrapping_add(1);
                }
            }
            live.set_down();
            Some(old)
        }) else {
            return false;
        };
        {
            let mut cache = self.scan.lock().unwrap_or_else(PoisonError::into_inner);
            cache.current = None;
            if power == Some(false) {
                *cache = ScanCache { generation: cache.generation.wrapping_add(1), ..Default::default() };
            }
        }
        if old.link == LINK_UP {
            self.post_left(&old, involuntary, reason);
        }
        if power.is_some() {
            self.post_80211(APPLE80211_M_POWER_CHANGED, &[]);
        }
        true
    }

    fn post_left(&self, old: &LiveWifi, involuntary: bool, reason: u32) {
        self.post_80211(APPLE80211_M_SSID_CHANGED, &[]);
        self.post_80211(APPLE80211_M_BSSID_CHANGED, &[]);
        self.post_dl(KEV_DL_LINK_OFF);
        if let Some((ip, prefix)) = old.ipv4 {
            self.post_inet(KEV_INET_ADDR_DELETED, ip, prefix);
        }
        self.post_80211(
            APPLE80211_M_LINK_CHANGED,
            &link_event_payload(false, old.rssi_dbm, old.noise_dbm, involuntary, reason),
        );
    }

    /// Sends one kernel event to every subscriber whose filter takes it. Never blocks: a subscriber whose socket is
    /// full loses the event (counted, the first ones logged).
    fn post(&self, vendor: u32, class: u32, subclass: u32, code: u32, data: &[u8]) {
        let id = self.kev_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let msg = kev_message(id, vendor, class, subclass, code, data);
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        for c in clients.iter_mut().filter(|c| !c.dead && c.subscriber && c.filter.matches(vendor, class, subclass)) {
            // SAFETY: a connected socket we own; `msg` is readable for its length.
            let n = unsafe {
                libc::send(c.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::EPIPE | libc::ECONNRESET | libc::ENOTCONN | libc::EBADF)) {
                    c.dead = true;
                } else {
                    let dropped = self.events_dropped.fetch_add(1, Ordering::Relaxed);
                    if dropped < 8 {
                        loge!(
                            "ikernel: wifi control: event {}/{} not delivered to fd {}: {}",
                            class,
                            code,
                            c.fd.as_raw_fd(),
                            err
                        );
                    }
                }
            }
        }
    }

    fn post_80211(&self, code: u32, payload: &[u8]) {
        let data = apple80211_event_data(payload);
        self.post(KEV_VENDOR_APPLE, KEV_IEEE80211_CLASS, KEV_APPLE80211_EVENT_SUBCLASS, code, &data);
    }

    fn post_dl(&self, code: u32) {
        self.post(KEV_VENDOR_APPLE, KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, code, &net_event_data());
    }

    fn post_inet(&self, code: u32, ip: Ipv4Addr, prefix: u8) {
        self.post(KEV_VENDOR_APPLE, KEV_NETWORK_CLASS, KEV_INET_SUBCLASS, code, &kev_in_data(ip, prefix));
    }

    /// One request of a client: the reply (rc, payload), or None when the op takes no reply.
    fn request(&self, client_fd: i32, op: u16, payload: &[u8]) -> Option<(i32, Vec<u8>)> {
        match op {
            CTL_OP_SUBSCRIBE | CTL_OP_FILTER => {
                let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(c) = clients.iter_mut().find(|c| c.fd.as_raw_fd() == client_fd) {
                    c.subscriber = true;
                    if op == CTL_OP_FILTER && payload.len() >= 12 {
                        c.filter = KevFilter {
                            vendor: le_u32(payload, 0),
                            class: le_u32(payload, 4),
                            subclass: le_u32(payload, 8),
                        };
                    }
                }
                None
            }
            CTL_OP_GET_STATE => {
                let mut st = self.live_snapshot();
                st.scan_gen = self.scan.lock().unwrap_or_else(PoisonError::into_inner).generation;
                Some((0, st.encode().to_vec()))
            }
            CTL_OP_SET_POWER => {
                let on = payload.first().copied().unwrap_or(0) != 0;
                self.request_link_change(Some(on));
                Some((0, Vec::new()))
            }
            CTL_OP_SCAN => {
                // Order admission with power changes and scan publication.
                let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
                let (powered, joined) = self.with_live(|l| (l.powered, l.link == LINK_UP));
                if !powered {
                    return Some((-libc::ENETDOWN, Vec::new()));
                }
                let ssid = payload
                    .first()
                    .map(|&n| usize::from(n).min(32))
                    .filter(|&n| n > 0 && payload.len() > n)
                    .map(|n| payload[1..1 + n].to_vec());
                let mut cache = self.scan.lock().unwrap_or_else(PoisonError::into_inner);
                if ssid.is_some() {
                    cache.directed = ssid;
                }
                if cache.busy {
                    return Some((0, Vec::new())); // gets the running scan's SCAN_DONE
                }
                cache.busy = true;
                let mode = onebridges::switches::wifi().joined_scan;
                let reuse = cache.can_reuse(Instant::now(), joined, mode);
                drop(cache);
                queue.push_back(if reuse { Cmd::ScanReused } else { Cmd::Scan });
                drop(queue);
                self.cv.notify_all();
                Some((0, Vec::new()))
            }
            CTL_OP_CURRENT_BSS => {
                let cache = self.scan.lock().unwrap_or_else(PoisonError::into_inner);
                Some((0, encode_scan_page(cache.generation, cache.current.as_slice(), 0, Duration::ZERO)))
            }
            CTL_OP_GET_SCAN => {
                let start = le_u32(payload, 0) as usize;
                let cache = self.scan.lock().unwrap_or_else(PoisonError::into_inner);
                let elapsed = cache.stored_at.map_or(Duration::ZERO, |t| t.elapsed());
                Some((0, encode_scan_page(cache.generation, &cache.list, start, elapsed)))
            }
            CTL_OP_JOIN => {
                let Some(req) = JoinRequest::decode(payload) else { return Some((-libc::EINVAL, Vec::new())) };
                match req.to_ow_join() {
                    Ok(mut j) => j.wipe(),
                    Err(e) => return Some((e, Vec::new())),
                }
                // The worker must see the replacement as soon as the guest
                // can see ASSOC_RUNNING, even mid-callback on the other thread.
                let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
                if !self.with_live(|l| l.powered) {
                    self.with_live(|l| l.assoc_result = ASSOC_FAILED);
                    if req.modern {
                        self.post_80211(APPLE80211_M_ASSOC_DONE, &assoc_done_payload(ASSOC_FAILED, req.bssid));
                    } else {
                        self.post_80211(APPLE80211_M_ASSOC_DONE, &[]);
                    }
                    return Some((-libc::ENXIO, Vec::new()));
                }
                // The join is under way from the request on: ASSOCIATE_RESULT reads "running" at once.
                self.with_live(|l| {
                    l.assoc_result = ASSOC_RUNNING;
                    if l.link != LINK_UP {
                        l.link = LINK_AUTH;
                    }
                });
                self.lease_wait.cancel();
                queue.push_back(Cmd::Join(req));
                drop(queue);
                self.cv.notify_all();
                Some((0, Vec::new()))
            }
            CTL_OP_DISCONNECT => {
                self.request_link_change(None);
                Some((0, Vec::new()))
            }
            CTL_OP_SCAN_CLEAR => {
                let mut cache = self.scan.lock().unwrap_or_else(PoisonError::into_inner);
                cache.list.clear();
                cache.stored_at = None;
                cache.good_until = None;
                Some((0, Vec::new()))
            }
            _ => Some((-libc::EOPNOTSUPP, Vec::new())),
        }
    }
}

/// An iOS-initiated join under way.
struct Pending {
    ssid: Vec<u8>,
    bssid: [u8; 6],
    deadline: Instant,
    reselect_at: Option<Instant>,
    modern: bool,
    keyed: bool,
}

/// The worker: carries out the radio's commands one at a time, keeps [`LiveWifi`] and posts the events.
struct Worker {
    ctl: Arc<Ctl>,
    radio: Box<dyn Radio>,
    pending: Option<Pending>,
    reuse_done_at: Option<Instant>,
    next_sample: Option<Instant>,
    /// The last RSSI_CHANGED record's (RSSI, rate); None: the next joined state posts one.
    signal_sent: Option<(i32, u32)>,
}

impl Worker {
    fn run(mut self) -> Box<dyn Radio> {
        loop {
            let Some(cmd) = self.next_command() else { break };
            match cmd {
                Some(c) => {
                    self.handle(c);
                    // A busy command queue must not postpone cellular handoff indefinitely.
                    if self.radio.pdn_deadline().is_some_and(|t| t <= Instant::now()) {
                        self.radio.refresh_pdn();
                    }
                }
                None => self.timers(),
            }
        }
        self.pending = None;
        self.radio
    }

    /// The next command, or Some(None) when a timer is due, or None when the control stops.
    fn next_command(&mut self) -> Option<Option<Cmd>> {
        let mut q = self.ctl.queue.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if self.ctl.stop.load(Ordering::Acquire) {
                return None;
            }
            if let Some(c) = q.pop_front() {
                return Some(Some(c));
            }
            let due = [
                self.pending.as_ref().map(|p| p.reselect_at.unwrap_or(p.deadline)),
                self.reuse_done_at,
                self.next_sample,
                self.radio.lease_deadline(),
                self.radio.pdn_deadline(),
            ]
            .into_iter()
            .flatten()
            .min();
            match due {
                Some(t) => {
                    let now = Instant::now();
                    if t <= now {
                        return Some(None);
                    }
                    q = self.ctl.cv.wait_timeout(q, t - now).unwrap_or_else(PoisonError::into_inner).0;
                }
                None => q = self.ctl.cv.wait(q).unwrap_or_else(PoisonError::into_inner),
            }
        }
    }

    fn handle(&mut self, cmd: Cmd) {
        // Discard work made obsolete while the worker was doing radio I/O.
        // A new scan or join *after* power-on is behind the power commands.
        if matches!(cmd, Cmd::Scan | Cmd::ScanReused | Cmd::Join(_)) {
            let queue = self.ctl.queue.lock().unwrap_or_else(PoisonError::into_inner);
            if queue.iter().any(|c| matches!(c, Cmd::Power(false)))
                || (matches!(cmd, Cmd::Join(_)) && queue.iter().any(Cmd::ends_association))
            {
                return;
            }
        }
        match cmd {
            Cmd::Power(on) => self.power(on),
            Cmd::Scan => self.scan(),
            Cmd::ScanReused => {
                // A queued off-on cycle or disconnect may have invalidated reuse since admission.
                let joined = self.ctl.with_live(|l| l.link == LINK_UP);
                let mode = onebridges::switches::wifi().joined_scan;
                let reuse = self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner).can_reuse(
                    Instant::now(),
                    joined,
                    mode,
                );
                if reuse {
                    self.reuse_done_at = Some(Instant::now() + SCAN_REUSE_DELAY);
                } else {
                    self.scan();
                }
            }
            Cmd::Join(req) => self.join(req),
            Cmd::Disconnect => self.disconnect(),
            Cmd::Cell(bearer) => self.radio.cell_changed(bearer),
            Cmd::IRadioStartFailed => self.radio.iradio_start_failed(),
            Cmd::Sup(selection, ev) => {
                if selection != self.radio.selection() {
                    return;
                }
                // Avoid even attempting a radio retry for a superseded join.
                // Radio calls can block, so check again at publication.
                if self.pending.is_some() && self.ctl.join_publication().is_none() {
                    return;
                }
                self.supplicant_event(ev);
            }
        }
    }

    fn timers(&mut self) {
        let now = Instant::now();
        if self.pending.as_ref().is_some_and(|p| p.deadline <= now) {
            logi!("ikernel: wifi control: join: no result in {} s", JOIN_TIMEOUT.as_secs());
            self.radio.leave();
            self.join_failed(ASSOC_TIMEOUT);
        } else if self.pending.as_ref().and_then(|p| p.reselect_at).is_some_and(|t| t <= now) {
            self.retry_selection();
        }
        if self.reuse_done_at.is_some_and(|t| t <= now) {
            self.reuse_done_at = None;
            let mut queue = self.ctl.queue.lock().unwrap_or_else(PoisonError::into_inner);
            if !queue.iter().any(|c| matches!(c, Cmd::Power(false))) {
                let joined = self.ctl.with_live(|l| l.link == LINK_UP);
                let mode = onebridges::switches::wifi().joined_scan;
                let mut cache = self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner);
                // The guest can clear the cache, disconnect, or ask for a specific network
                // during the delayed completion. Do not announce stale results.
                if !cache.can_reuse(now, joined, mode) {
                    queue.push_back(Cmd::Scan);
                } else {
                    cache.busy = false;
                    cache.generation = cache.generation.wrapping_add(1);
                    drop(cache);
                    self.ctl.post_80211(APPLE80211_M_SCAN_DONE, &[]);
                }
            }
        }
        if self.next_sample.is_some_and(|t| t <= now) {
            self.sample();
        }
        if self.radio.lease_deadline().is_some_and(|t| t <= now) {
            let st = self.ctl.live_snapshot();
            if let Some(link) = self.radio.refresh_lease(&st, &self.ctl.lease_wait) {
                self.update_address(link.as_ref());
            }
        }
        if self.radio.pdn_deadline().is_some_and(|t| t <= now) {
            self.radio.refresh_pdn();
        }
    }

    // DHCP never tears down a healthy Wi-Fi association. Publish only actual IP address changes.
    fn update_address(&self, link: Option<&InterfaceLink>) {
        let Some(_admission) = self.ctl.join_publication() else { return };
        if self.ctl.lease_wait.cancelled() {
            // A matching radio disconnect can race a successful lease
            // while its event is still in the worker queue.
            return;
        }
        let (old, new, recovered) = self.ctl.with_live(|live| {
            if !live.powered || live.link != LINK_UP || live.assoc_result != ASSOC_OK {
                // Another join can be admitted on the command socket while DHCP
                // finishes. Its result must stay pending until its own callback.
                return (None, None, None);
            }
            let old = live.ipv4;
            if let (None, Some(l)) = (old, link) {
                // A roam or a callback without a BSSID can require a correction
                // once the driver reports its station information.
                let prev_bssid = live.bssid;
                live.set_up(l, live.keyed);
                return (old, live.ipv4, Some((live.clone(), prev_bssid)));
            }
            live.ipv4 = link.map(|l| (l.ip, l.prefix));
            live.gateway = link.and_then(|l| l.gateway);
            live.dns = link.map_or_else(Vec::new, |l| l.dns.iter().copied().take(4).collect());
            (old, live.ipv4, None)
        });
        if let Some((st, prev_bssid)) = recovered {
            if st.bssid != prev_bssid {
                self.remember_current_bss(st.bssid, &st.ssid);
                self.ctl.post_80211(APPLE80211_M_BSSID_CHANGED, &[]);
            }
        }
        if old != new {
            if let Some((ip, prefix)) = old {
                self.ctl.post_inet(KEV_INET_ADDR_DELETED, ip, prefix);
            }
            if let Some((ip, prefix)) = new {
                self.ctl.post_inet(KEV_INET_NEW_ADDR, ip, prefix);
            }
        }
    }

    fn power(&mut self, on: bool) {
        if !on {
            self.reuse_done_at = None;
            self.retire_association();
        }
        if let Err(e) = self.radio.power(on) {
            loge!("ikernel: wifi control: power {}: errno {}", u8::from(on), -e);
            // Reconcile a failed transition unless the guest has already
            // requested another. Never restore the identity of a former AP.
            let queue = self.ctl.queue.lock().unwrap_or_else(PoisonError::into_inner);
            if !queue.iter().any(|c| matches!(c, Cmd::Power(_))) {
                self.ctl.clear_link(Some(!on), false, 0);
            }
            return;
        }
        logi!("ikernel: wifi control: power {}", u8::from(on));
    }

    fn store_scan(&self, list: Vec<ScannedBss>, good: bool) -> usize {
        let mut cache = self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner);
        let n = list.len();
        if let Some(current) = &mut cache.current {
            if let Some(fresh) = list.iter().find(|b| b.bssid == current.bssid && b.ssid == current.ssid) {
                *current = fresh.clone();
            }
        }
        cache.list = list;
        cache.generation = cache.generation.wrapping_add(1);
        let now = Instant::now();
        cache.stored_at = Some(now);
        cache.good_until = good.then_some(now + SCAN_REUSE);
        cache.busy = false;
        n
    }

    fn scan(&mut self) {
        // Take the target under the same power fence as admission. A stale
        // worker must not consume a target from a subsequent off/on cycle.
        let queue = self.ctl.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if queue.iter().any(|c| matches!(c, Cmd::Power(false))) {
            return;
        }
        if !self.ctl.with_live(|l| l.powered) {
            self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner).busy = false;
            return;
        }
        let joined = self.ctl.with_live(|l| {
            if l.link == LINK_IDLE {
                l.link = LINK_SCANNING;
            }
            l.link == LINK_UP
        });
        let ssid = self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner).directed.take();
        drop(queue);
        let result = self.radio.scan(ssid.as_deref(), joined);
        self.finish_scan(ssid, result);
    }

    fn finish_scan(&self, ssid: Option<Vec<u8>>, result: Result<Vec<ScannedBss>, i32>) {
        let mut queue = self.ctl.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if queue.iter().any(|c| matches!(c, Cmd::Power(false))) {
            return;
        }
        self.ctl.with_live(|l| {
            if l.link == LINK_SCANNING {
                l.link = LINK_IDLE;
            }
        });
        {
            let mut cache = self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner);
            if cache.directed.is_some() && cache.directed != ssid {
                // The current radio call did not probe the requested SSID.
                // Queue behind pending link changes and coalesce repeated requests.
                queue.push_back(Cmd::Scan);
                return;
            }
            cache.directed = None;
        }
        let (n, summary, err) = match result {
            Ok(list) => {
                let summary = scan_summary(&list);
                (self.store_scan(list, true), summary, 0)
            }
            Err(e) => {
                self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner).busy = false;
                (0, scan_summary(&[]), e)
            }
        };
        static SHOWN: AtomicU32 = AtomicU32::new(0);
        if SHOWN.fetch_add(1, Ordering::Relaxed) < 20 {
            logi!("ikernel: wifi control: scan done: {} networks ({}; errno {})", n, summary, -err);
        }
        self.ctl.post_80211(APPLE80211_M_SCAN_DONE, &[]);
    }

    fn retry_selection(&mut self) -> bool {
        let Some(p) = self.pending.as_mut() else { return false };
        if p.reselect_at.take().is_none() || Instant::now() >= p.deadline || !self.radio.reselect() {
            return false;
        }
        p.bssid = [0; 6];
        if let Some(_admission) = self.ctl.join_publication() {
            self.ctl.with_live(|l| l.bssid = [0; 6]);
        }
        logi!("ikernel: wifi control: AP unavailable before authentication, automatic selection");
        true
    }

    fn join(&mut self, req: JoinRequest) {
        // A request admitted during power-up can outlive a failed radio start.
        if !self.ctl.with_live(|l| l.powered) {
            self.publish_failure(ASSOC_FAILED, req.modern, req.bssid);
            return;
        }
        let Ok(mut join) = req.to_ow_join() else { return };
        if self.pending.is_some() {
            self.radio.leave(); // the earlier join is cut short: iOS's newest request wins
            self.pending = None;
        } else if self.ctl.with_live(|l| l.link == LINK_UP) {
            self.radio.leave();
            self.left(false, 0);
        }
        let ies = {
            let cache = self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner);
            let (entry, select) = cache.association(&req, Instant::now());
            join.bssid = entry.filter(|_| select).map_or([0; 6], |b| b.bssid);
            if let Some(b) = entry.filter(|_| select) {
                logi!(
                    "ikernel: wifi control: association target {} MHz ({}), {} dBm",
                    b.freq_mhz,
                    if req.bssid == b.bssid { "iOS" } else { "band preference" },
                    b.rssi_dbm
                );
            }
            entry.map(|b| b.ies.clone())
        };
        logi!(
            "ikernel: wifi control: join: a network name of {} bytes, {}{}",
            req.ssid.len(),
            match req.key_kind {
                KEY_PMK => "a PSK",
                KEY_PASSPHRASE => "a passphrase",
                _ => "open",
            },
            if ies.is_some() { "" } else { ", not in the last scan" }
        );
        let keyed = req.key_kind != KEY_NONE;
        // Only a preference invented by this worker may be relaxed. An
        // explicit BSSID from Apple80211 belongs to the guest.
        let prefer = join.bssid != [0; 6] && join.bssid != req.bssid;
        self.start_join(join, ies, req.modern, keyed, prefer);
    }

    fn start_join(&mut self, mut join: OwJoin, ies: Option<Vec<u8>>, modern: bool, keyed: bool, prefer: bool) {
        let rc = self.radio.join(&join, ies.as_deref());
        let ssid = join.ssid().to_vec();
        let bssid = join.bssid;
        join.wipe();
        match rc {
            Ok(()) => {
                if let Some(_admission) = self.ctl.join_publication() {
                    self.ctl.with_live(|l| {
                        l.link = LINK_AUTH;
                        l.assoc_result = ASSOC_RUNNING;
                        l.ssid = ssid.clone();
                        l.bssid = bssid;
                        l.keyed = keyed;
                    });
                }
                let now = Instant::now();
                let reselect_at = prefer.then_some(now + AP_SEARCH);
                self.pending = Some(Pending { ssid, bssid, deadline: now + JOIN_TIMEOUT, reselect_at, modern, keyed });
            }
            Err(e) => {
                loge!("ikernel: wifi control: join could not start: errno {}", -e);
                self.publish_failure(ASSOC_FAILED, modern, bssid);
            }
        }
    }

    fn join_failed(&mut self, result: u8) {
        let Some(p) = self.pending.take() else { return };
        self.publish_failure(result, p.modern, p.bssid);
    }

    fn publish_failure(&self, result: u8, modern: bool, bssid: [u8; 6]) {
        let Some(_admission) = self.ctl.join_publication() else { return };
        self.ctl.with_live(|l| {
            l.set_down();
            l.assoc_result = result;
        });
        logi!("ikernel: wifi control: join failed (result {})", result);
        self.post_assoc_done(result, modern, bssid);
    }

    fn post_assoc_done(&self, result: u8, modern: bool, bssid: [u8; 6]) {
        if modern {
            self.ctl.post_80211(APPLE80211_M_ASSOC_DONE, &assoc_done_payload(result, bssid));
        } else {
            self.ctl.post_80211(APPLE80211_M_ASSOC_DONE, &[]);
        }
    }

    fn retire_association(&mut self) {
        self.next_sample = None;
        self.signal_sent = None;
        if let Some(p) = self.pending.take() {
            // A canceled join should end its wait, without changing the
            // idle state or posting an event for a replacement request.
            if let Some(_admission) = self.ctl.join_publication() {
                self.post_assoc_done(ASSOC_FAILED, p.modern, p.bssid);
            }
        }
    }

    fn disconnect(&mut self) {
        logi!("ikernel: wifi control: leave");
        self.retire_association();
        self.radio.leave();
    }

    fn supplicant_event(&mut self, ev: SupEvent) {
        match ev {
            SupEvent::Joined => {
                let Some((ap, freq)) = self.radio.association() else { return };
                let selection = self.radio.selection();
                let ctl = self.ctl.clone();
                let Some(admission) = ctl.join_publication() else { return };
                if admission.iter().any(
                    |c| matches!(c, Cmd::Sup(id, SupEvent::Disconnected { .. } | SupEvent::Died) if *id == selection),
                ) {
                    return;
                }
                let Some(p) = self.pending.take() else { return };
                ctl.lease_wait.arm(selection);
                let bssid = if ap != [0; 6] { ap } else { p.bssid };
                self.joined(&p, bssid, freq);
                drop(admission);
                if let Some(link) = self.radio.configure(&p.ssid, (bssid != [0; 6]).then_some(bssid), &ctl.lease_wait) {
                    self.update_address(Some(&link));
                }
            }
            SupEvent::JoinFailed { status, code } => {
                if self.pending.is_none() {
                    return;
                }
                if matches!(
                    status,
                    onebridges::wifi::proto::OW_JOIN_NO_NETWORK | onebridges::wifi::proto::OW_JOIN_TIMEOUT
                ) && self.retry_selection()
                {
                    return;
                }
                logi!("ikernel: wifi control: join failed: status {} code {}", status, code);
                let result = match status {
                    onebridges::wifi::proto::OW_JOIN_AUTH => ASSOC_BAD_KEY,
                    onebridges::wifi::proto::OW_JOIN_TIMEOUT => ASSOC_TIMEOUT,
                    _ => ASSOC_FAILED,
                };
                self.radio.leave();
                self.join_failed(result);
            }
            SupEvent::Disconnected { code } => {
                // The bridge emits Disconnected only after COMPLETED. If the
                // link was already gone when Joined ran, it had no AP snapshot.
                if self.pending.is_some() {
                    self.radio.leave();
                    self.join_failed(ASSOC_FAILED);
                } else if self.ctl.with_live(|l| l.link == LINK_UP) {
                    logi!("ikernel: wifi control: link down (reason {})", code);
                    self.radio.link_lost();
                    self.left(true, code);
                }
            }
            SupEvent::Died => {
                if self.pending.is_some() {
                    self.join_failed(ASSOC_FAILED);
                } else if self.ctl.with_live(|l| l.link == LINK_UP) {
                    self.radio.link_lost();
                    self.left(true, 0);
                }
            }
        }
    }

    fn remember_current_bss(&self, bssid: [u8; 6], ssid: &[u8]) -> Option<(u32, i32)> {
        let mut cache = self.ctl.scan.lock().unwrap_or_else(PoisonError::into_inner);
        cache.current = cache.list.iter().find(|b| b.bssid == bssid && b.ssid == ssid).cloned();
        cache.current.as_ref().map(|b| (b.freq_mhz, b.rssi_dbm))
    }

    /// Post link and association events as soon as authentication completes.
    /// The address follows only when DHCP and the host route plan are ready.
    fn joined(&mut self, p: &Pending, bssid: [u8; 6], freq: u32) {
        let (scan_freq, rssi) = self.remember_current_bss(bssid, &p.ssid).unwrap_or_default();
        let st = self.ctl.with_live(|l| {
            l.link = LINK_UP;
            l.assoc_result = ASSOC_OK;
            l.ssid = p.ssid.clone();
            l.keyed = p.keyed;
            l.bssid = bssid;
            l.freq_mhz = if freq > 0 { freq } else { scan_freq };
            l.rssi_dbm = rssi;
            l.clone()
        });
        logi!("ikernel: wifi control: join done: associated ({} MHz), DHCP pending", st.freq_mhz);
        self.ctl.post_dl(KEV_DL_LINK_ON);
        self.post_assoc_done(ASSOC_OK, p.modern, st.bssid);
        self.ctl.post_80211(APPLE80211_M_SSID_CHANGED, &[]);
        self.ctl.post_80211(APPLE80211_M_BSSID_CHANGED, &[]);
        self.ctl.post_80211(APPLE80211_M_LINK_CHANGED, &link_event_payload(true, st.rssi_dbm, st.noise_dbm, false, 0));
        if (-126..0).contains(&st.rssi_dbm) {
            self.signal_sent = Some((st.rssi_dbm, st.tx_rate_mbps));
            self.ctl.post_80211(APPLE80211_M_RSSI_CHANGED, &lqm_payload(st.rssi_dbm, st.noise_dbm, st.tx_rate_mbps));
        }
        self.next_sample = Some(Instant::now() + SIGNAL_PERIOD);
    }

    /// The driver lost this network or left it to start a new join.
    fn left(&mut self, involuntary: bool, reason: u32) {
        self.next_sample = None;
        self.signal_sent = None;
        let _queue = self.ctl.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if self.ctl.with_live(|l| l.link == LINK_UP) {
            self.ctl.clear_link(None, involuntary, reason);
            if !involuntary {
                // The worker voluntarily leaves only to replace the AP.
                // A disconnect during the upcoming radio call must still
                // be able to cancel the replacement.
                self.ctl.with_live(|l| l.link = LINK_AUTH);
            }
        }
    }

    fn sample(&mut self) {
        if !self.ctl.with_live(|l| l.link == LINK_UP) {
            self.next_sample = None;
            return;
        }
        let (carrier, info) = self.radio.sample();
        if !carrier {
            logi!("ikernel: wifi control: link down (no carrier)");
            self.radio.link_lost();
            self.left(true, 0);
            return;
        }
        let Some(_admission) = self.ctl.join_publication() else { return };
        let (st, changed) = self.ctl.with_live(|l| {
            let changed = info.bssid.is_some_and(|b| b != l.bssid && b != [0; 6] && b[0] & 1 == 0);
            if changed {
                l.bssid = info.bssid.unwrap();
                l.freq_mhz = 0;
                l.rssi_dbm = 0;
                l.tx_rate_mbps = 0;
            }
            if let Some(f) = info.freq_mhz {
                l.freq_mhz = f;
            }
            if let Some(r) = info.rssi_dbm {
                l.rssi_dbm = r;
            }
            if let Some(r) = info.rate_mbps {
                l.tx_rate_mbps = r;
            }
            (l.clone(), changed)
        });
        if changed {
            self.remember_current_bss(st.bssid, &st.ssid);
            self.ctl.post_80211(APPLE80211_M_BSSID_CHANGED, &[]);
            self.signal_sent = None;
        }
        let due = match self.signal_sent {
            None => true,
            Some((r, t)) => {
                (st.rssi_dbm - r).abs() >= RSSI_STEP_DB
                    || if t == 0 { st.tx_rate_mbps != 0 } else { st.tx_rate_mbps.abs_diff(t) * 4 >= t }
            }
        };
        if due {
            self.signal_sent = Some((st.rssi_dbm, st.tx_rate_mbps));
            self.ctl.post_80211(APPLE80211_M_RSSI_CHANGED, &lqm_payload(st.rssi_dbm, st.noise_dbm, st.tx_rate_mbps));
        }
        self.next_sample = Some(Instant::now() + SIGNAL_PERIOD);
    }
}

/// The control's socket, server thread and worker thread.
pub struct WifiControl {
    ctl: Arc<Ctl>,
    path: String,
    wake: Arc<OwnedFd>,
    server: Option<JoinHandle<()>>,
    worker: Option<JoinHandle<Box<dyn Radio>>>,
}

impl WifiControl {
    /// Listens on `path` and starts the server and the worker with `radio`. On failure the radio comes back.
    #[allow(clippy::result_large_err)]
    fn start(
        path: &str,
        radio: Box<dyn Radio>,
        initial: LiveWifi,
        initial_scan: Vec<ScannedBss>,
    ) -> Result<WifiControl, (std::io::Error, Box<dyn Radio>)> {
        let listener = match listen_seqpacket(path) {
            Ok(fd) => fd,
            Err(e) => return Err((e, radio)),
        };
        // SAFETY: plain eventfd creation; owned below.
        let wake = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if wake < 0 {
            return Err((std::io::Error::last_os_error(), radio));
        }
        // SAFETY: `wake` is a new descriptor we own.
        let wake = Arc::new(unsafe { OwnedFd::from_raw_fd(wake) });
        // A link joined at the start is followed like one of the control's own: its signal from the first sample.
        let joined = initial.link == LINK_UP;
        let ctl = Arc::new(Ctl::new(initial));
        if !initial_scan.is_empty() {
            let mut cache = ctl.scan.lock().unwrap_or_else(PoisonError::into_inner);
            cache.list = initial_scan;
            cache.stored_at = Some(Instant::now());
            cache.generation = 1;
        }
        let worker = Worker {
            ctl: ctl.clone(),
            radio,
            pending: None,
            reuse_done_at: None,
            next_sample: joined.then(|| Instant::now() + SIGNAL_PERIOD),
            signal_sent: None,
        };
        let worker = std::thread::Builder::new().name("wifi-ctl-radio".into()).spawn(move || worker.run());
        let worker = match worker {
            Ok(h) => h,
            Err(e) => {
                // The radio moved into the closure that could not run: its Drop restored One UI's state.
                let _ = std::fs::remove_file(path);
                return Err((e, Box::new(NoRadio)));
            }
        };
        let (c2, w2) = (ctl.clone(), wake.clone());
        let server = std::thread::Builder::new().name("wifi-ctl".into()).spawn(move || serve(c2, listener, w2));
        let server = match server {
            Ok(h) => Some(h),
            Err(e) => {
                ctl.stop_worker();
                let radio = worker.join().unwrap_or_else(|_| Box::new(NoRadio));
                let _ = std::fs::remove_file(path);
                return Err((e, radio));
            }
        };
        Ok(WifiControl { ctl, path: path.to_owned(), wake, server, worker: Some(worker) })
    }

    /// Stops both threads and gives the radio back (for its teardown). Removes the socket.
    fn stop(mut self) -> Box<dyn Radio> {
        self.ctl.stop_worker();
        let one: u64 = 1;
        // SAFETY: writes 8 bytes to our eventfd to wake the server's poll.
        let _ = unsafe { libc::write(self.wake.as_raw_fd(), (&raw const one).cast(), 8) };
        if let Some(h) = self.server.take() {
            let _ = h.join();
        }
        let radio = self.worker.take().and_then(|h| h.join().ok()).unwrap_or_else(|| Box::new(NoRadio));
        self.ctl.clients.lock().unwrap_or_else(PoisonError::into_inner).clear();
        let _ = std::fs::remove_file(&self.path);
        radio
    }
}

/// The radio of a control whose worker could not be joined: nothing to restore from here.
struct NoRadio;

impl Radio for NoRadio {
    fn power(&mut self, _on: bool) -> Result<(), i32> {
        Err(-libc::ENODEV)
    }
    fn scan(&mut self, _ssid: Option<&[u8]>, _joined: bool) -> Result<Vec<ScannedBss>, i32> {
        Err(-libc::ENODEV)
    }
    fn join(&mut self, _join: &OwJoin, _ies: Option<&[u8]>) -> Result<(), i32> {
        Err(-libc::ENODEV)
    }
    fn configure(&mut self, _ssid: &[u8], _bssid: Option<[u8; 6]>, _wait: &LeaseWait) -> Option<InterfaceLink> {
        None
    }
    fn leave(&mut self) {}
    fn link_lost(&mut self) {}
    fn sample(&mut self) -> (bool, NlLinkInfo) {
        (false, NlLinkInfo::default())
    }
    fn teardown(&mut self) {}
}

/// A SOCK_SEQPACKET listener on `path` (an old socket file is replaced), mode 0600: only xnuhost's own user (the
/// ikernel processes) connects.
pub(super) fn listen_seqpacket(path: &str) -> std::io::Result<OwnedFd> {
    let fd = open_sock(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK, 0)
        .map_err(|e| std::io::Error::from_raw_os_error(-e))?;
    // SAFETY: zeroed sockaddr_un with a bounded path copy.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_bytes();
    if bytes.len() >= addr.sun_path.len() {
        return Err(std::io::Error::from_raw_os_error(libc::ENAMETOOLONG));
    }
    for (d, s) in addr.sun_path.iter_mut().zip(bytes) {
        *d = *s as libc::c_char;
    }
    let _ = std::fs::remove_file(path);
    // SAFETY: binds and listens our socket on a valid sockaddr_un.
    unsafe {
        if libc::bind(fd.as_raw_fd(), (&raw const addr).cast(), std::mem::size_of::<libc::sockaddr_un>() as u32) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::listen(fd.as_raw_fd(), 64) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    let c = CString::new(path).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: valid C path.
    unsafe { libc::chmod(c.as_ptr(), 0o600) };
    Ok(fd)
}

/// The server: one thread, blocked in poll() on the listener, the wake eventfd and every client.
fn serve(ctl: Arc<Ctl>, listener: OwnedFd, wake: Arc<OwnedFd>) {
    let mut buf = vec![0u8; CTL_MAX_MSG];
    let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(64);
    loop {
        pfds.clear();
        pfds.push(libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        pfds.push(libc::pollfd { fd: wake.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        {
            let mut clients = ctl.clients.lock().unwrap_or_else(PoisonError::into_inner);
            clients.retain(|c| !c.dead);
            pfds.extend(clients.iter().map(|c| libc::pollfd {
                fd: c.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            }));
        }
        match xh_core::fd::poll_slice(&mut pfds, -1, false) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                loge!("ikernel: wifi control: poll: {}", e);
                break;
            }
        }
        if ctl.stop.load(Ordering::Acquire) {
            break;
        }
        if pfds[1].revents != 0 {
            let mut v = 0u64;
            // SAFETY: drains our eventfd into a local.
            let _ = unsafe { libc::read(wake.as_raw_fd(), (&raw mut v).cast(), 8) };
        }
        if pfds[0].revents & libc::POLLIN != 0 {
            accept_clients(&ctl, &listener);
        }
        let mut gone: Vec<i32> = Vec::new();
        for p in pfds.iter().skip(2).filter(|p| p.revents != 0) {
            if !serve_client(&ctl, p.fd, &mut buf) {
                gone.push(p.fd);
            }
        }
        if !gone.is_empty() {
            ctl.clients
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|c| !c.dead && !gone.contains(&c.fd.as_raw_fd()));
        }
    }
}

fn accept_clients(ctl: &Ctl, listener: &OwnedFd) {
    loop {
        // SAFETY: accepts on our listening socket; the new descriptor is owned below.
        let fd = unsafe {
            libc::accept4(
                listener.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            )
        };
        if fd < 0 {
            return;
        }
        // Room for a burst of events (a join posts eight) and a full GET_SCAN page.
        let size: libc::c_int = 512 * 1024;
        // SAFETY: an int option on our socket.
        unsafe {
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, (&raw const size).cast(), 4);
        }
        // SAFETY: `fd` is a new descriptor we own.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut clients = ctl.clients.lock().unwrap_or_else(PoisonError::into_inner);
        clients.retain(|c| !c.dead);
        if clients.len() >= MAX_CLIENTS {
            loge!("ikernel: wifi control: client limit ({}) reached; refusing connection", MAX_CLIENTS);
            continue;
        }
        clients.push(Client { fd, subscriber: false, filter: KevFilter::default(), dead: false });
    }
}

/// Reads and answers a client's packets; false when it is gone.
fn serve_client(ctl: &Ctl, fd: i32, buf: &mut [u8]) -> bool {
    loop {
        // SAFETY: reads one packet into `buf` from a socket of ours (non-blocking).
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if n == 0 {
            return false;
        }
        if n < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return e == libc::EAGAIN || e == libc::EINTR;
        }
        let msg = &buf[..n as usize];
        if msg.len() < CTL_HDR_LEN {
            continue;
        }
        let op = le_u16(msg, 0);
        let seq = le_u32(msg, 4);
        if let Some((rc, payload)) = ctl.request(fd, op, &msg[CTL_HDR_LEN..]) {
            let mut reply = Vec::with_capacity(CTL_REPLY_HDR_LEN + payload.len());
            put_u16(&mut reply, op | CTL_REPLY);
            put_u16(&mut reply, 0);
            put_u32(&mut reply, seq);
            put_u32(&mut reply, rc as u32);
            reply.extend_from_slice(&payload);
            // SAFETY: sends the reply on the client's socket.
            let sent =
                unsafe { libc::send(fd, reply.as_ptr().cast(), reply.len(), libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
            if sent < 0 {
                let err = std::io::Error::last_os_error();
                if !matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) {
                    return false;
                }
            }
        }
    }
}

/// Forwards the vendor supplicant's events to the control's worker.
struct SupSink {
    forward: Mutex<Option<Weak<Ctl>>>,
}

impl SupSink {
    fn new() -> Arc<Self> {
        Arc::new(SupSink { forward: Mutex::new(None) })
    }

    fn callback(self: &Arc<Self>) -> SelectionEventFn {
        let s = self.clone();
        Box::new(move |selection, ev| s.push(selection, ev))
    }

    fn push(&self, selection: u64, ev: SupEvent) {
        let fwd = self.forward.lock().unwrap_or_else(PoisonError::into_inner).as_ref().and_then(Weak::upgrade);
        if let Some(ctl) = fwd {
            ctl.enqueue(Cmd::Sup(selection, ev));
        }
    }

    fn forward_to(&self, ctl: &Arc<Ctl>) {
        *self.forward.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(ctl));
    }
}

/// When the Wi-Fi control socket cannot start, the cellular-only worker keeps
/// the same single-writer and return semantics. No netlink/DNS/route work runs
/// on the shutdown caller until the poller has joined.
#[derive(Default)]
struct PdnSignal {
    stop: AtomicBool,
    iradio_start_failed: AtomicBool,
    pending: Mutex<Option<HostLink>>,
}
struct PdnOnly {
    signal: Arc<PdnSignal>,
    handle: JoinHandle<Box<dyn Radio>>,
}

impl PdnOnly {
    fn start(mut radio: Box<dyn Radio>) -> std::io::Result<Self> {
        let signal = Arc::new(PdnSignal::default());
        let done = signal.clone();
        let handle = std::thread::Builder::new().name("pdn-uplink".into()).spawn(move || {
            while !done.stop.load(Ordering::Acquire) {
                if done.iradio_start_failed.swap(false, Ordering::AcqRel) {
                    radio.iradio_start_failed();
                }
                let bearer = done.pending.lock().unwrap_or_else(PoisonError::into_inner).take();
                if let Some(bearer) = bearer {
                    radio.cell_changed(bearer);
                }
                radio.refresh_pdn();
                std::thread::park_timeout(PDN_CHECK_PERIOD);
            }
            radio
        })?;
        Ok(Self { signal, handle })
    }

    fn notifier(&self) -> CellNotifier {
        CellNotifier(CellNotifyTarget::CellularOnly(Arc::downgrade(&self.signal), self.handle.thread().clone()))
    }

    fn iradio_start_failed(&self) {
        if !self.signal.stop.load(Ordering::Acquire) {
            self.signal.iradio_start_failed.store(true, Ordering::Release);
            self.handle.thread().unpark();
        }
    }

    fn stop(self) {
        self.signal.stop.store(true, Ordering::Release);
        self.handle.thread().unpark();
        if let Ok(mut radio) = self.handle.join() {
            radio.teardown();
        }
    }
}

type FileMarker = (u64, u64, i64, i64);

fn file_marker(path: &str) -> Option<FileMarker> {
    let metadata = std::fs::metadata(path).ok()?;
    Some((metadata.dev(), metadata.ino(), metadata.mtime(), metadata.mtime_nsec()))
}

fn pdn_refresh_needed(
    previous_pdn: Option<FileMarker>,
    current_pdn: Option<FileMarker>,
    previous_resolv: Option<FileMarker>,
    current_resolv: Option<FileMarker>,
    cell_present: bool,
    cell_changed: bool,
) -> bool {
    previous_pdn != current_pdn
        || cell_changed
        || previous_resolv != current_resolv
        || (current_pdn.is_some() && !cell_present)
}

/// The phone's radio: wlan0 through nl80211, the vendor's supplicant, our DHCP client and table 208.
struct RealRadio {
    ifname: String,
    pdn_path: String,
    owner: CellOwner,
    iradio_bearer: Option<HostLink>,
    discovery: CellDiscovery,
    pdn_marker: Option<FileMarker>,
    resolv_marker: Option<FileMarker>,
    uplink_marker: Option<FileMarker>,
    retry_routes: bool,
    retry_files: bool,
    installed: RoutePlan,
    next_pdn_check: Instant,
    restore: RestorePlan,
    supplicant: Option<Supplicant>,
    sink: Arc<SupSink>,
    root_parent: Option<String>,
    // Legacy takeover DNS belongs only to the captured interface AND address.
    extra_dns: Option<(String, Ipv4Addr, Vec<Ipv4Addr>)>,
    // Last Wi-Fi global IPv6 route state installed into table 208 (refreshed non-disruptively as RAs arrive).
    wifi_ipv6: WifiIpv6Route,
    // Desired live interfaces (used for lease renewal/cleanup); only installed routes are published.
    plan: RoutePlan,
    lease: Option<LeaseTimer>,
    acquiring: Option<AcquireRetry>,
    torn_down: bool,
}

impl Drop for RealRadio {
    /// The way back never depends on the control having run: a radio dropped without its teardown restores here.
    fn drop(&mut self) {
        self.teardown();
    }
}

impl RealRadio {
    fn supplicant(&mut self) -> Result<&mut Supplicant, i32> {
        if self.supplicant.is_none() {
            self.supplicant = Supplicant::open_for_joins(&self.ifname, 8000, Some(self.sink.callback()));
        }
        self.supplicant.as_mut().ok_or(-libc::ENODEV)
    }

    /// Rebuilds the route plan with `wifi` (and the cellular link as it is now) and writes table 208 and the files.
    fn replan(&mut self, wifi: Option<InterfaceLink>) {
        // Wi-Fi callbacks may reconcile a PDN between poll ticks, so each read snapshots
        // its marker before reading. The next tick also checks for a confirmed record
        // gone even if it appeared and disappeared between two marker samples.
        self.pdn_marker = file_marker(&self.pdn_path);
        let (cell, discovery) = session_cellular_link(
            &self.pdn_path,
            self.owner,
            self.discovery.modem_record(),
            self.iradio_bearer.as_ref(),
        );
        forget_withdrawn_iradio(&mut self.iradio_bearer, self.discovery, discovery);
        if discovery != self.discovery {
            // Only report transitions, including failed system-call errno; never include the PDN's address or DNS.
            logi!("ikernel: net uplink: cellular discovery {discovery:?}");
            self.discovery = discovery;
        }
        let extra_dns = self
            .extra_dns
            .as_ref()
            .filter(|(name, ip, _)| {
                !discovery.modem_record() && cell.as_ref().is_some_and(|c| &c.ifname == name && c.ip == *ip)
            })
            .map_or(&[][..], |(_, _, dns)| dns);
        let plan = build_route_plan(wifi, cell, extra_dns);
        let changed = self.plan != plan;
        let files_changed = self.resolv_marker.is_none()
            || self.uplink_marker.is_none()
            || self.resolv_marker != file_marker(&self.restore.resolv_conf)
            || self.uplink_marker != file_marker(&self.restore.uplink_state);
        if !changed && !self.retry_routes && !self.retry_files && !files_changed {
            return; // e.g. a stale sidecar; continue checking it without republishing
        }
        let dns_only =
            changed && dns_only_refresh(&self.installed, &plan, self.restore.installed_rule_v4, self.retry_routes);
        let (installed, routes_ok) = if dns_only {
            (plan.clone(), true) // republish the changed DNS; both route and selected bearer are unchanged
        } else if changed || self.retry_routes {
            // A new or not-yet-routable standby bearer is a single atomic route replace;
            // never flush the installed Wi-Fi default / selector or interrupt live sockets.
            if let Some(cmd) = standby_addition(&self.installed, &plan) {
                if run_v4_plan_op(&cmd) {
                    (plan.clone(), true)
                } else {
                    (self.installed.clone(), false)
                }
            } else {
                reconcile_v4(&plan, &mut self.restore.installed_rule_v4, apply_route_plan, withdraw_v4)
            }
        } else {
            (self.installed.clone(), true) // only a generated file failed/was replaced
        };
        if plan.wifi.is_some() {
            let ipv6 = query_iface_ipv6_route(&self.ifname);
            if ((!dns_only && self.plan.wifi != plan.wifi) || self.wifi_ipv6 != ipv6 || !self.restore.installed_rule_v6)
                && apply_ip6_route_plan(&plan, Some(&ipv6))
            {
                self.wifi_ipv6 = ipv6;
                self.restore.installed_rule_v6 = true;
            }
        } else if self.restore.installed_rule_v6 {
            let table = TABLE_IKERNEL.to_string();
            let pref = RULE_PRIORITY.to_string();
            run_ip(&[
                "-6".into(),
                "rule".into(),
                "del".into(),
                "from".into(),
                "all".into(),
                "lookup".into(),
                table.clone(),
                "pref".into(),
                pref,
            ]);
            run_ip(&["-6".into(), "route".into(), "flush".into(), "table".into(), table]);
            self.wifi_ipv6 = WifiIpv6Route::default();
            self.restore.installed_rule_v6 = false;
        }
        if self.installed != installed || self.retry_files || files_changed {
            let (_, files_ok) = write_plan_files(&installed, &mut self.restore, self.root_parent.as_deref());
            self.retry_files = !files_ok;
            self.resolv_marker = file_marker(&self.restore.resolv_conf);
            self.uplink_marker = file_marker(&self.restore.uplink_state);
        }
        self.retry_routes = !routes_ok;
        self.installed = installed;
        self.plan = plan;
    }

    /// Drops the Wi-Fi address (ours, or the one the interface still carries), allmulti state, and Wi-Fi routes.
    fn drop_wifi_link(&mut self) {
        self.lease = None;
        self.acquiring = None;
        if let Some((dev, prev)) = self.restore.saved_allmulti.take() {
            let _ = set_iface_allmulti(&dev, prev);
        }
        let addr = self
            .restore
            .assigned_wlan_ip
            .take()
            .map(|(_, ip, prefix)| (ip, prefix))
            .or_else(|| self.plan.wifi.as_ref().map(|w| (w.ip, w.prefix)));
        if let Some((ip, prefix)) = addr {
            run_ip(&[
                "-4".into(),
                "addr".into(),
                "del".into(),
                format!("{ip}/{prefix}"),
                "dev".into(),
                self.ifname.clone(),
            ]);
        }
        if self.plan.wifi.is_some() {
            self.replan(None);
        }
    }
}

impl Radio for RealRadio {
    fn pdn_deadline(&self) -> Option<Instant> {
        Some(self.next_pdn_check)
    }

    fn refresh_pdn(&mut self) {
        self.next_pdn_check = Instant::now() + PDN_CHECK_PERIOD;
        let pdn = file_marker(&self.pdn_path);
        let resolv = file_marker(&self.restore.resolv_conf);
        let cell_changed = self.plan.cell.as_ref().is_some_and(|link| {
            let matching = |c: &CellAddress| c.ifname == link.ifname && c.ip == link.ip && c.mask == link.netmask;
            !probe_cell_address(&link.ifname).ok().flatten().as_ref().is_some_and(matching)
                && !enumerate_cell_addresses(Some(&link.ifname)).is_ok_and(|rows| rows.iter().any(matching))
        });
        if self.retry_routes
            || self.retry_files
            || resolv.is_none()
            || self.uplink_marker.is_none()
            || (pdn.is_none() && self.discovery.confirmed_pdn())
            || (self.iradio_bearer.is_some() && self.plan.cell.is_none())
            || self.uplink_marker != file_marker(&self.restore.uplink_state)
            || pdn_refresh_needed(
                self.pdn_marker,
                pdn,
                self.resolv_marker,
                resolv,
                self.plan.cell.is_some(),
                cell_changed,
            )
        {
            self.replan(self.plan.wifi.clone());
        } else if self.plan.wifi.is_some() {
            // SLAAC Router Advertisements often arrive after DHCPv4 succeeds; mirror global IPv6 routes into
            // table 208 without flushing IPv4 routes or interrupting active IPv4 sockets.
            let ipv6 = query_iface_ipv6_route(&self.ifname);
            if ipv6 != self.wifi_ipv6 && apply_ip6_route_plan(&self.plan, Some(&ipv6)) {
                self.wifi_ipv6 = ipv6;
                self.restore.installed_rule_v6 = true;
            }
        }
    }

    fn power(&mut self, on: bool) -> Result<(), i32> {
        if on {
            return if iface_is_admin_up(&self.ifname) { Ok(()) } else { set_iface_up(&self.ifname) };
        }
        if let Some(s) = self.supplicant.as_mut() {
            let _ = s.leave();
        }
        self.drop_wifi_link();
        Ok(())
    }

    fn scan(&mut self, ssid: Option<&[u8]>, joined: bool) -> Result<Vec<ScannedBss>, i32> {
        let ifindex = ifindex_of(&self.ifname).ok_or(-libc::ENODEV)?;
        let ssids: Vec<&[u8]> = ssid.into_iter().filter(|s| !s.is_empty() && s.len() <= 32).collect();
        let flags = joined_scan_flags(joined, onebridges::switches::wifi().joined_scan);
        nl80211_active_scan(ifindex, &ssids, flags)
    }

    fn join(&mut self, join: &OwJoin, ies: Option<&[u8]>) -> Result<(), i32> {
        self.supplicant()?.join_selected(join, ies)
    }

    fn selection(&self) -> u64 {
        self.supplicant.as_ref().map_or(0, Supplicant::selection)
    }

    fn reselect(&mut self) -> bool {
        self.supplicant.as_mut().is_some_and(Supplicant::try_unpin_and_reselect)
    }

    fn association(&self) -> Option<([u8; 6], u32)> {
        self.supplicant.as_ref()?.association()
    }

    fn configure(&mut self, ssid: &[u8], bssid: Option<[u8; 6]>, wait: &LeaseWait) -> Option<InterfaceLink> {
        if wait.cancelled() {
            return None;
        }
        if let Some(s) = self.supplicant.as_mut() {
            let _ = s.release_bssid();
        }
        let previous = self.acquiring.take();
        self.lease = None;
        let link = acquire_wifi_link(
            &self.ifname,
            ssid,
            bssid,
            self.supplicant.as_ref(),
            &mut self.restore,
            &mut self.lease,
            wait,
        );
        if wait.cancelled() {
            return None;
        }
        if link.is_none() {
            self.acquiring = Some(AcquireRetry::failed(previous, Instant::now()));
            // Keep the already published cellular/offline plan. A retry did
            // not change any addresses, multicast state or power settings.
            if previous.is_some() {
                return None;
            }
        }
        let ps = disable_power_save(&self.ifname, &mut self.restore, true);
        let allmulti = if link.is_some() {
            match set_iface_allmulti(&self.ifname, true) {
                Ok(prev) => {
                    if self.restore.saved_allmulti.is_none() {
                        self.restore.saved_allmulti = Some((self.ifname.clone(), prev));
                    }
                    "on"
                }
                Err(_) => "failed",
            }
        } else {
            "off"
        };
        self.replan(link.clone());
        logi!(
            "ikernel: wifi control: {} configured: ps_off={} mcast_route={} allmulti={}",
            self.ifname,
            ps.describe(),
            if link.is_some() { "224.0.0.0/4+ff00::/8" } else { "none" },
            allmulti
        );
        link
    }

    fn lease_deadline(&self) -> Option<Instant> {
        self.acquiring.map(|r| r.at).or_else(|| self.lease.map(|l| l.next))
    }

    fn refresh_lease(&mut self, state: &LiveWifi, wait: &LeaseWait) -> Option<Option<InterfaceLink>> {
        if !state.powered || state.link != LINK_UP || wait.cancelled() {
            self.acquiring = None;
            self.lease = None;
            return None;
        }
        let now = Instant::now();
        if let Some(retry) = self.acquiring {
            if now < retry.at {
                return None;
            }
            return self.configure(&state.ssid, (state.bssid != [0; 6]).then_some(state.bssid), wait).map(Some);
        }
        let mut timer = self.lease.take()?;
        if now < timer.expires {
            let mut link = self.plan.wifi.clone()?;
            let server = if now < timer.rebind { timer.server } else { None };
            let budget = (timer.expires - now).min(Duration::from_millis(750));
            let response = renew_dhcpv4(&link, server, budget, wait);
            if wait.cancelled() {
                return None;
            }
            match response {
                Some(ack) if ack.msg_type == DHCP_ACK => {
                    self.lease = LeaseTimer::from_ack(&ack, now);
                    if ack.router.is_some() {
                        link.gateway = ack.router;
                    }
                    if !ack.dns.is_empty() {
                        link.dns = ack.dns;
                    }
                    if self.plan.wifi.as_ref() == Some(&link) {
                        return None;
                    }
                    self.replan(Some(link.clone()));
                    return Some(Some(link));
                }
                None => {
                    timer.retry(now);
                    self.lease = Some(timer);
                    return None;
                }
                _ => logi!("ikernel: wifi control: DHCP lease refused"),
            }
        }
        self.drop_wifi_link();
        Some(self.configure(&state.ssid, (state.bssid != [0; 6]).then_some(state.bssid), wait))
    }

    fn leave(&mut self) {
        if let Some(s) = self.supplicant.as_mut() {
            let _ = s.leave();
        }
        self.drop_wifi_link();
    }

    fn link_lost(&mut self) {
        self.drop_wifi_link();
    }

    fn sample(&mut self) -> (bool, NlLinkInfo) {
        let carrier = iface_has_carrier(&self.ifname);
        let info = ifindex_of(&self.ifname).map(nl80211_get_link_info).unwrap_or_default();
        (carrier, info)
    }

    fn cell_changed(&mut self, bearer: HostLink) {
        if self.torn_down || self.owner != CellOwner::IRadio {
            return;
        }
        self.iradio_bearer = Some(bearer);
        // Fresh notification: the address may still be becoming visible.
        self.discovery = CellDiscovery::IRadio { matched: false };
        self.replan(self.plan.wifi.clone());
        if let Some(cell) = &self.plan.cell {
            logi!(
                "ikernel: net uplink: cell=[{} {}/{}] primary={} dns={}",
                cell.ifname,
                cell.ip,
                cell.prefix,
                self.plan.primary_ifname.as_deref().unwrap_or("none"),
                self.plan.dns.len()
            );
        } else {
            logi!("ikernel: net uplink: cellular bearer reported, but no cellular interface carries an IPv4 address");
        }
    }

    fn iradio_start_failed(&mut self) {
        let live_bearer = self.iradio_bearer.is_some() || self.plan.cell.is_some();
        if self.torn_down || !self.owner.select_legacy_after_iradio_start_failure(live_bearer) {
            return;
        }
        logi!("ikernel: net uplink: IRadio failed to start; falling back to legacy cellular discovery");
        self.replan(self.plan.wifi.clone());
    }

    fn teardown(&mut self) {
        if std::mem::replace(&mut self.torn_down, true) {
            return;
        }
        restore_sysctls_with(&self.restore.saved_sysctls, |path, val| {
            let _ = std::fs::write(path, val);
        });
        if let Some((ref dev, prev_ps)) = self.restore.saved_ps {
            if let Some(ifindex) = ifindex_of(dev) {
                let _ = nl80211_set_power_save(ifindex, prev_ps);
            }
        }
        for (path, val) in self.restore.saved_runtime_pm.drain(..) {
            let _ = std::fs::write(&path, val);
        }
        if let Some((ref dev, prev)) = self.restore.saved_allmulti.take() {
            let _ = set_iface_allmulti(dev, prev);
        }
        for argv in plan_cleanup_commands(&self.restore) {
            run_ip(&argv);
        }
        // Drop supplicant handle cleanly (disconnects our added network and removes any added STA interface).
        self.supplicant.take();
        if self.restore.started_chip {
            chip::give_back();
        }
        scrub_copied_wifi_files(&self.restore.scratch);
        let _ = std::fs::remove_file(&self.restore.resolv_conf);
        let _ = std::fs::remove_file(&self.restore.uplink_state);
        if let Some(ref p) = self.restore.wrote_network_v4 {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply_pdn_dns_state(cell: &mut Option<InterfaceLink>, text: &str) -> bool {
        let Some(p) = parse_pdn_dns_state(text) else { return false };
        let Some(link) = cell.as_mut() else { return false };
        let row = CellAddress { ifname: link.ifname.clone(), ip: link.ip, mask: link.netmask };
        if choose_cell_address(vec![row], Some(&p), None, |_| Ok(None)).0.is_none() {
            return false;
        }
        link.dns = p.dns;
        true
    }

    #[test]
    fn primary_wifi_discovery_keeps_native_pdn_policy_on_alternate_sta_and_fallback() {
        let dir = std::env::temp_dir().join(format!("oneios-uplink-sta-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let root = dir.to_str().unwrap();
        let check = |name: &str| {
            for owner in [CellOwner::Legacy, CellOwner::NativePdn, CellOwner::IRadio] {
                let start = UplinkStart::discover(root, owner);
                assert_eq!((start.ifname.as_str(), start.owner), (name, owner));
            }
        };
        check("wlan0");
        std::fs::create_dir_all(dir.join("sys/class/net/swlan0/wireless")).unwrap();
        check("swlan0");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn initial_dhcp_retry_is_prompt_bounded_and_independent_of_renewal() {
        let now = Instant::now();
        let mut prior = None;
        for delay in [500, 1000, 2000, 4000, 8000, 15000, 15000] {
            let retry = AcquireRetry::failed(prior, now);
            assert_eq!(retry.at - now, Duration::from_millis(delay));
            prior = Some(retry);
        }
        assert_eq!(AcquireRetry::failed(None, now).at - now, Duration::from_millis(500));
    }

    #[test]
    fn route_plan_prefers_wifi_with_cellular_failover_and_generates_resolv_conf() {
        let wifi = InterfaceLink {
            ifname: "wlan0".into(),
            ip: Ipv4Addr::new(192, 168, 1, 103),
            prefix: 24,
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            mac: Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]),
            mtu: 1500,
            dns: vec![Ipv4Addr::new(192, 168, 1, 1)],
            ssid: Some("HomeWiFi".into()),
            bssid: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            freq_mhz: Some(5745),
            rssi_dbm: Some(-52),
            rate_mbps: Some(866),
        };
        let cell = InterfaceLink {
            ifname: "rmnet_data0".into(),
            ip: Ipv4Addr::new(10, 42, 0, 5),
            prefix: 30,
            netmask: Ipv4Addr::new(255, 255, 255, 252),
            gateway: None,
            mac: None,
            mtu: 1420,
            dns: vec![Ipv4Addr::new(198, 51, 100, 53)],
            ssid: None,
            bssid: None,
            freq_mhz: None,
            rssi_dbm: None,
            rate_mbps: None,
        };

        // Both active: Wi-Fi primary (metric 100), Cellular failover (metric 200).
        let plan = build_route_plan(Some(wifi.clone()), Some(cell.clone()), &[Ipv4Addr::new(127, 0, 0, 1)]);
        assert_eq!(plan.primary_ifname.as_deref(), Some("wlan0"));
        assert_eq!(plan.dns, wifi.dns);
        let resolv = format_resolv_conf(&plan.dns);
        assert!(resolv.contains("nameserver 192.168.1.1\n"));
        assert_eq!(resolv.matches("nameserver").count(), 1);
        let offline = build_route_plan(None, None, &cell.dns);
        assert!(offline.dns.is_empty());
        assert!(!format_resolv_conf(&offline.dns).contains("nameserver"));
        let mut changed = wifi.clone();
        changed.dns.clear();
        assert!(build_route_plan(Some(changed.clone()), Some(cell.clone()), &cell.dns).dns.is_empty());
        let advertised = Ipv4Addr::new(1, 1, 1, 1);
        changed.dns = vec![Ipv4Addr::LOCALHOST, advertised, advertised, Ipv4Addr::BROADCAST];
        assert_eq!(build_route_plan(Some(changed), None, &[]).dns, vec![advertised]);

        let cmds = plan_ip_commands(&plan);
        let joined: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert!(joined
            .iter()
            .any(|l| l.contains("default via 192.168.1.1 dev wlan0 src 192.168.1.103 metric 100 table 208")));
        assert!(joined
            .iter()
            .any(|l| l == "-4 route replace 224.0.0.0/4 dev wlan0 scope link src 192.168.1.103 metric 100 table 208"));
        assert!(joined.iter().any(|l| l.contains("default dev rmnet_data0 src 10.42.0.5 metric 200 table 208")));
        assert!(joined.iter().any(|l| l == "-4 rule add from all lookup 208 pref 16015"));

        let v6_joined: Vec<String> = plan_ip6_commands(&plan).iter().map(|c| c.join(" ")).collect();
        assert!(v6_joined
            .iter()
            .any(|l| l == "-6 route replace fe80::/64 dev wlan0 proto kernel metric 256 table 208"));
        assert!(v6_joined.iter().any(|l| l == "-6 route replace ff00::/8 dev wlan0 metric 256 table 208"));
        assert!(v6_joined.iter().any(|l| l == "-6 rule add from all lookup 208 pref 16015"));
        assert!(!v6_joined.iter().any(|l| l.contains("default")));

        // Dual-stack Wi-Fi: parsed RA routes are installed into table 208 alongside link-local and multicast,
        // while table 208 / local / unreachable / foreign-interface entries are ignored.
        let ra_dump = "\
local 2401:4900:1c20:3a00::1234 dev wlan0 table local proto kernel metric 0\n\
2401:4900:1c20:3a00::/64 dev wlan0 proto ra metric 256 expires 86398sec pref medium\n\
2401:4900:1c20:3a00::/64 dev wlan0 table 208 proto kernel metric 256\n\
fe80::/64 dev wlan0 proto kernel metric 256 pref medium\n\
ff00::/8 dev wlan0 table 208 metric 256\n\
default via fe80::3e6a:d2ff:feeb:9e53 dev wlan0 proto ra metric 1024 expires 1798sec\n\
default via fe80::9999 dev rmnet_data0 proto ra metric 1024\n\
unreachable default dev lo table 254 metric 4278198272\n";
        let v6_parsed = parse_ip6_routes(ra_dump, "wlan0");
        assert_eq!(
            v6_parsed,
            WifiIpv6Route {
                prefixes: vec![("2401:4900:1c20:3a00::".parse().unwrap(), 64)],
                gateway: Some("fe80::3e6a:d2ff:feeb:9e53".parse().unwrap()),
                has_default: true,
            }
        );
        let v6_dual: Vec<String> =
            plan_ip6_commands_with_routes(&plan, Some(&v6_parsed)).iter().map(|c| c.join(" ")).collect();
        assert!(v6_dual
            .iter()
            .any(|l| l == "-6 route replace 2401:4900:1c20:3a00::/64 dev wlan0 proto kernel metric 256 table 208"));
        assert!(v6_dual
            .iter()
            .any(|l| l == "-6 route replace default via fe80::3e6a:d2ff:feeb:9e53 dev wlan0 metric 100 table 208"));
        assert!(v6_dual.iter().any(|l| l == "-6 rule add from all lookup 208 pref 16015"));
        // IPv4-only Wi-Fi: empty WifiIpv6Route produces the exact same 5 commands as None.
        assert_eq!(plan_ip6_commands_with_routes(&plan, Some(&WifiIpv6Route::default())), plan_ip6_commands(&plan));

        // network-v4 encodes both records (2 * 16 = 32 bytes).
        let nv4 = encode_network_v4(&plan);
        assert_eq!(nv4.len(), 32);
        assert_eq!(&nv4[0..4], &[192, 168, 1, 103]);
        assert_eq!(&nv4[8..12], &[192, 168, 1, 1]);
        assert_eq!(&nv4[16..20], &[10, 42, 0, 5]);

        // Wi-Fi unavailable: Cellular automatically becomes primary (metric 100); no Wi-Fi multicast or IPv6 rules.
        let cell_only = build_route_plan(None, Some(cell.clone()), &[]);
        assert_eq!(cell_only.dns, cell.dns);
        assert_eq!(cell_only.primary_ifname.as_deref(), Some("rmnet_data0"));
        let cell_cmds: Vec<String> = plan_ip_commands(&cell_only).iter().map(|c| c.join(" ")).collect();
        assert!(cell_cmds.iter().any(|l| l.contains("default dev rmnet_data0 src 10.42.0.5 metric 100 table 208")));
        assert!(!cell_cmds.iter().any(|l| l.contains("224.0.0.0/4")));
        assert!(plan_ip6_commands(&cell_only).is_empty());
    }

    #[test]
    fn pdn_bearer_identity_precedes_clat_and_sibling_and_can_recover_from_denied_dump() {
        let p = parse_pdn_dns_state("ifname=rmnet_data7\nipv4=192.0.2.2\ndns1=192.0.2.53\n").unwrap();
        let data = CellAddress { ifname: p.ifname.into(), ip: p.ip, mask: prefix_to_netmask(30) };
        let clat = CellAddress { ifname: "v4-rmnet_data0".into(), ip: Ipv4Addr::new(192, 0, 0, 4), ..data.clone() };
        let ims = CellAddress { ifname: "rmnet_data0".into(), ip: Ipv4Addr::new(198, 51, 100, 1), ..data.clone() };
        let rows = vec![clat.clone(), ims.clone(), data.clone()];
        assert_eq!(
            choose_cell_address(rows.clone(), Some(&p), None, |_| panic!("matched in live dump")),
            (Some(data.clone()), CellDiscovery::PdnDump)
        );
        assert_eq!(choose_cell_address(rows, None, None, |_| panic!("no modem record")).0, Some(clat));
        let (matched, reason) = choose_cell_address(Vec::new(), Some(&p), Some(libc::EPERM), |name| {
            assert_eq!(name, "rmnet_data7");
            Ok(Some(data.clone()))
        });
        assert_eq!(matched, Some(data.clone()));
        assert_eq!(reason, CellDiscovery::PdnIoctl { dump_errno: Some(libc::EPERM) });

        for mismatch in [
            CellAddress { ifname: "rmnet_data0".into(), ..data.clone() },
            CellAddress { ip: Ipv4Addr::new(192, 0, 2, 6), ..data.clone() },
            CellAddress { mask: Ipv4Addr::new(255, 0, 255, 0), ..data },
        ] {
            assert!(choose_cell_address(vec![ims.clone()], Some(&p), None, |_| Ok(Some(mismatch))).0.is_none());
        }
        assert_eq!(
            choose_cell_address(vec![ims], Some(&p), Some(libc::EPERM), |_| Err(std::io::Error::from_raw_os_error(
                libc::EACCES
            )))
            .1,
            CellDiscovery::NoMatchingPdn { dump_errno: Some(libc::EPERM), probe_errno: Some(libc::EACCES) }
        );
    }

    #[test]
    fn native_boot_without_pdn_does_not_select_preexisting_sibling_but_legacy_keeps_discovery() {
        let sibling = InterfaceLink {
            ifname: "rmnet_data0".into(),
            ip: Ipv4Addr::new(198, 51, 100, 2),
            netmask: prefix_to_netmask(30),
            prefix: 30,
            mtu: 1500,
            gateway: None,
            dns: vec![],
            mac: None,
            ssid: None,
            bssid: None,
            freq_mhz: None,
            rssi_dbm: None,
            rate_mbps: None,
        };
        let missing = || Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        let lookup = |record: Option<&PdnDns<'_>>| {
            assert!(record.is_none());
            (Some(sibling.clone()), CellDiscovery::Legacy { dump_errno: None })
        };
        assert_eq!(resolve_cellular_record(missing(), true, lookup), (None, CellDiscovery::AwaitingPdn));
        assert_eq!(resolve_cellular_record(missing(), false, lookup).0, Some(sibling));
    }

    #[test]
    fn withdrawn_pdn_does_not_adopt_legacy_or_invent_dns() {
        let dir = std::env::temp_dir().join(format!("oneios-pdn-state-{}-{}", std::process::id(), line!()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join(PDN_DNS_STATE_NAME);
        let path = path.to_str().unwrap();
        assert_eq!(current_cellular_link(path, true), (None, CellDiscovery::AwaitingPdn));
        std::fs::write(path, "ifname=../../wlan0\nipv4=192.0.2.2\n").unwrap();
        assert_eq!(current_cellular_link(path, true), (None, CellDiscovery::BadRecord));
        std::fs::write(path, "ifname=wlan0\nipv4=192.0.2.2\n").unwrap();
        assert_eq!(current_cellular_link(path, true), (None, CellDiscovery::WrongClass));
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn failed_pdn_route_cannot_publish_resolver_and_retry_can_recover() {
        let cell = InterfaceLink {
            ifname: "rmnet_data7".into(),
            ip: Ipv4Addr::new(192, 0, 2, 2),
            netmask: prefix_to_netmask(30),
            prefix: 30,
            mtu: 1420,
            gateway: None,
            dns: vec![Ipv4Addr::new(192, 0, 2, 53)],
            mac: None,
            ssid: None,
            bssid: None,
            freq_mhz: None,
            rssi_dbm: None,
            rate_mbps: None,
        };
        let want = build_route_plan(None, Some(cell.clone()), &[]);
        let mut touched = false;
        let (installed, ok) = reconcile_v4(&want, &mut touched, |_| false, || true);
        assert!(!ok && !touched && installed.primary_ifname.is_none());
        assert!(!format_resolv_conf(&installed.dns).contains("nameserver"));
        assert!(encode_network_v4(&installed).is_empty());
        let (installed, ok) = reconcile_v4(&want, &mut touched, |_| true, || panic!("no withdrawal on success"));
        assert!(ok && touched);
        assert_eq!(installed, want);
        let mut tries = Vec::new();
        let wifi = InterfaceLink { ifname: "wlan0".into(), dns: vec![Ipv4Addr::new(203, 0, 113, 53)], ..cell.clone() };
        let both = build_route_plan(Some(wifi.clone()), Some(cell), &[]);
        let (installed, ok) = reconcile_v4(
            &both,
            &mut touched,
            |p| {
                tries.push(p.cell.is_some());
                p.cell.is_none()
            },
            || panic!("Wi-Fi worked"),
        );
        assert_eq!(tries, [true, false]);
        assert!(!ok && touched);
        assert_eq!(installed, build_route_plan(Some(wifi), None, &[]));
        let only_change = standby_addition(&installed, &both).unwrap();
        assert_eq!(
            only_change.join(" "),
            "-4 route replace default dev rmnet_data7 src 192.0.2.2 metric 200 table 208"
        );
        assert!(standby_addition(&both, &want).is_none(), "Wi-Fi loss must replan the primary");

        let (offline, ok) =
            reconcile_v4(&build_route_plan(None, None, &[]), &mut touched, |_| panic!("no links"), || false);
        assert!(!ok && touched && offline.primary_ifname.is_none(), "failed cleanup remains pending");
        let (_, ok) = reconcile_v4(&offline, &mut touched, |_| panic!("no links"), || true);
        assert!(ok && !touched);
    }

    #[test]
    fn routed_dns_refresh_does_not_reinstall_same_table_or_skip_a_handoff_or_retry() {
        let cell = InterfaceLink {
            ifname: "rmnet_data7".into(),
            ip: Ipv4Addr::new(192, 0, 2, 2),
            netmask: prefix_to_netmask(30),
            prefix: 30,
            mtu: 1420,
            gateway: None,
            dns: vec![Ipv4Addr::new(192, 0, 2, 53)],
            mac: None,
            ssid: None,
            bssid: None,
            freq_mhz: None,
            rssi_dbm: None,
            rate_mbps: None,
        };
        let cell_only = build_route_plan(None, Some(cell.clone()), &[]);
        let wifi = InterfaceLink {
            ifname: "wlan0".into(),
            ip: Ipv4Addr::new(198, 51, 100, 2),
            netmask: prefix_to_netmask(24),
            prefix: 24,
            dns: vec![Ipv4Addr::new(198, 51, 100, 53)],
            gateway: Some(Ipv4Addr::new(198, 51, 100, 1)),
            bssid: Some([2; 6]),
            ..cell.clone()
        };
        let joined = build_route_plan(Some(wifi.clone()), Some(cell.clone()), &[]);
        let mut changed_wifi = wifi;
        changed_wifi.dns = vec![Ipv4Addr::new(198, 51, 100, 54)];
        let updated = build_route_plan(Some(changed_wifi.clone()), Some(cell.clone()), &[]);
        assert!(!dns_only_refresh(&cell_only, &joined, true, false), "joining Wi-Fi requires routes");
        assert!(dns_only_refresh(&joined, &updated, true, false));
        assert_eq!(plan_ip_commands(&joined), plan_ip_commands(&updated));
        assert_eq!(plan_ip6_commands(&joined), plan_ip6_commands(&updated));
        assert_eq!(updated.dns, changed_wifi.dns, "the published resolver comes from the renewed DHCP lease");
        assert!(!dns_only_refresh(&joined, &updated, false, false), "an uninstalled rule must not be assumed");
        assert!(!dns_only_refresh(&joined, &updated, true, true), "a pending operation is still verified");
        assert!(!dns_only_refresh(&updated, &cell_only, true, false), "disconnect cannot keep a Wi-Fi resolver");
        let mut touched = true;
        let failed = reconcile_v4(&cell_only, &mut touched, |_| false, || true).0;
        assert!(failed.dns.is_empty() && !dns_only_refresh(&failed, &cell_only, touched, true));
        let recovered = reconcile_v4(&cell_only, &mut touched, |_| true, || panic!("unexpected withdrawal")).0;
        assert_eq!(recovered.dns, cell.dns, "a retry restores the exact bearer DNS");

        // Assert actual generated files on the same Wi-Fi -> offline/failure -> cellular sequence.
        let out = std::env::temp_dir().join(format!("oneios-dns-only-{}", std::process::id()));
        std::fs::create_dir_all(&out).unwrap();
        let mut files = RestorePlan {
            resolv_conf: out.join("resolv.conf").to_str().unwrap().into(),
            uplink_state: out.join("uplink.state").to_str().unwrap().into(),
            ..RestorePlan::default()
        };
        for current in [&updated, &failed, &recovered] {
            assert!(write_plan_files(current, &mut files, Some(out.to_str().unwrap())).1);
            let actual = std::fs::read_to_string(&files.resolv_conf).unwrap();
            assert_eq!(
                actual.lines().skip(1).collect::<Vec<_>>(),
                current.dns.iter().map(|ip| format!("nameserver {ip}")).collect::<Vec<_>>()
            );
            let state = std::fs::read_to_string(&files.uplink_state).unwrap();
            assert_eq!(state.lines().find_map(|l| l.strip_prefix("primary=")), current.primary_ifname.as_deref());
            assert_eq!(out.join("network-v4").exists(), current.primary_ifname.is_some());
        }
        std::fs::remove_dir_all(out).unwrap();
        changed_wifi.bssid = Some([3; 6]);
        let roam = build_route_plan(Some(changed_wifi), Some(cell), &[]);
        assert!(!dns_only_refresh(&updated, &roam, true, false), "equal IP on another AP is not DNS-only");
    }

    #[test]
    fn pdn_refresh_restores_modem_dns_after_resolver_is_replaced() {
        let pdn = Some((1, 2, 3, 4));
        let resolv = Some((1, 5, 6, 7));
        let replaced_resolv = Some((1, 8, 9, 0));
        let cell = InterfaceLink {
            ifname: "rmnet_data7".into(),
            ip: Ipv4Addr::new(10, 42, 0, 5),
            prefix: 30,
            netmask: Ipv4Addr::new(255, 255, 255, 252),
            gateway: None,
            mac: None,
            mtu: 1420,
            dns: Vec::new(),
            ssid: None,
            bssid: None,
            freq_mhz: None,
            rssi_dbm: None,
            rate_mbps: None,
        };
        let sidecar = "ifname=rmnet_data7\nipv4=10.42.0.5\ndns1=10.42.0.1\n";
        let mut plan = build_route_plan(None, None, &[]);
        assert!(!format_resolv_conf(&plan.dns).contains("nameserver"));

        if pdn_refresh_needed(None, pdn, resolv, resolv, false, false) {
            let mut active = Some(cell.clone());
            assert!(apply_pdn_dns_state(&mut active, sidecar));
            plan = build_route_plan(None, active, &[]);
        }
        assert_eq!(format_resolv_conf(&plan.dns), "# Generated by OneiOS ikernel net_uplink\nnameserver 10.42.0.1\n");
        assert!(!pdn_refresh_needed(pdn, pdn, resolv, resolv, true, false));

        let mut published = String::new();
        if pdn_refresh_needed(pdn, pdn, resolv, replaced_resolv, true, false) {
            let mut active = Some(cell);
            assert!(apply_pdn_dns_state(&mut active, sidecar));
            plan = build_route_plan(None, active, &[]);
            published = format_resolv_conf(&plan.dns);
        }
        assert!(published.contains("nameserver 10.42.0.1\n"));
        assert!(pdn_refresh_needed(pdn, None, resolv, resolv, true, false));
        assert!(pdn_refresh_needed(pdn, pdn, resolv, resolv, true, true));
    }

    #[test]
    fn pdn_dns_sidecar_tracks_cell_only_transitions_without_overriding_wifi() {
        let cell = InterfaceLink {
            ifname: "rmnet_data7".into(),
            ip: Ipv4Addr::new(10, 42, 0, 5),
            prefix: 30,
            netmask: Ipv4Addr::new(255, 255, 255, 252),
            gateway: None,
            mac: None,
            mtu: 1420,
            dns: Vec::new(),
            ssid: None,
            bssid: None,
            freq_mhz: None,
            rssi_dbm: None,
            rate_mbps: None,
        };
        let modem_dns = Ipv4Addr::new(10, 42, 0, 1);
        let sidecar = format!("ifname=rmnet_data7\nipv4=10.42.0.5\ndns1={modem_dns}\n");

        let mut current_cell = Some(cell.clone());
        assert!(apply_pdn_dns_state(&mut current_cell, &sidecar));
        assert_eq!(build_route_plan(None, current_cell, &[]).dns, vec![modem_dns]);

        let wifi_dns = Ipv4Addr::new(192, 168, 1, 1);
        let wifi = InterfaceLink { dns: vec![wifi_dns], ..cell.clone() };
        let mut current_cell = Some(cell.clone());
        assert!(apply_pdn_dns_state(&mut current_cell, &sidecar));
        assert_eq!(build_route_plan(Some(wifi), current_cell, &[]).dns, vec![wifi_dns]);

        let mut current_cell = Some(cell);
        assert!(apply_pdn_dns_state(&mut current_cell, &sidecar));
        assert_eq!(build_route_plan(None, current_cell, &[]).dns, vec![modem_dns]);
    }

    #[test]
    fn pdn_dns_sidecar_rejects_unrelated_malformed_or_mismatched_records() {
        let link = InterfaceLink {
            ifname: "rmnet_data7".into(),
            ip: Ipv4Addr::new(10, 42, 0, 5),
            prefix: 30,
            netmask: Ipv4Addr::new(255, 255, 255, 252),
            gateway: None,
            mac: None,
            mtu: 1420,
            dns: Vec::new(),
            ssid: None,
            bssid: None,
            freq_mhz: None,
            rssi_dbm: None,
            rate_mbps: None,
        };
        let invalid_records = [
            "ifname=rmnet_data6\nipv4=10.42.0.5\ndns1=10.42.0.1\n",
            "ifname=rmnet_data7\nipv4=10.42.0.6\ndns1=10.42.0.1\n",
            "ifname=rmnet_data7\nipv4=10.42.0.5\ndns1=not-an-ip\n",
            "ifname=rmnet_data7\nipv4=10.42.0.5\ndns1=127.0.0.1\n",
            "ifname=rmnet_data7\nipv4=10.42.0.5\ndns1=10.42.0.1\ndns1=10.42.0.2\n",
            "ifname=rmnet_data7\nipv4=10.42.0.5\nother=10.42.0.1\n",
        ];
        for record in invalid_records {
            let mut cell = Some(link.clone());
            assert!(!apply_pdn_dns_state(&mut cell, record));
            assert!(cell.unwrap().dns.is_empty());
        }

        let matching_without_dns = "ifname=rmnet_data7\nipv4=10.42.0.5\n";
        let mut cell = Some(InterfaceLink { dns: vec![Ipv4Addr::new(10, 42, 0, 53)], ..link });
        assert!(apply_pdn_dns_state(&mut cell, matching_without_dns));
        assert!(cell.unwrap().dns.is_empty());
    }
    #[test]
    fn dhcp_frame_round_trip_extracts_lease_and_dns() {
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let xid = 0x1234_5678;
        let discover = dhcp_build_frame(mac, xid, DHCP_DISCOVER, None, None);
        assert!(discover.len() >= 14 + 20 + 8 + 300);
        assert_eq!(&discover[6..12], &mac);

        // Turn the discover frame into a synthetic server OFFER (op=2, ports 67->68, yiaddr + options).
        let mut reply = discover.clone();
        reply[14 + 20..14 + 22].copy_from_slice(&67u16.to_be_bytes());
        reply[14 + 22..14 + 24].copy_from_slice(&68u16.to_be_bytes());
        let bootp = 14 + 20 + 8;
        reply[bootp] = 2; // BOOTREPLY
        reply[bootp + 16..bootp + 20].copy_from_slice(&[192, 168, 1, 103]);
        let opts: &[u8] = &[
            53, 1, DHCP_OFFER, 54, 4, 192, 168, 1, 1, 1, 4, 255, 255, 255, 0, 3, 4, 192, 168, 1, 1, 6, 8, 192, 168, 1,
            1, 1, 1, 1, 1, 255,
        ];
        reply[bootp + 240..bootp + 240 + opts.len()].copy_from_slice(opts);

        let lease = dhcp_parse_reply(&reply, xid, mac).expect("valid OFFER");
        assert_eq!(lease.msg_type, DHCP_OFFER);
        assert_eq!(lease.ip, Ipv4Addr::new(192, 168, 1, 103));
        assert_eq!(lease.netmask, Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(lease.router, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(lease.dns, vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(1, 1, 1, 1)]);
        assert!(dhcp_parse_reply(&reply, xid + 1, mac).is_none(), "wrong xid rejected");
    }

    #[test]
    fn lease_deadlines_and_renewal_keep_the_configured_address() {
        let mac = [2, 3, 4, 5, 6, 7];
        let ip = Ipv4Addr::new(192, 168, 1, 103);
        let mut packet = renewal_payload(ip, mac, 123);
        assert_eq!(&packet[10..12], &[0; 2]);
        assert_eq!(&packet[12..16], &ip.octets());
        assert_eq!(&packet[240..243], &[53, 1, DHCP_REQUEST]);
        assert_eq!(packet[252], 55, "no requested IP or server identifier on renew");
        packet[0] = 2;
        packet[16..20].copy_from_slice(&ip.octets());
        let opts =
            [53, 1, DHCP_ACK, 54, 4, 192, 168, 1, 1, 51, 4, 0, 0, 0, 120, 58, 4, 0, 0, 0, 50, 59, 4, 0, 0, 0, 100, 255];
        packet[240..240 + opts.len()].copy_from_slice(&opts);
        let mut ack = parse_bootp(&packet, 123, mac).unwrap();
        let now = Instant::now();
        let mut timer = LeaseTimer::from_ack(&ack, now).unwrap();
        assert_eq!(timer.next, now + Duration::from_secs(50));
        assert_eq!(timer.rebind, now + Duration::from_secs(100));
        timer.retry(timer.next);
        assert_eq!(timer.next, timer.rebind);
        timer.retry(timer.next);
        assert_eq!(timer.next, now + Duration::from_secs(120));
        ack.renewal = Some(101);
        let timer = LeaseTimer::from_ack(&ack, now).unwrap();
        assert_eq!(timer.next, now + Duration::from_secs(60));
        assert_eq!(timer.rebind, now + Duration::from_secs(105));
        ack.lifetime = Some(u32::MAX);
        assert!(LeaseTimer::from_ack(&ack, now).is_none());
        let mut incomplete = packet.clone();
        incomplete[249] = 255; // end before option 51
        assert!(parse_bootp(&incomplete, 123, mac).is_none());
        packet[16..20].fill(0);
        assert!(parse_bootp(&packet, 123, mac).is_none());
        packet[242] = DHCP_NAK;
        assert_eq!(parse_bootp(&packet, 123, mac).unwrap().msg_type, DHCP_NAK);
    }

    #[test]
    fn cleanup_and_sysctl_restoration_are_exact() {
        let restore = RestorePlan {
            scratch: "/tmp".into(),
            installed_rule_v4: true,
            installed_rule_v6: true,
            assigned_wlan_ip: Some(("wlan0".into(), Ipv4Addr::new(192, 168, 1, 103), 24)),
            saved_allmulti: Some(("wlan0".into(), false)),
            saved_ps: Some(("wlan0".into(), 1)),
            saved_sysctls: vec![
                ("/proc/sys/net/core/rmem_max".into(), "212992\n".into()),
                ("/proc/sys/net/ipv4/tcp_rmem".into(), "4096 131072 2097152\n".into()),
            ],
            saved_runtime_pm: Vec::new(),
            started_chip: false,
            wrote_network_v4: None,
            resolv_conf: "/tmp/resolv.conf".into(),
            uplink_state: "/tmp/uplink.state".into(),
        };
        let cmds: Vec<String> = plan_cleanup_commands(&restore).iter().map(|c| c.join(" ")).collect();
        assert_eq!(
            cmds,
            vec![
                "-4 rule del from all lookup 208 pref 16015",
                "-4 route flush table 208",
                "-6 rule del from all lookup 208 pref 16015",
                "-6 route flush table 208",
                "-4 addr del 192.168.1.103/24 dev wlan0",
            ]
        );
        let mut restored = Vec::new();
        restore_sysctls_with(&restore.saved_sysctls, |p, v| restored.push((p.to_owned(), v.to_owned())));
        assert_eq!(
            restored,
            vec![
                ("/proc/sys/net/ipv4/tcp_rmem".into(), "4096 131072 2097152\n".into()),
                ("/proc/sys/net/core/rmem_max".into(), "212992\n".into()),
            ]
        );
        assert_eq!(
            tune_tcp_mem_triplet("4096 131072 2097152\n", HIGH_THROUGHPUT_BUF_BYTES).as_deref(),
            Some("4096 262144 16777216\n")
        );
        assert_eq!(tune_tcp_mem_triplet("4096 262144 16777216\n", HIGH_THROUGHPUT_BUF_BYTES), None);
        assert_eq!(
            parse_ip_route_gateway(
                "default via 192.168.1.1 dev wlan0 table wlan0 proto static\n192.168.1.0/24 dev wlan0\n",
                "wlan0"
            ),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn nl80211_power_save_attrs_use_exact_linux_abi_and_scrub_deletes_android_files() {
        // Verified against <linux/nl80211.h>: CMD_SET=61, CMD_GET=62, ATTR_IFINDEX=3, ATTR_PS_STATE=93 (u32).
        assert_eq!(NL80211_CMD_SET_POWER_SAVE, 61);
        assert_eq!(NL80211_CMD_GET_POWER_SAVE, 62);
        assert_eq!(NL80211_ATTR_IFINDEX, 3);
        assert_eq!(NL80211_ATTR_PS_STATE, 93);

        let attrs = encode_power_save_attrs(7, NL80211_PS_DISABLED).expect("encode ps off");
        let parsed: Vec<(u16, Option<u32>)> = nl::attrs(&attrs).map(|(k, v)| (k, nl::u32_of(v))).collect();
        assert_eq!(parsed, vec![(3, Some(7)), (93, Some(0))]);
        assert_eq!(parse_power_save_reply(&attrs), Some(NL80211_PS_DISABLED));

        let attrs_on = encode_power_save_attrs(7, NL80211_PS_ENABLED).expect("encode ps on");
        assert_eq!(parse_power_save_reply(&attrs_on), Some(NL80211_PS_ENABLED));

        // Any host Wi-Fi credential files copied by older switch scripts are scrubbed without being read.
        let tmp_dir = std::env::temp_dir().join(format!("oneios-net-uplink-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let tmp_str = tmp_dir.to_str().unwrap();
        for name in SCRATCH_CRED_FILES {
            std::fs::write(tmp_dir.join(name), "android-secret").unwrap();
        }
        scrub_copied_wifi_files(tmp_str);
        for name in SCRATCH_CRED_FILES {
            assert!(!tmp_dir.join(name).exists(), "{name} must be unlinked after scrub");
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);

        // uplink.state carries Wi-Fi telemetry fields for bsd_if SIOCGA80211 once iOS joins.
        let mut info = UplinkInfo {
            wifi: Some(InterfaceLink {
                ifname: "wlan0".into(),
                ip: Ipv4Addr::new(192, 168, 1, 42),
                prefix: 24,
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
                mac: Some([0x02, 0xd2, 0x7a, 0x00, 0x00, 0x01]),
                mtu: 1500,
                dns: vec![Ipv4Addr::new(192, 168, 1, 1)],
                ssid: Some("Samsung6E".into()),
                bssid: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
                freq_mhz: Some(5745),
                rssi_dbm: Some(-48),
                rate_mbps: Some(1200),
            }),
            cell: None,
            primary_ifname: Some("wlan0".into()),
            dns: vec![Ipv4Addr::new(192, 168, 1, 1)],
            resolv_conf: "/tmp/resolv.conf".into(),
            uplink_state: "/tmp/uplink.state".into(),
        };
        let state = format_uplink_state(&info);
        assert!(state.contains("wifi_ssid=Samsung6E\n"));
        assert!(state.contains("wifi_bssid=aa:bb:cc:dd:ee:01\n"));
        assert!(state.contains("wifi_freq_mhz=5745\n"));
        assert!(state.contains("wifi_rssi=-48\n"));
        assert!(state.contains("wifi_rate_mbps=1200\n"));

        let name = b"\xfe\0\nprimary=x\r";
        info.wifi.as_mut().unwrap().ssid = Some(name.to_vec());
        let state = format_uplink_state(&info);
        assert!(state.contains("wifi_ssid_hex=fe000a7072696d6172793d780d\n"));
        assert!(!state.contains("wifi_ssid=") && !state.contains("primary=x"));
    }

    // ------------------------------------------------------------ live Wi-Fi control

    fn jreq(ssid: &[u8], key_kind: u8, key: &[u8], modern: bool) -> JoinRequest {
        JoinRequest { ssid: ssid.to_vec(), bssid: [0; 6], key_kind, key: key.to_vec(), modern }
    }

    fn dual_band(now: Instant) -> ScanCache {
        let ap = |id, freq_mhz, rssi_dbm| ScannedBss {
            ssid: "Home".into(),
            bssid: [id; 6],
            freq_mhz,
            rssi_dbm,
            capability: 0x11,
            // CCMP and PSK in an RSN information element.
            ies: vec![48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 0, 0],
            ..Default::default()
        };
        ScanCache {
            list: vec![ap(2, 2422, -20), ap(4, 5220, -39), ap(6, 5220, -76)],
            stored_at: Some(now),
            good_until: Some(now + SCAN_REUSE),
            ..Default::default()
        }
    }

    #[test]
    fn association_prefers_strong_matching_5ghz_and_honors_explicit_access_point() {
        let now = Instant::now();
        let cache = dual_band(now);
        let mut req = jreq(b"Home", KEY_PMK, &[7; 32], true);
        assert_eq!(cache.association(&req, now), (Some(&cache.list[1]), true));
        req.bssid = [255; 6];
        assert_eq!(cache.association(&req, now), (Some(&cache.list[1]), true));
        req.bssid = [2; 6];
        assert_eq!(cache.association(&req, now), (Some(&cache.list[0]), true));
        req.bssid = [8; 6];
        assert_eq!(cache.association(&req, now), (None, false));
        req.bssid = [0; 6];
        assert_eq!(cache.association(&req, now + SCAN_REUSE), (Some(&cache.list[0]), false));
    }

    #[test]
    fn scan_and_join_distinguish_ssids_that_decode_to_the_same_text() {
        let now = Instant::now();
        let mut cache = dual_band(now);
        cache.list.truncate(2);
        let mut name = [b'N'; 32];
        for (ap, first) in cache.list.iter_mut().zip([0xff, 0xfe]) {
            // The names differ by one octet. Neither is UTF-8 and the second AP is weaker.
            name[0] = first;
            let mut beacon = vec![0, 32];
            beacon.extend_from_slice(&name);
            beacon.extend_from_slice(&ap.ies);
            let (ies, parsed) = select_bss_ies(&[], &beacon).unwrap();
            ap.ssid = parsed.to_owned();
            ap.ies = ies.to_vec();
        }
        let mut req = jreq(&name, KEY_PMK, &[7; 32], true);
        assert_eq!(cache.association(&req, now).0, Some(&cache.list[1]));
        req.bssid = cache.list[0].bssid;
        assert_eq!(cache.association(&req, now), (None, false));
        req.bssid = cache.list[1].bssid;
        assert_eq!(cache.association(&req, now), (Some(&cache.list[1]), true));
        let page = encode_scan_page(1, &cache.list, 1, Duration::ZERO);
        let entry = &page[16..];
        assert_eq!(entry[6], 32);
        assert_eq!(entry[7..39], name);
        assert_eq!(&entry[CTL_SCAN_ENTRY_FIXED + 2..CTL_SCAN_ENTRY_FIXED + 34], &name);
        assert_eq!(req.to_ow_join().unwrap().ssid(), &name);
    }

    #[test]
    fn association_leaves_open_weak_stale_mixed_security_and_6ghz_selection_alone() {
        let now = Instant::now();
        let req = jreq(b"Home", KEY_PASSPHRASE, b"test-only", false);
        let open = jreq(b"Home", KEY_NONE, b"", false);
        let mut cache = dual_band(now);
        assert!(!cache.association(&open, now).1);
        cache.list[1].rssi_dbm = -66;
        assert!(!cache.association(&req, now).1);
        cache.list[1].rssi_dbm = -65;
        assert!(cache.association(&req, now).1);
        cache.list[1].age_ms = 7000;
        assert!(!cache.association(&req, now + Duration::from_secs(2)).1);
        cache.list[1].age_ms = 0;
        cache.list[1].ies[19] = 8; // SAE only
        assert!(!cache.association(&req, now).1);
        cache.list[1].ies[19] = 2;
        cache.list[1].bssid = [1; 6];
        assert!(!cache.association(&req, now).1);
        cache.list[1].bssid = [4; 6];
        cache.list[2].freq_mhz = 6015;
        assert!(!cache.association(&req, now).1);
        cache.list[2].ssid = "Other".into();
        assert!(cache.association(&req, now).1);
        cache.list[1].ssid = "Other".into();
        assert!(!cache.association(&req, now).1);
    }

    #[test]
    fn wildcard_pmk_uses_a_fresh_compatible_radio_when_the_strongest_is_sae_only() {
        use onebridges::wifi::supplicant::{plan_join, KM_SAE, KM_WPA_PSK, KM_WPA_PSK_SHA256, PROTO_RSN};

        let now = Instant::now();
        let mut cache = dual_band(now);
        let mut sae = cache.list[0].clone();
        sae.bssid = [8; 6];
        sae.freq_mhz = 6015;
        sae.rssi_dbm = -10;
        sae.ies[19] = 8; // SAE only, PMF required
        sae.ies[20] = 0xc0;
        cache.list.push(sae.clone());
        let request = jreq(b"Home", KEY_PMK, &[7; 32], true);
        let plan = |cache: &ScanCache, req: &JoinRequest| {
            let (entry, selected) = cache.association(req, now);
            let security = entry.map(|b| security_parse(&b.ies));
            let mut join = req.to_ow_join().unwrap();
            let plan = plan_join(&join, security.as_ref());
            join.wipe();
            (selected, plan)
        };

        for wildcard in [[0; 6], [0xff; 6]] {
            let mut req = request.clone();
            req.bssid = wildcard;
            let (selected, result) = plan(&cache, &req);
            assert!(!selected, "leave band selection to the supplicant");
            let result = result.expect("valid WPA2 key and matching WPA2 AP");
            assert_eq!((result.key_mgmt, result.proto), (KM_WPA_PSK | KM_WPA_PSK_SHA256, PROTO_RSN));
            assert!(result.psk_raw && !result.psk_passphrase && !result.sae_password);
        }

        // A passphrase can use the SAE radio directly. A specific BSSID
        // must never migrate to a different radio to make a key fit.
        let pass = jreq(b"Home", KEY_PASSPHRASE, b"test-only", true);
        let result = plan(&cache, &pass).1.unwrap();
        assert_eq!(result.key_mgmt, KM_SAE);
        assert!(result.require_pmf && result.sae_password);
        let mut explicit = request.clone();
        explicit.bssid = sae.bssid;
        assert_eq!(plan(&cache, &explicit), (true, Err(-libc::EINVAL)));
        cache.list[0].age_ms = 9000;
        cache.list[1].ssid = "Other".into();
        cache.list[2].capability = 1; // open
        assert_eq!(plan(&cache, &request).1, Err(-libc::EINVAL));
        cache.list[2].capability = 0x11;
        cache.list[2].ies[19] = 1; // enterprise
        assert_eq!(plan(&cache, &request).1, Err(-libc::EINVAL));
        cache.list = vec![sae];
        assert_eq!(plan(&cache, &request).1, Err(-libc::EINVAL));
    }

    #[test]
    fn live_state_and_join_wire_formats_round_trip_at_fixed_offsets() {
        let st = LiveWifi {
            powered: true,
            link: LINK_UP,
            assoc_result: ASSOC_OK,
            keyed: true,
            ssid: b"Home".to_vec(),
            bssid: [1, 2, 3, 4, 5, 6],
            freq_mhz: 5180,
            rssi_dbm: -41,
            noise_dbm: -95,
            tx_rate_mbps: 1201,
            ipv4: Some((Ipv4Addr::new(192, 168, 1, 103), 24)),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            dns: vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(1, 1, 1, 1)],
            scan_gen: 7,
            power_cycle: 42,
            mac: [0xaa; 6],
            country: *b"IN",
        };
        let b = st.encode();
        // The offsets runtime/ikernel/src/wifi.rs decodes (its test checks the same bytes).
        assert_eq!(&b[..5], &[1, LINK_UP, ASSOC_OK, 1, 4]);
        assert_eq!(&b[5..9], b"Home");
        assert_eq!(&b[37..43], &[1, 2, 3, 4, 5, 6]);
        assert_eq!(b[43], 2);
        assert_eq!(&b[44..48], &5180u32.to_le_bytes());
        assert_eq!(&b[48..52], &(-41i32).to_le_bytes());
        assert_eq!(&b[60..65], &[192, 168, 1, 103, 24]);
        assert_eq!(&b[68..72], &[192, 168, 1, 1]);
        assert_eq!(&b[76..80], &[1, 1, 1, 1]);
        assert_eq!(&b[88..92], &7u32.to_le_bytes());
        assert_eq!(&b[98..100], b"IN");
        assert_eq!(&b[100..104], &42u32.to_le_bytes());
        assert_eq!(LiveWifi::decode(&b), Some(st));
        assert_eq!(LiveWifi::decode(&b[..CTL_STATE_LEN - 1]), None);

        let req = JoinRequest {
            ssid: b"Cafe".to_vec(),
            bssid: [9; 6],
            key_kind: KEY_PASSPHRASE,
            key: b"password1".to_vec(),
            modern: true,
        };
        let wire = req.encode();
        assert_eq!((wire[0], &wire[1..5], wire[39], wire[40], wire[105]), (4, &b"Cafe"[..], KEY_PASSPHRASE, 9, 1));
        let back = JoinRequest::decode(&wire).unwrap();
        assert_eq!(back, req);
        let j = back.to_ow_join().unwrap();
        assert_eq!((j.ssid(), j.key(), j.security, j.key_raw), (&b"Cafe"[..], &b"password1"[..], OW_SECURITY_AUTO, 0));
        let pmk = jreq(b"X", KEY_PMK, &[7; 32], false);
        let j = pmk.to_ow_join().unwrap();
        assert_eq!((j.key_raw, j.key_length), (1, 32));
        let open = jreq(b"Open", KEY_NONE, &[], false);
        assert_eq!(open.to_ow_join().unwrap().security, OW_SECURITY_OPEN);
        let short = jreq(b"X", KEY_PASSPHRASE, b"1234", true);
        assert_eq!(short.to_ow_join().err(), Some(-libc::EINVAL));
        let bad_pmk = jreq(b"X", KEY_PMK, &[1; 31], true);
        assert_eq!(bad_pmk.to_ow_join().err(), Some(-libc::EINVAL));
        assert_eq!(JoinRequest::decode(&[0u8; CTL_JOIN_LEN]), None, "an empty network name is refused");
    }

    #[test]
    fn kernel_event_records_match_darwin_layouts() {
        let m = kev_message(5, KEV_VENDOR_APPLE, KEV_IEEE80211_CLASS, 1, APPLE80211_M_SCAN_DONE, &[0xee; 16]);
        assert_eq!(m.len(), KEV_MSG_HEADER_SIZE + 16);
        let words: Vec<u32> = m[..24].chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        assert_eq!(words, vec![40, 1, 6, 1, 5, 10]);

        let d = apple80211_event_data(&[1, 2]);
        assert_eq!((&d[..4], d.len(), &d[16..]), (&b"en0\0"[..], 18, &[1u8, 2][..]));

        let n = net_event_data();
        assert_eq!((&n[..4], &n[8..11]), (&2u32.to_le_bytes()[..], &b"en\0"[..]));

        let inet = kev_in_data(Ipv4Addr::new(192, 168, 1, 103), 24);
        assert_eq!(&inet[24..28], &[192, 168, 1, 103]);
        assert_eq!(&inet[32..36], &0xffff_ff00u32.to_ne_bytes());
        assert_eq!(&inet[44..48], &[192, 168, 1, 255]);

        let link = link_event_payload(false, -60, -95, true, 4);
        assert_eq!(
            (link[0], &link[4..8], link[16], &link[20..24]),
            (1, &(-60i32).to_le_bytes()[..], 1, &4u32.to_le_bytes()[..])
        );
        assert_eq!(link_event_payload(true, -50, -95, false, 0)[0], 0);

        let lqm = lqm_payload(-48, -92, 866);
        assert_eq!(lqm.len(), 592);
        assert_eq!((lqm[0], &lqm[4..8], lqm[0x0e]), (1, &(-48i32).to_le_bytes()[..], 1));
        assert_eq!(&lqm[0x10..0x12], &(-92i16).to_le_bytes());
        assert_eq!(&lqm[0x90..0x94], &866_000u32.to_le_bytes());
        assert_eq!(&lqm[0x98..0x9c], &866_000u32.to_le_bytes());

        let a = assoc_done_payload(ASSOC_BAD_KEY, [4; 6]);
        assert_eq!(a.len(), 540);
        assert_eq!(
            (&a[..6], &a[0x214..0x218], &a[0x218..0x21c]),
            (&[4u8; 6][..], &21u32.to_le_bytes()[..], &1u32.to_le_bytes()[..])
        );

        // XNU's filter: a new socket takes nothing; vendor, then class, then subclass, 0 meaning any.
        assert!(!KevFilter::default().matches(1, 6, 1));
        let any = KevFilter { vendor: 0, class: 5, subclass: 5 };
        assert!(any.matches(9, 9, 9));
        let apple = KevFilter { vendor: 1, class: 0, subclass: 9 };
        assert!(apple.matches(1, 6, 1) && apple.matches(1, 1, 2) && !apple.matches(2, 6, 1));
        let wifi = KevFilter { vendor: 1, class: 6, subclass: 0 };
        assert!(wifi.matches(1, 6, 1) && !wifi.matches(1, 1, 2));
        let dl = KevFilter { vendor: 1, class: 1, subclass: 2 };
        assert!(dl.matches(1, 1, 2) && !dl.matches(1, 1, 1));
    }

    #[test]
    fn scan_pages_age_from_the_dump_once_and_reserve_the_unknown_sentinel() {
        let list = [125, u32::MAX, u32::MAX - 10].map(|age_ms| ScannedBss { age_ms, ..ScannedBss::default() });
        let ages = |elapsed| {
            let page = encode_scan_page(3, &list, 0, elapsed);
            [0, 1, 2].map(|index| le_u32(&page, 16 + index * CTL_SCAN_ENTRY_FIXED + 49))
        };
        assert_eq!(ages(Duration::ZERO), [125, 0, u32::MAX - 10]);
        assert_eq!(ages(Duration::from_secs(6)), [6125, 6000, u32::MAX - 1]);
        assert_eq!(ages(Duration::from_millis(7999)), [8124, 7999, u32::MAX - 1]);
        assert_eq!(ages(Duration::MAX), [u32::MAX - 1; 3]);
    }

    #[test]
    fn scan_wire_preserves_long_elements_and_omits_partial_tails() {
        let mut vendor = vec![221, 254];
        vendor.resize(256, 0);
        let mut ap = ScannedBss { ies: vendor.repeat(7), ..Default::default() };
        ap.ies.extend_from_slice(&[1, 1, 12]);
        let end = ap.ies.len();
        for tail in [vendor.as_slice(), &[221, 8, 1, 2], &[1]] {
            ap.ies.truncate(end);
            ap.ies.extend_from_slice(tail);
            let page = encode_scan_page(1, std::slice::from_ref(&ap), 0, Duration::ZERO);
            assert_eq!(usize::from(le_u16(&page, 16 + 53)), end);
            assert_eq!(&page[16 + CTL_SCAN_ENTRY_FIXED..], &ap.ies[..end]);
        }
    }

    #[test]
    fn scan_pages_fit_one_packet_and_continue_where_they_stopped() {
        let list: Vec<ScannedBss> = (0..64u8)
            .map(|i| ScannedBss {
                ssid: format!("net{i}").into_bytes(),
                bssid: [i; 6],
                rssi_dbm: -40 - i32::from(i),
                freq_mhz: 2412,
                age_ms: u32::from(i),
                ies: [221, 2, i, i].repeat(600), // more than a full iOS 27.3 record
                beacon_interval: 100,
                capability: 0x431,
            })
            .collect();
        let p0 = encode_scan_page(3, &list, 0, Duration::ZERO);
        assert!(CTL_REPLY_HDR_LEN + p0.len() <= CTL_MAX_MSG);
        let (generation, total, start, count) = (le_u32(&p0, 0), le_u32(&p0, 4), le_u32(&p0, 8), le_u32(&p0, 12));
        assert_eq!((generation, total, start), (3, 64, 0));
        assert!(count > 0 && count < 64, "a page holds part of 64 large records: {count}");
        // The first entry, field by field.
        let e = &p0[16..];
        assert_eq!((&e[..6], e[6], &e[7..11]), (&[0u8; 6][..], 4, &b"net0"[..]));
        assert_eq!(le_u16(e, 39) as i16, -40);
        assert_eq!(le_u16(e, 43), 2412);
        assert_eq!((le_u16(e, 45), le_u16(e, 47)), (100, 0x431));
        assert_eq!(le_u16(e, 53) as usize, MAX_SCAN_IES);
        let p1 = encode_scan_page(3, &list, count as usize, Duration::from_millis(7000));
        assert_eq!(le_u32(&p1, 16 + 49), count + 7000);
        assert_eq!(le_u32(&p1, 8), count);
        assert_eq!(p1[16], count as u8, "the next page starts at the first entry not sent");
        assert_eq!(le_u32(&encode_scan_page(3, &list, 64, Duration::ZERO), 12), 0);
    }

    #[test]
    fn scan_summary_and_beacon_ie_fallback_are_pii_free_and_complete() {
        let rsn = |akms: &[u8], caps: u16| {
            let mut body = vec![1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, akms.len() as u8, 0];
            for &a in akms {
                body.extend_from_slice(&[0x00, 0x0f, 0xac, a]);
            }
            body.extend_from_slice(&caps.to_le_bytes());
            let mut ie = vec![48, body.len() as u8];
            ie.extend(body);
            ie
        };
        let bss = |ssid: &str, freq_mhz: u32, ies: Vec<u8>| ScannedBss {
            ssid: ssid.into(),
            bssid: [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
            freq_mhz,
            ies,
            ..Default::default()
        };
        let list = vec![
            bss("OpenCafe", 2412, vec![0, 8, b'O', b'p', b'e', b'n', b'C', b'a', b'f', b'e']),
            bss("Home24", 2437, rsn(&[2], 0x000c)),
            bss("HomeSha256", 5180, rsn(&[6], 0x00cc)),
            bss("Trans5", 5220, rsn(&[2, 8], 0x008c)),
            bss("Wpa3Only6G", 5955, rsn(&[8], 0x00cc)),
        ];
        let summary = scan_summary(&list);
        assert_eq!(summary, "2.4G:2 5G:2 6G:1; open:1 wpa2:2 wpa3:1 trans:1 pmf:2");
        assert!(!summary.contains("Home") && !summary.contains("OpenCafe") && !summary.contains("dead"));
        assert_eq!(scan_summary(&[]), "2.4G:0 5G:0 6G:0; open:0 wpa2:0 wpa3:0 trans:0 pmf:0");

        // Fallback to NL80211_BSS_BEACON_IES when primary IEs are empty or lack an SSID element.
        let beacon_ies = vec![0, 4, b'H', b'o', b'm', b'e', 1, 2, 0x82, 0x84];
        let no_ssid_ies = vec![1, 2, 0x82, 0x84];
        let nul_ssid_ies = vec![0, 4, 0, 0, 0, 0, 1, 2, 0x82, 0x84];
        let probe_ies = vec![0, 5, b'P', b'r', b'o', b'b', b'e'];
        let home = Some((beacon_ies.as_slice(), b"Home".as_slice()));
        assert_eq!(select_bss_ies(&[], &beacon_ies), home);
        assert_eq!(select_bss_ies(&no_ssid_ies, &beacon_ies), home);
        assert_eq!(select_bss_ies(&nul_ssid_ies, &beacon_ies), home);
        assert_eq!(select_bss_ies(&probe_ies, &beacon_ies), Some((probe_ies.as_slice(), b"Probe".as_slice())));
        assert_eq!(select_bss_ies(&no_ssid_ies, &[]), None);
    }

    #[test]
    fn throughput_sysctl_floors_and_power_save_outcome_text() {
        assert_eq!(raise_scalar_sysctl("212992\n", HIGH_THROUGHPUT_BUF_BYTES).as_deref(), Some("16777216\n"));
        assert_eq!(raise_scalar_sysctl("33554432\n", HIGH_THROUGHPUT_BUF_BYTES), None, "never lowered");
        assert_eq!(raise_scalar_sysctl("1000\n", NETDEV_BACKLOG_MIN).as_deref(), Some("4096\n"));
        assert_eq!(raise_scalar_sysctl("junk", 1), None);
        assert!(SYSCTL_FLOORS.iter().any(|(p, v)| p.ends_with("rmem_default") && *v == 1 << 20));
        assert_eq!(PsOutcome { off: true, ..PsOutcome::default() }.describe(), "yes");
        assert_eq!(PsOutcome { off: true, retried: true, ..PsOutcome::default() }.describe(), "yes(retry)");
        assert_eq!(
            PsOutcome { off: false, before: Some(1), set_err: -libc::EOPNOTSUPP, retried: false }.describe(),
            format!("no(get=1 set_errno={})", libc::EOPNOTSUPP)
        );
        assert_eq!(
            PsOutcome { set_err: -libc::ENODEV, ..PsOutcome::default() }.describe(),
            "no(get=failed set_errno=19)"
        );
    }

    // A radio for the control's tests: joins answer through the same SupSink the phone's supplicant uses.
    struct FakeRadio {
        log: Arc<Mutex<Vec<String>>>,
        sink: Arc<SupSink>,
        scan: Vec<ScannedBss>,
        selection: u64,
        address_ready: Option<std::sync::mpsc::Receiver<()>>,
    }

    impl FakeRadio {
        fn note(&self, s: String) {
            self.log.lock().unwrap().push(s);
        }
    }

    impl Radio for FakeRadio {
        fn selection(&self) -> u64 {
            self.selection
        }
        fn association(&self) -> Option<([u8; 6], u32)> {
            Some(([0; 6], 0))
        }
        fn reselect(&mut self) -> bool {
            self.selection += 1;
            self.note("automatic".into());
            true
        }
        fn power(&mut self, on: bool) -> Result<(), i32> {
            self.note(format!("power {}", u8::from(on)));
            Ok(())
        }
        fn scan(&mut self, ssid: Option<&[u8]>, joined: bool) -> Result<Vec<ScannedBss>, i32> {
            if joined {
                self.note(format!("scan {} joined", ssid.map_or(0, <[u8]>::len)));
            } else {
                self.note(format!("scan {}", ssid.map_or(0, <[u8]>::len)));
            }
            Ok(self.scan.clone())
        }
        fn join(&mut self, join: &OwJoin, ies: Option<&[u8]>) -> Result<(), i32> {
            self.note(format!(
                "join {} key={} ies={}",
                String::from_utf8_lossy(join.ssid()),
                join.key_length,
                ies.is_some()
            ));
            self.selection += 1;
            if join.key() == b"wrongpass" {
                self.sink.push(
                    self.selection,
                    SupEvent::JoinFailed { status: onebridges::wifi::proto::OW_JOIN_AUTH, code: 15 },
                );
            } else {
                self.sink.push(self.selection, SupEvent::Joined);
            }
            Ok(())
        }
        fn configure(&mut self, ssid: &[u8], bssid: Option<[u8; 6]>, _wait: &LeaseWait) -> Option<InterfaceLink> {
            self.note(format!("configure len={}", ssid.len()));
            if let Some(ready) = self.address_ready.take() {
                ready.recv_timeout(Duration::from_secs(5)).expect("test did not release DHCP");
            }
            Some(InterfaceLink {
                ifname: "wlan0".into(),
                ip: Ipv4Addr::new(192, 168, 7, 20),
                prefix: 24,
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                gateway: Some(Ipv4Addr::new(192, 168, 7, 1)),
                mac: Some([2; 6]),
                mtu: 1500,
                dns: vec![Ipv4Addr::new(192, 168, 7, 1)],
                ssid: Some(ssid.to_vec()),
                bssid: bssid.or(Some([7; 6])),
                freq_mhz: Some(5180),
                rssi_dbm: Some(-40),
                rate_mbps: Some(1200),
            })
        }
        fn leave(&mut self) {
            self.note("leave".into());
        }
        fn link_lost(&mut self) {
            self.note("lost".into());
        }
        fn sample(&mut self) -> (bool, NlLinkInfo) {
            (true, NlLinkInfo { rssi_dbm: Some(-40), rate_mbps: Some(1200), ..Default::default() })
        }
        fn refresh_pdn(&mut self) {
            self.note("pdn".into());
        }
        fn cell_changed(&mut self, b: HostLink) {
            self.note(format!("iradio {}", b.ifname));
        }
        fn teardown(&mut self) {
            self.note("teardown".into());
        }
    }

    #[test]
    fn pdn_only_worker_refreshes_without_wifi_control_and_stops_before_restore() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let radio =
            FakeRadio { log: log.clone(), sink: SupSink::new(), scan: Vec::new(), selection: 0, address_ready: None };
        let poller = PdnOnly::start(Box::new(radio)).expect("start PDN-only worker");
        let deadline = Instant::now() + Duration::from_secs(5);
        while log.lock().unwrap().is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let notifier = poller.notifier();
        notifier.bearer_changed(iradio_fixture());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !log.lock().unwrap().iter().any(|v| v == "iradio rmnet_data7") && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        poller.stop();
        notifier.bearer_changed(iradio_fixture());
        let log = log.lock().unwrap();
        assert_eq!(log.iter().filter(|s| *s == "iradio rmnet_data7").count(), 1);
        assert_eq!(log.first().map(String::as_str), Some("pdn"));
        assert_eq!(log.last().map(String::as_str), Some("teardown"));
        assert_eq!(log.iter().filter(|s| *s == "teardown").count(), 1);
    }

    #[test]
    fn a_queued_result_cannot_finish_a_replacement_join_to_the_same_ap() {
        let bad = jreq(b"Home", KEY_PASSPHRASE, b"wrongpass", true).encode();
        let good = jreq(b"Home", KEY_PASSPHRASE, b"test-only", true).encode();
        for (first, retry, expected, result_first) in [
            (&bad, &good, ASSOC_OK, false),
            (&good, &bad, ASSOC_BAD_KEY, false),
            (&bad, &good, ASSOC_OK, true),
            (&good, &bad, ASSOC_BAD_KEY, true),
        ] {
            let ctl = Arc::new(Ctl::new(LiveWifi::from_link(true, None, false, None, *b"IN")));
            let sink = SupSink::new();
            sink.forward_to(&ctl);
            let mut worker = Worker {
                ctl: ctl.clone(),
                radio: Box::new(FakeRadio {
                    log: Arc::new(Mutex::new(Vec::new())),
                    sink,
                    scan: Vec::new(),
                    selection: 0,
                    address_ready: None,
                }),
                pending: None,
                reuse_done_at: None,
                next_sample: None,
                signal_sent: None,
            };
            let step = |worker: &mut Worker| {
                let cmd = ctl.queue.lock().unwrap().pop_front().unwrap();
                worker.handle(cmd);
            };
            assert_eq!(ctl.request(-1, CTL_OP_JOIN, first).unwrap().0, 0);
            if result_first {
                step(&mut worker); // old callback is queued before the replacement
            }
            assert_eq!(ctl.request(-1, CTL_OP_JOIN, retry).unwrap().0, 0);
            step(&mut worker);
            assert_eq!(ctl.live_snapshot().assoc_result, ASSOC_RUNNING);
            step(&mut worker);
            if !result_first {
                step(&mut worker); // old callback is queued behind the replacement
            }
            worker.handle(Cmd::Sup(1, SupEvent::Disconnected { code: 3 }));
            assert_eq!(ctl.live_snapshot().assoc_result, ASSOC_RUNNING);
            assert!(worker.pending.is_some());
            step(&mut worker); // replacement result
            let live = ctl.live_snapshot();
            assert_eq!(live.assoc_result, expected);
            assert_eq!(live.ipv4.is_some(), expected == ASSOC_OK);
            assert!(worker.pending.is_none());

            // A current link can disappear before the worker sees COMPLETED.
            // Its disconnect must finish the request, even if Joined is queued.
            assert_eq!(ctl.request(-1, CTL_OP_JOIN, &good).unwrap().0, 0);
            step(&mut worker);
            worker.handle(Cmd::Sup(3, SupEvent::Disconnected { code: 3 }));
            step(&mut worker);
            assert_eq!(ctl.live_snapshot().assoc_result, ASSOC_FAILED);
            assert!(worker.pending.is_none());
        }
    }

    #[test]
    fn retry_admitted_while_a_previous_callback_is_running_keeps_its_own_result() {
        let good = jreq(b"Home", KEY_PASSPHRASE, b"test-only", true).encode();
        let bad = jreq(b"Home", KEY_PASSPHRASE, b"wrongpass", true).encode();
        for (previous, retry, expected) in [(&bad, &good, ASSOC_OK), (&good, &bad, ASSOC_BAD_KEY)] {
            let ctl = Arc::new(Ctl::new(LiveWifi::from_link(true, None, false, None, *b"IN")));
            let log = Arc::new(Mutex::new(Vec::new()));
            let sink = SupSink::new();
            sink.forward_to(&ctl);
            let mut worker = Worker {
                ctl: ctl.clone(),
                radio: Box::new(FakeRadio {
                    log: log.clone(),
                    sink,
                    scan: Vec::new(),
                    selection: 0,
                    address_ready: None,
                }),
                pending: None,
                reuse_done_at: None,
                next_sample: None,
                signal_sent: None,
            };
            let next = || ctl.queue.lock().unwrap().pop_front().unwrap();
            assert_eq!(ctl.request(-1, CTL_OP_JOIN, previous).unwrap().0, 0);
            worker.handle(next());
            let Cmd::Sup(id, event) = next() else { panic!("missing radio callback") };
            assert_eq!(id, worker.radio.selection());
            assert!(ctl.queue.lock().unwrap().is_empty());
            // The server thread can admit a retry once the worker has already
            // dequeued and accepted the callback, before it publishes a result.
            assert_eq!(ctl.request(-1, CTL_OP_JOIN, retry).unwrap().0, 0);
            worker.supplicant_event(event);
            assert_eq!(ctl.live_snapshot().assoc_result, ASSOC_RUNNING);
            assert!(!log.lock().unwrap().iter().any(|s| s.starts_with("configure")));
            worker.handle(next());
            worker.handle(next());
            let live = ctl.live_snapshot();
            assert_eq!(live.assoc_result, expected);
            assert_eq!(live.ipv4.is_some(), expected == ASSOC_OK);
        }
    }

    fn iradio_fixture() -> HostLink {
        HostLink {
            ifname: "rmnet_data7".into(),
            ipv4: Ipv4Addr::new(192, 0, 2, 2),
            prefix: 30,
            dns: vec![Ipv4Addr::new(192, 0, 2, 53)],
            mtu: None,
        }
    }

    #[test]
    fn iradio_requires_live_name_and_ip_but_uses_kernel_prefix_and_call_dns() {
        let mut b = iradio_fixture();
        let l = InterfaceLink {
            ifname: b.ifname.clone(),
            ip: b.ipv4,
            prefix: 24,
            netmask: prefix_to_netmask(24),
            mtu: 1500,
            gateway: None,
            dns: vec![Ipv4Addr::new(198, 51, 100, 53)],
            mac: None,
            ssid: None,
            bssid: None,
            freq_mhz: None,
            rssi_dbm: None,
            rate_mbps: None,
        };
        for wrong in [
            InterfaceLink { ifname: "rmnet_data0".into(), ..l.clone() },
            InterfaceLink { ip: Ipv4Addr::new(192, 0, 2, 1), ..l.clone() },
        ] {
            assert_eq!(
                verified_iradio_link(
                    Some(&b),
                    |_| (Some(wrong), CellDiscovery::PdnDump),
                    |_| panic!("not the notified live bearer")
                ),
                (None, CellDiscovery::IRadio { matched: false })
            );
        }
        b.dns.clear();
        let (chosen, reason) = verified_iradio_link(
            Some(&b),
            |p| {
                let p = p.unwrap();
                assert_eq!((p.ifname, p.ip), (b.ifname.as_str(), b.ipv4));
                (Some(l), CellDiscovery::PdnDump)
            },
            |name| {
                assert_eq!(name, b.ifname);
                None
            },
        );
        assert_eq!(reason, CellDiscovery::IRadio { matched: true });
        let chosen = chosen.unwrap();
        assert_eq!(chosen.prefix, 24, "the kernel's actual prefix is authoritative");
        assert!(chosen.dns.is_empty());
    }

    #[test]
    fn late_iradio_address_may_appear_but_withdrawn_identity_cannot_be_reused() {
        let waiting = CellDiscovery::IRadio { matched: false };
        let found = CellDiscovery::IRadio { matched: true };
        let mut bearer = Some(iradio_fixture());
        forget_withdrawn_iradio(&mut bearer, waiting, waiting);
        assert!(bearer.is_some(), "an early notification is held until the link gets its address");
        forget_withdrawn_iradio(&mut bearer, found, waiting);
        assert!(bearer.is_none(), "a later call needs its own notification, even with the same address");
    }

    #[test]
    fn failed_iradio_start_falls_back_only_before_ownership() {
        let mut owner = CellOwner::IRadio;
        assert!(owner.select_legacy_after_iradio_start_failure(false));
        assert_eq!(owner, CellOwner::Legacy);

        let mut working = CellOwner::IRadio;
        assert!(!working.select_legacy_after_iradio_start_failure(true));
        assert_eq!(working, CellOwner::IRadio);

        let mut native = CellOwner::NativePdn;
        assert!(!native.select_legacy_after_iradio_start_failure(false));
        assert_eq!(native, CellOwner::NativePdn);
    }

    #[test]
    fn invalid_v4_commands_are_rejected_without_running_ip() {
        assert!(checked_v4_plan_op(&[]).is_none());
        assert!(checked_v4_plan_op(&["-4".into(), "route".into()]).is_none());
        assert!(checked_v4_plan_op(&["-4".into(), "route".into(), "flush".into()]).is_none());
        assert!(checked_v4_plan_op(&["-4".into(), "route".into(), "replace".into(), "table".into(), "208".into()])
            .is_none());
        assert!(
            checked_v4_plan_op(&["-4".into(), "route".into(), "flush".into(), "table".into(), "main".into()]).is_none()
        );
        assert!(!run_v4_plan_op(&[]));
        assert!(!run_v4_plan_op(&["-4".into(), "route".into()]));
    }

    #[test]
    fn native_pdn_ignores_iradio_event_and_iradio_awaits_explicit_bearer() {
        let b = iradio_fixture();
        let missing = std::env::temp_dir().join(format!("oneios-iradio-missing-{}-{}", std::process::id(), line!()));
        let path = missing.to_str().unwrap();
        assert_eq!(
            session_cellular_link(path, CellOwner::NativePdn, false, Some(&b)),
            (None, CellDiscovery::AwaitingPdn)
        );
        assert_eq!(
            session_cellular_link(path, CellOwner::IRadio, false, None),
            (None, CellDiscovery::IRadio { matched: false })
        );
    }

    #[test]
    fn cell_notifier_queues_one_replan_and_is_inert_after_the_stop() {
        // Report 68: the uplink started with cell=[down]; the IRadio link's bearer must reach the worker afterwards.
        let ctl = Arc::new(Ctl::new(LiveWifi::from_link(true, None, false, None, *b"IN")));
        let notifier = CellNotifier(CellNotifyTarget::Wifi(Arc::downgrade(&ctl)));
        let b = iradio_fixture();
        notifier.bearer_changed(b.clone());
        {
            let q = ctl.queue.lock().unwrap();
            assert_eq!(q.len(), 1);
            assert!(matches!(q.front(), Some(Cmd::Cell(link)) if link == &b));
        }
        ctl.stop.store(true, Ordering::Release);
        notifier.bearer_changed(b.clone());
        assert_eq!(ctl.queue.lock().unwrap().len(), 1, "no command after the stop");
        drop(ctl);
        notifier.bearer_changed(b.clone()); // the control is gone: nothing, no panic
    }

    #[test]
    fn automatic_reselection_only_before_auth_and_inside_the_first_join_deadline() {
        use onebridges::wifi::proto::{OW_JOIN_AUTH, OW_JOIN_NO_NETWORK};
        let ctl = Arc::new(Ctl::new(LiveWifi::from_link(true, None, false, None, *b"IN")));
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut worker = Worker {
            ctl: ctl.clone(),
            radio: Box::new(FakeRadio {
                log: log.clone(),
                sink: SupSink::new(),
                scan: Vec::new(),
                selection: 0,
                address_ready: None,
            }),
            pending: None,
            reuse_done_at: None,
            next_sample: None,
            signal_sent: None,
        };
        worker.store_scan(dual_band(Instant::now()).list, true);
        let req = jreq(b"Home", KEY_PMK, &[1; 32], true);
        let missing = || SupEvent::JoinFailed { status: OW_JOIN_NO_NETWORK, code: 0 };
        worker.join(req.clone());
        assert_eq!(ctl.live_snapshot().bssid, [4; 6]);
        let deadline = worker.pending.as_ref().unwrap().deadline;
        worker.pending.as_mut().unwrap().reselect_at = Some(Instant::now());
        worker.timers();
        assert_eq!(worker.pending.as_ref().unwrap().deadline, deadline);
        assert_eq!(ctl.live_snapshot().bssid, [0; 6]);
        worker.supplicant_event(missing());
        assert!(worker.pending.is_none());
        worker.join(req.clone());
        worker.supplicant_event(SupEvent::JoinFailed { status: OW_JOIN_AUTH, code: 15 });
        assert_eq!(ctl.live_snapshot().assoc_result, ASSOC_BAD_KEY);
        let mut explicit = req.clone();
        explicit.bssid = [2; 6];
        worker.join(explicit);
        worker.supplicant_event(missing());
        assert!(worker.pending.is_none());
        worker.join(req);
        worker.supplicant_event(missing());
        worker.supplicant_event(SupEvent::Joined);
        assert_eq!(ctl.live_snapshot().bssid, [7; 6], "report the actual AP after fallback");
        assert_eq!(ctl.request(-1, CTL_OP_DISCONNECT, &[]).unwrap().0, 0);
        let disconnect = ctl.queue.lock().unwrap().pop_front().unwrap();
        worker.handle(disconnect);
        assert_eq!(ctl.live_snapshot().rssi_dbm, 0);
        let events = log.lock().unwrap();
        assert_eq!(events.iter().filter(|e| e.as_str() == "automatic").count(), 2);
        assert_eq!(events.iter().filter(|e| e.as_str() == "leave").count(), 4);
    }

    #[test]
    fn delayed_dhcp_completes_the_association_without_a_second_join() {
        let ctl = Arc::new(Ctl::new(LiveWifi::from_link(true, None, false, None, *b"IN")));
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut worker = Worker {
            ctl: ctl.clone(),
            radio: Box::new(FakeRadio {
                log: log.clone(),
                sink: SupSink::new(),
                scan: Vec::new(),
                selection: 0,
                address_ready: None,
            }),
            pending: None,
            reuse_done_at: None,
            next_sample: None,
            signal_sent: None,
        };
        let p = Pending {
            ssid: b"Home\xff".to_vec(),
            bssid: [0; 6],
            deadline: Instant::now(),
            reselect_at: None,
            modern: true,
            keyed: true,
        };
        worker.store_scan(vec![ScannedBss { ssid: p.ssid.clone(), bssid: [7; 6], ..ScannedBss::default() }], true);
        worker.joined(&p, [0; 6], 0);
        assert!(ctl.live_snapshot().ipv4.is_none());
        let link = worker.radio.configure(&p.ssid, None, &ctl.lease_wait).unwrap();
        worker.update_address(Some(&link));
        let live = ctl.live_snapshot();
        assert_eq!((live.link, live.keyed, live.bssid, live.freq_mhz), (LINK_UP, true, [7; 6], 5180));
        assert_eq!(LiveWifi::decode(&live.encode()).unwrap().ssid, p.ssid);
        assert_eq!(live.ipv4, Some((link.ip, 24)));
        assert_eq!(ctl.scan.lock().unwrap().current.as_ref().unwrap().bssid, [7; 6]);
        worker.update_address(None);
        assert_eq!(ctl.live_snapshot().link, LINK_UP);
        assert!(ctl.live_snapshot().ipv4.is_none());
        // Delayed callbacks and address completion may race the next join.
        worker.supplicant_event(SupEvent::Joined);
        worker.supplicant_event(SupEvent::JoinFailed { status: onebridges::wifi::proto::OW_JOIN_AUTH, code: 15 });
        assert_eq!(ctl.live_snapshot().assoc_result, ASSOC_OK);
        let next = jreq(b"New", KEY_PASSPHRASE, b"test-only", true);
        assert_eq!(ctl.request(-1, CTL_OP_JOIN, &next.encode()).unwrap().0, 0);
        let before = ctl.live_snapshot();
        assert_eq!(before.assoc_result, ASSOC_RUNNING);
        worker.update_address(Some(&link));
        assert_eq!(ctl.live_snapshot(), before);
        assert_eq!(*log.lock().unwrap(), ["configure len=5"]);
    }

    #[test]
    fn power_off_fences_queued_join_and_reused_scan_until_fresh_request() {
        let ctl = Arc::new(Ctl::new(LiveWifi::from_link(true, None, false, None, *b"IN")));
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = SupSink::new();
        sink.forward_to(&ctl);
        let mut worker = Worker {
            ctl: ctl.clone(),
            radio: Box::new(FakeRadio { log: log.clone(), sink, scan: Vec::new(), selection: 0, address_ready: None }),
            pending: None,
            reuse_done_at: None,
            next_sample: None,
            signal_sent: None,
        };
        worker.store_scan(vec![ScannedBss::default()], true);
        let join = jreq(b"Cafe", KEY_NONE, &[], true).encode();
        let next = || ctl.queue.lock().unwrap().pop_front().unwrap();
        // Requests accepted before POWER 0 are fenced, the ones after it
        // are refused even before the worker has reached the power command.
        assert_eq!(ctl.request(-1, CTL_OP_SCAN, &[0]).unwrap().0, 0);
        assert_eq!(ctl.request(-1, CTL_OP_JOIN, &join).unwrap().0, 0);
        assert_eq!(ctl.request(-1, CTL_OP_SET_POWER, &[0]).unwrap().0, 0);
        assert_eq!(ctl.request(-1, CTL_OP_SCAN, &[0]).unwrap().0, -libc::ENETDOWN);
        assert_eq!(ctl.request(-1, CTL_OP_JOIN, &join).unwrap().0, -libc::ENXIO);
        worker.handle(next()); // pre-off scan
        worker.handle(next()); // pre-off join
        worker.handle(next()); // power 0
        let state = ctl.live_snapshot();
        assert_eq!((state.powered, state.link, state.assoc_result), (false, LINK_OFF, ASSOC_FAILED));
        assert!(worker.pending.is_none() && worker.reuse_done_at.is_none());
        assert!(ctl.scan.lock().unwrap().list.is_empty());
        assert_eq!(*log.lock().unwrap(), ["power 0"]);
        let power = |worker: &mut Worker, on| {
            assert_eq!(ctl.request(-1, CTL_OP_SET_POWER, &[on]).unwrap().0, 0);
            worker.handle(next());
        };
        power(&mut worker, 1);
        worker.handle(Cmd::ScanReused); // queued after off-on: must scan afresh
        assert!(worker.reuse_done_at.is_none());
        worker.handle(Cmd::ScanReused);
        assert!(worker.reuse_done_at.is_some());
        power(&mut worker, 0);
        assert!(worker.reuse_done_at.is_none());
        power(&mut worker, 1);
        assert_eq!(ctl.live_snapshot().link, LINK_IDLE);
        assert_eq!(*log.lock().unwrap(), ["power 0", "power 1", "scan 0", "power 0", "power 1"]);
    }

    #[test]
    fn disassociation_cancels_a_pending_join_without_activating_its_late_result() {
        let initial = LiveWifi::from_link(true, None, false, None, *b"IN");
        let ctl = Arc::new(Ctl::new(initial.clone()));
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = SupSink::new();
        sink.forward_to(&ctl);
        let mut worker = Worker {
            ctl: ctl.clone(),
            radio: Box::new(FakeRadio { log: log.clone(), sink, scan: Vec::new(), selection: 0, address_ready: None }),
            pending: None,
            reuse_done_at: None,
            next_sample: None,
            signal_sent: None,
        };
        let next = || ctl.queue.lock().unwrap().pop_front().unwrap();
        let join = jreq(b"Home", KEY_PASSPHRASE, b"test-only", true).encode();
        assert_eq!(ctl.request(-1, CTL_OP_JOIN, &join).unwrap().0, 0);
        worker.handle(next());
        assert!(worker.pending.is_some());
        assert_eq!(ctl.request(-1, CTL_OP_DISCONNECT, &[]).unwrap().0, 0);
        assert_eq!(ctl.live_snapshot(), initial);
        worker.handle(next()); // queued COMPLETED
        assert_eq!(ctl.live_snapshot(), initial);
        worker.handle(next()); // tear down the radio
        assert!(worker.pending.is_none());
        assert_eq!(ctl.live_snapshot(), initial);
        assert_eq!(*log.lock().unwrap(), ["join Home key=9 ies=false", "leave"]);

        // With no radio, a failed power-on has to retract the request.
        worker.radio = Box::new(NoRadio);
        let unavailable = Arc::new(Ctl::new(LiveWifi::from_link(false, None, false, None, *b"IN")));
        worker.ctl = unavailable.clone();
        assert_eq!(unavailable.request(-1, CTL_OP_SET_POWER, &[1]).unwrap().0, 0);
        assert!(unavailable.live_snapshot().powered);
        let power = unavailable.queue.lock().unwrap().pop_front().unwrap();
        worker.handle(power);
        let state = unavailable.live_snapshot();
        assert!(!state.powered && state.link == LINK_OFF && state.ssid.is_empty());
    }

    fn connect_ctl(path: &str) -> OwnedFd {
        let fd = open_sock(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0).unwrap();
        // SAFETY: test-only sockaddr_un connect and a 5 s receive timeout (a missing event fails the test, no hang).
        unsafe {
            let mut addr: libc::sockaddr_un = std::mem::zeroed();
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            for (d, s) in addr.sun_path.iter_mut().zip(path.as_bytes()) {
                *d = *s as libc::c_char;
            }
            assert_eq!(
                libc::connect(
                    fd.as_raw_fd(),
                    (&raw const addr).cast(),
                    std::mem::size_of::<libc::sockaddr_un>() as u32
                ),
                0
            );
            let tv = libc::timeval { tv_sec: 5, tv_usec: 0 };
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast(),
                std::mem::size_of::<libc::timeval>() as u32,
            );
        }
        fd
    }

    fn send_msg(fd: &OwnedFd, op: u16, seq: u32, payload: &[u8]) {
        let mut m = Vec::new();
        put_u16(&mut m, op);
        put_u16(&mut m, 0);
        put_u32(&mut m, seq);
        m.extend_from_slice(payload);
        // SAFETY: test socket send.
        assert_eq!(unsafe { libc::send(fd.as_raw_fd(), m.as_ptr().cast(), m.len(), 0) }, m.len() as isize);
    }

    fn recv_msg(fd: &OwnedFd) -> Vec<u8> {
        let mut buf = vec![0u8; CTL_MAX_MSG];
        // SAFETY: test socket receive (SO_RCVTIMEO bounds it).
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert!(n > 0, "no packet within 5 s: {}", std::io::Error::last_os_error());
        buf.truncate(n as usize);
        buf
    }

    fn call(fd: &OwnedFd, op: u16, payload: &[u8]) -> (i32, Vec<u8>) {
        send_msg(fd, op, u32::from(op) * 3, payload);
        let r = recv_msg(fd);
        assert_eq!((le_u16(&r, 0), le_u32(&r, 4)), (op | CTL_REPLY, u32::from(op) * 3));
        (le_u32(&r, 8) as i32, r[CTL_REPLY_HDR_LEN..].to_vec())
    }

    /// (class, subclass, code, data) of the next event.
    fn next_event(fd: &OwnedFd) -> (u32, u32, u32, Vec<u8>) {
        let m = recv_msg(fd);
        assert_eq!(le_u32(&m, 0) as usize, m.len(), "total_size is the packet");
        assert_eq!(le_u32(&m, 4), KEV_VENDOR_APPLE);
        (le_u32(&m, 8), le_u32(&m, 12), le_u32(&m, 20), m[KEV_MSG_HEADER_SIZE..].to_vec())
    }

    fn codes_until(fd: &OwnedFd, last: (u32, u32)) -> Vec<(u32, u32, u32, Vec<u8>)> {
        let mut out = Vec::new();
        loop {
            let e = next_event(fd);
            let done = (e.0, e.2) == last;
            out.push(e);
            if done {
                return out;
            }
        }
    }

    #[test]
    fn leaving_a_network_interrupts_the_lease_socket_but_not_the_next_selection() {
        use std::os::unix::net::UnixDatagram;
        let (reader, writer) = UnixDatagram::pair().unwrap();
        let fd = reader.as_raw_fd();
        for action in ["leave", "off", "retry", "lost", "died", "stop"] {
            let mut live = LiveWifi::from_link(true, None, false, None, *b"IN");
            live.link = LINK_UP;
            live.assoc_result = ASSOC_OK;
            let ctl = Ctl::new(live);
            let wait = &ctl.lease_wait;
            assert!(wait.fd.is_some());
            wait.arm(7);
            ctl.enqueue(Cmd::Sup(6, SupEvent::Disconnected { code: 3 }));
            assert!(!wait.cancelled(), "the previous AP retired");
            assert!(!wait.readable(fd, Instant::now()).unwrap());
            std::thread::scope(|scope| {
                let (start, ready) = std::sync::mpsc::sync_channel(0);
                let (finish, done) = std::sync::mpsc::channel();
                scope.spawn(move || {
                    start.send(()).unwrap();
                    let result = wait.readable(fd, Instant::now() + Duration::from_secs(6));
                    let _ = finish.send(result);
                });
                ready.recv_timeout(Duration::from_secs(2)).unwrap();
                match action {
                    "leave" => assert_eq!(ctl.request(-1, CTL_OP_DISCONNECT, &[]).unwrap().0, 0),
                    "off" => assert_eq!(ctl.request(-1, CTL_OP_SET_POWER, &[0]).unwrap().0, 0),
                    "retry" => {
                        let join = jreq(b"Home", KEY_PASSPHRASE, b"test-only", true);
                        assert_eq!(ctl.request(-1, CTL_OP_JOIN, &join.encode()).unwrap().0, 0);
                    }
                    "lost" => ctl.enqueue(Cmd::Sup(7, SupEvent::Disconnected { code: 3 })),
                    "died" => ctl.enqueue(Cmd::Sup(7, SupEvent::Died)),
                    "stop" => ctl.stop_worker(),
                    _ => unreachable!(),
                }
                let error = done.recv_timeout(Duration::from_secs(2)).unwrap().unwrap_err();
                assert_eq!(error.raw_os_error(), Some(libc::ECANCELED), "{action}");
            });
            // A packet already readable at cancellation must not win the race.
            writer.send(b"reply").unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            assert_eq!(wait.readable(fd, deadline).unwrap_err().raw_os_error(), Some(libc::ECANCELED));
            wait.arm(8);
            assert!(wait.readable(fd, deadline).unwrap());
            let mut data = [0; 5];
            assert_eq!(reader.recv(&mut data).unwrap(), 5);
            assert_eq!(&data, b"reply");
        }
    }

    #[test]
    fn radio_loss_queued_at_lease_completion_cannot_publish_an_address() {
        let ctl = Arc::new(Ctl::new(LiveWifi::from_link(true, None, false, None, *b"IN")));
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = SupSink::new();
        sink.forward_to(&ctl);
        let mut worker = Worker {
            ctl: ctl.clone(),
            radio: Box::new(FakeRadio {
                log: log.clone(),
                sink: sink.clone(),
                scan: Vec::new(),
                selection: 5,
                address_ready: None,
            }),
            pending: None,
            reuse_done_at: None,
            next_sample: None,
            signal_sent: None,
        };
        let next = || ctl.queue.lock().unwrap().pop_front().unwrap();
        let wait = &ctl.lease_wait;
        for event in [SupEvent::Disconnected { code: 3 }, SupEvent::Died] {
            wait.arm(5);
            ctl.with_live(|l| {
                l.link = LINK_UP;
                l.assoc_result = ASSOC_OK;
                l.ssid = b"Home".to_vec();
            });
            let link = worker.radio.configure(b"Home", None, wait).unwrap();
            sink.push(5, event);
            worker.update_address(Some(&link));
            assert_eq!(ctl.live_snapshot().ipv4, None);
            worker.handle(next());
            let live = ctl.live_snapshot();
            assert!(live.link == LINK_IDLE && live.assoc_result == 0 && live.ssid.is_empty());
        }
        assert_eq!(*log.lock().unwrap(), ["configure len=4", "lost", "configure len=4", "lost"]);
    }

    #[test]
    fn control_center_disconnect_is_visible_to_settings_before_dhcp_returns() {
        let dir = std::env::temp_dir().join(format!("oneios-wifictl-{}-{}", std::process::id(), line!()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(CTL_SOCK_NAME).to_string_lossy().into_owned();
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = SupSink::new();
        let (release, blocked) = std::sync::mpsc::channel();
        let radio = Box::new(FakeRadio {
            log: log.clone(),
            sink: sink.clone(),
            scan: dual_band(Instant::now()).list,
            selection: 0,
            address_ready: Some(blocked),
        });
        let initial = LiveWifi::from_link(true, None, false, Some([2; 6]), *b"IN");
        let control = WifiControl::start(&path, radio, initial.clone(), Vec::new()).map_err(|(e, _)| e).unwrap();
        sink.forward_to(&control.ctl);
        let center = connect_ctl(&path);
        let settings = connect_ctl(&path);
        let events = connect_ctl(&path);
        send_msg(&events, CTL_OP_FILTER, 0, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(call(&events, CTL_OP_GET_STATE, &[]).0, 0);
        let state = |fd| LiveWifi::decode(&call(fd, CTL_OP_GET_STATE, &[]).1).unwrap();
        let current = || le_u32(&call(&settings, CTL_OP_CURRENT_BSS, &[]).1, 4);
        assert_eq!(call(&settings, CTL_OP_SCAN, &[0]).0, 0);
        assert_eq!(next_event(&events).2, APPLE80211_M_SCAN_DONE);
        let initial = LiveWifi { scan_gen: state(&settings).scan_gen, ..initial };
        let mut join = jreq(b"Home", KEY_PASSPHRASE, b"test-only", true);
        join.bssid = [2; 6];
        assert_eq!(call(&settings, CTL_OP_JOIN, &join.encode()).0, 0);
        codes_until(&events, (KEV_IEEE80211_CLASS, APPLE80211_M_RSSI_CHANGED));
        assert_eq!(state(&settings).link, LINK_UP);
        assert_eq!(current(), 1);

        // DHCP holds the worker. The first tap must clear just the current
        // network before a second client reads it, without a power change.
        assert_eq!(call(&center, CTL_OP_DISCONNECT, &[]).0, 0);
        let observed = state(&settings);
        assert_eq!(observed, initial);
        assert_eq!(current(), 0);
        assert_eq!(le_u32(&call(&settings, CTL_OP_GET_SCAN, &[0; 4]).1, 4), 3);
        let down = codes_until(&events, (KEV_IEEE80211_CLASS, APPLE80211_M_LINK_CHANGED));
        assert_eq!(
            down.iter().map(|e| (e.0, e.2)).collect::<Vec<_>>(),
            [
                (6, APPLE80211_M_SSID_CHANGED),
                (6, APPLE80211_M_BSSID_CHANGED),
                (1, KEV_DL_LINK_OFF),
                (6, APPLE80211_M_LINK_CHANGED),
            ]
        );
        assert_eq!(down.last().unwrap().3[16], 1);
        assert_eq!(call(&center, CTL_OP_DISCONNECT, &[]).0, 0);
        // A true Settings power toggle clears discovery. Both edges are
        // visible on the other socket before the old lease can arrive.
        assert_eq!(call(&settings, CTL_OP_SET_POWER, &[0]).0, 0);
        assert_eq!(next_event(&events).2, APPLE80211_M_POWER_CHANGED);
        let off = state(&center);
        assert!(!off.powered && off.link == LINK_OFF);
        assert_eq!(off.power_cycle, 1);
        assert_eq!(call(&settings, CTL_OP_SET_POWER, &[0]).0, 0);
        assert_eq!(le_u32(&call(&settings, CTL_OP_GET_SCAN, &[0; 4]).1, 4), 0);
        assert_eq!(call(&settings, CTL_OP_SET_POWER, &[1]).0, 0);
        assert_eq!(next_event(&events).2, APPLE80211_M_POWER_CHANGED);
        let on = state(&center);
        assert!(on.powered && on.link == LINK_IDLE && on.ssid.is_empty());
        assert_eq!(on.power_cycle, 1);
        assert_eq!(call(&center, CTL_OP_JOIN, &join.encode()).0, 0);
        release.send(()).unwrap();
        // No old address notification, duplicate disconnect, or failed
        // association from the previous selection can precede the retry.
        let up = next_event(&events);
        assert_eq!((up.0, up.2), (KEV_NETWORK_CLASS, KEV_DL_LINK_ON));
        codes_until(&events, (KEV_NETWORK_CLASS, KEV_INET_NEW_ADDR));
        let connected = state(&settings);
        assert!(connected.link == LINK_UP && connected.keyed && connected.ipv4.is_some());
        assert_eq!(connected, state(&center));
        assert_eq!(call(&center, CTL_OP_DISCONNECT, &[]).0, 0);
        let after = state(&settings);
        assert_eq!(after, LiveWifi { scan_gen: after.scan_gen, power_cycle: 1, ..initial });
        let down = codes_until(&events, (KEV_IEEE80211_CLASS, APPLE80211_M_LINK_CHANGED));
        assert_eq!(down.iter().filter(|e| (e.0, e.1, e.2) == (1, 1, KEV_INET_ADDR_DELETED)).count(), 1);
        control.stop().teardown();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn control_socket_serves_state_power_scan_join_leave_and_kernel_events() {
        let dir = std::env::temp_dir().join(format!("oneios-wifictl-{}-{}", std::process::id(), line!()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(CTL_SOCK_NAME).to_string_lossy().into_owned();
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = SupSink::new();
        let bss = |ssid: &str, b: u8, ies: Vec<u8>| ScannedBss {
            ssid: ssid.into(),
            bssid: [b; 6],
            rssi_dbm: -40,
            freq_mhz: 5180,
            ies,
            beacon_interval: 100,
            capability: 0x11,
            ..ScannedBss::default()
        };
        let scan = vec![
            bss("Home", 1, vec![0, 4, b'H', b'o', b'm', b'e']),
            bss("Cafe", 2, vec![0, 4, b'C', b'a', b'f', b'e']),
        ];
        let (release_address, address_ready) = std::sync::mpsc::channel();
        let radio = Box::new(FakeRadio {
            log: log.clone(),
            sink: sink.clone(),
            scan: scan.clone(),
            selection: 0,
            address_ready: Some(address_ready),
        });
        // Clean unassociated handoff: powered ON, LINK_IDLE, no inherited Android SSID or IPv4.
        let initial = LiveWifi::from_link(true, None, false, Some([2; 6]), *b"IN");
        let control = WifiControl::start(&path, radio, initial, Vec::new()).map_err(|(e, _)| e).unwrap();
        sink.forward_to(&control.ctl);

        let cmd = connect_ctl(&path);
        let all = connect_ctl(&path); // every Apple event
        let wifi = connect_ctl(&path); // IEEE 802.11 class only
        let none = connect_ctl(&path); // subscribed, never filtered: takes nothing (XNU)
        send_msg(&all, CTL_OP_FILTER, 0, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        send_msg(&wifi, CTL_OP_FILTER, 0, &[1, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0]);
        send_msg(&none, CTL_OP_SUBSCRIBE, 0, &[]);
        // Subscribe/filter takes no reply. A reply on each listener socket proves its preceding request ran
        // before the command socket can start the scan; sending on different sockets does not order the server.
        for listener in [&all, &wifi, &none] {
            assert_eq!(call(listener, CTL_OP_GET_STATE, &[]).0, 0);
        }

        // GET_STATE: clean unassociated handoff to iOS (no Android network inherited).
        let (rc, st) = call(&cmd, CTL_OP_GET_STATE, &[]);
        let st = LiveWifi::decode(&st).unwrap();
        assert_eq!((rc, st.powered, st.link, st.assoc_result), (0, true, LINK_IDLE, 0));
        assert_eq!((st.ssid.as_slice(), st.ipv4, st.country), (&b""[..], None, *b"IN"));
        assert_eq!(le_u32(&call(&cmd, CTL_OP_GET_SCAN, &0u32.to_le_bytes()).1, 4), 0);

        // SCAN: a radio scan and SCAN_DONE; a second request within 8 s reuses it (no radio scan, SCAN_DONE again).
        assert_eq!(call(&cmd, CTL_OP_SCAN, &[0; 33]).0, 0);
        assert_eq!(next_event(&wifi).2, APPLE80211_M_SCAN_DONE);
        assert_eq!(next_event(&all).2, APPLE80211_M_SCAN_DONE);
        let (rc, page) = call(&cmd, CTL_OP_GET_SCAN, &0u32.to_le_bytes());
        assert_eq!((rc, le_u32(&page, 4), le_u32(&page, 12)), (0, 2, 2));
        assert_eq!(&page[16 + 7..16 + 11], b"Home");
        assert_eq!(call(&cmd, CTL_OP_SCAN, &[0; 33]).0, 0);
        assert_eq!(next_event(&wifi).2, APPLE80211_M_SCAN_DONE);
        assert_eq!(next_event(&all).2, APPLE80211_M_SCAN_DONE);
        assert_eq!(log.lock().unwrap().iter().filter(|l| l.starts_with("scan")).count(), 1);
        let (rc, reused) = call(&cmd, CTL_OP_GET_SCAN, &0u32.to_le_bytes());
        assert_eq!(rc, 0);
        assert_ne!(le_u32(&reused, 0), le_u32(&page, 0));
        assert!(
            le_u32(&reused, 16 + 49) >= le_u32(&page, 16 + 49) + SCAN_REUSE_DELAY.as_millis() as u32,
            "GET_SCAN must include at least the reuse delay in the BSS age"
        );

        // The supplicant has finished, but DHCP is still blocked. Settings must
        // receive the association even when no address is ready yet.
        let mut join = jreq(b"Cafe", KEY_NONE, &[], true);
        join.bssid = [2; 6];
        assert_eq!(call(&cmd, CTL_OP_JOIN, &join.encode()).0, 0);
        let ev = codes_until(&all, (KEV_IEEE80211_CLASS, APPLE80211_M_RSSI_CHANGED));
        let order: Vec<(u32, u32)> = ev.iter().map(|e| (e.0, e.2)).collect();
        assert_eq!(
            order,
            vec![
                (1, KEV_DL_LINK_ON),
                (6, APPLE80211_M_ASSOC_DONE),
                (6, APPLE80211_M_SSID_CHANGED),
                (6, APPLE80211_M_BSSID_CHANGED),
                (6, APPLE80211_M_LINK_CHANGED),
                (6, APPLE80211_M_RSSI_CHANGED),
            ]
        );
        assert_eq!(ev[1].3.len(), 16 + ASSOC_EVENT27_SIZE);
        assert_eq!(le_u32(&ev[1].3, 16 + 0x214), u32::from(ASSOC_OK));
        assert_eq!(ev[1].3[16..22], [2; 6]);
        assert_eq!(ev[4].3[16], 0, "LINK_CHANGED up");
        assert_eq!(ev[5].3.len(), 16 + LQM_SIZE);
        assert_eq!(le_u32(&ev[5].3, 16 + 4) as i32, -40);
        let before = LiveWifi::decode(&call(&cmd, CTL_OP_GET_STATE, &[]).1).unwrap();
        assert_eq!((before.link, before.assoc_result, before.bssid), (LINK_UP, ASSOC_OK, [2; 6]));
        assert_eq!(before.freq_mhz, 5180);
        assert!(before.ipv4.is_none() && before.gateway.is_none() && before.dns.is_empty());
        assert_eq!(le_u32(&call(&cmd, CTL_OP_CURRENT_BSS, &[]).1, 4), 1);
        release_address.send(()).unwrap();
        let address = next_event(&all);
        assert_eq!((address.0, address.1, address.2), (KEV_NETWORK_CLASS, KEV_INET_SUBCLASS, KEV_INET_NEW_ADDR));
        assert_eq!(address.3[24..28], [192, 168, 7, 20]);
        let (_, st) = call(&cmd, CTL_OP_GET_STATE, &[]);
        let st = LiveWifi::decode(&st).unwrap();
        assert_eq!((st.link, st.assoc_result, st.ssid.as_slice()), (LINK_UP, ASSOC_OK, &b"Cafe"[..]));
        assert_eq!((st.ipv4, st.tx_rate_mbps, st.freq_mhz), (Some((Ipv4Addr::new(192, 168, 7, 20), 24)), 1200, 5180));
        assert_eq!(st.gateway, Some(Ipv4Addr::new(192, 168, 7, 1)));
        assert_eq!(st.dns, vec![Ipv4Addr::new(192, 168, 7, 1)]);
        assert_eq!(
            codes_until(&wifi, (KEV_IEEE80211_CLASS, APPLE80211_M_RSSI_CHANGED))
                .iter()
                .map(|e| e.2)
                .collect::<Vec<_>>(),
            vec![9, 2, 3, 4, 39]
        );
        assert!(log.lock().unwrap().iter().any(|l| l == "join Cafe key=0 ies=true"), "{:?}", log.lock().unwrap());

        // Clearing scan results cannot change the associated AP's advertised security.
        assert_eq!(call(&cmd, CTL_OP_SCAN_CLEAR, &[]).0, 0);
        assert_eq!(le_u32(&call(&cmd, CTL_OP_GET_SCAN, &[0; 4]).1, 4), 0);
        let current = call(&cmd, CTL_OP_CURRENT_BSS, &[]).1;
        assert_eq!(le_u32(&current, 4), 1);
        assert_eq!(&current[16..22], &[2; 6]);
        assert_eq!(&current[16 + CTL_SCAN_ENTRY_FIXED..], &scan[1].ies);

        // DISCONNECT: the leave's events in the driver's order.
        assert_eq!(call(&cmd, CTL_OP_DISCONNECT, &[]).0, 0);
        let ev = codes_until(&all, (KEV_IEEE80211_CLASS, APPLE80211_M_LINK_CHANGED));
        assert_eq!(le_u32(&call(&cmd, CTL_OP_CURRENT_BSS, &[]).1, 4), 0);
        let order: Vec<(u32, u32, u32)> = ev.iter().map(|e| (e.0, e.1, e.2)).collect();
        assert_eq!(
            order,
            vec![
                (6, 1, APPLE80211_M_SSID_CHANGED),
                (6, 1, APPLE80211_M_BSSID_CHANGED),
                (1, 2, KEV_DL_LINK_OFF),
                (1, 1, KEV_INET_ADDR_DELETED),
                (6, 1, APPLE80211_M_LINK_CHANGED),
            ]
        );
        assert_eq!(&ev[2].3[8..10], b"en", "net_event_data of en0");
        assert_eq!(&ev[3].3[24..28], &[192, 168, 7, 20]);
        assert_eq!((&ev[4].3[..3], ev[4].3[16]), (&b"en0"[..], 1), "LINK_CHANGED down");
        let w: Vec<u32> =
            codes_until(&wifi, (KEV_IEEE80211_CLASS, APPLE80211_M_LINK_CHANGED)).iter().map(|e| e.2).collect();
        assert_eq!(w, vec![2, 3, 4]);
        let (_, st) = call(&cmd, CTL_OP_GET_STATE, &[]);
        let st = LiveWifi::decode(&st).unwrap();
        assert_eq!((st.link, st.ipv4, st.ssid.len()), (LINK_IDLE, None, 0));

        // A malformed join is refused at once; a wrong password ends in ASSOC_DONE 21 (Settings' "incorrect password").
        let short = jreq(b"Cafe", KEY_PASSPHRASE, b"123", true);
        assert_eq!(call(&cmd, CTL_OP_JOIN, &short.encode()).0, -libc::EINVAL);
        let locked = jreq(b"Locked", KEY_PASSPHRASE, b"wrongpass", true);
        assert_eq!(call(&cmd, CTL_OP_JOIN, &locked.encode()).0, 0);
        let ev = codes_until(&wifi, (KEV_IEEE80211_CLASS, APPLE80211_M_ASSOC_DONE));
        assert_eq!(le_u32(&ev.last().unwrap().3, 16 + 0x214), u32::from(ASSOC_BAD_KEY));
        let (_, st) = call(&cmd, CTL_OP_GET_STATE, &[]);
        assert_eq!(LiveWifi::decode(&st).unwrap().assoc_result, ASSOC_BAD_KEY);

        // SET_POWER 0: POWER_CHANGED once; scans and joins are refused while off.
        assert_eq!(call(&cmd, CTL_OP_SET_POWER, &[0]).0, 0);
        assert_eq!(codes_until(&wifi, (KEV_IEEE80211_CLASS, APPLE80211_M_POWER_CHANGED)).len(), 1);
        let (_, st) = call(&cmd, CTL_OP_GET_STATE, &[]);
        let st = LiveWifi::decode(&st).unwrap();
        assert_eq!((st.powered, st.link), (false, LINK_OFF));
        assert_eq!(call(&cmd, CTL_OP_SCAN, &[0; 33]).0, -libc::ENETDOWN);
        assert_eq!(call(&cmd, CTL_OP_JOIN, &join.encode()).0, -libc::ENXIO);
        assert_eq!(next_event(&wifi).2, APPLE80211_M_ASSOC_DONE, "a refused join still ends iOS's wait");
        // A second power-off changes nothing and says nothing; power-on stays LINK_IDLE (iOS decides what to join).
        assert_eq!(call(&cmd, CTL_OP_SET_POWER, &[0]).0, 0);
        assert_eq!(call(&cmd, CTL_OP_SET_POWER, &[1]).0, 0);
        assert_eq!(next_event(&wifi).2, APPLE80211_M_POWER_CHANGED);
        let (_, st) = call(&cmd, CTL_OP_GET_STATE, &[]);
        let st = LiveWifi::decode(&st).unwrap();
        assert_eq!((st.powered, st.link, st.ssid.as_slice()), (true, LINK_IDLE, &b""[..]));
        assert_eq!(
            log.lock().unwrap().iter().filter(|l| l.starts_with("join ")).count(),
            2,
            "power on must never auto-join any Android network"
        );

        // SCAN_CLEAR empties the list.
        assert_eq!(call(&cmd, CTL_OP_SCAN_CLEAR, &[]).0, 0);
        assert_eq!(le_u32(&call(&cmd, CTL_OP_GET_SCAN, &0u32.to_le_bytes()).1, 4), 0);
        assert_eq!(call(&cmd, 999, &[]).0, -libc::EOPNOTSUPP);

        // The unfiltered subscriber never got anything.
        let mut b = [0u8; 64];
        // SAFETY: test socket non-blocking receive.
        let n = unsafe { libc::recv(none.as_raw_fd(), b.as_mut_ptr().cast(), b.len(), libc::MSG_DONTWAIT) };
        assert!(n < 0, "a subscriber without a filter takes no event (XNU's kev_attach)");

        let mut radio = control.stop();
        assert!(!Path::new(&path).exists(), "the socket is removed at the stop");
        radio.teardown();
        assert_eq!(log.lock().unwrap().last().map(String::as_str), Some("teardown"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn joined_scan_policy_honors_wifi_joined_scan_switch_and_flags() {
        use onebridges::switches::JoinedScan;

        assert_eq!(scan_reuse_window(true, JoinedScan::Cache), JOINED_SCAN_REUSE);
        assert_eq!(scan_reuse_window(true, JoinedScan::Low), SCAN_REUSE);
        assert_eq!(scan_reuse_window(true, JoinedScan::Plain), SCAN_REUSE);
        assert_eq!(scan_reuse_window(false, JoinedScan::Cache), SCAN_REUSE);
        assert_eq!(scan_reuse_window(false, JoinedScan::Low), SCAN_REUSE);
        assert_eq!(scan_reuse_window(false, JoinedScan::Plain), SCAN_REUSE);

        assert_eq!(joined_scan_flags(true, JoinedScan::Cache), &JOINED_SCAN_FLAGS);
        assert_eq!(joined_scan_flags(true, JoinedScan::Low), &JOINED_SCAN_FLAGS);
        assert_eq!(joined_scan_flags(true, JoinedScan::Plain), &[0]);
        assert_eq!(joined_scan_flags(false, JoinedScan::Cache), &[0]);
        assert_eq!(joined_scan_flags(false, JoinedScan::Low), &[0]);

        let now = Instant::now();
        let cache = ScanCache { stored_at: Some(now), good_until: Some(now + SCAN_REUSE), ..Default::default() };
        let after_short = now + SCAN_REUSE + Duration::from_secs(10);
        assert!(cache.can_reuse(after_short, true, JoinedScan::Cache));
        assert!(!cache.can_reuse(after_short, true, JoinedScan::Low));
        assert!(!cache.can_reuse(after_short, true, JoinedScan::Plain));
        assert!(!cache.can_reuse(after_short, false, JoinedScan::Cache));
        assert!(!cache.can_reuse(now + JOINED_SCAN_REUSE, true, JoinedScan::Cache));

        let directed = ScanCache { directed: Some(b"Hidden".to_vec()), ..cache };
        assert!(!directed.can_reuse(now + Duration::from_secs(1), true, JoinedScan::Cache));
    }

    #[test]
    fn joined_wildcard_scan_reuses_cache_beyond_8s_until_directed_or_disconnected() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let scan = vec![ScannedBss {
            bssid: [2; 6],
            ssid: b"Home".to_vec(),
            rssi_dbm: -35,
            freq_mhz: 5220,
            beacon_interval: 100,
            capability: 0x0411,
            age_ms: 0,
            ies: vec![0, 4, b'H', b'o', b'm', b'e'],
        }];
        let ctl = Arc::new(Ctl::new(LiveWifi::from_link(true, None, false, None, *b"US")));
        let sink = SupSink::new();
        sink.forward_to(&ctl);
        let mut worker = Worker {
            ctl: ctl.clone(),
            radio: Box::new(FakeRadio { log: log.clone(), sink, scan, selection: 0, address_ready: None }),
            pending: None,
            reuse_done_at: None,
            next_sample: None,
            signal_sent: None,
        };

        // Initial scan populates cache, then simulate association (LINK_UP) and age cache past 8 s (SCAN_REUSE).
        worker.scan();
        assert_eq!(log.lock().unwrap().iter().filter(|l| l.starts_with("scan ")).count(), 1);
        ctl.with_live(|l| l.link = LINK_UP);
        {
            let mut cache = ctl.scan.lock().unwrap();
            let older = Instant::now() - Duration::from_secs(30);
            cache.stored_at = Some(older);
            cache.good_until = Some(older + SCAN_REUSE);
        }

        // Wildcard scan while joined reuses cache (no second radio scan).
        assert_eq!(ctl.request(0, CTL_OP_SCAN, &[0; 33]), Some((0, Vec::new())));
        let cmd = ctl.queue.lock().unwrap().pop_front();
        assert!(matches!(cmd, Some(Cmd::ScanReused)));
        worker.handle(Cmd::ScanReused);
        assert!(worker.reuse_done_at.is_some());
        worker.reuse_done_at = Some(Instant::now() - Duration::from_millis(1));
        worker.timers();
        assert_eq!(log.lock().unwrap().iter().filter(|l| l.starts_with("scan ")).count(), 1);

        // Directed SSID scan still triggers a real scan with joined=1.
        let mut directed_req = vec![0u8; 33];
        directed_req[0] = 4;
        directed_req[1..5].copy_from_slice(b"Cafe");
        assert_eq!(ctl.request(0, CTL_OP_SCAN, &directed_req), Some((0, Vec::new())));
        let cmd = ctl.queue.lock().unwrap().pop_front();
        assert!(matches!(cmd, Some(Cmd::Scan)));
        worker.handle(Cmd::Scan);
        assert_eq!(log.lock().unwrap().last().map(String::as_str), Some("scan 4 joined"));

        // After disconnect (LINK_IDLE), a 30 s old scan is no longer reused and triggers a real scan with joined=0.
        ctl.with_live(|l| l.link = LINK_IDLE);
        {
            let mut cache = ctl.scan.lock().unwrap();
            let older = Instant::now() - Duration::from_secs(30);
            cache.stored_at = Some(older);
            cache.good_until = Some(older + SCAN_REUSE);
        }
        assert_eq!(ctl.request(0, CTL_OP_SCAN, &[0; 33]), Some((0, Vec::new())));
        let cmd = ctl.queue.lock().unwrap().pop_front();
        assert!(matches!(cmd, Some(Cmd::Scan)));
        worker.handle(Cmd::Scan);
        assert_eq!(log.lock().unwrap().last().map(String::as_str), Some("scan 0"));
    }
}
