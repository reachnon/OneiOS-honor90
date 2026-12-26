// SPDX-License-Identifier: MIT
//! The host's own mobile-data bearer for an exclusive iKernel Takeover (`docs/cellular.md` section 4 item 2).
//!
//! With `system_server` and `com.android.phone` stopped nothing on Android asks `rild` for a data call or gives the
//! `rmnet_data*` interface its address: the framework's job. Report 68 (SM-S942W, `m1q`) showed exactly that: the SIM
//! ready and registered (`data home, LTE-CA`) but `data calls 0` and the takeover uplink `cell=[down]`. This module
//! holds the pure decisions (what to ask `rild` for, which `ip` commands give the interface its address and which take
//! it back), so they are host-tested; `runtime/xnuhost/src/ikernel_host/cell_link.rs` runs them.

use crate::client::RadioSlotState;
use crate::iradio::{AccessNetwork, AppState, CardState, DataCallActive, RadioTech, RegState, SetupDataCallResult};
use std::net::Ipv4Addr;

/// What the session does about mobile data on this slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataCallPlan {
    /// `rild` already has an active call (Android's survived the stop): give its interface the address.
    Active(SetupDataCallResult),
    /// Ask `rild` for a default (internet) call on this access network.
    Setup(AccessNetwork),
    /// Nothing to do, and why (a lasting log line).
    Skip(&'static str),
}

/// The access network `setupDataCall` names for the registered data RAT; None for one with no 3GPP data.
pub fn access_network(rat: RadioTech) -> Option<AccessNetwork> {
    match rat {
        RadioTech::Gprs | RadioTech::Edge | RadioTech::Gsm => Some(AccessNetwork::Geran),
        RadioTech::Umts
        | RadioTech::Hsdpa
        | RadioTech::Hsupa
        | RadioTech::Hspa
        | RadioTech::Hspap
        | RadioTech::TdScdma => Some(AccessNetwork::Utran),
        RadioTech::Lte | RadioTech::LteCa => Some(AccessNetwork::Eutran),
        RadioTech::Nr => Some(AccessNetwork::Ngran),
        RadioTech::Iwlan | RadioTech::Unknown | RadioTech::Other(_) => None,
    }
}

/// Decides from the slot's state read at the session start. Roaming is left alone: data roaming is One UI's setting,
/// which the session cannot read with the framework stopped, so it never turns it on behind the user's back.
pub fn plan(state: &RadioSlotState) -> DataCallPlan {
    if let Some(dc) = state.data_calls.iter().find(|d| d.active == DataCallActive::Active) {
        return DataCallPlan::Active(dc.clone());
    }
    let Some(card) = &state.card else { return DataCallPlan::Skip("the SIM's state was not read") };
    if card.card_state != CardState::Present {
        return DataCallPlan::Skip("no SIM card present");
    }
    if card.primary_app().map(|a| a.app_state) != Some(AppState::Ready) {
        return DataCallPlan::Skip("the SIM is not ready (locked or still starting)");
    }
    let Some(reg) = &state.data_reg else { return DataCallPlan::Skip("the data registration was not read") };
    match reg.reg_state {
        RegState::RegHome => {}
        RegState::RegRoaming => return DataCallPlan::Skip("roaming: data roaming is One UI's choice, not set up"),
        _ => return DataCallPlan::Skip("not registered for data"),
    }
    match access_network(reg.rat) {
        Some(an) => DataCallPlan::Setup(an),
        None => DataCallPlan::Skip("the data RAT has no 3GPP access network"),
    }
}

/// The host side of an active call: the interface, its IPv4 address, the bearer's resolvers and MTU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostLink {
    pub ifname: String,
    pub ipv4: Ipv4Addr,
    pub prefix: u8,
    pub dns: Vec<Ipv4Addr>,
    pub mtu: Option<u32>,
}

/// A name `ip` may be given: the kernel's limit (15 bytes) and a cellular data interface only.
fn valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && crate::uplink::kind_of(name, None) == crate::uplink::Kind::Cellular
}

/// `a.b.c.d/len` or a bare `a.b.c.d` (a host address, /32).
fn parse_v4(text: &str) -> Option<(Ipv4Addr, u8)> {
    let (addr, prefix) = match text.trim().split_once('/') {
        Some((a, p)) => (a, p.parse::<u8>().ok().filter(|p| (1..=32).contains(p))?),
        None => (text.trim(), 32),
    };
    let ip = addr.parse::<Ipv4Addr>().ok()?;
    (!ip.is_unspecified() && !ip.is_loopback() && !ip.is_link_local() && !ip.is_multicast()).then_some((ip, prefix))
}

/// The host link of an active call, or why it cannot carry iOS's IPv4 traffic.
pub fn host_link(dc: &SetupDataCallResult) -> Result<HostLink, &'static str> {
    if dc.active != DataCallActive::Active {
        return Err("the call is not active");
    }
    if !valid_ifname(&dc.ifname) {
        return Err("rild named no usable cellular interface");
    }
    let (ipv4, prefix) = dc
        .addresses
        .iter()
        .find_map(|a| parse_v4(&a.address))
        .ok_or("no IPv4 address on the bearer (IPv6-only: CLAT needs the stopped framework)")?;
    let dns =
        dc.dnses.iter().filter_map(|d| d.trim().parse::<Ipv4Addr>().ok()).filter(|d| !d.is_unspecified()).collect();
    let mtu = u32::try_from(dc.mtu_v4).ok().filter(|m| (576..=9000).contains(m));
    Ok(HostLink { ifname: dc.ifname.clone(), ipv4, prefix, dns, mtu })
}

/// The `ip` argument lists that raise the interface and give it the bearer's address (the address last: its success
/// says the session owns it and must take it back).
pub fn link_up_commands(link: &HostLink) -> Vec<Vec<String>> {
    let mut up = vec!["link".to_owned(), "set".into(), "dev".into(), link.ifname.clone(), "up".into()];
    if let Some(mtu) = link.mtu {
        up.extend(["mtu".to_owned(), mtu.to_string()]);
    }
    let addr = vec![
        "-4".to_owned(),
        "addr".into(),
        "add".into(),
        format!("{}/{}", link.ipv4, link.prefix),
        "dev".into(),
        link.ifname.clone(),
    ];
    vec![up, addr]
}

/// Takes back only the address the session added (the interface's state is `rild`'s after the deactivation).
pub fn link_down_commands(link: &HostLink) -> Vec<Vec<String>> {
    vec![vec![
        "-4".to_owned(),
        "addr".into(),
        "del".into(),
        format!("{}/{}", link.ipv4, link.prefix),
        "dev".into(),
        link.ifname.clone(),
    ]]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iradio::{AppStatus, CardStatus, LinkAddress, PdpProtocolType, RegStateResult};

    /// Report 68's line: `card present, ready; data home, LTE-CA (302720); ... data calls 0`.
    fn report_68() -> RadioSlotState {
        RadioSlotState {
            card: Some(CardStatus {
                card_state: CardState::Present,
                gsm_umts_app_index: 0,
                applications: vec![AppStatus { app_state: AppState::Ready, ..Default::default() }],
                ..Default::default()
            }),
            data_reg: Some(RegStateResult {
                reg_state: RegState::RegHome,
                rat: RadioTech::LteCa,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn call(ifname: &str, addrs: &[&str]) -> SetupDataCallResult {
        SetupDataCallResult {
            cid: 1,
            active: DataCallActive::Active,
            protocol: PdpProtocolType::Ipv4v6,
            ifname: ifname.into(),
            addresses: addrs.iter().map(|a| LinkAddress { address: (*a).into(), ..Default::default() }).collect(),
            dnses: vec!["10.177.0.34".into(), "2001:db8::1".into(), "bogus".into()],
            mtu_v4: 1420,
            ..Default::default()
        }
    }

    #[test]
    fn report_68_registered_lte_ca_with_no_call_sets_up_on_eutran() {
        assert_eq!(plan(&report_68()), DataCallPlan::Setup(AccessNetwork::Eutran));
        let mut st = report_68();
        st.data_reg.as_mut().unwrap().rat = RadioTech::Nr;
        assert_eq!(plan(&st), DataCallPlan::Setup(AccessNetwork::Ngran));
    }

    #[test]
    fn an_active_call_is_used_and_not_set_up_again() {
        let mut st = report_68();
        st.data_calls = vec![call("rmnet_data1", &["10.42.0.5/30"])];
        assert!(matches!(plan(&st), DataCallPlan::Active(dc) if dc.ifname == "rmnet_data1"));
    }

    #[test]
    fn roaming_locked_absent_and_unregistered_are_left_alone() {
        let mut st = report_68();
        st.data_reg.as_mut().unwrap().reg_state = RegState::RegRoaming;
        assert!(matches!(plan(&st), DataCallPlan::Skip(r) if r.starts_with("roaming")));
        let mut st = report_68();
        st.data_reg.as_mut().unwrap().reg_state = RegState::NotRegSearching;
        assert_eq!(plan(&st), DataCallPlan::Skip("not registered for data"));
        let mut st = report_68();
        st.card.as_mut().unwrap().applications[0].app_state = AppState::Pin;
        assert!(matches!(plan(&st), DataCallPlan::Skip(r) if r.contains("not ready")));
        let mut st = report_68();
        st.card.as_mut().unwrap().card_state = CardState::Absent;
        assert_eq!(plan(&st), DataCallPlan::Skip("no SIM card present"));
        assert_eq!(plan(&RadioSlotState::default()), DataCallPlan::Skip("the SIM's state was not read"));
        let mut st = report_68();
        st.data_reg.as_mut().unwrap().rat = RadioTech::Iwlan;
        assert!(matches!(plan(&st), DataCallPlan::Skip(_)));
    }

    #[test]
    fn host_link_takes_the_ipv4_address_resolvers_and_mtu() {
        let link = host_link(&call("rmnet_data0", &["2001:db8::5/64", "10.42.0.5/30"])).unwrap();
        assert_eq!(
            link,
            HostLink {
                ifname: "rmnet_data0".into(),
                ipv4: Ipv4Addr::new(10, 42, 0, 5),
                prefix: 30,
                dns: vec![Ipv4Addr::new(10, 177, 0, 34)],
                mtu: Some(1420),
            }
        );
        assert_eq!(
            link_up_commands(&link),
            vec![
                vec!["link", "set", "dev", "rmnet_data0", "up", "mtu", "1420"],
                vec!["-4", "addr", "add", "10.42.0.5/30", "dev", "rmnet_data0"],
            ]
        );
        assert_eq!(link_down_commands(&link), vec![vec!["-4", "addr", "del", "10.42.0.5/30", "dev", "rmnet_data0"]]);
        // A bare address is a host route.
        assert_eq!(host_link(&call("rmnet_data2", &["100.64.1.2"])).unwrap().prefix, 32);
    }

    #[test]
    fn host_link_refuses_ipv6_only_odd_names_and_inactive_calls() {
        assert!(host_link(&call("rmnet_data0", &["2001:db8::5/64"])).unwrap_err().contains("IPv6-only"));
        assert!(host_link(&call("wlan0", &["10.0.0.2/24"])).is_err());
        assert!(host_link(&call("rmnet_data0 x", &["10.0.0.2/24"])).is_err());
        assert!(host_link(&call("rmnet_data0;reboot", &["10.0.0.2/24"])).is_err());
        assert!(host_link(&call("", &["10.0.0.2/24"])).is_err());
        assert!(host_link(&call("rmnet_data0", &["0.0.0.0/0", "127.0.0.1/8", "169.254.1.1/16"])).is_err());
        let mut dc = call("rmnet_data0", &["10.0.0.2/24"]);
        dc.active = DataCallActive::Dormant;
        assert_eq!(host_link(&dc), Err("the call is not active"));
        dc.active = DataCallActive::Active;
        dc.mtu_v4 = 0;
        assert_eq!(host_link(&dc).unwrap().mtu, None);
    }
}
