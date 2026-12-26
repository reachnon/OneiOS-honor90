// SPDX-License-Identifier: MIT
//! HIDL `android.hardware.wifi.supplicant@1.0..1.4::ISupplicant/default` fallback over `/dev/hwbinder`
//! (used on devices like Honor 90 whose vendor `wpa_supplicant` registers HIDL instead of AIDL).
//!
//! Uses [`crate::hal::binder`] and [`crate::hal::hidl`] directly (no Android library).

use super::proto::*;
use super::supplicant::{
    plan_join, security_parse, Shared, Status, SupEvent, CB_ASSOCIATION_REJECTED, CB_AUTHENTICATION_TIMEOUT,
    CB_DISCONNECTED, CB_STATE_CHANGED, KM_NONE, KM_OWE, KM_SAE, KM_WPA_PSK_SHA256, PC_GCMP_256,
};
use crate::hal::aidl::CallError;
use crate::hal::binder::{self, Binder, Commands, Handler, Incoming, Looper};
use crate::hal::hidl::{self, HidlParcel, HidlReader};
use crate::{br_error, br_info};
use std::ffi::{CStr, CString};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const HIDL_MANAGER: &CStr = c"android.hidl.manager@1.0::IServiceManager";
const HIDL_BASE: &CStr = c"android.hidl.base@1.0::IBase";
const SUP_1_0: &CStr = c"android.hardware.wifi.supplicant@1.0::ISupplicant";
const SUP_1_1: &CStr = c"android.hardware.wifi.supplicant@1.1::ISupplicant";
const SUP_1_2: &CStr = c"android.hardware.wifi.supplicant@1.2::ISupplicant";
const SUP_1_3: &CStr = c"android.hardware.wifi.supplicant@1.3::ISupplicant";
const SUP_1_4: &CStr = c"android.hardware.wifi.supplicant@1.4::ISupplicant";
const IFACE_1_0: &CStr = c"android.hardware.wifi.supplicant@1.0::ISupplicantIface";
const STA_IFACE_1_0: &CStr = c"android.hardware.wifi.supplicant@1.0::ISupplicantStaIface";
const STA_IFACE_1_1: &CStr = c"android.hardware.wifi.supplicant@1.1::ISupplicantStaIface";
const STA_IFACE_1_2: &CStr = c"android.hardware.wifi.supplicant@1.2::ISupplicantStaIface";
const STA_IFACE_1_3: &CStr = c"android.hardware.wifi.supplicant@1.3::ISupplicantStaIface";
const STA_IFACE_1_4: &CStr = c"android.hardware.wifi.supplicant@1.4::ISupplicantStaIface";
const NET_1_0: &CStr = c"android.hardware.wifi.supplicant@1.0::ISupplicantNetwork";
const STA_NET_1_0: &CStr = c"android.hardware.wifi.supplicant@1.0::ISupplicantStaNetwork";
const STA_NET_1_2: &CStr = c"android.hardware.wifi.supplicant@1.2::ISupplicantStaNetwork";
const STA_NET_1_3: &CStr = c"android.hardware.wifi.supplicant@1.3::ISupplicantStaNetwork";
const STA_NET_1_4: &CStr = c"android.hardware.wifi.supplicant@1.4::ISupplicantStaNetwork";
const STA_CB_1_0: &CStr = c"android.hardware.wifi.supplicant@1.0::ISupplicantStaIfaceCallback";
const STA_CB_1_1: &CStr = c"android.hardware.wifi.supplicant@1.1::ISupplicantStaIfaceCallback";
const STA_CB_1_2: &CStr = c"android.hardware.wifi.supplicant@1.2::ISupplicantStaIfaceCallback";
const STA_CB_1_3: &CStr = c"android.hardware.wifi.supplicant@1.3::ISupplicantStaIfaceCallback";
const STA_CB_1_4: &CStr = c"android.hardware.wifi.supplicant@1.4::ISupplicantStaIfaceCallback";
const STA_CB_HONOR_4_0: &CStr = c"vendor.honor.hardware.wifi.supplicant@4.0::ISupplicantStaIfaceCallback";

// Transaction codes from frozen AOSP android.hardware.wifi.supplicant@1.0..1.2 .hal interfaces.
const HWM_GET: u32 = 1; // IServiceManager@1.0::get(fqName, instance)
const H_SUP_GET_INTERFACE: u32 = 1; // ISupplicant@1.0::getInterface(IfaceInfo)
const H_SUP_ADD_INTERFACE: u32 = 9; // ISupplicant@1.1::addInterface(IfaceInfo)
const H_SUP_REMOVE_INTERFACE: u32 = 10; // ISupplicant@1.1::removeInterface(IfaceInfo)

const H_STA_ADD_NETWORK: u32 = 3; // ISupplicantIface@1.0::addNetwork()
const H_STA_REMOVE_NETWORK: u32 = 4; // ISupplicantIface@1.0::removeNetwork(id)
const H_STA_LIST_NETWORKS: u32 = 6; // ISupplicantIface@1.0::listNetworks()
const H_STA_REGISTER_CALLBACK: u32 = 14; // ISupplicantStaIface@1.0::registerCallback(cb)
const H_STA_REGISTER_CALLBACK_1_1: u32 = 42; // ISupplicantStaIface@1.1::registerCallback_1_1(cb)
const H_STA_REGISTER_CALLBACK_1_2: u32 = 43; // ISupplicantStaIface@1.2::registerCallback_1_2(cb)
const H_STA_REGISTER_CALLBACK_1_3: u32 = 50; // ISupplicantStaIface@1.3::registerCallback_1_3(cb)
const H_STA_REGISTER_CALLBACK_1_4: u32 = 58; // ISupplicantStaIface@1.4::registerCallback_1_4(cb)
const H_STA_DISCONNECT: u32 = 17; // ISupplicantStaIface@1.0::disconnect()
const H_STA_GET_MAC_ADDRESS: u32 = 24; // ISupplicantStaIface@1.0::getMacAddress()

const H_NET_GET_ID: u32 = 1; // ISupplicantNetwork@1.0::getId()
const H_NET_SET_SSID: u32 = 5; // ISupplicantStaNetwork@1.0::setSsid(vec<u8>)
const H_NET_SET_BSSID: u32 = 6; // ISupplicantStaNetwork@1.0::setBssid(u8[6])
const H_NET_SET_SCAN_SSID: u32 = 7; // ISupplicantStaNetwork@1.0::setScanSsid(bool)
const H_NET_SET_KEY_MGMT: u32 = 8; // ISupplicantStaNetwork@1.0::setKeyMgmt(u32)
const H_NET_SET_PROTO: u32 = 9; // ISupplicantStaNetwork@1.0::setProto(u32)
const H_NET_SET_GROUP_CIPHER: u32 = 11; // ISupplicantStaNetwork@1.0::setGroupCipher(u32)
const H_NET_SET_PAIRWISE_CIPHER: u32 = 12; // ISupplicantStaNetwork@1.0::setPairwiseCipher(u32)
const H_NET_SET_PSK_PASSPHRASE: u32 = 13; // ISupplicantStaNetwork@1.0::setPskPassphrase(string)
const H_NET_SET_PSK: u32 = 14; // ISupplicantStaNetwork@1.0::setPsk(u8[32])
const H_NET_SET_REQUIRE_PMF: u32 = 17; // ISupplicantStaNetwork@1.0::setRequirePmf(bool)
const H_NET_SELECT: u32 = 66; // ISupplicantStaNetwork@1.0::select()
const H_NET_SET_KEY_MGMT_1_2: u32 = 75; // ISupplicantStaNetwork@1.2::setKeyMgmt_1_2(u32)
const H_NET_SET_PAIRWISE_CIPHER_1_2: u32 = 77; // ISupplicantStaNetwork@1.2::setPairwiseCipher_1_2(u32)
const H_NET_SET_GROUP_CIPHER_1_2: u32 = 79; // ISupplicantStaNetwork@1.2::setGroupCipher_1_2(u32)
const H_NET_SET_SAE_PASSWORD: u32 = 87; // ISupplicantStaNetwork@1.2::setSaePassword(string)
const H_NET_SET_KEY_MGMT_1_3: u32 = 91; // ISupplicantStaNetwork@1.3::setKeyMgmt_1_3(u32)
const H_NET_SET_PROTO_1_3: u32 = 93; // ISupplicantStaNetwork@1.3::setProto_1_3(u32)
const H_NET_SET_GROUP_CIPHER_1_3: u32 = 95; // ISupplicantStaNetwork@1.3::setGroupCipher_1_3(u32)
const H_NET_SET_PAIRWISE_CIPHER_1_3: u32 = 97; // ISupplicantStaNetwork@1.3::setPairwiseCipher_1_3(u32)
const H_NET_SET_GROUP_CIPHER_1_4: u32 = 105; // ISupplicantStaNetwork@1.4::setGroupCipher_1_4(u32)
const H_NET_SET_PAIRWISE_CIPHER_1_4: u32 = 107; // ISupplicantStaNetwork@1.4::setPairwiseCipher_1_4(u32)

// ISupplicantStaIfaceCallback@1.0..1.4 oneway codes
const H_CB_STATE_CHANGED: u32 = 3;
const H_CB_DISCONNECTED: u32 = 8;
const H_CB_ASSOCIATION_REJECTED: u32 = 9;
const H_CB_AUTHENTICATION_TIMEOUT: u32 = 10;
const H_CB_STATE_CHANGED_1_3: u32 = 29;
const H_CB_ASSOCIATION_REJECTED_1_4: u32 = 32;

const HIDL_CALLBACK_OBJECT: u64 = 0x5769_4843; // 'WiHC'
const HIDL_DEATH_COOKIE: u64 = 0x5769_4844; // 'WiHD'

fn hwbinder_path() -> String {
    Binder::path_from_env("ONEIOS_HWBINDER", "/dev/hwbinder")
}

struct HidlHandler {
    shared: Arc<Shared>,
}

fn decode_hidl_callback(code: u32, r: &mut HidlReader<'_>) -> SupEvent {
    let mut e = SupEvent::default();
    match code {
        H_CB_STATE_CHANGED | H_CB_STATE_CHANGED_1_3 => {
            // onStateChanged[_1_3](State newState, Bssid bssid, SupplicantNetworkId id, Ssid ssid[, bool filsHlpSent])
            let state = r.i32();
            let bssid = r.buffer(6);
            let _id = r.i32();
            let _ssid = r.bytes();
            if !r.is_bad() {
                e.kind = CB_STATE_CHANGED;
                e.state = state;
                if let Some(b) = bssid {
                    e.bssid.copy_from_slice(b);
                }
            }
        }
        H_CB_DISCONNECTED => {
            // onDisconnected(Bssid bssid, bool locallyGenerated, ReasonCode reasonCode)
            let _bssid = r.buffer(6);
            let local = r.i32() != 0;
            let reason = (r.i32() & 0xffff) as u32;
            if !r.is_bad() {
                e.kind = CB_DISCONNECTED;
                e.local = local;
                e.code = reason;
            }
        }
        H_CB_ASSOCIATION_REJECTED => {
            // onAssociationRejected(Bssid bssid, StatusCode statusCode, bool timedOut)
            let _bssid = r.buffer(6);
            let status = (r.i32() & 0xffff) as u32;
            let timed_out = r.i32() != 0;
            if !r.is_bad() {
                e.kind = CB_ASSOCIATION_REJECTED;
                e.code = status;
                e.timed_out = timed_out;
            }
        }
        H_CB_ASSOCIATION_REJECTED_1_4 => {
            // onAssociationRejected_1_4(AssociationRejectionData { Ssid(16), Bssid(6), pad(2), StatusCode(4), bool timedOut, ... })
            if let Some(buf) = r.buffer(40) {
                let status = u32::from_ne_bytes([buf[24], buf[25], buf[26], buf[27]]) & 0xffff;
                let timed_out = buf[28] != 0;
                e.kind = CB_ASSOCIATION_REJECTED;
                e.code = status;
                e.timed_out = timed_out;
            }
        }
        H_CB_AUTHENTICATION_TIMEOUT => {
            // onAuthenticationTimeout(Bssid bssid)
            let _bssid = r.buffer(6);
            if !r.is_bad() {
                e.kind = CB_AUTHENTICATION_TIMEOUT;
            }
        }
        _ => {}
    }
    e
}

impl Handler for HidlHandler {
    fn transaction(&self, tr: Incoming<'_>) {
        // Advertise the full @1.0..@1.4 chain plus Honor's @4.0 extension: Honor's patched
        // wpa_supplicant upcasts the callback in StaIface::registerCallback via
        // vendor.honor.hardware.wifi.supplicant@4.0::ISupplicantStaIfaceCallback::castFrom().
        const CHAIN: [&CStr; 7] =
            [STA_CB_HONOR_4_0, STA_CB_1_4, STA_CB_1_3, STA_CB_1_2, STA_CB_1_1, STA_CB_1_0, HIDL_BASE];
        let code = tr.code();
        let (data, offsets) = tr.parts();
        // SAFETY: driver-owned transaction buffers remain mapped until `tr.finish`.
        let mut r = unsafe { HidlReader::new(data, offsets) };
        let mut reply = HidlParcel::new();
        let answer: Result<(), i32> = (|| {
            let token = r.token().ok_or(hidl::UNKNOWN_TRANSACTION)?;
            reply.put_i32(0); // Status::ok()
            match code {
                hidl::INTERFACE_CHAIN => {
                    reply.put_string_vec(&CHAIN);
                    Ok(())
                }
                hidl::INTERFACE_DESCRIPTOR => {
                    reply.put_string(STA_CB_HONOR_4_0);
                    Ok(())
                }
                hidl::GET_HASH_CHAIN => {
                    reply.put_empty_vec();
                    Ok(())
                }
                hidl::GET_DEBUG_INFO => {
                    reply.put_struct(&[u64::from(u32::MAX), 0, 1]);
                    Ok(())
                }
                hidl::PING | hidl::SET_HAL_INSTRUMENTATION | hidl::NOTIFY_SYSPROPS_CHANGED | hidl::DEBUG => Ok(()),
                _ if code <= 0x00ff_ff00 => {
                    if token == STA_CB_1_0
                        || token == STA_CB_1_1
                        || token == STA_CB_1_2
                        || token == STA_CB_1_3
                        || token == STA_CB_1_4
                        || token == STA_CB_HONOR_4_0
                    {
                        let ev = decode_hidl_callback(code, &mut r);
                        if ev.kind != 0 {
                            self.shared.callback(&ev);
                        }
                    }
                    Ok(())
                }
                _ => Err(hidl::UNKNOWN_TRANSACTION),
            }
        })();
        tr.finish(answer.map(|()| &reply as &dyn binder::Outgoing));
    }

    fn dead(&self, cookie: u64) {
        if cookie == HIDL_DEATH_COOKIE {
            self.shared.death_from_hidl();
        }
    }
}

pub(super) struct HidlSupplicant {
    binder: Arc<Binder>,
    handler: Arc<HidlHandler>,
    _looper: Looper,
    shared: Arc<Shared>,
    ifname: String,
    service: Option<u32>,
    minor_version: i32, // 0..=4 for @1.0..@1.4
    iface: Option<u32>,
    network: Option<u32>,
    pin_active: bool,
    added_iface: bool,
    network_id: i32,
}

impl HidlSupplicant {
    pub(super) fn open(ifname: &str, wait_ms: u32, shared: Arc<Shared>) -> Option<Self> {
        let path = hwbinder_path();
        let binder = Arc::new(
            Binder::open(std::path::Path::new(&path))
                .inspect_err(|e| br_error!("wifi: supplicant(hidl): open {path}: {}", binder::strerror(e.errno())))
                .ok()?,
        );
        let handler = Arc::new(HidlHandler { shared: shared.clone() });
        let looper = Looper::start(binder.clone(), handler.clone())
            .inspect_err(|e| br_error!("wifi: supplicant(hidl): looper: {e}"))
            .ok()?;
        let name: String = if ifname.is_empty() { "wlan0".into() } else { ifname.chars().take(15).collect() };
        let mut s = Self {
            binder,
            handler,
            _looper: looper,
            shared,
            ifname: name,
            service: None,
            minor_version: 0,
            iface: None,
            network: None,
            pin_active: false,
            added_iface: false,
            network_id: 0,
        };
        s.connect_service(wait_ms).ok()?;
        Some(s)
    }

    pub(super) fn version(&self) -> i32 {
        10 + self.minor_version
    }

    fn look_only(&self) -> bool {
        self.shared.look_only()
    }

    fn call<T>(
        &self,
        handle: u32,
        code: u32,
        p: &HidlParcel<'_>,
        on_reply: impl FnOnce(&mut HidlReader<'_>) -> Result<T, CallError>,
    ) -> Result<T, CallError> {
        let reply = self.binder.transact(handle, code, p, self.handler.as_ref()).map_err(CallError::from)?;
        if let Some(status) = reply.status_code() {
            let rc = if status == hidl::UNKNOWN_TRANSACTION {
                -libc::ENOSYS
            } else if status < 0 {
                status
            } else {
                -libc::EIO
            };
            return Err(CallError::from(rc));
        }
        let (data, offsets) = reply.parts();
        // SAFETY: driver-owned reply buffer remains mapped until `reply` drops.
        let mut r = unsafe { HidlReader::new(data, offsets) };
        let transport = r.i32();
        if r.is_bad() || transport != 0 {
            return Err(CallError::from(-libc::EPROTO));
        }
        on_reply(&mut r)
    }

    fn call_status(&self, handle: u32, code: u32, p: &HidlParcel<'_>, what: Option<&str>) -> Result<(), CallError> {
        self.call(handle, code, p, |r| {
            let (sc, msg) = r.tagged_status().ok_or(CallError::from(-libc::EPROTO))?;
            if sc == 0 {
                Ok(())
            } else {
                if let Some(w) = what {
                    br_error!("wifi: supplicant(hidl): {w}: status {sc} ({msg})");
                }
                Err(CallError { rc: -libc::EREMOTEIO, specific: sc as i32 })
            }
        })
    }

    fn acquire_handle(&self, handle: u32, watch: bool) -> Result<u32, CallError> {
        let mut cmds = Commands::new().acquire(handle);
        if watch {
            cmds = cmds.watch(handle, HIDL_DEATH_COOKIE);
        }
        self.binder.write_cmds(&cmds).map_err(CallError::from)?;
        Ok(handle)
    }

    fn release_handle(&self, handle: u32, watched: bool) {
        let mut cmds = Commands::new();
        if watched {
            cmds = cmds.unwatch(handle, HIDL_DEATH_COOKIE);
        }
        cmds = cmds.release(handle);
        let _ = self.binder.write_cmds(&cmds);
    }

    fn find_service(&mut self, wait_ms: u32) -> Result<u32, CallError> {
        const VERSIONS: [(&CStr, i32); 5] = [(SUP_1_4, 4), (SUP_1_3, 3), (SUP_1_2, 2), (SUP_1_1, 1), (SUP_1_0, 0)];
        let mut waited = 0u32;
        loop {
            for &(fq, minor) in &VERSIONS {
                let mut p = HidlParcel::new();
                p.put_token(HIDL_MANAGER);
                p.put_string(fq);
                p.put_string(c"default");
                if let Ok(handle) = self.call(0, HWM_GET, &p, |r| {
                    let h = r.handle().ok_or(CallError::from(-libc::ENOENT))?;
                    self.acquire_handle(h, true)
                }) {
                    self.minor_version = minor;
                    return Ok(handle);
                }
            }
            if waited >= wait_ms {
                return Err(CallError::from(-libc::ENOENT));
            }
            std::thread::sleep(Duration::from_millis(200));
            waited += 200;
        }
    }

    fn get_or_add_iface(&mut self, service: u32) -> Result<u32, CallError> {
        let cname = CString::new(self.ifname.as_str()).map_err(|_| CallError::from(-libc::EINVAL))?;
        let mut p = HidlParcel::new();
        p.put_token(SUP_1_0);
        p.put_tagged_string(0 /* STA */, &cname);
        let got = self.call(service, H_SUP_GET_INTERFACE, &p, |r| {
            let (sc, _) = r.tagged_status().ok_or(CallError::from(-libc::EPROTO))?;
            let h = r.handle();
            if sc != 0 {
                return Err(CallError { rc: -libc::EREMOTEIO, specific: sc as i32 });
            }
            let h = h.ok_or(CallError::from(-libc::ENOENT))?;
            self.acquire_handle(h, false)
        });
        if got.is_ok() || self.look_only() || self.minor_version < 1 {
            return got;
        }
        let mut p2 = HidlParcel::new();
        p2.put_token(SUP_1_1);
        p2.put_tagged_string(0 /* STA */, &cname);
        let added = self.call(service, H_SUP_ADD_INTERFACE, &p2, |r| {
            let (sc, msg) = r.tagged_status().ok_or(CallError::from(-libc::EPROTO))?;
            let h = r.handle();
            if sc != 0 {
                br_error!("wifi: supplicant(hidl): addInterface({}): status {sc} ({msg})", self.ifname);
                return Err(CallError { rc: -libc::EREMOTEIO, specific: sc as i32 });
            }
            let h = h.ok_or(CallError::from(-libc::ENOENT))?;
            self.acquire_handle(h, false)
        })?;
        self.added_iface = true;
        br_info!("wifi: supplicant(hidl): added {} via ISupplicant@1.1 (removed on exit)", self.ifname);
        Ok(added)
    }

    fn remove_networks(&self, iface: u32) {
        let mut p = HidlParcel::new();
        p.put_token(IFACE_1_0);
        let Ok(ids) = self.call(iface, H_STA_LIST_NETWORKS, &p, |r| {
            let (sc, _) = r.tagged_status().ok_or(CallError::from(-libc::EPROTO))?;
            if sc != 0 {
                return Err(CallError { rc: -libc::EREMOTEIO, specific: sc as i32 });
            }
            r.u32_vec(32).ok_or(CallError::from(-libc::EPROTO))
        }) else {
            return;
        };
        for id in &ids {
            let mut rp = HidlParcel::new();
            rp.put_token(IFACE_1_0);
            rp.put_i32(*id as i32);
            let _ = self.call_status(iface, H_STA_REMOVE_NETWORK, &rp, Some("removeNetwork"));
        }
        if !ids.is_empty() {
            br_info!("wifi: supplicant(hidl): removed {} leftover Android network(s)", ids.len());
        }
    }

    fn connect_service(&mut self, wait_ms: u32) -> Result<(), CallError> {
        let service = self.find_service(wait_ms).inspect_err(|e| {
            br_error!(
                "wifi: supplicant(hidl): no android.hardware.wifi.supplicant@1.x::ISupplicant/default: {}",
                binder::strerror(e.rc)
            );
        })?;
        self.service = Some(service);
        let iface = self.get_or_add_iface(service).inspect_err(|e| {
            br_error!(
                "wifi: supplicant(hidl): no station interface {}: rc={} specific={}",
                self.ifname,
                e.rc,
                e.specific
            );
        })?;
        self.iface = Some(iface);
        br_info!("wifi: supplicant(hidl): connected to ISupplicant@1.{} on {}", self.minor_version, self.ifname);
        if self.look_only() {
            return Ok(());
        }
        // AOSP wpa_supplicant @1.4 deprecates registerCallback@1.0..1.3 (returning FAILURE_UNKNOWN "deprecated")
        // and only accepts registerCallback_1_4. Call the version matching the bound ISupplicant minor version first.
        let reg_attempts: [(&CStr, u32, i32); 5] = [
            (STA_IFACE_1_4, H_STA_REGISTER_CALLBACK_1_4, 4),
            (STA_IFACE_1_3, H_STA_REGISTER_CALLBACK_1_3, 3),
            (STA_IFACE_1_2, H_STA_REGISTER_CALLBACK_1_2, 2),
            (STA_IFACE_1_1, H_STA_REGISTER_CALLBACK_1_1, 1),
            (STA_IFACE_1_0, H_STA_REGISTER_CALLBACK, 0),
        ];
        let mut reg_err = CallError::from(-libc::ENOSYS);
        let mut registered = false;
        for &(tok, code, min_ver) in &reg_attempts {
            if self.minor_version < min_ver {
                continue;
            }
            let mut cb = HidlParcel::new();
            cb.put_token(tok);
            cb.put_binder(HIDL_CALLBACK_OBJECT, HIDL_CALLBACK_OBJECT);
            match self.call_status(iface, code, &cb, None) {
                Ok(()) => {
                    registered = true;
                    break;
                }
                Err(e) => reg_err = e,
            }
        }
        if !registered {
            br_error!(
                "wifi: supplicant(hidl): registerCallback (v1.{}): rc={} specific={}",
                self.minor_version,
                reg_err.rc,
                reg_err.specific
            );
            return Err(reg_err);
        }

        let mut dp = HidlParcel::new();
        dp.put_token(STA_IFACE_1_0);
        let _ = self.call_status(iface, H_STA_DISCONNECT, &dp, None);
        self.remove_networks(iface);
        self.shared.mark_alive();
        Ok(())
    }

    fn drop_handles(&mut self) {
        self.pin_active = false;
        if let Some(n) = self.network.take() {
            self.release_handle(n, false);
        }
        if let Some(i) = self.iface.take() {
            self.release_handle(i, false);
        }
        if let Some(s) = self.service.take() {
            self.release_handle(s, true);
        }
    }

    fn forget_network(&mut self) {
        let (Some(network), Some(iface)) = (self.network, self.iface) else { return };
        let _ = self.release_bssid();
        let mut p = HidlParcel::new();
        p.put_token(IFACE_1_0);
        p.put_i32(self.network_id);
        let _ = self.call_status(iface, H_STA_REMOVE_NETWORK, &p, None);
        self.release_handle(network, false);
        self.network = None;
        self.pin_active = false;
    }

    pub(super) fn leave(&mut self) -> Result<(), i32> {
        let dead = self.shared.mark_leaving();
        let Some(iface) = self.iface.filter(|_| !dead) else { return Err(-libc::ENODEV) };
        let mut p = HidlParcel::new();
        p.put_token(STA_IFACE_1_0);
        let rc = self.call_status(iface, H_STA_DISCONNECT, &p, None);
        self.forget_network();
        rc.map_err(|e| e.rc)
    }

    pub(super) fn release_bssid(&mut self) -> Result<(), i32> {
        if !self.pin_active {
            return Ok(());
        }
        let Some(n) = self.network else {
            self.pin_active = false;
            return Ok(());
        };
        let zeros = [0u8; 6];
        let mut p = HidlParcel::new();
        p.put_token(STA_NET_1_0);
        p.put_buffer(&zeros);
        self.call_status(n, H_NET_SET_BSSID, &p, Some("releaseBssid")).map_err(|e| e.rc)?;
        self.pin_active = false;
        br_info!("wifi: supplicant(hidl): access point selection released");
        Ok(())
    }

    pub(super) fn try_unpin_and_reselect(&mut self) -> bool {
        if !self.pin_active || !self.shared.can_reselect() {
            return false;
        }
        if self.release_bssid().is_err() {
            return false;
        }
        if !self.shared.restart_selection_if_allowed() {
            return false;
        }
        let Some(n) = self.network else { return false };
        let mut p = HidlParcel::new();
        p.put_token(STA_NET_1_0);
        if self.call_status(n, H_NET_SELECT, &p, Some("select")).is_err() {
            self.shared.clear_joining();
            return false;
        }
        true
    }

    pub(super) fn join_network(
        &mut self,
        join: &OwJoin,
        ies: Option<&[u8]>,
        target: Option<[u8; 6]>,
    ) -> Result<(), i32> {
        if self.shared.is_dead() {
            self.drop_handles();
            self.added_iface = false;
            self.connect_service(5000).map_err(|e| e.rc)?;
        }
        let seen = ies.map(security_parse);
        let plan = plan_join(join, seen.as_ref()).inspect_err(|_| {
            br_error!("wifi: join: the network is WPA3 only and iOS gave a WPA2 key, not the password: not joined")
        })?;
        let _ = self.leave();
        let iface = self.iface.ok_or(-libc::ENODEV)?;

        let mut add_p = HidlParcel::new();
        add_p.put_token(IFACE_1_0);
        let n = self
            .call(iface, H_STA_ADD_NETWORK, &add_p, |r| {
                let (sc, msg) = r.tagged_status().ok_or(CallError::from(-libc::EPROTO))?;
                let h = r.handle();
                if sc != 0 {
                    br_error!("wifi: supplicant(hidl): addNetwork: status {sc} ({msg})");
                    return Err(CallError { rc: -libc::EREMOTEIO, specific: sc as i32 });
                }
                let h = h.ok_or(CallError::from(-libc::EPROTO))?;
                self.acquire_handle(h, false)
            })
            .map_err(|e| e.rc)?;
        self.network = Some(n);

        let mut id_p = HidlParcel::new();
        id_p.put_token(NET_1_0);
        let mut rc: Result<(), CallError> = self
            .call(n, H_NET_GET_ID, &id_p, |r| {
                let (sc, _) = r.tagged_status().ok_or(CallError::from(-libc::EPROTO))?;
                let id = r.i32();
                if r.is_bad() {
                    return Err(CallError::from(-libc::EPROTO));
                }
                if sc != 0 {
                    return Err(CallError { rc: -libc::EREMOTEIO, specific: sc as i32 });
                }
                Ok(id)
            })
            .map(|id| self.network_id = id);

        if rc.is_ok() {
            let mut p = HidlParcel::new();
            p.put_token(STA_NET_1_0);
            p.put_bytes(join.ssid());
            rc = self.call_status(n, H_NET_SET_SSID, &p, Some("setSsid"));
        }
        if rc.is_ok() {
            // AOSP wpa_supplicant @1.3+ deprecates lower-version setKeyMgmt/setProto/set*Cipher
            // (returning status 1 "deprecated"), so always dispatch the highest version the bound
            // ISupplicant service implements.
            let needs_1_2 = (plan.key_mgmt & (KM_SAE | KM_OWE | KM_WPA_PSK_SHA256)) != 0;
            let (tok, code) = if self.minor_version >= 3 {
                (STA_NET_1_3, H_NET_SET_KEY_MGMT_1_3)
            } else if needs_1_2 && self.minor_version >= 2 {
                (STA_NET_1_2, H_NET_SET_KEY_MGMT_1_2)
            } else {
                (STA_NET_1_0, H_NET_SET_KEY_MGMT)
            };
            let mut p = HidlParcel::new();
            p.put_token(tok);
            p.put_i32(plan.key_mgmt as i32);
            rc = self.call_status(n, code, &p, Some("setKeyMgmt"));
        }
        if rc.is_ok() && plan.proto != 0 {
            let (tok, code) = if self.minor_version >= 3 {
                (STA_NET_1_3, H_NET_SET_PROTO_1_3)
            } else {
                (STA_NET_1_0, H_NET_SET_PROTO)
            };
            let mut p = HidlParcel::new();
            p.put_token(tok);
            p.put_i32(plan.proto as i32);
            rc = self.call_status(n, code, &p, Some("setProto"));
        }
        if rc.is_ok() && plan.pairwise != 0 {
            let (tok, code) = if self.minor_version >= 4 {
                (STA_NET_1_4, H_NET_SET_PAIRWISE_CIPHER_1_4)
            } else if self.minor_version >= 3 {
                (STA_NET_1_3, H_NET_SET_PAIRWISE_CIPHER_1_3)
            } else if (plan.pairwise & PC_GCMP_256) != 0 && self.minor_version >= 2 {
                (STA_NET_1_2, H_NET_SET_PAIRWISE_CIPHER_1_2)
            } else {
                (STA_NET_1_0, H_NET_SET_PAIRWISE_CIPHER)
            };
            let mut p = HidlParcel::new();
            p.put_token(tok);
            p.put_i32(plan.pairwise as i32);
            rc = self.call_status(n, code, &p, Some("setPairwiseCipher"));
        }
        if rc.is_ok() && plan.group != 0 {
            let (tok, code) = if self.minor_version >= 4 {
                (STA_NET_1_4, H_NET_SET_GROUP_CIPHER_1_4)
            } else if self.minor_version >= 3 {
                (STA_NET_1_3, H_NET_SET_GROUP_CIPHER_1_3)
            } else if (plan.group & PC_GCMP_256) != 0 && self.minor_version >= 2 {
                (STA_NET_1_2, H_NET_SET_GROUP_CIPHER_1_2)
            } else {
                (STA_NET_1_0, H_NET_SET_GROUP_CIPHER)
            };
            let mut p = HidlParcel::new();
            p.put_token(tok);
            p.put_i32(plan.group as i32);
            rc = self.call_status(n, code, &p, Some("setGroupCipher"));
        }
        if rc.is_ok() && plan.set_pmf {
            let mut p = HidlParcel::new();
            p.put_token(STA_NET_1_0);
            p.put_i32(i32::from(plan.require_pmf));
            rc = self.call_status(n, H_NET_SET_REQUIRE_PMF, &p, Some("setRequirePmf"));
        }
        if rc.is_ok() && plan.scan_ssid {
            let mut p = HidlParcel::new();
            p.put_token(STA_NET_1_0);
            p.put_i32(1);
            rc = self.call_status(n, H_NET_SET_SCAN_SSID, &p, Some("setScanSsid"));
        }
        if rc.is_ok() && (plan.psk_passphrase || plan.sae_password) {
            let key_bytes = join.key();
            if let Ok(ckey) = CString::new(key_bytes) {
                let (tok, code, what) = if plan.sae_password && self.minor_version >= 2 {
                    (STA_NET_1_2, H_NET_SET_SAE_PASSWORD, "setSaePassword")
                } else {
                    (STA_NET_1_0, H_NET_SET_PSK_PASSPHRASE, "setPskPassphrase")
                };
                let mut p = HidlParcel::new();
                p.put_token(tok);
                p.put_string(&ckey);
                rc = self.call_status(n, code, &p, Some(what));
                let mut raw = ckey.into_bytes_with_nul();
                raw.fill(0);
            } else {
                rc = Err(CallError::from(-libc::EINVAL));
            }
        }
        if rc.is_ok() && plan.psk_raw {
            let mut key32 = [0u8; 32];
            key32.copy_from_slice(&join.key[..32]);
            let mut p = HidlParcel::new();
            p.put_token(STA_NET_1_0);
            p.put_buffer(&key32);
            rc = self.call_status(n, H_NET_SET_PSK, &p, Some("setPsk"));
            key32.fill(0);
        }
        if let (Ok(()), Some(target)) = (rc, target) {
            if target != [0; 6] && target[0] & 1 == 0 {
                let mut p = HidlParcel::new();
                p.put_token(STA_NET_1_0);
                p.put_buffer(&target);
                match self.call_status(n, H_NET_SET_BSSID, &p, None) {
                    Ok(()) => {
                        self.pin_active = true;
                        br_info!("wifi: supplicant(hidl): guest access point selected for association");
                    }
                    Err(_) => {
                        br_info!("wifi: supplicant(hidl): setBssid skipped, using automatic selection");
                    }
                }
            }
        }
        if rc.is_ok() {
            self.shared.start_join(plan.key_mgmt != KM_NONE && plan.key_mgmt != KM_OWE);
            let mut p = HidlParcel::new();
            p.put_token(STA_NET_1_0);
            rc = self.call_status(n, H_NET_SELECT, &p, Some("select"));
        }
        if let Err(e) = rc {
            self.shared.clear_joining();
            self.forget_network();
            return Err(e.rc);
        }
        br_info!(
            "wifi: join: network {} in HIDL supplicant @1.{}, {}{}: selected",
            self.network_id,
            self.minor_version,
            plan.kind,
            if plan.scan_ssid { ", not in the last scan" } else { "" }
        );
        Ok(())
    }

    pub(super) fn status(&self, max: usize) -> Result<Status, i32> {
        let iface = self.iface.ok_or(-libc::ENODEV)?;
        let mut mp = HidlParcel::new();
        mp.put_token(STA_IFACE_1_0);
        let mac = self
            .call(iface, H_STA_GET_MAC_ADDRESS, &mp, |r| {
                let (sc, _) = r.tagged_status().ok_or(CallError::from(-libc::EPROTO))?;
                let b = r.buffer(6).ok_or(CallError::from(-libc::EPROTO))?;
                if sc != 0 {
                    return Err(CallError { rc: -libc::EREMOTEIO, specific: sc as i32 });
                }
                Ok(<[u8; 6]>::try_from(b).expect("6 bytes"))
            })
            .map_err(|e| e.rc)?;
        let mut lp = HidlParcel::new();
        lp.put_token(IFACE_1_0);
        let networks = self
            .call(iface, H_STA_LIST_NETWORKS, &lp, |r| {
                let (sc, _) = r.tagged_status().ok_or(CallError::from(-libc::EPROTO))?;
                if sc != 0 {
                    return Err(CallError { rc: -libc::EREMOTEIO, specific: sc as i32 });
                }
                r.u32_vec(max)
                    .map(|v| v.into_iter().map(|id| id as i32).collect())
                    .ok_or(CallError::from(-libc::EPROTO))
            })
            .map_err(|e| e.rc)?;
        Ok(Status { mac, networks, poll: [0; 5] })
    }
}

impl Drop for HidlSupplicant {
    fn drop(&mut self) {
        if !self.look_only() && !self.shared.is_dead() {
            let _ = self.leave();
            if let (true, Some(service)) = (self.added_iface, self.service) {
                if let Ok(cname) = CString::new(self.ifname.as_str()) {
                    let mut p = HidlParcel::new();
                    p.put_token(SUP_1_1);
                    p.put_tagged_string(0 /* STA */, &cname);
                    let _ = self.call_status(service, H_SUP_REMOVE_INTERFACE, &p, Some("removeInterface"));
                }
            }
        }
        self.shared.quiet.store(true, Ordering::Relaxed);
        self.drop_handles();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tagged_string_and_status_round_trip() {
        let mut p = HidlParcel::new();
        p.put_token(SUP_1_0);
        p.put_tagged_string(0, c"wlan0");
        assert!(!p.is_overflow());
        let mut r = p.reader();
        assert_eq!(r.token(), Some(SUP_1_0));
        let (code, name) = r.tagged_status().unwrap();
        assert_eq!(code, 0);
        assert_eq!(name, "wlan0");
        assert!(!r.is_bad());
    }

    #[test]
    fn decode_hidl_state_and_disconnect_callbacks() {
        let bssid = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66];
        let mut p = HidlParcel::new();
        p.put_i32(9); // ST_COMPLETED
        p.put_buffer(&bssid);
        p.put_i32(0);
        p.put_bytes(b"TestNet");
        let ev = decode_hidl_callback(H_CB_STATE_CHANGED, &mut p.reader());
        assert_eq!(ev.kind, CB_STATE_CHANGED);
        assert_eq!(ev.state, 9);

        let mut d = HidlParcel::new();
        d.put_buffer(&bssid);
        d.put_i32(0); // locallyGenerated = false
        d.put_i32(15); // reason 15
        let dev = decode_hidl_callback(H_CB_DISCONNECTED, &mut d.reader());
        assert_eq!(dev.kind, CB_DISCONNECTED);
        assert!(!dev.local);
        assert_eq!(dev.code, 15);

        let mut p13 = HidlParcel::new();
        p13.put_i32(9); // ST_COMPLETED
        p13.put_buffer(&bssid);
        p13.put_i32(0);
        p13.put_bytes(b"TestNet");
        p13.put_i32(0); // filsHlpSent
        let ev13 = decode_hidl_callback(H_CB_STATE_CHANGED_1_3, &mut p13.reader());
        assert_eq!(ev13.kind, CB_STATE_CHANGED);
        assert_eq!(ev13.state, 9);

        let mut rej = [0u8; 40];
        rej[24..28].copy_from_slice(&17u32.to_ne_bytes()); // AP_UNABLE_TO_HANDLE_NEW_STA
        rej[28] = 1; // timedOut = true
        let mut p14 = HidlParcel::new();
        p14.put_buffer(&rej);
        let ev14 = decode_hidl_callback(H_CB_ASSOCIATION_REJECTED_1_4, &mut p14.reader());
        assert_eq!(ev14.kind, CB_ASSOCIATION_REJECTED);
        assert_eq!(ev14.code, 17);
        assert!(ev14.timed_out);
    }
}
