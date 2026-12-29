// SPDX-License-Identifier: GPL-3.0-or-later

//! Darwin bsd/net/netsrc.h. libinfo asks for a source before ordering DNS answers.
//! Queue replies on the control socket itself so dup, fork, recv and kqueue share them.

use super::*;
use crate::bsd_sysctl::copy_in;

pub(crate) const NAME: &[u8] = b"com.apple.netsrc";
pub(crate) const CONTROL_ID: u32 = 0x4e53_0001;
const PREFIX: &[u8] = b"\0oneios.ns.";
const NAME_LEN: usize = PREFIX.len() + 12;
const REQUEST: usize = 36;
const ROUTABLE: u32 = 0x20;
const DIRECT: u32 = 0x40;
const AWDL: u32 = 0x80;

pub(super) fn connect_control(fd: c_int, address: &[u8]) -> Sys {
    if !is_inert_ctl(fd) || address.len() < 12 || address[2..4] != 2u16.to_ne_bytes() {
        return Sys::fail(d::EINVAL_);
    }
    // SAFETY: a fixed-size abstract name fits entirely inside the local sockaddr.
    unsafe {
        let mut addr: sockaddr_un = zeroed();
        addr.sun_family = AF_UNIX as _;
        let name = core::slice::from_raw_parts_mut(addr.sun_path.as_mut_ptr().cast(), NAME_LEN);
        name[..PREFIX.len()].copy_from_slice(PREFIX);
        if !fill_random(&mut name[PREFIX.len()..]) {
            return Sys::fail(d::EIO_);
        }
        let sa = ptr::from_ref(&addr).cast();
        let len = (UNIX_PATH_OFFSET + NAME_LEN) as socklen_t;
        if bind(fd, sa, len) < 0 || connect(fd, sa, len) < 0 {
            return Sys::fail(d::err(errno()));
        }
    }
    kevent::socket_connecting(fd);
    Sys::ok(0)
}

pub(super) fn is_fd(fd: c_int) -> bool {
    // SAFETY: getsockname is bounded by the local storage. Check the family and length before reading the name.
    unsafe {
        let mut addr: sockaddr_un = zeroed();
        let mut len = size_of::<sockaddr_un>() as socklen_t;
        getsockname(fd, ptr::from_mut(&mut addr).cast(), &mut len) == 0
            && addr.sun_family as c_int == AF_UNIX
            && len as usize == UNIX_PATH_OFFSET + NAME_LEN
            && core::slice::from_raw_parts(addr.sun_path.as_ptr().cast::<u8>(), PREFIX.len()) == PREFIX
    }
}

// RFC 6724 default label and precedence (XNU in6_src.c).
fn policy(ip: IpAddr) -> (u16, u16) {
    let IpAddr::V6(v6) = ip else { return (4, 35) };
    match v6.octets() {
        _ if v6.is_loopback() => (0, 50),
        _ if v6.to_ipv4_mapped().is_some() => (4, 35),
        [0x20, 0x02, ..] => (2, 30),
        [0x20, 0x01, 0, 0, ..] => (5, 5),
        [0xfc | 0xfd, ..] => (13, 3),
        [0xfe, 0xc0..=0xff, ..] => (11, 1),
        [0x3f, 0xfe, ..] => (12, 1),
        _ if u128::from(v6) >> 32 == 0 => (3, 1),
        _ => (1, 40),
    }
}

fn reply(req: &[u8; REQUEST], out: &mut [u8; 56]) -> Result<usize, c_int> {
    let version = u32::from_ne_bytes(req[..4].try_into().unwrap());
    let mut scope = u32::from_ne_bytes(req[4..8].try_into().unwrap());
    let dst = match req[9] {
        2 if req[8] >= 16 => IpAddr::from(<[u8; 4]>::try_from(&req[12..16]).unwrap()),
        30 if req[8] >= 28 => {
            let mut ip: [u8; 16] = req[16..32].try_into().unwrap();
            if Ipv6Addr::from(ip).is_unicast_link_local() {
                let zone = link_local_zone(&ip, u32::from_ne_bytes(req[32..].try_into().unwrap()))?;
                if zone != 0 && scope != 0 && zone != scope {
                    return Err(d::EINVAL_);
                }
                scope = scope.max(zone);
                ip[2..4].fill(0);
            }
            IpAddr::from(ip)
        }
        _ => return Err(d::EINVAL_),
    };
    if !matches!(version, 1 | 2) || dst.to_canonical().is_unspecified() {
        return Err(d::EINVAL_);
    }
    let mapped = matches!(dst, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
    let route = bsd_if::netsrc_source(dst.to_canonical(), scope);
    let mut source_policy = (0, 0);
    if let Some((src, index, direct)) = route {
        let src = match src {
            IpAddr::V4(ip) if mapped => IpAddr::V6(ip.to_ipv6_mapped()),
            other => other,
        };
        source_policy = policy(src);
        match src {
            IpAddr::V4(ip) => {
                out[..2].copy_from_slice(&[16, 2]);
                out[4..8].copy_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out[..2].copy_from_slice(&[28, 30]);
                out[8..24].copy_from_slice(&ip.octets());
            }
        }
        let flags = ROUTABLE | if direct { DIRECT } else { 0 } | if index == bsd_if::IFINDEX_AWDL { AWDL } else { 0 };
        out[40..44].copy_from_slice(&flags.to_ne_bytes());
        out[52..54].copy_from_slice(&(index as u16).to_ne_bytes());
    } else if version == 1 {
        return Err(d::err(EHOSTUNREACH));
    } else if dst.is_ipv6() {
        out[..2].copy_from_slice(&[28, 30]);
    }
    // V1 omits route metrics and the interface, and has only the IPv6 address flags.
    let offset = if version == 1 { 30 } else { 44 };
    let (label, precedence) = policy(dst);
    for (slot, value) in out[offset..].chunks_exact_mut(2).zip([source_policy.0, source_policy.1, label, precedence]) {
        slot.copy_from_slice(&value.to_ne_bytes());
    }
    Ok(if version == 1 { 40 } else { 56 })
}

pub(super) fn send_vectors(fd: c_int, vectors: &[iovec]) -> Sys {
    let mut req = [0; REQUEST];
    let mut used = 0;
    for v in vectors {
        if v.iov_len > req.len() - used {
            return Sys::fail(d::EINVAL_);
        }
        if v.iov_len != 0 && !copy_in(req[used..].as_mut_ptr().cast(), v.iov_base as u64, v.iov_len) {
            return Sys::fail(d::EFAULT_);
        }
        used += v.iov_len;
    }
    if used != REQUEST {
        return Sys::fail(d::EINVAL_);
    }
    let mut out = [0; 56];
    let len = match reply(&req, &mut out) {
        Ok(len) => len,
        Err(e) => return Sys::fail(e),
    };
    // SAFETY: the initialized reply lives through the atomic, nonblocking datagram send.
    let sent = unsafe { send(fd, out.as_ptr().cast(), len, MSG_DONTWAIT | MSG_NOSIGNAL) };
    if sent < 0 {
        Sys::fail(d::err(errno()))
    } else {
        Sys::ok(used as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(v6: Ipv6Addr, scope: u32) -> [u8; REQUEST] {
        let mut req = [0; REQUEST];
        req[0] = 2;
        req[4..8].copy_from_slice(&scope.to_ne_bytes());
        req[8..10].copy_from_slice(&[28, 30]);
        req[16..32].copy_from_slice(&v6.octets());
        req
    }

    #[test]
    fn versions_and_mapped_addresses_match_darwin() {
        let mut req = query(Ipv6Addr::LOCALHOST, bsd_if::IFINDEX_LO);
        req[0] = 1;
        let mut out = [0; 56];
        assert_eq!(reply(&req, &mut out), Ok(40));
        assert_eq!(&out[..28], &req[8..]);
        assert_eq!(&out[28..40], &[0, 0, 0, 0, 50, 0, 0, 0, 50, 0, 0, 0]);

        let req = query(Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 0);
        let mut out = [0; 56];
        assert_eq!(reply(&req, &mut out), Ok(56));
        assert_eq!(&out[..28], &req[8..]);
        assert_eq!(&out[44..52], &[4, 0, 35, 0, 4, 0, 35, 0]);
    }

    #[test]
    fn wrong_interface_reports_no_route_without_falling_back() {
        let mut req = query(Ipv6Addr::LOCALHOST, bsd_if::IFINDEX_WIFI);
        let mut out = [0; 56];
        assert_eq!(reply(&req, &mut out), Ok(56));
        assert_eq!(&out[..2], &[28, 30]);
        assert_eq!(&out[2..48], &[0; 46]);
        assert_eq!(&out[48..], &[0, 0, 50, 0, 0, 0, 0, 0]);
        req[0] = 1;
        assert_eq!(reply(&req, &mut out), Err(d::err(EHOSTUNREACH)));
    }

    #[test]
    fn reject_malformed_requests_and_conflicting_zones() {
        let mut req = query(Ipv6Addr::UNSPECIFIED, 0);
        assert_eq!(reply(&req, &mut [0; 56]), Err(d::EINVAL_));
        req = query("fe80::1".parse().unwrap(), bsd_if::IFINDEX_WIFI);
        req[32..].copy_from_slice(&bsd_if::IFINDEX_AWDL.to_ne_bytes());
        assert_eq!(reply(&req, &mut [0; 56]), Err(d::EINVAL_));
        req = query(Ipv6Addr::LOCALHOST, 0);
        req[0] = 3;
        assert_eq!(reply(&req, &mut [0; 56]), Err(d::EINVAL_));
        req[0] = 2;
        req[8] = 16;
        assert_eq!(reply(&req, &mut [0; 56]), Err(d::EINVAL_));
        assert_eq!(send_vectors(-1, &[]), Sys::fail(d::EINVAL_));
    }
}
