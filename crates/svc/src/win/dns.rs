//! 이 PC 의 네트워크 어댑터에 설정된 DNS 서버 주소. 차단 목록에 올라도 막지 않는다 — 막히면 인터넷 전체가 끊긴 것처럼 보인다.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};

/// 못 읽으면 빈 목록(고정 표의 공용 DNS 는 그래도 빠진다)
pub fn servers() -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> = list().into_iter().map(|x| x.server.ip()).collect();
    v.sort();
    v.dedup();
    v
}

/// 어댑터에 적힌 DNS 서버 하나
struct Entry {
    /// 어댑터의 GUID(`{…}`)
    adapter: String,
    /// 어댑터의 우선순위. 꺼져 있으면 None
    metric: Option<u32>,
    server: SocketAddr,
}

/// 질의를 넘길 원래 서버: 살아 있는 어댑터마다 한 묶음, Windows 가 먼저 쓰는 어댑터부터. (어댑터 GUID, 서버들)
pub fn upstreams() -> Vec<(String, Vec<SocketAddr>)> {
    let mut v: Vec<Entry> = list()
        .into_iter()
        .filter(|e| {
            let ip = e.server.ip();
            // fec0:0:0:ffff::/64 는 Windows 가 DNS 가 없을 때 채워 넣는 없는 서버다
            e.metric.is_some()
                && !ip.is_unspecified()
                && ip != crate::dns_gate::LISTEN.ip()
                && !matches!(ip, IpAddr::V6(x) if x.segments()[..4] == [0xfec0, 0, 0, 0xffff])
        })
        .collect();
    v.sort_by_key(|e| e.metric);
    let mut out: Vec<(String, Vec<SocketAddr>)> = Vec::new();
    for e in v {
        if out.iter().any(|g| g.1.contains(&e.server)) {
            continue;
        }
        let room = out.len() < 4;
        match out.iter_mut().find(|g| g.0 == e.adapter) {
            Some(g) if g.1.len() < 3 => g.1.push(e.server),
            Some(_) => {}
            None if room => out.push((e.adapter, vec![e.server])),
            None => {}
        }
    }
    out
}

/// 살아 있는 어댑터의 GUID 전부(서버가 겹치는 것도)
pub fn adapters() -> Vec<String> {
    let mut v: Vec<String> = list()
        .into_iter()
        .filter(|e| e.metric.is_some())
        .map(|e| e.adapter)
        .collect();
    v.sort();
    v.dedup();
    v
}

fn list() -> Vec<Entry> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_UNICAST;
    let mut size = 32 * 1024u32;
    for _ in 0..4 {
        // u64 로 잡아 구조체 정렬(8바이트)을 맞춘다
        let mut buf = vec![0u64; size as usize / 8 + 1];
        let first = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        // SAFETY: buf 는 size 바이트 이상이고 목록을 다 읽을 때까지 산다
        let rc = unsafe {
            GetAdaptersAddresses(AF_UNSPEC as u32, flags, std::ptr::null(), first, &mut size)
        };
        const OVERFLOW: u32 = 111; // ERROR_BUFFER_OVERFLOW: size 에 필요한 크기가 온다
        if rc == OVERFLOW {
            continue;
        }
        if rc != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        // SAFETY: 성공하면 Next 로 이어진 목록이 buf 안을 가리킨다. 주소는 family 를 보고 그 크기만큼만 읽는다
        unsafe {
            let mut a = first as *const IP_ADAPTER_ADDRESSES_LH;
            while !a.is_null() {
                let up = (*a).OperStatus == 1; // IfOperStatusUp
                let adapter = if (*a).AdapterName.is_null() {
                    String::new()
                } else {
                    std::ffi::CStr::from_ptr((*a).AdapterName as *const _)
                        .to_string_lossy()
                        .into_owned()
                };
                let put = |metric: u32, server: SocketAddr| Entry {
                    adapter: adapter.clone(),
                    metric: up.then_some(metric),
                    server,
                };
                let (m4, m6) = ((*a).Ipv4Metric, (*a).Ipv6Metric);
                let mut d = (*a).FirstDnsServerAddress as *const IP_ADAPTER_DNS_SERVER_ADDRESS_XP;
                while !d.is_null() {
                    let sa = &(*d).Address;
                    if !sa.lpSockaddr.is_null() {
                        let (fam, len) = ((*sa.lpSockaddr).sa_family, sa.iSockaddrLength as usize);
                        if fam == AF_INET && len >= size_of::<SOCKADDR_IN>() {
                            let s = std::ptr::read_unaligned(sa.lpSockaddr as *const SOCKADDR_IN);
                            let ip = Ipv4Addr::from(s.sin_addr.S_un.S_addr.to_ne_bytes());
                            out.push(put(m4, SocketAddr::from((ip, 53))));
                        } else if fam == AF_INET6 && len >= size_of::<SOCKADDR_IN6>() {
                            let s = std::ptr::read_unaligned(sa.lpSockaddr as *const SOCKADDR_IN6);
                            let ip = Ipv6Addr::from(s.sin6_addr.u.Byte);
                            let zone = s.Anonymous.sin6_scope_id;
                            out.push(put(m6, SocketAddrV6::new(ip, 53, 0, zone).into()));
                        }
                    }
                    d = (*d).Next;
                }
                a = (*a).Next;
            }
        }
        return out;
    }
    Vec::new()
}
