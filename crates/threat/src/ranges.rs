//! 주소 범위 모음. IPv4 는 u32, IPv6 는 u128 의 닫힌 구간 [lo, hi]. 늘 정렬·병합된 상태로 다룬다.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub type V4 = (u32, u32);
pub type V6 = (u128, u128);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpSet {
    pub v4: Vec<V4>,
    pub v6: Vec<V6>,
}

macro_rules! ops {
    ($merge:ident, $sub:ident, $has:ident, $t:ty) => {
        /// 정렬하고 겹치거나 맞닿은 구간을 합친다
        pub fn $merge(mut v: Vec<($t, $t)>) -> Vec<($t, $t)> {
            v.sort_unstable();
            let mut out: Vec<($t, $t)> = Vec::with_capacity(v.len());
            for (lo, hi) in v {
                match out.last_mut() {
                    Some(l) if lo <= l.1.saturating_add(1) => l.1 = l.1.max(hi),
                    _ => out.push((lo, hi)),
                }
            }
            out
        }
        /// a − b. 둘 다 병합된 상태여야 한다
        pub fn $sub(a: &[($t, $t)], b: &[($t, $t)]) -> Vec<($t, $t)> {
            let mut out = Vec::with_capacity(a.len());
            let mut j = 0;
            for &(lo, hi) in a {
                while j < b.len() && b[j].1 < lo {
                    j += 1;
                }
                let mut cur = lo;
                let mut k = j;
                let mut done = false;
                while k < b.len() && b[k].0 <= hi {
                    if b[k].0 > cur {
                        out.push((cur, b[k].0 - 1));
                    }
                    if b[k].1 >= hi {
                        done = true;
                        break;
                    }
                    cur = cur.max(b[k].1 + 1);
                    k += 1;
                }
                if !done {
                    out.push((cur, hi));
                }
            }
            out
        }
        pub fn $has(v: &[($t, $t)], x: $t) -> bool {
            let i = v.partition_point(|r| r.0 <= x);
            i > 0 && v[i - 1].1 >= x
        }
    };
}
ops!(merge4, sub4, has4, u32);
ops!(merge6, sub6, has6, u128);

impl IpSet {
    pub fn normalize(&mut self) {
        self.v4 = merge4(std::mem::take(&mut self.v4));
        self.v6 = merge6(std::mem::take(&mut self.v6));
    }
    pub fn minus(&self, o: &IpSet) -> IpSet {
        IpSet {
            v4: sub4(&self.v4, &o.v4),
            v6: sub6(&self.v6, &o.v6),
        }
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => has4(&self.v4, u32::from(a)),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(m) => has4(&self.v4, u32::from(m)),
                None => has6(&self.v6, u128::from(a)),
            },
        }
    }
    pub fn push_ip(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(a) => self.v4.push((u32::from(a), u32::from(a))),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(m) => self.v4.push((u32::from(m), u32::from(m))),
                None => self.v6.push((u128::from(a), u128::from(a))),
            },
        }
    }
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
    /// 저장용 바이트(v4 구간 수, v4 구간들, v6 구간들 — 모두 큰 끝 먼저)
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(4 + self.v4.len() * 8 + self.v6.len() * 32);
        o.extend_from_slice(&(self.v4.len() as u32).to_be_bytes());
        for (a, b) in &self.v4 {
            o.extend_from_slice(&a.to_be_bytes());
            o.extend_from_slice(&b.to_be_bytes());
        }
        for (a, b) in &self.v6 {
            o.extend_from_slice(&a.to_be_bytes());
            o.extend_from_slice(&b.to_be_bytes());
        }
        o
    }
    /// `to_bytes` 의 반대. 길이·순서가 맞지 않으면 None
    pub fn from_bytes(b: &[u8]) -> Option<IpSet> {
        let n = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
        let (v4, v6) = b[4..].split_at_checked(n.checked_mul(8)?)?;
        if v6.len() % 32 != 0 {
            return None;
        }
        let mut s = IpSet::default();
        for c in v4.chunks_exact(8) {
            s.v4.push((
                u32::from_be_bytes(c[..4].try_into().ok()?),
                u32::from_be_bytes(c[4..].try_into().ok()?),
            ));
        }
        for c in v6.chunks_exact(32) {
            s.v6.push((
                u128::from_be_bytes(c[..16].try_into().ok()?),
                u128::from_be_bytes(c[16..].try_into().ok()?),
            ));
        }
        if s.v4.iter().any(|r| r.0 > r.1) || s.v6.iter().any(|r| r.0 > r.1) {
            return None;
        }
        s.normalize();
        Some(s)
    }
}

/// "1.2.3.4" | "1.2.3.0/24" | IPv6 → 구간
pub enum Net {
    V4(V4),
    V6(V6),
}
pub fn parse_net(s: &str) -> Option<Net> {
    let (a, p) = match s.split_once('/') {
        Some((a, p)) => {
            if p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            (a, Some(p.parse::<u32>().ok()?))
        }
        None => (s, None),
    };
    match a.parse::<IpAddr>().ok()? {
        IpAddr::V4(x) => {
            let p = p.unwrap_or(32);
            if p > 32 {
                return None;
            }
            let m = u32::MAX.checked_shl(32 - p).unwrap_or(0);
            let lo = u32::from(x) & m;
            Some(Net::V4((lo, lo | !m)))
        }
        IpAddr::V6(x) => {
            let p = p.unwrap_or(128);
            if p > 128 {
                return None;
            }
            let m = u128::MAX.checked_shl(128 - p).unwrap_or(0);
            let lo = u128::from(x) & m;
            Some(Net::V6((lo, lo | !m)))
        }
    }
}

/// 구간 → 접두사들. WFP 의 IPv6 조건은 접두사라서 필요하다
pub fn v6_prefixes(r: V6) -> Vec<(Ipv6Addr, u8)> {
    let (mut lo, hi) = r;
    let mut out = Vec::new();
    loop {
        // lo 의 정렬이 허용하는 만큼, 그리고 hi 를 넘지 않을 만큼 큰 블록
        let mut bits = lo.trailing_zeros().min(128);
        while bits > 0 {
            let size_m1 = if bits == 128 {
                u128::MAX
            } else {
                (1u128 << bits) - 1
            };
            if lo.checked_add(size_m1).is_some_and(|e| e <= hi) {
                break;
            }
            bits -= 1;
        }
        out.push((Ipv6Addr::from(lo), (128 - bits) as u8));
        let end = if bits == 128 {
            u128::MAX
        } else {
            lo + ((1u128 << bits) - 1)
        };
        if end >= hi {
            return out;
        }
        lo = end + 1;
    }
}

/// 목록에 있어도 막지 않는 주소: 공인 인터넷이 아닌 대역 + 이름풀이(DNS)가 통째로 끊기는 공용 DNS 서버
pub fn never_block() -> IpSet {
    let mut s = IpSet::default();
    let nets = [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/3",
        // 공용 DNS: Google·Cloudflare·Quad9·OpenDNS·KT·SK·LG
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
        "168.126.63.1",
        "168.126.63.2",
        "210.220.163.82",
        "219.250.36.130",
        "164.124.101.2",
        "203.248.252.2",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
        "2620:fe::fe",
        // IPv6: 전역 유니캐스트(2000::/3) 밖 전부, 그리고 문서용
        "::/3",
        "4000::/2",
        "8000::/1",
        "2001:db8::/32",
    ];
    for n in nets {
        match parse_net(n) {
            Some(Net::V4(r)) => s.v4.push(r),
            Some(Net::V6(r)) => s.v6.push(r),
            None => unreachable!("고정 표"),
        }
    }
    s.normalize();
    s
}

pub fn v4_text(r: V4) -> String {
    if r.0 == r.1 {
        Ipv4Addr::from(r.0).to_string()
    } else {
        format!("{}-{}", Ipv4Addr::from(r.0), Ipv4Addr::from(r.1))
    }
}
