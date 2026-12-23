//! DNS 거름 장치: 이 PC 안에서만 듣는 작은 DNS 중계기. 목록에 오른 이름에는 "없는 주소"로 바로 답하고,
//! 나머지는 받은 그대로 원래 DNS 서버에 넘긴다. OS 설정은 만지지 않는다(그 일은 `win::nrpt`).
//!
//! 지키는 것: 막을 이름의 답은 어떤 경우에도 바깥을 기다리지 않는다. Windows 가 답이 늦다고 두 번째 서버(원래 DNS)에
//! 묻는 일이 없어야 막힌다. 막지 않는 이름도 `TOTAL` 안에 반드시 답한다 — 한 번 늦으면 Windows 가 한동안 두 번째 서버만 쓴다. 반대로 이 장치가 죽으면 Windows 가 두 번째 서버로 넘어가 인터넷은 끊기지 않는다.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use threat::domain::{blocked_reply, failed_reply, question, NameFilter};
use threat::store::HitKey;

/// 듣는 주소. 127.0.0.1:53 은 다른 프로그램(인터넷 연결 공유·광고 차단기)이 쓰는 일이 많아 비켜 간다
pub const LISTEN: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(127, 77, 53, 1)), 53);
/// 질의 하나에 답할 때까지의 상한. Windows 는 1초 뒤 다음 서버에 묻는다
const TOTAL: Duration = Duration::from_millis(900);
/// TCP 는 Windows 가 UDP 답이 잘렸을 때만 쓴다
const TOTAL_TCP: Duration = Duration::from_secs(4);
/// 답이 없으면 같은 어댑터의 다음 서버에도 묻기까지
const STEP: Duration = Duration::from_millis(250);
/// 뒤 어댑터의 답을 받은 뒤, 앞 어댑터(Windows 가 먼저 쓰는 쪽)를 더 기다리는 시간.
/// 요즘 답을 거른 적이 있는 어댑터는 평소 답하던 시간의 세 배로 줄인다 — 바깥 이름을 버리는 VPN 이 모든 사이트를 늦추지 않게
const HOLD: Duration = Duration::from_millis(500);
/// 줄여도 이만큼은 기다린다
const HOLD_MIN: Duration = Duration::from_millis(150);
/// 한동안 답이 없던 어댑터라도 "그런 이름 없음"을 믿기 전에 기다리는 시간
const GRACE: Duration = Duration::from_millis(300);
/// 서로 다른 이름 이만큼에 잇달아 답이 없으면 뒤로 미룬다. Windows 는 이름 하나에 A 와 AAAA 를 함께 물으므로 이름으로 센다
const MISSES: usize = 3;
/// 이보다 짧게 기다렸으면 답이 없었다고 치지 않는다
const FAIR: Duration = Duration::from_millis(400);
/// 뒤로 미루는 시간
const SKIP: Duration = Duration::from_secs(30);
/// 넘기는 중인 질의 상한. 넘으면 실패로 답한다(프로그램이 다시 묻는다)
const MAX_BUSY: usize = 256;
/// 원래 서버를 기다리는 스레드 상한(답을 돌려준 뒤에도 죽은 서버를 기다리는 것까지)
const MAX_ASKS: usize = 1024;
/// 그 가운데 서버 하나의 몫. 답이 없는 서버들이 살아 있는 서버의 자리까지 차지하지 못하게
const MAX_ONE: usize = MAX_ASKS / 4;
/// TCP 연결은 따로 센다 — 연결만 열어 둔 상대가 UDP 를 막지 못하게
const MAX_TCP: usize = 32;
const TCP_LIFE: Duration = Duration::from_secs(10);
/// 켜졌는지 확인하는 질의의 끝 이름. `.invalid` 는 표준이 비워 둔 이름이라 새어 나가도 아무 데도 닿지 않는다
const PROBE: &str = ".check.story-firewall.invalid";
/// 아직 적지 않은 막힌 이름의 상한
const MAX_HITS: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum State {
    #[default]
    Off,
    /// 켜라고 했고 아직 걸리지 않음
    Starting,
    On,
    Failed(String),
}

/// 원래 서버가 답하는지(UDP 만 — TCP 를 거절하는 공유기가 흔하다)
#[derive(Default)]
struct Health {
    /// 네트워크가 바뀔 때마다 오른다. 옛 네트워크에서 보낸 질의의 결과는 버린다
    epoch: u64,
    of: HashMap<SocketAddr, Seen>,
}
#[derive(Default)]
struct Seen {
    /// 마지막 답 뒤로 답이 없던 이름(지문)
    missed: Vec<u64>,
    last_miss: Option<Instant>,
    last_ok: Option<Instant>,
    /// 평소 답하는 데 걸린 시간
    took: Option<Duration>,
    /// 지금 기다리는 중인 질의
    flying: usize,
}
impl Health {
    fn bad(&self, a: &SocketAddr) -> bool {
        self.of.get(a).is_some_and(|h| {
            h.missed.len() >= MISSES && h.last_miss.is_some_and(|t| t.elapsed() < SKIP)
        })
    }
    /// 뒤 어댑터가 이미 답했을 때 이 어댑터(서버들)를 더 기다려 줄 시간
    fn hold(&self, ups: &[SocketAddr], dead: bool) -> Duration {
        let of = || ups.iter().filter_map(|a| self.of.get(a));
        if dead {
            // 이 네트워크에서 한 번도 답한 적이 없으면 기다릴 까닭이 없다
            return if of().any(|h| h.last_ok.is_some()) {
                HOLD_MIN
            } else {
                Duration::ZERO
            };
        }
        if !of().any(|h| h.last_miss.is_some_and(|t| t.elapsed() < SKIP)) {
            return HOLD;
        }
        let took = of().filter_map(|h| h.took).max();
        took.map_or(HOLD_MIN, |t| (t * 3).clamp(HOLD_MIN, HOLD))
    }
    /// 이 서버에 하나 더 물어도 되는가
    fn fly(&mut self, a: SocketAddr, epoch: u64) -> bool {
        // 그사이 네트워크가 바뀌었으면 세지 않는다: `land` 도 내리지 않으므로 세면 영영 남는다
        if epoch != self.epoch {
            return true;
        }
        let h = self.of.entry(a).or_default();
        let ok = h.flying < MAX_ONE;
        h.flying += usize::from(ok);
        ok
    }
    fn land(&mut self, a: SocketAddr, epoch: u64) {
        if let Some(h) = self.of.get_mut(&a).filter(|_| epoch == self.epoch) {
            h.flying = h.flying.saturating_sub(1);
        }
    }
    fn note(&mut self, a: SocketAddr, epoch: u64, sent: Instant, name: u64, ok: bool) {
        if epoch != self.epoch {
            return;
        }
        let h = self.of.entry(a).or_default();
        let now = Instant::now();
        if ok {
            let t = now - sent;
            h.missed.clear();
            h.last_ok = Some(now);
            // 느려지면 바로, 빨라지면 천천히 따라간다
            h.took = Some(h.took.map_or(t, |o| t.max((o * 7 + t) / 8)));
        } else if h.last_ok.is_none_or(|t| t < sent) {
            // 기다리는 사이 다른 이름에 답했으면 서버가 아니라 그 이름이 늦은 것이다
            if h.last_miss.is_some_and(|t| t.elapsed() >= SKIP) {
                h.missed.clear();
            }
            h.last_miss = Some(now);
            if h.missed.len() < MISSES && !h.missed.contains(&name) {
                h.missed.push(name);
            }
        }
    }
}

/// 엔진과 거름 장치가 함께 보는 것
#[derive(Default)]
pub struct Gate {
    want: AtomicBool,
    filter: RwLock<Arc<NameFilter>>,
    /// 어댑터마다 한 묶음. 앞의 것이 Windows 가 먼저 쓰는 어댑터
    ups: RwLock<Vec<Vec<SocketAddr>>>,
    health: Mutex<Health>,
    asks: AtomicUsize,
    probe: Mutex<Option<(String, bool)>>,
    /// 거름 장치를 돌릴 수 없게 된 까닭(스레드가 죽음)
    dead: Mutex<Option<String>>,
    state: RwLock<State>,
    hits: Mutex<HashMap<String, (i64, i64, i64)>>,
    busy: AtomicUsize,
    tcp: AtomicUsize,
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// 잠금을 쥔 스레드가 패닉해도 이름 풀이는 이어 간다
macro_rules! lock {
    ($e:expr) => {
        $e.unwrap_or_else(|p| p.into_inner())
    };
}

impl Gate {
    pub fn want(&self) -> bool {
        self.want.load(Ordering::SeqCst)
    }
    pub fn set_want(&self, on: bool) {
        if self.want.swap(on, Ordering::SeqCst) != on {
            self.set_state(State::Starting);
        }
    }
    /// 거름 장치 스레드가 끝나 버렸다: 다시 시작할 때까지 켜졌다고 하지 않는다
    pub fn set_dead(&self, why: &str) {
        *lock!(self.dead.lock()) = Some(why.into());
        self.set_state(State::Starting);
    }
    pub fn state(&self) -> State {
        lock!(self.state.read()).clone()
    }
    /// 끈 뒤에 늦게 온 "켜짐"이 화면에 남지 않게 한다
    pub fn set_state(&self, s: State) {
        let dead = lock!(self.dead.lock()).clone();
        let mut g = lock!(self.state.write());
        *g = match dead {
            _ if !self.want() => State::Off,
            Some(e) => State::Failed(e),
            None => s,
        };
    }
    pub fn set_filter(&self, f: NameFilter) {
        *lock!(self.filter.write()) = Arc::new(f);
    }
    pub fn filter(&self) -> Arc<NameFilter> {
        lock!(self.filter.read()).clone()
    }
    /// 원래 DNS 서버. 자기 자신에게 되묻지 않게 거른다
    pub fn set_ups(&self, v: Vec<Vec<SocketAddr>>) {
        let v: Vec<Vec<SocketAddr>> = v
            .into_iter()
            .map(|g| g.into_iter().filter(|a| *a != LISTEN).collect::<Vec<_>>())
            .filter(|g| !g.is_empty())
            .collect();
        let mut u = lock!(self.ups.write());
        if *u != v {
            // 네트워크가 바뀌었다: 전에 답이 없던 서버도 다시 묻는다
            let mut h = lock!(self.health.lock());
            h.epoch += 1;
            h.of.clear();
            *u = v;
        }
    }
    pub fn ups(&self) -> Vec<Vec<SocketAddr>> {
        lock!(self.ups.read()).clone()
    }
    /// 어댑터마다의 형편과 지금 네트워크의 번호.
    /// 답하지 않던 서버는 빼지 않고 뒤로 미룬다 — 빼면 그 어댑터만 아는 이름이 "없는 이름"이 된다
    fn order(&self) -> (Vec<Line>, u64) {
        let ups = lock!(self.ups.read());
        let h = lock!(self.health.lock());
        let v = ups
            .iter()
            .map(|g| {
                let mut ups = g.clone();
                ups.sort_by_key(|a| h.bad(a));
                let dead = ups.iter().all(|a| h.bad(a));
                Line {
                    dead,
                    hold: h.hold(&ups, dead),
                    ups,
                    at: 0,
                    wait: 0,
                    best: None,
                }
            })
            .collect();
        (v, h.epoch)
    }
    /// 확인 질의를 시작한다: 이 이름을 Windows 의 이름 풀이로 물으면 된다
    pub fn start_probe(&self) -> String {
        static N: AtomicUsize = AtomicUsize::new(0);
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let n = N.fetch_add(1, Ordering::SeqCst);
        let name = format!("p{ns:x}-{n:x}{PROBE}");
        *lock!(self.probe.lock()) = Some((name.clone(), false));
        name
    }
    /// 확인 질의가 이 장치에 왔는가
    pub fn probed(&self) -> bool {
        lock!(self.probe.lock()).as_ref().is_some_and(|p| p.1)
    }
    fn count(&self, name: &str) {
        let now = unix_now();
        let mut h = lock!(self.hits.lock());
        if let Some(x) = h.get_mut(name) {
            x.0 += 1;
            x.2 = now;
        } else if h.len() < MAX_HITS {
            h.insert(name.into(), (1, now, now));
        }
    }
    /// 그동안 막은 이름을 넘겨주고 비운다. 어느 프로그램이 물었는지는 알 수 없다(Windows 가 대신 묻는다)
    pub fn take_hits(&self) -> HashMap<HitKey, (i64, i64, i64, u16)> {
        std::mem::take(&mut *lock!(self.hits.lock()))
            .into_iter()
            .map(|(value, (n, a, b))| {
                let k = HitKey {
                    kind: "domain",
                    value,
                    app: String::new(),
                    dir: "out",
                };
                (k, (n, a, b, 53))
            })
            .collect()
    }
    /// 적지 못한 기록을 돌려놓는다
    pub fn put_back(&self, rows: HashMap<HitKey, (i64, i64, i64, u16)>) {
        let mut h = lock!(self.hits.lock());
        for (k, (n, a, b, _)) in rows {
            if h.len() >= MAX_HITS && !h.contains_key(&k.value) {
                continue;
            }
            let x = h.entry(k.value).or_insert((0, a, b));
            *x = (x.0 + n, x.1.min(a), x.2.max(b));
        }
    }
    /// 바로 답할 수 있으면(막을 이름) 그 답
    fn blocked(&self, msg: &[u8]) -> Option<Vec<u8>> {
        let q = question(msg)?;
        if q.name.ends_with(PROBE) {
            if let Some(p) = lock!(self.probe.lock()).as_mut() {
                p.1 |= p.0 == q.name;
            }
            return Some(blocked_reply(msg, &q));
        }
        if !self.want() {
            return None;
        }
        let f = self.filter();
        let hit = f.hit(&q.name)?;
        self.count(hit);
        Some(blocked_reply(msg, &q))
    }
}

/// "처리 실패" 답. 이름을 읽지 못한 질의에도 답한다 — 답이 없으면 Windows 가 이 장치를 죽은 것으로 본다
fn failed(msg: &[u8]) -> Option<Vec<u8>> {
    if let Some(q) = question(msg) {
        return Some(failed_reply(msg, &q));
    }
    let h = msg.get(..12)?;
    let mut r = vec![0u8; 12];
    r[..2].copy_from_slice(&h[..2]);
    r[2] = 0x80 | (h[2] & 0x79);
    r[3] = 0x82;
    Some(r)
}

/// 보낸 질의에 대한 답인가: 번호가 같고, 답 표시가 있고, 질문을 되돌려 적었으면 그것도 같아야 한다
fn answers(msg: &[u8], r: &[u8]) -> bool {
    if msg.len() < 12 || r.len() < 12 || r[..2] != msg[..2] || r[2] & 0x80 == 0 {
        return false;
    }
    match question(msg) {
        Some(q) if r[4..6] == [0, 1] => r
            .get(12..q.end)
            .is_some_and(|x| x.eq_ignore_ascii_case(&msg[12..q.end])),
        // 오류 답은 질문을 빼기도 한다
        Some(_) => r[4..6] == [0, 0] && r[3] & 0x0F != 0,
        None => true,
    }
}

/// 남은 시간. 다 됐으면 시간 초과
fn left(end: Instant) -> std::io::Result<Duration> {
    let d = end.saturating_duration_since(Instant::now());
    if d < Duration::from_millis(1) {
        Err(std::io::ErrorKind::TimedOut.into())
    } else {
        Ok(d)
    }
}

fn ask_udp(msg: &[u8], up: SocketAddr, end: Instant) -> std::io::Result<Vec<u8>> {
    let any: SocketAddr = if up.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    // 질의마다 새 소켓 = 새 포트. connect 하면 다른 곳에서 온 답은 OS 가 버린다
    let s = UdpSocket::bind(any)?;
    s.connect(up)?;
    s.send(msg)?;
    let mut buf = vec![0u8; 65_535];
    loop {
        s.set_read_timeout(Some(left(end)?))?;
        let n = s.recv(&mut buf)?;
        if answers(msg, &buf[..n]) {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

/// 한 바이트씩 흘려 보내도 `end` 를 넘기지 못한다
fn fill(s: &mut TcpStream, b: &mut [u8], end: Instant) -> std::io::Result<()> {
    let mut at = 0;
    while at < b.len() {
        s.set_read_timeout(Some(left(end)?))?;
        match s.read(&mut b[at..])? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => at += n,
        }
    }
    Ok(())
}
fn read_tcp(s: &mut TcpStream, end: Instant) -> std::io::Result<Vec<u8>> {
    let mut n = [0u8; 2];
    fill(s, &mut n, end)?;
    let mut b = vec![0u8; u16::from_be_bytes(n) as usize];
    fill(s, &mut b, end)?;
    Ok(b)
}
fn write_tcp(s: &mut TcpStream, b: &[u8]) -> std::io::Result<()> {
    let n = u16::try_from(b.len()).map_err(|_| std::io::ErrorKind::InvalidData)?;
    let mut v = n.to_be_bytes().to_vec();
    v.extend_from_slice(b);
    s.write_all(&v)
}
fn ask_tcp(msg: &[u8], up: SocketAddr, end: Instant) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect_timeout(&up, left(end)?)?;
    s.set_write_timeout(Some(left(end)?))?;
    write_tcp(&mut s, msg)?;
    let r = read_tcp(&mut s, end)?;
    if answers(msg, &r) {
        Ok(r)
    } else {
        Err(std::io::ErrorKind::InvalidData.into())
    }
}

type Ask = fn(&[u8], SocketAddr, Instant) -> std::io::Result<Vec<u8>>;

/// 답의 쓸모. 작을수록 낫다
fn rank(r: &[u8]) -> u8 {
    match r[3] & 0x0F {
        // 답이 하나라도 있거나 잘린 답(TCP 로 다시 묻는다)
        0 if r[6..8] != [0, 0] || r[2] & 2 != 0 => 0,
        // 이름은 있으나 그 종류가 없음
        0 => 1,
        // 그런 이름 없음
        3 => 2,
        _ => 3,
    }
}

/// 어댑터 사이에서 견주는 등급. A 는 주소가 빈 답을 이긴다(모르는 이름에 빈 답을 주는 DNS 가 있다).
/// 나머지(AAAA·HTTPS 등)는 "그 종류 없음"도 이름을 안다는 답으로 친다: 사내 이름에 AAAA 가 없다는 VPN 의 답을
/// 바깥 AAAA 로 덮으면 사내 서비스가 바깥으로 연결된다
fn class(rank: u8, a: bool) -> u8 {
    if rank == 1 && !a {
        0
    } else {
        rank
    }
}

/// 어댑터 하나에 묻는 중의 형편
struct Line {
    ups: Vec<SocketAddr>,
    /// 모두 답이 없던 어댑터: 다른 답이 있으면 기다리지 않는다
    dead: bool,
    /// 뒤 어댑터가 이미 답했을 때 더 기다려 줄 시간
    hold: Duration,
    /// 다음에 물을 서버의 자리, 기다리는 중인 수
    at: usize,
    wait: usize,
    best: Option<(u8, Vec<u8>)>,
}
impl Line {
    /// 이 어댑터에서 더 나은 답이 올 일이 없다
    fn done(&self) -> bool {
        self.best.as_ref().is_some_and(|b| b.0 < 3) || (self.at >= self.ups.len() && self.wait == 0)
    }
    /// 물은 서버 하나가 끝났다
    fn take(&mut self, r: std::io::Result<Vec<u8>>) {
        self.wait -= 1;
        if let Ok(r) = r {
            let k = rank(&r);
            if self.best.as_ref().is_none_or(|b| k < b.0) {
                self.best = Some((k, r));
            }
        }
    }
}

/// 원래 서버에 묻는다. Windows 가 하듯 어댑터마다 하나씩 함께 묻고, 답이 없으면 그 어댑터의 다음 서버에 겹쳐 묻는다.
/// 고르는 차례: 이름을 아는 답(주소나 "그 종류 없음") > "그런 이름 없음" > 처리 실패. 같으면 Windows 가 먼저 쓰는
/// 어댑터의 답 — 회사 VPN 이 아는 이름을 바깥 답으로 덮지 않는다. `total` 안에 반드시 끝난다
fn forward(gate: &Arc<Gate>, msg: &[u8], how: Ask, udp: bool, total: Duration) -> Option<Vec<u8>> {
    let end = Instant::now() + total;
    let (mut lines, epoch) = gate.order();
    let q = question(msg);
    let a = q.as_ref().is_some_and(|q| q.qtype == 1);
    // 실패를 이름으로 세기 위한 지문
    let name = {
        let mut h = std::hash::DefaultHasher::new();
        q.map(|q| q.name).hash(&mut h);
        h.finish()
    };
    let shared: Arc<[u8]> = msg.into();
    let (tx, rx) = mpsc::channel::<(usize, std::io::Result<Vec<u8>>)>();
    let mut next = Instant::now();
    // 그 등급의 답을 처음 얻은 때
    let mut got = [None::<Instant>; 4];
    // 지금까지 가장 나은 답의 등급과 어댑터
    let mut lead = None::<(u8, usize)>;
    loop {
        let now = Instant::now();
        if now >= end {
            break;
        }
        // 기다리기를 끝낼지 정하기 전에, 이미 와 있는 답은 모두 본다(함께 도착한 앞 어댑터의 답을 버리지 않는다)
        while let Ok((i, r)) = rx.try_recv() {
            lines[i].take(r);
        }
        let step = now >= next;
        for (i, l) in lines.iter_mut().enumerate() {
            // 쓸 답이 왔으면, 그 답 때문에 기다려 주는 어댑터만 재촉한다
            let hurry = match lead {
                Some((0, b)) => i < b,
                Some((1, _)) => true,
                _ => false,
            };
            // 때가 됐거나, 물은 서버가 모두 실패했거나, 다른 어댑터가 벌써 답했으면 다음 서버로
            if l.done() || l.at >= l.ups.len() || !(step || l.wait == 0 || hurry) {
                continue;
            }
            // 자리가 없으면 다음 바퀴에 다시 본다
            let Some(one) = Busy::take(gate, |g| &g.asks, MAX_ASKS) else {
                continue;
            };
            let up = l.ups[l.at];
            l.at += 1;
            if !lock!(gate.health.lock()).fly(up, epoch) {
                continue;
            }
            let (tx, m, g) = (tx.clone(), shared.clone(), gate.clone());
            let went = spawn("dns-ask", move || {
                let _one = one;
                let sent = Instant::now().min(end);
                let r = how(&m, up, end);
                let mut h = lock!(g.health.lock());
                h.land(up, epoch);
                if udp && (r.is_ok() || end - sent >= FAIR) {
                    h.note(up, epoch, sent, name, r.is_ok());
                }
                drop(h);
                let _ = tx.send((i, r));
            });
            if went.is_ok() {
                l.wait += 1;
            } else {
                lock!(gate.health.lock()).land(up, epoch);
            }
        }
        if step {
            next = now + STEP;
        }
        // 등급과 어댑터 차례
        let best = lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| l.best.as_ref().map(|b| (class(b.0, a), i)))
            .min();
        lead = best;
        // 어댑터마다 언제까지 기다릴지. 가장 늦은 것까지 기다린다
        if let Some((k, _)) = best {
            if got[k as usize]
                .replace(got[k as usize].unwrap_or(now))
                .is_none()
                && k < 2
            {
                // 쓸 답이 처음 왔다: 앞 어댑터의 다음 서버에 때를 기다리지 않고 바로 묻는다
                next = now;
            }
        }
        let from = |k: usize| got[k].unwrap_or(now);
        let until = lines
            .iter()
            .enumerate()
            .filter(|(_, l)| !l.done())
            .filter_map(|(j, l)| match best {
                // 앞 어댑터만
                Some((0, i)) => (j < i).then(|| from(0) + l.hold),
                // A 의 빈 답: 주소를 아는 어댑터가 있을 수 있다
                Some((1, _)) => Some(from(1) + l.hold),
                // "없음"은 살아 있는 어댑터가 모두 답할 때까지 믿지 않는다
                Some((2, _)) if l.dead => Some(from(2) + GRACE),
                _ => Some(end),
            })
            .max()
            .filter(|t| *t > now);
        let Some(until) = until else { break };
        let mut until = until.min(end);
        if lines.iter().any(|l| !l.done() && l.at < l.ups.len()) {
            until = until.min(next);
        }
        let Ok((i, r)) = rx.recv_timeout(until.saturating_duration_since(now)) else {
            continue;
        };
        lines[i].take(r);
    }
    lines
        .into_iter()
        .filter_map(|l| l.best)
        .min_by_key(|b| class(b.0, a))
        .map(|b| b.1)
        .or_else(|| failed(msg))
}

/// 넘기는 중인 수를 세고, 끝나면 돌려놓는다
struct Busy(Arc<Gate>, fn(&Gate) -> &AtomicUsize);
impl Busy {
    fn take(g: &Arc<Gate>, which: fn(&Gate) -> &AtomicUsize, max: usize) -> Option<Busy> {
        // 넘쳤어도 세고 나서 돌려놓는다(Drop)
        let n = which(g).fetch_add(1, Ordering::SeqCst);
        let b = Busy(g.clone(), which);
        (n < max).then_some(b)
    }
}
impl Drop for Busy {
    fn drop(&mut self) {
        (self.1)(&self.0).fetch_sub(1, Ordering::SeqCst);
    }
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name(name.into())
        .stack_size(256 * 1024)
        .spawn(f)
        .map(|_| ())
}

fn udp_loop(gate: Arc<Gate>, sock: Arc<UdpSocket>, stop: Arc<AtomicBool>) {
    let mut buf = vec![0u8; 65_535];
    while !stop.load(Ordering::SeqCst) {
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(x) => x,
            Err(e) => {
                // 묻고 바로 닫은 상대에게 답하면 다음 받기가 오류로 온다(Windows). 멈추지 않는다
                if !matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                continue;
            }
        };
        let msg = &buf[..n];
        if let Some(r) = gate.blocked(msg) {
            let _ = sock.send_to(&r, from);
            continue;
        }
        // 답(QR=1)이거나 머리도 안 되는 것은 버린다 — 서로 답을 주고받는 고리가 생기지 않게
        if n < 12 || msg[2] & 0x80 != 0 {
            continue;
        }
        let msg = msg.to_vec();
        let busy = Busy::take(&gate, |g| &g.busy, MAX_BUSY);
        // 소켓은 빌려만 준다 — 끈 뒤에도 쥐고 있으면 다시 켤 때 포트를 잡지 못한다
        let s: Weak<UdpSocket> = Arc::downgrade(&sock);
        let (g, m) = (gate.clone(), msg.clone());
        let sent = busy.is_some()
            && spawn("dns-fwd", move || {
                let _busy = busy;
                let r = forward(&g, &m, ask_udp, true, TOTAL);
                if let (Some(r), Some(s)) = (r, s.upgrade()) {
                    let _ = s.send_to(&r, from);
                }
            })
            .is_ok();
        if !sent {
            if let Some(r) = failed(&msg) {
                let _ = sock.send_to(&r, from);
            }
        }
    }
}

fn tcp_loop(gate: Arc<Gate>, l: TcpListener, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::SeqCst) {
        let Ok((mut s, _)) = l.accept() else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        let Some(busy) = Busy::take(&gate, |g| &g.tcp, MAX_TCP) else {
            continue;
        };
        let g = gate.clone();
        let _ = spawn("dns-tcp", move || {
            let _busy = busy;
            let _ = s.set_nonblocking(false);
            let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
            let end = Instant::now() + TCP_LIFE;
            // 한 연결로 여러 번 물을 수 있다
            for _ in 0..100 {
                let Ok(msg) = read_tcp(&mut s, end) else {
                    break;
                };
                let r = g
                    .blocked(&msg)
                    .or_else(|| forward(&g, &msg, ask_tcp, false, TOTAL_TCP));
                if !r.is_some_and(|r| write_tcp(&mut s, &r).is_ok()) {
                    break;
                }
            }
        });
    }
}

/// 듣는 중인 장치. 놓으면 멈춘다
pub struct Server {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}
impl Server {
    pub fn start(gate: Arc<Gate>, addr: SocketAddr) -> std::io::Result<Server> {
        let udp = UdpSocket::bind(addr)?;
        udp.set_read_timeout(Some(Duration::from_millis(250)))?;
        let addr = udp.local_addr()?;
        let tcp = TcpListener::bind(addr)?;
        tcp.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let mut s = Server {
            addr,
            stop: stop.clone(),
            threads: Vec::new(),
        };
        let (g, st) = (gate.clone(), stop.clone());
        let udp = Arc::new(udp);
        s.threads.push(
            std::thread::Builder::new()
                .name("dns-udp".into())
                .spawn(move || udp_loop(g, udp, st))?,
        );
        s.threads.push(
            std::thread::Builder::new()
                .name("dns-accept".into())
                .spawn(move || tcp_loop(gate, tcp, stop))?,
        );
        Ok(s)
    }
    /// 듣는 스레드가 모두 살아 있는가
    pub fn alive(&self) -> bool {
        self.threads.iter().all(|t| !t.is_finished())
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use threat::domain::DomainSet;

    fn query(name: &str, id: u16) -> Vec<u8> {
        let mut m = id.to_be_bytes().to_vec();
        m.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for l in name.split('.') {
            m.push(l.len() as u8);
            m.extend(l.as_bytes());
        }
        m.extend([0, 0, 1, 0, 1]);
        m
    }
    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }
    /// 임의 포트의 TCP 쪽이 이미 쓰이는 중이면 다른 포트로 다시 연다
    fn serve(g: Arc<Gate>) -> Server {
        // Windows 러너에서 시험을 함께 돌리면 50번을 잇달아 못 여는 일이 있었다: 조금 쉬어 가며 더 해 보고 까닭을 보인다
        let mut why = String::new();
        for _ in 0..300 {
            match Server::start(g.clone(), any()) {
                Ok(s) => return s,
                Err(e) => why = e.to_string(),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("시험용 장치를 열지 못함: {why}")
    }
    fn any() -> SocketAddr {
        (Ipv4Addr::LOCALHOST, 0).into()
    }
    /// 가짜 원래 서버. `f` 가 답을 만든다(None = 답하지 않음)
    fn upstream(
        f: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        let s = UdpSocket::bind(any()).unwrap();
        let a = s.local_addr().unwrap();
        let n = Arc::new(AtomicUsize::new(0));
        let c = n.clone();
        std::thread::spawn(move || {
            let mut b = [0u8; 2048];
            while let Ok((k, from)) = s.recv_from(&mut b) {
                c.fetch_add(1, Ordering::SeqCst);
                for r in f(&b[..k]) {
                    let _ = s.send_to(&r, from);
                }
            }
        });
        (a, n)
    }
    fn ok(m: &[u8]) -> Vec<u8> {
        let mut r = m.to_vec();
        r[2] |= 0x80;
        r[7] = 1;
        r.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 93, 1, 2, 3]);
        r
    }
    fn gate(ups: Vec<Vec<SocketAddr>>) -> Arc<Gate> {
        let g = Gate::default();
        g.set_want(true);
        g.set_filter(NameFilter {
            sets: vec![("t", Arc::new(DomainSet::new(vec!["evil.com".into()])))],
            free: ["ok.evil.com".to_string()].into(),
        });
        g.set_ups(ups);
        Arc::new(g)
    }
    fn ask(s: &Server, m: &[u8]) -> Vec<u8> {
        let c = UdpSocket::bind(any()).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        c.send_to(m, s.addr).unwrap();
        let mut b = [0u8; 2048];
        let n = c.recv(&mut b).unwrap();
        b[..n].to_vec()
    }

    #[test]
    fn listed_names_are_answered_here_and_others_pass_unchanged() {
        let (up, asked) = upstream(|m| vec![ok(m)]);
        let g = gate(vec![vec![up]]);
        let s = serve(g.clone());
        for n in ["evil.com", "WWW.Evil.com"] {
            let r = ask(&s, &query(n, 7));
            assert_eq!((&r[..2], r[3] & 15), (&[0u8, 7][..], 0));
            assert!(r.ends_with(&[0, 4, 0, 0, 0, 0]), "{n}");
        }
        assert_eq!(
            asked.load(Ordering::SeqCst),
            0,
            "막을 이름은 밖에 묻지 않는다"
        );
        for n in ["good.com", "ok.evil.com", "notevil.com"] {
            let q = query(n, 9);
            assert_eq!(ask(&s, &q), ok(&q), "{n}");
        }
        assert_eq!(asked.load(Ordering::SeqCst), 3);
        let h = g.take_hits();
        assert_eq!(h.len(), 1);
        let (k, v) = h.iter().next().unwrap();
        assert_eq!((k.kind, k.value.as_str(), v.0), ("domain", "evil.com", 2));
        assert!(g.take_hits().is_empty());
    }

    /// 원래 서버가 답하지 않아도 막을 이름의 답은 늦어지지 않는다(늦으면 Windows 가 다른 서버에 묻는다)
    #[test]
    fn blocked_answers_never_wait_for_a_dead_server() {
        let (dead, _) = upstream(|_| vec![]);
        let (up, _) = upstream(|m| vec![ok(m)]);
        let s = serve(gate(vec![vec![dead, up]]));
        let c = UdpSocket::bind(any()).unwrap();
        for i in 0..100 {
            c.send_to(&query("slow.example", i), s.addr).unwrap();
        }
        let t = Instant::now();
        ask(&s, &query("evil.com", 1));
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "{:?}",
            t.elapsed()
        );
        let q = query("good.com", 3);
        assert_eq!(ask(&s, &q), ok(&q), "죽은 서버 다음 서버가 답한다");
    }

    /// 번호나 질문이 다른 답(가로채기 시도)은 버리고 진짜 답을 기다린다
    #[test]
    fn forged_answers_are_ignored() {
        let (up, _) = upstream(|m| {
            let mut wrong_id = ok(m);
            wrong_id[1] ^= 1;
            let other = ok(&query("other.example", 5));
            vec![wrong_id, other, ok(m)]
        });
        let s = serve(gate(vec![vec![up]]));
        let q = query("good.com", 5);
        assert_eq!(ask(&s, &q), ok(&q));
    }

    #[test]
    fn a_failing_server_is_passed_over_and_total_failure_is_said() {
        let (bad, _) = upstream(|m| {
            let mut r = m.to_vec();
            r[2] |= 0x80;
            r[3] = 2;
            vec![r]
        });
        let (up, _) = upstream(|m| vec![ok(m)]);
        let g = gate(vec![vec![bad, up]]);
        let s = serve(g.clone());
        let q = query("good.com", 4);
        assert_eq!(ask(&s, &q), ok(&q));
        for ups in [vec![vec![bad]], vec![]] {
            g.set_ups(ups);
            assert_eq!(ask(&s, &q)[3] & 15, 2);
        }
        // 풀면 바로 풀린다
        let mut f = (*g.filter()).clone();
        f.free.insert("evil.com".into());
        g.set_filter(f);
        g.set_ups(vec![vec![up]]);
        let q = query("evil.com", 6);
        assert_eq!(ask(&s, &q), ok(&q));
    }

    #[test]
    fn tcp_works_and_junk_does_not_stop_it() {
        let l = TcpListener::bind(any()).unwrap();
        let up = l.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut c, _)) = l.accept() {
                let m = read_tcp(&mut c, soon()).unwrap();
                write_tcp(&mut c, &ok(&m)).unwrap();
            }
        });
        let s = serve(gate(vec![vec![up]]));
        let c = UdpSocket::bind(any()).unwrap();
        for j in [&[][..], &[0; 5], &[0xFF; 600]] {
            c.send_to(j, s.addr).unwrap();
        }
        let mut t = TcpStream::connect(s.addr).unwrap();
        for n in ["evil.com", "good.com"] {
            let q = query(n, 8);
            write_tcp(&mut t, &q).unwrap();
            let r = read_tcp(&mut t, soon()).unwrap();
            if n == "good.com" {
                assert_eq!(r, ok(&q));
            } else {
                assert!(r.ends_with(&[0, 4, 0, 0, 0, 0]));
            }
        }
        assert!(s.alive());
        assert_eq!(ask(&s, &query("evil.com", 1))[1], 1);
    }

    #[test]
    fn turning_off_wins_over_a_late_on() {
        let g = Gate::default();
        g.set_want(true);
        assert_eq!(g.state(), State::Starting);
        g.set_state(State::On);
        g.set_want(false);
        g.set_state(State::On);
        assert_eq!(g.state(), State::Off);
        g.set_ups(vec![vec![LISTEN]]);
        assert!(g.ups().is_empty(), "자기 자신에게 되묻지 않는다");
    }

    fn none(m: &[u8]) -> Vec<u8> {
        let mut r = m.to_vec();
        r[2] |= 0x80;
        r[3] = 3;
        r
    }

    /// 어떤 이름도 1초 안에 답한다. 한 번 늦으면 Windows 가 한동안 막지 않는 서버만 쓴다
    #[test]
    fn every_query_is_answered_within_a_second() {
        let dead = || upstream(|_| vec![]).0;
        let g = gate(vec![vec![dead(), dead(), dead()], vec![dead(), dead()]]);
        let s = serve(g.clone());
        let odd = {
            let mut m = query("good.com", 2);
            m[13] = 0xFF; // 아스키가 아닌 이름
            m
        };
        for m in [query("good.com", 1), odd] {
            let t = Instant::now();
            let r = ask(&s, &m);
            assert_eq!((r[1], r[3] & 15), (m[1], 2));
            assert!(
                t.elapsed() < Duration::from_millis(1000),
                "{:?}",
                t.elapsed()
            );
        }
    }

    /// 잇달아 답이 없는 서버는 뒤로 미루고, 네트워크가 바뀌면 다시 먼저 묻는다
    #[test]
    fn a_dead_server_is_asked_last_for_a_while() {
        let (dead, n) = upstream(|_| vec![]);
        let (up, _) = upstream(|m| vec![ok(m)]);
        let g = gate(vec![vec![dead, up]]);
        let s = serve(g.clone());
        for i in 1..=3 {
            ask(&s, &query(&format!("a{i}.com"), i));
            std::thread::sleep(TOTAL);
        }
        let t = Instant::now();
        ask(&s, &query("b.com", 4));
        assert!(
            t.elapsed() < Duration::from_millis(200),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(n.load(Ordering::SeqCst), 3);
        g.set_ups(vec![vec![dead]]);
        ask(&s, &query("c.com", 5));
        assert_eq!(n.load(Ordering::SeqCst), 4);
    }

    /// 이름 하나가 늦다고 그 어댑터를 빼지 않는다 — 빼면 멀쩡한 사이트가 "없는 이름"이 된다
    #[test]
    fn one_slow_name_does_not_take_an_adapter_out() {
        let slow = |m: &[u8]| {
            if m.windows(4).any(|w| w == b"slow") {
                return vec![];
            }
            vec![ok(m)]
        };
        let (wifi, _) = upstream(slow);
        let (vpn, _) = upstream(|m| vec![none(m)]);
        let s = serve(gate(vec![vec![wifi], vec![vpn]]));
        for i in 0..4 {
            ask(&s, &query(&format!("slow{i}.com"), i));
            let q = query("good.com", 100 + i);
            assert_eq!(ask(&s, &q), ok(&q));
        }
    }

    /// 두 어댑터가 다른 주소로 답하면 Windows 가 먼저 쓰는 쪽을 따른다
    #[test]
    fn the_first_adapter_wins() {
        let (vpn, _) = upstream(|m| {
            std::thread::sleep(Duration::from_millis(150));
            let mut r = ok(m);
            *r.last_mut().unwrap() = 99;
            vec![r]
        });
        let (wifi, _) = upstream(|m| vec![ok(m)]);
        let s = serve(gate(vec![vec![vpn], vec![wifi]]));
        let q = query("intra.corp", 1);
        assert_eq!(*ask(&s, &q).last().unwrap(), 99);
    }

    /// 사내 이름에 그 종류가 없다는 답을 바깥의 "없는 이름"으로 덮지 않는다. 느린 쪽도 기다린다
    #[test]
    fn a_missing_kind_is_not_a_missing_name() {
        let empty = |m: &[u8]| {
            let mut r = m.to_vec();
            r[2] |= 0x80;
            r
        };
        let (wifi, _) = upstream(|m| vec![none(m)]);
        let (vpn, _) = upstream(move |m| {
            std::thread::sleep(Duration::from_millis(500));
            vec![empty(m)]
        });
        let s = serve(gate(vec![vec![wifi], vec![vpn]]));
        let q = query("intra.corp", 1);
        assert_eq!(ask(&s, &q), empty(&q));
    }

    /// TCP 를 거절하는 공유기를 UDP 에서까지 탓하지 않는다. 기다리는 스레드는 세어 막는다
    #[test]
    fn tcp_failures_do_not_count_and_waiting_threads_do() {
        let (up, _) = upstream(|m| vec![ok(m)]);
        let g = gate(vec![vec![up]]);
        for i in 0..4 {
            forward(&g, &query("a.com", i), ask_tcp, false, TOTAL);
        }
        assert!(lock!(g.health.lock()).of[&up].missed.is_empty());
        // 앞에서 물은 스레드가 자리를 내놓은 뒤에 채운다
        while g.asks.load(Ordering::SeqCst) != 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        g.asks.store(MAX_ASKS, Ordering::SeqCst);
        let q = query("a.com", 9);
        assert_eq!(forward(&g, &q, ask_udp, true, TOTAL).unwrap()[3] & 15, 2);
        assert_eq!(g.asks.load(Ordering::SeqCst), MAX_ASKS);
    }

    /// VPN 안에서만 있는 이름: 다른 어댑터가 "없음"이라 해도 아는 쪽의 답을 쓴다
    #[test]
    fn another_adapter_may_know_the_name() {
        let (wifi, _) = upstream(|m| vec![none(m)]);
        let (vpn, _) = upstream(|m| {
            std::thread::sleep(Duration::from_millis(100));
            vec![ok(m)]
        });
        let g = gate(vec![vec![wifi], vec![vpn]]);
        let s = serve(g.clone());
        let q = query("intra.corp", 1);
        assert_eq!(ask(&s, &q), ok(&q));
        g.set_ups(vec![vec![wifi]]);
        let t = Instant::now();
        assert_eq!(ask(&s, &q), none(&q), "어댑터가 하나면 기다리지 않는다");
        assert!(t.elapsed() < Duration::from_millis(200));
    }

    /// TCP 연결만 열어 둔 상대가 다른 질의를 막지 못한다
    #[test]
    fn idle_connections_do_not_starve_udp() {
        let (up, _) = upstream(|m| vec![ok(m)]);
        let s = serve(gate(vec![vec![up]]));
        let _held: Vec<_> = (0..300)
            .filter_map(|_| TcpStream::connect_timeout(&s.addr, Duration::from_millis(200)).ok())
            .collect();
        let q = query("good.com", 1);
        assert_eq!(ask(&s, &q), ok(&q));
    }

    /// 넘기는 중인 질의가 있어도 끄고 바로 다시 켤 수 있다
    #[test]
    fn it_can_be_restarted_at_once() {
        let (dead, _) = upstream(|_| vec![]);
        let g = gate(vec![vec![dead]]);
        // 다른 시험의 임의 포트와 겹치지 않는 이 프로세스만의 루프백 주소
        let [_, _, x, y] = std::process::id().to_be_bytes();
        let a = SocketAddr::from(([127, 78, x, y], 20053));
        let s = Server::start(g.clone(), a).unwrap();
        let c = UdpSocket::bind(any()).unwrap();
        c.send_to(&query("good.com", 1), a).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        drop(s);
        Server::start(g, a).unwrap();
    }

    #[test]
    fn the_probe_says_whether_queries_really_arrive() {
        let g = gate(vec![]);
        let s = serve(g.clone());
        let old = g.start_probe();
        let name = g.start_probe();
        ask(&s, &query(&old, 1));
        assert!(!g.probed(), "지난 확인의 늦은 질의는 치지 않는다");
        ask(&s, &query(&name.to_uppercase(), 2));
        assert!(g.probed());
        assert!(g.take_hits().is_empty(), "막힌 기록에 남지 않는다");
    }

    #[test]
    fn a_dead_thread_is_never_shown_as_on() {
        let g = Gate::default();
        g.set_dead("멈춤");
        assert_eq!(g.state(), State::Off);
        g.set_want(true);
        g.set_state(State::On);
        assert_eq!(g.state(), State::Failed("멈춤".into()));
    }

    /// 이름마다 다르게 답하는 원래 서버. (이름, 종류) → (늦추는 ms, 답)
    fn smart(
        f: impl Fn(&str, u16, &[u8]) -> Option<(u64, Vec<u8>)> + Send + 'static,
    ) -> SocketAddr {
        let s = Arc::new(UdpSocket::bind(any()).unwrap());
        let a = s.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut b = [0u8; 2048];
            while let Ok((n, from)) = s.recv_from(&mut b) {
                let q = question(&b[..n]).unwrap();
                if let Some((ms, r)) = f(&q.name, q.qtype, &b[..n]) {
                    let s = s.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(ms));
                        let _ = s.send_to(&r, from);
                    });
                }
            }
        });
        a
    }
    fn ip(m: &[u8], last: u8) -> Vec<u8> {
        let mut r = ok(m);
        *r.last_mut().unwrap() = last;
        r
    }
    fn code(m: &[u8], c: u8) -> Vec<u8> {
        let mut r = m.to_vec();
        r[2] |= 0x80;
        r[3] = c;
        r
    }
    fn six(name: &str) -> Vec<u8> {
        let mut m = query(name, 7);
        let n = m.len();
        m[n - 3] = 28;
        m
    }
    fn go(g: &Arc<Gate>, m: &[u8]) -> Vec<u8> {
        forward(g, m, ask_udp, true, TOTAL).unwrap()
    }

    /// Windows 는 이름 하나에 A 와 AAAA 를 함께 묻는다. 늦은 이름 하나로 어댑터를 탓하지 않는다
    #[test]
    fn one_slow_name_counts_once() {
        let first = smart(|n, _, m| (n != "slow.example").then(|| (30, ip(m, 7))));
        let none = smart(|_, _, m| Some((0, code(m, 3))));
        let other = smart(|_, _, m| Some((0, ip(m, 99))));
        for second in [none, other] {
            let g = gate(vec![vec![first], vec![second]]);
            let g2 = g.clone();
            let t = std::thread::spawn(move || go(&g2, &six("slow.example")));
            go(&g, &query("slow.example", 1));
            t.join().unwrap();
            std::thread::sleep(TOTAL);
            assert_eq!(go(&g, &query("good.com", 2)).last(), Some(&7));
        }
    }

    /// 죽은 듯하던 어댑터만 아는 이름도 "없음"으로 끝내지 않는다
    #[test]
    fn a_line_thought_dead_still_gets_a_moment() {
        let a = smart(|n, _, m| (!n.starts_with("slow")).then(|| (100, ip(m, 7))));
        let b = smart(|_, _, m| Some((0, code(m, 3))));
        let g = gate(vec![vec![a], vec![b]]);
        for i in 0..3 {
            go(&g, &query(&format!("slow{i}.com"), i));
        }
        std::thread::sleep(Duration::from_millis(100));
        assert!(g.order().0[0].dead);
        assert_eq!(go(&g, &query("good.com", 9)).last(), Some(&7));
    }

    /// 사내 이름에만 답하는 VPN 이 바깥 사이트를 늦추지 않는다
    #[test]
    fn a_vpn_that_drops_public_names_does_not_slow_them() {
        let vpn = smart(|n, _, m| n.ends_with(".corp").then(|| (0, ip(m, 7))));
        let wifi = smart(|_, t, m| Some((0, if t == 1 { ip(m, 1) } else { code(m, 0) })));
        let g = gate(vec![vec![vpn], vec![wifi]]);
        for i in 0..4 {
            assert_eq!(go(&g, &query("mail.corp", 1)).last(), Some(&7));
            for m in [
                query(&format!("site{i}.example"), 1),
                six(&format!("site{i}.example")),
            ] {
                let t = Instant::now();
                go(&g, &m);
                // 처음 한 번은 거르는지 알 수 없다
                assert!(
                    i == 0 || t.elapsed() < Duration::from_millis(300),
                    "{:?}",
                    t.elapsed()
                );
            }
        }
    }

    /// 앞 어댑터가 그 이름을 알면(종류만 없음) 바깥 주소로 덮지 않는다
    #[test]
    fn a_known_name_is_not_answered_by_a_later_adapter() {
        let vpn = smart(|_, _, m| Some((20, code(m, 0))));
        let wifi = smart(|_, _, m| Some((0, ip(m, 99))));
        let g = gate(vec![vec![vpn], vec![wifi]]);
        let m = six("app.corp.example");
        assert_eq!(go(&g, &m), code(&m, 0));
    }

    /// 답이 없는 어댑터들이 자리를 다 차지해도 살아 있는 서버에는 묻는다
    #[test]
    fn dead_adapters_do_not_use_up_the_threads() {
        let ok = smart(|_, _, m| Some((0, ip(m, 1))));
        let mut v = vec![vec![ok]];
        v.extend((0..3).map(|_| vec![smart(|_, _, _| None)]));
        let g = gate(v);
        let bad = (0..600)
            .filter(|i| go(&g, &query(&format!("n{i}.com"), 1))[3] & 15 != 0)
            .count();
        assert_eq!(bad, 0);
    }

    /// 모르는 이름에 빈 답을 주는 앞 어댑터가 진짜 주소를 가리지 않는다
    #[test]
    fn an_empty_answer_does_not_hide_an_address() {
        let a = smart(|_, _, m| Some((0, code(m, 0))));
        let b = smart(|_, _, m| Some((60, ip(m, 1))));
        let g = gate(vec![vec![a], vec![b]]);
        assert_eq!(go(&g, &query("good.com", 1)).last(), Some(&1));
    }

    /// 안팎이 다르게 아는 이름: 처음이라 늦어도, 첫 DNS 가 멎었어도, 바깥 이름을 버려 왔어도 앞 어댑터의 주소를 쓴다
    #[test]
    fn split_names_keep_the_first_adapter() {
        let public = || smart(|_, _, m| Some((0, ip(m, 99))));
        let slow = smart(|n, _, m| Some((if n == "cold.corp" { 300 } else { 20 }, ip(m, 7))));
        let g = gate(vec![vec![slow], vec![public()]]);
        for i in 0..4 {
            go(&g, &query(&format!("w{i}.corp"), i));
        }
        assert_eq!(go(&g, &query("cold.corp", 9)).last(), Some(&7));

        let (dead, live) = (smart(|_, _, _| None), smart(|_, _, m| Some((20, ip(m, 7)))));
        let g = gate(vec![vec![dead, live], vec![public()]]);
        for i in 0..5 {
            assert_eq!(go(&g, &query(&format!("w{i}.corp"), i)).last(), Some(&7));
        }

        let picky = smart(|n, _, m| n.ends_with(".corp").then(|| (20, ip(m, 7))));
        let g = gate(vec![vec![picky], vec![public()]]);
        go(&g, &query("a.corp", 1));
        for i in 0..3 {
            go(&g, &query(&format!("site{i}.com"), i));
        }
        std::thread::sleep(TOTAL);
        assert!(g.order().0[0].dead);
        assert_eq!(go(&g, &query("b.corp", 1)).last(), Some(&7));
    }
}
