//! 도메인 차단의 Windows 쪽: 이름 풀이 규칙(NRPT) 하나로 이 PC 의 DNS 질의를 거름 장치에 보낸다.
//!
//! 네트워크 어댑터의 DNS 설정은 건드리지 않는다. 규칙은 휘발성(volatile) 키라 다시 부팅하면 사라진다.
//! 규칙에 원래 서버를 두 번째로 적어, 거름 장치가 죽으면 Windows 가 그쪽으로 넘어간다(인터넷 유지).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::*;

use super::wide;
use crate::dns_gate::{Gate, Server, State, LISTEN};

const LOCAL: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
/// 그룹 정책의 규칙. 이 키가 있기만 해도(비어 있어도) Windows 는 위의 규칙을 보지 않는다
const CLIENT_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
/// 우리 규칙의 이름(고정 — 지난번에 남은 것을 알아보고 지운다)
const OURS: &str = "{7C0B1D52-3E8A-4B7F-9A54-5F1277535301}";

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: 연 키를 한 번만 닫는다
        unsafe { RegCloseKey(self.0) };
    }
}
fn open(path: &str) -> Result<Option<Key>, String> {
    let p = wide(path);
    let mut k: HKEY = std::ptr::null_mut();
    // SAFETY: p 는 NUL 로 끝나는 지역 버퍼, k 는 지역 변수
    match unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, p.as_ptr(), 0, KEY_READ, &mut k) } {
        ERROR_SUCCESS => Ok(Some(Key(k))),
        ERROR_FILE_NOT_FOUND => Ok(None),
        e => Err(format!("이름 풀이 규칙을 읽지 못했습니다(오류 {e})")),
    }
}
fn children(k: &Key) -> Vec<String> {
    let mut v = Vec::new();
    for i in 0..1000 {
        let mut b = [0u16; 256];
        let mut n = b.len() as u32;
        // SAFETY: b·n 은 지역 변수, n 은 글자 수
        let r = unsafe {
            RegEnumKeyExW(
                k.0,
                i,
                b.as_mut_ptr(),
                &mut n,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if r == ERROR_NO_MORE_ITEMS {
            break;
        }
        if r == ERROR_SUCCESS {
            v.push(String::from_utf16_lossy(&b[..n as usize]));
        }
    }
    v
}
/// 글자 값(REG_SZ·REG_MULTI_SZ). 여러 줄은 줄바꿈으로 잇는다. 없으면 None
fn text(path: &str, name: &str) -> Result<Option<String>, String> {
    let (p, n) = (wide(path), wide(name));
    let mut b = vec![0u16; 2048];
    loop {
        let mut len = (b.len() * 2) as u32;
        // SAFETY: 모두 지역 버퍼, len 은 바이트 수. 모자라면 ERROR_MORE_DATA 와 필요한 크기가 온다
        let r = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                p.as_ptr(),
                n.as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_MULTI_SZ,
                std::ptr::null_mut(),
                b.as_mut_ptr() as *mut _,
                &mut len,
            )
        };
        return match r {
            ERROR_SUCCESS => Ok(Some(
                String::from_utf16_lossy(&b[..(len as usize / 2).min(b.len())])
                    .trim_end_matches('\0')
                    .replace('\0', "\n"),
            )),
            ERROR_FILE_NOT_FOUND => Ok(None),
            ERROR_MORE_DATA if b.len() < 1 << 20 => {
                b = vec![0u16; (len as usize / 2 + 2).max(b.len() * 2)];
                continue;
            }
            e => Err(format!("이름 풀이 규칙을 읽지 못했습니다(오류 {e})")),
        };
    }
}

/// 켤 수 없는 까닭: 다른 것이 이미 모든 이름을 가져가고 있다
fn conflict(adapters: &[(String, Vec<SocketAddr>)]) -> Result<(), String> {
    if open(POLICY)?.is_some() {
        return Err(
            "이 PC 에 그룹 정책(회사 정책이나 다른 프로그램)의 이름 풀이 규칙 자리가 있어 도메인 차단을 켤 수 없습니다".into(),
        );
    }
    if let Some(k) = open(LOCAL)? {
        for c in children(&k).iter().filter(|c| *c != OURS) {
            let names = text(&format!("{LOCAL}\\{c}"), "Name")?.unwrap_or_default();
            if names.lines().any(|n| n == ".") {
                return Err("다른 프로그램(VPN 등)이 이 PC 의 모든 이름 풀이를 맡고 있어 도메인 차단을 켤 수 없습니다".into());
            }
        }
    }
    encrypted(adapters)
}

/// 이 장치는 원래 서버에 평문(53번)으로 묻는다. 사용자가 켠 암호화를 말없이 풀지 않는다.
/// 정책 값의 뜻은 Windows 의 DnsClient.admx(1 금지, 2 허용, 3 필수), 어댑터별 자리는 실기기에서 본 것이다
fn encrypted(adapters: &[(String, Vec<SocketAddr>)]) -> Result<(), String> {
    const WHY: &str = "Windows 의 암호화된 DNS(DoH)가 켜져 있습니다. 도메인 차단은 원래 서버에 암호화하지 않고 물으므로 함께 쓸 수 없습니다";
    let params = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters";
    let policy = number(CLIENT_POLICY, "DoHPolicy");
    if policy == Some(1) {
        // 정책이 암호화를 금지했다: 어댑터에 남은 설정은 쓰이지 않는다
        return Ok(());
    }
    if policy.is_some_and(|n| n >= 2) || number(params, "EnableAutoDoh").is_some_and(|n| n >= 2) {
        return Err(WHY.into());
    }
    for id in super::dns::adapters() {
        for at in ["DohInterfaceSettings", "DohProfileSettings"] {
            for kind in ["Doh", "Doh6"] {
                let p = format!(
                    r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{id}\{at}\{kind}"
                );
                // 서버마다 하위 키 하나. DohFlags 가 0 이라고 분명히 적힌 것만 꺼진 것으로 본다
                let on = open(&p)?.is_some_and(|k| {
                    children(&k)
                        .iter()
                        .any(|c| number(&format!("{p}\\{c}"), "DohFlags") != Some(0))
                });
                if on {
                    return Err(WHY.into());
                }
            }
        }
    }
    // 스스로 암호화로 올리게 등록한 서버: 보통은 Template 값 하나뿐이다(실기기에서 봄)
    for a in adapters.iter().flat_map(|g| &g.1) {
        let k = open(&format!(r"{params}\DohWellKnownServers\{}", a.ip()))?;
        if k.is_some_and(|k| values(&k) > 1) {
            return Err(WHY.into());
        }
    }
    Ok(())
}

fn groups(adapters: &[(String, Vec<SocketAddr>)]) -> Vec<Vec<SocketAddr>> {
    adapters.iter().map(|g| g.1.clone()).collect()
}

/// 수 값(REG_DWORD·REG_QWORD). 없거나 다른 종류면 None
fn number(path: &str, name: &str) -> Option<u64> {
    let (p, n) = (wide(path), wide(name));
    let mut v = 0u64;
    let mut len = size_of::<u64>() as u32;
    // SAFETY: 모두 지역 버퍼, len 은 v 의 바이트 수. DWORD 는 아래 4바이트만 채운다(리틀 엔디언)
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            p.as_ptr(),
            n.as_ptr(),
            RRF_RT_REG_DWORD | RRF_RT_REG_QWORD,
            std::ptr::null_mut(),
            &mut v as *mut u64 as *mut _,
            &mut len,
        )
    };
    (r == ERROR_SUCCESS).then_some(v)
}

/// 키에 든 값의 수
fn values(k: &Key) -> u32 {
    let mut n = 0u32;
    // SAFETY: 열린 키와 지역 변수. 쓰지 않는 칸은 null 을 받는다
    unsafe {
        RegQueryInfoKeyW(
            k.0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut n,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
    }
    n
}

/// 규칙에 적을 서버: 우리 장치, 그리고 우리가 죽었을 때 쓸 원래 서버 셋까지
fn servers_text(adapters: &[(String, Vec<SocketAddr>)]) -> Result<String, String> {
    // 규칙에는 포트·구역 번호를 적을 수 없다 → 링크 전용 주소는 뺀다(거름 장치는 쓸 수 있다)
    let spare: Vec<String> = adapters
        .iter()
        .flat_map(|g| &g.1)
        .filter(|a| !matches!(a, SocketAddr::V6(x) if x.scope_id() != 0 || x.ip().is_unicast_link_local()))
        .map(|a| a.ip().to_string())
        .take(3)
        .collect();
    if spare.is_empty() {
        // 예비가 없으면 이 장치가 멈출 때 인터넷이 끊긴다
        return Err(
            "서비스가 멈췄을 때 대신 쓸 DNS 서버를 규칙에 적을 수 없어 켜지 않았습니다".into(),
        );
    }
    Ok(format!("{};{}", LISTEN.ip(), spare.join(";")))
}

fn put(k: &Key, name: &str, kind: u32, data: &[u8]) -> Result<(), String> {
    let n = wide(name);
    // SAFETY: n·data 는 호출 동안 살고 길이는 바이트 수
    let r = unsafe { RegSetValueExW(k.0, n.as_ptr(), 0, kind, data.as_ptr(), data.len() as u32) };
    if r == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("이름 풀이 규칙을 적지 못했습니다(오류 {r})"))
    }
}
fn bytes(s: &str, end: usize) -> Vec<u8> {
    s.encode_utf16()
        .chain(std::iter::repeat_n(0, end))
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn create(path: &str, option: u32) -> Result<Key, String> {
    let p = wide(path);
    let mut k: HKEY = std::ptr::null_mut();
    // SAFETY: p 는 NUL 로 끝나는 지역 버퍼, k 는 지역 변수
    let r = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            p.as_ptr(),
            0,
            std::ptr::null(),
            option,
            KEY_WRITE,
            std::ptr::null(),
            &mut k,
            std::ptr::null_mut(),
        )
    };
    if r == ERROR_SUCCESS {
        Ok(Key(k))
    } else {
        Err(format!("이름 풀이 규칙을 만들지 못했습니다(오류 {r})"))
    }
}

/// 규칙을 건다(이미 그대로면 건드리지 않는다)
fn set(adapters: &[(String, Vec<SocketAddr>)], force: bool) -> Result<(), String> {
    let want = servers_text(adapters)?;
    let path = format!("{LOCAL}\\{OURS}");
    if !force
        && text(&path, "GenericDNSServers")?.as_deref() == Some(&want)
        && text(&path, "Name")?.as_deref() == Some(".")
    {
        return Ok(());
    }
    // 부모 키가 없으면 먼저 보통 키로 만든다. 휘발성으로 한꺼번에 만들면 부모까지 휘발성이 되어 다른 프로그램이 규칙을 못 만든다
    drop(create(LOCAL, REG_OPTION_NON_VOLATILE)?);
    let k = create(&path, REG_OPTION_VOLATILE)?;
    let done = put(&k, "Version", REG_DWORD, &2u32.to_le_bytes())
        .and_then(|()| put(&k, "ConfigOptions", REG_DWORD, &8u32.to_le_bytes()))
        .and_then(|()| put(&k, "DisplayName", REG_SZ, &bytes("Story Firewall", 1)))
        .and_then(|()| put(&k, "GenericDNSServers", REG_SZ, &bytes(&want, 1)))
        .and_then(|()| put(&k, "Name", REG_MULTI_SZ, &bytes(".", 2)));
    drop(k);
    if done.is_err() {
        // 반만 적힌 규칙을 남기지 않는다
        let _ = clear();
        return done;
    }
    refresh();
    Ok(())
}

/// 우리 규칙을 지운다. 없으면 그대로 성공(true = 지웠다)
pub fn clear() -> Result<bool, String> {
    let p = wide(&format!("{LOCAL}\\{OURS}"));
    // SAFETY: p 는 NUL 로 끝나는 지역 버퍼
    match unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, p.as_ptr()) } {
        ERROR_SUCCESS => {
            refresh();
            Ok(true)
        }
        ERROR_FILE_NOT_FOUND => Ok(false),
        e => Err(format!("이름 풀이 규칙을 지우지 못했습니다(오류 {e})")),
    }
}

/// DNS 서비스에 규칙이 바뀐 것을 알리고, 기억해 둔 답을 비운다(막은 이름·푼 이름이 바로 듣게)
pub fn refresh() {
    use windows_sys::Win32::System::Services::*;
    let name = wide("Dnscache");
    // SAFETY: 핸들은 여기서 열고 닫는다. 실패해도 규칙은 곧(다음 확인 때) 읽힌다
    unsafe {
        let m = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if !m.is_null() {
            let s = OpenServiceW(m, name.as_ptr(), SERVICE_PAUSE_CONTINUE);
            if !s.is_null() {
                let mut st: SERVICE_STATUS = std::mem::zeroed();
                ControlService(s, SERVICE_CONTROL_PARAMCHANGE, &mut st);
                CloseServiceHandle(s);
            }
            CloseServiceHandle(m);
        }
    }
    flush();
}
#[cfg(windows)]
fn flush() {
    #[link(name = "dnsapi", kind = "raw-dylib")]
    extern "system" {
        fn DnsFlushResolverCache() -> i32;
    }
    // SAFETY: 인자 없음(`ipconfig /flushdns` 가 부르는 것)
    unsafe { DnsFlushResolverCache() };
}
#[cfg(not(windows))]
fn flush() {}

/// 켜졌는지는 Windows 의 이름 풀이로 실제로 물어 보고 안다. 답을 오래 기다릴 수 있어 따로 묻는다
fn probe(gate: &Gate, running: &Arc<AtomicBool>) {
    use std::net::ToSocketAddrs;
    // 전의 질의가 돌아오지 않았으면(이름 풀이 서비스가 멎음) 더 만들지 않는다
    if running.swap(true, Ordering::SeqCst) {
        return;
    }
    let done = Lower(running.clone());
    let name = gate.start_probe();
    let _ = std::thread::Builder::new()
        .name("dns-probe".into())
        .spawn(move || {
            let _done = done;
            let _ = (name.as_str(), 53).to_socket_addrs();
        });
}

/// 버려질 때 깃발을 내린다(스레드를 못 만들거나 패닉해도)
struct Lower(Arc<AtomicBool>);
impl Drop for Lower {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// 막힌 기록을 적는다. 못 적으면 돌려놓는다
fn save_hits(gate: &Gate, dir: &std::path::Path) -> Result<(), String> {
    let hits = gate.take_hits();
    if hits.is_empty() {
        return Ok(());
    }
    let r = rusqlite::Connection::open(dir.join("threat.db"))
        .and_then(|c| {
            // 여는 동안의 잠김은 여기서, 그 뒤는 HitLog 가 기다린다
            c.busy_timeout(Duration::from_secs(3))?;
            Ok(c)
        })
        .map_err(|e| e.to_string())
        .and_then(|c| threat::store::HitLog::open(c).map_err(|e| e.to_string()))
        .and_then(|mut l| l.add(&hits).map_err(|e| e.to_string()));
    if r.is_err() {
        gate.put_back(hits);
    }
    r
}

/// 스레드가 패닉해도 규칙을 남기지 않고, 켜졌다고 하지 않는다
struct Guard(Arc<Gate>);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = clear();
        self.0
            .set_dead("도메인 차단 장치가 멈췄습니다. 서비스를 다시 시작하면 다시 켭니다");
    }
}

/// 확인 질의를 기다리는 시간
const PROBE_WAIT: Duration = Duration::from_secs(2);
/// 이만큼 잇달아 오지 않으면 켜지지 않은 것으로 말한다
const PROBE_MISSES: u32 = 3;
/// 켜진 뒤 다시 확인하는 간격
const PROBE_EVERY: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(10);

/// 거름 장치를 켜짐 여부에 맞춰 돌린다. `stop` 이 서면 규칙을 지우고 끝난다
pub fn run(
    gate: Arc<Gate>,
    dir: std::path::PathBuf,
    stop: Arc<AtomicBool>,
    log: impl Fn(String) + Send + Sync + 'static,
) {
    let log = Arc::new(log);
    let mut server: Option<Server> = None;
    // 뒤에 선언한 것이 먼저 버려진다: 패닉해도 규칙을 먼저 지우고 듣기를 멈춘다
    let _guard = Guard(gate.clone());
    // 규칙을 지우지 못했으면 지울 때까지 다시 한다. 처음에는 지난번에 비정상으로 끝나 남은 것이 있을 수 있다
    let mut dirty = true;
    let start = Instant::now();
    let (mut retry, mut look, mut save, mut wipe) = (start, start, start, start);
    // 확인 질의: 보낸 때, 실패한 횟수, 마지막 결과
    let (mut asked, mut misses, mut heard) = (None::<Instant>, 0, false);
    let mut again = start;
    let mut seen = gate.filter();
    let mut last = State::Off;
    let (saving, probing) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let mut told = String::new();
    // 다음에 다시 살필 때까지 들고 있는 실패 까닭
    let mut held: Option<String> = None;
    while !stop.load(Ordering::SeqCst) {
        let now = Instant::now();
        let mut fail: Option<String> = None;
        if server.as_ref().is_some_and(|s| !s.alive()) {
            fail = Some("듣는 스레드가 멈춰 다시 시작합니다".into());
        }
        if gate.want() && server.is_none() && now >= retry {
            let up = || -> Result<Server, String> {
                let ups = super::dns::upstreams();
                if ups.is_empty() {
                    return Err("이 PC 에 설정된 DNS 서버를 찾지 못했습니다(인터넷 연결 전)".into());
                }
                conflict(&ups)?;
                gate.set_ups(groups(&ups));
                let s = Server::start(gate.clone(), LISTEN)
                    .map_err(|e| format!("{LISTEN} 에서 듣지 못했습니다: {e}"))?;
                set(&ups, false)?;
                Ok(s)
            };
            match up() {
                Ok(s) => {
                    server = Some(s);
                    held = None;
                    dirty = true;
                    look = now;
                    (asked, misses, heard, again) = (None, 0, false, now);
                }
                Err(e) => {
                    // 규칙을 적다가 실패했으면 반쯤 적힌 것이 있을 수 있다
                    dirty = true;
                    fail = Some(e);
                }
            }
        } else if server.is_some() && now.duration_since(look) >= Duration::from_secs(3) {
            look = now;
            // 와이파이·VPN 이 바뀌면 원래 서버도 바뀐다. 잠깐 비면 전 것을 둔다
            let ups = super::dns::upstreams();
            if !ups.is_empty() {
                gate.set_ups(groups(&ups));
                // 끈 뒤 규칙을 지우지 못해 남아 듣는 중이면 넘길 곳만 맞추고 규칙은 다시 적지 않는다
                if gate.want() {
                    fail = conflict(&ups).and_then(|()| set(&ups, false)).err();
                    held.clone_from(&fail);
                }
            }
        }
        if fail.is_some() || !gate.want() {
            // 규칙을 먼저 지운다 — 듣는 이가 없는 곳으로 질의가 가지 않게
            if dirty && now >= wipe {
                match clear() {
                    Ok(gone) => {
                        dirty = false;
                        told.clear();
                        if gone {
                            log("dns: 규칙 지움".into());
                        }
                    }
                    Err(e) => {
                        // 같은 까닭은 한 번만 적는다
                        if told != e {
                            log(format!("dns: {e}"));
                            told = e;
                        }
                        wipe = now + RETRY;
                    }
                }
            }
            // 지우지 못했으면 계속 듣는다(끈 뒤에는 거르지 않고 넘기기만 한다)
            if !dirty || server.as_ref().is_some_and(|s| !s.alive()) {
                server = None;
            }
        }
        if let Some(e) = fail {
            gate.set_state(State::Failed(e));
            retry = now + RETRY;
        } else if server.is_some() && gate.want() && held.is_none() {
            match asked {
                None if now >= again => {
                    probe(&gate, &probing);
                    asked = Some(now);
                }
                Some(_) if gate.probed() => {
                    (asked, misses, heard, again) = (None, 0, true, now + PROBE_EVERY);
                }
                Some(t) if now.duration_since(t) >= PROBE_WAIT => {
                    (asked, misses) = (None, misses + 1);
                    // 규칙이 막 걸린 참이면 첫 질의가 앞설 수 있다: 처음 몇 번은 바로 다시 묻는다
                    again = now
                        + if misses < PROBE_MISSES {
                            Duration::from_millis(500)
                        } else {
                            RETRY
                        };
                    // Windows 가 이 장치를 건너뛰거나 규칙이 바뀌었을 수 있다: 새로 적고 다시 읽게 한다
                    let ups = super::dns::upstreams();
                    if !ups.is_empty() {
                        if let Err(e) = set(&ups, true) {
                            log(format!("dns: {e}"));
                        }
                    }
                    if misses >= PROBE_MISSES {
                        heard = false;
                    }
                }
                _ => {}
            }
            // 껐다 바로 켜도 여기서 매번 사실대로 적는다
            gate.set_state(if heard {
                State::On
            } else if misses >= PROBE_MISSES {
                State::Failed("규칙을 걸었지만 이 PC 의 이름 풀이가 이 장치로 오지 않습니다".into())
            } else {
                State::Starting
            });
        }
        // 목록·푼 항목이 바뀌었으면 Windows 가 기억해 둔 답을 비운다
        let f = gate.filter();
        if !Arc::ptr_eq(&f, &seen) {
            seen = f;
            if server.is_some() {
                flush();
            }
        }
        let st = gate.state();
        if st != last {
            log(format!("dns: {st:?}"));
            last = st;
        }
        // 기록은 따로 적는다 — 파일이 잠겨 있어도 이 고리(네트워크 바뀜·정지)는 멈추지 않는다
        if now.duration_since(save) >= Duration::from_secs(5) && !saving.load(Ordering::SeqCst) {
            save = now;
            saving.store(true, Ordering::SeqCst);
            let done = Lower(saving.clone());
            let (g, d, l) = (gate.clone(), dir.clone(), log.clone());
            let _ = std::thread::Builder::new()
                .name("dns-hits".into())
                .spawn(move || {
                    let _done = done;
                    if let Err(e) = save_hits(&g, &d) {
                        l(format!("dns: 막힌 기록을 적지 못해 다시 적습니다: {e}"));
                    }
                });
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    // 규칙을 지우고(Guard 도 한 번 더 지운다) 듣기를 멈춘다
    match clear() {
        Ok(true) => log("dns: 규칙 지움".into()),
        Ok(false) => {}
        Err(e) => log(format!("dns: {e}")),
    }
    drop(server);
    // 마지막 몇 초 치. 파일이 잠겨 있어도 서비스의 나머지 정리를 늦추지 않게 잠깐만 기다린다
    let done = Arc::new(AtomicBool::new(false));
    let (d2, l2) = (done.clone(), log.clone());
    let _ = std::thread::Builder::new()
        .name("dns-last".into())
        .spawn(move || {
            while saving.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(50));
            }
            if let Err(e) = save_hits(&gate, &dir) {
                l2(format!("dns: 마지막 막힌 기록을 적지 못했습니다: {e}"));
            }
            d2.store(true, Ordering::SeqCst);
        });
    for _ in 0..15 {
        if done.load(Ordering::SeqCst) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    log("dns: 저장 파일이 잠겨 마지막 막힌 기록을 기다리지 않고 끝냅니다".into());
}
