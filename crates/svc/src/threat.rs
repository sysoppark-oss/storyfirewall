//! 차단 목록(피드) 자동 차단: `threat::Book`(목록·푼 항목) → WFP 묶음 필터 → 막힌 것 화면.
//!
//! - 켜고 끄기·풀기는 관리자 변경(승인 창)이고, 켜기 전에는 아무것도 받지 않고 막지 않는다.
//! - 받기는 별도 스레드(Windows 는 `win::fetch`)가 하고 결과만 엔진에 넘긴다. 엔진은 검사 뒤 한 번에 갈아 끼운다.
//! - 푸는 단위는 주소 하나다. 그 주소가 든 묶음만 다시 만든다.

use crate::dns_gate::State;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use api::{ErrorCode, RpcError};
use policy::spec::{
    Action, BlockSpec, Direction, IpFamily, V4Range, V6Prefix, THREAT_APP_NAME, THREAT_NAME,
};
use sha2::{Digest, Sha256};
use threat::ranges::v6_prefixes;
use threat::store::{norm_item, App, Fetched, Mirror, MAX_APPS};
use threat::{Book, IpSet, ThreatError};

use crate::runtime::World;

/// 필터 하나에 묶는 주소 조건 수. 같은 필드의 조건은 OR 이다
pub const PER_FILTER: usize = 500;
/// 주소 필터를 한 차례에 몇 개까지 새로 걸 것인가: 처음 값과, 걸린 시간에 맞춰 바꾸는 범위
pub const STEP_FIRST: usize = 32;
const STEP_MIN: usize = 8;
const STEP_MAX: usize = 256;
/// 잇달아 받는 목록의 새 주소를 모아 거는 시간(초)
const GATHER_SECS: i64 = 10;
/// 걸린 필터를 목록과 다시 견주는 간격(초) — 밖에서 지워진 것을 되살린다
pub const VERIFY_EVERY_SECS: i64 = 300;
/// 적용이 실패했을 때 다시 해 보는 간격(초)
pub const RETRY_SECS: i64 = 60;

/// 한꺼번에 막는 서명 없는 프로그램 수(하나에 필터 2개). 넘으면 오래전에 실행된 것은 막지 못하고, 그 수를 화면에 적는다
pub const APPS_CAP: usize = 1000;

/// 목록을 받는 우리 서비스의 허용 필터 이름(막는 필터로 세지 않는다)
const PASS_NAME: &str = "차단 목록 받는 통로";

/// 받기 스레드에 주는 일
#[derive(Clone, PartialEq, Eq)]
pub struct Job {
    pub id: &'static str,
    /// 개인 키가 들어 있을 수 있다 — 기록에 남기지 않는다
    pub url: String,
    pub etag: Option<String>,
    /// 키를 쓰는 목록이면 그 키의 번호
    pub key_seq: Option<u64>,
}
impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

fn block(name: String, direction: Direction, fam: IpFamily) -> BlockSpec {
    let mut s = BlockSpec::app(&name, "", direction);
    s.app_path = None;
    s.ip_family = Some(fam);
    s.threat = true;
    s
}

fn finger(s: &BlockSpec) -> String {
    let j = serde_json::to_string(s).unwrap_or_default();
    Sha256::digest(j.as_bytes())
        .iter()
        .take(16)
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// 합친 목록 → (지문, 필터 명세). 첫 바이트로 먼저 나눠, 주소 하나를 풀거나 목록이 조금 바뀌어도
/// 그 구역의 필터만 바뀌게 한다. `self_exe` = 목록을 받는 우리 서비스(목록 서버 주소가 목록에 올라도 갱신이 끊기지 않게)
pub fn specs(set: &IpSet, self_exe: Option<&str>) -> Vec<(String, BlockSpec)> {
    let mut out: Vec<BlockSpec> = Vec::new();
    if set.is_empty() {
        return Vec::new();
    }
    let mut v4: BTreeMap<u32, Vec<V4Range>> = BTreeMap::new();
    for (lo, hi) in &set.v4 {
        v4.entry(lo >> 24).or_default().push(V4Range {
            lo: (*lo).into(),
            hi: (*hi).into(),
        });
    }
    let mut v6: BTreeMap<u32, Vec<V6Prefix>> = BTreeMap::new();
    for r in &set.v6 {
        for (addr, prefix) in v6_prefixes(*r) {
            v6.entry((u128::from(addr) >> 120) as u32)
                .or_default()
                .push(V6Prefix { addr, prefix });
        }
    }
    for (dir, dn) in [(Direction::Out, "나감"), (Direction::In, "들어옴")] {
        for (k, rs) in &v4 {
            for (i, c) in rs.chunks(PER_FILTER).enumerate() {
                let mut s = block(
                    format!("{THREAT_NAME} {k}.* #{} ({dn})", i + 1),
                    dir,
                    IpFamily::V4,
                );
                s.remote_v4 = c.to_vec();
                out.push(s);
            }
        }
        for (k, ps) in &v6 {
            for (i, c) in ps.chunks(PER_FILTER).enumerate() {
                let mut s = block(
                    format!("{THREAT_NAME} {k:02x}00::/8 #{} ({dn})", i + 1),
                    dir,
                    IpFamily::V6,
                );
                s.remote_v6 = c.to_vec();
                out.push(s);
            }
        }
    }
    // 이름에 내용의 지문을 붙인다: WFP 에서 읽은 이름만으로 어느 주소를 막고 있는지 안다
    for s in &mut out {
        s.name = format!("{} {}", s.name, &finger(s)[..12]);
    }
    if let Some(exe) = self_exe {
        for fam in [IpFamily::V4, IpFamily::V6] {
            let mut s = block(PASS_NAME.to_string(), Direction::Out, fam);
            s.action = Action::Permit;
            s.app_path = Some(exe.to_string());
            out.push(s);
        }
    }
    out.into_iter().map(|s| (finger(&s), s)).collect()
}

/// 서명 확인 결과 → 막을 것인가. 확인하지 못한 것(`error:`)은 어느 쪽도 아니다(None)
fn is_unsigned(status: &str) -> Option<bool> {
    match status {
        "valid" => Some(false),
        "nosignature" => Some(true),
        s if s.starts_with("untrusted") => Some(true),
        _ => None,
    }
}

/// 서명이 없다고 나와도 막지 않는 것: 스토어 앱(서명이 묶음에 있음), 우리 제품(자체 서명), Windows 핵심 폴더 바로 아래
/// (카탈로그를 못 읽어 서명 없음으로 나올 때 이름 풀이·업데이트까지 끊기지 않게). 하위 폴더는 일반 사용자가 쓸 수 있는 곳이 있어 넣지 않는다
pub fn spared(path: &str) -> bool {
    // 같은 파일을 다르게 적은 꼴(\\?\C:\…)도 같게 본다
    let p = norm_item("app", path).unwrap_or_else(|_| path.replace('/', "\\").to_lowercase());
    if judge::rules::is_package_path(&p) || judge::rules::is_self_path(&p) {
        return true;
    }
    let sys = judge::rules::system_drive() as char;
    let Some((dir, _)) = p.rsplit_once('\\') else {
        return false;
    };
    // WinSxS 는 하위까지: 관리자도 바로 쓰지 못하는 Windows 부품 창고다
    dir.starts_with(&format!(r"{sys}:\windows\winsxs\"))
        || [
            "windows",
            r"windows\system32",
            r"windows\system32\wbem",
            r"windows\syswow64",
            r"windows\syswow64\wbem",
        ]
        .iter()
        .any(|d| dir == format!(r"{sys}:\{d}"))
}

/// 기록(정책 DB)에 적는 지문의 머리: 프로그램 필터임을 WFP 를 못 읽을 때도 안다
const APP_DIGEST: &str = "app:";

/// 프로그램 하나 → 나가는 인터넷 연결만 막는 필터 둘(IPv4·IPv6). 집·사무실 안 네트워크와 들어오는 연결은 그대로다
pub fn app_specs(path: &str) -> [(String, BlockSpec); 2] {
    [IpFamily::V4, IpFamily::V6].map(|fam| {
        let mut s = block(
            format!("{THREAT_APP_NAME}{}", app_key(path)),
            Direction::Out,
            fam,
        );
        s.app_path = Some(path.to_string());
        match fam {
            IpFamily::V4 => s.remote_v4 = dsl::ranges::internet_v4(),
            IpFamily::V6 => s.remote_v6 = dsl::ranges::internet_v6(),
        }
        (format!("{APP_DIGEST}{}", finger(&s)), s)
    })
}

/// 시험 전용: 가짜 경로도 있는 파일로 본다(Windows 에서도 Linux 와 같은 시험을 돌리려고). 제품은 켜지 않는다
#[doc(hidden)]
pub static TEST_ANY_PATH: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// WFP 는 없는 파일의 앱 조건을 만들지 못한다
fn present(path: &str) -> bool {
    !cfg!(windows)
        || TEST_ANY_PATH.load(std::sync::atomic::Ordering::Relaxed)
        || Path::new(path).exists()
}

/// 풀지 않았고 예외도 아닌, 서명 없는 프로그램
fn wanted_apps(world: &World) -> threat::store::Result<Vec<App>> {
    let free: std::collections::HashSet<String> = world
        .threat
        .releases()?
        .into_iter()
        .filter(|r| r.kind == "app")
        .map(|r| r.value)
        .collect();
    Ok(world
        .threat
        .apps()?
        .into_iter()
        .filter(|a| !free.contains(&a.key) && !spared(&a.path))
        .collect())
}

/// 전에 실행된 것을 그래프에서 한 번 옮겨 온다 — 켜기 전에 무엇이 막힐지 보여 주려고
fn seed(world: &World) {
    if world.threat.apps_seeded().unwrap_or(true) {
        return;
    }
    let rows = match graph::views::unsigned_programs(&world.graph, MAX_APPS) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("threat: 서명 없는 프로그램을 읽지 못했습니다: {e}");
            return;
        }
    };
    let apps: Vec<App> = rows
        .into_iter()
        .filter_map(|(path, status, ft, net)| {
            Some(App {
                key: norm_item("app", &path).ok()?,
                path,
                status,
                last: (ft / 10_000_000 - 11_644_473_600).max(0),
                net,
            })
        })
        .collect();
    if let Err(e) = world.threat.seed_apps(&apps) {
        eprintln!("threat: 서명 없는 프로그램을 적지 못했습니다: {e}");
    }
}

/// 목록 파일에 쓴다. 못 쓰면(디스크 가득·잠김) 메모리 사본으로 옮겨 이어 간다 — 끄기·풀기가 막히지 않게.
/// 바뀐 상태는 정책 DB 의 사본에 남고, `due` 가 파일을 다시 열어 옮긴다
fn write<T>(
    world: &mut World,
    f: impl Fn(&mut Book) -> threat::store::Result<T>,
) -> threat::store::Result<T> {
    match f(&mut world.threat) {
        Err(ThreatError::Sqlite(e)) if world.threat_broken.is_none() => {
            eprintln!("threat: 목록 파일에 쓰지 못해 메모리로 이어 갑니다: {e}");
            match world.threat.to_memory() {
                Ok(b) => {
                    world.threat = b;
                    world.threat_broken =
                        Some(format!("차단 목록 저장 파일에 쓰지 못했습니다: {e}"));
                    world.threat_check_at =
                        world.threat_check_at.min(world.engine_wall() + RETRY_SECS);
                }
                // 읽지도 못한다(깨짐): 새로 만들고 정책 DB 의 사본으로 되돌린다
                Err(_) => reopen(world),
            }
            f(&mut world.threat)
        }
        r => r,
    }
}

/// 도는 중에 파일이 깨졌으면 사본으로 되돌려 연다
fn heal(world: &mut World) {
    if let Err(e) = world.threat.probe() {
        eprintln!("threat: 목록 파일을 읽지 못해 다시 엽니다: {e}");
        reopen(world);
    }
}

fn reopen(world: &mut World) {
    // 옛 연결을 먼저 닫아야 Windows 에서 깨진 파일을 옆으로 옮길 수 있다
    if let Ok(b) = rusqlite::Connection::open_in_memory()
        .map_err(ThreatError::from)
        .and_then(Book::open)
    {
        world.threat = b;
    }
    let (b, why) = open(
        world.threat_path.as_deref(),
        &mut world.engine,
        &world.threat_keys,
    );
    world.threat = b;
    world.threat_broken = why;
}

/// 수집 배치의 서명 확인 결과를 본다(실행된 프로그램만 온다). 켜져 있으면 전체 대조를 기다리지 않고 바로 막는다
pub fn on_batch(world: &mut World, events: &[graph::Event]) {
    // 경로 → (경로, 상태). 서명이 있으면 상태가 None
    let mut seen: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
    for ev in events {
        let graph::event::EventKind::Signature { path, status, .. } = &ev.kind else {
            continue;
        };
        let Some(bad) = is_unsigned(status) else {
            continue;
        };
        match norm_item("app", path) {
            Ok(key) => {
                seen.insert(key, (path.clone(), bad.then(|| status.clone())));
            }
            // 네트워크 폴더·드라이브 문자가 없는 볼륨: 막을 단위(드라이브 경로)로 적을 수 없다 → 수라도 알린다
            Err(_) if bad && world.threat_app_elsewhere.len() < APPS_CAP => {
                world.threat_app_elsewhere.insert(path.to_lowercase());
            }
            Err(_) => {}
        }
    }
    if seen.is_empty() {
        return;
    }
    let now = world.engine_wall();
    if world.threat.apps_on().is_err() {
        heal(world);
    }
    let on = world.threat.apps_on().unwrap_or(false);
    let mut bad = Vec::new();
    let mut good = Vec::new();
    for (k, (p, st)) in seen {
        match st {
            Some(st) => bad.push((k, p, st)),
            None => good.push(k),
        }
    }
    let held = world.threat_apps.clone();
    let wrote = if on {
        write(world, |b| b.saw_apps(&bad, &good, &held, now))
    } else {
        // 꺼져 있으면 미리보기용 기록일 뿐이다 — 못 적어도 다음 실행 때 다시 온다
        world.threat.saw_apps(&bad, &good, &held, now)
    };
    if let Err(e) = wrote {
        eprintln!("threat: {e}");
    }
    if on && world.threat_broken.is_some() {
        // 파일에 못 적는 동안 본 프로그램은 사본에라도 남겨, 다시 시작해도 이어 막는다
        save_mirror(world);
    }
    if !on {
        return;
    }
    let resync = good.iter().any(|k| world.threat_apps.contains(k));
    let free = world.threat.releases().unwrap_or_default();
    let mut put: Vec<(String, [(String, BlockSpec); 2])> = Vec::new();
    for (key, path, _) in bad {
        if world.threat_apps.contains(&key)
            || spared(&path)
            || free.iter().any(|r| r.kind == "app" && r.value == key)
            || !present(&path)
        {
            continue;
        }
        if world.threat_apps.len() + put.len() >= APPS_CAP {
            // 이미 막는 것을 빼고 새것을 넣지는 않는다. 자리가 있는지(지워진 파일)는 곧 전체 대조가 본다
            world.threat_app_over.insert(key);
            world.threat_check_at = world.threat_check_at.min(now + RETRY_SECS);
            continue;
        }
        put.push((key, app_specs(&path)));
    }
    let added = !put.is_empty();
    let groups: Vec<&[(String, BlockSpec)]> = put.iter().map(|p| &p.1[..]).collect();
    let failed = world.engine.add_threat(&groups);
    for (i, (key, _)) in put.iter().enumerate() {
        if !failed.iter().any(|f| f.0 == i) {
            world.threat_apps.insert(key.clone());
        }
    }
    if let Some((_, e)) = failed.first() {
        world.threat_app_err = Some(e.clone());
        // 곧 전체 대조에서 다시 해 본다
        world.threat_check_at = world.threat_check_at.min(now + RETRY_SECS);
    }
    if resync {
        let _ = sync(world);
    } else if added {
        crate::runtime::refresh_our_filters(world);
    }
}

/// 실제로 걸린 것을 WFP 에서 읽는다: 주소 필터와 그 필터가 막는 주소, IPv4·IPv6 가 모두 걸린 프로그램.
/// 못 읽으면 전에 안 것 그대로
fn recount(world: &mut World) {
    if let Ok(names) = world.engine.threat_names() {
        recount_with(world, names);
    }
}

fn recount_with(world: &mut World, names: Vec<String>) {
    let (ip, apps) = split_names(names);
    world.threat_live = ip.len();
    world.threat_apps = apps;
    world.threat_unknown = ip.iter().any(|n| !world.threat_known.contains_key(n));
    let mut set: [IpSet; 2] = Default::default();
    for s in ip.iter().filter_map(|n| world.threat_known.get(n)) {
        let set = &mut set[usize::from(s.direction == Direction::In)];
        set.v4
            .extend(s.remote_v4.iter().map(|r| (r.lo.into(), r.hi.into())));
        set.v6.extend(s.remote_v6.iter().map(|p| {
            let a = u128::from(p.addr);
            let host = u128::MAX.checked_shr(p.prefix.into()).unwrap_or(0);
            (a & !host, a | host)
        }));
    }
    set.iter_mut().for_each(IpSet::normalize);
    world.threat_applied = set;
}

fn split_names(names: Vec<String>) -> (Vec<String>, std::collections::HashSet<String>) {
    let mut ip = Vec::new();
    let mut n: std::collections::HashMap<String, usize> = Default::default();
    for x in names {
        match x.strip_prefix(THREAT_APP_NAME) {
            Some(p) => *n.entry(app_key(p)).or_default() += 1,
            None if x == PASS_NAME => {}
            None => ip.push(x),
        }
    }
    let apps = n.into_iter().filter(|x| x.1 >= 2).map(|x| x.0).collect();
    (ip, apps)
}

/// 경로 → 비교용 경로(필터 이름에도 이 꼴로 적는다)
fn app_key(p: &str) -> String {
    norm_item("app", p).unwrap_or_else(|_| p.to_lowercase())
}

fn terr(e: impl std::fmt::Display) -> RpcError {
    RpcError::with(ErrorCode::Internal, e.to_string())
}

/// 목록 파일을 연다. 파일이 비었거나(지워짐) 깨졌으면 정책 DB 의 사본으로 되돌리고, 목록을 새로 받을 때까지
/// 마지막으로 건 주소를 그대로 막는다. 돌려주는 까닭이 있으면 파일을 쓸 수 없어 메모리로 도는 중이다(나중에 다시 연다)
pub fn open(
    path: Option<&Path>,
    engine: &mut engine::Engine,
    keys: &crate::threat_key::Keys,
) -> (Book, Option<String>) {
    // 무엇을 막고 있었는가: WFP 에 남은 필터의 종류. 못 읽으면 기록으로 안다
    let (had_ip, had_apps) = match engine.threat_names() {
        Ok(n) => (
            n.iter().any(|x| !x.starts_with(THREAT_APP_NAME)),
            n.iter().any(|x| x.starts_with(THREAT_APP_NAME)),
        ),
        Err(_) => {
            let r = engine.store.threat_rows().unwrap_or_default();
            (
                r.iter().any(|x| !x.2.starts_with(APP_DIGEST)),
                r.iter().any(|x| x.2.starts_with(APP_DIGEST)),
            )
        }
    };
    let store = &engine.store;
    let saved = store.threat_mirror().ok().flatten();
    let mirror: Option<Mirror> = saved
        .as_ref()
        .and_then(|(s, _)| serde_json::from_slice(s).ok());
    let carry = saved
        .as_ref()
        .and_then(|(_, a)| threat::store::parts_from_bytes(a));
    let load = |conn: rusqlite::Result<rusqlite::Connection>| -> threat::store::Result<Book> {
        let mut b = Book::open(conn?)?;
        b.set_keyed(keys.feeds());
        match &mirror {
            Some(m) => b.adopt(m)?,
            None if (had_ip || had_apps) && !b.has_state()? => b.assume_lost(had_ip, had_apps)?,
            _ => {}
        }
        b.set_carry(carry.clone());
        // 표 하나만 깨진 파일도 여기서 가려낸다
        b.probe()?;
        Ok(b)
    };
    let mut why = None;
    if let Some(p) = path {
        let mut r = load(rusqlite::Connection::open(p));
        if let Err(ThreatError::Sqlite(e)) = &r {
            use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
            if matches!(e.sqlite_error_code(), Some(DatabaseCorrupt | NotADatabase)) {
                eprintln!("threat: 목록 파일이 깨져 옆으로 치우고 새로 만듭니다: {e}");
                if set_aside(p) {
                    r = load(rusqlite::Connection::open(p));
                }
            }
        }
        match r {
            Ok(b) => return (b, None),
            Err(e) => {
                eprintln!("threat: db open failed: {e}");
                why = Some(format!("차단 목록 저장 파일을 열지 못했습니다: {e}"));
            }
        }
    }
    let mem = load(rusqlite::Connection::open_in_memory()).expect("threat memory db");
    (mem, why)
}

/// 깨진 파일을 `.bad` 로 옮긴다(살펴볼 수 있게 하나는 남긴다)
fn set_aside(p: &Path) -> bool {
    let with = |s: &str| {
        let mut o = p.as_os_str().to_owned();
        o.push(s);
        std::path::PathBuf::from(o)
    };
    let _ = std::fs::remove_file(with(".bad"));
    if std::fs::rename(p, with(".bad")).is_err() {
        return false;
    }
    // 옛 파일의 WAL 이 새 파일에 섞이지 않게
    for s in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(with(s));
    }
    true
}

/// 지금 상태(켜짐·목록·푼 항목)대로 필터를 맞춘다
pub fn sync(world: &mut World) -> Result<(usize, usize), RpcError> {
    let now = world.engine_wall();
    seed(world);
    #[cfg(windows)]
    world.threat.set_keep(crate::win::dns::servers());
    world.threat_apply_at = None;
    let t = std::time::Instant::now();
    let r = apply(world);
    world.timings.record("차단 목록: 필터 맞추기", t.elapsed());
    if r.is_err() {
        // 못 맞췄으면 이어 걸지 않는다: 정한 때에 다시 한다
        world.engine.threat_more = false;
    }
    if world.engine.threat_more {
        // 남은 것은 다음 차례에 이어 건다. 한 차례가 화면 조회를 오래 막지 않게 몫을 맞춘다
        world.threat_apply_at = Some(now);
        let ms = t.elapsed().as_millis();
        let step = world.engine.threat_step;
        world.engine.threat_step = if ms > 1200 {
            (step / 2).max(STEP_MIN)
        } else if ms < 400 {
            (step * 2).min(STEP_MAX)
        } else {
            step
        };
    }
    if r.is_err() {
        recount(world);
    }
    sync_names(world);
    if world.threat.apps_on().is_ok_and(|on| !on) {
        // 켜기 전 미리보기: 지워진 파일은 막을 것이 없다. 조회 때마다 디스크를 보지 않게 여기서 가려 둔다
        world.threat_app_gone = world
            .threat
            .apps()
            .unwrap_or_default()
            .into_iter()
            .filter(|a| !present(&a.path))
            .map(|a| a.key)
            .collect();
    }
    match r {
        Ok(n) => {
            // 파일에 못 쓰는 중이거나 목록을 기다리는 중이면 빨리 다시 본다
            world.threat_check_at = now
                + if world.threat_broken.is_some() || world.threat_hold.is_some() {
                    RETRY_SECS
                } else {
                    VERIFY_EVERY_SECS
                };
            world.threat_err = world.threat_hold.clone();
            if world.threat_hold.is_none() {
                save_mirror(world);
            } else {
                // 막던 주소를 모르는 채로 사본을 덮지 않는다
                world.threat_unsaved = world.threat_broken.clone();
            }
            crate::runtime::refresh_our_filters(world);
            Ok(n)
        }
        Err(e) => {
            world.threat_check_at = now + RETRY_SECS;
            world.threat_err = Some(e.clone());
            Err(terr(e))
        }
    }
}

/// 도메인 차단에 목록·푼 항목·켜짐을 넘긴다. 읽지 못하면 지금 것을 그대로 둔다
fn sync_names(world: &World) {
    let on = world
        .threat
        .is_on()
        .and_then(|a| Ok(a && world.threat.names_on()?));
    let (Ok(on), Ok(f)) = (on, world.threat.name_filter()) else {
        return;
    };
    let old = world.names.filter();
    let same = old.free == f.free
        && old.sets.len() == f.sets.len()
        && old
            .sets
            .iter()
            .zip(&f.sets)
            .all(|(a, b)| a.0 == b.0 && std::sync::Arc::ptr_eq(&a.1, &b.1));
    if !same {
        world.names.set_filter(f);
    }
    world.names.set_want(on);
}

/// 도메인만 바꾼 것을 마무리한다
fn names_done(world: &mut World) -> Result<(), RpcError> {
    sync_names(world);
    // 막던 주소를 모르는 채로 사본을 덮지 않는다
    if world.threat_hold.is_none() {
        save_mirror(world);
    }
    unsaved(world)
}

fn blocks_name(world: &World, name: &str) -> bool {
    world.names.state() == State::On && world.names.filter().hit(name).is_some()
}

fn apply(world: &mut World) -> Result<(usize, usize), String> {
    // 필터를 모두 읽는 일은 무겁다(주소 수만 개) — 한 번 읽은 것을 끝까지 쓴다
    let now_live = world.engine.threat_names().map_err(|e| e.to_string())?;
    recount_with(world, now_live.clone());
    world.threat_hold = None;
    let set = if world.threat.is_on().map_err(|e| e.to_string())? {
        match world.threat.compile() {
            Ok(s) => s,
            // 막던 주소를 모른다: 주소 필터는 걸린 그대로 두고 프로그램 쪽만 맞춘다
            Err(e @ ThreatError::Hold) => {
                world.threat_hold = Some(e.to_string());
                IpSet::default()
            }
            Err(e) => return Err(e.to_string()),
        }
    } else {
        IpSet::default()
    };
    let exe = if cfg!(windows) {
        std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    } else {
        None
    };
    let ip = if world.threat_hold.is_some() {
        Vec::new()
    } else {
        specs(&set, exe.as_deref())
    };
    // 걸 것과, 전에 걸었던 것 중 아직 걸려 있는 것의 내용을 알아 둔다(적용이 실패해도 실제로 막는 주소를 말할 수 있게)
    let live: std::collections::HashSet<String> = now_live.iter().cloned().collect();
    let mut leave: std::collections::HashSet<String> = if world.threat_hold.is_some() {
        live.iter()
            .filter(|n| !n.starts_with(THREAT_APP_NAME))
            .cloned()
            .collect()
    } else {
        Default::default()
    };
    world.threat_known.retain(|n, _| live.contains(n));
    world
        .threat_known
        .extend(ip.iter().map(|(_, s)| (s.name.clone(), s.clone())));
    let apps = if world.threat.apps_on().map_err(|e| e.to_string())? {
        wanted_apps(world).map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };
    let placed: std::collections::HashSet<String> = world
        .engine
        .store
        .threat_rows()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|r| r.2)
        .collect();
    // 이미 막는 것은 파일이 잠깐 없어도 그대로 둔다
    let mut picked: Vec<(App, [(String, BlockSpec); 2], bool, bool)> = apps
        .into_iter()
        .map(|a| {
            let s = app_specs(&a.path);
            // 기록만 있고 밖에서 지워진 것은 새로 거는 것과 같다
            let old = world.threat_apps.contains(&a.key) && s.iter().all(|x| placed.contains(&x.0));
            let here = present(&a.path);
            (a, s, old, here)
        })
        .filter(|x| x.2 || x.3)
        .collect();
    // 상한을 넘으면: 이미 막는 것(파일이 있는 것) → 접속한 적 있는 것 → 최근 실행한 것. 새것이 막던 것을 밀어내지 않는다
    if picked.len() > APPS_CAP {
        picked.sort_by_key(|(a, _, old, here)| (!(*old && *here), !*here, !a.net, -a.last));
    }
    let over = picked
        .split_off(picked.len().min(APPS_CAP))
        .into_iter()
        .map(|x| x.0.key)
        .collect();
    let with = |f: &dyn Fn(bool) -> bool| -> Vec<(String, BlockSpec)> {
        ip.iter()
            .cloned()
            .chain(
                picked
                    .iter()
                    .filter(|p| f(p.2))
                    .flat_map(|p| p.1.iter().cloned()),
            )
            .collect()
    };
    let mut app_err = None;
    let mut apart = false;
    let n = match world.engine.sync_threat_leaving(&with(&|_| true), &leave) {
        Ok(n) => n,
        Err(e) if picked.iter().any(|p| !p.2) => {
            // 프로그램 하나(잠김·그사이 지워짐) 때문에 주소 목록까지 못 걸리면 안 된다: 새 프로그램을 빼고 건 뒤 따로 더한다.
            // 기록만 없고 이미 막고 있는 것은 지우지 않는다 — 다시 넣지 못하면 풀려 버린다
            let (held, new): (Vec<_>, Vec<_>) = picked
                .iter()
                .filter(|p| !p.2)
                .partition(|p| world.threat_apps.contains(&p.0.key));
            leave.extend(held.iter().map(|p| p.1[0].1.name.clone()));
            let n = world
                .engine
                .sync_threat_leaving(&with(&|old| old), &leave)
                .map_err(|_| e.to_string())?;
            let groups: Vec<&[(String, BlockSpec)]> = new.iter().map(|p| &p.1[..]).collect();
            apart = true;
            app_err = world
                .engine
                .add_threat(&groups)
                .into_iter()
                .next()
                .map(|x| x.1);
            n
        }
        Err(e) => return Err(e.to_string()),
    };
    if n == (0, 0) && !apart {
        // 바뀐 것이 없다: 다시 읽지 않는다(프로그램을 따로 더했으면 필터가 늘었으니 다시 읽는다)
        recount_with(world, now_live);
    } else {
        recount(world);
    }
    world.threat_app_err = app_err;
    world.threat_app_over = over;
    Ok(n)
}

/// 서비스를 멈출 때: 아직 못 적은 사본이 있으면 마저 적는다
pub fn close(world: &mut World) {
    if world.threat_err.is_none() {
        save_mirror(world);
    }
}

/// 켜짐·푼 항목·목록별 주소를 정책 DB 에도 적는다(바뀐 때만). 못 적으면 다음 대조 때 다시 한다
fn save_mirror(world: &mut World) {
    world.threat_unsaved = None;
    if let Err(e) = try_mirror(world) {
        eprintln!("threat: 상태 사본을 적지 못했습니다: {e}");
        world.threat_unsaved = Some(e);
        world.threat_check_at = world.threat_check_at.min(world.engine_wall() + RETRY_SECS);
    }
}

fn try_mirror(world: &mut World) -> Result<(), String> {
    let m = world
        .threat
        .mirror(world.threat_broken.is_some())
        .map_err(|e| e.to_string())?;
    let state = serde_json::to_vec(&m).map_err(|e| e.to_string())?;
    let parts = world.threat.parts().map_err(|e| e.to_string())?;
    let bytes = threat::store::parts_to_bytes(&parts);
    let sum = [&state, &bytes].map(|b| Sha256::digest(b).to_vec());
    if sum == world.threat_saved {
        return Ok(());
    }
    let applied = (sum[1] != world.threat_saved[1]).then_some(&bytes[..]);
    world
        .engine
        .store
        .set_threat_mirror(&state, applied)
        .map_err(|e| e.to_string())?;
    world.threat_saved = sum;
    world.threat.set_carry(Some(parts));
    Ok(())
}

/// 받기 스레드가 부른다: 지금 받을 목록. 때가 됐으면 걸린 필터도 다시 견준다
pub fn due(world: &mut World) -> Vec<Job> {
    let now = world.engine_wall();
    world.changes.expire(now);
    if world.threat_keys.unreadable() {
        world.threat_keys.retry();
        world.threat.set_keyed(world.threat_keys.feeds());
    }
    if now >= world.threat_check_at || world.threat_check_at > now + VERIFY_EVERY_SECS {
        // 파일을 못 쓰던 중이면 다시 열어 본다. 그동안 바뀐 것은 사본에서 이어받는다
        if world.threat_broken.is_some() {
            let (mut b, why) = open(
                world.threat_path.as_deref(),
                &mut world.engine,
                &world.threat_keys,
            );
            // 옮기다 실패하면 메모리 사본을 계속 쓴다
            if why.is_none() && b.take_over(&world.threat).is_ok() {
                world.threat = b;
                world.threat_broken = None;
            }
        } else {
            heal(world);
        }
        let _ = sync(world);
    }
    apply_due(world);
    if !world.threat.is_on().unwrap_or(false) {
        return Vec::new();
    }
    world
        .threat
        .due(now)
        .unwrap_or_default()
        .into_iter()
        // 키가 필요한데 없는 목록은 받지 않는다
        .filter_map(|f| {
            Some(Job {
                id: f.id,
                url: f.address(world.threat_keys.get(f.id))?,
                etag: world.threat.etag(f.id).ok().flatten(),
                key_seq: f.key_page.map(|_| world.threat_keys.seq()),
            })
        })
        .collect()
}

/// 모아 둔 새 주소를 걸 때가 됐으면 건다
pub fn apply_due(world: &mut World) {
    let now = world.engine_wall();
    // 시계가 뒤로 갔으면 기다리지 않는다
    if world
        .threat_apply_at
        .is_some_and(|t| now >= t || t > now + GATHER_SECS)
    {
        let _ = sync(world);
    }
}

/// 받은 결과를 반영한다. 끈 뒤에 도착한 것은 버린다. `more` = 이어서 올 목록이 있다: 주소 필터는 한꺼번에 맞춘다
/// (목록마다 다시 맞추면 엔진이 수십 초 화면에 답하지 못한다 — a31 시험)
pub fn fetched(world: &mut World, id: &str, got: Fetched, key_seq: Option<u64>, more: bool) {
    // 받는 사이 키가 바뀌었으면 전 키의 결과다. 새 키 탓으로 적지 않고 버린다(곧 새 키로 받는다)
    // 버리더라도, 앞에서 모아 둔 것은 아래에서 건다
    let stale = key_seq.is_some_and(|s| s != world.threat_keys.seq());
    if !world.threat.is_on().unwrap_or(false) {
        return;
    }
    if stale {
        return gathered(world, more);
    }
    let now = world.engine_wall();
    let got = match got {
        Fetched::Failed(e)
            if world.threat_keys.get(id).is_some()
                && ["401", "403"].iter().any(|c| e.ends_with(c)) =>
        {
            Fetched::Failed(format!("키가 맞지 않거나 쓸 수 없는 키입니다 — {e}"))
        }
        g => g,
    };
    // 저장하지 못하면 메모리 사본에 받아 바로 쓴다
    let old = world.threat.ip_sum(id).ok().flatten();
    let t = std::time::Instant::now();
    let r = write(world, |b| b.accept(id, got.clone(), now));
    let saved = t.elapsed();
    world.timings.record("차단 목록: 읽기·저장", saved);
    let t = std::time::Instant::now();
    match r {
        Ok(true) => {
            let same = old.is_some() && old == world.threat.ip_sum(id).ok().flatten();
            if same && world.threat_hold.is_none() && world.threat_err.is_none() {
                // 도메인만 바뀌었다: 주소 필터는 그대로다
                let _ = names_done(world);
            } else {
                sync_names(world);
                world.threat_apply_at.get_or_insert(now + GATHER_SECS);
            }
        }
        Ok(false) => {}
        // 까닭은 목록 상태(last_err)에 남았다
        Err(e) => eprintln!("threat: {id}: {e}"),
    }
    let named = t.elapsed();
    let t = std::time::Instant::now();
    gathered(world, more);
    // 엔진이 화면에 답하지 못한 시간을 찾을 수 있게 남긴다
    let all = saved + named + t.elapsed();
    if all.as_millis() >= 200 {
        eprintln!(
            "threat: {id} 반영 {}ms (읽기·저장 {}, 이름·사본 {}, 필터 {})",
            all.as_millis(),
            saved.as_millis(),
            named.as_millis(),
            t.elapsed().as_millis()
        );
    }
}

/// 마지막 목록이 실패했거나 버려졌어도 앞에서 모아 둔 것은 바로 건다
fn gathered(world: &mut World, more: bool) {
    if !more && world.threat_apply_at.is_some() {
        let _ = sync(world);
    } else {
        apply_due(world);
    }
}

fn bad(m: &str) -> RpcError {
    RpcError::with(ErrorCode::InvalidParams, m)
}

/// threat.set: 켜기·끄기 또는 피드 하나 켜기·끄기
pub fn set(world: &mut World, v: &api::methods::ThreatSetParams) -> Result<(), RpcError> {
    heal(world);
    let was_on = world.threat.is_on().map_err(terr)?;
    let was_apps = world.threat.apps_on().map_err(terr)?;
    let was_names = world.threat.names_on().map_err(terr)?;
    if v.names == Some(true) && !v.on.unwrap_or(was_on) {
        return Err(bad("도메인 차단은 자동 차단을 먼저 켜야 쓸 수 있습니다"));
    }
    let was_feed = match &v.feed {
        Some(f) => Some(
            world
                .threat
                .states(0)
                .map_err(terr)?
                .into_iter()
                .find(|s| s.id == *f)
                .ok_or_else(|| bad("없는 목록"))?
                .enabled,
        ),
        None => None,
    };
    if let (Some(on), None, None, None) = (v.names, v.on, v.apps, &v.feed) {
        // 이름 풀이는 WFP 와 무관하다: 필터가 고장 나도 끄고 켤 수 있어야 한다
        write(world, |b| b.set_names_on(on)).map_err(terr)?;
        return names_done(world);
    }
    if let (Some(f), Some(en)) = (&v.feed, v.enabled) {
        write(world, |b| b.set_enabled(f, en)).map_err(terr)?;
    }
    if let Some(on) = v.on {
        write(world, |b| b.set_on(on)).map_err(terr)?;
    }
    if let Some(on) = v.apps {
        write(world, |b| b.set_apps_on(on)).map_err(terr)?;
    }
    if let Some(on) = v.names {
        write(world, |b| b.set_names_on(on)).map_err(terr)?;
    }
    let mut r = sync(world);
    // 주소 필터를 못 바꿨는데 바뀌었다고 하지 않는다
    if let (Ok(_), Some(h), true) = (&r, &world.threat_hold, v.on.is_some() || v.feed.is_some()) {
        r = Err(terr(h));
    }
    // 하나도 막지 못했는데 켜짐이라고 하지 않는다
    if v.apps == Some(true) && world.threat_apps.is_empty() {
        if let (Ok(_), Some(e)) = (&r, &world.threat_app_err) {
            r = Err(terr(e));
        }
    }
    if let Err(e) = r {
        // 필터를 못 바꿨으면 설정도 되돌린다 — 화면이 "켜짐"이라 거짓말하지 않게
        let _ = write(world, |b| b.set_on(was_on));
        let _ = write(world, |b| b.set_apps_on(was_apps));
        let _ = write(world, |b| b.set_names_on(was_names));
        if let (Some(f), Some(en)) = (&v.feed, was_feed) {
            let _ = write(world, |b| b.set_enabled(f, en));
        }
        // 일부만 걸린 것이 있으면 되돌린 설정대로 다시 맞춘다
        let _ = sync(world);
        return Err(e);
    }
    unsaved(world)
}

fn key_feed(id: &str) -> Result<&'static threat::Feed, RpcError> {
    threat::feed(id)
        .filter(|f| f.key_page.is_some())
        .ok_or_else(|| bad("키를 쓰는 목록이 아닙니다"))
}

/// threat.key: 개인 키를 넣거나 지운다. 지워도 받아 둔 목록으로는 계속 막는다
pub fn set_key(world: &mut World, v: &api::methods::ThreatKeyParams) -> Result<(), RpcError> {
    let f = key_feed(&v.feed)?;
    world
        .threat_keys
        .set(f.id, v.key.as_deref())
        .map_err(|e| terr(format!("키를 저장하지 못했습니다: {e}")))?;
    // 전 키로 실패한 것 때문에 기다리지 않고 바로 받는다. 못 적어도 제때 다시 받으므로 실패로 치지 않는다
    let ids = world.threat_keys.feeds();
    world.threat.set_keyed(ids);
    let _ = write(world, |b| b.retry(f.id));
    Ok(())
}

/// 승인 창에 보일 줄. 값은 보이지 않는다
pub fn summary_key(
    world: &World,
    v: &api::methods::ThreatKeyParams,
) -> Result<Vec<String>, RpcError> {
    let f = key_feed(&v.feed)?;
    let had = world.threat_keys.get(f.id).is_some();
    Ok(match &v.key {
        Some(k) => vec![
            format!(
                "'{}' 목록을 받는 개인 키를 {}",
                f.name,
                if had {
                    "바꿉니다"
                } else {
                    "저장합니다"
                }
            ),
            format!("키 {}자. 값은 여기에도 기록에도 보이지 않습니다", k.len()),
            "이 PC 에 암호화해 저장하고, 목록을 받을 때 abuse.ch 에만 보냅니다".into(),
        ],
        None => vec![
            format!("'{}' 목록을 받는 개인 키를 지웁니다", f.name),
            "이 목록은 새로 받지 않습니다. 받아 둔 것이 있으면 그대로 씁니다".into(),
        ],
    })
}

/// 지금은 바뀌었지만 파일에도 사본에도 남기지 못했으면 그대로 알린다 — 다시 시작하면 되돌아가기 때문
fn unsaved(world: &World) -> Result<(), RpcError> {
    match (&world.threat_broken, &world.threat_unsaved) {
        (Some(_), Some(e)) => Err(terr(format!(
            "지금은 적용됐지만 저장하지 못했습니다. PC 나 서비스를 다시 시작하면 전 상태로 돌아갈 수 있습니다: {e}"
        ))),
        (None, Some(e)) => Err(terr(format!(
            "적용하고 저장했습니다. 다만 예비 사본은 적지 못해 1분 안에 다시 적습니다: {e}"
        ))),
        _ => Ok(()),
    }
}

/// threat.release: 하나 풀기(`block` 이면 다시 막기). 돌려주는 값 = (항목, 지금 실제로 막고 있는가)
pub fn release(
    world: &mut World,
    v: &api::methods::ThreatReleaseParams,
    actor: &str,
) -> Result<(String, bool), RpcError> {
    let value = norm_item(&v.kind, &v.value).map_err(|e| bad(&e.to_string()))?;
    heal(world);
    let now = world.engine_wall();
    let old = world
        .threat
        .releases()
        .map_err(terr)?
        .into_iter()
        .find(|r| r.kind == v.kind && r.value == value);
    if v.block {
        write(world, |b| b.unrelease(&v.kind, &value)).map_err(terr)?;
    } else {
        write(world, |b| b.release(&v.kind, &value, actor, now)).map_err(terr)?;
    }
    if v.kind == "domain" {
        names_done(world)?;
        let held = blocks_name(world, &value);
        return Ok((value, held));
    }
    let done = match (sync(world), &world.threat_hold) {
        (Ok(_), Some(h)) if v.kind == "ip" => Err(terr(h)),
        (r, _) => r,
    };
    if let Err(e) = done {
        match old {
            Some(o) => {
                let _ = write(world, |b| b.release(&o.kind, &o.value, &o.actor, o.ts));
            }
            None => {
                let _ = write(world, |b| b.unrelease(&v.kind, &value));
            }
        }
        return Err(e);
    }
    unsaved(world)?;
    let held = if v.kind == "app" {
        world.threat_apps.contains(&value)
    } else {
        blocks_ip(world, &value, "")
    };
    Ok((value, held))
}

/// 이 방향(`out`·`in`, 그 밖이면 어느 쪽이든)으로 막는가
fn blocks_ip(world: &World, ip: &str, dir: &str) -> bool {
    ip.parse::<IpAddr>().is_ok_and(|a| {
        let [out, inn] = &world.threat_applied;
        match dir {
            "out" => out.contains(a),
            "in" => inn.contains(a),
            _ => out.contains(a) || inn.contains(a),
        }
    })
}

/// 승인 창에 보일 줄
pub fn summary_set(
    world: &World,
    v: &api::methods::ThreatSetParams,
) -> Result<Vec<String>, RpcError> {
    let states = world.threat.states(world.engine_wall()).map_err(terr)?;
    let mut l = Vec::new();
    match v.on {
        Some(true) => {
            l.push("차단 목록 자동 차단을 켭니다".into());
            if v.names.is_none() && world.threat.names_on().map_err(terr)? {
                l.push("전에 켜 둔 도메인 차단도 다시 켭니다 — 이 PC 의 이름 풀이(DNS) 설정에 규칙 하나를 더합니다".into());
            }
            l.push("목록에 오른 인터넷 주소와의 연결을 양쪽 방향 모두 막습니다".into());
            l.push(
                "이 PC 가 다음 곳에서 목록을 정기적으로 받습니다(이 PC 의 기록은 보내지 않음):"
                    .into(),
            );
            for s in states.iter().filter(|s| {
                s.enabled
                    && threat::feed(&s.id)
                        .is_some_and(|f| f.address(world.threat_keys.get(f.id)).is_some())
            }) {
                let key = world.threat_keys.get(&s.id).is_some();
                l.push(format!(
                    "  {}{}",
                    s.name,
                    if key {
                        " — 넣어 둔 개인 키를 함께 보냅니다"
                    } else {
                        ""
                    }
                ));
            }
        }
        Some(false) => {
            if world.threat.names_on().map_err(terr)? {
                l.push("도메인 차단도 함께 멈추고 이름 풀이(DNS) 규칙을 지웁니다".into());
            }
            l.push("차단 목록 자동 차단을 끕니다 — 목록으로 막던 것이 모두 풀립니다".into())
        }
        None => {}
    }
    match v.apps {
        Some(true) => {
            let a = wanted_apps(world).map_err(terr)?;
            l.push("서명 없는 프로그램의 인터넷 접속(나가는 연결)을 막습니다".into());
            l.push(format!(
                "지금 아는 것 {}개, 그중 전에 접속한 기록이 있는 것 {}개. 앞으로 실행되는 것도 막습니다",
                a.len(),
                a.iter().filter(|x| x.net).count()
            ));
            for x in a.iter().filter(|x| x.net).take(8) {
                l.push(format!("  {}", x.path));
            }
        }
        Some(false) => {
            l.push("서명 없는 프로그램을 더는 막지 않습니다 — 막던 것이 모두 풀립니다".into())
        }
        None => {}
    }
    match v.names {
        Some(true) => {
            l.push(
                "도메인 차단을 켭니다 — 목록에 오른 사이트 이름은 접속할 주소를 찾지 못하게 합니다"
                    .into(),
            );
            l.push("이 PC 의 이름 풀이(DNS) 설정에 규칙 하나를 더합니다. 끄거나 제거하면 지우고, 다시 부팅하면 사라졌다가 서비스가 다시 겁니다".into());
            l.push("막지 않는 이름은 지금 쓰는 DNS 서버에 그대로 묻습니다. 서비스가 멈추면 막지 않고 인터넷은 이어집니다".into());
            l.push("브라우저의 보안 DNS(DoH)를 켜 두면 그 브라우저에서는 막지 못합니다".into());
        }
        Some(false) => l.push("도메인 차단을 끕니다 — 이름 풀이(DNS) 규칙을 지웁니다".into()),
        None => {}
    }
    if let (Some(f), Some(en)) = (&v.feed, v.enabled) {
        let s = states
            .iter()
            .find(|s| s.id == *f)
            .ok_or_else(|| bad("없는 목록"))?;
        l.push(format!(
            "목록 '{}'({}개)을 {}",
            s.name,
            s.entries,
            if en {
                "씁니다"
            } else {
                "쓰지 않습니다"
            }
        ));
    }
    Ok(l)
}

pub fn summary_release(
    world: &World,
    v: &api::methods::ThreatReleaseParams,
) -> Result<Vec<String>, RpcError> {
    let value = norm_item(&v.kind, &v.value).map_err(|e| bad(&e.to_string()))?;
    if v.kind == "app" {
        return Ok(if v.block {
            vec![format!(
                "서명 없는 프로그램 {value} 의 인터넷 접속을 다시 막습니다"
            )]
        } else {
            vec![
                format!("서명 없는 프로그램 {value} 하나만 풉니다(다른 항목은 계속 막습니다)"),
                "이 자리의 파일이 다른 것으로 바뀌어도 풀린 채입니다".into(),
            ]
        });
    }
    let who = if v.kind == "domain" {
        world.threat.who_names(&value).map_err(terr)?
    } else {
        let ip: IpAddr = value.parse().map_err(|_| bad("주소가 아님"))?;
        world.threat.who_lists(ip).map_err(terr)?
    };
    let mut l = vec![if v.block {
        format!("{value} 을(를) 다시 막습니다")
    } else {
        format!("{value} 하나만 풉니다(다른 항목은 계속 막습니다)")
    }];
    if who.is_empty() {
        l.push("지금은 어느 목록에도 없습니다".into());
    } else {
        l.push(format!("오른 목록: {}", who.join(", ")));
    }
    if !v.block {
        l.push("목록이 새로 바뀌어도 다시 막지 않습니다".into());
    }
    Ok(l)
}

/// threat.status: 막힌 것·푼 것·목록 상태를 한 번에. 읽기만 한다.
/// `blocked`·`filters` 는 목록이 아니라 실제로 건 것 기준이다. 푼 항목은 `items` 에 넣지 않는다(`releases` 에 있다)
pub fn status(world: &World, limit: i64, q: Option<&str>) -> Result<serde_json::Value, RpcError> {
    struct Item {
        kind: String,
        value: String,
        n: i64,
        first: i64,
        last: i64,
        blocked: bool,
        out: bool,
        apps: Vec<serde_json::Value>,
    }
    let now = world.engine_wall();
    let rel = world.threat.releases().map_err(terr)?;
    // 주소 목록으로 건 필터 수(WFP 에서 셈)
    let filters = world.threat_live;
    let blocks_app = |k: &str| world.threat_apps.contains(k);
    // 대상(주소)마다 한 줄, 그 아래 프로그램·방향별
    let mut items: Vec<Item> = Vec::new();
    let mut at: std::collections::HashMap<(String, String), usize> = Default::default();
    for h in world
        .threat
        .hits(threat::store::MAX_HITS + threat::store::MAX_NAME_HITS)
        .map_err(terr)?
        .into_iter()
        .filter(|h| !rel.iter().any(|r| r.kind == h.kind && r.value == h.value))
    {
        let i = *at
            .entry((h.kind.clone(), h.value.clone()))
            .or_insert_with(|| {
                items.push(Item {
                    blocked: true,
                    kind: h.kind,
                    value: h.value,
                    n: 0,
                    first: h.first,
                    last: h.last,
                    out: false,
                    apps: Vec::new(),
                });
                items.len() - 1
            });
        let it = &mut items[i];
        // 막혔던 방향을 모두 지금도 막는가. 걸린 필터의 내용을 모르면(두 기록을 다 잃음) 막혔던 것이니 막는 것으로 본다
        it.blocked &= if it.kind == "app" {
            blocks_app(&it.value)
        } else if it.kind == "domain" {
            blocks_name(world, &it.value)
        } else {
            world.threat_unknown || blocks_ip(world, &it.value, &h.dir)
        };
        it.n += h.n;
        it.last = it.last.max(h.last);
        it.first = it.first.min(h.first);
        it.out |= h.dir == "out";
        it.apps
            .push(serde_json::json!({ "app": h.app, "dir": h.dir, "n": h.n, "rport": h.rport }));
    }
    let q = q.map(str::trim).filter(|q| !q.is_empty());
    if let Some(q) = q {
        let low = q.to_lowercase();
        items.retain(|i| {
            i.value.contains(&low)
                || i.apps.iter().any(|a| {
                    a["app"]
                        .as_str()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(&low)
                })
        });
        // 막힌 기록에 없어도 주소를 그대로 적었고 지금 막는 중이면 보여 준다 — 기록이 밀려나도 풀 수 있게
        if let Ok(v) = norm_item("ip", q) {
            if !items.iter().any(|i| i.value == v) && blocks_ip(world, &v, "") {
                items.push(Item {
                    kind: "ip".into(),
                    value: v,
                    n: 0,
                    first: 0,
                    last: 0,
                    blocked: true,
                    out: false,
                    apps: Vec::new(),
                });
            }
        }
    }
    if let Some(v) = q.and_then(|q| norm_item("domain", q).ok()) {
        if !items.iter().any(|i| i.value == v) && blocks_name(world, &v) {
            items.push(Item {
                kind: "domain".into(),
                value: v,
                n: 0,
                first: 0,
                last: 0,
                blocked: true,
                out: false,
                apps: Vec::new(),
            });
        }
    }
    // 풀 일이 있는 것부터: 지금 막는 것 → 이 PC 에서 나간 것 → 최근 것
    items.sort_by_key(|i| (!i.blocked, !i.out, -i.last));
    let total = items.len();
    // 막힌 사이트가 아무리 많아도 주소·프로그램이 화면에서 밀려나지 않게 절반까지는 서로 남겨 둔다
    let limit = limit.clamp(1, 1000) as usize;
    let sites = items.iter().filter(|i| i.kind == "domain").count();
    let sites = sites.min((limit / 2).max(limit.saturating_sub(total - sites)));
    let (mut s, mut o) = (sites, limit - sites);
    items.retain(|i| {
        let left = if i.kind == "domain" { &mut s } else { &mut o };
        let keep = *left > 0;
        *left = left.saturating_sub(1);
        keep
    });
    let items: Vec<serde_json::Value> = items
        .into_iter()
        .map(|i| {
            let lists = if i.kind == "domain" {
                world.threat.who_names(&i.value)
            } else {
                i.value
                    .parse()
                    .map_or(Ok(Vec::new()), |a| world.threat.who_lists(a))
            }
            .unwrap_or_default();
            serde_json::json!({
                "kind": i.kind, "value": i.value, "n": i.n, "first": i.first, "last": i.last,
                "lists": lists, "blocked": i.blocked, "apps": i.apps,
            })
        })
        .collect();
    // 서명 없는 프로그램: 켜기 전에는 막힐 것, 켠 뒤에는 막는 것. 접속한 적 있는 것부터
    let mut apps = wanted_apps(world).map_err(terr)?;
    let app_total = apps.len();
    let apps_on = world.threat.apps_on().map_err(terr)?;
    // 켜면 실제로 막힐 수: 지워진 파일은 막을 것이 없고, 한 번에 막는 수에 상한이 있다
    let will = if apps_on {
        world.threat_apps.len()
    } else {
        apps.iter()
            .filter(|a| !world.threat_app_gone.contains(&a.key))
            .count()
            .min(APPS_CAP)
    };
    if let Some(q) = q {
        let low = q.replace('/', "\\").to_lowercase();
        apps.retain(|a| a.key.contains(&low));
    }
    apps.sort_by_key(|a| (!a.net, -a.last));
    let app_match = apps.len();
    let apps: Vec<serde_json::Value> = apps
        .into_iter()
        .take(200)
        .map(|a| {
            serde_json::json!({
                "blocked": blocks_app(&a.key), "value": a.key, "path": a.path,
                "status": a.status, "last": a.last, "net": a.net,
            })
        })
        .collect();
    let feeds: Vec<serde_json::Value> = world
        .threat
        .states(now)
        .map_err(terr)?
        .into_iter()
        .map(|s| {
            let page = threat::feed(&s.id).and_then(|f| f.key_page);
            let has = world.threat_keys.get(&s.id).is_some();
            let mut j = serde_json::to_value(s).unwrap_or_default();
            j["key_page"] = page.into();
            j["has_key"] = has.into();
            j["key_err"] = (page.is_some() && !has && world.threat_keys.unreadable()).into();
            j
        })
        .collect();
    let (name_state, name_err) = match world.names.state() {
        State::Off => ("off", None),
        State::Starting => ("starting", None),
        State::On => ("on", None),
        State::Failed(e) => ("failed", Some(e)),
    };
    Ok(serde_json::json!({
        "names": {
            "on": world.threat.names_on().map_err(terr)?,
            "state": name_state,
            "error": name_err,
        },
        "on": world.threat.is_on().map_err(terr)?,
        "apps": {
            "on": apps_on,
            "blocked": world.threat_apps.len(),
            "will": will,
            "elsewhere": world.threat_app_elsewhere.len(),
            "total": app_total,
            "matched": app_match,
            "over": world.threat_app_over.len(),
            "error": world.threat_app_err,
            "items": apps,
        },
        "filters": filters,
        "error": world.threat_err,
        "broken": world.threat_broken,
        "feeds": feeds,
        "releases": rel,
        "items": items,
        "total": total,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_of(n: u32) -> IpSet {
        let mut s = IpSet::default();
        for i in 0..n {
            let a = 0x2D00_0000 + i * 3;
            s.v4.push((a, a));
        }
        s.v6.push((0x2a00u128 << 112, (0x2a00u128 << 112) + 6));
        s.normalize();
        s
    }

    #[test]
    fn specs_cover_every_address_in_both_directions() {
        let s = set_of(1234);
        let v = specs(&s, None);
        for dir in [Direction::Out, Direction::In] {
            let n: usize = v
                .iter()
                .filter(|x| x.1.direction == dir)
                .map(|x| x.1.remote_v4.len())
                .sum();
            assert_eq!(n, 1234);
        }
        assert!(v.iter().all(|(_, s)| s.threat
            && s.filter_count() == 1
            && !s.is_empty_match()
            && s.remote_v4.len() + s.remote_v6.len() <= PER_FILTER));
        let uniq: std::collections::HashSet<_> = v.iter().map(|x| &x.0).collect();
        assert_eq!(uniq.len(), v.len(), "지문이 겹치면 필터가 빠진다");
        assert!(
            specs(&IpSet::default(), Some("x")).is_empty(),
            "목록이 없으면 필터도 없다"
        );
    }

    #[test]
    fn a_small_change_touches_only_its_own_area() {
        let mut a = set_of(2000);
        for k in 50u32..90 {
            a.v4.push((k << 24, k << 24));
        }
        a.normalize();
        let mut b = a.clone();
        b.v4.retain(|r| r.0 != 60 << 24);
        let x: std::collections::HashSet<_> = specs(&a, None).into_iter().map(|x| x.0).collect();
        let y: std::collections::HashSet<_> = specs(&b, None).into_iter().map(|x| x.0).collect();
        assert_eq!((x.difference(&y).count(), y.difference(&x).count()), (2, 0));
    }
}
