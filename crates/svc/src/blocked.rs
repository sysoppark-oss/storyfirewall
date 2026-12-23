//! 차단 통신 집계(개편안 2판 1-2②, 42차 Q1): WFP CLASSIFY_DROP 구독 → 채널 → 집계 스레드 → traffic_hourly.blocked
//!
//! - 콜백(BFE 스레드)은 `try_send` 한 번만 한다. 채널이 차면 버리고 `lost` 를 센다 — 과소 집계를 숨기지 않는다(화면은 "최소 N건").
//! - 우리 필터가 막은 것만 센다(`our_filters`, 엔진 스레드가 정책이 바뀔 때·주기 판정마다 갱신). Windows 방화벽 등
//!   다른 Provider 의 차단은 세지 않는다.
//! - 집계 스레드는 자기 SQLite 연결(WAL)로 10초마다 시간대별 합계를 쓴다. 조회 경로는 건드리지 않는다.
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// 우리 WFP 필터 id 집합(엔진 스레드가 갱신)
pub type OurFilters = Arc<RwLock<HashSet<u64>>>;

/// 채널 상한(초당 수만 건 폭주 때 BFE 스레드를 막지 않게 작게)
pub const CHANNEL_CAP: usize = 4096;
/// 집계 → DB 쓰기 주기
pub const FLUSH_EVERY: Duration = Duration::from_secs(10);

/// 콜백이 채널에 미는 정보. 집계(우리 필터만 시간대별)와 차단 기록(모든 공급자, 최근 N건)이 함께 쓴다
#[derive(Debug, Clone, Default)]
pub struct Drop {
    pub ts_ft: i64,
    pub filter_id: u64,
    /// 차단 기록(사용자 요청 2026-11-09 — "인터넷 액세스가 차단되었습니다"의 이유 찾기)
    pub app: String,
    pub remote: String,
    pub rport: u16,
    pub lport: u16,
    pub proto: u8,
    /// 0 나가기, 1 들어오기, 그 밖 모름
    pub dir: u32,
    pub loopback: bool,
    /// 서비스 시작 때 BFE 기록에서 되읽은 것 — 기록에만 넣고 시간대 집계에는 넣지 않는다(이미 셌다)
    pub backfill: bool,
}

/// 차단 기록 한 줄(화면용). 외부 문자열(app·필터 이름)은 화면이 위생 처리한다
#[derive(Debug, Clone, serde::Serialize)]
pub struct BlockRec {
    /// unix 초
    pub ts: i64,
    pub filter_id: u64,
    pub app: String,
    pub remote: String,
    pub rport: u16,
    pub lport: u16,
    pub proto: u8,
    pub dir: &'static str,
    pub loopback: bool,
    /// 받은 때 이 필터가 우리 정책 필터 목록(엔진 DB)에 있었나 — 공급자 키만으로 "우리 것"이라 하지 않는다(46차 Q2·Q3)
    pub ours_at: bool,
}

/// 규칙·프로그램별 누적(46차 답변 Q2 수용): 최근 3,000건 고리가 다량 차단으로 밀려나도 "어느 규칙이 어느 프로그램을 몇 번" 은 남는다
#[derive(Debug, Clone, serde::Serialize)]
pub struct RuleAgg {
    pub filter_id: u64,
    pub app: String,
    pub n: u64,
    pub first: i64,
    pub last: i64,
    pub remote: String,
    pub rport: u16,
    pub dir: &'static str,
    pub loopback: bool,
    pub ours_at: bool,
}
/// 누적 칸 상한(넘으면 새 칸은 만들지 않고 overflow 로 센다)
pub const RULES_CAP: usize = 2000;

/// 최근 차단 기록(메모리, 서비스가 꺼지면 사라지지만 시작 때 BFE 기록 최근 것을 되읽는다) + 필터 정보 표
#[derive(Default)]
pub struct RecentInner {
    pub items: std::collections::VecDeque<BlockRec>,
    pub filters: HashMap<u64, Option<policy::FilterInfo>>,
    /// 같은 (필터, 프로그램, 원격, 포트)가 1초 안에 거듭 오면 하나로(폭주 때 기록이 한 프로그램으로 덮이지 않게)
    pub dup_skipped: u64,
    /// (필터, 프로그램) → 누적
    pub rules: HashMap<(u64, String), RuleAgg>,
    pub rules_overflow: u64,
    /// 고리에서 밀려난 줄 수
    pub evicted: u64,
}
pub type Recent = Arc<std::sync::Mutex<RecentInner>>;
/// 기록 상한
pub const RECENT_CAP: usize = 3000;

/// msFwpDirection: FWP_DIRECTION_IN 0x3900 · OUT 0x3901 · FORWARD 0x3902 (FWPM_NET_EVENT_CLASSIFY_DROP1/2 문서).
/// FWP_DIRECTION_OUTBOUND 0 · INBOUND 1 꼴도 받는다(CLASSIFY_ALLOW0 은 이쪽). install-136 실측: 0x3900 이 와서 빈칸이었다
pub fn dir_word(d: u32) -> &'static str {
    match d {
        0x3901 | 0 => "out",
        0x3900 | 1 => "in",
        0x3902 => "fwd",
        _ => "",
    }
}

impl RecentInner {
    /// 한 줄 넣기(최신이 뒤). 바로 앞 몇 줄과 같은 것이 1초 안이면 건너뛴다
    /// 넣었으면 true(1초 안 같은 것으로 묶였으면 false — 누적에만 셈)
    pub fn push(&mut self, d: &Drop, ours_at: bool) -> bool {
        let ts = crate::runtime::filetime_to_unix(d.ts_ft);
        // 누적은 묶기·밀려남과 상관없이 모든 사건을 센다
        let key = (d.filter_id, d.app.clone());
        if let Some(a) = self.rules.get_mut(&key) {
            a.n += 1;
            a.first = a.first.min(ts);
            if ts >= a.last {
                a.last = ts;
                a.remote = d.remote.clone();
                a.rport = d.rport;
            }
        } else if self.rules.len() < RULES_CAP {
            self.rules.insert(
                key,
                RuleAgg {
                    filter_id: d.filter_id,
                    app: d.app.clone(),
                    n: 1,
                    first: ts,
                    last: ts,
                    remote: d.remote.clone(),
                    rport: d.rport,
                    dir: dir_word(d.dir),
                    loopback: d.loopback,
                    ours_at,
                },
            );
        } else {
            self.rules_overflow += 1;
        }
        let dup = self.items.iter().rev().take(8).any(|r| {
            r.filter_id == d.filter_id
                && r.app == d.app
                && r.remote == d.remote
                && r.rport == d.rport
                && (ts - r.ts).abs() <= 1
        });
        if dup {
            self.dup_skipped += 1;
            return false;
        }
        self.items.push_back(BlockRec {
            ts,
            filter_id: d.filter_id,
            app: d.app.clone(),
            remote: d.remote.clone(),
            rport: d.rport,
            lport: d.lport,
            proto: d.proto,
            dir: dir_word(d.dir),
            loopback: d.loopback,
            ours_at,
        });
        // 되읽은 옛 기록(backfill)은 시각이 앞설 수 있다 — 시각 순을 지킨다(3000건이라 정렬은 싸다)
        if self.items.len() >= 2 && self.items[self.items.len() - 2].ts > ts {
            self.items.make_contiguous().sort_by_key(|r| r.ts);
        }
        while self.items.len() > RECENT_CAP {
            self.items.pop_front();
            self.evicted += 1;
        }
        true
    }

    /// DB 에서 되읽은 줄 하나(시작 때). 묶기 검사 없이 넣고 누적도 센다
    pub fn load_row(&mut self, r: &graph::store::BlockedRow) {
        let d = Drop {
            ts_ft: crate::runtime::unix_to_filetime(r.ts),
            filter_id: r.filter_id,
            app: r.app.clone(),
            remote: r.remote.clone(),
            rport: r.rport,
            lport: r.lport,
            proto: r.proto,
            dir: match r.dir.as_str() {
                "in" => 0x3900,
                "out" => 0x3901,
                "fwd" => 0x3902,
                _ => u32::MAX,
            },
            loopback: r.loopback,
            backfill: true,
        };
        // 묶기 검사를 피하려고 바로 넣는다(같은 시각 같은 줄이 DB 에 여럿이면 그대로)
        let before = self.dup_skipped;
        if !self.push(&d, r.ours_at) {
            self.dup_skipped = before;
            let ts = r.ts;
            self.items.push_back(BlockRec {
                ts,
                filter_id: r.filter_id,
                app: r.app.clone(),
                remote: r.remote.clone(),
                rport: r.rport,
                lport: r.lport,
                proto: r.proto,
                dir: dir_word(d.dir),
                loopback: r.loopback,
                ours_at: r.ours_at,
            });
            while self.items.len() > RECENT_CAP {
                self.items.pop_front();
            }
        }
    }
}

/// 기록 한 줄 → DB 줄
pub fn to_row(r: &BlockRec) -> graph::store::BlockedRow {
    graph::store::BlockedRow {
        ts: r.ts,
        filter_id: r.filter_id,
        app: r.app.clone(),
        remote: r.remote.clone(),
        rport: r.rport,
        lport: r.lport,
        proto: r.proto,
        dir: r.dir.to_string(),
        loopback: r.loopback,
        ours_at: r.ours_at,
    }
}

/// DB 보관 기간·상한(2026-11-10): 7일, 10만 줄. 한 시간마다 정리
pub const KEEP_SECS: i64 = 7 * 86_400;
pub const KEEP_ROWS: i64 = 100_000;

/// 재부팅으로 번호를 빼앗긴 옛 기록이 옮겨 가는 번호의 시작(WFP 번호와 겹치지 않고 JS 숫자로도 정확하다)
const MOVED_BASE: u64 = 1 << 50;

impl RecentInner {
    /// 필터 번호 `old` 를 이제 다른 필터가 쓴다: 옛 줄·누적·이름을 비켜 놓은 번호 `new` 로 옮긴다
    fn move_filter(&mut self, old: u64, new: u64) {
        if let Some(f) = self.filters.remove(&old) {
            self.filters.insert(new, f);
        }
        for r in self.items.iter_mut().filter(|r| r.filter_id == old) {
            r.filter_id = new;
        }
        let keys: Vec<_> = self.rules.keys().filter(|k| k.0 == old).cloned().collect();
        for k in keys {
            if let Some(mut a) = self.rules.remove(&k) {
                a.filter_id = new;
                self.rules.insert((new, k.1), a);
            }
        }
    }
}

/// 콜백 쪽 싱크: try_send 만, 넘치면 lost
#[derive(Clone)]
pub struct Sink {
    tx: SyncSender<Drop>,
    pub lost: Arc<AtomicU64>,
}
impl Sink {
    pub fn push(&self, d: Drop) {
        match self.tx.try_send(d) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.lost.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {}
        }
    }
}

pub fn channel() -> (Sink, Receiver<Drop>, Arc<AtomicU64>) {
    let (tx, rx) = sync_channel(CHANNEL_CAP);
    let lost = Arc::new(AtomicU64::new(0));
    (
        Sink {
            tx,
            lost: lost.clone(),
        },
        rx,
        lost,
    )
}

/// 시간대별 (차단 수, 유실 수) 누적 — 순수 로직(시험용)
#[derive(Default)]
pub struct Agg {
    pub hours: HashMap<i64, u64>,
}
impl Agg {
    /// FILETIME → 시간대(unix 초, 시 단위). 우리 필터가 아니면 세지 않는다
    pub fn add(&mut self, d: &Drop, ours: &HashSet<u64>) -> bool {
        if d.backfill || !ours.contains(&d.filter_id) {
            return false;
        }
        let hour = graph::Store::hour_bucket(d.ts_ft);
        *self.hours.entry(hour).or_insert(0) += 1;
        true
    }
    pub fn take(&mut self) -> HashMap<i64, u64> {
        std::mem::take(&mut self.hours)
    }
}

/// 차단 목록 필터인가(이름의 머리로 — 정책 필터는 머리가 달라 정책 이름을 어떻게 지어도 섞이지 않는다).
/// 우리 필터 목록에 있는지는 부르는 쪽이 따로 본다
pub fn is_threat(i: &policy::FilterInfo) -> bool {
    i.ours && i.name.starts_with(policy::spec::THREAT_PREFIX)
}

/// 서명 없는 프로그램을 막는 필터면 그 실행 파일 경로
pub fn threat_app(i: &policy::FilterInfo) -> Option<&str> {
    i.name
        .strip_prefix(policy::spec::THREAT_PREFIX)?
        .strip_prefix(policy::spec::THREAT_APP_NAME)
}

/// 필터 번호 → 정보. 없는 필터는 `Ok(None)`, 물어볼 수 없으면 오류
pub type Resolver = Box<dyn FnMut(u64) -> Result<Option<policy::FilterInfo>, String>>;
/// WFP 세션은 스레드 안에서 만든다 — HANDLE 은 Send 가 아니다
pub type ResolverFactory = Box<dyn FnOnce() -> Resolver + Send>;

/// 집계 스레드 본체: rx 에서 받아 모았다가 FLUSH_EVERY 마다 store 에 쓴다. rx 가 닫히면 끝
pub fn run(
    rx: Receiver<Drop>,
    lost: Arc<AtomicU64>,
    ours: OurFilters,
    recent: Recent,
    resolver: ResolverFactory,
    db_path: String,
    threat_db: Option<std::path::PathBuf>,
    log: impl Fn(String),
) {
    // 차단 목록에 막힌 것(대상·프로그램·방향별 누적) — '막힌 것' 화면이 읽는다
    // 쓸 때만 열고 닫는다: 파일이 깨졌을 때 엔진이 옆으로 치울 수 있게(Windows 는 열린 파일의 이름을 못 바꾼다)
    let put_hits = |hits: &_| -> ::threat::store::Result<()> {
        let Some(p) = &threat_db else { return Ok(()) };
        ::threat::store::HitLog::open(rusqlite::Connection::open(p)?)?.add(hits)
    };
    // 번호 → 이름을 물은 사건의 시각. 되읽은 이름은 옛 줄의 것이고, 도는 중에도 BFE 가 다시 시작하면 번호가 바뀐다
    // → 이번에 켠 뒤 처음 보거나 물은 지 10초가 지났으면 다시 묻는다
    let mut known: HashMap<u64, i64> = HashMap::new();
    let mut next_moved = MOVED_BASE;
    // 옛 줄이 쓰던 번호와, 아직 DB 에 못 옮긴 번호 바꿈
    let mut loaded: HashSet<u64> = HashSet::new();
    let mut moves: Vec<(u64, u64)> = Vec::new();
    let mut hits: HashMap<::threat::store::HitKey, (i64, i64, i64, u16)> = HashMap::new();
    let mut resolve = resolver();
    let store = match graph::Store::open(&db_path) {
        Ok(s) => s,
        Err(e) => {
            log(format!("blocked: graph db open failed: {e}"));
            return;
        }
    };
    // 차단 기록 되읽기(최근 7일): 서비스를 다시 켜도 기록·누적이 이어진다. 이 시각 이전의 BFE 되읽기는 건너뛴다(겹침)
    let now_unix = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    };
    let mut db_max_ts = i64::MIN;
    match store.blocked_filter_max() {
        Ok(m) => next_moved = next_moved.max(m + 1),
        Err(e) => log(format!("blocked: max id read failed: {e}")),
    }
    match store.blocked_log_load(now_unix() - KEEP_SECS) {
        Ok((rows, fs)) => {
            if let Ok(mut g) = recent.lock() {
                for (id, f) in fs {
                    g.filters.insert(
                        id,
                        Some(policy::FilterInfo {
                            name: f.name,
                            description: f.description,
                            provider_name: f.provider_name,
                            provider_key: f.provider_key,
                            ours: f.ours,
                        }),
                    );
                }
                for r in &rows {
                    g.load_row(r);
                    loaded.insert(r.filter_id);
                    db_max_ts = db_max_ts.max(r.ts);
                }
            }
            log(format!("blocked: loaded {} rows from db", rows.len()));
        }
        Err(e) => log(format!("blocked: db load failed: {e}")),
    }
    let mut pending: Vec<graph::store::BlockedRow> = Vec::new();
    let mut pending_filters: Vec<(u64, graph::store::BlockedFilter, i64)> = Vec::new();
    let mut last_prune = std::time::Instant::now() - std::time::Duration::from_secs(3600);
    let mut agg = Agg::default();
    let mut last = std::time::Instant::now();
    let mut done = false;
    loop {
        if done {
            break;
        }
        match rx.recv_timeout(FLUSH_EVERY) {
            Ok(d) => {
                let set = ours.read().map(|g| g.clone()).unwrap_or_default();
                agg.add(&d, &set);
                // 차단 기록: 처음 보는 필터면 그때 이름·공급자를 읽어 둔다(나중에 필터가 지워져도 남게)
                let ts_unix = crate::runtime::filetime_to_unix(d.ts_ft);
                // DB 에 이미 있는 구간의 BFE 되읽기는 건너뛴다(시작 때 겹침)
                let skip = d.backfill && ts_unix <= db_max_ts;
                if let (false, Ok(mut g)) = (skip, recent.lock()) {
                    let asked = known.get(&d.filter_id).copied();
                    if asked.map_or(true, |t| (ts_unix - t).abs() >= 10) {
                        known.insert(d.filter_id, ts_unix);
                        let answer = resolve(d.filter_id);
                        // 물어볼 수 없으면 아는 이름을 그대로 쓴다
                        let sure = answer.is_ok();
                        let mut info = answer.unwrap_or_default();
                        let old = g.filters.get(&d.filter_id).cloned().flatten();
                        let had = asked.is_some() || loaded.contains(&d.filter_id);
                        let other = match (&old, &info) {
                            (Some(o), Some(i)) => {
                                o.name != i.name || o.provider_key != i.provider_key
                            }
                            // 이름을 모르는 옛 줄이 이 필터의 것인지 알 수 없다 → 이 이름을 붙이지 않는다
                            (None, Some(_)) => had,
                            // 이미 지워진 필터. 전에 켰을 때의 이름은 재부팅 뒤 다른 필터의 것일 수 있다
                            (Some(_), None) => sure && asked.is_none() && !d.backfill,
                            (None, None) => false,
                        };
                        if other {
                            let to = next_moved;
                            next_moved += 1;
                            g.move_filter(d.filter_id, to);
                            loaded.remove(&d.filter_id);
                            // 아직 DB 에 안 쓴 줄도 옛 것이다
                            for r in pending.iter_mut().filter(|r| r.filter_id == d.filter_id) {
                                r.filter_id = to;
                            }
                            for f in pending_filters.iter_mut().filter(|f| f.0 == d.filter_id) {
                                f.0 = to;
                            }
                            moves.push((d.filter_id, to));
                        } else if info.is_none() {
                            // 이번에 켠 뒤 이미 확인한 필터가 지워졌다: 적어 둔 이름을 쓴다
                            info = old;
                        }
                        if let Some(i) = &info {
                            pending_filters.push((
                                d.filter_id,
                                graph::store::BlockedFilter {
                                    name: i.name.clone(),
                                    description: i.description.clone(),
                                    provider_name: i.provider_name.clone(),
                                    provider_key: i.provider_key.clone(),
                                    ours: i.ours,
                                },
                                ts_unix,
                            ));
                        }
                        g.filters.insert(d.filter_id, info);
                    }
                    let ours_at = set.contains(&d.filter_id);
                    // 막힌 것의 단위: 목록에 오른 주소, 또는 서명 없는 프로그램
                    let threat_hit = g
                        .filters
                        .get(&d.filter_id)
                        .and_then(|x| x.as_ref())
                        .filter(|i| ours_at && is_threat(i))
                        .map(|i| threat_app(i).map(str::to_string));
                    if g.push(&d, ours_at) {
                        if let (Some(prog), true) = (threat_hit, threat_db.is_some()) {
                            // 기록 고리의 끝 줄이 아니라 방금 받은 것으로 — 되읽은 옛 사건은 고리 중간에 들어간다
                            let (kind, value, app) = match prog {
                                Some(p) => ("app", p, String::new()),
                                None => ("ip", d.remote.clone(), d.app.clone()),
                            };
                            let e = hits
                                .entry(::threat::store::HitKey {
                                    kind,
                                    value,
                                    app,
                                    dir: dir_word(d.dir),
                                })
                                .or_insert((0, ts_unix, ts_unix, d.rport));
                            e.0 += 1;
                            e.1 = e.1.min(ts_unix);
                            e.2 = e.2.max(ts_unix);
                            e.3 = d.rport;
                        }
                        pending.push(to_row(&BlockRec {
                            ts: ts_unix,
                            filter_id: d.filter_id,
                            app: d.app.clone(),
                            remote: d.remote.clone(),
                            rport: d.rport,
                            lport: d.lport,
                            proto: d.proto,
                            dir: dir_word(d.dir),
                            loopback: d.loopback,
                            ours_at,
                        }));
                    }
                }
                // 폭주 때 recv 만 계속 성공하면 flush 가 밀린다 → 시간으로도 끊는다
                if last.elapsed() < FLUSH_EVERY {
                    continue;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            // 보내는 쪽이 끝나면(서비스 멈춤) 쌓인 것을 쓰고 나간다
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => done = true,
        }
        last = std::time::Instant::now();
        // 차단 기록 DB 보관(10초마다 묶어서), 한 시간마다 7일·10만 줄 정리
        // 옛 줄을 먼저 비켜 놓는다. 못 옮겼으면 새 줄·이름도 다음 바퀴에 — 옛 것과 섞이지 않게
        while let Some((old, new)) = moves.first().copied() {
            if let Err(e) = store.blocked_filter_move(old, new) {
                log(format!("blocked: filter move failed: {e}"));
                break;
            }
            moves.remove(0);
        }
        let held = !moves.is_empty() && pending.len() < 10_000;
        if !held {
            for (id, f, ts) in pending_filters.drain(..) {
                if let Err(e) = store.blocked_filter_put(id, &f, ts) {
                    log(format!("blocked: filter write failed: {e}"));
                }
            }
        }
        if !pending.is_empty() && !held {
            if let Err(e) = store.blocked_log_insert(&pending) {
                log(format!("blocked: log write failed: {e}"));
            }
            pending.clear();
        }
        if !hits.is_empty() {
            // 못 썼으면(잠김·깨짐) 버리지 않고 다음 바퀴에 다시
            match put_hits(&hits) {
                Ok(()) => hits.clear(),
                Err(e) => log(format!("blocked: threat hit write failed: {e}")),
            }
            if hits.len() > 10_000 {
                hits.clear();
            }
        }
        if last_prune.elapsed() >= std::time::Duration::from_secs(3600) {
            last_prune = std::time::Instant::now();
            match store.blocked_log_prune(now_unix() - KEEP_SECS, KEEP_ROWS) {
                Ok(n) if n > 0 => log(format!("blocked: pruned {n}")),
                Err(e) => log(format!("blocked: prune failed: {e}")),
                _ => {}
            }
        }
        let lost_n = lost.swap(0, Ordering::Relaxed);
        let hours = agg.take();
        if hours.is_empty() && lost_n == 0 {
            continue;
        }
        // (done 이면 아래에서 쓰고 다음 바퀴 처음에 나간다)
        let now_hour = graph::Store::hour_bucket(crate::runtime::unix_to_filetime(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
        ));
        for (h, n) in hours {
            if let Err(e) = store.add_blocked_hour(h, n, 0) {
                log(format!("blocked: write failed: {e}"));
            }
        }
        if lost_n > 0 {
            let _ = store.add_blocked_hour(now_hour, 0, lost_n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_filters_are_counted_per_hour() {
        let ours: HashSet<u64> = [10u64, 11].into_iter().collect();
        let mut a = Agg::default();
        let t0 = crate::runtime::unix_to_filetime(1_794_009_600);
        assert!(a.add(
            &Drop {
                ts_ft: t0,
                filter_id: 10,
                ..Default::default()
            },
            &ours
        ));
        assert!(a.add(
            &Drop {
                ts_ft: t0 + 5 * 10_000_000,
                filter_id: 11,
                ..Default::default()
            },
            &ours
        ));
        assert!(!a.add(
            &Drop {
                ts_ft: t0,
                filter_id: 99,
                ..Default::default()
            },
            &ours
        ));
        assert!(a.add(
            &Drop {
                ts_ft: t0 + 3600 * 10_000_000,
                filter_id: 10,
                ..Default::default()
            },
            &ours
        ));
        let h = a.take();
        assert_eq!(h.get(&1_794_009_600), Some(&2));
        assert_eq!(h.get(&(1_794_009_600 + 3600)), Some(&1));
        assert!(a.take().is_empty());
    }

    #[test]
    fn full_channel_counts_lost_instead_of_blocking() {
        let (sink, rx, lost) = channel();
        for i in 0..(CHANNEL_CAP + 5) as u64 {
            sink.push(Drop {
                ts_ft: 0,
                filter_id: i,
                ..Default::default()
            });
        }
        assert_eq!(lost.load(Ordering::Relaxed), 5);
        assert_eq!(rx.try_iter().count(), CHANNEL_CAP);
    }
}

#[cfg(test)]
mod recent_tests {
    use super::*;
    #[test]
    fn recent_keeps_all_providers_dedups_and_caps() {
        let mut r = RecentInner::default();
        let ft = crate::runtime::unix_to_filetime(1_794_009_600);
        let d = |f: u64, app: &str, s: i64| Drop {
            ts_ft: ft + s * 10_000_000,
            filter_id: f,
            app: app.into(),
            remote: "127.0.0.1".into(),
            rport: 8815,
            loopback: true,
            ..Default::default()
        };
        r.push(&d(5, "msedge.exe", 0), false);
        r.push(&d(5, "msedge.exe", 1), false); // 1초 안 같은 것 → 하나로
        r.push(&d(5, "msedge.exe", 3), false);
        r.push(&d(77, "chrome.exe", 3), false); // 다른 공급자 필터도 남는다
        assert_eq!(r.items.len(), 3);
        assert_eq!(r.dup_skipped, 1);
        assert_eq!(r.items[0].dir, "out");
        assert_eq!(
            (
                dir_word(0x3900),
                dir_word(0x3901),
                dir_word(0x3902),
                dir_word(7)
            ),
            ("in", "out", "fwd", "")
        );
        assert_eq!(
            r.rules[&(5, "msedge.exe".to_string())].n,
            3,
            "묶인 것도 누적에는 센다"
        );
        // 46차 Q2: 한 프로그램이 포트를 바꿔 가며 쏟아내 고리를 밀어내도, 앞의 규칙·프로그램 누적은 남는다
        for i in 0..(RECENT_CAP as i64 + 10) {
            let mut x = d(9, "flood.exe", 10 + i);
            x.rport = (i % 60000) as u16;
            r.push(&x, false);
        }
        assert_eq!(r.items.len(), RECENT_CAP);
        assert!(r.evicted >= 3);
        assert_eq!(r.rules[&(77, "chrome.exe".to_string())].n, 1);
        assert_eq!(
            r.rules[&(9, "flood.exe".to_string())].n,
            RECENT_CAP as u64 + 10
        );
    }
    #[test]
    fn backfill_is_recorded_but_not_counted() {
        let ours: HashSet<u64> = [5u64].into_iter().collect();
        let mut a = Agg::default();
        assert!(!a.add(
            &Drop {
                filter_id: 5,
                backfill: true,
                ..Default::default()
            },
            &ours
        ));
        assert!(a.add(
            &Drop {
                filter_id: 5,
                ..Default::default()
            },
            &ours
        ));
    }
}

#[cfg(test)]
mod persist_tests {
    use super::*;
    use std::sync::mpsc::sync_channel;

    /// 2026-11-10: 서비스를 다시 켜도 차단 기록·누적이 이어진다(DB 7일 보관), 겹치는 BFE 되읽기는 건너뛴다
    #[test]
    fn records_survive_restart_and_backfill_overlap_is_skipped() {
        let dir = std::env::temp_dir().join(format!("sf-blocked-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db = dir.join("graph.db");
        let _ = std::fs::remove_file(&db);
        let t = crate::runtime::unix_to_filetime(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64
                - 600,
        );
        let mk = |i: i64, backfill: bool| Drop {
            ts_ft: t + i * 30_000_000,
            filter_id: 42,
            app: "\\device\\harddiskvolume3\\msedge.exe".into(),
            remote: "127.0.0.1".into(),
            rport: 8815,
            dir: 0x3901,
            loopback: true,
            backfill,
            ..Default::default()
        };
        let run_once = |drops: Vec<Drop>| -> Recent {
            let (tx, rx) = sync_channel::<Drop>(64);
            let recent: Recent = Default::default();
            let r2 = recent.clone();
            let path = db.to_string_lossy().to_string();
            let h = std::thread::spawn(move || {
                run(
                    rx,
                    Arc::new(AtomicU64::new(0)),
                    Default::default(),
                    r2,
                    Box::new(|| Box::new(|_| Ok(None))),
                    path,
                    None,
                    |_| {},
                )
            });
            for d in drops {
                tx.send(d).unwrap();
            }
            drop(tx);
            h.join().unwrap();
            recent
        };
        let a = run_once(vec![mk(0, false), mk(1, false), mk(2, false)]);
        assert_eq!(a.lock().unwrap().items.len(), 3);
        // 다시 켬: DB 에서 3줄을 되읽고, 같은 구간의 BFE 되읽기(backfill)는 건너뛰고, 새 것만 더한다
        let b = run_once(vec![mk(1, true), mk(2, true), mk(5, false)]);
        let g = b.lock().unwrap();
        assert_eq!(
            g.items.len(),
            4,
            "{:?}",
            g.items.iter().map(|x| x.ts).collect::<Vec<_>>()
        );
        assert_eq!(
            g.rules[&(42, "\\device\\harddiskvolume3\\msedge.exe".to_string())].n,
            4
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 차단 목록 필터가 막은 것만 '막힌 것' 표에 쌓인다 — 다른 정책·이름을 흉내 낸 남의 필터는 아니다
    #[test]
    fn only_threat_list_drops_reach_the_blocked_items_table() {
        let dir = std::env::temp_dir().join(format!("sf-blocked-threat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (tx, rx) = sync_channel::<Drop>(64);
        let ours: OurFilters = Arc::new(RwLock::new([1u64, 2].into()));
        let (g, t) = (dir.join("g.db").display().to_string(), dir.join("t.db"));
        let t2 = t.clone();
        let h = std::thread::spawn(move || {
            run(
                rx,
                Arc::new(AtomicU64::new(0)),
                ours,
                Default::default(),
                Box::new(|| {
                    Box::new(|id| {
                        Ok(Some(policy::FilterInfo {
                            // 이름이 "차단 목록"으로 시작하는 정책도 정책이다
                            name: if id == 2 {
                                "StoryFirewall block: 차단 목록 직접 추가"
                            } else {
                                "StoryFirewall threat: 차단 목록 45.* #1 (나감)"
                            }
                            .into(),
                            ours: true,
                            ..Default::default()
                        }))
                    })
                }),
                g,
                Some(t2),
                |_| {},
            )
        });
        let now = crate::runtime::unix_to_filetime(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64,
        );
        for (i, id) in [1u64, 1, 2, 3].into_iter().enumerate() {
            tx.send(Drop {
                ts_ft: now + i as i64 * 50_000_000,
                filter_id: id,
                app: "a.exe".into(),
                remote: format!("45.1.1.{id}"),
                rport: 443,
                lport: 50_000 + i as u16,
                proto: 6,
                ..Default::default()
            })
            .unwrap();
        }
        drop(tx);
        h.join().unwrap();
        let b = ::threat::Book::open(rusqlite::Connection::open(&t).unwrap()).unwrap();
        let hits = b.hits(10).unwrap();
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!((hits[0].value.as_str(), hits[0].n), ("45.1.1.1", 2));
        drop(b);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
