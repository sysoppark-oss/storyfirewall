//! 목록·푼 항목·막힌 기록의 저장(SQLite)과 합친 결과

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::domain::{norm_name, DomainSet, NameFilter};
use crate::feeds::{feed, Feed, FEEDS};
use crate::parse::{parse, shrunk, Parsed, Reject};
use crate::ranges::{never_block, IpSet};

/// 사용자가 바꾼 것 하나
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    On(bool),
    Apps(bool),
    /// 도메인 차단
    Names(bool),
    Feed(String, bool),
    Release(Release),
    Unrelease(String, String),
    /// 프로그램이 서명된 것으로 바뀌었다(메모리로 도는 동안만 남긴다)
    Signed(String),
}

/// 실패 뒤 다시 받는 간격(초): 15분에서 시작해 두 배씩, 상한은 피드의 정상 간격
pub const RETRY_BASE_SECS: i64 = 15 * 60;
/// 갑자기 줄어든 목록이 이만큼 잇달아 오면 진짜로 줄어든 것으로 받아들인다(옛 목록에 영영 갇히지 않게)
pub const SHRINK_ACCEPT_AFTER: i64 = 3;
/// 막힌 기록 상한(대상·프로그램·방향별 한 줄)
pub const MAX_HITS: i64 = 5_000;
/// 막힌 도메인 기록의 상한. 따로 세어, 도메인이 많은 페이지 하나가 주소·프로그램 기록을 밀어내지 못하게 한다
pub const MAX_NAME_HITS: i64 = 2_000;
/// 기억하는 서명 없는 프로그램 수(넘으면 오래전에 실행된 것부터 잊는다)
pub const MAX_APPS: usize = 5_000;

#[derive(Debug, thiserror::Error)]
pub enum ThreatError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("{0}")]
    Rejected(#[from] Reject),
    #[error("없는 피드: {0}")]
    NoFeed(String),
    #[error("풀 수 없는 항목: {0}")]
    BadItem(String),
    /// 전에 받은 목록을 잃었고 마지막으로 건 주소도 모른다 → 걸린 필터를 건드리면 안 된다
    #[error("저장한 목록을 읽지 못했습니다. 새로 받을 때까지 이전 규칙을 그대로 둡니다")]
    Hold,
}
pub type Result<T> = std::result::Result<T, ThreatError>;

const DDL: &str = "
CREATE TABLE IF NOT EXISTS feeds (
  id TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
  raw BLOB, etag TEXT, entries INTEGER NOT NULL DEFAULT 0,
  last_ok INTEGER, last_try INTEGER, last_err TEXT,
  fails INTEGER NOT NULL DEFAULT 0, shrinks INTEGER NOT NULL DEFAULT 0,
  lost INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS releases (
  kind TEXT NOT NULL, value TEXT NOT NULL, ts INTEGER NOT NULL, actor TEXT NOT NULL,
  PRIMARY KEY (kind, value));
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS apps (
  key TEXT PRIMARY KEY, path TEXT NOT NULL, status TEXT NOT NULL, last INTEGER NOT NULL, net INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS hits (
  kind TEXT NOT NULL, value TEXT NOT NULL, app TEXT NOT NULL, dir TEXT NOT NULL,
  n INTEGER NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL, rport INTEGER NOT NULL,
  PRIMARY KEY (kind, value, app, dir));
";

#[derive(Debug, Clone, Serialize)]
pub struct FeedState {
    pub id: String,
    pub name: String,
    pub home: String,
    pub license: String,
    pub every_secs: i64,
    pub enabled: bool,
    /// 전체 항목(주소 + 도메인)
    pub entries: i64,
    /// 그중 도메인
    pub names: usize,
    /// 여럿이 함께 쓰는 사이트라 막지 못하는 항목
    pub shared: usize,
    /// 받아 둔 목록을 잃어, 전에 막던 주소만 이어서 막는 중
    pub lost: bool,
    /// 지금 쓰는 목록을 받은 때(또는 "바뀐 것 없음"을 확인한 때)
    pub last_ok: Option<i64>,
    pub last_try: Option<i64>,
    /// 마지막 시도가 실패했으면 까닭. 이때도 목록은 옛것 그대로 쓴다
    pub last_err: Option<String>,
    pub next_try: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub kind: String,
    pub value: String,
    pub ts: i64,
    pub actor: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    pub kind: String,
    pub value: String,
    pub app: String,
    pub dir: String,
    pub n: i64,
    pub first: i64,
    pub last: i64,
    pub rport: i64,
}

/// 이 PC 에서 실행된, 서명이 없거나 신뢰되지 않은 프로그램
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct App {
    /// 비교용 경로(소문자) — 푸는 단위
    pub key: String,
    pub path: String,
    pub status: String,
    pub last: i64,
    /// 전에 접속한 기록이 있는가(막으면 바로 영향을 받는다)
    pub net: bool,
}

/// 받기 결과
#[derive(Clone)]
pub enum Fetched {
    /// 새 내용
    Body {
        bytes: Vec<u8>,
        etag: Option<String>,
    },
    /// 304: 바뀐 것 없음
    NotModified,
    Failed(String),
}

/// 목록 하나에 대해 사본이 아는 것
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedMark {
    pub id: String,
    pub enabled: bool,
    /// 받은 적 있음
    pub got: bool,
    pub at: Option<i64>,
    /// 받은 내용의 지문
    pub sum: Option<String>,
}

/// 목록 파일 밖(정책 DB)에 두는 사본. 목록 파일이 비거나 깨져도 켜짐·푼 항목을 잃지 않게 한다
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mirror {
    /// 상태의 판. 파일과 사본 중 판이 큰 쪽이 새것이다
    pub rev: i64,
    pub on: bool,
    pub apps_on: bool,
    /// 도메인 차단(전 판의 사본에는 없다)
    #[serde(default)]
    pub names_on: bool,
    pub feeds: Vec<FeedMark>,
    pub releases: Vec<Release>,
    /// 파일에 못 쓰는 동안 적은 사본 → 목록 내용과 프로그램 기록은 파일이 옛것일 수 있다
    pub mem: bool,
    /// 그때의 서명 없는 프로그램 기록(파일에 쓸 수 있을 때는 비운다)
    pub programs: Vec<App>,
    /// 이 상태가 이어받은 파일의 판. 파일이 이보다 새것이면 덮지 않고 `ops` 만 되풀이한다
    pub base: i64,
    pub ops: Vec<Op>,
    /// `programs` 가 전부인가(아니면 파일의 기록에 더할 것)
    pub whole: bool,
}

/// 목록별 주소
pub type Parts = Vec<(String, IpSet)>;

/// `Parts` → 바이트: (이름 길이 1, 이름, 내용 길이 4, 내용)…
pub fn parts_to_bytes(v: &Parts) -> Vec<u8> {
    let mut o = Vec::new();
    for (id, s) in v {
        let b = s.to_bytes();
        o.push(id.len() as u8);
        o.extend_from_slice(id.as_bytes());
        o.extend_from_slice(&(b.len() as u32).to_be_bytes());
        o.extend_from_slice(&b);
    }
    o
}
/// `parts_to_bytes` 의 반대. 어긋나면 None(일부만 믿지 않는다)
pub fn parts_from_bytes(mut b: &[u8]) -> Option<Parts> {
    let mut v = Vec::new();
    while let Some((n, rest)) = b.split_first() {
        let (id, rest) = rest.split_at_checked(*n as usize)?;
        let (len, rest) = rest.split_at_checked(4)?;
        let (body, rest) =
            rest.split_at_checked(u32::from_be_bytes(len.try_into().ok()?) as usize)?;
        v.push((
            String::from_utf8(id.to_vec()).ok()?,
            IpSet::from_bytes(body)?,
        ));
        b = rest;
    }
    Some(v)
}

/// 목록 하나의 도메인
#[derive(Clone)]
struct Names {
    set: Arc<DomainSet>,
    shared: usize,
    sum: String,
}
impl Names {
    fn new(set: DomainSet, shared: usize) -> Self {
        let sum = set.digest();
        Self {
            set: Arc::new(set),
            shared,
            sum,
        }
    }
}

pub struct Book {
    conn: Connection,
    sets: HashMap<&'static str, IpSet>,
    /// 키가 필요한 목록 가운데 키가 있는 것
    keyed: Vec<String>,
    /// 도메인이 든 목록만
    names: HashMap<&'static str, Names>,
    never: IpSet,
    /// 마지막으로 실제로 건 목록별 주소. 잃은 목록을 새로 받을 때까지 그 목록 몫으로 이어서 막는다
    carry: Option<Parts>,
    /// 파일에 못 써서 메모리로 옮겨 온 사본인가(파일보다 이쪽이 새것)
    copied: bool,
    /// 이어받은 파일·사본의 판(없으면 0)
    base: i64,
    /// 연 뒤에 바꾼 것. 못 열었던 파일이 살아나면 그 파일 위에 그대로 되풀이한다
    ops: RefCell<Vec<Op>>,
    /// 이 PC 가 쓰는 DNS 서버 등 막지 않을 주소
    keep: Vec<IpAddr>,
    /// 마지막 시도(시각, 이어진 실패 수, 저장 오류). 저장 파일에 못 써도 제공자의 간격을 지킨다
    tried: HashMap<&'static str, (i64, i64, Option<String>)>,
}

/// 풀 항목의 값 정리. 주소는 표준 표기로(같은 주소를 다르게 적어도 한 항목)
pub fn norm_item(kind: &str, value: &str) -> Result<String> {
    match kind {
        "domain" => norm_name(value.trim())
            .filter(|n| n.contains('.') && n.parse::<IpAddr>().is_err())
            .ok_or_else(|| ThreatError::BadItem(value.chars().take(80).collect())),
        "ip" => value
            .trim()
            .parse::<IpAddr>()
            .map(|a| match a {
                IpAddr::V6(x) => x
                    .to_ipv4_mapped()
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| x.to_string()),
                x => x.to_string(),
            })
            .map_err(|_| ThreatError::BadItem(value.chars().take(80).collect())),
        "app" => {
            let p = value.trim().replace('/', "\\");
            let p = p.strip_prefix(r"\\?\").unwrap_or(&p).to_lowercase();
            let b = p.as_bytes();
            let ok = (4..=1024).contains(&b.len())
                && b[0].is_ascii_lowercase()
                && &b[1..3] == b":\\"
                && !p.chars().any(|c| c.is_control())
                && !p[2..].contains(':')
                && !p.split('\\').any(|s| s == "." || s == "..");
            if ok {
                Ok(p)
            } else {
                Err(ThreatError::BadItem(value.chars().take(80).collect()))
            }
        }
        _ => Err(ThreatError::BadItem(kind.chars().take(20).collect())),
    }
}

impl Book {
    pub fn open(conn: Connection) -> Result<Self> {
        // 엔진 스레드가 쓰는 연결이다: 파일이 잠겨 있어도 오래 멈추지 않는다(못 열거나 못 쓰면 메모리 사본으로 이어 간다)
        prepare(
            &conn,
            Duration::from_millis(250),
            Duration::from_millis(1000),
        )?;
        for f in FEEDS {
            conn.execute("INSERT OR IGNORE INTO feeds(id) VALUES (?1)", [f.id])?;
        }
        let mut b = Self {
            conn,
            sets: HashMap::new(),
            names: HashMap::new(),
            keyed: Vec::new(),
            never: never_block(),
            carry: None,
            copied: false,
            base: 0,
            ops: RefCell::new(Vec::new()),
            keep: Vec::new(),
            tried: HashMap::new(),
        };
        for f in FEEDS {
            let raw: Option<Vec<u8>> =
                b.conn
                    .query_row("SELECT raw FROM feeds WHERE id = ?1", [f.id], |r| r.get(0))?;
            if let Some(p) = raw.and_then(|r| parse(f, &r).ok()) {
                b.put_set(f, p);
            } else {
                let had: bool = b.conn.query_row(
                    "SELECT last_ok IS NOT NULL OR lost FROM feeds WHERE id = ?1",
                    [f.id],
                    |r| r.get(0),
                )?;
                if had {
                    b.mark_lost(f)?;
                }
            }
        }
        Ok(b)
    }

    /// 받은 적 있는 목록을 잃었다: 바로 다시 받게 하고(조건부 요청이 304 로 끝나지 않게 ETag 도 지움) 사실대로 적는다
    fn mark_lost(&mut self, f: &Feed) -> Result<()> {
        self.conn.execute(
            "UPDATE feeds SET lost = 1, raw = NULL, etag = NULL, entries = 0, last_ok = NULL, last_try = NULL, fails = 0, shrinks = 0,
             last_err = '저장한 목록을 읽지 못해 다시 받습니다. 그때까지 전에 막던 주소는 그대로 막고, 도메인은 막지 못합니다' WHERE id = ?1",
            [f.id],
        )?;
        self.sets.remove(f.id);
        self.names.remove(f.id);
        self.tried.remove(f.id);
        Ok(())
    }

    fn put_set(&mut self, f: &Feed, p: Parsed) {
        self.sets.insert(f.id, p.set);
        if f.format.has_names() {
            self.names.insert(f.id, Names::new(p.names, p.shared));
        }
    }
    /// 목록 하나의 지문(주소와 도메인)
    fn sum(&self, id: &str) -> Option<String> {
        let ips = digest(self.sets.get(id)?);
        Some(match self.names.get(id) {
            Some(n) => format!("{ips}{}", n.sum),
            None => ips,
        })
    }
    /// 이 목록이 막는 주소의 지문. 같으면 필터를 다시 맞출 것이 없다. 잃은 목록이면 무엇으로 막는지 모르므로 None
    pub fn ip_sum(&self, id: &str) -> Result<Option<String>> {
        if self.lost_ids()?.iter().any(|x| x == id) {
            return Ok(None);
        }
        Ok(Some(
            self.sets
                .get(id)
                .map_or_else(|| digest(&IpSet::default()), digest),
        ))
    }
    /// DNS 거름 장치에 넘길 한 벌
    pub fn name_filter(&self) -> Result<NameFilter> {
        Ok(NameFilter {
            sets: self
                .enabled_sets()?
                .into_iter()
                .filter_map(|(f, _)| self.names.get(f.id).map(|n| (f.id, n.set.clone())))
                .filter(|s| !s.1.is_empty())
                .collect(),
            free: self
                .releases()?
                .into_iter()
                .filter(|r| r.kind == "domain")
                .map(|r| r.value)
                .collect(),
        })
    }
    /// 막을 도메인인가: 이름과, 그 이름을 올린 켜진 목록들
    pub fn who_names(&self, name: &str) -> Result<Vec<&'static str>> {
        Ok(self
            .enabled_sets()?
            .into_iter()
            .filter(|(f, _)| {
                self.names
                    .get(f.id)
                    .is_some_and(|n| n.set.find(name).is_some())
            })
            .map(|(f, _)| f.name)
            .collect())
    }
    /// 다음 차례를 기다리지 않고 바로 받게 한다(키를 새로 넣었을 때)
    pub fn retry(&mut self, id: &str) -> Result<()> {
        let f = feed(id).ok_or_else(|| ThreatError::NoFeed(id.chars().take(40).collect()))?;
        self.conn.execute(
            "UPDATE feeds SET last_try = NULL, last_err = NULL, fails = 0 WHERE id = ?1",
            [f.id],
        )?;
        self.tried.remove(f.id);
        Ok(())
    }

    /// 상태(켜짐·쓰는 목록·푼 항목)의 판
    fn rev(&self) -> Result<i64> {
        let v: Option<String> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = 'rev'", [], |r| r.get(0))
            .optional()?;
        Ok(v.and_then(|v| v.parse().ok()).unwrap_or(0))
    }
    fn set_rev(&self, rev: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES ('rev', ?1) ON CONFLICT(key) DO UPDATE SET value = ?1",
            [rev.to_string()],
        )?;
        Ok(())
    }
    /// 상태를 바꾸고 판을 올린다(한 트랜잭션)
    fn change<T>(&self, op: Op, f: impl FnOnce() -> Result<T>) -> Result<T> {
        // 되돌리기·옮기기 안에서 불렸으면 그쪽이 판을 정한다
        if !self.conn.is_autocommit() {
            return f();
        }
        let tx = self.conn.unchecked_transaction()?;
        let r = f()?;
        self.bump()?;
        tx.commit()?;
        self.ops.borrow_mut().push(op);
        Ok(r)
    }
    /// 판을 올린다. 판 = 시각(밀리초), 시계가 뒤로 가도 전보다는 크다
    fn bump(&self) -> Result<()> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        self.set_rev(now.max(self.rev()? + 1))
    }

    /// 읽을 수 있는 상태인가(도는 중에 파일이 깨지면 여기서 드러난다)
    pub fn probe(&self) -> Result<()> {
        self.mirror(false)?;
        self.apps()?;
        self.hits(MAX_HITS)?;
        Ok(())
    }

    /// 켜고 끈 적이 있는 파일인가(아니면 새로 만들어진 것)
    pub fn has_state(&self) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM meta WHERE key IN ('on', 'apps_on', 'names_on')",
                [],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    pub fn mirror(&self, mem: bool) -> Result<Mirror> {
        let mut st = self.conn.prepare(
            "SELECT id, enabled, lost OR last_ok IS NOT NULL, last_ok FROM feeds ORDER BY id",
        )?;
        let mut feeds: Vec<FeedMark> = st
            .query_map([], |r| {
                Ok(FeedMark {
                    id: r.get(0)?,
                    enabled: r.get(1)?,
                    got: r.get(2)?,
                    at: r.get(3)?,
                    sum: None,
                })
            })?
            .collect::<std::result::Result<_, _>>()?;
        for f in &mut feeds {
            f.sum = self.sum(&f.id);
        }
        Ok(Mirror {
            rev: self.rev()?,
            on: self.is_on()?,
            apps_on: self.apps_on()?,
            names_on: self.names_on()?,
            feeds,
            releases: self.releases()?,
            mem,
            whole: mem && self.copied,
            base: if mem { self.base } else { self.rev()? },
            ops: if mem {
                self.ops.borrow().clone()
            } else {
                Vec::new()
            },
            programs: if mem { self.apps()? } else { Vec::new() },
        })
    }

    /// 연 파일을 사본과 견준다. 사본의 판이 크면 상태를 이어받는다. 목록은 파일에 없거나 사본이 메모리에서 더 새것을
    /// 받았으면 잃은 것으로 적는다(이어 막던 주소로 막으며 바로 다시 받는다)
    pub fn adopt(&mut self, m: &Mirror) -> Result<()> {
        let here = self.rev()?;
        let later = m.rev > here;
        for x in &m.feeds {
            let Some(f) = feed(&x.id) else { continue };
            let newer = later && m.mem && x.sum.is_some() && x.sum != self.sum(f.id);
            if x.got && (!self.sets.contains_key(f.id) || newer) {
                self.mark_lost(f)?;
            }
        }
        if !later {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        if m.mem && m.whole {
            tx.execute("DELETE FROM apps", [])?;
        }
        if m.base >= here {
            self.restore(m)?;
        }
        self.replay(&m.ops, m.base < here)?;
        self.set_rev(m.rev)?;
        if m.mem {
            put_apps(&tx, &m.programs)?;
        }
        tx.commit()?;
        self.base = m.base;
        self.ops = RefCell::new(m.ops.clone());
        Ok(())
    }

    /// 바꾼 것을 차례로 되풀이한다. 트랜잭션 안에서 부른다. `state` 가 아니면 프로그램 쪽만(상태는 이미 옮겼다)
    fn replay(&self, ops: &[Op], state: bool) -> Result<()> {
        for op in ops {
            match op {
                Op::Signed(k) => {
                    self.conn.execute("DELETE FROM apps WHERE key = ?1", [k])?;
                }
                _ if !state => {}
                Op::On(on) => self.set_on(*on)?,
                Op::Apps(on) => self.set_apps_on(*on)?,
                Op::Names(on) => self.set_names_on(*on)?,
                Op::Feed(id, on) => self.set_enabled(id, *on)?,
                Op::Release(r) => {
                    self.release(&r.kind, &r.value, &r.actor, r.ts)?;
                }
                Op::Unrelease(k, v) => {
                    self.unrelease(k, v)?;
                }
            }
        }
        Ok(())
    }

    /// 사본의 상태(켜짐·쓰는 목록·푼 항목)대로 되돌린다. 트랜잭션 안에서 부른다
    fn restore(&self, m: &Mirror) -> Result<()> {
        self.set_on(m.on)?;
        self.set_apps_on(m.apps_on)?;
        self.set_names_on(m.names_on)?;
        self.conn.execute("DELETE FROM releases", [])?;
        for r in &m.releases {
            self.release(&r.kind, &r.value, &r.actor, r.ts)?;
        }
        for x in &m.feeds {
            if feed(&x.id).is_some() {
                self.set_enabled(&x.id, x.enabled)?;
            }
        }
        self.set_rev(m.rev)
    }

    /// 막고 있던 것은 아는데 사본도 없다: 막던 종류만 켜고, 주소 목록이면 모든 목록을 잃은 것으로 본다
    pub fn assume_lost(&mut self, on: bool, apps_on: bool) -> Result<()> {
        self.set_on(on)?;
        self.set_apps_on(apps_on)?;
        if on {
            // 받을 수 없는 목록까지 기다리면 새 목록을 영영 적용하지 못한다
            for f in FEEDS {
                if self.reachable(f.id) {
                    self.mark_lost(f)?;
                }
            }
        }
        // 어림한 것이지 사용자가 바꾼 것이 아니다
        self.ops.borrow_mut().clear();
        Ok(())
    }

    /// 파일에 쓸 수 없을 때 이어 쓸 메모리 사본(모든 표를 그대로). 읽기만 되면 된다
    pub fn to_memory(&self) -> Result<Book> {
        let mut b = Book::open(Connection::open_in_memory()?)?;
        let tx = b.conn.unchecked_transaction()?;
        for t in ["feeds", "releases", "meta", "hits", "apps"] {
            tx.execute(&format!("DELETE FROM {t}"), [])?;
            let mut st = self.conn.prepare(&format!("SELECT * FROM {t}"))?;
            let cols: Vec<String> = st.column_names().map(|c| c.to_string()).collect();
            let marks = vec!["?"; cols.len()].join(",");
            let mut put = tx.prepare(&format!(
                "INSERT INTO {t}({}) VALUES ({marks})",
                cols.join(",")
            ))?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let v = (0..cols.len())
                    .map(|i| r.get::<_, rusqlite::types::Value>(i))
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                put.execute(rusqlite::params_from_iter(v))?;
            }
        }
        tx.commit()?;
        b.sets.clone_from(&self.sets);
        b.names.clone_from(&self.names);
        b.keyed.clone_from(&self.keyed);
        b.carry.clone_from(&self.carry);
        b.keep.clone_from(&self.keep);
        b.tried.clone_from(&self.tried);
        b.copied = true;
        b.base = self.rev()?;
        Ok(b)
    }

    /// 다시 열린 파일에, 메모리로 도는 동안의 것을 모두 옮긴다. 그동안 파일에 쓴 쪽은 없으므로 시각을 견주지 않는다
    pub fn take_over(&mut self, old: &Book) -> Result<()> {
        let m = old.mirror(false)?;
        let tx = self.conn.unchecked_transaction()?;
        let here = self.rev()?;
        // 처음부터 못 연 파일이면 사본보다 새것일 수 있다 → 그 위에 그동안 바꾼 것만 되풀이한다
        let whole = old.copied || old.base > here;
        if whole {
            self.restore(&m)?;
        }
        self.replay(&old.ops.borrow(), !whole)?;
        self.set_rev(m.rev.max(here + 1))?;
        let mut sets = Vec::new();
        for (id, s) in &old.sets {
            const COLS: &str =
                "raw, etag, entries, last_ok, last_try, last_err, fails, shrinks, lost";
            let v = old.conn.query_row(
                &format!("SELECT {COLS} FROM feeds WHERE id = ?1"),
                [id],
                |r| {
                    (0..9)
                        .map(|i| r.get::<_, rusqlite::types::Value>(i))
                        .collect::<std::result::Result<Vec<_>, _>>()
                },
            )?;
            tx.execute(
                &format!("UPDATE feeds SET ({COLS}) = (?1,?2,?3,?4,?5,?6,?7,?8,?9) WHERE id = ?10"),
                rusqlite::params_from_iter(
                    v.into_iter()
                        .chain([rusqlite::types::Value::Text(id.to_string())]),
                ),
            )?;
            sets.push((*id, s.clone()));
        }
        if old.copied {
            tx.execute("DELETE FROM apps", [])?;
        }
        put_apps(&tx, &old.apps()?)?;
        if old.apps_seeded()? {
            self.set_flag("apps_seeded", true)?;
        }
        tx.commit()?;
        self.sets.extend(sets);
        self.names
            .extend(old.names.iter().map(|(k, v)| (*k, v.clone())));
        self.tried.clone_from(&old.tried);
        Ok(())
    }

    /// 지금 쓰는 목록별 주소(잃은 목록은 이어 막던 것). 사본으로 남긴다
    pub fn parts(&self) -> Result<Parts> {
        let mut v: Parts = self
            .enabled_sets()?
            .into_iter()
            .map(|(f, s)| (f.id.to_string(), s.clone()))
            .collect();
        for id in self.lost_ids()? {
            if let Some(c) = self.carry.iter().flatten().find(|c| c.0 == id) {
                v.push(c.clone());
            }
        }
        Ok(v)
    }
    fn lost_ids(&self) -> Result<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT id FROM feeds WHERE enabled = 1 AND lost = 1 ORDER BY id")?;
        let v = st
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(v)
    }

    pub fn set_carry(&mut self, s: Option<Parts>) {
        self.carry = s;
    }
    pub fn set_keyed(&mut self, ids: Vec<String>) {
        self.keyed = ids;
    }
    /// 받을 수 있는 목록인가(키가 필요한데 없으면 아무리 기다려도 오지 않는다)
    fn reachable(&self, id: &str) -> bool {
        feed(id).is_some_and(|f| f.key_page.is_none()) || self.keyed.iter().any(|k| k == id)
    }
    pub fn set_keep(&mut self, ips: Vec<IpAddr>) {
        self.keep = ips;
    }

    /// 자동 차단이 켜져 있는가. 처음 값은 꺼짐 — 사용자가 켜기 전에는 받지도 막지도 않는다
    pub fn is_on(&self) -> Result<bool> {
        self.flag("on")
    }
    pub fn set_on(&self, on: bool) -> Result<()> {
        self.change(Op::On(on), || self.set_flag("on", on))
    }
    fn flag(&self, key: &str) -> Result<bool> {
        let v: Option<String> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?;
        Ok(v.as_deref() == Some("1"))
    }
    fn set_flag(&self, key: &str, on: bool) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2",
            [key, if on { "1" } else { "0" }],
        )?;
        Ok(())
    }

    /// 도메인 차단. 이 PC 의 이름 풀이 설정을 바꾸는 일이라 주소 차단과 따로 켠다
    pub fn names_on(&self) -> Result<bool> {
        self.flag("names_on")
    }
    pub fn set_names_on(&self, on: bool) -> Result<()> {
        self.change(Op::Names(on), || self.set_flag("names_on", on))
    }
    /// 서명 없는 프로그램을 막는가. 처음 값은 꺼짐
    pub fn apps_on(&self) -> Result<bool> {
        self.flag("apps_on")
    }
    pub fn set_apps_on(&self, on: bool) -> Result<()> {
        self.change(Op::Apps(on), || self.set_flag("apps_on", on))
    }
    /// 전에 실행된 것을 그래프에서 옮겨 왔는가
    pub fn apps_seeded(&self) -> Result<bool> {
        self.flag("apps_seeded")
    }
    pub fn seed_apps(&self, rows: &[App]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        put_apps(&tx, rows)?;
        self.set_flag("apps_seeded", true)?;
        tx.commit()?;
        Ok(())
    }
    /// 한 배치의 서명 확인 결과를 한 트랜잭션으로: `bad`(비교용 경로, 경로, 상태)는 적고, `good` 은 지운다
    /// (같은 자리의 파일이 이제 서명이 있다). 상한을 넘으면 오래된 것부터 잊되, 지금 막는 것(`held`)은 잊지 않는다
    pub fn saw_apps(
        &self,
        bad: &[(String, String, String)],
        good: &[String],
        held: &std::collections::HashSet<String>,
        now: i64,
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        for (key, path, status) in bad {
            tx.execute(
                "INSERT INTO apps(key, path, status, last, net) VALUES (?1,?2,?3,?4,0)
                 ON CONFLICT(key) DO UPDATE SET status = ?3, last = ?4",
                params![key, path, status, now],
            )?;
        }
        let memory = self.conn.path().map_or(true, str::is_empty);
        for key in good {
            tx.execute("DELETE FROM apps WHERE key = ?1", [key])?;
            let op = Op::Signed(key.clone());
            if memory && !self.copied && !self.ops.borrow().contains(&op) {
                self.ops.borrow_mut().push(op);
            }
        }
        if !bad.is_empty() {
            let mut st =
                tx.prepare("SELECT key FROM apps ORDER BY last DESC LIMIT -1 OFFSET ?1")?;
            let old: Vec<String> = st
                .query_map([MAX_APPS as i64], |r| r.get(0))?
                .collect::<std::result::Result<_, _>>()?;
            for key in old.iter().filter(|k| !held.contains(*k)) {
                tx.execute("DELETE FROM apps WHERE key = ?1", [key])?;
            }
        }
        self.bump()?;
        tx.commit()?;
        Ok(())
    }
    /// 최근 실행된 것부터
    pub fn apps(&self) -> Result<Vec<App>> {
        let mut st = self
            .conn
            .prepare("SELECT key, path, status, last, net FROM apps ORDER BY last DESC, key")?;
        let v = st
            .query_map([], |r| {
                Ok(App {
                    key: r.get(0)?,
                    path: r.get(1)?,
                    status: r.get(2)?,
                    last: r.get(3)?,
                    net: r.get(4)?,
                })
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(v)
    }

    pub fn set_enabled(&self, id: &str, on: bool) -> Result<()> {
        let f = feed(id).ok_or_else(|| ThreatError::NoFeed(id.chars().take(40).collect()))?;
        self.change(Op::Feed(f.id.into(), on), || {
            self.conn.execute(
                "UPDATE feeds SET enabled = ?2 WHERE id = ?1",
                params![f.id, on],
            )?;
            Ok(())
        })
    }

    pub fn etag(&self, id: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT etag FROM feeds WHERE id = ?1", [id], |r| r.get(0))
            .optional()?
            .flatten())
    }

    fn next_try(f: &Feed, last_try: Option<i64>, fails: i64, now: i64) -> i64 {
        let Some(t) = last_try else { return 0 };
        // 시계가 뒤로 갔으면(마지막 시도가 미래) 영영 기다리지 않는다
        if t > now {
            return 0;
        }
        let wait = if fails == 0 {
            f.every_secs
        } else {
            (RETRY_BASE_SECS << (fails - 1).clamp(0, 10)).min(f.every_secs)
        };
        t + wait
    }

    pub fn states(&self, now: i64) -> Result<Vec<FeedState>> {
        let mut out = Vec::new();
        for f in FEEDS {
            out.push(self.conn.query_row(
                "SELECT enabled, entries, last_ok, last_try, last_err, fails, lost FROM feeds WHERE id = ?1",
                [f.id],
                |r| {
                    let last_try: Option<i64> = r.get(3)?;
                    let mut next = Self::next_try(f, last_try, r.get(5)?, now);
                    let mut last_err: Option<String> = r.get(4)?;
                    if let Some((t, fails, why)) = self.tried.get(f.id) {
                        next = next.max(Self::next_try(f, Some(*t), *fails, now));
                        if why.is_some() {
                            last_err.clone_from(why);
                        }
                    }
                    Ok(FeedState {
                        id: f.id.into(),
                        name: f.name.into(),
                        home: f.home.into(),
                        license: f.license.into(),
                        every_secs: f.every_secs,
                        enabled: r.get(0)?,
                        entries: r.get(1)?,
                        names: self.names.get(f.id).map_or(0, |n| n.set.len()),
                        shared: self.names.get(f.id).map_or(0, |n| n.shared),
                        last_ok: r.get(2)?,
                        lost: r.get(6)?,
                        last_try,
                        last_err,
                        next_try: next,
                    })
                },
            )?);
        }
        Ok(out)
    }

    /// 지금 받을 때가 된 피드
    pub fn due(&self, now: i64) -> Result<Vec<&'static Feed>> {
        Ok(self
            .states(now)?
            .into_iter()
            .filter(|s| s.enabled && s.next_try <= now)
            .filter_map(|s| feed(&s.id))
            .collect())
    }

    /// 받은 결과를 반영한다. 돌려주는 값: 목록이 바뀌었는가. 실패·거부면 옛 목록 그대로이고 까닭만 남는다.
    pub fn accept(&mut self, id: &str, got: Fetched, now: i64) -> Result<bool> {
        let f = feed(id).ok_or_else(|| ThreatError::NoFeed(id.into()))?;
        let failed = matches!(got, Fetched::Failed(_));
        let res = self.accept_inner(f, got, now);
        let bad = failed
            || matches!(&res, Err(ThreatError::Rejected(r)) if !matches!(r, Reject::Shrunk { .. }));
        let fails = if bad {
            self.tried.get(f.id).map_or(0, |t| t.1) + 1
        } else {
            0
        };
        let why = match &res {
            Err(e @ ThreatError::Sqlite(_)) => {
                Some(format!("받은 목록을 저장하지 못했습니다: {e}"))
            }
            _ => None,
        };
        self.tried.insert(f.id, (now, fails, why));
        res
    }

    fn accept_inner(&mut self, f: &'static Feed, got: Fetched, now: i64) -> Result<bool> {
        let fail = |c: &Connection, why: &str| {
            c.execute(
                "UPDATE feeds SET last_try = ?2, last_err = ?3, fails = fails + 1 WHERE id = ?1",
                params![f.id, now, why.chars().take(200).collect::<String>()],
            )
        };
        let (bytes, etag) = match got {
            Fetched::Failed(why) => {
                fail(&self.conn, &why)?;
                return Ok(false);
            }
            Fetched::NotModified => {
                if !self.sets.contains_key(f.id) {
                    self.conn
                        .execute("UPDATE feeds SET etag = NULL WHERE id = ?1", [f.id])?;
                    fail(&self.conn, "저장한 목록이 없어 처음부터 다시 받습니다")?;
                    return Ok(false);
                }
                self.conn.execute(
                    "UPDATE feeds SET last_try = ?2, last_ok = ?2, last_err = NULL, fails = 0, shrinks = 0 WHERE id = ?1",
                    params![f.id, now],
                )?;
                return Ok(false);
            }
            Fetched::Body { bytes, etag } => (bytes, etag),
        };
        let p: Parsed = match parse(f, &bytes) {
            Ok(p) => p,
            Err(e) => {
                fail(&self.conn, &e.to_string())?;
                return Err(e.into());
            }
        };
        let (old, shrinks): (i64, i64) = self.conn.query_row(
            "SELECT entries, shrinks FROM feeds WHERE id = ?1",
            [f.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        // 주소와 도메인을 따로 본다 — 도메인이 많으면 주소가 통째로 사라져도 합계로는 드러나지 않는다
        let had = self.names.get(f.id).map_or(0, |n| n.set.len());
        let less = [
            (
                (old as usize).saturating_sub(had),
                p.entries - p.names.len(),
            ),
            (had, p.names.len()),
        ]
        .into_iter()
        .find(|(a, b)| shrunk(*a, *b))
        .filter(|_| self.sets.contains_key(f.id) && shrinks + 1 < SHRINK_ACCEPT_AFTER);
        if let Some((old, new)) = less {
            let e = Reject::Shrunk { old, new };
            // 빨리 다시 받지 않고 정상 간격을 기다린다 — 잠깐의 사고가 한 시간 안에 세 번 세어지지 않게
            self.conn.execute(
                "UPDATE feeds SET shrinks = shrinks + 1, last_try = ?2, last_err = ?3, fails = 0 WHERE id = ?1",
                params![f.id, now, e.to_string()],
            )?;
            return Err(e.into());
        }
        // 한 트랜잭션: 목록과 그 상태·판이 어긋나지 않는다
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE feeds SET raw = ?2, etag = ?3, entries = ?4, last_ok = ?5, last_try = ?5, last_err = NULL, fails = 0, shrinks = 0, lost = 0 WHERE id = ?1",
            params![f.id, bytes, etag, p.entries as i64, now],
        )?;
        self.bump()?;
        tx.commit()?;
        let old = self.sum(f.id);
        self.put_set(f, p);
        Ok(old != self.sum(f.id))
    }

    /// 하나 풀기. 이미 풀려 있으면 그대로
    pub fn release(&self, kind: &str, value: &str, actor: &str, now: i64) -> Result<Release> {
        let v = norm_item(kind, value)?;
        let r = Release {
            kind: kind.into(),
            value: v.clone(),
            ts: now,
            actor: actor.into(),
        };
        self.change(Op::Release(r), || {
            self.conn.execute(
                "INSERT OR IGNORE INTO releases(kind, value, ts, actor) VALUES (?1, ?2, ?3, ?4)",
                params![kind, v, now, actor],
            )?;
            Ok(())
        })?;
        Ok(Release {
            kind: kind.into(),
            value: v,
            ts: now,
            actor: actor.into(),
        })
    }

    /// 다시 막기(푼 것을 되돌림). 푼 적 없으면 false
    pub fn unrelease(&self, kind: &str, value: &str) -> Result<bool> {
        let v = norm_item(kind, value)?;
        self.change(Op::Unrelease(kind.into(), v.clone()), || {
            Ok(self.conn.execute(
                "DELETE FROM releases WHERE kind = ?1 AND value = ?2",
                params![kind, v],
            )? > 0)
        })
    }

    pub fn releases(&self) -> Result<Vec<Release>> {
        let mut st = self
            .conn
            .prepare("SELECT kind, value, ts, actor FROM releases ORDER BY ts DESC, value")?;
        let v = st
            .query_map([], |r| {
                Ok(Release {
                    kind: r.get(0)?,
                    value: r.get(1)?,
                    ts: r.get(2)?,
                    actor: r.get(3)?,
                })
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(v)
    }

    /// 켜진 목록을 합치고 푼 것·막지 않을 것을 뺀 결과
    pub fn compile(&self) -> Result<IpSet> {
        let mut all = IpSet::default();
        for s in self.enabled_sets()? {
            all.v4.extend_from_slice(&s.1.v4);
            all.v6.extend_from_slice(&s.1.v6);
        }
        let lost = self.lost_ids()?;
        if !lost.is_empty() {
            if self.carry.is_none() && lost.iter().any(|id| self.reachable(id)) {
                return Err(ThreatError::Hold);
            }
            for (_, s) in self.carry.iter().flatten().filter(|c| lost.contains(&c.0)) {
                all.v4.extend_from_slice(&s.v4);
                all.v6.extend_from_slice(&s.v6);
            }
        }
        all.normalize();
        let mut free = self.never.clone();
        for ip in &self.keep {
            free.push_ip(*ip);
        }
        for r in self.releases()? {
            if r.kind == "ip" {
                if let Ok(ip) = r.value.parse() {
                    free.push_ip(ip);
                }
            }
        }
        free.normalize();
        Ok(all.minus(&free))
    }

    fn enabled_sets(&self) -> Result<Vec<(&'static Feed, &IpSet)>> {
        let mut st = self
            .conn
            .prepare("SELECT id FROM feeds WHERE enabled = 1")?;
        let ids: Vec<String> = st
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(ids
            .iter()
            .filter_map(|i| feed(i))
            .filter_map(|f| self.sets.get(f.id).map(|s| (f, s)))
            .collect())
    }

    /// 이 주소가 오른 켜진 목록의 이름
    pub fn who_lists(&self, ip: IpAddr) -> Result<Vec<&'static str>> {
        Ok(self
            .enabled_sets()?
            .into_iter()
            .filter(|(_, s)| s.contains(ip))
            .map(|(f, _)| f.name)
            .collect())
    }

    pub fn hits(&self, limit: i64) -> Result<Vec<Hit>> {
        let mut st = self.conn.prepare(
            "SELECT kind, value, app, dir, n, first, last, rport FROM hits ORDER BY dir = 'in', last DESC, value LIMIT ?1",
        )?;
        let v = st
            .query_map([limit], |r| {
                Ok(Hit {
                    kind: r.get(0)?,
                    value: r.get(1)?,
                    app: r.get(2)?,
                    dir: r.get(3)?,
                    n: r.get(4)?,
                    first: r.get(5)?,
                    last: r.get(6)?,
                    rport: r.get(7)?,
                })
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(v)
    }
}

/// 프로그램을 적는다. 이미 있으면 더 최근 것과 접속 기록을 남긴다
fn put_apps(conn: &Connection, rows: &[App]) -> Result<()> {
    let mut st = conn.prepare(
        "INSERT INTO apps(key, path, status, last, net) VALUES (?1,?2,?3,?4,?5)
         ON CONFLICT(key) DO UPDATE SET net = MAX(net, ?5), last = MAX(last, ?4)",
    )?;
    for a in rows {
        st.execute(params![a.key, a.path, a.status, a.last, a.net])?;
    }
    Ok(())
}

/// `each` = 잠김을 한 번 기다리는 시간, `total` = 여는 데 쓰는 시간의 상한
fn prepare(conn: &Connection, each: Duration, total: Duration) -> Result<()> {
    // 엔진(목록·풀기)과 차단 집계 스레드(막힌 기록)가 따로 연결을 연다
    conn.busy_timeout(each)?;
    // WAL 로 바꾸는 순간의 잠김은 busy_timeout 이 기다려 주지 않는다 — 두 스레드가 새 파일을 함께 열 때 잠깐 다시 해 본다
    let start = std::time::Instant::now();
    loop {
        let r = conn
            .query_row("PRAGMA journal_mode = WAL", [], |r| r.get::<_, String>(0))
            .and_then(|_| conn.execute_batch(DDL));
        match r {
            Err(e)
                if start.elapsed() < total
                    && matches!(
                        e.sqlite_error_code(),
                        Some(
                            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                        )
                    ) =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            r => return Ok(r?),
        }
    }
}

/// 막힌 기록을 쓰는 쪽(차단 집계 스레드)
pub struct HitLog {
    conn: Connection,
}
/// 막힌 것 하나(같은 대상·프로그램·방향은 합쳐진다)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HitKey {
    pub kind: &'static str,
    pub value: String,
    pub app: String,
    pub dir: &'static str,
}
impl HitLog {
    pub fn open(conn: Connection) -> Result<Self> {
        prepare(&conn, Duration::from_secs(3), Duration::from_secs(5))?;
        Ok(Self { conn })
    }
    /// (열쇠 → 횟수, 처음, 마지막, 상대 포트)를 한 트랜잭션으로 더하고 상한을 지킨다
    pub fn add(&mut self, rows: &HashMap<HitKey, (i64, i64, i64, u16)>) -> Result<()> {
        let tx = self.conn.transaction()?;
        for (k, (n, first, last, rport)) in rows {
            tx.execute(
                "INSERT INTO hits(kind, value, app, dir, n, first, last, rport) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
                 ON CONFLICT(kind, value, app, dir) DO UPDATE SET n = n + ?5, first = MIN(first, ?6), last = MAX(last, ?7), rport = ?8",
                params![k.kind, k.value, k.app, k.dir, n, first, last, rport],
            )?;
        }
        for (names, max) in [(false, MAX_HITS), (true, MAX_NAME_HITS)] {
            tx.execute(
                "DELETE FROM hits WHERE rowid IN (SELECT rowid FROM hits WHERE (kind = 'domain') = ?2
                 ORDER BY dir = 'in', last DESC LIMIT -1 OFFSET ?1)",
                params![max, names],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

/// 합친 결과의 지문. 지금 걸린 필터가 이 목록에서 나온 것인지 견주는 데 쓴다
pub fn digest(s: &IpSet) -> String {
    let mut h = Sha256::new();
    for (a, b) in &s.v4 {
        h.update(a.to_be_bytes());
        h.update(b.to_be_bytes());
    }
    h.update(b"|6|");
    for (a, b) in &s.v6 {
        h.update(a.to_be_bytes());
        h.update(b.to_be_bytes());
    }
    h.finalize()
        .iter()
        .take(8)
        .map(|x| format!("{x:02x}"))
        .collect()
}
