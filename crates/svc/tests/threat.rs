//! 차단 목록 자동 차단의 전체 흐름: 켜기 전에는 받지도 막지도 않음 → 켬 → 받음 → 막힘 → 하나씩 풀기 → 실패해도 유지 → 끔

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use dsl::expand::Resolver;
use engine::backend::{FakeWfp, GraphQuery, NoGraph, WfpBackend};
use engine::Clock;
use policy::spec::{BlockSpec, Direction};
use serde_json::json;
use svc::runtime::{Command, Parts, Runtime};
use svc::threat::Job;
use threat::store::{Fetched, HitKey, HitLog};

const T0: i64 = 1_700_000_000;

struct Clk(Arc<AtomicI64>);
impl Clock for Clk {
    fn wall(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
    fn mono(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}
struct R;
impl Resolver for R {
    fn list_exes(&self, _: &str) -> Vec<String> {
        vec![]
    }
    fn descendants(&self, f: &str, _: &str) -> Result<Vec<String>, String> {
        Ok(vec![f.to_string()])
    }
    fn exists(&self, _: &str) -> bool {
        true
    }
}

/// 엔진 스레드 밖에서 들여다보는 가짜 WFP
#[derive(Clone, Default)]
struct Shared {
    w: Arc<Mutex<FakeWfp>>,
    fail: Arc<AtomicBool>,
    /// 전체 열거 횟수, 앱 조건을 만들 수 없는 프로그램(소문자)
    keys_calls: Arc<std::sync::atomic::AtomicUsize>,
    locked_too: Arc<Mutex<Vec<String>>>,
    /// WFP 를 못 연 상태(NoWfp): 변경도 세기도 안 된다
    gone: Arc<AtomicBool>,
}
impl WfpBackend for Shared {
    fn replace(&mut self, r: &[u64], a: &[BlockSpec]) -> Result<Vec<u64>, String> {
        if self.fail.load(Ordering::SeqCst) || self.gone.load(Ordering::SeqCst) {
            return Err("시험: BFE 오류".into());
        }
        // 실제 WFP: 없는 파일의 앱 조건은 만들 수 없고, 트랜잭션 전체가 실패한다
        if a.iter().any(|s| {
            s.app_path.as_ref().is_some_and(|p| {
                p.to_lowercase().contains("locked")
                    || self.locked_too.lock().unwrap().contains(&p.to_lowercase())
            })
        }) {
            return Err("시험: 앱 조건 실패".into());
        }
        self.w.lock().unwrap().replace(r, a)
    }
    fn list_ours(&mut self) -> Result<Vec<u64>, String> {
        self.w.lock().unwrap().list_ours()
    }
    fn list_keys(&mut self) -> Result<Vec<(u64, String)>, String> {
        self.keys_calls.fetch_add(1, Ordering::SeqCst);
        self.w.lock().unwrap().list_keys()
    }
    fn list_threat(&mut self) -> Result<Vec<(u64, String)>, String> {
        if self.gone.load(Ordering::SeqCst) {
            return Err("시험: WFP 사용 불가".into());
        }
        self.w.lock().unwrap().list_threat()
    }
}
impl Shared {
    fn blocks(&self, ip: &str, dir: Direction) -> bool {
        let ip: std::net::Ipv4Addr = ip.parse().unwrap();
        let g = self.w.lock().unwrap();
        g.filters.values().any(|s| {
            // 프로그램 하나만 막는 필터는 주소 차단이 아니다
            s.threat
                && s.app_path.is_none()
                && s.direction == dir
                && s.remote_v4.iter().any(|r| r.lo <= ip && ip <= r.hi)
        })
    }
    /// 막고 있는 프로그램(소문자 경로)
    fn apps(&self) -> Vec<String> {
        let g = self.w.lock().unwrap();
        let mut v: Vec<String> = g
            .filters
            .values()
            .filter(|s| s.action == policy::spec::Action::Block)
            .filter_map(|s| s.app_path.as_ref().map(|p| p.to_lowercase()))
            .collect();
        v.sort();
        assert!(
            v.chunks(2).all(|c| c.len() == 2 && c[0] == c[1]),
            "v4·v6 짝"
        );
        v.dedup();
        v
    }
    fn count(&self) -> usize {
        // 막는 필터만. Windows 에서는 목록 받는 통로(허용)가 더 걸린다
        let g = self.w.lock().unwrap();
        let block = |s: &&BlockSpec| s.action == policy::spec::Action::Block;
        g.filters.values().filter(block).count()
    }
}

struct P {
    wall: Arc<AtomicI64>,
    wfp: Shared,
    dir: std::path::PathBuf,
    step: usize,
}
impl Parts for P {
    fn build(
        self: Box<Self>,
    ) -> (
        Box<dyn WfpBackend>,
        Box<dyn GraphQuery>,
        Box<dyn Clock>,
        Box<dyn Resolver>,
        rusqlite::Connection,
        graph::store::Store,
        Vec<String>,
    ) {
        (
            Box::new(self.wfp.clone()),
            Box::new(NoGraph),
            Box::new(Clk(self.wall)),
            Box::new(R),
            rusqlite::Connection::open(self.dir.join("engine.db")).unwrap(),
            graph::store::Store::open(self.dir.join("graph.db").to_str().unwrap()).unwrap(),
            vec![],
        )
    }
    fn threat_db(&self) -> Option<std::path::PathBuf> {
        Some(self.dir.join("threat.db"))
    }
    fn threat_step(&self) -> usize {
        self.step
    }
}

struct Rig {
    rt: Runtime,
    wall: Arc<AtomicI64>,
    wfp: Shared,
    dir: std::path::PathBuf,
    seq: std::cell::Cell<u32>,
}
impl Rig {
    fn new(name: &str) -> Rig {
        let dir = std::env::temp_dir().join(format!("sf-svc-threat-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self::start(dir, Shared::default(), Arc::new(AtomicI64::new(T0)))
    }
    fn start(dir: std::path::PathBuf, wfp: Shared, wall: Arc<AtomicI64>) -> Rig {
        Self::start_step(dir, wfp, wall, usize::MAX)
    }
    /// `step` = 주소 필터를 한 차례에 몇 개까지 새로 거는가(제품처럼 나눠 걸게)
    fn start_step(dir: std::path::PathBuf, wfp: Shared, wall: Arc<AtomicI64>, step: usize) -> Rig {
        svc::threat::TEST_ANY_PATH.store(true, Ordering::Relaxed);
        let rt = Runtime::start(
            Box::new(P {
                wall: wall.clone(),
                wfp: wfp.clone(),
                dir: dir.clone(),
                step,
            }),
            "t",
        );
        Rig {
            rt,
            wall,
            wfp,
            dir,
            seq: 0.into(),
        }
    }
    fn restart(self) -> Rig {
        let Rig {
            rt, wall, wfp, dir, ..
        } = self;
        rt.shutdown();
        Self::start(dir, wfp, wall)
    }
    fn raw(&self, method: &str, p: serde_json::Value) -> serde_json::Value {
        let m = api::Method::parse(method).unwrap();
        let params = api::methods::validate_params(m, &p).unwrap();
        let (tx, rx) = mpsc::channel();
        self.rt
            .tx
            .send(Command::Rpc {
                id: api::rpc::Id::Num(1),
                method: m,
                params,
                caller: svc::dispatch::Caller {
                    image: "ui".into(),
                    pid: 1,
                    is_admin: true,
                    session: None,
                },
                reply: tx,
                queued: std::time::Instant::now(),
            })
            .unwrap();
        serde_json::to_value(rx.recv_timeout(Duration::from_secs(20)).unwrap()).unwrap()
    }
    fn call(&self, method: &str, mut p: serde_json::Value) -> serde_json::Value {
        self.seq.set(self.seq.get() + 1);
        p["request_id"] = json!(format!("0f3c2a1e-9b7d-4c6a-8e5f-{:012}", self.seq.get()));
        self.raw(method, p)
    }
    fn status(&self) -> serde_json::Value {
        let r = self.raw("threat.status", json!({}));
        assert!(r["error"].is_null(), "threat.status: {}", r["error"]);
        r["result"].clone()
    }
    fn due(&self) -> Vec<Job> {
        self.status(); // 엔진은 명령과 명령 사이에 시각을 맞춘다
        let (tx, rx) = mpsc::channel();
        self.rt.tx.send(Command::ThreatDue(tx)).unwrap();
        rx.recv_timeout(Duration::from_secs(20)).unwrap()
    }
    fn got(&self, id: &'static str, text: &str) {
        let got = Fetched::Body {
            bytes: text.as_bytes().to_vec(),
            etag: Some("\"e\"".into()),
        };
        self.rt
            .tx
            .send(Command::ThreatFetched {
                more: false,
                id,
                got,
                key_seq: None,
            })
            .unwrap();
        self.status(); // 앞 명령이 끝날 때까지
    }
    /// 프로그램이 실행돼 서명 확인 결과가 왔다
    fn signed(&self, rows: &[(&str, &str)]) {
        let evs = rows.iter().map(|(p, st)| sig(p, st)).collect();
        self.rt.tx.send(Command::Batch(evs)).unwrap();
        self.status();
    }
    fn end(self) {
        let dir = self.dir.clone();
        self.rt.shutdown();
        let _ = std::fs::remove_dir_all(dir);
    }
}

fn sig(path: &str, status: &str) -> graph::Event {
    graph::Event::new(
        133_500_000_000_000_000,
        "signature",
        graph::event::EventKind::Signature {
            path: path.into(),
            signer: None,
            issuer: None,
            status: status.into(),
            catalog: false,
        },
    )
}

const SIX: &str = "45.1.1.1\n45.1.1.2\n45.1.1.3\n45.1.1.4\n45.1.1.5\n45.1.1.6\n";

#[test]
fn nothing_is_fetched_or_blocked_until_turned_on() {
    let r = Rig::new("off");
    assert!(r.due().is_empty(), "켜기 전에는 외부 통신 없음");
    r.got("cins", SIX);
    assert_eq!(r.wfp.count(), 0);
    assert_eq!(r.status()["on"], json!(false));
    assert!(r.call("threat.set", json!({"on": true}))["error"].is_null());
    // 키가 필요한 목록(URLhaus)은 키가 없어 빠진다
    assert_eq!(r.due().len(), threat::FEEDS.len() - 1);
    r.got("cins", SIX);
    assert!(r.wfp.blocks("45.1.1.1", Direction::Out) && r.wfp.blocks("45.1.1.1", Direction::In));
    // 끄면 모두 풀리고 받지 않는다
    r.call("threat.set", json!({"on": false}));
    assert_eq!(r.wfp.count(), 0);
    assert!(r.due().is_empty());
    r.end();
}

#[test]
fn release_one_by_one_through_rpc_and_across_restart() {
    let r = Rig::new("release");
    r.call("threat.set", json!({"on": true}));
    r.got("cins", SIX);
    let mut hits =
        HitLog::open(rusqlite::Connection::open(r.dir.join("threat.db")).unwrap()).unwrap();
    let rows = (1..=6)
        .map(|i| {
            (
                HitKey {
                    kind: "ip",
                    value: format!("45.1.1.{i}"),
                    app: "a.exe".into(),
                    dir: "out",
                },
                (i, T0, T0 + i, 443u16),
            )
        })
        .collect();
    hits.add(&rows).unwrap();
    let st = r.status();
    assert_eq!(st["items"].as_array().unwrap().len(), 6);
    assert_eq!(st["items"][0]["lists"], json!(["CINS Army"]));
    r.call("threat.release", json!({"kind": "ip", "value": "45.1.1.3"}));
    r.call("threat.release", json!({"kind": "ip", "value": "45.1.1.5"}));
    let blocked = |r: &Rig| -> Vec<bool> {
        (1..=6)
            .map(|i| r.wfp.blocks(&format!("45.1.1.{i}"), Direction::Out))
            .collect()
    };
    let want = vec![true, true, false, true, false, true];
    assert_eq!(blocked(&r), want);
    let st = r.status();
    let left: Vec<&str> = st["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            assert_eq!(i["blocked"], json!(true));
            i["value"].as_str().unwrap()
        })
        .collect();
    assert_eq!(left, ["45.1.1.6", "45.1.1.4", "45.1.1.2", "45.1.1.1"]);
    assert_eq!(st["releases"].as_array().unwrap().len(), 2);
    // 새 목록이 와도, 서비스를 다시 켜도 푼 채로
    r.got("cins", &format!("{SIX}45.1.1.7\n"));
    assert_eq!(blocked(&r), want);
    let n = r.wfp.count();
    let r = r.restart();
    assert_eq!(blocked(&r), want);
    assert_eq!(r.wfp.count(), n, "재시작이 필터를 늘리거나 지우지 않는다");
    // 다시 막기
    r.call(
        "threat.release",
        json!({"kind": "ip", "value": "45.1.1.3", "block": true}),
    );
    assert!(r.wfp.blocks("45.1.1.3", Direction::Out) && !r.wfp.blocks("45.1.1.5", Direction::Out));
    r.end();
}

#[test]
fn failed_updates_keep_blocking_and_retry_later() {
    let r = Rig::new("fail");
    r.call("threat.set", json!({"on": true}));
    for f in threat::FEEDS {
        let t = match f.format {
            threat::feeds::Format::JsonCidr => "{\"cidr\":\"45.2.0.0/24\"}",
            threat::feeds::Format::UrlCsv { .. } => "url,url_status\nhttp://45.3.1.1/x,online\n",
            _ => SIX,
        };
        r.got(f.id, t);
    }
    assert!(r.due().is_empty(), "방금 받았으니 기다린다");
    // 가장 드물게 받는 목록이 일주일에 한 번이다
    r.wall.fetch_add(7 * 86_400, Ordering::SeqCst);
    let jobs = r.due();
    assert_eq!(jobs.len(), threat::FEEDS.len() - 1);
    assert!(jobs.iter().all(|j| j.etag.as_deref() == Some("\"e\"")));
    let before = r.wfp.w.lock().unwrap().filters.clone();
    for j in &jobs {
        r.rt.tx
            .send(Command::ThreatFetched {
                more: false,
                key_seq: None,
                id: j.id,
                got: Fetched::Failed("끊김".into()),
            })
            .unwrap();
    }
    r.got("cins", "<html>점검 중</html>");
    assert_eq!(
        r.wfp.w.lock().unwrap().filters,
        before,
        "필터는 하나도 바뀌지 않는다"
    );
    let st = r.status();
    assert!(st["feeds"]
        .as_array()
        .unwrap()
        .iter()
        // 키가 없는 목록은 받지 않으니 실패도 없다
        .filter(|f| f["id"] != "urlhaus")
        .all(|f| !f["last_err"].is_null() && f["last_ok"] == json!(T0)));
    assert!(r.due().is_empty());
    r.wall.fetch_add(3600, Ordering::SeqCst);
    assert!(!r.due().is_empty(), "하루를 기다리지 않고 다시 받는다");
    r.end();
}

#[test]
fn wfp_errors_do_not_leave_the_screen_lying_and_deleted_filters_come_back() {
    let r = Rig::new("wfp");
    r.call("threat.set", json!({"on": true}));
    r.got("cins", SIX);
    r.wfp.fail.store(true, Ordering::SeqCst);
    assert!(
        !r.call("threat.release", json!({"kind": "ip", "value": "45.1.1.1"}))["error"].is_null()
    );
    assert!(
        r.status()["releases"].as_array().unwrap().is_empty(),
        "못 풀었으면 풀린 것으로 적지 않는다"
    );
    assert!(!r.call("threat.set", json!({"on": false}))["error"].is_null());
    assert_eq!(r.status()["on"], json!(true));
    // 목록은 받았는데 적용이 실패 → 옛 필터 유지, 나중에 스스로 맞춘다
    r.got("cins", "45.9.9.9\n");
    assert!(r.wfp.blocks("45.1.1.1", Direction::Out));
    assert!(!r.status()["error"].is_null());
    r.wfp.fail.store(false, Ordering::SeqCst);
    r.wall.fetch_add(61, Ordering::SeqCst);
    r.due();
    assert!(r.wfp.blocks("45.9.9.9", Direction::Out) && !r.wfp.blocks("45.1.1.1", Direction::Out));
    assert!(r.status()["error"].is_null());
    // 누가 필터를 지워도 되살린다
    r.wfp.w.lock().unwrap().filters.clear();
    r.wall.fetch_add(301, Ordering::SeqCst);
    r.due();
    assert!(r.wfp.blocks("45.9.9.9", Direction::Out));
    r.end();
}

fn sql(r: &Rig, db: &str, q: &str) {
    let c = rusqlite::Connection::open(r.dir.join(db)).unwrap();
    c.busy_timeout(Duration::from_secs(5)).unwrap();
    c.execute_batch(q).unwrap();
}
/// 켜고 여섯 개를 막는 중
fn on_six(name: &str) -> Rig {
    let r = Rig::new(name);
    r.call("threat.set", json!({"on": true}));
    r.got("cins", SIX);
    assert!(r.wfp.blocks("45.1.1.1", Direction::Out));
    r
}
fn feed<'a>(st: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    st["feeds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == id)
        .unwrap()
}

/// 목록 파일이 비거나, 지워지거나, 깨져도: 계속 막고, 켜짐·푼 항목이 남고, 하나씩 풀고 끌 수 있고, 새 목록을 받으면 정상으로 돌아온다
#[test]
fn losing_the_list_file_keeps_blocking_and_stays_controllable() {
    for (name, bytes) in [
        ("empty", Some(vec![])),
        ("missing", None),
        ("garbage", Some(vec![b'x'; 4096])),
    ] {
        let r = on_six(name);
        r.call("threat.release", json!({"kind": "ip", "value": "45.1.1.2"}));
        r.call("threat.set", json!({"feed": "ipsum3", "enabled": false}));
        let Rig {
            rt, wall, wfp, dir, ..
        } = r;
        rt.shutdown();
        for s in ["threat.db", "threat.db-wal", "threat.db-shm"] {
            let _ = std::fs::remove_file(dir.join(s));
        }
        if let Some(b) = bytes {
            std::fs::write(dir.join("threat.db"), b).unwrap();
        }
        let mut r = Rig::start(dir, wfp, wall);
        // 다시 받기 전에 또 재시작해도 같다
        for _ in 0..2 {
            let st = r.status();
            assert_eq!(st["on"], json!(true), "{name}");
            assert!(st["filters"].as_u64().unwrap() > 0, "{name}");
            assert!(r.wfp.blocks("45.1.1.1", Direction::Out), "{name}");
            assert!(!r.wfp.blocks("45.1.1.2", Direction::Out), "{name}: 푼 것");
            assert_eq!(feed(&st, "ipsum3")["enabled"], json!(false), "{name}");
            let c = feed(&st, "cins");
            assert!(
                c["last_ok"].is_null() && c["entries"] == 0 && !c["last_err"].is_null(),
                "{name}: 잃은 목록을 받은 것처럼 적지 않는다"
            );
            assert!(r.due().iter().any(|j| j.id == "cins" && j.etag.is_none()));
            r = r.restart();
        }
        let e = r.call("threat.release", json!({"kind": "ip", "value": "45.1.1.3"}));
        assert!(e["error"].is_null(), "{name}: {e}");
        assert!(
            !r.wfp.blocks("45.1.1.3", Direction::Out) && r.wfp.blocks("45.1.1.4", Direction::Out)
        );
        r.got("cins", "45.1.1.1\n45.1.1.2\n45.1.1.9\n");
        assert!(r.wfp.blocks("45.1.1.9", Direction::Out), "{name}");
        assert!(
            !r.wfp.blocks("45.1.1.4", Direction::Out) && !r.wfp.blocks("45.1.1.2", Direction::Out),
            "{name}: 새 목록을 받으면 옛 주소는 빠지고 푼 것은 풀린 채"
        );
        r.call("threat.set", json!({"on": false}));
        assert_eq!(r.wfp.count(), 0, "{name}: 끌 수 있다");
        r.end();
    }
}

#[test]
fn one_unreadable_saved_list_keeps_its_addresses_blocked() {
    let r = on_six("raw");
    sql(
        &r,
        "threat.db",
        "UPDATE feeds SET raw = x'fffe00' WHERE id = 'cins'",
    );
    let r = r.restart();
    assert!(r.wfp.blocks("45.1.1.1", Direction::Out));
    r.rt.tx
        .send(Command::ThreatFetched {
            more: false,
            key_seq: None,
            id: "cins",
            got: Fetched::Failed("끊김".into()),
        })
        .unwrap();
    let st = r.status();
    assert!(r.wfp.blocks("45.1.1.1", Direction::Out));
    assert!(!feed(&st, "cins")["last_err"].is_null());
    r.end();
}

/// 파일을 아예 쓸 수 없으면(폴더가 그 자리에 있음) 메모리로 이어 가고, 풀기·끄기도 되며, 파일이 살아나면 그 상태를 이어받는다
#[test]
fn an_unusable_list_file_is_bridged_and_recovers() {
    let r = on_six("bridge");
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    let db = dir.join("threat.db");
    let keep = dir.join("keep.db");
    std::fs::rename(&db, &keep).unwrap();
    std::fs::create_dir(&db).unwrap();
    let r = Rig::start(dir, wfp, wall);
    let st = r.status();
    assert!(!st["broken"].is_null() && st["on"] == json!(true));
    assert!(r.wfp.blocks("45.1.1.1", Direction::Out));
    assert!(
        r.call("threat.release", json!({"kind": "ip", "value": "45.1.1.1"}))["error"].is_null()
    );
    assert!(!r.wfp.blocks("45.1.1.1", Direction::Out) && r.wfp.blocks("45.1.1.2", Direction::Out));
    std::fs::remove_dir(&db).unwrap();
    std::fs::rename(&keep, &db).unwrap();
    r.wall.fetch_add(301, Ordering::SeqCst);
    r.due();
    assert!(r.status()["broken"].is_null());
    assert!(
        !r.wfp.blocks("45.1.1.1", Direction::Out) && r.wfp.blocks("45.1.1.2", Direction::Out),
        "옛 파일이 돌아와도 그사이 푼 것은 풀린 채"
    );
    r.end();
}

#[test]
fn a_failed_filter_record_does_not_leak_filters() {
    let r = Rig::new("record");
    r.call("threat.set", json!({"on": true}));
    sql(&r, "engine.db", "CREATE TRIGGER t BEFORE INSERT ON threat_filters BEGIN SELECT RAISE(ABORT, 'disk full'); END;");
    r.got("cins", SIX);
    // 필터는 실제로 걸렸으니 실패라고 하지 않는다(실패로 되돌리면 끄기·풀기도 안 된다)
    assert!(r.status()["error"].is_null() && r.wfp.blocks("45.1.1.1", Direction::Out));
    for _ in 0..5 {
        r.wall.fetch_add(61, Ordering::SeqCst);
        r.due();
    }
    assert_eq!(r.wfp.count(), 2, "다시 해 볼 때마다 쌓이지 않는다");
    sql(&r, "engine.db", "DROP TRIGGER t");
    r.wall.fetch_add(61, Ordering::SeqCst);
    r.due();
    assert_eq!(r.wfp.count(), 2);
    assert!(r.call("threat.set", json!({"on": false}))["error"].is_null());
    assert_eq!(r.wfp.count(), 0, "끄기가 성공이면 정말 풀려 있다");
    r.end();
}

#[test]
fn turning_off_is_an_error_when_wfp_is_unavailable() {
    let r = on_six("gone");
    r.wfp.gone.store(true, Ordering::SeqCst);
    assert!(!r.call("threat.set", json!({"on": false}))["error"].is_null());
    let st = r.status();
    assert!(st["on"] == json!(true) && !st["error"].is_null());
    r.wfp.gone.store(false, Ordering::SeqCst);
    assert!(r.call("threat.set", json!({"on": false}))["error"].is_null());
    assert_eq!(r.wfp.count(), 0);
    r.end();
}

#[test]
fn status_reports_what_is_really_in_place() {
    let r = Rig::new("real");
    r.call("threat.set", json!({"on": true}));
    r.wfp.fail.store(true, Ordering::SeqCst);
    r.got("cins", SIX);
    let st = r.status();
    assert!(st["filters"] == 0 && !st["error"].is_null());
    r.wfp.fail.store(false, Ordering::SeqCst);
    r.wall.fetch_add(61, Ordering::SeqCst);
    r.due();
    assert_eq!(r.status()["filters"], 2);
    // 밖에서 지워지고 되살리기도 실패: 막는다고 하지 않고, 같은 사건을 쌓지 않는다
    r.wfp.w.lock().unwrap().filters.clear();
    r.wfp.fail.store(true, Ordering::SeqCst);
    for _ in 0..6 {
        r.wall.fetch_add(301, Ordering::SeqCst);
        r.due();
    }
    assert_eq!(r.status()["filters"], 0);
    let c = rusqlite::Connection::open(r.dir.join("engine.db")).unwrap();
    let n: i64 = c
        .query_row(
            "SELECT count(*) FROM events WHERE kind = 'threat_filters_missing'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 1);
    r.end();
}

#[test]
fn an_unwritable_list_file_does_not_hammer_the_provider() {
    let r = on_six("hammer");
    r.wall.fetch_add(90_000, Ordering::SeqCst);
    sql(
        &r,
        "threat.db",
        "CREATE TRIGGER t BEFORE UPDATE ON feeds BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
    );
    let mut n = 0;
    for _ in 0..200 {
        r.wall.fetch_add(15, Ordering::SeqCst);
        for j in r.due() {
            if j.id == "cins" {
                n += 1;
                r.got("cins", SIX);
            }
        }
    }
    assert_eq!(n, 1);
    // 받은 것은 메모리에서 바로 쓰고, 저장하지 못한 것은 따로 알린다
    let st = r.status();
    assert!(st["broken"].as_str().unwrap().contains("쓰지 못"));
    assert!(feed(&st, "cins")["last_err"].is_null());
    r.end();
}

/// 밖에서 들어오는 스캔이 쏟아져도 이 PC 에서 나가다 막힌 것이 먼저 보이고, 찾기로 어떤 주소든 풀 수 있다
#[test]
fn many_scans_do_not_hide_what_the_user_wants_to_release() {
    let r = on_six("many");
    let hit = |v: String, app: &str, dir: &'static str| HitKey {
        kind: "ip",
        value: v,
        app: app.into(),
        dir,
    };
    let mut rows: std::collections::HashMap<_, _> = (0..6000)
        .map(|i| {
            (
                hit(format!("46.1.{}.{}", i / 250, i % 250), "", "in"),
                (1, T0 + 100, T0 + 100, 1u16),
            )
        })
        .collect();
    rows.insert(
        hit("45.1.1.1".into(), r"C:\Chrome\Chrome.exe", "out"),
        (9, T0, T0, 443),
    );
    HitLog::open(rusqlite::Connection::open(r.dir.join("threat.db")).unwrap())
        .unwrap()
        .add(&rows)
        .unwrap();
    let st = r.status();
    assert_eq!(st["items"][0]["value"], "45.1.1.1");
    assert_eq!(st["items"].as_array().unwrap().len(), 300);
    assert_eq!(st["total"], 5000);
    let find = |q: &str| r.raw("threat.status", json!({ "q": q }))["result"].clone();
    assert_eq!(find("chrome")["total"], 1);
    assert_eq!(
        find("45.1.1.6")["items"][0]["blocked"],
        json!(true),
        "막힌 기록이 없어도 막는 중이면 나온다"
    );
    assert_eq!(find("9.9.9.200")["total"], 0);
    r.end();
}

/// 실제 규모(주소 5만 범위)에서 조회와 풀기가 2초 안에 끝난다
#[test]
fn real_size_lists_stay_fast() {
    let r = Rig::new("size");
    r.call("threat.set", json!({"on": true}));
    let big: String = (0..55_000u32)
        .map(|i| {
            format!(
                "{}\n",
                std::net::Ipv4Addr::from(0x0B00_0000 + i.wrapping_mul(61_001) % 0x9000_0000)
            )
        })
        .collect();
    r.got("ipsum3", &big);
    let n = r.wfp.count();
    assert!((200..2_000).contains(&n), "필터 {n}개");
    let t = std::time::Instant::now();
    r.status();
    let st = t.elapsed();
    let t = std::time::Instant::now();
    assert!(
        r.call("threat.release", json!({"kind": "ip", "value": "11.0.0.0"}))["error"].is_null()
    );
    let rl = t.elapsed();
    eprintln!("filters={n} status={st:?} release={rl:?}");
    assert!(
        st < Duration::from_secs(2) && rl < Duration::from_secs(2),
        "{st:?} {rl:?}"
    );
    let (del, add) = *r.wfp.w.lock().unwrap().log.last().unwrap();
    assert!(
        del == add && del <= 6,
        "하나 풀 때는 그 구역 묶음만: {del}/{add}"
    );
    r.end();
}

const GIT: &str = r"C:\Program Files\Git\usr\bin\Git.exe";
const EVIL: &str = r"C:\Users\u\Downloads\악성 x.exe";

#[test]
fn unsigned_programs_are_previewed_then_blocked_and_released_one_by_one() {
    let r = Rig::new("apps");
    r.signed(&[(GIT, "nosignature"), (EVIL, "untrusted:bad_digest")]);
    assert_eq!(r.wfp.count(), 0, "켜기 전에는 막지 않는다");
    let st = r.status();
    assert_eq!(st["apps"]["total"], 2, "막힐 것을 먼저 보여 준다");
    assert_eq!(st["on"], json!(false));
    // 켜기 전에 미리 하나 빼 둔다
    let e = r.call("threat.release", json!({"kind": "app", "value": GIT}));
    assert!(e["error"].is_null(), "{e}");
    assert!(r.call("threat.set", json!({"apps": true}))["error"].is_null());
    assert_eq!(r.wfp.apps(), [EVIL.to_lowercase()]);
    assert!(r.due().is_empty(), "주소 목록은 켜지 않았으니 받지 않는다");
    let g = r.wfp.w.lock().unwrap().filters.clone();
    for s in g.values() {
        assert_eq!(s.direction, Direction::Out);
        let hit = |ip: &str| {
            let ip: std::net::Ipv4Addr = ip.parse().unwrap();
            s.remote_v4.iter().any(|x| x.lo <= ip && ip <= x.hi)
        };
        if !s.remote_v4.is_empty() {
            assert!(hit("8.8.8.8") && !hit("192.168.0.5") && !hit("10.0.0.1") && !hit("127.0.0.1"));
        }
        assert!(!s.is_empty_match());
    }
    // 켠 뒤 처음 실행된 것은 바로 막는다. 확인 못 한 것·스토어 앱·Windows 핵심·서명된 것은 막지 않는다
    r.signed(&[
        (r"D:\t\New.exe", "nosignature"),
        (r"D:\t\err.exe", "error:80070020"),
        (r"D:\t\ok.exe", "valid"),
        (r"C:\Program Files\WindowsApps\p\a.exe", "nosignature"),
        (r"C:\Windows\System32\svchost.exe", "nosignature"),
        (r"\\nas\share\n.exe", "nosignature"),
        (GIT, "nosignature"),
    ]);
    let want = [EVIL.to_lowercase(), r"d:\t\new.exe".to_string()];
    assert_eq!(r.wfp.apps(), want);
    // 주소 목록을 켜고 끄고 다시 시작해도 서로 건드리지 않는다
    r.call("threat.set", json!({"on": true}));
    r.got("cins", SIX);
    let st = r.status();
    assert_eq!(
        (&st["filters"], &st["apps"]["blocked"]),
        (&json!(2), &json!(2))
    );
    let n = r.wfp.count();
    let r = r.restart();
    r.due();
    assert_eq!((r.wfp.apps(), r.wfp.count()), (want.to_vec(), n));
    r.call("threat.set", json!({"on": false}));
    assert_eq!(r.wfp.apps(), want);
    assert_eq!(r.status()["filters"], 0);
    // 하나만 풀기, 다시 막기
    r.call("threat.release", json!({"kind": "app", "value": EVIL}));
    assert_eq!(r.wfp.apps(), want[1..]);
    r.signed(&[(EVIL, "nosignature")]);
    assert_eq!(r.wfp.apps(), want[1..], "다시 실행돼도 푼 채로");
    r.call(
        "threat.release",
        json!({"kind": "app", "value": EVIL, "block": true}),
    );
    assert_eq!(r.wfp.apps(), want);
    // 서명된 판으로 바뀌면 풀린다
    r.signed(&[(r"D:\t\new.exe", "valid")]);
    assert_eq!(r.wfp.apps(), want[..1]);
    r.call("threat.set", json!({"apps": false}));
    assert_eq!(r.wfp.count(), 0);
    r.end();
}

#[test]
fn programs_run_before_the_feature_are_read_from_the_graph() {
    let mut r = Rig::new("seed");
    let g = graph::store::Store::open(r.dir.join("graph.db").to_str().unwrap()).unwrap();
    for (p, st) in [
        (GIT, "nosignature"),
        (r"C:\a\signed.exe", "valid"),
        (r"C:\a\e.exe", "error:1"),
    ] {
        let f = g
            .upsert_node(graph::NodeKind::File, p, p, 133_500_000_000_000_000, None)
            .unwrap();
        g.merge_node_attrs(f, &json!({ "sig_status": st })).unwrap();
        if p == GIT {
            let pr = g
                .upsert_node(graph::NodeKind::Process, "5@1", "git", 1, None)
                .unwrap();
            let re = g
                .upsert_node(graph::NodeKind::Remote, "1.2.3.4:443", "x", 1, None)
                .unwrap();
            g.insert_edge(f, pr, graph::Rel::ExecutedAs, 1, None)
                .unwrap();
            g.insert_edge(pr, re, graph::Rel::Connected, 2, None)
                .unwrap();
        }
    }
    drop(g);
    // 이미 옮겨 온 뒤라면 목록 파일을 잃어도 다시 읽는다
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    for s in ["threat.db", "threat.db-wal", "threat.db-shm"] {
        let _ = std::fs::remove_file(dir.join(s));
    }
    r = Rig::start(dir, wfp, wall);
    r.due();
    let a = &r.status()["apps"];
    assert_eq!(a["total"], 1, "{a}");
    assert_eq!(a["items"][0]["net"], json!(true));
    assert_eq!(a["items"][0]["path"], json!(GIT));
    r.end();
}

/// 앱 조건을 만들 수 없는 파일 하나 때문에 다른 프로그램이나 주소 목록이 안 걸리면 안 된다
#[test]
fn one_impossible_program_does_not_stop_the_rest() {
    let r = Rig::new("locked");
    r.signed(&[(r"D:\locked.exe", "nosignature"), (EVIL, "nosignature")]);
    assert!(r.call("threat.set", json!({"apps": true, "on": true}))["error"].is_null());
    r.got("cins", SIX);
    assert_eq!(r.wfp.apps(), [EVIL.to_lowercase()]);
    assert!(r.wfp.blocks("45.1.1.1", Direction::Out));
    let st = r.status();
    assert!(!st["apps"]["error"].is_null() && st["error"].is_null());
    assert_eq!(
        (&st["filters"], &st["apps"]["blocked"]),
        (&json!(2), &json!(1))
    );
    // 실패했으면 다음 실행·대조에서 다시 해 본다. WFP 가 통째로 안 되면 켜기가 실패하고 꺼진 채다
    r.call("threat.set", json!({"apps": false}));
    r.wfp.fail.store(true, Ordering::SeqCst);
    assert!(!r.call("threat.set", json!({"apps": true}))["error"].is_null());
    assert_eq!(r.status()["apps"]["on"], json!(false));
    r.end();
}

#[test]
fn app_block_survives_losing_the_list_file_and_caps_floods() {
    let r = Rig::new("appcap");
    r.call("threat.set", json!({"apps": true}));
    r.call("threat.release", json!({"kind": "app", "value": GIT}));
    let many: Vec<String> = (0..svc::threat::APPS_CAP + 5)
        .map(|i| format!(r"D:\f\{i}.exe"))
        .collect();
    let rows: Vec<(&str, &str)> = many.iter().map(|p| (p.as_str(), "nosignature")).collect();
    r.signed(&rows);
    let st = r.status();
    assert_eq!(r.wfp.apps().len(), svc::threat::APPS_CAP);
    assert_eq!(st["apps"]["over"], 5, "막지 못한 수를 숨기지 않는다");
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    for s in ["threat.db", "threat.db-wal", "threat.db-shm"] {
        let _ = std::fs::remove_file(dir.join(s));
    }
    let r = Rig::start(dir, wfp, wall);
    r.due();
    assert_eq!(r.status()["apps"]["on"], json!(true));
    r.signed(&[(GIT, "nosignature"), (EVIL, "nosignature")]);
    let a = r.wfp.apps();
    assert!(a.contains(&EVIL.to_lowercase()) && !a.contains(&GIT.to_lowercase()));
    r.end();
}

// 아래는 별도 검수가 찾은 결함의 재현 시험이다(2차 검수)
fn renum(r: &Shared, shift: usize) {
    let mut g = r.w.lock().unwrap();
    let ids: Vec<u64> = g.filters.keys().copied().collect();
    let old = std::mem::take(&mut g.filters);
    let mut keys = std::mem::take(&mut g.keys);
    for (i, (id, s)) in old.into_iter().enumerate() {
        let n = ids[(i + shift) % ids.len()];
        g.filters.insert(n, s);
        if let Some(k) = keys.remove(&id) {
            g.keys.insert(n, k);
        }
    }
}
fn app_state(r: &Rig) -> (serde_json::Value, usize, serde_json::Value) {
    let st = r.status();
    (
        st["apps"]["blocked"].clone(),
        r.wfp.apps().len(),
        st["filters"].clone(),
    )
}

#[test]
fn reboot_after_add_threat() {
    let r = Rig::new("b01");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[(r"D:\t\a.exe", "nosignature")]);
    r.signed(&[(r"D:\t\b.exe", "nosignature")]);
    r.signed(&[(r"D:\t\c.exe", "nosignature")]);
    let c = rusqlite::Connection::open(r.dir.join("engine.db")).unwrap();
    let n: i64 = c
        .query_row(
            "SELECT count(*) FROM threat_filters WHERE filter_key IS NULL",
            [],
            |x| x.get(0),
        )
        .unwrap();
    eprintln!("NULL keys={n}");
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    renum(&wfp, 2);
    let r = Rig::start(dir, wfp, wall);
    eprintln!(
        "state={:?} wfp={:?} err={}",
        app_state(&r),
        r.wfp.apps(),
        r.status()["error"]
    );
    assert_eq!(r.wfp.apps().len(), 3);
    assert_eq!(r.wfp.count(), 6);
    // 하나 풀면 그것만 풀려야
    r.call(
        "threat.release",
        json!({"kind":"app","value": r"D:\t\a.exe"}),
    );
    assert_eq!(r.wfp.apps(), [r"d:\t\b.exe", r"d:\t\c.exe"]);
    r.end();
}

#[test]
fn threat_db_write_fails_cannot_turn_off() {
    let r = on_six("b03");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[(EVIL, "nosignature")]);
    for (t, op) in [
        ("meta", "UPDATE"),
        ("meta", "INSERT"),
        ("releases", "INSERT"),
        ("apps", "DELETE"),
    ] {
        sql(&r, "threat.db", &format!("CREATE TRIGGER x{t}{op} BEFORE {op} ON {t} BEGIN SELECT RAISE(ABORT,'disk full'); END;"));
    }
    let off = r.call("threat.set", json!({"on": false}));
    let rel = r.call("threat.release", json!({"kind":"app","value":EVIL}));
    r.signed(&[(EVIL, "valid")]);
    eprintln!(
        "off={off}\nrel={rel}\nbroken={} apps={:?} n={}",
        r.status()["broken"],
        r.wfp.apps(),
        r.wfp.count()
    );
    let r = r.restart();
    let off2 = r.call("threat.set", json!({"on": false}));
    eprintln!(
        "after restart off={off2} broken={} n={}",
        r.status()["broken"],
        r.wfp.count()
    );
    assert!(
        off["error"].is_null() || off2["error"].is_null(),
        "끌 방법이 없다"
    );
    r.end();
}

#[test]
fn counts_after_record_failure() {
    let r = on_six("b04");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[(EVIL, "nosignature"), (r"D:\t\b.exe", "nosignature")]);
    sql(&r, "engine.db", "CREATE TRIGGER t BEFORE INSERT ON threat_filters BEGIN SELECT RAISE(ABORT, 'disk full'); END;");
    let e = r.call("threat.set", json!({"apps": false}));
    let (said, real, filters) = app_state(&r);
    eprintln!(
        "err={} said={said} real={real} filters={filters} ip_blocked={}",
        e["error"],
        r.wfp.blocks("45.1.1.1", Direction::Out)
    );
    assert_eq!(said, json!(real), "프로그램 수");
    assert!(filters != json!(0), "주소는 막는 중인데 0");
    r.end();
}

#[test]
fn counts_after_external_delete() {
    let r = on_six("b05");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[(EVIL, "nosignature"), (r"D:\t\b.exe", "nosignature")]);
    {
        let mut g = r.wfp.w.lock().unwrap();
        let ids: Vec<u64> = g
            .filters
            .iter()
            .filter(|x| x.1.app_path.is_some())
            .map(|x| *x.0)
            .collect();
        for i in ids {
            g.external_delete(i);
        }
    }
    r.wfp.fail.store(true, Ordering::SeqCst);
    r.wall.fetch_add(301, Ordering::SeqCst);
    r.due();
    let (said, real, filters) = app_state(&r);
    eprintln!(
        "said={said} real={real} filters={filters} ip={} err={}",
        r.wfp.blocks("45.1.1.1", Direction::Out),
        r.status()["error"]
    );
    assert_eq!(said, json!(real));
    assert!(filters != json!(0));
    r.end();
}

#[test]
fn restart_while_apply_fails() {
    let r = Rig::new("b06");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[(EVIL, "nosignature"), (r"D:\t\b.exe", "nosignature")]);
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    {
        let mut g = wfp.w.lock().unwrap();
        let id = *g.filters.keys().next_back().unwrap();
        g.external_delete(id);
    }
    wfp.fail.store(true, Ordering::SeqCst);
    let r = Rig::start(dir, wfp, wall);
    let st = r.status();
    let real = r.wfp.w.lock().unwrap().filters.len();
    eprintln!(
        "on={} filters={} apps.blocked={} real_filters={real} err={}",
        st["on"], st["filters"], st["apps"]["blocked"], st["error"]
    );
    assert_eq!(st["filters"], json!(0), "주소 목록은 꺼져 있다");
    assert!(st["apps"]["blocked"] != json!(0));
    r.end();
}

#[test]
fn flood_unblocks_running_program() {
    let r = Rig::new("b07");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[(EVIL, "nosignature")]);
    assert_eq!(r.wfp.apps().len(), 1);
    r.wall.fetch_add(10, Ordering::SeqCst);
    r.status();
    let many: Vec<String> = (0..svc::threat::APPS_CAP)
        .map(|i| format!(r"D:\f\{i}.exe"))
        .collect();
    let rows: Vec<(&str, &str)> = many.iter().map(|p| (p.as_str(), "nosignature")).collect();
    r.signed(&rows);
    eprintln!("over={}", r.status()["apps"]["over"]);
    assert!(
        r.wfp.apps().contains(&EVIL.to_lowercase()),
        "먼저 막던 것이 풀렸다"
    );
    r.end();
}

#[test]
fn disabled_feed_stays_blocked_while_another_is_lost() {
    let r = on_six("b08");
    r.got("ipsum3", "46.1.1.1\n");
    sql(
        &r,
        "threat.db",
        "UPDATE feeds SET raw = x'fffe00' WHERE id = 'ipsum3'",
    );
    let r = r.restart();
    let e = r.call("threat.set", json!({"feed": "cins", "enabled": false}));
    eprintln!("res={e}");
    let b = r.wfp.blocks("45.1.1.1", Direction::Out);
    r.wall.fetch_add(301, Ordering::SeqCst);
    r.due();
    let b2 = r.wfp.blocks("45.1.1.1", Direction::Out);
    eprintln!("blocked after disable={b} later={b2}");
    assert!(!b2, "쓰지 않기로 한 목록의 주소가 계속 막힌다");
    r.end();
}

#[test]
fn block_again_while_lost() {
    let r = on_six("b09");
    r.call("threat.release", json!({"kind":"ip","value":"45.1.1.1"}));
    sql(
        &r,
        "threat.db",
        "UPDATE feeds SET raw = x'fffe00' WHERE id = 'cins'",
    );
    let r = r.restart();
    let e = r.call(
        "threat.release",
        json!({"kind":"ip","value":"45.1.1.1","block":true}),
    );
    eprintln!("res={e}");
    assert!(
        !e["error"].is_null() || r.wfp.blocks("45.1.1.1", Direction::Out),
        "다시 막는다고 했는데 막지 않음"
    );
    r.end();
}

#[test]
fn combined_set_failure_leaves_ip_filters() {
    let r = on_six("b10");
    r.call("threat.set", json!({"on": false}));
    r.signed(&[(r"D:\locked.exe", "nosignature")]);
    let e = r.call("threat.set", json!({"on": true, "apps": true}));
    let st = r.status();
    eprintln!(
        "err={} on={} filters={} real={}",
        e["error"],
        st["on"],
        st["filters"],
        r.wfp.count()
    );
    assert!(
        e["error"].is_null() || r.wfp.count() == 0,
        "실패했다면서 막고 있다"
    );
    r.end();
}

#[test]
fn user_policy_name_looks_like_threat() {
    let i = policy::FilterInfo {
        name: "StoryFirewall block: 차단 목록 직접 추가".into(),
        ours: true,
        ..Default::default()
    };
    assert_eq!(svc::dispatch::rule_kind(Some(&i), true), "ours");
}

fn drop_at(
    ts: i64,
    id: u64,
    remote: &str,
    app: &str,
    lport: u16,
    backfill: bool,
) -> svc::blocked::Drop {
    svc::blocked::Drop {
        ts_ft: svc::runtime::unix_to_filetime(ts),
        filter_id: id,
        app: app.into(),
        remote: remote.into(),
        rport: 443,
        lport,
        proto: 6,
        backfill,
        dir: 0x3901,
        ..Default::default()
    }
}
fn run_blocked(
    dir: &std::path::Path,
    names: Vec<(u64, &'static str)>,
    drops: Vec<svc::blocked::Drop>,
) {
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    let ours: svc::blocked::OurFilters =
        Arc::new(std::sync::RwLock::new(names.iter().map(|x| x.0).collect()));
    for d in drops {
        tx.send(d).unwrap();
    }
    drop(tx);
    svc::blocked::run(
        rx,
        Arc::new(std::sync::atomic::AtomicU64::new(0)),
        ours,
        Default::default(),
        Box::new(move || {
            Box::new(move |id| {
                Ok(names
                    .iter()
                    .find(|x| x.0 == id)
                    .map(|x| policy::FilterInfo {
                        name: format!(
                            "StoryFirewall {}: {}",
                            if x.1.starts_with("차단 목록") {
                                "threat"
                            } else {
                                "block"
                            },
                            x.1
                        ),
                        ours: true,
                        ..Default::default()
                    }))
            })
        }),
        dir.join("g.db").display().to_string(),
        Some(dir.join("t.db")),
        |s| eprintln!("log {s}"),
    );
}
fn bdir(n: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sf-brk-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn hits_of(d: &std::path::Path) -> Vec<(String, String, i64)> {
    threat::Book::open(rusqlite::Connection::open(d.join("t.db")).unwrap())
        .unwrap()
        .hits(50)
        .unwrap()
        .into_iter()
        .map(|h| (h.kind, h.value, h.n))
        .collect()
}
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
fn renumbered_filter_blames_the_wrong_program() {
    let d = bdir("12");
    let a = "차단 목록 · 서명 없는 프로그램: c:\\t\\a.exe";
    let b = "차단 목록 · 서명 없는 프로그램: c:\\t\\b.exe";
    run_blocked(
        &d,
        vec![(7, a), (8, b)],
        vec![drop_at(now() - 100, 7, "1.2.3.4", "a.exe", 1, false)],
    );
    // 재부팅: 번호가 바뀜
    run_blocked(
        &d,
        vec![(7, b), (8, a)],
        vec![drop_at(now() - 10, 7, "1.2.3.4", "b.exe", 2, false)],
    );
    let h = hits_of(&d);
    eprintln!("{h:?}");
    assert!(
        h.iter().any(|x| x.1.ends_with("b.exe")),
        "b 가 막혔는데 a 로 적힘"
    );
}

#[test]
fn backfilled_drop_counts_for_another_address() {
    let d = bdir("13");
    let l = "차단 목록 45.* #1 (나감)";
    let n = now();
    run_blocked(
        &d,
        vec![(1, l), (2, "내 정책")],
        vec![
            drop_at(n - 10, 2, "93.184.216.34", "x.exe", 1, false),
            drop_at(n - 60, 1, "45.1.1.1", "y.exe", 2, true),
        ],
    );
    let h = hits_of(&d);
    eprintln!("{h:?}");
    assert!(h.iter().all(|x| x.1 == "45.1.1.1") && !h.is_empty());
}

#[test]
fn apps_only_and_both_records_lost() {
    let r = Rig::new("b15");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[(EVIL, "nosignature")]);
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    // 멈출 때 사본을 다시 적으므로 멈춘 뒤에 지운다
    forget_mirror(&dir);
    for s in ["threat.db", "threat.db-wal", "threat.db-shm"] {
        let _ = std::fs::remove_file(dir.join(s));
    }
    let r = Rig::start(dir, wfp, wall);
    let st = r.status();
    eprintln!(
        "on={} apps.on={} err={} due={} off_apps={}",
        st["on"],
        st["apps"]["on"],
        st["error"],
        r.due().len(),
        r.call("threat.set", json!({"apps": false}))
    );
    assert_eq!(st["on"], json!(false), "켠 적 없는 목록 받기가 켜졌다");
    r.end();
}

#[test]
fn off_while_broken_and_mirror_unwritable() {
    let r = on_six("b16");
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    let (db, keep) = (dir.join("threat.db"), dir.join("keep.db"));
    std::fs::rename(&db, &keep).unwrap();
    std::fs::create_dir(&db).unwrap();
    let r = Rig::start(dir, wfp, wall);
    r.status();
    sql(&r, "engine.db", "CREATE TRIGGER t BEFORE UPDATE ON threat_mirror BEGIN SELECT RAISE(ABORT, 'disk full'); END;");
    let e = r.call("threat.set", json!({"on": false}));
    eprintln!("off={e} n={}", r.wfp.count());
    let r = r.restart();
    eprintln!("after restart on={} n={}", r.status()["on"], r.wfp.count());
    assert!(
        !e["error"].is_null() || r.wfp.count() == 0,
        "껐다고 했는데 재시작하면 다시 막는다"
    );
    r.end();
}

#[test]
fn hits_never_recorded_after_corrupt_file_recovers() {
    let d = bdir("17");
    std::fs::write(d.join("t.db"), vec![b'x'; 4096]).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    let ours: svc::blocked::OurFilters = Arc::new(std::sync::RwLock::new([1u64].into()));
    let d2 = d.clone();
    let h = std::thread::spawn(move || {
        svc::blocked::run(
            rx,
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
            ours,
            Default::default(),
            Box::new(|| {
                Box::new(|_| {
                    Ok(Some(policy::FilterInfo {
                        name: "StoryFirewall threat: 차단 목록 45.* #1 (나감)".into(),
                        ours: true,
                        ..Default::default()
                    }))
                })
            }),
            d2.join("g.db").display().to_string(),
            Some(d2.join("t.db")),
            |s| eprintln!("log {s}"),
        )
    });
    std::thread::sleep(Duration::from_millis(500));
    std::fs::rename(d.join("t.db"), d.join("t.db.bad")).unwrap(); // 엔진의 set_aside
    drop(threat::Book::open(rusqlite::Connection::open(d.join("t.db")).unwrap()).unwrap());
    tx.send(drop_at(now(), 1, "45.1.1.1", "a.exe", 1, false))
        .unwrap();
    drop(tx);
    h.join().unwrap();
    assert_eq!(hits_of(&d).len(), 1);
}

#[test]
fn long_prefix_path() {
    assert!(svc::threat::spared(r"\\?\C:\Windows\System32\svchost.exe"));
}

#[test]
fn wrong_release_never_heals() {
    let r = Rig::new("b21");
    r.call("threat.set", json!({"apps": true}));
    for p in [r"D:\t\a.exe", r"D:\t\b.exe", r"D:\t\c.exe"] {
        r.signed(&[(p, "nosignature")]);
    }
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    renum(&wfp, 2);
    let r = Rig::start(dir, wfp, wall);
    let e = r.call(
        "threat.release",
        json!({"kind":"app","value": r"D:\t\a.exe"}),
    );
    for _ in 0..10 {
        r.wall.fetch_add(301, Ordering::SeqCst);
        r.due();
    }
    let st = r.status();
    let said: Vec<String> = st["apps"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["blocked"] == true)
        .map(|x| x["value"].to_string())
        .collect();
    eprintln!(
        "release={e} said={said:?} real={:?} err={}",
        r.wfp.apps(),
        st["error"]
    );
    let off = r.call("threat.set", json!({"apps": false}));
    eprintln!("off={} left={}", off["error"], r.wfp.count());
    assert!(!r.wfp.apps().contains(&r"d:\t\a.exe".to_string()));
    r.end();
}

#[test]
fn locked_threat_db_stalls_engine() {
    let r = Rig::new("b27");
    r.status();
    let c = rusqlite::Connection::open(r.dir.join("threat.db")).unwrap();
    c.execute_batch("BEGIN IMMEDIATE").unwrap();
    let t = std::time::Instant::now();
    r.signed(&[
        (r"D:\1.exe", "nosignature"),
        (r"D:\2.exe", "nosignature"),
        (r"D:\3.exe", "nosignature"),
    ]);
    r.status();
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "잠긴 파일을 오래 기다렸다: {:?}",
        t.elapsed()
    );
    r.end();
}
#[test]
fn paths_that_slip() {
    let r = Rig::new("b28");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[
        (r"\\nas\share\evil.exe", "nosignature"),
        (r"\Device\HarddiskVolume9\evil.exe", "nosignature"),
        (r"\\?\C:\Windows\System32\x.exe", "nosignature"),
    ]);
    let st = r.status();
    assert_eq!(
        st["apps"]["elsewhere"],
        json!(2),
        "막지 못하는 것은 수라도 알린다"
    );
    assert!(r.wfp.apps().is_empty());
    r.end();
}

/// 파일에 못 쓰는 동안 바꾼 것(끔·풂·새 프로그램)이, 파일이 살아난 뒤와 재시작 뒤에도 그대로다
#[test]
fn changes_made_while_the_file_is_unwritable_reach_the_file_later() {
    let r = on_six("later");
    r.call("threat.set", json!({"apps": true}));
    sql(
        &r,
        "threat.db",
        "CREATE TRIGGER x BEFORE INSERT ON releases BEGIN SELECT RAISE(ABORT,'disk full'); END;",
    );
    let e = r.call("threat.release", json!({"kind":"ip","value":"45.1.1.1"}));
    assert!(e["error"].is_null(), "{e}");
    assert!(!r.status()["broken"].is_null());
    r.signed(&[(EVIL, "nosignature")]);
    sql(&r, "threat.db", "DROP TRIGGER x");
    r.wall.fetch_add(61, Ordering::SeqCst);
    r.due();
    assert!(r.status()["broken"].is_null());
    let r = r.restart();
    r.wall.fetch_add(301, Ordering::SeqCst);
    r.due();
    assert!(!r.wfp.blocks("45.1.1.1", Direction::Out) && r.wfp.blocks("45.1.1.2", Direction::Out));
    assert_eq!(r.wfp.apps(), [EVIL.to_lowercase()]);
    r.end();
}

// 3차 검수가 찾은 결함의 재현 시험
const FULL: &str = "BEGIN SELECT RAISE(ABORT,'disk full'); END;";
fn step(r: &Rig, s: i64) {
    r.wall.fetch_add(s, Ordering::SeqCst);
    r.due();
}

/// ahead=true 사본이 남은 채 파일이 살아나고, 정책 DB 는 못 쓰는 동안 끄기 → 성공 → 재시작
#[test]
fn ahead_mirror_revives_what_was_turned_off() {
    let r = on_six("r3a");
    sql(
        &r,
        "threat.db",
        &format!("CREATE TRIGGER x BEFORE INSERT ON releases {FULL}"),
    );
    assert!(r.call("threat.release", json!({"kind":"ip","value":"45.1.1.1"}))["error"].is_null());
    assert!(!r.status()["broken"].is_null());
    sql(
        &r,
        "engine.db",
        &format!("CREATE TRIGGER t BEFORE UPDATE ON threat_mirror {FULL}"),
    );
    sql(&r, "threat.db", "DROP TRIGGER x");
    step(&r, 61);
    assert!(r.status()["broken"].is_null());
    let e = r.call("threat.set", json!({"on": false}));
    eprintln!("off={e} n={}", r.wfp.count());
    assert_eq!(r.wfp.count(), 0);
    let r = r.restart();
    eprintln!("재시작 뒤 on={} n={}", r.status()["on"], r.wfp.count());
    assert!(
        !e["error"].is_null() || r.wfp.count() == 0,
        "껐다고 했는데 재시작하면 다시 켜진다"
    );
    r.end();
}
/// 시작 때 파일을 못 열었고 정책 DB 도 못 쓰는 동안 끔 → 둘 다 살아남(재시작 없음)
#[test]
fn open_failed_then_both_recover_reverts_without_restart() {
    let r = on_six("r3b");
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    let (db, keep) = (dir.join("threat.db"), dir.join("keep.db"));
    std::fs::rename(&db, &keep).unwrap();
    std::fs::create_dir(&db).unwrap();
    let r = Rig::start(dir, wfp, wall);
    r.status();
    sql(
        &r,
        "engine.db",
        &format!("CREATE TRIGGER t BEFORE UPDATE ON threat_mirror {FULL}"),
    );
    let e = r.call("threat.set", json!({"on": false}));
    eprintln!("off={e} n={}", r.wfp.count());
    std::fs::remove_dir(&db).unwrap();
    std::fs::rename(&keep, &db).unwrap();
    sql(&r, "engine.db", "DROP TRIGGER t");
    step(&r, 61);
    eprintln!(
        "다시 시작하지 않고 61초 뒤 on={} n={}",
        r.status()["on"],
        r.wfp.count()
    );
    assert_eq!(
        r.wfp.count(),
        0,
        "서비스를 다시 시작하지도 않았는데 도로 켜졌다"
    );
    r.end();
}
/// 메모리로 도는 동안 받은 새 목록이 파일로 옮겨지지 않는다
#[test]
fn list_received_in_memory_is_lost_on_recovery() {
    let r = on_six("r3c");
    sql(
        &r,
        "threat.db",
        &format!("CREATE TRIGGER x BEFORE INSERT ON releases {FULL}"),
    );
    r.call("threat.release", json!({"kind":"ip","value":"45.1.1.6"}));
    assert!(!r.status()["broken"].is_null());
    r.got("cins", "45.1.1.1\n45.1.1.2\n45.1.1.3\n45.7.7.7\n");
    assert!(r.wfp.blocks("45.7.7.7", Direction::Out) && !r.wfp.blocks("45.1.1.5", Direction::Out));
    sql(&r, "threat.db", "DROP TRIGGER x");
    step(&r, 61);
    let st = r.status();
    let jobs = r.due().len();
    eprintln!(
        "broken={} 새 주소 막힘={} 빠진 주소 막힘={} cins={}",
        st["broken"],
        r.wfp.blocks("45.7.7.7", Direction::Out),
        r.wfp.blocks("45.1.1.5", Direction::Out),
        feed(&st, "cins")
    );
    eprintln!(
        "jobs={jobs} (cins 다시 받기 예정 {})",
        feed(&st, "cins")["next_try"].as_i64().unwrap() - r.wall.load(Ordering::SeqCst)
    );
    assert!(
        r.wfp.blocks("45.7.7.7", Direction::Out),
        "이미 막던 새 목록의 주소가 풀렸다"
    );
    r.end();
}
/// 같은 일이 재시작을 거쳐도
#[test]
fn list_received_in_memory_is_lost_on_restart() {
    let r = on_six("r3c2");
    sql(
        &r,
        "threat.db",
        &format!("CREATE TRIGGER x BEFORE INSERT ON releases {FULL}"),
    );
    r.call("threat.release", json!({"kind":"ip","value":"45.1.1.6"}));
    r.got("cins", "45.1.1.1\n45.7.7.7\n");
    assert!(r.wfp.blocks("45.7.7.7", Direction::Out));
    sql(&r, "threat.db", "DROP TRIGGER x");
    let r = r.restart();
    r.status();
    eprintln!(
        "재시작 뒤 새 주소={} 빠진 주소={}",
        r.wfp.blocks("45.7.7.7", Direction::Out),
        r.wfp.blocks("45.1.1.5", Direction::Out)
    );
    assert!(
        r.wfp.blocks("45.7.7.7", Direction::Out),
        "재시작하니 옛 목록으로 돌아갔다"
    );
    r.end();
}
/// 잠깐 잠긴 순간에 받은 목록은 버려지고 하루를 기다린다
#[test]
fn short_lock_drops_a_received_list_for_a_day() {
    let r = Rig::new("r3d");
    r.call("threat.set", json!({"on": true}));
    let c = rusqlite::Connection::open(r.dir.join("threat.db")).unwrap();
    c.execute_batch("BEGIN IMMEDIATE").unwrap();
    r.got("cins", SIX);
    c.execute_batch("ROLLBACK").unwrap();
    let st = r.status();
    eprintln!("cins={}", feed(&st, "cins"));
    step(&r, 6 * 3600);
    let again = r.due().iter().any(|j| j.id == "cins");
    eprintln!(
        "6시간 뒤 다시 받나={again} 막나={}",
        r.wfp.blocks("45.1.1.1", Direction::Out)
    );
    assert!(again || r.wfp.blocks("45.1.1.1", Direction::Out));
    r.end();
}
/// 도는 중 파일이 깨짐: 끌 수 있는가, 스스로 회복하는가
#[test]
fn file_corrupted_while_running() {
    let r = on_six("r3e");
    let c = rusqlite::Connection::open(r.dir.join("threat.db")).unwrap();
    let _: i64 = c
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |x| x.get(0))
        .unwrap();
    drop(c);
    let p = r.dir.join("threat.db");
    let n = std::fs::metadata(&p).unwrap().len() as usize;
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&p)
        .unwrap()
        .write_all(&vec![b'x'; n])
        .unwrap();
    // 엔진 연결의 캐시를 비우게 WAL 도 어긋내지 않고 그대로 둔다
    let e = r.call("threat.set", json!({"on": false}));
    eprintln!("off={e} n={}", r.wfp.count());
    for _ in 0..5 {
        step(&r, 301);
    }
    let e2 = r.call("threat.set", json!({"on": false}));
    eprintln!(
        "25분 뒤 off={e2} n={} status={}",
        r.wfp.count(),
        r.raw("threat.status", json!({}))["error"]
    );
    assert_eq!(r.wfp.count(), 0, "서비스를 다시 시작하기 전에는 끌 수 없다");
    r.end();
}
/// 되살리기가 실패한 동안 그 주소를 막는다고 말하는가
#[test]
fn item_says_blocked_when_its_filter_is_gone() {
    let r = on_six("r3f");
    r.got("ipsum3", "46.1.1.1\n");
    HitLog::open(rusqlite::Connection::open(r.dir.join("threat.db")).unwrap())
        .unwrap()
        .add(
            &[(
                HitKey {
                    kind: "ip",
                    value: "45.1.1.1".into(),
                    app: "a".into(),
                    dir: "out",
                },
                (1, T0, T0, 443u16),
            )]
            .into_iter()
            .collect(),
        )
        .unwrap();
    {
        let mut g = r.wfp.w.lock().unwrap();
        let ids: Vec<u64> = g
            .filters
            .iter()
            .filter(|x| x.1.name.contains(" 45."))
            .map(|x| *x.0)
            .collect();
        for i in ids {
            g.external_delete(i);
        }
    }
    r.wfp.fail.store(true, Ordering::SeqCst);
    step(&r, 301);
    let st = r.status();
    eprintln!(
        "filters={} err={} item.blocked={} 실제={}",
        st["filters"],
        st["error"],
        st["items"][0]["blocked"],
        r.wfp.blocks("45.1.1.1", Direction::Out)
    );
    assert_eq!(
        st["items"][0]["blocked"],
        json!(r.wfp.blocks("45.1.1.1", Direction::Out))
    );
    r.end();
}
/// 재시작 때 적용이 실패: 실제로는 막고 있는데
#[test]
fn item_says_not_blocked_after_restart_with_failure() {
    let r = on_six("r3g");
    HitLog::open(rusqlite::Connection::open(r.dir.join("threat.db")).unwrap())
        .unwrap()
        .add(
            &[(
                HitKey {
                    kind: "ip",
                    value: "45.1.1.1".into(),
                    app: "a".into(),
                    dir: "out",
                },
                (1, T0, T0, 443u16),
            )]
            .into_iter()
            .collect(),
        )
        .unwrap();
    r.got("ipsum3", "46.1.1.1\n");
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    {
        let mut g = wfp.w.lock().unwrap();
        let id = *g
            .filters
            .iter()
            .find(|x| x.1.name.contains(" 46."))
            .unwrap()
            .0;
        g.external_delete(id);
    }
    wfp.fail.store(true, Ordering::SeqCst);
    let r = Rig::start(dir, wfp, wall);
    let st = r.status();
    eprintln!(
        "filters={} err={} item.blocked={} 실제={}",
        st["filters"],
        st["error"],
        st["items"][0]["blocked"],
        r.wfp.blocks("45.1.1.1", Direction::Out)
    );
    assert_eq!(
        st["items"][0]["blocked"],
        json!(r.wfp.blocks("45.1.1.1", Direction::Out))
    );
    r.end();
}
/// 기억 상한 5000: 오래전에 실행해 막던 것이 밀려나 풀리는가
#[test]
fn old_blocked_program_forgotten_by_newer_ones() {
    let r = Rig::new("r3h");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[(EVIL, "nosignature")]);
    r.wall.fetch_add(10, Ordering::SeqCst);
    r.status();
    let many: Vec<String> = (0..threat::store::MAX_APPS)
        .map(|i| format!(r"D:\f\{i}.exe"))
        .collect();
    let rows: Vec<(&str, &str)> = many.iter().map(|p| (p.as_str(), "nosignature")).collect();
    let t = std::time::Instant::now();
    r.signed(&rows);
    eprintln!("batch {:?}", t.elapsed());
    assert!(r.wfp.apps().contains(&EVIL.to_lowercase()));
    step(&r, 301);
    eprintln!("evil 막힘={}", r.wfp.apps().contains(&EVIL.to_lowercase()));
    assert!(
        r.wfp.apps().contains(&EVIL.to_lowercase()),
        "먼저 막던 것이 새것 때문에 풀렸다"
    );
    r.end();
}
/// 메모리로 도는 동안 막은 프로그램이 재시작 뒤 풀리는가
#[test]
fn program_blocked_in_memory_is_released_by_restart() {
    let r = Rig::new("r3i");
    r.call("threat.set", json!({"apps": true}));
    sql(
        &r,
        "threat.db",
        &format!("CREATE TRIGGER x BEFORE INSERT ON apps {FULL}"),
    );
    r.signed(&[(EVIL, "nosignature")]);
    assert_eq!(r.wfp.apps(), [EVIL.to_lowercase()]);
    sql(&r, "threat.db", "DROP TRIGGER x");
    let r = r.restart();
    r.status();
    eprintln!(
        "재시작 뒤 apps={:?} status={}",
        r.wfp.apps(),
        r.status()["apps"]
    );
    assert_eq!(r.wfp.apps(), [EVIL.to_lowercase()]);
    r.end();
}
/// 잠긴 프로그램 하나 때문에 하나씩 넣는 길: 전체 열거 횟수
#[test]
fn one_locked_program_makes_a_thousand_enumerations() {
    let r = Rig::new("r3j");
    let many: Vec<String> = (0..900).map(|i| format!(r"D:\f\{i}.exe")).collect();
    let mut rows: Vec<(&str, &str)> = many.iter().map(|p| (p.as_str(), "nosignature")).collect();
    rows.push((r"D:\locked.exe", "nosignature"));
    r.signed(&rows);
    r.wfp.keys_calls.store(0, Ordering::SeqCst);
    let t = std::time::Instant::now();
    r.call("threat.set", json!({"apps": true}));
    let n = r.wfp.keys_calls.load(Ordering::SeqCst);
    eprintln!("list_keys {n}번, {:?}, 필터 {}", t.elapsed(), r.wfp.count());
    assert!(n < 20, "켜기 한 번에 전체 열거 {n}번");
    r.end();
}
/// 잠긴 파일을 다시 열 때 엔진이 멈추는 시간
#[test]
fn reopen_of_locked_file_stalls_engine() {
    let r = on_six("r3k");
    let c = rusqlite::Connection::open(r.dir.join("threat.db")).unwrap();
    c.execute_batch("BEGIN IMMEDIATE").unwrap();
    let t = std::time::Instant::now();
    r.call("threat.release", json!({"kind":"ip","value":"45.1.1.1"}));
    eprintln!("풀기 {:?}", t.elapsed());
    r.wall.fetch_add(61, Ordering::SeqCst);
    r.status();
    let t = std::time::Instant::now();
    r.due();
    let d = t.elapsed();
    eprintln!("due {d:?} broken={}", r.status()["broken"]);
    assert!(d < Duration::from_secs(2), "엔진이 {d:?} 멈췄다");
    r.end();
}
/// 다른 프로세스가 WAL 파일을 독점(locking_mode=EXCLUSIVE)
#[test]
fn reopen_of_exclusively_locked_file() {
    let r = on_six("r3l");
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    let c = rusqlite::Connection::open(dir.join("threat.db")).unwrap();
    c.execute_batch(
        "PRAGMA locking_mode=EXCLUSIVE; BEGIN IMMEDIATE; UPDATE meta SET value=value; COMMIT;",
    )
    .unwrap();
    let t = std::time::Instant::now();
    let rt = Runtime::start(
        Box::new(P {
            wall: wall.clone(),
            wfp: wfp.clone(),
            dir: dir.clone(),
            step: usize::MAX,
        }),
        "t",
    );
    let (tx, rx) = mpsc::channel();
    rt.tx.send(Command::ThreatDue(tx)).unwrap();
    let ok = rx.recv_timeout(Duration::from_secs(200)).is_ok();
    let d = t.elapsed();
    eprintln!("엔진이 첫 명령에 답하기까지 {d:?} ok={ok}");
    drop(c);
    rt.shutdown();
    assert!(d < Duration::from_secs(5), "엔진이 {d:?} 멈췄다");
}
/// engine.db 잠김
#[test]
fn locked_engine_db_stall() {
    let r = on_six("r3m");
    let c = rusqlite::Connection::open(r.dir.join("engine.db")).unwrap();
    c.execute_batch("BEGIN IMMEDIATE").unwrap();
    let t = std::time::Instant::now();
    let e = r.call("threat.release", json!({"kind":"ip","value":"45.1.1.1"}));
    let d = t.elapsed();
    eprintln!("풀기 {d:?} {e}");
    c.execute_batch("ROLLBACK").unwrap();
    assert!(d < Duration::from_secs(2), "엔진이 {d:?} 멈췄다");
    r.end();
}
/// 이름을 못 읽은 필터의 옛 줄이, 번호를 물려받은 다른 필터의 이름을 얻는가
#[test]
fn unnamed_old_rows_take_the_new_filters_name() {
    let d = bdir("r3n");
    run_blocked(
        &d,
        vec![],
        vec![drop_at(now() - 100, 7, "1.2.3.4", "old.exe", 1, false)],
    );
    run_blocked(
        &d,
        vec![(7, "차단 목록 45.* #1 (나감)")],
        vec![drop_at(now() - 10, 7, "45.1.1.1", "new.exe", 2, false)],
    );
    let s = graph::store::Store::open(d.join("g.db").to_str().unwrap()).unwrap();
    let (rows, fs) = s.blocked_log_load(0).unwrap();
    for r in &rows {
        eprintln!(
            "{} {} -> {:?}",
            r.app,
            r.filter_id,
            fs.iter().find(|f| f.0 == r.filter_id).map(|f| &f.1.name)
        );
    }
    let old = rows.iter().find(|r| r.app == "old.exe").unwrap();
    assert!(
        !fs.iter().any(|f| f.0 == old.filter_id),
        "옛 줄이 다른 필터 이름으로 보인다"
    );
}
/// 번호 옮기기 정상 경로 확인 + 두 번 연속
#[test]
fn moves_twice_keep_names() {
    let d = bdir("r3o");
    let (a, b, c) = (
        "차단 목록 · 서명 없는 프로그램: c:\\a.exe",
        "차단 목록 · 서명 없는 프로그램: c:\\b.exe",
        "내 정책",
    );
    for (i, n) in [a, b, c].into_iter().enumerate() {
        run_blocked(
            &d,
            vec![(7, n)],
            vec![drop_at(
                now() - 100 + i as i64 * 10,
                7,
                "1.2.3.4",
                n,
                1,
                false,
            )],
        );
    }
    let s = graph::store::Store::open(d.join("g.db").to_str().unwrap()).unwrap();
    let (rows, fs) = s.blocked_log_load(0).unwrap();
    assert_eq!(rows.len(), 3);
    for r in &rows {
        let f = fs.iter().find(|f| f.0 == r.filter_id).unwrap();
        assert!(f.1.name.ends_with(&r.app), "{} {}", f.1.name, r.app);
    }
}
/// 이미 막던 잠긴 프로그램이, 기록을 못 쓰는 동안 풀리는가
#[test]
fn locked_blocked_program_released_when_record_missing() {
    let r = Rig::new("r3p");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[(EVIL, "nosignature"), (r"D:\t\b.exe", "nosignature")]);
    sql(&r, "engine.db", "DELETE FROM threat_filters");
    r.wfp.locked_too.lock().unwrap().push(EVIL.to_lowercase());
    step(&r, 301);
    eprintln!(
        "apps={:?} err={}",
        r.wfp.apps(),
        r.status()["apps"]["error"]
    );
    assert!(
        r.wfp.apps().contains(&EVIL.to_lowercase()),
        "막던 프로그램이 풀렸다"
    );
    r.end();
}

// 4차 검수가 찾은 결함의 재현 시험
fn r4_hit(r: &Rig, ip: &str) {
    HitLog::open(rusqlite::Connection::open(r.dir.join("threat.db")).unwrap())
        .unwrap()
        .add(
            &[(
                HitKey {
                    kind: "ip",
                    value: ip.into(),
                    app: "a".into(),
                    dir: "out",
                },
                (1, T0, T0, 443u16),
            )]
            .into_iter()
            .collect(),
        )
        .unwrap();
}
fn r4_rm(dir: &std::path::Path) {
    for s in ["threat.db", "threat.db-wal", "threat.db-shm"] {
        let _ = std::fs::remove_file(dir.join(s));
    }
}
/// 끄는 순간 정책 DB 가 잠깐(0.25초 넘게) 잠김 → 성공 → 5분 안에 목록 파일을 잃음
#[test]
fn off_ok_with_stale_mirror_then_file_lost() {
    let r = on_six("r4a");
    let c = rusqlite::Connection::open(r.dir.join("engine.db")).unwrap();
    c.execute_batch("BEGIN IMMEDIATE").unwrap();
    let e = r.call("threat.set", json!({"on": false}));
    c.execute_batch("ROLLBACK").unwrap();
    let n0 = r.wfp.count();
    eprintln!("off={e} n={n0}");
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    r4_rm(&dir);
    let r = Rig::start(dir, wfp, wall);
    eprintln!(
        "파일을 잃고 재시작: on={} n={}",
        r.status()["on"],
        r.wfp.count()
    );
    assert!(
        !e["error"].is_null() || r.wfp.count() == 0,
        "껐다고 했는데 다시 막는다"
    );
}
/// 같은 원인: 새로 받은 목록의 사본만 못 적음 → 파일을 잃음 → 막던 주소가 풀림
#[test]
fn received_with_stale_mirror_then_file_lost() {
    let r = Rig::new("r4a2");
    r.call("threat.set", json!({"on": true}));
    sql(
        &r,
        "engine.db",
        &format!("CREATE TRIGGER t BEFORE UPDATE ON threat_mirror {FULL}"),
    );
    r.got("cins", SIX);
    assert!(r.wfp.blocks("45.1.1.1", Direction::Out));
    sql(&r, "engine.db", "DROP TRIGGER t");
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    r4_rm(&dir);
    let r = Rig::start(dir, wfp, wall);
    eprintln!(
        "on={} err={} n={}",
        r.status()["on"],
        r.status()["error"],
        r.wfp.count()
    );
    assert!(
        r.wfp.blocks("45.1.1.1", Direction::Out),
        "막던 주소가 풀렸다"
    );
}
fn r4_page(table: &str, tag: &str) {
    let r = on_six(tag);
    r4_hit(&r, "45.1.1.1");
    r.call("threat.release", json!({"kind":"ip","value":"45.1.1.6"}));
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    let p = dir.join("threat.db");
    let (root, size): (u64, u64) = {
        let c = rusqlite::Connection::open(&p).unwrap();
        let _: i64 = c
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |x| x.get(0))
            .unwrap();
        (
            c.query_row(
                "SELECT rootpage FROM sqlite_master WHERE name=?1",
                [table],
                |x| x.get::<_, i64>(0),
            )
            .unwrap() as u64,
            c.query_row("PRAGMA page_size", [], |x| x.get::<_, i64>(0))
                .unwrap() as u64,
        )
    };
    {
        use std::io::{Seek, Write};
        let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.seek(std::io::SeekFrom::Start((root - 1) * size)).unwrap();
        f.write_all(&vec![b'x'; size as usize]).unwrap();
    }
    let r = Rig::start(dir, wfp, wall);
    for _ in 0..6 {
        step_nostatus(&r, 301);
    }
    let st = r.raw("threat.status", json!({}));
    let rel = r.call("threat.release", json!({"kind":"ip","value":"45.1.1.2"}));
    r.got(
        "cins",
        "45.1.1.1\n45.1.1.2\n45.1.1.3\n45.1.1.4\n45.1.1.5\n45.1.1.7\n",
    );
    eprintln!(
        "[{table}] 30분 뒤 status.error={} release={rel} 새 목록 반영={} .2 막힘={} bad파일={}",
        st["error"],
        r.wfp.blocks("45.1.1.7", Direction::Out),
        r.wfp.blocks("45.1.1.2", Direction::Out),
        r.dir.join("threat.db.bad").exists()
    );
    assert!(st["error"].is_null(), "[{table}] 화면이 영영 열리지 않는다");
    assert!(rel["error"].is_null(), "[{table}] 풀 수 없다");
}
fn step_nostatus(r: &Rig, s: i64) {
    r.wall.fetch_add(s, Ordering::SeqCst);
    r.raw("threat.status", json!({}));
    let (tx, rx) = mpsc::channel();
    r.rt.tx.send(Command::ThreatDue(tx)).unwrap();
    rx.recv_timeout(Duration::from_secs(20)).unwrap();
}
#[test]
fn page_releases() {
    r4_page("releases", "r4b1");
}
#[test]
fn page_apps() {
    r4_page("apps", "r4b2");
}
#[test]
fn page_hits() {
    r4_page("hits", "r4b3");
}

/// 시계가 뒤로 간 뒤, 파일에 못 쓰는 동안 받은 새 목록
#[test]
fn clock_back_new_list_reverts() {
    let r = on_six("r4c");
    r.wall.fetch_sub(3 * 86_400, Ordering::SeqCst);
    r.status();
    sql(
        &r,
        "threat.db",
        &format!("CREATE TRIGGER x BEFORE UPDATE ON feeds {FULL}"),
    );
    r.got(
        "cins",
        "45.1.1.1\n45.1.1.2\n45.1.1.3\n45.1.1.4\n45.1.1.5\n45.1.1.7\n",
    );
    assert!(r.wfp.blocks("45.1.1.7", Direction::Out) && !r.wfp.blocks("45.1.1.6", Direction::Out));
    sql(&r, "threat.db", "DROP TRIGGER x");
    step(&r, 61);
    let due: Vec<_> = r.due().iter().map(|j| j.id).collect();
    eprintln!(
        "broken={} .6={} .7={} due={due:?}",
        r.status()["broken"],
        r.wfp.blocks("45.1.1.6", Direction::Out),
        r.wfp.blocks("45.1.1.7", Direction::Out)
    );
    assert!(
        r.wfp.blocks("45.1.1.7", Direction::Out),
        "새 목록이 옛것으로 돌아갔다"
    );
    r.end();
}
/// 나가는 필터만 지워지고 되살리기 실패
#[test]
fn one_direction_gone_still_says_blocked() {
    let r = on_six("r4d");
    r4_hit(&r, "45.1.1.1");
    {
        let mut g = r.wfp.w.lock().unwrap();
        let ids: Vec<u64> = g
            .filters
            .iter()
            .filter(|x| x.1.direction == Direction::Out)
            .map(|x| *x.0)
            .collect();
        for i in ids {
            g.external_delete(i);
        }
    }
    r.wfp.fail.store(true, Ordering::SeqCst);
    step(&r, 301);
    let st = r.status();
    eprintln!(
        "err={} item={} 실제 나감={} 들어옴={}",
        st["error"],
        st["items"][0]["blocked"],
        r.wfp.blocks("45.1.1.1", Direction::Out),
        r.wfp.blocks("45.1.1.1", Direction::In)
    );
    assert_eq!(
        st["items"][0]["blocked"],
        json!(r.wfp.blocks("45.1.1.1", Direction::Out))
    );
}
/// 시계가 미래였다가 돌아온 PC(판 번호가 지금보다 큼)
#[test]
fn clock_back_off_is_undone() {
    let r = on_six("r4e");
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    {
        let c = rusqlite::Connection::open(dir.join("threat.db")).unwrap();
        c.execute_batch("UPDATE meta SET value='9000000000000' WHERE key='rev'")
            .unwrap();
    }
    let r = Rig::start(dir, wfp, wall);
    r.status();
    sql(
        &r,
        "engine.db",
        &format!("CREATE TRIGGER t BEFORE UPDATE ON threat_mirror {FULL}"),
    );
    for ip in ["45.1.1.1", "45.1.1.2"] {
        // 적용·저장은 됐고 예비 사본만 못 적었다고 말한다
        let e = r.call("threat.release", json!({"kind":"ip","value":ip}));
        assert!(e["error"].to_string().contains("예비 사본"), "{e}");
    }
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    let (db, keep) = (dir.join("threat.db"), dir.join("keep.db"));
    std::fs::rename(&db, &keep).unwrap();
    std::fs::create_dir(&db).unwrap();
    let r = Rig::start(dir, wfp, wall);
    eprintln!(
        "파일을 못 연 채 시작: 푼 45.1.1.1 막힘={}",
        r.wfp.blocks("45.1.1.1", Direction::Out)
    );
    sql(&r, "engine.db", "DROP TRIGGER t");
    let e = r.call("threat.set", json!({"on": false}));
    eprintln!("off={e} n={}", r.wfp.count());
    std::fs::remove_dir(&db).unwrap();
    std::fs::rename(&keep, &db).unwrap();
    step(&r, 61);
    eprintln!("61초 뒤 on={} n={}", r.status()["on"], r.wfp.count());
    assert!(
        !e["error"].is_null() || r.wfp.count() == 0,
        "껐는데 도로 켜졌다"
    );
}
/// 파일에 못 쓰는 동안 서명된 것으로 바뀐 프로그램
#[test]
fn signed_while_broken_blocked_again() {
    let r = Rig::new("r4f");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[(EVIL, "nosignature")]);
    sql(
        &r,
        "threat.db",
        &format!("CREATE TRIGGER x BEFORE DELETE ON apps {FULL}"),
    );
    r.signed(&[(EVIL, "valid")]);
    assert!(r.wfp.apps().is_empty());
    let r = r.restart();
    r.status();
    eprintln!("재시작 뒤 {:?}", r.wfp.apps());
    assert!(r.wfp.apps().is_empty(), "서명된 프로그램을 다시 막는다");
}
/// 프로그램만 켰는데 WFP 못 연 채 두 기록을 잃음
#[test]
fn apps_only_no_wfp_turns_list_on() {
    let r = Rig::new("r4g");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[(EVIL, "nosignature")]);
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    // 멈출 때 사본을 다시 적으므로 멈춘 뒤에 지운다
    forget_mirror(&dir);
    r4_rm(&dir);
    wfp.gone.store(true, Ordering::SeqCst);
    let r = Rig::start(dir, wfp, wall);
    let st = r.status();
    eprintln!(
        "on={} apps={} due={}",
        st["on"],
        st["apps"]["on"],
        r.due().len()
    );
    assert_eq!(st["on"], json!(false));
}
/// 정책 DB 잠김 + 차단 목록 필터가 밖에서 지워짐
#[test]
fn engine_db_locked_event_stall() {
    let r = on_six("r4h");
    r.wfp
        .w
        .lock()
        .unwrap()
        .filters
        .retain(|_, s| s.direction == Direction::In);
    let c = rusqlite::Connection::open(r.dir.join("engine.db")).unwrap();
    c.execute_batch("BEGIN IMMEDIATE").unwrap();
    r.wall.fetch_add(301, Ordering::SeqCst);
    r.status();
    let t = std::time::Instant::now();
    r.due();
    let d = t.elapsed();
    c.execute_batch("ROLLBACK").unwrap();
    eprintln!("대조 한 번 {d:?}");
    assert!(d < Duration::from_secs(2), "엔진이 {d:?} 멈췄다");
}
/// 둘 다 잃어 Hold: 실제로 막고 있는데 막힘 여부는?
#[test]
fn hold_says_not_blocked() {
    let r = on_six("r4i");
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    // 멈출 때 사본을 다시 적으므로 멈춘 뒤에 지운다
    forget_mirror(&dir);
    r4_rm(&dir);
    let r = Rig::start(dir, wfp, wall);
    r4_hit(&r, "45.1.1.1");
    let st = r.status();
    eprintln!(
        "err={} filters={} items={} 실제={}",
        st["error"],
        st["filters"],
        st["items"],
        r.wfp.blocks("45.1.1.1", Direction::Out)
    );
    assert_eq!(
        st["items"][0]["blocked"],
        json!(r.wfp.blocks("45.1.1.1", Direction::Out))
    );
}

fn r4_run(
    dir: &std::path::Path,
    mut names: impl FnMut(u64) -> Option<String> + Send + 'static,
    drops: Vec<svc::blocked::Drop>,
) {
    r4_run_or(dir, move |id| Ok(names(id)), drops)
}
/// 이름을 물을 수 없는 경우(오류)까지
fn r4_run_or(
    dir: &std::path::Path,
    mut names: impl FnMut(u64) -> Result<Option<String>, String> + Send + 'static,
    drops: Vec<svc::blocked::Drop>,
) {
    let (tx, rx) = std::sync::mpsc::sync_channel(8192);
    let ours: svc::blocked::OurFilters = Arc::new(std::sync::RwLock::new((0..100).collect()));
    for d in drops {
        tx.send(d).unwrap();
    }
    drop(tx);
    svc::blocked::run(
        rx,
        Default::default(),
        ours,
        Default::default(),
        Box::new(move || {
            Box::new(move |id| {
                Ok(names(id)?.map(|n| policy::FilterInfo {
                    name: n,
                    ours: true,
                    ..Default::default()
                }))
            })
        }),
        dir.join("g.db").display().to_string(),
        Some(dir.join("t.db")),
        |s| eprintln!("log {s}"),
    );
}
fn r4_app(p: &str) -> String {
    format!("StoryFirewall threat: 차단 목록 · 서명 없는 프로그램: {p}")
}
/// 서비스가 도는 중 번호가 다시 매겨짐
#[test]
fn live_renumber_blames_wrong_program() {
    let d = bdir("r4j");
    let t0 = now();
    // WFP: 처음에는 7=a, BFE 재시작 뒤 7=b. 이름을 다시 묻는가?
    let mut asked = 0;
    r4_run(
        &d,
        move |id| {
            assert_eq!(id, 7);
            asked += 1;
            eprintln!("이름 물음 {asked}번째");
            Some(r4_app(if asked == 1 { r"c:\a.exe" } else { r"c:\b.exe" }))
        },
        vec![
            drop_at(t0 - 100, 7, "1.2.3.4", "a.exe", 1, false),
            drop_at(t0 - 10, 7, "1.2.3.4", "b.exe", 2, false),
        ],
    );
    let h = hits_of(&d);
    eprintln!("{h:?}");
    assert!(
        h.iter().any(|x| x.1.ends_with("b.exe")),
        "b.exe 가 막혔는데 a.exe 로 적힘"
    );
}
/// 재부팅 뒤 옛 번호를 받은 필터가, 이름을 묻기 전에 지워짐
#[test]
fn deleted_before_asked_takes_old_name() {
    let d = bdir("r4k");
    r4_run(
        &d,
        |_| Some(r4_app(r"c:\a.exe")),
        vec![drop_at(now() - 1000, 7, "1.2.3.4", "a.exe", 1, false)],
    );
    r4_run(
        &d,
        |_| None,
        vec![drop_at(now() - 10, 7, "45.1.1.1", "chrome.exe", 2, false)],
    );
    let h = hits_of(&d);
    eprintln!("{h:?}");
    assert!(
        h.iter().all(|x| !(x.1.ends_with("a.exe") && x.2 == 2)),
        "chrome.exe 의 것이 a.exe 로 적힘"
    );
}
/// 이름 없는 옛 줄이 비켜 간 번호가, 고리에서 밀려난 뒤 다시 쓰이는가
#[test]
fn moved_number_reused() {
    let d = bdir("r4l");
    let t = now() - 90_000;
    r4_run(
        &d,
        |_| None,
        vec![drop_at(t, 7, "9.9.9.9", "old.exe", 1, false)],
    );
    let mut v = vec![drop_at(t + 10, 7, "1.2.3.4", "x.exe", 2, false)];
    for i in 0..3100 {
        v.push(drop_at(t + 20 + i * 2, 8, "1.2.3.4", "y.exe", 2, false));
    }
    r4_run(
        &d,
        |id| Some(r4_app(if id == 7 { r"c:\x.exe" } else { r"c:\y.exe" })),
        v,
    );
    r4_run(
        &d,
        |_| Some(r4_app(r"c:\z.exe")),
        vec![drop_at(now() - 10, 7, "1.2.3.4", "z.exe", 3, false)],
    );
    let s = graph::store::Store::open(d.join("g.db").to_str().unwrap()).unwrap();
    let (rows, fs) = s.blocked_log_load(0).unwrap();
    let nm = |app: &str| {
        let r = rows.iter().find(|r| r.app == app).unwrap();
        (
            r.filter_id,
            fs.iter()
                .find(|f| f.0 == r.filter_id)
                .map(|f| f.1.name.clone()),
        )
    };
    eprintln!(
        "old={:?} x={:?} z={:?}",
        nm("old.exe"),
        nm("x.exe"),
        nm("z.exe")
    );
    assert!(
        nm("old.exe").1.is_none(),
        "이름 없는 옛 줄이 다른 필터 이름을 얻음"
    );
}
/// 두 기록을 잃어 목록을 기다리는 동안: 프로그램 차단만 끄거나 프로그램 하나를 풀 수 있는가
#[test]
fn hold_blocks_app_off() {
    let r = on_six("r4m");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[(EVIL, "nosignature")]);
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    // 멈출 때 사본을 다시 적으므로 멈춘 뒤에 지운다
    forget_mirror(&dir);
    r4_rm(&dir);
    let r = Rig::start(dir, wfp, wall);
    r.status();
    let rel = r.call("threat.release", json!({"kind":"app","value":EVIL}));
    let off = r.call("threat.set", json!({"apps": false}));
    eprintln!("rel={rel}\noff={off} apps={:?}", r.wfp.apps());
    assert!(off["error"].is_null());
}

fn forget_mirror(dir: &std::path::Path) {
    rusqlite::Connection::open(dir.join("engine.db"))
        .unwrap()
        .execute("DELETE FROM threat_mirror", [])
        .unwrap();
}
// 5차 검수가 찾은 결함의 재현 시험
fn r5_hide(dir: &std::path::Path) {
    std::fs::rename(dir.join("threat.db"), dir.join("keep.db")).unwrap();
    std::fs::create_dir(dir.join("threat.db")).unwrap();
}
fn r5_show(dir: &std::path::Path) {
    std::fs::remove_dir(dir.join("threat.db")).unwrap();
    std::fs::rename(dir.join("keep.db"), dir.join("threat.db")).unwrap();
}
/// 끔(예비 사본만 실패) → 시작 때 파일을 못 엶 → 사용자는 아무것도 안 했고 목록만 저절로 받음 → 파일이 살아남
#[test]
fn auto_fetch_makes_stale_mirror_win() {
    let r = on_six("r5a");
    sql(
        &r,
        "engine.db",
        &format!("CREATE TRIGGER t BEFORE UPDATE ON threat_mirror {FULL}"),
    );
    let e = r.call("threat.set", json!({"on": false}));
    eprintln!("off={e} n={}", r.wfp.count());
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    r5_hide(&dir);
    let r = Rig::start(dir, wfp, wall);
    sql(&r, "engine.db", "DROP TRIGGER t");
    r.got("cins", SIX);
    r5_show(&r.dir);
    step(&r, 61);
    step(&r, 61);
    eprintln!(
        "파일이 돌아온 뒤 on={} n={}",
        r.status()["on"],
        r.wfp.count()
    );
    assert_eq!(r.status()["on"], json!(false), "껐는데 켜진 채로 굳었다");
}
/// 시작 때 파일을 못 엶 → 그동안 서명된 것으로 바뀜 → 파일이 살아남
#[test]
fn signed_while_unopenable() {
    let r = Rig::new("r5b");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[(EVIL, "nosignature")]);
    assert_eq!(r.wfp.apps().len(), 1);
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    r5_hide(&dir);
    let r = Rig::start(dir, wfp, wall);
    r.signed(&[(EVIL, "nosignature")]);
    r.signed(&[(EVIL, "valid")]);
    assert!(r.wfp.apps().is_empty());
    r5_show(&r.dir);
    step(&r, 61);
    eprintln!(
        "파일이 돌아온 뒤 {:?} broken={}",
        r.wfp.apps(),
        r.status()["broken"]
    );
    assert!(r.wfp.apps().is_empty(), "서명된 프로그램을 다시 막는다");
}
/// 서명 없는 프로그램이 실행될 때마다 사본 전체를 다시 쓰는가
#[test]
fn mirror_rewritten_on_every_run() {
    let r = on_six("r5c");
    r.signed(&[(EVIL, "nosignature")]);
    step(&r, 301);
    sql(&r, "engine.db", "CREATE TABLE n(x); CREATE TRIGGER c AFTER UPDATE ON threat_mirror WHEN NEW.key='applied' BEGIN INSERT INTO n VALUES(length(NEW.value)); END;");
    for _ in 0..10 {
        r.signed(&[(EVIL, "nosignature")]);
        step(&r, 301);
    }
    let c = rusqlite::Connection::open(r.dir.join("engine.db")).unwrap();
    let n: i64 = c
        .query_row("SELECT count(*) FROM n", [], |x| x.get(0))
        .unwrap();
    eprintln!("바뀐 상태 없이 주소 사본을 다시 쓴 횟수 {n}/10");
    assert_eq!(n, 0);
}
/// 기다리는 중 끄기·앱 끄기·앱 풀기·되돌아감, 재시작 뒤에도
#[test]
fn hold_off_and_app_off_stick() {
    let r = on_six("r5d");
    r.call("threat.set", json!({"apps": true}));
    r.signed(&[(EVIL, "nosignature")]);
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    // 멈출 때(close) 사본을 다시 적으므로 멈춘 뒤에 지워야 정말 기다리는 상태가 된다
    rusqlite::Connection::open(dir.join("engine.db"))
        .unwrap()
        .execute("DELETE FROM threat_mirror", [])
        .unwrap();
    r4_rm(&dir);
    let r = Rig::start(dir, wfp, wall);
    assert!(r.wfp.blocks("45.1.1.1", Direction::Out));
    assert!(!r.status()["error"].is_null(), "기다리는 상태가 아님");
    let a = r.call("threat.set", json!({"apps": false}));
    let ip = r.call("threat.release", json!({"kind":"ip","value":"45.1.1.1"}));
    let r = r.restart();
    let s = r.status();
    eprintln!(
        "a={a} ip={ip} apps={} on={} 필터={}",
        s["apps"]["on"],
        s["on"],
        r.wfp.count()
    );
    assert!(a["error"].is_null() && !ip["error"].is_null());
    assert_eq!(s["apps"]["on"], json!(false));
    assert!(r.wfp.apps().is_empty() && r.wfp.blocks("45.1.1.1", Direction::Out));
    let q = r.raw("threat.status", json!({"q": "45.1.1.1"}))["result"]["total"].clone();
    eprintln!("주소로 찾기 {q}");
    let off = r.call("threat.set", json!({"on": false}));
    assert!(off["error"].is_null(), "{off}");
    let r = r.restart();
    assert_eq!((r.status()["on"].clone(), r.wfp.count()), (json!(false), 0));
    // 다시 켤 수 있는가
    let on = r.call("threat.set", json!({"on": true}));
    assert!(on["error"].is_null(), "{on}");
    r.got("cins", SIX);
    assert!(r.wfp.blocks("45.1.1.1", Direction::Out));
}
/// 이름을 물을 수 없는 채(WFP 세션 실패·BFE 재시작으로 죽은 핸들) 시작하면 막힌 기록이 안 쌓이는가
#[test]
fn resolver_dead_loses_hits() {
    let d = bdir("r5e");
    r4_run(
        &d,
        |_| Some(r4_app(r"c:\a.exe")),
        vec![drop_at(now() - 1000, 7, "1.2.3.4", "a.exe", 1, false)],
    );
    r4_run_or(
        &d,
        |_| Err("세션 없음".into()),
        (0..5)
            .map(|i| drop_at(now() - 500 + i * 20, 7, "1.2.3.4", "a.exe", 2, false))
            .collect(),
    );
    let h = hits_of(&d);
    eprintln!("{h:?}");
    assert!(h.iter().any(|x| x.2 == 6), "막힌 기록이 쌓이지 않는다");
}

/// URLhaus: 키가 없으면 받지 않고, 넣으면 바로 받으며, 값은 상태·승인 요약·저장 파일 어디에도 나오지 않는다
#[test]
fn urlhaus_needs_a_key_and_never_shows_it() {
    const KEY: &str = "0123456789abcdef0123456789abcdef";
    let r = Rig::new("key");
    r.call("threat.set", json!({"on": true}));
    let urls = |r: &Rig| -> Vec<(String, String)> {
        r.due()
            .into_iter()
            .map(|j| (j.id.to_string(), j.url))
            .collect()
    };
    let row = |r: &Rig| -> serde_json::Value {
        r.status()["feeds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == "urlhaus")
            .unwrap()
            .clone()
    };
    let first = urls(&r);
    assert!(first.iter().any(|j| j.0 == "phishtank"), "키 없이 받는다");
    assert!(first.iter().all(|j| j.0 != "urlhaus"));
    assert_eq!(
        (row(&r)["has_key"].clone(), row(&r)["key_page"].clone()),
        (json!(false), json!("https://auth.abuse.ch/"))
    );
    // 모양이 틀린 키·키를 쓰지 않는 목록은 거절하고, 오류 글에 값을 되풀이하지 않는다
    for p in [
        json!({"feed": "urlhaus", "key": "short/../KEYLEAK"}),
        json!({"feed": "urlhaus", "key": ["KEYLEAK"]}),
        json!({"feed": "cins", "key": KEY}),
    ] {
        let mut p = p;
        p["request_id"] = json!(svc::change::new_uuid());
        let e = match api::methods::validate_params(api::Method::ThreatKey, &p) {
            Err(e) => e.message,
            Ok(_) => r.raw("threat.key", p)["error"].to_string(),
        };
        assert!(
            e.len() > 4 && !e.contains("KEYLEAK") && !e.contains(KEY),
            "{e}"
        );
    }
    // 승인 창을 거치는 길: 요약에 값이 없다
    let st = r.raw(
        "change.stage",
        json!({"method": "threat.key", "params": {"request_id": svc::change::new_uuid(), "feed": "urlhaus", "key": KEY}}),
    );
    let id = st["result"]["change_id"].clone();
    let g = r.raw("change.get", json!({"change_id": id}));
    assert!(g["result"]["lines"].to_string().contains("URLhaus"), "{g}");
    assert!(!g.to_string().contains(KEY));
    let c = r.call(
        "change.commit",
        json!({"change_id": id, "digest": g["result"]["digest"]}),
    );
    assert!(c["error"].is_null() && !c.to_string().contains(KEY), "{c}");
    assert_eq!(row(&r)["has_key"], json!(true));
    assert!(!r.status().to_string().contains(KEY));
    let j = urls(&r);
    assert!(j.iter().any(|j| j.0 == "urlhaus" && j.1.contains(KEY)));

    // 틀린 키: 까닭을 알리고, 새 키를 넣으면 기다리지 않고 바로 다시 받는다
    r.rt.tx
        .send(Command::ThreatFetched {
            more: false,
            key_seq: None,
            id: "urlhaus",
            got: Fetched::Failed("서버 응답 403".into()),
        })
        .unwrap();
    assert!(row(&r)["last_err"].as_str().unwrap().contains("키가 맞지"));
    assert!(urls(&r).iter().all(|j| j.0 != "urlhaus"));
    r.call("threat.key", json!({"feed": "urlhaus", "key": KEY}));
    assert!(urls(&r).iter().any(|j| j.0 == "urlhaus"));

    r.got(
        "urlhaus",
        "# id,url,url_status\n1,http://45.7.7.7/x,online\n2,http://mal.example/x,online\n",
    );
    assert!(r.wfp.blocks("45.7.7.7", Direction::Out));
    assert_eq!(
        (row(&r)["entries"].clone(), row(&r)["names"].clone()),
        (json!(2), json!(1))
    );
    // 키를 지워도 받아 둔 목록으로는 계속 막는다
    assert!(r.call("threat.key", json!({"feed": "urlhaus"}))["error"].is_null());
    assert_eq!(row(&r)["has_key"], json!(false));
    assert!(r.wfp.blocks("45.7.7.7", Direction::Out));
    for f in std::fs::read_dir(&r.dir).unwrap().flatten() {
        let b = std::fs::read(f.path()).unwrap_or_default();
        assert!(
            !b.windows(KEY.len()).any(|w| w == KEY.as_bytes()),
            "{:?} 에 키가 남았다",
            f.path()
        );
    }
}

/// 키가 없는 목록을 기다리느라 새 목록을 영영 적용하지 못하는 일이 없다(두 기록을 모두 잃은 뒤)
#[test]
fn a_feed_without_a_key_does_not_hold_the_others() {
    let r = on_six("hold-key");
    let Rig {
        rt, wall, wfp, dir, ..
    } = r;
    rt.shutdown();
    forget_mirror(&dir);
    r4_rm(&dir);
    let r = Rig::start(dir, wfp, wall);
    for j in r.due() {
        let t = match threat::feed(j.id).unwrap().format {
            threat::feeds::Format::JsonCidr => "{\"cidr\":\"45.2.0.0/24\"}",
            threat::feeds::Format::UrlCsv { .. } => "url,a\nhttp://45.3.1.1/x,b\n",
            _ => "45.9.9.1\n45.9.9.2\n",
        };
        r.got(j.id, t);
    }
    assert!(r.status()["error"].is_null(), "{}", r.status()["error"]);
    assert!(r.wfp.blocks("45.9.9.1", Direction::Out));
    assert!(!r.wfp.blocks("45.1.1.1", Direction::Out));
}

/// 전 키로 받던 결과가 늦게 와도 새 키 탓으로 적지 않는다. 켜기 요약은 키를 보낸다고 밝힌다
#[test]
fn a_late_answer_for_the_old_key_is_dropped() {
    let r = Rig::new("oldkey");
    r.call("threat.set", json!({"on": true}));
    r.call(
        "threat.key",
        json!({"feed": "urlhaus", "key": "aaaaaaaaaaaaaaaaaaaa"}),
    );
    let old = r.due().into_iter().find(|j| j.id == "urlhaus").unwrap();
    assert!(!format!("{old:?}").contains("aaaa"));
    r.call(
        "threat.key",
        json!({"feed": "urlhaus", "key": "bbbbbbbbbbbbbbbbbbbb"}),
    );
    let answer = |seq| {
        r.rt.tx
            .send(Command::ThreatFetched {
                more: false,
                key_seq: seq,
                id: "urlhaus",
                got: Fetched::Failed("서버 응답 403".into()),
            })
            .unwrap();
    };
    answer(old.key_seq);
    let now = r.due().into_iter().find(|j| j.id == "urlhaus");
    let now = now.expect("새 키로 바로 받는다");
    answer(now.key_seq);
    assert!(r.due().iter().all(|j| j.id != "urlhaus"));
    let st = r.raw(
        "change.stage",
        json!({"method": "threat.set", "params": {"request_id": svc::change::new_uuid(), "on": true}}),
    );
    let g = r.raw(
        "change.get",
        json!({"change_id": st["result"]["change_id"]}),
    );
    let lines = g["result"]["lines"].to_string();
    assert!(lines.contains("개인 키를 함께 보냅니다") && !lines.contains("보내는 정보 없음"));
}

/// 도메인 차단: 따로 켜고, 실제로 듣기 전에는 막는다고 하지 않으며, 하나씩 풀 수 있다
#[test]
fn domains_are_blocked_only_when_the_gate_is_really_on() {
    use svc::dns_gate::State;
    let r = Rig::new("names");
    let e = r.call("threat.set", json!({"names": true}));
    assert!(e["error"].is_object(), "자동 차단이 꺼져 있으면 켤 수 없다");
    r.call("threat.set", json!({"on": true}));
    r.due();
    r.got("cert_pl", "evil.example\nbad.example\n");
    let g = r.rt.names.clone();
    assert!(!g.want(), "주소 차단만 켰다");
    assert!(r.call("threat.set", json!({"names": true}))["error"].is_null());
    assert!(g.want());
    assert_eq!(r.status()["names"]["state"], "starting");
    let find = |q: &str| r.raw("threat.status", json!({"q": q}))["result"]["items"].clone();
    assert_eq!(find("evil.example"), json!([]), "아직 막지 않는다");
    g.set_state(State::Failed("포트를 쓸 수 없음".into()));
    assert_eq!(r.status()["names"]["error"], "포트를 쓸 수 없음");
    g.set_state(State::On);
    let it = find("evil.example");
    assert_eq!(
        (&it[0]["kind"], &it[0]["blocked"], &it[0]["lists"][0]),
        (
            &json!("domain"),
            &json!(true),
            &json!("CERT Polska (피싱 사이트)")
        )
    );
    let v = r.call(
        "threat.release",
        json!({"kind": "domain", "value": "Evil.Example."}),
    );
    assert_eq!(
        v["result"],
        json!({"ok": true, "value": "evil.example", "blocked": false})
    );
    assert_eq!(g.filter().hit("www.evil.example"), None);
    assert_eq!(g.filter().hit("bad.example"), Some("bad.example"));
    // 다시 시작해도 켜짐과 푼 것이 남는다
    let r = r.restart();
    let g = r.rt.names.clone();
    r.status();
    assert!(g.want());
    assert_eq!(g.filter().hit("evil.example"), None);
    assert_eq!(g.filter().hit("bad.example"), Some("bad.example"));
    // 자동 차단을 끄면 도메인 차단도 멈춘다
    r.call("threat.set", json!({"on": false}));
    assert!(!g.want());
    assert_eq!(g.state(), State::Off);
    r.end();
}

/// WFP 가 고장 나도 도메인 차단은 끄고 풀 수 있다. 실패한 다른 변경이 켜짐을 건드리지도 않는다
#[test]
fn domain_blocking_can_be_undone_while_filters_fail() {
    use svc::dns_gate::State;
    let r = Rig::new("names-wfp");
    r.call("threat.set", json!({"on": true, "names": true}));
    r.due();
    r.got("cert_pl", "evil.example\nbad.example\n");
    r.got("cins", SIX);
    let g = r.rt.names.clone();
    g.set_state(State::On);
    r.wfp.fail.store(true, Ordering::SeqCst);
    assert!(r.call("threat.set", json!({"on": false}))["error"].is_object());
    assert!(g.want(), "못 껐으면 도메인 차단도 그대로다");
    let v = r.call(
        "threat.release",
        json!({"kind": "domain", "value": "evil.example"}),
    );
    assert!(v["error"].is_null(), "{v}");
    assert_eq!(g.filter().hit("evil.example"), None);
    assert_eq!(r.status()["releases"].as_array().unwrap().len(), 1);
    let v = r.call("threat.set", json!({"names": false}));
    assert!(v["error"].is_null(), "{v}");
    assert!(!g.want() && g.state() == State::Off);
    r.wfp.fail.store(false, Ordering::SeqCst);
    r.end();
}

/// 자동 차단을 다시 켜면 전에 켜 둔 도메인 차단도 켜진다 — 승인 창이 그것을 말한다
#[test]
fn turning_on_again_says_that_dns_changes_too() {
    let r = Rig::new("names-say");
    r.call("threat.set", json!({"on": true, "names": true}));
    r.call("threat.set", json!({"on": false}));
    let st = r.raw(
        "change.stage",
        json!({"method": "threat.set", "params": {"request_id": svc::change::new_uuid(), "on": true}}),
    );
    let g = r.raw(
        "change.get",
        json!({"change_id": st["result"]["change_id"]}),
    );
    assert!(g["result"]["lines"].to_string().contains("이름 풀이(DNS)"));
    r.end();
}

/// 막힌 도메인이 아무리 많아도 주소 기록을 밀어내지 않는다
#[test]
fn many_domains_do_not_push_out_addresses() {
    let r = Rig::new("names-hits");
    r.status(); // 엔진이 파일을 다 연 뒤에 연다
    let mut l = HitLog::open(rusqlite::Connection::open(r.dir.join("threat.db")).unwrap()).unwrap();
    let key = |kind, value: String| HitKey {
        kind,
        value,
        app: String::new(),
        dir: "out",
    };
    l.add(&[(key("ip", "45.9.9.1".into()), (1, T0, T0, 443))].into())
        .unwrap();
    let many = (0..6000).map(|i| {
        (
            key("domain", format!("h{i}.example")),
            (1, T0 + 5, T0 + 5, 53),
        )
    });
    l.add(&many.collect()).unwrap();
    let v = r.raw("threat.status", json!({"q": "45.9.9.1"}));
    let it = v["result"]["items"].clone();
    assert_eq!(it[0]["value"], "45.9.9.1", "{v}");
    let first = r.status()["items"].clone();
    let first = first.as_array().unwrap();
    assert_eq!(first.len(), 300);
    assert!(first.iter().any(|i| i["value"] == "45.9.9.1"));
    assert_eq!(r.status()["total"], json!(threat::store::MAX_NAME_HITS + 1));
    r.end();
}

/// a31 시험(실제 Windows): 목록마다 필터를 다시 맞추느라 엔진이 수십 초 답하지 못했다
#[test]
fn lists_that_come_together_are_applied_once() {
    let r = Rig::new("together");
    assert_eq!(
        r.call("threat.set", json!({"on": true}))["result"]["ok"],
        true
    );
    r.due();
    let send = |id, got, more| {
        r.rt.tx
            .send(Command::ThreatFetched {
                id,
                got,
                key_seq: None,
                more,
            })
            .unwrap();
    };
    let ips = |a: u8| {
        let t: String = (1..200).map(|i| format!("45.{a}.7.{i}\n")).collect();
        Fetched::Body {
            bytes: t.into_bytes(),
            etag: None,
        }
    };
    let filters = |r: &Rig| r.status()["filters"].as_i64().unwrap();
    assert_eq!(filters(&r), 0);
    r.wfp.keys_calls.store(0, Ordering::SeqCst);
    send("cins", ips(1), true);
    assert_eq!(filters(&r), 0, "이어서 올 것을 기다린다");
    // 마지막 목록이 실패해도 앞에서 받은 것은 바로 건다
    send("ipsum3", Fetched::Failed("끊김".into()), false);
    let one = filters(&r);
    assert!(one > 0);
    let calls = r.wfp.keys_calls.load(Ordering::SeqCst);
    assert!(calls <= 2, "한 번만 맞춘다: {calls}");

    // 다음 목록이 늦으면 10초 뒤에는 건다
    send("ipsum3", ips(2), true);
    r.status();
    let before = r.wfp.w.lock().unwrap().filters.clone();
    r.wall.fetch_add(11, Ordering::SeqCst);
    r.due();
    assert_ne!(r.wfp.w.lock().unwrap().filters, before);

    // 도메인만 바뀌면 필터를 읽지도 바꾸지도 않고 바로 막는다
    r.wfp.keys_calls.store(0, Ordering::SeqCst);
    let t: String = (0..1500).map(|i| format!("bad{i}.example\n")).collect();
    send(
        "cert_pl",
        Fetched::Body {
            bytes: t.into_bytes(),
            etag: None,
        },
        false,
    );
    r.status();
    assert_eq!(r.wfp.keys_calls.load(Ordering::SeqCst), 0);
    r.end();
}

/// 필터를 나눠 걸어도(실제 WFP 는 수백 개를 한 번에 걸면 몇 초가 걸린다): 끝내 모두 걸리고, 바꾸는 동안 옛 주소나 새 주소
/// 가운데 하나는 늘 막혀 있고, 그사이에도 화면 조회에 답한다
#[test]
fn filters_go_in_a_few_at_a_time_without_a_gap() {
    let dir = std::env::temp_dir().join(format!("sf-svc-threat-step-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let r = Rig::start_step(dir, Shared::default(), Arc::new(AtomicI64::new(T0)), 2);
    r.call("threat.set", json!({"on": true}));
    // 첫 바이트가 다른 주소 12개 = 필터 24개(나감·들어옴)
    let list = |last: u8| -> String { (45..57).map(|a| format!("{a}.1.1.{last}\n")).collect() };
    let all = |r: &Rig, last: u8| {
        (45..57).all(|a| r.wfp.blocks(&format!("{a}.1.1.{last}"), Direction::Out))
    };
    let any = |r: &Rig, last: u8| {
        (45..57).any(|a| r.wfp.blocks(&format!("{a}.1.1.{last}"), Direction::Out))
    };
    r.got("cins", &list(1));
    let end = std::time::Instant::now() + Duration::from_secs(20);
    while r.wfp.count() < 24 {
        assert!(
            std::time::Instant::now() < end,
            "끝내 다 걸리지 않음: {}",
            r.wfp.count()
        );
        // 거는 중에도 답한다
        r.status();
    }
    assert!(all(&r, 1));
    assert_eq!(r.status()["filters"], 24);
    // 목록이 통째로 바뀐다: 어느 순간에도 구역마다 옛 주소나 새 주소는 막혀 있다
    r.got("cins", &list(2));
    while any(&r, 1) || !all(&r, 2) {
        assert!(std::time::Instant::now() < end, "끝내 바뀌지 않음");
        for a in 45..57 {
            let g = r.wfp.w.lock().unwrap();
            let hit = |last: u8| {
                let ip: std::net::Ipv4Addr = format!("{a}.1.1.{last}").parse().unwrap();
                g.filters.values().any(|s| {
                    s.threat
                        && s.direction == Direction::Out
                        && s.remote_v4.iter().any(|x| x.lo <= ip && ip <= x.hi)
                })
            };
            assert!(hit(1) || hit(2), "{a}.*: 바꾸는 사이 비었다");
        }
        r.status();
    }
    assert_eq!(r.wfp.count(), 24, "옛 필터는 모두 지워졌다");
    // 끄면 한 번에 모두 지운다
    r.call("threat.set", json!({"on": false}));
    assert_eq!(r.wfp.count(), 0);
}
