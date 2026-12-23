//! A11 통과 기준 (10차 2-7): apply→confirm→rollback, 60초 자동 롤백, 중간 실패, 재시작 대조, 스케줄 경계·자정 넘김,
//! 만료, 틈 메우기(상한), 서킷 브레이커, excluded_system 주소 차단(24시간·즉시 해제), 멱등 키.

use dsl::expand::Resolver;
use engine::backend::{FakeWfp, GraphQuery, NoGraph};
use engine::clock::FakeClock;
use engine::{
    Engine, EngineError, State, BREAKER_MAX, EXCLUDED_ADDR_TTL_SECS, MAX_FILTERS_PER_POLICY,
};

struct R;
impl Resolver for R {
    fn list_exes(&self, dir: &str) -> Vec<String> {
        if dir.to_ascii_lowercase().contains("tools") {
            vec![format!("{dir}\\a.exe"), format!("{dir}\\b.exe")]
        } else {
            vec![]
        }
    }
    fn descendants(&self, file_path: &str, _sha: &str) -> Result<Vec<String>, String> {
        Ok(vec![
            file_path.to_string(),
            r"C:\Users\pjg\AppData\Local\Temp\dropper.exe".into(),
            r"C:\Windows\System32\svchost.exe".into(),
        ])
    }
    fn exists(&self, _: &str) -> bool {
        true
    }
}

struct G;
impl GraphQuery for G {
    fn event_addresses_of(&self, image: &str) -> Vec<(String, u16, u8)> {
        if image.to_ascii_lowercase().ends_with("svchost.exe") {
            vec![
                ("203.0.113.9".into(), 443, 6),
                ("203.0.113.10".into(), 8443, 6),
            ]
        } else {
            vec![]
        }
    }
}

const SIMPLE: &str = "- name: block-b\n  action: block\n  match: { direction: out, process: ['C:/Program Files/B/b.exe'] }\n";
const WILD: &str =
    "- name: tools\n  action: block\n  match: { direction: out, process: ['C:/Tools/*'] }\n";
const CUT: &str = "- name: cut\n  action: block\n  match: { direction: both, descendants_of: 'file:C:/Users/pjg/Downloads/invoice.exe#sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' }\n  also: [terminate]\n";
// 2024-01-01 00:00 (월요일) 로컬. 1970-01-01 목요일 기준 19723일 뒤 → 월요일
const MONDAY_0000: i64 = 19_723 * 86_400;

fn conn() -> rusqlite::Connection {
    rusqlite::Connection::open_in_memory().unwrap()
}

#[test]
fn apply_confirm_rollback_roundtrip_and_idempotency() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000);
    let mut e = Engine::new(
        conn(),
        &mut wfp,
        &NoGraph,
        &clock,
        &R,
        &["story-firewall-svc.exe"],
    )
    .unwrap();
    let r = e.apply(SIMPLE, &[], "req-1", "ui").unwrap();
    // 프로그램 하나(주소 조건 없음) = V4·V6 필터 2개 (A26: 가짜 백엔드도 실제 WFP 처럼 센다)
    assert_eq!((r.policy_id, r.version, r.filters), (1, 1, 2));
    assert_eq!(r.confirm_deadline, MONDAY_0000 + 60);
    // 멱등: 같은 request_id 는 같은 결과, 필터 추가 없음
    let again = e.apply(SIMPLE, &[], "req-1", "ui").unwrap();
    assert_eq!(again.version, 1);
    assert_eq!(e.store.filters_of(1).unwrap().len(), 2);
    e.confirm(1, 1, "ui").unwrap();
    assert_eq!(e.store.policy(1).unwrap().unwrap().state, State::Confirmed);
    // 2판: 다른 조건
    let r2 = e
        .apply(
            SIMPLE.replace("b.exe", "c.exe").as_str(),
            &[],
            "req-2",
            "ui",
        )
        .unwrap();
    assert_eq!((r2.policy_id, r2.version), (1, 2));
    // 2판 적용 시 1판 필터는 내려가야 한다 (판 겹침 금지)
    let f2 = e.store.filters_of(1).unwrap();
    assert_eq!(f2.len(), 2, "{f2:?}");
    assert!(f2
        .iter()
        .all(|f| f.spec.app_path.as_deref().unwrap().ends_with("c.exe")));
    e.confirm(1, 2, "ui").unwrap();
    // 1판으로 롤백
    e.rollback(1, Some(1), "ui").unwrap();
    let f = e.store.filters_of(1).unwrap();
    assert_eq!(f.len(), 2);
    assert!(f
        .iter()
        .all(|f| f.spec.app_path.as_deref().unwrap().ends_with("b.exe")));
    assert_eq!(e.store.policy(1).unwrap().unwrap().version, 1);
    // 제거
    e.rollback(1, None, "ui").unwrap();
    assert!(e.store.filters_of(1).unwrap().is_empty());
    assert_eq!(e.store.policy(1).unwrap().unwrap().state, State::RolledBack);
    let hist: Vec<String> = e
        .store
        .history_of(1)
        .unwrap()
        .into_iter()
        .map(|h| h.1)
        .collect();
    assert_eq!(
        hist,
        vec!["apply", "confirm", "apply", "confirm", "rollback", "rollback"]
    );
}

#[test]
fn unconfirmed_policy_auto_rolls_back_after_60s() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000);
    let mut e = Engine::new(conn(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
    e.apply(SIMPLE, &[], "r", "ui").unwrap();
    clock.advance(59);
    e.tick().unwrap();
    assert_eq!(e.store.policy(1).unwrap().unwrap().state, State::Applied);
    clock.advance(1);
    e.tick().unwrap();
    assert_eq!(e.store.policy(1).unwrap().unwrap().state, State::RolledBack);
    assert!(e.store.filters_of(1).unwrap().is_empty());
    assert!(e.events.iter().any(|ev| ev.kind == "policy_auto_rollback"));
    assert!(e.confirm(1, 1, "ui").is_err(), "되돌린 뒤 confirm 불가");
}

#[test]
fn backend_failure_leaves_nothing() {
    let mut wfp = FakeWfp {
        fail_on_call: Some(1),
        ..Default::default()
    };
    let clock = FakeClock::new(MONDAY_0000);
    let mut e = Engine::new(conn(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
    let r = e.apply(SIMPLE, &[], "r", "ui");
    assert!(matches!(r, Err(EngineError::Backend(_))), "{r:?}");
    assert!(e.store.all_filters().unwrap().is_empty());
}

#[test]
fn needs_ack_then_ack_and_guard_rejects() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000);
    let mut e = Engine::new(conn(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
    let wide = "- name: wide\n  action: block\n  match: { direction: out }\n";
    let r = e.apply(wide, &[], "r1", "ui");
    assert!(matches!(r, Err(EngineError::NeedsAck(_))), "{r:?}");
    let ok = e.apply(wide, &[("wide".into(), dsl::Ack::Wide)], "r2", "ui");
    // 전체 차단은 가드가 마지막에 거부한다 (PoC·제품 모두)
    assert!(matches!(ok, Err(EngineError::Guard(_))), "{ok:?}");
}

#[test]
fn schedule_window_adds_and_removes_filters_with_midnight_wrap() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000 + 12 * 3600); // 월 12:00
    let mut e = Engine::new(conn(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
    let night = "- name: night\n  action: block\n  match: { direction: out, process: ['C:/Program Files/B/b.exe'] }\n  when: { time: '22:00-06:00', days: [mon, tue] }\n";
    let r = e.apply(night, &[], "r", "ui").unwrap();
    assert_eq!(r.filters, 0, "구간 밖이면 필터를 넣지 않는다");
    e.confirm(1, 1, "ui").unwrap();
    clock.advance(10 * 3600); // 월 22:00
    e.tick().unwrap();
    assert_eq!(
        e.store.filters_of(1).unwrap().len(),
        2,
        "22:00 에 넣는다 (V4·V6)"
    );
    clock.advance(5 * 3600); // 화 03:00 (자정 넘김)
    e.tick().unwrap();
    assert_eq!(e.store.filters_of(1).unwrap().len(), 2, "자정 넘겨도 유지");
    clock.advance(3 * 3600); // 화 06:00
    e.tick().unwrap();
    assert!(e.store.filters_of(1).unwrap().is_empty(), "06:00 에 뺀다");
    clock.advance(16 * 3600); // 화 22:00
    e.tick().unwrap();
    assert_eq!(e.store.filters_of(1).unwrap().len(), 2);
    clock.advance(24 * 3600); // 수 22:00 — days 에 없음
    e.tick().unwrap();
    assert!(
        e.store.filters_of(1).unwrap().is_empty(),
        "수요일은 구간 아님"
    );
    // 벽시계만 뛰어도(사용자가 시각 변경) 경계 판정은 벽시계 기준으로 다시 맞춘다
    clock.jump_wall(-24 * 3600); // 화 22:00 으로 되돌림
    e.tick().unwrap();
    assert_eq!(e.store.filters_of(1).unwrap().len(), 2);
}

#[test]
fn expiry_removes_and_notifies() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000);
    let mut e = Engine::new(conn(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
    let p = "- name: patch\n  action: block\n  match: { direction: in, process: ['C:/Program Files/B/b.exe'], local_port: [445] }\n  expires: 2h\n  on_expire: notify\n";
    e.apply(p, &[], "r", "ui").unwrap();
    e.confirm(1, 1, "ui").unwrap();
    clock.advance(2 * 3600 - 600);
    e.tick().unwrap();
    assert!(
        e.events.iter().any(|ev| ev.kind == "policy_expiring"),
        "10분 전 알림"
    );
    clock.advance(600);
    e.tick().unwrap();
    assert_eq!(e.store.policy(1).unwrap().unwrap().state, State::Expired);
    assert!(e.store.filters_of(1).unwrap().is_empty());
    assert!(e.events.iter().any(|ev| ev.kind == "policy_expired"));
}

#[test]
fn gap_filling_adds_filters_for_new_processes_and_respects_limit() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000);
    let mut e = Engine::new(conn(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
    let r = e.apply(WILD, &[], "r", "ui").unwrap();
    assert_eq!(r.filters, 4, "실행 파일 2개 × V4·V6");
    e.confirm(1, 1, "ui").unwrap();
    // 새로 생긴 실행 파일
    let t = e
        .on_process_start(10, r"C:\Tools\new.exe", r"C:\Windows\explorer.exe")
        .unwrap();
    assert!(t.is_empty(), "terminate 없음");
    assert_eq!(
        e.store.filters_of(1).unwrap().len(),
        6,
        "보충 1개 = 필터 2개"
    );
    assert_eq!(
        e.store.policy(1).unwrap().unwrap().version,
        1,
        "버전은 안 올라간다"
    );
    // 같은 파일 다시 → 중복 없음
    e.on_process_start(11, r"C:\Tools\new.exe", r"C:\Windows\explorer.exe")
        .unwrap();
    assert_eq!(e.store.filters_of(1).unwrap().len(), 6);
    // 디렉터리 밖 → 무시
    e.on_process_start(12, r"C:\Other\x.exe", r"C:\Windows\explorer.exe")
        .unwrap();
    assert_eq!(e.store.filters_of(1).unwrap().len(), 6);
    // 롤백하면 보충분도 함께 사라진다
    e.rollback(1, None, "ui").unwrap();
    assert!(e.store.all_filters().unwrap().is_empty());

    // 끊기: 자손의 자손, terminate, 시스템 프로세스 제외, 상한
    let r = e.apply(CUT, &[], "r2", "ui").unwrap();
    assert!(r.warnings.iter().any(|w| w.contains("[4]")));
    e.confirm(r.policy_id, 1, "ui").unwrap();
    let t = e
        .on_process_start(
            20,
            r"C:\Users\pjg\AppData\Local\Temp\child.exe",
            r"C:\Users\pjg\AppData\Local\Temp\dropper.exe",
        )
        .unwrap();
    assert_eq!(t, vec![20], "also: terminate");
    let t = e
        .on_process_start(
            21,
            r"C:\Users\pjg\AppData\Local\Temp\grandchild.exe",
            r"C:\Users\pjg\AppData\Local\Temp\child.exe",
        )
        .unwrap();
    assert_eq!(t, vec![21], "자손의 자손도");
    let t = e
        .on_process_start(
            22,
            r"C:\Windows\explorer.exe",
            r"C:\Users\pjg\AppData\Local\Temp\child.exe",
        )
        .unwrap();
    assert!(t.is_empty(), "시스템 프로세스는 보충·종료하지 않는다");
    let before = e.store.filters_of(r.policy_id).unwrap().len();
    for i in 0..MAX_FILTERS_PER_POLICY {
        e.on_process_start(
            1000 + i as u32,
            &format!(r"C:\Users\pjg\AppData\Local\Temp\c{i}.exe"),
            r"C:\Users\pjg\AppData\Local\Temp\dropper.exe",
        )
        .unwrap();
    }
    let after = e.store.filters_of(r.policy_id).unwrap().len();
    assert!(
        after <= MAX_FILTERS_PER_POLICY && after > MAX_FILTERS_PER_POLICY - 2,
        "상한에서 멈춘다, 넘지 않는다 (before {before}, after {after})"
    );
    assert!(e.events.iter().any(|ev| ev.kind == "policy_fill_limit"));
}

#[test]
fn self_heal_with_circuit_breaker_never_stops() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000);
    let mut e = Engine::new(conn(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
    e.apply(SIMPLE, &[], "r", "ui").unwrap();
    e.confirm(1, 1, "ui").unwrap();
    // 외부 삭제 5회: 즉시 재등록
    for _ in 0..BREAKER_MAX {
        let id = e.store.filters_of(1).unwrap()[0].filter_id;
        e.on_filter_deleted(id).unwrap();
        let now = e.store.filters_of(1).unwrap();
        assert_eq!(
            now.len(),
            2,
            "지워진 한 체계만 다시 넣는다 (V4·V6 중 하나 — 중복 없음)"
        );
        assert!(
            !now.iter().any(|f| f.filter_id == id),
            "새 필터 ID 로 재등록"
        );
        clock.advance(1);
    }
    assert!(
        e.events
            .iter()
            .filter(|ev| ev.kind == "policy_tampered")
            .count()
            >= BREAKER_MAX
    );
    // 6회째: 백오프 (즉시 재등록 안 됨)
    let id = e.store.filters_of(1).unwrap()[0].filter_id;
    e.on_filter_deleted(id).unwrap();
    assert_eq!(
        e.store.filters_of(1).unwrap()[0].filter_id,
        id,
        "아직 재등록 전 (DB 행은 남아 있음)"
    );
    assert!(e.events.iter().any(|ev| ev.kind == "policy_tamper_backoff"));
    e.tick().unwrap();
    assert_eq!(
        e.store.filters_of(1).unwrap()[0].filter_id,
        id,
        "1초 전에는 재등록 안 함"
    );
    clock.advance(1);
    e.tick().unwrap();
    assert_ne!(
        e.store.filters_of(1).unwrap()[0].filter_id,
        id,
        "백오프 뒤 재등록 — 멈추지 않는다"
    );
    // 우리가 지우는 중(rollback)은 변조가 아니다
    let n = e.events.len();
    e.rollback(1, None, "ui").unwrap();
    assert_eq!(e.events.len(), n);
    // 일시 중지 뒤에는 재등록하지 않는다
    e.apply(SIMPLE, &[], "r3", "ui").unwrap();
    e.confirm(1, 2, "ui").unwrap();
    e.pause(1, "ui").unwrap();
    assert!(e.store.filters_of(1).unwrap().is_empty());
    assert_eq!(e.store.policy(1).unwrap().unwrap().state, State::Paused);
}

#[test]
fn reconcile_restores_missing_and_removes_orphans() {
    let clock = FakeClock::new(MONDAY_0000);
    let mut wfp = FakeWfp::default();
    let dir = std::env::temp_dir().join(format!("engine-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("engine.db");
    let _ = std::fs::remove_file(&path);
    let ids: Vec<u64> = {
        let mut e = Engine::new(
            rusqlite::Connection::open(&path).unwrap(),
            &mut wfp,
            &NoGraph,
            &clock,
            &R,
            &[],
        )
        .unwrap();
        e.apply(WILD, &[], "r", "ui").unwrap();
        e.confirm(1, 1, "ui").unwrap();
        e.store
            .filters_of(1)
            .unwrap()
            .iter()
            .map(|f| f.filter_id)
            .collect()
    };
    // 서비스가 내려간 사이: 필터 하나 외부 삭제 + 고아 하나 심기
    assert!(wfp.external_delete(ids[0]));
    let orphan = wfp.plant_orphan(policy::spec::BlockSpec::app(
        "orphan",
        r"C:\x\y.exe",
        policy::spec::Direction::Out,
    ));
    // 재시작
    let mut e = Engine::new(
        rusqlite::Connection::open(&path).unwrap(),
        &mut wfp,
        &NoGraph,
        &clock,
        &R,
        &[],
    )
    .unwrap();
    let (restored, orphans) = e.reconcile().unwrap();
    assert_eq!((restored, orphans), (1, 1));
    assert!(e
        .events
        .iter()
        .any(|ev| ev.kind == "orphan_filters_removed"));
    assert!(e.events.iter().any(|ev| ev.kind == "policy_restored"));
    let live: Vec<u64> = e
        .store
        .all_filters()
        .unwrap()
        .iter()
        .map(|f| f.filter_id)
        .collect();
    assert_eq!(live.len(), 4);
    assert!(!live.contains(&ids[0]) && live.contains(&ids[1]));
    assert!(!live.contains(&orphan));
    // 열린 조건도 복원돼 보충이 된다
    e.on_process_start(5, r"C:\Tools\late.exe", r"C:\Windows\explorer.exe")
        .unwrap();
    assert_eq!(e.store.filters_of(1).unwrap().len(), 6);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn excluded_system_turns_into_address_blocks_with_ttl_and_release() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000);
    let mut e = Engine::new(conn(), &mut wfp, &G, &clock, &R, &[]).unwrap();
    let r = e.apply(CUT, &[], "r", "ui").unwrap();
    assert!(r.address_block_notice.is_some(), "10차 Q4 경고문");
    assert!(r.warnings.iter().any(|w| w.contains("주소 차단")));
    let f = e.store.filters_of(r.policy_id).unwrap();
    let addr: Vec<_> = f.iter().filter(|x| x.spec.app_path.is_none()).collect();
    assert_eq!(addr.len(), 2, "svchost 의 사건 주소 2곳");
    assert!(addr
        .iter()
        .all(|x| x.expires_at == Some(MONDAY_0000 + EXCLUDED_ADDR_TTL_SECS)));
    assert!(addr
        .iter()
        .all(|x| x.spec.remote_ports.len() == 1 && x.spec.protocols == vec![6]));
    e.confirm(r.policy_id, 1, "ui").unwrap();
    // 24시간 뒤 주소 차단만 사라진다
    clock.advance(EXCLUDED_ADDR_TTL_SECS);
    e.tick().unwrap();
    let f = e.store.filters_of(r.policy_id).unwrap();
    assert!(f.iter().all(|x| x.spec.app_path.is_some()));
    assert!(e.events.iter().any(|ev| ev.kind == "address_block_expired"));
    // 1판으로 롤백해도 지난 주소 차단은 되살아나지 않는다 (영구 차단 방지)
    e.rollback(r.policy_id, Some(1), "ui").unwrap();
    let f = e.store.filters_of(r.policy_id).unwrap();
    assert!(
        f.iter().all(|x| x.spec.app_path.is_some()),
        "기한 지난 주소 차단 재설치 금지"
    );
    // 즉시 해제
    let r2 = e
        .apply(CUT.replace("cut", "cut2").as_str(), &[], "r2", "ui")
        .unwrap();
    assert!(
        e.store
            .filters_of(r2.policy_id)
            .unwrap()
            .iter()
            .filter(|x| x.expires_at.is_some())
            .all(|x| x.expires_at
                == Some(MONDAY_0000 + 2 * EXCLUDED_ADDR_TTL_SECS / 2 + EXCLUDED_ADDR_TTL_SECS)),
        "새 판 기한은 그 판 시각 기준"
    );
    assert_eq!(e.release_address_blocks(r2.policy_id, "ui").unwrap(), 2);
    assert!(e
        .store
        .filters_of(r2.policy_id)
        .unwrap()
        .iter()
        .all(|x| x.spec.app_path.is_some()));
    // 27차: policy_id 0 = 모든 정책의 주소 차단(전에는 0건 — UI "주소 차단 모두 해제"가 아무것도 풀지 못했다)
    let r3 = e
        .apply(CUT.replace("cut", "cut3").as_str(), &[], "r3", "ui")
        .unwrap();
    assert_eq!(e.address_block_count().unwrap(), 2);
    assert_eq!(e.release_address_blocks(0, "ui").unwrap(), 2);
    assert_eq!(e.address_block_count().unwrap(), 0);
    assert!(e
        .store
        .filters_of(r3.policy_id)
        .unwrap()
        .iter()
        .all(|x| x.spec.app_path.is_some()));
    // D036: 주소 차단 하나만 해제. 프로그램 차단 필터는 이 경로로 풀 수 없다
    let r4 = e
        .apply(CUT.replace("cut", "cut4").as_str(), &[], "r4", "ui")
        .unwrap();
    let blocks = e.address_blocks().unwrap();
    assert_eq!(blocks.len(), 2);
    assert_eq!(
        e.release_address_block(blocks[0].filter_id, "ui").unwrap(),
        1
    );
    assert_eq!(e.address_block_count().unwrap(), 1);
    let prog = e
        .store
        .filters_of(r4.policy_id)
        .unwrap()
        .into_iter()
        .find(|x| x.expires_at.is_none())
        .unwrap();
    assert!(e.release_address_block(prog.filter_id, "ui").is_err());
}

// ---- 11차 반영 ----

#[test]
fn version_swap_is_one_transaction_and_failure_keeps_previous_version() {
    // 3번째 replace(= 2판 적용) 를 실패시킨다: 1=1판 적용, 2=?, 순서를 아래에서 맞춘다
    let mut wfp = FakeWfp {
        fail_on_call: Some(3),
        ..Default::default()
    };
    let clock = FakeClock::new(MONDAY_0000);
    {
        let mut e = Engine::new(conn(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
        e.apply(SIMPLE, &[], "r1", "ui").unwrap(); // replace #1
        e.confirm(1, 1, "ui").unwrap();
        e.apply(SIMPLE.replace("b.exe", "c.exe").as_str(), &[], "r2", "ui")
            .unwrap(); // replace #2: 1판→2판
        e.confirm(1, 2, "ui").unwrap();
        let r = e.apply(SIMPLE.replace("b.exe", "d.exe").as_str(), &[], "r3", "ui"); // replace #3: 실패
        assert!(matches!(r, Err(EngineError::Backend(_))), "{r:?}");
        let f = e.store.filters_of(1).unwrap();
        assert_eq!(f.len(), 2);
        assert!(
            f[0].spec.app_path.as_deref().unwrap().ends_with("c.exe"),
            "실패하면 직전 판(2판)이 그대로"
        );
        assert_eq!(e.store.policy(1).unwrap().unwrap().version, 2);
    }
    assert_eq!(wfp.filters.len(), 2, "BFE 에도 직전 판만 (V4·V6)");
    assert!(wfp
        .filters
        .values()
        .next()
        .unwrap()
        .app_path
        .as_deref()
        .unwrap()
        .ends_with("c.exe"));
    assert_eq!(
        wfp.log[1],
        (2, 2),
        "판 교체 = 지우기 2 + 넣기 2 를 한 번에 (보호 공백 없음)"
    );
}

#[test]
fn confirm_window_uses_monotonic_clock() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000);
    let mut e = Engine::new(conn(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
    e.apply(SIMPLE, &[], "r1", "ui").unwrap();
    // 벽시계를 1시간 앞으로 → 확인 창은 그대로(롤백 안 됨)
    clock.jump_wall(3600);
    e.tick().unwrap();
    assert_eq!(e.store.policy(1).unwrap().unwrap().state, State::Applied);
    // 벽시계를 2시간 뒤로 → 그래도 60초가 지나면 롤백 (창이 늘어나지 않음)
    clock.jump_wall(-7200);
    clock.advance(60);
    e.tick().unwrap();
    assert_eq!(e.store.policy(1).unwrap().unwrap().state, State::RolledBack);
    // 시한 지난 confirm 은 거부
    let mut wfp2 = FakeWfp::default();
    let clock2 = FakeClock::new(MONDAY_0000);
    let mut e2 = Engine::new(conn(), &mut wfp2, &NoGraph, &clock2, &R, &[]).unwrap();
    e2.apply(SIMPLE, &[], "r", "ui").unwrap();
    clock2.advance(60);
    assert!(e2.confirm(1, 1, "ui").is_err());
}

#[test]
fn restart_rolls_back_unconfirmed_policies() {
    let clock = FakeClock::new(MONDAY_0000);
    let mut wfp = FakeWfp::default();
    let dir = std::env::temp_dir().join(format!("engine-restart-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("e.db");
    let _ = std::fs::remove_file(&path);
    {
        let mut e = Engine::new(
            rusqlite::Connection::open(&path).unwrap(),
            &mut wfp,
            &NoGraph,
            &clock,
            &R,
            &[],
        )
        .unwrap();
        e.apply(SIMPLE, &[], "r", "ui").unwrap(); // 확인 전에 서비스가 죽음
    }
    assert_eq!(wfp.filters.len(), 2);
    let mut e = Engine::new(
        rusqlite::Connection::open(&path).unwrap(),
        &mut wfp,
        &NoGraph,
        &clock,
        &R,
        &[],
    )
    .unwrap();
    e.reconcile().unwrap();
    assert_eq!(e.store.policy(1).unwrap().unwrap().state, State::RolledBack);
    assert!(e.events.iter().any(|ev| ev.kind == "policy_auto_rollback"));
    drop(e);
    assert!(wfp.filters.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn next_wakeup_targets_the_schedule_boundary_and_events_reevaluate() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000 + 21 * 3600 + 59 * 60 + 20); // 월 21:59:20
    let mut e = Engine::new(conn(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
    let night = "- name: night\n  action: block\n  match: { direction: out, process: ['C:/Program Files/B/b.exe'] }\n  when: { time: '22:00-06:00' }\n";
    e.apply(night, &[], "r", "ui").unwrap();
    assert_eq!(
        e.next_wakeup().unwrap(),
        40,
        "확인 시한(60초)보다 경계(40초)가 먼저"
    );
    e.confirm(1, 1, "ui").unwrap();
    assert_eq!(e.next_wakeup().unwrap(), 40, "22:00 경계까지 40초");
    clock.advance(40);
    e.tick().unwrap();
    assert_eq!(
        e.store.filters_of(1).unwrap().len(),
        2,
        "경계 시각에 정확히 걸림"
    );
    assert_eq!(
        e.next_wakeup().unwrap(),
        60,
        "다음 경계(06:00)는 멀다 → 안전망 60초"
    );
    // 절전 중 06:00 을 지나 깨어남: 단조 시계는 멈췄고 벽시계만 감
    clock.jump_wall(9 * 3600);
    e.on_resume().unwrap();
    assert!(
        e.store.filters_of(1).unwrap().is_empty(),
        "깨어나자마자 구간 밖 → 뺌"
    );
    // 사용자가 시각을 22:30 으로 되돌림
    clock.jump_wall(-(8 * 3600 + 30 * 60));
    e.on_time_changed().unwrap();
    assert_eq!(e.store.filters_of(1).unwrap().len(), 2);
    assert!(e.events.iter().any(|ev| ev.kind == "time_changed"));
}

#[test]
fn history_tables_have_physical_caps() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000);
    let mut e = Engine::new(conn(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
    // 60판 적용 → policy_versions 는 최근 50판 + 현재 판만
    for i in 0..60 {
        e.apply(
            SIMPLE.replace("b.exe", &format!("b{i}.exe")).as_str(),
            &[],
            &format!("r{i}"),
            "ui",
        )
        .unwrap();
        e.confirm(1, i + 1, "ui").unwrap();
    }
    e.tick().unwrap();
    let versions: i64 = e
        .store
        .conn
        .query_row(
            "SELECT COUNT(*) FROM policy_versions WHERE policy_id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(versions <= 50, "{versions}");
    let cur: i64 = e
        .store
        .conn
        .query_row(
            "SELECT COUNT(*) FROM policy_versions WHERE policy_id = 1 AND version = 60",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cur, 1, "현재 판은 남는다");
    // events 90일 상한
    for _ in 0..5 {
        e.store
            .insert_event(MONDAY_0000 - 100 * 86_400, "old", 0, "x")
            .unwrap();
    }
    e.tick().unwrap();
    let old: i64 = e
        .store
        .conn
        .query_row("SELECT COUNT(*) FROM events WHERE kind = 'old'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(old, 0);
}

/// 뿌리 파일이 사라진 뒤의 Resolver (격리·삭제). descendants_of 재전개가 실패한다.
struct Gone;
impl Resolver for Gone {
    fn list_exes(&self, _: &str) -> Vec<String> {
        vec![]
    }
    fn descendants(&self, _: &str, _: &str) -> Result<Vec<String>, String> {
        Err("파일 없음".into())
    }
    fn exists(&self, _: &str) -> bool {
        false
    }
}

/// A19 결함 수정: 재시작 때 열린 조건을 다시 전개하면 뿌리 파일이 격리된 경우 조용히 사라졌다.
/// 이제 판별로 저장한 조건을 복원한다.
#[test]
fn open_conds_survive_restart_even_when_root_file_is_gone() {
    let clock = FakeClock::new(MONDAY_0000);
    let mut wfp = FakeWfp::default();
    let dir = std::env::temp_dir().join(format!("engine-oc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("e.db");
    let _ = std::fs::remove_file(&path);
    {
        let mut e = Engine::new(
            rusqlite::Connection::open(&path).unwrap(),
            &mut wfp,
            &NoGraph,
            &clock,
            &R,
            &[],
        )
        .unwrap();
        let r = e.apply(CUT, &[], "r", "ui").unwrap();
        e.confirm(r.policy_id, r.version, "ui").unwrap();
    }
    // 재시작: 뿌리 파일은 격리돼 없음
    let mut e = Engine::new(
        rusqlite::Connection::open(&path).unwrap(),
        &mut wfp,
        &NoGraph,
        &clock,
        &Gone,
        &[],
    )
    .unwrap();
    e.reconcile().unwrap();
    let before = e.store.filters_of(1).unwrap().len();
    // 자손(dropper)이 새 자식을 띄우면 보충 + 종료 대상
    let kill = e
        .on_process_start(
            7777,
            r"C:\Users\pjg\AppData\Local\Temp\stage2.exe",
            r"C:\Users\pjg\AppData\Local\Temp\dropper.exe",
        )
        .unwrap();
    assert_eq!(kill, vec![7777], "재시작 뒤에도 also:terminate 유지");
    assert_eq!(
        e.store.filters_of(1).unwrap().len(),
        before + 2,
        "보충 1개 = V4·V6"
    );
    // 손자의 자식도 (뿌리 확장이 저장돼 다음 재시작에도 남는다)
    drop(e);
    let mut e = Engine::new(
        rusqlite::Connection::open(&path).unwrap(),
        &mut wfp,
        &NoGraph,
        &clock,
        &Gone,
        &[],
    )
    .unwrap();
    e.reconcile().unwrap();
    let kill = e
        .on_process_start(
            7778,
            r"C:\Users\pjg\AppData\Local\Temp\stage3.exe",
            r"C:\Users\pjg\AppData\Local\Temp\stage2.exe",
        )
        .unwrap();
    assert_eq!(kill, vec![7778]);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 끊기(source=cut)는 descendants_of 없이 명시 목록만으로도 새 자손을 보충한다. 입력 YAML 로는 source 를 줄 수 없다.
#[test]
fn cut_source_with_explicit_list_fills_new_children() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000);
    let mut e = Engine::new(conn(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
    let y = "- name: cut-x\n  action: block\n  match: { direction: both, process: ['C:/Users/pjg/AppData/Local/Temp/payload.exe', 'C:/Windows/System32/cmd.exe'] }\n  also: [terminate]\n";
    // 같은 YAML 을 사용자 정책으로 넣으면 보충하지 않는다
    let r = e.apply(y, &[], "u", "ui").unwrap();
    assert!(e
        .on_process_start(
            10,
            r"C:\Temp\child.exe",
            r"C:\Users\pjg\AppData\Local\Temp\payload.exe"
        )
        .unwrap()
        .is_empty());
    e.rollback(r.policy_id, None, "ui").unwrap();
    // 끊기로 넣으면 보충 + 종료
    let r = e
        .apply_with_source(
            &y.replace("cut-x", "cut-y"),
            &[],
            "c",
            "ui",
            Some(dsl::model::Source::Cut),
        )
        .unwrap();
    e.confirm(r.policy_id, r.version, "ui").unwrap();
    assert_eq!(
        e.on_process_start(11, r"C:\Temp\child.exe", r"C:\Windows\System32\cmd.exe")
            .unwrap(),
        vec![11]
    );
    assert!(e.store.has_app(r.policy_id, r"C:\Temp\child.exe").unwrap());
    // 입력 YAML 의 source 는 거부 (서비스 전용)
    assert!(e
        .apply(
            &format!("{y}  source: cut\n").replace("cut-x", "cut-z"),
            &[],
            "z",
            "ui"
        )
        .is_err());
}

/// A19 결함 수정: 판 되돌리기(rollback to v) 뒤 그 판의 틈 메우기가 재시작 전까지 사라졌다.
#[test]
fn rollback_to_version_restores_that_versions_open_cond() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000);
    let mut e = Engine::new(conn(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
    let r1 = e.apply(WILD, &[], "1", "ui").unwrap();
    e.confirm(r1.policy_id, r1.version, "ui").unwrap();
    let r2 = e
        .apply(
            &WILD.replace("C:/Tools/*", "C:/Program Files/B/b.exe"),
            &[],
            "2",
            "ui",
        )
        .unwrap();
    e.confirm(r2.policy_id, r2.version, "ui").unwrap();
    // 2판은 와일드카드가 아니라 보충 없음
    let n = e.store.filters_of(r1.policy_id).unwrap().len();
    e.on_process_start(20, r"C:\Tools\new.exe", r"C:\Windows\explorer.exe")
        .unwrap();
    assert_eq!(e.store.filters_of(r1.policy_id).unwrap().len(), n);
    // 1판으로 되돌리면 C:\Tools\* 보충이 다시 동작
    e.rollback(r1.policy_id, Some(1), "ui").unwrap();
    let n = e.store.filters_of(r1.policy_id).unwrap().len();
    e.on_process_start(21, r"C:\Tools\new2.exe", r"C:\Windows\explorer.exe")
        .unwrap();
    assert_eq!(e.store.filters_of(r1.policy_id).unwrap().len(), n + 2);
}

/// A22 접점 결함: 벽시계는 UTC, 스케줄 요일·분만 로컬. 한국(UTC+9) PC 에서도 확인 시한은 UTC + 60초이고,
/// "평일 09:00~18:00" 스케줄은 로컬 09:00 에 켜진다.
#[test]
fn confirm_deadline_is_utc_and_schedule_uses_local_time() {
    let mut wfp = FakeWfp::default();
    // UTC 월요일 00:00 = 한국 월요일 09:00
    let clock = FakeClock::with_offset(MONDAY_0000, 9 * 3600);
    let mut e = Engine::new(conn(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
    let r = e.apply(SIMPLE, &[], "a", "ui").unwrap();
    assert_eq!(
        r.confirm_deadline,
        MONDAY_0000 + 60,
        "UI 로 나가는 시한은 UTC"
    );
    e.confirm(r.policy_id, r.version, "ui").unwrap();
    let sched = "- name: work\n  action: block\n  match: { direction: out, process: ['C:/Games/game.exe'] }\n  when: { days: [mon, tue, wed, thu, fri], time: '09:00-18:00' }\n";
    let r = e.apply(sched, &[], "b", "ui").unwrap();
    e.confirm(r.policy_id, r.version, "ui").unwrap();
    assert!(
        !e.store.filters_of(r.policy_id).unwrap().is_empty(),
        "로컬 09:00 → 켜짐 (UTC 로 보면 00:00 이라 꺼져 있어야 했을 것)"
    );
    // 로컬 18:00 (UTC 09:00) 에 꺼짐
    clock.advance(9 * 3600);
    e.tick().unwrap();
    assert!(e.store.filters_of(r.policy_id).unwrap().is_empty());
}

/// 21차 Q4: ip_family 가 없던 예전 형식의 행(명세 1개 = 행 1개 = 필터 1개)이 남아 있어도 재시작 대조가 정규화하고,
/// 이후 자가 치유·판 되돌리기·재대조가 중복·누락·무한 반복 없이 수렴한다.
#[test]
fn legacy_rows_without_ip_family_converge() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000);
    let dir = std::env::temp_dir().join(format!("engine-legacy-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("e.db");
    let _ = std::fs::remove_file(&path);
    {
        let mut e = Engine::new(
            rusqlite::Connection::open(&path).unwrap(),
            &mut wfp,
            &NoGraph,
            &clock,
            &R,
            &[],
        )
        .unwrap();
        e.apply(SIMPLE, &[], "r1", "ui").unwrap();
        e.confirm(1, 1, "ui").unwrap();
        e.apply(&SIMPLE.replace("b.exe", "c.exe"), &[], "r2", "ui")
            .unwrap();
        e.confirm(1, 2, "ui").unwrap();
        // 예전 상태 만들기: V6 행과 그 필터를 없애고, V4 행에서 ip_family 를 지운다 → 행 1개(두 체계 원함) = 필터 1개
        let rows = e.store.filters_of(1).unwrap();
        let v6 = rows
            .iter()
            .find(|r| r.spec.ip_family == Some(policy::spec::IpFamily::V6))
            .unwrap()
            .filter_id;
        e.store
            .conn
            .execute("DELETE FROM wfp_filters WHERE filter_id = ?1", [v6 as i64])
            .unwrap();
        e.store
            .conn
            .execute(
                "UPDATE wfp_filters SET spec_json = json_remove(spec_json, '$.ip_family')",
                [],
            )
            .unwrap();
    }
    assert!(wfp.external_delete(rows_v6_id(&wfp)));
    assert_eq!(wfp.filters.len(), 1, "예전 상태: 필터 1개");
    let mut e = Engine::new(
        rusqlite::Connection::open(&path).unwrap(),
        &mut wfp,
        &NoGraph,
        &clock,
        &R,
        &[],
    )
    .unwrap();
    e.reconcile().unwrap();
    let rows = e.store.filters_of(1).unwrap();
    assert_eq!(rows.len(), 2, "정규화: V4·V6 두 행 {rows:?}");
    assert!(rows.iter().all(|r| r.spec.ip_family.is_some()));
    // 판 되돌리기 (저장된 판 명세는 나누기 전 형식 — swap 이 나눈다)
    e.rollback(1, Some(1), "ui").unwrap();
    let rows = e.store.filters_of(1).unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows
        .iter()
        .all(|r| r.spec.ip_family.is_some()
            && r.spec.app_path.as_deref().unwrap().ends_with("b.exe")));
    let first = rows[0].filter_id;
    drop(e);
    // 서비스가 멈춘 사이 필터 하나가 지워짐 → 재시작 대조가 그 체계만 다시 넣는다
    assert!(wfp.external_delete(first));
    let mut e = Engine::new(
        rusqlite::Connection::open(&path).unwrap(),
        &mut wfp,
        &NoGraph,
        &clock,
        &R,
        &[],
    )
    .unwrap();
    assert_eq!(e.reconcile().unwrap(), (1, 0));
    assert_eq!(e.store.filters_of(1).unwrap().len(), 2);
    // 재대조는 아무것도 바꾸지 않는다 (무한 반복 없음)
    assert_eq!(e.reconcile().unwrap(), (0, 0));
    assert_eq!(e.reconcile().unwrap(), (0, 0));
    drop(e);
    assert_eq!(wfp.filters.len(), 2, "DB 와 BFE 일치");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 가짜 BFE 에서 V6 필터 ID
fn rows_v6_id(wfp: &FakeWfp) -> u64 {
    *wfp.filters
        .iter()
        .find(|(_, s)| s.ip_family == Some(policy::spec::IpFamily::V6))
        .unwrap()
        .0
}

/// 28차 Q2 후속: BFE 재시작·재부팅 뒤 영구 필터의 번호가 바뀌어도(문서: "runtime identifier") 키로 같은 필터임을 알아
/// 번호만 고친다 — 전에는 자기 필터 전부를 "기록에 없는 필터(변조 의심)"로 지우고 다시 넣었다
#[test]
fn reconcile_follows_filter_keys_when_bfe_renumbers() {
    let clock = FakeClock::new(MONDAY_0000);
    let mut wfp = FakeWfp::default();
    let dir = std::env::temp_dir().join(format!("engine-renum-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("engine.db");
    let _ = std::fs::remove_file(&path);
    {
        let mut e = Engine::new(
            rusqlite::Connection::open(&path).unwrap(),
            &mut wfp,
            &NoGraph,
            &clock,
            &R,
            &[],
        )
        .unwrap();
        e.apply(WILD, &[], "r", "ui").unwrap();
        e.confirm(1, 1, "ui").unwrap();
    }
    let before: Vec<u64> = wfp.filters.keys().copied().collect();
    let calls = wfp.calls;
    wfp.renumber_all();
    let after: Vec<u64> = wfp.filters.keys().copied().collect();
    assert!(
        before.iter().all(|id| !after.contains(id)),
        "흉내: 번호가 모두 바뀜"
    );
    let mut e = Engine::new(
        rusqlite::Connection::open(&path).unwrap(),
        &mut wfp,
        &NoGraph,
        &clock,
        &R,
        &[],
    )
    .unwrap();
    let (restored, orphans) = e.reconcile().unwrap();
    assert_eq!((restored, orphans), (0, 0), "재등록·고아 제거 없음");
    assert!(!e
        .events
        .iter()
        .any(|ev| ev.kind == "orphan_filters_removed"));
    assert!(e
        .events
        .iter()
        .any(|ev| ev.kind == "policy_filters_renumbered"));
    let mut db: Vec<u64> = e
        .store
        .all_filters()
        .unwrap()
        .iter()
        .map(|f| f.filter_id)
        .collect();
    db.sort();
    let mut live = after.clone();
    live.sort();
    assert_eq!(db, live, "DB 번호 = 지금 BFE 번호");
    drop(e);
    assert_eq!(wfp.calls, calls, "BFE 변경 호출 없음");
    // 번호를 고친 뒤 해제도 새 번호로 된다
    let mut e = Engine::new(
        rusqlite::Connection::open(&path).unwrap(),
        &mut wfp,
        &NoGraph,
        &clock,
        &R,
        &[],
    )
    .unwrap();
    e.reconcile().unwrap();
    e.rollback(1, None, "ui").unwrap();
    drop(e);
    assert!(wfp.filters.is_empty(), "{:?}", wfp.filters.keys());
    let _ = std::fs::remove_dir_all(&dir);
}

/// 키 열이 없던 예전 DB: 열을 더하고, 번호가 같은 필터는 대조 때 키를 채운다
#[test]
fn legacy_db_gets_filter_key_column_and_keys_filled() {
    let clock = FakeClock::new(MONDAY_0000);
    let mut wfp = FakeWfp::default();
    let c = conn();
    c.execute_batch("CREATE TABLE wfp_filters (filter_id INTEGER PRIMARY KEY, policy_id INTEGER NOT NULL, version INTEGER NOT NULL, spec_json TEXT NOT NULL, expires_at INTEGER);").unwrap();
    let mut e = Engine::new(c, &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
    e.apply(SIMPLE, &[], "r", "ui").unwrap();
    e.confirm(1, 1, "ui").unwrap();
    let n: i64 = e
        .store
        .conn
        .query_row(
            "SELECT COUNT(*) FROM wfp_filters WHERE filter_key IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n as usize, e.store.all_filters().unwrap().len());
    assert!(n > 0);
}

/// ACL 정책 관리(2026-11-06): 번호 붙은 정책 묶음 = "ACL" 기록 하나·한 트랜잭션, 번호 없는 여러 정책 문서는 거부
#[test]
fn acl_set_applies_as_one_record_and_multi_without_numbers_is_rejected() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000);
    let mut e = Engine::new(
        conn(),
        &mut wfp,
        &NoGraph,
        &clock,
        &R,
        &["story-firewall-svc.exe"],
    )
    .unwrap();
    let acl = "- name: acl.1\n  priority: 1\n  action: allow\n  match: { direction: out, remote_ip: [10.0.0.5], protocol: tcp, remote_port: [443] }\n- name: acl.2\n  priority: 2\n  action: block\n  match: { direction: out, remote_ip: [10.0.0.0/24] }\n";
    let r = e.apply(acl, &[], "acl-1", "ui").unwrap();
    // 두 규칙 모두 IPv4 주소 → V4 필터만: 허용 1 + 차단 1(tcp·udp 는 한 필터의 OR 조건)
    assert_eq!(r.filters, 2, "{r:?}");
    let p = e.store.policy(r.policy_id).unwrap().unwrap();
    assert_eq!(p.name, engine::ACL_RECORD_NAME);
    let fs = e.store.filters_of(r.policy_id).unwrap();
    let w = |name: &str| {
        fs.iter()
            .find(|f| f.spec.name == name)
            .and_then(|f| f.spec.weight)
            .unwrap()
    };
    assert!(w("acl.1") > w("acl.2"), "번호 1 이 먼저");
    // 규칙을 바꿔 다시 적용하면 같은 ACL 기록의 2판(통째 교체)
    let r2 = e
        .apply(&acl.replace("10.0.0.5", "10.0.0.6"), &[], "acl-2", "ui")
        .unwrap();
    assert_eq!((r2.policy_id, r2.version), (r.policy_id, 2));
    // 번호 없는 여러 정책: 전에는 첫 정책만 조용히 적용됐다 → 거부
    let multi = "- name: a\n  action: block\n  match: { direction: out, remote_ip: [10.0.1.1] }\n- name: b\n  action: block\n  match: { direction: out, remote_ip: [10.0.1.2] }\n";
    assert!(matches!(
        e.apply(multi, &[], "m-1", "ui"),
        Err(EngineError::Invalid(_))
    ));
    // ACL 규칙에 기한은 안 된다(묶음 전체가 한 판)
    let exp = "- name: acl.1\n  priority: 1\n  action: block\n  match: { direction: out, remote_ip: [10.0.2.1] }\n  expires: 10m\n";
    assert!(matches!(
        e.apply(exp, &[], "x-1", "ui"),
        Err(EngineError::Invalid(_))
    ));
}

/// 접점 시험: 정책 화면(ui/src/screens/acl.ts aclToYaml)이 만든 꼴 그대로 — JSON flow mapping, 따옴표 이름, 문자열 포트
#[test]
fn acl_yaml_from_ui_is_accepted() {
    let mut wfp = FakeWfp::default();
    let clock = FakeClock::new(MONDAY_0000);
    let mut e = Engine::new(
        conn(),
        &mut wfp,
        &NoGraph,
        &clock,
        &R,
        &["story-firewall-svc.exe"],
    )
    .unwrap();
    let ui = r#"- name: "acl.1"
  priority: 1
  action: allow
  match: {"direction":"out","interface":"Wi-Fi","protocol":"tcp","local_ip":["192.168.0.10"],"remote_ip":["10.0.0.5"],"remote_port":["443"]}
- name: "acl.2"
  priority: 2
  action: block
  match: {"direction":"both","remote_ip":["10.0.0.0/24"],"remote_port":["8000-8100"]}
- name: "acl.3"
  priority: 3
  action: block
  match: {"direction":"in","protocol":"icmp","remote_ip":["203.0.113.0/24"]}
"#;
    let r = e.apply(ui, &[], "ui-acl", "ui").unwrap();
    let fs = e.store.filters_of(r.policy_id).unwrap();
    // acl.1 V4 허용 1 · acl.2 나감·들어옴 V4 2 · acl.3 들어옴 ICMP V4 1
    assert_eq!(fs.len(), 4, "{fs:?}");
    let a1 = fs.iter().find(|f| f.spec.name == "acl.1").unwrap();
    assert_eq!(a1.spec.interface.as_deref(), Some("Wi-Fi"));
    assert_eq!(a1.spec.local_v4.len(), 1);
    let a3 = fs.iter().find(|f| f.spec.name == "acl.3").unwrap();
    assert_eq!(a3.spec.protocols, vec![1]);
    // 38차 Q1②: ICMP 는 echo(Type 0·8)만 — 오류 메시지(Type 3 경로 MTU 등)는 막지 않는다
    let types: Vec<(u16, u16)> = a3.spec.local_ports.iter().map(|r| (r.lo, r.hi)).collect();
    assert_eq!(types, vec![(0, 0), (8, 8)]);
    assert!(a3.spec.remote_ports.is_empty());
}

/// 37차 Q2: 어댑터 재설치로 LUID 가 바뀌면 서비스 시작 대조가 인터페이스 조건 필터를 지금 별칭으로 다시 건다.
/// 별칭이 사라졌으면 옛 필터를 남기고(트랜잭션 실패) 경고 사건만 — 시작 대조는 멈추지 않는다
#[test]
fn reconcile_rebinds_interface_filters_to_current_luid() {
    let clock = FakeClock::new(MONDAY_0000);
    let mut wfp = FakeWfp::default();
    wfp.luid.insert("Wi-Fi".into(), 7);
    let dir = std::env::temp_dir().join(format!("engine-rebind-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("engine.db");
    let _ = std::fs::remove_file(&path);
    let acl = "- name: acl.1\n  priority: 1\n  action: block\n  match: { direction: out, interface: Wi-Fi, remote_ip: [10.0.0.5] }\n- name: acl.2\n  priority: 2\n  action: block\n  match: { direction: out, remote_ip: [10.0.0.6] }\n";
    let pid = {
        let mut e = Engine::new(
            rusqlite::Connection::open(&path).unwrap(),
            &mut wfp,
            &NoGraph,
            &clock,
            &R,
            &[],
        )
        .unwrap();
        let r = e.apply(acl, &[], "a", "ui").unwrap();
        e.confirm(r.policy_id, 1, "ui").unwrap();
        r.policy_id
    };
    let iface_id = |w: &FakeWfp| {
        w.filters
            .iter()
            .find(|(_, s)| s.interface.is_some())
            .map(|(id, _)| *id)
            .unwrap()
    };
    assert_eq!(wfp.bound[&iface_id(&wfp)], 7);
    // 서비스가 내려간 사이 어댑터 재설치 → 같은 별칭, 새 LUID
    wfp.luid.insert("Wi-Fi".into(), 9);
    {
        let mut e = Engine::new(
            rusqlite::Connection::open(&path).unwrap(),
            &mut wfp,
            &NoGraph,
            &clock,
            &R,
            &[],
        )
        .unwrap();
        e.reconcile().unwrap();
        assert_eq!(e.store.filters_of(pid).unwrap().len(), 2, "필터 수 그대로");
    }
    assert_eq!(wfp.filters.len(), 2, "옛 필터를 남기지 않는다");
    assert_eq!(wfp.bound[&iface_id(&wfp)], 9, "새 LUID 로 다시 걸림");
    // 별칭이 사라짐 → 옛 필터 유지 + 경고, 대조는 계속
    wfp.missing_ifaces.insert("Wi-Fi".into());
    let before = iface_id(&wfp);
    let mut e = Engine::new(
        rusqlite::Connection::open(&path).unwrap(),
        &mut wfp,
        &NoGraph,
        &clock,
        &R,
        &[],
    )
    .unwrap();
    e.reconcile().unwrap();
    assert!(e
        .events
        .iter()
        .any(|ev| ev.kind == "policy_interface_missing" && ev.detail.contains("Wi-Fi")));
    assert_eq!(e.store.filters_of(pid).unwrap().len(), 2);
    drop(e);
    assert_eq!(iface_id(&wfp), before);
}

/// 대시보드 개편안 3판 1-1: 긴급 차단 필터는 영구가 아니라 재부팅하면 사라진다. 재시작 대조(reconcile)는
/// 그 필터를 되살리지 않고 정책을 만료로 닫아야 한다(자가 치유가 PC 를 다시 가두지 않게).
/// 다른 정책의 사라진 필터는 지금처럼 되살린다.
#[test]
fn emergency_filters_lost_on_reboot_are_not_restored() {
    let clock = FakeClock::new(MONDAY_0000);
    let mut wfp = FakeWfp::default();
    let dir = std::env::temp_dir().join(format!("engine-emg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("engine.db");
    let _ = std::fs::remove_file(&path);
    let specs = policy::emergency::plan(&policy::emergency::Input {
        own_images: vec![r"C:\Program Files\Story Firewall\story-firewall-svc.exe".into()],
        remote_tools: vec![],
        rdp_clients: vec![],
        ..Default::default()
    });
    let (emg_ids, other_ids) = {
        let mut e = Engine::new(
            rusqlite::Connection::open(&path).unwrap(),
            &mut wfp,
            &NoGraph,
            &clock,
            &R,
            &[],
        )
        .unwrap();
        e.apply(SIMPLE, &[], "r1", "ui").unwrap();
        e.confirm(1, 1, "ui").unwrap();
        // 조건 없는 허용이 섞이면 거부
        let mut bad = specs.clone();
        let mut open = bad[0].clone();
        open.action = policy::spec::Action::Permit;
        bad.push(open);
        assert!(matches!(
            e.apply_emergency(&bad, 30, "r0", "ui"),
            Err(EngineError::Guard(_))
        ));
        // 기한 범위 밖 거부
        assert!(e.apply_emergency(&specs, 0, "r9", "ui").is_err());
        let r = e.apply_emergency(&specs, 30, "r2", "ui").unwrap();
        e.confirm(r.policy_id, r.version, "ui").unwrap();
        let (id, _, exp, st) = e.emergency_status().unwrap().unwrap();
        assert_eq!(
            (id, st, exp),
            (r.policy_id, State::Confirmed, MONDAY_0000 + 1800)
        );
        let emg: Vec<u64> = e
            .store
            .filters_of(r.policy_id)
            .unwrap()
            .iter()
            .map(|f| f.filter_id)
            .collect();
        let other: Vec<u64> = e
            .store
            .filters_of(1)
            .unwrap()
            .iter()
            .map(|f| f.filter_id)
            .collect();
        (emg, other)
    };
    // 재부팅: 긴급 차단 필터는 전부 사라짐(비영구), 다른 정책 필터 하나도 외부 삭제
    for id in &emg_ids {
        assert!(wfp.external_delete(*id));
    }
    assert!(wfp.external_delete(other_ids[0]));
    let mut e = Engine::new(
        rusqlite::Connection::open(&path).unwrap(),
        &mut wfp,
        &NoGraph,
        &clock,
        &R,
        &[],
    )
    .unwrap();
    let (restored, _) = e.reconcile().unwrap();
    assert_eq!(restored, 1, "다른 정책 필터만 되살림");
    assert!(
        e.emergency_status().unwrap().is_none(),
        "긴급 차단은 만료로 닫힘"
    );
    assert!(e.events.iter().any(|ev| ev.kind == "emergency_off"));
}

/// UI 명세 4판 3-1 [연장 30분]: 확인된 긴급 차단의 만료만 늦춘다. 필터는 그대로, 확인 전에는 거부, 하루 상한, 같은 요청은 한 번만
#[test]
fn emergency_extend_moves_only_expiry() {
    let clock = FakeClock::new(MONDAY_0000);
    let mut wfp = FakeWfp::default();
    let specs = policy::emergency::plan(&policy::emergency::Input {
        own_images: vec![r"C:\Program Files\Story Firewall\story-firewall-svc.exe".into()],
        remote_tools: vec![],
        rdp_clients: vec![],
        ..Default::default()
    });
    let mut e = Engine::new(
        rusqlite::Connection::open_in_memory().unwrap(),
        &mut wfp,
        &NoGraph,
        &clock,
        &R,
        &[],
    )
    .unwrap();
    // 걸린 것이 없으면 거부
    assert!(e.extend_emergency(30, "x0", "ui").is_err());
    let r = e.apply_emergency(&specs, 30, "a1", "ui").unwrap();
    // 60초 확인 전에는 늘리지 않는다
    assert!(matches!(
        e.extend_emergency(30, "x1", "ui"),
        Err(EngineError::BadState(_))
    ));
    e.confirm(r.policy_id, r.version, "ui").unwrap();
    let before: Vec<u64> = e
        .store
        .filters_of(r.policy_id)
        .unwrap()
        .iter()
        .map(|f| f.filter_id)
        .collect();
    let exp = e.extend_emergency(30, "x2", "ui").unwrap();
    assert_eq!(exp, MONDAY_0000 + 3600);
    // 같은 요청 번호 다시 = 같은 결과, 두 번 늘리지 않음
    assert_eq!(e.extend_emergency(30, "x2", "ui").unwrap(), exp);
    let (_, ver, exp2, st) = e.emergency_status().unwrap().unwrap();
    assert_eq!(
        (exp2, st, ver),
        (exp, State::Confirmed, r.version),
        "판·상태 그대로"
    );
    let after: Vec<u64> = e
        .store
        .filters_of(r.policy_id)
        .unwrap()
        .iter()
        .map(|f| f.filter_id)
        .collect();
    assert_eq!(before, after, "필터는 바꾸지 않는다");
    // 범위 밖 분
    assert!(e.extend_emergency(0, "x3", "ui").is_err());
    assert!(e.extend_emergency(121, "x4", "ui").is_err());
    // 하루 상한: 여러 번 늘려도 지금 + 1440분을 넘지 않는다
    for i in 0..30 {
        let _ = e.extend_emergency(120, &format!("y{i}"), "ui");
    }
    let (_, _, exp3, _) = e.emergency_status().unwrap().unwrap();
    assert_eq!(exp3, MONDAY_0000 + 1440 * 60);
    assert!(e.extend_emergency(30, "z", "ui").is_err(), "이미 최대");
    // 45차 답변 Q5: 시간이 지나도 누적 상한은 "걸린 때부터 하루" — 20시간 뒤에 늘려도 그 너머로 가지 않는다
    clock.advance(20 * 3600);
    assert!(
        e.extend_emergency(120, "z2", "ui").is_err(),
        "걸린 때부터 하루가 상한"
    );
    let (_, _, exp4, _) = e.emergency_status().unwrap().unwrap();
    assert_eq!(exp4, MONDAY_0000 + 1440 * 60);
}

/// 차단 목록: 바뀐 묶음만 한 트랜잭션으로, 실패하면 옛 필터 유지, 지워지면 되살림, 재시작 대조가 고아로 지우지 않음
#[test]
fn threat_filters_swap_heal_and_survive_reconcile() {
    fn spec(n: u8) -> (String, policy::spec::BlockSpec) {
        let mut s = policy::spec::BlockSpec::app(
            &format!("차단 목록 {n}"),
            "",
            policy::spec::Direction::Out,
        );
        s.app_path = None;
        s.threat = true;
        s.remote_v4.push(policy::spec::V4Range {
            lo: std::net::Ipv4Addr::new(45, n, 0, 1),
            hi: std::net::Ipv4Addr::new(45, n, 0, 1),
        });
        (format!("d{n}"), s)
    }
    let clock = FakeClock::new(MONDAY_0000);
    let path = std::env::temp_dir().join(format!("sf-eng-threat-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let open = || rusqlite::Connection::open(&path).unwrap();
    let mut wfp = FakeWfp::default();
    {
        let mut e = Engine::new(open(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
        assert_eq!(e.sync_threat(&[spec(1), spec(2), spec(3)]).unwrap(), (3, 0));
        assert_eq!(e.sync_threat(&[spec(1), spec(2), spec(3)]).unwrap(), (0, 0));
        assert_eq!(e.sync_threat(&[spec(1), spec(3), spec(4)]).unwrap(), (1, 1));
        // 정책 필터와 섞이지 않는다
        e.apply(SIMPLE, &[], "r", "ui").unwrap();
        e.confirm(1, 1, "ui").unwrap();
        // 조건 없는(전체 차단) 명세는 거부
        let mut all = spec(9);
        all.1.remote_v4.clear();
        assert!(e.sync_threat(&[all]).is_err());
    }
    assert_eq!(wfp.log.last(), Some(&(0, 2)));
    // 나눠 걸기: 새 것부터 정한 수만큼 걸고, 옛 것은 새 것이 모두 걸린 마지막 차례에 지운다
    {
        let mut e = Engine::new(open(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
        e.threat_step = 2;
        let want = [spec(1), spec(11), spec(12), spec(13), spec(14), spec(15)];
        assert_eq!(e.sync_threat(&want).unwrap(), (2, 0));
        assert!(e.threat_more);
        assert_eq!(e.store.threat_rows().unwrap().len(), 5, "옛 것도 적혀 있다");
        assert_eq!(e.sync_threat(&want).unwrap(), (2, 0));
        assert!(e.threat_more);
        assert_eq!(e.sync_threat(&want).unwrap(), (1, 2));
        assert!(!e.threat_more);
        assert_eq!(e.sync_threat(&want).unwrap(), (0, 0));
        e.threat_step = usize::MAX;
        assert_eq!(e.sync_threat(&[spec(1), spec(3), spec(4)]).unwrap(), (2, 5));
    }
    // 재부팅처럼 번호가 바뀌고 하나는 밖에서 지워짐
    wfp.renumber_all();
    let gone = *wfp
        .filters
        .iter()
        .find(|(_, s)| s.name == "차단 목록 3")
        .unwrap()
        .0;
    wfp.external_delete(gone);
    {
        let mut e = Engine::new(open(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
        assert_eq!(e.reconcile().unwrap(), (0, 0), "고아·변조로 보지 않는다");
        assert_eq!(
            e.sync_threat(&[spec(1), spec(3), spec(4)]).unwrap(),
            (1, 0),
            "지워진 것만 다시"
        );
    }
    assert_eq!(wfp.filters.values().filter(|s| s.threat).count(), 3);
    // 적용이 실패하면 옛것 그대로
    wfp.fail_on_call = Some(wfp.calls + 1);
    {
        let mut e = Engine::new(open(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
        assert!(e.sync_threat(&[spec(7)]).is_err());
        assert_eq!(e.store.threat_rows().unwrap().len(), 3);
        // 끄면 모두 지우고 정책 필터는 남는다
        assert_eq!(e.sync_threat(&[]).unwrap(), (0, 3));
    }
    assert_eq!(wfp.filters.len(), 2);
    let _ = std::fs::remove_file(&path);
}

// 재부팅 뒤 번호가 다른 필터와 겹치는 경우(2차 검수)
#[test]
fn policy_survives_renumber_with_many_threat_filters() {
    fn spec(n: u8) -> (String, policy::spec::BlockSpec) {
        let mut s = policy::spec::BlockSpec::app(
            &format!("차단 목록 {n}"),
            "",
            policy::spec::Direction::Out,
        );
        s.app_path = None;
        s.threat = true;
        s.remote_v4.push(policy::spec::V4Range {
            lo: std::net::Ipv4Addr::new(45, n, 0, 1),
            hi: std::net::Ipv4Addr::new(45, n, 0, 1),
        });
        (format!("d{n}"), s)
    }
    for with_threat in [false, true] {
        let clock = FakeClock::new(MONDAY_0000);
        let path = std::env::temp_dir().join(format!(
            "sf-eng-brk-{}-{with_threat}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let open = || rusqlite::Connection::open(&path).unwrap();
        let mut wfp = FakeWfp::default();
        let want: Vec<_> = if with_threat {
            (0..20).map(spec).collect()
        } else {
            vec![]
        };
        {
            let mut e = Engine::new(open(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
            e.apply(SIMPLE, &[], "r", "ui").unwrap();
            e.confirm(1, 1, "ui").unwrap();
            e.sync_threat(&want).unwrap();
        }
        let pol = |w: &FakeWfp| w.filters.values().filter(|s| !s.threat).count();
        let before = pol(&wfp);
        // 재부팅: 모든 필터가 5칸 밀린 번호를 받는다
        let old = std::mem::take(&mut wfp.filters);
        let mut keys = std::mem::take(&mut wfp.keys);
        for (id, s) in old {
            wfp.filters.insert(id + 5, s);
            if let Some(k) = keys.remove(&id) {
                wfp.keys.insert(id + 5, k);
            }
        }
        wfp.next_id += 5;
        {
            let mut e = Engine::new(open(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
            let rec = e.reconcile();
            let syn = e.sync_threat(&want);
            eprintln!("threat={with_threat} reconcile={rec:?} sync={syn:?}");
        }
        eprintln!(
            "policy filters before={before} after={} threat={}",
            pol(&wfp),
            wfp.filters.len() - pol(&wfp)
        );
        assert_eq!(
            pol(&wfp),
            before,
            "threat={with_threat}: 정책 필터가 사라졌다"
        );
    }
}

fn tspec(n: u8) -> (String, policy::spec::BlockSpec) {
    let mut s =
        policy::spec::BlockSpec::app(&format!("차단 목록 {n}"), "", policy::spec::Direction::Out);
    s.app_path = None;
    s.threat = true;
    s.remote_v4.push(policy::spec::V4Range {
        lo: std::net::Ipv4Addr::new(45, n, 0, 1),
        hi: std::net::Ipv4Addr::new(45, n, 0, 1),
    });
    (format!("d{n}"), s)
}
fn shift(w: &mut FakeWfp, by: i64) {
    let old = std::mem::take(&mut w.filters);
    let mut keys = std::mem::take(&mut w.keys);
    for (id, s) in old {
        let n = (id as i64 + by) as u64;
        w.filters.insert(n, s);
        if let Some(k) = keys.remove(&id) {
            w.keys.insert(n, k);
        }
    }
    w.next_id = (w.next_id as i64 + by) as u64;
}
fn scenario(name: &str, threats: u8, add_only: bool, by: i64) {
    let clock = FakeClock::new(MONDAY_0000);
    let path = std::env::temp_dir().join(format!("sf-eng-{name}-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let open = || rusqlite::Connection::open(&path).unwrap();
    let mut wfp = FakeWfp::default();
    wfp.next_id = 1000;
    let mut want: Vec<_> = (0..threats).map(tspec).collect();
    {
        let mut e = Engine::new(open(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
        e.sync_threat(&want).unwrap();
        if add_only {
            assert!(e.add_threat(&[&[tspec(100)]]).is_empty());
            want.push(tspec(100));
        }
        e.apply(SIMPLE, &[], "r", "ui").unwrap();
        e.confirm(1, 1, "ui").unwrap();
    }
    let pol = |w: &FakeWfp| w.filters.values().filter(|s| !s.threat).count();
    let before = pol(&wfp);
    shift(&mut wfp, by);
    let (rec, syn, st);
    {
        let mut e = Engine::new(open(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
        rec = format!("{:?}", e.reconcile());
        if !add_only {
            want.pop();
        } else {
            want.retain(|x| x.0 != "d100");
        }
        syn = format!("{:?}", e.sync_threat(&want));
        st = format!("{:?}", e.store.policy(1).unwrap().map(|p| p.state));
    }
    eprintln!("{name}: reconcile={rec} sync={syn} policy={st} filters before={before} after={} threat={} want={}", pol(&wfp), wfp.filters.len() - pol(&wfp), want.len());
    assert_eq!(pol(&wfp), before, "정책 필터가 사라졌다");
    assert_eq!(wfp.filters.len() - before, want.len());
}
#[test]
fn policy_alone_renumbered() {
    scenario("p0", 0, false, -5);
}
#[test]
fn policy_renumbered_onto_threat_ids() {
    scenario("p20", 20, false, 5);
}
#[test]
fn null_key_row_hits_policy_filter() {
    scenario("null1", 0, true, -1);
}
#[test]
fn null_key_row_hits_keyed_threat() {
    scenario("null2", 20, true, 1);
}
#[test]
fn null_key_row_hits_policy_filter2() {
    scenario("null3", 20, true, -1);
}

// 3차 검수가 찾은 결함의 재현 시험
fn r3_two(name: &str, null_keys: bool, f: impl FnOnce(&mut FakeWfp)) {
    let clock = FakeClock::new(MONDAY_0000);
    let path = std::env::temp_dir().join(format!("sf-r3-{name}-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let open = || rusqlite::Connection::open(&path).unwrap();
    let mut wfp = FakeWfp::default();
    wfp.next_id = 1000;
    let second = SIMPLE
        .replace("block-b", "block-c")
        .replace("b.exe", "c.exe");
    {
        let mut e = Engine::new(open(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
        for (i, y) in [SIMPLE, &second].iter().enumerate() {
            e.apply(y, &[], &format!("r{i}"), "ui").unwrap();
            e.confirm(i as i64 + 1, 1, "ui").unwrap();
        }
        if null_keys {
            e.store
                .conn
                .execute("UPDATE wfp_filters SET filter_key = NULL", [])
                .unwrap();
        }
    }
    let names = |w: &FakeWfp| {
        let mut v: Vec<String> = w
            .filters
            .values()
            .map(|s| format!("{:?} {:?}", s.app_path, s.ip_family))
            .collect();
        v.sort();
        v
    };
    let before = names(&wfp);
    f(&mut wfp);
    for round in 0..2 {
        let mut e = Engine::new(open(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
        let r = e.reconcile();
        let rows = e.store.all_filters().unwrap().len();
        drop(e);
        eprintln!(
            "{name} round{round}: {r:?} rows={rows}\n  before={before:#?}\n  after={:#?}",
            names(&wfp)
        );
        assert_eq!(
            names(&wfp),
            before,
            "{name} round{round}: 정책 필터가 달라졌다"
        );
    }
}
#[test]
fn r3_null_keys_shifted_by_one() {
    r3_two("null-shift", true, |w| shift(w, 1));
}
#[test]
fn r3_null_keys_shifted_far() {
    r3_two("null-far", true, |w| shift(w, 100));
}
#[test]
fn r3_all_filters_gone_and_ids_restart_on_old_numbers() {
    r3_two("gone-reuse", false, |w| {
        w.filters.clear();
        w.keys.clear();
        w.next_id = 1001;
    });
}
#[test]
fn r3_some_filters_gone_and_new_ids_hit_vacant_old_rows() {
    // 앞 정책 필터만 살아남고(번호는 바뀜) 뒤 것은 사라짐, 새 번호가 사라진 줄의 옛 번호 위로 온다
    r3_two("part-reuse", false, |w| {
        for i in [1002u64, 1003, 1004] {
            w.external_delete(i);
        }
        shift(w, 1);
        w.next_id = 1002;
    });
}

fn r3_emergency(name: &str, null_keys: bool, by: i64) {
    let clock = FakeClock::new(MONDAY_0000);
    let path = std::env::temp_dir().join(format!("sf-r3-{name}-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let open = || rusqlite::Connection::open(&path).unwrap();
    let mut wfp = FakeWfp::default();
    wfp.next_id = 1000;
    let mut em = policy::spec::BlockSpec::app("긴급", "C:/x.exe", policy::spec::Direction::Out);
    em.emergency = true;
    let eid;
    {
        let mut e = Engine::new(open(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
        let r = e.apply_emergency(&[em], 30, "e", "ui").unwrap();
        e.confirm(r.policy_id, r.version, "ui").unwrap();
        eid = r.policy_id;
        let r = e.apply(SIMPLE, &[], "r", "ui").unwrap();
        e.confirm(r.policy_id, r.version, "ui").unwrap();
        e.sync_threat(&[tspec(1), tspec(2)]).unwrap();
        if null_keys {
            e.store
                .conn
                .execute("UPDATE wfp_filters SET filter_key = NULL", [])
                .unwrap();
        }
    }
    for i in [1001u64, 1002] {
        wfp.external_delete(i);
    }
    shift(&mut wfp, by);
    let (rec, syn, st);
    {
        let mut e = Engine::new(open(), &mut wfp, &NoGraph, &clock, &R, &[]).unwrap();
        rec = format!("{:?}", e.reconcile());
        syn = format!("{:?}", e.sync_threat(&[tspec(1), tspec(2)]));
        st = e.store.policy(eid).unwrap().unwrap().state;
    }
    let pol: Vec<_> = wfp
        .filters
        .values()
        .filter(|s| !s.threat)
        .map(|s| (s.app_path.clone(), s.ip_family, s.emergency))
        .collect();
    eprintln!(
        "{name}: rec={rec} sync={syn} emergency={st:?} 정책필터={pol:?} 목록={}",
        wfp.filters.values().filter(|s| s.threat).count()
    );
    assert_eq!(st, State::Expired, "긴급 차단 상태");
    assert!(pol.len() == 2 && pol.iter().all(|p| !p.2) && pol[0].1 != pol[1].1);
}
#[test]
fn r3_emergency_ids_taken_by_policy() {
    r3_emergency("em1", false, -2);
}
#[test]
fn r3_emergency_ids_taken_by_threat() {
    r3_emergency("em2", false, -4);
}
#[test]
fn r3_emergency_null_keys_ids_taken_by_policy() {
    r3_emergency("em3", true, -2);
}

// 4차 검수가 찾은 결함의 재현 시험
use engine::backend::WfpBackend;
const R4_MULTI: &str = "- name: multi\n  action: block\n  match: { direction: out, process: ['C:/P/a.exe','C:/P/b.exe','C:/P/c.exe'] }\n";
fn r4_path(n: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("sf-r4-{n}-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}
fn r4_names(w: &FakeWfp) -> Vec<String> {
    let mut v: Vec<String> = w
        .filters
        .iter()
        .map(|(_, s)| {
            format!(
                "{} {:?}{}",
                s.app_path.clone().unwrap_or(s.name.clone()),
                s.ip_family.unwrap(),
                if s.emergency { " 긴급" } else { "" }
            )
        })
        .collect();
    v.sort();
    v
}
/// 키를 못 적은 줄 + 한 정책의 여러 프로그램(이름표가 같다) + 재부팅으로 번호가 조금 밀림
#[test]
fn keyless_same_label_shifted() {
    let clock = FakeClock::new(MONDAY_0000);
    let p = r4_path("lab");
    let open = || rusqlite::Connection::open(&p).unwrap();
    let mut w = FakeWfp::default();
    w.next_id = 1000;
    {
        let mut e = Engine::new(open(), &mut w, &NoGraph, &clock, &R, &[]).unwrap();
        e.apply(R4_MULTI, &[], "r", "ui").unwrap();
        e.confirm(1, 1, "ui").unwrap();
        e.store
            .conn
            .execute("UPDATE wfp_filters SET filter_key = NULL", [])
            .unwrap();
    }
    let before = r4_names(&w);
    shift(&mut w, 2);
    for i in 0..3 {
        let mut e = Engine::new(open(), &mut w, &NoGraph, &clock, &R, &[]).unwrap();
        let r = e.reconcile();
        let db: Vec<String> = e
            .store
            .all_filters()
            .unwrap()
            .iter()
            .map(|r| {
                format!(
                    "{} {:?}",
                    r.spec.app_path.clone().unwrap(),
                    r.spec.ip_family.unwrap()
                )
            })
            .collect();
        drop(e);
        eprintln!("재시작{i} {r:?}\n DB={db:?}\n WFP={:?}", r4_names(&w));
    }
    assert_eq!(r4_names(&w), before, "정책 필터가 사라지거나 겹쳤다");
}
/// 다시 넣을 수 없는 필터 하나가 시작 대조 전체를 매번 멈추는가
#[test]
fn one_unrestorable_filter_blocks_every_reconcile() {
    let clock = FakeClock::new(MONDAY_0000);
    let p = r4_path("abort");
    let open = || rusqlite::Connection::open(&p).unwrap();
    let mut w = FakeWfp::default();
    let bad = "- name: bad\n  action: block\n  match: { direction: out, process: ['C:/P/gone.exe'], interface: 'Wi-Fi' }\n";
    let (id2, st);
    {
        let mut e = Engine::new(open(), &mut w, &NoGraph, &clock, &R, &[]).unwrap();
        let r = e.apply(bad, &[], "r1", "ui");
        eprintln!("{r:?}");
        e.confirm(1, 1, "ui").unwrap();
        // 확인하지 않은 정책(재시작하면 되돌려야 한다)
        id2 = e.apply(SIMPLE, &[], "r2", "ui").unwrap().policy_id;
    }
    let ids: Vec<u64> = w
        .filters
        .iter()
        .filter(|x| x.1.interface.is_some())
        .map(|x| *x.0)
        .collect();
    for i in ids {
        w.external_delete(i);
    }
    w.missing_ifaces.insert("Wi-Fi".into());
    for i in 0..3 {
        let mut e = Engine::new(open(), &mut w, &NoGraph, &clock, &R, &[]).unwrap();
        let r = e.reconcile();
        eprintln!(
            "재시작{i}: {r:?} 미확인 정책={:?}",
            e.store.policy(id2).unwrap().unwrap().state
        );
    }
    {
        let e = Engine::new(open(), &mut w, &NoGraph, &clock, &R, &[]).unwrap();
        st = e.store.policy(id2).unwrap().unwrap().state;
    }
    assert_eq!(
        st,
        State::RolledBack,
        "세 번 다시 시작해도 미확인 정책이 되돌려지지 않는다"
    );
}
fn r4_live(
    n: &str,
    by: i64,
    act: impl FnOnce(&mut Engine),
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let clock = FakeClock::new(MONDAY_0000);
    let p = r4_path(n);
    let open = || rusqlite::Connection::open(&p).unwrap();
    let w = std::sync::Arc::new(std::sync::Mutex::new(FakeWfp::default()));
    w.lock().unwrap().next_id = 1000;
    let second = SIMPLE
        .replace("block-b", "block-c")
        .replace("b.exe", "c.exe");
    let mut h = R4W(w.clone());
    let (before, mid);
    {
        let mut e = Engine::new(open(), &mut h, &NoGraph, &clock, &R, &[]).unwrap();
        for (i, y) in [SIMPLE, &second].iter().enumerate() {
            e.apply(y, &[], &format!("r{i}"), "ui").unwrap();
            e.confirm(i as i64 + 1, 1, "ui").unwrap();
        }
        before = r4_names(&w.lock().unwrap());
        shift(&mut w.lock().unwrap(), by); // 도는 중 BFE 만 재시작
        act(&mut e);
        eprintln!("동기화 전 {:?}", r4_names(&w.lock().unwrap()));
        eprintln!("sync={:?}", e.sync_threat(&[]));
        mid = r4_names(&w.lock().unwrap());
    }
    let mut e = Engine::new(open(), &mut h, &NoGraph, &clock, &R, &[]).unwrap();
    eprintln!("reconcile={:?}", e.reconcile());
    for id in 1..4 {
        if let Some(x) = e.store.policy(id).unwrap() {
            eprintln!(
                "정책 {} {:?} 필터기록 {}",
                x.name,
                x.state,
                e.store.filter_count(id).unwrap()
            );
        }
    }
    drop(e);
    let after = r4_names(&w.lock().unwrap());
    eprintln!("before={before:?}\nmid={mid:?}\nafter={after:?}");
    (before, mid, after)
}
struct R4W(std::sync::Arc<std::sync::Mutex<FakeWfp>>);
impl WfpBackend for R4W {
    fn replace(&mut self, r: &[u64], a: &[policy::spec::BlockSpec]) -> Result<Vec<u64>, String> {
        self.0.lock().unwrap().replace(r, a)
    }
    fn list_ours(&mut self) -> Result<Vec<u64>, String> {
        self.0.lock().unwrap().list_ours()
    }
    fn list_keys(&mut self) -> Result<Vec<(u64, String)>, String> {
        self.0.lock().unwrap().list_keys()
    }
    fn list_labels(&mut self) -> Result<Vec<(u64, String)>, String> {
        self.0.lock().unwrap().list_labels()
    }
    fn list_threat(&mut self) -> Result<Vec<(u64, String)>, String> {
        self.0.lock().unwrap().list_threat()
    }
}
/// BFE 만 재시작한 뒤 5분 안에 정책 하나를 되돌림
#[test]
fn live_renumber_then_rollback() {
    let (_, mid, _) = r4_live("rb", 2, |e| e.rollback(2, None, "ui").unwrap());
    assert!(
        mid.iter().all(|x| x.to_lowercase().contains("b.exe")) && mid.len() == 2,
        "되돌린 c 가 남고 b 가 사라짐: {mid:?}"
    );
}
/// BFE 만 재시작한 뒤 5분 안에 새 정책 적용
#[test]
fn live_renumber_then_apply() {
    let (before, _, after) = r4_live("ap", -2, |e| {
        let y = SIMPLE
            .replace("block-b", "block-d")
            .replace("b.exe", "d.exe");
        let r = e.apply(&y, &[], "rx", "ui").unwrap();
        e.confirm(r.policy_id, r.version, "ui").unwrap();
    });
    assert!(
        before.iter().all(|x| after.contains(x)),
        "새 정책을 넣자 다른 정책 필터가 사라짐"
    );
}
/// 대조군: 재시작 뒤 대조가 먼저 돌면 괜찮은가
#[test]
fn live_renumber_sync_first_ok() {
    let (_, mid, _) = r4_live("ok", 2, |e| {
        e.sync_threat(&[]).unwrap();
        e.rollback(2, None, "ui").unwrap();
    });
    assert!(mid.len() == 2 && mid.iter().all(|x| x.to_lowercase().contains("b.exe")));
}
/// 비켜 놓은 음수 번호끼리 겹침
#[test]
fn negative_collision() {
    let clock = FakeClock::new(MONDAY_0000);
    let p = r4_path("neg");
    let open = || rusqlite::Connection::open(&p).unwrap();
    let w = std::sync::Arc::new(std::sync::Mutex::new(FakeWfp::default()));
    w.lock().unwrap().next_id = 1000;
    let mut h = R4W(w.clone());
    let second = SIMPLE
        .replace("block-b", "block-c")
        .replace("b.exe", "c.exe");
    {
        let mut e = Engine::new(open(), &mut h, &NoGraph, &clock, &R, &[]).unwrap();
        for (i, y) in [SIMPLE, &second].iter().enumerate() {
            e.apply(y, &[], &format!("r{i}"), "ui").unwrap();
            e.confirm(i as i64 + 1, 1, "ui").unwrap();
        }
        // BFE 재시작: 첫 정책 필터(1001,1002)가 사라지고 둘째가 그 번호를 받음
        {
            let mut g = w.lock().unwrap();
            g.external_delete(1001);
            g.external_delete(1002);
            shift(&mut g, -2);
        }
        eprintln!(
            "1 {:?} {:?}",
            e.sync_threat(&[]),
            e.store.filter_keys().unwrap()
        );
        // 둘째 필터도 밖에서 지워짐
        {
            let mut g = w.lock().unwrap();
            g.external_delete(1001);
            g.external_delete(1002);
        }
    }
    for i in 0..2 {
        let mut e = Engine::new(open(), &mut h, &NoGraph, &clock, &R, &[]).unwrap();
        eprintln!("재시작{i} {:?}", e.reconcile());
    }
    let n = r4_names(&w.lock().unwrap());
    assert_eq!(n.len(), 4, "정책 필터가 영영 돌아오지 않는다: {n:?}");
}
/// 도는 중 BFE 재시작 → 긴급 차단 필터만 사라짐
#[test]
fn live_emergency() {
    let clock = FakeClock::new(MONDAY_0000);
    let w = std::sync::Arc::new(std::sync::Mutex::new(FakeWfp::default()));
    let mut h = R4W(w.clone());
    let mut em = policy::spec::BlockSpec::app("긴급", "C:/x.exe", policy::spec::Direction::Out);
    em.emergency = true;
    let mut e = Engine::new(conn(), &mut h, &NoGraph, &clock, &R, &[]).unwrap();
    let r = e.apply_emergency(&[em], 30, "e", "ui").unwrap();
    e.confirm(r.policy_id, r.version, "ui").unwrap();
    {
        let mut g = w.lock().unwrap();
        g.external_delete(1);
        g.external_delete(2);
    }
    e.sync_threat(&[]).unwrap();
    let _ = e.tick();
    let live = w.lock().unwrap().filters.len();
    eprintln!("상태={:?} 실제 필터={live}", e.emergency_status().unwrap());
    assert!(
        e.emergency_status().unwrap().is_none() || live > 0,
        "막는 것이 없는데 긴급 차단 중이라고 함"
    );
}
/// ip_family 없는 옛 IPv4 줄의 이름표
#[test]
fn legacy_label() {
    let clock = FakeClock::new(MONDAY_0000);
    let p = r4_path("leg");
    let open = || rusqlite::Connection::open(&p).unwrap();
    let mut w = FakeWfp::default();
    {
        let mut e = Engine::new(open(), &mut w, &NoGraph, &clock, &R, &[]).unwrap();
        e.apply(r4v4(), &[], "r", "ui")
            .map(|r| eprintln!("{r:?}"))
            .unwrap_or_else(|x| eprintln!("apply {x:?}"));
        let _ = e.confirm(1, 1, "ui");
        let n = e.store.conn.execute("UPDATE wfp_filters SET filter_key=NULL, spec_json = replace(spec_json, ',\"ip_family\":\"v4\"','')", []).unwrap();
        eprintln!("옛 줄 {n}");
        assert!(n > 0);
        for f in e.store.all_filters().unwrap() {
            eprintln!("명세 이름표 {} fam={:?}", f.spec.label(), f.spec.ip_family);
        }
    }
    eprintln!("WFP 이름표 {:?}", w.list_labels());
    let mut e = Engine::new(open(), &mut w, &NoGraph, &clock, &R, &[]).unwrap();
    let r = e.reconcile();
    let ev: Vec<_> = e
        .store
        .list_events(0, 50)
        .unwrap()
        .into_iter()
        .map(|x| (x.kind, x.detail))
        .collect();
    eprintln!("{r:?} {ev:?}");
    assert!(
        !ev.iter().any(|x| x.0 == "orphan_filters_removed"),
        "멀쩡한 필터를 변조 의심으로 지움"
    );
}
fn r4v4() -> &'static str {
    "- name: v4\n  action: block\n  match: { direction: out, process: ['C:/P/a.exe'], remote_ip: ['45.1.2.3'] }\n"
}
/// 도는 중 밖에서 지워진 정책 필터를 주기 대조가 되살리는가(제품 서비스는 on_filter_deleted 를 부르지 않는다)
#[test]
fn deleted_policy_filter_while_running() {
    let clock = FakeClock::new(MONDAY_0000);
    let w = std::sync::Arc::new(std::sync::Mutex::new(FakeWfp::default()));
    let mut h = R4W(w.clone());
    let mut e = Engine::new(conn(), &mut h, &NoGraph, &clock, &R, &[]).unwrap();
    e.apply(SIMPLE, &[], "r", "ui").unwrap();
    e.confirm(1, 1, "ui").unwrap();
    w.lock().unwrap().external_delete(1);
    for _ in 0..3 {
        e.sync_threat(&[]).unwrap();
        let _ = e.tick();
    }
    assert_eq!(w.lock().unwrap().filters.len(), 2);
}

// 5차 검수가 찾은 결함의 재현 시험
fn r5_setup(yaml: &str) -> (std::sync::Arc<std::sync::Mutex<FakeWfp>>, FakeClock) {
    let _ = yaml;
    (Default::default(), FakeClock::new(MONDAY_0000))
}
const R5_NOINS: &str =
    "CREATE TRIGGER t BEFORE INSERT ON wfp_filters BEGIN SELECT RAISE(ABORT,'disk full'); END;";
fn r5_wipe(w: &std::sync::Arc<std::sync::Mutex<FakeWfp>>) {
    let mut g = w.lock().unwrap();
    let ids: Vec<u64> = g.filters.keys().copied().collect();
    for i in ids {
        g.external_delete(i);
    }
}
/// 대조가 필터를 되살렸는데 기록에 실패: 대조마다 늘고, 되돌려도 남는가
#[test]
fn restore_db_fail_grows() {
    let (w, clock) = r5_setup("");
    let mut h = R4W(w.clone());
    let mut e = Engine::new(conn(), &mut h, &NoGraph, &clock, &R, &[]).unwrap();
    e.apply(SIMPLE, &[], "r", "ui").unwrap();
    e.confirm(1, 1, "ui").unwrap();
    r5_wipe(&w);
    e.store.conn.execute_batch(R5_NOINS).unwrap();
    let mut n = vec![];
    for _ in 0..4 {
        let _ = e.sync_threat(&[]);
        n.push(w.lock().unwrap().filters.len());
    }
    e.store.conn.execute_batch("DROP TRIGGER t").unwrap();
    e.sync_threat(&[]).unwrap();
    n.push(w.lock().unwrap().filters.len());
    e.rollback(1, None, "ui").unwrap();
    e.sync_threat(&[]).unwrap();
    let left = w.lock().unwrap().filters.len();
    eprintln!("대조마다 필터 수 {n:?}, 되돌린 뒤 남은 필터 {left}");
    assert_eq!(left, 0, "되돌렸는데 필터가 남는다");
}
/// 스케줄 경계에서 넣기는 됐는데 기록 실패: 틱마다 느는가 (r4 전에도 있던 것인지 대조)
#[test]
fn schedule_db_fail_grows() {
    let (w, clock) = r5_setup("");
    let mut h = R4W(w.clone());
    let mut e = Engine::new(conn(), &mut h, &NoGraph, &clock, &R, &[]).unwrap();
    e.apply(SIMPLE, &[], "r", "ui").unwrap();
    e.confirm(1, 1, "ui").unwrap();
    let s = engine::Schedule {
        minutes: vec![(0, 1440)],
        days: vec![],
        expires_at: None,
        notify_on_expire: false,
    };
    e.store.set_schedule(1, 1, &s).unwrap();
    r5_wipe(&w);
    e.store.conn.execute("DELETE FROM wfp_filters", []).unwrap();
    e.store.conn.execute_batch(R5_NOINS).unwrap();
    let mut n = vec![];
    for _ in 0..4 {
        let _ = e.tick();
        n.push(w.lock().unwrap().filters.len());
    }
    eprintln!("틱마다 필터 수 {n:?}");
    assert!(*n.last().unwrap() <= 2);
}
/// 재등록을 늦춘 사이 대조가 돌면 그 차례에 되살아나는가 (제품은 on_filter_deleted 를 부르지 않음)
#[test]
fn backoff_then_sync_loses_turn() {
    let (w, clock) = r5_setup("");
    let mut h = R4W(w.clone());
    let mut e = Engine::new(conn(), &mut h, &NoGraph, &clock, &R, &[]).unwrap();
    e.apply(SIMPLE, &[], "r", "ui").unwrap();
    e.confirm(1, 1, "ui").unwrap();
    for _ in 0..BREAKER_MAX + 1 {
        let id = *w.lock().unwrap().filters.keys().next().unwrap();
        w.lock().unwrap().external_delete(id);
        e.on_filter_deleted(id).unwrap();
    }
    assert_eq!(w.lock().unwrap().filters.len(), 1);
    e.sync_threat(&[]).unwrap();
    clock.advance(61);
    e.tick().unwrap();
    let n = w.lock().unwrap().filters.len();
    e.sync_threat(&[]).unwrap();
    eprintln!(
        "늦춤이 끝난 틱 뒤 {n}, 다음 대조 뒤 {}",
        w.lock().unwrap().filters.len()
    );
    assert_eq!(n, 2, "늦춘 재등록이 조용히 버려졌다");
}
/// 도는 중 밖에서 긴급 차단 필터를 지움(재부팅 아님)
#[test]
fn emergency_wiped_by_other_program() {
    let (w, clock) = r5_setup("");
    let mut h = R4W(w.clone());
    let mut em = policy::spec::BlockSpec::app("긴급", "C:/x.exe", policy::spec::Direction::Out);
    em.emergency = true;
    let mut e = Engine::new(conn(), &mut h, &NoGraph, &clock, &R, &[]).unwrap();
    e.apply(SIMPLE, &[], "r", "ui").unwrap();
    e.confirm(1, 1, "ui").unwrap();
    let r = e.apply_emergency(&[em], 30, "e", "ui").unwrap();
    e.confirm(r.policy_id, r.version, "ui").unwrap();
    r5_wipe(&w);
    e.sync_threat(&[]).unwrap();
    let ev: Vec<_> = e
        .store
        .list_events(0, 9)
        .unwrap()
        .into_iter()
        .map(|x| (x.kind, x.detail))
        .collect();
    eprintln!(
        "긴급 {:?} WFP {:?}\n{ev:?}",
        e.emergency_status().unwrap(),
        r4_names(&w.lock().unwrap())
    );
    assert!(
        !ev.iter()
            .any(|x| x.0 == "emergency_off" && x.1.contains("재부팅")),
        "재부팅이 아닌데 재부팅으로 풀렸다고 함"
    );
}
struct R5Count(
    std::sync::Arc<std::sync::Mutex<FakeWfp>>,
    std::sync::Arc<std::sync::Mutex<(usize, usize, bool)>>,
);
impl WfpBackend for R5Count {
    fn replace(&mut self, r: &[u64], a: &[policy::spec::BlockSpec]) -> Result<Vec<u64>, String> {
        let mut c = self.1.lock().unwrap();
        c.0 += 1;
        if c.2 {
            return Err("FWP_E_TIMEOUT (5초 기다림)".into());
        }
        self.0.lock().unwrap().replace(r, a)
    }
    fn list_ours(&mut self) -> Result<Vec<u64>, String> {
        self.0.lock().unwrap().list_ours()
    }
    fn list_keys(&mut self) -> Result<Vec<(u64, String)>, String> {
        self.1.lock().unwrap().1 += 1;
        self.0.lock().unwrap().list_keys()
    }
    fn list_labels(&mut self) -> Result<Vec<(u64, String)>, String> {
        self.0.lock().unwrap().list_labels()
    }
    fn list_threat(&mut self) -> Result<Vec<(u64, String)>, String> {
        self.0.lock().unwrap().list_threat()
    }
}
/// 정책 필터가 많이 사라졌을 때 대조 한 번의 WFP 트랜잭션·전체 열거 수
#[test]
fn restore_cost() {
    let (w, clock) = r5_setup("");
    let c: std::sync::Arc<std::sync::Mutex<(usize, usize, bool)>> = Default::default();
    let mut h = R5Count(w.clone(), c.clone());
    let mut e = Engine::new(conn(), &mut h, &NoGraph, &clock, &R, &[]).unwrap();
    let ps: Vec<String> = (0..150).map(|i| format!("'C:/P/a{i}.exe'")).collect();
    let y = format!(
        "- name: many\n  action: block\n  match: {{ direction: out, process: [{}] }}\n",
        ps.join(",")
    );
    e.apply(&y, &[], "r", "ui").unwrap();
    e.confirm(1, 1, "ui").unwrap();
    r5_wipe(&w);
    *c.lock().unwrap() = (0, 0, true);
    let _ = e.sync_threat(&[]);
    let a = *c.lock().unwrap();
    *c.lock().unwrap() = (0, 0, false);
    let _ = e.sync_threat(&[]);
    let b = *c.lock().unwrap();
    eprintln!("다른 프로그램이 WFP 를 쥔 동안: 트랜잭션 {} 번 (하나에 최대 5초) / 정상: 트랜잭션 {} 번, 전체 열거 {} 번", a.0, b.0, b.1);
    assert!(a.0 < 5 && b.1 < 10);
}
/// 못 건다고 한 번 알린 뒤 되살아났다가 다시 못 걸 때
#[test]
fn unrestorable_told_once_forever() {
    let (w, clock) = r5_setup("");
    let mut h = R4W(w.clone());
    let mut e = Engine::new(conn(), &mut h, &NoGraph, &clock, &R, &[]).unwrap();
    e.apply("- name: i\n  action: block\n  match: { direction: out, process: ['C:/P/g.exe'], interface: 'Wi-Fi' }\n", &[], "r", "ui").unwrap();
    e.confirm(1, 1, "ui").unwrap();
    let mut told = vec![];
    for _ in 0..2 {
        r5_wipe(&w);
        w.lock().unwrap().missing_ifaces.insert("Wi-Fi".into());
        e.sync_threat(&[]).unwrap();
        told.push(
            e.store
                .list_events(0, 99)
                .unwrap()
                .iter()
                .filter(|x| x.kind == "policy_filter_unrestorable")
                .count(),
        );
        w.lock().unwrap().missing_ifaces.clear();
        e.sync_threat(&[]).unwrap();
        assert_eq!(w.lock().unwrap().filters.len(), 2);
    }
    eprintln!("알림 수 {told:?}");
    assert_eq!(told, [1, 2]);
}
/// 디스크가 꽉 차 기록이 하나도 안 될 때(음수로 옮기기부터 실패) / 이미 음수로 비켜 놓은 뒤 꽉 찼을 때
#[test]
fn restore_all_writes_fail() {
    for pre in [false, true] {
        let (w, clock) = r5_setup("");
        let mut h = R4W(w.clone());
        let mut e = Engine::new(conn(), &mut h, &NoGraph, &clock, &R, &[]).unwrap();
        e.apply("- name: i\n  action: block\n  match: { direction: out, process: ['C:/P/g.exe'], interface: 'Wi-Fi' }\n", &[], "r", "ui").unwrap();
        e.confirm(1, 1, "ui").unwrap();
        r5_wipe(&w);
        if pre {
            w.lock().unwrap().missing_ifaces.insert("Wi-Fi".into());
            e.sync_threat(&[]).unwrap();
            w.lock().unwrap().missing_ifaces.clear();
        }
        e.store.conn.execute_batch("PRAGMA query_only=ON").unwrap();
        let mut n = vec![];
        for _ in 0..4 {
            let _ = e.sync_threat(&[]);
            n.push(w.lock().unwrap().filters.len());
        }
        assert_eq!(n, [0, 0, 0, 0], "기록할 수 없는데 필터가 쌓인다");
    }
}
/// 새 판을 걸다 기록만 실패(오류로 답함) → 대조 → 두 판이 함께 걸리는가, 정책을 지우면 다 풀리는가
#[test]
fn apply_db_fail_two_versions() {
    let (w, clock) = r5_setup("");
    let mut h = R4W(w.clone());
    let mut e = Engine::new(conn(), &mut h, &NoGraph, &clock, &R, &[]).unwrap();
    e.apply(SIMPLE, &[], "r", "ui").unwrap();
    e.confirm(1, 1, "ui").unwrap();
    e.store.conn.execute_batch(R5_NOINS).unwrap();
    let r = e.apply(&SIMPLE.replace("b.exe", "c.exe"), &[], "r2", "ui");
    e.store.conn.execute_batch("DROP TRIGGER t").unwrap();
    let a = r4_names(&w.lock().unwrap());
    e.sync_threat(&[]).unwrap();
    let b = r4_names(&w.lock().unwrap());
    e.remove(1, "ui").unwrap();
    e.sync_threat(&[]).unwrap();
    let c = r4_names(&w.lock().unwrap());
    eprintln!(
        "두판 적용={:?}\n두판 직후 {a:?}\n두판 대조 뒤 {b:?}\n두판 정책 지운 뒤 {c:?}",
        r.err()
    );
    assert!(b.len() == 2 && c.is_empty());
}
