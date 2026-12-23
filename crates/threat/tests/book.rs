//! 사용자 요구를 그대로 시험한다: 하나씩 풀기, 자동 교체, 실패하면 옛 목록 유지

use std::net::IpAddr;
use threat::feeds::{feed, FEEDS};
use threat::parse::{parse, Reject, MAX_ENTRIES};
use threat::ranges::{merge4, sub4, v6_prefixes, IpSet};
use threat::store::{digest, Book, Fetched, HitKey, HitLog, MAX_HITS, RETRY_BASE_SECS};

fn book() -> Book {
    Book::open(rusqlite::Connection::open_in_memory().unwrap()).unwrap()
}
fn body(s: &str) -> Fetched {
    Fetched::Body {
        bytes: s.as_bytes().to_vec(),
        etag: Some("e".into()),
    }
}
fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn list(n: u32) -> String {
    (0..n)
        .map(|i| format!("{}\n", std::net::Ipv4Addr::from(0x2D00_0000 + i * 7)))
        .collect()
}

#[test]
fn six_blocked_items_are_released_one_at_a_time() {
    let mut b = book();
    // 가운데가 이어진 주소 6개 — 합쳐진 구간에서도 하나만 빠져야 한다
    let six: Vec<String> = (10..16).map(|i| format!("45.9.20.{i}")).collect();
    b.accept("cins", body(&six.join("\n")), 100).unwrap();
    for (k, gone) in six.iter().enumerate() {
        b.release("ip", gone, "t", 200 + k as i64).unwrap();
        let s = b.compile().unwrap();
        for (j, x) in six.iter().enumerate() {
            assert_eq!(s.contains(ip(x)), j > k, "{gone} 까지 풀었을 때 {x}");
        }
    }
    // 하나만 다시 막기
    assert!(b.unrelease("ip", &six[2]).unwrap());
    let s = b.compile().unwrap();
    assert_eq!(six.iter().filter(|x| s.contains(ip(x))).count(), 1);
}

#[test]
fn release_inside_a_wide_range_frees_only_that_address() {
    let mut b = book();
    b.accept(
        "spamhaus_drop_v4",
        body("{\"cidr\":\"45.10.0.0/16\",\"sblid\":\"X\"}\n{\"type\":\"metadata\"}"),
        1,
    )
    .unwrap();
    b.release("ip", "45.10.3.4", "t", 2).unwrap();
    let s = b.compile().unwrap();
    assert!(!s.contains(ip("45.10.3.4")));
    assert!(
        s.contains(ip("45.10.3.3"))
            && s.contains(ip("45.10.3.5"))
            && s.contains(ip("45.10.255.255"))
    );
}

#[test]
fn release_survives_a_new_list_and_restart() {
    let path = std::env::temp_dir().join(format!("sf-threat-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    {
        let mut b = Book::open(rusqlite::Connection::open(&path).unwrap()).unwrap();
        b.accept("cins", body("45.1.1.1\n45.1.1.2\n"), 1).unwrap();
        b.release("ip", "45.1.1.1", "t", 2).unwrap();
        b.accept("cins", body("45.1.1.1\n45.1.1.3\n"), 3).unwrap();
    }
    let b = Book::open(rusqlite::Connection::open(&path).unwrap()).unwrap();
    let s = b.compile().unwrap();
    assert!(!s.contains(ip("45.1.1.1")), "새 목록에 또 있어도 푼 채로");
    assert!(!s.contains(ip("45.1.1.2")), "새 목록에서 빠진 것은 풀린다");
    assert!(
        s.contains(ip("45.1.1.3")),
        "재시작 뒤 저장한 목록으로 막는다"
    );
    drop(b);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn every_kind_of_failure_keeps_the_old_list() {
    let mut b = book();
    b.accept("cins", body(&list(1000)), 1).unwrap();
    let before = digest(&b.compile().unwrap());
    let bad: Vec<(&str, Fetched)> = vec![
        ("연결 실패", Fetched::Failed("시간 초과".into())),
        ("빈 응답", body("")),
        ("설명만", body("# nothing\n")),
        ("웹 페이지", body("<!DOCTYPE html><html>45.1.1.1</html>")),
        (
            "깨진 줄",
            body(&format!("{}{}", list(100), "garbage\n".repeat(50))),
        ),
        (
            "글자 아님",
            Fetched::Body {
                bytes: vec![0xff, 0xfe, 0x00],
                etag: None,
            },
        ),
        ("급감", body(&list(10))),
        ("너무 많음", body(&list(MAX_ENTRIES as u32 + 1))),
    ];
    for (i, (why, f)) in bad.into_iter().enumerate() {
        let _ = b.accept("cins", f, 10 + i as i64);
        assert_eq!(digest(&b.compile().unwrap()), before, "{why}");
        let st = b
            .states(100)
            .unwrap()
            .into_iter()
            .find(|s| s.id == "cins")
            .unwrap();
        assert!(st.last_err.is_some(), "{why}: 까닭이 남아야 한다");
        assert_eq!(st.last_ok, Some(1), "{why}: 마지막 성공 시각은 그대로");
        assert_eq!(st.entries, 1000);
    }
    // 성공하면 바뀌고 오류가 지워진다
    assert!(b.accept("cins", body(&list(900)), 50).unwrap());
    let st = b
        .states(100)
        .unwrap()
        .into_iter()
        .find(|s| s.id == "cins")
        .unwrap();
    assert_eq!((st.last_err, st.last_ok, st.entries), (None, Some(50), 900));
}

#[test]
fn a_lasting_shrink_is_accepted_after_repeats() {
    let mut b = book();
    b.accept("cins", body(&list(1000)), 1).unwrap();
    assert!(matches!(
        b.accept("cins", body(&list(10)), 2),
        Err(threat::ThreatError::Rejected(Reject::Shrunk { .. }))
    ));
    assert!(b.accept("cins", body(&list(10)), 3).is_err());
    assert!(
        b.accept("cins", body(&list(10)), 4).unwrap(),
        "세 번 잇달아 같으면 받아들인다"
    );
}

#[test]
fn schedule_retries_fast_after_failure_and_respects_provider_interval() {
    let mut b = book();
    let t0 = 1_700_000_000;
    assert_eq!(b.due(t0).unwrap().len(), FEEDS.len(), "처음에는 모두");
    b.accept("cins", body("45.1.1.1"), t0).unwrap();
    let is_due = |b: &Book, t| b.due(t).unwrap().iter().any(|f| f.id == "cins");
    assert!(!is_due(&b, t0 + 86_399) && is_due(&b, t0 + 86_400));
    b.accept("cins", Fetched::Failed("x".into()), t0 + 86_400)
        .unwrap();
    assert!(
        !is_due(&b, t0 + 86_400 + RETRY_BASE_SECS - 1) && is_due(&b, t0 + 86_400 + RETRY_BASE_SECS)
    );
    for _ in 0..40 {
        b.accept("cins", Fetched::Failed("x".into()), t0 + 86_400)
            .unwrap();
    }
    assert!(
        !is_due(&b, t0 + 86_400 + 86_399) && is_due(&b, t0 + 86_400 + 86_400),
        "아무리 실패해도 정상 간격까지만 늘어난다"
    );
    assert!(is_due(&b, t0 - 5_000_000), "시계가 뒤로 가도 멈추지 않는다");
    b.set_enabled("cins", false).unwrap();
    assert!(!is_due(&b, i64::MAX / 2));
    assert!(b.compile().unwrap().is_empty(), "끈 피드는 막지 않는다");
    // Spamhaus 는 하루 한 번을 넘지 않는다(제공자 조건)
    assert!(feed("spamhaus_drop_v4").unwrap().every_secs >= 86_400);
}

#[test]
fn not_modified_without_a_saved_list_starts_over() {
    let mut b = book();
    b.accept("cins", Fetched::NotModified, 5).unwrap();
    assert!(b.etag("cins").unwrap().is_none());
    assert!(b
        .states(6)
        .unwrap()
        .iter()
        .find(|s| s.id == "cins")
        .unwrap()
        .last_err
        .is_some());
    b.accept("cins", body("45.1.1.1"), 6).unwrap();
    b.accept("cins", Fetched::NotModified, 7).unwrap();
    assert_eq!(
        b.states(8)
            .unwrap()
            .iter()
            .find(|s| s.id == "cins")
            .unwrap()
            .last_ok,
        Some(7)
    );
}

#[test]
fn private_and_public_dns_addresses_are_never_blocked() {
    let mut b = book();
    b.accept("cins", body("192.168.0.1\n10.0.0.5\n127.0.0.1\n8.8.8.8\n168.126.63.1\n1.1.1.1\n45.1.1.1\n8.8.8.0/24\nfe80::1\n::1\n2a00::5\n"), 1).unwrap();
    let s = b.compile().unwrap();
    for x in [
        "192.168.0.1",
        "10.0.0.5",
        "127.0.0.1",
        "8.8.8.8",
        "168.126.63.1",
        "1.1.1.1",
        "fe80::1",
        "::1",
    ] {
        assert!(!s.contains(ip(x)), "{x}");
    }
    assert!(s.contains(ip("45.1.1.1")) && s.contains(ip("8.8.8.9")) && s.contains(ip("2a00::5")));
    assert!(
        s.contains(ip("::ffff:45.1.1.1")),
        "IPv4 를 품은 IPv6 표기도 같은 주소"
    );
}

#[test]
fn a_huge_range_is_dropped_not_applied() {
    let f = feed("cins").unwrap();
    assert!(parse(f, b"0.0.0.0/0\n").is_err());
    assert!(parse(f, b"::/0\n").is_err());
    let p = parse(f, format!("{}40.0.0.0/7\n", list(100)).as_bytes()).unwrap();
    assert_eq!((p.too_wide, p.entries), (1, 100));
    // 비어 있을 수 있는 피드는 설명만 있어도 정상
    let feodo = feed("feodo").unwrap();
    assert_eq!(
        parse(feodo, b"# abuse.ch Feodo Tracker\n").unwrap().entries,
        0
    );
    assert!(parse(feodo, b"").is_err());
    assert!(
        parse(feodo, b"# 429 too many requests\n").is_err(),
        "오류 안내문은 빈 목록이 아니다"
    );
}

/// 목록 하나가 뚫려도 인터넷이 통째로 막히지 않는다
#[test]
fn a_hostile_list_cannot_block_the_internet() {
    let t = |p: u32| -> String { (1..224).map(|i| format!("{i}.0.0.0/{p}\n")).collect() };
    for f in FEEDS {
        let bad = |s: String| match f.format {
            threat::feeds::Format::IpLines => s,
            _ => s
                .lines()
                .map(|l| format!("{{\"cidr\":\"{l}\"}}\n"))
                .collect(),
        };
        for p in [8, 10] {
            assert!(parse(f, bad(t(p)).as_bytes()).is_err(), "{} /{p}", f.id);
        }
        let v6: String = (0..200u32)
            .map(|i| format!("{:x}::/20\n", 0x2000 + i))
            .collect();
        assert!(parse(f, bad(v6).as_bytes()).is_err(), "{} v6", f.id);
    }
    // 주소 하나씩 싣는 목록은 /24 를 넘는 대역도, 합계 100만 개를 넘는 것도 거부
    let many: String = (0..5000u32)
        .map(|i| format!("45.{}.{}.0/24\n", i / 256, i % 256))
        .collect();
    assert!(matches!(
        parse(feed("cins").unwrap(), many.as_bytes()),
        Err(Reject::TooWide { .. })
    ));
}

#[test]
fn a_list_that_suddenly_empties_is_doubted_and_waits_the_normal_interval() {
    let mut b = book();
    let t0 = 1_700_000_000;
    b.accept("feodo", body("# h\n45.1.1.1\n45.1.1.2\n"), t0)
        .unwrap();
    let empty = || body("# abuse.ch Feodo Tracker\n");
    assert!(b.accept("feodo", empty(), t0 + 3600).is_err());
    let due = |b: &Book, t| b.due(t).unwrap().iter().any(|f| f.id == "feodo");
    assert!(!due(&b, t0 + 3600 + RETRY_BASE_SECS) && due(&b, t0 + 7200));
    b.accept("feodo", Fetched::NotModified, t0 + 7200).unwrap();
    for i in 0..2 {
        assert!(
            b.accept("feodo", empty(), t0 + 7300 + i).is_err(),
            "사이에 정상 응답이 있었으면 다시 센다"
        );
    }
    assert!(b.compile().unwrap().contains(ip("45.1.1.1")));
    assert!(b.accept("feodo", empty(), t0 + 7400).unwrap());
    assert!(b.compile().unwrap().is_empty());
}

#[test]
fn applied_set_bytes_round_trip() {
    let mut b = book();
    b.accept("cins", body("45.1.1.1\n45.1.2.0/24\n2a00::5\n"), 1)
        .unwrap();
    let s = b.compile().unwrap();
    let v = s.to_bytes();
    assert!(IpSet::from_bytes(&v) == Some(s));
    for n in [0, 3, 5, v.len() - 1] {
        assert!(IpSet::from_bytes(&v[..n]).is_none(), "{n}");
    }
    b.set_keep(vec![ip("45.1.1.1")]);
    assert!(
        !b.compile().unwrap().contains(ip("45.1.1.1")),
        "이 PC 의 DNS 서버는 막지 않는다"
    );
}

#[test]
fn range_math_edges() {
    assert_eq!(
        merge4(vec![(5, 6), (1, 3), (4, 4), (u32::MAX, u32::MAX), (9, 9)]),
        vec![(1, 6), (9, 9), (u32::MAX, u32::MAX)]
    );
    assert_eq!(
        sub4(&[(0, u32::MAX)], &[(0, 0), (5, 5), (u32::MAX, u32::MAX)]),
        vec![(1, 4), (6, u32::MAX - 1)]
    );
    assert_eq!(
        sub4(&[(1, 10), (20, 30)], &[(5, 25)]),
        vec![(1, 4), (26, 30)]
    );
    assert_eq!(sub4(&[(3, 4)], &[(1, 9)]), vec![]);
    // 구간 → 접두사: 되돌려 합치면 같은 구간
    for r in [
        (0u128, 0u128),
        (1, 6),
        (0, u128::MAX),
        (u128::MAX, u128::MAX),
        (5, 1 << 90),
    ] {
        let mut s = IpSet::default();
        for (a, p) in v6_prefixes(r) {
            let lo = u128::from(a);
            let m = u128::MAX.checked_shl(128 - p as u32).unwrap_or(0);
            assert_eq!(lo & m, lo);
            s.v6.push((lo, lo | !m));
        }
        s.normalize();
        assert_eq!(s.v6, vec![r]);
    }
}

#[test]
fn hits_add_up_and_stay_bounded() {
    let path = std::env::temp_dir().join(format!("sf-hits-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let b = Book::open(rusqlite::Connection::open(&path).unwrap()).unwrap();
    let mut log = HitLog::open(rusqlite::Connection::open(&path).unwrap()).unwrap();
    let k = |v: &str| HitKey {
        kind: "ip",
        value: v.into(),
        app: "a.exe".into(),
        dir: "out",
    };
    log.add(&[(k("45.1.1.1"), (2, 10, 12, 443))].into())
        .unwrap();
    log.add(&[(k("45.1.1.1"), (3, 9, 11, 80))].into()).unwrap();
    let h = &b.hits(10).unwrap()[0];
    assert_eq!((h.n, h.first, h.last, h.rport), (5, 9, 12, 80));
    // 다른 주소가 쏟아져도 상한까지만, 새것이 남는다
    log.add(
        &(0..MAX_HITS + 50)
            .map(|i| (k(&format!("x{i}")), (1, 100 + i, 100 + i, 1)))
            .collect(),
    )
    .unwrap();
    let all = b.hits(i64::MAX).unwrap();
    assert_eq!(all.len() as i64, MAX_HITS);
    assert!(all.iter().all(|h| h.value != "45.1.1.1" && h.value != "x0"));
    drop((b, log));
    for s in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{s}", path.display()));
    }
}

#[test]
fn bad_release_items_are_refused() {
    let b = book();
    for (k, v) in [
        ("ip", "nope"),
        ("ip", "1.2.3.0/24"),
        ("ip", ""),
        ("zzz", "1.2.3.4"),
    ] {
        assert!(b.release(k, v, "t", 1).is_err(), "{k} {v}");
    }
}
