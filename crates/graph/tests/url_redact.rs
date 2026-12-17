//! 옛 DB 의 다운로드 출처 URL 정리(store::redact_old_urls) — 한 번만 돌고, 비밀 값이 남지 않으며, 같은 호스트 칸은 합친다
use graph::{NodeKind, Rel, Store};

#[test]
fn old_urls_are_redacted_once_and_domain_cells_merge() {
    let dir = std::env::temp_dir().join(format!("sf-redact-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("g.db");
    let (old_dom, new_dom, file) = {
        let s = Store::open(&db).unwrap();
        let f = s
            .upsert_node(NodeKind::File, r"C:\d\a.exe", "a.exe", 1, None)
            .unwrap();
        s.merge_node_attrs(
            f,
            &serde_json::json!({ "host_url": "https://u:pw@Dl.Example/a.exe?sig=SECRET" }),
        )
        .unwrap();
        s.conn()
            .execute(
                "INSERT INTO origins(file_node, host_url, referrer_url, first_seen) VALUES (?1, ?2, ?3, 1)",
                rusqlite::params![f, "https://u:pw@Dl.Example/a.exe?sig=SECRET", "https://r.example/p?tok=SECRET2"],
            )
            .unwrap();
        // 옛 판이 만든 칸(키에 아이디:암호·쿼리)과, DNS 로 생긴 같은 호스트 칸
        let old = s
            .upsert_node(
                NodeKind::Domain,
                "u:pw@dl.example",
                "u:pw@dl.example",
                1,
                None,
            )
            .unwrap();
        let new = s
            .upsert_node(NodeKind::Domain, "dl.example", "dl.example", 1, None)
            .unwrap();
        let lone = s
            .upsert_node(
                NodeKind::Domain,
                "x.example?tok=SECRET3",
                "x.example?tok=SECRET3",
                1,
                None,
            )
            .unwrap();
        s.insert_edge(old, f, Rel::Downloaded, 2, None).unwrap();
        s.insert_edge(lone, f, Rel::Downloaded, 3, None).unwrap();
        // 지금 판이 만든 IPv6 출처 칸(대괄호 없이)은 그대로, 옛 판의 "[v6]:80" 은 주소만으로, 호스트를 못 뽑는 키는 칸마다 따로
        for k in ["2001:db8::1", "[fe80::2]:80", "user:p", "about:x#y"] {
            let d = s.upsert_node(NodeKind::Domain, k, k, 1, None).unwrap();
            s.insert_edge(d, f, Rel::Downloaded, 4, None).unwrap();
        }
        // DNS·mDNS 로 생긴 칸(다운로드 선 없음)은 키에 '@' 가 있어도 건드리지 않는다
        s.upsert_node(
            NodeKind::Domain,
            "aabbcc@living room._raop._tcp.local",
            "x",
            1,
            None,
        )
        .unwrap();
        // 하루 요약: 옛 칸과 새 칸의 같은 줄은 횟수를 더한다
        s.conn()
            .execute_batch(graph::retention::SUMMARY_DDL)
            .unwrap();
        s.conn()
            .execute(
                "INSERT INTO daily_summary VALUES (1, ?1, ?3, 'downloaded', 5, 10, 20), (1, ?2, ?3, 'downloaded', 7, 5, 15)",
                [old, new, f],
            )
            .unwrap();
        s.conn()
            .execute_batch(
                "CREATE TABLE first_run_watch (file_key TEXT PRIMARY KEY, host TEXT);
                 INSERT INTO first_run_watch VALUES ('a', 'u:pw@dl.example'), ('b', 'user:p'), ('c', 'ok.example');",
            )
            .unwrap();
        // 정리가 이미 끝난 것으로 표시된 새 DB 라 표시를 지워 옛 DB 처럼 만든다
        s.conn()
            .execute("DELETE FROM meta WHERE key = 'fix_url_redact'", [])
            .unwrap();
        (old, new, f)
    };
    let s = Store::open(&db).unwrap();
    let dump: String = s
        .conn()
        .query_row(
            "SELECT group_concat(COALESCE(key,'') || COALESCE(label,'') || COALESCE(attrs_json,''), '|') FROM nodes",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let org: String = s
        .conn()
        .query_row(
            "SELECT host_url || ' ' || referrer_url FROM origins",
            [],
            |r| r.get(0),
        )
        .unwrap();
    for bad in ["SECRET", "pw@", "u:pw"] {
        assert!(!dump.contains(bad), "{bad} in nodes: {dump}");
        assert!(!org.contains(bad), "{bad} in origins: {org}");
    }
    assert_eq!(org, "https://dl.example/a.exe?… https://r.example/p?…");
    // 옛 칸은 지워지고 선은 같은 호스트 칸으로 옮겨졌다
    let gone: i64 = s
        .conn()
        .query_row("SELECT COUNT(*) FROM nodes WHERE id = ?1", [old_dom], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(gone, 0);
    let moved: i64 = s
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM edges WHERE src = ?1 AND dst = ?2",
            [new_dom, file],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(moved, 1);
    let renamed: i64 = s
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM nodes WHERE kind='domain' AND key='x.example'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(renamed, 1);
    let keys: Vec<String> = {
        let mut st = s
            .conn()
            .prepare("SELECT key FROM nodes WHERE kind = 'domain' ORDER BY key")
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .map(|x| x.unwrap())
            .collect()
    };
    assert!(keys.contains(&"2001:db8::1".to_string()), "{keys:?}");
    assert!(keys.contains(&"fe80::2".to_string()), "{keys:?}");
    assert!(
        !keys
            .iter()
            .any(|k| k == "2001" || k == "fe80" || k == "user:p" || k.contains("about")),
        "{keys:?}"
    );
    assert_eq!(
        keys.iter().filter(|k| k.starts_with("(unknown)#")).count(),
        2,
        "{keys:?}"
    );
    let mdns: i64 = s
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM nodes WHERE key = 'aabbcc@living room._raop._tcp.local'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(mdns, 1);
    let (n, a, b): (i64, i64, i64) = s
        .conn()
        .query_row(
            "SELECT count, first_ts, last_ts FROM daily_summary WHERE src = ?1",
            [new_dom],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((n, a, b), (12, 5, 20));
    let hosts: Vec<Option<String>> = {
        let mut st = s
            .conn()
            .prepare("SELECT host FROM first_run_watch ORDER BY file_key")
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .map(|x| x.unwrap())
            .collect()
    };
    assert_eq!(
        hosts,
        vec![Some("dl.example".into()), None, Some("ok.example".into())]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// 서비스 시작처럼 여러 연결이 옛 DB 를 동시에 열어도 실패하지 않는다(정리는 한 번만)
#[test]
fn concurrent_open_of_old_db_does_not_fail() {
    let dir = std::env::temp_dir().join(format!("sf-redact-c-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("g.db");
    {
        let s = Store::open(&db).unwrap();
        let f = s
            .upsert_node(NodeKind::File, r"C:\d\a.exe", "a.exe", 1, None)
            .unwrap();
        for i in 0..50 {
            let d = s
                .upsert_node(NodeKind::Domain, &format!("h.example?t={i}"), "x", 1, None)
                .unwrap();
            s.insert_edge(d, f, Rel::Downloaded, 2, None).unwrap();
        }
        s.conn()
            .execute("DELETE FROM meta WHERE key = 'fix_url_redact'", [])
            .unwrap();
    }
    let hs: Vec<_> = (0..4)
        .map(|_| {
            let p = db.clone();
            std::thread::spawn(move || Store::open(&p).map(|_| ()))
        })
        .collect();
    for h in hs {
        h.join().unwrap().expect("열기 실패");
    }
    let s = Store::open(&db).unwrap();
    let n: i64 = s
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM nodes WHERE kind = 'domain'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 1);
    let _ = std::fs::remove_dir_all(&dir);
}
