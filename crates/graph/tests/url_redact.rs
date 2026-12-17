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
    let _ = std::fs::remove_dir_all(&dir);
}
