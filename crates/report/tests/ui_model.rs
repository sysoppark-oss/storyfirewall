//! 접점 시험: 화면(ui/src/report.ts)이 만드는 모형 JSON 을 이 크레이트가 그대로 읽는가.
//! `ui-model.json` 은 화면 쪽 시험(ui/src/report.test.ts "접점")이 같은 내용인지 확인하는 고정 자료다 — 한쪽만 바꾸면 한쪽 시험이 깨진다.
use report::{masked_copy, render_html, render_json, Report, Who};

#[test]
fn ui_model_deserializes_and_renders() {
    let r: Report =
        serde_json::from_str(include_str!("ui-model.json")).expect("화면이 만든 모형을 읽지 못함");
    assert_eq!(r.program, "storyfirewall");
    assert!(r.masked);
    assert_eq!(r.sections.len(), 3);
    assert_eq!(r.sections[0].shown, Some(1));
    let who = Who {
        pc_name: "DESKTOP-TEST".into(),
        users: vec!["pjg".into()],
        public_ips: vec![],
    };
    let m = masked_copy(&r, &who);
    let html = render_html(&m);
    // 가리기: 내부 주소·사용자 이름은 사라지고 바깥 목적지는 남는다
    assert!(!html.contains("192.168.0.7"), "내부 주소가 남음");
    assert!(!html.contains("pjg"), "사용자 이름이 남음");
    assert!(html.contains("203.0.113.7"));
    // 적대 글자는 태그가 되지 않는다
    assert!(!html.contains("<img"));
    assert!(html.contains("&lt;img"));
    let j = render_json(&m);
    assert_eq!(j["report"], "antioch.report/1");
    assert_eq!(j["sections"][1]["id"], "blocked");
    assert_eq!(j["sections"][1]["count"], 2);
}

/// 접점: 화면(ui/src/report-graph.ts)이 만드는 graph 블록 모양을 읽고, 가리기가 칸 이름에도 걸린다
#[test]
fn ui_graph_block_deserializes_masks_and_renders() {
    let r: Report = serde_json::from_value(serde_json::json!({
        "program": "storyfirewall", "program_title": "Story Firewall", "version": "0.1.6",
        "generated_at": "2026-12-17T12:00:00+09:00", "period_from": "a", "period_to": "b", "masked": true,
        "sections": [{ "id": "incidents", "title": "인시던트", "count": 1, "shown": 1, "notes": [], "items": [],
            "blocks": [{ "kind": "graph", "title": "a.exe 마인드맵", "truncated": false,
                "nodes": [
                    { "id": 1, "label": "a.exe", "side": "root", "depth": 0 },
                    { "id": 2, "label": "파일 C:\\Users\\pjg\\x.ps1", "side": "action", "depth": 1 },
                    { "id": 3, "label": "192.168.0.7:445", "side": "action", "depth": 1 }
                ],
                "edges": [{ "from": 1, "to": 2, "label": "만듦" }, { "from": 1, "to": 3, "label": "접속" }] }] }]
    }))
    .expect("화면이 만든 graph 블록을 읽지 못함");
    let who = Who {
        pc_name: "DESKTOP-TEST".into(),
        users: vec!["pjg".into()],
        public_ips: vec![],
    };
    let html = render_html(&masked_copy(&r, &who));
    assert!(html.contains("<svg "));
    assert!(!html.contains("pjg") && !html.contains("192.168.0.7"));
}
