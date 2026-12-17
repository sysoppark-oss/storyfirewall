//! 사건 마인드맵 그림(3.1 incidents "마인드맵 그림(선택, 인라인 SVG)").
//!
//! 화면의 마인드맵과 같은 투영: 가운데 = 주인공(사건의 시작 프로그램), 왼쪽 = 어디서 왔나(origin),
//! 오른쪽 = 무엇을 했나(action). 깊이가 한 칸씩 바깥 열이 된다. 그물(DAG)이라 이미 나온 칸으로 가는 선은 선만 잇는다.
//!
//! 보안(2.2): 칸 이름·선 이름은 바깥에서 온 글자다 — 자른 뒤 `esc` 로 바꿔 쓴다. 그림 안에는 글자·사각형·선만 있고
//! 스크립트·링크(`<a>`)·바깥 자원(`<image>`·`href`)·`<foreignObject>` 를 만들지 않는다. 좌표는 이 파일이 셈한 숫자뿐이다.
//! 색에만 기대지 않는다(흑백 인쇄): 주인공은 굵은 테두리, 왼쪽(출신)은 점선 테두리.
use serde::{Deserialize, Serialize};

use crate::esc;

/// 그림에 싣는 칸 상한 — 넘으면 앞에서부터 이만큼만 그리고 그렇다고 적는다
pub const MAX_NODES: usize = 60;
/// 칸 이름 글자 수 상한(그 뒤는 "…")
const LABEL_CHARS: usize = 17;
/// 선 이름 글자 수 상한
const EDGE_CHARS: usize = 10;

const COL_W: i64 = 240;
const BOX_W: i64 = 200;
const ROW_H: i64 = 34;
const BOX_H: i64 = 24;
const PAD: i64 = 12;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GNode {
    pub id: u64,
    pub label: String,
    /// "root" | "origin" | "action" — 모르는 값은 action 으로 본다
    #[serde(default)]
    pub side: String,
    #[serde(default)]
    pub depth: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GEdge {
    pub from: u64,
    pub to: u64,
    #[serde(default)]
    pub label: String,
}

/// 글자 수로 자른다(바꿔 쓰기 전에 — 바꾼 뒤 자르면 `&amp;` 가 반으로 잘린다)
fn cut(s: &str, n: usize) -> String {
    let t = s.trim();
    if t.chars().count() <= n {
        t.to_string()
    } else {
        let mut o: String = t.chars().take(n.saturating_sub(1)).collect();
        o.push('…');
        o
    }
}

/// 열 번호: 주인공 0, 왼쪽은 음수, 오른쪽은 양수. 깊이는 6 칸까지만 벌린다
fn col_of(n: &GNode) -> i64 {
    let d = i64::from(n.depth.clamp(1, 6));
    match n.side.as_str() {
        "root" => 0,
        "origin" => -d,
        _ => d,
    }
}

/// SVG 한 덩이와, 그리지 못한 칸 수. 칸이 없으면 빈 글자
pub fn render(nodes: &[GNode], edges: &[GEdge], title: &str) -> (String, usize) {
    if nodes.is_empty() {
        return (String::new(), 0);
    }
    // 같은 id 는 처음 것만(그물이라 같은 칸이 두 번 올 수 있다)
    let mut seen = std::collections::HashSet::new();
    let mut list: Vec<&GNode> = Vec::new();
    let mut dropped = 0usize;
    for n in nodes {
        if !seen.insert(n.id) {
            continue;
        }
        if list.len() >= MAX_NODES {
            dropped += 1;
            continue;
        }
        list.push(n);
    }
    let min_c = list.iter().map(|n| col_of(n)).min().unwrap_or(0);
    let max_c = list.iter().map(|n| col_of(n)).max().unwrap_or(0);
    // 열마다 줄 번호를 매긴다(들어온 순서 = 서비스가 펼친 순서)
    let mut rows_in: std::collections::BTreeMap<i64, i64> = Default::default();
    let mut pos: std::collections::HashMap<u64, (i64, i64)> = Default::default();
    for n in &list {
        let c = col_of(n);
        let r = rows_in.entry(c).or_insert(0);
        let x = PAD + (c - min_c) * COL_W;
        let y = PAD + *r * ROW_H;
        *r += 1;
        pos.insert(n.id, (x, y));
    }
    let rows = rows_in.values().copied().max().unwrap_or(1);
    let w = PAD * 2 + (max_c - min_c) * COL_W + BOX_W;
    let h = PAD * 2 + (rows - 1) * ROW_H + BOX_H;
    let mut s = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" class=\"mm\" role=\"img\" width=\"{w}\" height=\"{h}\" viewBox=\"0 0 {w} {h}\" font-size=\"11\">\
<title>{}</title>",
        esc(&cut(title, 80))
    );
    // 선 먼저(칸이 위에 그려지게)
    for e in edges {
        let (Some(&(ax, ay)), Some(&(bx, by))) = (pos.get(&e.from), pos.get(&e.to)) else {
            continue;
        };
        // 왼쪽 칸의 오른쪽 끝 → 오른쪽 칸의 왼쪽 끝. 같은 열이면 오른쪽으로 둥글게 돈다
        let (x1, y1, x2, y2) = if ax < bx {
            (ax + BOX_W, ay + BOX_H / 2, bx, by + BOX_H / 2)
        } else if ax > bx {
            (bx + BOX_W, by + BOX_H / 2, ax, ay + BOX_H / 2)
        } else {
            (ax + BOX_W, ay + BOX_H / 2, bx + BOX_W, by + BOX_H / 2)
        };
        if ax == bx {
            let cx = x1 + 28;
            s.push_str(&format!(
                "<path d=\"M{x1} {y1} C{cx} {y1} {cx} {y2} {x2} {y2}\" fill=\"none\" stroke=\"#777\"/>"
            ));
        } else {
            s.push_str(&format!(
                "<line x1=\"{x1}\" y1=\"{y1}\" x2=\"{x2}\" y2=\"{y2}\" stroke=\"#777\"/>"
            ));
        }
        let l = cut(&e.label, EDGE_CHARS);
        if !l.is_empty() {
            // 같은 열의 곡선은 칸 테두리 위에 겹치지 않게 곡선 바깥쪽에 적는다
            let mx = if ax == bx { x1 + 30 } else { (x1 + x2) / 2 };
            let my = (y1 + y2) / 2 - 2;
            let anchor = if ax == bx { "start" } else { "middle" };
            s.push_str(&format!(
                "<text x=\"{mx}\" y=\"{my}\" text-anchor=\"{anchor}\" font-size=\"9\" fill=\"#333\">{}</text>",
                esc(&l)
            ));
        }
    }
    for n in &list {
        let (x, y) = pos[&n.id];
        let (stroke, dash, sw, fill) = match n.side.as_str() {
            "root" => ("#1f6f5c", "", 2.5, "#e8f3ef"),
            "origin" => ("#555", " stroke-dasharray=\"4 3\"", 1.0, "#f5f5f5"),
            _ => ("#555", "", 1.0, "#fff"),
        };
        s.push_str(&format!(
            "<rect x=\"{x}\" y=\"{y}\" width=\"{BOX_W}\" height=\"{BOX_H}\" rx=\"4\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"{sw}\"{dash}/>"
        ));
        s.push_str(&format!(
            "<text x=\"{}\" y=\"{}\" fill=\"#111\">{}</text>",
            x + 6,
            y + 16,
            esc(&cut(&n.label, LABEL_CHARS))
        ));
    }
    s.push_str("</svg>");
    (s, dropped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(id: u64, label: &str, side: &str, depth: u32) -> GNode {
        GNode {
            id,
            label: label.into(),
            side: side.into(),
            depth,
        }
    }

    #[test]
    fn evil_labels_are_text_only() {
        let evil =
            "<script>alert(1)</script><a href=\"javascript:x\">&\u{202e}<image href='http://x'/>";
        let (svg, _) = render(
            &[
                n(1, evil, "root", 0),
                n(2, evil, "origin", 1),
                n(3, evil, "action", 1),
            ],
            &[
                GEdge {
                    from: 2,
                    to: 1,
                    label: evil.into(),
                },
                GEdge {
                    from: 1,
                    to: 3,
                    label: evil.into(),
                },
            ],
            evil,
        );
        // 바깥 글자는 글자로만: 만든 태그는 svg·title·path·line·text·rect 뿐이고 따옴표·방향 문자는 바꿔 쓰였다
        for tag in svg.split('<').skip(1) {
            let name: String = tag
                .trim_start_matches('/')
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect();
            assert!(
                ["svg", "title", "path", "line", "text", "rect"].contains(&name.as_str()),
                "{name}: {svg}"
            );
        }
        assert!(!svg.contains('\u{202e}'));
        assert!(!svg.contains("href=\"") && !svg.contains("href='"));
        assert!(svg.starts_with("<svg ") && svg.ends_with("</svg>"));
    }

    #[test]
    fn origin_left_action_right_and_cap() {
        let mut nodes = vec![
            n(1, "a.exe", "root", 0),
            n(2, "browser", "origin", 1),
            n(3, "x.com", "action", 1),
        ];
        let (svg, dropped) = render(&nodes, &[], "t");
        assert_eq!(dropped, 0);
        // 출신이 맨 왼쪽(x=PAD), 주인공은 한 열 오른쪽
        assert!(svg.contains(&format!("<rect x=\"{PAD}\" y=\"{PAD}\"")));
        assert!(svg.contains(&format!("<rect x=\"{}\" y=\"{PAD}\"", PAD + COL_W)));
        for i in 0..100 {
            nodes.push(n(10 + i, "f", "action", 2));
        }
        let (_, dropped) = render(&nodes, &[], "t");
        assert_eq!(dropped, 103 - MAX_NODES);
    }

    #[test]
    fn edges_to_missing_nodes_are_skipped_and_cut_respects_chars() {
        let (svg, _) = render(
            &[n(1, &"가".repeat(50), "root", 0)],
            &[GEdge {
                from: 1,
                to: 99,
                label: "x".into(),
            }],
            "t",
        );
        assert!(!svg.contains("<line"));
        assert!(svg.contains(&format!("{}…", "가".repeat(LABEL_CHARS - 1))));
        assert_eq!(render(&[], &[], "t").0, "");
    }
}
