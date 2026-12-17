// 보고서의 사건 마인드맵 그림(3.1 incidents "마인드맵 그림(선택, 인라인 SVG)") — graph.neighbors 결과를 보고서 모형의 graph 블록으로.
// 그림 자체(배치·SVG·바꿔 쓰기)는 코어(crates/report graph_svg)가 만든다. 여기서는 칸과 선만 고른다.
// 명령줄 칸은 싣지 않는다(비밀 값이 섞일 수 있다 — report-safe 와 같은 까닭). 자동 실행 칸은 등록 위치 이름만.
import type { GraphBlock } from "./report";
import { REL, type Branch } from "./screens/mindmap";

const base = (p: string) => p.split(/[\\/]/).pop() || p;

/// 도메인 칸: 다운로드 출처 칸은 URL 에서 잘라 만든 이름이라 "아이디:암호@", "?쿼리", "#조각"이 남을 수 있다(검수 지적) — 호스트만
export function hostOnly(raw: string): string {
  let h = raw.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  h = h.split(/[/?#]/)[0] ?? "";
  const at = h.lastIndexOf("@");
  if (at >= 0) h = h.slice(at + 1);
  return h || "(이름 없는 출처)";
}

function labelOf(b: Branch): string | null {
  const n = b.node;
  const raw = n.label || n.key;
  switch (n.kind) {
    case "command":
      return null;
    case "process":
      return base(raw);
    case "file":
      return `파일 ${base(raw)}`;
    case "autorun":
      return `자동 실행 ${base(n.key)}`;
    case "domain":
      return hostOnly(raw);
    default:
      return raw;
  }
}

/// 주인공 기준으로 펼친 가지들 → 그림 블록. 그릴 칸이 주인공 하나뿐이면 null
export function graphBlock(branches: Branch[], truncated: boolean, title: string): GraphBlock | null {
  // 같은 칸이 여러 자리에 나오면 가장 얕은 자리 하나만(화면 마인드맵과 같은 규칙). 같은 깊이면 오른쪽(한 일) 우선
  const rank = (b: Branch) => b.depth * 2 + (b.side === "origin" ? 1 : 0);
  const best = new Map<number, Branch>();
  for (const b of branches) {
    const cur = best.get(b.node.id);
    if (!cur || rank(b) < rank(cur)) best.set(b.node.id, b);
  }
  // 조상 쪽 "실행 파일" 칸(판정 근거 아님)은 같은 이름이 두 번 보이는 혼동이라 뺀다(화면과 같음)
  const hidden = (b: Branch) => b.side === "origin" && b.node.kind === "file" && b.via?.rel === "executed_as" && b.via.chapter == null;
  const nodes: GraphBlock["nodes"] = [];
  const keep = new Set<number>();
  for (const b of best.values()) {
    if (hidden(b)) continue;
    const label = labelOf(b);
    if (label === null) continue;
    keep.add(b.node.id);
    nodes.push({ id: b.node.id, label, side: b.depth === 0 ? "root" : b.side, depth: b.depth });
  }
  // 주인공과 선으로 이어지지 않는 칸(숨긴 칸 너머의 출신 등)은 떠 보이므로 뺀다(검수 지적)
  const rootId = nodes.find((n) => n.side === "root")?.id;
  const adj = new Map<number, number[]>();
  for (const b of branches) {
    const v = b.via;
    if (!v || !keep.has(v.src) || !keep.has(v.dst)) continue;
    adj.set(v.src, [...(adj.get(v.src) ?? []), v.dst]);
    adj.set(v.dst, [...(adj.get(v.dst) ?? []), v.src]);
  }
  const reach = new Set<number>(rootId != null ? [rootId] : []);
  const todo = [...reach];
  while (todo.length) for (const x of adj.get(todo.pop()!) ?? []) if (!reach.has(x)) { reach.add(x); todo.push(x); }
  for (let i = nodes.length - 1; i >= 0; i--) if (!reach.has(nodes[i]!.id)) { keep.delete(nodes[i]!.id); nodes.splice(i, 1); }
  if (nodes.length < 2) return null;
  // 주인공이 맨 앞에(코어는 들어온 순서로 줄을 매긴다)
  nodes.sort((a, b) => (a.side === "root" ? -1 : b.side === "root" ? 1 : 0));
  const edges: GraphBlock["edges"] = [];
  const seenE = new Set<string>();
  for (const b of branches) {
    const v = b.via;
    if (!v || !keep.has(v.src) || !keep.has(v.dst)) continue;
    const k = `${v.src}>${v.dst}>${v.rel}`;
    if (seenE.has(k)) continue;
    seenE.add(k);
    edges.push({ from: v.src, to: v.dst, label: REL[v.rel] ?? v.rel });
  }
  return { kind: "graph", title, nodes, edges, truncated };
}
