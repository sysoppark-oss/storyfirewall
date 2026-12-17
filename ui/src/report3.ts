// 상세 보고서 3단계(통합프로젝트 「상세 보고서 기능 — 공통 규칙과 개발 의뢰 (2판)」 3.1·3.3 의 3번): agents·health.
// report.ts·report2.ts 와 같은 규칙: 조회 결과 → 보고서 모형(글자만)으로 바꾸는 순수 함수. 가리기·HTML 바꿔 쓰기·파일 쓰기는 코어가 한다.
import { type Block, type Period, type Section, MAX_ROWS, when, rfc3339 } from "./report";
import { outOfCover, coverNote } from "./report2";
import { childProcs } from "./screens/installs-text";
import { exeOnly, persistKind } from "./report-safe";
export { exeOnly, persistKind } from "./report-safe";
import { AGENT_HOW_FOUND, groupByTool, type AgentRun } from "./screens/agents-text";
import { cfaText, realtimeText, cmdlineText, gapReason } from "./screens/diag";

const ftToUnix = (ft: number) => Math.floor((ft - 116444736000000000) / 10000000);
const n = (x: number) => x.toLocaleString("ko-KR");
const baseName = (p: string | null | undefined) => (p ? p.split(/[\\/]/).pop() || p : "");

// ── AI 에이전트 감시(agents) ─────────────────────────────────────────────
export interface AgentsInput {
  items: AgentRun[] | null;
  /// 서비스가 아직 미리 계산 전(서비스가 막 켜짐) — 빈 목록이 아니라 "받지 못함"
  ready: boolean;
  /// 서비스가 가진 전체 실행 수(상한 50 으로 잘렸는지)
  total: number | null;
  coverFrom: number;
  limit: number;
}
/// 실행 한 번이 기간과 겹치는가(시작이 기간 끝 전이고 마지막 활동이 기간 시작 뒤)
const overlaps = (a: AgentRun, p: Period) => ftToUnix(a.run.start_ts) <= p.to && ftToUnix(a.run.last_ts || a.run.start_ts) >= p.from;

/// 판 비교용: 개발판 꼬리("-dev.<커밋>")를 뗀다 — 화면 판(tauri.conf)에는 꼬리가 없다
export const baseVersion = (v: string) => v.trim().replace(/-dev\..*$/, "");

export function agentsSection(x: AgentsInput, period: Period): Section {
  const notes = [
    AGENT_HOW_FOUND,
    "실행한 명령의 내용(명령줄)은 열쇠·토큰 같은 비밀 값이 섞일 수 있어 보고서에 싣지 않고 개수만 적었습니다. 같은 까닭으로 자동 실행 등록은 실행 파일 경로만, 자리잡기 명령은 종류만 적습니다. AI 도구와 나눈 대화 내용도 싣지 않습니다(이 프로그램은 대화를 기록하지 않습니다).",
    "‘만든 파일’은 실행 파일·스크립트를 사용자가 쓸 수 있는 폴더에 만든 것만 셉니다.",
  ];
  const fail = (why: string): Section => ({ id: "agents", title: "AI 에이전트 감시", count: 0, shown: 0, notes: [why, ...notes], blocks: [{ kind: "para", text: why }], items: [] });
  if (!x.items) return fail("AI 도구 목록을 받지 못했습니다 — ‘없음’이 아니라 ‘받지 못함’입니다.");
  if (!x.ready) return fail("서비스가 막 켜져 AI 도구 목록을 아직 만드는 중이었습니다 — ‘없음’이 아니라 ‘받지 못함’입니다. 1분쯤 뒤 다시 만들어 주십시오.");
  if (outOfCover(period, x.coverFrom)) {
    const c = coverNote(period, x.coverFrom, "AI 도구 목록은")!;
    return { ...fail(c), blocks: [{ kind: "para", text: "이 기간의 AI 도구 실행은 받을 수 없습니다." }] };
  }
  const c = coverNote(period, x.coverFrom, "이 구역은");
  if (c) notes.unshift(c);
  const runs = x.items.filter((a) => overlaps(a, period)).sort((a, b) => b.run.start_ts - a.run.start_ts);
  if (x.total != null && x.total > x.items.length) notes.push(`서비스가 최근 것부터 ${x.limit}번의 실행까지만 돌려줘, 전체 ${n(x.total)}번 가운데 일부만 실었습니다.`);
  else if (x.items.length >= x.limit) notes.push(`서비스가 최근 것부터 ${x.limit}번의 실행까지만 돌려줍니다 — 이보다 더 많은 실행이 있었을 수 있습니다.`);
  notes.push("AI 도구 목록은 서비스가 몇 분마다 미리 만들어 두는 것이라, 보고서를 만들기 직전 몇 분 사이에 시작한 실행은 빠질 수 있습니다.");
  const blocks: Block[] = [];
  if (!runs.length) {
    blocks.push({ kind: "para", text: "기간 안에 실행된 AI 도구가 없습니다." });
    return { id: "agents", title: "AI 에이전트 감시", count: 0, shown: 0, notes, blocks, items: [] };
  }
  const items: unknown[] = [];
  for (const g of groupByTool(runs)) {
    blocks.push({ kind: "heading", text: `${g.display} — 실행 ${n(g.runs.length)}번` });
    blocks.push({
      kind: "table",
      headers: ["시작", "마지막 활동", "실행 파일", "명령 수", "실행한 프로그램", "만든 파일", "자동 실행 등록", "접속한 곳"],
      rows: g.runs.slice(0, MAX_ROWS).map((a) => {
        const r = a.run;
        const more = r.truncated ? " 이상" : "";
        const factMore = r.truncated && !r.facts_complete ? " 이상" : "";
        return [
          when(ftToUnix(r.start_ts)), when(ftToUnix(r.last_ts || r.start_ts)), r.image,
          `${n(r.commands.length)}개${more}`, `${n(childProcs(r).length)}개${more}`, `${n(r.files.length)}개${factMore}`,
          `${n(r.autoruns.length + (r.persistence?.length ?? 0))}건${factMore}`, `${n(r.remotes.length)}곳${factMore}`,
        ];
      }),
    });
    // 도구별로 모은 접속지·실행한 프로그램·만든 파일(3.1 "도구별 접속지, 실행한 프로그램, 만든 파일")
    const remotes = new Map<string, number>();
    const progs = new Map<string, number>();
    const files = new Set<string>();
    const autos: string[][] = [];
    for (const a of g.runs) {
      for (const [name, cnt] of a.run.remotes) remotes.set(name, (remotes.get(name) ?? 0) + cnt);
      for (const p of childProcs(a.run)) progs.set(p, (progs.get(p) ?? 0) + 1);
      for (const f of a.run.files) files.add(f);
      for (const [where, target] of a.run.autoruns) autos.push([when(ftToUnix(a.run.start_ts)), where, exeOnly(target)]);
      for (const p of a.run.persistence ?? []) autos.push([when(ftToUnix(a.run.start_ts)), "자리잡기 명령", persistKind(p)]);
    }
    const rem = [...remotes.entries()].sort((a, b) => b[1] - a[1]);
    if (rem.length) blocks.push({ kind: "heading", text: `${g.display} — 접속한 곳` }, { kind: "table", headers: ["접속한 곳", "횟수"], rows: rem.slice(0, MAX_ROWS).map(([k, v]) => [k, n(v)]) });
    const pr = [...progs.entries()].sort((a, b) => b[1] - a[1]);
    if (pr.length) blocks.push({ kind: "heading", text: `${g.display} — 실행한 프로그램` }, { kind: "table", headers: ["프로그램", "경로", "실행 수"], rows: pr.slice(0, MAX_ROWS).map(([k, v]) => [baseName(k), k, n(v)]) });
    if (files.size) blocks.push({ kind: "heading", text: `${g.display} — 만든 파일` }, { kind: "table", headers: ["파일"], rows: [...files].slice(0, MAX_ROWS).map((f) => [f]) });
    if (autos.length) blocks.push({ kind: "heading", text: `${g.display} — 자동 실행 등록·자리잡기` }, { kind: "table", headers: ["실행 시작", "등록 위치", "대상"], rows: autos.slice(0, MAX_ROWS) });
    for (const [what, k] of [["접속한 곳", rem.length], ["실행한 프로그램", pr.length], ["만든 파일", files.size], ["자동 실행 등록", autos.length]] as const) {
      if (k > MAX_ROWS) notes.push(`${g.display}의 ${what}는 ${n(k)}개라 표에는 ${n(MAX_ROWS)}개만 실었습니다.`);
    }
    for (const a of g.runs) {
      items.push({
        tool: g.key, started_at: rfc3339(ftToUnix(a.run.start_ts)), last_at: rfc3339(ftToUnix(a.run.last_ts || a.run.start_ts)), image: a.run.image,
        commands: a.run.commands.length, programs: childProcs(a.run), files: a.run.files, autoruns: a.run.autoruns.map(([w, t]) => [w, exeOnly(t)]), persistence: (a.run.persistence ?? []).map(persistKind),
        remotes: a.run.remotes, truncated: !!a.run.truncated && !a.run.facts_complete,
      });
    }
  }
  if (runs.length > MAX_ROWS) notes.push(`실행이 ${n(runs.length)}번이라 도구별 표에는 ${n(MAX_ROWS)}번까지만 실었습니다.`);
  return { id: "agents", title: "AI 에이전트 감시", count: runs.length, shown: Math.min(runs.length, MAX_ROWS), notes, blocks, items };
}

// ── 설정 › 진단(health) ─────────────────────────────────────────────────
export interface HealthInput {
  now: number; last_event_ft: number | null; lost_24h: number;
  gaps_24h?: { from_ts: number; to_ts: number; events?: number; reason?: string }[];
  clock_changes_24h?: number[];
  defender?: { cfa: string; cfa_source: string; realtime: boolean | null } | null;
  cmdline?: Parameters<typeof cmdlineText>[0] | null;
}
export function healthSection(h: HealthInput | null, meta: { uiVersion: string; serviceVersion: string | null }): Section {
  const notes = ["진단은 기간이 없는 항목이라 보고서를 만든 시각 기준입니다(최근 24시간). 사실과 숫자만 적고, 원인을 단정하지 않습니다."];
  const facts: [string, string][] = [["화면 판", meta.uiVersion || "판 모름"], ["보호 서비스 판", meta.serviceVersion || "받지 못함"]];
  if (meta.serviceVersion && meta.uiVersion && baseVersion(meta.serviceVersion) !== baseVersion(meta.uiVersion)) notes.push("화면과 보호 서비스의 판이 다릅니다.");
  if (!h) {
    facts.push(["수집 상태", "받지 못함"]);
    notes.unshift("수집기 상태를 받지 못했습니다 — 아래는 ‘정상’이 아니라 ‘받지 못함’입니다.");
    return { id: "health", title: "설정 › 진단", count: 1, shown: 1, notes, blocks: [{ kind: "facts", rows: facts }], items: [{ ui_version: meta.uiVersion, service_version: meta.serviceVersion, collector: null }] };
  }
  const ago = h.last_event_ft ? Math.max(0, h.now - ftToUnix(h.last_event_ft)) : null;
  facts.push(["마지막 기록", ago == null ? "받은 기록 없음" : `${when(ftToUnix(h.last_event_ft!))} (${ago < 60 ? `${ago}초` : ago < 3600 ? `${Math.floor(ago / 60)}분` : `${Math.floor(ago / 3600)}시간`} 전)`]);
  facts.push(["최근 24시간 놓친 기록", h.lost_24h ? `${n(h.lost_24h)}건` : "없음"]);
  const gaps = h.gaps_24h ?? [];
  facts.push(["기록이 끊긴 구간", gaps.length ? `${n(gaps.length)}곳` : "없음"]);
  facts.push(["시계 변경", h.clock_changes_24h?.length ? `${n(h.clock_changes_24h.length)}번` : "없음"]);
  if (h.cmdline) facts.push(["명령줄 수집", cmdlineText(h.cmdline).text]);
  if (h.defender) {
    facts.push(["제어된 폴더 액세스(Defender)", cfaText(h.defender).text]);
    facts.push(["Defender 실시간 보호", realtimeText(h.defender.realtime)]);
    notes.push("Defender 칸은 Windows 설정 값을 읽은 것이지 실제로 동작하는지 확인한 것이 아닙니다(다른 백신을 쓰면 Defender 가 쉬고 있을 수 있습니다).");
  }
  const blocks: Block[] = [{ kind: "facts", rows: facts }];
  if (gaps.length) {
    blocks.push({ kind: "heading", text: "기록이 끊긴 구간(최근 24시간)" });
    blocks.push({ kind: "table", headers: ["시작", "끝", "원인"], rows: gaps.slice(0, MAX_ROWS).map((g) => [when(ftToUnix(g.from_ts)), when(ftToUnix(g.to_ts)), gapReason(g.reason)]) });
  }
  return {
    id: "health", title: "설정 › 진단", count: 1, shown: 1, notes, blocks,
    items: [{
      ui_version: meta.uiVersion, service_version: meta.serviceVersion,
      last_event_at: h.last_event_ft ? rfc3339(ftToUnix(h.last_event_ft)) : null, lost_24h: h.lost_24h,
      gaps_24h: gaps.map((g) => ({ from: rfc3339(ftToUnix(g.from_ts)), to: rfc3339(ftToUnix(g.to_ts)), reason: g.reason ?? null })),
      clock_changes_24h: h.clock_changes_24h?.length ?? 0,
      defender: h.defender ? { cfa: h.defender.cfa, realtime: h.defender.realtime } : null,
    }],
  };
}
