// 보고서 만들기(통합프로젝트 「상세 보고서 기능 — 공통 규칙과 개발 의뢰 (2판)」 1장, 3.3 의 1·2단계, 2.3 의 보고서 만든 기록).
// 구역을 고르고 → 기간 → 가리기 → [만들기] → (진행·취소) → 저장 위치는 코어의 저장 대화상자에서 사용자가 고른다 → [열기] [폴더 열기].
// 자료는 기존 조회 메서드(읽기 전용)로만 받는다. 서비스는 파일을 쓰지 않는다. 업로드·보내기 단추는 없다(2.3).
import { rpc } from "../rpc";
import { state } from "../state";
import { el, button, clear } from "../ui";
import {
  SECTIONS, type SectionId, type Section, type GraphBlock, type Period, type PeriodKind, type REvent, type RBlocked, type RPolicy, type RAddressBlock, type RHistory,
  periodOf, incidentsSection, blockedSection, policySection, makeReport, saveReport, openReport, reportLog, madeCells,
} from "../report";
import { summarySection, networkSection, installsSection, type RHour, type RHealth, type RConn, type RListener, type RInstall } from "../report2";
import { agentsSection, healthSection, type HealthInput } from "../report3";
import type { AgentRun } from "./agents-text";
import { getVersion } from "@tauri-apps/api/app";
import { graphBlock } from "../report-graph";
import type { Branch } from "./mindmap";

/// 뒤 단계에서 넣을 구역(3.3 의 2·3단계) — 고를 수 없다는 것을 보여 준다
const EVENTS_PAGE = 200;
const EVENTS_MAX = 2000;
/// blocked.recent 의 limit 상한(1~1000). 기간 안이 더 많으면 구역 설명에 "N건 가운데 최근 1000건만"이라고 적힌다
const BLOCKED_LIMIT = 1000;
const POLICY_HISTORY_MAX = 200;

class Cancelled extends Error {}

/// 사건 목록을 쪽마다 받아 모은다(처리 상태와 관계없이 전부, 낮음 포함). partial = 끝까지 받지 못함
export async function collectEvents(alive: () => boolean, call: typeof rpc = rpc): Promise<{ events: REvent[]; partial: boolean; error?: string }> {
  const events: REvent[] = [];
  let after: string | undefined;
  for (;;) {
    if (!alive()) throw new Cancelled();
    const r = await call<{ items: REvent[]; next?: string | null }>("story.events", { level_min: "normal", triage: "all", cursor: { limit: EVENTS_PAGE, ...(after ? { after } : {}) } });
    if (!r.ok) return { events, partial: true, error: r.error.message };
    events.push(...(r.result.items ?? []));
    const next = r.result.next;
    if (!next || !(r.result.items ?? []).length) return { events, partial: false };
    if (events.length >= EVENTS_MAX) return { events, partial: true };
    after = String(next);
  }
}

/// 아래 칸(그림)은 위 칸(인시던트)을 고를 때만 고를 수 있다
function dependsOn(parent: HTMLInputElement, child: HTMLInputElement) {
  const sync = () => { child.disabled = !parent.checked; };
  parent.addEventListener("change", sync);
  sync();
}

export function reportScreen(): HTMLElement {
  const root = el("div", "screen report-make");
  const graphChk = el("input");
  graphChk.type = "checkbox";
  graphChk.checked = true;
  root.append(el("h2", undefined, "보고서 만들기"));
  root.append(el("p", "muted", "고른 메뉴의 기록을 HTML 한 파일로 저장합니다. 브라우저로 열어 보고, 브라우저 인쇄로 PDF를 만들 수 있습니다. 파일은 고르신 위치에만 저장하며 어디로도 보내지 않습니다."));

  // 1) 구역
  const secBox = el("fieldset", "card");
  secBox.append(el("legend", undefined, "담을 메뉴"));
  const checks = new Map<SectionId, HTMLInputElement>();
  for (const s of SECTIONS) {
    const c = el("input");
    c.type = "checkbox";
    c.checked = true;
    checks.set(s.id, c);
    secBox.append(el("label", "block", c, ` ${s.title}`));
    if (s.id === "incidents") secBox.append(el("label", "block report-sub", graphChk, " 사건마다 마인드맵 그림 넣기"));
  }
  dependsOn(checks.get("incidents")!, graphChk);

  // 2) 기간
  const perBox = el("fieldset", "card");
  perBox.append(el("legend", undefined, "기간"));
  const kinds: [PeriodKind, string][] = [["today", "오늘"], ["7d", "최근 7일"], ["30d", "최근 30일"], ["custom", "직접"]];
  const radios = new Map<PeriodKind, HTMLInputElement>();
  const from = el("input");
  const to = el("input");
  from.type = to.type = "date";
  from.setAttribute("aria-label", "시작 날짜");
  to.setAttribute("aria-label", "끝 날짜");
  const custom = el("span", "report-custom", " ", from, " ~ ", to);
  for (const [k, label] of kinds) {
    const r = el("input");
    r.type = "radio";
    r.name = "report-period";
    r.checked = k === "7d";
    r.addEventListener("change", () => { custom.hidden = !radios.get("custom")!.checked; });
    radios.set(k, r);
    perBox.append(el("label", "block", r, ` ${label}`, ...(k === "custom" ? [custom] : [])));
  }
  custom.hidden = true;
  perBox.append(el("p", "muted small", "정책과 듣는 포트는 기간이 없는 목록이라 만든 시각 기준으로 적습니다(정책 변경 이력만 기간으로 거릅니다). 연결 기록은 최근 7일, 시간대 요약·설치 이력은 최근 30일까지만 받을 수 있어, 그보다 긴 기간이면 보고서에 그렇다고 적습니다."));

  // 3) 가리기
  const maskBox = el("fieldset", "card");
  maskBox.append(el("legend", undefined, "가리기"));
  const mask = el("input");
  mask.type = "checkbox";
  mask.checked = true;
  maskBox.append(el("label", "block", mask, " 남에게 보여 줄 수 있게 가리기"));
  maskBox.append(el("p", "muted small", "내부 주소는 ‘내부-1’처럼, PC 이름·사용자 이름은 ‘PC-1’·‘사용자’로, MAC 주소는 앞 절반만 남깁니다. 바깥 목적지 주소와 도메인은 가리지 않습니다 — 보는 사람이 판단할 대상입니다."));
  // 4) 원자료(2.6): 같은 내용을 프로그램이 읽을 수 있는 JSON 으로 함께. 가리기를 켰으면 원자료도 가린 값이다
  const raw = el("input");
  raw.type = "checkbox";
  raw.checked = false;
  maskBox.append(el("label", "block", raw, " 원자료(JSON)도 함께 저장"), el("p", "muted small", "같은 폴더에 ‘…-data.json’ 파일을 하나 더 만듭니다. 다른 프로그램으로 합치거나 다시 살펴볼 때 씁니다. 위의 가리기를 그대로 따릅니다."));

  const out = el("div", "report-out");
  out.setAttribute("role", "status");
  let running: { cancelled: boolean } | null = null;
  const make = button("만들기", () => void start(), "btn primary");
  const cancel = button("취소", () => { if (running) running.cancelled = true; }, "btn");
  cancel.hidden = true;
  // 보고서 만든 기록(2.3): 이 PC 의 사용자 폴더에만 남는 편의 기록. 접어 두고, 펼치면 최근 것부터 보인다
  const made = el("details", "card report-made");
  const madeBody = el("div");
  made.append(
    el("summary", undefined, "보고서 만든 기록"),
    el("p", "muted small", "보고서를 만들 때마다 이 PC의 사용자 폴더에 한 줄씩 남깁니다. 어디로도 보내지 않습니다. 직접 지우거나 고칠 수 있는 기록이라 증빙으로 쓸 수는 없습니다."),
    madeBody,
  );
  const MADE_SHOWN = 20;
  // 실패한 줄에도 경로가 있다(쓰려던 곳) — "저장한 곳"이라고 하면 저장된 것처럼 읽힌다(검수 지적)
  // 경로는 길어서 칸에 넣으면 좁은 창에서 한 글자씩 세로로 쪼개진다(캡처 확인) — 줄마다 아래 한 줄을 통째로 쓴다
  const HEAD = ["만든 시각", "담은 메뉴", "기간", "가리기 · 원자료", "결과"];
  const loadMade = async () => {
    const items = await reportLog(MADE_SHOWN + 1);
    if (!items.length) return madeBody.replaceChildren(el("p", "muted", "아직 만든 보고서가 없습니다."));
    const table = el("table", "report-made-table");
    table.append(el("thead", undefined, el("tr", undefined, ...HEAD.map((h) => el("th", undefined, h)))));
    const tb = el("tbody");
    for (const e of items.slice(0, MADE_SHOWN)) {
      const cells = madeCells(e);
      tb.append(el("tr", e.ok ? "entry" : "entry failed", ...cells.slice(0, 5).map((c) => el("td", undefined, c))));
      const pathCell = el("td", "mono", `${e.ok ? "저장 경로" : "저장하려던 경로"}: ${cells[5]}`);
      pathCell.colSpan = HEAD.length;
      tb.append(el("tr", "path", pathCell));
    }
    table.append(tb);
    // "최근 3건"은 전부인지 일부인지 두 가지로 읽혔다(검수 지적)
    madeBody.replaceChildren(table, el("p", "muted small", items.length > MADE_SHOWN ? `최근 ${MADE_SHOWN}건만 표시합니다. 그 앞의 기록도 파일에는 남아 있습니다.` : `모두 ${items.length}건`));
  };
  made.addEventListener("toggle", () => { if (made.open) void loadMade(); });
  root.append(secBox, perBox, maskBox, el("div", "actions", make, cancel), out, made);
  root.addEventListener("screen-leave", () => { if (running) running.cancelled = true; });

  const say = (text: string, cls = "muted") => out.replaceChildren(el("p", cls, text));

  /// 가리기를 끄면 저장 전에 한 번 확인(2.4)
  const confirmUnmasked = () => new Promise<boolean>((resolve) => {
    const dlg = el("dialog", "ack");
    dlg.append(
      el("h3", undefined, "가리지 않고 만들까요?"),
      el("p", undefined, "내부 주소, PC 이름이 그대로 들어갑니다."),
      el("div", "actions", button("돌아가기", () => dlg.close("no"), "btn"), button("가리지 않고 만들기", () => dlg.close("yes"), "btn danger")),
    );
    document.body.append(dlg);
    dlg.addEventListener("close", () => { dlg.remove(); resolve(dlg.returnValue === "yes"); });
    dlg.showModal();
  });

  async function start() {
    if (running) return;
    const picked = SECTIONS.filter((s) => checks.get(s.id)!.checked).map((s) => s.id);
    if (!picked.length) return say("담을 메뉴를 하나 이상 골라 주세요.", "warn");
    const now = Math.floor(Date.now() / 1000);
    const kind = kinds.find(([k]) => radios.get(k)!.checked)![0];
    const period = periodOf(kind, now, from.value, to.value);
    if (!period) return say("시작 날짜와 끝 날짜를 확인해 주세요(시작이 끝보다 뒤일 수 없습니다).", "warn");
    // 앞서 만든 결과 줄이 확인 창 뒤에 남아 지금 것처럼 보이지 않게 먼저 지운다
    clear(out);
    if (!mask.checked && !(await confirmUnmasked())) return;
    const run = (running = { cancelled: false });
    const alive = () => !run.cancelled;
    make.disabled = true;
    cancel.hidden = false;
    try {
      const sections: Section[] = [];
      const warns: string[] = [];
      const shared: Shared = {};
      for (const [i, id] of picked.entries()) {
        const title = SECTIONS.find((s) => s.id === id)!.title;
        say(`${title} 기록을 모으는 중… (${i + 1}/${picked.length})`);
        const sec = await collect(id, period, now, alive, warns, shared, graphChk.checked && !graphChk.disabled);
        if (!alive()) throw new Cancelled();
        sections.push(sec);
      }
      say("저장 위치를 골라 주세요…");
      const r = await saveReport(makeReport(sections, period, now, state.serverVersion || "판 모름", mask.checked), now, raw.checked);
      // 성공이든 실패든 코어가 기록을 남겼다 — 펼쳐져 있으면 새로 읽는다
      if (made.open) void loadMade();
      if (!r.ok) return say(`보고서를 만들지 못했습니다: ${r.message}`, "error");
      if (!r.saved) return say("저장을 취소했습니다. 파일은 만들지 않았습니다.");
      const note = el("p", "muted small");
      const open = (what: "file" | "folder") => void openReport(what).then((e) => { note.textContent = e ?? ""; });
      out.replaceChildren(
        el("p", "ok", `저장했습니다 (${Math.max(1, Math.round(r.bytes / 1024))} KB, ${mask.checked ? "가리기 켬" : "가리기 끔"})`),
        el("p", "mono", r.path),
        ...(r.jsonPath ? [el("p", "mono", r.jsonPath)] : []),
        ...(r.jsonReplaced ? [el("p", "muted", "같은 이름의 원자료(JSON) 파일이 있어 새것으로 바꿨습니다.")] : []),
        ...warns.map((w) => el("p", "warn small", w)),
        el("div", "actions", button("열기", () => open("file"), "btn primary"), button("폴더 열기", () => open("folder"), "btn")),
        note,
      );
      // 실기 확인(install-218): 결과가 화면 아래에 생겨 스크롤해야 보였다 — 결과 줄로 옮겨 보인다
      out.scrollIntoView({ block: "nearest" });
    } catch (e) {
      if (e instanceof Cancelled) say("취소했습니다. 파일은 만들지 않았습니다.");
      else say(`보고서를 만들지 못했습니다: ${String(e).slice(0, 200)}`, "error");
    } finally {
      running = null;
      make.disabled = false;
      cancel.hidden = true;
    }
  }
  return root;
}

/// 여러 구역이 같이 쓰는 조회(요약·인시던트의 사건 목록, 요약·네트워크의 연결 기록)는 한 번만 받는다
interface Shared {
  events?: Promise<{ events: REvent[]; partial: boolean; error?: string }>;
  conns?: Promise<{ items: RConn[] | null; from: number; capped: boolean; windowed: boolean; error?: string }>;
}
/// connections.list 의 상한: 7일, 1,000줄(서비스 쪽 clamp·PAGE_MAX)
const CONN_MAX_SECS = 7 * 86400;
const CONN_LIMIT = 1000;
/// traffic.hourly·installs.list 의 상한: 30일
const DAYS_30 = 30 * 86400;
const INSTALLS_LIMIT = 100;
const AGENTS_LIMIT = 50;
/// 마인드맵 그림을 넣는 사건 수 상한(사건마다 graph.neighbors 한 번)
const MAX_GRAPHS = 30;
function sharedEvents(s: Shared, alive: () => boolean, warns: string[]) {
  if (!s.events) s.events = collectEvents(alive).then((got) => {
    if (got.error) warns.push(`인시던트 목록을 끝까지 받지 못했습니다(${got.error}). 받은 ${got.events.length}건만 실었습니다.`);
    return got;
  });
  return s.events;
}
function sharedConns(s: Shared, period: Period, now: number, warns: string[]) {
  if (!s.conns) {
    const secs = Math.min(CONN_MAX_SECS, Math.max(1, now - period.from));
    // 직접 기간(끝이 지금보다 앞)은 서비스에 끝 시각을 넘겨 그 뒤 접속을 빼고 센다(보고서 2단계 검수 2번)
    const until = period.to < now ? period.to : undefined;
    s.conns = rpc<{ items: RConn[]; truncated?: boolean; until_ft?: number | null }>("connections.list", { since_secs: secs, ...(until !== undefined ? { until } : {}), cursor: { limit: CONN_LIMIT } }).then((r) => {
      if (!r.ok) {
        warns.push(`연결 기록을 받지 못했습니다(${r.error.message}).`);
        return { items: null, from: now - secs, capped: false, windowed: true, error: r.error.message };
      }
      const items = r.result.items ?? [];
      // 잘림은 서비스가 보이는 범위로 거르기 전에 센 값(일반 사용자는 거른 뒤 수가 줄어 놓친다). 예전 서비스면 받은 줄 수로
      return { items, from: now - secs, capped: r.result.truncated ?? items.length >= CONN_LIMIT, windowed: until === undefined || r.result.until_ft != null };
    });
  }
  return s.conns;
}
/// 구역 하나의 자료를 받아 모형으로. 못 받은 것은 0건으로 그리지 않고 구역 설명·경고에 적는다
async function collect(id: SectionId, period: Period, now: number, alive: () => boolean, warns: string[], shared: Shared = {}, withGraphs = false): Promise<Section> {
  if (id === "incidents") {
    const got = await sharedEvents(shared, alive, warns);
    const first = incidentsSection(got.events, period, got.partial);
    if (!withGraphs) return first;
    // 실을 사건(앞 MAX_GRAPHS 건)의 그림 자료를 받는다 — 한 번에 4건씩
    const roots = (first.items as { root: number; title: string }[]).slice(0, MAX_GRAPHS);
    const byRoot = new Map<number, GraphBlock | null>();
    let failed = 0;
    for (let i = 0; i < roots.length; i += 4) {
      if (!alive()) throw new Cancelled();
      await Promise.all(roots.slice(i, i + 4).map(async (ev) => {
        const r = await rpc<{ branches: Branch[]; truncated: boolean }>("graph.neighbors", { node_id: ev.root, max_depth: 2 });
        if (!r.ok) { failed++; return; }
        byRoot.set(ev.root, graphBlock(r.result.branches ?? [], !!r.result.truncated, `${ev.title || `사건 #${ev.root}`} 마인드맵`));
      }));
    }
    if (failed) warns.push(`인시던트 ${failed}건의 마인드맵 그림 자료를 받지 못했습니다(볼 수 없는 사건 포함).`);
    return incidentsSection(got.events, period, got.partial, { byRoot, asked: roots.length, failed });
  }
  if (id === "summary") {
    const [hr, hl, ev, cn] = await Promise.all([
      rpc<{ items: RHour[] }>("traffic.hourly", { since_secs: Math.min(DAYS_30, Math.max(3600, now - period.from)) }),
      rpc<RHealth>("collector.health", {}),
      sharedEvents(shared, alive, warns),
      sharedConns(shared, period, now, warns),
    ]);
    if (!hr.ok) warns.push(`시간대 요약을 받지 못했습니다(${hr.error.message}).`);
    if (!hl.ok) warns.push(`수집기 상태를 받지 못했습니다(${hl.error.message}).`);
    return summarySection({
      hours: hr.ok ? hr.result.items ?? [] : null, hoursFrom: now - DAYS_30,
      // 첫 쪽부터 못 받았으면 0건이 아니라 "받지 못함"(검수 5번)
      events: ev.error && !ev.events.length ? null : ev.events, eventsPartial: ev.partial,
      conns: cn.items, connsFrom: cn.from, connsCapped: cn.capped,
      health: hl.ok ? hl.result : null,
    }, period);
  }
  if (id === "network") {
    const [cn, ls] = await Promise.all([sharedConns(shared, period, now, warns), rpc<{ items: RListener[] }>("listeners.list", {})]);
    if (!ls.ok) warns.push(`듣는 포트 목록을 받지 못했습니다(${ls.error.message}).`);
    return networkSection(cn.items, ls.ok ? ls.result.items ?? [] : null, period, { connsFrom: cn.from, capped: cn.capped, windowed: cn.windowed });
  }
  if (id === "agents") {
    // 서비스 범위 1~7일, 50번까지(agents.list 검증)
    const days = Math.min(7, Math.max(1, Math.ceil((now - period.from) / 86400)));
    const r = await rpc<{ ready: boolean; items: AgentRun[]; total?: number }>("agents.list", { days, limit: AGENTS_LIMIT });
    if (!r.ok) warns.push(`AI 도구 목록을 받지 못했습니다(${r.error.message}).`);
    return agentsSection({
      items: r.ok ? r.result.items ?? [] : null, ready: r.ok ? r.result.ready !== false : true,
      total: r.ok ? r.result.total ?? null : null, coverFrom: now - days * 86400, limit: AGENTS_LIMIT,
    }, period);
  }
  if (id === "health") {
    const [h, ui] = await Promise.all([rpc<HealthInput>("collector.health", {}), getVersion().catch(() => "")]);
    if (!h.ok) warns.push(`수집기 상태를 받지 못했습니다(${h.error.message}).`);
    return healthSection(h.ok ? h.result : null, { uiVersion: ui, serviceVersion: state.serverVersion || null });
  }
  if (id === "installs") {
    const days = Math.min(30, Math.max(1, Math.ceil((now - period.from) / 86400)));
    const r = await rpc<{ items: RInstall[] }>("installs.list", { days, limit: INSTALLS_LIMIT });
    if (!r.ok) warns.push(`설치 이력을 받지 못했습니다(${r.error.message}).`);
    return installsSection(r.ok ? r.result.items ?? [] : null, period, { coverFrom: now - days * 86400, limit: INSTALLS_LIMIT });
  }
  if (id === "blocked") {
    const r = await rpc<{ items: RBlocked[]; matched?: number; total?: number; oldest?: number | null }>("blocked.recent", { limit: BLOCKED_LIMIT, q: "", since: period.from });
    if (!r.ok) {
      warns.push(`차단 기록을 받지 못했습니다(${r.error.message}).`);
      const sec = blockedSection([], period);
      sec.notes.unshift("차단 기록을 받지 못했습니다 — 아래는 ‘없음’이 아니라 ‘받지 못함’입니다.");
      return sec;
    }
    return blockedSection(r.result.items ?? [], period, { matched: r.result.matched, ringTotal: r.result.total, oldest: r.result.oldest ?? null });
  }
  const list = await rpc<{ items: RPolicy[]; address_block_items?: RAddressBlock[] }>("policy.list", {});
  if (!list.ok) {
    warns.push(`정책 목록을 받지 못했습니다(${list.error.message}).`);
    const sec = policySection([], [], [], period, now);
    sec.notes.unshift("정책 목록을 받지 못했습니다 — 아래는 ‘없음’이 아니라 ‘받지 못함’입니다.");
    return sec;
  }
  const history: RHistory[] = [];
  let missing = 0;
  for (const p of list.result.items.slice(0, POLICY_HISTORY_MAX)) {
    if (!alive()) throw new Cancelled();
    const h = await rpc<{ items: { ts: number; action: string; result: string; actor: string }[] }>("policy.history", { policy_id: p.id });
    if (!h.ok) { missing++; continue; }
    for (const x of h.result.items ?? []) history.push({ policy: p.name, ts: x.ts, action: String(x.action), result: String(x.result), actor: String(x.actor) });
  }
  missing += Math.max(0, list.result.items.length - POLICY_HISTORY_MAX);
  if (missing) warns.push(`정책 ${missing}건의 변경 이력은 받지 못했습니다.`);
  return policySection(list.result.items, list.result.address_block_items ?? [], history, period, now, missing);
}

/// 사건 카드의 [이 건 보고서] 결과 한 줄
export function savedLine(path: string): string {
  return `보고서를 저장했습니다(가리기 켬): ${path}`;
}
