// 막힌 것(차단 목록 자동 차단): 막힌 주소를 한 화면에 모으고 하나씩 푼다.
// 목록(피드)은 서비스가 스스로 받아 바꾼다. 받기가 실패하면 이전 목록으로 계속 막고, 여기에 그 사실과 마지막 성공 시각을 적는다.
// 풀기·다시 막기·켜기·끄기는 승인 창(관리자)을 거친다.
import { rpc, mutation, isElevated } from "../rpc";
import { el, ext, button, clear, cleanText, errorBox, fmtShort } from "../ui";
import { fileName, sanitize } from "../sanitize";
import { failBox, loadingBox } from "../list-state";

export interface ThreatItem {
  kind: string;
  value: string;
  n: number;
  first: number;
  last: number;
  lists: string[];
  /// 지금도 막고 있는가
  blocked: boolean;
  apps: { app: string; dir: string; n: number; rport: number }[];
}
export interface ThreatFeed {
  id: string;
  name: string;
  home: string;
  license: string;
  every_secs: number;
  enabled: boolean;
  /// 전체 항목(주소 + 도메인)
  entries: number;
  /// 그중 도메인. 도메인 차단을 켜야 막는다
  names?: number;
  /// 여럿이 함께 쓰는 사이트라 막지 못하는 항목
  shared?: number;
  /// 개인 키가 있어야 받는 목록: 키를 받는 곳
  key_page?: string | null;
  has_key?: boolean;
  /// 저장한 키를 읽지 못함
  key_err?: boolean;
  /// 받아 둔 목록을 잃어 전에 막던 주소만 이어서 막는 중
  lost?: boolean;
  last_ok: number | null;
  last_try: number | null;
  last_err: string | null;
  next_try: number;
}
/// 서명 없는 프로그램 하나. 켜기 전이면 막힐 것, 켠 뒤면 막는 것
export interface ThreatApp {
  value: string;
  path: string;
  /// "nosignature" 또는 "untrusted:…"
  status: string;
  last: number;
  /// 전에 접속한 기록이 있음
  net: boolean;
  blocked: boolean;
}
export interface ThreatStatus {
  /// 도메인 차단. on 은 켜라고 한 것, state 는 실제(off·starting·on·failed)
  names?: { on: boolean; state: string; error: string | null };
  /// will: 켜면 실제로 막힐 수(지워진 파일·상한을 뺌). elsewhere: 네트워크 폴더 등에서 실행돼 막을 수 없는 수
  apps: { on: boolean; blocked: number; will: number; elsewhere: number; total: number; matched: number; over: number; error: string | null; items: ThreatApp[] };
  on: boolean;
  /// 지금 실제로 걸린 필터 수. 0 이면 켜져 있어도 막지 못한다
  filters: number;
  /// 규칙을 바꾸지 못한 까닭(이전 규칙은 그대로)
  error: string | null;
  /// 저장 파일을 열지 못해 메모리로 도는 중. 막기·풀기는 그대로 된다
  broken: string | null;
  feeds: ThreatFeed[];
  releases: { kind: string; value: string; ts: number; actor: string }[];
  /// 막힌 것(푼 것은 뺌). 많으면 최근 것만 오고 total 이 전체 수다
  items: ThreatItem[];
  total: number;
}

/// 누가 어느 쪽으로: "chrome.exe · 나감 · 3번". 여러 프로그램이면 앞 둘과 나머지 수
export function whoText(it: ThreatItem): string {
  if (!it.apps.length) return "막힌 기록 없음";
  if (it.kind === "app") return "서명 없는 프로그램";
  // Windows 가 프로그램 대신 물어봐서 누가 찾았는지는 알 수 없다
  if (it.kind === "domain") return "사이트 이름 (어느 프로그램인지는 알 수 없음)";
  const one = it.apps.map((a) => {
    const name = a.app ? fileName(sanitize(a.app, 400).text) : "(프로그램 모름)";
    return `${name} · ${a.dir === "in" ? "들어옴" : a.dir === "out" ? "나감" : "방향 모름"} · ${a.n}번`;
  });
  return one.length > 2 ? `${one.slice(0, 2).join(", ")} 외 ${one.length - 2}개` : one.join(", ");
}

/// 키가 있어야 받는데 아직 없는 목록
const noKey = (f: ThreatFeed): boolean => !!f.key_page && !f.has_key;

/// 지금 막는 데 쓰거나 곧 받을 목록
const inUse = (f: ThreatFeed): boolean => f.enabled && (!!f.last_ok || !!f.lost || !noKey(f));

/// 주소 차단에 쓰는 항목 수(도메인은 따로 막는다)
const usable = (f: ThreatFeed): number => f.entries - (f.names ?? 0);

/// 항목 수 칸
export function countText(f: ThreatFeed, names = false): string {
  const n = (x: number) => x.toLocaleString("ko-KR");
  if (!f.names && !f.shared) return n(f.entries);
  const parts = [`도메인 ${n(f.names ?? 0)}${names ? "" : " (도메인 차단을 켜야 막음)"}`];
  if (usable(f)) parts.unshift(`주소 ${n(usable(f))}`);
  if (f.shared) parts.push(`함께 쓰는 사이트라 막지 못함 ${n(f.shared)}`);
  return parts.join(" · ");
}

/// 받는 간격 칸
export function everyText(secs: number): string {
  const h = Math.round(secs / 3600);
  return h >= 168 ? "일주일에 한 번" : h >= 24 ? "하루 한 번" : h <= 1 ? "한 시간마다" : `${h}시간마다`;
}

/// 붙여 넣은 키를 다듬는다. 모양이 틀리면 null
export function cleanKey(s: string): string | null {
  const k = s.trim();
  return /^[A-Za-z0-9]{16,128}$/.test(k) ? k : null;
}

/// 목록 한 줄의 상태 글자. 실패해도 이전 목록으로 막고 있으면 그렇게 적는다
export function feedState(f: ThreatFeed, on: boolean): { text: string; warn: boolean } {
  if (!f.enabled) return { text: "쓰지 않음", warn: false };
  if (noKey(f)) {
    const why = f.key_err ? "저장한 키를 읽지 못했습니다. 키를 다시 넣어 주세요" : f.last_ok || f.lost ? "키가 없어 새로 받지 않음" : "키를 넣으면 받습니다";
    const old = f.last_ok ? ` — ${fmtShort(f.last_ok)}에 받은 이전 목록을 씁니다` : f.lost ? " — 전에 막던 주소만 그대로 씁니다" : "";
    return { text: why + old, warn: !!f.key_err || !!f.lost };
  }
  if (!on) return { text: "꺼져 있음", warn: false };
  if (f.last_err) {
    return f.last_ok
      ? { text: `받지 못함 — ${fmtShort(f.last_ok)}에 받은 이전 목록으로 계속 막는 중 (${f.last_err})`, warn: true }
      : { text: `아직 받지 못함 (${f.last_err})`, warn: true };
  }
  return f.last_ok ? { text: `${fmtShort(f.last_ok)} 받음`, warn: false } : { text: "곧 받습니다", warn: false };
}

/// 머리 한 줄: 걸려고 한 것이 아니라 실제로 걸린 것을 말한다
export function headText(s: ThreatStatus): string {
  if (!s.on) return s.filters ? "꺼져 있으나 규칙이 남아 있습니다" : "자동 차단이 꺼져 있습니다";
  const used = s.feeds.filter(inUse);
  if (!used.length) return "켜져 있지만 쓰는 목록이 없어 막지 않습니다";
  if (!s.filters) {
    if (used.some((f) => f.last_ok && usable(f) > 0)) return "켜져 있지만 지금은 막지 못하고 있습니다";
    if (used.every((f) => f.last_ok)) return "켜져 있지만 받은 목록에 막을 주소가 없습니다";
    return used.some((f) => f.last_err) ? "켜져 있지만 아직 목록을 받지 못해 막지 못합니다" : "켜져 있습니다 — 목록을 받는 중";
  }
  if (s.error) return "새 목록을 적용하지 못해 이전 규칙으로 막는 중입니다";
  const n = used.reduce((a, f) => a + (f.last_ok ? usable(f) : 0), 0);
  if (!n) return "켜져 있습니다 — 목록을 다시 받는 동안 이전 규칙으로 막는 중";
  return `켜져 있습니다 — 목록 항목 ${n.toLocaleString("ko-KR")}개로 막는 중`;
}

/// 도메인 차단 단락의 제목. 켜라고 한 것이 아니라 실제 상태를 말한다
export function namesText(s: ThreatStatus): { text: string; warn: boolean } {
  const n = s.names;
  if (!n?.on) return { text: "도메인 차단은 꺼져 있습니다", warn: false };
  if (!s.on) return { text: "도메인 차단: 자동 차단이 꺼져 있어 막지 않습니다", warn: false };
  if (n.state === "failed") return { text: "도메인 차단을 켰지만 막지 못하고 있습니다", warn: true };
  if (n.state !== "on") return { text: "도메인 차단을 켜는 중", warn: false };
  const all = s.feeds.filter((f) => f.enabled).reduce((a, f) => a + (f.names ?? 0), 0);
  return { text: all ? `도메인 차단이 켜져 있습니다 — 목록의 도메인 ${all.toLocaleString("ko-KR")}개(겹친 것 포함)` : "도메인 차단이 켜져 있습니다 — 목록을 받는 중", warn: false };
}

/// 접힌 목록 단락의 제목. 받지 못한 사실은 펼치지 않아도 보인다
export function feedsText(s: ThreatStatus): { text: string; warn: boolean } {
  const used = s.feeds.filter(inUse);
  const bad = used.filter((f) => feedState(f, s.on).warn);
  const old = bad.filter((f) => f.last_ok).length;
  const none = bad.length - old;
  const parts = [`차단 목록 ${used.length}개`];
  if (old) parts.push(`${old}개는 새로 받지 못해 이전 목록으로 계속 막는 중`);
  if (none) parts.push(`${none}개는 아직 받지 못함`);
  return { text: parts.join(" · "), warn: bad.length > 0 };
}

/// 서명 없는 프로그램 단락의 제목
export function appsText(a: ThreatStatus["apps"]): { text: string; warn: boolean } {
  const n = (x: number) => x.toLocaleString("ko-KR");
  if (!a.on) return { text: `서명 없는 프로그램 차단은 꺼져 있습니다 — 켜면 ${n(a.will)}개가 인터넷에 접속하지 못합니다`, warn: false };
  const miss = a.error ? " · 막지 못한 것이 있습니다" : a.over ? ` · ${n(a.over)}개는 너무 많아 막지 못함` : a.elsewhere ? ` · 네트워크 폴더 등에서 실행한 ${n(a.elsewhere)}개는 막지 못함` : "";
  return { text: `서명 없는 프로그램 ${n(a.blocked)}개의 인터넷 접속을 막는 중${miss}`, warn: !!miss };
}

/// 확인: 관리자 권한으로 실행 중이면 승인 창이 없어 한 번 묻는다
function ask(title: string, body: string, yesText: string): Promise<boolean> {
  return new Promise((done) => {
    const dlg = document.createElement("dialog");
    dlg.className = "ack";
    dlg.append(el("h3", undefined, title), el("p", undefined, body));
    let yes = false;
    dlg.append(el("div", "actions", button("그대로 두기", () => dlg.close(), "btn"), button(yesText, () => { yes = true; dlg.close(); }, "btn danger-outline")));
    dlg.addEventListener("close", () => { dlg.remove(); done(yes); });
    document.body.append(dlg);
    dlg.showModal();
  });
}

/// 개인 키를 받는 창. 값은 화면·저장소에 남기지 않고, 창을 닫으면 칸도 비운다
function askKey(f: ThreatFeed): Promise<string | null> {
  return new Promise((done) => {
    const dlg = document.createElement("dialog");
    dlg.className = "ack";
    dlg.setAttribute("aria-label", `${f.name} 키 넣기`);
    const input = el("input", "search");
    input.type = "password";
    input.setAttribute("aria-describedby", "threat-key-err");
    input.autocomplete = "off";
    input.spellcheck = false;
    input.setAttribute("aria-label", `${f.name} 키`);
    const err = el("div");
    err.id = "threat-key-err";
    err.setAttribute("role", "alert");
    let out: string | null = null;
    const save = () => {
      out = cleanKey(input.value);
      clear(err);
      if (out) dlg.close();
      else { err.append(errorBox("키는 영문자와 숫자 16~128자입니다. 앞뒤가 잘리지 않았는지 확인하세요.")); input.setAttribute("aria-invalid", "true"); input.focus(); }
    };
    input.addEventListener("keydown", (e) => { if ((e as KeyboardEvent).key === "Enter") { e.preventDefault(); save(); } });
    dlg.append(
      el("h3", undefined, `${f.name} 키 넣기`),
      el("p", undefined, `${f.key_page ?? ""} 에 로그인해 받은 Auth-Key 를 붙여 넣으세요.`),
      el("p", "muted small", "키는 이 PC 에 암호화해 저장하고 목록을 받을 때만 씁니다. 넣은 뒤에는 화면에 다시 보이지 않습니다."),
      input, err,
      el("div", "actions", button("그대로 두기", () => { out = null; dlg.close(); }, "btn"), button("저장", save, "btn")),
    );
    dlg.addEventListener("close", () => { input.value = ""; dlg.remove(); done(out); });
    document.body.append(dlg);
    dlg.showModal();
    input.focus();
  });
}

interface Job {
  key: string;
  method: string;
  params: Record<string, unknown>;
  done: string;
  /// 성공했지만 결과가 기대와 다를 때의 말(다시 막기를 눌렀는데 지금 막을 근거가 없는 경우 등)
  other?: (r: { blocked?: boolean }) => string | undefined;
}

export function threatScreen(focus?: string): { root: HTMLElement; stop: () => void } {
  const root = el("div", "threat");
  const head = el("h3", "blocked-head", "");
  const power = button("켜기", () => void togglePower(), "btn");
  power.hidden = true;
  const msg = el("div", "out");
  msg.setAttribute("role", "status");
  const intro = el("p", "muted small", "차단 목록에 오른 주소와의 연결을 막습니다. 목록은 방화벽이 스스로 정기적으로 받아 바꾸고, 받지 못하면 이전 목록으로 계속 막습니다. 켜면 아래 목록 서버에 접속해 목록을 받아 옵니다. 이 PC 의 기록은 보내지 않고, 키를 쓰는 목록에는 넣어 둔 키만 함께 보냅니다.");
  const note = el("div");
  const find = el("input", "search");
  find.type = "search";
  find.placeholder = "주소·사이트·프로그램 찾기";
  find.setAttribute("aria-label", "막힌 것에서 주소·사이트·프로그램 찾기");
  if (focus) find.value = focus;
  const more = el("div");
  const box = el("div");
  const feeds = el("details", "where-panel");
  const feedSum = el("summary", undefined, "차단 목록");
  const feedBody = el("div");
  feeds.append(feedSum, feedBody);
  const apps = el("details", "where-panel");
  const appSum = el("summary", undefined, "서명 없는 프로그램");
  const appPower = button("켜기", () => void toggleApps(), "btn");
  const appBody = el("div");
  apps.append(appSum, el("p", "muted small", "서명이 없거나 신뢰할 수 없는 프로그램이 인터넷으로 나가는 것을 막습니다. 집·사무실 안 네트워크는 막지 않습니다. 정상 도구도 서명이 없는 것이 있으니, 켜기 전에 아래에서 계속 쓸 것을 [막지 않기]로 빼 두세요. 실행된 뒤에 서명을 확인하므로 처음 실행할 때는 잠깐 접속될 수 있습니다."), el("div", "toolbar", appPower), appBody);
  const names = el("details", "where-panel");
  const nameSum = el("summary", undefined, "도메인 차단");
  const namePower = button("켜기", () => void toggleNames(), "btn");
  const nameErr = el("div");
  names.append(nameSum, el("p", "muted small", "목록에 오른 사이트 이름으로 접속하지 못하게 합니다. 켜면 이 PC 의 이름 풀이(DNS) 설정에 규칙 하나를 더하고, 끄면 지웁니다. 막지 않는 이름은 지금 쓰는 DNS 서버에 그대로 묻습니다. 서비스가 멈추면 막지 않고 인터넷은 이어집니다. 브라우저에서 보안 DNS 를 켜 두었으면 그 브라우저에서는 막지 못합니다."), el("div", "toolbar", namePower), nameErr);
  root.append(el("div", "toolbar", head, " ", power), msg, intro, note, el("div", "toolbar", find), more, box, names, apps, feeds);
  box.append(loadingBox({ word: false }));

  let last: ThreatStatus | null = null;
  // 누른 것은 버리지 않고 차례로 처리한다(승인 창은 한 번에 하나)
  const queue: Job[] = [];
  let running = false;
  let reading = false;
  let again = false;
  // 내가 바꾼 것·찾기는 표에 손이 올라가 있어도 실제로 그릴 때까지 남는다
  let needPaint = true;
  let stopped = false;

  const keyed = (): HTMLButtonElement[] => [...root.querySelectorAll("button")].filter((b) => b.dataset["k"]);
  /// 기다리는 단추에 까닭을 적는다. disabled 를 쓰지 않아 키보드 초점이 남는다
  const mark = () => {
    for (const b of keyed()) {
      const i = queue.findIndex((j) => j.key === b.dataset["k"]);
      b.textContent = i < 0 ? b.dataset["t"] ?? "" : i === 0 ? "승인 기다리는 중" : "차례 기다리는 중";
      b.setAttribute("aria-disabled", String(i >= 0));
    }
  };
  const say = (text: string, bad = false) => {
    clear(msg);
    msg.append(bad ? errorBox(cleanText(text)) : text);
  };
  const pump = async () => {
    if (running) return;
    running = true;
    while (queue.length) {
      const j = queue[0]!;
      const r = await mutation<{ blocked?: boolean }>(j.method, j.params);
      queue.shift();
      say(r.ok ? j.other?.(r.result ?? {}) ?? j.done : r.error.message, !r.ok);
      mark();
      needPaint = true;
      void refresh();
    }
    running = false;
  };
  const add = (j: Job) => {
    if (queue.some((q) => q.key === j.key)) return;
    queue.push(j);
    mark();
    void pump();
  };
  const actBtn = (text: string, label: string, j: Job, sure?: () => Promise<boolean>): HTMLButtonElement => {
    const b = button(text, () => { if (sure) void sure().then((y) => { if (y) add(j); }); else add(j); }, "btn small");
    b.dataset["k"] = j.key;
    b.dataset["t"] = text;
    b.setAttribute("aria-label", label);
    return b;
  };
  const togglePower = async () => {
    if (!last) return;
    const on = !(last.on || last.filters);
    if (!on && (await isElevated()) && !(await ask("자동 차단을 끌까요?", "차단 목록으로 막던 것이 모두 풀립니다. 하나만 풀려면 그 줄의 [풀기]를 누르세요.", "끄기"))) return;
    add({ key: "power", method: "threat.set", params: { on }, done: on ? "자동 차단을 켰습니다." : "자동 차단을 껐습니다." });
  };

  const toggleNames = async () => {
    if (!last) return;
    const on = !last.names?.on;
    if (on && !last.on) { say("도메인 차단은 자동 차단을 먼저 켜야 쓸 수 있습니다.", true); return; }
    if ((await isElevated()) && !(await (on
      ? ask("도메인 차단을 켤까요?", "이 PC 의 이름 풀이(DNS) 설정에 규칙 하나를 더합니다. 끄면 지웁니다.", "켜기")
      : ask("도메인 차단을 끌까요?", "막던 사이트가 모두 풀립니다. 하나만 풀려면 그 줄의 [풀기]를 누르세요.", "끄기")))) return;
    add({ key: "names", method: "threat.set", params: { names: on }, done: on ? "도메인 차단을 켭니다. 실제로 켜졌는지는 아래 제목에 나옵니다." : "도메인 차단을 껐습니다." });
  };

  const toggleApps = async () => {
    if (!last) return;
    const on = !last.apps.on;
    const known = last.apps.will.toLocaleString("ko-KR");
    if ((await isElevated()) && !(await (on
      ? ask("서명 없는 프로그램을 막을까요?", `지금 아는 ${known}개와 앞으로 실행되는 것이 인터넷에 접속하지 못합니다. 하나씩 풀 수 있습니다.`, "막기")
      : ask("서명 없는 프로그램 차단을 끌까요?", "막던 프로그램이 모두 풀립니다. 하나만 풀려면 그 줄의 [풀기]를 누르세요.", "끄기")))) return;
    add({ key: "apps", method: "threat.set", params: { apps: on }, done: on ? "서명 없는 프로그램을 막습니다." : "서명 없는 프로그램을 더는 막지 않습니다." });
  };

  const table = (name: string, heads: string[], rows: HTMLElement[]): HTMLElement => {
    const h = el("tr");
    for (const x of heads) h.append(el("th", undefined, x));
    const t = el("table", "grid", el("thead", undefined, h), el("tbody", undefined, ...rows));
    t.setAttribute("aria-label", name);
    return t;
  };
  const row = (it: ThreatItem): HTMLElement => {
    const tr = el("tr", it.blocked ? undefined : "t-gone");
    const who = ext("td", whoText(it));
    who.title = it.apps.map((a) => sanitize(a.app, 400).text).join("\n");
    const why = el("td", undefined, it.kind === "app" ? "—" : it.lists.length ? it.lists.join(", ") : el("span", "muted", "지금은 어느 목록에도 없음"));
    const cell = el("td", "c-act");
    if (it.blocked) cell.append(actBtn("풀기", `${it.value} 풀기`, { key: `rel:${it.kind}:${it.value}`, method: "threat.release", params: { kind: it.kind, value: it.value }, done: `${it.value} 을(를) 풀었습니다. 다른 것은 계속 막습니다.` }));
    else cell.append(el("span", "muted small", "막지 않음"));
    tr.append(ext("td", it.value, "mono c-addr"), who, why, el("td", undefined, it.n ? `${it.n.toLocaleString("ko-KR")}번 · ${fmtShort(it.last)}` : "—"), cell);
    return tr;
  };

  /// 표를 뺀 나머지는 늘 새로 적는다 — 받지 못한 사실·오류가 손이 올라간 동안 숨지 않게
  const paintHead = (s: ThreatStatus) => {
    head.textContent = headText(s);
    const off = s.on || s.filters > 0;
    power.hidden = false;
    power.dataset["k"] = "power";
    power.dataset["t"] = off ? "끄기" : "켜기";
    power.className = off ? "btn danger-outline" : "btn";
    power.setAttribute("aria-label", off ? "자동 차단 끄기" : "자동 차단 켜기");
    appPower.dataset["k"] = "apps";
    appPower.dataset["t"] = s.apps.on ? "끄기" : "막기 켜기";
    appPower.className = s.apps.on ? "btn danger-outline" : "btn";
    appPower.setAttribute("aria-label", s.apps.on ? "서명 없는 프로그램 차단 끄기" : "서명 없는 프로그램 차단 켜기");
    namePower.dataset["k"] = "names";
    namePower.dataset["t"] = s.names?.on ? "끄기" : "켜기";
    namePower.className = s.names?.on ? "btn danger-outline" : "btn";
    namePower.setAttribute("aria-label", s.names?.on ? "도메인 차단 끄기" : "도메인 차단 켜기");
    const nt = namesText(s);
    nameSum.textContent = nt.text;
    nameSum.className = nt.warn ? "warn-text" : "";
    clear(nameErr);
    if (s.names?.error) nameErr.append(errorBox(`곧 다시 시도합니다: ${cleanText(s.names.error)}`));
    const a = appsText(s.apps);
    appSum.textContent = a.text;
    appSum.className = a.warn ? "warn-text" : "";
    clear(note);
    if (s.broken) note.append(errorBox(`막는 것은 그대로이지만 목록을 저장하지 못하고 있습니다. 저장이 다시 되는지 계속 확인합니다: ${cleanText(s.broken)}`));
    else if (s.error) note.append(errorBox(`막는 규칙을 바꾸지 못했습니다. 이전 규칙을 그대로 두고 곧 다시 시도합니다: ${cleanText(s.error)}`));
    const f = feedsText(s);
    feedSum.textContent = f.text;
    feedSum.className = f.warn ? "warn-text" : "";
    mark();
  };

  const paintTables = (s: ThreatStatus) => {
    const all = keyed();
    const at = all.findIndex((b) => b === document.activeElement);
    const k = at >= 0 ? all[at]!.dataset["k"] : undefined;
    clear(more);
    clear(box);
    const now = s.items.filter((i) => i.blocked);
    const gone = s.items.filter((i) => !i.blocked);
    const q = find.value.trim();
    const heads = ["주소·사이트·프로그램 파일", "프로그램", "오른 목록", "막은 횟수 · 마지막", "조치"];
    box.append(el("h3", undefined, `막힌 것 ${now.length.toLocaleString("ko-KR")}개`));
    if (s.total > s.items.length) box.append(el("p", "muted small", `전체 ${s.total.toLocaleString("ko-KR")}개 중 ${s.items.length}개만 늘어놓았습니다. 나머지는 찾기로 볼 수 있습니다.`));
    if (now.length) box.append(table("막힌 것", heads, now.map(row)));
    else box.append(el("p", "muted", q ? "찾는 것이 막힌 것 중에 없습니다." : s.on || s.apps.on ? "아직 막힌 것이 없습니다." : "자동 차단을 켜면 막힌 것이 여기에 모입니다."));
    if (s.releases.length) {
      box.append(el("h3", undefined, `풀어 준 것 ${s.releases.length}개`), el("p", "muted small", "목록이 새로 바뀌어도 다시 막지 않습니다."));
      box.append(table("풀어 준 것", ["주소·사이트·프로그램 파일", "푼 때", "조치"], s.releases.map((r) => el("tr", undefined, ext("td", r.value, "mono c-addr"), el("td", undefined, fmtShort(r.ts)),
        el("td", "c-act", actBtn("다시 막기", `${r.value} 다시 막기`, { key: `blk:${r.kind}:${r.value}`, method: "threat.release", params: { kind: r.kind, value: r.value, block: true }, done: `${r.value} 을(를) 다시 막습니다.`, other: (x) => (x.blocked === false ? `${r.value} 을(를) 풀어 준 것에서 뺐습니다. 지금은 막을 까닭이 없거나 차단이 꺼져 있어 막고 있지 않습니다.` : undefined) }))))));
    }
    if (gone.length) box.append(el("h3", undefined, `전에 막혔던 것 ${gone.length}개 (지금은 막지 않음)`), table("전에 막혔던 것", heads, gone.map(row)));
    clear(appBody);
    if (s.apps.error) appBody.append(errorBox(`막지 못한 프로그램이 있습니다. 곧 다시 시도합니다: ${cleanText(s.apps.error)}`));
    if (s.apps.matched > s.apps.items.length) appBody.append(el("p", "muted small", `${s.apps.matched.toLocaleString("ko-KR")}개 중 ${s.apps.items.length}개만 늘어놓았습니다. 나머지는 찾기로 볼 수 있습니다.`));
    if (s.apps.items.length) appBody.append(table("서명 없는 프로그램", ["프로그램 파일", "서명", "접속 기록", "마지막 실행", "조치"], s.apps.items.map((x) => {
      const free = x.blocked ? "풀기" : "막지 않기";
      return el("tr", undefined, ext("td", x.path, "mono c-addr"), el("td", undefined, x.status === "nosignature" ? "없음" : "신뢰할 수 없음"),
        el("td", undefined, x.net ? "있음" : "—"), el("td", undefined, x.last ? fmtShort(x.last) : "—"),
        el("td", "c-act", actBtn(free, `${x.path} ${free}`, { key: `rel:app:${x.value}`, method: "threat.release", params: { kind: "app", value: x.value }, done: `${fileName(x.path)} 은(는) 막지 않습니다. 다른 것은 그대로입니다.` })));
    })));
    else appBody.append(el("p", "muted", q ? "찾는 것이 서명 없는 프로그램 중에 없습니다." : "아직 실행된 서명 없는 프로그램이 없습니다."));
    clear(feedBody);
    feedBody.append(table("차단 목록", ["목록", "항목 수", "상태", "받는 간격", "이용 조건", "쓰기"], s.feeds.map((f) => {
      const st = feedState(f, s.on);
      const b = actBtn(f.enabled ? "쓰지 않기" : "쓰기", `${f.name} ${f.enabled ? "쓰지 않기" : "쓰기"}`, { key: `feed:${f.id}`, method: "threat.set", params: { feed: f.id, enabled: !f.enabled }, done: `${f.name}: ${f.enabled ? "쓰지 않습니다" : "씁니다"}.` });
      const act = el("td", "c-act");
      if (f.key_page) {
        const k = `key:${f.id}`;
        const t = f.has_key ? "키 바꾸기" : "키 넣기";
        const kb = button(t, () => {
          if (queue.some((q) => q.key === k)) return;
          void askKey(f).then((v) => { keyed().find((x) => x.dataset["k"] === k)?.focus(); if (v) add({ key: k, method: "threat.key", params: { feed: f.id, key: v }, done: `${f.name} 키를 저장했습니다.${!f.enabled ? " 이 목록은 [쓰기]를 눌러야 받습니다." : last?.on ? " 곧 목록을 받습니다." : " 자동 차단을 켜면 받습니다."}` }); });
        }, "btn small");
        kb.dataset["k"] = k;
        kb.dataset["t"] = t;
        kb.setAttribute("aria-label", `${f.name} ${t}`);
        act.append(kb, " ");
        if (f.has_key) {
          const j: Job = { key: `nokey:${f.id}`, method: "threat.key", params: { feed: f.id }, done: `${f.name} 키를 지웠습니다.${f.last_ok ? " 받아 둔 목록은 그대로 씁니다." : ""}` };
          act.append(actBtn("키 지우기", `${f.name} 키 지우기`, j, async () => !(await isElevated()) || ask(`${f.name} 키를 지울까요?`, "새 목록을 받으려면 키를 다시 넣어야 합니다.", "지우기")), " ");
        }
      }
      act.append(b);
      const nm = el("td", undefined, f.name);
      nm.title = f.home;
      return el("tr", undefined, nm, el("td", undefined, countText(f, s.names?.state === "on")), ext("td", st.text, st.warn ? "warn-text" : undefined),
        el("td", "c-every", everyText(f.every_secs)), el("td", "small", f.license), act);
    })));
    mark();
    // 초점: 같은 단추, 없어졌으면(풀었으면) 그 자리에 온 다음 단추
    if (at >= 0) {
      const next = keyed();
      (next.find((b) => b.dataset["k"] === k) ?? next[Math.min(at, next.length - 1)])?.focus();
    }
    needPaint = false;
  };

  /// 조회는 한 번에 하나. 겹치면 끝난 뒤 한 번 더 — 늦은 응답이 버려지거나 끝없이 밀리지 않는다
  const refresh = async (): Promise<void> => {
    if (reading) { again = true; return; }
    reading = true;
    const q = find.value.trim();
    const r = await rpc<ThreatStatus>("threat.status", q ? { q } : {});
    reading = false;
    if (stopped) return;
    if (!r.ok) {
      // 직전 목록이 있으면 그대로 두고 한 줄만(명세 2판 2-5)
      const target = last ? note : box;
      clear(target);
      target.append(failBox(r.error, () => void refresh(), "막힌 것"));
    } else {
      last = r.result;
      paintHead(last);
      if (needPaint || ![...root.querySelectorAll("table")].some((t) => t.matches(":hover"))) paintTables(last);
      else {
        clear(more);
        more.append(button("보는 동안 줄을 멈춰 두었습니다 — 새로 보기", () => { if (last) { clear(more); paintTables(last); } }, "btn small"));
      }
    }
    if (again) { again = false; void refresh(); }
  };
  let typing = 0;
  find.addEventListener("input", () => {
    window.clearTimeout(typing);
    typing = window.setTimeout(() => { needPaint = true; void refresh(); }, 250);
  });
  void refresh();
  const timer = window.setInterval(() => { if (!reading) void refresh(); }, 5000);
  return { root, stop: () => { stopped = true; window.clearInterval(timer); window.clearTimeout(typing); } };
}
