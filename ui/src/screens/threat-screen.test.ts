// 막힌 것 화면을 흉내 낸 DOM 에서 눌러 본다(2026-12-22 별도 검수가 재현한 결함을 고정)
import { afterEach, beforeEach, expect, it, vi } from "vitest";

/* eslint-disable @typescript-eslint/no-explicit-any */
class N {
  parentNode: any = null;
  childNodes: any[] = [];
  get firstChild() { return this.childNodes[0] ?? null; }
  append(...c: any[]) { for (const x of c) { const n = typeof x === "string" ? new T(x) : x; n.remove(); n.parentNode = this; this.childNodes.push(n); } }
  removeChild(n: any) { this.childNodes.splice(this.childNodes.indexOf(n), 1); n.parentNode = null; if (n.contains(doc.activeElement)) doc.activeElement = doc.body; }
  remove() { this.parentNode?.removeChild(this); }
  contains(x: any): boolean { return x === this || this.childNodes.some((c) => c.contains(x)); }
  get textContent(): string { return this.childNodes.map((c) => c.textContent).join(""); }
  set textContent(v: string) { this.childNodes = v ? [new T(v)] : []; }
}
class T extends N {
  constructor(public v: string) { super(); }
  override get textContent() { return this.v; }
}
class E extends N {
  className = ""; title = ""; value = ""; hidden = false; hover = false;
  dataset: Record<string, string> = {}; attrs: Record<string, string> = {}; on: Record<string, any[]> = {};
  classList = { add: (c: string) => { this.className += ` ${c}`; } };
  constructor(public tag: string) { super(); }
  setAttribute(k: string, v: string) { this.attrs[k] = v; }
  addEventListener(k: string, f: any) { (this.on[k] ??= []).push(f); }
  focus() { doc.activeElement = this; }
  click() { this.focus(); for (const f of this.on["click"] ?? []) f({ preventDefault() {} }); }
  matches(s: string) { return s === ":hover" && this.hover; }
  showModal() {}
  close() { for (const f of this.on["close"] ?? []) f({}); }
  get isConnected() { return true; }
  all(p: (e: E) => boolean): E[] { return this.childNodes.flatMap((c) => (c instanceof E ? [...(p(c) ? [c] : []), ...c.all(p)] : [])); }
  querySelectorAll(t: string) { return this.all((e) => e.tag === t); }
  querySelector(t: string) { return this.querySelectorAll(t)[0] ?? null; }
}
const doc: any = { body: null, activeElement: null, createElement: (t: string) => new E(t), createTextNode: (s: string) => new T(s), visibilityState: "visible", querySelector: () => null };
doc.body = new E("body");
vi.stubGlobal("document", doc);
vi.stubGlobal("window", globalThis);
const h = vi.hoisted(() => ({ rpc: null as any, mutation: null as any }));
vi.mock("../rpc", () => ({ rpc: (...a: any[]) => h.rpc(...a), mutation: (...a: any[]) => h.mutation(...a), isElevated: async () => false }));
import { threatScreen } from "./threat";

const item = (v: string, o: any = {}) => ({ kind: "ip", value: v, n: 1, first: 1, last: 2, lists: ["CINS"], blocked: true, apps: [], ...o });
const feed = (o: any = {}) => ({ id: "cins", name: "CINS", home: "", license: "", every_secs: 86400, enabled: true, entries: 3, last_ok: 1, last_try: 1, last_err: null, next_try: 0, ...o });
let left: string[] = [];
const status = (o: any = {}) => ({ ok: true, result: { on: true, filters: 2, error: null, broken: null, apps: { on: false, blocked: 0, total: 0, matched: 0, over: 0, will: 2, elsewhere: 0, error: null, items: [] }, feeds: [feed()], releases: [], items: left.map((v) => item(v)), total: left.length, ...o } });
const flush = () => vi.advanceTimersByTimeAsync(0);
const btn = (r: any, l: string): E => r.all((e: E) => e.tag === "button" && e.attrs["aria-label"] === l)[0];
const text = (r: any): string => r.textContent;
let scr: any;
beforeEach(() => { vi.useFakeTimers(); doc.activeElement = doc.body; left = ["1.1.1.1", "2.2.2.2", "3.3.3.3"]; h.rpc = async () => status(); });
afterEach(() => { scr?.stop(); vi.useRealTimers(); });

it("승인을 기다리는 동안 누른 것도 버리지 않고 차례로, 누른 것만 푼다", async () => {
  const res: any[] = [];
  h.mutation = vi.fn((_m: string, p: any) => new Promise((r) => res.push(() => { left = left.filter((x) => x !== p.value); r({ ok: true, result: {} }); })));
  scr = threatScreen(); await flush();
  btn(scr.root, "1.1.1.1 풀기").click(); btn(scr.root, "3.3.3.3 풀기").click(); btn(scr.root, "3.3.3.3 풀기").click();
  expect(h.mutation.mock.calls.length).toBe(1);
  expect(btn(scr.root, "3.3.3.3 풀기").textContent).toBe("차례 기다리는 중");
  res[0](); await flush();
  expect(h.mutation.mock.calls.length).toBe(2);
  res[1](); await flush();
  expect(h.mutation.mock.calls.map((c: any) => c[1].value)).toEqual(["1.1.1.1", "3.3.3.3"]);
  expect(btn(scr.root, "2.2.2.2 풀기")).toBeTruthy();
  expect(btn(scr.root, "1.1.1.1 풀기")).toBeUndefined();
});

it("조회가 실패해도 막힌 목록과 [풀기]는 남고, 회복되면 실패 줄이 사라진다", async () => {
  scr = threatScreen(); await flush();
  scr.root.querySelector("table").hover = true;
  h.rpc = async () => ({ ok: false, error: { code: -32004, message: "busy" } });
  await vi.advanceTimersByTimeAsync(5000);
  expect(btn(scr.root, "2.2.2.2 풀기")).toBeTruthy();
  expect(text(scr.root)).toContain("아직 받지 못했습니다");
  h.rpc = async () => status();
  await vi.advanceTimersByTimeAsync(5000);
  expect(text(scr.root)).not.toContain("아직 받지 못했습니다");
});

it("푼 것은 느린 조회와 갱신이 겹치고 손이 표 위에 있어도 화면에 나타난다", async () => {
  h.mutation = async (_m: string, p: any) => { left = left.filter((x) => x !== p.value); return { ok: true, result: {} }; };
  scr = threatScreen(); await flush();
  h.rpc = () => { const s = status(); return new Promise((r) => setTimeout(() => r(s), 7000)); };
  scr.root.querySelector("table").hover = true;
  await vi.advanceTimersByTimeAsync(5000); // 느린 조회가 도는 중
  btn(scr.root, "1.1.1.1 풀기").click();
  await vi.advanceTimersByTimeAsync(20000);
  expect(btn(scr.root, "1.1.1.1 풀기")).toBeUndefined();
});

it("손이 표 위에 있어도 받지 못한 사실은 보이고, 줄은 누를 때 새로 그린다", async () => {
  scr = threatScreen(); await flush();
  scr.root.querySelector("table").hover = true;
  left = ["9.9.9.8", ...left];
  h.rpc = async () => status({ feeds: [feed({ last_err: "시간 초과" })] });
  await vi.advanceTimersByTimeAsync(5000);
  expect(scr.root.querySelectorAll("summary").map((x: any) => x.textContent).join()).toContain("이전 목록으로 계속 막는 중");
  expect(btn(scr.root, "9.9.9.8 풀기")).toBeUndefined();
  scr.root.all((e: E) => e.tag === "button" && e.textContent.includes("새로 보기"))[0].click();
  expect(btn(scr.root, "9.9.9.8 풀기")).toBeTruthy();
});

it("키보드로 이어서 풀 수 있게 초점이 다음 [풀기]로 간다. 취소하면 그 자리", async () => {
  h.mutation = async () => ({ ok: false, error: { code: -32010, message: "취소" } });
  scr = threatScreen(); await flush();
  btn(scr.root, "1.1.1.1 풀기").click(); await flush();
  expect(doc.activeElement.attrs["aria-label"]).toBe("1.1.1.1 풀기");
  h.mutation = async (_m: string, p: any) => { left = left.filter((x) => x !== p.value); return { ok: true, result: {} }; };
  btn(scr.root, "1.1.1.1 풀기").click(); await flush();
  expect(doc.activeElement.attrs["aria-label"]).toBe("2.2.2.2 풀기");
});

it("다 보이지 않으면 전체 수를 적고, 지금 막지 않는 것은 막힌 것에 세지 않는다", async () => {
  h.rpc = async () => status({ items: [item("1.1.1.1"), item("2.2.2.2", { blocked: false })], total: 900 });
  scr = threatScreen(); await flush();
  expect(text(scr.root)).toContain("막힌 것 1개");
  expect(text(scr.root)).toContain("전체 900개 중 2개");
  expect(text(scr.root)).toContain("전에 막혔던 것 1개");
});

it("서명 없는 프로그램: 켜기 전에 하나씩 뺄 수 있고, 켜기는 주소 차단과 따로다", async () => {
  const calls: any[] = [];
  h.mutation = async (m: string, p: any) => { calls.push([m, p]); return { ok: true, result: {} }; };
  const app = (v: string) => ({ value: v.toLowerCase(), path: v, status: "nosignature", last: 1, net: true, blocked: false });
  h.rpc = async () => status({ apps: { on: false, blocked: 0, total: 2, matched: 2, over: 0, will: 2, elsewhere: 0, error: null, items: [app("C:\\Git\\git.exe"), app("C:\\x\\Y.exe")] } });
  scr = threatScreen(); await flush();
  btn(scr.root, "C:\\Git\\git.exe 막지 않기").click(); await flush();
  btn(scr.root, "서명 없는 프로그램 차단 켜기").click(); await flush();
  expect(calls).toEqual([
    ["threat.release", { kind: "app", value: "c:\\git\\git.exe" }],
    ["threat.set", { apps: true }],
  ]);
});

it("키 넣기: 가린 칸에 넣은 값만 서비스로 보내고, 화면에는 남기지 않는다", async () => {
  const K = "0123456789abcdef0123";
  h.mutation = vi.fn(async () => ({ ok: true, result: {} }));
  h.rpc = async () => status({ feeds: [feed({ id: "urlhaus", name: "URLhaus", key_page: "https://auth.abuse.ch/", has_key: false })] });
  scr = threatScreen(); await flush();
  const open = async () => { btn(scr.root, "URLhaus 키 넣기").click(); await flush(); return doc.body.querySelector("dialog"); };
  const press = async (d: any, t: string) => { d.all((e: E) => e.tag === "button" && e.textContent === t)[0].click(); await flush(); };
  let d = await open();
  const input = d.querySelector("input");
  expect(input.type).toBe("password");
  input.value = "틀린 키"; await press(d, "저장");
  expect(h.mutation).not.toHaveBeenCalled();
  expect(text(d)).toContain("16~128자");
  input.value = ` ${K} `; await press(d, "저장");
  expect(h.mutation.mock.calls).toEqual([["threat.key", { feed: "urlhaus", key: K }]]);
  expect(input.value).toBe("");
  expect(doc.body.querySelector("dialog")).toBeNull();
  expect(text(scr.root)).not.toContain(K);
  d = await open(); d.querySelector("input").value = K; await press(d, "그대로 두기");
  expect(h.mutation.mock.calls.length).toBe(1);
});
