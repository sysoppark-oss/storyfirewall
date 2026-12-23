import { describe, expect, it } from "vitest";
import { blockedApp } from "./blocked-log";
import { appsText, cleanKey, countText, everyText, feedState, feedsText, headText, namesText, whoText, type ThreatFeed, type ThreatItem, type ThreatStatus } from "./threat";

const item = (o: Partial<ThreatItem> = {}): ThreatItem => ({ kind: "ip", value: "45.1.1.1", n: 1, first: 1, last: 2, lists: ["CINS Army"], blocked: true, apps: [], ...o });
const feed = (o: Partial<ThreatFeed> = {}): ThreatFeed => ({ id: "cins", name: "CINS Army", home: "", license: "", every_secs: 86400, enabled: true, entries: 3, last_ok: 1_700_000_000, last_try: 1_700_000_000, last_err: null, next_try: 0, ...o });
const status = (o: Partial<ThreatStatus> = {}): ThreatStatus => ({ on: true, filters: 2, error: null, broken: null, total: 0, apps: { on: false, blocked: 0, total: 3, matched: 3, over: 0, will: 3, elsewhere: 0, error: null, items: [] }, feeds: [feed()], releases: [], items: [], ...o });

describe("막힌 것 화면", () => {
  it("받지 못했을 때: 이전 목록이 있으면 계속 막는다고, 없으면 못 받았다고 적는다", () => {
    const a = feedState(feed({ last_err: "시간 초과" }), true);
    expect(a.warn).toBe(true);
    expect(a.text).toContain("이전 목록으로 계속 막는 중");
    const b = feedState(feed({ last_err: "시간 초과", last_ok: null }), true);
    expect(b.text).not.toContain("계속 막는");
    expect(feedState(feed({ last_err: "x" }), false).warn).toBe(false);
    expect(feedState(feed({ enabled: false }), true).text).toBe("쓰지 않음");
  });
  it("머리: 걸려고 한 것이 아니라 실제로 걸린 것을 말한다", () => {
    expect(headText(status({ on: false, filters: 0 }))).toContain("꺼져");
    expect(headText(status({ on: false }))).toContain("규칙이 남아");
    expect(headText(status({ filters: 0, feeds: [feed({ last_ok: null })] }))).toContain("받는 중");
    expect(headText(status({ filters: 0, feeds: [feed({ last_ok: null, last_err: "x" })] }))).toContain("막지 못합니다");
    expect(headText(status({ filters: 0 }))).toContain("막지 못하고");
    expect(headText(status({ feeds: [feed({ enabled: false })] }))).toContain("쓰는 목록이 없어");
    expect(headText(status({ error: "x" }))).toContain("이전 규칙으로");
    expect(headText(status({ feeds: [feed({ entries: 0, last_ok: null, last_err: "잃음" })] }))).toContain("다시 받는 동안");
    expect(headText(status({ feeds: [feed({ entries: 1234 })] }))).toContain("1,234개로 막는 중");
  });
  it("도메인은 따로 켜므로 주소로 막는 수에 넣지 않는다", () => {
    const f = feed({ entries: 9012, names: 9000, shared: 30 });
    expect(countText(f)).toBe("주소 12 · 도메인 9,000 (도메인 차단을 켜야 막음) · 함께 쓰는 사이트라 막지 못함 30");
    expect(countText(feed({ entries: 5, names: 5 }), true)).toBe("도메인 5");
    expect(everyText(604800)).toBe("일주일에 한 번");
    expect(countText(feed({ names: 0, shared: 0 }))).toBe("3");
    expect(headText(status({ feeds: [f] }))).toContain("12개로 막는 중");
    expect([3600, 21600, 86400].map(everyText)).toEqual(["한 시간마다", "6시간마다", "하루 한 번"]);
  });
  it("도메인 차단은 켜라고 한 것이 아니라 실제 상태를 말한다", () => {
    const f = feed({ entries: 9000, names: 9000 });
    const at = (on: boolean, state: string) => namesText(status({ feeds: [f], names: { on, state, error: null } }));
    expect(at(false, "off").text).toBe("도메인 차단은 꺼져 있습니다");
    expect(at(true, "starting").text).toBe("도메인 차단을 켜는 중");
    expect(at(true, "failed")).toEqual({ text: "도메인 차단을 켰지만 막지 못하고 있습니다", warn: true });
    expect(at(true, "on").text).toContain("9,000개");
  });
  it("키가 없는 목록은 실패가 아니라 키를 기다리는 것으로 적는다", () => {
    const f = feed({ last_ok: null, key_page: "https://auth.abuse.ch/", has_key: false });
    expect(feedState(f, true)).toEqual({ text: "키를 넣으면 받습니다", warn: false });
    expect(feedState({ ...f, last_ok: 1_700_000_000 }, true).text).toContain("이전 목록을 씁니다");
    expect(feedState({ ...f, has_key: true }, true).text).toBe("곧 받습니다");
    expect(feedsText(status({ feeds: [feed(), f] })).text).toBe("차단 목록 1개");
    expect(feedState({ ...f, key_err: true }, true)).toEqual({ text: "저장한 키를 읽지 못했습니다. 키를 다시 넣어 주세요", warn: true });
    expect(feedState({ ...f, lost: true }, true)).toEqual({ text: "키가 없어 새로 받지 않음 — 전에 막던 주소만 그대로 씁니다", warn: true });
    expect(headText(status({ filters: 0, feeds: [feed({ entries: 5, names: 5 })] }))).toContain("막을 주소가 없습니다");
    expect(cleanKey("  0123456789abcdef \n")).toBe("0123456789abcdef");
    expect([cleanKey("짧음"), cleanKey("0123456789/abcdef"), cleanKey("")]).toEqual([null, null, null]);
  });
  it("접힌 채로도 받지 못한 사실이 보인다", () => {
    const f = feedsText(status({ feeds: [feed({ last_err: "x" }), feed({ last_err: "x", last_ok: null }), feed()] }));
    expect(f.warn).toBe(true);
    expect(f.text).toContain("1개는 새로 받지 못해 이전 목록으로 계속 막는 중");
    expect(f.text).toContain("1개는 아직 받지 못함");
  });
  it("서명 없는 프로그램: 켜기 전에는 몇 개가 막힐지, 켠 뒤에는 실제로 막는 수와 못 막은 것을 적는다", () => {
    const a = { on: false, blocked: 0, total: 1234, matched: 0, over: 0, will: 1000, elsewhere: 0, error: null, items: [] };
    expect(appsText(a).text).toContain("켜면 1,000개가");
    expect(appsText({ ...a, on: true, blocked: 7 })).toEqual({ text: "서명 없는 프로그램 7개의 인터넷 접속을 막는 중", warn: false });
    expect(appsText({ ...a, on: true, over: 5 }).warn).toBe(true);
    // 네트워크 폴더에서 실행한 것은 막지 못한다 — 숨기지 않는다
    expect(appsText({ ...a, on: true, elsewhere: 2 })).toMatchObject({ warn: true, text: expect.stringContaining("네트워크 폴더 등에서 실행한 2개") });
    expect(appsText({ ...a, on: true, error: "x" }).text).toContain("막지 못한 것");
  });
  it("차단 기록에서 막힌 프로그램 경로를 필터 이름으로 안다", () => {
    const r = (name: string) => ({ name }) as Parameters<typeof blockedApp>[0];
    expect(blockedApp(r("StoryFirewall threat: 차단 목록 · 서명 없는 프로그램: c:\\a b\\x.exe"))).toBe("c:\\a b\\x.exe");
    expect(blockedApp(r("StoryFirewall threat: 차단 목록 45.* #1 (나감)"))).toBeUndefined();
  });
  it("프로그램이 많으면 둘만 쓰고 나머지 수를 적는다", () => {
    const a = (app: string, dir = "out") => ({ app, dir, n: 2, rport: 443 });
    expect(whoText(item({ apps: [a("\\device\\x\\a.exe")] }))).toBe("a.exe · 나감 · 2번");
    expect(whoText(item({ apps: [a("a.exe"), a("", "in"), a("c.exe")] }))).toBe("a.exe · 나감 · 2번, (프로그램 모름) · 들어옴 · 2번 외 1개");
  });
});
