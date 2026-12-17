// 상세 보고서 3단계 구역(agents·health) 모형 시험
import { describe, it, expect } from "vitest";
import { agentsSection, healthSection } from "./report3";
import type { AgentRun } from "./screens/agents-text";

const ft = (unix: number) => unix * 10_000_000 + 116444736000000000;
const NOW = 1_796_000_000;
const P = { from: NOW - 86400, to: NOW };
const run = (o: Partial<AgentRun["run"]> = {}, key = "claude", display = "Claude"): AgentRun => ({
  key, display, found_by: "image",
  run: {
    root: 1, image: "C:\\Users\\me\\AppData\\Local\\claude\\claude.exe", pid: 10, start_ts: ft(NOW - 3600), last_ts: ft(NOW - 600), origin: null,
    procs: ["C:\\Users\\me\\AppData\\Local\\claude\\claude.exe", "C:\\Program Files\\Git\\bin\\bash.exe"],
    files: ["C:\\Users\\me\\x.ps1"], autoruns: [], remotes: [["api.anthropic.com", 12]],
    commands: ["curl -H 'Authorization: Bearer sk-SECRET' https://x"], truncated: false, ...o,
  } as AgentRun["run"],
});

describe("agents", () => {
  it("도구별로 실행·접속한 곳·실행한 프로그램·만든 파일을 싣고, 명령줄 내용은 싣지 않는다", () => {
    const s = agentsSection({ items: [run(), run({ start_ts: ft(NOW - 1800) })], ready: true, total: 2, coverFrom: NOW - 86400, limit: 50 }, P);
    expect(s.count).toBe(2);
    const txt = JSON.stringify(s);
    expect(txt).toContain("api.anthropic.com");
    expect(txt).toContain("bash.exe");
    expect(txt).toContain("x.ps1");
    expect(txt).not.toContain("sk-SECRET");
    expect(txt).not.toContain("Bearer");
    // 같은 도구의 접속 횟수는 합친다
    const rem = s.blocks.find((b) => b.kind === "table" && b.headers[0] === "접속한 곳") as { rows: string[][] };
    expect(rem.rows[0]).toEqual(["api.anthropic.com", "24"]);
  });
  it("기간 밖 실행은 빼고, 기간에 걸친 실행은 넣는다", () => {
    const s = agentsSection({
      items: [run({ start_ts: ft(NOW - 3 * 86400), last_ts: ft(NOW - 2 * 86400) }), run({ start_ts: ft(NOW - 2 * 86400), last_ts: ft(NOW - 100) })],
      ready: true, total: 2, coverFrom: NOW - 7 * 86400, limit: 50,
    }, P);
    expect(s.count).toBe(1);
  });
  it("받지 못함·아직 준비 중·기간 밖은 0 이 아니라 그렇다고 적는다", () => {
    expect(agentsSection({ items: null, ready: true, total: null, coverFrom: 0, limit: 50 }, P).notes[0]).toContain("받지 못함");
    expect(agentsSection({ items: [], ready: false, total: 0, coverFrom: 0, limit: 50 }, P).notes[0]).toContain("만드는 중");
    const old = agentsSection({ items: [], ready: true, total: 0, coverFrom: NOW - 7 * 86400, limit: 50 }, { from: NOW - 20 * 86400, to: NOW - 19 * 86400 });
    expect(JSON.stringify(old.blocks)).toContain("받을 수 없습니다");
  });
  it("상한에서 잘렸으면 적는다", () => {
    const s = agentsSection({ items: [run()], ready: true, total: 80, coverFrom: NOW - 86400, limit: 50 }, P);
    expect(s.notes.join(" ")).toContain("전체 80번");
  });
});

describe("agents 비밀 값", () => {
  it("자리잡기 명령줄과 자동 실행 인자는 싣지 않는다", () => {
    const r = run({
      persistence: ["예약 작업 만들기: schtasks /create /tn X /tr C:\\x.exe /ru admin /rp Hunter2Pass"],
      autoruns: [["HKCU Run", "\"C:\\u.exe\" --api-key=sk-live-XYZ"], ["HKCU Run", "C:\\Program Files\\a b\\t.exe -k sk-2"]],
    } as never);
    const s = agentsSection({ items: [r], ready: true, total: 1, coverFrom: NOW - 86400, limit: 50 }, P);
    const txt = JSON.stringify(s);
    for (const bad of ["Hunter2Pass", "sk-live-XYZ", "sk-2", "/rp"]) expect(txt).not.toContain(bad);
    expect(txt).toContain("예약 작업 만들기");
    expect(txt).toContain("C:\\\\u.exe");
    expect(txt).toContain("a b\\\\t.exe");
  });
  it("상한에 닿으면 더 있을 수 있다고 적는다", () => {
    const items = Array.from({ length: 50 }, () => run());
    const s = agentsSection({ items, ready: true, total: 50, coverFrom: NOW - 86400, limit: 50 }, P);
    expect(s.notes.join(" ")).toContain("더 많은 실행이 있었을 수");
  });
});

describe("health", () => {
  it("수집 상태·끊긴 구간·Defender 설정을 싣는다", () => {
    const s = healthSection({
      now: NOW, last_event_ft: ft(NOW - 5), lost_24h: 0, gaps_24h: [{ from_ts: ft(NOW - 7200), to_ts: ft(NOW - 3600), reason: "no_record" }],
      clock_changes_24h: [], defender: { cfa: "off", cfa_source: "local", realtime: true },
    }, { uiVersion: "0.1.6-dev.x", serviceVersion: "0.1.6-dev.x" });
    const f = Object.fromEntries((s.blocks[0] as { rows: [string, string][] }).rows);
    expect(f["최근 24시간 놓친 기록"]).toBe("없음");
    expect(f["기록이 끊긴 구간"]).toBe("1곳");
    expect(f["제어된 폴더 액세스(Defender)"]).toContain("꺼짐");
    expect(JSON.stringify(s.blocks)).toContain("서비스 정지 또는 절전");
  });
  it("개발판 꼬리만 다르면 판이 다르다고 하지 않는다", () => {
    const s = healthSection(null, { uiVersion: "0.1.6", serviceVersion: "0.1.6-dev.abc1234" });
    expect(s.notes.join(" ")).not.toContain("판이 다릅니다");
  });
  it("받지 못하면 '정상'이 아니라 '받지 못함', 판이 다르면 적는다", () => {
    const s = healthSection(null, { uiVersion: "0.1.6", serviceVersion: "0.1.7-dev.b" });
    expect(s.notes[0]).toContain("받지 못함");
    expect(s.notes.join(" ")).toContain("판이 다릅니다");
  });
});
