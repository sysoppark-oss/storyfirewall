// 보고서 마인드맵 그림 블록 시험
import { describe, it, expect } from "vitest";
import { graphBlock } from "./report-graph";
import type { Branch } from "./screens/mindmap";

const node = (id: number, kind: string, label: string, key = label) => ({ id, kind, key, label });
const via = (src: number, dst: number, rel: string, chapter: number | null = null) => ({ id: src * 100 + dst, src, dst, rel, ts: 0, chapter });
const B = (depth: number, side: "origin" | "action", n: ReturnType<typeof node>, v: ReturnType<typeof via> | null): Branch => ({ depth, side, node: n, via: v, seen: false });

describe("graphBlock", () => {
  const branches: Branch[] = [
    B(0, "action", node(1, "process", "C:\\Users\\me\\Downloads\\a.exe"), null),
    B(1, "origin", node(2, "process", "C:\\Program Files\\Chrome\\chrome.exe"), via(2, 1, "spawned")),
    B(1, "action", node(3, "remote", "evil.example:443"), via(1, 3, "connected")),
    B(1, "action", node(4, "command", "a.exe --token=sk-secret-value"), via(1, 4, "ran")),
    B(1, "action", node(5, "autorun", "C:\\x.exe --key s3cr3t", "HKCU\\...\\Run\\Updater"), via(1, 5, "registered")),
    B(2, "action", node(3, "remote", "evil.example:443"), via(1, 3, "connected")),
  ];
  it("주인공 가운데, 출신 왼쪽, 한 일 오른쪽. 명령줄·자동 실행 대상은 싣지 않는다", () => {
    const g = graphBlock(branches, false, "a.exe 마인드맵")!;
    expect(g.nodes[0]).toMatchObject({ id: 1, side: "root", label: "a.exe" });
    expect(g.nodes.find((n) => n.id === 2)).toMatchObject({ side: "origin", label: "chrome.exe" });
    expect(g.nodes.find((n) => n.id === 5)?.label).toBe("자동 실행 Updater");
    expect(g.nodes.some((n) => n.id === 4)).toBe(false);
    const txt = JSON.stringify(g);
    for (const bad of ["sk-secret", "s3cr3t", "--token", "Downloads"]) expect(txt).not.toContain(bad);
    // 같은 선은 한 번만, 빠진 칸으로 가는 선은 없다
    expect(g.edges.filter((e) => e.to === 3)).toHaveLength(1);
    expect(g.edges.some((e) => e.to === 4)).toBe(false);
    expect(g.edges.find((e) => e.to === 3)?.label).toBe("접속");
  });
  it("도메인 칸은 호스트만, 주인공과 이어지지 않는 칸은 뺀다", () => {
    const g = graphBlock([
      branches[0]!,
      B(1, "origin", node(6, "file", "C:\\d\\a.exe"), via(6, 1, "executed_as")),
      B(2, "origin", node(7, "domain", "https://user:hunter2@evil.example/x?token=abc#f"), via(7, 6, "downloaded")),
      B(1, "action", node(8, "domain", "evil.example?token=abc"), via(1, 8, "resolved")),
    ], false, "t")!;
    const txt = JSON.stringify(g);
    for (const bad of ["hunter2", "token", "user:"]) expect(txt).not.toContain(bad);
    expect(g.nodes.some((n) => n.id === 7)).toBe(false);
    expect(g.nodes.find((n) => n.id === 8)?.label).toBe("evil.example");
  });
  it("주인공 하나뿐이면 그림을 넣지 않는다", () => {
    expect(graphBlock([branches[0]!, branches[3]!], false, "t")).toBeNull();
  });
});
