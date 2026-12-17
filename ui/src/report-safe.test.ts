// 비밀 값 줄이기 도우미 시험 — 별도 검수가 찾은 깨지는 입력을 그대로 넣는다
import { describe, it, expect } from "vitest";
import { exeOnly, persistKind } from "./report-safe";

const SECRETS = ["secret", "sk-", "abc", "TOKEN", "Hunter2", "key s", "token_value"];
const clean = (s: string) => SECRETS.every((x) => !s.includes(x));

describe("exeOnly", () => {
  it.each([
    ['"C:\\u.exe" --api-key=sk-live-XYZ', "C:\\u.exe"],
    ["C:\\Program Files\\a b\\t.exe -k sk-2", "C:\\Program Files\\a b\\t.exe"],
    ["C:\\x.exe\"secret\"", "C:\\x.exe"],
    ["C:\\x.exe/secret", "C:\\x.exe"],
    ["C:\\x.exe&secret", "C:\\x.exe"],
    ["C:\\x.ps1;secret", "C:\\x.ps1"],
    ["%APPDATA%\\x.exe -k secret", "%APPDATA%\\x.exe"],
    ['rundll32 "C:\\x.dll",Entry key', "rundll32 C:\\x.dll"],
    ["rundll32.exe C:\\y.dll,Run secret", "rundll32.exe C:\\y.dll"],
    ['mshta "javascript:secret"', "mshta"],
    ["node C:\\bot.js --key s", "node C:\\bot.js"],
  ])("%s → %s", (input, want) => {
    expect(exeOnly(input)).toBe(want);
  });
  it.each([
    "C:\\Users\\me\\AppData\\updater --refresh-token abc.exe",
    "cmd /c set TOKEN=secret&& app.exe",
    "secret_token_value_only",
    ["sk", "live", "ABCDEF1234567890"].join("-"), // 시험용 가짜 값(비밀 검사에 걸리지 않게 나눠 씀)
  ])("인자나 값이 남지 않는다: %s", (input) => {
    const out = exeOnly(input);
    expect(clean(out), out).toBe(true);
    expect(out).not.toContain(" -");
  });
});

describe("persistKind", () => {
  it("종류만 남긴다", () => {
    expect(persistKind("예약 작업 만들기: schtasks /create /rp Hunter2")).toBe("예약 작업 만들기");
  });
});
