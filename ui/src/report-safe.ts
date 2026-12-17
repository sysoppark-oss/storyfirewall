// 보고서에 싣기 전에 비밀 값이 섞일 수 있는 문자열을 줄이는 도우미(설치 이력·AI 에이전트 감시 구역이 함께 쓴다)

const EXT = "exe|com|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|scr|pif|lnk|dll|cpl|msi|py|jar";
/// 확장자 뒤에 올 수 있는 구분자(공백·쉼표·따옴표·슬래시 옵션·명령 이음)
const AFTER = String.raw`(?=[\s,"/&;|]|$)`;
const LEAD = new RegExp(String.raw`^[^"&|;=]*?\.(?:${EXT})${AFTER}`, "i");
const HOSTS = /^(?:.*[\\/])?(rundll32|regsvr32)(?:\.exe)?$/i;
const NOT_PATH = "(실행 파일 경로가 아님 — 내용은 싣지 않음)";

/// 경로 한 개를 앞에서 떼어 낸다. 돌려주는 값 = [경로, 나머지]. 경로로 볼 수 없으면 null
function takePath(t: string): [string, string] | null {
  t = t.trimStart();
  if (t.startsWith('"')) {
    const end = t.indexOf('"', 1);
    if (end <= 0) return null;
    return [t.slice(1, end), t.slice(end + 1)];
  }
  const m = LEAD.exec(t);
  // 따옴표 없는 공백 경로는 허용하되, 그 사이에 옵션(" -x", " /x")이 끼면 인자까지 먹은 것이다
  if (m && !/\s[-/]/.test(m[0])) return [m[0], t.slice(m[0].length)];
  const first = /^[^\s"&|;,]+/.exec(t)?.[0];
  return first ? [first, t.slice(first.length)] : null;
}

/// 경로처럼 생겼는가(폴더 구분자나 실행 확장자가 있다)
const looksLikePath = (p: string) => /[\\/]/.test(p) || new RegExp(String.raw`\.(?:${EXT})$`, "i").test(p);

/// 자동 실행 대상(Run 값 = 인자까지 든 명령줄)에서 실행 파일 경로만 남긴다 — 인자에 비밀 값이 섞일 수 있다.
/// rundll32·regsvr32 는 실제 대상인 DLL 경로까지 남긴다. 경로로 볼 수 없는 값은 싣지 않는다
export function exeOnly(target: string): string {
  const got = takePath(target.trim());
  if (!got) return NOT_PATH;
  const [exe, rest] = got;
  if (HOSTS.test(exe)) {
    const dll = takePath(rest);
    const d = dll ? dll[0].split(",")[0]! : "";
    return d && looksLikePath(d) ? `${exe} ${d}` : exe;
  }
  return looksLikePath(exe) || looksLikeCommand(exe) ? exe : NOT_PATH;
}
/// 경로 없이 이름만 쓴 흔한 실행 이름(PATH 에서 찾는 것)
const looksLikeCommand = (e: string) => /^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|node|python|pythonw|java|javaw|explorer|msiexec)(\.exe)?$/i.test(e);

/// 자리잡기 명령("예약 작업 만들기: <명령줄>")은 종류만 남긴다
export const persistKind = (p: string) => {
  const i = p.indexOf(":");
  return (i >= 0 ? p.slice(0, i) : p).trim();
};
