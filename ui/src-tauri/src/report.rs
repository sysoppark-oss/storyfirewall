//! 상세 보고서 저장(통합프로젝트 「상세 보고서 기능 — 공통 규칙과 개발 의뢰 (2판)」 2장·3.2).
//!
//! 화면(일반 권한)이 조회 결과로 만든 보고서 모형을 받아 여기서 가리기 → HTML → 사용자가 고른 위치에 쓴다.
//! **서비스는 거치지 않는다**(서비스는 파일을 쓰지 않는다). 저장 위치는 웹뷰가 주지 않는다 — 코어가 띄운 저장 대화상자에서
//! 사용자가 고른 경로에만 쓴다. [열기]·[폴더 열기]도 코어가 마지막으로 쓴 경로만 연다(웹뷰가 경로를 넘기지 못한다).
//! 가리기·HTML·파일 쓰기의 본체는 `report` 크레이트(순수 함수, Linux 에서 시험)에 있다.
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// 마지막으로 쓴 보고서 파일(앱을 켠 동안만)
static LAST: Mutex<Option<PathBuf>> = Mutex::new(None);

/// 모형 크기 상한(직렬화한 글자 수). 구역마다 2,000행 상한이 있어 정상 보고서는 이보다 훨씬 작다
const MAX_MODEL_BYTES: usize = 64 * 1024 * 1024;

/// 이 PC 가 바깥으로 나갈 때 쓰는 주소. UDP 소켓의 connect 는 패킷을 보내지 않는다(경로만 고른다)
fn local_ips() -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    for (bind, to) in [
        ("0.0.0.0:0", "198.51.100.1:9"),
        ("[::]:0", "[2001:db8::1]:9"),
    ] {
        if let Ok(s) = std::net::UdpSocket::bind(bind) {
            if s.connect(to).is_ok() {
                if let Ok(a) = s.local_addr() {
                    out.push(a.ip());
                }
            }
        }
    }
    out
}

/// 가릴 이름들을 OS 에 묻는다(PC 이름, 사용자 이름, `C:\Users` 아래 폴더 이름, PC 에 바로 붙은 공인 주소)
fn who() -> report::Who {
    let dirs = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .and_then(|p| std::fs::read_dir(p).ok())
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    report::out::who_from(
        std::env::var("COMPUTERNAME").ok(),
        std::env::var("USERNAME").ok(),
        dirs,
        local_ips(),
    )
}

/// 보고서 만든 기록 파일(2판 2.3): 사용자 폴더 `%LOCALAPPDATA%\\StoryFirewall\\report-log.jsonl`.
/// 화면(일반 권한)이 쓴다 — 서비스의 기록에는 남기지 않는다. 자리를 못 찾거나 믿을 수 없으면 None(기록하지 않는다).
///
/// 57차 Q2: 폴더 자리는 환경 변수에서 오고, 그 아래 폴더는 같은 사용자의 다른 프로그램이 미리 바꿔 둘 수 있다.
/// - 드라이브 글자로 시작하는 로컬 경로만 받는다(네트워크·장치 경로는 받지 않는다)
/// - `StoryFirewall` 폴더나 기록 파일이 **다른 곳을 가리키는 연결(접합·심볼릭 링크)**이면 쓰지 않는다.
///   화면을 "관리자 권한으로 실행"했을 때 일반 권한 프로그램이 심어 둔 연결을 따라 보호된 폴더에 쓰는 일을 막는다.
///   (확인과 쓰기 사이에 바꿔치는 것까지는 막지 못한다 — 기록은 편의 기능이라 여기까지만 한다)
fn made_log_file() -> Option<PathBuf> {
    // 관리자 권한으로 뜬 화면은 기록하지 않는다. 폴더 자리는 띄운 쪽이 정한 환경 변수에서 오므로, 연결이 아니어도
    // `LOCALAPPDATA=C:\Windows\System32` 같은 값이면 보호된 폴더에 쓰게 된다(별도 검수 지적).
    // 일반 권한에서는 그런 자리에 쓰려 해도 권한이 없어 실패할 뿐이다.
    if crate::elevate::is_elevated() {
        return None;
    }
    let base = std::env::var_os("LOCALAPPDATA")?;
    if !report::made_log::is_plain_local_path(&base.to_string_lossy()) {
        return None;
    }
    let dir = PathBuf::from(base).join("StoryFirewall");
    let file = dir.join("report-log.jsonl");
    if is_link(&dir) || is_link(&file) {
        return None;
    }
    Some(file)
}

/// 다른 곳을 가리키는 연결인가(접합·심볼릭 링크 등 재분석 지점). 없는 경로는 연결이 아니고, 확인하지 못하면 연결로 본다
fn is_link(p: &Path) -> bool {
    let m = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        // 아직 없는 경로는 연결이 아니다. 그 밖의 오류(접근 거부 등)는 확인하지 못한 것 — 연결로 보고 기록하지 않는다
        Err(e) => return e.kind() != std::io::ErrorKind::NotFound,
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        m.file_type().is_symlink()
    }
}

/// 기록 한 줄을 남긴다. 실패해도 보고서 저장을 막지 않는다(2.3) — 결과만 돌려준다(화면이 조용히 알릴 수 있게)
fn note_made(model: &report::Report, raw_json: bool, path: &str, reason: Option<&str>) -> bool {
    let Some(file) = made_log_file() else {
        return false;
    };
    report::made_log::append(
        &file,
        &report::made_log::Entry::of(model, raw_json, path, reason),
    )
    .is_ok()
}

/// 보고서 만든 기록을 최근 것부터 돌려준다(화면에서 보기 — 2.3). 이 PC 의 파일만 읽는다
#[tauri::command]
pub fn report_log(limit: Option<u32>) -> Vec<report::made_log::Entry> {
    let n = limit.unwrap_or(20).clamp(1, 200) as usize;
    made_log_file()
        .map(|f| report::made_log::recent(&f, n))
        .unwrap_or_default()
}

#[cfg(windows)]
mod win {
    use std::path::PathBuf;

    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetSaveFileNameW, OFN_EXPLORER, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT,
        OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// 저장 대화상자. 취소하면 None. `owner` = 본 창(없으면 0)
    pub fn save_dialog(owner: isize, default_name: &str) -> Option<PathBuf> {
        let mut file = [0u16; 1024];
        for (i, c) in default_name.encode_utf16().take(file.len() - 1).enumerate() {
            file[i] = c;
        }
        // "설명\0*.html\0\0"
        let filter: Vec<u16> = "HTML 파일 (*.html)\0*.html\0\0".encode_utf16().collect();
        let title = wide("보고서 저장");
        let ext = wide("html");
        let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = owner as HWND;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = file.as_mut_ptr();
        ofn.nMaxFile = file.len() as u32;
        ofn.lpstrTitle = title.as_ptr();
        ofn.lpstrDefExt = ext.as_ptr();
        ofn.Flags = OFN_EXPLORER
            | OFN_OVERWRITEPROMPT
            | OFN_PATHMUSTEXIST
            | OFN_NOCHANGEDIR
            | OFN_HIDEREADONLY;
        if unsafe { GetSaveFileNameW(&mut ofn) } == 0 {
            return None;
        }
        let n = file.iter().position(|c| *c == 0).unwrap_or(file.len());
        String::from_utf16(&file[..n])
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    }

    /// 탐색기·기본 프로그램으로 연다
    pub fn shell_open(path: &std::path::Path) -> bool {
        let p = wide(&path.to_string_lossy());
        let op = wide("open");
        let r = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                p.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        r as isize > 32
    }
}

/// 보고서를 만들어 사용자가 고른 위치에 쓴다. 반환: `{saved:false}`(대화상자에서 취소 — 아무 파일도 남기지 않는다)
/// 또는 `{saved:true, path, bytes, json_path}`. `stamp` = "YYYYMMDD-HHMMSS"(파일 이름용).
/// `raw_json` 이면 같은 폴더에 "<이름>-data.json"(2.6)도 쓴다 — 가리기를 마친 같은 모형에서 만들고,
/// 둘 중 하나라도 못 쓰면 둘 다 남기지 않는다
#[tauri::command]
pub async fn report_save(
    app: tauri::AppHandle,
    model: report::Report,
    stamp: String,
    raw_json: Option<bool>,
) -> Result<serde_json::Value, String> {
    let raw_json = raw_json.unwrap_or(false);
    if model.program != "storyfirewall" {
        return Err("보고서 모형의 프로그램 이름이 다릅니다".into());
    }
    #[cfg(windows)]
    let owner: isize = {
        use tauri::Manager as _;
        app.get_webview_window("main")
            .and_then(|w| w.hwnd().ok())
            .map(|h| h.0 as isize)
            .unwrap_or(0)
    };
    #[cfg(not(windows))]
    let _ = &app;
    tauri::async_runtime::spawn_blocking(move || -> Result<serde_json::Value, String> {
        // 가리기(2.4) → HTML(2.1·2.2). 모형의 글자는 모두 바깥에서 온 자료로 보고 전부 바꿔 쓴다
        let masked = report::masked_copy(&model, &who());
        let html = report::render_html(&masked);
        let json = if raw_json {
            serde_json::to_vec_pretty(&report::render_json(&masked)).map_err(|e| e.to_string())?
        } else {
            Vec::new()
        };
        if html.len() > MAX_MODEL_BYTES || json.len() > MAX_MODEL_BYTES {
            let msg = "보고서가 너무 큽니다. 기간이나 구역을 줄여 주세요";
            note_made(&model, raw_json, "", Some(msg));
            return Err(msg.into());
        }
        let name = report::file_name(&model.program, &stamp);
        #[cfg(windows)]
        let chosen = win::save_dialog(owner, &name);
        #[cfg(not(windows))]
        let chosen: Option<PathBuf> = {
            let _ = name;
            return Err("이 운영체제에서는 저장 대화상자를 쓸 수 없습니다".into());
        };
        let Some(path) = chosen else {
            return Ok(serde_json::json!({ "saved": false }));
        };
        // 원자료는 대화상자의 덮어쓰기 확인을 거치지 않는 이름이다 — 연결(접합·링크)이면 따라가지 않는다
        let jp = report::out::data_json_path(&report::out::html_path(&path));
        if raw_json && is_link(&jp) {
            let msg = "원자료(JSON) 자리가 다른 곳을 가리키는 연결이라 쓰지 않았습니다. 다른 이름으로 저장해 주세요";
            note_made(&model, raw_json, &path.to_string_lossy(), Some(msg));
            return Err(msg.into());
        }
        let json_replaced = raw_json && jp.exists();
        let (path, json_path) =
            match report::out::write_pair(&path, html.as_bytes(), raw_json.then_some(&json[..])) {
                Ok(p) => p,
                Err(e) => {
                    let msg = format!("파일을 쓰지 못했습니다(기존 파일은 그대로 둡니다): {e}");
                    note_made(&model, raw_json, &path.to_string_lossy(), Some(&msg));
                    return Err(msg);
                }
            };
        let shown = path.to_string_lossy().to_string();
        let json_shown = json_path.map(|p| p.to_string_lossy().to_string());
        *LAST.lock().unwrap() = Some(path);
        // 대화상자에서 취소한 것은 "만든 것"이 아니라 적지 않는다. 기록 쓰기에 실패해도 저장은 성공이다
        let logged = note_made(&model, raw_json, &shown, None);
        Ok(serde_json::json!({ "saved": true, "path": shown, "bytes": html.len(), "json_path": json_shown, "json_replaced": json_replaced, "logged": logged }))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// 마지막으로 쓴 보고서를 연다. `what` = "file"(기본 브라우저로) | "folder"(그 폴더를 탐색기로).
/// 웹뷰는 경로를 넘기지 못한다 — 코어가 방금 쓴 `.html` 파일만 연다
#[tauri::command]
pub fn report_open(what: String) -> Result<(), String> {
    let path = LAST
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| "이번에 만든 보고서가 없습니다".to_string())?;
    if !path.is_file() {
        return Err("보고서 파일이 그 자리에 없습니다(옮기거나 지웠습니다)".into());
    }
    let target = match what.as_str() {
        "file" => path,
        "folder" => path
            .parent()
            .map(|p| p.to_path_buf())
            .ok_or_else(|| "폴더를 찾지 못했습니다".to_string())?,
        _ => return Err("what".into()),
    };
    #[cfg(windows)]
    {
        if win::shell_open(&target) {
            Ok(())
        } else {
            Err("열지 못했습니다".into())
        }
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        Err("이 운영체제에서는 열 수 없습니다".into())
    }
}
