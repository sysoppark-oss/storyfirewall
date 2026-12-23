//! 차단 목록 받기(WinHTTP). HTTPS GET 하나 — 보내는 것은 고정 User-Agent 와 지난번 ETag, 그리고 키를 쓰는 목록이면
//! 사용자가 넣은 개인 키(주소 안)뿐이다. 키가 든 주소를 오류 글에 옮기지 않는다.

use threat::store::Fetched;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::*;

use super::wide;

/// 목록 하나의 크기 상한
const MAX_BYTES: usize = 32 * 1024 * 1024;
/// 목록 하나를 받는 데 쓰는 최대 시간
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(120);

struct H(*mut core::ffi::c_void);
impl Drop for H {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: WinHTTP 가 준 핸들, 한 번만 닫는다
            unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}
fn handle(h: *mut core::ffi::c_void, what: &str) -> Result<H, String> {
    if h.is_null() {
        Err(last(what))
    } else {
        Ok(H(h))
    }
}
fn last(what: &str) -> String {
    // SAFETY: 인자 없음
    format!("{what} 오류 {}", unsafe { GetLastError() })
}

pub fn get(url: &str, etag: Option<&str>) -> Fetched {
    match get_inner(url, etag) {
        Ok(f) => f,
        Err(e) => Fetched::Failed(e),
    }
}

fn header(req: &H, which: u32) -> Option<String> {
    let mut buf = [0u16; 512];
    let mut len = (buf.len() * 2) as u32;
    // SAFETY: buf·len 은 지역 변수, len 은 바이트 수. 모자라면 실패로 돌아온다
    let ok = unsafe {
        WinHttpQueryHeaders(
            req.0,
            which,
            std::ptr::null(),
            buf.as_mut_ptr() as *mut _,
            &mut len,
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then(|| String::from_utf16_lossy(&buf[..(len as usize / 2).min(buf.len())]))
}

fn get_inner(url: &str, etag: Option<&str>) -> Result<Fetched, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("https 주소만 받습니다")?;
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let start = std::time::Instant::now();
    let agent = wide("StoryFirewall");
    // SAFETY: 문자열은 모두 NUL 로 끝나는 지역 버퍼이고 호출이 끝날 때까지 산다. 핸들은 H 가 닫는다(만든 반대 순서)
    unsafe {
        let ses = handle(
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                std::ptr::null(),
                std::ptr::null(),
                0,
            ),
            "WinHttpOpen",
        )?;
        WinHttpSetTimeouts(ses.0, 15_000, 15_000, 15_000, 30_000);
        let whost = wide(host);
        let con = handle(
            WinHttpConnect(ses.0, whost.as_ptr(), 443, 0),
            "WinHttpConnect",
        )?;
        let (verb, wpath) = (wide("GET"), wide(path));
        // 다른 곳으로 넘기기는 기본 정책(https → http 는 거부)을 따른다
        let req = handle(
            WinHttpOpenRequest(
                con.0,
                verb.as_ptr(),
                wpath.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            ),
            "WinHttpOpenRequest",
        )?;
        // SYSTEM 으로 돌므로 프록시·서버가 인증을 요구해도 이 PC 의 계정으로 자동 로그온하지 않는다
        let high: u32 = WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH;
        if WinHttpSetOption(
            req.0,
            WINHTTP_OPTION_AUTOLOGON_POLICY,
            &high as *const u32 as *const _,
            4,
        ) == 0
        {
            return Err(last("자동 로그온 끄기"));
        }
        // ETag 는 서버가 준 글자다 — 줄바꿈으로 머리글을 끼워 넣지 못하게 거른다
        let extra = etag
            .filter(|e| e.len() <= 200 && e.bytes().all(|c| (0x20..0x7f).contains(&c)))
            .map(|e| wide(&format!("If-None-Match: {e}\r\n")));
        let (hp, hl) = match &extra {
            Some(h) => (h.as_ptr(), (h.len() - 1) as u32),
            None => (std::ptr::null(), 0),
        };
        if WinHttpSendRequest(req.0, hp, hl, std::ptr::null(), 0, 0, 0) == 0 {
            return Err(last("보내기"));
        }
        if WinHttpReceiveResponse(req.0, std::ptr::null_mut()) == 0 {
            return Err(last("응답"));
        }
        let status = header(&req, WINHTTP_QUERY_STATUS_CODE).unwrap_or_default();
        match status.as_str() {
            "200" => {}
            "304" => return Ok(Fetched::NotModified),
            s => return Err(format!("서버 응답 {s}")),
        }
        let want: Option<usize> =
            header(&req, WINHTTP_QUERY_CONTENT_LENGTH).and_then(|s| s.trim().parse().ok());
        let mut bytes = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            if start.elapsed() > DEADLINE {
                return Err("시간 초과".into());
            }
            let mut n = 0u32;
            if WinHttpReadData(req.0, buf.as_mut_ptr() as *mut _, buf.len() as u32, &mut n) == 0 {
                return Err(last("읽기"));
            }
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&buf[..n as usize]);
            if bytes.len() > MAX_BYTES {
                return Err("목록이 너무 큽니다".into());
            }
        }
        // 중간에 끊긴 목록을 온전한 것으로 받지 않는다
        if want.is_some_and(|w| w != bytes.len()) {
            return Err(format!(
                "덜 받음 {}/{}바이트",
                bytes.len(),
                want.unwrap_or(0)
            ));
        }
        Ok(Fetched::Body {
            bytes,
            etag: header(&req, WINHTTP_QUERY_ETAG),
        })
    }
}
