//! 비밀 값 잠그기(DPAPI). 서비스 계정(SYSTEM)으로 잠그므로 이 PC 의 SYSTEM 만 다시 열 수 있다 — 파일을 복사해 가도 못 읽는다.

use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

/// 다른 프로그램이 잠근 것과 섞이지 않게 함께 넣는 값(비밀 아님)
const PURPOSE: &[u8] = b"StoryFirewall threat-keys v1";

fn blob(b: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: b.len() as u32,
        pbData: b.as_ptr() as *mut u8,
    }
}

fn run(data: &[u8], lock: bool) -> Result<Vec<u8>, String> {
    let (input, purpose) = (blob(data), blob(PURPOSE));
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: 입력은 호출이 끝날 때까지 살고 바뀌지 않는다. 출력은 성공했을 때만 읽고 LocalFree 로 한 번 푼다
    unsafe {
        let ok = if lock {
            CryptProtectData(
                &input,
                std::ptr::null(),
                &purpose,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &purpose,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 || out.pbData.is_null() {
            return Err(format!("DPAPI 오류 {}", GetLastError()));
        }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        LocalFree(out.pbData as _);
        Ok(v)
    }
}

pub fn lock(data: &[u8]) -> Result<Vec<u8>, String> {
    run(data, true)
}
pub fn unlock(data: &[u8]) -> Result<Vec<u8>, String> {
    run(data, false)
}
