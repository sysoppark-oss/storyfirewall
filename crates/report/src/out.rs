//! 부르는 쪽(화면의 Tauri 코어)이 쓰는 도우미: 이 PC 에서 가릴 이름 모으기, 파일을 한 번에 쓰기.
//! 대화상자·운영체제 호출은 여기 없다(Linux 에서 시험할 수 있게).
use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::Who;

/// 공인 주소인가(사설·링크 로컬·CGNAT·루프백·미지정이 아닌 것)
pub fn is_public(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || (o[0] == 100 && (o[1] & 0xC0) == 64))
        }
        IpAddr::V6(v) => {
            let s = v.segments()[0];
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s & 0xFE00) == 0xFC00
                || (s & 0xFFC0) == 0xFE80)
        }
    }
}

/// `C:\Users` 아래에서 사용자 이름이 아닌 폴더
const NOT_USERS: &[&str] = &[
    "public",
    "default",
    "default user",
    "all users",
    "defaultapppool",
];

/// 가릴 이름들. `pc`·`user` = 환경 변수 값, `profile_dirs` = 사용자 폴더들의 부모(`C:\Users`) 아래 폴더 이름,
/// `local_ips` = 이 PC 가 바깥으로 나갈 때 쓰는 주소(공인 주소가 PC 에 바로 붙은 경우만 가릴 대상이 된다).
/// 공유기 뒤의 공인 주소는 PC 가 알 수 없다 — 바깥에 묻지 않는다(2.3)
pub fn who_from(
    pc: Option<String>,
    user: Option<String>,
    profile_dirs: Vec<String>,
    local_ips: Vec<IpAddr>,
) -> Who {
    let mut users: Vec<String> = Vec::new();
    for n in user.into_iter().chain(profile_dirs) {
        let n = n.trim().to_string();
        if n.is_empty()
            || NOT_USERS.contains(&n.to_lowercase().as_str())
            || n.contains('.') && n.to_lowercase().ends_with(".ini")
        {
            continue;
        }
        if !users.iter().any(|u| u.eq_ignore_ascii_case(&n)) {
            users.push(n);
        }
    }
    Who {
        pc_name: pc.unwrap_or_default().trim().to_string(),
        users,
        public_ips: local_ips
            .into_iter()
            .filter(|a| is_public(*a))
            .map(|a| a.to_string())
            .collect(),
    }
}

/// 같은 폴더의 임시 이름에 다 쓴 뒤 이름을 바꾼다 — 쓰다 실패하거나 멈추면 반쪽 파일을 남기지 않는다(2.7).
/// `.html` 로 끝나지 않으면 붙인다. 돌려주는 값 = 실제로 쓴 경로
pub fn write_whole(path: &Path, bytes: &[u8]) -> std::io::Result<PathBuf> {
    let path = html_path(path);
    write_atomic(&path, bytes).map(|_| path)
}

/// `.html`(`.htm`) 로 끝나지 않으면 붙인 경로
pub fn html_path(path: &Path) -> PathBuf {
    let mut path = path.to_path_buf();
    if !path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm"))
    {
        let mut s = path.into_os_string();
        s.push(".html");
        path = PathBuf::from(s);
    }
    path
}

/// 보고서와 원자료를 함께 쓴다(2.6·2.7). 두 파일을 모두 임시 이름에 다 쓴 **뒤에** 이름을 바꾼다 —
/// 원자료(JSON)를 먼저, 보고서(HTML)를 나중에. 그래서 쓰기 도중 실패하면 기존 파일(덮어쓰기를 고른 옛 보고서 포함)은
/// 그대로 남는다. 이름 바꾸기 단계의 실패(같은 폴더라 드묾)에서 HTML 만 실패하면 방금 놓은 JSON 을 지운다.
/// 돌려주는 값 = (보고서 경로, 원자료 경로)
pub fn write_pair(
    path: &Path,
    html: &[u8],
    json: Option<&[u8]>,
) -> std::io::Result<(PathBuf, Option<PathBuf>)> {
    let hp = html_path(path);
    let Some(json) = json else {
        return write_atomic(&hp, html).map(|_| (hp, None));
    };
    let jp = data_json_path(&hp);
    let hpart = write_part(&hp, html)?;
    let jpart = match write_part(&jp, json) {
        Ok(t) => t,
        Err(e) => {
            let _ = std::fs::remove_file(&hpart);
            return Err(e);
        }
    };
    // 옛 원자료는 먼저 옆으로 비켜 둔다 — HTML 이름 바꾸기가 실패하면 되돌린다(별도 검수 지적)
    if jp.exists() && !jp.is_file() {
        let _ = std::fs::remove_file(&jpart);
        let _ = std::fs::remove_file(&hpart);
        return Err(std::io::Error::other(
            "원자료(JSON) 자리에 파일이 아닌 것이 있습니다",
        ));
    }
    let bak = if jp.exists() {
        let b = part_name(&jp, "bak");
        if let Err(e) = std::fs::rename(&jp, &b) {
            let _ = std::fs::remove_file(&jpart);
            let _ = std::fs::remove_file(&hpart);
            return Err(e);
        }
        Some(b)
    } else {
        None
    };
    let undo = |bak: &Option<PathBuf>| {
        let _ = std::fs::remove_file(&jpart);
        let _ = std::fs::remove_file(&hpart);
        if let Some(b) = bak {
            let _ = std::fs::rename(b, &jp);
        }
    };
    if let Err(e) = std::fs::rename(&jpart, &jp) {
        undo(&bak);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&hpart, &hp) {
        let _ = std::fs::remove_file(&jp);
        undo(&bak);
        return Err(e);
    }
    if let Some(b) = bak {
        let _ = std::fs::remove_file(b);
    }
    Ok((hp, Some(jp)))
}

/// 같은 폴더의 임시 이름: "<이름>.<pid>-<차례>.<꼬리>" — 한 프로그램 안에서도 겹치지 않게 차례 번호를 붙인다
fn part_name(path: &Path, tail: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let mut s = path.to_path_buf().into_os_string();
    s.push(format!(
        ".{}-{}.{tail}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    PathBuf::from(s)
}

/// 같은 폴더의 새 임시 파일에 다 쓴다(이미 있으면 실패). 돌려주는 값 = 임시 파일 경로
fn write_part(path: &Path, bytes: &[u8]) -> std::io::Result<PathBuf> {
    let tmp = part_name(path, "part");
    // 열기부터 실패(이미 있음 등)하면 남의 파일일 수 있어 지우지 않는다
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    let r = f.write_all(bytes).and_then(|_| f.sync_all());
    drop(f);
    match r {
        Ok(()) => Ok(tmp),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// 원자료 JSON(2.6)의 자리: 보고서와 같은 폴더의 "<보고서 이름>-data.json"
pub fn data_json_path(html: &Path) -> PathBuf {
    let stem = html
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "report".into());
    html.with_file_name(format!("{stem}-data.json"))
}

/// 임시 이름에 다 쓴 뒤 이름을 바꾼다(이름은 건드리지 않는다)
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = write_part(path, bytes)?;
    let r = std::fs::rename(&tmp, path);
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pair_failure_keeps_the_old_report() {
        let d = std::env::temp_dir().join(format!("sf-pair-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let hp = d.join("r.html");
        std::fs::write(&hp, b"old").unwrap();
        // 원자료 자리에 폴더가 있으면 이름 바꾸기가 실패한다 — 옛 보고서는 그대로, 임시 파일은 남지 않는다
        std::fs::create_dir_all(d.join("r-data.json").join("x")).unwrap();
        assert!(write_pair(&hp, b"new", Some(b"{}")).is_err());
        assert_eq!(std::fs::read(&hp).unwrap(), b"old");
        let left: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".part"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        std::fs::remove_dir_all(d.join("r-data.json")).unwrap();
        // HTML 자리가 비지 않은 폴더라 HTML 이름 바꾸기만 실패 — 옛 원자료가 되돌아와야 한다
        std::fs::write(d.join("r-data.json"), b"oldjson").unwrap();
        std::fs::create_dir_all(d.join("q.html").join("x")).unwrap();
        std::fs::write(d.join("q-data.json"), b"oldq").unwrap();
        assert!(write_pair(&d.join("q.html"), b"new", Some(b"{}")).is_err());
        assert_eq!(std::fs::read(d.join("q-data.json")).unwrap(), b"oldq");
        let junk: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".part") || n.ends_with(".bak"))
            .collect();
        assert!(junk.is_empty(), "{junk:?}");
        let (h, j) = write_pair(&d.join("r"), b"new", Some(b"{}")).unwrap();
        assert_eq!(h, hp);
        assert_eq!(std::fs::read(&hp).unwrap(), b"new");
        assert_eq!(std::fs::read(j.unwrap()).unwrap(), b"{}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn data_json_sits_next_to_the_report() {
        let p = data_json_path(Path::new(r"C:\r\storyfirewall-report-20261217-120000.html"));
        assert_eq!(
            p,
            Path::new(r"C:\r\storyfirewall-report-20261217-120000-data.json")
        );
        let d = std::env::temp_dir().join(format!("sfrep-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("a-data.json");
        write_atomic(&f, b"{}").unwrap();
        write_atomic(&f, b"{\"x\":1}").unwrap(); // 덮어쓰기
        assert_eq!(std::fs::read(&f).unwrap(), b"{\"x\":1}");
        assert_eq!(
            std::fs::read_dir(&d).unwrap().count(),
            1,
            "임시 파일이 남지 않는다"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn who_keeps_users_once_and_only_public_addresses() {
        let w = who_from(
            Some(" DESKTOP-AB12 ".into()),
            Some("pjg".into()),
            vec![
                "PJG".into(),
                "Public".into(),
                "Default".into(),
                "desktop.ini".into(),
                "kim".into(),
            ],
            vec![
                "192.168.0.7".parse().unwrap(),
                "100.70.1.2".parse().unwrap(),
                "203.0.113.9".parse().unwrap(),
                "fe80::1".parse().unwrap(),
                "2001:db8::5".parse().unwrap(),
            ],
        );
        assert_eq!(w.pc_name, "DESKTOP-AB12");
        assert_eq!(w.users, vec!["pjg".to_string(), "kim".to_string()]);
        assert_eq!(
            w.public_ips,
            vec!["203.0.113.9".to_string(), "2001:db8::5".to_string()]
        );
    }

    #[test]
    fn write_whole_adds_extension_and_leaves_no_part_file() {
        let dir = std::env::temp_dir().join(format!("sf-report-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = write_whole(&dir.join("a"), b"<html>").unwrap();
        assert_eq!(p.file_name().unwrap(), "a.html");
        assert_eq!(std::fs::read(&p).unwrap(), b"<html>");
        // 덮어쓰기
        write_whole(&p, b"x").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"x");
        // 없는 폴더: 실패하고 아무것도 남기지 않는다
        assert!(write_whole(&dir.join("없는폴더").join("b.html"), b"x").is_err());
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left.len(), 1, "{left:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
