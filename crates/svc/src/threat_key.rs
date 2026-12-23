//! 목록을 받는 데 쓰는 개인 키(URLhaus Auth-Key). 잠가서 데이터 폴더의 별도 파일에 둔다.
//! 목록 DB·정책 DB·기록·상태 조회에는 "있다/없다"만 나간다.

use std::collections::BTreeMap;
use std::path::PathBuf;

type Turn = fn(&[u8]) -> Result<Vec<u8>, String>;

pub const FILE: &str = "threat-keys.bin";

#[derive(Default)]
pub struct Keys {
    map: BTreeMap<String, String>,
    /// 저장할 곳과 잠그기. 없으면(개발용·시험) 메모리에만 둔다 — 잠그지 않은 채 파일에 쓰는 일은 없다
    file: Option<(PathBuf, Turn, Turn)>,
    /// 저장한 키 파일이 있는데 읽지 못한 까닭
    err: Option<String>,
    /// 키를 바꿀 때마다 는다. 전 키로 받던 결과를 가려낸다
    seq: u64,
}

impl Keys {
    /// `dir` = 데이터 폴더. 못 읽으면(다른 PC 에서 옮겨 온 파일 등) 키가 없는 것으로 본다
    pub fn open(dir: Option<&std::path::Path>) -> Self {
        #[cfg(any(windows, feature = "host-check"))]
        if let Some(d) = dir {
            use crate::win::secret::{lock, unlock};
            return Self::load(d.join(FILE), lock, unlock);
        }
        let _ = dir;
        Self::default()
    }
    #[cfg_attr(not(any(windows, test, feature = "host-check")), allow(dead_code))]
    fn load(path: PathBuf, lock: Turn, unlock: Turn) -> Self {
        let mut k = Self {
            file: Some((path, lock, unlock)),
            ..Self::default()
        };
        k.read();
        k
    }
    fn read(&mut self) {
        let Some((path, _, unlock)) = &self.file else {
            return;
        };
        let got = match std::fs::read(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(e.to_string()),
            // 읽기 오류의 글에는 내용이 섞일 수 있어 그대로 옮기지 않는다
            Ok(b) => unlock(&b)
                .and_then(|b| serde_json::from_slice(&b).map_err(|_| "내용이 깨짐".to_string())),
        };
        match got {
            Ok(m) => {
                self.map = m;
                self.err = None;
            }
            Err(e) => {
                if self.err.is_none() {
                    eprintln!("threat: 저장한 키를 읽지 못했습니다: {e}");
                }
                self.err = Some(e);
            }
        }
    }
    /// 읽지 못했던 파일을 다시 읽어 본다(잠깐의 오류였을 수 있다)
    pub fn retry(&mut self) {
        if self.err.is_some() {
            self.read();
        }
    }
    pub fn unreadable(&self) -> bool {
        self.err.is_some()
    }
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn feeds(&self) -> Vec<String> {
        self.map.keys().cloned().collect()
    }
    pub fn get(&self, feed: &str) -> Option<&str> {
        self.map.get(feed).map(String::as_str)
    }
    /// 넣거나(`Some`) 지운다. 저장하지 못하면 바꾸지 않는다
    pub fn set(&mut self, feed: &str, key: Option<&str>) -> Result<(), String> {
        let mut map = self.map.clone();
        match key {
            Some(k) => map.insert(feed.into(), k.into()),
            None => map.remove(feed),
        };
        if let Some((path, lock, _)) = &self.file {
            let tmp = path.with_extension("tmp");
            if map.is_empty() {
                let _ = std::fs::remove_file(&tmp);
                match std::fs::remove_file(path) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.to_string()),
                    _ => {}
                }
            } else {
                let raw = lock(&serde_json::to_vec(&map).map_err(|e| e.to_string())?)?;
                // 쓰다 끊겨도 전 파일이 남게 옆에 쓰고 바꾼다
                let put = || -> std::io::Result<()> {
                    use std::io::Write;
                    let mut f = std::fs::File::create(&tmp)?;
                    f.write_all(&raw)?;
                    f.sync_all()?;
                    drop(f);
                    std::fs::rename(&tmp, path)
                };
                put().map_err(|e| {
                    let _ = std::fs::remove_file(&tmp);
                    e.to_string()
                })?;
            }
        }
        self.map = map;
        self.err = None;
        self.seq += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flip(b: &[u8]) -> Result<Vec<u8>, String> {
        Ok(b.iter().map(|x| x ^ 0x5A).collect())
    }
    fn broken(_: &[u8]) -> Result<Vec<u8>, String> {
        Err("시험".into())
    }

    #[test]
    fn a_key_survives_a_restart_and_is_never_written_in_the_clear() {
        let d = std::env::temp_dir().join(format!("sf-keys-{}", crate::change::new_uuid()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join(FILE);
        let sample = "0123456789abcdef0123";
        let mut k = Keys::load(p.clone(), flip, flip);
        k.set("urlhaus", Some(sample)).unwrap();
        let raw = std::fs::read(&p).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains(sample));
        assert_eq!(
            Keys::load(p.clone(), flip, flip).get("urlhaus"),
            Some(sample)
        );
        // 잠그지 못하면 저장도 바꾸기도 하지 않는다. 열지 못하는 파일은 키가 없는 것과 같다
        let mut bad = Keys::load(p.clone(), broken, flip);
        assert!(bad.set("urlhaus", Some("ffffffffffffffffffff")).is_err());
        assert_eq!(bad.get("urlhaus"), Some(sample));
        assert_eq!(std::fs::read(&p).unwrap(), raw);
        let lost = Keys::load(p.clone(), flip, broken);
        assert!(lost.get("urlhaus").is_none() && lost.unreadable());
        assert!(!Keys::load(d.join("none"), flip, flip).unreadable());
        k.set("urlhaus", None).unwrap();
        assert!(!p.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
