//! 받은 바이트 → 주소 모음. 피드는 외부 자료다: 못 읽는 줄은 세기만 하고, 너무 많으면 목록 전체를 거부한다.

use crate::domain::{parse_names, url_host, DomainSet, Host, Kind};
use crate::feeds::{Feed, Format};
use crate::ranges::{parse_net, IpSet, Net};

/// 목록 하나에서 받는 항목 상한
pub const MAX_ENTRIES: usize = 1_000_000;
/// IPv6 상한: 가장 넓은 대역 /20, 합계 /16 하나만큼(2026-12-22 실측: 가장 넓은 것 /29, 합계 /32 약 200개)
pub const MIN_PREFIX_V6: u32 = 20;
pub const MAX_ADDRS_V6: u128 = 1 << 112;

#[derive(Debug, Clone, Default)]
pub struct Parsed {
    pub set: IpSet,
    /// 도메인(URL·이름 목록에서만)
    pub names: DomainSet,
    /// 여럿이 함께 쓰는 자리라 막지 못하는 항목
    pub shared: usize,
    /// 읽은 항목 수(합치기 전)
    pub entries: usize,
    /// 주소로 읽지 못한 줄
    pub bad: usize,
    /// 너무 넓어 버린 줄
    pub too_wide: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Reject {
    #[error("글자(UTF-8)로 읽을 수 없습니다")]
    NotText,
    #[error("목록이 아니라 웹 페이지가 왔습니다")]
    Html,
    #[error("목록의 모양이 바뀌어 읽을 수 없습니다")]
    Shape,
    #[error("키가 맞지 않거나 쓸 수 없는 키입니다")]
    Key,
    #[error("받은 목록이 비어 있습니다")]
    Empty,
    #[error("읽지 못한 줄이 너무 많습니다({bad}/{total}줄)")]
    TooManyBad { bad: usize, total: usize },
    #[error("항목이 너무 많습니다(상한 {MAX_ENTRIES}개)")]
    TooMany,
    #[error("막는 범위가 지나치게 넓습니다(주소 {addrs}개)")]
    TooWide { addrs: u128 },
    #[error("항목이 갑자기 줄었습니다({old}개 → {new}개)")]
    Shrunk { old: usize, new: usize },
}

fn put(p: &mut Parsed, feed: &Feed, s: &str) {
    match parse_net(s) {
        Some(Net::V4((lo, hi))) => {
            if (hi - lo) as u64 >= 1u64 << (32 - feed.min_prefix_v4) {
                p.too_wide += 1;
            } else {
                p.set.v4.push((lo, hi));
                p.entries += 1;
            }
        }
        Some(Net::V6((lo, hi))) => {
            if hi - lo >= 1u128 << (128 - MIN_PREFIX_V6) {
                p.too_wide += 1;
            } else {
                p.set.v6.push((lo, hi));
                p.entries += 1;
            }
        }
        None => p.bad += 1,
    }
}

/// 한 줄의 칸 수 상한(실제 목록은 9칸 이하)
const MAX_CELLS: usize = 64;

/// CSV 한 줄(따옴표 안의 쉼표·줄바꿈·겹따옴표). 닫히지 않은 따옴표나 지나치게 많은 칸은 None
fn csv_row(rest: &mut &str) -> Option<Vec<String>> {
    let mut row = vec![String::new()];
    let mut quoted = false;
    let mut it = rest.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        let full = row.len() == MAX_CELLS;
        let cell = row.last_mut()?;
        match c {
            '"' if quoted && it.peek().is_some_and(|x| x.1 == '"') => {
                cell.push('"');
                it.next();
            }
            '"' if quoted => quoted = false,
            '"' if cell.is_empty() => quoted = true,
            ',' if !quoted && full => return None,
            ',' if !quoted => row.push(String::new()),
            '\r' if !quoted => {}
            '\n' if !quoted => {
                *rest = &rest[i + 1..];
                return Some(row);
            }
            c => cell.push(c),
        }
    }
    *rest = "";
    (!quoted).then_some(row)
}

fn url_csv(
    p: &mut Parsed,
    feed: &Feed,
    mut rest: &str,
    only: Option<(&str, &str)>,
) -> Result<(), Reject> {
    // 머리줄. 설명 꼴(`# id,…`)로 적는 목록도 있어, 자료 바로 앞까지의 설명 줄 가운데 마지막 후보를 쓴다
    let mut head: Option<Vec<String>> = None;
    let mut noted: Option<Vec<String>> = None;
    let mut names = Vec::new();
    let mut ips = std::collections::BTreeSet::new();
    let has = |r: &[String], n: &str| {
        r.iter().position(|c| {
            let c = c.trim();
            // KISA 자료의 머리줄은 `날짜,홈페이지주소` 다
            c == n || (n == "url" && c == "홈페이지주소")
        })
    };
    while !rest.is_empty() {
        // 설명 줄에는 따옴표가 제멋대로 있을 수 있어 줄 단위로 읽는다
        if rest.starts_with('#') {
            let (l, r) = rest.split_once('\n').unwrap_or((rest, ""));
            rest = r;
            let l = l.trim_start_matches('#').trim();
            let row: Vec<String> = l
                .split(',')
                .take(MAX_CELLS + 1)
                .map(|c| c.trim().to_string())
                .collect();
            if head.is_none() && has(&row, "url").is_some() {
                noted = Some(row);
            }
            continue;
        }
        let row = csv_row(&mut rest).ok_or(Reject::Shape)?;
        if row.len() == 1 && row[0].trim().is_empty() {
            continue;
        }
        let cols = match &head {
            Some(h) => h,
            None if has(&row, "url").is_some() => {
                head = Some(row);
                continue;
            }
            // 칸 수까지 맞아야 이 자료의 머리줄이다
            None => match noted.take().filter(|h| h.len() == row.len()) {
                Some(h) => head.insert(h),
                None => return Err(Reject::Shape),
            },
        };
        let url = has(cols, "url").ok_or(Reject::Shape)?;
        let want = match only {
            Some((c, v)) => Some((has(cols, c).ok_or(Reject::Shape)?, v)),
            None => None,
        };
        if row.len() != cols.len() {
            p.bad += 1;
            continue;
        }
        if want.is_some_and(|(c, v)| row[c].trim() != v) {
            continue;
        }
        if names.len() >= 2 * MAX_ENTRIES {
            names.sort_unstable();
            names.dedup();
            if names.len() > MAX_ENTRIES {
                return Err(Reject::TooMany);
            }
        }
        match url_host(&row[url]) {
            Host::Name(n) => names.push(n),
            Host::Ip(ip) => {
                ips.insert(ip);
            }
            Host::Skip => p.shared += 1,
            Host::Bad => p.bad += 1,
        }
    }
    for ip in ips {
        put(p, feed, &ip.to_string());
    }
    p.names = DomainSet::new(names);
    p.entries += p.names.len();
    if p.entries > MAX_ENTRIES {
        return Err(Reject::TooMany);
    }
    Ok(())
}

pub fn parse(feed: &Feed, bytes: &[u8]) -> Result<Parsed, Reject> {
    let text = std::str::from_utf8(bytes).map_err(|_| Reject::NotText)?;
    let text = text.trim_start_matches('\u{feff}');
    if text.trim_start().starts_with('<') {
        return Err(Reject::Html);
    }
    let mut p = Parsed::default();
    if let Format::UrlCsv { only } = feed.format {
        // abuse.ch 는 키 문제를 짧은 JSON 으로도 답한다
        if feed.key_page.is_some() && text.len() < 4096 && text.contains("auth_key") {
            return Err(Reject::Key);
        }
        url_csv(&mut p, feed, text, only)?;
    }
    if feed.format == Format::Names {
        let n = parse_names(Kind::Names, text.as_bytes());
        (p.shared, p.bad) = (n.skipped, n.bad);
        for ip in n.ips.iter().collect::<std::collections::BTreeSet<_>>() {
            put(&mut p, feed, &ip.to_string());
        }
        p.entries += n.set.len();
        p.names = n.set;
        if p.entries > MAX_ENTRIES {
            return Err(Reject::TooMany);
        }
    }
    for line in text.lines() {
        match feed.format {
            Format::UrlCsv { .. } | Format::Names => break,
            Format::IpLines => {
                let l = line.split(['#', ';']).next().unwrap_or("").trim();
                if let Some(first) = l.split_whitespace().next() {
                    put(&mut p, feed, first);
                }
            }
            Format::JsonCidr => {
                let l = line.trim();
                if l.is_empty() {
                    continue;
                }
                match serde_json::from_str::<serde_json::Value>(l) {
                    Ok(v) => {
                        if let Some(c) = v.get("cidr") {
                            put(&mut p, feed, c.as_str().unwrap_or(""));
                        }
                    }
                    Err(_) => p.bad += 1,
                }
            }
        }
        if p.entries > MAX_ENTRIES {
            return Err(Reject::TooMany);
        }
    }
    let total = p.entries + p.bad + p.too_wide;
    // 넓은 대역도 이상 신호로 센다
    if (p.bad + p.too_wide) * 20 > total {
        return Err(Reject::TooManyBad {
            bad: p.bad + p.too_wide,
            total,
        });
    }
    // 비어도 되는 피드라도 그 목록의 머리글이 없으면(빈 응답·오류 안내문) 받기 실패로 본다
    if p.entries == 0 && !feed.empty_mark.is_some_and(|m| text.contains(m)) {
        return Err(Reject::Empty);
    }
    p.set.normalize();
    let v4: u64 = p.set.v4.iter().map(|(a, b)| (b - a) as u64 + 1).sum();
    let v6: u128 = p.set.v6.iter().map(|(a, b)| b - a + 1).sum();
    if v4 > feed.max_addrs_v4 || v6 > MAX_ADDRS_V6 {
        return Err(Reject::TooWide {
            addrs: v4 as u128 + v6,
        });
    }
    Ok(p)
}

/// 이전 목록과 견줘 갑자기 줄었는가. 반 넘게 사라지면 의심한다(작은 목록은 늘 출렁이므로 통째로 빌 때만)
pub fn shrunk(old: usize, new: usize) -> bool {
    (old >= 100 && new * 2 < old) || (old > 0 && new == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feeds::feed;

    #[test]
    fn phishtank_shape() {
        let s = "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\r\n\
            1,https://www.bad.example/a,http://x,t,yes,t,yes,Other\r\n\
            2,\"https://bad2.example/a,b\"\"c\",http://x,t,yes,t,yes,\"A, B\"\r\n\
            3,http://45.1.1.1/x,http://x,t,yes,t,yes,Other\r\n\
            4,http://45.1.1.1/y,http://x,t,yes,t,yes,Other\r\n\
            5,https://docs.google.com/forms/1,http://x,t,yes,t,yes,Google\r\n";
        let p = parse(feed("phishtank").unwrap(), s.as_bytes()).unwrap();
        assert_eq!(
            p.names.iter().collect::<Vec<_>>(),
            ["bad2.example", "www.bad.example"]
        );
        assert_eq!((p.set.v4.len(), p.shared, p.entries, p.bad), (1, 1, 3, 0));
    }

    /// 머리줄이 설명 꼴이고, 살아 있는 것만 쓴다
    #[test]
    fn urlhaus_shape() {
        let f = feed("urlhaus").unwrap();
        let s = "####\r\n# abuse.ch URLhaus \"x #\r\n#\r\n\
            # id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\r\n\
            \"2\",\"t\",\"http://45.1.1.2:8080/i\",\"online\",\"t\",\"m\",\"a,b\",\"l\",\"r\"\r\n\
            \"1\",\"t\",\"http://old.example/i\",\"offline\",\"t\",\"m\",\"a\",\"l\",\"r\"\r\n\
            \"0\",\"t\",\"http://mal.example/i\",\"online\",\"t\",\"m\",\"a\",\"l\",\"r\"\r\n";
        let p = parse(f, s.as_bytes()).unwrap();
        assert_eq!(p.names.iter().collect::<Vec<_>>(), ["mal.example"]);
        assert_eq!(p.set.v4.len(), 1);
        // 칸이 없어졌거나 안내문이 오면 받지 않는다
        for bad in [s.replace("url_status", "state"), "410 Gone: legacy".into()] {
            assert_eq!(parse(f, bad.as_bytes()).unwrap_err(), Reject::Shape);
        }
        assert_eq!(parse(f, b"").unwrap_err(), Reject::Empty);
        let no = b"{\"query_status\": \"unknown_auth_key\"}";
        assert_eq!(parse(f, no).unwrap_err(), Reject::Key);
    }

    /// 망가진 목록은 일부만 받은 채 정상인 척하지 않는다
    #[test]
    fn a_broken_csv_is_not_half_accepted() {
        let f = feed("phishtank").unwrap();
        let row = |i: usize| format!("{i},https://h{i}.example/a,x\n");
        let good: String = (0..1000).map(row).collect();
        let cut = |q: &str| {
            let s = good.replace("600,https://h600.example/a", q);
            parse(f, format!("id,url,x\n{s}").as_bytes())
        };
        assert_eq!(
            cut("600,\"https://h600.example/a").unwrap_err(),
            Reject::Shape
        );
        // 칸이 어긋난 줄은 못 읽은 줄로 센다
        let p = cut("600,extra,https://h600.example/a").unwrap();
        assert_eq!((p.entries, p.bad), (999, 1));
        // 설명 줄을 머리줄로 잘못 잡지 않는다
        let s = "# fields: id, url, x\nid,name,url,b\n1,abc.example,https://h1.example/,y\n";
        let p = parse(f, s.as_bytes()).unwrap();
        assert_eq!(p.names.iter().collect::<Vec<_>>(), ["h1.example"]);
        let words: String = (0..500).map(|i| format!("yes{i},b\n")).collect();
        assert!(matches!(
            parse(
                f,
                format!("url,a\n{words}http://ok.example/,b\n").as_bytes()
            ),
            Err(Reject::TooManyBad { .. })
        ));
        let commas = format!("url\nhttp://ok.example/\n{}", ",".repeat(1 << 20));
        assert_eq!(parse(f, commas.as_bytes()).unwrap_err(), Reject::Shape);
    }

    #[test]
    fn a_key_feed_has_no_address_without_the_key() {
        let f = feed("urlhaus").unwrap();
        assert_eq!(f.address(None), None);
        let a = f.address(Some("abc")).unwrap();
        assert!(a.contains("/abc/") && !a.contains('{'));
        assert!(feed("phishtank").unwrap().address(None).is_some());
    }
}
