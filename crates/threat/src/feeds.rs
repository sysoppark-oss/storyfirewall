//! 피드 표. 조건(라이선스·받는 간격)은 2026-12-22 에 각 공식 페이지에서 확인했다 — 바꾸려면 docs 의 외부 데이터 표도 함께 고친다.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// 한 줄에 IPv4/IPv6 주소 또는 CIDR 하나. 뒤에 탭·공백으로 다른 칸이 와도 된다. `#`·`;` 뒤는 설명
    IpLines,
    /// 한 줄에 JSON 하나, `cidr` 칸(Spamhaus DROP). `cidr` 없는 줄은 머리·꼬리 정보
    JsonCidr,
    /// 머리줄이 있는 CSV 의 `url` 칸. `only` = (칸, 값)이 맞는 줄만. 주소로 적힌 것은 주소로, 이름은 도메인 목록으로
    UrlCsv {
        only: Option<(&'static str, &'static str)>,
    },
    /// 한 줄에 도메인 하나(그 아래 이름까지 막는다). `#`·`!` 뒤는 설명
    Names,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Feed {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    pub format: Format,
    /// 받는 간격(초). 제공자가 정한 최소 간격보다 짧게 두지 않는다
    pub every_secs: i64,
    pub license: &'static str,
    pub home: &'static str,
    /// 빈 목록이 정상일 수 있으면 그 목록임을 알려 주는 머리글(오류 안내문을 빈 목록으로 받지 않게). None = 비면 거부
    pub empty_mark: Option<&'static str>,
    /// 이 목록에서 받는 가장 넓은 IPv4 대역과 IPv4 주소 합계 상한. 2026-12-22 실측: DROP 은 /12·1,524만 개, 나머지는 모두 주소 하나씩.
    /// 목록 하나가 뚫려도 인터넷이 통째로 막히지 않게 한다
    pub min_prefix_v4: u32,
    pub max_addrs_v4: u64,
    /// 사용자가 받은 키가 있어야 하는 목록: 키를 받는 곳. `url` 의 `{key}` 자리에 키가 들어간다
    pub key_page: Option<&'static str>,
}

impl Format {
    /// 도메인이 드는 목록인가
    pub fn has_names(&self) -> bool {
        matches!(self, Format::UrlCsv { .. } | Format::Names)
    }
}

impl Feed {
    /// 받을 주소. 키가 필요한데 없으면 None. 키가 든 주소는 기록에 남기지 않는다
    pub fn address(&self, key: Option<&str>) -> Option<String> {
        match self.key_page {
            None => Some(self.url.into()),
            Some(_) => key.map(|k| self.url.replace("{key}", k)),
        }
    }
}

/// 주소 하나씩 싣는 목록의 상한
const SINGLE: (u32, u64) = (24, 1 << 20);
/// 대역 목록(DROP)의 상한
const WIDE: (u32, u64) = (10, 1 << 26);

const HOUR: i64 = 3600;

// abuse.ch SSLBL 의 IP 목록은 넣지 않는다: 2025-01-03 에 폐기됐다고 파일에 적혀 있다(2026-12-22 확인)
pub const FEEDS: &[Feed] = &[
    Feed {
        id: "spamhaus_drop_v4",
        name: "Spamhaus DROP (IPv4)",
        url: "https://www.spamhaus.org/drop/drop_v4.json",
        format: Format::JsonCidr,
        // 안내 쪽은 "1시간에 한 번 이하", FAQ 는 "하루 한 번 이하" — 엄격한 쪽
        every_secs: 24 * HOUR,
        license: "무료 이용, 출처(The Spamhaus Project) 표기",
        home: "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
        empty_mark: None,
        min_prefix_v4: WIDE.0,
        max_addrs_v4: WIDE.1,
        key_page: None,
    },
    Feed {
        id: "spamhaus_drop_v6",
        name: "Spamhaus DROP (IPv6)",
        url: "https://www.spamhaus.org/drop/drop_v6.json",
        format: Format::JsonCidr,
        every_secs: 24 * HOUR,
        license: "무료 이용, 출처(The Spamhaus Project) 표기",
        home: "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
        empty_mark: None,
        min_prefix_v4: WIDE.0,
        max_addrs_v4: WIDE.1,
        key_page: None,
    },
    Feed {
        id: "ipsum3",
        name: "IPsum (3개 이상 목록에 겹친 주소)",
        url: "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
        format: Format::IpLines,
        every_secs: 24 * HOUR,
        license: "Unlicense",
        home: "https://github.com/stamparm/ipsum",
        empty_mark: None,
        min_prefix_v4: SINGLE.0,
        max_addrs_v4: SINGLE.1,
        key_page: None,
    },
    Feed {
        id: "hagezi_tif_ip",
        name: "HaGeZi 위협 정보 (IP)",
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/ips/tif.txt",
        format: Format::IpLines,
        every_secs: 24 * HOUR,
        license: "GPL-3.0",
        home: "https://github.com/hagezi/dns-blocklists",
        empty_mark: None,
        min_prefix_v4: SINGLE.0,
        max_addrs_v4: SINGLE.1,
        key_page: None,
    },
    Feed {
        id: "cins",
        name: "CINS Army",
        url: "https://cinsscore.com/list/ci-badguys.txt",
        format: Format::IpLines,
        every_secs: 24 * HOUR,
        license: "정식 라이선스 없음 (제공자: 원하는 방식으로 사용 가능)",
        home: "https://cinsscore.com/",
        empty_mark: None,
        min_prefix_v4: SINGLE.0,
        max_addrs_v4: SINGLE.1,
        key_page: None,
    },
    Feed {
        id: "feodo",
        name: "abuse.ch Feodo Tracker",
        url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        format: Format::IpLines,
        every_secs: HOUR,
        license: "CC0",
        home: "https://feodotracker.abuse.ch/blocklist/",
        empty_mark: Some("Feodo Tracker"),
        min_prefix_v4: SINGLE.0,
        max_addrs_v4: SINGLE.1,
        key_page: None,
    },
    // 한 해치를 묶어 내는 자료라 내용이 거의 바뀌지 않는다. 새 해 자료는 다른 번호로 나온다
    Feed {
        id: "kisa_2024",
        name: "KISA 피싱 사이트 (2024년)",
        url: "https://www.data.go.kr/cmm/cmm/fileDownload.do?atchFileId=FILE_000000003126636&fileDetailSn=1",
        format: Format::UrlCsv { only: None },
        every_secs: 7 * 24 * HOUR,
        license: "공공데이터포털, 이용허락범위 제한 없음",
        home: "https://www.data.go.kr/data/15143094/fileData.do",
        empty_mark: None,
        min_prefix_v4: SINGLE.0,
        max_addrs_v4: SINGLE.1,
        key_page: None,
    },
    Feed {
        id: "kisa_2023",
        name: "KISA 피싱 사이트 (2023년)",
        url: "https://www.data.go.kr/cmm/cmm/fileDownload.do?atchFileId=FILE_000000003031431&fileDetailSn=1",
        format: Format::UrlCsv { only: None },
        every_secs: 7 * 24 * HOUR,
        license: "공공데이터포털, 이용허락범위 제한 없음",
        home: "https://www.data.go.kr/data/15109780/fileData.do",
        empty_mark: None,
        min_prefix_v4: SINGLE.0,
        max_addrs_v4: SINGLE.1,
        key_page: None,
    },
    Feed {
        id: "hagezi_tif",
        name: "HaGeZi 위협 정보 (도메인)",
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.medium-onlydomains.txt",
        format: Format::Names,
        every_secs: 24 * HOUR,
        license: "GPL-3.0",
        home: "https://github.com/hagezi/dns-blocklists",
        empty_mark: None,
        min_prefix_v4: SINGLE.0,
        max_addrs_v4: SINGLE.1,
        key_page: None,
    },
    Feed {
        id: "cert_pl",
        name: "CERT Polska (피싱 사이트)",
        url: "https://hole.cert.pl/domains/v2/domains.txt",
        format: Format::Names,
        every_secs: 6 * HOUR,
        license: "공개 제공(차단 장비 연동 안내 있음), 별도 라이선스 표기 없음",
        home: "https://cert.pl/en/warning-list/",
        empty_mark: None,
        min_prefix_v4: SINGLE.0,
        max_addrs_v4: SINGLE.1,
        key_page: None,
    },
    Feed {
        id: "phishing_db",
        name: "Phishing.Database (지금 살아 있는 피싱 사이트)",
        url: "https://phish.co.za/latest/phishing-domains-ACTIVE.txt",
        format: Format::Names,
        every_secs: 24 * HOUR,
        license: "MIT",
        home: "https://github.com/Phishing-Database/Phishing.Database",
        empty_mark: None,
        min_prefix_v4: SINGLE.0,
        max_addrs_v4: SINGLE.1,
        key_page: None,
    },
    Feed {
        id: "phishtank",
        name: "PhishTank (피싱 사이트)",
        // 신규 가입이 막혀 키를 받을 수 없다 → 키 없는 공식 주소(3일에 75번까지, 2026-12-23 확인)
        url: "https://data.phishtank.com/data/online-valid.csv",
        format: Format::UrlCsv { only: None },
        every_secs: 24 * HOUR,
        license: "무료 이용(상업 이용 포함), 출처 PhishTank",
        home: "https://phishtank.org/",
        empty_mark: None,
        min_prefix_v4: SINGLE.0,
        max_addrs_v4: SINGLE.1,
        key_page: None,
    },
    // OpenPhish 는 넣지 않는다: 약관이 개인 이용만 허락하고 남에게 주는 것·고객 보호에 쓰는 것을 막는다(2026-12-23 확인)
    Feed {
        id: "urlhaus",
        name: "abuse.ch URLhaus (악성 파일 배포지)",
        url: "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
        // 꺼진 곳은 주인이 고친 정상 사이트인 경우가 많다
        format: Format::UrlCsv {
            only: Some(("url_status", "online")),
        },
        every_secs: 6 * HOUR,
        license: "무료 이용(비영리·공정 이용), 개인 Auth-Key 필요",
        home: "https://urlhaus.abuse.ch/",
        empty_mark: None,
        min_prefix_v4: SINGLE.0,
        max_addrs_v4: SINGLE.1,
        key_page: Some("https://auth.abuse.ch/"),
    },
];

pub fn feed(id: &str) -> Option<&'static Feed> {
    FEEDS.iter().find(|f| f.id == id)
}
