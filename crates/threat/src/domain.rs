//! 도메인 차단 목록과 DNS 질의 거르기(플랫폼과 무관한 부분).
//! 목록에 오른 이름과 그 아래 이름의 질의에 "없는 주소"로 답한다. 그 밖의 질의는 손대지 않고 원래 DNS 서버로 넘긴다.

use std::collections::HashSet;
use std::sync::LazyLock;

/// 목록에 올라도 막지 않는 이름: 막으면 Windows·백신 갱신이나 일상 서비스가 통째로 끊긴다.
/// 이 이름과 그 **위** 이름은 막지 않는다. 아래 이름(예: `나쁜것.blogspot.com`)은 막는다
const NEVER: &[&str] = &[
    "microsoft.com",
    "windows.com",
    "windowsupdate.com",
    "windows.net",
    "office.com",
    "live.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "youtube.com",
    "apple.com",
    "icloud.com",
    "amazon.com",
    "amazonaws.com",
    "cloudflare.com",
    "cloudfront.net",
    "akamaihd.net",
    "akamaiedge.net",
    "github.com",
    "githubusercontent.com",
    "naver.com",
    "naver.net",
    "pstatic.net",
    "daum.net",
    "kakao.com",
    "kakaocdn.net",
    "tistory.com",
    "coupang.com",
    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "telegram.org",
    "twitter.com",
    "x.com",
    "wikipedia.org",
    "bing.com",
    "adobe.com",
    "vk.com",
    "vk.ru",
    "booking.com",
    "doubleclick.net",
    // 이름 하나씩 나눠 주는 곳: 아래 이름은 막되 통째로는 막지 않는다
    "web.app",
    "firebaseapp.com",
    "r2.dev",
    "pages.dev",
    "workers.dev",
    "weebly.com",
    "weeblysite.com",
    "vercel.app",
    "netlify.app",
    "github.io",
    "gitbook.io",
    "blogspot.com",
    "wordpress.com",
    "wixsite.com",
    "wixstudio.com",
    "webflow.io",
    "framer.app",
    "square.site",
    "myportfolio.com",
    "godaddysites.com",
    "sharepoint.com",
    "translate.goog",
    "supabase.co",
    "onrender.com",
    "duckdns.org",
    "campaign-archive.com",
    "list-manage.com",
    "rs6.net",
    "azurewebsites.net",
    "blob.core.windows.net",
    "web.core.windows.net",
    "azureedge.net",
    "herokuapp.com",
    "myshopify.com",
    "ngrok-free.app",
    "ngrok.io",
    "trycloudflare.com",
    "replit.app",
    "glitch.me",
    "lovable.app",
    "bolt.host",
    "start.page",
    "dweb.link",
    "cprapid.com",
    "plesk.page",
    "cafe24.com",
    "imweb.me",
    "modoo.at",
];

/// 한 회사가 통째로 쓰는 이름: 아래 이름도 남에게 나눠 주지 않으므로 아래까지 막지 않는다.
/// 열린 넘기기(`www.google.com/url?q=…`)나 올린 파일 하나 때문에 큰 사이트가 끊기지 않게 한다
const WHOLE: &[&str] = &[
    // 정부만 등록할 수 있는 끝 이름
    "go.kr",
    "mil.kr",
    "gov",
    "mil",
    // 국내 기관·은행·통신·택배. 신고 자료에 진짜 주소가 섞여 온다(2026-12-23 KISA 2023·2024년에 www.nhis.or.kr)
    "nhis.or.kr",
    "hira.or.kr",
    "nps.or.kr",
    "comwel.or.kr",
    "kisa.or.kr",
    "kinfa.or.kr",
    "fss.or.kr",
    "kftc.or.kr",
    "payinfo.or.kr",
    "kdic.or.kr",
    "credit.or.kr",
    "kcredit.or.kr",
    "crefia.or.kr",
    "kfb.or.kr",
    "lh.or.kr",
    "khug.or.kr",
    "korail.com",
    "letskorail.com",
    "ex.co.kr",
    "kepco.co.kr",
    "kogas.or.kr",
    "bok.or.kr",
    "kbstar.com",
    "kbcard.com",
    "kbfg.com",
    "shinhan.com",
    "shinhancard.com",
    "wooribank.com",
    "wooricard.com",
    "kebhana.com",
    "hanabank.com",
    "hanacard.co.kr",
    "ibk.co.kr",
    "nonghyup.com",
    "nhbank.com",
    "kfcc.co.kr",
    "suhyup-bank.com",
    "kakaobank.com",
    "kakaopay.com",
    "kbanknow.com",
    "tossbank.com",
    "toss.im",
    "bccard.com",
    "hyundaicard.com",
    "lottecard.co.kr",
    "samsungcard.com",
    "samsung.com",
    "lge.co.kr",
    "lge.com",
    "lguplus.com",
    "uplus.co.kr",
    "sktelecom.com",
    "tworld.co.kr",
    "kt.com",
    "cjlogistics.com",
    "hanjin.com",
    "lotteglogis.com",
    "ilogen.com",
    "kdexp.com",
    "11st.co.kr",
    "gmarket.co.kr",
    "auction.co.kr",
    "ssg.com",
    "lotteon.com",
    "yes24.com",
    "kyobobook.co.kr",
    "nate.com",
    "zum.com",
    "hyundai.com",
    "kia.com",
    "baidu.com",
    "netflix.com",
    "openai.com",
    "chatgpt.com",
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "wikimedia.org",
    "mozilla.org",
    "yahoo.com",
    "ebay.com",
    // 그 밖의 큰 사이트
    "jsdelivr.net",
    "unpkg.com",
    "jquery.com",
    "imgur.com",
    "shopify.com",
    "shopifycdn.com",
    "wetransfer.com",
    "we.tl",
    "calendly.com",
    "notion.so",
    "notion.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "msauth.net",
    "msftauth.net",
    "azure.com",
    "digicert.com",
    "letsencrypt.org",
    "lencr.org",
    "globalsign.com",
    "sectigo.com",
    "verisign.com",
    "youtu.be",
    "ytimg.com",
    "googlevideo.com",
    "ggpht.com",
    "googletagmanager.com",
    "slack.com",
    "slack-edge.com",
    "zoom.us",
    "zoom.com",
    "reddit.com",
    "redd.it",
    "redditmedia.com",
    "tiktok.com",
    "citibank.co.kr",
    "standardchartered.co.kr",
    "epost.kr",
    "kakaocorp.com",
    "daumcdn.net",
    "gov.uk",
    "gouv.fr",
    "spotify.com",
    "steampowered.com",
    "steamcommunity.com",
    "debian.org",
    "ubuntu.com",
    "python.org",
    "rust-lang.org",
    "npmjs.com",
    "npmjs.org",
    "pypi.org",
    "login.windows.net",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "youtube.com",
    "microsoft.com",
    "microsoftonline.com",
    "windows.com",
    "windowsupdate.com",
    "office.com",
    "office.net",
    "office365.com",
    "outlook.com",
    "live.com",
    "bing.com",
    "skype.com",
    "apple.com",
    "icloud.com",
    "amazon.com",
    "amazon.co.jp",
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "sourceforge.net",
    "huggingface.co",
    "archive.org",
    "facebook.com",
    "fbcdn.net",
    "instagram.com",
    "whatsapp.com",
    "twitter.com",
    "x.com",
    "linkedin.com",
    "discord.com",
    "discordapp.com",
    "discordapp.net",
    "telegram.org",
    "paypal.com",
    "adobe.com",
    "canva.com",
    "dropbox.com",
    "dropboxusercontent.com",
    "mediafire.com",
    "mega.nz",
    "pastebin.com",
    "trello.com",
    "medium.com",
    "wikipedia.org",
    "cloudflare.com",
    "vk.com",
    "booking.com",
    "naver.com",
    "naver.net",
    "pstatic.net",
    "daum.net",
    "kakao.com",
    "kakaocdn.net",
    "coupang.com",
];

/// 여러 사람이 함께 쓰는 자리: 그 안의 한 쪽(URL)이 피싱이어도 이름을 통째로 막지 않는다. 이름만으로는 그 쪽만 막을 수 없다
const SHARED: &[&str] = &[
    "docs.google.com",
    "drive.google.com",
    "sites.google.com",
    "forms.gle",
    "goo.gl",
    "storage.googleapis.com",
    "firebasestorage.googleapis.com",
    "s3.amazonaws.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "onedrive.live.com",
    "1drv.ms",
    "forms.office.com",
    "blog.naver.com",
    "cafe.naver.com",
    "m.blog.naver.com",
    "me2.do",
    "naver.me",
    "open.kakao.com",
    "pf.kakao.com",
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "t.me",
    "is.gd",
    "han.gl",
    "vo.la",
    "buly.kr",
    "url.kr",
    "c11.kr",
    "linktr.ee",
    "dropbox.com",
    "www.dropbox.com",
    "notion.site",
    "www.notion.so",
    "ipfs.io",
    "web.archive.org",
    // 2026-12-23 PhishTank 목록에서 한 이름에 서로 다른 피싱 주소가 여럿 오른 QR·짧은 주소·설문·문서 서비스
    "qrco.de",
    "q-r.to",
    "qr-codes.io",
    "qrto.org",
    "qrfy.io",
    "scanned.page",
    "scan.page",
    "l.ead.me",
    "l.wl.co",
    "did.li",
    "linkin.bio",
    "bio.site",
    "campsite.bio",
    "zpr.io",
    "linqapp.com",
    "www.flowcode.com",
    "flowcode.com",
    "flow.page",
    "www.flow.page",
    "flowto.it",
    "surl.li",
    "reurl.cc",
    "ppt.cc",
    "href.li",
    "ow.ly",
    "tr.ee",
    "tiny.cc",
    "bityl.co",
    "urlz.fr",
    "ur0.jp",
    "vk.cc",
    "disq.us",
    "lnkd.in",
    "wa.me",
    "telegra.ph",
    "share.google",
    "new.express.adobe.com",
    "indd.adobe.com",
    "acrobat.adobe.com",
    "script.google.com",
    "accounts.google.com",
    "lookerstudio.google.com",
    "storage.cloud.google.com",
    "teams.live.com",
    "eu.jotform.com",
    "app.jotform.com",
    "www.jotform.com",
    "form.jotform.com",
    "share.hsforms.com",
    "share-eu1.hsforms.com",
    "share-na2.hsforms.com",
    "form.typeform.com",
    "www.surveymonkey.com",
    "surveyheart.com",
    "www.cognitoforms.com",
    "forms.clickup.com",
    "forms.visme.co",
    "my.visme.co",
    "docs.zoom.us",
    "www.evernote.com",
    "lite.evernote.com",
    "share.evernote.com",
    "www.miricanvas.com",
    "www.powr.io",
    "powr.io",
    "resume.io",
    "www.cakeresume.com",
    "storage.ghost.io",
    "pay.hotmart.com",
    "whimsical.com",
    "0.gravatar.com",
    "cutt.ly",
    "rebrand.ly",
    "rb.gy",
    "t.ly",
    "shorturl.at",
    "files.catbox.moe",
    // 2026-12-23 KISA 피싱 URL(2023·2024년)에서 서로 다른 문자 사기 링크가 여럿 오른 짧은 주소 서비스
    "go9.co",
    "nal.la",
    "u2.to",
    "alie.kr",
    "xgo.kr",
    "xgo.ac",
    "swyg.link",
    "psce.pw",
    "me2.kr",
    "gg.gg",
    "solt.pw",
    "abit.ly",
    "ibit.ly",
    "tuney.kr",
    "gourl.kr",
    "tny.kr",
    "dokdo.in",
    "zrr.kr",
    "zxcv.be",
    "lrl.kr",
    "link24.kr",
    "t2m.kr",
    "a.to",
    "lihi.cc",
    "lihi1.com",
    "goo.su",
    "s8u.cn",
    "jpeg.ly",
    "muz.so",
    "linkr.it",
    "krll.me",
    "baas.kr",
    "l1nq.com",
    "ko.gl",
    "ko.fm",
    "mini-url.net",
    "s.id",
    "shorturl.asia",
    "orl.kr",
    "cuts.top",
    "iii.im",
    "twtr.to",
    "rr.lu",
    "vvd.bz",
    "ccly.la",
    "0rz.tw",
    "psv.kr",
    "cleanuri.com",
    "risu.io",
    "ph.link",
    "ed.tc",
    "booly.kr",
    "bitly.cx",
    "bitly.ws",
    "alturl.com",
    "ln.run",
    "2cm.es",
    "2ur.jp",
    "0a.sk",
    "urlzs.com",
    "n9.cl",
    "u6e.cn",
    "wl.gl",
    "bit.do",
    "shrtco.de",
    "x.gd",
    "shorter.me",
    "nuly.do",
    "urlc.net",
    "dwz.kr",
    "encr.pw",
    "bugo.la",
    "xoo.kr",
    "transfer.sh",
];

/// 남에게 나눠 주는 끝 이름의 공개 목록(publicsuffix.org, MPL-2.0. 원본 그대로 둔다).
/// `co.kr`·`github.io` 처럼 그 아래를 서로 다른 사람이 쓰는 이름은 통째로 막지 않는다
const SUFFIXES: &str = include_str!("../data/public_suffix_list.dat");

struct Suffixes {
    plain: HashSet<String>,
    /// `*.이름`: 그 바로 아래가 모두 끝 이름
    wild: HashSet<String>,
    /// `!이름`: 위 규칙에서 빼는 것
    not: HashSet<String>,
}
static SUFFIX: LazyLock<Suffixes> = LazyLock::new(|| {
    let mut s = Suffixes {
        plain: HashSet::new(),
        wild: HashSet::new(),
        not: HashSet::new(),
    };
    for l in SUFFIXES.lines() {
        let l = l.split_whitespace().next().unwrap_or("");
        if l.is_empty() || l.starts_with("//") {
            continue;
        }
        let (set, n) = if let Some(n) = l.strip_prefix("*.") {
            (&mut s.wild, n)
        } else if let Some(n) = l.strip_prefix('!') {
            (&mut s.not, n)
        } else {
            (&mut s.plain, l)
        };
        set.extend(norm_name(n));
    }
    s
});
fn is_suffix(name: &str) -> bool {
    let s = &*SUFFIX;
    !s.not.contains(name)
        && (s.plain.contains(name)
            || name
                .split_once('.')
                .is_some_and(|(_, up)| s.wild.contains(up)))
}
/// 우리가 목록을 받는 서버. 막히면 갱신이 끊겨 잘못 오른 것이 스스로 풀리지 않는다
fn feed_hosts() -> impl Iterator<Item = &'static str> {
    crate::feeds::FEEDS
        .iter()
        .flat_map(|f| [Some(f.url), Some(f.home), f.key_page])
        .flatten()
        .filter_map(host_of)
}
/// `NEVER` 와 목록 서버의 이름, 그리고 그 위 이름(위 이름을 막으면 아래까지 막힌다)
static KEEP: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    NEVER
        .iter()
        .copied()
        .chain(feed_hosts())
        .chain(SHARED.iter().copied())
        .flat_map(parents)
        .collect()
});
/// `WHOLE` 과 목록 서버: 아래 이름까지 막지 않는다
static OWNED: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| WHOLE.iter().copied().chain(feed_hosts()).collect());
static MANY: LazyLock<HashSet<&'static str>> = LazyLock::new(|| SHARED.iter().copied().collect());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// 이름 목록(한 줄에 하나, hosts 꼴 `0.0.0.0 이름`·`||이름^` 도 받는다)
    Names,
    /// 주소(URL) 목록: 이름만 뽑는다. 함께 쓰는 자리는 막지 못한 것으로 센다
    Urls,
}

/// 이름 목록. 한 덩어리 글자와 자리표만 들고 있어 백만 개도 수십 MB 다
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainSet {
    text: String,
    /// `text` 안의 끝자리. 이름은 가나다순
    ends: Vec<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct ParsedNames {
    pub set: DomainSet,
    /// 이름 자리에 적힌 IPv4 주소
    pub ips: Vec<std::net::Ipv4Addr>,
    /// 여럿이 쓰는 자리·지켜야 할 이름이라 막지 못한 줄
    pub skipped: usize,
    /// 읽지 못한 줄
    pub bad: usize,
}

impl DomainSet {
    pub fn new(mut names: Vec<String>) -> Self {
        names.sort_unstable();
        names.dedup();
        let mut s = Self::default();
        for n in names {
            s.text.push_str(&n);
            s.ends.push(s.text.len() as u32);
        }
        s
    }
    pub fn len(&self) -> usize {
        self.ends.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }
    fn at(&self, i: usize) -> &str {
        let from = if i == 0 { 0 } else { self.ends[i - 1] as usize };
        &self.text[from..self.ends[i] as usize]
    }
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        (0..self.len()).map(|i| self.at(i))
    }
    pub fn has(&self, name: &str) -> bool {
        let (mut a, mut b) = (0, self.len());
        while a < b {
            let m = a + (b - a) / 2;
            match self.at(m).cmp(name) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => a = m + 1,
                std::cmp::Ordering::Greater => b = m,
            }
        }
        false
    }
    /// 내용의 지문
    pub fn digest(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for n in self.iter() {
            h.update(n);
            h.update(b"\n");
        }
        h.finalize()
            .iter()
            .take(8)
            .map(|x| format!("{x:02x}"))
            .collect()
    }
    /// 이 이름을 막게 한 목록의 이름(자기 자신 또는 위 이름). `name` 은 `norm_name` 을 거친 것
    pub fn find<'a>(&self, name: &'a str) -> Option<&'a str> {
        parents(name).find(|p| self.has(p))
    }
}

/// DNS 거름 장치가 쓰는 한 벌: 켜진 목록들과 사용자가 푼 이름. 통째로 바꿔 끼운다
#[derive(Clone, Default)]
pub struct NameFilter {
    pub sets: Vec<(&'static str, std::sync::Arc<DomainSet>)>,
    pub free: HashSet<String>,
}
impl NameFilter {
    /// 막게 한 이름. 가까운 이름부터 본다 — `www.a.com` 만 풀면 그것만, `a.com` 을 풀면 따로 오르지 않은 아래 이름까지 풀린다
    pub fn hit<'a>(&self, name: &'a str) -> Option<&'a str> {
        for p in parents(name) {
            if self.free.contains(p) {
                return None;
            }
            if self.sets.iter().any(|s| s.1.has(p)) {
                return Some(p);
            }
        }
        None
    }
    /// 서로 다른 이름의 수(목록끼리 겹친 것은 한 번)
    pub fn count(&self) -> usize {
        self.sets
            .iter()
            .enumerate()
            .map(|(i, s)| {
                s.1.iter()
                    .filter(|n| !self.sets[..i].iter().any(|b| b.1.has(n)))
                    .count()
            })
            .sum()
    }
}

/// 자기 자신부터 위로: a.b.com → a.b.com, b.com, com
fn parents(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |n| n.split_once('.').map(|x| x.1))
}

/// 이름 정리: 소문자, 끝 점 없음. 글자는 DNS 가 쓰는 것만(밑줄 포함). 한글 같은 글자는 `xn--` 꼴로 바꾼다
pub fn norm_name(s: &str) -> Option<String> {
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.len() > 1024 {
        return None;
    }
    let s = if s.is_ascii() {
        s.to_ascii_lowercase()
    } else {
        s.to_lowercase()
            .split('.')
            .map(|l| {
                if l.is_ascii() {
                    Some(l.to_string())
                } else if l.chars().all(|c| c.is_alphanumeric() || c == '-') {
                    puny(l).map(|p| format!("xn--{p}"))
                } else {
                    None
                }
            })
            .collect::<Option<Vec<_>>>()?
            .join(".")
    };
    let ok = !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        });
    ok.then_some(s)
}

/// Punycode(RFC 3492) 로 적기
fn puny(label: &str) -> Option<String> {
    let cs: Vec<u32> = label.chars().map(|c| c as u32).collect();
    if cs.len() > 63 {
        return None;
    }
    let mut out: String = label.chars().filter(char::is_ascii).collect();
    let basic = out.len() as u32;
    if basic > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias, mut done) = (128u32, 0u32, 72u32, basic);
    while (done as usize) < cs.len() {
        let m = *cs.iter().filter(|c| **c >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(done + 1)?)?;
        n = m;
        for &c in &cs {
            if c < n {
                delta += 1;
            } else if c == n {
                let (mut q, mut k) = (delta, 36);
                loop {
                    let t = if k <= bias { 1 } else { (k - bias).min(26) };
                    let d = if q < t { q } else { t + (q - t) % (36 - t) };
                    let base = if d < 26 { b'a' } else { b'0' - 26 };
                    out.push(char::from(base + d as u8));
                    if q < t {
                        break;
                    }
                    q = (q - t) / (36 - t);
                    k += 36;
                }
                let mut x = if done == basic {
                    delta / 700
                } else {
                    delta / 2
                };
                x += x / (done + 1);
                let mut k = 0;
                while x > 455 {
                    x /= 35;
                    k += 36;
                }
                bias = k + 36 * x / (x + 38);
                delta = 0;
                done += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    Some(out)
}

/// 막을 수 있는 이름인가: 최상위·공용 끝 이름(`kr`, `co.kr`)과 지켜야 할 이름(과 그 위)은 아니다
fn blockable(name: &str) -> bool {
    let labels: Vec<&str> = name.split('.').collect();
    let last = labels[labels.len() - 1];
    labels.len() >= 2
        && !last.bytes().all(|c| c.is_ascii_digit())
        && !is_suffix(name)
        && !KEEP.contains(name)
        && !parents(name).any(|p| OWNED.contains(p))
        // S3 의 공용 창구(`s3.<지역>.amazonaws.com/<버킷>/…`)
        && !(name.ends_with(".amazonaws.com")
            && (labels[0] == "s3" || labels[0].starts_with("s3-")))
}

pub fn parse_names(kind: Kind, bytes: &[u8]) -> ParsedNames {
    let text = String::from_utf8_lossy(bytes);
    let mut names = Vec::new();
    let mut out = ParsedNames::default();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', '!', '[']) {
            continue;
        }
        let host = match kind {
            Kind::Urls => host_of(line),
            Kind::Names => name_of(line),
        };
        match host.map_or(Host::Bad, |h| judge(kind, h)) {
            Host::Bad => out.bad += 1,
            Host::Ip(ip) => out.ips.push(ip),
            Host::Skip => out.skipped += 1,
            Host::Name(n) => names.push(n),
        }
    }
    out.set = DomainSet::new(names);
    out
}

/// 목록에 적힌 자리 하나를 어떻게 다룰 것인가
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    Name(String),
    Ip(std::net::Ipv4Addr),
    /// 여럿이 쓰는 자리·지켜야 할 이름이라 막지 않는다
    Skip,
    Bad,
}

fn judge(kind: Kind, host: &str) -> Host {
    // IPv6 주소로 적은 URL. 아주 드물어 세기만 한다
    if host.starts_with('[') {
        return Host::Skip;
    }
    match norm_name(host) {
        None => Host::Bad,
        // URL 의 자리에 점 없는 낱말이 있으면 다른 칸을 읽은 것이다
        Some(n) if kind == Kind::Urls && !n.contains('.') => Host::Bad,
        Some(n) => match n.parse() {
            Ok(ip) => Host::Ip(ip),
            Err(_) if !blockable(&n) || MANY.contains(n.as_str()) => Host::Skip,
            Err(_) => Host::Name(n),
        },
    }
}

/// URL 하나가 가리키는 자리
pub fn url_host(url: &str) -> Host {
    host_of(url.trim()).map_or(Host::Bad, |h| judge(Kind::Urls, h))
}

fn name_of(line: &str) -> Option<&str> {
    let line = line.split('#').next()?.trim();
    let line = line
        .strip_prefix("||")
        .map_or(line, |l| l.trim_end_matches('^'));
    let mut w = line.split_whitespace();
    let first = w.next()?;
    let name = match w.next() {
        // hosts 꼴
        Some(n) if first.parse::<std::net::IpAddr>().is_ok() => n,
        Some(_) => return None,
        None => first,
    };
    Some(name.strip_prefix("*.").unwrap_or(name))
}

fn host_of(line: &str) -> Option<&str> {
    let rest = line.split_once("://").map_or(line, |x| x.1);
    let auth = rest.split(['/', '?', '#', '\\']).next()?;
    // 사용자 이름 뒤의 것이 진짜 자리다: http://naver.com@나쁜곳/
    let host = auth.rsplit('@').next()?;
    let host = host.split_once(':').map_or(host, |x| x.0).trim();
    Some(host)
}

/// DNS 질의 하나에서 읽은 것
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    /// 질문 구역이 끝나는 자리
    pub end: usize,
}

const A: u16 = 1;
const AAAA: u16 = 28;
/// 막은 답을 기억하는 시간(초). 풀면 이 안에 다시 열린다
const TTL: u32 = 30;

/// 표준 질의(질문 하나)만 읽는다. 그 밖의 것은 None — 거르지 않고 그대로 넘긴다
pub fn question(msg: &[u8]) -> Option<Question> {
    let h = msg.get(..12)?;
    // QR = 0, OPCODE = 0, QDCOUNT = 1
    if h[2] & 0xF8 != 0 || h[4..6] != [0, 1] {
        return None;
    }
    let mut name = String::new();
    let mut i = 12;
    loop {
        let n = *msg.get(i)? as usize;
        i += 1;
        if n == 0 {
            break;
        }
        // 질문의 이름에는 줄임 표시(0xC0)를 쓰지 않는다
        if n > 63 || name.len() + n > 254 {
            return None;
        }
        let l = msg.get(i..i + n)?;
        // 라벨 안의 점은 이름을 다르게 읽게 한다
        if l.contains(&b'.') || !l.is_ascii() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(l.iter().map(|c| c.to_ascii_lowercase() as char));
        i += n;
    }
    let t = msg.get(i..i + 4)?;
    if t[2..] != [0, 1] {
        return None;
    }
    Some(Question {
        name,
        qtype: u16::from_be_bytes([t[0], t[1]]),
        end: i + 4,
    })
}

fn reply(msg: &[u8], q: &Question, rcode: u8) -> Vec<u8> {
    let mut r = msg[..q.end].to_vec();
    r[2] = 0x80 | (msg[2] & 0x01); // QR, RD 는 그대로
    r[3] = 0x80 | rcode; // RA
    r[6..12].fill(0); // 답·권한·덧붙임 없음
    r
}

/// 막은 이름의 답: A 는 0.0.0.0, AAAA 는 `::`, 나머지 종류는 "그런 기록 없음"
pub fn blocked_reply(msg: &[u8], q: &Question) -> Vec<u8> {
    let mut r = reply(msg, q, 0);
    let data: &[u8] = match q.qtype {
        A => &[0; 4],
        AAAA => &[0; 16],
        _ => return r,
    };
    r[7] = 1;
    r.extend([0xC0, 12]);
    r.extend(q.qtype.to_be_bytes());
    r.extend([0, 1]);
    r.extend(TTL.to_be_bytes());
    r.extend((data.len() as u16).to_be_bytes());
    r.extend(data);
    r
}

/// 원래 DNS 서버가 답하지 않을 때의 답(SERVFAIL)
pub fn failed_reply(msg: &[u8], q: &Question) -> Vec<u8> {
    reply(msg, q, 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(k: Kind, s: &str) -> Vec<String> {
        parse_names(k, s.as_bytes())
            .set
            .iter()
            .map(String::from)
            .collect()
    }
    fn query(name: &str, t: u16) -> Vec<u8> {
        let mut m = vec![0xAB, 0xCD, 1, 0x20, 0, 1, 0, 0, 0, 0, 0, 1];
        for l in name.split('.') {
            m.push(l.len() as u8);
            m.extend(l.as_bytes());
        }
        m.push(0);
        m.extend(t.to_be_bytes());
        m.extend([0, 1]);
        // EDNS OPT
        m.extend([0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);
        m
    }

    #[test]
    fn reads_every_list_shape() {
        let s = "\u{feff}# 설명\n! 설명\nBad.Example.\n0.0.0.0 hosts.example # 뒤 설명\n||adg.example^\n*.wild.example\n두 칸 이름\n\n";
        assert_eq!(
            names(Kind::Names, s),
            [
                "adg.example",
                "bad.example",
                "hosts.example",
                "wild.example"
            ]
        );
        assert_eq!(parse_names(Kind::Names, s.as_bytes()).bad, 1);
    }

    #[test]
    fn url_list_takes_the_real_host() {
        let s = "http://phish.example/a?b=http://naver.com\nhttps://naver.com@evil.example:8080/x\nevil2.example/path\nhttp://1.2.3.4/a\nhttps://docs.google.com/forms/x\nhttps://bit.ly/abc\nhttp://a.example\\@naver.com/\n";
        let p = parse_names(Kind::Urls, s.as_bytes());
        assert_eq!(
            p.set.iter().collect::<Vec<_>>(),
            [
                "a.example",
                "evil.example",
                "evil2.example",
                "phish.example"
            ]
        );
        assert_eq!((p.skipped, p.ips.len(), p.bad), (2, 1, 0));
    }

    /// 목록 하나가 뚫려도 나라 끝 이름·Windows 갱신이 통째로 막히지 않는다
    #[test]
    fn wide_and_vital_names_are_never_blocked() {
        let s = "com\nkr\nco.kr\ngo.kr\ncom.br\nmicrosoft.com\nnaver.com\nx.com\n";
        assert!(names(Kind::Names, s).is_empty());
        // 아래 이름과 비슷한 이름은 막는다
        let s = "evil.tistory.com\nnaver.com.evil.kr\nnotnaver.com\nco.example.kr\n";
        assert_eq!(names(Kind::Names, s).len(), 4);
    }

    #[test]
    fn a_listed_name_blocks_itself_and_below_only() {
        let s = DomainSet::new(vec![
            "evil.example".into(),
            "a.b.test".into(),
            "zz.test".into(),
        ]);
        assert_eq!(s.find("evil.example"), Some("evil.example"));
        assert_eq!(s.find("www.login.evil.example"), Some("evil.example"));
        for n in [
            "notevil.example",
            "example",
            "b.test",
            "evil.example.com",
            "",
        ] {
            assert_eq!(s.find(n), None, "{n}");
        }
        assert!(DomainSet::default().find("a.b").is_none());
    }

    #[test]
    fn blocked_answers_are_well_formed() {
        for (t, len) in [(1u16, 4usize), (28, 16)] {
            let m = query("Www.Evil.example", t);
            let q = question(&m).unwrap();
            assert_eq!((q.name.as_str(), q.qtype), ("www.evil.example", t));
            let r = blocked_reply(&m, &q);
            assert_eq!(r[..2], m[..2]);
            assert_eq!(r[2..12], [0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            // 질문의 대소문자까지 그대로 돌려준다(0x20 검사)
            assert_eq!(r[12..q.end], m[12..q.end]);
            assert_eq!(r.len(), q.end + 12 + len);
            assert!(r[r.len() - len..].iter().all(|b| *b == 0));
        }
        // HTTPS(65) 기록: 답 없음
        let m = query("evil.example", 65);
        let q = question(&m).unwrap();
        assert_eq!(blocked_reply(&m, &q)[6..8], [0, 0]);
        assert_eq!(failed_reply(&m, &q)[3] & 0xF, 2);
    }

    /// 망가진 질의에도 멈추지 않는다
    #[test]
    fn broken_queries_are_not_read() {
        let m = query("evil.example", 1);
        let end = question(&m).unwrap().end;
        for i in 0..end {
            assert!(question(&m[..i]).is_none(), "{i}");
        }
        let change = |i: usize, v: u8| {
            let mut x = m.clone();
            x[i] = v;
            question(&x)
        };
        assert!(change(2, 0x81).is_none(), "답");
        assert!(change(5, 2).is_none(), "질문 둘");
        assert!(change(12, 0xC0).is_none(), "줄임 표시");
        assert!(change(14, b'.').is_none(), "라벨 안의 점");
    }

    #[test]
    fn hangul_names_become_punycode() {
        for a in ["한국", "검찰청.kr", "bücher.example", "삼성.한국"] {
            let p = norm_name(a).unwrap();
            assert!(p.is_ascii() && p.contains("xn--"), "{p}");
        }
        assert_eq!(norm_name("한국").as_deref(), Some("xn--3e0b707e"));
        assert_eq!(
            norm_name("Bücher.example").as_deref(),
            Some("xn--bcher-kva.example")
        );
        assert_eq!(norm_name("04이통사(kt)"), None);
    }

    /// 여러 사람이 나눠 쓰는 끝 이름은 통째로 막지 않고, 그 아래 이름은 막는다
    #[test]
    fn public_suffixes_are_not_blocked_whole() {
        for n in [
            "co.kr",
            "github.io",
            "pages.dev",
            "5g.in",
            "foo.ck",
            "xn--3e0b707e",
            "buly.kr",
            "sites.google.com",
        ] {
            let p = parse_names(Kind::Names, n.as_bytes());
            assert_eq!((p.set.len(), p.skipped), (0, 1), "{n}");
        }
        for n in [
            "evil.co.kr",
            "evil.github.io",
            "evil.5g.in",
            "www.ck",
            "a.foo.ck",
        ] {
            assert_eq!(parse_names(Kind::Names, n.as_bytes()).set.len(), 1, "{n}");
        }
    }

    #[test]
    fn releasing_one_name_frees_only_it() {
        let set = DomainSet::new(vec!["a.com".into(), "x.a.com".into(), "b.com".into()]);
        let mut f = NameFilter {
            sets: vec![("t", std::sync::Arc::new(set))],
            free: ["www.a.com".to_string()].into(),
        };
        assert_eq!(f.hit("www.a.com"), None);
        assert_eq!(f.hit("m.a.com"), Some("a.com"));
        f.free = ["a.com".to_string()].into();
        assert_eq!(f.hit("m.a.com"), None);
        assert_eq!(f.hit("y.x.a.com"), Some("x.a.com"));
        assert_eq!(f.hit("b.com"), Some("b.com"));
        assert_eq!(f.count(), 3);
    }

    /// 큰 사이트의 `www.`·로그인·내려받기 이름까지 지키고, 남이 만든 아래 이름은 막는다
    #[test]
    fn big_sites_stay_reachable_below_their_name_too() {
        for h in [
            "www.google.com",
            "drive.usercontent.google.com",
            "www.youtube.com",
            "m.facebook.com",
            "www.naver.com",
            "accounts.kakao.com",
            "login.microsoftonline.com",
            "www.paypal.com",
            "release-assets.githubusercontent.com",
            "codeload.github.com",
            "cdn.discordapp.com",
            "s3.us-east-1.amazonaws.com",
            // 우리 목록 서버와 그 위 이름
            "abuse.ch",
            "spamhaus.org",
            "phishtank.com",
            "cert.pl",
            "jotform.com",
            "hole.cert.pl",
            "phish.co.za",
            "data.phishtank.com",
            "urlhaus-api.abuse.ch",
            "cdn.jsdelivr.net",
            "www.msftconnecttest.com",
            "ocsp.digicert.com",
            "aadcdn.msauth.net",
            "login.windows.net",
            "r3---sn-x.googlevideo.com",
            "youtu.be",
            "zoom.us",
            "www.citibank.co.kr",
            "www.gov.uk",
            "s3-ap-northeast-2.amazonaws.com",
            "www.nhis.or.kr",
            "www.efine.go.kr",
            "www.kbstar.com",
            "www.irs.gov",
            "azurewebsites.net",
            "blob.core.windows.net",
            "cutt.ly",
        ] {
            assert_eq!(url_host(&format!("https://{h}/x")), Host::Skip, "{h}");
        }
        for h in [
            "evil.web.app",
            "evil.azurewebsites.net",
            "evil.blob.core.windows.net",
            "evil.s3.amazonaws.com",
            "www-google.com",
            "nhis.or.kr.evil.com",
            "nhis-or.kr",
            "google.com.evil.example",
        ] {
            assert_eq!(url_host(&format!("https://{h}/x")), Host::Name(h.into()));
        }
        assert_eq!(url_host("yes"), Host::Bad);
    }

    /// 백만 개에서도 질의 하나가 화면·접속을 늦추지 않는다
    #[test]
    fn a_million_names_are_fast_and_small() {
        let s = DomainSet::new(
            (0..1_000_000)
                .map(|i| format!("h{i}.evil{}.example", i % 997))
                .collect(),
        );
        assert!(s.text.len() + s.ends.len() * 4 < 40 << 20);
        let t = std::time::Instant::now();
        for i in 0..10_000 {
            assert!(s
                .find(&format!("www.h{i}.evil{}.example", i % 997))
                .is_some());
            assert!(s.find(&format!("www.ok{i}.example")).is_none());
        }
        assert!(t.elapsed().as_millis() < 2000);
    }
}
