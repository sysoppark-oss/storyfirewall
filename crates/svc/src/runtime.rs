//! 엔진 스레드와 명령 큐

use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use api::rpc::Id;
use api::{Method, Response};
use dsl::expand::Resolver;
use engine::backend::{GraphQuery, WfpBackend};
use engine::{Clock, Engine};
use graph::ingest::Ingester;
use graph::store::Store;
use graph::Event;
use judge::Baseline;

use crate::dispatch::{dispatch, Caller};

/// 엔진이 지금 처리 중인 명령을 시작한 시각(프로세스 시작 기준 ms + 1, 0 = 쉬는 중). hello 가 엔진 밖에서 읽는다(27차 Gemini Q1)
static ENGINE_BUSY_SINCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static PROC_T0: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
fn mono_ms() -> u64 {
    PROC_T0
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
        + 1
}
/// 엔진이 한 명령을 지금 몇 ms 째 처리 중인가(쉬는 중이면 0)
/// 48차 Q1: 엔진 대기열에 들어가 아직 엔진이 꺼내지 않은 화면 요청 수. 넘치면 조회는 줄에 세우지 않고 바로 busy
pub static QUEUED_RPCS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// 0 아래로 내려가지 않게(넘침으로 큰 수가 되면 모든 조회가 막힌다)
pub fn queued_rpcs_dec() {
    dec_saturating(&QUEUED_RPCS);
}

/// 0 에서 멈추는 내리기. fetch_update 는 새 Rust 에서 이름이 바뀌어(try_update) 경고가 나므로 직접 돈다
pub fn dec_saturating(n: &std::sync::atomic::AtomicUsize) {
    use std::sync::atomic::Ordering::SeqCst;
    let mut cur = n.load(SeqCst);
    while cur > 0 {
        match n.compare_exchange_weak(cur, cur - 1, SeqCst, SeqCst) {
            Ok(_) => return,
            Err(now) => cur = now,
        }
    }
}

pub fn engine_busy_ms() -> u64 {
    let s = ENGINE_BUSY_SINCE.load(std::sync::atomic::Ordering::SeqCst);
    if s == 0 {
        0
    } else {
        mono_ms().saturating_sub(s)
    }
}

/// 서버 판(hello 를 엔진 밖에서 답하려고 한 번 정해 둔다)
pub static SERVER_VERSION: std::sync::RwLock<String> = std::sync::RwLock::new(String::new());

/// 실시간 3(사용자 "실시간으로 문제를 찾아야 바로 해결가능함" 2026-11-07): 주기 판정 간격(초). 노트북 실측 증분 판정 평균 360ms·최대 471ms(diag-25)
pub const JUDGE_EVERY_SECS: u64 = 15;

/// diag-222(2026-11-19): 그래프가 1 GB 를 넘자 주기 판정이 평균 14초 걸려 15초 간격과 거의 같아졌다 — 엔진이 쉬지 못해
/// 화면 조회(정책·수집 상태·이야기 목록)가 5초 대기 끝에 계속 포기됐다(16분에 221건). 그래서 판정 사이에 판정 시간의
/// JUDGE_IDLE_FACTOR 배만큼은 쉬게 한다: 판정이 빠르면 15초 그대로, 느리면 간격이 늘어난다(엔진이 판정에 쓰는 몫 ≤ 1/(1+배수)).
pub const JUDGE_IDLE_FACTOR: u32 = 2;
/// 판정 간격의 상한(아무리 느려도 이만큼마다는 판정한다)
pub const JUDGE_MAX_GAP_SECS: u64 = 180;

/// 직전 판정이 `last` 걸렸을 때, 그 판정이 끝난 뒤 다음 판정까지 둘 최소 간격
pub fn judge_min_gap(last: Duration) -> Duration {
    let every = Duration::from_secs(JUDGE_EVERY_SECS);
    let idle = last.saturating_mul(JUDGE_IDLE_FACTOR);
    // 타이머가 JUDGE_EVERY 마다 보내므로 "끝난 뒤"로 재는 간격은 그보다 조금 짧아도 된다 — 빠른 판정은 막지 않는다
    if idle < every.saturating_sub(last) {
        return Duration::ZERO;
    }
    idle.min(Duration::from_secs(JUDGE_MAX_GAP_SECS))
}

/// 엔진 스레드에 보내는 명령
pub enum Command {
    /// 개발 서버(svc-dev) 전용: 수집 상태 한 줄(C1)을 시연값으로 — 실제 서비스는 보내지 않는다(수집기 없음)
    DevHealth(serde_json::Value),
    /// 개발 서버(svc-dev) 전용: 목록 조회를 빈 응답(empty)·오류(error)로 (D013 캡처)
    DevForce(String),
    /// 개발 서버(svc-dev) 시연: 살아 있음 표시(FILETIME). 실제 서비스는 수집기가 직접 남긴다(25차 Q1 기록 없는 구간)
    DevHeartbeat(i64),
    /// RPC 요청 (이미 파싱·검증·권한 확인됨)
    Rpc {
        id: Id,
        method: Method,
        params: serde_json::Value,
        caller: Caller,
        reply: Sender<Response>,
        /// 핸들러가 넣은 시각 — 엔진 대기열에서 기다린 시간을 잰다(진단 "처리 시간")
        queued: std::time::Instant,
    },
    /// L061·L066: 미끼 폴더 찾기 스레드(읽기만)가 찾은 폴더. 최근 30일 설치 엑스레이에 그 프로그램의 실제 설치가
    /// 보이면 등록에서 뺀 뒤 판정에 등록한다
    DecoyDirs(Vec<String>),
    /// 수집기 ProcessStart (틈 메우기)
    ProcessStart {
        pid: u32,
        image: String,
        parent_image: String,
    },
    /// 수집 이벤트 배치 (저장 스레드 → 그래프). 테스트·재현용: 엔진이 직접 그래프에 넣는다
    Ingest(Vec<Event>),
    /// 수집 세션이 이미 저장한 배치의 복사본 (A18). 그래프에 다시 넣지 않고 ProcessStart 틈 메우기·종료만 한다
    Batch(Vec<Event>),
    /// 주기 판정(JUDGE_EVERY_SECS 마다)
    Judge,
    /// 기준선 학습 (하루 1회 자동 + 명시 호출)
    Learn,
    Tick,
    Resume,
    TimeChanged,
    /// 알림 구독: 연결의 송신기 등록. kind = "events" | "connections"
    Subscribe {
        conn_id: u64,
        kind: String,
        sink: Sender<String>,
    },
    Unsubscribe {
        conn_id: u64,
    },
    /// 서비스가 남기는 사건 (A26: 파이프 이름 점유자, 데이터 폴더 치움 등). 알림 대기열 경유
    RecordEvent {
        kind: String,
        severity: u8,
        detail: String,
    },
    /// 대상(JSON: 프로세스 {pid, create_ft, image} 등)을 가리키는 사건 (A29)
    RecordEventRef {
        kind: String,
        severity: u8,
        detail: String,
        target: String,
    },
    /// 10판 5-9 (3): Defender 운영 로그에서 읽은 CFA 기록(읽기 스레드가 보낸다). 책갈피로 새 것만 서비스 사건이 된다
    DefenderEvents(Vec<crate::defender::DefEvent>),
    /// 차단 목록 받기 스레드: 지금 받을 목록을 묻는다(꺼져 있으면 빈 목록)
    ThreatDue(Sender<Vec<crate::threat::Job>>),
    /// 차단 목록 받기 결과
    ThreatFetched {
        id: &'static str,
        got: ::threat::store::Fetched,
        /// 키를 쓰는 목록이면 받기 시작할 때의 키 번호
        key_seq: Option<u64>,
        /// 이어서 올 목록이 있다
        more: bool,
    },
    Shutdown,
}

/// 엔진 스레드가 들고 있는 상태
pub struct World<'a> {
    pub engine: Engine<'a>,
    pub graph: Store,
    pub baseline: Baseline,
    pub server_version: String,
    pub settings: HashMap<String, serde_json::Value>,
    pub subs: HashMap<u64, (String, Sender<String>)>,
    pub last_judge_ts: i64,
    /// 기준선 학습 마지막 시각 (unix 초). 하루 1회
    pub last_learn_wall: i64,
    /// 알림 보낸 사건 (뿌리 → 마지막 장). 장이 올라갈 때만 다시 알린다
    pub notified: HashMap<i64, i64>,
    /// 파괴 행위 자동 대응을 판정한 사건(뿌리) — 한 사건은 한 번만(개편안 2판 4-2)
    pub auto_seen: std::collections::HashSet<i64>,
    /// OS 부품: 리스닝 포트, 프로세스 종료 (NoHost 면 사건만 남긴다)
    pub host: Box<dyn Host>,
    /// 승인 대기 중인 맡긴 변경 (A23)
    pub changes: crate::change::ChangeBook,
    /// 시스템 시각 변경을 받은 때(unix 초, 최근 것 32개) — 수집 상태 한 줄(C1)
    pub clock_changes: Vec<i64>,
    /// "오늘 처음"(A2) 판정용: 하루 전까지 30일 안에 본 ASN·국가 코드. (계산한 unix 초, ASN, 국가) — 10분마다 다시 센다
    /// svc-dev 시연값(C1). 실제 서비스에서는 늘 None
    pub dev_health: Option<serde_json::Value>,
    /// 개발 서버(svc-dev --force empty|error) 전용: D013 목록 상태 캡처용으로 목록 조회를 빈 응답·오류로
    pub dev_force: Option<String>,
    /// 지금 열린 연결의 "열린 지"(UI 명세 4판 3-4): 연결 열쇠 → (이 서비스가 처음 본 시각 unix 초, 처음 볼 때 이미 열려 있었는가).
    /// connections.open 조회 때만 고친다(메모리만, DB 를 읽거나 쓰지 않는다). 닫힌 연결은 다음 조회에서 지운다
    pub open_seen: HashMap<String, (i64, bool)>,
    /// 위 표를 한 번이라도 채웠는가 — 첫 조회에서 본 연결은 "언제 열렸는지 모름(그때 이미 열려 있었음)"으로 표시한다
    pub open_seen_init: bool,
    /// 엔진에서 직접 처리할 때의 읽기 캐시(오늘 한 일·"오늘 처음"). 작업자가 있으면 작업자 쪽 캐시를 쓴다
    pub read: crate::reads::ReadState,
    /// 읽기 캐시 세대 — 올리면 작업자도 오늘 한 일 캐시를 버린다
    pub read_gen: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// 구조 개선 C: 읽기 작업자(story.today·connections.list). None 이면 엔진이 직접
    pub reader: Option<Sender<crate::reads::ReadJob>>,
    /// 50차 1단계: 연결 스레드용 문 — 엔진은 시각을 맞추고, 작업자가 죽거나 강제 모드면 닫는다
    pub read_gate: crate::reads::Gate,
    /// L030: 판정 결과 캐시 (계산 시각 wall, since_ts, 사건들)
    pub judge_cache: Option<(i64, i64, std::sync::Arc<Vec<judge::Story>>)>,
    /// 구조 개선 B: 주기 판정(1분, 보관 기간 전체)의 결과. 조회(story.events 기본·process.detail)는 이것만 읽는다.
    /// None 이면(시작 직후·변경 요청 뒤) 조회가 쓰지 않는 판정(judge::assess)으로 한 번 채운다
    pub judged: Option<(i64, std::sync::Arc<Vec<judge::Story>>)>,
    /// diag-188: 판정 결과를 버릴 때(보관 정리·관찰 기록·변경 뒤) 지우지 않고 여기 남긴다. 조회는 새 판정이 나올 때까지 이것을 쓴다 —
    /// 전에는 다음 조회가 조회 안에서 판정 전체를 다시 계산해(재시작 직후 디스크 캐시가 빔) 16초 동안 엔진을 잡았다
    pub judged_prev: Option<(i64, std::sync::Arc<Vec<judge::Story>>)>,
    /// 마지막 보관 정리 시각(엔진 wall). 0 = 아직(시작 뒤 첫 주기 판정 다음에 돈다)
    pub last_retention_wall: i64,
    /// 실시간 3: 판정은 15초마다, 설치 목록 미리 계산은 그대로 1분마다(마지막 계산 벽시각)
    pub last_install_wall: i64,
    /// 진단 "처리 시간"
    pub timings: Timings,
    /// story.events 문장 캐시: (뿌리, 화법, 사건 내용 해시) → (만든 시각 wall, 문장).
    /// L052: 판정 결과 세대로 열쇠를 삼으면 이야기 화면의 30초 판정 캐시가 바뀔 때마다 모든 문장을 다시 만들었다(노트북 평균 2.5초).
    /// 사건 내용(선·점수·이유)이 같으면 같은 문장이다 — 내용으로 열쇠를 삼고, 실행 횟수처럼 사건 밖에서 변하는 숫자를 위해 10분이 지나면 다시 만든다
    /// 50차 2단계: 조회 작업자도 읽는다(Arc<Mutex>) — 넣고 꺼낼 때만 잠그고, 문장을 만드는 동안은 쥐지 않는다
    pub narr_cache: crate::events::NarrCache,
    /// diag-184: 큰 사건(선 수천~수만)의 문장은 별도 스레드(읽기 전용 연결)에서 만들고 결과만 받는다. Some = 만드는 중
    pub narr_job:
        Option<std::sync::mpsc::Receiver<Vec<((i64, String, u64), story::events::Narrative)>>>,
    /// judged·judge_cache 를 새로 넣을 때마다 오르는 세대(결과마다 따로 기억 — judged_gen·judge_cache_gen)
    pub judge_gen: u64,
    /// judged 를 넣을 때의 세대
    pub judged_gen: u64,
    /// judge_cache 를 넣을 때의 세대
    pub judge_cache_gen: u64,
    /// 첫 실행 관찰실(17판 23-2 ①): 서명·출신 확인을 기다리는 프로세스 (프로세스 키 `pid@생성 시각`, 넣은 엔진 벽시각)
    pub first_run_pending: Vec<(String, i64)>,
    /// L066: 실제 설치가 보여 판정 등록에서 뺀 미끼 폴더
    pub decoys_retired: Vec<String>,
    /// L070: 지난번 찾기에서 찾은 미끼 폴더(사라짐 비교용). None = 아직 한 번도 안 찾음
    pub decoys_seen: Option<Vec<String>>,
    /// L069: 설치 목록 미리 계산(주기 판정 뒤). installs.list 는 이것만 읽는다
    pub install_cache: graph::install::InstallCache,
    /// 원격 제어 사기 경보(14판 20-4): 원격 도구 프로세스와 세션 모양 추적
    pub remote: crate::remote_watch::RemoteWatch,
    /// AI 에이전트 감시(14판 20-5) 미리 계산: (계산한 엔진 벽시각, 최근 7일 목록). agents.list 는 이것만 읽는다
    pub agent_cache: Option<(i64, Vec<graph::agent::AgentRun>)>,
    /// diag-164: AI 도구 목록 계산(7일)이 엔진 스레드를 10초씩 잡아 화면 요청이 대기열에서 17초까지 기다렸다 →
    /// 읽기 전용 연결을 연 별도 스레드에서 계산하고 결과만 받는다. Some = 계산 중
    pub agent_job:
        Option<std::sync::mpsc::Receiver<(i64, Result<Vec<graph::agent::AgentRun>, String>)>>,
    /// 판정 뒤 덜 급한 정리(문장 미리 만들기·설치 목록·AI 도구·인터페이스·보관 정리)를 미뤄 둔 시각.
    /// diag-164·화면 검수(2026-11-11): 판정 명령 하나 안에서 모두 하느라 화면 요청이 대기열에서 최대 17초 기다렸다 →
    /// 대기 중인 명령(화면 요청 포함)을 먼저 처리하고 비었을 때 한다(최대 HK_MAX_DEFER 까지만 미룸)
    pub housekeeping_due: Option<std::time::Instant>,
    /// 직전 주기 판정이 끝난 때와 걸린 시간(판정 간격 늘리기, judge_min_gap)
    pub last_judge: Option<(std::time::Instant, Duration)>,
    /// 엔진 밖에서 만드는 중인 정기 전체 다시(prebuild_step)
    pub prebuild: Option<PrebuildJob>,
    /// 미리 만들기가 실패·시간 초과했으면 이 시각까지는 엔진이 직접 전체를 읽는다(PREBUILD_RETRY_AFTER 뒤 다시 시도).
    /// 55차 Q1: 한 번 실패로 서비스가 꺼질 때까지 끄면, 디스크를 바쁘게 해 180초를 넘기는 것만으로 "엔진이 12~15초 막힘"을 되살릴 수 있다
    pub prebuild_off_until: Option<std::time::Instant>,
    /// 메모리 내역 진단을 몇 번째 판정에 잴지 세는 수
    pub mem_probe_n: u32,
    /// 판정 결과가 바뀌어 문장을 미리 만들어야 함
    pub warm_due: bool,
    /// 37차 Q2: 지난번 본 (별칭, LUID) 짝. 바뀌면 인터페이스 조건 규칙을 지금 LUID 로 다시 건다. None = 아직 못 봄
    pub if_seen: Option<Vec<(String, u64)>>,
    /// 개편안 2판 1-2②: 우리 WFP 필터 id 집합 — 차단 집계 스레드와 공유, 주기 판정마다 갱신
    pub our_filters: crate::blocked::OurFilters,
    /// 차단 기록(최근 N건, 모든 공급자) — 차단 집계 스레드가 채우고 blocked.recent 가 읽는다
    pub blocked_recent: crate::blocked::Recent,
    /// 갈래 C: 증분 주기 판정기(메모리 뷰·사슬 캐시). 결과는 전체 판정과 같다(judge 시험).
    /// 30번에 한 번·보관 정리 뒤·기준선 학습 뒤·"정상" 피드백 뒤·오류 뒤에는 전체를 다시 읽는다.
    /// SF_JUDGE_INCREMENTAL=0 이면 매번 전체(현장에서 되돌리기용)
    pub judge_inc: judge::Incremental,
    /// 차단 목록(피드)과 푼 항목
    pub threat: ::threat::Book,
    /// 저장 파일을 못 열었으면 까닭 — 필터를 건드리지 않고 화면에 알린다
    pub threat_broken: Option<String>,
    /// 걸린 차단 목록 필터를 다시 견줄 때(엔진 벽시각)
    pub threat_check_at: i64,
    /// 받은 새 주소를 모아 두었다가 걸 때(엔진 벽시각)
    pub threat_apply_at: Option<i64>,
    /// 마지막 필터 적용이 실패했으면 까닭
    pub threat_err: Option<String>,
    pub threat_path: Option<std::path::PathBuf>,
    /// 목록을 받는 데 쓰는 개인 키
    pub threat_keys: crate::threat_key::Keys,
    pub names: std::sync::Arc<crate::dns_gate::Gate>,
    /// 실제로 걸린 필터가 막는 주소([나감, 들어옴])와, 실제로 걸려 있는 주소 필터 수(WFP 에서 셈, 프로그램 몫은 뺌)
    pub threat_applied: [::threat::IpSet; 2],
    /// 걸려 있는데 내용을 모르는 주소 필터가 있다
    pub threat_unknown: bool,
    /// 막던 주소를 몰라 주소 필터를 그대로 두고 목록을 기다리는 중이면 그 까닭
    pub threat_hold: Option<String>,
    pub threat_live: usize,
    /// 정책 DB 에 적어 둔 사본의 지문(같으면 다시 쓰지 않는다)
    pub threat_saved: [Vec<u8>; 2],
    /// 지금 막는 서명 없는 프로그램(비교용 경로), 막지 못한 까닭, 상한을 넘어 막지 못한 것
    pub threat_apps: std::collections::HashSet<String>,
    pub threat_app_err: Option<String>,
    pub threat_app_over: std::collections::HashSet<String>,
    /// 네트워크 폴더 등 드라이브 경로가 아니라서 막지 못한 서명 없는 프로그램(이번 실행 동안 본 것)
    pub threat_app_elsewhere: std::collections::HashSet<String>,
    /// 파일이 지워진 프로그램(꺼져 있을 때의 미리보기 수에서 뺀다)
    pub threat_app_gone: std::collections::HashSet<String>,
    /// 필터 이름 → 내용. WFP 에서 읽은 이름으로 막는 주소를 안다
    pub threat_known: std::collections::HashMap<String, policy::spec::BlockSpec>,
    /// 상태 사본(정책 DB)을 못 적었으면 까닭
    pub threat_unsaved: Option<String>,
}

pub struct Runtime {
    pub tx: Sender<Command>,
    handle: Option<JoinHandle<()>>,
    /// 차단 집계 스레드가 참조하는 우리 필터 집합(엔진 스레드가 채움)
    pub our_filters: crate::blocked::OurFilters,
    /// 차단 기록(집계 스레드가 채우고 엔진 스레드의 blocked.recent 가 읽음)
    pub blocked_recent: crate::blocked::Recent,
    /// 50차 1단계: 연결 스레드가 읽기 작업자에게 조회를 직접 넘기는 문(handler::serve_direct 에 준다)
    pub reads: crate::reads::Gate,
    /// 도메인 차단: 엔진이 목록과 켜짐을 넣고, 서비스의 DNS 스레드가 본다
    pub names: std::sync::Arc<crate::dns_gate::Gate>,
}

pub use crate::host::{Host, NoHost};

/// 엔진 스레드가 쓸 OS 의존 부품을 만드는 공장. 스레드 안에서 호출되므로 `Send` 만 필요.
pub trait Parts: Send + 'static {
    fn build(
        self: Box<Self>,
    ) -> (
        Box<dyn WfpBackend>,
        Box<dyn GraphQuery>,
        Box<dyn Clock>,
        Box<dyn Resolver>,
        rusqlite::Connection,
        Store,
        Vec<String>,
    );
    /// 차단 목록 DB 파일. None 이면 메모리(시험)
    fn threat_db(&self) -> Option<std::path::PathBuf> {
        None
    }
    /// 차단 목록 필터를 한 번에 몇 개까지 새로 걸 것인가(처음 값). 시험은 한 번에 모두
    fn threat_step(&self) -> usize {
        usize::MAX
    }
}

impl Runtime {
    /// 엔진 스레드를 띄운다. `parts` 가 백엔드·시계·DB 를 스레드 안에서 만든다.
    pub fn start(parts: Box<dyn Parts>, server_version: &str) -> Runtime {
        Self::start_with(parts, server_version, None)
    }

    /// OS 부품(리스닝 포트·종료)을 붙여 띄운다 (서비스). None 이면 NoHost.
    pub fn start_with(
        parts: Box<dyn Parts>,
        server_version: &str,
        host: Option<Box<dyn Host>>,
    ) -> Runtime {
        let our_filters: crate::blocked::OurFilters = Default::default();
        let our_filters_thread = our_filters.clone();
        let blocked_recent: crate::blocked::Recent = Default::default();
        let blocked_recent_thread = blocked_recent.clone();
        let host: Box<dyn Host> = host.unwrap_or_else(|| Box::new(NoHost));
        let gate = crate::reads::Gate::default();
        let gate_thread = gate.clone();
        let names = std::sync::Arc::new(crate::dns_gate::Gate::default());
        let names_thread = names.clone();
        let (tx, rx) = mpsc::channel::<Command>();
        let ver = server_version.to_string();
        if let Ok(mut g) = SERVER_VERSION.write() {
            *g = ver.clone();
        }
        let handle = std::thread::Builder::new()
            .name("engine".into())
            .spawn(move || {
                let threat_db = parts.threat_db();
                let threat_step = parts.threat_step();
                let (mut backend, graph_q, clock, resolver, conn, graph, protected) = parts.build();
                let protected_refs: Vec<&str> = protected.iter().map(|s| s.as_str()).collect();
                let mut engine = Engine::new(
                    conn,
                    backend.as_mut(),
                    graph_q.as_ref(),
                    clock.as_ref(),
                    resolver.as_ref(),
                    &protected_refs,
                )
                .expect("engine");
                engine.threat_step = threat_step;
                // graph·judge 는 FILETIME(100ns, 1601 기준), engine·api 는 unix 초. 경계는 여기 한 곳에서만 바꾼다.
                let baseline =
                    Baseline::open(&graph, unix_to_filetime(clock.wall())).expect("baseline");
                let read_gen = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                let db_path = graph.path();
                let last_learn: i64 = graph
                    .get_meta("baseline_learned_at")
                    .ok()
                    .flatten()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                // 27차: 설정(보관 정책 포함)은 그래프 DB meta 에 저장 — 재시작 뒤에도 남는다(전에는 메모리에만)
                let settings: HashMap<String, serde_json::Value> = graph
                    .get_meta("settings")
                    .ok()
                    .flatten()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default();
                let threat_keys =
                    crate::threat_key::Keys::open(threat_db.as_deref().and_then(|p| p.parent()));
                let (threat, threat_broken) =
                    crate::threat::open(threat_db.as_deref(), &mut engine, &threat_keys);
                let mut world = World {
                    engine,
                    graph,
                    baseline,
                    server_version: ver,
                    settings,
                    last_retention_wall: 0,
                    last_install_wall: 0,
                    timings: Timings::default(),
                    narr_cache: gate_thread.narr_cache(),
                    narr_job: None,
                    judge_gen: 0,
                    judged_gen: 0,
                    judge_cache_gen: 0,
                    judge_inc: {
                        // 판정 단계별 페이지 폴트(진단): 판정 크레이트는 플랫폼 코드가 없어 여기서 탐침을 넘긴다
                        judge::set_fault_probe(crate::perfdiag::page_faults);
                        let mut j = judge::Incremental::new();
                        // 실시간 3: 판정 주기 60초 → 15초. 전체 판정은 지금처럼 30분마다(15초 × 120)
                        j.full_every = (30 * 60 / JUDGE_EVERY_SECS) as u32;
                        j.enabled =
                            std::env::var("SF_JUDGE_INCREMENTAL").map_or(true, |v| v != "0");
                        j
                    },
                    subs: HashMap::new(),
                    last_judge_ts: 0,
                    // L047(시작 직후 엔진을 7.4초 잡음): 마지막 학습 시각을 DB 에 남겨, 재시작마다 다시 배우지 않는다(하루 1회 그대로)
                    last_learn_wall: last_learn,
                    notified: HashMap::new(),
                    auto_seen: Default::default(),
                    host,
                    changes: Default::default(),
                    clock_changes: Vec::new(),
                    read: Default::default(),
                    read_gen: read_gen.clone(),
                    reader: {
                        let rd =
                            crate::reads::spawn_counted(&db_path, read_gen.clone(), &gate_thread);
                        if let Some(rd) = &rd {
                            gate_thread.open(rd.clone(), clock.wall());
                            // 50차 Q3: 이야기 목록은 전용 작업자로(못 띄우면 위 작업자가 함께 맡는다)
                            if let Some(st) =
                                crate::reads::spawn_story(&db_path, read_gen, &gate_thread)
                            {
                                gate_thread.open_story(st);
                            }
                        }
                        rd
                    },
                    read_gate: gate_thread,
                    judge_cache: None,
                    judged: None,
                    judged_prev: None,
                    dev_health: None,
                    dev_force: None,
                    open_seen: HashMap::new(),
                    open_seen_init: false,
                    first_run_pending: Vec::new(),
                    decoys_retired: Vec::new(),
                    decoys_seen: None,
                    install_cache: graph::install::InstallCache::default(),
                    remote: Default::default(),
                    agent_cache: None,
                    agent_job: None,
                    housekeeping_due: None,
                    last_judge: None,
                    prebuild: None,
                    prebuild_off_until: None,
                    mem_probe_n: 0,
                    warm_due: false,
                    if_seen: None,
                    our_filters: our_filters_thread.clone(),
                    blocked_recent: blocked_recent_thread.clone(),
                    threat,
                    threat_broken,
                    threat_check_at: 0,
                    threat_apply_at: None,
                    threat_err: None,
                    threat_keys,
                    names: names_thread,
                    threat_path: threat_db,
                    threat_applied: Default::default(),
                    threat_unknown: false,
                    threat_hold: None,
                    threat_live: 0,
                    threat_saved: Default::default(),
                    threat_apps: Default::default(),
                    threat_app_err: None,
                    threat_app_over: Default::default(),
                    threat_app_gone: Default::default(),
                    threat_known: Default::default(),
                    threat_app_elsewhere: Default::default(),
                    threat_unsaved: None,
                };
                crate::first_run::ensure_table(&world.graph);
                crate::triage::ensure_table(&world.graph);
                // 35차 Q2: 보관했던 장부 이름 되살리기(기한 지난 것은 버림)
                if let Some(js) = world.graph.get_meta("ledger_names").ok().flatten() {
                    if let Ok(rows) =
                        serde_json::from_str::<Vec<(String, Vec<(u32, i64)>, i64)>>(&js)
                    {
                        graph::ledger::import_names(rows, unix_to_filetime(world.engine_wall()));
                    }
                }
                // 재시작 대조: 누락 재등록·고아 제거·미확인 롤백
                if let Err(e) = world.engine.reconcile() {
                    eprintln!("engine: 시작 대조가 끝나지 못했습니다: {e}");
                }
                let _ = crate::threat::sync(&mut world);
                run_loop(&mut world, rx, clock.as_ref());
            })
            .expect("spawn engine thread");
        Runtime {
            names,
            tx,
            handle: Some(handle),
            our_filters,
            blocked_recent,
            reads: gate,
        }
    }

    pub fn shutdown(mut self) {
        let _ = self.tx.send(Command::Shutdown);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// unix 초 → Windows FILETIME (100ns, 1601-01-01 기준)
pub fn unix_to_filetime(unix_secs: i64) -> i64 {
    (unix_secs + 11_644_473_600) * 10_000_000
}

/// Windows FILETIME → unix 초
pub fn filetime_to_unix(ft: i64) -> i64 {
    ft / 10_000_000 - 11_644_473_600
}

/// AI 도구 목록을 다시 계산하는 간격(초)
const AGENT_EVERY_SECS: i64 = 300;

fn run_loop(world: &mut World, rx: Receiver<Command>, clock: &dyn Clock) {
    // TIMECHANGE 합치기 중에 받은 다른 명령을 다음 바퀴로 넘기는 자리
    let mut pending: Option<Command> = None;
    loop {
        // 기준선 시계를 엔진 시계에 맞춘다 (judge 는 FILETIME)
        world.baseline.now_ts = unix_to_filetime(clock.wall());
        world.read_gate.set_now(clock.wall());
        // 50차 2단계: 작업자가 문장을 못 만든 사건을 만났으면 다음 정리에서 미리 만들기
        if world.read_gate.take_warm() {
            world.warm_due = true;
            world
                .housekeeping_due
                .get_or_insert_with(std::time::Instant::now);
        }
        // 하루 1회 기준선 학습 (판정 전에)
        if clock.wall() - world.last_learn_wall >= 86_400 {
            let t = std::time::Instant::now();
            ENGINE_BUSY_SINCE.store(mono_ms(), std::sync::atomic::Ordering::SeqCst);
            let _idle = BusyGuard;
            if let Ok(view) = judge::View::load(&world.graph, 0, i64::MAX) {
                let _ = world.baseline.learn(&world.graph, &view);
            }
            world.last_learn_wall = clock.wall();
            let _ = world
                .graph
                .set_meta("baseline_learned_at", &world.last_learn_wall.to_string());
            world
                .timings
                .record("엔진: 하루 1회 기준선 학습", t.elapsed());
        }
        // 별도 스레드가 만든 문장이 끝났으면 받는다(조회가 바로 쓰게)
        crate::dispatch::collect_narr_job(world);
        // 판정 뒤 정리: 대기 중인 명령이 없거나 너무 오래 미뤘으면 지금
        if let Some(since) = world.housekeeping_due {
            if pending.is_none() {
                match rx.try_recv() {
                    Ok(c) => pending = Some(c),
                    Err(mpsc::TryRecvError::Empty) => {}
                    Err(mpsc::TryRecvError::Disconnected) => return,
                }
            }
            if pending.is_none() || since.elapsed() >= HK_MAX_DEFER {
                let t = std::time::Instant::now();
                ENGINE_BUSY_SINCE.store(mono_ms(), std::sync::atomic::Ordering::SeqCst);
                let _idle = BusyGuard;
                run_housekeeping(world);
                world.timings.record("엔진: 판정 뒤 정리", t.elapsed());
            }
        }
        let mut wait = world.engine.next_wakeup().unwrap_or(60).max(1) as u64;
        // 모아 둔 새 주소를 걸 때에 맞춰 깬다(한가하면 60초까지 늦어진다)
        if let Some(t) = world.threat_apply_at {
            // 나눠 거는 중이면 기다리지 않는다: 와 있는 명령(화면 조회)을 먼저 하고, 없으면 바로 다음 몫을 건다
            let least = i64::from(!world.engine.threat_more);
            wait = wait.min((t - world.engine_wall()).clamp(least, 60) as u64);
        }
        let cmd = match pending.take() {
            Some(c) => c,
            None => match rx.recv_timeout(Duration::from_secs(wait)) {
                Ok(c) => c,
                Err(mpsc::RecvTimeoutError::Timeout) => Command::Tick,
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            },
        };
        let label = cmd_label(&cmd);
        let t0 = std::time::Instant::now();
        ENGINE_BUSY_SINCE.store(mono_ms(), std::sync::atomic::Ordering::SeqCst);
        let _idle = BusyGuard;
        match cmd {
            Command::Shutdown => {
                crate::threat::close(world);
                return;
            }
            Command::RecordEvent {
                kind,
                severity,
                detail,
            } => {
                let _ = world.engine.record_event(&kind, severity, detail);
                flush_events(world);
            }
            Command::RecordEventRef {
                kind,
                severity,
                detail,
                target,
            } => {
                let _ = world
                    .engine
                    .record_event_ref(&kind, severity, detail, Some(target));
                flush_events(world);
            }
            Command::DefenderEvents(evs) => defender_events(world, evs),
            Command::ThreatDue(reply) => {
                let jobs = crate::threat::due(world);
                let _ = reply.send(jobs);
                flush_events(world);
            }
            Command::ThreatFetched {
                id,
                got,
                key_seq,
                more,
            } => {
                crate::threat::fetched(world, id, got, key_seq, more);
                flush_events(world);
            }
            Command::Tick => {
                crate::threat::apply_due(world);
                // 35차 Q2: 변경 장부가 이은 예약 작업·서비스 이름(30일)을 그래프 DB 에 보관 — 서비스·PC 재시작 뒤에도 잇게
                if let Some(rows) = graph::ledger::take_dirty_names() {
                    if let Ok(js) = serde_json::to_string(&rows) {
                        let _ = world.graph.set_meta("ledger_names", &js);
                    }
                }
                let _ = world.engine.tick();
                crate::first_run::sweep(world);
                crate::remote_watch::sample(world);
                flush_events(world);
            }
            Command::Resume => {
                let _ = world.engine.on_resume();
                flush_events(world);
            }
            Command::TimeChanged => {
                // SCM 은 시각 변경 1회에 TIMECHANGE 를 2건 보낸다(A17 러너 실측). 1초 안에 잇달아 온 것은 하나로 합친다.
                loop {
                    match rx.recv_timeout(Duration::from_secs(1)) {
                        Ok(Command::TimeChanged) => continue,
                        Ok(other) => {
                            pending = Some(other);
                            break;
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => break,
                        Err(mpsc::RecvTimeoutError::Disconnected) => return,
                    }
                }
                let _ = world.engine.on_time_changed();
                let now = world.engine_wall();
                world.clock_changes.push(now);
                if world.clock_changes.len() > 32 {
                    world.clock_changes.remove(0);
                }
                flush_events(world);
            }
            Command::ProcessStart {
                pid,
                image,
                parent_image,
            } => {
                process_start(world, pid, &image, &parent_image, None);
                flush_events(world);
            }
            Command::Batch(events) => {
                for ev in &events {
                    if let graph::event::EventKind::ProcessStart {
                        pid,
                        ppid,
                        image,
                        create_time,
                    } = &ev.kind
                    {
                        // 부모 이미지는 그래프에서 (같은 PID 중 가장 최근 시작)
                        let parent_image = world
                            .graph
                            .latest_process_by_pid(*ppid, ev.ts)
                            .ok()
                            .flatten()
                            .and_then(|id| world.graph.node(id).ok())
                            .and_then(|n| n.attr("image"))
                            .and_then(|v| v.as_str().map(|s| s.to_string()))
                            .unwrap_or_default();
                        process_start(world, *pid, image, &parent_image, *create_time);
                    }
                }
                // 서명 확인 결과가 "서명 없음"이면 그 프로그램의 인터넷 접속을 막는다(켠 경우)
                crate::threat::on_batch(world, &events);
                // 첫 실행 관찰실: 이 배치의 ProcessStart 를 대기 목록에 넣고, 서명·출신이 온 것을 판단한다
                crate::first_run::on_batch(world, &events);
                // 원격 제어 사기 경보: 도구 시작·끝을 받고, 때가 됐으면 송신량을 잰다
                crate::remote_watch::on_batch(world, &events);
                crate::remote_watch::sample(world);
                flush_events(world);
            }
            Command::Ingest(events) => {
                let mut ing = Ingester::new(&world.graph);
                let _ = ing.ingest_all(&events);
                world.drop_judged();
                world.judge_cache = None;
                world.invalidate_reads();
            }
            Command::Judge => {
                // diag-222: 직전 판정이 느렸으면 그 두 배만큼 쉰 뒤에 — 그 사이 온 판정 신호는 건너뛴다(쌓이지 않게)
                if let Some((end, took)) = world.last_judge {
                    if end.elapsed() < judge_min_gap(took) {
                        world
                            .timings
                            .record("엔진: 주기 판정 건너뜀(쉬는 중)", Duration::ZERO);
                        continue;
                    }
                }
                // diag-234: 정기 전체 다시는 엔진 밖에서 미리 만든다(만드는 동안 판정을 쉰다)
                if prebuild_step(world) {
                    continue;
                }
                // 새로 쌓인 기록이 다음 조회에 보이게(캐시는 그 사이 30초만 산다)
                world.judge_cache = None;
                world.invalidate_reads();
                // L050: 판정과 보관 정리를 처리 시간 표에 따로 남긴다(87초가 어느 쪽인지 가르게)
                let tj = std::time::Instant::now();
                judge_and_notify(world);
                world.timings.record("엔진: 주기 판정", tj.elapsed());
                world.last_judge = Some((std::time::Instant::now(), tj.elapsed()));
                refresh_our_filters(world);
                // 나머지 정리는 미뤄 두고 대기 중인 명령(화면 요청)을 먼저 — 루프 머리의 run_housekeeping
                world
                    .housekeeping_due
                    .get_or_insert_with(std::time::Instant::now);
            }
            Command::DevHealth(v) => {
                world.dev_health = Some(v);
            }
            Command::DevForce(f) => {
                world.dev_force = Some(f);
                world.read_gate.set_forced();
            }
            Command::DevHeartbeat(ft) => {
                let _ = graph::views::heartbeat(&world.graph, ft);
            }
            Command::DecoyDirs(dirs) => register_decoys(world, dirs),
            Command::Learn => {
                if let Ok(view) = judge::View::load(&world.graph, 0, i64::MAX) {
                    let _ = world.baseline.learn(&world.graph, &view);
                }
                // 갈래 C: 기준선이 바뀌었다 — 다음 주기 판정은 전체 다시(점수는 캐시하지 않아 결과에는 필요 없지만 안전망)
                world.judge_inc.invalidate();
                world.last_learn_wall = clock.wall();
                let _ = world
                    .graph
                    .set_meta("baseline_learned_at", &world.last_learn_wall.to_string());
            }
            Command::Subscribe {
                conn_id,
                kind,
                sink,
            } => {
                world.subs.insert(conn_id, (kind, sink));
            }
            Command::Unsubscribe { conn_id } => {
                world.subs.remove(&conn_id);
            }
            Command::Rpc {
                id,
                method,
                params,
                caller,
                reply,
                queued,
            } => {
                queued_rpcs_dec();
                world.timings.record("(대기열)", queued.elapsed());
                // 48차 반영: 화면이 이미 포기한(QUEUE_WAIT 넘게 기다린) 조회는 처리하지 않는다 — diag-170 에서 포기된 요청이
                // 대기열에 남아 엔진이 뒤늦게 처리하느라 다음 요청이 또 밀렸다(평균 40초). 관리자 변경(승인 거친 것)은 그대로 처리
                if method.role() == api::methods::Role::User
                    && queued.elapsed() >= crate::handler::QUEUE_WAIT
                {
                    world
                        .timings
                        .record("(대기열: 포기된 조회 건너뜀)", queued.elapsed());
                    let _ = reply.send(api::Response::err(
                        Some(id),
                        api::RpcError::with(api::ErrorCode::Busy, "대기 중 화면이 포기한 조회"),
                    ));
                    continue;
                }
                // 구조 개선 C: 무거운 읽기는 작업자로 넘기고 기다리지 않는다(응답은 작업자가 reply 로).
                // 개발 서버 강제 모드(dev_force)는 엔진의 dispatch 가 처리하므로 넘기지 않는다
                if crate::reads::is_heavy_read(method, &params) && world.dev_force.is_none() {
                    if let Some(rd) = &world.reader {
                        let job = crate::reads::ReadJob {
                            id,
                            method,
                            params,
                            caller,
                            now: world.engine_wall(),
                            reply,
                            enqueued: std::time::Instant::now(),
                        };
                        if let Err(mpsc::SendError(job)) = rd.send(job) {
                            // 작업자가 죽었다 → 이후로는 엔진이 직접
                            world.reader = None;
                            world.read_gate.close();
                            let resp = dispatch(world, job.id, job.method, job.params, &job.caller);
                            let _ = job.reply.send(resp);
                        }
                        continue;
                    }
                }
                let resp = dispatch(world, id, method, params, &caller);
                let _ = reply.send(resp);
                flush_events(world);
                world.timings.record(method.name(), t0.elapsed());
                continue;
            }
        }
        world.timings.record(label, t0.elapsed());
    }
}

/// 판정 뒤 덜 급한 정리를 미루는 최대 시간(이만큼 지나면 대기 명령이 있어도 한다)
const HK_MAX_DEFER: Duration = Duration::from_secs(10);

/// 판정 뒤 정리: 문장 미리 만들기 → 설치 목록 → AI 도구 → 인터페이스 → 보관 정리 → 처리 시간 표
fn run_housekeeping(world: &mut World) {
    world.housekeeping_due = None;
    // 판정 결과를 버렸으면 다시(조회 안에서 하지 않는다)
    if world.judged.is_none() {
        let tj = std::time::Instant::now();
        judge_and_notify(world);
        world
            .timings
            .record("엔진: 판정 다시(버린 뒤)", tj.elapsed());
    }
    if world.warm_due {
        world.warm_due = false;
        // L052: 무거운 문장 만들기는 조회 때가 아니라 주기 작업에서 — 대시보드 첫 쪽(기본 화법)을 미리 만들어 둔다
        let t = std::time::Instant::now();
        crate::dispatch::warm_story_narratives(world);
        world
            .timings
            .record("엔진: 이야기 문장 미리 만들기", t.elapsed());
    }
    // L069(32차 검수 4): 설치 목록 미리 계산 — 조회 때 계산하지 않는다(2초 원칙)
    if world.engine_wall() - world.last_install_wall >= 60 {
        world.last_install_wall = world.engine_wall();
        let ti = std::time::Instant::now();
        let now_ft = unix_to_filetime(world.engine_wall());
        if let Err(e) = world.install_cache.refresh(&world.graph, now_ft, 300) {
            eprintln!("installs: refresh failed: {e}");
        }
        world
            .timings
            .record("엔진: 설치 목록 미리 계산", ti.elapsed());
    }
    // 14판 20-5: AI 도구 목록 미리 계산(5분마다, 최근 7일). 조회 때 계산하지 않는다(2초 원칙)
    refresh_agents(world);
    // 37차 Q2: 어댑터 재설치·이름 바꾸기로 별칭↔LUID 짝이 바뀌면 인터페이스 규칙을 다시 건다(시작 때는 reconcile 이 함)
    if let Ok(ifs) = world.host.interfaces() {
        let mut now: Vec<(String, u64)> = ifs.into_iter().map(|i| (i.alias, i.luid)).collect();
        now.sort();
        if world.if_seen.as_ref().is_some_and(|prev| *prev != now) {
            match world.engine.rebind_interfaces() {
                Ok(n) => eprintln!("netif: changed, rebound {n} filters"),
                Err(e) => eprintln!("netif: rebind failed: {e}"),
            }
        }
        world.if_seen = Some(now);
    }
    // 27차: 보관 정리 — 판정이 먼저 장(chapter)을 남긴 뒤(의심 사건 선은 30일 보존), 1시간마다
    if world.engine_wall() - world.last_retention_wall >= RETENTION_EVERY_SECS {
        let tr = std::time::Instant::now();
        run_retention(world);
        world.timings.record("엔진: 보관 정리", tr.elapsed());
    }
    // L056: 처리 시간 표를 데이터 폴더에 남긴다 — 노트북 확인을 화면 제어 없이(작업 실행기 diag 가 읽는다)
    write_timings_file(world);
}

/// 명령 하나가 끝나면(continue·return 포함) 쉬는 중으로
struct BusyGuard;
impl Drop for BusyGuard {
    fn drop(&mut self) {
        ENGINE_BUSY_SINCE.store(0, std::sync::atomic::Ordering::SeqCst);
    }
}

/// 진단 "처리 시간": 엔진 명령·RPC 메서드별 횟수·평균·최대·마지막(ms). 노트북에서 diag 없이 느린 곳을 찾는다
#[derive(Default)]
pub struct Timings(pub HashMap<&'static str, (u64, u128, u128, u128)>);
impl Timings {
    pub fn record(&mut self, name: &'static str, d: Duration) {
        let ms = d.as_millis();
        let e = self.0.entry(name).or_insert((0, 0, 0, 0));
        e.0 += 1;
        e.1 += ms;
        e.2 = e.2.max(ms);
        e.3 = ms;
    }
    /// 읽기 작업자 길의 시간을 합친 사본(진단 표용)
    pub fn with_reads(&self, gate: &crate::reads::Gate) -> Timings {
        let mut t = Timings(self.0.clone());
        t.0.extend(gate.stats());
        t
    }
    /// 이름에 "개수"가 든 항목은 걸린 시간이 아니라 센 값을 같은 칸에 실은 것이다(선 수, MiB, MHz …)
    pub fn is_count(name: &str) -> bool {
        name.contains("개수")
    }
    /// 걸린 시간만, 최대가 큰 순, 상위 n.
    /// 센 값은 뺀다: 수십만짜리 값이 "최대 큰 순" 앞자리를 차지해 실제 시간 항목이 잘렸다 —
    /// 화면 상단 "판정 지연"이 이 목록에서 "엔진: 주기 판정"을 찾는데 상위 15 밖으로 밀려 사라졌다(별도 검수 지적 2)
    pub fn to_json(&self, n: usize) -> serde_json::Value {
        self.json_where(n, |k| !Self::is_count(k))
    }
    /// 센 값만(진단 파일용). 이름 순 — 값의 크기로 줄 세울 뜻이 없다
    pub fn counts_json(&self) -> serde_json::Value {
        let mut v: Vec<_> = self.0.iter().filter(|(k, _)| Self::is_count(k)).collect();
        v.sort_by(|a, b| a.0.cmp(b.0));
        serde_json::Value::Array(v.into_iter().map(Self::row).collect())
    }
    fn row(
        (k, (c, tot, max, last)): (&&'static str, &(u64, u128, u128, u128)),
    ) -> serde_json::Value {
        serde_json::json!({ "name": k, "count": c, "avg_ms": (*tot / (*c).max(1) as u128) as u64, "max_ms": *max as u64, "last_ms": *last as u64 })
    }
    fn json_where(&self, n: usize, keep: impl Fn(&str) -> bool) -> serde_json::Value {
        let mut v: Vec<_> = self.0.iter().filter(|(k, _)| keep(k)).collect();
        v.sort_by(|a, b| b.1 .2.cmp(&a.1 .2));
        serde_json::Value::Array(v.into_iter().take(n).map(Self::row).collect())
    }
}

fn cmd_label(c: &Command) -> &'static str {
    match c {
        Command::DevHealth(_) => "dev.health",
        Command::DevForce(_) => "dev.force",
        Command::DevHeartbeat(_) => "dev.heartbeat",
        Command::Rpc { .. } => "rpc",
        Command::ProcessStart { .. } => "엔진: 프로세스 시작",
        Command::Ingest(_) => "엔진: 수집 넣기",
        Command::Batch(_) => "엔진: 수집 배치",
        Command::Judge => "엔진: 주기 판정·보관 정리",
        Command::Learn => "엔진: 기준선 학습",
        Command::DecoyDirs(_) => "엔진: 미끼 등록",
        Command::Tick => "엔진: 틱",
        Command::Resume => "엔진: 재개",
        Command::TimeChanged => "엔진: 시계 변경",
        Command::DefenderEvents(_) => "엔진: Defender 기록",
        Command::ThreatDue(_) => "엔진: 차단 목록 확인",
        Command::ThreatFetched { .. } => "엔진: 차단 목록 바꾸기",
        _ => "엔진: 기타",
    }
}

impl<'a> World<'a> {
    /// 판정 결과를 버린다(직전 결과로 남김). 다시 판정은 엔진이 쉴 때(판정 뒤 정리)
    /// 미리 만들기를 PREBUILD_RETRY_AFTER 동안 쉰다
    pub fn prebuild_backoff(&mut self) {
        self.prebuild_off_until = Some(std::time::Instant::now() + PREBUILD_RETRY_AFTER);
    }
    /// 지금 미리 만들기를 쉬는 중인가. 쉬는 시간이 지났으면 표시를 지우고 다시 쓴다
    pub fn prebuild_is_off(&mut self) -> bool {
        let (off, until) = backoff_state(self.prebuild_off_until, std::time::Instant::now());
        self.prebuild_off_until = until;
        off
    }
    pub fn drop_judged(&mut self) {
        if let Some(j) = self.judged.take() {
            self.judged_prev = Some(j);
        }
        self.housekeeping_due
            .get_or_insert_with(std::time::Instant::now);
    }

    /// 엔진 시계의 벽시각(unix 초). 기준선 now_ts(FILETIME)에서 되돌린다
    /// 읽기 캐시(오늘 한 일)를 버린다 — 엔진 쪽 캐시와 작업자 캐시 모두
    pub fn invalidate_reads(&mut self) {
        self.read.today_cache = None;
        self.read_gen
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    pub fn engine_wall(&self) -> i64 {
        self.baseline.now_ts / 10_000_000 - 11_644_473_600
    }
    pub fn notify(&mut self, kind: &str, params: serde_json::Value) {
        let line = api::Notification::new(kind, params).to_line();
        let mut dead = Vec::new();
        let want = if kind == api::methods::NOTIFY_EVENT {
            "events"
        } else {
            "connections"
        };
        for (id, (k, sink)) in &self.subs {
            if k == want && sink.send(line.clone()).is_err() {
                dead.push(*id);
            }
        }
        for id in dead {
            self.subs.remove(&id);
        }
    }
}

/// 엔진이 쌓은 사건을 구독자에게 흘리고 비운다
/// Defender CFA 기록 → 서비스 사건. 책갈피(graph meta "defender_last_record")는 서비스를 다시 켜도 같은 기록을 두 번 남기지 않게 한다
pub fn defender_events(world: &mut World, evs: Vec<crate::defender::DefEvent>) {
    let last = world
        .graph
        .get_meta("defender_last_record")
        .ok()
        .flatten()
        .and_then(|v| v.parse::<u64>().ok());
    let (keep, next) = crate::defender::select_new(evs, last, world.engine_wall());
    for e in &keep {
        if let Some((kind, sev, detail, target)) = crate::defender::to_service_event(e) {
            let _ = world
                .engine
                .record_event_ref(&kind, sev, detail, Some(target.to_string()));
        }
    }
    if let Some(n) = next {
        if Some(n) != last {
            let _ = world.graph.set_meta("defender_last_record", &n.to_string());
        }
    }
    if !keep.is_empty() {
        flush_events(world);
    }
}

pub fn flush_events(world: &mut World) {
    let evs: Vec<engine::EventRecord> = world.engine.events.drain(..).collect();
    for e in evs {
        world.notify(api::methods::NOTIFY_EVENT, serde_json::json!({"kind": e.kind, "severity": e.severity, "detail": e.detail, "ts": e.ts}));
    }
}

/// 마지막 판정 이후 구간을 판정하고, 새 의심 사건(장이 올라간 것)만 알린다
/// ProcessStart 틈 메우기: 열린 조건에 맞으면 필터 추가, `also: terminate` 면 종료기 호출(없으면 사건만)
fn process_start(
    world: &mut World,
    pid: u32,
    image: &str,
    parent_image: &str,
    create_time: Option<i64>,
) {
    if let Ok(kill) = world.engine.on_process_start(pid, image, parent_image) {
        for p in kill {
            // 생성 시각: 이 ProcessStart 의 것(같은 PID). 모르면 None → Windows 종료기는 이미지 대조 없이는 거부하지 않으므로
            // 틈 메우기 경로에서는 ProcessStart 직후라 PID 재사용 창이 거의 없다.
            let outcome = world
                .host
                .terminate(p, if p == pid { create_time } else { None });
            let _ = world.engine.record_event(
                "terminate_requested",
                2,
                format!("pid {p} {image} → {outcome}"),
            );
        }
    }
}

/// 의심 사건 알림 규칙 (14차 Q1). `prev` = 이 뿌리로 마지막에 알린 장(의심일 때만 기록됨).
/// ① 처음 의심 등급(70점)을 넘은 때: 장이 그대로여도 알린다 — 기록이 없으므로 prev=None
/// ② 이미 알린 뒤에는 장이 올라갈 때만
pub fn should_notify(prev: Option<i64>, level: judge::Level, chapter: i64) -> bool {
    matches!(level, judge::Level::Suspicious | judge::Level::Critical)
        && chapter > prev.unwrap_or(0)
}

/// 우리 WFP 필터 id 집합을 차단 집계 스레드와 맞춘다(엔진 장부 기준, 주기 판정마다)
pub(crate) fn refresh_our_filters(world: &mut World) {
    if let (Ok(rows), Ok(th)) = (
        world.engine.store.all_filters(),
        world.engine.store.threat_rows(),
    ) {
        let set: std::collections::HashSet<u64> = rows
            .iter()
            .map(|r| r.filter_id)
            .chain(th.iter().map(|r| r.0))
            .collect();
        if let Ok(mut g) = world.our_filters.write() {
            if *g != set {
                *g = set;
            }
        }
    }
}

/// 보관 정리 주기(초)
pub const RETENTION_EVERY_SECS: i64 = 3600;

/// 현재 보관 정책: 설정의 같은 이름 항목(raw_days 등) + 나머지는 기본값, 안전 범위로
pub fn retention_policy(world: &World) -> graph::retention::RetentionPolicy {
    let obj: serde_json::Map<String, serde_json::Value> = world
        .settings
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    serde_json::from_value::<graph::retention::RetentionPolicy>(serde_json::Value::Object(obj))
        .unwrap_or_default()
        .sanitized()
}

/// 보관 정책 적용(이야기형 3판 11장). 결과는 meta "retention_last" 에 남겨 retention.get·diag 로 본다
pub fn run_retention(world: &mut World) {
    let now = world.engine_wall();
    world.last_retention_wall = now;
    let policy = retention_policy(world);
    let t = std::time::Instant::now();
    // 27차 Gemini Q9: 하루씩 나눠 짧은 트랜잭션으로(수집기 쓰기를 오래 막지 않게)
    let r = graph::retention::apply_chunked(&world.graph, unix_to_filetime(now), policy);
    let ms = t.elapsed().as_millis() as i64;
    let rec = match &r {
        Ok(rep) => serde_json::json!({
            "at": now, "ms": ms, "ok": true,
            "raw_deleted": rep.raw_deleted + rep.raw_deleted_by_size, "edges_compacted": rep.edges_compacted,
            "provenance_deleted": rep.provenance_deleted, "suspicious_deleted": rep.suspicious_deleted,
            "summaries_deleted": rep.summaries_deleted, "nodes_deleted": rep.nodes_deleted, "raw_bytes_after": rep.raw_bytes_after,
            // L050: 단계별(ms) — 접기·출신·의심 / 원시 / 용량 / 고아 노드 / 파일 회수·통계
            "phases": { "fold": rep.ms_fold, "raw": rep.ms_raw, "size": rep.ms_size, "nodes": rep.ms_nodes,
                        "raw_susp": rep.ms_raw_susp, "raw_pick": rep.ms_raw_pick, "raw_delete": rep.ms_raw_delete },
        }),
        Err(e) => serde_json::json!({ "at": now, "ms": ms, "ok": false, "error": e.to_string() }),
    };
    // 28차 Gemini 아이디어 1: 지운 자리를 파일에서 돌려주고(INCREMENTAL 인 새 DB 만 — 아니면 효과 없음) 질의 통계 갱신
    let tv = std::time::Instant::now();
    let _ = world
        .graph
        .conn()
        .execute_batch("PRAGMA incremental_vacuum(4096); PRAGMA optimize;");
    let mut rec = rec;
    if rec["phases"].is_object() {
        rec["phases"]["vacuum_optimize"] = serde_json::json!(tv.elapsed().as_millis() as u64);
    }
    let _ = world.graph.set_meta("retention_last", &rec.to_string());
    // 사건 추적: 1년 넘은 처리 기록, 뿌리가 사라진 상태 행
    let _ = crate::triage::prune(&world.graph, now);
    if let Ok(rep) = r {
        if rep.edges_compacted + rep.provenance_deleted + rep.suspicious_deleted + rep.nodes_deleted
            > 0
        {
            // 지운 선을 가리키는 판정 결과·캐시는 버린다(다음 조회가 쓰지 않는 판정으로 다시 채운다)
            // 증분 판정기도 다음 번에 전체를 다시 읽는다(보관 정리가 남긴 "전체 다시" 표시와 같은 뜻 — 이중 안전)
            // diag-243: 여기서 버리면 엔진이 그 자리에서 전체 판정을 다시 했다(12~15초, 그동안 화면 조회가 밀림).
            // 파일 DB 면 직전 결과를 그대로 두고(작업자·화면은 새 판정까지 직전 것을 쓴다 — judged_prev 와 같은 뜻) 다음 판정 차례에
            // 엔진 밖에서 미리 만들어 받는다(prebuild_step). 미리 만들 수 없으면(메모리 DB·실패한 적 있음·만드는 중) 전처럼 버린다
            let can_prebuild = !world.prebuild_is_off()
                && world.prebuild.is_none()
                && !world.graph.path().is_empty();
            if !(can_prebuild && world.judge_inc.request_full()) {
                world.judge_inc.invalidate();
                world.drop_judged();
            }
            world.judge_cache = None;
            world.invalidate_reads();
        }
    }
}

/// AI 도구 목록 미리 계산. 파일 DB 면 읽기 전용 연결을 연 별도 스레드에서(엔진 스레드를 잡지 않음, WAL 읽기라 쓰기와 겹쳐도 됨),
/// 메모리 DB(시험)면 예전처럼 이 자리에서. 끝난 결과는 다음 주기에 받는다
fn refresh_agents(world: &mut World) {
    // 끝난 계산 받기
    if let Some(rx) = &world.agent_job {
        match rx.try_recv() {
            Ok((at, r)) => {
                world.agent_job = None;
                match r {
                    Ok(v) => world.agent_cache = Some((at, v)),
                    Err(e) => eprintln!("agents: refresh failed: {e}"),
                }
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => return,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => world.agent_job = None,
        }
    }
    if world
        .agent_cache
        .as_ref()
        .is_some_and(|(at, _)| world.engine_wall() - at < AGENT_EVERY_SECS)
    {
        return;
    }
    let at = world.engine_wall();
    let since = unix_to_filetime(at - 7 * 86_400);
    let db = world
        .graph
        .conn()
        .path()
        .filter(|p| !p.is_empty())
        .map(std::path::PathBuf::from);
    match db {
        Some(db) => {
            let (tx, rx) = std::sync::mpsc::channel();
            world.agent_job = Some(rx);
            std::thread::spawn(move || {
                let t = std::time::Instant::now();
                let r = graph::store::Store::open_read_only(&db)
                    .and_then(|st| graph::agent::agent_activity(&st, since, 50, 300))
                    .map_err(|e| e.to_string());
                // 처리 시간은 기록만(엔진 표에는 받는 쪽이 넣지 않는다 — 엔진을 잡지 않으므로)
                if t.elapsed() > std::time::Duration::from_secs(5) {
                    eprintln!(
                        "agents: refresh took {}ms (별도 스레드)",
                        t.elapsed().as_millis()
                    );
                }
                let _ = tx.send((at, r));
            });
        }
        None => {
            let ta = std::time::Instant::now();
            match graph::agent::agent_activity(&world.graph, since, 50, 300) {
                Ok(v) => world.agent_cache = Some((at, v)),
                Err(e) => eprintln!("agents: refresh failed: {e}"),
            }
            world
                .timings
                .record("엔진: AI 도구 미리 계산", ta.elapsed());
        }
    }
}

/// 주기 판정: 장(chapter)을 DB 에 쓰고 결과를 World 에 둔다 — 조회는 이 결과만 읽는다(구조 개선 B)
/// 처리 시간 표를 graph.db 옆 timings.json 으로(메모리 DB 면 건너뜀). 실패해도 엔진은 계속
fn write_timings_file(world: &World) {
    let Some(db) = world.graph.conn().path().map(std::path::PathBuf::from) else {
        return;
    };
    let Some(dir) = db.parent() else { return };
    if db.as_os_str().is_empty() {
        return;
    }
    // 걸린 시간(상위 200) 뒤에 센 값을 모두 붙인다 — 진단 실행기는 "timings" 배열을 줄마다 찍는다
    let all = world.timings.with_reads(&world.read_gate);
    let mut rows = all.to_json(200).as_array().cloned().unwrap_or_default();
    rows.extend(all.counts_json().as_array().cloned().unwrap_or_default());
    let body = serde_json::json!({ "wall": world.engine_wall(), "timings": rows });
    let tmp = dir.join("timings.json.tmp");
    if std::fs::write(&tmp, body.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, dir.join("timings.json"));
    }
}

/// 50차 2단계: 주기 판정 결과로 조회용 스냅숏을 만들어 작업자에게 내놓는다(작업자가 있을 때만).
/// 판정 결과를 버릴 때(judged = None)는 내리지 않는다 — 작업자는 새 판정까지 직전 것을 쓴다(judged_prev 와 같은 뜻)
pub fn publish_snapshot(world: &mut World) {
    if world.reader.is_none() {
        return;
    }
    let Some((at, stories)) = world.judged.clone() else {
        return;
    };
    let t = std::time::Instant::now();
    let pf0 = crate::perfdiag::page_faults();
    let snap = crate::events::StorySnap::build(
        world.judged_gen,
        at,
        stories,
        world.judge_inc.view(),
        world.host.live_probe(),
    );
    world.read_gate.publish(std::sync::Arc::new(snap));
    world.timings.record("엔진: 조회용 스냅숏", t.elapsed());
    if let (Some(a), Some(b)) = (pf0, crate::perfdiag::page_faults()) {
        world.timings.record(
            "엔진: 페이지 폴트: 개수 — 조회용 스냅숏",
            Duration::from_millis(b.wrapping_sub(a) as u64),
        );
    }
}

/// 엔진 밖에서 만드는 정기 전체 다시(diag-234: 30분마다 전체 판정 8~12초 — 그동안 엔진 대기열의 화면 조회가 5초를 넘겼다)
pub struct PrebuildJob {
    rx: std::sync::mpsc::Receiver<judge::Result<judge::incremental::Prebuilt>>,
    started: std::time::Instant,
}

/// 미리 만들기를 이만큼 기다려도 안 끝나면 버리고 엔진이 직접 전체를 읽는다
/// 쉬는 중인가와 남길 표시. 쉬는 시각이 지났으면 표시를 지운다(다시 시도)
pub fn backoff_state(
    until: Option<std::time::Instant>,
    now: std::time::Instant,
) -> (bool, Option<std::time::Instant>) {
    match until {
        Some(t) if now < t => (true, Some(t)),
        _ => (false, None),
    }
}

const PREBUILD_GIVE_UP: Duration = Duration::from_secs(180);
/// 미리 만들기가 실패·시간 초과한 뒤 다시 시도하기까지(55차 Q1). 그동안은 엔진이 직접 전체를 읽는다
pub const PREBUILD_RETRY_AFTER: Duration = Duration::from_secs(2 * 3600);

/// 주기 판정 앞에서: 정기 전체 다시 차례면 다른 스레드(읽기 전용 연결)에서 만들게 하고 이번 판정은 쉰다(true).
/// 다 만들어졌으면 받아 끼운다 — 이어지는 판정은 그 뒤 변경만 증분으로 따라잡는다(false = 판정한다).
/// 미리 만드는 동안 판정을 쉬는 까닭: 판정이 변경 기록을 지우면 미리 만든 스냅숏 뒤의 변경을 따라잡을 수 없다
pub fn prebuild_step(world: &mut World) -> bool {
    let from = world.last_judge_ts;
    if let Some(job) = world.prebuild.take() {
        match job.rx.try_recv() {
            Ok(Ok(pb)) => {
                let took = world.judge_inc.adopt(pb, from, i64::MAX);
                world.timings.record(
                    if took {
                        "엔진: 전체 다시 미리 만들기(받음)"
                    } else {
                        "엔진: 전체 다시 미리 만들기(버림 — 그 사이 무효)"
                    },
                    job.started.elapsed(),
                );
                false
            }
            Ok(Err(_)) | Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                world.prebuild_backoff();
                world.timings.record(
                    "엔진: 전체 다시 미리 만들기(실패 — 엔진이 직접)",
                    job.started.elapsed(),
                );
                false
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                if job.started.elapsed() > PREBUILD_GIVE_UP {
                    world.prebuild_backoff();
                    world.timings.record(
                        "엔진: 전체 다시 미리 만들기(시간 초과 — 엔진이 직접)",
                        job.started.elapsed(),
                    );
                    return false;
                }
                world.prebuild = Some(job);
                world.timings.record(
                    "엔진: 주기 판정 건너뜀(전체 다시 만드는 중)",
                    Duration::ZERO,
                );
                true
            }
        }
    } else {
        let path = world.graph.path();
        if world.prebuild_is_off() || path.is_empty() || !world.judge_inc.full_due(from, i64::MAX) {
            return false;
        }
        let epoch = world.judge_inc.epoch();
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("judge-prebuild".into())
            .spawn(move || {
                let r = judge::incremental::prebuild(
                    std::path::Path::new(&path),
                    from,
                    i64::MAX,
                    epoch,
                );
                let _ = tx.send(r);
            });
        if spawned.is_err() {
            world.prebuild_backoff();
            return false;
        }
        world.prebuild = Some(PrebuildJob {
            rx,
            started: std::time::Instant::now(),
        });
        world.timings.record(
            "엔진: 주기 판정 건너뜀(전체 다시 만드는 중)",
            Duration::ZERO,
        );
        true
    }
}

/// 지금 스레드가 CPU 를 실제로 쓴 시간(커널 + 사용자). 벽시계 시간과 견줘 "우리 계산이 느린가, 밀려서 기다렸나"를 가른다.
/// 읽지 못하면 None — 진단용이라 실패해도 판정에는 영향이 없다.
#[cfg(windows)]
pub fn thread_cpu_time() -> Option<Duration> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, GetThreadTimes};
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: GetCurrentThread 는 닫을 필요 없는 가짜 핸들이고, 네 포인터는 모두 이 함수의 지역 변수를 가리킨다.
    let ok = unsafe {
        GetThreadTimes(
            GetCurrentThread(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        return None;
    }
    // FILETIME 은 100ns 단위
    let ticks = |f: &FILETIME| ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64;
    let total = ticks(&kernel).saturating_add(ticks(&user));
    Some(Duration::from_nanos(total.saturating_mul(100)))
}

/// Linux(작업 환경·시험): /proc/thread-self/schedstat 의 첫 칸이 이 스레드가 CPU 에 올라 있던 ns.
#[cfg(not(windows))]
pub fn thread_cpu_time() -> Option<Duration> {
    let s = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    let ns: u64 = s.split_whitespace().next()?.parse().ok()?;
    Some(Duration::from_nanos(ns))
}

/// 처리 시간 표는 이름이 `&'static str` 이다. 관계 이름은 DB 에서 오므로 처음 볼 때 한 번만 굳혀 둔다.
/// 관계 종류는 열몇 가지뿐이지만, 혹시 모를 낯선 값이 끝없이 쌓이지 않게 200개에서 멈춘다(넘으면 "기타").
fn census_name(rel: &str, label: &str) -> &'static str {
    use std::sync::{Mutex, OnceLock};
    static NAMES: OnceLock<Mutex<HashMap<String, &'static str>>> = OnceLock::new();
    // 표는 넣기만 하는 이름 모음이라 다른 스레드가 잠근 채 죽었어도 그대로 쓴다(57차 Q7-3: 여기서 unwrap 하면 판정마다 연쇄로 죽는다)
    let mut m = NAMES
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let rel: String = rel
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(24)
        .collect();
    let key = format!("엔진: 뷰 선: 개수 — {rel} {label}");
    if let Some(n) = m.get(&key) {
        return n;
    }
    if m.len() >= 200 {
        return "엔진: 뷰 선: 개수 — 기타";
    }
    let leaked: &'static str = Box::leak(key.clone().into_boxed_str());
    m.insert(key, leaked);
    leaked
}

/// 판정하던 순간의 전원 상태. 같은 일에 CPU 시간이 2배 넘게 드는 때(diag-253)가 절전·배터리 때문인지 가르는 진단용.
/// 읽기만 한다 — Windows 설정을 바꾸지 않는다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerSample {
    /// 배터리로 돌고 있다(AC 가 아니다). 알 수 없으면 None
    pub on_battery: Option<bool>,
    /// Windows 절전 모드(배터리 세이버)가 켜져 있다
    pub saver: Option<bool>,
    /// 논리 프로세서 평균: 지금 클럭, 최대 클럭, 지금 허용된 상한(MHz)
    pub mhz: Option<(u32, u32, u32)>,
}

/// (현재, 최대, 상한) 목록의 평균. 최대가 0 인 칸(채워지지 않은 칸)은 뺀다.
pub fn mean_mhz(rows: &[(u32, u32, u32)]) -> Option<(u32, u32, u32)> {
    let live: Vec<_> = rows.iter().filter(|r| r.1 > 0).collect();
    if live.is_empty() {
        return None;
    }
    let n = live.len() as u64;
    let avg =
        |f: fn(&(u32, u32, u32)) -> u32| (live.iter().map(|r| f(r) as u64).sum::<u64>() / n) as u32;
    Some((avg(|r| r.0), avg(|r| r.1), avg(|r| r.2)))
}

#[cfg(windows)]
pub fn power_sample() -> PowerSample {
    use windows_sys::Win32::System::Power::{
        CallNtPowerInformation, GetSystemPowerStatus, ProcessorInformation,
        PROCESSOR_POWER_INFORMATION, SYSTEM_POWER_STATUS,
    };
    // SAFETY: 0 으로 채운 값이 유효한 평범한 C 구조체이고, 포인터는 이 지역 변수를 가리킨다.
    let mut st: SYSTEM_POWER_STATUS = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetSystemPowerStatus(&mut st) } != 0;
    // ACLineStatus: 0 배터리, 1 AC, 255 모름. SystemStatusFlag: 1 이면 절전 모드
    let on_battery = match (ok, st.ACLineStatus) {
        (true, 0) => Some(true),
        (true, 1) => Some(false),
        _ => None,
    };
    let saver = ok.then_some(st.SystemStatusFlag == 1);
    // ProcessorInformation 은 논리 프로세서마다 한 칸을 채운다. 버퍼가 모자라면 실패하므로 넉넉히 잡는다.
    const SLOTS: usize = 256;
    // SAFETY: 위와 같이 0 으로 채워도 유효한 구조체의 배열
    let mut buf: Vec<PROCESSOR_POWER_INFORMATION> = vec![unsafe { std::mem::zeroed() }; SLOTS];
    let bytes = (SLOTS * std::mem::size_of::<PROCESSOR_POWER_INFORMATION>()) as u32;
    // SAFETY: 출력 버퍼의 주소와 그 바이트 길이를 정확히 넘긴다. 입력 버퍼는 쓰지 않는다.
    let status = unsafe {
        CallNtPowerInformation(
            ProcessorInformation,
            std::ptr::null(),
            0,
            buf.as_mut_ptr().cast(),
            bytes,
        )
    };
    let mhz = if status == 0 {
        let rows: Vec<_> = buf
            .iter()
            .map(|p| (p.CurrentMhz, p.MaxMhz, p.MhzLimit))
            .collect();
        mean_mhz(&rows)
    } else {
        None
    };
    PowerSample {
        on_battery,
        saver,
        mhz,
    }
}

#[cfg(not(windows))]
pub fn power_sample() -> PowerSample {
    PowerSample {
        on_battery: None,
        saver: None,
        mhz: None,
    }
}

pub fn judge_and_notify(world: &mut World) {
    let from = world.last_judge_ts;
    let t0 = std::time::Instant::now();
    let cpu0 = thread_cpu_time();
    let split0 = crate::perfdiag::thread_cpu_split();
    let faults0 = crate::perfdiag::page_faults();
    let class0 = crate::perfdiag::core_class_now();
    // 판정이 메모리를 훑기 전의 형편(훑고 나면 다시 올라와 있다)
    let mem0 = crate::perfdiag::memory_now();
    let stories = match world
        .judge_inc
        .run(&world.graph, from, i64::MAX, &world.baseline)
    {
        Ok((s, p)) => {
            // 갈래 C: 증분과 전체(30분마다·보관 정리 뒤)를 따로 — 평소(증분) 시간이 전체에 가려지지 않게
            let label = if p.mode == "incremental" {
                "엔진: 주기 판정(증분)"
            } else {
                "엔진: 주기 판정(전체)"
            };
            world.timings.record(label, t0.elapsed());
            // 판정 직후의 메모리·코어를 **진단이 뷰를 훑기 전에** 잡아 둔다 — 아래 메모리 내역·선 세기가 선·노드 전부를 읽어
            // "판정 뒤 올려 둔 크기"를 스스로 부풀렸다(별도 검수 지적 6)
            let mem1 = crate::perfdiag::memory_now();
            let class1 = crate::perfdiag::core_class_now();
            // 벽시계 시간만으로는 "노트북이 바빠서 밀렸다"와 "우리 계산이 늘었다"를 가를 수 없다(diag-251).
            // 같은 구간의 스레드 CPU 시간을 나란히 남긴다: CPU 는 그대로인데 벽시계만 늘면 부하·디스크 대기다.
            if let (Some(a), Some(b)) = (cpu0, thread_cpu_time()) {
                let cpu_label = if p.mode == "incremental" {
                    "엔진: 주기 판정(증분) CPU 시간"
                } else {
                    "엔진: 주기 판정(전체) CPU 시간"
                };
                world.timings.record(cpu_label, b.saturating_sub(a));
            }
            // L055: 주기 판정이 노트북에서 5초대 — 어느 구간인지 진단 화면에서 보이게
            world.timings.record("엔진: 주기 판정: 불러오기", p.load);
            world.timings.record("엔진: 주기 판정: 후보 찾기", p.roots);
            world
                .timings
                .record("엔진: 주기 판정: 사슬 모으기", p.chain);
            world.timings.record("엔진: 주기 판정: 점수", p.score);
            // 55차 Q7: CPU 시간을 커널 몫으로 가르고, 페이지 폴트와 코어 종류(성능/효율)를 함께 남긴다.
            if let (Some((k0, _)), Some((k1, _))) = (split0, crate::perfdiag::thread_cpu_split()) {
                world
                    .timings
                    .record("엔진: 주기 판정 CPU 시간 중 커널", k1.saturating_sub(k0));
            }
            if let (Some(a), Some(b)) = (faults0, crate::perfdiag::page_faults()) {
                world.timings.record(
                    "엔진: 주기 판정: 개수 — 페이지 폴트(프로세스 전체)",
                    Duration::from_millis(b.wrapping_sub(a) as u64),
                );
            }
            // diag-263: 서비스가 1.7 GB 를 잡고 있다. 판정 상태가 그중 얼마인지 — 선·노드를 훑으므로 20번에 한 번만 잰다
            world.mem_probe_n = world.mem_probe_n.wrapping_add(1);
            if world.mem_probe_n % 20 == 1 {
                if let Some(m) = world.judge_inc.mem_stats() {
                    const MIB: usize = 1024 * 1024;
                    let story_bytes = |v: &Option<(i64, std::sync::Arc<Vec<judge::Story>>)>| {
                        v.as_ref().map_or(0, |(_, s)| {
                            s.iter()
                                .map(|x| {
                                    std::mem::size_of::<judge::Story>()
                                        + x.edges.capacity() * 8
                                        + x.root_label.capacity()
                                        + x.reasons.capacity()
                                            * std::mem::size_of::<judge::Reason>()
                                })
                                .sum::<usize>()
                        })
                    };
                    let stories = story_bytes(&world.judged) + story_bytes(&world.judged_prev);
                    for (name, v) in [
                        ("엔진: 메모리 내역: 개수 — 뷰의 선(천 개)", m.edges / 1000),
                        ("엔진: 메모리 내역: 개수 — 뷰의 노드(천 개)", m.nodes / 1000),
                        ("엔진: 메모리 내역: 개수 — 선 MiB", m.edge_bytes / MIB),
                        ("엔진: 메모리 내역: 개수 — 노드 MiB", m.node_bytes / MIB),
                        (
                            "엔진: 메모리 내역: 개수 — 선 찾는 색인 MiB",
                            m.index_bytes / MIB,
                        ),
                        (
                            "엔진: 메모리 내역: 개수 — 쓴 장 표 MiB",
                            m.written_bytes / MIB,
                        ),
                        (
                            "엔진: 메모리 내역: 개수 — 사슬 캐시 MiB",
                            m.chain_bytes / MIB,
                        ),
                        ("엔진: 메모리 내역: 개수 — 사슬(개)", m.chains),
                        (
                            "엔진: 메모리 내역: 개수 — 선 목록의 죽은 칸(개)",
                            m.dead_slots,
                        ),
                        (
                            "엔진: 메모리 내역: 개수 — 판정 결과(이번+직전) MiB",
                            stories / MIB,
                        ),
                        (
                            "엔진: 메모리 내역: 개수 — 판정 상태 합계 MiB",
                            m.total_bytes() / MIB,
                        ),
                    ] {
                        world.timings.record(name, Duration::from_millis(v as u64));
                    }
                }
            }
            // diag-269: 뷰의 선 227만이 어떤 관계·나이인지(뷰 좁히기 설계의 근거). 메모리 내역과 같은 박자로 잰다
            if world.mem_probe_n % 20 == 1 {
                for (rel, ages, chaptered) in world.judge_inc.edge_census() {
                    for (label, v) in [
                        ("하루 안", ages[0]),
                        ("3일 안", ages[1]),
                        ("7일 안", ages[2]),
                        ("7일 넘음", ages[3]),
                        ("장 있음", chaptered),
                    ] {
                        let name = census_name(&rel, label);
                        world.timings.record(name, Duration::from_millis(v as u64));
                    }
                }
            }
            // 56차: 접속 선이 TCP 인지 UDP 인지, UDP 가 한 짝에 얼마나 쌓이는지(같은 박자)
            if world.mem_probe_n % 20 == 1 {
                if let Some(c) = world.judge_inc.connect_census() {
                    for (name, v) in [
                        ("엔진: 접속 선: 개수 — TCP", c[0]),
                        ("엔진: 접속 선: 개수 — UDP", c[1]),
                        ("엔진: 접속 선: 개수 — 방식 모름", c[2]),
                        ("엔진: 접속 선: 개수 — UDP 의 (프로세스, 원격지) 짝", c[3]),
                        ("엔진: 접속 선: 개수 — UDP 한 짝에 가장 많이 쌓인 선", c[4]),
                        ("엔진: 접속 선: 개수 — TCP 의 (프로세스, 원격지) 짝", c[5]),
                    ] {
                        world.timings.record(name, Duration::from_millis(v as u64));
                    }
                }
            }
            // diag-261: 서비스 메모리가 덜어졌다가 판정 때 다시 올라오는지. 판정 앞과 뒤의 "올려 둔 크기" 차이가 그 양이다
            if let (Some((ws0, commit, load, avail)), Some((ws1, ..))) = (mem0, mem1) {
                for (name, v) in [
                    ("엔진: 메모리: 개수 — 판정 전 올려 둔 크기 MiB", ws0),
                    ("엔진: 메모리: 개수 — 판정 뒤 올려 둔 크기 MiB", ws1),
                    ("엔진: 메모리: 개수 — 잡아 둔 크기 MiB", commit),
                    ("엔진: 메모리: 개수 — PC 사용률 %", load),
                    ("엔진: 메모리: 개수 — PC 남은 메모리 MiB", avail),
                ] {
                    world.timings.record(name, Duration::from_millis(v));
                }
            }
            // 캐시 설정이 실제로 먹었는지(음수 = KiB). 안 먹었으면 2000 쪽(기본)이 찍힌다
            if let Ok(c) = world.graph.cache_size() {
                world.timings.record(
                    "엔진: 그래프 캐시: 개수 — 설정 KiB",
                    Duration::from_millis(c.unsigned_abs()),
                );
            }
            // diag-257: 판정 한 번에 평균 18만 번. 어느 단계인지 가른다(개수 칸)
            for (name, v) in [
                ("엔진: 페이지 폴트: 개수 — 불러오기", p.pf_load),
                ("엔진: 페이지 폴트: 개수 — 후보 찾기", p.pf_roots),
                ("엔진: 페이지 폴트: 개수 — 사슬 모으기", p.pf_chain),
                ("엔진: 페이지 폴트: 개수 — 점수", p.pf_score),
                ("엔진: 페이지 폴트: 개수 — 조립 나머지", p.pf_assemble_rest),
                ("엔진: 페이지 폴트: 개수 — 장 기록", p.pf_write),
            ] {
                world.timings.record(name, Duration::from_millis(v));
            }
            // 판정 시작과 끝 두 번 본다(도중에 코어를 옮길 수 있다). 천분율: 1000 = 가장 높은 등급(성능 코어), 0 = 가장 낮은 등급.
            // 코어 구분이 없는 PC(최고 등급 0)에서는 남기지 않는다.
            for (class, max) in [class0, class1].into_iter().flatten() {
                if max > 0 {
                    world.timings.record(
                        "엔진: 전원: 개수 — 성능 코어에서 돈 몫(천분율)",
                        Duration::from_millis(class as u64 * 1000 / max as u64),
                    );
                }
            }
            // diag-253: 같은 입력에 CPU 시간이 2.1초 → 5.1초. 그 순간 전원·클럭을 나란히 남긴다(개수 칸 — ms 가 아니다).
            // 평균으로 읽는다: "배터리 사용"이 0.4 면 판정의 40%가 배터리에서 돌았다는 뜻.
            let pw = power_sample();
            let n = |v: u32| Duration::from_millis(v as u64);
            if let Some(b) = pw.on_battery {
                world
                    .timings
                    .record("엔진: 전원: 개수 — 배터리 사용(천분율)", n(b as u32 * 1000));
            }
            if let Some(b) = pw.saver {
                world
                    .timings
                    .record("엔진: 전원: 개수 — 절전 모드(천분율)", n(b as u32 * 1000));
            }
            if let Some((cur, max, limit)) = pw.mhz {
                world
                    .timings
                    .record("엔진: 전원: 개수 — 현재 클럭 MHz", n(cur));
                world
                    .timings
                    .record("엔진: 전원: 개수 — 최대 클럭 MHz", n(max));
                world
                    .timings
                    .record("엔진: 전원: 개수 — 클럭 상한 MHz", n(limit));
            }
            // diag-227: 점수 13초 가르기. 개수는 시간 칸에 숫자로 싣는다(이름에 "개수" — ms 가 아니다)
            world.timings.record("엔진: 점수: 기준선 DB", p.score_db);
            world
                .timings
                .record("엔진: 점수: 선 반복(DB 포함)", p.score_edges);
            world.timings.record("엔진: 점수: 금고 신호", p.score_vault);
            world.timings.record(
                "엔진: 점수: 개수 — 기준선 DB 조회",
                std::time::Duration::from_millis(p.score_db_calls as u64),
            );
            world.timings.record(
                "엔진: 점수: 개수 — 다룬 선",
                std::time::Duration::from_millis(p.score_edge_count as u64),
            );
            world.timings.record(
                "엔진: 점수: 개수 — 점수 매긴 사건",
                std::time::Duration::from_millis(p.stories as u64),
            );
            world.timings.record("엔진: 주기 판정: 장 기록", p.write);
            std::sync::Arc::new(s)
        }
        Err(_) => return,
    };
    if from == 0 {
        world.judged = Some((world.engine_wall(), stories.clone()));
        world.judge_gen += 1;
        world.judged_gen = world.judge_gen;
        // 문장 미리 만들기는 판정 뒤 정리(run_housekeeping)에서 — 대기 중인 화면 요청을 먼저 처리한다
        world.warm_due = true;
        publish_snapshot(world);
    }
    // 사건 추적: 조치함·닫힘인 사건은 알리지 않는다. 다만 조치 때보다 높은 장까지 이어졌으면(재발) 새 사건으로 되돌리고 알린다
    let triage = crate::triage::all(&world.graph);
    let now = world.engine_wall();
    for s in stories.iter() {
        let ch = s.chapter as i64;
        let mut quiet = false;
        if let Some(rec) = triage.get(&s.root).filter(|r| !r.state.is_open()) {
            let dst = crate::dispatch::story_dst(&world.graph, s);
            let Some(why) = crate::triage::recur_if_escalated(
                &world.graph,
                s.root,
                rec,
                ch,
                s.score,
                &dst,
                now,
            ) else {
                continue;
            };
            world.notified.remove(&s.root);
            let text = match why {
                crate::triage::Recur::Escalated { from, to } => {
                    format!("{from}장에서 조치했는데 {to}장까지 이어짐")
                }
                crate::triage::Recur::NewDst(k) => format!("조치 뒤 새 접속지·등록 {k}곳"),
            };
            let _ = world.engine.record_event(
                "story_recurred",
                2,
                format!("뿌리 {} {} — {}", s.root, s.root_label, text),
            );
            // 39차 Q2③: 재발 알림 상한 — 그 뒤로는 카드에만 남는다
            quiet = rec.recur_count + 1 > crate::triage::RECUR_NOTIFY_MAX;
        }
        if quiet {
            world.notified.insert(s.root, ch);
            continue;
        }
        if should_notify(world.notified.get(&s.root).copied(), s.level, ch) {
            world.notified.insert(s.root, ch);
            world.notify(api::methods::NOTIFY_EVENT, serde_json::json!({"kind": "story_suspicious", "severity": 2, "root": s.root, "label": s.root_label, "chapter": ch, "score": s.score}));
        }
    }
    // 개편안 2판 4-2: 파괴 행위 자동 대응(설정이 켜졌을 때만, 5장 사건만)
    let t = std::time::Instant::now();
    let n = crate::auto_respond::run_after_judge(world, &stories);
    if n > 0 {
        world
            .timings
            .record("엔진: 파괴 행위 자동 대응", t.elapsed());
    }
}

#[cfg(test)]
mod tests {
    use super::should_notify;

    /// 스레드 CPU 시간: 일을 하면 늘고, 잠자는 동안에는 벽시계만큼 늘지 않는다(부하와 계산을 가르는 근거).
    #[test]
    fn prebuild_backoff_ends_after_retry_window() {
        use super::{backoff_state, PREBUILD_RETRY_AFTER};
        use std::time::{Duration, Instant};
        let t0 = Instant::now();
        let until = Some(t0 + PREBUILD_RETRY_AFTER);
        // 55차 Q1: 실패 뒤 영영 꺼지지 않는다 — 쉬는 동안만 꺼지고, 지나면 표시가 지워져 다시 시도한다
        assert_eq!(
            backoff_state(until, t0 + Duration::from_secs(60)),
            (true, until)
        );
        assert_eq!(
            backoff_state(until, t0 + PREBUILD_RETRY_AFTER),
            (false, None)
        );
        assert_eq!(backoff_state(None, t0), (false, None));
    }

    #[test]
    fn counts_do_not_push_timings_out_of_the_top_list() {
        use super::Timings;
        use std::time::Duration;
        let mut t = Timings::default();
        t.record("엔진: 주기 판정", Duration::from_millis(2100));
        // 센 값 30개(수십만) — 예전에는 이것들이 상위 15를 다 차지해 "엔진: 주기 판정"이 빠졌다(화면 상단 "판정 지연"이 사라짐)
        const NAMES: [&str; 3] = [
            "엔진: 뷰 선: 개수 — connected 하루 안",
            "엔진: 메모리 내역: 개수 — 선 MiB",
            "엔진: 점수: 개수 — 다룬 선",
        ];
        for n in NAMES {
            t.record(n, Duration::from_millis(600_000));
        }
        for i in 0..30u64 {
            let name: &'static str = Box::leak(format!("엔진: 시험: 개수 — {i}").into_boxed_str());
            t.record(name, Duration::from_millis(500_000 + i));
        }
        let top = t.to_json(15);
        let names: Vec<&str> = top
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["엔진: 주기 판정"]);
        // 센 값은 따로, 빠짐없이
        assert_eq!(t.counts_json().as_array().unwrap().len(), 33);
    }

    #[test]
    fn mean_mhz_skips_unfilled_slots() {
        use super::mean_mhz;
        // 채워진 두 칸만 평균 — 버퍼의 남은 칸(최대 0)은 세지 않는다
        let rows = [(1000, 3000, 3000), (2000, 3000, 2400), (0, 0, 0), (0, 0, 0)];
        assert_eq!(mean_mhz(&rows), Some((1500, 3000, 2700)));
        assert_eq!(mean_mhz(&[(0, 0, 0)]), None);
        assert_eq!(mean_mhz(&[]), None);
    }

    #[test]
    fn thread_cpu_time_counts_work_not_sleep() {
        use super::thread_cpu_time;
        use std::time::Duration;
        let Some(a) = thread_cpu_time() else { return };
        let mut x = 0u64;
        let t = std::time::Instant::now();
        while t.elapsed() < Duration::from_millis(60) {
            x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(7));
        }
        let b = thread_cpu_time().unwrap();
        assert!(
            b >= a + Duration::from_millis(20),
            "일한 시간이 잡혀야 한다: {:?}",
            b - a
        );
        std::thread::sleep(Duration::from_millis(200));
        let c = thread_cpu_time().unwrap();
        assert!(
            c - b < Duration::from_millis(100),
            "잠잔 시간은 세지 않는다: {:?}",
            c - b
        );
    }

    use judge::Level;
    #[test]
    fn engine_busy_ms_counts_while_guarded() {
        use super::{engine_busy_ms, mono_ms, BusyGuard, ENGINE_BUSY_SINCE};
        {
            ENGINE_BUSY_SINCE.store(mono_ms(), std::sync::atomic::Ordering::SeqCst);
            let _g = BusyGuard;
            std::thread::sleep(std::time::Duration::from_millis(120));
            assert!(engine_busy_ms() >= 100);
        }
        assert_eq!(engine_busy_ms(), 0);
    }
    #[test]
    fn first_crossing_notifies_even_without_chapter_change() {
        // 2장 65점(주의) → 알림 없음, 기록 없음
        assert!(!should_notify(None, Level::Watch, 2));
        // 같은 2장에서 75점(의심) → 처음 넘었으니 알림
        assert!(should_notify(None, Level::Suspicious, 2));
        // 알린 뒤 같은 장 → 알림 없음, 장이 오르면 알림
        assert!(!should_notify(Some(2), Level::Suspicious, 2));
        assert!(should_notify(Some(2), Level::Suspicious, 3));
    }
}

/// L066(30차 Q9-d): 실제 프로그램 설치가 보이는 미끼는 판정에 등록하지 않는다. 물러난 폴더는 World 에 둔다(화면 표시는 후속)
pub fn register_decoys(world: &mut World, dirs: Vec<String>) {
    let since = unix_to_filetime(world.engine_wall() - 30 * 86_400);
    let mut installs: Vec<(String, Vec<String>)> =
        graph::install::installs(&world.graph, since, 50, 300, |_| true)
            // 31차 Gemini Q3: 이름 조각만으로 미끼를 빼면 탈취 도구가 싸게 끈다 — 설치 파일이 유효 서명일 때만
            .map(|v| {
                v.into_iter()
                    .filter(|r| r.signer.is_some())
                    .map(|r| (r.image, r.files))
                    .collect()
            })
            .unwrap_or_default();
    // 설치로 잡히지 않은 설치(이름에 setup 없음)도 그 프로그램이 실행되면 보인다: 이름 조각이 든 실행 파일
    for c in decoy::CANDIDATES {
        installs.extend(ran_images_like(&world.graph, c.keyword, since));
    }
    // L070(30차 Q9-b): 지난번에 있던 미끼가 사라졌으면 사실로 남긴다(물러난 것은 빼고). 판단은 하지 않는다
    if let Some(prev) = &world.decoys_seen {
        let gone = decoy::vanished(prev, &dirs, &world.decoys_retired);
        for d in &gone {
            let _ = world.engine.record_event(
                "decoy_missing",
                2,
                format!("미끼 폴더가 사라졌습니다: {d} — 누가 지웠는지는 이 기록만으로 알 수 없습니다(사용자 정리·백신·다른 프로그램 모두 가능)"),
            );
        }
        if !gone.is_empty() {
            flush_events(world);
        }
    }
    world.decoys_seen = Some(dirs.clone());
    let (keep, retired) = decoy::retire_for_installs(dirs, &installs);
    world.decoys_retired = retired;
    judge::rules::set_decoy_dirs(keep);
}

/// 이 시각 이후 실행된(executed_as) 실행 파일 중 경로에 `kw` 가 든 것(최대 20개). 근거 목록용 — 쓴 파일은 비운다
fn ran_images_like(g: &graph::Store, kw: &str, since: i64) -> Vec<(String, Vec<String>)> {
    let pat = format!("%{}%", kw.replace(['%', '_'], ""));
    let Ok(mut st) = g.conn().prepare_cached(
        // 31차 Gemini Q3: 유효 서명이 있는 실행 파일만(이름에 'exodus' 가 든 아무 파일로 미끼를 끄지 못하게)
        "SELECT DISTINCT n.key FROM nodes n JOIN edges e ON e.src = n.id AND e.rel = 'executed_as' \
         WHERE n.kind = 'file' AND lower(n.key) LIKE ?1 AND e.ts >= ?2 \
           AND json_extract(n.attrs_json, '$.sig_status') = 'valid' LIMIT 20",
    ) else {
        return Vec::new();
    };
    st.query_map(rusqlite::params![pat, since], |r| r.get::<_, String>(0))
        .map(|rows| {
            rows.filter_map(|r| r.ok())
                .map(|k| (k, Vec::new()))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod judge_gap_tests {
    use super::*;

    /// diag-222: 판정이 빠르면 15초 간격 그대로, 느리면 판정 시간의 두 배를 쉰다(상한 180초)
    #[test]
    fn slow_judgment_gets_idle_time() {
        let s = Duration::from_secs;
        let ms = Duration::from_millis;
        assert_eq!(judge_min_gap(ms(400)), Duration::ZERO);
        assert_eq!(judge_min_gap(s(4)), Duration::ZERO);
        assert_eq!(judge_min_gap(s(14)), s(28));
        assert_eq!(judge_min_gap(s(62)), s(124));
        assert_eq!(judge_min_gap(s(200)), s(JUDGE_MAX_GAP_SECS));
        // 엔진이 판정에 쓰는 몫: 14초 판정 → 다음 신호는 끝난 뒤 28초 이후 → 많아야 1/3
        let took = s(14);
        let cycle = took + judge_min_gap(took);
        assert!(took.as_secs_f64() / cycle.as_secs_f64() <= 1.0 / 3.0 + 1e-9);
    }
}
