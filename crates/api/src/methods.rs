//! 메서드 목록과 파라미터 타입 (10차 3장). 권한(Role)과 멱등 키 요구를 메서드 표에 둔다.
//! 디스패처(svc)는 `Method::parse` 로 메서드를 알아보고, `role()` 로 권한을 확인하고, `params_of` 로 파라미터를 꺼낸다.

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, RpcError};
use crate::page::Cursor;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// 인증된 사용자(조회)
    User,
    /// 로컬 관리자 그룹(변경)
    Admin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    RpcHello,
    ConnectionsList,
    ConnectionsSubscribe,
    ListenersList,
    /// 시간대별 트래픽 요약(개편안 2판 1-4): { since_secs } → items[{hour, sent, recv, conns}]
    TrafficHourly,
    GraphNeighbors,
    GraphRewind,
    GraphTimeline,
    ProcessDetail,
    /// 프로그램 이름으로 프로세스 찾기(UI 명세 4판 3-9 명령 팔레트). 조회(사용자), 읽기만
    ProcessFind,
    /// 차단 기록(최근 차단된 연결과 막은 규칙 — 모든 공급자). 조회(사용자), 읽기만
    BlockedRecent,
    StoryToday,
    StoryExplain,
    /// 자동 조사(사용자 "지금과 같은 것을 할 수 있는 분석이 프로그램에 필요함" 2026-11-07): 사건 주인공의 실물 확인(PID·생성 시각·경로·명령줄),
    /// 서명, 브라우저 확장 보조 프로그램 등록 대조 → 판단과 권장 조치. 조회(사용자), DB 에 쓰지 않음
    StoryInvestigate,
    StoryEvents,
    /// 사건 추적(사용자 "분류된 사건에 대한 추적이 반듯이 필요함" 2026-11-07): 처리 상태를 **조사됨**으로만 올린다(화면이 자동 조사 뒤 부름).
    /// 조회 권한(사용자). 39차 Q3: 알림을 끄는 상태(조치함·닫힘)는 `story.triage_set`(관리자·승인 창) — 일반 권한의 공격자가
    /// 파이프로 자기 사건을 닫아 감시망을 끄지 못하게
    StoryTriage,
    /// 사건 추적: 조치함[정상·끊음·지켜보기]·닫힘으로 바꾸기. 변경 메서드(관리자, request_id, 승인 창)
    StoryTriageSet,
    /// 사건 하나의 처리 기록(최신 먼저). 조회(사용자)
    StoryTriageLog,
    EventsSubscribe,
    JudgeFeedbackNormal,
    JudgeBaselineStatus,
    PolicyValidate,
    PolicyDryrun,
    PolicyApply,
    PolicyConfirm,
    PolicyRollback,
    PolicyPause,
    PolicyReleaseAddressBlocks,
    PolicyHistory,
    PolicyList,
    CutPreview,
    CutApply,
    /// 긴급 차단(대시보드 개편안 3판 1-1): 전체 차단 + 좁은 예외, 기한부, 60초 확인
    EmergencyStart,
    EmergencyStop,
    /// 긴급 차단 연장(만료 시각만, 필터 그대로). 관리자, 승인 도우미
    EmergencyExtend,
    EmergencyStatus,
    /// 지금 열린 연결(UI 명세 4판 3-4): 연결 테이블을 요청 때 읽는다(DB 를 읽지 않음). 조회(사용자)
    ConnectionsOpen,
    /// 연결 하나 끊기(IPv4 TCP — SetTcpEntry DELETE_TCB). 관리자, 승인 도우미
    ConnectionsKill,
    RetentionGet,
    RetentionSet,
    SettingsGet,
    SettingsSet,
    /// 변경 승인 (18차 설계): 보기 모드 UI 가 변경을 맡겨 두고(stage), 승격된 승인 도우미가 서비스가 만든 요약을 보여 준 뒤 실행(commit)
    ChangeStage,
    ChangeGet,
    ChangeCommit,
    ChangeResult,
    /// 서비스 사건 목록 (A29): 파이프 가로채기·데이터 폴더 점유·끊기 결과 등. 조회(사용자)
    ServiceEvents,
    /// 수집 상태 한 줄(제안 C1): 마지막 사건 시각·기록 손실 구간·시계 변경. 조회(사용자)
    CollectorHealth,
    /// 설치 엑스레이 (기획서 14판 20-3): 최근 설치 한 번마다 한 일. 조회(사용자)
    InstallsList,
    /// AI 에이전트 감시 (기획서 14판 20-5): AI 도구별 통신한 곳·실행한 명령·만든 파일. 조회(사용자)
    AgentsList,
    /// 변경 장부 (17판 23-2 ③): 첫 실행 관찰 대상(프로세스 노드)과 자손이 만든 파일·자동 실행·접속. 조회(사용자 범위)
    LedgerGet,
    /// ACL 정책 관리: 네트워크 인터페이스 목록(별칭·설명·상태·이 PC 주소). 조회(사용자)
    NetInterfaces,
    /// 차단 목록 자동 차단: 막힌 것·푼 것·목록 상태. 조회(사용자)
    ThreatStatus,
    /// 켜기·끄기, 목록 하나 켜기·끄기. 관리자, 승인 도우미
    ThreatSet,
    /// 목록을 받는 데 쓰는 개인 키를 넣거나 지운다. 값은 어디에도 돌려주지 않는다
    ThreatKey,
    /// 막힌 것 하나 풀기 / 다시 막기. 관리자, 승인 도우미
    ThreatRelease,
}

impl Method {
    pub const ALL: &'static [(&'static str, Method)] = &[
        ("rpc.hello", Method::RpcHello),
        ("connections.list", Method::ConnectionsList),
        ("connections.subscribe", Method::ConnectionsSubscribe),
        ("listeners.list", Method::ListenersList),
        ("traffic.hourly", Method::TrafficHourly),
        ("graph.neighbors", Method::GraphNeighbors),
        ("graph.rewind", Method::GraphRewind),
        ("graph.timeline", Method::GraphTimeline),
        ("process.detail", Method::ProcessDetail),
        ("process.find", Method::ProcessFind),
        ("blocked.recent", Method::BlockedRecent),
        ("story.today", Method::StoryToday),
        ("story.explain", Method::StoryExplain),
        ("story.investigate", Method::StoryInvestigate),
        ("story.events", Method::StoryEvents),
        ("story.triage", Method::StoryTriage),
        ("story.triage_set", Method::StoryTriageSet),
        ("story.triage_log", Method::StoryTriageLog),
        ("installs.list", Method::InstallsList),
        ("agents.list", Method::AgentsList),
        ("ledger.get", Method::LedgerGet),
        ("net.interfaces", Method::NetInterfaces),
        ("events.subscribe", Method::EventsSubscribe),
        ("judge.feedback_normal", Method::JudgeFeedbackNormal),
        ("judge.baseline_status", Method::JudgeBaselineStatus),
        ("policy.validate", Method::PolicyValidate),
        ("policy.dryrun", Method::PolicyDryrun),
        ("policy.apply", Method::PolicyApply),
        ("policy.confirm", Method::PolicyConfirm),
        ("policy.rollback", Method::PolicyRollback),
        ("policy.pause", Method::PolicyPause),
        (
            "policy.release_address_blocks",
            Method::PolicyReleaseAddressBlocks,
        ),
        ("policy.history", Method::PolicyHistory),
        ("policy.list", Method::PolicyList),
        ("cut.preview", Method::CutPreview),
        ("cut.apply", Method::CutApply),
        ("emergency.start", Method::EmergencyStart),
        ("emergency.stop", Method::EmergencyStop),
        ("emergency.extend", Method::EmergencyExtend),
        ("emergency.status", Method::EmergencyStatus),
        ("connections.open", Method::ConnectionsOpen),
        ("connections.kill", Method::ConnectionsKill),
        ("retention.get", Method::RetentionGet),
        ("retention.set", Method::RetentionSet),
        ("settings.get", Method::SettingsGet),
        ("settings.set", Method::SettingsSet),
        ("change.stage", Method::ChangeStage),
        ("change.get", Method::ChangeGet),
        ("change.commit", Method::ChangeCommit),
        ("change.result", Method::ChangeResult),
        ("service.events", Method::ServiceEvents),
        ("collector.health", Method::CollectorHealth),
        ("threat.status", Method::ThreatStatus),
        ("threat.set", Method::ThreatSet),
        ("threat.key", Method::ThreatKey),
        ("threat.release", Method::ThreatRelease),
    ];

    pub fn parse(name: &str) -> Result<Method, RpcError> {
        Self::ALL
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, m)| *m)
            .ok_or_else(|| RpcError::with(ErrorCode::MethodNotFound, name))
    }
    pub fn name(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(_, m)| *m == self)
            .map(|(n, _)| *n)
            .unwrap()
    }
    /// 변경 메서드 = 관리자 + 멱등 키 필수
    pub fn role(self) -> Role {
        match self {
            Method::JudgeFeedbackNormal
            | Method::StoryTriageSet
            | Method::PolicyApply
            | Method::PolicyConfirm
            | Method::PolicyRollback
            | Method::PolicyPause
            | Method::PolicyReleaseAddressBlocks
            | Method::CutApply
            | Method::EmergencyStart
            | Method::EmergencyStop
            | Method::EmergencyExtend
            | Method::ConnectionsKill
            | Method::RetentionSet
            | Method::SettingsSet
            | Method::ThreatSet
            | Method::ThreatKey
            | Method::ThreatRelease
            | Method::ChangeGet
            | Method::ChangeCommit => Role::Admin,
            _ => Role::User,
        }
    }
    pub fn needs_request_id(self) -> bool {
        // change.get 은 관리자만 읽지만 바꾸지 않는다
        self.role() == Role::Admin && self != Method::ChangeGet
    }
    /// 승인 도우미를 거쳐 실행할 수 있는 변경 (확인 policy.confirm 은 도우미가 실행 직후 스스로 한다, change.* 는 중첩 금지)
    pub fn stageable(self) -> bool {
        matches!(
            self,
            Method::JudgeFeedbackNormal
                | Method::StoryTriageSet
                | Method::PolicyApply
                | Method::PolicyRollback
                | Method::PolicyPause
                | Method::PolicyReleaseAddressBlocks
                | Method::CutApply
                | Method::EmergencyStart
                | Method::EmergencyStop
                | Method::EmergencyExtend
                | Method::ConnectionsKill
                | Method::RetentionSet
                | Method::SettingsSet
                | Method::ThreatSet
                | Method::ThreatKey
                | Method::ThreatRelease
        )
    }
    pub fn is_subscription(self) -> bool {
        matches!(self, Method::ConnectionsSubscribe | Method::EventsSubscribe)
    }
}

/// 변경 메서드 공통: 멱등 키
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mutation {
    pub request_id: String,
}

pub fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// service.events (A29)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceEventsParams {
    #[serde(default = "default_service_events_since")]
    pub since_secs: i64,
    #[serde(default = "default_service_events_limit")]
    pub limit: usize,
}
fn default_service_events_since() -> i64 {
    7 * 86_400
}
fn default_service_events_limit() -> usize {
    50
}

/// 메서드별 파라미터
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyApplyParams {
    pub request_id: String,
    pub yaml: String,
    /// 서비스가 UI 확인을 받은 항목: [(정책 이름, "self"|"wide"|"svchost")]
    #[serde(default)]
    pub acknowledge: Vec<(String, String)>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyApplyReply {
    pub policy_id: i64,
    pub version: i64,
    pub filters: usize,
    pub confirm_deadline_ts: i64,
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_block_notice: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyRef {
    pub request_id: String,
    pub policy_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<i64>,
    /// policy.release_address_blocks 에서만: 주소 차단 필터 하나만 푼다(D036). 없으면 policy_id 의 것 전부(0 = 모든 정책)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_id: Option<u64>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyValidateParams {
    pub yaml: String,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidationReply {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub needs_ack: Vec<(String, String)>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoryEventsParams {
    #[serde(default)]
    pub since_ts: i64,
    /// "normal"(낮음 이상=전부) | "watch"(중간 이상) | "suspicious"(높음 이상) | "critical"(심각만)
    #[serde(default = "StoryEventsParams::default_level")]
    pub level_min: String,
    /// 처리 상태 필터: "open"(처리 안 한 사건 — 기본) | "done"(조치함·닫힘) | "all"
    #[serde(default = "StoryEventsParams::default_triage")]
    pub triage: String,
    #[serde(default = "StoryEventsParams::default_voice")]
    pub voice: String,
    #[serde(default)]
    pub cursor: Cursor,
}
impl StoryEventsParams {
    fn default_level() -> String {
        "watch".into()
    }
    fn default_voice() -> String {
        "plain".into()
    }
    fn default_triage() -> String {
        "open".into()
    }
}
/// story.triage
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriageParams {
    /// 이야기 뿌리
    pub root: i64,
    /// "investigated" 만(조치함·닫힘은 story.triage_set)
    pub state: String,
    /// state 가 acted 일 때 필수: "normal" | "cut" | "watch"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// 사용자 메모(200자까지)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}
/// story.triage_set: 조치함·닫힘으로 바꾸기(승인 창). 39차 Q3
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriageSetParams {
    pub request_id: String,
    /// 이야기 뿌리
    pub root: i64,
    /// "acted" | "closed"
    pub state: String,
    /// state 가 acted 일 때 필수: "normal" | "cut" | "watch"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// 사용자 메모(200자까지)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// 일괄 처리(UI 명세 4판 3-5): 같은 상태로 함께 바꿀 다른 뿌리들(50개까지) — 승인 창 한 번
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also: Vec<i64>,
}
/// story.triage_log
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriageLogParams {
    pub root: i64,
    #[serde(default = "TriageLogParams::default_limit")]
    pub limit: usize,
}
impl TriageLogParams {
    fn default_limit() -> usize {
        50
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockedRecentParams {
    #[serde(default = "BlockedRecentParams::default_limit")]
    pub limit: u32,
    /// 프로그램·주소·포트·규칙 이름 글자 거르기(대소문자 무시)
    #[serde(default)]
    pub q: String,
    /// 막은 규칙 종류만("ours"·"windows_firewall" …). 서비스가 고리 전체(최근 3,000건)에서 거른 뒤 limit 만큼 준다
    #[serde(default)]
    pub kind: Option<String>,
    /// 이 시각(unix 초) 이후만 — 화면의 "오늘만"
    #[serde(default)]
    pub since: Option<i64>,
    /// 이 정책으로 막힌 것만
    #[serde(default)]
    pub policy_id: Option<i64>,
}
/// blocked.recent 의 kind 로 받는 값(svc::dispatch::rule_kind 와 같은 낱말)
pub const BLOCKED_KINDS: &[&str] = &[
    "ours",
    "threat",
    "ours_unknown",
    "windows_firewall",
    "windows_service_hardening",
    "windows_app_isolation",
    "windows_other",
    "system",
    "other",
    "unknown",
];
impl BlockedRecentParams {
    fn default_limit() -> u32 {
        300
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessFindParams {
    /// 찾을 글자(실행 파일 이름 일부). 대소문자 무시
    pub q: String,
    #[serde(default = "ProcessFindParams::default_limit")]
    pub limit: u32,
}
impl ProcessFindParams {
    fn default_limit() -> u32 {
        10
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoryTodayParams {
    /// "YYYY-MM-DD" 로컬. 없으면 오늘
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    /// L030: 이 시각(FILETIME) 이후만. 화면은 "오늘"이면 지역 0시, "최근 24시간"이면 지금-24h. 없으면 지금-24h
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ts: Option<i64>,
    #[serde(default = "StoryEventsParams::default_voice")]
    pub voice: String,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdgeRef {
    pub edge_id: i64,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeQuery {
    pub node_id: i64,
    #[serde(default = "NodeQuery::default_depth")]
    pub max_depth: i64,
}
impl NodeQuery {
    fn default_depth() -> i64 {
        6
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimeRange {
    pub from_ts: i64,
    pub to_ts: i64,
    #[serde(default = "TimeRange::default_buckets")]
    pub buckets: usize,
}
impl TimeRange {
    fn default_buckets() -> usize {
        96
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvestigateParams {
    /// 이야기 뿌리(프로세스 또는 파일 노드)
    pub root: i64,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FeedbackNormalParams {
    pub request_id: String,
    pub root: i64,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CutParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub story_root: i64,
    #[serde(default)]
    pub also: Vec<String>,
}
/// change.stage: 맡길 변경 (method 는 stageable, params 는 그 메서드 검증을 통과해야 한다 — request_id 포함)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangeStageParams {
    pub method: String,
    pub params: serde_json::Value,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangeRef {
    pub change_id: String,
}
/// change.commit: 도우미가 보여 준 요약의 digest. 그사이 내용이 바뀌면(그래프가 자람 등) 거부한다
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangeCommitParams {
    pub request_id: String,
    pub change_id: String,
    pub digest: String,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Listed {
    #[serde(default)]
    pub cursor: Cursor,
}

/// 파라미터 공통 검증: 변경 메서드의 request_id(UUID) 존재, 페이지 상한, 메서드별 필드.
/// 반환: 정규화된 params (cursor.limit 자름)
pub fn validate_params(
    method: Method,
    params: &serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let mut p = if params.is_null() {
        serde_json::json!({})
    } else {
        params.clone()
    };
    if method.needs_request_id() {
        let rid = p
            .get("request_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| RpcError::with(ErrorCode::InvalidParams, "request_id(UUID) 필수"))?;
        if !is_uuid(rid) {
            return Err(RpcError::with(
                ErrorCode::InvalidParams,
                "request_id 는 UUID 형식",
            ));
        }
    }
    if let Some(c) = p.get("cursor") {
        let cur: Cursor = serde_json::from_value(c.clone())
            .map_err(|e| RpcError::with(ErrorCode::InvalidParams, format!("cursor: {e}")))?;
        p["cursor"] = serde_json::to_value(cur.normalized()).unwrap();
    }
    let check = |ok: bool, msg: &str| {
        if ok {
            Ok(())
        } else {
            Err(RpcError::with(ErrorCode::InvalidParams, msg))
        }
    };
    match method {
        Method::RpcHello => {
            let _: crate::rpc::Hello = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
        }
        Method::PolicyValidate | Method::PolicyDryrun => {
            let v: PolicyValidateParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check(
                !v.yaml.trim().is_empty() && v.yaml.len() <= 256 * 1024,
                "yaml 은 비어 있지 않고 256KB 이하",
            )?;
        }
        Method::PolicyApply => {
            let v: PolicyApplyParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check(
                !v.yaml.trim().is_empty() && v.yaml.len() <= 256 * 1024,
                "yaml 은 비어 있지 않고 256KB 이하",
            )?;
            check(
                v.acknowledge
                    .iter()
                    .all(|(_, k)| matches!(k.as_str(), "self" | "wide" | "svchost")),
                "acknowledge 종류는 self|wide|svchost",
            )?;
        }
        Method::PolicyConfirm => {
            let v: PolicyRef = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check(v.version.is_some(), "confirm 은 version 필수")?;
        }
        Method::PolicyRollback | Method::PolicyPause | Method::PolicyReleaseAddressBlocks => {
            let _: PolicyRef = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
        }
        Method::StoryEvents => {
            let v: StoryEventsParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check(
                matches!(
                    v.level_min.as_str(),
                    "normal" | "watch" | "suspicious" | "critical"
                ),
                "level_min 은 normal|watch|suspicious|critical",
            )?;
            check(
                matches!(v.voice.as_str(), "plain" | "expert" | "one_line"),
                "voice 는 plain|expert|one_line",
            )?;
            check(
                matches!(v.triage.as_str(), "open" | "done" | "all"),
                "triage 는 open|done|all",
            )?;
        }
        Method::StoryTriage => {
            let v: TriageParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check(
                v.state == "investigated",
                "state 는 investigated 만 (조치함·닫힘은 story.triage_set — 승인 창)",
            )?;
            check(
                v.note.as_ref().is_none_or(|n| n.chars().count() <= 200),
                "note 는 200자까지",
            )?;
        }
        Method::StoryTriageSet => {
            let v: TriageSetParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check(
                matches!(v.state.as_str(), "acted" | "closed"),
                "state 는 acted|closed",
            )?;
            check(
                v.state != "acted"
                    || matches!(v.action.as_deref(), Some("normal" | "cut" | "watch")),
                "acted 는 action(normal|cut|watch) 필수",
            )?;
            check(v.also.len() <= 50, "also 는 50개까지")?;
            check(
                v.note.as_ref().is_none_or(|n| n.chars().count() <= 200),
                "note 는 200자까지",
            )?;
        }
        Method::StoryTriageLog => {
            let v: TriageLogParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check((1..=200).contains(&v.limit), "limit 은 1~200")?;
        }
        Method::StoryToday => {
            let v: StoryTodayParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check(
                matches!(v.voice.as_str(), "plain" | "expert" | "one_line"),
                "voice 는 plain|expert|one_line",
            )?;
            if let Some(d) = &v.date {
                check(
                    d.len() == 10 && d.as_bytes()[4] == b'-' && d.as_bytes()[7] == b'-',
                    "date 는 YYYY-MM-DD",
                )?;
            }
        }
        Method::InstallsList => {
            let v: InstallsParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check((1..=100).contains(&v.limit), "limit 은 1~100")?;
            check((1..=30).contains(&v.days), "days 는 1~30")?;
        }
        Method::LedgerGet => {
            let _: LedgerParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
        }
        Method::AgentsList => {
            let v: AgentsParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check((1..=50).contains(&v.limit), "limit 은 1~50")?;
            check((1..=7).contains(&v.days), "days 는 1~7")?;
        }
        Method::StoryExplain => {
            let _: EdgeRef = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
        }
        Method::StoryInvestigate => {
            let _: InvestigateParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
        }
        Method::BlockedRecent => {
            let v: BlockedRecentParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check((1..=1000).contains(&v.limit), "limit 은 1~1000")?;
            check(v.q.chars().count() <= 128, "q 는 128자 이하")?;
            check(
                v.kind.as_deref().is_none_or(|k| BLOCKED_KINDS.contains(&k)),
                "kind 는 알려진 규칙 종류",
            )?;
            check(v.since.is_none_or(|t| t >= 0), "since 는 0 이상")?;
            check(v.policy_id.is_none_or(|p| p > 0), "policy_id 는 1 이상")?;
        }
        Method::ProcessFind => {
            let v: ProcessFindParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            let n = v.q.trim().chars().count();
            check((2..=64).contains(&n), "q 는 2~64자")?;
            check((1..=20).contains(&v.limit), "limit 은 1~20")?;
        }
        Method::GraphNeighbors | Method::GraphRewind | Method::ProcessDetail => {
            let v: NodeQuery = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check((1..=32).contains(&v.max_depth), "max_depth 는 1~32")?;
        }
        Method::GraphTimeline => {
            let v: TimeRange = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check(
                v.from_ts < v.to_ts && (1..=2_000).contains(&v.buckets),
                "from<to, buckets 1~2000",
            )?;
        }
        Method::JudgeFeedbackNormal => {
            let _: FeedbackNormalParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
        }
        Method::CutPreview | Method::CutApply => {
            let v: CutParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check(
                v.also.iter().all(|a| {
                    matches!(
                        a.as_str(),
                        "terminate" | "terminate_injected" | "quarantine" | "remove_autorun"
                    )
                }),
                "also 는 terminate|terminate_injected|quarantine|remove_autorun",
            )?;
        }
        Method::EmergencyStart => {
            let v: EmergencyStartParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check((1..=1440).contains(&v.minutes), "minutes 는 1~1440")?;
            check(v.remote_tools.len() <= 8, "remote_tools 는 8개까지")?;
            check(
                v.remote_tools.iter().all(|t| {
                    let l = t.to_ascii_lowercase();
                    t.len() <= 260
                        && l.ends_with(".exe")
                        && (l.as_bytes().get(1) == Some(&b':') || l.starts_with("\\\\"))
                }),
                "remote_tools 는 실행 파일 절대 경로(.exe)",
            )?;
        }
        Method::EmergencyStop => {
            let _: RequestOnly = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
        }
        Method::EmergencyExtend => {
            let v: EmergencyExtendParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check((1..=120).contains(&v.minutes), "minutes 는 1~120")?;
        }
        Method::ConnectionsList
        | Method::ListenersList
        | Method::NetInterfaces
        | Method::PolicyHistory
        | Method::PolicyList => {
            let _: Listed = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
        }
        Method::ConnectionsSubscribe
        | Method::EventsSubscribe
        | Method::JudgeBaselineStatus
        | Method::RetentionGet
        | Method::SettingsGet
        | Method::CollectorHealth
        | Method::TrafficHourly
        | Method::EmergencyStatus
        | Method::ConnectionsOpen => {}
        Method::ThreatStatus => {
            let v: ThreatStatusParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check((1..=1000).contains(&v.limit), "limit 은 1~1000")?;
        }
        Method::ThreatKey => {
            // 읽기 오류의 글에는 받은 값이 섞일 수 있어 그대로 돌려주지 않는다
            let v: ThreatKeyParams = serde_json::from_value(p.clone())
                .map_err(|_| RpcError::with(ErrorCode::InvalidParams, "feed 와 key(글자) 필요"))?;
            check(v.feed.len() <= 40, "feed 는 40자 이하")?;
            check(
                v.key.as_ref().is_none_or(|k| {
                    (16..=128).contains(&k.len()) && k.bytes().all(|c| c.is_ascii_alphanumeric())
                }),
                "키의 모양이 맞지 않습니다(영문자·숫자 16~128자)",
            )?;
        }
        Method::ThreatSet => {
            let v: ThreatSetParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check(
                v.feed.is_some() == v.enabled.is_some(),
                "feed 와 enabled 는 함께",
            )?;
            check(
                v.on.is_some() || v.apps.is_some() || v.names.is_some() || v.feed.is_some(),
                "바꿀 값 필요",
            )?;
            check(
                v.feed.as_ref().is_none_or(|f| f.len() <= 40),
                "feed 는 40자 이하",
            )?;
        }
        Method::ThreatRelease => {
            let v: ThreatReleaseParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            match v.kind.as_str() {
                "ip" => check(
                    v.value.parse::<std::net::IpAddr>().is_ok(),
                    "value 는 주소 하나",
                )?,
                "app" => check(v.value.len() <= 1024, "value 는 1024바이트 이하")?,
                "domain" => check(
                    (1..=1024).contains(&v.value.len()),
                    "value 는 1024바이트 이하",
                )?,
                _ => check(false, "kind 는 ip, domain 또는 app")?,
            }
        }
        Method::ConnectionsKill => {
            let v: ConnKillParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            let v4 = |a: &str| a.parse::<std::net::Ipv4Addr>().is_ok();
            check(v4(&v.laddr) && v4(&v.raddr), "IPv4 주소만 끊을 수 있습니다(Windows 가 IPv6 연결 하나를 끊는 기능을 제공하지 않음)")?;
            check(v.lport > 0 && v.rport > 0, "포트는 1~65535")?;
        }
        Method::ServiceEvents => {
            let v: ServiceEventsParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check(
                (1..=604_800).contains(&v.since_secs),
                "since_secs 는 1~604800",
            )?;
            check((1..=200).contains(&v.limit), "limit 은 1~200")?;
        }
        Method::ChangeStage => {
            let v: ChangeStageParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            let inner = Method::parse(&v.method)?;
            check(
                inner.stageable(),
                "맡길 수 없는 메서드 (policy.confirm·change.* 는 안 됨)",
            )?;
            // 안쪽 메서드 검증을 그대로 적용하고, 정규화된 결과로 바꿔 둔다
            p["params"] = validate_params(inner, &v.params)?;
        }
        Method::ChangeGet | Method::ChangeResult => {
            let v: ChangeRef = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check(is_uuid(&v.change_id), "change_id 는 UUID 형식")?;
        }
        Method::ChangeCommit => {
            let v: ChangeCommitParams = serde_json::from_value(p.clone())
                .map_err(|e| RpcError::with(ErrorCode::InvalidParams, e.to_string()))?;
            check(is_uuid(&v.change_id), "change_id 는 UUID 형식")?;
            check(
                v.digest.len() == 64 && v.digest.bytes().all(|c| c.is_ascii_hexdigit()),
                "digest 는 SHA-256 hex",
            )?;
        }
        Method::RetentionSet | Method::SettingsSet => {
            check(
                p.is_object() && p.as_object().unwrap().len() >= 2,
                "설정 값 필요",
            )?;
            // 첫 실행 관찰실 (17판 23-2 ①): 값이 있을 때만 검사 — 다른 설정만 바꾸는 호출은 그대로
            if let Some(v) = p.get("first_run_watch") {
                check(
                    matches!(v.as_str(), Some("off" | "notify" | "block")),
                    "first_run_watch 는 off|notify|block",
                )?;
            }
            if let Some(v) = p.get("first_run_minutes") {
                check(
                    matches!(v.as_u64(), Some(5 | 10 | 30)),
                    "first_run_minutes 는 5|10|30",
                )?;
            }
            // 33차 Gemini Q4: 사용자가 "내가 쓰는 원격 도구"로 표시한 도구(graph::remote::TOOLS 의 key). 이 도구의 세션 시작만 알림을 낮춘다
            if let Some(v) = p.get("remote_trusted_tools") {
                let ok = v.as_array().is_some_and(|a| {
                    a.len() <= 16
                        && a.iter().all(|x| {
                            x.as_str().is_some_and(|s| {
                                !s.is_empty()
                                    && s.len() <= 40
                                    && s.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
                            })
                        })
                });
                check(
                    ok,
                    "remote_trusted_tools 는 도구 이름(소문자·_) 16개까지의 배열",
                )?;
            }
        }
    }
    Ok(p)
}

/// threat.status
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatStatusParams {
    #[serde(default = "default_threat_limit")]
    pub limit: i64,
    /// 주소·프로그램 찾기(부분 일치). 막힌 적 없어도 주소를 그대로 적으면 목록에 올라 막는 중인지 나온다
    #[serde(default)]
    pub q: Option<String>,
}
fn default_threat_limit() -> i64 {
    300
}
/// threat.set
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatSetParams {
    pub request_id: String,
    #[serde(default)]
    pub on: Option<bool>,
    /// 서명 없는 프로그램 차단 켜기·끄기(목록 차단과 따로)
    #[serde(default)]
    pub apps: Option<bool>,
    /// 도메인 차단 켜기·끄기. 이 PC 의 이름 풀이(DNS) 규칙을 바꾼다. 목록 차단이 켜져 있어야 켤 수 있다
    #[serde(default)]
    pub names: Option<bool>,
    #[serde(default)]
    pub feed: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}
/// threat.key. `key` 가 없으면 지운다. 값이 기록에 찍히지 않게 Debug 를 두지 않는다
#[derive(Clone, Serialize, Deserialize)]
pub struct ThreatKeyParams {
    pub request_id: String,
    pub feed: String,
    #[serde(default)]
    pub key: Option<String>,
}
/// threat.release. `block` = 푼 것을 다시 막기
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatReleaseParams {
    pub request_id: String,
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub block: bool,
}

/// 알림 이름 (서버 → 클라이언트)
pub const NOTIFY_CONNECTIONS: &str = "connections.tick";
pub const NOTIFY_EVENT: &str = "events.new";

/// installs.list 파라미터: 최근 며칠(기본 7일), 최대 몇 건(기본 30)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InstallsParams {
    #[serde(default = "default_install_days")]
    pub days: u32,
    #[serde(default = "default_install_limit")]
    pub limit: u32,
}
/// ledger.get 파라미터: 관찰 대상 프로세스 노드
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerParams {
    pub node_id: i64,
}

/// agents.list 파라미터: 최근 며칠(기본 1일, 최대 7일 — 미리 계산 범위), 최대 몇 건(기본 20)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentsParams {
    #[serde(default = "default_agent_days")]
    pub days: u32,
    #[serde(default = "default_agent_limit")]
    pub limit: u32,
}
fn default_agent_days() -> u32 {
    1
}
fn default_agent_limit() -> u32 {
    20
}
fn default_install_days() -> u32 {
    7
}
fn default_install_limit() -> u32 {
    30
}

/// emergency.start (대시보드 개편안 3판 1-1)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmergencyStartParams {
    pub request_id: String,
    /// 기한(분). 기본 30
    #[serde(default = "default_emergency_minutes")]
    pub minutes: u32,
    /// 예외로 둘 원격 도구 실행 파일 경로(양방향 허용). RDP 는 지금 접속한 세션에서 자동으로 채운다
    #[serde(default)]
    pub remote_tools: Vec<String>,
}

fn default_emergency_minutes() -> u32 {
    30
}

/// connections.kill (UI 명세 4판 3-4): 지금 열린 IPv4 TCP 연결 하나. pid 가 다르면 서비스가 거절한다(그 사이 다른 연결로 바뀜)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnKillParams {
    pub request_id: String,
    pub laddr: String,
    pub lport: u16,
    pub raddr: String,
    pub rport: u16,
    pub pid: u32,
}

/// 긴급 차단 연장
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmergencyExtendParams {
    pub request_id: String,
    pub minutes: u32,
}

/// request_id 만 받는 변경(emergency.stop)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestOnly {
    pub request_id: String,
}
