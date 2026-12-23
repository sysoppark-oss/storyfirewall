//! engine: 정책 엔진 골격 (10차 검증 반영). OS 를 직접 만지지 않는다.
//!
//! 흐름: YAML → dsl 검증(규칙 1~9, needs_ack) → 전개 → 가드 → `WfpBackend::apply`(트랜잭션 1건)
//!       → DB 기록 → Applied(미확인) → 60초 안 confirm 없으면 자동 롤백(F19).
//! - 백업·롤백: 버전마다 specs 를 `policy_versions` 에. rollback 은 한 정책 단위.
//! - 스케줄: WFP 에 시간 조건이 없으므로 경계 시각에 필터를 넣고 뺀다. 단조 시계로 타이머, 벽시계는 경계 판정만.
//! - 틈 메우기: 활성 정책의 열린 조건(와일드카드 디렉터리·descendants_of 뿌리)에 ProcessStart 를 대조해
//!   같은 버전에 필터를 추가(버전은 안 올림). 정책당 필터 상한 2,000.
//! - 자가 치유 서킷 브레이커: 60초 창 5회 초과 → 1·2·4…초(상한 60초) 백오프, 멈추지 않음, 최상위 경보.
//!   사용자가 지우는 중인 필터는 콜백에서 구분한다.
//! - excluded_system: dsl 이 뺀 시스템 프로세스의 사건 구간 접속 주소를 `GraphQuery` 로 받아
//!   앱 조건 없는 주소 차단을 같은 정책에 추가. 기본 기한 24시간, 경고문·즉시 해제 가능(10차 Q4).
//! - 멱등: `request_id` 가 같으면 이전 결과를 돌려준다(10차 Q5).
//! - 재시작: `reconcile()` 이 BFE(`list_ours`)와 DB 를 대조 — 누락 재등록, 고아 제거 + 변조 사건.

pub mod backend;
pub mod clock;
pub mod store;

use std::collections::{HashMap, HashSet};

use dsl::expand::Resolver;
use policy::guard::Guard;
use policy::spec::{Action, BlockSpec, Direction, PortRange, V4Range, V6Prefix};

pub use backend::{GraphQuery, WfpBackend};
pub use clock::Clock;
pub use store::{EngineStore, FilterRow, PolicyRow, State};

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("dsl: {0}")]
    Dsl(#[from] dsl::DslError),
    #[error("검증 실패: {0:?}")]
    Invalid(Vec<String>),
    #[error("확인 필요: {0:?}")]
    NeedsAck(Vec<(String, dsl::Ack)>),
    #[error("가드 거부: {0}")]
    Guard(String),
    #[error("백엔드: {0}")]
    Backend(String),
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("정책 없음: {0}")]
    NotFound(i64),
    #[error("상태 오류: {0}")]
    BadState(String),
}
pub type Result<T> = std::result::Result<T, EngineError>;

pub const CONFIRM_SECS: i64 = 60;
pub const MAX_FILTERS_PER_POLICY: usize = 2_000;
pub const BREAKER_WINDOW_SECS: i64 = 60;
pub const BREAKER_MAX: usize = 5;
pub const BREAKER_BACKOFF_CAP_SECS: i64 = 60;
pub const EXCLUDED_ADDR_TTL_SECS: i64 = 24 * 3600;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Schedule {
    pub minutes: Vec<(u16, u16)>,
    pub days: Vec<String>,
    /// 만료 벽시각 (unix 초). None = 만료 없음
    pub expires_at: Option<i64>,
    pub notify_on_expire: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ApplyResult {
    pub policy_id: i64,
    pub version: i64,
    pub filters: usize,
    pub confirm_deadline: i64,
    pub warnings: Vec<String>,
    /// 10차 Q4: 앱 조건 없는 주소 차단이 포함됐을 때의 경고문
    pub address_block_notice: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct EventRecord {
    pub ts: i64,
    pub kind: String,
    pub severity: u8,
    pub detail: String,
}

/// 열린 조건 (틈 메우기 인덱스). 판별로 `open_conds` 표에 저장된다.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct OpenCond {
    policy_id: i64,
    version: i64,
    /// 소문자 디렉터리 접두 (와일드카드) 또는 뿌리 이미지(descendants_of)
    dir_prefixes: Vec<String>,
    root_images: Vec<String>,
    template: BlockSpec,
    terminate: bool,
}

pub struct Engine<'a> {
    pub store: EngineStore,
    backend: &'a mut dyn WfpBackend,
    graph: &'a dyn GraphQuery,
    clock: &'a dyn Clock,
    resolver: &'a dyn Resolver,
    guard: Guard,
    open_conds: Vec<OpenCond>,
    /// 우리가 지우는 중인 필터 (삭제 콜백에서 변조와 구분)
    removing: HashSet<u64>,
    /// 차단 목록 필터가 사라진 것을 이미 알렸는가(되살릴 때까지 같은 사건을 쌓지 않게)
    threat_missing_told: bool,
    /// 차단 목록 필터를 한 번에 몇 개까지 새로 걸 것인가. 실제 WFP 는 필터 하나에 십여 ms 가 걸려, 수백 개를 한 번에
    /// 걸면 그동안 엔진이 화면에 답하지 못한다(a31). 넘으면 새 것만 이만큼 걸고 `threat_more` 를 세운다
    pub threat_step: usize,
    /// 아직 걸 것이 남았다: `sync_threat` 를 다시 불러야 한다
    pub threat_more: bool,
    /// 다시 걸지 못한다고 이미 알린 정책
    unrestorable_told: HashSet<i64>,
    /// 기록에 실패해 되돌려 걸어 둔 필터(정책 → 번호). 막고는 있지만 기록에 없다. 다음에 그 정책을 바꾸거나 되살릴 때 함께 지운다
    strays: HashMap<i64, Vec<u64>>,
    /// 서킷 브레이커: 정책별 재등록 시각(단조 초)
    reregs: HashMap<i64, Vec<i64>>,
    backoff_until: HashMap<i64, i64>,
    backoff_step: HashMap<i64, u32>,
    /// 백오프 중 대기 중인 재등록 (정책, 필터 행)
    pending_rereg: Vec<(i64, FilterRow)>,
    /// 60초 확인 시한 (단조 초). 벽시계 조작으로 늘거나 줄지 않는다 (11차 Q3)
    confirm_mono: HashMap<i64, i64>,
    pub events: Vec<EventRecord>,
}

fn day_name(unix_secs: i64) -> &'static str {
    // 1970-01-01 은 목요일. 로컬 시각 초(Clock::local)를 받는다.
    const NAMES: [&str; 7] = ["thu", "fri", "sat", "sun", "mon", "tue", "wed"];
    NAMES[((unix_secs.div_euclid(86_400)) % 7) as usize]
}

impl<'a> Engine<'a> {
    pub fn new(
        conn: rusqlite::Connection,
        backend: &'a mut dyn WfpBackend,
        graph: &'a dyn GraphQuery,
        clock: &'a dyn Clock,
        resolver: &'a dyn Resolver,
        protected: &[&str],
    ) -> Result<Self> {
        let store = EngineStore::new(conn)?;
        Ok(Self {
            store,
            backend,
            graph,
            clock,
            resolver,
            guard: Guard::new(protected),
            open_conds: Vec::new(),
            removing: HashSet::new(),
            threat_missing_told: false,
            threat_step: usize::MAX,
            threat_more: false,
            unrestorable_told: HashSet::new(),
            strays: HashMap::new(),
            reregs: HashMap::new(),
            backoff_until: HashMap::new(),
            backoff_step: HashMap::new(),
            pending_rereg: Vec::new(),
            confirm_mono: HashMap::new(),
            events: Vec::new(),
        })
    }

    fn event(&mut self, kind: &str, severity: u8, detail: String) -> Result<()> {
        self.event_ref(kind, severity, detail, None)
    }

    fn event_ref(
        &mut self,
        kind: &str,
        severity: u8,
        detail: String,
        ref_json: Option<&str>,
    ) -> Result<()> {
        let ts = self.clock.wall();
        let id = self.store.insert_event(ts, kind, severity, &detail)?;
        if let Some(r) = ref_json {
            self.store.set_event_ref(id, r)?;
        }
        self.events.push(EventRecord {
            ts,
            kind: kind.into(),
            severity,
            detail,
        });
        Ok(())
    }

    /// 서비스가 남기는 사건 (끊기·종료 등). 저장 + 알림 대기열. `store.insert_event` 를 직접 쓰면 알림이 안 간다(A19 발견).
    pub fn record_event(&mut self, kind: &str, severity: u8, detail: String) -> Result<()> {
        self.event(kind, severity, detail)
    }

    /// 대상(프로세스 등)을 가리키는 서비스 사건 (A29: 파이프 가로채기 점유자 → 이야기·프로세스 상세로 잇는다)
    pub fn record_event_ref(
        &mut self,
        kind: &str,
        severity: u8,
        detail: String,
        ref_json: Option<String>,
    ) -> Result<()> {
        self.event_ref(kind, severity, detail, ref_json.as_deref())
    }

    /// 서비스 사건 목록 (A29)
    pub fn list_events(&self, since: i64, limit: usize) -> Result<Vec<store::StoredEvent>> {
        self.store.list_events(since, limit)
    }

    /// 검증만 (UI 의 policy.validate)
    pub fn validate(&self, yaml: &str) -> Result<dsl::Validation> {
        let doc = dsl::parse(yaml)?;
        Ok(dsl::validate(&doc))
    }

    /// 적용: 트랜잭션 1건. `acks` 는 UI 확인을 받은 항목(서비스가 붙인다).
    pub fn apply(
        &mut self,
        yaml: &str,
        acks: &[(String, dsl::Ack)],
        request_id: &str,
        actor: &str,
    ) -> Result<ApplyResult> {
        self.apply_with_source(yaml, acks, request_id, actor, None)
    }

    /// `source` 는 서비스만 붙인다(입력 YAML 에는 쓸 수 없음). `Some(Cut)` 이면 명시한 `process` 목록도 뿌리 이미지로 보고
    /// 새 자손을 보충한다 — 뿌리 파일이 사라져 descendants_of 를 쓸 수 없는 끊기(A19)를 위해.
    pub fn apply_with_source(
        &mut self,
        yaml: &str,
        acks: &[(String, dsl::Ack)],
        request_id: &str,
        actor: &str,
        source: Option<dsl::model::Source>,
    ) -> Result<ApplyResult> {
        self.apply_full(yaml, acks, request_id, actor, source, &[])
    }

    /// 끊기(A22): 서비스가 그래프에서 뽑은 주소 (누구, IP, 포트, 프로토콜 번호) 를 같은 판에 24시간 주소 차단으로 넣는다.
    pub fn apply_full(
        &mut self,
        yaml: &str,
        acks: &[(String, dsl::Ack)],
        request_id: &str,
        actor: &str,
        source: Option<dsl::model::Source>,
        extra_addresses: &[(String, String, u16, u8)],
    ) -> Result<ApplyResult> {
        if let Some(prev) = self.store.idempotent_lookup(request_id)? {
            return Ok(prev);
        }
        let mut doc = dsl::parse(yaml)?;
        for p in &mut doc.policies {
            p.source = source;
        }
        for p in &mut doc.policies {
            for (name, ack) in acks {
                if &p.name == name && !p.acknowledge.contains(ack) {
                    p.acknowledge.push(*ack);
                }
            }
        }
        let v = dsl::validate(&doc);
        if !v.errors.is_empty() {
            return Err(EngineError::Invalid(
                v.errors.iter().map(|e| e.to_string()).collect(),
            ));
        }
        if !v.needs_ack.is_empty() {
            return Err(EngineError::NeedsAck(v.needs_ack));
        }
        let first = doc
            .policies
            .first()
            .ok_or_else(|| EngineError::Invalid(vec!["정책 없음".into()]))?;
        // ACL 정책 관리(2026-11-06): 모든 정책에 ACL 번호(priority)가 있으면 "ACL" 묶음 하나 — 한 판·한 WFP 트랜잭션으로
        // 통째로 바꾸고 통째로 되돌린다. 번호가 없는 문서는 예전처럼 정책 1건만 받는다.
        // 결함 수정: 전에는 여러 정책 문서에서 첫 정책만 조용히 적용했다 → 이제 거부
        let acl = acl_set(&doc.policies)?;
        let record_name = if acl {
            ACL_RECORD_NAME.to_string()
        } else {
            first.name.clone()
        };
        let mut expanded = dsl::expand(first, self.resolver)?;
        if acl {
            for more in doc.policies.iter().skip(1) {
                let e = dsl::expand(more, self.resolver)?;
                expanded.specs.extend(e.specs);
                expanded.warnings.extend(e.warnings);
                expanded.excluded_system.extend(e.excluded_system);
            }
            expanded.schedule = None;
        }
        let mut warnings = expanded.warnings.clone();
        let mut specs = expanded.specs.clone();

        // 주소 차단 (앱 조건 없음, 24시간 기한, (IP, 포트, 프로토콜) 단위 — 16차 Q2: IP 통째 차단은 CDN 공용 IP 의 다른 서비스까지 끊는다)
        // ① excluded_system: 전개에서 빠진 시스템 프로세스가 사건 구간에 접속한 주소
        // ② extra_addresses: 서비스가 넘긴 주소(끊기: 주입당한 프로그램·대상 프로세스의 접속지 — 다른 프로세스로 옮겨 가도 같은 곳엔 못 닿게)
        let mut address_block_notice = None;
        let mut addrs: Vec<(String, String, u16, u8)> = Vec::new();
        for img in &expanded.excluded_system {
            for (ip, port, proto) in self.graph.event_addresses_of(img) {
                addrs.push((rules_file_name(img), ip, port, proto));
            }
        }
        for (who, ip, port, proto) in extra_addresses {
            addrs.push((who.clone(), ip.clone(), *port, *proto));
        }
        let mut seen_addr = HashSet::new();
        let mut addr_specs = Vec::new();
        for (who, ip, port, proto) in addrs {
            if !seen_addr.insert((ip.clone(), port, proto)) {
                continue;
            }
            let (v4, v6) = match ip.parse::<std::net::Ipv4Addr>() {
                Ok(a) => (vec![V4Range { lo: a, hi: a }], vec![]),
                Err(_) => match ip.parse::<std::net::Ipv6Addr>() {
                    Ok(a) => (
                        vec![],
                        vec![V6Prefix {
                            addr: a,
                            prefix: 128,
                        }],
                    ),
                    Err(_) => continue,
                },
            };
            addr_specs.push(BlockSpec {
                name: format!("{record_name} (주소 차단: {who})"),
                action: Action::Block,
                direction: Direction::Out,
                app_path: None,
                remote_v4: v4,
                remote_v6: v6,
                local_v4: vec![],
                local_v6: vec![],
                interface: None,
                remote_ports: vec![PortRange { lo: port, hi: port }],
                local_ports: vec![],
                protocols: vec![proto],
                weight: None,
                ip_family: None,
                emergency: false,
                threat: false,
                service: None,
            });
        }
        if !addr_specs.is_empty() {
            if !expanded.excluded_system.is_empty() {
                warnings.push(format!("[주소 차단] 시스템 프로세스 {:?} 는 막지 않고, 사건 구간에 접속한 주소만 24시간 차단합니다. 재부팅을 권고합니다", expanded.excluded_system));
            }
            warnings.push(format!(
                "[주소 차단] 주소 {}곳(주소·포트·프로토콜 단위)을 24시간 차단합니다",
                addr_specs.len()
            ));
            address_block_notice = Some("해당 주소가 공용 서버(CDN 등)일 경우 같은 포트를 쓰는 다른 프로그램의 통신도 함께 차단될 수 있습니다. 문제가 생기면 '즉시 차단 해제'를 누르십시오.".into());
            specs.extend(addr_specs);
        }
        // 가드: 전개 뒤에도 마지막으로 한 번 더
        for s in &specs {
            self.guard
                .check(s)
                .map_err(|e| EngineError::Guard(e.to_string()))?;
        }
        // 상한은 실제 WFP 필터 수로 센다 (명세 하나가 V4·V6 두 필터가 될 수 있다)
        let real: usize = specs.iter().map(|s| s.filter_count()).sum();
        if real > MAX_FILTERS_PER_POLICY {
            return Err(EngineError::Invalid(vec![format!(
                "정책당 필터 상한 {MAX_FILTERS_PER_POLICY} 초과: {real}"
            )]));
        }
        let schedule = expanded.schedule.as_ref().map(|s| Schedule {
            minutes: s.minutes.clone(),
            days: s.days.clone(),
            expires_at: s
                .expires_in_minutes
                .map(|m| self.clock.wall() + m as i64 * 60),
            notify_on_expire: s.on_expire == dsl::model::OnExpire::Notify,
        });
        let addr_expires_at = if address_block_notice.is_some() {
            Some(self.clock.wall() + EXCLUDED_ADDR_TTL_SECS)
        } else {
            None
        };

        // DB: 정책·버전 (백업 = 버전 행 자체)
        let now = self.clock.wall();
        let (policy_id, version) =
            self.store
                .new_version(&record_name, yaml, &specs, schedule.as_ref(), now, actor)?;
        // 활성 여부(스케줄 구간 안인가)
        let active = schedule.as_ref().map_or(true, |s| self.in_window(s));
        // 이전 판 → 새 판 을 한 WFP 트랜잭션으로 (11차 Q1: 보호 공백 없음). 실패하면 이전 판이 그대로 남는다.
        let prev_ids: Vec<u64> = self
            .store
            .filters_of(policy_id)?
            .iter()
            .map(|r| r.filter_id)
            .collect();
        let add: &[BlockSpec] = if active { &specs } else { &[] };
        let filters = match self.swap(policy_id, version, &prev_ids, add) {
            Ok(n) => n,
            Err(err) => {
                if version > 1 {
                    self.store.set_version(policy_id, version - 1)?;
                }
                return Err(err);
            }
        };
        let _ = addr_expires_at;
        let confirm_deadline = now + CONFIRM_SECS; // UI 표시용 벽시각
        self.confirm_mono
            .insert(policy_id, self.clock.mono() + CONFIRM_SECS);
        self.store
            .set_state(policy_id, State::Applied, Some(confirm_deadline))?;
        self.store.history(
            now,
            policy_id,
            "apply",
            actor,
            &format!("version {version}, filters {filters}, active {active}"),
        )?;
        // ACL 묶음은 와일드카드·자손 조건이 없다(acl_set 이 거부) — 보충할 열린 조건 없음. 첫 정책으로 예전 판의 조건만 내린다
        self.register_open_conds(policy_id, version, first, &expanded);
        let result = ApplyResult {
            policy_id,
            version,
            filters,
            confirm_deadline,
            warnings,
            address_block_notice,
        };
        self.store.idempotent_save(request_id, &result)?;
        Ok(result)
    }

    /// 우산 정책 (첫 실행 관찰실, 방식 나): 필터 없는 정책 1건을 **관리자 요청**으로 만든다. 일반 적용과 같이 Applied(60초 확인 대기)로
    /// 두고 F19(미확인 자동 롤백)·멱등 키·정책 기록을 그대로 따른다. 확인(Confirmed)된 뒤에만 `add_child_blocks` 가 그 아래에
    /// 기한부 경로 차단을 더할 수 있다. 우산을 되돌리거나·일시 중지하거나·지우면 그 아래 필터도 함께 내려간다(필터는 우산 정책 번호로 저장).
    pub fn apply_umbrella(
        &mut self,
        name: &str,
        note: &str,
        request_id: &str,
        actor: &str,
    ) -> Result<ApplyResult> {
        if let Some(prev) = self.store.idempotent_lookup(request_id)? {
            return Ok(prev);
        }
        if name.is_empty() || name.chars().count() > 64 {
            return Err(EngineError::Invalid(vec!["name 은 1~64자".into()]));
        }
        let now = self.clock.wall();
        let (policy_id, version) = self.store.new_version(name, note, &[], None, now, actor)?;
        // 이전 판에 남은 필터가 있으면 걷는다 — 새 판은 필터 없이 시작(되살린 우산 아래 옛 차단이 다시 살지 않게)
        let prev_ids: Vec<u64> = self
            .store
            .filters_of(policy_id)?
            .iter()
            .map(|r| r.filter_id)
            .collect();
        self.swap(policy_id, version, &prev_ids, &[])?;
        let confirm_deadline = now + CONFIRM_SECS;
        self.confirm_mono
            .insert(policy_id, self.clock.mono() + CONFIRM_SECS);
        self.store
            .set_state(policy_id, State::Applied, Some(confirm_deadline))?;
        self.store.history(
            now,
            policy_id,
            "apply",
            actor,
            &format!("version {version}, umbrella"),
        )?;
        let result = ApplyResult {
            policy_id,
            version,
            filters: 0,
            confirm_deadline,
            warnings: vec![],
            address_block_notice: None,
        };
        self.store.idempotent_save(request_id, &result)?;
        Ok(result)
    }

    /// 긴급 차단(대시보드 개편안 3판 1-1): `policy::emergency::plan` 명세를 기한부 정책 하나로 건다.
    /// - DSL·가드를 거치지 않는 유일한 "전체 차단" 경로. 명세는 모두 `emergency`(전용 Sublayer, 비영구)여야 하고,
    ///   허용은 프로그램·포트·주소 조건이 있어야 한다(전체 허용 금지) — 여기서 다시 확인한다.
    /// - 60초 확인(유지) 대상: 원격으로 접속한 관리자가 스스로를 잠갔으면 확인을 못 해 자동으로 되돌아간다.
    /// - 기한: `minutes`(1~1440). 연장은 같은 이름으로 다시 걸기(새 판).
    pub fn apply_emergency(
        &mut self,
        specs: &[BlockSpec],
        minutes: u32,
        request_id: &str,
        actor: &str,
    ) -> Result<ApplyResult> {
        if let Some(prev) = self.store.idempotent_lookup(request_id)? {
            return Ok(prev);
        }
        if !(1..=1440).contains(&minutes) {
            return Err(EngineError::Invalid(vec![
                "긴급 차단 기한은 1~1440분".into()
            ]));
        }
        if specs.is_empty() || !specs.iter().all(|s| s.emergency) {
            return Err(EngineError::Invalid(vec!["긴급 차단 명세가 아님".into()]));
        }
        if specs
            .iter()
            .any(|s| s.action == Action::Permit && s.is_empty_match())
        {
            return Err(EngineError::Guard(
                "긴급 차단 예외에 조건 없는 전체 허용".into(),
            ));
        }
        if !specs.iter().any(|s| s.action == Action::Block) {
            return Err(EngineError::Invalid(vec![
                "긴급 차단에 차단 명세가 없음".into()
            ]));
        }
        let now = self.clock.wall();
        let expires_at = now + i64::from(minutes) * 60;
        let schedule = Schedule {
            minutes: vec![],
            days: vec![],
            expires_at: Some(expires_at),
            notify_on_expire: true,
        };
        let name = policy::emergency::POLICY_NAME;
        let note = format!(
            "긴급 차단 {minutes}분 (예외 {}건)",
            specs.iter().filter(|s| s.action == Action::Permit).count()
        );
        let (policy_id, version) =
            self.store
                .new_version(name, &note, specs, Some(&schedule), now, actor)?;
        let prev_ids: Vec<u64> = self
            .store
            .filters_of(policy_id)?
            .iter()
            .map(|r| r.filter_id)
            .collect();
        let n = self.swap(policy_id, version, &prev_ids, specs)?;
        let confirm_deadline = now + CONFIRM_SECS;
        self.confirm_mono
            .insert(policy_id, self.clock.mono() + CONFIRM_SECS);
        self.store
            .set_state(policy_id, State::Applied, Some(confirm_deadline))?;
        self.store.history(
            now,
            policy_id,
            "apply",
            actor,
            &format!("version {version}, emergency until {expires_at}, filters {n}"),
        )?;
        self.event("emergency_on", 3, format!("{note} — {expires_at} 까지"))?;
        let result = ApplyResult {
            policy_id,
            version,
            filters: n,
            confirm_deadline,
            warnings: vec![],
            address_block_notice: None,
        };
        self.store.idempotent_save(request_id, &result)?;
        Ok(result)
    }

    /// 긴급 차단 연장(UI 명세 4판 3-1 [연장 30분]): 필터는 그대로 두고 만료 시각만 늦춘다.
    /// - 확인(유지)된 긴급 차단에만. 60초 확인 중이면 거부(확인 전 상태를 늘리지 않는다)
    /// - 한 번에 1~120분. 새 만료는 이 긴급 차단이 걸린 때부터 1440분(하루)을 넘지 않는다(누적 상한)
    /// - 멱등: 같은 request_id 면 처음 결과(새 만료 시각)를 돌려준다
    pub fn extend_emergency(&mut self, minutes: u32, request_id: &str, actor: &str) -> Result<i64> {
        if let Some(prev) = self.store.idempotent_lookup(request_id)? {
            // 연장 결과는 confirm_deadline 칸에 새 만료 시각을 담아 둔다(같은 멱등 표를 쓴다)
            return Ok(prev.confirm_deadline);
        }
        if !(1..=120).contains(&minutes) {
            return Err(EngineError::Invalid(vec!["연장은 1~120분".into()]));
        }
        let Some((id, version, exp, st)) = self.emergency_status()? else {
            return Err(EngineError::Invalid(vec![
                "걸린 긴급 차단이 없습니다".into()
            ]));
        };
        if st != State::Confirmed {
            return Err(EngineError::BadState(
                "확인(유지) 전에는 연장하지 않습니다".into(),
            ));
        }
        let row = self.store.policy(id)?.ok_or(EngineError::NotFound(id))?;
        let mut sch = row.schedule.clone().unwrap_or(Schedule {
            minutes: vec![],
            days: vec![],
            expires_at: None,
            notify_on_expire: true,
        });
        let now = self.clock.wall();
        // 45차 답변 Q5 수용: 연장을 거듭해도 이 긴급 차단이 걸린 때부터 하루(1440분)를 넘지 않는다(누적 상한).
        // 전에는 "지금부터 하루"라 연장을 계속하면 끝없이 늘릴 수 있었다(매번 승인 창은 뜬다)
        let started = self.store.version_ts(id, version)?.unwrap_or(now);
        let cap = (now + 1440 * 60).min(started + 1440 * 60);
        let new_exp = (exp.max(now) + i64::from(minutes) * 60).min(cap);
        if new_exp <= exp {
            return Err(EngineError::Invalid(vec![
                "이미 최대 기한(하루)입니다".into()
            ]));
        }
        sch.expires_at = Some(new_exp);
        self.store.set_schedule(id, version, &sch)?;
        self.store.history(
            now,
            id,
            "extend",
            actor,
            &format!("emergency until {exp} -> {new_exp}"),
        )?;
        self.event(
            "emergency_extended",
            2,
            format!("긴급 차단을 {minutes}분 늘렸습니다 — {new_exp} 까지"),
        )?;
        self.store.idempotent_save(
            request_id,
            &ApplyResult {
                policy_id: id,
                version,
                filters: 0,
                confirm_deadline: new_exp,
                warnings: vec![],
                address_block_notice: None,
            },
        )?;
        Ok(new_exp)
    }

    /// 지금 걸린 긴급 차단(Applied·Confirmed): (정책 번호, 판, 만료 시각, 상태)
    pub fn emergency_status(&self) -> Result<Option<(i64, i64, i64, State)>> {
        for st in [State::Applied, State::Confirmed] {
            for row in self.store.policies_in(st)? {
                if row.name == policy::emergency::POLICY_NAME {
                    let exp = row
                        .schedule
                        .as_ref()
                        .and_then(|s| s.expires_at)
                        .unwrap_or(0);
                    return Ok(Some((row.id, row.version, exp, st)));
                }
            }
        }
        Ok(None)
    }

    /// 확인된 우산 정책 아래에 기한부 경로 차단을 더한다 (자동 집행). 새 정책을 만들지 않는다 — 사람이 확인한 우산의 범위 안에서만.
    /// 조건: 우산이 Confirmed, 기한이 미래, 명세는 모두 실행 파일 경로가 있는 차단, 시스템 핵심 프로세스 아님, 가드 통과.
    /// 정책 기록: 우산 정책 번호로 `child_block` (행위자 = 호출자, 결과 = 무엇을·언제까지·필터 번호)
    pub fn add_child_blocks(
        &mut self,
        parent: i64,
        specs: &[BlockSpec],
        expires_at: i64,
        actor: &str,
        note: &str,
    ) -> Result<Vec<u64>> {
        let row = self
            .store
            .policy(parent)?
            .ok_or(EngineError::NotFound(parent))?;
        if row.state != State::Confirmed {
            return Err(EngineError::BadState(format!(
                "우산 정책이 확인된 상태가 아님: {:?}",
                row.state
            )));
        }
        let now = self.clock.wall();
        if expires_at <= now {
            return Err(EngineError::Invalid(vec!["기한이 이미 지났습니다".into()]));
        }
        if specs.is_empty() {
            return Ok(vec![]);
        }
        for s in specs {
            let Some(app) = s.app_path.as_deref() else {
                return Err(EngineError::Invalid(vec![
                    "자동 차단은 실행 파일 경로 조건이 있어야 합니다".into(),
                ]));
            };
            if s.action != Action::Block {
                return Err(EngineError::Invalid(vec!["자동 차단은 차단만".into()]));
            }
            if dsl::validate::is_system_image(app) {
                return Err(EngineError::Guard(format!(
                    "시스템 핵심 프로세스: {}",
                    rules_file_name(app)
                )));
            }
            self.guard
                .check(s)
                .map_err(|e| EngineError::Guard(e.to_string()))?;
        }
        let add: Vec<BlockSpec> = specs.iter().flat_map(|s| s.split_family()).collect();
        let have = self.store.filters_of(parent)?.len();
        if have + add.len() > MAX_FILTERS_PER_POLICY {
            return Err(EngineError::Invalid(vec![format!(
                "정책당 필터 상한 {MAX_FILTERS_PER_POLICY} 초과"
            )]));
        }
        self.fresh(&[])?;
        let add: Vec<_> = add.into_iter().map(|s| (s, Some(expires_at))).collect();
        let ids = self.commit_filters(parent, row.version, &[], &[], &add)?;
        self.store.history(
            now,
            parent,
            "child_block",
            actor,
            &format!("{note} until {expires_at} filters {ids:?}"),
        )?;
        Ok(ids)
    }

    /// 필터 교체의 유일한 경로: `remove` 를 지우고 `add` 를 넣는 것을 한 WFP 트랜잭션 + 한 DB 트랜잭션으로.
    /// 주소 차단 명세의 기한은 그 판이 만들어진 시각 + 24시간. 이미 지났으면 넣지 않는다(영구 차단 방지).
    fn swap(
        &mut self,
        policy_id: i64,
        version: i64,
        remove: &[u64],
        add: &[BlockSpec],
    ) -> Result<usize> {
        let vts = self
            .store
            .version_ts(policy_id, version)?
            .unwrap_or_else(|| self.clock.wall());
        let addr_exp = vts + EXCLUDED_ADDR_TTL_SECS;
        let now = self.clock.wall();
        // 명세 1개 = 필터 1개 가 되도록 주소 체계별로 나눈다 (A26 접점: 실제 WFP 는 주소 조건 없는 명세를 V4·V6 둘로 만든다)
        let add: Vec<BlockSpec> = add
            .iter()
            .filter(|s| !(is_address_block(s) && now >= addr_exp))
            .flat_map(|s| s.split_family())
            .collect();
        if remove.is_empty() && add.is_empty() {
            return Ok(0);
        }
        let remove = &self.fresh(remove)?[..];
        for id in remove {
            if self
                .store
                .filter(*id)?
                .is_some_and(|r| r.policy_id != policy_id)
            {
                return Err(EngineError::Backend(
                    "필터 번호가 그사이 바뀌었습니다. 다시 해 주세요".into(),
                ));
            }
        }
        let add: Vec<_> = add
            .into_iter()
            .map(|s| {
                let exp = is_address_block(&s).then_some(addr_exp);
                (s, exp)
            })
            .collect();
        let ids = self.commit_filters(policy_id, version, remove, &[], &add)?;
        Ok(ids.len())
    }

    /// `remove` 를 지우고 `add`(명세 하나 = 필터 하나, 기한)를 넣은 뒤 기록한다. `dead` = 필터는 이미 없고 줄만 남은 것.
    /// 기록에 실패하면 WFP 도 되돌린다 — 기록에 없는 필터가 쌓이거나 두 판이 함께 걸리지 않게
    fn commit_filters(
        &mut self,
        policy_id: i64,
        version: i64,
        remove: &[u64],
        dead: &[u64],
        add: &[(BlockSpec, Option<i64>)],
    ) -> Result<Vec<u64>> {
        let mut old = Vec::new();
        for id in remove {
            if let Some(r) = self.store.filter(*id)? {
                old.extend(r.spec.split_family());
            }
        }
        let strays = self.strays.get(&policy_id).cloned().unwrap_or_default();
        let gone: Vec<u64> = remove.iter().chain(&strays).copied().collect();
        let specs: Vec<BlockSpec> = add.iter().map(|x| x.0.clone()).collect();
        self.removing.extend(gone.iter().copied());
        let res = self.backend.replace(&gone, &specs);
        for id in &gone {
            self.removing.remove(id);
        }
        let ids = res.map_err(EngineError::Backend)?;
        self.strays.remove(&policy_id);
        let write = || -> Result<()> {
            if ids.len() != add.len() {
                return Err(EngineError::Backend(format!(
                    "필터 수 불일치 {} != {}",
                    ids.len(),
                    add.len()
                )));
            }
            let tx = self.store.conn.unchecked_transaction()?;
            for id in remove.iter().chain(dead) {
                tx.execute("DELETE FROM wfp_filters WHERE filter_id = ?1", [*id as i64])?;
            }
            for (id, (s, exp)) in ids.iter().zip(add) {
                EngineStore::insert_filter_tx(&tx, *id, policy_id, version, s, *exp)?;
            }
            tx.commit()?;
            Ok(())
        };
        if let Err(e) = write() {
            // 되돌려 건 것은 번호가 달라 기록과 맞지 않는다. 못 되돌렸으면 새로 건 것이 그대로 남아 있다
            let left = self.backend.replace(&ids, &old).unwrap_or(ids);
            if !left.is_empty() {
                self.strays.insert(policy_id, left);
            }
            return Err(e);
        }
        self.record_keys(&ids);
        Ok(ids)
    }

    /// 필터만 지운다 (정책 무관, 주소 차단 만료 등)
    fn drop_filters(&mut self, ids: &[u64]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let ids = &self.fresh(ids)?[..];
        self.removing.extend(ids.iter().copied());
        let res = self.backend.replace(ids, &[]);
        for id in ids {
            self.removing.remove(id);
        }
        res.map_err(EngineError::Backend)?;
        self.store.delete_filters(ids)?;
        Ok(())
    }

    /// 기록에 없이 걸려 있는 이 정책의 필터를 지운다
    fn drop_strays(&mut self, policy_id: i64) -> Result<()> {
        if let Some(ids) = self.strays.get(&policy_id) {
            self.backend
                .replace(ids, &[])
                .map_err(EngineError::Backend)?;
            self.strays.remove(&policy_id);
        }
        Ok(())
    }

    fn uninstall_policy(&mut self, policy_id: i64) -> Result<usize> {
        let ids: Vec<u64> = self
            .store
            .filters_of(policy_id)?
            .iter()
            .map(|r| r.filter_id)
            .collect();
        self.drop_filters(&ids)?;
        self.drop_strays(policy_id)?;
        Ok(ids.len())
    }

    pub fn confirm(&mut self, policy_id: i64, version: i64, actor: &str) -> Result<()> {
        let row = self
            .store
            .policy(policy_id)?
            .ok_or(EngineError::NotFound(policy_id))?;
        if row.version != version {
            return Err(EngineError::BadState(format!(
                "버전 불일치 {} != {version}",
                row.version
            )));
        }
        if row.state != State::Applied {
            return Err(EngineError::BadState(format!(
                "{:?} 상태에서는 confirm 불가",
                row.state
            )));
        }
        if self
            .confirm_mono
            .get(&policy_id)
            .map_or(true, |d| self.clock.mono() >= *d)
        {
            return Err(EngineError::BadState("확인 시한(60초)이 지났습니다".into()));
        }
        self.confirm_mono.remove(&policy_id);
        self.store.set_state(policy_id, State::Confirmed, None)?;
        self.store
            .history(self.clock.wall(), policy_id, "confirm", actor, "")?;
        Ok(())
    }

    /// 특정 판으로 되돌리기 (None = 제거). 판 교체는 한 트랜잭션.
    pub fn rollback(&mut self, policy_id: i64, to_version: Option<i64>, actor: &str) -> Result<()> {
        let row = self
            .store
            .policy(policy_id)?
            .ok_or(EngineError::NotFound(policy_id))?;
        self.open_conds.retain(|c| c.policy_id != policy_id);
        self.confirm_mono.remove(&policy_id);
        let cur: Vec<u64> = self
            .store
            .filters_of(policy_id)?
            .iter()
            .map(|r| r.filter_id)
            .collect();
        match to_version {
            None => {
                let n = cur.len();
                self.drop_filters(&cur)?;
                self.drop_strays(policy_id)?;
                self.store.delete_open_conds(policy_id)?;
                self.store.set_state(policy_id, State::RolledBack, None)?;
                self.store.history(
                    self.clock.wall(),
                    policy_id,
                    "rollback",
                    actor,
                    &format!("removed {n}"),
                )?;
            }
            Some(v) => {
                let specs = self
                    .store
                    .version_specs(policy_id, v)?
                    .ok_or(EngineError::NotFound(v))?;
                let n = self.swap(policy_id, v, &cur, &specs)?;
                self.store.set_version(policy_id, v)?;
                self.store.set_state(policy_id, State::Confirmed, None)?;
                // 그 판의 틈 메우기도 되살린다 (이전에는 재시작 전까지 사라졌다)
                self.restore_open_cond(policy_id, v);
                self.store.history(
                    self.clock.wall(),
                    policy_id,
                    "rollback",
                    actor,
                    &format!("to version {v}, filters {n} (was {})", row.version),
                )?;
            }
        }
        Ok(())
    }

    pub fn remove(&mut self, policy_id: i64, actor: &str) -> Result<()> {
        self.uninstall_policy(policy_id)?;
        self.open_conds.retain(|c| c.policy_id != policy_id);
        self.store.delete_open_conds(policy_id)?;
        self.store.set_state(policy_id, State::Removed, None)?;
        self.store
            .history(self.clock.wall(), policy_id, "remove", actor, "")?;
        Ok(())
    }

    /// 사용자가 "일시 중지": 필터 제거, 재등록 중단
    pub fn pause(&mut self, policy_id: i64, actor: &str) -> Result<()> {
        self.uninstall_policy(policy_id)?;
        self.pending_rereg.retain(|(p, _)| *p != policy_id);
        self.store.set_state(policy_id, State::Paused, None)?;
        self.store
            .history(self.clock.wall(), policy_id, "pause", actor, "")?;
        Ok(())
    }

    /// 10차 Q4: 주소 차단 즉시 해제 (정책은 유지)
    /// 기한부 주소 차단 필터를 지금 푼다. policy_id 0 = 모든 정책(UI "주소 차단 모두 해제").
    /// 27차 결함: 전에는 0 을 그대로 정책 번호로 찾아 늘 0건이었다(필터는 실제 정책 번호로 저장된다)
    /// 지금 걸려 있는 기한부 주소 차단 필터 수(모든 정책)
    pub fn address_block_count(&self) -> Result<usize> {
        Ok(self.address_blocks()?.len())
    }

    /// 지금 걸려 있는 기한부 주소 차단 필터(모든 정책). D036: 화면이 "무엇을 해제하는지" 보인다
    pub fn address_blocks(&self) -> Result<Vec<FilterRow>> {
        // 우산 아래 기한부 경로 차단(add_child_blocks)도 기한이 있지만 "주소 차단"이 아니다 — 주소 차단 목록·일괄 해제에서 뺀다
        Ok(self
            .store
            .all_filters()?
            .into_iter()
            .filter(|r| r.expires_at.is_some() && is_address_block(&r.spec))
            .collect())
    }

    /// 주소 차단 필터 하나만 지금 푼다(D036 줄마다 "해제"). 기한부 주소 차단이 아니면 거부
    pub fn release_address_block(&mut self, filter_id: u64, actor: &str) -> Result<usize> {
        let Some(row) = self.store.filter(filter_id)? else {
            return Ok(0);
        };
        if row.expires_at.is_none() {
            return Err(EngineError::Invalid(vec![format!(
                "주소 차단 필터가 아님: {filter_id}"
            )]));
        }
        self.drop_filters(&[filter_id])?;
        self.store.history(
            self.clock.wall(),
            row.policy_id,
            "release_address_blocks",
            actor,
            "1",
        )?;
        Ok(1)
    }

    pub fn release_address_blocks(&mut self, policy_id: i64, actor: &str) -> Result<usize> {
        let all = if policy_id == 0 {
            self.store.all_filters()?
        } else {
            self.store.filters_of(policy_id)?
        };
        let rows: Vec<FilterRow> = all
            .into_iter()
            .filter(|r| r.expires_at.is_some() && is_address_block(&r.spec))
            .collect();
        let ids: Vec<u64> = rows.iter().map(|r| r.filter_id).collect();
        self.drop_filters(&ids)?;
        self.store.history(
            self.clock.wall(),
            policy_id,
            "release_address_blocks",
            actor,
            &format!("{}", ids.len()),
        )?;
        Ok(ids.len())
    }

    fn in_window(&self, s: &Schedule) -> bool {
        if let Some(exp) = s.expires_at {
            if self.clock.wall() >= exp {
                return false;
            }
        }
        // 요일·분은 로컬 시각으로 (만료는 UTC)
        let wall = self.clock.local();
        if s.minutes.is_empty() && s.days.is_empty() {
            return true;
        }
        if !s.days.is_empty() && !s.days.iter().any(|d| d == day_name(wall)) {
            return false;
        }
        if s.minutes.is_empty() {
            return true;
        }
        let m = ((wall.rem_euclid(86_400)) / 60) as u16;
        s.minutes.iter().any(|(a, b)| *a <= m && m < *b)
    }

    /// 타이머 틱 (1분마다 + 이벤트 때). 확인 시한·스케줄 경계·만료·백오프 재등록.
    pub fn tick(&mut self) -> Result<()> {
        let wall = self.clock.wall();
        let mono = self.clock.mono();
        // 1) 60초 미확인 → 자동 롤백 (단조 시계. 시한 기록이 없으면 = 재시작 뒤 → 즉시 롤백)
        for row in self.store.policies_in(State::Applied)? {
            if self.confirm_mono.get(&row.id).map_or(true, |d| mono >= *d) {
                self.rollback(row.id, None, "system:confirm-timeout")?;
                self.event(
                    "policy_auto_rollback",
                    2,
                    format!(
                        "정책 {} 이(가) 60초 안에 확인되지 않아 되돌렸습니다",
                        row.name
                    ),
                )?;
            }
        }
        // 2) 만료·스케줄 경계 (확인 대기 중인 정책도 경계는 지킨다)
        let mut rows = self.store.policies_in(State::Confirmed)?;
        rows.extend(self.store.policies_in(State::Applied)?);
        for row in rows {
            let Some(sch) = row.schedule.clone() else {
                continue;
            };
            if sch.expires_at.map_or(false, |e| wall >= e) {
                self.uninstall_policy(row.id)?;
                self.open_conds.retain(|c| c.policy_id != row.id);
                self.store.delete_open_conds(row.id)?;
                self.store.set_state(row.id, State::Expired, None)?;
                if sch.notify_on_expire {
                    self.event("policy_expired", 1, format!("정책 {} 만료", row.name))?;
                }
                continue;
            }
            if let Some(e) = sch.expires_at {
                if e - wall <= 600 && e - wall > 540 {
                    self.event(
                        "policy_expiring",
                        1,
                        format!("정책 {} 10분 뒤 만료", row.name),
                    )?;
                }
            }
            let want = self.in_window(&sch);
            let have = !self.store.filters_of(row.id)?.is_empty();
            if want && !have {
                let specs = self
                    .store
                    .version_specs(row.id, row.version)?
                    .unwrap_or_default();
                let n = self.swap(row.id, row.version, &[], &specs)?;
                self.store
                    .history(wall, row.id, "schedule_on", "system", &format!("{n}"))?;
            } else if !want && have {
                let n = self.uninstall_policy(row.id)?;
                self.store
                    .history(wall, row.id, "schedule_off", "system", &format!("{n}"))?;
            }
        }
        // 3) 주소 차단 24시간 만료
        // 우산 아래 기한부 경로 차단(add_child_blocks)도 여기서 만료 — 우산 정책 기록에 남긴다
        let expired = self.store.filters_expired(wall)?;
        let (addr, child): (Vec<FilterRow>, Vec<FilterRow>) =
            expired.into_iter().partition(|r| is_address_block(&r.spec));
        if !addr.is_empty() {
            let ids: Vec<u64> = addr.iter().map(|r| r.filter_id).collect();
            self.drop_filters(&ids)?;
            self.event(
                "address_block_expired",
                1,
                format!("주소 차단 {}건 24시간 만료", ids.len()),
            )?;
        }
        if !child.is_empty() {
            let ids: Vec<u64> = child.iter().map(|r| r.filter_id).collect();
            self.drop_filters(&ids)?;
            let mut by_policy: HashMap<i64, Vec<u64>> = HashMap::new();
            for r in &child {
                by_policy.entry(r.policy_id).or_default().push(r.filter_id);
            }
            for (pid, fs) in by_policy {
                self.store.history(
                    wall,
                    pid,
                    "child_expired",
                    "system:expire",
                    &format!("filters {fs:?}"),
                )?;
            }
            self.event(
                "child_block_expired",
                1,
                format!("기한부 실행 파일 차단 {}건 만료", ids.len()),
            )?;
        }
        // 4) 물리 상한 (12차 Q6) — 하루 한 번이면 충분하지만 틱마다 해도 싸다
        self.store.enforce_caps(wall)?;
        // 5) 백오프가 풀린 재등록
        let due: Vec<(i64, FilterRow)> = self
            .pending_rereg
            .iter()
            .filter(|(p, _)| self.backoff_until.get(p).map_or(true, |u| mono >= *u))
            .cloned()
            .collect();
        self.pending_rereg
            .retain(|(p, _)| self.backoff_until.get(p).map_or(false, |u| mono < *u));
        for (policy_id, row) in due {
            self.reregister(policy_id, row)?;
        }
        Ok(())
    }

    /// 다음에 깨어날 때까지의 초 (11차 Q2). 확인 시한·백오프·스케줄 경계·만료·주소 차단 기한 중 가장 이른 것,
    /// 1~60초로 자른다(60초 상한은 놓친 이벤트에 대한 안전망). 서비스는 이만큼 자고 `tick()`.
    pub fn next_wakeup(&self) -> Result<i64> {
        let wall = self.clock.wall();
        let mono = self.clock.mono();
        let mut best: i64 = 60;
        let mut consider = |d: i64| {
            if d < best {
                best = d;
            }
        };
        for d in self.confirm_mono.values() {
            consider(d - mono);
        }
        for d in self.backoff_until.values() {
            if *d > mono {
                consider(d - mono);
            }
        }
        let mut rows = self.store.policies_in(State::Confirmed)?;
        rows.extend(self.store.policies_in(State::Applied)?);
        for row in rows {
            let Some(sch) = row.schedule else { continue };
            if let Some(e) = sch.expires_at {
                consider(e - wall);
                consider(e - 600 - wall); // 10분 전 알림
            }
            // 경계는 로컬 시각 기준 (차이만 쓰므로 오프셋은 상쇄된다)
            let local = self.clock.local();
            let day_start = local - local.rem_euclid(86_400);
            for (a, b) in &sch.minutes {
                for m in [*a, *b] {
                    for day in [0i64, 1] {
                        let t = day_start + day * 86_400 + m as i64 * 60;
                        if t > local {
                            consider(t - local);
                        }
                    }
                }
            }
            if !sch.days.is_empty() {
                consider(day_start + 86_400 - local); // 요일 경계 = 로컬 자정
            }
        }
        for f in self.store.all_filters()? {
            if let Some(e) = f.expires_at {
                consider(e - wall);
            }
        }
        Ok(best.clamp(1, 60))
    }

    /// 절전·최대 절전에서 깨어남 (WM_POWERBROADCAST / PBT_APMRESUMEAUTOMATIC). 단조 시계가 멈춰 있었을 수 있으므로
    /// 벽시계 기준 판정(스케줄·만료)을 즉시 다시 한다. 확인 창은 단조 기준 그대로.
    pub fn on_resume(&mut self) -> Result<()> {
        self.event(
            "power_resume",
            0,
            "절전에서 깨어나 스케줄을 다시 평가합니다".into(),
        )?;
        self.tick()
    }

    /// 시스템 시각 변경 (WM_TIMECHANGE). 스케줄 경계를 즉시 다시 평가.
    pub fn on_time_changed(&mut self) -> Result<()> {
        self.event(
            "time_changed",
            1,
            "시스템 시각이 바뀌어 스케줄을 다시 평가합니다".into(),
        )?;
        self.tick()
    }

    /// 백엔드가 우리 필터 삭제를 알릴 때 (자가 치유 + 서킷 브레이커)
    pub fn on_filter_deleted(&mut self, filter_id: u64) -> Result<()> {
        if self.removing.contains(&filter_id) {
            return Ok(()); // 우리가 지우는 중
        }
        let Some(row) = self.store.filter(filter_id)? else {
            return Ok(());
        };
        let policy = self.store.policy(row.policy_id)?;
        if policy.as_ref().map_or(true, |p| {
            !matches!(p.state, State::Applied | State::Confirmed)
        }) {
            return Ok(());
        }
        let mono = self.clock.mono();
        let pid = row.policy_id;
        let hist = self.reregs.entry(pid).or_default();
        hist.retain(|t| mono - *t < BREAKER_WINDOW_SECS);
        hist.push(mono);
        let count = hist.len();
        self.event(
            "policy_tampered",
            3,
            format!(
                "정책 {} 의 필터 {filter_id} 가 외부에서 지워졌습니다 ({count}회/60초)",
                pid
            ),
        )?;
        if count > BREAKER_MAX {
            let step = self.backoff_step.entry(pid).or_insert(0);
            let delay = (1i64 << (*step).min(6)).min(BREAKER_BACKOFF_CAP_SECS);
            *step += 1;
            self.backoff_until.insert(pid, mono + delay);
            self.pending_rereg.push((pid, row));
            self.event(
                "policy_tamper_backoff",
                3,
                format!("정책 {pid} 재등록을 {delay}초 뒤로 늦춥니다 (멈추지 않음)"),
            )?;
            return Ok(());
        }
        self.reregister(pid, row)
    }

    fn reregister(&mut self, policy_id: i64, row: FilterRow) -> Result<()> {
        // 그사이 대조가 이미 되살렸거나 번호가 옮겨 간 줄이면 하지 않는다(필터가 두 벌이 된다)
        if !self
            .store
            .filter(row.filter_id)?
            .is_some_and(|r| r.policy_id == policy_id && r.spec == row.spec)
        {
            return Ok(());
        }
        // 지워진 필터의 DB 행을 새 ID 행으로 바꾼다 (BFE 에는 이미 없음). 넣기에 실패하면 옛 행이 남아 다음에 다시 한다
        // 저장된 명세는 이미 한 주소 체계(split_family 뒤)지만, 예전 행이면 여기서 나눈다
        let add: Vec<_> = row
            .spec
            .split_family()
            .into_iter()
            .map(|s| (s, row.expires_at))
            .collect();
        let ids = self.commit_filters(policy_id, row.version, &[], &[row.filter_id], &add)?;
        self.store.history(
            self.clock.wall(),
            policy_id,
            "self_heal",
            "system",
            &format!("filter {} -> {:?}", row.filter_id, ids),
        )?;
        Ok(())
    }

    fn register_open_conds(
        &mut self,
        policy_id: i64,
        version: i64,
        p: &dsl::Policy,
        expanded: &dsl::Expanded,
    ) {
        // 새 판은 이전 판의 조건을 대신한다. 새 판에 열린 조건이 없어도 이전 판 조건은 내려야 한다
        // (A19 발견: 와일드카드 1판 → 명시 2판으로 바꿔도 1판 보충이 계속 돌았다).
        self.open_conds.retain(|c| c.policy_id != policy_id);
        let m = &p.matcher;
        let dir_prefixes: Vec<String> = m
            .process
            .iter()
            .filter_map(|x| {
                x.replace('/', "\\")
                    .to_ascii_lowercase()
                    .strip_suffix("\\*")
                    .map(|d| format!("{d}\\"))
            })
            .collect();
        let mut root_images: Vec<String> = Vec::new();
        if p.source == Some(dsl::model::Source::Cut) {
            // 끊기: 명시 목록(뿌리 + 지금까지의 자손)이 곧 부모 후보
            root_images.extend(
                m.process
                    .iter()
                    .filter(|x| !x.ends_with('*'))
                    .map(|x| x.replace('/', "\\").to_ascii_lowercase()),
            );
        }
        if m.descendants_of.is_some() {
            // 뿌리와 지금까지의 자손 이미지(앱 조건이 있는 차단 명세) 모두 부모가 될 수 있다
            root_images.extend(
                expanded
                    .specs
                    .iter()
                    .filter(|s| s.action == Action::Block)
                    .filter_map(|s| s.app_path.clone())
                    .map(|a| a.to_ascii_lowercase()),
            );
        }
        if dir_prefixes.is_empty() && root_images.is_empty() {
            return;
        }
        root_images.sort();
        root_images.dedup();
        let Some(template) = expanded
            .specs
            .iter()
            .find(|s| s.action == Action::Block)
            .cloned()
        else {
            return;
        };
        let oc = OpenCond {
            policy_id,
            version,
            dir_prefixes,
            root_images,
            template,
            terminate: p.also.contains(&dsl::model::Also::Terminate),
        };
        if let Ok(js) = serde_json::to_string(&oc) {
            let _ = self.store.save_open_cond(policy_id, version, &js);
        }
        self.open_conds.retain(|c| c.policy_id != policy_id);
        self.open_conds.push(oc);
    }

    /// 저장된 열린 조건 복원 (재시작·판 되돌리기). 있으면 true
    fn restore_open_cond(&mut self, policy_id: i64, version: i64) -> bool {
        let Ok(Some(js)) = self.store.open_cond(policy_id, version) else {
            return false;
        };
        let Ok(oc) = serde_json::from_str::<OpenCond>(&js) else {
            return false;
        };
        self.open_conds.retain(|c| c.policy_id != policy_id);
        self.open_conds.push(oc);
        true
    }

    /// 수집기의 ProcessStart. 반환: 종료해야 할 PID 목록(also: terminate)
    pub fn on_process_start(
        &mut self,
        pid: u32,
        image: &str,
        parent_image: &str,
    ) -> Result<Vec<u32>> {
        let img = image.replace('/', "\\").to_ascii_lowercase();
        let parent = parent_image.replace('/', "\\").to_ascii_lowercase();
        let mut terminate = Vec::new();
        let conds = self.open_conds.clone();
        for c in conds {
            let hit = c.dir_prefixes.iter().any(|d| img.starts_with(d))
                || c.root_images.contains(&parent);
            if !hit {
                continue;
            }
            let Some(row) = self.store.policy(c.policy_id)? else {
                continue;
            };
            if !matches!(row.state, State::Applied | State::Confirmed) {
                continue;
            }
            if dsl::validate::is_system_image(&img) {
                continue;
            }
            if self.store.has_app(c.policy_id, image)? {
                continue;
            }
            let mut spec = c.template.clone();
            spec.app_path = Some(image.to_string());
            spec.name = format!("{} (보충)", c.template.name);
            // 상한은 실제 필터 수로: 이번 보충이 만들 필터(V4·V6)까지 더해 넘으면 멈춘다
            if self.store.filter_count(c.policy_id)? + spec.filter_count() > MAX_FILTERS_PER_POLICY
            {
                self.event(
                    "policy_fill_limit",
                    2,
                    format!(
                        "정책 {} 필터 상한 {MAX_FILTERS_PER_POLICY} 도달 — 보충 중단",
                        row.name
                    ),
                )?;
                continue;
            }
            if self.guard.check(&spec).is_err() {
                continue;
            }
            // 자손의 자손도 잡히도록 뿌리 집합에 추가
            if c.root_images.contains(&parent) {
                if let Some(oc) = self
                    .open_conds
                    .iter_mut()
                    .find(|o| o.policy_id == c.policy_id && o.version == c.version)
                {
                    if !oc.root_images.contains(&img) {
                        oc.root_images.push(img.clone());
                        if let Ok(js) = serde_json::to_string(&*oc) {
                            let _ = self.store.save_open_cond(c.policy_id, c.version, &js);
                        }
                    }
                }
            }
            self.swap(c.policy_id, c.version, &[], &[spec])?;
            self.store.history(
                self.clock.wall(),
                c.policy_id,
                "fill",
                "system",
                &format!("pid {pid} {image}"),
            )?;
            if c.terminate {
                terminate.push(pid);
            }
        }
        Ok(terminate)
    }

    fn normalize_legacy_rows(&mut self) -> Result<()> {
        let live: HashSet<u64> = self
            .backend
            .list_ours()
            .map_err(EngineError::Backend)?
            .into_iter()
            .collect();
        for row in self.store.all_filters()? {
            if row.spec.ip_family.is_some() || !live.contains(&row.filter_id) {
                continue;
            }
            let exp = row.expires_at;
            // 기한이 있는 주소 차단은 swap 이 판 시각으로 기한을 다시 계산하므로 같은 값이 된다
            let n = self.swap(
                row.policy_id,
                row.version,
                &[row.filter_id],
                std::slice::from_ref(&row.spec),
            )?;
            let _ = exp;
            self.store.history(
                self.clock.wall(),
                row.policy_id,
                "normalize",
                "system",
                &format!("filter {} -> {n} (ip_family)", row.filter_id),
            )?;
        }
        Ok(())
    }

    /// 37차 Q2: 인터페이스 조건은 넣을 때 별칭 → LUID 로 바꿔 박힌다. 어댑터 재설치 등으로 LUID 가 바뀌면 영구 필터는
    /// 옛 LUID 를 쥔 채 아무것도 걸지 않는다(차단이 조용히 풀림). 서비스 시작 때 인터페이스 조건이 있는 살아 있는 필터를
    /// 정책 판 단위로 지금 별칭으로 다시 건다(한 판 = 한 트랜잭션, weight 는 명세에 그대로라 순서 유지).
    /// 별칭이 없으면 트랜잭션이 실패해 옛 필터가 남는다 → 경고 사건만 남기고 계속한다(시작 대조를 멈추지 않음).
    pub fn rebind_interfaces(&mut self) -> Result<usize> {
        let live: HashSet<u64> = self
            .backend
            .list_ours()
            .map_err(EngineError::Backend)?
            .into_iter()
            .collect();
        let mut groups: std::collections::BTreeMap<(i64, i64), (Vec<u64>, Vec<BlockSpec>)> =
            std::collections::BTreeMap::new();
        for row in self.store.all_filters()? {
            if row.spec.interface.is_some() && live.contains(&row.filter_id) {
                let g = groups.entry((row.policy_id, row.version)).or_default();
                g.0.push(row.filter_id);
                g.1.push(row.spec);
            }
        }
        let mut n = 0;
        for ((pid, ver), (ids, specs)) in groups {
            match self.swap(pid, ver, &ids, &specs) {
                Ok(k) => {
                    n += k;
                    self.store.history(
                        self.clock.wall(),
                        pid,
                        "rebind_interface",
                        "system",
                        &format!("filters {ids:?} -> {k}"),
                    )?;
                }
                Err(EngineError::Backend(e)) => {
                    let names: Vec<String> = specs
                        .iter()
                        .filter_map(|s| s.interface.clone())
                        .collect::<std::collections::BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    self.event(
                        "policy_interface_missing",
                        2,
                        format!(
                            "인터페이스 {} 을(를) 다시 찾지 못해 그 조건이 있는 규칙이 지금 걸리지 않을 수 있습니다 ({e})",
                            names.join(", ")
                        ),
                    )?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(n)
    }

    /// 새로 넣은 필터의 filterKey 를 DB 에 남긴다(실패해도 정책 적용은 성공 — 다음 대조 때 채운다)
    fn record_keys(&mut self, ids: &[u64]) {
        if let Ok(keys) = self.backend.list_keys() {
            for (id, k) in keys {
                if ids.contains(&id) {
                    let _ = self.store.set_filter_key(id, &k);
                }
            }
        }
    }

    /// 재시작 대조 전: 키가 같은데 번호가 달라진 필터는 DB 번호만 고친다(재등록·고아 제거·변조 사건을 만들지 않는다).
    /// 재부팅 뒤에는 옛 번호를 **다른** 필터가 쓰고 있거나 곧 쓰게 된다 → 번호가 아니라 키로 짝짓고, 필터가 사라진 줄은
    /// 모두 살아 있을 수 없는 번호로 옮겨 "빠진 필터"로 다시 등록되게 한다
    fn sync_filter_keys(&mut self) -> Result<()> {
        let live = self.backend.list_keys().map_err(EngineError::Backend)?;
        if live.is_empty() {
            // 키를 모르는 백엔드이거나 WFP 를 못 연 상태면 번호로만 대조한다
            let ours = self.backend.list_ours().map_err(EngineError::Backend)?;
            if !ours.is_empty() || self.backend.list_threat().is_err() {
                return Ok(());
            }
        }
        self.sync_threat_keys(&live)?;
        self.sync_policy_keys(&live, true)?;
        Ok(())
    }

    /// 정책을 바꾸기 직전: 서비스가 도는 중에도 BFE 가 다시 시작하면 번호가 바뀐다. 기록을 지금 번호로 맞추고 `ids` 도 바꿔 준다
    fn fresh(&mut self, ids: &[u64]) -> Result<Vec<u64>> {
        let live = self.backend.list_keys().map_err(EngineError::Backend)?;
        if live.is_empty() {
            return Ok(ids.to_vec());
        }
        let moved: HashMap<u64, u64> = self.sync_policy_keys(&live, false)?.into_iter().collect();
        Ok(ids
            .iter()
            .map(|i| moved.get(i).copied().unwrap_or(*i))
            .collect())
    }

    /// 돌려주는 값 = 옮긴 (옛 번호, 지금 번호). `all` 이면 필터가 사라진 줄을 모두 비켜 놓는다(부른 쪽이 곧 되살린다).
    /// 아니면 번호를 빼앗긴 줄만 비켜 놓는다
    fn sync_policy_keys(&mut self, live: &[(u64, String)], all: bool) -> Result<Vec<(u64, u64)>> {
        let by_key: HashMap<&str, u64> = live.iter().map(|(i, k)| (k.as_str(), *i)).collect();
        let by_id: HashMap<u64, &str> = live.iter().map(|(i, k)| (*i, k.as_str())).collect();
        let rows = self.store.filter_keys()?;
        let mut moves: Vec<(u64, Option<u64>)> = Vec::new();
        let mut gone: Vec<u64> = Vec::new();
        for (id, key) in &rows {
            let Some(k) = key else { continue };
            match by_key.get(k.as_str()) {
                Some(n) if n == id => {}
                Some(n) => moves.push((*id, Some(*n))),
                None => gone.push(*id),
            }
        }
        let renumbered = moves.len();
        // 키를 못 적은 줄: 번호만으로는 이웃 필터를 제 것으로 안다 → 임자 없는 필터 중 이름표가 같은 것과 짝짓는다
        let mut keyed: Vec<u64> = Vec::new();
        if rows.iter().any(|r| r.1.is_none()) {
            let mut taken: HashSet<u64> = rows
                .iter()
                .filter_map(|(_, k)| by_key.get(k.as_deref()?).copied())
                .collect();
            taken.extend(self.store.threat_rows()?.into_iter().map(|r| r.0));
            let mut free: HashMap<String, Vec<u64>> = HashMap::new();
            for (id, l) in self.backend.list_labels().map_err(EngineError::Backend)? {
                if !taken.contains(&id) && by_id.contains_key(&id) {
                    free.entry(l).or_default().push(id);
                }
            }
            let mut want: HashMap<String, Vec<FilterRow>> = HashMap::new();
            for (id, _) in rows.iter().filter(|r| r.1.is_none()) {
                if let Some(f) = self.store.filter(*id)? {
                    want.entry(f.spec.label()).or_default().push(f);
                }
            }
            for (l, fs) in want {
                let have = free.remove(&l).unwrap_or_default();
                let now = if have.is_empty() {
                    None
                } else if have.len() == 1 && fs.len() == 1 {
                    Some(have)
                } else if fs.iter().all(|f| f.spec.filter_count() == 1) {
                    // 이름표가 같은 것이 여럿(한 정책의 프로그램 여러 개)이면 어느 것이 어느 줄인지 알 수 없다
                    // → 그 묶음을 한 트랜잭션으로 다시 건다
                    let specs: Vec<BlockSpec> = fs.iter().map(|f| f.spec.clone()).collect();
                    self.removing.extend(have.iter().copied());
                    let res = self.backend.replace(&have, &specs);
                    for id in &have {
                        self.removing.remove(id);
                    }
                    match res {
                        Ok(ids) if ids.len() == fs.len() => Some(ids),
                        Ok(_) => None,
                        // 옛 필터가 그대로 막고 있다. 줄도 그대로 두고 다음에 다시
                        Err(e) => {
                            eprintln!("engine: 키 없는 필터를 다시 걸지 못했습니다: {e}");
                            continue;
                        }
                    }
                } else {
                    None
                };
                match now {
                    Some(ids) => {
                        for (f, n) in fs.iter().zip(ids) {
                            moves.push((f.filter_id, Some(n)));
                            keyed.push(n);
                        }
                    }
                    None => gone.extend(fs.iter().map(|f| f.filter_id)),
                }
            }
        }
        // 재등록을 늦춰 둔 줄은 그 차례가 번호로 찾는다
        let later: HashSet<u64> = self.pending_rereg.iter().map(|x| x.1.filter_id).collect();
        moves.extend(
            gone.into_iter()
                .filter(|id| (*id as i64) > 0)
                .filter(|id| (all && !later.contains(id)) || by_id.contains_key(id))
                .map(|id| (id, None)),
        );
        if moves.is_empty() {
            return Ok(Vec::new());
        }
        let moved = self.store.renumber_filters(&moves)?;
        if !keyed.is_empty() {
            self.record_keys(&keyed);
        }
        if renumbered > 0 {
            self.event("policy_filters_renumbered", 1, format!("BFE 가 필터 번호를 새로 매겨 기록 {renumbered}건의 번호를 맞췄습니다(같은 필터 키)"))?;
        }
        Ok(moved)
    }

    /// 기록에는 있는데 WFP 에 없는 정책 필터를 다시 건다. 긴급 차단은 되살리지 않고 만료로 닫는다.
    /// 다시 걸 수 없는 것(어댑터·실행 파일 없음)은 알리고 건너뛴다 — 하나 때문에 나머지 대조가 멈추지 않게
    /// `start` = 서비스를 켤 때의 대조
    fn restore_missing(&mut self, start: bool) -> Result<usize> {
        let live: HashSet<u64> = self
            .backend
            .list_ours()
            .map_err(EngineError::Backend)?
            .into_iter()
            .collect();
        // 긴급 차단 필터는 영구가 아니라 재부팅하면 사라진다(안전판, 3판 1-1). 그 필터가 하나도 살아 있지 않으면
        // 되살리지 않고 정책을 만료로 닫는다 — 자가 치유가 재부팅 뒤 PC 를 다시 가두지 않게.
        if let Some((eid, _, _, _)) = self.emergency_status()? {
            let ef = self.store.filters_of(eid)?;
            if !ef.is_empty() && !ef.iter().any(|r| live.contains(&r.filter_id)) {
                self.removing.extend(ef.iter().map(|r| r.filter_id));
                let tx = self.store.conn.unchecked_transaction()?;
                for r in &ef {
                    tx.execute(
                        "DELETE FROM wfp_filters WHERE filter_id = ?1",
                        [r.filter_id as i64],
                    )?;
                }
                tx.commit()?;
                for r in &ef {
                    self.removing.remove(&r.filter_id);
                }
                self.confirm_mono.remove(&eid);
                self.store.set_state(eid, State::Expired, None)?;
                let (actor, why, severity, detail) = if start {
                    (
                        "system:reboot",
                        "재부팅으로 해제",
                        2,
                        "긴급 차단이 재부팅으로 풀렸습니다(다시 걸지 않음)",
                    )
                } else {
                    (
                        "system",
                        "필터가 밖에서 지워져 해제",
                        3,
                        "긴급 차단 필터가 밖에서 지워져 풀렸습니다(다시 걸지 않음). 계속 막으려면 다시 켜세요",
                    )
                };
                self.store
                    .history(self.clock.wall(), eid, "expire", actor, why)?;
                self.event("emergency_off", severity, detail.into())?;
            }
        }
        // 정책 판마다 한 트랜잭션으로 되살린다 — 수백 개가 사라져도 WFP 를 줄마다 열거하지 않게
        let mut groups: std::collections::BTreeMap<(i64, i64), Vec<FilterRow>> = Default::default();
        for row in self.store.all_filters()? {
            if !live.contains(&row.filter_id) {
                groups
                    .entry((row.policy_id, row.version))
                    .or_default()
                    .push(row);
            }
        }
        let mut restored = 0;
        for ((pid, version), rows) in groups {
            // 거듭 지워져 늦춰 둔 것은 그 차례에
            if self.pending_rereg.iter().any(|(p, _)| *p == pid)
                || !self
                    .store
                    .policy(pid)?
                    .is_some_and(|p| matches!(p.state, State::Applied | State::Confirmed))
            {
                continue;
            }
            let mut why = None;
            let mut todo = vec![&rows[..]];
            while let Some(part) = todo.pop() {
                let dead: Vec<u64> = part.iter().map(|r| r.filter_id).collect();
                let add: Vec<_> = part
                    .iter()
                    .flat_map(|r| r.spec.split_family().into_iter().map(|s| (s, r.expires_at)))
                    .collect();
                match self.commit_filters(pid, version, &[], &dead, &add) {
                    Ok(ids) => {
                        restored += part.len();
                        self.store.history(
                            self.clock.wall(),
                            pid,
                            "self_heal",
                            "system",
                            &format!("filters {dead:?} -> {ids:?}"),
                        )?;
                    }
                    Err(EngineError::Backend(e)) => {
                        // 빈 트랜잭션도 안 되면 WFP 자체를 못 쓰는 것이다. 나눠 봐야 하나씩 기다리기만 한다
                        if let Err(e) = self.backend.replace(&[], &[]) {
                            return Err(EngineError::Backend(e));
                        }
                        // 못 거는 것(어댑터·실행 파일 없음)이 섞였다: 반씩 나눠 가려낸다
                        if part.len() > 1 {
                            let (a, b) = part.split_at(part.len() / 2);
                            todo.push(b);
                            todo.push(a);
                        } else {
                            why = Some(e);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            match why {
                Some(e) if self.unrestorable_told.insert(pid) => {
                    self.event(
                        "policy_filter_unrestorable",
                        3,
                        format!("정책 {pid} 의 사라진 필터를 다시 걸지 못했습니다(다음 대조 때 다시 합니다): {e}"),
                    )?;
                }
                Some(_) => {}
                // 되살아났으니 다음에 또 못 걸면 다시 알린다
                None => {
                    self.unrestorable_told.remove(&pid);
                }
            }
        }
        Ok(restored)
    }

    /// 차단 목록 필터 기록의 번호를 지금 BFE 번호로(키 기준). 살아 있지 않거나 키를 못 적은 줄은 버린다 —
    /// 번호로 어림잡으면 다른 필터를 제 것으로 안다. 버린 것은 다음 `sync_threat` 가 다시 맞춘다
    fn sync_threat_keys(&mut self, live: &[(u64, String)]) -> Result<()> {
        let rows = self.store.threat_rows()?;
        if rows.is_empty() {
            return Ok(());
        }
        let by_key: HashMap<&str, u64> = live.iter().map(|(i, k)| (k.as_str(), *i)).collect();
        let now: Vec<(u64, Option<String>, String)> = rows
            .iter()
            .filter_map(|(_, key, d)| Some((*by_key.get(key.as_deref()?)?, key.clone(), d.clone())))
            .collect();
        if now != rows {
            self.store.set_threat_rows(&now)?;
        }
        Ok(())
    }

    /// 차단 목록 필터를 `want`(지문, 명세)와 똑같이 맞춘다. 지문이 같은 묶음은 그대로 두고 바뀐 묶음만
    /// **한 WFP 트랜잭션**으로 갈아 끼운다 — 바꾸는 동안 막는 것이 비지 않고, 실패하면 옛 필터가 그대로 남는다.
    /// 누가 지운 필터도 여기서 다시 들어간다. 돌려주는 값 = (넣은 수, 지운 수). 명세 하나는 주소 체계가 하나여야 한다.
    pub fn sync_threat(&mut self, want: &[(String, BlockSpec)]) -> Result<(usize, usize)> {
        self.sync_threat_leaving(want, &HashSet::new())
    }

    /// `sync_threat` 와 같되, `want` 나 기록에 없는 필터라도 이름이 `leave` 에 있으면 지우지 않는다
    /// (막고 있는데 지금은 다시 넣을 수 없는 프로그램 — 지우면 풀려 버린다)
    pub fn sync_threat_leaving(
        &mut self,
        want: &[(String, BlockSpec)],
        leave: &HashSet<String>,
    ) -> Result<(usize, usize)> {
        // 주기로 도는 일이다: 기록 DB 가 잠겨 있으면 오래 기다리지 않고 다음에 다시 한다
        let old = self.store.set_wait(250)?;
        let r = self.sync_threat_inner(want, leave);
        self.store.set_wait(old)?;
        r
    }

    fn sync_threat_inner(
        &mut self,
        want: &[(String, BlockSpec)],
        leave: &HashSet<String>,
    ) -> Result<(usize, usize)> {
        if let Some((_, s)) = want
            .iter()
            .find(|(_, s)| !s.threat || s.filter_count() != 1 || s.is_empty_match())
        {
            return Err(EngineError::Invalid(vec![format!(
                "차단 목록 명세가 아님: {}",
                s.name
            )]));
        }
        let ours = self.backend.list_threat().map_err(EngineError::Backend)?;
        // 서비스가 도는 중에도 BFE 가 다시 시작하면 번호가 바뀐다 → 견주기 전에 늘 키로 맞춘다
        let live = self.backend.list_keys().map_err(EngineError::Backend)?;
        let before = self
            .store
            .threat_rows()?
            .iter()
            .filter(|r| r.1.is_some())
            .count();
        // 기록을 못 고쳐도(디스크 가득) 아래는 키로 다시 견주므로 틀리지 않는다
        if let Err(e) = self.sync_threat_keys(&live) {
            eprintln!("threat: 필터 번호를 고쳐 적지 못했습니다: {e}");
        }
        // 정책 필터도 함께 본다: 도는 중 밖에서 지워졌으면 다시 걸고, 긴급 차단이 사라졌으면 만료로 닫는다
        match self
            .sync_policy_keys(&live, true)
            .and_then(|_| self.restore_missing(false))
        {
            Ok(0) => {}
            Ok(n) => {
                let _ = self.event(
                    "policy_tampered",
                    3,
                    format!("밖에서 지워진 정책 필터 {n}개를 다시 걸었습니다"),
                );
            }
            Err(e) => eprintln!("engine: 정책 필터를 다시 맞추지 못했습니다: {e}"),
        }
        let by_key: HashMap<&str, u64> = live.iter().map(|(i, k)| (k.as_str(), *i)).collect();
        let rows: Vec<(u64, Option<String>, String)> = self
            .store
            .threat_rows()?
            .into_iter()
            .filter_map(|(_, k, d)| Some((*by_key.get(k.as_deref()?)?, k, d)))
            .collect();
        let wanted: HashSet<&str> = want.iter().map(|(d, _)| d.as_str()).collect();
        let mut keep: Vec<(u64, Option<String>, String)> = Vec::new();
        let mut have: HashSet<String> = HashSet::new();
        let mut remove = Vec::new();
        let vanished = before.saturating_sub(rows.len());
        let left: HashSet<u64> = ours
            .iter()
            .filter(|(_, name)| leave.contains(name))
            .map(|x| x.0)
            .collect();
        for r in rows.iter() {
            if left.contains(&r.0) && !wanted.contains(r.2.as_str()) {
                keep.push(r.clone());
            } else if wanted.contains(r.2.as_str()) && have.insert(r.2.clone()) {
                keep.push(r.clone());
            } else {
                remove.push(r.0);
            }
        }
        // 걸려 있는데 기록에 없는 것(기록 실패·중간에 꺼짐): 무엇을 막는지 모르므로 지운다. 끄기·풀기가 헛돌지 않게
        let known: HashSet<u64> = rows.iter().map(|r| r.0).collect();
        remove.extend(
            ours.into_iter()
                .map(|x| x.0)
                .filter(|id| !known.contains(id) && !left.contains(id)),
        );
        let mut add: Vec<&(String, BlockSpec)> = want
            .iter()
            .filter(|(d, _)| have.insert(d.clone()))
            .collect();
        self.threat_more = false;
        if add.len() > self.threat_step.max(1) {
            // 나눠 건다: 새 것부터 걸고, 옛 것은 새 것이 모두 걸린 마지막 차례에 지운다 — 바꾸는 동안 막는 것이 비지 않는다
            add.truncate(self.threat_step.max(1));
            let by_id: HashMap<u64, &(u64, Option<String>, String)> =
                rows.iter().map(|r| (r.0, r)).collect();
            // 아직 지우지 않은 것도 우리 것으로 적어 둔다
            keep.extend(
                remove
                    .iter()
                    .filter_map(|id| by_id.get(id).map(|r| (*r).clone())),
            );
            remove.clear();
            self.threat_more = true;
        }
        if vanished > 0 && !self.threat_missing_told {
            self.threat_missing_told = true;
            // 사건을 못 적어도 되살리기는 한다
            let _ = self.event(
                "threat_filters_missing",
                3,
                format!("차단 목록 필터 {vanished}개가 밖에서 지워져 다시 맞춥니다"),
            );
        }
        if add.is_empty() && remove.is_empty() {
            self.threat_missing_told = false;
            return Ok((0, 0));
        }
        let specs: Vec<BlockSpec> = add.iter().map(|x| x.1.clone()).collect();
        self.removing.extend(remove.iter().copied());
        let res = self.backend.replace(&remove, &specs);
        for id in &remove {
            self.removing.remove(id);
        }
        let ids = res.map_err(EngineError::Backend)?;
        if ids.len() != specs.len() {
            return Err(EngineError::Backend(format!(
                "필터 수 불일치 {} != {}",
                ids.len(),
                specs.len()
            )));
        }
        let keys: HashMap<u64, String> = self
            .backend
            .list_keys()
            .unwrap_or_default()
            .into_iter()
            .collect();
        for (id, (d, _)) in ids.iter().zip(&add) {
            keep.push((*id, keys.get(id).cloned(), d.clone()));
        }
        // 필터는 이미 바뀌었다. 기록에 실패해도(디스크 가득) 실패라고 하지 않는다 — 다음 대조가 기록에 없는 필터를
        // 한 트랜잭션으로 갈아 끼워 바로잡는다. 여기서 되돌리면 끄기·풀기가 영영 안 된다
        if let Err(e) = self.store.set_threat_rows(&keep) {
            eprintln!("threat: 필터 기록을 적지 못했습니다(다음 대조 때 다시): {e}");
        }
        self.threat_missing_told = false;
        Ok((ids.len(), remove.len()))
    }

    /// 차단 목록 구역에 필터 묶음들을 더하기만 한다(전체 대조 없이). 묶음 하나는 모두 들어가거나 하나도 안 들어간다.
    /// 못 넣는 묶음이 섞이면 반씩 나눠 가려낸다. 돌려주는 값 = 못 넣은 (묶음 차례, 까닭)
    pub fn add_threat(&mut self, groups: &[&[(String, BlockSpec)]]) -> Vec<(usize, String)> {
        let mut bad = Vec::new();
        let mut put: Vec<(u64, String)> = Vec::new();
        let mut todo = vec![(0, groups.len())];
        while let Some((a, b)) = todo.pop() {
            if a == b {
                continue;
            }
            let part: Vec<&(String, BlockSpec)> =
                groups[a..b].iter().flat_map(|g| g.iter()).collect();
            let res = if part
                .iter()
                .any(|(_, s)| !s.threat || s.filter_count() != 1 || s.is_empty_match())
            {
                Err("차단 목록 명세가 아님".to_string())
            } else {
                let specs: Vec<BlockSpec> = part.iter().map(|x| x.1.clone()).collect();
                self.backend.replace(&[], &specs)
            };
            match res {
                Ok(ids) => put.extend(ids.into_iter().zip(part.iter().map(|x| x.0.clone()))),
                Err(e) if b - a == 1 => bad.push((a, e)),
                Err(_) => {
                    let m = a + (b - a) / 2;
                    todo.push((m, b));
                    todo.push((a, m));
                }
            }
        }
        if put.is_empty() {
            return bad;
        }
        // 기록에 실패하면 다음 대조(sync_threat)가 기록에 없는 필터로 보고 정리한 뒤 다시 넣는다
        let keys: HashMap<u64, String> = self
            .backend
            .list_keys()
            .unwrap_or_default()
            .into_iter()
            .collect();
        let rows: Vec<_> = put
            .into_iter()
            .map(|(id, d)| (id, keys.get(&id).cloned(), d))
            .collect();
        if let Err(e) = self.store.add_threat_rows(&rows) {
            eprintln!("threat: 필터 기록을 적지 못했습니다(다음 대조 때 다시): {e}");
        }
        bad
    }

    /// 지금 실제로 걸려 있는 차단 목록 필터의 이름(기록이 아니라 WFP 에서 읽는다)
    pub fn threat_names(&mut self) -> Result<Vec<String>> {
        Ok(self
            .backend
            .list_threat()
            .map_err(EngineError::Backend)?
            .into_iter()
            .map(|x| x.1)
            .collect())
    }

    /// 서비스 시작 시: BFE 와 DB 대조
    pub fn reconcile(&mut self) -> Result<(usize, usize)> {
        self.sync_filter_keys()?;
        // 예전 형식(ip_family 없음) 행 정규화 (21차 Q4): 예전 행 1개 = 필터 1개였는데 명세는 두 체계를 원할 수 있다.
        // 그대로 두면 자가 치유가 그 행을 두 체계로 다시 넣어 필터가 늘어난다(시험에서 재현). → 살아 있는 예전 필터를
        // 지우고 주소 체계별로 다시 넣는 것을 한 트랜잭션으로(swap). 살아 있지 않으면 아래 재등록이 나눠서 넣는다.
        self.normalize_legacy_rows()?;
        self.rebind_interfaces()?;
        let live: HashSet<u64> = self
            .backend
            .list_ours()
            .map_err(EngineError::Backend)?
            .into_iter()
            .collect();
        let restored = self.restore_missing(true)?;
        let mut db_ids: HashSet<u64> = HashSet::new();
        // 차단 목록 필터는 정책 기록이 아니라 따로 적어 둔다 — 고아(변조 의심)로 지우지 않게
        // (기록에 없는 차단 목록 필터는 바로 뒤의 sync_threat 가 정리한다)
        db_ids.extend(self.store.threat_rows()?.into_iter().map(|r| r.0));
        db_ids.extend(
            self.backend
                .list_threat()
                .unwrap_or_default()
                .into_iter()
                .map(|x| x.0),
        );
        db_ids.extend(self.store.filter_keys()?.into_iter().map(|r| r.0));
        let orphans: Vec<u64> = live.difference(&db_ids).copied().collect();
        if !orphans.is_empty() {
            self.removing.extend(orphans.iter().copied());
            let res = self.backend.replace(&orphans, &[]);
            for id in &orphans {
                self.removing.remove(id);
            }
            res.map_err(EngineError::Backend)?;
            self.event(
                "orphan_filters_removed",
                3,
                format!(
                    "우리 Provider 에 기록에 없는 필터 {}개가 있어 제거했습니다 (변조 의심)",
                    orphans.len()
                ),
            )?;
        }
        // 재시작 시 미확인(Applied) 정책 = 승인이 끝나지 않은 불완전 상태 → 즉시 롤백 (11차 Q3)
        for row in self.store.policies_in(State::Applied)? {
            self.rollback(row.id, None, "system:restart-unconfirmed")?;
            self.event(
                "policy_auto_rollback",
                2,
                format!(
                    "재시작 시 확인되지 않은 정책 {} 을(를) 되돌렸습니다",
                    row.name
                ),
            )?;
        }
        // 열린 조건 복원: 저장된 판의 조건이 우선. 없을 때(이전 판 DB)만 다시 전개한다.
        for row in self.store.policies_in(State::Confirmed)? {
            if self.restore_open_cond(row.id, row.version) {
                continue;
            }
            if let Ok(doc) = dsl::parse(&row.yaml) {
                if let Some(p) = doc.policies.first() {
                    if let Ok(exp) = dsl::expand(p, self.resolver) {
                        self.register_open_conds(row.id, row.version, p, &exp);
                    }
                }
            }
        }
        if restored > 0 {
            self.event(
                "policy_restored",
                2,
                format!("재시작 대조: 빠진 필터 {restored}개 재등록"),
            )?;
        }
        Ok((restored, orphans.len()))
    }
}

fn is_address_block(s: &BlockSpec) -> bool {
    s.app_path.is_none() && s.name.contains("(주소 차단")
}

fn rules_file_name(p: &str) -> String {
    p.rsplit(['\\', '/'])
        .next()
        .unwrap_or(p)
        .to_ascii_lowercase()
}

/// ACL 묶음의 정책 기록 이름(정책 목록에 보이는 이름, 판이 쌓이는 단위)
pub const ACL_RECORD_NAME: &str = "ACL";

/// 문서가 ACL 묶음인가. 모두 번호가 있으면 true. 정책이 여럿인데 번호 없는 것이 섞이면 오류(첫 정책만 적용되던 결함 방지).
/// ACL 묶음 안에서는 규칙별 기한·시간대·부가 동작을 받지 않는다(묶음 전체가 한 판)
pub fn acl_set(policies: &[dsl::Policy]) -> Result<bool> {
    let numbered = policies.iter().filter(|p| p.priority.is_some()).count();
    if numbered == 0 {
        if policies.len() > 1 {
            return Err(EngineError::Invalid(vec![format!(
                "정책이 {}개입니다. 여러 정책은 ACL 번호(priority)를 모두 붙여 한 묶음으로 적용하거나 하나씩 적용하세요",
                policies.len()
            )]));
        }
        return Ok(false);
    }
    if numbered != policies.len() {
        return Err(EngineError::Invalid(vec![
            "ACL 묶음에서는 모든 정책에 번호(priority)가 있어야 합니다".into(),
        ]));
    }
    for p in policies {
        if p.when.is_some()
            || p.expires.is_some()
            || p.until.is_some()
            || !p.also.is_empty()
            || p.matcher.descendants_of.is_some()
            || p.matcher.process.iter().any(|x| x.ends_with('*'))
        {
            return Err(EngineError::Invalid(vec![format!(
                "{}: ACL 규칙에는 시간대·기한·부가 동작·자손·와일드카드 조건을 쓸 수 없습니다(묶음 전체가 한 판)",
                p.name
            )]));
        }
    }
    Ok(true)
}
