//! 차단 목록(피드) 엔진. 받기(HTTP)와 막기(WFP)는 호출자가 하고, 여기는 판단만 한다.
//!
//! 지키는 것
//! - 새 목록은 검사를 통과해야만 옛 목록을 바꾼다. 받기·읽기·검사 실패면 옛 목록 그대로(저장도 그대로).
//! - 푼 항목(releases)은 목록과 따로 저장한다 — 목록이 바뀌어도 다시 막히지 않는다.
//! - 사설 대역과 공용 DNS 는 목록에 있어도 막지 않는다.

pub mod domain;
pub mod feeds;
pub mod parse;
pub mod ranges;
pub mod store;

pub use feeds::{feed, Feed, FEEDS};
pub use parse::{parse, Parsed, Reject};
pub use ranges::IpSet;
pub use store::{Book, FeedState, Hit, Release, ThreatError};
