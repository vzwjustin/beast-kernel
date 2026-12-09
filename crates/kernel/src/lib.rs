//! Shared types for the BEAST engineering runtime.
//!
//! This crate is the kernel contract: permissions, budgets, events, memories,
//! and evidence. It does not talk to models, terminals, or networks.

mod agent;
mod budget;
mod error;
mod event;
mod evidence;
mod limit;
mod memory;
mod message;
mod permission;
mod redact;
mod task;

pub use agent::{AgentRole, AgentState};
pub use budget::{now_ms, Budget, ContractBudget, Tightened, Usage};
pub use error::{BeastError, Result};
pub use event::{chain_hash, now_rfc3339, rfc3339_hours_ago, sha256_hex, Event};
pub use evidence::{CheckResult, CheckStatus, EvidenceCertificate, ToolEvidence, Verdict};
pub use limit::{parse_limit_snapshot, unprobed_limit, LimitSnapshot};
pub use memory::{MemoryClass, MemoryRecord, VerificationState};
pub use message::{estimate_tokens, ContentBlock, Message, Role};
pub use permission::{
    authorize, path_within_workspace, resolve_in_workspace, self_improvement_block_reason,
    AuthRequest, Capability, Decision, Policy,
};
pub use redact::redact;
pub use task::{delegation_ceiling, infer_profile, ExecutionProfile, Task, TaskStatus};
