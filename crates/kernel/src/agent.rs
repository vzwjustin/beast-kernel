//! Sub-agent roles, their policies, and their lifecycle states.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{BeastError, Capability, Policy};

/// What a child run is for. The role fixes its brief and how much of the
/// parent's policy it keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    Implementer,
    TestEngineer,
    Investigator,
    Reviewer,
    Security,
}

const ALL_ROLES: [AgentRole; 5] = [
    AgentRole::Implementer,
    AgentRole::TestEngineer,
    AgentRole::Investigator,
    AgentRole::Reviewer,
    AgentRole::Security,
];

/// Capabilities no child ever holds, whatever its parent allows.
const NEVER_FOR_CHILD: [Capability; 4] = [
    Capability::SpawnAgent,
    Capability::WritePolicy,
    Capability::WriteEvalCriteria,
    Capability::ReadSecret,
];

impl AgentRole {
    #[must_use]
    pub fn all() -> &'static [AgentRole] {
        &ALL_ROLES
    }

    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Implementer => "implementer",
            Self::TestEngineer => "test_engineer",
            Self::Investigator => "investigator",
            Self::Reviewer => "reviewer",
            Self::Security => "security",
        }
    }

    /// True when the role may change files.
    #[must_use]
    pub fn writes(&self) -> bool {
        matches!(self, Self::Implementer | Self::TestEngineer)
    }

    /// Instruction prepended to the child's task.
    #[must_use]
    pub fn brief(&self) -> &'static str {
        match self {
            Self::Implementer => {
                "You are the implementer. Make the requested change in the code. \
                 Keep it small and run the checks that cover it. \
                 End with a report of what you changed and which checks you ran."
            }
            Self::TestEngineer => {
                "You are the test engineer. Write or fix tests only and do not change \
                 production code. Never weaken an assertion, delete a test, or loosen an \
                 expected value to make a test pass. Report which tests you added or changed \
                 and how they fared."
            }
            Self::Investigator => {
                "You are the investigator. Find the cause of the problem and report the \
                 evidence: file paths, line numbers, and command output. \
                 Do not edit any file. State what you could not confirm."
            }
            Self::Reviewer => {
                "You are the reviewer. Read the change and look for defects: wrong logic, \
                 missed cases, broken behaviour, and missing tests. \
                 Do not edit any file. Report each defect with its location and why it is wrong."
            }
            Self::Security => {
                "You are the security reviewer. Read the change and look for vulnerabilities: \
                 injection, path escape, leaked secrets, and missing permission checks. \
                 Do not edit any file. Report each finding with its location and how it could be abused."
            }
        }
    }

    /// The child's policy: the parent's, minus what no child may hold, and
    /// minus write and git-write for a role that does not write. A child
    /// never gains a capability the parent lacks. The caller sets
    /// `workspace` to the child's worktree.
    #[must_use]
    pub fn child_policy(&self, parent: &Policy) -> Policy {
        let mut policy = parent.clone();
        let mut removed: Vec<Capability> = NEVER_FOR_CHILD.to_vec();
        if !self.writes() {
            removed.push(Capability::WriteFile);
            removed.push(Capability::GitWrite);
        }
        policy.allow.retain(|capability| !removed.contains(capability));
        for capability in removed {
            if !policy.deny.contains(&capability) {
                policy.deny.push(capability);
            }
        }
        policy
    }
}

impl fmt::Display for AgentRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AgentRole {
    type Err = BeastError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        ALL_ROLES.iter().copied().find(|role| role.as_str() == text).ok_or_else(|| {
            let names: Vec<&str> = ALL_ROLES.iter().map(AgentRole::as_str).collect();
            BeastError::Invalid(format!(
                "unknown agent role `{text}`; valid roles: {}",
                names.join(", ")
            ))
        })
    }
}

/// Where a child run is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentState {
    Queued,
    Running,
    Done,
    Failed,
    Cancelled,
    Crashed,
}

const ALL_STATES: [AgentState; 6] = [
    AgentState::Queued,
    AgentState::Running,
    AgentState::Done,
    AgentState::Failed,
    AgentState::Cancelled,
    AgentState::Crashed,
];

impl AgentState {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Crashed => "crashed",
        }
    }

    /// True once the agent can no longer change state.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::Queued | Self::Running)
    }
}

impl fmt::Display for AgentState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AgentState {
    type Err = BeastError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        ALL_STATES.iter().copied().find(|state| state.as_str() == text).ok_or_else(|| {
            let names: Vec<&str> = ALL_STATES.iter().map(AgentState::as_str).collect();
            BeastError::Invalid(format!(
                "unknown agent state `{text}`; valid states: {}",
                names.join(", ")
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::authorize;
    use crate::{AuthRequest, Decision};

    fn allow_everything() -> Policy {
        Policy {
            workspace: PathBuf::from("/w"),
            allow: vec![
                Capability::ReadFile,
                Capability::WriteFile,
                Capability::Exec,
                Capability::Network,
                Capability::GitWrite,
                Capability::ReadSecret,
                Capability::WritePolicy,
                Capability::WriteEvalCriteria,
                Capability::SpawnAgent,
            ],
            deny: vec![],
            require_os_network_isolation: true,
            fail_closed: true,
            network_hosts: vec![],
            network_roots: vec![],
        }
    }

    #[test]
    fn names_round_trip_and_unknown_lists_valid_names() {
        for role in AgentRole::all() {
            assert_eq!(role.to_string().parse::<AgentRole>().unwrap(), *role);
            let json = serde_json::to_string(role).unwrap();
            assert_eq!(json, format!("\"{role}\""));
        }
        let error = "boss".parse::<AgentRole>().unwrap_err().to_string();
        for role in AgentRole::all() {
            assert!(error.contains(role.as_str()), "{error}");
        }
        for state in ALL_STATES {
            assert_eq!(state.to_string().parse::<AgentState>().unwrap(), state);
        }
        assert!("paused".parse::<AgentState>().is_err());
    }

    #[test]
    fn terminal_states_are_exactly_the_finished_ones() {
        assert!(!AgentState::Queued.is_terminal());
        assert!(!AgentState::Running.is_terminal());
        for state in
            [AgentState::Done, AgentState::Failed, AgentState::Cancelled, AgentState::Crashed]
        {
            assert!(state.is_terminal());
        }
    }

    #[test]
    fn no_child_holds_a_forbidden_capability_even_if_the_parent_allows_everything() {
        let parent = allow_everything();
        for role in AgentRole::all() {
            let child = role.child_policy(&parent);
            for capability in NEVER_FOR_CHILD {
                assert!(!child.allows(&capability), "{role} kept {capability:?}");
                assert!(!child.allow.contains(&capability));
            }
            assert!(child.allows(&Capability::ReadFile));
            assert!(child.allows(&Capability::Exec));
        }
    }

    #[test]
    fn a_read_only_role_cannot_write() {
        let parent = allow_everything();
        for role in AgentRole::all() {
            let child = role.child_policy(&parent);
            let request = |capability| AuthRequest { capability, path: None, detail: "t".into() };
            let write = authorize(&child, &request(Capability::WriteFile));
            let git = authorize(&child, &request(Capability::GitWrite));
            if role.writes() {
                assert_eq!(write, Decision::Allow);
                assert_eq!(git, Decision::Allow);
            } else {
                assert!(matches!(write, Decision::Deny { .. }), "{role}");
                assert!(matches!(git, Decision::Deny { .. }), "{role}");
            }
        }
        assert!(AgentRole::Implementer.writes() && AgentRole::TestEngineer.writes());
    }

    #[test]
    fn a_child_does_not_gain_what_the_parent_denies() {
        let mut parent = Policy::workspace_default(PathBuf::from("/w"));
        parent.allow.retain(|capability| *capability != Capability::Exec);
        parent.deny.push(Capability::Exec);
        for role in AgentRole::all() {
            let child = role.child_policy(&parent);
            assert!(!child.allows(&Capability::Exec), "{role}");
            assert!(!child.allows(&Capability::Network), "{role}");
            assert_eq!(child.workspace, parent.workspace);
            assert_eq!(child.fail_closed, parent.fail_closed);
        }
    }

    #[test]
    fn briefs_tell_read_only_roles_not_to_edit() {
        for role in AgentRole::all() {
            assert!(!role.brief().is_empty());
        }
        for role in [AgentRole::Reviewer, AgentRole::Security, AgentRole::Investigator] {
            assert!(role.brief().contains("Do not edit"), "{role}");
        }
        assert!(AgentRole::TestEngineer.brief().contains("Never weaken an assertion"));
    }
}
