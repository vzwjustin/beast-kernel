use std::fmt;

/// Recoverable failure with a stable process exit code.
#[derive(Debug, thiserror::Error)]
pub enum BeastError {
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("budget exhausted: {0}")]
    BudgetExhausted(String),
    #[error("provider error: {0}")]
    Provider(String),
    #[error("tool error: {0}")]
    Tool(String),
    #[error("verification failed: {0}")]
    Verification(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("unavailable: {0}")]
    Unavailable(String),
    #[error("protected policy: {0}")]
    Protected(String),
    #[error("storage: {0}")]
    Storage(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
    /// The user stopped the request. It says nothing about the provider.
    #[error("interrupted by the user")]
    Interrupted,
}

impl BeastError {
    /// Process exit code used by the CLI.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Invalid(_) => 2,
            Self::PermissionDenied(_) | Self::Protected(_) => 3,
            Self::BudgetExhausted(_) => 4,
            Self::Verification(_) => 5,
            Self::Provider(_) => 6,
            Self::Unavailable(_) => 7,
            Self::Conflict(_) => 8,
            // As a process stopped by Ctrl+C reports.
            Self::Interrupted => 130,
            Self::NotFound(_) | Self::Tool(_) | Self::Storage(_) | Self::Io(_) | Self::Other(_) => {
                1
            }
        }
    }
}

pub type Result<T> = std::result::Result<T, BeastError>;

impl fmt::Display for super::Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            super::Verdict::Verified => "verified",
            super::Verdict::Rejected => "rejected",
            super::Verdict::Incomplete => "incomplete",
            super::Verdict::Blocked => "blocked",
            super::Verdict::BudgetExhausted => "budget_exhausted",
        })
    }
}
