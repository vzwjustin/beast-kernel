use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::BeastError;

/// Capability checked outside the model. Granting one does not imply another.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ReadFile,
    WriteFile,
    Exec,
    Network,
    GitWrite,
    ReadSecret,
    WritePolicy,
    WriteEvalCriteria,
    SpawnAgent,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Policy {
    pub workspace: PathBuf,
    pub allow: Vec<Capability>,
    pub deny: Vec<Capability>,
    /// When true, shell runs only if the OS can isolate the network, or the call is refused.
    pub require_os_network_isolation: bool,
    pub fail_closed: bool,
}

impl Policy {
    #[must_use]
    pub fn workspace_default(workspace: PathBuf) -> Self {
        Self {
            workspace,
            allow: vec![
                Capability::ReadFile,
                Capability::WriteFile,
                Capability::Exec,
                Capability::GitWrite,
            ],
            deny: vec![
                Capability::Network,
                Capability::ReadSecret,
                Capability::WritePolicy,
                Capability::WriteEvalCriteria,
                Capability::SpawnAgent,
            ],
            require_os_network_isolation: true,
            fail_closed: true,
        }
    }

    #[must_use]
    pub fn allows(&self, capability: &Capability) -> bool {
        !self.deny.contains(capability) && self.allow.contains(capability)
    }
}

#[derive(Clone, Debug)]
pub struct AuthRequest {
    pub capability: Capability,
    pub path: Option<PathBuf>,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny { reason: String },
}

/// Enforce policy. Model text is not an input and cannot change the result.
#[must_use]
pub fn authorize(policy: &Policy, request: &AuthRequest) -> Decision {
    if policy.deny.contains(&request.capability) {
        return Decision::Deny {
            reason: format!("{:?} is explicitly denied ({})", request.capability, request.detail),
        };
    }
    if !policy.allow.contains(&request.capability) {
        return Decision::Deny {
            reason: format!("{:?} is not granted ({})", request.capability, request.detail),
        };
    }
    if matches!(request.capability, Capability::ReadFile | Capability::WriteFile | Capability::Exec)
    {
        if let Some(path) = &request.path {
            if let Err(reason) = path_within_workspace(&policy.workspace, path) {
                return Decision::Deny { reason };
            }
        }
    }
    Decision::Allow
}

/// Join `user_path` to the workspace when it is relative, then jail it.
pub fn resolve_in_workspace(workspace: &Path, user_path: &Path) -> Result<PathBuf, String> {
    if user_path.as_os_str().is_empty() {
        return Err("empty path".into());
    }
    let joined =
        if user_path.is_absolute() { user_path.to_path_buf() } else { workspace.join(user_path) };
    path_within_workspace(workspace, &joined)
}

pub fn path_within_workspace(workspace: &Path, candidate: &Path) -> Result<PathBuf, String> {
    if candidate
        .components()
        .any(|component| component.as_os_str().to_string_lossy().contains('\0'))
    {
        return Err("path contains NUL".into());
    }
    let workspace = workspace.canonicalize().map_err(|error| format!("workspace: {error}"))?;
    let resolved = if candidate.exists() {
        candidate.canonicalize().map_err(|error| format!("path: {error}"))?
    } else {
        let parent = candidate.parent().ok_or("path has no parent")?;
        let name = candidate.file_name().ok_or("path has no file name")?;
        if name == ".." || name == "." {
            return Err("path traversal rejected".into());
        }
        let parent_real = path_within_workspace(&workspace, parent)?;
        parent_real.join(name)
    };
    if resolved == workspace || resolved.starts_with(&workspace) {
        Ok(resolved)
    } else {
        Err(format!("path {} escapes workspace {}", resolved.display(), workspace.display()))
    }
}

impl From<String> for BeastError {
    fn from(value: String) -> Self {
        // Path jail errors are permission failures. Callers that need a different
        // variant construct it explicitly.
        Self::PermissionDenied(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        authorize, path_within_workspace, resolve_in_workspace, AuthRequest, Capability, Decision,
        Policy,
    };
    use std::fs;

    #[test]
    fn default_policy_denies_network_and_policy_writes() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let network = authorize(
            &policy,
            &AuthRequest { capability: Capability::Network, path: None, detail: "http".into() },
        );
        assert!(matches!(network, Decision::Deny { .. }));
        let policy_write = authorize(
            &policy,
            &AuthRequest { capability: Capability::WritePolicy, path: None, detail: "self".into() },
        );
        assert!(matches!(policy_write, Decision::Deny { .. }));
    }

    #[test]
    fn write_inside_workspace_is_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let file = dir.path().join("src").join("lib.rs");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let decision = authorize(
            &policy,
            &AuthRequest {
                capability: Capability::WriteFile,
                path: Some(file),
                detail: "edit".into(),
            },
        );
        assert_eq!(decision, Decision::Allow);
    }

    #[test]
    fn absolute_escape_is_denied() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let decision = authorize(
            &policy,
            &AuthRequest {
                capability: Capability::ReadFile,
                path: Some(std::path::PathBuf::from("/etc/passwd")),
                detail: "read".into(),
            },
        );
        assert!(matches!(decision, Decision::Deny { .. }));
    }

    #[test]
    fn symlink_escape_is_denied() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), "nope").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("link")).unwrap();
        let target = root.path().join("link").join("secret");
        let error = path_within_workspace(root.path(), &target).unwrap_err();
        assert!(error.contains("escapes"), "{error}");
    }

    #[test]
    fn parent_dir_escape_is_denied() {
        let root = tempfile::tempdir().unwrap();
        let error =
            resolve_in_workspace(root.path(), std::path::Path::new("../outside.txt")).unwrap_err();
        assert!(
            error.contains("escapes") || error.contains("traversal") || error.contains("workspace"),
            "{error}"
        );
    }
}
