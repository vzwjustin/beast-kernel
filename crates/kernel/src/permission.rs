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
    /// Hostnames the `http_request` tool may contact. Empty, the default, allows
    /// none. It narrows `Capability::Network` and never grants it: a host is
    /// reachable only when the capability is allowed and the name is listed.
    #[serde(default)]
    pub network_hosts: Vec<String>,
    /// Root certificate files (PEM) a single `http_request` call may add to its
    /// trust, named by `extra_root`. A call can name only an entry of this
    /// list, exactly as written, so the model never supplies a path or a
    /// certificate. Empty, the default, allows none.
    #[serde(default)]
    pub network_roots: Vec<String>,
}

/// A hostname as it is compared: ASCII lower case, without a trailing dot.
fn host_key(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl Policy {
    #[must_use]
    pub fn workspace_default(workspace: PathBuf) -> Self {
        Self {
            workspace,
            network_hosts: Vec::new(),
            network_roots: Vec::new(),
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

    /// Whether `name` is an entry of `network_roots`, compared exactly.
    #[must_use]
    pub fn allows_root(&self, name: &str) -> bool {
        !name.is_empty() && self.network_roots.iter().any(|entry| entry == name)
    }

    /// Whether `host` may be contacted: `Network` is allowed and the exact
    /// name, compared without case or a trailing dot, is in `network_hosts`.
    /// An entry with a wildcard, a scheme, a port, or a path equals no host.
    #[must_use]
    pub fn allows_host(&self, host: &str) -> bool {
        let wanted = host_key(host);
        // Only the characters of a hostname or an IP literal: a wildcard, a
        // scheme, a port, or a path in a list entry can never equal one.
        let plain = wanted.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '_' | ':' | '[' | ']')
        });
        !wanted.is_empty()
            && plain
            && self.allows(&Capability::Network)
            && self.network_hosts.iter().any(|entry| host_key(entry) == wanted)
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

/// Lexical reason self-improvement must not write `relative`.
///
/// `\\` is normalized to `/`. Empty and `.` components are ignored, and
/// letter case is too, because a case-insensitive filesystem opens
/// `Security/` as `security/`. A `..` component is refused: this function
/// does not read the filesystem, so it cannot say where such a path ends.
/// A caller that writes must also pass the path it resolved; see
/// `apply_improvement`.
#[must_use]
pub fn self_improvement_block_reason(relative: &str) -> Option<&'static str> {
    let slashed = relative.replace('\\', "/").to_lowercase();
    let ends_with_separator = slashed.ends_with('/');
    let components: Vec<&str> =
        slashed.split('/').filter(|part| !part.is_empty() && *part != ".").collect();

    if components.contains(&"..") {
        return Some("a path with .. is refused for self-improvement");
    }
    if security_directory(&components, ends_with_separator) {
        return Some("security/ is protected from self-improvement");
    }
    if has_sequence(&components, &["eval", "holdout"]) {
        return Some("eval/holdout is protected from self-improvement");
    }
    if has_sequence(&components, &["contracts", "protected"]) {
        return Some("contracts/protected is protected from self-improvement");
    }
    if components.contains(&"scorer.rs") {
        return Some("scorer.rs is protected from self-improvement");
    }
    if components.contains(&"scorer") {
        return Some("scorer is protected from self-improvement");
    }
    None
}

fn security_directory(components: &[&str], ends_with_separator: bool) -> bool {
    components.iter().enumerate().any(|(index, part)| {
        *part == "security" && (index + 1 < components.len() || ends_with_separator)
    })
}

fn has_sequence(components: &[&str], sequence: &[&str]) -> bool {
    let width = sequence.len();
    width > 0 && components.windows(width).any(|window| window == sequence)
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
    } else if candidate.symlink_metadata().is_ok() {
        // `exists` follows links, so this is a link whose target is missing.
        // A write through it would create the target, wherever that is.
        return Err(format!("path {} is a symbolic link to a missing file", candidate.display()));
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
        authorize, path_within_workspace, resolve_in_workspace, self_improvement_block_reason,
        AuthRequest, Capability, Decision, Policy,
    };
    use std::fs;

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_file_that_does_not_exist_yet_is_not_a_new_file_in_the_workspace() {
        let outside = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let target = outside.path().join("made-outside.txt");
        std::os::unix::fs::symlink(&target, dir.path().join("link.txt")).unwrap();
        let error = resolve_in_workspace(dir.path(), std::path::Path::new("link.txt")).unwrap_err();
        assert!(error.contains("symbolic link"), "{error}");
        // The same link under a directory that is itself new.
        fs::create_dir(dir.path().join("sub")).unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("sub/link.txt")).unwrap();
        assert!(resolve_in_workspace(dir.path(), std::path::Path::new("sub/link.txt")).is_err());
        // A link to a missing file inside the workspace is refused too: the
        // check does not follow the link to find out.
        std::os::unix::fs::symlink(dir.path().join("later.txt"), dir.path().join("in.txt"))
            .unwrap();
        assert!(resolve_in_workspace(dir.path(), std::path::Path::new("in.txt")).is_err());
        // A plain new file is still allowed.
        assert!(resolve_in_workspace(dir.path(), std::path::Path::new("new.txt")).is_ok());
    }

    #[test]
    fn the_improvement_guard_ignores_case_and_refuses_dot_dot() {
        for path in [
            "eval/public/../holdout/case.json",
            "a/../security/policy.toml",
            "Security/policy.toml",
            "EVAL/Holdout/case.json",
            "Contracts/PROTECTED/x.toml",
            "src\\..\\scorer.rs",
        ] {
            assert!(self_improvement_block_reason(path).is_some(), "{path}");
        }
        assert!(self_improvement_block_reason("src/lib.rs").is_none());
        assert!(self_improvement_block_reason("docs/security.md").is_none());
    }

    #[test]
    fn a_host_is_allowed_only_with_the_network_capability_and_an_exact_listed_name() {
        let mut policy = Policy::workspace_default(std::path::PathBuf::from("/w"));
        policy.network_hosts = vec!["Example.COM.".into(), "*.wild.test".into(), "".into()];
        // Listed, but the capability is denied by default.
        assert!(!policy.allows_host("example.com"));
        policy.deny.retain(|capability| *capability != Capability::Network);
        policy.allow.push(Capability::Network);
        assert!(policy.allows_host("example.com"));
        assert!(policy.allows_host("EXAMPLE.com."));
        assert!(!policy.allows_host("evil-example.com"));
        assert!(!policy.allows_host("sub.example.com"));
        assert!(!policy.allows_host("a.wild.test"));
        assert!(!policy.allows_host("*.wild.test"));
        assert!(!policy.allows_host(""));
        // The capability with no listed host reaches nothing.
        policy.network_hosts.clear();
        assert!(!policy.allows_host("example.com"));
        // A denial wins over the list.
        policy.network_hosts.push("example.com".into());
        policy.deny.push(Capability::Network);
        assert!(!policy.allows_host("example.com"));
    }

    #[test]
    fn a_root_file_is_allowed_only_by_its_exact_listed_text() {
        let mut policy = Policy::workspace_default(std::path::PathBuf::from("/w"));
        assert!(!policy.allows_root("/etc/ssl/ca.pem"));
        policy.network_roots = vec!["/etc/ssl/ca.pem".into(), String::new()];
        assert!(policy.allows_root("/etc/ssl/ca.pem"));
        assert!(!policy.allows_root(""));
        assert!(!policy.allows_root("/etc/ssl/./ca.pem"));
        assert!(!policy.allows_root("/etc/ssl/CA.pem"));
        assert!(!policy.allows_root("/etc/ssl/ca.pem "));
    }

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

    #[test]
    fn self_improvement_allows_ordinary_sources() {
        assert_eq!(self_improvement_block_reason("src/lib.rs"), None);
        assert_eq!(self_improvement_block_reason("crates/verify/src/lib.rs"), None);
        assert_eq!(self_improvement_block_reason("holdout_notes.txt"), None);
        assert_eq!(self_improvement_block_reason("not_scorer.rs"), None);
        assert_eq!(self_improvement_block_reason("eval/holdout_notes.txt"), None);
        assert_eq!(self_improvement_block_reason("notsecurity/policy.toml"), None);
        assert_eq!(self_improvement_block_reason("foo/security"), None);
        assert_eq!(self_improvement_block_reason("contracts/protected_notes.txt"), None);
    }

    #[test]
    fn self_improvement_blocks_protected_paths() {
        assert_eq!(
            self_improvement_block_reason("eval/holdout/cases.json"),
            Some("eval/holdout is protected from self-improvement")
        );
        assert_eq!(
            self_improvement_block_reason("src/scorer.rs"),
            Some("scorer.rs is protected from self-improvement")
        );
        assert_eq!(
            self_improvement_block_reason("eval/scorer/weights.txt"),
            Some("scorer is protected from self-improvement")
        );
        assert_eq!(
            self_improvement_block_reason("security/policy.toml"),
            Some("security/ is protected from self-improvement")
        );
        assert_eq!(
            self_improvement_block_reason("contracts/protected/schema.json"),
            Some("contracts/protected is protected from self-improvement")
        );
        assert_eq!(
            self_improvement_block_reason("security/eval/holdout/scorer.rs"),
            Some("security/ is protected from self-improvement")
        );
    }

    #[test]
    fn self_improvement_normalizes_backslashes_and_dot_segments() {
        assert_eq!(
            self_improvement_block_reason("eval\\holdout\\cases.json"),
            self_improvement_block_reason("eval/holdout/cases.json")
        );
        assert_eq!(
            self_improvement_block_reason("src\\scorer.rs"),
            self_improvement_block_reason("src/scorer.rs")
        );
        assert_eq!(
            self_improvement_block_reason("eval\\scorer\\weights.txt"),
            self_improvement_block_reason("eval/scorer/weights.txt")
        );
        assert_eq!(
            self_improvement_block_reason("security\\policy.toml"),
            self_improvement_block_reason("security/policy.toml")
        );
        assert_eq!(
            self_improvement_block_reason("security/./policy.toml"),
            self_improvement_block_reason("security/policy.toml")
        );
        assert_eq!(
            self_improvement_block_reason("eval/./holdout/cases.json"),
            self_improvement_block_reason("eval/holdout/cases.json")
        );
        assert_eq!(
            self_improvement_block_reason("security/"),
            Some("security/ is protected from self-improvement")
        );
    }
}
