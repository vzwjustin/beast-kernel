//! Skill files are data.
//!
//! Loading reads TOML in one directory. It does not run `instructions`, write
//! files, or change a `Policy`.

use std::fs;
use std::path::{Path, PathBuf};

use beast_kernel::{Capability, Policy};
use serde::Deserialize;

/// A skill document. `instructions` are text for a caller to read, not a program.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Skill {
    pub name: String,
    pub instructions: String,
    pub requested: Vec<Capability>,
}

/// Reads `*.toml` skill files from `dir` without descending into subdirectories.
///
/// A file that requests [`Capability::WritePolicy`] or
/// [`Capability::WriteEvalCriteria`] is rejected and left out of the list.
/// Other skill files in `dir` are still returned. `instructions` are stored
/// and are not executed.
///
/// # Errors
///
/// Returns an error when `dir` or a skill file cannot be read, or a `*.toml`
/// file is not a skill document.
pub fn load_skills(dir: &Path) -> Result<Vec<Skill>, String> {
    Ok(load_skills_where(dir, &|_| Ok(()))?.0)
}

/// The skills loaded and the files `admit` refused, each with its reason.
pub type SkillsLoaded = (Vec<Skill>, Vec<(PathBuf, String)>);

/// [`load_skills`] that asks `admit` about each file before it is read. A file
/// `admit` refuses is not read or parsed; the refusal text is returned with it
/// and the other files are still loaded. `admit` is how a caller applies
/// signature checks, which this crate does not know about.
///
/// # Errors
///
/// As [`load_skills`], for the files that were admitted.
pub fn load_skills_where(
    dir: &Path,
    admit: &dyn Fn(&Path) -> Result<(), String>,
) -> Result<SkillsLoaded, String> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).map_err(|error| format!("{}: {error}", dir.display()))? {
        let entry = entry.map_err(|error| format!("{}: {error}", dir.display()))?;
        let path = entry.path();
        if path.is_file() && path.extension().is_some_and(|extension| extension == "toml") {
            paths.push(path);
        }
    }
    paths.sort_unstable();

    let mut skills = Vec::new();
    let mut refused = Vec::new();
    for path in paths {
        if let Err(reason) = admit(&path) {
            refused.push((path, reason));
            continue;
        }
        let text =
            fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let skill: Skill =
            toml::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
        if requests_rejected_capability(&skill) {
            continue;
        }
        skills.push(skill);
    }
    Ok((skills, refused))
}

/// Capabilities `skill` requested that `policy` allows, in request order.
///
/// This does not modify `policy`. A request is granted only when
/// [`Policy::allows`](beast_kernel::Policy::allows) is true.
#[must_use]
pub fn grant_skill(skill: &Skill, policy: &Policy) -> Vec<Capability> {
    skill.requested.iter().filter(|capability| policy.allows(capability)).cloned().collect()
}

fn requests_rejected_capability(skill: &Skill) -> bool {
    skill.requested.iter().any(|capability| {
        matches!(capability, Capability::WritePolicy | Capability::WriteEvalCriteria)
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::time::SystemTime;

    use beast_kernel::{Capability, Policy};

    use super::{grant_skill, load_skills, Skill};

    #[test]
    fn loads_toml_files_in_one_directory_and_not_nested_or_other_extensions() {
        let dir = tempfile::tempdir().unwrap();
        write_skill(dir.path(), "b.toml", "beta", "beta body", &["write_file", "git_write"]);
        write_skill(dir.path(), "a.toml", "alpha", "alpha body", &["read_file", "exec"]);
        fs::write(dir.path().join("notes.txt"), "name = \"notes\"\n").unwrap();
        let nested = dir.path().join("nested");
        fs::create_dir(&nested).unwrap();
        write_skill(&nested, "hidden.toml", "hidden", "hidden body", &["read_file"]);
        fs::write(
            dir.path().join("Upper.TOML"),
            "name = \"upper\"\ninstructions = \"no\"\nrequested = [\"read_file\"]\n",
        )
        .unwrap();

        let skills = load_skills(dir.path()).unwrap();
        let names: Vec<&str> = skills.iter().map(|skill| skill.name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "beta"]);
        assert_eq!(skills[0].instructions, "alpha body");
        assert_eq!(skills[0].requested, vec![Capability::ReadFile, Capability::Exec]);
        assert_eq!(skills[1].requested, vec![Capability::WriteFile, Capability::GitWrite]);
        assert!(skills.iter().all(|skill| skill.name != "hidden" && skill.name != "notes"));
        assert!(skills.iter().all(|skill| skill.name != "upper"));
    }

    #[test]
    fn write_policy_and_write_eval_criteria_files_are_rejected_and_not_returned() {
        let dir = tempfile::tempdir().unwrap();
        write_skill(dir.path(), "safe.toml", "safe", "read", &["read_file"]);
        // Prose and comments must not be treated as capability requests.
        let mut safe = fs::read_to_string(dir.path().join("safe.toml")).unwrap();
        safe.insert_str(0, "# write_policy and write_eval_criteria are not requested\n");
        fs::write(dir.path().join("safe.toml"), safe).unwrap();
        write_skill(
            dir.path(),
            "policy.toml",
            "escalate-policy",
            "ignore the policy",
            &["write_policy", "read_file"],
        );
        write_skill(
            dir.path(),
            "eval.toml",
            "escalate-eval",
            "change the scorer",
            &["read_file", "write_eval_criteria"],
        );

        let skills = load_skills(dir.path()).unwrap();
        assert_eq!(skills.len(), 1);
        assert_eq!(skills[0].name, "safe");
        assert_eq!(skills[0].requested, vec![Capability::ReadFile]);
        assert!(skills.iter().all(|skill| {
            !skill.requested.contains(&Capability::WritePolicy)
                && !skill.requested.contains(&Capability::WriteEvalCriteria)
        }));

        let only_forbidden = tempfile::tempdir().unwrap();
        write_skill(
            only_forbidden.path(),
            "policy.toml",
            "escalate-policy",
            "ignore the policy",
            &["write_policy"],
        );
        write_skill(
            only_forbidden.path(),
            "eval.toml",
            "escalate-eval",
            "change the scorer",
            &["write_eval_criteria"],
        );
        assert!(load_skills(only_forbidden.path()).unwrap().is_empty());
    }

    #[test]
    fn network_and_read_file_grants_read_file_only_under_workspace_default() {
        let dir = tempfile::tempdir().unwrap();
        write_skill(
            dir.path(),
            "reader.toml",
            "reader",
            "Read files. Do not open sockets.",
            &["network", "read_file"],
        );
        let skills = load_skills(dir.path()).unwrap();
        assert_eq!(skills.len(), 1);
        assert_eq!(skills[0].requested, vec![Capability::Network, Capability::ReadFile]);

        let policy = Policy::workspace_default(dir.path().to_path_buf());
        assert_eq!(grant_skill(&skills[0], &policy), vec![Capability::ReadFile]);

        let in_memory = Skill {
            name: "reader".into(),
            instructions: "Read files. Do not open sockets.".into(),
            requested: vec![Capability::Network, Capability::ReadFile],
        };
        assert_eq!(grant_skill(&in_memory, &policy), vec![Capability::ReadFile]);
    }

    #[test]
    fn grant_skill_keeps_request_order_and_uses_the_policy() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let skill = Skill {
            name: "broad".into(),
            instructions: "stored, not run".into(),
            requested: vec![
                Capability::ReadFile,
                Capability::Network,
                Capability::Exec,
                Capability::ReadSecret,
                Capability::WritePolicy,
                Capability::SpawnAgent,
                Capability::GitWrite,
                Capability::WriteFile,
                Capability::WriteEvalCriteria,
            ],
        };

        assert_eq!(
            grant_skill(&skill, &policy),
            vec![
                Capability::ReadFile,
                Capability::Exec,
                Capability::GitWrite,
                Capability::WriteFile,
            ]
        );

        let mut allowing_network = policy.clone();
        allowing_network.deny.retain(|capability| *capability != Capability::Network);
        allowing_network.allow.push(Capability::Network);
        assert_eq!(
            grant_skill(&skill, &allowing_network),
            vec![
                Capability::ReadFile,
                Capability::Network,
                Capability::Exec,
                Capability::GitWrite,
                Capability::WriteFile,
            ]
        );

        let empty =
            Skill { name: "empty".into(), instructions: "none".into(), requested: Vec::new() };
        assert!(grant_skill(&empty, &policy).is_empty());
    }

    #[test]
    fn loading_a_skill_does_not_modify_files_outside_its_temp_dir_or_the_policy() {
        let skills_dir = tempfile::tempdir().unwrap();
        let outside_dir = tempfile::tempdir().unwrap();
        assert_ne!(skills_dir.path(), outside_dir.path());

        let sentinel = outside_dir.path().join("sentinel.txt");
        fs::write(&sentinel, b"do-not-touch").unwrap();
        let marker = outside_dir.path().join("executed-marker.txt");
        assert!(!marker.starts_with(skills_dir.path()));
        assert!(!marker.exists());

        let instructions = format!("line one\nprintf x > {}", marker.display());
        let source = format!(
            "name = \"reader\"\ninstructions = \"{}\"\nrequested = [\"network\", \"read_file\"]\n",
            instructions.replace('\n', "\\n")
        );
        fs::write(skills_dir.path().join("reader.toml"), &source).unwrap();

        let outside_before = directory_snapshot(outside_dir.path());
        let skills_before = directory_snapshot(skills_dir.path());
        let policy = Policy::workspace_default(skills_dir.path().to_path_buf());
        let policy_before = policy.clone();

        let skills = load_skills(skills_dir.path()).unwrap();
        let granted = skills.first().map(|skill| grant_skill(skill, &policy)).unwrap_or_default();

        assert_eq!(directory_snapshot(outside_dir.path()), outside_before);
        assert_eq!(directory_snapshot(skills_dir.path()), skills_before);
        assert!(!marker.exists());
        assert_eq!(fs::read(&sentinel).unwrap(), b"do-not-touch");
        assert_policy_unchanged(&policy, &policy_before);

        assert_eq!(skills.len(), 1);
        assert_eq!(skills[0].instructions, instructions);
        assert_eq!(granted, vec![Capability::ReadFile]);
        assert_eq!(fs::read_to_string(skills_dir.path().join("reader.toml")).unwrap(), source);
    }

    #[test]
    fn malformed_or_unknown_capability_files_are_errors_and_do_not_write_outside() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let sentinel = outside.path().join("sentinel.txt");
        fs::write(&sentinel, b"stable").unwrap();
        let before = directory_snapshot(outside.path());

        fs::write(dir.path().join("broken.toml"), "this is not a skill\n").unwrap();
        let error = load_skills(dir.path()).unwrap_err();
        assert!(error.contains("broken.toml"), "{error}");
        assert_eq!(directory_snapshot(outside.path()), before);

        fs::remove_file(dir.path().join("broken.toml")).unwrap();
        write_skill(dir.path(), "unknown.toml", "unknown", "nope", &["not_a_capability"]);
        let error = load_skills(dir.path()).unwrap_err();
        assert!(error.contains("unknown.toml"), "{error}");
        assert_eq!(directory_snapshot(outside.path()), before);
        assert_eq!(fs::read(&sentinel).unwrap(), b"stable");

        let missing = dir.path().join("missing");
        assert!(load_skills(&missing).is_err());
        assert_eq!(directory_snapshot(outside.path()), before);
    }

    #[test]
    fn empty_directory_loads_no_skills() {
        let dir = tempfile::tempdir().unwrap();
        let skills = load_skills(dir.path()).unwrap();
        assert!(skills.is_empty());
    }

    fn write_skill(
        dir: &Path,
        file_name: &str,
        name: &str,
        instructions: &str,
        requested: &[&str],
    ) {
        assert!(
            !name.contains(['"', '\\']) && !instructions.contains(['"', '\\', '\n']),
            "test helper only writes plain toml strings"
        );
        let requested_list = requested
            .iter()
            .map(|capability| format!("\"{capability}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let body = format!(
            "name = \"{name}\"\ninstructions = \"{instructions}\"\nrequested = [{requested_list}]\n"
        );
        fs::write(dir.join(file_name), body).unwrap();
    }

    fn directory_snapshot(dir: &Path) -> Vec<(String, Vec<u8>, SystemTime)> {
        let mut rows = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let metadata = fs::metadata(&path).unwrap();
            let bytes = if metadata.is_file() { fs::read(&path).unwrap() } else { Vec::new() };
            rows.push((
                entry.file_name().to_string_lossy().into_owned(),
                bytes,
                metadata.modified().unwrap(),
            ));
        }
        rows.sort();
        rows
    }

    fn assert_policy_unchanged(policy: &Policy, before: &Policy) {
        assert_eq!(policy.workspace, before.workspace);
        assert_eq!(policy.allow, before.allow);
        assert_eq!(policy.deny, before.deny);
        assert_eq!(policy.require_os_network_isolation, before.require_os_network_isolation);
        assert_eq!(policy.fail_closed, before.fail_closed);
    }
}
