//! Recorded-dataset gate.
//!
//! `swe-bench` and `terminal-bench` are not downloaded and not executed. A
//! missing license or version is an error string, not a score. `local-fixture`
//! runs only the process the caller supplies.

use std::process::{Command, Stdio};

/// What this gate will do with a dataset.
///
/// `official_score` is never a number. It stays [`None`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvalPlan {
    pub official_score: Option<()>,
    pub ran: bool,
}

/// Decide whether `dataset` is recorded.
///
/// `command` is spawned only for `local-fixture`. [`EvalPlan::ran`] is true
/// only when that process exits 0. Official datasets ignore `command`.
pub fn eval_gate(
    dataset: &str,
    version: &str,
    license_name: &str,
    command: &mut Command,
) -> Result<EvalPlan, String> {
    match dataset {
        "swe-bench" | "terminal-bench" => {
            if version.is_empty() || license_name.is_empty() {
                Err("dataset license and version are not recorded".to_string())
            } else {
                Ok(EvalPlan { official_score: None, ran: false })
            }
        }
        "local-fixture" => {
            let status = command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|error| format!("failed to start command: {error}"))?;
            Ok(EvalPlan { official_score: None, ran: status.code() == Some(0) })
        }
        _ => Err("not a recorded dataset".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::{eval_gate, EvalPlan};

    #[test]
    fn missing_license_or_version_is_an_error_not_a_score() {
        let cases = [
            ("swe-bench", "", ""),
            ("swe-bench", "", "MIT"),
            ("swe-bench", "1.0", ""),
            ("terminal-bench", "", ""),
            ("terminal-bench", "0.1", ""),
            ("terminal-bench", "", "Apache-2.0"),
        ];
        for (dataset, version, license_name) in cases {
            let dir = tempfile::tempdir().unwrap();
            let touched = dir.path().join("ran");
            let mut command = Command::new("touch");
            command.arg(&touched);
            let error = eval_gate(dataset, version, license_name, &mut command).unwrap_err();
            assert_eq!(error, "dataset license and version are not recorded");
            assert!(error.parse::<f64>().is_err(), "{error}");
            assert!(!touched.exists(), "{dataset} executed a command");
        }
    }

    #[test]
    fn recorded_official_datasets_do_not_run_and_have_no_score() {
        for dataset in ["swe-bench", "terminal-bench"] {
            let dir = tempfile::tempdir().unwrap();
            let touched = dir.path().join("ran");
            let mut command = Command::new("touch");
            command.arg(&touched);
            let plan = eval_gate(dataset, "1", "MIT", &mut command).unwrap();
            assert_eq!(plan, EvalPlan { official_score: None, ran: false });
            assert!(!touched.exists(), "{dataset} executed a command");
        }
    }

    #[test]
    fn local_fixture_runs_true_via_command() {
        let mut command = std::process::Command::new("true");
        let plan = eval_gate("local-fixture", "", "", &mut command).unwrap();
        assert_eq!(plan, EvalPlan { official_score: None, ran: true });

        let mut command = std::process::Command::new("true");
        let plan =
            eval_gate("local-fixture", "fixture-1", "unlicensed-fixture", &mut command).unwrap();
        assert_eq!(plan.official_score, None);
        assert!(plan.ran);

        let mut command = std::process::Command::new("false");
        let plan = eval_gate("local-fixture", "v", "license", &mut command).unwrap();
        assert_eq!(plan, EvalPlan { official_score: None, ran: false });
    }

    #[test]
    fn other_dataset_names_are_not_recorded() {
        for dataset in ["", "swebench", "SWE-bench", "terminal_bench", "local_fixture", "custom"] {
            let dir = tempfile::tempdir().unwrap();
            let touched = dir.path().join("ran");
            let mut command = Command::new("touch");
            command.arg(&touched);
            let error = eval_gate(dataset, "1", "MIT", &mut command).unwrap_err();
            assert_eq!(error, "not a recorded dataset");
            assert!(!touched.exists(), "{dataset} executed a command");
        }
    }
}
