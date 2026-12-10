//! Example service contract and network-denial errors.
//!
//! The example is text. It does not start a process. An error that contains
//! `Network` or `denied` is not acceptance.

/// TOML [`crate::load_contract`] accepts, with tests protected and one command.
///
/// The command requirement's `expect_exit` is 0. This text does not start a
/// process and is not a verdict.
#[must_use]
pub fn service_contract_example() -> &'static str {
    r#"
id = "service"
protect_tests = true

[[requirements]]
type = "command"
id = "check"
command = "exit 0"
expect_exit = 0
"#
}

/// True when `tool_error` contains `Network` or `denied`.
///
/// A denial is not acceptance. [`crate::verify`] still chooses the verdict, and
/// [`beast_kernel::Verdict::Verified`] is the only accepting one.
#[must_use]
pub fn network_denied_is_not_success(tool_error: &str) -> bool {
    tool_error.contains("Network") || tool_error.contains("denied")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use beast_kernel::Verdict;

    use super::{network_denied_is_not_success, service_contract_example};
    use crate::{load_contract, verify, Requirement, VerifyRequest};

    #[test]
    fn service_contract_example_loads() {
        let contract = load_contract(service_contract_example()).unwrap();
        assert_eq!(contract.id, "service");
        assert!(contract.protect_tests);
        assert!(matches!(
            contract.requirements.as_slice(),
            [Requirement::Command { id, command, expect_exit: 0, .. }]
                if id == "check" && command == "exit 0"
        ));
    }

    #[test]
    fn network_or_denied_is_not_success() {
        assert!(network_denied_is_not_success("Network"));
        assert!(network_denied_is_not_success("denied"));
        assert!(network_denied_is_not_success("Network is explicitly denied"));
        assert!(network_denied_is_not_success("network access is denied"));
        assert!(!network_denied_is_not_success("network"));
        assert!(!network_denied_is_not_success(""));
        assert!(!network_denied_is_not_success("permission granted"));
    }

    #[test]
    fn network_denied_string_does_not_verify_a_command_that_exits_1() {
        let tool_error = "Network is explicitly denied";
        assert!(network_denied_is_not_success(tool_error));

        let source =
            service_contract_example().replace("command = \"exit 0\"", "command = \"exit 1\"");
        let contract = load_contract(&source).unwrap();
        assert!(contract.protect_tests);
        assert!(matches!(
            contract.requirements.as_slice(),
            [Requirement::Command { command, expect_exit: 0, .. }] if command == "exit 1"
        ));

        let outcome = verify(VerifyRequest {
            commands: None,
            intent: None,
            contract: &contract,
            workspace: Path::new("."),
            baseline_failures: &[],
            current_failures: &[],
            diff: Some(tool_error),
        });
        assert!(outcome.checks.iter().any(|check| check.detail.contains("exit 1, expected 0")));
        assert_ne!(outcome.verdict, Verdict::Verified);
        assert_eq!(outcome.verdict, Verdict::Rejected);
    }
}
