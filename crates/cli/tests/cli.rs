use std::process::Command;

fn beast(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_beast"));
    command.arg("--workspace").arg(dir).args(args);
    command.output().expect("beast binary")
}

#[test]
fn doctor_reports_unavailable_capabilities_and_a_scripted_run_stays_single_agent() {
    let dir = tempfile::tempdir().unwrap();
    let doctor = beast(dir.path(), &["doctor", "--json"]);
    assert!(doctor.status.success(), "{}", String::from_utf8_lossy(&doctor.stderr));
    let doctor_body = String::from_utf8(doctor.stdout).unwrap();
    assert!(doctor_body.contains("\"name\":\"sqlite\""));
    assert!(doctor_body.contains("\"name\":\"formal_verification\",\"available\":false"));
    assert!(doctor_body.contains("\"name\":\"tree_sitter\",\"available\":false"));

    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));

    let script = dir.path().join("script.json");
    std::fs::write(&script, r#"[{"type":"text","text":"no code change"}]"#).unwrap();
    let run = beast(
        dir.path(),
        &[
            "run",
            "--task",
            "fix the typo in the comment",
            "--script",
            script.to_str().unwrap(),
            "--json",
        ],
    );
    let body = String::from_utf8(run.stdout).unwrap();
    assert!(
        body.contains("\"delegations\":0"),
        "lightweight task launched extra agents: {body}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(body.contains("Incomplete") || body.contains("incomplete"));
}
