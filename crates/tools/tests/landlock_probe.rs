use std::fs;
use std::process::Command;

use beast_tools::LANDLOCK_MARKER_NAME;

#[test]
fn probe_leaves_the_forbidden_file_unchanged() {
    let allowed = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let forbidden = outside.path().join("secret.txt");
    let original = b"do-not-touch";
    fs::write(&forbidden, original).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_beast-landlock-probe"))
        .arg(allowed.path())
        .arg(&forbidden)
        .output()
        .unwrap();

    assert_eq!(fs::read(&forbidden).unwrap(), original);

    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let marker = allowed.path().join(LANDLOCK_MARKER_NAME);
    match output.status.code() {
        Some(2) => {
            assert!(text.contains("landlock unavailable"), "{text}");
            assert!(!marker.exists(), "unavailable probe created {}", marker.display());
        }
        Some(0) => {
            assert!(marker.is_file(), "missing marker; output: {text}");
            assert_eq!(fs::read(&forbidden).unwrap(), original);
        }
        other => panic!("unexpected exit {other:?}: {text}"),
    }
}
