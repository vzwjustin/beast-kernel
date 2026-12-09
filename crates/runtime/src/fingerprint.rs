//! Behavioral fingerprinting: run a command on a set of cases, record what can
//! be observed, and compare two commands or one command against a stored
//! fingerprint.
//!
//! What is observed per case: the exit code, whether the run timed out, stdout,
//! stderr, and the wall time. Nothing else is: files a command writes, network
//! traffic, memory use, and ordering across threads are not captured.
//!
//! Output is normalized with the spec's `[[normalize]]` rules before it is
//! compared, so a timestamp or a pid does not read as a difference. A rule
//! that is too wide hides a real difference; the rules are the author's, and a
//! normalized field is not compared at all.
//!
//! A case may carry `expect_exit`, `expect_stdout`, or `expect_stderr`. Those
//! are requirements someone wrote down, and the candidate is held to them
//! whatever the reference does. Everything else a comparison finds is behavior
//! observed in one particular reference: it says the two differ, not which one
//! is right.
//!
//! The commands in a spec are run as written, without a shell and outside the
//! agent's policy: a person runs `beast fingerprint`, and the spec is theirs.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use beast_kernel::{BeastError, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};

/// The most bytes of one output channel that are kept. The rest is read and dropped.
const CHANNEL_CAP: usize = 1 << 20;
/// A reference faster than this many milliseconds is too quick for a slowdown ratio to mean anything.
const TIMING_FLOOR_MS: u64 = 50;
/// The most characters of a differing line shown in a divergence.
const LINE_CAP: usize = 200;

fn default_timeout() -> u64 {
    10
}

/// A fingerprint spec, read from TOML.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FingerprintSpec {
    /// The command to compare against, as an argument vector. Not needed to
    /// check against a stored fingerprint.
    #[serde(default)]
    pub reference: Vec<String>,
    /// The command under test, as an argument vector.
    pub candidate: Vec<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// A candidate that takes more than this many times the reference's wall
    /// time is reported as advisory. Timing never makes a comparison fail.
    #[serde(default)]
    pub max_slowdown: Option<f64>,
    #[serde(default)]
    pub normalize: Vec<NormalizeRule>,
    #[serde(default, rename = "case")]
    pub cases: Vec<Case>,
}

/// Replace what `pattern` matches with `replace`, in the listed channels.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormalizeRule {
    pub pattern: String,
    pub replace: String,
    /// `stdout`, `stderr`, or both when empty.
    #[serde(default)]
    pub channels: Vec<String>,
}

/// One input for both commands.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    /// Arguments added after the command's own.
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub stdin: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Written requirements. When one is set, the candidate is held to it.
    #[serde(default)]
    pub expect_exit: Option<i32>,
    #[serde(default)]
    pub expect_stdout: Option<String>,
    #[serde(default)]
    pub expect_stderr: Option<String>,
}

/// What one run of one command on one case showed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub millis: u64,
}

/// One way the candidate differs from the reference, a stored fingerprint, or a written requirement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Divergence {
    pub case: String,
    /// `exit_code`, `timed_out`, `stdout`, `stderr`, or `timing`.
    pub channel: String,
    /// `observed` (the reference or a stored fingerprint), `required` (an
    /// `expect_*` field), or `advisory` (timing).
    pub against: String,
    pub expected: String,
    pub actual: String,
    pub detail: String,
}

/// The result of a comparison.
#[derive(Clone, Debug, Serialize)]
pub struct FingerprintReport {
    pub cases: usize,
    pub divergences: Vec<Divergence>,
}

impl FingerprintReport {
    /// Whether the candidate differs in anything that is not advisory.
    pub fn diverged(&self) -> bool {
        self.divergences.iter().any(|divergence| divergence.against != "advisory")
    }
}

/// A recorded reference: what each case showed, after normalization.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredFingerprint {
    pub name: String,
    pub command: Vec<String>,
    pub observations: BTreeMap<String, Observation>,
}

impl FingerprintSpec {
    pub fn from_toml(text: &str) -> Result<Self> {
        let spec: Self = toml::from_str(text)
            .map_err(|error| BeastError::Invalid(format!("fingerprint spec: {error}")))?;
        if spec.candidate.is_empty() {
            return Err(BeastError::Invalid("fingerprint spec: candidate is empty".into()));
        }
        if spec.cases.is_empty() {
            return Err(BeastError::Invalid("fingerprint spec: no [[case]] given".into()));
        }
        let mut seen = std::collections::BTreeSet::new();
        for case in &spec.cases {
            if case.name.trim().is_empty() || !seen.insert(case.name.clone()) {
                return Err(BeastError::Invalid(format!(
                    "fingerprint spec: case names must be non-empty and unique: {:?}",
                    case.name
                )));
            }
        }
        for rule in &spec.normalize {
            Regex::new(&rule.pattern).map_err(|error| {
                BeastError::Invalid(format!(
                    "fingerprint spec: pattern {:?}: {error}",
                    rule.pattern
                ))
            })?;
            if let Some(other) = rule
                .channels
                .iter()
                .find(|channel| !["stdout", "stderr"].contains(&channel.as_str()))
            {
                return Err(BeastError::Invalid(format!(
                    "fingerprint spec: a normalize channel is stdout or stderr, not {other:?}"
                )));
            }
        }
        if spec.max_slowdown.is_some_and(|ratio| ratio.is_nan() || ratio <= 1.0) {
            return Err(BeastError::Invalid("fingerprint spec: max_slowdown must exceed 1".into()));
        }
        Ok(spec)
    }
}

struct Normalizer {
    rules: Vec<(Regex, String, bool, bool)>,
}

impl Normalizer {
    fn new(rules: &[NormalizeRule]) -> Result<Self> {
        let mut compiled = Vec::new();
        for rule in rules {
            let regex = Regex::new(&rule.pattern).map_err(|error| {
                BeastError::Invalid(format!(
                    "fingerprint spec: pattern {:?}: {error}",
                    rule.pattern
                ))
            })?;
            let on =
                |name: &str| rule.channels.is_empty() || rule.channels.iter().any(|c| c == name);
            compiled.push((regex, rule.replace.clone(), on("stdout"), on("stderr")));
        }
        Ok(Self { rules: compiled })
    }

    /// A requirement written in a case, passed through the rules that apply to
    /// its channel, so a normalized field in the output matches the same field in the text.
    fn text(&self, stdout: bool, text: &str) -> String {
        let mut text = text.to_string();
        for (regex, replace, on_stdout, on_stderr) in &self.rules {
            if (stdout && *on_stdout) || (!stdout && *on_stderr) {
                text = regex.replace_all(&text, replace.as_str()).into_owned();
            }
        }
        text
    }

    fn apply(&self, mut observation: Observation) -> Observation {
        for (regex, replace, stdout, stderr) in &self.rules {
            if *stdout {
                observation.stdout =
                    regex.replace_all(&observation.stdout, replace.as_str()).into_owned();
            }
            if *stderr {
                observation.stderr =
                    regex.replace_all(&observation.stderr, replace.as_str()).into_owned();
            }
        }
        observation
    }
}

/// A pipe being read on its own thread. The bytes read so far are kept in
/// `buffer` as they arrive, so they can be taken even if the pipe never ends.
struct Drain {
    buffer: Arc<Mutex<Vec<u8>>>,
    /// Sent to when the pipe reached its end.
    ended: mpsc::Receiver<()>,
}

/// Read a pipe to its end on a thread, keeping the first `CHANNEL_CAP` bytes.
fn drain(mut pipe: impl Read + Send + 'static) -> Drain {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let (sender, ended) = mpsc::channel();
    let shared = Arc::clone(&buffer);
    std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        while let Ok(read) = pipe.read(&mut chunk) {
            if read == 0 {
                break;
            }
            let mut kept = shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let room = CHANNEL_CAP.saturating_sub(kept.len());
            kept.extend_from_slice(&chunk[..read.min(room)]);
        }
        let _ = sender.send(());
    });
    Drain { buffer, ended }
}

/// Run `argv` once on `case` in `dir` and observe it.
fn observe(argv: &[String], dir: &Path, case: &Case, timeout: Duration) -> Result<Observation> {
    let (program, rest) = argv
        .split_first()
        .ok_or_else(|| BeastError::Invalid("fingerprint: an empty command".into()))?;
    let mut command = Command::new(program);
    // A fixed locale and zone remove the commonest nondeterminism; a case's
    // own env can set them back.
    command
        .args(rest)
        .args(&case.args)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .envs(&case.env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let started = Instant::now();
    let mut child = command.spawn().map_err(|error| {
        BeastError::Invalid(format!("fingerprint: cannot run {program}: {error}"))
    })?;
    let input = case.stdin.clone().into_bytes();
    let mut stdin = child.stdin.take();
    let writer = std::thread::spawn(move || {
        if let Some(pipe) = stdin.as_mut() {
            // A command that exits without reading its input closes the pipe.
            let _ = pipe.write_all(&input);
        }
        drop(stdin);
    });
    let stdout = child.stdout.take().map(drain);
    let stderr = child.stderr.take().map(drain);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None if started.elapsed() >= timeout => {
                timed_out = true;
                let _ = child.kill();
                break child.wait()?;
            }
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    };
    let millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let _ = writer.join();
    // A grandchild can keep a pipe open after its parent is gone; the output
    // read until then is kept, and the wait for the rest ends after two seconds.
    // One deadline covers both pipes, so the wait is two seconds at most.
    let deadline = Instant::now() + Duration::from_secs(2);
    let collect = |drain: Option<Drain>| {
        drain
            .map(|drain| {
                // Wait for the end of the pipe, then take what arrived, ended or not.
                let _ =
                    drain.ended.recv_timeout(deadline.saturating_duration_since(Instant::now()));
                let bytes = drain.buffer.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                String::from_utf8_lossy(&bytes).into_owned()
            })
            .unwrap_or_default()
    };
    Ok(Observation {
        exit_code: if timed_out { None } else { status.code() },
        timed_out,
        stdout: collect(stdout),
        stderr: collect(stderr),
        millis,
    })
}

fn observe_all(
    argv: &[String],
    dir: &Path,
    spec: &FingerprintSpec,
    normalizer: &Normalizer,
) -> Result<BTreeMap<String, Observation>> {
    let timeout = Duration::from_secs(spec.timeout_secs.max(1));
    let mut seen = BTreeMap::new();
    for case in &spec.cases {
        seen.insert(case.name.clone(), normalizer.apply(observe(argv, dir, case, timeout)?));
    }
    Ok(seen)
}

fn first_difference(expected: &str, actual: &str) -> String {
    let cut = |line: &str| line.chars().take(LINE_CAP).collect::<String>();
    let mut left = expected.lines();
    let mut right = actual.lines();
    let mut number = 1;
    loop {
        match (left.next(), right.next()) {
            (None, None) => return "the text differs only after the last line".into(),
            (Some(a), Some(b)) if a == b => number += 1,
            (a, b) => {
                return format!(
                    "line {number}: expected {:?}, got {:?}",
                    a.map(cut).unwrap_or_else(|| "(end of output)".into()),
                    b.map(cut).unwrap_or_else(|| "(end of output)".into())
                )
            }
        }
    }
}

fn compare_channel(
    case: &str,
    channel: &str,
    against: &str,
    expected: &str,
    actual: &str,
    out: &mut Vec<Divergence>,
) {
    if expected != actual {
        out.push(Divergence {
            case: case.to_string(),
            channel: channel.to_string(),
            against: against.to_string(),
            expected: expected.chars().take(LINE_CAP * 5).collect(),
            actual: actual.chars().take(LINE_CAP * 5).collect(),
            detail: first_difference(expected, actual),
        });
    }
}

/// Compare the candidate's observations with `baseline`, and with each case's
/// written requirements.
fn compare(
    spec: &FingerprintSpec,
    normalizer: &Normalizer,
    baseline: &BTreeMap<String, Observation>,
    candidate: &BTreeMap<String, Observation>,
) -> FingerprintReport {
    let mut divergences = Vec::new();
    for case in &spec.cases {
        let (Some(actual), Some(reference)) = (candidate.get(&case.name), baseline.get(&case.name))
        else {
            continue;
        };
        let name = case.name.as_str();
        if let Some(expected) = case.expect_exit {
            if actual.exit_code != Some(expected) {
                divergences.push(Divergence {
                    case: name.into(),
                    channel: "exit_code".into(),
                    against: "required".into(),
                    expected: expected.to_string(),
                    actual: format!("{:?}", actual.exit_code),
                    detail: "the case requires this exit code".into(),
                });
            }
        } else if reference.exit_code != actual.exit_code {
            divergences.push(Divergence {
                case: name.into(),
                channel: "exit_code".into(),
                against: "observed".into(),
                expected: format!("{:?}", reference.exit_code),
                actual: format!("{:?}", actual.exit_code),
                detail: "the exit codes differ".into(),
            });
        }
        if reference.timed_out != actual.timed_out {
            divergences.push(Divergence {
                case: name.into(),
                channel: "timed_out".into(),
                against: "observed".into(),
                expected: reference.timed_out.to_string(),
                actual: actual.timed_out.to_string(),
                detail: "only one of the two ran past the timeout".into(),
            });
        }
        match &case.expect_stdout {
            Some(expected) => compare_channel(
                name,
                "stdout",
                "required",
                &normalizer.text(true, expected),
                &actual.stdout,
                &mut divergences,
            ),
            None => compare_channel(
                name,
                "stdout",
                "observed",
                &reference.stdout,
                &actual.stdout,
                &mut divergences,
            ),
        }
        match &case.expect_stderr {
            Some(expected) => compare_channel(
                name,
                "stderr",
                "required",
                &normalizer.text(false, expected),
                &actual.stderr,
                &mut divergences,
            ),
            None => compare_channel(
                name,
                "stderr",
                "observed",
                &reference.stderr,
                &actual.stderr,
                &mut divergences,
            ),
        }
        if let Some(ratio) = spec.max_slowdown {
            #[allow(clippy::cast_precision_loss)]
            let slow = reference.millis >= TIMING_FLOOR_MS
                && actual.millis as f64 > reference.millis as f64 * ratio;
            if slow {
                divergences.push(Divergence {
                    case: name.into(),
                    channel: "timing".into(),
                    against: "advisory".into(),
                    expected: format!("{} ms", reference.millis),
                    actual: format!("{} ms", actual.millis),
                    detail: format!("more than {ratio}x the reference's wall time; one run each"),
                });
            }
        }
    }
    FingerprintReport { cases: spec.cases.len(), divergences }
}

/// Run the reference and the candidate on every case and compare them.
pub fn compare_commands(spec: &FingerprintSpec, workspace: &Path) -> Result<FingerprintReport> {
    if spec.reference.is_empty() {
        return Err(BeastError::Invalid(
            "fingerprint spec: reference is empty; give one, or check against a stored fingerprint"
                .into(),
        ));
    }
    let normalizer = Normalizer::new(&spec.normalize)?;
    let reference = observe_all(&spec.reference, workspace, spec, &normalizer)?;
    let candidate = observe_all(&spec.candidate, workspace, spec, &normalizer)?;
    Ok(compare(spec, &normalizer, &reference, &candidate))
}

/// Run the reference on every case and keep what it showed.
pub fn record(spec: &FingerprintSpec, workspace: &Path, name: &str) -> Result<StoredFingerprint> {
    if spec.reference.is_empty() {
        return Err(BeastError::Invalid("fingerprint spec: reference is empty".into()));
    }
    let normalizer = Normalizer::new(&spec.normalize)?;
    Ok(StoredFingerprint {
        name: name.to_string(),
        command: spec.reference.clone(),
        observations: observe_all(&spec.reference, workspace, spec, &normalizer)?,
    })
}

/// Run the candidate on every case and compare it with a stored fingerprint.
/// A stored case the spec no longer lists is ignored; a spec case with no
/// stored observation is an error, because nothing could be compared.
pub fn check(
    spec: &FingerprintSpec,
    workspace: &Path,
    stored: &StoredFingerprint,
) -> Result<FingerprintReport> {
    if let Some(case) = spec.cases.iter().find(|case| !stored.observations.contains_key(&case.name))
    {
        return Err(BeastError::Invalid(format!(
            "the stored fingerprint {:?} has no case {:?}; record it again",
            stored.name, case.name
        )));
    }
    let normalizer = Normalizer::new(&spec.normalize)?;
    let candidate = observe_all(&spec.candidate, workspace, spec, &normalizer)?;
    Ok(compare(spec, &normalizer, &stored.observations, &candidate))
}

fn stored_path(workspace: &Path, name: &str) -> Result<std::path::PathBuf> {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(BeastError::Invalid(format!(
            "a fingerprint name is letters, digits, '-' and '_', not {name:?}"
        )));
    }
    Ok(workspace.join(".beast/fingerprints").join(format!("{name}.json")))
}

/// Write a stored fingerprint to `.beast/fingerprints/<name>.json`. An
/// existing one is kept unless `overwrite` is set.
pub fn save(
    workspace: &Path,
    stored: &StoredFingerprint,
    overwrite: bool,
) -> Result<std::path::PathBuf> {
    let path = stored_path(workspace, &stored.name)?;
    if path.exists() && !overwrite {
        return Err(BeastError::Conflict(format!(
            "{} already exists; pass --overwrite to replace it",
            path.display()
        )));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(stored)
        .map_err(|error| BeastError::Invalid(format!("fingerprint: {error}")))?;
    std::fs::write(&path, text + "\n")?;
    Ok(path)
}

/// Read `.beast/fingerprints/<name>.json`.
pub fn load(workspace: &Path, name: &str) -> Result<StoredFingerprint> {
    let path = stored_path(workspace, name)?;
    let text = std::fs::read_to_string(&path).map_err(|error| {
        BeastError::Invalid(format!("no stored fingerprint at {}: {error}", path.display()))
    })?;
    serde_json::from_str(&text)
        .map_err(|error| BeastError::Invalid(format!("{}: {error}", path.display())))
}

/// `text` as a TOML string, escaped by the TOML rules, not Rust's.
fn toml_string(text: &str) -> String {
    toml::Value::String(text.to_string()).to_string()
}

/// A spec fragment that pins what the reference did for each case that
/// diverged, as `expect_*` requirements. It is what the reference showed, not
/// a documented requirement: read it before keeping it.
pub fn suggested_cases(
    spec: &FingerprintSpec,
    baseline: &BTreeMap<String, Observation>,
    report: &FingerprintReport,
) -> String {
    let mut text = String::new();
    for case in &spec.cases {
        let diverged = report
            .divergences
            .iter()
            .any(|divergence| divergence.case == case.name && divergence.against == "observed");
        let Some(reference) = baseline.get(&case.name).filter(|_| diverged) else {
            continue;
        };
        text.push_str(&format!(
            "# Observed in the reference, not documented. Keep only what is a requirement.\n\
             [[case]]\nname = {}\nargs = {}\nstdin = {}\n",
            toml_string(&case.name),
            toml::Value::try_from(&case.args)
                .map(|v| v.to_string())
                .unwrap_or_else(|_| "[]".into()),
            toml_string(&case.stdin),
        ));
        if !case.env.is_empty() {
            let pairs: Vec<String> = case
                .env
                .iter()
                .map(|(key, value)| format!("{} = {}", toml_string(key), toml_string(value)))
                .collect();
            text.push_str(&format!("env = {{ {} }}\n", pairs.join(", ")));
        }
        if let Some(code) = reference.exit_code {
            text.push_str(&format!("expect_exit = {code}\n"));
        }
        text.push_str(&format!("expect_stdout = {}\n", toml_string(&reference.stdout)));
        text.push_str(&format!("expect_stderr = {}\n\n", toml_string(&reference.stderr)));
    }
    text
}

/// The observations of the reference, for [`suggested_cases`].
pub fn observe_reference(
    spec: &FingerprintSpec,
    workspace: &Path,
) -> Result<BTreeMap<String, Observation>> {
    let normalizer = Normalizer::new(&spec.normalize)?;
    observe_all(&spec.reference, workspace, spec, &normalizer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str) -> String {
        format!("[\"sh\", \"-c\", {script:?}, \"cmd\"]")
    }

    fn spec(reference: &str, candidate: &str, extra: &str) -> FingerprintSpec {
        FingerprintSpec::from_toml(&format!(
            "reference = {}\ncandidate = {}\n{extra}\n",
            sh(reference),
            sh(candidate)
        ))
        .unwrap()
    }

    #[test]
    fn identical_commands_show_no_divergence_and_a_case_sees_its_args_stdin_and_env() {
        let dir = tempfile::tempdir().unwrap();
        let script = "read line; echo \"$line $1 $FOO\"; echo warn >&2; exit 3";
        let spec = spec(
            script,
            script,
            "[[case]]\nname = \"a\"\nargs = [\"x\"]\nstdin = \"in\\n\"\nenv = {FOO = \"bar\"}\n",
        );
        let report = compare_commands(&spec, dir.path()).unwrap();
        assert!(!report.diverged(), "{report:?}");
        assert_eq!(report.cases, 1);
        let seen = observe_reference(&spec, dir.path()).unwrap();
        assert_eq!(seen["a"].stdout, "in x bar\n");
        assert_eq!(seen["a"].stderr, "warn\n");
        assert_eq!(seen["a"].exit_code, Some(3));
    }

    #[test]
    fn each_channel_that_differs_is_reported_with_the_first_differing_line() {
        let dir = tempfile::tempdir().unwrap();
        let spec = spec(
            "echo one; echo two; echo e1 >&2; exit 0",
            "echo one; echo TWO; echo e2 >&2; exit 2",
            "[[case]]\nname = \"c\"\n",
        );
        let report = compare_commands(&spec, dir.path()).unwrap();
        assert!(report.diverged());
        let channels: Vec<&str> = report.divergences.iter().map(|d| d.channel.as_str()).collect();
        assert_eq!(channels, ["exit_code", "stdout", "stderr"], "{report:?}");
        let stdout = &report.divergences[1];
        assert!(stdout.detail.contains("line 2") && stdout.detail.contains("TWO"), "{stdout:?}");
        assert!(report.divergences.iter().all(|d| d.against == "observed"));
    }

    #[test]
    fn normalization_hides_a_listed_field_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let rules = "[[normalize]]\npattern = \"pid=[0-9]+\"\nreplace = \"pid=N\"\nchannels = [\"stdout\"]\n\
                     [[case]]\nname = \"c\"\n";
        let same = spec("echo pid=11 ok", "echo pid=22 ok", rules);
        assert!(!compare_commands(&same, dir.path()).unwrap().diverged());
        // The rule names stdout only: the same field on stderr still differs.
        let other = spec("echo pid=11 >&2", "echo pid=22 >&2", rules);
        let report = compare_commands(&other, dir.path()).unwrap();
        assert_eq!(report.divergences.len(), 1, "{report:?}");
        assert_eq!(report.divergences[0].channel, "stderr");
        // A real difference next to the normalized field is still found.
        let real = spec("echo pid=11 ok", "echo pid=22 bad", rules);
        assert!(compare_commands(&real, dir.path()).unwrap().diverged());
    }

    #[test]
    fn a_written_requirement_binds_the_candidate_whatever_the_reference_does() {
        let dir = tempfile::tempdir().unwrap();
        // The reference and the candidate agree with each other and both break the requirement.
        let spec = spec(
            "echo wrong",
            "echo wrong",
            "[[case]]\nname = \"c\"\nexpect_stdout = \"right\\n\"\n",
        );
        let report = compare_commands(&spec, dir.path()).unwrap();
        assert!(report.diverged(), "{report:?}");
        assert_eq!(report.divergences[0].against, "required");
    }

    #[test]
    fn a_command_that_runs_past_the_timeout_is_recorded_as_timed_out() {
        let dir = tempfile::tempdir().unwrap();
        let spec = spec("echo fast", "exec sleep 30", "timeout_secs = 1\n[[case]]\nname = \"c\"\n");
        let started = Instant::now();
        let report = compare_commands(&spec, dir.path()).unwrap();
        assert!(started.elapsed() < Duration::from_secs(10), "the timeout did not stop it");
        assert!(report.divergences.iter().any(|d| d.channel == "timed_out"), "{report:?}");
    }

    #[test]
    fn timing_is_advisory_and_never_fails_a_comparison() {
        let dir = tempfile::tempdir().unwrap();
        let spec = spec(
            "sleep 0.1; echo ok",
            "sleep 0.6; echo ok",
            "max_slowdown = 2.0\n[[case]]\nname = \"c\"\n",
        );
        let report = compare_commands(&spec, dir.path()).unwrap();
        assert!(!report.diverged(), "{report:?}");
        assert!(report.divergences.iter().any(|d| d.channel == "timing"), "{report:?}");
    }

    #[test]
    fn a_recorded_fingerprint_can_be_checked_without_running_the_reference_again() {
        let dir = tempfile::tempdir().unwrap();
        let recorded = spec("echo v1", "echo v1", "[[case]]\nname = \"c\"\n");
        let stored = record(&recorded, dir.path(), "tool").unwrap();
        assert_eq!(stored.observations["c"].stdout, "v1\n");
        assert!(!check(&recorded, dir.path(), &stored).unwrap().diverged());
        // The candidate changed; the stored reference is what it is compared to.
        let changed = spec("exit 99", "echo v2", "[[case]]\nname = \"c\"\n");
        let report = check(&changed, dir.path(), &stored).unwrap();
        assert!(report.diverged(), "{report:?}");
        // A case with nothing stored cannot be compared.
        let wider =
            spec("echo v1", "echo v1", "[[case]]\nname = \"c\"\n[[case]]\nname = \"new\"\n");
        let error = check(&wider, dir.path(), &stored).unwrap_err().to_string();
        assert!(error.contains("has no case \"new\""), "{error}");
    }

    #[test]
    fn a_stored_fingerprint_round_trips_and_a_name_cannot_leave_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        let recorded = spec("echo v1", "echo v1", "[[case]]\nname = \"c\"\n");
        let stored = record(&recorded, dir.path(), "tool-1").unwrap();
        let path = save(dir.path(), &stored, false).unwrap();
        assert!(path.ends_with(".beast/fingerprints/tool-1.json"));
        assert_eq!(load(dir.path(), "tool-1").unwrap().observations, stored.observations);
        // A second save is refused unless asked for.
        assert!(save(dir.path(), &stored, false).is_err());
        assert!(save(dir.path(), &stored, true).is_ok());
        assert!(load(dir.path(), "missing").is_err());
        for bad in ["", "../x", "a/b", "a.b"] {
            assert!(load(dir.path(), bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_requirement_is_normalized_like_the_output_it_is_compared_with() {
        let dir = tempfile::tempdir().unwrap();
        let spec = spec(
            "echo pid=1",
            "echo pid=4242",
            "[[normalize]]\npattern = \"pid=[0-9]+\"\nreplace = \"pid=N\"\n\
             [[case]]\nname = \"c\"\nexpect_stdout = \"pid=4242\\n\"\n",
        );
        let report = compare_commands(&spec, dir.path()).unwrap();
        assert!(!report.diverged(), "{report:?}");
    }

    #[test]
    fn suggested_cases_stay_valid_toml_for_output_with_control_characters() {
        let dir = tempfile::tempdir().unwrap();
        let spec =
            spec("printf 'a\\033[1mb\\tc\\n\"q\"\\\\'", "echo other", "[[case]]\nname = \"c\"\n");
        let report = compare_commands(&spec, dir.path()).unwrap();
        let seen = observe_reference(&spec, dir.path()).unwrap();
        assert!(seen["c"].stdout.contains('\u{1b}'), "{:?}", seen["c"].stdout);
        let text = suggested_cases(&spec, &seen, &report);
        let reparsed =
            FingerprintSpec::from_toml(&format!("candidate = [\"true\"]\n{text}")).unwrap();
        assert_eq!(reparsed.cases[0].expect_stdout.as_deref(), Some(seen["c"].stdout.as_str()));
    }

    #[test]
    fn output_written_before_a_background_process_keeps_the_pipe_open_is_not_lost() {
        let dir = tempfile::tempdir().unwrap();
        // The shell exits at once; the background `sleep` still holds stdout open.
        let spec = spec("echo out; sleep 4 &", "echo out; sleep 4 &", "[[case]]\nname = \"c\"\n");
        let started = Instant::now();
        let seen = observe_reference(&spec, dir.path()).unwrap();
        assert_eq!(seen["c"].stdout, "out\n", "{:?}", seen["c"]);
        assert!(started.elapsed() < Duration::from_secs(4), "it waited for the background job");
    }

    #[test]
    fn a_suggested_case_keeps_the_env_the_reference_ran_with() {
        let dir = tempfile::tempdir().unwrap();
        let spec = spec(
            "echo \"$FOO\"",
            "echo other",
            "[[case]]\nname = \"c\"\nenv = {FOO = \"bar baz\"}\n",
        );
        let report = compare_commands(&spec, dir.path()).unwrap();
        let seen = observe_reference(&spec, dir.path()).unwrap();
        let text = suggested_cases(&spec, &seen, &report);
        let reparsed =
            FingerprintSpec::from_toml(&format!("candidate = [\"true\"]\n{text}")).unwrap();
        assert_eq!(reparsed.cases[0].env["FOO"], "bar baz");
        assert_eq!(reparsed.cases[0].expect_stdout.as_deref(), Some("bar baz\n"));
    }

    #[test]
    fn a_divergence_can_be_turned_into_a_case_that_pins_the_reference() {
        let dir = tempfile::tempdir().unwrap();
        let spec = spec("echo ref", "echo cand", "[[case]]\nname = \"c\"\nargs = [\"x\"]\n");
        let report = compare_commands(&spec, dir.path()).unwrap();
        let seen = observe_reference(&spec, dir.path()).unwrap();
        let text = suggested_cases(&spec, &seen, &report);
        assert!(text.contains("Observed in the reference, not documented"), "{text}");
        // What it writes is a valid spec fragment that holds the reference's output.
        let reparsed =
            FingerprintSpec::from_toml(&format!("candidate = [\"true\"]\n{text}")).unwrap();
        assert_eq!(reparsed.cases[0].expect_stdout.as_deref(), Some("ref\n"));
        assert_eq!(reparsed.cases[0].expect_exit, Some(0));
        assert_eq!(reparsed.cases[0].args, ["x"]);
    }

    #[test]
    fn a_bad_spec_is_refused_before_anything_runs() {
        for (text, needle) in [
            ("candidate = []\n[[case]]\nname = \"a\"\n", "candidate is empty"),
            ("candidate = [\"x\"]\n", "no [[case]]"),
            ("candidate = [\"x\"]\n[[case]]\nname = \"a\"\n[[case]]\nname = \"a\"\n", "unique"),
            (
                "candidate = [\"x\"]\n[[normalize]]\npattern = \"(\"\nreplace = \"\"\n[[case]]\nname = \"a\"\n",
                "pattern",
            ),
            (
                "candidate = [\"x\"]\n[[normalize]]\npattern = \"a\"\nreplace = \"\"\nchannels = [\"files\"]\n[[case]]\nname = \"a\"\n",
                "stdout or stderr",
            ),
            ("candidate = [\"x\"]\nmax_slowdown = 1.0\n[[case]]\nname = \"a\"\n", "exceed 1"),
            ("candidate = [\"x\"]\nbogus = 1\n[[case]]\nname = \"a\"\n", "bogus"),
        ] {
            let error = FingerprintSpec::from_toml(text).unwrap_err().to_string();
            assert!(error.contains(needle), "{text:?} -> {error}");
        }
        // A command that does not exist is an error, not a divergence.
        let dir = tempfile::tempdir().unwrap();
        let missing = FingerprintSpec::from_toml(
            "reference = [\"definitely-not-a-command-beast\"]\ncandidate = [\"true\"]\n[[case]]\nname = \"a\"\n",
        )
        .unwrap();
        assert!(compare_commands(&missing, dir.path()).is_err());
    }
}
