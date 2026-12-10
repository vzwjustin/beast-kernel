//! `beast subscriptions --json`: the record, the four-entry catalog, and what
//! Connect and Run are allowed to do. The rules match the macOS app.

use serde::Deserialize;

use crate::process::Output;

/// The subscriptions the window lists, in order, as `(id, name)`.
pub const CATALOG: [(&str, &str); 4] =
    [("claude", "Claude"), ("codex", "Codex"), ("cursor", "Cursor"), ("gemini", "Gemini")];

/// The local scripted provider. It is not a subscription login.
pub const MOCK: &str = "mock";

pub const UNAVAILABLE_STATUS: &str = "subscriptions command unavailable";

/// One entry of the JSON `beast subscriptions --json` prints. A field that is
/// missing or has the wrong type makes the whole parse fail, as in the macOS app.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Record {
    pub id: String,
    pub name: String,
    pub installed: bool,
    pub signed_in: Option<bool>,
    pub detail: String,
    pub login_command: Vec<String>,
    pub can_run: bool,
    pub reads_token_files: bool,
    pub docs_url: Option<String>,
    pub binary: Option<String>,
}

/// Parse the stdout of `beast subscriptions --json`.
///
/// # Errors
/// When stdout is not a JSON array of subscription objects.
pub fn parse(stdout: &str) -> Result<Vec<Record>, String> {
    let text = stdout.trim().trim_start_matches('\u{feff}');
    let records: Vec<Record> = serde_json::from_str(text).map_err(|error| {
        format!("beast subscriptions --json did not print a valid array: {error}")
    })?;
    match records.iter().position(|record| record.id.is_empty()) {
        Some(index) => Err(format!("Subscription {index} has an empty id.")),
        None => Ok(records),
    }
}

/// Whether the binary answered "no such command", so the sidebar says so instead of failing.
#[must_use]
pub fn is_missing_command(output: &Output) -> bool {
    if output.launch_error.is_some() || output.cancelled() || output.status == Some(0) {
        return false;
    }
    let blob = format!("{}\n{}", output.stderr, output.stdout).to_lowercase();
    ["unrecognized subcommand", "unrecognized command", "unknown command"]
        .iter()
        .any(|marker| blob.contains(marker))
        || (blob.contains("subscriptions") && blob.contains("unexpected argument"))
}

/// The record for a catalog id: the id first, then the display name.
#[must_use]
pub fn find<'a>(records: &'a [Record], id: &str) -> Option<&'a Record> {
    let name = CATALOG.iter().find(|(item, _)| *item == id).map(|(_, name)| *name);
    records.iter().find(|record| record.id.eq_ignore_ascii_case(id)).or_else(|| {
        name.and_then(|name| records.iter().find(|r| r.name.eq_ignore_ascii_case(name)))
    })
}

/// Connect runs only for an installed CLI that has a login command.
#[must_use]
pub fn can_connect(records: &[Record], id: &str) -> bool {
    find(records, id).is_some_and(|record| record.installed && !record.login_command.is_empty())
}

/// Why Run is off, or `None` when it may run. `mock` needs no record.
#[must_use]
pub fn run_block_reason(records: &[Record], provider: &str, unavailable: bool) -> Option<String> {
    if provider == MOCK {
        return None;
    }
    match find(records, provider) {
        None if unavailable => Some(format!(
            "Run stays off for {provider} until beast reports can_run. Status: {UNAVAILABLE_STATUS}."
        )),
        None => Some(format!("Run stays off for {provider} until beast reports can_run.")),
        Some(record) if !record.can_run => {
            Some(format!("Run is off because beast reports can_run false for {}.", record.name))
        }
        Some(_) => None,
    }
}

/// One sidebar row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub id: String,
    pub name: String,
    pub installed: String,
    pub signed_in: Option<String>,
    pub detail: String,
    pub connect_enabled: bool,
}

#[must_use]
pub fn rows(records: &[Record]) -> Vec<Row> {
    CATALOG
        .iter()
        .map(|(id, catalog_name)| match find(records, id) {
            Some(record) => Row {
                id: (*id).to_string(),
                name: if record.name.is_empty() {
                    (*catalog_name).into()
                } else {
                    record.name.clone()
                },
                installed: if record.installed { "Installed" } else { "Not installed" }.into(),
                signed_in: record
                    .signed_in
                    .map(|yes| if yes { "Signed in" } else { "Not signed in" }.to_string()),
                detail: if record.detail.is_empty() {
                    "No detail from beast.".into()
                } else {
                    record.detail.clone()
                },
                connect_enabled: can_connect(records, id),
            },
            None => Row {
                id: (*id).to_string(),
                name: (*catalog_name).to_string(),
                installed: "Install state not reported".into(),
                signed_in: None,
                detail: "No subscription record.".into(),
                connect_enabled: false,
            },
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = r#"[{"id":"claude","name":"Claude Code","installed":true,"binary":"/x/claude",
        "signed_in":null,"detail":"d","docs_url":null,"login_command":["/x/claude","auth","login"],
        "reads_token_files":false,"can_run":true}]"#;

    #[test]
    fn parses_the_shape_beast_prints_and_applies_the_connect_and_run_rules() {
        let records = parse(ONE).unwrap();
        assert_eq!(records[0].signed_in, None);
        assert!(can_connect(&records, "claude"));
        assert!(!can_connect(&records, "codex"), "no record means Connect stays off");
        assert_eq!(run_block_reason(&records, "claude", false), None);
        assert_eq!(run_block_reason(&records, "mock", false), None);
        assert!(run_block_reason(&records, "codex", true).unwrap().contains("unavailable"));
        let rows = rows(&records);
        assert_eq!((rows[0].name.as_str(), rows[0].connect_enabled), ("Claude Code", true));
        assert_eq!(rows[1].installed, "Install state not reported");
    }

    #[test]
    fn a_wrong_type_or_a_missing_field_fails_the_whole_parse() {
        assert!(parse(&ONE.replace("\"can_run\":true", "\"can_run\":1")).is_err());
        assert!(parse(&ONE.replace("\"can_run\":true", "\"can_runx\":true")).is_err());
        assert!(parse("{}").is_err());
        assert!(parse(&ONE.replace("\"id\":\"claude\"", "\"id\":\"\"")).is_err());
    }

    #[test]
    fn can_run_false_blocks_run_and_a_not_installed_cli_blocks_connect() {
        let mut records = parse(ONE).unwrap();
        records[0].can_run = false;
        records[0].installed = false;
        assert!(run_block_reason(&records, "claude", false).unwrap().contains("can_run false"));
        assert!(!can_connect(&records, "claude"));
    }

    #[test]
    fn detects_a_binary_without_the_subscriptions_command() {
        let output = Output {
            stderr: "error: unrecognized subcommand 'subscriptions'".into(),
            status: Some(2),
            ..Output::default()
        };
        assert!(is_missing_command(&output));
        assert!(!is_missing_command(&Output { status: Some(0), ..output }));
    }
}
