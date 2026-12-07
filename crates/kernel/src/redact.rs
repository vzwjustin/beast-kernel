use std::sync::LazyLock;

use regex::Regex;

static REDACTORS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"(?i)\b(api[_-]?key|secret|token|password|authorization)\b\s*[:=]\s*\S+",
        r"\bsk-[A-Za-z0-9_\-]{8,}\b",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*",
    ]
    .into_iter()
    .map(|pattern| Regex::new(pattern).expect("redaction pattern"))
    .collect()
});

/// Replace likely secrets before they reach logs, events, or model context.
#[must_use]
pub fn redact(input: &str) -> String {
    let mut output = input.to_string();
    for pattern in REDACTORS.iter() {
        output = pattern.replace_all(&output, "[REDACTED]").into_owned();
    }
    output
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn secrets_are_removed() {
        let text = "api_key=supersecretvalue123 sk-abcdefghij token: abc.def";
        let cleaned = redact(text);
        assert!(!cleaned.contains("supersecretvalue123"));
        assert!(!cleaned.contains("sk-abcdefghij"));
        assert!(cleaned.contains("[REDACTED]"));
    }

    #[test]
    fn ordinary_prose_survives() {
        let text = "the function returns the sum of its arguments";
        assert_eq!(redact(text), text);
    }
}
