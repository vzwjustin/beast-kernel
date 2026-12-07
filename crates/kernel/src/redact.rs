use std::sync::LazyLock;

use regex::Regex;

static REDACTORS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        // Run before the assignment rule so `Authorization: Bearer <jwt>` does
        // not leave the token behind after the label is consumed.
        r"(?i)\bBearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
        // An opaque token after an Authorization label, of either scheme. A
        // bare `Bearer word` in prose has no label and is left alone.
        r"(?i)\bauthorization\b\s*[:=]\s*(?:Bearer|Basic|Token)\s+\S+",
        // A name that is one of these words, or ends with one after `_`, such
        // as `DB_PASSWORD` or `client_secret`, or `secret` followed by more
        // `_` parts, such as `secret_access_key`. The name may be quoted, as
        // a JSON key is. A quoted value is taken whole.
        r#"(?i)(?:\b|_)(?:api[_-]?key|secret(?:_[a-z0-9]+)*|token|password|passwd|authorization)\b["']?\s*[:=]\s*(?:"[^"\n]*"|'[^'\n]*'|\S+)"#,
        r"\bsk-[A-Za-z0-9_\-]{8,}\b",
        r"\bghp_[A-Za-z0-9_]{16,}\b",
        r"\bgithub_pat_[A-Za-z0-9_]{16,}\b",
        r"\bAKIA[0-9A-Z]{16}\b",
        // Slack: xoxb-, xoxp-, xoxa-, xoxr-, or xoxs- plus at least 10 token characters.
        r"\bxox[bpars]-[A-Za-z0-9-]{10,}\b",
        // GitLab personal access tokens: glpat- plus at least 20 letters, digits, or hyphens.
        // No trailing word boundary: a hyphen is a token character, so the run is consumed whole.
        r"\bglpat-[A-Za-z0-9-]{20,}",
        // Hugging Face access tokens: hf_ plus at least 20 letters, digits, or underscores.
        r"\bhf_[A-Za-z0-9_]{20,}\b",
        // npm access tokens: npm_ plus at least 20 letters, digits, or underscores.
        r"\bnpm_[A-Za-z0-9_]{20,}\b",
    ]
    .into_iter()
    .map(|pattern| Regex::new(pattern).expect("redaction pattern"))
    .collect()
});

static URL_CREDENTIALS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([A-Za-z][A-Za-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@").expect("redaction pattern")
});

const PEM_BEGIN: &str = "-----BEGIN ";
const PEM_END: &str = "-----END ";
const PEM_ARMOR: &str = "-----";

/// Replace likely secrets before they reach logs, events, or model context.
#[must_use]
pub fn redact(input: &str) -> String {
    // PEM labels must match. The `regex` crate cannot express that backreference.
    let mut output = redact_pem_blocks(input);
    for pattern in REDACTORS.iter() {
        output = pattern.replace_all(&output, "[REDACTED]").into_owned();
    }
    // The user and password in a URL. The scheme and the host stay.
    URL_CREDENTIALS.replace_all(&output, "${1}[REDACTED]@").into_owned()
}

fn redact_pem_blocks(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find(PEM_BEGIN) {
        output.push_str(&rest[..start]);
        let after_begin = &rest[start + PEM_BEGIN.len()..];
        if let Some(consumed) = matching_pem_block(after_begin) {
            output.push_str("[REDACTED]");
            rest = &after_begin[consumed..];
        } else {
            output.push_str(PEM_BEGIN);
            rest = after_begin;
        }
    }
    output.push_str(rest);
    output
}

/// Bytes after `-----BEGIN ` through the matching `-----END` line for that label.
fn matching_pem_block(after_begin: &str) -> Option<usize> {
    let label_end = after_begin.find(PEM_ARMOR)?;
    let label = &after_begin[..label_end];
    if label.is_empty() || label.contains(['\n', '\r']) {
        return None;
    }
    let header_len = label_end + PEM_ARMOR.len();
    let body = &after_begin[header_len..];
    let end_at = find_pem_end(body, label)?;
    Some(header_len + end_at + PEM_END.len() + label.len() + PEM_ARMOR.len())
}

fn find_pem_end(haystack: &str, label: &str) -> Option<usize> {
    let mut offset = 0;
    while let Some(relative) = haystack[offset..].find(PEM_END) {
        let at = offset + relative;
        let after = at + PEM_END.len();
        if haystack[after..].strip_prefix(label).is_some_and(|tail| tail.starts_with(PEM_ARMOR)) {
            return Some(at);
        }
        offset = after;
    }
    None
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
    fn prefixed_names_json_keys_quoted_values_and_url_passwords_are_removed() {
        for (input, secret) in [
            ("DB_PASSWORD=hunter2hunter2", "hunter2"),
            ("GITHUB_TOKEN=abcdef123", "abcdef123"),
            ("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI", "wJalrXUtnFEMI"),
            ("client_secret=zzzyyy", "zzzyyy"),
            ("secret_key: zzzyyy", "zzzyyy"),
            (r#"{"password": "hunter2"}"#, "hunter2"),
            (r#"password = "correct horse battery""#, "horse battery"),
            ("Authorization: Bearer ya29.opaque-token-value", "ya29"),
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("git clone https://user:s3cr3t@example.com/repo.git", "s3cr3t"),
        ] {
            let output = redact(input);
            assert!(!output.contains(secret), "{input} -> {output}");
            assert!(output.contains("[REDACTED]"), "{input} -> {output}");
        }
        assert_eq!(redact("https://user:s3cr3t@example.com/x"), "https://[REDACTED]@example.com/x");
        // Counts and limits that only contain one of the words are not secrets.
        for input in [
            "max_tokens: 8192",
            "\"transcript_token_budget\": 8000",
            "token_count = 5",
            "see https://example.com:8080/path and mail a@b.c",
            "tokenizer = fast",
        ] {
            assert_eq!(redact(input), input);
        }
    }

    #[test]
    fn ordinary_prose_survives() {
        let text = "the function returns the sum of its arguments";
        assert_eq!(redact(text), text);
    }

    #[test]
    fn github_tokens_are_removed() {
        let ghp = "ghp_abcdefghijklmnop";
        let ghp_long = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        let pat = "github_pat_abcdefghij_klmnopqrstuvwxyz012345";
        for secret in [ghp, ghp_long, pat] {
            let cleaned = redact(&format!("see {secret} now"));
            assert_eq!(cleaned, "see [REDACTED] now");
            assert!(!cleaned.contains(secret));
        }
        assert!(!redact(pat).contains("klmnopqrstuvwxyz012345"));
    }

    #[test]
    fn aws_access_key_ids_are_removed() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let cleaned = redact(&format!("key {secret}"));
        assert_eq!(cleaned, "key [REDACTED]");
        assert!(!cleaned.contains(secret));
    }

    #[test]
    fn bearer_jwts_are_removed() {
        let jwt = "abc-def.ghi_jkl.mnop";
        let realistic =
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        for secret in [jwt, realistic] {
            let cleaned = redact(&format!("Bearer {secret}"));
            assert_eq!(cleaned, "[REDACTED]");
            assert!(!cleaned.contains(secret));
        }
        let header = format!("Authorization: Bearer {realistic}");
        let cleaned = redact(&header);
        assert!(!cleaned.contains(realistic));
        assert!(!cleaned.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!cleaned.contains("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"));
        assert!(cleaned.contains("[REDACTED]"));
    }

    #[test]
    fn bare_labels_and_non_secrets_survive() {
        let samples = [
            "ghp",
            "Bearer",
            "AKIA",
            "ghp_",
            "github_pat_",
            "ghp_abcdefghijklmno",
            "github_pat_short",
            "AKIAIOSFODNN7EXAMPL",
            "AKIAiosfodnn7example",
            "AKIA IOSFODNN7EXAMPLE",
            "Bearer abc.def",
            "Bearer not-a-jwt",
            "Ask the Bearer of this note about AKIA and ghp.",
            "the function returns the sum of its arguments",
        ];
        for sample in samples {
            assert_eq!(redact(sample), sample, "{sample}");
        }
    }

    #[test]
    fn pem_blocks_are_removed() {
        let body = "c2VjcmV0LWtleS1ib2R5";
        let text = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----"
        );
        let cleaned = redact(&text);
        assert_eq!(cleaned, "[REDACTED]");
        assert!(!cleaned.contains(body));

        let mismatched =
            format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----");
        assert_eq!(redact(&mismatched), mismatched);
        assert_eq!(redact("BEGIN"), "BEGIN");
    }

    #[test]
    fn slack_tokens_are_removed() {
        let secret = "xoxb-1234567890-abcdefghij";
        let cleaned = redact(&format!("posted {secret}"));
        assert!(!cleaned.contains(secret));
        assert!(cleaned.contains("[REDACTED]"));
        assert_eq!(cleaned, "posted [REDACTED]");

        for prefix in ["xoxb", "xoxp", "xoxa", "xoxr", "xoxs"] {
            let token = format!("{prefix}-1234567890-abcdefghij");
            let cleaned = redact(&format!("see {token} now"));
            assert_eq!(cleaned, "see [REDACTED] now", "{token}");
            assert!(!cleaned.contains(token.as_str()), "{token}");
        }

        let minimum = "xoxb-1234567890";
        assert_eq!(redact(&format!("see {minimum} now")), "see [REDACTED] now");
    }

    #[test]
    fn slack_words_without_tokens_survive() {
        let sentence = "A sentence that merely says xoxb is unchanged.";
        assert_eq!(redact(sentence), sentence);
        let samples = ["xoxb", "xoxp", "xoxa", "xoxr", "xoxs", "xoxb-123456789"];
        for sample in samples {
            assert_eq!(redact(sample), sample, "{sample}");
        }
    }

    #[test]
    fn gitlab_personal_access_tokens_are_removed() {
        let secret = "glpat-aaaaaaaaaaaaaaaaaaaa";
        assert_eq!(secret, format!("glpat-{}", "a".repeat(20)));
        let cleaned = redact(&format!("see {secret} now"));
        assert!(!cleaned.contains(secret));
        assert!(cleaned.contains("[REDACTED]"));
        assert_eq!(cleaned, "see [REDACTED] now");

        let mixed = format!("glpat-{}", "ab-12".repeat(4));
        let cleaned = redact(&format!("see {mixed} now"));
        assert!(!cleaned.contains(&mixed));
        assert!(cleaned.contains("[REDACTED]"));
        assert_eq!(cleaned, "see [REDACTED] now");

        let hyphens = format!("glpat-{}", "-".repeat(20));
        let cleaned = redact(&format!("see {hyphens} now"));
        assert!(!cleaned.contains(&hyphens));
        assert_eq!(cleaned, "see [REDACTED] now");
    }

    #[test]
    fn gitlab_word_without_token_survives() {
        assert_eq!(redact("glpat"), "glpat");
        let sentence = "A sentence that merely says glpat is unchanged.";
        assert_eq!(redact(sentence), sentence);
        let short = format!("glpat-{}", "a".repeat(19));
        assert_eq!(redact(&short), short);
    }

    #[test]
    fn huggingface_tokens_are_removed() {
        let secret = "hf_aaaaaaaaaaaaaaaaaaaa";
        assert_eq!(secret, format!("hf_{}", "a".repeat(20)));
        let cleaned = redact(&format!("see {secret} now"));
        assert!(!cleaned.contains(secret));
        assert!(cleaned.contains("[REDACTED]"));
        assert_eq!(cleaned, "see [REDACTED] now");

        let mixed = format!("hf_{}", "Ab_12".repeat(4));
        let cleaned = redact(&format!("see {mixed} now"));
        assert!(!cleaned.contains(&mixed));
        assert!(cleaned.contains("[REDACTED]"));
        assert_eq!(cleaned, "see [REDACTED] now");

        let underscores = format!("hf_{}", "_".repeat(20));
        let cleaned = redact(&format!("see {underscores} now"));
        assert!(!cleaned.contains(&underscores));
        assert_eq!(cleaned, "see [REDACTED] now");
    }

    #[test]
    fn huggingface_word_without_token_survives() {
        assert_eq!(redact("hf"), "hf");
        let sentence = "A sentence that merely says hf is unchanged.";
        assert_eq!(redact(sentence), sentence);
        assert_eq!(redact("hf_short"), "hf_short");
        let short = format!("hf_{}", "a".repeat(19));
        assert_eq!(redact(&short), short);
    }

    #[test]
    fn npm_tokens_are_removed() {
        let secret = "npm_aaaaaaaaaaaaaaaaaaaa";
        assert_eq!(secret, format!("npm_{}", "a".repeat(20)));
        let cleaned = redact(&format!("see {secret} now"));
        assert!(!cleaned.contains(secret));
        assert!(cleaned.contains("[REDACTED]"));
        assert_eq!(cleaned, "see [REDACTED] now");

        let mixed = format!("npm_{}", "Ab_12".repeat(4));
        let cleaned = redact(&format!("see {mixed} now"));
        assert!(!cleaned.contains(&mixed));
        assert!(cleaned.contains("[REDACTED]"));
        assert_eq!(cleaned, "see [REDACTED] now");

        let underscores = format!("npm_{}", "_".repeat(20));
        let cleaned = redact(&format!("see {underscores} now"));
        assert!(!cleaned.contains(&underscores));
        assert_eq!(cleaned, "see [REDACTED] now");
    }

    #[test]
    fn npm_word_without_token_survives() {
        assert_eq!(redact("npm"), "npm");
        let sentence = "A sentence that merely says npm is unchanged.";
        assert_eq!(redact(sentence), sentence);
        assert_eq!(redact("npm_short"), "npm_short");
        let short = format!("npm_{}", "a".repeat(19));
        assert_eq!(redact(&short), short);
    }
}
