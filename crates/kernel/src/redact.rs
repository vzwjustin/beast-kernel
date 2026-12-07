use std::sync::LazyLock;

use regex::Regex;

static REDACTORS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        // Run before the assignment rule so `Authorization: Bearer <jwt>` does
        // not leave the token behind after the label is consumed.
        r"(?i)\bBearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
        r"(?i)\b(api[_-]?key|secret|token|password|authorization)\b\s*[:=]\s*\S+",
        r"\bsk-[A-Za-z0-9_\-]{8,}\b",
        r"\bghp_[A-Za-z0-9_]{16,}\b",
        r"\bgithub_pat_[A-Za-z0-9_]{16,}\b",
        r"\bAKIA[0-9A-Z]{16}\b",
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
}
