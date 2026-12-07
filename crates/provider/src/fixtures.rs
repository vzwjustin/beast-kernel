//! Public protocol fixtures.
//!
//! The strings below are the documented SSE shapes for OpenAI chat completions
//! and Anthropic Messages. They are not captures from a live account.

/// OpenAI chat completion chunk whose `choices[0].delta.content` is `Hello`,
/// then the stream terminator line `data: [DONE]`.
///
/// Public fields on the chunk: `id`, `object` (`chat.completion.chunk`),
/// `created`, `model`, `choices[].index`, `choices[].delta.content`,
/// `choices[].finish_reason`.
pub const OPENAI_CHAT_COMPLETION_CHUNK: &str = r#"data: {"id":"chatcmpl-fixture","object":"chat.completion.chunk","created":1694268190,"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":"Hello"},"finish_reason":null}]}

data: [DONE]
"#;

/// Anthropic Messages stream event whose text delta is `Hello`.
///
/// Public fields: SSE event name `content_block_delta`; JSON `type`, `index`,
/// `delta.type` (`text_delta`), and `delta.text`.
pub const ANTHROPIC_MESSAGES_TEXT_DELTA: &str = r#"event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello"}}

"#;

#[cfg(test)]
mod tests {
    use super::{ANTHROPIC_MESSAGES_TEXT_DELTA, OPENAI_CHAT_COMPLETION_CHUNK};
    use crate::{builtin_registry, parse_anthropic_sse, parse_openai_sse};

    #[test]
    fn openai_chunk_fixture_parses_hello() {
        let parsed = parse_openai_sse(OPENAI_CHAT_COMPLETION_CHUNK).unwrap();
        assert!(parsed.message.plain_text().contains("Hello"));
    }

    #[test]
    fn anthropic_text_delta_fixture_parses_hello() {
        let parsed = parse_anthropic_sse(ANTHROPIC_MESSAGES_TEXT_DELTA).unwrap();
        assert!(parsed.message.plain_text().contains("Hello"));
    }

    #[test]
    fn remote_builtin_cards_keep_unverified_limits() {
        let cards = builtin_registry();
        let mut saw_openai = false;
        let mut saw_anthropic = false;
        for card in &cards {
            if card.provider == "mock" {
                continue;
            }
            assert!(
                !card.verified_limits,
                "{} is a registry seed, not a live limit probe",
                card.id
            );
            saw_openai |= card.id == "openai-small";
            saw_anthropic |= card.id == "anthropic-messages";
        }
        assert!(saw_openai);
        assert!(saw_anthropic);
    }
}
