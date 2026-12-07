//! Public fixtures for Gemini, Bedrock, and Hugging Face.
//!
//! The parsers read documented JSON and SSE shapes. They do not open a socket.
//! The strings are not captures from a live account.

use beast_kernel::{Message, Role};

use crate::{GenerateResponse, TokenUsage};

/// Gemini `generateContent` JSON object whose candidate part text is `Hello`.
///
/// Public shape: `candidates[].content.parts[].text`.
pub const GEMINI_GENERATE_CONTENT: &str = r#"{"candidates":[{"content":{"parts":[{"text":"Hello"}],"role":"model"},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":1,"candidatesTokenCount":1,"totalTokenCount":2}}"#;

/// Gemini `generateContent` SSE line with the same candidate part text.
pub const GEMINI_GENERATE_CONTENT_SSE: &str =
    "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hello\"}],\"role\":\"model\"},\"finishReason\":\"STOP\",\"index\":0}]}\n";

/// Bedrock Converse JSON object whose message text is `Hello`.
///
/// Public shape: `output.message.content[].text`.
pub const BEDROCK_CONVERSE: &str = r#"{"output":{"message":{"role":"assistant","content":[{"text":"Hello"}]}},"stopReason":"end_turn","usage":{"inputTokens":2,"outputTokens":1,"totalTokens":3}}"#;

/// Hugging Face text-generation SSE line whose `token.text` is `Hello`.
pub const HUGGINGFACE_TOKEN: &str = "data: {\"token\":{\"text\":\"Hello\"}}\n";

/// Reads a Gemini `generateContent` JSON object or SSE `data:` line.
///
/// Text is concatenated from `candidates[].content.parts[].text`.
pub fn parse_gemini_generate_content(body: &str) -> Result<GenerateResponse, String> {
    let values =
        if body.trim().starts_with('{') { vec![json_object(body)?] } else { sse_values(body)? };
    let mut text = String::new();
    let mut found = false;
    for value in &values {
        let Some(candidates) = value.get("candidates").and_then(|item| item.as_array()) else {
            continue;
        };
        for candidate in candidates {
            let Some(parts) = candidate.pointer("/content/parts").and_then(|item| item.as_array())
            else {
                continue;
            };
            for part in parts {
                if let Some(chunk) = part.get("text").and_then(|item| item.as_str()) {
                    text.push_str(chunk);
                    found = true;
                }
            }
        }
    }
    if !found {
        return Err("gemini generateContent body has no candidates[].content.parts[].text".into());
    }
    Ok(text_response(text))
}

/// Reads a Bedrock Converse JSON object.
///
/// Text is concatenated from `output.message.content[].text`.
pub fn parse_bedrock_converse(body: &str) -> Result<GenerateResponse, String> {
    let value = json_object(body)?;
    let Some(blocks) = value.pointer("/output/message/content").and_then(|item| item.as_array())
    else {
        return Err("bedrock converse body has no output.message.content".into());
    };
    let mut text = String::new();
    let mut found = false;
    for block in blocks {
        if let Some(chunk) = block.get("text").and_then(|item| item.as_str()) {
            text.push_str(chunk);
            found = true;
        }
    }
    if !found {
        return Err("bedrock converse body has no output.message.content[].text".into());
    }
    Ok(text_response(text))
}

/// Reads Hugging Face text-generation SSE lines of the form
/// `data: {"token":{"text":"..."}}`.
///
/// Token text is concatenated in order.
pub fn parse_huggingface_token(body: &str) -> Result<GenerateResponse, String> {
    let values = sse_values(body)?;
    let mut text = String::new();
    let mut found = false;
    for value in &values {
        if let Some(chunk) = value.pointer("/token/text").and_then(|item| item.as_str()) {
            text.push_str(chunk);
            found = true;
        }
    }
    if !found {
        return Err("hugging face body has no token.text".into());
    }
    Ok(text_response(text))
}

fn json_object(body: &str) -> Result<serde_json::Value, String> {
    let trimmed = body.trim();
    if !trimmed.starts_with('{') {
        return Err("body is not a JSON object".into());
    }
    let value: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|error| error.to_string())?;
    if !value.is_object() {
        return Err("body is not a JSON object".into());
    }
    Ok(value)
}

fn sse_values(body: &str) -> Result<Vec<serde_json::Value>, String> {
    let mut values = Vec::new();
    for line in body.lines() {
        let Some(data) = line.trim().strip_prefix("data:") else {
            continue;
        };
        let data = data.trim();
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        values.push(serde_json::from_str(data).map_err(|error| error.to_string())?);
    }
    if values.is_empty() {
        return Err("body has no SSE data line".into());
    }
    Ok(values)
}

fn text_response(text: String) -> GenerateResponse {
    GenerateResponse {
        message: Message::text(Role::Assistant, text),
        usage: TokenUsage::default(),
        events: vec!["text".into()],
    }
}

#[cfg(test)]
mod tests {
    use super::{
        parse_bedrock_converse, parse_gemini_generate_content, parse_huggingface_token,
        BEDROCK_CONVERSE, GEMINI_GENERATE_CONTENT, GEMINI_GENERATE_CONTENT_SSE, HUGGINGFACE_TOKEN,
    };
    use crate::{builtin_registry, provider_presets};

    #[test]
    fn gemini_generate_content_contains_hello() {
        let json = parse_gemini_generate_content(GEMINI_GENERATE_CONTENT).unwrap();
        assert!(json.message.plain_text().contains("Hello"));
        let sse = parse_gemini_generate_content(GEMINI_GENERATE_CONTENT_SSE).unwrap();
        assert!(sse.message.plain_text().contains("Hello"));
        let line = parse_gemini_generate_content(
            r#"data: {"candidates":[{"content":{"parts":[{"text":"Hello"}]}}]}"#,
        )
        .unwrap();
        assert!(line.message.plain_text().contains("Hello"));
    }

    #[test]
    fn bedrock_converse_contains_hello() {
        let parsed = parse_bedrock_converse(BEDROCK_CONVERSE).unwrap();
        assert!(parsed.message.plain_text().contains("Hello"));
    }

    #[test]
    fn huggingface_token_contains_hello() {
        let parsed = parse_huggingface_token(HUGGINGFACE_TOKEN).unwrap();
        assert!(parsed.message.plain_text().contains("Hello"));
        let line = parse_huggingface_token(r#"data: {"token":{"text":"Hello"}}"#).unwrap();
        assert!(line.message.plain_text().contains("Hello"));
    }

    #[test]
    fn malformed_native_bodies_are_errors() {
        assert!(parse_gemini_generate_content("").is_err());
        assert!(parse_gemini_generate_content("not-json").is_err());
        assert!(parse_gemini_generate_content("{").is_err());
        assert!(parse_gemini_generate_content("{}").is_err());
        assert!(parse_gemini_generate_content("data: {").is_err());
        assert!(parse_bedrock_converse("not-json").is_err());
        assert!(parse_bedrock_converse("{").is_err());
        assert!(parse_bedrock_converse("{}").is_err());
        assert!(parse_bedrock_converse(
            "data: {\"output\":{\"message\":{\"content\":[{\"text\":\"Hello\"}]}}}"
        )
        .is_err());
        assert!(parse_huggingface_token("not-json").is_err());
        assert!(parse_huggingface_token("data: {").is_err());
        assert!(parse_huggingface_token("data: {}").is_err());
        assert!(parse_huggingface_token(r#"{"token":{"text":"Hello"}}"#).is_err());
    }

    #[test]
    fn native_presets_stay_unimplemented_and_seed_cards_stay_unverified() {
        let presets = provider_presets();
        for name in ["gemini", "bedrock", "huggingface"] {
            let preset = presets.iter().find(|item| item.name == name).unwrap();
            assert!(!preset.implemented, "{name}");
        }
        let cards = builtin_registry();
        for id in ["openai-small", "anthropic-messages"] {
            let card = cards.iter().find(|item| item.id == id).unwrap();
            assert!(!card.verified_limits, "{id}");
        }
    }
}
