//! Public fixtures for Gemini, Bedrock, and Hugging Face.
//!
//! The parsers read documented JSON and SSE shapes. `fetch_native_text` GETs
//! `127.0.0.1` or `localhost` only and rejects every other host before opening
//! a socket. The strings are not captures from a live account.

use std::time::Duration;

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

/// GETs `base_url` and returns the assistant text for `kind`.
///
/// `kind` is `gemini`, `bedrock`, or `huggingface`. The host must be
/// `127.0.0.1` or `localhost`. Any other host returns an error containing
/// `live API is not enabled` and does not open a socket.
pub async fn fetch_native_text(base_url: &str, kind: &str) -> Result<String, String> {
    let url = loopback_url(base_url)?;
    known_kind(kind)?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .http1_only()
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|error| error.to_string())?;
    let response = client.get(url).send().await.map_err(|error| error.to_string())?;
    let status = response.status();
    if status.is_redirection() {
        return Err(live_api_disabled());
    }
    if !status.is_success() {
        return Err(format!("native fetch status {status}"));
    }
    let body = response.text().await.map_err(|error| error.to_string())?;
    parse_kind(kind, &body)
}

fn loopback_url(base_url: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(base_url).map_err(|_| live_api_disabled())?;
    let host = url.host_str().unwrap_or("");
    if (url.scheme() == "http" || url.scheme() == "https")
        && (host == "127.0.0.1" || host == "localhost")
    {
        Ok(url)
    } else {
        Err(live_api_disabled())
    }
}

fn known_kind(kind: &str) -> Result<(), String> {
    match kind {
        "gemini" | "bedrock" | "huggingface" => Ok(()),
        _ => Err(format!("unknown native kind {kind}")),
    }
}

fn parse_kind(kind: &str, body: &str) -> Result<String, String> {
    let response = match kind {
        "gemini" => parse_gemini_generate_content(body)?,
        "bedrock" => parse_bedrock_converse(body)?,
        "huggingface" => parse_huggingface_token(body)?,
        _ => return Err(format!("unknown native kind {kind}")),
    };
    Ok(response.message.plain_text())
}

fn live_api_disabled() -> String {
    "live API is not enabled".into()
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
        fetch_native_text, loopback_url, parse_bedrock_converse, parse_gemini_generate_content,
        parse_huggingface_token, BEDROCK_CONVERSE, GEMINI_GENERATE_CONTENT,
        GEMINI_GENERATE_CONTENT_SSE, HUGGINGFACE_TOKEN,
    };
    use crate::{builtin_registry, provider_presets};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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

    #[tokio::test]
    async fn fetch_native_text_reads_hello_fixtures_from_loopback() {
        for (kind, body) in [
            ("gemini", GEMINI_GENERATE_CONTENT),
            ("gemini", GEMINI_GENERATE_CONTENT_SSE),
            ("bedrock", BEDROCK_CONVERSE),
            ("huggingface", HUGGINGFACE_TOKEN),
        ] {
            let url = serve_fixture(body).await;
            let text = fetch_native_text(&url, kind).await.unwrap();
            assert!(text.contains("Hello"), "{kind} {url} {text}");
        }
    }

    #[tokio::test]
    async fn example_com_fails_closed_without_connecting() {
        let started = std::time::Instant::now();
        for url in [
            "https://example.com",
            "https://example.com/v1",
            "http://example.com",
            "http://127.0.0.1.example.com/",
            "http://localhost.example.com/",
            "http://127.0.0.1@example.com/",
            "https://8.8.8.8/",
            "http://[::1]/",
            "http://127.0.0.2/",
        ] {
            let error = fetch_native_text(url, "gemini").await.unwrap_err();
            assert!(error.contains("live API is not enabled"), "{url}: {error}");
        }
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "remote native fetch opened a socket: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn loopback_redirect_is_not_followed() {
        let url = serve_redirect("https://example.com").await;
        let error = fetch_native_text(&url, "bedrock").await.unwrap_err();
        assert!(error.contains("live API is not enabled"), "{error}");
    }

    #[test]
    fn loopback_hosts_pass_the_gate_and_other_hosts_do_not() {
        assert!(loopback_url("http://127.0.0.1:9/hello").is_ok());
        assert!(loopback_url("http://localhost:9/hello").is_ok());
        assert!(loopback_url("https://localhost/").is_ok());
        let remote = loopback_url("https://example.com").unwrap_err();
        assert!(remote.contains("live API is not enabled"), "{remote}");
    }

    async fn serve_fixture(body: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = body.to_string();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let _ = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {length}\r\n\
                 Connection: close\r\n\r\n",
                length = body.len()
            );
            let _ = socket.write_all(header.as_bytes()).await;
            let _ = socket.write_all(body.as_bytes()).await;
        });
        format!("http://{addr}/")
    }

    async fn serve_redirect(location: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let location = location.to_string();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let _ = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await;
            let header = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            );
            let _ = socket.write_all(header.as_bytes()).await;
        });
        format!("http://{addr}/")
    }
}
