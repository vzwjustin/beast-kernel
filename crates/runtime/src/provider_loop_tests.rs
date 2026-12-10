//! The run loop against loopback servers: the adapter is derived again from
//! the card a failover moves to, and images and a schema go only to cards that
//! declare what they need. The servers are started by the tests and answer with
//! reply shapes written from the providers' documentation; nothing here has
//! touched a real endpoint.

use std::fs;
use std::sync::{Arc, Mutex};

use beast_kernel::{ExecutionProfile, TaskStatus};
use beast_provider::ResponseSchema;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::{App, RunRequest};

/// One request the server saw: the path, the lower-cased header block, the body.
type Seen = Arc<Mutex<Vec<(String, String, serde_json::Value)>>>;

/// A loopback server that answers by path with a fixed status and body, and
/// records every request. An unknown path gets 404.
async fn serve_by_path(routes: Vec<(&'static str, u16, String)>) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Seen::default();
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { return };
            let routes = routes.clone();
            let log = log.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 8192];
                let (head, body) = loop {
                    let read = socket.read(&mut chunk).await.unwrap_or(0);
                    if read == 0 {
                        return;
                    }
                    raw.extend_from_slice(&chunk[..read]);
                    let Some(at) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&raw[..at]).to_ascii_lowercase();
                    let length: usize = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .map_or(0, |value| value.trim().parse().unwrap());
                    if raw.len() >= at + 4 + length {
                        break (head, raw[at + 4..at + 4 + length].to_vec());
                    }
                };
                let path = head.lines().next().unwrap().split(' ').nth(1).unwrap().to_string();
                log.lock().unwrap().push((
                    path.clone(),
                    head,
                    serde_json::from_slice(&body).unwrap_or_default(),
                ));
                let (status, reply) = routes
                    .iter()
                    .find(|(route, _, _)| *route == path)
                    .map_or((404, String::new()), |(_, status, reply)| (*status, reply.clone()));
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    (base, seen)
}

fn card(id: &str, provider: &str, input_cost: u64, extra: &str) -> String {
    format!(
        "[[models]]\nid = \"{id}\"\nprovider = \"{provider}\"\ncontext_window = 100000\n\
         input_cost_per_mtok_micros = {input_cost}\noutput_cost_per_mtok_micros = 0\n\
         supports_tools = true\nsupports_streaming = false\nlocal = false\ntier = \"fast\"\n\
         verified_limits = false\n{extra}\n"
    )
}

fn openai_reply(content: &str) -> String {
    serde_json::json!({
        "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 2},
    })
    .to_string()
}

fn anthropic_reply(text: &str) -> String {
    serde_json::json!({
        "type": "message",
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 10, "output_tokens": 2},
    })
    .to_string()
}

fn events(application: &App, session: &str, kind: &str) -> Vec<serde_json::Value> {
    application
        .store
        .events(session)
        .unwrap()
        .into_iter()
        .filter(|event| event.kind == kind)
        .map(|event| event.payload)
        .collect()
}

/// A workspace with a model overlay, set up to talk to `base` as provider `custom`.
fn setup(base: &str, model: &str, overlay: &str) -> (tempfile::TempDir, App) {
    let dir = tempfile::tempdir().unwrap();
    let mut application = App::init(dir.path()).unwrap();
    fs::write(dir.path().join(".beast/models.toml"), overlay).unwrap();
    application.config.provider = "custom".into();
    application.config.model = model.into();
    application.config.base_url = Some(base.to_string());
    (dir, application)
}

const PNG: [u8; 12] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0];

fn answer_schema() -> ResponseSchema {
    ResponseSchema::new(
        "answer",
        serde_json::json!({"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"]}),
    )
}

#[tokio::test]
async fn a_failover_to_a_card_with_another_adapter_speaks_that_cards_wire_format() {
    // One loopback listener speaks both formats, by path: OpenAI chat
    // completions fail, the Anthropic messages route answers.
    let (base, seen) = serve_by_path(vec![
        ("/chat/completions", 500, "overloaded".into()),
        ("/v1/messages", 200, anthropic_reply("recovered on the second adapter")),
    ])
    .await;
    let overlay = card("wire-openai", "custom", 100, "adapter = \"openai_chat\"")
        + &card("wire-anthropic", "custom", 200, "adapter = \"anthropic_messages\"");
    let (_dir, mut application) = setup(&base, "auto", &overlay);
    application.config.max_escalations = 0;
    let mut request = RunRequest::task("say something");
    request.profile = Some(ExecutionProfile::Lightweight);
    let report = application.run(request).await.unwrap();

    assert!(report.provider_error.is_none(), "{report:?}");
    assert_eq!(report.assistant_text, "recovered on the second adapter");
    let failover = &events(&application, &report.session_id, "provider_failover")[0];
    assert_eq!(failover["from"], "wire-openai", "{failover}");
    assert_eq!(failover["to"], "wire-anthropic");
    assert_eq!(failover["adapter"], "anthropic_messages");

    let seen = seen.lock().unwrap();
    let paths: Vec<&str> = seen.iter().map(|(path, _, _)| path.as_str()).collect();
    assert_eq!(paths, ["/chat/completions", "/v1/messages"], "the first adapter was kept");
    assert!(seen[0].1.contains("authorization: bearer"), "{}", seen[0].1);
    assert!(seen[1].1.contains("x-api-key:") && seen[1].1.contains("anthropic-version:"));
    assert!(!seen[1].1.contains("authorization:"), "{}", seen[1].1);
    // The Anthropic body, not the OpenAI one: `max_tokens` and content blocks.
    assert!(seen[1].2["max_tokens"].is_u64(), "{}", seen[1].2);
    assert_eq!(seen[1].2["messages"][0]["role"], "user");
}

#[tokio::test]
async fn an_image_goes_only_to_a_card_that_declares_vision() {
    let (base, seen) =
        serve_by_path(vec![("/chat/completions", 200, openai_reply("a pixel"))]).await;
    let overlay =
        card("blind", "custom", 0, "") + &card("sees", "custom", 0, "supports_vision = true");

    // An undeclared card refuses the image with the capability error and no
    // request leaves the machine.
    let (dir, application) = setup(&base, "blind", &overlay);
    fs::write(dir.path().join("shot.png"), PNG).unwrap();
    let mut request = RunRequest::task("what is in shot.png");
    request.images = vec!["shot.png".into()];
    let report = application.run(request).await.unwrap();
    assert_eq!(report.status, TaskStatus::Failed, "{report:?}");
    let error = report.provider_error.unwrap();
    assert!(error.contains("1 image") && error.contains("does not declare vision"), "{error}");
    assert!(seen.lock().unwrap().is_empty());

    // A card that declares vision gets the image with the task.
    let (dir, application) = setup(&base, "sees", &overlay);
    fs::write(dir.path().join("shot.png"), PNG).unwrap();
    let mut request = RunRequest::task("what is in shot.png");
    request.images = vec!["shot.png".into()];
    let report = application.run(request).await.unwrap();
    assert!(report.provider_error.is_none(), "{report:?}");
    assert_eq!(report.assistant_text, "a pixel");
    let sent = seen.lock().unwrap()[0].2.clone();
    let parts = sent["messages"].as_array().unwrap().iter().find(|m| m["role"] == "user").unwrap()
        ["content"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(parts[1]["type"], "image_url", "{sent}");
    assert!(parts[1]["image_url"]["url"].as_str().unwrap().starts_with("data:image/png;base64,"));
    let requested = &events(&application, &report.session_id, "model_request")[0];
    assert_eq!(requested["images"], 1);

    // The jail still applies: a path outside the workspace stops the run
    // before any session is written.
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("o.png"), PNG).unwrap();
    let mut request = RunRequest::task("look");
    request.images = vec![outside.path().join("o.png")];
    assert!(application.run(request).await.is_err());
    assert_eq!(application.store.list_sessions().unwrap().len(), 1);
}

#[tokio::test]
async fn a_schema_goes_natively_to_a_card_that_declares_it_and_as_text_to_one_that_does_not() {
    let (base, seen) =
        serve_by_path(vec![("/chat/completions", 200, openai_reply("{\"n\": 3}"))]).await;
    let overlay = card("native", "custom", 0, "supports_structured_output = true")
        + &card("plain", "custom", 0, "");

    let (_dir, application) = setup(&base, "native", &overlay);
    let mut request = RunRequest::task("give n");
    request.response_schema = Some(answer_schema());
    let report = application.run(request).await.unwrap();
    assert!(report.provider_error.is_none(), "{report:?}");
    let sent = seen.lock().unwrap()[0].2.clone();
    assert_eq!(sent["response_format"]["type"], "json_schema", "{sent}");
    // The only note is the card's own: it cannot stream. Nothing about the schema.
    let notes = events(&application, &report.session_id, "capability_note");
    assert!(
        notes.iter().all(|note| note["note"].as_str().unwrap().contains("stream")),
        "{notes:?}"
    );
    assert_eq!(events(&application, &report.session_id, "structured_output")[0]["valid"], true);

    let (_dir, application) = setup(&base, "plain", &overlay);
    let mut request = RunRequest::task("give n");
    request.response_schema = Some(answer_schema());
    let report = application.run(request).await.unwrap();
    assert!(report.provider_error.is_none(), "{report:?}");
    let sent = seen.lock().unwrap()[1].2.clone();
    assert!(sent.get("response_format").is_none(), "{sent}");
    assert!(sent.to_string().contains("JSON Schema"), "the schema is asked for in the text");
    let notes = events(&application, &report.session_id, "capability_note");
    assert!(
        notes.iter().any(|note| note["note"].as_str().unwrap().contains("system text")),
        "{notes:?}"
    );
}

#[tokio::test]
async fn a_final_answer_that_misses_the_schema_is_repaired_once_and_then_fails_the_run() {
    let wrong = openai_reply("{\"n\": \"seven\"}");
    let (base, seen) = serve_by_path(vec![("/chat/completions", 200, wrong)]).await;
    let (_dir, application) = setup(&base, "plain", &card("plain", "custom", 0, ""));
    let mut request = RunRequest::task("give n");
    request.response_schema = Some(answer_schema());
    let report = application.run(request).await.unwrap();

    assert_eq!(report.status, TaskStatus::Failed, "{report:?}");
    let error = report.provider_error.unwrap();
    assert!(error.contains("after one repair") && error.contains("answer"), "{error}");
    let checks = events(&application, &report.session_id, "structured_output");
    assert_eq!(checks.len(), 2, "{checks:?}");
    assert!(checks.iter().all(|check| check["valid"] == false));
    // One request, one repair, and nothing more.
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    let repair = seen[1].2["messages"].as_array().unwrap().last().unwrap().clone();
    assert!(repair["content"].as_str().unwrap().contains("did not match"), "{repair}");
}
