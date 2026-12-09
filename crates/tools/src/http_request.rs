//! The `http_request` tool: `GET` or `HEAD` one URL, with the network capability
//! checked outside the model.
//!
//! The default policy denies `Network`, so the tool refuses. Granting `Network`
//! is not enough either: a host is contacted only when its exact name is in the
//! policy's `network_hosts`. The same check runs again on every redirect, and a
//! redirect to a host that is not listed is refused, not followed.
//!
//! What it never does: send a credential (a URL that carries a user name or
//! password is refused, no header or cookie is added, no argument sets one),
//! pass on any environment variable (the client is built with no proxy, so the
//! `HTTP_PROXY` family is not read), or read more than the byte cap of a body.
//! A body is passed through [`beast_kernel::redact`] before the model sees it.

use std::io::Read;
use std::time::{Duration, Instant};

use beast_kernel::{authorize, redact, AuthRequest, Capability, Decision};
use reqwest::blocking::Client;
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{Method, StatusCode, Url};
use serde_json::Value;

use crate::{ToolContext, ToolOutput};

const DEFAULT_TIMEOUT_SECS: u64 = 10;
const MAX_TIMEOUT_SECS: u64 = 30;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MAX_BYTES: u64 = 64 * 1024;
const MAX_BYTES: u64 = 1024 * 1024;
const DEFAULT_REDIRECTS: u64 = 3;
const MAX_REDIRECTS: u64 = 5;
/// A `Location` or a URL longer than this is refused.
const MAX_URL_BYTES: usize = 2048;

/// Entry point for `execute_inner`.
pub(crate) fn http_request(context: &ToolContext, arguments: &Value) -> ToolOutput {
    if let Decision::Deny { reason } = authorize(
        &context.policy,
        &AuthRequest { capability: Capability::Network, path: None, detail: "http_request".into() },
    ) {
        return ToolOutput::error(reason);
    }
    let Some(text) = arguments.get("url").and_then(Value::as_str) else {
        return ToolOutput::error("http_request requires url");
    };
    let method = match arguments.get("method").and_then(Value::as_str).unwrap_or("GET") {
        "GET" => Method::GET,
        "HEAD" => Method::HEAD,
        other => {
            return ToolOutput::error(format!(
                "http_request: method {other} is not supported; GET or HEAD"
            ));
        }
    };
    let limit = |name: &str, default: u64, most: u64, least: u64| {
        arguments.get(name).and_then(Value::as_u64).unwrap_or(default).clamp(least, most)
    };
    let timeout =
        Duration::from_secs(limit("timeout_secs", DEFAULT_TIMEOUT_SECS, MAX_TIMEOUT_SECS, 1));
    let max_bytes = limit("max_bytes", DEFAULT_MAX_BYTES, MAX_BYTES, 1);
    let max_redirects = limit("max_redirects", DEFAULT_REDIRECTS, MAX_REDIRECTS, 0);

    let start = match checked_url(context, text, None) {
        Ok(url) => url,
        Err(refusal) => return ToolOutput::error(refusal),
    };
    match fetch(context, start, &method, timeout, max_bytes, max_redirects) {
        Ok(output) => output,
        Err(problem) => ToolOutput::error(redact(&problem)),
    }
}

/// `text` as a URL that may be fetched: http or https, no credentials, and a
/// host the policy allows. `base` resolves a relative redirect target.
///
/// The refusal for an unlisted host contains `denied`, so the run loop records
/// it as a capability denial like any other.
fn checked_url(context: &ToolContext, text: &str, base: Option<&Url>) -> Result<Url, String> {
    if text.len() > MAX_URL_BYTES {
        return Err(format!("http_request: the URL is longer than {MAX_URL_BYTES} bytes"));
    }
    let parsed = match base {
        Some(base) => base.join(text),
        None => Url::parse(text),
    }
    .map_err(|error| format!("http_request: bad URL: {error}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "http_request: the scheme {} is not supported; http or https",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "http_request: a URL with a user name or password is refused; no credential is ever sent"
                .into(),
        );
    }
    let Some(host) = parsed.host_str() else {
        return Err("http_request: the URL has no host".into());
    };
    // `host_str` keeps the brackets of an IPv6 address; the list holds names.
    if !context.policy.allows_host(host) {
        return Err(format!(
            "network access denied: host {host} is not in the policy's network_hosts ([policy] network_hosts in .beast/config.toml)"
        ));
    }
    Ok(parsed)
}

fn fetch(
    context: &ToolContext,
    start: Url,
    method: &Method,
    timeout: Duration,
    max_bytes: u64,
    max_redirects: u64,
) -> Result<ToolOutput, String> {
    // No proxy (the environment is not read), no redirect (each hop is checked
    // here), no cookie store (the feature is off), no credential.
    let client = Client::builder()
        .no_proxy()
        .redirect(RedirectPolicy::none())
        .connect_timeout(CONNECT_TIMEOUT.min(timeout))
        .user_agent("beast-http-fetch/1")
        .build()
        .map_err(|error| format!("http_request: client: {error}"))?;
    let deadline = Instant::now() + timeout;
    let mut url = start;
    let mut hops: Vec<String> = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("http_request: timed out after {}s", timeout.as_secs()));
        }
        let mut response = client
            .request(method.clone(), url.clone())
            .timeout(remaining)
            .send()
            .map_err(|error| describe(&error, timeout))?;
        let status = response.status();
        if is_redirect(status) {
            let Some(location) = response.headers().get(reqwest::header::LOCATION) else {
                return Err(format!("http_request: {status} with no Location header"));
            };
            let location = location
                .to_str()
                .map_err(|_| "http_request: the Location header is not text".to_string())?
                .to_string();
            if hops.len() as u64 >= max_redirects {
                return Err(format!(
                    "http_request: more than {max_redirects} redirects; the last pointed to {}",
                    redact(&location)
                ));
            }
            let next = checked_url(context, &location, Some(&url)).map_err(|refusal| {
                format!("{refusal} (a redirect from {} was not followed)", redact(url.as_str()))
            })?;
            if url.scheme() == "https" && next.scheme() == "http" {
                return Err(format!(
                    "http_request: a redirect from https to http ({}) is refused",
                    redact(next.as_str())
                ));
            }
            hops.push(format!("{status} {} -> {}", url.as_str(), next.as_str()));
            url = next;
            continue;
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string();
        let (body, truncated) = if *method == Method::HEAD {
            (Vec::new(), false)
        } else {
            read_capped(&mut response, max_bytes, timeout, deadline)?
        };
        return Ok(render(&url, status, &content_type, &hops, &body, truncated, max_bytes));
    }
}

fn is_redirect(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

/// At most `max_bytes` of the body, and whether more was left unread.
fn read_capped(
    response: &mut impl Read,
    max_bytes: u64,
    timeout: Duration,
    deadline: Instant,
) -> Result<(Vec<u8>, bool), String> {
    let mut body = Vec::new();
    // One byte more than the cap says whether the body was cut.
    response.take(max_bytes + 1).read_to_end(&mut body).map_err(|error| {
        // The client reports a stalled body as a decoding error, so the clock decides.
        if error.kind() == std::io::ErrorKind::TimedOut || Instant::now() >= deadline {
            format!("http_request: timed out after {}s while reading the body", timeout.as_secs())
        } else {
            format!("http_request: reading the body failed: {error}")
        }
    })?;
    let truncated = body.len() as u64 > max_bytes;
    body.truncate(usize::try_from(max_bytes).unwrap_or(usize::MAX));
    Ok((body, truncated))
}

fn describe(error: &reqwest::Error, timeout: Duration) -> String {
    if error.is_timeout() {
        format!("http_request: timed out after {}s", timeout.as_secs())
    } else if error.is_connect() {
        format!("http_request: connect failed: {error}")
    } else {
        format!("http_request: request failed: {error}")
    }
}

fn render(
    url: &Url,
    status: StatusCode,
    content_type: &str,
    hops: &[String],
    body: &[u8],
    truncated: bool,
    max_bytes: u64,
) -> ToolOutput {
    let mut text = format!("status: {status}\nurl: {url}\n");
    if !content_type.is_empty() {
        text.push_str(&format!("content-type: {content_type}\n"));
    }
    for hop in hops {
        text.push_str(&format!("redirect: {hop}\n"));
    }
    text.push_str(&format!("bytes: {}\n\n", body.len()));
    text.push_str(&String::from_utf8_lossy(body));
    if truncated {
        text.push_str(&format!("\n[body cut at {max_bytes} bytes]"));
    }
    // The headers shown above and the body both pass through redaction, so a
    // secret a server echoes is not given to the model.
    let success = status.is_success();
    ToolOutput {
        content: redact(&text),
        is_error: !success,
        exit_code: Some(i32::from(!success)),
        files_touched: vec![],
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use beast_kernel::{Capability, Policy};
    use serde_json::json;

    use crate::{execute_tool, ShellLimits, ToolContext};

    /// What a test server answers one request with.
    type Handler = Box<dyn Fn(&str, &mut TcpStream) + Send + Sync>;

    /// A server on 127.0.0.1 with a free port. Each connection is handled on
    /// its own thread with the request line (`GET /path HTTP/1.1`).
    struct Server {
        port: u16,
        requests: Arc<AtomicUsize>,
    }

    fn serve(handler: Handler) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&requests);
        let handler = Arc::new(handler);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (handler, counted) = (Arc::clone(&handler), Arc::clone(&counted));
                std::thread::spawn(move || {
                    let mut stream = stream;
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if stream.read(&mut byte).unwrap_or(0) == 0 {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    counted.fetch_add(1, Ordering::SeqCst);
                    let text = String::from_utf8_lossy(&head).to_string();
                    handler(&text, &mut stream);
                });
            }
        });
        Server { port, requests }
    }

    fn reply(stream: &mut TcpStream, status: &str, headers: &[&str], body: &str) {
        let mut text = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
        for header in headers {
            text.push_str(header);
            text.push_str("\r\n");
        }
        text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        let _ = stream.write_all(text.as_bytes());
    }

    fn context(root: &std::path::Path, hosts: &[&str]) -> ToolContext {
        let mut policy = Policy::workspace_default(root.to_path_buf());
        policy.deny.retain(|capability| *capability != Capability::Network);
        policy.allow.push(Capability::Network);
        policy.network_hosts = hosts.iter().map(ToString::to_string).collect();
        ToolContext {
            policy,
            session_id: "http".into(),
            claims: Default::default(),
            network_isolation: false,
            filesystem_sandbox: false,
            shell_limits: ShellLimits::default(),
            stop: None,
        }
    }

    fn fetch(context: &ToolContext, arguments: serde_json::Value) -> crate::ToolOutput {
        execute_tool(context, "http_request", &arguments)
    }

    #[test]
    fn the_default_policy_refuses_and_contacts_nothing() {
        let server = serve(Box::new(|_, stream| reply(stream, "200 OK", &[], "hello")));
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), &["127.0.0.1"]);
        // Network is denied, as in the default policy, even with a host listed.
        ctx.policy = Policy {
            network_hosts: vec!["127.0.0.1".into()],
            ..Policy::workspace_default(root.path().into())
        };
        let url = format!("http://127.0.0.1:{}/", server.port);
        let output = fetch(&ctx, json!({ "url": url }));
        assert!(output.is_error, "{}", output.content);
        assert!(
            output.content.contains("Network") && output.content.contains("denied"),
            "{}",
            output.content
        );
        assert_eq!(server.requests.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_capability_alone_reaches_no_host() {
        let server = serve(Box::new(|_, stream| reply(stream, "200 OK", &[], "hello")));
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), &[]);
        let url = format!("http://127.0.0.1:{}/", server.port);
        let output = fetch(&ctx, json!({ "url": url }));
        assert!(output.is_error && output.content.contains("denied"), "{}", output.content);
        assert!(output.content.contains("network_hosts"), "{}", output.content);
        let other = context(root.path(), &["example.com"]);
        let output = fetch(&other, json!({ "url": format!("http://127.0.0.1:{}/", server.port) }));
        assert!(output.is_error && output.content.contains("denied"), "{}", output.content);
        assert_eq!(server.requests.load(Ordering::SeqCst), 0, "a refused call reached the server");
    }

    #[test]
    fn a_listed_host_is_fetched_and_the_status_and_body_come_back() {
        let seen = Arc::new(std::sync::Mutex::new(String::new()));
        let kept = Arc::clone(&seen);
        let server = serve(Box::new(move |head, stream| {
            *kept.lock().unwrap() = head.to_string();
            reply(stream, "200 OK", &["Content-Type: text/plain"], "hello there");
        }));
        let root = tempfile::tempdir().unwrap();
        // The user's environment must not reach the request.
        std::env::set_var("BEAST_HTTP_FETCH_PROBE", "leak-me-please");
        let ctx = context(root.path(), &["127.0.0.1"]);
        let output =
            fetch(&ctx, json!({ "url": format!("http://127.0.0.1:{}/a?b=1", server.port) }));
        assert!(!output.is_error, "{}", output.content);
        assert_eq!(output.exit_code, Some(0));
        assert!(output.content.contains("status: 200 OK"), "{}", output.content);
        assert!(output.content.contains("content-type: text/plain"), "{}", output.content);
        assert!(output.content.ends_with("hello there"), "{}", output.content);
        let head = seen.lock().unwrap().to_lowercase();
        assert!(head.starts_with("get /a?b=1 http/1.1"), "{head}");
        for forbidden in ["authorization", "cookie", "leak-me-please", "proxy"] {
            assert!(!head.contains(forbidden), "{forbidden} in {head}");
        }
        std::env::remove_var("BEAST_HTTP_FETCH_PROBE");
    }

    #[test]
    fn head_reads_no_body_and_a_non_2xx_status_is_an_error_with_its_status() {
        let server = serve(Box::new(|head, stream| {
            if head.starts_with("HEAD") {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n",
                );
            } else {
                reply(stream, "404 Not Found", &[], "nope");
            }
        }));
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), &["127.0.0.1"]);
        let head = fetch(
            &ctx,
            json!({"url": format!("http://127.0.0.1:{}/", server.port), "method": "HEAD"}),
        );
        assert!(!head.is_error, "{}", head.content);
        assert!(head.content.contains("bytes: 0"), "{}", head.content);
        let missing = fetch(&ctx, json!({"url": format!("http://127.0.0.1:{}/x", server.port)}));
        assert!(missing.is_error && missing.exit_code == Some(1), "{}", missing.content);
        assert!(missing.content.contains("status: 404"), "{}", missing.content);
        assert!(missing.content.ends_with("nope"), "{}", missing.content);
        let post = fetch(
            &ctx,
            json!({"url": format!("http://127.0.0.1:{}/", server.port), "method": "POST"}),
        );
        assert!(post.is_error && post.content.contains("not supported"), "{}", post.content);
    }

    #[test]
    fn a_redirect_inside_the_list_is_followed_and_one_outside_is_not() {
        // `localhost` resolves to the same loopback server but is a different
        // name, so listing only 127.0.0.1 makes it a host outside the list.
        let server = serve(Box::new(|head, stream| {
            let port = head.to_lowercase();
            let port = port
                .split("host: 127.0.0.1:")
                .nth(1)
                .and_then(|rest| rest.split("\r\n").next())
                .unwrap_or("0")
                .to_string();
            if head.starts_with("GET /in ") {
                reply(stream, "302 Found", &["Location: /final"], "");
            } else if head.starts_with("GET /out ") {
                reply(
                    stream,
                    "302 Found",
                    &[&format!("Location: http://localhost:{port}/final")],
                    "",
                );
            } else {
                reply(stream, "200 OK", &[], "arrived");
            }
        }));
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), &["127.0.0.1"]);
        let base = format!("http://127.0.0.1:{}", server.port);
        let followed = fetch(&ctx, json!({"url": format!("{base}/in")}));
        assert!(!followed.is_error, "{}", followed.content);
        assert!(followed.content.contains("redirect: 302 Found"), "{}", followed.content);
        assert!(followed.content.contains(&format!("url: {base}/final")), "{}", followed.content);
        assert!(followed.content.ends_with("arrived"), "{}", followed.content);

        let before = server.requests.load(Ordering::SeqCst);
        let refused = fetch(&ctx, json!({"url": format!("{base}/out")}));
        assert!(refused.is_error, "{}", refused.content);
        assert!(
            refused.content.contains("localhost") && refused.content.contains("denied"),
            "{}",
            refused.content
        );
        assert!(refused.content.contains("not followed"), "{}", refused.content);
        // Only the first request was made: the target was never contacted.
        assert_eq!(server.requests.load(Ordering::SeqCst), before + 1);
        // Listing the name allows that hop.
        let both = context(root.path(), &["127.0.0.1", "localhost"]);
        let allowed = fetch(&both, json!({"url": format!("{base}/out")}));
        assert!(!allowed.is_error, "{}", allowed.content);
    }

    #[test]
    fn the_redirect_cap_and_a_loop_stop_the_call() {
        let server =
            serve(Box::new(|_, stream| reply(stream, "302 Found", &["Location: /again"], "")));
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), &["127.0.0.1"]);
        let url = format!("http://127.0.0.1:{}/", server.port);
        let output = fetch(&ctx, json!({"url": url, "max_redirects": 2}));
        assert!(
            output.is_error && output.content.contains("more than 2 redirects"),
            "{}",
            output.content
        );
        assert_eq!(server.requests.load(Ordering::SeqCst), 3);
        let none = fetch(
            &ctx,
            json!({"url": format!("http://127.0.0.1:{}/", server.port), "max_redirects": 0}),
        );
        assert!(
            none.is_error && none.content.contains("more than 0 redirects"),
            "{}",
            none.content
        );
        // The argument cannot raise the cap above the tool's own.
        let before = server.requests.load(Ordering::SeqCst);
        let huge = fetch(
            &ctx,
            json!({"url": format!("http://127.0.0.1:{}/", server.port), "max_redirects": 1000}),
        );
        assert!(huge.is_error, "{}", huge.content);
        assert_eq!(server.requests.load(Ordering::SeqCst) - before, 6);
    }

    #[test]
    fn a_body_over_the_byte_cap_is_cut_and_says_so() {
        let server = serve(Box::new(|_, stream| reply(stream, "200 OK", &[], &"a".repeat(5000))));
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), &["127.0.0.1"]);
        let url = format!("http://127.0.0.1:{}/", server.port);
        let cut = fetch(&ctx, json!({"url": url, "max_bytes": 100}));
        assert!(!cut.is_error, "{}", cut.content);
        assert!(cut.content.contains("bytes: 100"), "{}", cut.content);
        assert!(cut.content.ends_with("[body cut at 100 bytes]"), "{}", cut.content);
        let body = cut.content.split_once("\n\n").unwrap().1;
        assert_eq!(body.lines().next().unwrap(), "a".repeat(100), "{body}");
        let whole = fetch(
            &ctx,
            json!({"url": format!("http://127.0.0.1:{}/", server.port), "max_bytes": 5000}),
        );
        assert!(
            whole.content.contains("bytes: 5000") && !whole.content.contains("body cut"),
            "{}",
            &whole.content[..80]
        );
        // The cap has a ceiling of its own.
        let big = fetch(
            &ctx,
            json!({"url": format!("http://127.0.0.1:{}/", server.port), "max_bytes": 1u64 << 40}),
        );
        assert!(!big.is_error && big.content.contains("bytes: 5000"));
    }

    #[test]
    fn a_server_that_never_answers_or_stalls_the_body_hits_the_timeout() {
        let silent = serve(Box::new(|_, stream| {
            // Hold the connection open and say nothing.
            std::thread::sleep(Duration::from_secs(5));
            let _ = stream.write_all(b"");
        }));
        let trickle = serve(Box::new(|_, stream| {
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nabc",
            );
            let _ = stream.flush();
            std::thread::sleep(Duration::from_secs(5));
        }));
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), &["127.0.0.1"]);
        for server in [&silent, &trickle] {
            let started = Instant::now();
            let output = fetch(
                &ctx,
                json!({"url": format!("http://127.0.0.1:{}/", server.port), "timeout_secs": 1}),
            );
            assert!(output.is_error && output.content.contains("timed out"), "{}", output.content);
            assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());
        }
    }

    #[test]
    fn a_secret_in_the_body_is_scrubbed_before_the_model_sees_it() {
        let server = serve(Box::new(|_, stream| {
            reply(
                stream,
                "200 OK",
                &[],
                "config\napi_key=supersecretvalue123\ntoken sk-abcdefgh12345678 end\n",
            );
        }));
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), &["127.0.0.1"]);
        let output = fetch(&ctx, json!({"url": format!("http://127.0.0.1:{}/", server.port)}));
        assert!(!output.is_error, "{}", output.content);
        assert!(!output.content.contains("supersecretvalue123"), "{}", output.content);
        assert!(!output.content.contains("sk-abcdefgh12345678"), "{}", output.content);
        assert!(output.content.contains("[REDACTED]"), "{}", output.content);
    }

    #[test]
    fn a_url_with_credentials_another_scheme_or_a_bad_form_is_refused_before_connecting() {
        let server = serve(Box::new(|_, stream| reply(stream, "200 OK", &[], "x")));
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), &["127.0.0.1"]);
        let port = server.port;
        for (url, expect) in [
            (format!("http://user:pw@127.0.0.1:{port}/"), "user name or password"),
            (format!("http://user@127.0.0.1:{port}/"), "user name or password"),
            (format!("ftp://127.0.0.1:{port}/"), "scheme"),
            ("file:///etc/passwd".to_string(), "scheme"),
            ("not a url".to_string(), "bad URL"),
            (format!("http://127.0.0.1:{port}/{}", "a".repeat(3000)), "longer than"),
        ] {
            let output = fetch(&ctx, json!({ "url": url }));
            assert!(
                output.is_error && output.content.contains(expect),
                "{url}: {}",
                output.content
            );
            // A password in the URL is not echoed back.
            assert!(!output.content.contains(":pw@"), "{}", output.content);
        }
        assert_eq!(server.requests.load(Ordering::SeqCst), 0);
        // No argument sets a header: an unknown one is ignored, not sent.
        let output = fetch(
            &ctx,
            json!({"url": format!("http://127.0.0.1:{port}/"), "headers": {"Authorization": "x"}}),
        );
        assert!(!output.is_error, "{}", output.content);
    }

    #[test]
    fn https_goes_through_the_same_host_check_and_a_listed_host_is_tried_over_tls() {
        // No TLS server is available here, so this proves the policy side only:
        // an unlisted https host is refused, and a listed one is attempted
        // (the plain-text server cannot complete a handshake, so the call
        // fails with a transport error, not a policy one).
        let server = serve(Box::new(|_, stream| reply(stream, "200 OK", &[], "x")));
        let root = tempfile::tempdir().unwrap();
        let refused = fetch(&context(root.path(), &[]), json!({"url": "https://example.com/"}));
        assert!(refused.is_error && refused.content.contains("denied"), "{}", refused.content);
        let attempted = fetch(
            &context(root.path(), &["127.0.0.1"]),
            json!({"url": format!("https://127.0.0.1:{}/", server.port), "timeout_secs": 2}),
        );
        assert!(attempted.is_error, "{}", attempted.content);
        assert!(!attempted.content.contains("denied"), "{}", attempted.content);
    }
}
