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
//!
//! A host whose certificate a private authority signed needs that authority's
//! root. A call may add one with `extra_root`, but only by naming an entry of
//! the policy's `network_roots` exactly; the file is read by the harness, must
//! lie outside the workspace (the model can write there), and is trusted for
//! that call alone. It adds to the system roots and replaces none.

use std::io::Read;
use std::path::Path;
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
    let roots = match extra_roots(context, arguments) {
        Ok(roots) => roots,
        Err(refusal) => return ToolOutput::error(redact(&refusal)),
    };
    match fetch(context, start, &method, timeout, max_bytes, max_redirects, roots) {
        Ok(output) => output,
        Err(problem) => ToolOutput::error(redact(&problem)),
    }
}

/// The most bytes read from a root certificate file.
const MAX_ROOT_BYTES: u64 = 256 * 1024;

/// The certificates of the `extra_root` the call names, or none when it names
/// none. The name must be an entry of the policy's `network_roots`.
fn extra_roots(
    context: &ToolContext,
    arguments: &Value,
) -> Result<Vec<reqwest::Certificate>, String> {
    let Some(value) = arguments.get("extra_root") else {
        return Ok(Vec::new());
    };
    let Some(name) = value.as_str() else {
        return Err("http_request: extra_root must be text".into());
    };
    if !context.policy.allows_root(name) {
        return Err(format!(
            "network access denied: root {name} is not in the policy's network_roots ([policy] network_roots in .beast/config.toml)"
        ));
    }
    let path = Path::new(name);
    let fail = |what: &str| format!("http_request: root {name}: {what}");
    if !path.is_absolute() {
        return Err(fail("a network_roots entry must be an absolute path"));
    }
    let real = path.canonicalize().map_err(|error| fail(&error.to_string()))?;
    let workspace = &context.policy.workspace;
    if real.starts_with(workspace.canonicalize().as_ref().unwrap_or(workspace)) {
        return Err(fail("a file inside the workspace is refused: the model can write there"));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&real)
        .and_then(|file| file.take(MAX_ROOT_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|error| fail(&error.to_string()))?;
    if bytes.len() as u64 > MAX_ROOT_BYTES {
        return Err(fail("the file is larger than 256 KiB"));
    }
    let roots = reqwest::Certificate::from_pem_bundle(&bytes)
        .map_err(|error| fail(&format!("not a PEM certificate: {error}")))?;
    if roots.is_empty() {
        return Err(fail("the file holds no certificate"));
    }
    Ok(roots)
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
    roots: Vec<reqwest::Certificate>,
) -> Result<ToolOutput, String> {
    // No proxy (the environment is not read), no redirect (each hop is checked
    // here), no cookie store (the feature is off), no credential.
    let client = Client::builder()
        .no_proxy()
        .redirect(RedirectPolicy::none())
        .connect_timeout(CONNECT_TIMEOUT.min(timeout))
        .user_agent("beast-http-fetch/1")
        .tls_certs_merge(roots)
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
        format!("http_request: connect failed: {}", with_causes(error))
    } else {
        format!("http_request: request failed: {}", with_causes(error))
    }
}

/// `error` and the errors under it, so a TLS failure names the certificate
/// problem and not only "error sending request".
fn with_causes(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    text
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
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use beast_kernel::{Capability, Policy};
    use serde_json::json;

    use crate::{execute_tool, ShellLimits, ToolContext};

    /// What a test server answers one request with.
    type Handler = Box<dyn Fn(&str, &mut dyn Write) + Send + Sync>;

    /// A server on 127.0.0.1 with a free port. Each connection is handled on
    /// its own thread with the request line (`GET /path HTTP/1.1`).
    struct Server {
        port: u16,
        requests: Arc<AtomicUsize>,
    }

    fn serve(handler: Handler) -> Server {
        serve_with(handler, None)
    }

    /// Like `serve`, over TLS when `tls` is given. A client that refuses the
    /// certificate ends the handshake, so that connection is not counted.
    fn serve_with(handler: Handler, tls: Option<Arc<rustls::ServerConfig>>) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&requests);
        let handler = Arc::new(handler);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (handler, counted) = (Arc::clone(&handler), Arc::clone(&counted));
                let tls = tls.clone();
                std::thread::spawn(move || {
                    let mut stream: Box<dyn ReadWrite> = match tls {
                        Some(config) => {
                            let conn = rustls::ServerConnection::new(config).unwrap();
                            Box::new(rustls::StreamOwned::new(conn, stream))
                        }
                        None => Box::new(stream),
                    };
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

    trait ReadWrite: Read + Write + Send {}
    impl<T: Read + Write + Send> ReadWrite for T {}

    fn reply(stream: &mut dyn Write, status: &str, headers: &[&str], body: &str) {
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
            sandbox: Default::default(),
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

    /// A TLS config whose self-signed certificate is valid for `names`, and
    /// that certificate as PEM.
    fn self_signed(names: &[&str]) -> (Arc<rustls::ServerConfig>, String) {
        let made = rcgen::generate_simple_self_signed(
            names.iter().map(ToString::to_string).collect::<Vec<_>>(),
        )
        .unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key.into())
            .unwrap();
        (Arc::new(config), made.cert.pem())
    }

    fn secure_ok() -> Handler {
        Box::new(|_, stream| reply(stream, "200 OK", &["Content-Type: text/plain"], "over tls"))
    }

    #[test]
    fn https_needs_a_trusted_certificate_for_the_name_and_keeps_the_host_checks() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), &["127.0.0.1"]);
        let (trusted_config, trusted_pem) = self_signed(&["127.0.0.1"]);
        let (other_config, other_pem) = self_signed(&["not-this-host.invalid"]);
        let (unknown_config, _) = self_signed(&["127.0.0.1"]);
        let trusted = serve_with(secure_ok(), Some(trusted_config));
        let wrong_name = serve_with(secure_ok(), Some(other_config));
        let unknown = serve_with(secure_ok(), Some(unknown_config));
        let (redirect_config, redirect_pem) = self_signed(&["127.0.0.1", "localhost"]);
        let redirecting = serve_with(redirects(), Some(redirect_config));

        // The client reads its trust roots from SSL_CERT_FILE when it is set. It is
        // process-wide, so every https check lives in this one test. The file holds
        // the certificates of three servers, never the one `unknown` presents.
        let bundle = root.path().join("roots.pem");
        std::fs::write(&bundle, format!("{trusted_pem}{other_pem}{redirect_pem}")).unwrap();
        std::env::set_var("SSL_CERT_FILE", &bundle);
        std::env::remove_var("SSL_CERT_DIR");

        let url = |server: &Server| json!({"url": format!("https://127.0.0.1:{}/", server.port)});
        let fetched = fetch(&ctx, url(&trusted));
        assert!(!fetched.is_error, "{}", fetched.content);
        assert!(fetched.content.contains("status: 200 OK"), "{}", fetched.content);
        assert!(fetched.content.ends_with("over tls"), "{}", fetched.content);
        assert_eq!(trusted.requests.load(Ordering::SeqCst), 1);

        // A certificate no root vouches for is reported, and no request is sent.
        let refused = fetch(&ctx, url(&unknown));
        assert!(refused.is_error && refused.exit_code == Some(1), "{}", refused.content);
        assert!(
            refused.content.to_lowercase().contains("certificate"),
            "the failure must say it is the certificate: {}",
            refused.content
        );
        assert!(!refused.content.contains("over tls"), "{}", refused.content);
        assert_eq!(unknown.requests.load(Ordering::SeqCst), 0, "a request was sent anyway");

        // A trusted certificate for another name is refused too.
        let mismatch = fetch(&ctx, url(&wrong_name));
        assert!(mismatch.is_error, "{}", mismatch.content);
        assert!(mismatch.content.to_lowercase().contains("certificate"), "{}", mismatch.content);
        assert_eq!(wrong_name.requests.load(Ordering::SeqCst), 0);

        host_checks_hold_over_tls(root.path(), &redirecting);
        std::env::remove_var("SSL_CERT_FILE");
    }

    /// A server that redirects `/other` to `localhost` over https and `/plain` to http.
    fn redirects() -> Handler {
        Box::new(|head, stream| {
            let port = head.to_lowercase();
            let port = port
                .split("host: 127.0.0.1:")
                .nth(1)
                .and_then(|rest| rest.split("\r\n").next())
                .unwrap_or("0")
                .to_string();
            if head.starts_with("GET /plain ") {
                reply(stream, "302 Found", &[&format!("Location: http://127.0.0.1:{port}/")], "");
            } else if head.starts_with("GET /other ") {
                reply(
                    stream,
                    "302 Found",
                    &[&format!("Location: https://localhost:{port}/final")],
                    "",
                );
            } else {
                reply(stream, "200 OK", &[], "final");
            }
        })
    }

    /// The host list still decides over https, on the first hop and on each redirect.
    fn host_checks_hold_over_tls(root: &std::path::Path, server: &Server) {
        let base = format!("https://127.0.0.1:{}", server.port);

        // An unlisted https host is refused before any connection.
        let refused = fetch(&context(root, &[]), json!({"url": format!("{base}/")}));
        assert!(refused.is_error && refused.content.contains("denied"), "{}", refused.content);
        assert_eq!(server.requests.load(Ordering::SeqCst), 0);

        // A listed host is fetched; a redirect to a host that is not listed is not followed.
        let ctx = context(root, &["127.0.0.1"]);
        let before = server.requests.load(Ordering::SeqCst);
        let blocked = fetch(&ctx, json!({"url": format!("{base}/other")}));
        assert!(blocked.is_error, "{}", blocked.content);
        assert!(
            blocked.content.contains("localhost") && blocked.content.contains("denied"),
            "{}",
            blocked.content
        );
        assert_eq!(server.requests.load(Ordering::SeqCst), before + 1, "the target was contacted");

        // Listing the name allows that hop, still over TLS.
        let both = context(root, &["127.0.0.1", "localhost"]);
        let followed = fetch(&both, json!({"url": format!("{base}/other")}));
        assert!(!followed.is_error, "{}", followed.content);
        assert!(followed.content.ends_with("final"), "{}", followed.content);

        // A redirect from https down to http is refused, even to a listed host.
        let downgrade = fetch(&ctx, json!({"url": format!("{base}/plain")}));
        assert!(downgrade.is_error, "{}", downgrade.content);
        assert!(downgrade.content.contains("https to http"), "{}", downgrade.content);
    }

    /// A TLS server config and the PEM of its self-signed certificate, valid
    /// for `names` between `from` and `to` (year, month, day). Because it is
    /// its own authority, trusting that PEM as a root makes only the dates and
    /// the names matter.
    fn dated_certificate(
        names: &[&str],
        from: (i32, u8, u8),
        to: (i32, u8, u8),
    ) -> (Arc<rustls::ServerConfig>, String) {
        let mut params = rcgen::CertificateParams::new(
            names.iter().map(ToString::to_string).collect::<Vec<_>>(),
        )
        .unwrap();
        params.not_before = rcgen::date_time_ymd(from.0, from.1, from.2);
        params.not_after = rcgen::date_time_ymd(to.0, to.1, to.2);
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key.into())
            .unwrap();
        (Arc::new(config), cert.pem())
    }

    /// A context whose policy lists `roots` and a workspace that is not where
    /// they are kept.
    fn context_with_roots(workspace: &std::path::Path, roots: &[&std::path::Path]) -> ToolContext {
        let mut ctx = context(workspace, &["127.0.0.1"]);
        ctx.policy.network_roots = roots.iter().map(|path| path.display().to_string()).collect();
        ctx
    }

    fn with_root(server: &Server, root: &std::path::Path) -> serde_json::Value {
        json!({"url": format!("https://127.0.0.1:{}/", server.port), "extra_root": root.display().to_string()})
    }

    #[test]
    fn an_expired_certificate_is_refused_even_when_its_root_is_trusted() {
        let workspace = tempfile::tempdir().unwrap();
        let certs = tempfile::tempdir().unwrap();
        let (valid_config, valid_pem) =
            dated_certificate(&["127.0.0.1"], (2020, 1, 1), (2999, 1, 1));
        let (expired_config, expired_pem) =
            dated_certificate(&["127.0.0.1"], (2020, 1, 1), (2021, 1, 1));
        let valid_root = certs.path().join("valid.pem");
        let expired_root = certs.path().join("expired.pem");
        std::fs::write(&valid_root, valid_pem).unwrap();
        std::fs::write(&expired_root, expired_pem).unwrap();
        let valid = serve_with(secure_ok(), Some(valid_config));
        let expired = serve_with(secure_ok(), Some(expired_config));
        let ctx = context_with_roots(workspace.path(), &[&valid_root, &expired_root]);

        // The same kind of certificate, trusted the same way, differs only in its dates.
        let fetched = fetch(&ctx, with_root(&valid, &valid_root));
        assert!(!fetched.is_error, "{}", fetched.content);
        assert!(fetched.content.ends_with("over tls"), "{}", fetched.content);

        let refused = fetch(&ctx, with_root(&expired, &expired_root));
        assert!(refused.is_error && refused.exit_code == Some(1), "{}", refused.content);
        assert!(refused.content.to_lowercase().contains("expired"), "{}", refused.content);
        assert!(!refused.content.contains("over tls"), "{}", refused.content);
        assert_eq!(expired.requests.load(Ordering::SeqCst), 0, "a request was sent anyway");
    }

    #[test]
    fn a_certificate_for_another_name_is_refused_even_when_its_root_is_trusted() {
        let workspace = tempfile::tempdir().unwrap();
        let certs = tempfile::tempdir().unwrap();
        let (config, pem) =
            dated_certificate(&["not-this-host.invalid"], (2020, 1, 1), (2999, 1, 1));
        let root = certs.path().join("other-name.pem");
        std::fs::write(&root, pem).unwrap();
        let server = serve_with(secure_ok(), Some(config));
        let ctx = context_with_roots(workspace.path(), &[&root]);
        let refused = fetch(&ctx, with_root(&server, &root));
        assert!(refused.is_error, "{}", refused.content);
        let said = refused.content.to_lowercase();
        assert!(said.contains("certificate") && said.contains("name"), "{}", refused.content);
        assert_eq!(server.requests.load(Ordering::SeqCst), 0, "a request was sent anyway");
    }

    #[test]
    fn an_extra_root_is_trusted_only_when_the_policy_lists_it_and_only_for_that_call() {
        let workspace = tempfile::tempdir().unwrap();
        let certs = tempfile::tempdir().unwrap();
        let (config, pem) = dated_certificate(&["127.0.0.1"], (2020, 1, 1), (2999, 1, 1));
        let root = certs.path().join("internal-ca.pem");
        std::fs::write(&root, &pem).unwrap();
        let server = serve_with(secure_ok(), Some(config));
        let url = json!({"url": format!("https://127.0.0.1:{}/", server.port)});
        let ctx = context_with_roots(workspace.path(), &[&root]);

        // Without the option the private authority is unknown.
        let unknown = fetch(&ctx, url.clone());
        assert!(unknown.is_error, "{}", unknown.content);
        assert!(unknown.content.to_lowercase().contains("certificate"), "{}", unknown.content);
        assert_eq!(server.requests.load(Ordering::SeqCst), 0);
        // With it, the listed root vouches for the server.
        let fetched = fetch(&ctx, with_root(&server, &root));
        assert!(!fetched.is_error, "{}", fetched.content);
        assert_eq!(server.requests.load(Ordering::SeqCst), 1);
        // The next call without the option is as before: the trust did not stay.
        let again = fetch(&ctx, url);
        assert!(again.is_error, "{}", again.content);
        assert_eq!(server.requests.load(Ordering::SeqCst), 1);

        // A policy that lists nothing refuses the name, whatever the file holds.
        let none = context_with_roots(workspace.path(), &[]);
        let denied = fetch(&none, with_root(&server, &root));
        assert!(denied.is_error && denied.content.contains("denied"), "{}", denied.content);
        assert!(denied.content.contains("network_roots"), "{}", denied.content);
        // A file that exists but is not listed is refused the same way, and so is
        // a spelling of the listed path that is not the entry itself.
        let other = certs.path().join("other.pem");
        std::fs::write(&other, &pem).unwrap();
        let unlisted = fetch(&ctx, with_root(&server, &other));
        assert!(unlisted.is_error && unlisted.content.contains("denied"), "{}", unlisted.content);
        let spelled = certs.path().join(".").join("internal-ca.pem");
        let spelled = fetch(&ctx, with_root(&server, &spelled));
        assert!(spelled.is_error && spelled.content.contains("denied"), "{}", spelled.content);
        let not_text = fetch(
            &ctx,
            json!({"url": format!("https://127.0.0.1:{}/", server.port), "extra_root": 7}),
        );
        assert!(
            not_text.is_error && not_text.content.contains("extra_root must be"),
            "{}",
            not_text.content
        );
        assert_eq!(server.requests.load(Ordering::SeqCst), 1, "a refused call reached the server");
    }

    #[test]
    fn a_listed_root_that_the_model_could_write_or_that_is_not_a_certificate_is_refused() {
        let workspace = tempfile::tempdir().unwrap();
        let certs = tempfile::tempdir().unwrap();
        let (config, pem) = dated_certificate(&["127.0.0.1"], (2020, 1, 1), (2999, 1, 1));
        let server = serve_with(secure_ok(), Some(config));

        // Inside the workspace the model could have written the file itself.
        let inside = workspace.path().join("ca.pem");
        std::fs::write(&inside, &pem).unwrap();
        let ctx = context_with_roots(workspace.path(), &[&inside]);
        let refused = fetch(&ctx, with_root(&server, &inside));
        assert!(refused.is_error && refused.content.contains("inside the workspace"));
        // Reached through a symlink from outside, it is still inside.
        #[cfg(unix)]
        {
            let link = certs.path().join("link.pem");
            std::os::unix::fs::symlink(&inside, &link).unwrap();
            let ctx = context_with_roots(workspace.path(), &[&link]);
            let refused = fetch(&ctx, with_root(&server, &link));
            assert!(refused.is_error && refused.content.contains("inside the workspace"));
        }

        let text = certs.path().join("notes.pem");
        std::fs::write(&text, "this is not a certificate").unwrap();
        let empty = certs.path().join("empty.pem");
        std::fs::write(&empty, "").unwrap();
        let missing = certs.path().join("missing.pem");
        for (path, expect) in
            [(&text, "no certificate"), (&empty, "no certificate"), (&missing, "No such file")]
        {
            let ctx = context_with_roots(workspace.path(), &[path]);
            let refused = fetch(&ctx, with_root(&server, path));
            assert!(refused.is_error && refused.content.contains(expect), "{}", refused.content);
        }
        let relative = context_with_roots(workspace.path(), &[std::path::Path::new("ca.pem")]);
        let refused =
            fetch(&relative, json!({"url": "https://127.0.0.1:1/", "extra_root": "ca.pem"}));
        assert!(
            refused.is_error && refused.content.contains("absolute path"),
            "{}",
            refused.content
        );
        assert_eq!(server.requests.load(Ordering::SeqCst), 0);
    }
}
