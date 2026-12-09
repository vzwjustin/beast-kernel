//! A Debug Adapter Protocol client over a child process's stdio.
//!
//! The adapter is a program that speaks DAP on stdin and stdout, such as
//! `gdb -i dap`. Messages are JSON objects, each preceded by a
//! `Content-Length: N` header and a blank line. A reader thread cuts the
//! adapter's output into messages; every wait on it has a deadline, so a
//! silent or hung adapter ends a call with [`DapError::Timeout`] instead of
//! blocking the run. Dropping the client kills the adapter and its group.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::process::{Child, ChildStdin};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// The longest message body accepted. A larger `Content-Length` is a framing
/// error: the stream cannot be resynchronised, so the connection is closed.
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
/// The longest header part accepted before a blank line must have appeared.
const MAX_HEADER_BYTES: usize = 4096;
/// How much of the adapter's stderr is kept for error messages.
const STDERR_KEPT: usize = 4096;

/// Cuts a byte stream into DAP messages. Bytes may arrive in any pieces: half
/// a header, half a body, or several messages at once.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
    poisoned: bool,
}

impl FrameDecoder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// True after a framing error that cannot be recovered from.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Add `bytes` and return every message that is now complete, in order.
    /// A body that is not JSON is reported as an `Err` and skipped; the
    /// messages after it are still returned.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Result<Value, String>> {
        let mut messages = Vec::new();
        if self.poisoned {
            return messages;
        }
        self.buffer.extend_from_slice(bytes);
        loop {
            let Some(split) = find_blank_line(&self.buffer) else {
                if self.buffer.len() > MAX_HEADER_BYTES {
                    self.fail(&mut messages, "header part too long");
                }
                break;
            };
            let header = String::from_utf8_lossy(&self.buffer[..split]).to_string();
            let Some(length) = content_length(&header) else {
                self.fail(&mut messages, "header has no valid Content-Length");
                break;
            };
            if length > MAX_BODY_BYTES {
                self.fail(&mut messages, "Content-Length is larger than the limit");
                break;
            }
            let start = split + 4;
            if self.buffer.len() < start + length {
                break;
            }
            let body: Vec<u8> = self.buffer[start..start + length].to_vec();
            self.buffer.drain(..start + length);
            messages.push(
                serde_json::from_slice::<Value>(&body)
                    .map_err(|error| format!("message body is not JSON: {error}")),
            );
        }
        messages
    }

    fn fail(&mut self, messages: &mut Vec<Result<Value, String>>, why: &str) {
        self.poisoned = true;
        self.buffer.clear();
        messages.push(Err(format!("framing error: {why}")));
    }
}

fn find_blank_line(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn content_length(header: &str) -> Option<usize> {
    header.split("\r\n").find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim().eq_ignore_ascii_case("content-length").then(|| value.trim().parse().ok())?
    })
}

/// One message as bytes on the wire.
#[must_use]
pub fn encode_message(message: &Value) -> Vec<u8> {
    let body = message.to_string();
    let mut framed = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    framed.extend_from_slice(body.as_bytes());
    framed
}

/// An event the adapter sent.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub name: String,
    pub body: Value,
}

/// Why a call to the adapter did not return a body.
#[derive(Debug)]
pub enum DapError {
    /// No answer before the deadline.
    Timeout(String),
    /// The adapter closed its output or exited. Holds the tail of its stderr.
    Closed(String),
    /// The adapter answered `success: false`.
    Failed { command: String, message: String },
    /// The adapter sent bytes that are not DAP.
    Protocol(String),
    /// Writing to the adapter failed.
    Io(String),
}

impl std::fmt::Display for DapError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout(what) => write!(formatter, "timed out waiting for {what}"),
            Self::Closed(tail) if tail.is_empty() => {
                write!(formatter, "the debug adapter exited")
            }
            Self::Closed(tail) => write!(formatter, "the debug adapter exited: {tail}"),
            Self::Failed { command, message } => {
                write!(formatter, "{command} failed: {message}")
            }
            Self::Protocol(what) => write!(formatter, "protocol error: {what}"),
            Self::Io(what) => write!(formatter, "could not write to the debug adapter: {what}"),
        }
    }
}

enum Item {
    Message(Value),
    Malformed(String),
    Closed,
}

fn read_loop(mut stream: impl Read, sender: &Sender<Item>) {
    let mut decoder = FrameDecoder::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                for message in decoder.push(&chunk[..count]) {
                    let item = match message {
                        Ok(value) => Item::Message(value),
                        Err(problem) => Item::Malformed(problem),
                    };
                    if sender.send(item).is_err() {
                        return;
                    }
                }
                if decoder.is_poisoned() {
                    break;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let _ = sender.send(Item::Closed);
}

/// A connection to one adapter process.
pub struct DapClient {
    child: Child,
    stdin: Option<ChildStdin>,
    incoming: Receiver<Item>,
    next_seq: i64,
    events: VecDeque<Event>,
    /// Requests sent with [`send`](DapClient::send) whose response has not been taken.
    outstanding: BTreeSet<i64>,
    /// Responses that arrived while another response was awaited.
    answers: BTreeMap<i64, Value>,
    stderr: Arc<Mutex<Vec<u8>>>,
    closed: bool,
}

impl DapClient {
    /// Take over `child`, whose stdin, stdout, and stderr must be piped.
    ///
    /// # Errors
    /// A pipe is missing. The child is killed.
    pub fn from_child(mut child: Child) -> Result<Self, DapError> {
        let (Some(stdin), Some(stdout), Some(mut stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(DapError::Io("the adapter's stdio is not piped".into()));
        };
        let (sender, incoming) = mpsc::channel();
        std::thread::spawn(move || read_loop(stdout, &sender));
        let kept = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&kept);
        std::thread::spawn(move || {
            let mut chunk = [0u8; 1024];
            while let Ok(count) = stderr.read(&mut chunk) {
                if count == 0 {
                    break;
                }
                let mut held = sink.lock().unwrap_or_else(PoisonError::into_inner);
                let room = STDERR_KEPT.saturating_sub(held.len());
                held.extend_from_slice(&chunk[..count.min(room)]);
            }
        });
        Ok(Self {
            child,
            stdin: Some(stdin),
            incoming,
            next_seq: 0,
            events: VecDeque::new(),
            outstanding: BTreeSet::new(),
            answers: BTreeMap::new(),
            stderr: kept,
            closed: false,
        })
    }

    /// The first bytes the adapter wrote to stderr, for an error message.
    #[must_use]
    pub fn stderr_tail(&self) -> String {
        let held = self.stderr.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&held).trim().to_string()
    }

    /// The adapter's stderr after it exited. The reader may still be draining
    /// the pipe, so this waits a little for the first bytes.
    fn last_words(&self) -> String {
        for _ in 0..25 {
            let tail = self.stderr_tail();
            if !tail.is_empty() {
                return tail;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        String::new()
    }

    /// Send `command` and wait for its response. Events that arrive first are
    /// kept for [`next_event`](Self::next_event). Returns the response body,
    /// `Null` when it has none.
    ///
    /// # Errors
    /// [`DapError::Failed`] when the adapter refused the request, and the
    /// timeout, closed, protocol, and write errors.
    pub fn request(
        &mut self,
        command: &str,
        arguments: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, DapError> {
        let seq = self.send(command, arguments)?;
        self.await_response(seq, command, timeout)
    }

    /// Send `command` without waiting. Some adapters answer a request only
    /// after a later one (gdb 16 and later answers `launch` once
    /// `configurationDone` arrives), so the caller takes the response with
    /// [`await_response`](Self::await_response).
    ///
    /// # Errors
    /// The write errors.
    pub fn send(&mut self, command: &str, arguments: Option<Value>) -> Result<i64, DapError> {
        self.next_seq += 1;
        let seq = self.next_seq;
        let mut message = json!({"seq": seq, "type": "request", "command": command});
        if let Some(arguments) = arguments {
            message["arguments"] = arguments;
        }
        self.write(&message)?;
        self.outstanding.insert(seq);
        Ok(seq)
    }

    /// The response to request `seq`, sent as `command`. Responses to other
    /// outstanding requests that arrive first are kept for their own call.
    ///
    /// # Errors
    /// [`DapError::Failed`] when the adapter refused the request, and the
    /// timeout, closed, and protocol errors.
    pub fn await_response(
        &mut self,
        seq: i64,
        command: &str,
        timeout: Duration,
    ) -> Result<Value, DapError> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(message) = self.answers.remove(&seq) {
                self.outstanding.remove(&seq);
                return answer(command, &message);
            }
            let message = self.receive(deadline, &format!("the {command} response"))?;
            match message.get("type").and_then(Value::as_str) {
                Some("response") => {
                    let to = message.get("request_seq").and_then(Value::as_i64);
                    if to == Some(seq) {
                        self.outstanding.remove(&seq);
                        return answer(command, &message);
                    }
                    if let Some(other) = to.filter(|other| self.outstanding.contains(other)) {
                        self.answers.insert(other, message);
                    }
                }
                Some("event") => self.events.push_back(event_of(&message)),
                // A request from the adapter, which this client does not serve.
                _ => {}
            }
        }
    }

    /// The next event, oldest first.
    ///
    /// # Errors
    /// The timeout, closed, and protocol errors.
    pub fn next_event(&mut self, timeout: Duration) -> Result<Event, DapError> {
        if let Some(event) = self.events.pop_front() {
            return Ok(event);
        }
        let deadline = Instant::now() + timeout;
        loop {
            let message = self.receive(deadline, "an event")?;
            if message.get("type").and_then(Value::as_str) == Some("event") {
                return Ok(event_of(&message));
            }
        }
    }

    /// Every event that has already arrived, without waiting.
    pub fn take_events(&mut self) -> Vec<Event> {
        while let Ok(item) = self.incoming.try_recv() {
            if let Item::Message(message) = item {
                if message.get("type").and_then(Value::as_str) == Some("event") {
                    self.events.push_back(event_of(&message));
                }
            }
        }
        self.events.drain(..).collect()
    }

    fn write(&mut self, message: &Value) -> Result<(), DapError> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(DapError::Io("the connection is closed".into()));
        };
        match stdin.write_all(&encode_message(message)).and_then(|()| stdin.flush()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
                // The adapter is gone. Its last words say why.
                self.closed = true;
                Err(DapError::Closed(self.last_words()))
            }
            Err(error) => Err(DapError::Io(error.to_string())),
        }
    }

    fn receive(&mut self, deadline: Instant, what: &str) -> Result<Value, DapError> {
        if self.closed {
            return Err(DapError::Closed(self.stderr_tail()));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        match self.incoming.recv_timeout(remaining) {
            Ok(Item::Message(message)) => Ok(message),
            Ok(Item::Malformed(problem)) => Err(DapError::Protocol(problem)),
            Ok(Item::Closed) | Err(RecvTimeoutError::Disconnected) => {
                self.closed = true;
                Err(DapError::Closed(self.last_words()))
            }
            Err(RecvTimeoutError::Timeout) => Err(DapError::Timeout(what.to_string())),
        }
    }
}

fn answer(command: &str, message: &Value) -> Result<Value, DapError> {
    if message.get("success").and_then(Value::as_bool) == Some(true) {
        Ok(message.get("body").cloned().unwrap_or(Value::Null))
    } else {
        Err(DapError::Failed {
            command: command.to_string(),
            message: message
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("no reason given")
                .to_string(),
        })
    }
}

fn event_of(message: &Value) -> Event {
    Event {
        name: message.get("event").and_then(Value::as_str).unwrap_or("").to_string(),
        body: message.get("body").cloned().unwrap_or(Value::Null),
    }
}

impl Drop for DapClient {
    fn drop(&mut self) {
        self.stdin = None;
        crate::kill_tree(self.child.id());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::{encode_message, DapClient, DapError, FrameDecoder};
    use serde_json::{json, Value};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    fn frame(value: &Value) -> Vec<u8> {
        encode_message(value)
    }

    #[test]
    fn a_message_split_across_reads_is_returned_once_whole() {
        let wire = frame(&json!({"type": "event", "event": "stopped"}));
        let mut decoder = FrameDecoder::new();
        // Split inside the header, then inside the body.
        for cut in [5, 18, wire.len() - 3] {
            let mut decoder = FrameDecoder::new();
            assert!(decoder.push(&wire[..cut]).is_empty(), "cut at {cut}");
            let rest = decoder.push(&wire[cut..]);
            assert_eq!(rest.len(), 1, "cut at {cut}");
            assert_eq!(rest[0].as_ref().unwrap()["event"], "stopped");
        }
        // One byte at a time.
        let mut seen = Vec::new();
        for byte in &wire {
            seen.extend(decoder.push(std::slice::from_ref(byte)));
        }
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn two_messages_in_one_read_come_out_in_order() {
        let mut wire = frame(&json!({"type": "event", "event": "first"}));
        wire.extend(frame(&json!({"type": "response", "request_seq": 3})));
        let mut decoder = FrameDecoder::new();
        let out = decoder.push(&wire);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].as_ref().unwrap()["event"], "first");
        assert_eq!(out[1].as_ref().unwrap()["request_seq"], 3);
    }

    #[test]
    fn a_body_that_is_not_json_is_skipped_and_the_next_message_survives() {
        let mut wire = b"Content-Length: 5\r\n\r\nnope!".to_vec();
        wire.extend(frame(&json!({"type": "event", "event": "ok"})));
        let out = FrameDecoder::new().push(&wire);
        assert_eq!(out.len(), 2);
        assert!(out[0].is_err());
        assert_eq!(out[1].as_ref().unwrap()["event"], "ok");
    }

    #[test]
    fn the_header_name_is_case_insensitive_and_other_headers_are_ignored() {
        let body = br#"{"type":"event","event":"x"}"#;
        let mut wire =
            format!("content-length: {}\r\nContent-Type: application/json\r\n\r\n", body.len())
                .into_bytes();
        wire.extend_from_slice(body);
        let out = FrameDecoder::new().push(&wire);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].as_ref().unwrap()["event"], "x");
    }

    #[test]
    fn a_missing_or_absurd_length_poisons_the_stream() {
        let mut decoder = FrameDecoder::new();
        let out = decoder.push(b"Garbage: 1\r\n\r\n{}");
        assert!(out[0].as_ref().unwrap_err().contains("Content-Length"));
        assert!(decoder.is_poisoned());
        assert!(decoder.push(&frame(&json!({"type": "event"}))).is_empty());

        let mut huge = FrameDecoder::new();
        let out = huge.push(b"Content-Length: 99999999999\r\n\r\n");
        assert!(out[0].is_err());
        assert!(huge.is_poisoned());
    }

    /// An adapter that has already written `wire` and then waits.
    fn replaying(wire: &[u8]) -> DapClient {
        let mut script = String::from("printf '");
        for byte in wire {
            script.push_str(&format!("\\{byte:03o}"));
        }
        script.push_str("'; sleep 30");
        let child = Command::new("sh")
            .arg("-c")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        DapClient::from_child(child).unwrap()
    }

    #[test]
    fn an_event_before_the_response_is_kept_and_the_response_is_matched_by_sequence() {
        let mut wire =
            frame(&json!({"type": "event", "event": "output", "body": {"output": "hi"}}));
        // A response to some other request is skipped.
        wire.extend(frame(&json!({"type": "response", "request_seq": 99, "success": true})));
        wire.extend(frame(&json!({
            "type": "response", "request_seq": 1, "success": true,
            "command": "threads", "body": {"threads": [{"id": 1}]}
        })));
        let mut client = replaying(&wire);
        let body = client.request("threads", None, Duration::from_secs(5)).unwrap();
        assert_eq!(body["threads"][0]["id"], 1);
        let event = client.next_event(Duration::from_secs(1)).unwrap();
        assert_eq!(event.name, "output");
        assert_eq!(event.body["output"], "hi");
    }

    #[test]
    fn a_response_that_arrives_ahead_of_its_turn_is_kept_for_its_own_await() {
        // gdb 16 and later answer `configurationDone` (seq 2) first and the
        // deferred `launch` (seq 1) after it.
        let mut wire = frame(&json!({"type": "response", "request_seq": 2, "success": true}));
        wire.extend(frame(&json!({
            "type": "response", "request_seq": 1, "success": true, "body": {"ok": true}
        })));
        let mut client = replaying(&wire);
        let launched = client.send("launch", None).unwrap();
        let configured = client.send("configurationDone", None).unwrap();
        assert_eq!((launched, configured), (1, 2));
        client.await_response(launched, "launch", Duration::from_secs(5)).unwrap();
        // The answer to the second request was set aside while the first was
        // awaited, so this does not wait for the wire.
        let started = std::time::Instant::now();
        client.await_response(configured, "configurationDone", Duration::from_secs(5)).unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_refused_request_carries_the_adapters_message() {
        let wire = frame(&json!({
            "type": "response", "request_seq": 1, "success": false, "message": "notStopped"
        }));
        let mut client = replaying(&wire);
        let error = client.request("next", None, Duration::from_secs(5)).unwrap_err();
        assert!(
            matches!(&error, DapError::Failed { message, .. } if message == "notStopped"),
            "{error}"
        );
    }

    #[test]
    fn a_silent_adapter_ends_the_wait_at_the_deadline() {
        let mut client = replaying(b"");
        let started = std::time::Instant::now();
        let error = client.request("threads", None, Duration::from_millis(300)).unwrap_err();
        assert!(matches!(error, DapError::Timeout(_)), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
        let error = client.next_event(Duration::from_millis(100)).unwrap_err();
        assert!(matches!(error, DapError::Timeout(_)), "{error}");
    }

    #[test]
    fn an_adapter_that_exits_reports_closed_with_its_stderr() {
        let child = Command::new("sh")
            .arg("-c")
            .arg("echo gdb: not found >&2")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut client = DapClient::from_child(child).unwrap();
        let error = client.request("initialize", None, Duration::from_secs(5)).unwrap_err();
        assert!(matches!(&error, DapError::Closed(tail) if tail.contains("not found")), "{error}");
    }

    #[test]
    fn dropping_the_client_kills_the_adapter() {
        let child = Command::new("sh")
            .arg("-c")
            .arg("sleep 60")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let client = DapClient::from_child(child).unwrap();
        drop(client);
        // The child was reaped by the drop, so its pid no longer names a process
        // of ours.
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    }
}
