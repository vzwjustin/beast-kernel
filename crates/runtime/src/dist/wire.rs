//! The connection: a shared-secret handshake, then authenticated frames.
//!
//! There is no TLS. Nothing sent is encrypted, so everything a job carries
//! (source files, the task, the result) is visible to anyone who can watch the
//! connection. What the secret buys is that a peer without it cannot start a
//! job or read a result, and that a frame changed or replayed in flight is
//! refused. Use it on loopback or a network you trust.
//!
//! The handshake is a challenge and response, so the secret itself never
//! crosses the connection:
//!
//! 1. the server sends `BDW1` and a random 32-byte nonce `ns`;
//! 2. the client sends its own nonce `nc` and `HMAC(secret, "client" ns nc)`;
//! 3. the server checks that and answers `HMAC(secret, "server" ns nc)`, which
//!    the client checks, so the client also knows it spoke to a holder of the
//!    secret.
//!
//! The server reads exactly 64 bytes before it knows the client holds the
//! secret, so a stranger cannot make it allocate. After that every frame is
//! `length (4 bytes) | payload | HMAC(session key, direction seq length payload)`
//! with a per-direction counter, so frames cannot be reordered, repeated or
//! moved to another connection.

use std::io::{Read, Write};
use std::path::Path;

use beast_kernel::{BeastError, Result};
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 4] = b"BDW1";
const NONCE_BYTES: usize = 32;
const MAC_BYTES: usize = 32;

/// The shortest secret accepted. A short one is brute-forced offline from a
/// recorded handshake.
pub const MIN_SECRET_BYTES: usize = 16;

/// The shared secret. It is never printed: `Debug` hides it, and there is no
/// `Display`.
#[derive(Clone)]
pub struct Secret(Vec<u8>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Secret(<hidden>)")
    }
}

impl Secret {
    /// # Errors
    /// When the secret is shorter than [`MIN_SECRET_BYTES`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < MIN_SECRET_BYTES {
            return Err(BeastError::Invalid(format!(
                "the shared secret must be at least {MIN_SECRET_BYTES} bytes"
            )));
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Read the secret from a file. A trailing newline is dropped. On Unix the
    /// file must not be readable by group or others.
    ///
    /// # Errors
    /// When the file cannot be read, is readable by others, or holds a secret
    /// that is too short. No error contains the file's content.
    pub fn from_file(path: &Path) -> Result<Self> {
        let meta = std::fs::metadata(path).map_err(|error| {
            BeastError::Invalid(format!("cannot read secret file {}: {error}", path.display()))
        })?;
        if !meta.is_file() {
            return Err(BeastError::Invalid(format!(
                "secret file {} is not a regular file",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(BeastError::Invalid(format!(
                    "secret file {} can be read by other users; run chmod 600 on it",
                    path.display()
                )));
            }
        }
        let mut bytes = std::fs::read(path).map_err(|error| {
            BeastError::Invalid(format!("cannot read secret file {}: {error}", path.display()))
        })?;
        while matches!(bytes.last(), Some(b'\n' | b'\r')) {
            bytes.pop();
        }
        Self::from_bytes(&bytes)
    }

    /// Read the secret from the environment variable called `name`.
    ///
    /// # Errors
    /// When the variable is unset or its value is too short.
    pub fn from_env(name: &str) -> Result<Self> {
        if name.is_empty() || name.contains(['=', '\0']) {
            return Err(BeastError::Invalid(format!(
                "{name:?} is not an environment variable name"
            )));
        }
        match std::env::var_os(name) {
            Some(value) => Self::from_bytes(value.to_string_lossy().as_bytes()).map_err(|_| {
                BeastError::Invalid(format!(
                    "environment variable {name} holds a secret shorter than {MIN_SECRET_BYTES} bytes"
                ))
            }),
            None => Err(BeastError::Invalid(format!("environment variable {name} is not set"))),
        }
    }

    /// The secret named by `--secret-file` or `--secret-env`; exactly one.
    ///
    /// # Errors
    /// When neither or both are given, or the chosen source fails.
    pub fn from_source(file: Option<&Path>, env: Option<&str>) -> Result<Self> {
        match (file, env) {
            (Some(path), None) => Self::from_file(path),
            (None, Some(name)) => Self::from_env(name),
            _ => Err(BeastError::Invalid(
                "give the shared secret with exactly one of --secret-file or --secret-env".into(),
            )),
        }
    }
}

/// HMAC-SHA256 (RFC 2104) over the concatenation of `parts`.
pub(crate) fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(Sha256::digest(key).as_slice());
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|byte| byte ^ 0x36));
    for part in parts {
        inner.update(part);
    }
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(block.map(|byte| byte ^ 0x5c));
    outer.update(inner.as_slice());
    let mut mac = [0u8; 32];
    mac.copy_from_slice(outer.finalize().as_slice());
    mac
}

/// Compare without stopping at the first difference.
fn same(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && left.iter().zip(right).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

fn nonce() -> [u8; NONCE_BYTES] {
    let mut bytes = [0u8; NONCE_BYTES];
    bytes[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    bytes
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Client,
    Server,
}

impl Role {
    fn direction(self) -> u8 {
        match self {
            Role::Client => 1,
            Role::Server => 2,
        }
    }

    fn peer(self) -> Role {
        match self {
            Role::Client => Role::Server,
            Role::Server => Role::Client,
        }
    }
}

/// An authenticated connection.
pub struct Channel<S: Read + Write> {
    stream: S,
    key: [u8; 32],
    role: Role,
    sent: u64,
    received: u64,
}

impl<S: Read + Write> Channel<S> {
    pub(crate) fn new(stream: S, key: [u8; 32], role: Role) -> Self {
        Self { stream, key, role, sent: 0, received: 0 }
    }

    #[cfg(test)]
    pub(crate) fn into_inner(self) -> S {
        self.stream
    }

    fn mac(&self, direction: Role, sequence: u64, length: u32, payload: &[u8]) -> [u8; 32] {
        hmac_sha256(
            &self.key,
            &[&[direction.direction()], &sequence.to_be_bytes(), &length.to_be_bytes(), payload],
        )
    }

    /// Send one frame.
    ///
    /// # Errors
    /// When the payload does not fit a frame or the write fails.
    pub fn send(&mut self, payload: &[u8]) -> Result<()> {
        let length = u32::try_from(payload.len())
            .map_err(|_| BeastError::Invalid("frame is larger than 4 GiB".into()))?;
        let mac = self.mac(self.role, self.sent, length, payload);
        self.sent += 1;
        self.stream.write_all(&length.to_be_bytes())?;
        self.stream.write_all(payload)?;
        self.stream.write_all(&mac)?;
        self.stream.flush()?;
        Ok(())
    }

    /// Receive one frame of at most `max` bytes.
    ///
    /// # Errors
    /// When the peer announces more than `max` bytes (nothing is allocated for
    /// it), the read fails, or the frame's MAC is wrong.
    pub fn recv(&mut self, max: usize) -> Result<Vec<u8>> {
        let mut head = [0u8; 4];
        self.stream.read_exact(&mut head)?;
        let length = u32::from_be_bytes(head);
        if length as usize > max {
            return Err(BeastError::Invalid(format!(
                "the peer announced a frame of {length} bytes; the limit here is {max}"
            )));
        }
        let mut payload = vec![0u8; length as usize];
        self.stream.read_exact(&mut payload)?;
        let mut mac = [0u8; MAC_BYTES];
        self.stream.read_exact(&mut mac)?;
        let expected = self.mac(self.role.peer(), self.received, length, &payload);
        if !same(&mac, &expected) {
            return Err(BeastError::PermissionDenied(
                "a frame failed its authentication check; the connection was altered or replayed"
                    .into(),
            ));
        }
        self.received += 1;
        Ok(payload)
    }

    pub(crate) fn stream(&self) -> &S {
        &self.stream
    }
}

fn session_key(secret: &Secret, server_nonce: &[u8], client_nonce: &[u8]) -> [u8; 32] {
    hmac_sha256(&secret.0, &[b"session", server_nonce, client_nonce])
}

/// Run the server's side of the handshake.
///
/// # Errors
/// `PermissionDenied` when the client does not hold the secret. Nothing is
/// written to such a client after the challenge.
pub fn server_handshake<S: Read + Write>(mut stream: S, secret: &Secret) -> Result<Channel<S>> {
    let server_nonce = nonce();
    stream.write_all(MAGIC)?;
    stream.write_all(&server_nonce)?;
    stream.flush()?;
    let mut client_nonce = [0u8; NONCE_BYTES];
    stream.read_exact(&mut client_nonce)?;
    let mut proof = [0u8; MAC_BYTES];
    stream.read_exact(&mut proof)?;
    let expected = hmac_sha256(&secret.0, &[b"client", &server_nonce, &client_nonce]);
    if !same(&proof, &expected) {
        return Err(BeastError::PermissionDenied(
            "the peer did not prove it holds the shared secret".into(),
        ));
    }
    stream.write_all(&hmac_sha256(&secret.0, &[b"server", &server_nonce, &client_nonce]))?;
    stream.flush()?;
    let key = session_key(secret, &server_nonce, &client_nonce);
    Ok(Channel::new(stream, key, Role::Server))
}

/// Run the client's side of the handshake.
///
/// # Errors
/// `PermissionDenied` when the server is not a BEAST worker or does not hold
/// the secret. A server that refuses the client closes the connection, which
/// shows here as an I/O error.
pub fn client_handshake<S: Read + Write>(mut stream: S, secret: &Secret) -> Result<Channel<S>> {
    let mut magic = [0u8; 4];
    stream.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(BeastError::PermissionDenied("the peer is not a BEAST worker".into()));
    }
    let mut server_nonce = [0u8; NONCE_BYTES];
    stream.read_exact(&mut server_nonce)?;
    let client_nonce = nonce();
    stream.write_all(&client_nonce)?;
    stream.write_all(&hmac_sha256(&secret.0, &[b"client", &server_nonce, &client_nonce]))?;
    stream.flush()?;
    let mut proof = [0u8; MAC_BYTES];
    stream.read_exact(&mut proof).map_err(|error| {
        BeastError::PermissionDenied(format!(
            "the worker closed the connection during the handshake (wrong secret?): {error}"
        ))
    })?;
    let expected = hmac_sha256(&secret.0, &[b"server", &server_nonce, &client_nonce]);
    if !same(&proof, &expected) {
        return Err(BeastError::PermissionDenied(
            "the worker did not prove it holds the shared secret".into(),
        ));
    }
    let key = session_key(secret, &server_nonce, &client_nonce);
    Ok(Channel::new(stream, key, Role::Client))
}

impl Channel<std::net::TcpStream> {
    /// Set how long one read may wait. `None` waits for ever.
    pub(crate) fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> Result<()> {
        self.stream().set_read_timeout(timeout)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::{TcpListener, TcpStream};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn hmac_matches_the_rfc_4231_vectors() {
        // Test case 2 and test case 6 (a key longer than the block size).
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"])),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac_sha256(
                &[0xaa; 131],
                &[b"Test Using Larger Than Block-Size Key - Hash Key First"]
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    fn secret(text: &str) -> Secret {
        Secret::from_bytes(text.as_bytes()).unwrap()
    }

    /// Both ends of a handshake over loopback.
    fn connected(
        server_secret: &Secret,
        client_secret: &Secret,
    ) -> (Result<Channel<TcpStream>>, Result<Channel<TcpStream>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_secret = server_secret.clone();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            server_handshake(stream, &server_secret)
        });
        let client = client_handshake(TcpStream::connect(addr).unwrap(), client_secret);
        (server.join().unwrap(), client)
    }

    #[test]
    fn matching_secrets_give_a_channel_that_carries_frames_both_ways() {
        let shared = secret("a shared secret of enough length");
        let (server, client) = connected(&shared, &shared);
        let (mut server, mut client) = (server.unwrap(), client.unwrap());
        client.send(b"hello worker").unwrap();
        assert_eq!(server.recv(64).unwrap(), b"hello worker");
        server.send(b"hello coordinator").unwrap();
        assert_eq!(client.recv(64).unwrap(), b"hello coordinator");
    }

    #[test]
    fn a_wrong_secret_is_refused_by_the_server_and_the_client_gets_no_channel() {
        let (server, client) = connected(
            &secret("the real secret, long enough"),
            &secret("a different secret, also long"),
        );
        assert!(matches!(server, Err(BeastError::PermissionDenied(_))), "{:?}", server.err());
        assert!(client.is_err());
    }

    #[test]
    fn a_frame_larger_than_the_limit_is_refused_before_it_is_read() {
        let shared = secret("a shared secret of enough length");
        let (server, client) = connected(&shared, &shared);
        let (mut server, mut client) = (server.unwrap(), client.unwrap());
        client.send(&[7u8; 100]).unwrap();
        let error = server.recv(10).unwrap_err();
        assert!(error.to_string().contains("limit"), "{error}");
    }

    #[test]
    fn a_changed_replayed_or_reordered_frame_fails_authentication() {
        let key = [9u8; 32];
        let mut sender = Channel::new(Cursor::new(Vec::new()), key, Role::Client);
        sender.send(b"first").unwrap();
        sender.send(b"second").unwrap();
        let wire = sender.into_inner().into_inner();

        // Untouched, the frames read back in order.
        let mut reader = Channel::new(Cursor::new(wire.clone()), key, Role::Server);
        assert_eq!(reader.recv(64).unwrap(), b"first");
        assert_eq!(reader.recv(64).unwrap(), b"second");

        // One flipped payload byte.
        let mut changed = wire.clone();
        changed[4] ^= 1;
        let mut reader = Channel::new(Cursor::new(changed), key, Role::Server);
        assert!(matches!(reader.recv(64), Err(BeastError::PermissionDenied(_))));

        // The second frame first: its counter does not match.
        let first_len = 4 + 5 + MAC_BYTES;
        let mut reordered = wire[first_len..].to_vec();
        reordered.extend_from_slice(&wire[..first_len]);
        let mut reader = Channel::new(Cursor::new(reordered), key, Role::Server);
        assert!(matches!(reader.recv(64), Err(BeastError::PermissionDenied(_))));

        // A frame sent by the server cannot be played back as a client frame.
        let mut reader = Channel::new(Cursor::new(wire), key, Role::Client);
        assert!(matches!(reader.recv(64), Err(BeastError::PermissionDenied(_))));
    }

    #[test]
    fn a_secret_must_be_long_enough_and_is_never_in_debug_output() {
        assert!(Secret::from_bytes(b"short").is_err());
        let value = secret("never-print-this-value-1234");
        assert!(!format!("{value:?}").contains("never-print"));
    }

    #[test]
    fn secrets_come_from_a_file_or_a_named_variable_and_errors_do_not_echo_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        std::fs::write(&path, "file-secret-0123456789\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let error = Secret::from_file(&path).unwrap_err().to_string();
            assert!(error.contains("chmod 600") && !error.contains("file-secret"), "{error}");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let from_file = Secret::from_file(&path).unwrap();
        assert_eq!(from_file.0, b"file-secret-0123456789");

        let error = Secret::from_env("BEAST_TEST_SECRET_THAT_IS_NOT_SET").unwrap_err().to_string();
        assert!(error.contains("BEAST_TEST_SECRET_THAT_IS_NOT_SET"), "{error}");
        assert!(Secret::from_source(None, None).is_err());
        assert!(Secret::from_source(Some(&path), Some("X")).is_err());
    }
}
