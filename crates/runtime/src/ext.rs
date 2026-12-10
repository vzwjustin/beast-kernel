//! Signed extension manifests, the trust list, MCP server entries, and the
//! importer for `.mcp.json` files.
//!
//! A manifest is a TOML file the harness loads: `.beast/hooks.toml`,
//! `.beast/mcp.toml`, `.beast/filters/*.toml`, `.beast/plugins/*.toml`, or
//! `.beast/skills/*.toml`. It may carry a detached Ed25519 signature in a file
//! next to it (`hooks.toml.sig`). The signed bytes are a fixed prefix, the
//! manifest kind, and the manifest with CRLF line ends turned into LF, so a
//! signature for one kind of manifest does not verify as another.
//!
//! A signature proves which key vouched for the bytes. It does not prove the
//! manifest is safe, and it widens nothing: the loaded manifest is still held
//! to the workspace policy, and a signed plugin that requests `write_policy`
//! is still refused. The trust list is `.beast/trust/*.json`, one public key
//! each; the shell guard puts back any change a command makes there.
//!
//! A key can be revoked: `.beast/trust/revoked.json` lists key ids, and a
//! signature by a revoked key is refused whether or not the key is trusted
//! (see [`revoke_key`]). One manifest can be revoked on its own by the digest of
//! its signed bytes (see [`revoke_manifest`]), signed or not. Revocations apply
//! even when `[extensions] require_signature` is off. The list is read on every
//! check and an unreadable one refuses, so a damaged file does not let a revoked
//! key through.
//!
//! A trusted key can carry an expiry date and can be rotated out for a new key
//! (see [`rotate_key`]). An expired or rotated-out key is no longer trusted: with
//! `require_signature` on, a manifest it signed is refused and the reason names
//! the date or the new key. These two checks are about trust in the key, so they
//! apply only when a trusted signature is required.
//!
//! A signature made by `beast ext sign` carries the UTC day it was made (`signed_at`
//! in the signature file, and in the signed bytes, under a different domain
//! prefix, so the date cannot be added, changed or removed without breaking the
//! signature). A key's expiry is then judged against that day: a manifest signed
//! while the key was valid stays trusted after the key expires. A signature with
//! no date (made before this existed) is judged against the system clock, and a
//! date in the future is refused. The date is the signer's own claim: whoever
//! holds a key can write any past date, so a stolen key is stopped by revoking
//! it, not by its expiry.
//!
//! `beast ext revoke-import FILE` merges an offline revocation feed (see
//! [`import_revocations`]) into the revocation list. A feed is signed like a
//! manifest, as kind `revocations`, by `beast ext revoke-export` (see
//! [`export_revocations`]), and checked against the same trust list: with
//! `require_signature` on, an unsigned feed, a tampered one, or one signed by an
//! untrusted, expired, rotated-out or revoked key is refused before anything is
//! read from it. With it off, an unsigned feed is still merged (it can only make
//! loading stricter), but a feed whose signature is present and bad, or by a
//! revoked key, is refused.
//!
//! Not covered: a WASM runtime.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use beast_kernel::{now_rfc3339, redact, sha256_hex, BeastError, Capability, Policy, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

/// The trust list, relative to the workspace.
pub const TRUST_DIR: &str = ".beast/trust";
/// MCP server entries, relative to the workspace.
pub const MCP_CONFIG: &str = ".beast/mcp.toml";

const DOMAIN: &[u8] = b"beast-ext-v1\0";
/// The prefix of a signature that also signs the day it was made.
const DOMAIN_DATED: &[u8] = b"beast-ext-v2\0";

/// What a manifest is. It is part of the signed bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ManifestKind {
    Hooks,
    Mcp,
    Filters,
    Plugins,
    Skills,
    /// An offline revocation feed (see [`export_revocations`]). Never inferred
    /// from a path: the feed can have any name.
    Revocations,
}

impl ManifestKind {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Hooks => "hooks",
            Self::Mcp => "mcp",
            Self::Filters => "filters",
            Self::Plugins => "plugins",
            Self::Skills => "skills",
            Self::Revocations => "revocations",
        }
    }

    pub fn parse(name: &str) -> Result<Self> {
        [Self::Hooks, Self::Mcp, Self::Filters, Self::Plugins, Self::Skills, Self::Revocations]
            .into_iter()
            .find(|kind| kind.name() == name)
            .ok_or_else(|| {
                BeastError::Invalid(format!(
                    "unknown manifest kind {name}; use hooks, mcp, filters, plugins, skills, or revocations"
                ))
            })
    }

    /// The kind a path implies: `hooks.toml`, `mcp.toml`, or a file inside a
    /// directory named `filters`, `plugins`, or `skills`.
    #[must_use]
    pub fn infer(path: &Path) -> Option<Self> {
        match path.file_name()?.to_str()? {
            "hooks.toml" => return Some(Self::Hooks),
            "mcp.toml" => return Some(Self::Mcp),
            _ => {}
        }
        match path.parent()?.file_name()?.to_str()? {
            "filters" => Some(Self::Filters),
            "plugins" => Some(Self::Plugins),
            "skills" => Some(Self::Skills),
            _ => None,
        }
    }
}

fn kind_for(path: &Path, kind: Option<ManifestKind>) -> Result<ManifestKind> {
    kind.or_else(|| ManifestKind::infer(path)).ok_or_else(|| {
        BeastError::Invalid(format!(
            "cannot tell what kind of manifest {} is; pass --kind (hooks, mcp, filters, plugins, or skills)",
            path.display()
        ))
    })
}

/// The bytes that are signed. With `signed_at` they start with the second
/// domain prefix and carry the date, so a dated signature is a different message
/// from an undated one over the same manifest.
fn canonical_bytes(kind: ManifestKind, manifest: &[u8], signed_at: Option<&str>) -> Vec<u8> {
    let mut bytes = if signed_at.is_some() { DOMAIN_DATED } else { DOMAIN }.to_vec();
    bytes.extend_from_slice(kind.name().as_bytes());
    bytes.push(0);
    if let Some(date) = signed_at {
        bytes.extend_from_slice(date.as_bytes());
        bytes.push(0);
    }
    let mut previous_cr = false;
    for &byte in manifest {
        if previous_cr && byte != b'\n' {
            bytes.push(b'\r');
        }
        previous_cr = byte == b'\r';
        if !previous_cr {
            bytes.push(byte);
        }
    }
    if previous_cr {
        bytes.push(b'\r');
    }
    bytes
}

/// The file that holds the detached signature of `manifest`.
#[must_use]
pub fn signature_path(manifest: &Path) -> PathBuf {
    let mut name = manifest.as_os_str().to_os_string();
    name.push(".sig");
    PathBuf::from(name)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureFile {
    /// 1 for a signature with no date, 2 for one that signs `signed_at`.
    version: u32,
    algorithm: String,
    public_key: String,
    signature: String,
    /// The UTC day (`YYYY-MM-DD`) it was signed; present exactly when `version` is 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signed_at: Option<String>,
}

/// Today's date in UTC, `YYYY-MM-DD`.
fn today() -> String {
    now_rfc3339()[..10].to_string()
}

/// A short stable name for a public key: the first 16 hex digits of its SHA-256.
#[must_use]
pub fn key_id(public_key: &[u8; 32]) -> String {
    sha256_hex(public_key)[..16].to_string()
}

fn decode32(text: &str, what: &str) -> Result<[u8; 32]> {
    hex::decode(text.trim())
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| BeastError::Invalid(format!("{what} must be 64 hex digits")))
}

// ---- keys ------------------------------------------------------------------

/// Write a new private key (a 32-byte seed as hex) to `out` with mode 600 and
/// return its public key as hex. An existing file is never overwritten.
pub fn generate_key(out: &Path) -> Result<String> {
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut seed))
        .map_err(|error| {
            BeastError::Unavailable(format!("cannot read random bytes from /dev/urandom: {error}"))
        })?;
    write_private_file(out, &format!("{}\n", hex::encode(seed)))?;
    Ok(hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes()))
}

#[cfg(unix)]
fn write_private_file(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file =
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(
            |error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    BeastError::Conflict(format!(
                        "{} already exists; it was not overwritten",
                        path.display()
                    ))
                } else {
                    BeastError::from(error)
                }
            },
        )?;
    file.write_all(text.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private_file(_path: &Path, _text: &str) -> Result<()> {
    Err(BeastError::Unavailable("key files need Unix permissions (mode 600)".into()))
}

fn signing_key_from_text(text: &str) -> Result<SigningKey> {
    // The text is never echoed: it may be a key.
    let seed = decode32(text, "a private key")?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Read a private key from a file whose mode lets no one but its owner at it.
#[cfg(unix)]
pub fn load_signing_key_file(path: &Path) -> Result<SigningKey> {
    use std::os::unix::fs::PermissionsExt;
    let mut file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(BeastError::Invalid(format!("{} is not a regular file", path.display())));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(BeastError::PermissionDenied(format!(
            "key file {} has mode {mode:o}; it must be readable by its owner only (chmod 600)",
            path.display()
        )));
    }
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    signing_key_from_text(&text)
        .map_err(|_| BeastError::Invalid(format!("{} does not hold a private key", path.display())))
}

#[cfg(not(unix))]
pub fn load_signing_key_file(_path: &Path) -> Result<SigningKey> {
    Err(BeastError::Unavailable("key files need Unix permissions (mode 600)".into()))
}

/// Read a private key from the environment variable called `name`.
pub fn load_signing_key_env(name: &str) -> Result<SigningKey> {
    let valid = !name.is_empty()
        && !name.starts_with(|ch: char| ch.is_ascii_digit())
        && name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
    if !valid || hex::decode(name).is_ok_and(|bytes| bytes.len() == 32) {
        return Err(BeastError::Invalid(
            "--key-env takes the NAME of an environment variable, not a key".into(),
        ));
    }
    let value = std::env::var(name)
        .map_err(|_| BeastError::NotFound(format!("environment variable {name} is not set")))?;
    signing_key_from_text(&value).map_err(|_| {
        BeastError::Invalid(format!("environment variable {name} does not hold a private key"))
    })
}

/// Sign `manifest` and write the signature next to it, dated today (UTC).
/// Returns the signature path.
pub fn sign_manifest(
    manifest: &Path,
    kind: Option<ManifestKind>,
    key: &SigningKey,
) -> Result<PathBuf> {
    sign_manifest_dated(manifest, kind, key, Some(&today()))
}

/// [`sign_manifest`] with the date given, or `None` for a signature with no date.
fn sign_manifest_dated(
    manifest: &Path,
    kind: Option<ManifestKind>,
    key: &SigningKey,
    signed_at: Option<&str>,
) -> Result<PathBuf> {
    let kind = kind_for(manifest, kind)?;
    if let Some(date) = signed_at.filter(|date| !valid_date(date)) {
        return Err(BeastError::Invalid(format!("signing date {date:?} must be YYYY-MM-DD")));
    }
    let bytes = std::fs::read(manifest)?;
    let signature = key.sign(&canonical_bytes(kind, &bytes, signed_at));
    let file = SignatureFile {
        version: if signed_at.is_some() { 2 } else { 1 },
        algorithm: "ed25519".into(),
        public_key: hex::encode(key.verifying_key().to_bytes()),
        signature: hex::encode(signature.to_bytes()),
        signed_at: signed_at.map(str::to_string),
    };
    let path = signature_path(manifest);
    let text = serde_json::to_string_pretty(&file)
        .map_err(|error| BeastError::Other(error.to_string()))?;
    std::fs::write(&path, format!("{text}\n"))?;
    Ok(path)
}

// ---- trust list --------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    pub public_key: String,
    #[serde(default)]
    pub label: String,
    /// Last day (`YYYY-MM-DD`, UTC) the key is trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    /// The id of the key that replaced this one; set by [`rotate_key`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_to: Option<String>,
}

/// Whether `text` is a calendar date written `YYYY-MM-DD`.
fn valid_date(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    let [year, month, day] = parts[..] else { return false };
    let number = |part: &str, width: usize| {
        if part.len() == width && part.bytes().all(|byte| byte.is_ascii_digit()) {
            part.parse::<u32>().ok()
        } else {
            None
        }
    };
    let (Some(year), Some(month), Some(day)) = (number(year, 4), number(month, 2), number(day, 2))
    else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day)
}

impl TrustedKey {
    #[must_use]
    pub fn id(&self) -> String {
        decode32(&self.public_key, "key").map(|key| key_id(&key)).unwrap_or_default()
    }
}

/// The keys in `.beast/trust/`. A file that is not a key is left out.
#[must_use]
pub fn trusted_keys(workspace: &Path) -> Vec<TrustedKey> {
    let mut files: Vec<_> = std::fs::read_dir(workspace.join(TRUST_DIR))
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|extension| extension == "json"))
        .collect();
    files.sort();
    files
        .iter()
        .filter_map(|path| {
            serde_json::from_str::<TrustedKey>(&std::fs::read_to_string(path).ok()?).ok()
        })
        .filter(|key| {
            VerifyingKey::from_bytes(&decode32(&key.public_key, "key").unwrap_or([0; 32])).is_ok()
                && !key.id().is_empty()
        })
        .collect()
}

/// One entry of `.beast/trust/revoked.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedKey {
    pub key_id: String,
    #[serde(default)]
    pub reason: String,
}

/// One revoked manifest: the SHA-256 of its signed bytes (the kind and the
/// content with LF line ends), so the same text revoked as another kind, or
/// changed, is a different manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedManifest {
    pub digest: String,
    /// The file name when it was revoked; for the reader, not matched.
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokedFile {
    #[serde(default)]
    revoked: Vec<RevokedKey>,
    #[serde(default)]
    manifests: Vec<RevokedManifest>,
}

fn revoked_path(workspace: &Path) -> PathBuf {
    workspace.join(TRUST_DIR).join("revoked.json")
}

/// The whole revocation list. No file is an empty list; a file that cannot be
/// read or parsed is an error, so that it is never read as an empty list.
fn read_revoked(workspace: &Path) -> Result<RevokedFile> {
    let path = revoked_path(workspace);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RevokedFile::default())
        }
        Err(error) => return Err(error.into()),
    };
    serde_json::from_str(&text).map_err(|error| {
        BeastError::Invalid(format!(
            "{}: {error}; keys and manifests are refused until it is fixed",
            path.display()
        ))
    })
}

fn write_revoked(workspace: &Path, file: &RevokedFile) -> Result<()> {
    std::fs::create_dir_all(workspace.join(TRUST_DIR))?;
    let text =
        serde_json::to_string_pretty(file).map_err(|error| BeastError::Other(error.to_string()))?;
    // Write beside it and rename, so a crash never leaves half a list (which
    // would refuse every manifest until it was repaired).
    let path = revoked_path(workspace);
    let temporary = path.with_extension("json.tmp");
    std::fs::write(&temporary, format!("{text}\n"))?;
    std::fs::rename(&temporary, &path)?;
    Ok(())
}

/// The revoked keys; see [`read_revoked`] for how a bad file reads.
pub fn revoked_keys(workspace: &Path) -> Result<Vec<RevokedKey>> {
    Ok(read_revoked(workspace)?.revoked)
}

/// The revoked manifests; see [`read_revoked`] for how a bad file reads.
pub fn revoked_manifests(workspace: &Path) -> Result<Vec<RevokedManifest>> {
    Ok(read_revoked(workspace)?.manifests)
}

/// The digest [`revoke_manifest`] records for `manifest`.
fn manifest_digest(manifest: &Path, kind: ManifestKind) -> Result<String> {
    Ok(sha256_hex(&canonical_bytes(kind, &std::fs::read(manifest)?, None)))
}

/// Revoke one manifest, signed or not: it is refused from now on whatever key
/// signed it and whether or not `require_signature` is on. Editing the manifest
/// makes it a different one. Returns the digest; revoking twice keeps the first
/// entry.
pub fn revoke_manifest(
    workspace: &Path,
    manifest: &Path,
    kind: Option<ManifestKind>,
    reason: &str,
) -> Result<String> {
    let digest = manifest_digest(manifest, kind_for(manifest, kind)?)?;
    let mut file = read_revoked(workspace)?;
    if !file.manifests.iter().any(|entry| entry.digest == digest) {
        let name = manifest.file_name().map(|name| name.to_string_lossy().to_string());
        file.manifests.push(RevokedManifest {
            digest: digest.clone(),
            file: name.unwrap_or_default(),
            reason: reason.to_string(),
        });
        write_revoked(workspace, &file)?;
    }
    Ok(digest)
}

/// Revoke a key by id or by its public key in hex. A signature by it is refused
/// from now on, even if the key is (or is later) in the trust list. Returns the
/// key id; revoking a key twice keeps the first entry.
pub fn revoke_key(workspace: &Path, id_or_key: &str, reason: &str) -> Result<String> {
    let id = match decode32(id_or_key, "key") {
        Ok(bytes) => key_id(&bytes),
        Err(_) => id_or_key.trim().to_string(),
    };
    if id.len() != 16 || !id.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(BeastError::Invalid(
            "revoke takes a key id (16 hex digits) or a public key in hex".into(),
        ));
    }
    let mut file = read_revoked(workspace)?;
    if !file.revoked.iter().any(|entry| entry.key_id == id) {
        file.revoked.push(RevokedKey { key_id: id.clone(), reason: reason.to_string() });
        write_revoked(workspace, &file)?;
    }
    Ok(id)
}

/// What [`import_revocations`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RevocationImport {
    pub keys_added: usize,
    pub keys_already_revoked: usize,
    pub manifests_added: usize,
    pub manifests_already_revoked: usize,
    /// What the feed's signature said when it was imported.
    pub signature: SignatureState,
}

/// What [`export_revocations`] wrote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RevocationExport {
    pub feed: PathBuf,
    pub signature_file: PathBuf,
    pub keys: usize,
    pub manifests: usize,
}

/// Write the workspace's revocation list to `out` as a feed and sign it with
/// `key` (kind `revocations`, dated today), so another workspace that trusts the
/// key can import it with [`import_revocations`]. The list is read whole first, so
/// a damaged list is refused rather than published. An existing `out` is replaced.
pub fn export_revocations(
    workspace: &Path,
    out: &Path,
    key: &SigningKey,
) -> Result<RevocationExport> {
    let list = read_revoked(workspace)?;
    let text = serde_json::to_string_pretty(&list)
        .map_err(|error| BeastError::Other(error.to_string()))?;
    std::fs::write(out, format!("{text}\n"))?;
    let signature_file = sign_manifest(out, Some(ManifestKind::Revocations), key)?;
    Ok(RevocationExport {
        feed: out.to_path_buf(),
        signature_file,
        keys: list.revoked.len(),
        manifests: list.manifests.len(),
    })
}

/// The largest feed file read.
const MAX_FEED_BYTES: u64 = 4 * 1024 * 1024;

fn is_lower_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Merge an offline revocation feed into `.beast/trust/revoked.json`.
///
/// The feed is a JSON file the user downloaded, in the shape of the list itself:
///
/// ```json
/// {"revoked": [{"key_id": "<16 hex>", "reason": "leaked"}],
///  "manifests": [{"digest": "<64 hex>", "file": "hooks.toml", "reason": "bad"}]}
/// ```
///
/// Both lists are optional and unknown fields are refused. The merge only adds:
/// an entry already in the list keeps its first reason, nothing is removed or
/// reordered, and an entry for a key or manifest the workspace never used is kept
/// (it applies if one shows up later). A feed with any entry that is not a 16-hex
/// key id (or a 64-hex digest) is refused whole and nothing is written, and so is
/// a feed when the existing list is damaged.
///
/// The signature is checked first, before the feed is parsed (see the module
/// notes). With `require_signature` the feed must be signed (`beast ext
/// revoke-export`, kind `revocations`) by a trusted key that is not expired,
/// rotated out or revoked. Without it an unsigned feed is merged, since a feed can
/// only make loading stricter, never looser; a feed with a bad signature or one
/// by a revoked key is still refused.
pub fn import_revocations(
    workspace: &Path,
    feed: &Path,
    require_signature: bool,
) -> Result<RevocationImport> {
    let metadata = std::fs::metadata(feed)?;
    if !metadata.is_file() || metadata.len() > MAX_FEED_BYTES {
        return Err(BeastError::Invalid(format!(
            "{} is not a regular file of at most {MAX_FEED_BYTES} bytes",
            feed.display()
        )));
    }
    let signature = signature_state(workspace, feed, Some(ManifestKind::Revocations), None)?;
    let refused = match (&signature, require_signature) {
        (SignatureState::Trusted { .. }, _) => None,
        (SignatureState::Unsigned, true) => Some(format!(
            "{}: refused: the revocation feed is unsigned, and [extensions] require_signature is true. Its publisher signs it with `beast ext revoke-export`; trust the publisher's key with `beast ext trust`",
            feed.display()
        )),
        (
            SignatureState::Invalid { .. }
            | SignatureState::Revoked { .. }
            | SignatureState::ManifestRevoked { .. },
            _,
        )
        | (_, true) => enforce_signature(workspace, feed, ManifestKind::Revocations, true).err(),
        _ => None,
    };
    if let Some(reason) = refused {
        return Err(BeastError::PermissionDenied(format!("{reason}; nothing was imported")));
    }
    let text = std::fs::read_to_string(feed)?;
    let incoming: RevokedFile = serde_json::from_str(&text).map_err(|error| {
        BeastError::Invalid(format!("{}: not a revocation feed: {error}", feed.display()))
    })?;
    let mut keys: Vec<RevokedKey> = Vec::new();
    for entry in incoming.revoked {
        let key_id = entry.key_id.trim().to_ascii_lowercase();
        if !is_lower_hex(&key_id, 16) {
            return Err(BeastError::Invalid(format!(
                "{}: key id {:?} is not 16 hex digits; nothing was imported",
                feed.display(),
                entry.key_id
            )));
        }
        keys.push(RevokedKey { key_id, reason: entry.reason });
    }
    let mut manifests: Vec<RevokedManifest> = Vec::new();
    for entry in incoming.manifests {
        let digest = entry.digest.trim().to_ascii_lowercase();
        if !is_lower_hex(&digest, 64) {
            return Err(BeastError::Invalid(format!(
                "{}: manifest digest {:?} is not 64 hex digits; nothing was imported",
                feed.display(),
                entry.digest
            )));
        }
        manifests.push(RevokedManifest { digest, file: entry.file, reason: entry.reason });
    }
    let mut list = read_revoked(workspace)?;
    let mut report = RevocationImport { signature, ..RevocationImport::default() };
    for entry in keys {
        if list.revoked.iter().any(|old| old.key_id == entry.key_id) {
            report.keys_already_revoked += 1;
        } else {
            list.revoked.push(entry);
            report.keys_added += 1;
        }
    }
    for entry in manifests {
        if list.manifests.iter().any(|old| old.digest == entry.digest) {
            report.manifests_already_revoked += 1;
        } else {
            list.manifests.push(entry);
            report.manifests_added += 1;
        }
    }
    if report.keys_added + report.manifests_added > 0 {
        write_revoked(workspace, &list)?;
    }
    Ok(report)
}

fn write_trusted(workspace: &Path, entry: &TrustedKey) -> Result<()> {
    let dir = workspace.join(TRUST_DIR);
    std::fs::create_dir_all(&dir)?;
    let text = serde_json::to_string_pretty(entry)
        .map_err(|error| BeastError::Other(error.to_string()))?;
    std::fs::write(dir.join(format!("{}.json", entry.id())), format!("{text}\n"))?;
    Ok(())
}

/// Add a public key (hex) to the trust list, optionally until the end of the
/// day `expires` (`YYYY-MM-DD`, UTC). Returns its id. A revoked key is refused,
/// and so is one that was rotated out (`untrust` it first to start over).
pub fn trust_key(
    workspace: &Path,
    public_key: &str,
    label: &str,
    expires: Option<&str>,
) -> Result<String> {
    let bytes = decode32(public_key, "a public key")?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| BeastError::Invalid("not a valid Ed25519 public key".into()))?;
    if let Some(date) = expires.filter(|date| !valid_date(date)) {
        return Err(BeastError::Invalid(format!("--expires {date:?} must be a date, YYYY-MM-DD")));
    }
    let id = key_id(&bytes);
    if revoked_keys(workspace)?.iter().any(|entry| entry.key_id == id) {
        return Err(BeastError::Conflict(format!("key {id} is revoked and cannot be trusted")));
    }
    if let Some(successor) = trusted_keys(workspace)
        .into_iter()
        .find(|key| key.id() == id)
        .and_then(|key| key.rotated_to)
    {
        return Err(BeastError::Conflict(format!(
            "key {id} was rotated out in favour of {successor}; untrust it first to trust it again"
        )));
    }
    let entry = TrustedKey {
        public_key: hex::encode(bytes),
        label: label.to_string(),
        expires: expires.map(str::to_string),
        rotated_to: None,
    };
    write_trusted(workspace, &entry)?;
    Ok(id)
}

/// Replace the trusted key `old` (id or public key) with `new_public_key`: the
/// new key is trusted, and `old` stays in the list marked as rotated out, so a
/// manifest it signed is refused with a reason that names the new key. Returns
/// the two ids. Nothing changes when the new key cannot be trusted.
pub fn rotate_key(
    workspace: &Path,
    old: &str,
    new_public_key: &str,
    label: &str,
    expires: Option<&str>,
) -> Result<(String, String)> {
    let old_id = match decode32(old, "key") {
        Ok(bytes) => key_id(&bytes),
        Err(_) => old.trim().to_string(),
    };
    let mut retired =
        trusted_keys(workspace).into_iter().find(|key| key.id() == old_id).ok_or_else(|| {
            BeastError::NotFound(format!("key {old_id} is not in the trust list; trust it first"))
        })?;
    if let Some(successor) = &retired.rotated_to {
        return Err(BeastError::Conflict(format!(
            "key {old_id} was already rotated out in favour of {successor}"
        )));
    }
    if key_id(&decode32(new_public_key, "a public key")?) == old_id {
        return Err(BeastError::Invalid("the new key is the key being rotated out".into()));
    }
    let new_id = trust_key(workspace, new_public_key, label, expires)?;
    retired.rotated_to = Some(new_id.clone());
    write_trusted(workspace, &retired)?;
    Ok((old_id, new_id))
}

/// Remove a key by id or by its public key in hex. False when it was not trusted.
pub fn untrust_key(workspace: &Path, id_or_key: &str) -> Result<bool> {
    let id = match decode32(id_or_key, "key") {
        Ok(bytes) => key_id(&bytes),
        Err(_) => id_or_key.trim().to_string(),
    };
    if id.is_empty() || !id.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(BeastError::Invalid("untrust takes a key id or a public key in hex".into()));
    }
    let path = workspace.join(TRUST_DIR).join(format!("{id}.json"));
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

// ---- verification -------------------------------------------------------------

/// What a manifest's signature says.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SignatureState {
    #[default]
    Unsigned,
    /// The signature file is damaged or does not match the manifest.
    Invalid {
        reason: String,
    },
    /// The signature is good, but its key is not in the trust list.
    Untrusted {
        key_id: String,
    },
    Trusted {
        key_id: String,
        label: String,
    },
    /// The signature is good, but its key is on the revocation list.
    Revoked {
        key_id: String,
        reason: String,
    },
    /// This manifest, signed or not, is on the revocation list.
    ManifestRevoked {
        reason: String,
    },
    /// The signature is good and the key is in the trust list, but its expiry
    /// date has passed.
    Expired {
        key_id: String,
        expires: String,
    },
    /// The signature is good, but the key was replaced by another one.
    RotatedOut {
        key_id: String,
        replaced_by: String,
    },
}

impl SignatureState {
    #[must_use]
    pub fn is_trusted(&self) -> bool {
        matches!(self, Self::Trusted { .. })
    }
}

/// A good signature: the public key (hex) and the day it was made, when dated.
struct Verified {
    public_key: String,
    signed_at: Option<String>,
}

/// Check the signature of `manifest` against its bytes.
fn inspect(manifest: &Path, kind: ManifestKind) -> std::result::Result<Option<Verified>, String> {
    let Ok(text) = std::fs::read_to_string(signature_path(manifest)) else {
        return Ok(None);
    };
    let file: SignatureFile =
        serde_json::from_str(&text).map_err(|error| format!("signature file: {error}"))?;
    if file.algorithm != "ed25519"
        || !matches!((file.version, &file.signed_at), (1, None) | (2, Some(_)))
    {
        return Err("signature file: unsupported version or algorithm".into());
    }
    let key = decode32(&file.public_key, "public key").map_err(|error| error.to_string())?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| "not a valid public key".to_string())?;
    let signature = hex::decode(&file.signature)
        .ok()
        .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
        .map(|bytes| Signature::from_bytes(&bytes))
        .ok_or_else(|| "signature must be 128 hex digits".to_string())?;
    if let Some(date) = file.signed_at.as_deref().filter(|date| !valid_date(date)) {
        return Err(format!("signature file: signed_at {date:?} is not a date"));
    }
    let bytes = std::fs::read(manifest).map_err(|error| error.to_string())?;
    key.verify(&canonical_bytes(kind, &bytes, file.signed_at.as_deref()), &signature)
        .map_err(|_| "the signature does not match the manifest (it changed after signing, or another key signed it)".to_string())?;
    // Checked after the signature, so a forged date is "does not match", not "future".
    if let Some(date) = file.signed_at.as_deref().filter(|date| *date > today().as_str()) {
        return Err(format!(
            "the signature says it was made on {date}, which is in the future (today is {}); check the system clock",
            today()
        ));
    }
    Ok(Some(Verified { public_key: file.public_key, signed_at: file.signed_at }))
}

/// The signature state of `manifest` against the workspace trust list, or
/// against `only_key` (hex) when one is given.
pub fn signature_state(
    workspace: &Path,
    manifest: &Path,
    kind: Option<ManifestKind>,
    only_key: Option<&str>,
) -> Result<SignatureState> {
    let kind = kind_for(manifest, kind)?;
    let digest = manifest_digest(manifest, kind)?;
    let revoked = read_revoked(workspace)?;
    if let Some(entry) = revoked.manifests.into_iter().find(|entry| entry.digest == digest) {
        return Ok(SignatureState::ManifestRevoked { reason: entry.reason });
    }
    let Verified { public_key: signed_by, signed_at } = match inspect(manifest, kind) {
        Ok(None) => return Ok(SignatureState::Unsigned),
        Ok(Some(verified)) => verified,
        Err(reason) => return Ok(SignatureState::Invalid { reason }),
    };
    let id = key_id(&decode32(&signed_by, "public key")?);
    if let Some(entry) = revoked.revoked.into_iter().find(|entry| entry.key_id == id) {
        return Ok(SignatureState::Revoked { key_id: id, reason: entry.reason });
    }
    if let Some(only) = only_key {
        let only = decode32(only, "--public-key")?;
        return Ok(if key_id(&only) == id {
            SignatureState::Trusted { key_id: id, label: "given on the command line".into() }
        } else {
            SignatureState::Untrusted { key_id: id }
        });
    }
    let Some(key) = trusted_keys(workspace).into_iter().find(|key| key.public_key == signed_by)
    else {
        return Ok(SignatureState::Untrusted { key_id: id });
    };
    if let Some(replaced_by) = key.rotated_to {
        return Ok(SignatureState::RotatedOut { key_id: id, replaced_by });
    }
    // A date that is not a date counts as passed, so a damaged entry is refused.
    // The key is judged on the day the manifest was signed when the signature
    // says; with no date it is judged on today.
    if let Some(expires) = key.expires {
        let judged_on = signed_at.unwrap_or_else(today);
        if !valid_date(&expires) || expires.as_str() < judged_on.as_str() {
            return Ok(SignatureState::Expired { key_id: id, expires });
        }
    }
    Ok(SignatureState::Trusted { key_id: id, label: key.label })
}

/// Refuse `manifest` when it, or the key that signed it, is revoked: always,
/// whether or not `require` is set. With `require` set it is also refused when
/// it is not signed by a trusted key that has not expired or been rotated out.
/// The error text says what to do.
pub fn enforce_signature(
    workspace: &Path,
    manifest: &Path,
    kind: ManifestKind,
    require: bool,
) -> std::result::Result<(), String> {
    let file =
        manifest.file_name().map(|name| name.to_string_lossy().to_string()).unwrap_or_default();
    let state = signature_state(workspace, manifest, Some(kind), None)
        .map_err(|error| error.to_string())?;
    if !require
        && !matches!(state, SignatureState::Revoked { .. } | SignatureState::ManifestRevoked { .. })
    {
        return Ok(());
    }
    match state {
        SignatureState::Trusted { .. } => Ok(()),
        SignatureState::ManifestRevoked { reason } => Err(format!(
            "{file}: refused: this manifest is revoked ({reason}). Change it, or remove it"
        )),
        SignatureState::Expired { key_id, expires } => Err(format!(
            "{file}: refused: signed by key {key_id}, whose trust expired on {expires}. Sign it with a current key and trust that key with `beast ext trust`"
        )),
        SignatureState::RotatedOut { key_id, replaced_by } => Err(format!(
            "{file}: refused: signed by key {key_id}, which was rotated out in favour of key {replaced_by}. Sign it again with the new key"
        )),
        SignatureState::Unsigned => Err(format!(
            "{file}: refused: unsigned, and [extensions] require_signature is true. Sign it with `beast ext sign` and trust the key with `beast ext trust`"
        )),
        SignatureState::Invalid { reason } => Err(format!("{file}: refused: {reason}")),
        SignatureState::Revoked { key_id, reason } => Err(format!(
            "{file}: refused: signed by key {key_id}, which is revoked ({reason}). Sign it with a key that is not revoked"
        )),
        SignatureState::Untrusted { key_id } => Err(format!(
            "{file}: refused: signed by key {key_id}, which is not in {TRUST_DIR}. Add it with `beast ext trust` if you trust it"
        )),
    }
}

/// Every manifest in the workspace with its signature state, for `ext list`.
#[must_use]
pub fn list_manifests(workspace: &Path) -> Vec<serde_json::Value> {
    let state = workspace.join(".beast");
    let mut found = vec![
        (ManifestKind::Hooks, state.join("hooks.toml")),
        (ManifestKind::Mcp, state.join("mcp.toml")),
    ];
    for kind in [ManifestKind::Filters, ManifestKind::Plugins, ManifestKind::Skills] {
        let mut files: Vec<_> = std::fs::read_dir(state.join(kind.name()))
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|extension| extension == "toml"))
            .collect();
        files.sort();
        found.extend(files.into_iter().map(|path| (kind, path)));
    }
    found
        .into_iter()
        .filter(|(_, path)| path.is_file())
        .map(|(kind, path)| {
            let state = signature_state(workspace, &path, Some(kind), None)
                .unwrap_or(SignatureState::Invalid { reason: "unreadable".into() });
            serde_json::json!({
                "file": path.strip_prefix(workspace).unwrap_or(&path).display().to_string(),
                "kind": kind.name(),
                "signature": state,
            })
        })
        .collect()
}

// ---- MCP server entries --------------------------------------------------------

/// One MCP server in `.beast/mcp.toml`:
///
/// ```toml
/// [[server]]
/// name = "files"
/// program = "mcp-files"
/// args = ["--root", "."]
/// [server.env]
/// LOG_LEVEL = "info"
/// ```
///
/// The server is a child process on stdio. An entry grants nothing: each call
/// still goes through `authorize_mcp_tool`, and `beast mcp-call --server`
/// needs the `exec` capability to start it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerEntry {
    pub name: String,
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpFile {
    #[serde(default)]
    server: Vec<McpServerEntry>,
}

/// Whether an environment variable looks like it holds a secret: its name says
/// so, its value matches a known token shape, or it is a long opaque string.
#[must_use]
pub fn looks_secret(name: &str, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    let named =
        ["KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTH", "PRIVATE", "COOKIE"]
            .iter()
            .any(|word| upper.contains(word));
    let opaque = value.len() >= 32
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '+' | '/' | '='));
    named
        || opaque
        || redact(value) != value
        || redact(&format!("{name}={value}")) != format!("{name}={value}")
}

fn valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|ch: char| ch.is_ascii_digit())
        && name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

/// The checks every entry passes, hand-written or imported.
pub fn validate_mcp_entry(entry: &McpServerEntry) -> std::result::Result<(), String> {
    let name = &entry.name;
    if name.is_empty()
        || name.len() > 64
        || !name.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        return Err(format!("server name {name:?} must be 1-64 letters, digits, '_', '-' or '.'"));
    }
    let program = &entry.program;
    if program.is_empty() || program.contains('\0') || program.chars().any(char::is_whitespace) {
        return Err(format!(
            "server '{name}': program must be one file name or path without whitespace"
        ));
    }
    let base = program.rsplit('/').next().unwrap_or(program);
    if matches!(base, "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "bwrap") {
        return Err(format!(
            "server '{name}': program '{base}' is refused; an MCP server is not a shell escape"
        ));
    }
    if entry.args.iter().any(|arg| arg.contains('\0')) {
        return Err(format!("server '{name}': an argument contains a NUL byte"));
    }
    let line = format!("{program} {}", entry.args.join(" "));
    if let Some(reason) = beast_tools::shell_refused(&line) {
        return Err(format!("server '{name}': {reason}"));
    }
    for (key, value) in &entry.env {
        if !valid_env_name(key) || value.contains('\0') {
            return Err(format!("server '{name}': environment name {key:?} is not valid"));
        }
        if looks_secret(key, value) {
            return Err(format!(
                "server '{name}': environment value {key} looks like a secret; do not keep secrets in {MCP_CONFIG}, set it in the environment that starts beast"
            ));
        }
    }
    Ok(())
}

fn parse_mcp(text: &str) -> Result<Vec<McpServerEntry>> {
    let file: McpFile = toml::from_str(text)
        .map_err(|error| BeastError::Invalid(format!("{MCP_CONFIG}: {error}")))?;
    let mut seen = std::collections::BTreeSet::new();
    for entry in &file.server {
        validate_mcp_entry(entry)
            .map_err(|error| BeastError::Invalid(format!("{MCP_CONFIG}: {error}")))?;
        if !seen.insert(entry.name.clone()) {
            return Err(BeastError::Invalid(format!(
                "{MCP_CONFIG}: server '{}' is listed twice",
                entry.name
            )));
        }
    }
    Ok(file.server)
}

/// Load `.beast/mcp.toml`. No file is an empty list. With `require_signature`
/// an unsigned or untrusted file is refused.
pub fn load_mcp_servers(workspace: &Path, require_signature: bool) -> Result<Vec<McpServerEntry>> {
    let path = workspace.join(MCP_CONFIG);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Ok(Vec::new());
    };
    enforce_signature(workspace, &path, ManifestKind::Mcp, require_signature)
        .map_err(BeastError::PermissionDenied)?;
    parse_mcp(&text)
}

/// The named entry, checked against `policy`: starting a process needs `exec`.
pub fn mcp_server_for(
    workspace: &Path,
    require_signature: bool,
    policy: &Policy,
    name: &str,
) -> Result<McpServerEntry> {
    let entry = load_mcp_servers(workspace, require_signature)?
        .into_iter()
        .find(|entry| entry.name == name)
        .ok_or_else(|| BeastError::NotFound(format!("MCP server '{name}' in {MCP_CONFIG}")))?;
    if !policy.allows(&Capability::Exec) {
        return Err(BeastError::PermissionDenied(format!(
            "starting MCP server '{name}' needs the exec capability, which the policy does not grant"
        )));
    }
    Ok(entry)
}

// ---- importer ------------------------------------------------------------------

/// Something the importer left out, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub server: String,
    /// `server`, `env NAME`, or `field NAME`.
    pub item: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ImportReport {
    pub imported: Vec<McpServerEntry>,
    pub skipped: Vec<Skipped>,
}

/// Convert a `.mcp.json` file (`{"mcpServers": {name: {command, args, env}}}`)
/// into entries. `existing` are the names already configured. The result
/// holds only entries that pass [`validate_mcp_entry`]; an environment value
/// that looks like a secret or is a `${VAR}` reference is left out and listed.
pub fn import_mcp_json(text: &str, existing: &[String]) -> Result<ImportReport> {
    let root: serde_json::Value = serde_json::from_str(text)
        .map_err(|error| BeastError::Invalid(format!("not valid JSON: {error}")))?;
    let servers = root
        .get("mcpServers")
        .and_then(|servers| servers.as_object())
        .ok_or_else(|| BeastError::Invalid("no \"mcpServers\" object in the file".into()))?;
    let mut report = ImportReport::default();
    for (name, definition) in servers {
        let skip = |report: &mut ImportReport, item: &str, reason: String| {
            report.skipped.push(Skipped { server: name.clone(), item: item.into(), reason });
        };
        if existing.contains(name) || report.imported.iter().any(|entry| &entry.name == name) {
            skip(&mut report, "server", format!("already configured in {MCP_CONFIG}"));
            continue;
        }
        let Some(command) = definition.get("command").and_then(|command| command.as_str()) else {
            let remote = definition.get("url").is_some();
            let reason = if remote {
                "remote (url) servers are not supported: BEAST starts stdio servers only"
            } else {
                "no \"command\""
            };
            skip(&mut report, "server", reason.into());
            continue;
        };
        let args: Option<Vec<String>> = match definition.get("args") {
            None => Some(Vec::new()),
            Some(args) => args
                .as_array()
                .and_then(|args| args.iter().map(|arg| arg.as_str().map(str::to_string)).collect()),
        };
        let Some(args) = args else {
            skip(&mut report, "server", "\"args\" is not a list of strings".into());
            continue;
        };
        let mut env = BTreeMap::new();
        if let Some(values) = definition.get("env").and_then(|env| env.as_object()) {
            for (key, value) in values {
                let item = format!("env {key}");
                match value.as_str() {
                    None => skip(&mut report, &item, "not a string".into()),
                    Some(value) if value.contains('$') => skip(
                        &mut report,
                        &item,
                        "an environment reference is not expanded; set it in the environment that starts beast".into(),
                    ),
                    Some(value) if looks_secret(key, value) => {
                        skip(&mut report, &item, "looks like a secret; not imported".into());
                    }
                    Some(value) => {
                        env.insert(key.clone(), value.to_string());
                    }
                }
            }
        }
        if let Some(fields) = definition.as_object() {
            for field in fields.keys() {
                if !matches!(field.as_str(), "command" | "args" | "env") {
                    skip(
                        &mut report,
                        &format!("field {field}"),
                        "not used by BEAST; the policy decides what a server may do".into(),
                    );
                }
            }
        }
        let entry = McpServerEntry { name: name.clone(), program: command.to_string(), args, env };
        match validate_mcp_entry(&entry) {
            Ok(()) => report.imported.push(entry),
            Err(reason) => skip(&mut report, "server", reason),
        }
    }
    Ok(report)
}

/// Append `report.imported` to `.beast/mcp.toml`, leaving what is there alone.
/// Returns true when the file had a signature, which no longer matches.
pub fn write_imported(workspace: &Path, report: &ImportReport) -> Result<bool> {
    let path = workspace.join(MCP_CONFIG);
    let current = std::fs::read_to_string(&path).unwrap_or_default();
    let known = parse_mcp(&current)?;
    if report.imported.iter().any(|entry| known.iter().any(|old| old.name == entry.name)) {
        return Err(BeastError::Conflict("a server in the import is already configured".into()));
    }
    let added = toml::to_string(&McpFile { server: report.imported.clone() })
        .map_err(|error| BeastError::Other(error.to_string()))?;
    std::fs::create_dir_all(workspace.join(".beast"))?;
    let separator = if current.is_empty() || current.ends_with('\n') { "" } else { "\n" };
    std::fs::write(&path, format!("{current}{separator}{added}"))?;
    Ok(signature_path(&path).is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace_with(file: &str, text: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        (dir, path)
    }

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    fn public(key: &SigningKey) -> String {
        hex::encode(key.verifying_key().to_bytes())
    }

    const HOOKS: &str = "[[hook]]\nname = \"pre_tool\"\nprogram = \"true\"\nargs = []\n";

    #[test]
    fn sign_verify_roundtrip_needs_a_trusted_key() {
        let (dir, path) = workspace_with(".beast/hooks.toml", HOOKS);
        let signer = key(1);
        sign_manifest(&path, None, &signer).unwrap();
        let state = |only: Option<&str>| signature_state(dir.path(), &path, None, only).unwrap();
        assert!(matches!(state(None), SignatureState::Untrusted { .. }));
        trust_key(dir.path(), &public(&signer), "me", None).unwrap();
        assert!(matches!(state(None), SignatureState::Trusted { label, .. } if label == "me"));
        // CRLF line ends do not change the signed bytes.
        std::fs::write(&path, HOOKS.replace('\n', "\r\n")).unwrap();
        assert!(state(None).is_trusted());
    }

    #[test]
    fn a_tampered_manifest_and_a_wrong_key_are_refused() {
        let (dir, path) = workspace_with(".beast/hooks.toml", HOOKS);
        let (signer, other) = (key(1), key(2));
        sign_manifest(&path, None, &signer).unwrap();
        trust_key(dir.path(), &public(&signer), "", None).unwrap();
        std::fs::write(&path, HOOKS.replace("true", "false")).unwrap();
        let state = signature_state(dir.path(), &path, None, None).unwrap();
        assert!(matches!(state, SignatureState::Invalid { .. }), "{state:?}");
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, true)
            .unwrap_err()
            .contains("changed after signing"));
        // A good signature by a key that is not the one asked for.
        std::fs::write(&path, HOOKS).unwrap();
        sign_manifest(&path, None, &other).unwrap();
        let wrong = signature_state(dir.path(), &path, None, Some(&public(&signer))).unwrap();
        assert!(matches!(wrong, SignatureState::Untrusted { .. }));
        let by_trust_list = signature_state(dir.path(), &path, None, None).unwrap();
        assert!(matches!(by_trust_list, SignatureState::Untrusted { .. }));
        // A signature for one kind does not verify as another.
        let as_plugin =
            signature_state(dir.path(), &path, Some(ManifestKind::Plugins), Some(&public(&other)))
                .unwrap();
        assert!(matches!(as_plugin, SignatureState::Invalid { .. }));
    }

    #[test]
    fn unsigned_is_refused_only_when_required_and_untrust_removes_the_key() {
        let (dir, path) = workspace_with(".beast/hooks.toml", HOOKS);
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, false).is_ok());
        let error = enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).unwrap_err();
        assert!(error.contains("unsigned") && error.contains("require_signature"), "{error}");
        let signer = key(3);
        sign_manifest(&path, None, &signer).unwrap();
        let id = trust_key(dir.path(), &public(&signer), "ci", None).unwrap();
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).is_ok());
        assert_eq!(trusted_keys(dir.path()).len(), 1);
        assert!(untrust_key(dir.path(), &id).unwrap());
        assert!(!untrust_key(dir.path(), &id).unwrap());
        let error = enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).unwrap_err();
        assert!(error.contains("not in"), "{error}");
    }

    #[test]
    fn a_revoked_key_is_refused_even_when_trusted_and_a_damaged_list_refuses() {
        let (dir, path) = workspace_with(".beast/hooks.toml", HOOKS);
        let signer = key(5);
        sign_manifest(&path, None, &signer).unwrap();
        let id = trust_key(dir.path(), &public(&signer), "ci", None).unwrap();
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).is_ok());
        assert_eq!(revoke_key(dir.path(), &public(&signer), "leaked").unwrap(), id);
        assert_eq!(revoke_key(dir.path(), &id, "again").unwrap(), id);
        assert_eq!(revoked_keys(dir.path()).unwrap().len(), 1);
        let error = enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).unwrap_err();
        assert!(error.contains("revoked (leaked)"), "{error}");
        // It stays refused with the key still in the trust list or given on the command line.
        let state = signature_state(dir.path(), &path, None, Some(&public(&signer))).unwrap();
        assert!(matches!(state, SignatureState::Revoked { .. }));
        assert!(trust_key(dir.path(), &public(&signer), "", None).is_err());
        // The revocation list is not a trusted key.
        assert_eq!(trusted_keys(dir.path()).len(), 1);
        assert!(revoke_key(dir.path(), "nothex", "").is_err());
        std::fs::write(revoked_path(dir.path()), "{not json").unwrap();
        let error = enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).unwrap_err();
        assert!(error.contains("refused until it is fixed"), "{error}");
    }

    #[test]
    fn one_manifest_can_be_revoked_with_the_signature_requirement_off() {
        let (dir, path) = workspace_with(".beast/hooks.toml", HOOKS);
        let other = dir.path().join(".beast/plugins/p.toml");
        std::fs::create_dir_all(other.parent().unwrap()).unwrap();
        std::fs::write(&other, HOOKS).unwrap();
        // Unsigned and not required: loads, until this manifest is revoked.
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, false).is_ok());
        let digest = revoke_manifest(dir.path(), &path, None, "bad hook").unwrap();
        assert_eq!(revoke_manifest(dir.path(), &path, None, "again").unwrap(), digest);
        assert_eq!(revoked_manifests(dir.path()).unwrap().len(), 1);
        let error = enforce_signature(dir.path(), &path, ManifestKind::Hooks, false).unwrap_err();
        assert!(error.contains("revoked (bad hook)"), "{error}");
        assert!(matches!(
            signature_state(dir.path(), &path, None, None).unwrap(),
            SignatureState::ManifestRevoked { .. }
        ));
        // The same text as another kind, or another file kind, is another manifest.
        assert!(enforce_signature(dir.path(), &other, ManifestKind::Plugins, false).is_ok());
        // Changing the manifest makes it a different one; a key revocation is kept.
        std::fs::write(&path, HOOKS.replace("true", "false")).unwrap();
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, false).is_ok());
        let signer = key(8);
        revoke_key(dir.path(), &public(&signer), "leaked").unwrap();
        assert_eq!(revoked_manifests(dir.path()).unwrap().len(), 1);
        assert_eq!(revoked_keys(dir.path()).unwrap().len(), 1);
    }

    #[test]
    fn a_revoked_key_refuses_its_signature_even_when_signatures_are_not_required() {
        let (dir, path) = workspace_with(".beast/hooks.toml", HOOKS);
        let signer = key(9);
        sign_manifest(&path, None, &signer).unwrap();
        // Signed by a key nobody trusts, not required: fine.
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, false).is_ok());
        revoke_key(dir.path(), &public(&signer), "leaked").unwrap();
        let error = enforce_signature(dir.path(), &path, ManifestKind::Hooks, false).unwrap_err();
        assert!(error.contains("revoked (leaked)"), "{error}");
        // A damaged list refuses too, rather than letting a revoked key through.
        std::fs::write(revoked_path(dir.path()), "{not json").unwrap();
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, false).is_err());
    }

    #[test]
    fn an_expired_key_is_refused_with_its_date_and_a_future_expiry_is_trusted() {
        let (dir, path) = workspace_with(".beast/hooks.toml", HOOKS);
        let signer = key(10);
        sign_manifest(&path, None, &signer).unwrap();
        assert!(trust_key(dir.path(), &public(&signer), "", Some("tomorrow")).is_err());
        assert!(trust_key(dir.path(), &public(&signer), "", Some("2026-02-30")).is_err());
        trust_key(dir.path(), &public(&signer), "ci", Some("2999-12-31")).unwrap();
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).is_ok());
        trust_key(dir.path(), &public(&signer), "ci", Some("2000-01-01")).unwrap();
        let error = enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).unwrap_err();
        assert!(error.contains("trust expired on 2000-01-01"), "{error}");
        assert!(matches!(
            signature_state(dir.path(), &path, None, None).unwrap(),
            SignatureState::Expired { .. }
        ));
        // Expiry is about trust: with no requirement the manifest still loads.
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, false).is_ok());
        assert_eq!(trusted_keys(dir.path())[0].expires.as_deref(), Some("2000-01-01"));
    }

    #[test]
    fn a_rotated_out_key_is_refused_and_names_its_successor() {
        let (dir, path) = workspace_with(".beast/hooks.toml", HOOKS);
        let (old, new) = (key(11), key(12));
        sign_manifest(&path, None, &old).unwrap();
        let old_id = trust_key(dir.path(), &public(&old), "old", None).unwrap();
        assert!(rotate_key(dir.path(), &public(&new), &public(&old), "", None).is_err());
        assert!(rotate_key(dir.path(), &old_id, &public(&old), "", None).is_err());
        let (from, to) = rotate_key(dir.path(), &old_id, &public(&new), "new", None).unwrap();
        assert_eq!(from, old_id);
        let error = enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).unwrap_err();
        assert!(error.contains("rotated out") && error.contains(&to), "{error}");
        assert!(rotate_key(dir.path(), &old_id, &public(&key(13)), "", None).is_err());
        // Re-signing with the new key is trusted; the old key cannot be trusted again as is.
        sign_manifest(&path, None, &new).unwrap();
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).is_ok());
        assert!(trust_key(dir.path(), &public(&old), "", None).is_err());
        assert!(untrust_key(dir.path(), &old_id).unwrap());
        assert!(trust_key(dir.path(), &public(&old), "", None).is_ok());
    }

    #[test]
    fn expiry_is_judged_on_the_signing_day_and_an_undated_signature_on_today() {
        let (dir, path) = workspace_with(".beast/hooks.toml", HOOKS);
        let signer = key(20);
        // Signed while the key was valid (2000-06-01 <= 2000-12-31): still trusted now.
        sign_manifest_dated(&path, None, &signer, Some("2000-06-01")).unwrap();
        trust_key(dir.path(), &public(&signer), "ci", Some("2000-12-31")).unwrap();
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).is_ok());
        let text = std::fs::read_to_string(signature_path(&path)).unwrap();
        assert!(text.contains("\"signed_at\": \"2000-06-01\"") && text.contains("\"version\": 2"));
        // Signed after the key expired: refused, whatever today is.
        sign_manifest_dated(&path, None, &signer, Some("2001-01-01")).unwrap();
        let error = enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).unwrap_err();
        assert!(error.contains("trust expired on 2000-12-31"), "{error}");
        // An undated signature is judged on today, so the same key is expired for it.
        sign_manifest_dated(&path, None, &signer, None).unwrap();
        assert!(std::fs::read_to_string(signature_path(&path)).unwrap().contains("\"version\": 1"));
        assert!(matches!(
            signature_state(dir.path(), &path, None, None).unwrap(),
            SignatureState::Expired { .. }
        ));
        // `sign_manifest` dates it today, so a key valid through today is trusted.
        trust_key(dir.path(), &public(&signer), "ci", Some(&today())).unwrap();
        sign_manifest(&path, None, &signer).unwrap();
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).is_ok());
        assert!(sign_manifest_dated(&path, None, &signer, Some("2000-13-01")).is_err());
        // A rotated-out or revoked key is not rescued by an early date.
        sign_manifest_dated(&path, None, &signer, Some("2000-06-01")).unwrap();
        revoke_key(dir.path(), &public(&signer), "leaked").unwrap();
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, true)
            .unwrap_err()
            .contains("revoked (leaked)"));
    }

    #[test]
    fn a_future_signing_date_and_an_edited_date_are_refused() {
        let (dir, path) = workspace_with(".beast/hooks.toml", HOOKS);
        let signer = key(21);
        trust_key(dir.path(), &public(&signer), "ci", None).unwrap();
        sign_manifest_dated(&path, None, &signer, Some("2999-01-01")).unwrap();
        let error = enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).unwrap_err();
        assert!(error.contains("2999-01-01") && error.contains("future"), "{error}");
        assert!(matches!(
            signature_state(dir.path(), &path, None, Some(&public(&signer))).unwrap(),
            SignatureState::Invalid { .. }
        ));
        // Changing the date in the signature file breaks the signature.
        sign_manifest_dated(&path, None, &signer, Some("2000-06-01")).unwrap();
        let sig = signature_path(&path);
        let edited = std::fs::read_to_string(&sig).unwrap().replace("2000-06-01", "2000-06-02");
        std::fs::write(&sig, &edited).unwrap();
        let error = enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).unwrap_err();
        assert!(error.contains("changed after signing"), "{error}");
        // Removing the date (and lowering the version) does not turn it into a valid undated one.
        let stripped = edited.replace("\"signed_at\": \"2000-06-02\",", "").replace("2,", "1,");
        std::fs::write(&sig, stripped).unwrap();
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).is_err());
        // A version that does not match its date field is not a signature.
        sign_manifest_dated(&path, None, &signer, Some("2000-06-01")).unwrap();
        let mismatch =
            std::fs::read_to_string(&sig).unwrap().replace("\"version\": 2", "\"version\": 1");
        std::fs::write(&sig, mismatch).unwrap();
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, true)
            .unwrap_err()
            .contains("unsupported version"));
    }

    fn feed_file(dir: &Path, text: &str) -> PathBuf {
        let path = dir.join("feed.json");
        std::fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn a_revocation_feed_only_adds_and_a_malformed_one_is_refused_whole() {
        let (dir, path) = workspace_with(".beast/hooks.toml", HOOKS);
        let signer = key(22);
        sign_manifest(&path, None, &signer).unwrap();
        trust_key(dir.path(), &public(&signer), "ci", None).unwrap();
        let id = key_id(&signer.verifying_key().to_bytes());
        let digest = manifest_digest(&path, ManifestKind::Hooks).unwrap();
        revoke_key(dir.path(), &"ab".repeat(8), "first reason").unwrap();
        let before = std::fs::read_to_string(revoked_path(dir.path())).unwrap();
        let feed = feed_file(
            dir.path(),
            &format!(
                r#"{{"revoked": [{{"key_id": "{}", "reason": "ignored"}}, {{"key_id": "{id}", "reason": "leaked"}}, {{"key_id": "{}"}}],
                    "manifests": [{{"digest": "{digest}", "file": "hooks.toml", "reason": "bad"}}]}}"#,
                "AB".repeat(8),
                id.to_uppercase()
            ),
        );
        // Both the key and the manifest are refused only after the import.
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, true).is_ok());
        let report = import_revocations(dir.path(), &feed, false).unwrap();
        assert_eq!(
            report,
            RevocationImport {
                keys_added: 1,
                keys_already_revoked: 2,
                manifests_added: 1,
                manifests_already_revoked: 0,
                signature: SignatureState::Unsigned,
            }
        );
        let keys = revoked_keys(dir.path()).unwrap();
        assert_eq!(keys[0], RevokedKey { key_id: "ab".repeat(8), reason: "first reason".into() });
        assert_eq!(keys[1].key_id, id);
        assert_eq!(keys.len(), 2);
        // The old text is still all there: only an addition.
        let after = std::fs::read_to_string(revoked_path(dir.path())).unwrap();
        assert!(after.contains("first reason") && after.len() > before.len());
        assert!(enforce_signature(dir.path(), &path, ManifestKind::Hooks, false)
            .unwrap_err()
            .contains("revoked (bad)"));
        // Importing it again changes nothing.
        let again = import_revocations(dir.path(), &feed, false).unwrap();
        assert_eq!((again.keys_added, again.manifests_added), (0, 0));
        assert_eq!(std::fs::read_to_string(revoked_path(dir.path())).unwrap(), after);
        // A feed that removes nothing and an empty one leave the list alone.
        let empty = feed_file(dir.path(), "{}");
        assert_eq!(
            import_revocations(dir.path(), &empty, false).unwrap(),
            RevocationImport::default()
        );
        assert_eq!(std::fs::read_to_string(revoked_path(dir.path())).unwrap(), after);

        // One bad entry refuses the whole feed, including its good entries.
        for bad in [
            r#"{"revoked": [{"key_id": "1111111111111111"}, {"key_id": "short"}]}"#,
            r#"{"revoked": [{"key_id": "1111111111111111"}], "manifests": [{"digest": "xyz"}]}"#,
            r#"{"revoked": [{"key_id": "1111111111111111", "extra": 1}]}"#,
            r#"{"revoked": "1111111111111111"}"#,
            r#"["1111111111111111"]"#,
            "not json",
        ] {
            let feed = feed_file(dir.path(), bad);
            assert!(import_revocations(dir.path(), &feed, false).is_err(), "{bad}");
            assert_eq!(std::fs::read_to_string(revoked_path(dir.path())).unwrap(), after, "{bad}");
        }
        assert!(import_revocations(dir.path(), &dir.path().join("missing.json"), false).is_err());
        // A damaged existing list is not overwritten by a feed.
        std::fs::write(revoked_path(dir.path()), "{not json").unwrap();
        let good = feed_file(dir.path(), r#"{"revoked": [{"key_id": "1111111111111111"}]}"#);
        assert!(import_revocations(dir.path(), &good, false).is_err());
        assert_eq!(std::fs::read_to_string(revoked_path(dir.path())).unwrap(), "{not json");
    }

    /// A publisher workspace that revoked one key and one manifest, and its signed feed.
    fn signed_feed(publisher_key: &SigningKey) -> (tempfile::TempDir, PathBuf) {
        let publisher = tempfile::tempdir().unwrap();
        revoke_key(publisher.path(), &"cd".repeat(8), "leaked").unwrap();
        let hooks = publisher.path().join("hooks.toml");
        std::fs::write(&hooks, HOOKS).unwrap();
        revoke_manifest(publisher.path(), &hooks, Some(ManifestKind::Hooks), "bad").unwrap();
        let out = publisher.path().join("feed.json");
        let exported = export_revocations(publisher.path(), &out, publisher_key).unwrap();
        assert_eq!((exported.keys, exported.manifests), (1, 1));
        assert_eq!(exported.signature_file, signature_path(&out));
        (publisher, out)
    }

    #[test]
    fn a_signed_feed_is_imported_only_from_a_trusted_key_when_signatures_are_required() {
        let publisher_key = key(31);
        let (_publisher, feed) = signed_feed(&publisher_key);
        let consumer = tempfile::tempdir().unwrap();
        let list = revoked_path(consumer.path());

        // Required, no trusted key yet: the good signature is not enough.
        let error = import_revocations(consumer.path(), &feed, true).unwrap_err().to_string();
        assert!(error.contains("not in") && error.contains("nothing was imported"), "{error}");
        assert!(!list.exists());

        // Trusted: imported, and the report says which key vouched for it.
        trust_key(consumer.path(), &public(&publisher_key), "publisher", None).unwrap();
        let report = import_revocations(consumer.path(), &feed, true).unwrap();
        assert_eq!((report.keys_added, report.manifests_added), (1, 1));
        assert!(report.signature.is_trusted());
        assert_eq!(revoked_keys(consumer.path()).unwrap()[0].key_id, "cd".repeat(8));
    }

    #[test]
    fn an_unsigned_or_tampered_feed_is_refused_when_required_and_a_tampered_one_always() {
        let publisher_key = key(32);
        let (_publisher, feed) = signed_feed(&publisher_key);
        let consumer = tempfile::tempdir().unwrap();
        trust_key(consumer.path(), &public(&publisher_key), "publisher", None).unwrap();
        let list = revoked_path(consumer.path());

        // Unsigned: refused when required, merged when not.
        let unsigned = consumer.path().join("unsigned.json");
        std::fs::copy(&feed, &unsigned).unwrap();
        let error = import_revocations(consumer.path(), &unsigned, true).unwrap_err().to_string();
        assert!(error.contains("unsigned") && error.contains("require_signature"), "{error}");
        assert!(!list.exists());

        // Tampered after signing: refused with the flag on or off, nothing written.
        let tampered = consumer.path().join("tampered.json");
        std::fs::copy(&feed, &tampered).unwrap();
        std::fs::copy(signature_path(&feed), signature_path(&tampered)).unwrap();
        let text = std::fs::read_to_string(&tampered).unwrap();
        std::fs::write(&tampered, text.replace("leaked", "stale")).unwrap();
        for require in [true, false] {
            let error =
                import_revocations(consumer.path(), &tampered, require).unwrap_err().to_string();
            assert!(error.contains("does not match"), "{error}");
        }
        // A signature for a manifest of another kind does not vouch for a feed.
        let as_hooks = consumer.path().join("hooks.toml");
        std::fs::copy(&feed, &as_hooks).unwrap();
        sign_manifest(&as_hooks, Some(ManifestKind::Hooks), &publisher_key).unwrap();
        std::fs::copy(signature_path(&as_hooks), signature_path(&feed)).unwrap();
        assert!(import_revocations(consumer.path(), &feed, true).is_err());
        assert!(!list.exists());

        // Not required: the unsigned feed is merged.
        let report = import_revocations(consumer.path(), &unsigned, false).unwrap();
        assert_eq!((report.keys_added, report.signature.is_trusted()), (1, false));
    }

    #[test]
    fn a_feed_by_an_expired_rotated_out_or_revoked_key_is_refused() {
        let old = key(33);
        let (_publisher, feed) = signed_feed(&old);
        let consumer = tempfile::tempdir().unwrap();
        let list = revoked_path(consumer.path());

        trust_key(consumer.path(), &public(&old), "old", Some("2000-01-01")).unwrap();
        // Signed today, so a key that expired in 2000 does not vouch for it.
        let error = import_revocations(consumer.path(), &feed, true).unwrap_err().to_string();
        assert!(error.contains("expired"), "{error}");

        trust_key(consumer.path(), &public(&old), "old", None).unwrap();
        rotate_key(consumer.path(), &public(&old), &public(&key(34)), "new", None).unwrap();
        let error = import_revocations(consumer.path(), &feed, true).unwrap_err().to_string();
        assert!(error.contains("rotated out"), "{error}");
        assert!(!list.exists());

        // A revoked key is refused whether or not signatures are required.
        revoke_key(consumer.path(), &public(&old), "stolen").unwrap();
        for require in [true, false] {
            let error = import_revocations(consumer.path(), &feed, require).unwrap_err();
            assert!(error.to_string().contains("revoked (stolen)"), "{error}");
        }
        assert_eq!(revoked_keys(consumer.path()).unwrap().len(), 1);
    }

    #[test]
    fn exporting_refuses_a_damaged_list() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(TRUST_DIR)).unwrap();
        std::fs::write(revoked_path(dir.path()), "{not json").unwrap();
        let out = dir.path().join("feed.json");
        assert!(export_revocations(dir.path(), &out, &key(35)).is_err());
        assert!(!out.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_must_be_mode_600_and_keygen_writes_one() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("signer.key");
        let public_hex = generate_key(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let loaded = load_signing_key_file(&path).unwrap();
        assert_eq!(public(&loaded), public_hex);
        assert!(matches!(generate_key(&path), Err(BeastError::Conflict(_))));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let error = load_signing_key_file(&path).unwrap_err().to_string();
        assert!(
            error.contains("chmod 600")
                && !error.contains(&std::fs::read_to_string(&path).unwrap().trim().to_string()),
            "{error}"
        );
    }

    #[test]
    fn a_key_env_takes_a_name_not_a_key() {
        let literal = "ab".repeat(32);
        let error = load_signing_key_env(&literal).unwrap_err().to_string();
        assert!(error.contains("NAME") && !error.contains(&literal));
        assert!(load_signing_key_env("BEAST_TEST_UNSET_KEY_VAR").is_err());
    }

    #[test]
    fn the_importer_skips_secrets_references_and_remote_servers() {
        let json = r#"{"mcpServers": {
            "files": {"command": "mcp-files", "args": ["--root", "."],
                      "env": {"LOG_LEVEL": "info", "GITHUB_TOKEN": "ghp_abcdefghijklmnop1234", "HOME_DIR": "${HOME}"},
                      "alwaysAllow": ["read"]},
            "web": {"url": "https://example.com/mcp"},
            "shell": {"command": "bash", "args": ["-c", "x"]}
        }}"#;
        let report = import_mcp_json(json, &[]).unwrap();
        assert_eq!(report.imported.len(), 1);
        let entry = &report.imported[0];
        assert_eq!(entry.name, "files");
        assert_eq!(entry.env.keys().collect::<Vec<_>>(), ["LOG_LEVEL"]);
        let skipped: Vec<_> =
            report.skipped.iter().map(|s| (s.server.as_str(), s.item.as_str())).collect();
        assert!(skipped.contains(&("files", "env GITHUB_TOKEN")));
        assert!(skipped.contains(&("files", "env HOME_DIR")));
        assert!(skipped.contains(&("files", "field alwaysAllow")));
        assert!(skipped.contains(&("web", "server")));
        assert!(skipped.contains(&("shell", "server")));
        assert!(!serde_json::to_string(&report).unwrap().contains("ghp_abcdefghijklmnop1234"));
        // Existing names are not imported twice.
        assert!(import_mcp_json(json, &["files".to_string()]).unwrap().imported.is_empty());
    }

    #[test]
    fn written_entries_load_back_and_a_hand_written_secret_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let report = import_mcp_json(
            r#"{"mcpServers": {"a": {"command": "srv", "env": {"MODE": "x"}}}}"#,
            &[],
        )
        .unwrap();
        assert!(!write_imported(dir.path(), &report).unwrap());
        let loaded = load_mcp_servers(dir.path(), false).unwrap();
        assert_eq!(loaded, report.imported);
        assert!(write_imported(dir.path(), &report).is_err());
        std::fs::write(
            dir.path().join(MCP_CONFIG),
            "[[server]]\nname = \"b\"\nprogram = \"srv\"\n[server.env]\nAPI_TOKEN = \"hunter2hunter2\"\n",
        )
        .unwrap();
        assert!(load_mcp_servers(dir.path(), false)
            .unwrap_err()
            .to_string()
            .contains("looks like a secret"));
    }

    #[test]
    fn mcp_config_obeys_require_signature_and_exec() {
        let (dir, path) =
            workspace_with(MCP_CONFIG, "[[server]]\nname = \"a\"\nprogram = \"srv\"\n");
        assert!(load_mcp_servers(dir.path(), false).is_ok());
        assert!(matches!(load_mcp_servers(dir.path(), true), Err(BeastError::PermissionDenied(_))));
        let signer = key(4);
        sign_manifest(&path, None, &signer).unwrap();
        trust_key(dir.path(), &public(&signer), "", None).unwrap();
        assert_eq!(load_mcp_servers(dir.path(), true).unwrap().len(), 1);
        let mut policy = Policy::workspace_default(dir.path().to_path_buf());
        assert!(mcp_server_for(dir.path(), true, &policy, "a").is_ok());
        policy.allow.retain(|capability| *capability != Capability::Exec);
        policy.deny.push(Capability::Exec);
        assert!(mcp_server_for(dir.path(), true, &policy, "a").is_err());
    }
}
