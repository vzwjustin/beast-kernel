//! Local event store.
//!
//! Sessions are an append-only hash chain plus relational rows for memories,
//! checkpoints, jobs, and certificates. Replay reads the chain. It does not
//! re-execute model calls.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use beast_kernel::{
    chain_hash, now_rfc3339, sha256_hex, AgentState, BeastError, Event, EvidenceCertificate,
    MemoryClass, MemoryRecord, Result, Task, VerificationState,
};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The layout version this build writes and reads: the `schema` row of `meta`.
/// Every database made so far is version 1. Raise it only together with an entry
/// in [`MIGRATIONS`] that carries older databases forward.
pub const SCHEMA_VERSION: u32 = 1;

/// `MIGRATIONS[n]` is the SQL that turns a version `n + 1` database into version
/// `n + 2`. It is empty because no layout change has shipped since version 1.
const MIGRATIONS: &[&str] = &[];

/// The version a database file records, or `None` for a file with no `meta`
/// table (a new, empty database).
///
/// # Errors
/// When the file is not a database, or its version is not a number from 1 up to
/// [`SCHEMA_VERSION`]. A database from a newer build is refused, not opened.
fn stored_schema_version(conn: &Connection) -> Result<Option<u32>> {
    let has_meta: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'meta'",
            [],
            |row| row.get(0),
        )
        .map_err(storage)?;
    if has_meta == 0 {
        return Ok(None);
    }
    let text: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = 'schema'", [], |row| row.get(0))
        .map(Some)
        .or_else(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })
        .map_err(storage)?;
    let Some(text) = text else { return Ok(None) };
    match text.trim().parse::<u32>() {
        Ok(0) | Err(_) => Err(BeastError::Storage(format!(
            "this database records schema version {text:?}, which is not a version number; \
             it is not a database this build can open"
        ))),
        Ok(found) if found > SCHEMA_VERSION => Err(BeastError::Storage(format!(
            "this database has schema version {found}, but this build of beast only reads up to \
             version {SCHEMA_VERSION}. Use the beast that wrote it, or a newer one. \
             The file was not changed"
        ))),
        Ok(found) => Ok(Some(found)),
    }
}

/// Bring a database at version `from` up to `to` by running `steps` in order,
/// each in one transaction with the `meta` row updated, so a failed step leaves
/// the database at the last version that completed.
fn migrate(conn: &Connection, from: u32, to: u32, steps: &[&str]) -> Result<()> {
    if steps.len() as u64 + 1 != u64::from(to) {
        return Err(BeastError::Storage(format!(
            "schema {to} needs {} migration steps, found {}",
            to.saturating_sub(1),
            steps.len()
        )));
    }
    for version in from..to {
        let sql = steps[version as usize - 1];
        let tx = conn.unchecked_transaction().map_err(storage)?;
        tx.execute_batch(sql).map_err(|error| {
            BeastError::Storage(format!(
                "migrating the database from schema {version} to {} failed: {error}",
                version + 1
            ))
        })?;
        tx.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'schema'",
            params![(version + 1).to_string()],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)?;
    }
    Ok(())
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT OR IGNORE INTO meta(key, value) VALUES ('schema', '1');
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL,
    workspace TEXT NOT NULL,
    parent_id TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS memories (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    class TEXT NOT NULL,
    body TEXT NOT NULL,
    source TEXT NOT NULL,
    source_hash TEXT,
    scope TEXT NOT NULL,
    confidence REAL NOT NULL,
    verification TEXT NOT NULL,
    mandatory INTEGER NOT NULL,
    invalidated INTEGER NOT NULL,
    invalidation_reason TEXT,
    created_at TEXT NOT NULL,
    symbols TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    objective TEXT NOT NULL,
    profile TEXT NOT NULL,
    status TEXT NOT NULL,
    acceptance TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS blobs (
    hash TEXT PRIMARY KEY,
    bytes BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS checkpoints (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    files_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS certificates (
    task_id TEXT PRIMARY KEY,
    body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS claims (
    path TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    command TEXT NOT NULL,
    state TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS model_stats (
    model_id TEXT PRIMARY KEY,
    attempts INTEGER NOT NULL,
    successes INTEGER NOT NULL,
    total_latency_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS session_leases (
    session_id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    expires_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    parent_session TEXT NOT NULL,
    session_id TEXT,
    role TEXT NOT NULL,
    task TEXT NOT NULL,
    state TEXT NOT NULL,
    worktree TEXT,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS lessons (
    id TEXT PRIMARY KEY,
    root_cause TEXT NOT NULL,
    invariant_text TEXT NOT NULL,
    signature TEXT NOT NULL,
    test_name TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS workers (
    id TEXT PRIMARY KEY,
    addr TEXT NOT NULL,
    capabilities TEXT NOT NULL,
    max_jobs INTEGER NOT NULL,
    registered_ms INTEGER NOT NULL,
    last_heartbeat_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS remote_jobs (
    id TEXT PRIMARY KEY,
    worker_id TEXT NOT NULL,
    state TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_ms INTEGER NOT NULL
);
"#;

/// A job this coordinator sent to a worker. `state` is `running` until the
/// submit ends it as `succeeded`, `failed` or `cancelled`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteJobRow {
    pub id: String,
    pub worker_id: String,
    pub state: String,
    pub detail: String,
    pub created_ms: u64,
}

/// A worker a coordinator knows about: where it listens, what it said it can
/// run, how many jobs it takes at once, and when it last answered.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkerRow {
    pub id: String,
    pub addr: String,
    pub capabilities: Vec<String>,
    pub max_jobs: u32,
    pub registered_ms: u64,
    pub last_heartbeat_ms: u64,
}

impl WorkerRow {
    /// Whether the last heartbeat is within `ttl_ms` of `now_ms`. A heartbeat
    /// dated in the future (a clock that moved back) counts as live, so a
    /// registry is never emptied by a clock step.
    #[must_use]
    pub fn is_live(&self, now_ms: u64, ttl_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_heartbeat_ms) <= ttl_ms
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionRow {
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
    pub provider: String,
    pub model: String,
    pub status: String,
    pub workspace: String,
    pub parent_id: Option<String>,
}

/// One child run started by a parent session.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentRow {
    pub id: String,
    pub parent_session: String,
    pub session_id: Option<String>,
    pub role: String,
    pub task: String,
    pub state: String,
    pub worktree: Option<String>,
    pub detail: String,
    pub created_at: String,
    pub updated_at: String,
}

const AGENT_COLUMNS: &str =
    "id, parent_session, session_id, role, task, state, worktree, detail, created_at, updated_at";

fn agent_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentRow> {
    Ok(AgentRow {
        id: row.get(0)?,
        parent_session: row.get(1)?,
        session_id: row.get(2)?,
        role: row.get(3)?,
        task: row.get(4)?,
        state: row.get(5)?,
        worktree: row.get(6)?,
        detail: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobRow {
    pub id: String,
    pub session_id: String,
    pub command: String,
    pub state: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lesson {
    pub id: String,
    pub root_cause: String,
    pub invariant_text: String,
    pub signature: String,
    pub test_name: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelStatRow {
    pub model_id: String,
    pub attempts: u32,
    pub successes: u32,
    pub total_latency_ms: u64,
}

pub struct Store {
    conn: Mutex<Connection>,
}

/// `export_session` writes `session`, `events`, and `memories`.
/// This store round-trips the session row and its event chain.
#[derive(Deserialize)]
struct SessionExport {
    session: SessionRow,
    events: Vec<Event>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path).map_err(storage)?;
        // Look at the version before touching anything, so a database from a
        // newer build is refused unmodified.
        let found = stored_schema_version(&conn)?;
        conn.execute_batch(SCHEMA).map_err(storage)?;
        if let Some(found) = found {
            migrate(&conn, found, SCHEMA_VERSION, MIGRATIONS)?;
        }
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")
            .map_err(storage)?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    /// Open an existing database for reading only, for a viewer that follows a
    /// run it does not own.
    ///
    /// The connection is opened with `SQLITE_OPEN_READ_ONLY` and `query_only`, so
    /// no write can reach the database through it, and it neither creates the
    /// file nor applies the schema or a migration. A write method of this store
    /// returns an error. Reading a database in WAL mode may create the `-shm`
    /// file beside it; that file holds no session data. A writer in another
    /// process can keep committing while this store reads.
    ///
    /// # Errors
    /// When the file does not exist, is not a database, or records a schema
    /// version newer than this build reads.
    pub fn open_read_only(path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(storage)?;
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(storage)?;
        stored_schema_version(&conn)?;
        conn.execute_batch("PRAGMA query_only = ON;").map_err(storage)?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| BeastError::Storage("store lock poisoned".into()))
    }

    pub fn create_session(&self, session: &SessionRow) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO sessions (id, created_at, updated_at, provider, model, status, workspace, parent_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                session.id,
                session.created_at,
                session.updated_at,
                session.provider,
                session.model,
                session.status,
                session.workspace,
                session.parent_id
            ],
        )
        .map_err(storage)?;
        Ok(())
    }

    pub fn update_session(
        &self,
        id: &str,
        status: &str,
        model: &str,
        provider: &str,
    ) -> Result<()> {
        let conn = self.lock()?;
        let updated = now_rfc3339();
        let changed = conn
            .execute(
                "UPDATE sessions SET status = ?1, model = ?2, provider = ?3, updated_at = ?4 WHERE id = ?5",
                params![status, model, provider, updated, id],
            )
            .map_err(storage)?;
        if changed == 0 {
            return Err(BeastError::NotFound(format!("session {id}")));
        }
        Ok(())
    }

    pub fn session(&self, id: &str) -> Result<SessionRow> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, created_at, updated_at, provider, model, status, workspace, parent_id FROM sessions WHERE id = ?1",
            params![id],
            map_session,
        )
        .map_err(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => BeastError::NotFound(format!("session {id}")),
            other => storage(other),
        })
    }

    pub fn list_sessions(&self) -> Result<Vec<SessionRow>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT id, created_at, updated_at, provider, model, status, workspace, parent_id FROM sessions ORDER BY created_at")
            .map_err(storage)?;
        let rows = stmt
            .query_map([], map_session)
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        Ok(rows)
    }

    /// Sessions whose workspace string equals `workspace`, in `list_sessions` order.
    ///
    /// Matching is the whole string. A prefix or a parent directory does not match.
    /// An empty workspace returns an empty vec. This does not create sessions or
    /// rewrite events.
    pub fn sessions_in_workspace(&self, workspace: &str) -> Result<Vec<SessionRow>> {
        if workspace.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self
            .list_sessions()?
            .into_iter()
            .filter(|session| session.workspace == workspace)
            .collect())
    }

    pub fn append_event(
        &self,
        session_id: &str,
        kind: &str,
        payload: serde_json::Value,
    ) -> Result<Event> {
        let payload = redacted_event_payload(&payload)?;
        let mut conn = self.lock()?;
        // The write lock is taken before the read. A transaction that reads
        // first and writes later fails with "database is locked" as soon as
        // another process commits in between, and no wait can save it.
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(storage)?;
        let prev = match tx.query_row(
            "SELECT hash FROM events WHERE session_id = ?1 ORDER BY id DESC LIMIT 1",
            params![session_id],
            |row| row.get::<_, String>(0),
        ) {
            Ok(hash) => hash,
            Err(rusqlite::Error::QueryReturnedNoRows) => "genesis".into(),
            // Any other failure must not start a second chain at `genesis`.
            Err(error) => return Err(storage(error)),
        };
        let hash = chain_hash(&prev, &payload);
        let ts = now_rfc3339();
        tx.execute(
            "INSERT INTO events (session_id, ts, kind, payload, prev_hash, hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![session_id, ts, kind, payload.to_string(), prev, hash],
        )
        .map_err(storage)?;
        let id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);
        tx.execute("UPDATE sessions SET updated_at = ?1 WHERE id = ?2", params![ts, session_id])
            .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(Event {
            id,
            session_id: session_id.to_string(),
            ts,
            kind: kind.to_string(),
            payload,
            prev_hash: prev,
            hash,
        })
    }

    pub fn events(&self, session_id: &str) -> Result<Vec<Event>> {
        self.events_after(session_id, 0)
    }

    /// Events of `session_id` whose row id is greater than `after_id`, in order.
    ///
    /// Row ids only grow, so a follower that keeps the id of the last event it
    /// saw reads each event once. `0` returns every event.
    pub fn events_after(&self, session_id: &str, after_id: u64) -> Result<Vec<Event>> {
        let after = i64::try_from(after_id).unwrap_or(i64::MAX);
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, session_id, ts, kind, payload, prev_hash, hash FROM events WHERE session_id = ?1 AND id > ?2 ORDER BY id",
            )
            .map_err(storage)?;
        let rows = stmt
            .query_map(params![session_id, after], |row| {
                let payload: String = row.get(4)?;
                let id: i64 = row.get(0)?;
                Ok(Event {
                    id: u64::try_from(id).unwrap_or(0),
                    session_id: row.get(1)?,
                    ts: row.get(2)?,
                    kind: row.get(3)?,
                    payload: serde_json::from_str(&payload).unwrap_or(serde_json::Value::Null),
                    prev_hash: row.get(5)?,
                    hash: row.get(6)?,
                })
            })
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        Ok(rows)
    }

    /// Estimated cost, in millionths of a dollar, that model replies stamped
    /// at or after `since` added across every session in this database.
    ///
    /// Each `model_response` event carries its session's running total, so a
    /// reply's cost is its total less the one before it. `since` is a
    /// `now_rfc3339` string. Imported sessions are skipped: their events keep
    /// the time of the run they were copied from.
    pub fn cost_since(&self, since: &str) -> Result<u64> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT session_id, ts, json_extract(payload, '$.usage.estimated_cost_micros')
                 FROM events
                 WHERE kind = 'model_response' AND session_id NOT LIKE 'imported:%'
                 ORDER BY session_id, id",
            )
            .map_err(storage)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                ))
            })
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        let mut total = 0u64;
        let mut previous: Option<(String, u64)> = None;
        for (session, ts, cost) in rows {
            let cost = cost.and_then(|cost| u64::try_from(cost).ok()).unwrap_or(0);
            let before = match &previous {
                Some((last, running)) if *last == session => *running,
                _ => 0,
            };
            if ts.as_str() >= since {
                total = total.saturating_add(cost.saturating_sub(before));
            }
            previous = Some((session, cost.max(before)));
        }
        Ok(total)
    }

    /// Counts of events in `session_id`, grouped by kind and sorted by kind.
    ///
    /// A missing session returns the same not-found error as `session`. An
    /// existing session with no events returns an empty vec. This does not
    /// rewrite events.
    pub fn event_kind_counts(&self, session_id: &str) -> Result<Vec<(String, u64)>> {
        self.session(session_id)?;
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT kind, COUNT(*) FROM events WHERE session_id = ?1 GROUP BY kind ORDER BY kind",
            )
            .map_err(storage)?;
        let rows = stmt
            .query_map(params![session_id], |row| Ok((row.get(0)?, row.get::<_, i64>(1)? as u64)))
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        Ok(rows)
    }

    pub fn verify_chain(&self, session_id: &str) -> Result<()> {
        ensure_chain(&self.events(session_id)?)
    }

    /// Replay an exported session under a new id.
    ///
    /// Accepts the `session` and `events` object `export_session` writes.
    /// Extra keys such as `memories` are ignored. The inserted id is
    /// `imported:` plus the exported id, so an existing id is not replaced.
    /// Events are written only after every `prev_hash` and `hash` matches
    /// `chain_hash` recomputed from the exported payloads, starting at
    /// `genesis`. A mismatch leaves the destination without that session.
    pub fn import_session_export(&self, value: &serde_json::Value) -> Result<String> {
        let export: SessionExport = serde::Deserialize::deserialize(value)
            .map_err(|error| BeastError::Storage(error.to_string()))?;
        ensure_chain(&export.events)?;
        let id = format!("imported:{}", export.session.id);
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage)?;
        tx.execute(
            "INSERT INTO sessions (id, created_at, updated_at, provider, model, status, workspace, parent_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id,
                export.session.created_at,
                export.session.updated_at,
                export.session.provider,
                export.session.model,
                export.session.status,
                export.session.workspace,
                export.session.parent_id
            ],
        )
        .map_err(storage)?;
        for event in &export.events {
            tx.execute(
                "INSERT INTO events (session_id, ts, kind, payload, prev_hash, hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    id,
                    event.ts,
                    event.kind,
                    event.payload.to_string(),
                    event.prev_hash,
                    event.hash
                ],
            )
            .map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(id)
    }

    pub fn put_memory(&self, memory: &MemoryRecord) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR REPLACE INTO memories (
                id, session_id, class, body, source, source_hash, scope, confidence, verification,
                mandatory, invalidated, invalidation_reason, created_at, symbols
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                memory.id,
                memory.session_id,
                serde_json::to_string(&memory.class).unwrap_or_else(|_| "\"fact\"".into()),
                memory.body,
                memory.source,
                memory.source_hash,
                memory.scope,
                memory.confidence,
                serde_json::to_string(&memory.verification)
                    .unwrap_or_else(|_| "\"unverified\"".into()),
                i64::from(memory.mandatory),
                i64::from(memory.invalidated),
                memory.invalidation_reason,
                memory.created_at,
                serde_json::to_string(&memory.symbols).unwrap_or_else(|_| "[]".into())
            ],
        )
        .map_err(storage)?;
        Ok(())
    }

    pub fn memories(
        &self,
        session_id: &str,
        include_invalidated: bool,
    ) -> Result<Vec<MemoryRecord>> {
        let conn = self.lock()?;
        let sql = if include_invalidated {
            "SELECT id, session_id, class, body, source, source_hash, scope, confidence, verification, mandatory, invalidated, invalidation_reason, created_at, symbols FROM memories WHERE session_id = ?1 ORDER BY created_at"
        } else {
            "SELECT id, session_id, class, body, source, source_hash, scope, confidence, verification, mandatory, invalidated, invalidation_reason, created_at, symbols FROM memories WHERE session_id = ?1 AND invalidated = 0 ORDER BY created_at"
        };
        let mut stmt = conn.prepare(sql).map_err(storage)?;
        let rows = stmt
            .query_map(params![session_id], map_memory)
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        Ok(rows)
    }

    pub fn contradict_memory(&self, id: &str, observation: &str) -> Result<()> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE memories SET verification = ?1, invalidation_reason = ?2, invalidated = 0 WHERE id = ?3",
                params![
                    serde_json::to_string(&VerificationState::Contradicted).unwrap_or_default(),
                    observation,
                    id
                ],
            )
            .map_err(storage)?;
        if changed == 0 {
            return Err(BeastError::NotFound(format!("memory {id}")));
        }
        Ok(())
    }

    pub fn save_checkpoint(&self, session_id: &str, files: &[(String, Vec<u8>)]) -> Result<String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage)?;
        let mut map = serde_json::Map::new();
        for (path, bytes) in files {
            let hash = sha256_hex(bytes);
            tx.execute(
                "INSERT OR IGNORE INTO blobs (hash, bytes) VALUES (?1, ?2)",
                params![hash, bytes],
            )
            .map_err(storage)?;
            map.insert(path.clone(), serde_json::Value::String(hash));
        }
        let id = Uuid::new_v4().to_string();
        let created = now_rfc3339();
        tx.execute(
            "INSERT INTO checkpoints (id, session_id, created_at, files_json) VALUES (?1, ?2, ?3, ?4)",
            params![id, session_id, created, serde_json::Value::Object(map).to_string()],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(id)
    }

    pub fn latest_checkpoint(&self, session_id: &str) -> Result<Option<String>> {
        let conn = self.lock()?;
        let id = conn
            .query_row(
                "SELECT id FROM checkpoints WHERE session_id = ?1 ORDER BY created_at DESC LIMIT 1",
                params![session_id],
                |row| row.get::<_, String>(0),
            )
            .ok();
        Ok(id)
    }

    pub fn restore_checkpoint(&self, checkpoint_id: &str, workspace: &Path) -> Result<Vec<String>> {
        let conn = self.lock()?;
        let files_json: String = conn
            .query_row(
                "SELECT files_json FROM checkpoints WHERE id = ?1",
                params![checkpoint_id],
                |row| row.get(0),
            )
            .map_err(|_| BeastError::NotFound(format!("checkpoint {checkpoint_id}")))?;
        let files: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&files_json)
                .map_err(|error| BeastError::Storage(error.to_string()))?;
        let mut restored = Vec::new();
        for (relative, hash) in files {
            let Some(hash) = hash.as_str() else {
                continue;
            };
            let bytes: Vec<u8> = conn
                .query_row("SELECT bytes FROM blobs WHERE hash = ?1", params![hash], |row| {
                    row.get(0)
                })
                .map_err(|_| BeastError::Storage(format!("missing blob {hash}")))?;
            let path = beast_kernel::resolve_in_workspace(workspace, Path::new(&relative))
                .map_err(BeastError::PermissionDenied)?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&path, bytes)?;
            restored.push(relative);
        }
        Ok(restored)
    }

    /// Relative paths stored for `checkpoint_id`, sorted.
    ///
    /// A missing id is an error. This does not restore files or rewrite events.
    pub fn checkpoint_paths(&self, checkpoint_id: &str) -> Result<Vec<String>> {
        let conn = self.lock()?;
        let files_json: String = conn
            .query_row(
                "SELECT files_json FROM checkpoints WHERE id = ?1",
                params![checkpoint_id],
                |row| row.get(0),
            )
            .map_err(|_| BeastError::NotFound(format!("checkpoint {checkpoint_id}")))?;
        let files: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&files_json)
                .map_err(|error| BeastError::Storage(error.to_string()))?;
        let mut paths: Vec<String> = files.keys().cloned().collect();
        paths.sort();
        Ok(paths)
    }

    /// Paths stored only in `left`, then paths stored only in `right`.
    ///
    /// Paths present in both checkpoints are omitted. A missing id is an error.
    /// This does not restore files or rewrite events.
    pub fn checkpoint_path_diff(
        &self,
        left: &str,
        right: &str,
    ) -> Result<(Vec<String>, Vec<String>)> {
        let left_paths = self.checkpoint_paths(left)?;
        let right_paths = self.checkpoint_paths(right)?;
        Ok((
            paths_absent_from(&left_paths, &right_paths),
            paths_absent_from(&right_paths, &left_paths),
        ))
    }

    pub fn save_certificate(&self, certificate: &EvidenceCertificate) -> Result<()> {
        let conn = self.lock()?;
        let body = serde_json::to_string(certificate)
            .map_err(|error| BeastError::Storage(error.to_string()))?;
        conn.execute(
            "INSERT OR REPLACE INTO certificates (task_id, body) VALUES (?1, ?2)",
            params![certificate.task_id, body],
        )
        .map_err(storage)?;
        Ok(())
    }

    pub fn certificate(&self, task_id: &str) -> Result<Option<EvidenceCertificate>> {
        let conn = self.lock()?;
        let body = conn
            .query_row(
                "SELECT body FROM certificates WHERE task_id = ?1",
                params![task_id],
                |row| row.get::<_, String>(0),
            )
            .ok();
        match body {
            Some(body) => {
                let certificate = serde_json::from_str(&body)
                    .map_err(|error| BeastError::Storage(error.to_string()))?;
                Ok(Some(certificate))
            }
            None => Ok(None),
        }
    }

    pub fn put_task(&self, task: &Task) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR REPLACE INTO tasks (id, session_id, objective, profile, status, acceptance) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                task.id,
                task.session_id,
                task.objective,
                serde_json::to_string(&task.profile).unwrap_or_default(),
                serde_json::to_string(&task.status).unwrap_or_default(),
                serde_json::to_string(&task.acceptance).unwrap_or_else(|_| "[]".into())
            ],
        )
        .map_err(storage)?;
        Ok(())
    }

    /// Take or extend the lease that marks a session as being driven.
    ///
    /// One statement decides it, so two connections cannot both win. The
    /// lease is granted when no one holds it, when `owner` already holds it,
    /// or when the holder's lease expired at or before `now_ms`. Otherwise
    /// the error names the remaining time and nothing is written.
    pub fn acquire_session_lease(
        &self,
        session_id: &str,
        owner: &str,
        now_ms: u128,
        ttl_ms: u64,
    ) -> Result<()> {
        let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let expires = now.saturating_add(i64::try_from(ttl_ms).unwrap_or(i64::MAX));
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "INSERT INTO session_leases (session_id, owner, expires_ms) VALUES (?1, ?2, ?3)
                 ON CONFLICT(session_id) DO UPDATE SET owner = excluded.owner, expires_ms = excluded.expires_ms
                 WHERE session_leases.owner = excluded.owner OR session_leases.expires_ms <= ?4",
                params![session_id, owner, expires, now],
            )
            .map_err(storage)?;
        if changed == 1 {
            return Ok(());
        }
        let held_until: i64 = conn
            .query_row(
                "SELECT expires_ms FROM session_leases WHERE session_id = ?1",
                params![session_id],
                |row| row.get(0),
            )
            .map_err(storage)?;
        Err(BeastError::Invalid(format!(
            "session {session_id} is held by another run for up to {} more ms",
            held_until.saturating_sub(now)
        )))
    }

    /// Drop the lease if `owner` still holds it. Another owner's lease is left alone.
    pub fn release_session_lease(&self, session_id: &str, owner: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM session_leases WHERE session_id = ?1 AND owner = ?2",
            params![session_id, owner],
        )
        .map_err(storage)?;
        Ok(())
    }

    /// Every task whose session was recorded in `workspace`, oldest session first.
    pub fn tasks_in_workspace(&self, workspace: &str) -> Result<Vec<Task>> {
        let sessions = self.sessions_in_workspace(workspace)?;
        let mut tasks = Vec::new();
        for session in sessions {
            // A forked or imported session has no task row. Any other failure
            // is a store that cannot answer, and the listing must not hide it.
            match self.task_for_session(&session.id) {
                Ok(task) => tasks.push(task),
                Err(BeastError::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(tasks)
    }

    /// The most recently written task of a session.
    pub fn task_for_session(&self, session_id: &str) -> Result<Task> {
        let conn = self.lock()?;
        let (id, objective, profile, status, acceptance): (String, String, String, String, String) =
            conn.query_row(
                "SELECT id, objective, profile, status, acceptance FROM tasks WHERE session_id = ?1 ORDER BY rowid DESC LIMIT 1",
                params![session_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            )
            .map_err(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => {
                    BeastError::NotFound(format!("task for session {session_id}"))
                }
                other => storage(other),
            })?;
        let invalid = |error: serde_json::Error| BeastError::Storage(error.to_string());
        Ok(Task {
            id,
            session_id: session_id.to_string(),
            objective,
            profile: serde_json::from_str(&profile).map_err(invalid)?,
            status: serde_json::from_str(&status).map_err(invalid)?,
            acceptance: serde_json::from_str(&acceptance).map_err(invalid)?,
        })
    }

    /// A task's status as the bare word a session row uses, such as `verified`.
    ///
    /// The column holds the status as JSON, so the stored text is quoted. A
    /// value that is not a JSON string is returned as stored.
    pub fn task_status(&self, id: &str) -> Result<String> {
        let conn = self.lock()?;
        let stored: String = conn
            .query_row("SELECT status FROM tasks WHERE id = ?1", params![id], |row| row.get(0))
            .map_err(|_| BeastError::NotFound(format!("task {id}")))?;
        Ok(serde_json::from_str::<String>(&stored).unwrap_or(stored))
    }

    /// Claim `path` for `session_id`, or refresh the hash of a claim it holds.
    ///
    /// One statement decides, so two connections racing for a free path cannot
    /// both be told they hold it.
    pub fn claim_file(&self, session_id: &str, path: &str, hash: &str) -> Result<()> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "INSERT INTO claims (path, session_id, hash) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(path) DO UPDATE SET hash = excluded.hash \
                 WHERE claims.session_id = excluded.session_id",
                params![path, session_id, hash],
            )
            .map_err(storage)?;
        if changed == 1 {
            return Ok(());
        }
        let holder: String = conn
            .query_row("SELECT session_id FROM claims WHERE path = ?1", params![path], |row| {
                row.get(0)
            })
            .unwrap_or_else(|_| "another session".to_string());
        Err(BeastError::Conflict(format!("{path} is claimed by session {holder}")))
    }

    /// Give up one claim. A claim another session holds is left alone.
    pub fn release_claim(&self, session_id: &str, path: &str) -> Result<usize> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM claims WHERE session_id = ?1 AND path = ?2",
            params![session_id, path],
        )
        .map_err(storage)
    }

    pub fn claim_holder(&self, path: &str) -> Result<Option<String>> {
        let conn = self.lock()?;
        let holder = conn
            .query_row("SELECT session_id FROM claims WHERE path = ?1", params![path], |row| {
                row.get::<_, String>(0)
            })
            .ok();
        Ok(holder)
    }

    /// Every claimed path and the session that holds it.
    pub fn claims(&self) -> Result<std::collections::HashMap<String, String>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare("SELECT path, session_id FROM claims").map_err(storage)?;
        let rows = stmt
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
            .map_err(storage)?;
        rows.collect::<std::result::Result<_, _>>().map_err(storage)
    }

    /// End a run: drop the session lease if `owner` still holds it, and with
    /// it every claim the session holds. Returns whether `owner` held it.
    ///
    /// A run whose lease lapsed may have been replaced by another run of the
    /// same session. The claims are that run's now, so they are left alone.
    pub fn release_run(&self, session_id: &str, owner: &str) -> Result<bool> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(storage)?;
        let held = tx
            .execute(
                "DELETE FROM session_leases WHERE session_id = ?1 AND owner = ?2",
                params![session_id, owner],
            )
            .map_err(storage)?
            == 1;
        if held {
            tx.execute("DELETE FROM claims WHERE session_id = ?1", params![session_id])
                .map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(held)
    }

    /// Drop every claim whose session holds no live lease at `now_ms`: a run
    /// that crashed, or one that lost its lease, never released them. Returns
    /// how many were dropped.
    pub fn release_stale_claims(&self, now_ms: u128) -> Result<usize> {
        let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM claims WHERE NOT EXISTS (
                 SELECT 1 FROM session_leases
                 WHERE session_leases.session_id = claims.session_id
                   AND session_leases.expires_ms > ?1)",
            params![now],
        )
        .map_err(storage)
    }

    /// Record a child run in state `queued` and return its id.
    pub fn create_agent(&self, parent_session: &str, role: &str, task: &str) -> Result<String> {
        let conn = self.lock()?;
        let id = Uuid::new_v4().to_string();
        let now = now_rfc3339();
        conn.execute(
            "INSERT INTO agents (id, parent_session, role, task, state, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'queued', ?5, ?5)",
            params![id, parent_session, role, task, now],
        )
        .map_err(storage)?;
        Ok(id)
    }

    /// Move a queued agent to `running`, recording its worktree. An agent in a
    /// terminal state is left alone and the call fails.
    pub fn start_agent(&self, id: &str, worktree: Option<&str>) -> Result<()> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE agents SET state = 'running', worktree = ?1, updated_at = ?2
                 WHERE id = ?3 AND state IN ('queued', 'running')",
                params![worktree, now_rfc3339(), id],
            )
            .map_err(storage)?;
        if changed == 0 {
            return Err(agent_unchanged(&conn, id));
        }
        Ok(())
    }

    /// Record the child's own session once it exists.
    pub fn set_agent_session(&self, id: &str, session_id: &str) -> Result<()> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE agents SET session_id = ?1, updated_at = ?2 WHERE id = ?3",
                params![session_id, now_rfc3339(), id],
            )
            .map_err(storage)?;
        if changed == 0 {
            return Err(BeastError::NotFound(format!("agent {id}")));
        }
        Ok(())
    }

    /// Move an agent to a terminal `state`. A non-terminal `state` is refused,
    /// and so is a change to an agent that already finished.
    pub fn finish_agent(&self, id: &str, state: &str, detail: &str) -> Result<()> {
        let parsed = state.parse::<AgentState>()?;
        if !parsed.is_terminal() {
            return Err(BeastError::Invalid(format!("`{state}` is not a terminal agent state")));
        }
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE agents SET state = ?1, detail = ?2, updated_at = ?3
                 WHERE id = ?4 AND state IN ('queued', 'running')",
                params![parsed.as_str(), detail, now_rfc3339(), id],
            )
            .map_err(storage)?;
        if changed == 0 {
            return Err(agent_unchanged(&conn, id));
        }
        Ok(())
    }

    pub fn agent(&self, id: &str) -> Result<AgentRow> {
        let conn = self.lock()?;
        conn.query_row(
            &format!("SELECT {AGENT_COLUMNS} FROM agents WHERE id = ?1"),
            params![id],
            agent_from_row,
        )
        .map_err(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => BeastError::NotFound(format!("agent {id}")),
            other => storage(other),
        })
    }

    /// Agents started by `parent_session`, oldest first.
    pub fn agents_of(&self, parent_session: &str) -> Result<Vec<AgentRow>> {
        let conn = self.lock()?;
        let mut statement = conn
            .prepare(&format!(
                "SELECT {AGENT_COLUMNS} FROM agents WHERE parent_session = ?1
                 ORDER BY created_at ASC, rowid ASC"
            ))
            .map_err(storage)?;
        let rows = statement
            .query_map(params![parent_session], agent_from_row)
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        Ok(rows)
    }

    /// Agents whose parent session was recorded in `workspace`, newest first.
    pub fn agents_in_workspace(&self, workspace: &str) -> Result<Vec<AgentRow>> {
        if workspace.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        let mut statement = conn
            .prepare(
                "SELECT a.id, a.parent_session, a.session_id, a.role, a.task, a.state,
                        a.worktree, a.detail, a.created_at, a.updated_at
                 FROM agents a JOIN sessions s ON s.id = a.parent_session
                 WHERE s.workspace = ?1
                 ORDER BY a.created_at DESC, a.rowid DESC",
            )
            .map_err(storage)?;
        let rows = statement
            .query_map(params![workspace], agent_from_row)
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        Ok(rows)
    }

    /// Mark every `queued` or `running` agent whose parent session holds no
    /// live lease at `now_ms` as `crashed`: its parent run ended without
    /// finishing it. Returns the rows it changed, as they now stand, so the
    /// caller can remove leftover worktrees.
    pub fn mark_crashed_agents(&self, now_ms: u128) -> Result<Vec<AgentRow>> {
        let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(storage)?;
        let stale = "state IN ('queued', 'running') AND NOT EXISTS (
                 SELECT 1 FROM session_leases
                 WHERE session_leases.session_id = agents.parent_session
                   AND session_leases.expires_ms > ?1)";
        let ids = {
            let mut statement = tx
                .prepare(&format!("SELECT id FROM agents WHERE {stale} ORDER BY created_at, rowid"))
                .map_err(storage)?;
            let ids = statement
                .query_map(params![now], |row| row.get::<_, String>(0))
                .map_err(storage)?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(storage)?;
            ids
        };
        let updated = now_rfc3339();
        let mut changed = Vec::new();
        for id in ids {
            tx.execute(
                "UPDATE agents SET state = 'crashed', detail = ?1, updated_at = ?2 WHERE id = ?3",
                params!["parent run ended without finishing this agent", updated, id],
            )
            .map_err(storage)?;
            let row = tx
                .query_row(
                    &format!("SELECT {AGENT_COLUMNS} FROM agents WHERE id = ?1"),
                    params![id],
                    agent_from_row,
                )
                .map_err(storage)?;
            changed.push(row);
        }
        tx.commit().map_err(storage)?;
        Ok(changed)
    }

    pub fn lease_job(&self, session_id: &str, command: &str) -> Result<String> {
        let conn = self.lock()?;
        let id = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO jobs (id, session_id, command, state, detail, created_at) VALUES (?1, ?2, ?3, 'leased', '', ?4)",
            params![id, session_id, command, now_rfc3339()],
        )
        .map_err(storage)?;
        Ok(id)
    }

    pub fn finish_job(&self, job_id: &str, state: &str, detail: &str) -> Result<()> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE jobs SET state = ?1, detail = ?2 WHERE id = ?3",
                params![state, detail, job_id],
            )
            .map_err(storage)?;
        if changed == 0 {
            return Err(BeastError::NotFound(format!("job {job_id}")));
        }
        Ok(())
    }

    pub fn job(&self, job_id: &str) -> Result<JobRow> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, session_id, command, state, detail FROM jobs WHERE id = ?1",
            params![job_id],
            |row| {
                Ok(JobRow {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    command: row.get(2)?,
                    state: row.get(3)?,
                    detail: row.get(4)?,
                })
            },
        )
        .map_err(|_| BeastError::NotFound(format!("job {job_id}")))
    }

    /// Add a worker, or update the one with this id: its address, capabilities,
    /// limit and heartbeat. The time it was first registered is kept.
    pub fn upsert_worker(&self, worker: &WorkerRow) -> Result<()> {
        let capabilities = serde_json::to_string(&worker.capabilities)
            .map_err(|error| BeastError::Storage(error.to_string()))?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO workers (id, addr, capabilities, max_jobs, registered_ms, last_heartbeat_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                addr = ?2, capabilities = ?3, max_jobs = ?4, last_heartbeat_ms = ?6",
            params![
                worker.id,
                worker.addr,
                capabilities,
                i64::from(worker.max_jobs),
                worker.registered_ms as i64,
                worker.last_heartbeat_ms as i64
            ],
        )
        .map_err(storage)?;
        Ok(())
    }

    /// Every registered worker, ordered by id.
    pub fn workers(&self) -> Result<Vec<WorkerRow>> {
        let conn = self.lock()?;
        let mut statement = conn
            .prepare(
                "SELECT id, addr, capabilities, max_jobs, registered_ms, last_heartbeat_ms
                 FROM workers ORDER BY id",
            )
            .map_err(storage)?;
        let rows = statement
            .query_map([], |row| {
                let capabilities: String = row.get(2)?;
                Ok(WorkerRow {
                    id: row.get(0)?,
                    addr: row.get(1)?,
                    capabilities: serde_json::from_str(&capabilities).unwrap_or_default(),
                    max_jobs: row.get::<_, i64>(3)? as u32,
                    registered_ms: row.get::<_, i64>(4)? as u64,
                    last_heartbeat_ms: row.get::<_, i64>(5)? as u64,
                })
            })
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        Ok(rows)
    }

    /// Record a job as running on a worker.
    pub fn start_remote_job(&self, id: &str, worker_id: &str, now_ms: u64) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO remote_jobs (id, worker_id, state, detail, created_ms)
             VALUES (?1, ?2, 'running', '', ?3)",
            // shortcut: a time past i64::MAX saturates; no clock reaches it.
            params![id, worker_id, i64::try_from(now_ms).unwrap_or(i64::MAX)],
        )
        .map_err(storage)?;
        Ok(())
    }

    /// End a running remote job. A job that already ended keeps its state, so a
    /// cancel and the submit that saw it can both write `cancelled`.
    /// Returns whether this call ended it.
    pub fn finish_remote_job(&self, id: &str, state: &str, detail: &str) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE remote_jobs SET state = ?1, detail = ?2 WHERE id = ?3 AND state = 'running'",
                params![state, detail, id],
            )
            .map_err(storage)?;
        Ok(changed > 0)
    }

    /// Every remote job, oldest first.
    pub fn remote_jobs(&self) -> Result<Vec<RemoteJobRow>> {
        let conn = self.lock()?;
        let mut statement = conn
            .prepare(
                "SELECT id, worker_id, state, detail, created_ms FROM remote_jobs
                 ORDER BY created_ms, id",
            )
            .map_err(storage)?;
        let rows = statement
            .query_map([], |row| {
                Ok(RemoteJobRow {
                    id: row.get(0)?,
                    worker_id: row.get(1)?,
                    state: row.get(2)?,
                    detail: row.get(3)?,
                    // shortcut: a negative stored time reads as 0, not a wrapped huge value.
                    created_ms: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                })
            })
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        Ok(rows)
    }

    /// Forget a worker. `false` when no worker has this id.
    pub fn remove_worker(&self, id: &str) -> Result<bool> {
        let conn = self.lock()?;
        let changed =
            conn.execute("DELETE FROM workers WHERE id = ?1", params![id]).map_err(storage)?;
        Ok(changed > 0)
    }

    pub fn record_model_stat(&self, model: &str, success: bool, latency_ms: u64) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO model_stats (model_id, attempts, successes, total_latency_ms) VALUES (?1, 1, ?2, ?3)
             ON CONFLICT(model_id) DO UPDATE SET
                attempts = attempts + 1,
                successes = successes + ?2,
                total_latency_ms = total_latency_ms + ?3",
            params![model, i64::from(success), latency_ms as i64],
        )
        .map_err(storage)?;
        Ok(())
    }

    pub fn model_stat(&self, model: &str) -> Result<ModelStatRow> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT model_id, attempts, successes, total_latency_ms FROM model_stats WHERE model_id = ?1",
            params![model],
            |row| {
                Ok(ModelStatRow {
                    model_id: row.get(0)?,
                    attempts: row.get::<_, i64>(1)? as u32,
                    successes: row.get::<_, i64>(2)? as u32,
                    total_latency_ms: row.get::<_, i64>(3)? as u64,
                })
            },
        )
        .map_err(|_| BeastError::NotFound(format!("stat {model}")))
    }

    pub fn put_lesson(&self, lesson: &Lesson) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR REPLACE INTO lessons (id, root_cause, invariant_text, signature, test_name, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                lesson.id,
                lesson.root_cause,
                lesson.invariant_text,
                lesson.signature,
                lesson.test_name,
                now_rfc3339()
            ],
        )
        .map_err(storage)?;
        Ok(())
    }

    /// Set the invariant text of a stored lesson. `false` when no lesson has
    /// that id. Nothing else of the lesson changes.
    pub fn set_lesson_invariant(&self, id: &str, invariant: &str) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn
            .execute("UPDATE lessons SET invariant_text = ?1 WHERE id = ?2", params![invariant, id])
            .map_err(storage)?;
        Ok(changed > 0)
    }

    pub fn relevant_lessons(&self, text: &str) -> Result<Vec<Lesson>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT id, root_cause, invariant_text, signature, test_name FROM lessons")
            .map_err(storage)?;
        let rows = stmt
            .query_map([], |row| {
                Ok(Lesson {
                    id: row.get(0)?,
                    root_cause: row.get(1)?,
                    invariant_text: row.get(2)?,
                    signature: row.get(3)?,
                    test_name: row.get(4)?,
                })
            })
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        let lower = text.to_lowercase();
        Ok(rows
            .into_iter()
            .filter(|lesson| {
                lesson
                    .signature
                    .split_whitespace()
                    .any(|word| word.len() >= 5 && lower.contains(&word.to_lowercase()))
            })
            .collect())
    }

    /// Every stored lesson, in id order.
    pub fn lessons(&self) -> Result<Vec<Lesson>> {
        Ok(self.lesson_rows()?.into_iter().map(|(lesson, _)| lesson).collect())
    }

    /// Lessons whose whole signature appears in `text`, ignoring case, in id
    /// order. A signature shorter than five characters matches nothing, so a
    /// word such as `err` cannot attach a lesson to every failure.
    pub fn lessons_named_in(&self, text: &str) -> Result<Vec<Lesson>> {
        let lower = text.to_lowercase();
        Ok(self
            .lesson_rows()?
            .into_iter()
            .map(|(lesson, _)| lesson)
            .filter(|lesson| {
                let signature = lesson.signature.trim().to_lowercase();
                signature.chars().count() >= 5 && lower.contains(&signature)
            })
            .collect())
    }

    pub fn lessons_by_signature(&self, signature: &str) -> Result<Vec<Lesson>> {
        if signature.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, root_cause, invariant_text, signature, test_name FROM lessons WHERE signature = ?1 ORDER BY id",
            )
            .map_err(storage)?;
        let rows = stmt
            .query_map(params![signature], |row| {
                Ok(Lesson {
                    id: row.get(0)?,
                    root_cause: row.get(1)?,
                    invariant_text: row.get(2)?,
                    signature: row.get(3)?,
                    test_name: row.get(4)?,
                })
            })
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        Ok(rows)
    }

    /// Copy lesson rows from `other`.
    ///
    /// Each inserted id is `imported:` plus the source id. An id that already
    /// exists is skipped, so a second import does not duplicate rows. Signature,
    /// root cause, invariant text, and test name are copied unchanged. Session
    /// status is left alone: a lesson is not a verdict.
    pub fn import_lessons(&self, other: &Store) -> Result<usize> {
        let incoming = other.lesson_rows()?;
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage)?;
        let mut inserted = 0;
        for (lesson, created_at) in incoming {
            let id = format!("imported:{}", lesson.id);
            let changed = tx
                .execute(
                    "INSERT OR IGNORE INTO lessons (
                        id, root_cause, invariant_text, signature, test_name, created_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        id,
                        lesson.root_cause,
                        lesson.invariant_text,
                        lesson.signature,
                        lesson.test_name,
                        created_at
                    ],
                )
                .map_err(storage)?;
            inserted += changed;
        }
        tx.commit().map_err(storage)?;
        Ok(inserted)
    }

    fn lesson_rows(&self) -> Result<Vec<(Lesson, String)>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, root_cause, invariant_text, signature, test_name, created_at FROM lessons ORDER BY id",
            )
            .map_err(storage)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    Lesson {
                        id: row.get(0)?,
                        root_cause: row.get(1)?,
                        invariant_text: row.get(2)?,
                        signature: row.get(3)?,
                        test_name: row.get(4)?,
                    },
                    row.get(5)?,
                ))
            })
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        Ok(rows)
    }

    pub fn fork_session(&self, parent_id: &str) -> Result<String> {
        let parent = self.session(parent_id)?;
        let memories = self.memories(parent_id, true)?;
        let id = Uuid::new_v4().to_string();
        let now = now_rfc3339();
        self.create_session(&SessionRow {
            id: id.clone(),
            created_at: now.clone(),
            updated_at: now,
            provider: parent.provider,
            model: parent.model,
            status: "forked".into(),
            workspace: parent.workspace,
            parent_id: Some(parent_id.to_string()),
        })?;
        for memory in memories {
            let mut copied = memory;
            copied.id = Uuid::new_v4().to_string();
            copied.session_id = id.clone();
            self.put_memory(&copied)?;
        }
        self.append_event(&id, "fork", serde_json::json!({"parent": parent_id}))?;
        Ok(id)
    }

    /// Loads the child, requires `parent_id`, and verifies that parent's chain.
    ///
    /// Does not delete the child or rewrite parent events.
    pub fn fork_parent_chain_ok(&self, child_id: &str) -> Result<()> {
        let child = self.session(child_id)?;
        let parent_id = child
            .parent_id
            .ok_or_else(|| BeastError::Invalid(format!("session {child_id} has no parent")))?;
        self.verify_chain(&parent_id)
    }
}

fn map_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRow> {
    Ok(SessionRow {
        id: row.get(0)?,
        created_at: row.get(1)?,
        updated_at: row.get(2)?,
        provider: row.get(3)?,
        model: row.get(4)?,
        status: row.get(5)?,
        workspace: row.get(6)?,
        parent_id: row.get(7)?,
    })
}

fn map_memory(row: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryRecord> {
    let class: String = row.get(2)?;
    let verification: String = row.get(8)?;
    let symbols: String = row.get(13)?;
    Ok(MemoryRecord {
        id: row.get(0)?,
        session_id: row.get(1)?,
        class: serde_json::from_str(&class).unwrap_or(MemoryClass::Fact),
        body: row.get(3)?,
        source: row.get(4)?,
        source_hash: row.get(5)?,
        scope: row.get(6)?,
        confidence: row.get::<_, f64>(7)? as f32,
        verification: serde_json::from_str(&verification).unwrap_or(VerificationState::Unverified),
        mandatory: row.get::<_, i64>(9)? != 0,
        invalidated: row.get::<_, i64>(10)? != 0,
        invalidation_reason: row.get(11)?,
        created_at: row.get(12)?,
        symbols: serde_json::from_str(&symbols).unwrap_or_default(),
    })
}

fn storage(error: rusqlite::Error) -> BeastError {
    BeastError::Storage(error.to_string())
}

/// Serialize, redact, and parse before an event is hashed or inserted.
///
/// A redacted string that is not JSON is an error, and the caller inserts nothing.
fn redacted_event_payload(payload: &serde_json::Value) -> Result<serde_json::Value> {
    let serialized =
        serde_json::to_string(payload).map_err(|error| BeastError::Storage(error.to_string()))?;
    let redacted = beast_kernel::redact(&serialized);
    serde_json::from_str(&redacted).map_err(|error| {
        BeastError::Invalid(format!("redacted event payload is not JSON: {error}"))
    })
}

fn paths_absent_from(paths: &[String], other: &[String]) -> Vec<String> {
    paths.iter().filter(|path| !other.contains(*path)).cloned().collect()
}

fn ensure_chain(events: &[Event]) -> Result<()> {
    let mut prev = "genesis".to_string();
    for event in events {
        if event.prev_hash != prev {
            return Err(BeastError::Storage(format!("event {} breaks the hash chain", event.id)));
        }
        let expected = chain_hash(&prev, &event.payload);
        if expected != event.hash {
            return Err(BeastError::Storage(format!("event {} payload hash mismatch", event.id)));
        }
        prev = event.hash.clone();
    }
    Ok(())
}

#[must_use]
pub fn db_path(workspace: &Path) -> PathBuf {
    workspace.join(".beast").join("beast.db")
}

/// Why an update to agent `id` changed nothing.
fn agent_unchanged(conn: &Connection, id: &str) -> BeastError {
    match conn.query_row("SELECT state FROM agents WHERE id = ?1", params![id], |row| {
        row.get::<_, String>(0)
    }) {
        Ok(state) => BeastError::Conflict(format!("agent {id} already finished as {state}")),
        Err(_) => BeastError::NotFound(format!("agent {id}")),
    }
}

#[cfg(test)]
mod tests {
    use super::{db_path, migrate, Lesson, SessionRow, Store, SCHEMA_VERSION};
    use beast_kernel::{now_rfc3339, MemoryClass, MemoryRecord, VerificationState};
    use std::fs;

    fn session_row(id: &str) -> SessionRow {
        SessionRow {
            id: id.into(),
            created_at: now_rfc3339(),
            updated_at: now_rfc3339(),
            provider: "p".into(),
            model: "m".into(),
            status: "done".into(),
            workspace: "w".into(),
            parent_id: None,
        }
    }

    fn recorded_version(path: &std::path::Path) -> String {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.query_row("SELECT value FROM meta WHERE key = 'schema'", [], |row| row.get(0)).unwrap()
    }

    fn worker_row(id: &str, heartbeat: u64) -> super::WorkerRow {
        super::WorkerRow {
            id: id.into(),
            addr: "127.0.0.1:9".into(),
            capabilities: vec!["tool:read_file".into()],
            max_jobs: 2,
            registered_ms: 1_000,
            last_heartbeat_ms: heartbeat,
        }
    }

    #[test]
    fn a_worker_is_live_until_its_heartbeat_is_older_than_the_ttl() {
        let row = worker_row("w", 10_000);
        assert!(row.is_live(10_000, 5_000));
        assert!(row.is_live(15_000, 5_000), "exactly the ttl old is still live");
        assert!(!row.is_live(15_001, 5_000));
        assert!(row.is_live(9_000, 5_000), "a heartbeat from the future is not expired");
    }

    #[test]
    fn registered_workers_persist_and_a_refresh_keeps_the_first_registration_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(dir.path());
        let store = Store::open(&path).unwrap();
        store.upsert_worker(&worker_row("b", 5_000)).unwrap();
        store.upsert_worker(&worker_row("a", 6_000)).unwrap();
        let mut refreshed = worker_row("b", 9_000);
        refreshed.registered_ms = 8_000;
        refreshed.max_jobs = 4;
        store.upsert_worker(&refreshed).unwrap();
        drop(store);

        let store = Store::open(&path).unwrap();
        let workers = store.workers().unwrap();
        assert_eq!(workers.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(), ["a", "b"]);
        let b = &workers[1];
        assert_eq!((b.last_heartbeat_ms, b.max_jobs, b.registered_ms), (9_000, 4, 1_000));
        assert_eq!(b.capabilities, vec!["tool:read_file".to_string()]);
        assert!(store.remove_worker("a").unwrap());
        assert!(!store.remove_worker("a").unwrap());
        assert_eq!(store.workers().unwrap().len(), 1);
    }

    #[test]
    fn a_read_only_store_follows_a_writer_and_refuses_every_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(dir.path());
        assert!(Store::open_read_only(&path).is_err(), "a missing file must not be created");
        assert!(!path.exists());
        let writer = Store::open(&path).unwrap();
        writer.create_session(&session_row("s1")).unwrap();
        let first = writer.append_event("s1", "user_instruction", serde_json::json!({})).unwrap();
        let reader = Store::open_read_only(&path).unwrap();
        assert_eq!(reader.events_after("s1", 0).unwrap().len(), 1);
        assert!(reader.events_after("s1", first.id).unwrap().is_empty());
        // A commit made after the reader opened is seen by the next read.
        let second = writer.append_event("s1", "model_response", serde_json::json!({})).unwrap();
        let seen = reader.events_after("s1", first.id).unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].id, second.id);
        assert!(reader.append_event("s1", "x", serde_json::json!({})).is_err());
        assert!(reader.update_session("s1", "verified", "m", "p").is_err());
        assert!(reader.create_session(&session_row("s2")).is_err());
        assert_eq!(writer.events("s1").unwrap().len(), 2);
        assert_eq!(writer.session("s1").unwrap().status, "done");
    }

    #[test]
    fn a_database_made_by_this_code_reopens_with_its_rows_and_its_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(dir.path());
        let first = Store::open(&path).unwrap();
        first.create_session(&session_row("s1")).unwrap();
        drop(first);
        assert_eq!(recorded_version(&path), SCHEMA_VERSION.to_string());
        let again = Store::open(&path).unwrap();
        assert_eq!(again.session("s1").unwrap().id, "s1");
        drop(again);
        assert_eq!(recorded_version(&path), SCHEMA_VERSION.to_string());
    }

    #[test]
    fn a_database_from_before_the_version_row_is_stamped_and_keeps_its_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(dir.path());
        {
            // A database with the `sessions` table and a `meta` table that has no
            // version row, which the version check must accept as version 1.
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 CREATE TABLE sessions (id TEXT PRIMARY KEY, created_at TEXT NOT NULL,
                   updated_at TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL,
                   status TEXT NOT NULL, workspace TEXT NOT NULL, parent_id TEXT);
                 INSERT INTO sessions VALUES ('old', 't', 't', 'p', 'm', 'done', 'w', NULL);",
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.session("old").unwrap().id, "old");
        drop(store);
        assert_eq!(recorded_version(&path), "1");
    }

    #[test]
    fn a_database_from_a_newer_build_is_refused_and_left_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(dir.path());
        Store::open(&path).unwrap();
        let newer = (SCHEMA_VERSION + 1).to_string();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("UPDATE meta SET value = ?1 WHERE key = 'schema'", [&newer])
            .unwrap();
        let before = fs::read(&path).unwrap();
        let error = Store::open(&path).err().expect("a newer database must be refused").to_string();
        assert!(error.contains(&format!("schema version {newer}")), "{error}");
        assert!(error.contains("only reads up to"), "{error}");
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(recorded_version(&path), newer);
    }

    #[test]
    fn a_version_row_that_is_not_a_version_number_is_refused() {
        for bad in ["abc", "0", "", "-1"] {
            let dir = tempfile::tempdir().unwrap();
            let path = db_path(dir.path());
            Store::open(&path).unwrap();
            rusqlite::Connection::open(&path)
                .unwrap()
                .execute("UPDATE meta SET value = ?1 WHERE key = 'schema'", [bad])
                .unwrap();
            let error = Store::open(&path).err().expect("a bad version must be refused");
            assert!(error.to_string().contains("not a version number"), "{bad:?}: {error}");
        }
    }

    #[test]
    fn migration_steps_run_in_order_and_a_failed_step_stops_at_the_last_good_version() {
        let dir = tempfile::tempdir().unwrap();
        let conn = rusqlite::Connection::open(dir.path().join("m.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO meta VALUES ('schema', '1');
             CREATE TABLE t (id INTEGER PRIMARY KEY);",
        )
        .unwrap();
        let version = |conn: &rusqlite::Connection| -> String {
            conn.query_row("SELECT value FROM meta WHERE key = 'schema'", [], |row| row.get(0))
                .unwrap()
        };
        // One step too few or too many for the target is refused before any SQL runs.
        assert!(migrate(&conn, 1, 3, &["ALTER TABLE t ADD COLUMN a TEXT"]).is_err());
        assert_eq!(version(&conn), "1");
        // Step 2 fails: the database stays at version 2 with step 1 applied.
        let error = migrate(
            &conn,
            1,
            3,
            &["ALTER TABLE t ADD COLUMN a TEXT DEFAULT 'x'", "ALTER TABLE nope ADD COLUMN b TEXT"],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("from schema 2 to 3 failed"), "{error}");
        assert_eq!(version(&conn), "2");
        // From version 2, only the second step is left to run.
        migrate(&conn, 2, 3, &["ignored", "ALTER TABLE t ADD COLUMN b TEXT DEFAULT 'y'"]).unwrap();
        assert_eq!(version(&conn), "3");
        conn.execute("INSERT INTO t(id) VALUES (1)", []).unwrap();
        let (a, b): (String, String) =
            conn.query_row("SELECT a, b FROM t", [], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
        assert_eq!((a.as_str(), b.as_str()), ("x", "y"));
    }

    #[test]
    fn a_run_that_lost_its_lease_does_not_release_its_successors_claims() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        store.acquire_session_lease("s", "first", 0, 1).unwrap();
        // The first run stalled past its lease and a second took the session.
        store.acquire_session_lease("s", "second", 10, 1_000).unwrap();
        store.claim_file("s", "a.txt", "h").unwrap();
        assert!(!store.release_run("s", "first").unwrap());
        assert_eq!(store.claim_holder("a.txt").unwrap().as_deref(), Some("s"));
        // The claim is live while its session's lease is.
        assert_eq!(store.release_stale_claims(500).unwrap(), 0);
        assert!(store.release_run("s", "second").unwrap());
        assert_eq!(store.claim_holder("a.txt").unwrap(), None);
        // A claim whose session has no lease, or an expired one, is stale.
        store.claim_file("crashed", "b.txt", "h").unwrap();
        store.acquire_session_lease("late", "x", 0, 100).unwrap();
        store.claim_file("late", "c.txt", "h").unwrap();
        assert_eq!(store.release_stale_claims(50).unwrap(), 1);
        assert_eq!(store.release_stale_claims(100).unwrap(), 1);
        assert!(store.claims().unwrap().is_empty());
    }

    #[test]
    fn two_processes_appending_at_once_both_keep_a_whole_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(dir.path());
        let first = Store::open(&path).unwrap();
        for id in ["a", "b"] {
            first
                .create_session(&SessionRow {
                    id: id.into(),
                    created_at: now_rfc3339(),
                    updated_at: now_rfc3339(),
                    provider: "mock".into(),
                    model: "mock-fast".into(),
                    status: "running".into(),
                    workspace: "/w".into(),
                    parent_id: None,
                })
                .unwrap();
        }
        // A second handle on the same file stands for a second `beast run`.
        let writers: Vec<_> = ["a", "b"]
            .into_iter()
            .map(|session| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let store = Store::open(&path).unwrap();
                    for step in 0..300 {
                        store
                            .append_event(session, "note", serde_json::json!({ "step": step }))
                            .map_err(|error| format!("{session} step {step}: {error}"))?;
                    }
                    Ok::<(), String>(())
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap().unwrap();
        }
        for session in ["a", "b"] {
            assert_eq!(first.events(session).unwrap().len(), 300);
            first.verify_chain(session).unwrap();
        }
    }

    #[test]
    fn cost_since_adds_each_replys_share_and_skips_old_replies_and_imports() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        for id in ["a", "b", "imported:c"] {
            store
                .create_session(&SessionRow {
                    id: id.into(),
                    created_at: now_rfc3339(),
                    updated_at: now_rfc3339(),
                    provider: "mock".into(),
                    model: "mock-fast".into(),
                    status: "running".into(),
                    workspace: "/w".into(),
                    parent_id: None,
                })
                .unwrap();
        }
        let reply = |session: &str, total: u64| {
            let usage = serde_json::json!({"usage": {"estimated_cost_micros": total}});
            store.append_event(session, "model_response", usage).unwrap();
        };
        // Running totals: a spends 100 then 150 more, b spends 40.
        reply("a", 100);
        reply("b", 40);
        reply("a", 250);
        reply("imported:c", 9_000);
        store.append_event("a", "model_response", serde_json::json!({"text": "no usage"})).unwrap();
        store
            .append_event(
                "b",
                "tool_result",
                serde_json::json!({"usage": {"estimated_cost_micros": 7}}),
            )
            .unwrap();
        assert_eq!(store.cost_since("2000-01-01T00:00:00.000Z").unwrap(), 290);
        assert_eq!(store.cost_since("2999-01-01T00:00:00.000Z").unwrap(), 0);

        // The first reply of a moves to last year. Its 100 no longer counts,
        // and the second reply still counts only its own 150.
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE events SET ts = '2025-01-01T00:00:00.000Z'
                 WHERE id = (SELECT MIN(id) FROM events WHERE session_id = 'a')",
                [],
            )
            .unwrap();
        assert_eq!(store.cost_since(&beast_kernel::rfc3339_hours_ago(24)).unwrap(), 190);
    }

    #[test]
    fn task_listing_skips_a_session_without_a_task_and_fails_on_an_unreadable_one() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        for id in ["with-task", "no-task"] {
            store
                .create_session(&SessionRow {
                    id: id.into(),
                    created_at: format!("2026-01-01T00:00:0{}Z", id.len() % 10),
                    updated_at: "2026-01-01T00:00:00Z".into(),
                    provider: "mock".into(),
                    model: "mock-fast".into(),
                    status: "running".into(),
                    workspace: "/w".into(),
                    parent_id: None,
                })
                .unwrap();
        }
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO tasks (id, session_id, objective, profile, status, acceptance)
                 VALUES ('t', 'with-task', 'do it', '\"standard\"', '\"running\"', '[]')",
                [],
            )
            .unwrap();
        let listed = store.tasks_in_workspace("/w").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].objective, "do it");

        // A status the store cannot decode is an error, not a shorter list.
        store.lock().unwrap().execute("UPDATE tasks SET status = 'garbage'", []).unwrap();
        assert!(matches!(
            store.tasks_in_workspace("/w"),
            Err(beast_kernel::BeastError::Storage(_))
        ));
    }

    #[test]
    fn a_live_lease_refuses_a_second_connection_until_it_expires_or_is_released() {
        let dir = tempfile::tempdir().unwrap();
        let first = Store::open(&db_path(dir.path())).unwrap();
        let second = Store::open(&db_path(dir.path())).unwrap();
        first.acquire_session_lease("s", "a", 1_000, 60_000).unwrap();
        // The holder extends its own lease.
        first.acquire_session_lease("s", "a", 2_000, 60_000).unwrap();

        let error = second.acquire_session_lease("s", "b", 3_000, 60_000).unwrap_err();
        assert!(error.to_string().contains("held by another run"), "{error}");
        assert!(error.to_string().contains("59000"), "{error}");
        // A refused attempt wrote nothing: the first holder can still extend.
        first.acquire_session_lease("s", "a", 4_000, 60_000).unwrap();
        // Another session is not affected.
        second.acquire_session_lease("other", "b", 3_000, 60_000).unwrap();

        // Releasing under the wrong owner leaves the lease in place.
        second.release_session_lease("s", "b").unwrap();
        assert!(second.acquire_session_lease("s", "b", 5_000, 60_000).is_err());

        // Expiry at exactly the deadline hands the lease over, and the old holder is then refused.
        second.acquire_session_lease("s", "b", 64_000, 60_000).unwrap();
        assert!(first.acquire_session_lease("s", "a", 65_000, 60_000).is_err());

        second.release_session_lease("s", "b").unwrap();
        first.acquire_session_lease("s", "a", 66_000, 60_000).unwrap();
    }

    #[test]
    fn chain_roundtrip_and_tamper_detection() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        let now = now_rfc3339();
        store
            .create_session(&SessionRow {
                id: "s".into(),
                created_at: now.clone(),
                updated_at: now,
                provider: "mock".into(),
                model: "mock-fast".into(),
                status: "running".into(),
                workspace: dir.path().display().to_string(),
                parent_id: None,
            })
            .unwrap();
        store.append_event("s", "user_instruction", serde_json::json!({"text": "fix"})).unwrap();
        store.append_event("s", "note", serde_json::json!({"text": "next"})).unwrap();
        store.verify_chain("s").unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "UPDATE events SET payload = '{\"text\":\"tampered\"}' WHERE kind = 'note'",
                [],
            )
            .unwrap();
        }
        assert!(store.verify_chain("s").is_err());
    }

    #[test]
    fn append_event_redacts_payload_before_hash_and_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        let now = now_rfc3339();
        store
            .create_session(&SessionRow {
                id: "s".into(),
                created_at: now.clone(),
                updated_at: now,
                provider: "mock".into(),
                model: "mock-fast".into(),
                status: "running".into(),
                workspace: dir.path().display().to_string(),
                parent_id: None,
            })
            .unwrap();

        let secret = "xoxb-1234567890-abcdefghij";
        let event = store.append_event("s", "note", serde_json::json!({ "text": secret })).unwrap();
        let returned = event.payload.to_string();
        assert!(!returned.contains(secret));
        assert!(returned.contains("[REDACTED]"));

        let stored_raw = payload_text(&store, event.id);
        assert!(!stored_raw.contains(secret));
        assert!(stored_raw.contains("[REDACTED]"));
        let stored = store.events("s").unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].payload, event.payload);
        assert!(!stored[0].payload.to_string().contains(secret));
        assert!(stored[0].payload.to_string().contains("[REDACTED]"));
        store.verify_chain("s").unwrap();

        let plain =
            store.append_event("s", "note", serde_json::json!({ "text": "hello" })).unwrap();
        assert_eq!(plain.payload, serde_json::json!({ "text": "hello" }));
        assert_eq!(payload_text(&store, plain.id), r#"{"text":"hello"}"#);
        assert_eq!(store.events("s").unwrap()[1].payload, serde_json::json!({ "text": "hello" }));
        store.verify_chain("s").unwrap();
    }

    #[test]
    fn append_event_inserts_nothing_when_redacted_text_is_not_json() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        let now = now_rfc3339();
        store
            .create_session(&SessionRow {
                id: "s".into(),
                created_at: now.clone(),
                updated_at: now,
                provider: "mock".into(),
                model: "mock-fast".into(),
                status: "running".into(),
                workspace: dir.path().display().to_string(),
                parent_id: None,
            })
            .unwrap();

        let error = store
            .append_event("s", "note", serde_json::json!({ "text": "token: hello" }))
            .unwrap_err();
        assert!(!error.to_string().contains("hello"));
        let count: i64 = store
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
        assert!(store.events("s").unwrap().is_empty());
        store.verify_chain("s").unwrap();
    }

    fn payload_text(store: &Store, id: u64) -> String {
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT payload FROM events WHERE id = ?1",
                [i64::try_from(id).unwrap()],
                |row| row.get(0),
            )
            .unwrap()
    }

    #[test]
    fn fork_parent_chain_ok_accepts_a_fork_and_rejects_a_tampered_parent() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        let now = now_rfc3339();
        store
            .create_session(&SessionRow {
                id: "s".into(),
                created_at: now.clone(),
                updated_at: now,
                provider: "mock".into(),
                model: "mock-fast".into(),
                status: "running".into(),
                workspace: dir.path().display().to_string(),
                parent_id: None,
            })
            .unwrap();
        store.append_event("s", "note", serde_json::json!({"text": "next"})).unwrap();
        let child_id = store.fork_session("s").unwrap();

        store.fork_parent_chain_ok(&child_id).unwrap();
        assert_eq!(store.session(&child_id).unwrap().status, "forked");
        assert!(store.fork_parent_chain_ok("s").is_err());

        {
            let conn = store.lock().unwrap();
            conn.execute(
                "UPDATE events SET payload = '{\"text\":\"tampered\"}' WHERE kind = 'note'",
                [],
            )
            .unwrap();
        }
        assert!(store.fork_parent_chain_ok(&child_id).is_err());
        let child = store.session(&child_id).unwrap();
        assert_eq!(child.status, "forked");
        assert_eq!(child.parent_id.as_deref(), Some("s"));
    }

    #[test]
    fn checkpoint_restores_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        let now = now_rfc3339();
        store
            .create_session(&SessionRow {
                id: "s".into(),
                created_at: now.clone(),
                updated_at: now,
                provider: "mock".into(),
                model: "mock".into(),
                status: "running".into(),
                workspace: dir.path().display().to_string(),
                parent_id: None,
            })
            .unwrap();
        let id =
            store.save_checkpoint("s", &[("src/demo.txt".into(), b"original".to_vec())]).unwrap();
        let file = dir.path().join("src/demo.txt");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "changed").unwrap();
        store.restore_checkpoint(&id, dir.path()).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "original");
    }

    #[test]
    fn checkpoint_path_diff_returns_paths_unique_to_each_side() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        let now = now_rfc3339();
        store
            .create_session(&SessionRow {
                id: "s".into(),
                created_at: now.clone(),
                updated_at: now,
                provider: "mock".into(),
                model: "mock".into(),
                status: "running".into(),
                workspace: dir.path().display().to_string(),
                parent_id: None,
            })
            .unwrap();
        store.append_event("s", "note", serde_json::json!({"text": "next"})).unwrap();
        let left = store
            .save_checkpoint(
                "s",
                &[("b.rs".into(), b"left-b".to_vec()), ("a.rs".into(), b"left-a".to_vec())],
            )
            .unwrap();
        let right = store
            .save_checkpoint(
                "s",
                &[("c.rs".into(), b"right-c".to_vec()), ("b.rs".into(), b"right-b".to_vec())],
            )
            .unwrap();
        assert_eq!(
            store.checkpoint_paths(&left).unwrap(),
            vec!["a.rs".to_string(), "b.rs".to_string()]
        );
        assert_eq!(
            store.checkpoint_paths(&right).unwrap(),
            vec!["b.rs".to_string(), "c.rs".to_string()]
        );

        let events_before = store.events("s").unwrap();
        assert_eq!(
            store.checkpoint_path_diff(&left, &right).unwrap(),
            (vec!["a.rs".to_string()], vec!["c.rs".to_string()])
        );
        assert!(store.checkpoint_paths("missing").is_err());
        assert!(store.checkpoint_path_diff("missing", &right).is_err());
        assert!(store.checkpoint_path_diff(&left, "missing").is_err());
        assert_eq!(store.events("s").unwrap(), events_before);
        store.verify_chain("s").unwrap();
        assert!(!dir.path().join("a.rs").exists());
        assert!(!dir.path().join("b.rs").exists());
        assert!(!dir.path().join("c.rs").exists());
    }

    #[test]
    fn contradicted_hypothesis_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        let now = now_rfc3339();
        store
            .create_session(&SessionRow {
                id: "s".into(),
                created_at: now.clone(),
                updated_at: now.clone(),
                provider: "mock".into(),
                model: "mock".into(),
                status: "running".into(),
                workspace: dir.path().display().to_string(),
                parent_id: None,
            })
            .unwrap();
        store
            .put_memory(&MemoryRecord {
                id: "h".into(),
                session_id: "s".into(),
                class: MemoryClass::Hypothesis,
                body: "the bug is in add".into(),
                source: "investigation".into(),
                source_hash: None,
                scope: "task".into(),
                confidence: 0.4,
                verification: VerificationState::Unverified,
                mandatory: false,
                invalidated: false,
                invalidation_reason: None,
                created_at: now,
                symbols: vec![],
            })
            .unwrap();
        store.contradict_memory("h", "experiment showed subtract").unwrap();
        let memories = store.memories("s", true).unwrap();
        assert_eq!(memories.len(), 1);
        assert_eq!(memories[0].verification, VerificationState::Contradicted);
        assert!(memories[0].body.contains("bug is in add"));
    }

    #[test]
    fn lessons_inform_but_do_not_reject() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        store
            .put_lesson(&Lesson {
                id: "l".into(),
                root_cause: "missed overflow".into(),
                invariant_text: "addition must wrap-check".into(),
                signature: "overflow addition".into(),
                test_name: Some("add_overflow".into()),
            })
            .unwrap();
        let hits = store.relevant_lessons("change addition path").unwrap();
        assert_eq!(hits.len(), 1);
        assert!(store.relevant_lessons("rename a comment").unwrap().is_empty());
    }

    #[test]
    fn lessons_by_signature_matches_the_whole_signature_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        let shared = Lesson {
            id: "word".into(),
            root_cause: "wrap on add".into(),
            invariant_text: "addition must wrap-check".into(),
            signature: "overflow".into(),
            test_name: Some("wrap_check".into()),
        };
        let longer = Lesson {
            id: "phrase".into(),
            root_cause: "unchecked copy".into(),
            invariant_text: "copies must bound the buffer".into(),
            signature: "overflow addition".into(),
            test_name: None,
        };
        store.put_lesson(&shared).unwrap();
        store.put_lesson(&longer).unwrap();

        assert_eq!(store.lessons_by_signature("overflow").unwrap(), vec![shared.clone()]);
        assert_eq!(store.lessons_by_signature("overflow addition").unwrap(), vec![longer.clone()]);
        assert!(store.lessons_by_signature("Overflow").unwrap().is_empty());
        assert!(store.lessons_by_signature("addition").unwrap().is_empty());
        assert!(store.lessons_by_signature("").unwrap().is_empty());

        // Shared words inform. They do not reject the task; the result is lessons.
        let informed = store.relevant_lessons("review overflow addition").unwrap();
        assert_eq!(informed.len(), 2);
        assert!(informed.iter().any(|lesson| lesson == &shared));
        assert!(informed.iter().any(|lesson| lesson == &longer));
    }

    #[test]
    fn import_lessons_only_copies_rows() {
        // Import only copies rows. A lesson is not a verdict.
        let source_dir = tempfile::tempdir().unwrap();
        let dest_dir = tempfile::tempdir().unwrap();
        let source = Store::open(&db_path(source_dir.path())).unwrap();
        let dest = Store::open(&db_path(dest_dir.path())).unwrap();
        let now = now_rfc3339();
        let session = SessionRow {
            id: "s".into(),
            created_at: now.clone(),
            updated_at: now,
            provider: "mock".into(),
            model: "mock".into(),
            status: "running".into(),
            workspace: dest_dir.path().display().to_string(),
            parent_id: None,
        };
        dest.create_session(&session).unwrap();

        let kept = Lesson {
            id: "kept".into(),
            root_cause: "source cause".into(),
            invariant_text: "source invariant".into(),
            signature: "exact signature alpha".into(),
            test_name: Some("source_test".into()),
        };
        let fresh = Lesson {
            id: "fresh".into(),
            root_cause: "missed overflow".into(),
            invariant_text: "addition must wrap-check".into(),
            signature: "overflow addition".into(),
            test_name: None,
        };
        source.put_lesson(&kept).unwrap();
        source.put_lesson(&fresh).unwrap();

        let already = Lesson {
            id: "imported:kept".into(),
            root_cause: "already there".into(),
            invariant_text: "do not replace".into(),
            signature: "preexisting signature".into(),
            test_name: Some("old_test".into()),
        };
        dest.put_lesson(&already).unwrap();

        let inserted = dest.import_lessons(&source).unwrap();
        assert_eq!(inserted, 1);

        let after = dest.session("s").unwrap();
        assert_eq!(after.status, session.status);
        assert_eq!(after, session);

        let found = dest.lessons_by_signature("overflow addition").unwrap();
        assert_eq!(
            found,
            vec![Lesson {
                id: "imported:fresh".into(),
                root_cause: fresh.root_cause.clone(),
                invariant_text: fresh.invariant_text.clone(),
                signature: fresh.signature.clone(),
                test_name: None,
            }]
        );
        assert_eq!(dest.lessons_by_signature("preexisting signature").unwrap(), vec![already]);
        assert!(dest.lessons_by_signature("exact signature alpha").unwrap().is_empty());
        assert_eq!(source.lessons_by_signature("exact signature alpha").unwrap(), vec![kept]);

        let again = dest.import_lessons(&source).unwrap();
        assert_eq!(again, 0);
        assert_eq!(dest.lessons_by_signature("overflow addition").unwrap(), found);
        assert_eq!(dest.session("s").unwrap().status, "running");
    }

    #[test]
    fn import_session_export_round_trips_through_store_reads() {
        let source_dir = tempfile::tempdir().unwrap();
        let dest_dir = tempfile::tempdir().unwrap();
        let source = Store::open(&db_path(source_dir.path())).unwrap();
        let dest = Store::open(&db_path(dest_dir.path())).unwrap();
        let now = now_rfc3339();
        source
            .create_session(&SessionRow {
                id: "s".into(),
                created_at: now.clone(),
                updated_at: now,
                provider: "mock".into(),
                model: "mock-fast".into(),
                status: "running".into(),
                workspace: source_dir.path().display().to_string(),
                parent_id: Some("parent".into()),
            })
            .unwrap();
        source.append_event("s", "user_instruction", serde_json::json!({"text": "fix"})).unwrap();
        source.append_event("s", "note", serde_json::json!({"text": "next", "n": 2})).unwrap();

        let kept_at = now_rfc3339();
        let kept = SessionRow {
            id: "s".into(),
            created_at: kept_at.clone(),
            updated_at: kept_at,
            provider: "other".into(),
            model: "other-model".into(),
            status: "idle".into(),
            workspace: dest_dir.path().display().to_string(),
            parent_id: None,
        };
        dest.create_session(&kept).unwrap();

        let exported = serde_json::json!({
            "session": source.session("s").unwrap(),
            "events": source.events("s").unwrap(),
            "memories": source.memories("s", true).unwrap(),
        });
        let imported_id = dest.import_session_export(&exported).unwrap();
        assert_eq!(imported_id, "imported:s");

        let source_session = source.session("s").unwrap();
        let loaded = dest.session(&imported_id).unwrap();
        assert_eq!(loaded.id, imported_id);
        assert_eq!(loaded.created_at, source_session.created_at);
        assert_eq!(loaded.updated_at, source_session.updated_at);
        assert_eq!(loaded.provider, source_session.provider);
        assert_eq!(loaded.model, source_session.model);
        assert_eq!(loaded.status, source_session.status);
        assert_eq!(loaded.workspace, source_session.workspace);
        assert_eq!(loaded.parent_id, source_session.parent_id);
        assert_eq!(dest.session("s").unwrap(), kept);

        let source_events = source.events("s").unwrap();
        let imported_events = dest.events(&imported_id).unwrap();
        assert_eq!(imported_events.len(), source_events.len());
        for (source_event, imported_event) in source_events.iter().zip(&imported_events) {
            assert_eq!(imported_event.session_id, imported_id);
            assert_eq!(imported_event.ts, source_event.ts);
            assert_eq!(imported_event.kind, source_event.kind);
            assert_eq!(imported_event.payload, source_event.payload);
            assert_eq!(imported_event.prev_hash, source_event.prev_hash);
            assert_eq!(imported_event.hash, source_event.hash);
        }
        dest.verify_chain(&imported_id).unwrap();
        source.verify_chain("s").unwrap();
    }

    #[test]
    fn import_session_export_rejects_a_flipped_payload_byte() {
        let source_dir = tempfile::tempdir().unwrap();
        let dest_dir = tempfile::tempdir().unwrap();
        let source = Store::open(&db_path(source_dir.path())).unwrap();
        let dest = Store::open(&db_path(dest_dir.path())).unwrap();
        let now = now_rfc3339();
        source
            .create_session(&SessionRow {
                id: "s".into(),
                created_at: now.clone(),
                updated_at: now,
                provider: "mock".into(),
                model: "mock-fast".into(),
                status: "running".into(),
                workspace: source_dir.path().display().to_string(),
                parent_id: None,
            })
            .unwrap();
        source.append_event("s", "user_instruction", serde_json::json!({"text": "fix"})).unwrap();
        source.append_event("s", "note", serde_json::json!({"text": "next"})).unwrap();

        let local_at = now_rfc3339();
        let local = SessionRow {
            id: "local".into(),
            created_at: local_at.clone(),
            updated_at: local_at,
            provider: "mock".into(),
            model: "mock".into(),
            status: "running".into(),
            workspace: dest_dir.path().display().to_string(),
            parent_id: None,
        };
        dest.create_session(&local).unwrap();

        let mut exported = serde_json::json!({
            "session": source.session("s").unwrap(),
            "events": source.events("s").unwrap(),
            "memories": source.memories("s", true).unwrap(),
        });
        let original = exported["events"][0]["payload"]["text"].as_str().unwrap().to_string();
        let mut payload_bytes = original.into_bytes();
        payload_bytes[0] ^= 1;
        let flipped = String::from_utf8(payload_bytes).unwrap();
        exported["events"][0]["payload"]["text"] = serde_json::Value::String(flipped);

        let error = dest.import_session_export(&exported).unwrap_err();
        assert!(error.to_string().contains("hash mismatch"), "{error}");
        assert!(dest.session("imported:s").is_err());
        assert!(dest.session("s").is_err());
        assert!(dest.events("imported:s").unwrap().is_empty());
        assert_eq!(dest.list_sessions().unwrap(), vec![local]);
    }

    #[test]
    fn sessions_in_workspace_matches_the_workspace_string_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        let session = |id: &str, created_at: &str, workspace: &str| SessionRow {
            id: id.into(),
            created_at: created_at.into(),
            updated_at: created_at.into(),
            provider: "mock".into(),
            model: "mock".into(),
            status: "running".into(),
            workspace: workspace.into(),
            parent_id: None,
        };
        store.create_session(&session("a2", "2020-01-01T00:00:03Z", "/tmp/beast-a")).unwrap();
        store.create_session(&session("b", "2020-01-01T00:00:02Z", "/tmp/beast-b")).unwrap();
        store.create_session(&session("a1", "2020-01-01T00:00:01Z", "/tmp/beast-a")).unwrap();
        store.create_session(&session("blank", "2020-01-01T00:00:04Z", "")).unwrap();
        store.append_event("a1", "note", serde_json::json!({"text": "keep"})).unwrap();

        let listed = store.list_sessions().unwrap();
        let events_before = store.events("a1").unwrap();
        let in_a = store.sessions_in_workspace("/tmp/beast-a").unwrap();
        let ids: Vec<_> = in_a.iter().map(|row| row.id.as_str()).collect();
        assert_eq!(ids, vec!["a1", "a2"]);
        assert!(in_a.iter().all(|row| row.workspace == "/tmp/beast-a"));
        assert_eq!(
            in_a,
            listed
                .iter()
                .filter(|row| row.workspace == "/tmp/beast-a")
                .cloned()
                .collect::<Vec<_>>()
        );
        assert!(store.sessions_in_workspace("/tmp/beast").unwrap().is_empty());
        assert!(store.sessions_in_workspace("/tmp").unwrap().is_empty());
        assert!(store.sessions_in_workspace("").unwrap().is_empty());
        assert_eq!(store.list_sessions().unwrap(), listed);
        assert_eq!(store.events("a1").unwrap(), events_before);
        store.verify_chain("a1").unwrap();
    }

    #[test]
    fn event_kind_counts_groups_by_kind_for_one_session() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        let now = now_rfc3339();
        let session = |id: &str| SessionRow {
            id: id.into(),
            created_at: now.clone(),
            updated_at: now.clone(),
            provider: "mock".into(),
            model: "mock-fast".into(),
            status: "running".into(),
            workspace: dir.path().display().to_string(),
            parent_id: None,
        };
        store.create_session(&session("s")).unwrap();
        store.create_session(&session("other")).unwrap();
        assert!(store.event_kind_counts("s").unwrap().is_empty());

        store.append_event("s", "note", serde_json::json!({"text": "one"})).unwrap();
        store.append_event("s", "ping", serde_json::json!({"text": "pong"})).unwrap();
        store.append_event("s", "note", serde_json::json!({"text": "two"})).unwrap();
        store.append_event("other", "note", serde_json::json!({"text": "elsewhere"})).unwrap();

        let events_before = store.events("s").unwrap();
        assert_eq!(
            store.event_kind_counts("s").unwrap(),
            vec![("note".to_string(), 2), ("ping".to_string(), 1)]
        );
        assert_eq!(store.event_kind_counts("other").unwrap(), vec![("note".to_string(), 1)]);
        let missing = store.event_kind_counts("missing").unwrap_err();
        assert_eq!(missing.to_string(), store.session("missing").unwrap_err().to_string());
        assert_eq!(store.events("s").unwrap(), events_before);
        store.verify_chain("s").unwrap();
        store.verify_chain("other").unwrap();
    }

    #[test]
    fn two_connections_racing_for_free_paths_each_path_gets_exactly_one_holder() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let racers: Vec<_> = ["left", "right"]
            .into_iter()
            .map(|session| {
                let store = Store::open(&path).unwrap();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    (0..200)
                        .filter(|index| {
                            store.claim_file(session, &format!("f{index}"), "h").is_ok()
                        })
                        .count()
                })
            })
            .collect();
        let won: usize = racers.into_iter().map(|racer| racer.join().unwrap()).sum();
        assert_eq!(won, 200, "every path has one holder and no path has two");
        let store = Store::open(&path).unwrap();
        assert_eq!(store.claims().unwrap().len(), 200);
        // A holder may refresh its own claim. Releasing someone else's does nothing.
        let holder = store.claim_holder("f0").unwrap().unwrap();
        let other = if holder == "left" { "right" } else { "left" };
        store.claim_file(&holder, "f0", "h2").unwrap();
        assert!(store.claim_file(other, "f0", "h3").is_err());
        assert_eq!(store.release_claim(other, "f0").unwrap(), 0);
        assert_eq!(store.release_claim(&holder, "f0").unwrap(), 1);
    }

    fn agent_session(store: &Store, id: &str, created_at: &str, workspace: &str) {
        store
            .create_session(&SessionRow {
                id: id.into(),
                created_at: created_at.into(),
                updated_at: created_at.into(),
                provider: "mock".into(),
                model: "mock".into(),
                status: "running".into(),
                workspace: workspace.into(),
                parent_id: None,
            })
            .unwrap();
    }

    #[test]
    fn an_agent_goes_from_queued_to_running_to_done() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        let id = store.create_agent("p", "reviewer", "look").unwrap();
        let row = store.agent(&id).unwrap();
        assert_eq!(row.state, "queued");
        assert_eq!((row.worktree, row.session_id, row.detail.as_str()), (None, None, ""));
        store.start_agent(&id, Some("/tmp/wt")).unwrap();
        store.set_agent_session(&id, "child").unwrap();
        let row = store.agent(&id).unwrap();
        assert_eq!(row.state, "running");
        assert_eq!(row.worktree.as_deref(), Some("/tmp/wt"));
        assert_eq!(row.session_id.as_deref(), Some("child"));
        store.finish_agent(&id, "done", "ok").unwrap();
        let row = store.agent(&id).unwrap();
        assert_eq!((row.state.as_str(), row.detail.as_str()), ("done", "ok"));
        assert!(store.agent("missing").is_err());
        assert!(store.set_agent_session("missing", "x").is_err());
    }

    #[test]
    fn a_finished_agent_cannot_change_and_finish_needs_a_terminal_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        let id = store.create_agent("p", "implementer", "t").unwrap();
        assert!(store.finish_agent(&id, "running", "").is_err());
        assert!(store.finish_agent(&id, "queued", "").is_err());
        assert!(store.finish_agent(&id, "bogus", "").is_err());
        assert_eq!(store.agent(&id).unwrap().state, "queued");
        store.finish_agent(&id, "failed", "boom").unwrap();
        assert!(store.finish_agent(&id, "done", "later").is_err());
        assert!(store.start_agent(&id, None).is_err());
        let row = store.agent(&id).unwrap();
        assert_eq!((row.state.as_str(), row.detail.as_str()), ("failed", "boom"));
    }

    #[test]
    fn agents_list_oldest_first_by_parent_and_newest_first_by_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        agent_session(&store, "pa", "2020-01-01T00:00:01Z", "/tmp/a");
        agent_session(&store, "pb", "2020-01-01T00:00:02Z", "/tmp/b");
        let first = store.create_agent("pa", "reviewer", "one").unwrap();
        let other = store.create_agent("pb", "reviewer", "other").unwrap();
        let second = store.create_agent("pa", "security", "two").unwrap();
        let of_a: Vec<_> = store.agents_of("pa").unwrap().into_iter().map(|a| a.id).collect();
        assert_eq!(of_a, vec![first.clone(), second.clone()]);
        let in_a: Vec<_> =
            store.agents_in_workspace("/tmp/a").unwrap().into_iter().map(|a| a.id).collect();
        assert_eq!(in_a, vec![second, first]);
        let in_b: Vec<_> =
            store.agents_in_workspace("/tmp/b").unwrap().into_iter().map(|a| a.id).collect();
        assert_eq!(in_b, vec![other]);
        assert!(store.agents_in_workspace("").unwrap().is_empty());
        assert!(store.agents_in_workspace("/tmp/none").unwrap().is_empty());
    }

    #[test]
    fn only_agents_whose_parent_holds_no_live_lease_are_marked_crashed() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        store.acquire_session_lease("live", "o", 0, 1_000).unwrap();
        store.acquire_session_lease("expired", "o", 0, 100).unwrap();
        let alive = store.create_agent("live", "reviewer", "t").unwrap();
        store.start_agent(&alive, None).unwrap();
        let orphan = store.create_agent("gone", "implementer", "t").unwrap();
        store.start_agent(&orphan, Some("/tmp/wt-orphan")).unwrap();
        let lapsed = store.create_agent("expired", "security", "t").unwrap();
        let done = store.create_agent("gone", "reviewer", "t").unwrap();
        store.finish_agent(&done, "done", "fine").unwrap();

        let changed = store.mark_crashed_agents(500).unwrap();
        let mut ids: Vec<_> = changed.iter().map(|row| row.id.clone()).collect();
        ids.sort();
        let mut expected = vec![orphan.clone(), lapsed.clone()];
        expected.sort();
        assert_eq!(ids, expected);
        let orphan_row = changed.iter().find(|row| row.id == orphan).unwrap();
        assert_eq!(orphan_row.state, "crashed");
        assert_eq!(orphan_row.worktree.as_deref(), Some("/tmp/wt-orphan"));
        assert_eq!(orphan_row.detail, "parent run ended without finishing this agent");
        assert_eq!(store.agent(&alive).unwrap().state, "running");
        assert_eq!(store.agent(&done).unwrap().state, "done");
        assert!(store.mark_crashed_agents(500).unwrap().is_empty());
    }
}
