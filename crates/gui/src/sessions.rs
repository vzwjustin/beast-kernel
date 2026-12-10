//! Sessions and the live follow view, read from the workspace's `.beast/beast.db`.
//!
//! The database is opened read-only, as `beast watch` does, so the run that
//! writes it does not have to cooperate and nothing here can change it.
//! shortcut: reads the store in-process instead of spawning `beast session
//! list` and `beast watch --json-lines`; it reuses `beast-tui`'s fold of events
//! into a view so the two front ends cannot disagree about a session.

use std::path::Path;

use beast_kernel::Event;
use beast_store::{db_path, SessionRow, Store};
use beast_tui::{Follower, WatchLimits, WatchState};

/// Every session of the workspace, newest first. A workspace with no database has none.
///
/// # Errors
/// When the database exists but cannot be read.
pub fn list(workspace: &Path) -> Result<Vec<SessionRow>, String> {
    let path = db_path(workspace);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let store = Store::open_read_only(&path).map_err(|error| error.to_string())?;
    let mut rows = store.list_sessions().map_err(|error| error.to_string())?;
    rows.reverse();
    Ok(rows)
}

/// The task each session in `ids` started with, as `(id, text)`. A session
/// with no instruction event yet is left out.
#[must_use]
pub fn instructions(workspace: &Path, ids: &[String]) -> Vec<(String, String)> {
    let Ok(store) = Store::open_read_only(&db_path(workspace)) else { return Vec::new() };
    ids.iter()
        .filter_map(|id| {
            let events = store.events(id).ok()?;
            let first = events.iter().find(|event| event.kind == "user_instruction")?;
            let text = first.payload.get("text")?.as_str()?;
            Some((id.clone(), text.to_string()))
        })
        .collect()
}

/// Events kept for the conversation view. A longer session shows its first ones.
const EVENT_CAP: usize = 5000;

/// A session being followed.
pub struct Watch {
    follower: Follower,
    pub state: WatchState,
    /// The stored events, in order, for the conversation and the Changes panel.
    pub events: Vec<Event>,
}

impl Watch {
    /// # Errors
    /// When the database cannot be opened read-only.
    pub fn open(workspace: &Path, session_id: &str) -> Result<Self, String> {
        let store =
            Store::open_read_only(&db_path(workspace)).map_err(|error| error.to_string())?;
        // shortcut: no budget limits, so the meters show usage without a bar until a `run_budget` event arrives.
        let state = WatchState::new(session_id, WatchLimits::default());
        Ok(Self { follower: Follower::new(store, session_id), state, events: Vec::new() })
    }

    /// Fold in what was written since the last poll. Returns whether the session ended.
    ///
    /// # Errors
    /// When the session is gone or the database cannot be read.
    pub fn poll(&mut self) -> Result<bool, String> {
        let batch = self.follower.poll().map_err(|error| error.to_string())?;
        for event in &batch.events {
            self.state.apply_event(event);
            if self.events.len() < EVENT_CAP {
                self.events.push(event.clone());
            }
        }
        self.state.apply_session(&batch.session);
        Ok(batch.ended())
    }
}
