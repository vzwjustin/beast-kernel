//! The part of the Linux desktop app that is not drawing.
//!
//! It finds the `beast` binary, runs it as a child process, parses its JSON,
//! lists sessions and follows one. The window in `main.rs` only draws a
//! [`Model`]. This code never reads credential files and never opens the
//! network. Its only writes are the last workspace path and the theme choice, in
//! the user's config directory ([`remember`]); the `beast` child it starts writes under the
//! workspace's `.beast/`, and session reads are read-only.

pub mod git;
pub mod locate;
pub mod model;
pub mod picker;
pub mod process;
pub mod remember;
pub mod sessions;
pub mod subscriptions;
pub mod tools;

pub use locate::{locate, Located};
pub use model::{
    changed_files, contract_chip, contrast_ratio, describe_exit, describe_missing_beast,
    describe_session, describe_tool, group_sessions, meter_summary, reply_items, status_tone,
    status_word, today_number, Card, CardKind, CardStatus, ChangeState, Changes, Day, Diff,
    DiffKind, Human, Item, Model, Tab, Tone, ToolRun, Welcome,
};
