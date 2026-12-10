//! The part of the Linux desktop app that is not drawing.
//!
//! It finds the `beast` binary, runs it as a child process, parses its JSON,
//! lists sessions and follows one. The window in `main.rs` only draws a
//! [`Model`]. This code never reads credential files and never opens the
//! network. Its only write is the last workspace path, in the user's config
//! directory ([`remember`]); the `beast` child it starts writes under the
//! workspace's `.beast/`, and session reads are read-only.

pub mod locate;
pub mod model;
pub mod picker;
pub mod process;
pub mod remember;
pub mod sessions;
pub mod subscriptions;

pub use locate::{locate, Located};
pub use model::{Model, Tab};
