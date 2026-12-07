//! Apply a Landlock ruleset in this process, then prove it.
//!
//! Usage: `beast-landlock-probe <allowed-dir> <forbidden-path>`
//!
//! Exit 0 when the ruleset is enforced, a marker file exists in the allowed
//! directory, and the forbidden path cannot be opened for writing. Exit 2
//! when Landlock cannot be applied. The forbidden path is not created or
//! modified.

use std::env;
use std::path::Path;
use std::process::ExitCode;

use beast_tools::{landlock_probe, LandlockProbe};

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let Some(allowed) = args.next() else {
        eprintln!("usage: beast-landlock-probe <allowed-dir> <forbidden-path>");
        return ExitCode::from(1);
    };
    let Some(forbidden) = args.next() else {
        eprintln!("usage: beast-landlock-probe <allowed-dir> <forbidden-path>");
        return ExitCode::from(1);
    };
    if args.next().is_some() {
        eprintln!("usage: beast-landlock-probe <allowed-dir> <forbidden-path>");
        return ExitCode::from(1);
    }

    match landlock_probe(Path::new(&allowed), Path::new(&forbidden)) {
        Ok(LandlockProbe::Applied) => ExitCode::SUCCESS,
        Ok(LandlockProbe::Unavailable) => {
            println!("landlock unavailable");
            ExitCode::from(2)
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(1)
        }
    }
}
