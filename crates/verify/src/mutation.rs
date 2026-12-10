//! Run a test command against mutants of one file and put the file back.
//!
//! [`MutationGuard`] owns the original bytes of the file. Before the first
//! mutant it writes them to a backup file and refuses to start if a backup is
//! already there, because that means an earlier run did not finish. After
//! every mutant it writes the original back and reads it again to check. When
//! the guard is dropped, on an error or a panic, it restores the file too. The
//! backup is deleted only after a restore that read back the same bytes. A
//! process killed outright (SIGKILL, power loss) runs no code: the backup is
//! then the copy to restore from, and the next run refuses until it is gone.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::CommandRunner;

/// What a test command did with one mutant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MutantOutcome {
    /// The command exited non-zero: the tests noticed the change.
    Killed { exit: i32 },
    /// The command exited 0: the tests did not notice the change.
    Survived,
    /// The command was still running at the limit and was killed. Counted
    /// as noticed, as a mutant that makes the tests hang is.
    Timeout,
}

impl MutantOutcome {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Killed { .. } => "KILLED",
            Self::Survived => "SURVIVED",
            Self::Timeout => "TIMEOUT",
        }
    }
}

/// Restores one file to its original bytes after each mutant, on drop, and
/// before deleting its backup.
#[derive(Debug)]
pub struct MutationGuard {
    file: PathBuf,
    backup: PathBuf,
    original: Vec<u8>,
    armed: bool,
}

impl MutationGuard {
    /// An error naming `backup` when it exists: an earlier run stopped before
    /// it restored `file`, and `backup` holds the original.
    pub fn refuse_stale_backup(file: &Path, backup: &Path) -> Result<(), String> {
        if fs::symlink_metadata(backup).is_ok() {
            return Err(format!(
                "a backup from an unfinished mutation run exists at {}; it holds the original of {}. Restore it with `cp '{}' '{}'` (or delete the backup if the file is already right), then run again",
                backup.display(),
                file.display(),
                backup.display(),
                file.display()
            ));
        }
        Ok(())
    }

    /// Read `file`, write its bytes to `backup`, and check the backup reads
    /// back the same. Refuses when `backup` already exists.
    pub fn arm(file: &Path, backup: &Path) -> Result<Self, String> {
        Self::refuse_stale_backup(file, backup)?;
        let original = fs::read(file)
            .map_err(|error| format!("could not read {}: {error}", file.display()))?;
        if let Some(parent) = backup.parent() {
            fs::create_dir_all(parent).map_err(|error| {
                format!("could not create backup directory {}: {error}", parent.display())
            })?;
        }
        let write = || -> std::io::Result<()> {
            let mut out = fs::OpenOptions::new().write(true).create_new(true).open(backup)?;
            out.write_all(&original)?;
            out.sync_all()
        };
        write().map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                Self::refuse_stale_backup(file, backup).unwrap_err()
            } else {
                format!("could not write backup {}: {error}", backup.display())
            }
        })?;
        if fs::read(backup).ok().as_deref() != Some(original.as_slice()) {
            let _ = fs::remove_file(backup);
            return Err(format!("the backup {} did not read back the same", backup.display()));
        }
        Ok(Self { file: file.to_path_buf(), backup: backup.to_path_buf(), original, armed: true })
    }

    /// The file's bytes when the guard was armed.
    #[must_use]
    pub fn original(&self) -> &[u8] {
        &self.original
    }

    /// Run the test command on the unmutated file through `run`, the runner a
    /// contract `command` requirement uses (the policy's Exec check, limits and
    /// sandbox, when it is the guarded one). `Ok(Some(exit))` when it finished,
    /// `Ok(None)` when it was killed at `limit`, `Err` when it was refused or
    /// stopped.
    pub fn baseline(
        &self,
        run: CommandRunner<'_>,
        command: &str,
        limit: Duration,
    ) -> Result<Option<i32>, String> {
        self.restore()?;
        run(command, Some(limit))
    }

    /// Write `mutant` to the file, run `command` through `run` with `limit` as
    /// for [`Self::baseline`], then restore the original. The restore runs, and
    /// is checked, whether or not the command ran. An error from the restore wins.
    pub fn try_mutant(
        &self,
        run: CommandRunner<'_>,
        command: &str,
        limit: Duration,
        mutant: &[u8],
    ) -> Result<MutantOutcome, String> {
        let ran = fs::write(&self.file, mutant)
            .map_err(|error| format!("could not write mutant to {}: {error}", self.file.display()))
            .and_then(|()| run(command, Some(limit)));
        self.restore()?;
        Ok(match ran? {
            Some(0) => MutantOutcome::Survived,
            Some(exit) => MutantOutcome::Killed { exit },
            None => MutantOutcome::Timeout,
        })
    }

    /// Restore the file, check it, and delete the backup.
    pub fn finish(mut self) -> Result<(), String> {
        self.restore()?;
        self.armed = false;
        fs::remove_file(&self.backup).map_err(|error| {
            format!(
                "{} is restored but its backup {} could not be deleted: {error}",
                self.file.display(),
                self.backup.display()
            )
        })
    }

    fn restore(&self) -> Result<(), String> {
        let wrote = fs::write(&self.file, &self.original);
        if wrote.is_ok() && fs::read(&self.file).ok().as_deref() == Some(self.original.as_slice()) {
            return Ok(());
        }
        Err(format!(
            "could not restore {}; its original is kept at {}",
            self.file.display(),
            self.backup.display()
        ))
    }
}

impl Drop for MutationGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        match self.restore() {
            Ok(()) => {
                let _ = fs::remove_file(&self.backup);
            }
            Err(error) => eprintln!("beast: {error}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use super::{MutantOutcome, MutationGuard};

    /// The crate's unguarded runner in `dir`, stopped by `stop`.
    fn runner<'a>(
        dir: &'a Path,
        stop: &'a AtomicBool,
    ) -> impl Fn(&str, Option<Duration>) -> Result<Option<i32>, String> + 'a {
        move |command, limit| crate::run_command(dir, command, limit, Some(stop))
    }

    const ORIGINAL: &[u8] = b"fn add(a: i32, b: i32) -> i32 { a + b }\n";

    fn setup() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("src.rs");
        std::fs::write(&file, ORIGINAL).unwrap();
        let backup = dir.path().join(".beast").join("mutate-backup").join("src.rs");
        (dir, file, backup)
    }

    #[test]
    fn arm_writes_the_backup_and_finish_restores_and_deletes_it() {
        let (_dir, file, backup) = setup();
        let guard = MutationGuard::arm(&file, &backup).unwrap();
        assert_eq!(std::fs::read(&backup).unwrap(), ORIGINAL);
        std::fs::write(&file, b"changed").unwrap();
        guard.finish().unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), ORIGINAL);
        assert!(!backup.exists());
    }

    #[test]
    fn a_stale_backup_is_refused_and_left_alone() {
        let (_dir, file, backup) = setup();
        std::fs::create_dir_all(backup.parent().unwrap()).unwrap();
        std::fs::write(&backup, b"older original").unwrap();
        let error = MutationGuard::arm(&file, &backup).unwrap_err();
        assert!(error.contains("unfinished mutation run"), "{error}");
        assert!(error.contains("cp '"), "{error}");
        assert_eq!(std::fs::read(&backup).unwrap(), b"older original");
        assert_eq!(std::fs::read(&file).unwrap(), ORIGINAL);
    }

    #[test]
    fn drop_restores_the_file_and_deletes_the_backup() {
        let (_dir, file, backup) = setup();
        {
            let _guard = MutationGuard::arm(&file, &backup).unwrap();
            std::fs::write(&file, b"mutant").unwrap();
        }
        assert_eq!(std::fs::read(&file).unwrap(), ORIGINAL);
        assert!(!backup.exists());
    }

    #[test]
    fn a_panic_while_a_mutant_is_written_restores_the_file() {
        let (_dir, file, backup) = setup();
        let panicked = std::panic::catch_unwind(|| {
            let _guard = MutationGuard::arm(&file, &backup).unwrap();
            std::fs::write(&file, b"mutant").unwrap();
            panic!("stop mid-run");
        });
        assert!(panicked.is_err());
        assert_eq!(std::fs::read(&file).unwrap(), ORIGINAL);
        assert!(!backup.exists());
    }

    #[test]
    fn try_mutant_reports_killed_survived_and_timeout_and_restores_each_time() {
        let (dir, file, backup) = setup();
        let guard = MutationGuard::arm(&file, &backup).unwrap();
        let stop = AtomicBool::new(false);
        let limit = Duration::from_secs(5);
        let check = "grep -q 'a + b' src.rs";
        assert_eq!(guard.baseline(&runner(dir.path(), &stop), check, limit).unwrap(), Some(0));
        let minus = b"fn add(a: i32, b: i32) -> i32 { a - b }\n";
        assert_eq!(
            guard.try_mutant(&runner(dir.path(), &stop), check, limit, minus).unwrap(),
            MutantOutcome::Killed { exit: 1 }
        );
        assert_eq!(std::fs::read(&file).unwrap(), ORIGINAL);
        assert_eq!(
            guard.try_mutant(&runner(dir.path(), &stop), "true", limit, minus).unwrap(),
            MutantOutcome::Survived
        );
        assert_eq!(std::fs::read(&file).unwrap(), ORIGINAL);
        let hang = "grep -q 'a + b' src.rs || sleep 30";
        assert_eq!(
            guard
                .try_mutant(&runner(dir.path(), &stop), hang, Duration::from_secs(1), minus)
                .unwrap(),
            MutantOutcome::Timeout
        );
        assert_eq!(std::fs::read(&file).unwrap(), ORIGINAL);
        guard.finish().unwrap();
        assert!(!backup.exists());
    }

    #[test]
    fn a_stop_kills_the_command_and_the_file_is_restored() {
        let (dir, file, backup) = setup();
        let guard = MutationGuard::arm(&file, &backup).unwrap();
        let stop = AtomicBool::new(true);
        let error = guard
            .try_mutant(&runner(dir.path(), &stop), "sleep 30", Duration::from_secs(60), b"mutant")
            .unwrap_err();
        assert_eq!(error, "interrupted");
        assert_eq!(std::fs::read(&file).unwrap(), ORIGINAL);
        drop(guard);
        assert!(!backup.exists());
    }

    #[test]
    fn a_test_command_that_edits_the_file_is_undone() {
        let (dir, file, backup) = setup();
        let guard = MutationGuard::arm(&file, &backup).unwrap();
        let stop = AtomicBool::new(false);
        let outcome = guard
            .try_mutant(
                &runner(dir.path(), &stop),
                "echo junk > src.rs",
                Duration::from_secs(5),
                b"x",
            )
            .unwrap();
        assert_eq!(outcome, MutantOutcome::Survived);
        assert_eq!(std::fs::read(&file).unwrap(), ORIGINAL);
        guard.finish().unwrap();
    }
}
