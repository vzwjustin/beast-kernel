//! The folder picker. The dialog blocks until the user answers, so it runs on
//! its own thread and the window polls for the answer.
//!
//! The dialog comes from `rfd` with its xdg-desktop-portal backend: no GTK is
//! linked. `rfd` talks to the portal through `libdbus` loaded at run time and
//! falls back to the `zenity` program. When neither exists the dialog cannot
//! open and the answer is [`Pick::Nothing`], which the window words honestly.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};

/// What a poll found.
#[derive(Debug, PartialEq, Eq)]
pub enum Pick {
    /// The dialog is still open (or none was started).
    Waiting,
    /// The dialog closed without a folder: cancelled, or no portal or zenity to show it.
    Nothing,
    Folder(PathBuf),
    /// A file, from [`Picker::open_file`].
    File(PathBuf),
}

#[derive(Default)]
pub struct Picker {
    answer: Option<Receiver<Option<PathBuf>>>,
    /// Whether the open dialog asks for a file, not a folder.
    file: bool,
}

impl Picker {
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.answer.is_some()
    }

    /// Open the dialog, starting in `start` when that is a directory. Does
    /// nothing while a dialog is already open.
    pub fn open(&mut self, start: &Path) {
        if self.answer.is_some() {
            return;
        }
        self.file = false;
        let start = start.is_dir().then(|| start.to_path_buf());
        self.open_with(move || {
            let mut dialog = rfd::FileDialog::new().set_title("Choose a workspace folder");
            if let Some(start) = start {
                dialog = dialog.set_directory(start);
            }
            dialog.pick_folder()
        });
    }

    /// Open the dialog for one file, starting in `start` when that is a directory.
    pub fn open_file(&mut self, start: &Path) {
        if self.answer.is_some() {
            return;
        }
        self.file = true;
        let start = start.is_dir().then(|| start.to_path_buf());
        self.open_with(move || {
            let mut dialog = rfd::FileDialog::new().set_title("Choose a file");
            if let Some(start) = start {
                dialog = dialog.set_directory(start);
            }
            dialog.pick_file()
        });
    }

    /// Run `ask` on a thread and hand its answer to [`Picker::poll`].
    pub(crate) fn open_with(&mut self, ask: impl FnOnce() -> Option<PathBuf> + Send + 'static) {
        if self.answer.is_some() {
            return;
        }
        let (send, receive) = mpsc::channel();
        match std::thread::Builder::new().name("folder-picker".into()).spawn(move || {
            // The window may have been closed; a failed send is fine.
            let _ = send.send(ask());
        }) {
            Ok(_) => self.answer = Some(receive),
            Err(_) => self.answer = Some(ready(None)),
        }
    }

    /// The answer, once. After `Folder` or `Nothing` the picker can be opened again.
    pub fn poll(&mut self) -> Pick {
        let Some(receive) = &self.answer else { return Pick::Waiting };
        let answer = match receive.try_recv() {
            Ok(answer) => answer,
            Err(TryRecvError::Empty) => return Pick::Waiting,
            // The thread ended without answering (it panicked).
            Err(TryRecvError::Disconnected) => None,
        };
        self.answer = None;
        let wrap = if self.file { Pick::File } else { Pick::Folder };
        answer.map_or(Pick::Nothing, wrap)
    }
}

fn ready(answer: Option<PathBuf>) -> Receiver<Option<PathBuf>> {
    let (send, receive) = mpsc::channel();
    let _ = send.send(answer);
    receive
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn wait(picker: &mut Picker) -> Pick {
        let start = Instant::now();
        loop {
            match picker.poll() {
                Pick::Waiting if start.elapsed() < Duration::from_secs(5) => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                other => return other,
            }
        }
    }

    #[test]
    fn the_answer_comes_back_once_and_the_picker_can_open_again() {
        let mut picker = Picker::default();
        assert_eq!(picker.poll(), Pick::Waiting);
        let (release, hold) = mpsc::channel::<()>();
        picker.open_with(move || {
            hold.recv().ok();
            Some(PathBuf::from("/work"))
        });
        assert!(picker.is_open());
        assert_eq!(picker.poll(), Pick::Waiting);
        // A second open while the dialog is up is ignored: the first answer is the one that returns.
        picker.open_with(|| Some(PathBuf::from("/other")));
        release.send(()).unwrap();
        assert_eq!(wait(&mut picker), Pick::Folder(PathBuf::from("/work")));
        assert!(!picker.is_open());
        assert_eq!(picker.poll(), Pick::Waiting);
        picker.open_with(|| None);
        assert_eq!(wait(&mut picker), Pick::Nothing);
    }

    #[test]
    fn a_file_dialog_answers_with_a_file_and_a_folder_dialog_with_a_folder() {
        let mut picker = Picker { file: true, ..Picker::default() };
        picker.open_with(|| Some(PathBuf::from("/work/a.diff")));
        assert_eq!(wait(&mut picker), Pick::File(PathBuf::from("/work/a.diff")));
        picker.file = false;
        picker.open_with(|| Some(PathBuf::from("/work")));
        assert_eq!(wait(&mut picker), Pick::Folder(PathBuf::from("/work")));
    }

    #[test]
    fn a_dialog_thread_that_panics_reads_as_nothing_chosen() {
        let mut picker = Picker::default();
        picker.open_with(|| panic!("dialog backend failed"));
        assert_eq!(wait(&mut picker), Pick::Nothing);
    }
}
