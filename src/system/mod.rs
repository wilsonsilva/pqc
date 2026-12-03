//! Everything the checks need from the machine, behind a trait so they can run against a fake.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

mod host;
pub use host::HostSystem;

#[cfg(test)]
pub mod fake;

/// The operating system the checks look at. Paths, tools and advice differ between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    Mac,
    /// Linux, and any other Unix pqc is built for.
    Linux,
}

impl Os {
    /// The one pqc was built for.
    pub const fn current() -> Os {
        if cfg!(target_os = "macos") {
            Os::Mac
        } else {
            Os::Linux
        }
    }
}

/// A command to run. It starts from an empty environment plus `HOME`, `LANG` and a basic
/// `PATH`, so pqc's own environment never changes what a check sees.
#[derive(Clone, Debug, PartialEq)]
pub struct Cmd {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<PathBuf>,
    /// Killed after this long; the default suits local commands, network probes set their own.
    pub timeout: Duration,
}

impl Cmd {
    pub fn new(program: impl Into<String>, args: &[&str]) -> Self {
        Cmd {
            program: program.into(),
            args: args.iter().map(|a| a.to_string()).collect(),
            env: Vec::new(),
            cwd: None,
            timeout: Duration::from_secs(10),
        }
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    pub fn cwd(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cwd = Some(dir.into());
        self
    }

    pub fn timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Output {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    /// stdout then stderr: version banners land on either.
    pub fn all(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

pub trait System: Send + Sync {
    fn home(&self) -> PathBuf;
    fn run(&self, cmd: &Cmd) -> io::Result<Output>;
    fn read_to_string(&self, path: &Path) -> io::Result<String>;
    fn read(&self, path: &Path) -> io::Result<Vec<u8>>;
    fn is_file(&self, path: &Path) -> bool;
    fn is_dir(&self, path: &Path) -> bool;
    fn list_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>>;
    /// The real file a path points at (symlinks resolved), for de-duplicating binaries.
    fn canonical(&self, path: &Path) -> PathBuf;
    fn write_file(&self, path: &Path, contents: &str) -> io::Result<()>;
    /// A new, empty directory for scratch work.
    fn make_temp_dir(&self) -> io::Result<PathBuf>;
    fn remove_dir_all(&self, path: &Path);
}
