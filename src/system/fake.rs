//! An in-memory [`System`] for tests. Commands are answered by matching on their text.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::{Cmd, Output, System};

type Responder = Box<dyn Fn(&Cmd) -> Option<Output> + Send + Sync>;

#[derive(Default)]
pub struct FakeSystem {
    pub files: Mutex<BTreeMap<PathBuf, String>>,
    pub dirs: Mutex<Vec<PathBuf>>,
    responders: Vec<(String, Responder)>,
    pub calls: Mutex<Vec<Cmd>>,
}

/// The text a responder matches on: program then args, space-separated.
pub fn line(cmd: &Cmd) -> String {
    std::iter::once(cmd.program.as_str())
        .chain(cmd.args.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn ok(stdout: &str) -> Output {
    Output {
        success: true,
        stdout: stdout.into(),
        stderr: String::new(),
    }
}

/// A successful command that printed to stderr (like `ssh -V`).
pub fn ok_err(stderr: &str) -> Output {
    Output {
        success: true,
        stdout: String::new(),
        stderr: stderr.into(),
    }
}

pub fn fail(stderr: &str) -> Output {
    Output {
        success: false,
        stdout: String::new(),
        stderr: stderr.into(),
    }
}

impl FakeSystem {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn file(self, path: &str, contents: &str) -> Self {
        self.files
            .lock()
            .unwrap()
            .insert(PathBuf::from(path), contents.into());
        self
    }

    pub fn dir(self, path: &str) -> Self {
        self.dirs.lock().unwrap().push(PathBuf::from(path));
        self
    }

    /// Answers any command whose line starts with `prefix` (first match wins).
    pub fn on(mut self, prefix: &str, output: Output) -> Self {
        self.responders
            .push((prefix.into(), Box::new(move |_| Some(output.clone()))));
        self
    }

    pub fn on_with(
        mut self,
        prefix: &str,
        f: impl Fn(&Cmd) -> Option<Output> + Send + Sync + 'static,
    ) -> Self {
        self.responders.push((prefix.into(), Box::new(f)));
        self
    }

    pub fn contents(&self, path: &str) -> Option<String> {
        self.files.lock().unwrap().get(Path::new(path)).cloned()
    }

    pub fn lines_run(&self) -> Vec<String> {
        self.calls.lock().unwrap().iter().map(line).collect()
    }
}

impl System for FakeSystem {
    fn home(&self) -> PathBuf {
        PathBuf::from("/Users/me")
    }

    fn run(&self, cmd: &Cmd) -> io::Result<Output> {
        self.calls.lock().unwrap().push(cmd.clone());
        let l = line(cmd);
        for (prefix, f) in &self.responders {
            if l.starts_with(prefix.as_str())
                && let Some(out) = f(cmd)
            {
                return Ok(out);
            }
        }
        Err(io::Error::new(io::ErrorKind::NotFound, l))
    }

    fn read_to_string(&self, path: &Path) -> io::Result<String> {
        self.files
            .lock()
            .unwrap()
            .get(path)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, path.display().to_string()))
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.read_to_string(path).map(String::into_bytes)
    }

    fn is_file(&self, path: &Path) -> bool {
        self.files.lock().unwrap().contains_key(path)
    }

    fn is_dir(&self, path: &Path) -> bool {
        let dirs = self.dirs.lock().unwrap();
        dirs.iter().any(|d| d == path)
            || self
                .files
                .lock()
                .unwrap()
                .keys()
                .any(|f| f.starts_with(path) && f != path)
    }

    fn list_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
        let mut out: Vec<PathBuf> = self
            .files
            .lock()
            .unwrap()
            .keys()
            .chain(self.dirs.lock().unwrap().iter())
            .filter_map(|p| {
                let rest = p.strip_prefix(path).ok()?;
                let first = rest.components().next()?;
                Some(path.join(first))
            })
            .collect();
        out.sort();
        out.dedup();
        Ok(out)
    }

    fn canonical(&self, path: &Path) -> PathBuf {
        path.to_path_buf()
    }

    fn write_file(&self, path: &Path, contents: &str) -> io::Result<()> {
        self.files
            .lock()
            .unwrap()
            .insert(path.to_path_buf(), contents.into());
        Ok(())
    }

    fn make_temp_dir(&self) -> io::Result<PathBuf> {
        let dir = PathBuf::from("/tmp/pqc-fake");
        self.dirs.lock().unwrap().push(dir.clone());
        Ok(dir)
    }

    fn remove_dir_all(&self, path: &Path) {
        self.files
            .lock()
            .unwrap()
            .retain(|p, _| !p.starts_with(path));
        self.dirs.lock().unwrap().retain(|p| !p.starts_with(path));
    }
}
