//! Which checks the user turned off, kept in `~/Library/Application Support/pqc/settings.json`
//! on macOS and `~/.config/pqc/settings.json` on Linux.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::system::Os;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub disabled: BTreeSet<String>,
}

impl Settings {
    pub fn path(home: &Path, os: Os) -> PathBuf {
        match os {
            Os::Mac => home.join("Library/Application Support/pqc/settings.json"),
            Os::Linux => home.join(".config/pqc/settings.json"),
        }
    }

    /// Missing or unreadable settings mean every check is on.
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(self)?)
    }

    pub fn is_enabled(&self, check: &str) -> bool {
        !self.disabled.contains(check)
    }

    pub fn toggle(&mut self, check: &str) {
        if !self.disabled.remove(check) {
            self.disabled.insert(check.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_toggles() {
        let dir = std::env::temp_dir().join(format!("pqc-settings-{}", std::process::id()));
        let path = dir.join("settings.json");
        let mut s = Settings::load(&path);
        assert!(s.is_enabled("tls.curl"));
        s.toggle("tls.curl");
        s.save(&path).unwrap();
        let loaded = Settings::load(&path);
        assert!(!loaded.is_enabled("tls.curl"));
        let mut again = loaded;
        again.toggle("tls.curl");
        assert!(again.is_enabled("tls.curl"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
