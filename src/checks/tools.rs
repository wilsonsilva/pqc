//! Finding binaries, reading versions, and the live TLS probe shared by the checks.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::Ctx;
use crate::system::{Cmd, Os, System};

/// Answers with the TLS version and key-exchange group the *client* negotiated (`kex=`).
pub const PROBE_URL: &str = "https://pq.cloudflareresearch.com/cdn-cgi/trace";
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(12);

/// The PATH a login shell builds, as directories. On macOS that's zsh, the default shell; on
/// Linux it's the user's `shell` (usually `$SHELL`), falling back to bash.
pub fn login_path(sys: &dyn System, os: Os, shell: Option<&str>) -> Vec<PathBuf> {
    let (mut dirs, defaults): (Vec<PathBuf>, &[&str]) = match os {
        Os::Mac => {
            let out = sys.run(
                &Cmd::new("/bin/zsh", &["-l", "-c", "print -rl -- $path"]).env("SHELL", "/bin/zsh"),
            );
            let dirs = out
                .map(|o| o.stdout.lines().map(PathBuf::from).collect())
                .unwrap_or_default();
            (dirs, &["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"])
        }
        Os::Linux => {
            let shell = shell
                .filter(|s| s.starts_with('/') && sys.is_file(Path::new(s)))
                .unwrap_or("/bin/bash");
            // Profiles may print a banner; PATH is the last line.
            let out = sys.run(
                &Cmd::new(shell, &["-l", "-c", "printf '\\n%s\\n' \"$PATH\""]).env("SHELL", shell),
            );
            let dirs = out
                .ok()
                .and_then(|o| {
                    o.stdout
                        .lines()
                        .rev()
                        .find(|l| !l.trim().is_empty())
                        .map(str::to_string)
                })
                .map(|l| {
                    l.split(':')
                        .filter(|d| d.starts_with('/'))
                        .map(PathBuf::from)
                        .collect()
                })
                .unwrap_or_default();
            (dirs, &["/usr/local/bin", "/usr/bin", "/bin", "/snap/bin"])
        }
    };
    for d in defaults {
        if !dirs.iter().any(|p| p == Path::new(d)) {
            dirs.push(d.into());
        }
    }
    dirs
}

/// Version managers' install trees, every installed version: `<root>/<tool>/<version>/bin`.
fn manager_bins(sys: &dyn System, home: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for root in [".local/share/mise/installs", ".asdf/installs"] {
        for tool in sys.list_dir(&home.join(root)).unwrap_or_default() {
            for version in sys.list_dir(&tool).unwrap_or_default() {
                out.push(version.join("bin"));
            }
        }
    }
    out
}

/// Stubs in macOS's /usr/bin that pop an install dialog unless the Command Line Tools are present.
const CLT_STUBS: &[&str] = &["git", "python3", "ruby"];

/// Every distinct `name` binary: login PATH first, then version-manager installs.
/// Shims (a symlink or wrapper that resolves to a different program, e.g. mise) are skipped,
/// and the same real file found twice is listed once.
pub fn find(ctx: &Ctx, name: &str) -> Vec<PathBuf> {
    let sys = ctx.sys;
    let mut dirs = ctx.path.clone();
    dirs.extend(manager_bins(sys, &ctx.home()));
    let mut seen = Vec::new();
    let mut found = Vec::new();
    for dir in dirs {
        let p = dir.join(name);
        if !sys.is_file(&p) {
            continue;
        }
        let real = sys.canonical(&p);
        let real_name = real.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !real_name.starts_with(name) || seen.contains(&real) {
            continue;
        }
        if ctx.os == Os::Mac
            && dir == Path::new("/usr/bin")
            && CLT_STUBS.contains(&name)
            && !has_clt(sys)
        {
            continue;
        }
        seen.push(real);
        // Through the real directory, so mise's `latest`/`3` aliases show their version.
        found.push(sys.canonical(&dir).join(name));
    }
    found
}

fn has_clt(sys: &dyn System) -> bool {
    sys.run(&Cmd::new("/usr/bin/xcode-select", &["-p"]))
        .is_ok_and(|o| o.success)
}

/// `~` instead of the home directory, for display.
pub fn tilde(ctx: &Ctx, p: &Path) -> String {
    match p.strip_prefix(ctx.home()) {
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => p.display().to_string(),
    }
}

/// The first dotted number in `text` right after `after` (e.g. `"OpenSSH_"`), as its parts.
/// Occurrences of `after` not followed by a digit are skipped.
pub fn version_after(text: &str, after: &str) -> Option<Vec<u32>> {
    text.match_indices(after).find_map(|(i, _)| {
        let v: String = text[i + after.len()..]
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let parts: Vec<u32> = v.split('.').map_while(|n| n.parse().ok()).collect();
        (!parts.is_empty()).then_some(parts)
    })
}

/// Whether `v` is at least `min`, comparing part by part (missing parts count as 0).
pub fn at_least(v: &[u32], min: &[u32]) -> bool {
    for i in 0..v.len().max(min.len()) {
        let (a, b) = (
            v.get(i).copied().unwrap_or(0),
            min.get(i).copied().unwrap_or(0),
        );
        if a != b {
            return a > b;
        }
    }
    true
}

pub fn dotted(v: &[u32]) -> String {
    v.iter().map(u32::to_string).collect::<Vec<_>>().join(".")
}

/// Whether a TLS group or SSH kex name is a post-quantum hybrid.
pub fn is_pq(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("mlkem") || n.contains("sntrup") || n.contains("kyber")
}

/// The `kex=` (and `tls=`) lines of a Cloudflare trace response.
#[derive(Clone, Debug, PartialEq)]
pub struct Trace {
    pub tls: String,
    pub kex: String,
}

pub fn parse_trace(text: &str) -> Option<Trace> {
    let get = |key: &str| {
        text.lines()
            .find_map(|l| l.trim().strip_prefix(key))
            .map(str::to_string)
    };
    Some(Trace {
        kex: get("kex=")?,
        tls: get("tls=").unwrap_or_default(),
    })
}

/// What a live probe from one client found.
pub enum Probe {
    Got(Trace),
    /// The client ran but no trace came back (offline, TLS error, ...).
    Failed(String),
}

/// Runs a probe command and reads the trace it prints.
pub fn probe(sys: &dyn System, cmd: Cmd) -> Probe {
    match sys.run(&cmd.timeout(PROBE_TIMEOUT)) {
        Ok(out) => match parse_trace(&out.stdout) {
            Some(t) => Probe::Got(t),
            None => Probe::Failed(first_line(&out.all()).unwrap_or("no answer".into())),
        },
        Err(e) => Probe::Failed(e.to_string()),
    }
}

pub fn first_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(160).collect())
}

/// An app bundle's short version string.
pub fn app_version(sys: &dyn System, app: &Path) -> Option<String> {
    let plist = app.join("Contents/Info.plist");
    if !sys.is_file(&plist) {
        return None;
    }
    let out = sys
        .run(&Cmd::new(
            "/usr/libexec/PlistBuddy",
            &[
                "-c",
                "Print CFBundleShortVersionString",
                &plist.to_string_lossy(),
            ],
        ))
        .ok()?;
    out.success.then(|| out.stdout.trim().to_string())
}

/// macOS's version, e.g. `[27, 2, 1]`.
pub fn macos_version(sys: &dyn System) -> Option<Vec<u32>> {
    let out = sys
        .run(&Cmd::new("/usr/bin/sw_vers", &["-productVersion"]))
        .ok()?;
    version_after(out.stdout.trim(), "")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::test_support::{ctx, linux_ctx};
    use crate::system::fake::{FakeSystem, ok};

    #[test]
    fn reads_versions() {
        assert_eq!(
            version_after("OpenSSH_10.5p1, LibreSSL 3.3.6", "OpenSSH_"),
            Some(vec![10, 5])
        );
        assert_eq!(
            version_after("OpenSSH_10.5p1, LibreSSL 3.3.6", "LibreSSL "),
            Some(vec![3, 3, 6])
        );
        assert_eq!(version_after("go version go1.27.4 darwin", "go1"), None);
        assert_eq!(
            version_after("go version go1.27.4 darwin", "go"),
            Some(vec![1, 27, 4])
        );
        assert_eq!(version_after("nothing", "x"), None);
    }

    #[test]
    fn compares_versions() {
        assert!(at_least(&[3, 5, 9], &[3, 5]));
        assert!(at_least(&[3, 5], &[3, 5, 0]));
        assert!(!at_least(&[3, 0, 13], &[3, 5]));
        assert!(at_least(&[10], &[9, 9]));
    }

    #[test]
    fn spots_pq_names() {
        assert!(is_pq("mlkem768x25519-sha256"));
        assert!(is_pq("sntrup761x25519-sha512@openssh.com"));
        assert!(is_pq("X25519MLKEM768"));
        assert!(is_pq("X25519Kyber768Draft00"));
        assert!(!is_pq("X25519"));
        assert!(!is_pq("ecdh-sha2-nistp256"));
    }

    #[test]
    fn parses_a_trace() {
        let t = parse_trace("fl=1\nhttp=http/2\ntls=TLSv1.3\nkex=X25519MLKEM768\n").unwrap();
        assert_eq!(t.kex, "X25519MLKEM768");
        assert_eq!(t.tls, "TLSv1.3");
        assert_eq!(parse_trace("<html>"), None);
    }

    #[test]
    fn finds_each_real_binary_once_and_skips_shims() {
        let sys = FakeSystem::new()
            .file("/opt/homebrew/bin/node", "")
            .file(
                "/Users/me/.local/share/mise/installs/node/26.1.0/bin/node",
                "",
            )
            .file(
                "/Users/me/.local/share/mise/installs/python/3.15/bin/python3",
                "",
            );
        let c = ctx(&sys);
        assert_eq!(
            find(&c, "node"),
            vec![
                PathBuf::from("/opt/homebrew/bin/node"),
                PathBuf::from("/Users/me/.local/share/mise/installs/node/26.1.0/bin/node")
            ]
        );
    }

    #[test]
    fn linux_login_path_reads_the_users_shell() {
        let sys = FakeSystem::new().file("/usr/bin/zsh", "").on(
            "/usr/bin/zsh -l -c",
            ok("Welcome!\n\n/home/me/.local/bin:/usr/bin:/bin\n"),
        );
        assert_eq!(
            login_path(&sys, Os::Linux, Some("/usr/bin/zsh")),
            [
                "/home/me/.local/bin",
                "/usr/bin",
                "/bin",
                "/usr/local/bin",
                "/snap/bin"
            ]
            .map(PathBuf::from)
        );
        // No usable shell: bash, then the defaults.
        let sys = FakeSystem::new();
        assert_eq!(login_path(&sys, Os::Linux, None).len(), 4);
        assert_eq!(sys.lines_run()[0].split(' ').next(), Some("/bin/bash"));
    }

    #[test]
    fn linux_python_in_usr_bin_is_real() {
        let sys = FakeSystem::new().file("/usr/bin/python3", "");
        assert_eq!(find(&linux_ctx(&sys), "python3").len(), 1);
    }

    #[test]
    fn skips_clt_stubs_without_the_command_line_tools() {
        let sys = FakeSystem::new().file("/usr/bin/python3", "");
        assert!(find(&ctx(&sys), "python3").is_empty());
        let sys = FakeSystem::new().file("/usr/bin/python3", "").on(
            "/usr/bin/xcode-select -p",
            ok("/Library/Developer/CommandLineTools\n"),
        );
        assert_eq!(find(&ctx(&sys), "python3").len(), 1);
    }
}
