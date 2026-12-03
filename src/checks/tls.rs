//! TLS clients: each one is asked to fetch a Cloudflare trace, which reports the key-exchange
//! group *that client* negotiated. When the probe can't run, the TLS library's version decides.

use std::path::{Path, PathBuf};

use super::tools::{
    self, PROBE_URL, Probe, at_least, dotted, find, is_pq, macos_version, tilde, version_after,
};
use super::{Ctx, Finding, Status};
use crate::system::{Cmd, Os, System};

/// Whether a TLS library offers X25519MLKEM768 by default: OpenSSL 3.5+, LibreSSL 4.3+.
/// `None` for libraries pqc doesn't know.
pub fn lib_is_pq(lib: &str) -> Option<bool> {
    for (name, min) in [("OpenSSL", &[3, 5][..]), ("LibreSSL", &[4, 3][..])] {
        let v = version_after(lib, &format!("{name} "))
            .or_else(|| version_after(lib, &format!("{name}/")));
        if let Some(v) = v {
            return Some(at_least(&v, min));
        }
    }
    None
}

/// Turns a probe (and the library behind it) into a finding.
fn judge(check: &'static str, name: &str, lib: Option<&str>, probe: Probe, hint: &str) -> Finding {
    let lib_text = lib.unwrap_or("unknown TLS library");
    match probe {
        Probe::Got(t) if is_pq(&t.kex) => {
            Finding::new(check, Status::Pass, format!("{name} negotiates {}", t.kex))
                .detail(lib_text)
        }
        Probe::Got(t) => Finding::new(
            check,
            Status::Fail,
            format!("{name} negotiates classical {}", t.kex),
        )
        .detail(format!("{lib_text}, {}. {hint}", t.tls)),
        Probe::Failed(e) => match lib.and_then(lib_is_pq) {
            Some(true) => Finding::new(check, Status::Pass, format!("{name} uses {lib_text}"))
                .detail(format!(
                    "Offers X25519MLKEM768 by default. (Live probe failed: {e})"
                )),
            Some(false) => Finding::new(check, Status::Fail, format!("{name} uses {lib_text}"))
                .detail(format!(
                    "Too old for post-quantum TLS (needs OpenSSL 3.5+ or LibreSSL 4.3+). {hint}"
                )),
            None => Finding::new(check, Status::Unknown, format!("{name}: couldn't tell"))
                .detail(format!("{lib_text}. Live probe failed: {e}")),
        },
    }
}

fn not_found(check: &'static str, what: &str) -> Vec<Finding> {
    vec![Finding::new(
        check,
        Status::Info,
        format!("No {what} found"),
    )]
}

fn run_line(sys: &dyn System, cmd: Cmd) -> Option<String> {
    sys.run(&cmd)
        .ok()
        .filter(|o| o.success)
        .and_then(|o| tools::first_line(&o.all()))
}

pub fn system(ctx: &Ctx) -> Vec<Finding> {
    let f = match ctx.os {
        Os::Mac => match macos_version(ctx.sys) {
            Some(v) if at_least(&v, &[26]) => Finding::new("tls.system", Status::Pass, format!("macOS {} offers X25519MLKEM768", dotted(&v)))
                .detail("URLSession and Network.framework (Safari, Mail, most apps) use hybrid post-quantum TLS 1.3 since macOS 26."),
            Some(v) => Finding::new("tls.system", Status::Fail, format!("macOS {} has no post-quantum TLS", dotted(&v)))
                .detail("Update to macOS 26 or later: system TLS adds X25519MLKEM768."),
            None => Finding::new("tls.system", Status::Unknown, "Couldn't read the macOS version"),
        },
        Os::Linux => linux_openssl(ctx),
    };
    vec![f]
}

/// The `Groups` setting in an OpenSSL config, when one restricts key exchange.
pub fn openssl_groups(config: &str) -> Option<String> {
    config.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("groups")
            .then(|| v.trim().to_string())
    })
}

const OPENSSL_CONFS: &[&str] = &["/etc/ssl/openssl.cnf", "/etc/pki/tls/openssl.cnf"];

/// Linux's system TLS is the distro's OpenSSL: most programs (curl, runtimes) load it.
fn linux_openssl(ctx: &Ctx) -> Finding {
    let Some(bin) = find(ctx, "openssl").into_iter().next() else {
        return Finding::new("tls.system", Status::Info, "No openssl found");
    };
    let Some(line) = run_line(ctx.sys, Cmd::new(bin.to_string_lossy(), &["version"])) else {
        return Finding::new(
            "tls.system",
            Status::Unknown,
            "Couldn't read OpenSSL's version",
        );
    };
    // "OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)": the library is what counts.
    let lib = line
        .split_once("(Library: ")
        .map_or(line.as_str(), |(_, l)| l.trim_end_matches(')'))
        .to_string();
    let short = lib.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
    let groups = OPENSSL_CONFS.iter().find_map(|c| {
        let text = ctx.sys.read_to_string(Path::new(c)).ok()?;
        openssl_groups(&text).map(|g| (c, g))
    });
    match (lib_is_pq(&lib), groups) {
        (Some(true), Some((conf, g))) if !g.split(':').any(is_pq) => {
            Finding::new("tls.system", Status::Fail, format!("{short}: its config turns ML-KEM off"))
                .detail(format!("{conf} sets \"Groups = {g}\". Put X25519MLKEM768 first in it, or remove the line."))
        }
        (Some(true), _) => Finding::new("tls.system", Status::Pass, format!("{short} offers X25519MLKEM768"))
            .detail("Programs linked to the system OpenSSL (curl, wget, most distro runtimes) use hybrid post-quantum TLS 1.3 by default."),
        (Some(false), _) => Finding::new("tls.system", Status::Fail, format!("{short} has no post-quantum TLS"))
            .detail("OpenSSL 3.5 adds X25519MLKEM768. Upgrade to a release that ships it (e.g. Debian 13, Ubuntu 25.10 or later)."),
        (None, _) => Finding::new("tls.system", Status::Unknown, format!("Couldn't judge {lib}")),
    }
}

/// The TLS library `curl -V` names, e.g. `LibreSSL/3.3.6` or `OpenSSL/3.5.9`.
fn curl_lib(sys: &dyn System, curl: &Path) -> Option<String> {
    let line = run_line(sys, Cmd::new(curl.to_string_lossy(), &["-V"]))?;
    line.split_whitespace()
        .find(|w| w.contains("SSL/") || w.starts_with("BoringSSL") || w.starts_with("quictls"))
        .map(str::to_string)
}

fn curl_hint(os: Os) -> &'static str {
    match os {
        Os::Mac => {
            "Install Homebrew curl (brew install curl) and put $(brew --prefix curl)/bin before /usr/bin in PATH."
        }
        Os::Linux => {
            "Use a curl built against OpenSSL 3.5+: upgrade the distro, or check which curl comes first on PATH."
        }
    }
}

pub fn curl(ctx: &Ctx) -> Vec<Finding> {
    let bins = find(ctx, "curl");
    if bins.is_empty() {
        return not_found("tls.curl", "curl");
    }
    bins.iter()
        .map(|c| {
            let lib = curl_lib(ctx.sys, c);
            let probe = tools::probe(
                ctx.sys,
                Cmd::new(c.to_string_lossy(), &["-s", "--max-time", "10", PROBE_URL]),
            );
            judge(
                "tls.curl",
                &tilde(ctx, c),
                lib.as_deref(),
                probe,
                curl_hint(ctx.os),
            )
        })
        .collect()
}

/// The libcurl a Mach-O binary loads, read from its load commands' path strings.
pub fn linked_libcurl(bytes: &[u8]) -> Option<String> {
    let needle = b"libcurl";
    let at = bytes.windows(needle.len()).position(|w| w == needle)?;
    let start = bytes[..at]
        .iter()
        .rposition(|&b| b == 0)
        .map_or(0, |i| i + 1);
    let end = at + bytes[at..].iter().position(|&b| b == 0)?;
    let s = String::from_utf8_lossy(&bytes[start..end]).into_owned();
    s.starts_with('/').then_some(s)
}

const GIT_HINT: &str = "Use SSH remotes (git@host:owner/repo.git) once ssh prefers ML-KEM, or a git built against OpenSSL 3.5+.";

pub fn git(ctx: &Ctx) -> Vec<Finding> {
    let bins = find(ctx, "git");
    if bins.is_empty() {
        return not_found("tls.git", "git");
    }
    bins.iter()
        .map(|g| {
            let name = tilde(ctx, g);
            let helper = run_line(ctx.sys, Cmd::new(g.to_string_lossy(), &["--exec-path"]))
                .map(|d| PathBuf::from(d).join("git-remote-https"));
            if ctx.os == Os::Linux {
                return match helper {
                    Some(h) => linux_git(ctx, &name, &h),
                    None => Finding::new(
                        "tls.git",
                        Status::Unknown,
                        format!("{name}: couldn't find its HTTPS helper"),
                    ),
                };
            }
            let Some(lib) = helper
                .and_then(|h| ctx.sys.read(&h).ok())
                .and_then(|b| linked_libcurl(&b))
            else {
                return Finding::new(
                    "tls.git",
                    Status::Unknown,
                    format!("{name}: couldn't find its HTTPS helper"),
                );
            };
            // The curl binary next to that libcurl names the TLS library it was built with.
            let curl = if lib.starts_with("/usr/lib/") {
                PathBuf::from("/usr/bin/curl")
            } else {
                Path::new(&lib)
                    .parent()
                    .and_then(Path::parent)
                    .map(|p| p.join("bin/curl"))
                    .unwrap_or_default()
            };
            match curl_lib(ctx.sys, &curl).map(|l| (lib_is_pq(&l), l)) {
                Some((Some(true), l)) => Finding::new(
                    "tls.git",
                    Status::Pass,
                    format!("{name} uses libcurl with {l}"),
                )
                .detail(lib),
                Some((Some(false), l)) => Finding::new(
                    "tls.git",
                    Status::Fail,
                    format!("{name} over HTTPS uses classical TLS"),
                )
                .detail(format!("Its libcurl ({lib}) uses {l}. {GIT_HINT}")),
                _ => Finding::new("tls.git", Status::Unknown, format!("{name}: couldn't tell"))
                    .detail(format!("It loads {lib}.")),
            }
        })
        .collect()
}

/// `ldd` output as (library name, path) pairs.
pub fn parse_ldd(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let (name, rest) = l.trim().split_once(" => ")?;
            let path = rest.split_whitespace().next()?;
            path.starts_with('/')
                .then(|| (name.to_string(), path.to_string()))
        })
        .collect()
}

/// The TLS library a libcurl uses, from the libraries its program loads.
#[derive(Debug, PartialEq)]
pub enum CurlTls {
    OpenSsl { libcrypto: String },
    GnuTls { lib: String },
}

pub fn curl_tls(libs: &[(String, String)]) -> Option<CurlTls> {
    let path = |prefix: &str| {
        libs.iter()
            .find(|(n, _)| n.starts_with(prefix))
            .map(|(_, p)| p.clone())
    };
    let curl = path("libcurl")?;
    // Debian and Ubuntu build git against libcurl-gnutls. Other libraries load libssl and
    // libgnutls themselves, so the name decides first.
    let gnutls = path("libgnutls").map(|lib| CurlTls::GnuTls { lib });
    let openssl = path("libcrypto.so").map(|libcrypto| CurlTls::OpenSsl { libcrypto });
    if curl.contains("gnutls") {
        gnutls
    } else {
        openssl.or(gnutls)
    }
}

/// Linux: which libcurl git's HTTPS helper loads, and the TLS library behind it.
fn linux_git(ctx: &Ctx, name: &str, helper: &Path) -> Finding {
    let libs = ctx
        .sys
        .run(&Cmd::new("ldd", &[&helper.to_string_lossy()]))
        .map(|o| parse_ldd(&o.stdout))
        .unwrap_or_default();
    let curl = libs
        .iter()
        .find(|(n, _)| n.starts_with("libcurl"))
        .map(|(_, p)| p.clone())
        .unwrap_or_default();
    let text = |p: &str| {
        ctx.sys
            .read(Path::new(p))
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    };
    match curl_tls(&libs) {
        Some(CurlTls::OpenSsl { libcrypto }) => {
            let lib = version_after(&text(&libcrypto), "OpenSSL ")
                .map(|v| format!("OpenSSL {}", dotted(&v)));
            match lib.as_deref().map(|l| (lib_is_pq(l), l)) {
                Some((Some(true), l)) => Finding::new(
                    "tls.git",
                    Status::Pass,
                    format!("{name} uses libcurl with {l}"),
                )
                .detail(curl),
                Some((_, l)) => Finding::new(
                    "tls.git",
                    Status::Fail,
                    format!("{name} over HTTPS uses classical TLS"),
                )
                .detail(format!("Its libcurl ({curl}) uses {l}. {GIT_HINT}")),
                None => Finding::new("tls.git", Status::Unknown, format!("{name}: couldn't tell"))
                    .detail(format!("It loads {curl} and {libcrypto}.")),
            }
        }
        Some(CurlTls::GnuTls { lib }) => {
            let body = text(&lib);
            let v = version_after(&body, "GnuTLS ")
                .map(|v| format!("GnuTLS {}", dotted(&v)))
                .unwrap_or_else(|| "GnuTLS".into());
            if body.contains("X25519-MLKEM768") {
                Finding::new("tls.git", Status::Unknown, format!("{name} uses libcurl with {v}"))
                    .detail(format!("This GnuTLS knows X25519-MLKEM768; whether it offers it depends on its priority settings. {GIT_HINT}"))
            } else {
                Finding::new(
                    "tls.git",
                    Status::Fail,
                    format!("{name} over HTTPS uses classical TLS"),
                )
                .detail(format!(
                    "Its libcurl ({curl}) uses {v}, built without ML-KEM. {GIT_HINT}"
                ))
            }
        }
        None => Finding::new(
            "tls.git",
            Status::Unknown,
            format!("{name}: couldn't tell which TLS library it uses"),
        )
        .detail(format!("ldd {} named no libcurl.", helper.display())),
    }
}

/// A runtime whose TLS goes through the OpenSSL (or LibreSSL) it was built with.
struct Runtime {
    check: &'static str,
    bin: &'static str,
    /// Arguments that print the TLS library's name and version.
    lib_args: &'static [&'static str],
    /// Prefix the library output needs to read as "OpenSSL x.y.z".
    lib_prefix: &'static str,
    /// Arguments that fetch [`PROBE_URL`] and print the body; `{}` is the URL.
    probe_args: &'static [&'static str],
    hint: &'static str,
    linux_hint: &'static str,
}

const PYTHON: Runtime = Runtime {
    check: "tls.python",
    bin: "python3",
    lib_args: &["-I", "-c", "import ssl; print(ssl.OPENSSL_VERSION)"],
    lib_prefix: "",
    probe_args: &[
        "-I",
        "-c",
        "import urllib.request as u; print(u.urlopen('{}', timeout=10).read().decode())",
    ],
    hint: "Use a Python linked to OpenSSL 3.5+ (python.org, Homebrew, mise or uv builds); /usr/bin/python3 uses LibreSSL.",
    linux_hint: "Use a Python linked to OpenSSL 3.5+: upgrade the distro, or use a mise or uv build.",
};

const NODE: Runtime = Runtime {
    check: "tls.node",
    bin: "node",
    lib_args: &["-p", "process.versions.openssl"],
    lib_prefix: "OpenSSL ",
    probe_args: &[
        "-e",
        "require('https').get('{}', r => { let d = ''; r.on('data', c => d += c); r.on('end', () => console.log(d)); })",
    ],
    hint: "Update Node.js: 22.20+/24+ bundle OpenSSL 3.5.",
    linux_hint: "Update Node.js: 22.20+/24+ bundle OpenSSL 3.5 (a distro build may use the system OpenSSL instead).",
};

const RUBY: Runtime = Runtime {
    check: "tls.ruby",
    bin: "ruby",
    lib_args: &["-ropenssl", "-e", "puts OpenSSL::OPENSSL_LIBRARY_VERSION"],
    lib_prefix: "",
    probe_args: &["-rnet/http", "-e", "puts Net::HTTP.get(URI('{}'))"],
    hint: "Rebuild Ruby against OpenSSL 3.5+ (e.g. brew install openssl@3, then reinstall Ruby with mise or ruby-build).",
    linux_hint: "Rebuild Ruby against OpenSSL 3.5+ (upgrade the distro's OpenSSL, then reinstall Ruby with mise or ruby-build).",
};

fn runtime(ctx: &Ctx, rt: &Runtime) -> Vec<Finding> {
    let bins = find(ctx, rt.bin);
    if bins.is_empty() {
        return not_found(rt.check, rt.bin);
    }
    let findings = bins
        .iter()
        .map(|b| {
            let program = b.to_string_lossy();
            let lib = run_line(ctx.sys, Cmd::new(program.clone(), rt.lib_args))
                .map(|l| format!("{}{l}", rt.lib_prefix));
            let args: Vec<String> = rt
                .probe_args
                .iter()
                .map(|a| a.replace("{}", PROBE_URL))
                .collect();
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let probe = tools::probe(ctx.sys, Cmd::new(program, &args));
            let hint = match ctx.os {
                Os::Mac => rt.hint,
                Os::Linux => rt.linux_hint,
            };
            judge(rt.check, &tilde(ctx, b), lib.as_deref(), probe, hint)
        })
        .collect();
    match ctx.os {
        Os::Mac => covered_system_copies(ctx, &bins, findings),
        // A distro's /usr/bin copy can be upgraded, so it stays a failure.
        Os::Linux => findings,
    }
}

/// Apple's /usr/bin copies can't be upgraded. When another build of the same runtime passes,
/// the system copy is only worth knowing about: use the other one.
fn covered_system_copies(ctx: &Ctx, bins: &[PathBuf], mut findings: Vec<Finding>) -> Vec<Finding> {
    let good = bins
        .iter()
        .zip(&findings)
        .find(|(_, f)| f.status == Status::Pass)
        .map(|(b, _)| tilde(ctx, b));
    let Some(good) = good else {
        return findings;
    };
    for (b, f) in bins.iter().zip(findings.iter_mut()) {
        if f.status == Status::Fail && b.starts_with("/usr/bin") {
            f.status = Status::Info;
            f.detail = Some(format!(
                "{} Apple's copy can't be upgraded; {good} passes, so make sure it comes first on PATH and scripts don't hard-code {}.",
                f.detail.clone().unwrap_or_default(),
                b.display()
            ));
        }
    }
    findings
}

pub fn python(ctx: &Ctx) -> Vec<Finding> {
    runtime(ctx, &PYTHON)
}

pub fn node(ctx: &Ctx) -> Vec<Finding> {
    runtime(ctx, &NODE)
}

pub fn ruby(ctx: &Ctx) -> Vec<Finding> {
    runtime(ctx, &RUBY)
}

/// Go's crypto/tls has offered X25519MLKEM768 by default since 1.24 (`GODEBUG=tlsmlkem=0` turns it off).
pub fn go(ctx: &Ctx) -> Vec<Finding> {
    let bins = find(ctx, "go");
    if bins.is_empty() {
        return not_found("tls.go", "go");
    }
    bins.iter()
        .map(|g| {
            let name = tilde(ctx, g);
            let program = g.to_string_lossy();
            let v = run_line(ctx.sys, Cmd::new(program.clone(), &["version"]))
                .and_then(|l| version_after(&l, "go"));
            let godebug =
                run_line(ctx.sys, Cmd::new(program, &["env", "GODEBUG"])).unwrap_or_default();
            match v {
                _ if godebug.contains("tlsmlkem=0") => Finding::new(
                    "tls.go",
                    Status::Fail,
                    format!("{name}: GODEBUG turns ML-KEM off"),
                )
                .detail(format!(
                    "GODEBUG is \"{godebug}\". Remove tlsmlkem=0 (go env -u GODEBUG, or edit it)."
                )),
                Some(v) if at_least(&v, &[1, 24]) => Finding::new(
                    "tls.go",
                    Status::Pass,
                    format!("{name} ({}) offers X25519MLKEM768", dotted(&v)),
                )
                .detail("Programs built with Go 1.24+ use it by default."),
                Some(v) => Finding::new(
                    "tls.go",
                    Status::Fail,
                    format!("{name} ({}) has no post-quantum TLS", dotted(&v)),
                )
                .detail("Update to Go 1.24 or later and rebuild your programs."),
                None => Finding::new(
                    "tls.go",
                    Status::Unknown,
                    format!("{name}: couldn't read its version"),
                ),
            }
        })
        .collect()
}

/// JDK 27 (JEP 527) offers X25519MLKEM768 in TLS 1.3 by default.
pub fn java(ctx: &Ctx) -> Vec<Finding> {
    let found: Vec<Finding> = find(ctx, "java")
        .iter()
        .filter_map(|j| {
            let name = tilde(ctx, j);
            let out = ctx.sys.run(&Cmd::new(j.to_string_lossy(), &["-version"])).ok()?;
            // /usr/bin/java is a stub that only says no JDK is installed.
            if !out.success {
                return None;
            }
            let text = out.all();
            let v = version_after(&text, "version \"")?;
            Some(if at_least(&v, &[27]) {
                Finding::new("tls.java", Status::Pass, format!("{name} (JDK {}) offers X25519MLKEM768", dotted(&v)))
            } else {
                Finding::new("tls.java", Status::Fail, format!("{name} (JDK {}) has no post-quantum TLS", dotted(&v)))
                    .detail("JDK 27 adds hybrid ML-KEM to TLS 1.3 (JEP 527); JDK 25 may get it in a 2026 update. Update the JDK.")
            })
        })
        .collect();
    if found.is_empty() {
        not_found("tls.java", "JDK")
    } else {
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::test_support::{ctx, linux_ctx, statuses};
    use crate::system::fake::{FakeSystem, fail, ok, ok_err};

    #[test]
    fn judges_libraries() {
        assert_eq!(lib_is_pq("OpenSSL 3.5.9 29 Sep 2026"), Some(true));
        assert_eq!(lib_is_pq("OpenSSL/3.0.13"), Some(false));
        assert_eq!(lib_is_pq("LibreSSL/3.3.6"), Some(false));
        assert_eq!(lib_is_pq("LibreSSL 4.4.0"), Some(true));
        assert_eq!(lib_is_pq("SecureTransport"), None);
    }

    #[test]
    fn system_curl_negotiating_x25519_fails() {
        let sys = FakeSystem::new()
            .file("/usr/bin/curl", "")
            .on("/usr/bin/curl -V", ok("curl 8.7.1 (x86_64-apple-darwin26.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6 zlib/1.2.12\n"))
            .on("/usr/bin/curl -s", ok("tls=TLSv1.3\nkex=X25519\n"));
        let f = curl(&ctx(&sys));
        assert_eq!(statuses(&f), vec![Status::Fail]);
        assert_eq!(f[0].title, "/usr/bin/curl negotiates classical X25519");
        assert!(f[0].detail.as_ref().unwrap().starts_with("LibreSSL/3.3.6"));
    }

    #[test]
    fn offline_probe_falls_back_to_the_library() {
        let sys = FakeSystem::new()
            .file("/opt/homebrew/bin/curl", "")
            .on(
                "/opt/homebrew/bin/curl -V",
                ok("curl 8.23.0 (aarch64-apple-darwin) libcurl/8.23.0 OpenSSL/3.5.10\n"),
            )
            .on("/opt/homebrew/bin/curl -s", fail("Could not resolve host"));
        assert_eq!(statuses(&curl(&ctx(&sys))), vec![Status::Pass]);
    }

    #[test]
    fn reads_the_linked_libcurl() {
        let bin = b"\xcf\xfa\xed\xfe junk\0/usr/lib/libcurl.4.dylib\0/usr/lib/libz.1.dylib\0";
        assert_eq!(
            linked_libcurl(bin).as_deref(),
            Some("/usr/lib/libcurl.4.dylib")
        );
        assert_eq!(linked_libcurl(b"nothing here"), None);
    }

    #[test]
    fn git_with_apples_libcurl_fails() {
        let sys = FakeSystem::new()
            .file("/opt/homebrew/bin/git", "")
            .file(
                "/opt/homebrew/libexec/git-core/git-remote-https",
                "x\0/usr/lib/libcurl.4.dylib\0",
            )
            .on(
                "/opt/homebrew/bin/git --exec-path",
                ok("/opt/homebrew/libexec/git-core\n"),
            )
            .on(
                "/usr/bin/curl -V",
                ok("curl 8.7.1 libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6\n"),
            );
        let f = git(&ctx(&sys));
        assert_eq!(statuses(&f), vec![Status::Fail]);
        assert!(f[0].detail.as_ref().unwrap().contains("SSH remotes"));
    }

    #[test]
    fn python_probe_passes_with_mlkem() {
        let sys = FakeSystem::new()
            .file("/opt/homebrew/bin/python3", "")
            .on(
                "/opt/homebrew/bin/python3 -I -c import ssl",
                ok("OpenSSL 3.5.9 29 Sep 2026\n"),
            )
            .on(
                "/opt/homebrew/bin/python3 -I -c import urllib",
                ok("tls=TLSv1.3\nkex=X25519MLKEM768\n"),
            );
        let f = python(&ctx(&sys));
        assert_eq!(statuses(&f), vec![Status::Pass]);
        assert_eq!(
            f[0].title,
            "/opt/homebrew/bin/python3 negotiates X25519MLKEM768"
        );
    }

    #[test]
    fn system_copy_is_info_when_another_build_passes() {
        let sys = FakeSystem::new()
            .file("/usr/bin/python3", "")
            .file("/opt/homebrew/bin/python3", "")
            .on(
                "/usr/bin/xcode-select -p",
                ok("/Library/Developer/CommandLineTools\n"),
            )
            .on(
                "/usr/bin/python3 -I -c import urllib",
                ok("tls=TLSv1.2\nkex=X25519\n"),
            )
            .on(
                "/opt/homebrew/bin/python3 -I -c import urllib",
                ok("kex=X25519MLKEM768\n"),
            );
        assert_eq!(
            statuses(&python(&ctx(&sys))),
            vec![Status::Pass, Status::Info]
        );
        let sys = FakeSystem::new()
            .file("/usr/bin/python3", "")
            .on(
                "/usr/bin/xcode-select -p",
                ok("/Library/Developer/CommandLineTools\n"),
            )
            .on("/usr/bin/python3 -I -c import urllib", ok("kex=X25519\n"));
        assert_eq!(statuses(&python(&ctx(&sys))), vec![Status::Fail]);
    }

    #[test]
    fn missing_runtime_is_info() {
        let sys = FakeSystem::new();
        assert_eq!(statuses(&node(&ctx(&sys))), vec![Status::Info]);
    }

    #[test]
    fn go_versions_and_godebug() {
        let sys = FakeSystem::new()
            .file("/opt/homebrew/bin/go", "")
            .on(
                "/opt/homebrew/bin/go version",
                ok("go version go1.23.4 darwin/arm64\n"),
            )
            .on("/opt/homebrew/bin/go env", ok("\n"));
        assert_eq!(statuses(&go(&ctx(&sys))), vec![Status::Fail]);
        let sys = FakeSystem::new()
            .file("/opt/homebrew/bin/go", "")
            .on(
                "/opt/homebrew/bin/go version",
                ok("go version go1.27.4 darwin/arm64\n"),
            )
            .on("/opt/homebrew/bin/go env", ok("tlsmlkem=0\n"));
        assert_eq!(
            go(&ctx(&sys))[0].title,
            "/opt/homebrew/bin/go: GODEBUG turns ML-KEM off"
        );
    }

    #[test]
    fn java_stub_is_ignored_and_versions_judged() {
        let sys = FakeSystem::new().file("/usr/bin/java", "").on(
            "/usr/bin/java -version",
            fail("Unable to locate a Java Runtime."),
        );
        assert_eq!(statuses(&java(&ctx(&sys))), vec![Status::Info]);
        let sys = FakeSystem::new().file("/opt/homebrew/bin/java", "").on(
            "/opt/homebrew/bin/java -version",
            ok_err("openjdk version \"21.0.5\" 2024-10-15\n"),
        );
        assert_eq!(statuses(&java(&ctx(&sys))), vec![Status::Fail]);
    }

    #[test]
    fn linux_system_tls_is_openssl() {
        let new = FakeSystem::new().file("/usr/bin/openssl", "").on(
            "/usr/bin/openssl version",
            ok("OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)\n"),
        );
        let f = system(&linux_ctx(&new));
        assert_eq!(statuses(&f), vec![Status::Pass]);
        assert_eq!(f[0].title, "OpenSSL 3.5.5 offers X25519MLKEM768");
        let old = FakeSystem::new().file("/usr/bin/openssl", "").on(
            "/usr/bin/openssl version",
            ok("OpenSSL 3.0.13 30 Jan 2024\n"),
        );
        assert_eq!(statuses(&system(&linux_ctx(&old))), vec![Status::Fail]);
        let restricted = new.file(
            "/etc/ssl/openssl.cnf",
            "[system_default_sect]\nGroups = X25519:P-256\n",
        );
        assert_eq!(
            statuses(&system(&linux_ctx(&restricted))),
            vec![Status::Fail]
        );
    }

    const LDD_GNUTLS: &str = "\tlinux-vdso.so.1 (0x00007ffd)\n\tlibcurl-gnutls.so.4 => /usr/lib/x86_64-linux-gnu/libcurl-gnutls.so.4 (0x1)\n\tlibgnutls.so.30 => /usr/lib/x86_64-linux-gnu/libgnutls.so.30 (0x2)\n\tlibssl.so.3 => /usr/lib/x86_64-linux-gnu/libssl.so.3 (0x3)\n\tlibcrypto.so.3 => /usr/lib/x86_64-linux-gnu/libcrypto.so.3 (0x4)\n";

    #[test]
    fn reads_curls_tls_library_from_ldd() {
        let libs = parse_ldd(LDD_GNUTLS);
        assert_eq!(libs.len(), 4);
        assert_eq!(
            curl_tls(&libs),
            Some(CurlTls::GnuTls {
                lib: "/usr/lib/x86_64-linux-gnu/libgnutls.so.30".into()
            })
        );
        let openssl = parse_ldd(
            "\tlibcurl.so.4 => /usr/lib/libcurl.so.4 (0x1)\n\tlibgnutls.so.30 => /usr/lib/libgnutls.so.30 (0x2)\n\tlibcrypto.so.3 => /usr/lib/libcrypto.so.3 (0x3)\n",
        );
        assert_eq!(
            curl_tls(&openssl),
            Some(CurlTls::OpenSsl {
                libcrypto: "/usr/lib/libcrypto.so.3".into()
            })
        );
        assert_eq!(
            curl_tls(&parse_ldd("\tlibz.so.1 => /usr/lib/libz.so.1 (0x1)\n")),
            None
        );
    }

    #[test]
    fn linux_git_with_gnutls_without_mlkem_fails() {
        let sys = FakeSystem::new()
            .file("/usr/bin/git", "")
            .on("/usr/bin/git --exec-path", ok("/usr/lib/git-core\n"))
            .on("ldd /usr/lib/git-core/git-remote-https", ok(LDD_GNUTLS))
            .file(
                "/usr/lib/x86_64-linux-gnu/libgnutls.so.30",
                "\0GnuTLS 3.8.12\0",
            );
        let f = git(&linux_ctx(&sys));
        assert_eq!(statuses(&f), vec![Status::Fail]);
        assert!(
            f[0].detail
                .as_ref()
                .unwrap()
                .contains("GnuTLS 3.8.12, built without ML-KEM")
        );
    }

    #[test]
    fn linux_git_with_new_openssl_passes() {
        let sys = FakeSystem::new()
            .file("/usr/bin/git", "")
            .on("/usr/bin/git --exec-path", ok("/usr/libexec/git-core\n"))
            .on("ldd", ok("\tlibcurl.so.4 => /usr/lib64/libcurl.so.4 (0x1)\n\tlibcrypto.so.3 => /usr/lib64/libcrypto.so.3 (0x2)\n"))
            .file("/usr/lib64/libcrypto.so.3", "\0OpenSSL 3.5.4 30 Sep 2026\0");
        assert_eq!(statuses(&git(&linux_ctx(&sys))), vec![Status::Pass]);
    }

    #[test]
    fn linux_system_python_stays_a_failure() {
        let sys = FakeSystem::new()
            .file("/usr/bin/python3", "")
            .file("/usr/local/bin/python3", "")
            .on("/usr/bin/python3 -I -c import urllib", ok("kex=X25519\n"))
            .on(
                "/usr/local/bin/python3 -I -c import urllib",
                ok("kex=X25519MLKEM768\n"),
            );
        assert_eq!(
            statuses(&python(&linux_ctx(&sys))),
            vec![Status::Pass, Status::Fail]
        );
    }

    #[test]
    fn old_macos_fails() {
        let sys = FakeSystem::new().on("/usr/bin/sw_vers", ok("15.6\n"));
        assert_eq!(statuses(&system(&ctx(&sys))), vec![Status::Fail]);
        let sys = FakeSystem::new().on("/usr/bin/sw_vers", ok("27.2.1\n"));
        assert_eq!(statuses(&system(&ctx(&sys))), vec![Status::Pass]);
    }
}
