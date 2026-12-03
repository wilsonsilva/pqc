//! SSH: OpenSSH negotiates key exchange by the *client's* order, taking the first algorithm the
//! server also offers. macOS's `/etc/ssh/crypto.conf` puts `ecdh-sha2-nistp256` first, so
//! Apple's ssh uses classical key exchange even with servers that offer ML-KEM.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::tools::{self, find, is_pq, tilde};
use super::{Ctx, Finding, Status};
use crate::fix::SSH_PREFER_PQ;
use crate::system::{Cmd, Os, System};

/// A host name no config should match, for reading the defaults every host gets.
pub const ANY_HOST: &str = "pqc-check.invalid";

pub fn binaries(ctx: &Ctx) -> Vec<PathBuf> {
    find(ctx, "ssh")
}

/// `ssh -G host`: the options ssh would use, after every config file and Include.
pub fn effective(sys: &dyn System, ssh: &Path, host: &str) -> Result<String, String> {
    let out = sys
        .run(&Cmd::new(ssh.to_string_lossy(), &["-G", host]))
        .map_err(|e| e.to_string())?;
    if !out.success {
        return Err(tools::first_line(&out.stderr).unwrap_or("ssh -G failed".into()));
    }
    Ok(out.stdout)
}

pub fn option<'a>(effective: &'a str, key: &str) -> Option<&'a str> {
    effective.lines().find_map(|l| {
        let (k, v) = l.split_once(' ')?;
        (k == key).then_some(v.trim())
    })
}

pub fn kex_list(effective: &str) -> Vec<String> {
    option(effective, "kexalgorithms")
        .map(|v| v.split(',').map(str::to_string).collect())
        .unwrap_or_default()
}

/// `ssh -Q kex`: the key exchanges this ssh was built with.
pub fn supported_kex(sys: &dyn System, ssh: &Path) -> Vec<String> {
    sys.run(&Cmd::new(ssh.to_string_lossy(), &["-Q", "kex"]))
        .map(|o| o.stdout.lines().map(|l| l.trim().to_string()).collect())
        .unwrap_or_default()
}

fn version(sys: &dyn System, ssh: &Path) -> String {
    sys.run(&Cmd::new(ssh.to_string_lossy(), &["-V"]))
        .ok()
        .and_then(|o| tools::first_line(&o.all()))
        .unwrap_or_else(|| "unknown version".into())
}

/// Why the first algorithm is classical, when macOS's own config is the reason.
fn blame(ctx: &Ctx) -> Option<String> {
    let text = ctx
        .sys
        .read_to_string(Path::new("/etc/ssh/crypto.conf"))
        .ok()?;
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| l.to_ascii_lowercase().starts_with("kexalgorithms"))?;
    let first = line
        .split_whitespace()
        .nth(1)?
        .trim_start_matches(['^', '+']);
    let first = first.split(',').next()?;
    (!is_pq(first)).then(|| format!("macOS's /etc/ssh/crypto.conf sets \"{line}\"."))
}

const FIX_HINT: &str = "Fix puts \"KexAlgorithms ^mlkem768x25519-sha256,…\" at the top of ~/.ssh/config, keeping classical algorithms as a fallback for old servers.";

pub fn client(ctx: &Ctx) -> Vec<Finding> {
    let bins = binaries(ctx);
    if bins.is_empty() {
        return vec![Finding::new("ssh.client", Status::Info, "No ssh found")];
    }
    bins.iter()
        .map(|ssh| {
            let name = tilde(ctx, ssh);
            match effective(ctx.sys, ssh, ANY_HOST) {
                Err(e) => Finding::new("ssh.client", Status::Unknown, format!("{name}: couldn't read its config"))
                    .detail(e),
                Ok(eff) => {
                    let kex = kex_list(&eff);
                    let first = kex.first().cloned().unwrap_or_default();
                    if is_pq(&first) {
                        Finding::new("ssh.client", Status::Pass, format!("{name} prefers {first}"))
                    } else {
                        let why = blame(ctx).map(|b| format!("{b} ")).unwrap_or_default();
                        Finding::new("ssh.client", Status::Fail, format!("{name} prefers classical {first}"))
                            .detail(format!("{why}Servers that offer post-quantum key exchange still get {first}. {FIX_HINT}"))
                            .fix(SSH_PREFER_PQ)
                    }
                }
            }
        })
        .collect()
}

/// Host aliases from `Host` lines in ~/.ssh/config (patterns and negations left out).
pub fn named_hosts(config: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    for line in config.lines() {
        let line = line.trim();
        let Some((key, rest)) = line.split_once(|c: char| c.is_whitespace() || c == '=') else {
            continue;
        };
        if !key.eq_ignore_ascii_case("host") {
            continue;
        }
        for h in rest.split_whitespace() {
            let h = h.trim_matches('"');
            if !h.contains(['*', '?', '!']) && !hosts.iter().any(|x| x == h) {
                hosts.push(h.to_string());
            }
        }
    }
    hosts
}

pub fn hosts(ctx: &Ctx) -> Vec<Finding> {
    let Some(ssh) = binaries(ctx).into_iter().next() else {
        return Vec::new();
    };
    let config = ctx
        .sys
        .read_to_string(&ctx.home().join(".ssh/config"))
        .unwrap_or_default();
    let hosts = named_hosts(&config);
    if hosts.is_empty() {
        return vec![Finding::new(
            "ssh.hosts",
            Status::Info,
            "No named hosts in ~/.ssh/config",
        )];
    }
    hosts
        .iter()
        .map(|h| match effective(ctx.sys, &ssh, h) {
            Err(e) => Finding::new("ssh.hosts", Status::Unknown, format!("{h}: couldn't read its config")).detail(e),
            Ok(eff) => {
                let first = kex_list(&eff).into_iter().next().unwrap_or_default();
                if is_pq(&first) {
                    Finding::new("ssh.hosts", Status::Pass, format!("{h} prefers {first}"))
                } else {
                    Finding::new("ssh.hosts", Status::Fail, format!("{h} prefers classical {first}"))
                        .detail(format!("Check for a KexAlgorithms line under this host or a Match block. {FIX_HINT}"))
                        .fix(SSH_PREFER_PQ)
                }
            }
        })
        .collect()
}

pub fn support(ctx: &Ctx) -> Vec<Finding> {
    binaries(ctx)
        .iter()
        .map(|ssh| {
            let name = tilde(ctx, ssh);
            let kex = supported_kex(ctx.sys, ssh);
            let v = version(ctx.sys, ssh);
            if kex.iter().any(|k| k == "mlkem768x25519-sha256") {
                Finding::new(
                    "ssh.support",
                    Status::Pass,
                    format!("{name} supports ML-KEM"),
                )
                .detail(v)
            } else if kex.iter().any(|k| is_pq(k)) {
                Finding::new(
                    "ssh.support",
                    Status::Pass,
                    format!("{name} supports sntrup761 only"),
                )
                .detail(format!(
                    "{v}. OpenSSH 9.9+ adds ML-KEM (mlkem768x25519-sha256)."
                ))
            } else if kex.is_empty() {
                Finding::new(
                    "ssh.support",
                    Status::Unknown,
                    format!("{name}: couldn't list its key exchanges"),
                )
                .detail(v)
            } else {
                Finding::new(
                    "ssh.support",
                    Status::Fail,
                    format!("{name} has no post-quantum key exchange"),
                )
                .detail(format!(
                    "{v}. Update to OpenSSH 9.9 or later (9.0 for sntrup761)."
                ))
            }
        })
        .collect()
}

pub fn warning(ctx: &Ctx) -> Vec<Finding> {
    binaries(ctx)
        .iter()
        .filter_map(|ssh| {
            let name = tilde(ctx, ssh);
            let eff = effective(ctx.sys, ssh, ANY_HOST).ok()?;
            Some(match option(&eff, "warnweakcrypto") {
                None => Finding::new("ssh.warning", Status::Info, format!("{name} never warns"))
                    .detail("OpenSSH 10.1+ warns when a connection isn't post-quantum."),
                Some(v) if v == "no" || v.contains("no-pq-kex") => {
                    Finding::new("ssh.warning", Status::Fail, format!("{name}: post-quantum warnings are off"))
                        .detail(format!("WarnWeakCrypto is \"{v}\" in your ssh config. Remove it so classical connections are flagged."))
                }
                Some(_) => Finding::new("ssh.warning", Status::Pass, format!("{name} warns about classical connections")),
            })
        })
        .collect()
}

/// Whether something listens on TCP port 22: `netstat` on macOS, `ss` on Linux.
fn sshd_listening(sys: &dyn System, os: Os) -> Option<bool> {
    let (cmd, local_col, state_col) = match os {
        Os::Mac => (Cmd::new("/usr/sbin/netstat", &["-an", "-p", "tcp"]), 3, 5),
        // State Recv-Q Send-Q Local:Port Peer:Port
        Os::Linux => (Cmd::new("ss", &["-H", "-l", "-t", "-n"]), 3, 0),
    };
    let out = sys.run(&cmd).ok().filter(|o| o.success)?;
    Some(out.stdout.lines().any(|l| {
        let cols: Vec<&str> = l.split_whitespace().collect();
        cols.len() > local_col.max(state_col)
            && cols[state_col] == "LISTEN"
            && (cols[local_col].ends_with(".22") || cols[local_col].ends_with(":22"))
    }))
}

pub fn server(ctx: &Ctx) -> Vec<Finding> {
    // macOS calls its SSH server Remote Login.
    let (name, off, unknown, root_hint) = match ctx.os {
        Os::Mac => (
            "Remote Login",
            "Remote Login is off",
            "Couldn't tell if Remote Login is on",
            "",
        ),
        Os::Linux => (
            "The SSH server",
            "No SSH server is listening on port 22",
            "Couldn't tell if an SSH server is listening",
            " Run pqc as root to read it.",
        ),
    };
    let f = match sshd_listening(ctx.sys, ctx.os) {
        None => Finding::new("ssh.server", Status::Unknown, unknown),
        Some(false) => Finding::new("ssh.server", Status::Pass, off),
        Some(true) => match ctx.sys.run(&Cmd::new("/usr/sbin/sshd", &["-G"])) {
            Ok(out) if out.success => {
                let kex = kex_list(&out.stdout);
                if kex.iter().any(|k| is_pq(k)) {
                    Finding::new(
                        "ssh.server",
                        Status::Pass,
                        format!("{name} offers post-quantum key exchange"),
                    )
                    .detail("Clients choose: a client that lists ML-KEM first gets it.")
                } else {
                    Finding::new(
                        "ssh.server",
                        Status::Fail,
                        format!("{name} offers only classical key exchange"),
                    )
                    .detail(format!(
                        "sshd offers {}. Remove the KexAlgorithms line from sshd_config, or put mlkem768x25519-sha256 in it, and update OpenSSH to 9.9+ if needed.",
                        kex.join(", ")
                    ))
                }
            }
            _ => Finding::new(
                "ssh.server",
                Status::Unknown,
                format!("{name} is on; couldn't read sshd's config"),
            )
            .detail(format!("sshd -G failed.{root_hint}")),
        },
    };
    vec![f]
}

/// The key exchange an ssh client negotiated, from `ssh -v` output.
pub fn negotiated(verbose: &str) -> Option<String> {
    verbose.lines().find_map(|l| {
        l.split_once("kex: algorithm: ")
            .map(|(_, a)| a.trim().to_string())
    })
}

pub const LIVE_HOST: &str = "github.com";

/// Connects to GitHub without authenticating: key exchange happens before auth, so `-v` shows it.
pub fn live(ctx: &Ctx) -> Vec<Finding> {
    let Some(ssh) = binaries(ctx).into_iter().next() else {
        return Vec::new();
    };
    let target = format!("git@{LIVE_HOST}");
    let cmd = Cmd::new(
        ssh.to_string_lossy(),
        &[
            "-v",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=8",
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "PasswordAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "GSSAPIAuthentication=no",
            "-o",
            "HostbasedAuthentication=no",
            &target,
        ],
    )
    .timeout(Duration::from_secs(15));
    let f = match ctx.sys.run(&cmd) {
        Err(e) => Finding::new(
            "ssh.live",
            Status::Unknown,
            format!("Couldn't reach {LIVE_HOST}"),
        )
        .detail(e.to_string()),
        Ok(out) => match negotiated(&out.stderr) {
            Some(kex) if is_pq(&kex) => Finding::new(
                "ssh.live",
                Status::Pass,
                format!("{LIVE_HOST} negotiated {kex}"),
            ),
            Some(kex) => Finding::new(
                "ssh.live",
                Status::Fail,
                format!("{LIVE_HOST} negotiated classical {kex}"),
            )
            .detail(format!(
                "{LIVE_HOST} offers ML-KEM; your ssh asked for {kex} first. {FIX_HINT}"
            ))
            .fix(SSH_PREFER_PQ),
            None => Finding::new(
                "ssh.live",
                Status::Unknown,
                format!("Couldn't reach {LIVE_HOST}"),
            )
            .detail(tools::first_line(&out.stderr).unwrap_or_default()),
        },
    };
    vec![f]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::test_support::{ctx, linux_ctx, statuses};
    use crate::system::fake::{FakeSystem, fail, ok, ok_err};

    const APPLE: &str = "user me\nkexalgorithms ecdh-sha2-nistp256,mlkem768x25519-sha256,curve25519-sha256\nwarnweakcrypto yes\n";
    const FIXED: &str = "user me\nkexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,ecdh-sha2-nistp256\nwarnweakcrypto yes\n";
    const CRYPTO: &str = "Ciphers ^aes128-gcm@openssh.com\nKexAlgorithms ^ecdh-sha2-nistp256\n";

    fn mac(effective: &str) -> FakeSystem {
        FakeSystem::new()
            .file("/usr/bin/ssh", "")
            .file("/etc/ssh/crypto.conf", CRYPTO)
            .on("/usr/bin/ssh -G", ok(effective))
    }

    #[test]
    fn apples_default_order_fails_and_blames_crypto_conf() {
        let sys = mac(APPLE);
        let f = client(&ctx(&sys));
        assert_eq!(statuses(&f), vec![Status::Fail]);
        assert_eq!(
            f[0].title,
            "/usr/bin/ssh prefers classical ecdh-sha2-nistp256"
        );
        assert!(
            f[0].detail
                .as_ref()
                .unwrap()
                .contains("KexAlgorithms ^ecdh-sha2-nistp256")
        );
        assert_eq!(f[0].fix, Some(SSH_PREFER_PQ));
    }

    #[test]
    fn pq_first_passes() {
        let sys = mac(FIXED);
        assert_eq!(statuses(&client(&ctx(&sys))), vec![Status::Pass]);
    }

    #[test]
    fn named_hosts_skip_patterns() {
        let cfg = "Host vps\n  HostName x\nHost github.com gh\nHost *.local !bad\nhost=box\n";
        assert_eq!(named_hosts(cfg), vec!["vps", "github.com", "gh", "box"]);
    }

    #[test]
    fn each_named_host_is_checked() {
        // Responders match first-registered-first, so the specific host goes before the default.
        let sys = FakeSystem::new()
            .file("/usr/bin/ssh", "")
            .file(
                "/Users/me/.ssh/config",
                "Host old\n KexAlgorithms ecdh-sha2-nistp256\nHost new\n",
            )
            .on("/usr/bin/ssh -G old", ok(APPLE))
            .on("/usr/bin/ssh -G", ok(FIXED));
        assert_eq!(
            statuses(&hosts(&ctx(&sys))),
            vec![Status::Fail, Status::Pass]
        );
    }

    #[test]
    fn support_reads_ssh_q() {
        let sys = FakeSystem::new()
            .file("/usr/bin/ssh", "")
            .file("/opt/homebrew/bin/ssh", "")
            .on(
                "/opt/homebrew/bin/ssh -Q kex",
                ok("curve25519-sha256\nsntrup761x25519-sha512@openssh.com\n"),
            )
            .on(
                "/usr/bin/ssh -Q kex",
                ok("ecdh-sha2-nistp256\ncurve25519-sha256\n"),
            )
            .on("/opt/homebrew/bin/ssh -V", ok_err("OpenSSH_9.6p1"))
            .on("/usr/bin/ssh -V", ok_err("OpenSSH_8.6p1"));
        let f = support(&ctx(&sys));
        assert_eq!(statuses(&f), vec![Status::Pass, Status::Fail]);
        assert!(f[0].title.contains("sntrup761 only"));
    }

    #[test]
    fn warning_off_fails() {
        let sys = mac("kexalgorithms x\nwarnweakcrypto no-pq-kex\n");
        assert_eq!(statuses(&warning(&ctx(&sys))), vec![Status::Fail]);
        let sys = mac("kexalgorithms x\n");
        assert_eq!(statuses(&warning(&ctx(&sys))), vec![Status::Info]);
    }

    #[test]
    fn remote_login_off_passes_and_on_reads_sshd() {
        let off =
            FakeSystem::new().on("/usr/sbin/netstat", ok("tcp4  0  0  *.5000  *.*  LISTEN\n"));
        assert_eq!(server(&ctx(&off))[0].title, "Remote Login is off");
        let on = FakeSystem::new()
            .on("/usr/sbin/netstat", ok("tcp4  0  0  *.22  *.*  LISTEN\n"))
            .on(
                "/usr/sbin/sshd -G",
                ok("kexalgorithms ecdh-sha2-nistp256,mlkem768x25519-sha256\n"),
            );
        assert_eq!(statuses(&server(&ctx(&on))), vec![Status::Pass]);
        let broken = FakeSystem::new()
            .on("/usr/sbin/netstat", ok("tcp6  0  0  *.22  *.*  LISTEN\n"))
            .on("/usr/sbin/sshd -G", fail("no"));
        assert_eq!(statuses(&server(&ctx(&broken))), vec![Status::Unknown]);
    }

    #[test]
    fn linux_server_reads_ss() {
        const SS: &str = "LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 4096 [::]:22 [::]:*\n";
        let on = FakeSystem::new().on("ss -H", ok(SS)).on(
            "/usr/sbin/sshd -G",
            ok("kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n"),
        );
        let f = server(&linux_ctx(&on));
        assert_eq!(statuses(&f), vec![Status::Pass]);
        assert_eq!(
            f[0].title,
            "The SSH server offers post-quantum key exchange"
        );
        let off = FakeSystem::new().on("ss -H", ok("LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\n"));
        assert_eq!(statuses(&server(&linux_ctx(&off))), vec![Status::Pass]);
        let classical = FakeSystem::new()
            .on("ss -H", ok(SS))
            .on("/usr/sbin/sshd -G", ok("kexalgorithms curve25519-sha256\n"));
        assert_eq!(
            statuses(&server(&linux_ctx(&classical))),
            vec![Status::Fail]
        );
        assert_eq!(
            statuses(&server(&linux_ctx(&FakeSystem::new()))),
            vec![Status::Unknown]
        );
    }

    #[test]
    fn live_reads_the_negotiated_kex() {
        let sys = FakeSystem::new()
            .file("/usr/bin/ssh", "")
            .on("/usr/bin/ssh -v", ok_err("debug1: kex: algorithm: ecdh-sha2-nistp256\ndebug1: kex: host key algorithm: ssh-ed25519\n"));
        let f = live(&ctx(&sys));
        assert_eq!(statuses(&f), vec![Status::Fail]);
        let sys = FakeSystem::new().file("/usr/bin/ssh", "").on(
            "/usr/bin/ssh -v",
            ok_err("debug1: kex: algorithm: mlkem768x25519-sha256\n"),
        );
        assert_eq!(statuses(&live(&ctx(&sys))), vec![Status::Pass]);
    }
}
