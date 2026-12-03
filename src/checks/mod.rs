//! The checks, for macOS and Linux. Each [`CheckDef`] turns what it finds into [`Finding`]s; the menu, window and
//! `--print`/`--json` only display findings.

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::Serialize;

use crate::system::{Os, System};

mod browsers;
mod keys;
pub mod ssh;
mod tls;
pub mod tools;
mod vpn;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    /// Worth knowing, but nothing on this machine to change.
    Info,
    /// pqc couldn't tell.
    Unknown,
    Fail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Group {
    Ssh,
    Tls,
    Browsers,
    Keys,
    Vpn,
}

impl Group {
    pub const ALL: [Group; 5] = [
        Group::Ssh,
        Group::Tls,
        Group::Browsers,
        Group::Keys,
        Group::Vpn,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Group::Ssh => "SSH",
            Group::Tls => "HTTPS & TLS",
            Group::Browsers => "Browsers",
            Group::Keys => "Encryption keys",
            Group::Vpn => "VPN",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Finding {
    /// The [`CheckDef::id`] that produced it.
    pub check: &'static str,
    pub status: Status,
    pub title: String,
    pub detail: Option<String>,
    /// A [`crate::fix`] id that pqc can apply itself.
    pub fix: Option<&'static str>,
}

impl Finding {
    pub fn new(check: &'static str, status: Status, title: impl Into<String>) -> Self {
        Finding {
            check,
            status,
            title: title.into(),
            detail: None,
            fix: None,
        }
    }

    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn fix(mut self, id: &'static str) -> Self {
        self.fix = Some(id);
        self
    }
}

/// What every check may need.
pub struct Ctx<'a> {
    pub sys: &'a dyn System,
    pub os: Os,
    /// Directories of the PATH a login shell builds (Homebrew, mise, asdf, ...).
    pub path: Vec<PathBuf>,
}

impl<'a> Ctx<'a> {
    pub fn discover(sys: &'a dyn System) -> Self {
        let os = Os::current();
        let shell = std::env::var("SHELL").ok();
        Ctx {
            sys,
            os,
            path: tools::login_path(sys, os, shell.as_deref()),
        }
    }

    pub fn home(&self) -> PathBuf {
        self.sys.home()
    }
}

pub struct CheckDef {
    pub id: &'static str,
    pub group: Group,
    pub name: &'static str,
    /// Contacts a server to see what is really negotiated.
    pub network: bool,
    pub run: fn(&Ctx) -> Vec<Finding>,
}

const fn check(
    id: &'static str,
    group: Group,
    name: &'static str,
    network: bool,
    run: fn(&Ctx) -> Vec<Finding>,
) -> CheckDef {
    CheckDef {
        id,
        group,
        name,
        network,
        run,
    }
}

pub const ALL: &[CheckDef] = &[
    check(
        "ssh.client",
        Group::Ssh,
        "ssh prefers post-quantum key exchange",
        false,
        ssh::client,
    ),
    check(
        "ssh.hosts",
        Group::Ssh,
        "Hosts in ~/.ssh/config prefer it too",
        false,
        ssh::hosts,
    ),
    check(
        "ssh.support",
        Group::Ssh,
        "Every ssh supports post-quantum key exchange",
        false,
        ssh::support,
    ),
    check(
        "ssh.warning",
        Group::Ssh,
        "ssh warns about classical connections",
        false,
        ssh::warning,
    ),
    check(
        "ssh.server",
        Group::Ssh,
        "This machine's SSH server offers it",
        false,
        ssh::server,
    ),
    check(
        "ssh.live",
        Group::Ssh,
        "A GitHub connection negotiates it",
        true,
        ssh::live,
    ),
    check(
        "tls.system",
        Group::Tls,
        "System TLS (macOS networking or OpenSSL)",
        false,
        tls::system,
    ),
    check("tls.curl", Group::Tls, "curl", true, tls::curl),
    check("tls.git", Group::Tls, "git over HTTPS", false, tls::git),
    check("tls.python", Group::Tls, "Python", true, tls::python),
    check("tls.node", Group::Tls, "Node.js", true, tls::node),
    check("tls.ruby", Group::Tls, "Ruby", true, tls::ruby),
    check("tls.go", Group::Tls, "Go", false, tls::go),
    check("tls.java", Group::Tls, "Java", false, tls::java),
    check(
        "browsers.versions",
        Group::Browsers,
        "Browsers are new enough",
        false,
        browsers::versions,
    ),
    check(
        "browsers.policy",
        Group::Browsers,
        "Nothing turns it off",
        false,
        browsers::policy,
    ),
    check(
        "keys.gpg",
        Group::Keys,
        "GnuPG encryption keys",
        false,
        keys::gpg,
    ),
    check("keys.age", Group::Keys, "age identities", false, keys::age),
    check(
        "keys.ssh",
        Group::Keys,
        "SSH keys (signatures)",
        false,
        keys::ssh,
    ),
    check(
        "vpn.tailscale",
        Group::Vpn,
        "Tailscale",
        false,
        vpn::tailscale,
    ),
    check(
        "vpn.mullvad",
        Group::Vpn,
        "Mullvad VPN",
        false,
        vpn::mullvad,
    ),
    check(
        "vpn.wireguard",
        Group::Vpn,
        "WireGuard",
        false,
        vpn::wireguard,
    ),
];

pub fn def(id: &str) -> Option<&'static CheckDef> {
    ALL.iter().find(|d| d.id == id)
}

/// Runs every check not in `disabled`, in parallel (the network probes dominate).
pub fn run_all(sys: &dyn System, disabled: &BTreeSet<String>) -> Vec<Finding> {
    let ctx = Ctx::discover(sys);
    let defs: Vec<_> = ALL.iter().filter(|d| !disabled.contains(d.id)).collect();
    std::thread::scope(|s| {
        let handles: Vec<_> = defs.iter().map(|d| s.spawn(|| (d.run)(&ctx))).collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    })
}

/// The worst status among findings, ignoring `Info`; `None` when there are none.
pub fn worst<'a>(findings: impl IntoIterator<Item = &'a Finding>) -> Option<Status> {
    findings
        .into_iter()
        .map(|f| {
            if f.status == Status::Info {
                Status::Pass
            } else {
                f.status
            }
        })
        .max()
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::system::fake::FakeSystem;

    pub fn ctx(sys: &FakeSystem) -> Ctx<'_> {
        Ctx {
            sys,
            os: Os::Mac,
            path: vec!["/opt/homebrew/bin".into(), "/usr/bin".into()],
        }
    }

    pub fn linux_ctx(sys: &FakeSystem) -> Ctx<'_> {
        Ctx {
            sys,
            os: Os::Linux,
            path: vec!["/usr/local/bin".into(), "/usr/bin".into()],
        }
    }

    pub fn statuses(findings: &[Finding]) -> Vec<Status> {
        findings.iter().map(|f| f.status).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_ids_are_unique() {
        let ids: BTreeSet<_> = ALL.iter().map(|d| d.id).collect();
        assert_eq!(ids.len(), ALL.len());
    }

    #[test]
    fn every_group_has_checks() {
        for g in Group::ALL {
            assert!(ALL.iter().any(|d| d.group == g), "{g:?}");
        }
    }

    #[test]
    fn worst_ignores_info() {
        let f = |s| Finding::new("x", s, "");
        assert_eq!(
            worst(&[f(Status::Info), f(Status::Pass)]),
            Some(Status::Pass)
        );
        assert_eq!(
            worst(&[f(Status::Unknown), f(Status::Fail)]),
            Some(Status::Fail)
        );
        assert_eq!(worst(&[]), None);
    }
}
