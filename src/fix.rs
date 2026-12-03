//! The fixes pqc applies itself: user-level, reversible, and checked after applying.
//! Everything else is advice in a finding's detail (or the pqc skill's job).

use crate::checks::Ctx;
use crate::checks::ssh::{self, ANY_HOST};
use crate::checks::tools::{find, is_pq, tilde};
use crate::system::{Cmd, System};

pub const SSH_PREFER_PQ: &str = "ssh.prefer-pq";
pub const MULLVAD_QUANTUM: &str = "mullvad.quantum";

pub struct FixDef {
    pub id: &'static str,
    /// What applying it does, in one line.
    pub summary: &'static str,
    apply: fn(&Ctx) -> Result<String, String>,
    revert: fn(&Ctx) -> Result<String, String>,
}

pub const ALL: &[FixDef] = &[
    FixDef {
        id: SSH_PREFER_PQ,
        summary: "Put post-quantum key exchange first in ~/.ssh/config, keeping classical ones as a fallback",
        apply: ssh_apply,
        revert: ssh_revert,
    },
    FixDef {
        id: MULLVAD_QUANTUM,
        summary: "Turn on Mullvad's quantum-resistant tunnel",
        apply: mullvad_on,
        revert: mullvad_off,
    },
];

pub fn def(id: &str) -> Option<&'static FixDef> {
    ALL.iter().find(|f| f.id == id)
}

pub fn apply(sys: &dyn System, id: &str) -> Result<String, String> {
    let f = def(id).ok_or_else(|| format!("no fix called {id}"))?;
    (f.apply)(&Ctx::discover(sys))
}

pub fn revert(sys: &dyn System, id: &str) -> Result<String, String> {
    let f = def(id).ok_or_else(|| format!("no fix called {id}"))?;
    (f.revert)(&Ctx::discover(sys))
}

// --- SSH ----------------------------------------------------------------------------------

const BEGIN: &str =
    "# >>> pqc: prefer post-quantum key exchange (undo: pqc --revert ssh.prefer-pq)";
const END: &str = "# <<< pqc";

/// Post-quantum names in preference order. Only names every ssh on the Mac knows are used: an
/// unknown name in ~/.ssh/config makes that ssh refuse to run.
const PQ_KEX: &[&str] = &[
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
];

/// The PQ algorithms to put first, given what each ssh supports. One sntrup name is enough.
pub fn choose_kex(supported: &[Vec<String>]) -> Vec<&'static str> {
    let mut chosen: Vec<&'static str> = PQ_KEX
        .iter()
        .copied()
        .filter(|k| supported.iter().all(|s| s.iter().any(|x| x == k)))
        .collect();
    if chosen.contains(&"sntrup761x25519-sha512") {
        chosen.retain(|k| *k != "sntrup761x25519-sha512@openssh.com");
    }
    chosen
}

pub fn ssh_block(kex: &[&str]) -> String {
    format!("{BEGIN}\nKexAlgorithms ^{}\n{END}\n\n", kex.join(","))
}

/// The config without pqc's block (and the blank line after it).
pub fn without_block(config: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    let mut skip_blank = false;
    for line in config.split_inclusive('\n') {
        let t = line.trim_end();
        if t == BEGIN {
            inside = true;
            continue;
        }
        if inside {
            if t == END {
                inside = false;
                skip_blank = true;
            }
            continue;
        }
        if skip_blank && t.is_empty() {
            skip_blank = false;
            continue;
        }
        skip_blank = false;
        out.push_str(line);
    }
    out
}

pub fn has_block(config: &str) -> bool {
    config.lines().any(|l| l.trim_end() == BEGIN)
}

fn ssh_apply(ctx: &Ctx) -> Result<String, String> {
    let sys = ctx.sys;
    let bins = find(ctx, "ssh");
    if bins.is_empty() {
        return Err("no ssh found".into());
    }
    let supported: Vec<Vec<String>> = bins.iter().map(|b| ssh::supported_kex(sys, b)).collect();
    let kex = choose_kex(&supported);
    if kex.is_empty() {
        return Err(
            "not every ssh supports a post-quantum key exchange; update OpenSSH to 9.9+ first"
                .into(),
        );
    }
    let path = ctx.home().join(".ssh/config");
    let original = sys.read_to_string(&path).ok();
    let current = original.clone().unwrap_or_default();
    let updated = format!("{}{}", ssh_block(&kex), without_block(&current));
    let backup = ctx.home().join(".ssh/config.pqc-backup");
    if let Some(text) = &original
        && !has_block(text)
    {
        sys.write_file(&backup, text)
            .map_err(|e| format!("couldn't back up ~/.ssh/config: {e}"))?;
    }
    sys.write_file(&path, &updated)
        .map_err(|e| format!("couldn't write ~/.ssh/config: {e}"))?;

    // Every ssh must still read the config, and now prefer a post-quantum algorithm.
    for b in &bins {
        let ok = ssh::effective(sys, b, ANY_HOST)
            .map(|eff| ssh::kex_list(&eff).first().is_some_and(|k| is_pq(k)));
        if !matches!(ok, Ok(true)) {
            let _ = sys.write_file(&path, &current);
            let why = ok
                .err()
                .unwrap_or_else(|| "it still prefers a classical algorithm".into());
            return Err(format!(
                "{} rejected the change ({why}); ~/.ssh/config restored",
                tilde(ctx, b)
            ));
        }
    }
    let saved = if original.as_deref().is_some_and(|t| !has_block(t)) {
        format!(" Backup: {}.", tilde(ctx, &backup))
    } else {
        String::new()
    };
    Ok(format!(
        "Added KexAlgorithms ^{} to the top of ~/.ssh/config.{saved}",
        kex.join(",")
    ))
}

fn ssh_revert(ctx: &Ctx) -> Result<String, String> {
    let path = ctx.home().join(".ssh/config");
    let text = ctx.sys.read_to_string(&path).map_err(|e| e.to_string())?;
    if !has_block(&text) {
        return Ok("~/.ssh/config has no pqc block; nothing to undo.".into());
    }
    ctx.sys
        .write_file(&path, &without_block(&text))
        .map_err(|e| e.to_string())?;
    Ok("Removed pqc's KexAlgorithms block from ~/.ssh/config.".into())
}

// --- Mullvad ------------------------------------------------------------------------------

fn mullvad_set(ctx: &Ctx, value: &str) -> Result<String, String> {
    let cli = find(ctx, "mullvad")
        .into_iter()
        .next()
        .ok_or("the mullvad CLI isn't on PATH")?;
    let out = ctx
        .sys
        .run(&Cmd::new(
            cli.to_string_lossy(),
            &["tunnel", "set", "quantum-resistant", value],
        ))
        .map_err(|e| e.to_string())?;
    if out.success {
        Ok(format!("Mullvad's quantum-resistant tunnel is {value}."))
    } else {
        Err(out.all().trim().to_string())
    }
}

fn mullvad_on(ctx: &Ctx) -> Result<String, String> {
    mullvad_set(ctx, "on")
}

fn mullvad_off(ctx: &Ctx) -> Result<String, String> {
    mullvad_set(ctx, "off")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::fake::{FakeSystem, fail, ok};

    const PQ_FIRST: &str = "kexalgorithms mlkem768x25519-sha256,ecdh-sha2-nistp256\n";
    const ALL_KEX: &str = "ecdh-sha2-nistp256\nsntrup761x25519-sha512\nsntrup761x25519-sha512@openssh.com\nmlkem768x25519-sha256\n";

    fn kex(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn chooses_names_every_ssh_knows() {
        let new = kex(&[
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
        ]);
        let old = kex(&["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"]);
        assert_eq!(
            choose_kex(std::slice::from_ref(&new)),
            vec!["mlkem768x25519-sha256", "sntrup761x25519-sha512"]
        );
        assert_eq!(
            choose_kex(&[new, old]),
            vec!["sntrup761x25519-sha512@openssh.com"]
        );
        assert!(choose_kex(&[kex(&["curve25519-sha256"])]).is_empty());
    }

    #[test]
    fn block_round_trips() {
        let cfg = "Host vps\n  User root\n";
        let with = format!("{}{}", ssh_block(&["mlkem768x25519-sha256"]), cfg);
        assert!(with.starts_with(BEGIN));
        assert!(with.contains("\nKexAlgorithms ^mlkem768x25519-sha256\n"));
        assert!(has_block(&with));
        assert_eq!(without_block(&with), cfg);
    }

    fn mac(config: Option<&str>, effective: &'static str) -> FakeSystem {
        let sys = FakeSystem::new()
            .file("/usr/bin/ssh", "")
            .on("/usr/bin/ssh -Q kex", ok(ALL_KEX))
            .on("/usr/bin/ssh -G", ok(effective));
        match config {
            Some(c) => sys.file("/Users/me/.ssh/config", c),
            None => sys,
        }
    }

    #[test]
    fn apply_prepends_backs_up_and_reverts() {
        let sys = mac(Some("Host vps\n  User root\n"), PQ_FIRST);
        let msg = apply(&sys, SSH_PREFER_PQ).unwrap();
        assert!(msg.contains("Backup: ~/.ssh/config.pqc-backup"), "{msg}");
        let cfg = sys.contents("/Users/me/.ssh/config").unwrap();
        assert!(cfg.starts_with(BEGIN));
        assert!(cfg.contains("KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512\n"));
        assert!(cfg.ends_with("Host vps\n  User root\n"));
        assert_eq!(
            sys.contents("/Users/me/.ssh/config.pqc-backup").unwrap(),
            "Host vps\n  User root\n"
        );

        // Applying twice keeps one block.
        apply(&sys, SSH_PREFER_PQ).unwrap();
        let again = sys.contents("/Users/me/.ssh/config").unwrap();
        assert_eq!(again.matches(BEGIN).count(), 1);
        assert_eq!(
            sys.contents("/Users/me/.ssh/config.pqc-backup").unwrap(),
            "Host vps\n  User root\n"
        );

        revert(&sys, SSH_PREFER_PQ).unwrap();
        assert_eq!(
            sys.contents("/Users/me/.ssh/config").unwrap(),
            "Host vps\n  User root\n"
        );
    }

    #[test]
    fn apply_creates_a_missing_config() {
        let sys = mac(None, PQ_FIRST);
        let msg = apply(&sys, SSH_PREFER_PQ).unwrap();
        assert!(!msg.contains("Backup"));
        assert!(
            sys.contents("/Users/me/.ssh/config")
                .unwrap()
                .starts_with(BEGIN)
        );
    }

    #[test]
    fn apply_restores_the_config_when_ssh_rejects_it() {
        let sys = FakeSystem::new()
            .file("/usr/bin/ssh", "")
            .file("/Users/me/.ssh/config", "Host vps\n")
            .on("/usr/bin/ssh -Q kex", ok(ALL_KEX))
            .on("/usr/bin/ssh -G", fail("Bad key exchange algorithm"));
        let err = apply(&sys, SSH_PREFER_PQ).unwrap_err();
        assert!(err.contains("restored"), "{err}");
        assert_eq!(sys.contents("/Users/me/.ssh/config").unwrap(), "Host vps\n");
    }

    #[test]
    fn mullvad_fix_runs_the_cli() {
        let sys = FakeSystem::new().file("/opt/homebrew/bin/mullvad", "").on(
            "/opt/homebrew/bin/mullvad tunnel set quantum-resistant on",
            ok(""),
        );
        assert!(apply(&sys, MULLVAD_QUANTUM).is_ok());
    }
}
