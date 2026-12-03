//! Keys. Data encrypted to a classical key (GnuPG RSA/ECDH, age X25519) can be stored now and
//! decrypted once a quantum computer exists. Signing keys (SSH) aren't exposed that way.

use std::path::PathBuf;

use super::tools::{at_least, dotted, find, first_line, tilde, version_after};
use super::{Ctx, Finding, Status};
use crate::system::Cmd;

/// One of your primary keys (one with a secret key) from `gpg --with-colons`, with what its
/// usable subkeys can do. Other people's public keys are theirs to upgrade.
#[derive(Debug, Default, PartialEq)]
pub struct GpgKey {
    pub fpr: String,
    pub uid: String,
    pub encrypts: bool,
    pub pq: bool,
}

/// Kyber composite keys (GnuPG 2.5): algorithm 8, curve field like `ky768_cv25519`.
fn is_kyber(fields: &[&str]) -> bool {
    fields.get(3) == Some(&"8") || fields.get(16).is_some_and(|c| c.starts_with("ky"))
}

pub fn parse_gpg(colons: &str) -> Vec<GpgKey> {
    let mut keys: Vec<GpgKey> = Vec::new();
    // The primary key being read; `None` while skipping a revoked or expired one.
    let mut current: Option<usize> = None;
    let mut want_fpr = false;
    for line in colons.lines() {
        let f: Vec<&str> = line.split(':').collect();
        let field = |i: usize| f.get(i).copied().unwrap_or("");
        let dead = matches!(field(1), "r" | "e" | "d" | "i");
        match field(0) {
            "pub" | "sec" => {
                current = (!dead).then(|| {
                    keys.push(GpgKey::default());
                    keys.len() - 1
                });
                want_fpr = true;
            }
            "sub" | "ssb" => want_fpr = false,
            "fpr" if want_fpr => {
                want_fpr = false;
                if let Some(i) = current {
                    keys[i].fpr = field(9).to_string();
                }
            }
            "uid" => {
                if let Some(i) = current
                    && keys[i].uid.is_empty()
                {
                    keys[i].uid = field(9).to_string();
                }
            }
            _ => continue,
        }
        // Field 12 holds a key's own capabilities in lower case.
        let is_key = matches!(field(0), "pub" | "sub" | "sec" | "ssb");
        if is_key
            && !dead
            && field(11).contains('e')
            && let Some(i) = current
        {
            keys[i].encrypts = true;
            keys[i].pq |= is_kyber(&f);
        }
    }
    keys.retain(|k| k.encrypts);
    keys
}

pub fn gpg(ctx: &Ctx) -> Vec<Finding> {
    let Some(gpg) = find(ctx, "gpg").into_iter().next() else {
        return vec![Finding::new("keys.gpg", Status::Info, "No GnuPG found")];
    };
    let program = gpg.to_string_lossy();
    let version = ctx
        .sys
        .run(&Cmd::new(program.clone(), &["--version"]))
        .ok()
        .and_then(|o| version_after(&o.stdout, "(GnuPG) "));
    let new_enough = version.as_ref().is_some_and(|v| at_least(v, &[2, 5]));
    let v_text = version.as_deref().map(dotted).unwrap_or_else(|| "?".into());
    let listing = match ctx.sys.run(&Cmd::new(
        program,
        &["--list-secret-keys", "--with-colons", "--fixed-list-mode"],
    )) {
        Ok(o) if o.success => o.stdout,
        _ => {
            return vec![Finding::new(
                "keys.gpg",
                Status::Unknown,
                "Couldn't list GnuPG keys",
            )];
        }
    };
    let keys = parse_gpg(&listing);
    if keys.is_empty() {
        return vec![Finding::new(
            "keys.gpg",
            Status::Pass,
            format!("No GnuPG encryption keys (GnuPG {v_text})"),
        )];
    }
    keys.iter()
        .map(|k| {
            let who = if k.uid.is_empty() { k.fpr.clone() } else { k.uid.clone() };
            if k.pq {
                Finding::new("keys.gpg", Status::Pass, format!("{who}: has a Kyber encryption subkey"))
            } else {
                let how = if new_enough {
                    format!("Add one: gpg --edit-key {} then addkey, choosing ECC + Kyber; then make sure senders refresh your key.", k.fpr)
                } else {
                    format!("GnuPG {v_text} can't make one: update to 2.5+, then gpg --edit-key {} and addkey (ECC + Kyber).", k.fpr)
                };
                Finding::new("keys.gpg", Status::Fail, format!("{who}: encryption is classical only"))
                    .detail(format!("Messages and files encrypted to this key can be recorded now and decrypted later. {how}"))
            }
        })
        .collect()
}

/// Where age identities usually live.
fn age_identity_files(ctx: &Ctx) -> Vec<PathBuf> {
    let home = ctx.home();
    let mut files = vec![
        home.join(".config/sops/age/keys.txt"),
        home.join("Library/Application Support/sops/age/keys.txt"),
    ];
    for dir in [home.join(".config/age"), home.join(".age")] {
        files.extend(ctx.sys.list_dir(&dir).unwrap_or_default());
    }
    files.retain(|f| ctx.sys.is_file(f));
    files
}

/// (classical, post-quantum) identity counts in an age key file.
pub fn count_age_identities(text: &str) -> (usize, usize) {
    let classical = text
        .lines()
        .filter(|l| l.trim().starts_with("AGE-SECRET-KEY-1"))
        .count();
    let pq = text
        .lines()
        .filter(|l| l.trim().starts_with("AGE-SECRET-KEY-PQ-1"))
        .count();
    (classical, pq)
}

pub fn age(ctx: &Ctx) -> Vec<Finding> {
    let bin = find(ctx, "age").into_iter().next();
    let version = bin.as_ref().and_then(|b| {
        let out = ctx
            .sys
            .run(&Cmd::new(b.to_string_lossy(), &["--version"]))
            .ok()?;
        let line = first_line(&out.all())?;
        version_after(&line, "v").or_else(|| version_after(&line, ""))
    });
    let mut out = Vec::new();
    for file in age_identity_files(ctx) {
        let Ok(text) = ctx.sys.read_to_string(&file) else {
            continue;
        };
        let (classical, pq) = count_age_identities(&text);
        let name = tilde(ctx, &file);
        if classical > 0 {
            out.push(
                Finding::new("keys.age", Status::Fail, format!("{name}: {classical} classical age identit{}", if classical == 1 { "y" } else { "ies" }))
                    .detail("Files encrypted to X25519 recipients (age1…) can be decrypted later. Make a hybrid one with age-keygen -pq (age 1.3+), share its age1pq1… recipient, and re-encrypt."),
            );
        } else if pq > 0 {
            out.push(Finding::new(
                "keys.age",
                Status::Pass,
                format!("{name}: post-quantum identities only"),
            ));
        }
    }
    match (&bin, &version) {
        (None, _) if out.is_empty() => {
            out.push(Finding::new("keys.age", Status::Info, "No age found"))
        }
        (Some(_), Some(v)) if !at_least(v, &[1, 3]) => out.push(
            Finding::new(
                "keys.age",
                Status::Fail,
                format!("age {} can't use post-quantum recipients", dotted(v)),
            )
            .detail("Update to age 1.3 or later for mlkem768x25519 recipients (age-keygen -pq)."),
        ),
        (Some(_), Some(v)) if out.is_empty() => out.push(Finding::new(
            "keys.age",
            Status::Pass,
            format!("age {} supports post-quantum recipients", dotted(v)),
        )),
        _ => {}
    }
    out
}

/// `ssh-keygen -l` output: bits and type, e.g. `3072 SHA256:… comment (RSA)`.
pub fn parse_keygen(line: &str) -> Option<(u32, String)> {
    let bits = line.split_whitespace().next()?.parse().ok()?;
    let kind = line.rsplit_once('(')?.1.trim_end_matches(')').to_string();
    Some((bits, kind))
}

pub fn ssh(ctx: &Ctx) -> Vec<Finding> {
    let dir = ctx.home().join(".ssh");
    let pubs: Vec<PathBuf> = ctx
        .sys
        .list_dir(&dir)
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "pub"))
        .collect();
    let mut out = Vec::new();
    let mut inventory = Vec::new();
    for p in pubs {
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?")
            .to_string();
        let line = ctx
            .sys
            .run(&Cmd::new(
                "/usr/bin/ssh-keygen",
                &["-l", "-f", &p.to_string_lossy()],
            ))
            .ok()
            .and_then(|o| first_line(&o.stdout));
        let Some((bits, kind)) = line.as_deref().and_then(parse_keygen) else {
            continue;
        };
        let weak = kind == "DSA" || (kind == "RSA" && bits < 2048);
        if weak {
            out.push(
                Finding::new(
                    "keys.ssh",
                    Status::Fail,
                    format!("{name}: {kind} {bits} is weak even today"),
                )
                .detail(
                    "Replace it with ssh-keygen -t ed25519 and remove the old key from servers.",
                ),
            );
        } else {
            inventory.push(format!("{name} ({kind} {bits})"));
        }
    }
    if !inventory.is_empty() {
        out.push(
            Finding::new("keys.ssh", Status::Info, format!("{} SSH key{} use classical signatures", inventory.len(), if inventory.len() == 1 { "" } else { "s" }))
                .detail(format!("{}. Signatures can't be harvested now and broken later; no post-quantum SSH keys exist yet.", inventory.join(", "))),
        );
    }
    if out.is_empty() {
        out.push(Finding::new(
            "keys.ssh",
            Status::Info,
            "No SSH keys in ~/.ssh",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::test_support::{ctx, statuses};
    use crate::system::fake::{FakeSystem, ok};

    const COLONS: &str = "\
pub:u:255:22:AAAA:1700000000:::u:::scESC:::::ed25519:::0:
fpr:::::::::FPR1:
uid:u::::1700000000::H::Me <me@example.com>::::::::::0:
sub:u:255:18:BBBB:1700000000::::::e:::::cv25519::
fpr:::::::::SUB1:
pub:r:255:22:CCCC:1600000000:::u:::sc:::::ed25519:::0:
fpr:::::::::OLD:
sub:r:255:18:DDDD:1600000000::::::e:::::cv25519::
pub:u:255:22:EEEE:1700000000:::u:::scESC:::::ed25519:::0:
fpr:::::::::FPR2:
uid:u::::1700000000::H::Quantum <q@example.com>::::::::::0:
sub:u:255:18:FFFF:1700000000::::::e:::::cv25519::
sub:u:768:8:GGGG:1700000000::::::e:::::ky768_cv25519::
";

    #[test]
    fn parses_gpg_keys() {
        let keys = parse_gpg(COLONS);
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].fpr, "FPR1");
        assert_eq!(keys[0].uid, "Me <me@example.com>");
        assert!(!keys[0].pq);
        assert!(keys[1].pq);
    }

    #[test]
    fn parses_secret_key_listings() {
        let secret = COLONS.replace("pub:", "sec:").replace("sub:", "ssb:");
        assert_eq!(parse_gpg(&secret), parse_gpg(COLONS));
    }

    #[test]
    fn gpg_findings() {
        let sys = FakeSystem::new()
            .file("/opt/homebrew/bin/gpg", "")
            .on("/opt/homebrew/bin/gpg --version", ok("gpg (GnuPG) 2.4.7\n"))
            .on("/opt/homebrew/bin/gpg --list-secret-keys", ok(COLONS));
        let f = gpg(&ctx(&sys));
        assert_eq!(statuses(&f), vec![Status::Fail, Status::Pass]);
        assert!(f[0].detail.as_ref().unwrap().contains("update to 2.5+"));
    }

    #[test]
    fn counts_age_identities() {
        let text = "# created\nAGE-SECRET-KEY-1ABC\nAGE-SECRET-KEY-PQ-1XYZ\n";
        assert_eq!(count_age_identities(text), (1, 1));
    }

    #[test]
    fn classical_age_identity_fails() {
        let sys = FakeSystem::new()
            .file("/opt/homebrew/bin/age", "")
            .on("/opt/homebrew/bin/age --version", ok("v1.3.1\n"))
            .file(
                "/Users/me/.config/sops/age/keys.txt",
                "AGE-SECRET-KEY-1ABC\n",
            );
        let f = age(&ctx(&sys));
        assert_eq!(statuses(&f), vec![Status::Fail]);
        let sys = FakeSystem::new()
            .file("/opt/homebrew/bin/age", "")
            .on("/opt/homebrew/bin/age --version", ok("v1.2.1\n"));
        assert_eq!(
            age(&ctx(&sys))[0].title,
            "age 1.2.1 can't use post-quantum recipients"
        );
    }

    #[test]
    fn ssh_keys_inventory_and_weak_keys() {
        assert_eq!(
            parse_keygen("256 SHA256:abc me@mac (ED25519)"),
            Some((256, "ED25519".into()))
        );
        let sys = FakeSystem::new()
            .file("/Users/me/.ssh/a.pub", "")
            .file("/Users/me/.ssh/b.pub", "")
            .on(
                "/usr/bin/ssh-keygen -l -f /Users/me/.ssh/a.pub",
                ok("256 SHA256:x me (ED25519)\n"),
            )
            .on(
                "/usr/bin/ssh-keygen -l -f /Users/me/.ssh/b.pub",
                ok("1024 SHA256:y me (DSA)\n"),
            );
        let f = ssh(&ctx(&sys));
        assert_eq!(statuses(&f), vec![Status::Fail, Status::Info]);
    }
}
