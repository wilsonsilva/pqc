# pqc

**Is your Mac quantum-safe? pqc checks every connection and key that could be recorded today and decrypted later, and fixes what it safely can.**

[![CI](https://github.com/wilsonsilva/pqc/actions/workflows/ci.yml/badge.svg)](https://github.com/wilsonsilva/pqc/actions/workflows/ci.yml)
![macOS 13+](https://img.shields.io/badge/macOS-13%2B-black?logo=apple)
![Linux](https://img.shields.io/badge/Linux-CLI-black?logo=linux)
![Rust](https://img.shields.io/badge/Rust-2024-orange?logo=rust)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

<p align="center">
  <img src="docs/screenshots/window.png" alt="The pqc window: SSH, HTTPS & TLS, Browsers, Encryption keys and VPN checks, each with a status mark and a Fix button" width="640">
</p>

pqc is a macOS menu-bar app, a CLI, and an agent skill for [Claude Code](https://code.claude.com), [Codex](https://developers.openai.com/codex) and other agents. It's Rust, with a [gpui](https://www.gpui.rs) window and a native menu with Pareto-style status marks. The CLI also runs on Linux, servers included: see [Linux](#linux).

## Why

Anything encrypted today with classical key exchange (ECDH, X25519, RSA) can be **recorded now and decrypted once a large quantum computer exists**: *harvest now, decrypt later*. The defence is hybrid post-quantum key exchange: ML-KEM combined with X25519 (`mlkem768x25519-sha256` in SSH, `X25519MLKEM768` in TLS).

Most of your Mac already does this. Some of it doesn't, and you can't tell which from the outside.

### The macOS SSH surprise

Apple's OpenSSH supports ML-KEM, yet it negotiates **classical** key exchange with GitHub, GitLab, Bitbucket and nearly every other server. `/etc/ssh/crypto.conf` (→ `crypto/apple.conf`) contains:

```
KexAlgorithms ^ecdh-sha2-nistp256
```

The `^` moves NIST P-256 ECDH to the front of the client's list, and SSH picks the client's first algorithm that the server supports.

```console
$ ssh -v git@github.com 2>&1 | grep 'kex: algorithm'
debug1: kex: algorithm: ecdh-sha2-nistp256          # before
debug1: kex: algorithm: mlkem768x25519-sha256       # after `pqc --fix ssh.prefer-pq`
```

(Found by [sudolabs](https://sudolabs.nz/blog/macos-ssh-post-quantum-key-exchange-fix).)

### Also classical on a stock Mac

- `/usr/bin/curl` uses LibreSSL 3.3.6 and negotiates `X25519`.
- git over HTTPS (Apple's and Homebrew's) loads that same `/usr/lib/libcurl`.
- `/usr/bin/python3` and `/usr/bin/ruby` are linked to old LibreSSL.

Safari, URLSession apps, current browsers, Go 1.24+, and runtimes linked to OpenSSL 3.5+ are fine.

## What it checks

| Group | Checks |
| --- | --- |
| **SSH** | Every ssh's *effective* key-exchange order (`ssh -G`) puts ML-KEM/sntrup761 first, and so does each host in `~/.ssh/config`. Every ssh supports post-quantum key exchange. `WarnWeakCrypto` isn't turned off. Remote Login offers it. A live GitHub connection (no authentication) negotiates it. |
| **HTTPS & TLS** | macOS system TLS (26+). Each `curl`, `python3`, `node` and `ruby` found (Homebrew, mise, asdf, `/usr/bin`) fetches a Cloudflare trace that reports the group *it* negotiated. Which libcurl git's HTTPS helper loads. Go 1.24+ without `tlsmlkem=0`. JDK 27+. |
| **Browsers** | Safari 26+, Chrome/Edge/Brave 131+, Firefox 132+ (Firefox-based browsers by Gecko version). No policy or pref turns ML-KEM off. |
| **Encryption keys** | Your GnuPG encryption keys (the ones you hold secret keys for) have a Kyber subkey. age identities are post-quantum (`age-keygen -pq`). SSH keys are listed for the inventory: they sign, so harvesting doesn't apply. |
| **VPN** | Mullvad's quantum-resistant tunnel is on. WireGuard peers have a PresharedKey. Tailscale is noted (no post-quantum option yet). |

Checks that use the network are marked in the window ("connects to a server") and can be switched off, like every check. Checks run at launch, every 15 minutes and on ⌘R. Without a network, pqc falls back to judging the TLS library's version.

## Fixes

pqc makes only user-level, reversible changes, and asks first:

| Fix | What it does | Undo |
| --- | --- | --- |
| `ssh.prefer-pq` | Prepends `KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512` to `~/.ssh/config`. It uses only algorithm names every ssh on the Mac knows, and classical algorithms stay as a fallback. Backs up to `~/.ssh/config.pqc-backup`, re-checks every ssh, and restores the file if any rejects it. | `pqc --revert ssh.prefer-pq` |
| `mullvad.quantum` | `mullvad tunnel set quantum-resistant on` | `pqc --revert mullvad.quantum` |

Every other finding explains its fix (Homebrew curl, SSH remotes for git, a Kyber subkey, …). The skill can apply those for you.

## Install

Requires macOS 13+ and Rust (stable). The Command Line Tools are enough; Xcode isn't needed.

```sh
git clone https://github.com/wilsonsilva/pqc.git && cd pqc
scripts/bundle.sh                                            # builds target/release/pqc.app
cp -R target/release/pqc.app /Applications/ && open /Applications/pqc.app
sudo ln -sf /Applications/pqc.app/Contents/MacOS/pqc /usr/local/bin/pqc   # optional: the CLI
```

To start it at login, add it in System Settings → General → Login Items.

## Linux

On Linux pqc is the CLI only: `pqc` with no arguments runs `--print`, and `--open` is macOS-only. It runs the same checks, adapted:

- **SSH server**: `ss` finds a listener on port 22; reading `sshd -G` may need root.
- **System TLS**: the distro's OpenSSL (3.5+ offers X25519MLKEM768), and any `Groups =` line in `/etc/ssl/openssl.cnf` that leaves ML-KEM out.
- **git over HTTPS**: `ldd` finds the libcurl git's HTTPS helper loads and the TLS library behind it. Debian and Ubuntu build git against `libcurl-gnutls`, and their GnuTLS has no ML-KEM, so git over HTTPS is classical there even on Ubuntu 26.04: use SSH remotes.
- **Browsers**: found on PATH (`google-chrome --version`, `firefox --version`, …), with Chromium policies from `/etc/opt/chrome/policies/managed/` and Firefox profiles from `~/.mozilla/firefox/`.
- **Settings** live in `~/.config/pqc/settings.json`.

Build it on the machine (needs Rust, no other system libraries):

```sh
git clone https://github.com/wilsonsilva/pqc.git && cd pqc
cargo build --release && sudo install target/release/pqc /usr/local/bin/pqc
```

Or cross-compile a static binary on a Mac and copy it over (no Rust needed on the server):

```sh
rustup target add x86_64-unknown-linux-musl          # aarch64-unknown-linux-musl for ARM
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --release --target x86_64-unknown-linux-musl
scp target/x86_64-unknown-linux-musl/release/pqc server:/usr/local/bin/pqc
```

## CLI

```sh
pqc --print           # run the checks; exits 1 if any failed
pqc --json            # the same, as JSON
pqc --list-checks     # every check id
pqc --list-fixes      # fixes pqc can apply
pqc --fix <id>        # apply one
pqc --revert <id>     # undo it
pqc --open            # start the app with its window open
```

## Agent skill

[`skills/pqc/`](skills/pqc/SKILL.md) audits a Mac or Linux machine and, when asked, fixes each finding and confirms it with a re-check. It uses the `pqc` binary when it's installed and checks by hand when it isn't. [`reference.md`](skills/pqc/reference.md) has the detect, fix, verify and undo steps for every check. It works in Claude Code, Codex, and any agent that reads `SKILL.md` skills.

Install it with the [skills](https://github.com/vercel-labs/skills) CLI:

```sh
npx skills add wilsonsilva/pqc            # or: bunx skills add wilsonsilva/pqc
npx skills add wilsonsilva/pqc -g -a claude-code -a codex   # globally, for named agents
```

Or link it from a clone:

```sh
ln -s "$PWD/skills/pqc" ~/.claude/skills/pqc    # Claude Code
ln -s "$PWD/skills/pqc" ~/.agents/skills/pqc    # Codex
```

Then ask *"is this Mac quantum-safe?"*, or invoke it directly: `/pqc` or `/pqc fix` in Claude Code, `$pqc` or `$pqc fix` in Codex.

## Development

```sh
cargo test                       # checks run against an in-memory fake system
cargo run --release -- --print
swift assets/icon/generate.swift # redraws the icons
```

Code layout:
- `src/checks/`: one module per group.
- `src/fix.rs`: the fixes.
- `src/system/`: the machine behind a trait, so the checks can run against a fake. `Os` says whether the checks look at macOS or Linux; tests use either.
- `src/ui/`: the menu bar and window (macOS only).

## Sources

- NSA, *Immediate Actions to Push Toward Post-Quantum* (Dec 2026): [`docs/CSA_Immediate_Actions_Push_Toward_PQC.pdf`](docs/CSA_Immediate_Actions_Push_Toward_PQC.pdf). Step 1 is an inventory of where cryptography is used; step 5 is updating software to turn on post-quantum support. pqc does both for one Mac.
- [sudolabs: macOS SSH post-quantum key exchange fix](https://sudolabs.nz/blog/macos-ssh-post-quantum-key-exchange-fix)
- [OpenSSH: post-quantum cryptography](https://www.openssh.org/pq.html): sntrup761 has been the default since 9.0, ML-KEM since 10.0, and the warning appeared in 10.1.
- [Apple: quantum-secure TLS in OS 26](https://support.apple.com/en-gb/122756)
- [Cloudflare: post-quantum support by client](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/)
- [Go #67061](https://golang.org/issue/67061) (Go 1.24) · [JEP 527](https://openjdk.org/jeps/527) (JDK 27)
- [Tailscale KB 1460](https://tailscale.com/kb/1460/post-quantum-cryptography) · [Mullvad quantum-resistant tunnels](https://mullvad.net/blog/2025/1/9/quantum-resistant-tunnels-are-now-the-default-on-desktop)
- [GnuPG 2.5](https://lists.gnupg.org/pipermail/gnupg-announce/2025q4/000500.html) · [age](https://github.com/FiloSottile/age) (`age-keygen -pq`, 1.3+)

## License

[MIT](LICENSE)
