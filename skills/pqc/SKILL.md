---
name: pqc
description: Audit a Mac or Linux machine for post-quantum gaps — connections and keys exposed to harvest-now-decrypt-later (SSH, HTTPS/TLS clients, git, runtimes, browsers, GnuPG/age, VPNs) — and optionally fix them. Use when asked whether a machine is quantum-safe or PQC-ready, about ML-KEM / X25519MLKEM768 / mlkem768x25519, the OpenSSH "not using a post-quantum key exchange" warning, or the NSA/CSA post-quantum advisories.
argument-hint: "[fix]"
---

# Post-quantum audit

The threat is **harvest-now-decrypt-later**: traffic and files encrypted today with classical key exchange (ECDH, X25519, RSA) can be recorded and decrypted once a quantum computer exists. The defence is hybrid post-quantum key exchange (ML-KEM combined with X25519). Signatures (SSH keys, certificates) aren't harvestable, so they rank below key exchange.

If the user asked for fixes (in words, or by invoking the skill with `fix`, e.g. `/pqc fix` or `$pqc fix`), audit, report, then fix. Otherwise audit, report, and offer.

## 1. Audit

Find the pqc CLI, first hit wins: `pqc` on PATH, `/Applications/pqc.app/Contents/MacOS/pqc` (macOS), `target/release/pqc` in a local clone of the pqc repo. pqc runs on macOS and Linux; where a check differs on Linux, reference.md says so.

- **Found**: run `<pqc> --json`. Each finding has `check`, `status` (`pass`/`fail`/`unknown`/`info`), `title`, `detail`, and `fix` (an id pqc can apply itself, or null). Exit code 1 means at least one `fail`. One check can give several findings (one per binary or host).
- **Not found**: run the detection command of every check in [reference.md](reference.md) yourself and record each result in the same shape.

Done when every check id (`<pqc> --list-checks`, or the `###` headings in reference.md) has at least one finding. pqc's statuses are final: report them as they are.

## 2. Report

Lead with the `fail` findings, grouped as SSH, HTTPS & TLS, Browsers, Encryption keys, VPN; then `unknown`; then one line with the number of `pass` findings. For each `fail`: what is exposed, in one sentence, and the fix you'd make. Findings that share a `fix` id are one problem: report them together, with the fix once. Keep `info` findings to one line each.

If the user didn't ask for fixes, stop here and offer them.

## 3. Fix (only when asked)

Take the `fail` findings in the report's group order, SSH first: the git fix needs ssh fixed. Handle each `fix` id once. For each:

1. Say exactly what will change (file and line, or command) and how to undo it; reference.md has the exact text pqc's own fixes write. Wait for a yes unless the user already said to fix everything.
2. Apply it: `<pqc> --fix <id>` when the finding has a `fix` id; otherwise the finding's recipe in [reference.md](reference.md).
3. Verify by re-running that check (`<pqc> --json`, or the check's command in reference.md). The fix counts only when the check reads `pass`.

Guardrails:

- Change user-level config only (`~/.ssh/config`, the shell's PATH, per-user settings). Touch `/etc` or use `sudo` only when the user asks for it by name.
- Keep classical algorithms as a fallback (`KexAlgorithms ^…` prepends): old servers must still connect.
- Leave private keys in place; add post-quantum subkeys or identities next to the old ones and let the user retire the old ones.
- When a fix installs software, follow the machine's own rules for installers (e.g. an AGENTS.md or CLAUDE.md about install scripts).

Done when every `fail` is fixed and verified, declined by the user, or listed with why it can't be fixed on this machine (e.g. Tailscale offers no setting). Report that list, with each undo command.
