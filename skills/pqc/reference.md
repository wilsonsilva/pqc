# pqc check reference

One entry per check id (the `check` field of `pqc --json`). Each gives **Detect** (run it when pqc isn't installed, or to verify a fix), **Pass**, **Fix**, and **Undo**. A post-quantum (PQ) name contains `mlkem`, `sntrup` or `kyber`.

Live TLS probe used by several checks: `https://pq.cloudflareresearch.com/cdn-cgi/trace` answers with `kex=<group>`, the group *the client that fetched it* negotiated. PQ is `X25519MLKEM768`.

## SSH

OpenSSH takes the first algorithm in the **client's** list that the server also offers. macOS ships `/etc/ssh/crypto.conf` → `crypto/apple.conf` with `KexAlgorithms ^ecdh-sha2-nistp256`, which puts classical ECDH first, so Apple's ssh negotiates classical key exchange even with GitHub, GitLab and Bitbucket, which all offer ML-KEM. ssh uses the first value it reads for each option, and `~/.ssh/config` is read before the system files. Linux distributions' OpenSSH 9.9+ usually puts ML-KEM first already.

### ssh.client
- **Detect**: for each ssh (`/usr/bin/ssh`, `/opt/homebrew/bin/ssh`, others on PATH): `<ssh> -G pqc-check.invalid | grep ^kexalgorithms`.
- **Pass**: the first algorithm is PQ.
- **Fix** (`pqc --fix ssh.prefer-pq`): put this block at the **very top** of `~/.ssh/config`, above every `Host`, `Match` and `Include` (a line under `Host` applies to that host only):
  ```
  # >>> pqc: prefer post-quantum key exchange (undo: pqc --revert ssh.prefer-pq)
  KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512
  # <<< pqc
  ```
  Use only names that **every** ssh on the machine lists in `<ssh> -Q kex`: an unknown name makes that ssh refuse to start. For OpenSSH older than 9.9, use `sntrup761x25519-sha512@openssh.com` alone. Back up the file first (`~/.ssh/config.pqc-backup`). Then run `<ssh> -G pqc-check.invalid` with each ssh; if any fails, restore the backup.
- **Undo**: `pqc --revert ssh.prefer-pq`, or delete the three lines.
- System-wide alternative (only on request, needs sudo, a macOS update may revert it): edit the KexAlgorithms line in `/etc/ssh/crypto/apple.conf`.

### ssh.hosts
- **Detect**: `ssh -G <alias> | grep ^kexalgorithms` for each non-wildcard `Host` alias in `~/.ssh/config`.
- **Pass**: the first algorithm is PQ for every alias.
- **Fix**: the ssh.client block fixes every alias, because the top-level value wins. Before adding it, look for a host whose own `KexAlgorithms` lists only legacy algorithms (an old router or appliance). The `^` keeps the defaults, but it overrides that host's list. Give that host a `Match host <alias>` block above the pqc block, and tell the user.

### ssh.support
- **Detect**: `<ssh> -V`; `<ssh> -Q kex | grep -E 'mlkem|sntrup'`.
- **Pass**: `mlkem768x25519-sha256` is listed (OpenSSH 9.9+). sntrup761 alone (9.0+) still passes.
- **Fix**: `brew upgrade openssh`, or remove the stale ssh. Apple's ssh only updates with macOS. On Linux, upgrade the distro's `openssh-client`.

### ssh.warning
- **Detect**: `ssh -G pqc-check.invalid | grep ^warnweakcrypto`.
- **Pass**: present and not `no` or `no-pq-kex`. When the line is absent, the ssh is older than OpenSSH 10.1 (info).
- **Fix**: remove the `WarnWeakCrypto no…` line from `~/.ssh/config`, or narrow it to `Match host <legacy-host>`.

### ssh.server
- **Detect**: `netstat -an -p tcp | grep '\.22 .*LISTEN'` (Linux: `ss -Hltn | grep ':22 '`). If it's listening: `/usr/sbin/sshd -G | grep ^kexalgorithms` (on Linux this may need root).
- **Pass**: Remote Login (the SSH server) is off, or sshd offers a PQ algorithm. The client picks, so the server's order doesn't matter.
- **Fix**: remove a `KexAlgorithms` line in `/etc/ssh/sshd_config` (or `sshd_config.d/`) that leaves out PQ algorithms, or upgrade OpenSSH. System config: only on request.

### ssh.live
- **Detect**: `ssh -v -T -o BatchMode=yes -o PubkeyAuthentication=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no git@github.com 2>&1 | grep 'kex: algorithm:'` (key exchange happens before authentication; nothing logs in).
- **Pass**: a PQ algorithm. **Fix**: ssh.client.

## HTTPS & TLS

A client is PQ when its TLS library offers X25519MLKEM768: OpenSSL 3.5+, LibreSSL 4.3+, Go 1.24+, JDK 27+, or Apple's system TLS on macOS 26+.

### tls.system
- **Detect**: `sw_vers -productVersion`; or `nscurl --tls-diagnostics https://pq.cloudflareresearch.com` and look for `X25519MLKEM768`.
- **Pass**: macOS 26+. This covers Safari, Mail, and apps using URLSession/Network.framework. **Fix**: update macOS.
- **Linux**: the system TLS is the distro's OpenSSL. **Detect**: `openssl version`; a `Groups =` line in `/etc/ssl/openssl.cnf` (or `/etc/pki/tls/openssl.cnf`). **Pass**: OpenSSL 3.5+ and no `Groups` line without a PQ group. **Fix**: upgrade the distro (Debian 13, Ubuntu 25.10+ ship 3.5); remove or fix the `Groups` line (system config: only on request).

### tls.curl
- **Detect**: `<curl> -V | head -1`; `<curl> -s <probe>`.
- **Pass**: `kex=X25519MLKEM768`. `/usr/bin/curl` uses LibreSSL 3.3.6 and gets `X25519`.
- **Fix**: `brew install curl`. It's keg-only, so add `export PATH="$(brew --prefix curl)/bin:$PATH"` to the shell profile the user actually uses (`~/.zshrc` / `~/.zprofile`). Verify in a new shell: `which curl`, then the probe.
- **Undo**: remove the PATH line (and `brew uninstall curl`).
- **Linux**: a distro curl uses the system OpenSSL, so it passes when tls.system does. Otherwise check which curl comes first on PATH.

### tls.git
- **Detect**: `otool -L "$(git --exec-path)/git-remote-https" | grep libcurl` (or `strings`). `/usr/lib/libcurl.4.dylib` is Apple's LibreSSL build, which is classical.
- **Linux detect**: `ldd "$(git --exec-path)/git-remote-https" | grep -E 'libcurl|libgnutls|libcrypto'`. Debian and Ubuntu build git against `libcurl-gnutls`; their GnuTLS has no ML-KEM (`grep -c X25519-MLKEM768 <libgnutls.so.30>` is 0), so git over HTTPS is classical there. With OpenSSL, read the version from libcrypto (`strings <libcrypto.so.3> | grep '^OpenSSL [0-9]'`).
- **Pass**: git's libcurl uses OpenSSL 3.5+.
- **Fix** (after ssh.client passes): use SSH remotes. For one repo: `git remote set-url origin git@github.com:<owner>/<repo>.git`. For all GitHub HTTPS URLs: `git config --global url."git@github.com:".insteadOf https://github.com/`. Ask first: this changes auth to SSH keys, and credential helpers and CI tokens stop applying.
- **Undo**: `git config --global --unset url."git@github.com:".insteadOf`, or set the remote back.

### tls.python / tls.node / tls.ruby
- **Detect**: the library, with `python3 -c 'import ssl;print(ssl.OPENSSL_VERSION)'`, `node -p process.versions.openssl`, or `ruby -ropenssl -e 'puts OpenSSL::OPENSSL_LIBRARY_VERSION'`. Then the probe through that runtime's HTTP client.
- **Pass**: `kex=X25519MLKEM768`, or OpenSSL 3.5+ when offline.
- **Fix**: use a build linked to OpenSSL 3.5+ and put it first on PATH: Python from mise, uv, Homebrew or python.org (`/usr/bin/python3` uses LibreSSL 2.8.3); Node 22.20+/24+; Ruby rebuilt against Homebrew `openssl@3` (e.g. `mise install ruby` once `openssl@3` ≥ 3.5). Apple's `/usr/bin` copies can't be upgraded: when another build of the runtime passes, pqc marks the system copy `info` (make sure the good build comes first on PATH). Removing system copies isn't needed. On Linux, `/usr/bin` copies come from the distro and can be upgraded, so they stay `fail`.

### tls.go
- **Detect**: `go version`; `go env GODEBUG`.
- **Pass**: Go 1.24+ and no `tlsmlkem=0`. **Fix**: upgrade Go, run `go env -u GODEBUG` (or drop `tlsmlkem=0` from it and from `godebug` lines in go.mod), and rebuild the programs.

### tls.java
- **Detect**: `java -version`.
- **Pass**: JDK 27+ (JEP 527). **Fix**: install JDK 27+ and point `JAVA_HOME` at it.

## Browsers

### browsers.versions
- **Detect**: `PlistBuddy -c 'Print CFBundleShortVersionString' /Applications/<App>.app/Contents/Info.plist`. Firefox-based browsers: `Milestone=` in `Contents/Resources/platform.ini`.
- **Linux detect**: `<browser> --version` for `google-chrome`, `microsoft-edge`, `brave-browser`, `chromium`, `chromium-browser`, `firefox`, `librewolf`, `waterfox` on PATH.
- **Pass**: Chrome/Edge/Brave/Chromium 131+, Firefox (and Mullvad/Tor/LibreWolf/Zen builds) 132+, Safari 26+. **Fix**: update the browser.

### browsers.policy
- **Detect**: `defaults read com.google.Chrome PostQuantumKeyAgreementEnabled` (also `com.microsoft.Edge`, `com.brave.Browser`, and `/Library/Managed Preferences/<domain>`). Firefox profiles' `prefs.js`/`user.js`: `security.tls.enable_kyber` or `network.http.http3.enable_kyber` set to `false`.
- **Linux detect**: `"PostQuantumKeyAgreementEnabled": false` in a JSON file under `/etc/opt/chrome/policies/managed/` (also `/etc/opt/edge/…`, `/etc/brave/…`, `/etc/chromium/…`, `/etc/chromium-browser/…`). Firefox profiles are in `~/.mozilla/firefox/` (snap: `~/snap/firefox/common/.mozilla/firefox/`).
- **Pass**: nothing turns it off. Chromium 138+ ignores the policy.
- **Fix**: `defaults delete <domain> PostQuantumKeyAgreementEnabled`; reset the Firefox pref in about:config. A managed (MDM) policy belongs to the admin: report it.

## Encryption keys

### keys.gpg
- **Detect**: `gpg --version`; `gpg --list-secret-keys --with-colons --fixed-list-mode` (your own keys: other people's public keys are theirs to upgrade). Encryption-capable subkeys have `e` in field 12. A Kyber subkey has algorithm `8` (field 4) or a `ky768_…`/`ky1024_…` curve (field 17).
- **Pass**: every valid key that encrypts has a Kyber subkey.
- **Fix**: GnuPG 2.5+ (`brew install gnupg` gives 2.5; on Linux, the distro's package or a gnupg.org build). Then `gpg --edit-key <fpr>`, `addkey`, choose the ECC + Kyber option, `save`. Republish or re-send the public key so senders use the new subkey. Old messages stay readable; re-encrypt archives the user cares about.

### keys.age
- **Detect**: `age --version`. Identity files (`~/.config/sops/age/keys.txt`, `~/.config/age/*`): `AGE-SECRET-KEY-1…` is X25519 (classical); `AGE-SECRET-KEY-PQ-1…` is hybrid.
- **Pass**: age 1.3+ and PQ identities only.
- **Fix**: `age-keygen -pq -o <new file>`. Share its `age1pq1…` recipient, re-encrypt, and update `.sops.yaml` recipients. Keep the old identity until everything has been re-encrypted.

### keys.ssh
- Info only: SSH keys sign, so harvesting doesn't apply. Fail only DSA keys or RSA keys under 2048 bits: replace them with `ssh-keygen -t ed25519`.

## VPN

### vpn.tailscale
- Info: Tailscale's WireGuard has no PSK and no user setting (tailscale.com/kb/1460). The mitigation is a PQ layer inside the tunnel: SSH with ML-KEM, and HTTPS from PQ clients.

### vpn.mullvad
- **Detect**: `mullvad tunnel get | grep -i 'quantum resistance'`.
- **Pass**: `on` or `auto`. **Fix** (`pqc --fix mullvad.quantum`): `mullvad tunnel set quantum-resistant on`. **Undo**: `… off`.

### vpn.wireguard
- **Detect**: `sudo wg show all preshared-keys` (needs root; ask). A peer showing `(none)` lacks a PSK.
- **Fix**: `wg genpsk`, then add the same `PresharedKey =` line to the peer on both ends. This changes the server too, so it needs the user.
