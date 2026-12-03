//! VPNs: plain WireGuard has no post-quantum key exchange; a pre-shared key (PSK) mixed into
//! the handshake is the mitigation.

use std::path::Path;

use super::tools::find;
use super::{Ctx, Finding, Status};
use crate::fix::MULLVAD_QUANTUM;
use crate::system::Cmd;

fn installed(ctx: &Ctx, app: &str, bin: &str) -> Option<String> {
    find(ctx, bin)
        .into_iter()
        .next()
        .map(|p| p.to_string_lossy().into_owned())
        .or_else(|| {
            let p = format!("/Applications/{app}.app");
            ctx.sys.is_dir(Path::new(&p)).then_some(p)
        })
}

pub fn tailscale(ctx: &Ctx) -> Vec<Finding> {
    let f = match installed(ctx, "Tailscale", "tailscale") {
        None => Finding::new("vpn.tailscale", Status::Info, "No Tailscale found"),
        Some(_) => Finding::new("vpn.tailscale", Status::Info, "Tailscale's tunnel isn't post-quantum")
            .detail("Tailscale's WireGuard uses no PSK and you can't add one (tailscale.com/kb/1460). Traffic inside it is safe when it has its own post-quantum layer: SSH with ML-KEM, HTTPS with X25519MLKEM768."),
    };
    vec![f]
}

/// "Quantum resistance:" from `mullvad tunnel get`.
pub fn mullvad_quantum(text: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("Quantum resistance")
            .then(|| v.trim().to_ascii_lowercase())
    })
}

pub fn mullvad(ctx: &Ctx) -> Vec<Finding> {
    let Some(cli) = find(ctx, "mullvad").into_iter().next() else {
        let f = if ctx.sys.is_dir(Path::new("/Applications/Mullvad VPN.app")) {
            Finding::new(
                "vpn.mullvad",
                Status::Unknown,
                "Mullvad VPN: its CLI isn't on PATH",
            )
            .detail(
                "Check Settings → VPN settings → WireGuard settings → Quantum-resistant tunnel.",
            )
        } else {
            Finding::new("vpn.mullvad", Status::Info, "No Mullvad VPN found")
        };
        return vec![f];
    };
    let out = ctx
        .sys
        .run(&Cmd::new(cli.to_string_lossy(), &["tunnel", "get"]));
    let f = match out.ok().and_then(|o| mullvad_quantum(&o.stdout)) {
        Some(v) if v == "off" => Finding::new(
            "vpn.mullvad",
            Status::Fail,
            "Mullvad's quantum-resistant tunnel is off",
        )
        .detail("Fix runs: mullvad tunnel set quantum-resistant on")
        .fix(MULLVAD_QUANTUM),
        Some(v) => Finding::new(
            "vpn.mullvad",
            Status::Pass,
            format!("Mullvad's quantum-resistant tunnel is {v}"),
        ),
        None => Finding::new(
            "vpn.mullvad",
            Status::Unknown,
            "Couldn't read Mullvad's tunnel settings",
        ),
    };
    vec![f]
}

pub fn wireguard(ctx: &Ctx) -> Vec<Finding> {
    let wg = find(ctx, "wg").into_iter().next();
    let app = ctx.sys.is_dir(Path::new("/Applications/WireGuard.app"));
    let Some(wg) = wg else {
        let f = if app {
            Finding::new("vpn.wireguard", Status::Info, "WireGuard: give each peer a PresharedKey")
                .detail("WireGuard has no post-quantum key exchange; a random PSK per peer (wg genpsk) protects recorded traffic. pqc can't read the app's tunnels.")
        } else {
            Finding::new("vpn.wireguard", Status::Info, "No WireGuard found")
        };
        return vec![f];
    };
    let out = ctx.sys.run(&Cmd::new(
        wg.to_string_lossy(),
        &["show", "all", "preshared-keys"],
    ));
    let f = match out {
        Ok(o) if o.success && o.stdout.trim().is_empty() => {
            Finding::new("vpn.wireguard", Status::Pass, "No WireGuard tunnels are up")
        }
        Ok(o) if o.success => {
            let bare = o.stdout.lines().filter(|l| l.trim_end().ends_with("(none)")).count();
            if bare == 0 {
                Finding::new("vpn.wireguard", Status::Pass, "Every WireGuard peer has a PresharedKey")
            } else {
                Finding::new("vpn.wireguard", Status::Fail, format!("{bare} WireGuard peer(s) without a PresharedKey"))
                    .detail("Add PresharedKey = $(wg genpsk) to both ends of each peer.")
            }
        }
        _ => Finding::new("vpn.wireguard", Status::Unknown, "Couldn't read WireGuard peers")
            .detail("wg show needs root: sudo wg show all preshared-keys. Peers showing (none) need a PresharedKey."),
    };
    vec![f]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::test_support::{ctx, statuses};
    use crate::system::fake::{FakeSystem, fail, ok};

    #[test]
    fn reads_mullvad_quantum_setting() {
        let text = "WireGuard options\n    MTU:                    unset\n    Quantum resistance:     on\n";
        assert_eq!(mullvad_quantum(text).as_deref(), Some("on"));
        let sys = FakeSystem::new().file("/opt/homebrew/bin/mullvad", "").on(
            "/opt/homebrew/bin/mullvad tunnel get",
            ok("    Quantum resistance:     off\n"),
        );
        let f = mullvad(&ctx(&sys));
        assert_eq!(statuses(&f), vec![Status::Fail]);
        assert_eq!(f[0].fix, Some(MULLVAD_QUANTUM));
    }

    #[test]
    fn wireguard_peers_without_psk_fail() {
        let sys = FakeSystem::new().file("/opt/homebrew/bin/wg", "").on(
            "/opt/homebrew/bin/wg show",
            ok("utun4\tPEER1=\t(none)\nutun4\tPEER2=\tabc=\n"),
        );
        assert_eq!(
            wireguard(&ctx(&sys))[0].title,
            "1 WireGuard peer(s) without a PresharedKey"
        );
        let sys = FakeSystem::new()
            .file("/opt/homebrew/bin/wg", "")
            .on("/opt/homebrew/bin/wg show", fail("Operation not permitted"));
        assert_eq!(statuses(&wireguard(&ctx(&sys))), vec![Status::Unknown]);
    }

    #[test]
    fn tailscale_is_info() {
        let sys = FakeSystem::new().dir("/Applications/Tailscale.app");
        assert_eq!(
            tailscale(&ctx(&sys))[0].title,
            "Tailscale's tunnel isn't post-quantum"
        );
    }
}
