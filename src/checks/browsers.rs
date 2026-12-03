//! Browsers: Chrome 131+, Firefox 132+ and Safari 26+ offer X25519MLKEM768 by default.

use std::path::Path;

use super::tools::{app_version, version_after};
use super::{Ctx, Finding, Status};
use crate::system::Cmd;

/// Chromium browsers whose version's first number is Chromium's major version.
const CHROMIUM: &[(&str, &str)] = &[
    ("Google Chrome", "com.google.Chrome"),
    ("Microsoft Edge", "com.microsoft.Edge"),
    ("Brave Browser", "com.brave.Browser"),
    ("Chromium", "org.chromium.Chromium"),
];
const CHROMIUM_MIN: u32 = 131;
/// From Chrome 138 the PostQuantumKeyAgreementEnabled policy no longer exists.
const CHROMIUM_POLICY_GONE: u32 = 138;

/// Gecko browsers; `platform.ini`'s Milestone is the Firefox version they're built on.
const GECKO: &[&str] = &[
    "Firefox",
    "Firefox Developer Edition",
    "Firefox Nightly",
    "Mullvad Browser",
    "Tor Browser",
    "LibreWolf",
    "Zen",
    "Waterfox",
];
const GECKO_MIN: u32 = 132;

fn app(name: &str) -> String {
    format!("/Applications/{name}.app")
}

fn major(v: &str) -> Option<u32> {
    v.split('.').next()?.trim().parse().ok()
}

fn gecko_milestone(ctx: &Ctx, name: &str) -> Option<u32> {
    let ini = ctx
        .sys
        .read_to_string(&Path::new(&app(name)).join("Contents/Resources/platform.ini"))
        .ok()?;
    version_after(&ini, "Milestone=")?.first().copied()
}

fn verdict(name: &str, version: &str, ok: bool, need: &str) -> Finding {
    if ok {
        Finding::new(
            "browsers.versions",
            Status::Pass,
            format!("{name} {version}"),
        )
    } else {
        Finding::new(
            "browsers.versions",
            Status::Fail,
            format!("{name} {version} is too old"),
        )
        .detail(format!(
            "Post-quantum TLS needs {need} or later. Update it."
        ))
    }
}

pub fn versions(ctx: &Ctx) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(v) = app_version(ctx.sys, Path::new("/Applications/Safari.app")) {
        out.push(verdict(
            "Safari",
            &v,
            major(&v).is_some_and(|m| m >= 26),
            "Safari 26 (macOS 26)",
        ));
    }
    for (name, _) in CHROMIUM {
        if let Some(v) = app_version(ctx.sys, Path::new(&app(name))) {
            let ok = major(&v).is_some_and(|m| m >= CHROMIUM_MIN);
            out.push(verdict(name, &v, ok, &format!("Chromium {CHROMIUM_MIN}")));
        }
    }
    for name in GECKO {
        if !ctx.sys.is_dir(Path::new(&app(name))) {
            continue;
        }
        let shown = app_version(ctx.sys, Path::new(&app(name))).unwrap_or_default();
        match gecko_milestone(ctx, name) {
            Some(m) => out.push(
                verdict(
                    name,
                    &shown,
                    m >= GECKO_MIN,
                    &format!("Firefox {GECKO_MIN}"),
                )
                .detail(format!("Built on Firefox {m}.")),
            ),
            None => out.push(Finding::new(
                "browsers.versions",
                Status::Unknown,
                format!("{name}: couldn't read its Firefox version"),
            )),
        }
    }
    if out.is_empty() {
        out.push(Finding::new(
            "browsers.versions",
            Status::Info,
            "No browsers found in /Applications",
        ));
    }
    out
}

/// A Chrome-family policy value, from managed or user preferences.
fn chrome_policy(ctx: &Ctx, domain: &str) -> Option<String> {
    let managed = format!("/Library/Managed Preferences/{domain}");
    [managed.as_str(), domain].iter().find_map(|d| {
        let out = ctx
            .sys
            .run(&Cmd::new(
                "/usr/bin/defaults",
                &["read", d, "PostQuantumKeyAgreementEnabled"],
            ))
            .ok()?;
        out.success.then(|| out.stdout.trim().to_string())
    })
}

/// Firefox prefs that turn ML-KEM off.
const FIREFOX_OFF: &[&str] = &[
    "security.tls.enable_kyber",
    "network.http.http3.enable_kyber",
];

fn firefox_turned_off(prefs: &str) -> Vec<&'static str> {
    FIREFOX_OFF
        .iter()
        .copied()
        .filter(|p| {
            prefs.lines().any(|l| {
                let l = l.replace(' ', "");
                l.contains(&format!("\"{p}\",false"))
            })
        })
        .collect()
}

pub fn policy(ctx: &Ctx) -> Vec<Finding> {
    let mut out = Vec::new();
    for (name, domain) in CHROMIUM {
        let Some(v) = app_version(ctx.sys, Path::new(&app(name))) else {
            continue;
        };
        if major(&v).is_some_and(|m| m >= CHROMIUM_POLICY_GONE) {
            continue;
        }
        if chrome_policy(ctx, domain).is_some_and(|p| p == "0" || p == "false") {
            out.push(
                Finding::new("browsers.policy", Status::Fail, format!("{name}: a policy turns post-quantum TLS off"))
                    .detail(format!("PostQuantumKeyAgreementEnabled is false in {domain}. Remove it (or update to {CHROMIUM_POLICY_GONE}+, which ignores it).")),
            );
        }
    }
    let profiles = ctx
        .home()
        .join("Library/Application Support/Firefox/Profiles");
    for profile in ctx.sys.list_dir(&profiles).unwrap_or_default() {
        for file in ["prefs.js", "user.js"] {
            let Ok(text) = ctx.sys.read_to_string(&profile.join(file)) else {
                continue;
            };
            for pref in firefox_turned_off(&text) {
                let p = profile.file_name().and_then(|n| n.to_str()).unwrap_or("?");
                out.push(
                    Finding::new(
                        "browsers.policy",
                        Status::Fail,
                        format!("Firefox profile {p}: {pref} is off"),
                    )
                    .detail(format!(
                        "Set {pref} back to true in about:config (or remove it from {file})."
                    )),
                );
            }
        }
    }
    if out.is_empty() {
        out.push(Finding::new(
            "browsers.policy",
            Status::Pass,
            "No browser setting turns it off",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::test_support::{ctx, statuses};
    use crate::system::fake::{FakeSystem, ok};

    fn plist(sys: FakeSystem, name: &str, v: &str) -> FakeSystem {
        let p = format!("/Applications/{name}.app/Contents/Info.plist");
        sys.file(&p, "").on(
            &format!("/usr/libexec/PlistBuddy -c Print CFBundleShortVersionString {p}"),
            ok(&format!("{v}\n")),
        )
    }

    #[test]
    fn judges_versions() {
        let sys = plist(FakeSystem::new(), "Safari", "27.2");
        let sys = plist(sys, "Google Chrome", "130.0.6723.91");
        let sys = plist(sys, "Brave Browser", "158.1.100.59");
        let sys = plist(sys, "Mullvad Browser", "16.0.3").file(
            "/Applications/Mullvad Browser.app/Contents/Resources/platform.ini",
            "[Build]\nMilestone=153.8.0\n",
        );
        let f = versions(&ctx(&sys));
        assert_eq!(
            statuses(&f),
            vec![Status::Pass, Status::Fail, Status::Pass, Status::Pass]
        );
        assert_eq!(f[1].title, "Google Chrome 130.0.6723.91 is too old");
    }

    #[test]
    fn spots_firefox_prefs() {
        let prefs = "user_pref(\"security.tls.enable_kyber\", false);\nuser_pref(\"x\", 1);";
        assert_eq!(firefox_turned_off(prefs), vec!["security.tls.enable_kyber"]);
        assert!(firefox_turned_off("user_pref(\"security.tls.enable_kyber\", true);").is_empty());
    }

    #[test]
    fn chrome_policy_off_fails_only_before_138() {
        let sys = plist(FakeSystem::new(), "Google Chrome", "135.0.1").on(
            "/usr/bin/defaults read com.google.Chrome PostQuantumKeyAgreementEnabled",
            ok("0\n"),
        );
        assert_eq!(statuses(&policy(&ctx(&sys))), vec![Status::Fail]);
        let sys = plist(FakeSystem::new(), "Google Chrome", "158.0.1").on(
            "/usr/bin/defaults read com.google.Chrome PostQuantumKeyAgreementEnabled",
            ok("0\n"),
        );
        assert_eq!(statuses(&policy(&ctx(&sys))), vec![Status::Pass]);
    }
}
