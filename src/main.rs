//! pqc: a menu-bar app that checks this Mac uses post-quantum key exchange.
//!
//! Also a CLI (used by the pqc skill):
//!   pqc --open             start with the window open
//!   pqc --print            run the checks, print them; exit 1 if any failed
//!   pqc --json             the same as JSON
//!   pqc --fix <id>         apply one of pqc's fixes (ids are in the findings' `fix` field)
//!   pqc --revert <id>      undo it

mod ui;

use gpui::{App, Application};
use pqc::checks::{self, Group, Status};
use pqc::settings::Settings;
use pqc::system::{MacSystem, System};

const USAGE: &str = "usage: pqc [--print | --json | --open | --fix <id> | --revert <id> | --list-checks | --list-fixes]";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.is_empty() && args[0] != "--open" {
        // CLI: exit quietly when the reader goes away (`pqc --json | head`), like other tools.
        // Rust ignores SIGPIPE by default, which turns that into a panic.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] => run_app(false),
        ["--open"] => run_app(true),
        ["--print"] => std::process::exit(print_once(false)),
        ["--json"] => std::process::exit(print_once(true)),
        ["--fix", id] => std::process::exit(report(pqc::fix::apply(&MacSystem::new(), id))),
        ["--revert", id] => std::process::exit(report(pqc::fix::revert(&MacSystem::new(), id))),
        ["--list-checks"] => {
            for c in checks::ALL {
                println!("{}\t{}", c.id, c.name);
            }
        }
        ["--list-fixes"] => {
            for f in pqc::fix::ALL {
                println!("{}\t{}", f.id, f.summary);
            }
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}

fn run_app(open: bool) {
    Application::new().run(move |cx: &mut App| {
        cx.set_global(ui::AppState::load());
        ui::menu::install(cx);
        ui::run_checks(cx);
        if open {
            ui::open_window(cx);
        }
        cx.spawn(async move |cx| {
            let mut elapsed = std::time::Duration::ZERO;
            loop {
                let minute = std::time::Duration::from_secs(60);
                cx.background_executor().timer(minute).await;
                elapsed += minute;
                cx.update(|cx| {
                    if elapsed >= ui::RUN_EVERY {
                        elapsed = std::time::Duration::ZERO;
                        ui::run_checks(cx);
                    } else {
                        // Keeps "Last check N minutes ago" current.
                        ui::menu::refresh(cx);
                    }
                })
                .ok();
            }
        })
        .detach();
    });
}

fn report(result: Result<String, String>) -> i32 {
    match result {
        Ok(msg) => {
            println!("{msg}");
            0
        }
        Err(e) => {
            eprintln!("pqc: {e}");
            1
        }
    }
}

/// Runs every enabled check and prints it; exits 1 if any failed.
fn print_once(json: bool) -> i32 {
    let sys = MacSystem::new();
    let settings = Settings::load(&Settings::path(&sys.home()));
    let findings = checks::run_all(&sys, &settings.disabled);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&findings).expect("findings serialize")
        );
    } else {
        for group in Group::ALL {
            let in_group: Vec<_> = findings
                .iter()
                .filter(|f| checks::def(f.check).is_some_and(|d| d.group == group))
                .collect();
            if in_group.is_empty() {
                continue;
            }
            println!("{}", group.name());
            for f in in_group {
                let mark = match f.status {
                    Status::Pass => "✓",
                    Status::Fail => "✗",
                    Status::Unknown => "?",
                    Status::Info => "•",
                };
                println!("  {mark} {}", f.title);
                if let Some(d) = &f.detail {
                    println!("      {d}");
                }
                if let Some(fix) = f.fix {
                    println!("      fix: pqc --fix {fix}");
                }
            }
        }
    }
    i32::from(checks::worst(&findings) == Some(Status::Fail))
}
