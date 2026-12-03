//! App state and the actions the menu and window share.

pub mod icons;
pub mod menu;
pub mod window;

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use gpui::{
    App, AppContext, Bounds, Global, PromptLevel, TitlebarOptions, Window, WindowBounds,
    WindowHandle, WindowOptions, px, size,
};
use pqc::checks::{self, Finding};
use pqc::settings::Settings;
use pqc::system::{HostSystem, System};

/// How often checks re-run on their own.
pub const RUN_EVERY: Duration = Duration::from_secs(15 * 60);

pub struct AppState {
    pub settings: Settings,
    pub settings_path: PathBuf,
    pub findings: Vec<Finding>,
    pub last_run: Option<SystemTime>,
    pub running: bool,
    /// The last fix's outcome: (succeeded, message).
    pub message: Option<(bool, String)>,
    pub window: Option<WindowHandle<window::ChecksWindow>>,
}

impl Global for AppState {}

impl AppState {
    pub fn load() -> Self {
        let settings_path = Settings::path(&HostSystem::new().home(), pqc::system::Os::Mac);
        AppState {
            settings: Settings::load(&settings_path),
            settings_path,
            findings: Vec::new(),
            last_run: None,
            running: false,
            message: None,
            window: None,
        }
    }

    /// Findings of checks that are still enabled.
    pub fn visible(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|f| self.settings.is_enabled(f.check))
    }

    pub fn last_check_text(&self) -> String {
        if self.running {
            return "Checking…".into();
        }
        match self.last_run {
            None => "Not checked yet".into(),
            Some(t) => format!("Last check {}", ago(t.elapsed().unwrap_or_default())),
        }
    }
}

pub fn ago(d: Duration) -> String {
    let m = d.as_secs() / 60;
    match m {
        0 => "just now".into(),
        1 => "1 minute ago".into(),
        2..=59 => format!("{m} minutes ago"),
        60..=119 => "1 hour ago".into(),
        _ => format!("{} hours ago", m / 60),
    }
}

/// Runs every enabled check on a background thread, then updates the menu and window.
pub fn run_checks(cx: &mut App) {
    let state = cx.global_mut::<AppState>();
    if state.running {
        return;
    }
    state.running = true;
    let disabled = state.settings.disabled.clone();
    menu::refresh(cx);
    cx.spawn(async move |cx| {
        let findings = cx
            .background_executor()
            .spawn(async move { checks::run_all(&HostSystem::new(), &disabled) })
            .await;
        cx.update(|cx| {
            let state = cx.global_mut::<AppState>();
            state.findings = findings;
            state.last_run = Some(SystemTime::now());
            state.running = false;
            menu::refresh(cx);
        })
        .ok();
    })
    .detach();
}

pub fn toggle_check(id: &str, cx: &mut App) {
    let state = cx.global_mut::<AppState>();
    state.settings.toggle(id);
    if let Err(e) = state.settings.save(&state.settings_path) {
        eprintln!("pqc: couldn't save settings: {e}");
    }
    let now_enabled = state.settings.is_enabled(id);
    menu::refresh(cx);
    if now_enabled {
        run_checks(cx);
    }
}

/// Asks first, then applies one of pqc's fixes and re-runs the checks.
pub fn confirm_fix(id: &'static str, window: &mut Window, cx: &mut App) {
    let Some(def) = pqc::fix::def(id) else {
        return;
    };
    let detail = format!("{}.\n\nUndo later with: pqc --revert {id}", def.summary);
    let answer = window.prompt(
        PromptLevel::Warning,
        "Apply this fix?",
        Some(&detail),
        &["Apply Fix", "Cancel"],
        cx,
    );
    cx.spawn(async move |cx| {
        if answer.await == Ok(0) {
            cx.update(|cx| apply_fix(id, cx)).ok();
        }
    })
    .detach();
}

fn apply_fix(id: &'static str, cx: &mut App) {
    cx.spawn(async move |cx| {
        let result = cx
            .background_executor()
            .spawn(async move { pqc::fix::apply(&HostSystem::new(), id) })
            .await;
        cx.update(|cx| {
            cx.global_mut::<AppState>().message = Some(match result {
                Ok(m) => (true, m),
                Err(e) => (false, format!("Fix failed: {e}")),
            });
            run_checks(cx);
        })
        .ok();
    })
    .detach();
}

pub fn open_window(cx: &mut App) {
    if let Some(handle) = cx.global::<AppState>().window
        && handle
            .update(cx, |_, window, _| window.activate_window())
            .is_ok()
    {
        cx.activate(true);
        return;
    }
    let bounds = Bounds::centered(None, size(px(640.), px(720.)), cx);
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("pqc".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            |_, cx| cx.new(window::ChecksWindow::new),
        )
        .expect("open the pqc window");
    cx.global_mut::<AppState>().window = Some(handle);
    cx.activate(true);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ago_reads_naturally() {
        let m = |n: u64| Duration::from_secs(n * 60);
        assert_eq!(ago(Duration::from_secs(30)), "just now");
        assert_eq!(ago(m(1)), "1 minute ago");
        assert_eq!(ago(m(12)), "12 minutes ago");
        assert_eq!(ago(m(61)), "1 hour ago");
        assert_eq!(ago(m(185)), "3 hours ago");
    }
}
