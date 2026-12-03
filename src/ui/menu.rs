//! The menu-bar item and its menu (native NSMenu via tray-icon/muda).

use std::collections::HashMap;
use std::ptr::NonNull;
use std::sync::Arc;
use std::time::Duration;

use block2::RcBlock;

use futures::StreamExt;
use futures::channel::mpsc;
use gpui::{App, Global};
use objc2::AllocAnyThread;
use objc2_app_kit::{
    NSAppearanceCustomization, NSAppearanceNameAqua, NSAppearanceNameDarkAqua, NSApplication,
    NSColor, NSFont, NSFontAttributeName, NSForegroundColorAttributeName, NSMenu,
};
use objc2_foundation::{
    MainThreadMarker, NSArray, NSDistributedNotificationCenter, NSMutableAttributedString,
    NSNotification, NSOperationQueue, NSRange, ns_string,
};
use pqc::checks::{self, Group, Status};
use tray_icon::menu::accelerator::{Accelerator, Code, Modifiers};
use tray_icon::menu::{ContextMenu, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

use super::icons;
use super::{AppState, open_window, run_checks};

struct Tray(TrayIcon);

impl Global for Tray {}

const RUN: &str = "run";
const OPEN: &str = "open";
const QUIT: &str = "quit";
/// Not a menu item: sent when macOS switches between light and dark mode.
const APPEARANCE: &str = "appearance";

/// Creates the menu-bar item and starts handling its menu clicks.
pub fn install(cx: &mut App) {
    let (tx, mut rx) = mpsc::unbounded::<String>();
    let menu_tx = tx.clone();
    MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| {
        let _ = menu_tx.unbounded_send(e.id.0);
    })));
    observe_theme_changes(tx);
    let (menu, marks) = build(cx.global::<AppState>());
    color_marks(&menu, &marks);
    let tray = TrayIconBuilder::new()
        .with_tooltip("pqc")
        .with_icon(tray_icon(None, false))
        .with_menu(Box::new(menu))
        .build()
        .expect("create the menu-bar item");
    let _ = tray.set_icon(Some(tray_icon(None, menu_bar_is_dark(&tray))));
    cx.set_global(Tray(tray));

    cx.spawn(async move |cx| {
        while let Some(id) = rx.next().await {
            cx.update(|cx| match id.as_str() {
                APPEARANCE => refresh_after_theme_change(cx),
                RUN => run_checks(cx),
                QUIT => cx.quit(),
                _ => open_window(cx),
            })
            .ok();
        }
    })
    .detach();
}

/// Switches the menu-bar icon as soon as light/dark mode changes. The minute timer in `main.rs`
/// stays as the backup for menu-bar changes this doesn't announce (e.g. a new wallpaper).
fn observe_theme_changes(tx: mpsc::UnboundedSender<String>) {
    let block = RcBlock::new(move |_: NonNull<NSNotification>| {
        let _ = tx.unbounded_send(APPEARANCE.into());
    });
    let center = NSDistributedNotificationCenter::defaultCenter();
    // SAFETY: the block only sends on a channel; observing for the app's lifetime, so the
    // returned token is deliberately leaked.
    let token = unsafe {
        center.addObserverForName_object_queue_usingBlock(
            Some(ns_string!("AppleInterfaceThemeChangedNotification")),
            None,
            Some(&NSOperationQueue::mainQueue()),
            &block,
        )
    };
    std::mem::forget(token);
}

/// The menu bar may adopt the new appearance a moment after the notification, so refresh now
/// and once more shortly after.
fn refresh_after_theme_change(cx: &mut App) {
    refresh(cx);
    cx.spawn(async move |cx| {
        cx.background_executor().timer(Duration::from_secs(1)).await;
        cx.update(refresh).ok();
    })
    .detach();
}

fn tray_icon(worst: Option<Status>, dark: bool) -> Icon {
    let (rgba, w, h) = icons::menubar(worst, dark);
    Icon::from_rgba(rgba, w, h).expect("valid icon")
}

/// Whether the menu bar itself is dark. This follows the status item's own appearance, not the
/// app's: a tinted menu bar over a light wallpaper is light even in dark mode.
fn menu_bar_is_dark(tray: &TrayIcon) -> bool {
    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    let appearance = match tray.ns_status_item().and_then(|item| item.button(mtm)) {
        Some(button) => button.effectiveAppearance(),
        None => NSApplication::sharedApplication(mtm).effectiveAppearance(),
    };
    let names = unsafe { NSArray::from_slice(&[NSAppearanceNameAqua, NSAppearanceNameDarkAqua]) };
    appearance
        .bestMatchFromAppearancesWithNames(&names)
        .is_some_and(|name| unsafe { &*name == NSAppearanceNameDarkAqua })
}

/// The mark that starts a finding's row.
pub fn mark(status: Status) -> &'static str {
    match status {
        Status::Pass => "✓",
        Status::Fail => "✕",
        Status::Unknown => "–",
        Status::Info => "•",
    }
}

/// Rows whose leading mark gets coloured: displayed title → status.
type Marks = HashMap<String, Status>;

/// Rebuilds the menu and the menu-bar icon from the current state.
pub fn refresh(cx: &mut App) {
    let state = cx.global::<AppState>();
    let worst = checks::worst(state.visible());
    let (menu, marks) = build(state);
    color_marks(&menu, &marks);
    let tray = &cx.global::<Tray>().0;
    tray.set_menu(Some(Box::new(menu)));
    // Also picks up a menu-bar appearance change, since this runs every minute.
    let _ = tray.set_icon(Some(tray_icon(worst, menu_bar_is_dark(tray))));
}

/// macOS 27 draws no images in menu-bar menus, so each row starts with a text mark that is
/// coloured here through the native NSMenu muda built.
fn color_marks(menu: &Menu, marks: &Marks) {
    // SAFETY: muda returns its live NSMenu, owned by `menu`; we're on the main thread.
    let ns = unsafe { &*(menu.ns_menu() as *const NSMenu) };
    style_menu(ns, marks);
}

fn style_menu(menu: &NSMenu, marks: &Marks) {
    for i in 0..menu.numberOfItems() {
        let Some(item) = menu.itemAtIndex(i) else {
            continue;
        };
        let title = item.title().to_string();
        if let Some(status) = marks.get(&title) {
            let [r, g, b] = icons::color(*status);
            let first = title.chars().next().map_or(0, char::len_utf16);
            unsafe {
                let text = NSMutableAttributedString::initWithString(
                    NSMutableAttributedString::alloc(),
                    &item.title(),
                );
                let all = NSRange::new(0, title.encode_utf16().count());
                text.addAttribute_value_range(
                    NSFontAttributeName,
                    &NSFont::menuFontOfSize(0.0),
                    all,
                );
                let color = NSColor::colorWithSRGBRed_green_blue_alpha(
                    r as f64 / 255.0,
                    g as f64 / 255.0,
                    b as f64 / 255.0,
                    1.0,
                );
                text.addAttribute_value_range(
                    NSForegroundColorAttributeName,
                    &color,
                    NSRange::new(0, first),
                );
                item.setAttributedTitle(Some(&text));
            }
        }
        if let Some(sub) = item.submenu() {
            style_menu(&sub, marks);
        }
    }
}

fn build(state: &AppState) -> (Menu, Marks) {
    let menu = Menu::new();
    let mut marks = Marks::new();
    for group in Group::ALL {
        let findings: Vec<_> = state
            .visible()
            .filter(|f| checks::def(f.check).is_some_and(|d| d.group == group))
            .collect();
        if findings.is_empty() {
            continue;
        }
        // Like Pareto: the group row carries its worst finding's mark.
        let worst = checks::worst(findings.iter().copied()).unwrap_or(Status::Pass);
        let title = format!("{} {}", mark(worst), group.name());
        marks.insert(title.clone(), worst);
        // muda reads `&` as a mnemonic marker; `&&` shows a literal one.
        let sub = Submenu::new(title.replace('&', "&&"), true);
        for f in findings {
            let row = format!("{} {}", mark(f.status), f.title);
            marks.insert(row.clone(), f.status);
            let _ = sub.append(&MenuItem::with_id(OPEN, row.replace('&', "&&"), true, None));
        }
        let _ = menu.append(&sub);
    }
    let status = if state.running {
        "Checking…".to_string()
    } else {
        state.last_check_text()
    };
    let items: [&dyn tray_icon::menu::IsMenuItem; 6] = [
        &MenuItem::new(status, false, None),
        &PredefinedMenuItem::separator(),
        &MenuItem::with_id(
            RUN,
            "Run Checks",
            !state.running,
            Some(Accelerator::new(Modifiers::META, Code::KeyR)),
        ),
        &MenuItem::with_id(
            OPEN,
            "Open pqc…",
            true,
            Some(Accelerator::new(Modifiers::META, Code::Comma)),
        ),
        &PredefinedMenuItem::separator(),
        &MenuItem::with_id(
            QUIT,
            "Quit pqc",
            true,
            Some(Accelerator::new(Modifiers::META, Code::KeyQ)),
        ),
    ];
    let _ = menu.append_items(&items);
    (menu, marks)
}
