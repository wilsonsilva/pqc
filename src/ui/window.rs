//! The gpui window: every check with its on/off checkbox, what it found, and Fix buttons.

use gpui::{
    App, Context, FontWeight, Hsla, IntoElement, Render, SharedString, Window, WindowAppearance,
    div, prelude::*, px, rgb,
};
use pqc::checks::{self, Finding, Group, Status};

use super::icons::color;
use super::menu::mark;
use super::{AppState, confirm_fix, run_checks, toggle_check};

pub struct ChecksWindow;

impl ChecksWindow {
    pub fn new(cx: &mut Context<Self>) -> Self {
        cx.observe_global::<AppState>(|_, cx| cx.notify()).detach();
        ChecksWindow
    }
}

struct Palette {
    bg: Hsla,
    card: Hsla,
    text: Hsla,
    muted: Hsla,
    border: Hsla,
    accent: Hsla,
}

impl Palette {
    fn for_appearance(a: WindowAppearance) -> Self {
        match a {
            WindowAppearance::Dark | WindowAppearance::VibrantDark => Palette {
                bg: rgb(0x1e1e1e).into(),
                card: rgb(0x2a2a2a).into(),
                text: rgb(0xf2f2f2).into(),
                muted: rgb(0x9a9a9f).into(),
                border: rgb(0x3a3a3c).into(),
                accent: rgb(0x0a84ff).into(),
            },
            _ => Palette {
                bg: rgb(0xf5f5f7).into(),
                card: rgb(0xffffff).into(),
                text: rgb(0x1d1d1f).into(),
                muted: rgb(0x6e6e73).into(),
                border: rgb(0xd9d9de).into(),
                accent: rgb(0x007aff).into(),
            },
        }
    }
}

fn status_color(s: Status) -> Hsla {
    let [r, g, b] = color(s);
    rgb(((r as u32) << 16) | ((g as u32) << 8) | b as u32).into()
}

fn button(
    id: impl Into<SharedString>,
    label: &'static str,
    p: &Palette,
) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id.into())
        .px_3()
        .py_1()
        .rounded(px(6.))
        .bg(p.accent)
        .text_color(gpui::white())
        .text_sm()
        .cursor_pointer()
        .child(label)
}

fn finding_row(f: &Finding, i: usize, p: &Palette) -> impl IntoElement {
    let fix = f.fix.filter(|_| f.status == Status::Fail);
    div()
        .flex()
        .items_start()
        .gap_2()
        .pl(px(26.))
        .child(
            div()
                .w(px(14.))
                .flex_none()
                .text_color(status_color(f.status))
                .font_weight(FontWeight::BOLD)
                .child(mark(f.status)),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .child(div().text_color(p.text).child(f.title.clone()))
                .when_some(f.detail.clone(), |d, detail| {
                    d.child(div().text_xs().text_color(p.muted).child(detail))
                }),
        )
        .when_some(fix, |d, id| {
            d.child(
                button(format!("fix-{i}"), "Fix…", p)
                    .text_xs()
                    .py(px(2.))
                    .flex_none()
                    .on_click(move |_, window, cx: &mut App| confirm_fix(id, window, cx)),
            )
        })
}

fn checkbox(id: &'static str, on: bool, p: &Palette) -> impl IntoElement {
    div()
        .id(SharedString::from(format!("toggle-{id}")))
        .size(px(16.))
        .flex_none()
        .rounded(px(4.))
        .border_1()
        .border_color(if on { p.accent } else { p.border })
        .bg(if on { p.accent } else { p.card })
        .flex()
        .items_center()
        .justify_center()
        .text_xs()
        .text_color(gpui::white())
        .when(on, |d| d.child("✓"))
        .cursor_pointer()
        .on_click(move |_, _, cx: &mut App| toggle_check(id, cx))
}

fn headline(state: &AppState) -> &'static str {
    match checks::worst(state.visible()) {
        _ if state.findings.is_empty() => "Checking post-quantum readiness",
        Some(Status::Fail) => "Some connections aren't post-quantum",
        Some(Status::Unknown) => "Mostly post-quantum; some checks couldn't tell",
        _ => "This Mac uses post-quantum key exchange",
    }
}

impl Render for ChecksWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::for_appearance(window.appearance());
        let state = cx.global::<AppState>();

        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .px_5()
            .py_3()
            .border_b_1()
            .border_color(p.border)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.text)
                            .child(headline(state)),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(p.muted)
                            .child(state.last_check_text()),
                    ),
            )
            .child(
                button("run", "Run Checks", &p)
                    .when(state.running, |d| d.opacity(0.5))
                    .on_click(|_, _, cx: &mut App| run_checks(cx)),
            );

        let banner = state.message.clone().map(|(ok, msg)| {
            let s = if ok { Status::Pass } else { Status::Fail };
            div()
                .mx_5()
                .mt_3()
                .p_2()
                .rounded(px(6.))
                .border_1()
                .border_color(status_color(s))
                .flex()
                .gap_2()
                .text_sm()
                .child(
                    div()
                        .text_color(status_color(s))
                        .font_weight(FontWeight::BOLD)
                        .child(mark(s)),
                )
                .child(div().flex_1().text_color(p.text).child(msg))
        });

        let mut body = div()
            .id("checks")
            .flex()
            .flex_col()
            .gap_4()
            .p_5()
            .flex_1()
            .overflow_y_scroll();

        let mut row = 0;
        for group in Group::ALL {
            let defs: Vec<_> = checks::ALL.iter().filter(|d| d.group == group).collect();
            let group_findings: Vec<&Finding> = state
                .visible()
                .filter(|f| defs.iter().any(|d| d.id == f.check))
                .collect();
            let worst = checks::worst(group_findings.iter().copied());

            let mut card = div()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded(px(8.))
                .bg(p.card)
                .border_1()
                .border_color(p.border)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .size(px(10.))
                                .rounded_full()
                                .bg(worst.map(status_color).unwrap_or(p.border)),
                        )
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(p.text)
                                .child(group.name()),
                        ),
                );

            for def in defs {
                let on = state.settings.is_enabled(def.id);
                card = card.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(checkbox(def.id, on, &p))
                        .child(
                            div()
                                .text_sm()
                                .text_color(if on { p.text } else { p.muted })
                                .child(def.name),
                        )
                        .when(def.network, |d| {
                            d.child(
                                div()
                                    .text_xs()
                                    .text_color(p.muted)
                                    .child("· connects to a server"),
                            )
                        }),
                );
                if on {
                    for f in state.findings.iter().filter(|f| f.check == def.id) {
                        card = card.child(div().text_sm().child(finding_row(f, row, &p)));
                        row += 1;
                    }
                }
            }
            body = body.child(card);
        }

        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(p.bg)
            .child(header)
            .children(banner)
            .child(body)
    }
}
