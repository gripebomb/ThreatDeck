//! Alternate Alerts layouts. Rendering uses the same selection and cached bundle as Classic.
use super::state::{AlertContextTab, AlertPane};
use crate::{
    app::App,
    config::AlertLayout,
    sanitize_terminal_text as clean,
    theme::criticality_color,
    types::{AlertDetailViewModel, AlertStatus, TriageAction},
    ui::utils::time_ago,
};
use ratatui::{
    layout::{
        Constraint::{Length, Min},
        Layout, Rect,
    },
    style::{Color, Style, Stylize},
    text::Line,
    widgets::{Block, Borders, Paragraph, Wrap},
    Frame,
};

use crate::ui::workbench::{self, accent, alert_rows, alert_title, key};

pub fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    if area.width < 80 || area.height < 24 {
        return;
    }
    let theme = app.theme;
    let color = accent(app);
    let state = &app.workbench_state;
    let wide = !state.compact;
    let layout = state.layout;
    let count = state.alerts.len();
    if state.selection_unavailable() && !app.filter_active {
        let (body, footer) = workbench::shell(
            f,
            app,
            &format!("{layout:?}"),
            Line::raw("Alert unavailable"),
            "",
        );
        draw_unavailable(f, body);
        workbench::footer(f, app, footer, &[("Esc", "Back to list")], &[]);
        return;
    }
    let mut filters = Vec::new();
    if app.filter_active || !app.alerts_filter.is_empty() {
        filters.push(format!(
            "/ {}{}",
            clean(&app.alerts_filter),
            if app.filter_active { "▌" } else { "" }
        ));
    }
    if let Some(c) = app.alerts_filter_criticality {
        filters.push(c.to_string());
    }
    if let Some(s) = app.alerts_filter_status {
        filters.push(format!("{s:?}"));
    }
    if let Some(d) = app.alerts_filter_disposition {
        filters.push(d.to_string());
    }
    if app.alerts_filter_unread_only {
        filters.push("Unread".into());
    }
    if app.alerts_hide_closed {
        filters.push("Open only".into());
    }
    let summary = if app.alerts_bulk_mode {
        format!("BULK   {} selected", app.alerts_selected_bulk.len())
    } else if filters.is_empty()
        || (filters.len() == 1 && app.alerts_hide_closed && !app.filter_active)
    {
        let new = state
            .alerts
            .iter()
            .filter(|a| a.status == AlertStatus::New)
            .count();
        let unread = state.alerts.iter().filter(|a| !a.read).count();
        format!("{new} new   {unread} unread   {}", filters.join("   "))
    } else {
        filters.join("   ")
    };
    let current = if count == 0 {
        0
    } else {
        state.selected_alert_index + 1
    };
    let (body, footer) = workbench::shell(
        f,
        app,
        &format!("{layout:?}"),
        Line::raw(summary),
        &format!("{current} of {count}"),
    );
    draw_footer(f, app, footer);
    if count == 0 {
        let hint = if app.filter_active {
            "No matches. Edit the filter or press Esc to clear it."
        } else if layout == AlertLayout::Reader {
            "No matches. Press Esc to return to the list."
        } else if !app.alerts_filter.is_empty()
            || app.alerts_filter_criticality.is_some()
            || app.alerts_filter_disposition.is_some()
            || app.alerts_filter_status.is_some()
            || app.alerts_filter_unread_only
        {
            "No matches. Press Esc to clear filters."
        } else if app.alerts_hide_closed {
            "No open alerts. Press h to include closed alerts."
        } else {
            "No alerts yet. Check feeds (2) and keywords (7)."
        };
        f.render_widget(
            Paragraph::new(hint).centered(),
            body.inner(ratatui::layout::Margin::new(1, 2)),
        );
        return;
    }
    match layout {
        AlertLayout::Workbench if wide => {
            let [list, preview] = workbench::list_split(body);
            alert_rows(f, app, list);
            draw_detail(f, app, preview, false);
        }
        AlertLayout::Workbench => alert_rows(f, app, body),
        AlertLayout::Table => {
            let [table, preview] =
                Layout::vertical([Min(1), Length(if wide { 8 } else { 6 })]).areas(body);
            alert_rows(f, app, table);
            if let Some(b) = &app.workbench_bundle {
                let d = &b.detail;
                let mut lines = vec![title(d, color), snippet(app, d)];
                if wide {
                    lines.insert(1, Line::default());
                    lines.push(
                        Line::from(format!(
                            "{} indicators    {}",
                            b.indicators.len(),
                            latest_note(d)
                        ))
                        .fg(color),
                    );
                }
                f.render_widget(
                    Paragraph::new(lines).wrap(Wrap { trim: true }).block(
                        Block::new()
                            .bg(theme.surface)
                            .padding(ratatui::widgets::Padding::new(3, 3, 1, 0)),
                    ),
                    preview,
                );
            }
        }
        AlertLayout::Reader => draw_detail(f, app, body, true),
        AlertLayout::Classic => unreachable!(),
    }
}

pub(super) fn draw_unavailable(f: &mut Frame, body: Rect) {
    f.render_widget(
        Paragraph::new("This alert is no longer in the queue. Press Esc to return to the list.")
            .centered(),
        body.inner(ratatui::layout::Margin::new(1, 2)),
    );
}

fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let state = &app.workbench_state;
    let mut first = match state.focused_pane {
        AlertPane::List => vec![
            ("j/k", "Move"),
            (
                "Enter",
                if state.layout == AlertLayout::Reader {
                    "Back"
                } else {
                    "Open"
                },
            ),
            ("/", "Filter"),
        ],
        AlertPane::Details => vec![("j/k", "Scroll text"), ("Esc", "Alerts")],
        AlertPane::Context => vec![("j/k", "Context"), ("Esc", "Alerts")],
    };
    let list = if state.layout == AlertLayout::Table {
        "Workbench"
    } else {
        "Table"
    };
    first.extend([
        ("v", "Classic"),
        ("L", list),
        ("Tab", "Focus"),
        ("?", "Help"),
    ]);
    let mut second = vec![
        ("A", "Acknowledge"),
        ("I", "Investigate"),
        ("N", "Note"),
        (
            "Space",
            if state
                .alerts
                .get(state.selected_alert_index)
                .is_some_and(|a| a.read)
            {
                "Mark unread"
            } else {
                "Mark read"
            },
        ),
        ("[ ]", "Tabs"),
    ];
    if state.focused_pane == AlertPane::Context && state.active_context_tab == AlertContextTab::Iocs
    {
        second = vec![("y", "Copy"), ("e", "Enrich"), ("[ ]", "Tabs")];
    }
    if state.alerts.is_empty() {
        first = vec![
            ("/", "Filter"),
            ("Esc", "Back"),
            ("v", "Classic"),
            ("L", list),
            ("?", "Help"),
        ];
        second.clear();
    }
    if app.filter_active
        || app.alerts_bulk_mode
        || app.triage_prompt.is_some()
        || app.triage_history_alert_id.is_some()
    {
        first = if app.filter_active {
            vec![("Enter", "Keep filter"), ("Esc", "Clear")]
        } else if app.alerts_bulk_mode {
            vec![
                ("Space", "Select"),
                ("a", "All"),
                ("d", "Delete selected"),
                ("Esc", "Cancel"),
            ]
        } else if let Some(prompt) = &app.triage_prompt {
            match prompt.action {
                TriageAction::Input(..) => vec![("Enter", "Save"), ("Esc", "Cancel")],
                TriageAction::Picker(_) => vec![("1-9", "Choose"), ("Esc", "Cancel")],
            }
        } else {
            vec![("Esc", "Back")]
        };
        second.clear();
    }
    workbench::footer(f, app, area, &first, &second);
}

fn title(d: &AlertDetailViewModel, color: Color) -> Line<'static> {
    let text = if d.title.is_empty() {
        &d.keyword_pattern
    } else {
        &d.title
    };
    Line::from(vec![format!("#{}   ", d.id).fg(color), clean(text).bold()])
}

fn snippet(app: &App, d: &AlertDetailViewModel) -> Line<'static> {
    let s = &d.content_snippet;
    if let Some(range) = &d.snippet_match {
        Line::from(vec![
            clean(&s[..range.start]).into(),
            clean(&s[range.clone()])
                .fg(app.theme.warning)
                .reversed()
                .bold(),
            clean(&s[range.end..]).into(),
        ])
    } else if s.is_empty() {
        Line::raw("No excerpt stored.")
    } else {
        Line::raw(clean(s))
    }
}

fn latest_note(d: &AlertDetailViewModel) -> String {
    clean(
        d.triage_notes
            .as_deref()
            .and_then(|s| s.lines().last())
            .unwrap_or("No notes yet"),
    )
}

fn triage(d: &AlertDetailViewModel, color: Color) -> Vec<Line<'static>> {
    let tags = d
        .tags
        .iter()
        .map(|tag| format!("#{}", clean(&tag.name)))
        .collect::<Vec<_>>()
        .join(" ");
    let fields = [
        ("Status", format!("{:?}", d.status)),
        ("Disposition", format!("{:?}", d.disposition)),
        ("Owner", clean(d.owner.as_deref().unwrap_or("Unassigned"))),
        ("Tags", if tags.is_empty() { "—".into() } else { tags }),
    ];
    let mut lines = fields
        .into_iter()
        .map(|(label, value)| Line::from(vec![format!("{label:13}").fg(color), value.bold()]))
        .collect::<Vec<_>>();
    lines.extend([
        Line::default(),
        Line::raw("Latest note").fg(color).bold(),
        Line::raw(latest_note(d)),
    ]);
    lines
}

fn draw_detail(f: &mut Frame, app: &mut App, area: Rect, reader: bool) {
    let Some(bundle) = &app.workbench_bundle else {
        f.render_widget(
            Paragraph::new("Alert details unavailable. Press r to refresh."),
            area,
        );
        return;
    };
    let d = &bundle.detail;
    let color = accent(app);
    let compact = app.workbench_state.compact;
    let rail = reader && !compact;
    let [main, side] = Layout::horizontal([Min(1), Length(if rail { 36 } else { 0 })]).areas(area);
    let t = app.theme;
    let focus = app.workbench_state.focused_pane;
    if !reader {
        f.render_widget(Block::new().bg(t.surface), main);
    }
    let inner = main.inner(ratatui::layout::Margin::new(
        if rail { 4 } else { 2 },
        u16::from(reader),
    ));
    let [details, context] =
        Layout::vertical([Min(1), Length(if compact { 6 } else { 8 })]).areas(inner);
    let level = d.effective_severity;
    let mut lines = vec![Line::from(vec![
        format!(" {level} ")
            .fg(criticality_color(t, level))
            .reversed()
            .bold(),
        format!(
            "   {}   ·   {}",
            clean(&d.feed_name),
            time_ago(d.detected_at)
        )
        .into(),
    ])];
    if reader {
        lines.push(Line::default());
    }
    lines.push(title(d, color));
    if compact {
        lines.push(Line::raw(format!(
            "{:?}   /   {}   /   {:?}",
            d.status,
            clean(d.owner.as_deref().unwrap_or("Unassigned")),
            d.disposition
        )));
    }
    lines.extend([
        Line::default(),
        Line::from(vec![
            key(
                if d.snippet_match.is_some() {
                    "Matched text   "
                } else {
                    "Keyword   "
                },
                color,
            ),
            clean(&d.keyword_pattern).into(),
        ]),
        snippet(app, d),
    ]);
    if rail {
        let mut info = vec![Line::raw("Triage").fg(color).bold(), Line::default()];
        info.extend(triage(d, color));
        info.extend([
            Line::default(),
            Line::raw("N  Add note").fg(color),
            Line::default(),
            Line::raw("Detected (UTC)").fg(color),
            Line::raw(d.detected_at.format("%Y-%m-%d %H:%M").to_string()),
            Line::default(),
            Line::raw(if d.read { "○ Read" } else { "● Unread" }),
        ]);
        f.render_widget(
            Paragraph::new(info)
                .block(
                    Block::new()
                        .bg(t.surface)
                        .padding(ratatui::widgets::Padding::new(2, 2, 1, 0)),
                )
                .wrap(Wrap { trim: true }),
            side,
        );
        if let Some(next) = app.alerts_list.get(app.alerts_selected + 1) {
            lines.extend([
                Line::default(),
                Line::from(vec![key("Next   ", color), alert_title(next).into()]),
            ]);
        }
    } else {
        lines.push(Line::default());
        if compact {
            lines.push(Line::from(vec![
                key("Note   ", color),
                latest_note(d).into(),
            ]));
        } else {
            lines.extend(triage(d, color));
        }
    }
    // Details focus exposes the full note history and lifecycle on short screens.
    if focus == AlertPane::Details {
        lines.extend([Line::default(), Line::raw("All notes").fg(color)]);
        if let Some(notes) = &d.triage_notes {
            lines.extend(notes.lines().map(|s| Line::raw(clean(s))));
        } else {
            lines.push(Line::raw("No notes yet"));
        }
        for (name, stamp) in [
            ("Detected", Some(d.detected_at)),
            ("Acknowledged", d.acknowledged_at),
            ("Investigating", d.investigating_at),
            ("Escalated", d.escalated_at),
            ("Closed", d.closed_at),
        ] {
            if let Some(at) = stamp {
                lines.push(Line::raw(format!(
                    "{name:15} {} UTC",
                    at.format("%Y-%m-%d %H:%M")
                )));
            }
        }
        if let Some(reason) = &d.closed_reason {
            lines.push(Line::raw(clean(reason)));
        }
    }
    let p = Paragraph::new(lines).wrap(Wrap { trim: true });
    let offset = if focus == AlertPane::Details {
        let max = p
            .line_count(details.width)
            .saturating_sub(details.height as usize);
        let scroll = &mut app.workbench_state.detail_scroll;
        *scroll = (*scroll).min(max.min(u16::MAX as usize) as u16);
        *scroll
    } else {
        0
    };
    f.render_widget(p.scroll((offset, 0)), details);
    let [tabs, content] = Layout::vertical([Length(2), Min(1)]).areas(context);
    let active = match app.workbench_state.active_context_tab {
        AlertContextTab::Iocs => 0,
        AlertContextTab::Metadata => 1,
        AlertContextTab::TriageHistory => 2,
    };
    let titles = [
        format!("Indicators {}", bundle.indicators.len()),
        "Metadata".into(),
        "History".into(),
    ];
    f.render_widget(
        ratatui::widgets::Tabs::new(titles)
            .select(active)
            .divider("  ")
            .highlight_style(Style::new().fg(color).reversed().bold())
            .block(Block::new().borders(Borders::BOTTOM).border_style(
                if focus == AlertPane::Context {
                    color
                } else {
                    t.border
                },
            )),
        tabs,
    );
    app.workbench_state.context_scroll = super::context_tabs::draw_content(f, app, content);
}

pub fn draw_help(f: &mut Frame, app: &App) {
    let area = f.area();
    let popup = area.inner(ratatui::layout::Margin::new(
        area.width.saturating_sub(76) / 2,
        area.height.saturating_sub(21) / 2,
    ));
    let open = if app.workbench_state.layout == AlertLayout::Classic {
        "Enter       Focus details"
    } else {
        "Enter       Open Reader / return to the list"
    };
    let help = [
        "v           Switch Workbench / Classic     L   Toggle Table",
        "0           Settings → General → L to set startup layout, s to save",
        "j/k  ↑/↓    Move through alerts or scroll the focused pane",
        open,
        "Tab / ⇧Tab  Next / previous focus     [ ]   Change context tab",
        "y / e       Copy / enrich the selected indicator in Context",
        "Esc         Leave focus, return from Reader, clear filters or go back",
        "",
        "/           Filter text     c   Criticality     h   Show/hide closed",
        "Space       Toggle read     r   Refresh         x   Export Markdown",
        "A / I / E   Acknowledge / investigate / escalate",
        "T / S / s   Disposition / criticality / status",
        "C / O       Close / reopen      N / M   Note / owner",
        "H           Triage history      t   Tags      b   Bulk selection",
        "",
        "1–9, 0      Screens      : or Ctrl+P   Commands      q   Quit",
    ];
    f.render_widget(ratatui::widgets::Clear, popup);
    f.render_widget(
        Paragraph::new(help.join("\n"))
            .block(
                Block::bordered()
                    .title(" Alerts   ·   ? or Esc to close ")
                    .border_style(app.theme.primary)
                    .padding(ratatui::widgets::Padding::new(2, 1, 1, 0)),
            )
            .fg(app.theme.fg)
            .bg(app.theme.bg),
        popup,
    );
}
