//! Alternate Alerts layouts. Rendering uses the same selection and cached bundle as Classic.
use super::state::{AlertContextTab, AlertPane};
use crate::{
    app::App,
    config::AlertLayout,
    sanitize_terminal_text as clean,
    theme::criticality_color,
    types::{AlertDetailViewModel, AlertStatus, AlertWithMeta},
    ui::utils::{time_ago, truncate_for_display},
};
use ratatui::{
    layout::{
        Constraint::{Length, Min, Percentage},
        Layout, Rect,
    },
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Table, Wrap},
    Frame,
};

fn accent(app: &App) -> Color {
    match app.workbench_state.layout {
        AlertLayout::Workbench => app.theme.success,
        AlertLayout::Reader => app.theme.secondary,
        _ => app.theme.primary,
    }
}

fn key(label: &str, color: Color) -> Span<'_> {
    Span::styled(label, Style::new().fg(color).bold())
}

fn bar(f: &mut Frame, area: Rect, app: &App, line: Line, right: &str) {
    let [left, end] =
        Layout::horizontal([Min(1), Length(Line::raw(right).width() as u16 + 2)]).areas(area);
    f.render_widget(line, left);
    f.render_widget(Line::raw(right).fg(accent(app)), end);
}

pub fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    if area.width < 80 || area.height < 24 {
        return;
    }
    let [nav, header, body, footer] =
        Layout::vertical([Length(1), Length(3), Min(1), Length(2)]).areas(area);
    let theme = app.theme;
    f.render_widget(Block::new().fg(theme.fg).bg(theme.bg), area);
    f.render_widget(Block::new().bg(theme.surface), nav);
    let color = accent(app);
    let state = &app.workbench_state;
    let wide = !state.compact;
    bar(
        f,
        nav,
        app,
        Line::from(vec![
            key("  ▞▞ ThreatDeck   ", theme.success),
            "1 Dashboard   2 Feeds   ".into(),
            key(" 3 Alerts ", color).reversed(),
            if wide {
                "   4 Articles   5 Indicators   ".into()
            } else {
                "   ".into()
            },
            "0 Settings".into(),
        ]),
        ": Commands",
    );

    let layout = state.layout;
    let count = state.alerts.len();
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
    let [_, info, rule] = Layout::vertical([Length(1); 3]).areas(header);
    bar(
        f,
        info,
        app,
        Line::from(vec![
            format!("  {layout:?}    ").fg(color).bold(),
            summary.into(),
        ]),
        &format!("{current} of {count}"),
    );
    f.render_widget(
        Block::new()
            .borders(Borders::TOP)
            .border_style(theme.border),
        rule,
    );
    draw_footer(f, app, footer);
    if count == 0 {
        let hint = if app.filter_active {
            "No matches. Edit the filter or press Esc to clear it."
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
            let [list, preview] = Layout::horizontal([Percentage(43), Min(1)]).areas(body);
            draw_list(f, app, list, false);
            draw_detail(f, app, preview, false);
        }
        AlertLayout::Workbench => draw_list(f, app, body, false),
        AlertLayout::Table => {
            let [table, preview] =
                Layout::vertical([Min(1), Length(if wide { 8 } else { 6 })]).areas(body);
            draw_list(f, app, table, true);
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

fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let state = &app.workbench_state;
    let color = accent(app);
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
    first.extend([("v", "Layout"), ("Tab", "Focus"), ("?", "Help")]);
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
            ("v", "Layout"),
            ("?", "Help"),
        ];
        second.clear();
    }
    if app.filter_active
        || app.alerts_bulk_mode
        || app.triage_note_input_mode
        || app.triage_enum_select_mode
        || app.triage_history_view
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
        } else if app.triage_note_input_mode {
            vec![("Enter", "Save"), ("Esc", "Cancel")]
        } else if app.triage_enum_select_mode {
            vec![("1-9", "Choose"), ("Esc", "Cancel")]
        } else {
            vec![("Esc", "Back")]
        };
        second.clear();
    }
    let hints = |items: Vec<(&'static str, &'static str)>| {
        Line::from(
            items
                .into_iter()
                .flat_map(|(k, a)| [key(k, color), Span::raw(format!(" {a}   "))])
                .collect::<Vec<_>>(),
        )
    };
    f.render_widget(
        Paragraph::new(vec![hints(first), hints(second)]).block(
            Block::new()
                .bg(app.theme.surface)
                .padding(ratatui::widgets::Padding::horizontal(2)),
        ),
        area,
    );
}

fn alert_title(item: &AlertWithMeta) -> String {
    clean(
        item.alert
            .title
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&item.keyword_pattern),
    )
}

fn draw_list(f: &mut Frame, app: &App, area: Rect, dense: bool) {
    let area = area.inner(ratatui::layout::Margin::new(1, 0));
    let top = area.y + 1;
    let wide = area.width >= 102;
    let color = accent(app);
    let selected = app.workbench_state.selected_alert_index;
    let capacity = if dense {
        area.height - 2
    } else {
        area.height / 3
    } as usize;
    let start = selected
        .saturating_sub(capacity / 2)
        .min(app.alerts_list.len().saturating_sub(capacity));
    let rows = app
        .alerts_list
        .iter()
        .enumerate()
        .skip(start)
        .take(capacity)
        .map(|(i, item)| {
            let a = &item.alert;
            let level = a.effective_severity();
            let marker = if app.alerts_bulk_mode {
                if app.alerts_selected_bulk.contains(&a.id) {
                    "[x]"
                } else {
                    "[ ]"
                }
            } else if a.read {
                "○"
            } else {
                "●"
            };
            let on = i == selected;
            let cursor = if on { "▌" } else { " " };
            let marker = Cell::from(format!("{cursor}{marker}")).fg(color);
            let age = time_ago(a.detected_at);
            let age = age.trim_end_matches(" ago");
            let sev = format!("{:<10}", level.to_string())
                .fg(criticality_color(app.theme, level))
                .bold();
            let status = format!("{:?}", a.status);
            if dense {
                let title = Cell::from(alert_title(item));
                let title = if a.read && !on { title } else { title.bold() };
                let mut cells = vec![marker, Cell::from(sev), title, Cell::from(status)];
                if wide {
                    cells.push(Cell::from(truncate_for_display(
                        &clean(&item.feed_name),
                        16,
                    )));
                    cells.push(Cell::from(truncate_for_display(
                        &clean(a.owner.as_deref().unwrap_or("Unassigned")),
                        14,
                    )));
                }
                cells.push(Cell::from(age.to_string()));
                Row::new(cells).style(selection(app, on))
            } else {
                let mut sub = vec![sev, format!("{status:<15}").into()];
                if area.width >= 46 {
                    let available =
                        area.width
                            .saturating_sub(if app.alerts_bulk_mode { 36 } else { 34 });
                    sub.push(
                        truncate_for_display(&clean(&item.feed_name), available as usize).into(),
                    );
                }
                let title = Line::raw(alert_title(item));
                Row::new(vec![
                    marker,
                    Cell::from(ratatui::text::Text::from(vec![
                        if a.read { title } else { title.bold() },
                        Line::from(sub),
                    ])),
                    Cell::from(format!("\n{age}")),
                ])
                .height(2)
                .bottom_margin(1)
                .style(selection(app, on))
            }
        });
    let marker = Length(if app.alerts_bulk_mode { 4 } else { 2 });
    let mut widths = vec![marker, Min(10), Length(5)];
    let mut labels = vec!["", "Criticality", "Title", "Status"];
    if dense {
        widths = vec![marker, Length(11), Min(10), Length(14)];
        if wide {
            widths.extend([Length(16), Length(14)]);
            labels.extend(["Feed", "Owner"]);
        }
        widths.push(Length(5));
        labels.push("Age");
    }
    let mut table = Table::new(rows, widths);
    if dense {
        table = table.header(Row::new(labels).fg(color).bold());
    }
    f.render_widget(table, Rect::new(area.x, top, area.width, area.height - 1));
}

fn selection(app: &App, on: bool) -> Style {
    if !on {
        return Style::default();
    }
    let t = app.theme;
    let mut style = Style::new().bold();
    if let (Color::Rgb(r, g, b), Color::Rgb(x, y, z)) = (t.bg, accent(app)) {
        let blend = |a: u8, b: u8| ((a as u16 * 5 + b as u16) / 6) as u8;
        style = style.bg(Color::Rgb(blend(r, x), blend(g, y), blend(b, z)));
    } else {
        style = style.reversed();
    }
    style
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
    let inner = main.inner(ratatui::layout::Margin::new(if rail { 4 } else { 2 }, 1));
    let [details, context] =
        Layout::vertical([Min(1), Length(if compact { 6 } else { 8 })]).areas(inner);
    let level = d.effective_severity;
    let mut lines = vec![
        Line::from(vec![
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
        ]),
        Line::default(),
        title(d, color),
    ];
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
        "v           Cycle Classic, Workbench, Table, Reader",
        "0           Settings → General → v to set startup layout, s to save",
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
