//! Single-line lists with a fixed header and a scrolling selection.
use super::*;
use crate::{
    theme::criticality_color,
    types::AlertWithMeta,
    ui::utils::{time_ago, truncate_for_display},
};
use ratatui::{
    layout::Constraint::{self, Fill},
    widgets::{Row, Table},
};

type Column = (&'static str, Constraint);

fn draw(
    f: &mut Frame,
    app: &App,
    area: Rect,
    (selected, count): (usize, usize),
    columns: &[Column],
    cells: impl Fn(usize, &'static str) -> Vec<Span<'static>>,
) {
    let area = area.inner(Margin::new(1, 0));
    let capacity = usize::from(area.height.saturating_sub(1));
    let start = selected
        .saturating_sub(capacity / 2)
        .min(count.saturating_sub(capacity));
    let (labels, widths): (Vec<_>, Vec<_>) = columns.iter().copied().unzip();
    let regions = Layout::horizontal(widths.clone()).spacing(1).split(area);
    let rows = (start..count).take(capacity).map(|idx| {
        let on = idx == selected;
        let mut spans = cells(idx, if on { "▌" } else { " " });
        debug_assert_eq!(spans.len(), columns.len());
        for (span, rect) in spans.iter_mut().zip(regions.iter()) {
            let width = usize::from(rect.width);
            if span.width() > width {
                span.content = truncate_for_display(&span.content, width).into();
            }
        }
        Row::new(spans).style(selection(app, on))
    });
    let header = Row::new(labels).fg(accent(app)).bold();
    f.render_widget(Table::new(rows, widths).header(header), area);
}

pub(in crate::ui) fn alert_title(item: &AlertWithMeta) -> String {
    clean(
        item.alert
            .title
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&item.keyword_pattern),
    )
}

pub(in crate::ui) fn alerts(f: &mut Frame, app: &App, area: Rect) {
    let dashboard = app.screen == Screen::Dashboard;
    let (alerts, selected) = if dashboard {
        (&app.dashboard_recent_alerts, app.dashboard_selected)
    } else {
        (&app.alerts_list, app.workbench_state.selected_alert_index)
    };
    let bulk = !dashboard && app.alerts_bulk_mode;
    let feed = area.width >= 76;
    let owner = !dashboard && area.width >= 104;
    let full_status = !dashboard && area.width >= 96;
    let mut columns = vec![
        ("", Length(if bulk { 4 } else { 2 })),
        ("Severity", Length(8)),
        (if dashboard { "Recent alerts" } else { "Title" }, Fill(1)),
    ];
    if feed {
        columns.push(("Feed", Length(16)));
    }
    if owner {
        columns.push(("Owner", Length(14)));
    }
    columns.extend([
        ("Status", Length(if full_status { 13 } else { 6 })),
        ("Age", Length(5)),
    ]);
    draw(
        f,
        app,
        area,
        (selected, alerts.len()),
        &columns,
        |i, cursor| {
            let item = &alerts[i];
            let a = &item.alert;
            let level = a.effective_severity();
            let marker = if bulk {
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
            let mut cells = vec![
                format!("{cursor}{marker}").fg(accent(app)),
                level.to_string().fg(criticality_color(app.theme, level)),
                Span::raw(alert_title(item)),
            ];
            if feed {
                cells.push(Span::raw(clean(&item.feed_name)));
            }
            if owner {
                cells.push(Span::raw(clean(a.owner.as_deref().unwrap_or("Unassigned"))));
            }
            cells.push(Span::raw(if full_status {
                format!("{:?}", a.status)
            } else {
                a.status.to_string()
            }));
            cells.push(Span::raw(
                time_ago(a.detected_at).trim_end_matches(" ago").to_owned(),
            ));
            cells
        },
    );
    if alerts.is_empty() {
        f.render_widget(
            "No recent alerts.",
            Rect::new(area.x + 2, area.y + 1, area.width - 4, 1),
        );
    }
}

pub(super) fn queue(
    f: &mut Frame,
    app: &App,
    area: Rect,
    position: (usize, usize),
    entry: impl Fn(usize) -> Entry,
) {
    use Screen::*;
    let (title, label, meta, extra) = match app.screen {
        Feeds => ("Feed", ("Health", 8), ("Type", 7), Some(("Fetched", 7))),
        Articles => ("Article", ("State", 8), ("Age", 5), Some(("Feed", 14))),
        Indicators => ("Indicator", ("Type", 9), ("Seen", 6), Some(("Age", 5))),
        EnrichmentQueue => (
            "Indicator",
            ("Status", 9),
            ("Provider", 14),
            Some(("Type", 9)),
        ),
        Keywords => ("Pattern", ("Severity", 8), ("Match", 6), Some(("State", 8))),
        Tags => ("Tag", ("Color", 5), ("Links", 6), None),
        Logs => ("Feed", ("Health", 8), ("Checked (UTC)", 16), None),
        Settings if app.settings_tab == SettingsTab::Notifications => {
            ("Name", ("State", 8), ("Channel", 10), Some(("Minimum", 9)))
        }
        Settings => ("Provider", ("State", 8), ("Type", 15), None),
        _ => unreachable!(),
    };
    let mut columns = vec![
        ("", Length(1)),
        (title, Fill(1)),
        (label.0, Length(label.1)),
        (meta.0, Length(meta.1)),
    ];
    if let Some((name, width)) = extra {
        columns.push((name, Length(width)));
    }
    let context = lists::context_column(app.screen, area.width);
    if let Some((name, width, _)) = context {
        columns.push((name, Length(width)));
    }
    draw(f, app, area, position, &columns, |i, cursor| {
        let row = entry(i);
        let mut cells = vec![
            key(cursor, accent(app)),
            Span::raw(row.title),
            row.label.fg(row.color),
            Span::raw(row.meta),
        ];
        if extra.is_some() {
            cells.push(Span::raw(row.extra));
        }
        if let Some((_, _, value)) = context {
            cells.push(Span::raw(clean(&value(app, i))));
        }
        cells
    });
}
