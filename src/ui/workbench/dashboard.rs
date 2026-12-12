use super::*;
use crate::{
    theme::criticality_color,
    types::{Criticality, NotificationType},
    ui::{
        list::{motion_from_key, move_selection},
        utils::{time_ago, truncate_for_display},
    },
};
use ratatui::{
    layout::Constraint::Fill,
    widgets::{Cell, Row, Table},
};

pub(super) fn handle_key(app: &mut App, key: KeyEvent) -> bool {
    if let Some(motion) = motion_from_key(key, &mut app.pending_g) {
        app.dashboard_selected = move_selection(
            app.dashboard_selected,
            app.dashboard_recent_alerts.len(),
            motion,
        );
        return true;
    }
    if key.code != KeyCode::Enter {
        return false;
    }
    let Some(item) = app.dashboard_recent_alerts.get(app.dashboard_selected) else {
        return true;
    };
    let id = item.alert.id;
    app.switch_screen(Screen::Alerts);
    let Some(index) = app.alerts_list.iter().position(|a| a.alert.id == id) else {
        app.go_back();
        app.set_notification(
            "Alert outside the current list. Check filters in Alerts (3).".into(),
            NotificationType::Warning,
        );
        return true;
    };
    let state = &mut app.workbench_state;
    state.selected_alert_index = index;
    state.reset_scroll();
    state.reset_ioc_selection();
    state.focused_pane = crate::ui::alerts::state::AlertPane::List;
    if state.layout == AlertLayout::Workbench && state.compact {
        state.toggle_reader();
    }
    app.refresh_workbench_bundle();
    true
}

pub(super) fn draw(f: &mut Frame, app: &mut App) {
    app.workbench_state.compact = f.area().width < 104 || f.area().height < 30;
    let s = &app.dashboard_stats;
    let status = Line::from(vec![
        format!("{} warning  ", s.warning_feeds).fg(app.theme.warning),
        format!("{} error  ", s.error_feeds).fg(app.theme.error),
        format!("{} disabled", s.disabled_feeds).into(),
    ]);
    let (area, foot) = shell(
        f,
        app,
        "Dashboard",
        status,
        &format!("{} unread", s.unread_alerts),
    );
    footer(
        f,
        app,
        foot,
        &[
            ("j/k", "Move"),
            ("Enter", "Open alert"),
            ("r", "Refresh"),
            ("v", "Layout"),
            ("?", "Help"),
        ],
        &[
            ("2", "Feeds"),
            ("3", "Alerts"),
            (":", "Commands"),
            ("q", "Quit"),
        ],
    );
    let [cards, middle, trend] = Layout::vertical([Length(4), Min(6), Length(9)]).areas(area);
    let [recent, detail] =
        Layout::horizontal([Min(1), Length((area.width / 3).clamp(28, 60))]).areas(middle);
    draw_cards(f, app, cards);
    draw_recent(f, app, recent);
    draw_detail(f, app, detail);
    draw_trend(f, app, trend);
}

fn draw_cards(f: &mut Frame, app: &App, area: Rect) {
    let mut cards = crate::ui::dashboard::summary_cards(app);
    // Equal widths on wide terminals. Give the status breakdown extra room when needed.
    let usable = area.width - 3; // One column between cards.
    let max_alerts = usable - 3 * 13;
    let breakdown = &mut cards[1].2;
    if breakdown.len() + 2 > usize::from(max_alerts) {
        *breakdown = breakdown.replace(" / ", " ");
    }
    let alerts = (usable / 4).max(breakdown.len() as u16 + 4).min(max_alerts);
    let widths = [Fill(1), Length(alerts), Fill(1), Fill(1)];
    let regions = Layout::horizontal(widths).spacing(1).split(area);
    for ((title, value, sub), &rect) in cards.into_iter().zip(regions.iter()) {
        let block = Block::bordered()
            .title(heading(format!(" {title} "), accent(app)))
            .border_style(app.theme.border)
            .bg(app.theme.surface);
        let text = vec![Line::raw(value.to_string()).bold(), Line::raw(sub)];
        f.render_widget(Paragraph::new(text).centered().block(block), rect);
    }
}

fn draw_recent(f: &mut Frame, app: &App, area: Rect) {
    let area = area.inner(Margin::new(1, 0));
    let alerts = &app.dashboard_recent_alerts;
    let selected = app.dashboard_selected;
    let capacity = usize::from(area.height - 1);
    let start = selected
        .saturating_sub(capacity / 2)
        .min(alerts.len().saturating_sub(capacity));
    let show_feed = area.width >= 74;
    let mut widths = vec![Length(2), Length(8), Fill(1)];
    let mut labels = vec!["", "Severity", "Recent alerts"];
    if show_feed {
        widths.push(Length(16));
        labels.push("Feed");
    }
    widths.extend([Length(6), Length(5)]);
    labels.extend(["Status", "Age"]);
    let columns = Layout::horizontal(widths.clone()).spacing(1).split(area);
    let title_width = usize::from(columns[2].width);
    let rows = alerts
        .iter()
        .enumerate()
        .skip(start)
        .take(capacity)
        .map(|(i, item)| {
            let alert = &item.alert;
            let level = alert.effective_severity();
            let on = i == selected;
            let cursor = if on { "▌" } else { " " };
            let read = if alert.read { "○" } else { "●" };
            let title = alert
                .title
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&item.keyword_pattern);
            let mut cells = vec![
                Cell::from(format!("{cursor}{read}")).fg(accent(app)),
                Cell::from(level.to_string()).fg(criticality_color(app.theme, level)),
                Cell::from(truncate_for_display(&clean(title), title_width)),
            ];
            if show_feed {
                cells.push(Cell::from(truncate_for_display(
                    &clean(&item.feed_name),
                    16,
                )));
            }
            cells.push(Cell::from(alert.status.to_string()));
            cells.push(Cell::from(
                time_ago(alert.detected_at)
                    .trim_end_matches(" ago")
                    .to_owned(),
            ));
            Row::new(cells).style(selection(app, on))
        });
    f.render_widget(
        Table::new(rows, widths).header(Row::new(labels).fg(accent(app)).bold()),
        area,
    );
    if alerts.is_empty() {
        f.render_widget(
            "No recent alerts.",
            Rect::new(area.x + 1, area.y + 1, area.width - 2, 1),
        );
    }
}

fn draw_detail(f: &mut Frame, app: &App, area: Rect) {
    f.render_widget(Block::new().bg(app.theme.surface), area);
    let inner = area.inner(Margin::new(1, 0));
    let data = &app.dashboard_criticality_data;
    let peak = data.iter().map(|p| p.1).max().unwrap_or(0).max(1);
    let digits = peak.to_string().len().max(3);
    let width = (inner.width as usize).saturating_sub(10 + digits);
    let mut lines = vec![heading("Criticality", accent(app))];
    for level in [
        Criticality::Critical,
        Criticality::High,
        Criticality::Medium,
        Criticality::Low,
    ] {
        let count = data.iter().find(|p| p.0 == level).map_or(0, |p| p.1);
        let len = (count as usize * width).div_ceil(peak as usize);
        lines.push(Line::from(vec![
            format!("{:<9}{count:>digits$} ", level.to_string()).into(),
            "█".repeat(len).fg(criticality_color(app.theme, level)),
        ]));
    }
    if inner.height >= 10 {
        if let Some(item) = app.dashboard_recent_alerts.get(app.dashboard_selected) {
            lines.extend([
                Line::default(),
                heading(clean(&item.feed_name), accent(app)),
                Line::raw(format!(
                    "{}  ·  {}",
                    clean(&item.keyword_pattern),
                    item.alert.detected_at.format("%b %d %H:%M UTC")
                )),
                Line::default(),
                Line::raw(clean(&item.alert.content_snippet)),
            ]);
        }
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

fn draw_trend(f: &mut Frame, app: &App, area: Rect) {
    let today = chrono::Utc::now().date_naive();
    let week = (0..7)
        .rev()
        .map(|ago| {
            let day = (today - chrono::Duration::days(ago)).to_string();
            let count = app
                .dashboard_trend
                .iter()
                .find(|p| p.0 == day)
                .map_or(0, |p| p.1);
            (day, count)
        })
        .collect::<Vec<_>>();
    let peak = week.iter().map(|p| p.1).max().unwrap_or(0).max(1);
    let total: i64 = week.iter().map(|p| p.1).sum();
    let block = Block::bordered()
        .title(heading(" 7-Day Alert Trend ", accent(app)))
        .title(
            Line::raw(format!(" {total} alerts · UTC "))
                .right_aligned()
                .fg(app.theme.fg),
        )
        .border_style(app.theme.border);
    let digits = peak.to_string().len().max(3);
    let width = area.width as usize - 18 - digits;
    let lines = week
        .into_iter()
        .enumerate()
        .map(|(i, (day, n))| {
            let len = (n as usize * width).div_ceil(peak as usize);
            let color = if i == 6 {
                accent(app)
            } else {
                app.theme.primary
            };
            Line::from(vec![
                format!(" {day}  {n:>digits$}  ").into(),
                "█".repeat(len).fg(color),
            ])
        })
        .collect::<Vec<_>>();
    f.render_widget(Paragraph::new(lines).block(block), area);
}
