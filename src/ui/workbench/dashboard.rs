use super::*;
use crate::{
    theme::criticality_color,
    types::{Criticality, NotificationType},
    ui::{
        list::{motion_from_key, move_selection},
        utils::time_ago,
    },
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
    let c = accent(app);
    let new = app.dashboard_status_counts.get("New").copied().unwrap_or(0);
    let status = format!(
        "{} alerts   {new} new   {} unread",
        s.total_alerts, s.unread_alerts
    );
    let (area, foot) = shell(
        f,
        app,
        "Dashboard",
        Line::raw(status),
        &format!("{} keywords", s.total_keywords),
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
    let [left, right] =
        Layout::horizontal([Min(1), Length((area.width * 2 / 5).clamp(32, 48))]).areas(area);
    let [label, list] = Layout::vertical([Length(2), Min(1)]).areas(left);
    f.render_widget(
        heading("   Recent alerts", c),
        Rect::new(label.x, label.y + 1, label.width, 1),
    );
    let rows = &app.dashboard_recent_alerts;
    if rows.is_empty() {
        f.render_widget(Paragraph::new("No recent alerts.").centered(), list);
    } else {
        queue(f, app, list, (app.dashboard_selected, rows.len()), |i| {
            let a = &rows[i];
            let level = a.alert.effective_severity();
            let title = a
                .alert
                .title
                .as_deref()
                .filter(|t| !t.is_empty())
                .unwrap_or(&a.keyword_pattern);
            Entry::new(
                title,
                level,
                criticality_color(app.theme, level),
                format!(
                    "{}   {:?}   {}",
                    time_ago(a.alert.detected_at),
                    a.alert.status,
                    a.feed_name
                ),
            )
        });
    }
    if list.height >= 21 {
        let active = app
            .dashboard_status_counts
            .get("Investigating")
            .copied()
            .unwrap_or_default();
        let escalated = app
            .dashboard_status_counts
            .get("Escalated")
            .copied()
            .unwrap_or_default();
        let summary = vec![
            heading("Workflow", c),
            Line::default(),
            Line::raw(format!(
                "{new} new   {active} investigating   {escalated} escalated"
            )),
        ];
        f.render_widget(
            Paragraph::new(summary),
            Rect::new(left.x + 3, left.bottom() - 5, left.width - 5, 4),
        );
    }
    let mut lines = vec![heading("Criticality", c), Line::default()];
    let max = app
        .dashboard_criticality_data
        .iter()
        .map(|pair| pair.1)
        .max()
        .unwrap_or(1)
        .max(1);
    for level in [
        Criticality::Critical,
        Criticality::High,
        Criticality::Medium,
        Criticality::Low,
    ] {
        let n = app
            .dashboard_criticality_data
            .iter()
            .find(|(l, _)| *l == level)
            .map_or(0, |p| p.1);
        let len = (n as usize * usize::from(right.width - 23)).div_ceil(max as usize);
        lines.push(Line::from(vec![
            format!("{:<10}", level.to_string()).into(),
            "█".repeat(len).fg(criticality_color(app.theme, level)),
            format!(" {n}").into(),
        ]));
    }
    lines.extend([
        Line::default(),
        heading(format!("Feed health   /   {} total", s.total_feeds), c),
        Line::from(vec![
            format!("{} healthy   ", s.healthy_feeds).fg(c),
            format!("{} disabled", s.disabled_feeds).into(),
        ]),
        Line::from(vec![
            format!("{} warning   ", s.warning_feeds).fg(app.theme.warning),
            format!("{} error", s.error_feeds).fg(app.theme.error),
        ]),
        Line::default(),
        heading("Alerts by day   /   UTC", c),
    ]);
    let today = chrono::Utc::now().date_naive();
    let week = (0..7)
        .rev()
        .map(|ago| {
            let date = today - chrono::Duration::days(ago);
            let key = date.to_string();
            let n = app
                .dashboard_trend
                .iter()
                .find(|(day, _)| day == &key)
                .map_or(0, |p| p.1);
            (date, n)
        })
        .collect::<Vec<_>>();
    let peak = week.iter().map(|p| p.1).max().unwrap_or(0).max(1);
    if area.height >= 22 {
        for (day, n) in week {
            let len = (n as usize * usize::from(right.width - 20)).div_ceil(peak as usize);
            lines.push(Line::from(vec![
                format!("{}   ", day.format("%a")).into(),
                "█"
                    .repeat(len)
                    .fg(if day == today { c } else { app.theme.primary }),
                format!(" {n}").into(),
            ]));
        }
    } else {
        let bars = week
            .iter()
            .map(|(_, n)| {
                [" ", "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"]
                    [(*n as usize * 8).div_ceil(peak as usize)]
            })
            .collect::<String>();
        lines.push(Line::from(vec![
            bars.fg(c),
            format!("   {} today", week[6].1).into(),
        ]));
    }
    panel(f, right, app, lines, 0);
}
