use super::*;
use crate::{
    feed::diagnostics::redact_diagnostic_text,
    ui::{
        indicators::indicator_type_label,
        settings::{delivery_alert_label, delivery_status_color, secret_ref_label},
    },
};
use SettingsTab::*;

pub(super) fn draw(f: &mut Frame, app: &mut App) {
    let current = app.settings_tab;
    let tabs = Line::from(
        [General, Notifications, Enrichment]
            .into_iter()
            .map(|tab| {
                let label = format!(" {tab:?} ");
                if tab == current {
                    label.fg(accent(app)).reversed().bold()
                } else {
                    label.into()
                }
            })
            .collect::<Vec<_>>(),
    );
    let (area, foot) = shell(f, app, "Settings", tabs, "Tab Switch");
    let (first, second): (&[Hint], &[Hint]) = match current {
        General => (
            &[
                ("←/→", "Theme"),
                ("L", "Startup layout"),
                ("s", "Save"),
                ("Tab", "Section"),
                ("?", "Help"),
            ],
            &[
                ("p", "Preview cleanup"),
                ("x", "Clean up"),
                ("v", "Classic"),
            ],
        ),
        Notifications => (
            &[
                ("j/k", "Move"),
                ("a", "Add"),
                ("e", "Edit"),
                ("Space", "Toggle"),
                ("d", "Delete"),
                ("Tab", "Section"),
            ],
            &[
                ("t", "Send test"),
                ("R", "Retry"),
                ("l", "Log scope"),
                ("r", "Refresh"),
                ("?", "Help"),
            ],
        ),
        Enrichment => (
            &[
                ("j/k", "Move"),
                ("Space", "Toggle"),
                ("t", "Test provider"),
                ("Tab", "Section"),
            ],
            &[("r", "Refresh"), ("v", "Classic"), ("?", "Help")],
        ),
    };
    footer(f, app, foot, first, second);
    match current {
        General => general(f, app, area),
        Notifications => notifications(f, app, area),
        Enrichment => providers(f, app, area),
    }
}

fn general(f: &mut Frame, app: &App, area: Rect) {
    let [left, right] = split(area);
    let c = accent(app);
    let compact = area.width < 104;
    let mut appearance = vec![
        heading("Appearance", c),
        field("Theme    ←/→", &app.settings_theme_name, app),
        Line::from(vec![
            key("Startup    L    ", c),
            format!("Alert layout: {:?}", app.config.alert_layout).into(),
        ]),
        field(
            "Session    v",
            format!("{:?}", app.workbench_state.layout),
            app,
        ),
    ];
    if !compact {
        appearance.extend([
            Line::default(),
            Line::raw("s  Save startup layout for all tabs"),
            Line::default(),
        ]);
    }
    appearance.extend([
        Line::default(),
        heading("Retention", c),
        field(
            "Keep alerts",
            format!("{} days", app.settings_retention_days),
            app,
        ),
        Line::raw(
            app.settings_cleanup_preview
                .map(|count| format!("{count} alerts to clean up   x  Review"))
                .unwrap_or_else(|| "p  Preview cleanup".into()),
        ),
    ]);
    f.render_widget(
        Paragraph::new(appearance).wrap(Wrap { trim: true }),
        left.inner(Margin::new(3, if compact { 0 } else { 1 })),
    );
    let toggle = |v| if v { "Enabled" } else { "Disabled" };
    let mut ingest = vec![
        heading("Feed polling", c),
        field(
            "Auto-fetch   f",
            toggle(app.settings_auto_fetch_enabled),
            app,
        ),
        field(
            "Interval   -/+",
            format!("{} min", app.settings_auto_fetch_interval),
            app,
        ),
        field("TLS trust    c", app.settings_tls_trust_store.label(), app),
    ];
    if !compact {
        ingest.extend([Line::default(), heading("Indicators", c)]);
    }
    ingest.extend([
        field(
            "Extract      i",
            format!(
                "{}   ·   Max {} per item",
                toggle(app.config.ioc.enabled),
                app.config.ioc.max_indicators_per_content_item
            ),
            app,
        ),
        field(
            "Raw JSON     j",
            toggle(app.config.ioc.extract_from_raw_json),
            app,
        ),
        field("Enrichment   e", toggle(app.config.enrichment.enabled), app),
        field(
            "Alerts only  o",
            toggle(app.config.enrichment.enrich_only_alert_indicators),
            app,
        ),
    ]);
    if compact {
        f.render_widget(
            Paragraph::new(ingest).block(
                Block::new()
                    .bg(app.theme.surface)
                    .padding(ratatui::widgets::Padding::horizontal(3)),
            ),
            right,
        );
    } else {
        panel(f, right, app, ingest, 0);
    }
}

fn enabled(app: &App, title: &str, on: bool, meta: String) -> Entry {
    if on {
        Entry::new(title, "Enabled", app.theme.success, meta)
    } else {
        Entry::new(title, "Disabled", app.theme.warning, meta)
    }
}

fn providers(f: &mut Frame, app: &mut App, area: Rect) {
    let [left, right] = split(area);
    let rows = &app.settings_enrichment_providers;
    let idx = app.settings_enrichment_provider_selected;
    let Some(provider) = rows.get(idx) else {
        f.render_widget(Paragraph::new("No providers configured.").centered(), area);
        return;
    };
    queue(f, app, left, (idx, rows.len()), |i| {
        let p = &rows[i];
        enabled(app, &p.name, p.enabled, p.provider_type.clone())
    });
    let supports = provider
        .supports_types
        .iter()
        .copied()
        .map(indicator_type_label)
        .collect::<Vec<_>>()
        .join(", ");
    let lines = vec![
        heading(clean(&provider.name), accent(app)),
        Line::default(),
        field("Provider type", &provider.provider_type, app),
        field(
            "Rate / min",
            provider
                .rate_limit_per_minute
                .map(|r| r.to_string())
                .unwrap_or_else(|| "—".into()),
            app,
        ),
        field(
            "Secret ref",
            secret_ref_label(provider.secret_ref.as_deref()),
            app,
        ),
        Line::default(),
        heading("Supported indicators", accent(app)),
        Line::raw(supports),
    ];
    app.preview.scroll = panel(f, right, app, lines, app.preview.scroll);
}

fn notifications(f: &mut Frame, app: &mut App, area: Rect) {
    let [left, right] = split(area);
    let rows = &app.settings_notifications;
    let idx = app.settings_notif_selected;
    let c = accent(app);
    let mut lines = Vec::new();
    if let Some(n) = rows.get(idx) {
        queue(f, app, left, (idx, rows.len()), |i| {
            let n = &rows[i];
            enabled(app, &n.name, n.enabled, format!("{:?}", n.channel))
                .with_extra(format!("{}+", n.min_criticality))
        });
        let routing = n
            .parsed_routing()
            .map(|r| r.summary())
            .unwrap_or_else(|_| "Invalid routing".into());
        lines.extend([
            heading(clean(&n.name), c),
            field("Routing", routing, app),
            Line::default(),
        ]);
    } else {
        f.render_widget(
            Paragraph::new("No channels yet. Press a to add one.").centered(),
            left.inner(Margin::new(1, 2)),
        );
    }
    let all_channels = app.settings_notif_log_all || rows.get(idx).is_none();
    let scope = if all_channels {
        "All channels"
    } else {
        "Selected channel"
    };
    lines.push(heading(format!("Delivery log   /   {scope}"), c));
    if app.settings_notif_deliveries.is_empty() {
        lines.push(Line::raw("No deliveries recorded."));
    }
    for d in &app.settings_notif_deliveries {
        let mut row = vec![
            format!("{}  ", d.created_at.format("%m-%d %H:%M")).into(),
            d.status
                .as_str()
                .fg(delivery_status_color(app.theme, d.status))
                .bold(),
            format!(
                "  {}/{}  {}",
                d.attempt_count, d.max_attempts, d.trigger_kind
            )
            .into(),
        ];
        if all_channels {
            let name = d
                .notification_name
                .as_deref()
                .map(clean)
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| format!("Channel #{}", d.notification_id));
            row.push(format!("  {name}").fg(c));
        }
        if let Some(label) = delivery_alert_label(d) {
            row.push(format!("  {label}").into());
        }
        lines.push(Line::from(row));
        if let Some(code) = d.response_code {
            lines.push(Line::raw(format!("HTTP {code}")));
        }
        if let Some(err) = &d.error_message {
            lines.push(Line::raw(clean(&redact_diagnostic_text(err))));
        }
    }
    app.preview.scroll = panel(f, right, app, lines, app.preview.scroll);
}
