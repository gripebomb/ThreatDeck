use crate::app::{App, InputMode, NotificationFormTab};
use crate::types::*;
use crate::ui::list::{motion_from_key, move_selection, selected_style};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    layout::{Constraint, Direction, Layout},
    style::{Modifier, Style},
    widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Tabs},
    Frame,
};

pub fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .split(area);

    let title = Paragraph::new("Settings")
        .style(
            Style::default()
                .fg(app.theme.primary)
                .add_modifier(Modifier::BOLD),
        )
        .block(
            Block::default()
                .borders(Borders::BOTTOM)
                .border_style(Style::default().fg(app.theme.border)),
        );
    f.render_widget(title, chunks[0]);

    let tab_titles = vec!["General", "Notifications", "Enrichment"];
    let tabs = Tabs::new(tab_titles)
        .select(match app.settings_tab {
            SettingsTab::General => 0,
            SettingsTab::Notifications => 1,
            SettingsTab::Enrichment => 2,
        })
        .style(Style::default().fg(app.theme.muted))
        .highlight_style(
            Style::default()
                .fg(app.theme.primary)
                .add_modifier(Modifier::BOLD),
        )
        .block(
            Block::default()
                .borders(Borders::BOTTOM)
                .border_style(Style::default().fg(app.theme.border)),
        );
    f.render_widget(tabs, chunks[1]);

    match app.settings_tab {
        SettingsTab::General => draw_general(f, app, chunks[2]),
        SettingsTab::Notifications => draw_notifications(f, app, chunks[2]),
        SettingsTab::Enrichment => draw_enrichment(f, app, chunks[2]),
    }

    let status_text = if app.settings_notif_form {
        if app.input_mode == InputMode::Typing {
            "-- INSERT -- [Enter/Ctrl+s] Save  [Esc] Stop typing".to_string()
        } else {
            "-- NORMAL -- [Enter] Edit/change  [Ctrl+s] Save  [Esc] Cancel".to_string()
        }
    } else if matches!(app.settings_tab, SettingsTab::Enrichment) {
        "-- NORMAL -- [1-9,0] Nav  [Tab] Tabs  [Space/e] Toggle  [t] Test provider  [r] Refresh  [?] Help  [q] Quit".to_string()
    } else if matches!(app.settings_tab, SettingsTab::Notifications) {
        "-- NORMAL -- [1-9,0] Nav  [Tab] Tabs  [j/k] Select  [Space] Toggle  [a/n] Add  [e] Edit  [d] Delete  [t] Test  [R] Retry  [l] Log scope  [r] Refresh  [?] Help  [q] Quit".to_string()
    } else {
        "-- NORMAL -- [1-9,0] Nav  [Tab] Tabs  [Left/Right] Theme  [c] Certs  [f] Auto-fetch  [i/j/e/o] Toggles  [s] Save  [?] Help  [q] Quit".to_string()
    };
    let status = Paragraph::new(status_text).style(Style::default().fg(app.theme.muted));
    f.render_widget(status, chunks[3]);

    // Draw notification form overlay if active
    if app.settings_notif_form {
        draw_notif_form(f, app);
    }
}

fn draw_general(f: &mut Frame, app: &mut App, area: ratatui::layout::Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // theme
            Constraint::Length(3), // retention
            Constraint::Length(3), // preview
            Constraint::Length(3), // ioc
            Constraint::Length(3), // enrichment
            Constraint::Length(3), // network
            Constraint::Length(3), // auto fetch
            Constraint::Length(5), // help
        ])
        .split(area);

    let theme_names = crate::theme::theme_names().join(", ");
    let theme_text = format!(
        "Theme: {} (available: {})",
        app.settings_theme_name, theme_names
    );
    let theme_para = Paragraph::new(theme_text).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(app.theme.border)),
    );
    f.render_widget(theme_para, chunks[0]);

    let retention_text = format!("Alert retention: {} days", app.settings_retention_days);
    let retention_para = Paragraph::new(retention_text).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(app.theme.border)),
    );
    f.render_widget(retention_para, chunks[1]);

    let preview = if let Some(count) = app.settings_cleanup_preview {
        format!("Cleanup preview: {} alerts will be deleted", count)
    } else {
        "Press [p] to preview cleanup".to_string()
    };
    let preview_para = Paragraph::new(preview).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(app.theme.border)),
    );
    f.render_widget(preview_para, chunks[2]);

    let ioc_text = format!(
        "IOC extraction: {} | Raw JSON: {} | Max indicators/content: {}",
        if app.config.ioc.enabled {
            "enabled"
        } else {
            "disabled"
        },
        if app.config.ioc.extract_from_raw_json {
            "enabled"
        } else {
            "disabled"
        },
        app.config.ioc.max_indicators_per_content_item
    );
    let ioc_para = Paragraph::new(ioc_text).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(app.theme.border)),
    );
    f.render_widget(ioc_para, chunks[3]);

    let enrichment_text = format!(
        "Enrichment queueing: {} | Only alert indicators: {}",
        if app.config.enrichment.enabled {
            "enabled"
        } else {
            "disabled"
        },
        if app.config.enrichment.enrich_only_alert_indicators {
            "yes"
        } else {
            "no"
        }
    );
    let enrichment_para = Paragraph::new(enrichment_text).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(app.theme.border)),
    );
    f.render_widget(enrichment_para, chunks[4]);

    let network_text = format!("TLS trust store: {}", app.settings_tls_trust_store.label());
    let network_para = Paragraph::new(network_text).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(app.theme.border)),
    );
    f.render_widget(network_para, chunks[5]);

    let auto_fetch_text = format!(
        "Auto fetch: {} | Fetch interval: {} min",
        if app.settings_auto_fetch_enabled {
            "enabled"
        } else {
            "disabled"
        },
        app.settings_auto_fetch_interval
    );
    let auto_fetch_para = Paragraph::new(auto_fetch_text).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(app.theme.border)),
    );
    f.render_widget(auto_fetch_para, chunks[6]);

    let help = Paragraph::new("Keys: [Left/Right/Space] Theme  [c] TLS trust  [-/+] Interval  [f] Auto-fetch  [i/j/e/o] Toggles  [p] Preview  [s] Save")
        .style(Style::default().fg(app.theme.muted))
        .alignment(ratatui::layout::Alignment::Center);
    f.render_widget(help, chunks[7]);
}

fn draw_notifications(f: &mut Frame, app: &mut App, area: ratatui::layout::Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    draw_notification_channels(f, app, chunks[0]);
    draw_notification_deliveries(f, app, chunks[1]);
}

fn draw_notification_channels(f: &mut Frame, app: &mut App, area: ratatui::layout::Rect) {
    let header = Row::new(vec![
        "Name",
        "Channel",
        "Min Crit",
        "Routing",
        "Last Delivery",
        "Enabled",
    ])
    .style(
        Style::default()
            .add_modifier(Modifier::BOLD)
            .fg(app.theme.primary),
    );

    let routing_width = area.width.saturating_sub(62).clamp(10, 24);
    let rows = app.settings_notifications.iter().map(|n| {
        let routing = n
            .parsed_routing()
            .map(|routing| routing.summary())
            .unwrap_or_else(|_| "Invalid".to_string());
        let (last_delivery, last_delivery_style) =
            last_delivery_label(app.settings_notif_latest_deliveries.get(&n.id), app.theme);
        Row::new(vec![
            Cell::from(n.name.as_str()),
            Cell::from(format!("{:?}", n.channel)),
            Cell::from(format!("{:?}", n.min_criticality)).style(Style::default().fg(
                crate::theme::criticality_color(app.theme, n.min_criticality),
            )),
            Cell::from(truncate_chars(&routing, routing_width.into())),
            Cell::from(last_delivery).style(last_delivery_style),
            Cell::from(if n.enabled { "✓" } else { "✗" }).style(Style::default().fg(
                if n.enabled {
                    app.theme.success
                } else {
                    app.theme.error
                },
            )),
        ])
        .style(Style::default().fg(app.theme.fg))
    });

    let mut table_state = TableState::default();
    table_state.select(Some(app.settings_notif_selected));

    let table = Table::new(
        rows,
        vec![
            Constraint::Min(8),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(routing_width),
            Constraint::Length(18),
            Constraint::Length(7),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .title("Channels")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(app.theme.border)),
    )
    .row_highlight_style(selected_style());
    f.render_stateful_widget(table, area, &mut table_state);
}

fn last_delivery_label(
    record: Option<&NotificationDeliveryRecord>,
    theme: &crate::theme::Theme,
) -> (String, Style) {
    let Some(record) = record else {
        return ("never".to_string(), Style::default().fg(theme.muted));
    };
    match record.status {
        DeliveryStatus::Sent => {
            let at = record
                .delivered_at
                .or(record.last_attempt_at)
                .unwrap_or(record.updated_at);
            (
                format!("sent {}", at.format("%H:%M")),
                Style::default().fg(theme.success),
            )
        }
        DeliveryStatus::Retrying => (
            format!("retrying {}/{}", record.attempt_count, record.max_attempts),
            Style::default().fg(theme.warning),
        ),
        DeliveryStatus::Failed => {
            let label = match record.response_code {
                Some(code) => format!("failed {code}"),
                None => "failed".to_string(),
            };
            (label, Style::default().fg(theme.error))
        }
        DeliveryStatus::Pending => ("pending".to_string(), Style::default().fg(theme.muted)),
        DeliveryStatus::Sending => ("sending".to_string(), Style::default().fg(theme.muted)),
    }
}

fn delivery_status_color(
    theme: &crate::theme::Theme,
    status: DeliveryStatus,
) -> ratatui::style::Color {
    match status {
        DeliveryStatus::Sent => theme.success,
        DeliveryStatus::Retrying => theme.warning,
        DeliveryStatus::Failed => theme.error,
        DeliveryStatus::Pending | DeliveryStatus::Sending => theme.muted,
    }
}

fn draw_notification_deliveries(f: &mut Frame, app: &mut App, area: ratatui::layout::Rect) {
    let header = Row::new(vec![
        "Time",
        "Trigger",
        "Alert",
        "Status",
        "Attempts",
        "Code / Error",
    ])
    .style(
        Style::default()
            .add_modifier(Modifier::BOLD)
            .fg(app.theme.primary),
    );

    let rows: Vec<Row> = app
        .settings_notif_deliveries
        .iter()
        .map(|delivery| {
            let detail = match (delivery.response_code, delivery.error_message.as_deref()) {
                (Some(code), Some(error)) if !error.trim().is_empty() => format!(
                    "{code}: {}",
                    truncate_chars(&crate::feed::diagnostics::redact_diagnostic_text(error), 34)
                ),
                (Some(code), _) => code.to_string(),
                (None, Some(error)) => {
                    truncate_chars(&crate::feed::diagnostics::redact_diagnostic_text(error), 40)
                }
                (None, None) => "-".to_string(),
            };
            let alert_label = if let Some(title) = delivery.alert_title.as_deref() {
                truncate_chars(title, 30)
            } else if delivery.trigger_kind == DeliveryTriggerKind::Test {
                "test".to_string()
            } else if let Some(alert_id) = delivery.alert_id {
                format!("#{alert_id}")
            } else {
                "-".to_string()
            };
            Row::new(vec![
                Cell::from(delivery.created_at.format("%m-%d %H:%M").to_string()),
                Cell::from(delivery.trigger_kind.as_str()),
                Cell::from(alert_label),
                Cell::from(delivery.status.as_str())
                    .style(Style::default().fg(delivery_status_color(app.theme, delivery.status))),
                Cell::from(format!(
                    "{}/{}",
                    delivery.attempt_count, delivery.max_attempts
                )),
                Cell::from(detail),
            ])
            .style(Style::default().fg(app.theme.fg))
        })
        .collect();

    let title = if app.settings_notif_log_all {
        "Delivery Log (All) [l: Selected]"
    } else {
        "Delivery Log (Selected) [l: All]"
    };
    let table = Table::new(
        rows,
        vec![
            Constraint::Length(12),
            Constraint::Length(10),
            Constraint::Min(24),
            Constraint::Length(10),
            Constraint::Length(9),
            Constraint::Min(18),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(app.theme.border)),
    );
    f.render_widget(table, area);
}

fn draw_enrichment(f: &mut Frame, app: &mut App, area: ratatui::layout::Rect) {
    let header = Row::new(vec![
        "Provider",
        "Type",
        "Enabled",
        "Rate/min",
        "Supports",
        "Secret Ref",
    ])
    .style(
        Style::default()
            .add_modifier(Modifier::BOLD)
            .fg(app.theme.primary),
    );

    let rows = app.settings_enrichment_providers.iter().map(|provider| {
        let supports = provider
            .supports_types
            .iter()
            .map(|indicator_type| format!("{indicator_type:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        Row::new(vec![
            Cell::from(provider.name.as_str()),
            Cell::from(provider.provider_type.as_str()),
            Cell::from(if provider.enabled { "✓" } else { "✗" }).style(Style::default().fg(
                if provider.enabled {
                    app.theme.success
                } else {
                    app.theme.error
                },
            )),
            Cell::from(
                provider
                    .rate_limit_per_minute
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ),
            Cell::from(truncate_chars(&supports, 36)),
            Cell::from(provider.secret_ref.as_deref().unwrap_or("-")),
        ])
        .style(Style::default().fg(app.theme.fg))
    });

    let mut table_state = ratatui::widgets::TableState::default();
    table_state.select(Some(app.settings_enrichment_provider_selected));

    let table = Table::new(
        rows,
        vec![
            Constraint::Length(20),
            Constraint::Length(14),
            Constraint::Length(8),
            Constraint::Length(9),
            Constraint::Min(20),
            Constraint::Min(14),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .title("Enrichment Providers")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(app.theme.border)),
    )
    .row_highlight_style(selected_style());
    f.render_stateful_widget(table, area, &mut table_state);
}

fn notif_field_count(tab: NotificationFormTab) -> usize {
    match tab {
        NotificationFormTab::Channel => 5,
        NotificationFormTab::Routing => 6,
    }
}

fn draw_notif_form(f: &mut Frame, app: &App) {
    let area = f.area();
    let form_width = 72u16.min(area.width.saturating_sub(4)).max(54);
    let form_height = 24u16.min(area.height.saturating_sub(2)).max(18);
    let form_area = ratatui::layout::Rect {
        x: (area.width.saturating_sub(form_width)) / 2,
        y: (area.height.saturating_sub(form_height)) / 2,
        width: form_width,
        height: form_height,
    };

    f.render_widget(Clear, form_area);

    let title = if app.settings_notif_form_edit_id.is_some() {
        "Edit Notification"
    } else {
        "Add Notification"
    };
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(if app.input_mode == InputMode::Typing {
            app.theme.warning
        } else {
            app.theme.primary
        }));
    let inner = block.inner(form_area);
    f.render_widget(block, form_area);

    let tab = app.settings_notif_form_tab;
    let count = notif_field_count(tab);
    let field_height = if inner.height >= 2 + count as u16 * 3 {
        3
    } else {
        2
    };
    let rows = Layout::vertical(
        std::iter::once(Constraint::Length(1))
            .chain(std::iter::repeat_n(Constraint::Length(field_height), count))
            .chain(std::iter::once(Constraint::Min(1))),
    )
    .split(inner);
    let form = &app.settings_notif_form_data;
    let routing_title = if form.raw_invalid_routing_json.is_some() && !form.routing_touched {
        "[2] Routing (invalid JSON; edit to replace)"
    } else {
        "[2] Routing"
    };
    let tabs = Tabs::new(["[1] Channel", routing_title])
        .select(tab as usize)
        .style(Style::default().fg(app.theme.muted))
        .highlight_style(
            Style::default()
                .fg(app.theme.primary)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, rows[0]);

    match tab {
        NotificationFormTab::Channel => {
            draw_text_field(f, app, 0, "Name *", &form.name, rows[1]);
            draw_text_field(f, app, 1, "Config JSON", &form.config_json, rows[2]);
            draw_cycle_field(
                f,
                app,
                2,
                "Min Criticality",
                &form.min_criticality.to_string(),
                rows[3],
            );
            let enabled = if form.enabled { "Yes" } else { "No" };
            draw_toggle_field(f, app, 3, "Enabled", enabled, rows[4]);
            draw_cycle_field(f, app, 4, "Channel", &form.channel.to_string(), rows[5]);
        }
        NotificationFormTab::Routing => {
            draw_text_field(
                f,
                app,
                0,
                "Tags (any) · comma-separated",
                &form.require_any_tags,
                rows[1],
            );
            draw_text_field(
                f,
                app,
                1,
                "Exclude Tags · comma-separated",
                &form.exclude_tags,
                rows[2],
            );
            let kev = if form.require_cisa_kev { "Yes" } else { "No" };
            draw_toggle_field(f, app, 2, "Require CISA KEV", kev, rows[3]);
            draw_text_field(
                f,
                app,
                3,
                "Min Risk Score (0-100, optional)",
                &form.min_risk_score,
                rows[4],
            );
            draw_text_field(
                f,
                app,
                4,
                "Reputations · comma-separated",
                &form.reputations,
                rows[5],
            );
            draw_cycle_field(
                f,
                app,
                5,
                "Match Mode",
                &form.match_mode.to_string(),
                rows[6],
            );
        }
    }

    let help_text = if app.input_mode == InputMode::Typing {
        "[Tab] Field  [Enter] Save  [Esc] Cancel typing"
    } else if inner.width >= 70 {
        "[1/2] Tab  [Tab] Field  [s] Save non-text  [Ctrl+s] Save  [Esc] Cancel"
    } else {
        "[1/2] Tab  [Tab] Field  [Ctrl+s] Save  [Esc] Cancel"
    };
    let help = Paragraph::new(help_text).style(Style::default().fg(app.theme.muted));
    f.render_widget(help, rows[count + 1]);
}

fn field_borders(height: u16) -> Borders {
    if height < 3 {
        Borders::TOP | Borders::LEFT | Borders::RIGHT
    } else {
        Borders::ALL
    }
}

/// Draw a text input field with focus highlight and cursor
fn draw_text_field(
    f: &mut Frame,
    app: &App,
    field_idx: usize,
    label: &str,
    value: &str,
    area: ratatui::layout::Rect,
) {
    let is_focused = app.form_focus == field_idx;
    let border_color = if is_focused && app.input_mode == InputMode::Typing {
        app.theme.warning
    } else if is_focused {
        app.theme.primary
    } else {
        app.theme.border
    };
    let block = Block::default()
        .title(label)
        .borders(field_borders(area.height))
        .border_style(Style::default().fg(border_color));

    let mut line = ratatui::text::Line::from(value);
    let mut scroll = 0;
    if is_focused && app.input_mode == InputMode::Typing {
        line.push_span("_");
        scroll = line.width().saturating_sub(block.inner(area).width.into());
    }

    let para = Paragraph::new(line)
        .scroll((0, scroll as u16))
        .block(block)
        .style(Style::default().fg(app.theme.fg));
    f.render_widget(para, area);
}

/// Draw a toggle field with focus highlight
fn draw_toggle_field(
    f: &mut Frame,
    app: &App,
    field_idx: usize,
    label: &str,
    value: &str,
    area: ratatui::layout::Rect,
) {
    let is_focused = app.form_focus == field_idx;
    let border_color = if is_focused {
        app.theme.primary
    } else {
        app.theme.border
    };
    let block = Block::default()
        .title(format!("{} (Space to toggle)", label))
        .borders(field_borders(area.height))
        .border_style(Style::default().fg(border_color));
    let para = Paragraph::new(value).block(block).style(
        Style::default()
            .fg(if is_focused {
                app.theme.highlight
            } else {
                app.theme.fg
            })
            .add_modifier(if is_focused {
                Modifier::BOLD
            } else {
                Modifier::empty()
            }),
    );
    f.render_widget(para, area);
}

/// Draw a cycle field with focus highlight
fn draw_cycle_field(
    f: &mut Frame,
    app: &App,
    field_idx: usize,
    label: &str,
    value: &str,
    area: ratatui::layout::Rect,
) {
    let is_focused = app.form_focus == field_idx;
    let border_color = if is_focused {
        app.theme.primary
    } else {
        app.theme.border
    };
    let block = Block::default()
        .title(format!("{} (← → to cycle)", label))
        .borders(field_borders(area.height))
        .border_style(Style::default().fg(border_color));
    let para = Paragraph::new(value).block(block).style(
        Style::default()
            .fg(if is_focused {
                app.theme.highlight
            } else {
                app.theme.fg
            })
            .add_modifier(if is_focused {
                Modifier::BOLD
            } else {
                Modifier::empty()
            }),
    );
    f.render_widget(para, area);
}

pub fn handle_key(app: &mut App, key: KeyEvent) {
    if app.settings_notif_form {
        handle_notif_form_key(app, key);
        return;
    }

    if matches!(app.settings_tab, SettingsTab::Enrichment) {
        handle_enrichment_key(app, key);
        if !matches!(key.code, KeyCode::Tab | KeyCode::BackTab) {
            return;
        }
    }

    if matches!(app.settings_tab, SettingsTab::Notifications) {
        handle_notifications_key(app, key);
        if !matches!(key.code, KeyCode::Tab | KeyCode::BackTab) {
            return;
        }
    }

    match key.code {
        KeyCode::Tab | KeyCode::BackTab => {
            app.settings_tab = match app.settings_tab {
                SettingsTab::General => SettingsTab::Notifications,
                SettingsTab::Notifications => SettingsTab::Enrichment,
                SettingsTab::Enrichment => SettingsTab::General,
            };
        }
        KeyCode::Right | KeyCode::Char(' ') if matches!(app.settings_tab, SettingsTab::General) => {
            cycle_theme(app, true);
        }
        KeyCode::Left if matches!(app.settings_tab, SettingsTab::General) => {
            cycle_theme(app, false);
        }
        KeyCode::Char('i') if matches!(app.settings_tab, SettingsTab::General) => {
            app.config.ioc.enabled = !app.config.ioc.enabled;
            restart_auto_fetch_if_active(app);
        }
        KeyCode::Char('j') if matches!(app.settings_tab, SettingsTab::General) => {
            app.config.ioc.extract_from_raw_json = !app.config.ioc.extract_from_raw_json;
            restart_auto_fetch_if_active(app);
        }
        KeyCode::Char('e') if matches!(app.settings_tab, SettingsTab::General) => {
            app.config.enrichment.enabled = !app.config.enrichment.enabled;
            restart_auto_fetch_if_active(app);
        }
        KeyCode::Char('o') if matches!(app.settings_tab, SettingsTab::General) => {
            app.config.enrichment.enrich_only_alert_indicators =
                !app.config.enrichment.enrich_only_alert_indicators;
            restart_auto_fetch_if_active(app);
        }
        KeyCode::Char('c') if matches!(app.settings_tab, SettingsTab::General) => {
            app.settings_tls_trust_store.toggle();
            app.set_notification(
                format!("TLS trust store: {}", app.settings_tls_trust_store.label()),
                crate::types::NotificationType::Info,
            );
        }
        KeyCode::Char('f') if matches!(app.settings_tab, SettingsTab::General) => {
            app.settings_auto_fetch_enabled = !app.settings_auto_fetch_enabled;
            if app.settings_auto_fetch_enabled {
                app.start_auto_fetch();
                app.set_notification(
                    "Auto-fetch enabled".to_string(),
                    crate::types::NotificationType::Success,
                );
            } else {
                app.stop_auto_fetch();
                app.set_notification(
                    "Auto-fetch disabled".to_string(),
                    crate::types::NotificationType::Info,
                );
            }
        }
        KeyCode::Char('+') | KeyCode::Char('=')
            if matches!(app.settings_tab, SettingsTab::General)
                && app.settings_auto_fetch_interval < 60 =>
        {
            app.settings_auto_fetch_interval += 5;
            if app.settings_auto_fetch_enabled {
                app.restart_auto_fetch();
            }
            app.set_notification(
                format!(
                    "Auto-fetch interval: {} min",
                    app.settings_auto_fetch_interval
                ),
                crate::types::NotificationType::Info,
            );
        }
        KeyCode::Char('-')
            if matches!(app.settings_tab, SettingsTab::General)
                && app.settings_auto_fetch_interval > 5 =>
        {
            app.settings_auto_fetch_interval -= 5;
            if app.settings_auto_fetch_enabled {
                app.restart_auto_fetch();
            }
            app.set_notification(
                format!(
                    "Auto-fetch interval: {} min",
                    app.settings_auto_fetch_interval
                ),
                crate::types::NotificationType::Info,
            );
        }
        KeyCode::Char('p') => {
            if let Some(cutoff) = chrono::Utc::now()
                .checked_sub_signed(chrono::Duration::days(app.settings_retention_days as i64))
            {
                let count = app.db.count_old_alerts(cutoff).unwrap_or(0);
                app.settings_cleanup_preview = Some(count);
            }
        }
        KeyCode::Char('x') => {
            if let Some(count) = app.settings_cleanup_preview {
                if let Some(cutoff) = chrono::Utc::now()
                    .checked_sub_signed(chrono::Duration::days(app.settings_retention_days as i64))
                {
                    app.show_confirm = Some(ConfirmDialog::DeleteOldAlerts { cutoff, count });
                }
            }
        }
        KeyCode::Char('s') => {
            let tls_trust_store_changed =
                app.config.network.tls_trust_store != app.settings_tls_trust_store;
            app.config.theme = app.settings_theme_name.clone();
            app.config.alert_retention_days = app.settings_retention_days;
            app.config.network.tls_trust_store = app.settings_tls_trust_store;
            app.config.auto_fetch.enabled = app.settings_auto_fetch_enabled;
            app.config.auto_fetch.interval_minutes = app.settings_auto_fetch_interval;
            app.theme = crate::theme::get_runtime_theme(&app.config.theme);
            if tls_trust_store_changed && app.settings_auto_fetch_enabled {
                app.restart_auto_fetch();
            }
            let _ = crate::config::save_app_config(&app.paths.config_file, &app.config);
            app.set_notification("Settings saved".to_string(), NotificationType::Success);
        }
        _ => {}
    }
}

fn handle_notifications_key(app: &mut App, key: KeyEvent) {
    if let Some(motion) = motion_from_key(key, &mut app.pending_g) {
        app.settings_notif_selected = move_selection(
            app.settings_notif_selected,
            app.settings_notifications.len(),
            motion,
        );
        app.refresh_notification_deliveries();
        return;
    }

    match key.code {
        KeyCode::Char('a') | KeyCode::Char('n') => {
            app.settings_notif_form = true;
            app.settings_notif_form_tab = NotificationFormTab::Channel;
            app.settings_notif_form_data = NotificationForm {
                name: String::new(),
                channel: NotificationChannel::Email,
                config_json: crate::notify::default_config_template(NotificationChannel::Email),
                enabled: true,
                min_criticality: Criticality::Low,
                ..NotificationForm::default()
            };
            app.settings_notif_form_edit_id = None;
            app.form_focus = 0;
            app.input_mode = InputMode::Normal;
        }
        KeyCode::Char('e') => {
            if let Some(notification) = app.settings_notifications.get(app.settings_notif_selected)
            {
                let (routing, raw_invalid_routing_json) = match notification.parsed_routing() {
                    Ok(routing) => (routing, None),
                    Err(_) => (
                        NotificationRouting::default(),
                        notification.routing_json.clone(),
                    ),
                };
                app.settings_notif_form_tab = NotificationFormTab::Channel;
                app.settings_notif_form_data = NotificationForm {
                    name: notification.name.clone(),
                    channel: notification.channel,
                    config_json: notification.config_json.clone(),
                    enabled: notification.enabled,
                    min_criticality: notification.min_criticality,
                    require_any_tags: format_csv_list(&routing.require_any_tags),
                    exclude_tags: format_csv_list(&routing.exclude_tags),
                    require_cisa_kev: routing.require_cisa_kev,
                    min_risk_score: routing
                        .min_risk_score
                        .map(|v| v.to_string())
                        .unwrap_or_default(),
                    reputations: format_csv_list(&routing.reputations),
                    match_mode: routing.match_mode,
                    base_routing: routing,
                    raw_invalid_routing_json,
                    routing_touched: false,
                };
                app.settings_notif_form_edit_id = Some(notification.id);
                app.settings_notif_form = true;
                app.form_focus = 0;
                app.input_mode = InputMode::Normal;
                if app
                    .settings_notif_form_data
                    .raw_invalid_routing_json
                    .is_some()
                {
                    app.set_notification(
                        "Stored routing JSON is invalid; edit Routing to repair or leave unchanged"
                            .into(),
                        NotificationType::Warning,
                    );
                }
            }
        }
        KeyCode::Char('d') => {
            if let Some(notification) = app.settings_notifications.get(app.settings_notif_selected)
            {
                app.show_confirm = Some(ConfirmDialog::DeleteNotification {
                    id: notification.id,
                    name: notification.name.clone(),
                });
            }
        }
        KeyCode::Char(' ') => {
            if let Some(notification) = app
                .settings_notifications
                .get(app.settings_notif_selected)
                .cloned()
            {
                let update = crate::db::NotificationUpdate {
                    enabled: Some(!notification.enabled),
                    ..crate::db::NotificationUpdate::default()
                };
                match app.db.update_notification(notification.id, &update) {
                    Ok(()) => {
                        app.refresh_settings();
                        let state = if notification.enabled {
                            "disabled"
                        } else {
                            "enabled"
                        };
                        app.set_notification(
                            format!("Notification '{}' {}", notification.name, state),
                            NotificationType::Success,
                        );
                    }
                    Err(_) => app.set_notification(
                        format!("Unable to update notification '{}'", notification.name),
                        NotificationType::Error,
                    ),
                }
            }
        }
        KeyCode::Char('t') => {
            if let Some(notification) = app
                .settings_notifications
                .get(app.settings_notif_selected)
                .cloned()
            {
                app.spawn_test_notification(notification);
            }
        }
        KeyCode::Char('R') => {
            let filter_id = if app.settings_notif_log_all {
                None
            } else {
                app.settings_notifications
                    .get(app.settings_notif_selected)
                    .map(|notification| notification.id)
            };
            app.retry_failed_notifications(filter_id);
        }
        KeyCode::Char('l') => {
            app.settings_notif_log_all = !app.settings_notif_log_all;
            app.refresh_notification_deliveries();
        }
        KeyCode::Char('r') => app.refresh_settings(),
        _ => {}
    }
}

fn handle_enrichment_key(app: &mut App, key: KeyEvent) {
    if let Some(motion) = motion_from_key(key, &mut app.pending_g) {
        app.settings_enrichment_provider_selected = move_selection(
            app.settings_enrichment_provider_selected,
            app.settings_enrichment_providers.len(),
            motion,
        );
        return;
    }

    match key.code {
        KeyCode::Char(' ') | KeyCode::Char('e') => {
            if let Some(provider) = app
                .settings_enrichment_providers
                .get(app.settings_enrichment_provider_selected)
                .cloned()
            {
                match app
                    .db
                    .set_enrichment_provider_enabled(&provider.name, !provider.enabled)
                {
                    Ok(()) => {
                        app.refresh_settings();
                        app.refresh_enrichment_queue();
                        let state = if provider.enabled {
                            "disabled"
                        } else {
                            "enabled"
                        };
                        app.set_notification(
                            format!("Provider {} {state}", provider.name),
                            NotificationType::Success,
                        );
                    }
                    Err(_) => app.set_notification(
                        format!("Unable to update provider {}", provider.name),
                        NotificationType::Error,
                    ),
                }
            }
        }
        KeyCode::Char('t') => {
            if let Some(provider) = app
                .settings_enrichment_providers
                .get(app.settings_enrichment_provider_selected)
            {
                match provider_health_message(provider, &app.paths.data_dir) {
                    Ok(message) => app.set_notification(message, NotificationType::Success),
                    Err(message) => app.set_notification(message, NotificationType::Warning),
                }
            }
        }
        KeyCode::Char('r') => app.refresh_settings(),
        _ => {}
    }
}

fn provider_health_message(
    provider: &crate::db::EnrichmentProviderRecord,
    data_dir: &std::path::Path,
) -> std::result::Result<String, String> {
    match provider.provider_type.as_str() {
        "cisa_kev" => {
            let path = data_dir.join("cisa-kev.json");
            if !path.exists() {
                return Err(format!("CISA KEV cache not installed: {}", path.display()));
            }
            sentinel_enrichment::CisaKevProvider::from_json_file(&path)
                .map(|_| format!("CISA KEV cache is valid: {}", path.display()))
                .map_err(|e| format!("CISA KEV cache failed validation: {}", e))
        }
        "urlhaus" => {
            if provider
                .secret_ref
                .as_deref()
                .is_some_and(|secret_ref| secret_ref.starts_with("env:"))
            {
                let env_name = provider
                    .secret_ref
                    .as_deref()
                    .unwrap_or_default()
                    .trim_start_matches("env:");
                if std::env::var(env_name).is_ok() {
                    Ok(format!(
                        "URLHaus Auth-Key environment variable {env_name} is set"
                    ))
                } else {
                    Err(format!(
                        "URLHaus Auth-Key environment variable {env_name} is not set"
                    ))
                }
            } else if provider
                .secret_ref
                .as_deref()
                .is_some_and(|value| !value.is_empty())
            {
                Ok("URLHaus Auth-Key is configured in provider secret_ref".into())
            } else {
                Err("URLHaus Auth-Key is required; set secret_ref to env:URLHAUS_AUTH_KEY".into())
            }
        }
        _ => Err(format!(
            "No local health check available for {}",
            provider.name
        )),
    }
}

fn restart_auto_fetch_if_active(app: &mut App) {
    if app.settings_auto_fetch_enabled || app.auto_fetcher.is_some() {
        app.restart_auto_fetch();
    }
}

fn cycle_theme(app: &mut App, forward: bool) {
    let names = crate::theme::theme_names();
    let idx = names
        .iter()
        .position(|name| *name == app.settings_theme_name)
        .unwrap_or(0);
    let next = if forward {
        (idx + 1) % names.len()
    } else if idx == 0 {
        names.len() - 1
    } else {
        idx - 1
    };
    app.settings_theme_name = names[next].to_string();
    app.theme = crate::theme::get_runtime_theme(&app.settings_theme_name);
}

fn truncate_chars(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        value.to_string()
    } else {
        format!(
            "{}...",
            value
                .chars()
                .take(max.saturating_sub(3))
                .collect::<String>()
        )
    }
}

fn close_notif_form(app: &mut App) {
    app.settings_notif_form = false;
    app.settings_notif_form_tab = NotificationFormTab::Channel;
    app.settings_notif_form_data = NotificationForm::default();
    app.settings_notif_form_edit_id = None;
    app.input_mode = InputMode::Normal;
    app.form_focus = 0;
}

fn handle_notif_form_key(app: &mut App, key: KeyEvent) {
    use NotificationFormTab::{Channel, Routing};

    let tab = app.settings_notif_form_tab;
    let typing = app.input_mode == InputMode::Typing;
    match key.code {
        KeyCode::Char('s') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            return submit_notif_form(app);
        }
        KeyCode::Tab | KeyCode::BackTab => {
            let count = notif_field_count(tab);
            let step = if key.code == KeyCode::Tab {
                1
            } else {
                count - 1
            };
            app.form_focus = (app.form_focus + step) % count;
            app.input_mode = InputMode::Normal;
            return;
        }
        KeyCode::Esc if !typing => return close_notif_form(app),
        KeyCode::Esc => {
            app.input_mode = InputMode::Normal;
            return;
        }
        KeyCode::Enter if typing => return submit_notif_form(app),
        KeyCode::Char(c @ ('1' | '2' | '[' | ']')) if !typing => {
            app.settings_notif_form_tab = match c {
                '1' => Channel,
                '2' => Routing,
                _ if tab == Channel => Routing,
                _ => Channel,
            };
            app.form_focus = 0;
            return;
        }
        _ => {}
    }

    let form = &mut app.settings_notif_form_data;
    let text = match (tab, app.form_focus) {
        (Channel, 0) => Some(&mut form.name),
        (Channel, 1) => Some(&mut form.config_json),
        (Routing, 0) => Some(&mut form.require_any_tags),
        (Routing, 1) => Some(&mut form.exclude_tags),
        (Routing, 3) => Some(&mut form.min_risk_score),
        (Routing, 4) => Some(&mut form.reputations),
        _ => None,
    };
    if let Some(text) = text {
        match key.code {
            KeyCode::Enter | KeyCode::Char('i') if !typing => app.input_mode = InputMode::Typing,
            KeyCode::Backspace if typing => {
                if text.pop().is_some() && tab == Routing {
                    form.routing_touched = true;
                }
            }
            KeyCode::Char(c) => {
                app.input_mode = InputMode::Typing;
                text.push(c);
                form.routing_touched |= tab == Routing;
            }
            _ => {}
        }
        return;
    }

    match key.code {
        KeyCode::Char('s') => submit_notif_form(app),
        KeyCode::Left | KeyCode::Right | KeyCode::Enter | KeyCode::Char(' ') => {
            let forward = key.code != KeyCode::Left;
            form.routing_touched |= tab == Routing;
            match (tab, app.form_focus) {
                (Channel, 2) => cycle_criticality(&mut form.min_criticality, forward),
                (Channel, 3) => form.enabled = !form.enabled,
                (Channel, 4) => cycle_notif_channel(app, forward),
                (Routing, 2) => form.require_cisa_kev = !form.require_cisa_kev,
                (Routing, 5) => {
                    form.match_mode = match form.match_mode {
                        RoutingMatchMode::All => RoutingMatchMode::Any,
                        RoutingMatchMode::Any => RoutingMatchMode::All,
                    };
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn cycle_criticality(crit: &mut Criticality, forward: bool) {
    let variants = [
        Criticality::Low,
        Criticality::Medium,
        Criticality::High,
        Criticality::Critical,
    ];
    let idx = variants.iter().position(|&v| v == *crit).unwrap_or(0);
    let new_idx = if forward {
        (idx + 1) % variants.len()
    } else {
        if idx == 0 {
            variants.len() - 1
        } else {
            idx - 1
        }
    };
    *crit = variants[new_idx];
}

const NOTIFICATION_CHANNELS: [NotificationChannel; 7] = [
    NotificationChannel::Email,
    NotificationChannel::Webhook,
    NotificationChannel::Discord,
    NotificationChannel::Slack,
    NotificationChannel::Teams,
    NotificationChannel::Ntfy,
    NotificationChannel::Matrix,
];

fn cycle_notif_channel(app: &mut App, forward: bool) {
    let form = &mut app.settings_notif_form_data;
    let follows_template = form.config_json.trim().is_empty()
        || NOTIFICATION_CHANNELS
            .iter()
            .any(|&channel| crate::notify::default_config_template(channel) == form.config_json);
    cycle_channel(&mut form.channel, forward);
    if follows_template {
        form.config_json = crate::notify::default_config_template(form.channel);
    }
}

fn cycle_channel(channel: &mut NotificationChannel, forward: bool) {
    let idx = NOTIFICATION_CHANNELS
        .iter()
        .position(|v| v == channel)
        .expect("channel must be in the form's channel list");
    let count = NOTIFICATION_CHANNELS.len();
    let step = if forward { 1 } else { count - 1 };
    *channel = NOTIFICATION_CHANNELS[(idx + step) % count];
}

fn format_csv_list(values: &[String]) -> String {
    let mut text = String::new();
    for (i, value) in values.iter().enumerate() {
        if i != 0 {
            text.push_str(", ");
        }
        for c in value.chars() {
            if matches!(c, '\\' | ',') {
                text.push('\\');
            }
            text.push(c);
        }
    }
    text
}

fn parse_csv_list(value: &str) -> Vec<String> {
    let mut entries = Vec::new();
    let mut entry = String::new();
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if matches!(chars.peek(), Some('\\' | ',')) => entry.push(chars.next().unwrap()),
            ',' => {
                entry.truncate(entry.trim_end().len());
                if !entry.is_empty() {
                    entries.push(std::mem::take(&mut entry));
                }
            }
            c if entry.is_empty() && c.is_whitespace() => {}
            _ => entry.push(c),
        }
    }
    entry.truncate(entry.trim_end().len());
    if !entry.is_empty() {
        entries.push(entry);
    }
    entries
}

fn notif_routing_json(form: &NotificationForm) -> Result<Option<String>, String> {
    let min_risk_score = match form.min_risk_score.trim() {
        "" => None,
        score => match score.parse::<i64>() {
            Ok(value @ 0..=100) => Some(value),
            _ => return Err("Min Risk Score must be an integer from 0 to 100".into()),
        },
    };
    let mut routing = form.base_routing.clone();
    routing.require_any_tags = parse_csv_list(&form.require_any_tags);
    routing.exclude_tags = parse_csv_list(&form.exclude_tags);
    routing.require_cisa_kev = form.require_cisa_kev;
    routing.min_risk_score = min_risk_score;
    routing.reputations = parse_csv_list(&form.reputations);
    routing.match_mode = form.match_mode;
    if routing.is_empty() {
        return Ok(None);
    }
    serde_json::to_string(&routing)
        .map(Some)
        .map_err(|error| format!("Unable to save notification routing: {error}"))
}

fn submit_notif_form(app: &mut App) {
    let form = &app.settings_notif_form_data;
    let name = form.name.trim();
    if name.is_empty() {
        app.set_notification(
            "Notification name is required".to_string(),
            NotificationType::Error,
        );
        return;
    }
    if let Err(error) = crate::notify::validate_notification_config(form.channel, &form.config_json)
    {
        app.set_notification(
            format!(
                "Invalid notification configuration: {}",
                crate::feed::diagnostics::redact_diagnostic_text(&error)
            ),
            NotificationType::Error,
        );
        return;
    }

    let routing_json = if app.settings_notif_form_edit_id.is_none() || form.routing_touched {
        match notif_routing_json(form) {
            Ok(json) => Some(json),
            Err(message) => {
                app.set_notification(message, NotificationType::Error);
                return;
            }
        }
    } else {
        None
    };
    let res = if let Some(id) = app.settings_notif_form_edit_id {
        let update = crate::db::NotificationUpdate {
            name: Some(name.to_owned()),
            channel: Some(form.channel),
            config_json: Some(form.config_json.clone()),
            enabled: Some(form.enabled),
            min_criticality: Some(form.min_criticality),
            routing_json,
        };
        app.db.update_notification(id, &update)
    } else {
        let create = crate::db::NotificationCreate {
            name: name.to_owned(),
            channel: form.channel,
            config_json: form.config_json.clone(),
            enabled: form.enabled,
            min_criticality: form.min_criticality,
            routing_json: routing_json.flatten(),
        };
        app.db.create_notification(&create).map(|_| ())
    };
    match res {
        Ok(_) => {
            close_notif_form(app);
            app.refresh_settings();
            app.set_notification(
                "Notification saved".to_string(),
                crate::types::NotificationType::Success,
            );
        }
        Err(e) => app.set_notification(
            format!("Error: {}", e),
            crate::types::NotificationType::Error,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, EnrichmentProviderRecord, NotificationCreate};
    use chrono::Utc;
    use std::path::{Path, PathBuf};

    fn provider(provider_type: &str) -> EnrichmentProviderRecord {
        EnrichmentProviderRecord {
            id: 1,
            name: "test-provider".into(),
            provider_type: provider_type.into(),
            enabled: true,
            config_json: None,
            secret_ref: None,
            rate_limit_per_minute: None,
            supports_types: vec![sentinel_ioc::IndicatorType::Cve],
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn provider_with_secret(
        provider_type: &str,
        secret_ref: Option<&str>,
    ) -> EnrichmentProviderRecord {
        EnrichmentProviderRecord {
            secret_ref: secret_ref.map(str::to_string),
            ..provider(provider_type)
        }
    }

    #[test]
    fn provider_health_reports_missing_cisa_cache() {
        let dir = std::env::temp_dir().join(format!(
            "threatdeck-missing-cisa-cache-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let message = provider_health_message(&provider("cisa_kev"), &dir).unwrap_err();
        assert!(message.contains("not installed"));
    }

    #[test]
    fn provider_health_reports_missing_urlhaus_auth_key() {
        let message = provider_health_message(
            &provider_with_secret("urlhaus", Some("env:THREATDECK_TEST_MISSING_URLHAUS_KEY")),
            std::path::Path::new("/tmp"),
        )
        .unwrap_err();
        assert!(message.contains("not set"));
    }

    #[test]
    fn provider_health_reports_unsupported_provider() {
        let message = provider_health_message(&provider("unknown"), std::path::Path::new("/tmp"))
            .unwrap_err();
        assert!(message.contains("No local health check"));
    }

    fn settings_test_db_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "threatdeck-settings-{}-{}.db",
            name,
            std::process::id()
        ))
    }

    fn cleanup_db(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    fn setup_settings_app(name: &str) -> App {
        let path = settings_test_db_path(name);
        cleanup_db(&path);
        let db = Db::open(&path).expect("open test db");
        db.init_schema().expect("init test schema");
        let paths = crate::config::Paths {
            config_dir: PathBuf::new(),
            data_dir: PathBuf::new(),
            config_file: PathBuf::new(),
            db_file: path,
        };
        let mut app = App::new(db, crate::config::AppConfig::default(), paths);
        app.screen = Screen::Settings;
        app.settings_tab = SettingsTab::Notifications;
        app.refresh_settings();
        app
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn type_text(app: &mut App, text: &str) {
        for c in text.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    fn create_webhook_notification(app: &App, name: &str, url: &str) -> i64 {
        app.db
            .create_notification(&NotificationCreate {
                name: name.into(),
                channel: NotificationChannel::Webhook,
                config_json: serde_json::json!({"url": url, "headers": {}}).to_string(),
                enabled: true,
                min_criticality: Criticality::Low,
                routing_json: None,
            })
            .expect("create notification")
    }

    #[test]
    fn notification_list_navigates_toggles_and_deletes() {
        let mut app = setup_settings_app("notif-nav");
        let first = create_webhook_notification(&app, "First", "http://127.0.0.1:9/hook");
        let second = create_webhook_notification(&app, "Second", "http://127.0.0.1:9/hook");
        app.refresh_settings();
        assert_eq!(app.settings_notif_selected, 0);

        press(&mut app, KeyCode::Char('j'));
        assert_eq!(app.settings_notif_selected, 1);
        press(&mut app, KeyCode::Char('k'));
        assert_eq!(app.settings_notif_selected, 0);
        press(&mut app, KeyCode::Char('G'));
        assert_eq!(app.settings_notif_selected, 1);

        let was_enabled = app
            .settings_notifications
            .iter()
            .find(|notification| notification.id == second)
            .expect("second notification")
            .enabled;
        press(&mut app, KeyCode::Char(' '));
        let toggled = app
            .db
            .get_notification(second)
            .expect("get notification")
            .expect("notification exists");
        assert_eq!(toggled.enabled, !was_enabled);

        press(&mut app, KeyCode::Char('d'));
        match app.show_confirm.clone() {
            Some(ConfirmDialog::DeleteNotification { id, name }) => {
                assert_eq!(id, second);
                assert_eq!(name, "Second");
            }
            other => panic!("unexpected confirm dialog: {other:?}"),
        }
        app.confirm_action();
        assert!(app
            .db
            .get_notification(second)
            .expect("get deleted notification")
            .is_none());
        assert!(app
            .db
            .get_notification(first)
            .expect("get kept notification")
            .is_some());

        cleanup_db(&app.paths.db_file);
    }

    #[test]
    fn add_notification_form_autofills_template_and_keeps_custom_json() {
        let mut app = setup_settings_app("notif-form-template");
        press(&mut app, KeyCode::Char('a'));

        assert!(app.settings_notif_form);
        assert_eq!(
            app.settings_notif_form_data.channel,
            NotificationChannel::Email
        );
        assert_eq!(
            app.settings_notif_form_data.config_json,
            crate::notify::default_config_template(NotificationChannel::Email)
        );
        assert!(app.settings_notif_form_data.enabled);
        assert_eq!(
            app.settings_notif_form_data.min_criticality,
            Criticality::Low
        );

        press(&mut app, KeyCode::BackTab);
        for expected in [
            NotificationChannel::Webhook,
            NotificationChannel::Discord,
            NotificationChannel::Slack,
            NotificationChannel::Teams,
            NotificationChannel::Ntfy,
            NotificationChannel::Matrix,
            NotificationChannel::Email,
        ] {
            press(&mut app, KeyCode::Right);
            assert_eq!(app.settings_notif_form_data.channel, expected);
            assert_eq!(
                app.settings_notif_form_data.config_json,
                crate::notify::default_config_template(expected)
            );
        }

        let custom = r#"{"url":"http://127.0.0.1:9/custom","headers":{}}"#;
        app.settings_notif_form_data.config_json = custom.into();
        for expected in NOTIFICATION_CHANNELS.iter().rev() {
            press(&mut app, KeyCode::Left);
            assert_eq!(app.settings_notif_form_data.channel, *expected);
            assert_eq!(app.settings_notif_form_data.config_json, custom);
        }
        cleanup_db(&app.paths.db_file);
    }

    #[test]
    fn notification_routing_round_trips_through_tabs_and_preserves_advanced_filters() {
        let mut app = setup_settings_app("notif-routing-edit");
        let id = create_webhook_notification(&app, "Hook", "http://127.0.0.1:9/hook");
        app.db
            .update_notification(
                id,
                &crate::db::NotificationUpdate {
                    routing_json: Some(Some(r#"{"feed_ids":[17]}"#.into())),
                    ..Default::default()
                },
            )
            .unwrap();
        app.refresh_settings();
        press(&mut app, KeyCode::Char('e'));
        press(&mut app, KeyCode::Tab);
        for (key, tab) in [
            ('2', NotificationFormTab::Routing),
            ('1', NotificationFormTab::Channel),
            ('[', NotificationFormTab::Routing),
            (']', NotificationFormTab::Channel),
            ('2', NotificationFormTab::Routing),
        ] {
            press(&mut app, KeyCode::Char(key));
            assert_eq!(app.screen, Screen::Settings);
            assert_eq!(app.settings_notif_form_tab, tab);
            assert_eq!(app.form_focus, 0);
        }
        press(&mut app, KeyCode::BackTab);
        assert_eq!(app.form_focus, 5);
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "Ransomware Gang, , APT,");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "sandbox, Internal ");
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "80");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "Malicious,KnownRansomware");
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Right);
        press(&mut app, KeyCode::Char('s'));
        assert!(!app.settings_notif_form);

        let stored = app.db.get_notification(id).unwrap().unwrap();
        let expected = NotificationRouting {
            require_any_tags: vec!["Ransomware Gang".into(), "APT".into()],
            exclude_tags: vec!["sandbox".into(), "Internal".into()],
            feed_ids: vec![17],
            require_cisa_kev: true,
            min_risk_score: Some(80),
            reputations: vec!["Malicious".into(), "KnownRansomware".into()],
            match_mode: RoutingMatchMode::Any,
            ..Default::default()
        };
        assert_eq!(stored.parsed_routing().unwrap(), expected);
        press(&mut app, KeyCode::Char('e'));
        assert_eq!(app.settings_notif_form_tab, NotificationFormTab::Channel);
        let form = &app.settings_notif_form_data;
        assert_eq!(form.name, "Hook");
        assert_eq!(form.channel, NotificationChannel::Webhook);
        assert_eq!(form.require_any_tags, "Ransomware Gang, APT");
        assert_eq!(form.exclude_tags, "sandbox, Internal");
        assert!(form.require_cisa_kev);
        assert_eq!(form.min_risk_score, "80");
        assert_eq!(form.reputations, "Malicious, KnownRansomware");
        assert_eq!(form.match_mode, RoutingMatchMode::Any);
        assert_eq!(form.base_routing, expected);
        press(&mut app, KeyCode::Char('2'));
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.settings_notif_form_tab, NotificationFormTab::Channel);
        assert!(!app.settings_notif_form);
        assert!(app.settings_notif_form_edit_id.is_none());
        assert!(app.settings_notif_form_data.base_routing.is_empty());
        cleanup_db(&app.paths.db_file);
    }

    #[test]
    fn notification_edit_preserves_untouched_routes_and_repairs_only_on_change() {
        let mut app = setup_settings_app("notif-routing-preserve");
        let id = create_webhook_notification(&app, "Hook", "http://127.0.0.1:9/hook");
        for (json, invalid) in [
            (r#"{"require_cisa_key":true}"#, true),
            (
                r#"{"exclude_tags":["Internal, Test"],"require_any_tags":["A\\B,C"],"reputations":["Risk, High"]}"#,
                false,
            ),
        ] {
            app.db
                .update_notification(
                    id,
                    &crate::db::NotificationUpdate {
                        routing_json: Some(Some(json.into())),
                        ..Default::default()
                    },
                )
                .unwrap();
            app.refresh_settings();
            press(&mut app, KeyCode::Char('e'));
            if invalid {
                assert!(matches!(
                    app.notification.as_ref(),
                    Some((message, NotificationType::Warning)) if message.contains("invalid")
                ));
            }
            let name = format!("{}!", app.settings_notif_form_data.name);
            press(&mut app, KeyCode::Char('!'));
            press(&mut app, KeyCode::Enter);
            let stored = app.db.get_notification(id).unwrap().unwrap();
            assert_eq!(stored.name, name);
            assert_eq!(stored.routing_json.as_deref(), Some(json));

            press(&mut app, KeyCode::Char('e'));
            press(&mut app, KeyCode::Char('2'));
            press(&mut app, KeyCode::Tab);
            press(&mut app, KeyCode::Tab);
            press(&mut app, KeyCode::Char(' '));
            press(&mut app, KeyCode::Char('s'));
            let updated = app.db.get_notification(id).unwrap().unwrap();
            let mut expected = stored.parsed_routing().unwrap_or_default();
            expected.require_cisa_kev = true;
            assert_eq!(updated.parsed_routing().unwrap(), expected);
        }
        cleanup_db(&app.paths.db_file);
    }

    #[test]
    fn notification_modal_fits_both_tabs_and_help_at_80_by_24() {
        use ratatui::{backend::TestBackend, Terminal};

        let mut app = setup_settings_app("notif-modal-size");
        press(&mut app, KeyCode::Char('a'));
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        for (key, field) in [('1', "Min Criticality"), ('2', "Match Mode")] {
            press(&mut app, KeyCode::Char(key));
            terminal.draw(|f| draw_notif_form(f, &app)).unwrap();
            let rows: Vec<String> = terminal
                .backend()
                .buffer()
                .content()
                .chunks_exact(80)
                .map(|row| row.iter().map(|cell| cell.symbol()).collect())
                .collect();
            let header = rows
                .iter()
                .position(|row| row.contains("[1] Channel") && row.contains("[2] Routing"))
                .unwrap();
            let field_row = rows.iter().position(|row| row.contains(field)).unwrap();
            let footer = rows
                .iter()
                .position(|row| {
                    row.contains(
                        "[1/2] Tab  [Tab] Field  [s] Save non-text  [Ctrl+s] Save  [Esc] Cancel",
                    )
                })
                .unwrap();
            assert!(header < field_row && field_row < footer && footer < 24);
        }
        cleanup_db(&app.paths.db_file);
    }

    #[test]
    fn notification_routing_rejects_invalid_risk_scores() {
        let mut app = setup_settings_app("notif-routing-score");
        press(&mut app, KeyCode::Char('a'));
        type_text(&mut app, "Risk");
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('2'));
        for _ in 0..3 {
            press(&mut app, KeyCode::Tab);
        }
        for score in ["150", "abc", "-1"] {
            press(&mut app, KeyCode::Enter);
            type_text(&mut app, score);
            press(&mut app, KeyCode::Enter);
            assert!(app.settings_notif_form);
            assert!(matches!(
                app.notification.as_ref(),
                Some((message, NotificationType::Error)) if message.contains("Min Risk Score")
            ));
            assert!(app.db.list_notifications().unwrap().is_empty());
            for _ in score.chars() {
                press(&mut app, KeyCode::Backspace);
            }
            press(&mut app, KeyCode::Esc);
        }
        cleanup_db(&app.paths.db_file);
    }

    #[test]
    fn clearing_notification_routing_on_edit_sets_sql_null() {
        let mut app = setup_settings_app("notif-routing-clear");
        press(&mut app, KeyCode::Char('n'));
        type_text(&mut app, "soc");
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('2'));
        type_text(&mut app, "APT");
        let save = KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL);
        app.handle_key(save);

        let stored = app.db.list_notifications().unwrap().pop().unwrap();
        assert_eq!(stored.name, "soc");
        assert_eq!(stored.parsed_routing().unwrap().require_any_tags, ["APT"]);
        press(&mut app, KeyCode::Char('e'));
        press(&mut app, KeyCode::Char('2'));
        press(&mut app, KeyCode::Enter);
        for _ in 0..3 {
            press(&mut app, KeyCode::Backspace);
        }
        press(&mut app, KeyCode::Esc);
        app.handle_key(save);
        assert!(!app.settings_notif_form);
        let updated = app.db.get_notification(stored.id).unwrap().unwrap();
        assert_eq!(updated.routing_json, None);
        cleanup_db(&app.paths.db_file);
    }

    #[test]
    fn notification_form_validation_rejects_invalid_values() {
        let mut app = setup_settings_app("notif-form-validation");
        press(&mut app, KeyCode::Char('n'));

        app.settings_notif_form_data.name = "Bad config".into();
        app.settings_notif_form_data.config_json = "not-json".into();
        submit_notif_form(&mut app);
        assert!(
            app.settings_notif_form,
            "modal stays open on invalid config"
        );
        assert!(app
            .db
            .list_notifications()
            .expect("list notifications")
            .is_empty());
        match app.notification.as_ref() {
            Some((message, NotificationType::Error)) => {
                assert!(message.contains("Invalid notification configuration"));
            }
            other => panic!("expected error toast, got {other:?}"),
        }

        app.settings_notif_form_data.name = "   ".into();
        app.settings_notif_form_data.config_json =
            crate::notify::default_config_template(NotificationChannel::Email);
        submit_notif_form(&mut app);
        assert!(app.settings_notif_form, "modal stays open on empty name");
        assert!(app
            .db
            .list_notifications()
            .expect("list notifications")
            .is_empty());

        app.settings_notif_form_data.name = "Hook".into();
        app.settings_notif_form_data.channel = NotificationChannel::Webhook;
        app.settings_notif_form_data.config_json =
            r#"{"url":"http://127.0.0.1:9/hook","headers":{}}"#.into();
        submit_notif_form(&mut app);
        assert!(!app.settings_notif_form, "valid form closes the modal");
        let notifications = app.db.list_notifications().expect("list notifications");
        assert_eq!(notifications.len(), 1);
        assert_eq!(notifications[0].name, "Hook");

        cleanup_db(&app.paths.db_file);
    }

    #[test]
    fn test_key_dispatches_and_records_test_delivery() {
        let (addr, server) =
            crate::http::test_support::spawn_one_shot_server(crate::http::test_support::response(
                "200 OK",
                &[("Content-Type", "application/json")],
                r#"{"ok":true}"#,
            ));
        let mut app = setup_settings_app("notif-test");
        let id = create_webhook_notification(&app, "Loopback", &format!("http://{addr}/hook"));
        app.refresh_settings();

        press(&mut app, KeyCode::Char('t'));

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut recorded = false;
        while std::time::Instant::now() < deadline {
            app.on_tick();
            if !app.settings_notif_deliveries.is_empty() {
                recorded = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        server.join().expect("join webhook server");

        assert!(recorded, "on_tick should load the recorded test delivery");
        let deliveries = app
            .db
            .list_notification_deliveries(Some(id), 10)
            .expect("list deliveries");
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].trigger_kind, DeliveryTriggerKind::Test);
        assert_eq!(deliveries[0].status, DeliveryStatus::Sent);
        assert_eq!(deliveries[0].response_code, Some(200));

        cleanup_db(&app.paths.db_file);
    }
}
