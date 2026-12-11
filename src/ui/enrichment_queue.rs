use crate::app::App;
use crate::ui::list::{motion_from_key, move_selection, selected_style};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    layout::{Constraint, Direction, Layout},
    style::{Modifier, Style},
    widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState},
    Frame,
};

pub fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .split(area);

    let title_text = if app.filter_active {
        format!("Enrichment Queue | / {}", app.enrichment_queue_filter)
    } else {
        format!(
            "Enrichment Queue | Jobs: {} | Filter: {}",
            app.enrichment_queue_list.len(),
            if app.enrichment_queue_filter.is_empty() {
                "none"
            } else {
                &app.enrichment_queue_filter
            }
        )
    };
    let title = Paragraph::new(title_text)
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

    let header = Row::new(vec![
        "Provider",
        "Indicator",
        "Type",
        "Status",
        "Attempts",
        "Next Attempt",
        "Last Error",
    ])
    .style(
        Style::default()
            .add_modifier(Modifier::BOLD)
            .fg(app.theme.primary),
    );

    let mut table_state = TableState::default();
    table_state.select(Some(app.enrichment_queue_selected));

    let rows = app.enrichment_queue_list.iter().map(|job| {
        let status_color = match job.status.as_str() {
            "succeeded" => app.theme.success,
            "failed" => app.theme.error,
            "retrying" => app.theme.warning,
            "running" => app.theme.primary,
            _ => app.theme.fg,
        };
        Row::new(vec![
            Cell::from(truncate_chars(&job.provider_name, 24)),
            Cell::from(truncate_chars(&job.indicator_value, 56)),
            Cell::from(indicator_type_label(job.indicator_type)),
            Cell::from(job.status.clone()).style(
                Style::default()
                    .fg(status_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Cell::from(job.attempt_count.to_string()),
            Cell::from(job.next_attempt_at.format("%Y-%m-%d %H:%M").to_string()),
            Cell::from(truncate_chars(
                job.error_message.as_deref().unwrap_or("-"),
                44,
            )),
        ])
        .style(Style::default().fg(app.theme.fg))
    });

    let table = Table::new(
        rows,
        vec![
            Constraint::Length(24),
            Constraint::Min(26),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Length(16),
            Constraint::Min(18),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(app.theme.border)),
    )
    .row_highlight_style(selected_style());
    f.render_stateful_widget(table, chunks[1], &mut table_state);

    let status_text = if app.filter_active {
        "-- FILTER -- Type search | [Enter] Keep | [Esc] Clear"
    } else {
        "-- NORMAL -- [1-9,0] Nav  [p] Process  [r] Refresh  [/] Filter  [?] Help  [q] Quit"
    };
    let status = Paragraph::new(status_text).style(Style::default().fg(app.theme.muted));
    f.render_widget(status, chunks[2]);
}

pub fn handle_key(app: &mut App, key: KeyEvent) {
    if let Some(motion) = motion_from_key(key, &mut app.pending_g) {
        app.enrichment_queue_selected = move_selection(
            app.enrichment_queue_selected,
            app.enrichment_queue_list.len(),
            motion,
        );
        return;
    }

    match key.code {
        KeyCode::Char('p') => process_enrichment_queue(app),
        KeyCode::Char('r') => app.refresh_enrichment_queue(),
        KeyCode::Char('/') => {
            app.filter_active = true;
            app.input_mode = crate::app::InputMode::Typing;
        }
        _ => {}
    }
}

fn process_enrichment_queue(app: &mut App) {
    if !app.config.enrichment.enabled {
        app.set_notification(
            "Enrichment processing is disabled in settings".to_string(),
            crate::types::NotificationType::Warning,
        );
        return;
    }

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            app.set_notification(
                format!("Unable to start enrichment runtime: {}", e),
                crate::types::NotificationType::Error,
            );
            return;
        }
    };

    let result = runtime.block_on(crate::enrichment::run_enrichment_once(
        &app.db,
        &app.paths.data_dir,
        10,
        app.config.network.tls_trust_store,
    ));
    app.refresh_enrichment_queue();
    match result.and_then(|processed| {
        // A retry can enqueue a delivery without completing a new provider job.
        let dispatch = processed > 0 || app.db.has_pending_notification_deliveries()?;
        Ok((processed, dispatch))
    }) {
        Ok((processed, dispatch)) => {
            app.refresh_indicators();
            if dispatch {
                app.refresh_notification_deliveries();
                app.spawn_process_pending_notifications(50);
            }
            app.set_notification(
                format!("Processed {} enrichment job(s)", processed),
                crate::types::NotificationType::Success,
            );
        }
        Err(e) => {
            app.set_notification(
                format!("Unable to process enrichment queue: {}", e),
                crate::types::NotificationType::Error,
            );
        }
    }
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

fn indicator_type_label(indicator_type: sentinel_ioc::IndicatorType) -> &'static str {
    match indicator_type {
        sentinel_ioc::IndicatorType::Ipv4 => "IPv4",
        sentinel_ioc::IndicatorType::Ipv6 => "IPv6",
        sentinel_ioc::IndicatorType::Domain => "Domain",
        sentinel_ioc::IndicatorType::Url => "URL",
        sentinel_ioc::IndicatorType::Email => "Email",
        sentinel_ioc::IndicatorType::Md5 => "MD5",
        sentinel_ioc::IndicatorType::Sha1 => "SHA1",
        sentinel_ioc::IndicatorType::Sha256 => "SHA256",
        sentinel_ioc::IndicatorType::Cve => "CVE",
        sentinel_ioc::IndicatorType::MitreAttackTechnique => "MITRE",
        sentinel_ioc::IndicatorType::OnionDomain => "Onion",
        sentinel_ioc::IndicatorType::OnionUrl => "Onion URL",
        sentinel_ioc::IndicatorType::CryptoWallet => "Wallet",
        sentinel_ioc::IndicatorType::CloudAccessKey => "Cloud Key",
        sentinel_ioc::IndicatorType::Unknown => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::NotifyWorkerMessage;
    use crate::config::{AppConfig, Paths};
    use crate::db::{Db, NotificationCreate};
    use crate::enrichment::tests::{cve_indicator, linked_alert};
    use crate::http::test_support::{response, spawn_one_shot_server};
    use crate::types::{DeliveryStatus, DeliveryTriggerKind, NotificationChannel};
    use std::time::Duration;

    #[test]
    fn retry_only_enrichment_refreshes_and_dispatches_recovered_delivery() {
        let dir = std::env::temp_dir().join(format!(
            "threatdeck-retry-dispatch-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_micros()
        ));
        let paths = Paths {
            config_dir: dir.clone(),
            data_dir: dir.clone(),
            config_file: dir.join("config.toml"),
            db_file: dir.join("test.db"),
        };
        let db = Db::open(&paths.db_file).unwrap();
        db.init_schema().unwrap();
        let indicator = db.upsert_indicator(&cve_indicator()).unwrap();
        let alert = linked_alert(&db, indicator, false);
        db.execute_batch_for_tests(
            "INSERT INTO enrichment_results (indicator_id, provider_id, status, verdict)
             SELECT i.id, p.id, 'succeeded', 'Known Exploited'
             FROM indicators i, enrichment_providers p WHERE p.name = 'cisa-kev'",
        );
        let (addr, server) = spawn_one_shot_server(response("200 OK", &[], "ok"));
        let channel = db
            .create_notification(&NotificationCreate {
                name: "KEV".into(),
                channel: NotificationChannel::Webhook,
                config_json: serde_json::json!({"url":format!("http://{addr}/hook")}).to_string(),
                enabled: true,
                routing_json: Some(r#"{"require_cisa_kev":true}"#.into()),
                ..Default::default()
            })
            .unwrap();
        db.mark_indicator_notification_pending(indicator).unwrap();
        assert!(db.list_enrichment_jobs(1).unwrap().is_empty());
        assert!(!db.has_pending_notification_deliveries().unwrap());
        let mut app = App::new(db, AppConfig::default(), paths);
        app.config.enrichment.enabled = true;
        process_enrichment_queue(&mut app);

        assert!(app
            .db
            .list_pending_notification_indicators()
            .unwrap()
            .is_empty());
        let refreshed = &app.settings_notif_latest_deliveries[&channel];
        assert_eq!(refreshed.alert_id, Some(alert.id));
        assert_eq!(refreshed.trigger_kind, DeliveryTriggerKind::Enrichment);
        assert_eq!(refreshed.status, DeliveryStatus::Pending);
        let message = app
            .notify_worker_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert!(
            matches!(
                message,
                NotifyWorkerMessage::DeliveriesProcessed {
                    sent: 1,
                    retrying: 0,
                    failed: 0,
                    error: None
                }
            ),
            "{message:?}"
        );
        server.join().unwrap();
        let rows = app
            .db
            .list_notification_deliveries(Some(channel), 2)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, DeliveryStatus::Sent);
        drop(app);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
