//! Delivery outbox worker: enqueue matching alerts, process claimed
//! deliveries, and dispatch explicit test notifications.

use super::{channels, smtp, AlertNotificationContext, NotificationIndicator};
use crate::config::TlsTrustStore;
use crate::db::Db;
use crate::types::{
    Alert, AlertDisposition, AlertStatus, Criticality, DeliveryStatus, DeliveryTriggerKind, Feed,
    FeedType, Keyword, NotificationChannel, NotificationConfig, NotificationDeliveryRecord,
};
use anyhow::Result;
use chrono::Utc;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeliveryBatchSummary {
    pub sent: usize,
    pub retrying: usize,
    pub failed: usize,
}

#[derive(Debug, Clone)]
pub struct TestDeliveryOutcome {
    pub delivery_id: i64,
    pub notification_name: String,
    pub channel: NotificationChannel,
    pub sent: bool,
    pub response_code: Option<i64>,
    pub message: String,
}

/// Enqueues an alert-triggered delivery for every enabled notification whose
/// `min_criticality` is met by the alert's effective severity.
pub fn enqueue_for_alerts(db: &Db, alerts: &[Alert]) -> Result<usize> {
    if alerts.is_empty() {
        return Ok(0);
    }

    let configs = db
        .list_notifications()?
        .into_iter()
        .filter(|cfg| cfg.enabled)
        .collect::<Vec<_>>();
    if configs.is_empty() {
        return Ok(0);
    }

    let mut enqueued = 0;
    for alert in alerts {
        for cfg in &configs {
            if alert.effective_severity() < cfg.min_criticality {
                continue;
            }
            if db
                .enqueue_notification_delivery(cfg.id, Some(alert.id), DeliveryTriggerKind::Alert)?
                .is_some()
            {
                enqueued += 1;
            }
        }
    }
    Ok(enqueued)
}

/// Attempts up to `limit` pending/retrying deliveries.
///
/// Deliveries are claimed one at a time so each attempt starts with a fresh
/// lease immediately before its network I/O. A single long batch, or a hung
/// transport, can never expire the leases of later rows before they start.
/// Deliveries that finish `sent`, `failed`, or `retrying` are not reclaimable
/// in the same loop, so the claim always advances.
pub fn process_pending_deliveries(
    db: &Db,
    limit: usize,
    tls_trust_store: TlsTrustStore,
) -> Result<DeliveryBatchSummary> {
    let mut summary = DeliveryBatchSummary::default();

    for _ in 0..limit {
        let Some(delivery) = db.claim_next_notification_deliveries(1)?.pop() else {
            break;
        };
        process_claimed_delivery(db, delivery, tls_trust_store, &mut summary)?;
    }

    Ok(summary)
}

fn process_claimed_delivery(
    db: &Db,
    delivery: NotificationDeliveryRecord,
    tls_trust_store: TlsTrustStore,
    summary: &mut DeliveryBatchSummary,
) -> Result<()> {
    let Some(cfg) = db.get_notification(delivery.notification_id)? else {
        return record_permanent_failure(
            db,
            delivery.id,
            "notification channel not found or disabled",
            summary,
        );
    };
    if !cfg.enabled {
        return record_permanent_failure(
            db,
            delivery.id,
            "notification channel not found or disabled",
            summary,
        );
    }

    let Some(alert_id) = delivery.alert_id else {
        return record_permanent_failure(
            db,
            delivery.id,
            "delivery is missing an associated alert",
            summary,
        );
    };
    let Some(alert) = db.get_alert(alert_id)? else {
        return record_permanent_failure(db, delivery.id, "linked alert no longer exists", summary);
    };
    let Some(feed) = db.get_feed(alert.feed_id)? else {
        return record_permanent_failure(db, delivery.id, "linked feed no longer exists", summary);
    };
    let Some(keyword) = db.get_keyword(alert.keyword_id)? else {
        return record_permanent_failure(
            db,
            delivery.id,
            "linked keyword no longer exists",
            summary,
        );
    };

    let context = AlertNotificationContext::from_db(db, &alert, &feed, &keyword)?;
    match dispatch(
        &cfg,
        &alert,
        &feed,
        &keyword,
        &context,
        delivery.trigger_kind,
        tls_trust_store,
    ) {
        Ok(outcome) => {
            db.mark_notification_delivery_sent(delivery.id, outcome.response_code)?;
            summary.sent += 1;
        }
        Err(error) => {
            let status = db.mark_notification_delivery_failed(
                delivery.id,
                error.response_code,
                &error.message,
                error.retryable,
            )?;
            if status == DeliveryStatus::Retrying {
                summary.retrying += 1;
            } else {
                summary.failed += 1;
            }
        }
    }

    Ok(())
}

fn record_permanent_failure(
    db: &Db,
    delivery_id: i64,
    message: &str,
    summary: &mut DeliveryBatchSummary,
) -> Result<()> {
    db.mark_notification_delivery_failed(delivery_id, None, message, false)?;
    summary.failed += 1;
    Ok(())
}

fn dispatch(
    cfg: &NotificationConfig,
    alert: &Alert,
    feed: &Feed,
    keyword: &Keyword,
    context: &AlertNotificationContext,
    trigger_kind: DeliveryTriggerKind,
    tls_trust_store: TlsTrustStore,
) -> std::result::Result<channels::DeliveryOutcome, channels::DeliveryError> {
    match cfg.channel {
        NotificationChannel::Email => smtp::send_email(
            cfg,
            alert,
            feed,
            keyword,
            context,
            trigger_kind == DeliveryTriggerKind::Test,
            tls_trust_store,
        ),
        NotificationChannel::Webhook => channels::send_webhook(
            cfg,
            alert,
            feed,
            keyword,
            context,
            trigger_kind,
            tls_trust_store,
        ),
        NotificationChannel::Discord => channels::send_discord(
            cfg,
            alert,
            feed,
            keyword,
            context,
            trigger_kind,
            tls_trust_store,
        ),
    }
}

/// Sends a clearly marked `[TEST]` notification directly through `cfg` (even
/// when disabled) and records the outcome as a `trigger_kind = 'test'` row.
pub fn send_test_notification(
    db: &Db,
    cfg: &NotificationConfig,
    tls_trust_store: TlsTrustStore,
) -> Result<TestDeliveryOutcome> {
    let alert = test_alert(cfg.min_criticality);
    let feed = test_feed();
    let keyword = test_keyword(cfg.min_criticality);
    let context = test_context();

    let result = dispatch(
        cfg,
        &alert,
        &feed,
        &keyword,
        &context,
        DeliveryTriggerKind::Test,
        tls_trust_store,
    );

    let (response_code, error_message, sent, message) = match result {
        Ok(outcome) => {
            let message = match outcome.response_code {
                Some(code) => {
                    format!(
                        "Test notification delivered via {} (HTTP {code}).",
                        cfg.channel
                    )
                }
                None => format!("Test notification delivered via {}.", cfg.channel),
            };
            (outcome.response_code, None, true, message)
        }
        Err(error) => (
            error.response_code,
            Some(error.message.clone()),
            false,
            error.message,
        ),
    };

    let delivery_id =
        db.record_test_notification_delivery(cfg.id, response_code, error_message.as_deref())?;

    Ok(TestDeliveryOutcome {
        delivery_id,
        notification_name: cfg.name.clone(),
        channel: cfg.channel,
        sent,
        response_code,
        message,
    })
}

fn test_alert(min_criticality: Criticality) -> Alert {
    Alert {
        id: 0,
        feed_id: 0,
        keyword_id: 0,
        title: Some("[TEST] ThreatDeck Notification Test".to_string()),
        content_snippet: "This is a ThreatDeck test notification. Sample indicator: CVE-2025-0001."
            .to_string(),
        criticality: min_criticality,
        read: false,
        content_hash: "threatdeck-test-notification".to_string(),
        detected_at: Utc::now(),
        metadata_json: None,
        status: AlertStatus::New,
        disposition: AlertDisposition::Unknown,
        severity_override: None,
        confidence_score: None,
        owner: None,
        triage_notes: None,
        acknowledged_at: None,
        investigating_at: None,
        escalated_at: None,
        closed_at: None,
        closed_reason: None,
    }
}

fn test_feed() -> Feed {
    Feed {
        id: 0,
        name: "ThreatDeck Test Feed".to_string(),
        url: "https://example.com/threatdeck-test".to_string(),
        feed_type: FeedType::Rss,
        enabled: true,
        interval_secs: 300,
        last_fetch_at: None,
        last_error: None,
        last_fetch_success_at: None,
        last_fetch_failed_at: None,
        last_failure_phase: None,
        last_failure_kind: None,
        last_http_status: None,
        consecutive_failures: 0,
        content_hash: None,
        created_at: Utc::now(),
        api_template_id: None,
        api_key: None,
        custom_headers: None,
        tor_proxy: None,
    }
}

fn test_keyword(min_criticality: Criticality) -> Keyword {
    Keyword {
        id: 0,
        pattern: "ThreatDeck test notification".to_string(),
        is_regex: false,
        case_sensitive: false,
        criticality: min_criticality,
        enabled: true,
        created_at: Utc::now(),
    }
}

fn test_context() -> AlertNotificationContext {
    AlertNotificationContext {
        indicators: vec![NotificationIndicator {
            indicator_type: "CVE".to_string(),
            value: "CVE-2025-0001".to_string(),
            reputation: "Test indicator".to_string(),
            risk_score: Some(0),
        }],
        tags: vec!["test".to_string()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{AlertCreate, FeedCreate, KeywordCreate, NotificationCreate};
    use crate::http::test_support::response;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::thread;
    use std::time::Duration;

    fn setup() -> (Db, i64) {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().expect("init schema");

        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Test Feed".into(),
                url: "https://example.com/rss".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                api_template_id: None,
                api_key: None,
                custom_headers: None,
                tor_proxy: None,
            })
            .expect("create feed");
        let keyword_id = db
            .create_keyword(&KeywordCreate {
                pattern: "CVE".into(),
                is_regex: false,
                case_sensitive: false,
                criticality: Criticality::High,
                enabled: true,
            })
            .expect("create keyword");
        let alert_id = db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                title: Some("Test alert".into()),
                content_snippet: "CVE-2025-0001 is exploited".into(),
                criticality: Criticality::Low,
                content_hash: "hash".into(),
                metadata_json: None,
            })
            .expect("create alert");

        (db, alert_id)
    }

    fn create_webhook(
        db: &Db,
        name: &str,
        url: &str,
        enabled: bool,
        min_criticality: Criticality,
    ) -> i64 {
        db.create_notification(&NotificationCreate {
            name: name.into(),
            channel: NotificationChannel::Webhook,
            config_json: serde_json::json!({"url": url, "headers": {}}).to_string(),
            enabled,
            min_criticality,
        })
        .expect("create notification")
    }

    fn alert(db: &Db, id: i64) -> Alert {
        db.get_alert(id).expect("get alert").expect("alert exists")
    }

    fn delivery_rows(
        db: &Db,
        notification_id: i64,
    ) -> Vec<crate::types::NotificationDeliveryRecord> {
        db.list_notification_deliveries(Some(notification_id), 10)
            .expect("list deliveries")
    }

    #[test]
    fn enqueue_uses_effective_severity_and_respects_enabled() {
        let (db, alert_id) = setup();
        let critical = create_webhook(
            &db,
            "Critical only",
            "http://127.0.0.1:9/hook",
            true,
            Criticality::Critical,
        );
        let _disabled = create_webhook(
            &db,
            "Disabled",
            "http://127.0.0.1:9/hook",
            false,
            Criticality::Low,
        );

        assert_eq!(enqueue_for_alerts(&db, &[]).expect("empty alert list"), 0);

        let mut low_alert = alert(&db, alert_id);
        assert_eq!(low_alert.criticality, Criticality::Low);
        assert_eq!(
            enqueue_for_alerts(&db, &[low_alert.clone()]).expect("enqueue"),
            0
        );
        assert!(delivery_rows(&db, critical).is_empty());

        low_alert.severity_override = Some(Criticality::Critical);
        assert_eq!(
            low_alert.effective_severity(),
            Criticality::Critical,
            "override drives routing"
        );
        assert_eq!(
            enqueue_for_alerts(&db, &[low_alert.clone()]).expect("enqueue"),
            1
        );
        assert_eq!(delivery_rows(&db, critical).len(), 1);

        assert_eq!(
            enqueue_for_alerts(&db, &[low_alert]).expect("dedup enqueue"),
            0,
            "repeat enqueue must deduplicate"
        );
        assert_eq!(delivery_rows(&db, critical).len(), 1);
    }

    #[test]
    fn process_marks_successful_webhook_sent() {
        let (db, alert_id) = setup();
        let (addr, server) = crate::http::test_support::spawn_one_shot_server(response(
            "200 OK",
            &[],
            r#"{"ok":true}"#,
        ));
        let cfg_id = create_webhook(
            &db,
            "Webhook",
            &format!("http://{addr}/hook"),
            true,
            Criticality::Low,
        );
        assert_eq!(
            enqueue_for_alerts(&db, &[alert(&db, alert_id)]).expect("enqueue"),
            1
        );

        let summary = process_pending_deliveries(&db, 10, TlsTrustStore::Bundled)
            .expect("process deliveries");

        assert_eq!(
            summary,
            DeliveryBatchSummary {
                sent: 1,
                retrying: 0,
                failed: 0,
            }
        );
        let rows = delivery_rows(&db, cfg_id);
        assert_eq!(rows[0].status, DeliveryStatus::Sent);
        assert_eq!(rows[0].response_code, Some(200));
        server.join().expect("webhook server thread");
    }

    #[test]
    fn process_marks_retryable_and_permanent_failures() {
        let (db, alert_id) = setup();
        let (addr, server) = crate::http::test_support::spawn_one_shot_server(response(
            "503 Service Unavailable",
            &[],
            "try later",
        ));
        let cfg_id = create_webhook(
            &db,
            "Retry",
            &format!("http://{addr}/hook"),
            true,
            Criticality::Low,
        );
        assert_eq!(
            enqueue_for_alerts(&db, &[alert(&db, alert_id)]).expect("enqueue"),
            1
        );

        let summary = process_pending_deliveries(&db, 10, TlsTrustStore::Bundled)
            .expect("process deliveries");
        assert_eq!(
            summary,
            DeliveryBatchSummary {
                sent: 0,
                retrying: 1,
                failed: 0,
            }
        );
        let rows = delivery_rows(&db, cfg_id);
        assert_eq!(rows[0].status, DeliveryStatus::Retrying);
        assert_eq!(rows[0].response_code, Some(503));
        server.join().expect("retry server thread");

        let (db, alert_id) = setup();
        let (addr, server) = crate::http::test_support::spawn_one_shot_server(response(
            "400 Bad Request",
            &[],
            "bad payload",
        ));
        let cfg_id = create_webhook(
            &db,
            "Permanent",
            &format!("http://{addr}/hook"),
            true,
            Criticality::Low,
        );
        assert_eq!(
            enqueue_for_alerts(&db, &[alert(&db, alert_id)]).expect("enqueue"),
            1
        );

        let summary = process_pending_deliveries(&db, 10, TlsTrustStore::Bundled)
            .expect("process deliveries");
        assert_eq!(
            summary,
            DeliveryBatchSummary {
                sent: 0,
                retrying: 0,
                failed: 1,
            }
        );
        let rows = delivery_rows(&db, cfg_id);
        assert_eq!(rows[0].status, DeliveryStatus::Failed);
        assert_eq!(rows[0].response_code, Some(400));
        server.join().expect("permanent server thread");
    }

    #[test]
    fn send_test_notification_delivers_and_records_test_row() {
        let (db, _alert_id) = setup();
        let (addr, server) = spawn_capturing_server(response(
            "200 OK",
            &[("Content-Type", "application/json")],
            r#"{"ok":true}"#,
        ));
        let cfg_id = create_webhook(
            &db,
            "Test target",
            &format!("http://{addr}/hook"),
            false,
            Criticality::High,
        );
        let cfg = db
            .get_notification(cfg_id)
            .expect("get notification")
            .expect("notification exists");
        assert!(
            !cfg.enabled,
            "test dispatch must not require enabled config"
        );

        let outcome = send_test_notification(&db, &cfg, TlsTrustStore::Bundled)
            .expect("send test notification");

        assert!(outcome.sent);
        assert_eq!(outcome.response_code, Some(200));
        assert_eq!(outcome.notification_name, "Test target");
        assert_eq!(outcome.channel, NotificationChannel::Webhook);

        let body = server.join().expect("capture server thread");
        assert!(body.contains("\"is_test\":true"), "payload: {body}");
        assert!(body.contains("ThreatDeck Test Feed"), "payload: {body}");
        assert!(body.contains("CVE-2025-0001"), "payload: {body}");

        let rows = delivery_rows(&db, cfg_id);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, outcome.delivery_id);
        assert_eq!(rows[0].trigger_kind, DeliveryTriggerKind::Test);
        assert_eq!(rows[0].status, DeliveryStatus::Sent);
        assert_eq!(rows[0].alert_id, None);
        assert_eq!(rows[0].response_code, Some(200));
    }

    fn spawn_capturing_server(response: Vec<u8>) -> (SocketAddr, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind capture server");
        let addr = listener.local_addr().expect("capture server address");
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept capture client");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("set capture read timeout");

            let mut buffer = [0u8; 1024];
            let mut request = Vec::new();
            let header_end = loop {
                let read = stream.read(&mut buffer).expect("read request");
                assert!(read > 0, "client closed before sending headers");
                request.extend_from_slice(&buffer[..read]);
                if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n")
                {
                    break position + 4;
                }
            };

            let header_text = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
            let content_length = header_text
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while request.len() < header_end + content_length {
                let read = stream.read(&mut buffer).expect("read request body");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
            }

            stream.write_all(&response).expect("write response");
            stream.flush().expect("flush response");
            String::from_utf8_lossy(&request[header_end..]).into_owned()
        });
        (addr, handle)
    }
}
