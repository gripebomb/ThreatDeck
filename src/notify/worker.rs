//! Delivery outbox worker: enqueue matching alerts, process claimed
//! deliveries, and dispatch explicit test notifications.

use super::{channels, routing, smtp, AlertNotificationContext, NotificationIndicator};
use crate::config::TlsTrustStore;
use crate::db::Db;
use crate::types::{
    Alert, AlertDisposition, AlertStatus, Criticality, DeliveryStatus, DeliveryTriggerKind, Feed,
    FeedType, Keyword, NotificationChannel, NotificationConfig, NotificationDeliveryRecord,
    NotificationRouting,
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

pub const DEFAULT_ENRICHMENT_ALERT_LOOKBACK_HOURS: i64 = 168;

/// Enqueue initial matches, including any enrichment already available.
pub fn enqueue_for_alerts(db: &Db, alerts: &[Alert]) -> Result<usize> {
    if alerts.is_empty() {
        return Ok(0);
    }
    let routes = enabled_routes(db, DeliveryTriggerKind::Alert)?;
    enqueue_matches(db, alerts, &routes, DeliveryTriggerKind::Alert)
}

/// Reconsider recent open alerts only for channels that depend on enrichment.
pub fn enqueue_for_enriched_indicator(db: &Db, indicator_id: i64) -> Result<usize> {
    // Serialize evaluation and acknowledgement so a concurrent provider's
    // completion cannot be lost between reading results and clearing the marker.
    db.with_immediate_transaction(|| {
        let routes = enabled_routes(db, DeliveryTriggerKind::Enrichment)?;
        let count = if routes.is_empty() {
            0
        } else {
            let alerts = db.list_recent_open_alerts_for_indicator(
                indicator_id,
                DEFAULT_ENRICHMENT_ALERT_LOOKBACK_HOURS,
            )?;
            enqueue_matches(db, &alerts, &routes, DeliveryTriggerKind::Enrichment)?
        };
        db.clear_indicator_notification_pending(indicator_id)?;
        Ok(count)
    })
}

pub fn retry_pending_enrichment_notifications(db: &Db) -> Result<usize> {
    let mut enqueued = 0;
    let mut first_error = None;
    for id in db.list_pending_notification_indicators()? {
        match enqueue_for_enriched_indicator(db, id) {
            Ok(count) => enqueued += count,
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    first_error.map_or(Ok(enqueued), Err)
}

fn enabled_routes(
    db: &Db,
    trigger: DeliveryTriggerKind,
) -> Result<Vec<(NotificationConfig, NotificationRouting)>> {
    Ok(db
        .list_notifications()?
        .into_iter()
        .filter(|cfg| cfg.enabled)
        .filter_map(|cfg| {
            // A malformed route must not broaden delivery or block other channels.
            let routing = cfg.parsed_routing().ok()?;
            (trigger != DeliveryTriggerKind::Enrichment || routing.has_enrichment_predicates())
                .then_some((cfg, routing))
        })
        .collect())
}

fn enqueue_matches(
    db: &Db,
    alerts: &[Alert],
    routes: &[(NotificationConfig, NotificationRouting)],
    trigger: DeliveryTriggerKind,
) -> Result<usize> {
    if routes.is_empty() {
        return Ok(0);
    }

    let mut enqueued = 0;
    for alert in alerts {
        let severity = alert.effective_severity();
        let mut loaded = None;
        for (cfg, routing) in routes {
            if severity < cfg.min_criticality {
                continue;
            }
            if !routing.is_empty() {
                let (feed, keyword, context) = match &loaded {
                    Some(data) => data,
                    None => {
                        let Some(feed) = db.get_feed(alert.feed_id)? else {
                            break;
                        };
                        let Some(keyword) = db.get_keyword(alert.keyword_id)? else {
                            break;
                        };
                        let context =
                            AlertNotificationContext::from_db(db, alert, &feed, &keyword)?;
                        loaded.insert((feed, keyword, context))
                    }
                };
                if !routing::matches_routing(cfg, alert, feed, keyword, context, routing) {
                    continue;
                }
            }
            if db
                .enqueue_notification_delivery(cfg.id, Some(alert.id), trigger)?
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
    // A failed Stage 2 retry must not starve already queued deliveries.
    let retry = retry_pending_enrichment_notifications(db);
    let mut summary = DeliveryBatchSummary::default();

    for _ in 0..limit {
        let Some(delivery) = db.claim_next_notification_deliveries(1)?.pop() else {
            break;
        };
        process_claimed_delivery(db, delivery, tls_trust_store, &mut summary)?;
    }

    retry?;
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
    let message = channels::AlertMessage {
        alert: &alert,
        feed: &feed,
        keyword: &keyword,
        context: &context,
        trigger_kind: delivery.trigger_kind,
    };
    match dispatch_notification(&cfg, &message, Some(delivery.id), tls_trust_store) {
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

pub(super) fn dispatch_notification(
    cfg: &NotificationConfig,
    message: &channels::AlertMessage<'_>,
    delivery_id: Option<i64>,
    tls_trust_store: TlsTrustStore,
) -> std::result::Result<channels::DeliveryOutcome, channels::DeliveryError> {
    let channels::AlertMessage {
        alert,
        feed,
        keyword,
        context,
        trigger_kind,
    } = *message;
    match cfg.channel {
        NotificationChannel::Slack => channels::send_slack(cfg, message, tls_trust_store),
        NotificationChannel::Teams => channels::send_teams(cfg, message, tls_trust_store),
        NotificationChannel::Ntfy => channels::send_ntfy(cfg, message, tls_trust_store),
        NotificationChannel::Matrix => {
            channels::send_matrix(cfg, message, delivery_id, tls_trust_store)
        }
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

    let message = channels::AlertMessage {
        alert: &alert,
        feed: &feed,
        keyword: &keyword,
        context: &context,
        trigger_kind: DeliveryTriggerKind::Test,
    };
    let result = dispatch_notification(cfg, &message, None, tls_trust_store);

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

pub(super) fn test_alert(min_criticality: Criticality) -> Alert {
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

pub(super) fn test_feed() -> Feed {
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

pub(super) fn test_keyword(min_criticality: Criticality) -> Keyword {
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
            indicator_type: sentinel_ioc::IndicatorType::Cve,
            value: "CVE-2025-0001".to_string(),
            reputation: "Test indicator".to_string(),
            risk_score: Some(0),
            stored_risk_score: Some(0),
            enrichments: vec![],
        }],
        tags: vec!["test".to_string()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{AlertCreate, FeedCreate, KeywordCreate, NotificationCreate};
    use crate::http::test_support::response;
    use crate::notify::channels::tests::spawn_capturing_server;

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
            routing_json: None,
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
    fn enqueue_matches_inherited_feed_tag_and_skips_malformed_routes() {
        let (db, alert_id) = setup();
        let alert = alert(&db, alert_id);
        let tag = db
            .list_tags()
            .unwrap()
            .into_iter()
            .find(|tag| tag.name == "Ransomware Gang")
            .unwrap();
        db.assign_tag_to_feed(alert.feed_id, tag.id).unwrap();

        let add_route = |name: &str, json: &str| {
            db.create_notification(&NotificationCreate {
                name: name.into(),
                channel: NotificationChannel::Webhook,
                config_json: "{}".into(),
                enabled: true,
                routing_json: Some(json.into()),
                ..Default::default()
            })
            .unwrap()
        };
        let invalid = add_route("Broken", "{");
        let matched = add_route("Match", r#"{"require_any_tags":[" ransomware GANG "]}"#);
        let missed = add_route("Miss", r#"{"require_any_tags":["News"]}"#);

        assert_eq!(enqueue_for_alerts(&db, &[alert]).unwrap(), 1);
        assert!(delivery_rows(&db, invalid).is_empty());
        assert!(delivery_rows(&db, missed).is_empty());
        let rows = delivery_rows(&db, matched);
        assert_eq!(rows[0].alert_id, Some(alert_id));
        assert_eq!(rows[0].trigger_kind, DeliveryTriggerKind::Alert);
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

        let (_, body) = server.join().expect("capture server thread");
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
}
