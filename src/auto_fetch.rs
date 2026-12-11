use crate::alert::AlertEngine;
use crate::config::TlsTrustStore;
use crate::db::Db;
use crate::feed::FeedManager;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
pub enum AutoFetchMessage {
    Completed {
        feeds_attempted: usize,
        feeds_succeeded: usize,
        alerts_created: usize,
        notifications_sent: usize,
        notifications_failed: usize,
        errors: Vec<String>,
    },
    Stopped,
}

const MAX_ERRORS_PER_CYCLE: usize = 100;

fn push_error(errors: &mut Vec<String>, msg: String) {
    if errors.len() < MAX_ERRORS_PER_CYCLE {
        errors.push(msg);
    } else if errors.len() == MAX_ERRORS_PER_CYCLE {
        errors.push("Too many errors, truncating...".to_string());
    }
}

fn send_msg(tx: &mpsc::Sender<AutoFetchMessage>, msg: AutoFetchMessage) -> bool {
    if let Err(e) = tx.send(msg) {
        eprintln!("auto-fetch worker: failed to send message: {}", e);
        false
    } else {
        true
    }
}

fn send_control(tx: &mpsc::Sender<()>, value: ()) -> bool {
    if let Err(e) = tx.send(value) {
        eprintln!("auto-fetch worker: failed to send stop signal: {}", e);
        false
    } else {
        true
    }
}

#[derive(Debug)]
pub struct AutoFetcher {
    handle: Option<thread::JoinHandle<()>>,
    stop_tx: mpsc::Sender<()>,
}

impl AutoFetcher {
    pub fn spawn(
        db_path: PathBuf,
        interval_minutes: u32,
        tls_trust_store: TlsTrustStore,
        config: crate::config::AppConfig,
        tx: mpsc::Sender<AutoFetchMessage>,
    ) -> Result<Self, std::io::Error> {
        Self::spawn_with_interval(
            db_path,
            Duration::from_secs((interval_minutes.max(1) as u64) * 60),
            tls_trust_store,
            config,
            tx,
        )
    }

    pub(crate) fn spawn_with_interval(
        db_path: PathBuf,
        interval: Duration,
        tls_trust_store: TlsTrustStore,
        config: crate::config::AppConfig,
        tx: mpsc::Sender<AutoFetchMessage>,
    ) -> Result<Self, std::io::Error> {
        let (stop_tx, stop_rx) = mpsc::channel::<()>();

        let handle = thread::Builder::new()
            .name("auto-fetcher".to_owned())
            .spawn(move || {
                let db = match Db::open(&db_path) {
                    Ok(db) => db,
                    Err(e) => {
                        send_msg(
                            &tx,
                            AutoFetchMessage::Completed {
                                feeds_attempted: 0,
                                feeds_succeeded: 0,
                                alerts_created: 0,
                                notifications_sent: 0,
                                notifications_failed: 0,
                                errors: vec![format!("Failed to open DB: {}", e)],
                            },
                        );
                        return;
                    }
                };

                loop {
                    // Wait for the configured interval (or a stop request)
                    // before each cycle so startup does not fire a live fetch
                    // immediately and DB errors back off instead of spinning.
                    match stop_rx.recv_timeout(interval) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                            send_msg(&tx, AutoFetchMessage::Stopped);
                            return;
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }

                    let feeds = match db.list_feeds(None) {
                        Ok(feeds) => feeds.into_iter().filter(|f| f.enabled).collect::<Vec<_>>(),
                        Err(e) => {
                            if !send_msg(
                                &tx,
                                AutoFetchMessage::Completed {
                                    feeds_attempted: 0,
                                    feeds_succeeded: 0,
                                    alerts_created: 0,
                                    notifications_sent: 0,
                                    notifications_failed: 0,
                                    errors: vec![format!("Failed to list feeds: {}", e)],
                                },
                            ) {
                                return;
                            }
                            continue;
                        }
                    };

                    let mut alerts_created = 0usize;
                    let mut feeds_attempted = 0usize;
                    let mut feeds_succeeded = 0usize;
                    let mut errors = Vec::new();

                    let keywords = match db.list_keywords(true) {
                        Ok(k) => k,
                        Err(e) => {
                            if !send_msg(
                                &tx,
                                AutoFetchMessage::Completed {
                                    feeds_attempted: 0,
                                    feeds_succeeded: 0,
                                    alerts_created: 0,
                                    notifications_sent: 0,
                                    notifications_failed: 0,
                                    errors: vec![format!("Failed to list keywords: {}", e)],
                                },
                            ) {
                                return;
                            }
                            continue;
                        }
                    };

                    for feed in &feeds {
                        // Re-read the feed from the database so a disable,
                        // delete, or URL/credential edit made while this cycle
                        // is running takes effect before any network request.
                        let current_feed = match db.get_feed(feed.id) {
                            Ok(Some(current_feed)) if current_feed.enabled => current_feed,
                            Ok(Some(_)) | Ok(None) => continue,
                            Err(e) => {
                                push_error(
                                    &mut errors,
                                    format!("Feed '{}' state check failed: {}", feed.name, e),
                                );
                                continue;
                            }
                        };
                        feeds_attempted += 1;
                        let feed = &current_feed;

                        let template = match feed.api_template_id {
                            Some(id) => match db.get_template(id) {
                                Ok(template) => template,
                                Err(e) => {
                                    push_error(
                                        &mut errors,
                                        format!(
                                            "Feed '{}' template lookup failed: {}",
                                            feed.name, e
                                        ),
                                    );
                                    None
                                }
                            },
                            None => None,
                        };

                        let outcome =
                            FeedManager::run_fetch_attempt(feed, template, tls_trust_store);
                        match outcome.result {
                            Some(result) => {
                                if let Err(e) = db.record_feed_fetch_outcome(
                                    feed.id,
                                    &outcome.attempt,
                                    Some(result.content_hash.as_str()),
                                ) {
                                    eprintln!(
                                        "auto-fetch worker: failed to record feed fetch outcome for '{}': {}",
                                        feed.name, e
                                    );
                                }
                                feeds_succeeded += 1;
                                match AlertEngine::process_feed_result_with_config(
                                    &db, feed, &result, &keywords, &config,
                                ) {
                                    Ok(alerts) => {
                                        alerts_created += alerts.len();
                                        if let Err(e) =
                                            crate::notify::enqueue_for_alerts(&db, &alerts)
                                        {
                                            push_error(
                                                &mut errors,
                                                format!(
                                                    "Notification enqueue failed: {}",
                                                    crate::feed::diagnostics::redact_diagnostic_text(
                                                        &e.to_string()
                                                    )
                                                ),
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        push_error(
                                            &mut errors,
                                            format!(
                                                "Feed '{}' alert processing failed: {}",
                                                feed.name, e
                                            ),
                                        );
                                    }
                                }
                            }
                            None => {
                                let summary = outcome
                                    .attempt
                                    .diagnostic
                                    .as_ref()
                                    .map(|diagnostic| diagnostic.summary.as_str())
                                    .unwrap_or("Fetch failed");
                                if let Err(e) =
                                    db.record_feed_fetch_outcome(feed.id, &outcome.attempt, None)
                                {
                                    eprintln!(
                                        "auto-fetch worker: failed to record feed fetch outcome for '{}': {}",
                                        feed.name, e
                                    );
                                }
                                push_error(
                                    &mut errors,
                                    format!("Feed '{}' fetch failed: {}", feed.name, summary),
                                );
                            }
                        }
                    }

                    let (notifications_sent, notifications_failed) =
                        match crate::notify::process_pending_deliveries(
                            &db,
                            50,
                            tls_trust_store,
                        ) {
                            Ok(summary) => (summary.sent, summary.failed + summary.retrying),
                            Err(e) => {
                                push_error(
                                    &mut errors,
                                    format!(
                                        "Notification delivery failed: {}",
                                        crate::feed::diagnostics::redact_diagnostic_text(
                                            &e.to_string()
                                        )
                                    ),
                                );
                                (0, 0)
                            }
                        };

                    if !send_msg(
                        &tx,
                        AutoFetchMessage::Completed {
                            feeds_attempted,
                            feeds_succeeded,
                            alerts_created,
                            notifications_sent,
                            notifications_failed,
                            errors,
                        },
                    ) {
                        return;
                    }
                }
            })
            .map_err(|e| {
                eprintln!("auto-fetch worker: failed to spawn thread: {}", e);
                e
            })?;

        Ok(AutoFetcher {
            handle: Some(handle),
            stop_tx,
        })
    }

    pub fn stop(mut self) {
        if send_control(&self.stop_tx, ()) {
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for AutoFetcher {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::db::{Db, FeedCreate, FeedUpdate, KeywordCreate, KeywordUpdate, NotificationCreate};
    use crate::types::{Criticality, DeliveryStatus, FeedType, NotificationChannel};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    const RSS_BODY: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Loopback Audit Feed</title>
    <link>http://127.0.0.1/</link>
    <description>Test feed</description>
    <item>
      <title>Ransomware exploits CVE-2025-12345</title>
      <link>http://127.0.0.1/item/1</link>
      <description>Patch now</description>
    </item>
  </channel>
</rss>"#;

    fn temp_db_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "threatdeck-autofetch-{}-{}.db",
            name,
            std::process::id()
        ))
    }

    fn cleanup_db(path: &std::path::Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    /// Binds a non-blocking loopback listener and returns it with its feed URL.
    fn loopback_listener() -> (TcpListener, String) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let address = listener.local_addr().expect("read listener address");
        (listener, format!("http://{}/feed.xml", address))
    }

    /// Serves `RSS_BODY` once over loopback, running `before_response` after
    /// the request arrives and before the response is written.
    fn serve_rss_once(
        listener: TcpListener,
        before_response: impl FnOnce() + Send + 'static,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut request = [0u8; 2048];
                        let _ = std::io::Read::read(&mut stream, &mut request);
                        before_response();
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/rss+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            RSS_BODY.len(),
                            RSS_BODY
                        );
                        let _ = std::io::Write::write_all(&mut stream, response.as_bytes());
                        let _ = std::io::Write::flush(&mut stream);
                        return;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => return,
                }
            }
        })
    }

    /// Serves `RSS_BODY` once over loopback and returns the feed URL.
    fn start_loopback_rss_server() -> (String, std::thread::JoinHandle<()>) {
        let (listener, url) = loopback_listener();
        (url, serve_rss_once(listener, || {}))
    }

    /// Runs one auto-fetch cycle against a loopback RSS feed and returns the
    /// number of enrichment jobs queued by that cycle.
    fn enrichment_jobs_after_one_cycle(name: &str, config: AppConfig) -> usize {
        let db_path = temp_db_path(name);
        cleanup_db(&db_path);

        let db = Db::open(&db_path).expect("open test db");
        db.init_schema().expect("init test schema");
        // Disable the demo catalog so the cycle only fetches the loopback feed.
        // The seeded feeds have seeded alerts attached, so they cannot be deleted.
        for existing in db.list_feeds(None).expect("list seeded feeds") {
            db.update_feed(
                existing.id,
                &FeedUpdate {
                    enabled: Some(false),
                    ..FeedUpdate::default()
                },
            )
            .expect("disable seeded feed");
        }

        let (url, server) = start_loopback_rss_server();
        db.create_feed(&FeedCreate {
            name: "Loopback RSS".into(),
            url,
            feed_type: FeedType::Rss,
            enabled: true,
            interval_secs: 300,
            ..FeedCreate::default()
        })
        .expect("create loopback feed");

        let (tx, rx) = mpsc::channel();
        let fetcher = AutoFetcher::spawn_with_interval(
            db_path.clone(),
            Duration::from_millis(10),
            TlsTrustStore::Bundled,
            config,
            tx,
        )
        .expect("spawn auto-fetcher");

        let feeds_attempted = match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(AutoFetchMessage::Completed {
                feeds_attempted, ..
            }) => feeds_attempted,
            Ok(AutoFetchMessage::Stopped) => {
                panic!("auto-fetcher stopped before completing a cycle")
            }
            Err(e) => panic!("timed out waiting for auto-fetch cycle: {}", e),
        };

        fetcher.stop();
        server.join().expect("join loopback server");

        assert_eq!(feeds_attempted, 1, "expected exactly one feed attempt");
        let jobs = db
            .list_enrichment_jobs(10)
            .expect("list enrichment jobs")
            .len();

        drop(db);
        cleanup_db(&db_path);
        jobs
    }

    #[test]
    fn push_error_caps_at_max() {
        let mut errors = Vec::new();
        for i in 0..MAX_ERRORS_PER_CYCLE + 5 {
            push_error(&mut errors, format!("error {}", i));
        }
        assert_eq!(errors.len(), MAX_ERRORS_PER_CYCLE + 1);
        assert!(errors.last().unwrap().contains("truncating"));
    }

    #[test]
    fn auto_fetcher_stop_sends_stopped_message() {
        let db_path = std::env::temp_dir().join(format!(
            "threatdeck-autofetch-stop-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&db_path);

        let (tx, rx) = mpsc::channel();
        // Use a long interval so the worker cannot start a second cycle.
        let fetcher = AutoFetcher::spawn(
            db_path.clone(),
            9999,
            TlsTrustStore::Bundled,
            AppConfig::default(),
            tx,
        )
        .expect("spawn should succeed");
        fetcher.stop();

        // We may get a Completed message first (DB open failed or empty feeds),
        // followed by Stopped. Collect all messages.
        let mut got_stopped = false;
        while let Ok(msg) = rx.recv_timeout(Duration::from_secs(2)) {
            if matches!(msg, AutoFetchMessage::Stopped) {
                got_stopped = true;
                break;
            }
        }
        assert!(got_stopped, "Expected Stopped message after stop()");

        cleanup_db(&db_path);
    }

    #[test]
    fn auto_fetch_skips_enrichment_when_disabled() {
        let mut config = AppConfig::default();
        config.enrichment.enabled = false;
        config.enrichment.enrich_only_alert_indicators = true;

        let jobs = enrichment_jobs_after_one_cycle("enrichment-disabled", config);
        assert_eq!(jobs, 0);
    }

    #[test]
    fn auto_fetch_queues_content_indicators_when_enrichment_enabled() {
        let mut config = AppConfig::default();
        config.enrichment.enabled = true;
        config.enrichment.enrich_only_alert_indicators = false;

        let jobs = enrichment_jobs_after_one_cycle("enrichment-enabled", config);
        assert_eq!(jobs, 1);
    }

    /// Feed A's server revokes feed B (disable or delete) before answering, so
    /// the same cycle must skip feed B without ever contacting its listener.
    fn stale_feed_revocation_case(name: &str, delete: bool) {
        let db_path = temp_db_path(name);
        cleanup_db(&db_path);

        let db = Db::open(&db_path).expect("open test db");
        db.init_schema().expect("init test schema");
        for existing in db.list_feeds(None).expect("list seeded feeds") {
            db.update_feed(
                existing.id,
                &FeedUpdate {
                    enabled: Some(false),
                    ..FeedUpdate::default()
                },
            )
            .expect("disable seeded feed");
        }

        let (listener_a, url_a) = loopback_listener();
        let (listener_b, url_b) = loopback_listener();

        let feed_a_id = db
            .create_feed(&FeedCreate {
                name: "Live feed".into(),
                url: url_a,
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .expect("create feed A");
        let feed_b_id = db
            .create_feed(&FeedCreate {
                name: "Revoked feed".into(),
                url: url_b,
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .expect("create feed B");
        assert!(
            feed_a_id < feed_b_id,
            "feed A must be fetched before feed B"
        );

        let hook_db_path = db_path.clone();
        let server_a = serve_rss_once(listener_a, move || {
            let hook_db = Db::open(&hook_db_path).expect("open hook db");
            if delete {
                hook_db.delete_feed(feed_b_id).expect("delete revoked feed");
            } else {
                hook_db
                    .update_feed(
                        feed_b_id,
                        &FeedUpdate {
                            enabled: Some(false),
                            ..FeedUpdate::default()
                        },
                    )
                    .expect("disable revoked feed");
            }
        });

        let (tx, rx) = mpsc::channel();
        let fetcher = AutoFetcher::spawn_with_interval(
            db_path.clone(),
            Duration::from_millis(10),
            TlsTrustStore::Bundled,
            AppConfig::default(),
            tx,
        )
        .expect("spawn auto-fetcher");

        let (attempted, succeeded) = match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(AutoFetchMessage::Completed {
                feeds_attempted,
                feeds_succeeded,
                ..
            }) => (feeds_attempted, feeds_succeeded),
            Ok(AutoFetchMessage::Stopped) => {
                panic!("auto-fetcher stopped before completing a cycle")
            }
            Err(e) => match listener_b.accept() {
                Ok(_) => panic!("revoked feed was contacted after mid-cycle revocation"),
                Err(_) => panic!("timed out waiting for auto-fetch cycle: {}", e),
            },
        };

        fetcher.stop();
        server_a.join().expect("join feed A server");

        assert_eq!(attempted, 1, "revoked feed must not count as attempted");
        assert_eq!(succeeded, 1, "feed A should be fetched successfully");

        match listener_b.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Ok(_) => panic!("revoked feed was contacted after mid-cycle revocation"),
            Err(e) => panic!("unexpected listener error: {}", e),
        }

        let revoked = db.get_feed(feed_b_id).expect("read revoked feed");
        if delete {
            assert!(revoked.is_none(), "feed B should have been deleted");
        } else {
            assert!(
                !revoked.expect("feed B row").enabled,
                "feed B should have been disabled"
            );
        }

        drop(db);
        cleanup_db(&db_path);
    }

    /// Spawns a one-shot loopback webhook that answers `200 OK` and returns the
    /// JSON body it received.
    fn spawn_capturing_webhook() -> (std::net::SocketAddr, std::thread::JoinHandle<String>) {
        use std::io::{Read, Write};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind webhook server");
        let addr = listener.local_addr().expect("read webhook address");
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept webhook client");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("set webhook read timeout");

            let mut buffer = [0u8; 1024];
            let mut request = Vec::new();
            let header_end = loop {
                let read = stream.read(&mut buffer).expect("read request headers");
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

            let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
            stream
                .write_all(response.as_bytes())
                .expect("write webhook response");
            stream.flush().expect("flush webhook response");

            String::from_utf8_lossy(&request[header_end..]).into_owned()
        });
        (addr, handle)
    }

    #[test]
    fn auto_fetch_enqueues_and_delivers_alert_to_webhook() {
        let db_path = temp_db_path("notify-delivery");
        cleanup_db(&db_path);

        let db = Db::open(&db_path).expect("open test db");
        db.init_schema().expect("init test schema");
        // Narrow the cycle down to one feed and one keyword so exactly one
        // alert (and therefore one delivery) is produced.
        for existing in db.list_feeds(None).expect("list seeded feeds") {
            db.update_feed(
                existing.id,
                &FeedUpdate {
                    enabled: Some(false),
                    ..FeedUpdate::default()
                },
            )
            .expect("disable seeded feed");
        }
        for keyword in db.list_keywords(false).expect("list seeded keywords") {
            db.update_keyword(
                keyword.id,
                &KeywordUpdate {
                    enabled: Some(false),
                    ..KeywordUpdate::default()
                },
            )
            .expect("disable seeded keyword");
        }
        db.create_keyword(&KeywordCreate {
            pattern: "Ransomware".into(),
            criticality: Criticality::Low,
            enabled: true,
            ..KeywordCreate::default()
        })
        .expect("create keyword");

        let (rss_listener, rss_url) = loopback_listener();
        let rss_server = serve_rss_once(rss_listener, || {});
        db.create_feed(&FeedCreate {
            name: "Loopback RSS".into(),
            url: rss_url,
            feed_type: FeedType::Rss,
            enabled: true,
            interval_secs: 300,
            ..FeedCreate::default()
        })
        .expect("create loopback feed");

        let (webhook_addr, webhook_server) = spawn_capturing_webhook();
        db.create_notification(&NotificationCreate {
            name: "Loopback webhook".into(),
            channel: NotificationChannel::Webhook,
            config_json: serde_json::json!({
                "url": format!("http://{webhook_addr}/hook"),
                "headers": {},
            })
            .to_string(),
            enabled: true,
            min_criticality: Criticality::Low,
            routing_json: None,
        })
        .expect("create webhook notification");

        let (tx, rx) = mpsc::channel();
        let fetcher = AutoFetcher::spawn_with_interval(
            db_path.clone(),
            Duration::from_millis(10),
            TlsTrustStore::Bundled,
            AppConfig::default(),
            tx,
        )
        .expect("spawn auto-fetcher");

        let (alerts_created, notifications_sent, notifications_failed) =
            match rx.recv_timeout(Duration::from_secs(10)) {
                Ok(AutoFetchMessage::Completed {
                    alerts_created,
                    notifications_sent,
                    notifications_failed,
                    ..
                }) => (alerts_created, notifications_sent, notifications_failed),
                Ok(AutoFetchMessage::Stopped) => {
                    panic!("auto-fetcher stopped before completing a cycle")
                }
                Err(e) => panic!("timed out waiting for auto-fetch cycle: {}", e),
            };

        fetcher.stop();
        rss_server.join().expect("join loopback rss server");
        let request = webhook_server.join().expect("join webhook server");

        assert!(
            alerts_created >= 1,
            "cycle should create at least one alert"
        );
        assert_eq!(notifications_sent, 1, "one webhook delivery should send");
        assert_eq!(notifications_failed, 0, "delivery must not fail");

        let payload: serde_json::Value =
            serde_json::from_str(&request).expect("webhook body is JSON");
        assert!(
            payload["alert_id"].as_i64().unwrap_or(0) >= 1,
            "payload should reference the alert: {payload}"
        );
        assert_eq!(payload["trigger_kind"], "alert");
        assert_eq!(payload["keyword"], "Ransomware");

        let deliveries = db
            .list_notification_deliveries(None, 10)
            .expect("list notification deliveries");
        assert_eq!(deliveries.len(), 1, "exactly one delivery row expected");
        assert_eq!(deliveries[0].status, DeliveryStatus::Sent);
        assert_eq!(deliveries[0].response_code, Some(200));

        drop(db);
        cleanup_db(&db_path);
    }

    #[test]
    fn auto_fetch_skips_feed_disabled_mid_cycle() {
        stale_feed_revocation_case("mid-cycle-disable", false);
    }

    #[test]
    fn auto_fetch_skips_feed_deleted_mid_cycle() {
        stale_feed_revocation_case("mid-cycle-delete", true);
    }
}
