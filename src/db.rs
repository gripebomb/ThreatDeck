use anyhow::{Context, Result};
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sentinel_ioc::{ExtractedIndicator, IndicatorType};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::feed::diagnostics::{redact_diagnostic_text, redact_url_credentials};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use crate::types::*;

pub struct Db {
    conn: Connection,
}

/// Parse SQLite timestamp string (format: "YYYY-MM-DD HH:MM:SS") to UTC DateTime.
fn parse_ts(s: &str) -> Option<DateTime<Utc>> {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S")
        .ok()
        .map(|dt| DateTime::from_naive_utc_and_offset(dt, Utc))
}

fn parse_db_datetime(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
        .or_else(|| parse_ts(s))
}

fn indicator_type_to_db(indicator_type: IndicatorType) -> &'static str {
    match indicator_type {
        IndicatorType::Ipv4 => "Ipv4",
        IndicatorType::Ipv6 => "Ipv6",
        IndicatorType::Domain => "Domain",
        IndicatorType::Url => "Url",
        IndicatorType::Email => "Email",
        IndicatorType::Md5 => "Md5",
        IndicatorType::Sha1 => "Sha1",
        IndicatorType::Sha256 => "Sha256",
        IndicatorType::Cve => "Cve",
        IndicatorType::MitreAttackTechnique => "MitreAttackTechnique",
        IndicatorType::OnionDomain => "OnionDomain",
        IndicatorType::OnionUrl => "OnionUrl",
        IndicatorType::CryptoWallet => "CryptoWallet",
        IndicatorType::CloudAccessKey => "CloudAccessKey",
        IndicatorType::Unknown => "Unknown",
    }
}

fn indicator_type_from_db(value: &str) -> IndicatorType {
    match value {
        "Ipv4" => IndicatorType::Ipv4,
        "Ipv6" => IndicatorType::Ipv6,
        "Domain" => IndicatorType::Domain,
        "Url" => IndicatorType::Url,
        "Email" => IndicatorType::Email,
        "Md5" => IndicatorType::Md5,
        "Sha1" => IndicatorType::Sha1,
        "Sha256" => IndicatorType::Sha256,
        "Cve" => IndicatorType::Cve,
        "MitreAttackTechnique" => IndicatorType::MitreAttackTechnique,
        "OnionDomain" => IndicatorType::OnionDomain,
        "OnionUrl" => IndicatorType::OnionUrl,
        "CryptoWallet" => IndicatorType::CryptoWallet,
        "CloudAccessKey" => IndicatorType::CloudAccessKey,
        _ => IndicatorType::Unknown,
    }
}

/// Maximum bound parameters SQLite will accept in a single statement.
/// The default `SQLITE_MAX_VARIABLE_NUMBER` is 999; we keep a safe margin.
const SQLITE_MAX_PARAMS: usize = 900;

/// Default lease duration (in seconds) granted when claiming an enrichment
/// job. A job whose lease expires while still `running` can be reclaimed by a
/// healthy worker (see `claim_next_enrichment_jobs_with_lease`).
const DEFAULT_ENRICHMENT_LEASE_SECS: i64 = 300;

/// Maximum number of times a claimed enrichment job may be recovered from an
/// expired lease before it is transitioned to `failed`.
const MAX_ENRICHMENT_ATTEMPTS: i64 = 5;

/// Default lease granted to a claimed notification delivery. A delivery stuck
/// in `sending` past this window can be reclaimed by another worker.
const DEFAULT_NOTIFICATION_LEASE_SECS: i64 = 120;

/// Exponential retry backoff is capped at 30 minutes.
const MAX_NOTIFICATION_BACKOFF_SECS: i64 = 1800;

/// First retry delay; doubles per attempt.
const BASE_NOTIFICATION_BACKOFF_SECS: i64 = 30;

/// Compute a safe chunk size for bulk statements given the number of bound
/// parameters per row, capped at SQLite's variable limit.
fn chunk_size_for_columns(columns: usize) -> usize {
    if columns == 0 {
        return usize::MAX;
    }
    SQLITE_MAX_PARAMS / columns
}

/// Chunk a slice into pieces whose per-row parameter count stays below the
/// SQLite bound-parameter limit.
fn chunks_for_columns<T>(items: &[T], columns: usize) -> impl Iterator<Item = &[T]> {
    let chunk_size = chunk_size_for_columns(columns);
    items.chunks(chunk_size.max(1))
}

fn indicator_types_to_json(types: &[IndicatorType]) -> Result<String> {
    let values = types
        .iter()
        .map(|indicator_type| indicator_type_to_db(*indicator_type))
        .collect::<Vec<_>>();
    serde_json::to_string(&values).map_err(Into::into)
}

fn indicator_types_from_json(value: &str) -> Vec<IndicatorType> {
    serde_json::from_str::<Vec<String>>(value)
        .unwrap_or_default()
        .into_iter()
        .map(|value| indicator_type_from_db(&value))
        .collect()
}

/// Score a single result, both when storing it and when computing fresh risk for routing.
pub(crate) fn risk_score_from_enrichment_fields(
    score: Option<i64>,
    verdict: Option<&str>,
    reputation: Option<&str>,
) -> Option<i64> {
    if let Some(score) = score {
        return Some(score.clamp(0, 100));
    }

    if verdict.is_some_and(|text| {
        text.as_bytes()
            .windows(b"known exploited".len())
            .any(|part| part.eq_ignore_ascii_case(b"known exploited"))
    }) {
        return Some(90);
    }

    match reputation? {
        "KnownRansomware" | "KnownC2" | "KnownMalware" | "KnownPhishing" | "Malicious" => Some(85),
        "Suspicious" => Some(60),
        "KnownScanner" => Some(25),
        "Benign" => Some(10),
        _ => None,
    }
}

fn feed_item_hash(feed: &Feed, item: &FetchedFeedItem) -> String {
    let hash_input = format!(
        "{}:{}:{}:{}:{}:{}",
        feed.id,
        item.url.as_deref().unwrap_or(""),
        item.title.as_deref().unwrap_or(""),
        item.date.map(|dt| dt.to_rfc3339()).unwrap_or_default(),
        item.description.as_deref().unwrap_or(""),
        item.raw_json.as_deref().unwrap_or("")
    );
    let mut hasher = Sha256::new();
    hasher.update(hash_input.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(unix)]
fn set_file_private_mode(path: &Path) -> Result<()> {
    if path.exists() {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("securing database file {}", path.display()))?;
    }
    Ok(())
}

impl Db {
    #[cfg(test)]
    pub fn new_in_memory_for_tests() -> Self {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA busy_timeout = 5000;").unwrap();
        Self { conn }
    }

    #[cfg(test)]
    pub(crate) fn execute_batch_for_tests(&self, sql: &str) {
        self.conn.execute_batch(sql).unwrap();
    }

    pub(crate) fn with_immediate_transaction<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let tx = rusqlite::Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let value = f()?;
        tx.commit()?;
        Ok(value)
    }

    pub fn open(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            // Create missing parent directories recursively as `0o700`; an
            // existing directory's mode is left untouched.
            if !parent.as_os_str().is_empty() && !parent.exists() {
                crate::config::create_dir_all_private(parent)?;
            }
        }

        let conn = Connection::open(path)
            .with_context(|| format!("opening database at {}", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout = 5000;",
        )?;

        // Keep the database and its WAL sidecars private. SQLite creates
        // `-wal`/`-shm` files with the main database file's permissions, so
        // chmodding the database before any write is enough for fresh
        // sidecars; any sidecars that already exist are fixed up directly.
        #[cfg(unix)]
        {
            set_file_private_mode(path)?;
            let wal_path = PathBuf::from(format!("{}-wal", path.display()));
            let shm_path = PathBuf::from(format!("{}-shm", path.display()));
            set_file_private_mode(&wal_path)?;
            set_file_private_mode(&shm_path)?;
        }

        Ok(Self { conn })
    }

    pub fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(include_str!("schema.sql"))?;
        let first_run = self.is_first_run_database()?;
        self.apply_catalog_updates()?;
        self.apply_enrichment_lease_migration()?;
        self.apply_notifications_v2_migration()?;
        self.apply_notification_deliveries_migration()?;
        self.ensure_builtin_enrichment_providers()?;
        if first_run {
            self.conn.execute_batch(include_str!("seed.sql"))?;
        }
        Ok(())
    }

    fn apply_catalog_updates(&self) -> Result<()> {
        let catalog_marker: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM app_meta WHERE key = 'catalog_seed_version'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if catalog_marker.as_deref() != Some("catalog-v3") {
            self.conn
                .execute_batch(include_str!("catalog-updates.sql"))?;
        }
        // Idempotent triage schema migration (v2026-05-11)
        let _ = self.conn.execute(
            "ALTER TABLE alerts ADD COLUMN status TEXT NOT NULL DEFAULT 'New'",
            [],
        );
        let _ = self.conn.execute(
            "ALTER TABLE alerts ADD COLUMN disposition TEXT NOT NULL DEFAULT 'Unknown'",
            [],
        );
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN severity_override TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN confidence_score INTEGER", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN owner TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN triage_notes TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN acknowledged_at TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN investigating_at TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN escalated_at TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN closed_at TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN closed_reason TEXT", []);
        let _ = self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)",
            [],
        );
        let _ = self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_disposition ON alerts(disposition)",
            [],
        );
        let _ = self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_owner ON alerts(owner)",
            [],
        );
        let _ = self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_closed_at ON alerts(closed_at)",
            [],
        );
        let _ = self.conn.execute(
            "CREATE TABLE IF NOT EXISTS alert_triage_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                old_value TEXT,
                new_value TEXT,
                note TEXT,
                actor TEXT NOT NULL DEFAULT 'local',
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(alert_id) REFERENCES alerts(id) ON DELETE CASCADE
            )",
            [],
        );
        let _ = self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_triage_events_alert ON alert_triage_events(alert_id, created_at)", [],
        );
        // Idempotent feed fetch diagnostics migration (v2026-05-15)
        let _ = self.conn.execute(
            "ALTER TABLE feeds ADD COLUMN last_fetch_success_at TIMESTAMP",
            [],
        );
        let _ = self.conn.execute(
            "ALTER TABLE feeds ADD COLUMN last_fetch_failed_at TIMESTAMP",
            [],
        );
        let _ = self
            .conn
            .execute("ALTER TABLE feeds ADD COLUMN last_failure_phase TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE feeds ADD COLUMN last_failure_kind TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE feeds ADD COLUMN last_http_status INTEGER", []);
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS feed_fetch_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                feed_id INTEGER NOT NULL,
                attempted_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                success INTEGER NOT NULL,
                url TEXT NOT NULL,
                final_url TEXT,
                http_status INTEGER,
                elapsed_ms INTEGER NOT NULL,
                failure_phase TEXT,
                failure_kind TEXT,
                error_summary TEXT,
                error_detail TEXT,
                items_seen INTEGER,
                items_new INTEGER,
                FOREIGN KEY(feed_id) REFERENCES feeds(id) ON DELETE CASCADE
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_feed_fetch_attempts_feed
             ON feed_fetch_attempts(feed_id, attempted_at DESC)",
            [],
        )?;
        // Idempotent enrichment rate-limit ledger (global, DB-persisted minute
        // window shared across workers and connections).
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS enrichment_provider_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                provider_id INTEGER NOT NULL,
                requested_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(provider_id) REFERENCES enrichment_providers(id) ON DELETE CASCADE
            )",
            [],
        )?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_enrichment_provider_requests_window
             ON enrichment_provider_requests(provider_id, requested_at)",
            [],
        )?;
        Ok(())
    }

    /// Add `lease_expires_at` to `enrichment_jobs` for databases created
    /// before the lease-recovery work. SQLite does not support
    /// `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`, so probe `PRAGMA
    /// table_info` first and only alter when the column is absent.
    fn apply_enrichment_lease_migration(&self) -> Result<()> {
        let mut stmt = self.conn.prepare("PRAGMA table_info(enrichment_jobs)")?;
        let has_lease_column = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .iter()
            .any(|name| name == "lease_expires_at");
        drop(stmt);

        if !has_lease_column {
            self.conn.execute(
                "ALTER TABLE enrichment_jobs ADD COLUMN lease_expires_at TIMESTAMP",
                [],
            )?;
        }
        Ok(())
    }

    fn apply_notifications_v2_migration(&self) -> Result<()> {
        const MARK_V2: &str = "INSERT OR REPLACE INTO app_meta (key, value)
                               VALUES ('notifications_schema_version', 'v2')";
        let schema_state = || {
            self.conn.query_row(
                "SELECT instr(sql, '''Matrix''') > 0 AND instr(sql, 'routing_json') > 0,
                        EXISTS (SELECT 1 FROM app_meta
                                WHERE key = 'notifications_schema_version' AND value = 'v2')
                 FROM sqlite_master WHERE type = 'table' AND name = 'notifications'",
                [],
                |row| Ok((row.get::<_, bool>(0)?, row.get::<_, bool>(1)?)),
            )
        };
        let (current, marked) = schema_state()?;
        if current {
            if !marked {
                self.conn.execute(MARK_V2, [])?;
            }
            return Ok(());
        }

        // DROP TABLE would cascade to the outbox. SQLite ignores changes to
        // foreign_keys inside transactions, so bracket the entire transaction.
        self.conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
        let result = (|| -> Result<()> {
            let tx =
                rusqlite::Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
            // A second process may have migrated while we waited for the lock.
            if !schema_state()?.0 {
                tx.execute_batch(
                    "CREATE TABLE notifications_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT NOT NULL,
                        channel TEXT NOT NULL CHECK(channel IN ('Email','Webhook','Discord','Slack','Teams','Ntfy','Matrix')),
                        config_json TEXT NOT NULL,
                        enabled INTEGER NOT NULL DEFAULT 1,
                        min_criticality TEXT NOT NULL DEFAULT 'Low' CHECK(min_criticality IN ('Low','Medium','High','Critical')),
                        routing_json TEXT,
                        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                    );
                    INSERT INTO notifications_new
                        (id, name, channel, config_json, enabled, min_criticality, routing_json, created_at, updated_at)
                    SELECT id, name, channel, config_json, enabled, min_criticality, NULL, created_at, created_at
                    FROM notifications;
                    UPDATE sqlite_sequence SET seq = (SELECT seq FROM sqlite_sequence WHERE name = 'notifications')
                    WHERE name = 'notifications_new' AND seq < (SELECT seq FROM sqlite_sequence WHERE name = 'notifications');
                    DROP TABLE notifications;
                    ALTER TABLE notifications_new RENAME TO notifications;",
                )?;
            }
            tx.execute(MARK_V2, [])?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                anyhow::bail!("foreign key violation after migrating notifications to v2");
            }
            tx.commit()?;
            Ok(())
        })();
        self.conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        result
    }

    /// Idempotent migration adding the delivery outbox table for notification
    /// retries. Safe to run on every startup and on databases created before
    /// the table existed.
    fn apply_notification_deliveries_migration(&self) -> Result<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS notification_deliveries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                notification_id INTEGER NOT NULL,
                alert_id INTEGER,
                trigger_kind TEXT NOT NULL DEFAULT 'alert'
                    CHECK(trigger_kind IN ('alert','enrichment','test')),
                status TEXT NOT NULL
                    CHECK(status IN ('pending','sending','sent','retrying','failed')),
                attempt_count INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 5,
                next_attempt_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_attempt_at TIMESTAMP,
                lease_expires_at TIMESTAMP,
                delivered_at TIMESTAMP,
                response_code INTEGER,
                error_message TEXT,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (notification_id) REFERENCES notifications(id) ON DELETE CASCADE,
                FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_notif_deliveries_alert_channel
                ON notification_deliveries(alert_id, notification_id)
                WHERE alert_id IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_notif_deliveries_poll
                ON notification_deliveries(status, next_attempt_at);
            CREATE INDEX IF NOT EXISTS idx_notif_deliveries_notif_created
                ON notification_deliveries(notification_id, created_at DESC);",
        )?;
        Ok(())
    }

    fn is_first_run_database(&self) -> Result<bool> {
        let seed_marker: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM app_meta WHERE key = 'first_run_seed_version'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if seed_marker.is_some() {
            return Ok(false);
        }

        let feed_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM feeds", [], |row| row.get(0))?;
        let keyword_count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM keywords", [], |row| row.get(0))?;
        let alert_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM alerts", [], |row| row.get(0))?;
        Ok(feed_count == 0 && keyword_count == 0 && alert_count == 0)
    }

    fn ensure_builtin_enrichment_providers(&self) -> Result<()> {
        self.create_enrichment_provider_if_missing(&EnrichmentProviderCreate {
            name: "cisa-kev".into(),
            provider_type: "cisa_kev".into(),
            enabled: true,
            config_json: None,
            secret_ref: None,
            rate_limit_per_minute: None,
            supports_types: vec![IndicatorType::Cve],
        })?;
        self.create_enrichment_provider_if_missing(&EnrichmentProviderCreate {
            name: "urlhaus".into(),
            provider_type: "urlhaus".into(),
            enabled: false,
            config_json: Some(r#"{"cache_ttl_hours":12}"#.into()),
            secret_ref: Some("env:URLHAUS_AUTH_KEY".into()),
            rate_limit_per_minute: Some(30),
            supports_types: vec![
                IndicatorType::Url,
                IndicatorType::Domain,
                IndicatorType::Ipv4,
                IndicatorType::Md5,
                IndicatorType::Sha256,
            ],
        })?;
        Ok(())
    }

    // ── Feeds ─────────────────────────────────────────────────────────────

    pub fn create_feed(&self, feed: &FeedCreate) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO feeds (name, url, feed_type, enabled, interval_secs, api_template_id, api_key, custom_headers, tor_proxy)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                feed.name, feed.url, format!("{:?}", feed.feed_type),
                feed.enabled as i64, feed.interval_secs as i64,
                feed.api_template_id, feed.api_key, feed.custom_headers, feed.tor_proxy
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn get_feed(&self, id: i64) -> Result<Option<Feed>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, url, feed_type, enabled, interval_secs, last_fetch_at, last_error,
                    last_fetch_success_at, last_fetch_failed_at, last_failure_phase, last_failure_kind,
                    last_http_status, consecutive_failures, content_hash, created_at, api_template_id,
                    api_key, custom_headers, tor_proxy
             FROM feeds WHERE id = ?1"
        )?;
        stmt.query_row([id], Self::row_to_feed)
            .optional()
            .map_err(Into::into)
    }

    pub fn list_feeds(&self, filter: Option<&str>) -> Result<Vec<Feed>> {
        let has_filter = filter.map(|f| !f.is_empty()).unwrap_or(false);
        let sql = if has_filter {
            "SELECT id, name, url, feed_type, enabled, interval_secs, last_fetch_at, last_error,
                    last_fetch_success_at, last_fetch_failed_at, last_failure_phase, last_failure_kind,
                    last_http_status, consecutive_failures, content_hash, created_at, api_template_id,
                    api_key, custom_headers, tor_proxy
             FROM feeds WHERE name LIKE ?1 OR url LIKE ?1 ORDER BY id"
        } else {
            "SELECT id, name, url, feed_type, enabled, interval_secs, last_fetch_at, last_error,
                    last_fetch_success_at, last_fetch_failed_at, last_failure_phase, last_failure_kind,
                    last_http_status, consecutive_failures, content_hash, created_at, api_template_id,
                    api_key, custom_headers, tor_proxy
             FROM feeds ORDER BY id"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = if has_filter {
            stmt.query_map([format!("%{}%", filter.unwrap())], Self::row_to_feed)?
        } else {
            stmt.query_map([], Self::row_to_feed)?
        };
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn update_feed(&self, id: i64, feed: &FeedUpdate) -> Result<()> {
        self.conn.execute(
            "UPDATE feeds SET
                name = COALESCE(?1, name),
                url = COALESCE(?2, url),
                feed_type = COALESCE(?3, feed_type),
                enabled = COALESCE(?4, enabled),
                interval_secs = COALESCE(?5, interval_secs),
                api_template_id = ?6,
                api_key = ?7,
                custom_headers = ?8,
                tor_proxy = ?9
             WHERE id = ?10",
            params![
                feed.name.as_ref(),
                feed.url.as_ref(),
                feed.feed_type.map(|t| format!("{:?}", t)),
                feed.enabled.map(|e| e as i64),
                feed.interval_secs.map(|i| i as i64),
                feed.api_template_id,
                feed.api_key.as_ref(),
                feed.custom_headers.as_ref(),
                feed.tor_proxy.as_ref(),
                id
            ],
        )?;
        Ok(())
    }

    pub fn delete_feed(&self, id: i64) -> Result<()> {
        self.conn.execute("DELETE FROM feeds WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn update_feed_health(
        &self,
        id: i64,
        success: bool,
        error: Option<&str>,
        content_hash: Option<&str>,
    ) -> Result<()> {
        if success {
            self.conn.execute(
                "UPDATE feeds SET consecutive_failures = 0, last_error = NULL, content_hash = ?1, last_fetch_at = CURRENT_TIMESTAMP WHERE id = ?2",
                params![content_hash, id],
            )?;
        } else {
            self.conn.execute(
                "UPDATE feeds SET consecutive_failures = consecutive_failures + 1, last_error = ?1, last_fetch_at = CURRENT_TIMESTAMP WHERE id = ?2",
                params![error, id],
            )?;
        }
        Ok(())
    }

    pub fn reset_feed_failures(&self, id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE feeds SET consecutive_failures = 0, last_error = NULL WHERE id = ?1",
            [id],
        )?;
        Ok(())
    }

    pub fn toggle_feed_enabled(&self, id: i64) -> Result<()> {
        self.conn
            .execute("UPDATE feeds SET enabled = NOT enabled WHERE id = ?1", [id])?;
        Ok(())
    }

    fn row_to_feed(row: &rusqlite::Row) -> rusqlite::Result<Feed> {
        let feed_type_str: String = row.get(3)?;
        let last_fetch: Option<String> = row.get(6)?;
        let last_success: Option<String> = row.get(8)?;
        let last_failed: Option<String> = row.get(9)?;
        let created: String = row.get(15)?;
        Ok(Feed {
            id: row.get(0)?,
            name: row.get(1)?,
            url: row.get(2)?,
            feed_type: FeedType::from(feed_type_str.as_str()),
            enabled: row.get::<_, i64>(4)? != 0,
            interval_secs: row.get::<_, i64>(5)? as u64,
            last_fetch_at: last_fetch.and_then(|s| parse_ts(&s)),
            last_error: row.get(7)?,
            last_fetch_success_at: last_success.and_then(|s| parse_ts(&s)),
            last_fetch_failed_at: last_failed.and_then(|s| parse_ts(&s)),
            last_failure_phase: row.get(10)?,
            last_failure_kind: row.get(11)?,
            last_http_status: row.get::<_, Option<i64>>(12)?.map(|status| status as u16),
            consecutive_failures: row.get::<_, i64>(13)? as u32,
            content_hash: row.get(14)?,
            created_at: parse_ts(&created).unwrap_or_else(Utc::now),
            api_template_id: row.get(16)?,
            api_key: row.get(17)?,
            custom_headers: row.get(18)?,
            tor_proxy: row.get(19)?,
        })
    }

    // ── Feed Items ────────────────────────────────────────────────────────

    pub fn upsert_feed_item(&self, item: &NewFeedItem) -> Result<i64> {
        self.conn.execute(
            "INSERT OR IGNORE INTO feed_items
             (feed_id, title, url, author, summary, content, published_at, content_hash, metadata_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                item.feed_id,
                item.title,
                item.url,
                item.author,
                item.summary,
                item.content,
                item.published_at.map(|dt| dt.to_rfc3339()),
                item.content_hash,
                item.metadata_json,
            ],
        )?;
        self.conn
            .query_row(
                "SELECT id FROM feed_items WHERE content_hash = ?1",
                [&item.content_hash],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    pub fn list_feed_items(&self, filter: &FeedItemFilter) -> Result<Vec<FeedItemWithFeed>> {
        let mut clauses = Vec::new();
        let mut values: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

        if let Some(feed_id) = filter.feed_id {
            clauses.push("fi.feed_id = ?".to_string());
            values.push(Box::new(feed_id));
        }
        if filter.unread_only {
            clauses.push("fi.read = 0".to_string());
        }
        if let Some(text) = filter.text.as_ref().filter(|text| !text.is_empty()) {
            clauses.push("(fi.title LIKE ? OR COALESCE(fi.summary, '') LIKE ? OR COALESCE(fi.content, '') LIKE ? OR COALESCE(fi.url, '') LIKE ? OR f.name LIKE ?)".to_string());
            let pattern = format!("%{}%", text);
            for _ in 0..5 {
                values.push(Box::new(pattern.clone()));
            }
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        let limit_sql = filter
            .limit
            .map(|limit| format!(" LIMIT {}", limit))
            .unwrap_or_default();
        let sql = format!(
            "SELECT fi.id, fi.feed_id, fi.title, fi.url, fi.author, fi.summary, fi.content,
                    fi.published_at, fi.fetched_at, fi.content_hash, fi.read, fi.metadata_json,
                    f.name
             FROM feed_items fi
             JOIN feeds f ON fi.feed_id = f.id
             {}
             ORDER BY COALESCE(fi.published_at, fi.fetched_at) DESC, fi.id DESC{}",
            where_sql, limit_sql
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let refs: Vec<&dyn rusqlite::ToSql> = values.iter().map(|value| value.as_ref()).collect();
        let rows = stmt.query_map(
            rusqlite::params_from_iter(refs),
            Self::row_to_feed_item_with_feed,
        )?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn get_feed_item(&self, id: i64) -> Result<Option<FeedItemWithFeed>> {
        let mut stmt = self.conn.prepare(
            "SELECT fi.id, fi.feed_id, fi.title, fi.url, fi.author, fi.summary, fi.content,
                    fi.published_at, fi.fetched_at, fi.content_hash, fi.read, fi.metadata_json,
                    f.name
             FROM feed_items fi
             JOIN feeds f ON fi.feed_id = f.id
             WHERE fi.id = ?1",
        )?;
        stmt.query_row([id], Self::row_to_feed_item_with_feed)
            .optional()
            .map_err(Into::into)
    }

    pub fn mark_feed_item_read(&self, id: i64, read: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE feed_items SET read = ?1 WHERE id = ?2",
            params![read as i64, id],
        )?;
        Ok(())
    }

    pub fn cache_feed_item_content(&self, id: i64, content: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE feed_items SET content = ?1 WHERE id = ?2",
            params![content, id],
        )?;
        Ok(())
    }

    pub fn store_feed_result_items(&self, feed: &Feed, result: &FeedResult) -> Result<usize> {
        Ok(self
            .store_feed_result_items_with_ids(feed, result)?
            .into_iter()
            .filter(|stored| stored.inserted)
            .count())
    }

    pub fn store_feed_result_items_with_ids(
        &self,
        feed: &Feed,
        result: &FeedResult,
    ) -> Result<Vec<StoredFeedItem>> {
        if result.items.is_empty() {
            return Ok(Vec::new());
        }

        let new_items: Vec<NewFeedItem> = result
            .items
            .iter()
            .map(|item| NewFeedItem {
                feed_id: feed.id,
                title: item
                    .title
                    .clone()
                    .or_else(|| item.url.clone())
                    .unwrap_or_else(|| "Untitled article".to_string()),
                url: item.url.clone(),
                author: item.source.clone(),
                summary: item.description.clone(),
                content: None,
                published_at: item.date,
                content_hash: feed_item_hash(feed, item),
                metadata_json: item.raw_json.clone(),
            })
            .collect();

        // Insert each item one at a time inside a write transaction. The
        // `inserted` flag reflects the *actual* outcome of `INSERT OR IGNORE`
        // (changed row count), not a pre-insert snapshot, so concurrent
        // writers agree on exactly one insertion per unique `content_hash`.
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .with_context(|| "starting feed item store transaction")?;

        let mut stored_items = Vec::with_capacity(new_items.len());
        for item in &new_items {
            let changed = tx.execute(
                "INSERT OR IGNORE INTO feed_items
                 (feed_id, title, url, author, summary, content, published_at, content_hash, metadata_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    item.feed_id,
                    item.title,
                    item.url,
                    item.author,
                    item.summary,
                    item.content,
                    item.published_at.map(|dt| dt.to_rfc3339()),
                    item.content_hash,
                    item.metadata_json,
                ],
            )?;

            let (id, inserted) = if changed == 1 {
                (tx.last_insert_rowid(), true)
            } else {
                let id = tx.query_row(
                    "SELECT id FROM feed_items WHERE content_hash = ?1",
                    [&item.content_hash],
                    |row| row.get(0),
                )?;
                (id, false)
            };

            stored_items.push(StoredFeedItem { id, inserted });
        }

        tx.commit()?;
        Ok(stored_items)
    }

    pub fn record_feed_fetch_attempt(
        &self,
        feed_id: i64,
        attempt: &crate::feed::diagnostics::FetchAttempt,
    ) -> Result<i64> {
        let diagnostic = attempt.diagnostic.as_ref();
        let url = redact_url_credentials(&attempt.url);
        let final_url = attempt.final_url.as_deref().map(redact_url_credentials);
        let summary = diagnostic.map(|d| redact_diagnostic_text(&d.summary));
        let detail = diagnostic
            .and_then(|d| d.detail.as_deref())
            .map(redact_diagnostic_text);
        self.conn.execute(
            "INSERT INTO feed_fetch_attempts
             (feed_id, success, url, final_url, http_status, elapsed_ms,
              failure_phase, failure_kind, error_summary, error_detail, items_seen, items_new)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                feed_id,
                attempt.success as i64,
                url,
                final_url,
                attempt.http_status.map(|status| status as i64),
                attempt.elapsed_ms as i64,
                diagnostic.map(|d| d.phase.label()),
                diagnostic.map(|d| d.kind.label()),
                summary,
                detail,
                attempt.items_seen.map(|value| value as i64),
                attempt.items_new.map(|value| value as i64),
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_feed_fetch_attempts(
        &self,
        feed_id: i64,
        limit: usize,
    ) -> Result<Vec<crate::feed::diagnostics::FetchAttempt>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, feed_id, attempted_at, success, url, final_url, http_status, elapsed_ms,
                    failure_phase, failure_kind, error_summary, error_detail, items_seen, items_new
             FROM feed_fetch_attempts
             WHERE feed_id = ?1
             ORDER BY attempted_at DESC, id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![feed_id, limit as i64], Self::row_to_fetch_attempt)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn record_feed_fetch_outcome(
        &self,
        feed_id: i64,
        attempt: &crate::feed::diagnostics::FetchAttempt,
        content_hash: Option<&str>,
    ) -> Result<i64> {
        let attempt_id = self.record_feed_fetch_attempt(feed_id, attempt)?;
        let diagnostic = attempt.diagnostic.as_ref();
        let last_error = diagnostic.map(|d| redact_diagnostic_text(&d.summary));

        if attempt.success {
            self.conn.execute(
                "UPDATE feeds SET
                    consecutive_failures = 0,
                    last_error = NULL,
                    last_failure_phase = NULL,
                    last_failure_kind = NULL,
                    last_http_status = NULL,
                    content_hash = ?1,
                    last_fetch_at = CURRENT_TIMESTAMP,
                    last_fetch_success_at = CURRENT_TIMESTAMP
                 WHERE id = ?2",
                params![content_hash, feed_id],
            )?;
        } else {
            self.conn.execute(
                "UPDATE feeds SET
                    consecutive_failures = consecutive_failures + 1,
                    last_error = ?1,
                    last_failure_phase = ?2,
                    last_failure_kind = ?3,
                    last_http_status = ?4,
                    last_fetch_at = CURRENT_TIMESTAMP,
                    last_fetch_failed_at = CURRENT_TIMESTAMP
                 WHERE id = ?5",
                params![
                    last_error,
                    diagnostic.map(|d| d.phase.label()),
                    diagnostic.map(|d| d.kind.label()),
                    attempt.http_status.map(|status| status as i64),
                    feed_id,
                ],
            )?;
        }

        Ok(attempt_id)
    }

    fn row_to_fetch_attempt(
        row: &rusqlite::Row,
    ) -> rusqlite::Result<crate::feed::diagnostics::FetchAttempt> {
        use crate::feed::diagnostics::{
            FetchAttempt, FetchDiagnostic, FetchFailureKind, FetchFailurePhase,
        };

        let attempted_at: String = row.get(2)?;
        let url: String = row.get(4)?;
        let final_url: Option<String> = row.get(5)?;
        let http_status = row.get::<_, Option<i64>>(6)?.map(|status| status as u16);
        let elapsed_ms = row.get::<_, i64>(7)? as u128;
        let failure_phase: Option<String> = row.get(8)?;
        let failure_kind: Option<String> = row.get(9)?;
        let error_summary: Option<String> = row.get(10)?;
        let error_detail: Option<String> = row.get(11)?;

        let diagnostic = error_summary.map(|summary| FetchDiagnostic {
            phase: failure_phase
                .as_deref()
                .map(FetchFailurePhase::from_label)
                .unwrap_or(FetchFailurePhase::Unknown),
            kind: failure_kind
                .as_deref()
                .map(FetchFailureKind::from_label)
                .unwrap_or(FetchFailureKind::Unknown),
            summary,
            detail: error_detail,
            http_status,
            url: url.clone(),
            final_url: final_url.clone(),
            elapsed_ms,
        });

        Ok(FetchAttempt {
            id: row.get(0)?,
            feed_id: row.get(1)?,
            attempted_at: parse_db_datetime(&attempted_at),
            success: row.get::<_, i64>(3)? != 0,
            url,
            final_url,
            http_status,
            elapsed_ms,
            diagnostic,
            items_seen: row.get::<_, Option<i64>>(12)?.map(|value| value as usize),
            items_new: row.get::<_, Option<i64>>(13)?.map(|value| value as usize),
        })
    }

    fn row_to_feed_item_with_feed(row: &rusqlite::Row) -> rusqlite::Result<FeedItemWithFeed> {
        let published: Option<String> = row.get(7)?;
        let fetched: String = row.get(8)?;
        Ok(FeedItemWithFeed {
            item: FeedItem {
                id: row.get(0)?,
                feed_id: row.get(1)?,
                title: row.get(2)?,
                url: row.get(3)?,
                author: row.get(4)?,
                summary: row.get(5)?,
                content: row.get(6)?,
                published_at: published.and_then(|value| parse_db_datetime(&value)),
                fetched_at: parse_db_datetime(&fetched).unwrap_or_else(Utc::now),
                content_hash: row.get(9)?,
                read: row.get::<_, i64>(10)? != 0,
                metadata_json: row.get(11)?,
            },
            feed_name: row.get(12)?,
        })
    }

    // ── Templates ─────────────────────────────────────────────────────────

    pub fn create_template(&self, tmpl: &ApiTemplateCreate) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO api_templates (name, jsonpath_title, jsonpath_description, jsonpath_date, jsonpath_url, jsonpath_source, pagination_config)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                tmpl.name, tmpl.jsonpath_title, tmpl.jsonpath_description,
                tmpl.jsonpath_date, tmpl.jsonpath_url, tmpl.jsonpath_source, tmpl.pagination_config
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn get_template(&self, id: i64) -> Result<Option<ApiTemplate>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, jsonpath_title, jsonpath_description, jsonpath_date, jsonpath_url, jsonpath_source, pagination_config, created_at
             FROM api_templates WHERE id = ?1"
        )?;
        stmt.query_row([id], Self::row_to_template)
            .optional()
            .map_err(Into::into)
    }

    pub fn get_template_by_name(&self, name: &str) -> Result<Option<ApiTemplate>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, jsonpath_title, jsonpath_description, jsonpath_date, jsonpath_url, jsonpath_source, pagination_config, created_at
             FROM api_templates WHERE name = ?1"
        )?;
        stmt.query_row([name], Self::row_to_template)
            .optional()
            .map_err(Into::into)
    }

    pub fn list_templates(&self) -> Result<Vec<ApiTemplate>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, jsonpath_title, jsonpath_description, jsonpath_date, jsonpath_url, jsonpath_source, pagination_config, created_at
             FROM api_templates ORDER BY name"
        )?;
        let rows = stmt.query_map([], Self::row_to_template)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    fn row_to_template(row: &rusqlite::Row) -> rusqlite::Result<ApiTemplate> {
        let created: String = row.get(8)?;
        Ok(ApiTemplate {
            id: row.get(0)?,
            name: row.get(1)?,
            jsonpath_title: row.get(2)?,
            jsonpath_description: row.get(3)?,
            jsonpath_date: row.get(4)?,
            jsonpath_url: row.get(5)?,
            jsonpath_source: row.get(6)?,
            pagination_config: row.get(7)?,
            created_at: parse_ts(&created).unwrap_or_else(Utc::now),
        })
    }

    // ── Keywords ────────────────────────────────────────────────────────────

    pub fn create_keyword(&self, kw: &KeywordCreate) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO keywords (pattern, is_regex, case_sensitive, criticality, enabled)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                kw.pattern,
                kw.is_regex as i64,
                kw.case_sensitive as i64,
                format!("{:?}", kw.criticality),
                kw.enabled as i64
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn get_keyword(&self, id: i64) -> Result<Option<Keyword>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, pattern, is_regex, case_sensitive, criticality, enabled, created_at FROM keywords WHERE id = ?1"
        )?;
        stmt.query_row([id], Self::row_to_keyword)
            .optional()
            .map_err(Into::into)
    }

    pub fn list_keywords(&self, enabled_only: bool) -> Result<Vec<Keyword>> {
        let sql = if enabled_only {
            "SELECT id, pattern, is_regex, case_sensitive, criticality, enabled, created_at FROM keywords WHERE enabled = 1 ORDER BY id"
        } else {
            "SELECT id, pattern, is_regex, case_sensitive, criticality, enabled, created_at FROM keywords ORDER BY id"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], Self::row_to_keyword)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn update_keyword(&self, id: i64, kw: &KeywordUpdate) -> Result<()> {
        self.conn.execute(
            "UPDATE keywords SET
                pattern = COALESCE(?1, pattern),
                is_regex = COALESCE(?2, is_regex),
                case_sensitive = COALESCE(?3, case_sensitive),
                criticality = COALESCE(?4, criticality),
                enabled = COALESCE(?5, enabled)
             WHERE id = ?6",
            params![
                kw.pattern.as_ref(),
                kw.is_regex.map(|v| v as i64),
                kw.case_sensitive.map(|v| v as i64),
                kw.criticality.map(|c| format!("{:?}", c)),
                kw.enabled.map(|v| v as i64),
                id
            ],
        )?;
        Ok(())
    }

    pub fn delete_keyword(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM keywords WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn toggle_keyword_enabled(&self, id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE keywords SET enabled = NOT enabled WHERE id = ?1",
            [id],
        )?;
        Ok(())
    }

    fn row_to_keyword(row: &rusqlite::Row) -> rusqlite::Result<Keyword> {
        let criticality_str: String = row.get(4)?;
        let created: String = row.get(6)?;
        Ok(Keyword {
            id: row.get(0)?,
            pattern: row.get(1)?,
            is_regex: row.get::<_, i64>(2)? != 0,
            case_sensitive: row.get::<_, i64>(3)? != 0,
            criticality: Criticality::from(criticality_str.as_str()),
            enabled: row.get::<_, i64>(5)? != 0,
            created_at: parse_ts(&created).unwrap_or_else(Utc::now),
        })
    }

    // ── Alerts ────────────────────────────────────────────────────────────

    pub fn create_alert(&self, alert: &AlertCreate) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO alerts (feed_id, keyword_id, title, content_snippet, criticality, content_hash, metadata_json, status, disposition, detected_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'New', 'Unknown', ?8)",
            params![
                alert.feed_id, alert.keyword_id, alert.title, alert.content_snippet,
                format!("{:?}", alert.criticality), alert.content_hash, alert.metadata_json,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Atomically insert `alert` unless an alert with the same `content_hash`
    /// was detected within `dedup_window`. Runs inside a `BEGIN IMMEDIATE`
    /// transaction so concurrent callers cannot both observe "no duplicate"
    /// and then both insert (check-then-insert race).
    pub fn create_alert_if_not_duplicate(
        &self,
        alert: &AlertCreate,
        dedup_window: Duration,
    ) -> Result<Option<i64>> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .with_context(|| "starting alert dedup transaction")?;
        let since = (Utc::now() - dedup_window).to_rfc3339();

        let duplicate = tx
            .query_row(
                "SELECT 1 FROM alerts
                 WHERE content_hash = ?1 AND julianday(detected_at) > julianday(?2)
                 LIMIT 1",
                params![alert.content_hash, since],
                |_row| Ok(()),
            )
            .optional()?
            .is_some();

        if duplicate {
            tx.commit()?;
            return Ok(None);
        }

        tx.execute(
            "INSERT INTO alerts (feed_id, keyword_id, title, content_snippet, criticality, content_hash, metadata_json, status, disposition, detected_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'New', 'Unknown', ?8)",
            params![
                alert.feed_id, alert.keyword_id, alert.title, alert.content_snippet,
                format!("{:?}", alert.criticality), alert.content_hash, alert.metadata_json,
                Utc::now().to_rfc3339()
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(Some(id))
    }

    pub fn get_alert(&self, id: i64) -> Result<Option<Alert>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, feed_id, keyword_id, title, content_snippet, criticality, read, content_hash, detected_at, metadata_json,
                    status, disposition, severity_override, confidence_score, owner, triage_notes,
                    acknowledged_at, investigating_at, escalated_at, closed_at, closed_reason
             FROM alerts WHERE id = ?1"
        )?;
        stmt.query_row([id], Self::row_to_alert)
            .optional()
            .map_err(Into::into)
    }

    pub fn list_recent_open_alerts_for_indicator(
        &self,
        indicator_id: i64,
        max_age_hours: i64,
    ) -> Result<Vec<Alert>> {
        let cutoff = Utc::now() - Duration::hours(max_age_hours.max(1));
        let mut stmt = self.conn.prepare(
            "SELECT a.id, a.feed_id, a.keyword_id, a.title, a.content_snippet, a.criticality,
                    a.read, a.content_hash, a.detected_at, a.metadata_json, a.status, a.disposition,
                    a.severity_override, a.confidence_score, a.owner, a.triage_notes,
                    a.acknowledged_at, a.investigating_at, a.escalated_at, a.closed_at, a.closed_reason
             FROM alert_indicators ai JOIN alerts a ON a.id = ai.alert_id
             WHERE ai.indicator_id = ?1 AND a.status != 'Closed'
               AND julianday(a.detected_at) >= julianday(?2)
             ORDER BY julianday(a.detected_at) DESC, a.id DESC",
        )?;
        let rows = stmt.query_map(
            params![indicator_id, cutoff.to_rfc3339()],
            Self::row_to_alert,
        )?;
        rows.collect::<rusqlite::Result<_>>().map_err(Into::into)
    }

    pub fn list_alerts(&self, filter: &AlertFilter) -> Result<Vec<AlertWithMeta>> {
        let mut conditions = Vec::new();
        let mut params_vec: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

        if let Some(crit) = &filter.criticality {
            params_vec.push(Box::new(format!("{:?}", crit)));
            // Match Alert::effective_severity before applying the result limit.
            conditions.push(format!(
                "COALESCE(a.severity_override, a.criticality) = ?{}",
                params_vec.len()
            ));
        }
        if filter.unread_only {
            conditions.push("a.read = 0".to_string());
        }
        if let Some(tag_id) = filter.tag_id {
            params_vec.push(Box::new(tag_id));
            conditions.push(format!(
                "a.id IN (SELECT alert_id FROM alert_tags WHERE tag_id = ?{})",
                params_vec.len()
            ));
        }
        if let Some(feed_id) = filter.feed_id {
            params_vec.push(Box::new(feed_id));
            conditions.push(format!("a.feed_id = ?{}", params_vec.len()));
        }
        if let Some(keyword_id) = filter.keyword_id {
            params_vec.push(Box::new(keyword_id));
            conditions.push(format!("a.keyword_id = ?{}", params_vec.len()));
        }
        if let Some(text) = &filter.text {
            if !text.is_empty() {
                params_vec.push(Box::new(format!("%{}%", text)));
                let idx = params_vec.len();
                conditions.push(format!(
                    "(a.content_snippet LIKE ?{idx} OR a.title LIKE ?{idx} OR f.name LIKE ?{idx} OR k.pattern LIKE ?{idx})"
                ));
            }
        }
        if let Some(status) = &filter.status {
            params_vec.push(Box::new(format!("{:?}", status)));
            conditions.push(format!("a.status = ?{}", params_vec.len()));
        }
        if let Some(disposition) = &filter.disposition {
            params_vec.push(Box::new(format!("{:?}", disposition)));
            conditions.push(format!("a.disposition = ?{}", params_vec.len()));
        }
        if let Some(owner) = &filter.owner {
            if !owner.is_empty() {
                params_vec.push(Box::new(format!("%{}%", owner)));
                conditions.push(format!("a.owner LIKE ?{}", params_vec.len()));
            }
        }
        if filter.open_only {
            conditions.push("a.status != 'Closed'".to_string());
        }
        if filter.closed_only {
            conditions.push("a.status = 'Closed'".to_string());
        }

        let where_clause = if conditions.is_empty() {
            "".to_string()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        let limit = filter.limit.unwrap_or(500);
        params_vec.push(Box::new(limit));
        let limit_idx = params_vec.len();

        let sql = format!(
            "SELECT a.id, a.feed_id, a.keyword_id, a.title, a.content_snippet, a.criticality, a.read, a.content_hash, a.detected_at, a.metadata_json,
                    a.status, a.disposition, a.severity_override, a.confidence_score, a.owner, a.triage_notes,
                    a.acknowledged_at, a.investigating_at, a.escalated_at, a.closed_at, a.closed_reason,
                    f.name as feed_name, k.pattern as keyword_pattern
             FROM alerts a
             JOIN feeds f ON a.feed_id = f.id
             JOIN keywords k ON a.keyword_id = k.id
             {} ORDER BY julianday(a.detected_at) DESC, a.id DESC LIMIT ?{}",
            where_clause, limit_idx
        );

        let mut stmt = self.conn.prepare(&sql)?;
        let refs: Vec<&dyn rusqlite::ToSql> = params_vec.iter().map(|p| p.as_ref()).collect();
        let rows = stmt.query_map(
            rusqlite::params_from_iter(refs),
            Self::row_to_alert_with_meta,
        )?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn mark_alert_read(&self, id: i64, read: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE alerts SET read = ?1 WHERE id = ?2",
            params![read as i64, id],
        )?;
        Ok(())
    }

    pub fn mark_all_alerts_read(&self, read: bool) -> Result<()> {
        self.conn
            .execute("UPDATE alerts SET read = ?1", [read as i64])?;
        Ok(())
    }

    pub fn delete_alert(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM alerts WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn delete_alerts_by_ids(&self, ids: &[i64]) -> Result<u64> {
        if ids.is_empty() {
            return Ok(0);
        }
        let placeholders: Vec<String> = ids.iter().map(|_| "?".to_string()).collect();
        let sql = format!(
            "DELETE FROM alerts WHERE id IN ({})",
            placeholders.join(",")
        );
        let count = self.conn.execute(&sql, rusqlite::params_from_iter(ids))?;
        Ok(count as u64)
    }

    pub fn delete_old_alerts(&self, before: DateTime<Utc>) -> Result<u64> {
        let count = self.conn.execute(
            "DELETE FROM alerts WHERE julianday(detected_at) < julianday(?1)",
            [before.to_rfc3339()],
        )?;
        Ok(count as u64)
    }

    pub fn count_old_alerts(&self, before: DateTime<Utc>) -> Result<u64> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM alerts WHERE julianday(detected_at) < julianday(?1)",
            [before.to_rfc3339()],
            |row| row.get(0),
        )?;
        Ok(count as u64)
    }

    /// Delete ingested data older than `cutoff` along with alert cleanup: feed
    /// items, fetch attempts, enrichment results, and the rate-limit
    /// bookkeeping rows. Everything runs in a single `BEGIN IMMEDIATE`
    /// transaction and the per-table deleted row counts are returned.
    pub fn prune_old_ingestion_data(&self, cutoff: DateTime<Utc>) -> Result<IngestionPruneSummary> {
        let cutoff_value = cutoff.to_rfc3339();
        // Rate-limit rows are high-volume and ephemeral; keep at least the
        // trailing hour regardless of how old the requested cutoff is.
        let rate_limit_cutoff = cutoff.max(Utc::now() - Duration::hours(1)).to_rfc3339();

        let tx = rusqlite::Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)
            .with_context(|| "starting ingestion prune transaction")?;

        // Keep feed items that are still referenced by a recent indicator
        // occurrence; deleting them would cascade away that occurrence.
        let feed_items_deleted = tx.execute(
            "DELETE FROM feed_items
             WHERE julianday(fetched_at) < julianday(?1)
               AND NOT EXISTS (
                   SELECT 1 FROM indicator_occurrences io
                   WHERE io.content_item_id = feed_items.id
                     AND julianday(io.detected_at) >= julianday(?1)
               )",
            [&cutoff_value],
        )?;
        let fetch_attempts_deleted = tx.execute(
            "DELETE FROM feed_fetch_attempts WHERE julianday(attempted_at) < julianday(?1)",
            [&cutoff_value],
        )?;
        let enrichment_results_deleted = tx.execute(
            "DELETE FROM enrichment_results
             WHERE (expires_at IS NOT NULL AND julianday(expires_at) < julianday(?1))
                OR julianday(fetched_at) < julianday(?1)",
            [&cutoff_value],
        )?;
        let rate_limit_entries_deleted = tx.execute(
            "DELETE FROM enrichment_provider_requests
             WHERE julianday(requested_at) < julianday(?1)",
            [&rate_limit_cutoff],
        )?;
        // Only terminal delivery rows are pruned: pending/retrying/sending
        // rows are still work in progress and must survive.
        let notification_deliveries_deleted = tx.execute(
            "DELETE FROM notification_deliveries
             WHERE status IN ('sent', 'failed')
               AND julianday(COALESCE(delivered_at, updated_at, created_at)) < julianday(?1)",
            [&cutoff_value],
        )?;

        tx.commit()?;

        Ok(IngestionPruneSummary {
            feed_items_deleted,
            fetch_attempts_deleted,
            enrichment_results_deleted,
            rate_limit_entries_deleted,
            notification_deliveries_deleted,
        })
    }

    /// Prune ingested data older than `days` (clamped to at least one day).
    ///
    /// Returns an error instead of panicking when the requested window falls
    /// outside the representable date range.
    pub fn prune_ingestion_older_than_days(&self, days: i64) -> Result<IngestionPruneSummary> {
        let clamped_days = days.max(1);
        let delta = Duration::try_days(clamped_days)
            .ok_or_else(|| anyhow::anyhow!("retention window out of range: {} days", days))?;
        let cutoff = Utc::now()
            .checked_sub_signed(delta)
            .ok_or_else(|| anyhow::anyhow!("retention window out of range: {} days", days))?;
        self.prune_old_ingestion_data(cutoff)
    }

    pub fn get_alert_count(&self) -> Result<i64> {
        let mut stmt = self.conn.prepare("SELECT COUNT(*) FROM alerts")?;
        let count: i64 = stmt.query_row([], |row| row.get(0))?;
        Ok(count)
    }

    pub fn get_feed_count(&self) -> Result<i64> {
        let mut stmt = self.conn.prepare("SELECT COUNT(*) FROM feeds")?;
        let count: i64 = stmt.query_row([], |row| row.get(0))?;
        Ok(count)
    }

    pub fn get_unread_alert_count(&self) -> Result<i64> {
        let mut stmt = self
            .conn
            .prepare("SELECT COUNT(*) FROM alerts WHERE read = 0")?;
        let count: i64 = stmt.query_row([], |row| row.get(0))?;
        Ok(count)
    }

    pub fn alert_exists_by_hash_window(&self, hash: &str, window: Duration) -> Result<bool> {
        let since = (Utc::now() - window).to_rfc3339();
        let mut stmt = self.conn.prepare(
            "SELECT 1 FROM alerts
             WHERE content_hash = ?1 AND julianday(detected_at) > julianday(?2)
             LIMIT 1",
        )?;
        let exists = stmt
            .query_row(params![hash, since], |_row| Ok(()))
            .optional()?
            .is_some();
        Ok(exists)
    }

    pub fn get_criticality_distribution(&self) -> Result<Vec<(Criticality, i64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT COALESCE(severity_override, criticality) AS severity, COUNT(*)
             FROM alerts GROUP BY severity ORDER BY severity",
        )?;
        let rows = stmt.query_map([], |row| {
            let crit_str: String = row.get(0)?;
            let count: i64 = row.get(1)?;
            Ok((Criticality::from(crit_str.as_str()), count))
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn get_top_keywords(&self, limit: usize) -> Result<Vec<(String, i64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT k.pattern, COUNT(*) as cnt FROM alerts a JOIN keywords k ON a.keyword_id = k.id
             GROUP BY a.keyword_id ORDER BY cnt DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit as i64], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn get_alert_trend(&self, days: u32) -> Result<Vec<(String, i64)>> {
        let since = (Utc::now() - Duration::days(days as i64))
            .format("%Y-%m-%d")
            .to_string();
        let mut stmt = self.conn.prepare(
            "SELECT DATE(detected_at) as day, COUNT(*) as cnt FROM alerts
             WHERE julianday(detected_at) >= julianday(?1) GROUP BY day ORDER BY day",
        )?;
        let rows = stmt.query_map([since], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    fn row_to_alert(row: &rusqlite::Row) -> rusqlite::Result<Alert> {
        let criticality_str: String = row.get(5)?;
        let detected_str: String = row.get(8)?;
        let status_str: String = row.get(10)?;
        let disposition_str: String = row.get(11)?;
        let severity_override_str: Option<String> = row.get(12)?;
        let acknowledged_str: Option<String> = row.get(16)?;
        let investigating_str: Option<String> = row.get(17)?;
        let escalated_str: Option<String> = row.get(18)?;
        let closed_str: Option<String> = row.get(19)?;
        Ok(Alert {
            id: row.get(0)?,
            feed_id: row.get(1)?,
            keyword_id: row.get(2)?,
            title: row.get(3)?,
            content_snippet: row.get(4)?,
            criticality: Criticality::from(criticality_str.as_str()),
            read: row.get::<_, i64>(6)? != 0,
            content_hash: row.get(7)?,
            detected_at: parse_db_datetime(&detected_str).unwrap_or_else(Utc::now),
            metadata_json: row.get(9)?,
            status: AlertStatus::from(status_str.as_str()),
            disposition: AlertDisposition::from(disposition_str.as_str()),
            severity_override: severity_override_str.as_deref().map(Criticality::from),
            confidence_score: row.get(13)?,
            owner: row.get(14)?,
            triage_notes: row.get(15)?,
            acknowledged_at: acknowledged_str.and_then(|s| parse_ts(&s)),
            investigating_at: investigating_str.and_then(|s| parse_ts(&s)),
            escalated_at: escalated_str.and_then(|s| parse_ts(&s)),
            closed_at: closed_str.and_then(|s| parse_ts(&s)),
            closed_reason: row.get(20)?,
        })
    }

    fn row_to_alert_with_meta(row: &rusqlite::Row) -> rusqlite::Result<AlertWithMeta> {
        let alert = Self::row_to_alert(row)?;
        let feed_name: String = row.get(21)?;
        let keyword_pattern: String = row.get(22)?;
        Ok(AlertWithMeta {
            alert,
            feed_name,
            keyword_pattern,
            tags: Vec::new(), // populated separately if needed
        })
    }

    // ── Alert Triage ──────────────────────────────────────────────────────

    pub fn update_alert_status(
        &self,
        alert_id: i64,
        status: AlertStatus,
        note: Option<&str>,
    ) -> Result<()> {
        let old_status: String = self.conn.query_row(
            "SELECT status FROM alerts WHERE id = ?1",
            [alert_id],
            |row| row.get(0),
        )?;
        let timestamp_col = match status {
            AlertStatus::Acknowledged => "acknowledged_at",
            AlertStatus::Investigating => "investigating_at",
            AlertStatus::Escalated => "escalated_at",
            _ => "",
        };
        let ts_sql = if timestamp_col.is_empty() {
            String::new()
        } else {
            format!(", {timestamp_col} = CASE WHEN {timestamp_col} IS NULL THEN CURRENT_TIMESTAMP ELSE {timestamp_col} END")
        };
        let sql = format!("UPDATE alerts SET status = ?1{ts_sql} WHERE id = ?2");
        self.conn
            .execute(&sql, params![format!("{:?}", status), alert_id])?;
        self.insert_triage_event(
            alert_id,
            "status_changed",
            Some(&old_status),
            Some(&format!("{:?}", status)),
            note,
        )?;
        Ok(())
    }

    pub fn update_alert_disposition(
        &self,
        alert_id: i64,
        disposition: AlertDisposition,
        note: Option<&str>,
    ) -> Result<()> {
        let old_disp: String = self.conn.query_row(
            "SELECT disposition FROM alerts WHERE id = ?1",
            [alert_id],
            |row| row.get(0),
        )?;
        self.conn.execute(
            "UPDATE alerts SET disposition = ?1 WHERE id = ?2",
            params![format!("{:?}", disposition), alert_id],
        )?;
        self.insert_triage_event(
            alert_id,
            "disposition_changed",
            Some(&old_disp),
            Some(&format!("{:?}", disposition)),
            note,
        )?;
        Ok(())
    }

    pub fn update_alert_severity(
        &self,
        alert_id: i64,
        severity: Option<Criticality>,
        note: Option<&str>,
    ) -> Result<()> {
        let old_sev: Option<String> = self.conn.query_row(
            "SELECT severity_override FROM alerts WHERE id = ?1",
            [alert_id],
            |row| row.get(0),
        )?;
        self.conn.execute(
            "UPDATE alerts SET severity_override = ?1 WHERE id = ?2",
            params![severity.map(|c| format!("{:?}", c)), alert_id],
        )?;
        self.insert_triage_event(
            alert_id,
            "severity_changed",
            old_sev.as_deref(),
            severity.map(|c| format!("{:?}", c)).as_deref(),
            note,
        )?;
        Ok(())
    }

    pub fn update_alert_confidence(
        &self,
        alert_id: i64,
        confidence: Option<i64>,
        note: Option<&str>,
    ) -> Result<()> {
        let old_conf: Option<i64> = self.conn.query_row(
            "SELECT confidence_score FROM alerts WHERE id = ?1",
            [alert_id],
            |row| row.get(0),
        )?;
        self.conn.execute(
            "UPDATE alerts SET confidence_score = ?1 WHERE id = ?2",
            params![confidence, alert_id],
        )?;
        self.insert_triage_event(
            alert_id,
            "confidence_changed",
            old_conf.map(|c| c.to_string()).as_deref(),
            confidence.map(|c| c.to_string()).as_deref(),
            note,
        )?;
        Ok(())
    }

    pub fn assign_alert_owner(
        &self,
        alert_id: i64,
        owner: Option<&str>,
        note: Option<&str>,
    ) -> Result<()> {
        let old_owner: Option<String> = self.conn.query_row(
            "SELECT owner FROM alerts WHERE id = ?1",
            [alert_id],
            |row| row.get(0),
        )?;
        self.conn.execute(
            "UPDATE alerts SET owner = ?1 WHERE id = ?2",
            params![owner, alert_id],
        )?;
        self.insert_triage_event(alert_id, "owner_changed", old_owner.as_deref(), owner, note)?;
        Ok(())
    }

    pub fn add_alert_note(&self, alert_id: i64, note: &str) -> Result<()> {
        let existing: Option<String> = self
            .conn
            .query_row(
                "SELECT triage_notes FROM alerts WHERE id = ?1",
                [alert_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten();
        let new_notes = match existing {
            Some(existing) if !existing.is_empty() => format!("{}\n{}", existing, note),
            _ => note.to_string(),
        };
        self.conn.execute(
            "UPDATE alerts SET triage_notes = ?1 WHERE id = ?2",
            params![new_notes, alert_id],
        )?;
        self.insert_triage_event(alert_id, "note_added", None, None, Some(note))?;
        Ok(())
    }

    pub fn close_alert(
        &self,
        alert_id: i64,
        disposition: AlertDisposition,
        reason: Option<&str>,
    ) -> Result<()> {
        let old_status: String = self.conn.query_row(
            "SELECT status FROM alerts WHERE id = ?1",
            [alert_id],
            |row| row.get(0),
        )?;
        self.conn.execute(
            "UPDATE alerts SET status = 'Closed', disposition = ?1, closed_at = CURRENT_TIMESTAMP, closed_reason = ?2 WHERE id = ?3",
            params![format!("{:?}", disposition), reason, alert_id],
        )?;
        self.insert_triage_event(
            alert_id,
            "closed",
            Some(&old_status),
            Some("Closed"),
            reason,
        )?;
        self.insert_triage_event(
            alert_id,
            "disposition_changed",
            None,
            Some(&format!("{:?}", disposition)),
            reason,
        )?;
        Ok(())
    }

    pub fn reopen_alert(&self, alert_id: i64, note: Option<&str>) -> Result<()> {
        let old_status: String = self.conn.query_row(
            "SELECT status FROM alerts WHERE id = ?1",
            [alert_id],
            |row| row.get(0),
        )?;
        self.conn.execute(
            "UPDATE alerts SET status = 'Acknowledged',
                 acknowledged_at = COALESCE(acknowledged_at, CURRENT_TIMESTAMP),
                 closed_at = NULL, closed_reason = NULL WHERE id = ?1",
            [alert_id],
        )?;
        self.insert_triage_event(
            alert_id,
            "reopened",
            Some(&old_status),
            Some("Acknowledged"),
            note,
        )?;
        Ok(())
    }

    pub fn bulk_update_alert_status(
        &self,
        alert_ids: &[i64],
        status: AlertStatus,
        note: Option<&str>,
    ) -> Result<u64> {
        if alert_ids.is_empty() {
            return Ok(0);
        }
        let status_str = format!("{:?}", status);
        let placeholders: Vec<String> = alert_ids.iter().map(|_| "?".to_string()).collect();
        let sql = format!(
            "UPDATE alerts SET status = ?1 WHERE id IN ({})",
            placeholders.join(",")
        );
        let mut params: Vec<&dyn rusqlite::ToSql> = vec![&status_str as &dyn rusqlite::ToSql];
        for id in alert_ids {
            params.push(id);
        }
        let count = self
            .conn
            .execute(&sql, rusqlite::params_from_iter(params))?;
        for alert_id in alert_ids {
            let _ = self.insert_triage_event(
                *alert_id,
                "status_changed",
                None,
                Some(&format!("{:?}", status)),
                note,
            );
        }
        Ok(count as u64)
    }

    pub fn list_alert_triage_events(&self, alert_id: i64) -> Result<Vec<AlertTriageEvent>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, alert_id, event_type, old_value, new_value, note, actor, created_at
             FROM alert_triage_events
             WHERE alert_id = ?1
             ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map([alert_id], Self::row_to_triage_event)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn get_alert_status_counts(&self) -> Result<HashMap<String, i64>> {
        let mut stmt = self
            .conn
            .prepare("SELECT status, COUNT(*) FROM alerts GROUP BY status")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        rows.collect::<Result<HashMap<_, _>, _>>()
            .map_err(Into::into)
    }

    pub fn get_alert_disposition_counts(&self) -> Result<HashMap<String, i64>> {
        let mut stmt = self
            .conn
            .prepare("SELECT disposition, COUNT(*) FROM alerts GROUP BY disposition")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        rows.collect::<Result<HashMap<_, _>, _>>()
            .map_err(Into::into)
    }

    fn insert_triage_event(
        &self,
        alert_id: i64,
        event_type: &str,
        old_value: Option<&str>,
        new_value: Option<&str>,
        note: Option<&str>,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO alert_triage_events (alert_id, event_type, old_value, new_value, note, actor)
             VALUES (?1, ?2, ?3, ?4, ?5, 'local')",
            params![alert_id, event_type, old_value, new_value, note],
        )?;
        Ok(())
    }

    fn row_to_triage_event(row: &rusqlite::Row) -> rusqlite::Result<AlertTriageEvent> {
        let created_str: String = row.get(7)?;
        Ok(AlertTriageEvent {
            id: row.get(0)?,
            alert_id: row.get(1)?,
            event_type: row.get(2)?,
            old_value: row.get(3)?,
            new_value: row.get(4)?,
            note: row.get(5)?,
            actor: row.get(6)?,
            created_at: parse_ts(&created_str).unwrap_or_else(Utc::now),
        })
    }

    // ── Indicators ────────────────────────────────────────────────────────

    pub fn upsert_indicator(&self, indicator: &ExtractedIndicator) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO indicators
                (indicator_type, value, normalized_value, confidence_score)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(indicator_type, normalized_value) DO UPDATE SET
                value = excluded.value,
                last_seen_at = CURRENT_TIMESTAMP,
                sighting_count = sighting_count + 1,
                confidence_score = COALESCE(excluded.confidence_score, confidence_score),
                updated_at = CURRENT_TIMESTAMP",
            params![
                indicator_type_to_db(indicator.indicator_type),
                indicator.value,
                indicator.normalized_value,
                indicator.confidence_hint.map(i64::from),
            ],
        )?;

        self.conn
            .query_row(
                "SELECT id FROM indicators WHERE indicator_type = ?1 AND normalized_value = ?2",
                params![
                    indicator_type_to_db(indicator.indicator_type),
                    indicator.normalized_value
                ],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    pub fn insert_indicator_occurrence(
        &self,
        occurrence: &IndicatorOccurrenceCreate,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO indicator_occurrences
                (indicator_id, content_item_id, alert_id, feed_id, source_field, start_offset, end_offset, surrounding_text)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                occurrence.indicator_id,
                occurrence.content_item_id,
                occurrence.alert_id,
                occurrence.feed_id,
                occurrence.source_field,
                occurrence.start_offset,
                occurrence.end_offset,
                occurrence.surrounding_text,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn link_indicator_to_alert(&self, alert_id: i64, indicator_id: i64) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO alert_indicators (alert_id, indicator_id, relationship)
             VALUES (?1, ?2, 'observed')",
            params![alert_id, indicator_id],
        )?;
        Ok(())
    }

    pub fn store_extracted_indicators(
        &self,
        indicators: &[ExtractedIndicator],
        alert_id: Option<i64>,
        content_item_id: Option<i64>,
        feed_id: Option<i64>,
    ) -> Result<Vec<i64>> {
        if indicators.is_empty() {
            return Ok(Vec::new());
        }

        // Run all indicator storage steps inside a transaction so partial
        // failures do not leave indicators, occurrences, or alert links in an
        // inconsistent state.
        let tx = rusqlite::Transaction::new_unchecked(&self.conn, TransactionBehavior::Deferred)?;

        // Bulk upsert indicators in chunked INSERT ... VALUES statements.
        for chunk in chunks_for_columns(indicators, 4) {
            let mut upsert_sql = String::from(
                "INSERT INTO indicators (indicator_type, value, normalized_value, confidence_score)
                 VALUES ",
            );
            let placeholders: Vec<String> = (0..chunk.len())
                .map(|i| {
                    let base = i * 4;
                    format!("(?{},?{},?{},?{})", base + 1, base + 2, base + 3, base + 4)
                })
                .collect();
            upsert_sql.push_str(&placeholders.join(", "));
            upsert_sql.push_str(
                " ON CONFLICT(indicator_type, normalized_value) DO UPDATE SET
                    value = excluded.value,
                    last_seen_at = CURRENT_TIMESTAMP,
                    sighting_count = sighting_count + 1,
                    confidence_score = COALESCE(excluded.confidence_score, confidence_score),
                    updated_at = CURRENT_TIMESTAMP",
            );

            let mut upsert_params: Vec<Box<dyn rusqlite::ToSql>> =
                Vec::with_capacity(chunk.len() * 4);
            for indicator in chunk {
                upsert_params.push(Box::new(indicator_type_to_db(indicator.indicator_type)));
                upsert_params.push(Box::new(indicator.value.clone()));
                upsert_params.push(Box::new(indicator.normalized_value.clone()));
                upsert_params.push(Box::new(indicator.confidence_hint.map(i64::from)));
            }
            let upsert_param_refs: Vec<&dyn rusqlite::ToSql> =
                upsert_params.iter().map(|p| p.as_ref()).collect();
            tx.execute(&upsert_sql, &*upsert_param_refs)?;
        }

        // Resolve IDs in chunked queries with OR conditions.
        let mut id_by_key: std::collections::HashMap<(String, String), i64> =
            std::collections::HashMap::new();
        for chunk in chunks_for_columns(indicators, 2) {
            let mut select_sql =
                String::from("SELECT id, indicator_type, normalized_value FROM indicators WHERE ");
            let conditions: Vec<String> = (0..chunk.len())
                .map(|i| {
                    let base = i * 2;
                    format!(
                        "(indicator_type = ?{} AND normalized_value = ?{})",
                        base + 1,
                        base + 2
                    )
                })
                .collect();
            select_sql.push_str(&conditions.join(" OR "));

            let mut select_params: Vec<Box<dyn rusqlite::ToSql>> =
                Vec::with_capacity(chunk.len() * 2);
            for indicator in chunk {
                select_params.push(Box::new(indicator_type_to_db(indicator.indicator_type)));
                select_params.push(Box::new(indicator.normalized_value.clone()));
            }
            let select_param_refs: Vec<&dyn rusqlite::ToSql> =
                select_params.iter().map(|p| p.as_ref()).collect();

            let mut id_stmt = tx.prepare(&select_sql)?;
            let rows = id_stmt.query_map(&*select_param_refs, |row| {
                let id: i64 = row.get(0)?;
                let indicator_type: String = row.get(1)?;
                let normalized_value: String = row.get(2)?;
                Ok(((indicator_type, normalized_value), id))
            })?;
            id_by_key.extend(rows.collect::<Result<Vec<_>, _>>()?);
        }

        let mut ids = Vec::with_capacity(indicators.len());
        let mut occurrences: Vec<IndicatorOccurrenceCreate> = Vec::with_capacity(indicators.len());
        for indicator in indicators {
            let key = (
                indicator_type_to_db(indicator.indicator_type).to_string(),
                indicator.normalized_value.clone(),
            );
            let indicator_id = *id_by_key
                .get(&key)
                .ok_or_else(|| anyhow::anyhow!("indicator id missing after upsert"))?;
            ids.push(indicator_id);
            occurrences.push(IndicatorOccurrenceCreate {
                indicator_id,
                content_item_id,
                alert_id,
                feed_id,
                source_field: Some(indicator.source_field.clone()),
                start_offset: Some(indicator.start_offset as i64),
                end_offset: Some(indicator.end_offset as i64),
                surrounding_text: Some(indicator.surrounding_text.clone()),
            });
        }

        // Bulk insert occurrences in chunks.
        for chunk in chunks_for_columns(&occurrences, 8) {
            let mut insert_sql = String::from(
                "INSERT INTO indicator_occurrences
                 (indicator_id, content_item_id, alert_id, feed_id, source_field, start_offset, end_offset, surrounding_text)
                 VALUES ",
            );
            let placeholders: Vec<String> = (0..chunk.len())
                .map(|i| {
                    let base = i * 8;
                    format!(
                        "(?{},?{},?{},?{},?{},?{},?{},?{})",
                        base + 1,
                        base + 2,
                        base + 3,
                        base + 4,
                        base + 5,
                        base + 6,
                        base + 7,
                        base + 8
                    )
                })
                .collect();
            insert_sql.push_str(&placeholders.join(", "));

            let mut params: Vec<Box<dyn rusqlite::ToSql>> = Vec::with_capacity(chunk.len() * 8);
            for occ in chunk {
                params.push(Box::new(occ.indicator_id));
                params.push(Box::new(occ.content_item_id));
                params.push(Box::new(occ.alert_id));
                params.push(Box::new(occ.feed_id));
                params.push(Box::new(occ.source_field.clone()));
                params.push(Box::new(occ.start_offset));
                params.push(Box::new(occ.end_offset));
                params.push(Box::new(occ.surrounding_text.clone()));
            }
            let param_refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|p| p.as_ref()).collect();
            tx.execute(&insert_sql, &*param_refs)?;
        }

        // Bulk link indicators to alert in chunks.
        if let Some(alert_id) = alert_id {
            if !ids.is_empty() {
                for chunk in chunks_for_columns(&ids, 1) {
                    let mut insert_sql = String::from(
                        "INSERT OR IGNORE INTO alert_indicators (alert_id, indicator_id, relationship) VALUES ",
                    );
                    let placeholders: Vec<String> = (0..chunk.len())
                        .map(|i| format!("(?1,?{},'observed')", i + 2))
                        .collect();
                    insert_sql.push_str(&placeholders.join(", "));

                    let mut params: Vec<Box<dyn rusqlite::ToSql>> =
                        Vec::with_capacity(chunk.len() + 1);
                    params.push(Box::new(alert_id));
                    for indicator_id in chunk {
                        params.push(Box::new(*indicator_id));
                    }
                    let param_refs: Vec<&dyn rusqlite::ToSql> =
                        params.iter().map(|p| p.as_ref()).collect();
                    tx.execute(&insert_sql, &*param_refs)?;
                }
            }
        }

        tx.commit()?;

        Ok(ids)
    }

    pub fn list_indicators_for_alert(&self, alert_id: i64) -> Result<Vec<IndicatorRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT i.id, i.indicator_type, i.value, i.normalized_value, i.first_seen_at,
                    i.last_seen_at, i.sighting_count, i.confidence_score, i.risk_score,
                    i.metadata_json, i.created_at, i.updated_at
             FROM indicators i
             JOIN alert_indicators ai ON ai.indicator_id = i.id
             WHERE ai.alert_id = ?1
             ORDER BY i.indicator_type, i.normalized_value",
        )?;
        let rows = stmt.query_map([alert_id], Self::row_to_indicator)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn list_indicators_for_content_item(
        &self,
        content_item_id: i64,
    ) -> Result<Vec<IndicatorRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT i.id, i.indicator_type, i.value, i.normalized_value, i.first_seen_at,
                    i.last_seen_at, i.sighting_count, i.confidence_score, i.risk_score,
                    i.metadata_json, i.created_at, i.updated_at
             FROM indicators i
             JOIN indicator_occurrences io ON io.indicator_id = i.id
             WHERE io.content_item_id = ?1
             ORDER BY i.indicator_type, i.normalized_value",
        )?;
        let rows = stmt.query_map([content_item_id], Self::row_to_indicator)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn get_indicator_detail(&self, id: i64) -> Result<Option<IndicatorDetail>> {
        let indicator = self.get_indicator(id)?;
        let Some(indicator) = indicator else {
            return Ok(None);
        };
        let occurrences = self.list_indicator_occurrences(id)?;
        Ok(Some(IndicatorDetail {
            indicator,
            occurrences,
        }))
    }

    pub fn search_indicators(&self, search: &IndicatorSearch) -> Result<Vec<IndicatorRecord>> {
        let mut sql = "SELECT id, indicator_type, value, normalized_value, first_seen_at,
                    last_seen_at, sighting_count, confidence_score, risk_score,
                    metadata_json, created_at, updated_at
             FROM indicators"
            .to_string();
        let mut conditions = Vec::new();
        let mut values: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

        if let Some(indicator_type) = search.indicator_type {
            conditions.push("indicator_type = ?".to_string());
            values.push(Box::new(indicator_type_to_db(indicator_type).to_string()));
        }
        if let Some(text) = &search.text {
            if !text.is_empty() {
                conditions.push("(value LIKE ? OR normalized_value LIKE ?)".to_string());
                let like = format!("%{text}%");
                values.push(Box::new(like.clone()));
                values.push(Box::new(like));
            }
        }

        if !conditions.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conditions.join(" AND "));
        }
        sql.push_str(" ORDER BY last_seen_at DESC, id DESC LIMIT ?");
        values.push(Box::new(search.limit.unwrap_or(500)));

        let params = values
            .iter()
            .map(|value| value.as_ref())
            .collect::<Vec<&dyn rusqlite::ToSql>>();
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params.as_slice(), Self::row_to_indicator)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn get_indicator(&self, id: i64) -> Result<Option<IndicatorRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, indicator_type, value, normalized_value, first_seen_at,
                    last_seen_at, sighting_count, confidence_score, risk_score,
                    metadata_json, created_at, updated_at
             FROM indicators WHERE id = ?1",
        )?;
        stmt.query_row([id], Self::row_to_indicator)
            .optional()
            .map_err(Into::into)
    }

    fn list_indicator_occurrences(&self, indicator_id: i64) -> Result<Vec<IndicatorOccurrence>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, indicator_id, content_item_id, alert_id, feed_id, source_field,
                    start_offset, end_offset, surrounding_text, detected_at
             FROM indicator_occurrences
             WHERE indicator_id = ?1
             ORDER BY julianday(detected_at) DESC, id DESC",
        )?;
        let rows = stmt.query_map([indicator_id], Self::row_to_indicator_occurrence)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    fn row_to_indicator(row: &rusqlite::Row) -> rusqlite::Result<IndicatorRecord> {
        let indicator_type: String = row.get(1)?;
        let first_seen_at: String = row.get(4)?;
        let last_seen_at: String = row.get(5)?;
        let created_at: String = row.get(10)?;
        let updated_at: String = row.get(11)?;
        Ok(IndicatorRecord {
            id: row.get(0)?,
            indicator_type: indicator_type_from_db(&indicator_type),
            value: row.get(2)?,
            normalized_value: row.get(3)?,
            first_seen_at: parse_db_datetime(&first_seen_at).unwrap_or_else(Utc::now),
            last_seen_at: parse_db_datetime(&last_seen_at).unwrap_or_else(Utc::now),
            sighting_count: row.get::<_, i64>(6)?,
            confidence_score: row.get(7)?,
            risk_score: row.get(8)?,
            metadata_json: row.get(9)?,
            created_at: parse_db_datetime(&created_at).unwrap_or_else(Utc::now),
            updated_at: parse_db_datetime(&updated_at).unwrap_or_else(Utc::now),
        })
    }

    fn row_to_indicator_occurrence(row: &rusqlite::Row) -> rusqlite::Result<IndicatorOccurrence> {
        let detected_at: String = row.get(9)?;
        Ok(IndicatorOccurrence {
            id: row.get(0)?,
            indicator_id: row.get(1)?,
            content_item_id: row.get(2)?,
            alert_id: row.get(3)?,
            feed_id: row.get(4)?,
            source_field: row.get(5)?,
            start_offset: row.get(6)?,
            end_offset: row.get(7)?,
            surrounding_text: row.get(8)?,
            detected_at: parse_db_datetime(&detected_at).unwrap_or_else(Utc::now),
        })
    }

    // ── Enrichment ────────────────────────────────────────────────────────

    pub fn create_enrichment_provider(&self, provider: &EnrichmentProviderCreate) -> Result<i64> {
        let supports_types_json = indicator_types_to_json(&provider.supports_types)?;
        self.conn.execute(
            "INSERT INTO enrichment_providers
                (name, provider_type, enabled, config_json, secret_ref, rate_limit_per_minute, supports_types_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(name) DO UPDATE SET
                provider_type = excluded.provider_type,
                enabled = excluded.enabled,
                config_json = excluded.config_json,
                secret_ref = excluded.secret_ref,
                rate_limit_per_minute = excluded.rate_limit_per_minute,
                supports_types_json = excluded.supports_types_json,
                updated_at = CURRENT_TIMESTAMP",
            params![
                provider.name,
                provider.provider_type,
                provider.enabled as i64,
                provider.config_json,
                provider.secret_ref,
                provider.rate_limit_per_minute.map(i64::from),
                supports_types_json,
            ],
        )?;
        self.conn
            .query_row(
                "SELECT id FROM enrichment_providers WHERE name = ?1",
                [provider.name.as_str()],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    pub fn create_enrichment_provider_if_missing(
        &self,
        provider: &EnrichmentProviderCreate,
    ) -> Result<i64> {
        if let Some(id) = self
            .conn
            .query_row(
                "SELECT id FROM enrichment_providers WHERE name = ?1",
                [provider.name.as_str()],
                |row| row.get(0),
            )
            .optional()?
        {
            return Ok(id);
        }

        self.create_enrichment_provider(provider)
    }

    pub fn update_enrichment_provider(&self, provider: &EnrichmentProviderUpdate) -> Result<()> {
        let supports_types_json = provider
            .supports_types
            .as_ref()
            .map(|types| indicator_types_to_json(types))
            .transpose()?;
        self.conn.execute(
            "UPDATE enrichment_providers SET
                enabled = COALESCE(?1, enabled),
                config_json = COALESCE(?2, config_json),
                secret_ref = COALESCE(?3, secret_ref),
                rate_limit_per_minute = COALESCE(?4, rate_limit_per_minute),
                supports_types_json = COALESCE(?5, supports_types_json),
                updated_at = CURRENT_TIMESTAMP
             WHERE id = ?6",
            params![
                provider.enabled.map(|enabled| enabled as i64),
                provider.config_json,
                provider.secret_ref,
                provider.rate_limit_per_minute.map(i64::from),
                supports_types_json,
                provider.id,
            ],
        )?;
        Ok(())
    }

    pub fn list_enabled_enrichment_providers(&self) -> Result<Vec<EnrichmentProviderRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, provider_type, enabled, config_json, secret_ref,
                    rate_limit_per_minute, supports_types_json, created_at, updated_at
             FROM enrichment_providers
             WHERE enabled = 1
             ORDER BY name",
        )?;
        let rows = stmt.query_map([], Self::row_to_enrichment_provider)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn list_enrichment_providers(&self) -> Result<Vec<EnrichmentProviderRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, provider_type, enabled, config_json, secret_ref,
                    rate_limit_per_minute, supports_types_json, created_at, updated_at
             FROM enrichment_providers
             ORDER BY name",
        )?;
        let rows = stmt.query_map([], Self::row_to_enrichment_provider)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn set_enrichment_provider_enabled(&self, name: &str, enabled: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE enrichment_providers SET enabled = ?1, updated_at = CURRENT_TIMESTAMP WHERE name = ?2",
            params![enabled as i64, name],
        )?;
        Ok(())
    }

    pub fn get_enrichment_provider(&self, id: i64) -> Result<Option<EnrichmentProviderRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, provider_type, enabled, config_json, secret_ref,
                    rate_limit_per_minute, supports_types_json, created_at, updated_at
             FROM enrichment_providers
             WHERE id = ?1",
        )?;
        stmt.query_row([id], Self::row_to_enrichment_provider)
            .optional()
            .map_err(Into::into)
    }

    pub fn queue_enrichment_job(
        &self,
        indicator_id: i64,
        provider_id: i64,
        priority: i64,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO enrichment_jobs (indicator_id, provider_id, status, priority)
             VALUES (?1, ?2, 'pending', ?3)
             ON CONFLICT(indicator_id, provider_id) DO UPDATE SET
                status = 'pending', priority = excluded.priority, attempt_count = 0,
                next_attempt_at = CURRENT_TIMESTAMP, last_attempt_at = NULL,
                lease_expires_at = NULL, error_message = NULL, updated_at = CURRENT_TIMESTAMP
             WHERE enrichment_jobs.status = 'succeeded'
               AND NOT EXISTS (
                   SELECT 1 FROM enrichment_results
                   WHERE indicator_id = ?1 AND provider_id = ?2 AND status = 'succeeded'
                     AND (expires_at IS NULL OR julianday(expires_at) > julianday('now'))
               )",
            params![indicator_id, provider_id, priority],
        )?;
        self.conn
            .query_row(
                "SELECT id FROM enrichment_jobs WHERE indicator_id = ?1 AND provider_id = ?2",
                params![indicator_id, provider_id],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    pub fn get_enrichment_provider_map(&self) -> Result<HashMap<i64, (String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, name, provider_type FROM enrichment_providers")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, (row.get(1)?, row.get(2)?))))?;
        rows.collect::<rusqlite::Result<_>>().map_err(Into::into)
    }

    pub fn queue_enrichment_jobs_for_indicators(&self, indicator_ids: &[i64]) -> Result<Vec<i64>> {
        if indicator_ids.is_empty() {
            return Ok(Vec::new());
        }

        let providers = self.list_enabled_enrichment_providers()?;
        if providers.is_empty() {
            return Ok(Vec::new());
        }

        // Load indicator types in batched queries.
        let mut indicators_by_id: std::collections::HashMap<i64, IndicatorType> =
            std::collections::HashMap::new();
        for chunk in chunks_for_columns(indicator_ids, 1) {
            let placeholders = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(",");
            let indicator_sql = format!(
                "SELECT id, indicator_type FROM indicators WHERE id IN ({})",
                placeholders
            );
            let mut indicator_stmt = self.conn.prepare(&indicator_sql)?;
            let indicator_params: Vec<&dyn rusqlite::ToSql> =
                chunk.iter().map(|id| id as &dyn rusqlite::ToSql).collect();
            let indicator_rows = indicator_stmt.query_map(&*indicator_params, |row| {
                let id: i64 = row.get(0)?;
                let indicator_type: String = row.get(1)?;
                Ok((id, indicator_type_from_db(&indicator_type)))
            })?;
            indicators_by_id.extend(indicator_rows.collect::<Result<Vec<_>, _>>()?);
        }

        // Build candidate (indicator_id, provider_id) pairs in memory.
        // Missing indicator IDs are silently skipped to match the original
        // behavior; callers are expected to pass IDs that were recently stored.
        let mut candidates: Vec<(i64, i64)> = Vec::new();
        for indicator_id in indicator_ids {
            let Some(indicator_type) = indicators_by_id.get(indicator_id) else {
                continue;
            };
            for provider in &providers {
                if provider.supports_types.contains(indicator_type) {
                    candidates.push((*indicator_id, provider.id));
                }
            }
        }

        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        // Use a temp table so the whole batch inserts/looks up in two queries.
        self.conn.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS tmp_enrichment_candidates (
                indicator_id INTEGER NOT NULL,
                provider_id INTEGER NOT NULL,
                PRIMARY KEY (indicator_id, provider_id)
            );
            DELETE FROM tmp_enrichment_candidates;",
        )?;

        // Populate candidates in chunks.
        for chunk in chunks_for_columns(&candidates, 2) {
            let mut insert_sql = String::from(
                "INSERT OR IGNORE INTO tmp_enrichment_candidates (indicator_id, provider_id) VALUES ",
            );
            let placeholders: Vec<String> = (0..chunk.len())
                .map(|i| {
                    let base = i * 2;
                    format!("(?{},?{})", base + 1, base + 2)
                })
                .collect();
            insert_sql.push_str(&placeholders.join(", "));

            let mut params: Vec<Box<dyn rusqlite::ToSql>> = Vec::with_capacity(chunk.len() * 2);
            for (indicator_id, provider_id) in chunk {
                params.push(Box::new(*indicator_id));
                params.push(Box::new(*provider_id));
            }
            let param_refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|p| p.as_ref()).collect();
            self.conn.execute(&insert_sql, &*param_refs)?;
        }

        // Keep the freshness check and reactivation atomic with provider completion.
        let tx = rusqlite::Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM tmp_enrichment_candidates
             WHERE EXISTS (
                 SELECT 1 FROM enrichment_results r
                 WHERE r.indicator_id = tmp_enrichment_candidates.indicator_id
                   AND r.provider_id = tmp_enrichment_candidates.provider_id
                   AND r.status = 'succeeded'
                   AND (r.expires_at IS NULL OR julianday(r.expires_at) > julianday('now'))
             )",
            [],
        )?;

        // WHERE true disambiguates SQLite's UPSERT clause from a JOIN condition.
        tx.execute(
            "INSERT INTO enrichment_jobs (indicator_id, provider_id, status, priority)
             SELECT indicator_id, provider_id, 'pending', 100 FROM tmp_enrichment_candidates
             WHERE true
             ON CONFLICT(indicator_id, provider_id) DO UPDATE SET
                status = 'pending', priority = excluded.priority, attempt_count = 0,
                next_attempt_at = CURRENT_TIMESTAMP, last_attempt_at = NULL,
                lease_expires_at = NULL, error_message = NULL, updated_at = CURRENT_TIMESTAMP
             WHERE enrichment_jobs.status = 'succeeded'",
            [],
        )?;
        tx.commit()?;

        // Resolve job IDs in one query.
        let mut id_stmt = self.conn.prepare(
            "SELECT j.id, j.indicator_id, j.provider_id
             FROM enrichment_jobs j
             JOIN tmp_enrichment_candidates c
               ON j.indicator_id = c.indicator_id
              AND j.provider_id = c.provider_id
             ORDER BY j.indicator_id, j.provider_id",
        )?;
        let id_rows = id_stmt.query_map([], |row| {
            let id: i64 = row.get(0)?;
            let indicator_id: i64 = row.get(1)?;
            let provider_id: i64 = row.get(2)?;
            Ok((id, indicator_id, provider_id))
        })?;
        let jobs: Vec<(i64, i64, i64)> = id_rows.collect::<Result<Vec<_>, _>>()?;
        let job_by_pair: std::collections::HashMap<(i64, i64), i64> = jobs
            .into_iter()
            .map(|(id, indicator_id, provider_id)| ((indicator_id, provider_id), id))
            .collect();
        let mut queued = Vec::with_capacity(candidates.len());
        for (indicator_id, provider_id) in candidates {
            if let Some(job_id) = job_by_pair.get(&(indicator_id, provider_id)) {
                queued.push(*job_id);
            }
        }

        // Best-effort cleanup of the connection-scoped temp table.
        let _ = self
            .conn
            .execute_batch("DROP TABLE IF EXISTS tmp_enrichment_candidates;");

        Ok(queued)
    }

    pub fn has_fresh_enrichment_result(&self, indicator_id: i64, provider_id: i64) -> Result<bool> {
        let exists = self
            .conn
            .query_row(
                "SELECT 1 FROM enrichment_results
                 WHERE indicator_id = ?1
                   AND provider_id = ?2
                   AND status = 'succeeded'
                   AND (expires_at IS NULL OR julianday(expires_at) > julianday('now'))
                 LIMIT 1",
                params![indicator_id, provider_id],
                |_row| Ok(()),
            )
            .optional()?
            .is_some();
        Ok(exists)
    }

    pub fn claim_next_enrichment_jobs(&self, limit: i64) -> Result<Vec<EnrichmentJobRecord>> {
        self.claim_next_enrichment_jobs_with_lease(
            limit,
            Duration::seconds(DEFAULT_ENRICHMENT_LEASE_SECS),
        )
    }

    /// Claim up to `limit` eligible enrichment jobs, atomically transitioning
    /// each to `running` and granting a lease of `lease_duration`.
    ///
    /// The whole claim runs inside a `BEGIN IMMEDIATE` transaction so two
    /// concurrent workers cannot claim the same job (the per-row conditional
    /// `UPDATE` re-checks the same eligibility predicate and only returns the
    /// row when it still matched). Jobs that were `running` but whose lease
    /// expired are recovered (attempt count incremented); once a job exceeds
    /// `MAX_ENRICHMENT_ATTEMPTS` its expired lease is transitioned to `failed`.
    pub fn claim_next_enrichment_jobs_with_lease(
        &self,
        limit: i64,
        lease_duration: Duration,
    ) -> Result<Vec<EnrichmentJobRecord>> {
        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339();
        let lease_expires_at = (now_dt + lease_duration).to_rfc3339();
        let max_attempts = MAX_ENRICHMENT_ATTEMPTS;

        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .with_context(|| "starting enrichment claim transaction")?;

        // Fail `running` jobs whose lease expired and which have already used
        // all of their recovery attempts.
        tx.execute(
            "UPDATE enrichment_jobs
             SET status = 'failed',
                 error_message = 'enrichment job exceeded max lease recovery attempts',
                 lease_expires_at = NULL,
                 updated_at = ?1
             WHERE status = 'running'
               AND (lease_expires_at IS NULL OR julianday(lease_expires_at) <= julianday(?1))
               AND attempt_count >= ?2",
            params![now, max_attempts],
        )?;

        let job_select = "
            SELECT j.id
            FROM enrichment_jobs j
            JOIN enrichment_providers p ON p.id = j.provider_id
            WHERE p.enabled = 1
              AND (
                  (j.status IN ('pending', 'retrying', 'rate_limited')
                   AND julianday(j.next_attempt_at) <= julianday(?1))
                  OR
                  (j.status = 'running'
                   AND (j.lease_expires_at IS NULL OR julianday(j.lease_expires_at) <= julianday(?1))
                   AND j.attempt_count < ?2)
              )
           ORDER BY j.priority ASC, julianday(j.next_attempt_at) ASC, j.id ASC
            LIMIT ?3";
        let mut select_stmt = tx.prepare(job_select)?;
        let candidates: Vec<i64> = select_stmt
            .query_map(params![now, max_attempts, limit], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(select_stmt);

        let mut claimed_ids = Vec::with_capacity(candidates.len());
        for job_id in candidates {
            // Conditional update re-validates eligibility under the same
            // predicate; `changed == 1` proves this worker actually won the
            // claim rather than observing a stale candidate.
            let changed = tx.execute(
                "UPDATE enrichment_jobs
                 SET status = 'running',
                     attempt_count = attempt_count + 1,
                     last_attempt_at = ?1,
                     lease_expires_at = ?2,
                     updated_at = ?1
                 WHERE id = ?3
                   AND (
                       (status IN ('pending', 'retrying', 'rate_limited')
                        AND julianday(next_attempt_at) <= julianday(?1))
                       OR
                       (status = 'running'
                        AND (lease_expires_at IS NULL OR julianday(lease_expires_at) <= julianday(?1))
                        AND attempt_count < ?4)
                   )",
                params![now, lease_expires_at, job_id, max_attempts],
            )?;
            if changed == 1 {
                claimed_ids.push(job_id);
            }
        }

        tx.commit()?;

        let mut claimed = Vec::with_capacity(claimed_ids.len());
        for job_id in claimed_ids {
            if let Some(job) = self.get_enrichment_job(job_id)? {
                claimed.push(job);
            }
        }
        Ok(claimed)
    }

    pub fn mark_enrichment_job_succeeded(&self, job_id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE enrichment_jobs SET
                status = 'succeeded',
                error_message = NULL,
                lease_expires_at = NULL,
                updated_at = CURRENT_TIMESTAMP
             WHERE id = ?1",
            [job_id],
        )?;
        Ok(())
    }

    pub fn mark_enrichment_job_failed(
        &self,
        job_id: i64,
        error_message: &str,
        retry: bool,
    ) -> Result<()> {
        let status = if retry { "retrying" } else { "failed" };
        let next_attempt = if retry {
            "datetime(CURRENT_TIMESTAMP, '+5 minutes')"
        } else {
            "CURRENT_TIMESTAMP"
        };
        let sql = format!(
            "UPDATE enrichment_jobs SET
                status = ?1,
                attempt_count = MAX(attempt_count, 1),
                next_attempt_at = {next_attempt},
                error_message = ?2,
                lease_expires_at = NULL,
                updated_at = CURRENT_TIMESTAMP
             WHERE id = ?3"
        );
        self.conn
            .execute(&sql, params![status, error_message, job_id])?;
        Ok(())
    }

    pub fn mark_enrichment_job_rate_limited(&self, job_id: i64, error_message: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE enrichment_jobs SET
                status = 'rate_limited',
                attempt_count = MAX(0, attempt_count - 1),
                next_attempt_at = datetime(CURRENT_TIMESTAMP, '+1 minutes'),
                error_message = ?1,
                lease_expires_at = NULL,
                updated_at = CURRENT_TIMESTAMP
             WHERE id = ?2",
            params![error_message, job_id],
        )?;
        Ok(())
    }

    /// Atomically reserve one request slot for `provider_id` against its
    /// configured per-minute limit.
    ///
    /// The reservation is backed by the `enrichment_provider_requests` table
    /// inside a `BEGIN IMMEDIATE` transaction, so distinct database
    /// connections contending for the same provider serialize on the write
    /// lock and observe each other's slots. Returns `false` when the provider
    /// has no remaining capacity in the trailing 60-second window (or when the
    /// limit is zero), `true` when a slot was reserved.
    pub fn try_acquire_enrichment_rate_limit(
        &self,
        provider_id: i64,
        limit_per_minute: u32,
    ) -> Result<bool> {
        if limit_per_minute == 0 {
            return Ok(false);
        }

        let now = Utc::now();
        let window_start = (now - Duration::seconds(60)).to_rfc3339();

        let tx = rusqlite::Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)
            .with_context(|| "starting enrichment rate-limit transaction")?;

        tx.execute(
            "DELETE FROM enrichment_provider_requests
             WHERE provider_id = ?1 AND julianday(requested_at) <= julianday(?2)",
            params![provider_id, window_start],
        )?;

        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM enrichment_provider_requests WHERE provider_id = ?1",
            [provider_id],
            |row| row.get(0),
        )?;

        if count >= i64::from(limit_per_minute) {
            tx.commit()?;
            return Ok(false);
        }

        tx.execute(
            "INSERT INTO enrichment_provider_requests (provider_id, requested_at) VALUES (?1, ?2)",
            params![provider_id, now.to_rfc3339()],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn store_enrichment_result(
        &self,
        indicator_id: i64,
        provider_id: i64,
        result: &sentinel_enrichment::EnrichmentResult,
    ) -> Result<i64> {
        let reputation = format!("{:?}", result.reputation);
        self.conn.execute(
            "INSERT INTO enrichment_results
                (indicator_id, provider_id, status, reputation, score, verdict, summary, raw_json, expires_at)
             VALUES (?1, ?2, 'succeeded', ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                indicator_id,
                provider_id,
                reputation,
                result.score,
                result.verdict,
                result.summary,
                result.raw_json.to_string(),
                result.expires_at.map(|dt| dt.to_rfc3339()),
            ],
        )?;
        if let Some(risk_score) = risk_score_from_enrichment_fields(
            result.score.map(i64::from),
            result.verdict.as_deref(),
            Some(&reputation),
        ) {
            self.update_indicator_risk_score(indicator_id, risk_score)?;
        }
        Ok(self.conn.last_insert_rowid())
    }

    fn update_indicator_risk_score(&self, indicator_id: i64, risk_score: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE indicators SET
                risk_score = CASE
                    WHEN risk_score IS NULL OR risk_score < ?1 THEN ?1
                    ELSE risk_score
                END,
                updated_at = CURRENT_TIMESTAMP
             WHERE id = ?2",
            params![risk_score, indicator_id],
        )?;
        Ok(())
    }

    fn latest_enrichment_statement(&self, count: usize) -> Result<rusqlite::Statement<'_>> {
        let placeholders = std::iter::repeat_n("?", count)
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "WITH ranked AS (
                SELECT id, ROW_NUMBER() OVER (
                    PARTITION BY indicator_id, provider_id
                    ORDER BY julianday(fetched_at) DESC, id DESC
                ) AS rn
                FROM enrichment_results
                WHERE indicator_id IN ({placeholders})
                  AND status = 'succeeded'
                  AND (expires_at IS NULL OR julianday(expires_at) > julianday('now'))
             )
             SELECT er.id, er.indicator_id, er.provider_id, er.status, er.reputation,
                    er.score, er.verdict, er.summary, er.raw_json, er.fetched_at,
                    er.expires_at, er.created_at, er.updated_at
             FROM ranked JOIN enrichment_results er ON er.id = ranked.id
             WHERE ranked.rn = 1
             ORDER BY er.indicator_id, julianday(er.fetched_at) DESC, er.id DESC"
        );
        Ok(self.conn.prepare(&sql)?)
    }

    pub fn get_latest_enrichment_results(
        &self,
        indicator_id: i64,
    ) -> Result<Vec<EnrichmentResultRecord>> {
        let mut stmt = self.latest_enrichment_statement(1)?;
        let rows = stmt.query_map([indicator_id], Self::row_to_enrichment_result)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Fetch the latest result per provider for every requested indicator in
    /// one query. Indicators without enrichment are absent from the map.
    pub fn get_latest_enrichment_results_for_indicators(
        &self,
        indicator_ids: &[i64],
    ) -> Result<HashMap<i64, Vec<EnrichmentResultRecord>>> {
        let mut results = HashMap::with_capacity(indicator_ids.len());
        if indicator_ids.is_empty() {
            return Ok(results);
        }
        let mut stmt = self.latest_enrichment_statement(indicator_ids.len())?;
        let rows = stmt.query_map(
            rusqlite::params_from_iter(indicator_ids),
            Self::row_to_enrichment_result,
        )?;
        for row in rows {
            let record = row?;
            results
                .entry(record.indicator_id)
                .or_insert_with(Vec::new)
                .push(record);
        }
        Ok(results)
    }

    pub fn get_enrichment_job(&self, id: i64) -> Result<Option<EnrichmentJobRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, indicator_id, provider_id, status, priority, attempt_count,
                    next_attempt_at, last_attempt_at, error_message, created_at, updated_at
             FROM enrichment_jobs
             WHERE id = ?1",
        )?;
        stmt.query_row([id], Self::row_to_enrichment_job)
            .optional()
            .map_err(Into::into)
    }

    pub fn list_enrichment_jobs(&self, limit: i64) -> Result<Vec<EnrichmentJobWithContext>> {
        let mut stmt = self.conn.prepare(
            "SELECT ej.id, ej.indicator_id, ej.provider_id, ej.status, ej.priority,
                    ej.attempt_count, ej.next_attempt_at, ej.last_attempt_at,
                    ej.error_message, ej.created_at, ej.updated_at,
                    ep.name, ep.provider_type, i.indicator_type, i.normalized_value
             FROM enrichment_jobs ej
             JOIN enrichment_providers ep ON ep.id = ej.provider_id
             JOIN indicators i ON i.id = ej.indicator_id
             ORDER BY
                CASE ej.status
                    WHEN 'pending' THEN 0
                    WHEN 'retrying' THEN 1
                    WHEN 'running' THEN 2
                    WHEN 'failed' THEN 3
                    ELSE 4
                END,
                ej.priority ASC,
                ej.next_attempt_at ASC,
                ej.created_at ASC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], Self::row_to_enrichment_job_with_context)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    fn row_to_enrichment_provider(
        row: &rusqlite::Row,
    ) -> rusqlite::Result<EnrichmentProviderRecord> {
        let supports_types_json: String = row.get(7)?;
        let created_at: String = row.get(8)?;
        let updated_at: String = row.get(9)?;
        Ok(EnrichmentProviderRecord {
            id: row.get(0)?,
            name: row.get(1)?,
            provider_type: row.get(2)?,
            enabled: row.get::<_, i64>(3)? != 0,
            config_json: row.get(4)?,
            secret_ref: row.get(5)?,
            rate_limit_per_minute: row.get(6)?,
            supports_types: indicator_types_from_json(&supports_types_json),
            created_at: parse_db_datetime(&created_at).unwrap_or_else(Utc::now),
            updated_at: parse_db_datetime(&updated_at).unwrap_or_else(Utc::now),
        })
    }

    fn row_to_enrichment_job(row: &rusqlite::Row) -> rusqlite::Result<EnrichmentJobRecord> {
        let next_attempt_at: String = row.get(6)?;
        let last_attempt_at: Option<String> = row.get(7)?;
        let created_at: String = row.get(9)?;
        let updated_at: String = row.get(10)?;
        Ok(EnrichmentJobRecord {
            id: row.get(0)?,
            indicator_id: row.get(1)?,
            provider_id: row.get(2)?,
            status: row.get(3)?,
            priority: row.get(4)?,
            attempt_count: row.get(5)?,
            next_attempt_at: parse_db_datetime(&next_attempt_at).unwrap_or_else(Utc::now),
            last_attempt_at: last_attempt_at.and_then(|value| parse_db_datetime(&value)),
            error_message: row.get(8)?,
            created_at: parse_db_datetime(&created_at).unwrap_or_else(Utc::now),
            updated_at: parse_db_datetime(&updated_at).unwrap_or_else(Utc::now),
        })
    }

    fn row_to_enrichment_result(row: &rusqlite::Row) -> rusqlite::Result<EnrichmentResultRecord> {
        let fetched_at: String = row.get(9)?;
        let expires_at: Option<String> = row.get(10)?;
        let created_at: String = row.get(11)?;
        let updated_at: String = row.get(12)?;
        Ok(EnrichmentResultRecord {
            id: row.get(0)?,
            indicator_id: row.get(1)?,
            provider_id: row.get(2)?,
            status: row.get(3)?,
            reputation: row.get(4)?,
            score: row.get(5)?,
            verdict: row.get(6)?,
            summary: row.get(7)?,
            raw_json: row.get(8)?,
            fetched_at: parse_db_datetime(&fetched_at).unwrap_or_else(Utc::now),
            expires_at: expires_at.and_then(|value| parse_db_datetime(&value)),
            created_at: parse_db_datetime(&created_at).unwrap_or_else(Utc::now),
            updated_at: parse_db_datetime(&updated_at).unwrap_or_else(Utc::now),
        })
    }

    fn row_to_enrichment_job_with_context(
        row: &rusqlite::Row,
    ) -> rusqlite::Result<EnrichmentJobWithContext> {
        let next_attempt_at: String = row.get(6)?;
        let last_attempt_at: Option<String> = row.get(7)?;
        let created_at: String = row.get(9)?;
        let updated_at: String = row.get(10)?;
        let indicator_type: String = row.get(13)?;
        Ok(EnrichmentJobWithContext {
            id: row.get(0)?,
            indicator_id: row.get(1)?,
            provider_id: row.get(2)?,
            status: row.get(3)?,
            priority: row.get(4)?,
            attempt_count: row.get(5)?,
            next_attempt_at: parse_db_datetime(&next_attempt_at).unwrap_or_else(Utc::now),
            last_attempt_at: last_attempt_at.and_then(|value| parse_db_datetime(&value)),
            error_message: row.get(8)?,
            created_at: parse_db_datetime(&created_at).unwrap_or_else(Utc::now),
            updated_at: parse_db_datetime(&updated_at).unwrap_or_else(Utc::now),
            provider_name: row.get(11)?,
            provider_type: row.get(12)?,
            indicator_type: indicator_type_from_db(&indicator_type),
            indicator_value: row.get(14)?,
        })
    }

    // ── Tags ────────────────────────────────────────────────────────────────

    pub fn create_tag(&self, tag: &TagCreate) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO tags (name, color, description) VALUES (?1, ?2, ?3)",
            params![tag.name, tag.color, tag.description],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn get_tag(&self, id: i64) -> Result<Option<Tag>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, name, color, description, created_at FROM tags WHERE id = ?1")?;
        stmt.query_row([id], Self::row_to_tag)
            .optional()
            .map_err(Into::into)
    }

    pub fn list_tags(&self) -> Result<Vec<Tag>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, name, color, description, created_at FROM tags ORDER BY name")?;
        let rows = stmt.query_map([], Self::row_to_tag)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn update_tag(&self, id: i64, tag: &TagUpdate) -> Result<()> {
        self.conn.execute(
            "UPDATE tags SET name = COALESCE(?1, name), color = COALESCE(?2, color), description = COALESCE(?3, description) WHERE id = ?4",
            params![tag.name.as_ref(), tag.color.as_ref(), tag.description.as_ref(), id],
        )?;
        Ok(())
    }

    pub fn delete_tag(&self, id: i64) -> Result<()> {
        self.conn.execute("DELETE FROM tags WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn get_feed_tags(&self, feed_id: i64) -> Result<Vec<Tag>> {
        let mut stmt = self.conn.prepare(
            "SELECT t.id, t.name, t.color, t.description, t.created_at
             FROM tags t JOIN feed_tags ft ON t.id = ft.tag_id WHERE ft.feed_id = ?1 ORDER BY t.name"
        )?;
        let rows = stmt.query_map([feed_id], Self::row_to_tag)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn get_keyword_tags(&self, keyword_id: i64) -> Result<Vec<Tag>> {
        let mut stmt = self.conn.prepare(
            "SELECT t.id, t.name, t.color, t.description, t.created_at
             FROM tags t JOIN keyword_tags kt ON t.id = kt.tag_id WHERE kt.keyword_id = ?1 ORDER BY t.name"
        )?;
        let rows = stmt.query_map([keyword_id], Self::row_to_tag)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn get_alert_tags(&self, alert_id: i64) -> Result<Vec<Tag>> {
        let mut stmt = self.conn.prepare(
            "SELECT t.id, t.name, t.color, t.description, t.created_at
             FROM tags t JOIN alert_tags at ON t.id = at.tag_id WHERE at.alert_id = ?1 ORDER BY t.name"
        )?;
        let rows = stmt.query_map([alert_id], Self::row_to_tag)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn get_alert_effective_tags(&self, alert_id: i64) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT name FROM tags WHERE id IN (
                SELECT tag_id FROM alert_tags WHERE alert_id = ?1
                UNION SELECT tag_id FROM feed_tags WHERE feed_id = (SELECT feed_id FROM alerts WHERE id = ?1)
                UNION SELECT tag_id FROM keyword_tags WHERE keyword_id = (SELECT keyword_id FROM alerts WHERE id = ?1)
             ) ORDER BY name",
        )?;
        let rows = stmt.query_map([alert_id], |row| row.get(0))?;
        rows.collect::<rusqlite::Result<_>>().map_err(Into::into)
    }

    pub fn assign_tag_to_feed(&self, feed_id: i64, tag_id: i64) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO feed_tags (feed_id, tag_id) VALUES (?1, ?2)",
            params![feed_id, tag_id],
        )?;
        Ok(())
    }

    pub fn remove_tag_from_feed(&self, feed_id: i64, tag_id: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM feed_tags WHERE feed_id = ?1 AND tag_id = ?2",
            params![feed_id, tag_id],
        )?;
        Ok(())
    }

    pub fn assign_tag_to_keyword(&self, keyword_id: i64, tag_id: i64) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO keyword_tags (keyword_id, tag_id) VALUES (?1, ?2)",
            params![keyword_id, tag_id],
        )?;
        Ok(())
    }

    pub fn remove_tag_from_keyword(&self, keyword_id: i64, tag_id: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM keyword_tags WHERE keyword_id = ?1 AND tag_id = ?2",
            params![keyword_id, tag_id],
        )?;
        Ok(())
    }

    pub fn assign_tag_to_alert(&self, alert_id: i64, tag_id: i64) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO alert_tags (alert_id, tag_id) VALUES (?1, ?2)",
            params![alert_id, tag_id],
        )?;
        Ok(())
    }

    pub fn remove_tag_from_alert(&self, alert_id: i64, tag_id: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM alert_tags WHERE alert_id = ?1 AND tag_id = ?2",
            params![alert_id, tag_id],
        )?;
        Ok(())
    }

    pub fn get_tag_usage_counts(&self) -> Result<HashMap<i64, i64>> {
        let mut stmt = self.conn.prepare(
            "SELECT tag_id, SUM(cnt) FROM (
                SELECT tag_id, COUNT(*) AS cnt FROM feed_tags GROUP BY tag_id
                UNION ALL
                SELECT tag_id, COUNT(*) AS cnt FROM keyword_tags GROUP BY tag_id
                UNION ALL
                SELECT tag_id, COUNT(*) AS cnt FROM alert_tags GROUP BY tag_id
             ) GROUP BY tag_id",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?;
        rows.collect::<Result<HashMap<_, _>, _>>()
            .map_err(Into::into)
    }

    fn row_to_tag(row: &rusqlite::Row) -> rusqlite::Result<Tag> {
        let created: String = row.get(4)?;
        Ok(Tag {
            id: row.get(0)?,
            name: row.get(1)?,
            color: row.get(2)?,
            description: row.get(3)?,
            created_at: parse_ts(&created).unwrap_or_else(Utc::now),
        })
    }

    // ── Notifications ─────────────────────────────────────────────────────

    pub fn create_notification(&self, cfg: &NotificationCreate) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO notifications (name, channel, config_json, enabled, min_criticality, routing_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                cfg.name,
                format!("{:?}", cfg.channel),
                cfg.config_json,
                cfg.enabled as i64,
                cfg.min_criticality.to_string(),
                cfg.routing_json,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_notifications(&self) -> Result<Vec<NotificationConfig>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, channel, config_json, enabled, min_criticality, created_at, routing_json
             FROM notifications ORDER BY name",
        )?;
        let rows = stmt.query_map([], Self::row_to_notification)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn update_notification(&self, id: i64, cfg: &NotificationUpdate) -> Result<()> {
        self.conn.execute(
            "UPDATE notifications SET
                name = COALESCE(?1, name),
                channel = COALESCE(?2, channel),
                config_json = COALESCE(?3, config_json),
                enabled = COALESCE(?4, enabled),
                min_criticality = COALESCE(?5, min_criticality),
                routing_json = CASE WHEN ?6 THEN ?7 ELSE routing_json END,
                updated_at = CURRENT_TIMESTAMP
             WHERE id = ?8",
            params![
                cfg.name.as_ref(),
                cfg.channel.map(|c| format!("{:?}", c)),
                cfg.config_json.as_ref(),
                cfg.enabled.map(|v| v as i64),
                cfg.min_criticality.map(|c| c.to_string()),
                cfg.routing_json.is_some(),
                cfg.routing_json.as_ref().and_then(Option::as_deref),
                id
            ],
        )?;
        Ok(())
    }

    pub fn delete_notification(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM notifications WHERE id = ?1", [id])?;
        Ok(())
    }

    fn row_to_notification(row: &rusqlite::Row) -> rusqlite::Result<NotificationConfig> {
        let channel_str: String = row.get(2)?;
        let min_crit_str: String = row.get(5)?;
        let created: String = row.get(6)?;
        Ok(NotificationConfig {
            id: row.get(0)?,
            name: row.get(1)?,
            channel: NotificationChannel::from(channel_str.as_str()),
            config_json: row.get(3)?,
            enabled: row.get::<_, i64>(4)? != 0,
            min_criticality: Criticality::from(min_crit_str.as_str()),
            created_at: parse_db_datetime(&created).unwrap_or_else(Utc::now),
            routing_json: row.get(7)?,
        })
    }

    pub fn get_notification(&self, id: i64) -> Result<Option<NotificationConfig>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, channel, config_json, enabled, min_criticality, created_at, routing_json
             FROM notifications WHERE id = ?1",
        )?;
        stmt.query_row([id], Self::row_to_notification)
            .optional()
            .map_err(Into::into)
    }

    /// Resolve a notification by numeric id first, then by case-insensitive
    /// name. Used by CLI and UI entry points that accept either form.
    pub fn get_notification_by_name_or_id(
        &self,
        query: &str,
    ) -> Result<Option<NotificationConfig>> {
        let trimmed = query.trim();
        if let Ok(id) = trimmed.parse::<i64>() {
            if let Some(notification) = self.get_notification(id)? {
                return Ok(Some(notification));
            }
        }
        let mut stmt = self.conn.prepare(
            "SELECT id, name, channel, config_json, enabled, min_criticality, created_at, routing_json
             FROM notifications WHERE LOWER(name) = LOWER(?1) ORDER BY id ASC LIMIT 1",
        )?;
        stmt.query_row([trimmed], Self::row_to_notification)
            .optional()
            .map_err(Into::into)
    }

    // ── Notification Delivery Outbox ──────────────────────────────────────

    const NOTIFICATION_DELIVERY_SELECT: &'static str = "
        SELECT d.id, d.notification_id, n.name, n.channel, d.alert_id, a.title,
               d.trigger_kind, d.status, d.attempt_count, d.max_attempts,
               d.next_attempt_at, d.last_attempt_at, d.lease_expires_at,
               d.delivered_at, d.response_code, d.error_message, d.created_at,
               d.updated_at
        FROM notification_deliveries d
        LEFT JOIN notifications n ON n.id = d.notification_id
        LEFT JOIN alerts a ON a.id = d.alert_id";

    fn row_to_notification_delivery(
        row: &rusqlite::Row,
    ) -> rusqlite::Result<NotificationDeliveryRecord> {
        let channel_str: Option<String> = row.get(3)?;
        let trigger_str: String = row.get(6)?;
        let status_str: String = row.get(7)?;
        let next_attempt: String = row.get(10)?;
        let last_attempt: Option<String> = row.get(11)?;
        let lease_expires: Option<String> = row.get(12)?;
        let delivered: Option<String> = row.get(13)?;
        let created: String = row.get(16)?;
        let updated: String = row.get(17)?;
        Ok(NotificationDeliveryRecord {
            id: row.get(0)?,
            notification_id: row.get(1)?,
            notification_name: row.get(2)?,
            notification_channel: channel_str.map(|s| NotificationChannel::from(s.as_str())),
            alert_id: row.get(4)?,
            alert_title: row.get(5)?,
            trigger_kind: DeliveryTriggerKind::from(trigger_str.as_str()),
            status: DeliveryStatus::from(status_str.as_str()),
            attempt_count: row.get(8)?,
            max_attempts: row.get(9)?,
            next_attempt_at: parse_db_datetime(&next_attempt).unwrap_or_else(Utc::now),
            last_attempt_at: last_attempt.and_then(|s| parse_db_datetime(&s)),
            lease_expires_at: lease_expires.and_then(|s| parse_db_datetime(&s)),
            delivered_at: delivered.and_then(|s| parse_db_datetime(&s)),
            response_code: row.get(14)?,
            error_message: row.get(15)?,
            created_at: parse_db_datetime(&created).unwrap_or_else(Utc::now),
            updated_at: parse_db_datetime(&updated).unwrap_or_else(Utc::now),
        })
    }

    pub fn mark_indicator_notification_pending(&self, indicator_id: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO app_meta (key, value)
             VALUES ('pending_enrichment_notify_indicators', json_array(?1))
             ON CONFLICT(key) DO UPDATE SET value = json_insert(app_meta.value, '$[#]', ?1)
             WHERE NOT EXISTS (SELECT 1 FROM json_each(app_meta.value) WHERE value = ?1)",
            [indicator_id],
        )?;
        Ok(())
    }

    pub fn clear_indicator_notification_pending(&self, indicator_id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE app_meta SET value = (
                SELECT json_group_array(value) FROM json_each(app_meta.value) WHERE value != ?1
             ) WHERE key = 'pending_enrichment_notify_indicators'",
            [indicator_id],
        )?;
        Ok(())
    }

    pub fn list_pending_notification_indicators(&self) -> Result<Vec<i64>> {
        let mut stmt = self.conn.prepare(
            "SELECT pending.value FROM app_meta, json_each(app_meta.value) pending
             WHERE app_meta.key = 'pending_enrichment_notify_indicators'",
        )?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        rows.collect::<rusqlite::Result<_>>().map_err(Into::into)
    }

    /// Initial alert and Stage 2 enrichment deliveries both supply `Some(alert_id)`.
    /// The unique `(alert_id, notification_id)` index returns `Ok(None)` on a
    /// duplicate across either stage. Rows without an alert (tests) always insert.
    pub fn enqueue_notification_delivery(
        &self,
        notification_id: i64,
        alert_id: Option<i64>,
        trigger_kind: DeliveryTriggerKind,
    ) -> Result<Option<i64>> {
        let now = Utc::now().to_rfc3339();
        match alert_id {
            Some(alert_id) => {
                let inserted = self.conn.execute(
                    "INSERT OR IGNORE INTO notification_deliveries
                        (notification_id, alert_id, trigger_kind, status, attempt_count,
                         max_attempts, next_attempt_at, created_at, updated_at)
                     VALUES (?1, ?2, ?3, 'pending', 0, 5, ?4, ?4, ?4)",
                    params![notification_id, alert_id, trigger_kind.as_str(), now],
                )?;
                if inserted == 0 {
                    Ok(None)
                } else {
                    Ok(Some(self.conn.last_insert_rowid()))
                }
            }
            None => {
                self.conn.execute(
                    "INSERT INTO notification_deliveries
                        (notification_id, alert_id, trigger_kind, status, attempt_count,
                         max_attempts, next_attempt_at, created_at, updated_at)
                     VALUES (?1, NULL, ?2, 'pending', 0, 5, ?3, ?3, ?3)",
                    params![notification_id, trigger_kind.as_str(), now],
                )?;
                Ok(Some(self.conn.last_insert_rowid()))
            }
        }
    }

    pub fn claim_next_notification_deliveries(
        &self,
        limit: usize,
    ) -> Result<Vec<NotificationDeliveryRecord>> {
        self.claim_next_notification_deliveries_with_lease(
            limit,
            chrono::Duration::seconds(DEFAULT_NOTIFICATION_LEASE_SECS),
        )
    }

    /// Atomically claim up to `limit` eligible deliveries, transitioning each
    /// to `sending` and granting `lease_duration`. Mirrors the enrichment claim
    /// barrier: a `BEGIN IMMEDIATE` transaction plus a per-row conditional
    /// `UPDATE` that re-checks eligibility, so concurrent workers cannot both
    /// claim the same row.
    pub fn claim_next_notification_deliveries_with_lease(
        &self,
        limit: usize,
        lease_duration: chrono::Duration,
    ) -> Result<Vec<NotificationDeliveryRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339();
        let lease_expires_at = (now_dt + lease_duration).to_rfc3339();

        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .with_context(|| "starting notification delivery claim transaction")?;

        // Expired `sending` leases that already exhausted their attempts are
        // terminal; everything else can be reclaimed below.
        tx.execute(
            "UPDATE notification_deliveries
             SET status = 'failed',
                 error_message = 'delivery lease expired after max attempts',
                 lease_expires_at = NULL,
                 updated_at = ?1
             WHERE status = 'sending'
               AND (lease_expires_at IS NULL OR julianday(lease_expires_at) <= julianday(?1))
               AND attempt_count >= max_attempts",
            [&now],
        )?;

        let candidates: Vec<i64> = {
            let mut stmt = tx.prepare(
                "SELECT d.id
                 FROM notification_deliveries d
                 JOIN notifications n ON n.id = d.notification_id
                 WHERE n.enabled = 1
                   AND (
                       (d.status IN ('pending', 'retrying')
                        AND julianday(d.next_attempt_at) <= julianday(?1))
                       OR
                       (d.status = 'sending'
                        AND (d.lease_expires_at IS NULL
                             OR julianday(d.lease_expires_at) <= julianday(?1))
                        AND d.attempt_count < d.max_attempts)
                   )
                 ORDER BY julianday(d.next_attempt_at) ASC, d.id ASC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![now, limit as i64], |row| row.get(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };

        let mut claimed_ids = Vec::with_capacity(candidates.len());
        for id in candidates {
            let changed = tx.execute(
                "UPDATE notification_deliveries
                 SET status = 'sending',
                     attempt_count = attempt_count + 1,
                     last_attempt_at = ?1,
                     lease_expires_at = ?2,
                     updated_at = ?1
                 WHERE id = ?3
                   AND (
                       (status IN ('pending', 'retrying')
                        AND julianday(next_attempt_at) <= julianday(?1))
                       OR
                       (status = 'sending'
                        AND (lease_expires_at IS NULL
                             OR julianday(lease_expires_at) <= julianday(?1))
                        AND attempt_count < max_attempts)
                   )",
                params![now, lease_expires_at, id],
            )?;
            if changed == 1 {
                claimed_ids.push(id);
            }
        }

        let mut claimed = Vec::with_capacity(claimed_ids.len());
        {
            let mut stmt = tx.prepare(&format!(
                "{} WHERE d.id = ?1",
                Self::NOTIFICATION_DELIVERY_SELECT
            ))?;
            for id in claimed_ids {
                if let Some(record) = stmt
                    .query_row([id], Self::row_to_notification_delivery)
                    .optional()?
                {
                    claimed.push(record);
                }
            }
        }

        tx.commit()?;
        Ok(claimed)
    }

    pub fn mark_notification_delivery_sent(
        &self,
        id: i64,
        response_code: Option<i64>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "UPDATE notification_deliveries
             SET status = 'sent',
                 response_code = ?1,
                 error_message = NULL,
                 delivered_at = ?2,
                 lease_expires_at = NULL,
                 updated_at = ?2
             WHERE id = ?3",
            params![response_code, now, id],
        )?;
        Ok(())
    }

    /// Record a failed attempt. Retryable failures below `max_attempts` get an
    /// exponential backoff (30s, 60s, 120s, ... capped at 30 minutes) and move
    /// to `retrying`; everything else becomes terminal `failed`.
    pub fn mark_notification_delivery_failed(
        &self,
        id: i64,
        response_code: Option<i64>,
        error_message: &str,
        retryable: bool,
    ) -> Result<DeliveryStatus> {
        let error_message = redact_diagnostic_text(error_message);
        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339();
        let (attempt_count, max_attempts): (i64, i64) = self.conn.query_row(
            "SELECT attempt_count, max_attempts FROM notification_deliveries WHERE id = ?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;

        if retryable && attempt_count < max_attempts {
            let shift = attempt_count.saturating_sub(1).min(10) as u32;
            let backoff =
                (BASE_NOTIFICATION_BACKOFF_SECS << shift).min(MAX_NOTIFICATION_BACKOFF_SECS);
            let next_attempt_at = (now_dt + Duration::seconds(backoff)).to_rfc3339();
            self.conn.execute(
                "UPDATE notification_deliveries
                 SET status = 'retrying',
                     next_attempt_at = ?1,
                     response_code = ?2,
                     error_message = ?3,
                     lease_expires_at = NULL,
                     updated_at = ?4
                 WHERE id = ?5",
                params![next_attempt_at, response_code, error_message, now, id],
            )?;
            Ok(DeliveryStatus::Retrying)
        } else {
            self.conn.execute(
                "UPDATE notification_deliveries
                 SET status = 'failed',
                     response_code = ?1,
                     error_message = ?2,
                     lease_expires_at = NULL,
                     updated_at = ?3
                 WHERE id = ?4",
                params![response_code, error_message, now, id],
            )?;
            Ok(DeliveryStatus::Failed)
        }
    }

    /// Record the outcome of an explicit test delivery. These rows bypass the
    /// retry queue (`max_attempts = 1`) and are never deduplicated.
    pub fn record_test_notification_delivery(
        &self,
        notification_id: i64,
        response_code: Option<i64>,
        error_message: Option<&str>,
    ) -> Result<i64> {
        let now = Utc::now().to_rfc3339();
        let (status, delivered_at, error_message) = match error_message {
            None => (DeliveryStatus::Sent, Some(now.clone()), None),
            Some(message) => (
                DeliveryStatus::Failed,
                None,
                Some(redact_diagnostic_text(message)),
            ),
        };
        self.conn.execute(
            "INSERT INTO notification_deliveries
                (notification_id, alert_id, trigger_kind, status, attempt_count,
                 max_attempts, next_attempt_at, last_attempt_at, delivered_at,
                 response_code, error_message, created_at, updated_at)
             VALUES (?1, NULL, 'test', ?2, 1, 1, ?3, ?3, ?4, ?5, ?6, ?3, ?3)",
            params![
                notification_id,
                status.as_str(),
                now,
                delivered_at,
                response_code,
                error_message
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn has_pending_notification_deliveries(&self) -> Result<bool> {
        Ok(self
            .conn
            .prepare("SELECT 1 FROM notification_deliveries WHERE status = 'pending' LIMIT 1")?
            .exists([])?)
    }

    pub fn list_notification_deliveries(
        &self,
        notification_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<NotificationDeliveryRecord>> {
        let order = " ORDER BY julianday(d.created_at) DESC, d.id DESC LIMIT ?";
        match notification_id {
            Some(notification_id) => {
                let sql = format!(
                    "{} WHERE d.notification_id = ?1{}2",
                    Self::NOTIFICATION_DELIVERY_SELECT,
                    order
                );
                let mut stmt = self.conn.prepare(&sql)?;
                let rows = stmt.query_map(
                    params![notification_id, limit as i64],
                    Self::row_to_notification_delivery,
                )?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            }
            None => {
                let sql = format!("{}{}1", Self::NOTIFICATION_DELIVERY_SELECT, order);
                let mut stmt = self.conn.prepare(&sql)?;
                let rows = stmt.query_map([limit as i64], Self::row_to_notification_delivery)?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            }
        }
    }

    /// Most recent delivery per notification, keyed by `notification_id`.
    pub fn get_latest_notification_deliveries(
        &self,
    ) -> Result<HashMap<i64, NotificationDeliveryRecord>> {
        let sql = format!(
            "{} WHERE d.id IN (
                 SELECT MAX(id) FROM notification_deliveries GROUP BY notification_id
             )",
            Self::NOTIFICATION_DELIVERY_SELECT
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], Self::row_to_notification_delivery)?;
        let mut latest = HashMap::new();
        for record in rows {
            let record = record?;
            latest.insert(record.notification_id, record);
        }
        Ok(latest)
    }

    /// Reset `failed`/`retrying` alert deliveries back to `pending` for another
    /// round of attempts. Returns the number of rows reset.
    ///
    /// Manual test deliveries (`trigger_kind = 'test'`, `alert_id IS NULL`)
    /// are deliberately excluded: they have no alert to deliver and would fail
    /// again immediately.
    pub fn retry_failed_notification_deliveries(
        &self,
        notification_id: Option<i64>,
    ) -> Result<usize> {
        let now = Utc::now().to_rfc3339();
        let changed = match notification_id {
            Some(notification_id) => self.conn.execute(
                "UPDATE notification_deliveries
                 SET status = 'pending',
                     next_attempt_at = ?1,
                     attempt_count = 0,
                     lease_expires_at = NULL,
                     error_message = NULL,
                     updated_at = ?1
                 WHERE status IN ('failed', 'retrying')
                   AND trigger_kind != 'test'
                   AND alert_id IS NOT NULL
                   AND notification_id = ?2",
                params![now, notification_id],
            )?,
            None => self.conn.execute(
                "UPDATE notification_deliveries
                 SET status = 'pending',
                     next_attempt_at = ?1,
                     attempt_count = 0,
                     lease_expires_at = NULL,
                     error_message = NULL,
                     updated_at = ?1
                 WHERE status IN ('failed', 'retrying')
                   AND trigger_kind != 'test'
                   AND alert_id IS NOT NULL",
                [&now],
            )?,
        };
        Ok(changed)
    }

    // ── Health Logs ───────────────────────────────────────────────────────

    pub fn add_health_log(
        &self,
        feed_id: i64,
        status: FeedStatus,
        error: Option<&str>,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO feed_health_logs (feed_id, status, error_message) VALUES (?1, ?2, ?3)",
            params![feed_id, format!("{:?}", status), error],
        )?;
        Ok(())
    }

    pub fn get_health_logs(
        &self,
        feed_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<FeedHealthLog>> {
        let (sql, params) = if let Some(fid) = feed_id {
            (
                "SELECT id, feed_id, status, error_message, checked_at FROM feed_health_logs WHERE feed_id = ?1 ORDER BY checked_at DESC LIMIT ?2".to_string(),
                vec![Box::new(fid) as Box<dyn rusqlite::ToSql>, Box::new(limit as i64) as Box<dyn rusqlite::ToSql>]
            )
        } else {
            (
                "SELECT id, feed_id, status, error_message, checked_at FROM feed_health_logs ORDER BY checked_at DESC LIMIT ?1".to_string(),
                vec![Box::new(limit as i64) as Box<dyn rusqlite::ToSql>]
            )
        };
        let mut stmt = self.conn.prepare(&sql)?;
        let param_refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|p| p.as_ref()).collect();
        let rows = stmt.query_map(rusqlite::params_from_iter(param_refs), |row| {
            Self::row_to_health_log(row)
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn prune_health_logs(&self, feed_id: i64, keep: usize) -> Result<()> {
        self.conn.execute(
            "DELETE FROM feed_health_logs WHERE id NOT IN (
                SELECT id FROM feed_health_logs WHERE feed_id = ?1 ORDER BY checked_at DESC LIMIT ?2
            ) AND feed_id = ?1",
            params![feed_id, keep as i64],
        )?;
        Ok(())
    }

    fn row_to_health_log(row: &rusqlite::Row) -> rusqlite::Result<FeedHealthLog> {
        let status_str: String = row.get(2)?;
        let checked_str: String = row.get(4)?;
        Ok(FeedHealthLog {
            id: row.get(0)?,
            feed_id: row.get(1)?,
            status: FeedStatus::from(status_str.as_str()),
            error_message: row.get(3)?,
            checked_at: parse_ts(&checked_str).unwrap_or_else(Utc::now),
        })
    }

    // ── Stats ───────────────────────────────────────────────────────────────

    pub fn get_stats(&self) -> Result<Stats> {
        let total_feeds: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM feeds", [], |row| row.get(0))?;
        let total_alerts: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM alerts", [], |row| row.get(0))?;
        let total_keywords: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM keywords", [], |row| row.get(0))?;
        let unread_alerts: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM alerts WHERE read = 0", [], |row| {
                    row.get(0)
                })?;
        let healthy_feeds: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM feeds WHERE enabled = 1 AND consecutive_failures = 0",
            [],
            |row| row.get(0),
        )?;
        let warning_feeds: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM feeds WHERE enabled = 1 AND consecutive_failures BETWEEN 1 AND 2",
            [],
            |row| row.get(0),
        )?;
        let error_feeds: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM feeds WHERE enabled = 1 AND consecutive_failures >= 3",
            [],
            |row| row.get(0),
        )?;
        let disabled_feeds: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM feeds WHERE enabled = 0", [], |row| {
                    row.get(0)
                })?;
        Ok(Stats {
            total_feeds,
            total_alerts,
            total_keywords,
            unread_alerts,
            healthy_feeds,
            warning_feeds,
            error_feeds,
            disabled_feeds,
        })
    }

    pub fn get_feed_health_ratio(&self) -> Result<f64> {
        let total: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM feeds WHERE enabled = 1", [], |row| {
                    row.get(0)
                })?;
        if total == 0 {
            return Ok(1.0);
        }
        let healthy: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM feeds WHERE enabled = 1 AND consecutive_failures = 0",
            [],
            |row| row.get(0),
        )?;
        Ok(healthy as f64 / total as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    fn memory_db() -> Db {
        Db {
            conn: Connection::open_in_memory().unwrap(),
        }
    }

    fn temp_db_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("threatdeck-{}-{}.db", name, std::process::id()))
    }

    fn remove_db_files(path: &std::path::Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    fn create_diagnostic_test_feed(db: &Db) -> i64 {
        db.create_feed(&FeedCreate {
            name: "Example".into(),
            url: "https://example.test/feed.xml".into(),
            feed_type: FeedType::Rss,
            enabled: true,
            interval_secs: 300,
            api_template_id: None,
            api_key: None,
            custom_headers: None,
            tor_proxy: None,
        })
        .unwrap()
    }

    #[test]
    fn feed_summary_includes_fetch_diagnostic_fields() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Example".into(),
                url: "https://example.test/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                api_template_id: None,
                api_key: None,
                custom_headers: None,
                tor_proxy: None,
            })
            .unwrap();

        let feed = db.get_feed(feed_id).unwrap().unwrap();
        assert!(feed.last_fetch_success_at.is_none());
        assert!(feed.last_fetch_failed_at.is_none());
        assert!(feed.last_failure_phase.is_none());
        assert!(feed.last_failure_kind.is_none());
        assert!(feed.last_http_status.is_none());
    }

    #[test]
    fn records_fetch_attempts_newest_first() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let feed_id = create_diagnostic_test_feed(&db);

        let failed = crate::feed::diagnostics::FetchAttempt {
            id: None,
            feed_id: Some(feed_id),
            attempted_at: None,
            success: false,
            url: "https://example.test/feed.xml".into(),
            final_url: None,
            http_status: Some(404),
            elapsed_ms: 25,
            diagnostic: Some(crate::feed::diagnostics::classify_http_status(
                "https://example.test/feed.xml",
                404,
                25,
            )),
            items_seen: None,
            items_new: None,
        };

        db.record_feed_fetch_attempt(feed_id, &failed).unwrap();

        let attempts = db.list_feed_fetch_attempts(feed_id, 10).unwrap();
        assert_eq!(attempts.len(), 1);
        assert!(!attempts[0].success);
        assert_eq!(attempts[0].http_status, Some(404));
        assert_eq!(
            attempts[0].diagnostic.as_ref().unwrap().summary,
            "Feed returned HTTP 404"
        );
    }

    #[test]
    fn successful_attempt_resets_feed_failure_summary() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let feed_id = create_diagnostic_test_feed(&db);

        let attempt = crate::feed::diagnostics::FetchAttempt {
            id: None,
            feed_id: Some(feed_id),
            attempted_at: None,
            success: true,
            url: "https://example.test/feed.xml".into(),
            final_url: None,
            http_status: Some(200),
            elapsed_ms: 12,
            diagnostic: None,
            items_seen: Some(3),
            items_new: Some(2),
        };
        db.record_feed_fetch_outcome(feed_id, &attempt, Some("abc123"))
            .unwrap();

        let feed = db.get_feed(feed_id).unwrap().unwrap();
        assert_eq!(feed.consecutive_failures, 0);
        assert!(feed.last_error.is_none());
        assert!(feed.last_fetch_success_at.is_some());
        assert!(feed.last_fetch_failed_at.is_none());
        assert_eq!(feed.content_hash.as_deref(), Some("abc123"));
    }

    #[test]
    fn failed_attempt_updates_feed_failure_summary() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let feed_id = create_diagnostic_test_feed(&db);

        let attempt = crate::feed::diagnostics::FetchAttempt {
            id: None,
            feed_id: Some(feed_id),
            attempted_at: None,
            success: false,
            url: "https://example.test/feed.xml".into(),
            final_url: None,
            http_status: Some(404),
            elapsed_ms: 25,
            diagnostic: Some(crate::feed::diagnostics::classify_http_status(
                "https://example.test/feed.xml",
                404,
                25,
            )),
            items_seen: None,
            items_new: None,
        };
        db.record_feed_fetch_outcome(feed_id, &attempt, None)
            .unwrap();

        let feed = db.get_feed(feed_id).unwrap().unwrap();
        assert_eq!(feed.consecutive_failures, 1);
        assert_eq!(feed.last_error.as_deref(), Some("Feed returned HTTP 404"));
        assert_eq!(feed.last_failure_phase.as_deref(), Some("HTTP status"));
        assert_eq!(feed.last_failure_kind.as_deref(), Some("HTTP client error"));
        assert_eq!(feed.last_http_status, Some(404));
        assert!(feed.last_fetch_failed_at.is_some());
    }

    #[test]
    fn fetch_attempt_redacts_url_and_diagnostic_secrets_before_storage() {
        use crate::feed::diagnostics::{
            FetchAttempt, FetchDiagnostic, FetchFailureKind, FetchFailurePhase,
        };

        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let feed_id = create_diagnostic_test_feed(&db);

        let secret_url =
            "http://user:DUMMY_PASSWORD@example.invalid/feed?api_key=DUMMY_KEY&format=json";
        let secret_final_url =
            "https://user:FINAL_PASSWORD@example.invalid/landing?token=FINAL_TOKEN";

        let attempt = FetchAttempt {
            id: None,
            feed_id: Some(feed_id),
            attempted_at: None,
            success: false,
            url: secret_url.into(),
            final_url: Some(secret_final_url.into()),
            http_status: Some(401),
            elapsed_ms: 30,
            diagnostic: Some(FetchDiagnostic {
                phase: FetchFailurePhase::HttpStatus,
                kind: FetchFailureKind::HttpStatusClientError,
                summary: "Feed returned HTTP 401 (api_key=SUMMARY_SECRET)".into(),
                detail: Some(
                    "connect to https://user:DETAIL_PASS@example.invalid/feed?password=DETAIL_PW failed"
                        .into(),
                ),
                http_status: Some(401),
                url: secret_url.into(),
                final_url: None,
                elapsed_ms: 30,
            }),
            items_seen: None,
            items_new: None,
        };

        db.record_feed_fetch_attempt(feed_id, &attempt).unwrap();

        let attempts = db.list_feed_fetch_attempts(feed_id, 10).unwrap();
        assert_eq!(attempts.len(), 1);
        let stored = &attempts[0];

        // URL credentials and sensitive query values are redacted while the
        // rest of the URL (host/path and non-sensitive params) survives.
        assert!(!stored.url.contains("DUMMY_PASSWORD"));
        assert!(!stored.url.contains("DUMMY_KEY"));
        assert!(stored.url.contains("example.invalid/feed"));
        assert!(stored.url.contains("format=json"));

        let stored_final_url = stored.final_url.as_deref().unwrap_or_default();
        assert!(!stored_final_url.contains("FINAL_PASSWORD"));
        assert!(!stored_final_url.contains("FINAL_TOKEN"));

        let diagnostic = stored.diagnostic.as_ref().unwrap();
        assert!(!diagnostic.summary.contains("SUMMARY_SECRET"));
        assert!(diagnostic.summary.contains("REDACTED"));
        let detail = diagnostic.detail.as_deref().unwrap_or_default();
        assert!(!detail.contains("DETAIL_PASS"));
        assert!(!detail.contains("DETAIL_PW"));
    }

    #[test]
    fn fetch_outcome_redacts_last_error_summary() {
        use crate::feed::diagnostics::{
            FetchAttempt, FetchDiagnostic, FetchFailureKind, FetchFailurePhase,
        };

        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let feed_id = create_diagnostic_test_feed(&db);

        let attempt = FetchAttempt {
            id: None,
            feed_id: Some(feed_id),
            attempted_at: None,
            success: false,
            url: "https://user:OUTCOME_PW@example.invalid/feed".into(),
            final_url: None,
            http_status: Some(500),
            elapsed_ms: 15,
            diagnostic: Some(FetchDiagnostic {
                phase: FetchFailurePhase::HttpStatus,
                kind: FetchFailureKind::HttpStatusServerError,
                summary:
                    "fetch failed https://user:OUTCOME_PW@example.invalid/feed?token=OUTCOME_TOKEN"
                        .into(),
                detail: None,
                http_status: Some(500),
                url: "https://user:OUTCOME_PW@example.invalid/feed".into(),
                final_url: None,
                elapsed_ms: 15,
            }),
            items_seen: None,
            items_new: None,
        };

        db.record_feed_fetch_outcome(feed_id, &attempt, None)
            .unwrap();

        let feed = db.get_feed(feed_id).unwrap().unwrap();
        let last_error = feed.last_error.as_deref().unwrap_or_default();
        assert!(!last_error.contains("OUTCOME_PW"));
        assert!(!last_error.contains("OUTCOME_TOKEN"));
        assert!(last_error.contains("REDACTED"));
    }

    #[test]
    fn init_schema_seeds_demo_catalog_on_first_run() {
        let db = memory_db();
        db.init_schema().unwrap();

        assert_eq!(db.list_feeds(None).unwrap().len(), 83);
        assert_eq!(db.list_keywords(false).unwrap().len(), 11);
        assert_eq!(db.list_tags().unwrap().len(), 24);
        assert_eq!(db.list_templates().unwrap().len(), 2);
        assert_eq!(db.get_alert_count().unwrap(), 15);
        assert_eq!(db.get_health_logs(None, 50).unwrap().len(), 6);

        let feeds = db.list_feeds(None).unwrap();
        let krebs = feeds
            .iter()
            .find(|feed| feed.name == "Krebs On Security")
            .unwrap();
        assert_eq!(krebs.feed_type, FeedType::Rss);
        assert!(feeds
            .iter()
            .any(|feed| feed.url == "https://feeds.feedburner.com/TheHackersNews"));
        assert!(feeds
            .iter()
            .any(|feed| feed.url == "https://threatconnect.com/blog/feed/"));

        let distinct_feed_urls: std::collections::HashSet<&str> =
            feeds.iter().map(|feed| feed.url.as_str()).collect();
        assert_eq!(distinct_feed_urls.len(), feeds.len());

        let keyword_patterns: Vec<String> = db
            .list_keywords(false)
            .unwrap()
            .into_iter()
            .map(|keyword| keyword.pattern)
            .collect();
        assert!(keyword_patterns.contains(&"data breach".to_string()));
        assert!(keyword_patterns.contains(&"0day".to_string()));
        assert!(keyword_patterns.contains(&"leak".to_string()));

        let tag_names: Vec<String> = db
            .list_tags()
            .unwrap()
            .into_iter()
            .map(|tag| tag.name)
            .collect();
        assert!(tag_names.contains(&"Critical Infrastructure".to_string()));
        assert!(tag_names.contains(&"Financial".to_string()));
        assert!(tag_names.contains(&"Healthcare".to_string()));
        assert!(tag_names.contains(&"Native".to_string()));
        assert!(tag_names.contains(&"Global".to_string()));
    }

    #[test]
    fn init_schema_does_not_seed_catalog_when_database_already_has_feeds() {
        let db = memory_db();
        db.conn.execute_batch(include_str!("schema.sql")).unwrap();
        db.create_feed(&FeedCreate {
            name: "Existing feed".to_string(),
            url: "https://example.test/feed".to_string(),
            feed_type: FeedType::Rss,
            enabled: true,
            interval_secs: 300,
            ..FeedCreate::default()
        })
        .unwrap();

        db.init_schema().unwrap();

        let feeds = db.list_feeds(None).unwrap();
        assert!(feeds.iter().any(|feed| feed.name == "Existing feed"));
        assert!(feeds
            .iter()
            .any(|feed| feed.url == "https://feeds.feedburner.com/TheHackersNews"));
        assert_eq!(db.get_alert_count().unwrap(), 0);
    }

    #[test]
    fn feed_items_insert_idempotently_and_list_newest_first() {
        let db = memory_db();
        db.init_schema().unwrap();
        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Example".into(),
                url: "https://example.com/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();

        let older = NewFeedItem {
            feed_id,
            title: "Older item".into(),
            url: Some("https://example.com/1".into()),
            author: None,
            summary: Some("<p>Hello&nbsp;world</p>".into()),
            content: None,
            published_at: Some(Utc::now() - Duration::days(1)),
            content_hash: "hash-older".into(),
            metadata_json: None,
        };
        let newer = NewFeedItem {
            feed_id,
            title: "Newer item".into(),
            url: Some("https://example.com/2".into()),
            author: Some("Analyst".into()),
            summary: None,
            content: Some("New content".into()),
            published_at: Some(Utc::now()),
            content_hash: "hash-newer".into(),
            metadata_json: Some(r#"{"id":2}"#.into()),
        };

        let first_id = db.upsert_feed_item(&older).unwrap();
        let duplicate_id = db.upsert_feed_item(&older).unwrap();
        db.upsert_feed_item(&newer).unwrap();

        let items = db.list_feed_items(&FeedItemFilter::default()).unwrap();
        assert_eq!(first_id, duplicate_id);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].item.title, "Newer item");
        assert_eq!(items[0].feed_name, "Example");
        assert_eq!(items[1].item.title, "Older item");

        let filtered = db
            .list_feed_items(&FeedItemFilter {
                text: Some("older".into()),
                ..FeedItemFilter::default()
            })
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].item.content_hash, "hash-older");
    }

    #[test]
    fn feed_result_items_are_stored_without_keyword_matches() {
        let db = memory_db();
        db.init_schema().unwrap();
        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Example".into(),
                url: "https://example.com/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();
        let feed = db.get_feed(feed_id).unwrap().unwrap();
        let result = FeedResult {
            content_hash: "feed-hash".into(),
            raw_content: "<rss />".into(),
            items: vec![FetchedFeedItem {
                title: Some("Stored article".into()),
                description: Some("Cached even without an alert".into()),
                date: Some(Utc::now()),
                url: Some("https://example.com/article".into()),
                source: Some("Reporter".into()),
                raw_json: None,
            }],
        };

        let inserted = db.store_feed_result_items(&feed, &result).unwrap();
        assert_eq!(inserted, 1);

        let items = db.list_feed_items(&FeedItemFilter::default()).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].item.title, "Stored article");
        assert_eq!(
            items[0].item.summary.as_deref(),
            Some("Cached even without an alert")
        );
        assert_eq!(items[0].item.author.as_deref(), Some("Reporter"));
    }

    #[test]
    fn feed_item_content_can_be_cached_after_article_fetch() {
        let db = memory_db();
        db.init_schema().unwrap();
        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Example".into(),
                url: "https://example.com/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();
        let id = db
            .upsert_feed_item(&NewFeedItem {
                feed_id,
                title: "Article".into(),
                url: Some("https://example.com/article".into()),
                author: None,
                summary: Some("Short summary".into()),
                content: None,
                published_at: None,
                content_hash: "cache-content-hash".into(),
                metadata_json: None,
            })
            .unwrap();

        db.cache_feed_item_content(id, "Full extracted article body")
            .unwrap();

        let item = db.get_feed_item(id).unwrap().unwrap();
        assert_eq!(
            item.item.content.as_deref(),
            Some("Full extracted article body")
        );
    }
    #[test]
    fn feed_result_items_bulk_upsert_mixed_new_and_existing() {
        let db = memory_db();
        db.init_schema().unwrap();
        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Example".into(),
                url: "https://example.com/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();
        let feed = db.get_feed(feed_id).unwrap().unwrap();

        let result = FeedResult {
            content_hash: "feed-hash".into(),
            raw_content: "<rss />".into(),
            items: vec![
                FetchedFeedItem {
                    title: Some("Existing article".into()),
                    description: Some("Seen before".into()),
                    date: Some(Utc::now()),
                    url: Some("https://example.com/existing".into()),
                    source: None,
                    raw_json: None,
                },
                FetchedFeedItem {
                    title: Some("New article".into()),
                    description: Some("Fresh".into()),
                    date: Some(Utc::now()),
                    url: Some("https://example.com/new".into()),
                    source: None,
                    raw_json: None,
                },
            ],
        };

        let first = db.store_feed_result_items_with_ids(&feed, &result).unwrap();
        assert_eq!(first.len(), 2);
        assert!(first[0].inserted);
        assert!(first[1].inserted);

        // Mutate metadata that is NOT part of the content hash (author/source)
        // to prove existing rows are immutable on re-storage. Title/url/date are
        // hashed, so changing them would create a new item by design.
        let mut re_storage = result.clone();
        re_storage.items[0].source = Some("tampered source".into());

        let second = db
            .store_feed_result_items_with_ids(&feed, &re_storage)
            .unwrap();
        assert_eq!(second.len(), 2);
        assert!(!second[0].inserted);
        assert!(!second[1].inserted);
        assert_eq!(first[0].id, second[0].id);
        assert_eq!(first[1].id, second[1].id);

        let items = db.list_feed_items(&FeedItemFilter::default()).unwrap();
        assert_eq!(items.len(), 2);
        let existing = items
            .iter()
            .find(|i| i.item.id == first[0].id)
            .expect("existing item present");
        assert_eq!(existing.item.author.as_deref(), None);
    }

    #[test]
    fn indicators_are_upserted_linked_and_searchable() {
        let db = memory_db();
        db.init_schema().unwrap();
        let feed_id = db
            .create_feed(&FeedCreate {
                name: "IOC Feed".into(),
                url: "https://ioc.example.test/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();
        let keyword_id = db
            .create_keyword(&KeywordCreate {
                pattern: "ransomware".into(),
                is_regex: false,
                case_sensitive: false,
                criticality: Criticality::High,
                enabled: true,
            })
            .unwrap();
        let alert_id = db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                title: Some("IOC alert".into()),
                content_snippet: "Observed CVE-2025-12345".into(),
                criticality: Criticality::High,
                content_hash: "ioc-alert-hash".into(),
                metadata_json: None,
            })
            .unwrap();

        let extracted = sentinel_ioc::ExtractedIndicator {
            indicator_type: IndicatorType::Cve,
            value: "cve-2025-12345".into(),
            normalized_value: "CVE-2025-12345".into(),
            source_field: "body".into(),
            start_offset: 9,
            end_offset: 23,
            surrounding_text: "Observed CVE-2025-12345".into(),
            confidence_hint: Some(90),
        };

        let first_id = db.upsert_indicator(&extracted).unwrap();
        let second_id = db.upsert_indicator(&extracted).unwrap();
        assert_eq!(first_id, second_id);

        db.store_extracted_indicators(&[extracted], Some(alert_id), None, Some(feed_id))
            .unwrap();

        let alert_indicators = db.list_indicators_for_alert(alert_id).unwrap();
        assert_eq!(alert_indicators.len(), 1);
        assert_eq!(alert_indicators[0].normalized_value, "CVE-2025-12345");
        assert_eq!(alert_indicators[0].sighting_count, 3);

        let detail = db
            .get_indicator_detail(alert_indicators[0].id)
            .unwrap()
            .unwrap();
        assert_eq!(detail.occurrences.len(), 1);
        assert_eq!(detail.occurrences[0].alert_id, Some(alert_id));
        assert_eq!(detail.occurrences[0].feed_id, Some(feed_id));

        let search_results = db
            .search_indicators(&IndicatorSearch {
                text: Some("2025-12345".into()),
                indicator_type: Some(IndicatorType::Cve),
                limit: Some(10),
            })
            .unwrap();
        assert_eq!(search_results.len(), 1);
        assert_eq!(search_results[0].id, first_id);
    }
    #[test]
    fn extracted_indicators_are_stored_in_bulk() {
        let db = memory_db();
        db.init_schema().unwrap();
        let feed_id = db
            .create_feed(&FeedCreate {
                name: "IOC Feed".into(),
                url: "https://ioc.example.test/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();
        let alert_id = db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id: 1,
                title: Some("Bulk test".into()),
                content_snippet: "Bulk".into(),
                criticality: Criticality::High,
                content_hash: "bulk-hash".into(),
                metadata_json: None,
            })
            .unwrap();

        let indicators = vec![
            sentinel_ioc::ExtractedIndicator {
                indicator_type: IndicatorType::Domain,
                value: "Bad.Example.NET".into(),
                normalized_value: "bad.example.net".into(),
                source_field: "body".into(),
                start_offset: 0,
                end_offset: 15,
                surrounding_text: "bad.example.net".into(),
                confidence_hint: Some(80),
            },
            sentinel_ioc::ExtractedIndicator {
                indicator_type: IndicatorType::Sha256,
                value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                normalized_value:
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                source_field: "body".into(),
                start_offset: 16,
                end_offset: 80,
                surrounding_text: "hash".into(),
                confidence_hint: None,
            },
        ];

        let ids = db
            .store_extracted_indicators(&indicators, Some(alert_id), None, Some(feed_id))
            .unwrap();
        assert_eq!(ids.len(), 2);

        let linked = db.list_indicators_for_alert(alert_id).unwrap();
        assert_eq!(linked.len(), 2);

        let occurrences = db.list_indicator_occurrences(ids[0]).unwrap();
        assert_eq!(occurrences.len(), 1);

        // Re-storing the same indicators increments sighting_count.
        let _ = db
            .store_extracted_indicators(&indicators, Some(alert_id), None, Some(feed_id))
            .unwrap();
        let domain = linked
            .iter()
            .find(|i| i.normalized_value == "bad.example.net")
            .unwrap();
        let refreshed = db.get_indicator(domain.id).unwrap().unwrap();
        assert_eq!(refreshed.sighting_count, 2);
    }

    #[test]
    fn enrichment_providers_jobs_and_results_are_persisted() {
        let db = memory_db();
        db.init_schema().unwrap();
        let indicator = sentinel_ioc::ExtractedIndicator {
            indicator_type: IndicatorType::Cve,
            value: "CVE-2025-12345".into(),
            normalized_value: "CVE-2025-12345".into(),
            source_field: "body".into(),
            start_offset: 0,
            end_offset: 14,
            surrounding_text: "CVE-2025-12345".into(),
            confidence_hint: Some(90),
        };
        let indicator_id = db.upsert_indicator(&indicator).unwrap();
        let provider_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "cisa-kev".into(),
                provider_type: "cisa_kev".into(),
                enabled: true,
                config_json: None,
                secret_ref: None,
                rate_limit_per_minute: Some(60),
                supports_types: vec![IndicatorType::Cve],
            })
            .unwrap();

        let providers = db.list_enabled_enrichment_providers().unwrap();
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].name, "cisa-kev");
        assert_eq!(providers[0].supports_types, vec![IndicatorType::Cve]);

        let first_job = db
            .queue_enrichment_job(indicator_id, provider_id, 50)
            .unwrap();
        let duplicate_job = db
            .queue_enrichment_job(indicator_id, provider_id, 50)
            .unwrap();
        assert_eq!(first_job, duplicate_job);

        let claimed = db.claim_next_enrichment_jobs(5).unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].id, first_job);
        assert_eq!(claimed[0].status, "running");

        db.store_enrichment_result(
            indicator_id,
            provider_id,
            &sentinel_enrichment::EnrichmentResult {
                provider_name: "cisa-kev".into(),
                indicator_type: IndicatorType::Cve,
                normalized_value: "CVE-2025-12345".into(),
                reputation: sentinel_enrichment::Reputation::Malicious,
                score: Some(95),
                verdict: Some("Known Exploited".into()),
                summary: Some("CISA KEV match".into()),
                raw_json: serde_json::json!({"known": true}),
                expires_at: None,
            },
        )
        .unwrap();
        db.mark_enrichment_job_succeeded(first_job).unwrap();

        let results = db.get_latest_enrichment_results(indicator_id).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].provider_id, provider_id);
        assert_eq!(results[0].reputation.as_deref(), Some("Malicious"));
        assert_eq!(results[0].score, Some(95));
        assert_eq!(results[0].verdict.as_deref(), Some("Known Exploited"));
        let indicator = db.get_indicator(indicator_id).unwrap().unwrap();
        assert_eq!(indicator.risk_score, Some(95));
    }

    #[test]
    fn latest_enrichment_results_are_batched_by_indicator() {
        let db = memory_db();
        db.init_schema().unwrap();
        let provider_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "cisa-kev".into(),
                provider_type: "cisa_kev".into(),
                enabled: true,
                config_json: None,
                secret_ref: None,
                rate_limit_per_minute: Some(60),
                supports_types: vec![IndicatorType::Cve],
            })
            .unwrap();
        let indicator_ids: Vec<i64> = ["CVE-2025-11111", "CVE-2025-22222", "CVE-2025-33333"]
            .iter()
            .map(|value| {
                db.upsert_indicator(&sentinel_ioc::ExtractedIndicator {
                    indicator_type: IndicatorType::Cve,
                    value: (*value).into(),
                    normalized_value: (*value).into(),
                    source_field: "body".into(),
                    start_offset: 0,
                    end_offset: value.len(),
                    surrounding_text: (*value).into(),
                    confidence_hint: Some(90),
                })
                .unwrap()
            })
            .collect();

        for (index, score) in [(0, 80), (1, 95)] {
            db.store_enrichment_result(
                indicator_ids[index],
                provider_id,
                &sentinel_enrichment::EnrichmentResult {
                    provider_name: "cisa-kev".into(),
                    indicator_type: IndicatorType::Cve,
                    normalized_value: "x".into(),
                    reputation: sentinel_enrichment::Reputation::Malicious,
                    score: Some(score),
                    verdict: None,
                    summary: None,
                    raw_json: serde_json::json!({}),
                    expires_at: None,
                },
            )
            .unwrap();
        }

        assert!(db
            .get_latest_enrichment_results_for_indicators(&[])
            .unwrap()
            .is_empty());
        let batched = db
            .get_latest_enrichment_results_for_indicators(&indicator_ids)
            .unwrap();
        assert_eq!(batched.len(), 2);
        assert_eq!(batched[&indicator_ids[0]][0].score, Some(80));
        assert_eq!(batched[&indicator_ids[1]][0].score, Some(95));
        assert_eq!(batched[&indicator_ids[1]][0].indicator_id, indicator_ids[1]);
        assert!(!batched.contains_key(&indicator_ids[2]));
    }

    #[test]
    fn enrichment_result_updates_indicator_risk_without_lowering_existing_score() {
        let db = memory_db();
        db.init_schema().unwrap();
        let indicator = sentinel_ioc::ExtractedIndicator {
            indicator_type: IndicatorType::Domain,
            value: "bad.example.net".into(),
            normalized_value: "bad.example.net".into(),
            source_field: "body".into(),
            start_offset: 0,
            end_offset: 15,
            surrounding_text: "bad.example.net".into(),
            confidence_hint: Some(70),
        };
        let indicator_id = db.upsert_indicator(&indicator).unwrap();
        let provider_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "mock-risk".into(),
                provider_type: "mock".into(),
                enabled: true,
                supports_types: vec![IndicatorType::Domain],
                ..EnrichmentProviderCreate::default()
            })
            .unwrap();

        db.store_enrichment_result(
            indicator_id,
            provider_id,
            &sentinel_enrichment::EnrichmentResult {
                provider_name: "mock-risk".into(),
                indicator_type: IndicatorType::Domain,
                normalized_value: "bad.example.net".into(),
                reputation: sentinel_enrichment::Reputation::Suspicious,
                score: None,
                verdict: None,
                summary: None,
                raw_json: serde_json::json!({}),
                expires_at: None,
            },
        )
        .unwrap();
        assert_eq!(
            db.get_indicator(indicator_id).unwrap().unwrap().risk_score,
            Some(60)
        );

        db.store_enrichment_result(
            indicator_id,
            provider_id,
            &sentinel_enrichment::EnrichmentResult {
                provider_name: "mock-risk".into(),
                indicator_type: IndicatorType::Domain,
                normalized_value: "bad.example.net".into(),
                reputation: sentinel_enrichment::Reputation::Benign,
                score: None,
                verdict: None,
                summary: None,
                raw_json: serde_json::json!({}),
                expires_at: None,
            },
        )
        .unwrap();
        assert_eq!(
            db.get_indicator(indicator_id).unwrap().unwrap().risk_score,
            Some(60)
        );
    }

    #[test]
    fn enrichment_job_failure_increments_attempts_and_schedules_retry() {
        let db = memory_db();
        db.init_schema().unwrap();
        let indicator = sentinel_ioc::ExtractedIndicator {
            indicator_type: IndicatorType::Domain,
            value: "bad.example.net".into(),
            normalized_value: "bad.example.net".into(),
            source_field: "body".into(),
            start_offset: 0,
            end_offset: 15,
            surrounding_text: "bad.example.net".into(),
            confidence_hint: Some(65),
        };
        let indicator_id = db.upsert_indicator(&indicator).unwrap();
        let provider_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "urlhaus".into(),
                provider_type: "urlhaus".into(),
                enabled: true,
                config_json: None,
                secret_ref: Some("threatdeck/urlhaus/api_key".into()),
                rate_limit_per_minute: Some(30),
                supports_types: vec![IndicatorType::Domain],
            })
            .unwrap();
        let job_id = db
            .queue_enrichment_job(indicator_id, provider_id, 100)
            .unwrap();
        let claimed = db.claim_next_enrichment_jobs(1).unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].attempt_count, 1);

        db.mark_enrichment_job_failed(job_id, "temporary failure", true)
            .unwrap();
        let retry_claim = db.claim_next_enrichment_jobs(1).unwrap();
        assert!(retry_claim.is_empty());

        let job = db.get_enrichment_job(job_id).unwrap().unwrap();
        assert_eq!(job.status, "retrying");
        // The claim already counted the attempt; the failure transition must
        // not double-count it.
        assert_eq!(job.attempt_count, 1);
        assert_eq!(job.error_message.as_deref(), Some("temporary failure"));
    }

    #[test]
    fn enrichment_job_rate_limit_reschedules_without_incrementing_attempts() {
        let db = memory_db();
        db.init_schema().unwrap();
        let indicator = sentinel_ioc::ExtractedIndicator {
            indicator_type: IndicatorType::Domain,
            value: "bad.example.net".into(),
            normalized_value: "bad.example.net".into(),
            source_field: "body".into(),
            start_offset: 0,
            end_offset: 15,
            surrounding_text: "bad.example.net".into(),
            confidence_hint: Some(65),
        };
        let indicator_id = db.upsert_indicator(&indicator).unwrap();
        let provider_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "urlhaus".into(),
                provider_type: "urlhaus".into(),
                enabled: true,
                supports_types: vec![IndicatorType::Domain],
                ..EnrichmentProviderCreate::default()
            })
            .unwrap();
        let job_id = db
            .queue_enrichment_job(indicator_id, provider_id, 100)
            .unwrap();

        db.mark_enrichment_job_rate_limited(job_id, "rate limit reached")
            .unwrap();

        let job = db.get_enrichment_job(job_id).unwrap().unwrap();
        assert_eq!(job.status, "rate_limited");
        assert_eq!(job.attempt_count, 0);
        assert_eq!(job.error_message.as_deref(), Some("rate limit reached"));
        assert!(db.claim_next_enrichment_jobs(1).unwrap().is_empty());
    }

    #[test]
    fn enrichment_queueing_uses_enabled_supported_providers_and_fresh_results() {
        let db = memory_db();
        db.init_schema().unwrap();
        let cve = sentinel_ioc::ExtractedIndicator {
            indicator_type: IndicatorType::Cve,
            value: "CVE-2025-12345".into(),
            normalized_value: "CVE-2025-12345".into(),
            source_field: "body".into(),
            start_offset: 0,
            end_offset: 14,
            surrounding_text: "CVE-2025-12345".into(),
            confidence_hint: Some(90),
        };
        let domain = sentinel_ioc::ExtractedIndicator {
            indicator_type: IndicatorType::Domain,
            value: "bad.example.net".into(),
            normalized_value: "bad.example.net".into(),
            source_field: "body".into(),
            start_offset: 15,
            end_offset: 30,
            surrounding_text: "bad.example.net".into(),
            confidence_hint: Some(65),
        };
        let ids = db
            .store_extracted_indicators(&[cve, domain], None, None, None)
            .unwrap();
        let cisa_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "cisa-kev".into(),
                provider_type: "cisa_kev".into(),
                enabled: true,
                supports_types: vec![IndicatorType::Cve],
                ..EnrichmentProviderCreate::default()
            })
            .unwrap();
        db.create_enrichment_provider(&EnrichmentProviderCreate {
            name: "disabled-urlhaus".into(),
            provider_type: "urlhaus".into(),
            enabled: false,
            supports_types: vec![IndicatorType::Domain],
            ..EnrichmentProviderCreate::default()
        })
        .unwrap();
        db.create_enrichment_provider(&EnrichmentProviderCreate {
            name: "enabled-urlhaus".into(),
            provider_type: "urlhaus".into(),
            enabled: true,
            supports_types: vec![IndicatorType::Domain],
            ..EnrichmentProviderCreate::default()
        })
        .unwrap();

        let queued = db.queue_enrichment_jobs_for_indicators(&ids).unwrap();
        assert_eq!(queued.len(), 2);

        let duplicate = db.queue_enrichment_jobs_for_indicators(&ids).unwrap();
        assert_eq!(duplicate.len(), 2);
        assert_eq!(queued, duplicate);

        db.store_enrichment_result(
            ids[0],
            cisa_id,
            &sentinel_enrichment::EnrichmentResult {
                provider_name: "cisa-kev".into(),
                indicator_type: IndicatorType::Cve,
                normalized_value: "CVE-2025-12345".into(),
                reputation: sentinel_enrichment::Reputation::Malicious,
                score: Some(95),
                verdict: Some("Known Exploited".into()),
                summary: Some("Fresh KEV result".into()),
                raw_json: serde_json::json!({"fresh": true}),
                expires_at: Some(Utc::now() + Duration::hours(24)),
            },
        )
        .unwrap();

        db.mark_enrichment_job_succeeded(queued[0]).unwrap();
        let after_fresh_result = db.queue_enrichment_jobs_for_indicators(&[ids[0]]).unwrap();
        assert!(after_fresh_result.is_empty());
    }

    #[test]
    fn enrichment_freshness_filter_suppresses_jobs_with_null_and_future_expiry() {
        let db = memory_db();
        db.init_schema().unwrap();

        let indicator = sentinel_ioc::ExtractedIndicator {
            indicator_type: IndicatorType::Domain,
            value: "fresh.example.net".into(),
            normalized_value: "fresh.example.net".into(),
            source_field: "body".into(),
            start_offset: 0,
            end_offset: 17,
            surrounding_text: "fresh.example.net".into(),
            confidence_hint: Some(80),
        };
        let indicator_id = db.upsert_indicator(&indicator).unwrap();
        let provider_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "fresh-test".into(),
                provider_type: "fresh_test".into(),
                enabled: true,
                supports_types: vec![IndicatorType::Domain],
                ..EnrichmentProviderCreate::default()
            })
            .unwrap();

        // No fresh result yet -> job is queued.
        let queued = db
            .queue_enrichment_jobs_for_indicators(&[indicator_id])
            .unwrap();
        assert_eq!(queued.len(), 1);

        // Succeeded result with NULL expires_at is fresh and suppresses re-queueing.
        db.store_enrichment_result(
            indicator_id,
            provider_id,
            &sentinel_enrichment::EnrichmentResult {
                provider_name: "fresh-test".into(),
                indicator_type: IndicatorType::Domain,
                normalized_value: "fresh.example.net".into(),
                reputation: sentinel_enrichment::Reputation::Benign,
                score: None,
                verdict: None,
                summary: None,
                raw_json: serde_json::json!({"fresh": true}),
                expires_at: None,
            },
        )
        .unwrap();
        let after_null = db
            .queue_enrichment_jobs_for_indicators(&[indicator_id])
            .unwrap();
        assert!(after_null.is_empty());

        // Replace with a future expiry: still fresh, still suppressed.
        db.store_enrichment_result(
            indicator_id,
            provider_id,
            &sentinel_enrichment::EnrichmentResult {
                provider_name: "fresh-test".into(),
                indicator_type: IndicatorType::Domain,
                normalized_value: "fresh.example.net".into(),
                reputation: sentinel_enrichment::Reputation::Benign,
                score: None,
                verdict: None,
                summary: None,
                raw_json: serde_json::json!({"fresh": true}),
                expires_at: Some(Utc::now() + Duration::hours(24)),
            },
        )
        .unwrap();
        let after_future = db
            .queue_enrichment_jobs_for_indicators(&[indicator_id])
            .unwrap();
        assert!(after_future.is_empty());
    }

    #[test]
    fn enrichment_jobs_can_be_listed_for_troubleshooting() {
        let db = memory_db();
        db.init_schema().unwrap();
        let indicator = sentinel_ioc::ExtractedIndicator {
            indicator_type: IndicatorType::Cve,
            value: "CVE-2025-12345".into(),
            normalized_value: "CVE-2025-12345".into(),
            source_field: "body".into(),
            start_offset: 0,
            end_offset: 14,
            surrounding_text: "CVE-2025-12345".into(),
            confidence_hint: Some(90),
        };
        let indicator_id = db.upsert_indicator(&indicator).unwrap();
        let provider = db
            .list_enabled_enrichment_providers()
            .unwrap()
            .into_iter()
            .find(|provider| provider.name == "cisa-kev")
            .unwrap();
        let job_id = db
            .queue_enrichment_job(indicator_id, provider.id, 25)
            .unwrap();

        let jobs = db.list_enrichment_jobs(10).unwrap();

        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].id, job_id);
        assert_eq!(jobs[0].provider_name, "cisa-kev");
        assert_eq!(jobs[0].indicator_value, "CVE-2025-12345");
        assert_eq!(jobs[0].indicator_type, IndicatorType::Cve);
        assert_eq!(jobs[0].status, "pending");
        assert_eq!(jobs[0].priority, 25);
    }

    #[test]
    fn enrichment_providers_can_be_listed_and_toggled_by_name() {
        let db = memory_db();
        db.init_schema().unwrap();

        db.set_enrichment_provider_enabled("cisa-kev", false)
            .unwrap();
        assert!(db.list_enabled_enrichment_providers().unwrap().is_empty());

        let providers = db.list_enrichment_providers().unwrap();
        let cisa = providers
            .iter()
            .find(|provider| provider.name == "cisa-kev")
            .expect("provider still listed");
        assert!(!cisa.enabled);

        db.set_enrichment_provider_enabled("cisa-kev", true)
            .unwrap();
        assert_eq!(db.list_enabled_enrichment_providers().unwrap().len(), 1);
    }

    #[test]
    fn init_schema_does_not_reseed_after_seed_marker_exists() {
        let db = memory_db();
        db.init_schema().unwrap();
        db.conn.execute("DELETE FROM alerts", []).unwrap();
        db.conn.execute("DELETE FROM feeds", []).unwrap();
        db.conn.execute("DELETE FROM keywords", []).unwrap();

        db.init_schema().unwrap();

        assert_eq!(db.list_feeds(None).unwrap().len(), 0);
        assert_eq!(db.list_keywords(false).unwrap().len(), 0);
        assert_eq!(db.get_alert_count().unwrap(), 0);
    }

    #[test]
    fn init_schema_seeds_builtin_enrichment_providers() {
        let db = memory_db();
        db.init_schema().unwrap();

        let providers = db.list_enrichment_providers().unwrap();
        let cisa = providers
            .iter()
            .find(|provider| provider.name == "cisa-kev")
            .expect("CISA KEV provider seeded");
        assert_eq!(cisa.provider_type, "cisa_kev");
        assert_eq!(cisa.supports_types, vec![IndicatorType::Cve]);
        assert!(cisa.enabled);

        let urlhaus = providers
            .iter()
            .find(|provider| provider.name == "urlhaus")
            .expect("URLHaus provider seeded");
        assert_eq!(urlhaus.provider_type, "urlhaus");
        assert_eq!(
            urlhaus.supports_types,
            vec![
                IndicatorType::Url,
                IndicatorType::Domain,
                IndicatorType::Ipv4,
                IndicatorType::Md5,
                IndicatorType::Sha256,
            ]
        );
        assert!(!urlhaus.enabled);
        assert_eq!(urlhaus.secret_ref.as_deref(), Some("env:URLHAUS_AUTH_KEY"));
    }

    #[test]
    fn triage_note_is_persisted_and_retrievable() {
        let db = memory_db();
        db.init_schema().unwrap();

        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Test Feed".into(),
                url: "https://example.com/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();

        let keyword_id = db
            .create_keyword(&KeywordCreate {
                pattern: "breach".into(),
                criticality: Criticality::High,
                enabled: true,
                ..KeywordCreate::default()
            })
            .unwrap();

        let alert_id = db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                title: Some("Triage note test".into()),
                content_snippet: "Test content".into(),
                criticality: Criticality::High,
                content_hash: "triage-note-hash".into(),
                metadata_json: None,
            })
            .unwrap();

        // Verify defaults
        let alert = db.get_alert(alert_id).unwrap().unwrap();
        assert_eq!(alert.status, AlertStatus::New);
        assert_eq!(alert.disposition, AlertDisposition::Unknown);
        assert!(alert.triage_notes.is_none());

        // Add a note
        db.add_alert_note(alert_id, "First investigation note")
            .unwrap();

        // Verify via get_alert
        let alert = db.get_alert(alert_id).unwrap().unwrap();
        assert_eq!(
            alert.triage_notes.as_deref(),
            Some("First investigation note")
        );

        // Add second note
        db.add_alert_note(alert_id, "Second follow-up note")
            .unwrap();

        let alert = db.get_alert(alert_id).unwrap().unwrap();
        assert!(alert
            .triage_notes
            .as_deref()
            .unwrap()
            .contains("First investigation note"));
        assert!(alert
            .triage_notes
            .as_deref()
            .unwrap()
            .contains("Second follow-up note"));

        // Verify via list_alerts
        let alerts = db.list_alerts(&AlertFilter::default()).unwrap();
        let found = alerts.iter().find(|a| a.alert.id == alert_id).unwrap();
        assert_eq!(
            found.alert.triage_notes.as_deref(),
            Some(alert.triage_notes.as_deref().unwrap())
        );

        // Verify history
        let events = db.list_alert_triage_events(alert_id).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_type, "note_added");
        assert_eq!(events[0].note.as_deref(), Some("First investigation note"));
        assert_eq!(events[1].event_type, "note_added");
        assert_eq!(events[1].note.as_deref(), Some("Second follow-up note"));
    }

    #[test]
    fn triage_status_transitions_persist_and_log_events() {
        let db = memory_db();
        db.init_schema().unwrap();

        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Test Feed".into(),
                url: "https://example.com/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();

        let keyword_id = db
            .create_keyword(&KeywordCreate {
                pattern: "breach".into(),
                criticality: Criticality::High,
                enabled: true,
                ..KeywordCreate::default()
            })
            .unwrap();

        let alert_id = db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                title: Some("Status transition test".into()),
                content_snippet: "Test content".into(),
                criticality: Criticality::High,
                content_hash: "status-transition-hash".into(),
                metadata_json: None,
            })
            .unwrap();

        // Acknowledge
        db.update_alert_status(alert_id, AlertStatus::Acknowledged, None)
            .unwrap();
        let alert = db.get_alert(alert_id).unwrap().unwrap();
        assert_eq!(alert.status, AlertStatus::Acknowledged);
        assert!(alert.acknowledged_at.is_some());

        // Investigate
        db.update_alert_status(alert_id, AlertStatus::Investigating, None)
            .unwrap();
        let alert = db.get_alert(alert_id).unwrap().unwrap();
        assert_eq!(alert.status, AlertStatus::Investigating);
        assert!(alert.investigating_at.is_some());

        // Close
        db.update_alert_disposition(alert_id, AlertDisposition::FalsePositive, None)
            .unwrap();
        db.close_alert(
            alert_id,
            AlertDisposition::FalsePositive,
            Some("Verified benign"),
        )
        .unwrap();
        let alert = db.get_alert(alert_id).unwrap().unwrap();
        assert_eq!(alert.status, AlertStatus::Closed);
        assert_eq!(alert.disposition, AlertDisposition::FalsePositive);
        assert!(alert.closed_at.is_some());
        assert_eq!(alert.closed_reason.as_deref(), Some("Verified benign"));

        // Use an earlier timestamp so a same-second overwrite cannot pass.
        let original = "2020-01-01 12:34:56";
        db.conn
            .execute(
                "UPDATE alerts SET acknowledged_at = ?1 WHERE id = ?2",
                params![original, alert_id],
            )
            .unwrap();
        db.reopen_alert(alert_id, Some("Re-opening for review"))
            .unwrap();
        let alert = db.get_alert(alert_id).unwrap().unwrap();
        assert_eq!(alert.status, AlertStatus::Acknowledged);
        assert_eq!(alert.acknowledged_at, parse_ts(original));
        assert!(alert.closed_at.is_none());

        // Verify events
        let events = db.list_alert_triage_events(alert_id).unwrap();
        let event_types: Vec<_> = events.iter().map(|e| e.event_type.as_str()).collect();
        assert!(event_types.contains(&"status_changed"));
        assert!(event_types.contains(&"disposition_changed"));
        assert!(event_types.contains(&"closed"));
        assert!(event_types.contains(&"reopened"));
    }

    #[test]
    fn list_alerts_filters_use_bound_parameters() {
        let db = memory_db();
        db.init_schema().unwrap();
        db.conn.execute("DELETE FROM alerts", []).unwrap();
        db.conn.execute("DELETE FROM alert_tags", []).unwrap();

        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Filter Feed".into(),
                url: "https://filter.test/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();
        let other_feed_id = db
            .create_feed(&FeedCreate {
                name: "Other Feed".into(),
                url: "https://other.test/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();

        let keyword_id = db
            .create_keyword(&KeywordCreate {
                pattern: "breach".into(),
                criticality: Criticality::High,
                enabled: true,
                ..KeywordCreate::default()
            })
            .unwrap();
        let other_keyword_id = db
            .create_keyword(&KeywordCreate {
                pattern: "phishing".into(),
                criticality: Criticality::Medium,
                enabled: true,
                ..KeywordCreate::default()
            })
            .unwrap();

        let tag_id = db
            .create_tag(&TagCreate {
                name: "critical".into(),
                color: "#ff0000".into(),
                description: None,
            })
            .unwrap();

        let high_id = db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                title: Some("High breach alert".into()),
                content_snippet: "Sensitive data breach content".into(),
                criticality: Criticality::High,
                content_hash: "high-hash".into(),
                metadata_json: None,
            })
            .unwrap();
        db.assign_tag_to_alert(high_id, tag_id).unwrap();
        db.assign_alert_owner(high_id, Some("alice"), Some("assigned to alice"))
            .unwrap();
        db.update_alert_status(high_id, AlertStatus::Acknowledged, None)
            .unwrap();
        db.update_alert_disposition(high_id, AlertDisposition::ConfirmedThreat, None)
            .unwrap();

        let medium_id = db
            .create_alert(&AlertCreate {
                feed_id: other_feed_id,
                keyword_id: other_keyword_id,
                title: Some("Medium phishing alert".into()),
                content_snippet: "Phishing email content".into(),
                criticality: Criticality::Medium,
                content_hash: "medium-hash".into(),
                metadata_json: None,
            })
            .unwrap();
        db.update_alert_status(medium_id, AlertStatus::Closed, Some("Verified benign"))
            .unwrap();
        db.update_alert_disposition(medium_id, AlertDisposition::Benign, None)
            .unwrap();

        // Default returns both, most-recent first.
        let all = db.list_alerts(&AlertFilter::default()).unwrap();
        assert_eq!(all.len(), 2);

        // criticality
        let high = db
            .list_alerts(&AlertFilter {
                criticality: Some(Criticality::High),
                ..AlertFilter::default()
            })
            .unwrap();
        assert_eq!(high.len(), 1);
        assert_eq!(high[0].alert.id, high_id);

        // feed_id
        let by_feed = db
            .list_alerts(&AlertFilter {
                feed_id: Some(other_feed_id),
                ..AlertFilter::default()
            })
            .unwrap();
        assert_eq!(by_feed.len(), 1);
        assert_eq!(by_feed[0].alert.id, medium_id);

        // keyword_id
        let by_keyword = db
            .list_alerts(&AlertFilter {
                keyword_id: Some(keyword_id),
                ..AlertFilter::default()
            })
            .unwrap();
        assert_eq!(by_keyword.len(), 1);
        assert_eq!(by_keyword[0].alert.id, high_id);

        // tag_id
        let by_tag = db
            .list_alerts(&AlertFilter {
                tag_id: Some(tag_id),
                ..AlertFilter::default()
            })
            .unwrap();
        assert_eq!(by_tag.len(), 1);
        assert_eq!(by_tag[0].alert.id, high_id);

        // status
        let by_status = db
            .list_alerts(&AlertFilter {
                status: Some(AlertStatus::Closed),
                ..AlertFilter::default()
            })
            .unwrap();
        assert_eq!(by_status.len(), 1);
        assert_eq!(by_status[0].alert.id, medium_id);

        // disposition
        let by_disp = db
            .list_alerts(&AlertFilter {
                disposition: Some(AlertDisposition::ConfirmedThreat),
                ..AlertFilter::default()
            })
            .unwrap();
        assert_eq!(by_disp.len(), 1);
        assert_eq!(by_disp[0].alert.id, high_id);

        // owner
        let by_owner = db
            .list_alerts(&AlertFilter {
                owner: Some("alice".into()),
                ..AlertFilter::default()
            })
            .unwrap();
        assert_eq!(by_owner.len(), 1);
        assert_eq!(by_owner[0].alert.id, high_id);

        // text search across multiple columns
        let by_text = db
            .list_alerts(&AlertFilter {
                text: Some("phishing".into()),
                ..AlertFilter::default()
            })
            .unwrap();
        assert_eq!(by_text.len(), 1);
        assert_eq!(by_text[0].alert.id, medium_id);

        // combined filter: text + status + limit
        let combined = db
            .list_alerts(&AlertFilter {
                text: Some("phishing".into()),
                status: Some(AlertStatus::Closed),
                limit: Some(5),
                ..AlertFilter::default()
            })
            .unwrap();
        assert_eq!(combined.len(), 1);
        assert_eq!(combined[0].alert.id, medium_id);

        // open_only / closed_only
        let open_only = db
            .list_alerts(&AlertFilter {
                open_only: true,
                ..AlertFilter::default()
            })
            .unwrap();
        assert_eq!(open_only.len(), 1);
        assert_eq!(open_only[0].alert.id, high_id);

        let closed_only = db
            .list_alerts(&AlertFilter {
                closed_only: true,
                ..AlertFilter::default()
            })
            .unwrap();
        assert_eq!(closed_only.len(), 1);
        assert_eq!(closed_only[0].alert.id, medium_id);

        // limit is respected (combined with text to exercise parameter numbering)
        let limited = db
            .list_alerts(&AlertFilter {
                text: Some("alert".into()),
                limit: Some(1),
                ..AlertFilter::default()
            })
            .unwrap();
        assert_eq!(limited.len(), 1);
    }

    #[test]
    fn list_alerts_orders_mixed_timestamp_formats_chronologically() {
        let db = memory_db();
        db.init_schema().unwrap();
        db.conn.execute("DELETE FROM alerts", []).unwrap();

        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Ordering".into(),
                url: "https://ordering.example.test/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();
        let keyword_id = db
            .create_keyword(&KeywordCreate {
                pattern: "ordering".into(),
                criticality: Criticality::Low,
                enabled: true,
                ..KeywordCreate::default()
            })
            .unwrap();

        // The space-separated legacy row is later in the same UTC day than the
        // RFC3339 row. Lexicographic ordering compared 'T' (from the RFC3339
        // row) against ' ' and wrongly returned the earlier alert first.
        for (hash, detected_at) in [
            ("rfc3339-earlier", "2024-06-01T10:00:00Z"),
            ("space-later", "2024-06-01 12:00:00"),
        ] {
            db.conn
                .execute(
                    "INSERT INTO alerts
                     (feed_id, keyword_id, title, content_snippet, criticality, content_hash, detected_at)
                     VALUES (?1, ?2, NULL, 'snippet', 'Low', ?3, ?4)",
                    params![feed_id, keyword_id, hash, detected_at],
                )
                .unwrap();
        }

        let alerts = db.list_alerts(&AlertFilter::default()).unwrap();
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].alert.content_hash, "space-later");
        assert_eq!(alerts[1].alert.content_hash, "rfc3339-earlier");
    }

    fn seed_indicator_and_provider(db: &Db) -> (i64, i64) {
        let indicator_id = db
            .upsert_indicator(&ExtractedIndicator {
                indicator_type: IndicatorType::Cve,
                value: "CVE-2025-12345".into(),
                normalized_value: "CVE-2025-12345".into(),
                source_field: "body".into(),
                start_offset: 0,
                end_offset: 14,
                surrounding_text: "CVE-2025-12345".into(),
                confidence_hint: Some(90),
            })
            .unwrap();
        let provider_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "lease-test-provider".into(),
                provider_type: "lease_test".into(),
                enabled: true,
                supports_types: vec![IndicatorType::Cve],
                ..EnrichmentProviderCreate::default()
            })
            .unwrap();
        (indicator_id, provider_id)
    }

    #[test]
    fn alert_dedup_mixed_timestamp_formats_compare_by_instant() {
        let db = memory_db();
        db.init_schema().unwrap();
        // Remove first-run demo alerts so the assertion is over a known set.
        db.conn.execute("DELETE FROM alerts", []).unwrap();
        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Dedup".into(),
                url: "https://dedup.example.test/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();
        let keyword_id = db
            .create_keyword(&KeywordCreate {
                pattern: "dedup".into(),
                criticality: Criticality::Low,
                enabled: true,
                ..KeywordCreate::default()
            })
            .unwrap();

        db.create_alert(&AlertCreate {
            feed_id,
            keyword_id,
            title: None,
            content_snippet: "snippet".into(),
            criticality: Criticality::Low,
            content_hash: "dedup-hash".into(),
            metadata_json: None,
        })
        .unwrap();

        assert!(db
            .alert_exists_by_hash_window("dedup-hash", Duration::hours(1))
            .unwrap());
        assert_eq!(db.get_alert_count().unwrap(), 1);

        // Old alerts written in mixed formats (RFC3339 'T' and SQLite's
        // space-separated CURRENT_TIMESTAMP) must both count as older than the
        // cutoff once comparisons are normalized to instants.
        db.conn
            .execute(
                "INSERT INTO alerts (feed_id, keyword_id, title, content_snippet, criticality, content_hash, detected_at)
                 VALUES (?1, ?2, NULL, 'old rfc3339', 'Low', 'old-rfc3339', '2020-01-01T00:00:00Z')",
                params![feed_id, keyword_id],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO alerts (feed_id, keyword_id, title, content_snippet, criticality, content_hash, detected_at)
                 VALUES (?1, ?2, NULL, 'old space', 'Low', 'old-space', '2019-01-01 00:00:00')",
                params![feed_id, keyword_id],
            )
            .unwrap();

        let cutoff = Utc::now() - Duration::hours(1);
        assert_eq!(db.count_old_alerts(cutoff).unwrap(), 2);
        assert_eq!(db.delete_old_alerts(cutoff).unwrap(), 2);
        assert_eq!(db.count_old_alerts(cutoff).unwrap(), 0);
        assert_eq!(db.get_alert_count().unwrap(), 1);
    }

    #[test]
    fn prune_old_ingestion_data_removes_only_rows_older_than_cutoff() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();

        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Prune Feed".into(),
                url: "https://prune.example.test/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();
        let provider_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "prune-provider".into(),
                provider_type: "mock".into(),
                enabled: true,
                supports_types: vec![IndicatorType::Cve],
                ..EnrichmentProviderCreate::default()
            })
            .unwrap();
        let indicator_id = db
            .upsert_indicator(&sentinel_ioc::ExtractedIndicator {
                indicator_type: IndicatorType::Cve,
                value: "CVE-2099-00001".into(),
                normalized_value: "CVE-2099-00001".into(),
                source_field: "body".into(),
                start_offset: 0,
                end_offset: 13,
                surrounding_text: "CVE-2099-00001".into(),
                confidence_hint: Some(90),
            })
            .unwrap();

        let cutoff = Utc::now() - Duration::days(30);
        let old_ts = (cutoff - Duration::days(1)).to_rfc3339();
        let old_expire_ts = (cutoff - Duration::days(2)).to_rfc3339();
        let recent_ts = (cutoff + Duration::days(1)).to_rfc3339();
        let recent_request_ts = Utc::now().to_rfc3339();

        let exec =
            |sql: &str, params: &[&dyn rusqlite::ToSql]| db.conn.execute(sql, params).unwrap();

        // feed_items: one old, one recent.
        exec(
            "INSERT INTO feed_items (feed_id, title, content_hash, fetched_at)
             VALUES (?1, 'old item', 'prune-old', ?2)",
            params![feed_id, old_ts],
        );
        exec(
            "INSERT INTO feed_items (feed_id, title, content_hash, fetched_at)
             VALUES (?1, 'recent item', 'prune-recent', ?2)",
            params![feed_id, recent_ts],
        );

        // feed_fetch_attempts: one old, one recent.
        exec(
            "INSERT INTO feed_fetch_attempts (feed_id, success, url, elapsed_ms, attempted_at)
             VALUES (?1, 1, 'https://prune-old.example', 1, ?2)",
            params![feed_id, old_ts],
        );
        exec(
            "INSERT INTO feed_fetch_attempts (feed_id, success, url, elapsed_ms, attempted_at)
             VALUES (?1, 1, 'https://prune-recent.example', 1, ?2)",
            params![feed_id, recent_ts],
        );

        // enrichment_results: old by fetched_at, old by expires_at, recent.
        exec(
            "INSERT INTO enrichment_results (indicator_id, provider_id, status, fetched_at)
             VALUES (?1, ?2, 'succeeded', ?3)",
            params![indicator_id, provider_id, old_ts],
        );
        exec(
            "INSERT INTO enrichment_results (indicator_id, provider_id, status, fetched_at, expires_at)
             VALUES (?1, ?2, 'succeeded', ?3, ?4)",
            params![indicator_id, provider_id, recent_ts, old_expire_ts],
        );
        exec(
            "INSERT INTO enrichment_results (indicator_id, provider_id, status, fetched_at)
             VALUES (?1, ?2, 'succeeded', ?3)",
            params![indicator_id, provider_id, recent_ts],
        );

        // enrichment_provider_requests: one old, one recent (within the hour).
        exec(
            "INSERT INTO enrichment_provider_requests (provider_id, requested_at) VALUES (?1, ?2)",
            params![provider_id, old_ts],
        );
        exec(
            "INSERT INTO enrichment_provider_requests (provider_id, requested_at) VALUES (?1, ?2)",
            params![provider_id, recent_request_ts],
        );

        let summary = db.prune_old_ingestion_data(cutoff).unwrap();
        assert_eq!(
            summary,
            IngestionPruneSummary {
                feed_items_deleted: 1,
                fetch_attempts_deleted: 1,
                enrichment_results_deleted: 2,
                rate_limit_entries_deleted: 1,
                notification_deliveries_deleted: 0,
            }
        );

        // Recent rows remain, old rows are gone.
        let remaining_items: i64 = db
            .conn
            .query_row(
                "SELECT COUNT(*) FROM feed_items WHERE feed_id = ?1",
                [feed_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining_items, 1);
        let item_hash: String = db
            .conn
            .query_row(
                "SELECT content_hash FROM feed_items WHERE feed_id = ?1",
                [feed_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(item_hash, "prune-recent");

        let remaining_attempts: i64 = db
            .conn
            .query_row(
                "SELECT COUNT(*) FROM feed_fetch_attempts WHERE feed_id = ?1",
                [feed_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining_attempts, 1);
        let attempt_url: String = db
            .conn
            .query_row(
                "SELECT url FROM feed_fetch_attempts WHERE feed_id = ?1",
                [feed_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(attempt_url, "https://prune-recent.example");

        let remaining_results: i64 = db
            .conn
            .query_row(
                "SELECT COUNT(*) FROM enrichment_results WHERE provider_id = ?1",
                [provider_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining_results, 1);

        let remaining_requests: i64 = db
            .conn
            .query_row(
                "SELECT COUNT(*) FROM enrichment_provider_requests WHERE provider_id = ?1",
                [provider_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining_requests, 1);
    }

    #[test]
    fn prune_old_ingestion_data_preserves_feed_items_with_recent_occurrences() {
        let path = temp_db_path("prune-occurrences");
        remove_db_files(&path);
        let db = Db::open(&path).unwrap();
        db.init_schema().unwrap();

        let foreign_keys: i64 = db
            .conn
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(foreign_keys, 1, "foreign keys must enforce cascades");

        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Prune FK Feed".into(),
                url: "https://prune-fk.example.test/feed.xml".into(),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();
        let indicator_id = db
            .upsert_indicator(&ExtractedIndicator {
                indicator_type: IndicatorType::Cve,
                value: "CVE-2099-00002".into(),
                normalized_value: "CVE-2099-00002".into(),
                source_field: "body".into(),
                start_offset: 0,
                end_offset: 13,
                surrounding_text: "CVE-2099-00002".into(),
                confidence_hint: Some(90),
            })
            .unwrap();

        let cutoff = Utc::now() - Duration::days(30);
        let old_ts = (cutoff - Duration::days(1)).to_rfc3339();
        let recent_ts = (cutoff + Duration::days(1)).to_rfc3339();

        db.conn
            .execute(
                "INSERT INTO feed_items (feed_id, title, content_hash, fetched_at)
                 VALUES (?1, 'referenced old item', 'prune-fk-referenced', ?2)",
                params![feed_id, old_ts],
            )
            .unwrap();
        let referenced_item_id = db.conn.last_insert_rowid();
        db.conn
            .execute(
                "INSERT INTO feed_items (feed_id, title, content_hash, fetched_at)
                 VALUES (?1, 'unreferenced old item', 'prune-fk-unreferenced', ?2)",
                params![feed_id, old_ts],
            )
            .unwrap();
        let unreferenced_item_id = db.conn.last_insert_rowid();
        db.conn
            .execute(
                "INSERT INTO indicator_occurrences
                    (indicator_id, content_item_id, feed_id, source_field, detected_at)
                 VALUES (?1, ?2, ?3, 'body', ?4)",
                params![indicator_id, referenced_item_id, feed_id, recent_ts],
            )
            .unwrap();

        let summary = db.prune_old_ingestion_data(cutoff).unwrap();
        assert_eq!(summary.feed_items_deleted, 1);

        let referenced_exists: bool = db
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM feed_items WHERE id = ?1)",
                [referenced_item_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            referenced_exists,
            "old feed item with a recent occurrence must survive pruning"
        );
        let occurrence_exists: bool = db
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM indicator_occurrences WHERE content_item_id = ?1)",
                [referenced_item_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            occurrence_exists,
            "recent occurrence must not be cascade-deleted"
        );
        let unreferenced_exists: bool = db
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM feed_items WHERE id = ?1)",
                [unreferenced_item_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            !unreferenced_exists,
            "unreferenced old feed item must be pruned"
        );

        drop(db);
        remove_db_files(&path);
    }

    #[test]
    fn prune_ingestion_older_than_days_rejects_out_of_range_windows() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();

        for days in [i64::MAX, 100_000_000] {
            let result = db.prune_ingestion_older_than_days(days);
            assert!(
                result.is_err(),
                "{days}-day retention window must be rejected instead of panicking"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn open_database_applies_private_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("threatdeck-perms-{}", std::process::id()));
        let path = dir.join("test.db");
        let _ = std::fs::remove_dir_all(&dir);

        let db = Db::open(&path).unwrap();
        db.init_schema().unwrap();

        let db_mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(db_mode & 0o777, 0o600, "database file should be 0o600");

        for suffix in ["-wal", "-shm"] {
            let sidecar = std::path::PathBuf::from(format!("{}{}", path.display(), suffix));
            if sidecar.exists() {
                let sidecar_mode = std::fs::metadata(&sidecar).unwrap().permissions().mode();
                assert_eq!(
                    sidecar_mode & 0o777,
                    0o600,
                    "{} should be 0o600",
                    sidecar.display()
                );
            }
        }

        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(dir_mode & 0o777, 0o700, "parent directory should be 0o700");

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn feed_item_race_inserts_exactly_once() {
        let path = temp_db_path("feed-item-race");
        remove_db_files(&path);
        let feed_id;
        {
            let db = Db::open(&path).unwrap();
            db.init_schema().unwrap();
            feed_id = db
                .create_feed(&FeedCreate {
                    name: "Race Feed".into(),
                    url: "https://race.example.test/feed.xml".into(),
                    feed_type: FeedType::Rss,
                    enabled: true,
                    interval_secs: 300,
                    ..FeedCreate::default()
                })
                .unwrap();
        }

        let result = FeedResult {
            content_hash: "feed-hash-race".into(),
            raw_content: String::new(),
            items: vec![FetchedFeedItem {
                title: Some("Race item".into()),
                description: None,
                date: None,
                url: Some("https://race.example.test/item".into()),
                source: None,
                raw_json: None,
            }],
        };

        let barrier = Arc::new(Barrier::new(2));
        let spawn = |barrier: Arc<Barrier>| {
            let path = path.clone();
            let result = result.clone();
            std::thread::spawn(move || {
                let db = Db::open(&path).unwrap();
                let feed = db.get_feed(feed_id).unwrap().unwrap();
                barrier.wait();
                db.store_feed_result_items_with_ids(&feed, &result).unwrap()
            })
        };

        let first_handle = spawn(barrier.clone());
        let second_handle = spawn(barrier);
        let first = first_handle.join().unwrap();
        let second = second_handle.join().unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(second.len(), 1);
        assert!(first[0].inserted ^ second[0].inserted);
        assert_eq!(first[0].id, second[0].id);

        let db = Db::open(&path).unwrap();
        let items = db.list_feed_items(&FeedItemFilter::default()).unwrap();
        assert_eq!(items.len(), 1);
        drop(db);
        remove_db_files(&path);
    }

    #[test]
    fn queue_race_claims_single_job_once() {
        let path = temp_db_path("queue-race");
        remove_db_files(&path);
        let job_id;
        {
            let db = Db::open(&path).unwrap();
            db.init_schema().unwrap();
            let (indicator_id, provider_id) = seed_indicator_and_provider(&db);
            job_id = db
                .queue_enrichment_job(indicator_id, provider_id, 100)
                .unwrap();
        }
        assert!(job_id > 0);

        let barrier = Arc::new(Barrier::new(2));
        let spawn = |barrier: Arc<Barrier>| {
            let path = path.clone();
            std::thread::spawn(move || {
                let db = Db::open(&path).unwrap();
                barrier.wait();
                db.claim_next_enrichment_jobs(1).unwrap().len()
            })
        };

        let a_handle = spawn(barrier.clone());
        let b_handle = spawn(barrier);
        let a = a_handle.join().unwrap();
        let b = b_handle.join().unwrap();
        assert_eq!(a + b, 1);

        remove_db_files(&path);
    }

    #[test]
    fn running_lease_recovery_and_failure() {
        let path = temp_db_path("running-lease");
        remove_db_files(&path);
        let job_id;
        {
            let db = Db::open(&path).unwrap();
            db.init_schema().unwrap();
            let (indicator_id, provider_id) = seed_indicator_and_provider(&db);
            job_id = db
                .queue_enrichment_job(indicator_id, provider_id, 100)
                .unwrap();
        }

        // Claim with an already-expired lease, then reclaim from a fresh
        // connection (attempt_count must advance to 2).
        {
            let db = Db::open(&path).unwrap();
            let claimed = db
                .claim_next_enrichment_jobs_with_lease(1, Duration::seconds(-1))
                .unwrap();
            assert_eq!(claimed.len(), 1);
            assert_eq!(claimed[0].attempt_count, 1);
        }

        let db = Db::open(&path).unwrap();
        let reclaimed = db.claim_next_enrichment_jobs(1).unwrap();
        assert_eq!(reclaimed.len(), 1);
        assert_eq!(reclaimed[0].attempt_count, 2);

        // Active (unexpired) lease must not be reclaimed by a fresh connection.
        let fresh = Db::open(&path).unwrap();
        assert!(fresh.claim_next_enrichment_jobs(1).unwrap().is_empty());
        drop(db);
        drop(fresh);

        // Repeated expired leases increment attempts until the recovery budget
        // is exhausted, at which point the job is transitioned to `failed`.
        // Each claim grants an already-expired lease; the first loop iteration
        // also simulates expiry of the long lease granted above.
        for expected in 3..=MAX_ENRICHMENT_ATTEMPTS {
            let worker = Db::open(&path).unwrap();
            worker
                .conn
                .execute(
                    "UPDATE enrichment_jobs SET lease_expires_at = '2000-01-01T00:00:00Z' WHERE id = ?1",
                    [job_id],
                )
                .unwrap();
            let claimed = worker
                .claim_next_enrichment_jobs_with_lease(1, Duration::seconds(-1))
                .unwrap();
            assert_eq!(claimed.len(), 1, "expected reclaim at attempt {expected}");
            assert_eq!(claimed[0].attempt_count, expected);
        }

        let worker = Db::open(&path).unwrap();
        assert!(worker.claim_next_enrichment_jobs(1).unwrap().is_empty());
        let job = worker.get_enrichment_job(job_id).unwrap().unwrap();
        assert_eq!(job.status, "failed");
        assert_eq!(job.attempt_count, MAX_ENRICHMENT_ATTEMPTS);
        drop(worker);

        remove_db_files(&path);
    }

    #[test]
    fn enrichment_lease_migration_is_idempotent() {
        let db = memory_db();
        // Build a full schema, then replace enrichment_jobs with a legacy
        // table that predates the lease_expires_at column.
        db.conn.execute_batch(include_str!("schema.sql")).unwrap();
        db.conn
            .execute_batch("DROP TABLE enrichment_jobs;")
            .unwrap();
        db.conn
            .execute_batch(
                "CREATE TABLE enrichment_jobs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    indicator_id INTEGER NOT NULL,
                    provider_id INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    priority INTEGER NOT NULL DEFAULT 100,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    last_attempt_at TIMESTAMP,
                    error_message TEXT,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                );",
            )
            .unwrap();

        db.init_schema().unwrap();
        // Running init_schema again must not fail (idempotent migration).
        db.init_schema().unwrap();

        let mut stmt = db
            .conn
            .prepare("PRAGMA table_info(enrichment_jobs)")
            .unwrap();
        let columns = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(columns.iter().any(|name| name == "lease_expires_at"));
    }

    #[test]
    fn enrichment_expiry_filters_latest_and_freshness() {
        let db = memory_db();
        db.init_schema().unwrap();
        let (indicator_id, provider_id) = seed_indicator_and_provider(&db);

        let label = |results: &[EnrichmentResultRecord]| -> String {
            results
                .iter()
                .find_map(|result| result.verdict.as_deref())
                .or_else(|| {
                    results
                        .iter()
                        .find_map(|result| result.reputation.as_deref())
                })
                .unwrap_or("Unknown")
                .to_string()
        };

        let result = |expires_at: Option<DateTime<Utc>>| sentinel_enrichment::EnrichmentResult {
            provider_name: "lease-test-provider".into(),
            indicator_type: IndicatorType::Cve,
            normalized_value: "CVE-2025-12345".into(),
            reputation: sentinel_enrichment::Reputation::Benign,
            score: None,
            verdict: Some("Not Listed".into()),
            summary: None,
            raw_json: serde_json::json!({}),
            expires_at,
        };

        // Expired "Not Listed" result must not surface as current.
        db.store_enrichment_result(
            indicator_id,
            provider_id,
            &result(Some(Utc::now() - Duration::seconds(1))),
        )
        .unwrap();
        let latest = db.get_latest_enrichment_results(indicator_id).unwrap();
        assert!(latest.is_empty());
        let batched = db
            .get_latest_enrichment_results_for_indicators(&[indicator_id])
            .unwrap();
        assert!(!batched.contains_key(&indicator_id));
        assert_ne!(label(&latest), "Not Listed");
        assert!(!db
            .has_fresh_enrichment_result(indicator_id, provider_id)
            .unwrap());

        // Unexpired result is returned and considered fresh.
        db.store_enrichment_result(
            indicator_id,
            provider_id,
            &result(Some(Utc::now() + Duration::seconds(60))),
        )
        .unwrap();
        let latest = db.get_latest_enrichment_results(indicator_id).unwrap();
        assert_eq!(latest.len(), 1);
        assert_eq!(label(&latest), "Not Listed");
        let batched = db
            .get_latest_enrichment_results_for_indicators(&[indicator_id])
            .unwrap();
        assert_eq!(batched[&indicator_id].len(), 1);
        assert!(db
            .has_fresh_enrichment_result(indicator_id, provider_id)
            .unwrap());
    }

    // ── Notification Delivery Outbox ──────────────────────────────────────

    fn create_test_notification(db: &Db, name: &str, enabled: bool) -> i64 {
        db.create_notification(&NotificationCreate {
            name: name.into(),
            channel: NotificationChannel::Webhook,
            config_json: "{}".into(),
            enabled,
            min_criticality: Criticality::Low,
            routing_json: None,
        })
        .unwrap()
    }

    fn create_test_alert(db: &Db, hash: &str) -> i64 {
        let feed_id = db
            .create_feed(&FeedCreate {
                name: format!("Delivery feed {hash}"),
                url: format!("https://delivery-{hash}.example.test/feed.xml"),
                feed_type: FeedType::Rss,
                enabled: true,
                interval_secs: 300,
                ..FeedCreate::default()
            })
            .unwrap();
        let keyword_id = db
            .create_keyword(&KeywordCreate {
                pattern: format!("delivery-{hash}"),
                enabled: true,
                ..KeywordCreate::default()
            })
            .unwrap();
        db.create_alert(&AlertCreate {
            feed_id,
            keyword_id,
            title: Some(format!("Delivery alert {hash}")),
            content_snippet: "delivery snippet".into(),
            criticality: Criticality::High,
            content_hash: hash.into(),
            metadata_json: None,
        })
        .unwrap()
    }

    fn delivery_status(db: &Db, id: i64) -> String {
        db.conn
            .query_row(
                "SELECT status FROM notification_deliveries WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn legacy_notification_db() -> Db {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                channel TEXT NOT NULL CHECK(channel IN ('Email','Webhook','Discord')),
                config_json TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                min_criticality TEXT NOT NULL DEFAULT 'Low' CHECK(min_criticality IN ('Low','Medium','High','Critical')),
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
             );
             INSERT INTO notifications VALUES
                (15, 'Legacy', 'Discord', '{}', 0, 'High', '2024-01-02 03:04:05'),
                (20, 'Removed', 'Email', '{}', 1, 'Low', CURRENT_TIMESTAMP);
             DELETE FROM notifications WHERE id = 20;",
        )
        .unwrap();
        // Populate the unchanged v0.6.1 outbox before init_schema can migrate the parent.
        conn.execute_batch(include_str!("schema.sql")).unwrap();
        conn.execute_batch(
            "INSERT INTO notification_deliveries
                (id, notification_id, trigger_kind, status, attempt_count, response_code)
             VALUES (73, 15, 'test', 'sent', 1, 204);",
        )
        .unwrap();
        Db { conn }
    }

    #[test]
    fn legacy_notifications_rebuild_preserves_outbox_and_accepts_all_new_channels() {
        let db = legacy_notification_db();
        db.init_schema().unwrap();
        let legacy = db.get_notification(15).unwrap().unwrap();
        assert_eq!(legacy.channel, NotificationChannel::Discord);
        assert_eq!(legacy.name, "Legacy");
        assert_eq!(legacy.config_json, "{}");
        assert_eq!(legacy.min_criticality, Criticality::High);
        assert!(!legacy.enabled);
        assert_eq!(legacy.routing_json, None);
        assert_eq!(legacy.parsed_routing().unwrap().summary(), "All");
        assert_eq!(legacy.created_at, parse_ts("2024-01-02 03:04:05").unwrap());
        assert!(db
            .conn
            .prepare("SELECT 1 FROM notifications WHERE id = 15 AND updated_at = created_at")
            .unwrap()
            .exists([])
            .unwrap());
        assert!(db.conn.prepare("SELECT 1 FROM app_meta WHERE key = 'notifications_schema_version' AND value = 'v2'").unwrap().exists([]).unwrap());

        let routing = r#"{"require_cisa_kev":true,"require_any_tags":["X"],"match_mode":"any"}"#;
        for channel in [
            NotificationChannel::Slack,
            NotificationChannel::Teams,
            NotificationChannel::Ntfy,
            NotificationChannel::Matrix,
        ] {
            let id = db
                .create_notification(&NotificationCreate {
                    name: channel.to_string(),
                    channel,
                    config_json: crate::notify::default_config_template(channel),
                    enabled: true,
                    routing_json: Some(routing.into()),
                    ..Default::default()
                })
                .unwrap();
            assert!(id > 20);
            let cfg = db
                .get_notification_by_name_or_id(&channel.to_string())
                .unwrap()
                .unwrap();
            assert_eq!(cfg.channel, channel);
            assert_eq!(cfg.routing_json.as_deref(), Some(routing));
            assert_eq!(cfg.parsed_routing().unwrap().summary(), "tag:X | KEV");
        }
        db.init_schema().unwrap();
        let configs = db.list_notifications().unwrap();
        assert_eq!(configs.len(), 5);
        for cfg in configs.iter().filter(|cfg| cfg.id != 15) {
            assert_eq!(cfg.routing_json.as_deref(), Some(routing));
        }
        assert!(!db
            .conn
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .exists([])
            .unwrap());
        let rows = db.list_notification_deliveries(Some(15), 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, 73);
        assert_eq!(rows[0].notification_name.as_deref(), Some("Legacy"));
        assert_eq!(rows[0].response_code, Some(204));
        assert_eq!(rows[0].status, DeliveryStatus::Sent);
        db.delete_notification(15).unwrap();
        assert!(db
            .list_notification_deliveries(None, 10)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn notification_foreign_key_violation_rolls_back_rebuild_and_version() {
        let db = legacy_notification_db();
        db.conn
            .execute_batch(
                "PRAGMA foreign_keys = OFF;
                 INSERT INTO notification_deliveries (notification_id, status) VALUES (99, 'pending');
                 PRAGMA foreign_keys = ON;",
            )
            .unwrap();
        let error = db.init_schema().unwrap_err();
        assert!(error.to_string().contains("foreign key violation"));
        let has_v2 = || {
            db.conn
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM app_meta
                                    WHERE key = 'notifications_schema_version' AND value = 'v2'),
                            EXISTS (SELECT 1 FROM pragma_table_info('notifications')
                                    WHERE name = 'routing_json')",
                    [],
                    |row| Ok((row.get::<_, bool>(0)?, row.get::<_, bool>(1)?)),
                )
                .unwrap()
        };
        assert_eq!(has_v2(), (false, false));
        assert_eq!(
            db.conn
                .query_row("PRAGMA foreign_keys", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
        db.conn
            .execute(
                "DELETE FROM notification_deliveries WHERE notification_id = 99",
                [],
            )
            .unwrap();
        db.init_schema().unwrap();
        assert_eq!(has_v2(), (true, true));
        assert_eq!(delivery_status(&db, 73), "sent");
    }

    #[test]
    fn failed_notification_rebuild_restores_foreign_keys() {
        let db = legacy_notification_db();
        db.conn
            .execute_batch("CREATE TABLE notifications_new (id INTEGER);")
            .unwrap();
        assert!(db.init_schema().is_err());
        assert_eq!(delivery_status(&db, 73), "sent");
        db.delete_notification(15).unwrap();
        assert!(db
            .list_notification_deliveries(None, 10)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn notification_routing_updates_preserve_set_and_clear() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let id = create_test_notification(&db, "Ops", true);
        let routing = r#"{"min_risk_score":80}"#;
        for (update, expected) in [
            (Some(Some(routing.to_string())), Some(routing)),
            (None, Some(routing)),
            (Some(None), None),
        ] {
            db.update_notification(
                id,
                &NotificationUpdate {
                    enabled: Some(false),
                    routing_json: update,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(
                db.get_notification(id)
                    .unwrap()
                    .unwrap()
                    .routing_json
                    .as_deref(),
                expected
            );
        }
    }

    #[test]
    fn effective_tags_combine_direct_feed_and_keyword_tags() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let id = create_test_alert(&db, "tags");
        let alert = db.get_alert(id).unwrap().unwrap();
        let tag = |name: &str| {
            db.create_tag(&TagCreate {
                name: name.into(),
                ..Default::default()
            })
            .unwrap()
        };
        let shared = tag("Zulu");
        db.assign_tag_to_feed(alert.feed_id, shared).unwrap();
        db.assign_tag_to_keyword(alert.keyword_id, shared).unwrap();
        db.assign_tag_to_keyword(alert.keyword_id, tag("Alpha"))
            .unwrap();
        db.assign_tag_to_alert(id, tag("Bravo")).unwrap();
        db.assign_tag_to_feed(alert.feed_id, tag("Charlie"))
            .unwrap();
        assert_eq!(
            db.get_alert_effective_tags(id).unwrap(),
            ["Alpha", "Bravo", "Charlie", "Zulu"]
        );
    }

    #[test]
    fn recent_open_indicator_alerts_exclude_closed_unlinked_and_old_alerts() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let (indicator, provider) = seed_indicator_and_provider(&db);
        assert_eq!(
            db.get_enrichment_provider_map().unwrap()[&provider],
            ("lease-test-provider".into(), "lease_test".into())
        );
        let first = create_test_alert(&db, "first");
        let second = create_test_alert(&db, "second");
        let closed = create_test_alert(&db, "closed");
        let old = create_test_alert(&db, "old");
        create_test_alert(&db, "unlinked");
        for id in [first, second, closed, old] {
            db.link_indicator_to_alert(id, indicator).unwrap();
        }
        db.conn
            .execute(
                "UPDATE alerts SET status = 'Closed' WHERE id = ?1",
                [closed],
            )
            .unwrap();
        db.conn
            .execute(
                "UPDATE alerts SET detected_at = datetime('now', '-2 hours') WHERE id = ?1",
                [old],
            )
            .unwrap();
        db.conn
            .execute(
                "UPDATE alerts SET detected_at = CURRENT_TIMESTAMP WHERE id IN (?1, ?2)",
                [first, second],
            )
            .unwrap();
        let ids = |hours| {
            db.list_recent_open_alerts_for_indicator(indicator, hours)
                .unwrap()
                .into_iter()
                .map(|a| a.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(0), [second, first]);
        assert_eq!(ids(3), [second, first, old]);
    }

    #[test]
    fn notification_deliveries_schema_and_lookup() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();

        let ops = create_test_notification(&db, "Ops Alerts", true);
        let other = create_test_notification(&db, "Other", true);
        let alert_id = create_test_alert(&db, "lookup");

        let indexes: Vec<String> = db
            .conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'notification_deliveries'")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        for expected in [
            "idx_notif_deliveries_alert_channel",
            "idx_notif_deliveries_poll",
            "idx_notif_deliveries_notif_created",
        ] {
            assert!(
                indexes.iter().any(|name| name == expected),
                "{expected} missing"
            );
        }

        assert_eq!(
            db.get_notification(ops).unwrap().unwrap().name,
            "Ops Alerts"
        );
        assert!(db.get_notification(other + 100).unwrap().is_none());
        assert_eq!(
            db.get_notification_by_name_or_id("  ops alerts ")
                .unwrap()
                .unwrap()
                .id,
            ops
        );
        assert_eq!(
            db.get_notification_by_name_or_id(&ops.to_string())
                .unwrap()
                .unwrap()
                .name,
            "Ops Alerts"
        );
        assert!(db
            .get_notification_by_name_or_id("does not exist")
            .unwrap()
            .is_none());

        let delivery_id = db
            .enqueue_notification_delivery(ops, Some(alert_id), DeliveryTriggerKind::Alert)
            .unwrap()
            .unwrap();
        let listed = db.list_notification_deliveries(Some(ops), 10).unwrap();
        assert_eq!(listed.len(), 1);
        let record = &listed[0];
        assert_eq!(record.id, delivery_id);
        assert_eq!(record.notification_name.as_deref(), Some("Ops Alerts"));
        assert_eq!(
            record.notification_channel,
            Some(NotificationChannel::Webhook)
        );
        assert_eq!(record.alert_title.as_deref(), Some("Delivery alert lookup"));
        assert_eq!(record.status, DeliveryStatus::Pending);
        assert_eq!(record.trigger_kind, DeliveryTriggerKind::Alert);
        assert!(db
            .get_latest_notification_deliveries()
            .unwrap()
            .contains_key(&ops));
    }

    #[test]
    fn enqueue_notification_delivery_deduplicates_alert_rows_only() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let notif = create_test_notification(&db, "Dedup", true);
        let alert_id = create_test_alert(&db, "dedup");

        let first = db
            .enqueue_notification_delivery(notif, Some(alert_id), DeliveryTriggerKind::Alert)
            .unwrap();
        assert!(first.is_some());
        let duplicate = db
            .enqueue_notification_delivery(notif, Some(alert_id), DeliveryTriggerKind::Alert)
            .unwrap();
        assert_eq!(duplicate, None);

        let test_one = db
            .enqueue_notification_delivery(notif, None, DeliveryTriggerKind::Test)
            .unwrap();
        let test_two = db
            .enqueue_notification_delivery(notif, None, DeliveryTriggerKind::Test)
            .unwrap();
        assert!(test_one.is_some() && test_two.is_some());
        assert_ne!(test_one, test_two);

        let count: i64 = db
            .conn
            .query_row(
                "SELECT COUNT(*) FROM notification_deliveries WHERE notification_id = ?1",
                [notif],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 3);
    }

    #[test]
    fn concurrent_claim_claims_delivery_once() {
        let path = temp_db_path("notification-claim-race");
        remove_db_files(&path);
        {
            let db = Db::open(&path).unwrap();
            db.init_schema().unwrap();
            let notif = create_test_notification(&db, "Race", true);
            db.enqueue_notification_delivery(notif, None, DeliveryTriggerKind::Alert)
                .unwrap()
                .unwrap();
        }

        let barrier = Arc::new(Barrier::new(2));
        let spawn = |barrier: Arc<Barrier>| {
            let path = path.clone();
            std::thread::spawn(move || {
                let db = Db::open(&path).unwrap();
                barrier.wait();
                db.claim_next_notification_deliveries(1).unwrap().len()
            })
        };

        let first = spawn(barrier.clone());
        let second = spawn(barrier);
        let claimed = first.join().unwrap() + second.join().unwrap();
        assert_eq!(claimed, 1);

        remove_db_files(&path);
    }

    #[test]
    fn notification_lease_expiry_recovers_until_attempts_exhausted() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let notif = create_test_notification(&db, "Lease", true);
        let id = db
            .enqueue_notification_delivery(notif, None, DeliveryTriggerKind::Alert)
            .unwrap()
            .unwrap();

        let first = db
            .claim_next_notification_deliveries_with_lease(1, Duration::seconds(-10))
            .unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].attempt_count, 1);
        assert_eq!(first[0].status, DeliveryStatus::Sending);

        let recovered = db
            .claim_next_notification_deliveries_with_lease(1, Duration::seconds(60))
            .unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].id, id);
        assert_eq!(recovered[0].attempt_count, 2);

        // Force the next expired lease past the attempt ceiling: it must turn
        // terminal instead of being handed out again.
        db.conn
            .execute(
                "UPDATE notification_deliveries
                 SET attempt_count = max_attempts,
                     lease_expires_at = '2000-01-01T00:00:00+00:00'
                 WHERE id = ?1",
                [id],
            )
            .unwrap();
        let exhausted = db
            .claim_next_notification_deliveries_with_lease(1, Duration::seconds(60))
            .unwrap();
        assert!(exhausted.is_empty());
        assert_eq!(delivery_status(&db, id), "failed");
        let error: Option<String> = db
            .conn
            .query_row(
                "SELECT error_message FROM notification_deliveries WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            error.as_deref(),
            Some("delivery lease expired after max attempts")
        );
    }

    #[test]
    fn notification_failure_backoff_is_exponential_and_capped() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let notif = create_test_notification(&db, "Backoff", true);
        let id = db
            .enqueue_notification_delivery(notif, None, DeliveryTriggerKind::Alert)
            .unwrap()
            .unwrap();

        // Raise the ceiling so growth past the default five attempts can be
        // exercised: 30, 60, 120, 240, 480, 960, then capped at 1800.
        db.conn
            .execute(
                "UPDATE notification_deliveries SET max_attempts = 10 WHERE id = ?1",
                [id],
            )
            .unwrap();

        for (attempt, expected_secs) in [
            (1_i64, 30_i64),
            (2, 60),
            (3, 120),
            (4, 240),
            (5, 480),
            (6, 960),
            (7, 1800),
            (8, 1800),
        ] {
            db.conn
                .execute(
                    "UPDATE notification_deliveries SET attempt_count = ?1 WHERE id = ?2",
                    params![attempt, id],
                )
                .unwrap();
            let status = db
                .mark_notification_delivery_failed(
                    id,
                    Some(503),
                    "request to https://user:hunter2@example.test/hook failed",
                    true,
                )
                .unwrap();
            assert_eq!(status, DeliveryStatus::Retrying);
            assert_eq!(delivery_status(&db, id), "retrying");

            let (next, error): (String, Option<String>) = db
                .conn
                .query_row(
                    "SELECT next_attempt_at, error_message FROM notification_deliveries WHERE id = ?1",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            let delta = parse_db_datetime(&next)
                .unwrap()
                .signed_duration_since(Utc::now())
                .num_seconds();
            assert!(
                (expected_secs - 5..=expected_secs + 5).contains(&delta),
                "attempt {attempt}: expected ~{expected_secs}s backoff, got {delta}s"
            );
            assert!(
                !error.unwrap_or_default().contains("hunter2"),
                "credentials must be redacted"
            );
        }

        // Attempt ceiling reached: retryable failure becomes terminal.
        db.conn
            .execute(
                "UPDATE notification_deliveries
                 SET attempt_count = 5, max_attempts = 5
                 WHERE id = ?1",
                [id],
            )
            .unwrap();
        let status = db
            .mark_notification_delivery_failed(id, Some(500), "still failing", true)
            .unwrap();
        assert_eq!(status, DeliveryStatus::Failed);
        assert_eq!(delivery_status(&db, id), "failed");

        // Non-retryable failure is terminal regardless of attempts.
        let second = db
            .enqueue_notification_delivery(notif, None, DeliveryTriggerKind::Alert)
            .unwrap()
            .unwrap();
        db.conn
            .execute(
                "UPDATE notification_deliveries SET attempt_count = 1 WHERE id = ?1",
                [second],
            )
            .unwrap();
        let status = db
            .mark_notification_delivery_failed(second, Some(400), "bad request", false)
            .unwrap();
        assert_eq!(status, DeliveryStatus::Failed);
    }

    #[test]
    fn test_delivery_records_success_and_redacted_failure() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let notif = create_test_notification(&db, "Test delivery", true);

        let sent = db
            .record_test_notification_delivery(notif, Some(200), None)
            .unwrap();
        let record = db.list_notification_deliveries(Some(notif), 10).unwrap();
        assert_eq!(record[0].id, sent);
        assert_eq!(record[0].trigger_kind, DeliveryTriggerKind::Test);
        assert_eq!(record[0].status, DeliveryStatus::Sent);
        assert_eq!(record[0].attempt_count, 1);
        assert_eq!(record[0].max_attempts, 1);
        assert!(record[0].delivered_at.is_some());

        let failed = db
            .record_test_notification_delivery(
                notif,
                Some(401),
                Some("auth failed for https://user:hunter2@example.test/hook"),
            )
            .unwrap();
        let record = db.list_notification_deliveries(Some(notif), 10).unwrap();
        let failed_record = record.iter().find(|row| row.id == failed).unwrap();
        assert_eq!(failed_record.status, DeliveryStatus::Failed);
        assert!(failed_record.delivered_at.is_none());
        assert!(!failed_record
            .error_message
            .as_deref()
            .unwrap_or_default()
            .contains("hunter2"));
    }

    #[test]
    fn retry_failed_notification_deliveries_resets_attempts() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let notif = create_test_notification(&db, "Retry", true);
        let other = create_test_notification(&db, "Retry other", true);
        let notif_alert_a = create_test_alert(&db, "retry-a");
        let notif_alert_b = create_test_alert(&db, "retry-b");
        let notif_alert_c = create_test_alert(&db, "retry-c");
        let other_alert = create_test_alert(&db, "retry-other");

        for (notification, alert, status) in [
            (notif, notif_alert_a, "failed"),
            (notif, notif_alert_b, "retrying"),
            (notif, notif_alert_c, "sent"),
            (other, other_alert, "failed"),
        ] {
            db.conn
                .execute(
                    "INSERT INTO notification_deliveries
                        (notification_id, alert_id, trigger_kind, status, attempt_count,
                         max_attempts, next_attempt_at, error_message, lease_expires_at,
                         created_at, updated_at)
                     VALUES (?1, ?2, 'alert', ?3, 4, 5, '2000-01-01T00:00:00+00:00',
                             'boom', '2000-01-01T00:00:00+00:00',
                             '2000-01-01T00:00:00+00:00', '2000-01-01T00:00:00+00:00')",
                    params![notification, alert, status],
                )
                .unwrap();
        }

        // Failed manual test rows (`trigger_kind = 'test'`, no alert) must not
        // be reset by either retry entry point: they can never deliver.
        let test_row = db
            .record_test_notification_delivery(notif, Some(500), Some("boom"))
            .unwrap();
        assert_eq!(delivery_status(&db, test_row), "failed");

        assert_eq!(
            db.retry_failed_notification_deliveries(Some(notif))
                .unwrap(),
            2
        );
        let reset: Vec<(String, i64, Option<String>, Option<String>)> = db
            .conn
            .prepare(
                "SELECT status, attempt_count, error_message, lease_expires_at
                 FROM notification_deliveries
                 WHERE notification_id = ?1 AND trigger_kind = 'alert'
                 ORDER BY id",
            )
            .unwrap()
            .query_map([notif], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(reset[0], ("pending".to_string(), 0, None, None));
        assert_eq!(reset[1], ("pending".to_string(), 0, None, None));
        assert_eq!(reset[2].0, "sent");
        assert_eq!(delivery_status(&db, test_row), "failed");

        assert_eq!(db.retry_failed_notification_deliveries(None).unwrap(), 1);
        assert_eq!(
            db.conn
                .query_row(
                    "SELECT status FROM notification_deliveries WHERE notification_id = ?1",
                    [other],
                    |row| row.get::<_, String>(0),
                )
                .unwrap(),
            "pending"
        );
        assert_eq!(
            delivery_status(&db, test_row),
            "failed",
            "manual test deliveries are never retried"
        );
    }

    #[test]
    fn prune_old_ingestion_data_prunes_only_terminal_deliveries() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().unwrap();
        let notif = create_test_notification(&db, "Prune", true);

        let old = "2020-01-01T00:00:00+00:00";
        let recent = Utc::now().to_rfc3339();
        let rows = [
            ("sent", old, Some(old)),
            ("failed", old, None),
            ("sent", recent.as_str(), Some(recent.as_str())),
            ("pending", old, None),
            ("retrying", old, None),
            ("sending", old, None),
        ];
        for (status, updated_at, delivered_at) in rows {
            db.conn
                .execute(
                    "INSERT INTO notification_deliveries
                        (notification_id, trigger_kind, status, attempt_count, max_attempts,
                         next_attempt_at, delivered_at, created_at, updated_at)
                     VALUES (?1, 'alert', ?2, 1, 5, ?3, ?4, ?3, ?3)",
                    params![notif, status, updated_at, delivered_at],
                )
                .unwrap();
        }

        let cutoff = Utc::now() - Duration::days(1);
        let summary = db.prune_old_ingestion_data(cutoff).unwrap();
        assert_eq!(summary.notification_deliveries_deleted, 2);

        let remaining: Vec<String> = db
            .conn
            .prepare("SELECT status FROM notification_deliveries ORDER BY id")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(remaining, vec!["sent", "pending", "retrying", "sending"]);
    }
}

// ── FeedStatus FromStr ─────────────────────────────────────────────────────

impl From<&str> for FeedStatus {
    fn from(s: &str) -> Self {
        match s {
            "Healthy" => FeedStatus::Healthy,
            "Warning" => FeedStatus::Warning,
            "Error" => FeedStatus::Error,
            "Disabled" => FeedStatus::Disabled,
            _ => FeedStatus::Healthy,
        }
    }
}

// ── Create/Update Structs ──────────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub struct FeedCreate {
    pub name: String,
    pub url: String,
    pub feed_type: FeedType,
    pub enabled: bool,
    pub interval_secs: u64,
    pub api_template_id: Option<i64>,
    pub api_key: Option<String>,
    pub custom_headers: Option<String>,
    pub tor_proxy: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct FeedUpdate {
    pub name: Option<String>,
    pub url: Option<String>,
    pub feed_type: Option<FeedType>,
    pub enabled: Option<bool>,
    pub interval_secs: Option<u64>,
    pub api_template_id: Option<i64>,
    pub api_key: Option<String>,
    pub custom_headers: Option<String>,
    pub tor_proxy: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ApiTemplateCreate {
    pub name: String,
    pub jsonpath_title: String,
    pub jsonpath_description: String,
    pub jsonpath_date: String,
    pub jsonpath_url: String,
    pub jsonpath_source: String,
    pub pagination_config: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct KeywordCreate {
    pub pattern: String,
    pub is_regex: bool,
    pub case_sensitive: bool,
    pub criticality: Criticality,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default)]
pub struct KeywordUpdate {
    pub pattern: Option<String>,
    pub is_regex: Option<bool>,
    pub case_sensitive: Option<bool>,
    pub criticality: Option<Criticality>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct AlertCreate {
    pub feed_id: i64,
    pub keyword_id: i64,
    pub title: Option<String>,
    pub content_snippet: String,
    pub criticality: Criticality,
    pub content_hash: String,
    pub metadata_json: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AlertFilter {
    pub text: Option<String>,
    pub criticality: Option<Criticality>,
    pub unread_only: bool,
    pub tag_id: Option<i64>,
    pub feed_id: Option<i64>,
    pub keyword_id: Option<i64>,
    pub limit: Option<i64>,
    pub status: Option<AlertStatus>,
    pub disposition: Option<AlertDisposition>,
    pub owner: Option<String>,
    pub open_only: bool,
    pub closed_only: bool,
}

#[derive(Debug, Clone, Default)]
pub struct IndicatorSearch {
    pub text: Option<String>,
    pub indicator_type: Option<IndicatorType>,
    pub limit: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct IndicatorRecord {
    pub id: i64,
    pub indicator_type: IndicatorType,
    pub value: String,
    pub normalized_value: String,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub sighting_count: i64,
    pub confidence_score: Option<i64>,
    pub risk_score: Option<i64>,
    pub metadata_json: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct IndicatorOccurrenceCreate {
    pub indicator_id: i64,
    pub content_item_id: Option<i64>,
    pub alert_id: Option<i64>,
    pub feed_id: Option<i64>,
    pub source_field: Option<String>,
    pub start_offset: Option<i64>,
    pub end_offset: Option<i64>,
    pub surrounding_text: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IndicatorOccurrence {
    pub id: i64,
    pub indicator_id: i64,
    pub content_item_id: Option<i64>,
    pub alert_id: Option<i64>,
    pub feed_id: Option<i64>,
    pub source_field: Option<String>,
    pub start_offset: Option<i64>,
    pub end_offset: Option<i64>,
    pub surrounding_text: Option<String>,
    pub detected_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct IndicatorDetail {
    pub indicator: IndicatorRecord,
    pub occurrences: Vec<IndicatorOccurrence>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredFeedItem {
    pub id: i64,
    pub inserted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct EnrichmentProviderCreate {
    pub name: String,
    pub provider_type: String,
    pub enabled: bool,
    pub config_json: Option<String>,
    pub secret_ref: Option<String>,
    pub rate_limit_per_minute: Option<u32>,
    pub supports_types: Vec<IndicatorType>,
}

#[derive(Debug, Clone, Default)]
pub struct EnrichmentProviderUpdate {
    pub id: i64,
    pub enabled: Option<bool>,
    pub config_json: Option<String>,
    pub secret_ref: Option<String>,
    pub rate_limit_per_minute: Option<u32>,
    pub supports_types: Option<Vec<IndicatorType>>,
}

#[derive(Debug, Clone)]
pub struct EnrichmentProviderRecord {
    pub id: i64,
    pub name: String,
    pub provider_type: String,
    pub enabled: bool,
    pub config_json: Option<String>,
    pub secret_ref: Option<String>,
    pub rate_limit_per_minute: Option<i64>,
    pub supports_types: Vec<IndicatorType>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct EnrichmentJobRecord {
    pub id: i64,
    pub indicator_id: i64,
    pub provider_id: i64,
    pub status: String,
    pub priority: i64,
    pub attempt_count: i64,
    pub next_attempt_at: DateTime<Utc>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub error_message: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct EnrichmentJobWithContext {
    pub id: i64,
    pub indicator_id: i64,
    pub provider_id: i64,
    pub status: String,
    pub priority: i64,
    pub attempt_count: i64,
    pub next_attempt_at: DateTime<Utc>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub error_message: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub provider_name: String,
    pub provider_type: String,
    pub indicator_type: IndicatorType,
    pub indicator_value: String,
}

#[derive(Debug, Clone)]
pub struct EnrichmentResultRecord {
    pub id: i64,
    pub indicator_id: i64,
    pub provider_id: i64,
    pub status: String,
    pub reputation: Option<String>,
    pub score: Option<i64>,
    pub verdict: Option<String>,
    pub summary: Option<String>,
    pub raw_json: Option<String>,
    pub fetched_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct TagCreate {
    pub name: String,
    pub color: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TagUpdate {
    pub name: Option<String>,
    pub color: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct NotificationCreate {
    pub name: String,
    pub channel: NotificationChannel,
    pub config_json: String,
    pub enabled: bool,
    pub min_criticality: Criticality,
    pub routing_json: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct NotificationUpdate {
    pub name: Option<String>,
    pub channel: Option<NotificationChannel>,
    pub config_json: Option<String>,
    pub enabled: Option<bool>,
    pub min_criticality: Option<Criticality>,
    /// None leaves routing unchanged; Some(None) clears the stored rules.
    pub routing_json: Option<Option<String>>,
}

#[derive(Debug, Clone)]
pub struct AlertReportData {
    pub alert: Alert,
    pub feed_name: String,
    pub feed_type: String,
    pub feed_url: String,
    pub keyword_pattern: String,
    pub keyword_match_type: String,
    pub keyword_case_sensitive: bool,
    pub keyword_criticality: String,
    pub tags: Vec<Tag>,
    pub indicators: Vec<IndicatorRecord>,
    pub triage_history: Vec<AlertTriageEvent>,
}

#[derive(Debug, Clone)]
pub struct AlertTriageEvent {
    pub id: i64,
    pub alert_id: i64,
    pub event_type: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub actor: Option<String>,
    pub note: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct FeedHealthRecord {
    pub id: i64,
    pub name: String,
    pub feed_type: String,
    pub enabled: bool,
    pub status: String,
    pub consecutive_failures: i64,
    pub last_fetch_at: Option<DateTime<Utc>>,
    pub last_fetch_success_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

/// Per-table deleted-row counts produced by [`Db::prune_old_ingestion_data`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngestionPruneSummary {
    pub feed_items_deleted: usize,
    pub fetch_attempts_deleted: usize,
    pub enrichment_results_deleted: usize,
    pub rate_limit_entries_deleted: usize,
    pub notification_deliveries_deleted: usize,
}

impl Db {
    pub fn get_alert_report_data(&self, alert_id: i64) -> Result<Option<AlertReportData>> {
        let alert = match self.get_alert(alert_id)? {
            Some(a) => a,
            None => return Ok(None),
        };

        let feed = self.get_feed(alert.feed_id)?;
        let keyword = self.get_keyword(alert.keyword_id)?;

        let tags = self.get_alert_tags(alert_id)?;
        let indicators = self.list_indicators_for_alert(alert_id)?;
        let triage_history = self.list_alert_triage_events(alert_id)?;

        let feed_name = feed.as_ref().map(|f| f.name.clone()).unwrap_or_default();
        let feed_type = feed
            .as_ref()
            .map(|f| format!("{:?}", f.feed_type))
            .unwrap_or_default();
        let feed_url = feed.as_ref().map(|f| f.url.clone()).unwrap_or_default();

        let keyword_pattern = keyword
            .as_ref()
            .map(|k| k.pattern.clone())
            .unwrap_or_default();
        let keyword_match_type = keyword
            .as_ref()
            .map(|k| {
                if k.is_regex {
                    "Regex".to_string()
                } else {
                    "Simple".to_string()
                }
            })
            .unwrap_or_default();
        let keyword_criticality = keyword
            .as_ref()
            .map(|k| format!("{:?}", k.criticality))
            .unwrap_or_default();

        Ok(Some(AlertReportData {
            alert,
            feed_name,
            feed_type,
            feed_url,
            keyword_pattern,
            keyword_match_type,
            keyword_case_sensitive: keyword.as_ref().is_some_and(|k| k.case_sensitive),
            keyword_criticality,
            tags,
            indicators,
            triage_history,
        }))
    }

    pub fn list_feed_health(&self) -> Result<Vec<FeedHealthRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, feed_type, enabled, consecutive_failures, last_fetch_at,
                    last_fetch_success_at, last_error
             FROM feeds
             ORDER BY name",
        )?;

        let rows = stmt.query_map([], |row| {
            let enabled: i64 = row.get(3)?;
            let consecutive_failures: i64 = row.get(4)?;

            let status = if enabled == 0 {
                "Disabled"
            } else if consecutive_failures >= 5 {
                "Error"
            } else if consecutive_failures >= 2 {
                "Warning"
            } else {
                "Healthy"
            };

            let feed_type_str: String = row.get(2)?;

            Ok(FeedHealthRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                feed_type: feed_type_str,
                enabled: enabled != 0,
                status: status.to_string(),
                consecutive_failures,
                last_fetch_at: row.get::<_, Option<String>>(5)?.and_then(|s| parse_ts(&s)),
                last_fetch_success_at: row.get::<_, Option<String>>(6)?.and_then(|s| parse_ts(&s)),
                last_error: row.get(7)?,
            })
        })?;

        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }
}
