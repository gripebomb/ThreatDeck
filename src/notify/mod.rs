//! Notification transports and the delivery outbox worker.
//!
//! Every transport returns a structured [`DeliveryError`] so the outbox can
//! distinguish retryable network/transient failures from permanent client
//! errors. Diagnostic strings are always redacted before they leave this
//! module.

pub mod channels;
pub mod routing;
pub mod smtp;
pub mod worker;

pub use channels::{
    default_config_template, diagnose_notification_config, validate_notification_config,
    DeliveryError, DeliveryOutcome,
};
pub use worker::{
    enqueue_for_alerts, enqueue_for_enriched_indicator, process_pending_deliveries,
    retry_pending_enrichment_notifications, send_test_notification, DeliveryBatchSummary,
    TestDeliveryOutcome,
};

use crate::db::{risk_score_from_enrichment_fields, Db};
use crate::feed::diagnostics::redact_url_credentials;
use crate::types::{Alert, Feed, Keyword};
use anyhow::Result;
use serde_json::Value;
use url::Host;

pub fn diagnose_notification_routing(raw: Option<&str>) -> Result<(), String> {
    if let Some(raw) = raw {
        crate::types::NotificationRouting::from_json(raw).map_err(|error| {
            // Serde's data errors may echo arbitrary values from stored JSON.
            if error.line() == 0 {
                "Invalid routing JSON: expected an object with valid routing fields".to_string()
            } else {
                format!(
                    "Invalid routing JSON at line {}, column {}",
                    error.line(),
                    error.column()
                )
            }
        })?;
    }
    Ok(())
}

/// Per-alert context shared by every transport: extracted indicators (with
/// their current enrichment reputation) and the effective tag set.
#[derive(Debug, Clone, Default)]
pub(crate) struct AlertNotificationContext {
    pub(crate) indicators: Vec<NotificationIndicator>,
    pub(crate) tags: Vec<String>,
}

impl AlertNotificationContext {
    /// Loads linked indicators plus the latest enrichment result for each, and
    /// the sorted, deduplicated union of alert, feed, and keyword tags.
    pub(crate) fn from_db(db: &Db, alert: &Alert, feed: &Feed, keyword: &Keyword) -> Result<Self> {
        debug_assert_eq!(alert.feed_id, feed.id);
        debug_assert_eq!(alert.keyword_id, keyword.id);

        let linked = db.list_indicators_for_alert(alert.id)?;
        let ids = linked
            .iter()
            .map(|indicator| indicator.id)
            .collect::<Vec<_>>();
        let mut latest = db.get_latest_enrichment_results_for_indicators(&ids)?;
        let providers = if latest.is_empty() {
            Default::default()
        } else {
            db.get_enrichment_provider_map()?
        };
        let indicators = linked
            .into_iter()
            .map(|indicator| {
                let results = latest.remove(&indicator.id).unwrap_or_default();
                let reputation = enrichment_reputation_label(&results);
                // The persisted score is an all-time high, including expired results.
                // Only the latest unexpired results may contribute to routing risk.
                let risk_score = results
                    .iter()
                    .filter_map(|result| {
                        risk_score_from_enrichment_fields(
                            result.score,
                            result.verdict.as_deref(),
                            result.reputation.as_deref(),
                        )
                    })
                    .max();
                let enrichments = results
                    .into_iter()
                    .map(|result| {
                        let (provider_name, provider_type) = providers
                            .get(&result.provider_id)
                            .cloned()
                            .unwrap_or_default();
                        NotificationEnrichment {
                            provider_name,
                            provider_type,
                            reputation: result.reputation,
                            verdict: result.verdict,
                            score: result.score,
                        }
                    })
                    .collect();
                NotificationIndicator {
                    indicator_type: indicator.indicator_type,
                    value: indicator.normalized_value,
                    reputation,
                    risk_score,
                    stored_risk_score: indicator.risk_score,
                    enrichments,
                }
            })
            .collect();

        Ok(Self {
            indicators,
            tags: db.get_alert_effective_tags(alert.id)?,
        })
    }

    pub(crate) fn indicator_summary(&self) -> String {
        if self.indicators.is_empty() {
            return "No indicators extracted.".to_string();
        }

        let mut counts = std::collections::BTreeMap::new();
        for indicator in &self.indicators {
            *counts.entry(indicator.type_label()).or_insert(0usize) += 1;
        }
        counts
            .into_iter()
            .map(|(indicator_type, count)| format!("{count} {indicator_type}"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub(crate) fn enrichment_summary(&self) -> String {
        let highlighted = self
            .indicators
            .iter()
            .filter(|indicator| indicator.reputation != "Unknown")
            .map(|indicator| format!("{}: {}", indicator.value, indicator.reputation))
            .collect::<Vec<_>>();
        if highlighted.is_empty() {
            "No enrichment highlights.".to_string()
        } else {
            highlighted.join("\n")
        }
    }

    pub(crate) fn indicators_json(&self) -> Vec<Value> {
        self.indicators
            .iter()
            .map(|indicator| {
                serde_json::json!({
                    "type": indicator.type_label(),
                    "value": indicator.value,
                    "reputation": indicator.reputation,
                    "risk_score": indicator.stored_risk_score,
                })
            })
            .collect()
    }

    pub(crate) fn tags_summary(&self) -> String {
        if self.tags.is_empty() {
            "No tags.".to_string()
        } else {
            self.tags.join(", ")
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct NotificationIndicator {
    pub(crate) indicator_type: sentinel_ioc::IndicatorType,
    pub(crate) value: String,
    pub(crate) reputation: String,
    pub(crate) risk_score: Option<i64>,
    pub(crate) stored_risk_score: Option<i64>,
    pub(crate) enrichments: Vec<NotificationEnrichment>,
}

impl NotificationIndicator {
    fn type_label(&self) -> &'static str {
        indicator_type_label(self.indicator_type)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct NotificationEnrichment {
    pub(crate) provider_name: String,
    pub(crate) provider_type: String,
    pub(crate) reputation: Option<String>,
    pub(crate) verdict: Option<String>,
    pub(crate) score: Option<i64>,
}

/// Resolves a secret reference. The only supported indirection is a whole
/// `env:VAR_NAME` value; everything else is treated as a literal.
pub(crate) fn resolve_secret_value(raw: &str) -> Result<String, DeliveryError> {
    if let Some(var) = raw.strip_prefix("env:") {
        let var = var.trim();
        if var.is_empty() {
            return Err(DeliveryError::permanent(
                None,
                "environment reference must use env:VAR_NAME with a non-empty variable name",
            ));
        }
        return match std::env::var(var) {
            Ok(value) if !value.is_empty() => Ok(value),
            _ => Err(DeliveryError::permanent(
                None,
                format!("Environment variable '{var}' is not set"),
            )),
        };
    }
    Ok(raw.to_string())
}

/// Validates the syntax of `env:VAR_NAME` secret references without resolving
/// them. Literal values are accepted as-is.
pub(crate) fn validate_env_ref_syntax(raw: &str) -> Result<(), String> {
    if let Some(var) = raw.strip_prefix("env:") {
        if var.trim().is_empty() {
            return Err(
                "environment references must use env:VAR_NAME with a non-empty variable name"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Parses an endpoint URL and applies the notification HTTPS policy.
///
/// `http` is only accepted for loopback destinations or when
/// `allow_insecure_http` is explicitly enabled (or the destination does not
/// require credentials). Parse diagnostics are redacted before being returned.
pub(crate) fn validate_endpoint_url(
    raw_url: &str,
    require_https: bool,
    allow_insecure_http: bool,
    label: &str,
) -> Result<url::Url, DeliveryError> {
    let parsed = url::Url::parse(raw_url).map_err(|error| {
        // Only include the URL when redaction actually changed it. Malformed
        // values (including secrets resolved from the environment) are never
        // echoed back into diagnostics.
        let redacted = redact_url_credentials(raw_url);
        let detail = if redacted == raw_url {
            String::new()
        } else {
            format!(" ({redacted})")
        };
        DeliveryError::permanent(None, format!("{label}: invalid URL: {error}{detail}"))
    })?;
    validate_parsed_endpoint_url(&parsed, require_https, allow_insecure_http, label)?;
    Ok(parsed)
}

/// Applies the notification HTTPS policy to an already-parsed endpoint URL.
pub(crate) fn validate_parsed_endpoint_url(
    parsed: &url::Url,
    require_https: bool,
    allow_insecure_http: bool,
    label: &str,
) -> Result<(), DeliveryError> {
    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(DeliveryError::permanent(
                None,
                format!("{label}: unsupported URL scheme '{scheme}'"),
            ));
        }
    }

    let loopback = is_loopback_host(parsed);
    if parsed.scheme() == "http" && require_https && !loopback && !allow_insecure_http {
        return Err(DeliveryError::permanent(
            None,
            format!(
                "{label}: HTTPS is required for this destination; use an https:// URL \
                 (loopback is exempt for testing)"
            ),
        ));
    }

    Ok(())
}

fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

fn enrichment_reputation_label(results: &[crate::db::EnrichmentResultRecord]) -> String {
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
}

pub(crate) fn indicator_type_label(indicator_type: sentinel_ioc::IndicatorType) -> &'static str {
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
    use crate::db::{AlertCreate, FeedCreate, KeywordCreate, TagCreate};
    use crate::types::{Criticality, FeedType};

    #[test]
    fn secret_resolution_supports_literals_and_env_references() {
        assert_eq!(
            resolve_secret_value("literal-value").expect("literal secret"),
            "literal-value"
        );

        std::env::set_var("THREATDECK_TEST_MOD_SECRET", "resolved-value");
        assert_eq!(
            resolve_secret_value("env:THREATDECK_TEST_MOD_SECRET").expect("env secret"),
            "resolved-value"
        );

        let error = resolve_secret_value("env:THREATDECK_TEST_MOD_MISSING").expect_err("missing");
        assert!(!error.retryable);
        assert!(error.message.contains("THREATDECK_TEST_MOD_MISSING"));

        let error = resolve_secret_value("env:   ").expect_err("empty variable name");
        assert!(!error.retryable);

        assert!(validate_env_ref_syntax("env:VALID_NAME").is_ok());
        assert!(validate_env_ref_syntax("env:").is_err());
        assert!(validate_env_ref_syntax("literal").is_ok());
    }

    #[test]
    fn endpoint_policy_requires_https_except_for_loopback_or_opt_in() {
        assert!(validate_endpoint_url("https://example.com/hook", true, false, "test").is_ok());
        assert!(validate_endpoint_url("http://localhost/hook", true, false, "test").is_ok());
        assert!(validate_endpoint_url("http://127.0.0.1/hook", true, false, "test").is_ok());
        assert!(validate_endpoint_url("http://[::1]/hook", true, false, "test").is_ok());
        assert!(validate_endpoint_url("http://example.com/hook", false, false, "test").is_ok());
        assert!(validate_endpoint_url("http://example.com/hook", true, true, "test").is_ok());

        let error = validate_endpoint_url("http://example.com/hook", true, false, "test")
            .expect_err("http");
        assert!(!error.retryable);
        assert!(error.message.contains("HTTPS"));

        let error =
            validate_endpoint_url("ftp://example.com/hook", false, false, "test").expect_err("ftp");
        assert!(!error.retryable);
        assert!(error.message.contains("scheme"));
    }

    #[test]
    fn context_tags_are_sorted_and_deduplicated_across_sources() {
        let db = Db::new_in_memory_for_tests();
        db.init_schema().expect("init schema");

        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Feed".into(),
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
                title: Some("Alert".into()),
                content_snippet: "CVE-2025-0001".into(),
                criticality: Criticality::High,
                content_hash: "hash".into(),
                metadata_json: None,
            })
            .expect("create alert");

        let tag = |name: &str| TagCreate {
            name: name.into(),
            color: "#ffffff".into(),
            description: None,
        };
        let alpha = db.create_tag(&tag("alpha")).expect("create alpha");
        let beta = db.create_tag(&tag("beta")).expect("create beta");
        let zeta = db.create_tag(&tag("zeta")).expect("create zeta");

        db.assign_tag_to_alert(alert_id, alpha)
            .expect("alert alpha");
        db.assign_tag_to_alert(alert_id, zeta).expect("alert zeta");
        db.assign_tag_to_feed(feed_id, beta).expect("feed beta");
        db.assign_tag_to_keyword(keyword_id, alpha)
            .expect("keyword alpha");

        let alert = db.get_alert(alert_id).unwrap().expect("alert");
        let feed = db.get_feed(feed_id).unwrap().expect("feed");
        let keyword = db.get_keyword(keyword_id).unwrap().expect("keyword");
        let context = AlertNotificationContext::from_db(&db, &alert, &feed, &keyword)
            .expect("load notification context");
        assert_eq!(context.tags, vec!["alpha", "beta", "zeta"]);
        assert_eq!(context.tags_summary(), "alpha, beta, zeta");
        assert!(context.indicators.is_empty());
    }
}
