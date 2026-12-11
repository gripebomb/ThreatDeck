pub mod api;
pub mod diagnostics;
pub mod onion;
pub mod rss;
pub mod utils;
pub mod web;

use crate::config::TlsTrustStore;
use crate::types::{ApiTemplate, Feed, FeedResult, FeedType};
use anyhow::Result;

pub trait FeedFetcher {
    fn fetch(&self, feed: &Feed, tls_trust_store: TlsTrustStore) -> Result<FeedResult>;
}

pub struct FeedManager;

pub struct FeedFetchOutcome {
    pub result: Option<FeedResult>,
    pub attempt: diagnostics::FetchAttempt,
}

impl FeedManager {
    pub fn fetch_feed(
        feed: &Feed,
        template: Option<ApiTemplate>,
        tls_trust_store: TlsTrustStore,
    ) -> Result<FeedResult> {
        let fetcher: Box<dyn FeedFetcher> = match feed.feed_type {
            FeedType::Api => Box::new(api::ApiFetcher::new(template)),
            FeedType::Rss => Box::new(rss::RssFetcher),
            FeedType::Website => Box::new(web::WebFetcher),
            FeedType::Onion => Box::new(onion::OnionFetcher),
        };
        fetcher.fetch(feed, tls_trust_store)
    }

    pub fn run_fetch_attempt(
        feed: &Feed,
        template: Option<ApiTemplate>,
        tls_trust_store: TlsTrustStore,
    ) -> FeedFetchOutcome {
        let started = std::time::Instant::now();
        if !has_http_or_https_scheme(&feed.url) {
            return Self::invalid_url_outcome(
                feed,
                "Feed URL is invalid",
                started.elapsed().as_millis(),
            );
        }
        if feed_has_credentials(feed) && !has_https_scheme(&feed.url) {
            return Self::invalid_url_outcome(
                feed,
                "Feeds with API keys or custom headers require an https:// URL",
                started.elapsed().as_millis(),
            );
        }

        match Self::fetch_feed(feed, template, tls_trust_store) {
            Ok(result) => {
                let elapsed_ms = started.elapsed().as_millis();
                FeedFetchOutcome {
                    attempt: diagnostics::FetchAttempt {
                        id: None,
                        feed_id: Some(feed.id),
                        attempted_at: None,
                        success: true,
                        url: diagnostics::redact_url_credentials(&feed.url),
                        final_url: None,
                        http_status: None,
                        elapsed_ms,
                        diagnostic: None,
                        items_seen: Some(result.items.len()),
                        items_new: None,
                    },
                    result: Some(result),
                }
            }
            Err(error) => {
                let elapsed_ms = started.elapsed().as_millis();
                let diagnostic = diagnostics::classify_anyhow_error(&feed.url, &error, elapsed_ms);
                FeedFetchOutcome {
                    result: None,
                    attempt: diagnostics::FetchAttempt {
                        id: None,
                        feed_id: Some(feed.id),
                        attempted_at: None,
                        success: false,
                        url: diagnostics::redact_url_credentials(&feed.url),
                        final_url: None,
                        http_status: diagnostic.http_status,
                        elapsed_ms,
                        diagnostic: Some(diagnostic),
                        items_seen: None,
                        items_new: None,
                    },
                }
            }
        }
    }

    fn invalid_url_outcome(feed: &Feed, summary: &str, elapsed_ms: u128) -> FeedFetchOutcome {
        let diagnostic = diagnostics::FetchDiagnostic {
            phase: diagnostics::FetchFailurePhase::UrlValidation,
            kind: diagnostics::FetchFailureKind::InvalidUrl,
            summary: diagnostics::redact_diagnostic_text(summary),
            detail: Some(diagnostics::redact_url_credentials(&feed.url)),
            http_status: None,
            url: diagnostics::redact_url_credentials(&feed.url),
            final_url: None,
            elapsed_ms,
        };
        FeedFetchOutcome {
            result: None,
            attempt: diagnostics::FetchAttempt {
                id: None,
                feed_id: Some(feed.id),
                attempted_at: None,
                success: false,
                url: diagnostics::redact_url_credentials(&feed.url),
                final_url: None,
                http_status: None,
                elapsed_ms,
                diagnostic: Some(diagnostic),
                items_seen: None,
                items_new: None,
            },
        }
    }
}

/// Returns `true` when a feed carries credentials that must never travel over
/// cleartext HTTP.
pub fn feed_has_credentials(feed: &Feed) -> bool {
    let has_api_key = feed
        .api_key
        .as_deref()
        .is_some_and(|key| !key.trim().is_empty());

    let has_custom_headers = feed.custom_headers.as_deref().is_some_and(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "{}" {
            return false;
        }
        match serde_json::from_str::<serde_json::Value>(trimmed) {
            Ok(serde_json::Value::Object(headers)) => !headers.is_empty(),
            Ok(serde_json::Value::Null) => false,
            Ok(_) => true,
            Err(_) => true,
        }
    });

    has_api_key || has_custom_headers
}

/// Returns `true` when `url` starts with `http://` or `https://`, ignoring
/// ASCII case so `HTTPS://` is recognized.
pub(crate) fn has_http_or_https_scheme(url: &str) -> bool {
    has_ascii_case_insensitive_prefix(url, "http://")
        || has_ascii_case_insensitive_prefix(url, "https://")
}

/// Returns `true` when `url` starts with `https://`, ignoring ASCII case.
pub(crate) fn has_https_scheme(url: &str) -> bool {
    has_ascii_case_insensitive_prefix(url, "https://")
}

fn has_ascii_case_insensitive_prefix(value: &str, prefix: &str) -> bool {
    value
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|bytes| bytes.eq_ignore_ascii_case(prefix.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::diagnostics::{FetchFailureKind, FetchFailurePhase};
    use crate::http::test_support::{
        response, spawn_one_shot_server, test_feed, UntouchedListener,
    };

    #[test]
    fn run_fetch_attempt_classifies_invalid_url_without_network() {
        let feed = Feed {
            id: 42,
            name: "Bad".into(),
            url: "not a url".into(),
            feed_type: FeedType::Rss,
            enabled: true,
            interval_secs: 300,
            last_fetch_at: None,
            last_fetch_success_at: None,
            last_fetch_failed_at: None,
            last_error: None,
            last_failure_phase: None,
            last_failure_kind: None,
            last_http_status: None,
            consecutive_failures: 0,
            content_hash: None,
            created_at: chrono::Utc::now(),
            api_template_id: None,
            api_key: None,
            custom_headers: None,
            tor_proxy: None,
        };

        let outcome =
            FeedManager::run_fetch_attempt(&feed, None, crate::config::TlsTrustStore::Bundled);
        assert!(outcome.result.is_none());
        let diagnostic = outcome.attempt.diagnostic.unwrap();
        assert_eq!(diagnostic.phase, FetchFailurePhase::UrlValidation);
        assert_eq!(diagnostic.kind, FetchFailureKind::InvalidUrl);
    }

    #[test]
    fn feed_has_credentials_detects_non_empty_keys_and_headers() {
        let mut feed = test_feed(FeedType::Rss, "https://example.test/feed.xml");
        assert!(!feed_has_credentials(&feed));

        feed.api_key = Some("   ".to_string());
        assert!(!feed_has_credentials(&feed));

        feed.api_key = Some("secret".to_string());
        assert!(feed_has_credentials(&feed));

        feed.api_key = None;
        feed.custom_headers = Some("{}".to_string());
        assert!(!feed_has_credentials(&feed));

        feed.custom_headers = Some(r#"{"X-Api-Key":"secret"}"#.to_string());
        assert!(feed_has_credentials(&feed));

        feed.custom_headers = Some("not-json-but-configured".to_string());
        assert!(feed_has_credentials(&feed));
    }

    #[test]
    fn scheme_checks_are_ascii_case_insensitive() {
        assert!(has_http_or_https_scheme("HTTPS://example.test/feed.xml"));
        assert!(has_http_or_https_scheme("HtTp://example.test/feed.xml"));
        assert!(has_https_scheme("HTTPS://example.test/feed.xml"));
        assert!(!has_https_scheme("http://example.test/feed.xml"));
        assert!(!has_http_or_https_scheme("ftp://example.test/feed.xml"));
    }

    #[test]
    fn run_fetch_attempt_refuses_cleartext_credentials_without_connecting() {
        let listener = UntouchedListener::bind();
        let mut feed = test_feed(FeedType::Api, &listener.url("/api"));
        feed.custom_headers = Some(r#"{"X-Api-Key":"secret"}"#.to_string());

        let outcome =
            FeedManager::run_fetch_attempt(&feed, None, crate::config::TlsTrustStore::Bundled);

        assert!(outcome.result.is_none());
        let diagnostic = outcome.attempt.diagnostic.expect("diagnostic");
        assert_eq!(diagnostic.phase, FetchFailurePhase::UrlValidation);
        assert_eq!(diagnostic.kind, FetchFailureKind::InvalidUrl);
        assert!(
            diagnostic.summary.contains("https://"),
            "summary should explain the HTTPS requirement: {}",
            diagnostic.summary
        );
        listener.assert_no_connection();
    }

    #[test]
    fn run_fetch_attempt_redacts_credentials_in_attempt_and_diagnostic() {
        let mut feed = test_feed(
            FeedType::Rss,
            "http://user:DUMMY_PASSWORD@example.invalid/feed?api_key=DUMMY_KEY&format=json",
        );
        feed.api_key = Some("configured".to_string());

        let outcome =
            FeedManager::run_fetch_attempt(&feed, None, crate::config::TlsTrustStore::Bundled);

        assert!(outcome.result.is_none());
        let attempt = outcome.attempt;
        let diagnostic = attempt.diagnostic.expect("diagnostic");

        assert!(
            !attempt.url.contains("DUMMY_PASSWORD") && !attempt.url.contains("DUMMY_KEY"),
            "attempt URL leaked credentials: {}",
            attempt.url
        );
        assert!(attempt.url.contains("example.invalid/feed"));
        assert!(attempt.url.contains("format=json"));

        let detail = diagnostic.detail.expect("diagnostic detail");
        assert!(
            !detail.contains("DUMMY_PASSWORD") && !detail.contains("DUMMY_KEY"),
            "diagnostic detail leaked credentials: {detail}"
        );
        assert!(
            !diagnostic.url.contains("DUMMY_PASSWORD") && !diagnostic.url.contains("DUMMY_KEY"),
            "diagnostic URL leaked credentials: {}",
            diagnostic.url
        );
        assert!(detail.contains("format=json"));
    }

    #[test]
    fn run_fetch_attempt_allows_cleartext_without_credentials() {
        let body = r#"<?xml version="1.0"?><rss version="2.0"><channel>
            <title>Test</title><link>http://127.0.0.1/</link><description>d</description>
            <item><title>Item</title><link>http://127.0.0.1/i</link><description>d</description></item>
        </channel></rss>"#;
        let (addr, server) = spawn_one_shot_server(response("200 OK", &[], body));

        let feed = test_feed(FeedType::Rss, &format!("http://{addr}/feed.xml"));
        let outcome =
            FeedManager::run_fetch_attempt(&feed, None, crate::config::TlsTrustStore::Bundled);

        assert!(outcome.attempt.success);
        assert_eq!(outcome.result.expect("feed result").items.len(), 1);
        server.join().expect("RSS response server thread");
    }

    #[test]
    fn run_fetch_attempt_surfaces_redirect_refusal_without_following() {
        let guarded = UntouchedListener::bind();
        let location = guarded.url("/steal");
        let (addr, server) = spawn_one_shot_server(response(
            "302 Found",
            &[("Location", location.as_str())],
            "",
        ));

        let feed = test_feed(FeedType::Rss, &format!("http://{addr}/feed.xml"));
        let outcome =
            FeedManager::run_fetch_attempt(&feed, None, crate::config::TlsTrustStore::Bundled);

        assert!(outcome.result.is_none());
        let diagnostic = outcome.attempt.diagnostic.expect("diagnostic");
        assert_eq!(diagnostic.phase, FetchFailurePhase::Redirect);
        assert_eq!(diagnostic.kind, FetchFailureKind::RedirectRefused);
        assert_eq!(diagnostic.http_status, Some(302));
        guarded.assert_no_connection();
        server.join().expect("redirect server thread");
    }
}
