use crate::types::*;
use std::borrow::Cow;

fn redact_if_enabled<'a>(value: &'a str, redact: bool) -> Cow<'a, str> {
    if redact {
        Cow::Owned(redact_sensitive(value))
    } else {
        Cow::Borrowed(value)
    }
}

pub fn render_alert_report(report: &AlertReport, options: &ReportExportOptions) -> String {
    let mut out = String::new();
    let redact = options.redact_secrets;

    out.push_str(&format!(
        "# ThreatDeck Alert Report: {}\n\n",
        escape_markdown_inline(&redact_if_enabled(&report.title, redact))
    ));

    out.push_str(
        "> **Handling Notice:** This report may contain sensitive threat intelligence, internal triage notes, indicators, and source metadata. Share only with appropriate recipients.\n\n",
    );

    out.push_str("## Summary\n\n");
    out.push_str("| Field | Value |\n");
    out.push_str("|---|---|\n");
    out.push_str(&format!("| Alert ID | {} |\n", report.alert_id));
    out.push_str(&format!(
        "| Criticality | {} |\n",
        escape_table_cell(&redact_if_enabled(&report.criticality, redact))
    ));
    if let Some(severity) = &report.severity {
        out.push_str(&format!(
            "| Severity | {} |\n",
            escape_table_cell(&redact_if_enabled(severity, redact))
        ));
    }
    if let Some(score) = report.confidence_score {
        out.push_str(&format!("| Confidence | {} |\n", score));
    }
    out.push_str(&format!(
        "| Status | {} |\n",
        escape_table_cell(&redact_if_enabled(&report.status, redact))
    ));
    out.push_str(&format!(
        "| Disposition | {} |\n",
        escape_table_cell(&redact_if_enabled(&report.disposition, redact))
    ));
    if let Some(owner) = &report.owner {
        out.push_str(&format!(
            "| Owner | {} |\n",
            escape_table_cell(&redact_if_enabled(owner, redact))
        ));
    }
    out.push_str(&format!(
        "| Detected | {} |\n",
        escape_table_cell(&redact_if_enabled(&report.detected_at, redact))
    ));
    out.push_str(&format!(
        "| Generated | {} |\n",
        escape_table_cell(&redact_if_enabled(&report.generated_at, redact))
    ));
    out.push('\n');

    out.push_str("## Source\n\n");
    out.push_str("| Field | Value |\n");
    out.push_str("|---|---|\n");
    out.push_str(&format!(
        "| Feed | {} |\n",
        escape_table_cell(&redact_if_enabled(&report.feed.name, redact))
    ));
    out.push_str(&format!(
        "| Feed Type | {} |\n",
        escape_table_cell(&redact_if_enabled(&report.feed.feed_type, redact))
    ));
    out.push_str(&format!(
        "| Feed URL | {} |\n",
        escape_table_cell(&redact_if_enabled(&report.feed.url, redact))
    ));
    out.push_str(&format!(
        "| Keyword | {} |\n",
        escape_table_cell(&redact_if_enabled(&report.keyword.pattern, redact))
    ));
    if let Some(url) = &report.source_url {
        out.push_str(&format!(
            "| Source URL | {} |\n",
            escape_table_cell(&redact_if_enabled(url, redact))
        ));
    }
    out.push('\n');

    if let Some(snippet) = &report.snippet {
        out.push_str("## Alert Snippet\n\n");
        out.push_str(&format!(
            "> {}\n\n",
            redact_if_enabled(snippet, redact).replace('\n', " ")
        ));
    }

    if options.include_tags && !report.tags.is_empty() {
        out.push_str("## Tags\n\n");
        for tag in &report.tags {
            out.push_str(&format!("- {}\n", redact_if_enabled(&tag.name, redact)));
        }
        out.push('\n');
    }

    if options.include_iocs && !report.indicators.is_empty() {
        out.push_str("## Indicators\n\n");
        out.push_str("| Type | Value | Reputation | Risk |\n");
        out.push_str("|---|---|---|---|\n");
        for indicator in &report.indicators {
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                escape_table_cell(&redact_if_enabled(&indicator.indicator_type, redact)),
                escape_table_cell(&redact_if_enabled(&indicator.normalized_value, redact)),
                escape_table_cell(&redact_if_enabled(
                    indicator.reputation.as_deref().unwrap_or("Unknown"),
                    redact
                )),
                indicator
                    .risk_score
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".to_string())
            ));
        }
        out.push('\n');
    }

    if options.include_enrichment && !report.enrichment.is_empty() {
        out.push_str("## Enrichment\n\n");
        for result in &report.enrichment {
            out.push_str(&format!(
                "### {}\n\n",
                escape_markdown_inline(&redact_if_enabled(&result.provider, redact))
            ));
            out.push_str("| Provider | Verdict | Summary |\n");
            out.push_str("|---|---|---|\n");
            out.push_str(&format!(
                "| {} | {} | {} |\n\n",
                escape_table_cell(&redact_if_enabled(&result.provider, redact)),
                escape_table_cell(&redact_if_enabled(
                    result.verdict.as_deref().unwrap_or("-"),
                    redact
                )),
                escape_table_cell(&redact_if_enabled(
                    result.summary.as_deref().unwrap_or("-"),
                    redact
                )),
            ));
        }
    }

    if let Some(notes) = &report.triage_notes {
        out.push_str("## Triage Notes\n\n");
        out.push_str(&format!("{}\n\n", redact_if_enabled(notes, redact)));
    }

    if options.include_triage_history && !report.triage_history.is_empty() {
        out.push_str("## Triage History\n\n");
        out.push_str("| Time | Event | Old | New | Actor | Note |\n");
        out.push_str("|---|---|---|---|---|---|\n");
        for event in &report.triage_history {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                escape_table_cell(&redact_if_enabled(&event.time, redact)),
                escape_table_cell(&redact_if_enabled(&event.event_type, redact)),
                escape_table_cell(&redact_if_enabled(
                    event.old_value.as_deref().unwrap_or(""),
                    redact
                )),
                escape_table_cell(&redact_if_enabled(
                    event.new_value.as_deref().unwrap_or(""),
                    redact
                )),
                escape_table_cell(&redact_if_enabled(
                    event.actor.as_deref().unwrap_or(""),
                    redact
                )),
                escape_table_cell(&redact_if_enabled(
                    event.note.as_deref().unwrap_or(""),
                    redact
                )),
            ));
        }
        out.push('\n');
    }

    if options.include_metadata && !report.metadata.is_null() {
        out.push_str("## Metadata\n\n");
        out.push_str("```json\n");
        let metadata = serde_json::to_string_pretty(&report.metadata).unwrap_or_default();
        out.push_str(&redact_if_enabled(&metadata, redact));
        out.push_str("\n```\n\n");
    }

    if options.include_raw_content {
        if let Some(raw) = &report.raw_content {
            out.push_str("## Raw Content\n\n");
            out.push_str("```\n");
            out.push_str(&redact_if_enabled(raw, redact));
            out.push_str("\n```\n\n");
        }
    }

    out
}

pub fn render_alert_collection_report(report: &AlertCollectionReport) -> String {
    let mut out = String::new();

    out.push_str(&format!(
        "# {}\n\n",
        escape_markdown_inline(&redact_sensitive(&report.title))
    ));

    out.push_str(
        "> **Handling Notice:** This report may contain sensitive threat intelligence, internal triage notes, indicators, and source metadata. Share only with appropriate recipients.\n\n",
    );

    if !report.filter_summary.is_empty() {
        out.push_str("## Filter Summary\n\n");
        for filter in &report.filter_summary {
            out.push_str(&format!("- {}\n", redact_sensitive(filter)));
        }
        out.push('\n');
    }

    out.push_str("## Statistics\n\n");
    out.push_str(&format!("**Total Alerts:** {}\n\n", report.total_alerts));

    if !report.counts_by_criticality.is_empty() {
        out.push_str("### Criticality Counts\n\n");
        out.push_str("| Criticality | Count |\n");
        out.push_str("|---|---|\n");
        for count in &report.counts_by_criticality {
            out.push_str(&format!(
                "| {} | {} |\n",
                escape_table_cell(&redact_sensitive(&count.label)),
                count.count
            ));
        }
        out.push('\n');
    }

    if !report.counts_by_status.is_empty() {
        out.push_str("### Status Counts\n\n");
        out.push_str("| Status | Count |\n");
        out.push_str("|---|---|\n");
        for count in &report.counts_by_status {
            out.push_str(&format!(
                "| {} | {} |\n",
                escape_table_cell(&redact_sensitive(&count.label)),
                count.count
            ));
        }
        out.push('\n');
    }

    if !report.alerts.is_empty() {
        out.push_str("## Alerts\n\n");
        out.push_str("| ID | Title | Criticality | Status | Detected | Feed | Keyword |\n");
        out.push_str("|---|---|---|---|---|---|---|\n");
        for alert in &report.alerts {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                alert.alert_id,
                escape_table_cell(&redact_sensitive(&alert.title)),
                escape_table_cell(&redact_sensitive(&alert.criticality)),
                escape_table_cell(&redact_sensitive(&alert.status)),
                escape_table_cell(&redact_sensitive(&alert.detected_at)),
                escape_table_cell(&redact_sensitive(&alert.feed_name)),
                escape_table_cell(&redact_sensitive(&alert.keyword_pattern)),
            ));
        }
        out.push('\n');
    }

    out
}

pub fn render_feed_health_report(report: &FeedHealthReport) -> String {
    let mut out = String::new();

    out.push_str("# ThreatDeck Feed Health Report\n\n");

    out.push_str(
        "> **Handling Notice:** This report may contain sensitive threat intelligence, internal triage notes, indicators, and source metadata. Share only with appropriate recipients.\n\n",
    );

    out.push_str("## Summary\n\n");
    out.push_str(&format!("**Total Feeds:** {}\n\n", report.total_feeds));

    out.push_str("| Status | Count |\n");
    out.push_str("|---|---|\n");
    out.push_str(&format!("| Healthy | {} |\n", report.healthy_feeds));
    out.push_str(&format!("| Warning | {} |\n", report.warning_feeds));
    out.push_str(&format!("| Error | {} |\n", report.error_feeds));
    out.push_str(&format!("| Disabled | {} |\n", report.disabled_feeds));
    out.push('\n');

    if !report.feeds.is_empty() {
        out.push_str("## Feed Health Details\n\n");
        out.push_str(
            "| Feed | Type | Status | Failures | Last Fetch | Last Success | Last Error |\n",
        );
        out.push_str("|---|---|---|---|---|---|---|\n");
        for feed in &report.feeds {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                escape_table_cell(&redact_sensitive(&feed.name)),
                escape_table_cell(&redact_sensitive(&feed.feed_type)),
                escape_table_cell(&redact_sensitive(&feed.status)),
                feed.consecutive_failures,
                escape_table_cell(&redact_sensitive(
                    feed.last_fetch_at.as_deref().unwrap_or("-")
                )),
                escape_table_cell(&redact_sensitive(
                    feed.last_success_at.as_deref().unwrap_or("-")
                )),
                escape_table_cell(&redact_sensitive(feed.last_error.as_deref().unwrap_or("-"))),
            ));
        }
        out.push('\n');
    }

    out
}

pub fn render_daily_summary_report(report: &DailySummaryReport) -> String {
    let mut out = String::new();

    out.push_str(&format!(
        "# ThreatDeck Daily Summary Report: {}\n\n",
        escape_markdown_inline(&redact_sensitive(&report.date))
    ));

    out.push_str(
        "> **Handling Notice:** This report may contain sensitive threat intelligence, internal triage notes, indicators, and source metadata. Share only with appropriate recipients.\n\n",
    );

    out.push_str("## Executive Summary\n\n");
    out.push_str(&format!("- **Total Alerts:** {}\n", report.alert_count));
    out.push_str(&format!("- **Unread Alerts:** {}\n", report.unread_count));
    out.push_str(&format!(
        "- **Critical Alerts:** {}\n",
        report.critical_count
    ));
    out.push_str(&format!("- **High Alerts:** {}\n", report.high_count));
    out.push_str(&format!("- **Feeds Checked:** {}\n", report.feeds_checked));
    out.push_str(&format!("- **Failed Feeds:** {}\n\n", report.failed_feeds));

    if !report.top_keywords.is_empty() {
        out.push_str("## Top Keywords\n\n");
        out.push_str("| Keyword | Count |\n");
        out.push_str("|---|---|\n");
        for kw in &report.top_keywords {
            out.push_str(&format!(
                "| {} | {} |\n",
                escape_table_cell(&redact_sensitive(&kw.label)),
                kw.count
            ));
        }
        out.push('\n');
    }

    if !report.top_feeds.is_empty() {
        out.push_str("## Top Feeds\n\n");
        out.push_str("| Feed | Count |\n");
        out.push_str("|---|---|\n");
        for feed in &report.top_feeds {
            out.push_str(&format!(
                "| {} | {} |\n",
                escape_table_cell(&redact_sensitive(&feed.label)),
                feed.count
            ));
        }
        out.push('\n');
    }

    if !report.alerts.is_empty() {
        out.push_str("## Critical Alerts\n\n");
        out.push_str("| ID | Title | Criticality | Status | Detected | Feed | Keyword |\n");
        out.push_str("|---|---|---|---|---|---|---|\n");
        for alert in &report.alerts {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                alert.alert_id,
                escape_table_cell(&redact_sensitive(&alert.title)),
                escape_table_cell(&redact_sensitive(&alert.criticality)),
                escape_table_cell(&redact_sensitive(&alert.status)),
                escape_table_cell(&redact_sensitive(&alert.detected_at)),
                escape_table_cell(&redact_sensitive(&alert.feed_name)),
                escape_table_cell(&redact_sensitive(&alert.keyword_pattern)),
            ));
        }
        out.push('\n');
    }

    out
}

pub fn escape_table_cell(input: &str) -> String {
    input
        .replace('|', "\\|")
        .replace('\n', " ")
        .replace('\r', "")
}

pub fn fenced_code_block(language: Option<&str>, input: &str) -> String {
    let lang = language.unwrap_or("");
    format!("```{lang}\n{input}\n```\n")
}

/// Patterns applied by [`redact_sensitive`], compiled once per process.
static REDACTION_PATTERNS: std::sync::LazyLock<Vec<(regex::Regex, &'static str)>> =
    std::sync::LazyLock::new(|| {
        vec![
            // Bearer credentials, including a bare `Bearer <token>` mention.
            (
                regex::Regex::new(r"(?i)(\bbearer\s+)\S+").unwrap(),
                "${1}***REDACTED***",
            ),
            // URL userinfo credentials: scheme://user:password@host
            (
                regex::Regex::new(r"(?i)(://[^/\s:@]+:)[^/\s@]+@").unwrap(),
                "${1}***REDACTED***@",
            ),
            // Sensitive URL query parameters.
            (
                regex::Regex::new(
                    r"(?i)([?&](?:api[_-]?key|apikey|apitoken|access[_-]?key|accesskey|access[_-]?token|auth[_-]?key|authkey|auth[_-]?token|bearer|credential|jwt|token|key|secret|password|passwd|pwd|auth|signature|sig|session[_-]?id|sessionid|session|x[_-]amz[_-]signature|x[_-]amz[_-]security[_-]token)=)[^&\s#]+",
                )
                .unwrap(),
                "${1}***REDACTED***",
            ),
            // key=value and JSON "key": "value" secret assignments.
            (
                regex::Regex::new(
                    r#"(?i)((?:api[_-]?key|apikey|apitoken|access[_-]?key|accesskey|access[_-]?token|auth[_-]?key|authkey|auth[_-]?token|authorization|bearer|credential|jwt|token|secret|password|passwd|pwd|sig|signature|session[_-]?id|sessionid|session|client[_-]?secret|private[_-]?key|x[_-]amz[_-]signature|x[_-]amz[_-]security[_-]?token)["']?\s*[:=]\s*"?)[^"\s,;&}]+"#,
                )
                .unwrap(),
                "${1}***REDACTED***",
            ),
        ]
    });

pub fn redact_sensitive(input: &str) -> String {
    let mut result = input.to_string();
    for (pattern, replacement) in REDACTION_PATTERNS.iter() {
        result = pattern.replace_all(&result, *replacement).to_string();
    }
    result
}

/// Escapes content that is rendered as a single logical Markdown line.
///
/// Newlines and carriage returns are collapsed to spaces so untrusted input
/// cannot forge headings or table rows, C0/DEL control characters are
/// stripped, HTML angle brackets are entity-encoded, and Markdown
/// metacharacters are backslash-escaped.
pub fn escape_markdown_inline(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\r' | '\n' => out.push(' '),
            '\u{0}'..='\u{1f}' | '\u{7f}' => {}
            '\\' | '[' | ']' | '(' | ')' | '`' | '#' | '*' | '_' | '|' | '!' => {
                out.push('\\');
                out.push(ch);
            }
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_escape_table_cell() {
        assert_eq!(escape_table_cell("hello|world"), "hello\\|world");
        assert_eq!(escape_table_cell("hello\nworld"), "hello world");
        assert_eq!(escape_table_cell("hello\r\nworld"), "hello world");
    }

    #[test]
    fn test_fenced_code_block() {
        let block = fenced_code_block(Some("json"), "{\"key\": \"value\"}");
        assert!(block.starts_with("```json\n"));
        assert!(block.ends_with("\n```\n"));
    }

    #[test]
    fn test_redact_sensitive() {
        let input = "api_key=secret123\nAuthorization: Bearer token456";
        let redacted = redact_sensitive(input);
        assert!(!redacted.contains("secret123"));
        assert!(!redacted.contains("token456"));
        assert!(redacted.contains("***REDACTED***"));
    }

    #[test]
    fn test_redact_sensitive_covers_json_urls_and_query_params() {
        let input = concat!(
            "{\"token\": \"json-secret\", \"password\": \"pw-secret\"}\n",
            "https://user:userinfo-secret@example.invalid/path\n",
            "https://example.invalid/check?api_key=query-secret&key=key-secret\n",
            "auth_key=auth-secret secret=s3cr3t access_token=access-secret"
        );
        let redacted = redact_sensitive(input);

        for secret in [
            "json-secret",
            "pw-secret",
            "userinfo-secret",
            "query-secret",
            "key-secret",
            "auth-secret",
            "s3cr3t",
            "access-secret",
        ] {
            assert!(!redacted.contains(secret), "{secret} leaked in {redacted}");
        }
        assert!(redacted.contains("***REDACTED***"));
        assert!(redacted.contains("https://user:***REDACTED***@example.invalid/path"));
        assert!(redacted.contains("?api_key=***REDACTED***"));
    }

    #[test]
    fn test_redact_sensitive_covers_extended_query_keys() {
        let input = "https://example.invalid/feed?X-Amz-Signature=SECRET_SIG&session=SECRET_SESS&authkey=SECRET_AK&ok=1";
        let redacted = redact_sensitive(input);

        for secret in ["SECRET_SIG", "SECRET_SESS", "SECRET_AK"] {
            assert!(!redacted.contains(secret), "{secret} leaked in {redacted}");
        }
        assert!(
            redacted.contains("X-Amz-Signature=***REDACTED***"),
            "signature was not redacted: {redacted}"
        );
        assert!(
            redacted.contains("session=***REDACTED***"),
            "session was not redacted: {redacted}"
        );
        assert!(
            redacted.contains("authkey=***REDACTED***"),
            "authkey was not redacted: {redacted}"
        );
        assert!(
            redacted.contains("ok=1"),
            "benign query parameter dropped: {redacted}"
        );
    }

    #[test]
    fn test_escape_markdown_inline() {
        assert_eq!(
            escape_markdown_inline("a\nb\r\nc"),
            "a b  c",
            "newlines must collapse to spaces"
        );
        assert_eq!(escape_markdown_inline("a\u{0}b\u{7f}c"), "abc");
        assert_eq!(
            escape_markdown_inline("# [x](y) `z` *w* _v_ | ! \\"),
            "\\# \\[x\\]\\(y\\) \\`z\\` \\*w\\* \\_v\\_ \\| \\! \\\\"
        );
        assert_eq!(escape_markdown_inline("<img src=x>"), "&lt;img src=x&gt;");
    }

    fn alert_report() -> AlertReport {
        AlertReport {
            alert_id: 1,
            title: "Test Alert".into(),
            summary: None,
            criticality: "high".into(),
            severity: Some("high".into()),
            confidence_score: Some(80),
            status: "new".into(),
            disposition: "open".into(),
            owner: Some("analyst".into()),
            detected_at: "2026-01-01T00:00:00Z".into(),
            feed: ReportFeedSummary {
                feed_id: 1,
                name: "feed".into(),
                feed_type: "rss".into(),
                url: "https://feed.example.invalid/rss".into(),
            },
            keyword: ReportKeywordSummary {
                keyword_id: 1,
                pattern: "kev".into(),
                match_type: "contains".into(),
                criticality: "high".into(),
            },
            tags: vec![ReportTag {
                name: "tag".into(),
                color: "#ffffff".into(),
            }],
            snippet: None,
            source_url: None,
            triage_notes: None,
            triage_history: Vec::new(),
            indicators: Vec::new(),
            enrichment: Vec::new(),
            metadata: serde_json::Value::Null,
            raw_content: None,
            generated_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn alert_report_redacts_secrets_only_when_enabled() {
        let mut report = alert_report();
        report.snippet = Some("api_key=DUMMY_SNIPPET_SECRET".into());
        report.triage_notes = Some("password=DUMMY_NOTE_SECRET".into());
        report.metadata = serde_json::json!({ "token": "DUMMY_METADATA_SECRET" });

        let secrets = [
            "DUMMY_SNIPPET_SECRET",
            "DUMMY_NOTE_SECRET",
            "DUMMY_METADATA_SECRET",
        ];

        let redacted = render_alert_report(
            &report,
            &ReportExportOptions {
                redact_secrets: true,
                ..Default::default()
            },
        );
        for secret in secrets {
            assert!(!redacted.contains(secret), "{secret} leaked: {redacted}");
        }

        let retained = render_alert_report(
            &report,
            &ReportExportOptions {
                redact_secrets: false,
                ..Default::default()
            },
        );
        for secret in secrets {
            assert!(retained.contains(secret), "{secret} missing: {retained}");
        }
    }

    #[test]
    fn alert_title_cannot_inject_markdown_or_html() {
        let mut report = alert_report();
        report.title = "Dummy title\n\n## Forged section\n\nForged report text".into();
        let output = render_alert_report(&report, &ReportExportOptions::default());

        assert!(!output.contains("\n\n## Forged section"));
        assert!(output.contains("Dummy title  \\#\\# Forged section"));

        report.title = "<img src=https://evil.invalid/x>".into();
        let output = render_alert_report(&report, &ReportExportOptions::default());
        assert!(!output.contains("<img"));
        assert!(output.contains("&lt;img"));
    }

    #[test]
    fn collection_and_summary_renderers_redact_titles() {
        let collection = AlertCollectionReport {
            title: "Collection token=DUMMY_COLLECTION_SECRET".into(),
            description: None,
            generated_at: "2026-01-01T00:00:00Z".into(),
            filter_summary: vec!["filter api_key=DUMMY_FILTER_SECRET".into()],
            total_alerts: 1,
            counts_by_criticality: vec![ReportCount {
                label: "high".into(),
                count: 1,
            }],
            counts_by_status: Vec::new(),
            alerts: vec![AlertReportSummary {
                alert_id: 1,
                title: "alert token=DUMMY_ALERT_SECRET".into(),
                criticality: "high".into(),
                status: "new".into(),
                detected_at: "2026-01-01T00:00:00Z".into(),
                feed_name: "feed".into(),
                keyword_pattern: "kev".into(),
            }],
        };
        let rendered = render_alert_collection_report(&collection);
        for secret in [
            "DUMMY_COLLECTION_SECRET",
            "DUMMY_FILTER_SECRET",
            "DUMMY_ALERT_SECRET",
        ] {
            assert!(!rendered.contains(secret), "{secret} leaked: {rendered}");
        }

        let daily = DailySummaryReport {
            date: "2026-01-01".into(),
            generated_at: "2026-01-01T00:00:00Z".into(),
            alert_count: 1,
            unread_count: 0,
            critical_count: 0,
            high_count: 1,
            feeds_checked: 1,
            failed_feeds: 0,
            top_keywords: vec![ReportCount {
                label: "secret=DUMMY_KEYWORD_SECRET".into(),
                count: 1,
            }],
            top_feeds: vec![ReportCount {
                label: "feed".into(),
                count: 1,
            }],
            alerts: Vec::new(),
        };
        let rendered = render_daily_summary_report(&daily);
        assert!(!rendered.contains("DUMMY_KEYWORD_SECRET"), "{rendered}");
    }
}
