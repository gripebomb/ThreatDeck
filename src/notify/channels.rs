//! Webhook and Discord transports, plus notification configuration validation
//! and starter templates.

use super::{
    resolve_secret_value, validate_endpoint_url, validate_env_ref_syntax,
    validate_parsed_endpoint_url, AlertNotificationContext,
};
use crate::config::TlsTrustStore;
use crate::feed::diagnostics::{redact_diagnostic_text, redact_url_credentials};
use crate::types::{
    Alert, Criticality, DeliveryTriggerKind, DiscordConfig, EmailConfig, Feed, Keyword,
    NotificationChannel, NotificationConfig, WebhookConfig,
};
use lettre::message::Mailbox;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

const DISCORD_TITLE_MAX: usize = 256;
const DISCORD_DESCRIPTION_MAX: usize = 4096;
const DISCORD_FIELD_NAME_MAX: usize = 256;
const DISCORD_FIELD_VALUE_MAX: usize = 1024;
const DISCORD_EMBED_TOTAL_MAX: usize = 6000;
const DISCORD_CONTENT_MAX: usize = 2000;

/// Successful transport outcome. HTTP channels report the response status;
/// SMTP has no numeric status and reports `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryOutcome {
    pub response_code: Option<i64>,
}

/// Structured transport failure.
///
/// `retryable` drives the outbox backoff; `response_code` is the HTTP status or
/// SMTP reply code when one exists. `message` is always redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryError {
    pub retryable: bool,
    pub response_code: Option<i64>,
    pub message: String,
}

impl DeliveryError {
    pub fn permanent(response_code: Option<i64>, message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            retryable: false,
            response_code,
            message: redact_diagnostic_text(&message),
        }
    }

    pub fn retryable(response_code: Option<i64>, message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            retryable: true,
            response_code,
            message: redact_diagnostic_text(&message),
        }
    }
}

impl std::fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for DeliveryError {}

/// Compact single-line starter JSON for a new notification of `channel`.
pub fn default_config_template(channel: NotificationChannel) -> String {
    match channel {
        NotificationChannel::Email => concat!(
            r#"{"smtp_server":"smtp.example.com","smtp_port":587,"tls_mode":"StartTls","#,
            r#""username":"alerts@example.com","password_ref":"env:THREATDECK_SMTP_PASS","#,
            r#""from":"alerts@example.com","to":["soc@example.com"]}"#
        )
        .to_string(),
        NotificationChannel::Webhook => concat!(
            r#"{"url":"https://hooks.example.com/threatdeck","#,
            r#""headers":{"Authorization":"env:THREATDECK_WEBHOOK_AUTH"}}"#
        )
        .to_string(),
        NotificationChannel::Discord => {
            r#"{"webhook_url":"https://discord.com/api/webhooks/ID/TOKEN"}"#.to_string()
        }
    }
}

/// Validates JSON shape, required fields, mailbox syntax, `env:` reference
/// syntax, and the HTTPS policy for literal endpoint URLs.
pub fn validate_notification_config(
    channel: NotificationChannel,
    config_json: &str,
) -> Result<(), String> {
    match channel {
        NotificationChannel::Email => validate_email_config(config_json),
        NotificationChannel::Webhook => validate_webhook_config(config_json),
        NotificationChannel::Discord => validate_discord_config(config_json),
    }
}

fn validate_email_config(config_json: &str) -> Result<(), String> {
    let cfg: EmailConfig = serde_json::from_str(config_json).map_err(|error| {
        format!(
            "invalid email config JSON: {}",
            redact_diagnostic_text(&error.to_string())
        )
    })?;

    if cfg.smtp_server.trim().is_empty() {
        return Err("email config: smtp_server is required".to_string());
    }
    if cfg.smtp_port == 0 {
        return Err("email config: smtp_port must be between 1 and 65535".to_string());
    }

    cfg.from
        .parse::<Mailbox>()
        .map_err(|error| format!("email config: invalid from address: {error}"))?;
    if cfg.to.is_empty() {
        return Err("email config: at least one recipient is required".to_string());
    }
    for recipient in &cfg.to {
        recipient
            .parse::<Mailbox>()
            .map_err(|error| format!("email config: invalid recipient address: {error}"))?;
    }

    if let Some(reference) = cfg
        .password_ref
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if !reference.starts_with("env:") {
            return Err("email config: password_ref must use env:VAR_NAME".to_string());
        }
        validate_env_ref_syntax(reference)?;
    }
    if cfg.password.starts_with("env:") {
        validate_env_ref_syntax(&cfg.password)?;
    }

    Ok(())
}

fn validate_webhook_config(config_json: &str) -> Result<(), String> {
    let cfg: WebhookConfig = serde_json::from_str(config_json).map_err(|error| {
        format!(
            "invalid webhook config JSON: {}",
            redact_diagnostic_text(&error.to_string())
        )
    })?;

    let url = cfg.url.trim();
    if url.is_empty() {
        return Err("webhook config: url is required".to_string());
    }

    validate_headers(&cfg.headers)?;

    if url.starts_with("env:") {
        validate_env_ref_syntax(url)?;
        return Ok(());
    }

    let parsed =
        url::Url::parse(url).map_err(|error| format!("webhook config: invalid url: {error}"))?;
    // Query-string credentials (for example `?token=...`) make a webhook
    // credentialed even without headers or userinfo.
    let has_credentials = !cfg.headers.is_empty()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || redact_url_credentials(url) != url;
    validate_endpoint_url(
        url,
        has_credentials,
        cfg.allow_insecure_http,
        "webhook config",
    )
    .map_err(|error| error.message)?;

    Ok(())
}

fn validate_headers(headers: &HashMap<String, String>) -> Result<(), String> {
    for (name, value) in headers {
        let name = name.trim();
        if name.is_empty() {
            return Err("webhook config: header names must not be empty".to_string());
        }
        if name.contains(['\r', '\n']) || value.contains(['\r', '\n']) {
            return Err(format!(
                "webhook config: header '{name}' must not contain line breaks"
            ));
        }
        if value.starts_with("env:") {
            validate_env_ref_syntax(value)?;
        }
    }
    Ok(())
}

fn validate_discord_config(config_json: &str) -> Result<(), String> {
    let cfg: DiscordConfig = serde_json::from_str(config_json).map_err(|error| {
        format!(
            "invalid Discord config JSON: {}",
            redact_diagnostic_text(&error.to_string())
        )
    })?;

    let url = cfg.webhook_url.trim();
    if url.is_empty() {
        return Err("Discord config: webhook_url is required".to_string());
    }
    if url.starts_with("env:") {
        validate_env_ref_syntax(url)?;
        return Ok(());
    }

    validate_endpoint_url(url, true, false, "Discord config").map_err(|error| error.message)?;
    Ok(())
}

/// Validates `cfg` and confirms that every `env:` reference it contains is
/// currently set to a non-empty value. Environment values are never echoed.
pub fn diagnose_notification_config(cfg: &NotificationConfig) -> Result<String, String> {
    validate_notification_config(cfg.channel, &cfg.config_json)?;

    let mut references = BTreeSet::new();
    match cfg.channel {
        NotificationChannel::Email => {
            if let Ok(email_cfg) = serde_json::from_str::<EmailConfig>(&cfg.config_json) {
                let password_ref = email_cfg
                    .password_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty());
                if let Some(reference) = password_ref {
                    if let Some(var) = env_reference_var(reference) {
                        references.insert(var);
                    }
                }
                // `password_ref` wins over the legacy `password` field (see
                // `smtp::resolve_password`), so only check the latter when no
                // reference is configured.
                if password_ref.is_none() {
                    if let Some(var) = env_reference_var(&email_cfg.password) {
                        references.insert(var);
                    }
                }
            }
        }
        NotificationChannel::Webhook => {
            if let Ok(webhook_cfg) = serde_json::from_str::<WebhookConfig>(&cfg.config_json) {
                if let Some(var) = env_reference_var(&webhook_cfg.url) {
                    references.insert(var);
                }
                for value in webhook_cfg.headers.values() {
                    if let Some(var) = env_reference_var(value) {
                        references.insert(var);
                    }
                }
            }
        }
        NotificationChannel::Discord => {
            if let Ok(discord_cfg) = serde_json::from_str::<DiscordConfig>(&cfg.config_json) {
                if let Some(var) = env_reference_var(&discord_cfg.webhook_url) {
                    references.insert(var);
                }
            }
        }
    }

    for var in references {
        match std::env::var(&var) {
            Ok(value) if !value.is_empty() => {}
            _ => return Err(format!("Environment variable '{var}' is not set")),
        }
    }

    Ok(format!(
        "Configuration is valid and all referenced environment variables are set ({} channel).",
        cfg.channel
    ))
}

fn env_reference_var(raw: &str) -> Option<String> {
    raw.trim()
        .strip_prefix("env:")
        .map(|var| var.trim().to_string())
        .filter(|var| !var.is_empty())
}

/// Posts a JSON payload with the notification timeout and redirect policy.
///
/// `secrets_to_scrub` lists resolved secret values (URLs, path tokens, header
/// values). Every transport/status diagnostic is scrubbed against them before
/// the error leaves this module: response bodies and transport messages can
/// echo the request URL or an authentication header back at us.
fn post_json(
    url: &str,
    headers: &[(String, String)],
    payload: Value,
    label: &str,
    tls_trust_store: TlsTrustStore,
    secrets_to_scrub: &[&str],
) -> Result<DeliveryOutcome, DeliveryError> {
    let agent = crate::http::agent_builder_with_timeout(tls_trust_store, Duration::from_secs(30))
        .map_err(|error| {
            DeliveryError::permanent(
                None,
                format!("{label}: HTTP client setup failed: {error:#}"),
            )
        })?
        .build();

    let mut request = agent.post(url).timeout(Duration::from_secs(30));
    for (name, value) in headers {
        request = request.set(name, value);
    }

    match request.send_json(payload) {
        Ok(response) => {
            let status = response.status();
            let response = crate::http::reject_redirect(response, label).map_err(|error| {
                DeliveryError::permanent(
                    Some(status as i64),
                    scrub_secrets(&format!("{error:#}"), secrets_to_scrub),
                )
            })?;
            let _ = crate::http::read_body_limited(response, 4096);
            Ok(DeliveryOutcome {
                response_code: Some(status as i64),
            })
        }
        Err(ureq::Error::Status(code, response)) => {
            let body = crate::http::read_body_limited(response, 4096).unwrap_or_default();
            let retryable = code == 429 || (500..600).contains(&code);
            let message = if body.trim().is_empty() {
                format!("{label}: HTTP {code}")
            } else {
                format!(
                    "{label}: HTTP {code}: {}",
                    scrub_secrets(body.trim(), secrets_to_scrub)
                )
            };
            if retryable {
                Err(DeliveryError::retryable(Some(code as i64), message))
            } else {
                Err(DeliveryError::permanent(Some(code as i64), message))
            }
        }
        Err(ureq::Error::Transport(error)) => Err(DeliveryError::retryable(
            None,
            format!(
                "{label}: transport error: {}",
                scrub_secrets(&transport_error_detail(&error), secrets_to_scrub)
            ),
        )),
    }
}

/// Builds a transport diagnostic from `ureq` error metadata only.
///
/// `ureq` 2.x `Transport`'s `Display` implementation prepends the request URL,
/// which may carry credentials, so it must never be formatted directly.
fn transport_error_detail(error: &ureq::Transport) -> String {
    let kind = error.kind().to_string();
    match error
        .message()
        .map(str::trim)
        .filter(|message| !message.is_empty())
    {
        Some(message) => format!("{kind}: {message}"),
        None => kind,
    }
}

/// Replaces every known secret in `text` with `REDACTED`, then applies the
/// generic diagnostic redaction pass.
///
/// Values shorter than four characters are skipped: masking them would mangle
/// unrelated text without protecting a meaningful credential.
fn scrub_secrets(text: &str, secrets_to_scrub: &[&str]) -> String {
    let mut secrets = secrets_to_scrub
        .iter()
        .map(|secret| secret.trim())
        .filter(|secret| secret.len() >= 4)
        .collect::<Vec<_>>();
    secrets.sort_unstable_by_key(|secret| std::cmp::Reverse(secret.len()));

    let mut scrubbed = text.to_string();
    for secret in secrets {
        if scrubbed.contains(secret) {
            scrubbed = scrubbed.replace(secret, "REDACTED");
        }
    }
    redact_diagnostic_text(&scrubbed)
}

/// Records `value` and, for `Authorization`-style values, its bare token.
fn push_secret<'a>(secrets: &mut Vec<&'a str>, value: &'a str) {
    let value = value.trim();
    if value.len() >= 4 {
        secrets.push(value);
    }
    if let Some((_, token)) = value.split_once(char::is_whitespace) {
        let token = token.trim();
        if token.len() >= 4 {
            secrets.push(token);
        }
    }
}

/// Last non-empty path segment, which carries the credential for webhook
/// endpoints such as `/api/webhooks/<id>/<token>` and `/hooks/<secret>`.
fn url_path_token(parsed: &url::Url) -> Option<&str> {
    parsed
        .path_segments()?
        .rev()
        .find(|segment| !segment.is_empty())
}

fn resolve_webhook_headers(
    headers: &HashMap<String, String>,
) -> Result<Vec<(String, String)>, DeliveryError> {
    let mut resolved = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let name = name.trim();
        if name.is_empty() {
            return Err(DeliveryError::permanent(
                None,
                "webhook notification: header names must not be empty",
            ));
        }
        if name.contains(['\r', '\n']) || value.contains(['\r', '\n']) {
            return Err(DeliveryError::permanent(
                None,
                format!("webhook notification: header '{name}' must not contain line breaks"),
            ));
        }
        let resolved_value = resolve_secret_value(value)?;
        if resolved_value.contains(['\r', '\n']) {
            return Err(DeliveryError::permanent(
                None,
                format!(
                    "webhook notification: header '{name}' resolved to a value containing line breaks"
                ),
            ));
        }
        resolved.push((name.to_string(), resolved_value));
    }
    Ok(resolved)
}

fn env_url_error(error: DeliveryError, label: &str) -> DeliveryError {
    DeliveryError::permanent(
        error.response_code,
        format!(
            "{label}: URL resolved from the environment is invalid or violates the HTTPS policy"
        ),
    )
}

/// Sends an alert to a generic webhook.
pub fn send_webhook(
    cfg: &NotificationConfig,
    alert: &Alert,
    feed: &Feed,
    keyword: &Keyword,
    context: &AlertNotificationContext,
    trigger_kind: DeliveryTriggerKind,
    tls_trust_store: TlsTrustStore,
) -> Result<DeliveryOutcome, DeliveryError> {
    let webhook_cfg: WebhookConfig = serde_json::from_str(&cfg.config_json).map_err(|error| {
        DeliveryError::permanent(
            None,
            format!(
                "webhook notification: invalid config JSON: {}",
                redact_diagnostic_text(&error.to_string())
            ),
        )
    })?;

    let headers = resolve_webhook_headers(&webhook_cfg.headers)?;

    let raw_url = webhook_cfg.url.trim();
    let from_env = raw_url.starts_with("env:");
    let resolved_url = resolve_secret_value(raw_url)?;
    let parsed = url::Url::parse(&resolved_url).map_err(|error| {
        let failure =
            DeliveryError::permanent(None, format!("webhook notification: invalid URL: {error}"));
        if from_env {
            env_url_error(failure, "webhook notification")
        } else {
            failure
        }
    })?;

    let has_credentials = !webhook_cfg.headers.is_empty()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || redact_url_credentials(&resolved_url) != resolved_url;
    validate_parsed_endpoint_url(
        &parsed,
        has_credentials,
        webhook_cfg.allow_insecure_http,
        "webhook notification",
    )
    .map_err(|error| {
        if from_env {
            env_url_error(error, "webhook notification")
        } else {
            error
        }
    })?;

    let payload = webhook_payload(alert, feed, keyword, context, trigger_kind);

    let mut secrets = Vec::new();
    if from_env {
        push_secret(&mut secrets, &resolved_url);
        if let Some(token) = url_path_token(&parsed) {
            push_secret(&mut secrets, token);
        }
    }
    for (_, value) in &headers {
        push_secret(&mut secrets, value);
    }

    post_json(
        parsed.as_str(),
        &headers,
        payload,
        "webhook notification",
        tls_trust_store,
        &secrets,
    )
}

fn webhook_payload(
    alert: &Alert,
    feed: &Feed,
    keyword: &Keyword,
    context: &AlertNotificationContext,
    trigger_kind: DeliveryTriggerKind,
) -> Value {
    json!({
        "alert_id": alert.id,
        "feed": feed.name,
        "keyword": keyword.pattern,
        "criticality": alert.criticality.to_string(),
        "effective_severity": alert.effective_severity().to_string(),
        "tags": context.tags,
        "trigger_kind": trigger_kind.as_str(),
        "is_test": trigger_kind == DeliveryTriggerKind::Test,
        "content": alert.content_snippet,
        "detected_at": alert.detected_at.to_rfc3339(),
        "indicator_summary": context.indicator_summary(),
        "enrichment_summary": context.enrichment_summary(),
        "indicators": context.indicators_json(),
    })
}

/// Sends an alert to a Discord webhook, enforcing Discord's embed limits.
pub fn send_discord(
    cfg: &NotificationConfig,
    alert: &Alert,
    feed: &Feed,
    keyword: &Keyword,
    context: &AlertNotificationContext,
    trigger_kind: DeliveryTriggerKind,
    tls_trust_store: TlsTrustStore,
) -> Result<DeliveryOutcome, DeliveryError> {
    let discord_cfg: DiscordConfig = serde_json::from_str(&cfg.config_json).map_err(|error| {
        DeliveryError::permanent(
            None,
            format!(
                "Discord notification: invalid config JSON: {}",
                redact_diagnostic_text(&error.to_string())
            ),
        )
    })?;

    let raw_url = discord_cfg.webhook_url.trim();
    let from_env = raw_url.starts_with("env:");
    let resolved_url = resolve_secret_value(raw_url)?;
    let parsed = url::Url::parse(&resolved_url).map_err(|error| {
        let failure =
            DeliveryError::permanent(None, format!("Discord webhook: invalid URL: {error}"));
        if from_env {
            env_url_error(failure, "Discord webhook")
        } else {
            failure
        }
    })?;
    validate_parsed_endpoint_url(&parsed, true, false, "Discord webhook").map_err(|error| {
        if from_env {
            env_url_error(error, "Discord webhook")
        } else {
            error
        }
    })?;

    let payload = discord_payload(alert, feed, keyword, context, trigger_kind);

    // The Discord webhook URL is itself the credential: scrub the whole URL
    // and its token when the transport echoes either one back.
    let mut secrets = Vec::new();
    push_secret(&mut secrets, &resolved_url);
    if let Some(token) = url_path_token(&parsed) {
        push_secret(&mut secrets, token);
    }

    post_json(
        parsed.as_str(),
        &[],
        payload,
        "Discord notification",
        tls_trust_store,
        &secrets,
    )
}

fn discord_payload(
    alert: &Alert,
    feed: &Feed,
    keyword: &Keyword,
    context: &AlertNotificationContext,
    trigger_kind: DeliveryTriggerKind,
) -> Value {
    let severity = alert.effective_severity();
    let is_test = trigger_kind == DeliveryTriggerKind::Test;

    let marker = if is_test { "[TEST] " } else { "" };
    let content = truncate_chars(
        &format!(
            "**{marker}ThreatDeck Alert** - {severity} severity from {}",
            feed.name
        ),
        DISCORD_CONTENT_MAX,
    );

    let title = if is_test {
        format!("[TEST] ThreatDeck alert from {}", feed.name)
    } else {
        format!("ThreatDeck alert from {}", feed.name)
    };
    let mut title = truncate_chars(&title, DISCORD_TITLE_MAX);

    let mut fields = vec![
        embed_field("Severity", &severity.to_string(), true),
        embed_field("Alert ID", &alert.id.to_string(), true),
        embed_field("Keyword", &keyword.pattern, true),
        embed_field("Feed", &feed.name, true),
        embed_field("Tags", &context.tags_summary(), false),
        embed_field("Trigger", trigger_kind.as_str(), true),
        embed_field("IOCs", &context.indicator_summary(), false),
        embed_field("Enrichment", &context.enrichment_summary(), false),
        embed_field("Detected", &alert.detected_at.to_rfc3339(), false),
    ];

    let base_len = |title: &str, fields: &[EmbedField]| {
        title.chars().count()
            + fields
                .iter()
                .map(|field| field.name.chars().count() + field.value.chars().count())
                .sum::<usize>()
    };

    let mut total = base_len(&title, &fields);
    if total > DISCORD_EMBED_TOTAL_MAX {
        let mut overflow = total - DISCORD_EMBED_TOTAL_MAX;
        for field in fields.iter_mut().rev() {
            if overflow == 0 {
                break;
            }
            let length = field.value.chars().count();
            let keep = length.saturating_sub(overflow).max(1);
            if keep < length {
                field.value = field.value.chars().take(keep).collect();
                overflow -= length - keep;
            }
        }
        total = base_len(&title, &fields);
    }

    let description_budget = DISCORD_EMBED_TOTAL_MAX
        .saturating_sub(total)
        .min(DISCORD_DESCRIPTION_MAX);
    let description = truncate_chars(&alert.content_snippet, description_budget);

    if title.is_empty() {
        title = "-".to_string();
    }

    let field_json = fields
        .into_iter()
        .map(|field| {
            json!({
                "name": field.name,
                "value": field.value,
                "inline": field.inline,
            })
        })
        .collect::<Vec<_>>();

    json!({
        "content": content,
        "embeds": [{
            "title": title,
            "description": description,
            "color": severity_color(severity),
            "fields": field_json,
            "timestamp": alert.detected_at.to_rfc3339(),
        }],
    })
}

struct EmbedField {
    name: String,
    value: String,
    inline: bool,
}

fn embed_field(name: &str, value: &str, inline: bool) -> EmbedField {
    let name = truncate_chars(name, DISCORD_FIELD_NAME_MAX);
    let value = truncate_chars(value, DISCORD_FIELD_VALUE_MAX);
    EmbedField {
        name: if name.is_empty() {
            "-".to_string()
        } else {
            name
        },
        value: if value.is_empty() {
            "-".to_string()
        } else {
            value
        },
        inline,
    }
}

/// UTF-8-safe truncation to at most `max` characters. A trailing ellipsis
/// marks a value that was shortened.
fn truncate_chars(value: &str, max: usize) -> String {
    let length = value.chars().count();
    if length <= max {
        return value.to_string();
    }
    if max == 0 {
        return String::new();
    }
    let mut truncated = value.chars().take(max - 1).collect::<String>();
    truncated.push('…');
    truncated
}

fn severity_color(severity: Criticality) -> u32 {
    match severity {
        Criticality::Low => 0x64B5F6,
        Criticality::Medium => 0xFFB74D,
        Criticality::High => 0xFF7043,
        Criticality::Critical => 0xE53935,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, NotificationCreate};
    use crate::http::test_support::{response, spawn_one_shot_server, UntouchedListener};
    use crate::notify::{send_test_notification, NotificationIndicator};
    use chrono::Utc;
    use std::net::{SocketAddr, TcpListener};

    /// A loopback port that refuses connections: the listener is dropped before
    /// the test dials it.
    fn unreachable_loopback_addr() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind throwaway listener");
        let addr = listener.local_addr().expect("throwaway listener address");
        drop(listener);
        addr
    }

    fn alert() -> Alert {
        Alert {
            id: 7,
            feed_id: 1,
            keyword_id: 2,
            title: Some("Alert".into()),
            content_snippet: "CVE-2025-0001 seen in the wild".into(),
            criticality: Criticality::Medium,
            read: false,
            content_hash: "hash".into(),
            detected_at: Utc::now(),
            metadata_json: None,
            status: crate::types::AlertStatus::New,
            disposition: crate::types::AlertDisposition::Unknown,
            severity_override: Some(Criticality::Critical),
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

    fn feed() -> Feed {
        Feed {
            id: 1,
            name: "Example Feed".into(),
            url: "https://example.com/feed".into(),
            feed_type: crate::types::FeedType::Rss,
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

    fn keyword() -> Keyword {
        Keyword {
            id: 2,
            pattern: "CVE".into(),
            is_regex: false,
            case_sensitive: false,
            criticality: Criticality::High,
            enabled: true,
            created_at: Utc::now(),
        }
    }

    fn context() -> AlertNotificationContext {
        AlertNotificationContext {
            indicators: vec![NotificationIndicator {
                indicator_type: "CVE".into(),
                value: "CVE-2025-0001".into(),
                reputation: "Known Exploited".into(),
                risk_score: Some(95),
            }],
            tags: vec!["ransomware".into(), "cisa-kev".into()],
        }
    }

    fn webhook_notification(url: &str, headers: HashMap<String, String>) -> NotificationConfig {
        NotificationConfig {
            id: 1,
            name: "Webhook".into(),
            channel: NotificationChannel::Webhook,
            config_json: serde_json::to_string(&WebhookConfig {
                url: url.into(),
                headers,
                allow_insecure_http: false,
            })
            .expect("serialize webhook config"),
            enabled: true,
            min_criticality: Criticality::Low,
            created_at: Utc::now(),
        }
    }

    fn discord_notification(url: &str) -> NotificationConfig {
        NotificationConfig {
            id: 2,
            name: "Discord".into(),
            channel: NotificationChannel::Discord,
            config_json: serde_json::to_string(&DiscordConfig {
                webhook_url: url.into(),
            })
            .expect("serialize Discord config"),
            enabled: true,
            min_criticality: Criticality::Low,
            created_at: Utc::now(),
        }
    }

    fn send_webhook_to(cfg: &NotificationConfig) -> Result<DeliveryOutcome, DeliveryError> {
        send_webhook(
            cfg,
            &alert(),
            &feed(),
            &keyword(),
            &context(),
            DeliveryTriggerKind::Alert,
            TlsTrustStore::Bundled,
        )
    }

    fn send_discord_to(cfg: &NotificationConfig) -> Result<DeliveryOutcome, DeliveryError> {
        send_discord(
            cfg,
            &alert(),
            &feed(),
            &keyword(),
            &context(),
            DeliveryTriggerKind::Alert,
            TlsTrustStore::Bundled,
        )
    }

    #[test]
    fn webhook_rejects_redirect_as_permanent() {
        let (addr, server) = spawn_one_shot_server(response(
            "302 Found",
            &[("Location", "http://127.0.0.1:1/steal")],
            "",
        ));
        let cfg = webhook_notification(&format!("http://{addr}/hook"), HashMap::new());

        let error = send_webhook_to(&cfg).expect_err("redirect must be rejected");

        assert!(!error.retryable);
        assert_eq!(error.response_code, Some(302));
        assert!(error.message.contains("redirect"), "{}", error.message);
        server.join().expect("redirect server thread");
    }

    #[test]
    fn webhook_classifies_http_statuses() {
        for (status, retryable) in [
            (500, true),
            (429, true),
            (400, false),
            (401, false),
            (403, false),
            (404, false),
        ] {
            let (addr, server) =
                spawn_one_shot_server(response(&format!("{status} Error"), &[], "request failed"));
            let cfg = webhook_notification(&format!("http://{addr}/hook"), HashMap::new());

            let error = send_webhook_to(&cfg).expect_err("non-2xx must fail");

            assert_eq!(error.retryable, retryable, "status {status}");
            assert_eq!(error.response_code, Some(status as i64), "status {status}");
            server.join().expect("status server thread");
        }
    }

    #[test]
    fn webhook_enforces_https_for_credentialed_destinations() {
        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), "Bearer test-token".to_string());
        let cfg = webhook_notification("http://webhook.example.com/hook", headers);
        let error = send_webhook_to(&cfg).expect_err("credentialed HTTP must be rejected");
        assert!(!error.retryable);
        assert!(error.message.contains("HTTPS"), "{}", error.message);

        let cfg = webhook_notification(
            "http://user:password@webhook.example.com/hook",
            HashMap::new(),
        );
        let error = send_webhook_to(&cfg).expect_err("userinfo HTTP must be rejected");
        assert!(error.message.contains("HTTPS"), "{}", error.message);
        assert!(!error.message.contains("password"));

        assert!(
            validate_endpoint_url(
                "http://webhook.example.com/hook",
                true,
                true,
                "webhook notification"
            )
            .is_ok(),
            "explicit insecure opt-in must allow HTTP"
        );
    }

    #[test]
    fn webhook_resolves_env_headers_and_rejects_missing_refs() {
        std::env::set_var("THREATDECK_TEST_RESOLVED_HEADER", "Bearer resolved-token");
        let mut headers = HashMap::new();
        headers.insert(
            "Authorization".to_string(),
            "env:THREATDECK_TEST_RESOLVED_HEADER".to_string(),
        );

        let resolved = resolve_webhook_headers(&headers).expect("resolve env header");
        assert_eq!(resolved[0].1, "Bearer resolved-token");

        headers.insert(
            "X-Missing".to_string(),
            "env:THREATDECK_TEST_MISSING_HEADER".to_string(),
        );
        let error = resolve_webhook_headers(&headers).expect_err("missing env header");
        assert!(!error.retryable);
        assert!(error.message.contains("THREATDECK_TEST_MISSING_HEADER"));

        headers.clear();
        headers.insert("X-Injected".to_string(), "value\r\nX-Evil: 1".to_string());
        let error = resolve_webhook_headers(&headers).expect_err("CRLF header");
        assert!(error.message.contains("line breaks"), "{}", error.message);
    }

    #[test]
    fn webhook_error_messages_redact_secrets_and_url_credentials() {
        let (addr, server) = spawn_one_shot_server(response(
            "400 Bad Request",
            &[],
            "Authorization: Bearer supersecret-token",
        ));
        let cfg = webhook_notification(&format!("http://{addr}/hook"), HashMap::new());

        let error = send_webhook_to(&cfg).expect_err("400 must fail");
        assert!(
            !error.message.contains("supersecret-token"),
            "leaked bearer token: {}",
            error.message
        );
        assert!(error.message.contains("REDACTED"), "{}", error.message);
        server.join().expect("redaction server thread");

        let error = DeliveryError::permanent(
            None,
            "request failed for http://user:topsecret@example.com/hook",
        );
        assert!(
            !error.message.contains("topsecret"),
            "leaked URL password: {}",
            error.message
        );
        assert!(error.message.contains("REDACTED"), "{}", error.message);
    }

    #[test]
    fn discord_transport_errors_never_leak_webhook_token() {
        let addr = unreachable_loopback_addr();
        let token = "SUPER_SECRET_DISCORD_TOKEN";
        let cfg = discord_notification(&format!("http://{addr}/api/webhooks/123456789/{token}"));

        let error = send_discord_to(&cfg).expect_err("unreachable port must fail");
        assert!(error.retryable);
        assert!(
            !error.message.contains(token),
            "leaked Discord webhook token: {}",
            error.message
        );
        assert!(
            !error.message.contains(&format!("http://{addr}")),
            "leaked request URL: {}",
            error.message
        );

        let db = Db::new_in_memory_for_tests();
        db.init_schema().expect("init schema");
        let cfg_id = db
            .create_notification(&NotificationCreate {
                name: "Discord".into(),
                channel: NotificationChannel::Discord,
                config_json: cfg.config_json.clone(),
                enabled: true,
                min_criticality: Criticality::Low,
            })
            .expect("create notification");
        let stored_cfg = db
            .get_notification(cfg_id)
            .expect("get notification")
            .expect("notification exists");

        let outcome = send_test_notification(&db, &stored_cfg, TlsTrustStore::Bundled)
            .expect("record test delivery");
        assert!(!outcome.sent);
        assert!(
            !outcome.message.contains(token),
            "leaked through test outcome: {}",
            outcome.message
        );

        let rows = db
            .list_notification_deliveries(Some(cfg_id), 10)
            .expect("list deliveries");
        let stored = rows[0].error_message.clone().unwrap_or_default();
        assert!(!stored.is_empty(), "expected a stored failure message");
        assert!(
            !stored.contains(token),
            "leaked into notification_deliveries.error_message: {stored}"
        );
    }

    #[test]
    fn webhook_env_url_and_header_secrets_never_leak_on_transport_errors() {
        let addr = unreachable_loopback_addr();
        let url = format!("http://{addr}/hooks/SUPER_SECRET_WEBHOOK_PATH");
        let auth = "Basic SUPER_SECRET_BASIC_AUTH";
        std::env::set_var("THREATDECK_TEST_ENV_WEBHOOK_URL", &url);
        std::env::set_var("THREATDECK_TEST_ENV_WEBHOOK_AUTH", auth);

        let mut headers = HashMap::new();
        headers.insert(
            "Authorization".to_string(),
            "env:THREATDECK_TEST_ENV_WEBHOOK_AUTH".to_string(),
        );
        let cfg = webhook_notification("env:THREATDECK_TEST_ENV_WEBHOOK_URL", headers);

        let error = send_webhook_to(&cfg).expect_err("unreachable port must fail");
        assert!(error.retryable);
        for secret in ["SUPER_SECRET_WEBHOOK_PATH", "SUPER_SECRET_BASIC_AUTH"] {
            assert!(
                !error.message.contains(secret),
                "{secret} leaked in transport error: {}",
                error.message
            );
        }

        let db = Db::new_in_memory_for_tests();
        db.init_schema().expect("init schema");
        let cfg_id = db
            .create_notification(&NotificationCreate {
                name: "Webhook".into(),
                channel: NotificationChannel::Webhook,
                config_json: cfg.config_json.clone(),
                enabled: true,
                min_criticality: Criticality::Low,
            })
            .expect("create notification");
        let stored_cfg = db
            .get_notification(cfg_id)
            .expect("get notification")
            .expect("notification exists");
        let outcome = send_test_notification(&db, &stored_cfg, TlsTrustStore::Bundled)
            .expect("record test delivery");
        assert!(!outcome.sent);
        let rows = db
            .list_notification_deliveries(Some(cfg_id), 10)
            .expect("list deliveries");
        let stored = rows[0].error_message.clone().unwrap_or_default();
        for secret in ["SUPER_SECRET_WEBHOOK_PATH", "SUPER_SECRET_BASIC_AUTH"] {
            assert!(
                !stored.contains(secret),
                "{secret} leaked into notification_deliveries.error_message: {stored}"
            );
            assert!(
                !outcome.message.contains(secret),
                "{secret} leaked through test outcome: {}",
                outcome.message
            );
        }
    }

    #[test]
    fn webhook_status_errors_scrub_reflected_env_secrets() {
        let auth = "Basic SUPER_SECRET_BASIC_AUTH";
        // The mock server reflects the URL and the auth header back in a 500
        // body, exactly like a verbose upstream error page.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind throwaway listener");
        let addr = listener.local_addr().expect("listener address");
        drop(listener);
        let url = format!("http://{addr}/hooks/SUPER_SECRET_WEBHOOK_PATH");
        let echoed = format!("upstream rejected {url} for {auth}");
        let (addr, server) =
            spawn_one_shot_server(response("500 Internal Server Error", &[], &echoed));
        let url = format!("http://{addr}/hooks/SUPER_SECRET_WEBHOOK_PATH");
        std::env::set_var("THREATDECK_TEST_ECHO_WEBHOOK_URL", &url);
        std::env::set_var("THREATDECK_TEST_ECHO_WEBHOOK_AUTH", auth);

        let mut headers = HashMap::new();
        headers.insert(
            "Authorization".to_string(),
            "env:THREATDECK_TEST_ECHO_WEBHOOK_AUTH".to_string(),
        );
        let cfg = webhook_notification("env:THREATDECK_TEST_ECHO_WEBHOOK_URL", headers);

        let error = send_webhook_to(&cfg).expect_err("500 must fail");
        assert!(error.retryable);
        assert_eq!(error.response_code, Some(500));
        for secret in ["SUPER_SECRET_WEBHOOK_PATH", "SUPER_SECRET_BASIC_AUTH"] {
            assert!(
                !error.message.contains(secret),
                "{secret} leaked from echoed body: {}",
                error.message
            );
        }
        assert!(error.message.contains("REDACTED"), "{}", error.message);
        server.join().expect("echo server thread");
    }

    #[test]
    fn webhook_payload_includes_alert_metadata_and_context() {
        let payload = webhook_payload(
            &alert(),
            &feed(),
            &keyword(),
            &context(),
            DeliveryTriggerKind::Alert,
        );

        assert_eq!(payload["alert_id"], 7);
        assert_eq!(payload["feed"], "Example Feed");
        assert_eq!(payload["keyword"], "CVE");
        assert_eq!(payload["criticality"], "Medium");
        assert_eq!(payload["effective_severity"], "Critical");
        assert_eq!(payload["tags"][0], "ransomware");
        assert_eq!(payload["tags"][1], "cisa-kev");
        assert_eq!(payload["trigger_kind"], "alert");
        assert_eq!(payload["is_test"], false);
        assert_eq!(payload["indicators"][0]["value"], "CVE-2025-0001");
        assert!(payload["enrichment_summary"]
            .as_str()
            .unwrap()
            .contains("Known Exploited"));

        let test_payload = webhook_payload(
            &alert(),
            &feed(),
            &keyword(),
            &context(),
            DeliveryTriggerKind::Test,
        );
        assert_eq!(test_payload["is_test"], true);
        assert_eq!(test_payload["trigger_kind"], "test");
    }

    #[test]
    fn webhook_never_connects_when_https_policy_rejects() {
        let listener = UntouchedListener::bind();
        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), "Bearer token".to_string());
        // Loopback is exempt from the HTTPS requirement, so use a
        // non-loopback hostname while proving the listener is untouched.
        let cfg = webhook_notification("http://webhook.invalid.example/hook", headers);
        let error = send_webhook_to(&cfg).expect_err("policy rejection");
        assert!(error.message.contains("HTTPS"));
        listener.assert_no_connection();

        assert!(
            validate_endpoint_url(&listener.url("/hook"), true, false, "webhook notification")
                .is_ok(),
            "loopback must be exempt from HTTPS enforcement"
        );
    }

    #[test]
    fn webhook_query_string_credentials_require_https() {
        let credentialed = serde_json::json!({
            "url": "http://hooks.example.com/notify?token=secret",
            "headers": {}
        });
        assert!(
            validate_notification_config(NotificationChannel::Webhook, &credentialed.to_string())
                .is_err(),
            "query-string credentials must require HTTPS"
        );

        let opted_in = serde_json::json!({
            "url": "http://hooks.example.com/notify?token=secret",
            "headers": {},
            "allow_insecure_http": true
        });
        assert!(
            validate_notification_config(NotificationChannel::Webhook, &opted_in.to_string())
                .is_ok(),
            "explicit insecure opt-in must allow credentialed HTTP"
        );

        let loopback = serde_json::json!({
            "url": "http://127.0.0.1:9/notify?token=secret",
            "headers": {}
        });
        assert!(
            validate_notification_config(NotificationChannel::Webhook, &loopback.to_string())
                .is_ok(),
            "loopback must remain exempt from HTTPS enforcement"
        );

        // The send path enforces the same rule.
        let cfg = webhook_notification(
            "http://hooks.example.com/notify?token=secret",
            HashMap::new(),
        );
        let error = send_webhook_to(&cfg).expect_err("credentialed HTTP must be rejected");
        assert!(error.message.contains("HTTPS"), "{}", error.message);
    }

    #[test]
    fn config_templates_validate_and_cover_required_fields() {
        for channel in [
            NotificationChannel::Email,
            NotificationChannel::Webhook,
            NotificationChannel::Discord,
        ] {
            let template = default_config_template(channel);
            validate_notification_config(channel, &template)
                .unwrap_or_else(|error| panic!("{channel} template invalid: {error}"));
            assert!(
                !template.contains('\n'),
                "{channel} template is not compact"
            );
        }

        assert!(default_config_template(NotificationChannel::Webhook)
            .contains("env:THREATDECK_WEBHOOK_AUTH"));
        assert!(default_config_template(NotificationChannel::Email)
            .contains("env:THREATDECK_SMTP_PASS"));
    }

    #[test]
    fn diagnose_reports_missing_environment_variables_without_values() {
        std::env::set_var("THREATDECK_TEST_DIAG_WEBHOOK", "https://example.com/hook");
        std::env::set_var(
            "THREATDECK_TEST_DIAG_DISCORD",
            "https://discord.com/api/webhooks/1/x",
        );
        std::env::set_var("THREATDECK_TEST_DIAG_EMAIL", "mail-secret");
        std::env::set_var("THREATDECK_TEST_DIAG_EMAIL_REF", "mail-secret");

        let webhook_cfg = NotificationConfig {
            id: 1,
            name: "Webhook".into(),
            channel: NotificationChannel::Webhook,
            config_json: serde_json::json!({
                "url": "env:THREATDECK_TEST_DIAG_WEBHOOK",
                "headers": {"Authorization": "env:THREATDECK_TEST_DIAG_MISSING"}
            })
            .to_string(),
            enabled: true,
            min_criticality: Criticality::Low,
            created_at: Utc::now(),
        };
        let error = diagnose_notification_config(&webhook_cfg).expect_err("missing env var");
        assert!(error.contains("THREATDECK_TEST_DIAG_MISSING"));
        assert!(!error.contains("https://example.com/hook"));

        let discord_cfg = NotificationConfig {
            id: 2,
            name: "Discord".into(),
            channel: NotificationChannel::Discord,
            config_json: serde_json::json!({
                "webhook_url": "env:THREATDECK_TEST_DIAG_DISCORD"
            })
            .to_string(),
            enabled: true,
            min_criticality: Criticality::Low,
            created_at: Utc::now(),
        };
        assert!(diagnose_notification_config(&discord_cfg)
            .expect("discord env var is set")
            .contains("Discord"));

        let email_cfg = NotificationConfig {
            id: 3,
            name: "Email".into(),
            channel: NotificationChannel::Email,
            config_json: serde_json::json!({
                "smtp_server": "smtp.example.com",
                "smtp_port": 587,
                "username": "alerts@example.com",
                "password_ref": "env:THREATDECK_TEST_DIAG_EMAIL_REF",
                "password": "env:THREATDECK_TEST_DIAG_EMAIL",
                "from": "alerts@example.com",
                "to": ["soc@example.com"]
            })
            .to_string(),
            enabled: true,
            min_criticality: Criticality::Low,
            created_at: Utc::now(),
        };
        assert!(diagnose_notification_config(&email_cfg)
            .expect("email env vars are set")
            .contains("Email"));
    }

    #[test]
    fn config_validation_rejects_insecure_and_malformed_configs() {
        assert!(validate_notification_config(NotificationChannel::Email, "not json").is_err());

        let bad_from = serde_json::json!({
            "smtp_server": "smtp.example.com",
            "smtp_port": 587,
            "from": "not-an-address",
            "to": ["soc@example.com"]
        });
        assert!(
            validate_notification_config(NotificationChannel::Email, &bad_from.to_string())
                .is_err()
        );

        let empty_to = serde_json::json!({
            "smtp_server": "smtp.example.com",
            "smtp_port": 587,
            "from": "alerts@example.com",
            "to": []
        });
        assert!(
            validate_notification_config(NotificationChannel::Email, &empty_to.to_string())
                .is_err()
        );

        let bad_ref = serde_json::json!({
            "smtp_server": "smtp.example.com",
            "smtp_port": 587,
            "from": "alerts@example.com",
            "to": ["soc@example.com"],
            "password_ref": "literal"
        });
        assert!(
            validate_notification_config(NotificationChannel::Email, &bad_ref.to_string()).is_err()
        );

        let bad_env_ref = serde_json::json!({
            "url": "https://example.com/hook",
            "headers": {"Authorization": "env:"}
        });
        assert!(validate_notification_config(
            NotificationChannel::Webhook,
            &bad_env_ref.to_string()
        )
        .is_err());

        let credentialed_http = serde_json::json!({
            "url": "http://example.com/hook",
            "headers": {"Authorization": "Bearer literal"}
        });
        assert!(validate_notification_config(
            NotificationChannel::Webhook,
            &credentialed_http.to_string()
        )
        .is_err());

        let uncredentialed_http = serde_json::json!({
            "url": "http://example.com/hook",
            "headers": {}
        });
        assert!(validate_notification_config(
            NotificationChannel::Webhook,
            &uncredentialed_http.to_string()
        )
        .is_ok());

        let insecure_discord = serde_json::json!({
            "webhook_url": "http://discord.example.com/api/webhooks/1/x"
        });
        assert!(validate_notification_config(
            NotificationChannel::Discord,
            &insecure_discord.to_string()
        )
        .is_err());

        let malformed_discord = serde_json::json!({"webhook_url": ""});
        assert!(validate_notification_config(
            NotificationChannel::Discord,
            &malformed_discord.to_string()
        )
        .is_err());
    }

    #[test]
    fn discord_rejects_non_https_non_loopback_urls() {
        let cfg = discord_notification("http://discord.example.com/api/webhooks/1/token");
        let error = send_discord_to(&cfg).expect_err("HTTP Discord webhook must be rejected");
        assert!(!error.retryable);
        assert!(error.message.contains("HTTPS"), "{}", error.message);
    }

    #[test]
    fn discord_rejects_redirects() {
        let (addr, server) = spawn_one_shot_server(response(
            "302 Found",
            &[("Location", "http://127.0.0.1:1/steal")],
            "",
        ));
        let cfg = discord_notification(&format!("http://{addr}/api/webhooks/1/token"));

        let error = send_discord_to(&cfg).expect_err("redirect must be rejected");

        assert!(!error.retryable);
        assert_eq!(error.response_code, Some(302));
        assert!(error.message.contains("redirect"), "{}", error.message);
        server.join().expect("redirect server thread");
    }

    #[test]
    fn discord_enforces_embed_limits() {
        let mut alert = alert();
        alert.content_snippet = "A".repeat(10_000);
        let mut feed = feed();
        feed.name = "F".repeat(1_000);
        let mut keyword = keyword();
        keyword.pattern = "K".repeat(1_000);
        let mut context = context();
        context.indicators = (0..40)
            .map(|index| NotificationIndicator {
                indicator_type: "CVE".into(),
                value: format!("CVE-2025-{index:04}-{}", "V".repeat(500)),
                reputation: "Known Exploited".into(),
                risk_score: Some(95),
            })
            .collect();

        let payload = discord_payload(
            &alert,
            &feed,
            &keyword,
            &context,
            DeliveryTriggerKind::Alert,
        );
        let content = payload["content"].as_str().expect("content");
        assert!(content.chars().count() <= DISCORD_CONTENT_MAX);

        let embed = &payload["embeds"][0];
        let title = embed["title"].as_str().expect("title");
        let description = embed["description"].as_str().expect("description");
        assert!(title.chars().count() <= DISCORD_TITLE_MAX);
        assert!(description.chars().count() <= DISCORD_DESCRIPTION_MAX);

        let mut total = title.chars().count() + description.chars().count();
        for field in embed["fields"].as_array().expect("fields") {
            let name = field["name"].as_str().expect("field name");
            let value = field["value"].as_str().expect("field value");
            assert!(!name.is_empty());
            assert!(!value.is_empty());
            assert!(name.chars().count() <= DISCORD_FIELD_NAME_MAX);
            assert!(value.chars().count() <= DISCORD_FIELD_VALUE_MAX);
            total += name.chars().count() + value.chars().count();
        }
        assert!(
            total <= DISCORD_EMBED_TOTAL_MAX,
            "embed total {total} exceeds limit"
        );
    }

    #[test]
    fn discord_payload_marks_tests_and_uses_effective_severity() {
        let payload = discord_payload(
            &alert(),
            &feed(),
            &keyword(),
            &context(),
            DeliveryTriggerKind::Test,
        );
        let content = payload["content"].as_str().expect("content");
        assert!(content.contains("[TEST]"));
        assert!(content.contains("Critical"));
        assert_eq!(payload["embeds"][0]["color"], 0xE53935u32);
    }
}
