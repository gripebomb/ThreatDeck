//! Real SMTP delivery built on `lettre`, behind the [`SmtpSender`] trait so
//! message construction and credential resolution can be tested without a
//! live server.

use super::{resolve_secret_value, AlertNotificationContext};
use super::{DeliveryError, DeliveryOutcome};
use crate::config::TlsTrustStore;
use crate::types::{Alert, EmailConfig, Feed, Keyword, NotificationConfig, SmtpTlsMode};
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{Message, SmtpTransport, Transport};
use std::time::Duration;

/// Abstraction over SMTP delivery so tests can capture the fully built message
/// and resolved credentials without opening a socket.
pub trait SmtpSender: Send + Sync {
    fn send(
        &self,
        cfg: &EmailConfig,
        resolved_password: &str,
        message: &Message,
        tls_trust_store: TlsTrustStore,
    ) -> Result<(), DeliveryError>;
}

/// Default [`SmtpSender`] using lettre's synchronous SMTP transport.
pub struct LettreSmtpSender;

impl SmtpSender for LettreSmtpSender {
    fn send(
        &self,
        cfg: &EmailConfig,
        resolved_password: &str,
        message: &Message,
        tls_trust_store: TlsTrustStore,
    ) -> Result<(), DeliveryError> {
        if cfg.smtp_server.trim().is_empty() {
            return Err(DeliveryError::permanent(
                None,
                "email notification: smtp_server must not be empty",
            ));
        }

        // Always start from the dangerous builder: the relay helpers build a
        // default `native-tls` connector first, then discard it when `.tls()`
        // overrides the mode. TLS parameters are only constructed when the
        // configured mode actually needs them.
        let builder = SmtpTransport::builder_dangerous(cfg.smtp_server.clone()).port(cfg.smtp_port);
        let builder = match cfg.tls_mode {
            SmtpTlsMode::StartTls => {
                builder.tls(Tls::Required(tls_parameters(cfg, tls_trust_store)?))
            }
            SmtpTlsMode::Wrapper => {
                builder.tls(Tls::Wrapper(tls_parameters(cfg, tls_trust_store)?))
            }
            SmtpTlsMode::None => builder.tls(Tls::None),
        };

        // Keep SMTP well inside the outbox lease budget so a hung server can
        // never pin a delivery row past its lease.
        let timeout = Duration::from_secs(cfg.timeout_secs.unwrap_or(30).clamp(1, 60));
        let mut builder = builder.timeout(Some(timeout));

        if !cfg.username.is_empty() || !resolved_password.is_empty() {
            builder = builder.credentials(Credentials::new(
                cfg.username.clone(),
                resolved_password.to_string(),
            ));
        }

        builder
            .build()
            .send(message)
            .map(|_| ())
            .map_err(classify_smtp_error)
    }
}

fn tls_parameters(
    cfg: &EmailConfig,
    tls_trust_store: TlsTrustStore,
) -> Result<TlsParameters, DeliveryError> {
    match tls_trust_store {
        TlsTrustStore::Bundled => TlsParameters::new_rustls(cfg.smtp_server.clone()),
        TlsTrustStore::Os => TlsParameters::new_native(cfg.smtp_server.clone()),
    }
    .map_err(|error| {
        DeliveryError::permanent(
            None,
            format!("email notification: TLS configuration failed: {error}"),
        )
    })
}

fn classify_smtp_error(error: lettre::transport::smtp::Error) -> DeliveryError {
    let response_code = error
        .status()
        .and_then(|code| format!("{code}").parse::<i64>().ok());
    let retryable = error.is_transient() || error.is_timeout() || has_io_source(&error);
    let message = format!("SMTP delivery failed: {error}");
    if retryable {
        DeliveryError::retryable(response_code, message)
    } else {
        DeliveryError::permanent(response_code, message)
    }
}

fn has_io_source(error: &lettre::transport::smtp::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if current.downcast_ref::<std::io::Error>().is_some() {
            return true;
        }
        source = current.source();
    }
    false
}

/// Resolves the SMTP password from `password_ref` (which must be an
/// `env:VAR_NAME` reference) or the legacy `password` field (which may itself
/// be a literal or an `env:` reference).
fn resolve_password(cfg: &EmailConfig) -> Result<String, DeliveryError> {
    let reference = cfg
        .password_ref
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(reference) = reference {
        if !reference.starts_with("env:") {
            return Err(DeliveryError::permanent(
                None,
                "email notification: password_ref must use env:VAR_NAME",
            ));
        }
        return resolve_secret_value(reference);
    }

    if !cfg.password.is_empty() {
        return resolve_secret_value(&cfg.password);
    }

    Ok(String::new())
}

/// Builds the RFC 5322 message, validating the `From` mailbox and every `To`
/// recipient, and stripping header-breaking newlines from the subject.
pub fn build_email_message(
    cfg: &EmailConfig,
    alert: &Alert,
    feed: &Feed,
    keyword: &Keyword,
    context: &AlertNotificationContext,
    is_test: bool,
) -> Result<Message, DeliveryError> {
    let from = cfg.from.parse::<Mailbox>().map_err(|error| {
        DeliveryError::permanent(
            None,
            format!("email notification: invalid from address: {error}"),
        )
    })?;

    if cfg.to.is_empty() {
        return Err(DeliveryError::permanent(
            None,
            "email notification: at least one recipient is required",
        ));
    }

    let severity = alert.effective_severity();
    let subject = if is_test {
        format!("[TEST] [ThreatDeck] {severity} alert from {}", feed.name)
    } else {
        format!("[ThreatDeck] {severity} alert from {}", feed.name)
    }
    .replace(['\r', '\n'], "");

    let trigger_kind = if is_test { "test" } else { "alert" };
    let body = format!(
        "ThreatDeck alert\n\n\
         Alert ID: {}\n\
         Feed: {}\n\
         Keyword: {}\n\
         Severity: {}\n\
         Tags: {}\n\
         Trigger Kind: {}\n\
         Detected: {}\n\n\
         Content Snippet:\n{}\n\n\
         Extracted IOCs:\n{}\n\n\
         Enrichment:\n{}",
        alert.id,
        feed.name,
        keyword.pattern,
        severity,
        context.tags_summary(),
        trigger_kind,
        alert.detected_at.to_rfc3339(),
        alert.content_snippet,
        context.indicator_summary(),
        context.enrichment_summary(),
    );

    let mut builder = Message::builder().from(from).subject(subject);
    for recipient in &cfg.to {
        let mailbox = recipient.parse::<Mailbox>().map_err(|error| {
            DeliveryError::permanent(
                None,
                format!("email notification: invalid recipient address: {error}"),
            )
        })?;
        builder = builder.to(mailbox);
    }

    builder.body(body).map_err(|error| {
        DeliveryError::permanent(
            None,
            format!("email notification: could not build message: {error}"),
        )
    })
}

/// Sends an email notification using the default [`LettreSmtpSender`].
pub fn send_email(
    cfg: &NotificationConfig,
    alert: &Alert,
    feed: &Feed,
    keyword: &Keyword,
    context: &AlertNotificationContext,
    is_test: bool,
    tls_trust_store: TlsTrustStore,
) -> Result<DeliveryOutcome, DeliveryError> {
    send_email_with_sender(
        &LettreSmtpSender,
        cfg,
        alert,
        feed,
        keyword,
        context,
        is_test,
        tls_trust_store,
    )
}

/// Sends an email notification through an injected [`SmtpSender`].
#[allow(clippy::too_many_arguments)]
pub fn send_email_with_sender(
    sender: &dyn SmtpSender,
    cfg: &NotificationConfig,
    alert: &Alert,
    feed: &Feed,
    keyword: &Keyword,
    context: &AlertNotificationContext,
    is_test: bool,
    tls_trust_store: TlsTrustStore,
) -> Result<DeliveryOutcome, DeliveryError> {
    let email_cfg: EmailConfig = serde_json::from_str(&cfg.config_json).map_err(|error| {
        DeliveryError::permanent(
            None,
            format!("email notification: invalid config JSON: {error}"),
        )
    })?;

    let password = resolve_password(&email_cfg)?;
    let message = build_email_message(&email_cfg, alert, feed, keyword, context, is_test)?;
    sender.send(&email_cfg, &password, &message, tls_trust_store)?;

    Ok(DeliveryOutcome {
        response_code: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Criticality, NotificationChannel};
    use chrono::Utc;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::Mutex;
    use std::thread;

    struct Captured {
        cfg: EmailConfig,
        password: String,
        formatted: String,
        tls_trust_store: TlsTrustStore,
    }

    #[derive(Default)]
    struct CapturingSender {
        calls: Mutex<Vec<Captured>>,
    }

    impl SmtpSender for CapturingSender {
        fn send(
            &self,
            cfg: &EmailConfig,
            resolved_password: &str,
            message: &Message,
            tls_trust_store: TlsTrustStore,
        ) -> Result<(), DeliveryError> {
            self.calls.lock().expect("capture lock").push(Captured {
                cfg: cfg.clone(),
                password: resolved_password.to_string(),
                formatted: String::from_utf8_lossy(&message.formatted()).into_owned(),
                tls_trust_store,
            });
            Ok(())
        }
    }

    fn alert() -> Alert {
        Alert {
            id: 42,
            feed_id: 1,
            keyword_id: 2,
            title: Some("Alert".into()),
            content_snippet: "CVE-2025-0001 is actively exploited".into(),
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

    fn feed(name: &str) -> Feed {
        Feed {
            id: 1,
            name: name.into(),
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
        use super::super::NotificationIndicator;
        AlertNotificationContext {
            indicators: vec![NotificationIndicator {
                indicator_type: sentinel_ioc::IndicatorType::Cve,
                value: "CVE-2025-0001".into(),
                reputation: "Known Exploited".into(),
                risk_score: Some(95),
                stored_risk_score: Some(95),
                enrichments: vec![],
            }],
            tags: vec!["beta".into(), "zeta".into()],
        }
    }

    fn email_config() -> EmailConfig {
        EmailConfig {
            smtp_server: "smtp.example.com".into(),
            smtp_port: 587,
            username: "alerts@example.com".into(),
            password: String::new(),
            from: "alerts@example.com".into(),
            to: vec!["soc@example.com".into(), "oncall@example.com".into()],
            tls_mode: SmtpTlsMode::StartTls,
            password_ref: None,
            timeout_secs: Some(10),
        }
    }

    fn notification(cfg: &EmailConfig) -> NotificationConfig {
        NotificationConfig {
            id: 1,
            name: "Email".into(),
            channel: NotificationChannel::Email,
            config_json: serde_json::to_string(cfg).expect("serialize email config"),
            enabled: true,
            min_criticality: Criticality::Low,
            routing_json: None,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn email_message_headers_body_and_tls_forwarding() {
        let sender = CapturingSender::default();
        let email_cfg = email_config();
        let notif = notification(&email_cfg);

        let outcome = send_email_with_sender(
            &sender,
            &notif,
            &alert(),
            &feed("Example Feed"),
            &keyword(),
            &context(),
            true,
            TlsTrustStore::Os,
        )
        .expect("send through mock sender");
        assert_eq!(outcome.response_code, None);

        let calls = sender.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let captured = &calls[0];
        assert_eq!(captured.cfg.smtp_server, "smtp.example.com");
        assert_eq!(captured.cfg.tls_mode, SmtpTlsMode::StartTls);
        assert_eq!(captured.cfg.timeout_secs, Some(10));
        assert_eq!(captured.password, "");
        assert_eq!(captured.tls_trust_store, TlsTrustStore::Os);

        let formatted = &captured.formatted;
        assert!(formatted.contains("From: alerts@example.com"));
        assert!(formatted.contains("soc@example.com"));
        assert!(formatted.contains("oncall@example.com"));
        assert!(formatted.contains("Subject: [TEST] [ThreatDeck] Critical alert from Example Feed"));
        assert!(formatted.contains("Alert ID: 42"));
        assert!(formatted.contains("Tags: beta, zeta"));
        assert!(formatted.contains("Trigger Kind: test"));
        assert!(formatted.contains("Severity: Critical"));
        assert!(formatted.contains("CVE-2025-0001"));
        assert!(formatted.contains("Known Exploited"));
    }

    #[test]
    fn email_subject_strips_header_injection_newlines() {
        let sender = CapturingSender::default();
        let notif = notification(&email_config());

        send_email_with_sender(
            &sender,
            &notif,
            &alert(),
            &feed("Bad Feed\r\nBcc: attacker@example.com"),
            &keyword(),
            &context(),
            false,
            TlsTrustStore::Bundled,
        )
        .expect("send through mock sender");

        let calls = sender.calls.lock().unwrap();
        let formatted = &calls[0].formatted;
        let header_block = formatted
            .split_once("\r\n\r\n")
            .map(|(headers, _)| headers)
            .expect("headers separated from body");
        assert!(
            !header_block.contains("\r\nBcc:"),
            "subject newline injected a header:\n{header_block}"
        );
        assert!(header_block.contains("Subject: [ThreatDeck] Critical alert from Bad Feed"));
    }

    #[test]
    fn password_ref_and_password_resolve_env_values() {
        std::env::set_var("THREATDECK_TEST_SMTP_PASS_REF", "ref-secret");
        std::env::set_var("THREATDECK_TEST_SMTP_PASS_INLINE", "inline-secret");

        let sender = CapturingSender::default();
        let mut email_cfg = email_config();
        email_cfg.password_ref = Some("env:THREATDECK_TEST_SMTP_PASS_REF".into());
        send_email_with_sender(
            &sender,
            &notification(&email_cfg),
            &alert(),
            &feed("Feed"),
            &keyword(),
            &context(),
            false,
            TlsTrustStore::Bundled,
        )
        .expect("resolve password_ref");

        email_cfg.password_ref = None;
        email_cfg.password = "env:THREATDECK_TEST_SMTP_PASS_INLINE".into();
        send_email_with_sender(
            &sender,
            &notification(&email_cfg),
            &alert(),
            &feed("Feed"),
            &keyword(),
            &context(),
            false,
            TlsTrustStore::Bundled,
        )
        .expect("resolve password env reference");

        let calls = sender.calls.lock().unwrap();
        assert_eq!(calls[0].password, "ref-secret");
        assert_eq!(calls[1].password, "inline-secret");
    }

    #[test]
    fn missing_env_password_is_permanent() {
        let sender = CapturingSender::default();
        let mut email_cfg = email_config();
        email_cfg.password_ref = Some("env:THREATDECK_TEST_SMTP_MISSING_PASSWORD".into());

        let error = send_email_with_sender(
            &sender,
            &notification(&email_cfg),
            &alert(),
            &feed("Feed"),
            &keyword(),
            &context(),
            false,
            TlsTrustStore::Bundled,
        )
        .expect_err("missing environment variable must fail");

        assert!(!error.retryable);
        assert!(error
            .message
            .contains("THREATDECK_TEST_SMTP_MISSING_PASSWORD"));
        assert!(sender.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn password_ref_requires_env_prefix() {
        let sender = CapturingSender::default();
        let mut email_cfg = email_config();
        email_cfg.password_ref = Some("literal-secret".into());

        let error = send_email_with_sender(
            &sender,
            &notification(&email_cfg),
            &alert(),
            &feed("Feed"),
            &keyword(),
            &context(),
            false,
            TlsTrustStore::Bundled,
        )
        .expect_err("literal password_ref must be rejected");

        assert!(!error.retryable);
        assert!(error.message.contains("env:VAR_NAME"));
    }

    #[test]
    fn tls_modes_deserialize_and_forward_to_sender() {
        for (mode, text) in [
            (SmtpTlsMode::StartTls, "StartTls"),
            (SmtpTlsMode::Wrapper, "Wrapper"),
            (SmtpTlsMode::None, "None"),
        ] {
            let json = serde_json::json!({
                "smtp_server": "smtp.example.com",
                "smtp_port": 465,
                "username": "user",
                "password": "",
                "from": "alerts@example.com",
                "to": ["soc@example.com"],
                "tls_mode": text
            });
            let parsed: EmailConfig = serde_json::from_value(json).expect("parse email config");
            assert_eq!(parsed.tls_mode, mode);

            let sender = CapturingSender::default();
            send_email_with_sender(
                &sender,
                &notification(&parsed),
                &alert(),
                &feed("Feed"),
                &keyword(),
                &context(),
                false,
                TlsTrustStore::Bundled,
            )
            .expect("send through mock sender");
            let calls = sender.calls.lock().unwrap();
            assert_eq!(calls[0].cfg.tls_mode, mode);
            assert_eq!(calls[0].tls_trust_store, TlsTrustStore::Bundled);
        }
    }

    #[test]
    fn smtp_reply_codes_drive_retry_classification() {
        fn spawn_mock_smtp(reply: &'static str) -> (u16, thread::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock SMTP server");
            let port = listener
                .local_addr()
                .expect("mock SMTP server address")
                .port();
            let handle = thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept SMTP client");
                stream
                    .write_all(reply.as_bytes())
                    .expect("write SMTP greeting");
                stream.flush().expect("flush SMTP greeting");
            });
            (port, handle)
        }

        for (reply, retryable, code) in [
            ("421 service unavailable\r\n", true, 421_i64),
            ("550 mailbox unavailable\r\n", false, 550),
        ] {
            let (port, server) = spawn_mock_smtp(reply);
            let mut cfg = email_config();
            cfg.smtp_server = "127.0.0.1".into();
            cfg.smtp_port = port;
            cfg.tls_mode = SmtpTlsMode::None;
            cfg.timeout_secs = Some(5);
            let message =
                build_email_message(&cfg, &alert(), &feed("Feed"), &keyword(), &context(), false)
                    .expect("build message");

            let error = LettreSmtpSender
                .send(&cfg, "", &message, TlsTrustStore::Bundled)
                .expect_err("mock server rejects the session");

            assert_eq!(
                error.retryable, retryable,
                "reply {reply}: {}",
                error.message
            );
            assert_eq!(
                error.response_code,
                Some(code),
                "reply {reply}: {}",
                error.message
            );
            server.join().expect("mock SMTP server thread");
        }
    }

    #[test]
    fn invalid_from_and_to_addresses_are_permanent() {
        let mut cfg = email_config();
        cfg.from = "not-an-address".into();
        let error =
            build_email_message(&cfg, &alert(), &feed("Feed"), &keyword(), &context(), false)
                .expect_err("invalid from");
        assert!(!error.retryable);
        assert!(error.message.contains("from address"));

        let mut cfg = email_config();
        cfg.to.clear();
        let error =
            build_email_message(&cfg, &alert(), &feed("Feed"), &keyword(), &context(), false)
                .expect_err("empty to");
        assert!(!error.retryable);
        assert!(error.message.contains("recipient"));

        let mut cfg = email_config();
        cfg.to = vec!["broken".into()];
        let error =
            build_email_message(&cfg, &alert(), &feed("Feed"), &keyword(), &context(), false)
                .expect_err("invalid to");
        assert!(!error.retryable);
        assert!(error.message.contains("recipient"));
    }
}
