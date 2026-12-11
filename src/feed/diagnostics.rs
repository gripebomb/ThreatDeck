use chrono::{DateTime, Utc};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchFailurePhase {
    UrlValidation,
    Dns,
    TcpConnect,
    TlsHandshake,
    HttpRequest,
    HttpStatus,
    Redirect,
    BodyDownload,
    ContentDecode,
    FeedParse,
    DatabaseWrite,
    Unknown,
}

impl FetchFailurePhase {
    pub fn label(self) -> &'static str {
        match self {
            Self::UrlValidation => "URL validation",
            Self::Dns => "DNS lookup",
            Self::TcpConnect => "TCP connect",
            Self::TlsHandshake => "TLS handshake",
            Self::HttpRequest => "HTTP request",
            Self::HttpStatus => "HTTP status",
            Self::Redirect => "redirect",
            Self::BodyDownload => "body download",
            Self::ContentDecode => "content decode",
            Self::FeedParse => "feed parse",
            Self::DatabaseWrite => "database write",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_label(value: &str) -> Self {
        match value {
            "URL validation" => Self::UrlValidation,
            "DNS lookup" => Self::Dns,
            "TCP connect" => Self::TcpConnect,
            "TLS handshake" => Self::TlsHandshake,
            "HTTP request" => Self::HttpRequest,
            "HTTP status" => Self::HttpStatus,
            "redirect" => Self::Redirect,
            "body download" => Self::BodyDownload,
            "content decode" => Self::ContentDecode,
            "feed parse" => Self::FeedParse,
            "database write" => Self::DatabaseWrite,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchFailureKind {
    InvalidUrl,
    DnsResolutionFailed,
    ConnectionRefused,
    ConnectionTimeout,
    TlsCertificateInvalid,
    TlsHandshakeFailed,
    HttpStatusClientError,
    HttpStatusServerError,
    TooManyRedirects,
    RedirectRefused,
    BodyReadFailed,
    InvalidXml,
    InvalidJson,
    InvalidRss,
    DatabaseError,
    Unknown,
}

impl FetchFailureKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::InvalidUrl => "invalid URL",
            Self::DnsResolutionFailed => "DNS resolution failed",
            Self::ConnectionRefused => "connection refused",
            Self::ConnectionTimeout => "connection timeout",
            Self::TlsCertificateInvalid => "TLS certificate invalid",
            Self::TlsHandshakeFailed => "TLS handshake failed",
            Self::HttpStatusClientError => "HTTP client error",
            Self::HttpStatusServerError => "HTTP server error",
            Self::TooManyRedirects => "too many redirects",
            Self::RedirectRefused => "redirect refused",
            Self::BodyReadFailed => "body read failed",
            Self::InvalidXml => "invalid XML",
            Self::InvalidJson => "invalid JSON",
            Self::InvalidRss => "invalid RSS",
            Self::DatabaseError => "database error",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_label(value: &str) -> Self {
        match value {
            "invalid URL" => Self::InvalidUrl,
            "DNS resolution failed" => Self::DnsResolutionFailed,
            "connection refused" => Self::ConnectionRefused,
            "connection timeout" => Self::ConnectionTimeout,
            "TLS certificate invalid" => Self::TlsCertificateInvalid,
            "TLS handshake failed" => Self::TlsHandshakeFailed,
            "HTTP client error" => Self::HttpStatusClientError,
            "HTTP server error" => Self::HttpStatusServerError,
            "too many redirects" => Self::TooManyRedirects,
            "redirect refused" => Self::RedirectRefused,
            "body read failed" => Self::BodyReadFailed,
            "invalid XML" => Self::InvalidXml,
            "invalid JSON" => Self::InvalidJson,
            "invalid RSS" => Self::InvalidRss,
            "database error" => Self::DatabaseError,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FetchDiagnostic {
    pub phase: FetchFailurePhase,
    pub kind: FetchFailureKind,
    pub summary: String,
    pub detail: Option<String>,
    pub http_status: Option<u16>,
    pub url: String,
    pub final_url: Option<String>,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct FetchAttempt {
    pub id: Option<i64>,
    pub feed_id: Option<i64>,
    pub attempted_at: Option<DateTime<Utc>>,
    pub success: bool,
    pub url: String,
    pub final_url: Option<String>,
    pub http_status: Option<u16>,
    pub elapsed_ms: u128,
    pub diagnostic: Option<FetchDiagnostic>,
    pub items_seen: Option<usize>,
    pub items_new: Option<usize>,
}

/// Query-string keys whose values are credentials and must never be shown.
const SENSITIVE_QUERY_KEY_PATTERNS: &[&str] = &[
    "key",
    "api_key",
    "apikey",
    "apitoken",
    "token",
    "access_token",
    "accesskey",
    "auth",
    "authkey",
    "secret",
    "clientsecret",
    "password",
    "passwd",
    "pwd",
    "sig",
    "signature",
    "credential",
    "jwt",
    "session",
    "sessionid",
    "privatekey",
    "bearer",
];

fn is_sensitive_query_key(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if SENSITIVE_QUERY_KEY_PATTERNS.contains(&lower.as_str()) {
        return true;
    }
    if lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|segment| !segment.is_empty())
        .any(|segment| SENSITIVE_QUERY_KEY_PATTERNS.contains(&segment))
    {
        return true;
    }
    SENSITIVE_QUERY_KEY_PATTERNS.iter().any(|pattern| {
        lower.len() > pattern.len()
            && lower.ends_with(pattern)
            && !lower.as_bytes()[lower.len() - pattern.len() - 1].is_ascii_alphanumeric()
    })
}

/// Replaces credentials embedded in a URL with `REDACTED`.
///
/// Userinfo is removed entirely, sensitive query parameter values are
/// replaced, and Discord, Slack and Teams webhook secrets are masked.
/// Non-sensitive query parameters and the rest of the URL are preserved.
/// Input that is not a parseable URL is returned unchanged.
pub fn redact_url_credentials(raw: &str) -> String {
    let Ok(mut parsed) = url::Url::parse(raw) else {
        return raw.to_string();
    };

    let mut changed = false;
    let has_username = !parsed.username().is_empty();
    let has_password = parsed.password().is_some();
    if has_username && parsed.set_username("REDACTED").is_ok() {
        changed = true;
    }
    if has_password && parsed.set_password(None).is_ok() {
        changed = true;
    }

    let pairs = parsed
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect::<Vec<_>>();
    if pairs.iter().any(|(key, _)| is_sensitive_query_key(key)) {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in &pairs {
            if is_sensitive_query_key(key) {
                serializer.append_pair(key, "REDACTED");
            } else {
                serializer.append_pair(key, value);
            }
        }
        parsed.set_query(Some(&serializer.finish()));
        changed = true;
    }

    if let Some(path) = redacted_webhook_path(&parsed) {
        parsed.set_path(&path);
        changed = true;
    }

    if changed {
        parsed.to_string()
    } else {
        raw.to_string()
    }
}

fn redacted_webhook_path(parsed: &url::Url) -> Option<String> {
    let mut segments = parsed.path_segments()?.collect::<Vec<_>>();
    let mut changed = false;
    for index in 0..segments.len() {
        let segment = segments[index];
        let token = if segment.eq_ignore_ascii_case("services") {
            // Slack keeps the team and integration IDs before the credential.
            index + 3
        } else if segment.eq_ignore_ascii_case("webhooks")
            && ((index > 0 && segments[index - 1].eq_ignore_ascii_case("api"))
                || parsed.host_str().is_some_and(|host| {
                    host.ends_with("discord.com") || host.ends_with("discordapp.com")
                }))
        {
            index + 2
        } else if segments
            .get(index + 1)
            .is_some_and(|value| !value.is_empty())
            && ["webhook", "webhookb2", "IncomingWebhook"]
                .iter()
                .any(|marker| segment.eq_ignore_ascii_case(marker))
        {
            // Teams URLs contain multiple credentials, including after IncomingWebhook.
            segments.truncate(index + 1);
            segments.push("REDACTED");
            changed = true;
            break;
        } else {
            continue;
        };
        if let Some(value) = segments.get_mut(token) {
            *value = "REDACTED";
            changed = true;
        }
    }
    changed.then(|| format!("/{}", segments.join("/")))
}

/// Redacts credentials that appear anywhere in a free-form diagnostic string.
///
/// Embedded `http(s)://` URLs are passed through [`redact_url_credentials`],
/// inline `api_key=...`/`token=...`/`password=...` style assignments are
/// masked, and credential-bearing header values (`Authorization: Bearer ...`,
/// `Authorization: Basic ...`, `X-Api-Key: ...`, and friends) are removed.
pub fn redact_diagnostic_text(input: &str) -> String {
    let urls = redact_embedded_urls(input);
    let pairs = redact_inline_secret_pairs(&urls);
    redact_header_secrets(&pairs)
}

fn find_next_url_start(lower: &str, from: usize) -> Option<usize> {
    let http = lower[from..].find("http://").map(|offset| from + offset);
    let https = lower[from..].find("https://").map(|offset| from + offset);
    match (http, https) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn is_url_terminator(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>' | '`' | ')' | ']' | '}')
}

fn is_url_trailing_punctuation(ch: char) -> bool {
    matches!(ch, '.' | ',' | ';' | ':' | '!')
}

fn redact_embedded_urls(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut output = String::with_capacity(input.len());
    let mut cursor = 0;
    let mut search = 0;

    while let Some(start) = find_next_url_start(&lower, search) {
        let mut span_end = start;
        for (offset, ch) in input[start..].char_indices() {
            if is_url_terminator(ch) {
                break;
            }
            span_end = start + offset + ch.len_utf8();
        }

        let mut value_end = span_end;
        while value_end > start {
            let ch = input[start..value_end]
                .chars()
                .next_back()
                .expect("non-empty slice has a final char");
            if is_url_trailing_punctuation(ch) {
                value_end -= ch.len_utf8();
            } else {
                break;
            }
        }

        output.push_str(&input[cursor..start]);
        output.push_str(&redact_url_credentials(&input[start..value_end]));
        output.push_str(&input[value_end..span_end]);
        cursor = span_end;
        search = span_end.max(start + 1);
    }

    output.push_str(&input[cursor..]);
    output
}

fn is_credential_value_delimiter(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || matches!(
            byte,
            b'&' | b';' | b',' | b'"' | b'\'' | b')' | b']' | b'}' | b'<' | b'>' | b'`'
        )
}

fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

fn redact_inline_secret_pairs(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut cursor = 0;
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] != b'=' {
            index += 1;
            continue;
        }

        let mut key_end = index;
        while key_end > 0 && bytes[key_end - 1].is_ascii_whitespace() {
            key_end -= 1;
        }
        let mut key_start = key_end;
        while key_start > 0 && is_key_byte(bytes[key_start - 1]) {
            key_start -= 1;
        }
        if key_start == key_end || !is_sensitive_query_key(&input[key_start..key_end]) {
            index += 1;
            continue;
        }

        let mut value_start = index + 1;
        while value_start < bytes.len() && bytes[value_start].is_ascii_whitespace() {
            value_start += 1;
        }
        if value_start >= bytes.len() || is_credential_value_delimiter(bytes[value_start]) {
            index += 1;
            continue;
        }

        let mut value_end = value_start;
        while value_end < bytes.len() && !is_credential_value_delimiter(bytes[value_end]) {
            value_end += 1;
        }

        output.push_str(&input[cursor..value_start]);
        output.push_str("REDACTED");
        cursor = value_end;
        index = value_end;
    }

    output.push_str(&input[cursor..]);
    output
}

/// Header names whose values carry credentials.
const CREDENTIAL_HEADER_NAMES: &[&str] = &["authorization", "x-api-key", "x-auth-token"];

/// Authorization schemes that precede a credential token. A scheme word is
/// consumed so only the secret itself is replaced.
const AUTHORIZATION_SCHEMES: &[&str] = &["bearer", "basic", "token", "apikey", "digest"];

fn redact_header_secrets(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut cursor = 0;
    let mut search = 0;

    while search < bytes.len() {
        let mut next_header: Option<(usize, &str)> = None;
        for name in CREDENTIAL_HEADER_NAMES {
            if let Some(relative) = lower[search..].find(name) {
                let start = search + relative;
                let boundary = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
                if boundary && next_header.is_none_or(|(current, _)| start < current) {
                    next_header = Some((start, name));
                }
            }
        }
        let Some((header_start, header_name)) = next_header else {
            break;
        };

        let mut index = header_start + header_name.len();
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] != b':' {
            search = index.max(header_start + 1);
            continue;
        }
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }

        if header_name == "authorization" {
            for scheme in AUTHORIZATION_SCHEMES {
                if !lower[index..].starts_with(scheme) {
                    continue;
                }
                let after_scheme = index + scheme.len();
                if after_scheme < bytes.len() && bytes[after_scheme].is_ascii_whitespace() {
                    index = after_scheme;
                    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                        index += 1;
                    }
                }
                break;
            }
        }

        if index >= bytes.len() || is_credential_value_delimiter(bytes[index]) {
            search = index.max(header_start + 1);
            continue;
        }
        let mut value_end = index;
        while value_end < bytes.len() && !is_credential_value_delimiter(bytes[value_end]) {
            value_end += 1;
        }

        output.push_str(&input[cursor..index]);
        output.push_str("REDACTED");
        cursor = value_end;
        search = value_end;
    }

    output.push_str(&input[cursor..]);
    output
}

pub fn classify_http_status(url: &str, status: u16, elapsed_ms: u128) -> FetchDiagnostic {
    let kind = if (400..500).contains(&status) {
        FetchFailureKind::HttpStatusClientError
    } else if (500..600).contains(&status) {
        FetchFailureKind::HttpStatusServerError
    } else {
        FetchFailureKind::Unknown
    };

    FetchDiagnostic {
        phase: FetchFailurePhase::HttpStatus,
        kind,
        summary: redact_diagnostic_text(&format!("Feed returned HTTP {status}")),
        detail: None,
        http_status: Some(status),
        url: redact_url_credentials(url),
        final_url: None,
        elapsed_ms,
    }
}

pub fn classify_transport_error(url: &str, error: &str, elapsed_ms: u128) -> FetchDiagnostic {
    let lower = error.to_lowercase();
    let (phase, kind, summary) = if lower.contains("certificate")
        || lower.contains("unknownissuer")
        || lower.contains("invalid peer certificate")
    {
        (
            FetchFailurePhase::TlsHandshake,
            FetchFailureKind::TlsCertificateInvalid,
            "TLS certificate validation failed",
        )
    } else if lower.contains("tls") || lower.contains("ssl") {
        (
            FetchFailurePhase::TlsHandshake,
            FetchFailureKind::TlsHandshakeFailed,
            "TLS handshake failed",
        )
    } else if lower.contains("dns")
        || lower.contains("lookup")
        || lower.contains("name or service not known")
        || lower.contains("temporary failure in name resolution")
    {
        (
            FetchFailurePhase::Dns,
            FetchFailureKind::DnsResolutionFailed,
            "DNS resolution failed",
        )
    } else if lower.contains("timed out") || lower.contains("timeout") {
        (
            FetchFailurePhase::TcpConnect,
            FetchFailureKind::ConnectionTimeout,
            "Connection timed out while fetching feed",
        )
    } else if lower.contains("connection refused") {
        (
            FetchFailurePhase::TcpConnect,
            FetchFailureKind::ConnectionRefused,
            "Connection refused by remote host",
        )
    } else if lower.contains("redirect") {
        (
            FetchFailurePhase::Redirect,
            FetchFailureKind::TooManyRedirects,
            "Too many redirects while fetching feed",
        )
    } else {
        (
            FetchFailurePhase::HttpRequest,
            FetchFailureKind::Unknown,
            "Feed request failed",
        )
    };

    FetchDiagnostic {
        phase,
        kind,
        summary: redact_diagnostic_text(summary),
        detail: Some(redact_diagnostic_text(error)),
        http_status: None,
        url: redact_url_credentials(url),
        final_url: None,
        elapsed_ms,
    }
}

pub fn classify_body_error(url: &str, error: &str, elapsed_ms: u128) -> FetchDiagnostic {
    FetchDiagnostic {
        phase: FetchFailurePhase::BodyDownload,
        kind: FetchFailureKind::BodyReadFailed,
        summary: redact_diagnostic_text("Feed response body could not be read"),
        detail: Some(redact_diagnostic_text(error)),
        http_status: None,
        url: redact_url_credentials(url),
        final_url: None,
        elapsed_ms,
    }
}

pub fn classify_parse_error(
    url: &str,
    context: &str,
    error: &str,
    elapsed_ms: u128,
) -> FetchDiagnostic {
    let lower = context.to_lowercase();
    let (kind, summary) = if lower.contains("json") {
        (
            FetchFailureKind::InvalidJson,
            "API response could not be parsed as JSON",
        )
    } else if lower.contains("rss") {
        (
            FetchFailureKind::InvalidRss,
            "Feed response could not be parsed as RSS",
        )
    } else {
        (
            FetchFailureKind::InvalidXml,
            "Feed response could not be parsed as XML",
        )
    };

    FetchDiagnostic {
        phase: FetchFailurePhase::FeedParse,
        kind,
        summary: redact_diagnostic_text(summary),
        detail: Some(redact_diagnostic_text(error)),
        http_status: None,
        url: redact_url_credentials(url),
        final_url: None,
        elapsed_ms,
    }
}

pub fn classify_anyhow_error(
    url: &str,
    error: &anyhow::Error,
    elapsed_ms: u128,
) -> FetchDiagnostic {
    let chain = redact_diagnostic_text(
        &error
            .chain()
            .map(|cause| cause.to_string())
            .collect::<Vec<_>>()
            .join(": "),
    );
    let lower = chain.to_lowercase();

    if lower.contains("rejected by redirect policy") {
        return FetchDiagnostic {
            phase: FetchFailurePhase::Redirect,
            kind: FetchFailureKind::RedirectRefused,
            summary: redact_diagnostic_text("Feed redirect refused by client redirect policy"),
            detail: Some(chain),
            http_status: extract_http_status(&lower),
            url: redact_url_credentials(url),
            final_url: None,
            elapsed_ms,
        };
    }

    if let Some(status) = extract_http_status(&lower) {
        let mut diagnostic = classify_http_status(url, status, elapsed_ms);
        diagnostic.detail = Some(chain);
        return diagnostic;
    }

    if lower.contains("reading rss body")
        || lower.contains("reading api response body")
        || lower.contains("reading website body")
        || lower.contains("reading onion site body")
    {
        return classify_body_error(url, &chain, elapsed_ms);
    }

    if lower.contains("parsing rss feed") {
        return classify_parse_error(url, "parsing RSS feed", &chain, elapsed_ms);
    }

    if lower.contains("parsing api json") {
        return classify_parse_error(url, "parsing API JSON", &chain, elapsed_ms);
    }

    classify_transport_error(url, &chain, elapsed_ms)
}

fn extract_http_status(error: &str) -> Option<u16> {
    for token in error.split(|c: char| !c.is_ascii_digit()) {
        if token.len() == 3 {
            if let Ok(status) = token.parse::<u16>() {
                if (100..600).contains(&status) {
                    return Some(status);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_phase_display_is_operator_readable() {
        assert_eq!(FetchFailurePhase::TlsHandshake.label(), "TLS handshake");
        assert_eq!(FetchFailurePhase::FeedParse.label(), "feed parse");
    }

    #[test]
    fn failure_kind_display_is_operator_readable() {
        assert_eq!(
            FetchFailureKind::TlsCertificateInvalid.label(),
            "TLS certificate invalid"
        );
        assert_eq!(FetchFailureKind::InvalidRss.label(), "invalid RSS");
    }

    #[test]
    fn classify_http_status_client_error() {
        let diagnostic = classify_http_status("https://example.test/feed.xml", 404, 12);
        assert_eq!(diagnostic.phase, FetchFailurePhase::HttpStatus);
        assert_eq!(diagnostic.kind, FetchFailureKind::HttpStatusClientError);
        assert_eq!(diagnostic.summary, "Feed returned HTTP 404");
        assert_eq!(diagnostic.http_status, Some(404));
    }

    #[test]
    fn classify_transport_tls_certificate_text() {
        let diagnostic = classify_transport_error(
            "https://example.test/feed.xml",
            "invalid peer certificate: UnknownIssuer",
            20,
        );
        assert_eq!(diagnostic.phase, FetchFailurePhase::TlsHandshake);
        assert_eq!(diagnostic.kind, FetchFailureKind::TlsCertificateInvalid);
    }

    #[test]
    fn classify_transport_dns_text() {
        let diagnostic = classify_transport_error(
            "https://missing.invalid/feed.xml",
            "failed to lookup address information: Name or service not known",
            20,
        );
        assert_eq!(diagnostic.phase, FetchFailurePhase::Dns);
        assert_eq!(diagnostic.kind, FetchFailureKind::DnsResolutionFailed);
    }

    #[test]
    fn classify_redirect_refusal() {
        let error = anyhow::anyhow!(
            "API feed request failed: API feed request: HTTP redirect (302) rejected by redirect policy"
        );
        let diagnostic = classify_anyhow_error("https://example.test/feed", &error, 7);

        assert_eq!(diagnostic.phase, FetchFailurePhase::Redirect);
        assert_eq!(diagnostic.kind, FetchFailureKind::RedirectRefused);
        assert_eq!(diagnostic.http_status, Some(302));
        assert_eq!(
            diagnostic.summary,
            "Feed redirect refused by client redirect policy"
        );
    }

    #[test]
    fn classify_parse_errors() {
        let rss = classify_parse_error(
            "https://example.test/feed.xml",
            "parsing RSS feed",
            "invalid XML",
            5,
        );
        assert_eq!(rss.phase, FetchFailurePhase::FeedParse);
        assert_eq!(rss.kind, FetchFailureKind::InvalidRss);

        let json = classify_parse_error(
            "https://example.test/api",
            "parsing API JSON",
            "expected value",
            5,
        );
        assert_eq!(json.kind, FetchFailureKind::InvalidJson);
    }

    #[test]
    fn redact_url_credentials_removes_userinfo_and_sensitive_query_values() {
        let redacted = redact_url_credentials(
            "http://user:DUMMY_PASSWORD@example.invalid/feed?api_key=DUMMY_KEY&format=json",
        );

        assert!(
            !redacted.contains("DUMMY_PASSWORD"),
            "password leaked: {redacted}"
        );
        assert!(
            !redacted.contains("DUMMY_KEY"),
            "api key leaked: {redacted}"
        );
        assert!(redacted.contains("REDACTED"));
        assert!(redacted.contains("example.invalid/feed"));
        assert!(redacted.contains("format=json"));
    }

    #[test]
    fn redact_url_credentials_redacts_concatenated_sensitive_keys() {
        let redacted = redact_url_credentials(
            "https://example.invalid/feed?authkey=DUMMY_AUTHKEY&apitoken=DUMMY_APITOKEN&sessionid=DUMMY_SESSION&format=json&author=alice&keyword=ransomware",
        );

        for secret in ["DUMMY_AUTHKEY", "DUMMY_APITOKEN", "DUMMY_SESSION"] {
            assert!(!redacted.contains(secret), "{secret} leaked: {redacted}");
        }
        for benign in ["format=json", "author=alice", "keyword=ransomware"] {
            assert!(redacted.contains(benign), "{benign} missing: {redacted}");
        }
    }

    #[test]
    fn redact_url_credentials_leaves_clean_urls_untouched() {
        let clean = "https://example.invalid/feed.xml?format=json";
        assert_eq!(redact_url_credentials(clean), clean);
    }

    #[test]
    fn redact_url_credentials_masks_slack_and_teams_paths() {
        assert_eq!(
            redact_url_credentials("https://hooks.slack.com/services/T1/B1/SECRET?format=json"),
            "https://hooks.slack.com/services/T1/B1/REDACTED?format=json"
        );
        for path in [
            "webhook/SECRET",
            "webhookb2/SECRET/IncomingWebhook/SECRET/OTHER",
        ] {
            let url = format!("https://outlook.office.com/{path}?sig=SIGNATURE&format=json");
            let redacted = redact_url_credentials(&url);
            assert!(!redacted.contains("SECRET"));
            assert!(!redacted.contains("OTHER"));
            assert!(redacted.contains("sig=REDACTED&format=json"));
        }
    }

    #[test]
    fn redact_url_credentials_masks_discord_webhook_token() {
        let redacted = redact_url_credentials("https://discord.com/api/webhooks/12345/SECRET_TOK");
        assert!(
            !redacted.contains("SECRET_TOK"),
            "webhook token leaked: {redacted}"
        );
        assert_eq!(redacted, "https://discord.com/api/webhooks/12345/REDACTED");

        let redacted = redact_url_credentials(
            "https://discordapp.com/api/webhooks/12345/SECRET_TOK?wait=true",
        );
        assert!(!redacted.contains("SECRET_TOK"), "leaked: {redacted}");
        assert!(redacted.contains("/api/webhooks/12345/REDACTED"));
        assert!(redacted.contains("wait=true"));

        let relative = redact_url_credentials("https://ptb.discord.com/webhooks/9/SECRET_TOK");
        assert!(!relative.contains("SECRET_TOK"), "leaked: {relative}");

        // A non-Discord path without the `/api/webhooks/` shape stays intact.
        let clean = "https://example.invalid/hooks/not-a-discord-token";
        assert_eq!(redact_url_credentials(clean), clean);
    }

    #[test]
    fn redact_diagnostic_text_redacts_non_bearer_authorization_schemes() {
        let raw = concat!(
            "Authorization: Basic SUPER_SECRET_BASIC; ",
            "authorization: Token SUPER_SECRET_TOKEN; ",
            "Authorization: ApiKey SUPER_SECRET_APIKEY; ",
            "Authorization: Digest SUPER_SECRET_DIGEST; ",
            "X-Api-Key: SUPER_SECRET_X_API_KEY; ",
            "X-Auth-Token: SUPER_SECRET_X_AUTH_TOKEN"
        );
        let redacted = redact_diagnostic_text(raw);

        for secret in [
            "SUPER_SECRET_BASIC",
            "SUPER_SECRET_TOKEN",
            "SUPER_SECRET_APIKEY",
            "SUPER_SECRET_DIGEST",
            "SUPER_SECRET_X_API_KEY",
            "SUPER_SECRET_X_AUTH_TOKEN",
        ] {
            assert!(!redacted.contains(secret), "{secret} leaked: {redacted}");
        }
        assert!(redacted.contains("Authorization: Basic REDACTED"));
        assert!(redacted.contains("X-Api-Key: REDACTED"));
    }

    #[test]
    fn redact_diagnostic_text_redacts_embedded_credentials() {
        let raw = "request to http://user:DUMMY_PASSWORD@example.invalid/feed?api_key=DUMMY_KEY&format=json failed: token=DUMMY_TOKEN Authorization: Bearer DUMMY_BEARER";
        let redacted = redact_diagnostic_text(raw);

        for secret in ["DUMMY_PASSWORD", "DUMMY_KEY", "DUMMY_TOKEN", "DUMMY_BEARER"] {
            assert!(
                !redacted.contains(secret),
                "{secret} leaked in diagnostic: {redacted}"
            );
        }
        assert!(redacted.contains("example.invalid/feed"));
        assert!(redacted.contains("format=json"));
    }

    #[test]
    fn redact_diagnostic_text_ignores_benign_assignments() {
        let raw = "format=json monkey=banana";
        assert_eq!(redact_diagnostic_text(raw), raw);
    }
}
