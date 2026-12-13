use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// ── Enums ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FeedType {
    #[default]
    Api,
    Rss,
    Website,
    Onion,
}

impl std::fmt::Display for FeedType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FeedType::Api => write!(f, "API"),
            FeedType::Rss => write!(f, "RSS"),
            FeedType::Website => write!(f, "Website"),
            FeedType::Onion => write!(f, "Onion"),
        }
    }
}

impl From<&str> for FeedType {
    fn from(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "api" => FeedType::Api,
            "rss" => FeedType::Rss,
            "website" => FeedType::Website,
            "onion" => FeedType::Onion,
            _ => FeedType::Api,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FeedStatus {
    Healthy,
    Warning,
    Error,
    Disabled,
}

impl FeedStatus {
    pub fn label(self) -> &'static str {
        match self {
            FeedStatus::Healthy => "Healthy",
            FeedStatus::Warning => "Warning",
            FeedStatus::Error => "Error",
            FeedStatus::Disabled => "Disabled",
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord, Hash, Default,
)]
pub enum Criticality {
    #[default]
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for Criticality {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Criticality::Low => write!(f, "Low"),
            Criticality::Medium => write!(f, "Medium"),
            Criticality::High => write!(f, "High"),
            Criticality::Critical => write!(f, "Critical"),
        }
    }
}

impl From<&str> for Criticality {
    fn from(s: &str) -> Self {
        match s {
            "Low" => Criticality::Low,
            "Medium" => Criticality::Medium,
            "High" => Criticality::High,
            "Critical" => Criticality::Critical,
            _ => Criticality::Low,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeywordMatchType {
    Simple,
    Regex,
}

impl std::fmt::Display for KeywordMatchType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeywordMatchType::Simple => write!(f, "Simple"),
            KeywordMatchType::Regex => write!(f, "Regex"),
        }
    }
}

impl From<&str> for KeywordMatchType {
    fn from(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "simple" => KeywordMatchType::Simple,
            "regex" => KeywordMatchType::Regex,
            _ => KeywordMatchType::Simple,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum NotificationChannel {
    #[default]
    Email,
    Webhook,
    Discord,
    Slack,
    Teams,
    Ntfy,
    Matrix,
}

impl std::fmt::Display for NotificationChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotificationChannel::Email => write!(f, "Email"),
            NotificationChannel::Webhook => write!(f, "Webhook"),
            NotificationChannel::Discord => write!(f, "Discord"),
            NotificationChannel::Slack => write!(f, "Slack"),
            NotificationChannel::Teams => write!(f, "Teams"),
            NotificationChannel::Ntfy => write!(f, "Ntfy"),
            NotificationChannel::Matrix => write!(f, "Matrix"),
        }
    }
}

impl From<&str> for NotificationChannel {
    fn from(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "email" => NotificationChannel::Email,
            "webhook" => NotificationChannel::Webhook,
            "discord" => NotificationChannel::Discord,
            "slack" => NotificationChannel::Slack,
            "teams" => NotificationChannel::Teams,
            "ntfy" => NotificationChannel::Ntfy,
            "matrix" => NotificationChannel::Matrix,
            _ => NotificationChannel::Webhook,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AlertStatus {
    #[default]
    New,
    Acknowledged,
    Investigating,
    Escalated,
    Closed,
}

impl std::fmt::Display for AlertStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AlertStatus::New => write!(f, "New"),
            AlertStatus::Acknowledged => write!(f, "Ack"),
            AlertStatus::Investigating => write!(f, "Inv"),
            AlertStatus::Escalated => write!(f, "Esc"),
            AlertStatus::Closed => write!(f, "Closed"),
        }
    }
}

impl From<&str> for AlertStatus {
    fn from(s: &str) -> Self {
        match s {
            "New" => AlertStatus::New,
            "Acknowledged" => AlertStatus::Acknowledged,
            "Investigating" => AlertStatus::Investigating,
            "Escalated" => AlertStatus::Escalated,
            "Closed" => AlertStatus::Closed,
            _ => AlertStatus::New,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AlertDisposition {
    #[default]
    Unknown,
    ConfirmedThreat,
    FalsePositive,
    Benign,
    Duplicate,
    Informational,
    NeedsMoreContext,
}

impl std::fmt::Display for AlertDisposition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AlertDisposition::Unknown => write!(f, "Unknown"),
            AlertDisposition::ConfirmedThreat => write!(f, "Threat"),
            AlertDisposition::FalsePositive => write!(f, "FalsePos"),
            AlertDisposition::Benign => write!(f, "Benign"),
            AlertDisposition::Duplicate => write!(f, "Dup"),
            AlertDisposition::Informational => write!(f, "Info"),
            AlertDisposition::NeedsMoreContext => write!(f, "NeedCtx"),
        }
    }
}

impl From<&str> for AlertDisposition {
    fn from(s: &str) -> Self {
        match s {
            "Unknown" => AlertDisposition::Unknown,
            "ConfirmedThreat" => AlertDisposition::ConfirmedThreat,
            "FalsePositive" => AlertDisposition::FalsePositive,
            "Benign" => AlertDisposition::Benign,
            "Duplicate" => AlertDisposition::Duplicate,
            "Informational" => AlertDisposition::Informational,
            "NeedsMoreContext" => AlertDisposition::NeedsMoreContext,
            _ => AlertDisposition::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Screen {
    Dashboard,
    Feeds,
    Alerts,
    Articles,
    Indicators,
    EnrichmentQueue,
    Keywords,
    Tags,
    Logs,
    Settings,
}

impl std::fmt::Display for Screen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Screen::Dashboard => write!(f, "Dashboard"),
            Screen::Feeds => write!(f, "Feeds"),
            Screen::Alerts => write!(f, "Alerts"),
            Screen::Articles => write!(f, "Articles"),
            Screen::Indicators => write!(f, "Indicators"),
            Screen::EnrichmentQueue => write!(f, "Enrichment Queue"),
            Screen::Keywords => write!(f, "Keywords"),
            Screen::Tags => write!(f, "Tags"),
            Screen::Logs => write!(f, "Logs"),
            Screen::Settings => write!(f, "Settings"),
        }
    }
}

// ── Core Structs ────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct Feed {
    pub id: i64,
    pub name: String,
    pub url: String,
    pub feed_type: FeedType,
    pub enabled: bool,
    pub interval_secs: u64,
    pub last_fetch_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub last_fetch_success_at: Option<DateTime<Utc>>,
    pub last_fetch_failed_at: Option<DateTime<Utc>>,
    pub last_failure_phase: Option<String>,
    pub last_failure_kind: Option<String>,
    pub last_http_status: Option<u16>,
    pub consecutive_failures: u32,
    pub content_hash: Option<String>,
    pub created_at: DateTime<Utc>,
    pub api_template_id: Option<i64>,
    pub api_key: Option<String>,
    pub custom_headers: Option<String>,
    pub tor_proxy: Option<String>,
}

impl Feed {
    pub fn health_status(&self) -> FeedStatus {
        if !self.enabled {
            FeedStatus::Disabled
        } else if self.consecutive_failures >= 3 {
            FeedStatus::Error
        } else if self.consecutive_failures >= 1 {
            FeedStatus::Warning
        } else {
            FeedStatus::Healthy
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiTemplate {
    pub id: i64,
    pub name: String,
    pub jsonpath_title: String,
    pub jsonpath_description: String,
    pub jsonpath_date: String,
    pub jsonpath_url: String,
    pub jsonpath_source: String,
    pub pagination_config: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct Keyword {
    pub id: i64,
    pub pattern: String,
    pub is_regex: bool,
    pub case_sensitive: bool,
    pub criticality: Criticality,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

impl Keyword {
    pub fn match_type(&self) -> KeywordMatchType {
        if self.is_regex {
            KeywordMatchType::Regex
        } else {
            KeywordMatchType::Simple
        }
    }
}

#[derive(Debug, Clone)]
pub struct Alert {
    pub id: i64,
    pub feed_id: i64,
    pub keyword_id: i64,
    pub title: Option<String>,
    pub content_snippet: String,
    pub criticality: Criticality,
    pub read: bool,
    pub content_hash: String,
    pub detected_at: DateTime<Utc>,
    pub metadata_json: Option<String>,
    pub status: AlertStatus,
    pub disposition: AlertDisposition,
    pub severity_override: Option<Criticality>,
    pub confidence_score: Option<i64>,
    pub owner: Option<String>,
    pub triage_notes: Option<String>,
    pub acknowledged_at: Option<DateTime<Utc>>,
    pub investigating_at: Option<DateTime<Utc>>,
    pub escalated_at: Option<DateTime<Utc>>,
    pub closed_at: Option<DateTime<Utc>>,
    pub closed_reason: Option<String>,
}

impl Alert {
    pub fn effective_severity(&self) -> Criticality {
        self.severity_override.unwrap_or(self.criticality)
    }

    pub fn is_open(&self) -> bool {
        self.status != AlertStatus::Closed
    }

    pub fn can_close(&self) -> bool {
        self.disposition != AlertDisposition::Unknown
    }
}

#[derive(Debug, Clone)]
pub struct FeedItem {
    pub id: i64,
    pub feed_id: i64,
    pub title: String,
    pub url: Option<String>,
    pub author: Option<String>,
    pub summary: Option<String>,
    pub content: Option<String>,
    pub published_at: Option<DateTime<Utc>>,
    pub fetched_at: DateTime<Utc>,
    pub content_hash: String,
    pub read: bool,
    pub metadata_json: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Tag {
    pub id: i64,
    pub name: String,
    pub color: String,
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationConfig {
    pub id: i64,
    pub name: String,
    pub channel: NotificationChannel,
    pub config_json: String,
    pub enabled: bool,
    pub min_criticality: Criticality,
    #[serde(default)]
    pub routing_json: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl NotificationConfig {
    pub fn parsed_routing(&self) -> Result<NotificationRouting, serde_json::Error> {
        match self.routing_json.as_deref() {
            Some(json) => NotificationRouting::from_json(json),
            None => Ok(NotificationRouting::default()),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum RoutingMatchMode {
    #[default]
    #[serde(alias = "all", alias = "ALL")]
    All,
    #[serde(alias = "any", alias = "ANY")]
    Any,
}

impl std::fmt::Display for RoutingMatchMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::All => "All",
            Self::Any => "Any",
        })
    }
}

impl From<&str> for RoutingMatchMode {
    fn from(value: &str) -> Self {
        if value.eq_ignore_ascii_case("any") {
            Self::Any
        } else {
            Self::All
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationRouting {
    pub require_any_tags: Vec<String>,
    pub require_all_tags: Vec<String>,
    pub exclude_tags: Vec<String>,
    pub feed_ids: Vec<i64>,
    pub keyword_ids: Vec<i64>,
    pub require_cisa_kev: bool,
    pub min_risk_score: Option<i64>,
    pub reputations: Vec<String>,
    pub indicator_types: Vec<String>,
    pub match_mode: RoutingMatchMode,
}

impl NotificationRouting {
    pub fn from_json(raw: &str) -> Result<Self, serde_json::Error> {
        // Derived struct deserialization also accepts positional arrays, including
        // an empty array which would otherwise default to an unrestricted route.
        let value: serde_json::Value = serde_json::from_str(raw)?;
        if !value.is_object() {
            return Err(serde::de::Error::custom(
                "routing configuration must be a JSON object",
            ));
        }
        serde_json::from_value(value)
    }

    pub fn is_empty(&self) -> bool {
        !self.has_tag_predicates()
            && !self.has_enrichment_predicates()
            && self.exclude_tags.is_empty()
            && self.feed_ids.is_empty()
            && self.keyword_ids.is_empty()
    }

    /// Positive tag group only: exclusions always apply, even in Any mode.
    pub fn has_tag_predicates(&self) -> bool {
        !self.require_any_tags.is_empty() || !self.require_all_tags.is_empty()
    }

    pub fn has_enrichment_predicates(&self) -> bool {
        self.require_cisa_kev
            || self.min_risk_score.is_some()
            || !self.reputations.is_empty()
            || !self.indicator_types.is_empty()
    }

    pub fn summary(&self) -> String {
        if self.is_empty() {
            return "All".into();
        }
        let mut tags = Vec::new();
        if !self.require_any_tags.is_empty() {
            tags.push(format!("tag:{}", self.require_any_tags.join(",")));
        }
        if !self.require_all_tags.is_empty() {
            tags.push(format!("tags:{}", self.require_all_tags.join("+")));
        }
        let mut enrichment = Vec::new();
        if self.require_cisa_kev {
            enrichment.push("KEV".into());
        }
        if let Some(score) = self.min_risk_score {
            enrichment.push(format!("risk>={score}"));
        }
        if !self.reputations.is_empty() {
            enrichment.push(format!("rep:{}", self.reputations.join(",")));
        }
        if !self.indicator_types.is_empty() {
            enrichment.push(format!("type:{}", self.indicator_types.join(",")));
        }

        let mut parts = if self.match_mode == RoutingMatchMode::Any
            && !tags.is_empty()
            && !enrichment.is_empty()
        {
            let group = |mut atoms: Vec<String>| match atoms.len() {
                1 => atoms.pop().unwrap(),
                _ => format!("({})", atoms.join(" & ")),
            };
            let positive = format!("{} | {}", group(tags), group(enrichment));
            if self.exclude_tags.is_empty()
                && self.feed_ids.is_empty()
                && self.keyword_ids.is_empty()
            {
                return positive;
            }
            vec![format!("({positive})")]
        } else {
            tags.extend(enrichment);
            tags
        };
        if !self.exclude_tags.is_empty() {
            parts.push(format!("-tag:{}", self.exclude_tags.join(",")));
        }
        for (prefix, ids) in [("feed", &self.feed_ids), ("kw", &self.keyword_ids)] {
            if !ids.is_empty() {
                let ids = ids.iter().map(i64::to_string).collect::<Vec<_>>();
                parts.push(format!("{prefix}:{}", ids.join(",")));
            }
        }
        parts.join(" & ")
    }
}

#[cfg(test)]
mod routing_tests {
    use super::*;

    #[test]
    fn summary_groups_positive_predicates_and_keeps_hard_filters_mandatory() {
        let mut route = NotificationRouting {
            require_any_tags: vec!["Ransomware".into()],
            require_cisa_kev: true,
            min_risk_score: Some(90),
            exclude_tags: vec!["Internal".into()],
            ..Default::default()
        };
        assert_eq!(
            route.summary(),
            "tag:Ransomware & KEV & risk>=90 & -tag:Internal"
        );
        route.match_mode = RoutingMatchMode::Any;
        assert_eq!(
            route.summary(),
            "(tag:Ransomware | (KEV & risk>=90)) & -tag:Internal"
        );
        route.require_any_tags.clear();
        assert_eq!(route.summary(), "KEV & risk>=90 & -tag:Internal");
        route.require_any_tags.push("APT".into());
        route.require_all_tags = vec!["Ops".into(), "EU".into()];
        route.feed_ids.push(2);
        route.keyword_ids.push(3);
        assert_eq!(
            route.summary(),
            "((tag:APT & tags:Ops+EU) | (KEV & risk>=90)) & -tag:Internal & feed:2 & kw:3"
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DeliveryStatus {
    #[default]
    Pending,
    Sending,
    Sent,
    Retrying,
    Failed,
}

impl DeliveryStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeliveryStatus::Pending => "pending",
            DeliveryStatus::Sending => "sending",
            DeliveryStatus::Sent => "sent",
            DeliveryStatus::Retrying => "retrying",
            DeliveryStatus::Failed => "failed",
        }
    }
}

impl std::fmt::Display for DeliveryStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl From<&str> for DeliveryStatus {
    fn from(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "sending" => DeliveryStatus::Sending,
            "sent" => DeliveryStatus::Sent,
            "retrying" => DeliveryStatus::Retrying,
            "failed" => DeliveryStatus::Failed,
            _ => DeliveryStatus::Pending,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DeliveryTriggerKind {
    #[default]
    Alert,
    Enrichment,
    Test,
}

impl DeliveryTriggerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeliveryTriggerKind::Alert => "alert",
            DeliveryTriggerKind::Enrichment => "enrichment",
            DeliveryTriggerKind::Test => "test",
        }
    }
}

impl std::fmt::Display for DeliveryTriggerKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl From<&str> for DeliveryTriggerKind {
    fn from(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "enrichment" => DeliveryTriggerKind::Enrichment,
            "test" => DeliveryTriggerKind::Test,
            _ => DeliveryTriggerKind::Alert,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationDeliveryRecord {
    pub id: i64,
    pub notification_id: i64,
    pub notification_name: Option<String>,
    pub notification_channel: Option<NotificationChannel>,
    pub alert_id: Option<i64>,
    pub alert_title: Option<String>,
    pub trigger_kind: DeliveryTriggerKind,
    pub status: DeliveryStatus,
    pub attempt_count: i64,
    pub max_attempts: i64,
    pub next_attempt_at: DateTime<Utc>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub lease_expires_at: Option<DateTime<Utc>>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub response_code: Option<i64>,
    pub error_message: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct FeedHealthLog {
    pub id: i64,
    pub feed_id: i64,
    pub status: FeedStatus,
    pub error_message: Option<String>,
    pub checked_at: DateTime<Utc>,
}

// ── Composite / UI Structs ──────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct AlertWithMeta {
    pub alert: Alert,
    pub feed_name: String,
    pub keyword_pattern: String,
    pub tags: Vec<Tag>,
}

#[derive(Debug, Clone)]
pub struct FeedWithTags {
    pub feed: Feed,
    pub tags: Vec<Tag>,
    pub status: FeedStatus,
}

#[derive(Debug, Clone)]
pub struct FeedItemWithFeed {
    pub item: FeedItem,
    pub feed_name: String,
}

// ── Feed Engine Structs ─────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct FeedResult {
    pub content_hash: String,
    pub items: Vec<FetchedFeedItem>,
    pub raw_content: String,
}

#[derive(Debug, Clone, Default)]
pub struct FetchedFeedItem {
    pub title: Option<String>,
    pub description: Option<String>,
    pub date: Option<DateTime<Utc>>,
    pub url: Option<String>,
    pub source: Option<String>,
    pub raw_json: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewFeedItem {
    pub feed_id: i64,
    pub title: String,
    pub url: Option<String>,
    pub author: Option<String>,
    pub summary: Option<String>,
    pub content: Option<String>,
    pub published_at: Option<DateTime<Utc>>,
    pub content_hash: String,
    pub metadata_json: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct AlertFilter {
    pub text: Option<String>,
    pub criticality: Option<Criticality>,
    pub unread_only: bool,
    pub tag_id: Option<i64>,
    pub feed_id: Option<i64>,
    pub keyword_id: Option<i64>,
    pub limit: Option<usize>,
    pub status: Option<AlertStatus>,
    pub disposition: Option<AlertDisposition>,
    pub owner: Option<String>,
    pub open_only: bool,
    pub closed_only: bool,
}

#[derive(Debug, Clone)]
pub struct AlertTriageEvent {
    pub id: i64,
    pub alert_id: i64,
    pub event_type: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub note: Option<String>,
    pub actor: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Default, Clone)]
pub struct FeedItemFilter {
    pub text: Option<String>,
    pub unread_only: bool,
    pub feed_id: Option<i64>,
    pub limit: Option<usize>,
}

// ── Keyword Engine Structs ──────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct MatchResult {
    pub keyword_id: i64,
    pub pattern: String,
    pub criticality: Criticality,
    pub matched_text: String,
    pub position: (usize, usize),
}

// ── Notification Structs ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SmtpTlsMode {
    #[default]
    #[serde(alias = "starttls", alias = "STARTTLS")]
    StartTls,
    #[serde(alias = "wrapper", alias = "smtps", alias = "SMTPS")]
    Wrapper,
    #[serde(alias = "none", alias = "NONE", alias = "plain")]
    None,
}

impl std::fmt::Display for SmtpTlsMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SmtpTlsMode::StartTls => write!(f, "StartTls"),
            SmtpTlsMode::Wrapper => write!(f, "Wrapper"),
            SmtpTlsMode::None => write!(f, "None"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailConfig {
    pub smtp_server: String,
    pub smtp_port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    pub from: String,
    pub to: Vec<String>,
    #[serde(default)]
    pub tls_mode: SmtpTlsMode,
    #[serde(default)]
    pub password_ref: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookConfig {
    pub url: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscordConfig {
    pub webhook_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlackConfig {
    pub webhook_url: String,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamsConfig {
    pub webhook_url: String,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NtfyConfig {
    pub server_url: String,
    pub topic: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub priority_map: Option<HashMap<Criticality, u8>>,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixConfig {
    pub homeserver_url: String,
    pub room_id: String,
    pub access_token: String,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

// ── Stats ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub total_feeds: i64,
    pub total_alerts: i64,
    pub total_keywords: i64,
    pub unread_alerts: i64,
    pub healthy_feeds: i64,
    pub warning_feeds: i64,
    pub error_feeds: i64,
    pub disabled_feeds: i64,
}

// ── Form / Filter Structs ─────────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub struct FeedForm {
    pub name: String,
    pub url: String,
    pub feed_type: FeedType,
    pub interval_secs: u64,
    pub enabled: bool,
    pub api_template_id: Option<i64>,
    pub api_key: String,
    pub custom_headers: String,
    pub tor_proxy: String,
}

#[derive(Debug, Clone, Default)]
pub struct KeywordForm {
    pub pattern: String,
    pub is_regex: bool,
    pub case_sensitive: bool,
    pub criticality: Criticality,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TagForm {
    pub name: String,
    pub color: String,
    pub description: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NotificationForm {
    pub name: String,
    pub channel: NotificationChannel,
    pub config_json: String,
    pub enabled: bool,
    pub min_criticality: Criticality,
    pub require_any_tags: String,
    pub exclude_tags: String,
    pub require_cisa_kev: bool,
    pub min_risk_score: String,
    pub reputations: String,
    pub match_mode: RoutingMatchMode,
    pub base_routing: NotificationRouting,
    pub raw_invalid_routing_json: Option<String>,
    pub routing_touched: bool,
}

// ── App State Enums ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationType {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone)]
pub enum ConfirmDialog {
    DeleteFeed { id: i64, name: String },
    DeleteKeyword { id: i64, pattern: String },
    DeleteTag { id: i64, name: String },
    DeleteAlert { id: i64 },
    DeleteOldAlerts { cutoff: DateTime<Utc>, count: u64 },
    DeleteNotification { id: i64, name: String },
    BulkDeleteAlerts { count: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsTab {
    General,
    Notifications,
    Enrichment,
}

#[derive(Debug, Clone)]
pub enum TagAssignmentTarget {
    Feed(i64),
    Keyword(i64),
    Alert(i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriageEnumTarget {
    Status,
    Disposition,
    Severity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriageInputTarget {
    Note,
    Owner,
}

/// A pending edit belongs to the alert that was selected when it opened.
pub struct TriagePrompt {
    pub alert_id: i64,
    pub action: TriageAction,
}

pub enum TriageAction {
    Picker(TriageEnumTarget),
    Input(TriageInputTarget, String),
}

// ── Alert Workbench View Models ─────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct AlertListItem {
    pub id: i64,
    pub title: String,
    pub criticality: Criticality,
    pub status: AlertStatus,
    pub disposition: AlertDisposition,
    pub read: bool,
    pub detected_at: DateTime<Utc>,
    pub feed_name: String,
    pub keyword_pattern: String,
}

#[derive(Debug, Clone)]
pub struct AlertDetailViewModel {
    pub snippet_match: Option<std::ops::Range<usize>>,
    pub id: i64,
    pub title: String,
    pub content_snippet: String,
    pub criticality: Criticality,
    pub effective_severity: Criticality,
    pub status: AlertStatus,
    pub disposition: AlertDisposition,
    pub read: bool,
    pub confidence_score: Option<i64>,
    pub owner: Option<String>,
    pub triage_notes: Option<String>,
    pub detected_at: DateTime<Utc>,
    pub feed_name: String,
    pub keyword_pattern: String,
    pub tags: Vec<Tag>,
    pub metadata_json: Option<String>,
    pub acknowledged_at: Option<DateTime<Utc>>,
    pub investigating_at: Option<DateTime<Utc>>,
    pub escalated_at: Option<DateTime<Utc>>,
    pub closed_at: Option<DateTime<Utc>>,
    pub closed_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EnrichmentViewModel {
    pub provider_id: i64,
    pub status: String,
    pub reputation: Option<String>,
    pub score: Option<i64>,
    pub verdict: Option<String>,
    pub summary: Option<String>,
    pub fetched_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct IndicatorViewModel {
    pub id: i64,
    pub indicator_type: String,
    pub value: String,
    pub normalized_value: String,
    pub sighting_count: i64,
    pub confidence_score: Option<i64>,
    pub risk_score: Option<i64>,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub enrichments: Vec<EnrichmentViewModel>,
}

#[derive(Debug, Clone)]
pub struct TriageEventViewModel {
    pub id: i64,
    pub event_type: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub note: Option<String>,
    pub actor: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct AlertWorkbenchBundle {
    pub detail: AlertDetailViewModel,
    pub indicators: Vec<IndicatorViewModel>,
    pub triage_events: Vec<TriageEventViewModel>,
}

impl From<&AlertWithMeta> for AlertListItem {
    fn from(item: &AlertWithMeta) -> Self {
        Self {
            id: item.alert.id,
            title: item.alert.title.clone().unwrap_or_default(),
            criticality: item.alert.effective_severity(),
            status: item.alert.status,
            disposition: item.alert.disposition,
            read: item.alert.read,
            detected_at: item.alert.detected_at,
            feed_name: item.feed_name.clone(),
            keyword_pattern: item.keyword_pattern.clone(),
        }
    }
}
