use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

use crate::auto_fetch::{AutoFetchMessage, AutoFetcher};
use crate::config::{AppConfig, Paths, TlsTrustStore};
use crate::db::{
    AlertFilter, Db, EnrichmentJobWithContext, EnrichmentProviderRecord, IndicatorRecord,
    IndicatorSearch,
};
use crate::theme::{get_runtime_theme, Theme};
use crate::types::*;
use crate::ui;
use crate::ui::alerts::state::{AlertContextTab, AlertPane, AlertWorkbenchState};
use crate::ui::command_palette::{AppAction, CommandAction, CommandId, CommandPalette, ModalKind};
use std::sync::mpsc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputMode {
    Normal,
    Typing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NotificationFormTab {
    #[default]
    Channel,
    Routing,
}

#[derive(Debug, Clone)]
pub enum NotifyWorkerMessage {
    DeliveriesProcessed {
        sent: usize,
        retrying: usize,
        failed: usize,
        error: Option<String>,
    },
    TestCompleted(crate::notify::TestDeliveryOutcome),
    TestFailed {
        notification_name: String,
        error: String,
    },
}

pub struct App {
    pub screen: Screen,
    pub prev_screen: Option<Screen>,
    pub db: Db,
    pub config: AppConfig,
    pub paths: Paths,
    pub theme: &'static Theme,
    pub running: bool,
    pub notification: Option<(String, NotificationType)>,
    pub notification_at: Option<Instant>,
    pub show_help: bool,
    pub show_confirm: Option<ConfirmDialog>,
    pub form_focus: usize,
    pub input_mode: InputMode,
    pub filter_active: bool,
    pub pending_g: bool,

    // Dashboard
    pub dashboard_selected: usize,
    pub dashboard_trend: Vec<(String, i64)>,
    pub preview: ui::workbench::Preview,
    pub dashboard_stats: Stats,
    pub dashboard_health_percent: i64,
    pub dashboard_recent_alerts: Vec<AlertWithMeta>,
    pub dashboard_criticality_data: Vec<(Criticality, i64)>,
    pub dashboard_status_counts: std::collections::HashMap<String, i64>,
    pub dashboard_disposition_counts: std::collections::HashMap<String, i64>,

    // Feeds
    pub feeds_list: Vec<FeedWithTags>,
    pub feeds_selected: usize,
    pub feeds_filter: String,
    pub feeds_show_form: bool,
    pub feeds_form: FeedForm,
    pub feeds_form_edit_id: Option<i64>,
    pub feeds_detail_view: bool,
    pub feeds_sort: usize,
    pub feeds_selected_attempts: Vec<crate::feed::diagnostics::FetchAttempt>,

    // Alerts
    pub alerts_list: Vec<AlertWithMeta>,
    pub alerts_selected: usize,
    pub alerts_filter: String,
    pub alerts_filter_criticality: Option<Criticality>,
    pub alerts_filter_unread_only: bool,
    pub alerts_filter_status: Option<AlertStatus>,
    pub alerts_filter_disposition: Option<AlertDisposition>,
    pub alerts_hide_closed: bool,
    pub alerts_detail_view: bool,
    pub alerts_bulk_mode: bool,
    pub alerts_selected_bulk: HashSet<i64>,
    pub triage_history_view: bool,
    pub triage_prompt: Option<TriagePrompt>,

    // Alert Workbench
    pub workbench_state: AlertWorkbenchState,
    pub workbench_bundle: Option<AlertWorkbenchBundle>,

    // Articles
    pub articles_list: Vec<FeedItemWithFeed>,
    pub articles_selected: usize,
    pub articles_filter: String,
    pub articles_unread_only: bool,
    pub articles_reader: bool,
    pub articles_scroll: u16,

    // Indicators
    pub indicators_list: Vec<IndicatorRecord>,
    pub indicators_selected: usize,
    pub indicators_filter: String,
    pub indicators_filter_type: Option<sentinel_ioc::IndicatorType>,

    // Enrichment queue
    pub enrichment_queue_list: Vec<EnrichmentJobWithContext>,
    pub enrichment_queue_selected: usize,
    pub enrichment_queue_filter: String,

    // Keywords
    pub keywords_list: Vec<Keyword>,
    pub keyword_tags: HashMap<i64, Vec<Tag>>,
    pub keywords_selected: usize,
    pub keywords_filter: String,
    pub keywords_show_form: bool,
    pub keywords_form: KeywordForm,
    pub keywords_form_edit_id: Option<i64>,
    pub keyword_test: Option<crate::keyword::KeywordTest>,

    // Tags
    pub tags_list: Vec<Tag>,
    pub tag_usage_counts: HashMap<i64, i64>,
    pub tags_selected: usize,
    pub tags_filter: String,
    pub tags_show_form: bool,
    pub tags_form: TagForm,
    pub tags_form_edit_id: Option<i64>,
    pub tags_assignment_mode: bool,
    pub tags_assignment_target: Option<TagAssignmentTarget>,

    // Logs
    pub logs_list: Vec<FeedHealthLog>,
    pub logs_selected: usize,
    pub logs_filter_feed: Option<i64>,
    pub logs_filter: String,

    // Settings
    pub settings_tab: SettingsTab,
    pub settings_retention_days: u32,
    pub settings_theme_name: String,
    pub settings_notifications: Vec<NotificationConfig>,
    pub settings_enrichment_providers: Vec<EnrichmentProviderRecord>,
    pub settings_enrichment_provider_selected: usize,
    pub settings_notif_form: bool,
    pub settings_notif_form_tab: NotificationFormTab,
    pub settings_notif_form_data: NotificationForm,
    pub settings_notif_form_edit_id: Option<i64>,
    pub settings_cleanup_preview: Option<u64>,
    pub settings_notif_selected: usize,
    pub settings_notif_deliveries: Vec<NotificationDeliveryRecord>,
    pub settings_notif_latest_deliveries: HashMap<i64, NotificationDeliveryRecord>,
    pub settings_notif_log_all: bool,
    pub notify_worker_tx: mpsc::Sender<NotifyWorkerMessage>,
    pub notify_worker_rx: mpsc::Receiver<NotifyWorkerMessage>,

    pub auto_fetcher: Option<AutoFetcher>,
    pub auto_fetch_rx: Option<mpsc::Receiver<AutoFetchMessage>>,
    pub settings_tls_trust_store: TlsTrustStore,
    pub settings_auto_fetch_enabled: bool,
    pub settings_auto_fetch_interval: u32,
    pub command_palette: CommandPalette,
}

/// Lists keep their cursor position (e.g. the newest log at row zero).
/// A preview follows its record instead. Return true if that record disappeared.
fn replace_rows<T>(
    follow_record: bool,
    rows: &mut Vec<T>,
    selected: &mut usize,
    updated: Vec<T>,
    id: impl Fn(&T) -> i64,
) -> bool {
    let previous = if follow_record {
        rows.get(*selected).map(&id)
    } else {
        None
    };
    let restored = previous.and_then(|old| updated.iter().position(|row| id(row) == old));
    *selected = restored.unwrap_or_else(|| (*selected).min(updated.len().saturating_sub(1)));
    *rows = updated;
    previous.is_some() && restored.is_none()
}

impl App {
    fn previewing(&self, screen: Screen) -> bool {
        (self.screen == screen && self.preview.is_expanded())
            || (screen == Screen::Articles && self.articles_reader)
    }

    fn selection_removed(&mut self, screen: Screen) {
        if screen == Screen::Articles {
            self.articles_reader = false;
            self.articles_scroll = 0;
        }
        if self.screen == screen {
            self.preview.invalidate();
        }
    }

    pub fn new(db: Db, config: AppConfig, paths: Paths) -> Self {
        let theme = get_runtime_theme(&config.theme);
        let (notify_worker_tx, notify_worker_rx) = mpsc::channel();
        let mut app = Self {
            screen: Screen::Dashboard,
            prev_screen: None,
            db,
            theme,
            workbench_state: {
                let mut state = AlertWorkbenchState::new();
                state.set_layout(config.alert_layout);
                state
            },
            config,
            paths,
            running: true,
            notification: None,
            notification_at: None,
            show_help: false,
            show_confirm: None,
            form_focus: 0,
            input_mode: InputMode::Normal,
            filter_active: false,
            pending_g: false,
            dashboard_selected: 0,
            dashboard_trend: Vec::new(),
            preview: Default::default(),
            dashboard_stats: Stats::default(),
            dashboard_health_percent: 100,
            dashboard_recent_alerts: Vec::new(),
            dashboard_criticality_data: Vec::new(),
            dashboard_status_counts: std::collections::HashMap::new(),
            dashboard_disposition_counts: std::collections::HashMap::new(),
            feeds_list: Vec::new(),
            feeds_selected: 0,
            feeds_filter: String::new(),
            feeds_show_form: false,
            feeds_form: FeedForm::default(),
            feeds_form_edit_id: None,
            feeds_detail_view: false,
            feeds_sort: 0,
            feeds_selected_attempts: Vec::new(),
            alerts_list: Vec::new(),
            alerts_selected: 0,
            alerts_filter: String::new(),
            alerts_filter_criticality: None,
            alerts_filter_unread_only: false,
            alerts_filter_status: None,
            alerts_filter_disposition: None,
            alerts_hide_closed: true,
            alerts_detail_view: false,
            alerts_bulk_mode: false,
            alerts_selected_bulk: HashSet::new(),
            triage_history_view: false,
            triage_prompt: None,
            workbench_bundle: None,
            articles_list: Vec::new(),
            articles_selected: 0,
            articles_filter: String::new(),
            articles_unread_only: false,
            articles_reader: false,
            articles_scroll: 0,
            indicators_list: Vec::new(),
            indicators_selected: 0,
            indicators_filter: String::new(),
            indicators_filter_type: None,
            enrichment_queue_list: Vec::new(),
            enrichment_queue_selected: 0,
            enrichment_queue_filter: String::new(),
            keywords_list: Vec::new(),
            keyword_tags: HashMap::new(),
            keywords_selected: 0,
            keywords_filter: String::new(),
            keywords_show_form: false,
            keywords_form: KeywordForm::default(),
            keywords_form_edit_id: None,
            keyword_test: None,
            tags_list: Vec::new(),
            tag_usage_counts: HashMap::new(),
            tags_selected: 0,
            tags_filter: String::new(),
            tags_show_form: false,
            tags_form: TagForm::default(),
            tags_form_edit_id: None,
            tags_assignment_mode: false,
            tags_assignment_target: None,
            logs_list: Vec::new(),
            logs_selected: 0,
            logs_filter_feed: None,
            logs_filter: String::new(),
            settings_tab: SettingsTab::General,
            settings_retention_days: 30,
            settings_theme_name: "dark".to_string(),
            settings_notifications: Vec::new(),
            settings_enrichment_providers: Vec::new(),
            settings_enrichment_provider_selected: 0,
            settings_notif_form: false,
            settings_notif_form_tab: NotificationFormTab::Channel,
            settings_notif_form_data: NotificationForm::default(),
            settings_notif_form_edit_id: None,
            settings_cleanup_preview: None,
            settings_notif_selected: 0,
            settings_notif_deliveries: Vec::new(),
            settings_notif_latest_deliveries: HashMap::new(),
            settings_notif_log_all: false,
            notify_worker_tx,
            notify_worker_rx,
            auto_fetcher: None,
            auto_fetch_rx: None,
            settings_tls_trust_store: TlsTrustStore::Bundled,
            settings_auto_fetch_enabled: false,
            settings_auto_fetch_interval: 30,
            command_palette: CommandPalette::new(),
        };
        app.refresh_dashboard();
        app.refresh_feeds();
        app.refresh_alerts();
        app.refresh_articles();
        app.refresh_indicators();
        app.refresh_enrichment_queue();
        app.refresh_keywords();
        app.refresh_tags();
        app.refresh_logs();
        app.refresh_settings();
        app.settings_auto_fetch_enabled = app.config.auto_fetch.enabled;
        app.settings_auto_fetch_interval = app.config.auto_fetch.interval_minutes;
        app.settings_tls_trust_store = app.config.network.tls_trust_store;

        if app.config.auto_fetch.enabled {
            let (tx, rx) = mpsc::channel();
            let fetcher = match AutoFetcher::spawn(
                app.paths.db_file.clone(),
                app.config.auto_fetch.interval_minutes,
                app.config.network.tls_trust_store,
                app.config.clone(),
                tx,
            ) {
                Ok(fetcher) => fetcher,
                Err(e) => {
                    eprintln!("Failed to start auto-fetcher: {}", e);
                    return app;
                }
            };
            app.auto_fetcher = Some(fetcher);
            app.auto_fetch_rx = Some(rx);
        }
        app
    }

    pub fn on_tick(&mut self) {
        if self
            .notification_at
            .map(|shown_at| shown_at.elapsed().as_secs() >= 4)
            .unwrap_or(false)
        {
            self.clear_notification();
        }

        if let Some(rx) = &self.auto_fetch_rx {
            if let Ok(msg) = rx.try_recv() {
                match msg {
                    AutoFetchMessage::Completed {
                        feeds_attempted,
                        feeds_succeeded,
                        alerts_created,
                        notifications_sent,
                        notifications_failed,
                        errors,
                    } => {
                        self.refresh_dashboard();
                        self.refresh_alerts();
                        self.refresh_articles();
                        self.refresh_indicators();
                        self.refresh_feeds();
                        self.refresh_logs();
                        self.refresh_notification_deliveries();

                        let mut msg_text = format!(
                            "Auto-fetched {}/{} feed(s), created {} alert(s)",
                            feeds_succeeded, feeds_attempted, alerts_created
                        );
                        if notifications_sent > 0 || notifications_failed > 0 {
                            msg_text.push_str(&format!(
                                " — notifications: {} sent, {} failed",
                                notifications_sent, notifications_failed
                            ));
                        }
                        if !errors.is_empty() {
                            msg_text
                                .push_str(&format!(" ({} error(s) — check logs)", errors.len()));
                        }
                        let notif_type = if !errors.is_empty() || notifications_failed > 0 {
                            crate::types::NotificationType::Warning
                        } else {
                            crate::types::NotificationType::Success
                        };
                        self.set_notification(msg_text, notif_type);
                    }
                    AutoFetchMessage::Stopped => {
                        self.set_notification(
                            "Auto-fetch stopped".to_string(),
                            crate::types::NotificationType::Info,
                        );
                    }
                }
            }
        }

        while let Ok(msg) = self.notify_worker_rx.try_recv() {
            self.refresh_notification_deliveries();
            match msg {
                NotifyWorkerMessage::DeliveriesProcessed {
                    sent,
                    retrying,
                    failed,
                    error,
                } => {
                    if let Some(error) = error {
                        self.set_notification(error, crate::types::NotificationType::Error);
                    } else if failed > 0 || retrying > 0 {
                        self.set_notification(
                            format!(
                                "Notifications: {} sent, {} failed, {} retrying",
                                sent, failed, retrying
                            ),
                            crate::types::NotificationType::Warning,
                        );
                    } else if sent > 0 {
                        self.set_notification(
                            format!("Notifications: {} sent", sent),
                            crate::types::NotificationType::Success,
                        );
                    }
                }
                NotifyWorkerMessage::TestCompleted(outcome) => {
                    let message =
                        crate::feed::diagnostics::redact_diagnostic_text(&outcome.message);
                    let notification_type = if outcome.sent {
                        crate::types::NotificationType::Success
                    } else {
                        crate::types::NotificationType::Error
                    };
                    self.set_notification(message, notification_type);
                }
                NotifyWorkerMessage::TestFailed {
                    notification_name,
                    error,
                } => {
                    self.set_notification(
                        format!(
                            "Test notification to '{}' failed: {}",
                            notification_name,
                            crate::feed::diagnostics::redact_diagnostic_text(&error)
                        ),
                        crate::types::NotificationType::Error,
                    );
                }
            }
        }
    }

    pub fn set_notification(&mut self, msg: String, typ: NotificationType) {
        self.notification = Some((msg, typ));
        self.notification_at = Some(Instant::now());
    }

    pub fn clear_notification(&mut self) {
        self.notification = None;
        self.notification_at = None;
    }

    pub fn switch_screen(&mut self, screen: Screen) {
        self.preview = Default::default();
        self.prev_screen = Some(self.screen);
        self.screen = screen;
        self.show_help = false;
        self.show_confirm = None;
        self.form_focus = 0;
        self.input_mode = InputMode::Normal;
        self.filter_active = false;
        self.pending_g = false;
        match screen {
            Screen::Dashboard => self.refresh_dashboard(),
            Screen::Feeds => self.refresh_feeds(),
            Screen::Alerts => self.refresh_alerts(),
            Screen::Articles => self.refresh_articles(),
            Screen::Indicators => self.refresh_indicators(),
            Screen::EnrichmentQueue => self.refresh_enrichment_queue(),
            Screen::Keywords => self.refresh_keywords(),
            Screen::Tags => self.refresh_tags(),
            Screen::Logs => self.refresh_logs(),
            Screen::Settings => self.refresh_settings(),
        }
    }

    pub fn go_back(&mut self) {
        self.preview = Default::default();
        if let Some(prev) = self.prev_screen.take() {
            self.screen = prev;
            if prev == Screen::Dashboard {
                self.refresh_dashboard();
            }
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if self.command_palette.state.is_open {
            self.handle_palette_key(key);
            return;
        }

        if self.show_help {
            if key.code == KeyCode::Esc
                || key.code == KeyCode::Char('?')
                || key.code == KeyCode::F(1)
            {
                self.show_help = false;
            }
            return;
        }

        if self.show_confirm.is_some() {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => self.confirm_action(),
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => self.show_confirm = None,
                _ => {}
            }
            return;
        }

        if self.filter_active {
            self.handle_filter_key(key);
            return;
        }

        if self.tags_assignment_mode {
            self.handle_tag_assignment_key(key);
            return;
        }

        if self.screen == Screen::Keywords && self.keyword_test.is_some() {
            ui::keywords::handle_key(self, key);
            return;
        }

        // Modal shortcuts (notably 1/2) take precedence over screen navigation.
        if self.screen == Screen::Settings && self.settings_notif_form {
            ui::settings::handle_key(self, key);
            return;
        }

        // Alert prompts own digits and Esc, including while a note is being typed.
        if self.screen == Screen::Alerts
            && (self.triage_prompt.is_some() || self.triage_history_view || self.alerts_bulk_mode)
        {
            ui::alerts::handle_key(self, key);
            return;
        }

        if self.input_mode == InputMode::Typing {
            if key.code == KeyCode::Esc {
                self.input_mode = InputMode::Normal;
                return;
            }
            self.handle_screen_key(key);
            return;
        }

        if self.in_form() {
            self.handle_screen_key(key);
            return;
        }
        if ui::workbench::handle_key(self, key) {
            return;
        }

        match key.code {
            KeyCode::Char('q') => self.running = false,
            KeyCode::Char('1') => self.switch_screen(Screen::Dashboard),
            KeyCode::Char('2') => self.switch_screen(Screen::Feeds),
            KeyCode::Char('3') => self.switch_screen(Screen::Alerts),
            KeyCode::Char('4') => self.switch_screen(Screen::Articles),
            KeyCode::Char('5') => self.switch_screen(Screen::Indicators),
            KeyCode::Char('6') => self.switch_screen(Screen::EnrichmentQueue),
            KeyCode::Char('7') => self.switch_screen(Screen::Keywords),
            KeyCode::Char('8') => self.switch_screen(Screen::Tags),
            KeyCode::Char('9') => self.switch_screen(Screen::Logs),
            KeyCode::Char('0') => self.switch_screen(Screen::Settings),
            KeyCode::Char('?') | KeyCode::F(1) => self.show_help = true,
            KeyCode::Char('/') => self.start_filter(),
            KeyCode::Char(':') => {
                let context = self.command_context();
                self.command_palette.state.open_colon(&context);
            }
            KeyCode::Char('p') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                let context = self.command_context();
                self.command_palette.state.open_fuzzy(&context);
            }
            KeyCode::Esc => self.handle_esc(),
            _ => self.handle_screen_key(key),
        }
    }

    fn handle_palette_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => {
                self.command_palette.state.close();
            }
            KeyCode::Enter => {
                if let Some(cmd) = self.command_palette.state.selected_command() {
                    let cmd_id = cmd.id;
                    let action = cmd.action;
                    let valid = self
                        .command_palette
                        .state
                        .can_execute(cmd, &self.command_context());
                    self.command_palette.state.close();
                    if !valid {
                        self.set_notification(
                            "Selection changed. Command canceled.".into(),
                            NotificationType::Warning,
                        );
                        return;
                    }
                    self.execute_command(cmd_id, action);
                }
            }
            KeyCode::Up => {
                self.command_palette.state.move_up();
            }
            KeyCode::Down => {
                self.command_palette.state.move_down();
            }
            KeyCode::Char('p') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.command_palette.state.move_up();
            }
            KeyCode::Char('n') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.command_palette.state.move_down();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.command_palette.state.clear_input();
            }
            KeyCode::Backspace => {
                self.command_palette.state.backspace();
            }
            KeyCode::Char(c) => {
                self.command_palette.state.input_char(c);
            }
            _ => {}
        }
    }

    fn command_context(&self) -> ui::command_palette::registry::CommandContext {
        let has_channel = |channel| {
            self.settings_notifications
                .iter()
                .any(|notification| notification.enabled && notification.channel == channel)
        };
        ui::command_palette::registry::CommandContext {
            current_screen: self.screen,
            selected_feed_id: self
                .feeds_list
                .get(self.feeds_selected)
                .map(|row| row.feed.id),
            selected_alert_id: self.selected_alert_id(),
            selected_keyword_id: self
                .keywords_list
                .get(self.keywords_selected)
                .map(|row| row.id),
            selected_notification_id: self
                .settings_notifications
                .get(self.settings_notif_selected)
                .map(|row| row.id),
            discord_configured: has_channel(NotificationChannel::Discord),
            webhook_configured: has_channel(NotificationChannel::Webhook),
            email_configured: has_channel(NotificationChannel::Email),
            slack_configured: has_channel(NotificationChannel::Slack),
            teams_configured: has_channel(NotificationChannel::Teams),
            ntfy_configured: has_channel(NotificationChannel::Ntfy),
            matrix_configured: has_channel(NotificationChannel::Matrix),
        }
    }

    fn execute_command(&mut self, _cmd_id: CommandId, action: CommandAction) {
        match action {
            CommandAction::Navigate(screen) => {
                self.switch_screen(screen);
                self.set_notification(
                    format!("Opened {}", screen),
                    crate::types::NotificationType::Info,
                );
            }
            CommandAction::OpenModal(modal) => {
                if modal == ModalKind::Help {
                    self.show_help = true;
                }
            }
            CommandAction::Dispatch(app_action) => {
                self.handle_app_action(app_action);
            }
            CommandAction::Quit => {
                self.running = false;
            }
        }
    }

    fn handle_app_action(&mut self, action: AppAction) {
        match action {
            AppAction::Refresh => {
                match self.screen {
                    Screen::Dashboard => self.refresh_dashboard(),
                    Screen::Feeds => self.refresh_feeds(),
                    Screen::Alerts => self.refresh_alerts(),
                    Screen::Articles => self.refresh_articles(),
                    Screen::Indicators => self.refresh_indicators(),
                    Screen::EnrichmentQueue => self.refresh_enrichment_queue(),
                    Screen::Keywords => self.refresh_keywords(),
                    Screen::Tags => self.refresh_tags(),
                    Screen::Logs => self.refresh_logs(),
                    Screen::Settings => self.refresh_settings(),
                }
                self.set_notification(
                    "Refreshed".to_string(),
                    crate::types::NotificationType::Success,
                );
            }
            AppAction::FeedAdd => {
                self.open_feed_add_form();
            }
            AppAction::FeedEditSelected => {
                if let Some(ft) = self.feeds_list.get(self.feeds_selected) {
                    let f = &ft.feed;
                    self.feeds_form = crate::types::FeedForm {
                        name: f.name.clone(),
                        url: f.url.clone(),
                        feed_type: f.feed_type,
                        interval_secs: f.interval_secs,
                        enabled: f.enabled,
                        api_template_id: f.api_template_id,
                        api_key: f.api_key.clone().unwrap_or_default(),
                        custom_headers: f.custom_headers.clone().unwrap_or_default(),
                        tor_proxy: f.tor_proxy.clone().unwrap_or_default(),
                    };
                    self.feeds_form_edit_id = Some(f.id);
                    self.feeds_show_form = true;
                    self.form_focus = 0;
                    self.input_mode = InputMode::Normal;
                    self.set_notification(
                        "Edit feed form opened".to_string(),
                        crate::types::NotificationType::Info,
                    );
                } else {
                    self.set_notification(
                        "No feed selected".to_string(),
                        crate::types::NotificationType::Warning,
                    );
                }
            }
            AppAction::FeedCheckSelected => {
                if self.feeds_list.is_empty() {
                    self.set_notification(
                        "No feed selected".to_string(),
                        crate::types::NotificationType::Warning,
                    );
                } else {
                    self.fetch_selected_feed();
                }
            }
            AppAction::FeedCheckAll => {
                self.set_notification(
                    "Checking all enabled feeds...".to_string(),
                    crate::types::NotificationType::Info,
                );
            }
            AppAction::FeedEnableSelected => {
                if let Some(feed_id) = self
                    .feeds_list
                    .get(self.feeds_selected)
                    .map(|ft| ft.feed.id)
                {
                    let _ = self.db.toggle_feed_enabled(feed_id);
                    self.refresh_feeds();
                    if let Some(ft) = self.feeds_list.get(self.feeds_selected) {
                        self.set_notification(
                            format!("Feed '{}' enabled", ft.feed.name),
                            crate::types::NotificationType::Success,
                        );
                    }
                } else {
                    self.set_notification(
                        "No feed selected".to_string(),
                        crate::types::NotificationType::Warning,
                    );
                }
            }
            AppAction::FeedDisableSelected => {
                if let Some(feed_id) = self
                    .feeds_list
                    .get(self.feeds_selected)
                    .map(|ft| ft.feed.id)
                {
                    let _ = self.db.toggle_feed_enabled(feed_id);
                    self.refresh_feeds();
                    if let Some(ft) = self.feeds_list.get(self.feeds_selected) {
                        self.set_notification(
                            format!("Feed '{}' disabled", ft.feed.name),
                            crate::types::NotificationType::Success,
                        );
                    }
                } else {
                    self.set_notification(
                        "No feed selected".to_string(),
                        crate::types::NotificationType::Warning,
                    );
                }
            }
            AppAction::AlertShowUnread => {
                self.alerts_filter_unread_only = true;
                self.refresh_alerts();
                self.switch_screen(Screen::Alerts);
                self.set_notification(
                    "Showing unread alerts".to_string(),
                    crate::types::NotificationType::Info,
                );
            }
            AppAction::AlertShowCritical => {
                self.alerts_filter_criticality = Some(crate::types::Criticality::Critical);
                self.refresh_alerts();
                self.switch_screen(Screen::Alerts);
                self.set_notification(
                    "Showing critical alerts".to_string(),
                    crate::types::NotificationType::Info,
                );
            }
            AppAction::AlertOpenSelected => {
                if !self.show_selected_alert() {
                    return;
                }
                let state = &mut self.workbench_state;
                if state.layout == crate::config::AlertLayout::Classic {
                    state.focus_pane(AlertPane::Details);
                } else {
                    state.set_layout(crate::config::AlertLayout::Reader);
                }
            }
            AppAction::AlertMarkSelectedRead | AppAction::AlertMarkSelectedUnread => {
                let Some(id) = self.selected_alert_id() else {
                    self.set_notification("No alert selected".into(), NotificationType::Warning);
                    return;
                };
                let read = matches!(action, AppAction::AlertMarkSelectedRead);
                if let Err(err) = self.db.mark_alert_read(id, read) {
                    self.set_notification(
                        format!("Read status unchanged: {err}"),
                        NotificationType::Error,
                    );
                    return;
                }
                self.refresh_alerts();
                self.refresh_dashboard();
                let state = if read { "read" } else { "unread" };
                self.set_notification(
                    format!("Alert marked as {state}"),
                    NotificationType::Success,
                );
            }
            AppAction::AlertMarkVisibleRead => {
                let _ = self.db.mark_all_alerts_read(true);
                self.refresh_alerts();
                self.refresh_dashboard();
                self.set_notification(
                    "All alerts marked as read".to_string(),
                    crate::types::NotificationType::Success,
                );
            }
            AppAction::AlertExportSelectedMarkdown => {
                self.export_selected_alert_markdown();
            }
            AppAction::AlertExportVisibleMarkdown => {
                let report_service = crate::report::ReportService::new();
                let filter = AlertFilter {
                    text: if self.alerts_filter.is_empty() {
                        None
                    } else {
                        Some(self.alerts_filter.clone())
                    },
                    criticality: self.alerts_filter_criticality,
                    unread_only: self.alerts_filter_unread_only,
                    status: self.alerts_filter_status,
                    disposition: self.alerts_filter_disposition,
                    open_only: self.alerts_hide_closed,
                    limit: Some(500),
                    ..AlertFilter::default()
                };
                let options = threatdeck_report::ReportExportOptions {
                    report_type: threatdeck_report::ReportType::AlertCollection,
                    format: threatdeck_report::ExportFormat::Markdown,
                    output_path: None,
                    include_raw_content: false,
                    include_metadata: true,
                    include_iocs: true,
                    include_enrichment: true,
                    include_triage_history: true,
                    include_feed_health: false,
                    include_tags: true,
                    redact_secrets: true,
                    overwrite: false,
                    generated_by: None,
                };
                let export_dir = self.paths.data_dir.join("exports");
                match report_service.export_visible_alerts_report(
                    &self.db,
                    &self.alerts_list,
                    &filter,
                    &options,
                    &export_dir,
                ) {
                    Ok(result) => {
                        self.set_notification(
                            format!(
                                "Exported {} alerts: {}",
                                self.alerts_list.len(),
                                result.path.display()
                            ),
                            crate::types::NotificationType::Success,
                        );
                    }
                    Err(e) => {
                        self.set_notification(
                            format!("Export failed: {}", e),
                            crate::types::NotificationType::Error,
                        );
                    }
                }
            }
            AppAction::FeedHealthExportMarkdown => {
                let report_service = crate::report::ReportService::new();
                let options = threatdeck_report::ReportExportOptions {
                    report_type: threatdeck_report::ReportType::FeedHealth,
                    format: threatdeck_report::ExportFormat::Markdown,
                    output_path: None,
                    include_raw_content: false,
                    include_metadata: true,
                    include_iocs: false,
                    include_enrichment: false,
                    include_triage_history: false,
                    include_feed_health: true,
                    include_tags: false,
                    redact_secrets: true,
                    overwrite: false,
                    generated_by: None,
                };
                let export_dir = self.paths.data_dir.join("exports");
                match report_service.export_feed_health_report(&self.db, &options, &export_dir) {
                    Ok(result) => {
                        self.set_notification(
                            format!("Exported feed health: {}", result.path.display()),
                            crate::types::NotificationType::Success,
                        );
                    }
                    Err(e) => {
                        self.set_notification(
                            format!("Export failed: {}", e),
                            crate::types::NotificationType::Error,
                        );
                    }
                }
            }
            AppAction::KeywordAdd => {
                self.open_keyword_add_form();
            }
            AppAction::KeywordEditSelected => {
                if let Some(k) = self.keywords_list.get(self.keywords_selected) {
                    self.keywords_form = crate::types::KeywordForm {
                        pattern: k.pattern.clone(),
                        is_regex: k.is_regex,
                        case_sensitive: k.case_sensitive,
                        criticality: k.criticality,
                        enabled: k.enabled,
                    };
                    self.keywords_form_edit_id = Some(k.id);
                    self.keywords_show_form = true;
                    self.form_focus = 0;
                    self.input_mode = InputMode::Normal;
                    self.set_notification(
                        "Edit keyword form opened".to_string(),
                        crate::types::NotificationType::Info,
                    );
                } else {
                    self.set_notification(
                        "No keyword selected".to_string(),
                        crate::types::NotificationType::Warning,
                    );
                }
            }
            AppAction::KeywordTestSelected => self.open_keyword_test(),
            AppAction::DoctorRun => {
                self.set_notification(
                    "Doctor checks not yet implemented".to_string(),
                    crate::types::NotificationType::Warning,
                );
            }
            AppAction::DoctorTor => {
                self.set_notification(
                    "Tor check not yet implemented".to_string(),
                    crate::types::NotificationType::Warning,
                );
            }
            AppAction::DoctorDatabase => {
                self.set_notification(
                    "Database check not yet implemented".to_string(),
                    crate::types::NotificationType::Warning,
                );
            }
            AppAction::DoctorNotifications => {
                if self.settings_notifications.is_empty() {
                    self.set_notification(
                        "No notification channels configured".to_string(),
                        crate::types::NotificationType::Warning,
                    );
                } else {
                    let total = self.settings_notifications.len();
                    let mut valid = 0usize;
                    let mut first_issue = None;
                    for cfg in &self.settings_notifications {
                        match crate::notify::diagnose_notification_config(cfg) {
                            Ok(_) => valid += 1,
                            Err(error) => {
                                if first_issue.is_none() {
                                    first_issue = Some(format!(
                                        "{}: {}",
                                        cfg.name,
                                        crate::feed::diagnostics::redact_diagnostic_text(&error)
                                    ));
                                }
                            }
                        }
                    }
                    match first_issue {
                        Some(issue) => self.set_notification(
                            format!(
                                "{} valid, {} invalid notification channel(s). First issue: {}",
                                valid,
                                total - valid,
                                issue
                            ),
                            crate::types::NotificationType::Warning,
                        ),
                        None => self.set_notification(
                            format!("All {} notification channel(s) are valid", valid),
                            crate::types::NotificationType::Success,
                        ),
                    }
                }
            }
            AppAction::NotifyTestDiscord => {
                self.test_first_notification(NotificationChannel::Discord)
            }
            AppAction::NotifyTestWebhook => {
                self.test_first_notification(NotificationChannel::Webhook)
            }
            AppAction::NotifyTestEmail => self.test_first_notification(NotificationChannel::Email),
            AppAction::NotifyTestSlack => self.test_first_notification(NotificationChannel::Slack),
            AppAction::NotifyTestTeams => self.test_first_notification(NotificationChannel::Teams),
            AppAction::NotifyTestNtfy => self.test_first_notification(NotificationChannel::Ntfy),
            AppAction::NotifyTestMatrix => {
                self.test_first_notification(NotificationChannel::Matrix)
            }
            AppAction::NotifyTestSelected => {
                if let Some(cfg) = self
                    .settings_notifications
                    .get(self.settings_notif_selected)
                    .cloned()
                {
                    self.spawn_test_notification(cfg);
                } else {
                    self.set_notification(
                        "No notification selected".to_string(),
                        crate::types::NotificationType::Warning,
                    );
                }
            }
            AppAction::NotifyProcessPending => {
                self.spawn_process_pending_notifications(50);
                self.set_notification(
                    "Processing pending notifications...".to_string(),
                    crate::types::NotificationType::Info,
                );
            }
            AppAction::AlertFocusList => self.focus_alert_pane(AlertPane::List),
            AppAction::AlertFocusDetails => self.focus_alert_pane(AlertPane::Details),
            AppAction::AlertFocusContext => self.focus_alert_pane(AlertPane::Context),
            AppAction::AlertContextIocs => {
                self.set_alert_context_tab(AlertContextTab::Iocs);
            }
            AppAction::AlertContextMetadata => {
                self.set_alert_context_tab(AlertContextTab::Metadata);
            }
            AppAction::AlertContextHistory => {
                self.set_alert_context_tab(AlertContextTab::TriageHistory);
            }
            AppAction::AlertTriageAcknowledge => self.triage_acknowledge(),
            AppAction::AlertTriageInvestigate => self.triage_investigate(),
            AppAction::AlertTriageEscalate => self.triage_escalate(),
            AppAction::AlertTriageClose => self.triage_close(),
        }
    }

    fn test_first_notification(&mut self, channel: NotificationChannel) {
        match self
            .settings_notifications
            .iter()
            .find(|cfg| cfg.enabled && cfg.channel == channel)
            .cloned()
        {
            Some(cfg) => self.spawn_test_notification(cfg),
            None => self.set_notification(
                format!("No enabled {channel:?} notification configured"),
                crate::types::NotificationType::Warning,
            ),
        }
    }

    fn open_feed_add_form(&mut self) {
        if self.screen != Screen::Feeds {
            self.switch_screen(Screen::Feeds);
        }
        self.feeds_show_form = true;
        self.feeds_form = crate::types::FeedForm::default();
        self.feeds_form_edit_id = None;
        self.input_mode = InputMode::Typing;
        self.form_focus = 0;
        self.set_notification(
            "Add feed form opened".to_string(),
            crate::types::NotificationType::Info,
        );
    }

    pub(crate) fn open_keyword_test(&mut self) {
        let Some(keyword) = self.keywords_list.get(self.keywords_selected).cloned() else {
            self.set_notification("No keyword selected".into(), NotificationType::Warning);
            return;
        };
        if self.screen != Screen::Keywords {
            self.switch_screen(Screen::Keywords);
        }
        self.keyword_test = Some(crate::keyword::KeywordTest::new(keyword));
    }

    fn open_keyword_add_form(&mut self) {
        if self.screen != Screen::Keywords {
            self.switch_screen(Screen::Keywords);
        }
        self.keywords_show_form = true;
        self.keywords_form = crate::types::KeywordForm::default();
        self.keywords_form_edit_id = None;
        self.input_mode = InputMode::Typing;
        self.form_focus = 0;
        self.set_notification(
            "Add keyword form opened".to_string(),
            crate::types::NotificationType::Info,
        );
    }

    pub(crate) fn focus_missing_field(&mut self, index: usize, label: &str) {
        self.form_focus = index;
        self.input_mode = InputMode::Typing;
        self.set_notification(format!("{label} is required"), NotificationType::Error);
    }

    /// Returns true if a data-entry form (not a test/assignment overlay) is active.
    /// Used to decide whether global shortcuts like 'q' should be suppressed.
    fn in_form(&self) -> bool {
        match self.screen {
            Screen::Feeds => self.feeds_show_form,
            Screen::Keywords => self.keywords_show_form,
            Screen::Tags => self.tags_show_form,
            Screen::Settings => self.settings_notif_form,
            Screen::Alerts => self.triage_prompt.is_some(),
            _ => false,
        }
    }

    fn handle_esc(&mut self) {
        if self.screen == Screen::Alerts
            && !self.alerts_detail_view
            && ui::alerts::events::back(self)
        {
            return;
        }
        if self.filter_active {
            self.clear_current_filter();
            self.filter_active = false;
        } else if self.screen == Screen::Feeds && self.feeds_detail_view {
            self.feeds_detail_view = false;
        } else if self.feeds_show_form {
            self.feeds_show_form = false;
            self.feeds_form = FeedForm::default();
            self.feeds_form_edit_id = None;
            self.input_mode = InputMode::Normal;
            self.form_focus = 0;
        } else if self.triage_history_view {
            self.triage_history_view = false;
        } else if self.screen == Screen::Alerts && self.alerts_detail_view {
            self.alerts_detail_view = false;
        } else if self.alerts_bulk_mode {
            self.alerts_bulk_mode = false;
            self.alerts_selected_bulk.clear();
        } else if self.screen == Screen::Articles && self.articles_reader {
            self.articles_reader = false;
            self.refresh_articles();
        } else if self.keywords_show_form {
            self.keywords_show_form = false;
            self.keywords_form = KeywordForm::default();
            self.keywords_form_edit_id = None;
            self.input_mode = InputMode::Normal;
            self.form_focus = 0;
        } else if self.tags_show_form {
            self.tags_show_form = false;
            self.tags_form = TagForm::default();
            self.tags_form_edit_id = None;
            self.input_mode = InputMode::Normal;
            self.form_focus = 0;
        } else if self.tags_assignment_mode {
            self.tags_assignment_mode = false;
            self.tags_assignment_target = None;
        } else {
            self.go_back();
        }
    }

    fn start_filter(&mut self) {
        if !matches!(self.screen, Screen::Dashboard | Screen::Settings) && !self.in_form() {
            self.filter_active = true;
            self.input_mode = InputMode::Typing;
        }
    }

    fn handle_filter_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => {
                self.clear_current_filter();
                self.filter_active = false;
                self.input_mode = InputMode::Normal;
            }
            KeyCode::Enter => {
                self.filter_active = false;
                self.input_mode = InputMode::Normal;
            }
            KeyCode::Backspace => {
                self.current_filter_mut().pop();
                self.refresh_current_filter_screen();
            }
            KeyCode::Char(c) => {
                self.current_filter_mut().push(c);
                self.refresh_current_filter_screen();
            }
            _ => {}
        }
    }

    fn current_filter_mut(&mut self) -> &mut String {
        match self.screen {
            Screen::Feeds => &mut self.feeds_filter,
            Screen::Alerts => &mut self.alerts_filter,
            Screen::Articles => &mut self.articles_filter,
            Screen::Indicators => &mut self.indicators_filter,
            Screen::EnrichmentQueue => &mut self.enrichment_queue_filter,
            Screen::Keywords => &mut self.keywords_filter,
            Screen::Tags => &mut self.tags_filter,
            Screen::Logs => &mut self.logs_filter,
            _ => &mut self.feeds_filter,
        }
    }

    fn clear_current_filter(&mut self) {
        self.current_filter_mut().clear();
        self.refresh_current_filter_screen();
    }

    pub fn clear_saved_filter(&mut self) -> bool {
        if self.current_filter_mut().is_empty() {
            return false;
        }
        self.clear_current_filter();
        true
    }

    fn refresh_current_filter_screen(&mut self) {
        match self.screen {
            Screen::Feeds => self.refresh_feeds(),
            Screen::Alerts => self.refresh_alerts(),
            Screen::Articles => self.refresh_articles(),
            Screen::Indicators => self.refresh_indicators(),
            Screen::EnrichmentQueue => self.refresh_enrichment_queue(),
            Screen::Keywords => self.refresh_keywords(),
            Screen::Tags => self.refresh_tags(),
            Screen::Logs => self.refresh_logs(),
            _ => {}
        }
    }

    fn handle_tag_assignment_key(&mut self, key: KeyEvent) {
        use crate::ui::list::{motion_from_key, move_selection};

        if let Some(motion) = motion_from_key(key, &mut self.pending_g) {
            self.tags_selected = move_selection(self.tags_selected, self.tags_list.len(), motion);
            return;
        }

        match key.code {
            KeyCode::Esc | KeyCode::Enter => {
                self.tags_assignment_mode = false;
                self.tags_assignment_target = None;
                self.refresh_feeds();
                self.refresh_alerts();
                self.refresh_keywords();
                self.set_notification("Tags updated".into(), NotificationType::Success);
            }
            KeyCode::Char(' ') => {
                if let (Some(target), Some(tag)) = (
                    self.tags_assignment_target.clone(),
                    self.tags_list.get(self.tags_selected),
                ) {
                    let tag_id = tag.id;
                    let assigned = match target {
                        TagAssignmentTarget::Feed(id) => self
                            .db
                            .get_feed_tags(id)
                            .map(|tags| tags.iter().any(|t| t.id == tag_id))
                            .unwrap_or(false),
                        TagAssignmentTarget::Keyword(id) => self
                            .db
                            .get_keyword_tags(id)
                            .map(|tags| tags.iter().any(|t| t.id == tag_id))
                            .unwrap_or(false),
                        TagAssignmentTarget::Alert(id) => self
                            .db
                            .get_alert_tags(id)
                            .map(|tags| tags.iter().any(|t| t.id == tag_id))
                            .unwrap_or(false),
                    };
                    let res = match target {
                        TagAssignmentTarget::Feed(id) if assigned => {
                            self.db.remove_tag_from_feed(id, tag_id)
                        }
                        TagAssignmentTarget::Feed(id) => self.db.assign_tag_to_feed(id, tag_id),
                        TagAssignmentTarget::Keyword(id) if assigned => {
                            self.db.remove_tag_from_keyword(id, tag_id)
                        }
                        TagAssignmentTarget::Keyword(id) => {
                            self.db.assign_tag_to_keyword(id, tag_id)
                        }
                        TagAssignmentTarget::Alert(id) if assigned => {
                            self.db.remove_tag_from_alert(id, tag_id)
                        }
                        TagAssignmentTarget::Alert(id) => self.db.assign_tag_to_alert(id, tag_id),
                    };
                    if res.is_err() {
                        self.set_notification(
                            "Unable to update tag".into(),
                            NotificationType::Error,
                        );
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_screen_key(&mut self, key: KeyEvent) {
        match self.screen {
            Screen::Dashboard => ui::dashboard::handle_key(self, key),
            Screen::Feeds => ui::feeds::handle_key(self, key),
            Screen::Alerts => ui::alerts::handle_key(self, key),
            Screen::Articles => ui::articles::handle_key(self, key),
            Screen::Indicators => ui::indicators::handle_key(self, key),
            Screen::EnrichmentQueue => ui::enrichment_queue::handle_key(self, key),
            Screen::Keywords => ui::keywords::handle_key(self, key),
            Screen::Tags => ui::tags::handle_key(self, key),
            Screen::Logs => ui::logs::handle_key(self, key),
            Screen::Settings => ui::settings::handle_key(self, key),
        }
    }

    pub fn confirm_action(&mut self) {
        if let Some(dialog) = self.show_confirm.take() {
            match dialog {
                ConfirmDialog::DeleteFeed { id, .. } => match self.db.delete_feed(id) {
                    Ok(()) => {
                        self.refresh_feeds();
                        self.set_notification("Feed deleted".into(), NotificationType::Success);
                    }
                    Err(e) => {
                        self.refresh_feeds();
                        self.set_notification(
                                format!(
                                    "Failed to delete feed (associated alerts may prevent deletion): {e}"
                                ),
                                NotificationType::Error,
                            );
                    }
                },
                ConfirmDialog::DeleteKeyword { id, .. } => {
                    let _ = self.db.delete_keyword(id);
                    self.refresh_keywords();
                    self.refresh_alerts();
                    self.set_notification("Keyword deleted".into(), NotificationType::Success);
                }
                ConfirmDialog::DeleteTag { id, .. } => {
                    let _ = self.db.delete_tag(id);
                    self.refresh_tags();
                    self.set_notification("Tag deleted".into(), NotificationType::Success);
                }
                ConfirmDialog::DeleteAlert { id } => {
                    let _ = self.db.delete_alert(id);
                    self.refresh_alerts();
                    self.refresh_indicators();
                    self.refresh_dashboard();
                    self.set_notification("Alert deleted".into(), NotificationType::Success);
                }
                ConfirmDialog::DeleteOldAlerts { cutoff, .. } => {
                    match self.db.delete_old_alerts(cutoff) {
                        Ok(count) => {
                            let mut message = format!("Deleted {} old alerts", count);
                            let mut notification_type = NotificationType::Success;
                            match self.db.prune_old_ingestion_data(cutoff) {
                                Ok(summary) => {
                                    let mut pruned = Vec::new();
                                    for (removed, label) in [
                                        (summary.feed_items_deleted, "feed items"),
                                        (summary.fetch_attempts_deleted, "fetch attempts"),
                                        (summary.enrichment_results_deleted, "enrichment results"),
                                        (summary.rate_limit_entries_deleted, "rate-limit entries"),
                                        (
                                            summary.notification_deliveries_deleted,
                                            "notification deliveries",
                                        ),
                                    ] {
                                        if removed > 0 {
                                            pruned.push(format!("{} {}", removed, label));
                                        }
                                    }
                                    if !pruned.is_empty() {
                                        message.push_str(&format!(
                                            " and pruned {}",
                                            pruned.join(", ")
                                        ));
                                    }
                                }
                                Err(e) => {
                                    message.push_str(&format!(" (pruning old data failed: {e})"));
                                    notification_type = NotificationType::Error;
                                }
                            }
                            self.set_notification(message, notification_type);
                            self.refresh_alerts();
                            self.refresh_indicators();
                            self.refresh_dashboard();
                        }
                        Err(e) => {
                            self.set_notification(format!("Error: {}", e), NotificationType::Error)
                        }
                    }
                }
                ConfirmDialog::DeleteNotification { id, .. } => {
                    let _ = self.db.delete_notification(id);
                    self.refresh_settings();
                    self.set_notification("Notification deleted".into(), NotificationType::Success);
                }
                ConfirmDialog::BulkDeleteAlerts { .. } => {
                    let ids: Vec<i64> = self.alerts_selected_bulk.iter().copied().collect();
                    match self.db.delete_alerts_by_ids(&ids) {
                        Ok(count) => {
                            self.alerts_bulk_mode = false;
                            self.alerts_selected_bulk.clear();
                            self.refresh_alerts();
                            self.refresh_indicators();
                            self.refresh_dashboard();
                            self.set_notification(
                                format!("Deleted {} alerts", count),
                                NotificationType::Success,
                            );
                        }
                        Err(e) => {
                            self.set_notification(format!("Error: {}", e), NotificationType::Error)
                        }
                    }
                }
            }
        }
    }

    pub fn refresh_dashboard(&mut self) {
        self.dashboard_trend = self.db.get_alert_trend(7).unwrap_or_default();
        self.dashboard_health_percent =
            (self.db.get_feed_health_ratio().unwrap_or(1.0) * 100.0) as i64;
        if let Ok(stats) = self.db.get_stats() {
            self.dashboard_stats = stats;
        }
        let filter = AlertFilter {
            // Workbench shows one alert per row and scrolls on smaller terminals.
            limit: Some(50),
            ..AlertFilter::default()
        };
        if let Ok(alerts) = self.db.list_alerts(&filter) {
            let previous = self
                .dashboard_recent_alerts
                .get(self.dashboard_selected)
                .map(|a| a.alert.id);
            self.dashboard_selected = previous
                .and_then(|id| alerts.iter().position(|a| a.alert.id == id))
                .unwrap_or(0);
            self.dashboard_recent_alerts = alerts;
        }
        if let Ok(dist) = self.db.get_criticality_distribution() {
            self.dashboard_criticality_data = dist;
        }
        if let Ok(counts) = self.db.get_alert_status_counts() {
            self.dashboard_status_counts = counts;
        }
        if let Ok(counts) = self.db.get_alert_disposition_counts() {
            self.dashboard_disposition_counts = counts;
        }
    }

    pub fn refresh_feeds(&mut self) {
        let filter = (!self.feeds_filter.is_empty()).then_some(self.feeds_filter.as_str());
        if let Ok(feeds) = self.db.list_feeds(filter) {
            let mut feeds: Vec<_> = feeds
                .into_iter()
                .map(|f| {
                    let tags = self.db.get_feed_tags(f.id).unwrap_or_default();
                    let status = f.health_status();
                    FeedWithTags {
                        feed: f,
                        tags,
                        status,
                    }
                })
                .collect();
            match self.feeds_sort {
                1 => feeds.sort_by_key(|f| f.feed.name.to_lowercase()),
                2 => feeds.sort_by_key(|f| f.status),
                3 => feeds.sort_by_key(|f| f.feed.last_fetch_at),
                _ => {}
            }
            if replace_rows(
                self.previewing(Screen::Feeds),
                &mut self.feeds_list,
                &mut self.feeds_selected,
                feeds,
                |row| row.feed.id,
            ) {
                self.selection_removed(Screen::Feeds);
            }
        }
        self.refresh_selected_feed_attempts();
    }

    pub fn refresh_selected_feed_attempts(&mut self) {
        self.feeds_selected_attempts.clear();
        if let Some(feed) = self.feeds_list.get(self.feeds_selected) {
            self.feeds_selected_attempts = self
                .db
                .list_feed_fetch_attempts(feed.feed.id, 5)
                .unwrap_or_default();
        }
    }

    pub fn refresh_alerts(&mut self) {
        let filter = AlertFilter {
            text: if self.alerts_filter.is_empty() {
                None
            } else {
                Some(self.alerts_filter.clone())
            },
            criticality: self.alerts_filter_criticality,
            unread_only: self.alerts_filter_unread_only,
            status: self.alerts_filter_status,
            disposition: self.alerts_filter_disposition,
            open_only: self.alerts_hide_closed,
            limit: Some(500),
            ..AlertFilter::default()
        };
        if let Ok(alerts) = self.db.list_alerts(&filter) {
            self.alerts_list = alerts;
        }
        if self.alerts_selected >= self.alerts_list.len() && !self.alerts_list.is_empty() {
            self.alerts_selected = self.alerts_list.len() - 1;
        }
        self.refresh_workbench();
    }

    pub fn refresh_workbench(&mut self) {
        let prev_id = self.workbench_state.selected_alert_id();
        let items: Vec<AlertListItem> = self.alerts_list.iter().map(AlertListItem::from).collect();
        self.workbench_state.set_alerts(items);
        // Preserve selection by alert ID when possible
        if let Some(id) = prev_id {
            if let Some(idx) = self.workbench_state.alerts.iter().position(|a| a.id == id) {
                self.workbench_state.selected_alert_index = idx;
            }
        }
        if self.workbench_state.selected_alert_id() != prev_id {
            self.workbench_state.reset_scroll();
            self.workbench_state.reset_ioc_selection();
        }
        self.refresh_workbench_bundle();
    }

    /// Reload only the workbench bundle for the current selection,
    /// without re-syncing the alert list. Called after selection changes.
    pub fn refresh_workbench_bundle(&mut self) {
        self.alerts_selected = self.workbench_state.selected_alert_index;
        self.workbench_bundle = self
            .workbench_state
            .selected_alert_id()
            .and_then(|id| self.get_alert_workbench_bundle(id));
        self.workbench_state.clamp_ioc_selection(
            self.workbench_bundle
                .as_ref()
                .map_or(0, |b| b.indicators.len()),
        );
    }

    /// A Workbench Dashboard row and the filtered Alerts list have independent selections.
    fn selected_alert_id(&self) -> Option<i64> {
        if self.screen == Screen::Dashboard
            && self.workbench_state.layout != crate::config::AlertLayout::Classic
        {
            self.dashboard_recent_alerts
                .get(self.dashboard_selected)
                .map(|row| row.alert.id)
        } else {
            self.workbench_state.selected_alert_id()
        }
    }

    /// Resolve the ID before switching screens, then locate that same alert after refresh.
    pub(crate) fn show_selected_alert(&mut self) -> bool {
        let Some(id) = self.selected_alert_id() else {
            self.set_notification("No alert selected".into(), NotificationType::Warning);
            return false;
        };
        if self.screen == Screen::Alerts {
            return true;
        }
        let previous = self.prev_screen;
        self.switch_screen(Screen::Alerts);
        let Some(index) = self.alerts_list.iter().position(|a| a.alert.id == id) else {
            self.go_back();
            self.prev_screen = previous;
            self.set_notification(
                "Alert outside the current list. Check filters in Alerts (3).".into(),
                NotificationType::Warning,
            );
            return false;
        };
        let state = &mut self.workbench_state;
        state.selected_alert_index = index;
        state.reset_scroll();
        state.reset_ioc_selection();
        state.focused_pane = AlertPane::List;
        self.refresh_workbench_bundle();
        true
    }

    /// Export the selected alert as a Markdown report.
    pub fn export_selected_alert_markdown(&mut self) {
        let Some(alert_id) = self.selected_alert_id() else {
            self.set_notification(
                "No alert selected".to_string(),
                crate::types::NotificationType::Warning,
            );
            return;
        };
        let report_service = crate::report::ReportService::new();
        let options = threatdeck_report::ReportExportOptions {
            report_type: threatdeck_report::ReportType::Alert,
            format: threatdeck_report::ExportFormat::Markdown,
            output_path: None,
            include_raw_content: false,
            include_metadata: true,
            include_iocs: true,
            include_enrichment: true,
            include_triage_history: true,
            include_feed_health: false,
            include_tags: true,
            redact_secrets: true,
            overwrite: false,
            generated_by: None,
        };
        let export_dir = self.paths.data_dir.join("exports");
        match report_service.export_alert_report(&self.db, alert_id, &options, &export_dir) {
            Ok(result) => {
                self.set_notification(
                    format!("Exported: {}", result.path.display()),
                    crate::types::NotificationType::Success,
                );
            }
            Err(e) => {
                self.set_notification(
                    format!("Export failed: {}", e),
                    crate::types::NotificationType::Error,
                );
            }
        }
    }

    /// Queue enrichment for a single indicator. Checks the enrichment config.
    pub fn enrich_indicator(&mut self, indicator_id: i64, label: &str) {
        if !self.config.enrichment.enabled {
            self.set_notification(
                "Enrichment is disabled in settings".to_string(),
                crate::types::NotificationType::Warning,
            );
            return;
        }
        match self
            .db
            .queue_enrichment_jobs_for_indicators(&[indicator_id])
        {
            Ok(job_ids) if job_ids.is_empty() => {
                self.set_notification(
                    format!("No enrichment jobs queued for {}", label),
                    crate::types::NotificationType::Info,
                );
            }
            Ok(job_ids) => {
                self.refresh_enrichment_queue();
                self.set_notification(
                    format!("Queued {} enrichment job(s) for {}", job_ids.len(), label),
                    crate::types::NotificationType::Success,
                );
            }
            Err(e) => {
                self.set_notification(
                    format!("Unable to queue enrichment: {}", e),
                    crate::types::NotificationType::Error,
                );
            }
        }
    }

    // ── Shared triage actions ───────────────────────────────────────────────
    // Called from both keyboard handler (events.rs) and command palette.

    pub fn triage_acknowledge(&mut self) {
        self.triage_set_status(AlertStatus::Acknowledged);
    }

    pub fn triage_investigate(&mut self) {
        self.triage_set_status(AlertStatus::Investigating);
    }

    pub fn triage_escalate(&mut self) {
        self.triage_set_status(AlertStatus::Escalated);
    }

    pub fn triage_close(&mut self) {
        self.triage_set_status(AlertStatus::Closed);
    }

    /// Reopen the selected alert.
    pub fn triage_reopen(&mut self) {
        self.alerts_selected = self.workbench_state.selected_alert_index;
        let Some(a) = self.alerts_list.get(self.alerts_selected) else {
            self.set_notification("No alert selected".into(), NotificationType::Warning);
            return;
        };
        if a.alert.status != AlertStatus::Closed {
            self.set_notification("Alert is not closed".into(), NotificationType::Warning);
            return;
        }
        let result = self.db.reopen_alert(a.alert.id, None);
        self.finish_triage_mutation(result, "Alert reopened".into(), NotificationType::Success);
    }

    /// Focus a specific alert workbench pane. Navigates to Alerts first if needed.
    pub fn focus_alert_pane(&mut self, pane: AlertPane) {
        if self.screen != Screen::Alerts {
            self.switch_screen(Screen::Alerts);
        }
        let state = &mut self.workbench_state;
        if pane == AlertPane::List && state.layout == crate::config::AlertLayout::Reader {
            state.toggle_reader();
        } else if pane != AlertPane::List {
            state.reveal_context();
        }
        state.focused_pane = pane;
    }

    /// Switch the context panel tab. Navigates to Alerts first if needed.
    pub fn set_alert_context_tab(&mut self, tab: AlertContextTab) {
        if self.screen != Screen::Alerts {
            self.switch_screen(Screen::Alerts);
        }
        self.workbench_state.reveal_context();
        self.workbench_state.active_context_tab = tab;
        self.workbench_state.context_scroll = 0;
    }

    fn triage_set_status(&mut self, status: AlertStatus) {
        let Some(id) = self.workbench_state.selected_alert_id() else {
            self.set_notification("No alert selected".into(), NotificationType::Warning);
            return;
        };
        self.set_alert_status(id, status);
    }

    /// The picker, shortcuts and palette share the same lifecycle and audit events.
    pub(crate) fn set_alert_status(&mut self, id: i64, status: AlertStatus) {
        let (msg, kind) = match status {
            AlertStatus::New => ("Status: New", NotificationType::Success),
            AlertStatus::Acknowledged => ("Alert acknowledged", NotificationType::Success),
            AlertStatus::Investigating => ("Investigation started", NotificationType::Success),
            AlertStatus::Escalated => ("Alert escalated", NotificationType::Warning),
            AlertStatus::Closed => ("Alert closed", NotificationType::Success),
        };
        let result = self.db.with_immediate_transaction(|| {
            let alert = self
                .db
                .get_alert(id)?
                .ok_or_else(|| anyhow::anyhow!("Alert no longer exists"))?;
            if status == AlertStatus::Closed {
                if !alert.is_open() {
                    return Ok(Some("Alert is already closed"));
                }
                if !alert.can_close() {
                    return Ok(Some("Select disposition before closing (T)"));
                }
                self.db.close_alert(id, alert.disposition, None)?;
            } else {
                // Reopening clears closure metadata and lands on Acknowledged.
                if !alert.is_open() {
                    self.db.reopen_alert(id, None)?;
                }
                if alert.is_open() || status != AlertStatus::Acknowledged {
                    self.db.update_alert_status(id, status, None)?;
                }
            }
            self.db.mark_alert_read(id, true)?;
            Ok(None)
        });
        match result {
            Ok(Some(warning)) => self.set_notification(warning.into(), NotificationType::Warning),
            result => self.finish_triage_mutation(result.map(|_| ()), msg.into(), kind),
        }
    }

    /// Refresh triage views and report the storage result honestly.
    pub(crate) fn finish_triage_mutation(
        &mut self,
        result: anyhow::Result<()>,
        success_message: String,
        success_type: NotificationType,
    ) {
        self.refresh_alerts();
        match result {
            Ok(()) => self.set_notification(success_message, success_type),
            Err(error) => self.set_notification(
                format!("Alert update failed: {error}"),
                NotificationType::Error,
            ),
        }
    }

    pub fn refresh_articles(&mut self) {
        let filter = FeedItemFilter {
            text: if self.articles_filter.is_empty() {
                None
            } else {
                Some(self.articles_filter.clone())
            },
            unread_only: self.articles_unread_only,
            limit: Some(500),
            ..FeedItemFilter::default()
        };
        if let Ok(items) = self.db.list_feed_items(&filter) {
            if replace_rows(
                self.previewing(Screen::Articles),
                &mut self.articles_list,
                &mut self.articles_selected,
                items,
                |row| row.item.id,
            ) {
                self.selection_removed(Screen::Articles);
            }
        }
    }

    pub fn refresh_indicators(&mut self) {
        let search = IndicatorSearch {
            text: if self.indicators_filter.is_empty() {
                None
            } else {
                Some(self.indicators_filter.clone())
            },
            indicator_type: self.indicators_filter_type,
            limit: Some(500),
        };
        if let Ok(indicators) = self.db.search_indicators(&search) {
            if replace_rows(
                self.previewing(Screen::Indicators),
                &mut self.indicators_list,
                &mut self.indicators_selected,
                indicators,
                |row| row.id,
            ) {
                self.selection_removed(Screen::Indicators);
            }
        }
    }

    pub fn fetch_selected_feed(&mut self) {
        let Some(feed) = self
            .feeds_list
            .get(self.feeds_selected)
            .map(|entry| entry.feed.clone())
        else {
            return;
        };
        let template = feed
            .api_template_id
            .and_then(|id| self.db.get_template(id).ok().flatten());

        let outcome = crate::feed::FeedManager::run_fetch_attempt(
            &feed,
            template,
            self.config.network.tls_trust_store,
        );
        match outcome.result {
            Some(result) => {
                let item_count = result.items.len();
                let keywords = self.db.list_keywords(true).unwrap_or_default();
                match crate::alert::AlertEngine::process_feed_result_with_config(
                    &self.db,
                    &feed,
                    &result,
                    &keywords,
                    &self.config,
                ) {
                    Ok(alerts) => {
                        let _ = self.db.record_feed_fetch_outcome(
                            feed.id,
                            &outcome.attempt,
                            Some(result.content_hash.as_str()),
                        );
                        let _ = self.db.add_health_log(feed.id, FeedStatus::Healthy, None);
                        let _ = self
                            .db
                            .prune_health_logs(feed.id, self.config.max_health_log_entries);
                        let mut notification_error = None;
                        match crate::notify::enqueue_for_alerts(&self.db, &alerts) {
                            Ok(enqueued) => {
                                if enqueued > 0 {
                                    self.spawn_process_pending_notifications(50);
                                }
                            }
                            Err(error) => {
                                notification_error = Some(format!(
                                    "Notification enqueue failed: {}",
                                    crate::feed::diagnostics::redact_diagnostic_text(
                                        &error.to_string()
                                    )
                                ));
                            }
                        }
                        self.refresh_notification_deliveries();
                        self.refresh_feeds();
                        self.refresh_articles();
                        self.refresh_alerts();
                        self.refresh_indicators();
                        self.refresh_dashboard();
                        self.refresh_logs();
                        if let Some(error) = notification_error {
                            self.set_notification(error, NotificationType::Error);
                        } else {
                            self.set_notification(
                                format!(
                                    "Fetched {} items and created {} alerts",
                                    item_count,
                                    alerts.len()
                                ),
                                NotificationType::Success,
                            );
                        }
                    }
                    Err(e) => {
                        let mut attempt = outcome.attempt.clone();
                        attempt.success = false;
                        attempt.diagnostic = Some(crate::feed::diagnostics::FetchDiagnostic {
                            phase: crate::feed::diagnostics::FetchFailurePhase::DatabaseWrite,
                            kind: crate::feed::diagnostics::FetchFailureKind::DatabaseError,
                            summary: "Feed result could not be stored".to_string(),
                            detail: Some(e.to_string()),
                            http_status: attempt.http_status,
                            url: attempt.url.clone(),
                            final_url: attempt.final_url.clone(),
                            elapsed_ms: attempt.elapsed_ms,
                        });
                        let _ = self.db.record_feed_fetch_outcome(feed.id, &attempt, None);
                        self.set_notification(
                            format!("Feed processed but storing alerts/items failed: {}", e),
                            NotificationType::Error,
                        );
                    }
                }
            }
            None => {
                let message = outcome
                    .attempt
                    .diagnostic
                    .as_ref()
                    .map(|diagnostic| diagnostic.summary.as_str())
                    .unwrap_or("Fetch failed");
                let _ = self
                    .db
                    .record_feed_fetch_outcome(feed.id, &outcome.attempt, None);
                let _ = self
                    .db
                    .add_health_log(feed.id, FeedStatus::Error, Some(message));
                let _ = self
                    .db
                    .prune_health_logs(feed.id, self.config.max_health_log_entries);
                self.refresh_feeds();
                self.refresh_logs();
                self.set_notification(
                    format!("Fetch failed: {}", message),
                    NotificationType::Error,
                );
            }
        }
    }

    pub fn refresh_keywords(&mut self) {
        if let Ok(kws) = self.db.list_keywords(false) {
            self.keyword_tags.clear();
            let query = self.keywords_filter.to_lowercase();
            let kws = kws
                .into_iter()
                .filter(|k| {
                    query.is_empty()
                        || k.pattern.to_lowercase().contains(&query)
                        || format!("{:?}", k.criticality)
                            .to_lowercase()
                            .contains(&query)
                })
                .inspect(|k| {
                    let tags = self.db.get_keyword_tags(k.id).unwrap_or_default();
                    self.keyword_tags.insert(k.id, tags);
                })
                .collect();
            if replace_rows(
                self.previewing(Screen::Keywords),
                &mut self.keywords_list,
                &mut self.keywords_selected,
                kws,
                |row| row.id,
            ) {
                self.selection_removed(Screen::Keywords);
            }
        }
    }

    pub fn refresh_tags(&mut self) {
        if let Ok(tags) = self.db.list_tags() {
            let query = self.tags_filter.to_lowercase();
            let tags = tags
                .into_iter()
                .filter(|t| {
                    query.is_empty()
                        || t.name.to_lowercase().contains(&query)
                        || t.description
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&query)
                })
                .collect();
            self.tag_usage_counts = self.db.get_tag_usage_counts().unwrap_or_default();
            if replace_rows(
                self.previewing(Screen::Tags),
                &mut self.tags_list,
                &mut self.tags_selected,
                tags,
                |row| row.id,
            ) {
                self.selection_removed(Screen::Tags);
            }
        }
    }

    pub fn refresh_logs(&mut self) {
        if let Ok(logs) = self.db.get_health_logs(self.logs_filter_feed, 500) {
            let query = self.logs_filter.to_lowercase();
            let logs = logs
                .into_iter()
                .filter(|log| {
                    query.is_empty()
                        || log.status.label().to_lowercase().contains(&query)
                        || log
                            .error_message
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&query)
                        || self
                            .feeds_list
                            .iter()
                            .find(|ft| ft.feed.id == log.feed_id)
                            .map(|ft| ft.feed.name.to_lowercase().contains(&query))
                            .unwrap_or(false)
                })
                .collect();
            if replace_rows(
                self.previewing(Screen::Logs),
                &mut self.logs_list,
                &mut self.logs_selected,
                logs,
                |row| row.id,
            ) {
                self.selection_removed(Screen::Logs);
            }
        }
    }

    pub fn refresh_enrichment_queue(&mut self) {
        if let Ok(jobs) = self.db.list_enrichment_jobs(500) {
            let query = self.enrichment_queue_filter.to_lowercase();
            let jobs = jobs
                .into_iter()
                .filter(|job| {
                    query.is_empty()
                        || job.provider_name.to_lowercase().contains(&query)
                        || job.provider_type.to_lowercase().contains(&query)
                        || job.status.to_lowercase().contains(&query)
                        || job.indicator_value.to_lowercase().contains(&query)
                        || format!("{:?}", job.indicator_type)
                            .to_lowercase()
                            .contains(&query)
                        || job
                            .error_message
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&query)
                })
                .collect();
            if replace_rows(
                self.previewing(Screen::EnrichmentQueue),
                &mut self.enrichment_queue_list,
                &mut self.enrichment_queue_selected,
                jobs,
                |row| row.id,
            ) {
                self.selection_removed(Screen::EnrichmentQueue);
            }
        }
    }

    pub fn refresh_settings(&mut self) {
        if let Ok(notifs) = self.db.list_notifications() {
            self.settings_notifications = notifs;
        }
        if self.settings_notif_selected >= self.settings_notifications.len() {
            self.settings_notif_selected = self.settings_notifications.len().saturating_sub(1);
        }
        if let Ok(providers) = self.db.list_enrichment_providers() {
            self.settings_enrichment_providers = providers;
        }
        if self.settings_enrichment_provider_selected >= self.settings_enrichment_providers.len()
            && !self.settings_enrichment_providers.is_empty()
        {
            self.settings_enrichment_provider_selected =
                self.settings_enrichment_providers.len() - 1;
        }
        self.settings_retention_days = self.config.alert_retention_days;
        self.settings_theme_name = self.config.theme.clone();
        self.settings_tls_trust_store = self.config.network.tls_trust_store;
        self.refresh_notification_deliveries();
    }

    /// Reloads the selected-channel delivery log and the per-channel "last
    /// delivery" summary used by the Notifications settings table.
    pub fn refresh_notification_deliveries(&mut self) {
        if let Ok(latest) = self.db.get_latest_notification_deliveries() {
            self.settings_notif_latest_deliveries = latest;
        }
        let filter_id = if self.settings_notif_log_all {
            None
        } else {
            self.settings_notifications
                .get(self.settings_notif_selected)
                .map(|notification| notification.id)
        };
        match self.db.list_notification_deliveries(filter_id, 50) {
            Ok(deliveries) => self.settings_notif_deliveries = deliveries,
            Err(_) => self.settings_notif_deliveries.clear(),
        }
    }

    /// Processes pending deliveries on a background thread so the TUI event
    /// loop never blocks on transport I/O.
    pub fn spawn_process_pending_notifications(&self, limit: usize) {
        let db_path = self.paths.db_file.clone();
        let tls_trust_store = self.settings_tls_trust_store;
        let tx = self.notify_worker_tx.clone();
        let error_tx = self.notify_worker_tx.clone();
        let spawn_result = std::thread::Builder::new()
            .name("notify-worker".to_owned())
            .spawn(move || {
                let message = match Db::open(&db_path) {
                    Ok(db) => {
                        match crate::notify::process_pending_deliveries(&db, limit, tls_trust_store)
                        {
                            Ok(summary) => NotifyWorkerMessage::DeliveriesProcessed {
                                sent: summary.sent,
                                retrying: summary.retrying,
                                failed: summary.failed,
                                error: None,
                            },
                            Err(error) => NotifyWorkerMessage::DeliveriesProcessed {
                                sent: 0,
                                retrying: 0,
                                failed: 0,
                                error: Some(format!(
                                    "Notification delivery failed: {}",
                                    crate::feed::diagnostics::redact_diagnostic_text(
                                        &error.to_string()
                                    )
                                )),
                            },
                        }
                    }
                    Err(error) => NotifyWorkerMessage::DeliveriesProcessed {
                        sent: 0,
                        retrying: 0,
                        failed: 0,
                        error: Some(format!(
                            "Notification delivery failed: {}",
                            crate::feed::diagnostics::redact_diagnostic_text(&error.to_string())
                        )),
                    },
                };
                let _ = tx.send(message);
            });
        if let Err(error) = spawn_result {
            let _ = error_tx.send(NotifyWorkerMessage::DeliveriesProcessed {
                sent: 0,
                retrying: 0,
                failed: 0,
                error: Some(format!("failed to start notification worker: {error}")),
            });
        }
    }

    /// Sends a `[TEST]` notification through `cfg` on a background thread and
    /// reports the outcome back through `notify_worker_rx`.
    pub fn spawn_test_notification(&mut self, cfg: NotificationConfig) {
        self.set_notification(
            format!("Sending test notification to '{}'...", cfg.name),
            NotificationType::Info,
        );
        let db_path = self.paths.db_file.clone();
        let tls_trust_store = self.settings_tls_trust_store;
        let tx = self.notify_worker_tx.clone();
        let notification_name = cfg.name.clone();
        let spawn_result = std::thread::Builder::new()
            .name("notify-test".to_owned())
            .spawn(move || {
                let message = match Db::open(&db_path) {
                    Ok(db) => {
                        match crate::notify::send_test_notification(&db, &cfg, tls_trust_store) {
                            Ok(outcome) => NotifyWorkerMessage::TestCompleted(outcome),
                            Err(error) => NotifyWorkerMessage::TestFailed {
                                notification_name,
                                error: format!(
                                    "Test notification failed: {}",
                                    crate::feed::diagnostics::redact_diagnostic_text(
                                        &error.to_string()
                                    )
                                ),
                            },
                        }
                    }
                    Err(error) => NotifyWorkerMessage::TestFailed {
                        notification_name,
                        error: format!(
                            "Test notification failed: {}",
                            crate::feed::diagnostics::redact_diagnostic_text(&error.to_string())
                        ),
                    },
                };
                let _ = tx.send(message);
            });
        if let Err(error) = spawn_result {
            self.set_notification(
                format!("Unable to start test notification worker: {error}"),
                NotificationType::Error,
            );
        }
    }

    /// Requeues failed/retrying deliveries and kicks the worker when anything
    /// was actually requeued.
    pub fn retry_failed_notifications(&mut self, notification_id: Option<i64>) {
        match self
            .db
            .retry_failed_notification_deliveries(notification_id)
        {
            Ok(count) => {
                self.refresh_notification_deliveries();
                if count > 0 {
                    self.spawn_process_pending_notifications(50);
                    self.set_notification(
                        format!("Retrying {} notification delivery(ies)", count),
                        NotificationType::Info,
                    );
                } else {
                    self.set_notification(
                        "No failed or retrying deliveries to retry".to_string(),
                        NotificationType::Info,
                    );
                }
            }
            Err(error) => self.set_notification(
                format!(
                    "Unable to retry notification deliveries: {}",
                    crate::feed::diagnostics::redact_diagnostic_text(&error.to_string())
                ),
                NotificationType::Error,
            ),
        }
    }

    pub fn start_auto_fetch(&mut self) {
        if self.auto_fetcher.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let fetcher = match AutoFetcher::spawn(
            self.paths.db_file.clone(),
            self.settings_auto_fetch_interval,
            self.settings_tls_trust_store,
            self.config.clone(),
            tx,
        ) {
            Ok(fetcher) => fetcher,
            Err(e) => {
                eprintln!("Failed to start auto-fetcher: {}", e);
                return;
            }
        };
        self.auto_fetcher = Some(fetcher);
        self.auto_fetch_rx = Some(rx);
    }

    pub fn stop_auto_fetch(&mut self) {
        if let Some(fetcher) = self.auto_fetcher.take() {
            fetcher.stop();
        }
        self.auto_fetch_rx = None;
    }

    pub fn restart_auto_fetch(&mut self) {
        self.stop_auto_fetch();
        if self.settings_auto_fetch_enabled {
            self.start_auto_fetch();
        }
    }

    pub fn get_alert_workbench_bundle(&self, alert_id: i64) -> Option<AlertWorkbenchBundle> {
        let data = self.db.get_alert_report_data(alert_id).ok()??;

        // The stored excerpt can predate a keyword edit or end before the match.
        let snippet = &data.alert.content_snippet;
        let pattern = &data.keyword_pattern;
        let snippet_match = if data.keyword_match_type == "Regex" {
            crate::keyword::KeywordEngine::compile_regex(pattern, data.keyword_case_sensitive)
                .ok()
                .and_then(|re| re.find(snippet).map(|m| m.range()))
                .filter(|range| !range.is_empty())
        } else {
            crate::keyword::KeywordEngine::simple_ranges(
                snippet,
                pattern,
                data.keyword_case_sensitive,
            )
            .next()
        };
        let detail = AlertDetailViewModel {
            snippet_match,
            id: data.alert.id,
            title: data.alert.title.clone().unwrap_or_default(),
            content_snippet: data.alert.content_snippet.clone(),
            criticality: data.alert.criticality,
            effective_severity: data.alert.effective_severity(),
            status: data.alert.status,
            disposition: data.alert.disposition,
            read: data.alert.read,
            confidence_score: data.alert.confidence_score,
            owner: data.alert.owner.clone(),
            triage_notes: data.alert.triage_notes.clone(),
            detected_at: data.alert.detected_at,
            feed_name: data.feed_name.clone(),
            keyword_pattern: data.keyword_pattern.clone(),
            tags: data.tags.clone(),
            metadata_json: data.alert.metadata_json.clone(),
            acknowledged_at: data.alert.acknowledged_at,
            investigating_at: data.alert.investigating_at,
            escalated_at: data.alert.escalated_at,
            closed_at: data.alert.closed_at,
            closed_reason: data.alert.closed_reason.clone(),
        };

        let indicator_ids: Vec<i64> = data.indicators.iter().map(|ind| ind.id).collect();
        let enrichment_by_indicator = self
            .db
            .get_latest_enrichment_results_for_indicators(&indicator_ids)
            .ok()?;
        let indicators = data
            .indicators
            .iter()
            .map(|ind| {
                let enrichments = enrichment_by_indicator
                    .get(&ind.id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
                    .iter()
                    .map(|er| EnrichmentViewModel {
                        provider_id: er.provider_id,
                        status: er.status.clone(),
                        reputation: er.reputation.clone(),
                        score: er.score,
                        verdict: er.verdict.clone(),
                        summary: er.summary.clone(),
                        fetched_at: er.fetched_at,
                    })
                    .collect();
                IndicatorViewModel {
                    id: ind.id,
                    indicator_type: format!("{:?}", ind.indicator_type),
                    value: ind.value.clone(),
                    normalized_value: ind.normalized_value.clone(),
                    sighting_count: ind.sighting_count,
                    confidence_score: ind.confidence_score,
                    risk_score: ind.risk_score,
                    first_seen_at: ind.first_seen_at,
                    last_seen_at: ind.last_seen_at,
                    enrichments,
                }
            })
            .collect();

        let triage_events = data
            .triage_history
            .iter()
            .map(|ev| TriageEventViewModel {
                id: ev.id,
                event_type: ev.event_type.clone(),
                old_value: ev.old_value.clone(),
                new_value: ev.new_value.clone(),
                note: ev.note.clone(),
                actor: ev.actor.clone().unwrap_or_default(),
                created_at: ev.created_at,
            })
            .collect();

        Some(AlertWorkbenchBundle {
            detail,
            indicators,
            triage_events,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::App;
    use crate::config::{AppConfig, Paths};
    use crate::db::{AlertCreate, Db, FeedCreate, KeywordCreate};
    use crate::types::{
        AlertStatus, ConfirmDialog, Criticality, FeedType, NotificationType, Screen,
    };
    use crate::ui::alerts::state::{AlertContextTab, AlertPane};
    use crate::ui::command_palette::{AppAction, CommandId};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::path::PathBuf;

    fn temp_db_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("threatdeck-app-{}-{}.db", name, std::process::id()))
    }

    fn setup_app(name: &str) -> (App, i64, i64) {
        let path = temp_db_path(name);
        let _ = std::fs::remove_file(&path);
        let db = Db::open(&path).unwrap();
        db.init_schema().unwrap();
        let feed_id = db
            .create_feed(&FeedCreate {
                name: "Test".into(),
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
        let paths = Paths {
            config_dir: PathBuf::new(),
            data_dir: PathBuf::new(),
            config_file: PathBuf::new(),
            db_file: path,
        };
        let app = App::new(db, AppConfig::default(), paths);
        (app, feed_id, keyword_id)
    }

    #[test]
    fn test_bundle_loads_selected_alert() {
        let (app, feed_id, keyword_id) = setup_app("bundle_loads");
        let alert_id = app
            .db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                title: Some("Test Alert".into()),
                content_snippet: "test content".into(),
                criticality: Criticality::High,
                content_hash: "hash".into(),
                metadata_json: Some(r#"{"key":"value"}"#.into()),
            })
            .unwrap();
        let bundle = app.get_alert_workbench_bundle(alert_id);
        assert!(bundle.is_some());
        let bundle = bundle.unwrap();
        assert_eq!(bundle.detail.id, alert_id);
        assert_eq!(bundle.detail.title, "Test Alert");
        assert_eq!(bundle.detail.feed_name, "Test");
        assert!(bundle.detail.metadata_json.is_some());
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn bundle_highlights_the_first_original_keyword_span() {
        let (app, feed_id, keyword_id) = setup_app("bundle_unicode");
        let snippet = "🔥 İstanbul i";
        let id = app
            .db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                content_snippet: snippet.into(),
                content_hash: "highlight".into(),
                ..AlertCreate::default()
            })
            .unwrap();
        for (pattern, is_regex, case_sensitive, expected) in [
            ("i", false, false, Some("İ")),
            ("i", false, true, Some("i")),
            (".", false, false, None),
            ("İst.+l", true, true, Some("İstanbul")),
            ("[", true, false, None),
            ("^", true, true, None),
        ] {
            app.db
                .update_keyword(
                    keyword_id,
                    &crate::db::KeywordUpdate {
                        pattern: Some(pattern.into()),
                        is_regex: Some(is_regex),
                        case_sensitive: Some(case_sensitive),
                        ..Default::default()
                    },
                )
                .unwrap();
            let detail = app.get_alert_workbench_bundle(id).unwrap().detail;
            assert_eq!(
                detail.snippet_match.map(|range| &snippet[range]),
                expected,
                "{pattern}"
            );
        }
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn test_bundle_returns_none_for_missing_alert() {
        let (app, _feed_id, _keyword_id) = setup_app("bundle_missing");
        assert!(app.get_alert_workbench_bundle(99999).is_none());
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn test_bundle_empty_indicators_when_none_exist() {
        let (app, feed_id, keyword_id) = setup_app("bundle_empty_iocs");
        let alert_id = app
            .db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                title: Some("Test Alert".into()),
                content_snippet: "test content".into(),
                criticality: Criticality::High,
                content_hash: "hash".into(),
                metadata_json: None,
            })
            .unwrap();
        let bundle = app.get_alert_workbench_bundle(alert_id).unwrap();
        assert!(bundle.indicators.is_empty());
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn test_bundle_returns_indicators() {
        let (app, feed_id, keyword_id) = setup_app("bundle_iocs");
        let alert_id = app
            .db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                title: Some("Test Alert".into()),
                content_snippet: "test content".into(),
                criticality: Criticality::High,
                content_hash: "hash".into(),
                metadata_json: None,
            })
            .unwrap();
        app.db
            .store_extracted_indicators(
                &[sentinel_ioc::ExtractedIndicator {
                    indicator_type: sentinel_ioc::IndicatorType::Cve,
                    value: "CVE-2025-12345".into(),
                    normalized_value: "CVE-2025-12345".into(),
                    source_field: "content_snippet".into(),
                    start_offset: 0,
                    end_offset: 14,
                    surrounding_text: "CVE-2025-12345".into(),
                    confidence_hint: Some(90),
                }],
                Some(alert_id),
                None,
                Some(feed_id),
            )
            .unwrap();
        let bundle = app.get_alert_workbench_bundle(alert_id).unwrap();
        assert_eq!(bundle.indicators.len(), 1);
        assert_eq!(bundle.indicators[0].value, "CVE-2025-12345");
        assert!(bundle.indicators[0].enrichments.is_empty());
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn test_bundle_returns_triage_history() {
        let (app, feed_id, keyword_id) = setup_app("bundle_triage");
        let alert_id = app
            .db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                title: Some("Test Alert".into()),
                content_snippet: "test content".into(),
                criticality: Criticality::High,
                content_hash: "hash".into(),
                metadata_json: None,
            })
            .unwrap();
        app.db
            .update_alert_status(alert_id, AlertStatus::Acknowledged, Some("acknowledging"))
            .unwrap();
        let bundle = app.get_alert_workbench_bundle(alert_id).unwrap();
        assert_eq!(bundle.triage_events.len(), 1);
        assert_eq!(bundle.triage_events[0].event_type, "status_changed");
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn test_bundle_empty_enrichment_when_none_exist() {
        let (app, feed_id, keyword_id) = setup_app("bundle_empty_enrich");
        let alert_id = app
            .db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                title: Some("Test Alert".into()),
                content_snippet: "test content".into(),
                criticality: Criticality::High,
                content_hash: "hash".into(),
                metadata_json: None,
            })
            .unwrap();
        app.db
            .store_extracted_indicators(
                &[sentinel_ioc::ExtractedIndicator {
                    indicator_type: sentinel_ioc::IndicatorType::Cve,
                    value: "CVE-2025-12345".into(),
                    normalized_value: "CVE-2025-12345".into(),
                    source_field: "content_snippet".into(),
                    start_offset: 0,
                    end_offset: 14,
                    surrounding_text: "CVE-2025-12345".into(),
                    confidence_hint: Some(90),
                }],
                Some(alert_id),
                None,
                Some(feed_id),
            )
            .unwrap();
        let bundle = app.get_alert_workbench_bundle(alert_id).unwrap();
        assert!(!bundle.indicators.is_empty());
        assert!(bundle.indicators[0].enrichments.is_empty());
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    // ── Phase 5: Command palette dispatch tests ───────────────────────────────

    #[test]
    fn palette_focus_list_pane() {
        let (mut app, _, _) = setup_app("pal_focus_list");
        app.screen = Screen::Alerts;
        app.workbench_state.focused_pane = AlertPane::Details;
        app.handle_app_action(AppAction::AlertFocusList);
        assert_eq!(app.workbench_state.focused_pane, AlertPane::List);
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn palette_focus_details_pane() {
        let (mut app, _, _) = setup_app("pal_focus_details");
        app.screen = Screen::Alerts;
        app.handle_app_action(AppAction::AlertFocusDetails);
        assert_eq!(app.workbench_state.focused_pane, AlertPane::Details);
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn palette_focus_context_pane() {
        let (mut app, _, _) = setup_app("pal_focus_ctx");
        app.screen = Screen::Alerts;
        app.handle_app_action(AppAction::AlertFocusContext);
        assert_eq!(app.workbench_state.focused_pane, AlertPane::Context);
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn palette_switch_context_tab_iocs() {
        let (mut app, _, _) = setup_app("pal_tab_iocs");
        app.screen = Screen::Alerts;
        app.workbench_state.active_context_tab = AlertContextTab::Metadata;
        app.handle_app_action(AppAction::AlertContextIocs);
        assert_eq!(
            app.workbench_state.active_context_tab,
            AlertContextTab::Iocs
        );
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn palette_switch_context_tab_metadata() {
        let (mut app, _, _) = setup_app("pal_tab_meta");
        app.screen = Screen::Alerts;
        app.handle_app_action(AppAction::AlertContextMetadata);
        assert_eq!(
            app.workbench_state.active_context_tab,
            AlertContextTab::Metadata
        );
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn palette_switch_context_tab_history() {
        let (mut app, _, _) = setup_app("pal_tab_hist");
        app.screen = Screen::Alerts;
        app.handle_app_action(AppAction::AlertContextHistory);
        assert_eq!(
            app.workbench_state.active_context_tab,
            AlertContextTab::TriageHistory
        );
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn palette_triage_acknowledge_selected_alert() {
        let (mut app, feed_id, keyword_id) = setup_app("pal_ack");
        let alert_id = app
            .db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                title: Some("Pal Ack Test".into()),
                content_snippet: "content".into(),
                criticality: Criticality::High,
                content_hash: "pal-ack".into(),
                metadata_json: None,
            })
            .unwrap();
        app.refresh_alerts();
        app.screen = Screen::Alerts;
        // Find the created alert by ID and select it
        let idx = app
            .workbench_state
            .alerts
            .iter()
            .position(|a| a.id == alert_id)
            .expect("created alert should be in the list");
        app.workbench_state.selected_alert_index = idx;
        app.handle_app_action(AppAction::AlertTriageAcknowledge);
        let (msg, ntype) = app.notification.as_ref().unwrap();
        assert_eq!(*ntype, NotificationType::Success);
        assert!(msg.contains("acknowledged"));
        // Verify status changed in DB
        let alert = app.db.get_alert(alert_id).unwrap().unwrap();
        assert_eq!(alert.status, AlertStatus::Acknowledged);
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn palette_triage_acknowledge_no_alert_warns() {
        let (mut app, _, _) = setup_app("pal_ack_none");
        app.screen = Screen::Alerts;
        app.workbench_state.selected_alert_index = 999;
        app.alerts_selected = 999;
        app.handle_app_action(AppAction::AlertTriageAcknowledge);
        let (msg, ntype) = app.notification.as_ref().unwrap();
        assert_eq!(*ntype, NotificationType::Warning);
        assert!(msg.contains("No alert selected"));
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn triage_reopen_refuses_non_closed_alert() {
        let (mut app, feed_id, keyword_id) = setup_app("reopen_open");
        let alert_id = app
            .db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                title: Some("Still open".into()),
                content_snippet: "content".into(),
                criticality: Criticality::High,
                content_hash: "reopen-open".into(),
                metadata_json: None,
            })
            .unwrap();
        app.refresh_alerts();
        app.workbench_state.selected_alert_index = app
            .workbench_state
            .alerts
            .iter()
            .position(|a| a.id == alert_id)
            .unwrap();

        app.triage_reopen();

        assert_eq!(
            app.db.get_alert(alert_id).unwrap().unwrap().status,
            AlertStatus::New
        );
        let (message, kind) = app.notification.as_ref().unwrap();
        assert_eq!(*kind, NotificationType::Warning);
        assert_eq!(message, "Alert is not closed");
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn triage_status_db_error_shows_error_notification() {
        let (mut app, feed_id, keyword_id) = setup_app("triage_db_error");
        let alert_id = app
            .db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                title: Some("Unwritable alert".into()),
                content_snippet: "content".into(),
                criticality: Criticality::High,
                content_hash: "triage-db-error".into(),
                metadata_json: None,
            })
            .unwrap();
        app.refresh_alerts();
        app.workbench_state.selected_alert_index = app
            .workbench_state
            .alerts
            .iter()
            .position(|a| a.id == alert_id)
            .unwrap();
        let connection = rusqlite::Connection::open(&app.paths.db_file).unwrap();
        connection
            .execute(
                "CREATE TRIGGER reject_alert_update BEFORE UPDATE ON alerts
                 BEGIN SELECT RAISE(FAIL, 'forced update failure'); END;",
                [],
            )
            .unwrap();
        drop(connection);

        app.triage_acknowledge();

        assert_eq!(
            app.db.get_alert(alert_id).unwrap().unwrap().status,
            AlertStatus::New
        );
        let (message, kind) = app.notification.as_ref().unwrap();
        assert_eq!(*kind, NotificationType::Error);
        assert!(message.contains("forced update failure"));
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn palette_accepts_literal_markdown_command() {
        let (mut app, _, _) = setup_app("palette_literal_markdown");
        app.screen = Screen::Alerts;
        let context = app.command_context();
        app.command_palette.state.open_fuzzy(&context);
        let query = "alert export selected markdown";

        for character in query.chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(character), KeyModifiers::NONE));
        }

        assert_eq!(app.command_palette.state.input, query);
        assert!(app
            .command_palette
            .state
            .results
            .iter()
            .any(|result| result.command.id == CommandId::AlertExportSelectedMarkdown));
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn delete_feed_with_associated_alerts_reports_error_and_keeps_feed() {
        let (mut app, feed_id, keyword_id) = setup_app("delete_feed_alert");
        app.db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                title: Some("Blocking alert".into()),
                content_snippet: "content".into(),
                criticality: Criticality::High,
                content_hash: "delete-feed-with-alert".into(),
                metadata_json: None,
            })
            .unwrap();
        app.show_confirm = Some(ConfirmDialog::DeleteFeed {
            id: feed_id,
            name: "Test".into(),
        });

        app.confirm_action();

        let (message, kind) = app.notification.as_ref().unwrap();
        assert_eq!(*kind, NotificationType::Error);
        assert!(message.contains("Failed to delete feed"));
        assert_ne!(message, "Feed deleted");
        assert!(app.db.get_feed(feed_id).unwrap().is_some());
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn delete_feed_without_alerts_succeeds() {
        let (mut app, feed_id, _keyword_id) = setup_app("delete_feed_clean");
        app.show_confirm = Some(ConfirmDialog::DeleteFeed {
            id: feed_id,
            name: "Test".into(),
        });

        app.confirm_action();

        let (message, kind) = app.notification.as_ref().unwrap();
        assert_eq!(*kind, NotificationType::Success);
        assert_eq!(message, "Feed deleted");
        assert!(app.db.get_feed(feed_id).unwrap().is_none());
        let _ = std::fs::remove_file(&app.paths.db_file);
    }

    #[test]
    fn palette_export_via_action() {
        let (mut app, _, _) = setup_app("pal_export");
        app.handle_app_action(AppAction::AlertExportSelectedMarkdown);
        let (_, ntype) = app.notification.as_ref().unwrap();
        assert_eq!(*ntype, NotificationType::Success);
        let _ = std::fs::remove_file(&app.paths.db_file);
    }
}
