use super::*;
use crate::{
    config::{AppConfig, Paths},
    db::Db,
    types::NewFeedItem,
    ui::test_support::{press, screen},
};
use KeyCode::*;

fn app() -> App {
    let db = Db::new_in_memory_for_tests();
    db.init_schema().unwrap();
    let mut config = AppConfig::default();
    config.auto_fetch.enabled = false;
    let paths = Paths {
        config_dir: Default::default(),
        data_dir: Default::default(),
        config_file: Default::default(),
        db_file: Default::default(),
    };
    App::new(db, config, paths)
}

#[test]
fn workbench_follows_all_ten_tabs_and_settings_sections() {
    let mut app = app();
    assert_eq!(app.workbench_state.layout, AlertLayout::Workbench);
    for (i, (tab, _, _)) in TABS.iter().enumerate() {
        press(
            &mut app,
            Char(char::from_digit((i as u32 + 1) % 10, 10).unwrap()),
        );
        assert_eq!(app.screen, *tab);
        press(&mut app, Char('v'));
        assert_eq!(app.workbench_state.layout, AlertLayout::Classic);
        assert_eq!(app.config.alert_layout, AlertLayout::Workbench);
        assert!(screen(&mut app, 120, 34).contains("[1] Dashboard"));
        press(&mut app, Char('v'));
        assert_eq!(app.workbench_state.layout, AlertLayout::Workbench);
        assert_eq!(app.screen, *tab);
        for (w, h) in [(80, 24), (120, 34)] {
            let view = screen(&mut app, w, h);
            let title = if *tab == Screen::Alerts {
                "Workbench".into()
            } else {
                tab.to_string()
            };
            assert!(view.lines().next().unwrap().contains("0 Set"), "{view}");
            assert!(view.lines().nth(2).unwrap().contains(&title), "{view}");
        }
    }
    press(&mut app, Tab);
    assert!(screen(&mut app, 80, 24).contains("Delivery log"));
    press(&mut app, Tab);
    assert!(screen(&mut app, 80, 24).contains("Provider type"));
    press(&mut app, Char('V'));
    assert_eq!(app.workbench_state.layout, AlertLayout::Classic);
    assert_eq!(app.config.alert_layout, AlertLayout::Workbench);
}

#[test]
fn layout_toggles_ignore_key_releases_and_allow_repeat_navigation() {
    use crossterm::event::{KeyEventKind, KeyModifiers};

    let mut app = app();
    press(&mut app, Char('3'));
    for (code, expected) in [
        (Char('v'), AlertLayout::Classic),
        (Char('v'), AlertLayout::Workbench),
        (Char('L'), AlertLayout::Table),
        (Enter, AlertLayout::Reader),
        (Enter, AlertLayout::Table),
        (Char('L'), AlertLayout::Workbench),
    ] {
        for kind in [KeyEventKind::Press, KeyEventKind::Release] {
            app.handle_key(KeyEvent::new_with_kind(code, KeyModifiers::NONE, kind));
            assert_eq!(app.workbench_state.layout, expected, "{code:?} {kind:?}");
        }
    }
    app.handle_key(KeyEvent::new_with_kind(
        Char('j'),
        KeyModifiers::NONE,
        KeyEventKind::Repeat,
    ));
    assert_eq!(app.workbench_state.selected_alert_index, 1);
}

#[test]
fn session_switch_from_reader_keeps_the_current_alert_and_startup_layout() {
    let mut app = app();
    for code in [Char('3'), Char('j'), Enter] {
        press(&mut app, code);
    }
    assert_eq!(app.workbench_state.layout, AlertLayout::Reader);
    let selected = app.workbench_state.selected_alert_id().unwrap();
    press(&mut app, Char('v'));
    assert_eq!(app.workbench_state.layout, AlertLayout::Classic);
    press(&mut app, Char('V'));
    assert_eq!(app.workbench_state.layout, AlertLayout::Workbench);
    assert_eq!(app.workbench_state.selected_alert_id(), Some(selected));
    assert_eq!(app.config.alert_layout, AlertLayout::Workbench);
}

#[test]
fn dashboard_keeps_summary_above_dense_rows_and_seven_days_below() {
    let mut app = app();
    app.dashboard_stats.total_feeds = 95;
    app.dashboard_stats.healthy_feeds = 59;
    app.dashboard_stats.total_alerts = 27770;
    app.dashboard_stats.total_keywords = 27;
    app.dashboard_health_percent = 64;
    for (status, count) in [
        ("New", 27764),
        ("Investigating", 4),
        ("Escalated", 2),
        ("Closed", 0),
    ] {
        app.dashboard_status_counts.insert(status.into(), count);
    }
    for (i, item) in app.dashboard_recent_alerts.iter_mut().enumerate() {
        item.alert.title = Some(format!("Sample {i}"));
    }
    let today = chrono::Utc::now().date_naive();
    app.dashboard_trend = vec![
        ((today - chrono::Duration::days(7)).to_string(), 99999),
        ((today - chrono::Duration::days(6)).to_string(), 31),
        (today.to_string(), 12345),
    ];
    for (w, h) in [(80, 24), (120, 34), (248, 50)] {
        let view = screen(&mut app, w, h);
        let lines = view.lines().collect::<Vec<_>>();
        let top = lines
            .iter()
            .position(|l| l.contains("Keywords") && l.contains("Health"))
            .unwrap();
        for section in ["Feeds", "Alerts", "Keywords", "Health"] {
            assert!(lines[top].contains(section), "{view}");
        }
        let values: Vec<_> = lines[top + 1]
            .split('│')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(values, ["95", "27770", "27", "64"], "{view}");
        assert!(lines[top + 2].contains("59 healthy"), "{view}");
        assert!(
            lines[top + 2].contains("27764 new / 4 inv / 2 esc / 0 closed"),
            "{view}"
        );
        let middle = lines
            .iter()
            .position(|l| l.contains("Recent alerts"))
            .unwrap();
        assert_eq!(middle, top + 4);
        for i in 0..5 {
            assert!(
                lines[middle + 1 + i].contains(&format!("Sample {i}")),
                "{view}"
            );
        }
        let trend = lines
            .iter()
            .position(|l| l.contains("7-Day Alert Trend"))
            .unwrap();
        assert!(trend > middle + 5);
        for i in 0..7 {
            let day = (today - chrono::Duration::days(6 - i)).to_string();
            assert!(lines[trend + 1 + i as usize].contains(&day), "{view}");
        }
        assert!(lines[trend + 7].contains("12345"), "{view}");
        assert!(!view.contains("99999"));
        assert!(lines[trend + 2]
            .trim_matches('│')
            .trim_end()
            .ends_with(" 0"));
        assert!(lines[trend + 9].contains("Enter Open alert"));
    }
}

#[test]
fn dashboard_scrolls_through_recent_alerts_and_handles_empty_data() {
    let mut app = app();
    let last = app.dashboard_recent_alerts.last_mut().unwrap();
    last.alert.title = Some("Last row".into());
    press(&mut app, Char('G'));
    assert!(screen(&mut app, 80, 24).contains("Last row"));
    app.dashboard_recent_alerts.clear();
    app.dashboard_trend.clear();
    app.dashboard_criticality_data.clear();
    let empty = screen(&mut app, 80, 24);
    assert!(empty.contains("No recent alerts."));
    assert!(empty.contains("0 alerts · UTC"));
    assert!(!empty.contains('█'));
    press(&mut app, Enter);
    assert_eq!(app.screen, Screen::Dashboard);
}

#[test]
fn dashboard_palette_uses_the_highlighted_alert_for_read_export_and_open() {
    let mut app = app();
    let previous = app.workbench_state.selected_alert_id().unwrap();
    press(&mut app, Char('j'));
    let selected = app.dashboard_recent_alerts[app.dashboard_selected].alert.id;
    assert_ne!(previous, selected);
    for id in [selected, previous] {
        app.db.mark_alert_read(id, false).unwrap();
    }
    command(&mut app, "alert mark read");
    assert!(app.db.get_alert(selected).unwrap().unwrap().read);
    assert!(!app.db.get_alert(previous).unwrap().unwrap().read);
    command(&mut app, "alert mark unread");
    assert!(!app.db.get_alert(selected).unwrap().unwrap().read);
    let dir = std::env::temp_dir().join(format!(
        "td-dashboard-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_micros()
    ));
    app.paths.data_dir = dir.clone();
    command(&mut app, "alert export selected markdown");
    let report = std::fs::read_dir(dir.join("exports"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert!(report
        .file_name()
        .to_string_lossy()
        .starts_with(&format!("alert-{selected}-")));
    std::fs::remove_file(report.path()).unwrap();
    std::fs::remove_dir(dir.join("exports")).unwrap();
    std::fs::remove_dir(dir).unwrap();
    command(&mut app, "alert open selected");
    assert_eq!(app.screen, Screen::Alerts);
    assert_eq!(app.workbench_state.layout, AlertLayout::Reader);
    assert_eq!(app.workbench_bundle.as_ref().unwrap().detail.id, selected);
}

fn command(app: &mut App, name: &str) {
    prepare_command(app, name);
    press(app, Enter);
}

fn prepare_command(app: &mut App, name: &str) {
    press(app, Char(':'));
    for c in name.chars() {
        press(app, Char(c));
    }
    assert_eq!(
        app.command_palette
            .state
            .selected_command()
            .unwrap()
            .canonical,
        name
    );
}

fn auto_refresh(app: &mut App) {
    let (tx, rx) = std::sync::mpsc::channel();
    app.auto_fetch_rx = Some(rx);
    tx.send(crate::auto_fetch::AutoFetchMessage::Completed {
        feeds_attempted: 1,
        feeds_succeeded: 1,
        alerts_created: 1,
        notifications_sent: 0,
        notifications_failed: 0,
        errors: vec![],
    })
    .unwrap();
    app.on_tick();
}

#[test]
fn dashboard_palette_cancels_evicted_targets_and_follows_reordered_alerts() {
    let mut app = app();
    let insert = |app: &App, n: usize| {
        app.db
            .create_alert(&crate::db::AlertCreate {
                feed_id: app.feeds_list[0].feed.id,
                keyword_id: app.keywords_list[0].id,
                content_hash: format!("dashboard-{n}"),
                ..Default::default()
            })
            .unwrap()
    };
    for n in 0..50 {
        insert(&app, n);
    }
    app.refresh_dashboard();
    app.paths.data_dir = std::env::temp_dir().join(format!(
        "td-canceled-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_micros()
    ));
    for (n, name) in [
        "alert mark read",
        "alert mark unread",
        "alert open selected",
        "alert export selected markdown",
    ]
    .into_iter()
    .enumerate()
    {
        press(&mut app, Char('G'));
        let original = app.dashboard_recent_alerts[49].alert.id;
        prepare_command(&mut app, name);
        let replacement = insert(&app, 50 + n);
        let read = name == "alert mark unread";
        app.db.mark_alert_read(replacement, read).unwrap();
        auto_refresh(&mut app);
        assert_eq!(
            app.dashboard_recent_alerts[app.dashboard_selected].alert.id,
            replacement
        );
        press(&mut app, Enter);
        assert!(!app.command_palette.state.is_open);
        assert_eq!(app.screen, Screen::Dashboard);
        assert_eq!(app.db.get_alert(replacement).unwrap().unwrap().read, read);
        assert!(!app.db.get_alert(original).unwrap().unwrap().read);
        assert!(!app.paths.data_dir.exists());
        assert!(app.notification.as_ref().unwrap().0.contains("canceled"));
    }
    let id = app.dashboard_recent_alerts[0].alert.id;
    prepare_command(&mut app, "alert mark read");
    let newer = insert(&app, 54);
    auto_refresh(&mut app);
    press(&mut app, Enter);
    assert!(app.db.get_alert(id).unwrap().unwrap().read);
    assert!(!app.db.get_alert(newer).unwrap().unwrap().read);
}

#[test]
fn dashboard_palette_does_not_fall_back_to_an_unrelated_filtered_alert() {
    let mut app = app();
    app.alerts_filter = "no such alert in the queue".into();
    app.refresh_alerts();
    assert!(app.alerts_list.is_empty());
    command(&mut app, "alert open selected");
    assert_eq!(app.screen, Screen::Dashboard);
    assert!(app.notification.as_ref().unwrap().0.contains("filters"));
}

#[test]
fn dashboard_refreshes_the_selected_alert_and_counts_on_return() {
    use crate::types::AlertStatus;
    let mut app = app();
    press(&mut app, Char('j'));
    let id = app.dashboard_recent_alerts[app.dashboard_selected].alert.id;
    app.db
        .update_alert_status(id, AlertStatus::New, None)
        .unwrap();
    app.db.mark_alert_read(id, false).unwrap();
    app.refresh_dashboard();
    let unread = app.dashboard_stats.unread_alerts;
    let new = app.dashboard_status_counts["New"];
    screen(&mut app, 120, 34);
    for key in [Enter, Char('A'), Esc] {
        press(&mut app, key);
    }
    assert_eq!(app.screen, Screen::Dashboard);
    let selected = &app.dashboard_recent_alerts[app.dashboard_selected].alert;
    assert_eq!(selected.id, id);
    assert_eq!(selected.status, AlertStatus::Acknowledged);
    assert!(selected.read);
    assert_eq!(app.dashboard_stats.unread_alerts, unread - 1);
    assert_eq!(
        app.dashboard_status_counts.get("New").copied().unwrap_or(0),
        new - 1
    );
}

#[test]
fn dashboard_opens_selected_alert_and_respects_terminal_size() {
    for (w, h, layout) in [
        (80, 24, AlertLayout::Reader),
        (120, 34, AlertLayout::Workbench),
    ] {
        let mut app = app();
        press(&mut app, Char('j'));
        let id = app.dashboard_recent_alerts[1].alert.id;
        screen(&mut app, w, h);
        press(&mut app, Enter);
        assert_eq!(app.screen, Screen::Alerts);
        assert_eq!(app.workbench_state.layout, layout);
        assert_eq!(app.workbench_state.selected_alert_id(), Some(id));
    }
}

#[test]
fn compact_lists_fill_the_pane_and_follow_the_selection() {
    let mut app = app();
    press(&mut app, Char('2'));
    for (i, item) in app.feeds_list.iter_mut().enumerate() {
        item.feed.name = format!("Feed-{i:03}");
    }
    for (w, h, capacity) in [(80, 24, 10), (120, 34, 27)] {
        let view = screen(&mut app, w, h);
        let lines = view.lines().collect::<Vec<_>>();
        for i in 0..capacity {
            assert!(lines[5 + i].contains(&format!("Feed-{i:03}")), "{view}");
        }
    }
    press(&mut app, Char('G'));
    let view = screen(&mut app, 120, 34);
    let last = format!("Feed-{:03}", app.feeds_list.len() - 1);
    assert!(
        view.lines().nth(31).unwrap().contains(&format!("▌ {last}")),
        "{view}"
    );
    assert!(view.matches(&last).count() >= 2);
    let wide = screen(&mut app, 200, 40);
    assert!(wide.lines().nth(4).unwrap().contains("Tags"));
    press(&mut app, Char('3'));
    for (i, item) in app.alerts_list.iter_mut().enumerate() {
        item.alert.title = Some(format!("Alert-{i:03}"));
    }
    let view = screen(&mut app, 120, 34);
    for i in 0..app.alerts_list.len().min(27) {
        assert!(
            view.lines()
                .nth(5 + i)
                .unwrap()
                .contains(&format!("Alert-{i:03}")),
            "{view}"
        );
    }
    assert!(view.contains("Severity") && view.contains("Status") && view.contains("Age"));
}

#[test]
fn preview_filter_and_editor_own_their_keys() {
    let mut app = app();
    press(&mut app, Char('2'));
    press(&mut app, Char('j'));
    press(&mut app, Tab);
    assert!(app.preview.is_expanded());
    press(&mut app, Char('j'));
    assert_eq!(app.feeds_selected, 1);
    press(&mut app, Esc);
    assert!(app.preview.mode == PreviewMode::List);
    for k in [Char('/'), Char('v'), Char('1'), Enter] {
        press(&mut app, k);
    }
    assert_eq!(app.feeds_filter, "v1");
    press(&mut app, Esc);
    assert!(app.feeds_filter.is_empty());
    for k in [Char('a'), Char('v'), Tab, Char('1')] {
        press(&mut app, k);
    }
    assert_eq!(app.feeds_form.name, "v");
    assert_eq!(app.feeds_form.url, "1");
    app.feeds_form.api_key = "test-secret".into();
    let view = screen(&mut app, 80, 24);
    assert!(
        view.contains("Name *") && view.contains("Feed type"),
        "{view}"
    );
    assert!(!view.contains("test-secret"));
    press(&mut app, Esc);
    press(&mut app, Esc);
    assert!(!app.feeds_show_form);
    assert_eq!(app.workbench_state.layout, AlertLayout::Workbench);
    assert_eq!(app.screen, Screen::Feeds);
}

#[test]
fn populated_indicator_job_and_log_previews_show_local_details() {
    let mut app = app();
    let feed = app.feeds_list[0].feed.id;
    let indicator = sentinel_ioc::ExtractedIndicator {
        indicator_type: sentinel_ioc::IndicatorType::Domain,
        value: "example.invalid".into(),
        normalized_value: "example.invalid".into(),
        source_field: "body".into(),
        start_offset: 0,
        end_offset: 15,
        surrounding_text: "example.invalid in sample".into(),
        confidence_hint: None,
    };
    let ids = app
        .db
        .store_extracted_indicators(&[indicator], None, None, Some(feed))
        .unwrap();
    app.db
        .queue_enrichment_job(ids[0], app.settings_enrichment_providers[0].id, 50)
        .unwrap();
    app.db
        .add_health_log(
            feed,
            crate::types::FeedStatus::Error,
            Some("request failed: token=DUMMY_TOKEN"),
        )
        .unwrap();
    press(&mut app, Char('5'));
    let view = screen(&mut app, 120, 34);
    assert!(
        view.contains("Recent occurrences") && view.contains("example.invalid in sample"),
        "{view}"
    );
    press(&mut app, Tab);
    press(&mut app, Char('6'));
    assert!(app.preview.mode == PreviewMode::List);
    let view = screen(&mut app, 120, 34);
    assert!(
        view.contains("example.invalid")
            && view.contains("1 pending")
            && view.contains("Next attempt"),
        "{view}"
    );
    press(&mut app, Char('9'));
    let wide = screen(&mut app, 200, 40);
    assert!(
        wide.lines().nth(5).unwrap().contains("request failed"),
        "{wide}"
    );
    assert!(!wide.contains("DUMMY_TOKEN"));
    press(&mut app, Tab);
    let view = screen(&mut app, 80, 24);
    assert!(
        view.contains("request failed") && !view.contains("DUMMY_TOKEN"),
        "{view}"
    );
}

#[test]
fn delivery_log_identifies_triggers_alerts_and_channels_in_both_scopes() {
    use crate::db::{AlertCreate, NotificationCreate};
    use crate::types::DeliveryTriggerKind::{Alert, Enrichment};
    let mut app = app();
    let mut fallback = String::new();
    for (name, trigger, title) in [("Ops", Enrichment, Some("Risk hit")), ("SOC", Alert, None)] {
        let channel = app
            .db
            .create_notification(&NotificationCreate {
                name: name.into(),
                config_json: "{}".into(),
                ..Default::default()
            })
            .unwrap();
        let id = app
            .db
            .create_alert(&AlertCreate {
                feed_id: app.feeds_list[0].feed.id,
                keyword_id: app.keywords_list[0].id,
                title: title.map(String::from),
                content_hash: format!("delivery-{name}"),
                ..Default::default()
            })
            .unwrap();
        let delivery = app
            .db
            .enqueue_notification_delivery(channel, Some(id), trigger)
            .unwrap()
            .unwrap();
        if title.is_none() {
            fallback = format!("#{id}");
            app.db
                .mark_notification_delivery_failed(delivery, Some(403), "Denied", false)
                .unwrap();
        }
    }
    press(&mut app, Char('0'));
    press(&mut app, Tab);
    let selected = screen(&mut app, 120, 34);
    assert!(
        selected
            .lines()
            .any(|row| row.contains("enrichment") && row.contains("Risk hit")),
        "{selected}"
    );
    assert!(!selected.contains(&fallback));

    press(&mut app, Char('l'));
    for (w, h) in [(80, 24), (120, 34)] {
        let all = screen(&mut app, w, h);
        assert!(
            all.lines().any(|row| row.contains("Ops")
                && row.contains("enrichment")
                && row.contains("Risk hit")),
            "{all}"
        );
        assert!(
            all.lines().any(|row| row.contains("SOC")
                && row.contains("alert")
                && row.contains(&fallback)
                && row.contains("failed")),
            "{all}"
        );
    }
}

#[test]
fn enrichment_masks_literal_keys_in_both_layouts() {
    let mut app = app();
    for key in [Char('0'), Tab, Tab] {
        press(&mut app, key);
    }
    for layout in [AlertLayout::Workbench, AlertLayout::Classic] {
        app.workbench_state.set_layout(layout);
        app.settings_enrichment_providers[0].secret_ref = Some("dummy-key-not-for-display".into());
        let view = screen(&mut app, 168, 34);
        assert!(!view.contains("dummy-key"));
        assert!(view.contains("[masked]"));
        assert_eq!(
            app.settings_enrichment_providers[0].secret_ref.as_deref(),
            Some("dummy-key-not-for-display")
        );
        app.settings_enrichment_providers[0].secret_ref = Some("env:TEST_KEY".into());
        assert!(screen(&mut app, 168, 34).contains("env:TEST_KEY"));
    }
}

#[test]
fn feed_form_focuses_each_missing_field_before_saving() {
    let mut app = app();
    let save = KeyEvent::new(Char('s'), crossterm::event::KeyModifiers::CONTROL);
    let count = app.db.list_feeds(None).unwrap().len();
    press(&mut app, Char('2'));
    press(&mut app, Char('a'));
    app.handle_key(save);
    assert!(app.feeds_show_form);
    assert_eq!(app.form_focus, 0);
    assert!(screen(&mut app, 80, 24).contains("Feed name is required"));
    assert_eq!(app.db.list_feeds(None).unwrap().len(), count);

    for key in [Char(' '), Tab, Tab, Tab, Tab, Tab, Tab, Enter] {
        press(&mut app, key);
    }
    assert!(app.feeds_form.enabled);
    app.handle_key(save);
    assert_eq!(app.form_focus, 0);
    assert_eq!(app.input_mode, InputMode::Typing);
    press(&mut app, Backspace);
    press(&mut app, Char('X'));
    press(&mut app, Enter);
    assert_eq!(app.form_focus, 1);
    assert!(screen(&mut app, 80, 24).contains("Feed URL is required"));
    press(&mut app, Char(' '));
    app.handle_key(save);
    assert_eq!(app.db.list_feeds(None).unwrap().len(), count);
    assert_eq!(app.feeds_form.name, "X");
    assert!(app.feeds_form.enabled);
    press(&mut app, Backspace);
    for c in "https://example.test/news".chars() {
        press(&mut app, Char(c));
    }
    app.handle_key(save);
    assert!(!app.feeds_show_form);
    assert_eq!(app.db.list_feeds(None).unwrap().len(), count + 1);
    press(&mut app, Char('e'));
    let id = app.feeds_form_edit_id.unwrap();
    let url = app.feeds_form.url.clone();
    app.feeds_form.url = "  ".into();
    app.handle_key(save);
    assert_eq!(app.form_focus, 1);
    assert_eq!(app.feeds_form_edit_id, Some(id));
    assert_eq!(app.db.get_feed(id).unwrap().unwrap().url, url);
}

#[test]
fn tag_form_rejects_untouched_and_whitespace_names_on_create_and_edit() {
    let mut app = app();
    let save = KeyEvent::new(Char('s'), crossterm::event::KeyModifiers::CONTROL);
    let count = app.db.list_tags().unwrap().len();
    press(&mut app, Char('8'));
    press(&mut app, Char('a'));
    app.handle_key(save);
    assert!(app.tags_show_form);
    assert_eq!(app.db.list_tags().unwrap().len(), count);
    assert!(screen(&mut app, 80, 24).contains("Tag name is required"));
    press(&mut app, Char(' '));
    press(&mut app, Enter);
    assert_eq!(app.db.list_tags().unwrap().len(), count);
    press(&mut app, Backspace);
    for c in "Review tag".chars() {
        press(&mut app, Char(c));
    }
    press(&mut app, Enter);
    assert!(!app.tags_show_form);
    assert_eq!(app.db.list_tags().unwrap().len(), count + 1);

    press(&mut app, Char('e'));
    let id = app.tags_form_edit_id.unwrap();
    let name = app.tags_form.name.clone();
    app.tags_form.name = "  ".into();
    press(&mut app, Tab);
    app.handle_key(save);
    assert_eq!(app.form_focus, 0);
    assert_eq!(app.input_mode, InputMode::Typing);
    assert_eq!(app.tags_form_edit_id, Some(id));
    assert_eq!(app.db.get_tag(id).unwrap().unwrap().name, name);
}

#[test]
fn keyword_form_rejects_blank_patterns_on_shortcut_and_enter() {
    use crossterm::event::KeyModifiers;
    let mut app = app();
    let count = app.db.list_keywords(false).unwrap().len();
    for code in [Char('7'), Char('a'), Tab, Enter, Tab, Tab, Tab, Enter] {
        press(&mut app, code);
    }
    assert!(app.keywords_form.is_regex && app.keywords_form.enabled);
    app.handle_key(KeyEvent::new(Char('s'), KeyModifiers::CONTROL));
    assert_eq!(app.db.list_keywords(false).unwrap().len(), count);
    assert!(app.keywords_show_form);
    assert_eq!(app.form_focus, 0);
    assert!(screen(&mut app, 80, 24).contains("Pattern is required"));

    press(&mut app, Char(' '));
    press(&mut app, Enter);
    assert!(app.keywords_show_form);
    assert_eq!(app.db.list_keywords(false).unwrap().len(), count);
    for code in [Backspace, Char('x'), Enter] {
        press(&mut app, code);
    }
    assert!(!app.keywords_show_form);
    let keywords = app.db.list_keywords(false).unwrap();
    assert_eq!(keywords.len(), count + 1);
    let saved = keywords.last().unwrap();
    assert!(saved.is_regex && saved.enabled && saved.pattern == "x");
}

#[test]
fn keyword_tester_distinguishes_invalid_regex_from_no_match() {
    let mut app = app();
    press(&mut app, Char('7'));
    app.keywords_list[0].is_regex = true;
    app.keywords_list[0].pattern = "[".into();
    for layout in [AlertLayout::Workbench, AlertLayout::Classic] {
        app.workbench_state.set_layout(layout);
        if layout == AlertLayout::Workbench {
            press(&mut app, Char('t'));
        } else {
            command(&mut app, "keyword test selected");
        }
        let view = screen(&mut app, 80, 24);
        assert!(
            view.contains("Invalid regex") && view.contains("unclosed character class"),
            "{view}"
        );
        press(&mut app, Char('x'));
        assert!(!screen(&mut app, 80, 24).contains("No match"));
        press(&mut app, Esc);
    }
    app.keywords_list[0].pattern = "^ab$".into();
    app.keywords_list[0].case_sensitive = false;
    press(&mut app, Char('t'));
    press(&mut app, Char('A'));
    assert!(screen(&mut app, 80, 24).contains("No match"));
    press(&mut app, Char('B'));
    assert!(screen(&mut app, 80, 24).contains("Matches   1"));
}

#[test]
fn keyword_test_uses_selected_rule_without_changing_it() {
    let mut app = app();
    press(&mut app, Char('7'));
    let k = &mut app.keywords_list[0];
    k.pattern = "v42".into();
    k.is_regex = false;
    k.enabled = false;
    for k in ['t', 'v', '4', '2'] {
        press(&mut app, Char(k));
    }
    assert!(screen(&mut app, 80, 24).contains("Matches   1"));
    press(&mut app, Backspace);
    assert!(screen(&mut app, 80, 24).contains("No match"));
    press(&mut app, Esc);
    assert!(app.keyword_test.is_none());
    assert!(!app.keywords_list[0].enabled);
    assert_eq!(app.screen, Screen::Keywords);
    assert_eq!(app.workbench_state.layout, AlertLayout::Workbench);
}

#[test]
fn expanded_article_and_reader_keep_their_content_and_scroll_on_refresh() {
    let mut app = app();
    let insert = |app: &App, title: &str| {
        app.db
            .upsert_feed_item(&NewFeedItem {
                feed_id: app.feeds_list[0].feed.id,
                title: title.into(),
                url: None,
                author: None,
                summary: None,
                content: Some(format!("{title} body ").repeat(90)),
                published_at: None,
                content_hash: title.into(),
                metadata_json: None,
            })
            .unwrap()
    };
    let original = insert(&app, "Original");
    press(&mut app, Char('4'));
    press(&mut app, Tab);
    press(&mut app, Char('j'));
    insert(&app, "Newer");
    auto_refresh(&mut app);
    assert_eq!(app.articles_list[app.articles_selected].item.id, original);
    assert!(screen(&mut app, 80, 24).contains("Original body"));
    assert_eq!(app.preview.scroll, 1);
    press(&mut app, Enter);
    press(&mut app, Char('j'));
    insert(&app, "Newest");
    auto_refresh(&mut app);
    assert!(screen(&mut app, 80, 24).contains("Original body"));
    assert_eq!(app.articles_scroll, 1);
    assert!(app.db.get_feed_item(original).unwrap().unwrap().item.read);
    press(&mut app, Esc);

    press(&mut app, Char('u'));
    press(&mut app, Tab);
    let missing = app.articles_list[app.articles_selected].item.id;
    app.db.mark_feed_item_read(missing, true).unwrap();
    auto_refresh(&mut app);
    assert!(screen(&mut app, 80, 24).contains("Preview unavailable"));
    assert_eq!(app.articles_list.len(), 1);
    press(&mut app, Enter);
    assert!(!app.articles_reader);
    assert_eq!(app.preview.scroll, 0);
    let remaining = app.articles_list[0].item.id;
    assert!(!app.db.get_feed_item(remaining).unwrap().unwrap().item.read);
    press(&mut app, Esc);
    press(&mut app, Enter);
    assert!(app.articles_reader);
    auto_refresh(&mut app);
    assert!(!app.articles_reader);
    assert!(screen(&mut app, 80, 24).contains("Preview unavailable"));
}

#[test]
fn expanded_feed_toggle_tracks_sort_changes_and_cancels_if_removed() {
    let mut app = app();
    app.feeds_sort = 1;
    press(&mut app, Char('2'));
    press(&mut app, Char('g'));
    press(&mut app, Char('g'));
    let original = app.feeds_list[0].feed.id;
    let enabled = app.feeds_list[0].feed.enabled;
    press(&mut app, Tab);
    let inserted = app
        .db
        .create_feed(&crate::db::FeedCreate {
            name: "! First feed".into(),
            url: "https://example.test/first".into(),
            enabled: false,
            ..Default::default()
        })
        .unwrap();
    auto_refresh(&mut app);
    assert_eq!(app.feeds_list[0].feed.id, inserted);
    assert_eq!(app.feeds_list[app.feeds_selected].feed.id, original);
    press(&mut app, Char(' '));
    assert_eq!(
        app.db.get_feed(original).unwrap().unwrap().enabled,
        !enabled
    );
    assert!(!app.db.get_feed(inserted).unwrap().unwrap().enabled);

    press(&mut app, Char('g'));
    press(&mut app, Char('g'));
    press(&mut app, Enter);
    app.db.delete_feed(inserted).unwrap();
    auto_refresh(&mut app);
    assert!(screen(&mut app, 80, 24).contains("Preview unavailable"));
    press(&mut app, Char(' '));
    assert_eq!(
        app.db.get_feed(original).unwrap().unwrap().enabled,
        !enabled
    );
    press(&mut app, Esc);
    assert!(app.preview.mode == PreviewMode::List);
    press(&mut app, Char(' '));
    assert_eq!(app.db.get_feed(original).unwrap().unwrap().enabled, enabled);
}

#[test]
fn expanded_indicator_enriches_only_the_original_after_refresh() {
    let mut app = app();
    app.config.enrichment.enabled = true;
    let insert = |app: &App, value: &str| {
        app.db
            .upsert_indicator(&sentinel_ioc::ExtractedIndicator {
                indicator_type: sentinel_ioc::IndicatorType::Cve,
                value: value.into(),
                normalized_value: value.into(),
                source_field: "body".into(),
                start_offset: 0,
                end_offset: value.len(),
                surrounding_text: value.into(),
                confidence_hint: None,
            })
            .unwrap()
    };
    let original = insert(&app, "CVE-2025-1111");
    press(&mut app, Char('5'));
    press(&mut app, Tab);
    let newer = insert(&app, "CVE-2025-2222");
    auto_refresh(&mut app);
    assert_eq!(app.indicators_list[0].id, newer);
    press(&mut app, Char('e'));
    let jobs = app.db.list_enrichment_jobs(10).unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].indicator_id, original);
    press(&mut app, Tab);
    app.indicators_filter = "2222".into();
    auto_refresh(&mut app);
    press(&mut app, Char('e'));
    assert_eq!(app.db.list_enrichment_jobs(10).unwrap().len(), 1);

    press(&mut app, Char('6'));
    press(&mut app, Tab);
    app.db
        .queue_enrichment_job(newer, jobs[0].provider_id, jobs[0].priority - 1)
        .unwrap();
    app.refresh_enrichment_queue();
    assert_eq!(app.enrichment_queue_selected, 1);
    assert_eq!(app.enrichment_queue_list[1].id, jobs[0].id);
}

#[test]
fn expanded_keyword_tag_and_log_follow_the_selected_record() {
    let mut app = app();
    press(&mut app, Char('7'));
    press(&mut app, Char('j'));
    let keyword = app.keywords_list[1].id;
    press(&mut app, Tab);
    app.keywords_filter = app.keywords_list[1].pattern.clone();
    app.refresh_keywords();
    assert_eq!(app.keywords_list[app.keywords_selected].id, keyword);
    assert!(app.preview.is_expanded());

    press(&mut app, Char('8'));
    let tag = app.tags_list[0].id;
    press(&mut app, Tab);
    app.db
        .create_tag(&crate::db::TagCreate {
            name: "! First tag".into(),
            ..Default::default()
        })
        .unwrap();
    app.refresh_tags();
    assert_eq!(app.tags_selected, 1);
    assert_eq!(app.tags_list[1].id, tag);

    press(&mut app, Char('9'));
    let log = app.logs_list[0].id;
    press(&mut app, Tab);
    app.db
        .add_health_log(
            app.feeds_list[0].feed.id,
            crate::types::FeedStatus::Healthy,
            None,
        )
        .unwrap();
    auto_refresh(&mut app);
    assert_eq!(app.logs_list[app.logs_selected].id, log);
    assert!(app.preview.is_expanded());
}

#[test]
fn article_preview_leaves_read_state_unchanged_until_enter() {
    let mut app = app();
    app.db
        .upsert_feed_item(&NewFeedItem {
            feed_id: app.feeds_list[0].feed.id,
            title: "Article preview test".into(),
            url: None,
            author: None,
            summary: None,
            content: Some("Cached article text".into()),
            published_at: None,
            content_hash: "preview-test".into(),
            metadata_json: None,
        })
        .unwrap();
    for code in ['3', 'L', '4'] {
        press(&mut app, Char(code));
    }
    assert_eq!(app.workbench_state.layout, AlertLayout::Table);
    app.articles_selected = app
        .articles_list
        .iter()
        .position(|r| r.item.title == "Article preview test")
        .unwrap();
    assert!(screen(&mut app, 120, 34).contains("Cached article text"));
    assert!(!app.articles_list[app.articles_selected].item.read);
    press(&mut app, Enter);
    assert!(app.articles_reader);
    assert!(app.articles_list[app.articles_selected].item.read);
    assert!(screen(&mut app, 80, 24).contains("Cached article text"));
    press(&mut app, Esc);
    assert!(!app.articles_reader);
    press(&mut app, Char('3'));
    assert_eq!(app.workbench_state.layout, AlertLayout::Table);
}
