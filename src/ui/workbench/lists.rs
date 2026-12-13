use super::*;
use crate::{
    feed::diagnostics::{redact_diagnostic_text, redact_url_credentials},
    theme::criticality_color,
    types::{FeedStatus, Tag},
    ui::{
        articles, feeds,
        indicators::{
            enrichment_reputation_label, indicator_type_label, occurrence_location_label,
        },
        utils::time_ago,
    },
};
use chrono::{DateTime, Utc};
use Screen::*;

pub(super) fn position(app: &App) -> (usize, usize) {
    match app.screen {
        Feeds => (app.feeds_selected, app.feeds_list.len()),
        Articles => (app.articles_selected, app.articles_list.len()),
        Indicators => (app.indicators_selected, app.indicators_list.len()),
        EnrichmentQueue => (
            app.enrichment_queue_selected,
            app.enrichment_queue_list.len(),
        ),
        Keywords => (app.keywords_selected, app.keywords_list.len()),
        Tags => (app.tags_selected, app.tags_list.len()),
        Logs => (app.logs_selected, app.logs_list.len()),
        _ => unreachable!(),
    }
}

fn feed_color(app: &App, s: FeedStatus) -> Color {
    match s {
        FeedStatus::Healthy => app.theme.success,
        FeedStatus::Warning => app.theme.warning,
        FeedStatus::Error => app.theme.error,
        FeedStatus::Disabled => app.theme.muted,
    }
}

fn feed_name(app: &App, id: i64) -> String {
    app.feeds_list
        .iter()
        .find(|f| f.feed.id == id)
        .map(|f| clean(&f.feed.name))
        .unwrap_or_else(|| format!("Feed #{id}"))
}

fn tag_names(tags: &[Tag]) -> String {
    if tags.is_empty() {
        return "None".into();
    }
    tags.iter()
        .map(|t| format!("#{}", t.name))
        .collect::<Vec<_>>()
        .join("  ")
}

fn time(ts: Option<DateTime<Utc>>) -> String {
    ts.map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| "Never".into())
}

fn summary(app: &App) -> (String, String) {
    match app.screen {
        Feeds => {
            let count = |s| app.feeds_list.iter().filter(|f| f.status == s).count();
            let sort = ["ID", "name", "status", "last fetch"][app.feeds_sort.min(3)];
            (
                format!(
                    "{} healthy   {} warning   {} error   By {sort}",
                    count(FeedStatus::Healthy),
                    count(FeedStatus::Warning),
                    count(FeedStatus::Error)
                ),
                app.feeds_filter.clone(),
            )
        }
        Articles => (
            format!(
                "{} unread   {}",
                app.articles_list.iter().filter(|a| !a.item.read).count(),
                if app.articles_unread_only {
                    "Unread only"
                } else {
                    "All articles"
                }
            ),
            app.articles_filter.clone(),
        ),
        Indicators => (
            app.indicators_filter_type
                .map(indicator_type_label)
                .unwrap_or("All types")
                .into(),
            app.indicators_filter.clone(),
        ),
        EnrichmentQueue => (
            format!(
                "{} pending   {} failed",
                app.enrichment_queue_list
                    .iter()
                    .filter(|j| j.status == "pending")
                    .count(),
                app.enrichment_queue_list
                    .iter()
                    .filter(|j| j.status == "failed")
                    .count()
            ),
            app.enrichment_queue_filter.clone(),
        ),
        Keywords => (
            format!(
                "{} enabled   {} regex",
                app.keywords_list.iter().filter(|k| k.enabled).count(),
                app.keywords_list.iter().filter(|k| k.is_regex).count()
            ),
            app.keywords_filter.clone(),
        ),
        Tags => (
            format!(
                "{} in use",
                app.tags_list
                    .iter()
                    .filter(|t| app.tag_usage_counts.contains_key(&t.id))
                    .count()
            ),
            app.tags_filter.clone(),
        ),
        Logs => (
            app.logs_filter_feed
                .map(|id| feed_name(app, id))
                .unwrap_or_else(|| "All feeds".into()),
            app.logs_filter.clone(),
        ),
        _ => unreachable!(),
    }
}

fn age(ts: DateTime<Utc>) -> String {
    time_ago(ts).trim_end_matches(" ago").to_owned()
}

type ContextColumn = (&'static str, u16, fn(&App, usize) -> String);

// Only spend space on secondary fields when the primary text still has room.
pub(super) fn context_column(screen: Screen, width: u16) -> Option<ContextColumn> {
    match screen {
        Feeds if width >= 88 => Some(("Tags", width / 4, |app, i| {
            tag_names(&app.feeds_list[i].tags)
        })),
        Articles if width >= 100 => Some(("Author", 18, |app, i| {
            app.articles_list[i].item.author.clone().unwrap_or_default()
        })),
        Indicators if width >= 96 => Some(("Risk", 5, |app, i| {
            app.indicators_list[i]
                .risk_score
                .map_or_else(|| "—".into(), |v| v.to_string())
        })),
        EnrichmentQueue if width >= 88 => Some(("Attempts", 8, |app, i| {
            app.enrichment_queue_list[i].attempt_count.to_string()
        })),
        Keywords if width >= 88 => Some(("Tags", width / 4, |app, i| {
            tag_names(
                app.keyword_tags
                    .get(&app.keywords_list[i].id)
                    .map(Vec::as_slice)
                    .unwrap_or_default(),
            )
        })),
        Tags if width >= 60 => Some(("Description", width / 2, |app, i| {
            app.tags_list[i].description.clone().unwrap_or_default()
        })),
        Logs if width >= 84 => Some(("Error", width / 3, |app, i| {
            redact_diagnostic_text(
                app.logs_list[i]
                    .error_message
                    .as_deref()
                    .unwrap_or_default(),
            )
        })),
        _ => None,
    }
}

fn entry(app: &App, i: usize) -> Entry {
    let t = app.theme;
    match app.screen {
        Feeds => {
            let row = &app.feeds_list[i];
            let feed = &row.feed;
            Entry::new(
                &feed.name,
                row.status.label(),
                feed_color(app, row.status),
                feed.feed_type,
            )
            .with_extra(
                feed.last_fetch_at
                    .map(age)
                    .unwrap_or_else(|| "Never".into()),
            )
        }
        Articles => {
            let a = &app.articles_list[i];
            Entry::new(
                &a.item.title,
                if a.item.read {
                    "○ Read"
                } else {
                    "● Unread"
                },
                if a.item.read { t.fg } else { t.success },
                age(a.item.published_at.unwrap_or(a.item.fetched_at)),
            )
            .with_extra(&a.feed_name)
        }
        Indicators => {
            let r = &app.indicators_list[i];
            Entry::new(
                &r.normalized_value,
                indicator_type_label(r.indicator_type),
                t.primary,
                r.sighting_count,
            )
            .with_extra(age(r.last_seen_at))
        }
        EnrichmentQueue => {
            let j = &app.enrichment_queue_list[i];
            let c = match j.status.as_str() {
                "succeeded" => t.success,
                "failed" => t.error,
                "retrying" => t.warning,
                _ => t.primary,
            };
            Entry::new(&j.indicator_value, &j.status, c, &j.provider_name)
                .with_extra(indicator_type_label(j.indicator_type))
        }
        Keywords => {
            let k = &app.keywords_list[i];
            Entry::new(
                &k.pattern,
                k.criticality,
                criticality_color(t, k.criticality),
                format!("{:?}", k.match_type()),
            )
            .with_extra(if k.enabled { "Enabled" } else { "Disabled" })
        }
        Tags => {
            let tag = &app.tags_list[i];
            let c = if t.name == "plain" || t.name == "ansi" || !tag.color.is_ascii() {
                t.primary
            } else {
                crate::theme::hex_to_color(&tag.color)
            };
            Entry::new(
                format!("#{}", tag.name),
                "██",
                c,
                app.tag_usage_counts.get(&tag.id).copied().unwrap_or(0),
            )
        }
        Logs => {
            let l = &app.logs_list[i];
            Entry::new(
                feed_name(app, l.feed_id),
                l.status.label(),
                feed_color(app, l.status),
                l.checked_at.format("%Y-%m-%d %H:%M"),
            )
        }
        _ => unreachable!(),
    }
}

fn details(app: &App, i: usize) -> Vec<Line<'static>> {
    let r = entry(app, i);
    let c = accent(app);
    let meta = match app.screen {
        Feeds if r.extra == "Never" => format!("{} · Never fetched", r.meta),
        Feeds => format!("{} · Fetched {} ago", r.meta, r.extra),
        Articles => format!("{} ago · {}", r.meta, r.extra),
        Indicators => format!("{} sightings · {} ago", r.meta, r.extra),
        Tags => format!("{} linked items", r.meta),
        Logs => format!("{} UTC", r.meta),
        _ => format!("{} · {}", r.meta, r.extra),
    };
    let mut lines = vec![
        heading(r.title, app.theme.fg),
        Line::from(vec![r.label.fg(r.color), "  ".into(), meta.into()]),
    ];
    let field = |label: &str, value: String| super::field(label, value, app);
    match app.screen {
        Feeds => {
            let row = &app.feeds_list[i];
            let feed = &row.feed;
            if let Some(err) = &feed.last_error {
                lines.push(heading(
                    clean(&redact_diagnostic_text(err)),
                    app.theme.warning,
                ));
                lines.push(Line::default());
            }
            lines.extend([
                field("Last success", time(feed.last_fetch_success_at)),
                field("Last failure", time(feed.last_fetch_failed_at)),
                field("Failures", feed.consecutive_failures.to_string()),
                field("Interval", format!("{} seconds", feed.interval_secs)),
                field("Tags", tag_names(&row.tags)),
                Line::default(),
                heading("Feed URL", c),
                Line::raw(clean(&redact_url_credentials(&feed.url))),
                Line::default(),
                heading("Recent attempts", c),
            ]);
            if app.feeds_selected_attempts.is_empty() {
                lines.push(Line::raw("No fetch attempts recorded."));
            }
            for attempt in &app.feeds_selected_attempts {
                lines.push(Line::raw(clean(&feeds::format_attempt_line(attempt))));
            }
            if let Some(latest) = app.feeds_selected_attempts.first() {
                lines.push(Line::default());
                lines.extend(
                    feeds::format_attempt_detail(latest)
                        .lines()
                        .map(|l| Line::raw(clean(l))),
                );
            }
            lines.push(field(
                "Content hash",
                feed.content_hash.clone().unwrap_or_else(|| "None".into()),
            ));
        }
        Articles => {
            let item = &app.articles_list[i].item;
            let cached = item.content.as_deref().filter(|s| !s.trim().is_empty());
            let text = cached
                .or(item.summary.as_deref())
                .unwrap_or("No cached summary. Press Enter to request the article.");
            lines.push(heading(
                if cached.is_some() {
                    "Cached article"
                } else {
                    "Feed summary"
                },
                c,
            ));
            let sample = text.chars().take(1500).collect::<String>();
            lines.push(Line::raw(clean(&articles::clean_article_text(&sample))));
            if sample.len() < text.len() {
                lines.push(heading("… Enter for full article", c));
            }
            lines.extend([
                Line::default(),
                field(
                    "Published",
                    time(item.published_at.or(Some(item.fetched_at))),
                ),
                field(
                    "Author",
                    item.author.clone().unwrap_or_else(|| "Unknown".into()),
                ),
            ]);
            if let Some(url) = &item.url {
                lines.push(field("URL", redact_url_credentials(url)));
            }
        }
        Indicators => {
            let r = &app.indicators_list[i];
            let results = app
                .db
                .get_latest_enrichment_results(r.id)
                .unwrap_or_default();
            let score =
                |s: Option<i64>| s.map(|v| v.to_string()).unwrap_or_else(|| "Unknown".into());
            lines.extend([
                field("Reputation", enrichment_reputation_label(&results)),
                field("Risk", score(r.risk_score)),
                field("Confidence", score(r.confidence_score)),
                field("First seen", time(Some(r.first_seen_at))),
                field("Last seen", time(Some(r.last_seen_at))),
            ]);
            for result in results {
                if let Some(s) = result.summary {
                    lines.push(Line::raw(clean(&s)));
                }
            }
            lines.extend([Line::default(), heading("Recent occurrences", c)]);
            let occurrences = app
                .db
                .get_indicator_detail(r.id)
                .ok()
                .flatten()
                .map(|d| d.occurrences)
                .unwrap_or_default();
            if occurrences.is_empty() {
                lines.push(Line::raw("No occurrences recorded."));
            }
            for o in occurrences.iter().take(6) {
                lines.push(Line::raw(format!(
                    "{}   {}   {}",
                    occurrence_location_label(o),
                    clean(o.source_field.as_deref().unwrap_or("Unknown field")),
                    time_ago(o.detected_at)
                )));
                if let Some(s) = &o.surrounding_text {
                    lines.push(Line::raw(clean(s)));
                }
            }
        }
        EnrichmentQueue => {
            let j = &app.enrichment_queue_list[i];
            lines.extend([
                field("Attempts", j.attempt_count.to_string()),
                field("Last attempt", time(j.last_attempt_at)),
                field(
                    "Next attempt",
                    if matches!(j.status.as_str(), "failed" | "succeeded") {
                        "—".into()
                    } else {
                        time(Some(j.next_attempt_at))
                    },
                ),
                field("Priority", j.priority.to_string()),
                field("Created", time(Some(j.created_at))),
                field("Updated", time(Some(j.updated_at))),
                Line::default(),
                heading("Last error", c),
                Line::raw(clean(&redact_diagnostic_text(
                    j.error_message.as_deref().unwrap_or("No error reported."),
                ))),
            ]);
        }
        Keywords => {
            let k = &app.keywords_list[i];
            let tags = app
                .keyword_tags
                .get(&k.id)
                .map(Vec::as_slice)
                .unwrap_or_default();
            lines.extend([
                field("Match", format!("{:?}", k.match_type())),
                field(
                    "Case sensitive",
                    if k.case_sensitive { "Yes" } else { "No" }.into(),
                ),
                field("Tags", tag_names(tags)),
                field("Created", time(Some(k.created_at))),
            ]);
        }
        Tags => {
            let tag = &app.tags_list[i];
            lines.extend([
                Line::raw(clean(
                    tag.description.as_deref().unwrap_or("No description."),
                )),
                Line::default(),
                field("Color", tag.color.clone()),
                field("Created", time(Some(tag.created_at))),
            ]);
        }
        Logs => {
            let l = &app.logs_list[i];
            lines.extend([
                heading("Fetch result", c),
                Line::raw(clean(&redact_diagnostic_text(
                    l.error_message.as_deref().unwrap_or("No error reported."),
                ))),
                Line::default(),
                field("Feed ID", l.feed_id.to_string()),
                field("Checked", time(Some(l.checked_at))),
            ]);
        }
        _ => unreachable!(),
    }
    lines
}

fn actions(screen: Screen) -> &'static [Hint] {
    match screen {
        Feeds => &[
            ("a", "Add"),
            ("e", "Edit"),
            ("m", "Fetch"),
            ("Space", "Toggle"),
            ("s", "Sort"),
            ("t", "Tags"),
            ("d", "Delete"),
        ],
        Articles => &[
            ("Enter", "Read / fetch"),
            ("r", "Toggle read"),
            ("u", "Unread only"),
        ],
        Indicators => &[
            ("e", "Enrich"),
            ("t", "Type"),
            ("c", "All types"),
            ("r", "Refresh"),
        ],
        EnrichmentQueue => &[("p", "Process"), ("r", "Refresh")],
        Keywords => &[
            ("a", "Add"),
            ("e", "Edit"),
            ("Space", "Toggle"),
            ("t", "Test"),
            ("T", "Tags"),
            ("d", "Delete"),
        ],
        Tags => &[
            ("a", "Add"),
            ("e", "Edit"),
            ("d", "Delete"),
            ("Enter", "Usage"),
        ],
        Logs => &[("f", "Cycle feed"), ("c", "All feeds"), ("r", "Refresh")],
        _ => &[],
    }
}

pub(super) fn draw(f: &mut Frame, app: &mut App) {
    if app.preview.mode == PreviewMode::Unavailable {
        let (area, foot) = shell(
            f,
            app,
            &app.screen.to_string(),
            Line::raw("Preview unavailable"),
            "",
        );
        f.render_widget(
            Paragraph::new("This item is no longer in the list. Press Esc to return.").centered(),
            area.inner(ratatui::layout::Margin::new(1, 2)),
        );
        footer(f, app, foot, &[("Esc", "Back to list")], &[]);
        return;
    }
    let (idx, count) = position(app);
    let (status, filter) = summary(app);
    let filtering = app.filter_active || !filter.is_empty();
    let line = if filtering {
        format!(
            "/ {}{}    {status}",
            clean(&filter),
            if app.filter_active { "▌" } else { "" }
        )
    } else {
        status
    };
    let current = if count == 0 { 0 } else { idx + 1 };
    let (area, foot) = shell(
        f,
        app,
        &app.screen.to_string(),
        Line::raw(line),
        &format!("{current} of {count}"),
    );
    let reading = app.screen == Articles && app.articles_reader;
    if app.filter_active {
        footer(
            f,
            app,
            foot,
            &[("Enter", "Keep filter"), ("Esc", "Clear")],
            &[],
        );
    } else if reading || app.preview.is_expanded() {
        footer(
            f,
            app,
            foot,
            &[("j/k", "Scroll"), ("PgUp/PgDn", "Page"), ("Esc", "Back")],
            &[],
        );
    } else {
        footer(
            f,
            app,
            foot,
            &[
                ("j/k", "Move"),
                ("Tab", "Expand"),
                ("/", "Filter"),
                ("v", "Classic"),
                ("?", "Help"),
            ],
            actions(app.screen),
        );
    }
    if count == 0 || idx >= count {
        let msg = if filtering {
            "No matches. Use / to edit the filter or Esc to clear it."
        } else {
            match app.screen {
                Feeds => "No feeds. Press a to add a feed.",
                Keywords => "No keywords. Press a to add a keyword.",
                Tags => "No tags. Press a to add a tag.",
                Articles if app.articles_unread_only => {
                    "No unread articles. Press u to show all articles."
                }
                Articles => "No cached articles yet. Check Feeds (2).",
                Indicators if app.indicators_filter_type.is_some() => {
                    "No indicators of this type. Press c to show all types."
                }
                Indicators => "No indicators recorded yet.",
                EnrichmentQueue => "No enrichment jobs in the queue.",
                Logs => "No fetch logs. Press c for all feeds or r to refresh.",
                _ => "No data.",
            }
        };
        f.render_widget(
            Paragraph::new(msg).centered(),
            area.inner(Margin::new(1, 2)),
        );
        return;
    }
    if reading {
        reader(f, app, area);
        return;
    }
    let preview = if app.preview.is_expanded() {
        area
    } else {
        let [list, preview] = list_split(area);
        queue(f, app, list, (idx, count), |i| entry(app, i));
        preview
    };
    app.preview.scroll = panel(f, preview, app, details(app, idx), app.preview.scroll);
}

fn reader(f: &mut Frame, app: &mut App, area: Rect) {
    let a = &app.articles_list[app.articles_selected];
    let item = &a.item;
    let [text, indicators] =
        Layout::vertical([Min(1), Length(if area.height >= 24 { 8 } else { 5 })]).areas(area);
    let content = item
        .content
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or(item.summary.as_deref())
        .unwrap_or("No article body available.");
    let mut lines = vec![
        heading(clean(&item.title), accent(app)),
        Line::raw(format!(
            "{}    {}",
            clean(&a.feed_name),
            time(item.published_at.or(Some(item.fetched_at)))
        )),
    ];
    if let Some(url) = &item.url {
        lines.push(Line::raw(clean(&redact_url_credentials(url))));
    }
    lines.extend([
        Line::default(),
        Line::raw(clean(&articles::clean_article_text(content))),
    ]);
    app.articles_scroll = panel(f, text, app, lines, app.articles_scroll);
    articles::draw_article_indicators(f, app, indicators, item.id);
}
