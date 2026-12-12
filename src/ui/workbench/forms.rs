use super::*;

pub(super) fn draw(f: &mut Frame, app: &App) {
    match app.screen {
        Screen::Feeds if app.feeds_show_form => feed_form(f, app),
        Screen::Keywords if app.keywords_show_form => keyword_form(f, app),
        Screen::Keywords if app.keyword_test.is_some() => {
            crate::ui::keywords::draw_test_overlay(f, app)
        }
        Screen::Tags if app.tags_show_form => tag_form(f, app),
        Screen::Settings if app.settings_notif_form => crate::ui::settings::draw_notif_form(f, app),
        _ => return,
    }
    let area = Rect::new(0, f.area().height - 2, f.area().width, 2);
    let hints: &[Hint] = if app.settings_notif_form {
        &[
            ("1/2", "Section"),
            ("Tab", "Field"),
            ("Ctrl+s", "Save"),
            ("Esc", "Cancel"),
        ]
    } else if app.keyword_test.is_some() {
        &[("Esc", "Back")]
    } else if app.input_mode == InputMode::Typing {
        &[
            ("Tab", "Next field"),
            ("Enter", "Save"),
            ("Esc", "Stop typing"),
        ]
    } else {
        &[
            ("Tab", "Field"),
            ("Enter", "Edit or toggle"),
            ("Ctrl+s", "Save"),
            ("Esc", "Cancel"),
        ]
    };
    f.render_widget(Clear, area);
    footer(f, app, area, hints, &[]);
}

fn feed_form(f: &mut Frame, app: &App) {
    let title = if app.feeds_form_edit_id.is_some() {
        " Edit Feed "
    } else {
        " Add Feed "
    };
    let form = &app.feeds_form;
    let editing = |i| app.form_focus == i && app.input_mode == InputMode::Typing;
    let url = |i, value: &str| {
        if editing(i) {
            value.to_owned()
        } else {
            crate::feed::diagnostics::redact_url_credentials(value)
        }
    };
    let mask = |s: &str| "•".repeat(s.chars().count().min(32));
    let fields = [
        ("Name *", form.name.clone()),
        ("URL *", url(1, &form.url)),
        ("Interval (s)", form.interval_secs.to_string()),
        ("API Key", mask(&form.api_key)),
        (
            "Custom headers",
            if editing(4) {
                form.custom_headers.clone()
            } else {
                mask(&form.custom_headers)
            },
        ),
        ("Tor proxy", url(5, &form.tor_proxy)),
        ("Enabled", if form.enabled { "Yes" } else { "No" }.into()),
        ("Feed type", form.feed_type.to_string()),
    ];
    editor(f, app, title, &fields);
}

fn keyword_form(f: &mut Frame, app: &App) {
    let form = &app.keywords_form;
    let title = if app.keywords_form_edit_id.is_some() {
        " Edit Keyword "
    } else {
        " Add Keyword "
    };
    let yes = |v| {
        if v {
            "Yes".to_string()
        } else {
            "No".to_string()
        }
    };
    editor(
        f,
        app,
        title,
        &[
            ("Pattern *", form.pattern.clone()),
            ("Regex", yes(form.is_regex)),
            ("Case sensitive", yes(form.case_sensitive)),
            ("Criticality", form.criticality.to_string()),
            ("Enabled", yes(form.enabled)),
        ],
    );
}

fn tag_form(f: &mut Frame, app: &App) {
    let form = &app.tags_form;
    let title = if app.tags_form_edit_id.is_some() {
        " Edit Tag "
    } else {
        " Add Tag "
    };
    editor(
        f,
        app,
        title,
        &[
            ("Name *", form.name.clone()),
            ("Color (#RRGGBB)", form.color.clone()),
            ("Description", form.description.clone()),
        ],
    );
}

fn editor(f: &mut Frame, app: &App, title: &str, fields: &[(&str, String)]) {
    let area = f.area().inner(Margin::new(
        (f.area().width - 76) / 2,
        (f.area().height - (4 + fields.len() as u16 * 2)) / 2,
    ));
    f.render_widget(Clear, area);
    f.render_widget(
        Block::bordered()
            .title(title)
            .border_style(accent(app))
            .bg(app.theme.surface),
        area,
    );
    let editing = |i| app.form_focus == i && app.input_mode == InputMode::Typing;
    for (i, (label, value)) in fields.iter().enumerate() {
        let rect = Rect::new(area.x + 2, area.y + 2 + 2 * i as u16, area.width - 4, 1);
        let focused = app.form_focus == i;
        let mut value = clean(value);
        if editing(i) {
            value.push('▏');
        }
        let text = Line::raw(value);
        let offset = if editing(i) {
            text.width().saturating_sub(usize::from(rect.width - 19))
        } else {
            0
        };
        f.render_widget(Block::new().style(selection(app, focused)), rect);
        let marker = if focused { "▌" } else { " " };
        f.render_widget(heading(format!("{marker}  {label}"), accent(app)), rect);
        f.render_widget(
            Paragraph::new(text).scroll((0, offset.min(u16::MAX as usize) as u16)),
            Rect::new(rect.x + 19, rect.y, rect.width - 19, 1),
        );
    }
}
