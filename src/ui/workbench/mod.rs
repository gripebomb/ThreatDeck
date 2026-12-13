//! Shared frame, navigation and pane behavior for the Workbench screens.
mod dashboard;
mod forms;
mod lists;
mod rows;
mod settings;
#[cfg(test)]
mod tests;

use rows::queue;
pub(super) use rows::{alert_title, alerts as alert_rows};

use crate::{
    app::{App, InputMode},
    config::AlertLayout,
    sanitize_terminal_text as clean,
    types::{Screen, SettingsTab},
};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    layout::{
        Constraint::{Length, Min, Percentage},
        Layout, Margin, Rect,
    },
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
    Frame,
};

#[derive(Default)]
pub struct Preview {
    mode: PreviewMode,
    scroll: u16,
}

#[derive(Default, PartialEq, Eq)]
enum PreviewMode {
    #[default]
    List,
    Expanded,
    Unavailable,
}

impl Preview {
    pub(crate) fn is_expanded(&self) -> bool {
        self.mode == PreviewMode::Expanded
    }

    pub(crate) fn invalidate(&mut self) {
        self.scroll = 0;
        self.mode = PreviewMode::Unavailable;
    }
}

pub(super) fn accent(app: &App) -> Color {
    match (app.screen, app.workbench_state.layout) {
        (Screen::Alerts, AlertLayout::Reader) => app.theme.secondary,
        (Screen::Alerts, AlertLayout::Table) => app.theme.primary,
        _ => app.theme.success,
    }
}

pub(super) fn key(label: &str, color: Color) -> Span<'_> {
    Span::styled(label, Style::new().fg(color).bold())
}

const TABS: [(Screen, &str, &str); 10] = [
    (Screen::Dashboard, "Dashboard", "Dash"),
    (Screen::Feeds, "Feeds", "Feeds"),
    (Screen::Alerts, "Alerts", "Alerts"),
    (Screen::Articles, "Articles", "Art"),
    (Screen::Indicators, "Indicators", "Ind"),
    (Screen::EnrichmentQueue, "Enrich", "Jobs"),
    (Screen::Keywords, "Keywords", "Keys"),
    (Screen::Tags, "Tags", "Tags"),
    (Screen::Logs, "Logs", "Logs"),
    (Screen::Settings, "Settings", "Set"),
];

/// Reserve the second row for transient messages, keeping filters and selection visible.
pub(super) fn shell(
    f: &mut Frame,
    app: &App,
    title: &str,
    summary: Line,
    right: &str,
) -> (Rect, Rect) {
    let area = f.area();
    // Dashboard cards provide their own top border.
    let rule_height = u16::from(app.screen != Screen::Dashboard);
    let [nav, _, info, rule, body, footer] = Layout::vertical([
        Length(1),
        Length(1),
        Length(1),
        Length(rule_height),
        Min(1),
        Length(2),
    ])
    .areas(area);
    let t = app.theme;
    let color = accent(app);
    f.render_widget(Block::new().fg(t.fg).bg(t.bg), area);
    f.render_widget(Block::new().bg(t.surface), nav);
    let mut tabs = vec![key(
        if area.width >= 86 {
            " ▞▞ ThreatDeck  "
        } else {
            " ▞▞ TD "
        },
        t.success,
    )];
    for (i, (screen, long, short)) in TABS.iter().enumerate() {
        let label = if area.width >= 113 { *long } else { *short };
        let tab = Span::raw(format!(" {} {label}", (i + 1) % 10));
        tabs.push(if app.screen == *screen {
            tab.fg(color).bold().reversed()
        } else {
            tab
        });
    }
    let line = Line::from(tabs);
    let room = area.width as usize >= line.width() + 13;
    f.render_widget(line, nav);
    if room {
        f.render_widget(Line::raw(": Commands  ").right_aligned().fg(color), nav);
    }
    let [label, summary_area, end] = Layout::horizontal([
        Length(title.len() as u16 + 6),
        Min(1),
        Length(right.len() as u16 + 2),
    ])
    .areas(info);
    f.render_widget(format!("  {title}").fg(color).bold(), label);
    f.render_widget(summary, summary_area);
    f.render_widget(Line::raw(right).fg(color), end);
    f.render_widget(
        Block::new().borders(Borders::TOP).border_style(t.border),
        rule,
    );
    (body, footer)
}

pub(super) type Hint = (&'static str, &'static str);

pub(super) fn footer(f: &mut Frame, app: &App, area: Rect, first: &[Hint], second: &[Hint]) {
    let gap = if area.width < 84 { "  " } else { "   " };
    let hints = |items: &[Hint]| {
        Line::from(
            items
                .iter()
                .flat_map(|&(k, a)| [key(k, accent(app)), Span::raw(format!(" {a}{gap}"))])
                .collect::<Vec<_>>(),
        )
    };
    f.render_widget(
        Paragraph::new(vec![hints(first), hints(second)]).block(
            Block::new()
                .bg(app.theme.surface)
                .padding(ratatui::widgets::Padding::horizontal(2)),
        ),
        area,
    );
}

pub fn draw(f: &mut Frame, app: &mut App) {
    match app.screen {
        Screen::Dashboard => dashboard::draw(f, app),
        Screen::Settings => settings::draw(f, app),
        _ => lists::draw(f, app),
    }
    forms::draw(f, app);
}

pub fn handle_key(app: &mut App, key: KeyEvent) -> bool {
    use KeyCode::*;
    if app.screen == Screen::Alerts && app.workbench_state.selection_unavailable() {
        match key.code {
            Esc | Enter => {
                app.workbench_state.return_to_list();
                app.refresh_workbench_bundle();
            }
            Char('0'..='9' | 'q' | '?') | F(1) => return false,
            _ => {}
        }
        return true;
    }
    if matches!(key.code, Char('v' | 'V')) {
        let layout = if app.workbench_state.layout == AlertLayout::Classic {
            AlertLayout::Workbench
        } else {
            AlertLayout::Classic
        };
        app.workbench_state.set_layout(layout);
        app.feeds_detail_view = false;
        app.preview = Preview::default();
        return true;
    }
    if app.screen == Screen::Alerts || app.workbench_state.layout == AlertLayout::Classic {
        return false;
    }
    if app.screen == Screen::Dashboard {
        return dashboard::handle_key(app, key);
    }
    if app.screen == Screen::Settings {
        match key.code {
            PageUp => app.preview.scroll = app.preview.scroll.saturating_sub(5),
            PageDown => app.preview.scroll = app.preview.scroll.saturating_add(5),
            _ => {
                app.preview.scroll = 0;
                return false;
            }
        }
        return true;
    }
    // Never forward a shortcut meant for a vanished preview to its replacement.
    if app.preview.mode == PreviewMode::Unavailable {
        match key.code {
            Esc | Tab | BackTab => app.preview = Preview::default(),
            Char('0'..='9' | 'q' | '?') | F(1) => return false,
            _ => {}
        }
        return true;
    }
    if app.screen == Screen::Articles && app.articles_reader {
        return matches!(key.code, Char('/') | Tab | BackTab);
    }
    if matches!(key.code, Tab | BackTab) || (key.code == Enter && app.screen == Screen::Feeds) {
        if lists::position(app).1 > 0 {
            app.preview.mode = if app.preview.is_expanded() {
                PreviewMode::List
            } else {
                PreviewMode::Expanded
            };
            app.preview.scroll = 0;
        }
        return true;
    }
    if app.preview.is_expanded() {
        match key.code {
            Esc => app.preview = Preview::default(),
            Down | Char('j') => app.preview.scroll = app.preview.scroll.saturating_add(1),
            Up | Char('k') => app.preview.scroll = app.preview.scroll.saturating_sub(1),
            PageDown => app.preview.scroll = app.preview.scroll.saturating_add(8),
            PageUp => app.preview.scroll = app.preview.scroll.saturating_sub(8),
            _ => {
                app.preview = Preview::default();
                return false;
            }
        }
        return true;
    }
    key.code == Esc && app.clear_saved_filter()
}

struct Entry {
    title: String,
    label: String,
    color: Color,
    meta: String,
    extra: String,
}

impl Entry {
    fn new(title: impl ToString, label: impl ToString, color: Color, meta: impl ToString) -> Self {
        Self {
            title: clean(&title.to_string()),
            label: clean(&label.to_string()),
            color,
            meta: clean(&meta.to_string()),
            extra: String::new(),
        }
    }

    fn with_extra(mut self, value: impl ToString) -> Self {
        self.extra = clean(&value.to_string());
        self
    }
}

fn heading(text: impl Into<String>, color: Color) -> Line<'static> {
    Line::raw(text.into()).fg(color).bold()
}

fn field(label: &str, value: impl ToString, app: &App) -> Line<'static> {
    Line::from(vec![
        format!("{label:<16}").fg(accent(app)),
        clean(&value.to_string()).into(),
    ])
}

fn panel(f: &mut Frame, area: Rect, app: &App, lines: Vec<Line<'static>>, scroll: u16) -> u16 {
    f.render_widget(Block::new().bg(app.theme.surface), area);
    let mut inner = area.inner(Margin::new(2, 1));
    if area.height < 10 {
        inner.y -= 1;
        inner.height += 1;
    }
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: true });
    let max = paragraph
        .line_count(inner.width)
        .saturating_sub(inner.height as usize);
    let offset = usize::from(scroll).min(max) as u16;
    f.render_widget(paragraph.scroll((offset, 0)), inner);
    if max > 0 {
        let hint = if app.screen == Screen::Settings {
            "PgUp/PgDn"
        } else if app.preview.is_expanded()
            || (app.screen == Screen::Articles && app.articles_reader)
        {
            "j/k Scroll"
        } else {
            "Tab Expand"
        };
        let status = format!("{hint}  {} / {}  ", usize::from(offset) + 1, max + 1);
        f.render_widget(
            Line::raw(status).right_aligned().fg(accent(app)),
            Rect::new(area.x, area.bottom() - 1, area.width, 1),
        );
    }
    offset
}

pub(super) fn list_split(area: Rect) -> [Rect; 2] {
    if area.width >= 104 {
        Layout::horizontal([Percentage(54), Min(1)]).areas(area)
    } else {
        Layout::vertical([Percentage(60), Min(7)]).areas(area)
    }
}

fn split(area: Rect) -> [Rect; 2] {
    if area.width >= 104 {
        Layout::horizontal([Percentage(43), Min(1)]).areas(area)
    } else {
        Layout::vertical([Percentage(50), Min(1)]).areas(area)
    }
}

pub fn draw_help(f: &mut Frame, app: &App) {
    let area = f.area();
    let popup = area.inner(Margin::new(
        area.width.saturating_sub(74) / 2,
        area.height.saturating_sub(20) / 2,
    ));
    let mut lines = vec![
        heading("ThreatDeck     /     Workbench", accent(app)),
        Line::default(),
    ];
    for (i, row) in TABS.chunks(2).enumerate() {
        lines.push(Line::raw(format!(
            "{}  {:<26} {}  {}",
            i * 2 + 1,
            row[0].1,
            (i * 2 + 2) % 10,
            row[1].1
        )));
    }
    lines.extend([
        Line::default(),
        Line::raw("j/k or ↑/↓    Move selection or scroll expanded details"),
        Line::raw("Tab           Expand details, change focus or switch Settings tab"),
        Line::raw("/             Filter list     : or Ctrl+P   Commands"),
        Line::raw("v             Switch Workbench / Classic for this session"),
        Line::raw("0 → General   L selects the startup layout, s saves settings"),
        Line::raw("Esc           Back            q   Quit"),
        Line::default(),
        heading("? or Esc to close", accent(app)),
    ]);
    f.render_widget(ratatui::widgets::Clear, popup);
    panel(f, popup, app, lines, 0);
}

pub(super) fn selection(app: &App, on: bool) -> Style {
    if !on {
        return Style::default();
    }
    let t = app.theme;
    let mut style = Style::new().bold();
    if let (Color::Rgb(r, g, b), Color::Rgb(x, y, z)) = (t.bg, accent(app)) {
        let blend = |a: u8, b: u8| ((a as u16 * 5 + b as u16) / 6) as u8;
        style = style.bg(Color::Rgb(blend(r, x), blend(g, y), blend(b, z)));
    } else {
        style = style.reversed();
    }
    style
}
