use crate::config::AlertLayout;
use crate::db::AlertFilter;
use crate::types::AlertListItem;

/// Which pane of the alert workbench is focused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AlertPane {
    #[default]
    List,
    Details,
    Context,
}

/// Which context tab is active in the bottom-right pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AlertContextTab {
    #[default]
    Iocs,
    Metadata,
    TriageHistory,
}

/// Sort mode for the alert list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AlertSortMode {
    #[default]
    NewestFirst,
    OldestFirst,
    SeverityDesc,
    SeverityAsc,
}

/// Interaction state for the split-pane alert workbench.
///
/// Tracks pane focus, selection index, context tab, filters, sort mode, and
/// scroll offsets. Does NOT hold the loaded AlertWorkbenchBundle — that is
/// managed by the App layer and loaded on selection change.
#[derive(Debug, Clone)]
pub struct AlertWorkbenchState {
    pub layout: AlertLayout,
    return_layout: AlertLayout,
    /// After eviction the cursor is a fallback position, never an action target.
    selection_lost: bool,
    pub compact: bool,
    pub alerts: Vec<AlertListItem>,
    pub focused_pane: AlertPane,
    pub active_context_tab: AlertContextTab,
    pub selected_alert_index: usize,
    pub selected_ioc_index: usize,
    filter: AlertFilter,
    pub sort_mode: AlertSortMode,
    pub list_scroll: u16,
    pub detail_scroll: u16,
    pub context_scroll: u16,
}

impl AlertWorkbenchState {
    /// Create a new state with empty alert list and default values.
    pub fn new() -> Self {
        Self {
            layout: AlertLayout::default(),
            return_layout: AlertLayout::Workbench,
            selection_lost: false,
            compact: false,
            alerts: Vec::new(),
            focused_pane: AlertPane::default(),
            active_context_tab: AlertContextTab::default(),
            selected_alert_index: 0,
            selected_ioc_index: 0,
            filter: AlertFilter::default(),
            sort_mode: AlertSortMode::default(),
            list_scroll: 0,
            detail_scroll: 0,
            context_scroll: 0,
        }
    }

    pub fn set_layout(&mut self, layout: AlertLayout) {
        if matches!(self.layout, AlertLayout::Workbench | AlertLayout::Table) {
            self.return_layout = self.layout;
        }
        self.layout = layout;
        self.focused_pane = AlertPane::List;
        self.detail_scroll = 0;
    }

    pub fn toggle_reader(&mut self) {
        if self.layout == AlertLayout::Reader {
            self.set_layout(self.return_layout);
        } else if self.selected_alert_id().is_some() {
            self.set_layout(AlertLayout::Reader);
        }
    }

    /// When the list takes the full width, show the focused pane in Reader.
    /// Preserve focus and scroll position if this was triggered by a resize.
    pub fn reveal_context(&mut self) {
        if self.layout == AlertLayout::Table
            || (self.layout == AlertLayout::Workbench && self.compact)
        {
            self.return_layout = self.layout;
            self.layout = AlertLayout::Reader;
        }
    }

    /// Empty lists keep their normal search controls. If rows reappear later,
    /// the lost selection still needs to be acknowledged.
    pub fn selection_unavailable(&self) -> bool {
        self.selection_lost && (self.layout == AlertLayout::Reader || !self.alerts.is_empty())
    }

    pub fn select_alert_at(&mut self, index: usize) {
        self.selection_lost = false;
        self.selected_alert_index = index;
        self.reset_scroll();
        self.reset_ioc_selection();
    }

    pub fn return_to_list(&mut self) {
        if self.layout == AlertLayout::Reader {
            self.toggle_reader();
        }
        self.focused_pane = AlertPane::List;
        self.select_alert_at(self.selected_alert_index);
    }

    /// Preserve the alert identity even when newer records move it down the queue.
    pub fn set_alerts(&mut self, alerts: Vec<AlertListItem>, filter: AlertFilter) {
        let previous = self.selected_alert_id();
        let removed = crate::ui::list::replace_rows(
            !self.selection_lost,
            &mut self.alerts,
            &mut self.selected_alert_index,
            alerts,
            |row| row.id,
        );
        // Filtering the list deliberately selects from a new result set. A refresh
        // of the same queue, or a focused detail pane, must never change targets.
        let inspecting = self.layout == AlertLayout::Reader || self.focused_pane != AlertPane::List;
        if self.filter != filter && !inspecting {
            self.selection_lost = false;
        } else if removed {
            self.selection_lost = true;
            self.focused_pane = AlertPane::List;
        }
        self.filter = filter;
        if self.selected_alert_id() != previous {
            self.reset_scroll();
            self.reset_ioc_selection();
        }
    }

    pub fn selected_alert(&self) -> Option<&AlertListItem> {
        if self.selection_lost {
            return None;
        }
        self.alerts.get(self.selected_alert_index)
    }

    pub fn selected_alert_id(&self) -> Option<i64> {
        self.selected_alert().map(|a| a.id)
    }

    /// Move selection up by one. Clamps at 0. Resets detail/context scroll on change.
    pub fn move_selection_up(&mut self) {
        if self.selected_alert_index > 0 {
            self.selected_alert_index -= 1;
            self.detail_scroll = 0;
            self.context_scroll = 0;
        }
    }

    /// Move selection down by one. Clamps at last index. Resets detail/context scroll on change.
    pub fn move_selection_down(&mut self) {
        if self.selected_alert_index + 1 < self.alerts.len() {
            self.selected_alert_index += 1;
            self.detail_scroll = 0;
            self.context_scroll = 0;
        }
    }

    /// Cycle focus to the next pane (List -> Details -> Context -> List).
    pub fn focus_next_pane(&mut self) {
        self.focused_pane = match self.focused_pane {
            AlertPane::List => AlertPane::Details,
            AlertPane::Details => AlertPane::Context,
            AlertPane::Context => AlertPane::List,
        };
    }

    /// Cycle focus to the previous pane (List -> Context -> Details -> List).
    pub fn focus_prev_pane(&mut self) {
        self.focused_pane = match self.focused_pane {
            AlertPane::List => AlertPane::Context,
            AlertPane::Details => AlertPane::List,
            AlertPane::Context => AlertPane::Details,
        };
    }

    /// Focus a specific pane.
    pub fn focus_pane(&mut self, pane: AlertPane) {
        self.focused_pane = pane;
    }

    /// Cycle to the next context tab (IOCs -> Metadata -> TriageHistory -> IOCs).
    pub fn cycle_context_tab_next(&mut self) {
        self.active_context_tab = match self.active_context_tab {
            AlertContextTab::Iocs => AlertContextTab::Metadata,
            AlertContextTab::Metadata => AlertContextTab::TriageHistory,
            AlertContextTab::TriageHistory => AlertContextTab::Iocs,
        };
    }

    /// Cycle to the previous context tab (IOCs -> TriageHistory -> Metadata -> IOCs).
    pub fn cycle_context_tab_prev(&mut self) {
        self.active_context_tab = match self.active_context_tab {
            AlertContextTab::Iocs => AlertContextTab::TriageHistory,
            AlertContextTab::Metadata => AlertContextTab::Iocs,
            AlertContextTab::TriageHistory => AlertContextTab::Metadata,
        };
    }

    /// Set a specific context tab.
    pub fn set_context_tab(&mut self, tab: AlertContextTab) {
        self.active_context_tab = tab;
    }

    /// Reset all scroll offsets to zero.
    pub fn reset_scroll(&mut self) {
        self.list_scroll = 0;
        self.detail_scroll = 0;
        self.context_scroll = 0;
    }

    /// Reset only the detail pane scroll. Called on selection change.
    pub fn reset_detail_scroll(&mut self) {
        self.detail_scroll = 0;
    }

    /// Reset only the context pane scroll. Called on selection change.
    pub fn reset_context_scroll(&mut self) {
        self.context_scroll = 0;
    }

    /// Move IOC selection up by one. Clamps at 0.
    pub fn move_ioc_selection_up(&mut self) {
        if self.selected_ioc_index > 0 {
            self.selected_ioc_index -= 1;
        }
    }

    /// Move IOC selection down by one. Clamps at `max - 1`.
    pub fn move_ioc_selection_down(&mut self, max: usize) {
        if max > 0 && self.selected_ioc_index + 1 < max {
            self.selected_ioc_index += 1;
        }
    }

    /// Reset IOC selection to the first indicator.
    pub fn reset_ioc_selection(&mut self) {
        self.selected_ioc_index = 0;
    }

    /// Clamp IOC selection to valid bounds for the given IOC count.
    pub fn clamp_ioc_selection(&mut self, len: usize) {
        if len == 0 {
            self.selected_ioc_index = 0;
        } else if self.selected_ioc_index >= len {
            self.selected_ioc_index = len - 1;
        }
    }
}

impl Default for AlertWorkbenchState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AlertDisposition, AlertStatus, Criticality};
    use chrono::Utc;

    fn make_item(id: i64) -> AlertListItem {
        AlertListItem {
            id,
            title: format!("Alert {}", id),
            criticality: Criticality::Medium,
            status: AlertStatus::New,
            disposition: AlertDisposition::Unknown,
            read: false,
            detected_at: Utc::now(),
            feed_name: "Feed".into(),
            keyword_pattern: "pattern".into(),
        }
    }

    #[test]
    fn test_default_state() {
        let s = AlertWorkbenchState::new();
        assert_eq!(s.focused_pane, AlertPane::List);
        assert_eq!(s.active_context_tab, AlertContextTab::Iocs);
        assert_eq!(s.selected_alert_index, 0);
        assert!(s.alerts.is_empty());
        assert_eq!(s.list_scroll, 0);
        assert_eq!(s.detail_scroll, 0);
        assert_eq!(s.context_scroll, 0);
    }

    #[test]
    fn test_default_derived_trait() {
        let s = AlertWorkbenchState::default();
        assert_eq!(s.focused_pane, AlertPane::List);
        assert_eq!(s.active_context_tab, AlertContextTab::Iocs);
        assert_eq!(s.selected_alert_index, 0);
        assert!(s.alerts.is_empty());
        assert_eq!(s.list_scroll, 0);
        assert_eq!(s.detail_scroll, 0);
        assert_eq!(s.context_scroll, 0);
    }

    #[test]
    fn test_selection_clamps_at_top() {
        let mut s = AlertWorkbenchState::new();
        s.set_alerts(
            vec![make_item(1), make_item(2), make_item(3)],
            AlertFilter::default(),
        );
        assert_eq!(s.selected_alert_index, 0);
        s.move_selection_up();
        assert_eq!(s.selected_alert_index, 0);
    }

    #[test]
    fn test_selection_clamps_at_bottom() {
        let mut s = AlertWorkbenchState::new();
        s.set_alerts(
            vec![make_item(1), make_item(2), make_item(3)],
            AlertFilter::default(),
        );
        s.move_selection_down();
        s.move_selection_down();
        assert_eq!(s.selected_alert_index, 2);
        s.move_selection_down();
        assert_eq!(s.selected_alert_index, 2);
    }

    #[test]
    fn test_selection_move_resets_scroll() {
        let mut s = AlertWorkbenchState::new();
        s.set_alerts(
            vec![make_item(1), make_item(2), make_item(3)],
            AlertFilter::default(),
        );
        s.detail_scroll = 10;
        s.context_scroll = 5;
        s.move_selection_down();
        assert_eq!(s.detail_scroll, 0);
        assert_eq!(s.context_scroll, 0);
        assert_eq!(s.selected_alert_index, 1);
    }

    #[test]
    fn test_selection_no_move_keeps_scroll() {
        let mut s = AlertWorkbenchState::new();
        s.set_alerts(vec![make_item(1)], AlertFilter::default());
        s.detail_scroll = 10;
        s.move_selection_down();
        assert_eq!(s.detail_scroll, 10);
    }

    #[test]
    fn test_set_alerts_clamps_selection() {
        let mut s = AlertWorkbenchState::new();
        s.selected_alert_index = 5;
        s.set_alerts(vec![make_item(1), make_item(2)], AlertFilter::default());
        assert_eq!(s.selected_alert_index, 1);
    }

    #[test]
    fn test_set_alerts_empty_resets_selection() {
        let mut s = AlertWorkbenchState::new();
        s.set_alerts(Vec::new(), AlertFilter::default());
        assert_eq!(s.selected_alert_index, 0);
    }

    #[test]
    fn test_focus_next_cycles() {
        let mut s = AlertWorkbenchState::new();
        assert_eq!(s.focused_pane, AlertPane::List);
        s.focus_next_pane();
        assert_eq!(s.focused_pane, AlertPane::Details);
        s.focus_next_pane();
        assert_eq!(s.focused_pane, AlertPane::Context);
        s.focus_next_pane();
        assert_eq!(s.focused_pane, AlertPane::List);
    }

    #[test]
    fn test_focus_prev_cycles() {
        let mut s = AlertWorkbenchState::new();
        assert_eq!(s.focused_pane, AlertPane::List);
        s.focus_prev_pane();
        assert_eq!(s.focused_pane, AlertPane::Context);
        s.focus_prev_pane();
        assert_eq!(s.focused_pane, AlertPane::Details);
        s.focus_prev_pane();
        assert_eq!(s.focused_pane, AlertPane::List);
    }

    #[test]
    fn test_focus_pane_sets_specific() {
        let mut s = AlertWorkbenchState::new();
        s.focus_pane(AlertPane::Context);
        assert_eq!(s.focused_pane, AlertPane::Context);
    }

    #[test]
    fn test_context_tab_next_cycles() {
        let mut s = AlertWorkbenchState::new();
        assert_eq!(s.active_context_tab, AlertContextTab::Iocs);
        s.cycle_context_tab_next();
        assert_eq!(s.active_context_tab, AlertContextTab::Metadata);
        s.cycle_context_tab_next();
        assert_eq!(s.active_context_tab, AlertContextTab::TriageHistory);
        s.cycle_context_tab_next();
        assert_eq!(s.active_context_tab, AlertContextTab::Iocs);
    }

    #[test]
    fn test_context_tab_prev_cycles() {
        let mut s = AlertWorkbenchState::new();
        assert_eq!(s.active_context_tab, AlertContextTab::Iocs);
        s.cycle_context_tab_prev();
        assert_eq!(s.active_context_tab, AlertContextTab::TriageHistory);
        s.cycle_context_tab_prev();
        assert_eq!(s.active_context_tab, AlertContextTab::Metadata);
        s.cycle_context_tab_prev();
        assert_eq!(s.active_context_tab, AlertContextTab::Iocs);
    }

    #[test]
    fn test_set_context_tab() {
        let mut s = AlertWorkbenchState::new();
        s.set_context_tab(AlertContextTab::TriageHistory);
        assert_eq!(s.active_context_tab, AlertContextTab::TriageHistory);
    }

    #[test]
    fn test_reset_scroll_all() {
        let mut s = AlertWorkbenchState::new();
        s.list_scroll = 3;
        s.detail_scroll = 7;
        s.context_scroll = 9;
        s.reset_scroll();
        assert_eq!(s.list_scroll, 0);
        assert_eq!(s.detail_scroll, 0);
        assert_eq!(s.context_scroll, 0);
    }

    #[test]
    fn a_refresh_through_an_empty_queue_does_not_select_an_unrelated_alert() {
        let mut s = AlertWorkbenchState::new();
        s.set_alerts(vec![make_item(1)], AlertFilter::default());
        s.set_alerts(Vec::new(), AlertFilter::default());
        s.set_alerts(vec![make_item(2)], AlertFilter::default());
        assert_eq!(s.selected_alert_id(), None);
        s.return_to_list();
        assert_eq!(s.selected_alert_id(), Some(2));
    }

    #[test]
    fn test_selected_alert_id() {
        let mut s = AlertWorkbenchState::new();
        s.set_alerts(
            vec![make_item(10), make_item(20), make_item(30)],
            AlertFilter::default(),
        );
        assert_eq!(s.selected_alert_id(), Some(10));
        s.move_selection_down();
        assert_eq!(s.selected_alert_id(), Some(20));
        s.set_alerts(Vec::new(), AlertFilter::default());
        assert_eq!(s.selected_alert_id(), None);
    }
}
