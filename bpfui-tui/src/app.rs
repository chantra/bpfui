#![allow(clippy::struct_field_names)]

//! Application state and rendering for the `bpfui` terminal UI.

use std::{collections::BTreeMap, time::Instant};

use bpfui_core::{
    decode_map_entries, derive_program_metrics, render_btf_c_declarations,
    snapshot_program_runtime_stats, Attachment, Btf, BtfKind, BtfOwnerKind, BtfRenderRoot,
    BtfTypeSummary, Collection, DecodedMapEntries, DecodedMapEntry, DecodedValue, EntityId, Link,
    Map, MapEntries, MapEntry, MapEntryValue, MapId, Program, ProgramId, ProgramMetrics,
    ProgramRuntimeStats, RuntimeStatsGuard, Snapshot,
};
use ratatui::{
    layout::Alignment,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
    Frame,
};

/// Interactive focus areas in the terminal UI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Focus {
    /// Top-level collection chooser.
    Collections,
    /// Entity list for the active collection.
    Items,
    /// Related entities for the selected item.
    Related,
    /// Inline filter editor.
    Filter,
}

/// Application state for the ratatui explorer.
#[derive(Debug)]
pub struct App {
    snapshot: Snapshot,
    current_collection: Collection,
    current_focus: Focus,
    filter: String,
    collection_index: usize,
    item_indices: BTreeMap<Collection, usize>,
    related_index: usize,
    history: Vec<EntityId>,
    error_message: Option<String>,
    help_open: bool,
    map_viewer: Option<MapViewer>,
    btf_viewer: Option<BtfViewer>,
    btf_c_viewer: Option<BtfCViewer>,
    stats_enabled: bool,
    runtime_stats_guard: Option<RuntimeStatsGuard>,
    previous_program_stats: BTreeMap<ProgramId, ProgramRuntimeStats>,
    previous_stats_at: Option<Instant>,
    program_metrics: BTreeMap<ProgramId, ProgramMetrics>,
    map_entries_loader: fn(MapId, usize) -> bpfui_core::Result<MapEntries>,
    runtime_stats_enabler: fn() -> bpfui_core::Result<RuntimeStatsGuard>,
}

#[derive(Clone, Debug)]
struct MapViewer {
    map_id: MapId,
    title: String,
    map_type: String,
    mode: MapViewerMode,
    focus: MapViewerFocus,
    entries: Vec<MapViewerEntry>,
    decoded_status: Option<String>,
    selected: usize,
    detail_scroll: usize,
    truncated: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MapViewerMode {
    Raw,
    Decoded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MapViewerFocus {
    Entries,
    Detail,
}

#[derive(Clone, Debug)]
struct MapViewerEntry {
    raw_label: String,
    raw_lines: Vec<String>,
    decoded_label: Option<String>,
    decoded_lines: Option<Vec<String>>,
}

#[derive(Clone, Debug)]
struct BtfViewer {
    btf_id: bpfui_core::BtfId,
    title: String,
    entries: Vec<String>,
    selected: usize,
}

#[derive(Clone, Debug)]
struct BtfCViewer {
    btf_id: bpfui_core::BtfId,
    title: String,
    lines: Vec<String>,
    scroll: usize,
}

impl App {
    /// Creates a new application state from a snapshot and initial view options.
    pub fn new(
        snapshot: Snapshot,
        current_collection: Collection,
        filter: String,
        error_message: Option<String>,
    ) -> Self {
        Self::with_map_entries_loader(
            snapshot,
            current_collection,
            filter,
            error_message,
            MapEntries::load,
            RuntimeStatsGuard::enable,
        )
    }

    fn with_map_entries_loader(
        snapshot: Snapshot,
        current_collection: Collection,
        filter: String,
        error_message: Option<String>,
        map_entries_loader: fn(MapId, usize) -> bpfui_core::Result<MapEntries>,
        runtime_stats_enabler: fn() -> bpfui_core::Result<RuntimeStatsGuard>,
    ) -> Self {
        let mut app = Self {
            snapshot,
            current_collection,
            current_focus: Focus::Items,
            filter,
            collection_index: collection_to_index(current_collection),
            item_indices: collection_order()
                .into_iter()
                .map(|item| (item, 0))
                .collect(),
            related_index: 0,
            history: Vec::new(),
            error_message,
            help_open: false,
            map_viewer: None,
            btf_viewer: None,
            btf_c_viewer: None,
            stats_enabled: false,
            runtime_stats_guard: None,
            previous_program_stats: BTreeMap::new(),
            previous_stats_at: None,
            program_metrics: BTreeMap::new(),
            map_entries_loader,
            runtime_stats_enabler,
        };
        app.ensure_valid_selection();
        app
    }

    /// Returns the current focus area.
    pub fn focus(&self) -> Focus {
        self.current_focus
    }

    /// Returns the selected entity in the current collection.
    pub fn selected_entity(&self) -> Option<EntityId> {
        let items = self.filtered_items();
        let index = self.selected_item_index();
        items.get(index).copied()
    }

    /// Returns related entities for the currently selected entity.
    pub fn related_entities(&self) -> Vec<EntityId> {
        self.selected_entity()
            .map(|id| self.snapshot.related_entities(id))
            .unwrap_or_default()
    }

    /// Returns the selected related entity.
    pub fn selected_related_entity(&self) -> Option<EntityId> {
        self.related_entities().get(self.related_index).copied()
    }

    /// Returns whether the help overlay is visible.
    pub fn help_open(&self) -> bool {
        self.help_open
    }

    /// Returns whether the map viewer overlay is visible.
    pub fn map_viewer_open(&self) -> bool {
        self.map_viewer.is_some()
    }

    /// Returns whether the BTF viewer overlay is visible.
    pub fn btf_viewer_open(&self) -> bool {
        self.btf_viewer.is_some()
    }

    /// Returns whether the BTF C-view overlay is visible.
    pub fn btf_c_viewer_open(&self) -> bool {
        self.btf_c_viewer.is_some()
    }

    /// Returns whether runtime stats sampling is enabled.
    #[cfg(test)]
    pub fn stats_enabled(&self) -> bool {
        self.stats_enabled
    }

    /// Cycles focus forward through the main panes.
    pub fn cycle_focus(&mut self) {
        self.current_focus = match self.current_focus {
            Focus::Collections => Focus::Items,
            Focus::Items => Focus::Related,
            Focus::Related => Focus::Collections,
            Focus::Filter => Focus::Items,
        };
        self.ensure_valid_selection();
    }

    /// Cycles focus backward through the main panes.
    pub fn cycle_focus_backwards(&mut self) {
        self.current_focus = match self.current_focus {
            Focus::Collections => Focus::Related,
            Focus::Items => Focus::Collections,
            Focus::Related => Focus::Items,
            Focus::Filter => Focus::Related,
        };
        self.ensure_valid_selection();
    }

    /// Starts editing the filter prompt.
    pub fn focus_filter(&mut self) {
        self.current_focus = Focus::Filter;
    }

    /// Leaves filter editing and returns to item navigation.
    pub fn leave_filter(&mut self) {
        self.current_focus = Focus::Items;
        self.ensure_valid_selection();
    }

    /// Appends a character to the active filter.
    pub fn push_filter_char(&mut self, ch: char) {
        self.filter.push(ch);
        self.ensure_valid_selection();
    }

    /// Deletes the last character from the active filter.
    pub fn pop_filter_char(&mut self) {
        self.filter.pop();
        self.ensure_valid_selection();
    }

    /// Moves the current selection down in the focused pane.
    pub fn next(&mut self) {
        match self.current_focus {
            Focus::Collections => {
                self.collection_index = wrap_next(self.collection_index, collection_order().len());
                self.current_collection = collection_order()[self.collection_index];
                self.ensure_valid_selection();
            }
            Focus::Items => {
                let len = self.filtered_items().len();
                if len > 0 {
                    let next = wrap_next(self.selected_item_index(), len);
                    self.item_indices.insert(self.current_collection, next);
                }
            }
            Focus::Related => {
                let len = self.related_entities().len();
                if len > 0 {
                    self.related_index = wrap_next(self.related_index, len);
                }
            }
            Focus::Filter => {}
        }
    }

    /// Moves the current selection up in the focused pane.
    pub fn previous(&mut self) {
        match self.current_focus {
            Focus::Collections => {
                let len = collection_order().len();
                self.collection_index = wrap_previous(self.collection_index, len);
                self.current_collection = collection_order()[self.collection_index];
                self.ensure_valid_selection();
            }
            Focus::Items => {
                let len = self.filtered_items().len();
                if len > 0 {
                    let next = wrap_previous(self.selected_item_index(), len);
                    self.item_indices.insert(self.current_collection, next);
                }
            }
            Focus::Related => {
                let len = self.related_entities().len();
                if len > 0 {
                    self.related_index = wrap_previous(self.related_index, len);
                }
            }
            Focus::Filter => {}
        }
    }

    /// Activates the focused item.
    pub fn activate(&mut self) {
        match self.current_focus {
            Focus::Collections => {
                self.current_focus = Focus::Items;
            }
            Focus::Items => {
                if !self.related_entities().is_empty() {
                    self.current_focus = Focus::Related;
                    self.related_index = 0;
                }
            }
            Focus::Related => {
                if let Some(next) = self.selected_related_entity() {
                    if let Some(current) = self.selected_entity() {
                        self.history.push(current);
                    }
                    self.select_entity(next);
                    self.current_focus = Focus::Items;
                }
            }
            Focus::Filter => self.leave_filter(),
        }
    }

    /// Navigates back to the prior entity if one exists.
    pub fn back(&mut self) {
        if let Some(previous) = self.history.pop() {
            self.select_entity(previous);
            self.current_focus = Focus::Items;
        }
    }

    /// Toggles the help overlay.
    pub fn toggle_help(&mut self) {
        self.help_open = !self.help_open;
    }

    /// Closes the help overlay.
    pub fn close_help(&mut self) {
        self.help_open = false;
    }

    /// Opens a read-only viewer for the selected map if one is selected.
    pub fn open_map_viewer(&mut self) {
        let Some(EntityId::Map(map_id)) = self.selected_entity() else {
            return;
        };
        let Some(map) = self.snapshot.map(map_id) else {
            return;
        };

        match (self.map_entries_loader)(map_id, 128) {
            Ok(entries) => {
                let decoded = self.decode_map_entries_for_viewer(map, entries.clone());
                self.map_viewer = Some(MapViewer {
                    map_id,
                    title: map.name.clone(),
                    map_type: map.kind.0.clone(),
                    mode: MapViewerMode::Raw,
                    focus: MapViewerFocus::Entries,
                    entries: build_map_viewer_entries(&entries, decoded.as_ref().ok()),
                    decoded_status: decoded.err(),
                    selected: 0,
                    detail_scroll: 0,
                    truncated: entries.truncated,
                });
            }
            Err(error) => {
                self.error_message = Some(error.to_string());
            }
        }
    }

    /// Closes the map viewer overlay.
    pub fn close_map_viewer(&mut self) {
        self.map_viewer = None;
    }

    /// Toggles the map viewer between raw and decoded views.
    pub fn toggle_map_viewer_mode(&mut self) {
        let Some(viewer) = &mut self.map_viewer else {
            return;
        };

        viewer.mode = match viewer.mode {
            MapViewerMode::Raw
                if viewer
                    .entries
                    .iter()
                    .any(|entry| entry.decoded_lines.is_some()) =>
            {
                MapViewerMode::Decoded
            }
            MapViewerMode::Decoded => MapViewerMode::Raw,
            MapViewerMode::Raw => MapViewerMode::Raw,
        };
        viewer.detail_scroll = 0;
    }

    /// Cycles focus between the map viewer entry list and detail pane.
    pub fn cycle_map_viewer_focus(&mut self) {
        let Some(viewer) = &mut self.map_viewer else {
            return;
        };
        viewer.focus = match viewer.focus {
            MapViewerFocus::Entries => MapViewerFocus::Detail,
            MapViewerFocus::Detail => MapViewerFocus::Entries,
        };
    }

    /// Opens a read-only viewer for the selected BTF object if one is selected.
    pub fn open_btf_viewer(&mut self) {
        let Some(EntityId::Btf(btf_id)) = self.selected_entity() else {
            return;
        };
        let Some(btf) = self.snapshot.btf_object(btf_id) else {
            return;
        };
        let Some(summary) = &btf.summary else {
            self.error_message = Some("BTF type details are unavailable for this object".into());
            return;
        };

        self.btf_viewer = Some(BtfViewer {
            btf_id,
            title: btf_display_name(btf),
            entries: summary
                .top_level_items
                .iter()
                .map(|item| item.display.clone())
                .collect(),
            selected: 0,
        });
        self.btf_c_viewer = None;
    }

    /// Closes the BTF viewer overlay.
    pub fn close_btf_viewer(&mut self) {
        self.btf_viewer = None;
    }

    /// Opens a C-like declaration viewer for the selected BTF object if one is selected.
    pub fn open_btf_c_viewer(&mut self) {
        let Some(EntityId::Btf(btf_id)) = self.selected_entity() else {
            return;
        };
        let Some(btf) = self.snapshot.btf_object(btf_id) else {
            return;
        };

        match render_btf_c_declarations(btf, BtfRenderRoot::AutoPrimary) {
            Ok(lines) => {
                self.btf_c_viewer = Some(BtfCViewer {
                    btf_id,
                    title: btf_display_name(btf),
                    lines,
                    scroll: 0,
                });
                self.btf_viewer = None;
            }
            Err(error) => {
                self.error_message = Some(error.to_string());
            }
        }
    }

    /// Closes the BTF C-view overlay.
    pub fn close_btf_c_viewer(&mut self) {
        self.btf_c_viewer = None;
    }

    /// Re-renders the open BTF C-view for the current selection.
    pub fn refresh_btf_c_viewer(&mut self) {
        if self.btf_c_viewer.is_some() {
            let scroll = self
                .btf_c_viewer
                .as_ref()
                .map(|viewer| viewer.scroll)
                .unwrap_or(0);
            self.open_btf_c_viewer();
            if let Some(viewer) = &mut self.btf_c_viewer {
                viewer.scroll = scroll.min(viewer.lines.len().saturating_sub(1));
            }
        }
    }

    /// Moves the map viewer selection down.
    pub fn next_map_entry(&mut self) {
        if let Some(viewer) = &mut self.map_viewer {
            match viewer.focus {
                MapViewerFocus::Entries => {
                    viewer.selected = wrap_next(viewer.selected, viewer.entries.len());
                    viewer.detail_scroll = 0;
                }
                MapViewerFocus::Detail => {
                    let detail_len = current_map_detail_len(viewer);
                    viewer.detail_scroll = viewer
                        .detail_scroll
                        .saturating_add(1)
                        .min(detail_len.saturating_sub(1));
                }
            }
        }
    }

    /// Moves the map viewer selection up.
    pub fn previous_map_entry(&mut self) {
        if let Some(viewer) = &mut self.map_viewer {
            match viewer.focus {
                MapViewerFocus::Entries => {
                    viewer.selected = wrap_previous(viewer.selected, viewer.entries.len());
                    viewer.detail_scroll = 0;
                }
                MapViewerFocus::Detail => {
                    viewer.detail_scroll = viewer.detail_scroll.saturating_sub(1);
                }
            }
        }
    }

    /// Moves the BTF viewer selection down.
    pub fn next_btf_entry(&mut self) {
        if let Some(viewer) = &mut self.btf_viewer {
            viewer.selected = wrap_next(viewer.selected, viewer.entries.len());
        }
    }

    /// Moves the BTF viewer selection up.
    pub fn previous_btf_entry(&mut self) {
        if let Some(viewer) = &mut self.btf_viewer {
            viewer.selected = wrap_previous(viewer.selected, viewer.entries.len());
        }
    }

    /// Scrolls the BTF C-view down by one line.
    pub fn next_btf_c_line(&mut self) {
        if let Some(viewer) = &mut self.btf_c_viewer {
            viewer.scroll = viewer
                .scroll
                .saturating_add(1)
                .min(viewer.lines.len().saturating_sub(1));
        }
    }

    /// Scrolls the BTF C-view up by one line.
    pub fn previous_btf_c_line(&mut self) {
        if let Some(viewer) = &mut self.btf_c_viewer {
            viewer.scroll = viewer.scroll.saturating_sub(1);
        }
    }

    /// Replaces the current snapshot while attempting to preserve selection.
    pub fn refresh(&mut self, snapshot: Snapshot, error_message: Option<String>) {
        self.refresh_at(snapshot, error_message, Instant::now());
    }

    /// Toggles runtime stats collection for the session.
    pub fn toggle_runtime_stats(&mut self) {
        if self.stats_enabled {
            self.disable_runtime_stats();
            return;
        }

        match (self.runtime_stats_enabler)() {
            Ok(guard) => self.enable_runtime_stats_at(guard, Instant::now()),
            Err(error) => {
                self.error_message = Some(error.to_string());
            }
        }
    }

    fn refresh_at(&mut self, snapshot: Snapshot, error_message: Option<String>, now: Instant) {
        if self.stats_enabled {
            let current_program_stats = snapshot_program_runtime_stats(&snapshot);
            if let Some(previous_stats_at) = self.previous_stats_at {
                self.program_metrics = derive_program_metrics(
                    &self.previous_program_stats,
                    &current_program_stats,
                    now.saturating_duration_since(previous_stats_at),
                );
            }
            self.previous_program_stats = current_program_stats;
            self.previous_stats_at = Some(now);
        }

        let selected = self.selected_entity();
        self.snapshot = snapshot;
        self.error_message = error_message;
        self.ensure_valid_selection();
        if let Some(selected) = selected {
            if self.entity_exists(selected) {
                self.select_entity(selected);
            }
        }
    }

    fn enable_runtime_stats_at(&mut self, guard: RuntimeStatsGuard, now: Instant) {
        self.stats_enabled = true;
        self.runtime_stats_guard = Some(guard);
        self.previous_program_stats = snapshot_program_runtime_stats(&self.snapshot);
        self.previous_stats_at = Some(now);
        self.program_metrics.clear();
        self.error_message = None;
    }

    fn disable_runtime_stats(&mut self) {
        self.stats_enabled = false;
        self.runtime_stats_guard = None;
        self.previous_program_stats.clear();
        self.previous_stats_at = None;
        self.program_metrics.clear();
    }

    fn decode_map_entries_for_viewer(
        &self,
        map: &Map,
        entries: MapEntries,
    ) -> std::result::Result<DecodedMapEntries, String> {
        let Some(btf_id) = map.btf_id else {
            return Err("BTF decoding unavailable for this map: no BTF object is attached".into());
        };
        let Some(btf) = self.snapshot.btf_object(btf_id) else {
            return Err(format!(
                "BTF decoding unavailable for this map: BTF #{} is not in the snapshot",
                btf_id.0
            ));
        };

        decode_map_entries(map, btf, entries).map_err(|error| error.to_string())
    }

    /// Renders the full terminal UI for the current frame.
    pub fn render(&self, frame: &mut Frame<'_>) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(10),
                Constraint::Length(3),
            ])
            .split(frame.area());

        self.render_header(frame, chunks[0]);
        self.render_body(frame, chunks[1]);
        self.render_footer(frame, chunks[2]);
        if self.map_viewer.is_some() {
            self.render_map_viewer(frame);
        }
        if self.btf_viewer.is_some() {
            self.render_btf_viewer(frame);
        }
        if self.btf_c_viewer.is_some() {
            self.render_btf_c_viewer(frame);
        }
        if self.help_open {
            self.render_help(frame);
        }
    }

    fn render_header(&self, frame: &mut Frame<'_>, area: Rect) {
        let title = if let Some(selected) = self.selected_entity() {
            format!(
                "bpfui | {} | {}",
                collection_title(self.current_collection),
                self.describe_entity(selected)
            )
        } else {
            format!("bpfui | {}", collection_title(self.current_collection))
        };

        frame.render_widget(
            Paragraph::new(title).block(Block::default().borders(Borders::ALL).title("Header")),
            area,
        );
    }

    fn render_body(&self, frame: &mut Frame<'_>, area: Rect) {
        let panes = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(34), Constraint::Percentage(66)])
            .split(area);
        let left = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(8), Constraint::Min(8)])
            .split(panes[0]);
        let right = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(8), Constraint::Length(10)])
            .split(panes[1]);

        self.render_collections(frame, left[0]);
        self.render_items(frame, left[1]);
        self.render_detail(frame, right[0]);
        self.render_related(frame, right[1]);
    }

    fn render_collections(&self, frame: &mut Frame<'_>, area: Rect) {
        let items: Vec<_> = collection_order()
            .into_iter()
            .map(|collection| ListItem::new(collection_title(collection)))
            .collect();
        let mut state = ListState::default().with_selected(Some(self.collection_index));
        frame.render_stateful_widget(
            List::new(items)
                .block(focus_block(
                    "Collections",
                    self.current_focus == Focus::Collections,
                ))
                .highlight_style(selected_style(self.current_focus == Focus::Collections)),
            area,
            &mut state,
        );
    }

    fn render_items(&self, frame: &mut Frame<'_>, area: Rect) {
        let items: Vec<_> = self
            .filtered_items()
            .into_iter()
            .map(|item| ListItem::new(self.describe_entity(item)))
            .collect();
        let mut state = ListState::default().with_selected(Some(self.selected_item_index()));
        frame.render_stateful_widget(
            List::new(items)
                .block(focus_block("Items", self.current_focus == Focus::Items))
                .highlight_style(selected_style(self.current_focus == Focus::Items)),
            area,
            &mut state,
        );
    }

    fn render_detail(&self, frame: &mut Frame<'_>, area: Rect) {
        let text = self
            .selected_entity()
            .map(|id| self.entity_detail(id))
            .unwrap_or_else(|| Text::from("No items match the current filter."));
        frame.render_widget(
            Paragraph::new(text)
                .block(Block::default().borders(Borders::ALL).title("Detail"))
                .wrap(Wrap { trim: false }),
            area,
        );
    }

    fn render_related(&self, frame: &mut Frame<'_>, area: Rect) {
        let items: Vec<_> = self
            .related_entities()
            .into_iter()
            .map(|item| {
                let (badge, badge_style) = entity_badge(item);
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{badge:>6}"), badge_style),
                    Span::raw(" "),
                    Span::raw(self.describe_entity(item)),
                ]))
            })
            .collect();
        let mut state = ListState::default().with_selected(Some(self.related_index));
        frame.render_stateful_widget(
            List::new(items)
                .block(focus_block("Related", self.current_focus == Focus::Related))
                .highlight_style(selected_style(self.current_focus == Focus::Related)),
            area,
            &mut state,
        );
    }

    fn render_footer(&self, frame: &mut Frame<'_>, area: Rect) {
        let mut lines = vec![Line::from(format!(
            "Focus: {:?} | Filter: {} | Stats: {}",
            self.current_focus,
            self.filter,
            if self.stats_enabled { "on" } else { "off" }
        ))];
        if let Some(message) = &self.error_message {
            lines.push(Line::from(format!("Status: {message}")));
        } else {
            lines.push(Line::from(
                "Keys: ? help | Tab/Shift-Tab focus | Enter open | v map viewer | d toggle decoded map view | t BTF viewer | c BTF C view | s stats | b back | / filter | r refresh | q quit",
            ));
        }
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .block(Block::default().borders(Borders::ALL).title("Controls")),
            area,
        );
    }

    fn render_help(&self, frame: &mut Frame<'_>) {
        let area = centered_rect(70, 70, frame.area());
        let lines = help_lines();

        frame.render_widget(Clear, area);
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .block(Block::default().borders(Borders::ALL).title("Help"))
                .alignment(Alignment::Left)
                .wrap(Wrap { trim: false }),
            area,
        );
    }

    fn render_map_viewer(&self, frame: &mut Frame<'_>) {
        let Some(viewer) = &self.map_viewer else {
            return;
        };

        let area = centered_rect(85, 70, frame.area());
        let panes = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(35), Constraint::Percentage(65)])
            .split(area);
        let items: Vec<_> = viewer
            .entries
            .iter()
            .map(|entry| ListItem::new(current_map_entry_label(entry, viewer.mode)))
            .collect();
        let detail_lines = viewer
            .entries
            .get(viewer.selected)
            .map(|entry| current_map_entry_lines(entry, viewer.mode))
            .or_else(|| viewer.decoded_status.clone().map(|status| vec![status]))
            .unwrap_or_else(|| vec!["No map entries loaded.".into()]);
        let title = if viewer.truncated {
            format!(
                "Map Entries | {} [{}] #{} | {} | showing first {}",
                viewer.title,
                viewer.map_type,
                viewer.map_id.0,
                map_viewer_mode_label(viewer.mode),
                viewer.entries.len()
            )
        } else {
            format!(
                "Map Entries | {} [{}] #{} | {} | {} entries",
                viewer.title,
                viewer.map_type,
                viewer.map_id.0,
                map_viewer_mode_label(viewer.mode),
                viewer.entries.len()
            )
        };
        let mut state = ListState::default().with_selected(Some(viewer.selected));

        frame.render_widget(Clear, area);
        frame.render_stateful_widget(
            List::new(items)
                .block(focus_block(&title, viewer.focus == MapViewerFocus::Entries))
                .highlight_style(
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
            panes[0],
            &mut state,
        );
        frame.render_widget(
            Paragraph::new(Text::from(
                detail_lines.into_iter().map(Line::from).collect::<Vec<_>>(),
            ))
            .block(focus_block(
                "Entry Detail",
                viewer.focus == MapViewerFocus::Detail,
            ))
            .scroll((viewer.detail_scroll as u16, 0))
            .wrap(Wrap { trim: false }),
            panes[1],
        );
    }

    fn render_btf_viewer(&self, frame: &mut Frame<'_>) {
        let Some(viewer) = &self.btf_viewer else {
            return;
        };

        let area = centered_rect(85, 70, frame.area());
        let items: Vec<_> = viewer
            .entries
            .iter()
            .map(|entry| ListItem::new(entry.clone()))
            .collect();
        let title = format!("BTF Types | {} #{}", viewer.title, viewer.btf_id.0);
        let mut state = ListState::default().with_selected(Some(viewer.selected));

        frame.render_widget(Clear, area);
        frame.render_stateful_widget(
            List::new(items)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(title)
                        .title_style(
                            Style::default()
                                .fg(Color::Magenta)
                                .add_modifier(Modifier::BOLD),
                        ),
                )
                .highlight_style(
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Magenta)
                        .add_modifier(Modifier::BOLD),
                ),
            area,
            &mut state,
        );
    }

    fn render_btf_c_viewer(&self, frame: &mut Frame<'_>) {
        let Some(viewer) = &self.btf_c_viewer else {
            return;
        };

        let area = centered_rect(85, 70, frame.area());
        let title = format!("BTF C View | {} #{}", viewer.title, viewer.btf_id.0);

        frame.render_widget(Clear, area);
        frame.render_widget(
            Paragraph::new(Text::from(
                viewer
                    .lines
                    .iter()
                    .cloned()
                    .map(Line::from)
                    .collect::<Vec<_>>(),
            ))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(title)
                    .title_style(
                        Style::default()
                            .fg(Color::Green)
                            .add_modifier(Modifier::BOLD),
                    ),
            )
            .scroll((viewer.scroll as u16, 0)),
            area,
        );
    }

    fn filtered_items(&self) -> Vec<EntityId> {
        let items = self.snapshot.collection(self.current_collection);
        if self.filter.is_empty() {
            return items;
        }

        let filter = self.filter.to_ascii_lowercase();
        items
            .into_iter()
            .filter(|item| {
                self.describe_entity(*item)
                    .to_ascii_lowercase()
                    .contains(&filter)
            })
            .collect()
    }

    fn selected_item_index(&self) -> usize {
        *self
            .item_indices
            .get(&self.current_collection)
            .unwrap_or(&0)
    }

    fn ensure_valid_selection(&mut self) {
        let item_len = self.filtered_items().len();
        let selected = self.selected_item_index();
        if item_len == 0 {
            self.item_indices.insert(self.current_collection, 0);
        } else if selected >= item_len {
            self.item_indices
                .insert(self.current_collection, item_len - 1);
        }

        let related_len = self.related_entities().len();
        if related_len == 0 {
            self.related_index = 0;
        } else if self.related_index >= related_len {
            self.related_index = related_len - 1;
        }
    }

    fn entity_exists(&self, entity: EntityId) -> bool {
        match entity {
            EntityId::Program(id) => self.snapshot.program(id).is_some(),
            EntityId::Map(id) => self.snapshot.map(id).is_some(),
            EntityId::Link(id) => self.snapshot.link(id).is_some(),
            EntityId::Btf(id) => self.snapshot.btf_object(id).is_some(),
            EntityId::Attachment(id) => self.snapshot.attachment(id).is_some(),
        }
    }

    fn select_entity(&mut self, entity: EntityId) {
        self.current_collection = match entity {
            EntityId::Program(_) => Collection::Programs,
            EntityId::Map(_) => Collection::Maps,
            EntityId::Link(_) => Collection::Links,
            EntityId::Btf(_) => Collection::Btf,
            EntityId::Attachment(_) => Collection::Attachments,
        };
        self.collection_index = collection_to_index(self.current_collection);
        let items = self.filtered_items();
        if let Some(index) = items.iter().position(|item| *item == entity) {
            self.item_indices.insert(self.current_collection, index);
        }
        self.related_index = 0;
        self.ensure_valid_selection();
    }

    fn describe_entity(&self, entity: EntityId) -> String {
        match entity {
            EntityId::Program(id) => self
                .snapshot
                .program(id)
                .map(program_label)
                .unwrap_or_else(|| format!("Program #{}", id.0)),
            EntityId::Map(id) => self
                .snapshot
                .map(id)
                .map(map_label)
                .unwrap_or_else(|| format!("Map #{}", id.0)),
            EntityId::Link(id) => self
                .snapshot
                .link(id)
                .map(link_label)
                .unwrap_or_else(|| format!("Link #{}", id.0)),
            EntityId::Btf(id) => self
                .snapshot
                .btf_object(id)
                .map(btf_label)
                .unwrap_or_else(|| format!("BTF #{}", id.0)),
            EntityId::Attachment(id) => self
                .snapshot
                .attachment(id)
                .map(attachment_label)
                .unwrap_or_else(|| format!("Attachment #{}", id.0)),
        }
    }

    fn entity_detail(&self, entity: EntityId) -> Text<'static> {
        let lines = match entity {
            EntityId::Program(id) => self
                .snapshot
                .program(id)
                .map(|program| {
                    program_detail_lines(program, self.program_metrics.get(&id), self.stats_enabled)
                })
                .unwrap_or_else(|| vec![Line::from("Program not found")]),
            EntityId::Map(id) => self
                .snapshot
                .map(id)
                .map(map_detail_lines)
                .unwrap_or_else(|| vec![Line::from("Map not found")]),
            EntityId::Link(id) => self
                .snapshot
                .link(id)
                .map(link_detail_lines)
                .unwrap_or_else(|| vec![Line::from("Link not found")]),
            EntityId::Btf(id) => self
                .snapshot
                .btf_object(id)
                .map(btf_detail_lines)
                .unwrap_or_else(|| vec![Line::from("BTF object not found")]),
            EntityId::Attachment(id) => self
                .snapshot
                .attachment(id)
                .map(attachment_detail_lines)
                .unwrap_or_else(|| vec![Line::from("Attachment not found")]),
        };
        Text::from(lines)
    }
}

fn collection_order() -> [Collection; 5] {
    [
        Collection::Programs,
        Collection::Maps,
        Collection::Links,
        Collection::Btf,
        Collection::Attachments,
    ]
}

fn collection_to_index(collection: Collection) -> usize {
    collection_order()
        .into_iter()
        .position(|item| item == collection)
        .unwrap_or(0)
}

fn collection_title(collection: Collection) -> &'static str {
    match collection {
        Collection::Programs => "Programs",
        Collection::Maps => "Maps",
        Collection::Links => "Links",
        Collection::Btf => "BTF",
        Collection::Attachments => "Attachments",
    }
}

fn selected_style(focused: bool) -> Style {
    if focused {
        Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default()
            .fg(Color::White)
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD)
    }
}

fn focus_block(title: &str, focused: bool) -> Block<'static> {
    let (title, border_style, title_style) = if focused {
        (
            focus_title(title, focused),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        (
            focus_title(title, focused),
            Style::default().fg(Color::DarkGray),
            Style::default().fg(Color::Gray),
        )
    };
    Block::default()
        .borders(Borders::ALL)
        .title(title)
        .title_style(title_style)
        .border_style(border_style)
}

fn focus_title(title: &str, focused: bool) -> String {
    if focused {
        format!("{title} [active]")
    } else {
        title.to_string()
    }
}

fn entity_badge(entity: EntityId) -> (&'static str, Style) {
    match entity {
        EntityId::Program(_) => ("PROG", badge_style(Color::Green)),
        EntityId::Map(_) => ("MAP", badge_style(Color::Yellow)),
        EntityId::Link(_) => ("LINK", badge_style(Color::Blue)),
        EntityId::Btf(_) => ("BTF", badge_style(Color::Magenta)),
        EntityId::Attachment(_) => ("ATTACH", badge_style(Color::Cyan)),
    }
}

fn badge_style(color: Color) -> Style {
    Style::default().fg(color).add_modifier(Modifier::BOLD)
}

fn format_map_entry(entry: &MapEntry) -> String {
    format!(
        "{} => {}",
        format_bytes(&entry.key),
        format_map_value(&entry.value)
    )
}

fn build_map_viewer_entries(
    raw_entries: &MapEntries,
    decoded_entries: Option<&DecodedMapEntries>,
) -> Vec<MapViewerEntry> {
    raw_entries
        .entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let decoded = decoded_entries.and_then(|entries| entries.entries.get(index));
            MapViewerEntry {
                raw_label: format_map_entry(entry),
                raw_lines: format_raw_map_entry(entry),
                decoded_label: decoded.map(decoded_map_entry_label),
                decoded_lines: decoded.map(format_decoded_map_entry),
            }
        })
        .collect()
}

fn map_viewer_mode_label(mode: MapViewerMode) -> &'static str {
    match mode {
        MapViewerMode::Raw => "raw",
        MapViewerMode::Decoded => "decoded",
    }
}

fn current_map_entry_label(entry: &MapViewerEntry, mode: MapViewerMode) -> String {
    match mode {
        MapViewerMode::Raw => entry.raw_label.clone(),
        MapViewerMode::Decoded => entry
            .decoded_label
            .clone()
            .unwrap_or_else(|| entry.raw_label.clone()),
    }
}

fn current_map_entry_lines(entry: &MapViewerEntry, mode: MapViewerMode) -> Vec<String> {
    match mode {
        MapViewerMode::Raw => entry.raw_lines.clone(),
        MapViewerMode::Decoded => entry
            .decoded_lines
            .clone()
            .unwrap_or_else(|| vec!["BTF decoding unavailable for this entry.".into()]),
    }
}

fn current_map_detail_len(viewer: &MapViewer) -> usize {
    viewer
        .entries
        .get(viewer.selected)
        .map(|entry| current_map_entry_lines(entry, viewer.mode).len())
        .or_else(|| viewer.decoded_status.as_ref().map(|_| 1))
        .unwrap_or(1)
}

fn format_raw_map_entry(entry: &MapEntry) -> Vec<String> {
    let mut lines = vec![format!("entry: {}", format_map_entry(entry))];
    lines.push(format!("key: {}", format_bytes(&entry.key)));
    match &entry.value {
        MapEntryValue::Bytes(_) => lines.push(format!("value: {}", format_map_value(&entry.value))),
        MapEntryValue::PerCpu(values) => {
            lines.push("value:".into());
            lines.extend(
                values
                    .iter()
                    .enumerate()
                    .map(|(cpu, value)| format!("  cpu{cpu}: {}", format_bytes(value))),
            );
        }
    }
    lines
}

fn decoded_map_entry_label(entry: &DecodedMapEntry) -> String {
    match &entry.value {
        DecodedValue::Datasec(section) => {
            format!("{} {}", section.name, datasec_inline_summary(section))
        }
        _ => format!("key {}", decoded_value_inline(&entry.key)),
    }
}

fn format_decoded_map_entry(entry: &DecodedMapEntry) -> Vec<String> {
    let mut lines = vec!["key:".into()];
    lines.extend(indent_lines(format_decoded_value(&entry.key), "  "));
    lines.push(String::new());
    lines.push("value:".into());
    lines.extend(indent_lines(format_decoded_value(&entry.value), "  "));
    lines
}

fn format_decoded_value(value: &DecodedValue) -> Vec<String> {
    match value {
        DecodedValue::Scalar(scalar) => vec![format!("{} = {}", scalar.ty, scalar.value)],
        DecodedValue::Enum(value) => vec![match &value.variant {
            Some(variant) => format!("{} = {} ({variant})", value.ty, value.raw_value),
            None => format!("{} = {}", value.ty, value.raw_value),
        }],
        DecodedValue::Pointer(pointer) => vec![format!("{} = {}", pointer.ty, pointer.value)],
        DecodedValue::Array(array) => {
            let mut lines = vec![format!("{} [", array.ty)];
            for (index, element) in array.elements.iter().enumerate() {
                lines.push(format!("  [{index}]"));
                lines.extend(indent_lines(format_decoded_value(element), "    "));
            }
            lines.push("]".into());
            lines
        }
        DecodedValue::Struct(composite) | DecodedValue::Union(composite) => {
            let mut lines = vec![format!("{} {{", composite.ty)];
            for field in &composite.fields {
                let field_name = field.name.as_deref().unwrap_or("(anon)");
                lines.push(format!("  {field_name}:"));
                lines.extend(indent_lines(format_decoded_value(&field.value), "    "));
            }
            lines.push("}".into());
            lines
        }
        DecodedValue::Datasec(section) => {
            let mut lines = vec![format!("{} {{", section.name)];
            for field in &section.fields {
                let field_name = field.name.as_deref().unwrap_or("(anon)");
                lines.push(format!("  {field_name}:"));
                lines.extend(indent_lines(format_decoded_value(&field.value), "    "));
            }
            lines.push("}".into());
            lines
        }
        DecodedValue::PerCpu(values) => {
            let mut lines = vec!["per-cpu {".into()];
            for (index, value) in values.iter().enumerate() {
                lines.push(format!("  cpu{index}:"));
                lines.extend(indent_lines(format_decoded_value(value), "    "));
            }
            lines.push("}".into());
            lines
        }
        DecodedValue::Bytes(bytes) => vec![match &bytes.ty {
            Some(ty) => format!("{ty} = {}", format_bytes(&bytes.bytes)),
            None => format_bytes(&bytes.bytes),
        }],
    }
}

fn decoded_value_inline(value: &DecodedValue) -> String {
    match value {
        DecodedValue::Scalar(scalar) => format!("{}={}", scalar.ty, scalar.value),
        DecodedValue::Enum(value) => match &value.variant {
            Some(variant) => format!("{}={variant}", value.ty),
            None => format!("{}={}", value.ty, value.raw_value),
        },
        DecodedValue::Pointer(pointer) => format!("{}={}", pointer.ty, pointer.value),
        DecodedValue::Array(array) => format_array_inline(array),
        DecodedValue::Struct(composite) | DecodedValue::Union(composite) => composite.ty.clone(),
        DecodedValue::Datasec(section) => section.name.clone(),
        DecodedValue::PerCpu(values) => format!("per-cpu[{}]", values.len()),
        DecodedValue::Bytes(bytes) => bytes.ty.clone().unwrap_or_else(|| "bytes".into()),
    }
}

fn datasec_inline_summary(section: &bpfui_core::DecodedDatasec) -> String {
    let mut parts = section
        .fields
        .iter()
        .take(2)
        .map(|field| {
            let name = field.name.as_deref().unwrap_or("(anon)");
            format!("{name}={}", field_value_inline(name, &field.value))
        })
        .collect::<Vec<_>>();

    if section.fields.len() > 2 {
        parts.push(format!("{} vars", section.fields.len()));
    }

    parts.join(" ")
}

fn field_value_inline(field_name: &str, value: &DecodedValue) -> String {
    match value {
        DecodedValue::Scalar(scalar) if scalar.ty == field_name => scalar.value.clone(),
        DecodedValue::Enum(enum_value) if enum_value.ty == field_name => enum_value
            .variant
            .clone()
            .unwrap_or_else(|| enum_value.raw_value.clone()),
        _ => decoded_value_inline(value),
    }
}

fn format_array_inline(array: &bpfui_core::DecodedArray) -> String {
    let preview = array
        .elements
        .iter()
        .take(3)
        .map(|element| match element {
            DecodedValue::Scalar(scalar) => scalar.value.clone(),
            DecodedValue::Enum(value) => value
                .variant
                .clone()
                .unwrap_or_else(|| value.raw_value.clone()),
            _ => decoded_value_inline(element),
        })
        .collect::<Vec<_>>();

    let suffix = if array.elements.len() > 3 {
        ", ..."
    } else {
        ""
    };
    format!("[{}{}]", preview.join(", "), suffix)
}

fn indent_lines(lines: Vec<String>, indent: &str) -> Vec<String> {
    lines
        .into_iter()
        .map(|line| format!("{indent}{line}"))
        .collect()
}

fn format_map_value(value: &MapEntryValue) -> String {
    match value {
        MapEntryValue::Bytes(bytes) => format_bytes(bytes),
        MapEntryValue::PerCpu(values) => values
            .iter()
            .enumerate()
            .map(|(index, value)| format!("cpu{index}={}", format_bytes(value)))
            .collect::<Vec<_>>()
            .join(" | "),
    }
}

fn format_bytes(bytes: &[u8]) -> String {
    let hex = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ");

    let mut parts = vec![hex];

    if let Some(number) = best_effort_u64(bytes) {
        parts.push(format!("u64={number}"));
    }

    if let Some(text) = best_effort_ascii(bytes) {
        parts.push(format!("ascii=\"{text}\""));
    }

    parts.join(" | ")
}

fn best_effort_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }

    let mut padded = [0_u8; 8];
    padded[..bytes.len()].copy_from_slice(bytes);
    Some(u64::from_le_bytes(padded))
}

fn best_effort_ascii(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() > 32 {
        return None;
    }

    if bytes
        .iter()
        .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
    {
        Some(String::from_utf8_lossy(bytes).into_owned())
    } else {
        None
    }
}

fn wrap_next(index: usize, len: usize) -> usize {
    if len == 0 {
        0
    } else {
        (index + 1) % len
    }
}

fn wrap_previous(index: usize, len: usize) -> usize {
    if len == 0 {
        0
    } else if index == 0 {
        len - 1
    } else {
        index - 1
    }
}

fn centered_rect(horizontal_percent: u16, vertical_percent: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - vertical_percent) / 2),
            Constraint::Percentage(vertical_percent),
            Constraint::Percentage((100 - vertical_percent) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - horizontal_percent) / 2),
            Constraint::Percentage(horizontal_percent),
            Constraint::Percentage((100 - horizontal_percent) / 2),
        ])
        .split(vertical[1])[1]
}

fn help_lines() -> Vec<Line<'static>> {
    vec![
        Line::from("Navigation"),
        Line::from("  Tab: next panel"),
        Line::from("  Shift-Tab: previous panel"),
        Line::from("  j / Down: move down"),
        Line::from("  k / Up: move up"),
        Line::from("  Enter: activate selection"),
        Line::from("  b: back to previous entity"),
        Line::from("  v: open map entry viewer for selected map"),
        Line::from("  d: toggle raw/decoded map view inside the map overlay"),
        Line::from("  Tab: switch focus inside the map overlay"),
        Line::from("  t / D: open BTF type viewer for selected BTF"),
        Line::from("  c: open BTF C view for selected BTF"),
        Line::from("  r: refresh the snapshot or rerender the active overlay"),
        Line::from("  s: toggle runtime stats sampling"),
        Line::from(""),
        Line::from("Filtering"),
        Line::from("  /: focus filter"),
        Line::from("  Esc: leave filter or close help"),
        Line::from(""),
        Line::from("General"),
        Line::from("  ?: toggle help"),
        Line::from("  q: quit"),
    ]
}

fn program_label(program: &Program) -> String {
    format!(
        "{} [{}] #{}{}",
        program.name,
        program.kind,
        program.id.0,
        pinned_suffix(program.pin_path.as_deref())
    )
}

fn map_label(map: &Map) -> String {
    format!(
        "{} [{}] #{}{}",
        map.name,
        map.kind,
        map.id.0,
        pinned_suffix(map.pin_path.as_deref())
    )
}

fn link_label(link: &Link) -> String {
    format!(
        "link #{} [{}]{}",
        link.id.0,
        link.kind,
        pinned_suffix(link.pin_path.as_deref())
    )
}

fn btf_label(btf: &Btf) -> String {
    match btf.owner_kind {
        BtfOwnerKind::Kernel => format!("{} [btf] #{}", btf_display_name(btf), btf.id.0),
        BtfOwnerKind::Program => format!("{} [prog BTF] #{}", btf_display_name(btf), btf.id.0),
        BtfOwnerKind::Map => format!("{} [map BTF] #{}", btf_display_name(btf), btf.id.0),
        BtfOwnerKind::Mixed => format!("{} [shared BTF] #{}", btf_display_name(btf), btf.id.0),
        BtfOwnerKind::Unreferenced => format!("{} [btf] #{}", btf_display_name(btf), btf.id.0),
    }
}

fn btf_display_name(btf: &Btf) -> String {
    if let Some(name) = btf.name.as_deref().filter(|name| !name.is_empty()) {
        return name.to_string();
    }

    if btf.is_kernel {
        "vmlinux".to_string()
    } else if let Some(owner_label) = btf.owner_label.as_deref() {
        owner_label.to_string()
    } else if let Some(size) = btf.size {
        format!("anonymous ({size} bytes)")
    } else {
        "anonymous".to_string()
    }
}

fn attachment_label(attachment: &Attachment) -> String {
    format!(
        "{} [{}] #{}",
        attachment.name, attachment.kind, attachment.id.0
    )
}

fn pinned_suffix(pin_path: Option<&str>) -> &'static str {
    if pin_path.is_some() {
        " [pinned]"
    } else {
        ""
    }
}

fn program_detail_lines(
    program: &Program,
    metrics: Option<&ProgramMetrics>,
    stats_enabled: bool,
) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(format!("Program: {}", program.name)),
        Line::from(format!("ID: {}", program.id.0)),
        Line::from(format!("Type: {}", program.kind)),
        Line::from(format!(
            "Attach type: {}",
            program.attach_type.as_deref().unwrap_or("-")
        )),
        Line::from(format!(
            "BTF: {}",
            program
                .btf_id
                .map(|id| id.0.to_string())
                .unwrap_or_else(|| "-".into())
        )),
        Line::from(format!(
            "Pin path: {}",
            program.pin_path.as_deref().unwrap_or("-")
        )),
        Line::from(format!("Maps: {}", program.map_ids.len())),
        Line::from(format!("Links: {}", program.link_ids.len())),
        Line::from(format!("Attachments: {}", program.attachment_ids.len())),
    ];

    if let Some(runtime_stats) = program.runtime_stats {
        lines.push(Line::from(format!(
            "Run time total: {} ns",
            runtime_stats.run_time_ns
        )));
        lines.push(Line::from(format!(
            "Run count total: {}",
            runtime_stats.run_cnt
        )));
        lines.push(Line::from(format!(
            "Recursion misses total: {}",
            runtime_stats.recursion_misses
        )));
    }

    if stats_enabled {
        match metrics {
            Some(metrics) => {
                lines.push(Line::from(format!(
                    "Average runtime: {}",
                    metrics
                        .average_runtime_ns
                        .map(|value| format!("{value} ns"))
                        .unwrap_or_else(|| "-".into())
                )));
                lines.push(Line::from(format!(
                    "Events/sec: {:.2}",
                    metrics.events_per_sec
                )));
                lines.push(Line::from(format!("CPU: {:.2}%", metrics.cpu_pct)));
            }
            None => {
                lines.push(Line::from("Average runtime: collecting..."));
                lines.push(Line::from("Events/sec: collecting..."));
                lines.push(Line::from("CPU: collecting..."));
            }
        }
    } else {
        lines.push(Line::from("Average runtime: disabled"));
        lines.push(Line::from("Events/sec: disabled"));
        lines.push(Line::from("CPU: disabled"));
    }

    lines
}

fn map_detail_lines(map: &Map) -> Vec<Line<'static>> {
    vec![
        Line::from(format!("Map: {}", map.name)),
        Line::from(format!("ID: {}", map.id.0)),
        Line::from(format!("Type: {}", map.kind)),
        Line::from(format!("Key size: {}", map.key_size)),
        Line::from(format!("Value size: {}", map.value_size)),
        Line::from(format!("Max entries: {}", map.max_entries)),
        Line::from(format!("Flags: {}", map.flags)),
        Line::from(format!(
            "Pin path: {}",
            map.pin_path.as_deref().unwrap_or("-")
        )),
        Line::from(format!("Programs: {}", map.program_ids.len())),
    ]
}

fn link_detail_lines(link: &Link) -> Vec<Line<'static>> {
    vec![
        Line::from(format!("Link ID: {}", link.id.0)),
        Line::from(format!("Type: {}", link.kind)),
        Line::from(format!(
            "Program: {}",
            link.program_id
                .map(|id| id.0.to_string())
                .unwrap_or_else(|| "-".into())
        )),
        Line::from(format!("Target: {}", link.target.as_deref().unwrap_or("-"))),
        Line::from(format!(
            "Pin path: {}",
            link.pin_path.as_deref().unwrap_or("-")
        )),
        Line::from(format!(
            "Attachment: {}",
            link.attachment_id
                .map(|id| id.0.to_string())
                .unwrap_or_else(|| "-".into())
        )),
    ]
}

fn btf_detail_lines(btf: &Btf) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(format!("Label: {}", btf_display_name(btf))),
        Line::from(format!("Raw name: {}", btf.name.as_deref().unwrap_or("-"))),
        Line::from(format!("ID: {}", btf.id.0)),
        Line::from(format!(
            "Size: {}",
            btf.size
                .map(|value| value.to_string())
                .unwrap_or_else(|| "-".into())
        )),
        Line::from(format!("Kernel BTF: {}", btf.is_kernel)),
        Line::from(format!("Owner kind: {}", btf.owner_kind)),
        Line::from(format!(
            "Owner label: {}",
            btf.owner_label.as_deref().unwrap_or("-")
        )),
        Line::from(format!("Programs: {}", btf.program_ids.len())),
        Line::from(format!("Maps: {}", btf.map_ids.len())),
    ];

    if let Some(summary) = &btf.summary {
        lines.push(Line::from(format!("Type count: {}", summary.type_count)));
        lines.push(Line::from(format!(
            "Kind breakdown: {}",
            format_btf_kind_breakdown(summary)
        )));
        lines.extend(btf_preview_lines(summary));
    } else {
        lines.push(Line::from("Type count: -"));
        lines.push(Line::from("Kind breakdown: -"));
    }

    lines
}

fn format_btf_kind_breakdown(summary: &bpfui_core::BtfSummary) -> String {
    let priority = [
        BtfKind::Func,
        BtfKind::Struct,
        BtfKind::Union,
        BtfKind::Typedef,
        BtfKind::Var,
        BtfKind::Datasec,
        BtfKind::Enum,
        BtfKind::DeclTag,
        BtfKind::TypeTag,
    ];

    let mut parts = Vec::new();
    for kind in priority {
        if let Some(count) = summary.kind_counts.get(&kind) {
            parts.push(format!("{kind}: {count}"));
        }
    }
    if parts.is_empty() {
        "-".into()
    } else {
        parts.join(", ")
    }
}

fn btf_preview_lines(summary: &bpfui_core::BtfSummary) -> Vec<Line<'static>> {
    let functions = preview_names(summary, &[BtfKind::Func]);
    let data = preview_names(summary, &[BtfKind::Struct, BtfKind::Union]);
    let vars = preview_names(summary, &[BtfKind::Var, BtfKind::Datasec]);
    vec![
        Line::from(format!("Named funcs: {}", format_preview_group(&functions))),
        Line::from(format!("Named types: {}", format_preview_group(&data))),
        Line::from(format!("Named vars: {}", format_preview_group(&vars))),
    ]
}

fn preview_names(summary: &bpfui_core::BtfSummary, kinds: &[BtfKind]) -> Vec<String> {
    summary
        .named_types
        .iter()
        .filter(|item| kinds.contains(&item.kind))
        .take(3)
        .map(preview_label)
        .collect()
}

fn preview_label(item: &BtfTypeSummary) -> String {
    item.name.clone().unwrap_or_else(|| format!("#{}", item.id))
}

fn format_preview_group(items: &[String]) -> String {
    if items.is_empty() {
        "-".into()
    } else {
        items.join(", ")
    }
}

fn attachment_detail_lines(attachment: &Attachment) -> Vec<Line<'static>> {
    vec![
        Line::from(format!("Attachment: {}", attachment.name)),
        Line::from(format!("ID: {}", attachment.id.0)),
        Line::from(format!("Kind: {}", attachment.kind)),
        Line::from(format!(
            "Target: {}",
            attachment.target.as_deref().unwrap_or("-")
        )),
        Line::from(format!(
            "Program: {}",
            attachment
                .program_id
                .map(|id| id.0.to_string())
                .unwrap_or_else(|| "-".into())
        )),
        Line::from(format!(
            "Link: {}",
            attachment
                .link_id
                .map(|id| id.0.to_string())
                .unwrap_or_else(|| "-".into())
        )),
    ]
}

#[cfg(test)]
mod tests {
    use std::os::fd::FromRawFd;

    use bpfui_core::{
        Attachment, AttachmentId, AttachmentKind, BpfType, BtfComposite, BtfDatasec, BtfDatasecVar,
        BtfFunc, BtfFuncProto, BtfInt, BtfKind, BtfMember, BtfSummary, BtfType, BtfTypeData,
        BtfTypeIdRef, BtfTypeSummary, BtfVar, Collection, EntityId, Link, LinkId, Map, MapEntries,
        MapEntry, MapEntryValue, MapId, Program, ProgramId, ProgramRuntimeStats, RuntimeStatsGuard,
        Snapshot,
    };

    use super::{App, Focus};

    fn sample_snapshot() -> Snapshot {
        Snapshot::from_parts(
            vec![Program {
                id: ProgramId(1),
                name: "xdp_ingress".into(),
                kind: BpfType("xdp".into()),
                attach_type: Some("xdp".into()),
                tag: None,
                owner_uid: Some(0),
                btf_id: None,
                pin_path: None,
                runtime_stats: Some(ProgramRuntimeStats {
                    run_time_ns: 1_000,
                    run_cnt: 10,
                    recursion_misses: 0,
                }),
                map_ids: vec![MapId(2)],
                link_ids: vec![LinkId(3)],
                attachment_ids: vec![AttachmentId(4)],
            }],
            vec![Map {
                id: MapId(2),
                name: "stats".into(),
                kind: BpfType("array".into()),
                key_size: 4,
                value_size: 8,
                max_entries: 128,
                flags: 0,
                btf_id: None,
                btf_key_type_id: None,
                btf_value_type_id: None,
                pin_path: None,
                program_ids: vec![],
            }],
            vec![Link {
                id: LinkId(3),
                kind: BpfType("xdp".into()),
                program_id: Some(ProgramId(1)),
                target: Some("ifindex=2".into()),
                attachment_id: Some(AttachmentId(4)),
                pin_path: None,
            }],
            vec![],
            vec![Attachment {
                id: AttachmentId(4),
                kind: AttachmentKind::Network,
                name: "eth0 ingress".into(),
                target: Some("ifindex=2".into()),
                program_id: Some(ProgramId(1)),
                link_id: Some(LinkId(3)),
            }],
        )
    }

    fn sample_snapshot_with_map_btf() -> Snapshot {
        Snapshot::from_parts(
            vec![],
            vec![Map {
                id: MapId(2),
                name: "stats".into(),
                kind: BpfType("hash".into()),
                key_size: 4,
                value_size: 8,
                max_entries: 128,
                flags: 0,
                btf_id: Some(bpfui_core::BtfId(20)),
                btf_key_type_id: Some(1),
                btf_value_type_id: Some(2),
                pin_path: None,
                program_ids: vec![],
            }],
            vec![],
            vec![bpfui_core::Btf {
                id: bpfui_core::BtfId(20),
                name: Some("stats".into()),
                size: Some(64),
                is_kernel: false,
                owner_kind: bpfui_core::BtfOwnerKind::Map,
                owner_label: Some("stats [map]".into()),
                summary: Some(sample_btf_summary()),
                parsed_types: Some(vec![
                    BtfType {
                        id: 1,
                        kind: BtfKind::Int,
                        name: Some("__u32".into()),
                        data: BtfTypeData::Int(BtfInt {
                            size: 4,
                            bits_offset: 0,
                            nr_bits: 32,
                            encoding: 0,
                        }),
                    },
                    BtfType {
                        id: 2,
                        kind: BtfKind::Struct,
                        name: Some("counters".into()),
                        data: BtfTypeData::Struct(BtfComposite {
                            size: 8,
                            members: vec![
                                BtfMember {
                                    name: Some("packets".into()),
                                    type_id: 1,
                                    bits_offset: 0,
                                },
                                BtfMember {
                                    name: Some("bytes".into()),
                                    type_id: 1,
                                    bits_offset: 32,
                                },
                            ],
                        }),
                    },
                ]),
                program_ids: vec![],
                map_ids: vec![MapId(2)],
            }],
            vec![],
        )
    }

    fn sample_snapshot_with_datasec_map_btf() -> Snapshot {
        Snapshot::from_parts(
            vec![],
            vec![Map {
                id: MapId(2),
                name: "config".into(),
                kind: BpfType("array".into()),
                key_size: 4,
                value_size: 12,
                max_entries: 1,
                flags: 0,
                btf_id: Some(bpfui_core::BtfId(21)),
                btf_key_type_id: Some(1),
                btf_value_type_id: Some(5),
                pin_path: None,
                program_ids: vec![],
            }],
            vec![],
            vec![bpfui_core::Btf {
                id: bpfui_core::BtfId(21),
                name: Some("config".into()),
                size: Some(128),
                is_kernel: false,
                owner_kind: bpfui_core::BtfOwnerKind::Map,
                owner_label: Some("config [map]".into()),
                summary: Some(sample_btf_summary()),
                parsed_types: Some(vec![
                    BtfType {
                        id: 1,
                        kind: BtfKind::Int,
                        name: Some("__u32".into()),
                        data: BtfTypeData::Int(BtfInt {
                            size: 4,
                            bits_offset: 0,
                            nr_bits: 32,
                            encoding: 0,
                        }),
                    },
                    BtfType {
                        id: 2,
                        kind: BtfKind::Array,
                        name: None,
                        data: BtfTypeData::Array(bpfui_core::BtfArray {
                            type_id: 1,
                            index_type_id: 1,
                            nr_elems: 2,
                        }),
                    },
                    BtfType {
                        id: 3,
                        kind: BtfKind::Var,
                        name: Some("config_enabled".into()),
                        data: BtfTypeData::Var(BtfVar {
                            type_id: 1,
                            linkage: 0,
                        }),
                    },
                    BtfType {
                        id: 4,
                        kind: BtfKind::Var,
                        name: Some("config_ports".into()),
                        data: BtfTypeData::Var(BtfVar {
                            type_id: 2,
                            linkage: 0,
                        }),
                    },
                    BtfType {
                        id: 5,
                        kind: BtfKind::Datasec,
                        name: Some(".rodata".into()),
                        data: BtfTypeData::Datasec(BtfDatasec {
                            size: 12,
                            vars: vec![
                                BtfDatasecVar {
                                    type_id: 3,
                                    offset: 0,
                                    size: 4,
                                },
                                BtfDatasecVar {
                                    type_id: 4,
                                    offset: 4,
                                    size: 8,
                                },
                            ],
                        }),
                    },
                ]),
                program_ids: vec![],
                map_ids: vec![MapId(2)],
            }],
            vec![],
        )
    }

    #[test]
    fn drill_in_and_back_round_trip() {
        let mut app = App::new(sample_snapshot(), Collection::Programs, String::new(), None);

        assert_eq!(app.selected_entity(), Some(EntityId::Program(ProgramId(1))));
        app.activate();
        assert_eq!(app.focus(), Focus::Related);
        app.activate();
        assert_eq!(app.selected_entity(), Some(EntityId::Map(MapId(2))));
        app.back();
        assert_eq!(app.selected_entity(), Some(EntityId::Program(ProgramId(1))));
    }

    #[test]
    fn refresh_preserves_selection_when_entity_still_exists() {
        let mut app = App::new(sample_snapshot(), Collection::Maps, String::new(), None);
        assert_eq!(app.selected_entity(), Some(EntityId::Map(MapId(2))));

        let refreshed = sample_snapshot();
        app.refresh(refreshed, None);

        assert_eq!(app.selected_entity(), Some(EntityId::Map(MapId(2))));
    }

    #[test]
    fn filter_changes_visible_selection() {
        let mut app = App::new(sample_snapshot(), Collection::Programs, String::new(), None);
        app.focus_filter();
        app.push_filter_char('z');
        assert_eq!(app.selected_entity(), None);
        app.pop_filter_char();
        assert_eq!(app.selected_entity(), Some(EntityId::Program(ProgramId(1))));
    }

    #[test]
    fn shift_tab_cycles_focus_backwards() {
        let mut app = App::new(sample_snapshot(), Collection::Programs, String::new(), None);

        app.cycle_focus_backwards();
        assert_eq!(app.focus(), Focus::Collections);

        app.cycle_focus_backwards();
        assert_eq!(app.focus(), Focus::Related);

        app.focus_filter();
        app.cycle_focus_backwards();
        assert_eq!(app.focus(), Focus::Related);
    }

    #[test]
    fn help_overlay_toggles() {
        let mut app = App::new(sample_snapshot(), Collection::Programs, String::new(), None);

        assert!(!app.help_open());
        app.toggle_help();
        assert!(app.help_open());
        app.close_help();
        assert!(!app.help_open());
    }

    fn fake_map_entries_loader(_map_id: MapId, _limit: usize) -> bpfui_core::Result<MapEntries> {
        Ok(MapEntries {
            map_id: MapId(2),
            map_type: BpfType("hash".into()),
            key_size: 4,
            value_size: 4,
            entries: vec![MapEntry {
                key: vec![1, 0, 0, 0],
                value: MapEntryValue::Bytes(vec![42, 0, 0, 0]),
            }],
            truncated: false,
        })
    }

    fn fake_datasec_map_entries_loader(
        _map_id: MapId,
        _limit: usize,
    ) -> bpfui_core::Result<MapEntries> {
        Ok(MapEntries {
            map_id: MapId(2),
            map_type: BpfType("array".into()),
            key_size: 4,
            value_size: 12,
            entries: vec![MapEntry {
                key: vec![0, 0, 0, 0],
                value: MapEntryValue::Bytes(vec![1, 0, 0, 0, 187, 1, 0, 0, 22, 0, 0, 0]),
            }],
            truncated: false,
        })
    }

    fn fake_runtime_stats_enabler() -> bpfui_core::Result<RuntimeStatsGuard> {
        let fd = unsafe { libc::dup(libc::STDERR_FILENO) };
        assert!(fd >= 0);
        // SAFETY: `dup` returns a fresh owned file descriptor on success.
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        Ok(RuntimeStatsGuard::from_owned_fd(fd))
    }

    fn failing_runtime_stats_enabler() -> bpfui_core::Result<RuntimeStatsGuard> {
        Err(bpfui_core::Error::Query("stats toggle failed".into()))
    }

    fn sample_btf_summary() -> BtfSummary {
        BtfSummary {
            type_count: 3,
            kind_counts: std::collections::BTreeMap::from([
                (BtfKind::Func, 1),
                (BtfKind::Struct, 1),
                (BtfKind::Datasec, 1),
            ]),
            named_types: vec![
                BtfTypeSummary {
                    id: 1,
                    kind: BtfKind::Func,
                    name: Some("tproxy_sk_lookup".into()),
                    display: "FUNC 1 tproxy_sk_lookup -> proto 18".into(),
                },
                BtfTypeSummary {
                    id: 2,
                    kind: BtfKind::Struct,
                    name: Some("bpf_sk_lookup".into()),
                    display: "STRUCT 2 bpf_sk_lookup size=72 members=10".into(),
                },
                BtfTypeSummary {
                    id: 3,
                    kind: BtfKind::Datasec,
                    name: Some(".rodata".into()),
                    display: "DATASEC 3 .rodata size=52 vars=7".into(),
                },
            ],
            top_level_items: vec![
                BtfTypeSummary {
                    id: 1,
                    kind: BtfKind::Func,
                    name: Some("tproxy_sk_lookup".into()),
                    display: "FUNC 1 tproxy_sk_lookup -> proto 18".into(),
                },
                BtfTypeSummary {
                    id: 2,
                    kind: BtfKind::Struct,
                    name: Some("bpf_sk_lookup".into()),
                    display: "STRUCT 2 bpf_sk_lookup size=72 members=10".into(),
                },
            ],
        }
    }

    fn sample_btf_parsed_types() -> Vec<BtfType> {
        vec![
            BtfType {
                id: 1,
                kind: BtfKind::Int,
                name: Some("int".into()),
                data: BtfTypeData::Int(BtfInt {
                    size: 4,
                    bits_offset: 0,
                    nr_bits: 32,
                    encoding: 1,
                }),
            },
            BtfType {
                id: 2,
                kind: BtfKind::Struct,
                name: Some("foo".into()),
                data: BtfTypeData::Struct(BtfComposite {
                    size: 4,
                    members: vec![BtfMember {
                        name: Some("field".into()),
                        type_id: 1,
                        bits_offset: 0,
                    }],
                }),
            },
            BtfType {
                id: 3,
                kind: BtfKind::Ptr,
                name: None,
                data: BtfTypeData::Ptr(BtfTypeIdRef { type_id: 2 }),
            },
            BtfType {
                id: 4,
                kind: BtfKind::FuncProto,
                name: None,
                data: BtfTypeData::FuncProto(BtfFuncProto {
                    ret_type_id: 1,
                    params: vec![bpfui_core::BtfParam {
                        name: Some("ctx".into()),
                        type_id: 3,
                    }],
                }),
            },
            BtfType {
                id: 5,
                kind: BtfKind::Func,
                name: Some("demo_fn".into()),
                data: BtfTypeData::Func(BtfFunc {
                    proto_type_id: 4,
                    linkage: 1,
                }),
            },
        ]
    }

    #[test]
    fn focused_panel_title_is_marked_active() {
        assert_eq!(super::focus_title("Items", true), "Items [active]");
        assert_eq!(super::focus_title("Items", false), "Items");
    }

    #[test]
    fn related_entity_badges_match_entity_types() {
        assert_eq!(
            super::entity_badge(EntityId::Program(ProgramId(1))).0,
            "PROG"
        );
        assert_eq!(super::entity_badge(EntityId::Map(MapId(2))).0, "MAP");
        assert_eq!(super::entity_badge(EntityId::Link(LinkId(3))).0, "LINK");
    }

    #[test]
    fn unnamed_btf_entries_get_useful_fallback_labels() {
        let anonymous = bpfui_core::Btf {
            id: bpfui_core::BtfId(9),
            name: None,
            size: Some(2048),
            is_kernel: false,
            owner_kind: bpfui_core::BtfOwnerKind::Unreferenced,
            owner_label: None,
            summary: None,
            parsed_types: None,
            program_ids: vec![],
            map_ids: vec![],
        };
        let kernel = bpfui_core::Btf {
            id: bpfui_core::BtfId(1),
            name: None,
            size: Some(4096),
            is_kernel: true,
            owner_kind: bpfui_core::BtfOwnerKind::Kernel,
            owner_label: Some("vmlinux".into()),
            summary: None,
            parsed_types: None,
            program_ids: vec![],
            map_ids: vec![],
        };

        assert_eq!(
            super::btf_display_name(&anonymous),
            "anonymous (2048 bytes)"
        );
        assert_eq!(super::btf_display_name(&kernel), "vmlinux");
    }

    #[test]
    fn program_owned_btf_entries_get_owner_based_labels() {
        let btf = bpfui_core::Btf {
            id: bpfui_core::BtfId(10),
            name: None,
            size: Some(684),
            is_kernel: false,
            owner_kind: bpfui_core::BtfOwnerKind::Program,
            owner_label: Some("xdp_ingress [prog]".into()),
            summary: Some(sample_btf_summary()),
            parsed_types: None,
            program_ids: vec![ProgramId(1)],
            map_ids: vec![],
        };

        assert_eq!(super::btf_display_name(&btf), "xdp_ingress [prog]");
        assert_eq!(super::btf_label(&btf), "xdp_ingress [prog] [prog BTF] #10");
    }

    #[test]
    fn btf_detail_lines_include_summary_counts_and_previews() {
        let btf = bpfui_core::Btf {
            id: bpfui_core::BtfId(8),
            name: None,
            size: Some(724),
            is_kernel: false,
            owner_kind: bpfui_core::BtfOwnerKind::Map,
            owner_label: Some("stats [map]".into()),
            summary: Some(BtfSummary {
                type_count: 3,
                kind_counts: std::collections::BTreeMap::from([
                    (BtfKind::Struct, 1),
                    (BtfKind::Var, 1),
                    (BtfKind::Datasec, 1),
                ]),
                named_types: vec![
                    BtfTypeSummary {
                        id: 1,
                        kind: BtfKind::Struct,
                        name: Some("config".into()),
                        display: String::new(),
                    },
                    BtfTypeSummary {
                        id: 2,
                        kind: BtfKind::Var,
                        name: Some("config_port".into()),
                        display: String::new(),
                    },
                    BtfTypeSummary {
                        id: 3,
                        kind: BtfKind::Datasec,
                        name: Some(".rodata".into()),
                        display: String::new(),
                    },
                ],
                top_level_items: vec![],
            }),
            parsed_types: None,
            program_ids: vec![],
            map_ids: vec![MapId(2)],
        };

        let detail = super::btf_detail_lines(&btf)
            .into_iter()
            .map(|line| line.to_string())
            .collect::<Vec<_>>();

        assert!(detail.iter().any(|line| line == "Type count: 3"));
        assert!(detail
            .iter()
            .any(|line| line.contains("STRUCT: 1") && line.contains("VAR: 1")));
        assert!(detail.iter().any(|line| line == "Named types: config"));
        assert!(detail
            .iter()
            .any(|line| line == "Named vars: config_port, .rodata"));
    }

    #[test]
    fn btf_viewer_opens_for_selected_btf() {
        let snapshot = Snapshot::from_parts(
            vec![],
            vec![],
            vec![],
            vec![bpfui_core::Btf {
                id: bpfui_core::BtfId(10),
                name: None,
                size: Some(684),
                is_kernel: false,
                owner_kind: bpfui_core::BtfOwnerKind::Program,
                owner_label: Some("xdp_ingress [prog]".into()),
                summary: Some(sample_btf_summary()),
                parsed_types: None,
                program_ids: vec![ProgramId(1)],
                map_ids: vec![],
            }],
            vec![],
        );
        let mut app = App::with_map_entries_loader(
            snapshot,
            Collection::Btf,
            String::new(),
            None,
            fake_map_entries_loader,
            fake_runtime_stats_enabler,
        );

        app.open_btf_viewer();

        assert!(app.btf_viewer_open());
        assert_eq!(app.btf_viewer.as_ref().unwrap().entries.len(), 2);
    }

    #[test]
    fn btf_c_viewer_opens_for_selected_btf() {
        let parsed_types = sample_btf_parsed_types();
        let snapshot = Snapshot::from_parts(
            vec![],
            vec![],
            vec![],
            vec![bpfui_core::Btf {
                id: bpfui_core::BtfId(16),
                name: None,
                size: Some(128),
                is_kernel: false,
                owner_kind: bpfui_core::BtfOwnerKind::Program,
                owner_label: Some("demo [prog]".into()),
                summary: Some(sample_btf_summary()),
                parsed_types: Some(parsed_types),
                program_ids: vec![ProgramId(1)],
                map_ids: vec![],
            }],
            vec![],
        );
        let mut app = App::with_map_entries_loader(
            snapshot,
            Collection::Btf,
            String::new(),
            None,
            fake_map_entries_loader,
            fake_runtime_stats_enabler,
        );

        app.open_btf_c_viewer();

        assert!(app.btf_c_viewer_open());
        let output = app.btf_c_viewer.as_ref().unwrap().lines.join("\n");
        assert!(output.contains("struct foo {"));
        assert!(output.contains("int demo_fn(struct foo *ctx);"));
    }

    #[test]
    fn refreshing_btf_c_viewer_preserves_scroll() {
        let parsed_types = sample_btf_parsed_types();
        let snapshot = Snapshot::from_parts(
            vec![],
            vec![],
            vec![],
            vec![bpfui_core::Btf {
                id: bpfui_core::BtfId(16),
                name: None,
                size: Some(128),
                is_kernel: false,
                owner_kind: bpfui_core::BtfOwnerKind::Program,
                owner_label: Some("demo [prog]".into()),
                summary: Some(sample_btf_summary()),
                parsed_types: Some(parsed_types),
                program_ids: vec![ProgramId(1)],
                map_ids: vec![],
            }],
            vec![],
        );
        let mut app = App::with_map_entries_loader(
            snapshot,
            Collection::Btf,
            String::new(),
            None,
            fake_map_entries_loader,
            fake_runtime_stats_enabler,
        );

        app.open_btf_c_viewer();
        app.next_btf_c_line();
        app.refresh_btf_c_viewer();

        assert!(app.btf_c_viewer_open());
        assert_eq!(app.btf_c_viewer.as_ref().unwrap().scroll, 1);
    }

    #[test]
    fn help_text_mentions_btf_viewer_shortcut() {
        let help_lines = super::help_lines();
        let help_text = help_lines
            .iter()
            .map(|line| line.to_string())
            .collect::<Vec<_>>()
            .join("\n");

        assert!(help_text.contains("t / D: open BTF type viewer"));
        assert!(help_text.contains("c: open BTF C view"));
        assert!(help_text.contains("d: toggle raw/decoded map view inside the map overlay"));
        assert!(help_text.contains("r: refresh the snapshot or rerender the active overlay"));
    }

    #[test]
    fn map_viewer_opens_for_selected_map() {
        let mut app = App::with_map_entries_loader(
            sample_snapshot(),
            Collection::Maps,
            String::new(),
            None,
            fake_map_entries_loader,
            fake_runtime_stats_enabler,
        );

        app.open_map_viewer();

        assert!(app.map_viewer_open());
    }

    #[test]
    fn map_viewer_toggles_to_decoded_entries_when_btf_is_available() {
        let mut app = App::with_map_entries_loader(
            sample_snapshot_with_map_btf(),
            Collection::Maps,
            String::new(),
            None,
            fake_map_entries_loader,
            fake_runtime_stats_enabler,
        );

        app.open_map_viewer();
        app.toggle_map_viewer_mode();

        let viewer = app.map_viewer.as_ref().unwrap();
        assert_eq!(viewer.mode, super::MapViewerMode::Decoded);
        let detail = super::current_map_entry_lines(&viewer.entries[0], viewer.mode).join("\n");
        assert!(detail.contains("struct counters {"));
        assert!(detail.contains("packets:"));
        assert!(detail.contains("__u32 = 42"));
    }

    #[test]
    fn map_viewer_keeps_raw_mode_when_btf_is_unavailable() {
        let mut app = App::with_map_entries_loader(
            sample_snapshot(),
            Collection::Maps,
            String::new(),
            None,
            fake_map_entries_loader,
            fake_runtime_stats_enabler,
        );

        app.open_map_viewer();
        app.toggle_map_viewer_mode();

        let viewer = app.map_viewer.as_ref().unwrap();
        assert_eq!(viewer.mode, super::MapViewerMode::Raw);
        assert_eq!(
            viewer.decoded_status.as_deref(),
            Some("BTF decoding unavailable for this map: no BTF object is attached")
        );
    }

    #[test]
    fn datasec_decoded_map_detail_renders_section_and_variables() {
        let mut app = App::with_map_entries_loader(
            sample_snapshot_with_datasec_map_btf(),
            Collection::Maps,
            String::new(),
            None,
            fake_datasec_map_entries_loader,
            fake_runtime_stats_enabler,
        );

        app.open_map_viewer();
        app.toggle_map_viewer_mode();

        let viewer = app.map_viewer.as_ref().unwrap();
        let detail = super::current_map_entry_lines(&viewer.entries[0], viewer.mode).join("\n");
        assert!(detail.contains(".rodata {"));
        assert!(detail.contains("config_enabled:"));
        assert!(detail.contains("config_enabled = 1"));
        assert!(detail.contains("config_ports:"));
    }

    #[test]
    fn datasec_decoded_map_label_uses_section_summary() {
        let mut app = App::with_map_entries_loader(
            sample_snapshot_with_datasec_map_btf(),
            Collection::Maps,
            String::new(),
            None,
            fake_datasec_map_entries_loader,
            fake_runtime_stats_enabler,
        );

        app.open_map_viewer();
        app.toggle_map_viewer_mode();

        let viewer = app.map_viewer.as_ref().unwrap();
        assert_eq!(
            super::current_map_entry_label(&viewer.entries[0], viewer.mode),
            ".rodata config_enabled=1 config_ports=[443, 22]"
        );
    }

    #[test]
    fn map_viewer_tab_switches_focus_to_detail_pane() {
        let mut app = App::with_map_entries_loader(
            sample_snapshot_with_datasec_map_btf(),
            Collection::Maps,
            String::new(),
            None,
            fake_datasec_map_entries_loader,
            fake_runtime_stats_enabler,
        );

        app.open_map_viewer();

        assert_eq!(
            app.map_viewer.as_ref().unwrap().focus,
            super::MapViewerFocus::Entries
        );
        app.cycle_map_viewer_focus();
        assert_eq!(
            app.map_viewer.as_ref().unwrap().focus,
            super::MapViewerFocus::Detail
        );
    }

    #[test]
    fn map_viewer_detail_scroll_moves_when_detail_is_focused() {
        let mut app = App::with_map_entries_loader(
            sample_snapshot_with_datasec_map_btf(),
            Collection::Maps,
            String::new(),
            None,
            fake_datasec_map_entries_loader,
            fake_runtime_stats_enabler,
        );

        app.open_map_viewer();
        app.toggle_map_viewer_mode();
        app.cycle_map_viewer_focus();

        assert_eq!(app.map_viewer.as_ref().unwrap().detail_scroll, 0);
        app.next_map_entry();
        assert_eq!(app.map_viewer.as_ref().unwrap().detail_scroll, 1);
        app.previous_map_entry();
        assert_eq!(app.map_viewer.as_ref().unwrap().detail_scroll, 0);
    }

    #[test]
    fn map_viewer_selection_resets_detail_scroll() {
        let mut app = App::with_map_entries_loader(
            sample_snapshot_with_datasec_map_btf(),
            Collection::Maps,
            String::new(),
            None,
            fake_datasec_map_entries_loader,
            fake_runtime_stats_enabler,
        );

        app.open_map_viewer();
        app.toggle_map_viewer_mode();
        app.cycle_map_viewer_focus();
        app.next_map_entry();
        app.cycle_map_viewer_focus();

        assert_eq!(app.map_viewer.as_ref().unwrap().detail_scroll, 1);
        app.next_map_entry();
        assert_eq!(app.map_viewer.as_ref().unwrap().detail_scroll, 0);
    }

    #[test]
    fn map_entry_formatting_adds_numeric_hint() {
        let entry = MapEntry {
            key: vec![1, 0, 0, 0],
            value: MapEntryValue::Bytes(vec![42, 0, 0, 0]),
        };

        assert_eq!(
            super::format_map_entry(&entry),
            "01 00 00 00 | u64=1 => 2a 00 00 00 | u64=42"
        );
    }

    #[test]
    fn pinned_entities_are_marked_in_labels() {
        let map = Map {
            id: MapId(2),
            name: "stats".into(),
            kind: BpfType("array".into()),
            key_size: 4,
            value_size: 8,
            max_entries: 128,
            flags: 0,
            btf_id: None,
            btf_key_type_id: None,
            btf_value_type_id: None,
            pin_path: Some("/sys/fs/bpf/stats".into()),
            program_ids: vec![],
        };

        assert_eq!(super::map_label(&map), "stats [array] #2 [pinned]");
    }

    #[test]
    fn enabling_stats_creates_a_baseline_before_metrics_exist() {
        let mut app = App::with_map_entries_loader(
            sample_snapshot(),
            Collection::Programs,
            String::new(),
            None,
            fake_map_entries_loader,
            fake_runtime_stats_enabler,
        );

        app.toggle_runtime_stats();

        assert!(app.stats_enabled());
        assert!(app.program_metrics.is_empty());
        assert!(app.previous_program_stats.contains_key(&ProgramId(1)));
    }

    #[test]
    fn refresh_after_enabling_stats_derives_program_metrics() {
        let mut app = App::with_map_entries_loader(
            sample_snapshot(),
            Collection::Programs,
            String::new(),
            None,
            fake_map_entries_loader,
            fake_runtime_stats_enabler,
        );
        app.toggle_runtime_stats();

        let refreshed = Snapshot::from_parts(
            vec![Program {
                id: ProgramId(1),
                name: "xdp_ingress".into(),
                kind: BpfType("xdp".into()),
                attach_type: Some("xdp".into()),
                tag: None,
                owner_uid: Some(0),
                btf_id: None,
                pin_path: None,
                runtime_stats: Some(ProgramRuntimeStats {
                    run_time_ns: 5_000,
                    run_cnt: 18,
                    recursion_misses: 1,
                }),
                map_ids: vec![MapId(2)],
                link_ids: vec![LinkId(3)],
                attachment_ids: vec![AttachmentId(4)],
            }],
            vec![Map {
                id: MapId(2),
                name: "stats".into(),
                kind: BpfType("array".into()),
                key_size: 4,
                value_size: 8,
                max_entries: 128,
                flags: 0,
                btf_id: None,
                btf_key_type_id: None,
                btf_value_type_id: None,
                pin_path: None,
                program_ids: vec![],
            }],
            vec![Link {
                id: LinkId(3),
                kind: BpfType("xdp".into()),
                program_id: Some(ProgramId(1)),
                target: Some("ifindex=2".into()),
                attachment_id: Some(AttachmentId(4)),
                pin_path: None,
            }],
            vec![],
            vec![Attachment {
                id: AttachmentId(4),
                kind: AttachmentKind::Network,
                name: "eth0 ingress".into(),
                target: Some("ifindex=2".into()),
                program_id: Some(ProgramId(1)),
                link_id: Some(LinkId(3)),
            }],
        );

        app.refresh_at(
            refreshed,
            None,
            app.previous_stats_at.unwrap() + std::time::Duration::from_secs(2),
        );

        let metrics = app.program_metrics.get(&ProgramId(1)).unwrap();
        assert_eq!(metrics.average_runtime_ns, Some(500));
        assert_eq!(metrics.events_per_sec, 4.0);
        assert!((metrics.cpu_pct - 0.0002).abs() < f64::EPSILON);
    }

    #[test]
    fn disabling_stats_clears_sampling_state() {
        let mut app = App::with_map_entries_loader(
            sample_snapshot(),
            Collection::Programs,
            String::new(),
            None,
            fake_map_entries_loader,
            fake_runtime_stats_enabler,
        );
        app.toggle_runtime_stats();
        app.toggle_runtime_stats();

        assert!(!app.stats_enabled());
        assert!(app.program_metrics.is_empty());
        assert!(app.previous_program_stats.is_empty());
        assert!(app.previous_stats_at.is_none());
    }

    #[test]
    fn failed_stats_enable_leaves_sampling_disabled() {
        let mut app = App::with_map_entries_loader(
            sample_snapshot(),
            Collection::Programs,
            String::new(),
            None,
            fake_map_entries_loader,
            failing_runtime_stats_enabler,
        );

        app.toggle_runtime_stats();

        assert!(!app.stats_enabled());
        assert_eq!(
            app.error_message.as_deref(),
            Some("failed to query BPF inventory: stats toggle failed")
        );
    }

    #[test]
    fn help_text_mentions_runtime_stats_shortcut() {
        let help_lines = super::help_lines();
        let help_text = help_lines
            .iter()
            .map(|line| line.to_string())
            .collect::<Vec<_>>()
            .join("\n");

        assert!(help_text.contains("s: toggle runtime stats sampling"));
    }
}
