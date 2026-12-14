use alacritty_terminal::grid::Scroll;
use alacritty_terminal::index::{Column, Line, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::term::TermMode;
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::color::Colors;
use alacritty_terminal::vte::ansi::{Color, CursorShape, NamedColor};
use egui::{
    Align2, Color32, CursorIcon, EventFilter, FontId, Id, Key, KeyboardShortcut, Modifiers,
    MouseWheelUnit,
    PointerButton, Pos2, Rect, Response, Sense, Stroke, StrokeKind, Ui, Vec2, ViewportCommand,
    pos2, vec2,
};

use crate::backend::TermSize;
use crate::colors::{Palette, dim};
use crate::input::key_to_bytes;
use crate::terminal::Terminal;

const PADDING: f32 = 7.0;
/// Extra space on the left, so there's a comfortable click target *before* the
/// first column — it was fiddly to start a selection on the very first character
/// when the cell sat right against the pane edge. Clicks in this gutter map to
/// column 0 (see `Grid::point_at`), so a drag that begins here grabs the first
/// character cleanly.
const LEFT_PADDING: f32 = 12.0;

/// Draws a [`Terminal`] filling the available space and feeds it keyboard and mouse input.
///
/// Copy/paste: selecting text copies it; Ctrl+Shift+C / Ctrl+Shift+V also work,
/// right or middle click pastes, and so does the configurable paste shortcut
/// (Shift+Insert by default). Files dropped onto the terminal type their paths.
pub struct TerminalView<'a> {
    terminal: &'a mut Terminal,
    font: FontId,
    interactive: bool,
    paste_shortcut: Option<KeyboardShortcut>,
    search: Option<SearchQuery>,
    highlights: &'a [(regex::Regex, Color32)],
    palette: Option<&'a Palette>,
    transparent: bool,
}

/// A find query to highlight on the terminal's visible screen.
#[derive(Clone)]
pub struct SearchQuery {
    pub needle: String,
    pub case_sensitive: bool,
}

/// Translucent marker drawn over search matches.
const SEARCH_HIGHLIGHT: Color32 = Color32::from_rgba_premultiplied(120, 110, 0, 110);

/// Maps between screen positions and terminal cells.
struct Grid {
    origin: Pos2,
    cell: Vec2,
    cols: usize,
    rows: usize,
}

impl Grid {
    fn cell_rect(&self, row: i32, col: usize, width: usize) -> Rect {
        let min = self.origin + vec2(col as f32 * self.cell.x, row as f32 * self.cell.y);
        Rect::from_min_size(min, vec2(self.cell.x * width as f32, self.cell.y))
    }

    fn point_at(&self, pos: Pos2, display_offset: usize) -> (Point, Side) {
        let rel = pos - self.origin;
        let x = (rel.x / self.cell.x).max(0.0);
        let col = (x as usize).min(self.cols - 1);
        let side = if x.fract() < 0.5 { Side::Left } else { Side::Right };
        let row = ((rel.y / self.cell.y).floor() as i32).clamp(0, self.rows as i32 - 1);
        (Point::new(Line(row - display_offset as i32), Column(col)), side)
    }
}

impl<'a> TerminalView<'a> {
    pub fn new(terminal: &'a mut Terminal) -> Self {
        Self {
            terminal,
            font: FontId::monospace(14.0),
            interactive: true,
            paste_shortcut: None,
            search: None,
            highlights: &[],
            palette: None,
            transparent: false,
        }
    }

    /// Default colors (the app's theme). Programs can still override them.
    pub fn palette(mut self, palette: &'a Palette) -> Self {
        self.palette = Some(palette);
        self
    }

    /// Don't paint the background color, so whatever the caller drew under
    /// the terminal (e.g. a background image) shows through. Cells with an
    /// explicit background color are still painted.
    pub fn transparent_background(mut self, transparent: bool) -> Self {
        self.transparent = transparent;
        self
    }

    /// Font family to draw with (must be registered with egui).
    pub fn font_family(mut self, family: egui::FontFamily) -> Self {
        self.font.family = family;
        self
    }

    /// An extra shortcut that pastes the clipboard (e.g. Shift+Insert).
    pub fn paste_shortcut(mut self, shortcut: Option<KeyboardShortcut>) -> Self {
        self.paste_shortcut = shortcut;
        self
    }

    /// Sets regex highlight rules (pattern → color) applied to the output text.
    pub fn highlights(mut self, highlights: &'a [(regex::Regex, Color32)]) -> Self {
        self.highlights = highlights;
        self
    }

    pub fn font_size(mut self, size: f32) -> Self {
        self.font.size = size;
        self
    }

    /// Highlights occurrences of a find query on the visible screen.
    pub fn search(mut self, search: Option<SearchQuery>) -> Self {
        self.search = search;
        self
    }

    /// When `false` (e.g. a modal dialog is open), the terminal won't take focus
    /// or accept keyboard/mouse input, so keystrokes can't leak to the session.
    pub fn interactive(mut self, interactive: bool) -> Self {
        self.interactive = interactive;
        self
    }

    pub fn show(self, ui: &mut Ui) -> Response {
        let Self { terminal: t, font, interactive, paste_shortcut, search, highlights, palette, transparent } = self;
        if let Some(p) = palette
            && t.palette != *p
        {
            t.palette = p.clone();
        }
        t.process(ui.ctx());

        let rect = ui.available_rect_before_wrap();
        let id = Id::unique(("wazowski-terminal", t.id()));
        let sense = if interactive { Sense::click_and_drag() } else { Sense::hover() };
        let response = ui.interact(rect, id, sense);
        ui.advance_cursor_after_rect(rect);

        let cell = ui.fonts_mut(|f| vec2(f.glyph_width(&font, 'M'), f.row_height(&font)));
        let inner = Rect::from_min_max(
            pos2(rect.left() + LEFT_PADDING, rect.top() + PADDING),
            pos2(rect.right() - PADDING, rect.bottom() - PADDING),
        );
        let cols = ((inner.width() / cell.x).floor() as usize).max(2);
        let rows = ((inner.height() / cell.y).floor() as usize).max(1);
        t.resize(TermSize {
            cols: cols as u16,
            rows: rows as u16,
            cell_width: cell.x.round() as u16,
            cell_height: cell.y.round() as u16,
        });
        let grid = Grid { origin: inner.min, cell, cols, rows };

        // While non-interactive (a dialog is up), give up focus so input goes to
        // the dialog, not the remote session.
        if !interactive {
            if response.has_focus() {
                response.surrender_focus();
            }
            paint(ui, t, rect, &grid, &font, false, transparent, search.as_ref(), highlights);
            return response;
        }

        if response.clicked() || response.drag_started() || ui.memory(|m| m.focused().is_none()) {
            response.request_focus();
        }
        let focused = response.has_focus();
        if focused {
            ui.memory_mut(|m| {
                m.set_focus_lock_filter(
                    id,
                    EventFilter { tab: true, horizontal_arrows: true, vertical_arrows: true, escape: true },
                )
            });
            handle_keyboard(ui, t, paste_shortcut);
        }
        handle_mouse(ui, t, &response, &grid);
        if response.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::Text);
        }
        let drop_hover = handle_file_drop(ui, t, rect, focused, &response);

        paint(ui, t, rect, &grid, &font, focused, transparent, search.as_ref(), highlights);
        if drop_hover {
            let color = ui.visuals().selection.stroke.color;
            ui.painter().rect_stroke(rect.shrink(1.0), 2.0, Stroke::new(2.0, color), StrokeKind::Inside);
        }
        response
    }
}

/// Types the paths of files dropped onto this terminal (quoted for a shell,
/// space-separated, with a trailing space so drops can be chained). Returns
/// whether files are currently being dragged over it, to draw a drop outline.
///
/// The target is the terminal under the pointer; if the pointer position is
/// unknown (some platforms don't report it during a drag), the focused one.
fn handle_file_drop(ui: &Ui, t: &mut Terminal, rect: Rect, focused: bool, response: &Response) -> bool {
    let (dropped, hovering, pointer) = ui.input(|i| {
        (
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_string_lossy().into_owned())
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>(),
            !i.raw.hovered_files.is_empty(),
            i.pointer.latest_pos(),
        )
    });
    let over = match pointer {
        Some(p) => rect.contains(p),
        None => focused,
    };
    if !over {
        return false;
    }
    if !dropped.is_empty() {
        let mut text = dropped.iter().map(|p| shell_quote(p)).collect::<Vec<_>>().join(" ");
        text.push(' ');
        t.paste(&text);
        response.request_focus();
    }
    hovering
}

/// Quotes a path for the shell if it has anything beyond plain path characters:
/// POSIX single quotes on Unix, double quotes on Windows.
fn shell_quote(path: &str) -> String {
    let plain = |c: char| {
        c.is_ascii_alphanumeric() || "_-./:+=@,%~".contains(c) || (cfg!(windows) && c == '\\')
    };
    if !path.is_empty() && path.chars().all(plain) {
        path.to_owned()
    } else if cfg!(windows) {
        format!("\"{path}\"")
    } else {
        format!("'{}'", path.replace('\'', r"'\''"))
    }
}

fn handle_keyboard(ui: &Ui, t: &mut Terminal, paste_shortcut: Option<KeyboardShortcut>) {
    let (events, mods) = ui.input(|i| (i.events.clone(), i.modifiers));
    let app_cursor = t.term.mode().contains(TermMode::APP_CURSOR);

    for event in events {
        match event {
            egui::Event::Text(text) => {
                if mods.alt && !mods.ctrl {
                    t.input(format!("\x1b{text}").as_bytes());
                } else {
                    t.input(text.as_bytes());
                }
            }
            egui::Event::Ime(egui::ImeEvent::Commit(text)) => t.input(text.as_bytes()),
            egui::Event::Key { key, physical_key, pressed: true, modifiers, .. } => {
                // The paste shortcut asks the window system for the clipboard; it
                // arrives as an `Event::Paste` on a later frame (see below).
                if let Some(sc) = paste_shortcut
                    && (key == sc.logical_key || physical_key == Some(sc.logical_key))
                    && modifiers.matches_exact(sc.modifiers)
                {
                    t.paste_requested = true;
                    ui.ctx().send_viewport_cmd(ViewportCommand::RequestPaste);
                    continue;
                }
                if modifiers.shift && !modifiers.ctrl {
                    match key {
                        Key::PageUp => {
                            t.term.scroll_display(Scroll::PageUp);
                            continue;
                        }
                        Key::PageDown => {
                            t.term.scroll_display(Scroll::PageDown);
                            continue;
                        }
                        _ => {}
                    }
                }
                if let Some(bytes) = key_to_bytes(key, modifiers, app_cursor) {
                    t.input(&bytes);
                }
            }
            // egui turns Ctrl+C/X/V into clipboard events. In a terminal only the
            // shifted variants (or Cmd on macOS) mean copy/paste; plain Ctrl
            // must reach the program as a control character.
            egui::Event::Copy => {
                if mods.shift || mods.mac_cmd {
                    if let Some(text) = t.selection_text() {
                        ui.ctx().copy_text(text);
                    }
                } else {
                    t.input(b"\x03");
                }
            }
            egui::Event::Cut if !mods.mac_cmd => t.input(b"\x18"),
            egui::Event::Paste(text) => {
                if t.paste_requested || mods.shift || mods.mac_cmd {
                    t.paste_requested = false;
                    t.paste(&text);
                } else {
                    t.input(b"\x16");
                }
            }
            _ => {}
        }
    }
}

fn handle_mouse(ui: &Ui, t: &mut Terminal, response: &Response, grid: &Grid) {
    let offset = t.term.grid().display_offset();

    if let Some(pos) = response.interact_pointer_pos() {
        let (point, side) = grid.point_at(pos, offset);
        let select = |t: &mut Terminal, ty, side| {
            let mut selection = Selection::new(ty, point, side);
            selection.update(point, side);
            t.term.selection = Some(selection);
        };

        if response.triple_clicked() {
            select(t, SelectionType::Lines, side);
            copy_selection(ui, t);
        } else if response.double_clicked() {
            select(t, SelectionType::Semantic, side);
            copy_selection(ui, t);
        } else if response.drag_started_by(PointerButton::Primary) {
            // Anchor on where the button went *down*, not the current pointer: a
            // drag is only recognized after the pointer passes a small threshold,
            // so on a fast drag it has already moved several cells by this frame —
            // using the current position would start the selection late. Anchor on
            // the left edge of that cell (Side::Left) so the clicked character is
            // included rather than the next one (a Side::Right start shifts the
            // selection forward a column in alacritty), then extend to the pointer.
            let press = ui.input(|i| i.pointer.press_origin()).unwrap_or(pos);
            let (anchor, _) = grid.point_at(press, offset);
            let mut selection = Selection::new(SelectionType::Simple, anchor, Side::Left);
            selection.update(point, side);
            t.term.selection = Some(selection);
        } else if response.dragged_by(PointerButton::Primary) {
            if let Some(selection) = &mut t.term.selection {
                selection.update(point, side);
            }
        } else if response.clicked_by(PointerButton::Primary) {
            t.term.selection = None;
        }

        if response.drag_stopped_by(PointerButton::Primary) {
            copy_selection(ui, t);
        }
    }

    if response.secondary_clicked() || response.middle_clicked() {
        response.request_focus();
        t.paste_requested = true;
        ui.ctx().send_viewport_cmd(ViewportCommand::RequestPaste);
    }

    if response.hovered() {
        // Ctrl+wheel zooms the font instead of scrolling; report it to the app.
        let (zoom, lines): (f32, f32) = ui.input(|i| {
            let mut zoom = 0.0;
            let mut lines = 0.0;
            for e in &i.events {
                if let egui::Event::MouseWheel { unit, delta, modifiers, .. } = e {
                    if modifiers.ctrl || modifiers.command {
                        zoom += delta.y;
                    } else {
                        lines += match unit {
                            MouseWheelUnit::Point => delta.y / grid.cell.y,
                            MouseWheelUnit::Line => delta.y * 3.0,
                            MouseWheelUnit::Page => delta.y * grid.rows as f32,
                        };
                    }
                }
            }
            (zoom, lines)
        });
        if zoom != 0.0 {
            t.add_zoom(zoom);
        }
        if lines != 0.0 {
            t.scroll_remainder += lines;
            let lines = t.scroll_remainder.trunc() as i32;
            t.scroll_remainder -= lines as f32;
            if lines != 0 {
                scroll(t, lines);
            }
        }
    }
}

/// Scrolls the history, or in full-screen programs like `less` sends arrow keys instead.
fn scroll(t: &mut Terminal, lines: i32) {
    let mode = *t.term.mode();
    if mode.contains(TermMode::ALT_SCREEN | TermMode::ALTERNATE_SCROLL) {
        let key = if lines > 0 { Key::ArrowUp } else { Key::ArrowDown };
        let app_cursor = mode.contains(TermMode::APP_CURSOR);
        if let Some(bytes) = key_to_bytes(key, Modifiers::NONE, app_cursor) {
            t.write(&bytes.repeat(lines.unsigned_abs() as usize));
        }
    } else {
        t.term.scroll_display(Scroll::Delta(lines));
    }
}

fn copy_selection(ui: &Ui, t: &Terminal) {
    if let Some(text) = t.selection_text() {
        ui.ctx().copy_text(text);
    }
}

/// A stretch of same-colored ASCII text on one row, drawn as a single string.
/// Anything else is drawn one cell at a time so fallback-font glyphs can't
/// push the rest of the line out of alignment.
struct TextRun {
    pos: Pos2,
    row: i32,
    next_col: usize,
    color: Color32,
    ascii: bool,
    text: String,
}

/// Highlight-rule matches cached per distinct row text. Terminal output mostly
/// leaves rows unchanged between frames, so running every regex over every row
/// each frame (which happens on each output chunk and mouse move) is wasted;
/// with this, only new or changed rows are matched.
#[derive(Default)]
pub(crate) struct HighlightCache {
    /// Fingerprint of the rule set the cached spans were computed with.
    rules: u64,
    /// Row text → `(start char, char count, color)` spans, in rule order (later
    /// rules win where they overlap).
    rows: std::collections::HashMap<String, Vec<(usize, usize, Color32)>>,
}

impl HighlightCache {
    /// Bounds memory: a scrolling log produces endless distinct rows.
    const MAX_ROWS: usize = 4096;

    fn spans(&mut self, text: String, rules: &[(regex::Regex, Color32)]) -> &[(usize, usize, Color32)] {
        let fingerprint = rules_fingerprint(rules);
        if fingerprint != self.rules || self.rows.len() >= Self::MAX_ROWS {
            self.rows.clear();
            self.rules = fingerprint;
        }
        self.rows.entry(text).or_insert_with_key(|text| highlight_spans(text, rules))
    }
}

fn rules_fingerprint(rules: &[(regex::Regex, Color32)]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for (re, color) in rules {
        re.as_str().hash(&mut h);
        color.to_array().hash(&mut h);
    }
    h.finish()
}

/// Runs every rule over one row's text; spans are in chars (= cells), not bytes.
fn highlight_spans(text: &str, rules: &[(regex::Regex, Color32)]) -> Vec<(usize, usize, Color32)> {
    let mut spans = Vec::new();
    for (re, color) in rules {
        for m in re.find_iter(text) {
            let start = text[..m.start()].chars().count();
            let len = text[m.start()..m.end()].chars().count();
            spans.push((start, len, *color));
        }
    }
    spans
}

#[allow(clippy::too_many_arguments)]
fn paint(
    ui: &Ui,
    t: &mut Terminal,
    rect: Rect,
    grid: &Grid,
    font: &FontId,
    focused: bool,
    transparent: bool,
    search: Option<&SearchQuery>,
    highlights: &[(regex::Regex, Color32)],
) {
    let painter = ui.painter_at(rect);
    let highlight_cache = &mut t.highlight_cache;
    let palette = &t.palette;
    if !transparent {
        painter.rect_filled(rect, 0.0, palette.background);
    }

    let content = t.term.renderable_content();
    let colors = content.colors;
    let offset = content.display_offset as i32;
    let selection = content.selection;
    let cursor = content.cursor;
    let cursor_row = cursor.point.line.0 + offset;
    let cursor_col = cursor.point.column.0;
    let cursor_color = palette.resolve(Color::Named(NamedColor::Cursor), colors);
    let block_cursor = focused && cursor.shape == CursorShape::Block;

    // Collect the visible cells so we can build per-row text (for search and
    // highlight matching) before painting.
    let cells: Vec<_> = content.display_iter.collect();

    // Per visible row, the (column, char) of each non-spacer cell.
    let searching = search.is_some_and(|q| !q.needle.is_empty());
    let want_rows = searching || !highlights.is_empty();
    let mut row_chars: Vec<Vec<(usize, char)>> =
        if want_rows { vec![Vec::new(); grid.rows] } else { Vec::new() };
    if want_rows {
        for indexed in &cells {
            if indexed.cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                continue;
            }
            let row = indexed.point.line.0 + offset;
            let col = indexed.point.column.0;
            if row >= 0
                && let Some(r) = row_chars.get_mut(row as usize)
            {
                r.push((col, indexed.cell.c));
            }
        }
    }

    // Highlight foreground overrides, one slot per visible cell (row-major).
    let mut highlight_fg: Vec<Option<Color32>> = Vec::new();
    if !highlights.is_empty() {
        highlight_fg = vec![None; grid.rows.saturating_mul(grid.cols).min(1 << 22)];
        for (ri, cols) in row_chars.iter().enumerate() {
            let text: String = cols.iter().map(|(_, c)| *c).collect();
            for &(start, len, color) in highlight_cache.spans(text, highlights) {
                for (col, _) in cols.iter().skip(start).take(len) {
                    if *col < grid.cols
                        && let Some(i) = ri.checked_mul(grid.cols).and_then(|i| i.checked_add(*col))
                        && let Some(slot) = highlight_fg.get_mut(i)
                    {
                        *slot = Some(color);
                    }
                }
            }
        }
    }

    let mut backgrounds = Vec::new();
    let mut lines = Vec::new();
    let mut runs: Vec<TextRun> = Vec::new();

    for indexed in &cells {
        let cell = indexed.cell;
        let flags = cell.flags;
        if flags.contains(Flags::WIDE_CHAR_SPACER) {
            continue;
        }
        let row = indexed.point.line.0 + offset;
        let col = indexed.point.column.0;

        let mut fg = foreground(cell, palette, colors);
        let mut bg = palette.resolve(cell.bg, colors);
        if flags.contains(Flags::INVERSE) {
            std::mem::swap(&mut fg, &mut bg);
        }
        // Checked math: the slot index must never overflow, even for a degenerate
        // grid (e.g. no font loaded yet, where the column count saturates).
        if !highlight_fg.is_empty()
            && let Ok(row) = usize::try_from(row)
            && let Some(slot) = row.checked_mul(grid.cols).and_then(|i| i.checked_add(col))
            && let Some(Some(color)) = highlight_fg.get(slot)
        {
            fg = *color;
        }
        if selection.is_some_and(|s| s.contains(indexed.point)) {
            bg = palette.selection;
        }
        if block_cursor && row == cursor_row && col == cursor_col {
            bg = cursor_color;
            fg = palette.background;
        }
        if flags.contains(Flags::HIDDEN) {
            fg = bg;
        }

        let width = if flags.contains(Flags::WIDE_CHAR) { 2 } else { 1 };
        let cell_rect = grid.cell_rect(row, col, width);
        if bg != palette.background {
            backgrounds.push((cell_rect, bg));
        }
        if flags.intersects(Flags::ALL_UNDERLINES) {
            let y = cell_rect.bottom() - 1.0;
            lines.push(([pos2(cell_rect.left(), y), pos2(cell_rect.right(), y)], fg));
        }
        if flags.contains(Flags::STRIKEOUT) {
            let y = cell_rect.center().y;
            lines.push(([pos2(cell_rect.left(), y), pos2(cell_rect.right(), y)], fg));
        }

        let zerowidth = cell.zerowidth().unwrap_or_default();
        let ascii = cell.c.is_ascii() && zerowidth.is_empty() && width == 1;
        let extends = runs.last().is_some_and(|run| {
            run.ascii && ascii && run.row == row && run.next_col == col && run.color == fg
        });
        if !extends {
            runs.push(TextRun {
                pos: cell_rect.min,
                row,
                next_col: col,
                color: fg,
                ascii,
                text: String::new(),
            });
        }
        let run = runs.last_mut().expect("a run was just pushed");
        run.text.push(cell.c);
        run.text.extend(zerowidth);
        run.next_col = col + width;
    }

    for (rect, color) in backgrounds {
        painter.rect_filled(rect, 0.0, color);
    }
    for run in runs {
        if !run.text.trim().is_empty() {
            painter.text(run.pos, Align2::LEFT_TOP, run.text, font.clone(), run.color);
        }
    }
    for (points, color) in lines {
        painter.line_segment(points, Stroke::new(1.0, color));
    }

    if let Some(query) = search.filter(|_| searching) {
        paint_search(&painter, grid, &row_chars, query);
    }

    if cursor.shape != CursorShape::Hidden && (0..grid.rows as i32).contains(&cursor_row) {
        let rect = grid.cell_rect(cursor_row, cursor_col, 1);
        match cursor.shape {
            CursorShape::Block if focused => {}
            CursorShape::Beam => {
                painter.rect_filled(Rect::from_min_size(rect.min, vec2(2.0, rect.height())), 0.0, cursor_color);
            }
            CursorShape::Underline => {
                let bar = Rect::from_min_max(rect.left_bottom() - vec2(0.0, 2.0), rect.right_bottom());
                painter.rect_filled(bar, 0.0, cursor_color);
            }
            _ => {
                painter.rect_stroke(rect, 0.0, Stroke::new(1.0, cursor_color), StrokeKind::Inside);
            }
        }
    }
}

/// Draws a highlight over every occurrence of the find query on each visible row.
fn paint_search(
    painter: &egui::Painter,
    grid: &Grid,
    row_chars: &[Vec<(usize, char)>],
    query: &SearchQuery,
) {
    let needle = if query.case_sensitive { query.needle.clone() } else { query.needle.to_lowercase() };
    for (row, cells) in row_chars.iter().enumerate() {
        let text: String = cells.iter().map(|(_, c)| *c).collect();
        let hay = if query.case_sensitive { text.clone() } else { text.to_lowercase() };
        let chars: Vec<char> = hay.chars().collect();
        let needle_chars: Vec<char> = needle.chars().collect();
        // Skip rows where lowercasing changed the char count (column mapping
        // would be off); matching stays correct for the common ASCII case.
        if needle_chars.is_empty() || chars.len() != cells.len() || chars.len() < needle_chars.len()
        {
            continue;
        }
        let mut i = 0;
        while i + needle_chars.len() <= chars.len() {
            if chars[i..i + needle_chars.len()] == needle_chars[..] {
                let start_col = cells[i].0;
                let end_col = cells[i + needle_chars.len() - 1].0;
                let rect = grid.cell_rect(row as i32, start_col, end_col - start_col + 1);
                painter.rect_filled(rect, 2.0, SEARCH_HIGHLIGHT);
                i += needle_chars.len();
            } else {
                i += 1;
            }
        }
    }
}

/// Foreground color of a cell, applying the xterm "bold is bright" convention and dimming.
fn foreground(cell: &Cell, palette: &Palette, colors: &Colors) -> Color32 {
    let bold = cell.flags.contains(Flags::BOLD);
    let color = match cell.fg {
        Color::Named(name) if bold && (name as usize) < 8 => Color::Indexed(name as u8 + 8),
        Color::Indexed(i) if bold && i < 8 => Color::Indexed(i + 8),
        other => other,
    };
    let fg = palette.resolve(color, colors);
    if cell.flags.contains(Flags::DIM) { dim(fg) } else { fg }
}

#[cfg(test)]
mod tests {
    use egui::{
        Color32, Event, Key, KeyboardShortcut, Modifiers, RawInput, Rect, ViewportCommand, pos2,
        vec2,
    };

    use super::{HighlightCache, TerminalView, shell_quote};
    use crate::terminal::tests::fake_terminal;

    /// Runs one frame with the terminal focused-on-show and the given events.
    fn frame(
        ctx: &egui::Context,
        term: &mut crate::Terminal,
        events: Vec<Event>,
        sc: KeyboardShortcut,
    ) -> Vec<ViewportCommand> {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(800.0, 600.0))),
            events,
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| {
            TerminalView::new(term).paste_shortcut(Some(sc)).show(ui);
        });
        out.textures_delta.clear();
        out.viewport_output.values().flat_map(|v| v.commands.clone()).collect()
    }

    #[test]
    fn paste_shortcut_requests_the_clipboard_instead_of_sending_the_key() {
        let (mut term, _tx, written) = fake_terminal();
        let ctx = egui::Context::default();
        let sc = KeyboardShortcut::new(Modifiers::SHIFT, Key::Insert);
        // First frame takes focus; the second delivers Shift+Insert.
        frame(&ctx, &mut term, Vec::new(), sc);
        let key = Event::Key {
            key: Key::Insert,
            physical_key: Some(Key::Insert),
            pressed: true,
            repeat: false,
            modifiers: Modifiers::SHIFT,
        };
        let cmds = frame(&ctx, &mut term, vec![key], sc);
        assert!(cmds.contains(&ViewportCommand::RequestPaste), "paste not requested: {cmds:?}");
        assert!(written.lock().unwrap().is_empty(), "key leaked to the session");
        // The clipboard arrives as a Paste event and is typed in.
        frame(&ctx, &mut term, vec![Event::Paste("hello".into())], sc);
        assert_eq!(written.lock().unwrap().as_slice(), b"hello");
    }

    #[test]
    fn plain_paths_are_left_alone() {
        assert_eq!(shell_quote("/home/me/file.txt"), "/home/me/file.txt");
        assert_eq!(shell_quote("~/a-b_c+d@e,f%g=h"), "~/a-b_c+d@e,f%g=h");
    }

    #[cfg(not(windows))]
    #[test]
    fn unix_paths_with_specials_are_single_quoted() {
        assert_eq!(shell_quote("/tmp/my file"), "'/tmp/my file'");
        assert_eq!(shell_quote("/tmp/it's"), r"'/tmp/it'\''s'");
        assert_eq!(shell_quote("/tmp/$HOME"), "'/tmp/$HOME'");
    }

    #[cfg(windows)]
    #[test]
    fn windows_paths_with_spaces_are_double_quoted() {
        assert_eq!(shell_quote(r"C:\Users\me\file.txt"), r"C:\Users\me\file.txt");
        assert_eq!(shell_quote(r"C:\Program Files\x"), r#""C:\Program Files\x""#);
    }

    #[test]
    fn highlight_cache_reuses_rows_and_resets_on_rule_change() {
        let red = Color32::RED;
        let rules = vec![(regex::Regex::new("(?i)error").unwrap(), red)];
        let mut cache = HighlightCache::default();
        // Spans are in chars: "é" is two bytes but one cell.
        assert_eq!(cache.spans("é ERROR x".into(), &rules), &[(2, 5, red)]);
        assert_eq!(cache.rows.len(), 1);
        cache.spans("é ERROR x".into(), &rules);
        assert_eq!(cache.rows.len(), 1, "same text must hit the cache");
        // Editing the rules invalidates every cached row.
        let green = Color32::GREEN;
        let edited = vec![(regex::Regex::new("x").unwrap(), green)];
        assert_eq!(cache.spans("é ERROR x".into(), &edited), &[(8, 1, green)]);
        assert_eq!(cache.rows.len(), 1);
    }
}
