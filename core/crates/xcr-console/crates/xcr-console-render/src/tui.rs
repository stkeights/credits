// SPDX-License-Identifier: AGPL-3.0-only
//! Zero-dependency Ratatui-inspired immediate-mode layout, styling, and widget engine
//! (`#![forbid(unsafe_code)]`) rendering directly onto [`crate::Canvas`].

mod layout;
mod style;
mod widget;

pub use layout::{Constraint, Direction, Layout, Margin};
pub use style::{Alignment, Modifier, Style};
pub use widget::{
    Block, BorderType, Borders, Clear, Gauge, List, ListState, Paragraph, Sparkline,
    StatefulWidget, Table, TableState, Tabs, Widget,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::backdrop::BackdropCache;
    use crate::canvas::{Canvas, Rect};
    use crate::palette::{Mode, PRIMARY, SUCCESS, SURFACE, TEXT, WHITE};

    #[test]
    fn layout_solves_length_percentage_ratio_min_max_fill_with_margin_and_spacing() {
        let area = Rect::new(0, 0, 100, 30);
        let rows = Layout::vertical([
            Constraint::Length(3),
            Constraint::Fill(1),
            Constraint::Length(1),
        ])
        .margin(1)
        .spacing(1)
        .split(area);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], Rect::new(1, 1, 98, 3));
        assert_eq!(rows[1], Rect::new(1, 5, 98, 22));
        assert_eq!(rows[2], Rect::new(1, 28, 98, 1));

        let cols = Layout::horizontal([
            Constraint::Percentage(25),
            Constraint::Ratio(1, 4),
            Constraint::Min(10),
            Constraint::Max(20),
            Constraint::Fill(2),
        ])
        .split(Rect::new(0, 0, 100, 10));
        let total_w: usize = cols.iter().map(|r| r.w).sum();
        assert_eq!(total_w, 100);
        assert_eq!(cols[0].w, 25);
        assert_eq!(cols[1].w, 25);
        assert!(cols[2].w >= 10);
        assert!(cols[3].w <= 20);
        assert!(cols[4].w > cols[2].w.saturating_sub(10));

        // Zero-area inputs never panic or overflow.
        let empty = Layout::vertical([Constraint::Fill(1), Constraint::Length(5)])
            .split(Rect::new(0, 0, 0, 0));
        assert_eq!(empty.len(), 2);
        assert!(empty.iter().all(|r| r.is_empty()));
    }

    #[test]
    fn block_tabs_paragraph_list_table_gauge_and_sparkline_render_cleanly() {
        let mut cache = BackdropCache::new();
        let mut canvas = Canvas::with_backdrop(80, 24, 80, &mut cache, None);
        let areas = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(5),
            Constraint::Length(6),
            Constraint::Length(5),
            Constraint::Length(3),
            Constraint::Fill(1),
        ])
        .split(Rect::new(0, 0, 80, 24));

        canvas.render_widget(
            Tabs::new(vec!["Wallet", "Miner & Node"])
                .select(1)
                .highlight_style(Style::new().fg(WHITE).bg(PRIMARY).bold()),
            areas[0],
        );

        let block = Block::bordered()
            .title("Overview")
            .border_type(BorderType::Rounded)
            .style(Style::new().fg(TEXT).bg(SURFACE));
        canvas.render_widget(
            Paragraph::new("Credits console running in native zero-dep container.")
                .wrap(true)
                .alignment(Alignment::Center)
                .block(block),
            areas[1],
        );

        let mut list_state = ListState::with_selected(Some(3));
        canvas.render_stateful_widget(
            List::new(["Start", "Stop", "Logs", "Network", "Quit"])
                .block(Block::bordered().title("Actions")),
            areas[2],
            &mut list_state,
        );
        assert_eq!(list_state.selected(), Some(3));

        let mut table_state = TableState::with_selected(Some(0));
        canvas.render_stateful_widget(
            Table::new(
                vec![
                    vec!["Epoch".into(), "285".into()],
                    vec!["Miners".into(), "15".into()],
                ],
                [Constraint::Length(12), Constraint::Fill(1)],
            )
            .header(vec!["Metric".into(), "Value".into()])
            .block(Block::bordered().title("Telemetry")),
            areas[3],
            &mut table_state,
        );

        canvas.render_widget(
            Gauge::new()
                .percent(75)
                .label("Sync 75%")
                .gauge_style(Style::new().fg(SUCCESS))
                .block(Block::bordered().title("Progress")),
            areas[4],
        );

        canvas.render_widget(
            Sparkline::new(&[1, 3, 2, 7, 5, 9, 10])
                .block(Block::bordered().title("Pulse")),
            areas[5],
        );

        let plain = canvas.render_full(Mode::Plain, None);
        assert!(plain.contains("Wallet"), "{plain}");
        assert!(plain.contains("Miner & Node"), "{plain}");
        assert!(plain.contains("Overview"), "{plain}");
        assert!(plain.contains("▸ Network"), "{plain}");
        assert!(plain.contains("Telemetry"), "{plain}");
        assert!(plain.contains("285"), "{plain}");
        assert!(plain.contains("Sync 75%"), "{plain}");
        assert!(plain.contains("Pulse"), "{plain}");
        assert!(plain.contains('█'), "{plain}");
    }
}
