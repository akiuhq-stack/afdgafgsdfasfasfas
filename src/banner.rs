use ratatui::text::{Line, Span};

use crate::theme::{self, lerp};

const GLYPHS: [[&str; 6]; 6] = [
    [r" __  __ ", r"|  \/  |", r"| \  / |", r"| |\/| |", r"| |  | |", r"|_|  |_|"],
    [r"  ____  ", r" / __ \ ", r"| |  | |", r"| |  | |", r"| |__| |", r" \____/ "],
    [r" _____  ", r"|  __ \ ", r"| |__) |", r"|  _  / ", r"| | \ \ ", r"|_|  \_\"],
    [r" _____ ", r"|_   _|", r"  | |  ", r"  | |  ", r" _| |_ ", r"|_____|"],
    [r" _______ ", r"|__   __|", r"   | |   ", r"   | |   ", r"   | |   ", r"   |_|   "],
    [r" ______", r"|___  /", r"   / / ", r"  / /  ", r" / /__ ", r"/_____|"],
];

fn glow(pos: f32, t: f32, width: f32) -> f32 {
    let period = width + 24.0;
    let center = (t * 26.0) % period - 12.0;
    let d = pos - center;
    (-(d * d) / 32.0).exp()
}

pub fn art() -> Vec<Vec<char>> {
    let mut rows: Vec<Vec<char>> = (0..6)
        .map(|r| {
            GLYPHS
                .iter()
                .flat_map(|g| g.get(r).copied().unwrap_or_default().chars())
                .collect()
        })
        .collect();
    let max = rows.iter().map(Vec::len).max().unwrap_or(0);
    for r in &mut rows {
        r.resize(max, ' ');
    }
    rows
}

pub fn banner_lines(rows: &[Vec<char>], t: f32, fade: f32) -> Vec<Line<'static>> {
    let w = rows.first().map_or(0, Vec::len) as f32;
    rows.iter()
        .enumerate()
        .map(|(y, row)| {
            let spans: Vec<Span<'static>> = row
                .iter()
                .enumerate()
                .map(|(x, &ch)| {
                    if ch == ' ' {
                        return Span::raw(" ");
                    }
                    let pos = x as f32 + y as f32 * 1.5;
                    let base = lerp(theme::ACCENT, theme::LILAC, pos / (w + 8.0));
                    let lit = lerp(base, theme::TEXT, glow(pos, t, w) * 0.85);
                    Span::styled(ch.to_string(), theme::fg(lerp(theme::BG, lit, fade)))
                })
                .collect();
            Line::from(spans)
        })
        .collect()
}

pub fn small_banner(t: f32) -> Line<'static> {
    let letters = ["M", "O", "R", "I", "T", "Z"];
    let mut spans = Vec::new();
    for (i, l) in letters.iter().enumerate() {
        let base = lerp(theme::ACCENT, theme::LILAC, i as f32 / 5.0);
        let lit = lerp(base, theme::TEXT, glow(i as f32 * 3.0, t, 18.0) * 0.85);
        spans.push(Span::styled(*l, theme::fg(lit)));
        if i < 5 {
            spans.push(Span::raw("  "));
        }
    }
    Line::from(spans)
}