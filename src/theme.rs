use ratatui::style::{Color, Style};

pub type Rgb = (u8, u8, u8);

pub const BG: Rgb = (0x0A, 0x0A, 0x0C);
pub const ACCENT: Rgb = (0x9D, 0x6B, 0xFF); // violet
pub const LILAC: Rgb = (0xD6, 0xB8, 0xFF);
pub const TEXT: Rgb = (0xE8, 0xE8, 0xEE);
// Palette non utilisée par l'UI actuelle (pas d'écran n'affiche encore de statut
// OK/erreur coloré distinct du thème principal) — gardées pour un futur usage,
// documentées mortes dans AUDIT.md plutôt que supprimées.
#[allow(dead_code)]
pub const MUTED: Rgb = (0x4A, 0x4A, 0x55);
#[allow(dead_code)]
pub const OK: Rgb = (0x7B, 0xE3, 0x8B);
#[allow(dead_code)]
pub const ERR: Rgb = (0xFF, 0x6B, 0x6B);

pub fn col(c: Rgb) -> Color {
    Color::Rgb(c.0, c.1, c.2)
}

pub fn fg(c: Rgb) -> Style {
    Style::new().fg(col(c))
}

pub fn lerp(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    let m = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    (m(a.0, b.0), m(a.1, b.1), m(a.2, b.2))
}