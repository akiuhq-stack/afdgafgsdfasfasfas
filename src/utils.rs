//! Utilitaires partagés

use std::time::Duration;

/// Formate une durée en texte lisible
pub fn fmt_duration(d: Duration) -> String {
    let secs = d.as_secs_f64();
    if secs < 1.0 {
        format!("{} ms", d.as_millis())
    } else if secs < 60.0 {
        format!("{secs:.2} s")
    } else {
        let total = d.as_secs();
        format!("{} min {:02} s", total / 60, total % 60)
    }
}

/// Formate un nombre avec des séparateurs de milliers. Jamais appelé par l'UI
/// actuelle (`ui.rs` affiche les compteurs bruts) — gardé pour un futur affichage
/// plus lisible, documenté mort dans AUDIT.md.
#[allow(dead_code)]
pub fn fmt_thousands(n: u64) -> String {
    let digits = n.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push('\u{00A0}');
        }
        out.push(ch);
    }
    out
}

/// Formate un taux. Jamais appelé (`ui.rs::draw_scanning` affiche `{:.1} req/s` en
/// brut) — documenté mort dans AUDIT.md.
#[allow(dead_code)]
pub fn fmt_rate(v: f64, unit: &str) -> String {
    if v >= 1_000_000.0 {
        format!("{:.1} M {unit}", v / 1_000_000.0)
    } else if v >= 1_000.0 {
        format!("{:.1} k {unit}", v / 1_000.0)
    } else {
        format!("{v:.0} {unit}")
    }
}

/// Formate une taille en bytes. Jamais appelé — documenté mort dans AUDIT.md.
#[allow(dead_code)]
pub fn fmt_size(b: u64) -> String {
    const MIB: f64 = 1_048_576.0;
    let f = b as f64;
    if b < 1024 {
        format!("{b} o")
    } else if f < MIB {
        format!("{:.1} Kio", f / 1024.0)
    } else if f < MIB * 1024.0 {
        format!("{:.1} Mio", f / MIB)
    } else {
        format!("{:.2} Gio", f / (MIB * 1024.0))
    }
}
