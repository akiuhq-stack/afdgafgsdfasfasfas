//! Gestion Retry-After pour 429 et 503

use std::time::Duration;

pub fn parse(headers: &wreq::header::HeaderMap) -> Option<Duration> {
    let raw = headers.get("retry-after")?.to_str().ok()?.trim();
    let secs: u64 = raw.parse().ok()?;
    // Plafonner à 10s au lieu de 300s pour éviter de bloquer les permits trop longtemps
    Some(Duration::from_secs(secs.min(10)))
}
