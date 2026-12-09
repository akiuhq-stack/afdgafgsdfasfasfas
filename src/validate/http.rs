//! Helpers HTTP partagés pour validation

use std::time::Duration;

pub async fn probe(url: &str, headers: &[(&str, &str)]) -> Option<super::ValidationResult> {
    let mut req = wreq::Client::new().get(url);
    for (key, value) in headers {
        req = req.header(*key, *value);
    }
    let resp = tokio::time::timeout(Duration::from_secs(8), req.send())
        .await
        .ok()?
        .ok()?;
    Some(match resp.status().as_u16() {
        200..=299 => super::ValidationResult::new(true, "HTTP probe successful".to_string(), serde_json::Value::Null),
        401 | 403 | 404 => super::ValidationResult::new(false, "refuse".to_string(), serde_json::Value::Null),
        429 => super::ValidationResult::new(false, "inconclusive".to_string(), serde_json::Value::Null),
        code if code >= 500 => super::ValidationResult::new(false, "inconclusive".to_string(), serde_json::Value::Null),
        _ => super::ValidationResult::new(false, "refuse".to_string(), serde_json::Value::Null),
    })
}

pub fn basic(user: &str, pass: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
    )
}
