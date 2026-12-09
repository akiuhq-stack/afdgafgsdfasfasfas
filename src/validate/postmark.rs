//! Validation Postmark

pub async fn validate(value: &str) -> Option<super::ValidationResult> {
    super::http::probe(
        "https://api.postmarkapp.com/server",
        &[("X-Postmark-Server-Token", value)],
    )
    .await
}
