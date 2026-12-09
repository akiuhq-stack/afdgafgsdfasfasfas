//! Validation Resend

pub async fn validate(value: &str) -> Option<super::ValidationResult> {
    let bearer = format!("Bearer {value}");
    super::http::probe("https://api.resend.com/domains", &[("Authorization", &bearer)]).await
}
