//! Validation SendGrid

pub async fn validate(value: &str) -> Option<super::ValidationResult> {
    let bearer = format!("Bearer {value}");
    super::http::probe("https://api.sendgrid.com/v3/scopes", &[("Authorization", &bearer)]).await
}
