//! Validation Brevo (Sendinblue)

pub async fn validate(value: &str) -> Option<super::ValidationResult> {
    super::http::probe("https://api.brevo.com/v3/account", &[("api-key", value)]).await
}
