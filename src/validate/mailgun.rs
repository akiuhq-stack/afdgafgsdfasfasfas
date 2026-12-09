//! Validation Mailgun — valeur format key:domain

pub async fn validate(value: &str) -> Option<super::ValidationResult> {
    let (key, _domain) = value.split_once(':')?;
    let auth = super::http::basic("api", key);
    super::http::probe("https://api.mailgun.net/v3/domains", &[("Authorization", &auth)]).await
}
