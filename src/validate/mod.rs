//! Validation de secrets — stack mail uniquement

use crate::types::{Finding, ValidationResult};

mod http;
pub mod aws;
pub mod brevo;
pub mod mailgun;
pub mod mandrill;
pub mod postmark;
pub mod resend;
pub mod sendgrid;
pub mod sparkpost;
pub mod smtp;

const VALIDABLE: &[&str] = &[
    "SMTP_CONFIG",
    "AWS",          // Famille émise par extract_aws_pairs
    "AWS_KEY",
    "SENDGRID_KEY",
    "MAILGUN_KEY",
    "BREVO_KEY",
    "RESEND_KEY",
    "POSTMARK_KEY",
    "MANDRILL_KEY",
    "SPARKPOST_KEY",
    "JOOMLA_CONFIG",
    "CLOUD_METADATA",
];

pub fn should_validate(finding: &Finding) -> bool {
    VALIDABLE.contains(&finding.secret.family.as_str()) && !finding.secret.value.is_empty()
}

pub async fn validate_finding(finding: &Finding) -> Option<ValidationResult> {
    match finding.secret.family.as_str() {
        "SMTP_CONFIG" => {
            // Format: host:port:user:pass OU host::user:pass (port=587 par défaut)
            smtp::validate(&finding.secret.value).await
        }
        "AWS_KEY" | "AWS" | "AWS_SECRET" => aws::validate(&finding.secret.value).await,
        "SENDGRID_KEY" => sendgrid::validate(&finding.secret.value).await,
        "MAILGUN_KEY" => mailgun::validate(&finding.secret.value).await,
        "BREVO_KEY" => brevo::validate(&finding.secret.value).await,
        "RESEND_KEY" => resend::validate(&finding.secret.value).await,
        "POSTMARK_KEY" => postmark::validate(&finding.secret.value).await,
        "MANDRILL_KEY" => mandrill::validate(&finding.secret.value).await,
        "SPARKPOST_KEY" => sparkpost::validate(&finding.secret.value).await,
        "JOOMLA_CONFIG" => {
            // Déjà confirmé par signature (class JConfig + champs DB)
            Some(ValidationResult::new(
                true,
                "Joomla configuration.php confirmed by signature".to_string(),
                serde_json::Value::Null,
            ))
        }
        "CLOUD_METADATA" => {
            // Déjà confirmé par signature metadata (instance-id, etc.)
            Some(ValidationResult::new(
                true,
                "Cloud metadata endpoint confirmed".to_string(),
                serde_json::Value::Null,
            ))
        }
        _other => {
            // Debug: famille non validee - family={_other}
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Secret, SecretId, Severity};

    fn fake_secret(family: &str) -> Secret {
        Secret {
            id: SecretId(1),
            family: family.to_string(),
            field: "test".to_string(),
            value: "x".to_string(),
            url: "http://test.com".to_string(),
            file_path: None,
            line: 1,
            context: "test".to_string(),
            entropy: 0.0,
            mail_from: None,
        }
    }

    fn fake_finding(family: &str) -> Finding {
        Finding {
            url: "http://test.com".to_string(),
            secret: fake_secret(family),
            severity: Severity::Med,
            status: 200,
            size: 1024,
            validation: None,
            mail_from: None,
        }
    }

    #[test]
    fn test_validable_contient_le_stack_mail() {
        for family in ["SMTP_CONFIG", "AWS", "SENDGRID_KEY", "MAILGUN_KEY", "BREVO_KEY", "RESEND_KEY", "POSTMARK_KEY"] {
            let finding = fake_finding(family);
            assert!(should_validate(&finding), "{family}");
        }
    }

    #[test]
    fn test_validable_exclut_le_reste() {
        for family in ["GITHUB_TOKEN", "GITLAB_TOKEN", "STRIPE_KEY", "SLACK_TOKEN", "TELEGRAM_BOT"] {
            let finding = fake_finding(family);
            assert!(!should_validate(&finding), "{family}");
        }
    }
}
