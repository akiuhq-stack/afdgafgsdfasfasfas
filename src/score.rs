//! Scoring de secrets — pondération finale basée sur validation et famille + quotas

#![allow(dead_code)]

use crate::mailmeta::MailHealth;
use crate::quota::AggregatedQuota;
use crate::types::{Secret, Severity};

/// Détermine la sévérité d'un secret basé sur validation et famille
pub fn determine_severity(secret: &Secret, validated: bool, _has_permissions: bool) -> Severity {
    if validated {
        // Secret validé : critique pour AWS/providers, high pour le reste
        match secret.family.as_str() {
            "AWS" | "SENDGRID" | "SENDGRID_SMTP" | "MAILGUN" | "BREVO" 
            | "POSTMARK" | "TWILIO" | "JOOMLA_CONFIG" | "CLOUD_METADATA" => Severity::Crit,
            _ => Severity::High,
        }
    } else {
        // Secret non validé : toujours Medium
        Severity::Med
    }
}

/// Calcule le score de spamabilité d'un credential mail
pub fn calculate_mail_spamability_score(
    _secret: &Secret,
    validated: bool,
    mail_health: Option<&MailHealth>,
    quota: Option<&AggregatedQuota>,
) -> u8 {
    let mut spam_score = 0u8;
    
    // Base: credential validé = 30 points
    if validated {
        spam_score = spam_score.saturating_add(30);
    }
    
    // Mail health (SPF/DKIM/DMARC/DNSBL) = 40 points max
    if let Some(health) = mail_health {
        let contribution = u32::from(health.score) * 40 / 100;
        spam_score = spam_score.saturating_add(contribution as u8);
    }
    
    // Quota/capacity = 30 points max
    if let Some(q) = quota {
        let capacity_score = q.calculate_capacity_score();
        let contribution = u32::from(capacity_score) * 30 / 100;
        spam_score = spam_score.saturating_add(contribution as u8);
    }
    
    spam_score.min(100)
}

/// Décrit les capacités d'un credential mail (pour rapport)
pub fn describe_mail_capability(
    secret: &Secret,
    validated: bool,
    mail_health: Option<&MailHealth>,
    quota: Option<&AggregatedQuota>,
) -> String {
    let spam_score = calculate_mail_spamability_score(secret, validated, mail_health, quota);
    
    let mut desc = vec![format!("Spam-ability: {}/100", spam_score)];
    
    if let Some(health) = mail_health {
        desc.push(format!("SPF: {}", if health.spf_valid { "✓" } else { "✗" }));
        desc.push(format!("DKIM: {}", if health.dkim_valid { "✓" } else { "✗" }));
        if let Some(ref policy) = health.dmarc_policy {
            desc.push(format!("DMARC: {}", policy));
        }
        if health.blacklisted {
            desc.push("⚠ Blacklisté".to_string());
        }
    }
    
    if let Some(q) = quota {
        desc.push(format!("Quota: {}/{} daily", q.daily_sent, q.daily_limit));
        desc.push(format!("Rate: {}/s", q.rate_limit));
    }
    
    desc.join(" | ")
}