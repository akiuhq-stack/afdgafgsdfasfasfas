//! Quota aggregation — AWS SES, SendGrid, Mailgun, Brevo, Twilio quotas unifiés

#![allow(dead_code)]

use crate::errors::ValidationError;

#[derive(Debug, Clone, Default)]
pub struct AggregatedQuota {
    pub daily_limit: u32,
    pub daily_sent: u32,
    pub rate_limit: u32,
    pub provider: String,
}

impl AggregatedQuota {
    pub fn new(provider: String) -> Self {
        Self {
            provider,
            ..Default::default()
        }
    }
    
    pub fn calculate_capacity_score(&self) -> u8 {
        if self.daily_limit == 0 {
            return 0;
        }
        
        let remaining = self.daily_limit.saturating_sub(self.daily_sent);
        let pct = (remaining as f64 / self.daily_limit as f64 * 100.0) as u8;
        pct.min(100)
    }
}

pub async fn fetch_quota(_provider: &str, _api_key: &str) -> Result<AggregatedQuota, ValidationError> {
    // Placeholder - appels API réels à implémenter
    Ok(AggregatedQuota::default())
}