//! Validation Mandrill API key

use crate::types::ValidationResult;

pub async fn validate(_key: &str) -> Option<ValidationResult> {
    // Mandrill API: POST https://mandrillapp.com/api/1.0/users/ping.json
    // Body: {"key": "..."}
    // 200 + {"PING": "PONG!"} si valide
    // 
    // Pas d'implémentation pour l'instant - retourne None (pas validé)
    None
}
