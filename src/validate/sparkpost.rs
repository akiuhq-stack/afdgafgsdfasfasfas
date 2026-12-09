//! Validation SparkPost API key

use crate::types::ValidationResult;

pub async fn validate(_key: &str) -> Option<ValidationResult> {
    // SparkPost API: GET https://api.sparkpost.com/api/v1/account
    // Header: Authorization: <key>
    // 200 si valide
    // 
    // Pas d'implémentation pour l'instant - retourne None (pas validé)
    None
}
