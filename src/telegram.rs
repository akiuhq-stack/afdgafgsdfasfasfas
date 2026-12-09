//! Configuration Telegram pour l'envoi des résultats
//! Stocke le token et chat_id dans un fichier JSON

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelegramConfig {
    /// Bot pour recevoir les credentials VALIDES uniquement
    pub valid_token: String,
    pub valid_chat_id: String,
    /// Bot pour recevoir les credentials INVALIDES/ERREURS uniquement
    pub invalid_token: String,
    pub invalid_chat_id: String,
}

impl TelegramConfig {
    const FILENAME: &'static str = "telegram_config.json";

    /// Charge la configuration depuis le fichier, ou retourne None si inexistant
    pub fn load() -> Option<Self> {
        let path = Path::new(Self::FILENAME);
        if !path.exists() {
            return None;
        }
        let content = fs::read_to_string(path).ok()?;
        serde_json::from_str(&content).ok()
    }

    /// Sauvegarde la configuration dans un fichier JSON
    pub fn save(&self) -> anyhow::Result<()> {
        let content = serde_json::to_string_pretty(self)?;
        fs::write(Self::FILENAME, content)?;
        Ok(())
    }
}

/// Structure pour les résultats d'extraction de secrets
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFound {
    pub service: String,           // Ex: "AWS", "SMTP", "SendGrid"
    pub field: String,             // Ex: "AWS_ACCESS_KEY_ID"
    pub value: String,             // La valeur du secret (truncated pour la sécurité)
    pub file: String,              // Le fichier où trouvé
    pub line: u64,                 // La ligne dans le fichier
    pub context: String,           // Ligne de contexte
}

impl SecretFound {
    /// Truncate la valeur pour l'affichage (garder que les premiers et derniers
    /// caractères). Jamais appelé : `telegram_send.rs` a sa propre fonction
    /// `mask_credential` équivalente plutôt que d'appeler celle-ci. Gardée comme API
    /// publique cohérente sur `SecretFound`, documentée morte dans AUDIT.md.
    #[allow(dead_code)]
    pub fn masked_value(&self) -> String {
        let chars: Vec<char> = self.value.chars().collect();
        
        if chars.len() < 12 {
            return "****".to_string();
        }
        
        let first: String = chars.iter().take(4).collect();
        let last: String = chars.iter().skip(chars.len() - 4).collect();
        
        format!("{}****{}", first, last)
    }
}

/// Structure pour un résultat de scan
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub url: String,
    pub path: String,
    pub status: u16,
    pub size: u64,
    pub secrets: Vec<SecretFound>,
    pub timestamp: String,
    pub family: String,
    pub mail_from: Option<String>,
    pub validation: Option<crate::types::ValidationResult>,
}

impl From<crate::types::Finding> for ScanResult {
    fn from(f: crate::types::Finding) -> Self {
        Self {
            url: f.url.clone(),
            path: f.secret.file_path.clone().unwrap_or_default(),
            status: f.status,
            size: f.size,
            secrets: vec![SecretFound {
                service: f.secret.family.clone(),
                field: f.secret.field.clone(),
                value: f.secret.value.clone(),
                file: f.secret.file_path.clone().unwrap_or_default(),
                line: f.secret.line,
                context: f.secret.context.clone(),
            }],
            timestamp: chrono::Utc::now().to_rfc3339(),
            family: f.secret.family.clone(),
            mail_from: f.mail_from.clone(),
            validation: f.validation.clone(),
        }
    }
}
