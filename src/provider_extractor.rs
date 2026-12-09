//! Extracteur de credentials provider-aware avec regroupement intelligent

#![allow(dead_code)]

use crate::secrets_patterns::{ProviderSpec, PROVIDERS, PROVIDER_HOST_ONLY, KNOWN_DRIVERS};
use once_cell::sync::Lazy;
use regex::Regex;

#[derive(Debug, Clone, Default)]
struct ProviderSignals {
    driver: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    pass: Option<String>,
    from: Option<String>,
    api_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProviderRecord {
    pub provider: String,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<u16>,
    pub smtp_user: Option<String>,
    pub smtp_pass: Option<String>,
    pub api_key: Option<String>,
    pub mail_from: Option<String>,
    pub url: String,
    pub context: String,
}

pub struct ProviderExtractor {
    url: String,
    lines: Vec<(usize, String)>,
}

impl ProviderExtractor {
    pub fn new(content: &str, url: &str) -> Self {
        let lines: Vec<(usize, String)> = content
            .lines()
            .enumerate()
            .map(|(i, line)| (i, line.to_string()))
            .collect();

        Self {
            url: url.to_string(),
            lines,
        }
    }

    pub fn extract(&self) -> Vec<ProviderRecord> {
        let mut records = Vec::new();
        
        // 1. Détecter tous les drivers
        let drivers = self.extract_drivers();
        
        // 2. Pour chaque driver détecté, créer un record
        for (line, driver) in &drivers {
            if let Some(record) = self.build_record_from_driver(*line, driver) {
                records.push(record);
            }
        }
        
        // 3. Si aucun driver, chercher des hosts connus
        if records.is_empty() {
            let hosts = self.extract_known_hosts();
            for (line, host, provider_id) in hosts {
                if let Some(record) = self.build_record_from_host(line, &host, &provider_id) {
                    records.push(record);
                }
            }
        }
        
        // 4. Si toujours rien, chercher des clés provider
        if records.is_empty() {
            let keys = self.extract_provider_keys();
            for (line, key_value, provider_id) in keys {
                if let Some(record) = self.build_record_from_key(line, &key_value, &provider_id) {
                    records.push(record);
                }
            }
        }
        
        records
    }

    fn extract_drivers(&self) -> Vec<(usize, String)> {
        static RE: Lazy<Option<Regex>> = Lazy::new(|| {
            Regex::new(r#"(?i)(?:MAIL_DRIVER|MAIL_MAILER|MAILER|MAIL_TRANSPORT)\s*[:=]\s*['"]?([a-zA-Z0-9_-]+)['"]?"#).ok()
        });
        
        let Some(re) = RE.as_ref() else {
            return Vec::new();
        };
        
        let mut drivers = Vec::new();
        for (idx, line) in &self.lines {
            if let Some(cap) = re.captures(line) {
                if let Some(m) = cap.get(1) {
                    let driver = m.as_str().to_ascii_lowercase();
                    if KNOWN_DRIVERS.contains(&driver.as_str()) {
                        drivers.push((*idx, driver));
                    }
                }
            }
        }
        drivers
    }

    fn extract_known_hosts(&self) -> Vec<(usize, String, String)> {
        static RE: Lazy<Option<Regex>> = Lazy::new(|| {
            Regex::new(r#"(?i)(?:MAIL_HOST|SMTP_HOST)\s*[:=]\s*['"]?([a-zA-Z0-9.-]+)['"]?"#).ok()
        });
        
        let Some(re) = RE.as_ref() else {
            return Vec::new();
        };
        
        let mut hosts = Vec::new();
        for (idx, line) in &self.lines {
            if let Some(cap) = re.captures(line) {
                if let Some(m) = cap.get(1) {
                    let host = m.as_str().to_ascii_lowercase();
                    
                    // Chercher dans PROVIDERS
                    for provider in PROVIDERS {
                        if provider.smtp_hosts.iter().any(|h| host.contains(h)) {
                            hosts.push((*idx, host.clone(), provider.id.to_string()));
                            break;
                        }
                    }
                    
                    // Chercher dans PROVIDER_HOST_ONLY
                    for (provider_id, provider_hosts) in PROVIDER_HOST_ONLY {
                        if provider_hosts.iter().any(|h| host.contains(h)) {
                            hosts.push((*idx, host.clone(), provider_id.to_string()));
                            break;
                        }
                    }
                }
            }
        }
        hosts
    }

    fn extract_provider_keys(&self) -> Vec<(usize, String, String)> {
        use once_cell::sync::Lazy;
        
        // Construire des regex COMPLETES : key_name + value_pattern
        static PROVIDER_KEY_REGEXES: Lazy<Vec<(String, Regex)>> = Lazy::new(|| {
            let mut regexes = Vec::new();
            
            for provider in PROVIDERS {
                // Pour chaque key_name du provider, créer une regex complète
                for key_name in provider.key_names {
                    // Pattern: KEY_NAME[:=]\s*['"]?(value_pattern)['"]?
                    let pattern = format!(
                        r#"(?i)\b{}\s*[:=]\s*['"]?({})['";\s,]?"#,
                        regex::escape(key_name),
                        provider.value_pattern
                    );
                    
                    if let Ok(re) = Regex::new(&pattern) {
                        regexes.push((provider.id.to_string(), re));
                    }
                }
            }
            
            regexes
        });
        
        let mut keys = Vec::new();
        
        for (provider_id, re) in PROVIDER_KEY_REGEXES.iter() {
            for (idx, line) in &self.lines {
                if let Some(cap) = re.captures(line) {
                    if let Some(m) = cap.get(1) {
                        // Groupe de capture 1 = la valeur de la clé
                        let key_value = m.as_str().to_string();
                        
                        // Validation supplémentaire : pas de caractères bizarres
                        if is_valid_api_key(&key_value) {
                            keys.push((*idx, key_value, provider_id.clone()));
                        }
                    }
                }
            }
        }
        
        keys
    }

    fn build_record_from_driver(&self, anchor_line: usize, driver: &str) -> Option<ProviderRecord> {
        // Trouver le provider correspondant au driver
        let provider_spec = PROVIDERS.iter()
            .find(|p| p.driver_aliases.contains(&driver))?;
        
        // Collecter les signaux dans une fenêtre de 20 lignes
        let signals = self.collect_signals(anchor_line, 20);
        
        // Vérifier qu'on a au minimum des credentials
        if !self.has_minimum_credentials(&signals) {
            return None;
        }
        
        // Construire le record
        self.build_record(provider_spec, signals, anchor_line)
    }

    fn build_record_from_host(&self, anchor_line: usize, _host: &str, provider_id: &str) -> Option<ProviderRecord> {
        let signals = self.collect_signals(anchor_line, 20);
        
        if let Some(spec) = PROVIDERS.iter().find(|p| p.id == provider_id) {
            if !self.has_minimum_credentials(&signals) {
                return None;
            }
            self.build_record(spec, signals, anchor_line)
        } else {
            // Provider host-only
            self.build_smtp_config_record(signals, anchor_line, provider_id)
        }
    }

    fn build_record_from_key(&self, anchor_line: usize, key_value: &str, provider_id: &str) -> Option<ProviderRecord> {
        let provider_spec = PROVIDERS.iter()
            .find(|p| p.id == provider_id)?;
        
        let mut signals = self.collect_signals(anchor_line, 20);
        
        // Utiliser la clé qui a déclenché le match plutôt que ré-extraire
        signals.api_key = Some(key_value.to_string());
        
        if !self.has_minimum_credentials(&signals) {
            return None;
        }
        
        self.build_record(provider_spec, signals, anchor_line)
    }

    fn collect_signals(&self, anchor: usize, window: usize) -> ProviderSignals {
        let start = anchor.saturating_sub(window);
        let end = (anchor + window).min(self.lines.len());
        
        let mut signals = ProviderSignals::default();
        
        for i in start..end {
            let Some(entry) = self.lines.get(i) else {
                continue;
            };
            let line = &entry.1;
            
            if signals.driver.is_none() {
                signals.driver = extract_driver_value(line);
            }
            if signals.host.is_none() {
                signals.host = extract_mail_host(line);
            }
            if signals.port.is_none() {
                signals.port = extract_mail_port(line);
            }
            if signals.user.is_none() {
                signals.user = extract_mail_user(line);
            }
            if signals.pass.is_none() {
                signals.pass = extract_mail_pass(line);
            }
            if signals.from.is_none() {
                signals.from = extract_mail_from(line);
            }
            if signals.api_key.is_none() {
                signals.api_key = extract_api_key(line);
            }
        }
        
        signals
    }

    fn has_minimum_credentials(&self, signals: &ProviderSignals) -> bool {
        // Minimum: une clé API OU user+pass
        signals.api_key.is_some() || (signals.user.is_some() && signals.pass.is_some())
    }

    fn build_record(&self, spec: &ProviderSpec, signals: ProviderSignals, _line: usize) -> Option<ProviderRecord> {
        let context = format!("{} config", spec.id);
        
        // Mapper spec.id vers la famille validable (*_KEY format)
        let provider_family = match spec.id {
            "sendgrid" => "SENDGRID_KEY",
            "mailgun" => "MAILGUN_KEY",
            "postmark" => "POSTMARK_KEY",
            "ses" => "AWS_KEY",
            "mandrill" => "MANDRILL_KEY",
            "sparkpost" => "SPARKPOST_KEY",
            "brevo" => "BREVO_KEY",
            "resend" => "RESEND_KEY",
            _ => spec.id,
        };
        
        Some(ProviderRecord {
            provider: provider_family.to_string(),
            smtp_host: signals.host,
            smtp_port: signals.port,
            smtp_user: signals.user,
            smtp_pass: signals.pass,
            api_key: signals.api_key,
            mail_from: signals.from,
            url: self.url.clone(),
            context,
        })
    }

    fn build_smtp_config_record(&self, signals: ProviderSignals, _line: usize, provider_hint: &str) -> Option<ProviderRecord> {
        if signals.user.is_none() || signals.pass.is_none() {
            return None;
        }
        
        let context = format!("SMTP_CONFIG ({})", provider_hint);
        
        Some(ProviderRecord {
            provider: "SMTP_CONFIG".to_string(),
            smtp_host: signals.host,
            smtp_port: signals.port,
            smtp_user: signals.user,
            smtp_pass: signals.pass,
            api_key: None,
            mail_from: signals.from,
            url: self.url.clone(),
            context,
        })
    }
}

// Fonctions d'extraction individuelles
fn extract_driver_value(line: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)(?:MAIL_DRIVER|MAIL_MAILER|MAILER)\s*[:=]\s*['"]?([a-zA-Z0-9_-]+)['"]?"#).ok()?;
    re.captures(line)?.get(1).map(|m| m.as_str().to_ascii_lowercase())
}

fn extract_mail_host(line: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)(?:MAIL_HOST|SMTP_HOST)\s*[:=]\s*['"]?([a-zA-Z0-9.-]+)['"]?"#).ok()?;
    re.captures(line)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_mail_port(line: &str) -> Option<u16> {
    let re = Regex::new(r#"(?i)(?:MAIL_PORT|SMTP_PORT)\s*[:=]\s*['"]?(\d{2,5})['"]?"#).ok()?;
    re.captures(line)?.get(1)?.as_str().parse().ok()
}

fn extract_mail_user(line: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)(?:MAIL_USERNAME|SMTP_USER|SMTP_USERNAME)\s*[:=]\s*['"]?([^\s"'<>]+)['"]?"#).ok()?;
    re.captures(line)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_mail_pass(line: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)(?:MAIL_PASSWORD|SMTP_PASS|SMTP_PASSWORD)\s*[:=]\s*['"]?([^\s"']+)['"]?"#).ok()?;
    re.captures(line)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_mail_from(line: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)(?:MAIL_FROM_ADDRESS|MAIL_FROM)\s*[:=]\s*['"]?([^\s"']+@[^\s"']+)['"]?"#).ok()?;
    re.captures(line)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_api_key(_line: &str) -> Option<String> {
    // DÉSACTIVÉ : Trop de faux positifs avec des patterns génériques
    // Les clés provider doivent être détectées via key_names spécifiques (MANDRILL_KEY=, etc.)
    None
}

/// Valide qu'une clé API extraite n'est pas du bruit
fn is_valid_api_key(value: &str) -> bool {
    // Rejeter si trop court ou trop long
    if value.len() < 16 || value.len() > 128 {
        return false;
    }
    
    // Rejeter si contient des mots communs (noise)
    let lower = value.to_ascii_lowercase();
    const NOISE_WORDS: &[&str] = &[
        "example", "test", "demo", "placeholder", "your", "undefined", 
        "null", "none", "todo", "fixme", "battery", "function", "worker",
        "script", "async", "await", "const", "class", "return", "import",
        "export", "default", "public", "private", "static", "void",
    ];
    
    for word in NOISE_WORDS {
        if lower.contains(word) {
            return false;
        }
    }
    
    // Rejeter si trop de tirets consécutifs (signe de path/URL)
    if value.contains("--") || value.contains("___") {
        return false;
    }
    
    // Rejeter si ressemble à un path (commence par /)
    if value.starts_with('/') || value.starts_with('.') {
        return false;
    }
    
    // Accepter si a une bonne entropie
    let unique_chars = value.chars().collect::<std::collections::HashSet<_>>().len();
    unique_chars >= 8
}