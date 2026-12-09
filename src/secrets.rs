//! Extraction et déduplication de secrets — moteur principal

use crate::secrets_patterns::{self, BareSpec, KeyedSpec};
use crate::sender;
use crate::types::Secret;
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{HashMap, HashSet};

static KEYED_RE: Lazy<Vec<(String, Regex, &'static KeyedSpec)>> = Lazy::new(|| {
    secrets_patterns::KEYED_SPECS
        .iter()
        .flat_map(|spec| {
            let keys = spec
                .specific_keys
                .iter()
                .chain(spec.generic_keys.iter())
                .copied();

            keys.filter_map(move |k| {
                let pattern = format!(
                    r#"(?i)\b{}\s*[:=]\s*['"]?{}['"]?"#,
                    regex::escape(k),
                    spec.value_pattern
                );
                Regex::new(&pattern).ok().map(|re| (k.to_string(), re, spec))
            })
            .collect::<Vec<_>>()
        })
        .collect()
});

static BARE_RE: Lazy<Vec<(Regex, &'static BareSpec)>> = Lazy::new(|| {
    secrets_patterns::BARE_SPECS
        .iter()
        .filter_map(|spec| Regex::new(spec.pattern).ok().map(|re| (re, spec)))
        .collect()
});

#[derive(Debug, Clone)]
pub struct SecretInternal {
    pub family: String,
    pub value: String,
    pub line: usize,
    pub url: String,
}

#[derive(Debug, Clone)]
pub struct MailConfig {
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_user: String,
    pub smtp_pass: String,
    pub mail_from: String,
    pub url: String,
}

pub struct Extractor {
    secrets: Vec<SecretInternal>,
    mails: Vec<MailConfig>,
    seen_values: HashSet<String>,
}

impl Extractor {
    pub fn new() -> Self {
        Self {
            secrets: Vec::new(),
            mails: Vec::new(),
            seen_values: HashSet::new(),
        }
    }

    pub fn extract(&mut self, content: &str, url: &str) {
        // Limite anti-explosion + limite RAM
        const MAX_SECRETS: usize = 50;  // Réduit de 100 à 50
        
        // Skip les très gros fichiers pour économiser CPU/RAM
        if content.len() > 10_000_000 {  // 10MB max pour extraction
            return;
        }
        
        // Pré-allouer avec capacité raisonnable
        let mut lines: Vec<(usize, &str)> = Vec::with_capacity(content.lines().count().min(5000));
        lines.extend(content.lines().enumerate().take(5000));  // Max 5000 lignes
        let lines_flat: Vec<&str> = lines.iter().map(|(_, line)| *line).collect();

        // 1. Extraire les secrets keyed (SAUF les composants SMTP individuels)
        for (_key, re, spec) in KEYED_RE.iter() {
            if self.secrets.len() >= MAX_SECRETS {
                break;
            }
            
            // Skip les composants SMTP individuels ET AWS - ils seront groupés
            if matches!(spec.family, "SMTP_HOST" | "SMTP_PORT" | "SMTP_USER" | "SMTP_PASS" | "AWS" | "AWS_SECRET") {
                continue;
            }
            
            for cap in re.captures_iter(content) {
                if self.secrets.len() >= MAX_SECRETS {
                    break;
                }
                if let Some(m) = cap.get(1) {
                    let value = m.as_str().to_string();
                    if self.should_keep(&value) {
                        let line = content.get(..m.start())
                            .map(|s| s.lines().count())
                            .unwrap_or(0);
                        self.add_secret(SecretInternal {
                            family: spec.family.to_string(),
                            value: value.clone(),
                            line,
                            url: url.to_string(),
                        });
                    }
                }
            }
        }

        // 2. Extraire les secrets bare
        for (re, spec) in BARE_RE.iter() {
            if self.secrets.len() >= MAX_SECRETS {
                break;
            }
            for m in re.find_iter(content) {
                if self.secrets.len() >= MAX_SECRETS {
                    break;
                }
                let value = m.as_str().to_string();
                if self.should_keep(&value) {
                    let line = content.get(..m.start())
                        .map(|s| s.lines().count())
                        .unwrap_or(0);
                    self.add_secret(SecretInternal {
                        family: spec.family.to_string(),
                        value: value.clone(),
                        line,
                        url: url.to_string(),
                    });
                }
            }
        }

        // 3. Extraire les configurations mail (seulement si pas déjà saturé)
        if self.secrets.len() < MAX_SECRETS {
            self.extract_mail_configs(content, url, &lines, &lines_flat);
        }
        
        // 4. Extraire les paires AWS (seulement si pas déjà saturé)
        if self.secrets.len() < MAX_SECRETS {
            self.extract_aws_pairs(content, url);
        }
    }

    fn extract_mail_configs(&mut self, content: &str, url: &str, lines: &[(usize, &str)], lines_flat: &[&str]) {
        let mut configs: HashMap<usize, PartialConfig> = HashMap::new();

        // Collecter les composants SMTP
        for (idx, (_line_num, line)) in lines.iter().enumerate() {
            if let Some(host) = extract_smtp_host(line) {
                configs.entry(idx).or_default().smtp_host = Some(host);
            }
            if let Some(port) = extract_smtp_port(line) {
                configs.entry(idx).or_default().smtp_port = Some(port);
            }
            if let Some(user) = extract_smtp_user(line) {
                configs.entry(idx).or_default().smtp_user = Some(user);
            }
            if let Some(pass) = extract_smtp_pass(line) {
                configs.entry(idx).or_default().smtp_pass = Some(pass);
            }
        }

        // Fusionner les configs proches (fenêtre de 20 lignes)
        let merged = merge_nearby_configs(configs, 20);

        // Résoudre mail_from et créer les MailConfig UNIQUEMENT si config complète
        for (center_line, partial) in merged {
            // EXIGENCE: au minimum host + user + pass pour être valide
            let Some(host) = partial.smtp_host else { continue };
            let Some(user) = partial.smtp_user else { continue };
            let Some(pass) = partial.smtp_pass else { continue };
            
            // Filtrer les valeurs trop courtes ou vides
            if host.len() < 4 || user.len() < 3 || pass.len() < 4 {
                continue;
            }
            
            // Filtrer les placeholders évidents
            if is_placeholder(&host) || is_placeholder(&user) || is_placeholder(&pass) {
                continue;
            }

            let port = partial.smtp_port.unwrap_or(587);
            let hit = sender::resolve(content, &host, &user, url, center_line, lines_flat);

            let config = MailConfig {
                smtp_host: host,
                smtp_port: port,
                smtp_user: user,
                smtp_pass: pass,
                mail_from: hit.address,
                url: url.to_string(),
            };

            self.mails.push(config);
        }
    }

    fn extract_aws_pairs(&mut self, content: &str, url: &str) {
        // Patterns pour AWS keys
        let access_re = match Regex::new(r#"(?i)AWS_ACCESS_KEY_ID\s*[:=]\s*['"]?(AKIA[0-9A-Z]{16})['"]?"#) {
            Ok(re) => re,
            Err(_) => return,
        };
        let secret_re = match Regex::new(r#"(?i)AWS_SECRET_ACCESS_KEY\s*[:=]\s*['"]?([A-Za-z0-9+/]{40})['"]?"#) {
            Ok(re) => re,
            Err(_) => return,
        };
        
        // Collecter toutes les access keys avec leur ligne
        let mut access_keys: Vec<(usize, String)> = Vec::new();
        for cap in access_re.captures_iter(content) {
            if let Some(m) = cap.get(1) {
                let line = content.get(..m.start())
                    .map(|s| s.lines().count())
                    .unwrap_or(0);
                access_keys.push((line, m.as_str().to_string()));
            }
        }
        
        // Collecter toutes les secret keys avec leur ligne
        let mut secret_keys: Vec<(usize, String)> = Vec::new();
        for cap in secret_re.captures_iter(content) {
            if let Some(m) = cap.get(1) {
                let line = content.get(..m.start())
                    .map(|s| s.lines().count())
                    .unwrap_or(0);
                secret_keys.push((line, m.as_str().to_string()));
            }
        }
        
        // Associer les paires proches (fenêtre de 10 lignes)
        for (access_line, access_key) in &access_keys {
            for (secret_line, secret_key) in &secret_keys {
                if access_line.abs_diff(*secret_line) <= 10 {
                    // Créer la paire
                    let aws_value = format!("{}:{}", access_key, secret_key);
                    if !self.seen_values.contains(&aws_value) {
                        self.add_secret(SecretInternal {
                            family: "AWS".to_string(),
                            value: aws_value,
                            line: *access_line,
                            url: url.to_string(),
                        });
                        break; // Une seule paire par access_key
                    }
                }
            }
        }
    }

    fn should_keep(&self, value: &str) -> bool {
        // Longueur min depuis config
        if value.len() < crate::config::SECRET_MIN_LENGTH || value.len() > 500 {
            return false;
        }
        
        if is_noise(value) {
            return false;
        }
        
        // Entropie min depuis config
        let entropy = calculate_entropy(value);
        if entropy < crate::config::SECRET_MIN_ENTROPY {
            return false;
        }
        
        !self.seen_values.contains(value)
    }

    fn add_secret(&mut self, secret: SecretInternal) {
        self.seen_values.insert(secret.value.clone());
        self.secrets.push(secret);
    }

    pub fn into_results(self) -> (Vec<SecretInternal>, Vec<MailConfig>) {
        (self.secrets, self.mails)
    }
}

#[derive(Default)]
struct PartialConfig {
    smtp_host: Option<String>,
    smtp_port: Option<u16>,
    smtp_user: Option<String>,
    smtp_pass: Option<String>,
}

fn extract_smtp_host(line: &str) -> Option<String> {
    static RE: Lazy<Option<Regex>> = Lazy::new(|| {
        Regex::new(
            r#"(?ix)
            (?:MAIL_HOST|mail_host|SMTP_HOST|smtp_host|MAILER_HOST|mailer_host|
               WP_MAIL_HOST|wp_mail_host)\s*[:=]\s*['"]?
            ([a-zA-Z0-9.-]+)
            "#,
        )
        .ok()
    });
    RE.as_ref()?
        .captures(line)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

fn extract_smtp_port(line: &str) -> Option<u16> {
    static RE: Lazy<Option<Regex>> = Lazy::new(|| {
        Regex::new(
            r#"(?ix)
            (?:MAIL_PORT|mail_port|SMTP_PORT|smtp_port|MAILER_PORT|mailer_port|
               WP_MAIL_PORT|wp_mail_port)\s*[:=]\s*['"]?
            (\d{2,5})
            "#,
        )
        .ok()
    });
    RE.as_ref()?
        .captures(line)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<u16>().ok())
}

fn extract_smtp_user(line: &str) -> Option<String> {
    static RE: Lazy<Option<Regex>> = Lazy::new(|| {
        Regex::new(
            r#"(?ix)
            (?:MAIL_USERNAME|mail_username|SMTP_USER|smtp_user|SMTP_USERNAME|smtp_username|
               MAILER_USER|mailer_user|MAILER_USERNAME|mailer_username|
               WP_MAIL_USER|wp_mail_user|WP_MAIL_USERNAME|wp_mail_username)\s*[:=]\s*['"]?
            ([^\s"'<>]+)
            "#,
        )
        .ok()
    });
    RE.as_ref()?
        .captures(line)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

fn extract_smtp_pass(line: &str) -> Option<String> {
    static RE: Lazy<Option<Regex>> = Lazy::new(|| {
        Regex::new(
            r#"(?ix)
            (?:MAIL_PASSWORD|mail_password|SMTP_PASS|smtp_pass|SMTP_PASSWORD|smtp_password|
               MAILER_PASS|mailer_pass|MAILER_PASSWORD|mailer_password|
               WP_MAIL_PASS|wp_mail_pass|WP_MAIL_PASSWORD|wp_mail_password)\s*[:=]\s*['"]?
            ([^\s"']+)
            "#,
        )
        .ok()
    });
    RE.as_ref()?
        .captures(line)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

fn merge_nearby_configs(
    configs: HashMap<usize, PartialConfig>,
    window: usize,
) -> HashMap<usize, PartialConfig> {
    let mut merged: HashMap<usize, PartialConfig> = HashMap::new();

    // Trier les clés pour rendre le merge déterministe
    let mut sorted_keys: Vec<_> = configs.keys().copied().collect();
    sorted_keys.sort_unstable();

    for idx in sorted_keys {
        let config = match configs.get(&idx) {
            Some(c) => c,
            None => continue,
        };
        
        // Chercher un centre existant dans la fenêtre (sur les clés triées)
        let mut sorted_centers: Vec<_> = merged.keys().copied().collect();
        sorted_centers.sort_unstable();
        
        let center = sorted_centers
            .iter()
            .copied()
            .find(|&k| idx.abs_diff(k) <= window)
            .unwrap_or(idx);

        let entry = merged.entry(center).or_default();
        if config.smtp_host.is_some() {
            entry.smtp_host = config.smtp_host.clone();
        }
        if config.smtp_port.is_some() {
            entry.smtp_port = config.smtp_port;
        }
        if config.smtp_user.is_some() {
            entry.smtp_user = config.smtp_user.clone();
        }
        if config.smtp_pass.is_some() {
            entry.smtp_pass = config.smtp_pass.clone();
        }
    }

    merged
}

fn is_noise(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();

    // Valeurs exactes considérées comme noise
    const EXACT_NOISE: &[&str] = &[
        "example", "test", "demo", "placeholder",
        "localhost", "127.0.0.1", "0.0.0.0", "null", "undefined",
        "password", "secret", "token", "key", "api_key",
    ];

    // Rejeter si valeur exacte
    if EXACT_NOISE.contains(&lower.as_str()) {
        return true;
    }
    
    // Rejeter si commence par un préfixe noise évident
    const PREFIX_NOISE: &[&str] = &["your_", "yourdomain"];
    
    PREFIX_NOISE.iter().any(|w| lower.starts_with(w))
}

fn is_placeholder(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    
    // Valeurs exactes considérées comme placeholders
    const EXACT_PLACEHOLDERS: &[&str] = &[
        "example", "test", "demo", "sample", "placeholder",
        "localhost", "127.0.0.1",
        "password", "secret", "null", "none", "undefined",
        "false", "true", "xxx", "****", "####", "???",
        "changeme", "***", "your_password", "your_secret",
    ];
    
    // Rejeter si valeur exacte est un placeholder
    if EXACT_PLACEHOLDERS.contains(&lower.as_str()) {
        return true;
    }
    
    // Rejeter si commence ou termine par un placeholder évident
    const PREFIX_PLACEHOLDERS: &[&str] = &[
        "your", "yourdomain", "yourmail", "yourpassword",
        "user@", "mail.example",
    ];
    
    const SUFFIX_PLACEHOLDERS: &[&str] = &[
        "@example", "@example.com",
    ];
    
    if PREFIX_PLACEHOLDERS.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    
    if SUFFIX_PLACEHOLDERS.iter().any(|p| lower.ends_with(p)) {
        return true;
    }
    
    // Rejeter si pattern répétitif (aaaa, 1111, etc.)
    if s.len() >= 4 {
        if let Some(first_char) = s.chars().next() {
            if s.chars().all(|c| c == first_char) {
                return true;
            }
        }
    }
    
    false
}

/// Calcule l'entropie de Shannon d'une chaîne (bits par caractère)
fn calculate_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    
    // Compter les fréquences de chaque caractère
    let mut freq_map = std::collections::HashMap::new();
    for c in s.chars() {
        *freq_map.entry(c).or_insert(0) += 1;
    }
    
    let len = s.chars().count() as f64;
    let mut entropy = 0.0;
    
    for &count in freq_map.values() {
        let p = count as f64 / len;
        entropy -= p * p.log2();
    }
    
    entropy
}

/// Point d'entrée public pour l'extraction de secrets
pub fn extract_secrets(content: &str, url: &str, _file_path: Option<&str>) -> Vec<Secret> {
    use crate::types::SecretId;
    
    let mut extractor = Extractor::new();
    extractor.extract(content, url);
    let (secrets_internal, mails) = extractor.into_results();
    
    let mut all_secrets = Vec::new();
    let mut id_counter = 1u64;
    
    // Convertir SecretInternal en Secret (types::Secret)
    for s in secrets_internal {
        all_secrets.push(Secret {
            id: SecretId(id_counter),
            family: s.family,
            field: "extracted".to_string(),
            value: s.value.clone(),
            url: s.url,
            file_path: _file_path.map(|s| s.to_string()),
            line: s.line as u64,
            context: String::new(),
            entropy: calculate_entropy(&s.value),
            mail_from: None,
        });
        id_counter += 1;
    }
    
    // Convertir MailConfig en Secret avec format: host:port:user:pass
    for mail in mails {
        // Format TOUJOURS avec port explicite pour le validateur
        let smtp_value = format!("{}:{}:{}:{}", 
            mail.smtp_host, 
            mail.smtp_port, 
            mail.smtp_user, 
            mail.smtp_pass
        );
        
        all_secrets.push(Secret {
            id: SecretId(id_counter),
            family: "SMTP_CONFIG".to_string(),
            field: "smtp_complete".to_string(),
            value: smtp_value.clone(),
            url: mail.url,
            file_path: _file_path.map(|s| s.to_string()),
            line: 0,
            context: format!("SMTP: {} / From: {}", mail.smtp_host, mail.mail_from),
            entropy: calculate_entropy(&smtp_value),
            mail_from: Some(mail.mail_from),
        });
        id_counter += 1;
    }
    
    all_secrets
}

/// Masque une valeur sensible pour l'affichage
pub fn mask_value(value: &str) -> String {
    if value.len() <= 8 {
        return "****".to_string();
    }
    // Utiliser char_indices pour découper sur des limites de caractères UTF-8 valides
    let first = value.chars().take(4).collect::<String>();
    let last = value.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect::<String>();
    format!("{}****{}", first, last)
}
