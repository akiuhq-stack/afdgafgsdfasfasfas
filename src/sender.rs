//! Résolution du `mail_from` — échelle à 8 étages

use once_cell::sync::Lazy;
use regex::Regex;

/// Patterns email, compilés une seule fois
static FROM_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(
        r#"(?ix)
        (?:MAIL_FROM_ADDRESS|MAIL_FROM|FROM_EMAIL|mail_from|from_email|
           MAIL_SENDER|mail_sender|admin_email|ADMIN_EMAIL|
           WP_MAIL_FROM|wp_mail_from|sender_email|from|From|FROM)
        ['"]?\s*[:=,]\s*['"]?
        ([^\s"'<>]+@[^\s"'<>]+)
        "#,
    )
    .ok()
});

static EMAIL_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b").ok());

/// Source de provenance du `mail_from`, du plus fiable au moins fiable
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    /// Clé explicite `MAIL_FROM`, `FROM_EMAIL`, etc.
    ExplicitKey = 8,
    /// Nom de domaine exact du SMTP host (ex: `noreply@smtp.example.com`)
    SmtpHost = 7,
    /// Username SMTP est un email valide
    SmtpUser = 6,
    /// Email trouvé dans le voisinage immédiat (±10 lignes du tuple SMTP)
    Vicinity = 5,
    /// Email trouvé ailleurs dans le fichier
    Anywhere = 4,
    /// Domaine extrait de l'URL (ex: `noreply@example.com`)
    UrlDomain = 3,
    /// Domaine extrait du SMTP host (ex: `noreply@example.com` depuis `smtp.example.com`)
    SmtpDomain = 2,
    /// Fabriqué en dernier recours, non plausible
    Fabricated = 1,
}

pub struct Hit {
    pub address: String,
    #[allow(dead_code)]
    pub source: Source,
}

impl Hit {
    fn new(address: String, source: Source) -> Self {
        Self { address, source }
    }
}

/// Échelle à 8 étages de résolution du `mail_from`. Renvoie le meilleur candidat
/// trouvé, avec sa provenance.
///
/// Paramètres :
/// - `content` : corps entier du fichier (jusqu'à 8 MiB, déjà borné par l'appelant)
/// - `smtp_host` : valeur extraite de MAIL_HOST / SMTP_HOST, si présente
/// - `smtp_user` : valeur extraite de MAIL_USERNAME / SMTP_USER, si présente
/// - `url` : URL de la page (pour extraire le domaine en dernier recours)
/// - `center_line` : numéro de ligne du tuple SMTP, pour chercher dans le voisinage
/// - `lines` : lignes logiques du fichier (déjà découpées par l'appelant)
pub fn resolve(
    content: &str,
    smtp_host: &str,
    smtp_user: &str,
    url: &str,
    center_line: usize,
    lines: &[&str],
) -> Hit {
    // Étage 8 : clé explicite (MAIL_FROM, FROM_EMAIL, etc.) partout dans le fichier
    if let Some(hit) = check_explicit_key(content) {
        return hit;
    }

    // Étage 7 : SMTP host est un domaine → construire `noreply@<smtp_host>`
    if !smtp_host.is_empty() && is_plausible_domain(smtp_host) {
        return Hit::new(format!("noreply@{smtp_host}"), Source::SmtpHost);
    }

    // Étage 6 : SMTP user est un email valide
    if is_plausible_email(smtp_user) {
        return Hit::new(smtp_user.to_string(), Source::SmtpUser);
    }

    // Étage 5 : email dans le voisinage (±10 lignes du tuple SMTP)
    if let Some(hit) = check_vicinity(center_line, lines) {
        return hit;
    }

    // Étage 4 : email n'importe où dans le fichier
    if let Some(hit) = check_anywhere(content) {
        return hit;
    }

    // Étage 3 : domaine extrait de l'URL
    if let Some(hit) = check_url_domain(url) {
        return hit;
    }

    // Étage 2 : domaine extrait du SMTP host (ex: `smtp.example.com` → `noreply@example.com`)
    if let Some(hit) = check_smtp_domain(smtp_host) {
        return hit;
    }

    // Étage 1 : fabriqué en dernier recours
    Hit::new("unknown@invalid".to_string(), Source::Fabricated)
}

fn check_explicit_key(content: &str) -> Option<Hit> {
    FROM_RE
        .as_ref()?
        .captures(content)
        .and_then(|cap| cap.get(1))
        .map(|m| m.as_str())
        .filter(|s| is_plausible_email(s))
        .map(|s| Hit::new(s.to_string(), Source::ExplicitKey))
}

fn check_vicinity(center_line: usize, lines: &[&str]) -> Option<Hit> {
    let start = center_line.saturating_sub(10);
    let end = (center_line + 10).min(lines.len());

    EMAIL_RE.as_ref().and_then(|re| {
        lines
            .get(start..end)?
            .iter()
            .filter_map(|line| re.find(line))
            .map(|m| m.as_str())
            .find(|s| is_plausible_email(s) && !is_noise_email(s))
            .map(|s| Hit::new(s.to_string(), Source::Vicinity))
    })
}

fn check_anywhere(content: &str) -> Option<Hit> {
    EMAIL_RE
        .as_ref()?
        .find(content)
        .map(|m| m.as_str())
        .filter(|s| is_plausible_email(s) && !is_noise_email(s))
        .map(|s| Hit::new(s.to_string(), Source::Anywhere))
}

fn check_url_domain(url: &str) -> Option<Hit> {
    url::Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(|h| h.to_string()))
        .filter(|h| is_plausible_domain(h))
        .map(|domain| Hit::new(format!("noreply@{domain}"), Source::UrlDomain))
}

fn check_smtp_domain(smtp_host: &str) -> Option<Hit> {
    if smtp_host.is_empty() {
        return None;
    }
    // Extraire le domaine principal (ex: `smtp.example.com` → `example.com`)
    let parts: Vec<&str> = smtp_host.split('.').collect();
    if parts.len() >= 2 {
        let domain = parts[parts.len() - 2..].join(".");
        if is_plausible_domain(&domain) {
            return Some(Hit::new(format!("noreply@{domain}"), Source::SmtpDomain));
        }
    }
    None
}

fn is_plausible_email(s: &str) -> bool {
    if s.is_empty() || s.len() > 254 {
        return false;
    }
    let parts: Vec<&str> = s.split('@').collect();
    if parts.len() != 2 {
        return false;
    }
    let (local, domain) = (parts[0], parts[1]);
    !local.is_empty() && !domain.is_empty() && is_plausible_domain(domain)
}

fn is_plausible_domain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    let tld = parts.last().unwrap_or(&"");
    tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
}

/// Filtre les emails bruités (contact générique HTML, pied de page, etc.)
fn is_noise_email(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("example.com")
        || lower.contains("test.com")
        || lower.starts_with("webmaster@")
        || lower.starts_with("postmaster@")
        || lower.starts_with("info@")
        || lower.starts_with("contact@")
        || lower.starts_with("support@")
}
