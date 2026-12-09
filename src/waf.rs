//! Bypass WAF : 6 variantes successives sur 403/503 (jamais sur 429, cf plus bas)
//! 1. Query noise : ?_rand=xxxxx
//! 2. Path UTF-16LE : %ff%fe%2f%00p%00a%00t%00h%00
//! 3. Slash double : //path
//! 4. Case variation : /Path
//! 5. Double encode : %252F
//! 6. Path parameter : /path;x=random

use crate::config::WAF_VARIANT_BUDGET_PER_HOST;
use crate::errors::FetchError;
use crate::fetch::{FetchResponse, FingerprintPool};
use dashmap::DashMap;
use rand::Rng;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use url::Url;

const MAX_VARIANTS: usize = 6;

/// Marqueurs de chemins "à valeur" : un path bloqué qui ne contient aucun de ces
/// indices n'a pas de raison de justifier 6 requêtes de bypass supplémentaires
/// (§6-C point 6). Les variantes ne servent qu'à contourner un WAF qui protège
/// quelque chose qui vaut la peine d'être vu.
const HIGH_VALUE_MARKERS: &[&str] = &[
    ".env", ".git", "config", "admin", "secret", "credential", ".aws", ".ssh", ".pem",
    ".key", ".bak", ".old", ".sql", ".zip", ".tar.gz", "backup", "dump", "credentials",
];

/// Budget de variantes par host (partagé globalement)
static VARIANT_BUDGETS: OnceLock<Arc<DashMap<String, AtomicUsize>>> = OnceLock::new();

fn get_variant_budgets() -> &'static Arc<DashMap<String, AtomicUsize>> {
    VARIANT_BUDGETS.get_or_init(|| Arc::new(DashMap::new()))
}

/// Essaie de fetch une URL avec bypass WAF si nécessaire.
///
/// Un 429 n'entre jamais dans la boucle de variantes : c'est un problème de débit
/// global, pas un blocage de contenu, et changer le path n'y change rien. La pause
/// `Retry-After` + nouvelle tentative est gérée par l'appelant (`fetch_limited` dans
/// `pipeline.rs`), *hors* du scope du permit de concurrence (§6-B point 3) — cette
/// fonction ne fait donc plus jamais de `sleep` elle-même.
pub async fn fetch_with_variants(
    pool: &FingerprintPool,
    url: &str,
) -> Result<FetchResponse, FetchError> {
    fetch_with_variants_and_headers(pool, url, &[]).await
}

/// Variante de fetch_with_variants avec headers personnalisés (pour SSRF cloud metadata).
/// Les headers sont envoyés sur toutes les variantes de bypass WAF.
pub async fn fetch_with_variants_and_headers(
    pool: &FingerprintPool,
    url: &str,
    headers: &[(&str, &str)],
) -> Result<FetchResponse, FetchError> {
    let first_result = if headers.is_empty() {
        pool.fetch(url).await
    } else {
        pool.fetch_with_headers(url, headers).await
    };

    match first_result {
        Ok(resp) if !is_waf_block(resp.status, &resp.headers, resp.body.len()) => Ok(resp),
        Ok(resp) => {
            if resp.status == 429 || !is_high_value_path(url) {
                return Ok(resp);
            }

            let host = extract_host(url);

            if let Ok(base_url) = Url::parse(url) {
                for variant in generate_variants(&base_url).iter().take(MAX_VARIANTS) {
                    if !consume_variant_budget(&host) {
                        break;
                    }

                    let retry_result = if headers.is_empty() {
                        pool.fetch(variant).await
                    } else {
                        pool.fetch_with_headers(variant, headers).await
                    };

                    if let Ok(retry) = retry_result {
                        if !is_waf_block(retry.status, &retry.headers, retry.body.len()) {
                            return Ok(retry);
                        }
                    }
                }
            }
            Ok(resp)
        }
        // BoringSSL panic - convertir en erreur
        Err(e) if e.to_string().contains("EVP_CIPHER") || e.to_string().contains("CBC") => {
            Err(FetchError::HttpError("TLS cipher incompatible (CBC mode) - Skipped".into()))
        }
        Err(e) => Err(e),
    }
}

/// Vrai si le path de `url` correspond à une ressource qui justifie des tentatives de
/// bypass (voir `HIGH_VALUE_MARKERS`).
fn is_high_value_path(url: &str) -> bool {
    let path_lower = Url::parse(url)
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_default();
    HIGH_VALUE_MARKERS.iter().any(|m| path_lower.contains(m))
}

/// Extrait le host d'une URL
fn extract_host(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string))
        .unwrap_or_default()
}

/// Consomme une unité du budget variantes pour ce host (atomique compare_exchange_weak)
fn consume_variant_budget(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }

    let budgets = get_variant_budgets();
    let entry = budgets
        .entry(host.to_string())
        .or_insert_with(|| AtomicUsize::new(WAF_VARIANT_BUDGET_PER_HOST));

    let mut current = entry.load(Ordering::Relaxed);
    loop {
        if current == 0 {
            return false;
        }
        match entry.compare_exchange_weak(current, current - 1, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

/// Vérifie si blocage WAF (statuts + headers enrichis)
fn is_waf_block(status: u16, headers: &wreq::header::HeaderMap, body_len: usize) -> bool {
    // Indicateurs de challenge explicites : blocage quel que soit le status.
    let explicit_challenge = headers
        .get("cf-mitigated")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("challenge"))
        || headers.contains_key("x-datadome")
        || headers.contains_key("x-sucuri-block");

    if explicit_challenge {
        return true;
    }

    // Un succès ou une redirection sans challenge explicite n'est jamais un blocage.
    // Avant ce correctif, une petite page légitime derrière Cloudflare (200, corps <
    // 8 KiB) était classée "bloquée" par l'heuristique ci-dessous, déclenchant 6
    // variantes pour rien (§6-C point 5).
    if status < 400 {
        return false;
    }

    // 403 et 429 sont clairement des blocages.
    if matches!(status, 403 | 429) {
        return true;
    }

    // 503 seulement si indicateurs WAF présents (pas un 503 générique).
    if status == 503 {
        let has_waf_headers = headers.contains_key("cf-mitigated")
            || headers.contains_key("x-datadome")
            || headers.contains_key("x-sucuri-block");

        if !has_waf_headers {
            return false; // 503 générique, pas un WAF
        }
    }

    // Petite page derrière Cloudflare sur un statut d'erreur : probable interstitiel.
    headers
        .get("server")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("cloudflare"))
        && body_len < 8192
}

/// Génère les 6 variantes de bypass
fn generate_variants(url: &Url) -> Vec<String> {
    vec![
        add_query_noise(url),
        encode_path_utf16le(url),
        double_slash(url),
        case_variation(url),
        double_encode(url),
        path_parameter(url),
    ]
}

/// Variante 1 : Ajoute un paramètre aléatoire dans la query string
fn add_query_noise(url: &Url) -> String {
    let mut rng = rand::thread_rng();
    let noise: u32 = rng.gen();

    let mut modified = url.clone();
    let query = if let Some(q) = url.query() {
        format!("{q}&_rand={noise:x}")
    } else {
        format!("_rand={noise:x}")
    };
    modified.set_query(Some(&query));
    modified.to_string()
}

/// Variante 2 : Encode le path en UTF-16LE avec BOM (construction manuelle)
fn encode_path_utf16le(url: &Url) -> String {
    let scheme = url.scheme();
    let path = url.path();

    // BOM UTF-16LE : %ff%fe
    let mut encoded_path = String::from("%ff%fe");

    // Encoder chaque caractère du path en UTF-16LE
    for c in path.chars() {
        let code = c as u32;
        let low = (code & 0xFF) as u8;
        let high = ((code >> 8) & 0xFF) as u8;
        encoded_path.push_str(&format!("%{low:02x}%{high:02x}"));
    }

    // Construction manuelle sans repasser par Url::parse
    format!("{}://{}{}{}", scheme, authority(url), encoded_path, query(url))
}

/// Helper : construit authority (host:port ou host)
fn authority(url: &Url) -> String {
    match url.port() {
        Some(p) => format!("{}:{}", url.host_str().unwrap_or(""), p),
        None => url.host_str().unwrap_or("").to_string(),
    }
}

/// Helper : construit query string (?query ou vide)
fn query(url: &Url) -> String {
    url.query().map_or_else(String::new, |q| format!("?{q}"))
}

/// Variante 3 : Double le slash initial
fn double_slash(url: &Url) -> String {
    let path = url.path();
    if path.starts_with('/') {
        let mut modified = url.clone();
        modified.set_path(&format!("/{path}"));
        modified.to_string()
    } else {
        url.to_string()
    }
}

/// Variante 4 : Case variation (alterne majuscule/minuscule dans le path)
fn case_variation(url: &Url) -> String {
    let scheme = url.scheme();
    let path = url.path();

    let mut varied_path = String::new();
    let mut uppercase = false;

    for c in path.chars() {
        if c.is_alphabetic() {
            if uppercase {
                varied_path.extend(c.to_uppercase());
            } else {
                varied_path.extend(c.to_lowercase());
            }
            uppercase = !uppercase;
        } else {
            varied_path.push(c);
        }
    }

    format!("{}://{}{}{}", scheme, authority(url), varied_path, query(url))
}

/// Variante 5 : Double encode (% → %25, / → %252F)
fn double_encode(url: &Url) -> String {
    let path = url.path().replace('%', "%25").replace('/', "%252F");
    format!("{}://{}{}{}", url.scheme(), authority(url), path, query(url))
}

/// Variante 6 : Path parameter (ajoute ;x=random après chaque segment)
fn path_parameter(url: &Url) -> String {
    let mut rng = rand::thread_rng();
    let noise: u32 = rng.gen();

    let scheme = url.scheme();
    let path = url.path();

    // Découper sur /, ajouter ;x= après chaque segment non vide
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let path_with_param = if segments.is_empty() {
        format!("/;x={noise:x}")
    } else {
        format!("/{};x={noise:x}", segments.join(&format!("/;x={noise:x}/")))
    };

    format!("{}://{}{}{}", scheme, authority(url), path_with_param, query(url))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wreq::header::HeaderMap;

    #[test]
    fn test_query_noise() {
        let url = Url::parse("https://example.com/path").unwrap();
        let variant = add_query_noise(&url);
        assert!(variant.contains("_rand="));
    }

    #[test]
    fn test_utf16le() {
        let url = Url::parse("https://example.com/test").unwrap();
        let variant = encode_path_utf16le(&url);
        assert!(variant.contains("%ff%fe"));
    }

    #[test]
    fn test_double_slash() {
        let url = Url::parse("https://example.com/path").unwrap();
        let variant = double_slash(&url);
        assert!(variant.contains("//path"));
    }

    #[test]
    fn test_case_variation() {
        let url = Url::parse("https://example.com/admin").unwrap();
        let variant = case_variation(&url);
        assert!(variant.contains("aDmIn") || variant.contains("AdMiN"));
    }

    #[test]
    fn test_double_encode() {
        let url = Url::parse("https://example.com/api/v1").unwrap();
        let variant = double_encode(&url);
        assert!(variant.contains("%252F"));
    }

    #[test]
    fn test_path_parameter() {
        let url = Url::parse("https://example.com/path").unwrap();
        let variant = path_parameter(&url);
        assert!(variant.contains(";x="));
    }

    #[test]
    fn test_variant_budget() {
        let host = "test-budget.example.com";

        for _ in 0..WAF_VARIANT_BUDGET_PER_HOST {
            assert!(consume_variant_budget(host));
        }

        // Budget épuisé
        assert!(!consume_variant_budget(host));
    }

    #[test]
    fn test_is_high_value_path() {
        assert!(is_high_value_path("https://example.com/.env"));
        assert!(is_high_value_path("https://example.com/admin/login"));
        assert!(is_high_value_path("https://example.com/backup.sql"));
        assert!(!is_high_value_path("https://example.com/robots.txt"));
        assert!(!is_high_value_path("https://example.com/"));
    }

    #[test]
    fn test_waf_block_200_cloudflare_small_body_is_not_blocked() {
        // Régression §6-C point 5 : un 200 derrière Cloudflare n'est jamais un blocage,
        // même avec un petit corps.
        let mut headers = HeaderMap::new();
        headers.insert("server", "cloudflare".parse().unwrap());
        assert!(!is_waf_block(200, &headers, 100));
    }

    #[test]
    fn test_waf_block_403_is_blocked() {
        let headers = HeaderMap::new();
        assert!(is_waf_block(403, &headers, 100));
    }

    #[test]
    fn test_waf_block_429_is_blocked() {
        let headers = HeaderMap::new();
        assert!(is_waf_block(429, &headers, 100));
    }

    #[test]
    fn test_waf_block_503_generic_is_not_blocked() {
        let headers = HeaderMap::new();
        assert!(!is_waf_block(503, &headers, 100));
    }

    #[test]
    fn test_waf_block_500_with_cloudflare_small_body_is_blocked() {
        // L'heuristique cloudflare+petit-corps s'applique aux statuts >= 400 qui ne
        // sont ni 403/429 ni "503 sans en-tête WAF" (ce dernier cas est traité comme
        // générique, cf. test ci-dessous) — ici un 500 générique derrière Cloudflare.
        let mut headers = HeaderMap::new();
        headers.insert("server", "cloudflare".parse().unwrap());
        assert!(is_waf_block(500, &headers, 100));
    }

    #[test]
    fn test_waf_block_503_cloudflare_without_waf_header_is_not_blocked() {
        // Un 503 + `server: cloudflare` seul (sans cf-mitigated/x-datadome/
        // x-sucuri-block) reste un 503 générique : Cloudflare peut très bien relayer
        // un 503 légitime renvoyé par l'origine.
        let mut headers = HeaderMap::new();
        headers.insert("server", "cloudflare".parse().unwrap());
        assert!(!is_waf_block(503, &headers, 100));
    }
}
