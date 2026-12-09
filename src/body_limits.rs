//! Body limits : détermine la limite de taille de corps selon le Content-Type.
//!
//! Les valeurs vivent dans `config.rs` (règle 8 : une constante de réglage à un seul
//! endroit). Avant ce correctif, ce fichier dupliquait ses propres constantes locales
//! désalignées de `config.rs` : `LIMIT_JS=20 MiB` ici contre `BODY_MAX_JS_BYTES=32 MiB`
//! dans la config, `LIMIT_JSON=20 MiB` ici contre `BODY_MAX_JSON_BYTES=8 MiB`, et
//! `LIMIT_DEFAULT=5 MiB` qui n'existait même pas côté config (§6-C point 9).

use crate::config::{
    BODY_MAX_DEFAULT_BYTES, BODY_MAX_HTML_BYTES, BODY_MAX_JS_BYTES, BODY_MAX_JSON_BYTES,
};

/// Détermine la limite de body selon le Content-Type
pub fn get_body_limit(content_type: Option<&str>) -> usize {
    let ct = match content_type {
        Some(c) => c.to_lowercase(),
        None => return BODY_MAX_DEFAULT_BYTES,
    };

    if ct.contains("html") {
        BODY_MAX_HTML_BYTES
    } else if ct.contains("javascript") || ct.contains("ecmascript") {
        BODY_MAX_JS_BYTES
    } else if ct.contains("json") {
        BODY_MAX_JSON_BYTES
    } else {
        BODY_MAX_DEFAULT_BYTES
    }
}

/// Tronque un body selon la limite (pas de panique sur UTF-8).
///
/// Jamais appelée actuellement : `fetch.rs::read_body_limited` fait sa propre
/// troncature inline via `BytesMut` sur le flux d'octets brut (pas de souci de
/// frontière UTF-8 à ce stade, le texte n'est décodé qu'ensuite en lossy dans
/// `FetchResponse::text`/`text_lossy`). Gardée comme utilitaire autonome testé,
/// documentée morte dans AUDIT.md plutôt que supprimée.
#[allow(dead_code)]
pub fn truncate_body(body: &[u8], limit: usize) -> Vec<u8> {
    if body.len() <= limit {
        return body.to_vec();
    }

    // Tronquer à la limite
    let mut truncated = body.get(..limit).unwrap_or(body).to_vec();

    // Si UTF-8, ajuster pour ne pas couper un caractère multi-octets
    while !truncated.is_empty() && std::str::from_utf8(&truncated).is_err() {
        truncated.pop();
    }

    truncated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_html_limit() {
        assert_eq!(get_body_limit(Some("text/html; charset=utf-8")), BODY_MAX_HTML_BYTES);
        assert_eq!(get_body_limit(Some("TEXT/HTML")), BODY_MAX_HTML_BYTES);
    }

    #[test]
    fn test_js_limit() {
        assert_eq!(get_body_limit(Some("application/javascript")), BODY_MAX_JS_BYTES);
        assert_eq!(get_body_limit(Some("text/javascript")), BODY_MAX_JS_BYTES);
    }

    #[test]
    fn test_json_limit() {
        assert_eq!(get_body_limit(Some("application/json")), BODY_MAX_JSON_BYTES);
    }

    #[test]
    fn test_default_limit() {
        assert_eq!(get_body_limit(Some("image/png")), BODY_MAX_DEFAULT_BYTES);
        assert_eq!(get_body_limit(None), BODY_MAX_DEFAULT_BYTES);
    }

    #[test]
    fn test_js_and_json_limits_are_distinct_and_match_config() {
        // Régression §6-C point 9 : avant ce correctif JS et JSON valaient tous les
        // deux 20 MiB en dur ici, désalignés des deux valeurs distinctes de config.rs.
        assert_ne!(BODY_MAX_JS_BYTES, BODY_MAX_JSON_BYTES);
        assert_eq!(BODY_MAX_JS_BYTES, 33_554_432);
        assert_eq!(BODY_MAX_JSON_BYTES, 8_388_608);
    }

    #[test]
    fn test_truncate_simple() {
        let body = b"hello world";
        let truncated = truncate_body(body, 5);
        assert_eq!(truncated, b"hello");
    }

    #[test]
    fn test_truncate_utf8() {
        // Emoji 4 octets : 🔥 = F0 9F 94 A5
        let body = "hello🔥world".as_bytes();

        // Tronquer au milieu de l'emoji (8 octets)
        let truncated = truncate_body(body, 8);

        // Doit s'arrêter avant l'emoji pour préserver UTF-8
        assert!(std::str::from_utf8(&truncated).is_ok());
        assert_eq!(std::str::from_utf8(&truncated).unwrap(), "hello");
    }

    #[test]
    fn test_truncate_no_op() {
        let body = b"short";
        let truncated = truncate_body(body, 100);
        assert_eq!(truncated, body);
    }
}
