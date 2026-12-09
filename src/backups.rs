//! Détection de fichiers de sauvegarde dans les réponses existantes

/// Extensions de fichiers de sauvegarde
const BACKUP_EXTENSIONS: &[&str] = &[
    ".sql",
    ".sql.gz",
    ".zip",
    ".tar",
    ".tar.gz",
    ".bak",
    ".old",
    "~",
    ".dump",
    ".tgz",
];

/// Signatures de contenu SQL
const SQL_SIGNATURES: &[&str] = &[
    "-- MySQL dump",
    "CREATE TABLE",
    "INSERT INTO",
    "-- PostgreSQL database dump",
];

/// Magic bytes pour archives
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
const GZIP_MAGIC: &[u8] = b"\x1f\x8b";

/// Détecte un fichier de sauvegarde dans une réponse HTTP
/// 
/// Retourne Some("BACKUP") si:
/// - Le path a une extension de sauvegarde
/// - Le corps contient la signature correspondante
pub fn detect(path: &str, body: &[u8]) -> Option<&'static str> {
    let path_lower = path.to_ascii_lowercase();
    
    // Vérifier l'extension
    let has_backup_ext = BACKUP_EXTENSIONS
        .iter()
        .any(|ext| path_lower.ends_with(ext));
    
    if !has_backup_ext {
        return None;
    }
    
    // SQL: vérifier signatures texte
    if path_lower.ends_with(".sql") || path_lower.ends_with(".dump") {
        let body_str = String::from_utf8_lossy(body);
        if SQL_SIGNATURES.iter().any(|sig| body_str.contains(sig)) {
            return Some("BACKUP");
        }
        return None;
    }
    
    // Archives compressées: vérifier magic bytes
    if path_lower.ends_with(".zip") {
        if body.starts_with(ZIP_MAGIC) {
            return Some("BACKUP");
        }
        return None;
    }
    
    if path_lower.ends_with(".gz") || path_lower.ends_with(".tgz") || path_lower.ends_with(".sql.gz") {
        if body.starts_with(GZIP_MAGIC) {
            return Some("BACKUP");
        }
        return None;
    }
    
    // .tar: magic à l'offset 257 ("ustar")
    if path_lower.ends_with(".tar") || path_lower.ends_with(".tar.gz") {
        if body.len() > 262 {
            if let Some(slice) = body.get(257..262) {
                if slice == b"ustar" {
                    return Some("BACKUP");
                }
            }
        }
        return None;
    }
    
    // .bak/.old/~: considérer valide si contenu non-HTML (pas de <!DOCTYPE ou <html)
    if path_lower.ends_with(".bak") || path_lower.ends_with(".old") || path_lower.ends_with("~") {
        let body_str = String::from_utf8_lossy(body);
        let is_html = body_str.contains("<!DOCTYPE") || body_str.contains("<html");
        if !is_html && body.len() > 100 {
            return Some("BACKUP");
        }
        return None;
    }
    
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_sql_dump() {
        let body = b"
            -- MySQL dump 10.13
            CREATE TABLE users (
                id INT PRIMARY KEY,
                username VARCHAR(50)
            );
            INSERT INTO users VALUES (1, 'admin');
        ";
        
        assert_eq!(detect("/backup.sql", body), Some("BACKUP"));
        assert_eq!(detect("/database.dump", body), Some("BACKUP"));
    }

    #[test]
    fn test_detect_html_200_without_signature() {
        let body = b"
            <!DOCTYPE html>
            <html><body>
            <h1>File not found</h1>
            </body></html>
        ";
        
        // Page HTML 200 sans signature SQL ne compte pas
        assert_eq!(detect("/backup.sql", body), None);
    }

    #[test]
    fn test_detect_zip_archive() {
        // Magic bytes ZIP
        let mut body = Vec::from(*b"PK\x03\x04");
        body.extend_from_slice(b"\x14\x00\x00\x00test.zip content");
        
        assert_eq!(detect("/backup.zip", &body), Some("BACKUP"));
    }

    #[test]
    fn test_detect_gzip_archive() {
        // Magic bytes gzip
        let mut body = Vec::from(*b"\x1f\x8b");
        body.extend_from_slice(b"\x08\x00\x00\x00\x00\x00test");
        
        assert_eq!(detect("/database.sql.gz", &body), Some("BACKUP"));
    }

    #[test]
    fn test_detect_wrong_extension() {
        let body = b"-- MySQL dump\nCREATE TABLE test;";
        
        // Extension non-backup
        assert_eq!(detect("/file.txt", body), None);
        assert_eq!(detect("/file.php", body), None);
    }
}
