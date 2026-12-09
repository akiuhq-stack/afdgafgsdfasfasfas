//! Détection de webshells dans les réponses existantes

/// Marqueurs caractéristiques de webshells
const SHELL_MARKERS: &[&str] = &[
    "FilesMan",
    "b374k",
    "c99shell",
    "r57shell",
    "WSO ",
    "$_POST['cmd']",
    "$_POST[\"cmd\"]",
    "passthru(",
    "shell_exec(",
    "system($_",
    "eval($_",
    "b374k.",
];

/// Détecte un webshell dans une réponse HTTP
/// 
/// Retourne Some("WEBSHELL") si:
/// - Le path a une extension .php/.asp/.aspx/.jsp
/// - Le corps contient au moins 2 marqueurs (un seul = faux positif doc/forum)
pub fn detect(path: &str, body: &str) -> Option<&'static str> {
    // Vérifier l'extension du fichier
    let path_lower = path.to_ascii_lowercase();
    let has_script_ext = path_lower.ends_with(".php")
        || path_lower.ends_with(".asp")
        || path_lower.ends_with(".aspx")
        || path_lower.ends_with(".jsp");
    
    if !has_script_ext {
        return None;
    }
    
    // Compter les marqueurs présents
    let marker_count = SHELL_MARKERS
        .iter()
        .filter(|marker| body.contains(*marker))
        .count();
    
    if marker_count >= 2 {
        Some("WEBSHELL")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_webshell_positive() {
        let body = r#"
            <?php
            // c99shell modified
            if (isset($_POST['cmd'])) {
                system($_POST['cmd']);
            }
            echo "FilesMan v1.0";
            ?>
        "#;
        
        assert_eq!(detect("/uploads/c99.php", body), Some("WEBSHELL"));
    }

    #[test]
    fn test_detect_html_without_markers() {
        let body = r#"
            <!DOCTYPE html>
            <html><body>
            <h1>Normal page</h1>
            <p>This is a documentation page about shell_exec</p>
            </body></html>
        "#;
        
        // Un seul marqueur ne suffit pas
        assert_eq!(detect("/doc/functions.php", body), None);
    }

    #[test]
    fn test_detect_wrong_extension() {
        let body = "FilesMan c99shell system($_POST";
        
        // Extension non-script
        assert_eq!(detect("/file.txt", body), None);
        assert_eq!(detect("/file.html", body), None);
    }
}
