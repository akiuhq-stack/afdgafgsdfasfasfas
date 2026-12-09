//! Liste de paths pour scanner - organisés par priorité
//! Bloc 1: Secrets et credentials (high value)
//! Bloc 2: Configs et panels
//! Bloc 3: Reste
//!
//! Toutes les entrées commencent par `/` (§6-F point 18) : le BLOC 1 en était
//! historiquement dépourvu, ce qui — combiné au bug de jointure d'URL de
//! `pipeline.rs` (§6-B point 1, corrigé séparément) — produisait des hôtes
//! inexistants comme `https://host.env`. `build_path_url` dans `pipeline.rs` gère
//! maintenant les deux formes de toute façon, mais la table reste normalisée pour
//! que la convention soit évidente à la lecture.
//!
//! `/admin` et `/admin/` (doublon, une seule requête conservée) et les trois chemins
//! `/.git/HEAD`, `/.git/config`, `/.git/index` ont été retirés : `gitdump.rs` possède
//! la détection `.git` (voir `TEST_PATHS` dans `gitdump.rs`) et les sondait déjà en
//! double. `.gitconfig`/`.git-credentials` restent : ce sont des fichiers distincts
//! du répertoire `.git`, pas couverts par la détection de `gitdump.rs`.

pub const PATHS: &[&str] = &[
    // ============================================================
    // BLOC 1: SECRETS ET CREDENTIALS - Priorité maximale
    // ============================================================

    // .env files
    "/.env",
    "/.env.local",
    "/.env.prod",
    "/.env.production",
    "/.env.staging",
    "/.env.dev",
    "/.env.development",
    "/.env.test",
    "/.env.backup",
    "/.env.old",
    "/.env.bak",
    "/config/.env",

    // Git (fichiers hors du répertoire .git lui-même, cf. note plus haut)
    "/.git-credentials",
    "/.gitconfig",

    // WordPress
    "/wp-config.php",
    "/wp-config.php.bak",
    "/wp-config.old",
    "/wp-config.php.old",

    // General config files
    "/config.php",
    "/config.php.bak",
    "/settings.php",

    // Credentials & keys
    "/credentials",
    "/credentials.json",
    "/service-account.json",
    "/key.json",
    "/keys.json",
    "/secret.json",
    "/secrets.json",
    "/id_rsa",
    "/id_rsa.pub",
    "/id_dsa",
    "/.ssh/id_rsa",
    "/.ssh/id_dsa",
    "/.ssh/authorized_keys",
    "/privatekey.pem",
    "/server.key",
    "/cert.pem",

    // AWS & Cloud
    "/.aws/credentials",
    "/aws-credentials",
    "/terraform.tfstate",
    "/terraform.tfstate.backup",
    "/.terraform/terraform.tfstate",

    // Kubernetes
    "/kubeconfig",
    "/.kube/config",

    // Laravel Ignition (debug page exposant .env complet)
    "/_ignition/health-check",
    "/_ignition/execute-solution",
    "/ignition/api/health-check",
    "/_ignition/api/health-check",
    "/_ignition/scripts/flare.js",
    "/admin/_ignition/health-check",
    "/api/_ignition/health-check",

    // Joomla configurations
    "/configuration.php",
    "/administrator/configuration.php",
    "/configuration.php.bak",
    "/configuration.php.old",
    "/configuration.php.save",
    "/administrator/logs/error.php",
    "/administrator/backups/backup.jpa",
    "/administrator/backups/output.sql",
    "/administrator/components/com_akeeba/backup/output.sql",
    "/backups/backup.jpa",

    // Database dumps & backups (étendu)
    "/database.sql",
    "/db.sql",
    "/backup.sql",
    "/dump.sql",
    "/data.sql",
    "/export.sql",
    "/mysql.sql",
    "/postgres.sql",
    "/database.sql.gz",
    "/backup.sql.gz",
    "/dump.sql.gz",
    "/backup-2024.sql",
    "/backup-2023.sql",
    "/db-backup.sql",
    "/site-backup.sql",

    // Webshells (PHP)
    "/c99.php",
    "/r57.php",
    "/wso.php",
    "/shell.php",
    "/cmd.php",
    "/backdoor.php",
    "/b374k.php",
    "/angel.php",
    "/cgitelnet.php",
    "/bypass.php",
    "/fox.php",
    "/uploads/shell.php",
    "/uploads/c99.php",
    "/uploads/cmd.php",
    "/files/shell.php",
    "/images/shell.php",
    "/tmp/shell.php",
    "/media/shell.php",
    
    // Webshells (ASP/ASPX)
    "/cmd.asp",
    "/cmd.aspx",
    "/shell.asp",
    "/shell.aspx",
    "/webshell.aspx",

    // Webshells (JSP)
    "/cmd.jsp",
    "/shell.jsp",
    "/jspshell.jsp",

    // Archives
    "/backup.zip",
    "/backup.tar.gz",
    "/site.zip",
    "/www.zip",
    "/web.zip",
    "/public.zip",
    "/source.zip",
    "/code.zip",
    "/app.zip",
    "/db.tar.gz",
    "/database.tar.gz",
    "/backup.tar",
    "/site.tar.gz",

    // Backup extensions
    "/config.bak",
    "/config.old",
    "/config~",
    "/index.php.bak",
    "/index.html.bak",
    "/web.config.bak",

    // ============================================================
    // BLOC 2: CONFIGS ET PANELS
    // ============================================================

    // Application configs
    "/config.json",
    "/config.yml",
    "/config.yaml",
    "/settings.json",
    "/appsettings.json",
    "/application.properties",
    "/application.yml",
    "/database.yml",
    "/web.config",
    "/app.config",

    // Framework configs
    "/composer.json",
    "/package.json",
    "/Gemfile",
    "/requirements.txt",
    "/Pipfile",
    "/pom.xml",
    "/build.gradle",

    // Admin panels
    "/admin",
    "/administrator",
    "/admin.php",
    "/wp-admin",
    "/wp-login.php",
    "/phpmyadmin",
    "/phpMyAdmin",
    "/pma",
    "/adminer.php",
    "/adminer",
    "/manager/html",
    "/manager",

    // CMS specific
    "/wp-content/debug.log",
    "/wp-json/wp/v2/users",
    "/readme.html",
    "/license.txt",
    "/xmlrpc.php",

    // Control panels
    "/cpanel",
    "/cPanel",
    "/webmail",
    "/plesk",
    "/directadmin",

    // ============================================================
    // BLOC 3: RESTE - Découverte générale
    // ============================================================

    // API endpoints
    "/api",
    "/api/v1",
    "/api/v2",
    "/graphql",
    "/swagger",
    "/swagger.json",
    "/swagger-ui",
    "/api-docs",
    "/openapi.json",

    // Common files
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/humans.txt",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",

    // Server info
    "/phpinfo.php",
    "/info.php",
    "/test.php",
    "/server-status",
    "/server-info",

    // Logs
    "/error_log",
    "/error.log",
    "/access.log",
    "/debug.log",
    "/app.log",
    "/application.log",
    "/.log",

    // Docker & containers
    "/docker-compose.yml",
    "/Dockerfile",
    "/.dockerignore",
    "/kubernetes.yml",
    "/k8s.yml",

    // CI/CD
    "/.gitlab-ci.yml",
    "/.travis.yml",
    "/Jenkinsfile",
    "/.circleci/config.yml",
    "/.github/workflows",

    // Source control (hors .git, voir note en tête de fichier)
    "/.svn/entries",
    "/.hg/",
    "/.bzr/",

    // Misc sensitive
    "/backup",
    "/backups",
    "/tmp",
    "/temp",
    "/cache",
    "/uploads",
    "/files",
    "/documents",
    "/download",
    "/downloads",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_paths_start_with_slash() {
        for p in PATHS {
            assert!(p.starts_with('/'), "entrée sans '/' initial : {p}");
        }
    }

    #[test]
    fn test_no_duplicate_paths() {
        let mut seen = std::collections::HashSet::new();
        for p in PATHS {
            assert!(seen.insert(*p), "entrée dupliquée : {p}");
        }
    }

    #[test]
    fn test_git_paths_not_present() {
        // La détection .git appartient à gitdump.rs (§6-F point 18) : ces 3 chemins
        // ne doivent plus apparaître dans PATHS pour éviter le double scan.
        for forbidden in ["/.git/HEAD", "/.git/config", "/.git/index"] {
            assert!(!PATHS.contains(&forbidden), "{forbidden} devrait être retiré de PATHS");
        }
    }
}
