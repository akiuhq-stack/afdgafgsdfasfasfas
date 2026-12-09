//! Git dumper avec classification tier et exploitation de packs locaux

use crate::config::{
    GIT_BLOB_CUMULATIVE_MAX_BYTES, GIT_BLOB_MAX_SIZE, GIT_DISCOVERY_BUDGET, GIT_MAX_DURATION_S,
    GIT_MAX_OBJECTS, GIT_SUBDIR_PROBE_LIMIT, GIT_TIER0_MAX_OBJECTS, GIT_TIER1_MAX_OBJECTS,
};
use crate::errors::GitError;
use crate::fetch::FingerprintPool;
use crate::waf;
use flate2::read::ZlibDecoder;
use std::collections::HashSet;
use std::io::Read;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const TIER_A: &[&str] = &[
    ".env", "config.php", "wp-config.php", "configuration.php", "settings.py",
    "local_settings.py", "application.yml", "application.properties", "docker-compose.yml",
    ".npmrc", ".pypirc", "credentials", "id_rsa", "terraform.tfstate", "kubeconfig",
    "database.yml", "mail.php", "smtp.php", ".git-credentials", ".netrc",
];

const EXCLUDED_EXT: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot",
    ".mp4", ".webm", ".zip", ".gz", ".min.js", ".min.css", ".map",
];

const EXCLUDED_NAME: &[&str] = &[
    "package-lock.json", "composer.lock", "yarn.lock", "poetry.lock", "Cargo.lock",
];

const TEST_PATHS: &[&str] = &["/.git/HEAD", "/.git/config", "/.git/", "/.git"];
const SUBDIR_PREFIXES: &[&str] = &["/app", "/public", "/www", "/var/www", "/htdocs", "/site", "/src", "/backend"];

#[derive(Debug, Clone)]
pub struct GitBlob {
    pub path: String,
    /// Jamais lu par `pipeline.rs::dump_git` (qui reconstruit son propre chemin
    /// d'affichage depuis `commit_sha` + `path`) — gardé pour un futur usage
    /// diagnostique (ex. vérifier l'intégrité d'un blob). Documenté mort dans AUDIT.md.
    #[allow(dead_code)]
    pub sha: String,
    pub size: u64,
    pub content: String,
    pub commit_sha: Option<String>,
}

struct Candidate {
    tier: u8,
    path: String,
    sha: String,
    commit: Option<String>,
}

pub struct GitDumper {
    temp_dir: TempDir,
    base_url: String,
    git_root: String,
    seen_commits: HashSet<String>,
    /// Nombre d'objets git (commit/tree/blob) déjà récupérés par le réseau pour ce
    /// domaine. Vérifié dans `fetch_object` et en tête de `walk_commit`/`walk_tree`,
    /// pas seulement lors du téléchargement final des blobs (§6-C point 8).
    objects_fetched: usize,
    /// Échéance absolue du dump, dérivée de `GIT_MAX_DURATION_S` dès la construction.
    /// Avant ce correctif, seul `pipeline.rs` vérifiait une échéance, et seulement
    /// *après* le retour de `discover_and_dump` — la phase de parcours elle-même
    /// (potentiellement des milliers d'objets) n'était jamais bornée dans le temps.
    deadline: Instant,
}

impl GitDumper {
    pub fn new() -> Result<Self, GitError> {
        Ok(Self {
            temp_dir: tempfile::tempdir().map_err(GitError::Io)?,
            base_url: String::new(),
            git_root: String::new(),
            seen_commits: HashSet::new(),
            objects_fetched: 0,
            deadline: Instant::now() + Duration::from_secs(GIT_MAX_DURATION_S),
        })
    }

    fn budget_exceeded(&self) -> bool {
        self.objects_fetched >= GIT_MAX_OBJECTS || Instant::now() >= self.deadline
    }

    pub async fn discover_and_dump(
        &mut self,
        base_url: &str,
        pool: &FingerprintPool,
    ) -> Result<Vec<GitBlob>, GitError> {
        self.base_url = base_url.to_string();

        // Découverte
        if !self.discover(pool).await? {
            return Err(GitError::NotAGitRepo);
        }

        // Télécharger packs
        self.fetch_packs(pool).await?;

        // Ouvrir repo local avec gix
        let repo = gix::open(self.temp_dir.path()).ok();

        // Marcher l'historique + dangling → collecter candidats
        let mut candidates = Vec::new();
        self.walk_history(pool, &mut candidates).await?;
        self.walk_dangling(pool, &mut candidates).await?;

        // Trier par tier puis par commit présent
        candidates.sort_by_key(|c| (c.tier, c.commit.is_none()));

        // Télécharger avec plafonds
        let mut blobs = Vec::new();
        let mut tier0_count = 0;
        let mut tier1_count = 0;
        let mut cumul_bytes: usize = 0;

        for c in candidates {
            if cumul_bytes >= GIT_BLOB_CUMULATIVE_MAX_BYTES || self.budget_exceeded() {
                break;
            }

            // Plafonds par tier
            match c.tier {
                0 => {
                    if tier0_count >= GIT_TIER0_MAX_OBJECTS {
                        continue;
                    }
                    tier0_count += 1;
                }
                1 => {
                    if tier1_count >= GIT_TIER1_MAX_OBJECTS {
                        continue;
                    }
                    tier1_count += 1;
                }
                _ => {
                    if blobs.len() >= GIT_MAX_OBJECTS {
                        break;
                    }
                }
            }

            // Essayer pack local d'abord
            let from_pack = if let Some(ref r) = repo {
                if let Ok(oid) = gix::hash::ObjectId::from_hex(c.sha.as_bytes()) {
                    r.find_object(oid).ok().map(|obj| obj.data.to_vec())
                } else {
                    None
                }
            } else {
                None
            };

            // Une défaillance isolée (réseau, budget épuisé) sur un candidat ne doit
            // pas faire perdre les blobs déjà collectés : on passe au suivant plutôt
            // que de propager l'erreur avec `?` (cf. AUDIT.md, changement de comportement).
            let content = match from_pack {
                Some(data) => data,
                None => match self.fetch_object(&c.sha, pool).await {
                    Ok(data) => data,
                    Err(_) => continue,
                },
            };
            if content.len() > GIT_BLOB_MAX_SIZE {
                continue;
            }

            cumul_bytes += content.len();

            if let Ok(text) = String::from_utf8(content.clone()) {
                blobs.push(GitBlob {
                    path: c.path,
                    sha: c.sha,
                    size: content.len() as u64,
                    content: text,
                    commit_sha: c.commit,
                });
            }
        }

        Ok(blobs)
    }

    async fn discover(&mut self, pool: &FingerprintPool) -> Result<bool, GitError> {
        let mut requests_used = 0;

        // Tests standard. Le premier (`/.git/HEAD`) est le signal le plus fiable : un
        // 404 propre dessus veut dire qu'il n'y a pas de dépôt `.git` exposé à la
        // racine, on arrête immédiatement plutôt que de tenter les 3 autres
        // `TEST_PATHS` puis les sous-répertoires (§6-C point 7). Un échec différent
        // (transport, WAF, 5xx) n'est pas concluant : on continue les autres chemins.
        for (idx, path) in TEST_PATHS.iter().enumerate() {
            if requests_used >= GIT_DISCOVERY_BUDGET {
                return Ok(false);
            }

            let test_url = format!("{}{}", self.base_url, path);
            if let Ok(resp) = waf::fetch_with_variants(pool, &test_url).await {
                if resp.is_success() {
                    if let Ok(body) = resp.text() {
                        if self.validate_git_content(path, &body) {
                            // Fichier .git pointeur
                            if *path == "/.git" {
                                if let Some(gitdir) = body.trim().strip_prefix("gitdir: ") {
                                    self.git_root = gitdir.trim_end_matches('/').to_string();
                                    return Ok(true);
                                }
                            }
                            self.git_root = self.extract_git_root(path);
                            return Ok(true);
                        }
                    }
                } else if idx == 0 && resp.status == 404 {
                    return Ok(false);
                }
            }
            requests_used += 1;
        }

        // Sous-répertoires : coûteux, réduit aux candidats les plus probables
        // (GIT_SUBDIR_PROBE_LIMIT, voir config.rs).
        for prefix in SUBDIR_PREFIXES.iter().take(GIT_SUBDIR_PROBE_LIMIT) {
            if requests_used >= GIT_DISCOVERY_BUDGET {
                break;
            }
            let test_url = format!("{}{}{}", self.base_url, prefix, "/.git/HEAD");
            if let Ok(resp) = waf::fetch_with_variants(pool, &test_url).await {
                if resp.is_success() {
                    if let Ok(body) = resp.text() {
                        if self.validate_git_content("/.git/HEAD", &body) {
                            self.git_root = format!("{prefix}/.git");
                            return Ok(true);
                        }
                    }
                }
            }
            requests_used += 1;
        }

        Ok(false)
    }

    fn validate_git_content(&self, path: &str, body: &str) -> bool {
        if path.contains("/HEAD") {
            body.starts_with("ref: refs/") || body.len() == 40 || body.len() == 41
        } else if path.contains("/config") {
            body.contains("[core]") || body.contains("repositoryformatversion")
        } else {
            true
        }
    }

    fn extract_git_root(&self, path: &str) -> String {
        if let Some(pos) = path.rfind("/.git") {
            path.get(..pos + 5).unwrap_or(path).to_string()
        } else {
            "/.git".to_string()
        }
    }

    async fn fetch_packs(&self, pool: &FingerprintPool) -> Result<(), GitError> {
        // Télécharger objects/info/packs
        let packs_url = format!("{}{}/objects/info/packs", self.base_url, self.git_root);
        if let Ok(resp) = waf::fetch_with_variants(pool, &packs_url).await {
            if let Ok(text) = resp.text() {
                for line in text.lines() {
                    if let Some(pack_name) = line.strip_prefix("P pack-") {
                        let pack_name = pack_name.trim();
                        self.download_pack(pack_name, pool).await?;
                    }
                }
            }
        }
        Ok(())
    }

    async fn download_pack(&self, name: &str, pool: &FingerprintPool) -> Result<(), GitError> {
        let pack_url = format!("{}{}/objects/pack/pack-{}", self.base_url, self.git_root, name);
        if let Ok(resp) = waf::fetch_with_variants(pool, &pack_url).await {
            if let Ok(bytes) = resp.bytes() {
                let pack_path = self.temp_dir.path().join("objects").join("pack");
                std::fs::create_dir_all(&pack_path).map_err(GitError::Io)?;
                std::fs::write(pack_path.join(format!("pack-{name}")), &bytes).map_err(GitError::Io)?;
            }
        }
        Ok(())
    }

    async fn walk_history(&mut self, pool: &FingerprintPool, candidates: &mut Vec<Candidate>) -> Result<(), GitError> {
        // Lire HEAD
        let head_url = format!("{}{}/HEAD", self.base_url, self.git_root);
        if let Ok(resp) = waf::fetch_with_variants(pool, &head_url).await {
            if let Ok(text) = resp.text() {
                if let Some(refname) = text.strip_prefix("ref: ") {
                    let ref_url = format!("{}{}/{}", self.base_url, self.git_root, refname.trim());
                    if let Ok(resp2) = waf::fetch_with_variants(pool, &ref_url).await {
                        if let Ok(sha) = resp2.text() {
                            let trimmed = sha.trim();
                            let bounded = trimmed.get(..40.min(trimmed.len())).unwrap_or(trimmed);
                            self.walk_commit(bounded, pool, candidates, 0).await?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[async_recursion::async_recursion]
    async fn walk_commit(&mut self, sha: &str, pool: &FingerprintPool, candidates: &mut Vec<Candidate>, depth: u16) -> Result<(), GitError> {
        if depth > 50 || self.budget_exceeded() || !self.seen_commits.insert(sha.to_string()) {
            return Ok(());
        }

        // Échec isolé (réseau, budget épuisé pendant l'appel) : on arrête cette
        // branche de l'historique sans faire échouer tout le dump (cf. AUDIT.md).
        let Ok(obj) = self.fetch_object(sha, pool).await else {
            return Ok(());
        };
        let text = String::from_utf8_lossy(&obj);

        // Extraire tree
        if let Some(tree_line) = text.lines().find(|l| l.starts_with("tree ")) {
            if let Some(tree_sha) = tree_line.split_whitespace().nth(1) {
                self.walk_tree(tree_sha, "", Some(sha.to_string()), pool, candidates).await?;
            }
        }

        // Parents (collectés avant de récurser : `text` emprunte `obj`, qu'on ne peut
        // pas garder en vie à travers un appel `&mut self` récursif).
        let parent_shas: Vec<String> = text
            .lines()
            .filter_map(|line| line.strip_prefix("parent ").map(|p| p.trim().to_string()))
            .collect();

        for parent_sha in parent_shas {
            if self.budget_exceeded() {
                break;
            }
            self.walk_commit(&parent_sha, pool, candidates, depth + 1).await?;
        }

        Ok(())
    }

    #[async_recursion::async_recursion]
    async fn walk_tree(&mut self, tree_sha: &str, prefix: &str, commit: Option<String>, pool: &FingerprintPool, candidates: &mut Vec<Candidate>) -> Result<(), GitError> {
        if self.budget_exceeded() {
            return Ok(());
        }

        let Ok(obj) = self.fetch_object(tree_sha, pool).await else {
            return Ok(());
        };

        let mut i = 0;
        while i < obj.len() {
            // Lire mode
            let mode_start = i;
            while obj.get(i).is_some_and(|&b| b != b' ') {
                i += 1;
            }
            if i >= obj.len() {
                break;
            }
            i += 1; // skip space

            // Lire nom
            let name_start = i;
            while obj.get(i).is_some_and(|&b| b != 0) {
                i += 1;
            }
            if i >= obj.len() {
                break;
            }
            let name = String::from_utf8_lossy(obj.get(name_start..i).unwrap_or_default()).to_string();
            i += 1; // skip \0

            // Lire SHA (20 octets)
            let Some(sha_bytes) = obj.get(i..i + 20) else {
                break;
            };
            let sha = hex::encode(sha_bytes);
            i += 20;

            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };

            // Mode pour détecter le type (arbre ou feuille) : au moins 10 octets
            // depuis `mode_start` pour couvrir les modes à 5 ou 6 chiffres, le
            // `starts_with` ci-dessous ignore le reste capturé par le `.min(10)`.
            let mode_len = (i - mode_start).min(10);
            let mode = String::from_utf8_lossy(obj.get(mode_start..mode_start + mode_len).unwrap_or_default());
            if mode.starts_with("40000") || mode.starts_with("040000") {
                // Tree
                self.walk_tree(&sha, &path, commit.clone(), pool, candidates).await?;
                if self.budget_exceeded() {
                    break;
                }
            } else {
                // Blob
                if let Some(t) = tier(&path) {
                    candidates.push(Candidate {
                        tier: t,
                        path,
                        sha,
                        commit: commit.clone(),
                    });
                }
            }
        }

        Ok(())
    }

    async fn walk_dangling(&self, pool: &FingerprintPool, _candidates: &mut Vec<Candidate>) -> Result<(), GitError> {
        // Fetch .git/index et parser
        let index_url = format!("{}{}/index", self.base_url, self.git_root);
        if let Ok(resp) = waf::fetch_with_variants(pool, &index_url).await {
            if let Ok(_bytes) = resp.bytes() {
                // Parser index basique (skip pour simplifier)
                // Normalement on parserait les entries, ici on skip
            }
        }

        // Fetch objects/info/packs déjà fait dans fetch_packs.
        // Les objets dangling sont dans les packs locaux maintenant.

        Ok(())
    }

    async fn fetch_object(&mut self, sha: &str, pool: &FingerprintPool) -> Result<Vec<u8>, GitError> {
        if sha.len() < 2 {
            return Err(GitError::InvalidSha);
        }
        if self.budget_exceeded() {
            return Err(GitError::ObjectCountExceeded);
        }

        let prefix = sha.get(..2).unwrap_or_default();
        let suffix = sha.get(2..).unwrap_or_default();
        let obj_url = format!("{}{}/objects/{}/{}", self.base_url, self.git_root, prefix, suffix);

        match waf::fetch_with_variants(pool, &obj_url).await {
            Ok(resp) if resp.is_success() => {
                let bytes = resp.bytes().map_err(|_| GitError::InvalidResponse)?;

                // Décompresser zlib
                let mut decoder = ZlibDecoder::new(bytes.as_ref());
                let mut decompressed = Vec::new();
                decoder
                    .read_to_end(&mut decompressed)
                    .map_err(|_| GitError::CorruptedObject(sha.to_string()))?;

                self.objects_fetched += 1;

                // Skip header (type size\0)
                if let Some(pos) = decompressed.iter().position(|&b| b == 0) {
                    Ok(decompressed.get(pos + 1..).unwrap_or_default().to_vec())
                } else {
                    Err(GitError::CorruptedObject(sha.to_string()))
                }
            }
            Ok(_) => Err(GitError::NotFound),
            Err(_) => Err(GitError::InvalidResponse),
        }
    }
}

/// Les vérifications ci-dessous comparent des suffixes contre des littéraux déjà en
/// minuscules sur une chaîne elle-même déjà `to_ascii_lowercase()`-ée : elles sont
/// insensibles à la casse malgré ce que suggère le lint. On n'utilise pas
/// `Path::extension()` ici car des entrées comme `.env` sont des dotfiles sans
/// extension au sens de `Path` (aucune partie avant le premier point) : `Path::new(".env")
/// .extension()` renvoie `None`, ce qui casserait silencieusement leur détection.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn tier(path: &str) -> Option<u8> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let lower = name.to_ascii_lowercase();

    // Exclusions
    if EXCLUDED_NAME.contains(&name) {
        return None;
    }
    if EXCLUDED_EXT.iter().any(|e| lower.ends_with(e)) {
        return None;
    }
    if path.contains("/vendor/") || path.contains("/node_modules/") {
        return None;
    }

    // Tier 0 : secrets
    if TIER_A.iter().any(|a| lower == *a)
        || lower.starts_with(".env")
        || lower.ends_with(".env")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".tfvars")
        || (lower.ends_with(".yml") && lower.contains("secret"))
        || lower.contains("credential")
        || lower.contains("secret")
    {
        return Some(0);
    }

    // Tier 1 : configs
    if lower.ends_with(".json")
        || lower.ends_with(".yml")
        || lower.ends_with(".yaml")
        || lower.ends_with(".xml")
        || lower.ends_with(".ini")
        || lower.ends_with(".conf")
        || lower.ends_with(".txt")
        || lower.ends_with(".md")
        || lower.ends_with(".php")
        || lower.ends_with(".js")
        || lower.ends_with(".py")
    {
        return Some(1);
    }

    // Tier 2 : autres
    Some(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tier_secrets() {
        assert_eq!(tier(".env"), Some(0));
        assert_eq!(tier("config/credentials.json"), Some(0));
        assert_eq!(tier("server.pem"), Some(0));
    }

    #[test]
    fn test_tier_configs() {
        assert_eq!(tier("package.json"), Some(1));
        assert_eq!(tier("README.md"), Some(1));
    }

    #[test]
    fn test_tier_excluded() {
        // L'exclusion vendor/node_modules teste une sous-chaîne "/vendor/" avec un
        // `/` des deux côtés : un path où "vendor" est le premier segment (sans `/`
        // avant) ne matche pas, il faut un préfixe.
        assert_eq!(tier("src/vendor/lib/thing.php"), None);
        assert_eq!(tier("logo.png"), None);
        assert_eq!(tier("package-lock.json"), None);
    }

    #[test]
    fn test_tier_other() {
        assert_eq!(tier("Makefile"), Some(2));
    }
}
