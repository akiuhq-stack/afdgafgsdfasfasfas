//! État RAM avec compteurs AtomicU64 alignés (pas de RwLock)

#![allow(dead_code)]

use crate::dedup::{DedupSet, Hash};
use crate::errors::StateError;
use crate::types::UrlId;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use dashmap::DashSet;
use parking_lot::Mutex;

/// Capacité du buffer de findings récents affiché par l'écran de scan (§6-E point 17).
const RECENT_FINDINGS_CAPACITY: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub rng_seed: u64,
    pub url_counter: u64,
    pub secret_counter: u64,
    pub incomplete_hosts: Vec<(String, u8)>,
    pub urls_verified: u64,
    pub urls_timeout: u64,
    pub urls_failed: u64,
    pub credentials_found: u64,
    pub hosts_vulnerable: u64,
    #[serde(default)]
    pub urls_processed: u64,
}

/// Compteur aligné pour éviter false-sharing
#[repr(align(64))]
struct AlignedCounter {
    value: AtomicU64,
}

impl AlignedCounter {
    fn new() -> Self {
        Self {
            value: AtomicU64::new(0),
        }
    }

    fn inc(&self) {
        self.value.fetch_add(1, Ordering::Relaxed);
    }

    fn get(&self) -> u64 {
        self.value.load(Ordering::Relaxed)
    }

    fn set(&self, val: u64) {
        self.value.store(val, Ordering::Relaxed);
    }
}

pub struct State {
    pub url_dedup: DedupSet,
    pub body_dedup: DedupSet,
    pub secret_dedup: DedupSet,
    pub url_counter: AtomicU64,
    pub secret_counter: AtomicU64,

    // Compteurs atomiques. Champ module-privé : `AlignedCounter` lui-même ne l'est
    // pas moins (ces champs n'ont jamais été lus hors de ce fichier, seulement via
    // les méthodes `get_*` ci-dessous — les déclarer `pub` déclenchait
    // `private_interfaces`, le type `AlignedCounter` n'étant pas nommable hors module).
    urls_verified: AlignedCounter,
    urls_timeout: AlignedCounter,
    urls_failed: AlignedCounter,
    credentials_found: AlignedCounter,
    /// Hôtes avec au moins un finding. Distinct de "vérifié" (§6-E point 14 : avant ce
    /// correctif, `vulnerable == verified` dans `scanner.rs`, ce qui comptait les
    /// hôtes simplement traités avec succès, pas ceux où un secret a été trouvé).
    vulnerable_found: AlignedCounter,

    /// URLs réellement consommées par un worker. Indispensable pour une progression
    /// exacte : `total_urls` compte des lignes d'entrée, alors que `verified/timeout/
    /// failed` sont des verdicts PAR HÔTE et ne peuvent pas servir de numérateur.
    urls_processed: AlignedCounter,

    /// Verdict terminal unique par hôte (verified XOR timeout XOR failed) : le
    /// premier enregistré gagne. Remplace 3 `DashSet` séparées qui permettaient à un
    /// même hôte d'être compté dans plusieurs catégories à la fois — par exemple une
    /// première URL en timeout puis une seconde vérifiée faisait compter l'hôte à la
    /// fois dans `urls_timeout` et `urls_verified` (§6-D point 13).
    hosts_terminal: DashSet<String>,
    /// Hôtes avec au moins un finding (indépendant du verdict terminal : un hôte peut
    /// très bien finir "verified" et être vulnérable en même temps).
    hosts_vulnerable: DashSet<String>,

    /// Derniers findings (host, family, valeur masquée) pour l'écran de scan — "voir
    /// que ça check vraiment" (§6-E point 17). Poussé par `pipeline::process_secrets`,
    /// drainé par `App::tick`. Vit sur `State` plutôt que sur `scanner::ScanProgress`
    /// (suggestion initiale du document) : c'est déjà l'objet partagé entre
    /// `pipeline.rs` (qui a besoin d'écrire à chaque finding) et `ScanProgress` côté
    /// UI (qui expose ce même `State` en lecture via `.state.get()`) — dupliquer le
    /// chemin ailleurs n'aurait rien changé d'observable.
    recent_findings: Mutex<VecDeque<(String, String, String)>>,

    checkpoint_path: PathBuf,
}

impl State {
    pub fn new(run_dir: &Path) -> Self {
        Self {
            url_dedup: DedupSet::with_capacity(1_000_000),
            body_dedup: DedupSet::with_capacity(100_000),
            secret_dedup: DedupSet::with_capacity(10_000),
            url_counter: AtomicU64::new(1),
            secret_counter: AtomicU64::new(1),
            urls_verified: AlignedCounter::new(),
            urls_timeout: AlignedCounter::new(),
            urls_failed: AlignedCounter::new(),
            urls_processed: AlignedCounter::new(),
            credentials_found: AlignedCounter::new(),
            vulnerable_found: AlignedCounter::new(),
            hosts_terminal: DashSet::new(),
            hosts_vulnerable: DashSet::new(),
            recent_findings: Mutex::new(VecDeque::with_capacity(RECENT_FINDINGS_CAPACITY)),
            checkpoint_path: run_dir.join("checkpoint.json"),
        }
    }

    /// Enregistre un finding récent pour l'affichage temps réel de l'écran de scan
    /// (borné à `RECENT_FINDINGS_CAPACITY`, le plus ancien est éjecté).
    pub fn push_recent_finding(&self, host: String, family: String, masked_value: String) {
        let mut buf = self.recent_findings.lock();
        if buf.len() >= RECENT_FINDINGS_CAPACITY {
            buf.pop_front();
        }
        buf.push_back((host, family, masked_value));
    }

    /// Draine tous les findings récents accumulés depuis le dernier appel.
    pub fn drain_recent_findings(&self) -> Vec<(String, String, String)> {
        let mut buf = self.recent_findings.lock();
        buf.drain(..).collect()
    }

    pub fn next_url_id(&self) -> UrlId {
        UrlId(self.url_counter.fetch_add(1, Ordering::Relaxed))
    }

    pub fn insert_url(&self, hash: Hash) -> bool {
        self.url_dedup.insert(hash)
    }

    pub fn contains_url(&self, hash: &Hash) -> bool {
        self.url_dedup.contains(hash)
    }

    pub fn insert_body(&self, hash: Hash) -> bool {
        self.body_dedup.insert(hash)
    }

    pub fn insert_secret(&self, hash: Hash) -> bool {
        self.secret_dedup.insert(hash)
    }

    pub fn inc_verified(&self) {
        self.urls_verified.inc();
    }

    pub fn inc_timeout(&self) {
        self.urls_timeout.inc();
    }

    pub fn inc_failed(&self) {
        self.urls_failed.inc();
    }

    pub fn inc_credentials(&self) {
        self.credentials_found.inc();
    }

    pub fn get_verified(&self) -> u64 {
        self.urls_verified.get()
    }

    pub fn get_timeout(&self) -> u64 {
        self.urls_timeout.get()
    }

    pub fn get_failed(&self) -> u64 {
        self.urls_failed.get()
    }

    pub fn get_credentials(&self) -> u64 {
        self.credentials_found.get()
    }

    pub fn get_vulnerable(&self) -> u64 {
        self.vulnerable_found.get()
    }

    pub fn inc_url_processed(&self) {
        self.urls_processed.inc();
    }

    pub fn get_urls_processed(&self) -> u64 {
        self.urls_processed.get()
    }

    /// Incrémente le compteur verified uniquement si c'est le premier verdict
    /// terminal enregistré pour ce host (verified/timeout/failed sont mutuellement
    /// exclusifs désormais, cf. commentaire sur `hosts_terminal`).
    pub fn inc_verified_for_host(&self, host: &str) -> bool {
        if self.hosts_terminal.insert(host.to_string()) {
            self.inc_verified();
            true
        } else {
            false
        }
    }

    /// Incrémente le compteur timeout uniquement si c'est le premier verdict
    /// terminal enregistré pour ce host.
    pub fn inc_timeout_for_host(&self, host: &str) -> bool {
        if self.hosts_terminal.insert(host.to_string()) {
            self.inc_timeout();
            true
        } else {
            false
        }
    }

    /// Incrémente le compteur failed uniquement si c'est le premier verdict
    /// terminal enregistré pour ce host.
    pub fn inc_failed_for_host(&self, host: &str) -> bool {
        if self.hosts_terminal.insert(host.to_string()) {
            self.inc_failed();
            true
        } else {
            false
        }
    }

    /// Incrémente le compteur "hôtes vulnérables" la première fois qu'un finding est
    /// rapporté pour cet hôte (§6-E point 14).
    pub fn inc_vulnerable_for_host(&self, host: &str) -> bool {
        if self.hosts_vulnerable.insert(host.to_string()) {
            self.vulnerable_found.inc();
            true
        } else {
            false
        }
    }

    // has_credentials_for_host supprimé - ne plus arrêter le scan au premier secret

    pub fn save_checkpoint(&self, rng_seed: u64, incomplete_hosts: Vec<(String, u8)>) -> Result<(), StateError> {
        let checkpoint = Checkpoint {
            rng_seed,
            url_counter: self.url_counter.load(Ordering::Relaxed),
            secret_counter: self.secret_counter.load(Ordering::Relaxed),
            incomplete_hosts,
            urls_verified: self.urls_verified.get(),
            urls_timeout: self.urls_timeout.get(),
            urls_failed: self.urls_failed.get(),
            urls_processed: self.urls_processed.get(),
            credentials_found: self.credentials_found.get(),
            hosts_vulnerable: self.vulnerable_found.get(),
        };

        let json = serde_json::to_string_pretty(&checkpoint)
            .map_err(|e| StateError::Io(std::io::Error::other(e)))?;

        let tmp_path = self.checkpoint_path.with_extension("tmp");
        let mut file = File::create(&tmp_path)?;
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp_path, &self.checkpoint_path)?;
        Ok(())
    }

    pub fn load_checkpoint(&self) -> Result<Option<Checkpoint>, StateError> {
        if !self.checkpoint_path.exists() {
            return Ok(None);
        }

        match fs::read_to_string(&self.checkpoint_path) {
            Ok(content) => {
                match serde_json::from_str::<Checkpoint>(&content) {
                    Ok(cp) => {
                        self.url_counter.store(cp.url_counter, Ordering::Relaxed);
                        self.secret_counter.store(cp.secret_counter, Ordering::Relaxed);
                        self.urls_verified.set(cp.urls_verified);
                        self.urls_timeout.set(cp.urls_timeout);
                        self.urls_failed.set(cp.urls_failed);
                        self.urls_processed.set(cp.urls_processed);
                        self.credentials_found.set(cp.credentials_found);
                        self.vulnerable_found.set(cp.hosts_vulnerable);
                        Ok(Some(cp))
                    }
                    Err(_) => Err(StateError::CorruptedCheckpoint),
                }
            }
            Err(e) => Err(StateError::Io(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_state_url_dedup() {
        let dir = tempdir().unwrap();
        let state = State::new(dir.path());

        let hash = crate::dedup::hash_string("http://example.com");
        assert!(state.insert_url(hash));
        assert!(!state.insert_url(hash));
        assert!(state.contains_url(&hash));
    }

    #[test]
    fn test_counters() {
        let dir = tempdir().unwrap();
        let state = State::new(dir.path());

        state.inc_verified();
        state.inc_verified();
        state.inc_timeout();

        assert_eq!(state.get_verified(), 2);
        assert_eq!(state.get_timeout(), 1);
        assert_eq!(state.get_failed(), 0);
    }

    #[test]
    fn test_checkpoint_save_load() {
        let dir = tempdir().unwrap();
        let state = State::new(dir.path());

        state.inc_verified();
        state.inc_verified();
        state.inc_timeout();

        state.save_checkpoint(12345, vec![("example.com".into(), 2)]).unwrap();

        let loaded = state.load_checkpoint().unwrap().unwrap();
        assert_eq!(loaded.rng_seed, 12345);
        assert_eq!(loaded.urls_verified, 2);
        assert_eq!(loaded.urls_timeout, 1);
        assert_eq!(loaded.incomplete_hosts.len(), 1);
    }

    #[test]
    fn test_host_terminal_verdict_is_mutually_exclusive() {
        // Régression §6-D point 13 : un hôte dont la première URL time out puis dont
        // une seconde réussit ne doit être compté qu'une fois, dans `urls_timeout`
        // (premier verdict), jamais aussi dans `urls_verified`.
        let dir = tempdir().unwrap();
        let state = State::new(dir.path());

        assert!(state.inc_timeout_for_host("example.com"));
        assert!(!state.inc_verified_for_host("example.com"));
        assert!(!state.inc_failed_for_host("example.com"));

        assert_eq!(state.get_timeout(), 1);
        assert_eq!(state.get_verified(), 0);
        assert_eq!(state.get_failed(), 0);
    }

    #[test]
    fn test_vulnerable_counted_once_per_host() {
        let dir = tempdir().unwrap();
        let state = State::new(dir.path());

        assert!(state.inc_vulnerable_for_host("example.com"));
        assert!(!state.inc_vulnerable_for_host("example.com"));
        assert!(state.inc_vulnerable_for_host("other.com"));

        assert_eq!(state.get_vulnerable(), 2);
    }

    #[test]
    fn test_recent_findings_bounded_and_drained() {
        let dir = tempdir().unwrap();
        let state = State::new(dir.path());

        for i in 0..12 {
            state.push_recent_finding(format!("host{i}.test"), "AWS".into(), "AKIA***MPLE".into());
        }

        let drained = state.drain_recent_findings();
        // Borné à RECENT_FINDINGS_CAPACITY malgré 12 push : les plus anciens sont éjectés.
        assert_eq!(drained.len(), 8);
        assert_eq!(drained.first().unwrap().0, "host4.test");
        assert_eq!(drained.last().unwrap().0, "host11.test");

        // Drainé : un second appel ne retrouve rien.
        assert_eq!(state.drain_recent_findings().len(), 0);
    }

    #[test]
    fn test_vulnerable_independent_from_terminal_verdict() {
        // Un hôte "verified" peut aussi être vulnérable : les deux compteurs sont
        // indépendants.
        let dir = tempdir().unwrap();
        let state = State::new(dir.path());

        assert!(state.inc_verified_for_host("example.com"));
        assert!(state.inc_vulnerable_for_host("example.com"));

        assert_eq!(state.get_verified(), 1);
        assert_eq!(state.get_vulnerable(), 1);
    }
}