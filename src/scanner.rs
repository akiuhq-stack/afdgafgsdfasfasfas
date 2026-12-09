//! Scanner wrapper pour TUI : lance le pipeline producer/workers

use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, TryRecvError},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use once_cell::sync::OnceCell;

use crate::pipeline::Pipeline;
use crate::state::State;
use crate::logger::Logger;
use crate::concurrency::ConcurrencyControl;

// `ScanProgress` n'a plus de champ `logger` : il n'était jamais renseigné (toujours
// `None`, cf. `Default` ci-dessous dans l'ancienne version) — le logger réel est créé
// dans `run_pipeline_scan` et passé directement au `Pipeline`, sans jamais passer par
// cette struct. Champ mort supprimé plutôt que câblé : rien ne le lisait (§6-E point 15).
pub struct ScanProgress {
    pub state: OnceCell<Arc<State>>,
    pub concurrency: OnceCell<ConcurrencyControl>,
    pub cancel: AtomicBool,
    pub token: tokio_util::sync::CancellationToken,
}

impl Default for ScanProgress {
    fn default() -> Self {
        Self {
            state: OnceCell::new(),
            concurrency: OnceCell::new(),
            cancel: AtomicBool::new(false),
            token: tokio_util::sync::CancellationToken::new(),
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct ScanStats {
    pub pct: f64,
    pub processed: u64,
    pub requests: u64,
    pub success: u64,
    pub failed: u64,
    pub vulnerable: u64,
    pub credentials: u64,
    pub timeouts: u64,
    pub processed_per_s: f64,
    pub requests_per_s: f64,
    pub concurrency_limit: usize,
    pub timeout_rate: f64,
    pub p95_ms: u64,
    pub in_flight: u64,
}

pub enum ScanOutcome {
    Done { elapsed: Duration, vulnerable: u64 },
    /// Jamais construit : contrairement à `count::CountOutcome::Cancelled`,
    /// `run_pipeline_scan` ne vérifie pas `progress.cancel`/`progress.token` pour
    /// retourner ce variant explicitement — l'annulation se propage via le
    /// `CancellationToken` jusqu'à ce que `Pipeline::run` retourne naturellement, et
    /// le résultat est alors rapporté comme `Done` (avec des compteurs partiels).
    /// Documenté mort dans AUDIT.md plutôt que câblé : changer ce comportement
    /// dépasse les 21 points du catalogue.
    #[allow(dead_code)]
    Cancelled,
}

pub struct ScanJob {
    /// Jamais relu après `spawn` (seul `worker_path`, le clone utilisé par le thread,
    /// l'est) — gardé pour un futur affichage ("scan de {path}"). Documenté mort.
    #[allow(dead_code)]
    pub path: PathBuf,
    #[allow(dead_code)]
    pub size: u64,
    pub total_urls: u64,
    pub progress: Arc<ScanProgress>,
    pub stats: ScanStats,
    pub cancelling: bool,
    rx: Receiver<Result<ScanOutcome>>,
    sampled_at: Instant,
    prev_processed: u64,
    prev_requests: u64,
}

impl ScanJob {
    pub fn spawn(path: PathBuf, size: u64, total_urls: u64) -> Result<Self> {
        let progress = Arc::new(ScanProgress::default());
        let worker_progress = Arc::clone(&progress);
        let worker_path = path.clone();

        let (tx, rx) = mpsc::channel();

        thread::Builder::new()
            .name("leakd-scanner".into())
            .spawn(move || {
                let result = run_pipeline_scan(&worker_path, &worker_progress);
                let _ = tx.send(result);
            })
            .context("failed to start scan thread")?;

        Ok(Self {
            path,
            size,
            total_urls,
            progress,
            stats: ScanStats::default(),
            cancelling: false,
            rx,
            sampled_at: Instant::now(),
            prev_processed: 0,
            prev_requests: 0,
        })
    }

    pub fn cancel(&mut self) {
        self.progress.token.cancel();
        self.progress.cancel.store(true, Ordering::Relaxed);
        self.cancelling = true;
    }

    pub fn sample(&mut self) {
        let Some(state) = self.progress.state.get() else { return };

        let verified = state.get_verified();
        let timeout = state.get_timeout();
        let failed = state.get_failed();
        let credentials = state.get_credentials();
        let vulnerable = state.get_vulnerable();
        
        // Total de requêtes terminées
        let requests_done = verified + timeout + failed;

        let now = Instant::now();
        let dt = now.duration_since(self.sampled_at).as_secs_f64();

        // Lissage : ne mettre à jour les taux que si dt >= 0.3s pour éviter les valeurs erratiques
        // Réduit de 0.5s à 0.3s pour être plus réactif
        if dt >= 0.3 {
            let d_proc = verified.saturating_sub(self.prev_processed);
            let d_req = requests_done.saturating_sub(self.prev_requests);

            // Calculer les taux instantanés
            let instant_proc_rate = d_proc as f64 / dt;
            let instant_req_rate = d_req as f64 / dt;
            
            // Lissage exponentiel avec alpha=0.4 (40% nouveau, 60% ancien) pour plus de réactivité
            let alpha = 0.4;
            self.stats.processed_per_s = alpha * instant_proc_rate + (1.0 - alpha) * self.stats.processed_per_s;
            self.stats.requests_per_s = alpha * instant_req_rate + (1.0 - alpha) * self.stats.requests_per_s;
            
            // Mettre à jour les références seulement quand on calcule les taux
            self.sampled_at = now;
            self.prev_processed = verified;
            self.prev_requests = requests_done;
        }

        // Stats courantes
        self.stats.processed = verified;
        self.stats.success = verified;
        self.stats.failed = failed;
        self.stats.timeouts = timeout;
        self.stats.requests = requests_done;
        self.stats.vulnerable = vulnerable;
        self.stats.credentials = credentials;
        
        // Progression réelle basée sur total_urls
        self.stats.pct = if self.total_urls > 0 {
            (requests_done as f64 / self.total_urls as f64 * 100.0).min(100.0)
        } else {
            0.0
        };

        if let Some(cc) = self.progress.concurrency.get() {
            let scaler = cc.scaler();
            self.stats.concurrency_limit = scaler.get_limit();
            self.stats.timeout_rate = scaler.get_window_timeout_rate();
            self.stats.p95_ms = scaler.get_window_p95();
            self.stats.in_flight = cc.in_flight_count();
        }
    }

    pub fn poll(&mut self) -> Option<Result<ScanOutcome>> {
        match self.rx.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err(anyhow::anyhow!("scan thread died"))),
        }
    }
}

impl Drop for ScanJob {
    fn drop(&mut self) {
        self.progress.token.cancel();
        self.progress.cancel.store(true, Ordering::Relaxed);
    }
}

fn run_pipeline_scan(path: &Path, progress: &Arc<ScanProgress>) -> Result<ScanOutcome> {
    let start = Instant::now();
    
    let epoch_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    
    let run_dir = std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join("run")
        .join(epoch_secs.to_string());
    
    std::fs::create_dir_all(&run_dir)?;
    
    // Créer le logger
    let log_path = run_dir.join("logs.txt");
    let logger = Arc::new(Logger::new(&log_path)?);
    let logger_clone = Arc::clone(&logger);
    logger.info("Starting scan pipeline");
    
    // Charger config Telegram si disponible (2 bots: valid + invalid)
    let telegram_config = crate::telegram::TelegramConfig::load()
        .map(|c| (c.valid_token, c.valid_chat_id, c.invalid_token, c.invalid_chat_id));
    
    // Lancer runtime tokio
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    
    // `.to_path_buf()`, pas `.clone()` : `path` est un `&Path` (depuis le correctif
    // clippy::ptr_arg ci-dessus), et `.clone()` sur un `&Path` clone la *référence*
    // (donne `&Path`), pas le contenu — `Pipeline::run` a besoin d'un `PathBuf` possédé.
    let path_buf = path.to_path_buf();
    rt.block_on(async move {
        let pipeline = Pipeline::new(run_dir, progress.token.clone(), telegram_config, logger_clone)?;
        let _ = progress.state.set(Arc::clone(&pipeline.state));
        let _ = progress.concurrency.set(pipeline.concurrency().clone());
        pipeline.run(path_buf).await
    })?;
    
    let elapsed = start.elapsed();
    // Hôtes avec au moins un finding, pas hôtes vérifiés (§6-E point 14).
    let vulnerable = progress.state.get().map_or(0, |s| s.get_vulnerable());

    logger.info(format!("Scan completed: {vulnerable} hosts vulnerable in {elapsed:?}"));

    Ok(ScanOutcome::Done { elapsed, vulnerable })
}






