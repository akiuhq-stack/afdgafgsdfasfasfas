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
    pub urls_processed: u64,
}

pub enum ScanOutcome {
    Done { elapsed: Duration, vulnerable: u64 },
    #[allow(dead_code)]
    Cancelled,
}

pub struct ScanJob {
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
    prev_processed_urls: u64,
    prev_requests: u64,
    stall_detector: StallDetector,
}

struct StallDetector {
    last_progress: u64,
    stall_since: Option<Instant>,
    stall_threshold: Duration,
    min_progress_threshold: u64,
}

impl StallDetector {
    fn new() -> Self {
        Self {
            last_progress: 0,
            stall_since: None,
            stall_threshold: Duration::from_secs(180), // 180s sans progrès (3 minutes) pour tolérer les lenteurs réseau
            min_progress_threshold: 10, // Au moins 10 URLs doivent être traitées avant de surveiller
        }
    }
    
    fn check(&mut self, current_progress: u64) -> bool {
        // Ne pas surveiller avant d'avoir traité un minimum d'URLs
        if current_progress < self.min_progress_threshold {
            self.last_progress = current_progress;
            return false;
        }

        if current_progress > self.last_progress {
            self.last_progress = current_progress;
            self.stall_since = None;
            false
        } else {
            if self.stall_since.is_none() {
                self.stall_since = Some(Instant::now());
            }
            
            if let Some(since) = self.stall_since {
                let stalled = since.elapsed() > self.stall_threshold;
                if stalled {
                    eprintln!("[WATCHDOG] Stall détecté: {} URLs traitées, bloqué depuis {:?}",
                        current_progress, since.elapsed());
                }
                stalled
            } else {
                false
            }
        }
    }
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
            prev_processed_urls: 0,
            prev_requests: 0,
            stall_detector: StallDetector::new(),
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
        
        let requests_done = verified + timeout + failed;
        let processed_urls = state.get_urls_processed();

        // Watchdog : surveiller urls_processed (URLs commencées) au lieu de requests_done (URLs terminées)
        if self.stall_detector.check(processed_urls) && !self.cancelling {
            eprintln!("[WATCHDOG] Scanner bloqué détecté - force restart");
            eprintln!("[WATCHDOG] Stats: verified={}, timeout={}, failed={}, urls_processed={}", 
                verified, timeout, failed, processed_urls);
            eprintln!("[WATCHDOG] Concurrency: limit={}, in_flight={}, timeout_rate={:.1}%, p95={}ms",
                self.stats.concurrency_limit, self.stats.in_flight, 
                self.stats.timeout_rate, self.stats.p95_ms);
            self.cancel();
        }

        let now = Instant::now();
        let dt = now.duration_since(self.sampled_at).as_secs_f64();

        self.stats.processed = verified;
        self.stats.urls_processed = processed_urls;

        self.stats.pct = if self.total_urls > 0 {
            (processed_urls as f64 / self.total_urls as f64 * 100.0).min(100.0)
        } else {
            0.0
        };

        // Toujours calculer le taux, sans condition de temps minimum
        let d_proc = processed_urls.saturating_sub(self.prev_processed_urls);
        let d_req = requests_done.saturating_sub(self.prev_requests);

        // Si dt est trop petit, utiliser une valeur minimale pour éviter division par zéro
        let safe_dt = dt.max(0.1);
        
        let instant_proc_rate = d_proc as f64 / safe_dt;
        let instant_req_rate = d_req as f64 / safe_dt;
        
        // Lissage exponentiel avec alpha=0.4 (40% nouveau, 60% ancien) pour plus de réactivité
        let alpha = 0.4;
        self.stats.processed_per_s = alpha * instant_proc_rate + (1.0 - alpha) * self.stats.processed_per_s;
        self.stats.requests_per_s = alpha * instant_req_rate + (1.0 - alpha) * self.stats.requests_per_s;
        
        // Mettre à jour les références à chaque sample
        self.sampled_at = now;
        self.prev_processed_urls = processed_urls;
        self.prev_requests = requests_done;

        self.stats.success = verified;
        self.stats.failed = failed;
        self.stats.timeouts = timeout;
        self.stats.requests = requests_done;
        self.stats.vulnerable = vulnerable;
        self.stats.credentials = credentials;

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
    
    let log_path = run_dir.join("logs.txt");
    let logger = Arc::new(Logger::new(&log_path)?);
    let logger_clone = Arc::clone(&logger);
    logger.info("Starting scan pipeline");
    
    let telegram_config = crate::telegram::TelegramConfig::load()
        .map(|c| (c.valid_token, c.valid_chat_id, c.invalid_token, c.invalid_chat_id));
    
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    
    let path_buf = path.to_path_buf();
    rt.block_on(async move {
        let pipeline = Pipeline::new(run_dir, progress.token.clone(), telegram_config, logger_clone)?;
        let _ = progress.state.set(Arc::clone(&pipeline.state));
        let _ = progress.concurrency.set(pipeline.concurrency().clone());
        pipeline.run(path_buf).await
    })?;
    
    let elapsed = start.elapsed();
    let vulnerable = progress.state.get().map_or(0, |s| s.get_vulnerable());
    logger.info(format!("Scan completed: {vulnerable} hosts vulnerable in {elapsed:?}"));

    Ok(ScanOutcome::Done { elapsed, vulnerable })
}
