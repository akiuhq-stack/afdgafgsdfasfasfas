//! SCRIPT 1 — moteur de comptage. Compte le nombre de lignes (URLs) dans le fichier.

use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, TryRecvError},
        Arc,
    },
    thread,
    time::Instant,
};

use anyhow::{anyhow, Context, Result};
use memmap2::Mmap;

#[derive(Default)]
pub struct CountProgress {
    pub processed: AtomicU64,
    pub cancel: AtomicBool,
}

#[derive(Clone, Copy, Default)]
pub struct CountStats {
    pub lines: u64,
    pub processed_per_s: f64,
}

pub enum CountOutcome {
    Done { lines: u64 },
    Cancelled,
}

pub struct CountJob {
    pub path: PathBuf,
    pub size: u64,
    pub progress: Arc<CountProgress>,
    pub stats: CountStats,
    pub cancelling: bool,
    rx: Receiver<Result<CountOutcome>>,
    sampled_at: Instant,
    prev_processed: u64,
}

impl CountJob {
    pub fn spawn(path: PathBuf, size: u64) -> Result<Self> {
        let progress = Arc::new(CountProgress::default());
        let worker_progress = Arc::clone(&progress);
        let worker_path = path.clone();

        let (tx, rx) = mpsc::channel();

        thread::Builder::new()
            .name("moritz-count".into())
            .spawn(move || {
                let result = run_count(&worker_path, &worker_progress);
                let _ = tx.send(result);
            })
            .context("démarrage du thread de comptage")?;

        Ok(Self {
            path,
            size,
            progress,
            stats: CountStats::default(),
            cancelling: false,
            rx,
            sampled_at: Instant::now(),
            prev_processed: 0,
        })
    }

    pub fn cancel(&mut self) {
        self.progress.cancel.store(true, Ordering::Relaxed);
        self.cancelling = true;
    }

    pub fn poll(&mut self) -> Option<Result<CountOutcome>> {
        match self.rx.try_recv() {
            Ok(r) => Some(r),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                Some(Err(anyhow!("le thread de comptage s'est arrêté")))
            }
        }
    }

    pub fn sample(&mut self) {
        let dt = self.sampled_at.elapsed().as_secs_f64();
        if dt < 0.1 {
            return;
        }
        let processed = self.progress.processed.load(Ordering::Relaxed);

        let inst = processed.saturating_sub(self.prev_processed) as f64 / dt;
        let k = if self.prev_processed == 0 { 1.0 } else { 0.4 };
        self.stats.processed_per_s += (inst - self.stats.processed_per_s) * k;
        self.stats.lines = processed;

        self.prev_processed = processed;
        self.sampled_at = Instant::now();
    }
}

impl Drop for CountJob {
    fn drop(&mut self) {
        self.progress.cancel.store(true, Ordering::Relaxed);
    }
}

/// Compte les lignes dans le fichier mmap.
fn run_count(path: &Path, progress: &Arc<CountProgress>) -> Result<CountOutcome> {
    let file = File::open(path).with_context(|| format!("ouverture de {}", path.display()))?;
    let mmap = unsafe { Mmap::map(&file) }
        .with_context(|| format!("mmap impossible pour {}", path.display()))?;

    let data: &[u8] = &mmap;
    let mut lines: u64 = 0;
    let mut pos = 0;

    while pos < data.len() {
        if progress.cancel.load(Ordering::Relaxed) {
            return Ok(CountOutcome::Cancelled);
        }

        let Some(rest) = data.get(pos..) else { break };
        match memchr::memchr(b'\n', rest) {
            Some(i) => {
                pos += i + 1;
                lines += 1;
            }
            None => {
                // Dernière ligne sans \n
                if !rest.is_empty() {
                    lines += 1;
                }
                break;
            }
        }

        progress.processed.store(pos as u64, Ordering::Relaxed);
    }

    if progress.cancel.load(Ordering::Relaxed) {
        Ok(CountOutcome::Cancelled)
    } else {
        Ok(CountOutcome::Done { lines })
    }
}
