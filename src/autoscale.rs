//! Controleur adaptatif de concurrence

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use parking_lot::Mutex;
use tokio::sync::Semaphore;

const WINDOW_SIZE: usize = 80;     // Réactif mais pas trop
const MIN_LIMIT: usize = 192;      // +50%
const MAX_LIMIT: usize = 768;      // +50%
const MIN_PER_HOST: usize = 3;     // +50%
const MAX_PER_HOST: usize = 9;     // +50%

#[derive(Debug, Clone)]
pub struct Sample {
    pub timeout: bool,
    pub duration_ms: u64,
}

pub struct AutoScaler {
    limit: Arc<AtomicUsize>,
    per_host: Arc<AtomicUsize>,
    window: Arc<Mutex<Vec<Sample>>>,
    manual_override: bool,
    active_hosts: Arc<AtomicUsize>,
    // Sémaphore pour throttle global - évite le busy-wait
    throttle_sem: Arc<Semaphore>,
}

impl AutoScaler {
    pub fn new() -> Self {
        let cores = num_cpus::get();
        // Formule équilibrée: 6x cores, min 96, max 384
        let initial = (6 * cores).clamp(96, 384);

        let manual = std::env::var("LEAKD_CONCURRENCY").is_ok()
            || std::env::var("LEAKD_PER_HOST").is_ok();

        let limit = if manual {
            crate::adapt::global_concurrency()
        } else {
            initial
        };

        let per_host = if manual {
            crate::adapt::per_host()
        } else {
            6  // +50%
        };

        Self {
            limit: Arc::new(AtomicUsize::new(limit)),
            per_host: Arc::new(AtomicUsize::new(per_host)),
            window: Arc::new(Mutex::new(Vec::with_capacity(WINDOW_SIZE))),
            manual_override: manual,
            active_hosts: Arc::new(AtomicUsize::new(1)),
            throttle_sem: Arc::new(Semaphore::new(limit)),
        }
    }

    pub fn get_limit(&self) -> usize {
        self.limit.load(Ordering::Relaxed)
    }

    pub fn get_per_host(&self) -> usize {
        self.per_host.load(Ordering::Relaxed)
    }

    pub fn get_throttle_sem(&self) -> &Arc<Semaphore> {
        &self.throttle_sem
    }

    pub fn record_sample(&self, sample: Sample) {
        if self.manual_override {
            return;
        }

        let mut window = self.window.lock();
        window.push(sample);

        if window.len() >= WINDOW_SIZE {
            self.adjust_from_window(&window);
            window.clear();
        }
    }

    #[allow(dead_code)]
    pub fn set_active_hosts(&self, count: usize) {
        self.active_hosts.store(count.max(1), Ordering::Relaxed);
    }

    fn adjust_from_window(&self, samples: &[Sample]) {
        let total = samples.len();
        let timeouts = samples.iter().filter(|s| s.timeout).count();
        let timeout_rate = (timeouts as f64 / total as f64) * 100.0;

        let current = self.limit.load(Ordering::Relaxed);
        
        // Ajustements ÉQUILIBRÉS pour 80-90% CPU
        let new_limit = if timeout_rate < 5.0 {
            // Très peu de timeouts: augmenter modérément
            (current + 32).min(MAX_LIMIT)
        } else if timeout_rate < 12.0 {
            // Peu de timeouts: augmenter
            (current + 16).min(MAX_LIMIT)
        } else if timeout_rate < 25.0 {
            // Timeouts faibles: augmenter légèrement
            (current + 8).min(MAX_LIMIT)
        } else if timeout_rate > 65.0 {
            // Beaucoup de timeouts: réduire fortement
            ((current as f64 * 0.65) as usize).max(MIN_LIMIT)
        } else if timeout_rate > 50.0 {
            // Timeouts moyens-élevés: réduire modérément
            ((current as f64 * 0.78) as usize).max(MIN_LIMIT)
        } else if timeout_rate > 38.0 {
            // Timeouts moyens: réduire légèrement
            ((current as f64 * 0.88) as usize).max(MIN_LIMIT)
        } else {
            // Entre 25-38%: maintenir
            current
        };

        if new_limit != current {
            self.limit.store(new_limit, Ordering::Relaxed);
            
            // Ajuster le sémaphore
            let diff = new_limit as isize - current as isize;
            if diff > 0 {
                self.throttle_sem.add_permits(diff as usize);
            }
        }

        let hosts = self.active_hosts.load(Ordering::Relaxed);
        let derived = ((new_limit as f64 / hosts as f64).ceil() as usize)
            .clamp(MIN_PER_HOST, MAX_PER_HOST);
        self.per_host.store(derived, Ordering::Relaxed);
    }

    pub fn get_window_timeout_rate(&self) -> f64 {
        let window = self.window.lock();
        if window.is_empty() {
            return 0.0;
        }
        let timeouts = window.iter().filter(|s| s.timeout).count();
        (timeouts as f64 / window.len() as f64) * 100.0
    }

    pub fn get_window_p95(&self) -> u64 {
        let window = self.window.lock();
        if window.is_empty() {
            return 0;
        }
        let mut durations: Vec<u64> = window.iter().map(|s| s.duration_ms).collect();
        durations.sort_unstable();
        let idx = ((durations.len() as f64 * 0.95) as usize).min(durations.len() - 1);
        durations.get(idx).copied().unwrap_or(0)
    }
}

impl Clone for AutoScaler {
    fn clone(&self) -> Self {
        Self {
            limit: Arc::clone(&self.limit),
            per_host: Arc::clone(&self.per_host),
            window: Arc::clone(&self.window),
            manual_override: self.manual_override,
            active_hosts: Arc::clone(&self.active_hosts),
            throttle_sem: Arc::clone(&self.throttle_sem),
        }
    }
}

pub struct ThrottleGuard {
    counter: Arc<AtomicU64>,
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl ThrottleGuard {
    pub fn new(counter: Arc<AtomicU64>, permit: Option<tokio::sync::OwnedSemaphorePermit>) -> Self {
        // N'incrémenter que si permit obtenu
        if permit.is_some() {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        Self { 
            counter,
            _permit: permit,
        }
    }
}

impl Drop for ThrottleGuard {
    fn drop(&mut self) {
        // Ne décrémenter que si on avait un permit
        if self._permit.is_some() {
            self.counter.fetch_sub(1, Ordering::Relaxed);
        }
        // Le permit sera automatiquement droppé et relâchera le sémaphore
    }
}

pub async fn acquire_throttle(scaler: &AutoScaler, in_flight: &Arc<AtomicU64>) -> ThrottleGuard {
    // Acquérir avec OwnedSemaphorePermit pour éviter les lifetime issues
    let permit = scaler.get_throttle_sem().clone().acquire_owned().await.ok();
    
    ThrottleGuard::new(Arc::clone(in_flight), permit)
}

pub fn try_acquire_throttle(scaler: &AutoScaler, in_flight: &Arc<AtomicU64>) -> Option<ThrottleGuard> {
    // Version non-bloquante
    let permit = scaler.get_throttle_sem().clone().try_acquire_owned().ok();
    
    if permit.is_some() {
        Some(ThrottleGuard::new(Arc::clone(in_flight), permit))
    } else {
        None
    }
}
