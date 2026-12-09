//! Contrôle de concurrence : throttle adaptatif + per-host

use crate::autoscale::AutoScaler;
use dashmap::DashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub struct ConcurrencyControl {
    scaler: AutoScaler,
    per_host: Arc<DashMap<String, Arc<Semaphore>>>,
    in_flight: Arc<AtomicU64>,
}

impl ConcurrencyControl {
    pub fn new() -> Self {
        Self {
            scaler: AutoScaler::new(),
            per_host: Arc::new(DashMap::new()),
            in_flight: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn scaler(&self) -> &AutoScaler {
        &self.scaler
    }

    pub fn in_flight_count(&self) -> u64 {
        self.in_flight.load(Ordering::Relaxed)
    }

    pub async fn acquire(&self, host: &str) -> ConcurrencyGuard {
        let throttle = crate::autoscale::acquire_throttle(&self.scaler, &self.in_flight).await;

        let per_host_limit = self.scaler.get_per_host();
        
        // Récupérer ou créer le sémaphore pour cet hôte
        let host_sem = self
            .per_host
            .entry(host.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(per_host_limit)))
            .clone();

        // Acquérir le permit avec timeout de 60s pour éviter blocage infini
        // Si timeout, on continue quand même mais sans permit per-host
        let host_permit = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            host_sem.acquire_owned()
        )
        .await
        .ok()
        .and_then(|r| r.ok());

        ConcurrencyGuard {
            _throttle: throttle,
            _host_permit: host_permit,
        }
    }

    pub fn try_acquire(&self, host: &str) -> Option<ConcurrencyGuard> {
        // Essayer d'acquérir le throttle global
        let throttle = crate::autoscale::try_acquire_throttle(&self.scaler, &self.in_flight)?;

        let per_host_limit = self.scaler.get_per_host();
        
        // Récupérer ou créer le sémaphore pour cet hôte
        let host_sem = self
            .per_host
            .entry(host.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(per_host_limit)))
            .clone();

        // Essayer d'acquérir le permit per-host (non-bloquant)
        let host_permit = host_sem.try_acquire_owned().ok();

        Some(ConcurrencyGuard {
            _throttle: throttle,
            _host_permit: host_permit,
        })
    }
}

impl Clone for ConcurrencyControl {
    fn clone(&self) -> Self {
        Self {
            scaler: self.scaler.clone(),
            per_host: Arc::clone(&self.per_host),
            in_flight: Arc::clone(&self.in_flight),
        }
    }
}

pub struct ConcurrencyGuard {
    _throttle: crate::autoscale::ThrottleGuard,
    _host_permit: Option<OwnedSemaphorePermit>,
}
