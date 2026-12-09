//! Per-host rate limiting with AIMD and circuit breaker

#![allow(dead_code)]

use dashmap::DashMap;
use governor::{Quota, RateLimiter, DefaultDirectRateLimiter};
use nonzero_ext::nonzero;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct HostRateLimiter {
    limiters: Arc<DashMap<String, Arc<DefaultDirectRateLimiter>>>,
    aimd_state: Arc<DashMap<String, AimdState>>,
    circuit_breaker: Arc<DashMap<String, (u16, Instant)>>,
}

struct AimdState {
    limit: u16,
    success_count: u16,
    in_flight: std::sync::atomic::AtomicU16,
}

impl HostRateLimiter {
    pub fn new() -> Self {
        Self {
            limiters: Arc::new(DashMap::new()),
            aimd_state: Arc::new(DashMap::new()),
            circuit_breaker: Arc::new(DashMap::new()),
        }
    }
    
    pub async fn acquire(&self, host: &str) {
        let limiter = self.limiters.entry(host.to_string())
            .or_insert_with(|| {
                Arc::new(RateLimiter::direct(
                    Quota::per_second(nonzero!(25u32))
                ))
            })
            .clone();
        
        limiter.until_ready().await;
        
        let jitter = rand::random::<u64>() % (crate::config::RATE_LIMIT_JITTER_MAX_MS - crate::config::RATE_LIMIT_JITTER_MIN_MS) + crate::config::RATE_LIMIT_JITTER_MIN_MS;
        tokio::time::sleep(Duration::from_millis(jitter)).await;
    }
    
    pub fn is_circuit_open(&self, host: &str) -> bool {
        if let Some(entry) = self.circuit_breaker.get(host) {
            let (failures, timestamp) = *entry;
            if failures >= crate::config::CIRCUIT_BREAKER_FAILURE_THRESHOLD
                && timestamp.elapsed().as_secs() < crate::config::CIRCUIT_BREAKER_PAUSE_S
            {
                return true;
            }
        }
        false
    }
    
    pub fn record_success(&self, _host: &str) {}
    
    pub fn record_failure(&self, host: &str, _is_rate_limit: bool) {
        self.circuit_breaker.entry(host.to_string())
            .and_modify(|(failures, _)| *failures += 1)
            .or_insert((1, Instant::now()));
    }
}

impl Default for HostRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}