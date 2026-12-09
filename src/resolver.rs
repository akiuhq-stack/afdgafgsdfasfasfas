//! DNS resolver avec cache TTL — usage DNS-only (mailmeta). Pas branché sur wreq.
//!
//! `build_resolver` n'est appelé nulle part : `mailmeta.rs` construit son propre
//! résolveur indépendamment (`create_resolver`), en double de celui-ci plutôt qu'en
//! l'appelant. Module mort dans son ensemble, documenté dans AUDIT.md plutôt que
//! supprimé (c'est une infra DNS prête à l'emploi, pas du code superflu).
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;

pub fn build_resolver() -> Arc<TokioAsyncResolver> {
    let mut opts = ResolverOpts::default();
    opts.timeout = Duration::from_secs(3);
    opts.attempts = 2;
    opts.cache_size = 4096;
    opts.ip_strategy = hickory_resolver::config::LookupIpStrategy::Ipv4thenIpv6;
    opts.positive_min_ttl = Some(Duration::from_secs(crate::config::DNS_CACHE_POSITIVE_S));
    opts.negative_min_ttl = Some(Duration::from_secs(crate::config::DNS_CACHE_NEGATIVE_S));

    Arc::new(TokioAsyncResolver::tokio(ResolverConfig::default(), opts))
}
