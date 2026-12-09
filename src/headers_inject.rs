//! Injection headers X-Forwarded-For aléatoire et Referer avec cache LRU

use dashmap::DashMap;
use rand::Rng;
use std::sync::OnceLock;

static LAST_OK: OnceLock<DashMap<String, String>> = OnceLock::new();

fn last_ok() -> &'static DashMap<String, String> {
    LAST_OK.get_or_init(DashMap::new)
}

pub fn remember_ok(host: &str, url: &str) {
    let map = last_ok();
    if map.len() < 100_000 {
        map.insert(host.to_string(), url.to_string());
    }
}

pub fn referer_for(host: &str) -> Option<String> {
    last_ok().get(host).map(|v| v.clone())
}

pub fn random_xff() -> String {
    let mut rng = rand::thread_rng();
    format!("{}.{}.{}.{}", rng.gen::<u8>(), rng.gen::<u8>(), rng.gen::<u8>(), rng.gen::<u8>())
}
