//! Déduplication via blake3 hash, stockage DashSet thread-safe

#![allow(dead_code)]

use blake3::Hasher;
use dashmap::DashSet;
use std::sync::Arc;

use crate::config::HASH_OUTPUT_BYTES;

pub type Hash = [u8; HASH_OUTPUT_BYTES];

#[derive(Clone)]
pub struct DedupSet {
    inner: Arc<DashSet<Hash>>,
}

impl DedupSet {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(DashSet::new()),
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Arc::new(DashSet::with_capacity(capacity)),
        }
    }

    pub fn insert(&self, hash: Hash) -> bool {
        self.inner.insert(hash)
    }

    pub fn contains(&self, hash: &Hash) -> bool {
        self.inner.contains(hash)
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl Default for DedupSet {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(clippy::indexing_slicing)]
pub fn hash_bytes(data: &[u8]) -> Hash {
    let mut hasher = Hasher::new();
    hasher.update(data);
    let hash = hasher.finalize();
    let bytes = hash.as_bytes();
    let mut output = [0u8; HASH_OUTPUT_BYTES];
    if let Some(o) = output.get_mut(..HASH_OUTPUT_BYTES) {
        o.copy_from_slice(&bytes[..HASH_OUTPUT_BYTES]);
    }
    output
}

pub fn hash_string(s: &str) -> Hash {
    hash_bytes(s.as_bytes())
}

#[allow(clippy::indexing_slicing)]
pub fn hash_url(host: &str, path: &str, query: &str) -> Hash {
    let mut hasher = Hasher::new();
    hasher.update(host.as_bytes());
    hasher.update(path.as_bytes());
    hasher.update(query.as_bytes());
    let hash = hasher.finalize();
    let bytes = hash.as_bytes();
    let mut output = [0u8; HASH_OUTPUT_BYTES];
    if let Some(o) = output.get_mut(..HASH_OUTPUT_BYTES) {
        o.copy_from_slice(&bytes[..HASH_OUTPUT_BYTES]);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash_deterministic() {
        let data = b"test data";
        let h1 = hash_bytes(data);
        let h2 = hash_bytes(data);
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_hash_different() {
        let h1 = hash_bytes(b"data1");
        let h2 = hash_bytes(b"data2");
        assert_ne!(h1, h2);
    }

    #[test]
    fn test_dedup_insert() {
        let set = DedupSet::new();
        let hash = hash_string("test");
        assert!(set.insert(hash));
        assert!(!set.insert(hash));
    }

    #[test]
    fn test_dedup_contains() {
        let set = DedupSet::new();
        let hash = hash_string("test");
        assert!(!set.contains(&hash));
        set.insert(hash);
        assert!(set.contains(&hash));
    }
}
