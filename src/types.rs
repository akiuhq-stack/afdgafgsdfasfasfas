//! Types centralisés — newtypes, enums, structures partagées

#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UrlId(pub u64);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Host {
    #[serde(with = "arc_str_serde")]
    pub name: Arc<str>,
}

mod arc_str_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::sync::Arc;

    pub fn serialize<S>(arc: &Arc<str>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        arc.as_ref().serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Arc<str>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(Arc::from(s.as_str()))
    }
}

impl Host {
    pub fn new(s: impl AsRef<str>) -> Self {
        Self { name: Arc::from(s.as_ref()) }
    }

    pub fn as_str(&self) -> &str {
        &self.name
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecretId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Score(pub u8);

impl Score {
    pub fn new(value: u8) -> Self {
        Self(value.min(100))
    }

    pub fn get(self) -> u8 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Provenance {
    Seed,
    Crawl,
    Brute,
    Probe,
    Git,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkItem {
    pub url_id: UrlId,
    pub url: String,
    pub host: Host,
    pub depth: u8,
    pub provenance: Provenance,
    pub priority: i32,
    pub deadline_ms: Option<u64>,
}

impl WorkItem {
    pub fn seed(url: String, host: Host) -> Self {
        Self {
            url_id: UrlId(0),
            url,
            host,
            depth: 0,
            provenance: Provenance::Seed,
            priority: 100,
            deadline_ms: None,
        }
    }

    pub fn with_depth(mut self, depth: u8) -> Self {
        self.depth = depth;
        self
    }

    pub fn with_provenance(mut self, provenance: Provenance) -> Self {
        self.provenance = provenance;
        self
    }

    pub fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

impl PartialEq for WorkItem {
    fn eq(&self, other: &Self) -> bool {
        self.url_id == other.url_id
    }
}

impl Eq for WorkItem {}

impl PartialOrd for WorkItem {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for WorkItem {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.priority.cmp(&other.priority)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secret {
    pub id: SecretId,
    pub family: String,
    pub field: String,
    pub value: String,
    pub url: String,
    pub file_path: Option<String>,
    pub line: u64,
    pub context: String,
    pub entropy: f64,
    pub mail_from: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Low,
    Med,
    High,
    Crit,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Med => "MED",
            Self::High => "HIGH",
            Self::Crit => "CRIT",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub url: String,
    pub secret: Secret,
    pub severity: Severity,
    pub status: u16,
    pub size: u64,
    pub validation: Option<ValidationResult>,
    pub mail_from: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationResult {
    pub valid: bool,
    pub details: String,
    pub metadata: serde_json::Value,
}

impl ValidationResult {
    pub fn new(valid: bool, details: String, metadata: serde_json::Value) -> Self {
        Self {
            valid,
            details,
            metadata,
        }
    }
}