#![allow(dead_code, unused_imports)]

//! Journal JSONL append-only â€” writer unique, flush pÃ©riodique

use crate::errors::{StateError, ErrorKind};
use crate::types::{Host, WorkItem};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Sender, Receiver};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use crate::config::{JOURNAL_FLUSH_INTERVAL_MS, JOURNAL_FLUSH_BATCH_SIZE};

const JOURNAL_VERSION: u8 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JournalEvent {
    RunStart {
        run_id: String,
        seed: Option<u64>,
    },
    RunEnd {
        total_urls: u64,
        findings: u64,
        duration_s: u64,
    },
    Seed {
        url: String,
    },
    UrlSeen {
        url: String,
        host: String,
        depth: u8,
    },
    Response {
        url: String,
        status: u16,
        size: u64,
        duration_ms: u64,
    },
    Secret {
        url: String,
        family: String,
        value_hash: String,
    },
    Validation {
        value_hash: String,
        valid: bool,
    },
    FindingValidated {
        url: String,
        family: String,
        valid: bool,
        details: String,
    },
    HostDone {
        host: String,
        urls: u64,
    },
    ProbeStep {
        url: String,
        step: String,
        detail: String,
    },
    ProbeError {
        url: String,
        step: String,
        detail: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalLine {
    v: u8,
    ts: u64,
    #[serde(flatten)]
    event: JournalEvent,
}

impl JournalLine {
    fn new(event: JournalEvent) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        Self {
            v: JOURNAL_VERSION,
            ts,
            event,
        }
    }
}

pub struct JournalWriter {
    tx: Sender<JournalEvent>,
}

impl JournalWriter {
    pub fn spawn(journal_path: PathBuf) -> Result<Self, StateError> {
        let (tx, rx) = mpsc::channel();
        
        thread::Builder::new()
            .name("journal-writer".into())
            .spawn(move || writer_loop(journal_path, rx))
            .map_err(StateError::Io)?;
        
        Ok(Self { tx })
    }

    pub fn log(&self, event: JournalEvent) {
        let _ = self.tx.send(event);
    }

    pub fn probe_step(&self, url: &str, step: &str, detail: &str) {
        self.log(JournalEvent::ProbeStep {
            url: url.to_string(), step: step.to_string(), detail: detail.to_string(),
        });
    }

    pub fn probe_error(&self, url: &str, step: &str, detail: &str) {
        self.log(JournalEvent::ProbeError {
            url: url.to_string(), step: step.to_string(), detail: detail.to_string(),
        });
    }
}

impl Clone for JournalWriter {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
        }
    }
}

fn writer_loop(journal_path: PathBuf, rx: Receiver<JournalEvent>) {
    let file = match OpenOptions::new()
        .create(true)
        .append(true)
        .open(&journal_path)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("journal: failed to open {}: {e}", journal_path.display());
            return;
        }
    };

    let mut writer = BufWriter::new(file);
    let mut batch_count = 0;
    let flush_interval = Duration::from_millis(JOURNAL_FLUSH_INTERVAL_MS);
    let deadline = std::time::Instant::now() + flush_interval;

    loop {
        let timeout = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(timeout) {
            Ok(event) => {
                let line = JournalLine::new(event);
                if let Ok(json) = serde_json::to_string(&line) {
                    if writeln!(writer, "{json}").is_err() {
                        break;
                    }
                    batch_count += 1;
                    
                    if batch_count >= JOURNAL_FLUSH_BATCH_SIZE {
                        let _ = writer.flush();
                        batch_count = 0;
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = writer.flush();
                batch_count = 0;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = writer.flush();
                break;
            }
        }
    }
}

pub struct JournalReader {
    path: PathBuf,
}

impl JournalReader {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn replay<F>(&self, mut callback: F) -> Result<(), StateError>
    where
        F: FnMut(JournalEvent) -> Result<(), StateError>,
    {
        if !self.path.exists() {
            return Ok(());
        }

        let content = std::fs::read_to_string(&self.path)?;
        for (line_num, line) in content.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            
            match serde_json::from_str::<JournalLine>(line) {
                Ok(parsed) => {
                    callback(parsed.event)?;
                }
                Err(e) => {
                    if line_num == content.lines().count() - 1 {
                        continue;
                    }
                    eprintln!("journal: corrupted line {line_num}: {e}");
                }
            }
        }
        
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_journal_write_read() {
        let dir = tempdir().unwrap();
        let journal_path = dir.path().join("events.jsonl");
        
        let writer = JournalWriter::spawn(journal_path.clone()).unwrap();
        writer.log(JournalEvent::Seed { url: "http://example.com".into() });
        writer.log(JournalEvent::UrlSeen {
            url: "http://example.com/path".into(),
            host: "example.com".into(),
            depth: 1,
        });
        
        drop(writer);
        std::thread::sleep(Duration::from_millis(300));
        
        let reader = JournalReader::new(journal_path);
        let mut events = Vec::new();
        reader.replay(|event| {
            events.push(event);
            Ok(())
        }).unwrap();
        
        assert_eq!(events.len(), 2);
    }
}
