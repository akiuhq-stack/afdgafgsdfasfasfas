//! Reporting — JSONL findings + summary + console

use crate::errors::StateError;
use crate::types::Finding;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::mpsc::{self, Sender, Receiver};
use std::thread;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Summary {
    pub total_urls: u64,
    pub total_requests: u64,
    pub success: u64,
    pub failed: u64,
    pub secrets_found: u64,
    pub secrets_validated: u64,
    pub findings_crit: u64,
    pub findings_high: u64,
    pub findings_med: u64,
    pub findings_low: u64,
    pub duration_s: u64,
}

pub struct Reporter {
    tx: Sender<ReportMessage>,
}

// `Finding` (plusieurs `String`) est plus volumineuse que `Summary` (surtout des
// `u64`) : le lint suggère de `Box` la variante. Le canal reporter n'est pas un
// chemin chaud (un message par finding/fin de run, pas par URL) — le coût mémoire
// marginal ne justifie pas l'indirection supplémentaire.
#[allow(clippy::large_enum_variant)]
enum ReportMessage {
    Finding(Finding),
    Summary(Summary),
}

impl Reporter {
    pub fn spawn(findings_path: PathBuf, summary_path: PathBuf) -> Result<Self, StateError> {
        let (tx, rx) = mpsc::channel();
        
        thread::Builder::new()
            .name("reporter".into())
            .spawn(move || reporter_loop(findings_path, summary_path, rx))
            .map_err(StateError::Io)?;
        
        Ok(Self { tx })
    }

    pub fn report_finding(&self, finding: Finding) {
        let _ = self.tx.send(ReportMessage::Finding(finding));
    }

    pub fn write_summary(&self, summary: Summary) {
        let _ = self.tx.send(ReportMessage::Summary(summary));
    }
}

impl Clone for Reporter {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
        }
    }
}

fn reporter_loop(findings_path: PathBuf, summary_path: PathBuf, rx: Receiver<ReportMessage>) {
    let findings_file = match OpenOptions::new()
        .create(true)
        .append(true)
        .open(&findings_path)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("reporter: failed to open {}: {e}", findings_path.display());
            return;
        }
    };

    let mut writer = BufWriter::new(findings_file);

    while let Ok(msg) = rx.recv() {
        match msg {
            ReportMessage::Finding(finding) => {
                if let Ok(json) = serde_json::to_string(&finding) {
                    if writeln!(writer, "{json}").is_err() {
                        break;
                    }
                    let _ = writer.flush();
                }
            }
            ReportMessage::Summary(summary) => {
                let _ = writer.flush();
                
                if let Ok(json) = serde_json::to_string_pretty(&summary) {
                    if let Ok(mut file) = File::create(&summary_path) {
                        let _ = file.write_all(json.as_bytes());
                    }
                }
            }
        }
    }
}

pub fn print_finding_summary(finding: &Finding) {
    let sev_str = finding.severity.as_str();
    let secret = &finding.secret;
    
    println!("[{}] {} — {}", sev_str, secret.family, secret.url);
    println!("  Value: {}", mask_value(&secret.value));
    
    if let Some(val_result) = &finding.validation {
        if val_result.valid {
            println!("  ✓ Validated: {}", val_result.details);
        }
    }
    
    println!();
}

#[allow(clippy::indexing_slicing)]
fn mask_value(value: &str) -> String {
    // Utiliser .chars() pour gérer correctement UTF-8
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let first: String = chars.iter().take(4).collect();
    let last: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{}****{}", first, last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Score, Secret, SecretId};
    use tempfile::tempdir;

    #[test]
    fn test_mask_value() {
        assert_eq!(mask_value("AKIAIOSFODNN7EXAMPLE"), "AKIA****MPLE");
        assert_eq!(mask_value("short"), "****");
    }

    #[test]
    fn test_reporter_write() {
        let dir = tempdir().unwrap();
        let findings = dir.path().join("findings.jsonl");
        let summary = dir.path().join("summary.json");
        
        let reporter = Reporter::spawn(findings.clone(), summary.clone()).unwrap();
        
        let secret = Secret {
            id: SecretId(1),
            family: "Test".into(),
            field: "test".into(),
            value: "test_value_1234".into(),
            url: "http://example.com".into(),
            file_path: None,
            line: 1,
            context: "test".into(),
            score: Score::new(80),
            entropy: 4.0,
            mail_from: None,
        };
        
        let finding = Finding {
            url: "http://example.com".into(),
            severity: Severity::High,
            secret,
            status: 200,
            size: 0,
            validation: None,
            mail_from: None,
        };
        
        reporter.report_finding(finding);
        
        drop(reporter);
        std::thread::sleep(std::time::Duration::from_millis(200));
        
        assert!(findings.exists());
    }
}
