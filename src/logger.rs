//! Logger thread-safe qui écrit dans logs.txt en temps réel

use std::fs::{File, OpenOptions};
use std::io::{Write, BufWriter};
use std::path::Path;
use std::sync::mpsc::{self, Sender, Receiver};
use std::thread;
use std::time::{Duration, Instant};
use chrono::Local;

#[derive(Debug, Clone)]
pub enum LogLevel {
    Info,
    Warning,
    Error,
    /// Jamais émis actuellement (`Logger::debug` n'est appelé nulle part) — gardé
    /// pour instrumentation future, documenté mort dans AUDIT.md.
    #[allow(dead_code)]
    Debug,
}

impl LogLevel {
    fn as_str(&self) -> &str {
        match self {
            LogLevel::Info => "INFO",
            LogLevel::Warning => "WARN",
            LogLevel::Error => "ERROR",
            LogLevel::Debug => "DEBUG",
        }
    }
}

#[derive(Debug)]
struct LogMessage {
    level: LogLevel,
    message: String,
    timestamp: String,
}

#[derive(Clone)]
pub struct Logger {
    tx: Sender<LogMessage>,
}

impl Logger {
    pub fn new(log_path: &Path) -> anyhow::Result<Self> {
        // Créer ou tronquer le fichier
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(log_path)?;

        let (tx, rx) = mpsc::channel();

        // Thread dédié pour écrire les logs
        thread::Builder::new()
            .name("logger".into())
            .spawn(move || logger_loop(file, rx))?;

        Ok(Self { tx })
    }

    pub fn log(&self, level: LogLevel, message: impl Into<String>) {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S%.3f").to_string();
        let _ = self.tx.send(LogMessage {
            level,
            message: message.into(),
            timestamp,
        });
    }

    pub fn info(&self, message: impl Into<String>) {
        self.log(LogLevel::Info, message);
    }

    pub fn warn(&self, message: impl Into<String>) {
        self.log(LogLevel::Warning, message);
    }

    pub fn error(&self, message: impl Into<String>) {
        self.log(LogLevel::Error, message);
    }

    #[allow(dead_code)]
    pub fn debug(&self, message: impl Into<String>) {
        self.log(LogLevel::Debug, message);
    }
}

fn logger_loop(file: File, rx: Receiver<LogMessage>) {
    let mut writer = BufWriter::with_capacity(64 * 1024, file);
    let mut last_flush = Instant::now();
    let flush_interval = Duration::from_millis(500);

    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(msg) => {
                let line = format!("[{}] [{}] {}\n", msg.timestamp, msg.level.as_str(), msg.message);
                
                if let Err(e) = writer.write_all(line.as_bytes()) {
                    eprintln!("Logger error: {}", e);
                }
                
                // Flush uniquement toutes les 500ms au lieu de chaque ligne
                if last_flush.elapsed() >= flush_interval {
                    let _ = writer.flush();
                    last_flush = Instant::now();
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Timeout: flush si nécessaire
                if last_flush.elapsed() >= flush_interval {
                    let _ = writer.flush();
                    last_flush = Instant::now();
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                // Channel fermé: flush final et sortir
                let _ = writer.flush();
                break;
            }
        }
    }
}