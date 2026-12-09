//! Taxonomie d'erreurs par catégorie — Retryable, Soft, Fatal

#![allow(dead_code)]

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCategory {
    Retryable,
    Soft,
    Fatal,
}

pub trait ErrorKind {
    fn kind(&self) -> ErrorCategory;
}

// ══════════════════════════════════════════════════════════════════════════════
// FETCH
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Error, Debug)]
pub enum FetchError {
    #[error("connect timeout")]
    ConnectTimeout,
    
    #[error("read timeout")]
    ReadTimeout,
    
    #[error("connection reset")]
    ConnectionReset,
    
    #[error("rate limited (429)")]
    RateLimited,
    
    #[error("server error ({0})")]
    ServerError(u16),
    
    #[error("forbidden (403)")]
    Forbidden,
    
    #[error("not found (404)")]
    NotFound,
    
    #[error("invalid response")]
    InvalidResponse,
    
    #[error("body too large")]
    BodyTooLarge,
    
    #[error("DNS failure: {0}")]
    DnsFailure(String),
    
    #[error("TLS error: {0}")]
    TlsError(String),
    
    #[error("HTTP error: {0}")]
    HttpError(String),
}

impl ErrorKind for FetchError {
    fn kind(&self) -> ErrorCategory {
        match self {
            Self::ConnectTimeout
            | Self::ReadTimeout
            | Self::ConnectionReset
            | Self::RateLimited
            | Self::ServerError(_) => ErrorCategory::Retryable,
            
            Self::Forbidden
            | Self::NotFound
            | Self::InvalidResponse
            | Self::BodyTooLarge => ErrorCategory::Soft,
            
            Self::DnsFailure(_)
            | Self::TlsError(_)
            | Self::HttpError(_) => ErrorCategory::Fatal,
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// PARSE
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Error, Debug)]
pub enum ParseError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    
    #[error("invalid encoding")]
    InvalidEncoding,
    
    #[error("malformed HTML")]
    MalformedHtml,
    
    #[error("malformed JSON")]
    MalformedJson,
    
    #[error("malformed JS")]
    MalformedJs,
}

impl ErrorKind for ParseError {
    fn kind(&self) -> ErrorCategory {
        ErrorCategory::Soft
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// GIT
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Error, Debug)]
pub enum GitError {
    #[error("not a git repository")]
    NotAGitRepo,
    
    #[error("corrupted object: {0}")]
    CorruptedObject(String),
    
    #[error("size limit exceeded")]
    SizeLimitExceeded,
    
    #[error("object count limit exceeded")]
    ObjectCountExceeded,
    
    #[error("timeout")]
    Timeout,
    
    #[error("invalid SHA")]
    InvalidSha,
    
    #[error("invalid response")]
    InvalidResponse,
    
    #[error("not found")]
    NotFound,
    
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ErrorKind for GitError {
    fn kind(&self) -> ErrorCategory {
        match self {
            Self::NotAGitRepo
            | Self::CorruptedObject(_)
            | Self::SizeLimitExceeded
            | Self::ObjectCountExceeded
            | Self::Timeout
            | Self::InvalidResponse
            | Self::NotFound
            | Self::InvalidSha => ErrorCategory::Soft,
            Self::Io(_) => ErrorCategory::Fatal,
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// VALIDATION
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Error, Debug)]
pub enum ValidationError {
    #[error("timeout")]
    Timeout,
    
    #[error("network error: {0}")]
    Network(String),
    
    #[error("invalid credential")]
    InvalidCredential,
    
    #[error("credential expired")]
    CredentialExpired,
    
    #[error("parse error: {0}")]
    Parse(String),
    
    #[error("unknown error: {0}")]
    Unknown(String),
}

impl ErrorKind for ValidationError {
    fn kind(&self) -> ErrorCategory {
        match self {
            Self::Timeout | Self::Network(_) => ErrorCategory::Retryable,
            Self::InvalidCredential | Self::CredentialExpired | Self::Parse(_) | Self::Unknown(_) => {
                ErrorCategory::Soft
            }
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// STATE
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Error, Debug)]
pub enum StateError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    
    #[error("corrupted checkpoint")]
    CorruptedCheckpoint,
    
    #[error("corrupted journal line {0}")]
    CorruptedJournalLine(u64),
    
    #[error("disk quota exceeded")]
    DiskQuotaExceeded,
}

impl ErrorKind for StateError {
    fn kind(&self) -> ErrorCategory {
        match self {
            Self::Io(_) | Self::DiskQuotaExceeded => ErrorCategory::Fatal,
            Self::CorruptedCheckpoint | Self::CorruptedJournalLine(_) => ErrorCategory::Soft,
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// CONFIG
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("missing required field: {0}")]
    MissingField(String),
    
    #[error("invalid value for {field}: {value}")]
    InvalidValue { field: String, value: String },
    
    #[error("file not found: {0}")]
    FileNotFound(String),
    
    #[error("parse error: {0}")]
    ParseError(String),
}

impl ErrorKind for ConfigError {
    fn kind(&self) -> ErrorCategory {
        ErrorCategory::Fatal
    }
}
