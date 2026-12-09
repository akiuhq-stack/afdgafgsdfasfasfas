//! Normalisation d'URLs — canonisation, décodage, tri query params

#![allow(dead_code)]

use crate::errors::ParseError;
use std::borrow::Cow;

pub fn normalize_url(raw: &str) -> Result<String, ParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ParseError::InvalidUrl("empty URL".into()));
    }

    let with_scheme = if trimmed.contains("://") {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(format!("http://{trimmed}"))
    };

    let parsed = url::Url::parse(&with_scheme)
        .map_err(|e| ParseError::InvalidUrl(format!("{e}")))?;

    let mut canonical = format!("{}://{}", parsed.scheme(), parsed.host_str().ok_or_else(|| ParseError::InvalidUrl("missing host".into()))?);

    if let Some(port) = parsed.port() {
        let default_port = match parsed.scheme() {
            "http" => 80,
            "https" => 443,
            _ => 0,
        };
        if port != default_port {
            canonical.push(':');
            canonical.push_str(&port.to_string());
        }
    }

    let path = parsed.path();
    canonical.push_str(if path.is_empty() { "/" } else { path });

    if let Some(q) = parsed.query() {
        let mut pairs: Vec<_> = q.split('&').collect();
        pairs.sort_unstable();
        canonical.push('?');
        canonical.push_str(&pairs.join("&"));
    }

    Ok(canonical)
}

pub fn extract_host(url: &str) -> Result<String, ParseError> {
    let parsed = url::Url::parse(url)
        .map_err(|e| ParseError::InvalidUrl(format!("{e}")))?;
    Ok(parsed.host_str().ok_or_else(|| ParseError::InvalidUrl("missing host".into()))?.to_string())
}

pub fn extract_path(url: &str) -> Result<String, ParseError> {
    let parsed = url::Url::parse(url)
        .map_err(|e| ParseError::InvalidUrl(format!("{e}")))?;
    Ok(parsed.path().to_string())
}

pub fn extract_query(url: &str) -> Result<String, ParseError> {
    let parsed = url::Url::parse(url)
        .map_err(|e| ParseError::InvalidUrl(format!("{e}")))?;
    Ok(parsed.query().unwrap_or("").to_string())
}

pub fn join_url(base: &str, relative: &str) -> Result<String, ParseError> {
    let base_url = url::Url::parse(base)
        .map_err(|e| ParseError::InvalidUrl(format!("base: {e}")))?;
    let joined = base_url.join(relative)
        .map_err(|e| ParseError::InvalidUrl(format!("join: {e}")))?;
    Ok(joined.to_string())
}

pub fn registrable_domain(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        return host.to_ascii_lowercase();
    }

    let two_level = ["co", "com", "net", "org", "gov", "ac", "edu"];
    if let (Some(&last), Some(&prev)) = (labels.last(), labels.get(labels.len().saturating_sub(2))) {
        if last.len() == 2 && two_level.contains(&prev) && labels.len() >= 3 {
            let start = labels.len().saturating_sub(3);
            return labels
                .get(start..)
                .unwrap_or(labels.as_slice())
                .join(".")
                .to_ascii_lowercase();
        }
    }

    let start = labels.len().saturating_sub(2);
    labels
        .get(start..)
        .unwrap_or(labels.as_slice())
        .join(".")
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_adds_scheme() {
        let result = normalize_url("example.com").unwrap();
        assert!(result.starts_with("http://"));
    }

    #[test]
    fn test_normalize_sorts_query() {
        let result = normalize_url("http://example.com?z=1&a=2").unwrap();
        assert!(result.ends_with("?a=2&z=1"));
    }

    #[test]
    fn test_normalize_removes_default_port() {
        let result = normalize_url("http://example.com:80/path").unwrap();
        assert_eq!(result, "http://example.com/path");
    }

    #[test]
    fn test_extract_host() {
        let host = extract_host("https://example.com:8080/path?q=1").unwrap();
        assert_eq!(host, "example.com");
    }

    #[test]
    fn test_extract_path() {
        let path = extract_path("https://example.com/path/to/resource").unwrap();
        assert_eq!(path, "/path/to/resource");
    }

    #[test]
    fn test_join_url() {
        let joined = join_url("https://example.com/base/", "../other").unwrap();
        assert_eq!(joined, "https://example.com/other");
    }
}