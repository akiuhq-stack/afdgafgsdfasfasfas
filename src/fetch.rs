//! Client HTTP avec repli de schéma, plafond de body et classification d'erreurs.

#![allow(dead_code)]

use crate::body_limits::get_body_limit;
use crate::config;
use crate::errors::FetchError;
use crate::headers_inject;
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use futures_util::StreamExt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::time::timeout;
use wreq::Client;

// Utiliser les timeouts de config.rs
const CONNECT_TIMEOUT_S: u64 = config::FETCH_TIMEOUT_CONNECT_S;  // 3s
const READ_TIMEOUT_S: u64 = config::FETCH_TIMEOUT_BODY_S;        // 20s
const MARGIN_S: u64 = 2;
const ATTEMPT_BUDGET_S: u64 = CONNECT_TIMEOUT_S + READ_TIMEOUT_S + MARGIN_S;  // 70s
const ENVELOPE_BUDGET_S: u64 = 2 * ATTEMPT_BUDGET_S + 4;  // 144s

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Https,
    Http,
}

impl Scheme {
    fn as_str(self) -> &'static str {
        match self {
            Scheme::Https => "https",
            Scheme::Http => "http",
        }
    }
}

/// Pool de clients + cache de schéma viable par hôte.
pub struct FingerprintPool {
    client: Client,
    scheme_cache: Arc<DashMap<String, Scheme>>,
    scheme_failures: Arc<DashMap<String, AtomicU8>>,
}

impl FingerprintPool {
    pub fn new() -> Result<Self, FetchError> {
        let client = Client::builder()
            .cookie_store(true)
            .redirect(wreq::redirect::Policy::limited(3))
            .timeout(Duration::from_secs(ENVELOPE_BUDGET_S))
            .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_S))
            .pool_max_idle_per_host(32)
            .pool_idle_timeout(Duration::from_secs(90))
            .tcp_keepalive(Duration::from_secs(30))
            .tcp_nodelay(true)
            .brotli(true)
            .gzip(true)
            .deflate(true)
            .build()
            .map_err(|e| FetchError::HttpError(e.to_string()))?;

        Ok(Self {
            client,
            scheme_cache: Arc::new(DashMap::new()),
            scheme_failures: Arc::new(DashMap::new()),
        })
    }

    /// Point d'entrée unique. Décide du schéma, avec repli HTTPS -> HTTP.
    pub async fn fetch(&self, url: &str) -> Result<FetchResponse, FetchError> {
        self.fetch_wreq(url, &[]).await
    }

    /// Point d'entrée avec headers personnalisés (pour SSRF cloud metadata).
    pub async fn fetch_with_headers(&self, url: &str, headers: &[(&str, &str)]) -> Result<FetchResponse, FetchError> {
        self.fetch_wreq(url, headers).await
    }

    async fn fetch_wreq(&self, url: &str, custom_headers: &[(&str, &str)]) -> Result<FetchResponse, FetchError> {
        let parsed = url::Url::parse(url)
            .map_err(|e| FetchError::HttpError(format!("url invalide: {e}")))?;

        let host = parsed
            .host_str()
            .ok_or_else(|| FetchError::HttpError("host absent".into()))?
            .to_ascii_lowercase();

        let scheme_known = self.scheme_cache.contains_key(&host);
        let budget = if scheme_known {
            Duration::from_secs(ATTEMPT_BUDGET_S)
        } else {
            Duration::from_secs(ENVELOPE_BUDGET_S)
        };

        let started = Instant::now();

        if let Some(known) = self.scheme_cache.get(&host).map(|v| *v) {
            let remaining = budget.saturating_sub(started.elapsed());
            let result = timeout(remaining, self.fetch_with(parsed.clone(), known, custom_headers)).await
                .map_err(|_| FetchError::ConnectTimeout)?;
            
            // Invalidation scheme_cache sur erreur transport + réinitialisation compteur sur succès
            match &result {
                Ok(_) => {
                    // Succès: réinitialiser le compteur de failures
                    self.scheme_failures.remove(&host);
                }
                Err(e) if is_transport(e) => {
                    let failures = self.scheme_failures.entry(host.clone()).or_insert_with(|| AtomicU8::new(0));
                    let count = failures.fetch_add(1, Ordering::Relaxed);
                    if count < 2 {
                        self.scheme_cache.remove(&host);
                        // Retry immédiat avec l'autre schéma
                        let other_scheme = if known == Scheme::Https { Scheme::Http } else { Scheme::Https };
                        let retry_remaining = budget.saturating_sub(started.elapsed());
                        let retry_result = timeout(retry_remaining, self.fetch_with(parsed, other_scheme, custom_headers)).await
                            .map_err(|_| FetchError::ConnectTimeout)?;
                        return retry_result;
                    }
                }
                _ => {}
            }
            return result;
        }

        let https_start = Instant::now();
        let https_budget = Duration::from_secs(ATTEMPT_BUDGET_S);
        let https_err = match timeout(https_budget, self.fetch_with(parsed.clone(), Scheme::Https, custom_headers)).await {
            Ok(Ok(resp)) => {
                self.scheme_cache.insert(host, Scheme::Https);
                return Ok(resp);
            }
            Ok(Err(e)) if is_transport(&e) => e,
            Ok(Err(e)) => return Err(e),
            Err(_) => FetchError::ConnectTimeout,
        };

        let elapsed_https = https_start.elapsed();
        let remaining = budget.saturating_sub(started.elapsed()).saturating_sub(elapsed_https);
        let http_budget = Duration::from_secs(ATTEMPT_BUDGET_S).min(remaining);

        match timeout(http_budget, self.fetch_with(parsed, Scheme::Http, custom_headers)).await {
            Ok(Ok(resp)) => {
                self.scheme_cache.insert(host, Scheme::Http);
                Ok(resp)
            }
            Ok(Err(_)) | Err(_) => Err(https_err),
        }
    }

    async fn fetch_with(
        &self,
        mut url: url::Url,
        scheme: Scheme,
        custom_headers: &[(&str, &str)],
    ) -> Result<FetchResponse, FetchError> {
        url.set_scheme(scheme.as_str())
            .map_err(|()| FetchError::HttpError("schéma invalide".into()))?;

        let host = url.host_str().unwrap_or_default().to_string();
        let target = url.to_string();

        let mut req = self.client
            .get(target.as_str())
            .header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
            .header("X-Forwarded-For", headers_inject::random_xff())
            .header(
                "Accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            )
            .header("Accept-Language", "en-US,en;q=0.9");

        // Ajouter les headers personnalisés (pour SSRF cloud metadata)
        for (name, value) in custom_headers {
            req = req.header(*name, *value);
        }

        if let Some(referer) = headers_inject::referer_for(&host) {
            req = req.header("Referer", referer);
        }

        let response = timeout(Duration::from_secs(ATTEMPT_BUDGET_S), req.send())
            .await
            .map_err(|_| FetchError::ConnectTimeout)?
            .map_err(classify_wreq_error)?;

        let status = response.status().as_u16();
        let headers = response.headers().clone();

        let limit = get_body_limit(headers.get("content-type").and_then(|v| v.to_str().ok()));
        let body = read_body_limited(response, limit).await?;

        if status < 400 {
            headers_inject::remember_ok(&host, target.as_str());
        }

        Ok(FetchResponse {
            status,
            headers,
            body,
        })
    }
}

/// Lit le corps en flux et s'arrête dès que le plafond est atteint.
///
/// Avant ce correctif, `response.bytes()` bufferisait le corps *entier* avant toute
/// troncature : sur un endpoint qui répond avec un corps énorme (ou infini), le
/// réseau n'était jamais coupé plus tôt que la fin de la réponse (§6-D point 10).
/// `bytes_stream()` (feature `stream` de `wreq`, déjà épinglé à `=6.0.0-rc.31` —
/// activer une feature d'une dépendance existante n'est pas une nouvelle dépendance,
/// règle 2) permet d'arrêter de lire dès que `limit` est atteint : le flux restant
/// n'est jamais consommé.
async fn read_body_limited(response: wreq::Response, limit: usize) -> Result<Bytes, FetchError> {
    let mut stream = response.bytes_stream();
    let mut out = BytesMut::new();

    let accumulate = async {
        while out.len() < limit {
            match stream.next().await {
                Some(Ok(chunk)) => {
                    let remaining = limit - out.len();
                    if chunk.len() <= remaining {
                        out.extend_from_slice(&chunk);
                    } else {
                        out.extend_from_slice(chunk.get(..remaining).unwrap_or(&chunk));
                        break; // plafond atteint : on arrête de lire le flux ici.
                    }
                }
                Some(Err(e)) => return Err(FetchError::HttpError(e.to_string())),
                None => break, // corps terminé avant d'atteindre la limite.
            }
        }
        Ok(())
    };

    timeout(Duration::from_secs(READ_TIMEOUT_S), accumulate)
        .await
        .map_err(|_| FetchError::ReadTimeout)??;

    Ok(out.freeze())
}

impl Clone for FingerprintPool {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            scheme_cache: Arc::clone(&self.scheme_cache),
            scheme_failures: Arc::clone(&self.scheme_failures),
        }
    }
}

pub struct FetchResponse {
    pub status: u16,
    pub headers: wreq::header::HeaderMap,
    pub body: Bytes,
}

impl FetchResponse {
    pub fn bytes(&self) -> Result<Bytes, FetchError> {
        Ok(self.body.clone())
    }

    /// Toujours décodé, jamais d'échec : une page latin-1 ne doit pas
    /// annuler l'extraction de secrets.
    pub fn text(&self) -> Result<String, FetchError> {
        Ok(String::from_utf8_lossy(&self.body).into_owned())
    }

    pub fn text_lossy(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Erreur de transport : justifie un repli de schéma et compte dans le fail_streak.
pub fn is_transport(e: &FetchError) -> bool {
    matches!(
        e,
        FetchError::ConnectTimeout
            | FetchError::ReadTimeout
            | FetchError::ConnectionReset
            | FetchError::DnsFailure(_)
            | FetchError::TlsError(_)
    )
}

fn classify_wreq_error(err: wreq::Error) -> FetchError {
    let msg = err.to_string();
    let low = msg.to_ascii_lowercase();

    if low.contains("dns")
        || low.contains("resolve")
        || low.contains("name or service")
        || low.contains("failed to lookup")
        || low.contains("nodename")
    {
        return FetchError::DnsFailure(msg);
    }
    if low.contains("tls")
        || low.contains("handshake")
        || low.contains("certificate")
        || low.contains("invalidcertificate")
    {
        return FetchError::TlsError(msg);
    }
    if err.is_timeout() {
        return FetchError::ReadTimeout;
    }
    if err.is_connect() {
        return FetchError::ConnectTimeout;
    }
    if let Some(status) = err.status() {
        let code = status.as_u16();
        return match code {
            403 => FetchError::Forbidden,
            404 => FetchError::NotFound,
            429 => FetchError::RateLimited,
            500..=599 => FetchError::ServerError(code),
            _ => FetchError::HttpError(msg),
        };
    }
    FetchError::HttpError(msg)
}