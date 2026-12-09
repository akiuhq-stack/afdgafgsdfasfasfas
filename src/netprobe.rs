//! Bissection réseau : résout, connecte, puis laisse wreq faire TLS/HTTP.

use crate::fetch::FingerprintPool;
use crate::journal::JournalWriter;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub async fn probe_url(pool: &FingerprintPool, journal: &JournalWriter, url: &str) {
    let started = Instant::now();

    let parsed = match url::Url::parse(url) {
        Ok(u) => u,
        Err(e) => { journal.probe_error(url, "parse", &e.to_string()); return; }
    };
    let Some(host) = parsed.host_str().map(str::to_string) else {
        journal.probe_error(url, "parse", "host absent"); return;
    };
    let port = parsed.port_or_known_default().unwrap_or(80);
    journal.probe_step(url, "start", &format!("{host}:{port}"));

    let addrs = match timeout(Duration::from_secs(5), tokio::net::lookup_host((host.as_str(), port))).await {
        Err(_) => { journal.probe_error(url, "dns_timeout", "5s"); return; }
        Ok(Err(e)) => { journal.probe_error(url, "dns", &e.to_string()); return; }
        Ok(Ok(it)) => {
            let v: Vec<_> = it.collect();
            if v.is_empty() { journal.probe_error(url, "dns_empty", ""); return; }
            v
        }
    };
    journal.probe_step(url, "dns_ok", &format!("{} adresse(s)", addrs.len()));

    let mut live = None;
    for addr in &addrs {
        match timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
            Ok(Ok(_s)) => { live = Some(*addr); break; }
            Ok(Err(e)) => journal.probe_error(url, "tcp", &format!("{addr} {e}")),
            Err(_) => journal.probe_error(url, "tcp_timeout", &addr.to_string()),
        }
    }
    let Some(addr) = live else {
        journal.probe_error(url, "tcp_all", "aucune adresse joignable"); return;
    };
    journal.probe_step(url, "tcp_ok", &addr.to_string());

    match pool.fetch(url).await {
        Ok(r) => journal.probe_step(url, "http_ok", &format!("status {} en {}ms", r.status, started.elapsed().as_millis())),
        Err(e) => journal.probe_error(url, "http", &format!("{e}")),
    }
}
