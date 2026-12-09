//! Validation SMTP — valeur format host:port:user:pass, port optionnel

use base64::Engine;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const CONNECT: Duration = Duration::from_secs(6);
const IO: Duration = Duration::from_secs(8);

fn tls_config() -> std::sync::Arc<tokio_rustls::rustls::ClientConfig> {
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    std::sync::Arc::new(
        tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

async fn tls_connect(
    stream: TcpStream,
    host: &str,
) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.to_string())
        .ok()?
        .to_owned();
    let connector = tokio_rustls::TlsConnector::from(tls_config());
    timeout(CONNECT, connector.connect(name, stream))
        .await
        .ok()?
        .ok()
}

async fn read_reply<S>(stream: &mut S) -> Option<String>
where
    S: AsyncReadExt + Unpin,
{
    let mut acc = String::new();
    loop {
        let mut buf = [0u8; 1024];
        let n = timeout(IO, stream.read(&mut buf)).await.ok()?.ok()?;
        if n == 0 {
            break;
        }
        acc.push_str(&String::from_utf8_lossy(&buf[..n]));
        let done = acc
            .lines()
            .last()
            .map(|l| l.len() == 3 || (l.len() >= 4 && l.as_bytes()[3] == b' '))
            .unwrap_or(false);
        if done || acc.len() > 8192 {
            break;
        }
    }
    Some(acc)
}

async fn send<S>(stream: &mut S, line: &str) -> Option<String>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    timeout(IO, stream.write_all(format!("{line}\r\n").as_bytes()))
        .await
        .ok()?
        .ok()?;
    read_reply(stream).await
}

async fn auth<S>(stream: &mut S, user: &str, pass: &str) -> Option<bool>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let ehlo = send(stream, "EHLO led").await?;
    if !ehlo.starts_with("250") {
        return Some(false);
    }
    let upper = ehlo.to_ascii_uppercase();
    if !upper.contains("AUTH") {
        return Some(false);
    }
    let engine = base64::engine::general_purpose::STANDARD;
    if upper.contains("PLAIN") {
        let payload = engine.encode(format!("\0{user}\0{pass}"));
        return Some(send(stream, &format!("AUTH PLAIN {payload}")).await?.starts_with("235"));
    }
    if !send(stream, "AUTH LOGIN").await?.starts_with("334") {
        return Some(false);
    }
    if !send(stream, &engine.encode(user)).await?.starts_with("334") {
        return Some(false);
    }
    Some(send(stream, &engine.encode(pass)).await?.starts_with("235"))
}

pub async fn validate(value: &str) -> Option<super::ValidationResult> {
    let mut parts = value.splitn(4, ':');
    let host = parts.next()?;
    let second = parts.next()?;
    let (port, user, pass) = match second.parse::<u16>() {
        Ok(p) if crate::secrets_patterns::MAIL_PORTS.contains(&p) => {
            (p, parts.next()?, parts.next()?)
        }
        _ => (587u16, second, parts.next()?),
    };

    let addr = timeout(CONNECT, tokio::net::lookup_host((host, port)))
        .await
        .ok()?
        .ok()?
        .next()?;

    let stream = match timeout(CONNECT, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => stream,
        _ => return Some(super::ValidationResult::new(false, "unreachable".to_string(), serde_json::Value::Null)),
    };

    if port == 465 {
        let mut tls = tls_connect(stream, host).await?;
        if !read_reply(&mut tls).await?.starts_with("220") {
            return Some(super::ValidationResult::new(false, "banner".to_string(), serde_json::Value::Null));
        }
        return Some(match auth(&mut tls, user, pass).await {
            Some(true) => super::ValidationResult::new(true, "SMTP auth successful".to_string(), serde_json::Value::Null),
            _ => super::ValidationResult::new(false, "auth_refusee".to_string(), serde_json::Value::Null),
        });
    }

    let mut plain = stream;
    if !read_reply(&mut plain).await?.starts_with("220") {
        return Some(super::ValidationResult::new(false, "banner".to_string(), serde_json::Value::Null));
    }
    let ehlo = send(&mut plain, "EHLO led").await?;
    if !ehlo.starts_with("250") {
        return Some(super::ValidationResult::new(false, "ehlo".to_string(), serde_json::Value::Null));
    }
    if ehlo.to_ascii_uppercase().contains("STARTTLS") {
        if !send(&mut plain, "STARTTLS").await?.starts_with("220") {
            return Some(super::ValidationResult::new(false, "starttls_refuse".to_string(), serde_json::Value::Null));
        }
        let Some(mut tls) = tls_connect(plain, host).await else {
            return Some(super::ValidationResult::new(false, "starttls_echoue".to_string(), serde_json::Value::Null));
        };
        let _ = send(&mut tls, "EHLO led").await;
        return Some(match auth(&mut tls, user, pass).await {
            Some(true) => super::ValidationResult::new(true, "SMTP auth successful".to_string(), serde_json::Value::Null),
            _ => super::ValidationResult::new(false, "auth_refusee".to_string(), serde_json::Value::Null),
        });
    }
    Some(match auth(&mut plain, user, pass).await {
        Some(true) => super::ValidationResult::new(true, "SMTP auth successful".to_string(), serde_json::Value::Null),
        _ => super::ValidationResult::new(false, "auth_refusee".to_string(), serde_json::Value::Null),
    })
}
