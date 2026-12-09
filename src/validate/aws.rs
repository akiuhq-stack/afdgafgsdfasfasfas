//! Validation AWS — STS GetCallerIdentity signé SigV4

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = match HmacSha256::new_from_slice(key) {
        Ok(mac) => mac,
        Err(_) => return Vec::new(),
    };
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

#[allow(clippy::many_single_char_names)]
fn amz_date() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}{m:02}{d:02}T{h:02}{mi:02}{s:02}Z")
}

pub async fn validate(value: &str) -> Option<super::ValidationResult> {
    let (access, secret) = value.split_once(':')?;
    if access.len() != 20 || secret.len() != 40 {
        return None;
    }

    let host = "sts.amazonaws.com";
    let region = "us-east-1";
    let service = "sts";
    let body = "Action=GetCallerIdentity&Version=2011-06-15";
    let amz = amz_date();
    let date = amz.get(..8)?;

    let canonical = format!(
        "POST\n/\n\ncontent-type:application/x-www-form-urlencoded; charset=utf-8\nhost:{host}\nx-amz-date:{amz}\n\ncontent-type;host;x-amz-date\n{}",
        hex::encode(Sha256::digest(body.as_bytes()))
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );

    let k_date = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac(&k_date, region.as_bytes());
    let k_service = hmac(&k_region, service.as_bytes());
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex::encode(hmac(&k_signing, to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders=content-type;host;x-amz-date, Signature={signature}"
    );

    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        wreq::Client::new()
            .post(format!("https://{host}/"))
            .header("content-type", "application/x-www-form-urlencoded; charset=utf-8")
            .header("x-amz-date", amz)
            .header("authorization", authorization)
            .body(body)
            .send(),
    )
    .await
    .ok()?
    .ok()?;

    Some(match resp.status().as_u16() {
        200 => super::ValidationResult::new(true, "AWS credentials valid".to_string(), serde_json::Value::Null),
        401 | 403 => super::ValidationResult::new(false, "signature_refusee".to_string(), serde_json::Value::Null),
        _ => super::ValidationResult::new(false, "inconclusive".to_string(), serde_json::Value::Null),
    })
}
