//! AWS Signature Version 4. Pure: the time is given.
//! Used only for the AWS Emulator on this machine (`net.rs`, DESIGN §77.7).

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(crate) struct Keys {
    pub id: String,
    pub secret: Zeroizing<String>,
}

/// HMAC-SHA-256 (RFC 2104).
pub(super) fn hmac(key: &[u8], message: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |x: u8| Zeroizing::new(block.map(|b| b ^ x));
    let inner = Sha256::new()
        .chain_update(pad(0x36).as_slice())
        .chain_update(message)
        .finalize();
    let outer = Sha256::new()
        .chain_update(pad(0x5c).as_slice())
        .chain_update(inner)
        .finalize();
    Zeroizing::new(outer.into())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// `20130524T000000Z` of the seconds since 1970.
pub(super) fn timestamp(secs: u64) -> String {
    let (days, s) = ((secs / 86400) as i64, secs % 86400);
    // Civil from days (proleptic Gregorian), 1970-01-01 = 0.
    let z = days + 719468;
    let era = z / 146097;
    let doe = z % 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        year,
        month,
        day,
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// What is signed beside the keys.
pub(crate) struct Request<'a> {
    pub method: &'a str,
    pub body: &'a [u8],
    pub region: &'a str,
    pub service: &'a str,
    pub host: &'a str,
    /// Path and query as they are sent. S3 signs the path as it is; another
    /// service would encode it once more, so only `/` is right there.
    pub path: &'a str,
    pub headers: &'a [(String, String)],
    pub secs: u64,
}

/// The headers to add: `x-amz-content-sha256`, `x-amz-date` and
/// `authorization`. Every header of the request is signed.
pub(crate) fn sign(keys: &Keys, r: &Request<'_>) -> [(&'static str, String); 3] {
    let time = timestamp(r.secs);
    let body = hex(&Sha256::digest(r.body));
    let mut headers: Vec<(String, String)> = r
        .headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    headers.push(("host".into(), r.host.into()));
    headers.push(("x-amz-content-sha256".into(), body.clone()));
    headers.push(("x-amz-date".into(), time.clone()));
    headers.sort();
    let names: Vec<&str> = headers.iter().map(|(k, _)| k.as_str()).collect();
    let names = names.join(";");
    let (path, query) = r.path.split_once('?').unwrap_or((r.path, ""));
    let mut query: Vec<&str> = query.split('&').collect();
    query.sort_by_key(|p| p.split_once('=').unwrap_or((p, "")));
    let mut canonical = format!("{}\n{}\n{}\n", r.method, path, query.join("&"));
    for (k, v) in &headers {
        canonical.push_str(&format!("{}:{}\n", k, v));
    }
    canonical.push_str(&format!("\n{}\n{}", names, body));

    let day = &time[..8];
    let scope = format!("{}/{}/{}/aws4_request", day, r.region, r.service);
    let text = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        time,
        scope,
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let first = Zeroizing::new(format!("AWS4{}", keys.secret.as_str()));
    let mut key = hmac(first.as_bytes(), day.as_bytes());
    for part in [r.region, r.service, "aws4_request"] {
        key = hmac(key.as_slice(), part.as_bytes());
    }
    let signature = hex(hmac(key.as_slice(), text.as_bytes()).as_slice());
    [
        ("x-amz-content-sha256", body),
        ("x-amz-date", time),
        (
            "authorization",
            format!(
                "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
                keys.id, scope, names, signature
            ),
        ),
    ]
}
