//! Pure-Rust S3-compatible (Cloudflare R2 / AWS S3 / MinIO / GCS-HMAC) daily gzipped NDJSON
//! log archiver using AWS Signature Version 4 (`AWS4-HMAC-SHA256`).

use crate::{
    models::{ArchivedDayRow, ServiceLogRow},
    store::MonitorStore,
};
use chrono::{NaiveDate, Utc};
use flate2::{Compression, write::GzEncoder};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{io::Write, time::Duration};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct S3ArchiveConfig {
    pub endpoint: String,
    pub sign_host: Option<String>,
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub prefix: String,
}

impl S3ArchiveConfig {
    pub fn from_environment() -> Option<Self> {
        let env = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let endpoint = env("PASSI_MONITOR_S3_ENDPOINT")?
            .trim_end_matches('/')
            .to_owned();
        let sign_host = env("PASSI_MONITOR_S3_SIGN_HOST");
        let bucket = env("PASSI_MONITOR_S3_BUCKET")?;
        let access_key_id = env("PASSI_MONITOR_S3_ACCESS_KEY_ID")?;
        let secret_access_key = env("PASSI_MONITOR_S3_SECRET_ACCESS_KEY")?;
        let region = env("PASSI_MONITOR_S3_REGION").unwrap_or_else(|| "auto".to_owned());
        let mut prefix = env("PASSI_MONITOR_S3_PREFIX").unwrap_or_else(|| "logs/".to_owned());
        if !prefix.is_empty() && !prefix.ends_with('/') {
            prefix.push('/');
        }
        Some(Self {
            endpoint,
            sign_host,
            bucket,
            region,
            access_key_id,
            secret_access_key,
            prefix,
        })
    }
}

pub fn gzip_ndjson(rows: &[ServiceLogRow]) -> Result<Vec<u8>, String> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    for row in rows {
        let line = serde_json::to_string(row).map_err(|e| format!("serialize log: {e}"))?;
        enc.write_all(line.as_bytes())
            .and_then(|_| enc.write_all(b"\n"))
            .map_err(|e| format!("gzip write: {e}"))?;
    }
    enc.finish().map_err(|e| format!("gzip finish: {e}"))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub struct SignedPutHeaders {
    pub authorization: String,
    pub amz_date: String,
    pub payload_sha256: String,
    pub host: String,
}

pub fn sign_put_headers(
    cfg: &S3ArchiveConfig,
    full_url: &str,
    body: &[u8],
    amz_date: &str,
) -> Result<SignedPutHeaders, String> {
    let parsed = Url::parse(full_url).map_err(|e| format!("invalid S3 URL: {e}"))?;
    let host = if let Some(override_host) = cfg.sign_host.as_deref() {
        override_host.to_owned()
    } else {
        match (parsed.host_str(), parsed.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_owned(),
            _ => return Err("S3 URL missing host".to_owned()),
        }
    };
    let canonical_uri = parsed.path();
    let date_stamp = &amz_date[..8];
    let payload_sha256 = hex_lower(&Sha256::digest(body));

    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request =
        format!("PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha256}");
    let canonical_hash = hex_lower(&Sha256::digest(canonical_request.as_bytes()));
    let scope = format!("{date_stamp}/{}/s3/aws4_request", cfg.region);
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{}", cfg.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, cfg.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        cfg.access_key_id
    );

    Ok(SignedPutHeaders {
        authorization,
        amz_date: amz_date.to_owned(),
        payload_sha256,
        host,
    })
}

pub async fn archive_pending_days(
    store: &MonitorStore,
    client: &reqwest::Client,
    cfg: &S3ArchiveConfig,
) -> Result<Vec<ArchivedDayRow>, String> {
    let now = Utc::now();
    let today_utc = now.format("%Y-%m-%d").to_string();
    let days = store.unarchived_completed_days(&today_utc)?;
    let mut archived = Vec::new();

    for day in days {
        let Ok(naive) = NaiveDate::parse_from_str(&day, "%Y-%m-%d") else {
            continue;
        };
        let start_ms = naive
            .and_hms_opt(0, 0, 0)
            .expect("midnight")
            .and_utc()
            .timestamp_millis();
        let end_ms = start_ms + 86_400_000;
        let rows = store.export_day_logs(start_ms, end_ms)?;
        if rows.is_empty() {
            continue;
        }
        let gz = gzip_ndjson(&rows)?;
        let key = format!("{}{}.jsonl.gz", cfg.prefix, naive.format("%Y/%m/%d"));
        let full_url = format!("{}/{}/{}", cfg.endpoint, cfg.bucket, key);
        let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let signed = sign_put_headers(cfg, &full_url, &gz, &amz_date)?;

        let mut req = client
            .put(&full_url)
            .timeout(Duration::from_secs(60))
            .header("x-amz-date", &signed.amz_date)
            .header("x-amz-content-sha256", &signed.payload_sha256)
            .header("Authorization", &signed.authorization)
            .header("Content-Type", "application/gzip");
        if cfg.sign_host.is_none() {
            req = req.header("Host", &signed.host);
        }
        let resp = req
            .body(gz.clone())
            .send()
            .await
            .map_err(|e| format!("S3 PUT failed for {day}: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("S3 PUT for {day} returned HTTP {}", resp.status()));
        }

        let rec = ArchivedDayRow {
            day,
            row_count: rows.len() as i64,
            bytes_gz: gz.len() as i64,
            object_key: key,
            archived_at: Utc::now().timestamp(),
        };
        store.record_archived_day(&rec)?;
        archived.push(rec);
    }

    Ok(archived)
}
