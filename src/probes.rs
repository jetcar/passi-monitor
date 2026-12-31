//! Internal network probes for PostgreSQL (`pg_monitor` role), Redis (`INFO`),
//! and HAProxy CSV stats (`http://haproxy:9090/;csv`).

use crate::models::{DbSample, HaproxyBackendStat};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_postgres::NoTls;

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub postgres_url: Option<String>,
    pub redis_addr: String,
    pub haproxy_stats_url: String,
}

impl ProbeConfig {
    pub fn from_environment() -> Self {
        let env = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        Self {
            postgres_url: env("PASSI_MONITOR_POSTGRES_URL"),
            redis_addr: env("PASSI_MONITOR_REDIS_ADDR").unwrap_or_else(|| "redis:6379".to_owned()),
            haproxy_stats_url: env("PASSI_MONITOR_HAPROXY_STATS_URL")
                .unwrap_or_else(|| "http://haproxy:9090/;csv".to_owned()),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct ProbeDeltaState {
    pub prev_pg_xact: Option<(i64, i64)>,
    pub prev_http: Option<(u64, u64, u64)>,
}

#[derive(Debug, Default)]
pub struct PgMetrics {
    pub active: i64,
    pub idle: i64,
    pub max_conn: i64,
    pub cache_hit_pct: f64,
    pub total_xact: i64,
    pub deadlocks: i64,
    pub total_bytes: u64,
    pub db_sizes: BTreeMap<String, u64>,
}

#[derive(Debug, Default)]
pub struct RedisMetrics {
    pub used_memory: u64,
    pub peak_memory: u64,
    pub clients: i64,
    pub keys: i64,
    pub hit_pct: f64,
    pub evicted: i64,
}

#[derive(Debug, Default)]
pub struct HaproxySnapshot {
    pub total_2xx: u64,
    pub total_4xx: u64,
    pub total_5xx: u64,
    pub backends: Vec<HaproxyBackendStat>,
}

pub async fn poll_databases(
    cfg: &ProbeConfig,
    delta: &mut ProbeDeltaState,
    now_ts: i64,
) -> DbSample {
    let pg = match cfg.postgres_url.as_deref() {
        Some(url) => probe_postgres(url).await.unwrap_or_default(),
        None => PgMetrics::default(),
    };
    let redis = probe_redis(&cfg.redis_addr).await.unwrap_or_default();

    let pg_tps = if let Some((prev_ts, prev_xact)) = delta.prev_pg_xact {
        let dt = (now_ts - prev_ts).max(1) as f64;
        if pg.total_xact >= prev_xact {
            (pg.total_xact - prev_xact) as f64 / dt
        } else {
            0.0
        }
    } else {
        0.0
    };
    if pg.total_xact > 0 {
        delta.prev_pg_xact = Some((now_ts, pg.total_xact));
    }

    DbSample {
        ts: now_ts,
        pg_active: pg.active,
        pg_idle: pg.idle,
        pg_max_conn: pg.max_conn,
        pg_cache_hit_pct: pg.cache_hit_pct,
        pg_tps: (pg_tps * 100.0).round() / 100.0,
        pg_deadlocks: pg.deadlocks,
        pg_total_bytes: pg.total_bytes,
        pg_db_sizes: pg.db_sizes,
        redis_mem_bytes: redis.used_memory,
        redis_peak_bytes: redis.peak_memory,
        redis_clients: redis.clients,
        redis_keys: redis.keys,
        redis_hit_pct: redis.hit_pct,
        redis_evicted: redis.evicted,
    }
}

async fn probe_postgres(url: &str) -> Result<PgMetrics, String> {
    let connect_fut = tokio_postgres::connect(url, NoTls);
    let (client, connection) = timeout(Duration::from_secs(6), connect_fut)
        .await
        .map_err(|_| "pg connect timeout".to_owned())?
        .map_err(|_| "pg connect failed".to_owned())?;
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let mut out = PgMetrics::default();

    if let Ok(row) = client
        .query_one(
            "SELECT
                COUNT(*) FILTER (WHERE state = 'active')::bigint,
                COUNT(*) FILTER (WHERE state IS DISTINCT FROM 'active')::bigint
             FROM pg_stat_activity WHERE backend_type = 'client backend'",
            &[],
        )
        .await
    {
        out.active = row.get::<_, i64>(0);
        out.idle = row.get::<_, i64>(1);
    }

    if let Ok(row) = client.query_one("SHOW max_connections", &[]).await {
        let raw: String = row.get(0);
        out.max_conn = raw.trim().parse::<i64>().unwrap_or(100);
    }

    if let Ok(rows) = client
        .query(
            "SELECT datname,
                    COALESCE(pg_database_size(datname), 0)::bigint,
                    COALESCE(blks_hit, 0)::bigint,
                    COALESCE(blks_read, 0)::bigint,
                    COALESCE(xact_commit + xact_rollback, 0)::bigint,
                    COALESCE(deadlocks, 0)::bigint
             FROM pg_stat_database
             WHERE datname IS NOT NULL AND datname NOT IN ('template0', 'template1')",
            &[],
        )
        .await
    {
        let mut blks_hit: i64 = 0;
        let mut blks_read: i64 = 0;
        for r in rows {
            let name: String = r.get(0);
            let size: i64 = r.get(1);
            let hit: i64 = r.get(2);
            let read: i64 = r.get(3);
            let xact: i64 = r.get(4);
            let dl: i64 = r.get(5);
            let size_u = size.max(0) as u64;
            out.db_sizes.insert(name, size_u);
            out.total_bytes = out.total_bytes.saturating_add(size_u);
            blks_hit = blks_hit.saturating_add(hit);
            blks_read = blks_read.saturating_add(read);
            out.total_xact = out.total_xact.saturating_add(xact);
            out.deadlocks = out.deadlocks.saturating_add(dl);
        }
        let denom = blks_hit + blks_read;
        out.cache_hit_pct = if denom > 0 {
            ((blks_hit as f64 / denom as f64) * 10000.0).round() / 100.0
        } else {
            100.0
        };
    }

    Ok(out)
}

async fn probe_redis(addr: &str) -> Result<RedisMetrics, String> {
    let mut stream = timeout(Duration::from_secs(4), TcpStream::connect(addr))
        .await
        .map_err(|_| "redis connect timeout".to_owned())?
        .map_err(|_| "redis connect failed".to_owned())?;
    timeout(Duration::from_secs(3), stream.write_all(b"INFO\r\n"))
        .await
        .map_err(|_| "redis write timeout".to_owned())?
        .map_err(|_| "redis write failed".to_owned())?;
    let _ = stream.shutdown().await;

    let mut buf = Vec::with_capacity(8192);
    let _ = timeout(Duration::from_secs(3), stream.read_to_end(&mut buf)).await;
    let text = String::from_utf8_lossy(&buf);
    Ok(parse_redis_info(&text))
}

pub fn parse_redis_info(text: &str) -> RedisMetrics {
    let mut out = RedisMetrics::default();
    let mut hits: i64 = 0;
    let mut misses: i64 = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('$') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k {
            "used_memory" => out.used_memory = v.parse().unwrap_or(0),
            "used_memory_peak" => out.peak_memory = v.parse().unwrap_or(0),
            "connected_clients" => out.clients = v.parse().unwrap_or(0),
            "keyspace_hits" => hits = v.parse().unwrap_or(0),
            "keyspace_misses" => misses = v.parse().unwrap_or(0),
            "evicted_keys" => out.evicted = v.parse().unwrap_or(0),
            _ if k.starts_with("db") && k[2..].chars().all(|c| c.is_ascii_digit()) => {
                for part in v.split(',') {
                    if let Some(cnt) = part.strip_prefix("keys=") {
                        out.keys += cnt.parse::<i64>().unwrap_or(0);
                    }
                }
            }
            _ => {}
        }
    }
    let denom = hits + misses;
    out.hit_pct = if denom > 0 {
        ((hits as f64 / denom as f64) * 10000.0).round() / 100.0
    } else {
        100.0
    };
    out
}

pub async fn poll_haproxy(
    client: &reqwest::Client,
    url: &str,
    delta: &mut ProbeDeltaState,
) -> (i64, i64, i64, Vec<HaproxyBackendStat>) {
    let Ok(resp) = client.get(url).timeout(Duration::from_secs(4)).send().await else {
        return (0, 0, 0, Vec::new());
    };
    if !resp.status().is_success() {
        return (0, 0, 0, Vec::new());
    }
    let Ok(body) = resp.text().await else {
        return (0, 0, 0, Vec::new());
    };
    let snap = parse_haproxy_csv(&body);
    let (d2, d4, d5) = if let Some((p2, p4, p5)) = delta.prev_http {
        (
            snap.total_2xx.saturating_sub(p2) as i64,
            snap.total_4xx.saturating_sub(p4) as i64,
            snap.total_5xx.saturating_sub(p5) as i64,
        )
    } else {
        (0, 0, 0)
    };
    delta.prev_http = Some((snap.total_2xx, snap.total_4xx, snap.total_5xx));
    (d2, d4, d5, snap.backends)
}

pub fn parse_haproxy_csv(csv: &str) -> HaproxySnapshot {
    let mut snap = HaproxySnapshot::default();
    let mut lines = csv.lines();
    let Some(header_line) = lines.next() else {
        return snap;
    };
    let headers: Vec<&str> = header_line
        .trim_start_matches("# ")
        .trim_start_matches('#')
        .split(',')
        .collect();
    let idx = |name: &str| headers.iter().position(|h| *h == name);
    let Some(i_pxname) = idx("pxname") else {
        return snap;
    };
    let Some(i_svname) = idx("svname") else {
        return snap;
    };
    let i_scur = idx("scur");
    let i_status = idx("status");
    let i_2xx = idx("hrsp_2xx");
    let i_4xx = idx("hrsp_4xx");
    let i_5xx = idx("hrsp_5xx");
    let i_rtime = idx("rtime");

    for line in lines {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split(',').collect();
        let get_str = |i: Option<usize>| i.and_then(|k| cols.get(k)).copied().unwrap_or("");
        let get_u64 = |i: Option<usize>| get_str(i).parse::<u64>().unwrap_or(0);

        let px = get_str(Some(i_pxname));
        let sv = get_str(Some(i_svname));
        if sv == "FRONTEND" && px == "https_front" {
            snap.total_2xx = get_u64(i_2xx);
            snap.total_4xx = get_u64(i_4xx);
            snap.total_5xx = get_u64(i_5xx);
        } else if sv == "BACKEND" && !px.starts_with("st_") && px != "stats" && !px.is_empty() {
            snap.backends.push(HaproxyBackendStat {
                name: px.to_owned(),
                status: get_str(i_status).to_owned(),
                scur: get_u64(i_scur),
                rtime_ms: get_u64(i_rtime),
                hrsp_2xx: get_u64(i_2xx),
                hrsp_4xx: get_u64(i_4xx),
                hrsp_5xx: get_u64(i_5xx),
            });
        }
    }
    snap
}
