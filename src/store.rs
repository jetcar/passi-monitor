//! SQLite WAL time-series storage with tiered retention (30s raw -> 5m -> 1h rollups),
//! secrets audit cache, disk growth forecast, and incident log.

use crate::models::{
    ArchivedDayRow, ContainerSample, DbSample, DiskForecast, HostSample, IncidentRecord,
    IngestLogEntry, LogStorageStats, SecretsAuditRow, SecuritySample, ServiceLogRow,
};
use rusqlite::{Connection, OptionalExtension, params, types::Value as SqlValue};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

const RETENTION_RAW_HOST_SEC: i64 = 48 * 3600;
const RETENTION_RAW_SECURITY_SEC: i64 = 7 * 86400;
const RETENTION_5M_SEC: i64 = 14 * 86400;
const RETENTION_1H_SEC: i64 = 365 * 86400;
const RETENTION_INCIDENTS_SEC: i64 = 180 * 86400;
pub const LOG_RETENTION_DAYS: i64 = 7;
pub const LOG_MAX_ROWS: i64 = 200_000;
const LOG_MAX_MSG_BYTES: usize = 2048;

#[derive(Clone)]
pub struct MonitorStore {
    conn: Arc<Mutex<Connection>>,
    db_path: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostHistoryPoint {
    pub ts: i64,
    pub cpu_total_pct: f64,
    pub cpu_user_pct: f64,
    pub cpu_sys_pct: f64,
    pub cpu_iowait_pct: f64,
    pub cpu_steal_pct: f64,
    pub load1: f64,
    pub mem_used_b: u64,
    pub mem_total_b: u64,
    pub swap_used_b: u64,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
    pub tcp_established: u64,
    pub tcp_time_wait: u64,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    pub disk_root_used_b: u64,
    pub disk_root_total_b: u64,
    pub disk_data_used_b: u64,
    pub disk_data_total_b: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContainerHistoryPoint {
    pub ts: i64,
    pub name: String,
    pub cpu_pct: f64,
    pub mem_bytes: u64,
    pub mem_limit_bytes: u64,
    pub restarts: u64,
    pub oom_kills: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DbHistoryPoint {
    pub ts: i64,
    pub pg_active: i64,
    pub pg_idle: i64,
    pub pg_max_conn: i64,
    pub pg_cache_hit_pct: f64,
    pub pg_tps: f64,
    pub pg_deadlocks: i64,
    pub pg_total_bytes: u64,
    pub redis_mem_bytes: u64,
    pub redis_peak_bytes: u64,
    pub redis_clients: i64,
    pub redis_keys: i64,
    pub redis_hit_pct: f64,
    pub redis_evicted: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityHistoryPoint {
    pub ts: i64,
    pub ssh_failed_delta: i64,
    pub http_2xx_delta: i64,
    pub http_4xx_delta: i64,
    pub http_5xx_delta: i64,
    pub wg_active_peers: i64,
    pub wg_total_peers: i64,
    pub failed_units: i64,
}

pub fn range_to_secs(range: &str) -> i64 {
    match range {
        "1h" => 3600,
        "6h" => 6 * 3600,
        "24h" => 24 * 3600,
        "7d" => 7 * 86400,
        "30d" => 30 * 86400,
        "90d" => 90 * 86400,
        _ => 3600,
    }
}

impl MonitorStore {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| format!("create data dir: {e}"))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("open sqlite: {e}"))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA busy_timeout=5000;
             PRAGMA foreign_keys=ON;",
        )
        .map_err(|e| format!("pragma: {e}"))?;

        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| format!("init schema: {e}"))?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: path.to_path_buf(),
        })
    }

    pub fn insert_host_and_containers(
        &self,
        host: &HostSample,
        containers: &[ContainerSample],
    ) -> Result<(), String> {
        let mut guard = self.conn.lock().expect("sqlite mutex poisoned");
        let tx = guard.transaction().map_err(|e| format!("tx: {e}"))?;

        tx.execute(
            "INSERT OR REPLACE INTO host_samples (
                ts, cpu_total_pct, cpu_user_pct, cpu_sys_pct, cpu_iowait_pct, cpu_steal_pct,
                load1, load5, load15, mem_total_b, mem_used_b, mem_avail_b, mem_cached_b,
                swap_total_b, swap_used_b, net_rx_bps, net_tx_bps, net_rx_total_b, net_tx_total_b,
                net_err_delta, tcp_established, tcp_time_wait, disk_read_bps, disk_write_bps,
                disk_root_used_b, disk_root_total_b, disk_root_inode_pct,
                disk_data_used_b, disk_data_total_b, disk_data_inode_pct, uptime_sec
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24,
                ?25, ?26, ?27, ?28, ?29, ?30, ?31
             )",
            params![
                host.ts,
                host.cpu_total_pct,
                host.cpu_user_pct,
                host.cpu_sys_pct,
                host.cpu_iowait_pct,
                host.cpu_steal_pct,
                host.load1,
                host.load5,
                host.load15,
                host.mem_total_b as i64,
                host.mem_used_b as i64,
                host.mem_avail_b as i64,
                host.mem_cached_b as i64,
                host.swap_total_b as i64,
                host.swap_used_b as i64,
                host.net_rx_bps,
                host.net_tx_bps,
                host.net_rx_total_b as i64,
                host.net_tx_total_b as i64,
                host.net_err_delta as i64,
                host.tcp_established as i64,
                host.tcp_time_wait as i64,
                host.disk_read_bps,
                host.disk_write_bps,
                host.disk_root_used_b as i64,
                host.disk_root_total_b as i64,
                host.disk_root_inode_pct,
                host.disk_data_used_b as i64,
                host.disk_data_total_b as i64,
                host.disk_data_inode_pct,
                host.uptime_sec as i64,
            ],
        )
        .map_err(|e| format!("insert host_sample: {e}"))?;

        for bucket in [300_i64, 3600_i64] {
            let bts = (host.ts / bucket) * bucket;
            tx.execute(
                "INSERT INTO host_rollups (
                    bucket_sec, ts, samples,
                    cpu_sum, cpu_user_sum, cpu_sys_sum, cpu_iowait_sum, cpu_steal_sum,
                    load1_sum, mem_used_sum, mem_total_last, swap_used_max,
                    net_rx_sum, net_tx_sum, tcp_est_sum, tcp_tw_sum,
                    disk_read_sum, disk_write_sum,
                    disk_root_used_max, disk_root_total_last, disk_data_used_max, disk_data_total_last
                 ) VALUES (
                    ?1, ?2, 1, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21
                 )
                 ON CONFLICT(bucket_sec, ts) DO UPDATE SET
                    samples = samples + 1,
                    cpu_sum = cpu_sum + excluded.cpu_sum,
                    cpu_user_sum = cpu_user_sum + excluded.cpu_user_sum,
                    cpu_sys_sum = cpu_sys_sum + excluded.cpu_sys_sum,
                    cpu_iowait_sum = cpu_iowait_sum + excluded.cpu_iowait_sum,
                    cpu_steal_sum = cpu_steal_sum + excluded.cpu_steal_sum,
                    load1_sum = load1_sum + excluded.load1_sum,
                    mem_used_sum = mem_used_sum + excluded.mem_used_sum,
                    mem_total_last = excluded.mem_total_last,
                    swap_used_max = MAX(swap_used_max, excluded.swap_used_max),
                    net_rx_sum = net_rx_sum + excluded.net_rx_sum,
                    net_tx_sum = net_tx_sum + excluded.net_tx_sum,
                    tcp_est_sum = tcp_est_sum + excluded.tcp_est_sum,
                    tcp_tw_sum = tcp_tw_sum + excluded.tcp_tw_sum,
                    disk_read_sum = disk_read_sum + excluded.disk_read_sum,
                    disk_write_sum = disk_write_sum + excluded.disk_write_sum,
                    disk_root_used_max = MAX(disk_root_used_max, excluded.disk_root_used_max),
                    disk_root_total_last = excluded.disk_root_total_last,
                    disk_data_used_max = MAX(disk_data_used_max, excluded.disk_data_used_max),
                    disk_data_total_last = excluded.disk_data_total_last",
                params![
                    bucket,
                    bts,
                    host.cpu_total_pct,
                    host.cpu_user_pct,
                    host.cpu_sys_pct,
                    host.cpu_iowait_pct,
                    host.cpu_steal_pct,
                    host.load1,
                    host.mem_used_b as f64,
                    host.mem_total_b as i64,
                    host.swap_used_b as i64,
                    host.net_rx_bps,
                    host.net_tx_bps,
                    host.tcp_established as f64,
                    host.tcp_time_wait as f64,
                    host.disk_read_bps,
                    host.disk_write_bps,
                    host.disk_root_used_b as i64,
                    host.disk_root_total_b as i64,
                    host.disk_data_used_b as i64,
                    host.disk_data_total_b as i64,
                ],
            )
            .map_err(|e| format!("upsert host_rollup: {e}"))?;
        }

        for c in containers {
            tx.execute(
                "INSERT OR REPLACE INTO container_samples (
                    ts, name, state, health, cpu_pct, mem_bytes, mem_limit_bytes,
                    pids, restarts, oom_kills, uptime_sec
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    c.ts,
                    c.name,
                    c.state,
                    c.health,
                    c.cpu_pct,
                    c.mem_bytes as i64,
                    c.mem_limit_bytes as i64,
                    c.pids as i64,
                    c.restarts as i64,
                    c.oom_kills as i64,
                    c.uptime_sec as i64,
                ],
            )
            .map_err(|e| format!("insert container_sample: {e}"))?;

            for bucket in [300_i64, 3600_i64] {
                let bts = (c.ts / bucket) * bucket;
                tx.execute(
                    "INSERT INTO container_rollups (
                        bucket_sec, ts, name, samples, cpu_sum, mem_sum,
                        mem_limit_last, restarts_max, oom_kills_max
                     ) VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(bucket_sec, ts, name) DO UPDATE SET
                        samples = samples + 1,
                        cpu_sum = cpu_sum + excluded.cpu_sum,
                        mem_sum = mem_sum + excluded.mem_sum,
                        mem_limit_last = excluded.mem_limit_last,
                        restarts_max = MAX(restarts_max, excluded.restarts_max),
                        oom_kills_max = MAX(oom_kills_max, excluded.oom_kills_max)",
                    params![
                        bucket,
                        bts,
                        c.name,
                        c.cpu_pct,
                        c.mem_bytes as f64,
                        c.mem_limit_bytes as i64,
                        c.restarts as i64,
                        c.oom_kills as i64,
                    ],
                )
                .map_err(|e| format!("upsert container_rollup: {e}"))?;
            }
        }

        tx.commit().map_err(|e| format!("commit: {e}"))?;
        Ok(())
    }

    pub fn insert_db_sample(&self, db: &DbSample) -> Result<(), String> {
        let mut guard = self.conn.lock().expect("sqlite mutex poisoned");
        let tx = guard.transaction().map_err(|e| format!("tx: {e}"))?;
        let sizes_json = serde_json::to_string(&db.pg_db_sizes).unwrap_or_else(|_| "{}".into());

        tx.execute(
            "INSERT OR REPLACE INTO db_samples (
                ts, pg_active, pg_idle, pg_max_conn, pg_cache_hit_pct, pg_tps,
                pg_deadlocks, pg_total_bytes, pg_db_sizes_json,
                redis_mem_bytes, redis_peak_bytes, redis_clients, redis_keys,
                redis_hit_pct, redis_evicted
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                db.ts,
                db.pg_active,
                db.pg_idle,
                db.pg_max_conn,
                db.pg_cache_hit_pct,
                db.pg_tps,
                db.pg_deadlocks,
                db.pg_total_bytes as i64,
                sizes_json,
                db.redis_mem_bytes as i64,
                db.redis_peak_bytes as i64,
                db.redis_clients,
                db.redis_keys,
                db.redis_hit_pct,
                db.redis_evicted,
            ],
        )
        .map_err(|e| format!("insert db_sample: {e}"))?;

        for bucket in [300_i64, 3600_i64] {
            let bts = (db.ts / bucket) * bucket;
            tx.execute(
                "INSERT INTO db_rollups (
                    bucket_sec, ts, samples, pg_active_sum, pg_idle_sum, pg_max_conn_last,
                    pg_cache_hit_sum, pg_tps_sum, pg_deadlocks_max, pg_total_bytes_last,
                    redis_mem_sum, redis_peak_max, redis_clients_sum, redis_keys_sum,
                    redis_hit_sum, redis_evicted_max
                 ) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                 ON CONFLICT(bucket_sec, ts) DO UPDATE SET
                    samples = samples + 1,
                    pg_active_sum = pg_active_sum + excluded.pg_active_sum,
                    pg_idle_sum = pg_idle_sum + excluded.pg_idle_sum,
                    pg_max_conn_last = excluded.pg_max_conn_last,
                    pg_cache_hit_sum = pg_cache_hit_sum + excluded.pg_cache_hit_sum,
                    pg_tps_sum = pg_tps_sum + excluded.pg_tps_sum,
                    pg_deadlocks_max = MAX(pg_deadlocks_max, excluded.pg_deadlocks_max),
                    pg_total_bytes_last = excluded.pg_total_bytes_last,
                    redis_mem_sum = redis_mem_sum + excluded.redis_mem_sum,
                    redis_peak_max = MAX(redis_peak_max, excluded.redis_peak_max),
                    redis_clients_sum = redis_clients_sum + excluded.redis_clients_sum,
                    redis_keys_sum = redis_keys_sum + excluded.redis_keys_sum,
                    redis_hit_sum = redis_hit_sum + excluded.redis_hit_sum,
                    redis_evicted_max = MAX(redis_evicted_max, excluded.redis_evicted_max)",
                params![
                    bucket,
                    bts,
                    db.pg_active as f64,
                    db.pg_idle as f64,
                    db.pg_max_conn,
                    db.pg_cache_hit_pct,
                    db.pg_tps,
                    db.pg_deadlocks,
                    db.pg_total_bytes as i64,
                    db.redis_mem_bytes as f64,
                    db.redis_peak_bytes as i64,
                    db.redis_clients as f64,
                    db.redis_keys as f64,
                    db.redis_hit_pct,
                    db.redis_evicted,
                ],
            )
            .map_err(|e| format!("upsert db_rollup: {e}"))?;
        }

        tx.commit().map_err(|e| format!("commit db: {e}"))?;
        Ok(())
    }

    pub fn insert_security_sample(&self, sec: &SecuritySample) -> Result<(), String> {
        let mut guard = self.conn.lock().expect("sqlite mutex poisoned");
        let tx = guard.transaction().map_err(|e| format!("tx: {e}"))?;
        tx.execute(
            "INSERT OR REPLACE INTO security_samples (
                ts, ssh_failed_delta, http_2xx_delta, http_4xx_delta, http_5xx_delta,
                wg_active_peers, wg_total_peers, wg_rx_total_b, wg_tx_total_b, failed_units
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                sec.ts,
                sec.ssh_failed_delta,
                sec.http_2xx_delta,
                sec.http_4xx_delta,
                sec.http_5xx_delta,
                sec.wg_active_peers,
                sec.wg_total_peers,
                sec.wg_rx_total_b as i64,
                sec.wg_tx_total_b as i64,
                sec.failed_units,
            ],
        )
        .map_err(|e| format!("insert security_sample: {e}"))?;

        let bts = (sec.ts / 3600) * 3600;
        tx.execute(
            "INSERT INTO security_rollups (
                bucket_sec, ts, ssh_failed_sum, http_2xx_sum, http_4xx_sum, http_5xx_sum,
                wg_active_max, wg_total_last, failed_units_max
             ) VALUES (3600, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(bucket_sec, ts) DO UPDATE SET
                ssh_failed_sum = ssh_failed_sum + excluded.ssh_failed_sum,
                http_2xx_sum = http_2xx_sum + excluded.http_2xx_sum,
                http_4xx_sum = http_4xx_sum + excluded.http_4xx_sum,
                http_5xx_sum = http_5xx_sum + excluded.http_5xx_sum,
                wg_active_max = MAX(wg_active_max, excluded.wg_active_max),
                wg_total_last = excluded.wg_total_last,
                failed_units_max = MAX(failed_units_max, excluded.failed_units_max)",
            params![
                bts,
                sec.ssh_failed_delta,
                sec.http_2xx_delta,
                sec.http_4xx_delta,
                sec.http_5xx_delta,
                sec.wg_active_peers,
                sec.wg_total_peers,
                sec.failed_units,
            ],
        )
        .map_err(|e| format!("upsert security_rollup: {e}"))?;

        tx.commit().map_err(|e| format!("commit sec: {e}"))?;
        Ok(())
    }

    pub fn upsert_secrets_audit(&self, rows: &[SecretsAuditRow]) -> Result<(), String> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut guard = self.conn.lock().expect("sqlite mutex poisoned");
        let tx = guard.transaction().map_err(|e| format!("tx: {e}"))?;
        for r in rows {
            tx.execute(
                "INSERT OR REPLACE INTO secrets_audit (
                    audit_id, ts, actor, actor_role, action, service, key, detail
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    r.id,
                    r.ts,
                    r.actor,
                    r.actor_role,
                    r.action,
                    r.service,
                    r.key,
                    r.detail
                ],
            )
            .map_err(|e| format!("upsert secrets_audit: {e}"))?;
        }
        tx.execute(
            "DELETE FROM secrets_audit WHERE audit_id NOT IN (
                SELECT audit_id FROM secrets_audit ORDER BY audit_id DESC LIMIT 200
             )",
            [],
        )
        .map_err(|e| format!("prune secrets_audit: {e}"))?;
        tx.commit().map_err(|e| format!("commit audit: {e}"))?;
        Ok(())
    }

    pub fn list_secrets_audit(&self, limit: i64) -> Result<Vec<SecretsAuditRow>, String> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = guard
            .prepare(
                "SELECT audit_id, ts, actor, actor_role, action, service, key, detail
                 FROM secrets_audit ORDER BY audit_id DESC LIMIT ?1",
            )
            .map_err(|e| format!("prep audit: {e}"))?;
        let rows = stmt
            .query_map(params![limit], |row| {
                Ok(SecretsAuditRow {
                    id: row.get(0)?,
                    ts: row.get(1)?,
                    actor: row.get(2)?,
                    actor_role: row.get(3)?,
                    action: row.get(4)?,
                    service: row.get(5)?,
                    key: row.get(6)?,
                    detail: row.get(7)?,
                })
            })
            .map_err(|e| format!("query audit: {e}"))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("row audit: {e}"))?);
        }
        Ok(out)
    }

    pub fn prune_expired(&self, now_ts: i64) -> Result<(), String> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        guard
            .execute(
                "DELETE FROM host_samples WHERE ts < ?1",
                params![now_ts - RETENTION_RAW_HOST_SEC],
            )
            .map_err(|e| format!("prune host_samples: {e}"))?;
        guard
            .execute(
                "DELETE FROM container_samples WHERE ts < ?1",
                params![now_ts - RETENTION_RAW_HOST_SEC],
            )
            .map_err(|e| format!("prune container_samples: {e}"))?;
        guard
            .execute(
                "DELETE FROM db_samples WHERE ts < ?1",
                params![now_ts - RETENTION_RAW_HOST_SEC],
            )
            .map_err(|e| format!("prune db_samples: {e}"))?;
        guard
            .execute(
                "DELETE FROM security_samples WHERE ts < ?1",
                params![now_ts - RETENTION_RAW_SECURITY_SEC],
            )
            .map_err(|e| format!("prune security_samples: {e}"))?;
        guard
            .execute(
                "DELETE FROM host_rollups WHERE bucket_sec = 300 AND ts < ?1",
                params![now_ts - RETENTION_5M_SEC],
            )
            .map_err(|e| format!("prune host_rollups 5m: {e}"))?;
        guard
            .execute(
                "DELETE FROM host_rollups WHERE bucket_sec = 3600 AND ts < ?1",
                params![now_ts - RETENTION_1H_SEC],
            )
            .map_err(|e| format!("prune host_rollups 1h: {e}"))?;
        guard
            .execute(
                "DELETE FROM container_rollups WHERE bucket_sec = 300 AND ts < ?1",
                params![now_ts - RETENTION_5M_SEC],
            )
            .map_err(|e| format!("prune container_rollups 5m: {e}"))?;
        guard
            .execute(
                "DELETE FROM container_rollups WHERE bucket_sec = 3600 AND ts < ?1",
                params![now_ts - RETENTION_1H_SEC],
            )
            .map_err(|e| format!("prune container_rollups 1h: {e}"))?;
        guard
            .execute(
                "DELETE FROM db_rollups WHERE bucket_sec = 300 AND ts < ?1",
                params![now_ts - RETENTION_5M_SEC],
            )
            .map_err(|e| format!("prune db_rollups 5m: {e}"))?;
        guard
            .execute(
                "DELETE FROM db_rollups WHERE bucket_sec = 3600 AND ts < ?1",
                params![now_ts - RETENTION_1H_SEC],
            )
            .map_err(|e| format!("prune db_rollups 1h: {e}"))?;
        guard
            .execute(
                "DELETE FROM security_rollups WHERE ts < ?1",
                params![now_ts - RETENTION_1H_SEC],
            )
            .map_err(|e| format!("prune security_rollups: {e}"))?;
        guard
            .execute(
                "DELETE FROM incidents WHERE resolved_at IS NOT NULL AND resolved_at < ?1",
                params![now_ts - RETENTION_INCIDENTS_SEC],
            )
            .map_err(|e| format!("prune incidents: {e}"))?;
        drop(guard);
        self.prune_service_logs(now_ts, LOG_MAX_ROWS)?;
        Ok(())
    }

    pub fn insert_service_logs(&self, entries: &[IngestLogEntry]) -> Result<usize, String> {
        if entries.is_empty() {
            return Ok(0);
        }
        let mut guard = self.conn.lock().expect("sqlite mutex poisoned");
        let tx = guard.transaction().map_err(|e| format!("tx logs: {e}"))?;
        let mut inserted = 0usize;
        for e in entries {
            let svc = e.service.trim();
            if svc.is_empty() {
                continue;
            }
            let lvl = normalize_log_level(&e.level);
            let msg = truncate_utf8(&e.message, LOG_MAX_MSG_BYTES);
            tx.execute(
                "INSERT INTO service_logs (ts_ms, service, level, message) VALUES (?1, ?2, ?3, ?4)",
                params![e.ts_ms, svc, lvl, msg],
            )
            .map_err(|err| format!("insert service_log: {err}"))?;
            inserted += 1;
        }
        tx.commit().map_err(|e| format!("commit logs: {e}"))?;
        Ok(inserted)
    }

    pub fn prune_service_logs(&self, now_ts: i64, max_rows: i64) -> Result<(), String> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let cutoff_ms = (now_ts - LOG_RETENTION_DAYS * 86400) * 1000;
        guard
            .execute(
                "DELETE FROM service_logs WHERE ts_ms < ?1",
                params![cutoff_ms],
            )
            .map_err(|e| format!("prune service_logs age: {e}"))?;
        let count: i64 = guard
            .query_row("SELECT COUNT(*) FROM service_logs", [], |r| r.get(0))
            .map_err(|e| format!("count service_logs: {e}"))?;
        if count > max_rows {
            guard
                .execute(
                    "DELETE FROM service_logs WHERE id <= (
                        SELECT id FROM service_logs ORDER BY id DESC LIMIT 1 OFFSET ?1
                     )",
                    params![max_rows],
                )
                .map_err(|e| format!("prune service_logs cap: {e}"))?;
        }
        Ok(())
    }

    pub fn query_service_logs(
        &self,
        since_ms: i64,
        service: Option<&str>,
        level_filter: Option<&str>,
        search: Option<&str>,
        before_id: Option<i64>,
        limit: i64,
    ) -> Result<Vec<ServiceLogRow>, String> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let mut sql = String::from(
            "SELECT id, ts_ms, service, level, message FROM service_logs WHERE ts_ms >= ?",
        );
        let mut bind: Vec<SqlValue> = vec![SqlValue::Integer(since_ms)];

        if let Some(svc) = service
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "all")
        {
            sql.push_str(" AND service = ?");
            bind.push(SqlValue::Text(svc.to_owned()));
        }
        if let Some(lvl) = level_filter
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        {
            match lvl.to_ascii_uppercase().as_str() {
                "ERROR+" => sql.push_str(" AND level IN ('ERROR', 'CRIT')"),
                "WARN+" => sql.push_str(" AND level IN ('WARN', 'ERROR', 'CRIT')"),
                other => {
                    sql.push_str(" AND level = ?");
                    bind.push(SqlValue::Text(other.to_owned()));
                }
            }
        }
        if let Some(q) = search.map(str::trim).filter(|s| !s.is_empty()) {
            let pat = format!("%{}%", q.to_ascii_lowercase());
            sql.push_str(" AND (LOWER(message) LIKE ? OR LOWER(service) LIKE ?)");
            bind.push(SqlValue::Text(pat.clone()));
            bind.push(SqlValue::Text(pat));
        }
        if let Some(bid) = before_id {
            sql.push_str(" AND id < ?");
            bind.push(SqlValue::Integer(bid));
        }
        let lim = limit.clamp(1, 500);
        sql.push_str(" ORDER BY id DESC LIMIT ?");
        bind.push(SqlValue::Integer(lim));

        let mut stmt = guard.prepare(&sql).map_err(|e| format!("prep logs: {e}"))?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(bind), |r| {
                Ok(ServiceLogRow {
                    id: r.get(0)?,
                    ts_ms: r.get(1)?,
                    service: r.get(2)?,
                    level: r.get(3)?,
                    message: r.get(4)?,
                })
            })
            .map_err(|e| format!("query logs: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("row logs: {e}"))
    }

    pub fn list_log_services(&self) -> Result<Vec<String>, String> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = guard
            .prepare("SELECT DISTINCT service FROM service_logs ORDER BY service ASC")
            .map_err(|e| format!("prep log services: {e}"))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| format!("query log services: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("row log services: {e}"))
    }

    pub fn unarchived_completed_days(&self, today_utc: &str) -> Result<Vec<String>, String> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = guard
            .prepare(
                "SELECT DISTINCT strftime('%Y-%m-%d', ts_ms / 1000, 'unixepoch') AS d
                 FROM service_logs
                 WHERE strftime('%Y-%m-%d', ts_ms / 1000, 'unixepoch') < ?1
                   AND strftime('%Y-%m-%d', ts_ms / 1000, 'unixepoch') NOT IN (
                       SELECT day FROM archived_log_days
                   )
                 ORDER BY d ASC",
            )
            .map_err(|e| format!("prep unarchived days: {e}"))?;
        let rows = stmt
            .query_map(params![today_utc], |r| r.get::<_, String>(0))
            .map_err(|e| format!("query unarchived days: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("row unarchived days: {e}"))
    }

    pub fn export_day_logs(
        &self,
        start_ms: i64,
        end_ms: i64,
    ) -> Result<Vec<ServiceLogRow>, String> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = guard
            .prepare(
                "SELECT id, ts_ms, service, level, message
                 FROM service_logs
                 WHERE ts_ms >= ?1 AND ts_ms < ?2
                 ORDER BY id ASC",
            )
            .map_err(|e| format!("prep export day: {e}"))?;
        let rows = stmt
            .query_map(params![start_ms, end_ms], |r| {
                Ok(ServiceLogRow {
                    id: r.get(0)?,
                    ts_ms: r.get(1)?,
                    service: r.get(2)?,
                    level: r.get(3)?,
                    message: r.get(4)?,
                })
            })
            .map_err(|e| format!("query export day: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("row export day: {e}"))
    }

    pub fn record_archived_day(&self, row: &ArchivedDayRow) -> Result<(), String> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        guard
            .execute(
                "INSERT OR REPLACE INTO archived_log_days (day, row_count, bytes_gz, object_key, archived_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![row.day, row.row_count, row.bytes_gz, row.object_key, row.archived_at],
            )
            .map_err(|e| format!("record archived day: {e}"))?;
        Ok(())
    }

    pub fn log_storage_stats(
        &self,
        s3_enabled: bool,
        s3_bucket: Option<String>,
    ) -> Result<LogStorageStats, String> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let (total_rows, oldest_ts_ms, newest_ts_ms): (i64, Option<i64>, Option<i64>) = guard
            .query_row(
                "SELECT COUNT(*), MIN(ts_ms), MAX(ts_ms) FROM service_logs",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|e| format!("log stats: {e}"))?;

        let mut stmt = guard
            .prepare(
                "SELECT day, row_count, bytes_gz, object_key, archived_at
                 FROM archived_log_days ORDER BY day DESC LIMIT 30",
            )
            .map_err(|e| format!("prep archived days: {e}"))?;
        let archived_days = stmt
            .query_map([], |r| {
                Ok(ArchivedDayRow {
                    day: r.get(0)?,
                    row_count: r.get(1)?,
                    bytes_gz: r.get(2)?,
                    object_key: r.get(3)?,
                    archived_at: r.get(4)?,
                })
            })
            .map_err(|e| format!("query archived days: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("row archived days: {e}"))?;

        let mut db_size_bytes = std::fs::metadata(&self.db_path)
            .map(|m| m.len())
            .unwrap_or(0);
        let wal_path = PathBuf::from(format!("{}-wal", self.db_path.display()));
        db_size_bytes = db_size_bytes
            .saturating_add(std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0));

        Ok(LogStorageStats {
            total_rows,
            max_rows: LOG_MAX_ROWS,
            retention_days: LOG_RETENTION_DAYS,
            oldest_ts_ms,
            newest_ts_ms,
            db_size_bytes,
            s3_enabled,
            s3_bucket,
            archived_days,
        })
    }

    pub fn query_host_history(
        &self,
        range: &str,
        now_ts: i64,
    ) -> Result<Vec<HostHistoryPoint>, String> {
        let span = range_to_secs(range);
        let since = now_ts - span;
        let guard = self.conn.lock().expect("sqlite mutex poisoned");

        let use_bucket = if span <= 6 * 3600 {
            None
        } else if span <= 7 * 86400 {
            Some(300_i64)
        } else {
            Some(3600_i64)
        };

        if let Some(bucket) = use_bucket {
            let mut stmt = guard
                .prepare(
                    "SELECT ts, samples, cpu_sum, cpu_user_sum, cpu_sys_sum, cpu_iowait_sum, cpu_steal_sum,
                            load1_sum, mem_used_sum, mem_total_last, swap_used_max,
                            net_rx_sum, net_tx_sum, tcp_est_sum, tcp_tw_sum,
                            disk_read_sum, disk_write_sum,
                            disk_root_used_max, disk_root_total_last, disk_data_used_max, disk_data_total_last
                     FROM host_rollups WHERE bucket_sec = ?1 AND ts >= ?2 ORDER BY ts ASC",
                )
                .map_err(|e| format!("prep host rollup: {e}"))?;
            let rows = stmt
                .query_map(params![bucket, since], |r| {
                    let n = (r.get::<_, i64>(1)?).max(1) as f64;
                    Ok(HostHistoryPoint {
                        ts: r.get(0)?,
                        cpu_total_pct: r.get::<_, f64>(2)? / n,
                        cpu_user_pct: r.get::<_, f64>(3)? / n,
                        cpu_sys_pct: r.get::<_, f64>(4)? / n,
                        cpu_iowait_pct: r.get::<_, f64>(5)? / n,
                        cpu_steal_pct: r.get::<_, f64>(6)? / n,
                        load1: r.get::<_, f64>(7)? / n,
                        mem_used_b: (r.get::<_, f64>(8)? / n).max(0.0) as u64,
                        mem_total_b: r.get::<_, i64>(9)?.max(0) as u64,
                        swap_used_b: r.get::<_, i64>(10)?.max(0) as u64,
                        net_rx_bps: r.get::<_, f64>(11)? / n,
                        net_tx_bps: r.get::<_, f64>(12)? / n,
                        tcp_established: (r.get::<_, f64>(13)? / n).max(0.0) as u64,
                        tcp_time_wait: (r.get::<_, f64>(14)? / n).max(0.0) as u64,
                        disk_read_bps: r.get::<_, f64>(15)? / n,
                        disk_write_bps: r.get::<_, f64>(16)? / n,
                        disk_root_used_b: r.get::<_, i64>(17)?.max(0) as u64,
                        disk_root_total_b: r.get::<_, i64>(18)?.max(0) as u64,
                        disk_data_used_b: r.get::<_, i64>(19)?.max(0) as u64,
                        disk_data_total_b: r.get::<_, i64>(20)?.max(0) as u64,
                    })
                })
                .map_err(|e| format!("query host rollup: {e}"))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| format!("row: {e}"))?);
            }
            if out.len() >= 2 {
                return Ok(out);
            }
        }

        let mut stmt = guard
            .prepare(
                "SELECT ts, cpu_total_pct, cpu_user_pct, cpu_sys_pct, cpu_iowait_pct, cpu_steal_pct,
                        load1, mem_used_b, mem_total_b, swap_used_b,
                        net_rx_bps, net_tx_bps, tcp_established, tcp_time_wait,
                        disk_read_bps, disk_write_bps,
                        disk_root_used_b, disk_root_total_b, disk_data_used_b, disk_data_total_b
                 FROM host_samples WHERE ts >= ?1 ORDER BY ts ASC",
            )
            .map_err(|e| format!("prep host raw: {e}"))?;
        let rows = stmt
            .query_map(params![since], |r| {
                Ok(HostHistoryPoint {
                    ts: r.get(0)?,
                    cpu_total_pct: r.get(1)?,
                    cpu_user_pct: r.get(2)?,
                    cpu_sys_pct: r.get(3)?,
                    cpu_iowait_pct: r.get(4)?,
                    cpu_steal_pct: r.get(5)?,
                    load1: r.get(6)?,
                    mem_used_b: r.get::<_, i64>(7)?.max(0) as u64,
                    mem_total_b: r.get::<_, i64>(8)?.max(0) as u64,
                    swap_used_b: r.get::<_, i64>(9)?.max(0) as u64,
                    net_rx_bps: r.get(10)?,
                    net_tx_bps: r.get(11)?,
                    tcp_established: r.get::<_, i64>(12)?.max(0) as u64,
                    tcp_time_wait: r.get::<_, i64>(13)?.max(0) as u64,
                    disk_read_bps: r.get(14)?,
                    disk_write_bps: r.get(15)?,
                    disk_root_used_b: r.get::<_, i64>(16)?.max(0) as u64,
                    disk_root_total_b: r.get::<_, i64>(17)?.max(0) as u64,
                    disk_data_used_b: r.get::<_, i64>(18)?.max(0) as u64,
                    disk_data_total_b: r.get::<_, i64>(19)?.max(0) as u64,
                })
            })
            .map_err(|e| format!("query host raw: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("row: {e}"))?);
        }
        Ok(out)
    }

    pub fn query_container_history(
        &self,
        range: &str,
        name: Option<&str>,
        now_ts: i64,
    ) -> Result<Vec<ContainerHistoryPoint>, String> {
        let span = range_to_secs(range);
        let since = now_ts - span;
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let use_bucket = if span <= 6 * 3600 {
            None
        } else if span <= 7 * 86400 {
            Some(300_i64)
        } else {
            Some(3600_i64)
        };

        if let Some(bucket) = use_bucket {
            let out = if let Some(filter_name) = name {
                let mut stmt = guard
                    .prepare(
                        "SELECT ts, name, samples, cpu_sum, mem_sum, mem_limit_last, restarts_max, oom_kills_max
                         FROM container_rollups WHERE bucket_sec = ?1 AND ts >= ?2 AND name = ?3 ORDER BY ts ASC",
                    )
                    .map_err(|e| format!("prep c rollup: {e}"))?;
                stmt.query_map(params![bucket, since, filter_name], map_container_rollup)
                    .map_err(|e| format!("query c rollup: {e}"))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("row: {e}"))?
            } else {
                let mut stmt = guard
                    .prepare(
                        "SELECT ts, name, samples, cpu_sum, mem_sum, mem_limit_last, restarts_max, oom_kills_max
                         FROM container_rollups WHERE bucket_sec = ?1 AND ts >= ?2 ORDER BY ts ASC",
                    )
                    .map_err(|e| format!("prep c rollup all: {e}"))?;
                stmt.query_map(params![bucket, since], map_container_rollup)
                    .map_err(|e| format!("query c rollup all: {e}"))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("row: {e}"))?
            };
            if out.len() >= 2 {
                return Ok(out);
            }
        }

        if let Some(filter_name) = name {
            let mut stmt = guard
                .prepare(
                    "SELECT ts, name, cpu_pct, mem_bytes, mem_limit_bytes, restarts, oom_kills
                     FROM container_samples WHERE ts >= ?1 AND name = ?2 ORDER BY ts ASC",
                )
                .map_err(|e| format!("prep c raw: {e}"))?;
            stmt.query_map(params![since, filter_name], map_container_raw)
                .map_err(|e| format!("query c raw: {e}"))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("row: {e}"))
        } else {
            let mut stmt = guard
                .prepare(
                    "SELECT ts, name, cpu_pct, mem_bytes, mem_limit_bytes, restarts, oom_kills
                     FROM container_samples WHERE ts >= ?1 ORDER BY ts ASC",
                )
                .map_err(|e| format!("prep c raw all: {e}"))?;
            stmt.query_map(params![since], map_container_raw)
                .map_err(|e| format!("query c raw all: {e}"))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("row: {e}"))
        }
    }

    pub fn query_db_history(
        &self,
        range: &str,
        now_ts: i64,
    ) -> Result<Vec<DbHistoryPoint>, String> {
        let span = range_to_secs(range);
        let since = now_ts - span;
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let use_bucket = if span <= 6 * 3600 {
            None
        } else if span <= 7 * 86400 {
            Some(300_i64)
        } else {
            Some(3600_i64)
        };

        if let Some(bucket) = use_bucket {
            let mut stmt = guard
                .prepare(
                    "SELECT ts, samples, pg_active_sum, pg_idle_sum, pg_max_conn_last,
                            pg_cache_hit_sum, pg_tps_sum, pg_deadlocks_max, pg_total_bytes_last,
                            redis_mem_sum, redis_peak_max, redis_clients_sum, redis_keys_sum,
                            redis_hit_sum, redis_evicted_max
                     FROM db_rollups WHERE bucket_sec = ?1 AND ts >= ?2 ORDER BY ts ASC",
                )
                .map_err(|e| format!("prep db rollup: {e}"))?;
            let out = stmt
                .query_map(params![bucket, since], |r| {
                    let n = (r.get::<_, i64>(1)?).max(1) as f64;
                    Ok(DbHistoryPoint {
                        ts: r.get(0)?,
                        pg_active: (r.get::<_, f64>(2)? / n).round() as i64,
                        pg_idle: (r.get::<_, f64>(3)? / n).round() as i64,
                        pg_max_conn: r.get(4)?,
                        pg_cache_hit_pct: r.get::<_, f64>(5)? / n,
                        pg_tps: r.get::<_, f64>(6)? / n,
                        pg_deadlocks: r.get(7)?,
                        pg_total_bytes: r.get::<_, i64>(8)?.max(0) as u64,
                        redis_mem_bytes: (r.get::<_, f64>(9)? / n).max(0.0) as u64,
                        redis_peak_bytes: r.get::<_, i64>(10)?.max(0) as u64,
                        redis_clients: (r.get::<_, f64>(11)? / n).round() as i64,
                        redis_keys: (r.get::<_, f64>(12)? / n).round() as i64,
                        redis_hit_pct: r.get::<_, f64>(13)? / n,
                        redis_evicted: r.get(14)?,
                    })
                })
                .map_err(|e| format!("query db rollup: {e}"))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("row: {e}"))?;
            if out.len() >= 2 {
                return Ok(out);
            }
        }

        let mut stmt = guard
            .prepare(
                "SELECT ts, pg_active, pg_idle, pg_max_conn, pg_cache_hit_pct, pg_tps,
                        pg_deadlocks, pg_total_bytes, redis_mem_bytes, redis_peak_bytes,
                        redis_clients, redis_keys, redis_hit_pct, redis_evicted
                 FROM db_samples WHERE ts >= ?1 ORDER BY ts ASC",
            )
            .map_err(|e| format!("prep db raw: {e}"))?;
        stmt.query_map(params![since], |r| {
            Ok(DbHistoryPoint {
                ts: r.get(0)?,
                pg_active: r.get(1)?,
                pg_idle: r.get(2)?,
                pg_max_conn: r.get(3)?,
                pg_cache_hit_pct: r.get(4)?,
                pg_tps: r.get(5)?,
                pg_deadlocks: r.get(6)?,
                pg_total_bytes: r.get::<_, i64>(7)?.max(0) as u64,
                redis_mem_bytes: r.get::<_, i64>(8)?.max(0) as u64,
                redis_peak_bytes: r.get::<_, i64>(9)?.max(0) as u64,
                redis_clients: r.get(10)?,
                redis_keys: r.get(11)?,
                redis_hit_pct: r.get(12)?,
                redis_evicted: r.get(13)?,
            })
        })
        .map_err(|e| format!("query db raw: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("row: {e}"))
    }

    pub fn query_security_history(
        &self,
        range: &str,
        now_ts: i64,
    ) -> Result<Vec<SecurityHistoryPoint>, String> {
        let span = range_to_secs(range);
        let since = now_ts - span;
        let guard = self.conn.lock().expect("sqlite mutex poisoned");

        if span > 7 * 86400 {
            let mut stmt = guard
                .prepare(
                    "SELECT ts, ssh_failed_sum, http_2xx_sum, http_4xx_sum, http_5xx_sum,
                            wg_active_max, wg_total_last, failed_units_max
                     FROM security_rollups WHERE bucket_sec = 3600 AND ts >= ?1 ORDER BY ts ASC",
                )
                .map_err(|e| format!("prep sec rollup: {e}"))?;
            let out = stmt
                .query_map(params![since], |r| {
                    Ok(SecurityHistoryPoint {
                        ts: r.get(0)?,
                        ssh_failed_delta: r.get(1)?,
                        http_2xx_delta: r.get(2)?,
                        http_4xx_delta: r.get(3)?,
                        http_5xx_delta: r.get(4)?,
                        wg_active_peers: r.get(5)?,
                        wg_total_peers: r.get(6)?,
                        failed_units: r.get(7)?,
                    })
                })
                .map_err(|e| format!("query sec rollup: {e}"))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("row: {e}"))?;
            if out.len() >= 2 {
                return Ok(out);
            }
        }

        let mut stmt = guard
            .prepare(
                "SELECT ts, ssh_failed_delta, http_2xx_delta, http_4xx_delta, http_5xx_delta,
                        wg_active_peers, wg_total_peers, failed_units
                 FROM security_samples WHERE ts >= ?1 ORDER BY ts ASC",
            )
            .map_err(|e| format!("prep sec raw: {e}"))?;
        stmt.query_map(params![since], |r| {
            Ok(SecurityHistoryPoint {
                ts: r.get(0)?,
                ssh_failed_delta: r.get(1)?,
                http_2xx_delta: r.get(2)?,
                http_4xx_delta: r.get(3)?,
                http_5xx_delta: r.get(4)?,
                wg_active_peers: r.get(5)?,
                wg_total_peers: r.get(6)?,
                failed_units: r.get(7)?,
            })
        })
        .map_err(|e| format!("query sec raw: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("row: {e}"))
    }

    pub fn compute_disk_forecast(&self, now_ts: i64) -> DiskForecast {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let since = now_ts - 7 * 86400;
        let first: Option<(i64, i64, i64, i64, i64)> = guard
            .query_row(
                "SELECT ts, disk_root_used_max, disk_root_total_last, disk_data_used_max, disk_data_total_last
                 FROM host_rollups WHERE bucket_sec = 3600 AND ts >= ?1 ORDER BY ts ASC LIMIT 1",
                params![since],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .ok()
            .flatten();
        let last: Option<(i64, i64, i64, i64, i64)> = guard
            .query_row(
                "SELECT ts, disk_root_used_b, disk_root_total_b, disk_data_used_b, disk_data_total_b
                 FROM host_samples ORDER BY ts DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .ok()
            .flatten();

        let (Some(f), Some(l)) = (first, last) else {
            return DiskForecast {
                root_days_to_full: None,
                data_days_to_full: None,
            };
        };
        let dt_days = (l.0 - f.0) as f64 / 86400.0;
        if dt_days < 0.25 {
            return DiskForecast {
                root_days_to_full: None,
                data_days_to_full: None,
            };
        }
        let est = |used0: i64, used1: i64, total1: i64| -> Option<f64> {
            let growth = (used1 - used0) as f64;
            let free = (total1 - used1).max(0) as f64;
            if growth <= 1024.0 * 1024.0 {
                return None;
            }
            let bytes_per_day = growth / dt_days;
            let days = free / bytes_per_day;
            if days.is_finite() && days <= 3650.0 {
                Some((days * 10.0).round() / 10.0)
            } else {
                None
            }
        };
        DiskForecast {
            root_days_to_full: est(f.1, l.1, l.2),
            data_days_to_full: est(f.3, l.3, l.4),
        }
    }

    pub fn sync_incident(
        &self,
        rule_key: &str,
        active: bool,
        severity: &str,
        title: &str,
        detail: &str,
        now_ts: i64,
    ) -> Result<(), String> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let existing: Option<i64> = guard
            .query_row(
                "SELECT id FROM incidents WHERE rule_key = ?1 AND resolved_at IS NULL ORDER BY id DESC LIMIT 1",
                params![rule_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("select incident: {e}"))?;

        if active {
            if let Some(id) = existing {
                guard
                    .execute(
                        "UPDATE incidents SET severity = ?1, title = ?2, detail = ?3 WHERE id = ?4",
                        params![severity, title, detail, id],
                    )
                    .map_err(|e| format!("update incident: {e}"))?;
            } else {
                guard
                    .execute(
                        "INSERT INTO incidents (rule_key, severity, title, detail, started_at)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![rule_key, severity, title, detail, now_ts],
                    )
                    .map_err(|e| format!("insert incident: {e}"))?;
            }
        } else if let Some(id) = existing {
            guard
                .execute(
                    "UPDATE incidents SET resolved_at = ?1 WHERE id = ?2",
                    params![now_ts, id],
                )
                .map_err(|e| format!("resolve incident: {e}"))?;
        }
        Ok(())
    }

    pub fn record_event_incident(
        &self,
        rule_key: &str,
        severity: &str,
        title: &str,
        detail: &str,
        now_ts: i64,
    ) -> Result<(), String> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        guard
            .execute(
                "INSERT INTO incidents (rule_key, severity, title, detail, started_at, resolved_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                params![rule_key, severity, title, detail, now_ts],
            )
            .map_err(|e| format!("insert event incident: {e}"))?;
        Ok(())
    }

    pub fn list_incidents(&self, limit: i64) -> Result<Vec<IncidentRecord>, String> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = guard
            .prepare(
                "SELECT id, rule_key, severity, title, detail, started_at, resolved_at, acknowledged_at
                 FROM incidents
                 ORDER BY (resolved_at IS NOT NULL) ASC, started_at DESC
                 LIMIT ?1",
            )
            .map_err(|e| format!("prep incidents: {e}"))?;
        stmt.query_map(params![limit], |r| {
            Ok(IncidentRecord {
                id: r.get(0)?,
                rule_key: r.get(1)?,
                severity: r.get(2)?,
                title: r.get(3)?,
                detail: r.get(4)?,
                started_at: r.get(5)?,
                resolved_at: r.get(6)?,
                acknowledged_at: r.get(7)?,
            })
        })
        .map_err(|e| format!("query incidents: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("row: {e}"))
    }

    pub fn acknowledge_incident(&self, id: i64, now_ts: i64) -> Result<bool, String> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let changed = guard
            .execute(
                "UPDATE incidents SET acknowledged_at = ?1 WHERE id = ?2",
                params![now_ts, id],
            )
            .map_err(|e| format!("ack incident: {e}"))?;
        Ok(changed > 0)
    }

    pub fn latest_db_sample(&self) -> Option<DbSample> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        guard
            .query_row(
                "SELECT ts, pg_active, pg_idle, pg_max_conn, pg_cache_hit_pct, pg_tps,
                        pg_deadlocks, pg_total_bytes, pg_db_sizes_json,
                        redis_mem_bytes, redis_peak_bytes, redis_clients, redis_keys,
                        redis_hit_pct, redis_evicted
                 FROM db_samples ORDER BY ts DESC LIMIT 1",
                [],
                |r| {
                    let sizes_raw: String = r.get(8)?;
                    let pg_db_sizes: BTreeMap<String, u64> =
                        serde_json::from_str(&sizes_raw).unwrap_or_default();
                    Ok(DbSample {
                        ts: r.get(0)?,
                        pg_active: r.get(1)?,
                        pg_idle: r.get(2)?,
                        pg_max_conn: r.get(3)?,
                        pg_cache_hit_pct: r.get(4)?,
                        pg_tps: r.get(5)?,
                        pg_deadlocks: r.get(6)?,
                        pg_total_bytes: r.get::<_, i64>(7)?.max(0) as u64,
                        pg_db_sizes,
                        redis_mem_bytes: r.get::<_, i64>(9)?.max(0) as u64,
                        redis_peak_bytes: r.get::<_, i64>(10)?.max(0) as u64,
                        redis_clients: r.get(11)?,
                        redis_keys: r.get(12)?,
                        redis_hit_pct: r.get(13)?,
                        redis_evicted: r.get(14)?,
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }
}

fn map_container_rollup(r: &rusqlite::Row<'_>) -> rusqlite::Result<ContainerHistoryPoint> {
    let n = (r.get::<_, i64>(2)?).max(1) as f64;
    Ok(ContainerHistoryPoint {
        ts: r.get(0)?,
        name: r.get(1)?,
        cpu_pct: r.get::<_, f64>(3)? / n,
        mem_bytes: (r.get::<_, f64>(4)? / n).max(0.0) as u64,
        mem_limit_bytes: r.get::<_, i64>(5)?.max(0) as u64,
        restarts: r.get::<_, i64>(6)?.max(0) as u64,
        oom_kills: r.get::<_, i64>(7)?.max(0) as u64,
    })
}

fn map_container_raw(r: &rusqlite::Row<'_>) -> rusqlite::Result<ContainerHistoryPoint> {
    Ok(ContainerHistoryPoint {
        ts: r.get(0)?,
        name: r.get(1)?,
        cpu_pct: r.get(2)?,
        mem_bytes: r.get::<_, i64>(3)?.max(0) as u64,
        mem_limit_bytes: r.get::<_, i64>(4)?.max(0) as u64,
        restarts: r.get::<_, i64>(5)?.max(0) as u64,
        oom_kills: r.get::<_, i64>(6)?.max(0) as u64,
    })
}

fn normalize_log_level(raw: &str) -> &'static str {
    match raw.trim().to_ascii_uppercase().as_str() {
        "DEBUG" | "TRACE" => "DEBUG",
        "WARN" | "WARNING" => "WARN",
        "ERROR" | "ERR" => "ERROR",
        "CRIT" | "CRITICAL" | "FATAL" | "ALERT" | "EMERG" | "PANIC" => "CRIT",
        _ => "INFO",
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS host_samples (
    ts INTEGER PRIMARY KEY,
    cpu_total_pct REAL NOT NULL,
    cpu_user_pct REAL NOT NULL,
    cpu_sys_pct REAL NOT NULL,
    cpu_iowait_pct REAL NOT NULL,
    cpu_steal_pct REAL NOT NULL,
    load1 REAL NOT NULL,
    load5 REAL NOT NULL,
    load15 REAL NOT NULL,
    mem_total_b INTEGER NOT NULL,
    mem_used_b INTEGER NOT NULL,
    mem_avail_b INTEGER NOT NULL,
    mem_cached_b INTEGER NOT NULL,
    swap_total_b INTEGER NOT NULL,
    swap_used_b INTEGER NOT NULL,
    net_rx_bps REAL NOT NULL,
    net_tx_bps REAL NOT NULL,
    net_rx_total_b INTEGER NOT NULL,
    net_tx_total_b INTEGER NOT NULL,
    net_err_delta INTEGER NOT NULL,
    tcp_established INTEGER NOT NULL,
    tcp_time_wait INTEGER NOT NULL,
    disk_read_bps REAL NOT NULL,
    disk_write_bps REAL NOT NULL,
    disk_root_used_b INTEGER NOT NULL,
    disk_root_total_b INTEGER NOT NULL,
    disk_root_inode_pct REAL NOT NULL,
    disk_data_used_b INTEGER NOT NULL,
    disk_data_total_b INTEGER NOT NULL,
    disk_data_inode_pct REAL NOT NULL,
    uptime_sec INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS host_rollups (
    bucket_sec INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    samples INTEGER NOT NULL,
    cpu_sum REAL NOT NULL,
    cpu_user_sum REAL NOT NULL,
    cpu_sys_sum REAL NOT NULL,
    cpu_iowait_sum REAL NOT NULL,
    cpu_steal_sum REAL NOT NULL,
    load1_sum REAL NOT NULL,
    mem_used_sum REAL NOT NULL,
    mem_total_last INTEGER NOT NULL,
    swap_used_max INTEGER NOT NULL,
    net_rx_sum REAL NOT NULL,
    net_tx_sum REAL NOT NULL,
    tcp_est_sum REAL NOT NULL,
    tcp_tw_sum REAL NOT NULL,
    disk_read_sum REAL NOT NULL,
    disk_write_sum REAL NOT NULL,
    disk_root_used_max INTEGER NOT NULL,
    disk_root_total_last INTEGER NOT NULL,
    disk_data_used_max INTEGER NOT NULL,
    disk_data_total_last INTEGER NOT NULL,
    PRIMARY KEY (bucket_sec, ts)
);

CREATE TABLE IF NOT EXISTS container_samples (
    ts INTEGER NOT NULL,
    name TEXT NOT NULL,
    state TEXT NOT NULL,
    health TEXT NOT NULL,
    cpu_pct REAL NOT NULL,
    mem_bytes INTEGER NOT NULL,
    mem_limit_bytes INTEGER NOT NULL,
    pids INTEGER NOT NULL,
    restarts INTEGER NOT NULL,
    oom_kills INTEGER NOT NULL,
    uptime_sec INTEGER NOT NULL,
    PRIMARY KEY (ts, name)
);
CREATE INDEX IF NOT EXISTS idx_container_samples_name_ts ON container_samples (name, ts);

CREATE TABLE IF NOT EXISTS container_rollups (
    bucket_sec INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    name TEXT NOT NULL,
    samples INTEGER NOT NULL,
    cpu_sum REAL NOT NULL,
    mem_sum REAL NOT NULL,
    mem_limit_last INTEGER NOT NULL,
    restarts_max INTEGER NOT NULL,
    oom_kills_max INTEGER NOT NULL,
    PRIMARY KEY (bucket_sec, ts, name)
);
CREATE INDEX IF NOT EXISTS idx_container_rollups_name_ts ON container_rollups (bucket_sec, name, ts);

CREATE TABLE IF NOT EXISTS db_samples (
    ts INTEGER PRIMARY KEY,
    pg_active INTEGER NOT NULL,
    pg_idle INTEGER NOT NULL,
    pg_max_conn INTEGER NOT NULL,
    pg_cache_hit_pct REAL NOT NULL,
    pg_tps REAL NOT NULL,
    pg_deadlocks INTEGER NOT NULL,
    pg_total_bytes INTEGER NOT NULL,
    pg_db_sizes_json TEXT NOT NULL,
    redis_mem_bytes INTEGER NOT NULL,
    redis_peak_bytes INTEGER NOT NULL,
    redis_clients INTEGER NOT NULL,
    redis_keys INTEGER NOT NULL,
    redis_hit_pct REAL NOT NULL,
    redis_evicted INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS db_rollups (
    bucket_sec INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    samples INTEGER NOT NULL,
    pg_active_sum REAL NOT NULL,
    pg_idle_sum REAL NOT NULL,
    pg_max_conn_last INTEGER NOT NULL,
    pg_cache_hit_sum REAL NOT NULL,
    pg_tps_sum REAL NOT NULL,
    pg_deadlocks_max INTEGER NOT NULL,
    pg_total_bytes_last INTEGER NOT NULL,
    redis_mem_sum REAL NOT NULL,
    redis_peak_max INTEGER NOT NULL,
    redis_clients_sum REAL NOT NULL,
    redis_keys_sum REAL NOT NULL,
    redis_hit_sum REAL NOT NULL,
    redis_evicted_max INTEGER NOT NULL,
    PRIMARY KEY (bucket_sec, ts)
);

CREATE TABLE IF NOT EXISTS security_samples (
    ts INTEGER PRIMARY KEY,
    ssh_failed_delta INTEGER NOT NULL,
    http_2xx_delta INTEGER NOT NULL,
    http_4xx_delta INTEGER NOT NULL,
    http_5xx_delta INTEGER NOT NULL,
    wg_active_peers INTEGER NOT NULL,
    wg_total_peers INTEGER NOT NULL,
    wg_rx_total_b INTEGER NOT NULL,
    wg_tx_total_b INTEGER NOT NULL,
    failed_units INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS security_rollups (
    bucket_sec INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    ssh_failed_sum INTEGER NOT NULL,
    http_2xx_sum INTEGER NOT NULL,
    http_4xx_sum INTEGER NOT NULL,
    http_5xx_sum INTEGER NOT NULL,
    wg_active_max INTEGER NOT NULL,
    wg_total_last INTEGER NOT NULL,
    failed_units_max INTEGER NOT NULL,
    PRIMARY KEY (bucket_sec, ts)
);

CREATE TABLE IF NOT EXISTS secrets_audit (
    audit_id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    service TEXT,
    key TEXT,
    detail TEXT
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_key TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    resolved_at INTEGER,
    acknowledged_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_incidents_rule_open ON incidents (rule_key, resolved_at);

CREATE TABLE IF NOT EXISTS service_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    service TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_service_logs_ts ON service_logs (ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_service_logs_svc_ts ON service_logs (service, ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_service_logs_lvl_ts ON service_logs (level, ts_ms DESC);

CREATE TABLE IF NOT EXISTS archived_log_days (
    day TEXT PRIMARY KEY,
    row_count INTEGER NOT NULL,
    bytes_gz INTEGER NOT NULL,
    object_key TEXT NOT NULL,
    archived_at INTEGER NOT NULL
);
"#;
