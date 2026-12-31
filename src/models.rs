//! Data models for host ingest payloads, internal probes, SQLite rollups, and API responses.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostIngestPayload {
    pub ts: Option<i64>,
    pub host: HostRawMetrics,
    #[serde(default)]
    pub containers: Vec<ContainerRawMetric>,
    #[serde(default)]
    pub wireguard: Vec<WireguardPeerMetric>,
    pub infra_pull: Option<InfraPullStatus>,
    #[serde(default)]
    pub failed_systemd_units: Vec<String>,
    #[serde(default)]
    pub ssh_failed_delta: i64,
    #[serde(default)]
    pub secrets_audit: Vec<SecretsAuditRow>,
    #[serde(default)]
    pub logs: Vec<IngestLogEntry>,
    #[serde(default)]
    pub os_updates: Option<OsUpdateStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsUpdateStatus {
    pub kernel: String,
    pub reboot_required: bool,
    pub pending_updates: u64,
    pub security_updates: u64,
    #[serde(default)]
    pub reboot_pkgs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestLogEntry {
    pub ts_ms: i64,
    pub service: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceLogRow {
    pub id: i64,
    pub ts_ms: i64,
    pub service: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivedDayRow {
    pub day: String,
    pub row_count: i64,
    pub bytes_gz: i64,
    pub object_key: String,
    pub archived_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogStorageStats {
    pub total_rows: i64,
    pub max_rows: i64,
    pub retention_days: i64,
    pub oldest_ts_ms: Option<i64>,
    pub newest_ts_ms: Option<i64>,
    pub db_size_bytes: u64,
    pub s3_enabled: bool,
    pub s3_bucket: Option<String>,
    pub archived_days: Vec<ArchivedDayRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRawMetrics {
    pub cpu_user: u64,
    pub cpu_nice: u64,
    pub cpu_system: u64,
    pub cpu_idle: u64,
    pub cpu_iowait: u64,
    pub cpu_irq: u64,
    pub cpu_softirq: u64,
    pub cpu_steal: u64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub mem_total_b: u64,
    pub mem_avail_b: u64,
    pub mem_cached_b: u64,
    pub swap_total_b: u64,
    pub swap_free_b: u64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub net_errs: u64,
    pub tcp_established: u64,
    pub tcp_time_wait: u64,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
    pub disk_root_used_b: u64,
    pub disk_root_total_b: u64,
    pub disk_root_inode_pct: f64,
    pub disk_data_used_b: u64,
    pub disk_data_total_b: u64,
    pub disk_data_inode_pct: f64,
    pub uptime_sec: u64,
    #[serde(default = "default_cpu_cores")]
    pub cpu_cores: u32,
}

fn default_cpu_cores() -> u32 {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerRawMetric {
    pub name: String,
    pub state: String,
    pub health: String,
    pub cpu_usage_usec: u64,
    pub mem_bytes: u64,
    pub mem_limit_bytes: u64,
    pub pids: u64,
    pub restarts: u64,
    pub oom_kills: u64,
    pub uptime_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireguardPeerMetric {
    pub interface: String,
    pub peer_prefix: String,
    pub allowed_ips: String,
    pub latest_handshake: i64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfraPullStatus {
    pub commit: Option<String>,
    pub updated_at: Option<String>,
    pub failed: Option<String>,
    pub failed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretsAuditRow {
    pub id: i64,
    pub ts: String,
    pub actor: String,
    pub actor_role: String,
    pub action: String,
    pub service: Option<String>,
    pub key: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSample {
    pub ts: i64,
    pub cpu_total_pct: f64,
    pub cpu_user_pct: f64,
    pub cpu_sys_pct: f64,
    pub cpu_iowait_pct: f64,
    pub cpu_steal_pct: f64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub mem_total_b: u64,
    pub mem_used_b: u64,
    pub mem_avail_b: u64,
    pub mem_cached_b: u64,
    pub swap_total_b: u64,
    pub swap_used_b: u64,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
    pub net_rx_total_b: u64,
    pub net_tx_total_b: u64,
    pub net_err_delta: u64,
    pub tcp_established: u64,
    pub tcp_time_wait: u64,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    pub disk_root_used_b: u64,
    pub disk_root_total_b: u64,
    pub disk_root_inode_pct: f64,
    pub disk_data_used_b: u64,
    pub disk_data_total_b: u64,
    pub disk_data_inode_pct: f64,
    pub uptime_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerSample {
    pub ts: i64,
    pub name: String,
    pub state: String,
    pub health: String,
    pub cpu_pct: f64,
    pub mem_bytes: u64,
    pub mem_limit_bytes: u64,
    pub pids: u64,
    pub restarts: u64,
    pub oom_kills: u64,
    pub uptime_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbSample {
    pub ts: i64,
    pub pg_active: i64,
    pub pg_idle: i64,
    pub pg_max_conn: i64,
    pub pg_cache_hit_pct: f64,
    pub pg_tps: f64,
    pub pg_deadlocks: i64,
    pub pg_total_bytes: u64,
    pub pg_db_sizes: BTreeMap<String, u64>,
    pub redis_mem_bytes: u64,
    pub redis_peak_bytes: u64,
    pub redis_clients: i64,
    pub redis_keys: i64,
    pub redis_hit_pct: f64,
    pub redis_evicted: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaproxyBackendStat {
    pub name: String,
    pub status: String,
    pub scur: u64,
    pub rtime_ms: u64,
    pub hrsp_2xx: u64,
    pub hrsp_4xx: u64,
    pub hrsp_5xx: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecuritySample {
    pub ts: i64,
    pub ssh_failed_delta: i64,
    pub http_2xx_delta: i64,
    pub http_4xx_delta: i64,
    pub http_5xx_delta: i64,
    pub wg_active_peers: i64,
    pub wg_total_peers: i64,
    pub wg_rx_total_b: u64,
    pub wg_tx_total_b: u64,
    pub failed_units: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentRecord {
    pub id: i64,
    pub rule_key: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub started_at: i64,
    pub resolved_at: Option<i64>,
    pub acknowledged_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskForecast {
    pub root_days_to_full: Option<f64>,
    pub data_days_to_full: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LatestSnapshot {
    pub host: Option<HostSample>,
    pub containers: Vec<ContainerSample>,
    pub databases: Option<DbSample>,
    pub security: Option<SecuritySample>,
    pub haproxy_backends: Vec<HaproxyBackendStat>,
    pub wireguard: Vec<WireguardPeerMetric>,
    pub infra_pull: Option<InfraPullStatus>,
    pub failed_systemd_units: Vec<String>,
    pub os_updates: Option<OsUpdateStatus>,
    pub updated_at: Option<i64>,
}
